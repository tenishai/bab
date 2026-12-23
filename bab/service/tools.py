"""bab's own tools: a vendor's API as an MCP server that bab serves itself.

bab mints every credential, so a tool that runs here takes its lease in process and
the credential stays in this process: the tool calls the vendor and answers the agent.
(One tool's answer is a credential, a token to clone with: tools_github_clone.py.)
A gateway in front forwards the agent's own token, as it does for a carried call, and
says which agent may see which tool.

A toolset is declared once (`Toolset`, `Tool`). `tools/list`, the cards the room reads
and the tests all read that one declaration. `mount` puts the toolsets a service was
started with on `POST /tools/{toolset}` and lists them on `GET /tools/cards`.

A toolset is a module of its own (`OWN`) or, for a vendor whose API the catalogue
describes, the catalogue's data read by rest.py (`load`).
"""

import asyncio
import importlib
import json
import logging
import threading
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Annotated, Any

from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi import Request as HttpRequest
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse, Response
from starlette.background import BackgroundTask

from bab.catalogue import Catalogue
from bab.door import rfc3339
from bab.service.app import (
    TOOL_NAME_MAX,
    LeaseBody,
    _field,
    _said_once,
    _SaidTwice,
    child_key,
    mcp_error,
)
from bab.service.identity import Caller, IdentityError
from bab.service.ledger import Integration, Ledger

log = logging.getLogger(__name__)

# The toolsets bab has, by the name `BAB_TOOLS` turns one on with, and the module each lives
# in. A module is imported only when its toolset is on, so what it needs (botocore for aws)
# is needed only then.
OWN = {"aws": "bab.service.tools_aws", "gcp": "bab.service.tools_gcp", "azure": "bab.service.tools_azure",
       "k8s": "bab.service.tools_k8s", "github-clone": "bab.service.tools_github_clone"}
# The one audience a toolset can name (`Toolset.audience`): an agent that runs its own
# code, as the room's topology says it (`own_code`).
OWN_CODE = "own-code"
# The MCP versions this server speaks, newest first. `initialize` echoes the caller's when
# it is one of these and answers the newest otherwise.
PROTOCOL_VERSIONS = ("2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05")
# One answer is at most this many characters; past it the head is returned with a note.
OUTPUT_CAP = 80_000
# A lease a tool took is used again for this long by the same agent on the same
# integration, so a burst of calls is one grant check and not one per call.
RECHECK_SECONDS = 5.0
DEFAULT_WORKERS = 8
REASON_MAX = 300
OUTCOME_MAX = 16  # an outcome is one short word
BUSY = "the permission service is busy with other tool calls; try again in a moment"
ANY = ("*",)


class ToolError(Exception):
    """A tool's own answer that is not a result: one sentence the model reads."""

    outcome = "failed"

    def __init__(self, said: str, outcome: str | None = None):
        super().__init__(said)
        if outcome:
            self.outcome = outcome


class Refused(ToolError):
    """The agent may not do this: it does not hold it, or no permission allows it.
    The one kind of answer the ledger records with its sentence (`tool.refused`), beside
    the `tool.called` row every call leaves."""

    outcome = "refused"


class Invalid(ToolError):
    """The call cannot be read: a missing or misspelled argument."""

    outcome = "invalid"


class Failed(ToolError):
    """The vendor refused the call or could not be reached."""


class ToolsetError(ValueError):
    """A toolset that was asked for cannot be served."""


@dataclass
class Call:
    """What a tool's `run` is handed. `lease(integration, fresh=False, permissions=None,
    task=None)` is the agent's own lease, taken in process: on everything it holds there,
    or with `permissions` on those alone, and `task` is what the lease's ledger row says it
    was for. `held(vendor)` is the vendor's rows the agent holds a grant on.
    A row's `permissions` are the ones granted, by the names the grants carry; its
    `expanded` adds what a level among them covers (`Catalogue.expanded`), and is what a
    tool decides on. A lease's `granted` carries the granted names too: `expanded(call,
    names)` is the same reading of them.
    A tool says which integration and which operation the call was for by setting the two
    fields; they go in the log line and the call's `tool.called` row and nowhere else, so
    neither is ever made from an argument's value.
    A tool that changes something at a vendor says so by adding to `wrote`, once for each
    request it sent: `{integration, permission, method, glob, status}`, the status the
    vendor answered with or None when it did not answer, and `grant` when the change was
    made under a scoped grant: that grant's id. Where one credential was made from several
    scoped grants (an AWS session), `grants` names them all and `grant` the first the
    call could be for. Each is one `tool.wrote` event, written
    whether the tool then returns or raises. Never a path as it was called, and never a body.
    `scopes(integration)` is the scoped grants the agent holds there that are in force
    now, by permission, each `{grant, scope, expires_at}`: read from the ledger each time
    it is asked, never from a lease, so a grant that was revoked or ran out is not there
    on the next call whatever lease the call is made with. A row of `held` carries the
    same under `scopes` when the agent holds any."""

    agent: str
    arguments: dict
    catalogue: Catalogue
    lease: Callable[..., dict]
    held: Callable[[str], list[dict]]
    integration: str | None = None
    operation: str | None = None
    wrote: list[dict] = field(default_factory=list)
    scopes: Callable[[str], dict[str, list[dict]]] = field(default=lambda _integration: {})


@dataclass(frozen=True)
class Tool:
    name: str
    description: str
    input_schema: dict
    run: Callable[[Call], Any]
    permissions: tuple[str, ...] = ANY  # ("*",) = any of the vendor's permissions opens it
    risk: str = "low"
    scope: str | None = None  # None = the toolset's


@dataclass(frozen=True)
class Toolset:
    name: str
    vendor: str
    scope: str
    description: str
    tools: tuple[Tool, ...]
    # The toolset can work only once bab can lease for a connection of the vendor: one
    # whose credential a room hands over and bab keeps, or one whose minter makes a token
    # for each lease. Until then its card is not listed and a call to it is refused in a
    # sentence (`mount`).
    needs_connection: bool = False
    # Who the toolset is for, when it is not for every agent. `"own-code"`: an agent that
    # runs its own code. The card says it as a label, so the room knows whom to show the
    # toolset to, and `mount` holds every call to it.
    audience: str | None = None

    def tool(self, name: str) -> Tool | None:
        return next((t for t in self.tools if t.name == name), None)

    def listed(self) -> list[dict]:
        """`tools/list`."""
        return [{"name": t.name, "description": t.description, "inputSchema": t.input_schema} for t in self.tools]

    def card(self) -> dict:
        """What the room reads to know the toolset: its tools, what opens each, how much
        each can change."""
        return {"handler": self.name, "description": self.description, "required_scope": self.scope,
                "labels": {"vendor": self.vendor, **({"audience": self.audience} if self.audience else {})},
                "tools": [{"name": t.name, "description": t.description, "permissions": list(t.permissions),
                           "risk": t.risk,
                           **({"required_scope": t.scope} if t.scope and t.scope != self.scope else {})}
                          for t in self.tools]}


def expanded(call: Call, names) -> list[str]:
    """`names` and what a level among them covers: what an agent that holds `names` holds."""
    return list(call.catalogue.expanded(names))


def shown(cat: Catalogue, names) -> list[str]:
    """Permissions as an agent or a person is shown them: a level by its label, any other
    by its name. The levels come first, in the catalogue's order, whatever order they
    were named in; the rest stay as they came."""
    levels = [a.label or a.name for a in cat.actions if a.level and a.name in set(names)]
    return [*levels, *(name for name in names if not getattr(cat.action(name), "level", ""))]


def opened_by(cat: Catalogue, permissions) -> list[str]:
    """The permissions that open a tool, as its card says them: the ones it names, then
    the levels that cover any of them, since holding one of those is holding it."""
    if tuple(permissions) == ANY:
        return list(permissions)
    out = dict.fromkeys(permissions)
    for name in permissions:
        out.update(dict.fromkeys(cat.levels_covering(name)))
    return list(out)


def named(raw: str) -> tuple[str, ...]:
    """The toolset names in a `BAB_TOOLS` value: comma separated, each once, in order."""
    return tuple(dict.fromkeys(n.strip().lower() for n in raw.split(",") if n.strip()))


def described(cat: Catalogue | None) -> tuple[str, ...]:
    """The vendors whose API the catalogue describes (`vendors.<name>.rest`): each can be
    a toolset with no module of its own. A name in `OWN` is the module's."""
    return tuple(v.name for v in (cat.vendors if cat is not None else ()) if v.api is not None and v.name not in OWN)


def load(names, cat: Catalogue | None = None) -> tuple[Toolset, ...]:
    """The toolsets named, each imported and asked whether it can run here (`ready`), with
    the catalogue the service was started on when there is one. A name that is not a
    module's is looked up among the vendors whose API that catalogue describes, and built
    from what it says (rest.py `toolset_for`). One that is neither, or that lacks what it
    needs (a package, or what the catalogue has to say for it), is a `ToolsetError` with
    one line."""
    found = []
    for name in names:
        if name in described(cat):
            from bab.service import rest  # here, not at the top: rest.py reads this module

            found.append(rest.toolset_for(cat, name))
            continue
        if name not in OWN:
            raise ToolsetError(f"BAB_TOOLS names {name!r}; the toolsets bab has are: "
                               f"{', '.join(sorted({*OWN, *described(cat)}))}")
        module = importlib.import_module(OWN[name])
        ready = getattr(module, "ready", None)
        if ready is not None:
            ready(cat)
        found.append(module.TOOLSET)
    return tuple(found)


def bounded(text: str, cap: int = OUTPUT_CAP) -> str:
    """An answer as it is, or its head and a note when it is too long for one turn."""
    if len(text) <= cap:
        return text
    return json.dumps({"truncated": True, "characters": len(text), "head": text[:cap],
                       "note": "the answer was too long and was cut; narrow the call, or page through it"})


def lease_refusal(agent: str, integration: str, exc: HTTPException) -> str:
    """A lease that was not given, as one sentence, the way the lease route a gateway asks
    words it."""
    detail = exc.detail
    if isinstance(detail, str):
        return detail
    detail = detail if isinstance(detail, dict) else {}
    waiting = ", ".join(detail.get("waiting_for_approval") or [])
    if waiting:
        return f"{agent} is waiting for approval of {waiting} on {integration}"
    refused = ", ".join(detail.get("refused") or [])
    if refused:
        return f"{agent} does not hold {refused} on {integration}"
    return f"{agent} holds nothing on {integration}"


def _result(request_id, text: str, is_error: bool) -> dict:
    return {"jsonrpc": "2.0", "id": request_id,
            "result": {"content": [{"type": "text", "text": text}], "isError": is_error}}


def _rpc_error(request_id, code: int, said: str) -> dict:
    return {"jsonrpc": "2.0", "id": request_id, "error": {"code": code, "message": said}}


def mount(app: FastAPI, toolsets: tuple[Toolset, ...], *, proxied_agent: Callable[[str], str] | None,
          console: Callable[..., Caller], lease_for: Callable[..., dict], forget_live: Callable[[Any], None],
          ledger: Ledger, cat: Catalogue, now: Callable[[], Any], workers: int = DEFAULT_WORKERS,
          called: Callable[[str, str, list[dict]], None] | None = None,
          connected: Callable[[str], bool] | None = None,
          own_code: Callable[[str], bool] | None = None) -> Callable[[Any], None]:
    """Serve `toolsets` on `app`. `proxied_agent` is how a forwarded token becomes an agent
    (None: no audience is set for such tokens, and every call answers 501); `lease_for` and
    `forget_live` are the service's own, so a tool's lease is the lease any other caller
    gets, with its ledger row marked `via: tools`. `called` is the service's too
    (`record_calls`): it puts a call on record as one `tool.called` event and never raises;
    None records nothing. `connected(vendor)` says whether bab can lease for a connection
    of that vendor (a credential is kept for one, or its minter can make a token for one),
    which a toolset that `needs_connection` is held to (None: no such toolset can work).
    `own_code(agent)` says whether the room's topology names the agent as one that runs
    its own code, which a toolset whose `audience` is `own-code` is held to (None: no agent
    is one). Returns what drops the leases held here for the
    (agent, integration) pairs it is given, for a save that changes what a lease is made from."""
    on = {t.name: t for t in toolsets}
    if on and proxied_agent is None:
        log.warning("BAB_TOOLS names %s and BAB_PROXY_TOKEN_AUDIENCE is not set: the tools answer 501", ", ".join(on))
    workers = max(1, workers)
    # Tool calls run on threads of their own, never the server's shared pool: a vendor that
    # answers slowly then holds only these, and the health route keeps answering. `slots`
    # counts the calls in flight; with none free a call is answered at once, not queued.
    pool = ThreadPoolExecutor(max_workers=workers, thread_name_prefix="bab-tools")
    slots = threading.BoundedSemaphore(workers)
    recent: dict[tuple[str, str, tuple[str, ...]], tuple[float, dict]] = {}
    recent_lock = threading.Lock()

    def held(agent: str, vendor: str) -> list[dict]:
        """The vendor's rows `agent` holds an active grant on, read from the ledger the way
        a lease reads them: each with its id, name, kind, the key that names it among its
        organization's accounts, the catalogue permissions held, those with what a level
        among them covers (`expanded`), the ones that wait for a person's yes each time,
        under `scopes` the scoped grants in force there, when there are any, and under
        `write` how write access is asked for there (`Catalogue.write_of`: `choice` or
        `assistant`), so a refusal names what an owner can ask for on that row."""
        cutoff = rfc3339(now())
        names: dict[str, tuple[list[str], list[str]]] = {}
        with ledger.session() as s:
            for g in ledger.active_grants(s, agent):
                if cat.action(g.permission) is None or (g.expires_at and g.expires_at <= cutoff):
                    continue
                # Once, however many grants name it: a write shape may be held several
                # times on one integration, each grant for a scope of its own.
                listed = names.setdefault(g.integration, ([], []))[1 if g.gated else 0]
                if g.permission not in listed:
                    listed.append(g.permission)
            rows = []
            for iid in sorted(names):
                integ = s.get(Integration, iid)
                if integ is None or integ.vendor != vendor:
                    continue
                spec = integ.spec or {}
                scoped = ledger.live_scopes(s, agent, iid, cutoff)
                above = s.get(Integration, integ.parent) if integ.parent else None
                rows.append({"id": iid, "name": str(spec.get("name") or iid), "kind": integ.kind,
                             "key": child_key(spec), "permissions": names[iid][0],
                             "expanded": list(cat.expanded(names[iid][0])), "waiting": names[iid][1],
                             "write": cat.write_of(vendor, spec.get("write"), ((above.spec if above else None) or {}).get("write")),
                             **({"scopes": scoped} if scoped else {})})
        return rows

    def scopes(agent: str, integration: str) -> dict[str, list[dict]]:
        """The scoped grants `agent` holds on `integration` that are in force now, by
        permission (`Ledger.live_scopes`). One read of the ledger each time it is asked:
        nothing here or in a lease remembers the answer."""
        with ledger.session() as s:
            return ledger.live_scopes(s, agent, integration, rfc3339(now()))

    def lease(call: Call, integration: str, fresh: bool = False, permissions=None, task: str | None = None) -> dict:
        """The agent's lease on `integration`: everything it holds there, or with
        `permissions` those alone. The two are kept apart here, so a lease on everything is
        never the answer to a call that named its permissions, nor the other way round.
        `fresh` is for a credential the vendor said has ended: what is cached for it is
        dropped, here and in the service, and the lease is asked for again."""
        asked = tuple(sorted(permissions or ()))
        key = (call.agent, integration, asked)
        call.integration = integration
        at = time.monotonic()
        with recent_lock:
            for old in [k for k, (taken, _) in recent.items() if at - taken >= RECHECK_SECONDS]:
                recent.pop(old, None)
            hit = recent.pop(key, None) if fresh else recent.get(key)
        if fresh:
            forget_live([(call.agent, integration)])
        elif hit is not None:
            return hit[1]
        try:
            body = LeaseBody(integration=integration, permissions=list(asked) or None, task=task)
            got = lease_for(call.agent, body, "tools")
        except HTTPException as exc:
            said = lease_refusal(call.agent, integration, exc)
            raise (Failed if exc.status_code >= 500 else Refused)(said) from None
        call.integration = got["integration"]
        with recent_lock:
            recent[key] = (at, got)
        return got

    def forget(pairs) -> None:
        """Drop every lease held here for each (agent, integration), whichever permissions
        it named: the next call asks again."""
        pairs = set(pairs)
        with recent_lock:
            for key in [k for k in recent if (k[0], k[1]) in pairs]:
                recent.pop(key, None)

    def can_work(toolset: Toolset) -> bool:
        return not toolset.needs_connection or (connected is not None and connected(toolset.vendor))

    def meant_for(toolset: Toolset, agent: str) -> bool:
        """Is `agent` one the toolset is for? A toolset that names no audience is for every
        agent; `own-code` is for an agent the topology says runs its own code; an audience
        this service does not know is for no agent."""
        if toolset.audience is None:
            return True
        return toolset.audience == OWN_CODE and own_code is not None and bool(own_code(agent))

    def on_wrote(toolset: Toolset, agent: str, call: Call) -> None:
        """One `tool.wrote` event for each request a tool sent that changes something: who,
        through which toolset, on which integration, under which permission, the method, the
        rule's own path glob and the vendor's status, and the grant's id when the change
        was made under a scoped grant (with `grants`, every grant the credential was made
        from, when there was more than one). A ledger that cannot take the row is a log line: the
        change is made by then, and the agent is still told how it went."""
        if not call.wrote:
            return
        try:
            with ledger.session() as s:
                for sent in call.wrote:
                    ledger.event(s, now(), "tool.wrote", agent, agent=agent, toolset=toolset.name,
                                 integration=sent.get("integration"), permission=sent.get("permission"),
                                 method=sent.get("method"), glob=sent.get("glob"), status=sent.get("status"),
                                 **({"grant": sent["grant"]} if sent.get("grant") is not None else {}),
                                 **({"grants": sent["grants"]} if sent.get("grants") else {}))
                s.commit()
        except Exception as exc:  # noqa: BLE001 - the record is never what fails a call
            log.warning("%d change(s) %s made through %s were not put on record: %s", len(call.wrote), agent,
                        toolset.name, exc.__class__.__name__)

    def on_record(toolset: Toolset, agent: str, tool: str, outcome: str, ms: int, call: Call | None = None) -> None:
        """One `tool.called` row: what the log line says of the call, and no more."""
        if called is not None:
            called(agent, "tools", [{"toolset": toolset.name, "integration": call.integration if call else None,
                                     "tool": tool, "operation": call.operation if call else None,
                                     "outcome": outcome, "ms": ms}])

    def run(toolset: Toolset, tool: Tool, agent: str, arguments: dict) -> tuple[str, bool]:
        """One tool call, start to answer, on a thread of the tools' own. Writes the one
        log line a call gets and, once the answer is decided, its one `tool.called` row:
        who, what, on which integration, how it ended, how long it took. Never an
        argument, a parameter or an answer. The row's outcome is the log line's first word:
        `ok`, or a `ToolError`'s (`refused`, `invalid`, `denied`, `failed`), or `error` for
        a tool that broke, whose exception the log line names."""
        started = time.monotonic()
        call = Call(agent=agent, arguments=arguments, catalogue=cat,
                    lease=lambda integration, fresh=False, permissions=None, task=None: lease(
                        call, integration, fresh, permissions, task),
                    held=lambda vendor: held(agent, vendor),
                    scopes=lambda integration: scopes(agent, integration))
        try:
            if not meant_for(toolset, agent):
                label = cat.vendor(toolset.vendor).label or toolset.vendor
                raise Refused(f"{toolset.name}.{tool.name} is for an agent that runs its own code; {agent} is an "
                              f"agent the room builds, and reads {label} through its tools")
            if not can_work(toolset):
                vendor = cat.vendor(toolset.vendor)
                label = vendor.label or toolset.vendor
                # A vendor the catalogue gives no API block is leased by its own minter too.
                if vendor.api is None or vendor.api.leased:
                    raise Refused(f"{label} cannot be leased here yet: it needs a {label} connection and what its "
                                  f"leases are made with, so {toolset.name}.{tool.name} cannot run; an admin connects "
                                  "it under Admin > Integrations")
                raise Refused(f"{label} is not connected here with a token the permission service keeps, so "
                              f"{toolset.name}.{tool.name} cannot run; an admin connects it under Admin > Integrations")
            value = tool.run(call)
            text, failed, outcome = bounded(value if isinstance(value, str) else json.dumps(value)), False, "ok"
        except ToolError as exc:
            text, failed, outcome = str(exc), True, exc.outcome
            if isinstance(exc, Refused):
                with ledger.session() as s:
                    ledger.event(s, now(), "tool.refused", agent, agent=agent, toolset=toolset.name, tool=tool.name,
                                 integration=call.integration, reason=text[:REASON_MAX])
                    s.commit()
        except Exception as exc:  # noqa: BLE001 - the model gets a sentence, and what went wrong may carry a parameter
            said = f"{toolset.name}.{tool.name} failed: {exc.__class__.__name__}"
            text, failed, outcome = said, True, f"error {exc.__class__.__name__}"
        on_wrote(toolset, agent, call)
        ms = int((time.monotonic() - started) * 1000)
        log.info("tool %s.%s by %s on %s (%s): %s in %dms", toolset.name, tool.name, agent,
                 call.integration or "-", call.operation or "-", outcome, ms)
        on_record(toolset, agent, tool.name, outcome.split(" ", 1)[0][:OUTCOME_MAX], ms, call)
        return text, failed

    async def call_tool(toolset: Toolset, agent: str, request_id, params) -> tuple[dict, BackgroundTask | None]:
        """The answer to one `tools/call`, and what is left to do once it is sent. A call
        that runs is put on record on its own thread (`run`). One answered here, before any
        tool ran, is put on record after the answer: `invalid` for a tool the toolset does
        not have or arguments that are not an object, `busy` when every thread is taken. A
        call that names no tool at all is not a call to record."""
        name = _field(params, "name") if isinstance(params, dict) else None
        tool = toolset.tool(name) if isinstance(name, str) else None

        def unrun(outcome: str) -> BackgroundTask | None:
            if not isinstance(name, str) or not name.strip():
                return None
            return BackgroundTask(on_record, toolset, agent, name.strip()[:TOOL_NAME_MAX], outcome, 0)

        if tool is None:
            return _rpc_error(request_id, -32602, f"{toolset.name} has no tool {str(name)[:64]!r}"), unrun("invalid")
        arguments = _field(params, "arguments")
        if arguments is None:
            arguments = {}
        if not isinstance(arguments, dict):
            return _rpc_error(request_id, -32602, "arguments is an object"), unrun("invalid")
        if not slots.acquire(blocking=False):
            log.info("tool %s.%s by %s on - (-): busy in 0ms", toolset.name, tool.name, agent)
            return _result(request_id, BUSY, True), unrun("busy")

        def work() -> tuple[str, bool]:
            try:
                return run(toolset, tool, agent, arguments)
            finally:
                slots.release()

        try:
            answer = asyncio.get_running_loop().run_in_executor(pool, work)
        except RuntimeError:
            slots.release()
            raise
        text, failed = await answer
        return _result(request_id, text, failed), None

    @app.get("/tools/cards")
    def tool_cards(_: Annotated[Caller, Depends(console)]):
        """The toolsets that are on, as the room reads them: where each is served and its card.
        A toolset that needs a connection is listed only once bab can lease for one (a
        credential is kept for it, or its minter can make a token for it): a room sends a
        vendor's calls here as soon as it reads a card of the vendor's name, so a card is
        a promise that the tools can work."""
        served = on if proxied_agent is not None else {}
        cards = []
        for t in served.values():
            if not can_work(t):
                continue
            card = t.card()
            for tool in card["tools"]:
                # A level that covers a permission a tool names opens the tool too, so it is
                # named beside it: a room that reads only this list still sees who holds it.
                tool["permissions"] = opened_by(cat, tool["permissions"])
            cards.append({"name": t.name, "path": f"/tools/{t.name}", "card": card})
        return {"cards": cards}

    @app.api_route("/tools/{toolset}", methods=["GET", "POST", "DELETE"])
    async def own_tools(toolset: str, request: HttpRequest, authorization: str = Header(default="")):
        """One toolset as an MCP server: one JSON-RPC message a POST, answered as JSON. It
        keeps no session and opens no stream, so GET and DELETE are 405. Every method needs
        the agent's forwarded token, `tools/list` included."""
        if request.method != "POST":
            return JSONResponse(status_code=405, headers={"Allow": "POST"},
                                content=mcp_error(None, "this server takes POST and keeps no session"))
        if proxied_agent is None:
            return JSONResponse(status_code=501, content=mcp_error(
                None, "this service is not set up to serve its own tools (BAB_PROXY_TOKEN_AUDIENCE)"))
        try:
            agent = await run_in_threadpool(proxied_agent, authorization)
        except IdentityError as exc:
            return JSONResponse(status_code=401, content=mcp_error(None, str(exc)))
        served = on.get(toolset)
        if served is None:
            return JSONResponse(status_code=404, content=mcp_error(None, f"no toolset {toolset[:32]!r} is served here"))
        try:
            message = json.loads(await request.body(), object_pairs_hook=_said_once)
            if not isinstance(message, dict):
                return JSONResponse(status_code=400, content=_rpc_error(None, -32600, "one JSON-RPC message a POST"))
            method, request_id, params = _field(message, "method"), _field(message, "id"), _field(message, "params")
        except (_SaidTwice, RecursionError, ValueError):
            return JSONResponse(status_code=400, content=_rpc_error(None, -32700, "the body is not JSON this server reads"))
        asks = isinstance(request_id, (str, int, float)) and not isinstance(request_id, bool)
        if not isinstance(method, str) or method.startswith("notifications/") or not asks:
            # A notification, or an answer to something this server never asked: taken, not answered.
            return Response(status_code=202)
        try:
            if method == "initialize":
                asked = _field(params, "protocolversion") if isinstance(params, dict) else None
                return JSONResponse({"jsonrpc": "2.0", "id": request_id, "result": {
                    "protocolVersion": asked if asked in PROTOCOL_VERSIONS else PROTOCOL_VERSIONS[0],
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": f"bab-{served.name}", "version": app.version}}})
            if method == "ping":
                return JSONResponse({"jsonrpc": "2.0", "id": request_id, "result": {}})
            if method == "tools/list":
                # A toolset that is for another kind of agent lists nothing to this one.
                mine = served.audience is None or await run_in_threadpool(meant_for, served, agent)
                return JSONResponse({"jsonrpc": "2.0", "id": request_id,
                                     "result": {"tools": served.listed() if mine else []}})
            if method == "tools/call":
                answer, after = await call_tool(served, agent, request_id, params)
                return JSONResponse(answer, background=after)
        except _SaidTwice:
            return JSONResponse(status_code=400, content=_rpc_error(request_id, -32600, "a field is named more than once"))
        return JSONResponse(_rpc_error(request_id, -32601, f"this server has no method {method[:64]!r}"))

    return forget
