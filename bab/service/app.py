"""The HTTP surface: requests, decisions, grants, leases, the catalogue, a check.

Two kinds of caller. An agent (its pod's service account token) may mint a lease
for itself and nothing else. The console (shared token, naming the signed-in
person) asks, decides, revokes and reads. bab decides; nothing here trusts the
caller's claim about what it holds.
"""

import base64
import importlib
import inspect
import json
import logging
import re
import threading
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any

import httpx
from fastapi import BackgroundTasks, Depends, FastAPI, Header, HTTPException, Query
from fastapi import Request as HttpRequest
from fastapi.concurrency import run_in_threadpool
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, StreamingResponse
from pydantic import BaseModel, Field
from sqlalchemy import or_, select
from sqlalchemy.orm import object_session
from starlette.background import BackgroundTask

from bab import carried, ceiling, grants, shapes
from bab.catalogue import WRITE_WAYS, Catalogue
from bab.door import Door, Verdict, rfc3339
from bab.service.identity import Caller, ConsoleAuth, IdentityError
from bab.service.ledger import (
    TOOL_CALLED,
    AgentRow,
    Event,
    GrantRow,
    Integration,
    Lease,
    Ledger,
    Request,
)
from bab.service.minters import (
    AMPLITUDE_MCP_URLS,
    ATLASSIAN_MCP_URL,
    DD_DEFAULT_SITE,
    DD_MCP_URL,
    DEFAULT_AUDIENCE,
    GH_MCP_URL,
    WIZ_MCP_URL,
    WIZ_SIGN_IN_HEADERS,
    AmplitudeMinter,
    BadCredential,
    Minter,
    MintError,
    NotConfigured,
    Unreachable,
    WizMinter,
)
from bab.service.models import PROVIDER_FOR
from bab.store import Store, StoreError, Tuple
from bab.sync import reconcile, topology

log = logging.getLogger(__name__)

LEASE_REQUEST_HOURS = 1  # an approved gated lease request becomes a grant this long
# What a reviewer is told about their own request in a room that sets `reviewer_not_requester`.
OWN_REQUEST = "you asked for this yourself: another reviewer decides it"
# What a reviewer is told about a request that waited past `request_ttl_hours` for a decision.
EXPIRED_REQUEST = "this request waited too long and lapsed: ask again if it is still wanted"
# The vendor whose integrations are other agents (one per agent, id = its name) and the one
# permission on them. Talking is a grant the switchboard reads; nothing is ever minted for it.
AGENTS_VENDOR = "agents"
# Vendors whose credential is narrowed to an integration's `repositories`: the only ones where
# a child under the connection is a smaller thing than the connection, and so an owner's to pick.
REPOSITORY_SET_VENDORS = frozenset({"github"})
# A repository set may instead be every repository the connection can see (`spec.all_repositories`),
# for Read alone: an agent that reads code across the organization needs no list kept up to date,
# and nothing it holds there can change a repository.
ALL_REPOSITORIES = "all_repositories"
EVERY = "every repository"
A2A_ASK = "a2a_ask"
NO_BORROWING = "a credential is never borrowed for another agent's task"
# How long the credential made to read a dimension's real values lives, and how many of
# them a suggestion offers.
SCOPE_LIST_SECONDS = 300
SCOPE_OFFER_MAX = 10
# What reads the real values of a write shape's dimension, by the shape's family: the
# module, imported when one is first read, whose `scope_values` does it.
SCOPE_READERS = {"rest": "bab.service.rest"}
# AWS: a session held to the list's one action reads the values, and a check is told what
# only the service knows about the account (bab/service/aws_changes.py).
SCOPE_READERS["aws"] = "bab.service.aws_changes"
# A carried server: the values are the ones the connection itself keeps (bab/carried.py).
SCOPE_READERS[carried.NAME] = "bab.carried"
NOT_GRANTED = "not granted"


def accepted(fn: Callable, given: dict, what: str) -> dict:
    """The keyword arguments `fn` accepts, taken from `given` with the Nones dropped: how one
    route hands every vendor's minter its own fields. A required one that is missing is a 422
    naming it; a minter taking `**kwargs` gets everything."""
    params = inspect.signature(fn).parameters
    present = {k: v for k, v in given.items() if v is not None}
    if any(p.kind is inspect.Parameter.VAR_KEYWORD for p in params.values()):
        return present
    out = {k: v for k, v in present.items() if k in params}
    missing = [n for n, p in params.items() if p.default is inspect.Parameter.empty and n not in out
               and p.kind in (inspect.Parameter.POSITIONAL_OR_KEYWORD, inspect.Parameter.KEYWORD_ONLY)]
    if missing:
        raise HTTPException(422, f"{what} needs {', '.join(missing)}")
    return out


def org_scope(spec: dict) -> dict:
    """What an organization row hands its minter to list the accounts under it: AWS's hub role
    (and audience), Google Cloud's folder or organization, Azure's management group and the
    app registration that reads it. The minter takes the ones it knows."""
    return {"hub_role_arn": spec.get("hub_role_arn"), "audience": spec.get("audience"),
            "parent": spec.get("parent_resource"), "tenant_id": spec.get("tenant_id"),
            "client_id": spec.get("client_id")}


def child_key(spec: dict) -> str:
    """What names a cloud account row among its organization's accounts: the AWS account id,
    the Google Cloud project id, the Azure subscription id."""
    return str(spec.get("account_id") or spec.get("project") or spec.get("subscription") or "")


@dataclass
class Settings:
    room: str  # the root object: room:<name>
    admin_team: str  # team:<name> whose members decide
    security_team: str  # team:<name> required for the destroy tier
    now: Callable[[], datetime] = field(default=lambda: datetime.now(UTC))
    # The tool gateway's pod identity, `<namespace>/<service account>` (e.g. `liminal/liminal`): the one caller that
    # may lease for a named agent (POST /leases/for-agent). None: that lane is closed.
    gateway_service_account: str | None = None
    # A reviewer may not approve a request they raised themselves (tenishai/bab#121). `bab serve`
    # turns it on unless `BAB_REVIEWER_NOT_REQUESTER` says 0 (a room with one reviewer has nobody
    # else to ask); Settings built by hand keep it off.
    reviewer_not_requester: bool = False
    # How many hours a level request waits for a reviewer before it lapses (tenishai/bab#125;
    # `BAB_REQUEST_TTL_HOURS`, 168 in `bab serve`). 0: it waits for ever. A pick of repositories
    # is never timed. Settings built by hand keep 0.
    request_ttl_hours: int = 0
    # Who is on the admin and security teams comes from the room (PUT /reviewers), for a room
    # with no directory to sync them from. Off, those two teams are only what a directory sync
    # wrote, and the room's push is refused.
    reviewers_from_room: bool = False
    # How many of bab's own tool calls run at once (`BAB_TOOLS_WORKERS`); one more is told to try again.
    tools_workers: int = 8
    # How many days a `tool.called` row is kept (`BAB_TOOL_CALL_DAYS`). Older ones are deleted
    # as new ones are written; no other kind of event is ever deleted.
    tool_call_days: int = 30
    # The name of the managed policy an AWS account's role carries when it can make changes
    # (`BAB_AWS_CHANGE_POLICY`): attached once by whoever manages the account, and narrowed by
    # every session to an approved scope. A request on an account whose role is known not to
    # carry it is flagged for its reviewer. "" asks no account.
    aws_change_policy: str = "bab-changes"

    def team(self, name: str) -> str:
        return name if ":" in name else f"team:{name}"

    @property
    def room_actor(self) -> str:
        """Who the room is when it acts for itself and not for a person: the actor its console
        sends on the calls nobody clicked (the topology push, an agent's default at birth)."""
        return f"room@{self.room}"


class RequestBody(BaseModel):
    agent: str = Field(min_length=1, max_length=100)
    integration: str = Field(min_length=1, max_length=64)
    permissions: list[str] = Field(min_length=1, max_length=500)
    note: str | None = Field(default=None, max_length=2000)
    # A scoped request: `permissions` names one write shape and `scope` says what it is for,
    # `{dimension: [values]}`. `reason` is why the agent needs it (kept as the request's
    # note; `note` is read when there is none), `days` an end for the grant (none: no end)
    # and `widened_because` why a scope that is flagged as wide is needed.
    scope: Any = None
    reason: str | None = Field(default=None, max_length=2000)
    days: Any = None
    widened_because: str | None = Field(default=None, max_length=2000)


class DecideBody(BaseModel):
    ids: list[int] = Field(min_length=1, max_length=500)
    verdict: str = Field(pattern="^(approve|deny)$")
    reason: str | None = Field(default=None, max_length=2000)
    # An approval of one scoped request may narrow it: `scope` is `{dimension: [values]}`
    # with values taken away, or with values for a dimension the request left open.
    # `days` sets the grant's end, and `days: null` clears the one that was asked for;
    # left out, the request's own stands.
    scope: Any = None
    days: Any = None


class WithdrawBody(BaseModel):
    """Why a waiting request is taken back, when its requester says."""

    reason: str | None = Field(default=None, max_length=2000)


class ScopeValuesBody(BaseModel):
    """Which real values to read: a `listed` dimension of a write shape, for one agent."""

    agent: str = Field(min_length=1, max_length=100)
    shape: str = Field(min_length=1, max_length=100)
    dimension: str = Field(min_length=1, max_length=32)
    within: str | None = Field(default=None, max_length=200)
    search: str | None = Field(default=None, max_length=80)


class ScopeCheckBody(BaseModel):
    """A scoped request as it would be filed, to be checked and not kept."""

    agent: str = Field(min_length=1, max_length=100)
    integration: str = Field(min_length=1, max_length=64)
    shape: str = Field(min_length=1, max_length=100)
    scope: Any = None
    reason: str | None = Field(default=None, max_length=2000)
    days: Any = None
    widened_because: str | None = Field(default=None, max_length=2000)


class LeaseBody(BaseModel):
    integration: str = Field(min_length=1, max_length=64)
    permissions: list[str] | None = Field(default=None, max_length=500)
    task: str | None = Field(default=None, max_length=500)
    # The agents whose task this lease would serve. Naming any is refused: a consulted
    # agent answers from what it knows and never borrows a credential for the asker.
    on_behalf_of: list[str] | None = Field(default=None, max_length=100)


class ForAgentLeaseBody(LeaseBody):
    """The gateway's lease: the same request, naming the agent whose call it is serving."""

    agent: str = Field(min_length=1, max_length=100)


class CatalogLeaseBody(BaseModel):
    """The gateway's ask for a token to list one connection's tools with: no agent is behind it."""

    integration: str = Field(min_length=1, max_length=64)


class CheckBody(BaseModel):
    agent: str
    action: str
    object: str


class IntegrationBody(BaseModel):
    vendor: str = Field(min_length=1, max_length=32)
    spec: dict = Field(default_factory=dict)
    ceiling: list[str] = Field(default_factory=list)
    # A cloud account under its organization's row: the parent holds the hub role.
    parent: str | None = Field(default=None, max_length=64)
    # What the vendor is connected with, for a vendor that has no identity of bab's to trust
    # (an MCP server's bearer token, Amplitude's service account, an Atlassian account's
    # email and API token, a Wiz integration's client id and secret). Handed to the vendor's
    # minter to keep in the secret store and nowhere else: never in the ledger, a log line or
    # an answer. Omitted, whatever is kept stays (a ceiling edit carries none).
    credential: dict[str, str] | None = Field(default=None, repr=False)


PARENT_MAX = 64


class ProbeBody(BaseModel):
    """Every vendor's probe fields together; the route hands each minter the ones its `probe` accepts."""

    # AWS: the role to try. A service vendor (datadog) is configured on bab itself; the field
    # may then be omitted, or carry the account id a console was handed for bab to confirm.
    role_arn: str | None = Field(default=None, min_length=1, max_length=2048)
    audience: str | None = Field(default=None, max_length=256)
    # Given: `role_arn` is a spoke, reached from this hub (with this external id).
    hub_role_arn: str | None = Field(default=None, max_length=2048)
    external_id: str | None = Field(default=None, max_length=1224)
    # Google Cloud: the project to read with bab's own identity, or with `service_account`
    # impersonated; `parent` (folders/<n> or organizations/<n>) instead asks whether bab can
    # list its projects.
    project: str | None = Field(default=None, min_length=1, max_length=64)
    service_account: str | None = Field(default=None, min_length=1, max_length=256)
    # `parent` is read up to PARENT_MAX for every vendor but one whose minter says its own
    # is longer (`parent_max`): the route holds each to its own.
    parent: str | None = Field(default=None, min_length=1, max_length=256)
    # Azure: the app registration to sign in as (`tenant_id` and the `client_id` below), then
    # one `subscription` to read, or `parent` (a management group's ID) to count the
    # subscriptions under it, or neither to list the subscriptions the app registration sees.
    tenant_id: str | None = Field(default=None, min_length=1, max_length=64)
    subscription: str | None = Field(default=None, min_length=1, max_length=64)
    # Google Cloud, a project that serves models: after the project answers, list Vertex AI's
    # publisher models in this location with the same token. `vertex_url` is accepted so a
    # console that sends it validates, and never fetched: the probe presents a token for bab's
    # identity, so the URL is built by bab from the location and the project, not taken from a caller.
    vertex_location: str | None = Field(default=None, min_length=1, max_length=32)
    vertex_url: str | None = Field(default=None, max_length=512)
    # Amplitude: the service account to try, before it is kept, and the region it lives in (us or eu).
    client_id: str | None = Field(default=None, min_length=1, max_length=256)
    client_secret: str | None = Field(default=None, min_length=1, max_length=2048, repr=False)
    region: str | None = Field(default=None, min_length=1, max_length=16)
    # Wiz: the same two fields, the tenant's data center (us17, eu1) and the toolset its MCP
    # server is asked for (devops, the default, or core).
    data_center: str | None = Field(default=None, min_length=1, max_length=16)
    toolset: str | None = Field(default=None, min_length=1, max_length=16)
    # An MCP server whose app issues its own tokens: where it issues them (`token_url`), the
    # server a token is for (`resource`), and how bab signs in (`sign_in`: identity, its own
    # signed identity, or client_secret with the `client_id` and `client_secret` above).
    token_url: str | None = Field(default=None, min_length=1, max_length=2048)
    resource: str | None = Field(default=None, min_length=1, max_length=2048)
    sign_in: str | None = Field(default=None, min_length=1, max_length=32)


class DiscoverBody(BaseModel):
    # AWS: the spoke role's name, the same in every member account (one template, one StackSet).
    # A Google Cloud organization has no role to look for; a project is connected when bab's
    # own identity can read it, and this field is ignored.
    role_name: str = Field(default="KoboAccess-Role", min_length=1, max_length=64, pattern=r"^[\w+=,.@-]+$")


class TopologyAgent(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    team: str = Field(min_length=1, max_length=100)
    namespace: str | None = Field(default=None, max_length=63)
    service_account: str | None = Field(default=None, max_length=253)
    # The agent runs its own code: the room does not build it. What a toolset whose
    # audience is `own-code` is held to (tools.py `mount`).
    own_code: bool = False


class TopologyRoot(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    team: str | None = Field(default=None, max_length=100)


class ReviewersBody(BaseModel):
    """Who decides in this room, as the room knows it: the people on the admin team and on the
    security team, by email."""

    admins: list[str] = Field(default_factory=list, max_length=500)
    security: list[str] = Field(default_factory=list, max_length=500)


class RulesBody(BaseModel):
    """A connection's rules, by themselves: which permissions open which of its tools
    (`tool_rules`) and which fields of which tools the carrier signs (`sign`). One given as
    null, or left out, is one the connection no longer has. `tools` is the list of tools
    its server offers (`{read, write}`): given, it replaces the list kept; given as null,
    the list is removed; left out, the list stays as it is. `write` is how write access is
    asked for on the connection (`choice` or `assistant`), on the same three terms: given,
    it is the connection's own; given as null, the connection goes back to its vendor's
    default; left out, it stays as it is."""

    # Any shape is taken here: the checks a connection's save runs answer a wrong one in a
    # sentence.
    tool_rules: Any = None
    sign: Any = None
    tools: Any = None
    write: Any = None


class TopologyBody(BaseModel):
    """What the room knows: its agents (with the pod identity that is each one) and its teams.
    The same shape `bab sync topology` reads from a file; here the room pushes it."""

    agents: list[TopologyAgent] = Field(default_factory=list, max_length=5000)
    # Omitted (None) = the pusher has no opinion on who owns the root and the
    # `owner` relation is left alone; given (even empty) = it is owned here.
    rooms: list[TopologyRoot] | None = Field(default=None, max_length=100)


# What a proxied MCP call carries each way. Nothing else of the caller's reaches the server,
# and nothing else of the server's reaches the caller.
MCP_REQUEST_HEADERS = ("content-type", "accept", "mcp-session-id", "mcp-protocol-version", "last-event-id")
MCP_RESPONSE_HEADERS = ("content-type", "mcp-session-id", "cache-control")
# The most tool names an `integration.rules` event lists for each of the two rules.
RULES_EVENT_TOOLS = 100
MCP_PATH = "/mcp"
# What is carried: any MCP server a room connects, and these vendors' own hosted servers.
MCP_CARRIED = ("mcp", "amplitude", "github", "datadog", "atlassian", "wiz")
# GitHub's server is asked to read only unless the call comes in on this lane. No other
# vendor has a lane.
MCP_WRITE_LANE = "write"
MCP_LANES = {"github": (MCP_WRITE_LANE,)}


def carried_address(vendor: str, spec: dict, minter: Minter | None) -> str:
    """Where a carried call goes. A vendor's own hosted server is at the vendor's address
    and nowhere else, whatever the connection says: Datadog's on the site its keys are for
    (`minter.config()`), Amplitude's in the connection's region, Wiz's with the connection's
    toolset as its query string, which is sent on as written. An MCP server a room
    connects is where the connection says: `url` is its whole address, called as written,
    and a connection kept before the room sent that has only `address`, which lacks its
    last `/mcp`. Empty when nothing says."""
    if vendor == "github":
        return GH_MCP_URL
    if vendor == "atlassian":
        return ATLASSIAN_MCP_URL
    if vendor == "amplitude":
        return AMPLITUDE_MCP_URLS[AmplitudeMinter.region(spec)]
    if vendor == "wiz":
        return f"{WIZ_MCP_URL}?toolset={WizMinter.toolset(spec)}"
    if vendor == "datadog":
        config = getattr(minter, "config", None)
        return DD_MCP_URL.format(site=config().site if config is not None else DD_DEFAULT_SITE)
    address = str(spec.get("url") or "").strip()
    if address:
        return address
    base = str(spec.get("address") or "").rstrip("/")
    if base:
        return base if base.endswith(MCP_PATH) else f"{base}{MCP_PATH}"
    return ""


def carried_sign_in(vendor: str, lane: str | None, credential: dict) -> dict[str, str]:
    """The headers a carried call signs in with, made from the lease's credential in the shape
    the vendor's server takes. Empty when the lease carries none."""
    if vendor == "github":
        token = str(credential.get("github_token") or "")
        read_only = {} if lane == MCP_WRITE_LANE else {"X-MCP-Readonly": "true"}
        return {"Authorization": f"Bearer {token}", **read_only} if token else {}
    if vendor == "datadog":
        # Datadog's MCP server reads these two names, underscores and all.
        api_key, app_key = str(credential.get("dd_api_key") or ""), str(credential.get("dd_app_key") or "")
        return {"DD_API_KEY": api_key, "DD_APPLICATION_KEY": app_key} if api_key and app_key else {}
    if vendor == "atlassian":
        # A user account's email and API token go together as Basic; a service account's
        # key has no email beside it and goes as a Bearer.
        email, token = str(credential.get("email") or ""), str(credential.get("token") or "")
        if not token:
            return {}
        if not email:
            return {"Authorization": f"Bearer {token}"}
        basic = base64.b64encode(f"{email}:{token}".encode()).decode()
        return {"Authorization": f"Basic {basic}"}
    if vendor == "wiz":
        # Three headers of Wiz's own, all of them or none: the client id, the client secret
        # and the tenant's data center (`WIZ_SIGN_IN_HEADERS` spells them).
        values = {header: str(credential.get(field) or "") for field, header in WIZ_SIGN_IN_HEADERS.items()}
        return values if all(values.values()) else {}
    token = str(credential.get("token") or credential.get("access_token") or "")
    return {"Authorization": f"Bearer {token}"} if token else {}


def mcp_error(request_id, said: str) -> dict:
    """The JSON-RPC answer that refuses one request, in a sentence."""
    return {"jsonrpc": "2.0", "id": request_id, "error": {"code": -32001, "message": said}}


class _SaidTwice(Exception):
    """A JSON object names one field more than once."""


def _said_once(pairs: list[tuple[str, object]]) -> dict:
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise _SaidTwice
    return fields


def _field(message: dict, name: str):
    """One field of a JSON-RPC message, by its name in any case: a server may read `Method`
    as `method`, so the carrier reads it the same way and takes one spelling a message."""
    found = [v for k, v in message.items() if k.casefold() == name]
    if len(found) > 1:
        raise _SaidTwice
    return found[0] if found else None


def named_tool(tools: dict, tool: str) -> str | None:
    """The name among `tools` that a call for `tool` goes by, or None when it is none of them."""
    # A server may read a tool's name more loosely than it lists it, so a name that differs
    # from a named tool only by case or by the space around it takes that tool's rule.
    loose = tool.strip().casefold()
    return tool if tool in tools else next((t for t in tools if t.strip().casefold() == loose), None)


def tool_is_open(rules: dict, tool: str, held: list[str]) -> bool:
    """Whether a connection's `tool_rules` open `tool` to an agent that holds `held`. A tool
    the rules name (`tools`) takes any one of the permissions listed for it, and an empty
    list is nobody. Every other tool takes any one of `default`, and none listed is nobody."""
    tools = rules.get("tools")
    tools = tools if isinstance(tools, dict) else {}
    known = named_tool(tools, tool)
    named = tools[known] if known is not None else rules.get("default")
    return isinstance(named, list) and any(p in held for p in named if isinstance(p, str))


# The one name a signature is written with: an agent's, as the room spells it.
SIGNS_AS = re.compile(r"[a-z0-9][a-z0-9-]{0,62}")
# The most text one `sign` rule carries.
SIGN_TEXT_MAX = 4000


def sign_call(params: dict, fields: dict, agent: str, tool: str, integration: str) -> str | None:
    """Signs one `tools/call` in place by a connection's `sign` rules for its tool, or says
    in a sentence why it cannot be signed. A `before` rule opens the field with its text,
    `{agent}` filled in with the agent's name, then the field's own text, trimmed; with
    `once`, a field that already opens with that text is left alone; a field with no text
    becomes the opening text alone. A `value` rule sets the field, whatever was sent."""
    if not SIGNS_AS.fullmatch(agent):
        return f"{agent[:64]!r} is not a name {integration} can sign {tool[:64]} with"
    arguments = _field(params, "arguments")
    if arguments is None:
        arguments = params["arguments"] = {}
    elif not isinstance(arguments, dict):
        return f"{agent}'s call to {tool[:64]} on {integration} cannot be signed: its arguments are not an object"
    for name, rule in fields.items():
        # An argument is read by its name in any case, as a message's own fields are, and is
        # written back under the spelling it came with.
        spelled = [k for k in arguments if k.casefold() == name.casefold()]
        if len(spelled) > 1:
            raise _SaidTwice
        key = spelled[0] if spelled else name
        if "value" in rule:
            arguments[key] = rule["value"]
            continue
        # Plain replacement: the text is the room's own words, braces and all.
        opening, own = rule["before"].replace("{agent}", agent), arguments.get(key)
        if own is None or (isinstance(own, str) and not own.strip()):
            arguments[key] = opening.rstrip()
        elif not isinstance(own, str):
            return f"{agent}'s call to {tool[:64]} on {integration} cannot be signed: {name[:64]} is not text"
        elif not (rule.get("once") is True and own.startswith(opening)):
            arguments[key] = opening + own.strip()
    return None


def _closed_to_all(rules: dict | None, tool: str) -> bool:
    """Whether a connection's `tool_rules` name `tool` for nobody: an empty list."""
    tools = rules.get("tools") if isinstance(rules, dict) else None
    known = named_tool(tools, tool) if isinstance(tools, dict) else None
    return known is not None and tools[known] == []


def refused_calls(content: bytes, rules: dict | None, held: list[str], agent: str, integration: str,
                  sign: dict | None = None, ruled: bool = True,
                  never: Callable[[str], bool] | None = None, scoped: carried.Held | None = None,
                  opened: list | None = None) -> tuple[dict | list | None, bytes]:
    """What the carrier answers in the server's place, or None, and the body that goes on.
    `rules` is the connection's `tool_rules`; None is a connection that must have
    them and has none yet, which opens no tool. Only `tools/call` is held to the rules:
    every other method goes on. A body that is not JSON is answered here. A batch goes on whole
    or not at all: one call in it that is not open refuses every request in it.
    `sign` is the connection's `sign`: a call the rules open, for a tool `sign` names, is
    signed (`sign_call`), and one that cannot be signed is refused the same way. The body
    that goes on is the one that came, byte for byte, unless a call in it was signed: then
    it is the signed one, written as JSON again. `ruled` False is a connection that signs
    and has no rules: every tool is open on it. `never` is the vendor's own word on a tool
    (a minter's `never_open`): one it names is open to nobody, whatever the rules say and
    whatever the agent holds, and is asked before the rules are.
    `scoped` is what the agent holds of the vendor's write shapes on the connection, as the
    ledger has it for this call (bab/carried.py `Held`). `held` never holds a shape, so no
    rule opens a tool to one. A call the agent's whole permissions do not open is asked of
    the scopes: it goes on when its tool is one a shape opens and its arguments fit a
    scope in force, and is answered here with what is approved when they do not. On a
    connection with no rules, a tool a shape names is open only to a permission the shape
    says opens it whole, or to a scope; and a tool no shape names is not sent on for an
    agent that holds changes alone, on a lane that writes, unless the connection lists it
    as reading only (`carried.Held.closed`). An agent that holds a permission whole is
    carried there as it always was. A tool the rules name for nobody stays closed, and
    so does every tool of a connection that must have rules and has none. A call is held
    to its scope again once it is signed. A call made under a scope whose credential is
    made for that scope is sent by itself: a body that holds it and another `tools/call`
    is refused whole. `opened` is given what each `tools/call` that names a tool goes on
    under, in the order `carried_calls` reads them: the grant, or None for a call no
    scope opened. It says something only of a body that goes on."""
    unread = mcp_error(None, f"this call to {integration} cannot be read against its tool rules")
    try:
        said = json.loads(content, object_pairs_hook=_said_once)
    except (_SaidTwice, RecursionError, ValueError):
        # A POST to an MCP server is JSON. One the carrier cannot read is not sent on.
        return unread, content
    asked: list[tuple[object, str | None]] = []  # each request's id, and why it is refused if it is
    signed = False
    calls, alone = 0, None  # the tool calls in the body, and one of them that is sent by itself
    try:
        for message in said if isinstance(said, list) else [said]:
            method = _field(message, "method") if isinstance(message, dict) else None
            if method is None:
                continue  # an answer to the server, or nothing a server takes as a request
            why = None
            if method == "tools/call":
                calls += 1
                params = _field(message, "params")
                tool = _field(params, "name") if isinstance(params, dict) else None
                named = isinstance(tool, str) and bool(tool)
                under = None
                if named and never is not None and never(tool):
                    why = f"{tool[:64]} on {integration} is open to no agent"
                else:
                    gates = scoped.gates(tool) if scoped is not None and named else []
                    if not ruled:
                        whole = not gates or scoped.whole(gates)  # nothing else holds the call
                        if whole and not gates and scoped is not None and named and scoped.closed(tool):
                            # A tool no change names, asked for by an agent that holds changes
                            # alone, on a lane that writes: not sent on unless the connection
                            # lists it as reading only.
                            whole = False
                    elif not named:
                        whole, why = False, f"{agent} named no tool to call on {integration}"
                    elif rules is None:
                        whole, why = False, f"{integration} has no tool rules yet, so {agent} may not call {tool[:64]} on it"
                    else:
                        whole = tool_is_open(rules, tool, held)
                    if why is None and not whole:
                        why = f"{agent} may not call {tool[:64]} on {integration}"
                        if scoped is not None and not _closed_to_all(rules, tool):
                            verdict = scoped.decide(tool, _field(params, "arguments"))
                            under, why = (None, verdict) if isinstance(verdict, str) else (verdict, None)
                fields = sign.get(named_tool(sign, tool)) if sign and named and why is None else None
                if fields:
                    why = sign_call(params, fields, agent, tool, integration)
                    signed = True
                    if why is None and under is not None:
                        # What goes on is the signed call: it is held to its scope as it leaves.
                        again = scoped.decide(tool, _field(params, "arguments"))
                        why = again if isinstance(again, str) else None
                if why is None and under is not None and under.narrow:
                    alone = tool
                if opened is not None and named and tool.strip():
                    opened.append(under if why is None else None)
            request_id = _field(message, "id")
            usable = isinstance(request_id, (str, int, float)) and not isinstance(request_id, bool)
            asked.append((request_id if usable else None, why))
    except (_SaidTwice, carried.Twice):
        return unread, content
    if alone is not None and calls > 1 and not any(why for _, why in asked):
        apart = (f"{alone[:64]} on {integration} is called under an approved change, in a request of its own: send "
                 "it apart from other tool calls")
        asked = [(request_id, apart) for request_id, _ in asked]
    first = next((why for _, why in asked if why), None)
    if first is None:
        try:
            # Written again it is JSON a server reads, or it is not sent: a number JSON has
            # no way to write stops here.
            return None, json.dumps(said, allow_nan=False).encode() if signed else content
        except (RecursionError, ValueError):
            return unread, content
    errors = [mcp_error(request_id, why or first) for request_id, why in asked if request_id is not None]
    if not errors:
        return mcp_error(None, first), content  # nothing in it has an id to answer under
    return (errors if isinstance(said, list) else errors[0]), content


# The most of a tool's name the record keeps.
TOOL_NAME_MAX = 128
# The most tools a connection lists under each of `spec.tools.read` and `spec.tools.write`.
TOOLS_LISTED_MAX = 2000
# The most of a carried answer the carrier keeps a copy of to read how a call ended. An
# answer that says a call failed is short; a longer one is passed on and not read.
ANSWER_READ_MAX = 64 * 1024


def _answers_under(request_id) -> bool:
    return isinstance(request_id, (str, int, float)) and not isinstance(request_id, bool)


def carried_calls(content: bytes) -> list[tuple[object, str]]:
    """The `tools/call` requests in a carried body, for the record: each one's id (None when
    it has none an answer could come back under) and the tool it names, as it was named.
    Read the way `refused_calls` reads the body, a field by its name in any case. Nothing
    else of a call is read: never an argument. A body that is not JSON, or a call that names
    no tool, is no call here."""
    try:
        said = json.loads(content, object_pairs_hook=_said_once)
        calls = []
        for message in said if isinstance(said, list) else [said]:
            if not isinstance(message, dict) or _field(message, "method") != "tools/call":
                continue
            params = _field(message, "params")
            tool = _field(params, "name") if isinstance(params, dict) else None
            if isinstance(tool, str) and tool.strip():
                request_id = _field(message, "id")
                calls.append((request_id if _answers_under(request_id) else None, tool.strip()[:TOOL_NAME_MAX]))
        return calls
    except (_SaidTwice, RecursionError, ValueError):
        return []


def _answered(kind: str, copy: bytes) -> list:
    """The JSON-RPC messages in the copy of an answer: one JSON document, or the `data` of
    each event of a stream that ended inside the copy. Anything else is no message."""
    if kind.startswith("application/json"):
        documents = [copy]
    elif kind.startswith("text/event-stream"):
        events = copy.replace(b"\r\n", b"\n").replace(b"\r", b"\n").split(b"\n\n")
        documents = [b"\n".join(line[5:] for line in event.split(b"\n") if line.startswith(b"data:")) for event in events]
    else:
        return []
    messages: list = []
    for document in documents:
        if not document.strip():
            continue
        try:
            said = json.loads(document)
        except (RecursionError, ValueError):
            continue
        messages.extend(said if isinstance(said, list) else [said])
    return [m for m in messages if isinstance(m, dict)]


def carried_outcomes(calls: list[tuple[object, str]], status: int, kind: str, copy: bytes | None) -> list[str]:
    """How each carried call ended, in the order of `calls`: `ok` or `error`. The server's
    HTTP status settles it when it is not a 2xx: `error`. On a 2xx the answer to a call is
    the JSON-RPC message under the call's id, and it is `error` when that message is an
    error object or a result whose `isError` is true.
    The answer is never held back to be read. The carrier passes every byte on as it
    comes and keeps a copy of the first `ANSWER_READ_MAX` bytes; `copy` is that copy when
    the whole answer fitted in it, and None when it did not. So what is read is a JSON
    answer, or a stream (`text/event-stream`) that ended, no longer than that. A longer
    answer, one cut short, one in another form, or one with no message under the call's
    id cannot be known without holding it, and is `ok` on a 2xx."""
    if not 200 <= status < 300:
        return ["error"] * len(calls)
    answers: dict = {}
    for message in _answered(kind.strip().lower(), copy) if copy else []:
        if "result" not in message and "error" not in message:
            continue  # a request or a notification the server sent along the way
        request_id = message.get("id")
        answers.setdefault(request_id if _answers_under(request_id) else None, message)
    outcomes = []
    for request_id, _ in calls:
        answer = answers.get(request_id, answers.get(None))
        result = answer.get("result") if answer is not None else None
        failed = answer is not None and ("error" in answer or (isinstance(result, dict) and result.get("isError") is True))
        outcomes.append("error" if failed else "ok")
    return outcomes


def create_app(store: Store, cat: Catalogue, ledger: Ledger, agent_verifier, console: ConsoleAuth,
               minters: dict[str, Minter], settings: Settings, proxy_verifier=None, toolsets=()) -> FastAPI:
    from importlib.metadata import version as _v

    app = FastAPI(title="bab", version=_v("tenish-bab"))
    door = Door(store, cat)

    @app.exception_handler(RequestValidationError)
    async def invalid_body(_, exc: RequestValidationError):
        """What was wrong with a request and where, never what was sent: a body that is refused
        may carry a credential, and the stock answer hands the whole body back."""
        return JSONResponse(status_code=422, content={"detail": [
            {"type": e.get("type"), "loc": list(e.get("loc") or ()), "msg": e.get("msg")} for e in exc.errors()]})

    # ---- callers -----------------------------------------------------------

    def agent_caller(authorization: str = Header(default="")) -> Caller:
        scheme, _, token = authorization.partition(" ")
        if scheme.lower() != "bearer" or not token:
            raise HTTPException(401, "an agent proves itself with its service account token")
        try:
            caller = agent_verifier.verify(token)
        except IdentityError as exc:
            raise HTTPException(401, str(exc)) from exc
        # The token names a service account; the room's topology says which agent that is.
        with ledger.session() as s:
            agent = ledger.resolve_agent(s, caller.name, caller.namespace)
        if agent is None:
            raise HTTPException(401, f"{caller.namespace}/{caller.name} is not an agent this room knows")
        return Caller(caller.kind, agent, actor=caller.actor, namespace=caller.namespace)

    def console_caller(x_bab_console_token: str = Header(default=""),
                       x_bab_actor: str = Header(default="")) -> Caller:
        try:
            return console.verify(x_bab_console_token, x_bab_actor)
        except IdentityError as exc:
            raise HTTPException(401, str(exc)) from exc

    def gateway_caller(authorization: str = Header(default="")) -> Caller:
        """The tool gateway, by its own pod identity: the same TokenReview path an agent takes,
        then the service account must be the one Settings names. Nothing else is admitted."""
        scheme, _, token = authorization.partition(" ")
        if scheme.lower() != "bearer" or not token:
            raise HTTPException(401, "the gateway proves itself with its service account token")
        if not settings.gateway_service_account:
            raise HTTPException(501, "no tool gateway is configured to lease for agents (BAB_GATEWAY_SERVICE_ACCOUNT)")
        try:
            caller = agent_verifier.verify(token)
        except IdentityError as exc:
            raise HTTPException(401, str(exc)) from exc
        if f"{caller.namespace}/{caller.name}" != settings.gateway_service_account:
            raise HTTPException(403, f"{caller.namespace}/{caller.name} is not the tool gateway")
        return Caller("gateway", caller.name, namespace=caller.namespace)

    Console = Annotated[Caller, Depends(console_caller)]
    Agent = Annotated[Caller, Depends(agent_caller)]
    Gateway = Annotated[Caller, Depends(gateway_caller)]

    # A credential still good for the same agent, integration and permissions: handed back
    # instead of minted again, so a runtime may ask on every call (and a revoke bites on
    # the next one, since the grant is checked before this cache is consulted) without a
    # new vendor session each time. Memory only; a restart simply mints afresh.
    live: dict[tuple, tuple[int, dict, float, str]] = {}
    LIVE_MARGIN_S = 120
    checking: set[int] = set()  # leases cached but not yet past their second check: never a cache hit
    # How often a lease also checks every kept key against the ledger (`settle_kept`).
    SETTLE_EVERY_S = 300
    settled = {"at": 0.0}
    settling = threading.Lock()
    # How often a tool call that is put on record also deletes the ones kept long enough.
    PRUNE_EVERY_S = 3600
    pruned = {"at": 0.0}
    pruning = threading.Lock()

    def is_member(actor: str, team: str) -> bool:
        try:
            return store.check(f"user:{actor}", "member", settings.team(team))
        except StoreError as exc:
            raise HTTPException(503, f"the store cannot answer: {exc}") from exc

    def reviewer(caller: Caller) -> dict[str, bool]:
        admin = is_member(caller.actor, settings.admin_team)
        security = is_member(caller.actor, settings.security_team)
        if not (admin or security):
            raise HTTPException(403, f"{caller.actor} is not on the admin or security team")
        return {"admin": admin, "security": security}

    def is_reviewer(caller: Caller) -> bool:
        return is_member(caller.actor, settings.admin_team) or is_member(caller.actor, settings.security_team)

    def asked_levels(s, integration: str) -> list[Request]:
        """Level requests still waiting on an integration: what a reviewer may be about to allow."""
        return list(s.scalars(select(Request).where(Request.integration == integration, Request.kind != "repositories",
                                                    Request.status == "pending").order_by(Request.id)))

    def levels_on(s, integration: str) -> list[str]:
        """The levels a repository added to this set would be reached with: the ones held on it
        and the ones asked for, since a reviewer may allow both in one sitting."""
        return sorted({g.permission for g in ledger.active_grants_on(s, integration)}
                      | {p for r in asked_levels(s, integration) for p in r.permissions})

    def every_repository(spec: dict | None) -> bool:
        return (spec or {}).get(ALL_REPOSITORIES) is True

    def with_set(spec: dict | None, pick: dict) -> dict:
        """`spec` with its repository set replaced by `pick`: a list, or every repository."""
        return {**{k: v for k, v in (spec or {}).items() if k not in ("repositories", ALL_REPOSITORIES)}, **pick}

    def write_or_422(spec: dict) -> None:
        """A connection's `write`, when it says one: how write access is asked for there,
        one of `WRITE_WAYS`, or null for the vendor's default. The sentence repeats nothing
        that was typed."""
        if spec.get("write") is not None and spec["write"] not in WRITE_WAYS:
            raise HTTPException(422, "write is choice or assistant, or null for the vendor's default: choice offers "
                                     "the vendor's whole write permissions to pick from, assistant has write asked "
                                     "for one change at a time")

    def write_set(spec: dict | None) -> str | None:
        """What a connection itself says of how write is asked for there, or None when it
        leaves that to its vendor."""
        said = (spec or {}).get("write")
        return said if said in WRITE_WAYS else None

    def write_on(vendor: str, spec: dict | None, parent_spec: dict | None = None) -> str:
        """How write is asked for on a connection, `choice` or `assistant`: what it says
        itself, else what the connection it hangs under says (an account under its
        organization, an agent's repository set under its connection), else its vendor's
        default; and `choice` whatever is said for a vendor with no change to ask for
        (`Catalogue.write_of`, the one place that is decided)."""
        return cat.write_of(vendor, write_set(spec), write_set(parent_spec))

    def write_of_row(s, row: Integration) -> str:
        parent = s.get(Integration, row.parent) if row.parent else None
        return write_on(row.vendor, row.spec, parent.spec if parent is not None else None)

    def as_a_change(integration: str, vendor: str, names: list[str]) -> str:
        """The sentence a request for a whole write permission is refused with on a
        connection where write is asked for one change at a time: it names the changes
        that can be asked for there, and where they are listed."""
        changes = [a.label or a.name for a in cat.shapes_for(vendor)]
        changes = changes[0] if len(changes) == 1 else f"{', '.join(changes[:-1])} or {changes[-1]}"
        whole = shapes._and([getattr(cat.action(n), "label", "") or n for n in names])
        return (f"{whole} {'is' if len(names) == 1 else 'are'} not granted whole on {integration}: write there is "
                f"asked for as a change, one scope at a time. Ask for {changes} with scope; "
                f"GET /integrations/{integration}/shapes says what each one names, and POST /requests/check what a "
                "scope would open before it is filed")

    def beyond_read(names) -> list[str]:
        """Of these permissions, the ones that are more than Read: none may reach every repository."""
        return sorted({p for p in names if cat.action(p) is None or cat.action(p).tier != "read"})

    def read_alone_or_409(s, integration: str, levels: list[str] | None = None) -> None:
        """Every repository is for Read alone: a set that holds or is asked for more stays named."""
        over = beyond_read(levels_on(s, integration) if levels is None else levels)
        if over:
            raise HTTPException(409, f"{EVERY} is for Read alone, and this set holds or is asked for "
                                     f"{', '.join(over)}: take that back first, or keep a picked set")

    def repository_set_or_403(s, integration: str, body: IntegrationBody, caller: Caller) -> tuple[dict, bool]:
        """The one integration a caller who is no reviewer may write: an agent's repository set
        under a service connection (github-<agent> under github), and of it the set alone:
        named repositories, or every repository the connection can see (`all_repositories`),
        which is for Read alone. Picking grants nothing: a level on the set is still a
        reviewer's decision, made looking at the set. So the set must name repositories or say
        every one (an empty list is the whole connection by accident, not by choice), and once
        it carries a grant, or a level request a reviewer has yet to decide, what widens it (a
        repository added, or every repository) is what no reviewer looked at: that waits for
        one (`ask_for_repositories`) instead of landing. Narrowing needs nobody, so every
        repository back to a named set lands. Returns the set asked for, as a spec fragment
        (names trimmed, each once), and whether it waits. A new set's ceiling is not held to
        the connection's: that one bounds a grant on the whole connection, and a level on a set
        is asked for and decided like any other."""
        no = f"{caller.actor} is not on the admin or security team"
        parent = s.get(Integration, body.parent) if body.parent else None
        every = every_repository(body.spec)
        repos = body.spec.get("repositories")
        # A name is what is left after the owner (the minter drops it): "acme/" names nothing.
        named = isinstance(repos, list) and bool(repos) and all(
            isinstance(r, str) and r.strip().rsplit("/", 1)[-1] for r in repos)
        if (body.vendor not in REPOSITORY_SET_VENDORS or parent is None or parent.vendor != body.vendor
                or parent.kind != "connection" or not (named or every)):
            raise HTTPException(403, no)
        # Locked: two picks, or a pick and an approval, decide one after the other.
        row = s.get(Integration, integration, with_for_update=True)
        if row is not None and (row.parent != body.parent or row.vendor != body.vendor):
            raise HTTPException(403, no)
        # A set is watched when a level is held on it or asked for: what widens it waits for a reviewer.
        levels = levels_on(s, integration) if row is not None else []
        watched = bool(levels)
        if every:
            read_alone_or_409(s, integration, levels)
            return {ALL_REPOSITORIES: True}, watched and not every_repository(row.spec)
        wanted = list(dict.fromkeys(r.strip() for r in repos))
        if row is None or every_repository(row.spec):
            return {"repositories": wanted}, False
        before = set((row.spec or {}).get("repositories") or [])
        return {"repositories": wanted}, bool(before and watched and set(wanted) - before)

    def ask_for_repositories(s, row: Integration, pick: dict, caller: Caller, now: datetime) -> tuple[Request, bool]:
        """An owner's pick that widens a set already carrying grants. What the pick drops leaves
        the set now (narrowing needs nobody); what it adds, or every repository, waits as one
        request of kind `repositories` that a reviewer decides, a later pick replacing it. A
        pick that keeps nothing of the set is not applied in part (it would empty the set,
        which means the whole connection): the request then carries what to remove as well.
        Returns the request and whether the set narrowed."""
        before = list((row.spec or {}).get("repositories") or [])
        if every_repository(pick):
            added, narrowed = [], False
            proposal: dict = {"all": True, "added": [], "removed": []}
        else:
            wanted = pick["repositories"]
            added = sorted(set(wanted) - set(before))
            kept = [r for r in before if r in wanted]
            narrowed = bool(kept) and len(kept) != len(before)
            if narrowed:
                row.spec, row.updated_at = with_set(row.spec, {"repositories": kept}), now
            proposal = {"added": added, "removed": [] if kept else sorted(before)}
        # The levels the new repositories would be reached with: what a reviewer is saying yes to.
        # Read again whenever the request is shown (`request_summary`), frozen when it is decided.
        holders = [g.agent for g in ledger.active_grants_on(s, row.id)] + [r.agent for r in asked_levels(s, row.id)]
        levels = levels_on(s, row.id)
        req = s.scalar(select(Request).where(Request.integration == row.id, Request.kind == "repositories",
                                             Request.status == "pending"))
        if req is None:
            req = Request(integration=row.id, kind="repositories", created_at=now)
            s.add(req)
        req.agent, req.permissions = min(holders), levels
        req.requested_by, req.proposal = caller.actor, proposal
        ledger.event(s, now, "request.created", caller.actor, agent=req.agent, integration=row.id,
                     repositories=len(added), every=bool(proposal.get("all")))
        return req, narrowed

    def withdraw_repositories(s, integration: str, actor: str, now: datetime) -> None:
        """The set was written whole: a pick still waiting on it is moot."""
        for req in s.scalars(select(Request).where(Request.integration == integration, Request.kind == "repositories",
                                                   Request.status == "pending")):
            req.permissions = levels_on(s, integration)
            req.status, req.decided_at, req.decided_by = "withdrawn", now, actor
            req.reason = "the set was saved again before this was decided"

    def withdraw_all(s, integration: str, actor: str, now: datetime) -> int:
        """The integration is gone: nothing asked of it can be decided, and a row that later takes
        its name is not the one these were asked of. Returns how many were taken back."""
        waiting = list(s.scalars(select(Request).where(Request.integration == integration, Request.status == "pending")))
        for req in waiting:
            req.status, req.decided_at, req.decided_by = "withdrawn", now, actor
            req.reason = "the integration was disconnected before this was decided"
        return len(waiting)

    def disconnect(s, row: Integration, actor: str, now: datetime) -> tuple[int, int]:
        """Take one integration out of the ledger: every active grant on it revoked, every request
        still waiting on it withdrawn, the row deleted. The tuples naming it are the caller's to
        delete from the store. Every key a minter kept there goes, whether or not its agent
        still holds a grant: one whose delete was refused earlier would otherwise outlive the
        connection that could delete it. Returns how many grants and requests that was."""
        revoked, holders = 0, set()
        for g in ledger.active_grants_on(s, row.id):
            g.revoked_at, g.revoked_by = now, actor
            revoked += 1
            holders.add(g.agent)
        for agent in sorted(holders | {agent for _, agent, integration in kept_keys() if integration == row.id}):
            drop_standing(agent, row.id, row.vendor)
        withdrawn = withdraw_all(s, row.id, actor, now)
        s.delete(row)
        return revoked, withdrawn

    def keep_credential(integration: str, body: IntegrationBody) -> bool:
        """Hand a connect's credential to its vendor's minter to keep. Refused whole when it is
        not what the vendor takes (422), when bab has no store to keep it in (409: the
        sentence says what is missing, and nothing is saved), or when the store refuses (502)."""
        if body.credential is None:
            return False
        keep = minters[body.vendor].keep
        # A minter whose credential depends on the connection's settings is handed them too.
        settings_too = {"spec": body.spec} if "spec" in inspect.signature(keep).parameters else {}
        try:
            keep(integration, body.credential, **settings_too)
        except BadCredential as exc:
            raise HTTPException(422, str(exc)) from exc
        except NotConfigured as exc:
            raise HTTPException(409, str(exc)) from exc
        except MintError as exc:
            raise HTTPException(502, str(exc)) from exc
        return True

    def room_default_or_403(s, body: DecideBody, caller: Caller) -> None:
        """The one decision a caller who is no reviewer may make: the room allowing its own
        default. The room asks for it as itself (`Settings.room_actor`) when an agent is born,
        and nobody is there to click yes, so it may approve exactly what it asked for and only
        where the catalogue says a default is safe: every permission in the request is marked
        `room_default`, and the request is on that agent's own repository set (a child of a service
        connection that names its repositories), never on the connection itself. Anything else
        in the batch refuses the whole batch with the sentence every non-reviewer gets: a
        denial, a request a person raised, one already decided, a pick of repositories, a level
        the catalogue does not mark, a set that names nothing, another agent's set."""
        no = HTTPException(403, f"{caller.actor} is not on the admin or security team")
        if caller.actor != settings.room_actor or body.verdict != "approve":
            raise no
        for rid in body.ids:
            req = s.get(Request, rid)
            if (req is None or req.status != "pending" or req.kind in ("repositories", "scoped")
                    or req.requested_by != settings.room_actor or not req.permissions):
                raise no
            if not all(cat.action(p) and cat.action(p).room_default for p in req.permissions):
                raise no
            row = s.get(Integration, req.integration)
            parent = s.get(Integration, row.parent) if row is not None and row.parent else None
            if (parent is None or row.vendor not in REPOSITORY_SET_VENDORS or parent.vendor != row.vendor
                    or parent.kind != "connection" or not (row.spec or {}).get("repositories")):
                raise no
            # The agent's OWN set: `<connection>-<agent>`, never another agent's.
            if row.id != f"{row.parent}-{req.agent}":
                raise no

    def apply_repositories(s, req: Request, who: dict[str, bool], actor: str, now: datetime) -> set[str]:
        """Approve a `repositories` request: the set takes what was asked. The reviewer is saying
        yes to every level held on the set reaching the new repositories, so the destroy tier
        takes the security team here as it does on a grant, and every repository is refused
        while the set holds or is asked for more than Read. Returns the agents holding grants
        on the set, whose credential in hand no longer matches it."""
        row = s.get(Integration, req.integration, with_for_update=True)
        change = req.proposal or {}
        every = change.get("all") is True
        added, removed = list(change.get("added") or []), list(change.get("removed") or [])
        held = ledger.active_grants_on(s, req.integration) if row is not None else []
        why = None
        if row is None:
            why = "the repository set is gone"
        elif not who["security"] and any(cat.action(g.permission) and cat.action(g.permission).tier == "destroy" for g in held):
            why = "the destroy tier needs the security team"
        elif every and beyond_read(levels_on(s, req.integration)):
            why = f"{EVERY} is for Read alone, and the set holds or is asked for more"
        if why:
            req.status, req.outcome = "refused", {r: f"refused: {why}" for r in ([EVERY] if every else added)}
            return set()
        req.permissions = sorted({g.permission for g in held})  # what the yes was said to
        if every:
            row.spec, row.updated_at = with_set(row.spec, {ALL_REPOSITORIES: True}), now
            req.status, req.outcome = "approved", {EVERY: "added"}
            return {g.agent for g in held}
        before = set((row.spec or {}).get("repositories") or [])
        row.spec, row.updated_at = with_set(row.spec, {"repositories": sorted((before - set(removed)) | set(added))}), now
        req.status, req.outcome = "approved", {**{r: "removed" for r in removed}, **{r: "added" for r in added}}
        return {g.agent for g in held}

    # ---- helpers -----------------------------------------------------------

    def obj(integration: str) -> str:
        return f"integration:{integration}"

    def catch_up_ceilings(s, now: datetime, actor: str | None) -> dict[str, list[str]]:
        """A ceiling follows the catalogue. A connection's ceiling is written when it is
        made, from the catalogue of that day, so a permission a later release adds was above
        every older connection: requested, approved, and refused with "holds no ceiling".
        Each row with a ceiling gains the vendor's permissions it lacks in the tiers it
        already carries (a read-only connection gains new read permissions and never one
        that changes things, but for the vendor's write shapes, which every connection with a
        ceiling takes: one is granted only for a scope a reviewer approved), and every team the
        store knows gets the same ceiling tuple connect would have written. A row with an empty ceiling (a parent that only holds
        accounts, a connection for models alone) stays empty. Returns what each row gained."""
        gained: dict[str, list[str]] = {}
        for row in s.scalars(select(Integration)):
            # A shape says nothing of the tiers a connection was saved with: it rides with any
            # ceiling, so it is not what brings the rest of its tier in.
            carried = {cat.action(n).tier for n in row.ceiling
                       if cat.action(n) is not None and cat.action(n).shape is None}
            # A write shape is an extra layer on whatever is held, and its reviewer is the
            # control: every connection that grants anything takes its vendor's shapes.
            new = [a.name for a in cat.for_vendor(row.vendor)
                   if (a.tier in carried or (a.shape is not None and row.ceiling)) and a.name not in row.ceiling]
            if new:
                gained[row.id] = new
        if not gained:
            return gained
        teams = sorted({t.user for t in store.read_all() if t.relation == "team"})
        store.write([Tuple(team, f"ceiling_{name}", obj(i)) for i, names in gained.items() for team in teams for name in names])
        for row in s.scalars(select(Integration)):
            if row.id in gained:
                row.ceiling = [*row.ceiling, *gained[row.id]]  # a new list, so the JSON column is seen to change
                ledger.event(s, now, "integration.ceiling_caught_up", actor, integration=row.id, added=gained[row.id])
        log.info("ceilings caught up with the catalogue: %s", {i: len(n) for i, n in gained.items()})
        return gained

    def integration_or_404(s, integration: str) -> Integration:
        row = s.get(Integration, integration)
        if row is None:
            raise HTTPException(404, f"no integration {integration!r}")
        return row

    def permissions_or_422(names: list[str], vendor: str | None = None) -> list:
        acts = []
        for n in dict.fromkeys(names):
            a = cat.action(n)
            if a is None:
                raise HTTPException(422, f"{n!r} is not a permission in the catalogue")
            if vendor and a.vendor and a.vendor != vendor:
                raise HTTPException(422, f"{n!r} belongs to {a.vendor}, not {vendor}")
            acts.append(a)
        return acts

    def tool_rules_or_422(spec: dict, vendor: str) -> None:
        """A connection's `tool_rules`, when it has them: `default` is a list of permissions,
        `tools` names a list of permissions for each tool, and every permission is one the
        catalogue has for the connection's vendor. The carrier reads them (`refused_calls`)."""
        if "tool_rules" not in spec:
            return
        rules = spec["tool_rules"]
        if not isinstance(rules, dict) or set(rules) - {"default", "tools"}:
            raise HTTPException(422, "tool_rules is an object with default and tools and nothing else")
        tools = rules.get("tools", {})
        if not isinstance(tools, dict):
            raise HTTPException(422, "tool_rules.tools names a list of permissions for each tool")
        known = {a.name for a in cat.for_vendor(vendor)}
        for where, names in (("default", rules.get("default", [])), *((f"tools.{t[:64]}", ns) for t, ns in tools.items())):
            if not isinstance(names, list) or not all(isinstance(n, str) for n in names):
                raise HTTPException(422, f"tool_rules.{where} is a list of permissions")
            for n in names:
                if n not in known:
                    raise HTTPException(422, f"{n[:64]!r} in tool_rules.{where} is not a permission the catalogue has for {vendor}")

    def tools_or_422(spec: dict) -> None:
        """A connection's `tools`, when it has them: the tools its server offers, as the
        room read them when it connected it. `read` and `write` are each a list of tools, a
        tool its name or `{name, description}`. `write` is what a change that names its
        tools is picked from (bab/carried.py `connection_values`)."""
        if "tools" not in spec:
            return
        tools = spec["tools"]
        if not isinstance(tools, dict) or set(tools) - {"read", "write"}:
            raise HTTPException(422, "tools is an object with read and write and nothing else")
        for kind, listed in tools.items():
            if not isinstance(listed, list) or len(listed) > TOOLS_LISTED_MAX:
                raise HTTPException(422, f"tools.{kind} is a list of at most {TOOLS_LISTED_MAX} tools")
            for tool in listed:
                name = tool.get("name") if isinstance(tool, dict) else tool
                if not isinstance(name, str) or not name.strip() or len(name) > TOOL_NAME_MAX \
                        or (isinstance(tool, dict) and (set(tool) - {"name", "description"}
                                                        or not isinstance(tool.get("description", ""), str))):
                    raise HTTPException(422, f"tools.{kind} names each tool as text of at most {TOOL_NAME_MAX} "
                                             "characters, or as name and description")

    def sign_or_422(spec: dict) -> None:
        """A connection's `sign`, when it has one: for each tool, for each field, one rule.
        A rule is `before` (text, with `once` true or false if wanted) or `value` (text), and
        nothing else. The carrier reads them (`sign_call`), a tool by its name whatever its
        case or the space around it and a field by its name whatever its case, so each is
        named once read that way."""
        if "sign" not in spec:
            return
        sign = spec["sign"]
        if not isinstance(sign, dict):
            raise HTTPException(422, "sign is an object that names, for each tool, the fields to sign")

        def named_once(names: list[str], what: str, where: str) -> None:
            if not all(names):
                raise HTTPException(422, f"{where} names a {what} with no name")
            if len(set(names)) != len(names):
                raise HTTPException(422, f"{where} names a {what} twice")

        named_once([t.strip().casefold() for t in sign], "tool", "sign")
        for tool, fields in sign.items():
            at = f"sign.{tool[:64]}"
            if not isinstance(fields, dict):
                raise HTTPException(422, f"{at} names a rule for each field to sign")
            named_once([n.casefold() for n in fields], "field", at)
            for name, rule in fields.items():
                at = f"sign.{tool[:64]}.{name[:64]}"
                if not isinstance(rule, dict) or set(rule) not in ({"before"}, {"before", "once"}, {"value"}):
                    raise HTTPException(422, f"{at} is before, with once if wanted, or value, and nothing else")
                text = rule.get("before", rule.get("value"))
                if not isinstance(text, str) or len(text) > SIGN_TEXT_MAX:
                    raise HTTPException(422, f"{at} takes text of at most {SIGN_TEXT_MAX} characters")
                if not isinstance(rule.get("once", False), bool):
                    raise HTTPException(422, f"{at}.once is true or false")

    def scoped_summary(permission: str, doc: dict, expires_at: str | None) -> dict:
        """What a listing says of a scoped request or grant besides: the scope, the line a
        reviewer reads, the exact things it opens, what it does not, what is flagged as
        wider than it needs to be, and how long it lasts."""
        return {"shape": permission, "scope": doc, **shapes.shown(cat.action(permission), doc),
                "flags": list(doc.get("flags") or []), "days": doc.get("days"),
                "term": shapes.term(doc.get("days"), expires_at),
                # A custom change says so on its own row, whichever family holds it, so a
                # page can label it without asking what shapes there are.
                **({"custom": True} if is_custom(permission) else {})}

    def is_custom(permission: str) -> bool:
        """Whether a permission is a custom change: a shape whose family marks it as one."""
        action = cat.action(permission)
        if action is None or action.shape is None:
            return False
        return bool(getattr(shapes.family_of(action.shape), "marks", lambda _action: {})(action).get("custom"))

    def grant_summary(g: GrantRow, s=None) -> dict:
        """A grant as a listing shows it. A scoped one (`s` is the session it was read in)
        says its scope and who asked for it and why, from its request."""
        out = {"id": g.id, "agent": g.agent, "integration": g.integration, "permission": g.permission,
               "tier": (cat.action(g.permission).tier if cat.action(g.permission) else None),
               "gated": g.gated, "expires_at": g.expires_at, "granted_by": g.granted_by,
               "created_at": g.created_at.isoformat(), "request_id": g.request_id}
        if isinstance(g.scope, dict):
            req = s.get(Request, g.request_id) if s is not None and g.request_id else None
            out |= {"kind": "scoped", **scoped_summary(g.permission, g.scope, g.expires_at),
                    "reason": req.note if req is not None else None,
                    "requested_by": req.requested_by if req is not None else None}
        return out

    def expire_stale(s, now: datetime) -> int:
        """Lapse the level requests that waited longer than `request_ttl_hours` (tenishai/bab#125):
        each becomes `expired`, decided by the room itself (`room_actor`), with a sentence in
        `reason` and one `request.expired` event. Only the two calls that can show or approve a
        request run it (`GET /requests`, `POST /requests/decide`), first, so a reviewer never sees
        a lapsed request as waiting and cannot approve it; there is no timer. A pick of repositories
        is not timed: it is reused each time its set is saved and keeps its first `created_at`.
        Returns how many lapsed; the caller commits."""
        hours = settings.request_ttl_hours
        if hours <= 0:
            return 0
        cutoff = (now - timedelta(hours=hours)).replace(tzinfo=None)
        stale = s.scalars(select(Request).where(Request.status == "pending", Request.kind != "repositories",
                                                Request.created_at <= cutoff)
                          .order_by(Request.id).with_for_update()).all()
        for req in stale:
            req.status, req.decided_at, req.decided_by = "expired", now, settings.room_actor
            req.reason = f"no reviewer decided it within {hours} hours: ask again if it is still wanted"
            ledger.event(s, now, "request.expired", settings.room_actor, request=req.id, agent=req.agent,
                         integration=req.integration, request_kind=req.kind, permissions=len(req.permissions or []),
                         requested_by=req.requested_by, ttl_hours=hours,
                         **({"shape": (req.permissions or [None])[0]} if req.kind == "scoped" else {}))
        return len(stale)

    def request_summary(r: Request) -> dict:
        permissions = r.permissions
        s = object_session(r)
        if r.kind == "repositories" and r.status == "pending" and s is not None:
            # A pick is read against the levels on its set now, not the ones it was asked under:
            # a level granted or asked for since would reach the new repositories too.
            permissions = levels_on(s, r.integration)
        tiers: dict[str, int] = {}
        for p in permissions:
            a = cat.action(p)
            if a:
                tiers[a.tier] = tiers.get(a.tier, 0) + 1
        scoped = {}
        if r.kind == "scoped" and isinstance(r.scope, dict) and permissions:
            # A request that waits has no end yet: its days run from the day it is approved.
            ends = shapes.ends(r.scope.get("days"), r.decided_at) if r.status == "approved" and r.decided_at else None
            scoped = scoped_summary(permissions[0], r.scope, rfc3339(ends) if ends else None)
        return {"id": r.id, "agent": r.agent, "integration": r.integration, "permissions": permissions,
                "tiers": tiers, "kind": r.kind, "status": r.status, "requested_by": r.requested_by,
                "note": r.note, "created_at": r.created_at.isoformat(),
                "decided_at": r.decided_at.isoformat() if r.decided_at else None,
                "decided_by": r.decided_by, "reason": r.reason, "outcome": r.outcome, "proposal": r.proposal,
                **scoped}

    def minted_from(names) -> list:
        """What a credential for these permissions is made from: each one's catalogue entry
        and the entry of every permission a level among them covers (`Catalogue.expanded`).
        A minter reads `extra` one permission at a time, so this is what it is handed; the
        ledger and an answer keep the names as they were granted."""
        return [a for a in map(cat.action, cat.expanded(names)) if a is not None]

    def held_through(s, agent: str, integration: str, now: datetime) -> dict[str, GrantRow]:
        """The permissions `agent` holds on `integration` through a level, each with the
        level's grant: every permission covered by a level it holds there outright, a
        grant that is active, not gated and not past its end."""
        cutoff = rfc3339(now)
        through: dict[str, GrantRow] = {}
        for g in ledger.active_grants(s, agent, integration):
            act = cat.action(g.permission)
            if act is None or not act.level or g.gated or (g.expires_at and g.expires_at <= cutoff):
                continue
            for name in act.covers:
                # The level that lasts longest speaks for a permission two of them cover.
                if name not in through or outlasts(g.expires_at, through[name].expires_at):
                    through[name] = g
        return through

    def outlasts(ends: str | None, other: str | None) -> bool:
        """Whether a grant that ends at `ends` lasts at least as long as one that ends at
        `other`; None is a grant that does not end."""
        return ends is None or (other is not None and ends >= other)

    def already_held(s, agent: str, integration: str, names, now: datetime) -> dict[str, str]:
        """Of `names`, the ones `agent` already holds on `integration` through a level, each
        with that level's name. A level that would end before a grant of the permission
        itself would is not counted: asking for the permission is then asking for more."""
        through = held_through(s, agent, integration, now)
        wider = {g.permission: g for g in through.values()}  # the levels held outright, each once
        held: dict[str, str] = {}
        for name in names:
            g = through.get(name)
            asked = cat.action(name)
            if g is None and asked is not None and asked.level:
                # A level is held through another when that one covers all of it: an area
                # through the level that covers every read.
                g = next((w for w in wider.values() if w.permission != name
                          and set(asked.covers) <= set(cat.action(w.permission).covers)), None)
            if g is None:
                continue
            would = grants.expiry_for(cat, name, now)
            if outlasts(g.expires_at, rfc3339(would) if would else None):
                held[name] = g.permission
        return held

    def held_sentence(name: str, level: str) -> str:
        act = cat.action(level)
        return f"already held: {(act.label if act else '') or level} covers {name}"

    def supersede(s, req: Request, levels: list[str], actor: str, now: datetime) -> dict[str, list[str]]:
        """A level was just granted: what it covers is no longer held beside it. Each
        active grant `req.agent` holds on `req.integration` for a permission one of
        `levels` covers, or for a narrower level it covers all of (an area, once the
        level that covers every read is granted), is ended here, the way a revoke ends
        it, and the ledger says so once a level (`grant.superseded`: the level and the
        permissions ended). A grant that would outlast the level's own is left: ending
        it would take access away when the level runs out. Returns the permissions
        ended, by level."""
        ended: dict[str, list[str]] = {}
        cutoff = rfc3339(now)
        active = ledger.active_grants(s, req.agent, req.integration)
        for level in levels:
            mine = next((g for g in reversed(active) if g.permission == level and g.request_id == req.id), None)
            covers = set(cat.action(level).covers)
            covers |= {a.name for a in cat.actions if a.level and a.name != level and set(a.covers) <= covers}
            # A grant already past its end holds nothing and its tuple may be swept: it is left as it is.
            gone = [g for g in active if g.permission in covers and g.revoked_at is None
                    and not (g.expires_at and g.expires_at <= cutoff)
                    and (mine is None or outlasts(mine.expires_at, g.expires_at))]
            if not gone:
                continue
            tuples = {Tuple(f"agent:{g.agent}", f"{g.permission}_gated" if g.gated else g.permission,
                            obj(g.integration), g.expires_at) for g in gone}
            try:
                store.delete(sorted(tuples, key=str))
            except StoreError as exc:
                # The level is granted either way. What it covers stays held beside it, which
                # opens nothing more, and the next approval of a level tries again.
                log.warning("grants covered by %s for %s on %s were not ended: %s", level, req.agent, req.integration, exc)
                continue
            for g in gone:
                g.revoked_at, g.revoked_by = now, actor
            ended[level] = sorted({g.permission for g in gone})
            ledger.event(s, now, "grant.superseded", actor, agent=req.agent, integration=req.integration,
                         level=level, permissions=ended[level], grants=sorted(g.id for g in gone), request=req.id)
        return ended

    def write_grants(s, req: Request, actor: str, now: datetime, expires: datetime | None | str,
                     names: list[str] | None = None) -> dict:
        """Approve one request: ceiling-checked grant per permission; a refusal is recorded, not fatal.
        `names` is the part of the request to write, when it is written in parts."""
        names = req.permissions if names is None else names
        team = ceiling.team_of(store, req.agent)
        outcome: dict[str, str] = {}
        if team is None:
            return {p: "refused: the agent has no team (topology sync)" for p in names}
        for p in names:
            try:
                t = grants.grant(store, cat, team, ceiling.Grant(req.agent, p, obj(req.integration)), now, expires)
            except grants.CeilingError as exc:
                outcome[p] = f"refused: {exc}"
                continue
            s.add(GrantRow(request_id=req.id, agent=req.agent, integration=req.integration, permission=p,
                           expires_at=t.expires_at, granted_by=actor, created_at=now))
            outcome[p] = "granted"
        return outcome

    def mint_spec_of(s, integ: Integration) -> dict:
        """What a credential for `integ` is made from: its own settings, with what its
        parent says a child's are made with."""
        mint_spec = dict(integ.spec or {})
        if integ.parent:
            parent = s.get(Integration, integ.parent)
            if parent is not None and parent.kind == "org":
                # The organization's external id is every spoke's unless the account was
                # connected with one of its own (the per-account shape, kept working).
                # An Azure subscription under a management group signs in as its
                # organization's app registration, unless it names one of its own.
                mint_spec = {"hub_role_arn": parent.spec.get("hub_role_arn"), "audience": parent.spec.get("audience"),
                             "external_id": parent.spec.get("external_id"),
                             **{k: parent.spec[k] for k in ("tenant_id", "client_id") if parent.spec.get(k)},
                             **{k: v for k, v in mint_spec.items() if v is not None}}
            elif parent is not None:
                # A child of a service connection: the connection's spec, narrowed by the child's own
                # (its `repositories`); the minter's credentials come from bab's mounted Secret either way.
                mint_spec = {**{k: v for k, v in (parent.spec or {}).items() if k != ALL_REPOSITORIES},
                             **{k: v for k, v in mint_spec.items() if v is not None}}
        return mint_spec

    # ---- scoped requests: a write shape asked for one scope ------------------------------

    def cannot_lease(vendor: str, integration: str) -> str | None:
        """Why bab cannot make a credential for a connection of `vendor`, or None when it can:
        what reads a dimension's real values, and what carries a change out, is one."""
        minter = minters.get(vendor)
        if minter is None or not (connected(vendor) or (getattr(minter, "has_credential", None) is None
                                                         and getattr(minter, "can_lease", None) is None)):
            return (f"the permission service cannot make a credential for {integration} yet, so it can neither "
                    "read what a change would be for nor carry one out; an admin finishes the connection")
        return None

    def list_credential(vendor: str, family: str, agent: str, integration: str, mint_spec: dict, listing: dict) -> dict:
        """The credential a `listed` dimension's real values are read with. A family whose
        reader makes its own (`scope_credential`: AWS, a session held to the list's one
        action with no agent behind it) is asked for it; any other is given what the
        connection's minter makes for the agent with the permission the list is read
        through. What cannot be made is a `shapes.ListError` with the sentence."""
        own = getattr(importlib.import_module(SCOPE_READERS[family]), "scope_credential", None)
        if own is not None:
            return own(minters[vendor], integration, mint_spec, listing)
        try:
            return minters[vendor].mint(agent, integration, mint_spec, minted_from([listing["through"]]),
                                        SCOPE_LIST_SECONDS).credential
        except MintError as exc:
            raise shapes.ListError(str(exc)) from None

    def scope_readers(agent: str, integration: str, vendor: str, mint_spec: dict, family: str,
                      known: dict | None = None):
        """`(lister, offers)` for `shapes.check`: how the real values of a `listed`
        dimension are read for `agent` on `integration`, with a credential the connection's
        own minter makes for the permission the dimension's list is read through. For
        Google Workspace that is a token for the agent's own Google address, so the values
        are the files that address can edit. The credential is made once a call and kept
        nowhere. `known` is a scope already checked: a value in it is answered from its
        label and not read again."""
        made: dict[str, dict] = {}
        had = {(d, v): str(label) for d, labels in ((known or {}).get("labels") or {}).items() for v, label in labels.items()}
        was = {(d, v) for d, values in ((known or {}).get("where") or {}).items() for v in values}

        def credential(d) -> dict:
            key = str(d.listing.get("through") or d.name)
            if key not in made:
                made[key] = list_credential(vendor, family, agent, integration, mint_spec, d.listing)
            return made[key]

        def read(d, **asked):
            module = importlib.import_module(SCOPE_READERS[family])
            return module.scope_values(cat, vendor, integration, agent, credential(d), d.listing, **asked)

        def within(d, where: dict) -> str:
            return str((where.get(d.under) or [""])[0]) if d.under else ""

        def lister(d, value: str, where: dict) -> str | None:
            if (d.name, value) in was:
                return had.get((d.name, value), "")
            return read(d, value=value, within=within(d, where))

        def offers(d, where: dict) -> list[dict]:
            return read(d, within=within(d, where))[0][:SCOPE_OFFER_MAX]

        return lister, offers

    def check_scoped(s, agent: str, integ: Integration, names, scope, *, reason, days, widened_because,
                     now: datetime, offer: bool, known: dict | None = None) -> shapes.Checked:
        """`shapes.check` for one agent on one connection: the connection's vendor and
        ceiling, and its own access to read real values with. A connection bab cannot make
        a credential for reads none, and the check says so of each listed value."""
        lister = offers = None
        name = names[0] if isinstance(names, list) and len(names) == 1 and isinstance(names[0], str) else ""
        shape = getattr(cat.action(name), "shape", None)
        if shape is not None and shape.family in SCOPE_READERS and cannot_lease(integ.vendor, integ.id) is None:
            lister, offers = scope_readers(agent, integ.id, integ.vendor, mint_spec_of(s, integ), shape.family, known)
        # A family may write a scope the one way it is compared before it is checked
        # (`written`), and its reader may add what only the service knows once it is (`vet`).
        written = getattr(shapes.FAMILIES.get(shape.family), "written", None) if shape is not None else None
        if written is not None:
            scope = written(shape, scope)
        checked = shapes.check(cat, names, scope, reason=reason, days=days, widened_because=widened_because,
                               vendor=integ.vendor, ceiling=list(integ.ceiling or []), connection=integ.id,
                               lister=lister, offers=offers if offer else None, now=now)
        vet = getattr(importlib.import_module(SCOPE_READERS[shape.family]), "vet", None) \
            if shape is not None and shape.family in SCOPE_READERS and integ.vendor == cat.action(name).vendor else None
        if vet is not None:
            held = [row["scope"] for row in ledger.live_scopes(s, agent, integ.id, rfc3339(now)).get(name, [])]
            vet(checked, cat.action(name), cat=cat, connection=integ.id, spec=mint_spec_of(s, integ), held=held,
                minter=minters.get(integ.vendor), settings=settings)
        return checked

    def settle_shape(s, agent: str, shape: str, integration: str, now: datetime, have=None) -> Tuple | None:
        """The one tuple `agent`'s scoped grants of `shape` on `integration` share, made to
        say what the ledger says now (`grants.settle_shape_tuple`): there while any of them
        is neither revoked nor past its end, with the latest end among them or none when one
        has none, and gone when none is left. Called after an approval, a revoke and a
        sweep, so ending one grant never ends another's access."""
        cutoff = rfc3339(now)
        ends = [g.expires_at for g in ledger.active_grants(s, agent, integration)
                if g.permission == shape and isinstance(g.scope, dict) and not g.gated
                and not (g.expires_at and g.expires_at <= cutoff)]
        return grants.settle_shape_tuple(store, agent, shape, obj(integration), ends, have)

    def decide_scoped(s, req: Request, body: DecideBody, actor: str, now: datetime) -> dict:
        """Approve one scoped request: the scope as filed, or as the reviewer narrowed it
        (`shapes.narrower`: values taken away, or a dimension the request left open held to
        values; checked again the way a request is), for the days asked, set or cleared. One
        grant row with that scope, and the tuple the shape's grants share. What cannot be
        approved as sent is refused whole (422) and the request stays pending."""
        name = req.permissions[0] if req.permissions else ""
        action = cat.action(name)
        filed = dict(req.scope or {})
        if action is None or action.shape is None:
            req.status, req.outcome = "refused", {name: "refused: this change is no longer offered"}
            return {"granted": None}
        doc = filed
        integ = s.get(Integration, req.integration)
        if integ is None:
            req.status, req.outcome = "refused", {name: "refused: the connection is gone"}
            return {"granted": None}
        if body.scope is not None:
            try:
                where = shapes.narrower(filed, body.scope)
            except shapes.ScopeError as exc:
                raise HTTPException(422, str(exc)) from exc
            checked = check_scoped(s, req.agent, integ, [name], where, reason=req.note or "narrowed at review",
                                   days=filed.get("days"), widened_because=filed.get("widened_because"), now=now,
                                   offer=False, known=filed)
            if not checked.ok:
                raise HTTPException(422, checked.problems[0]["sentence"])
            doc = checked.scope
        try:
            days = shapes.days_of(body.days) if "days" in body.model_fields_set else filed.get("days")
        except shapes.ScopeError as exc:
            raise HTTPException(422, str(exc)) from exc
        doc = {**doc, "days": days}
        team = ceiling.team_of(store, req.agent)
        if team is None:
            req.status, req.outcome = "refused", {name: "refused: the agent has no team (topology sync)"}
            return {"granted": None}
        if not ceiling.permitted(store, team, ceiling.Grant(req.agent, name, obj(req.integration))):
            req.status = "refused"
            req.outcome = {name: f"refused: {team} holds no ceiling for {name} on {obj(req.integration)}"}
            return {"granted": None}
        ends = shapes.ends(days, now)
        row = GrantRow(request_id=req.id, agent=req.agent, integration=req.integration, permission=name,
                       expires_at=rfc3339(ends) if ends else None, granted_by=actor, created_at=now, scope=doc)
        s.add(row)
        s.flush()
        settle_shape(s, req.agent, name, req.integration, now)
        narrowed = doc.get("where") != filed.get("where")
        req.scope = doc
        req.status, req.outcome = "approved", {name: "granted", **({"narrowed_from": filed} if narrowed else {})}
        return {"granted": doc, "grant": row.id, "expires_at": row.expires_at,
                **({"narrowed_from": filed} if narrowed else {})}

    def end_leases(s, rows, now: datetime) -> int:
        """Delete the vendor-side credential of each lease whose minter can (Datadog deletes
        the key; AWS cannot recall a session and left no handle). A refusal is recorded and
        the handle kept, so the next pass tries again."""
        ended = 0
        for lease in rows:
            m = minters.get(lease.minter)
            if not lease.handle or m is None:  # a JSON column compares badly; filter here
                continue
            try:
                m.end(lease.handle)
            except MintError as exc:
                ledger.event(s, now, "lease.end_failed", None, lease=lease.id, error=str(exc))
                continue
            lease.handle = {}
            lease.expires_at = min(lease.expires_at, now.replace(tzinfo=None))  # ended now, if early
            ended += 1
        return ended

    def end_expired(s, now: datetime) -> int:
        return end_leases(s, s.scalars(select(Lease).where(Lease.expires_at <= now.replace(tzinfo=None))), now)

    def drop_standing(agent: str, integration: str, vendor: str | None) -> None:
        """A key a minter keeps for `agent` across leases goes when what the agent may do on
        `integration` changes or ends, live lease or none. Only the vendor's own minter is
        told, so a change on one vendor never waits on another's store; with no vendor known
        (the row is gone), every minter is."""
        for m in [minters.get(vendor)] if vendor else list(minters.values()):
            drop = getattr(m, "drop", None)
            if drop is not None:
                drop(agent, integration)

    def kept_keys() -> list[tuple[Minter, str, str]]:
        """(minter, agent, integration) of every key a minter keeps across leases."""
        found = []
        for m in minters.values():
            kept = getattr(m, "kept", None)
            if kept is not None:
                found.extend((m, agent, integration) for agent, integration in kept())
        return found

    def settle_kept(now: datetime, force: bool = False) -> None:
        """Check every kept key against what the ledger says its agent holds now, at most every
        SETTLE_EVERY_S unless forced, one pass at a time, in a session of its own. A lease runs
        it after its answer is sent, so a slow vendor never slows a lease. `drop_standing` is
        told of a change once, when it happens; this is what tries again a delete the vendor
        refused then, and what takes a key whose grant ran out, or whose connection went, while
        its agent was not asking."""
        if not settling.acquire(blocking=force):
            return
        try:
            if not force and now.timestamp() - settled["at"] < SETTLE_EVERY_S:
                return
            settled["at"] = now.timestamp()
            cutoff = rfc3339(now)
            with ledger.session() as s:
                for m, agent, integration in kept_keys():
                    holds = None
                    if s.get(Integration, integration) is not None:
                        names = [g.permission for g in ledger.active_grants(s, agent, integration)
                                 if not g.gated and not (g.expires_at and g.expires_at <= cutoff)]
                        holds = minted_from(names)
                    try:
                        m.settle(agent, integration, holds)
                    except Exception as exc:  # noqa: BLE001 - one key's trouble is not the next key's
                        log.warning("could not check the key kept for %s on %s: %s", agent, integration, exc)
        finally:
            settling.release()

    def end_live(s, agent: str, integration: str, now: datetime) -> int:
        """End what `agent` holds on `integration` right now. A grant or a revoke changes
        what the next credential may carry, so the one in hand is ended where the vendor
        allows it rather than left to run out its hour beside the new one."""
        row = s.get(Integration, integration)
        drop_standing(agent, integration, row.vendor if row is not None else None)
        return end_leases(s, s.scalars(select(Lease).where(
            Lease.agent == agent, Lease.integration == integration,
            Lease.expires_at > now.replace(tzinfo=None))), now)

    def forget_live(pairs) -> None:
        """Drop the cached credential of each (agent, integration): the next ask mints afresh."""
        pairs = set(pairs)
        for key in [k for k in live if (k[0], k[1]) in pairs]:
            live.pop(key, None)

    # What bab's own tools hold of a lease for a few seconds (tools.py `mount`), dropped
    # when a connection is saved with a new credential or new settings a credential is
    # made from. Set once the tools are mounted.
    tools_forget: list[Callable[[set], None]] = []

    def connected(vendor: str) -> bool:
        """Can bab lease for a connection of `vendor`? What a toolset built from the
        catalogue needs before its card is shown or a tool of it runs. For a vendor
        connected with a credential a room hands over: one is kept for a connection of it.
        For a vendor whose minter makes a token for each lease and keeps nothing: there is
        a connection of it, and the minter says it has what a lease is made with
        (`can_lease`: Google Workspace's address pattern, GitHub's app id, installation id
        and key)."""
        minter = minters.get(vendor)
        has, can = getattr(minter, "has_credential", None), getattr(minter, "can_lease", None)
        if has is None and can is None:
            return False
        with ledger.session() as s:
            ids = list(s.scalars(select(Integration.id).where(Integration.vendor == vendor)))
        if has is not None:
            return any(has(iid) for iid in ids)
        return bool(ids) and bool(can())

    def own_code(agent: str) -> bool:
        """Does the room's topology say `agent` runs its own code? What a toolset whose
        audience is `own-code` asks before it lists a tool or runs one. An agent the
        topology does not name is not one."""
        with ledger.session() as s:
            row = s.get(AgentRow, agent)
        return bool(row is not None and row.own_code)

    def prune_calls(now: datetime) -> None:
        """Delete the `tool.called` rows older than `Settings.tool_call_days`, at most every
        PRUNE_EVERY_S and one pass at a time. Nothing in the service runs on a timer, so the
        rows are pruned as they are written: a table nobody writes to does not grow."""
        if not pruning.acquire(blocking=False):
            return
        try:
            if now.timestamp() - pruned["at"] < PRUNE_EVERY_S:
                return
            pruned["at"] = now.timestamp()
            with ledger.session() as s:
                gone = ledger.prune_tool_calls(s, now - timedelta(days=settings.tool_call_days))
                s.commit()
            if gone:
                log.info("%d tool calls older than %d days were taken off the record", gone, settings.tool_call_days)
        finally:
            pruning.release()

    def record_calls(agent: str, via: str, calls: list[dict]) -> None:
        """Put the tool calls bab just served or refused on record: one `tool.called` event
        each, about `agent`, `via` "tools" (one of bab's own) or "proxy" (a carried one).
        Each of `calls` says the `tool`, where it ran (`toolset`, `integration`,
        `operation`), its `outcome` and its `ms`, and nothing else: never an argument, a
        parameter, a body or an answer. Called once the answer is decided. A ledger that
        cannot take the row is a log line: it never fails the call it is about."""
        if not calls:
            return
        try:
            now = settings.now()
            with ledger.session() as s:
                for call in calls:
                    ledger.event(s, now, TOOL_CALLED, agent, agent=agent, via=via, **call)
                s.commit()
        except Exception as exc:  # noqa: BLE001 - the record is never what fails a call
            log.warning("%d tool call(s) by %s were not put on record: %s", len(calls), agent, exc.__class__.__name__)
            return
        try:
            prune_calls(now)
        except Exception as exc:  # noqa: BLE001 - nor is the tidying after it
            log.warning("tool calls kept long enough were not taken off the record: %s", exc.__class__.__name__)

    def record_wrote(agent: str, rows: list[dict]) -> None:
        """One `tool.wrote` event for each carried call a scoped grant opened: who, on
        which integration, under which permission and grant, the tool by its name, and how
        the call ended. Never an argument or an answer. Unlike `tool.called`, the row is
        kept. A ledger that cannot take it is a log line: the call is made by then."""
        if not rows:
            return
        try:
            now = settings.now()
            with ledger.session() as s:
                for row in rows:
                    ledger.event(s, now, "tool.wrote", agent, agent=agent, via="proxy", **row)
                s.commit()
        except Exception as exc:  # noqa: BLE001 - the record is never what fails a call
            log.warning("%d change(s) %s made through a carried server were not put on record: %s", len(rows), agent,
                        exc.__class__.__name__)

    def carried_live(agent: str, integration: str) -> tuple[str, dict[str, list[dict]], bool, str]:
        """What `agent` holds of the carrier's write shapes on a carried connection, read
        from the ledger now: the row its grants are on (the connection, or the one child
        under it the agent holds, as a lease lands on it), the scoped grants in force
        there by permission (`Ledger.live_scopes`), whether it holds anything else
        there, and how write access is asked for on that row (`write_on`). One read each
        time it is asked: nothing remembers the answer."""
        cutoff = rfc3339(settings.now())
        with ledger.session() as s:
            integ = s.get(Integration, integration)
            try:
                integ = resolve_child(s, agent, integ) if integ is not None else None
            except HTTPException:
                integ = None  # more than one child: the lease says so
            if integ is None:
                return integration, {}, True, "choice"
            way = write_of_row(s, integ)
            live = {name: rows for name, rows in ledger.live_scopes(s, agent, integ.id, cutoff).items()
                    if getattr(getattr(cat.action(name), "shape", None), "family", None) == carried.NAME}
            other = any(not isinstance(g.scope, dict) and cat.action(g.permission) is not None
                        and not (g.expires_at and g.expires_at <= cutoff) for g in ledger.active_grants(s, agent, integ.id))
            return integ.id, live, other, way

    # ---- routes ------------------------------------------------------------

    @app.get("/healthz")
    def healthz():
        return {"ok": True, "room": settings.room}

    @app.get("/catalogue")
    def catalogue_vendors(_: Console):
        """Every vendor the catalogue knows: its kind (cloud or service), label, and how many
        permissions it offers per tier."""
        out = []
        for name in cat.vendor_names():
            v = cat.vendor(name)
            tiers: dict[str, int] = {}
            for a in cat.for_vendor(name):
                tiers[a.tier] = tiers.get(a.tier, 0) + 1
            out.append({"vendor": name, "kind": v.kind, "label": v.label, "account": v.account or None,
                        # How write is asked for on a connection of the vendor that does not say.
                        "write": cat.write_of(name), "permissions": tiers})
        return {"vendors": out}

    @app.get("/catalogue/{vendor}")
    def catalogue(vendor: str, _: Console):
        groups: dict[str, list] = {}
        for a in cat.for_vendor(vendor):
            # `covers`, `level` and `hidden` say which permissions are levels, what each one
            # includes, and which are kept only for the grants that name them. A console that
            # does not read them shows every row as it always has.
            groups.setdefault(a.group or "General", []).append(
                {"name": a.name, "tier": a.tier, "label": a.label or None, "description": a.description,
                 "room_default": a.room_default, "covers": list(a.covers), "level": a.level or None,
                 "hidden": a.hidden,
                 # A write shape is asked for with a scope and never ticked: a picker leaves it
                 # out, and `GET /integrations/{id}/shapes` says what a request for it names.
                 **({"shape": True} if a.shape is not None else {})})
        if not groups:
            raise HTTPException(404, f"the catalogue has no permissions for {vendor!r}")
        v = cat.vendor(vendor)
        return {"vendor": vendor, "kind": v.kind, "label": v.label, "account": v.account or None,
                # How write is asked for on a connection of the vendor that does not say. Which
                # whole write permissions one connection leaves out is on its own row
                # (`GET /integrations`: `write`, `not_offered`), since it is the connection's to say.
                "write": cat.write_of(vendor),
                "groups": [{"name": g, "permissions": ps} for g, ps in groups.items()],
                "tiers": [{"name": t.name, "lease_seconds": t.lease_seconds, "validity_days": t.validity_days}
                          for t in cat.tiers]}

    @app.put("/integrations/{integration}")
    def put_integration(integration: str, body: IntegrationBody, caller: Console):
        """Connect (or re-describe) an integration and set its ceiling: the most any agent may hold there.
        An `agents` integration is the room's own fact (which agents exist), like the topology: the console
        token is the authority and any actor may write it; every other vendor takes a reviewer, but for
        an agent's repository set under a service connection, which the room lets the agent's owner pick
        (`repository_set_or_403`: it grants nothing by itself). Of such a write only the repositories are
        taken: an existing set keeps its ceiling and the rest of its spec, a new one starts with the
        repositories alone. An owner's pick that adds to a set already carrying grants (or a level
        request not yet decided) answers 202 with the request a reviewer decides under `pending`; the
        set keeps what it had, less what the pick dropped. The `agents` lane is for rows that are, or
        are about to be, `agents` rows: it does not re-describe another vendor's.
        A set that changes under grants drops the credential cached for it, so the next lease carries
        the new set.
        A `credential` is what a vendor with no identity of bab's to trust is connected with (an MCP
        server, Amplitude, Atlassian, Wiz, a vendor whose API the catalogue describes): a reviewer's to hand
        over, kept by the vendor's minter in the secret store
        and never in the ledger or an answer. Without one, what is kept stays; with one, every lease
        made from the old one is ended. A vendor that keeps none refuses it (422).
        A minter may say a save changed how its credentials are made (`remade`: an MCP server's
        sign-in, token address or the server a token is for; the host of a vendor whose API the
        catalogue describes): the leases in hand end the same way, what bab's own tools hold of
        them is dropped, and the minter is told once the save is on the books (`settled`).
        A `parent` hangs this row under an organization (a cloud account under its hub) or under a
        service connection (a repository set under the GitHub connection), one level deep: the parent
        must be the same vendor and must not have a parent of its own.
        `spec.tool_rules` says which permissions open which of the connection's tools to a
        carried call (`tool_rules_or_422` for its shape, `carry` for its use); any vendor may
        have them, and a save without them leaves the connection with none.
        `spec.sign` says which fields of which tools the carrier signs with the agent's name
        (`sign_or_422`, `carry`), on the same terms. The room replaces the two by themselves
        with `PUT /integrations/{id}/rules`.
        `spec.tools` is what the connection's server offers, as the room read it (`read`,
        `write`: `tools_or_422`): a change that names its tools is picked from `write`.
        `spec.write` is how write access is asked for on the connection, `choice` or
        `assistant` (`write_or_422`, `write_on`). Unlike the rest of the spec it is not lost
        by a save that leaves it out: given, it is the connection's own; null, the
        connection goes back to its vendor's default; left out, it stays as it was, so a
        save that describes the connection again does not undo what an admin chose. It
        changes no credential and no ceiling. The answer says `write` (what holds there) and
        `write_set` (the connection's own word, or null)."""
        acts = permissions_or_422(body.ceiling, body.vendor)
        names = [a.name for a in acts]
        if names:
            # The vendor's write shapes ride with any ceiling: a change is asked for one scope
            # at a time and a reviewer approves each, whatever the connection was made to read.
            names += [a.name for a in cat.shapes_for(body.vendor) if a.name not in names]
        minter = minters.get(body.vendor)
        if body.credential is not None:
            reviewer(caller)
            if not hasattr(minter, "keep"):
                raise HTTPException(422, f"{body.vendor!r} is not connected with a credential of its own")
        if hasattr(minter, "check_spec"):
            try:
                minter.check_spec(body.spec)
            except MintError as exc:
                raise HTTPException(422, str(exc)) from exc
        tool_rules_or_422(body.spec, body.vendor)
        sign_or_422(body.spec)
        tools_or_422(body.spec)
        write_or_422(body.spec)
        now = settings.now()
        stale: set[tuple[str, str]] = set()
        remade = False
        with ledger.session() as s:
            there = s.get(Integration, integration)
            room_fact = body.vendor == AGENTS_VENDOR and (there is None or there.vendor == AGENTS_VENDOR)
            if every_repository(body.spec):
                # Only an agent's set under a service connection: on the connection itself every child's
                # credential would inherit it, and a list beside it would say two things at once.
                home = s.get(Integration, body.parent) if body.parent else None
                if (body.vendor not in REPOSITORY_SET_VENDORS or home is None or home.vendor != body.vendor
                        or home.kind != "connection"):
                    raise HTTPException(422, f"{EVERY} is for an agent's repository set under a service connection")
                if body.spec.get("repositories"):
                    raise HTTPException(422, f"name repositories or ask for {EVERY}, not both")
            picked: dict | None = None  # an owner's pick: the repository set, and nothing else of the body
            waits = False
            if not (room_fact or is_reviewer(caller)):
                picked, waits = repository_set_or_403(s, integration, body, caller)
            elif every_repository(body.spec) and s.get(Integration, integration) is not None:
                read_alone_or_409(s, integration)  # a reviewer's write is held to the same rule
            if waits:
                row = s.get(Integration, integration)
                req, narrowed = ask_for_repositories(s, row, picked, caller, now)
                if narrowed:
                    stale = {(g.agent, integration) for g in ledger.active_grants_on(s, integration)}
                    for agent, _ in sorted(stale):
                        end_live(s, agent, integration, now)
                    ledger.event(s, now, "integration.put", caller.actor, integration=integration, vendor=row.vendor,
                                 repositories=len(row.spec["repositories"]))
                s.commit()
                forget_live(stale)
                return JSONResponse(status_code=202, content={
                    "integration": integration, "vendor": row.vendor, "ceiling": list(row.ceiling),
                    "parent": row.parent, "kind": row.kind, "repositories": list((row.spec or {}).get("repositories") or []),
                    "all_repositories": every_repository(row.spec), "pending": request_summary(req)})
            if body.parent:
                if body.parent == integration:
                    raise HTTPException(422, "an integration cannot be its own parent")
                parent = s.get(Integration, body.parent)
                if parent is not None and parent.parent:
                    raise HTTPException(422, f"{body.parent!r} is itself under {parent.parent!r}; an integration hangs one level deep")
                if parent is None or parent.vendor != body.vendor or parent.kind not in ("org", "connection"):
                    raise HTTPException(422, f"{body.parent!r} is not a connected {body.vendor} organization or service connection")
            # Kept before the row is written: a connection is never saved beside a credential that was not.
            kept = keep_credential(integration, body)
            row = s.get(Integration, integration)
            spec = body.spec if picked is None else picked
            if picked is None:
                # How write is asked for: said, it is the connection's own; null, it is the
                # vendor's again; left out, what the row said stays.
                kept_way = write_set(row.spec) if row is not None and "write" not in body.spec else None
                spec = {k: v for k, v in body.spec.items() if k != "write" or v is not None}
                spec |= {"write": kept_way} if kept_way else {}
            if row is None:
                row = Integration(id=integration, vendor=body.vendor, created_at=now)
                s.add(row)
            else:
                if picked is not None:
                    # The ceiling it had, less any permission the catalogue has since dropped.
                    spec, names = with_set(row.spec, picked), [n for n in row.ceiling if cat.action(n) is not None]
                # The set stated whole, changed or not: a pick still waiting on it is taken back.
                withdraw_repositories(s, integration, caller.actor, now)
                remade = picked is None and hasattr(minter, "remade") and minter.remade(row.spec, spec)
                if kept or remade or ((row.spec or {}).get("repositories"), every_repository(row.spec)) != (
                        spec.get("repositories"), every_repository(spec)):
                    # The set an agent's credential is narrowed to changed, or what the connection is
                    # made with did: the one in hand is for the old set, or made from the old one.
                    stale = {(g.agent, integration) for g in ledger.active_grants_on(s, integration)}
                    for agent, _ in sorted(stale):
                        end_live(s, agent, integration, now)
            row.vendor, row.spec, row.ceiling, row.updated_at = body.vendor, spec, names, now
            row.parent = body.parent
            try:
                teams = sorted({t.user for t in store.read_all() if t.relation == "team"})
                tuples = [Tuple(f"room:{settings.room}", "room", obj(integration))]
                tuples += [Tuple(team, f"ceiling_{name}", obj(integration)) for team in teams for name in names]
                store.write(tuples)
            except StoreError as exc:
                raise HTTPException(503, f"the store cannot answer: {exc}") from exc
            way, way_set = write_of_row(s, row), write_set(row.spec)
            ledger.event(s, now, "integration.put", caller.actor, integration=integration, vendor=body.vendor,
                         ceiling=len(names), teams=len(teams), **({"credential": "kept"} if kept else {}),
                         **({"write": way_set} if way_set else {}))
            s.commit()
        forget_live(stale)
        if kept or remade:
            for forget in tools_forget:
                forget(stale)
        if remade:
            minter.settled(integration, spec)
        return {"integration": integration, "vendor": body.vendor, "ceiling": names, "teams": teams,
                "parent": body.parent, "kind": row.kind, "all_repositories": every_repository(row.spec),
                "credential_kept": kept, "write": way, "write_set": way_set}

    @app.put("/integrations/{integration}/rules")
    def put_integration_rules(integration: str, body: RulesBody, caller: Console):
        """The room replaces a connection's rules by themselves: `tool_rules` and `sign`, each
        checked as `PUT /integrations/{id}` checks it. The row's spec ends with exactly the
        ones given; one that is null or left out is removed. `tools`, the list of tools the
        connection's server offers (`{read, write}`, what a change that names its tools is
        picked from), rides the same route so a room can send it for a server connected
        before there was one: it is checked as the save checks it, replaces the list kept
        when it is given, removes it when it is given as null, and leaves it as it is when
        it is left out, so a caller that sends rules alone changes no list. `write`, how write
        access is asked for on the connection (`choice` or `assistant`), rides it on the same
        three terms: given, it is the connection's own; null, the connection goes back to
        its vendor's default; left out, it stays as it is. Any other value is 422 with a
        sentence. The answer says `write` (what holds there now) and `write_set` (the
        connection's own word, or null). Every other spec key, the ceiling,
        the parent and a kept credential stay as they are, and so does every lease in hand:
        the credential is the same one. Which tools a room's agents reach, and how the room
        signs what they write, is the room's own fact, like the topology: the console token is
        the authority, the actor is recorded, and it may be the room itself. A row that is not
        there is 404."""
        given = {k: v for k, v in (("tool_rules", body.tool_rules), ("sign", body.sign)) if v is not None}
        lists = "tools" in body.model_fields_set  # said at all: a list to keep, or null to remove the one kept
        listed = {"tools": body.tools} if lists and body.tools is not None else {}
        ways = "write" in body.model_fields_set  # said at all: the connection's own way, or null for the vendor's
        way_said = {"write": body.write} if ways and body.write is not None else {}
        now = settings.now()
        with ledger.session() as s:
            row = integration_or_404(s, integration)
            tool_rules_or_422(given, row.vendor)
            sign_or_422(given)
            tools_or_422(listed)
            write_or_422(way_said)
            vendor = row.vendor
            replaced = ("tool_rules", "sign", *(("tools",) if lists else ()), *(("write",) if ways else ()))
            row.spec = {k: v for k, v in (row.spec or {}).items() if k not in replaced} | given | listed | way_said
            row.updated_at = now
            kept = row.spec.get("tools")
            way, way_set = write_of_row(s, row), write_set(row.spec)

            def tools_named(names) -> list[str]:
                return sorted(t[:64] for t in names)[:RULES_EVENT_TOOLS]

            # The tools each of the two names, and never a rule's text: the event stays a
            # row a person reads at a glance. None is one the connection no longer has.
            ledger.event(s, now, "integration.rules", caller.actor, integration=integration, vendor=vendor,
                         tool_rules=tools_named(given["tool_rules"].get("tools", {})) if "tool_rules" in given else None,
                         sign=tools_named(given["sign"]) if "sign" in given else None,
                         # How many tools the list now names of each kind, when this call said the list.
                         **({"tools": {kind: len(names) for kind, names in (listed.get("tools") or {}).items()}}
                            if lists else {}),
                         # How write is asked for there, when this call said it: None is the vendor's default again.
                         **({"write": way_set} if ways else {}))
            s.commit()
        return {"integration": integration, "vendor": vendor, "tool_rules": given.get("tool_rules"), "sign": given.get("sign"),
                "tools": kept, "write": way, "write_set": way_set}

    @app.put("/reviewers")
    def put_reviewers(body: ReviewersBody, caller: Console):
        """The room says who is on the admin and security teams. For a room with no directory
        (`reviewers_from_room`): the two teams' members become exactly these people. The console
        token is the authority, as for the topology: who runs a room is the room's own fact, and
        a console that could name anybody as the actor gains nothing by naming them here."""
        if not settings.reviewers_from_room:
            raise HTTPException(409, "this service reads its admin and security teams from the directory; "
                                     "set BAB_REVIEWERS_FROM_ROOM=1 for a room that keeps them itself")
        teams = {settings.team(settings.admin_team): body.admins, settings.team(settings.security_team): body.security}
        wanted = {Tuple(f"user:{email.strip().lower()}", "member", team)
                  for team, emails in teams.items() for email in emails if email.strip()}
        try:
            have = {t for t in store.read_all() if t.relation == "member" and t.object in teams}
            store.write(sorted(wanted - have, key=str))
            store.delete(sorted(have - wanted, key=str))
        except StoreError as exc:
            raise HTTPException(503, f"the store cannot answer: {exc}") from exc
        with ledger.session() as s:
            ledger.event(s, settings.now(), "reviewers.put", caller.actor, admins=len(body.admins),
                         security=len(body.security), added=len(wanted - have), removed=len(have - wanted))
            s.commit()
        log.info("reviewers from %s: %d admin, %d security, +%d -%d", caller.actor, len(body.admins),
                 len(body.security), len(wanted - have), len(have - wanted))
        return {"admins": len(body.admins), "security": len(body.security),
                "added": len(wanted - have), "removed": len(have - wanted)}

    @app.put("/topology")
    def put_topology(body: TopologyBody, caller: Console):
        """The room pushes its agents and teams. Owns the `team` and `owner` relations and the
        agents table; everything else in the store is untouched. The console token is the
        authority here (the topology is the room's own fact, not a person's decision); the
        actor is recorded, and may be the room itself."""
        now = settings.now()
        topo = body.model_dump()
        rooms = topo.pop("rooms")
        topo[f"{cat.root}s"] = rooms or []
        owned = topology.relations(cat) if rooms is not None else {"team"}
        with ledger.session() as s:
            try:
                written, deleted = reconcile(store, topology.tuples(topo, cat), owned)
                catch_up_ceilings(s, now, caller.actor)
                # A team that appears after an integration was connected has no
                # ceiling there yet; connect gives every team the same one, so
                # give it the same one now (the same tuples connect writes).
                have = set(store.read_all())
                teams = sorted({f"team:{a['team']}" for a in topology.agents(topo)})
                # A row connected under an older catalogue can still name a permission the
                # catalogue has since dropped: the model has no relation for it, the store
                # refuses the tuple, and the whole push would fail on it.
                extend = [Tuple(team, f"ceiling_{p}", obj(i.id)) for i in s.scalars(select(Integration))
                          for team in teams for p in i.ceiling
                          if cat.action(p) is not None and Tuple(team, f"ceiling_{p}", obj(i.id)) not in have]
                if extend:
                    store.write(extend)
            except StoreError as exc:
                raise HTTPException(503, f"the store cannot answer: {exc}") from exc
            keep = set()
            for a in topology.agents(topo):
                keep.add(a["name"])
                row = s.get(AgentRow, a["name"]) or AgentRow(name=a["name"], team=a["team"], updated_at=now)
                row.team, row.namespace, row.service_account, row.own_code, row.updated_at = (
                    a["team"], a["namespace"], a["service_account"], a["own_code"], now)
                s.add(row)
            gone = [r for r in s.scalars(select(AgentRow)) if r.name not in keep]
            for r in gone:
                s.delete(r)
            ledger.event(s, now, "topology.put", caller.actor, agents=len(keep), removed=len(gone),
                         tuples_written=len(written) + len(extend), tuples_deleted=len(deleted))
            s.commit()
        log.info("topology from %s: %d agents (%d removed), tuples +%d -%d, ceilings +%d", caller.actor,
                 len(keep), len(gone), len(written), len(deleted), len(extend))
        return {"agents": len(keep), "removed": len(gone), "tuples_written": len(written) + len(extend),
                "tuples_deleted": len(deleted)}

    @app.get("/identity/{vendor}")
    def identity(vendor: str, _: Console):
        """Who bab is to a vendor: what an account owner writes into a trust policy. For `mcp` it
        is the issuer and subject an app that issues its own tokens is told to trust; a bab with
        no signed identity answers 409, and such an app is connected with a client id and secret."""
        minter = minters.get(vendor)
        if minter is None or not hasattr(minter, "identity"):
            raise HTTPException(501, f"bab cannot mint for {vendor!r} yet")
        try:
            return minter.identity()
        except NotConfigured as exc:  # nothing to ask the vendor yet; the console shows the sentence
            raise HTTPException(409, str(exc)) from exc
        except MintError as exc:
            raise HTTPException(502, str(exc)) from exc

    @app.post("/probe/{vendor}")
    def probe(vendor: str, body: ProbeBody, caller: Console):
        """Try a connection before saving it, the vendor's way: AWS assumes the role (does its
        trust admit bab?), Google Cloud reads the project with bab's identity (is it granted
        there?), a service vendor confirms its own configuration, an MCP server whose app issues
        its own tokens is asked for one (`token_url`, `resource`, `sign_in`; `scope=read`, no agent).
        Azure signs in to Microsoft Entra as the app registration (`tenant_id`, `client_id`) and
        reads one `subscription`, or counts the subscriptions under a management group (`parent`),
        or lists the ones the app registration sees.
        The body carries every vendor's fields; the minter is handed the ones its probe accepts."""
        reviewer(caller)
        minter = minters.get(vendor)
        if minter is None or not hasattr(minter, "probe"):
            raise HTTPException(501, f"bab cannot mint for {vendor!r} yet")
        longest = getattr(minter, "parent_max", PARENT_MAX)
        if body.parent is not None and len(body.parent) > longest:
            raise HTTPException(422, f"parent is at most {longest} characters")
        try:
            out = minter.probe(**accepted(minter.probe, body.model_dump(), f"a probe for {vendor!r}"))
        except Unreachable as exc:  # the connection admits bab; a surface behind it did not answer
            raise HTTPException(502, str(exc)) from exc
        except MintError as exc:
            raise HTTPException(409, str(exc)) from exc
        return out

    @app.get("/integrations/{integration}/accounts")
    def org_accounts(integration: str, caller: Console):
        """An organization's accounts as the vendor shows them to bab (AWS: through the hub
        role; Google Cloud: the projects under the folder or organization), each marked
        connected when a row under this organization names it. What a console offers next."""
        with ledger.session() as s:
            row = integration_or_404(s, integration)
            if row.kind != "org":
                raise HTTPException(409, f"{integration!r} is not an organization")
            minter = minters.get(row.vendor)
            if minter is None or not hasattr(minter, "list_accounts"):
                raise HTTPException(501, f"bab cannot list accounts for {row.vendor!r}")
            children = {child_key(c.spec or {}): c.id
                        for c in s.scalars(select(Integration).where(Integration.parent == integration))}
            try:
                accounts = minter.list_accounts(**accepted(minter.list_accounts, org_scope(row.spec or {}),
                                                           f"listing accounts for {row.vendor!r}"))
            except MintError as exc:
                raise HTTPException(502, str(exc)) from exc
        return {"organization": integration,
                "accounts": [{**a, "integration": children.get(a["id"]), "connected": a["id"] in children} for a in accounts]}

    @app.post("/integrations/{integration}/discover")
    def org_discover(integration: str, body: DiscoverBody, caller: Console):
        """Which of an organization's accounts bab can already reach, probed the vendor's way.
        AWS: every active account the hub can see is probed through the hub for the spoke role
        with the organization's external id (one id per organization, so one template deploys
        the role everywhere). Google Cloud: every active project under the folder or organization
        is read with bab's own identity; the ones granted the role pack answer. What a console
        registers next, without a person adding accounts one at a time."""
        reviewer(caller)
        with ledger.session() as s:
            row = integration_or_404(s, integration)
            if row.kind != "org":
                raise HTTPException(409, f"{integration!r} is not an organization")
            spec = dict(row.spec or {})
            minter = minters.get(row.vendor)
            if minter is None or not hasattr(minter, "list_accounts") or not hasattr(minter, "probe"):
                raise HTTPException(501, f"bab cannot discover accounts for {row.vendor!r}")
            hub = str(spec.get("hub_role_arn") or "")
            external_id = str(spec.get("external_id") or "")
            if hub and not external_id:
                raise HTTPException(409, f"{integration!r} has no external id; connect it again from a console that sets one")
            children = {child_key(c.spec or {}): c.id
                        for c in s.scalars(select(Integration).where(Integration.parent == integration))}
            try:
                accounts = minter.list_accounts(**accepted(minter.list_accounts, org_scope(spec),
                                                           f"listing accounts for {row.vendor!r}"))
            except MintError as exc:
                raise HTTPException(502, str(exc)) from exc
            now = settings.now()
            ledger.event(s, now, "integration.discover", caller.actor, integration=integration, accounts=len(accounts))
            s.commit()
        # The catalogue's noun for this cloud's unit (account, project, subscription) is the
        # probe's keyword on every lane but AWS's hub-and-spoke one.
        noun = cat.vendor(row.vendor).account or "account"

        def look(a: dict) -> dict:
            out = {**a, "integration": children.get(a["id"]), "connected": a["id"] in children,
                   "reachable": None, "reason": None}
            if hub:
                out["role_arn"] = f"arn:aws:iam::{a['id']}:role/{body.role_name}"
                ask = {"role_arn": out["role_arn"], "audience": spec.get("audience"), "hub_role_arn": hub,
                       "external_id": external_id}
            else:
                ask = {noun: a["id"]}
            if a.get("status") not in (None, "ACTIVE"):
                out["reason"] = f"{noun} is {a.get('status')}"
                return out
            if not hub:
                # Google Cloud: the tree came from `projects:search`, which lists only what bab's
                # identity may read, so every project here is reachable by construction. Probing
                # each one again (737 projects on 2026-11-09) took minutes and tripped Resource
                # Manager's rate limit, which marked readable projects "not granted".
                out["reachable"] = True
                return out
            try:
                minter.probe(**accepted(minter.probe, ask, f"a probe for {row.vendor!r}"))
                out["reachable"] = True
            except MintError as exc:
                out["reachable"], out["reason"] = False, str(exc)
            return out

        with ThreadPoolExecutor(max_workers=8) as pool:
            looked = list(pool.map(look, accounts))
        lane = ({"external_id": external_id, "role_name": body.role_name} if hub
                else {"parent": spec.get("parent_resource")})
        return {"organization": integration, **lane, "accounts": looked}

    @app.get("/integrations/{integration}/models")
    def integration_models(integration: str, caller: Console, location: str | None = None,
                           region: str | None = None):
        """The chat models a connected cloud offers, listed with the identity the probes use
        and cut to chat text models that are generally available: what an admin ticks for New
        agent. A Google Cloud row lists Vertex AI's publisher models for its Vertex project
        (`spec.models.project`, then `spec.identity.project`, then `spec.project`; `location`
        default global, the row's `spec.models.location` when set); an AWS row lists Bedrock's
        models in `region` (default us-east-1) through its role, the hub lane for an account
        under an organization. Any other vendor is 501; the vendor refusing is 502 with its
        own sentence."""
        reviewer(caller)
        with ledger.session() as s:
            row = integration_or_404(s, integration)
            spec = {k: v for k, v in dict(row.spec or {}).items() if v is not None}
            parent = s.get(Integration, row.parent) if row.parent else None
            if parent is not None and parent.kind == "org":
                spec = {"hub_role_arn": parent.spec.get("hub_role_arn"), "audience": parent.spec.get("audience"),
                        "external_id": parent.spec.get("external_id"), **spec}
        provider = PROVIDER_FOR.get(row.vendor)
        minter = minters.get(row.vendor)
        if provider is None or minter is None or not hasattr(minter, "list_models"):
            raise HTTPException(501, f"bab cannot list models for {row.vendor!r}")
        models_spec = spec.get("models") if isinstance(spec.get("models"), dict) else {}
        identity_spec = spec.get("identity") if isinstance(spec.get("identity"), dict) else {}
        try:
            if provider == "vertex_ai":
                project = str(models_spec.get("project") or identity_spec.get("project") or spec.get("project") or "").strip()
                if not project:
                    raise HTTPException(409, f"{integration!r} names no Vertex AI project; connect it again naming one")
                where = str(location or models_spec.get("location") or "global").strip()
                listed = minter.list_models(project=project, location=where,
                                            service_account=str(spec.get("service_account") or "") or None)
            else:
                if row.kind == "org":
                    raise HTTPException(409, f"{integration!r} is an organization; ask for one of its accounts' models")
                where = str(region or models_spec.get("region") or "us-east-1").strip()
                listed = minter.list_models(region=where, role_arn=spec.get("role_arn"),
                                            spoke_role_arn=spec.get("spoke_role_arn"), hub_role_arn=spec.get("hub_role_arn"),
                                            external_id=spec.get("external_id"),
                                            audience=str(spec.get("audience") or "") or DEFAULT_AUDIENCE)
        except MintError as exc:  # the vendor's sentence, whether it refused or did not answer
            raise HTTPException(502, str(exc)) from exc
        return {"integration": integration, "provider": provider, "models": listed,
                "fetched_at": rfc3339(settings.now())}

    @app.delete("/integrations/{integration}")
    def delete_integration(integration: str, caller: Console):
        """Disconnect: the row, every active grant on it (revoked), every request still waiting
        on it (withdrawn), and every tuple naming it (room link, ceilings, grants). Leases already
        minted run out on their own; a key kept across leases is deleted, and so is the credential
        the connection was made with, where its vendor keeps one. A row that is not there is 404
        whoever asks: that it is absent is no secret from a caller holding the console token."""
        with ledger.session() as s0:
            row0 = integration_or_404(s0, integration)
        if row0.vendor != AGENTS_VENDOR:
            reviewer(caller)
        now = settings.now()
        with ledger.session() as s:
            row = integration_or_404(s, integration)
            children = list(s.scalars(select(Integration.id).where(Integration.parent == integration)))
            if children:
                what = "accounts" if row.kind == "org" else "integrations"
                raise HTTPException(409, f"{integration!r} still has {what} under it: {', '.join(children)}; disconnect those first")
            revoked, _ = disconnect(s, row, caller.actor, now)
            try:
                gone = [t for t in store.read_all() if t.object == obj(integration)]
                store.delete(gone)
            except StoreError as exc:
                raise HTTPException(503, f"the store cannot answer: {exc}") from exc
            ledger.event(s, now, "integration.removed", caller.actor, integration=integration,
                         grants_revoked=revoked, tuples_deleted=len(gone))
            s.commit()
        forget = getattr(minters.get(row0.vendor), "forget", None)
        if forget is not None:
            forget(integration)
        return {"removed": integration, "grants_revoked": revoked, "tuples_deleted": len(gone)}

    @app.get("/integrations")
    def list_integrations(caller: Console):
        """Every connected integration and its ceiling: what a picker may offer. A child row (an
        account under its organization, a repository set under its connection) names its `parent`
        and is kind `account`; a console lists it under that parent. A row's `tool_rules`,
        `sign` and `tools` (the tools its server offers, names and descriptions as kept) are
        listed as they were saved, null for a row without.

        `write` is how write access is asked for on the row, `choice` or `assistant`
        (`write_on`: its own word, else its parent's, else its vendor's default, and `choice`
        for a vendor with no change to ask for); `write_set` is the row's own word, null
        when it leaves that to its vendor. `not_offered` names the vendor's permissions a
        page does not offer on this row because of it: every whole write permission on an
        `assistant` row, none on a `choice` one. It is beside `ceiling` because it is read
        with it, and it is apart from the catalogue's `hidden`, which is the same on every
        connection."""
        with ledger.session() as s:
            rows = list(s.scalars(select(Integration).order_by(Integration.id)))
        specs = {r.id: r.spec for r in rows}

        def write(row: Integration) -> str:
            return write_on(row.vendor, row.spec, specs.get(row.parent) if row.parent else None)

        def credential_kept(row: Integration) -> bool | None:
            has = getattr(minters.get(row.vendor), "has_credential", None)
            return None if has is None else has(row.id)

        return {"integrations": [{"integration": r.id, "vendor": r.vendor, "ceiling": list(r.ceiling),
                                  "kind": r.kind, "parent": r.parent,
                                  "name": str((r.spec or {}).get("name") or r.id),
                                  "account_id": (r.spec or {}).get("account_id"),
                                  # A Google Cloud project row names its project; an organization row its
                                  # folder or organization, which a console shows next to the grant to make.
                                  "project": (r.spec or {}).get("project"),
                                  # An Azure row names its subscription, and the app registration it
                                  # signs in as when it names one: neither is a secret.
                                  **({"subscription": (r.spec or {}).get("subscription"),
                                      "tenant_id": (r.spec or {}).get("tenant_id"),
                                      "client_id": (r.spec or {}).get("client_id")} if r.vendor == "azure" else {}),
                                  "parent_resource": (r.spec or {}).get("parent_resource") if r.kind == "org" else None,
                                  # A service child's repository set, so a console can show what it narrows to.
                                  "repositories": list((r.spec or {}).get("repositories") or []) or None,
                                  # Or every repository the connection can see, for Read alone.
                                  "all_repositories": every_repository(r.spec),
                                  # An organization's hub ARN is not a secret; a console needs it to
                                  # render the trust a member account's role must carry.
                                  "hub_role_arn": (r.spec or {}).get("hub_role_arn") if r.kind == "org" else None,
                                  "external_id": (r.spec or {}).get("external_id") if r.kind == "org" else None,
                                  # Whether one is kept, for a vendor connected with a credential of
                                  # its own (None for any other). Never the credential.
                                  "credential_kept": credential_kept(r),
                                  # Its rules, whole, so the room can show and edit what it set.
                                  "tool_rules": (r.spec or {}).get("tool_rules"),
                                  "sign": (r.spec or {}).get("sign"),
                                  # The tools its server offers, as the room sent them: what the
                                  # service holds for a change that names its tools.
                                  "tools": (r.spec or {}).get("tools"),
                                  # How write is asked for there, the row's own word on it, and
                                  # the whole write permissions a page leaves out because of it.
                                  "write": write(r), "write_set": write_set(r.spec),
                                  "not_offered": list(cat.not_offered(r.vendor, write(r))),
                                  "created_at": r.created_at.isoformat(), "updated_at": r.updated_at.isoformat()}
                                 for r in rows]}

    @app.get("/agents")
    def list_agents(caller: Console):
        with ledger.session() as s:
            rows = list(s.scalars(select(AgentRow).order_by(AgentRow.name)))
        return {"agents": [{"name": r.name, "team": r.team, "namespace": r.namespace,
                            "service_account": r.service_account} for r in rows]}

    @app.delete("/agents/{agent}")
    def delete_agent(agent: str, caller: Console):
        """The room says an agent is gone, and everything it held goes with it: every active
        grant it holds on any integration (revoked, the tuples deleted, a credential in hand
        ended where the vendor allows it), every request still waiting for it (withdrawn), its
        repository sets (the child named `<connection>-<agent>` under a service connection) and
        its `agents` integration (so nobody is left allowed to talk to it). Like the topology,
        this is the room's own fact: the console token is the authority and the actor is
        recorded. It is refused while the topology still lists the agent (409: push the
        topology without it first), so it cannot take a living agent's grants. A set another
        agent still holds a level on, or is waiting for one on, is kept and named. Calling it
        again finds nothing and answers zeros."""
        now = settings.now()
        with ledger.session() as s:
            if s.get(AgentRow, agent) is not None:
                raise HTTPException(409, f"{agent!r} is still one of the room's agents; push the topology without it first")
            held = ledger.active_grants(s, agent)
            for g in held:
                g.revoked_at, g.revoked_by = now, caller.actor
            revoked = len(held)
            withdrawn = 0
            for req in s.scalars(select(Request).where(Request.agent == agent, Request.kind != "repositories",
                                                       Request.status == "pending")):
                req.status, req.decided_at, req.decided_by = "withdrawn", now, caller.actor
                req.reason = "the agent was removed before this was decided"
                withdrawn += 1
            s.flush()

            def others(integration: str) -> list[str]:
                """Who else holds a level on an integration, or waits for one."""
                return sorted(({g.agent for g in ledger.active_grants_on(s, integration)}
                               | {r.agent for r in asked_levels(s, integration)}) - {agent})

            going: list[Integration] = []
            kept: list[str] = []
            for row in s.scalars(select(Integration).where(Integration.parent.is_not(None)).order_by(Integration.id)):
                if row.vendor not in REPOSITORY_SET_VENDORS or row.id != f"{row.parent}-{agent}":
                    continue
                if others(row.id):
                    kept.append(row.id)
                else:
                    going.append(row)
            own = s.get(Integration, agent)
            if own is not None and own.vendor == AGENTS_VENDOR:
                # Nothing hangs under an agent's row; one that somehow does is left for a person.
                if s.scalar(select(Integration.id).where(Integration.parent == own.id).limit(1)) is None:
                    going.append(own)
                else:
                    kept.append(own.id)
            removed = sorted(r.id for r in going)
            # A pick of repositories names the first agent on its set. On a set that stays, it
            # is handed to whoever is left there, or taken back when nobody is.
            for req in s.scalars(select(Request).where(Request.agent == agent, Request.kind == "repositories",
                                                       Request.status == "pending")):
                if req.integration in removed:
                    continue
                left = others(req.integration)
                if left:
                    req.agent = left[0]
                    continue
                req.status, req.decided_at, req.decided_by = "withdrawn", now, caller.actor
                req.reason = "the agent was removed before this was decided"
                withdrawn += 1
            for row in going:
                more, taken = disconnect(s, row, caller.actor, now)
                revoked, withdrawn = revoked + more, withdrawn + taken
            objects = {obj(i) for i in removed}
            try:
                gone = [t for t in store.read_all()
                        if t.object in objects or (t.user == f"agent:{agent}" and t.object.startswith("integration:"))]
                store.delete(gone)
            except StoreError as exc:
                raise HTTPException(503, f"the store cannot answer: {exc}") from exc
            pairs = sorted({(g.agent, g.integration) for g in held})
            ended = sum(end_live(s, a, i, now) for a, i in pairs)
            out = {"agent": agent, "grants_revoked": revoked, "requests_withdrawn": withdrawn,
                   "integrations_removed": len(removed), "tuples_deleted": len(gone), "leases_ended": ended,
                   "removed": removed, "kept": sorted(kept)}
            if revoked or withdrawn or removed or gone or ended:
                ledger.event(s, now, "agent.removed", caller.actor, **out)
            s.commit()
        forget_live(pairs)
        log.info("agent %s removed by %s: grants -%d, requests -%d, integrations -%d, tuples -%d", agent,
                 caller.actor, revoked, withdrawn, len(removed), len(gone))
        return out

    @app.get("/integrations/{integration}/shapes")
    def integration_shapes(integration: str, _: Console, agent: str | None = Query(default=None, max_length=100)):
        """The write shapes a connection could take: the changes that are asked for one
        scope at a time. Each says what it is (`label`, `say`, `does_not_open`), the family
        that holds it (`family`: `rest`, `aws` or `carried`), what a request names
        (`dimensions`: how values are given, how many a request is meant to name, what
        leaving one out means, an example), how long a grant may last (`days`), and whether
        it can be asked for here (`offered`, with `why_not` in a sentence when it cannot).
        A carried shape says the tools it can open (`tools`), or for one whose tools are
        the scope's own values, the dimension that names them (`tools_named_by`). A vendor
        with no shape answers an empty list and says so in `why_not`.

        `write` says how write access is asked for on the connection, `choice` or
        `assistant` (`write_on`). The shapes are offered either way: on a `choice`
        connection a whole write permission can be asked for too, and the narrower way
        is still here.

        With `agent`, a shape that is asked for on an agent's own set and not on this
        connection (a GitHub connection, which keeps no set of repositories) names that
        agent's own set: the row and the answer carry its id as `ask_on`, null when the
        agent has no set there yet, and `why_not` says which. Without `agent` the answer
        says only that it is asked for on an agent's own set, and has no `ask_on`."""
        asked_for = (agent or "").strip()
        with ledger.session() as s:
            integ = integration_or_404(s, integration)
            vendor, kind, held = integ.vendor, integ.kind, list(integ.ceiling or [])
            way = write_of_row(s, integ)
            mint_spec = mint_spec_of(s, integ)
            # The agent's own set under this connection, as the room names one: `<connection>-<agent>`.
            own = s.get(Integration, f"{integration}-{asked_for}") if asked_for else None
            own_set = own.id if own is not None and own.parent == integration and own.vendor == vendor else None
        label = cat.vendor(vendor).label or vendor
        found = cat.shapes_for(vendor)
        elsewhere: set[str] = set()  # the shapes that are asked for on the agent's own set

        def why_not(action) -> str | None:
            if kind == "org":
                return f"{integration} is an organization: a change is asked for on one of the accounts under it"
            # A family may say a shape has nothing to be held to on this row (`unset_why`).
            unset = getattr(shapes.family_of(action.shape), "unset_why", lambda *_: None)(action.shape, integration, mint_spec)
            if unset and asked_for:
                elsewhere.add(action.name)
                lead = unset.split(": ", 1)[0]
                return (f"{lead}: for {asked_for} it is asked for on {own_set}" if own_set else
                        f"{lead}: {asked_for} has no set of its own under {integration} yet")
            if unset:
                return unset
            if action.name not in held:
                return (f"{integration} grants nothing to agents as it is saved: an admin saves the connection with "
                        "what agents may hold there")
            return cannot_lease(vendor, integration)

        out = []
        for action in found:
            why = why_not(action)
            # What a family says of a shape besides: a custom change is marked, and comes last.
            marks = getattr(shapes.family_of(action.shape), "marks", lambda _action: {})(action)
            out.append({**shapes.described(action), "family": action.shape.family, **marks, "offered": why is None,
                        "why_not": why, **({"ask_on": own_set} if action.name in elsewhere else {})})
        out.sort(key=lambda row: bool(row.get("custom")))
        return {"integration": integration, "vendor": vendor, "write": way, "shapes": out,
                "why_not": None if found else f"{label} has no change that can be asked for this way yet",
                **({"ask_on": own_set if elsewhere else None} if asked_for else {})}

    @app.post("/integrations/{integration}/scope-values")
    def integration_scope_values(integration: str, body: ScopeValuesBody, caller: Console):
        """The real values one dimension of a write shape can be, for one agent: up to 50
        `{value, label}` and `truncated`. A `listed` dimension is read with the connection's
        own access for that agent, as the shape's `list` says (`scope_readers`): the values
        are the ones that access reaches, and `search` (plain words) narrows them. An `enum`
        dimension answers its values. A `pattern` dimension has none to list: 422 with what
        one looks like. No credential is in the answer, the event or a log line."""
        now = settings.now()
        with ledger.session() as s:
            integ = integration_or_404(s, integration)
            action = cat.action(body.shape)
            if action is None or action.shape is None or action.vendor != integ.vendor:
                raise HTTPException(422, f"{body.shape[:64]} is not offered yet: no change of that name can be asked "
                                         f"for on {integration}")
            d = action.shape.dimension(body.dimension)
            if d is None:
                raise HTTPException(422, f"{body.dimension} is not something {action.label or action.name} is narrowed "
                                         f"by; it takes {', '.join(x.name for x in action.shape.dimensions)}")
            if d.values == "pattern":
                raise HTTPException(422, f"{d.name} is written, not picked from a list. {d.about} One looks like {d.example}")
            if d.values == "enum":
                return {"integration": integration, "shape": action.name, "dimension": d.name,
                        "values": [{"value": v, "label": v} for v in d.enum], "truncated": False}
            search = (body.search or "").strip()
            if search and not shapes.SEARCH.match(search):
                raise HTTPException(422, "search is plain words: letters, digits, spaces and . _ -, at most 80 characters")
            why = cannot_lease(integ.vendor, integration)
            if why:
                raise HTTPException(409, why)
            vendor, mint_spec = integ.vendor, mint_spec_of(s, integ)
        try:
            made = list_credential(vendor, action.shape.family, body.agent, integration, mint_spec, d.listing)
            values, truncated = importlib.import_module(SCOPE_READERS[action.shape.family]).scope_values(
                cat, vendor, integration, body.agent, made, d.listing, search=search, within=(body.within or "").strip())
        except shapes.ListError as exc:
            # 502: the vendor could not be read. A reader may say otherwise (`status`): a
            # connection that keeps no list of its own is 409.
            raise HTTPException(getattr(exc, "status", 502), f"the {d.name}s could not be read: {exc}") from exc
        with ledger.session() as s:
            ledger.event(s, now, "scope.listed", caller.actor, agent=body.agent, integration=integration,
                         shape=action.name, dimension=d.name, values=len(values), truncated=truncated)
            s.commit()
        return {"integration": integration, "shape": action.name, "dimension": d.name, "values": values,
                "truncated": truncated}

    @app.post("/requests/check")
    def check_request(body: ScopeCheckBody, _: Console):
        """What a scoped request would be, before it is filed: whether it can be (`ok`),
        what stops it (`problems`, each a sentence with the dimension it is about), how it
        could be narrower (`suggestions`, with real values to offer where a list has some),
        what its reviewer would be shown as wider than it needs to be (`flags`), the line a
        reviewer reads (`said`), the exact things it would open (`opens`), what it would not
        (`does_not_open`) and how long it would last (`days`, `expires`, `term`). The same
        function decides at filing. Nothing is written."""
        now = settings.now()
        with ledger.session() as s:
            integ = integration_or_404(s, body.integration)
            checked = check_scoped(s, body.agent, integ, [body.shape], body.scope, reason=body.reason, days=body.days,
                                   widened_because=body.widened_because, now=now, offer=True)
        return checked.answer()

    @app.post("/requests", status_code=201)
    def post_request(body: RequestBody, caller: Console):
        """Ask for permissions on an integration: 201 and the request. A permission the agent
        already holds there through a level is left out, and named under `already_held`
        with the level that holds it. When that is every permission asked for, no request
        is made: the answer is 200, shaped as a request with no id and status `held`.

        With `scope` it is a scoped request (kind `scoped`): `permissions` names one write
        shape, and `shapes.check` decides whether it is filed, as `POST /requests/check`
        answers beforehand. What is not a real request is 422 with the first problem's
        sentence; a scope that is wider than it needs to be is filed with its flags. A
        write shape asked for with no scope is 422 with a sentence that names the scoped way.

        A whole write permission (above the read tier, with no shape) is asked for here as
        any permission is on a connection where write is asked for by choice. On one where
        it is asked for through an assistant (`write_on`) it is 422 with a sentence that
        names the changes to ask for instead (`as_a_change`), and nothing is filed. A grant
        that names such a permission is not touched by either: it works to its own end."""
        now = settings.now()
        with ledger.session() as s:
            # Locked, as a pick is: the set cannot become every repository between this read and the commit.
            integ = s.get(Integration, body.integration, with_for_update=True)
            if integ is None:
                raise HTTPException(404, f"no integration {body.integration!r}")
            if body.scope is not None:
                # A scoped request: the same check the check route runs, and nothing is
                # filed that it refuses. What it flags is kept on the request for its reviewer.
                reason = body.reason if (body.reason or "").strip() else body.note
                checked = check_scoped(s, body.agent, integ, body.permissions, body.scope, reason=reason,
                                       days=body.days, widened_because=body.widened_because, now=now, offer=False)
                if not checked.ok:
                    raise HTTPException(422, checked.problems[0]["sentence"])
                req = Request(agent=body.agent, integration=body.integration, permissions=[checked.shape],
                              requested_by=caller.actor, note=reason.strip(), kind="scoped", created_at=now,
                              scope=checked.scope)
                s.add(req)
                ledger.event(s, now, "request.created", caller.actor, agent=body.agent, integration=body.integration,
                             permissions=1, request_kind="scoped", shape=checked.shape, scope=checked.scope)
                s.commit()
                return request_summary(req)
            acts = permissions_or_422(body.permissions, integ.vendor)
            whole = next((a for a in acts if a.shape is not None), None)
            if whole is not None:
                raise HTTPException(422, f"{whole.label or whole.name} is granted for a scope and never whole: ask "
                                         f"for it with scope, naming {', '.join(d.name for d in whole.shape.dimensions)}"
                                         "; POST /requests/check says what a scope would open before it is filed")
            if write_of_row(s, integ) == "assistant":
                # Write is asked for one change at a time here: no whole write permission is filed.
                unoffered = [a.name for a in acts if a.name in cat.not_offered(integ.vendor, "assistant")]
                if unoffered:
                    raise HTTPException(422, as_a_change(body.integration, integ.vendor, unoffered))
            over = beyond_read(a.name for a in acts) if every_repository(integ.spec) else []
            if over:
                raise HTTPException(409, f"{EVERY} is for Read alone: {', '.join(over)} needs a picked set of repositories")
            # A permission the agent already holds there through a level is not asked for again.
            held = already_held(s, body.agent, body.integration, [a.name for a in acts], now)
            acts = [a for a in acts if a.name not in held]
            if not acts:
                # Nothing is left to decide, so no request is made: the answer has a request's
                # keys, no id, and says which level holds each permission.
                ledger.event(s, now, "request.already_held", caller.actor, agent=body.agent,
                             integration=body.integration, permissions=held)
                s.commit()
                return JSONResponse(status_code=200, content={
                    "id": None, "agent": body.agent, "integration": body.integration, "permissions": [], "tiers": {},
                    "kind": "standing", "status": "held", "requested_by": caller.actor, "note": body.note,
                    "created_at": now.isoformat(), "decided_at": None, "decided_by": None, "reason": None,
                    "outcome": {p: held_sentence(p, level) for p, level in held.items()}, "proposal": None,
                    "already_held": held})
            req = Request(agent=body.agent, integration=body.integration, permissions=[a.name for a in acts],
                          requested_by=caller.actor, note=body.note, created_at=now)
            s.add(req)
            ledger.event(s, now, "request.created", caller.actor, agent=body.agent, integration=body.integration,
                         permissions=len(acts), **({"already_held": held} if held else {}))
            s.commit()
            return {**request_summary(req), **({"already_held": held} if held else {})}

    @app.get("/requests")
    def list_requests(_: Console, status: str = Query(default="pending"), agent: str | None = None):
        with ledger.session() as s:
            if expire_stale(s, settings.now()):
                s.commit()
            q = select(Request).where(Request.status == status) if status != "all" else select(Request)
            if agent:
                q = q.where(Request.agent == agent)
            return {"requests": [request_summary(r) for r in s.scalars(q.order_by(Request.id))]}

    @app.post("/requests/{request_id}/withdraw")
    def withdraw_request(request_id: int, caller: Console, body: WithdrawBody | None = None):
        """Take a waiting request back: 200 and the request, now `withdrawn`. It is the
        requester's own end for a request, where a denial is a reviewer's: nothing is
        granted, nothing is revoked, and no reviewer is asked. Any kind of request can be
        taken back (ordinary, scoped, a pick of repositories, an hour's lease), and only
        while it is pending: one already decided or taken back is 409 with what it is,
        one that is not there 404.

        Whoever may file may take back. A request is filed through the console, which has
        settled that its caller may ask for that agent before it calls (this service keeps
        no list of owners), so the same door takes one back: the person who filed it, or
        anyone else the room lets ask for that agent. The `request.withdrawn` event says
        who did, who had filed it, and whether the two are the same (`own`). `reason`, when
        the body says one, is kept as the request's reason."""
        now = settings.now()
        said = ((body.reason if body is not None else None) or "").strip()
        with ledger.session() as s:
            req = s.get(Request, request_id, with_for_update=True)
            if req is None:
                raise HTTPException(404, f"no request {request_id}")
            if req.status != "pending":
                raise HTTPException(409, f"request {request_id} is {req.status}: only a request that is still waiting "
                                         "can be taken back")
            if req.kind == "repositories":
                req.permissions = levels_on(s, req.integration)  # frozen, as when a pick is decided
            req.status, req.decided_at, req.decided_by = "withdrawn", now, caller.actor
            req.reason = said or "taken back before it was decided"
            own = (req.requested_by or "").strip().lower() == caller.actor
            ledger.event(s, now, "request.withdrawn", caller.actor, request=req.id, agent=req.agent,
                         integration=req.integration, request_kind=req.kind, permissions=len(req.permissions or []),
                         requested_by=req.requested_by, own=own,
                         **({"shape": (req.permissions or [None])[0]} if req.kind == "scoped" else {}))
            s.commit()
            return request_summary(req)

    @app.post("/requests/decide")
    def decide(body: DecideBody, caller: Console):
        """A reviewer's verdict on a batch of requests. One caller on no team may approve: the
        room, deciding the default it asked for itself (`room_default_or_403`). It holds neither
        flag below, so nothing a reviewer's team opens (the destroy tier, a pick of
        repositories) is open to it even if the gate were wrong.

        A level in a request is granted first. The grants the agent holds on that connection
        for what the level covers are ended in the same step (`supersede`, one
        `grant.superseded` event a level, listed under `superseded` in the result), and a
        permission in the request that a level the agent now holds covers is not granted
        beside it: its outcome says which level holds it.

        Where a room sets `reviewer_not_requester`, a reviewer's approval of a request they
        raised themselves is skipped with a sentence and the request stays pending.

        A level request that waited longer than `request_ttl_hours` has lapsed (`expire_stale`,
        run first, so even one never listed lapses here): it is skipped with `EXPIRED_REQUEST`,
        and so is a denial of it, whatever else is in the batch. Whoever still wants it files it again.

        A scoped request is approved as one grant with its scope (`decide_scoped`). Decided
        by itself, its approval may carry `scope`, the request's own with values taken away
        or with a dimension it left open held to values, never with a value added to one it
        named, and `days`, 1 to 365 for an end or null for none. The `request.decided`
        event says each scoped request's scope as filed and as granted."""
        who = {"admin": is_member(caller.actor, settings.admin_team),
               "security": is_member(caller.actor, settings.security_team)}
        by_room = not (who["admin"] or who["security"])
        if body.verdict == "deny" and not (body.reason or "").strip() and not by_room:
            raise HTTPException(422, "a denial needs a reason")
        now = settings.now()
        results = []
        own: list[str] = []  # the caller's own requests, when a room holds those back (`reviewer_not_requester`)
        changed: set[tuple[str, str]] = set()
        scoped: list[dict] = []  # each scoped request decided here: its scope as filed and as granted
        narrows = body.scope is not None or "days" in body.model_fields_set
        if narrows and (body.verdict != "approve" or len(body.ids) != 1):
            raise HTTPException(422, "scope and days are set on the approval of one scoped request: decide it by itself")
        with ledger.session() as s:
            expire_stale(s, now)
            if by_room:
                room_default_or_403(s, body, caller)
            if narrows and getattr(s.get(Request, body.ids[0]), "kind", None) != "scoped":
                raise HTTPException(422, "scope and days are set on the approval of one scoped request: decide it by itself")
            for rid in body.ids:
                req = s.get(Request, rid)
                if req is not None and req.status == "expired":
                    # Lapsed, here or earlier: no verdict on it is taken, a denial included.
                    results.append({"id": rid, "status": "skipped", "reason": EXPIRED_REQUEST})
                    continue
                if req is None or req.status != "pending":
                    results.append({"id": rid, "status": "skipped", "reason": "not a pending request"})
                    continue
                if (settings.reviewer_not_requester and body.verdict == "approve" and not by_room
                        and (req.requested_by or "").strip().lower() == caller.actor):
                    # Left pending for another reviewer. A denial is theirs to give: it grants nothing.
                    results.append({"id": rid, "status": "skipped", "reason": OWN_REQUEST})
                    own.append(rid)
                    continue
                if body.verdict == "deny":
                    req.status, req.decided_at, req.decided_by, req.reason = "denied", now, caller.actor, body.reason
                    results.append({"id": rid, "status": "denied"})
                    if req.kind == "scoped":
                        scoped.append({"id": rid, "shape": (req.permissions or [None])[0], "filed": req.scope,
                                       "granted": None})
                    continue
                if req.kind == "scoped":
                    filed = req.scope
                    made = decide_scoped(s, req, body, caller.actor, now)
                    req.decided_at, req.decided_by, req.reason = now, caller.actor, body.reason
                    result = {"id": rid, "status": req.status, "outcome": req.outcome}
                    scoped.append({"id": rid, "shape": (req.permissions or [None])[0], "filed": filed, **made})
                    if made["granted"] is not None and (req.agent, req.integration) not in changed:
                        changed.add((req.agent, req.integration))
                        result["leases_ended"] = end_live(s, req.agent, req.integration, now)
                    results.append(result)
                    continue
                if req.kind == "repositories":
                    holders = apply_repositories(s, req, who, caller.actor, now)
                    req.decided_at, req.decided_by, req.reason = now, caller.actor, body.reason
                    result = {"id": rid, "status": req.status, "outcome": req.outcome}
                    if req.status == "approved":
                        every = bool((req.proposal or {}).get("all"))
                        ledger.event(s, now, "integration.put", caller.actor, integration=req.integration,
                                     request=req.id, repositories=0 if every else len(req.outcome), every=every)
                        fresh = {(a, req.integration) for a in holders} - changed
                        result["leases_ended"] = sum(end_live(s, a, i, now) for a, i in sorted(fresh))
                        changed |= fresh
                    results.append(result)
                    continue
                on = s.get(Integration, req.integration)
                over = beyond_read(req.permissions) if on is not None and every_repository(on.spec) else []
                if over:  # asked before the set became every repository
                    req.outcome = {p: f"refused: {EVERY} is for Read alone" for p in over}
                    req.permissions = [p for p in req.permissions if p not in over]
                destroy = [p for p in req.permissions if (cat.action(p) and cat.action(p).tier == "destroy")]
                if destroy and not who["security"]:
                    req.outcome = {**(req.outcome or {}), **{p: "refused: the destroy tier needs the security team" for p in destroy}}
                    req.permissions = [p for p in req.permissions if p not in destroy]
                expires = (now + timedelta(hours=LEASE_REQUEST_HOURS)) if req.kind == "lease" else "tier"
                # Levels first: what one of them covers is then held through it, so it is not
                # granted beside it, whether it was held before or is asked for in this request.
                levels = [p for p in req.permissions if getattr(cat.action(p), "level", "")]
                lasting = req.kind != "lease"  # an hour's grant holds nothing in another's place
                outcome: dict[str, str] = {}
                held: dict[str, str] = {}
                up: list[str] = []
                # The level that covers every read goes first, so an area asked for beside it
                # is held through it and not granted beside it.
                for p in sorted(levels, key=lambda p: cat.action(p).level != "all"):
                    held |= already_held(s, req.agent, req.integration, [p], now) if lasting else {}
                    if p not in held:
                        outcome |= write_grants(s, req, caller.actor, now, expires, [p])
                        up += [p] if outcome.get(p) == "granted" else []
                superseded = supersede(s, req, up, caller.actor, now) if up else {}
                rest = [p for p in req.permissions if p not in levels]
                held |= already_held(s, req.agent, req.integration, rest, now) if lasting else {}
                outcome |= {p: held_sentence(p, level) for p, level in held.items()}
                rest = [p for p in rest if p not in held]
                if rest:
                    outcome |= write_grants(s, req, caller.actor, now, expires, rest)
                # In the order they were asked for.
                outcome = {p: outcome[p] for p in req.permissions if p in outcome}
                req.outcome = {**(req.outcome or {}), **outcome}
                granted = [p for p, o in req.outcome.items() if o == "granted"]
                req.status = "approved" if granted or held else "refused"
                req.decided_at, req.decided_by, req.reason = now, caller.actor, body.reason
                result = {"id": rid, "status": req.status, "outcome": req.outcome,
                          **({"superseded": superseded} if superseded else {})}
                if granted and (req.agent, req.integration) not in changed:
                    # The agent now holds more here than the credential in its hand carries:
                    # that one is ended, so the next call gets one with the new access instead
                    # of failing on the old one until its hour is up.
                    changed.add((req.agent, req.integration))
                    result["leases_ended"] = end_live(s, req.agent, req.integration, now)
                results.append(result)
            ledger.event(s, now, "request.decided", caller.actor, verdict=body.verdict, ids=body.ids,
                         **({"room_default": True} if by_room else {}), **({"own_request": own} if own else {}),
                         **({"scoped": scoped} if scoped else {}))
            s.commit()
        forget_live(changed)
        return {"results": results}

    @app.get("/agents/{agent}/grants")
    def agent_grants(agent: str, _: Console):
        cutoff = rfc3339(settings.now())
        with ledger.session() as s:
            return {"agent": agent, "grants": [
                {**grant_summary(g, s), "state": "expired" if (g.expires_at and g.expires_at <= cutoff) else "active"}
                for g in ledger.active_grants(s, agent)]}

    @app.get("/agents/{agent}/talks-to")
    def agent_talks_to(agent: str, _: Console):
        """The agents this one may ask for help: every active, ungated `a2a_ask` grant it holds
        on an `agents` integration (one per target agent, id = its name). What the switchboard
        reads to build its dispatch pairs; one query, no store round trip."""
        cutoff = rfc3339(settings.now())
        with ledger.session() as s:
            names = s.scalars(
                select(GrantRow.integration).join(Integration, Integration.id == GrantRow.integration)
                .where(Integration.vendor == AGENTS_VENDOR, GrantRow.agent == agent, GrantRow.permission == A2A_ASK,
                       GrantRow.gated.is_(False), GrantRow.revoked_at.is_(None),
                       or_(GrantRow.expires_at.is_(None), GrantRow.expires_at > cutoff))
                .distinct().order_by(GrantRow.integration))
            return {"agent": agent, "talks_to": list(names)}

    @app.delete("/grants/{grant_id}")
    def revoke(grant_id: int, caller: Console, on_behalf_of: str | None = Query(default=None, max_length=320)):
        """End one grant. A reviewer may, and so may the room acting as itself
        (`Settings.room_actor`, the actor it sends on the calls nobody on a team clicked):
        an agent's owner giving a permission back needs no review, since it only takes
        access away, and the room has settled who the owner is before it asks. Any other
        caller is refused as before. `on_behalf_of` is the person the room is asking for;
        it is written to the `grant.revoked` event beside `by_room`, and decides nothing.
        The credential the agent holds there is ended either way.
        A scoped grant is one of several an agent may hold of a write shape on a connection:
        its row ends, and the tuple they share is settled (`settle_shape`), so the others
        keep working and the last one to go takes the tuple with it."""
        by_room = caller.actor == settings.room_actor
        if not by_room:
            reviewer(caller)
        asked_for = (on_behalf_of or "").strip() or None
        now = settings.now()
        with ledger.session() as s:
            g = s.get(GrantRow, grant_id)
            if g is None or g.revoked_at is not None:
                raise HTTPException(404, "no such active grant")
            rel = f"{g.permission}_gated" if g.gated else g.permission
            try:
                if isinstance(g.scope, dict):
                    # A scoped grant shares its tuple with the agent's other grants of the
                    # shape there: the row ends, and the tuple stays for as long as one of
                    # those is in force.
                    g.revoked_at, g.revoked_by = now, caller.actor
                    settle_shape(s, g.agent, g.permission, g.integration, now)
                else:
                    store.delete([Tuple(f"agent:{g.agent}", rel, obj(g.integration), g.expires_at)])
            except StoreError as exc:
                raise HTTPException(503, f"the store cannot answer: {exc}") from exc
            g.revoked_at, g.revoked_by = now, caller.actor
            # A credential the agent still holds there is ended where the vendor allows it:
            # the next call mints afresh, narrower, or gets nothing.
            ended = end_live(s, g.agent, g.integration, now)
            ledger.event(s, now, "grant.revoked", caller.actor, grant=grant_id, agent=g.agent,
                         permission=g.permission, leases_ended=ended, **({"by_room": True} if by_room else {}),
                         **({"on_behalf_of": asked_for} if asked_for else {}))
            s.commit()
        forget_live([(g.agent, g.integration)])
        return {"revoked": grant_id, "leases_ended": ended}

    def lease_for(agent: str, body: LeaseBody, via: str | None, after: BackgroundTasks | None = None) -> dict:
        """One lease, for `agent`: the grant checks, the live-credential cache, the mint and the
        ledger row are the same whether the agent asked with its own token (via None), the
        tool gateway asked for it (via "gateway"), a carried call needed it (via "proxy") or
        one of bab's own tools did (via "tools"). The caller is settled before this runs.
        A connection whose minter is `carried_only` is leased to a carried call alone, and
        one whose minter is `tools_only` to bab's own tools alone: every other caller is
        answered 409 in a sentence, before a grant is checked or a credential read.
        A level is leased by its own name: the answer and the ledger row say the level, and
        the minter is handed it with the permissions it covers (`minted_from`). A lease
        that names a permission the agent holds only through a level is given that
        permission, and no more of the level than that.
        A write shape is leased only while a scoped grant of it is in force, and, where
        its scope is held by bab's own tools alone (`shapes.Family.tools_alone`), only to
        them: any other caller's lease leaves it out and names it under `refused`. One
        whose scope the carrier holds (`carrier_alone`, bab/carried.py) is leased to a
        carried call alone. Where such a shape says the credential itself is made for the
        scope (`bind.carried.credential`), it is leased only by name, never in a lease on
        everything, and the credential is made from the connection's settings with the
        scopes in force in their place (`narrowed`): a GitHub token for a change is for
        the repositories its scopes name and the permissions the shape needs. Such a
        credential is kept apart from one made for other scopes.
        A shape whose scope is written into the credential itself (`own_session`: AWS) is
        leased only by a lease that names it and nothing else, and so is a shape of a
        vendor whose changes run as another identity than its reads (the minter's
        `changes_apart`: Google Cloud), so no read is made with the token a change is. The minter is handed the
        scoped grants in force (`scopes`), the answer names their ids under `scopes`, and
        a credential made for one set of grants is never handed out for another."""
        now = settings.now()
        context = {"current_time": rfc3339(now)}
        if after is not None:
            after.add_task(settle_kept, now)
        with ledger.session() as s:
            end_expired(s, now)
            if body.on_behalf_of:
                # The second wall (the runtime is the first): whatever either side holds, a
                # task that arrived from another agent gets no credential. Recorded, refused.
                ledger.event(s, now, "lease.refused", agent, agent=agent, integration=body.integration,
                             permissions=list(body.permissions or []), on_behalf_of=body.on_behalf_of,
                             reason=NO_BORROWING, via=via)
                s.commit()
                raise HTTPException(403, NO_BORROWING)
            integ = integration_or_404(s, body.integration)
            if integ.vendor == AGENTS_VENDOR:
                raise HTTPException(409, "talking is granted, not leased: the switchboard reads the grant")
            if integ.kind == "org":
                raise HTTPException(409, f"{body.integration!r} is an organization; a lease is for one of its accounts")
            integ = resolve_child(s, agent, integ)
            iid = integ.id
            minter = minters.get(integ.vendor)
            if minter is None:
                raise HTTPException(501, f"bab cannot mint for {integ.vendor!r} yet")
            if via != "proxy" and getattr(minter, "carried_only", False):
                # This connection's credential is the room's one account. bab signs a call in
                # with it when it carries one (`/mcp/<integration>`) and hands it to nobody.
                raise HTTPException(409, f"{integ.id} is used through the tool gateway; nothing is leased for it")
            if via != "tools" and getattr(minter, "tools_only", False):
                # This connection's credential is the one token the vendor knows the room by.
                # bab's own tools call the vendor with it (`/tools/<vendor>`), and it is
                # handed to no caller: not the agent, not a gateway, not a carried call.
                raise HTTPException(409, f"{integ.id} is used through the permission service's own tools; "
                                         "nothing is leased for it")
            mint_spec = mint_spec_of(s, integ)
            # Each permission once: a write shape may be held several times, a grant a scope.
            wanted = permissions_or_422(body.permissions, integ.vendor) if body.permissions else [
                cat.action(name) for name in dict.fromkeys(
                    g.permission for g in ledger.active_grants(s, agent, iid) if cat.action(g.permission) and not g.gated)]
            if not wanted:
                drop_standing(agent, iid, integ.vendor)  # every grant lapsed or was taken back: nothing is left to carry
                if via != "proxy":
                    # A carried call leaves no lease event when the agent holds nothing on the
                    # connection. A gateway asks every server it fronts what it offers each
                    # time an agent lists its tools, and that is not an agent asking for a
                    # credential. A tool call it does make there is on record as
                    # `tool.called`, refused (`carry`).
                    ledger.event(s, now, "lease.refused", agent, agent=agent, integration=iid, permissions=[],
                                 reason=NOT_GRANTED, via=via)
                s.commit()
                raise HTTPException(403, f"{agent} holds nothing on {iid}")
            granted, gated, refused = [], [], []
            narrowing: tuple[str, ...] = ()  # what a credential made for scopes was narrowed to

            def holds_outright(a) -> bool:
                """Whether the store says the agent holds `a` here, by its own name or through
                a level that covers it: a lease that names a permission is given it either way."""
                return any(store.check(f"agent:{agent}", name, obj(iid), context)
                           for name in (a.name, *cat.levels_covering(a.name)))

            try:
                for a in wanted:
                    if holds_outright(a):
                        granted.append(a)
                    elif store.check(f"agent:{agent}", a.gated, obj(iid), context):
                        gated.append(a)
                    else:
                        refused.append(a.name)
            except StoreError as exc:
                raise HTTPException(503, f"no lease: the store cannot answer ({exc})") from exc
            if every_repository(integ.spec):
                # Every repository is for Read alone: what else the agent holds there is not leased,
                # so the lease's ledger row and answer name only what the credential can do.
                refused += [a.name for a in granted if a.tier != "read"]
                granted = [a for a in granted if a.tier == "read"]
            in_force: dict[str, list[dict]] = {}
            if any(a.shape is not None for a in granted):
                # A write shape is granted for a scope. The store's tuple says a grant is in
                # force; the ledger's rows say which, so one with no scope in force is not
                # leased. And where the scope is held by bab's own tools and by nothing in
                # the credential, the credential is leased to those tools alone.
                in_force = ledger.live_scopes(s, agent, iid, context["current_time"])
                # A shape whose scope is the credential's own policy (AWS) is a session of
                # its own: it is leased only when the lease names it and nothing else, so
                # no read rides with a change and no change rides with a read.
                alone = bool(body.permissions) and len(wanted) == 1

                def kept_back(a) -> bool:
                    family = shapes.family_of(a.shape)
                    if not in_force.get(a.name) or (via != "tools" and family.tools_alone):
                        return True
                    if (getattr(family, "own_session", False) or getattr(minter, "changes_apart", False)) and not alone:
                        return True
                    if getattr(family, "carrier_alone", False):
                        # The carrier holds the scope as it reads each call, so no other
                        # caller is leased it; and a credential that is made for the scope
                        # is made for a call the scope opened, never as part of everything.
                        return via != "proxy" or (bool(a.shape.bind.get("credential")) and not body.permissions)
                    return False

                held_back = [a for a in granted if a.shape is not None and kept_back(a)]
                refused += [a.name for a in held_back]
                granted = [a for a in granted if a not in held_back]
                made_for = [a for a in granted if a.shape is not None and a.shape.bind.get("credential")]
                if made_for:
                    try:
                        mint_spec, narrowing = carried.FAMILY.narrowed(
                            mint_spec, [(a.shape, [row["scope"] for row in in_force[a.name]]) for a in made_for])
                    except carried.NothingLeft:
                        # Nothing the scopes name is the connection's any more: no credential is made.
                        refused += [a.name for a in made_for]
                        granted = [a for a in granted if a not in made_for]
            # The scoped grants a session of its own is made from, as the ledger has them now.
            scoped = {a.name: in_force[a.name] for a in granted
                      if a.shape is not None and getattr(shapes.family_of(a.shape), "own_session", False)}
            scoped_ids = {name: [row["grant"] for row in rows] for name, rows in scoped.items()}
            pending = None
            if gated:
                pending = Request(agent=agent, integration=iid, permissions=[a.name for a in gated],
                                  requested_by=f"agent:{agent}", note=body.task, kind="lease", created_at=now)
                s.add(pending)
            if not granted:
                if not body.permissions:
                    drop_standing(agent, iid, integ.vendor)
                if not gated:
                    # Nothing held and nothing waiting: a refusal, recorded like the borrowing one so
                    # the room's Agents audit can show it next to the leases that did mint.
                    ledger.event(s, now, "lease.refused", agent, agent=agent, integration=iid, permissions=refused,
                                 reason=NOT_GRANTED, via=via)
                s.commit()
                detail = {"granted": [], "refused": refused, "waiting_for_approval": [a.name for a in gated],
                          "request_id": pending.id if pending else None}
                raise HTTPException(202 if gated else 403, detail)
            seconds = min(cat.tier(a.tier).lease_seconds for a in granted)
            key = (agent, iid, tuple(sorted(a.name for a in granted)))
            if scoped:
                # Such a credential is good for the grants it was made from and no others:
                # one made before a grant was approved, revoked or ran out is not handed out again.
                key = (*key, tuple(sorted(grant for ids in scoped_ids.values() for grant in ids)))
            elif narrowing:
                # One narrowed to what its scopes name is kept apart from one narrowed to anything else.
                key = (*key, narrowing)
            resolved = {"resolved_from": body.integration} if iid != body.integration else {}
            said_scopes = {"scopes": scoped_ids} if scoped else {}
            held = live.get(key)
            if held and held[0] not in checking and held[2] - now.timestamp() > LIVE_MARGIN_S:
                lease_id, credential, expires_ts, note = held
                if pending is not None:
                    s.commit()
                return {"lease_id": lease_id, "integration": iid, "vendor": integ.vendor, **resolved, **said_scopes,
                        "granted": list(key[2]), "refused": refused,
                        "waiting_for_approval": [a.name for a in gated], "request_id": pending.id if pending else None,
                        "credential": credential, "expires_at": rfc3339(datetime.fromtimestamp(expires_ts, tz=UTC)),
                        "note": note, "reused": True}
            # A lease on everything the agent holds may be the key the minter keeps for it;
            # one that names its permissions is a credential of its own.
            mint = minter.mint if body.permissions else getattr(minter, "mint_standing", minter.mint)
            try:
                # The minter is handed each level with what it covers; `granted` keeps the names.
                minted = mint(agent, iid, mint_spec, minted_from(a.name for a in granted), seconds,
                              **({"scopes": scoped} if scoped else {}))
            except MintError as exc:
                ledger.event(s, now, "lease.failed", agent, agent=agent, integration=iid,
                             permissions=[a.name for a in granted], reason=str(exc), error=str(exc), via=via)
                s.commit()
                raise HTTPException(502, f"no lease: {exc}") from exc
            expires = datetime.fromtimestamp(minted.expires_at, tz=UTC)
            lease = Lease(agent=agent, integration=iid, permissions=[a.name for a in granted],
                          task=body.task, minter=integ.vendor, issued_at=now, expires_at=expires, handle=minted.handle,
                          via=via)
            s.add(lease)
            s.commit()
            checking.add(lease.id)
            live[key] = (lease.id, minted.credential, minted.expires_at, minted.note)
            # Asked again now that the lease is on the books. A revoke or an approval that
            # landed while the credential was made found no lease to end; one that lands from
            # here on finds this one. For a kept key the minter is asked too: an approval drops
            # the key without taking a grant away.
            try:
                still = all(holds_outright(a) for a in granted)
            except StoreError:
                still = None
            holds = getattr(minter, "holds", None)
            given = bool(still) and (holds is None or holds(minted.handle))
            checking.discard(lease.id)
            if not given:
                if still is False:
                    drop_standing(agent, iid, integ.vendor)
                lease.expires_at = now.replace(tzinfo=None)  # ended now, whether or not the vendor could
                end_leases(s, [lease], now)
                if live.get(key, (None,))[0] == lease.id:
                    live.pop(key, None)
                reason = "the store cannot answer" if still is None else "access changed while this lease was made"
                ledger.event(s, now, "lease.failed", agent, agent=agent, integration=iid, lease=lease.id,
                             permissions=[a.name for a in granted], reason=reason, error=reason, via=via)
                s.commit()
                raise HTTPException(503 if still is None else 409, f"no lease: {reason}; ask again")
            log.info("lease %s -> %s on %s (%d permissions, %ds%s%s)", lease.id, agent, iid,
                     len(granted), seconds, f", via {via}" if via else "",
                     f", asked for {body.integration}" if resolved else "")
            return {"lease_id": lease.id, "integration": iid, "vendor": integ.vendor, **resolved, **said_scopes,
                    "granted": [a.name for a in granted], "refused": refused,
                    "waiting_for_approval": [a.name for a in gated], "request_id": pending.id if pending else None,
                    "credential": minted.credential, "expires_at": rfc3339(expires), "note": minted.note, "reused": False}

    def resolve_child(s, agent: str, integ: Integration) -> Integration:
        """A lease asked for by the parent's name (the gateway asks for "github") lands on the one
        child the agent holds a grant on (its repository set, "github-<agent>"), when the agent holds
        nothing on the parent itself. Two or more such children: the agent must name one. None: the
        parent is leased as asked, and the grant check says what it says. Organizations never reach
        here (a lease on one is refused above); this is the service-connection shape."""
        if integ.kind != "connection" or ledger.active_grants(s, agent, integ.id):
            return integ
        children = list(s.scalars(select(Integration).where(Integration.parent == integ.id).order_by(Integration.id)))
        held = [c for c in children if ledger.active_grants(s, agent, c.id)]
        if not held:
            return integ
        if len(held) > 1:
            names = ", ".join(c.id for c in held)
            raise HTTPException(409, f"{agent} holds {integ.id} on more than one of its integrations ({names}); ask for one by name")
        log.info("lease for %s on %s resolved to %s (the one child %s holds a grant on)", agent, integ.id, held[0].id, agent)
        return held[0]

    # ---- a connected MCP server, reached through bab -----------------------------------

    def _mcp_refusal(status: int, said: str) -> JSONResponse:
        return JSONResponse(status_code=status, content=mcp_error(None, said))

    def proxied_agent(authorization: str) -> str:
        """Which agent a call a gateway forwarded is from: the agent's own token, as the
        gateway passed it on, names a service account, and the room's topology says which
        agent that is. `IdentityError` when the token is missing, not accepted, or not an
        agent's. Shared by the carrier and bab's own tools."""
        scheme, _, token = authorization.partition(" ")
        if scheme.lower() != "bearer" or not token:
            raise IdentityError("an agent proves itself with its service account token")
        caller = proxy_verifier.verify(token)
        with ledger.session() as s:
            agent = ledger.resolve_agent(s, caller.name, caller.namespace)
        if agent is None:
            raise IdentityError(f"{caller.namespace}/{caller.name} is not an agent this room knows")
        return agent

    async def carry(integration: str, lane: str | None, request: HttpRequest, authorization: str):
        """A connection's MCP server, as a tool gateway reaches it: the gateway forwards the
        agent's own token, bab leases the agent the connection's credential exactly as
        `POST /leases` does (same grant checks, same cache, same ledger row, marked
        `via: proxy`), and sends the call on to the server with that credential. The gateway
        holds no credential and the agent never sees one. bab opens nothing for an agent that
        holds no permission on the connection, and writes no lease event for it: a gateway
        asks every server what it offers whenever an agent lists its tools, so only a
        `tools/call` there is on record (`tool.called`, refused).
        Which of the server's tools those permissions open is the connection's to say
        (`spec.tool_rules`, see `refused_calls`): with rules, a `tools/call` for a tool the
        lease's `granted` permissions do not open is answered here, a JSON-RPC error under
        the request's id, and is not sent on. A connection that signs every agent in as one
        account (`carried_only`) must have rules: until it does, no tool is open on it.
        Every other connection without rules sends every call on, and which tools an agent
        sees there is the gateway's rule. Before it goes on, the body is read once and only
        where rules apply; a GET or DELETE is never read.
        A vendor shows one author for everything written with a room's credential, so the
        connection says which fields of which tools carry words a person reads (`spec.sign`,
        see `sign_call`), and a `tools/call` the rules open is sent on with each such field
        opened by a line naming the agent. A call that cannot be signed is answered here as a
        call that is not open is. A connection with `sign` and no rules signs and holds no
        agent back, but for one that must have rules.
        Carried: any MCP server a room connects, and the hosted servers of the vendors in
        `MCP_CARRIED`, each signed in to the way it takes (`carried_sign_in`) at the
        connection's address or the vendor's own (`carried_address`). A vendor may name
        tools that are open to no agent (its minter's `never_open`, Wiz's): a `tools/call`
        for one is answered here whatever the connection's rules say. A lease that names no
        permissions is everything the agent holds there, so a GitHub token is narrowed to
        the agent's levels and its own repository set. GitHub has a second lane, `write`:
        the default lane asks GitHub's server to read only, the `write` lane does not.
        Every `tools/call` in a POST is put on record once its answer is decided
        (`record_calls`, `via: proxy`): one `tool.called` event a call, a batch one each,
        with the connection and the tool's name and never an argument or an answer. No other
        method is recorded. The outcome is `refused` when the carrier answered in the
        server's place or the agent holds nothing on the connection, `failed` when the call
        could not be made or the server did not answer to the end, and otherwise what the
        server said (`carried_outcomes`): `ok` or `error`. The answer is passed on as it
        comes and is never held to be read, so a streamed answer is read only from a short
        copy kept as it passes; when that cannot say, a 2xx is `ok`. The row is written
        after the answer has been sent."""
        if proxy_verifier is None:
            return _mcp_refusal(501, "this service is not set up to carry MCP calls (BAB_PROXY_TOKEN_AUDIENCE)")
        started, known = time.monotonic(), {}
        wrote: dict[int, carried.Opened] = {}  # the calls of this request a scoped grant opened, by their place

        def on_record(asked: bytes, outcome: str | Callable[[list[tuple[object, str]]], list[str]],
                      ended: float | None = None) -> None:
            """One row for each `tools/call` in `asked`, each with `outcome`, or with what
            `outcome` says of them. Runs off the event loop, after the answer."""
            try:
                calls = carried_calls(asked)
                if not calls:
                    return
                ms = int(((ended or time.monotonic()) - started) * 1000)
                outcomes = [outcome] * len(calls) if isinstance(outcome, str) else outcome(calls)
                record_calls(known["agent"], "proxy", [
                    {"integration": integration[:64], "tool": tool, "outcome": how, "ms": ms}
                    for (_, tool), how in zip(calls, outcomes, strict=True)])
                # A call a scoped grant opened, once it may have been sent: the change is on
                # the record that is kept, under the grant it was made under.
                record_wrote(known["agent"], [
                    {"integration": known.get("on", integration[:64]), "permission": wrote[n].permission, "tool": tool,
                     "outcome": how, "grant": wrote[n].grant}
                    for n, ((_, tool), how) in enumerate(zip(calls, outcomes, strict=True)) if n in wrote and how != "refused"])
            except Exception as exc:  # noqa: BLE001 - the record is never what fails a call
                log.warning("a carried call on %s was not put on record: %s", integration[:64], exc.__class__.__name__)

        def recorded(asked: bytes, outcome: str) -> BackgroundTask | None:
            return BackgroundTask(on_record, asked, outcome) if request.method == "POST" else None

        def settle() -> tuple[str, str, dict[str, str], Callable | None]:
            agent = known["agent"] = proxied_agent(authorization)
            with ledger.session() as s:
                integ = integration_or_404(s, integration)
                vendor, spec = integ.vendor, dict(integ.spec or {})
            if lane is not None and lane not in MCP_LANES.get(vendor, ()):
                raise HTTPException(404, f"{integration!r} has no {lane[:32]!r} lane")
            if vendor not in MCP_CARRIED:
                raise HTTPException(409, f"{integration!r} is not an MCP server")
            try:
                address = carried_address(vendor, spec, minters.get(vendor))
            except MintError as exc:
                raise HTTPException(409, str(exc)) from exc
            if not address:
                raise HTTPException(409, f"{integration!r} names no address to call (url)")
            # The vendor's write shapes that the carrier holds, and what the agent holds of
            # them here, read from the ledger for this call and for no other.
            offered = tuple(a for a in cat.shapes_for(vendor) if a.shape.family == carried.NAME)
            on, live, other, way = carried_live(agent, integration) if offered else (integration, {}, True, "choice")
            known["on"] = on
            made_for = sorted(name for name in live if cat.action(name).shape.bind.get("credential"))
            if made_for and not other:
                # Nothing is held here but changes whose credential is made for their scopes:
                # what is not a call one of them opens (the server's greeting, its list of
                # tools) is sent with the credential made for all of them.
                lease = lease_for(agent, LeaseBody(integration=on, permissions=made_for), "proxy")
            else:
                lease = lease_for(agent, LeaseBody(integration=integration), "proxy")
            sign_in = carried_sign_in(vendor, lane, lease.get("credential") or {})
            if not lease.get("granted") or not sign_in:
                raise HTTPException(403, f"{agent} holds nothing on {integration}")
            sign = spec.get("sign") if isinstance(spec.get("sign"), dict) else None
            # A vendor's own word on its tools: one it names is open to nobody (Wiz).
            never = getattr(minters.get(vendor), "never_open", None)
            # What the agent holds is what this lease was granted: the same answer the
            # credential was made from, so no second lease is taken to read it. A level it
            # was granted is every permission the level covers, so a rule that names one
            # of those is met by the level. A write shape is never among them: it opens a
            # tool by its scope, not by a rule.
            held = [name for name in cat.expanded(lease["granted"]) if getattr(cat.action(name), "shape", None) is None]
            scoped = None
            if offered and (live or any(not a.shape.bind["named_by"] for a in offered)):
                # A lane that asks the server to read only changes nothing: no scope opens a tool on it.
                listed = spec.get("tools") if isinstance(spec.get("tools"), dict) else {}
                reads = tuple(name for tool in (listed.get("read") if isinstance(listed.get("read"), list) else [])
                              if isinstance(name := tool.get("name") if isinstance(tool, dict) else tool, str))
                scoped = carried.Held(offered, live, held, agent, integration,
                                      writes=lane == MCP_WRITE_LANE or vendor not in MCP_LANES, reads=reads,
                                      choice=way == "choice")
            ruled = True
            if "tool_rules" in spec:
                rules = spec["tool_rules"] if isinstance(spec["tool_rules"], dict) else {}
            elif getattr(minters.get(vendor), "carried_only", False):
                rules = None  # one account for every agent, and nothing yet says whose tools are whose
            elif sign or never is not None or scoped is not None:
                rules, ruled = None, False
            else:
                return agent, address, sign_in, None

            def decide(content: bytes) -> tuple[dict | list | None, bytes, dict[str, str] | None]:
                """`refused_calls` for this request, and the sign-in of a credential made
                for the scopes its call was opened by, when there is such a call."""
                opened: list = []
                answer, body = refused_calls(content, rules, held, agent, integration, sign, ruled, never, scoped, opened)
                if answer is not None:
                    return answer, body, None
                wrote.update({n: under for n, under in enumerate(opened) if under is not None})
                names = sorted({under.permission for under in wrote.values() if under.narrow})
                if not names:
                    return None, body, None
                # One call, by itself (`refused_calls`): it is answered under its own id.
                (request_id, tool), *_ = carried_calls(content)
                try:
                    made = lease_for(agent, LeaseBody(integration=on, permissions=names), "proxy")
                    token = carried_sign_in(vendor, lane, made.get("credential") or {})
                    why = None if set(names) <= set(made.get("granted") or []) and token else (
                        f"{agent}'s access on {integration} changed while {tool[:64]} was read; ask again")
                except HTTPException as exc:
                    token = None
                    why = exc.detail if isinstance(exc.detail, str) else (
                        f"{agent}'s access on {integration} changed while {tool[:64]} was read; ask again")
                if why is not None:
                    wrote.clear()
                    refusal = mcp_error(request_id, why)
                    return ([refusal] if content.lstrip().startswith(b"[") else refusal), body, None
                return None, body, token

            return agent, address, sign_in, decide

        try:
            agent, address, sign_in, refused = await run_in_threadpool(settle)
        except IdentityError as exc:
            return _mcp_refusal(401, str(exc))
        except HTTPException as exc:
            detail = exc.detail if isinstance(exc.detail, str) else f"no permission on {integration}"
            after = None
            if "agent" in known and request.method == "POST":
                # The agent is known and its call goes nowhere: holding nothing here is
                # bab's refusal, anything else is a call that could not be made.
                after = recorded(await request.body(), "refused" if exc.status_code == 403 else "failed")
            return JSONResponse(status_code=exc.status_code, content=mcp_error(None, detail), background=after)
        headers = {k: v for k, v in request.headers.items() if k.lower() in MCP_REQUEST_HEADERS}
        headers.update(sign_in)
        headers["X-Agent"] = agent  # the server's own log tells agents apart by this; it is not signed
        # The answer is passed on byte for byte with no word on how it is encoded, so the
        # server is asked for one any caller can read.
        headers["Accept-Encoding"] = "identity"
        content = asked = await request.body()
        if refused is not None and request.method == "POST":
            # Off the event loop: it may read the ledger and make a credential.
            answer, signed, made = await run_in_threadpool(refused, content)
            if answer is not None:
                log.info("carry: a tool call by %s on %s was refused and not sent on", agent, integration)
                return JSONResponse(answer, background=recorded(asked, "refused"))
            if made:
                headers.update(made)  # the credential made for the scopes the call was opened by
            if signed is not content:
                # The body is now the carrier's own JSON, so it is named as that; its length
                # is counted when the request is built, and the caller's is never passed on.
                content, headers["content-type"] = signed, "application/json"
        url = address
        client = httpx.AsyncClient(timeout=httpx.Timeout(300.0, connect=10.0))
        try:
            upstream = await client.send(
                client.build_request(request.method, url, headers=headers, content=content), stream=True)
        except httpx.HTTPError as exc:
            await client.aclose()
            return JSONResponse(status_code=502, background=recorded(asked, "failed"),
                                content=mcp_error(None, f"{integration} did not answer: {exc.__class__.__name__}"))
        # A copy of the answer's first bytes, kept as they pass and only for a POST: None
        # once the answer is longer than is read (`carried_outcomes`).
        passing: dict = {"copy": bytearray() if request.method == "POST" else None, "whole": False, "ended": None}
        status, kind = upstream.status_code, upstream.headers.get("content-type", "")

        def answered() -> None:
            copy = bytes(passing["copy"]) if passing["whole"] and passing["copy"] is not None else None
            on_record(asked, lambda calls: carried_outcomes(calls, status, kind, copy), passing["ended"])

        async def body():
            try:
                async for chunk in upstream.aiter_raw():
                    if passing["copy"] is not None:
                        if len(passing["copy"]) + len(chunk) > ANSWER_READ_MAX:
                            passing["copy"] = None
                        else:
                            passing["copy"] += chunk
                    yield chunk
                passing["whole"] = True
            except httpx.HTTPError:
                # The server stopped answering part way. The error ends this response, so
                # nothing that is set to run after it will: the row is written here.
                if request.method == "POST":
                    await run_in_threadpool(on_record, asked, "failed")
                raise
            finally:
                passing["ended"] = time.monotonic()
                await upstream.aclose()
                await client.aclose()

        return StreamingResponse(body(), status_code=status,
                                 headers={k: v for k, v in upstream.headers.items() if k.lower() in MCP_RESPONSE_HEADERS},
                                 background=BackgroundTask(answered) if request.method == "POST" else None)

    @app.api_route("/mcp/{integration}", methods=["GET", "POST", "DELETE"])
    async def mcp_proxy(integration: str, request: HttpRequest, authorization: str = Header(default="")):
        return await carry(integration, None, request, authorization)

    # The lane is a part of the path and nothing else: a query string never picks one.
    @app.api_route("/mcp/{integration}/{lane}", methods=["GET", "POST", "DELETE"])
    async def mcp_proxy_lane(integration: str, lane: str, request: HttpRequest, authorization: str = Header(default="")):
        return await carry(integration, lane, request, authorization)

    @app.post("/leases")
    def post_lease(body: LeaseBody, caller: Agent, after: BackgroundTasks):
        return lease_for(caller.name, body, None, after)

    @app.post("/leases/for-agent")
    def post_lease_for_agent(body: ForAgentLeaseBody, caller: Gateway, after: BackgroundTasks):
        """The tool gateway leases for the agent whose call it is serving. The gateway is its
        own pod identity (Settings.gateway_service_account); the named agent must be one the
        room's topology knows; then the grant checks, cache and ledger are the agent's own,
        with the row marked `via: gateway`. `on_behalf_of` is refused here as everywhere."""
        with ledger.session() as s:
            if s.scalar(select(AgentRow.name).limit(1)) is not None and s.get(AgentRow, body.agent) is None:
                raise HTTPException(403, f"{body.agent} is not an agent this room knows")
        try:
            return lease_for(body.agent, LeaseBody(**body.model_dump(exclude={"agent"})), "gateway", after)
        except HTTPException as exc:
            # The gateway shows a 403's detail to the model as one sentence; 404 stays "not connected".
            if exc.status_code == 403 and isinstance(exc.detail, dict):
                refused = ", ".join(exc.detail.get("refused") or [])
                raise HTTPException(403, f"{body.agent} does not hold {refused} on {body.integration}" if refused
                                    else f"{body.agent} holds nothing on {body.integration}") from exc
            raise

    @app.post("/leases/catalog")
    def post_catalog_lease(body: CatalogLeaseBody, caller: Gateway):
        """The tool gateway asks for a token to list one connection's tools with. No agent is
        behind the call and nothing an agent may do follows from it: what an agent may call is
        still its own lease. Only a vendor connected with a credential of its own answers (the
        others are 501); a connection with nothing kept is 409 with the sentence. The gateway
        asks every few minutes for every connection, so this writes a log line, not the ledger."""
        with ledger.session() as s:
            integ = integration_or_404(s, body.integration)
            iid, vendor, spec = integ.id, integ.vendor, dict(integ.spec or {})
        catalog_token = getattr(minters.get(vendor), "catalog_token", None)
        if catalog_token is None:
            raise HTTPException(501, f"bab hands out no token to list {vendor!r} tools with")
        try:
            token, expires_at = catalog_token(iid, spec)
        except NotConfigured as exc:
            raise HTTPException(409, str(exc)) from exc
        except MintError as exc:
            raise HTTPException(502, str(exc)) from exc
        expires = rfc3339(datetime.fromtimestamp(expires_at, tz=UTC))
        log.info("catalog token for %s (%s) -> %s/%s, until %s", iid, vendor, caller.namespace, caller.name, expires)
        return {"integration": iid, "vendor": vendor, "token": token, "expires_at": expires}

    @app.get("/leases")
    def list_leases(_: Console, agent: str | None = None, integration: str | None = None,
                    since: datetime | None = None, limit: int = Query(default=200, le=1000)):
        with ledger.session() as s:
            q = select(Lease)
            if agent:
                q = q.where(Lease.agent == agent)
            if integration:
                q = q.where(Lease.integration == integration)
            if since:
                q = q.where(Lease.issued_at >= since.replace(tzinfo=None))
            rows = s.scalars(q.order_by(Lease.id.desc()).limit(limit))
            return {"leases": [{"id": r.id, "agent": r.agent, "integration": r.integration,
                                "permissions": r.permissions, "task": r.task, "minter": r.minter, "via": r.via,
                                "issued_at": r.issued_at.isoformat(), "expires_at": r.expires_at.isoformat()}
                               for r in rows]}

    @app.get("/events")
    def list_events(_: Console, since: datetime | None = None, until: datetime | None = None,
                    kind: Annotated[list[str] | None, Query()] = None, agent: str | None = None,
                    limit: int = Query(default=200, ge=1, le=1000),
                    order: str = Query(default="desc", pattern="^(asc|desc)$")):
        """The ledger's events for the room's audit, newest first, or oldest first with
        `order=asc`: `kind` repeats or takes a comma list; `agent` is the agent a row is
        about (`detail.agent`), which every lease.refused, lease.failed, tool.refused and
        tool.called row carries; `since` is inclusive and `until` exclusive. A row is id,
        at, kind, actor, detail. An agent's tool calls in a window are
        `kind=tool.called&agent=<name>&since=...&until=...`, read from one index."""
        kinds = [k for raw in (kind or []) for k in raw.split(",") if k.strip()]
        with ledger.session() as s:
            q = select(Event)
            if kinds:
                q = q.where(Event.kind.in_([k.strip() for k in kinds]))
            if agent:
                q = q.where(Event.agent == agent)
            if since:
                q = q.where(Event.at >= since.replace(tzinfo=None))
            if until:
                q = q.where(Event.at < until.replace(tzinfo=None))
            rows = s.scalars(q.order_by(Event.id.asc() if order == "asc" else Event.id.desc()).limit(limit))
            return {"events": [{"id": r.id, "at": r.at.isoformat(), "kind": r.kind, "actor": r.actor,
                                "detail": r.detail or {}} for r in rows]}

    @app.get("/agents/{agent}/last-call")
    def agent_last_call(agent: str, _: Console):
        """The newest tool call on record for `agent`, for the room's page about it: when,
        which tool, where and how it ended. One read, so the room need not page through
        `/events` for it. 404 with a sentence when no call by the agent is on record: it
        has called no tool, or none within the days a call is kept (`BAB_TOOL_CALL_DAYS`)."""
        with ledger.session() as s:
            row = ledger.last_tool_call(s, agent)
            if row is None:
                raise HTTPException(404, f"no tool call by {agent[:100]} is on record")
            detail = row.detail or {}
            return {"agent": agent, "at": row.at.isoformat(),
                    **{k: detail.get(k) for k in ("via", "toolset", "integration", "tool", "outcome")}}

    @app.post("/check")
    def check(body: CheckBody, _: Console):
        d = door.decide(body.agent, body.action, body.object, now=settings.now())
        return {"verdict": d.verdict.value, "reason": d.reason, "approvers": list(d.approvers),
                "degraded": d.degraded}

    @app.post("/sweep")
    def sweep(caller: Console):
        now = settings.now()
        try:
            dead = grants.sweep(store, now)
            # A scoped grant that ran out may have shared its tuple with one that has not:
            # each shape's tuple is made to say what the ledger says now.
            with ledger.session() as s:
                shared = sorted({(g.agent, g.permission, g.integration) for g in s.scalars(
                    select(GrantRow).where(GrantRow.revoked_at.is_(None), GrantRow.scope.is_not(None)))
                    if isinstance(g.scope, dict)})
                have = store.read_all() if shared else []
                for agent, shape, integration in shared:
                    settle_shape(s, agent, shape, integration, now, have)
        except StoreError as exc:
            raise HTTPException(503, f"the store cannot answer: {exc}") from exc
        settle_kept(now, force=True)
        with ledger.session() as s:
            ended = end_expired(s, now)
            ledger.event(s, now, "sweep", caller.actor, tuples=len(dead), leases_ended=ended)
            s.commit()
        return {"expired_tuples_deleted": len(dead), "leases_ended": ended}

    # bab's own tools (`BAB_TOOLS`). Imported here because the module reads this one's helpers.
    from bab.service.tools import mount as mount_tools

    tools_forget.append(mount_tools(
        app, tuple(toolsets), proxied_agent=proxied_agent if proxy_verifier is not None else None,
        console=console_caller, lease_for=lease_for, forget_live=forget_live, ledger=ledger, cat=cat,
        now=settings.now, workers=settings.tools_workers, called=record_calls, connected=connected,
        own_code=own_code))

    _ = Verdict  # re-exported through /check's verdict values
    # Once at start: a new release may carry a catalogue with permissions the connections
    # made under the last one do not have. A store that cannot answer leaves it for the
    # room's next topology push, which does the same; it never stops the service starting.
    try:
        with ledger.session() as s:
            if catch_up_ceilings(s, settings.now(), None):
                s.commit()
    except StoreError as exc:
        log.warning("ceilings not caught up at start (the next topology push will): %s", exc)

    return app
