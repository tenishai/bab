"""azure: an agent's Azure, read through its own lease on the subscription it names.

Each Azure subscription a room lends to agents is an integration: one by itself, or one
under a management group. A tool that reaches Azure takes the agent's lease on that
subscription (`call.lease`): an access token for the app registration behind the
connection. Azure has no session policy, so that token carries the same role whichever of
the room's permissions the agent holds (minters.py, `AzureMinter`), and it is leased to
these tools alone. The narrowing is done here, and the catalogue says how.

Under each Azure permission, `extra.rest` lists what it opens, one entry for each API, as
it does for Google Cloud (tools_gcp.py): the `service` an agent names, the `base` address,
the paths under it that may be read (`allow`), the ones that may not (`deny`), the keys
left out of an answer (`redact`), the query parameters the tool sets itself (`query`: each
entry sets its own `api-version`), the tools of this toolset it opens (`tools`), and
`examples`. A permission that opens `query` also says which Resource Graph tables it
reads (`extra.graph`). Nothing here names a permission or a service.

How that data is read, matched and sent is rest.py's. What is here is what is Azure's: the
profile rest.py reads it with (`AZURE`), which subscription a call is for, Azure's own
words for a refusal, and the toolset with its three tools that are not a plain read:
`query` (Resource Graph, the one POST), `metrics` and `activity`.

A change is `change`: one POST, PUT or PATCH that a write shape of the catalogue allows
(`extra.rest` `write` rules, each held to a scope a reviewer approved) or that a custom
change approved for the agent names, sent by rest.py `change` and put on record as
`tool.wrote`. The token is the app registration's, as for a read: it never leaves this
process, and these tools hold every call, so what the app registration is assigned
beside Reader is the outer wall and an approved scope the inner one.

Settled, in this order, each as a sentence:

- the subscription: a row the agent holds, by its subscription id or the room's name for it;
- the service and the path: a permission the agent holds there opens them, in any case
  of the letters, since Azure reads a path in any case;
- the path's shape: plain characters, under the service's base and nowhere else, on
  Azure Resource Manager's one host;
- what is never sent, whatever the catalogue says: from a read, any method but GET (and
  the one POST that is a Resource Graph query); from a read or a change, a path where a
  service keeps or hands back credentials
  or stored values (`NEVER_OPEN`, looked for in the whole path of the address), the query
  key that widens an answer (`$expand`);
- what is never in an answer, whichever entry opened the call: the values under `REDACT`;
- a Resource Graph query: one statement that starts with a table the agent holds, reads
  no other table but one it holds, and names no key whose value is never shown;
- the same question again on the lease, since the lease is what the token is for.
"""

from __future__ import annotations

import json
import re
from typing import Any

import httpx

from bab.catalogue import Catalogue
from bab.service import rest
from bab.service.rest import ASK, PATH_MAX, WINDOW_DEFAULT_MIN, WINDOW_MAX_MIN, At, Opened, Rest
from bab.service.tools import Call, Failed, Invalid, Refused, Tool, Toolset, ToolsetError, shown

NAME = "azure"
VENDOR = "azure"
READ_SCOPE = "azure:read"
WRITE_SCOPE = "azure:write"
# The subscription an example is checked with when the catalogue is read.
SAMPLE_SUBSCRIPTION = "00000000-0000-4000-8000-000000000000"
# Azure Resource Manager, named whole: a suffix would let a base sit on a host a customer names.
HOST = "management.azure.com"
GRAPH_URL = f"https://{HOST}/providers/Microsoft.ResourceGraph/resources"
VERSION = "api-version"
# The tools of this toolset a permission can open by name (`tools:` in an entry).
OWN_TOOLS = ("query", "metrics", "activity")

# Never sent, whatever the catalogue says. A whole segment of the address's path, or with a
# `/` or a `*` in it a glob over the whole of it, in any case. Reader may read each of
# these; no permission of the room opens one. Where a service keeps or hands back
# credentials and stored values:
NEVER_OPEN = (
    "secrets", "keys", "credentials", "readonlykeys", "sharedkey", "listkeys", "listsecrets", "accessprofiles",
    "keyvalues", "namedvalues",
    # what is run on a machine, with what it was run with and what it printed:
    "runcommands", "commandresults", "hostruntime", "**/sites/*/extensions/**",
    # a deployment's parameters and outputs:
    "**/microsoft.resources/deployments", "**/microsoft.resources/deployments/**",
    # an Automation account's variables and connections, a runbook's text, a job's output:
    "**/automationaccounts/*/variables", "**/automationaccounts/*/variables/**",
    "**/automationaccounts/*/connections", "**/automationaccounts/*/connections/**",
    "**/automationaccounts/*/runbooks/*/content", "**/automationaccounts/*/runbooks/*/draft",
    "**/automationaccounts/*/runbooks/*/draft/**", "**/automationaccounts/*/jobs/*/output",
    "**/automationaccounts/*/jobs/*/streams", "**/automationaccounts/*/jobs/*/streams/**",
    # log tables and what a container or a script printed, which are data:
    "**/workspaces/*/api/**", "**/workspaces/*/query", "**/workspaces/*/search", "**/components/*/api/**",
    "**/components/*/query", "**/components/*/events/**", "**/containergroups/*/containers/*/logs",
    "**/deploymentscripts/*/logs", "**/deploymentscripts/*/logs/**",
)
# Never changed, whatever a catalogue or a request says: what decides who may do what. A
# whole segment of the address's path, in any case: anything under the provider that
# holds role assignments, role definitions, policy and locks, and the one that holds
# managed identities. Reads of them are the read permissions' to open.
NEVER_GRANT = ("microsoft.authorization", "microsoft.managedidentity")
# Query keys that widen what an answer holds: `$expand` is how a machine's user data is asked for.
NEVER_QUERY = ("$expand",)
# Keys whose values are never in an answer, whichever entry opened the call: the end of a
# dotted key path, in lower case (rest.py `redacted`). An Azure list answers `{"value":
# [...]}`, so `value` is named only under the parents whose values are stored ones.
REDACT = (
    "password", "passwords", "secret", "secrets", "securevalue", "connectionstring", "connectionstrings", "accesskey",
    "accesskeys", "primarykey", "secondarykey", "masterkey", "sharedkey", "sastoken", "accesstoken", "privatekey",
    "userdata", "customdata", "protectedsettings", "scriptcontent", "requestbody", "responsebody",
    "environmentvariables.value", "env.value", "environmentsettings.value", "appsettings.value",
)

# ---- Resource Graph ----------------------------------------------------------------
# The tables a permission may name (`extra.graph`): a closed set. A table of changes
# holds the values that changed, so none is here.
GRAPH_TABLES = ("resources", "resourcecontainers", "policyresources", "authorizationresources", "advisorresources",
                "securityresources", "healthresources")
# Other tables Resource Graph has. None can be opened; a query that names one is told so.
GRAPH_OTHER_TABLES = (
    "resourcechanges", "resourcecontainerchanges", "healthresourcechanges", "servicehealthresources",
    "deploymentresources", "appserviceresources", "aksresources", "alertsmanagementresources", "batchresources",
    "chaosresources", "communitygalleryresources", "computeresources", "desktopvirtualizationresources",
    "dnsresources", "edgeorderresources", "elasticsanresources", "extendedlocationresources", "featureresources",
    "guestconfigurationresources", "impactreportresources", "insightsresources", "iotsecurityresources",
    "kubernetesconfigurationresources", "kustoresources", "maintenanceresources", "managedservicesresources",
    "migrateresources", "networkresources", "orbitalresources", "patchassessmentresources",
    "patchinstallationresources", "quotaresources", "recoveryservicesresources", "spotresources", "supportresources",
    "tagsresources")
# Resource types whose properties are stored values (a container's environment, a script's
# text, a workflow's parameters). `resources` is read without them, whatever a query says:
# a query can rename a value past a key's name, so these rows are left out before it runs.
GRAPH_CLOSED_TYPES = (
    "microsoft.containerinstance/containergroups", "microsoft.app/containerapps", "microsoft.app/jobs",
    "microsoft.compute/virtualmachines/runcommands", "microsoft.compute/virtualmachinescalesets/virtualmachines/runcommands",
    "microsoft.resources/deploymentscripts", "microsoft.resources/deployments", "microsoft.logic/workflows",
    "microsoft.batch/batchaccounts/pools", "microsoft.automation/automationaccounts/variables",
    "microsoft.keyvault/vaults/secrets", "microsoft.keyvault/vaults/keys",
    "microsoft.appconfiguration/configurationstores/keyvalues", "microsoft.apimanagement/service/namedvalues")
GRAPH_WITHOUT = " | where type !in~ (" + ", ".join(f"'{kind}'" for kind in GRAPH_CLOSED_TYPES) + ")"
GRAPH_QUERY_MAX = 4000
GRAPH_DEFAULT = 100
GRAPH_CAP = 500
# What a query may not say, each with the words it is refused in.
GRAPH_REFUSED = (
    (re.compile(r";"), "is more than one statement (;)"),
    (re.compile(r"//"), "holds a comment (//)"),
    (re.compile(r"(?<![\w.$])let\b"), "defines a name (let)"),
    (re.compile(r"(?<![\w.$])(table|cluster|database|externaldata|materialize|evaluate)\s*\("),
     "names a table by a function (table(), cluster(), database(), externaldata(), materialize(), evaluate)"),
    (re.compile(r"(?<![\w.$])evaluate\b"), "runs a plugin (evaluate)"),
    (re.compile(r"\[(?!\s*-?\d+\s*\])"), "names a key in brackets: write a key with a dot, and an index as a number"),
)

# ---- metrics and the activity log, which are read inside a window -------------------
SERIES_BACK_DAYS = 93
ACTIVITY_BACK_DAYS = 90
POINTS_CAP = 120
METRICS_MAX = 10
EVENT_DEFAULT = 50
EVENT_CAP = 200
EVENT_TEXT_CAP = 500
PAGE_TOKEN_MAX = 4000
AGGREGATIONS = ("Average", "Minimum", "Maximum", "Total", "Count")
# The steps Azure Monitor takes, in minutes, each as it spells it.
STEPS = ((1, "PT1M"), (5, "PT5M"), (15, "PT15M"), (30, "PT30M"), (60, "PT1H"), (360, "PT6H"), (720, "PT12H"),
         (1440, "P1D"))
_UPN = "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn"
_CLAIM_NAME = "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name"

# What stands in for Azure in a test: an httpx transport (None is the network), the time,
# and the clock a read is timed on. `AZURE` reads each from this module every time it is used.
TRANSPORT: httpx.BaseTransport | None = None
_now = rest._now
_clock = rest._clock

_SUBSCRIPTION_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_SUBSCRIPTION_ARG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_SERVICE_RE = rest._SERVICE_RE
_GROUP_RE = re.compile(r"^[A-Za-z0-9_()][A-Za-z0-9_.()-]{0,89}$")
_RESOURCE_RE = re.compile(r"^resourcegroups/[^/]+/providers/[a-z0-9.]+(/[^/]+){2,10}$", re.IGNORECASE)
_METRIC_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 _./%()-]{0,119}$")
_TOKEN_RE = re.compile(r"^[\x21-\x7e]+$")
_IDENT = r"[A-Za-z_][A-Za-z0-9_]*"
_IDENT_RE = re.compile(_IDENT)
_SETTING_RE = re.compile(r"\s*[a-z_][\w.]*\s*=\s*[\w.-]+")
# How Azure names the action a caller lacks.
_ACTION_RE = re.compile(r"perform action '([A-Za-z0-9./*_-]{1,200})'")

# How an answer that was too large to read can be made smaller, on Azure Resource Manager.
NARROW = "ask for a smaller page with $top where the list takes it, or name a narrower path"


def _error(data: Any) -> dict:
    """Azure's `error` object in the body of a refusal, or nothing."""
    err = data.get("error") if isinstance(data, dict) else None
    return err if isinstance(err, dict) else {}


def _forbidden(data: Any, message: str, at: At) -> Failed:
    """Azure's 403 as one sentence that says whose move it is, as far as Azure says. The
    room's check has passed by now, so what is missing is on Azure's side: a role the app
    registration behind the connection lacks, or a policy. `at.key` is the subscription,
    and the roles are the ones the catalogue writes under the permission that opened the
    call (`extra.roles`)."""
    roles = ", ".join(str(r) for r in (at.extra.get("roles") or [])) or "Reader"
    refused = f"Azure refused {at.what} on {at.where}"
    lacking = _ACTION_RE.search(message)
    if lacking:
        return Failed(f"{refused}: the app registration the room uses there lacks {lacking.group(1)}. Either {roles} "
                      f"is not assigned to it on subscription {at.key} or on a management group above it, or it does "
                      "not carry that. Someone who manages the subscription can tell; tell your owner", "denied")
    code = str(_error(data).get("code") or "")[:60]
    return Failed(f"{refused}{f' ({code})' if re.fullmatch(r'[A-Za-z0-9]+', code) else ''} and did not name what is "
                  f"missing: the app registration the room uses there may lack {roles} on subscription {at.key}, or a "
                  "policy of the tenant denies it; its owner can check", "denied")


# Azure, as rest.py needs it said.
AZURE = rest.Profile(
    vendor=VENDOR, toolset=NAME, label="Azure", api="Azure", noun="subscription", lister="subscriptions",
    own_tools=OWN_TOOLS,
    placeholder="{subscription}", sample=SAMPLE_SUBSCRIPTION, hosts=(), exact_hosts=(HOST,),
    auth="Bearer", token_field="azure_access_token", tie_field="azure_subscription", user_agent="bab-tools",
    never_open=NEVER_OPEN, never_grant=NEVER_GRANT, never_whole=True, never_query=NEVER_QUERY, redact=REDACT,
    dollar_query=True, loose_paths=True, page_next="nextLink", error_text=("error", "message"), writes=True,
    service_example="compute", query_examples="$filter, $top, $skiptoken",
    narrow=NARROW, shorten="ask for a smaller page with $top, or name a narrower path",
    forbidden=_forbidden,
    not_found="the resource is not there, or the path is wrong",
    transport=lambda: TRANSPORT, now=lambda: _now(), clock=lambda: _clock())


# ---- what the catalogue says ---------------------------------------------------------

def rules(cat: Catalogue) -> dict[str, tuple[Rest, ...]]:
    """What each Azure permission in the catalogue opens, in the catalogue's order."""
    return rest.rules(AZURE, cat)


def graph_of(cat: Catalogue | None, permission: str) -> tuple[str, ...]:
    """The Resource Graph tables a permission reads (`extra.graph`), as the catalogue wrote them."""
    action = cat.action(permission) if cat is not None else None
    raw = action.extra.get("graph") if action is not None else None
    return tuple(raw) if isinstance(raw, list) and all(isinstance(t, str) for t in raw) else ()


def ready(cat: Catalogue | None = None) -> None:
    """Whether this toolset can run here: the catalogue has to say what each Azure
    permission opens, in a way that can be used. Every entry sets its own `api-version`,
    and a permission names Resource Graph tables when it opens `query`, and only then."""
    rest.ready(AZURE, cat)
    if cat is None:
        return
    stop = f"BAB_TOOLS names {NAME}, and the catalogue cannot serve it: "
    found = rules(cat)
    for name, rests in found.items():
        for i, entry in enumerate(rests):
            if VERSION not in dict(entry.query):
                raise ToolsetError(f"{stop}{name} extra.rest[{i}] must set its {VERSION} in query: Azure takes no call "
                                   "without one")
    for action in cat.for_vendor(VENDOR):
        raw = action.extra.get("graph")
        asks = any("query" in entry.tools for entry in found.get(action.name, ()))
        if raw is None and not asks:
            continue
        if not isinstance(raw, list) or not raw or not all(isinstance(t, str) and t in GRAPH_TABLES for t in raw):
            raise ToolsetError(f"{stop}{action.name} extra.graph must list the Resource Graph tables it reads, each one "
                               f"of {', '.join(GRAPH_TABLES)}")
        if not asks:
            raise ToolsetError(f"{stop}{action.name} extra.graph names tables, and no entry of its extra.rest opens the "
                               "query tool (tools: [query])")


def _rules(call: Call) -> dict[str, tuple[Rest, ...]]:
    return rest._rules(AZURE, call)


def opened(found: dict[str, tuple[Rest, ...]], permissions, service: str, path: str, subscription: str) -> Opened | None:
    return rest.opened(AZURE, found, permissions, service, path, subscription)


def _version(found: dict[str, tuple[Rest, ...]], permission: str, tool: str) -> list[tuple[str, str]]:
    """What the entry that opens one of the toolset's own tools sets on its call: its
    `api-version`, and anything else the catalogue writes there."""
    entry = next((e for e in found.get(permission, ()) if tool in e.tools), None)
    if entry is None or VERSION not in dict(entry.query):
        raise Failed(f"the catalogue names no {VERSION} for {NAME}.{tool}, so nothing is sent")
    return list(entry.query)


class Lease(rest.Lease):
    """One subscription for one call: the row, the lease on it and what that lease granted
    (rest.py `Lease`, for Azure)."""

    def __init__(self, call: Call, row: dict, subscription: str):
        super().__init__(AZURE, call, row, subscription)


def _named(tool: str, run):
    return rest._named(tool, run, NAME)


# ---- what a call names -------------------------------------------------------------

def _service(arguments: dict[str, Any]) -> str:
    service = str(arguments.get("service") or "").strip()
    if not _SERVICE_RE.match(service):
        raise Invalid("service is the short name azure.subscriptions lists, e.g. compute, network, storage")
    return service


def _under(text: str, subscription: str) -> str:
    """A path as it is under a subscription: a resource's id is one too, so the leading
    `/` and the `subscriptions/<this subscription>/` before it are taken off."""
    path = text.strip().lstrip("/")
    lead = f"subscriptions/{subscription}/".lower()
    return path[len(lead):] if path.lower().startswith(lead) else path


def _path(arguments: dict[str, Any], subscription: str) -> str:
    path = arguments.get("path")
    if not isinstance(path, str) or not path.strip() or len(path) > PATH_MAX:
        raise Invalid("path is the part of the address after the subscription, e.g. resourceGroups, or a resource's "
                      "id; azure.subscriptions lists the paths you can read")
    return _under(path, subscription)


def _limit(arguments: dict[str, Any], default: int, cap: int) -> int:
    try:
        n = int(arguments.get("limit") or default)
    except (TypeError, ValueError):
        n = default
    return max(1, min(n, cap))


def _page_token(arguments: dict[str, Any]) -> str:
    raw = arguments.get("page_token")
    if raw is None or raw == "":
        return ""
    if not isinstance(raw, str) or len(raw) > PAGE_TOKEN_MAX or not _TOKEN_RE.match(raw):
        raise Invalid("page_token is the page_token of the answer before")
    return raw


# ---- which subscription ------------------------------------------------------------

def held_subscriptions(call: Call) -> list[dict]:
    """The Azure subscriptions the agent holds a grant on. A management group holds
    subscriptions and is not one, so it is never among them."""
    return [row for row in call.held(VENDOR) if row["kind"] != "org"]


def _listed(rows: list[dict]) -> str:
    return ", ".join(f"{r['id']} ({r['key']})" if r["key"] and r["key"] != r["id"] else r["id"] for r in rows)


def subscription_row(call: Call) -> dict:
    """The subscription a call is for: the one named, by the room's name for it or by its
    subscription id, or the one subscription the agent holds when it names none."""
    rows = call.held(VENDOR)
    held = [row for row in rows if row["kind"] != "org"]
    asked = str(call.arguments.get("subscription") or "").strip()
    if not asked:
        if len(held) == 1:
            return held[0]
        if not held:
            raise Refused(f"{call.agent} holds no Azure subscription; {ASK}")
        raise Refused(f"{call.agent} holds more than one Azure subscription, so name one as subscription: {_listed(held)}")
    if not _SUBSCRIPTION_ARG_RE.match(asked):
        raise Invalid("subscription is the Azure subscription id, or the name the room knows the subscription by")
    hit = next((row for row in rows if row["id"] == asked), None)
    if hit is None:
        same = [row for row in held if str(row["key"]).lower() == asked.lower()]
        if len(same) > 1:
            raise Refused(f"{call.agent} holds Azure subscription {asked} under more than one name, so name one: "
                          f"{_listed(same)}")
        hit = same[0] if same else None
    if hit is None:
        also = f". It holds: {_listed(held)}" if held else ""
        raise Refused(f"{call.agent} holds nothing on Azure subscription {asked}; {ASK}{also}")
    if hit["kind"] == "org":
        raise Refused(f"{asked} is an Azure management group, not a subscription; name one of its subscriptions")
    return hit


def subscription_id(row: dict) -> str:
    """The subscription id a row's calls are made on. Every address is built with it, and
    a row is saved with whatever an admin wrote, so it is held to what a subscription id is."""
    subscription = str(row["key"] or "")
    if not _SUBSCRIPTION_RE.match(subscription):
        raise Failed(f"the room's row {row['id']} does not name an Azure subscription id these tools can use, so "
                     "nothing is read there; an admin can connect the subscription again")
    return subscription


# ---- the tools ---------------------------------------------------------------------

def subscriptions(call: Call) -> dict[str, Any]:
    """What the agent may read, from the ledger and the catalogue: no lease, no Azure call.
    One subscription (the one named, or the only one held) with what each permission
    opens; several, as a list to pick from."""
    found = _rules(call)
    held = held_subscriptions(call)
    cat = call.catalogue
    if not str(call.arguments.get("subscription") or "").strip() and len(held) != 1:
        return {"subscriptions": [{"subscription": row["key"] or None, "integration": row["id"], "name": row["name"],
                                   "permissions": shown(cat, row["permissions"]),
                                   "services": sorted({e.service for name in row["expanded"] for e in found.get(name, ())}),
                                   **({"waiting_for_approval": row["waiting"]} if row["waiting"] else {})}
                                  for row in held],
                "note": ("name one as subscription for the paths and examples each permission opens" if held
                         else f"{call.agent} holds no Azure subscription; {ASK}")}
    row = subscription_row(call)
    call.integration = row["id"]
    subscription = str(row["key"] or "")
    levels = {name: cat.action(name) for name in row["expanded"] if getattr(cat.action(name), "level", "")}
    return {"subscription": subscription or None, "integration": row["id"], "name": row["name"],
            "permissions": [{"permission": levels[name].label or name, "covers": list(levels[name].covers)}
                            if name in levels else
                            {"permission": name, "opens": rest._opens(AZURE, found.get(name, ()), subscription),
                             **({"tables": list(graph_of(cat, name))} if graph_of(cat, name) else {}),
                             **rest.approved(cat, name, row.get("scopes"))}
                            for name in row["expanded"]],
            **({"waiting_for_approval": row["waiting"]} if row["waiting"] else {}),
            "note": "pass a service and a path under it to azure.read; a path is what follows the subscription in an "
                    "address, and a resource's id is one too. * in a path is one name, ** is the rest. tables are the "
                    "Resource Graph tables azure.query reads. A permission that opens nothing here has no tool in "
                    "this toolset"
                    + (". A permission that lists approved_for allows its changes, with azure.change, for those and "
                       "nothing else" if any(getattr(cat.action(name), "shape", None) for name in row["expanded"]) else "")}


def read(call: Call) -> str:
    """One GET on one of the subscription's APIs, one page, as JSON."""
    arguments = call.arguments
    service, asked = _service(arguments), rest._asked(AZURE, arguments)
    call.operation = service
    row = subscription_row(call)
    call.integration = where = row["id"]
    subscription = subscription_id(row)
    path = _path(arguments, subscription)
    found = _rules(call)
    hit = opened(found, row["expanded"], service, path, subscription)
    if hit is None:
        raise rest.not_opened(AZURE, found, where, row["expanded"], service, path, subscription, call.catalogue)
    rest.shaped(path)
    rest.never(AZURE, service, path, hit.rest.base)
    rest.settled(AZURE, asked, hit.rest, service, subscription)
    lease = Lease(call, row, subscription)

    def once() -> Any:
        # The lease is what the token is for, and the token could read more than the lease
        # grants. So what is sent is decided on what the lease granted, each time.
        now = opened(found, lease.granted, service, path, subscription)
        if now is None:
            raise rest.not_opened(AZURE, found, where, lease.granted, service, path, subscription, call.catalogue)
        rest.never(AZURE, service, path, now.rest.base)
        call.operation = f"{service}:{now.method} {now.glob}"
        pairs = rest.settled(AZURE, asked, now.rest, service, subscription)
        url = rest._address(AZURE, now.rest, lease, path)
        at = rest._at(call, f"{service} {path}", lease, now.permission)
        # Only a GET leaves here: Azure spells no read these tools make as a POST but one,
        # and that one is `query`.
        data = rest.answered(AZURE, *rest._send(AZURE, "GET", url, pairs, lease.token, None), at, lease.token)
        set_here = tuple(name.lower() for name, _ in now.rest.query)
        return rest.paged(AZURE, rest.veiled(AZURE, now.rest, data), url, set_here)

    return rest.fitted(AZURE, lease.ask(once))


def change(call: Call) -> dict[str, Any]:
    """One change on one of the subscription's APIs: a method, a path and a body that a
    change approved for the agent there allows (rest.py `change`). It is sent with the
    `api-version` its entry sets, and with no query of the call's own."""
    arguments = call.arguments
    method, body = rest.changed(AZURE, arguments)
    service = _service(arguments)
    call.operation = service
    row = subscription_row(call)
    subscription = subscription_id(row)
    return rest.change(AZURE, call, _rules(call), row, subscription, service, method, _path(arguments, subscription), body)


# ---- query: Resource Graph ----------------------------------------------------------

def _code(query: str) -> str:
    """A query with what its text literals hold blanked out, each character for a space,
    so what is left is the query's own words at the places they stand. A literal is in
    single or double quotes on one line; any other way of writing one is not taken."""
    out, i, size = [], 0, len(query)
    while i < size:
        ch = query[i]
        if ch == "`" or (ch in "'\"" and i and query[i - 1] == "@"):
            raise Invalid("query writes text in single or double quotes, with no @ before a quote and no backtick")
        if ch not in "'\"":
            out.append(ch)
            i += 1
            continue
        end = i + 1
        while end < size and query[end] != ch:
            if query[end] in "\r\n":
                raise Invalid("query has text in quotes that runs over the end of a line")
            end += 2 if query[end] == "\\" else 1
        if end >= size:
            raise Invalid("query opens a quote and does not close it")
        out.append(ch + " " * (end - i - 1) + ch)
        i = end + 1
    return "".join(out)


def _closing(code: str, opened_at: int) -> int:
    """Where the parenthesis opened at `opened_at` closes."""
    depth = 0
    for at in range(opened_at, len(code)):
        depth += {"(": 1, ")": -1}.get(code[at], 0)
        if not depth:
            return at
    raise Invalid("query opens a parenthesis and does not close it")


def _reads(code: str) -> list[tuple[int, int, bool]]:
    """Every place a query reads a table: `(start, end, bare)` of its name. A query reads
    one at its start, after `join` or `union` (by its name, or as `(table | ...)`), and
    wherever it writes `(table | ...)`. `bare` is a name after join or union with no
    parentheses around it."""
    start = re.match(rf"\s*({_IDENT})\s*(\||$)", code)
    if start is None:
        raise Invalid("query starts with the table it reads, then |: e.g. resources | where type =~ "
                      "'microsoft.compute/virtualmachines' | project name, location")
    found = {start.start(1): (start.end(1), False)}
    for word in re.finditer(r"(?<![\w.$])(join|union|lookup)\b", code):
        at = word.end()
        while True:
            while (setting := _SETTING_RE.match(code, at)) is not None:
                at = setting.end()
            at += len(code[at:]) - len(code[at:].lstrip())
            if code[at:at + 1] == "(":
                name = re.match(rf"\(\s*({_IDENT})", code[at:])
                if name is None:
                    raise Invalid(f"query names the table of a {word.group(1)} plainly: ({'{table}'} | ...)")
                found.setdefault(at + name.start(1), (at + name.end(1), False))
                at = _closing(code, at) + 1
            else:
                name = _IDENT_RE.match(code, at)
                if name is None or code[name.end():name.end() + 1] == "*":
                    raise Invalid(f"query names the table of a {word.group(1)} plainly, with no pattern: "
                                  f"{word.group(1)} (table | ...)")
                found.setdefault(name.start(), (name.end(), True))
                at = name.end()
            at += len(code[at:]) - len(code[at:].lstrip())
            if word.group(1) != "union" or code[at:at + 1] != ",":
                break
            at += 1
    for inner in re.finditer(rf"\(\s*({_IDENT})\s*\|", code):
        found.setdefault(inner.start(1), (inner.end(1), False))
    return [(at, end, bare) for at, (end, bare) in sorted(found.items())]


def graph_tables(cat: Catalogue | None, permissions) -> tuple[str, ...]:
    """The Resource Graph tables `permissions` read, each once, in the catalogue's order."""
    return tuple(dict.fromkeys(table for name in permissions for table in graph_of(cat, name) if table in GRAPH_TABLES))


def checked(query: str, tables: tuple[str, ...], where: str, cat: Catalogue | None = None) -> tuple[str, list[str]]:
    """A Resource Graph query as it is sent, and the tables it reads: `(query, tables)`.

    It is one statement that starts with a table among `tables`, the ones the agent's
    permissions on the subscription read, and every other table it reads is among them
    too. It defines no name, holds no comment, names no table by a function, and writes a
    key with a dot and never in brackets, so every key it names can be read off it. It
    names no key whose value is never shown (`REDACT`), in its own words or in a text.
    `resources` is read without the types whose properties are stored values
    (`GRAPH_CLOSED_TYPES`): that is written into the query at each place it reads the
    table. A sentence here names a table or a key from this module's own lists, and never
    a word of the query."""
    # In lower case letter for letter, so a place in it is the same place in the query.
    code = "".join(ch.lower() if ch.isascii() else ch for ch in _code(query))
    for pattern, says in GRAPH_REFUSED:
        if pattern.search(code):
            raise Refused(f"the query {says}; a query is one statement that reads the tables you hold, and no "
                          "permission in the room allows more")
    plain = tuple(key for key in REDACT if "." not in key)
    parents = {key.split(".")[0] for key in REDACT if "." in key}
    for word in _IDENT_RE.findall(query.lower()):
        named = next((key for key in plain if word.endswith(key)), word if word in parents else "")
        if named:
            raise Refused(f"the query names {named}, a key whose value is never shown; no permission in the room "
                          "allows it")
    reads = _reads(code)
    every = (*GRAPH_TABLES, *GRAPH_OTHER_TABLES)
    used: list[str] = []
    for at, end, _ in reads:
        table = code[at:end]
        if table in tables:
            used.append(table)
            continue
        openers = [a.name for a in (cat.for_vendor(VENDOR) if cat is not None else ()) if table in graph_of(cat, a.name)]
        if openers:
            raise rest._lacking(cat, f"the Resource Graph table {table}", openers, where)
        if table in every:
            raise Refused(f"no permission in the room opens the Resource Graph table {table}; azure.subscriptions lists "
                          "the tables yours read")
        raise Refused("the query reads something that is not a Resource Graph table you hold; azure.subscriptions "
                      "lists the tables yours read" + (f": {', '.join(tables)}" if tables else ""))
    places = {at for at, _, _ in reads}
    for word in re.finditer(rf"(?<![\w.$]){_IDENT}", code):
        if word.group(0) in every and word.start() not in places:
            raise Refused(f"the query names the table {word.group(0)} where it is not read as one; a table is read at "
                          "the start of a query, after join or union, or as (table | ...)")
    sent = query
    for at, end, bare in reversed(reads):
        if code[at:end] == "resources":
            sent = sent[:at] + (f"(resources{GRAPH_WITHOUT})" if bare else sent[at:end] + GRAPH_WITHOUT) + sent[end:]
    return sent, list(dict.fromkeys(used))


def _unwrapped(value: Any) -> Any:
    """`value` with the keys of `REDACT` left out of any text in it that is itself JSON: a
    query can hand back a whole object as one text."""
    if isinstance(value, dict):
        return {key: _unwrapped(inner) for key, inner in value.items()}
    if isinstance(value, list):
        return [_unwrapped(inner) for inner in value]
    if isinstance(value, str) and value[:1] in "{[":
        try:
            inner = json.loads(value)
        except ValueError:
            return value
        if isinstance(inner, (dict, list)):
            return json.dumps(_unwrapped(rest.redacted(inner, REDACT)))
    return value


def query(call: Call) -> str:
    """One Resource Graph query on one subscription: rows, up to a cap."""
    arguments = call.arguments
    text = arguments.get("query")
    if not isinstance(text, str) or not text.strip() or len(text) > GRAPH_QUERY_MAX:
        raise Invalid(f"query is a Resource Graph query of at most {GRAPH_QUERY_MAX} characters, e.g. resources | where "
                      "type =~ 'microsoft.compute/virtualmachines' | project name, location, properties.hardwareProfile.vmSize")
    text = text.strip()
    limit, page = _limit(arguments, GRAPH_DEFAULT, GRAPH_CAP), _page_token(arguments)
    call.operation = "graph"
    row = subscription_row(call)
    call.integration = where = row["id"]
    subscription = subscription_id(row)
    found = _rules(call)
    cat = call.catalogue
    rest.tool_opened(AZURE, found, where, row["expanded"], "query", cat)
    checked(text, graph_tables(cat, row["expanded"]), where, cat)
    lease = Lease(call, row, subscription)

    def once() -> Any:
        permission = rest.tool_opened(AZURE, found, where, lease.granted, "query", cat)
        sent, used = checked(text, graph_tables(cat, lease.granted), where, cat)
        call.operation = f"graph:{'+'.join(used)}"
        body = {"subscriptions": [subscription], "query": sent,
                "options": {"$top": limit, "resultFormat": "objectArray", **({"$skipToken": page} if page else {})}}
        at = rest._at(call, "the Resource Graph query", lease, permission)
        pairs = _version(found, permission, "query")
        return rest.answered(AZURE, *rest._send(AZURE, "POST", GRAPH_URL, pairs, lease.token, body), at, lease.token), used

    data, used = lease.ask(once)
    data = data if isinstance(data, dict) else {}
    rows = [r for r in (data.get("data") or []) if isinstance(r, dict)] if isinstance(data.get("data"), list) else []
    rows = _unwrapped(rest.redacted(rows[:limit], REDACT))
    more = data.get("$skipToken")
    return rest.fitted(AZURE, {
        **({"page_token": more} if isinstance(more, str) and more else {}),
        "subscription": subscription, "tables": used, "count": len(rows), "total": data.get("totalRecords"),
        **({"truncated": True} if str(data.get("resultTruncated")).lower() == "true" else {}), "rows": rows})


# ---- metrics and the activity log --------------------------------------------------

def _resource(arguments: dict[str, Any], subscription: str, needed: bool) -> str:
    """The resource a call is about, as its path under the subscription."""
    raw = arguments.get("resource")
    if raw is None or raw == "":
        if needed:
            raise Invalid("resource is the resource's id, or its path under the subscription, e.g. "
                          "resourceGroups/my-group/providers/Microsoft.Compute/virtualMachines/web-1")
        return ""
    if not isinstance(raw, str) or len(raw) > PATH_MAX:
        raise Invalid("resource is the resource's id, or its path under the subscription")
    path = _under(raw, subscription)
    rest.shaped(path)
    if not _RESOURCE_RE.match(path):
        raise Invalid("resource is one resource in a resource group: resourceGroups/<group>/providers/<provider>/"
                      "<type>/<name>")
    return path


def _base(subscription: str) -> str:
    return f"https://{HOST}/subscriptions/{subscription}"


def metrics(call: Call) -> str:
    """Azure Monitor metrics of one resource inside a window, at a step."""
    arguments = call.arguments
    raw = arguments.get("metrics")
    names = [n.strip() for n in raw.split(",")] if isinstance(raw, str) else raw
    if not isinstance(names, list) or not names or len(names) > METRICS_MAX \
            or not all(isinstance(n, str) and _METRIC_RE.match(n) for n in names):
        raise Invalid(f"metrics names at most {METRICS_MAX} metrics of the resource, e.g. Percentage CPU; azure.read on "
                      "its metricDefinitions lists them")
    kind = str(arguments.get("aggregation") or AGGREGATIONS[0]).strip().title()
    if kind not in AGGREGATIONS:
        raise Invalid("aggregation must be one of " + ", ".join(AGGREGATIONS))
    start, end, minutes = rest.window(AZURE, arguments, SERIES_BACK_DAYS)
    try:
        asked = int(arguments.get("step_minutes") or 0)
    except (TypeError, ValueError):
        asked = 0
    # The step grows with the window: a series is never more than POINTS_CAP points long.
    want = max(asked, -(-minutes // POINTS_CAP))
    step = next((spelled for size, spelled in STEPS if size >= want), STEPS[-1][1])
    call.operation = "monitor:metrics"
    row = subscription_row(call)
    call.integration = where = row["id"]
    subscription = subscription_id(row)
    resource = _resource(arguments, subscription, needed=True)
    rest.never(AZURE, "monitor", resource, _base(subscription))
    found = _rules(call)
    rest.tool_opened(AZURE, found, where, row["expanded"], "metrics", call.catalogue)
    lease = Lease(call, row, subscription)
    url = f"{_base(subscription)}/{resource}/providers/Microsoft.Insights/metrics"

    def once() -> Any:
        permission = rest.tool_opened(AZURE, found, where, lease.granted, "metrics", call.catalogue)
        at = rest._at(call, "the metrics", lease, permission)
        pairs = [*_version(found, permission, "metrics"), ("metricnames", ",".join(names)), ("timespan", f"{start}/{end}"),
                 ("interval", step), ("aggregation", kind)]
        return rest.answered(AZURE, *rest._send(AZURE, "GET", url, pairs, lease.token, None), at, lease.token)

    data = lease.ask(once)
    data = data if isinstance(data, dict) else {}
    series = []
    for metric in (m for m in (data.get("value") or []) if isinstance(m, dict)):
        for line in (t for t in (metric.get("timeseries") or [{}]) if isinstance(t, dict)):
            series.append({
                "metric": (metric.get("name") or {}).get("value"), "unit": metric.get("unit"),
                **({"error": str(metric.get("errorCode"))} if metric.get("errorCode") not in (None, "Success") else {}),
                "dimensions": {str((d.get("name") or {}).get("value")): d.get("value")
                               for d in (line.get("metadatavalues") or []) if isinstance(d, dict)},
                "points": [{"time": p.get("timeStamp"), "value": p.get(kind.lower())}
                           for p in (line.get("data") or [])[:POINTS_CAP] if isinstance(p, dict)]})
    return rest.fitted(AZURE, {"subscription": subscription, "resource": resource, "from": start, "to": end,
                               "minutes": minutes, "step": step, "aggregation": kind, "series": series,
                               "count": len(series)})


def _caller(event: dict) -> Any:
    """Who made a change, as the event says it or as its sign-in says it."""
    claims = event.get("claims") if isinstance(event.get("claims"), dict) else {}
    return event.get("caller") or claims.get(_UPN) or claims.get(_CLAIM_NAME) or claims.get("appid")


def _worded(value: Any) -> Any:
    """A value Azure writes as `{value, localizedValue}`, as its value."""
    return value.get("value") if isinstance(value, dict) else value


def activity(call: Call) -> str:
    """The subscription's activity log inside a window: who changed what, and how it went."""
    arguments = call.arguments
    limit, page = _limit(arguments, EVENT_DEFAULT, EVENT_CAP), _page_token(arguments)
    group = arguments.get("resource_group")
    if group not in (None, "") and (not isinstance(group, str) or not _GROUP_RE.match(group)):
        raise Invalid("resource_group is a resource group's name")
    start, end, minutes = rest.window(AZURE, arguments, ACTIVITY_BACK_DAYS)
    call.operation = "activity:events"
    row = subscription_row(call)
    call.integration = where = row["id"]
    subscription = subscription_id(row)
    resource = _resource(arguments, subscription, needed=False)
    if resource and group:
        raise Invalid("name a resource or a resource_group, not both")
    if resource:
        rest.never(AZURE, "activity", resource, _base(subscription))
    found = _rules(call)
    rest.tool_opened(AZURE, found, where, row["expanded"], "activity", call.catalogue)
    lease = Lease(call, row, subscription)
    # The times come first and are the tool's own; what an agent names is one name in quotes
    # after them, held to plain characters, so nothing written there reaches outside the window.
    within = f"eventTimestamp ge '{start}' and eventTimestamp le '{end}'"
    if group:
        within += f" and resourceGroupName eq '{group}'"
    if resource:
        within += f" and resourceUri eq '/subscriptions/{subscription}/{resource}'"
    url = f"{_base(subscription)}/providers/Microsoft.Insights/eventtypes/management/values"

    def once() -> Any:
        permission = rest.tool_opened(AZURE, found, where, lease.granted, "activity", call.catalogue)
        at = rest._at(call, "the activity log", lease, permission)
        pairs = [*_version(found, permission, "activity"), ("$filter", within), *([("$skiptoken", page)] if page else [])]
        return rest.answered(AZURE, *rest._send(AZURE, "GET", url, pairs, lease.token, None), at, lease.token)

    data = lease.ask(once)
    data = data if isinstance(data, dict) else {}
    events = [e for e in (data.get("value") or []) if isinstance(e, dict)]
    # The next page is named only when every event of this one was shown, and only by the
    # one token of an address that is this call's own.
    link = rest.next_query(AZURE, data.get("nextLink"), url) or {}
    more = next((value for name, value in link.items() if name.lower() == "$skiptoken"), "") if len(events) <= limit else ""
    cap = max(100, min(EVENT_TEXT_CAP, 20_000 // limit))
    return rest.fitted(AZURE, {
        **({"page_token": more} if more else {}),
        "subscription": subscription, "from": start, "to": end, "minutes": minutes,
        # Each event as these fields and no others: what a request or an answer held
        # (`properties`) is never shown.
        "events": [{"time": e.get("eventTimestamp"), "operation": _worded(e.get("operationName")),
                    "status": _worded(e.get("status")), "sub_status": _worded(e.get("subStatus")),
                    "level": e.get("level"), "category": _worded(e.get("category")), "caller": _caller(e),
                    "resource": e.get("resourceId"), "resource_group": e.get("resourceGroupName"),
                    "provider": _worded(e.get("resourceProviderName")),
                    "action": (e.get("authorization") or {}).get("action") if isinstance(e.get("authorization"), dict) else None,
                    "correlation_id": e.get("correlationId"),
                    "description": str(e.get("description") or "")[:cap]} for e in events[:limit]],
        "count": len(events[:limit]),
        **({"cut": len(events) - limit, "note": "this page held more events than limit, so the page after is not "
                                                "named; ask for a shorter window"} if len(events) > limit else {})})


_SUBSCRIPTION = {"type": "string", "description": "The Azure subscription: its subscription id, or the name the room "
                                                  "knows it by. Optional when you hold one; azure.subscriptions "
                                                  "lists them."}
_MINUTES = {"type": "integer", "description": f"How many minutes to read (default {WINDOW_DEFAULT_MIN}, at most "
                                              f"{WINDOW_MAX_MIN}): the last ones up to now, or with only from or only "
                                              "to, the ones after from or before to. Not read when both are given."}
_TO = {"type": "string", "description": "End of the window in UTC, e.g. 2026-12-01T01:30:00Z; at most a day after "
                                        "from. With no from, the window is the minutes before it."}
_PAGE = {"type": "string", "description": "The page_token of the answer before, with every other argument the same."}


def _from(days: int) -> dict[str, str]:
    return {"type": "string", "description": f"Start of the window in UTC, e.g. 2026-12-01T01:18:00Z, at most {days} "
                                             "days back. With no to, the window runs for minutes from here."}


# Any Azure permission opens every tool: which service and which path a call may read,
# and which tables a query may, is decided on each call, from what the agent holds on the
# subscription it names.
TOOLSET = Toolset(
    name=NAME, vendor=VENDOR, scope=READ_SCOPE, needs_connection=True,
    description="Azure through the room's permissions: read what the calling agent's permissions on the named "
                "subscription open, each call on an hour's lease minted for that agent and used here alone. A call is "
                "sent only when a permission the agent holds there opens it. Nothing is changed: every call is a read. "
                "Secret values, keys, connection strings, environment values and stored data are never read.",
    tools=(
        Tool(name="subscriptions",
             description="What you may read on Azure. With a subscription (or when you hold one): the permissions the "
                         "room has granted you there and, for each, the services and paths it opens, the Resource "
                         "Graph tables it reads, and example calls for azure.read. With several and none named: the "
                         "list to pick from. Read this before azure.read. No Azure call is made.",
             input_schema={"type": "object", "properties": {"subscription": _SUBSCRIPTION}},
             run=_named("subscriptions", subscriptions)),
        Tool(name="read",
             description="Read one page from one of a subscription's Azure APIs and return its answer as JSON: one "
                         "GET on a service and path your permissions there open (azure.subscriptions lists them). The "
                         "api-version is set for you. Filter with $filter and size a page with $top where the list "
                         "takes them; an answer with more pages has next: pass what it holds in query for the page "
                         "after. Secret values, keys and stored data are never read, and $expand is not sent.",
             input_schema={"type": "object", "properties": {
                 "subscription": _SUBSCRIPTION,
                 "service": {"type": "string", "description": "The service's short name, as azure.subscriptions lists "
                                                              "it: resources, compute, network, storage."},
                 "path": {"type": "string", "description": "The path under the subscription, as azure.subscriptions "
                                                           "lists it, e.g. resourceGroups or "
                                                           "providers/Microsoft.Compute/virtualMachines. A resource's "
                                                           "id is a path too."},
                 "query": {"type": "object", "description": "Query parameters as the Azure API names them, e.g. "
                                                            "{\"$top\": 50, \"$filter\": \"location eq 'eastus'\"}, "
                                                            "or what next held in the answer before."},
             }, "required": ["service", "path"]},
             run=_named("read", read)),
        Tool(name="change",
             description="Make one change on one of a subscription's Azure APIs: a POST, PUT or PATCH on a path, "
                         "with a body, that a change approved for you on that subscription allows and nothing else "
                         "(azure.subscriptions lists what is approved, under approved_for). It is put on record under "
                         "your name. Nothing is ever deleted.",
             input_schema={"type": "object", "properties": {
                 "subscription": _SUBSCRIPTION,
                 "service": {"type": "string", "description": "The service's short name, as azure.subscriptions lists it."},
                 "method": {"type": "string", "enum": list(rest.WRITE_METHODS)},
                 "path": {"type": "string", "description": "The path after the subscription, as the approved change "
                                                           "names it, or a resource's id."},
                 "body": {"type": "object", "description": "The body, as the change takes it. Left out for a change "
                                                           "that takes none."},
             }, "required": ["service", "method", "path"]},
             run=_named("change", change), risk="write", scope=WRITE_SCOPE),
        Tool(name="query",
             description=f"Run one Azure Resource Graph query on a subscription and return its rows, at most "
                         f"{GRAPH_CAP} a call; page with page_token. The query is one statement that starts with a "
                         "table your permissions read (azure.subscriptions lists them), e.g. resources | where type "
                         "=~ 'microsoft.compute/virtualmachines' | project name, location. It may join or union only "
                         "tables you hold, written as (table | ...). Write a key with dots, not in brackets. Resources "
                         "whose properties are stored values, such as container groups and container apps, are left "
                         "out of resources, and a key whose value is never shown cannot be named.",
             input_schema={"type": "object", "properties": {
                 "subscription": _SUBSCRIPTION,
                 "query": {"type": "string", "description": "The Resource Graph query (KQL), one statement, starting "
                                                            "with a table: resources, resourcecontainers, "
                                                            "policyresources."},
                 "limit": {"type": "integer", "description": f"Most rows to return (default {GRAPH_DEFAULT}, at most "
                                                             f"{GRAPH_CAP})."},
                 "page_token": _PAGE,
             }, "required": ["query"]},
             run=_named("query", query)),
        Tool(name="metrics",
             description=f"Azure Monitor metrics of one resource inside a window (the last minutes asked for, or a "
                         f"from/to window up to a day wide and up to {SERIES_BACK_DAYS} days back), at a step: each "
                         f"metric's unit and its points, at most {POINTS_CAP} a series. azure.read on the resource's "
                         "providers/Microsoft.Insights/metricDefinitions lists the metrics it has.",
             input_schema={"type": "object", "properties": {
                 "subscription": _SUBSCRIPTION,
                 "resource": {"type": "string", "description": "The resource's id, or its path under the subscription: "
                                                               "resourceGroups/<group>/providers/<provider>/<type>/"
                                                               "<name>."},
                 "metrics": {"type": "string", "description": f"Up to {METRICS_MAX} metric names, separated by commas, "
                                                              "e.g. Percentage CPU,Network In Total."},
                 "aggregation": {"type": "string", "enum": list(AGGREGATIONS),
                                 "description": "How each point is made from the step (default Average)."},
                 "minutes": _MINUTES, "from": _from(SERIES_BACK_DAYS), "to": _TO,
                 "step_minutes": {"type": "integer", "description": "Minutes between points: 1, 5, 15, 30, 60, 360, "
                                                                    "720 or 1440, widened so a series stays within "
                                                                    "the point cap."},
             }, "required": ["resource", "metrics"]},
             run=_named("metrics", metrics)),
        Tool(name="activity",
             description=f"The subscription's activity log inside a window (the last minutes asked for, or a from/to "
                         f"window up to a day wide and up to {ACTIVITY_BACK_DAYS} days back): for each event its "
                         "time, operation, status, caller and resource. Narrow it to a resource group or to one "
                         f"resource. At most {EVENT_CAP} events a call; page with page_token. What a request or an "
                         "answer held is never shown.",
             input_schema={"type": "object", "properties": {
                 "subscription": _SUBSCRIPTION,
                 "resource_group": {"type": "string", "description": "Only events in this resource group."},
                 "resource": {"type": "string", "description": "Only events on this resource: its id, or its path "
                                                               "under the subscription."},
                 "minutes": _MINUTES, "from": _from(ACTIVITY_BACK_DAYS), "to": _TO,
                 "limit": {"type": "integer", "description": f"Most events to return (default {EVENT_DEFAULT}, at most "
                                                             f"{EVENT_CAP}). The more events, the shorter each "
                                                             "description."},
                 "page_token": _PAGE,
             }}, run=_named("activity", activity)),
    ),
)
