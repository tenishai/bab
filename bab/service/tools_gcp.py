"""gcp: an agent's Google Cloud, read through its own lease on the project it names.

Each Google Cloud project a room lends to agents is an integration. A tool that
reaches Google takes the agent's lease on that project (`call.lease`): an access
token for the identity behind the connection. Google has no session policy, so that
token carries the same roles whichever of the room's permissions the agent holds
(minters.py, `GcpMinter`). The narrowing is done here, and the catalogue says how.

Under each Google Cloud permission, `extra.rest` lists what it opens, one entry for
each API: the `service` an agent names, the `base` address, the paths under it that
may be read (`allow`), the ones that may not (`deny`), the keys whose values are left
out of an answer (`redact`), the query parameters the tool sets itself (`query`), a
read Google spells as a POST with the one body it is sent with (`post`), the tools of
this toolset it opens (`tools`), and `examples`. A call is sent only when a permission
the lease grants opens its service and its path. Nothing here names a permission or a
service.

How that data is read, matched and sent is not Google's alone, and lives in rest.py.
What is here is what is Google's: the profile rest.py reads it with (`GCP`), which
project a call is for, Google's own words for a refusal, and the toolset with its two
tools that read inside a window (`logs`, `metrics`). A name that rest.py now has and
this module had before is still here, with Google Cloud's profile already in it.

A change is `change`: one POST, PUT or PATCH that a write shape of the catalogue allows
(`extra.rest` `write` rules, each held to a scope a reviewer approved) or that a custom
change approved for the agent names. It is sent by rest.py `change` and is put on record
as `tool.wrote`. It runs on a lease of its own, for the one permission it is made under:
that token is for the connection's identity for changes (`change_service_account`), which
no read is ever sent with, and the token reads are sent with can change nothing.

Settled, in this order, each as a sentence:

- the project: a row the agent holds, by its project id or the room's name for it;
- the service and the path: a permission the agent holds there opens them;
- the path's shape: plain characters, under the service's base and nowhere else;
- what is never sent, whatever the catalogue says: a call that reads data or hands
  back a credential, an answer in any form but JSON, a query key that changes who
  pays or who asks;
- the same question again on the lease, since the lease is what the token is for.
"""

from __future__ import annotations

import json
import re
import urllib.parse
from typing import Any

import httpx

from bab.catalogue import Catalogue
from bab.service import rest
from bab.service.rest import (  # noqa: F401 - the names this module had before rest.py did
    ASK,
    MAX_BYTES,
    PATH_MAX,
    QUERY_KEYS_MAX,
    QUERY_VALUE_MAX,
    REDACTED,
    SHOWN_MAX,
    TIMEOUT_SEC,
    WINDOW_DEFAULT_MIN,
    WINDOW_MAX_MIN,
    At,
    Expired,
    Opened,
    Rest,
    _at,
    _json,
    _lacking,
    _or,
    _shown,
    asked_for,
    redacted,
    shaped,
)
from bab.service.tools import (
    Call,
    Failed,
    Invalid,
    Refused,
    Tool,
    ToolError,
    Toolset,
    shown,
)

NAME = "gcp"
VENDOR = "gcp"
READ_SCOPE = "gcp:read"
WRITE_SCOPE = "gcp:write"
# The project an example is checked with when the catalogue is read.
SAMPLE_PROJECT = "my-project-1234"

# Never sent, whatever the catalogue says. A call that reads what a service holds:
DATA_VERBS = (":access", ":decrypt", ":pull", ":export")
# and a call whose answer is a credential, or that signs as someone.
CREDENTIAL_VERBS = (":signBlob", ":signJwt", ":generateAccessToken", ":generateIdToken")
CREDENTIAL_ENDS = ("/authString",)
# Never changed, whatever a catalogue or a request says: what decides who may do what. A
# call that sets a resource's IAM policy, on any service, and every change on the services
# whose whole purpose is identity. Reads of them are the read permissions' to open.
GRANT_ENDS = (":setIamPolicy",)
GRANT_SERVICES = ("iam", "iamcredentials")
# The reads Google spells as a POST. One is sent only where the catalogue writes it as a
# `post` rule, with the body written there. Nothing else is ever a POST from `read`.
POST_VERBS = (":getIamPolicy",)
# Query keys that change who pays for a call, who it is from, or the form of its answer.
NEVER_QUERY = ("userproject", "key", "access_token", "oauth_token", "callback", "upload_protocol", "uploadtype")

# Log entries and time series are data, so they are read through a window (rest.py
# `window`): an hour unless asked, a day at most, and no further back than Google keeps them.
LOG_BACK_DAYS = 30
SERIES_BACK_DAYS = 42
LOG_DEFAULT = 50
LOG_CAP = 100
# One entry's text is at most this long, and less when many entries are asked for.
LOG_TEXT_CAP = 2000
LOG_TEXT_BUDGET = 50_000
SERIES_DEFAULT = 20
SERIES_CAP = 50
POINTS_CAP = 120
FILTER_CAP = 1000
PAGE_TOKEN_MAX = 4000
ALIGNERS = ("ALIGN_MEAN", "ALIGN_MAX", "ALIGN_MIN", "ALIGN_SUM", "ALIGN_RATE", "ALIGN_DELTA", "ALIGN_COUNT",
            "ALIGN_PERCENTILE_50", "ALIGN_PERCENTILE_95", "ALIGN_PERCENTILE_99")
LOGGING_ENTRIES_URL = "https://logging.googleapis.com/v2/entries:list"
MONITORING_SERIES_URL = "https://monitoring.googleapis.com/v3/projects/{project}/timeSeries"
# The tools of this toolset a permission can open by name (`tools:` in an entry).
OWN_TOOLS = ("logs", "metrics")

# What stands in for Google in a test: an httpx transport (None is the network), the
# time, and the clock a read is timed on. `GCP` reads each from this module every time
# it is used, so one that a test sets here takes effect.
TRANSPORT: httpx.BaseTransport | None = None
_now = rest._now
_clock = rest._clock

_PROJECT_ID_RE = re.compile(r"^[a-z][a-z0-9-]{4,28}[a-z0-9]$")
_PROJECT_ARG_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,62}$")
_SERVICE_RE = rest._SERVICE_RE
_IAM_NAME = r"([a-z][A-Za-z0-9]*(?:\.[A-Za-z][A-Za-z0-9]*){2,3})"
# How Google names the IAM permission a caller lacks, across its APIs.
_IAM_NAMED = (re.compile(rf"[Pp]ermissions? ['\"]?{_IAM_NAME}"),
              re.compile(rf"Required ['\"]{_IAM_NAME}['\"] permission"),
              re.compile(rf"does not have {_IAM_NAME} access"))


# How an answer that was too large to read can be made smaller, on a Google API.
NARROW = "trim it with fields=, or ask for a smaller page (pageSize or maxResults)"


def _error(data: Any) -> dict:
    """Google's `error` object in the body of a refusal, or nothing."""
    err = data.get("error") if isinstance(data, dict) else None
    return err if isinstance(err, dict) else {}


# Google Cloud, as rest.py needs it said.
GCP = rest.Profile(
    vendor=VENDOR, toolset=NAME, label="Google Cloud", api="Google", noun="project", lister="projects",
    own_tools=OWN_TOOLS,
    placeholder="{project}", sample=SAMPLE_PROJECT, hosts=(".googleapis.com",),
    auth="Bearer", token_field="gcp_access_token", tie_field="gcp_project", user_agent="bab-tools",
    never_data=DATA_VERBS, never_credential=CREDENTIAL_VERBS, never_credential_ends=CREDENTIAL_ENDS,
    never_query=NEVER_QUERY, form_key="alt", form_value="json", post_verbs=POST_VERBS,
    writes=True, change_apart=True, never_grant_ends=GRANT_ENDS, never_grant_services=GRANT_SERVICES,
    page_token="nextPageToken", error_text=("error", "message"),
    service_example="compute", query_examples="fields, pageToken, filter",
    narrow=NARROW, shorten="trim it with fields=, or ask for a smaller page",
    forbidden=lambda data, message, at: _forbidden(_error(data), message, at),
    not_found="the resource is not there, or the path or the location is wrong",
    transport=lambda: TRANSPORT, now=lambda: _now(), clock=lambda: _clock())


# ---- rest.py, with Google Cloud's profile in it --------------------------------------
# Each is the function of the same name in rest.py, as this module's own code, tools_k8s.py
# and the tests call it: without the profile.

def rules(cat: Catalogue) -> dict[str, tuple[Rest, ...]]:
    """What each Google Cloud permission in the catalogue opens, in the catalogue's order."""
    return rest.rules(GCP, cat)


def ready(cat: Catalogue | None = None) -> None:
    """Whether this toolset can run here: the catalogue has to say what each Google Cloud
    permission opens, and say it in a way that can be used."""
    rest.ready(GCP, cat)


def _rules(call: Call) -> dict[str, tuple[Rest, ...]]:
    return rest._rules(GCP, call)


def opened(found: dict[str, tuple[Rest, ...]], permissions, service: str, path: str, project: str) -> Opened | None:
    return rest.opened(GCP, found, permissions, service, path, project)


def never(service: str, path: str) -> None:
    rest.never(GCP, service, path)


def not_opened(found: dict[str, tuple[Rest, ...]], where: str, permissions, service: str, path: str,
               project: str, cat: Catalogue | None = None) -> ToolError:
    return rest.not_opened(GCP, found, where, permissions, service, path, project, cat)


def tool_opened(found: dict[str, tuple[Rest, ...]], where: str, permissions, tool: str,
                cat: Catalogue | None = None) -> str:
    return rest.tool_opened(GCP, found, where, permissions, tool, cat)


def _asked(arguments: dict[str, Any]) -> list[tuple[str, str]]:
    return rest._asked(GCP, arguments)


def settled(pairs: list[tuple[str, str]], rest_: Rest, service: str, project: str) -> list[tuple[str, str]]:
    return rest.settled(GCP, pairs, rest_, service, project)


def window(arguments: dict[str, Any], back_days: int) -> tuple[str, str, int]:
    return rest.window(GCP, arguments, back_days)


class Lease(rest.Lease):
    """One project for one call: the row, the lease on it and what that lease granted
    (rest.py `Lease`, for Google Cloud)."""

    def __init__(self, call: Call, row: dict, project: str):
        super().__init__(GCP, call, row, project)

    @property
    def project(self) -> str:
        return self.key


def _send(method: str, url: str, pairs: list[tuple[str, str]], token: str, body: dict | None, *,
          accept: str = "application/json", narrow: str = NARROW) -> tuple[int, str, bytes]:
    """One request to Google: `(status, content type, body)` (rest.py `_send`). `accept` is
    the form of answer asked for, and `narrow` how a caller makes one that was too large
    smaller: both are for a toolset whose answers are not a Google API's (tools_k8s)."""
    return rest._send(GCP, method, url, pairs, token, body, accept=accept, narrow=narrow)


def answered(status: int, content_type: str, raw: bytes, at: At, token: str) -> Any:
    """Google's answer as JSON, or its refusal as one sentence."""
    return rest.answered(GCP, status, content_type, raw, at, token)


def fitted(answer: Any) -> str:
    return rest.fitted(GCP, answer)


def _named(tool: str, run, toolset: str = NAME):
    return rest._named(tool, run, toolset)


def _opens(rests: tuple[Rest, ...], project: str) -> list[dict]:
    return rest._opens(GCP, rests, project)


# ---- what a call names -------------------------------------------------------------

def _service(arguments: dict[str, Any]) -> str:
    service = str(arguments.get("service") or "").strip()
    if not _SERVICE_RE.match(service):
        raise Invalid("service is the short name gcp.projects lists, e.g. compute, container, logging")
    return service


def _path(arguments: dict[str, Any]) -> str:
    path = arguments.get("path")
    if not isinstance(path, str) or not path.strip() or len(path) > PATH_MAX:
        raise Invalid("path is the part of the address after the service's base, e.g. aggregated/instances; "
                      "gcp.projects lists the paths you can read")
    return path.strip()


def _limit(arguments: dict[str, Any], default: int, cap: int) -> int:
    try:
        n = int(arguments.get("limit") or default)
    except (TypeError, ValueError):
        n = default
    return max(1, min(n, cap))


def _filter(arguments: dict[str, Any]) -> str:
    raw = arguments.get("filter")
    if raw is not None and not isinstance(raw, str):
        raise Invalid("filter must be text")
    text = (raw or "").strip()
    if len(text) > FILTER_CAP:
        raise Invalid(f"filter is too long (at most {FILTER_CAP} characters)")
    return text


def _page_token(arguments: dict[str, Any]) -> str:
    raw = arguments.get("page_token")
    if raw is None or raw == "":
        return ""
    if not isinstance(raw, str) or len(raw) > PAGE_TOKEN_MAX:
        raise Invalid("page_token is the nextPageToken of the answer before")
    return raw


def contained(expr: str) -> bool:
    """Whether a filter can be put in parentheses and stay there, so the window around it
    holds: it is one line with no comment, and every parenthesis and quote it opens it also
    closes. Logging reads a double quote as a string; whether a single quote is one too is
    not relied on, so the filter is checked both ways."""
    if "--" in expr or "\n" in expr or "\r" in expr:
        return False
    for marks in ('"', "\"'"):
        depth, inside, skip = 0, "", False
        for ch in expr:
            if skip:
                skip = False
            elif inside:
                if ch == "\\":
                    skip = True
                elif ch == inside:
                    inside = ""
            elif ch in marks:
                inside = ch
            elif ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth < 0:
                    return False
        if depth or inside:
            return False
    return True


# ---- which project -----------------------------------------------------------------

def held_projects(call: Call) -> list[dict]:
    """The Google Cloud projects the agent holds a grant on. A folder or organization
    holds projects and is not one, so it is never among them."""
    return [row for row in call.held(VENDOR) if row["kind"] != "org"]


def _listed(rows: list[dict]) -> str:
    return ", ".join(f"{r['id']} ({r['key']})" if r["key"] and r["key"] != r["id"] else r["id"] for r in rows)


def project_row(call: Call) -> dict:
    """The project a call is for: the one named, by the room's name for it or by its
    project id, or the one project the agent holds when it names none."""
    rows = call.held(VENDOR)
    held = [row for row in rows if row["kind"] != "org"]
    asked = str(call.arguments.get("project") or "").strip()
    if not asked:
        if len(held) == 1:
            return held[0]
        if not held:
            raise Refused(f"{call.agent} holds no Google Cloud project; {ASK}")
        raise Refused(f"{call.agent} holds more than one Google Cloud project, so name one as project: {_listed(held)}")
    if not _PROJECT_ARG_RE.match(asked):
        raise Invalid("project is the Google Cloud project id, or the name the room knows the project by")
    hit = next((row for row in rows if row["id"] == asked), None)
    if hit is None:
        same = [row for row in held if row["key"] == asked]
        if len(same) > 1:
            raise Refused(f"{call.agent} holds Google Cloud project {asked} under more than one name, so name one: "
                          f"{_listed(same)}")
        hit = same[0] if same else None
    if hit is None:
        also = f". It holds: {_listed(held)}" if held else ""
        raise Refused(f"{call.agent} holds nothing on Google Cloud project {asked}; {ASK}{also}")
    if hit["kind"] == "org":
        raise Refused(f"{asked} is a Google Cloud folder or organization, not a project; name one of its projects")
    return hit


def project_id(row: dict) -> str:
    """The project id a row's calls are made on. Every address is built with it, and a
    row is saved with whatever an admin wrote, so it is held to what a project id is."""
    project = str(row["key"] or "")
    if not _PROJECT_ID_RE.match(project):
        raise Failed(f"the room's row {row['id']} does not name a Google Cloud project id these tools can use, "
                     "so nothing is read there; an admin can connect the project again")
    return project


# ---- what Google refuses -----------------------------------------------------------

def _forbidden(err: dict, message: str, at: At) -> Failed:
    """Google's 403 as one sentence that says whose move it is, as far as Google says.
    The room's check has passed by now, so what is missing is on Google's side: an API
    that is off, or a role the identity behind the connection lacks. `at.key` is the
    project, and the roles are the ones the catalogue writes under the permission that
    opened the call (`extra.roles`)."""
    roles = tuple(str(r) for r in (at.extra.get("roles") or []))
    details = [d for d in (err.get("details") or []) if isinstance(d, dict)]
    reasons = {str(d.get("reason") or "") for d in (*details, *(e for e in (err.get("errors") or []) if isinstance(e, dict)))}
    stands_for = f"{at.permission} stands for ({', '.join(roles)})" if roles else f"{at.permission} stands for"
    refused = f"Google refused {at.what} on {at.where}"
    if reasons & {"SERVICE_DISABLED", "accessNotConfigured"}:
        info = next((d.get("metadata") or {} for d in details if d.get("reason") == "SERVICE_DISABLED"), {})
        api, consumer = str(info.get("service") or "")[:80], str(info.get("consumer") or "")[:80]
        there = f"{consumer}, the project Google checks for this call on {at.key}" if consumer else f"project {at.key}"
        return Failed(f"{refused}: the {api or 'needed'} API is not enabled in {there}. Someone who manages that "
                      "project can enable it; this is not about what you hold", "denied")
    lacking = next((str((d.get("metadata") or {}).get("permission") or "") for d in details
                    if d.get("reason") == "IAM_PERMISSION_DENIED"), "")
    if not lacking:
        lacking = next((hit.group(1) for hit in (p.search(message) for p in _IAM_NAMED) if hit), "")
    if lacking:
        return Failed(f"{refused}: the identity the room uses there lacks {lacking[:100]}. Either the roles "
                      f"{stands_for} are not granted to it on that project, or they do not carry that. Someone "
                      "who manages the Google Cloud project can tell; tell your owner", "denied")
    return Failed(f"{refused} and did not say what is missing: the identity the room uses there may lack the roles "
                  f"{stands_for}, or a rule of the organization denies it; its owner can check", "denied")


# ---- the tools ---------------------------------------------------------------------

def projects(call: Call) -> dict[str, Any]:
    """What the agent may read, from the ledger and the catalogue: no lease, no Google call.
    One project (the one named, or the only one held) with what each permission opens;
    several, as a list to pick from."""
    found = _rules(call)
    held = held_projects(call)
    if not str(call.arguments.get("project") or "").strip() and len(held) != 1:
        return {"projects": [{"project": row["key"] or None, "integration": row["id"], "name": row["name"],
                              "permissions": shown(call.catalogue, row["permissions"]),
                              "services": sorted({rest.service for name in row["expanded"] for rest in found.get(name, ())}),
                              **({"waiting_for_approval": row["waiting"]} if row["waiting"] else {})}
                             for row in held],
                "note": ("name one as project for the paths and examples each permission opens" if held
                         else f"{call.agent} holds no Google Cloud project; {ASK}")}
    row = project_row(call)
    call.integration = row["id"]
    project = str(row["key"] or "")
    cat = call.catalogue
    levels = {name: cat.action(name) for name in row["expanded"] if getattr(cat.action(name), "level", "")}
    return {"project": project or None, "integration": row["id"], "name": row["name"],
            # A level is shown by its label with the permissions it covers; each of those
            # follows with what it opens, as a permission held by its own name does.
            "permissions": [{"permission": levels[name].label or name, "covers": list(levels[name].covers)}
                            if name in levels else
                            {"permission": name, "opens": _opens(found.get(name, ()), project),
                             **rest.approved(cat, name, row.get("scopes"))}
                            for name in row["expanded"]],
            **({"waiting_for_approval": row["waiting"]} if row["waiting"] else {}),
            "note": "pass a service and a path under it to gcp.read; * in a path is one name, ** is the rest. "
                    "A permission that opens nothing here has no tool in this toolset"
                    + (". A permission that lists approved_for allows its changes, with gcp.change, for those and "
                       "nothing else" if any(getattr(cat.action(name), "shape", None) for name in row["expanded"]) else "")}


def read(call: Call) -> str:
    """One GET on one of the project's APIs, one page, as JSON."""
    arguments = call.arguments
    service, path, asked = _service(arguments), _path(arguments), _asked(arguments)
    call.operation = service
    row = project_row(call)
    call.integration = where = row["id"]
    project = project_id(row)
    found = _rules(call)
    hit = opened(found, row["expanded"], service, path, project)
    if hit is None:
        raise not_opened(found, where, row["expanded"], service, path, project, call.catalogue)
    shaped(path)
    never(service, path)
    settled(asked, hit.rest, service, project)
    lease = Lease(call, row, project)

    def once() -> Any:
        # The lease is what the token is for, and the token could read more than the lease
        # grants. So what is sent is decided on what the lease granted, each time.
        now = opened(found, lease.granted, service, path, project)
        if now is None:
            raise not_opened(found, where, lease.granted, service, path, project, call.catalogue)
        call.operation = f"{service}:{now.method} {now.glob}"
        pairs = settled(asked, now.rest, service, project)
        url = f"{now.rest.base.replace('{project}', project)}/{path}"
        at = _at(call, f"{service} {path}", lease, now.permission)
        data = answered(*_send(now.method, url, pairs, lease.token, now.body), at, lease.token)
        return redacted(data, now.rest.redact) if now.rest.redact else data

    return fitted(lease.ask(once))


def change(call: Call) -> dict[str, Any]:
    """One change on one of the project's APIs: a method, a path and a body that a change
    approved for the agent there allows (rest.py `change`)."""
    arguments = call.arguments
    method, body = rest.changed(GCP, arguments)
    service, path = _service(arguments), _path(arguments)
    call.operation = service
    row = project_row(call)
    return rest.change(GCP, call, _rules(call), row, project_id(row), service, method, path, body)


def _log_text(entry: dict, cap: int) -> str:
    if isinstance(entry.get("textPayload"), str):
        return entry["textPayload"][:cap]
    body = entry.get("jsonPayload") or entry.get("protoPayload")
    return json.dumps(body, separators=(",", ":"), default=str)[:cap] if body else ""


def logs(call: Call) -> str:
    """Cloud Logging entries of one project inside a window, newest first."""
    arguments = call.arguments
    limit = _limit(arguments, LOG_DEFAULT, LOG_CAP)
    query, page = _filter(arguments), _page_token(arguments)
    if query and not contained(query):
        raise Invalid("filter must be one complete Logging query on one line: balanced parentheses and quotes, no comments")
    start, end, minutes = window(arguments, LOG_BACK_DAYS)
    call.operation = "logging:entries.list"
    row = project_row(call)
    call.integration = where = row["id"]
    project = project_id(row)
    found = _rules(call)
    tool_opened(found, where, row["expanded"], "logs", call.catalogue)
    lease = Lease(call, row, project)
    # The times come first and the agent's filter is in parentheses after them, so nothing
    # written in the filter reaches outside the window.
    inside = f'timestamp >= "{start}" AND timestamp <= "{end}"' + (f" AND ({query})" if query else "")
    body = {"resourceNames": [f"projects/{project}"], "filter": inside, "orderBy": "timestamp desc", "pageSize": limit,
            **({"pageToken": page} if page else {})}

    def once() -> Any:
        permission = tool_opened(found, where, lease.granted, "logs", call.catalogue)
        at = _at(call, "the log entries", lease, permission)
        return answered(*_send("POST", LOGGING_ENTRIES_URL, [], lease.token, body), at, lease.token)

    data = lease.ask(once)
    data = data if isinstance(data, dict) else {}
    cap = max(200, min(LOG_TEXT_CAP, LOG_TEXT_BUDGET // limit))
    entries = [e for e in (data.get("entries") or []) if isinstance(e, dict)][:limit]
    more = data.get("nextPageToken")
    return fitted({"project": project, "from": start, "to": end, "minutes": minutes, "entries": [{
        "timestamp": e.get("timestamp"), "severity": e.get("severity"),
        "log": urllib.parse.unquote(str(e.get("logName") or "").rstrip("/").rsplit("/", 1)[-1]),
        "resource_type": (e.get("resource") or {}).get("type"),
        "resource_labels": (e.get("resource") or {}).get("labels") or {},
        "labels": e.get("labels") or {}, "text": _log_text(e, cap),
    } for e in entries], "count": len(entries), **({"nextPageToken": more} if more else {})})


def _point(value: dict) -> Any:
    if "doubleValue" in value:
        return value["doubleValue"]
    if "int64Value" in value:
        try:
            return int(value["int64Value"])
        except (TypeError, ValueError):
            return value["int64Value"]
    if "distributionValue" in value:
        spread = value["distributionValue"] or {}
        return {"count": spread.get("count"), "mean": spread.get("mean")}
    return value.get("boolValue", value.get("stringValue"))


def metrics(call: Call) -> str:
    """Cloud Monitoring time series of one project inside a window, aligned to a step."""
    arguments = call.arguments
    limit = _limit(arguments, SERIES_DEFAULT, SERIES_CAP)
    query, page = _filter(arguments), _page_token(arguments)
    if not query:
        raise Invalid('filter is required: a Monitoring filter naming one metric, e.g. '
                      'metric.type = "compute.googleapis.com/instance/cpu/utilization"')
    aligner = str(arguments.get("aligner") or ALIGNERS[0]).strip().upper()
    if aligner not in ALIGNERS:
        raise Invalid("aligner must be one of " + ", ".join(ALIGNERS))
    start, end, minutes = window(arguments, SERIES_BACK_DAYS)
    try:
        step = int(arguments.get("step_seconds") or 0)
    except (TypeError, ValueError):
        step = 0
    # The step grows with the window: a series is never more than POINTS_CAP points long.
    step = max(60, step, -(-minutes * 60 // POINTS_CAP))
    call.operation = "monitoring:timeSeries.list"
    row = project_row(call)
    call.integration = where = row["id"]
    project = project_id(row)
    found = _rules(call)
    tool_opened(found, where, row["expanded"], "metrics", call.catalogue)
    lease = Lease(call, row, project)
    pairs = [("filter", query), ("interval.startTime", start), ("interval.endTime", end),
             ("aggregation.alignmentPeriod", f"{step}s"), ("aggregation.perSeriesAligner", aligner),
             ("view", "FULL"), ("pageSize", str(limit * POINTS_CAP)), *([("pageToken", page)] if page else [])]

    def once() -> Any:
        permission = tool_opened(found, where, lease.granted, "metrics", call.catalogue)
        at = _at(call, "the time series", lease, permission)
        url = MONITORING_SERIES_URL.replace("{project}", project)
        return answered(*_send("GET", url, pairs, lease.token, None), at, lease.token)

    data = lease.ask(once)
    data = data if isinstance(data, dict) else {}
    series = [s for s in (data.get("timeSeries") or []) if isinstance(s, dict)]
    more = data.get("nextPageToken")
    return fitted({"project": project, "from": start, "to": end, "minutes": minutes, "step_seconds": step, "series": [{
        "metric": (s.get("metric") or {}).get("type"), "metric_labels": (s.get("metric") or {}).get("labels") or {},
        "resource_type": (s.get("resource") or {}).get("type"),
        "resource_labels": (s.get("resource") or {}).get("labels") or {},
        "kind": s.get("metricKind"), "value_type": s.get("valueType"), "unit": s.get("unit"),
        "points": [{"time": (p.get("interval") or {}).get("endTime"), "value": _point(p.get("value") or {})}
                   for p in (s.get("points") or [])[:POINTS_CAP] if isinstance(p, dict)],
    } for s in series[:limit]], "count": len(series[:limit]),
        **({"more_series": True} if len(series) > limit else {}), **({"nextPageToken": more} if more else {})})


_PROJECT = {"type": "string", "description": "The Google Cloud project: its project id, or the name the room knows it "
                                             "by. Optional when you hold one project; gcp.projects lists them."}
_MINUTES = {"type": "integer", "description": f"How many minutes to read (default {WINDOW_DEFAULT_MIN}, at most "
                                              f"{WINDOW_MAX_MIN}): the last ones up to now, or with only from or only "
                                              "to, the ones after from or before to. Not read when both are given."}
_TO = {"type": "string", "description": "End of the window in UTC, e.g. 2026-12-01T01:30:00Z; at most a day after "
                                        "from. With no from, the window is the minutes before it."}
_PAGE = {"type": "string", "description": "The nextPageToken of the answer before, with every other argument the same."}


def _from(days: int) -> dict[str, str]:
    return {"type": "string", "description": f"Start of the window in UTC, e.g. 2026-12-01T01:18:00Z, at most {days} "
                                             "days back. With no to, the window runs for minutes from here."}


# Any Google Cloud permission opens every tool: which service and which path a call may
# read is decided on each call, from what the agent holds on the project it names.
TOOLSET = Toolset(
    name=NAME, vendor=VENDOR, scope=READ_SCOPE,
    description="Google Cloud through the room's permissions: read what the calling agent's permissions on the named "
                "project open, each call on an hour's lease minted for that agent. A call is sent only when a "
                "permission the agent holds there opens its service and its path. Secret values, key material and "
                "stored data are never read.",
    tools=(
        Tool(name="projects",
             description="What you may read on Google Cloud. With a project (or when you hold one): the permissions "
                         "the room has granted you there and, for each, the services and paths it opens, with "
                         "example calls for gcp.read. With several and none named: the list to pick from. Read this "
                         "before gcp.read. No Google call is made.",
             input_schema={"type": "object", "properties": {"project": _PROJECT}},
             run=_named("projects", projects)),
        Tool(name="read",
             description="Read one page from one of a project's Google Cloud APIs and return its answer as JSON: one "
                         "GET on a service and path your permissions there open (gcp.projects lists them). Trim the "
                         "answer with fields= in query, and page with pageToken: the answer's nextPageToken is the "
                         "next one. Secret values, key material and stored data are never read.",
             input_schema={"type": "object", "properties": {
                 "project": _PROJECT,
                 "service": {"type": "string", "description": "The service's short name, as gcp.projects lists it: "
                                                              "compute, container, run, logging."},
                 "path": {"type": "string", "description": "The path under the service, as gcp.projects lists it, "
                                                           "e.g. aggregated/instances or locations/-/clusters."},
                 "query": {"type": "object", "description": "Query parameters as the Google API names them, e.g. "
                                                            "{\"fields\": \"items(name,status),nextPageToken\", "
                                                            "\"pageToken\": \"...\"}."},
             }, "required": ["service", "path"]},
             run=_named("read", read)),
        Tool(name="change",
             description="Make one change on one of a project's Google Cloud APIs: a POST, PUT or PATCH on a path, "
                         "with a body, that a change approved for you on that project allows and nothing else "
                         "(gcp.projects lists what is approved, under approved_for). It is sent as the project's "
                         "identity for changes and put on record under your name. Nothing is ever deleted.",
             input_schema={"type": "object", "properties": {
                 "project": _PROJECT,
                 "service": {"type": "string", "description": "The service's short name, as gcp.projects lists it."},
                 "method": {"type": "string", "enum": list(rest.WRITE_METHODS)},
                 "path": {"type": "string", "description": "The path under the service, as the approved change names "
                                                           "it, e.g. managedZones/my-zone/rrsets."},
                 "body": {"type": "object", "description": "The body, as the change takes it. Left out for a change "
                                                           "that takes none."},
             }, "required": ["service", "method", "path"]},
             run=_named("change", change), risk="write", scope=WRITE_SCOPE),
        Tool(name="logs",
             description=f"Cloud Logging entries in a project, newest first, inside a window: the last minutes asked "
                         f"for, or a from/to window up to a day wide and up to {LOG_BACK_DAYS} days back. Each entry "
                         f"is its timestamp, severity, log, resource and text. At most {LOG_CAP} entries a call; page "
                         "with page_token.",
             input_schema={"type": "object", "properties": {
                 "project": _PROJECT,
                 "filter": {"type": "string", "description": "Logging query, e.g. severity>=ERROR AND "
                                                             "resource.type=\"k8s_container\". The window is set by "
                                                             "minutes or by from and to, not here: a timestamp in "
                                                             "the query only narrows inside it."},
                 "minutes": _MINUTES, "from": _from(LOG_BACK_DAYS), "to": _TO,
                 "limit": {"type": "integer", "description": f"Most entries to return (default {LOG_DEFAULT}, at most "
                                                             f"{LOG_CAP}). The more entries, the shorter each text."},
                 "page_token": _PAGE,
             }},
             run=_named("logs", logs)),
        Tool(name="metrics",
             description=f"Cloud Monitoring time series in a project for a metric filter, inside a window (the last "
                         f"minutes asked for, or a from/to window up to a day wide and up to {SERIES_BACK_DAYS} days "
                         f"back), aligned to a step: each series' metric and resource labels and its points. At most "
                         f"{SERIES_CAP} series of {POINTS_CAP} points. gcp.read on monitoring metricDescriptors "
                         "finds a metric's type.",
             input_schema={"type": "object", "properties": {
                 "project": _PROJECT,
                 "filter": {"type": "string", "description": "Monitoring filter naming one metric, e.g. metric.type "
                                                             "= \"compute.googleapis.com/instance/cpu/utilization\"."},
                 "minutes": _MINUTES, "from": _from(SERIES_BACK_DAYS), "to": _TO,
                 "aligner": {"type": "string", "enum": list(ALIGNERS),
                             "description": "How each series is aligned to the step (default ALIGN_MEAN)."},
                 "step_seconds": {"type": "integer", "description": "Seconds between points (at least 60; widened so "
                                                                    "a series stays within the point cap)."},
                 "limit": {"type": "integer", "description": f"Most series to return (default {SERIES_DEFAULT}, at "
                                                             f"most {SERIES_CAP})."},
                 "page_token": _PAGE,
             }, "required": ["filter"]},
             run=_named("metrics", metrics)),
    ),
)
