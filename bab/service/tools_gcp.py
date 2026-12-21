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

Settled here, in this order, each as a sentence:

- the project: a row the agent holds, by its project id or the room's name for it;
- the service and the path: a permission the agent holds there opens them;
- the path's shape: plain characters, under the service's base and nowhere else;
- what is never sent, whatever the catalogue says: a call that reads data or hands
  back a credential, an answer in any form but JSON, a query key that changes who
  pays or who asks;
- the same question again on the lease, since the lease is what the token is for.
"""

from __future__ import annotations

import dataclasses
import datetime
import functools
import json
import logging
import re
import threading
import time
import urllib.parse
from dataclasses import dataclass
from typing import Any

import httpx

from bab.catalogue import Catalogue
from bab.service.tools import (
    OUTPUT_CAP,
    Call,
    Failed,
    Invalid,
    Refused,
    Tool,
    ToolError,
    Toolset,
    ToolsetError,
    expanded,
    shown,
)

NAME = "gcp"
VENDOR = "gcp"
READ_SCOPE = "gcp:read"
TIMEOUT_SEC = 30
# An answer from Google is read up to this many bytes and no further.
MAX_BYTES = 1024 * 1024
PATH_MAX = 512
SHOWN_MAX = 120
QUERY_KEYS_MAX = 40
QUERY_VALUE_MAX = 2000
REDACTED = "<redacted>"
# The project an example is checked with when the catalogue is read.
SAMPLE_PROJECT = "my-project-1234"
ASK = "its owner can ask for it"

# Never sent, whatever the catalogue says. A call that reads what a service holds:
DATA_VERBS = (":access", ":decrypt", ":pull", ":export")
# and a call whose answer is a credential, or that signs as someone.
CREDENTIAL_VERBS = (":signBlob", ":signJwt", ":generateAccessToken", ":generateIdToken")
CREDENTIAL_ENDS = ("/authString",)
# The reads Google spells as a POST. One is sent only where the catalogue writes it as a
# `post` rule, with the body written there. Nothing else is ever a POST from `read`.
POST_VERBS = (":getIamPolicy",)
# Query keys that change who pays for a call, who it is from, or the form of its answer.
NEVER_QUERY = ("userproject", "key", "access_token", "oauth_token", "callback", "upload_protocol", "uploadtype")

# Log entries and time series are data, so they are read through a window: an hour
# unless asked, a day at most, and no further back than Google keeps them.
WINDOW_DEFAULT_MIN = 60
WINDOW_MAX_MIN = 24 * 60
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

# What stands in for Google in a test: an httpx transport. None is the network.
TRANSPORT: httpx.BaseTransport | None = None

_PROJECT_ID_RE = re.compile(r"^[a-z][a-z0-9-]{4,28}[a-z0-9]$")
_PROJECT_ARG_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,62}$")
_SERVICE_RE = re.compile(r"^[a-z][a-z0-9]{1,39}$")
_PATH_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:@/-]*$")
_GLOB_RE = re.compile(r"^[A-Za-z0-9*{][A-Za-z0-9._:@/*{}-]*$")
_HOST_RE = re.compile(r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*\.googleapis\.com$")
_BASE_PATH_RE = re.compile(r"^(/[A-Za-z0-9._{}-]+)*$")
_QUERY_KEY_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_.-]{0,63}$")
_REDACT_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,99}$")
_ENTRY_KEYS = {"service", "base", "allow", "deny", "redact", "query", "post", "tools", "examples"}
_EXAMPLE_KEYS = {"path", "about", "fields", "query"}
_STAMP = "%Y-%m-%dT%H:%M:%SZ"
_IAM_NAME = r"([a-z][A-Za-z0-9]*(?:\.[A-Za-z][A-Za-z0-9]*){2,3})"
# How Google names the IAM permission a caller lacks, across its APIs.
_IAM_NAMED = (re.compile(rf"[Pp]ermissions? ['\"]?{_IAM_NAME}"),
              re.compile(rf"Required ['\"]{_IAM_NAME}['\"] permission"),
              re.compile(rf"does not have {_IAM_NAME} access"))


class Expired(Failed):
    """Google no longer takes the lease's token."""


# ---- what the catalogue says a permission opens ------------------------------------

@dataclass(frozen=True)
class Rest:
    """One API a permission opens, as the catalogue wrote it."""

    service: str
    base: str
    allow: tuple[str, ...] = ()
    deny: tuple[str, ...] = ()
    redact: tuple[str, ...] = ()  # lower case
    query: tuple[tuple[str, str], ...] = ()
    post: tuple[tuple[str, dict], ...] = ()  # (path glob, the body it is sent with)
    tools: tuple[str, ...] = ()
    examples: tuple[dict, ...] = ()


@dataclass(frozen=True)
class Opened:
    """A path a permission opens: which one, by which entry and glob, and how it is sent."""

    permission: str
    rest: Rest
    method: str
    body: dict | None
    glob: str


class _Bad(ValueError):
    """An `extra.rest` entry this toolset cannot use, as the rest of one line."""


@functools.lru_cache(maxsize=4096)
def _compiled(glob: str, project: str, loose: bool) -> re.Pattern:
    """A path glob as a pattern. `*` is one path segment with no colon in it, so a call
    Google spells `name:verb` is opened only where the glob writes the verb out; `**` is
    anything; `{project}` is the project of the call."""
    parts = []
    for part in re.split(r"(\*\*|\*|\{project\})", glob):
        if part == "**":
            parts.append(".+")
        elif part == "*":
            parts.append("[^/:]+")
        elif part == "{project}":
            parts.append(re.escape(project))
        else:
            parts.append(re.escape(part))
    return re.compile("".join(parts), re.IGNORECASE if loose else 0)


def _matches(glob: str, project: str, path: str, loose: bool = False) -> bool:
    return _compiled(glob, project, loose).fullmatch(path) is not None


def _never_kind(path: str) -> str | None:
    """Why a path is never sent, or None: `data` or `credential`."""
    low = path.lower()
    if any(verb.lower() in low for verb in DATA_VERBS):
        return "data"
    if any(verb.lower() in low for verb in CREDENTIAL_VERBS) or low.endswith(tuple(e.lower() for e in CREDENTIAL_ENDS)):
        return "credential"
    return None


def _fixed(path: str) -> bool:
    """Whether a path is one of the reads Google spells as a POST."""
    low = path.lower()
    return any(verb.lower() in low for verb in POST_VERBS)


def _texts(raw: Any, what: str) -> tuple[str, ...]:
    if raw is None:
        return ()
    if not isinstance(raw, list) or not all(isinstance(v, str) and v for v in raw):
        raise _Bad(f"{what} must be a list of text")
    return tuple(raw)


def _glob(glob: str, what: str, sent: bool) -> str:
    bare = glob.replace("{project}", "")
    if (not _GLOB_RE.match(glob) or "//" in glob or glob.endswith("/") or "***" in glob or "{" in bare or "}" in bare
            or ".." in glob):
        raise _Bad(f"{what} {glob!r} is not a path glob: letters, digits and . _ - : @ /, * for one segment, "
                   "** for anything, {project} for the project")
    if sent and _never_kind(glob):
        raise _Bad(f"{what} {glob!r} names a call that is never sent")
    return glob


def _scalar(value: Any) -> str | None:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (str, int, float)):
        return str(value)
    return None


def _entry(raw: Any) -> Rest:
    if not isinstance(raw, dict):
        raise _Bad("must be a mapping")
    unknown = sorted(set(map(str, raw)) - _ENTRY_KEYS)
    if unknown:
        raise _Bad(f"has a key this toolset does not read: {unknown[0]}")
    service, base = raw.get("service"), raw.get("base")
    if not isinstance(service, str) or not _SERVICE_RE.match(service):
        raise _Bad("service must be a short lower-case name, e.g. compute")
    parts = urllib.parse.urlsplit(base) if isinstance(base, str) else None
    if (parts is None or parts.scheme != "https" or not _HOST_RE.match(parts.netloc) or "?" in base or "#" in base
            or not _BASE_PATH_RE.match(parts.path) or "{" in parts.path.replace("{project}", "")
            or "}" in parts.path.replace("{project}", "") or ".." in parts.path):
        raise _Bad("base must be https on a host ending .googleapis.com, with a plain path and no query")
    allow = tuple(_glob(g, "allow", sent=True) for g in _texts(raw.get("allow"), "allow"))
    if any(_fixed(g) for g in allow):
        raise _Bad(f"allow names a call Google takes as a POST ({', '.join(POST_VERBS)}): write it as a post rule")
    deny = tuple(_glob(g, "deny", sent=False) for g in _texts(raw.get("deny"), "deny"))
    redact = _texts(raw.get("redact"), "redact")
    if not all(_REDACT_RE.match(key) for key in redact):
        raise _Bad("redact must list key names, or the dotted end of a key path, e.g. metadata.items")
    query = raw.get("query") or {}
    if not isinstance(query, dict) or not all(isinstance(k, str) and _QUERY_KEY_RE.match(k) and k.lower() != "alt"
                                              and k.lower() not in NEVER_QUERY and _scalar(v) is not None
                                              for k, v in query.items()):
        raise _Bad("query must be a mapping of query parameters the tool sets itself, each one value")
    posts = raw.get("post") or []
    if not isinstance(posts, list) or not all(isinstance(p, dict) and set(p) == {"path", "body"}
                                              and isinstance(p["path"], str) and isinstance(p["body"], dict)
                                              for p in posts):
        raise _Bad("post must be a list of {path, body}: the path glob and the one body it is sent with")
    for rule in posts:
        _glob(rule["path"], "post", sent=True)
        if not rule["path"].endswith(POST_VERBS):
            raise _Bad(f"post {rule['path']!r} is not a read Google spells as a POST ({', '.join(POST_VERBS)})")
    post = tuple((p["path"], json.loads(json.dumps(p["body"]))) for p in posts)
    tools = _texts(raw.get("tools"), "tools")
    if not set(tools) <= set(OWN_TOOLS):
        raise _Bad(f"tools must name tools of this toolset ({', '.join(OWN_TOOLS)})")
    globs = (*allow, *(glob for glob, _ in post))
    if not globs and not tools:
        raise _Bad("opens nothing: it needs allow, post or tools")
    if globs and "{project}" not in base and not any("{project}" in str(v) for v in query.values()) \
            and not all("{project}" in glob for glob in globs):
        raise _Bad("does not hold a call to the project it is for: put {project} in base, in every allow and "
                   "post path, or in a query value")
    rest = Rest(service=service, base=base, allow=allow, deny=deny, redact=tuple(key.lower() for key in redact),
                query=tuple((k, _scalar(v)) for k, v in query.items()), post=post, tools=tools)
    examples = raw.get("examples") or []
    if not isinstance(examples, list):
        raise _Bad("examples must be a list")
    return dataclasses.replace(rest, examples=tuple(_example(e, rest) for e in examples))


def _example(raw: Any, rest: Rest) -> dict:
    """An example as `projects` shows it: `{about, path, query}`. Its path must be one its
    own entry opens, so an example an agent copies is never one it is refused."""
    if not isinstance(raw, dict) or set(map(str, raw)) - _EXAMPLE_KEYS or not isinstance(raw.get("path"), str):
        raise _Bad("examples must each be {path, about, fields, query}, with a path")
    path = raw["path"].replace("{project}", SAMPLE_PROJECT)
    query = raw.get("query") or {}
    fields, about = raw.get("fields"), raw.get("about")
    if (not isinstance(query, dict) or not all(isinstance(k, str) and _QUERY_KEY_RE.match(k) for k in query)
            or not isinstance(fields or "", str) or not isinstance(about or "", str)):
        raise _Bad(f"example {raw['path']!r} must have text for about and fields, and a mapping for query")
    if not _well_formed(path) or _never_kind(path) or _opened_by(rest, path, SAMPLE_PROJECT) is None:
        raise _Bad(f"example {raw['path']!r} is not a path its own entry opens")
    return {**({"about": about} if about else {}), "path": raw["path"],
            "query": {**query, **({"fields": fields} if fields else {})}}


_parsed: tuple[Catalogue, dict[str, tuple[Rest, ...]]] | None = None


def rules(cat: Catalogue) -> dict[str, tuple[Rest, ...]]:
    """What each Google Cloud permission in the catalogue opens, in the catalogue's order.
    An entry that cannot be used is a `ToolsetError` naming it. Read once a catalogue."""
    global _parsed
    hit = _parsed
    if hit is not None and hit[0] is cat:
        return hit[1]
    out: dict[str, tuple[Rest, ...]] = {}
    for action in cat.for_vendor(VENDOR):
        raw = action.extra.get("rest")
        if raw is None:
            continue
        if not isinstance(raw, list):
            raise ToolsetError(f"{action.name} extra.rest must be a list, one entry for each API the permission opens")
        entries = []
        for i, entry in enumerate(raw):
            try:
                entries.append(_entry(entry))
            except _Bad as exc:
                raise ToolsetError(f"{action.name} extra.rest[{i}] {exc}") from None
        out[action.name] = tuple(entries)
    _parsed = (cat, out)
    return out


def ready(cat: Catalogue | None = None) -> None:
    """Whether this toolset can run here: the catalogue has to say what each Google Cloud
    permission opens, and say it in a way that can be used."""
    if cat is None:
        return
    try:
        found = rules(cat)
    except ToolsetError as exc:
        raise ToolsetError(f"BAB_TOOLS names gcp, and the catalogue cannot serve it: {exc}") from None
    if not found:
        raise ToolsetError("BAB_TOOLS names gcp, and no Google Cloud permission in the catalogue says what it "
                           "opens (extra.rest)")


def _rules(call: Call) -> dict[str, tuple[Rest, ...]]:
    try:
        return rules(call.catalogue)
    except ToolsetError as exc:
        raise Failed(f"the catalogue cannot serve Google Cloud: {exc}") from None


def _opened_by(rest: Rest, path: str, project: str) -> tuple[str, dict | None, str] | None:
    """How one entry opens a path: `(method, body, glob)`, or None. A `deny` closes it
    whatever `allow` says. A read Google spells as a POST is opened by a `post` rule alone."""
    if any(_matches(glob, project, path, loose=True) for glob in rest.deny):
        return None
    if _fixed(path):
        return next((("POST", body, glob) for glob, body in rest.post
                     if path.endswith(POST_VERBS) and _matches(glob, project, path)), None)
    return next((("GET", None, glob) for glob in rest.allow if _matches(glob, project, path)), None)


def opened(found: dict[str, tuple[Rest, ...]], permissions, service: str, path: str, project: str) -> Opened | None:
    """The first of `permissions` that opens `path` on `service`, or None."""
    for name in permissions:
        for rest in found.get(name, ()):
            hit = _opened_by(rest, path, project) if rest.service == service else None
            if hit is not None:
                return Opened(name, rest, *hit)
    return None


def _shown(text: str) -> str:
    return text if len(text) <= SHOWN_MAX else text[:SHOWN_MAX] + "..."


def _or(names) -> str:
    names = list(names)
    return names[0] if len(names) == 1 else f"{', '.join(names[:-1])} or {names[-1]}"


def asked_for(cat: Catalogue | None, openers) -> list[str]:
    """What an owner can ask for to hold one of `openers`: each of them that is still
    offered, by its name, then the levels that cover any of them, by their labels, an area
    before the level that covers every read. With no catalogue, the openers as they are."""
    openers = list(openers)
    if cat is None:
        return openers
    out = dict.fromkeys(name for name in openers if not getattr(cat.action(name), "hidden", False))
    levels = dict.fromkeys(level for name in openers for level in cat.levels_covering(name))
    for kind in ("area", "all"):
        out.update(dict.fromkeys(shown(cat, [level for level in levels if cat.action(level).level == kind])))
    return list(out) or openers


def _lacking(cat: Catalogue | None, what: str, openers, where: str) -> Refused:
    """`what` is opened by permissions the agent does not hold on `where`: the sentence
    names what its owner can ask for (`asked_for`)."""
    ways = asked_for(cat, openers)
    if len(ways) == 1:
        return Refused(f"{what} is opened by {ways[0]}, which you do not hold on {where}; {ASK}")
    return Refused(f"{what} is opened by {_or(ways)}, and you hold none of them on {where}; {ASK}")


def never(service: str, path: str) -> None:
    """What is not sent to Google at all, whatever the catalogue says."""
    kind = _never_kind(path)
    if kind == "data":
        raise Refused(f"{service} {_shown(path)} reads data, not configuration; no permission in the room allows it")
    if kind == "credential":
        raise Refused(f"{service} {_shown(path)} hands back a credential; no permission in the room allows it")


def not_opened(found: dict[str, tuple[Rest, ...]], where: str, permissions, service: str, path: str,
               project: str, cat: Catalogue | None = None) -> ToolError:
    """Why nothing among `permissions` opens `path` on `service`, as the sentence an agent
    reads. `permissions` is what the agent holds with what its levels cover; `cat` is how
    the sentence names what its owner can ask for (`asked_for`). A path is written into a
    sentence, and so into the ledger, only when it is plain characters: one that is not
    is answered as that."""
    openers = [name for name, rests in found.items() if any(rest.service == service for rest in rests)]
    if not openers:
        return Refused(f"no permission in the room opens a Google Cloud service called {service}; "
                       "gcp.projects lists the services yours open")
    mine = [name for name in permissions if name in openers]
    if not mine:
        return _lacking(cat, service, openers, where)
    try:
        shaped(path)
        never(service, path)
    except ToolError as exc:
        return exc
    other = opened(found, [name for name in openers if name not in mine], service, path, project)
    if other is not None:
        return _lacking(cat, f"{service} {_shown(path)}", [other.permission], where)
    return Refused(f"none of the permissions you hold on {where} ({', '.join(mine)}) opens {_shown(path)} on "
                   f"{service}; gcp.projects lists the paths they open")


def tool_opened(found: dict[str, tuple[Rest, ...]], where: str, permissions, tool: str,
                cat: Catalogue | None = None) -> str:
    """The permission among `permissions` that opens one of this toolset's own tools.
    `permissions` is what the agent holds with what its levels cover."""
    openers = [name for name, rests in found.items() if any(tool in rest.tools for rest in rests)]
    hit = next((name for name in permissions if name in openers), None)
    if hit is not None:
        return hit
    if not openers:
        raise Refused(f"no permission in the room opens {NAME}.{tool}")
    raise _lacking(cat, f"{NAME}.{tool}", openers, where)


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


def _well_formed(path: str) -> bool:
    return bool(_PATH_RE.match(path)) and ".." not in path and "//" not in path and not path.endswith("/") \
        and len(path) <= PATH_MAX


def shaped(path: str) -> None:
    """A path is plain characters, and stays where it is put."""
    if not _well_formed(path):
        raise Invalid("path is letters, digits and . _ - : @ / and nothing else: no .., no //, no % and no "
                      "query (that goes in query)")


def _asked(arguments: dict[str, Any]) -> list[tuple[str, str]]:
    """The query an agent wrote, as pairs. A list is the parameter repeated."""
    query = arguments.get("query")
    if query is None:
        return []
    if not isinstance(query, dict) or len(query) > QUERY_KEYS_MAX:
        raise Invalid("query must be an object: the call's query parameters, as the Google API names them")
    pairs: list[tuple[str, str]] = []
    for key, value in query.items():
        if not isinstance(key, str) or not _QUERY_KEY_RE.match(key):
            raise Invalid("a query key is a parameter name as the Google API spells it, e.g. fields, pageToken, filter")
        if value is None:
            continue
        values = [_scalar(v) for v in (value if isinstance(value, list) else [value])]
        if any(v is None or len(v) > QUERY_VALUE_MAX for v in values) or len(values) > QUERY_KEYS_MAX:
            raise Invalid(f"query.{key} must be text, a number, true or false, or a list of them")
        pairs += [(key, v) for v in values]
    return pairs


def settled(pairs: list[tuple[str, str]], rest: Rest, service: str, project: str) -> list[tuple[str, str]]:
    """The query as it is sent: what is never sent refused, then what the catalogue sets
    for this service put in, which a call cannot change."""
    for key, value in pairs:
        low = key.lower()
        if low in NEVER_QUERY:
            raise Refused(f"the query key {key} is never sent to Google; no permission in the room allows it")
        if low == "alt" and value.lower() != "json":
            raise Refused(f"alt={_shown(value)} asks Google for something other than JSON; no permission in the "
                          "room allows it")
    forced = [(key, value.replace("{project}", project)) for key, value in rest.query]
    names = {key.lower(): value for key, value in forced}
    for key, value in pairs:
        if key.lower() in names and value != names[key.lower()]:
            raise Refused(f"the query key {key} is set by the room on {service} and a call cannot change it")
    return [*[(k, v) for k, v in pairs if k.lower() not in names], *forced]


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


def _now() -> datetime.datetime:
    return datetime.datetime.now(datetime.UTC)


def _when(arguments: dict[str, Any], key: str) -> datetime.datetime | None:
    """The time an agent wrote for `from` or `to`, as a UTC time with whole seconds, or
    None when it wrote none. Without a zone it is taken as UTC."""
    raw = arguments.get(key)
    if raw is None or raw == "":
        return None
    try:
        at = datetime.datetime.fromisoformat(raw.strip()) if isinstance(raw, str) else None
    except ValueError:
        at = None
    if at is None:
        raise Invalid(f"{key} must be a time in UTC such as 2026-12-01T01:18:00Z")
    if at.tzinfo is None:
        at = at.replace(tzinfo=datetime.UTC)
    return at.astimezone(datetime.UTC).replace(microsecond=0)


def window(arguments: dict[str, Any], back_days: int) -> tuple[str, str, int]:
    """The window one read covers: `(start, end, minutes)`.

    - neither `from` nor `to`: the `minutes` before now, cut to a day;
    - `from` only: `minutes` from there, or up to now;
    - `to` only: the `minutes` before it;
    - both: from one to the other, and `minutes` is not read.

    A `to` in the future is now. A window given by `from` or `to` that is more than a day
    wide, or that starts more than `back_days` back, is an `Invalid` and not a shorter
    window: the agent asked about those times, and should hear that they were not read."""
    try:
        minutes = int(arguments.get("minutes") or WINDOW_DEFAULT_MIN)
    except (TypeError, ValueError):
        minutes = WINDOW_DEFAULT_MIN
    span = datetime.timedelta(minutes=max(1, min(minutes, WINDOW_MAX_MIN)))
    now = _now().replace(microsecond=0)
    start, end = _when(arguments, "from"), _when(arguments, "to")
    if start is None and end is None:
        start, end = now - span, now
    else:
        if start is not None and start >= now:
            raise Invalid(f"from must be in the past; it is {now.strftime(_STAMP)} now")
        if end is not None:
            end = min(end, now)
        if start is None:
            start = end - span
        elif end is None:
            end = min(start + span, now)
        if end <= start:
            raise Invalid("to must be after from, e.g. from 2026-12-01T01:18:00Z to 2026-12-01T01:30:00Z")
        day = datetime.timedelta(minutes=WINDOW_MAX_MIN)
        if end - start > day:
            raise Invalid(f"a window is at most a day wide: ask for {start.strftime(_STAMP)} to "
                          f"{(start + day).strftime(_STAMP)}, then the next day in another call")
        oldest = now - datetime.timedelta(days=back_days)
        if start < oldest:
            raise Invalid(f"a window starts at most {back_days} days back, which is as long as Google keeps these; "
                          f"the earliest from is {oldest.strftime(_STAMP)}")
    return start.strftime(_STAMP), end.strftime(_STAMP), max(1, -(-int((end - start).total_seconds()) // 60))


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


class Lease:
    """One project for one call: the row, the lease on it and what that lease granted.
    `granted` is that with what a level among it covers, so a tool decides on it as it
    decides on a row's `expanded`. The token is read from the lease here and handed to
    `_send` and to nothing else."""

    def __init__(self, call: Call, row: dict, project: str):
        self.call, self.row, self.project = call, row, project
        self.where = row["id"]
        self.lease: dict = {}
        self.token = ""
        self.take()

    def take(self, fresh: bool = False) -> None:
        lease = self.call.lease(self.where, fresh=fresh)
        credential = lease.get("credential") or {}
        token = str(credential.get("gcp_access_token") or "")
        if not token:
            raise Failed(f"the lease on {self.where} carries no Google Cloud token")
        if str(credential.get("gcp_project") or "") != self.project:
            raise Failed(f"the lease on {self.where} is for another project than the room's row names")
        self.lease, self.token = lease, token

    @property
    def granted(self) -> list[str]:
        return expanded(self.call, self.lease.get("granted") or [])

    def ask(self, once):
        """Run `once`, which decides on `granted` and sends with `token`. A token Google
        says has ended is dropped, the lease asked for once more, and `once` run again:
        it decides again on what the new lease granted."""
        try:
            return once()
        except Expired:
            self.take(fresh=True)
            return once()


# ---- Google (httpx) ----------------------------------------------------------------

@dataclass(frozen=True)
class At:
    """What a call was, for the sentence that says how Google answered it."""

    what: str
    where: str
    project: str
    permission: str
    roles: tuple[str, ...]


def _at(call: Call, what: str, lease: Lease, permission: str) -> At:
    action = call.catalogue.action(permission)
    roles = tuple(str(r) for r in ((action.extra.get("roles") if action else None) or []))
    return At(_shown(what), lease.where, lease.project, permission, roles)


class _TooLarge(Exception):
    """An answer past `MAX_BYTES`."""


_sending = threading.local()
_clock = time.monotonic


class _OneLineACall(logging.Filter):
    """httpx writes a line for every request, with its whole address. A tool call gets one
    line, from the wire, with no argument in it: so httpx's line for a request made here
    is dropped. Its lines for every other caller in the process are left alone."""

    def filter(self, record: logging.LogRecord) -> bool:
        return not getattr(_sending, "on", False)


logging.getLogger("httpx").addFilter(_OneLineACall())


# How an answer that was too large to read can be made smaller, on a Google API.
NARROW = "trim it with fields=, or ask for a smaller page (pageSize or maxResults)"


def _send(method: str, url: str, pairs: list[tuple[str, str]], token: str, body: dict | None, *,
          accept: str = "application/json", narrow: str = NARROW) -> tuple[int, str, bytes]:
    """One request to Google: `(status, content type, body)`. No redirect is followed, no
    proxy or other setting is read from the environment, and the answer is read up to
    `MAX_BYTES`, in `TIMEOUT_SEC` at most. The token is in the Authorization header and
    nowhere else; what goes wrong is said by its kind, never with the request. `accept` is
    the form of answer asked for, and `narrow` how a caller makes one that was too large
    smaller: both are for a toolset whose answers are not a Google API's (tools_k8s)."""
    wanted = urllib.parse.urlsplit(url)
    started = _clock()
    _sending.on = True
    try:
        with httpx.Client(transport=TRANSPORT, follow_redirects=False, trust_env=False, timeout=TIMEOUT_SEC) as client:
            request = client.build_request(
                method, url, params=pairs or None, json=body,
                headers={"Authorization": f"Bearer {token}", "Accept": accept, "User-Agent": "bab-tools"})
            sent = request.url
            if (sent.scheme, sent.host, sent.port, sent.raw_path.split(b"?", 1)[0]) != (
                    "https", wanted.netloc, None, wanted.path.encode()):
                raise Refused("the call would leave the address its service is served at, so it was not sent")
            response = client.send(request, stream=True)
            try:
                declared = response.headers.get("content-length", "")
                if declared.isdigit() and int(declared) > MAX_BYTES:
                    raise _TooLarge
                chunks, size = [], 0
                for chunk in response.iter_bytes():
                    size += len(chunk)
                    if size > MAX_BYTES:
                        raise _TooLarge
                    if _clock() - started > TIMEOUT_SEC:
                        raise httpx.ReadTimeout("the answer took too long")
                    chunks.append(chunk)
                return response.status_code, response.headers.get("content-type", ""), b"".join(chunks)
            finally:
                response.close()
    except _TooLarge:
        raise Failed(f"the answer is larger than {MAX_BYTES // 1024} KiB and was not read; {narrow}") from None
    except (httpx.HTTPError, httpx.InvalidURL) as exc:
        raise Failed(f"Google did not answer ({exc.__class__.__name__})") from None
    finally:
        _sending.on = False


def _json(content_type: str, raw: bytes) -> Any:
    """The body as JSON, or None when it is not JSON or does not say it is."""
    if not content_type.lower().startswith("application/json"):
        return None
    try:
        return json.loads(raw.decode("utf-8")) if raw.strip() else {}
    except (ValueError, UnicodeDecodeError):
        return None


def answered(status: int, content_type: str, raw: bytes, at: At, token: str) -> Any:
    """Google's answer as JSON, or its refusal as one sentence."""
    data = _json(content_type, raw)
    if 200 <= status < 300:
        if data is None:
            kind = content_type.split(";")[0].strip()[:60] or "no content type"
            raise Failed(f"Google answered {at.what} with {kind}, not JSON, and it was not read")
        return data
    if 300 <= status < 400:
        raise Failed(f"Google answered {at.what} with a redirect, which is not followed")
    err = data.get("error") if isinstance(data, dict) else None
    err = err if isinstance(err, dict) else {}
    message = str(err.get("message") or "").replace(token, "<token>")
    if status == 401:
        raise Expired(f"the hour's lease on {at.where} ended mid-call; try again")
    if status == 403:
        raise _forbidden(err, message, at)
    if status == 404:
        raise Failed(f"{at.what} was not found on {at.where}: the resource is not there, or the path or the "
                     "location is wrong")
    if status == 429:
        raise Failed("Google's rate limit was reached; wait before asking again")
    if status == 400:
        raise Invalid(f"Google could not read {at.what}: {message[:400] or 'it did not say why'}")
    raise Failed(f"Google answered {at.what} with HTTP {status}" + (f": {message[:400]}" if message else ""))


def _forbidden(err: dict, message: str, at: At) -> Failed:
    """Google's 403 as one sentence that says whose move it is, as far as Google says.
    The room's check has passed by now, so what is missing is on Google's side: an API
    that is off, or a role the identity behind the connection lacks."""
    details = [d for d in (err.get("details") or []) if isinstance(d, dict)]
    reasons = {str(d.get("reason") or "") for d in (*details, *(e for e in (err.get("errors") or []) if isinstance(e, dict)))}
    stands_for = f"{at.permission} stands for ({', '.join(at.roles)})" if at.roles else f"{at.permission} stands for"
    refused = f"Google refused {at.what} on {at.where}"
    if reasons & {"SERVICE_DISABLED", "accessNotConfigured"}:
        info = next((d.get("metadata") or {} for d in details if d.get("reason") == "SERVICE_DISABLED"), {})
        api, consumer = str(info.get("service") or "")[:80], str(info.get("consumer") or "")[:80]
        there = f"{consumer}, the project Google checks for this call on {at.project}" if consumer else f"project {at.project}"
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


def redacted(value: Any, keys: tuple[str, ...], path: str = "") -> Any:
    """`value` with every value under a key in `keys` replaced. A key is matched by the
    end of its dotted path from the top (list positions left out), in any case, so
    `metadata.items` covers it wherever it sits and `password` covers `rootPassword`."""
    if isinstance(value, dict):
        out = {}
        for key, inner in value.items():
            here = f"{path}.{key}" if path else str(key)
            out[key] = REDACTED if here.lower().endswith(keys) else redacted(inner, keys, here)
        return out
    if isinstance(value, list):
        return [redacted(inner, keys, path) for inner in value]
    return value


def fitted(answer: Any) -> str:
    """An answer as the text an agent reads. One that is too long for a turn is cut here,
    not on the wire, so the token for the next page is lifted out first and survives."""
    answer = answer if isinstance(answer, dict) else {"result": answer}
    text = json.dumps(answer)
    if len(text) <= OUTPUT_CAP:
        return text
    token = answer.get("nextPageToken")
    out = {"truncated": True, "characters": len(text),
           **({"nextPageToken": token} if isinstance(token, str) and token else {}),
           "note": "the answer was too long and was cut; trim it with fields=, or ask for a smaller page", "head": ""}
    size = OUTPUT_CAP - len(json.dumps(out))
    while size > 0:
        out["head"] = text[:size]
        cut = json.dumps(out)
        if len(cut) <= OUTPUT_CAP:
            return cut
        size -= len(cut) - OUTPUT_CAP + 16
    out["head"] = ""
    return json.dumps(out)


# ---- the tools ---------------------------------------------------------------------

def _named(tool: str, run, toolset: str = NAME):
    """A tool whose trouble with Google is said under its own name, the way an agent calls it."""
    def named(call: Call) -> Any:
        try:
            return run(call)
        except Failed as exc:
            raise Failed(f"{toolset}.{tool}: {exc}", exc.outcome) from None
    return named


def _opens(rests: tuple[Rest, ...], project: str) -> list[dict]:
    def fill(text: str) -> str:
        return text.replace("{project}", project)

    return [{"service": rest.service,
             **({"paths": [fill(glob) for glob in rest.allow]} if rest.allow else {}),
             **({"fixed_calls": [fill(glob) for glob, _ in rest.post]} if rest.post else {}),
             **({"tools": [f"{NAME}.{tool}" for tool in rest.tools]} if rest.tools else {}),
             **({"examples": [{**example, "path": fill(example["path"])} for example in rest.examples]}
                if rest.examples else {})}
            for rest in rests]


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
                            {"permission": name, "opens": _opens(found.get(name, ()), project)}
                            for name in row["expanded"]],
            **({"waiting_for_approval": row["waiting"]} if row["waiting"] else {}),
            "note": "pass a service and a path under it to gcp.read; * in a path is one name, ** is the rest. "
                    "A permission that opens nothing here has no tool in this toolset"}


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
