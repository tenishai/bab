"""rest: a vendor's HTTP API read through an agent's own lease, from what the catalogue
says each permission opens.

A toolset built on this is two things. The data is the catalogue's: under each of the
vendor's permissions, `extra.rest` lists what it opens, one entry for each API: the
`service` an agent names, the `base` address, the paths under it that may be read
(`allow`), the ones that may not (`deny`), the keys whose values are left out of an
answer (`redact`), the query parameters the tool sets itself (`query`), a read the vendor
spells as a POST with the one body it is sent with (`post`), the tools of the toolset it
opens (`tools`), and `examples`. The `Profile` is what differs by vendor and is not the
catalogue's to say: where a base may be, how the token is sent, which credential field
holds it and which ties the lease to its connection, what is never sent, and the vendor's
own words.

A lease on a connection is one identity's token whatever the agent holds, so the
narrowing is done here. A call is sent only when a permission the lease grants opens its
service and its path. Nothing here names a vendor, a permission or a service: the Google
Cloud toolset (tools_gcp.py) is this module with its profile, its own tools and the way
it finds a project.

Settled here, each as a sentence:

- the service and the path: a permission the agent holds on the connection opens them;
- the path's shape: plain characters, under the service's base and nowhere else;
- what is never sent, whatever the catalogue says: a call that reads data or hands
  back a credential, an answer in any form but JSON, a query key the profile names;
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
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Any

import httpx

from bab.catalogue import Catalogue
from bab.service.tools import (
    OUTPUT_CAP,
    Call,
    Failed,
    Invalid,
    Refused,
    ToolError,
    ToolsetError,
    expanded,
    shown,
)

TIMEOUT_SEC = 30
# An answer from a vendor is read up to this many bytes and no further.
MAX_BYTES = 1024 * 1024
PATH_MAX = 512
SHOWN_MAX = 120
QUERY_KEYS_MAX = 40
QUERY_VALUE_MAX = 2000
REDACTED = "<redacted>"
ASK = "its owner can ask for it"

# Entries and series that are data are read through a window: an hour unless asked, a
# day at most.
WINDOW_DEFAULT_MIN = 60
WINDOW_MAX_MIN = 24 * 60

# What stands in for a vendor in a test: an httpx transport. None is the network. A
# profile says where its own is read from (`Profile.transport`); this is the one a
# profile that says nothing reads.
TRANSPORT: httpx.BaseTransport | None = None

_SERVICE_RE = re.compile(r"^[a-z][a-z0-9]{1,39}$")
_PATH_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:@/-]*$")
_GLOB_RE = re.compile(r"^[A-Za-z0-9*{][A-Za-z0-9._:@/*{}-]*$")
_HOST_RE = re.compile(r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$")
_SUFFIX_RE = re.compile(r"^(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$")
_PLACEHOLDER_RE = re.compile(r"^\{[a-z][a-z0-9_]*\}$")
_BASE_PATH_RE = re.compile(r"^(/[A-Za-z0-9._{}-]+)*$")
_QUERY_KEY_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_.-]{0,63}$")
_REDACT_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,99}$")
_ENTRY_KEYS = {"service", "base", "allow", "deny", "redact", "query", "post", "tools", "examples"}
_EXAMPLE_KEYS = {"path", "about", "fields", "query"}
_STAMP = "%Y-%m-%dT%H:%M:%SZ"


class Expired(Failed):
    """The vendor no longer takes the lease's token."""


def _now() -> datetime.datetime:
    return datetime.datetime.now(datetime.UTC)


_clock = time.monotonic


# ---- what differs by vendor --------------------------------------------------------

@dataclass(frozen=True, kw_only=True)
class Profile:
    """What this module has to know about a vendor that the catalogue does not say.

    Every function here that depends on the vendor takes one. A field with no default is
    one every vendor has to say. The three callables at the end are read each time they
    are used, so what a test stands in for takes effect."""

    # Names. `vendor` is the catalogue's, whose permissions carry `extra.rest`; `toolset`
    # is how a sentence names a tool (`<toolset>.<tool>`); `label` is the vendor and `api`
    # who answers a call, as a sentence says them; `noun` is what one connection is;
    # `lister` is the toolset's tool that lists what an agent may read.
    vendor: str
    toolset: str
    label: str
    api: str
    noun: str
    lister: str
    # The tools of the toolset a permission can open by name (`tools:` in an entry).
    own_tools: tuple[str, ...] = ()
    # The address. `placeholder` stands in a base, a glob or a query value for the key of
    # the connection a call is for; `sample` is the key an example is checked with when
    # the catalogue is read; a base is https on a host that ends with one of `hosts`, each
    # written with its leading dot.
    placeholder: str
    sample: str
    hosts: tuple[str, ...]
    # The credential. The token is sent as `Authorization: <auth> <token>` and nowhere
    # else. `token_field` is the field of a lease's credential that holds it, and
    # `tie_field` the one that must name the connection the room's row names.
    auth: str
    token_field: str
    tie_field: str
    user_agent: str = "bab-tools"
    # Never sent, whatever the catalogue says: a path with one of `never_data` in it reads
    # what a service holds; one with one of `never_credential` in it, or that ends with
    # one of `never_credential_ends`, hands back a credential or signs as someone; a query
    # key in `never_query` changes who pays for a call, who it is from or the form of its
    # answer. `form_key` is the query key that picks the form of an answer and
    # `form_value` the one value it may have ("": the vendor has no such key). Paths are
    # matched in any case; the query keys and the form value are written in lower case.
    never_data: tuple[str, ...] = ()
    never_credential: tuple[str, ...] = ()
    never_credential_ends: tuple[str, ...] = ()
    never_query: tuple[str, ...] = ()
    form_key: str = ""
    form_value: str = ""
    # The reads the vendor spells as a POST. One is sent only where the catalogue writes
    # it as a `post` rule, with the body written there.
    post_verbs: tuple[str, ...] = ()
    # An answer: the key that holds the token for the next page ("": there is none), and
    # where the vendor's own sentence is in the body of an error, as a path of keys.
    page_token: str = ""
    error_text: tuple[str, ...]
    # Words: an example service and example query keys for a sentence, how an answer too
    # large to read is made smaller (`narrow`), and how one too long for a turn is (`shorten`).
    service_example: str
    query_examples: str
    narrow: str
    shorten: str
    # The vendor's 403 as the sentence an agent reads: `(the error's body as JSON or None,
    # the vendor's own sentence with the token taken out, At) -> ToolError`.
    forbidden: Callable[[Any, str, At], ToolError]
    # What a test stands in for: the transport, the time, and the clock a read is timed on.
    transport: Callable[[], httpx.BaseTransport | None] = field(default=lambda: TRANSPORT)
    now: Callable[[], datetime.datetime] = field(default=lambda: _now())
    clock: Callable[[], float] = field(default=lambda: _clock())

    def __post_init__(self):
        # A suffix with no leading dot would let a base sit on any host that ends with its
        # letters; a placeholder that is not `{name}` could not be told from a path; a
        # query key written in upper case would never match the one a call is held to.
        if not self.hosts or not all(_SUFFIX_RE.match(host) for host in self.hosts):
            raise ValueError(f"profile {self.vendor}: hosts must each be a suffix with its leading dot, e.g. .example.com")
        if not _PLACEHOLDER_RE.match(self.placeholder):
            raise ValueError(f"profile {self.vendor}: placeholder must be a name in braces, e.g. {{account}}")
        if not self.auth or not self.token_field or not self.tie_field:
            raise ValueError(f"profile {self.vendor}: auth, token_field and tie_field must each be set")
        lowered = (*self.never_query, self.form_key, self.form_value)
        if any(text != text.lower() for text in lowered) or bool(self.form_key) != bool(self.form_value):
            raise ValueError(f"profile {self.vendor}: never_query, form_key and form_value are written in lower "
                             "case, and form_key and form_value are set together")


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
def _compiled(glob: str, placeholder: str, key: str, loose: bool) -> re.Pattern:
    """A path glob as a pattern. `*` is one path segment with no colon in it, so a call
    a vendor spells `name:verb` is opened only where the glob writes the verb out; `**` is
    anything; the placeholder is the key of the connection the call is for."""
    parts = []
    for part in re.split(rf"(\*\*|\*|{re.escape(placeholder)})", glob):
        if part == "**":
            parts.append(".+")
        elif part == "*":
            parts.append("[^/:]+")
        elif part == placeholder:
            parts.append(re.escape(key))
        else:
            parts.append(re.escape(part))
    return re.compile("".join(parts), re.IGNORECASE if loose else 0)


def _matches(profile: Profile, glob: str, key: str, path: str, loose: bool = False) -> bool:
    return _compiled(glob, profile.placeholder, key, loose).fullmatch(path) is not None


def _never_kind(profile: Profile, path: str) -> str | None:
    """Why a path is never sent, or None: `data` or `credential`."""
    low = path.lower()
    if any(verb.lower() in low for verb in profile.never_data):
        return "data"
    if any(verb.lower() in low for verb in profile.never_credential) \
            or low.endswith(tuple(e.lower() for e in profile.never_credential_ends)):
        return "credential"
    return None


def _fixed(profile: Profile, path: str) -> bool:
    """Whether a path is one of the reads the vendor spells as a POST."""
    low = path.lower()
    return any(verb.lower() in low for verb in profile.post_verbs)


def _texts(raw: Any, what: str) -> tuple[str, ...]:
    if raw is None:
        return ()
    if not isinstance(raw, list) or not all(isinstance(v, str) and v for v in raw):
        raise _Bad(f"{what} must be a list of text")
    return tuple(raw)


def _glob(profile: Profile, glob: str, what: str, sent: bool) -> str:
    bare = glob.replace(profile.placeholder, "")
    if (not _GLOB_RE.match(glob) or "//" in glob or glob.endswith("/") or "***" in glob or "{" in bare or "}" in bare
            or ".." in glob):
        raise _Bad(f"{what} {glob!r} is not a path glob: letters, digits and . _ - : @ /, * for one segment, "
                   f"** for anything, {profile.placeholder} for the {profile.noun}")
    if sent and _never_kind(profile, glob):
        raise _Bad(f"{what} {glob!r} names a call that is never sent")
    return glob


def _scalar(value: Any) -> str | None:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (str, int, float)):
        return str(value)
    return None


def _hosted(profile: Profile, netloc: str) -> bool:
    """Whether a base's host is a plain name under one of the profile's suffixes: no
    user, no port, and at least one name before the suffix."""
    return bool(_HOST_RE.match(netloc)) and netloc.endswith(profile.hosts)


def _entry(profile: Profile, raw: Any) -> Rest:
    here = profile.placeholder
    if not isinstance(raw, dict):
        raise _Bad("must be a mapping")
    unknown = sorted(set(map(str, raw)) - _ENTRY_KEYS)
    if unknown:
        raise _Bad(f"has a key this toolset does not read: {unknown[0]}")
    service, base = raw.get("service"), raw.get("base")
    if not isinstance(service, str) or not _SERVICE_RE.match(service):
        raise _Bad(f"service must be a short lower-case name, e.g. {profile.service_example}")
    parts = urllib.parse.urlsplit(base) if isinstance(base, str) else None
    if (parts is None or parts.scheme != "https" or not _hosted(profile, parts.netloc) or "?" in base or "#" in base
            or not _BASE_PATH_RE.match(parts.path) or "{" in parts.path.replace(here, "")
            or "}" in parts.path.replace(here, "") or ".." in parts.path):
        raise _Bad(f"base must be https on a host ending {_or(profile.hosts)}, with a plain path and no query")
    allow = tuple(_glob(profile, g, "allow", sent=True) for g in _texts(raw.get("allow"), "allow"))
    if any(_fixed(profile, g) for g in allow):
        raise _Bad(f"allow names a call {profile.api} takes as a POST ({', '.join(profile.post_verbs)}): "
                   "write it as a post rule")
    deny = tuple(_glob(profile, g, "deny", sent=False) for g in _texts(raw.get("deny"), "deny"))
    redact = _texts(raw.get("redact"), "redact")
    if not all(_REDACT_RE.match(key) for key in redact):
        raise _Bad("redact must list key names, or the dotted end of a key path, e.g. metadata.items")
    query = raw.get("query") or {}
    if not isinstance(query, dict) or not all(isinstance(k, str) and _QUERY_KEY_RE.match(k)
                                              and not (profile.form_key and k.lower() == profile.form_key)
                                              and k.lower() not in profile.never_query and _scalar(v) is not None
                                              for k, v in query.items()):
        raise _Bad("query must be a mapping of query parameters the tool sets itself, each one value")
    posts = raw.get("post") or []
    if not isinstance(posts, list) or not all(isinstance(p, dict) and set(p) == {"path", "body"}
                                              and isinstance(p["path"], str) and isinstance(p["body"], dict)
                                              for p in posts):
        raise _Bad("post must be a list of {path, body}: the path glob and the one body it is sent with")
    for rule in posts:
        _glob(profile, rule["path"], "post", sent=True)
        if not rule["path"].endswith(profile.post_verbs):
            raise _Bad(f"post {rule['path']!r} is not a read {profile.api} spells as a POST "
                       f"({', '.join(profile.post_verbs)})")
    post = tuple((p["path"], json.loads(json.dumps(p["body"]))) for p in posts)
    tools = _texts(raw.get("tools"), "tools")
    if not set(tools) <= set(profile.own_tools):
        raise _Bad(f"tools must name tools of this toolset ({', '.join(profile.own_tools)})")
    globs = (*allow, *(glob for glob, _ in post))
    if not globs and not tools:
        raise _Bad("opens nothing: it needs allow, post or tools")
    if globs and here not in base and not any(here in str(v) for v in query.values()) \
            and not all(here in glob for glob in globs):
        raise _Bad(f"does not hold a call to the {profile.noun} it is for: put {here} in base, in every allow and "
                   "post path, or in a query value")
    rest = Rest(service=service, base=base, allow=allow, deny=deny, redact=tuple(key.lower() for key in redact),
                query=tuple((k, _scalar(v)) for k, v in query.items()), post=post, tools=tools)
    examples = raw.get("examples") or []
    if not isinstance(examples, list):
        raise _Bad("examples must be a list")
    return dataclasses.replace(rest, examples=tuple(_example(profile, e, rest) for e in examples))


def _example(profile: Profile, raw: Any, rest: Rest) -> dict:
    """An example as the toolset's lister shows it: `{about, path, query}`. Its path must
    be one its own entry opens, so an example an agent copies is never one it is refused."""
    if not isinstance(raw, dict) or set(map(str, raw)) - _EXAMPLE_KEYS or not isinstance(raw.get("path"), str):
        raise _Bad("examples must each be {path, about, fields, query}, with a path")
    path = raw["path"].replace(profile.placeholder, profile.sample)
    query = raw.get("query") or {}
    fields, about = raw.get("fields"), raw.get("about")
    if (not isinstance(query, dict) or not all(isinstance(k, str) and _QUERY_KEY_RE.match(k) for k in query)
            or not isinstance(fields or "", str) or not isinstance(about or "", str)):
        raise _Bad(f"example {raw['path']!r} must have text for about and fields, and a mapping for query")
    if not _well_formed(path) or _never_kind(profile, path) or _opened_by(profile, rest, path, profile.sample) is None:
        raise _Bad(f"example {raw['path']!r} is not a path its own entry opens")
    return {**({"about": about} if about else {}), "path": raw["path"],
            "query": {**query, **({"fields": fields} if fields else {})}}


# What each profile last read, and the catalogue it read it from.
_parsed: dict[Profile, tuple[Catalogue, dict[str, tuple[Rest, ...]]]] = {}


def rules(profile: Profile, cat: Catalogue) -> dict[str, tuple[Rest, ...]]:
    """What each of the vendor's permissions in the catalogue opens, in the catalogue's
    order. An entry that cannot be used is a `ToolsetError` naming it. Read once a catalogue."""
    hit = _parsed.get(profile)
    if hit is not None and hit[0] is cat:
        return hit[1]
    out: dict[str, tuple[Rest, ...]] = {}
    for action in cat.for_vendor(profile.vendor):
        raw = action.extra.get("rest")
        if raw is None:
            continue
        if not isinstance(raw, list):
            raise ToolsetError(f"{action.name} extra.rest must be a list, one entry for each API the permission opens")
        entries = []
        for i, entry in enumerate(raw):
            try:
                entries.append(_entry(profile, entry))
            except _Bad as exc:
                raise ToolsetError(f"{action.name} extra.rest[{i}] {exc}") from None
        out[action.name] = tuple(entries)
    _parsed[profile] = (cat, out)
    return out


def ready(profile: Profile, cat: Catalogue | None = None) -> None:
    """Whether the profile's toolset can run here: the catalogue has to say what each of
    the vendor's permissions opens, and say it in a way that can be used."""
    if cat is None:
        return
    try:
        found = rules(profile, cat)
    except ToolsetError as exc:
        raise ToolsetError(f"BAB_TOOLS names {profile.toolset}, and the catalogue cannot serve it: {exc}") from None
    if not found:
        raise ToolsetError(f"BAB_TOOLS names {profile.toolset}, and no {profile.label} permission in the catalogue "
                           "says what it opens (extra.rest)")


def _rules(profile: Profile, call: Call) -> dict[str, tuple[Rest, ...]]:
    try:
        return rules(profile, call.catalogue)
    except ToolsetError as exc:
        raise Failed(f"the catalogue cannot serve {profile.label}: {exc}") from None


def _opened_by(profile: Profile, rest: Rest, path: str, key: str) -> tuple[str, dict | None, str] | None:
    """How one entry opens a path: `(method, body, glob)`, or None. A `deny` closes it
    whatever `allow` says. A read the vendor spells as a POST is opened by a `post` rule alone."""
    if any(_matches(profile, glob, key, path, loose=True) for glob in rest.deny):
        return None
    if _fixed(profile, path):
        return next((("POST", body, glob) for glob, body in rest.post
                     if path.endswith(profile.post_verbs) and _matches(profile, glob, key, path)), None)
    return next((("GET", None, glob) for glob in rest.allow if _matches(profile, glob, key, path)), None)


def opened(profile: Profile, found: dict[str, tuple[Rest, ...]], permissions, service: str, path: str,
           key: str) -> Opened | None:
    """The first of `permissions` that opens `path` on `service`, or None."""
    for name in permissions:
        for rest in found.get(name, ()):
            hit = _opened_by(profile, rest, path, key) if rest.service == service else None
            if hit is not None:
                return Opened(name, rest, *hit)
    return None


def _shown(text: str) -> str:
    return text if len(text) <= SHOWN_MAX else text[:SHOWN_MAX] + "..."


def _or(names) -> str:
    names = list(names)
    return names[0] if len(names) == 1 else f"{', '.join(names[:-1])} or {names[-1]}"


def _a(name: str) -> str:
    """`name` after the article a sentence gives it: a Google Cloud, an Acme."""
    return f"{'an' if name[:1].lower() in 'aeiou' else 'a'} {name}"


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


def never(profile: Profile, service: str, path: str) -> None:
    """What is not sent to the vendor at all, whatever the catalogue says."""
    kind = _never_kind(profile, path)
    if kind == "data":
        raise Refused(f"{service} {_shown(path)} reads data, not configuration; no permission in the room allows it")
    if kind == "credential":
        raise Refused(f"{service} {_shown(path)} hands back a credential; no permission in the room allows it")


def not_opened(profile: Profile, found: dict[str, tuple[Rest, ...]], where: str, permissions, service: str,
               path: str, key: str, cat: Catalogue | None = None) -> ToolError:
    """Why nothing among `permissions` opens `path` on `service`, as the sentence an agent
    reads. `permissions` is what the agent holds with what its levels cover; `cat` is how
    the sentence names what its owner can ask for (`asked_for`). A path is written into a
    sentence, and so into the ledger, only when it is plain characters: one that is not
    is answered as that."""
    lister = f"{profile.toolset}.{profile.lister}"
    openers = [name for name, rests in found.items() if any(rest.service == service for rest in rests)]
    if not openers:
        return Refused(f"no permission in the room opens {_a(profile.label)} service called {service}; "
                       f"{lister} lists the services yours open")
    mine = [name for name in permissions if name in openers]
    if not mine:
        return _lacking(cat, service, openers, where)
    try:
        shaped(path)
        never(profile, service, path)
    except ToolError as exc:
        return exc
    other = opened(profile, found, [name for name in openers if name not in mine], service, path, key)
    if other is not None:
        return _lacking(cat, f"{service} {_shown(path)}", [other.permission], where)
    return Refused(f"none of the permissions you hold on {where} ({', '.join(mine)}) opens {_shown(path)} on "
                   f"{service}; {lister} lists the paths they open")


def tool_opened(profile: Profile, found: dict[str, tuple[Rest, ...]], where: str, permissions, tool: str,
                cat: Catalogue | None = None) -> str:
    """The permission among `permissions` that opens one of the toolset's own tools.
    `permissions` is what the agent holds with what its levels cover."""
    openers = [name for name, rests in found.items() if any(tool in rest.tools for rest in rests)]
    hit = next((name for name in permissions if name in openers), None)
    if hit is not None:
        return hit
    if not openers:
        raise Refused(f"no permission in the room opens {profile.toolset}.{tool}")
    raise _lacking(cat, f"{profile.toolset}.{tool}", openers, where)


def _opens(profile: Profile, rests: tuple[Rest, ...], key: str) -> list[dict]:
    """What a permission opens on one connection, as the toolset's lister shows it."""
    def fill(text: str) -> str:
        return text.replace(profile.placeholder, key)

    return [{"service": rest.service,
             **({"paths": [fill(glob) for glob in rest.allow]} if rest.allow else {}),
             **({"fixed_calls": [fill(glob) for glob, _ in rest.post]} if rest.post else {}),
             **({"tools": [f"{profile.toolset}.{tool}" for tool in rest.tools]} if rest.tools else {}),
             **({"examples": [{**example, "path": fill(example["path"])} for example in rest.examples]}
                if rest.examples else {})}
            for rest in rests]


# ---- what a call names -------------------------------------------------------------

def _well_formed(path: str) -> bool:
    return bool(_PATH_RE.match(path)) and ".." not in path and "//" not in path and not path.endswith("/") \
        and len(path) <= PATH_MAX


def shaped(path: str) -> None:
    """A path is plain characters, and stays where it is put."""
    if not _well_formed(path):
        raise Invalid("path is letters, digits and . _ - : @ / and nothing else: no .., no //, no % and no "
                      "query (that goes in query)")


def _asked(profile: Profile, arguments: dict[str, Any]) -> list[tuple[str, str]]:
    """The query an agent wrote, as pairs. A list is the parameter repeated."""
    query = arguments.get("query")
    if query is None:
        return []
    if not isinstance(query, dict) or len(query) > QUERY_KEYS_MAX:
        raise Invalid(f"query must be an object: the call's query parameters, as the {profile.api} API names them")
    pairs: list[tuple[str, str]] = []
    for key, value in query.items():
        if not isinstance(key, str) or not _QUERY_KEY_RE.match(key):
            raise Invalid(f"a query key is a parameter name as the {profile.api} API spells it, e.g. "
                          f"{profile.query_examples}")
        if value is None:
            continue
        values = [_scalar(v) for v in (value if isinstance(value, list) else [value])]
        if any(v is None or len(v) > QUERY_VALUE_MAX for v in values) or len(values) > QUERY_KEYS_MAX:
            raise Invalid(f"query.{key} must be text, a number, true or false, or a list of them")
        pairs += [(key, v) for v in values]
    return pairs


def settled(profile: Profile, pairs: list[tuple[str, str]], rest: Rest, service: str, key: str) -> list[tuple[str, str]]:
    """The query as it is sent: what is never sent refused, then what the catalogue sets
    for this service put in, which a call cannot change."""
    for name, value in pairs:
        low = name.lower()
        if low in profile.never_query:
            raise Refused(f"the query key {name} is never sent to {profile.api}; no permission in the room allows it")
        if profile.form_key and low == profile.form_key and value.lower() != profile.form_value:
            raise Refused(f"{profile.form_key}={_shown(value)} asks {profile.api} for something other than JSON; "
                          "no permission in the room allows it")
    forced = [(name, value.replace(profile.placeholder, key)) for name, value in rest.query]
    names = {name.lower(): value for name, value in forced}
    for name, value in pairs:
        if name.lower() in names and value != names[name.lower()]:
            raise Refused(f"the query key {name} is set by the room on {service} and a call cannot change it")
    return [*[(k, v) for k, v in pairs if k.lower() not in names], *forced]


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


def window(profile: Profile, arguments: dict[str, Any], back_days: int) -> tuple[str, str, int]:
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
    now = profile.now().replace(microsecond=0)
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
            raise Invalid(f"a window starts at most {back_days} days back, which is as long as {profile.api} keeps "
                          f"these; the earliest from is {oldest.strftime(_STAMP)}")
    return start.strftime(_STAMP), end.strftime(_STAMP), max(1, -(-int((end - start).total_seconds()) // 60))


# ---- the lease ---------------------------------------------------------------------

class Lease:
    """One connection for one call: the row, the lease on it and what that lease granted.
    `key` is what names the connection at the vendor, and the lease has to be for it.
    `granted` is what the lease granted with what a level among it covers, so a tool
    decides on it as it decides on a row's `expanded`. The token is read from the lease
    here and handed to `_send` and to nothing else."""

    def __init__(self, profile: Profile, call: Call, row: dict, key: str):
        self.profile, self.call, self.row, self.key = profile, call, row, key
        self.where = row["id"]
        self.lease: dict = {}
        self.token = ""
        self.take()

    def take(self, fresh: bool = False) -> None:
        profile = self.profile
        lease = self.call.lease(self.where, fresh=fresh)
        credential = lease.get("credential") or {}
        token = str(credential.get(profile.token_field) or "")
        if not token:
            raise Failed(f"the lease on {self.where} carries no {profile.label} token")
        if str(credential.get(profile.tie_field) or "") != self.key:
            raise Failed(f"the lease on {self.where} is for another {profile.noun} than the room's row names")
        self.lease, self.token = lease, token

    @property
    def granted(self) -> list[str]:
        return expanded(self.call, self.lease.get("granted") or [])

    def ask(self, once):
        """Run `once`, which decides on `granted` and sends with `token`. A token the
        vendor says has ended is dropped, the lease asked for once more, and `once` run
        again: it decides again on what the new lease granted."""
        try:
            return once()
        except Expired:
            self.take(fresh=True)
            return once()


# ---- the vendor (httpx) ------------------------------------------------------------

@dataclass(frozen=True)
class At:
    """What a call was, for the sentence that says how the vendor answered it: what was
    asked, on which integration, the key of its connection, the permission that opened
    it and what the catalogue writes under that permission (`extra`)."""

    what: str
    where: str
    key: str
    permission: str
    extra: Mapping[str, Any]


def _at(call: Call, what: str, lease: Lease, permission: str) -> At:
    action = call.catalogue.action(permission)
    return At(_shown(what), lease.where, lease.key, permission, action.extra if action else {})


class _TooLarge(Exception):
    """An answer past `MAX_BYTES`."""


_sending = threading.local()


class _OneLineACall(logging.Filter):
    """httpx writes a line for every request, with its whole address. A tool call gets one
    line, from the wire, with no argument in it: so httpx's line for a request made here
    is dropped. Its lines for every other caller in the process are left alone."""

    def filter(self, record: logging.LogRecord) -> bool:
        return not getattr(_sending, "on", False)


logging.getLogger("httpx").addFilter(_OneLineACall())


def _send(profile: Profile, method: str, url: str, pairs: list[tuple[str, str]], token: str, body: dict | None, *,
          accept: str = "application/json", narrow: str | None = None) -> tuple[int, str, bytes]:
    """One request to the vendor: `(status, content type, body)`. No redirect is followed,
    no proxy or other setting is read from the environment, and the answer is read up to
    `MAX_BYTES`, in `TIMEOUT_SEC` at most. The token is in the Authorization header, after
    the profile's scheme, and nowhere else; what goes wrong is said by its kind, never with
    the request. `accept` is the form of answer asked for, and `narrow` how a caller makes
    one that was too large smaller (None: the profile's): both are for a toolset whose
    answers are not the vendor's API's (tools_k8s)."""
    wanted = urllib.parse.urlsplit(url)
    started = profile.clock()
    _sending.on = True
    try:
        with httpx.Client(transport=profile.transport(), follow_redirects=False, trust_env=False,
                          timeout=TIMEOUT_SEC) as client:
            request = client.build_request(
                method, url, params=pairs or None, json=body,
                headers={"Authorization": f"{profile.auth} {token}", "Accept": accept, "User-Agent": profile.user_agent})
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
                    if profile.clock() - started > TIMEOUT_SEC:
                        raise httpx.ReadTimeout("the answer took too long")
                    chunks.append(chunk)
                return response.status_code, response.headers.get("content-type", ""), b"".join(chunks)
            finally:
                response.close()
    except _TooLarge:
        raise Failed(f"the answer is larger than {MAX_BYTES // 1024} KiB and was not read; "
                     f"{profile.narrow if narrow is None else narrow}") from None
    except (httpx.HTTPError, httpx.InvalidURL) as exc:
        raise Failed(f"{profile.api} did not answer ({exc.__class__.__name__})") from None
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


def _said(profile: Profile, data: Any) -> str:
    """The vendor's own sentence in the body of an error, or nothing."""
    for key in profile.error_text:
        data = data.get(key) if isinstance(data, dict) else None
    return str(data or "")


def answered(profile: Profile, status: int, content_type: str, raw: bytes, at: At, token: str) -> Any:
    """The vendor's answer as JSON, or its refusal as one sentence."""
    data = _json(content_type, raw)
    if 200 <= status < 300:
        if data is None:
            kind = content_type.split(";")[0].strip()[:60] or "no content type"
            raise Failed(f"{profile.api} answered {at.what} with {kind}, not JSON, and it was not read")
        return data
    if 300 <= status < 400:
        raise Failed(f"{profile.api} answered {at.what} with a redirect, which is not followed")
    message = _said(profile, data).replace(token, "<token>")
    if status == 401:
        raise Expired(f"the hour's lease on {at.where} ended mid-call; try again")
    if status == 403:
        raise profile.forbidden(data, message, at)
    if status == 404:
        raise Failed(f"{at.what} was not found on {at.where}: the resource is not there, or the path or the "
                     "location is wrong")
    if status == 429:
        raise Failed(f"{profile.api}'s rate limit was reached; wait before asking again")
    if status == 400:
        raise Invalid(f"{profile.api} could not read {at.what}: {message[:400] or 'it did not say why'}")
    raise Failed(f"{profile.api} answered {at.what} with HTTP {status}" + (f": {message[:400]}" if message else ""))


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


def fitted(profile: Profile, answer: Any) -> str:
    """An answer as the text an agent reads. One that is too long for a turn is cut here,
    not on the wire, so the token for the next page is lifted out first and survives."""
    answer = answer if isinstance(answer, dict) else {"result": answer}
    text = json.dumps(answer)
    if len(text) <= OUTPUT_CAP:
        return text
    token = answer.get(profile.page_token) if profile.page_token else None
    out = {"truncated": True, "characters": len(text),
           **({profile.page_token: token} if isinstance(token, str) and token else {}),
           "note": f"the answer was too long and was cut; {profile.shorten}", "head": ""}
    size = OUTPUT_CAP - len(json.dumps(out))
    while size > 0:
        out["head"] = text[:size]
        cut = json.dumps(out)
        if len(cut) <= OUTPUT_CAP:
            return cut
        size -= len(cut) - OUTPUT_CAP + 16
    out["head"] = ""
    return json.dumps(out)


def _named(tool: str, run, toolset: str):
    """A tool whose trouble with its vendor is said under its own name, the way an agent calls it."""
    def named(call: Call) -> Any:
        try:
            return run(call)
        except Failed as exc:
            raise Failed(f"{toolset}.{tool}: {exc}", exc.outcome) from None
    return named
