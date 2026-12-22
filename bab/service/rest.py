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

A vendor can also be data alone. When the catalogue describes the vendor's API
(`vendors.<name>.rest`, catalogue.py `Api`), `toolset_for` makes the profile from it and
the toolset is three tools written here once: `api` (what may I call), `read` and `write`.
Such a vendor's entries say more: the query parameters an agent may send (`params`, with
`defaults` and `max`), keys dropped from an answer (`omit`), a path read only inside a
window of time (`window`), and the changes a permission above the read tier may make
(`write`: a method, a path and the one shape its body may have).

Settled here, each as a sentence:

- the service and the path: a permission the agent holds on the connection opens them;
- the path's shape: plain characters, under the service's base and nowhere else;
- what is never sent, whatever the catalogue says: a call that reads data or hands
  back a credential, an answer in any form but JSON, a query key the profile names;
- for a vendor that is data: a query parameter its entry does not list, a window wider
  than its entry allows, a change no rule of a held permission allows, a body that is not
  the shape the rule says;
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
    Tool,
    ToolError,
    Toolset,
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
# The vendor's own words in a refusal are repeated up to this many characters.
SAID_MAX = 400
# A body an agent writes is at most this many bytes as JSON.
BODY_MAX = 256 * 1024
# The value of a cursor lifted from a `Link` header: this long at most, these characters.
CURSOR_MAX = 512
KEEP_MAX = 40
SCHEMA_DEPTH = 6

# ---- what a toolset that is data alone is held to, whatever its catalogue says -----
# A catalogue is data, and these are not its to change. Path segments that are never
# opened: where an API keeps credentials, sessions, sign-in factors and admin roles, and
# where an account's life is changed. A whole segment, in any case: `tokens` is closed,
# `tokensettings` is another word.
NEVER_OPENED = ("tokens", "api-tokens", "keys", "secrets", "credentials", "factors", "sessions", "lifecycle",
                "roles", "authn", "oauth2", "grants")
# Keys whose values are never in an answer, by the key's own name and not the end of a
# longer one: a name is compared in lower case with `_` and `-` left out, so `client_secret`
# is also `clientSecret`.
ALWAYS_REDACTED = ("password", "secret", "client_secret", "private_key", "access_token", "refresh_token", "id_token",
                   "api_key")
# Keys a body schema may never list, so no rule can let an agent write them: a credential,
# and under `profile` what a person signs in or recovers an account with. A dotted name is
# matched at the end of the key's path from the top of the body.
NEVER_WRITTEN = (*ALWAYS_REDACTED, "credentials", "profile.login", "profile.email", "profile.secondEmail",
                 "profile.mobilePhone", "profile.primaryPhone")
# The methods a write rule may name. DELETE is for a permission of the destroy tier alone.
WRITE_METHODS = ("POST", "PUT", "PATCH")
DESTROY_METHODS = ("DELETE",)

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
# What an entry of a vendor that is data may say besides.
_DATA_KEYS = {"params", "defaults", "max", "omit", "window", "write"}
_EXAMPLE_KEYS = {"path", "about", "fields", "query"}
_DATA_EXAMPLE_KEYS = {"path", "about", "query", "keep"}
_WINDOW_KEYS = {"path", "from", "to", "default_minutes", "max_minutes", "back_days"}
_WRITE_KEYS = {"method", "path", "about", "body", "segment"}
_SCHEMA_KEYS = ("type", "properties", "required", "enum", "const", "pattern", "maxLength", "maxItems", "items")
_SCHEMA_TYPES = {"object": {"type", "properties", "required"}, "array": {"type", "items", "maxItems"},
                 "string": {"type", "pattern", "maxLength"}, "integer": {"type"}, "number": {"type"},
                 "boolean": {"type"}}
_PROPERTY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]{0,63}$")
_CURSOR_RE = re.compile(r"^[A-Za-z0-9._~:+=/-]+$")
_LINK_RE = re.compile(r"<([^<>]*)>([^,<]*)")
_REL_NEXT_RE = re.compile(r""";\s*rel\s*=\s*(?:"next"|next)\s*(?:;|$)""", re.IGNORECASE)
_CONNECTION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_AGENT_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")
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
    # A vendor whose host is the connection's own. `host_field` is the field of a lease's
    # credential that holds it ("": every base is on a host the catalogue writes), and
    # `host_of` what a host must pass: it answers the host, or None for one that is not the
    # vendor's. A base is then written with the placeholder as its whole host, and the key
    # of a connection is its host, read from the lease: there is no `tie_field` to compare.
    host_field: str = ""
    host_of: Callable[[Any], str | None] | None = None
    # The token is one a room handed over and bab keeps, not one made for the lease: a
    # vendor that does not take it is not asked again with a new lease.
    kept_token: bool = False
    # Each call's User-Agent carries the calling agent's name after `user_agent`, so the
    # vendor's own record of a call says which agent made it.
    agent_in_user_agent: bool = False
    # A toolset that is data alone (`toolset_for`): its entries may say what `_DATA_KEYS`
    # names, and are held to `params`.
    data: bool = False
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
    # For a vendor whose paths are ordinary words, where a word inside another is not the
    # word: each of `never_open` is a whole path segment (`tokens`), or with a `/` or a `*`
    # in it a glob over the whole path (`users/*/factors`), in any case.
    never_open: tuple[str, ...] = ()
    # Keys whose values are never in an answer, by the key's own name (`ALWAYS_REDACTED`).
    always_redact: tuple[str, ...] = ()
    # The reads the vendor spells as a POST. One is sent only where the catalogue writes
    # it as a `post` rule, with the body written there.
    post_verbs: tuple[str, ...] = ()
    # An answer: the key that holds the token for the next page ("": there is none), and
    # where the vendor's own sentence is in the body of an error, as a path of keys. A
    # vendor that names the next page in a `Link` header has `page_link`: the query
    # parameters lifted from the header's `rel="next"` address, and nothing else of it.
    page_token: str = ""
    page_link: tuple[str, ...] = ()
    error_text: tuple[str, ...]
    # Words: an example service and example query keys for a sentence, how an answer too
    # large to read is made smaller (`narrow`), and how one too long for a turn is (`shorten`).
    service_example: str
    query_examples: str
    narrow: str
    shorten: str
    # The vendor's 403 as the sentence an agent reads: `(the error's body as JSON or None,
    # the vendor's own sentence with the token taken out, At) -> ToolError`. None is the
    # sentence every vendor can have: the vendor's own words, cut short (`answered`).
    forbidden: Callable[[Any, str, At], ToolError] | None = None
    # What a 404 may mean, after "was not found on <integration>: ".
    not_found: str = "it is not there, or the path is wrong"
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
        if not self.auth or not self.token_field or not (self.tie_field or self.host_field):
            raise ValueError(f"profile {self.vendor}: auth, token_field and tie_field must each be set")
        if bool(self.host_field) != (self.host_of is not None):
            raise ValueError(f"profile {self.vendor}: host_field and host_of are set together")
        lowered = (*self.never_query, self.form_key, self.form_value)
        if any(text != text.lower() for text in lowered) or bool(self.form_key) != bool(self.form_value):
            raise ValueError(f"profile {self.vendor}: never_query, form_key and form_value are written in lower "
                             "case, and form_key and form_value are set together")


# ---- what the catalogue says a permission opens ------------------------------------

@dataclass(frozen=True)
class Window:
    """A path that is read only inside a window of time: the two query parameters that
    bound it, how wide it is unless asked, how wide at most, and how far back it starts."""

    glob: str
    start: str
    end: str
    default_minutes: int
    max_minutes: int
    back_days: int


@dataclass(frozen=True)
class Write:
    """One change a permission allows: a method, a path, what it does in a sentence and the
    one shape its body may have. `kind` is `none` (no body is sent), `fixed` (`body` is sent
    as it is written) or `schema` (`body` is the shape an agent's body must have). `segment`
    is the pattern every `*` of the path must match ("": the path has none)."""

    method: str
    glob: str
    about: str
    kind: str
    body: dict | None = None
    segment: str = ""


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
class Described(Rest):
    """One API a permission of a vendor that is data opens: `Rest`, and what such an entry
    says besides. Every entry of such a vendor is one of these."""

    params: tuple[str, ...] = ()
    defaults: tuple[tuple[str, str], ...] = ()
    maxima: tuple[tuple[str, int], ...] = ()
    omit: tuple[str, ...] = ()  # lower case
    windows: tuple[Window, ...] = ()
    writes: tuple[Write, ...] = ()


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
    """Why a path is never sent, or None: `data`, `credential`, or `closed` for one of the
    profile's `never_open`."""
    low = path.lower()
    if any(verb.lower() in low for verb in profile.never_data):
        return "data"
    if any(verb.lower() in low for verb in profile.never_credential) \
            or low.endswith(tuple(e.lower() for e in profile.never_credential_ends)):
        return "credential"
    segments = low.split("/")
    for word in profile.never_open:
        if "/" in word or "*" in word:
            if _compiled(word, profile.placeholder, "", True).fullmatch(path):
                return "closed"
        elif word.lower() in segments:
            return "closed"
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


def _entry(profile: Profile, raw: Any, tier: str = "read") -> Rest:
    """One entry of a permission's `extra.rest`. `tier` is the permission's: an entry of
    the read tier writes nothing."""
    here = profile.placeholder
    if not isinstance(raw, dict):
        raise _Bad("must be a mapping")
    unknown = sorted(set(map(str, raw)) - _ENTRY_KEYS - (_DATA_KEYS if profile.data else set()))
    if unknown:
        raise _Bad(f"has a key this toolset does not read: {unknown[0]}")
    service, base = raw.get("service"), raw.get("base")
    if not isinstance(service, str) or not _SERVICE_RE.match(service):
        raise _Bad(f"service must be a short lower-case name, e.g. {profile.service_example}")
    parts = urllib.parse.urlsplit(base) if isinstance(base, str) else None
    plain = parts is not None and parts.scheme == "https" and "?" not in base and "#" not in base \
        and _BASE_PATH_RE.match(parts.path) and "{" not in parts.path.replace(here, "") \
        and "}" not in parts.path.replace(here, "") and ".." not in parts.path
    if profile.host_field:
        # The host is the connection's own: the placeholder is the whole of it, and the path
        # holds none, so the one thing a connection decides of an address is which host.
        if not plain or parts.netloc != here or here in parts.path:
            raise _Bad(f"base must be https://{here} and a plain path with no query: the host is the "
                       f"{profile.noun}'s own, ending {_or(profile.hosts)}")
    elif not plain or not _hosted(profile, parts.netloc):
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
    more = _data(profile, raw, tier) if profile.data else {}
    globs = (*allow, *(glob for glob, _ in post))
    if not globs and not tools and not more.get("writes"):
        raise _Bad("opens nothing: it needs allow, post or tools" + (" or write" if profile.data else ""))
    if globs and here not in base and not any(here in str(v) for v in query.values()) \
            and not all(here in glob for glob in globs):
        raise _Bad(f"does not hold a call to the {profile.noun} it is for: put {here} in base, in every allow and "
                   "post path, or in a query value")
    rest = (Described if profile.data else Rest)(
        service=service, base=base, allow=allow, deny=deny, redact=tuple(key.lower() for key in redact),
        query=tuple((k, _scalar(v)) for k, v in query.items()), post=post, tools=tools, **more)
    examples = raw.get("examples") or []
    if not isinstance(examples, list):
        raise _Bad("examples must be a list")
    return dataclasses.replace(rest, examples=tuple(_example(profile, e, rest) for e in examples))


def _data(profile: Profile, raw: dict, tier: str) -> dict:
    """What an entry of a vendor that is data says besides, as `Described`'s own fields."""
    params = _texts(raw.get("params"), "params")
    if not all(_QUERY_KEY_RE.match(name) and name.lower() not in profile.never_query
               and not (profile.form_key and name.lower() == profile.form_key) for name in params) \
            or len(set(params)) != len(params):
        raise _Bad("params must list the query parameters an agent may send, each once, as the "
                   f"{profile.api} API spells them")
    defaults, maxima = raw.get("defaults") or {}, raw.get("max") or {}
    if not isinstance(defaults, dict) or not all(k in params and _scalar(v) is not None for k, v in defaults.items()):
        raise _Bad("defaults must be a mapping of a listed query parameter to the one value it has when an agent "
                   "sends none")
    if not isinstance(maxima, dict) or not all(k in params and isinstance(v, int) and not isinstance(v, bool) and v >= 1
                                               for k, v in maxima.items()):
        raise _Bad("max must be a mapping of a listed query parameter to the largest whole number it may be")
    if any(not str(_scalar(defaults[k])).isdigit() or int(_scalar(defaults[k])) > top for k, top in maxima.items()
           if k in defaults):
        raise _Bad("a default must be a whole number no larger than the max of the same parameter")
    omit = _texts(raw.get("omit"), "omit")
    if not all(_REDACT_RE.match(key) for key in omit):
        raise _Bad("omit must list key names, or the dotted end of a key path, e.g. settings.app")
    windows = raw.get("window") or []
    if not isinstance(windows, list) or not all(isinstance(w, dict) and set(map(str, w)) == _WINDOW_KEYS for w in windows):
        raise _Bad("window must be a list of {path, from, to, default_minutes, max_minutes, back_days}")
    read_windows = []
    for w in windows:
        _glob(profile, w["path"] if isinstance(w["path"], str) else "", "window", sent=False)
        numbers = (w["default_minutes"], w["max_minutes"], w["back_days"])
        if w["from"] not in params or w["to"] not in params or w["from"] == w["to"]:
            raise _Bad(f"window {w['path']!r} must name two of its entry's params as from and to")
        if not all(isinstance(n, int) and not isinstance(n, bool) and n >= 1 for n in numbers) \
                or w["default_minutes"] > w["max_minutes"]:
            raise _Bad(f"window {w['path']!r} needs whole numbers for default_minutes, max_minutes and back_days, "
                       "the default no wider than the max")
        read_windows.append(Window(w["path"], w["from"], w["to"], *numbers))
    writes = raw.get("write") or []
    if not isinstance(writes, list):
        raise _Bad("write must be a list of {method, path, about, body}")
    if writes and tier == "read":
        raise _Bad("write is for a permission above the read tier: a read permission changes nothing")
    return {"params": params, "defaults": tuple((k, _scalar(v)) for k, v in defaults.items()),
            "maxima": tuple(maxima.items()), "omit": tuple(key.lower() for key in omit),
            "windows": tuple(read_windows),
            "writes": tuple(_write(profile, rule, tier, f"write[{i}]") for i, rule in enumerate(writes))}


def _write(profile: Profile, raw: Any, tier: str, at: str) -> Write:
    """One write rule. A method is one of a closed set, and DELETE only for the destroy tier;
    the path is a glob with no `**`, and every `*` in it is held to `segment`; the body is
    `none`, `{fixed: {...}}` or `{schema: {...}}`."""
    if not isinstance(raw, dict) or set(map(str, raw)) - _WRITE_KEYS or not {"method", "path", "about", "body"} <= set(raw):
        raise _Bad(f"{at} must be {{method, path, about, body}}, with segment when the path has a *")
    method, path, about, body, segment = (raw.get(k) for k in ("method", "path", "about", "body", "segment"))
    allowed = (*WRITE_METHODS, *(DESTROY_METHODS if tier == "destroy" else ()))
    if method in DESTROY_METHODS and tier != "destroy":
        raise _Bad(f"{at} method {method} is for a permission of the destroy tier, not {tier}")
    if method not in allowed:
        raise _Bad(f"{at} method must be one of {', '.join(allowed)}")
    _glob(profile, path if isinstance(path, str) else "", at, sent=True)
    if "**" in path:
        raise _Bad(f"{at} path {path!r} may not use **: a change names every segment of its path")
    if "*" in path:
        try:
            ok = isinstance(segment, str) and bool(segment) and re.compile(segment) is not None
        except re.error:
            ok = False
        if not ok:
            raise _Bad(f"{at} path {path!r} has a *, so it must say what one is: segment, a pattern each must match")
    elif segment is not None:
        raise _Bad(f"{at} segment is for a path with a * in it")
    if not isinstance(about, str) or not about.strip():
        raise _Bad(f"{at} about must say what the change does, in a sentence")
    if body == "none":
        return Write(method, path, about.strip(), "none", None, segment or "")
    if isinstance(body, dict) and len(body) == 1 and isinstance(body.get("fixed"), dict):
        _unwritten(body["fixed"], f"{at} body.fixed")
        return Write(method, path, about.strip(), "fixed", json.loads(json.dumps(body["fixed"])), segment or "")
    if isinstance(body, dict) and len(body) == 1 and "schema" in body:
        _schema(body["schema"], f"{at} body")
        if not isinstance(body["schema"], dict) or body["schema"].get("type") != "object":
            raise _Bad(f"{at} body schema must be an object at the top")
        return Write(method, path, about.strip(), "schema", json.loads(json.dumps(body["schema"])), segment or "")
    raise _Bad(f"{at} body must be none, {{fixed: {{...}}}} or {{schema: {{...}}}}")


def _never_written(path: str) -> bool:
    """Whether a key, by its dotted path from the top of a body, is one no rule may write."""
    low = path.lower()
    return any(low == name.lower() or low.endswith("." + name.lower()) for name in NEVER_WRITTEN)


def _unwritten(value: Any, at: str, path: str = "") -> None:
    """A body the catalogue writes out names no key that is never written."""
    if isinstance(value, dict):
        for key, inner in value.items():
            here = f"{path}.{key}" if path else str(key)
            if _never_written(here):
                raise _Bad(f"{at}.{here} is never written: a credential, or what a person signs in with")
            _unwritten(inner, at, here)
    elif isinstance(value, list):
        for inner in value:
            _unwritten(inner, at, path)


def _schema(raw: Any, at: str, path: str = "", depth: int = 0) -> None:
    """A body schema is a small closed subset of JSON Schema, checked here and not by a
    library: `type`, `properties`, `required`, `enum`, `const`, `pattern`, `maxLength`,
    `maxItems`, `items`. Every object is closed, so it lists every key it takes; text is
    bounded by `maxLength`, `pattern` or `enum`; a list by `maxItems`. Anything else a
    schema could say is refused when the catalogue is read: what is not understood is not
    silently allowed."""
    if not isinstance(raw, dict):
        raise _Bad(f"{at} schema must be a mapping")
    unknown = sorted(set(map(str, raw)) - set(_SCHEMA_KEYS))
    if unknown:
        raise _Bad(f"{at} schema says {unknown[0]}, which is not read here: a schema takes {', '.join(_SCHEMA_KEYS)}")
    if depth > SCHEMA_DEPTH:
        raise _Bad(f"{at} schema is more than {SCHEMA_DEPTH} levels deep")
    if "const" in raw or "enum" in raw:
        values = [raw["const"]] if "const" in raw else raw["enum"]
        if set(raw) - {"const", "enum", "type"} or ("const" in raw and "enum" in raw) or not isinstance(values, list) \
                or not values or not all(isinstance(v, (str, int, float, bool)) for v in values):
            raise _Bad(f"{at} schema: const is one value and enum a list of them, text, numbers, true or false, "
                       "with nothing beside but type")
        return
    kind = raw.get("type")
    if kind not in _SCHEMA_TYPES:
        raise _Bad(f"{at} schema must say its type: one of {', '.join(_SCHEMA_TYPES)}")
    beside = sorted(set(raw) - _SCHEMA_TYPES[kind])
    if beside:
        raise _Bad(f"{at} schema: {beside[0]} is not for {kind}")
    if kind == "object":
        properties, required = raw.get("properties"), raw.get("required") or []
        if not isinstance(properties, dict) or not all(isinstance(k, str) and _PROPERTY_RE.match(k) for k in properties):
            raise _Bad(f"{at} schema: an object lists every key it takes under properties ({{}} is none)")
        if not isinstance(required, list) or not set(required) <= set(properties):
            raise _Bad(f"{at} schema: required names keys that are under properties")
        for key, inner in properties.items():
            here = f"{path}.{key}" if path else key
            if _never_written(here):
                raise _Bad(f"{at}.{key} is never written: a credential, or what a person signs in with")
            _schema(inner, f"{at}.{key}", here, depth + 1)
    elif kind == "array":
        if not isinstance(raw.get("maxItems"), int) or isinstance(raw.get("maxItems"), bool) or raw["maxItems"] < 1:
            raise _Bad(f"{at} schema: a list needs maxItems")
        _schema(raw.get("items"), f"{at}[]", path, depth + 1)
    elif kind == "string":
        size, pattern = raw.get("maxLength"), raw.get("pattern")
        if size is None and pattern is None:
            raise _Bad(f"{at} schema: text needs maxLength, pattern or enum")
        if size is not None and (not isinstance(size, int) or isinstance(size, bool) or size < 1):
            raise _Bad(f"{at} schema: maxLength is a whole number, 1 or more")
        try:
            ok = pattern is None or (isinstance(pattern, str) and re.compile(pattern) is not None)
        except re.error:
            ok = False
        if not ok:
            raise _Bad(f"{at} schema: pattern is not a pattern that can be read")


def _takes_nothing(schema: dict) -> bool:
    """Whether no body can fit a schema: an object that lists no key, or that requires a
    key which itself takes nothing. A rule written this way is carried in the catalogue
    and opens nothing until a room lists what it may set."""
    if schema.get("type") != "object":
        return False
    properties = schema.get("properties") or {}
    return not properties or any(_takes_nothing(properties[key]) for key in schema.get("required") or [])


def _key(name: Any) -> str:
    """A key of a body as a sentence may say it: plain and short, or not at all."""
    return f" {name}" if isinstance(name, str) and _PROPERTY_RE.match(name) else ""


def _fits(schema: dict, value: Any, at: str = "body") -> str | None:
    """Why `value` is not the shape `schema` says, or None when it is. A sentence names
    keys, never a value."""
    if "const" in schema or "enum" in schema:
        values = [schema["const"]] if "const" in schema else schema["enum"]
        if not any(type(value) is type(v) and value == v for v in values):
            return f"{at} must be {_or(json.dumps(v) for v in values)}"
        return None
    kind = schema["type"]
    if kind == "object":
        if not isinstance(value, dict):
            return f"{at} must be an object"
        properties = schema.get("properties") or {}
        extra = next((key for key in value if key not in properties), None)
        if extra is not None:
            return f"{at} has a key the rule does not take:{_key(extra) or ' one that is not a plain name'}"
        missing = next((key for key in schema.get("required") or [] if key not in value), None)
        if missing is not None:
            return f"{at} needs {missing}"
        if not value:
            return f"{at} is empty: it says nothing to change"
        return next((why for key, inner in value.items() if (why := _fits(properties[key], inner, f"{at}.{key}"))), None)
    if kind == "array":
        if not isinstance(value, list) or len(value) > schema["maxItems"]:
            return f"{at} must be a list of at most {schema['maxItems']}"
        return next((why for inner in value if (why := _fits(schema["items"], inner, f"{at}[]"))), None)
    if kind == "string":
        if not isinstance(value, str):
            return f"{at} must be text"
        if "maxLength" in schema and len(value) > schema["maxLength"]:
            return f"{at} is at most {schema['maxLength']} characters"
        if "pattern" in schema and not re.fullmatch(schema["pattern"], value):
            return f"{at} must match {schema['pattern']}"
        return None
    if kind == "boolean":
        return None if isinstance(value, bool) else f"{at} must be true or false"
    if isinstance(value, bool) or not isinstance(value, (int, float) if kind == "number" else int):
        return f"{at} must be a {'number' if kind == 'number' else 'whole number'}"
    return None


def _example(profile: Profile, raw: Any, rest: Rest) -> dict:
    """An example as the toolset's lister shows it: `{about, path, query}`. Its path must
    be one its own entry opens, so an example an agent copies is never one it is refused.
    For a vendor that is data it may carry `keep`, and its query is held to the entry's
    `params` like a call's."""
    if profile.data:
        return _data_example(profile, raw, rest)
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


def _data_example(profile: Profile, raw: Any, rest: Rest) -> dict:
    if not isinstance(raw, dict) or set(map(str, raw)) - _DATA_EXAMPLE_KEYS or not isinstance(raw.get("path"), str):
        raise _Bad("examples must each be {path, about, query, keep}, with a path")
    path, query, keep, about = raw["path"], raw.get("query") or {}, raw.get("keep") or [], raw.get("about")
    forced = {name.lower() for name, _ in rest.query}
    if (not isinstance(query, dict) or not all(isinstance(k, str) and (k in rest.params or k.lower() in forced)
                                               and _scalar(v) is not None for k, v in query.items())
            or not isinstance(about or "", str)):
        raise _Bad(f"example {path!r} must have text for about, and a query of its entry's params")
    if not isinstance(keep, list) or not all(isinstance(k, str) and _REDACT_RE.match(k) for k in keep):
        raise _Bad(f"example {path!r} keep must list dotted keys, e.g. id, profile.name")
    if not _well_formed(path) or _never_kind(profile, path) or _opened_by(profile, rest, path, profile.sample) is None:
        raise _Bad(f"example {path!r} is not a path its own entry opens")
    return {**({"about": about} if about else {}), "path": path, **({"query": dict(query)} if query else {}),
            **({"keep": list(keep)} if keep else {})}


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
                entries.append(_entry(profile, entry, action.tier))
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
    if kind == "closed":
        raise Refused(f"{service} {_shown(path)} is closed on {profile.label} whatever a permission says; "
                      "no permission in the room allows it")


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


def window(profile: Profile, arguments: dict[str, Any], back_days: int, *, default: int = WINDOW_DEFAULT_MIN,
           widest: int = WINDOW_MAX_MIN, start_key: str = "from", end_key: str = "to") -> tuple[str, str, int]:
    """The window one read covers: `(start, end, minutes)`.

    - neither `from` nor `to`: the `minutes` before now, cut to a day;
    - `from` only: `minutes` from there, or up to now;
    - `to` only: the `minutes` before it;
    - both: from one to the other, and `minutes` is not read.

    A `to` in the future is now. A window given by `from` or `to` that is more than a day
    wide, or that starts more than `back_days` back, is an `Invalid` and not a shorter
    window: the agent asked about those times, and should hear that they were not read.

    `default` and `widest` are the minutes a window has unless asked and at most (an hour,
    a day), and `start_key` and `end_key` the names the two times are read by and said by."""
    try:
        minutes = int(arguments.get("minutes") or default)
    except (TypeError, ValueError):
        minutes = default
    span = datetime.timedelta(minutes=max(1, min(minutes, widest)))
    now = profile.now().replace(microsecond=0)
    start, end = _when(arguments, start_key), _when(arguments, end_key)
    if start is None and end is None:
        start, end = now - span, now
    else:
        if start is not None and start >= now:
            raise Invalid(f"{start_key} must be in the past; it is {now.strftime(_STAMP)} now")
        if end is not None:
            end = min(end, now)
        if start is None:
            start = end - span
        elif end is None:
            end = min(start + span, now)
        if end <= start:
            raise Invalid(f"{end_key} must be after {start_key}, e.g. {start_key} 2026-12-01T01:18:00Z {end_key} "
                          "2026-12-01T01:30:00Z")
        most = datetime.timedelta(minutes=widest)
        if end - start > most:
            wide, then = ("a day", "the next day") if widest == WINDOW_MAX_MIN else (f"{widest} minutes", "the next")
            raise Invalid(f"a window is at most {wide} wide: ask for {start.strftime(_STAMP)} to "
                          f"{(start + most).strftime(_STAMP)}, then {then} in another call")
        oldest = now - datetime.timedelta(days=back_days)
        if start < oldest:
            raise Invalid(f"a window starts at most {back_days} days back, which is as long as {profile.api} keeps "
                          f"these; the earliest {start_key} is {oldest.strftime(_STAMP)}")
    return start.strftime(_STAMP), end.strftime(_STAMP), max(1, -(-int((end - start).total_seconds()) // 60))


# ---- the lease ---------------------------------------------------------------------

class Lease:
    """One connection for one call: the row, the lease on it and what that lease granted.
    `key` is what names the connection at the vendor, and the lease has to be for it.
    `granted` is what the lease granted with what a level among it covers, so a tool
    decides on it as it decides on a row's `expanded`. The token is read from the lease
    here and handed to `_send` and to nothing else."""

    def __init__(self, profile: Profile, call: Call, row: dict, key: str = ""):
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
        if profile.host_field:
            # The host is the connection's own, and the lease is where it is read from: it
            # is held to the vendor's hosts here, whatever was checked when it was saved.
            host = profile.host_of(credential.get(profile.host_field))
            if host is None:
                raise Failed(f"the lease on {self.where} names a host that is not {_a(profile.label)} host, so "
                             "nothing is sent there; an admin can save the connection again")
            self.key = host
        elif str(credential.get(profile.tie_field) or "") != self.key:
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
    return _exchange(profile, method, url, pairs, token, body, accept=accept, narrow=narrow)[:3]


def _user_agent(profile: Profile, agent: str) -> str:
    """What a call says it is from. An agent's name goes in only as the plain name an
    agent has; anything else is `unnamed`, so a header is never made from odd text."""
    if not profile.agent_in_user_agent:
        return profile.user_agent
    return f"{profile.user_agent} agent/{agent if _AGENT_RE.match(agent or '') else 'unnamed'}"


def _exchange(profile: Profile, method: str, url: str, pairs: list[tuple[str, str]], token: str, body: dict | None, *,
              accept: str = "application/json", narrow: str | None = None,
              agent: str = "") -> tuple[int, str, bytes, httpx.Headers]:
    """`_send`, with the answer's headers after its body: `(status, content type, body,
    headers)`. A vendor that names the next page in a header is read through this.
    `agent` is the calling agent, for a profile whose calls name it (`_user_agent`)."""
    wanted = urllib.parse.urlsplit(url)
    started = profile.clock()
    _sending.on = True
    try:
        with httpx.Client(transport=profile.transport(), follow_redirects=False, trust_env=False,
                          timeout=TIMEOUT_SEC) as client:
            request = client.build_request(
                method, url, params=pairs or None, json=body,
                headers={"Authorization": f"{profile.auth} {token}", "Accept": accept,
                         "User-Agent": _user_agent(profile, agent)})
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
                return response.status_code, response.headers.get("content-type", ""), b"".join(chunks), response.headers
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
        if profile.kept_token:
            # The token is the one a room handed over, not one made for this lease: a new
            # lease would carry the same one, so it is not asked for.
            raise Failed(f"{profile.api} did not accept the token kept for {at.where}: it was revoked or has ended. "
                         "An admin can replace it by saving the connection again with a new token", "denied")
        raise Expired(f"the hour's lease on {at.where} ended mid-call; try again")
    if status == 403:
        if profile.forbidden is None:
            raise Failed(f"{profile.api} refused {at.what} on {at.where}: {message[:SAID_MAX] or 'it did not say why'}. "
                         f"The room allowed the call, so this is what the token kept for {at.where} may do at "
                         f"{profile.label}; an admin can tell", "denied")
        raise profile.forbidden(data, message, at)
    if status == 404:
        raise Failed(f"{at.what} was not found on {at.where}: {profile.not_found}")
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


# ---- a toolset that is data alone ---------------------------------------------------
# Everything from here on is for a vendor the catalogue describes (`toolset_for`): the
# three tools, and what only they need of an answer and a query.

def next_cursor(profile: Profile, headers: httpx.Headers) -> dict[str, str]:
    """What names the next page, from the answer's `Link` header: the query parameters the
    profile lists (`page_link`) of the `rel="next"` address, each a short run of plain
    characters, and nothing else of that address. The address itself is never called: the
    next call is built from the service's base like any other, so a header cannot send a
    token to another host or add a parameter a call may not carry."""
    if not profile.page_link:
        return {}
    for address, about in _LINK_RE.findall(",".join(headers.get_list("link"))):
        if not _REL_NEXT_RE.search(about):
            continue
        try:
            asked = urllib.parse.parse_qs(urllib.parse.urlsplit(address).query, keep_blank_values=False)
        except ValueError:
            return {}
        return {name: asked[name][0] for name in profile.page_link
                if len(asked.get(name, ())) == 1 and len(asked[name][0]) <= CURSOR_MAX and _CURSOR_RE.match(asked[name][0])}
    return {}


def omitted(value: Any, keys: tuple[str, ...], path: str = "") -> Any:
    """`value` without every key in `keys`. A key is matched as `redacted` matches one: by
    the end of its dotted path from the top (list positions left out), in any case."""
    if isinstance(value, dict):
        out = {}
        for key, inner in value.items():
            here = f"{path}.{key}" if path else str(key)
            if not here.lower().endswith(keys):
                out[key] = omitted(inner, keys, here)
        return out
    if isinstance(value, list):
        return [omitted(inner, keys, path) for inner in value]
    return value


def _bare(name: str) -> str:
    return name.lower().replace("_", "").replace("-", "")


def hidden(value: Any, names: tuple[str, ...]) -> Any:
    """`value` with the value under every key named in `names` replaced. A key is matched
    by its own name and not the end of a longer one, in any case and with `_` and `-` left
    out: `client_secret` covers `clientSecret`, and `password` does not cover `passwordPolicy`."""
    bare = {_bare(name) for name in names}

    def walk(node: Any) -> Any:
        if isinstance(node, dict):
            return {key: REDACTED if _bare(str(key)) in bare else walk(inner) for key, inner in node.items()}
        if isinstance(node, list):
            return [walk(inner) for inner in node]
        return node

    return walk(value) if bare else value


def cleaned(profile: Profile, rest: Rest, data: Any) -> Any:
    """An answer as an agent may read it: the entry's `omit` keys gone, its `redact` keys
    and the profile's `always_redact` keys with their values replaced."""
    if rest.omit:
        data = omitted(data, rest.omit)
    if rest.redact:
        data = redacted(data, rest.redact)
    return hidden(data, profile.always_redact)


def _keep(arguments: dict[str, Any]) -> tuple[tuple[str, ...], ...]:
    """The `keep` argument: dotted keys, each as its parts."""
    raw = arguments.get("keep")
    if raw is None or raw == []:
        return ()
    if not isinstance(raw, list) or len(raw) > KEEP_MAX or not all(isinstance(k, str) and _REDACT_RE.match(k) for k in raw):
        raise Invalid(f"keep must be a list of at most {KEEP_MAX} dotted keys to keep from each item, e.g. "
                      "[\"id\", \"profile.name\"]")
    return tuple(tuple(key.split(".")) for key in raw)


def kept(item: Any, keys: tuple[tuple[str, ...], ...]) -> Any:
    """`item` with only the dotted `keys` left, each where it was. A key that is not there
    is left out; a key whose path runs through a list keeps nothing of it."""
    if not keys or not isinstance(item, dict):
        return item
    out: dict = {}
    for parts in keys:
        node, found = item, True
        for part in parts:
            if not isinstance(node, dict) or part not in node:
                found = False
                break
            node = node[part]
        if not found:
            continue
        into = out
        for part in parts[:-1]:
            into = into.setdefault(part, {})
            if not isinstance(into, dict):
                break
        else:
            into[parts[-1]] = node
    return out


def fitted_list(profile: Profile, answer: dict) -> str:
    """A list answer (`{"items": [...], "count": n, ...}`) as the text an agent reads. One
    too long for a turn is cut to the whole items that fit, and what names the next page is
    withheld: it would start after items the agent was not shown."""
    text = json.dumps(answer)
    if len(text) <= OUTPUT_CAP:
        return text
    items, total = answer["items"], len(answer["items"])
    cut = {**{k: v for k, v in answer.items() if k != "next"}, "items": [], "count": 0, "truncated": True,
           "note": f"the answer was too long: it is cut to the first {total} of {total} items and the next page is "
                   f"not named; {profile.shorten}"}
    budget, fit = OUTPUT_CAP - len(json.dumps(cut)), 0
    for item in items:
        budget -= len(json.dumps(item)) + 2
        if budget < 0:
            break
        fit += 1
    cut.update(items=items[:fit], count=fit,
               note=f"the answer was too long: it is cut to the first {fit} of {total} items and the next page is not "
                    f"named; {profile.shorten}")
    return json.dumps(cut)


def _one(pairs: list[tuple[str, str]], name: str) -> str | None:
    """The one value a query gives `name`, None when it gives none."""
    values = [value for key, value in pairs if key == name]
    if len(values) > 1:
        raise Invalid(f"query.{name} is one value, not a list")
    return values[0] if values else None


def queried(profile: Profile, pairs: list[tuple[str, str]], rest: Rest, service: str, path: str,
            key: str) -> tuple[list[tuple[str, str]], dict[str, str] | None]:
    """The query of a call to a vendor that is data, as it is sent, and the window it was
    held to (None: the path has none). Only what the entry lists passes (`params`); what the
    entry sets (`query`) a call cannot change; a path with a window gets both its times from
    here, and a wider one is refused; a parameter with a `max` is cut to it, and one with a
    default has it when the agent sends none."""
    forced = {name.lower() for name, _ in rest.query}
    for name, _ in pairs:
        if name not in rest.params and name.lower() not in forced:
            raise Refused(f"the query key {name} is not one {service} takes on this path under the permission that "
                          f"opens it; {profile.toolset}.{profile.lister} lists the ones it does")
    sent = settled(profile, pairs, rest, service, key)
    span = next((w for w in rest.windows if _matches(profile, w.glob, key, path)), None)
    times = None
    if span is not None:
        start, end, _ = window(profile, {span.start: _one(sent, span.start), span.end: _one(sent, span.end)},
                               span.back_days, default=span.default_minutes, widest=span.max_minutes,
                               start_key=span.start, end_key=span.end)
        times = {span.start: start, span.end: end}
        sent = [*[(k, v) for k, v in sent if k not in times], *times.items()]
    for name, top in rest.maxima:
        value = _one(sent, name)
        if value is None:
            continue
        if not value.lstrip("-").isdigit():
            raise Invalid(f"query.{name} must be a whole number, at most {top}")
        sent = [(k, str(max(1, min(int(value), top))) if k == name else v) for k, v in sent]
    given = {k for k, _ in sent}
    return [*sent, *[(k, v) for k, v in rest.defaults if k not in given]], times


def _listed(rows: list[dict]) -> str:
    return ", ".join(f"{r['id']} ({r['name']})" if r["name"] and r["name"] != r["id"] else r["id"] for r in rows)


def connection_row(profile: Profile, call: Call) -> dict:
    """The connection a call is for: the one named by its integration id, or the one the
    agent holds when it names none."""
    rows = call.held(profile.vendor)
    asked = call.arguments.get("connection")
    if asked is None or asked == "":
        if len(rows) == 1:
            return rows[0]
        if not rows:
            raise Refused(f"{call.agent} holds no {profile.label} connection; {ASK}")
        raise Refused(f"{call.agent} holds more than one {profile.label} connection, so name one as connection: "
                      f"{_listed(rows)}")
    if not isinstance(asked, str) or not _CONNECTION_RE.match(asked.strip()):
        raise Invalid(f"connection is the name the room knows the {profile.label} connection by; "
                      f"{profile.toolset}.{profile.lister} lists the ones you hold")
    hit = next((row for row in rows if row["id"] == asked.strip()), None)
    if hit is None:
        also = f". It holds: {_listed(rows)}" if rows else ""
        raise Refused(f"{call.agent} holds nothing on {profile.label} connection {asked.strip()}; {ASK}{also}")
    return hit


def _services(found: dict[str, tuple[Rest, ...]]) -> list[str]:
    return list(dict.fromkeys(rest.service for rests in found.values() for rest in rests))


def service_of(profile: Profile, found: dict[str, tuple[Rest, ...]], arguments: dict[str, Any]) -> str:
    """The service a call names, or the one the vendor has when it has one."""
    services = _services(found)
    asked = arguments.get("service")
    if asked is None or asked == "":
        if len(services) == 1:
            return services[0]
        raise Invalid(f"service is one of {', '.join(services)}; {profile.toolset}.{profile.lister} lists what each opens")
    if not isinstance(asked, str) or not _SERVICE_RE.match(asked.strip()):
        raise Invalid(f"service is the short name {profile.toolset}.{profile.lister} lists, e.g. {services[0]}")
    return asked.strip()


def _path(profile: Profile, arguments: dict[str, Any]) -> str:
    path = arguments.get("path")
    if not isinstance(path, str) or not path.strip() or len(path) > PATH_MAX:
        raise Invalid(f"path is the part of the address after the service's base; {profile.toolset}.{profile.lister} "
                      "lists the paths you can call")
    return path.strip()


def _address(profile: Profile, rest: Rest, lease: Lease, path: str) -> str:
    """Where a call goes: the entry's base with the connection's key in it, then the path.
    A host that comes from the connection is held to the vendor's hosts once more here, at
    the last moment before a token is sent to it."""
    if profile.host_field and profile.host_of(lease.key) is None:
        raise Failed(f"the lease on {lease.where} names a host that is not {_a(profile.label)} host, so nothing is "
                     "sent there; an admin can save the connection again")
    return f"{rest.base.replace(profile.placeholder, lease.key)}/{path}"


def _shape(write: Write) -> Any:
    """A write rule's body as `api` shows it."""
    if write.kind == "none":
        return "none: send no body"
    return {"fixed": write.body} if write.kind == "fixed" else {"schema": write.body}


def _opens_data(profile: Profile, rests: tuple[Rest, ...]) -> list[dict]:
    """What a permission of a vendor that is data opens, as `api` shows it."""
    out = []
    for rest in rests:
        writes = [{"method": w.method, "path": w.glob, "about": w.about,
                   **({"segment": w.segment} if w.segment else {}), "body": _shape(w),
                   **({"enabled": False, "note": "nothing is listed for it in this room, so it opens nothing"}
                      if w.kind == "schema" and _takes_nothing(w.body) else {})} for w in rest.writes]
        out.append({"service": rest.service,
                    **({"paths": list(rest.allow)} if rest.allow else {}),
                    **({"query": list(rest.params)} if rest.params else {}),
                    **({"defaults": dict(rest.defaults)} if rest.defaults else {}),
                    **({"max": dict(rest.maxima)} if rest.maxima else {}),
                    **({"windows": [{"path": w.glob, "from": w.start, "to": w.end, "default_minutes": w.default_minutes,
                                     "max_minutes": w.max_minutes, "back_days": w.back_days} for w in rest.windows]}
                       if rest.windows else {}),
                    **({"writes": writes} if writes else {}),
                    **({"examples": list(rest.examples)} if rest.examples else {})})
    return out


def api(profile: Profile, call: Call) -> dict[str, Any]:
    """What the agent may call, from the ledger and the catalogue: no lease, no call to the
    vendor. One connection (the one named, or the only one held) with what each permission
    opens; several, as a list to pick from."""
    found = _rules(profile, call)
    rows = call.held(profile.vendor)
    cat = call.catalogue
    if not call.arguments.get("connection") and len(rows) != 1:
        return {"connections": [{"connection": row["id"], "name": row["name"],
                                 "permissions": shown(cat, row["permissions"]),
                                 **({"waiting_for_approval": row["waiting"]} if row["waiting"] else {})} for row in rows],
                "note": ("name one as connection for the paths, query parameters and examples each permission opens"
                         if rows else f"{call.agent} holds no {profile.label} connection; {ASK}")}
    row = connection_row(profile, call)
    call.integration = row["id"]
    levels = {name: cat.action(name) for name in row["expanded"] if getattr(cat.action(name), "level", "")}
    writes = any(rest.writes for name in row["expanded"] for rest in found.get(name, ()))
    return {"connection": row["id"], "name": row["name"],
            "permissions": [{"permission": levels[name].label or name, "covers": list(levels[name].covers)}
                            if name in levels else
                            {"permission": name, "opens": _opens_data(profile, found.get(name, ()))}
                            for name in row["expanded"]],
            **({"waiting_for_approval": row["waiting"]} if row["waiting"] else {}),
            "note": f"pass a path to {profile.toolset}.read with the query parameters listed for it; * in a path is "
                    "one name. keep names the keys to keep from each item"
                    + (f". A change is {profile.toolset}.write with a method, a path and a body one of the writes "
                       "listed allows; each * in its path must match its segment" if writes else "")}


def read(profile: Profile, call: Call) -> str:
    """One GET on a path the agent's permissions on the connection open, one page."""
    arguments = call.arguments
    path, asked, keys = _path(profile, arguments), _asked(profile, arguments), _keep(arguments)
    found = _rules(profile, call)
    service = service_of(profile, found, arguments)
    call.operation = service
    row = connection_row(profile, call)
    call.integration = where = row["id"]
    hit = opened(profile, found, row["expanded"], service, path, "")
    if hit is None:
        raise not_opened(profile, found, where, row["expanded"], service, path, "", call.catalogue)
    shaped(path)
    never(profile, service, path)
    queried(profile, asked, hit.rest, service, path, "")
    lease = Lease(profile, call, row)

    def once() -> Any:
        # The lease is what the token is for, and the token could read more than the lease
        # grants. So what is sent is decided on what the lease granted, each time.
        now = opened(profile, found, lease.granted, service, path, lease.key)
        if now is None:
            raise not_opened(profile, found, where, lease.granted, service, path, lease.key, call.catalogue)
        call.operation = f"{service}:{now.method} {now.glob}"
        pairs, times = queried(profile, asked, now.rest, service, path, lease.key)
        at = _at(call, f"{service} {path}", lease, now.permission)
        status, kind, raw, headers = _exchange(profile, now.method, _address(profile, now.rest, lease, path), pairs,
                                               lease.token, now.body, agent=call.agent)
        return cleaned(profile, now.rest, answered(profile, status, kind, raw, at, lease.token)), \
            next_cursor(profile, headers), times

    data, more, times = lease.ask(once)
    if not isinstance(data, list):
        if isinstance(data, dict) and keys:
            token = data.get(profile.page_token) if profile.page_token else None
            data = {**kept(data, keys), **({profile.page_token: token} if token else {})}
        return fitted(profile, data)
    items = [kept(item, keys) for item in data]
    return fitted_list(profile, {"items": items, "count": len(items), **({"window": times} if times else {}),
                                 **({"next": more} if more else {})})


def writing(profile: Profile, found: dict[str, tuple[Rest, ...]], permissions, service: str, method: str, path: str,
            key: str, segments: bool = True) -> list[tuple[str, Rest, Write]]:
    """The write rules among `permissions` that name `method` and `path` on `service`: each
    as (permission, entry, rule). An entry's `deny` closes its writes too. With `segments`
    every `*` of a rule's path must also match the rule's `segment`."""
    out = []
    for name in permissions:
        for rest in found.get(name, ()):
            if rest.service != service or any(_matches(profile, glob, key, path, loose=True) for glob in rest.deny):
                continue
            for rule in rest.writes:
                if rule.method != method:
                    continue
                hit = _captured(rule.glob, profile.placeholder, key).fullmatch(path)
                if hit and (not segments or all(re.fullmatch(rule.segment, part) for part in hit.groups())):
                    out.append((name, rest, rule))
    return out


@functools.lru_cache(maxsize=1024)
def _captured(glob: str, placeholder: str, key: str) -> re.Pattern:
    """A write rule's path glob as a pattern that hands back what each `*` stood for."""
    parts = []
    for part in re.split(rf"(\*|{re.escape(placeholder)})", glob):
        parts.append("([^/:]+)" if part == "*" else re.escape(key) if part == placeholder else re.escape(part))
    return re.compile("".join(parts))


def _body_of(rule: Write, body: Any) -> tuple[dict | None, str | None]:
    """The body a rule sends for what an agent wrote, or why it sends none: `(body, why)`."""
    if rule.kind == "none":
        return (None, None) if body is None else (None, "it takes no body")
    if rule.kind == "fixed":
        return (rule.body, None) if body is None or body == rule.body else (None, "its body is set by the room; send none")
    if body is None:
        return None, "it needs a body"
    why = _fits(rule.body, body)
    return (None, why) if why else (body, None)


def allowed_write(profile: Profile, found: dict[str, tuple[Rest, ...]], where: str, permissions, service: str,
                  method: str, path: str, body: Any, key: str, cat: Catalogue | None = None) -> tuple[str, Rest, Write, dict | None]:
    """The rule among `permissions` that allows this change, and the body it sends:
    `(permission, entry, rule, body)`. Anything else is the sentence that says why not:
    no rule in the room, a rule the agent does not hold, an id that is not an id, a rule
    with nothing listed for it, a body that is not the shape the rule says."""
    what = f"{method} {_shown(path)}"
    lister = f"{profile.toolset}.{profile.lister}"
    rules_held = writing(profile, found, permissions, service, method, path, key)
    if not rules_held:
        if writing(profile, found, permissions, service, method, path, key, segments=False):
            rule = writing(profile, found, permissions, service, method, path, key, segments=False)[0][2]
            raise Invalid(f"{method} {rule.glob} takes an id for each *: one that matches {rule.segment}. Look the id "
                          f"up with {profile.toolset}.read first")
        others = writing(profile, found, [name for name in found if name not in permissions], service, method, path,
                         key, segments=False)
        if others:
            raise _lacking(cat, f"{service} {what}", list(dict.fromkeys(name for name, _, _ in others)), where)
        raise Refused(f"no permission in the room allows {what} on {service}; {lister} lists the changes yours allow")
    why = ""
    for name, rest, rule in rules_held:
        if rule.kind == "schema" and _takes_nothing(rule.body):
            continue
        sent, why = _body_of(rule, body)
        if why is None:
            return name, rest, rule, sent
    if not why:
        name, _, rule = rules_held[0]
        raise Refused(f"{method} {rule.glob} is carried by {name} with nothing listed for it in this room, so it "
                      "opens nothing; an admin lists what it may set in the room's catalogue")
    raise Invalid(f"the body does not fit {method} {rules_held[0][2].glob}: {why}; {lister} shows the body it takes")


def write(profile: Profile, call: Call) -> dict[str, Any]:
    """One change on a path, with a method and a body one of the agent's write rules on the
    connection allows. It is decided on the row and then on the lease, like a read; what is
    sent is put on record (`call.wrote`) with its method, the rule's own path and the
    vendor's status, and never its body."""
    arguments = call.arguments
    method = arguments.get("method")
    if not isinstance(method, str) or method.strip().upper() not in (*WRITE_METHODS, *DESTROY_METHODS):
        raise Invalid(f"method is one of {', '.join((*WRITE_METHODS, *DESTROY_METHODS))}; "
                      f"{profile.toolset}.{profile.lister} lists the changes you may make")
    method, path, body = method.strip().upper(), _path(profile, arguments), arguments.get("body")
    if body is not None and not isinstance(body, dict):
        raise Invalid("body must be an object, or left out for a change that takes none")
    if body is not None and len(json.dumps(body).encode()) > BODY_MAX:
        raise Invalid(f"body is at most {BODY_MAX // 1024} KiB")
    if arguments.get("query"):
        raise Invalid("a change takes no query: its method, its path and its body say all of it")
    found = _rules(profile, call)
    service = service_of(profile, found, arguments)
    call.operation = service
    row = connection_row(profile, call)
    call.integration = where = row["id"]
    shaped(path)
    never(profile, service, path)
    allowed_write(profile, found, where, row["expanded"], service, method, path, body, "", call.catalogue)
    lease = Lease(profile, call, row)

    def once() -> dict[str, Any]:
        # Decided again on what the lease granted: a grant that closed since the row was
        # read sends nothing.
        name, rest, rule, sent = allowed_write(profile, found, where, lease.granted, service, method, path, body,
                                               lease.key, call.catalogue)
        call.operation = f"{service}:{method} {rule.glob}"
        address = _address(profile, rest, lease, path)
        # On record from the moment it may have been sent: a change the vendor never
        # answered may still have been made, and is there with no status.
        record = {"integration": where, "permission": name, "method": method, "glob": rule.glob, "status": None}
        call.wrote.append(record)
        try:
            status, kind, raw, _ = _exchange(profile, method, address, [], lease.token, sent, agent=call.agent)
        except Refused:
            call.wrote.remove(record)  # refused before it left: nothing was sent
            raise
        record["status"] = status
        if not 200 <= status < 300:
            answered(profile, status, kind, raw, _at(call, f"{service} {method} {path}", lease, name), lease.token)
            raise Failed(f"{profile.api} answered {method} {_shown(path)} with HTTP {status}")
        data = _json(kind, raw) if raw.strip() else None
        return {"done": True, "status": status,
                **({"answer": cleaned(profile, rest, data)} if data not in (None, {}, []) else {})}

    return lease.ask(once)


def toolset_for(cat: Catalogue, vendor: str) -> Toolset:
    """The toolset of a vendor whose API the catalogue describes (`vendors.<vendor>.rest`),
    made from that and from what each of the vendor's permissions says it opens
    (`extra.rest`): `api`, `read`, and `write` when a permission holds a write rule. Nothing
    here is the vendor's own. A catalogue that cannot serve it is a `ToolsetError` with one line."""
    entry = cat.vendor(vendor)
    said = entry.api
    if said is None:
        raise ToolsetError(f"BAB_TOOLS names {vendor}, and the catalogue says nothing of its API (vendors.{vendor}.rest)")
    label = entry.label or vendor
    smaller = "ask for fewer with a smaller limit, or name the keys you need in keep"
    profile = Profile(
        vendor=vendor, toolset=vendor, label=label, api=label, noun="connection", lister="api", data=True,
        placeholder="{host}", sample=f"acme{said.hosts[0]}", hosts=said.hosts,
        auth=said.auth, token_field="token", tie_field="", host_field="host", host_of=said.host_of, kept_token=True,
        agent_in_user_agent=said.agent_in_user_agent, never_open=NEVER_OPENED, always_redact=ALWAYS_REDACTED,
        page_token=said.page_token, page_link=said.page_link, error_text=said.error_text,
        service_example=vendor, query_examples="limit, after", narrow=smaller, shorten=smaller,
        not_found="it is not there, or the connection's token cannot see it")
    try:
        found = rules(profile, cat)
    except ToolsetError as exc:
        raise ToolsetError(f"BAB_TOOLS names {vendor}, and the catalogue cannot serve it: {exc}") from None
    if not found:
        raise ToolsetError(f"BAB_TOOLS names {vendor}, and no {label} permission in the catalogue says what it opens "
                           "(extra.rest)")
    writers = tuple(name for name, rests in found.items() if any(rest.writes for rest in rests))
    if writers and not said.write_scope:
        raise ToolsetError(f"BAB_TOOLS names {vendor}, and the catalogue cannot serve it: {writers[0]} holds a write "
                           f"rule and vendors.{vendor}.rest names no write_scope")
    one = len(_services(found)) == 1
    connection = {"type": "string", "description": f"The {label} connection, by the name the room knows it by. Optional "
                                                   f"when you hold one; {vendor}.api lists them."}
    service = {} if one else {"service": {"type": "string", "description": f"The service's short name, as {vendor}.api "
                                                                           "lists it."}}
    needs = [] if one else ["service"]
    path = {"type": "string", "description": f"The path under the service's base, as {vendor}.api lists it; a * there "
                                             "is one name or id."}
    tools = [
        Tool(name="api",
             description=f"What you may call on {label}. With a connection (or when you hold one): the permissions the "
                         "room has granted you there and, for each, the paths it opens, the query parameters a call may "
                         "carry, the paths read inside a window of time, the changes it allows with their method, path "
                         f"and body, and example calls. Read this before {vendor}.read. Nothing is sent to {label}.",
             input_schema={"type": "object", "properties": {"connection": connection}},
             run=_named("api", lambda call: api(profile, call), vendor)),
        Tool(name="read",
             description=f"Read one page from {label}: one GET on a path your permissions on the connection open "
                         f"({vendor}.api lists them, with the query parameters each takes). A list comes back as "
                         "{items, count, next}: pass what next holds in query for the page after. keep names the keys "
                         "to keep from each item, which makes an answer much shorter. Credentials are never in an "
                         "answer.",
             input_schema={"type": "object", "properties": {
                 "connection": connection, **service, "path": path,
                 "query": {"type": "object", "description": f"Query parameters as the {label} API names them; only the "
                                                            f"ones {vendor}.api lists for the path are sent."},
                 "keep": {"type": "array", "items": {"type": "string"},
                          "description": "Dotted keys to keep from each item, e.g. [\"id\", \"profile.name\"]. Left "
                                         "out, each item comes whole."},
             }, "required": [*needs, "path"]},
             run=_named("read", lambda call: read(profile, call), vendor)),
    ]
    if writers:
        tools.append(Tool(
            name="write",
            description=f"Make one change on {label}: a method, a path and a body that one of the changes "
                        f"{vendor}.api lists for you allows, and nothing else. Each change is put on record under your "
                        "name.",
            input_schema={"type": "object", "properties": {
                "connection": connection, **service,
                "method": {"type": "string", "enum": [*WRITE_METHODS, *DESTROY_METHODS]},
                "path": path,
                "body": {"type": "object", "description": f"The body, in the shape {vendor}.api shows for the change. "
                                                          "Left out for a change that takes none."},
            }, "required": [*needs, "method", "path"]},
            run=_named("write", lambda call: write(profile, call), vendor),
            permissions=writers, risk="write", scope=said.write_scope))
    return Toolset(name=vendor, vendor=vendor, scope=said.scope, description=said.about, tools=tuple(tools),
                   needs_connection=True)
