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
window of time (`window`), a path whose answer is text and not JSON (`text`), the form of
JSON an entry's calls ask for when it is not plain JSON (`accept`), and the
changes a permission above the read tier may make (`write`: a method, a path and the one
shape its body may have). A path of such a vendor may hold `{text}`: one segment an agent
fills with free text, which it passes beside the path and which is sent encoded, so it is
one segment whatever it says.

Settled here, each as a sentence:

- the service and the path: a permission the agent holds on the connection opens them;
- the path's shape: plain characters, under the service's base and nowhere else;
- what is never sent, whatever the catalogue says: a call that reads data or hands
  back a credential, an answer in any form but JSON, a query key the profile names;
- for a vendor that is data: a query parameter its entry does not list, a window wider
  than its entry allows, a change no rule of a held permission allows, a body that is not
  the shape the rule says, an answer as text where its entry does not say the path
  answers as text;
- the same question again on the lease, since the lease is what the token is for.

A toolset with code of its own can hold changes too (`Profile.writes`): its entries may
say `write` as an entry of a vendor that is data may, a write shape of the catalogue holds
each to a scope, and `change` is the one function that sends one, for `write` here and
for the Google Cloud and Azure toolsets. A custom change (bab/shapes.py `RestFamily`) has
no rule in the catalogue: its scope names the service, the methods, the paths and the keys
of the body, and it is held the same way, on a service the vendor's permissions name one
address for (`custom_services`). `vet` is what a check of such a request is told that only
the service knows.

A profile can also say how its vendor differs in the wire's own details, each off unless
said: a query key that starts with `$` (`dollar_query`), a next page named by an address
in the answer (`page_next`), hosts named whole for a vendor whose connections still have a
key (`exact_hosts`), paths read in any case (`loose_paths`), keys left out of every answer
by the end of their dotted path (`redact`), and what is never opened looked for in the
whole path of an address (`never_whole`).
"""

from __future__ import annotations

import dataclasses
import datetime
import functools
import importlib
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

from bab import shapes
from bab.catalogue import AUTH_HEADERS, Catalogue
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
from bab.shapes import ALWAYS_REDACTED, NEVER_OPENED, NEVER_WRITTEN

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
# The address an answer names its next page by (`page_next`) is read up to this length.
LINK_MAX = 8192
KEEP_MAX = 40
SCHEMA_DEPTH = 6
# A segment of a path that an agent fills with free text, as a catalogue and a call both
# write it. What it stands for is the call's `text`, at most this many characters.
TEXT = "{text}"
TEXT_MAX = 300
# An answer that is text is read up to this many bytes; what is past them is not read, and
# the answer says so. These content types are text beside every `text/...`.
TEXT_BYTES = MAX_BYTES
TEXT_TYPES = ("application/json", "application/xml", "application/yaml", "application/x-yaml")

# ---- what a toolset that is data alone is held to, whatever its catalogue says -----
# A catalogue is data, and these are not its to change: `NEVER_OPENED` (path segments that
# are never opened), `ALWAYS_REDACTED` (keys whose values are never in an answer) and
# `NEVER_WRITTEN` (keys a body schema may never list). They are bab/shapes.py's, since a
# write shape is held to them when the catalogue is read, and are read from here as before.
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
# The same, for a vendor whose API spells some of its own parameters with a `$` in front
# (`$filter`, `$top`): a profile says so (`dollar_query`).
_DOLLAR_KEY_RE = re.compile(r"^\$?[A-Za-z][A-Za-z0-9_.-]{0,63}$")
# A query parameter of a vendor that is data may end with one name in square brackets, the
# way some APIs spell a page or a filter (`page[size]`, `filter[state]`). A call of such a
# vendor carries only the parameters its entry lists, so this is as wide as a catalogue writes.
_PARAM_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_.-]{0,63}(\[[A-Za-z0-9_.-]{1,63}\])?$")
_REDACT_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,99}$")
_ENTRY_KEYS = {"service", "base", "allow", "deny", "redact", "query", "post", "tools", "examples"}
# What an entry of a vendor that is data may say besides.
_DATA_KEYS = {"params", "defaults", "max", "omit", "window", "text", "write", "accept"}
# The forms of JSON an entry of such a vendor may ask for (`accept`), a closed set: plain
# JSON, which is what a call asks for when its entry says nothing, and JSON:API.
ACCEPTS = ("application/json", "application/vnd.api+json")
_EXAMPLE_KEYS = {"path", "about", "fields", "query"}
_DATA_EXAMPLE_KEYS = {"path", "about", "query", "keep", "text"}
_WINDOW_KEYS = {"path", "from", "to", "default_minutes", "max_minutes", "back_days"}
_WRITE_KEYS = {"method", "path", "about", "body", "segment", "query", "example"}
_WRITE_EXAMPLE_KEYS = {"path", "text", "body"}
_SCHEMA_KEYS = ("type", "properties", "required", "enum", "const", "pattern", "maxLength", "maxItems", "items")
_SCHEMA_TYPES = {"object": {"type", "properties", "required"}, "array": {"type", "items", "maxItems"},
                 "string": {"type", "pattern", "maxLength"}, "integer": {"type"}, "number": {"type"},
                 "boolean": {"type"}}
# The plain kinds a schema may name several of at once, for a value that is one of them:
# a cell of a table is text, a number, true or false, or nothing.
_SCALARS = ("string", "integer", "number", "boolean", "null")
_SCALAR_WORDS = {"string": "text", "integer": "a whole number", "number": "a number", "boolean": "true or false",
                 "null": "null"}
_PROPERTY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]{0,63}$")
# Where `{text}` may stand in a path: once, as a whole segment or the start of one that
# ends with a `:verb`.
_TEXT_PLACE_RE = re.compile(r"(?:^|/)\{text\}(?:$|/|:)")
_TEXT_BAD_RE = re.compile(r"[\x00-\x1f\x7f]")
_WHO_RE = re.compile(r"^[A-Za-z0-9._%+@-]{3,254}$")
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
    # The credential. The token is sent as `Authorization: <auth> <token>`, or for an
    # `auth` that is one of catalogue.py `AUTH_HEADERS` as `<auth>: <token>`, and nowhere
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
    # A vendor whose API is at the same addresses for every room. `fixed_hosts` are its
    # hosts named whole: a base is on one of them exactly, the placeholder is written
    # nowhere, nothing of an address comes from a connection, and a lease is not tied to
    # one (`hosts`, `tie_field` and `host_field` are empty). What such a lease reaches is
    # the vendor's to decide, by who the lease is for: `who_field` is the field of its
    # credential that names that ("": a sentence does not say who).
    fixed_hosts: tuple[str, ...] = ()
    who_field: str = ""
    # A vendor whose API is on hosts named whole and whose connections still have a key:
    # a base is on one of `exact_hosts` exactly, the placeholder stands in its path, its
    # globs and its query values as it does under `hosts`, and a lease is tied to its
    # connection by `tie_field`. `hosts` is then empty. For a vendor that also serves its
    # customers under names of their own on the same domain, where a suffix would let a
    # base sit on one of those.
    exact_hosts: tuple[str, ...] = ()
    # The token is one a room handed over and bab keeps, not one made for the lease: a
    # vendor that does not take it is not asked again with a new lease.
    kept_token: bool = False
    # Each call's User-Agent carries the calling agent's name after `user_agent`, so the
    # vendor's own record of a call says which agent made it.
    agent_in_user_agent: bool = False
    # A toolset that is data alone (`toolset_for`): its entries may say what `_DATA_KEYS`
    # names, and are held to `params`.
    data: bool = False
    # A toolset with code of its own whose entries may hold changes (`write`), as an entry
    # of a vendor that is data may: its own tool sends them through `change`.
    writes: bool = False
    # A change is made on a lease of its own, one that names the permission it is made
    # under and nothing else: for a vendor whose changes run as another identity than its
    # reads, so no read is ever sent with the token a change is.
    change_apart: bool = False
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
    # What is never sent is looked for in the whole path of the address a call would go
    # to, the base's own path included, and not only in the part of it a call names: for a
    # vendor whose base can be written at any depth of one tree of paths.
    never_whole: bool = False
    # Never changed, whatever a catalogue or a request says: what decides who may do what.
    # `never_grant` is matched as `never_open` is (a whole segment, or with a `/` or a `*` a
    # glob over the whole path, in any case), `never_grant_ends` is what a path may not end
    # with (a `:verb`), and `never_grant_services` are the services whose whole purpose is
    # identity. Asked of a change alone, described or custom (`grants`): a read of the same
    # path is the read permissions' to open.
    never_grant: tuple[str, ...] = ()
    never_grant_ends: tuple[str, ...] = ()
    never_grant_services: tuple[str, ...] = ()
    # Paths a custom change may name and its reviewer is told of: each a glob as above, and
    # what a change there does, as the end of a sentence.
    change_flags: tuple[tuple[str, str], ...] = ()
    # Keys whose values are never in an answer, by the key's own name (`ALWAYS_REDACTED`).
    always_redact: tuple[str, ...] = ()
    # Keys whose values are never in an answer whichever entry opened the call, each the
    # end of a dotted key path as an entry's `redact` is (`redacted`), in lower case. For
    # a key that is a plain word everywhere but under one parent: `env.value`.
    redact: tuple[str, ...] = ()
    # A query key may start with `$`, the way the vendor's API spells its own parameters.
    dollar_query: bool = False
    # The vendor reads a path in any case, so a path is opened whatever case it is
    # written in. A `deny` and what is never sent are matched in any case for every vendor.
    loose_paths: bool = False
    # The reads the vendor spells as a POST. One is sent only where the catalogue writes
    # it as a `post` rule, with the body written there.
    post_verbs: tuple[str, ...] = ()
    # An answer: the key that holds the token for the next page ("": there is none), and
    # where the vendor's own sentence is in the body of an error, as a path of keys. A
    # vendor that names the next page in a `Link` header has `page_link`: the query
    # parameters lifted from the header's `rel="next"` address, and nothing else of it.
    page_token: str = ""
    page_link: tuple[str, ...] = ()
    # A vendor that names the next page by an address in the body of an answer has
    # `page_next`: the key that holds it. Only the query parameters of that address are
    # used, and only when it is the call's own address (`next_query`, `paged`).
    page_next: str = ""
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
        if self.fixed_hosts:
            if self.hosts or self.tie_field or self.host_field or self.exact_hosts or not all(
                    _HOST_RE.match(host) and "." in host for host in self.fixed_hosts):
                raise ValueError(f"profile {self.vendor}: fixed_hosts are whole host names, e.g. api.example.com, and "
                                 "such a profile has no hosts, tie_field or host_field")
        elif self.exact_hosts:
            if self.hosts or self.host_field or not self.tie_field or not all(
                    _HOST_RE.match(host) and "." in host for host in self.exact_hosts):
                raise ValueError(f"profile {self.vendor}: exact_hosts are whole host names, e.g. api.example.com, and "
                                 "such a profile has a tie_field and no hosts or host_field")
        elif not self.hosts or not all(_SUFFIX_RE.match(host) for host in self.hosts):
            raise ValueError(f"profile {self.vendor}: hosts must each be a suffix with its leading dot, e.g. .example.com")
        if not _PLACEHOLDER_RE.match(self.placeholder):
            raise ValueError(f"profile {self.vendor}: placeholder must be a name in braces, e.g. {{account}}")
        if not self.auth or not self.token_field or not (self.tie_field or self.host_field or self.fixed_hosts):
            raise ValueError(f"profile {self.vendor}: auth, token_field and tie_field must each be set")
        if bool(self.host_field) != (self.host_of is not None):
            raise ValueError(f"profile {self.vendor}: host_field and host_of are set together")
        lowered = (*self.never_query, self.form_key, self.form_value)
        if any(text != text.lower() for text in lowered) or bool(self.form_key) != bool(self.form_value):
            raise ValueError(f"profile {self.vendor}: never_query, form_key and form_value are written in lower "
                             "case, and form_key and form_value are set together")
        if not all(_REDACT_RE.match(key) and key == key.lower() for key in self.redact):
            raise ValueError(f"profile {self.vendor}: redact lists key names, or the dotted end of a key path, in "
                             "lower case")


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
    as it is written), `schema` (`body` is the shape an agent's body must have) or `custom`
    (a rule made from the scope of a custom change, which has held the call already). `segment`
    is the pattern every `*` of the path must match ("": the path has none). `query` is
    what the change is sent with besides, set by the room: a call carries none of its own.
    `example` is one call the rule allows, as `api` shows it (None: it shows none)."""

    method: str
    glob: str
    about: str
    kind: str
    body: dict | None = None
    segment: str = ""
    query: tuple[tuple[str, str], ...] = ()
    example: dict | None = None


@dataclass(frozen=True)
class Text:
    """A path whose answer is text and not JSON when a call's query asks for that: the
    query parameters that ask, each with the values it may have on the path. A call that
    carries every one of them is read as text; one that gives any of them another value
    is not sent."""

    glob: str
    query: tuple[tuple[str, tuple[str, ...]], ...]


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
    # The changes a permission above the read tier may make there: for a vendor that is
    # data, and for a toolset of its own code that says so (`Profile.writes`).
    writes: tuple[Write, ...] = ()


@dataclass(frozen=True)
class Described(Rest):
    """One API a permission of a vendor that is data opens: `Rest`, and what such an entry
    says besides. Every entry of such a vendor is one of these."""

    params: tuple[str, ...] = ()
    defaults: tuple[tuple[str, str], ...] = ()
    maxima: tuple[tuple[str, int], ...] = ()
    omit: tuple[str, ...] = ()  # lower case
    windows: tuple[Window, ...] = ()
    texts: tuple[Text, ...] = ()
    accept: str = ACCEPTS[0]  # the form of JSON its calls ask for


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
def _compiled(glob: str, placeholder: str, key: str, loose: bool, text: bool = False) -> re.Pattern:
    """A path glob as a pattern. `*` is one path segment with no colon in it, so a call
    a vendor spells `name:verb` is opened only where the glob writes the verb out; `**` is
    anything; the placeholder is the key of the connection the call is for. With `text`
    (a vendor that is data) neither `*` nor `**` takes a brace, so a `{text}` in a call's
    path is opened only by a glob that writes `{text}` in the same place."""
    parts = []
    for part in re.split(rf"(\*\*|\*|{re.escape(placeholder)})", glob):
        if part == "**":
            parts.append("[^{}]+" if text else ".+")
        elif part == "*":
            parts.append("[^/:{}]+" if text else "[^/:]+")
        elif part == placeholder:
            parts.append(re.escape(key))
        else:
            parts.append(re.escape(part))
    return re.compile("".join(parts), re.IGNORECASE if loose else 0)


def _matches(profile: Profile, glob: str, key: str, path: str, loose: bool = False) -> bool:
    return _compiled(glob, profile.placeholder, key, loose, profile.data).fullmatch(path) is not None


def _whole(profile: Profile, path: str, base: str = "") -> str:
    """The path what is never sent is looked for in: the path a call names, or for a
    profile that says so (`never_whole`) the whole path of its address, the base's own
    path before it."""
    if not (profile.never_whole and base):
        return path
    under = urllib.parse.urlsplit(base).path.strip("/")
    return f"{under}/{path}" if under else path


def _never_kind(profile: Profile, path: str, base: str = "") -> str | None:
    """Why a path is never sent, or None: `data`, `credential`, or `closed` for one of the
    profile's `never_open`. `base` is the base of the entry the path is under, for a
    profile that looks in the whole path of an address (`_whole`)."""
    path = _whole(profile, path, base)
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


def _named_by(profile: Profile, words: tuple[str, ...], path: str) -> bool:
    """Whether `path` is one `words` name: each a whole segment, or with a `/` or a `*` in it
    a glob over the whole path, in any case."""
    segments = path.lower().split("/")
    return any(_compiled(word, profile.placeholder, "", True).fullmatch(path) is not None if "/" in word or "*" in word
               else word.lower() in segments for word in words)


def grants(profile: Profile, service: str, path: str, base: str = "") -> bool:
    """Whether a change on `service` at `path` decides who may do what: the service is one
    whose whole purpose is identity, or the path is one the profile names
    (`never_grant`, `never_grant_ends`). No change may name it, described or custom."""
    whole = _whole(profile, path, base)
    return service in profile.never_grant_services \
        or (bool(profile.never_grant_ends) and whole.lower().endswith(tuple(e.lower() for e in profile.never_grant_ends))) \
        or _named_by(profile, profile.never_grant, whole)


def never_granted(profile: Profile, service: str, path: str, base: str = "") -> None:
    """A change that decides who may do what is not sent, whatever is approved."""
    if grants(profile, service, path, base):
        raise Refused(f"{service} {_shown(path)} decides who may do what on {profile.label}, and is never changed "
                      "through the room")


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


def _glob(profile: Profile, glob: str, what: str, sent: bool, base: str = "") -> str:
    # A vendor with fixed hosts has no key to stand in a path, so its globs hold no placeholder.
    bare = glob if profile.fixed_hosts else glob.replace(profile.placeholder, "")
    if profile.data and TEXT in bare:
        if not _text_placed(bare):
            raise _Bad(f"{what} {glob!r} may hold {TEXT} once, as a whole segment or before a :verb")
        bare = bare.replace(TEXT, "")
    if (not _GLOB_RE.match(glob) or "//" in glob or glob.endswith("/") or "***" in glob or "{" in bare or "}" in bare
            or ".." in glob):
        raise _Bad(f"{what} {glob!r} is not a path glob: letters, digits and . _ - : @ /, * for one segment, "
                   + ("** for anything" if profile.fixed_hosts else
                      f"** for anything, {profile.placeholder} for the {profile.noun}")
                   + (f", {TEXT} for a segment of free text" if profile.data else ""))
    if sent and _never_kind(profile, glob, base):
        raise _Bad(f"{what} {glob!r} names a call that is never sent")
    return glob


def _scalar(value: Any) -> str | None:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (str, int, float)):
        return str(value)
    return None


def _key_re(profile: Profile) -> re.Pattern:
    """What a query key is, for a vendor that is not data alone."""
    return _DOLLAR_KEY_RE if profile.dollar_query else _QUERY_KEY_RE


def _hosted(profile: Profile, netloc: str) -> bool:
    """Whether a base's host is a plain name under one of the profile's suffixes: no
    user, no port, and at least one name before the suffix. For a profile with fixed
    hosts, or with hosts named whole, whether it is one of them."""
    if profile.fixed_hosts:
        return netloc in profile.fixed_hosts
    if profile.exact_hosts:
        return netloc in profile.exact_hosts
    return bool(_HOST_RE.match(netloc)) and netloc.endswith(profile.hosts)


def _entry(profile: Profile, raw: Any, tier: str = "read") -> Rest:
    """One entry of a permission's `extra.rest`. `tier` is the permission's: an entry of
    the read tier writes nothing."""
    here = profile.placeholder
    if not isinstance(raw, dict):
        raise _Bad("must be a mapping")
    unknown = sorted(set(map(str, raw)) - _ENTRY_KEYS
                     - (_DATA_KEYS if profile.data else {"write"} if profile.writes else set()))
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
    elif profile.fixed_hosts:
        if not plain or here in base or not _hosted(profile, parts.netloc):
            raise _Bad(f"base must be https on {_or(profile.fixed_hosts)}, with a plain path and no query")
    elif profile.exact_hosts:
        if not plain or not _hosted(profile, parts.netloc):
            raise _Bad(f"base must be https on {_or(profile.exact_hosts)}, with a plain path and no query")
    elif not plain or not _hosted(profile, parts.netloc):
        raise _Bad(f"base must be https on a host ending {_or(profile.hosts)}, with a plain path and no query")
    allow = tuple(_glob(profile, g, "allow", sent=True, base=base) for g in _texts(raw.get("allow"), "allow"))
    if any(_fixed(profile, g) for g in allow):
        raise _Bad(f"allow names a call {profile.api} takes as a POST ({', '.join(profile.post_verbs)}): "
                   "write it as a post rule")
    deny = tuple(_glob(profile, g, "deny", sent=False) for g in _texts(raw.get("deny"), "deny"))
    redact = _texts(raw.get("redact"), "redact")
    if not all(_REDACT_RE.match(key) for key in redact):
        raise _Bad("redact must list key names, or the dotted end of a key path, e.g. metadata.items")
    query = raw.get("query") or {}
    if not isinstance(query, dict) or not all(isinstance(k, str) and _key_re(profile).match(k)
                                              and not (profile.form_key and k.lower() == profile.form_key)
                                              and k.lower() not in profile.never_query and _scalar(v) is not None
                                              for k, v in query.items()):
        raise _Bad("query must be a mapping of query parameters the tool sets itself, each one value")
    if profile.fixed_hosts and any(here in str(v) for v in query.values()):
        raise _Bad(f"query names {here}, and a {profile.noun} of {profile.label} has no key to stand there")
    posts = raw.get("post") or []
    if not isinstance(posts, list) or not all(isinstance(p, dict) and set(p) == {"path", "body"}
                                              and isinstance(p["path"], str) and isinstance(p["body"], dict)
                                              for p in posts):
        raise _Bad("post must be a list of {path, body}: the path glob and the one body it is sent with")
    for rule in posts:
        _glob(profile, rule["path"], "post", sent=True, base=base)
        if not rule["path"].endswith(profile.post_verbs):
            raise _Bad(f"post {rule['path']!r} is not a read {profile.api} spells as a POST "
                       f"({', '.join(profile.post_verbs)})")
    post = tuple((p["path"], json.loads(json.dumps(p["body"]))) for p in posts)
    tools = _texts(raw.get("tools"), "tools")
    if not set(tools) <= set(profile.own_tools):
        raise _Bad(f"tools must name tools of this toolset ({', '.join(profile.own_tools)})")
    more = _data(profile, raw, tier, base) if profile.data else \
        {"writes": _writes(profile, raw, tier, base)} if profile.writes else {}
    globs = (*allow, *(glob for glob, _ in post))
    if not globs and not tools and not more.get("writes"):
        raise _Bad("opens nothing: it needs allow, post or tools" + (" or write" if profile.data or profile.writes else ""))
    if more.get("writes") and not profile.fixed_hosts and here not in base \
            and not all(here in rule.glob for rule in more["writes"]):
        raise _Bad(f"does not hold a change to the {profile.noun} it is for: put {here} in base, or in every write path")
    if globs and not profile.fixed_hosts and here not in base and not any(here in str(v) for v in query.values()) \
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


def _writes(profile: Profile, raw: dict, tier: str, base: str = "") -> tuple[Write, ...]:
    """An entry's `write` rules. A permission of the read tier has none."""
    writes = raw.get("write") or []
    if not isinstance(writes, list):
        raise _Bad("write must be a list of {method, path, about, body}")
    if writes and tier == "read":
        raise _Bad("write is for a permission above the read tier: a read permission changes nothing")
    made = tuple(_write(profile, rule, tier, f"write[{i}]", base) for i, rule in enumerate(writes))
    for i, rule in enumerate(made):
        # A described change is held to what no change may name, as a custom one is.
        if grants(profile, str(raw.get("service") or ""), rule.glob, base):
            raise _Bad(f"write[{i}] {rule.glob!r} decides who may do what on {profile.label}: no change may name it")
    return made


def _data(profile: Profile, raw: dict, tier: str, base: str = "") -> dict:
    """What an entry of a vendor that is data says besides, as `Described`'s own fields."""
    params = _texts(raw.get("params"), "params")
    if not all(_PARAM_RE.match(name) and name.lower() not in profile.never_query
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
    texts = raw.get("text") or []
    if not isinstance(texts, list) or not all(isinstance(t, dict) and set(map(str, t)) == {"path", "query"} for t in texts):
        raise _Bad("text must be a list of {path, query}: a path whose answer is text, and the query parameters that "
                   "ask for it, each with the values it may have there")
    read_texts = []
    for t in texts:
        if t["path"] not in _texts(raw.get("allow"), "allow"):
            raise _Bad(f"text {t['path']!r} must be one of its entry's allow paths, written the same")
        asks = t["query"]
        if not isinstance(asks, dict) or not asks or not all(
                name in params and isinstance(values, list) and values
                and all(isinstance(v, str) and v and len(v) <= SHOWN_MAX for v in values) for name, values in asks.items()):
            raise _Bad(f"text {t['path']!r} query must name params of its entry, each with the list of values that "
                       "ask for text")
        read_texts.append(Text(t["path"], tuple((name, tuple(values)) for name, values in asks.items())))
    writes = _writes(profile, raw, tier, base)
    accept = raw.get("accept", ACCEPTS[0])
    if accept not in ACCEPTS:
        raise _Bad(f"accept must be one of {', '.join(ACCEPTS)}: the form of JSON the entry's calls ask for")
    return {"accept": accept, "params": params, "defaults": tuple((k, _scalar(v)) for k, v in defaults.items()),
            "maxima": tuple(maxima.items()), "omit": tuple(key.lower() for key in omit),
            "windows": tuple(read_windows), "texts": tuple(read_texts), "writes": writes}


def _write(profile: Profile, raw: Any, tier: str, at: str, base: str = "") -> Write:
    """One write rule. A method is one of a closed set, and DELETE only for the destroy tier;
    the path is a glob with no `**`, and every `*` in it is held to `segment`; the body is
    `none`, `{fixed: {...}}` or `{schema: {...}}`. `query` is what the room sends the change
    with, and `example` one call the rule itself allows."""
    if not isinstance(raw, dict) or set(map(str, raw)) - _WRITE_KEYS or not {"method", "path", "about", "body"} <= set(raw):
        raise _Bad(f"{at} must be {{method, path, about, body}}, with segment when the path has a *; it may also "
                   "say query and example")
    method, path, about, body, segment = (raw.get(k) for k in ("method", "path", "about", "body", "segment"))
    query = raw.get("query") or {}
    if not isinstance(query, dict) or not all(isinstance(k, str) and _QUERY_KEY_RE.match(k)
                                              and k.lower() not in profile.never_query and _scalar(v) is not None
                                              and profile.placeholder not in str(v) for k, v in query.items()):
        raise _Bad(f"{at} query must be a mapping of query parameters the change is sent with, each one value")
    sets = tuple((k, _scalar(v)) for k, v in query.items())
    allowed = (*WRITE_METHODS, *(DESTROY_METHODS if tier == "destroy" else ()))
    if method in DESTROY_METHODS and tier != "destroy":
        raise _Bad(f"{at} method {method} is for a permission of the destroy tier, not {tier}")
    if method not in allowed:
        raise _Bad(f"{at} method must be one of {', '.join(allowed)}")
    _glob(profile, path if isinstance(path, str) else "", at, sent=True, base=base)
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
        rule = Write(method, path, about.strip(), "none", None, segment or "", sets)
    elif isinstance(body, dict) and len(body) == 1 and isinstance(body.get("fixed"), dict):
        _unwritten(body["fixed"], f"{at} body.fixed")
        rule = Write(method, path, about.strip(), "fixed", json.loads(json.dumps(body["fixed"])), segment or "", sets)
    elif isinstance(body, dict) and len(body) == 1 and "schema" in body:
        _schema(body["schema"], f"{at} body")
        if not isinstance(body["schema"], dict) or body["schema"].get("type") != "object":
            raise _Bad(f"{at} body schema must be an object at the top")
        rule = Write(method, path, about.strip(), "schema", json.loads(json.dumps(body["schema"])), segment or "", sets)
    else:
        raise _Bad(f"{at} body must be none, {{fixed: {{...}}}} or {{schema: {{...}}}}")
    if raw.get("example") is None:
        return rule
    return dataclasses.replace(rule, example=_write_example(profile, rule, raw["example"], at))


def _write_example(profile: Profile, rule: Write, raw: Any, at: str) -> dict:
    """A write rule's example as `api` shows it: `{path, text, body}`. It is a call its own
    rule allows, so an example an agent copies is never one it is refused."""
    if not isinstance(raw, dict) or set(map(str, raw)) - _WRITE_EXAMPLE_KEYS or not isinstance(raw.get("path"), str):
        raise _Bad(f"{at} example must be {{path, text, body}}, with a path")
    path, text, body = raw["path"], raw.get("text"), raw.get("body")
    hit = _captured(rule.glob, profile.placeholder, profile.sample, profile.loose_paths).fullmatch(path) \
        if _plain(profile, path) else None
    if hit is None or not all(re.fullmatch(rule.segment, part) for part in hit.groups()):
        raise _Bad(f"{at} example {path!r} is not a path its own rule allows")
    if (TEXT in path) != (text is not None) or (text is not None and _free(text) is None):
        raise _Bad(f"{at} example {path!r} must say text when its path holds {TEXT}, and only then")
    if body is not None and not isinstance(body, dict):
        raise _Bad(f"{at} example body must be a mapping")
    why = _body_of(rule, body)[1]
    if why:
        raise _Bad(f"{at} example body does not fit its own rule: {why}")
    return {"path": path, **({"text": text} if text is not None else {}),
            **({"body": json.loads(json.dumps(body))} if body is not None else {})}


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
    if isinstance(kind, list):
        # One of several plain kinds, for a value such as a cell of a table. Text among
        # them is bounded as text is anywhere.
        if len(kind) < 2 or not all(isinstance(k, str) for k in kind) or len(set(kind)) != len(kind) \
                or not set(kind) <= set(_SCALARS):
            raise _Bad(f"{at} schema: a list of types is two or more of {', '.join(_SCALARS)}, each once")
        beside = sorted(set(raw) - ({"type", "pattern", "maxLength"} if "string" in kind else {"type"}))
        if beside:
            raise _Bad(f"{at} schema: {beside[0]} is not for {' or '.join(kind)}")
        if "string" in kind:
            _schema({**raw, "type": "string"}, at, path, depth)
        return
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
    if isinstance(kind, list):
        one_of = f"{at} must be one of: {', '.join(_SCALAR_WORDS[k] for k in kind)}"
        if value is None:
            return None if "null" in kind else one_of
        whys = {k: _fits({**schema, "type": k}, value, at) for k in kind if k != "null"}
        if None in whys.values():
            return None
        # Text that is the wrong text says why; anything else says what the value may be.
        return whys["string"] if isinstance(value, str) and "string" in whys else one_of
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
    if (not isinstance(query, dict) or not all(isinstance(k, str) and _key_re(profile).match(k) for k in query)
            or not isinstance(fields or "", str) or not isinstance(about or "", str)):
        raise _Bad(f"example {raw['path']!r} must have text for about and fields, and a mapping for query")
    if not _well_formed(path) or _never_kind(profile, path, rest.base) \
            or _opened_by(profile, rest, path, profile.sample) is None:
        raise _Bad(f"example {raw['path']!r} is not a path its own entry opens")
    return {**({"about": about} if about else {}), "path": raw["path"],
            "query": {**query, **({"fields": fields} if fields else {})}}


def _data_example(profile: Profile, raw: Any, rest: Rest) -> dict:
    if not isinstance(raw, dict) or set(map(str, raw)) - _DATA_EXAMPLE_KEYS or not isinstance(raw.get("path"), str):
        raise _Bad("examples must each be {path, about, query, keep}, with a path")
    path, query, keep, about = raw["path"], raw.get("query") or {}, raw.get("keep") or [], raw.get("about")
    text = raw.get("text")
    forced = {name.lower() for name, _ in rest.query}
    if (not isinstance(query, dict) or not all(isinstance(k, str) and (k in rest.params or k.lower() in forced)
                                               and _scalar(v) is not None for k, v in query.items())
            or not isinstance(about or "", str)):
        raise _Bad(f"example {path!r} must have text for about, and a query of its entry's params")
    if not isinstance(keep, list) or not all(isinstance(k, str) and _REDACT_RE.match(k) for k in keep):
        raise _Bad(f"example {path!r} keep must list dotted keys, e.g. id, profile.name")
    if not _plain(profile, path) or _never_kind(profile, path) or _opened_by(profile, rest, path, profile.sample) is None:
        raise _Bad(f"example {path!r} is not a path its own entry opens")
    if (TEXT in path) != (text is not None) or (text is not None and _free(text) is None):
        raise _Bad(f"example {path!r} must say text when its path holds {TEXT}, and only then")
    return {**({"about": about} if about else {}), "path": path, **({"text": text} if text is not None else {}),
            **({"query": dict(query)} if query else {}), **({"keep": list(keep)} if keep else {})}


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
    loose = profile.loose_paths
    if _fixed(profile, path):
        return next((("POST", body, glob) for glob, body in rest.post
                     if path.endswith(profile.post_verbs) and _matches(profile, glob, key, path, loose)), None)
    return next((("GET", None, glob) for glob in rest.allow if _matches(profile, glob, key, path, loose)), None)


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


def asked_for(cat: Catalogue | None, openers, write: str = "choice") -> list[str]:
    """What an owner can ask for to hold one of `openers`: each of them that is still
    offered, by its name, then the levels that cover any of them, by their labels, an area
    before the level that covers every read. With no catalogue, the openers as they are.

    `write` is how write access is asked for on the connection the sentence is about
    (`Catalogue.write_of`). Where it is by choice, a whole write permission and a change
    that opens the same thing are both named: either can be asked for. Where it is through
    an assistant, a whole write permission is not offered and is left out, so the sentence
    names the change."""
    openers = list(openers)
    if cat is None:
        return openers

    def offered(name: str) -> bool:
        action = cat.action(name)
        return not getattr(action, "hidden", False) and not (
            action is not None and name in cat.not_offered(action.vendor, write))

    out = dict.fromkeys(name for name in openers if offered(name))
    levels = dict.fromkeys(level for name in openers for level in cat.levels_covering(name))
    for kind in ("area", "all"):
        out.update(dict.fromkeys(shown(cat, [level for level in levels if cat.action(level).level == kind])))
    return list(out) or openers


def _lacking(cat: Catalogue | None, what: str, openers, where: str, write: str = "choice") -> Refused:
    """`what` is opened by permissions the agent does not hold on `where`: the sentence
    names what its owner can ask for (`asked_for`), `write` being how write access is asked
    for on `where`."""
    ways = asked_for(cat, openers, write)
    if len(ways) == 1:
        return Refused(f"{what} is opened by {ways[0]}, which you do not hold on {where}; {ASK}")
    return Refused(f"{what} is opened by {_or(ways)}, and you hold none of them on {where}; {ASK}")


def never(profile: Profile, service: str, path: str, base: str = "") -> None:
    """What is not sent to the vendor at all, whatever the catalogue says. `base` is the
    base of the entry that opens the path, for a profile that looks in the whole path of
    an address (`never_whole`)."""
    kind = _never_kind(profile, path, base)
    if kind == "data":
        raise Refused(f"{service} {_shown(path)} reads data, not configuration; no permission in the room allows it")
    if kind == "credential":
        raise Refused(f"{service} {_shown(path)} hands back a credential; no permission in the room allows it")
    if kind == "closed":
        raise Refused(f"{service} {_shown(path)} is closed on {profile.label} whatever a permission says; "
                      "no permission in the room allows it")


def not_opened(profile: Profile, found: dict[str, tuple[Rest, ...]], where: str, permissions, service: str,
               path: str, key: str, cat: Catalogue | None = None, write: str = "choice") -> ToolError:
    """Why nothing among `permissions` opens `path` on `service`, as the sentence an agent
    reads. `permissions` is what the agent holds with what its levels cover; `cat` is how
    the sentence names what its owner can ask for (`asked_for`), and `write` how write
    access is asked for on `where`. A path is written into a
    sentence, and so into the ledger, only when it is plain characters: one that is not
    is answered as that."""
    lister = f"{profile.toolset}.{profile.lister}"
    # An entry that holds changes alone opens no read: holding it would not open this path.
    openers = [name for name, rests in found.items()
               if any(rest.service == service and (rest.allow or rest.post or rest.tools) for rest in rests)]
    if not openers:
        return Refused(f"no permission in the room opens {_a(profile.label)} service called {service}; "
                       f"{lister} lists the services yours open")
    mine = [name for name in permissions if name in openers]
    if not mine:
        return _lacking(cat, service, openers, where, write)
    try:
        shaped(path, profile, found)
        never(profile, service, path)
        if profile.never_whole:
            # Under each base the service has: a path that is closed is said to be closed,
            # whichever entry it would have been under.
            for base in dict.fromkeys(rest.base for rests in found.values() for rest in rests if rest.service == service):
                never(profile, service, path, base)
    except ToolError as exc:
        return exc
    other = opened(profile, found, [name for name in openers if name not in mine], service, path, key)
    if other is not None:
        return _lacking(cat, f"{service} {_shown(path)}", [other.permission], where, write)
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
             **({"changes": [{"method": w.method, "path": fill(w.glob), "about": w.about, "body": _shape(w),
                              **({"example": w.example} if w.example else {})} for w in rest.writes]}
                if rest.writes else {}),
             **({"examples": [{**example, "path": fill(example["path"])} for example in rest.examples]}
                if rest.examples else {})}
            for rest in rests]


def approved(cat: Catalogue, name: str, scopes: dict[str, list[dict]] | None) -> dict:
    """What a write shape is approved for on a connection, as a toolset's lister shows it:
    each scope in force, in a line, with when it ends; for a custom change, the methods
    and paths too, since its line names only the first of them. Nothing for a permission
    that is not a shape."""
    action = cat.action(name)
    shape = getattr(action, "shape", None)
    if shape is None:
        return {}
    custom = bool(shape.bind.get("custom"))
    return {"approved_for": [{"change": shapes.said(shape, held.get("scope") or {}),
                              "ends": held.get("expires_at") or shapes.NO_END,
                              **({"calls": [{k: entry[k] for k in ("service", "method", "path", "body")}
                                            for entry in shapes.family_of(shape).opens(action.extra, shape,
                                                                                       held.get("scope") or {})]}
                                 if custom else {})}
                             for held in (scopes or {}).get(name) or []]}


# ---- what a call names -------------------------------------------------------------

def _well_formed(path: str) -> bool:
    return bool(_PATH_RE.match(path)) and ".." not in path and "//" not in path and not path.endswith("/") \
        and len(path) <= PATH_MAX


def _text_placed(path: str) -> bool:
    """Whether a path holds `{text}` once, where a segment of free text may stand."""
    return path.count(TEXT) == 1 and _TEXT_PLACE_RE.search(path) is not None


def _plain(profile: Profile, path: str) -> bool:
    """Whether a path is plain characters, a `{text}` of a vendor that is data aside."""
    if profile.data and TEXT in path:
        return _text_placed(path) and _well_formed(path.replace(TEXT, "t"))
    return _well_formed(path)


def shaped(path: str, profile: Profile | None = None, found: dict[str, tuple[Rest, ...]] | None = None) -> None:
    """A path is plain characters, and stays where it is put. With the profile of a vendor
    that is data it may hold `{text}` once, written as that: what it stands for is not in
    the path at all. With what that vendor's permissions open (`found`), a path that is
    not plain is told where free text goes when a path of the vendor's takes any."""
    if profile is not None and profile.data and TEXT in path:
        if not _text_placed(path):
            raise Invalid(f"{TEXT} is written once in a path, as a whole segment or before a :verb, where "
                          f"{profile.toolset}.{profile.lister} shows it; what it stands for goes in text")
        path = path.replace(TEXT, "t")
    if not _well_formed(path):
        free = profile is not None and profile.data and _takes_text(found or {})
        raise Invalid("path is letters, digits and . _ - : @ / and nothing else: no .., no //, no % and no "
                      "query (that goes in query)"
                      + (f". Free text goes in text, with {TEXT} in its place in the path, where "
                         f"{profile.toolset}.{profile.lister} shows it" if free else ""))


def _takes_text(found: dict[str, tuple[Rest, ...]]) -> bool:
    """Whether any path a permission opens or changes holds `{text}`."""
    return any(TEXT in glob for rests in found.values() for rest in rests
               for glob in (*rest.allow, *(rule.glob for rule in getattr(rest, "writes", ()))))


def _free(text: Any) -> str | None:
    """Free text as one segment of an address, or None for text that cannot be one. Every
    character but letters, digits and `-._~` is sent encoded, so nothing in it ends the
    segment, starts a query or stands for another character. Text that is dots alone is
    refused: an address reads `.` and `..` as here and up."""
    if not isinstance(text, str) or not text.strip() or len(text) > TEXT_MAX or _TEXT_BAD_RE.search(text) \
            or not text.strip("."):
        return None
    try:
        return urllib.parse.quote(text, safe="")
    except UnicodeEncodeError:
        return None


def _filled(arguments: dict[str, Any], path: str) -> str:
    """What the `{text}` of a call's path is sent as: the call's `text`, encoded. "" for a
    path with none. The text is in no sentence, no log line and no event."""
    text = arguments.get("text")
    if TEXT not in path:
        if text not in (None, ""):
            raise Invalid(f"text is what the {TEXT} of a path stands for, and this path has none")
        return ""
    sent = _free(text)
    if sent is None:
        raise Invalid(f"text is what the {TEXT} in the path stands for: at most {TEXT_MAX} characters on one line, "
                      "and not dots alone")
    return sent


def _start(arguments: dict[str, Any]) -> int | None:
    """Where in a text an answer starts, None when the call does not say."""
    start = arguments.get("start")
    if start is None:
        return None
    if isinstance(start, bool) or not isinstance(start, int) or start < 0:
        raise Invalid("start is the character a text answer starts from: a whole number, 0 or more")
    return start


def _asked(profile: Profile, arguments: dict[str, Any]) -> list[tuple[str, str]]:
    """The query an agent wrote, as pairs. A list is the parameter repeated."""
    query = arguments.get("query")
    if query is None:
        return []
    if not isinstance(query, dict) or len(query) > QUERY_KEYS_MAX:
        raise Invalid(f"query must be an object: the call's query parameters, as the {profile.api} API names them")
    pairs: list[tuple[str, str]] = []
    for key, value in query.items():
        if not isinstance(key, str) or not (_PARAM_RE if profile.data else _key_re(profile)).match(key):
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

    def __init__(self, profile: Profile, call: Call, row: dict, key: str = "", permissions=None):
        self.profile, self.call, self.row, self.key = profile, call, row, key
        # The permissions the lease names, for a credential made for those alone (a
        # change that runs as an identity of its own); None is everything the agent holds.
        self.permissions = list(permissions) if permissions else None
        self.where = row["id"]
        self.lease: dict = {}
        self.token = ""
        self.who = ""
        self.take()

    def take(self, fresh: bool = False) -> None:
        profile = self.profile
        lease = self.call.lease(self.where, fresh=fresh, permissions=self.permissions) if self.permissions \
            else self.call.lease(self.where, fresh=fresh)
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
        elif not profile.fixed_hosts and str(credential.get(profile.tie_field) or "") != self.key:
            raise Failed(f"the lease on {self.where} is for another {profile.noun} than the room's row names")
        # Who the vendor sees a call as, for a sentence: said only when it is a plain name.
        who = str(credential.get(profile.who_field) or "") if profile.who_field else ""
        self.lease, self.token, self.who = lease, token, who if _WHO_RE.match(who) else ""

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
    it, what the catalogue writes under that permission (`extra`), and who the vendor
    saw the call as when the lease says ("": it does not)."""

    what: str
    where: str
    key: str
    permission: str
    extra: Mapping[str, Any]
    who: str = ""


def _at(call: Call, what: str, lease: Lease, permission: str) -> At:
    action = call.catalogue.action(permission)
    return At(_shown(what), lease.where, lease.key, permission, action.extra if action else {}, lease.who)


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
    `MAX_BYTES`, in `TIMEOUT_SEC` at most. The token is in one header (`_signed`: the
    Authorization header after the profile's scheme, or the vendor's own) and nowhere else; what goes wrong is said by its kind, never with
    the request. `accept` is the form of answer asked for, and `narrow` how a caller makes
    one that was too large smaller (None: the profile's): both are for a toolset whose
    answers are not the vendor's API's (tools_k8s)."""
    return _exchange(profile, method, url, pairs, token, body, accept=accept, narrow=narrow)[:3]


def _signed(profile: Profile, token: str) -> dict[str, str]:
    """The one header the token is sent in: `Authorization` after the profile's scheme, or
    for a vendor that takes its token alone in a header of its own (`AUTH_HEADERS`, a
    closed set) that header."""
    if profile.auth in AUTH_HEADERS:
        return {profile.auth: token}
    return {"Authorization": f"{profile.auth} {token}"}


def _user_agent(profile: Profile, agent: str) -> str:
    """What a call says it is from. An agent's name goes in only as the plain name an
    agent has; anything else is `unnamed`, so a header is never made from odd text."""
    if not profile.agent_in_user_agent:
        return profile.user_agent
    return f"{profile.user_agent} agent/{agent if _AGENT_RE.match(agent or '') else 'unnamed'}"


def _exchange(profile: Profile, method: str, url: str, pairs: list[tuple[str, str]], token: str, body: dict | None, *,
              accept: str = "application/json", narrow: str | None = None,
              agent: str = "", cut: int = 0) -> tuple[int, str, bytes, httpx.Headers]:
    """`_send`, with the answer's headers after its body: `(status, content type, body,
    headers)`. A vendor that names the next page in a header is read through this.
    `agent` is the calling agent, for a profile whose calls name it (`_user_agent`).
    `cut` is for an answer that is text: one longer than `cut` bytes is read that far and
    no further, and handed back one byte longer so its reader knows, where any other
    answer past `MAX_BYTES` is not read at all."""
    wanted = urllib.parse.urlsplit(url)
    started = profile.clock()
    _sending.on = True
    try:
        with httpx.Client(transport=profile.transport(), follow_redirects=False, trust_env=False,
                          timeout=TIMEOUT_SEC) as client:
            request = client.build_request(
                method, url, params=pairs or None, json=body,
                headers={**_signed(profile, token), "Accept": accept, "User-Agent": _user_agent(profile, agent)})
            sent = request.url
            if (sent.scheme, sent.host, sent.port, sent.raw_path.split(b"?", 1)[0]) != (
                    "https", wanted.netloc, None, wanted.path.encode()):
                raise Refused("the call would leave the address its service is served at, so it was not sent")
            response = client.send(request, stream=True)
            try:
                declared = response.headers.get("content-length", "")
                if not cut and declared.isdigit() and int(declared) > MAX_BYTES:
                    raise _TooLarge
                chunks, size = [], 0
                for chunk in response.iter_bytes():
                    size += len(chunk)
                    if not cut and size > MAX_BYTES:
                        raise _TooLarge
                    if profile.clock() - started > TIMEOUT_SEC:
                        raise httpx.ReadTimeout("the answer took too long")
                    chunks.append(chunk)
                    if cut and size > cut:
                        break
                read = b"".join(chunks)
                return (response.status_code, response.headers.get("content-type", ""),
                        read[:cut + 1] if cut else read, response.headers)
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
    """The body as JSON, or None when it is not JSON or does not say it is. A kind that
    ends `+json` says it is (`application/vnd.api+json`)."""
    kind = content_type.split(";")[0].strip().lower()
    if not kind.startswith("application/json") and not (kind.startswith("application/") and kind.endswith("+json")):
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
        if profile.forbidden is None and not profile.kept_token:
            # The token was made for this lease, so what it may do is the vendor's answer
            # to who the lease is for.
            raise Failed(f"{profile.api} refused {at.what} on {at.where}: {message[:SAID_MAX] or 'it did not say why'}. "
                         f"The room allowed the call, so this is what {at.who or 'the lease'} may do at "
                         f"{profile.label}", "denied")
        if profile.forbidden is None:
            raise Failed(f"{profile.api} refused {at.what} on {at.where}: {message[:SAID_MAX] or 'it did not say why'}. "
                         f"The room allowed the call, so this is what the token kept for {at.where} may do at "
                         f"{profile.label}; an admin can tell", "denied")
        raise profile.forbidden(data, message, at)
    if status == 404:
        why = profile.not_found.replace("{who}", at.who or "the lease")
        raise Failed(f"{at.what} was not found on {at.where}: {why}")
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


def veiled(profile: Profile, rest: Rest, data: Any) -> Any:
    """An answer with the values under its entry's `redact` keys and under the profile's
    own (`Profile.redact`) replaced: what an entry forgot to name is still left out."""
    keys = (*rest.redact, *profile.redact)
    return redacted(data, keys) if keys else data


def next_query(profile: Profile, link: Any, url: str, skip: tuple[str, ...] = ()) -> dict[str, str] | None:
    """What names the next page, from the address an answer gives for it: that address's
    query parameters, to be sent on the next call like any an agent writes, or None for an
    address that is not used. The address itself is never called: the next call is built
    from the service's base like any other, so an answer cannot send a token to another
    host or to another path. It is used only when it is https on the call's own host with
    the call's own path (in any case, for a profile whose paths are), and when every
    parameter of it is one a call may carry. `skip` names the parameters the room sets on
    the call itself, in lower case: they are left out, since the next call sets them again."""
    if not isinstance(link, str) or not link or len(link) > LINK_MAX:
        return None
    try:
        there, here = urllib.parse.urlsplit(link), urllib.parse.urlsplit(url)
        asked = urllib.parse.parse_qsl(there.query, keep_blank_values=True, strict_parsing=bool(there.query))
    except ValueError:
        return None

    def said(path: str) -> str:
        return path.lower() if profile.loose_paths else path

    if there.scheme != "https" or there.netloc.lower() != here.netloc.lower() or there.fragment \
            or said(there.path) != said(here.path):
        return None
    out: dict[str, str] = {}
    for name, value in asked:
        if not _key_re(profile).match(name) or name.lower() in profile.never_query or name in out \
                or (profile.form_key and name.lower() == profile.form_key) or len(value) > QUERY_VALUE_MAX:
            return None
        if name.lower() not in skip:
            out[name] = value
    return out if out and len(out) <= QUERY_KEYS_MAX else None


def paged(profile: Profile, data: Any, url: str, skip: tuple[str, ...] = ()) -> Any:
    """An answer whose next page the vendor names by an address (`page_next`), as an agent
    reads it: the address is taken out, and `next` holds the query parameters that ask for
    the page after (`next_query`), first, so an answer cut for length still has them. An
    address that is not the call's own is not used, and the answer says there is more."""
    if not profile.page_next or not isinstance(data, dict) or profile.page_next not in data:
        return data
    rest_of = {key: value for key, value in data.items() if key != profile.page_next}
    link = data[profile.page_next]
    if not link:
        return rest_of
    more = next_query(profile, link, url, skip)
    if more is None:
        return {"more": f"{profile.api} names a next page at another address than this call's, so it is not read; "
                        f"{profile.shorten}", **rest_of}
    return {"next": more, **rest_of}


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
    if getattr(rest, "omit", ()):
        data = omitted(data, rest.omit)
    data = veiled(profile, rest, data)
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


def fitted_text(profile: Profile, kind: str, raw: bytes, at: At, start: int | None) -> str:
    """An answer that is text as an agent reads it: `{text, format, characters}`. `raw` is
    what `_exchange` read with `cut=TEXT_BYTES`. A text too long for one turn is cut to
    what fits, and the answer says where it was cut and how to read on (`start`); a file
    longer than was read says that too. An answer of a kind that is not text is not read."""
    form = kind.split(";")[0].strip().lower()
    if not (form.startswith("text/") or form in TEXT_TYPES):
        raise Failed(f"{at.what} is {form[:60] or 'of no kind it names'}, which is not read as text")
    longer = len(raw) > TEXT_BYTES
    text = raw[:TEXT_BYTES].decode("utf-8", "replace").removeprefix("\ufeff")
    if longer:
        text = text.rstrip("\ufffd")  # a character the cut went through
    total, begin = len(text), start or 0
    unread = f"the file is longer than {TEXT_BYTES // 1024} KiB and only that much of it was read"
    size = max(0, min(total - begin, OUTPUT_CAP))
    while True:
        piece = text[begin:begin + size]
        end = begin + len(piece)
        out: dict[str, Any] = {"text": piece, "format": form, "characters": total, **({"start": begin} if begin else {})}
        if end < total:
            out.update(truncated=True, next_start=end,
                       note=f"the text is cut: this is characters {begin} to {end} of {total}. Call again with start "
                            f"{end} for what follows" + (f"; {unread}" if longer else ""))
        elif begin and begin >= total:
            out["note"] = f"start is at or past the end: the text has {total} characters" + (f"; {unread}" if longer else "")
        elif longer:
            out.update(truncated=True, note=unread)
        said = json.dumps(out, ensure_ascii=False)
        if len(said) <= OUTPUT_CAP or not size:
            return said
        # Quotes and line breaks are longer once written as JSON, so the cut is made in
        # the proportion the answer was too long by, and a little more.
        size = max(0, size * OUTPUT_CAP // len(said) - 16)


def _one(pairs: list[tuple[str, str]], name: str) -> str | None:
    """The one value a query gives `name`, None when it gives none."""
    values = [value for key, value in pairs if key == name]
    if len(values) > 1:
        raise Invalid(f"query.{name} is one value, not a list")
    return values[0] if values else None


def texted(profile: Profile, rest: Rest, path: str, key: str, pairs: list[tuple[str, str]]) -> Text | None:
    """The rule a call is read as text under, or None for one that is read as JSON. On a
    path a rule names, a parameter the rule names has one of the values the rule lists or
    the call is not sent: asking for any other form of answer is not something a
    permission opens. The call is text when it carries every parameter of the rule."""
    for rule in rest.texts:
        if not _matches(profile, rule.glob, key, path):
            continue
        said = 0
        for name, values in rule.query:
            value = _one(pairs, name)
            if value is None:
                continue
            if value not in values:
                raise Refused(f"the query key {name} on this path is {_or(values)}: the answer is read as text, and "
                              "no permission in the room opens another form of it")
            said += 1
        if said == len(rule.query):
            return rule
    return None


def queried(profile: Profile, pairs: list[tuple[str, str]], rest: Rest, service: str, path: str,
            key: str) -> tuple[list[tuple[str, str]], dict[str, str] | None]:
    """The query of a call to a vendor that is data, as it is sent, and the window it was
    held to (None: the path has none). Only what the entry lists passes (`params`); what the
    entry sets (`query`) a call cannot change; a path with a window gets both its times from
    here, and a wider one is refused; a parameter with a `max` is cut to it, and one with a
    default has it when the agent sends none. A call that is read as text (`texted`) is
    sent without the defaults: they pick what a JSON answer holds."""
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
    if texted(profile, rest, path, key, sent) is not None:
        return sent, times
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


def _address(profile: Profile, rest: Rest, lease: Lease, path: str, filled: str = "") -> str:
    """Where a call goes: the entry's base with the connection's key in it, then the path,
    its `{text}` filled with what the call's text is sent as (`_filled`). A host that comes
    from the connection is held to the vendor's hosts once more here, at the last moment
    before a token is sent to it, and so is a base of a vendor whose hosts are fixed."""
    if profile.host_field and profile.host_of(lease.key) is None:
        raise Failed(f"the lease on {lease.where} names a host that is not {_a(profile.label)} host, so nothing is "
                     "sent there; an admin can save the connection again")
    whole = profile.fixed_hosts or profile.exact_hosts
    if whole and urllib.parse.urlsplit(rest.base).netloc not in whole:
        raise Failed(f"the catalogue names a base for {rest.service} that is not on {_a(profile.label)} host, so "
                     "nothing is sent there")
    if (TEXT in path) != bool(filled):
        raise Failed(f"the path's {TEXT} was not filled, so nothing is sent")
    return f"{rest.base.replace(profile.placeholder, lease.key)}/{path.replace(TEXT, filled) if filled else path}"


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
                   **({"example": w.example} if w.example else {}),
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
                    **({"text": [{"path": t.glob, "when": {name: list(values) for name, values in t.query}}
                                 for t in rest.texts]} if rest.texts else {}),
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
    mine = [rest for name in row["expanded"] for rest in found.get(name, ())]
    writes = any(rest.writes for rest in mine)
    free = _takes_text({"": tuple(mine)})
    texts = any(rest.texts for rest in mine)
    scoped = row.get("scopes") or {}

    return {"connection": row["id"], "name": row["name"],
            "permissions": [{"permission": levels[name].label or name, "covers": list(levels[name].covers)}
                            if name in levels else
                            {"permission": name, "opens": _opens_data(profile, found.get(name, ())), **approved(cat, name, scoped)}
                            for name in row["expanded"]],
            **({"waiting_for_approval": row["waiting"]} if row["waiting"] else {}),
            "note": f"pass a path to {profile.toolset}.read with the query parameters listed for it; * in a path is "
                    "one name. keep names the keys to keep from each item"
                    + (f". {TEXT} in a path is written as it is, and what it stands for goes in text: it is sent as "
                       "one segment whatever it says" if free else "")
                    + (". A path listed under text answers as {text, format, characters} when the call's query is one "
                       "listed for it; a text too long for one answer is cut, and start reads on from there"
                       if texts else "")
                    + (f". A change is {profile.toolset}.write with a method, a path and a body one of the writes "
                       "listed allows; each * in its path must match its segment" if writes else "")
                    + (". A permission that lists approved_for allows its changes for those and nothing else"
                       if any(getattr(cat.action(name), "shape", None) for name in row["expanded"]) else "")}


@dataclass(frozen=True)
class _AsText:
    """An answer that was read as text, already as an agent reads it (`fitted_text`)."""

    said: str


def read(profile: Profile, call: Call) -> str:
    """One GET on a path the agent's permissions on the connection open, one page. A path
    its entry says answers as text is read as text when the call's query asks for it."""
    arguments = call.arguments
    path, asked, keys = _path(profile, arguments), _asked(profile, arguments), _keep(arguments)
    found = _rules(profile, call)
    # `text` and `start` are arguments only of a vendor whose rows use them: for any
    # other they are not read, like any argument a tool does not have.
    filled = _filled(arguments, path) if _takes_text(found) else ""
    start = _start(arguments) if any(rest.texts for rests in found.values() for rest in rests) else None
    service = service_of(profile, found, arguments)
    call.operation = service
    row = connection_row(profile, call)
    call.integration = where = row["id"]
    hit = opened(profile, found, row["expanded"], service, path, "")
    if hit is None:
        raise not_opened(profile, found, where, row["expanded"], service, path, "", call.catalogue,
                         row.get("write", "choice"))
    shaped(path, profile, found)
    never(profile, service, path)
    first, _ = queried(profile, asked, hit.rest, service, path, "")
    if start is not None and texted(profile, hit.rest, path, "", first) is None:
        raise Invalid(f"start is for a call that is answered as text; {profile.toolset}.{profile.lister} lists the "
                      "paths that are, and the query that asks for it")
    lease = Lease(profile, call, row)

    def once() -> Any:
        # The lease is what the token is for, and the token could read more than the lease
        # grants. So what is sent is decided on what the lease granted, each time.
        now = opened(profile, found, lease.granted, service, path, lease.key)
        if now is None:
            raise not_opened(profile, found, where, lease.granted, service, path, lease.key, call.catalogue,
                             row.get("write", "choice"))
        call.operation = f"{service}:{now.method} {now.glob}"
        pairs, times = queried(profile, asked, now.rest, service, path, lease.key)
        at = _at(call, f"{service} {path}", lease, now.permission)
        address = _address(profile, now.rest, lease, path, filled)
        if texted(profile, now.rest, path, lease.key, pairs) is not None:
            # Read as text: whatever its kind says it is, and up to the cap and no further.
            status, kind, raw, _ = _exchange(profile, now.method, address, pairs, lease.token, now.body,
                                             accept="*/*", agent=call.agent, cut=TEXT_BYTES)
            if not 200 <= status < 300:
                answered(profile, status, kind, raw[:TEXT_BYTES], at, lease.token)
                raise Failed(f"{profile.api} answered {at.what} with HTTP {status}")
            return _AsText(fitted_text(profile, kind, raw, at, start)), {}, times
        status, kind, raw, headers = _exchange(profile, now.method, address, pairs, lease.token, now.body,
                                               accept=getattr(now.rest, "accept", ACCEPTS[0]), agent=call.agent)
        return cleaned(profile, now.rest, answered(profile, status, kind, raw, at, lease.token)), \
            next_cursor(profile, headers), times

    data, more, times = lease.ask(once)
    if isinstance(data, _AsText):
        return data.said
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
                hit = _captured(rule.glob, profile.placeholder, key, profile.loose_paths).fullmatch(path)
                if hit and (not segments or all(re.fullmatch(rule.segment, part) for part in hit.groups())):
                    out.append((name, rest, rule))
    return out


@functools.lru_cache(maxsize=1024)
def _captured(glob: str, placeholder: str, key: str, loose: bool = False) -> re.Pattern:
    """A write rule's path glob as a pattern that hands back what each `*` stood for. A
    `*` takes no brace, so a `{text}` in a call's path is matched only by the rule's own.
    `loose` is for a vendor that reads a path in any case."""
    parts = []
    for part in re.split(rf"(\*|{re.escape(placeholder)})", glob):
        parts.append("([^/:{}]+)" if part == "*" else re.escape(key) if part == placeholder else re.escape(part))
    return re.compile("".join(parts), re.IGNORECASE if loose else 0)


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
                  method: str, path: str, body: Any, key: str, cat: Catalogue | None = None, *,
                  scopes: dict[str, list[dict]] | None = None, text: Any = None,
                  write: str = "choice") -> tuple[str, Rest, Write, dict | None]:
    """The rule among `permissions` that allows this change, and the body it sends:
    `(permission, entry, rule, body)`. Anything else is the sentence that says why not:
    no rule in the room, a rule the agent does not hold, an id that is not an id, a rule
    with nothing listed for it, a body that is not the shape the rule says, a change
    outside every scope a write shape was approved for (`scoped_write`)."""
    return scoped_write(profile, found, where, permissions, service, method, path, body, key, cat, scopes=scopes,
                        text=text, write=write)[:4]


def scoped_write(profile: Profile, found: dict[str, tuple[Rest, ...]], where: str, permissions, service: str,
                 method: str, path: str, body: Any, key: str, cat: Catalogue | None = None, *,
                 scopes: dict[str, list[dict]] | None = None, text: Any = None,
                 write: str = "choice") -> tuple[str, Rest, Write, dict | None, int | None]:
    """`allowed_write`, and the grant the change is made under: `(permission, entry, rule,
    body, grant)`, the grant None for a permission that is granted whole.

    `write` is how write access is asked for on `where` (`Catalogue.write_of`). It decides
    nothing here but a sentence: where a change is allowed by rules the agent does not
    hold, the refusal names what its owner can ask for, the whole write permission and the
    change on a connection where write is by choice, the change alone on one where it is
    asked for through an assistant (`asked_for`).

    A permission that is a write shape (catalogue.py `Action.shape`) is granted for a
    scope, so a rule of it allows a change only when the change fits one of the agent's
    scoped grants of that shape in force on the connection: `scopes`, by permission, each
    `{grant, scope}` as the ledger has them now (tools.py `Call.scopes`), and `text` what
    the call's `{text}` stands for. Each `*` of the path is a value the scope names, the
    `{text}` lies within one, a bound value of the body is one (bab/shapes.py
    `RestFamily.fits`); a dimension the scope leaves out holds nothing. A shape with no
    scope in force opens nothing, whatever the store says the agent holds. A rule of any
    other permission the agent holds is tried as it always was, so a grant made before
    shapes allows what it allowed.

    A custom change has no rule in the catalogue. Where no rule the agent holds allows the
    call, each custom change it holds is asked whether one of its scopes in force names
    the service, the method and the path and holds the body's keys (`_custom`); the rule
    handed back is made from that scope, and its path is the scope's own."""
    what = f"{method} {_shown(path)}"
    lister = f"{profile.toolset}.{profile.lister}"
    rules_held = writing(profile, found, permissions, service, method, path, key)
    # A custom change the agent holds is tried where no described rule allows the call:
    # `custom` is the call as one of its scopes holds it, `outside_custom` the sentence that
    # says what its scopes are for when none does (both None: it holds no custom change).
    custom, outside_custom = _custom(profile, found, where, permissions, service, method, path, body, cat, scopes)
    if not rules_held:
        if custom is not None:
            return custom
        if outside_custom is not None:
            raise outside_custom
        if writing(profile, found, permissions, service, method, path, key, segments=False):
            rule = writing(profile, found, permissions, service, method, path, key, segments=False)[0][2]
            raise Invalid(f"{method} {rule.glob} takes an id for each *: one that matches {rule.segment}. Look the id "
                          f"up with {profile.toolset}.read first")
        others = writing(profile, found, [name for name in found if name not in permissions], service, method, path,
                         key, segments=False)
        if others:
            raise _lacking(cat, f"{service} {what}", list(dict.fromkeys(name for name, _, _ in others)), where, write)
        raise Refused(f"no permission in the room allows {what} on {service}; {lister} lists the changes yours allow")
    why = ""
    outside: list[tuple[Any, list[dict]]] = []  # the shapes whose rule takes the body and whose scopes do not hold the change
    for name, rest, rule in rules_held:
        if rule.kind == "schema" and _takes_nothing(rule.body):
            continue
        sent, unfit = _body_of(rule, body)
        if unfit is not None:
            why = unfit
            continue
        action = cat.action(name) if cat is not None else None
        if action is None or action.shape is None:
            return name, rest, rule, sent, None
        stars = _captured(rule.glob, profile.placeholder, key, profile.loose_paths).fullmatch(path).groups()
        live = list((scopes or {}).get(name) or [])
        family = shapes.family_of(action.shape)
        held = next((row for row in live if family.fits(action.shape, row.get("scope"), rule=f"{rule.method} {rule.glob}",
                                                        stars=stars, text=text, body=sent)), None)
        if held is not None:
            return name, rest, rule, sent, held.get("grant")
        unread = family.unread(action.shape, [row.get("scope") for row in live], rule=f"{rule.method} {rule.glob}", text=text)
        if unread:
            raise Invalid(f"{action.label or action.name} on {where} {unread}; {lister} lists what is approved")
        outside.append((action, live))
    if custom is not None:
        return custom
    if outside:
        action, live = outside[0]
        label = action.label or action.name
        if not live:
            raise Refused(f"{label} is held on {where} with no approved scope in force, so it opens nothing; {ASK}")
        may = shapes.may(action.shape, [row.get("scope") or {} for row in live])
        raise Refused(f"{service} {what} is outside what was approved on {where}: this agent may {may} only; its owner "
                      "can ask for more")
    if not why:
        name, _, rule = rules_held[0]
        raise Refused(f"{method} {rule.glob} is carried by {name} with nothing listed for it in this room, so it "
                      "opens nothing; an admin lists what it may set in the room's catalogue")
    raise Invalid(f"the body does not fit {method} {rules_held[0][2].glob}: {why}; {lister} shows the body it takes")


def custom_services(profile: Profile, found: dict[str, tuple[Rest, ...]]) -> dict[str, Rest]:
    """The services a custom change may be on, each as the entry its calls are sent by: a
    service the vendor's permissions name one base for, and for a vendor whose connections
    have a key, a base that holds it, so a change is held to the connection it was
    approved on. The entry's `query` is what every entry of the service sets alike (an
    Azure service's `api-version`): a change is sent with it and with nothing else."""
    seen: dict[str, list[Rest]] = {}
    for rests in found.values():
        for rest in rests:
            seen.setdefault(rest.service, []).append(rest)
    out: dict[str, Rest] = {}
    for service, rests in seen.items():
        base = rests[0].base
        if any(rest.base != base for rest in rests) or service in profile.never_grant_services \
                or not (profile.fixed_hosts or profile.host_field or profile.placeholder in base):
            continue
        common = tuple(pair for pair in rests[0].query if all(pair in rest.query for rest in rests))
        out[service] = Rest(service=service, base=base, query=common)
    return out


def custom_shapes(cat: Catalogue | None, vendor: str, names=None) -> list:
    """The vendor's custom changes in the catalogue, or the ones among `names`."""
    found = [a for a in (cat.shapes_for(vendor) if cat is not None else ())
             if a.shape.family == "rest" and a.shape.bind.get("custom")]
    return found if names is None else [a for a in found if a.name in set(names)]


def _custom(profile: Profile, found: dict[str, tuple[Rest, ...]], where: str, permissions, service: str, method: str,
            path: str, body: Any, cat: Catalogue | None,
            scopes: dict[str, list[dict]] | None) -> tuple[tuple[str, Rest, Write, dict | None, int | None] | None,
                                                         ToolError | None]:
    """A call as a custom change the agent holds allows it, or why none does:
    `(allowed, refusal)`, both None when it holds no custom change. `allowed` is
    `(permission, entry, rule, body, grant)` as `scoped_write` hands a change back: the
    entry is the service's own address, the rule's path the scope's path that names the
    call's. A path with a segment that is never opened, and a body that sets a key that
    is never written, are refused whatever a scope names."""
    held = custom_shapes(cat, profile.vendor, permissions)
    if not held:
        return None, None
    family = shapes.FAMILIES["rest"]
    entry = custom_services(profile, found).get(service)
    for action in held:
        for row in (scopes or {}).get(action.name) or []:
            glob = family.custom_fits(action.shape, row.get("scope"), service=service, method=method, path=path,
                                      body=body, loose=profile.loose_paths) if entry is not None else None
            if not glob:
                continue
            closed = shapes.never_opened(path)
            if closed:
                raise Refused(f"{service} {method} {_shown(path)} names {closed}, which is never opened; no change in "
                              "the room allows it")
            try:
                _unwritten(body, "body")
            except _Bad as exc:
                raise Refused(f"{exc}; no change in the room sends it") from None
            return (action.name, entry, Write(method, glob, "custom change", "custom"), body, row.get("grant")), None
    action = held[0]
    live = list((scopes or {}).get(action.name) or [])
    if not live:
        return None, Refused(f"{action.label or action.name} is held on {where} with no approved scope in force, so it "
                             f"opens nothing; {ASK}")
    may = shapes.may(action.shape, [row.get("scope") or {} for row in live])
    return None, Refused(f"{service} {method} {_shown(path)} is outside what was approved on {where}: this agent may "
                         f"{may} only; its owner can ask for more")


def write(profile: Profile, call: Call) -> dict[str, Any]:
    """One change on a path, with a method and a body one of the agent's write rules on the
    connection allows. It is decided on the row and then on the lease, like a read; what is
    sent is put on record (`call.wrote`) with its method, the rule's own path and the
    vendor's status, and never its body or the text of a `{text}` segment. The one query
    it is sent with is the rule's own. A change under a write shape is held to the scoped
    grants in force (`scoped_write`), read from the ledger for the row and read again when
    it is decided on the lease, whether that lease was just made or is one used again: a
    grant that was revoked or ran out since the last call allows nothing on this one. Its
    record names the grant."""
    arguments = call.arguments
    method, body = changed(profile, arguments)
    path = _path(profile, arguments)
    found = _rules(profile, call)
    filled = _filled(arguments, path) if _takes_text(found) else ""
    service = service_of(profile, found, arguments)
    call.operation = service
    row = connection_row(profile, call)
    return change(profile, call, found, row, "", service, method, path, body,
                  text=arguments.get("text") if TEXT in path else None, filled=filled)


def changed(profile: Profile, arguments: dict[str, Any]) -> tuple[str, dict | None]:
    """The method and the body a change names: `(method, body)`, or the sentence that says
    what a change is. A change carries no query of its own."""
    method = arguments.get("method")
    if not isinstance(method, str) or method.strip().upper() not in (*WRITE_METHODS, *DESTROY_METHODS):
        raise Invalid(f"method is one of {', '.join((*WRITE_METHODS, *DESTROY_METHODS))}; "
                      f"{profile.toolset}.{profile.lister} lists the changes you may make")
    body = arguments.get("body")
    if body is not None and not isinstance(body, dict):
        raise Invalid("body must be an object, or left out for a change that takes none")
    if body is not None and len(json.dumps(body).encode()) > BODY_MAX:
        raise Invalid(f"body is at most {BODY_MAX // 1024} KiB")
    if arguments.get("query"):
        raise Invalid("a change takes no query: its method, its path and its body say all of it")
    return method.strip().upper(), body


def change(profile: Profile, call: Call, found: dict[str, tuple[Rest, ...]], row: dict, key: str, service: str,
           method: str, path: str, body: dict | None, *, text: Any = None, filled: str = "") -> dict[str, Any]:
    """One change, sent: what `write` does once a call's arguments are read, and what a
    toolset with code of its own sends its changes through. `row` is the connection the
    call is for and `key` what names it at the vendor ("" where the lease says). It is
    decided on the row and then on the lease, and what is never sent is refused before
    either: what the profile never opens, and what decides who may do what (`never_granted`). The lease is the agent's on everything it holds there, or for a profile that
    says so (`change_apart`) on the one permission the change is made under, so the token
    a change is sent with is one made for a change. A change is sent with the query its
    rule sets, and for a toolset of its own code or a custom change with the query its
    entry sets too, and with nothing a call wrote."""
    call.integration = where = row["id"]
    shaped(path, profile, found)
    never_granted(profile, service, path)  # said first: it is the more telling of the two walls
    never(profile, service, path)
    write = row.get("write", "choice")  # how write is asked for on this row: what a refusal names
    under, entry, _, _ = allowed_write(profile, found, where, row["expanded"], service, method, path, body, key,
                                       call.catalogue, scopes=row.get("scopes"), text=text, write=write)
    never(profile, service, path, entry.base)
    never_granted(profile, service, path, entry.base)
    lease = Lease(profile, call, row, key, permissions=[under] if profile.change_apart else None)

    def once() -> dict[str, Any]:
        # Decided again on what the lease granted: a grant that closed since the row was
        # read sends nothing.
        # The scopes are the ledger's as they are now, not the lease's as it was made.
        name, rest, rule, sent, grant = scoped_write(profile, found, where, lease.granted, service, method, path, body,
                                                     lease.key, call.catalogue, scopes=call.scopes(where), text=text,
                                                     write=write)
        never(profile, service, path, rest.base)
        call.operation = f"{service}:{method} {rule.glob}"
        address = _address(profile, rest, lease, path, filled)
        own = [(k, v.replace(profile.placeholder, lease.key)) for k, v in rest.query] \
            if rule.kind == "custom" or not profile.data else []
        # On record from the moment it may have been sent: a change the vendor never
        # answered may still have been made, and is there with no status.
        record = {"integration": where, "permission": name, "method": method, "glob": rule.glob, "status": None,
                  **({"grant": grant} if grant is not None else {})}
        call.wrote.append(record)
        try:
            status, kind, raw, _ = _exchange(profile, method, address, [*own, *rule.query], lease.token, sent,
                                             accept=getattr(rest, "accept", ACCEPTS[0]), agent=call.agent)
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


# ---- the real values of a write shape's dimension ------------------------------------

# One listing answers at most this many values; past them it says it was cut.
SCOPE_VALUES_MAX = 50
LABEL_MAX = 200


def _label(value: Any) -> str:
    """A value's label as it is kept and shown: one line of plain text, cut short."""
    return " ".join(_TEXT_BAD_RE.sub(" ", str(value or "")).split())[:LABEL_MAX]


def _kept(item: Any, keep: dict[str, str]) -> bool:
    return isinstance(item, dict) and all(shapes._scalar(shapes._dig(item, key)) == want for key, want in keep.items())


def scope_values(cat: Catalogue, vendor: str, where: str, agent: str, credential: dict, listing: dict, *,
                 value: str | None = None, search: str = "", within: str = "") -> Any:
    """The real values of a `listed` dimension of a write shape, read as its `list` says
    (bab/shapes.py `RestFamily`) with `credential`: what the connection's minter made for
    `agent` with the list's `through` permission, so the values are the ones that access
    reaches. With `value`: that one value's label when it is there ("" when it has none),
    None when it is not. Without: `(values, truncated)`, each value `{value, label}`, at
    most `SCOPE_VALUES_MAX`. `search` narrows a listing as the list says, and `within` is
    the value of the dimension this one is under.

    It is one GET on a path the `through` permission opens, sent the way a read is: the
    same hosts, the same query the room sets, the same keys left out of the answer. What
    cannot be read is a `shapes.ListError` with the sentence. The credential is in one
    header of that request and in nothing this returns or raises."""
    one = value is not None
    said = listing["one"] if one else listing
    through, service, path = listing["through"], listing["service"], said["path"]
    try:
        profile = profile_for(cat, vendor)
        found = rules(profile, cat)
    except ToolsetError as exc:
        raise shapes.ListError(f"the catalogue cannot read {vendor} values: {exc}") from None
    if "{within}" in path:
        if not shapes.SEGMENT.match(within or ""):
            raise shapes.ListError("these are listed inside one value of the dimension they are under: name it as within")
        path = path.replace("{within}", within)
    if one:
        if not shapes.SEGMENT.match(value):
            return None
        path = path.replace("*", value)
    call = Call(agent=agent, arguments={}, catalogue=cat, held=lambda _vendor: [],
                lease=lambda *_a, **_k: {"credential": credential, "granted": [through]})
    # What names the connection at a vendor whose connections have a key (a project, a
    # subscription): the credential was made for this connection, and says which that is.
    key = str(credential.get(profile.tie_field) or "") if profile.tie_field else ""
    try:
        shaped(path, profile, found)
        never(profile, service, path)
        lease = Lease(profile, call, {"id": where}, key)
        hit = opened(profile, found, [through], service, path, lease.key)
        if hit is None:
            raise Failed(f"{through} does not open {service} {_shown(said['path'])}")
        never(profile, service, path, hit.rest.base)
        pairs = dict(said["query"])
        if search and not one:
            pairs.update({key: text.replace("{search}", search) for key, text in listing["search"].items()})
        sent = settled(profile, list(pairs.items()), hit.rest, service, lease.key)
        status, kind, raw, headers = _exchange(profile, "GET", _address(profile, hit.rest, lease, path), sent,
                                               lease.token, None, accept=getattr(hit.rest, "accept", ACCEPTS[0]),
                                               agent=agent)
        if one and status == 404:
            return None
        at = _at(call, f"{service} {said['path']}", lease, through)
        data = cleaned(profile, hit.rest, answered(profile, status, kind, raw, at, lease.token))
    except ToolError as exc:
        raise shapes.ListError(str(exc)) from None
    if one:
        if not _kept(data, said["keep"]) or shapes._scalar(shapes._dig(data, listing["value"])) != value:
            return None
        return _label(shapes._dig(data, listing["label"])) if listing["label"] else ""
    rows = shapes._dig(data, listing["items"]) if listing["items"] else data
    if not isinstance(rows, list):
        raise shapes.ListError(f"{profile.api} answered {service} {_shown(path)} with no list of values")
    values: dict[str, dict] = {}
    for item in rows:
        named = shapes._scalar(shapes._dig(item, listing["value"])) if _kept(item, listing["keep"]) else None
        if named and shapes.SEGMENT.match(named) and named not in values:
            values[named] = {"value": named,
                             "label": _label(shapes._dig(item, listing["label"])) if listing["label"] else ""}
    more = bool(profile.page_token and isinstance(data, dict) and data.get(profile.page_token)) \
        or bool(profile.page_next and isinstance(data, dict) and data.get(profile.page_next)) \
        or bool(next_cursor(profile, headers)) or len(values) > SCOPE_VALUES_MAX
    return list(values.values())[:SCOPE_VALUES_MAX], more


# The vendors whose toolset has code of its own and a profile this module's write shapes are
# held through: the module, and the name of its profile there.
OWN_PROFILES = {"gcp": ("bab.service.tools_gcp", "GCP"), "azure": ("bab.service.tools_azure", "AZURE")}


def vet(checked: shapes.Checked, action: Any, *, cat: Catalogue, connection: str, spec: dict, held: list,
        minter: Any, settings: Any) -> None:
    """What the service adds to a checked request of the REST family (`app.check_scoped`).

    A custom change is read whole (`_vet_custom`): its service is one a custom change can
    be on, it names a method and a path, and each path and each key of the body is one
    the vendor's own tool would send. What is not is a problem in a sentence; the request
    is otherwise filed as it is, with the flag every custom request carries.

    A connection whose minter says it cannot make a change as it is saved
    (`cannot_change(spec)`: a sentence, or None) is flagged for the reviewer, and the
    request may still be filed: the approval is good from the day the connection can.
    Where the minter cannot tell, nothing is said."""
    doc = checked.scope
    if doc is None:
        return
    flags = len(checked.flags)
    if action.shape.bind.get("custom"):
        _vet_custom(checked, action, cat, connection, spec)
    cannot = getattr(minter, "cannot_change", None)
    why = cannot(spec) if cannot is not None else None
    if why and not checked.problems:
        checked.flags.append({"dimension": None, "sentence": why})
    if action.shape.bind.get("custom") or len(checked.flags) != flags:
        shapes.settle(checked, action)


_NAME_EACH = re.compile(r"^name each \w+ the agent needs, at most \d+$")


def _vet_custom(checked: shapes.Checked, action: Any, cat: Catalogue, connection: str, spec: dict) -> None:
    family = shapes.FAMILIES["rest"]
    doc = checked.scope
    where = doc["where"]

    def problem(dimension: str | None, sentence: str) -> None:
        checked.problems.append({"dimension": dimension, "sentence": sentence})

    try:
        profile = profile_for(cat, action.vendor)
        found = rules(profile, cat)
    except ToolsetError as exc:
        problem(None, f"the catalogue cannot serve a custom change on {action.vendor}: {exc}")
        return
    # A service, a method and a path left out are not a wider request: there is no change
    # to read. What the check said of them as guidance is said here as what stops it.
    needed = ("service", "method", "path")
    checked.flags = [f for f in checked.flags
                     if not (f.get("dimension") in needed and str(f.get("sentence")).startswith("no "))]
    checked.suggestions = [s for s in checked.suggestions
                           if not (s.get("dimension") in needed and _NAME_EACH.match(str(s.get("sentence"))))]
    services = custom_services(profile, found)
    named = list(where.get("service") or [])
    if not named and len(services) == 1:
        named = where["service"] = [next(iter(services))]  # the vendor has one: it is the one meant
    entry = services.get(named[0]) if len(named) == 1 else None
    closed = len(named) == 1 and named[0] in profile.never_grant_services
    if not named:
        problem("service", f"a custom change names the service it is on: one of {', '.join(services)}")
    elif len(named) > 1:
        problem("service", "a custom change is on one service: file one request for each")
    elif closed:
        problem("service", f"{named[0]} decides who may do what on {profile.label}, and is never changed through the room")
    elif entry is None and any(rest.service == named[0] for rests in found.values() for rest in rests):
        problem("service", f"{named[0]} cannot take a custom change: it is read at more than one address, or at one "
                           f"that is not held to this {profile.noun}")
    elif entry is None:
        problem("service", f"{named[0]} is not a service of {profile.label} the room knows: a custom change is on one "
                           f"of {', '.join(services)}")
    methods, paths = list(where.get("method") or []), list(where.get("path") or [])
    if not methods:
        problem("method", f"a custom change names the methods it is for: {', '.join(family.METHODS)}")
    if not paths:
        problem("path", "a custom change names the paths it is for, each under its service's address, as in "
                        f"{action.shape.dimension('path').example}")
    for path in paths:
        shown = _shown(path)
        why = family.custom_problem(path)
        kind = _never_kind(profile, path, entry.base if entry is not None else "") if why is None else None
        if not closed and (why is None or why.startswith("names ")) \
                and grants(profile, "", path, entry.base if entry is not None else ""):
            problem("path", f"path {shown} decides who may do what on {profile.label}, and is never changed through the room")
        elif why:
            problem("path", f"path {shown} {why}")
        elif kind:
            problem("path", f"path {shown} "
                            + {"data": "reads what a service holds", "credential": "hands back a credential"}.get(
                                kind, f"is closed on {profile.label}")
                            + f": the {profile.toolset} tools never send it, and no change may name it")
        else:
            # What may be asked for and a reviewer should know of: said, never refused.
            said = next((what for glob, what in profile.change_flags if _named_by(profile, (glob,), path)), None)
            if said:
                checked.flags.append({"dimension": None, "sentence": f"path {shown} {said}"})
    for key in where.get("body_key") or []:
        why = family.key_problem(key)
        if why:
            problem("body_key", f"body_key {_shown(key)} {why}")
    if entry is not None:
        # Where the change would go, for the reviewer to read: the service's own address,
        # with the connection's key in it where the row says one.
        key = child_key(spec)
        doc["on"] = {"connection": connection, "service": entry.service,
                     "base": entry.base.replace(profile.placeholder, key) if key else entry.base}
        # A described change that covers what is asked is the one to ask for.
        for other in cat.shapes_for(action.vendor):
            if other.shape.family != "rest" or other.shape.bind.get("custom"):
                continue
            covered = [f"{method} {path}" for raw, rule in family.rules(other.extra) if raw.get("service") == entry.service
                       for method in methods if method == rule.get("method")
                       for path in paths if family.custom_problem(path) is None
                       and family.custom_match(str(rule.get("path") or ""), path, profile.loose_paths)]
            if covered:
                checked.suggestions.append({"dimension": None, "sentence": (
                    f"{other.label or other.name} ({other.name}) is a described change that covers "
                    f"{', '.join(dict.fromkeys(covered))}: ask for that when it fits, and for a custom change only when "
                    "it does not")})


def child_key(spec: dict) -> str:
    """What names a cloud connection at its vendor: the project or the subscription its row is for."""
    return str((spec or {}).get("project") or (spec or {}).get("subscription") or "")


def profile_for(cat: Catalogue, vendor: str) -> Profile:
    """The profile a vendor's write shapes are held through, and what reads the real values
    of a write shape's dimension (`scope_values`): for a vendor whose toolset has code of
    its own, that toolset's (`OWN_PROFILES`); for one whose API the catalogue describes
    (`vendors.<vendor>.rest`), the one `toolset_for` reads the vendor through. The same
    catalogue and vendor make an equal profile."""
    if vendor in OWN_PROFILES:
        module, name = OWN_PROFILES[vendor]
        return getattr(importlib.import_module(module), name)
    entry = cat.vendor(vendor)
    said = entry.api
    if said is None:
        raise ToolsetError(f"BAB_TOOLS names {vendor}, and the catalogue says nothing of its API (vendors.{vendor}.rest)")
    label = entry.label or vendor
    smaller = said.smaller or "ask for fewer with a smaller limit, or name the keys you need in keep"
    # Where the token is from. Kept: the one token a room handed over, on the connection's
    # own host, or on the vendor's hosts named whole when its API is at the same addresses
    # for every room. Leased: the vendor's hosts, named whole, and a token its minter makes
    # for each lease, so one the vendor no longer takes is asked for again.
    kept = {"kept_token": True, "not_found": "it is not there, or the connection's token cannot see it"}
    token = ({"sample": "", "hosts": (), "fixed_hosts": said.hosts, "who_field": said.who,
              "not_found": "it is not there, or {who} may not see it"} if said.leased else
             {"sample": "", "hosts": (), "fixed_hosts": said.hosts, **kept} if said.fixed else
             {"sample": f"acme{said.hosts[0]}", "hosts": said.hosts, "host_field": "host", "host_of": said.host_of,
              **kept})
    return Profile(
        vendor=vendor, toolset=vendor, label=label, api=label, noun="connection", lister="api", data=True,
        placeholder="{host}", auth=said.auth, token_field="token", tie_field="",
        agent_in_user_agent=said.agent_in_user_agent, never_open=NEVER_OPENED, always_redact=ALWAYS_REDACTED,
        never_grant=shapes.NEVER_GRANTED.get(vendor, ()), change_flags=shapes.CHANGE_FLAGS.get(vendor, ()),
        page_token=said.page_token, page_link=said.page_link, error_text=said.error_text,
        service_example=vendor, query_examples="limit, after", narrow=smaller, shorten=smaller, **token)


def toolset_for(cat: Catalogue, vendor: str) -> Toolset:
    """The toolset of a vendor whose API the catalogue describes (`vendors.<vendor>.rest`),
    made from that and from what each of the vendor's permissions says it opens
    (`extra.rest`): `api`, `read`, and `write` when a permission holds a write rule. Nothing
    here is the vendor's own. A catalogue that cannot serve it is a `ToolsetError` with one line."""
    profile = profile_for(cat, vendor)
    said = cat.vendor(vendor).api
    label = cat.vendor(vendor).label or vendor
    try:
        found = rules(profile, cat)
    except ToolsetError as exc:
        raise ToolsetError(f"BAB_TOOLS names {vendor}, and the catalogue cannot serve it: {exc}") from None
    if not found:
        raise ToolsetError(f"BAB_TOOLS names {vendor}, and no {label} permission in the catalogue says what it opens "
                           "(extra.rest)")
    writers = (*(name for name, rests in found.items() if any(rest.writes for rest in rests)),
               *(a.name for a in custom_shapes(cat, vendor)))
    if writers and not said.write_scope:
        raise ToolsetError(f"BAB_TOOLS names {vendor}, and the catalogue cannot serve it: {writers[0]} holds a write "
                           f"rule and vendors.{vendor}.rest names no write_scope")
    one = len(_services(found)) == 1
    connection = {"type": "string", "description": f"The {label} connection, by the name the room knows it by. Optional "
                                                   f"when you hold one; {vendor}.api lists them."}
    service = {} if one else {"service": {"type": "string", "description": f"The service's short name, as {vendor}.api "
                                                                           "lists it."}}
    needs = [] if one else ["service"]
    every = [rest for rests in found.values() for rest in rests]
    # What only some vendors' entries say is in a tool's description and arguments only
    # for a vendor that says it.
    free = _takes_text(found)
    texts = any(rest.texts for rest in every)
    path = {"type": "string", "description": f"The path under the service's base, as {vendor}.api lists it; a * there "
                                             "is one name or id."
                                             + (f" A {TEXT} there is written as it is." if free else "")}
    text = {"text": {"type": "string", "description": f"What the {TEXT} in the path stands for, as plain text: it is "
                                                      "sent as one segment of the address whatever it says. Left out "
                                                      f"for a path with no {TEXT}."}} if free else {}
    start = {"start": {"type": "integer", "description": "For an answer that is text: the character to start from, "
                                                         "when an earlier answer was cut. Its next_start is the "
                                                         "number."}} if texts else {}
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
                         "answer."
                         + (f" An answer that holds {said.page_token} has a page after it: pass it in query the way "
                            f"{vendor}.api shows." if said.page_token else "")
                         + (f" A path {vendor}.api lists under text answers as {{text, format, characters}} when the "
                            "query is one listed for it: a text too long for one answer is cut, and start reads on "
                            "from where it was cut." if texts else ""),
             input_schema={"type": "object", "properties": {
                 "connection": connection, **service, "path": path, **text,
                 "query": {"type": "object", "description": f"Query parameters as the {label} API names them; only the "
                                                            f"ones {vendor}.api lists for the path are sent."},
                 "keep": {"type": "array", "items": {"type": "string"},
                          "description": "Dotted keys to keep from each item, e.g. [\"id\", \"profile.name\"]. Left "
                                         "out, each item comes whole."},
                 **start,
             }, "required": [*needs, "path"]},
             run=_named("read", lambda call: read(profile, call), vendor)),
    ]
    if writers:
        tools.append(Tool(
            name="write",
            description=f"Make one change on {label}: a method, a path and a body that one of the changes "
                        f"{vendor}.api lists for you allows, or that a custom change approved for you names, and "
                        "nothing else. Each change is put on record under your name.",
            input_schema={"type": "object", "properties": {
                "connection": connection, **service,
                "method": {"type": "string", "enum": [*WRITE_METHODS, *DESTROY_METHODS]},
                "path": path, **text,
                "body": {"type": "object", "description": f"The body, in the shape {vendor}.api shows for the change. "
                                                          "Left out for a change that takes none."},
            }, "required": [*needs, "method", "path"]},
            run=_named("write", lambda call: write(profile, call), vendor),
            permissions=writers, risk="write", scope=said.write_scope))
    return Toolset(name=vendor, vendor=vendor, scope=said.scope, description=said.about, tools=tuple(tools),
                   needs_connection=True)
