"""Write shapes: a change an agent may be given, narrowed to the things it is for.

A permission above the read tier may carry `extra.shape` in the catalogue. It is then
never granted whole. A request names the shape and a scope: for each of the shape's
dimensions, the values the change is for (which spreadsheets, which range). One function
here, `check`, guides a request to the narrowest scope and flags what is wider than it
needs to be. It refuses only what is not a real request (a value that does not exist, a
scope that cannot be read, no reason), and says what a reviewer reads: the change in one line (`said`), the exact things it opens (`opens`),
what it does not (`does_not_open`) and how long it lasts (`term`). A grant made from it
keeps the scope, and whatever enforces the grant reads that scope on every call.

A shape says:

- `say`: one plain line, with `{dimension}` where a dimension's values go;
- `not`: lines that say what it does not open;
- `dimensions`: each `{name, about, required, max, values, absent}`, where `values` is
  `listed` (real values, read with the connection's own access as `list` says), `enum`
  (one of `enum`) or `pattern` (text held to `pattern`: a `regex`, or a `form` this module
  knows how to compare, `a1` being a range of cells). `required` and `max` are what the
  guidance aims for, not gates: a dimension left out is the whole of it, said in `say` as
  `absent` says, and a request that leaves a required one out, or names more than `max`,
  is flagged for its reviewer and may still be filed. A dimension may sit `under` another,
  may be expected to lie `inside` it (`prefix` or `suffix`), may take a wildcard as
  `flagged`, and gives an `example`;
- `bind`: how a scope holds the permission's own rules, under the name of the family that
  enforces it. One family is here, `rest` (`RestFamily`): which dimension pins each `*`
  of a write rule's path, which holds its `{text}`, which narrows a value of its body.
  A custom change of that family (`bind.rest.custom`) has no rule of its own: the
  request names the service, the methods, the paths and the keys of the body.

A scoped grant has no end unless one is asked for or a reviewer sets one: `days`, from
`DAYS`.

Nothing in the parser or in `check` knows a vendor or a family: what is a family's own
(reading `bind` and `list`, saying what a scope opens, deciding whether a call fits) is
behind `Family`, and `FAMILIES` names the ones there are.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any, Protocol

VALUES = ("listed", "enum", "pattern")
SHAPE_KEYS = ("say", "not", "dimensions", "bind")
DIMENSION_KEYS = ("name", "about", "required", "max", "values", "enum", "pattern", "under", "inside", "wildcard",
                  "list", "absent", "example")
INSIDE = ("prefix", "suffix")
FORMS = ("a1",)
# A dimension takes at most this many values in one request, whatever its `max` says.
MAX_VALUES = 20
VALUE_MAX = 200
SAY_MAX = 200
# What a request may not name where real values are asked for: every one of them.
EVERYTHING = ("*", "all", "any", "every", "everything")
# The days a scoped grant may be given an end after, when it is given one: what a request
# may ask and a reviewer may set. With none it has no end.
DAYS = (1, 365)
NO_END = "no end date"
SCOPE_VERSION = 1
# What every request for a custom change tells its reviewer, whichever family holds it.
CUSTOM_FLAG = "custom change: not one of the room's described changes"
_NAME = re.compile(r"^[a-z][a-z0-9_]{0,31}$")
_PLACE = re.compile(r"\{([a-z][a-z0-9_]*)\}")
_BAD_TEXT = re.compile(r"[\x00-\x1f\x7f]")
_KEY = re.compile(r"^[A-Za-z_][A-Za-z0-9_-]{0,63}(\.[A-Za-z_][A-Za-z0-9_-]{0,63}){0,5}$")
# What a search may say: plain words, so it can stand inside a vendor's own query text.
SEARCH = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._-]{0,79}$")
# What a listed value may be when it is put into an address: one plain segment.
SEGMENT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._@-]{0,199}$")
# Where the value of the dimension a listed one is under goes in its list's path.
WITHIN = "{within}"

# ---- what no catalogue may open, whatever it says -----------------------------------
# A catalogue is data, and these are not its to change. Path segments that are never
# opened: where an API keeps credentials, sessions, sign-in factors and admin roles, and
# where an account's life is changed. A whole segment, in any case: `tokens` is closed,
# `tokensettings` is another word.
NEVER_OPENED = ("tokens", "api-tokens", "keys", "secret", "secrets", "credentials", "factors", "sessions",
                "lifecycle", "roles", "authn", "oauth2", "grants")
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


# What no change may name because it decides who may do what, for a vendor whose toolset is
# data alone (bab/service/rest.py `profile_for`; a toolset with code of its own keeps its
# list beside its other ones). Each is a whole path segment, or with a `/` or a `*` in it a
# glob over the whole path, in any case. Okta: anything under `iam`, and the admin roles of
# a person or a group. A read of the same path is the read permissions' to open or not.
NEVER_GRANTED = {"okta": ("iam/**", "users/*/roles", "users/*/roles/**", "groups/*/roles", "groups/*/roles/**")}
# What a custom change may name and its reviewer is told of, by vendor: a glob as above,
# and what a change there does. Sharing a file is ordinary work in Google Workspace, so it
# is said and not refused.
CHANGE_FLAGS = {"gworkspace": (("files/*/permissions", "shares files with other people or accounts, or changes who can open them"),
                               ("files/*/permissions/**", "shares files with other people or accounts, or changes who can open them"))}


class ShapeError(ValueError):
    """A shape the catalogue cannot carry, as the rest of one line."""


class ScopeError(ValueError):
    """A scope that cannot be taken, as one sentence a person can be told."""


class ListError(RuntimeError):
    """The real values of a dimension could not be read, as one sentence."""


def never_written(path: str) -> bool:
    """Whether a key, by its dotted path from the top of a body, is one no rule may write."""
    low = path.lower()
    return any(low == name.lower() or low.endswith("." + name.lower()) for name in NEVER_WRITTEN)


def never_opened(path: str) -> str | None:
    """The segment of `path` that is never opened, or None. A `:verb` is not part of a segment."""
    for segment in path.lower().split("/"):
        word = segment.split(":", 1)[0]
        if word in NEVER_OPENED:
            return word
    return None


# ---- a range of cells ---------------------------------------------------------------

_OPEN = 10 ** 9  # the last column or row of a range that names none
_CELL = r"([A-Za-z]{1,3})?([1-9][0-9]{0,6})?"
_CELLS = re.compile(rf"^{_CELL}(?::{_CELL})?$")
_ONE_CELL = re.compile(r"^[A-Za-z]{1,3}[1-9][0-9]{0,6}$")
_SHEET = re.compile(r"^(?:'((?:[^']|'')+)'|([^'!\s][^'!]*))$")


def _column(letters: str) -> int:
    number = 0
    for letter in letters.upper():
        number = number * 26 + ord(letter) - 64
    return number


def a1(text: Any) -> tuple[str, int, int, int, int] | None:
    """A range in A1 form as `(sheet, first column, first row, last column, last row)`, or
    None for text that is not one. `Sheet1!A1:D50`, `'Q3 plan'!B2`, `Sheet1!A:C` (whole
    columns), `Sheet1!2:9` (whole rows) and `Sheet1` (the whole sheet). A range that names
    no sheet has "" for it: the sheet it lands on is not the range's to say. Text is read
    as it is written: space around it, or at the end of a sheet's name, is not taken off,
    so two names that differ by a space are two sheets."""
    if not isinstance(text, str) or not text or text != text.strip() or len(text) > VALUE_MAX or _BAD_TEXT.search(text):
        return None
    sheet, mark, cells = text.rpartition("!")
    if not mark:
        # No sheet is named: cells alone, or a sheet's name alone.
        cells = text if (_ONE_CELL.match(text) or (":" in text and _CELLS.match(text))) else ""
        sheet = "" if cells else text
    if mark or not cells:
        named = _SHEET.match(sheet)
        if named is None or (mark and not cells):
            return None
        sheet = (named.group(1) or named.group(2)).replace("''", "'")
    if not cells:
        return (sheet, 1, 1, _OPEN, _OPEN)
    hit = _CELLS.match(cells)
    if hit is None:
        return None
    c1, r1, c2, r2 = hit.groups()
    if ":" not in cells:
        if not (c1 and r1):
            return None
        return (sheet, _column(c1), int(r1), _column(c1), int(r1))
    if not (c1 or r1) or not (c2 or r2):
        return None
    first = (_column(c1) if c1 else 1, int(r1) if r1 else 1)
    last = (_column(c2) if c2 else _OPEN, int(r2) if r2 else _OPEN)
    return (sheet, min(first[0], last[0]), min(first[1], last[1]), max(first[0], last[0]), max(first[1], last[1]))


@dataclass(frozen=True)
class Pattern:
    """What text a `pattern` dimension takes, and how a call's own text is held to a value
    that was granted. `regex`: a value is text the pattern matches whole, and a call's text
    is the value itself, or with a `*` in the value anything the `*` stands for. `form`
    `a1`: a value is a range of cells that names its sheet, and a call's range lies inside
    it. A call's range names its sheet and its cells (`asks`), and with a table to write
    (`extent`, its rows and columns) the table lies inside the value too, from the range's
    first cell: a range of one cell is where a table starts, not where it ends."""

    regex: str = ""
    form: str = ""

    def takes(self, value: str) -> str | None:
        """Why `value` is not one this pattern takes, or None when it is."""
        if self.form == "a1":
            cells = a1(value)
            if cells is None:
                return "it is not a range of cells"
            return None if cells[0] else "it names no sheet, and a range is asked for with its sheet before the cells"
        return None if re.fullmatch(self.regex, value) else "it is not written the way this change takes it"

    def asks(self, asked: Any) -> str | None:
        """Why a call's text cannot be held to a value of this pattern at all, or None when
        it can: what the call is told, so it can be written again."""
        if self.form == "a1" and (not isinstance(asked, str) or a1(asked) is None or "!" not in asked):
            return "a change names its sheet and its cells in text"
        return None

    def holds(self, granted: str, asked: Any, extent: tuple[int, int] | None = None) -> bool:
        """Whether `asked`, what a call names, lies within the value `granted`. `extent` is
        the rows and columns of what the call writes there, when it writes a table."""
        if not isinstance(asked, str) or self.asks(asked):
            return False
        if self.form == "a1":
            outer, inner = a1(granted), a1(asked)
            if outer is None or inner is None or not outer[0] or inner[0] != outer[0]:
                return False
            rows, columns = extent or (0, 0)
            last = (max(inner[3], inner[1] + columns - 1), max(inner[4], inner[2] + rows - 1))
            return outer[1] <= inner[1] and outer[2] <= inner[2] and last[0] <= outer[3] and last[1] <= outer[4]
        if "*" not in granted:
            return asked == granted
        return re.fullmatch(".*".join(re.escape(part) for part in granted.split("*")), asked) is not None

    def whole(self, granted: str) -> bool:
        """Whether `granted` has no edge of its own: a whole sheet, or a bare wildcard."""
        if self.form == "a1":
            cells = a1(granted)
            return cells is not None and bool(cells[0]) and cells[1:] == (1, 1, _OPEN, _OPEN)
        return granted == "*"

    def said(self) -> dict:
        return {"form": self.form} if self.form else {"regex": self.regex}


@dataclass(frozen=True)
class Dimension:
    name: str
    about: str
    required: bool
    max: int
    values: str  # listed | enum | pattern
    enum: tuple[str, ...] = ()
    pattern: Pattern | None = None
    under: str = ""
    inside: str = ""
    wildcard: str = ""  # "" (refused) | "flagged"
    listing: dict = field(default_factory=dict, hash=False)  # how real values are read: the family's own
    absent: str = ""
    example: str = ""

    def described(self) -> dict:
        """The dimension as a person or an assistant is told it."""
        return {"name": self.name, "about": self.about, "required": self.required, "values": self.values,
                "max": self.max, "wildcard": self.wildcard or "refused",
                **({"enum": list(self.enum)} if self.values == "enum" else {}),
                **({"pattern": self.pattern.said()} if self.pattern else {}),
                **({"under": self.under} if self.under else {}),
                **({"inside": self.inside} if self.inside else {}),
                "when_absent": self.absent,
                "example": self.example}


@dataclass(frozen=True)
class Shape:
    say: str
    nots: tuple[str, ...]
    dimensions: tuple[Dimension, ...]
    family: str
    bind: dict = field(default_factory=dict, hash=False)

    def dimension(self, name: str) -> Dimension | None:
        return next((d for d in self.dimensions if d.name == name), None)


class Family(Protocol):
    """What differs by how a grant is enforced. `bind` and `listing` read a shape's `bind`
    and a dimension's `list` when the catalogue is read, each mistake one line; `reaches`
    names the paths or tools a shape touches, for what is never opened; `through` holds a
    dimension's list to the permission its values are read with; `opens` says the exact
    things a scope opens. `tools_alone` says the grant is enforced by bab's own tools and
    nowhere else, so a credential for it is leased to them alone."""

    tools_alone: bool

    def bind(self, extra: dict, dimensions: tuple[Dimension, ...], raw: Any) -> dict: ...

    def listing(self, dimension: str, raw: Any) -> dict: ...

    def reaches(self, extra: dict, shape: Shape) -> list[str]: ...

    def through(self, shape: Shape, actions: dict[str, Any], vendor: str) -> None: ...

    def opens(self, extra: dict, shape: Shape, doc: dict) -> list[dict]: ...


def _one_line(value: Any, most: int = SAY_MAX) -> bool:
    return isinstance(value, str) and bool(value.strip()) and len(value) <= most and not _BAD_TEXT.search(value.strip())


def _scalar(value: Any) -> str | None:
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value) if isinstance(value, (str, int, float)) else None


def _dig(value: Any, key: str) -> Any:
    for part in key.split("."):
        value = value.get(part) if isinstance(value, dict) else None
    return value


def _mapping(value: Any) -> dict:
    """`value` when it is a mapping, and an empty one for anything else a row might hold."""
    return value if isinstance(value, dict) else {}


def _rule_key(method: Any, path: Any) -> str:
    return f"{method} {path}"


_CUSTOM_PATH = re.compile(r"^[A-Za-z0-9*][A-Za-z0-9._:@/*-]{0,199}$")


def _leaves(body: Any, path: str = "") -> set[str]:
    """The dotted path of every key a body sets, from its top. A list is read through: its
    items are at the path of the key that holds it. A key that holds nothing is itself one."""
    if isinstance(body, dict) and body:
        return {leaf for key, inner in body.items() for leaf in _leaves(inner, f"{path}.{key}" if path else str(key))}
    if isinstance(body, list) and body:
        return {leaf for inner in body for leaf in _leaves(inner, path)}
    return {path} if path else set()


class RestFamily:
    """A shape enforced by the REST engine (bab/service/rest.py): the permission's
    `extra.rest` holds write rules and nothing else, and `bind.rest` says how a scope
    holds them. `path` names, for each `*` of a rule's path in order, the dimension whose
    values it must be one of. `text` names the dimension a rule's `{text}` must lie within.
    `unbounded` lists the rules, each as `METHOD path`, whose change can land past their
    `{text}`: such a rule is opened only by a value with no edge of its own. `body` names,
    for a dotted key of a rule's body, the dimension its value must be one of, and for a
    key that holds a list the dimension every item of it must be one of. `table`
    names the key of a rule's body that holds the rows written at the `{text}`: the table
    is then held to the value too, and not only the range that says where it starts.

    A `*` is pinned by one of a dimension's values as it is written, or for a `pattern`
    dimension by a value that holds it (a value with a `*` of its own stands for any text
    there); so is a bound value of a body. A rule with fewer `*` than `path` names is
    pinned by the first of them.

    A custom change (`custom: true`, and nothing else) is on a permission with no
    `extra.rest`: the rules are the request's own. Its dimensions are `service` (one of
    the vendor's services the catalogue names a base for), `method` (among `METHODS`),
    `path` (paths under that base, a `*` for one segment) and `body_key` (the dotted keys
    a body may set; left out, any). `custom_fits` holds a call to one such scope, and
    `custom_problem` and `key_problem` say why a path or a key is not one a request may
    name. What only the service knows (which services there are, what the vendor's own
    tool never sends) is added to a check by bab/service/rest.py `vet`.

    A `listed` dimension's `list` is a read of the same vendor: `through` (the read
    permission whose access reads it), `service`, `path` and `query` for many values with
    `items` (the key of the answer that holds them, "" when the answer is the list),
    `value` and `label` (dotted keys of an item), `keep` (what an item must say to be a
    value), `search` (the query parameters a search replaces, `{search}` standing for the
    words), and `one`: `{path, query, keep}`, the read that says one value is still there,
    its `*` standing for the value. `{within}` in a path is a value of the dimension this
    one is `under`."""

    name = "rest"
    # The token a lease carries could change more than a scope names, so the scope is held
    # by the engine: no other caller is leased a credential for such a permission.
    tools_alone = True
    BIND_KEYS = ("path", "text", "unbounded", "body", "table")
    # A custom change: its dimensions, in order, the methods a change may be (DELETE is the
    # destroy tier's, and no shape is of it), and what a request with no body key is told.
    CUSTOM = ("service", "method", "path", "body_key")
    PLURALS = (("services", "service"), ("methods", "method"), ("paths", "path"), ("body_keys", "body_key"))
    METHODS = ("POST", "PUT", "PATCH")
    BODY_FREE = "no body_key named: a call may send any body, less the keys that are never written"
    LIST_KEYS = ("through", "service", "path", "query", "search", "items", "value", "label", "keep", "one")
    ONE_KEYS = ("path", "query", "keep")

    @staticmethod
    def rules(extra: dict) -> list[tuple[dict, dict]]:
        """The write rules of a permission as the catalogue wrote them: (entry, rule) each."""
        return [(entry, rule) for entry in (extra.get("rest") if isinstance(extra.get("rest"), list) else [])
                if isinstance(entry, dict)
                for rule in (entry.get("write") if isinstance(entry.get("write"), list) else []) if isinstance(rule, dict)]

    def bind(self, extra: dict, dimensions: tuple[Dimension, ...], raw: Any) -> dict:
        names = {d.name: d for d in dimensions}
        if isinstance(raw, dict) and "custom" in raw:
            return self._bind_custom(extra, dimensions, raw)
        if not isinstance(raw, dict) or set(map(str, raw)) - set(self.BIND_KEYS):
            raise ShapeError(f"bind.rest takes {', '.join(self.BIND_KEYS)} and nothing else")
        entries = extra.get("rest")
        rules = self.rules(extra)
        if not isinstance(entries, list) or not rules:
            raise ShapeError("is on a permission with no write rule: extra.rest must hold the changes it narrows")
        if any(isinstance(entry, dict) and (entry.get("allow") or entry.get("post") or entry.get("tools"))
               for entry in entries):
            raise ShapeError("is on a permission that also reads: a shape's extra.rest holds write rules and nothing else")
        path, text, unbounded, body = raw.get("path") or [], raw.get("text") or "", raw.get("unbounded") or [], \
            raw.get("body") or {}
        if not isinstance(path, list) or not all(isinstance(name, str) and name in names for name in path):
            raise ShapeError("bind.rest.path names a dimension for each * of a rule's path, in order")
        for name in path:
            if names[name].pattern is not None and names[name].pattern.form:
                raise ShapeError(f"bind.rest.path names {name}, whose values are a {names[name].pattern.form} form: "
                                 "a * is one of a dimension's values as they are written")
        if not isinstance(text, str) or (text and (text not in names or names[text].values != "pattern")):
            raise ShapeError("bind.rest.text names the pattern dimension a rule's {text} must lie within")
        keys = [_rule_key(rule.get("method"), rule.get("path")) for _, rule in rules]
        for (_, rule), key in zip(rules, keys, strict=True):
            glob = rule.get("path") if isinstance(rule.get("path"), str) else ""
            if "**" in glob or glob.count("*") > len(path):
                raise ShapeError(f"rule {key!r} has {glob.count('*')} * in its path and bind.rest.path names "
                                 f"{len(path)}: every * is pinned by a dimension")
            if text and "{text}" not in glob:
                raise ShapeError(f"rule {key!r} has no {{text}} for {text} to hold: every rule of a shape whose "
                                 "bind names text takes one")
        if path and not any(str(rule.get("path") or "").count("*") == len(path) for _, rule in rules):
            raise ShapeError(f"bind.rest.path names {len(path)} dimensions and no rule has that many * in its path: "
                             "a dimension pins a * of some rule")
        if not isinstance(unbounded, list) or not all(isinstance(key, str) and key in keys for key in unbounded) \
                or (unbounded and not text):
            raise ShapeError("bind.rest.unbounded lists rules of this permission, each as METHOD path, and needs "
                             "bind.rest.text")
        if not isinstance(body, dict) or not all(isinstance(k, str) and _KEY.match(k) and isinstance(v, str)
                                                 and v in names for k, v in body.items()):
            raise ShapeError("bind.rest.body names a dimension for a dotted key of a rule's body")
        for key, name in body.items():
            if never_written(key):
                raise ShapeError(f"bind.rest.body.{key} is never written: a credential, or what a person signs in with")
            if names[name].pattern is not None and names[name].pattern.form:
                raise ShapeError(f"bind.rest.body.{key} names {name}, whose values are a {names[name].pattern.form} "
                                 "form: a body value is one of a dimension's values as they are written")
        table = raw.get("table") or ""
        if not isinstance(table, str) or (table and (not _KEY.match(table) or not text or not names[text].pattern.form)):
            raise ShapeError("bind.rest.table names the key of a rule's body that holds the rows written at {text}, "
                             "and is for a text dimension whose pattern is a form")
        used = {*path, *([text] if text else []), *body.values()}
        idle = next((d.name for d in dimensions if d.name not in used), None)
        if idle is not None:
            raise ShapeError(f"dimension {idle} narrows nothing: bind.rest says what each dimension holds")
        return {"path": list(path), "text": text, "unbounded": list(unbounded), "body": dict(body), "table": table}

    def _bind_custom(self, extra: dict, dimensions: tuple[Dimension, ...], raw: dict) -> dict:
        if raw.get("custom") is not True or set(raw) != {"custom"}:
            raise ShapeError("bind.rest.custom is true, and says nothing else: the request names what it is for")
        if extra.get("rest"):
            raise ShapeError("is a custom change on a permission that lists rules of its own (extra.rest): a custom "
                             "change's rules are the request's")
        if tuple(d.name for d in dimensions) != self.CUSTOM:
            raise ShapeError(f"a custom change takes the dimensions {', '.join(self.CUSTOM)}, in that order")
        service, method, path, key = dimensions
        if method.values != "enum" or set(method.enum) - set(self.METHODS) \
                or any(d.values != "pattern" or d.pattern.form for d in (service, path, key)) \
                or path.wildcard != "flagged" or service.wildcard or key.wildcard:
            raise ShapeError(f"a custom change's method is an enum among {', '.join(self.METHODS)}; its service, path "
                             "and body_key are patterns, and only its path takes a wildcard, as flagged")
        return {"custom": True, "path": [], "text": "", "unbounded": [], "body": {}, "table": ""}

    @staticmethod
    def custom_problem(path: str) -> str | None:
        """Why `path` is not one a custom change may name, as the end of a sentence, or
        None: plain characters under the service's base, a `*` for one whole segment (or
        the name before a `:verb`), never `**`, and no segment that is never opened."""
        if not _CUSTOM_PATH.match(path) or "//" in path or path.endswith("/") or ".." in path:
            return ("is not a path under the service's base: letters, digits and . _ - : @ /, with * for one "
                    "segment, and no / at either end")
        if "**" in path:
            return "holds **: a change names every segment of its path, and a * stands for one"
        for segment in path.split("/"):
            name, _, verb = segment.partition(":")
            if "*" in verb or ("*" in name and name != "*"):
                return "holds a * beside other text: a * stands for one whole segment, or the name before a :verb"
        closed = never_opened(path)
        return f"names {closed}, which is never opened" if closed else None

    @staticmethod
    def key_problem(key: str) -> str | None:
        """Why `key` is not a key of a body a custom change may name, or None."""
        if not _KEY.match(key):
            return "is not a key of a body: a plain name, or names joined by dots for a key inside another"
        return "is never written: a credential, or what a person signs in with" if never_written(key) else None

    @staticmethod
    def custom_match(glob: str, path: str, loose: bool = False) -> bool:
        """Whether a call's path is one a custom change's path names: a `*` is one segment
        with no `:` in it, so a `:verb` is opened only where the path writes it out.
        `loose` is for a vendor that reads a path in any case."""
        pattern = "[^/:]+".join(re.escape(part) for part in glob.split("*"))
        return re.fullmatch(pattern, path, re.IGNORECASE if loose else 0) is not None

    def custom_fits(self, shape: Shape, doc: Any, *, service: str, method: str, path: str, body: Any,
                    loose: bool = False) -> str | None:
        """Whether one change fits one scope of a custom change: the scope's path that
        names the call's, or None. The call is on the scope's service, by one of its
        methods, on a path one of its paths names, and every key its body sets is one the
        scope names or lies under one. A scope that names no key holds no body, and a
        call that sends no body sets no key."""
        where = doc.get("where") if isinstance(doc, dict) else None
        if not shape.bind.get("custom") or not isinstance(where, dict) \
                or not all(isinstance(values, list) for values in where.values()):
            return None
        if service not in (where.get("service") or []) or method not in (where.get("method") or []):
            return None
        keys = [key for key in where.get("body_key") or [] if isinstance(key, str)]
        if keys and not all(any(leaf == key or leaf.startswith(key + ".") for key in keys) for leaf in _leaves(body)):
            return None
        return next((glob for glob in where.get("path") or [] if isinstance(glob, str)
                     and self.custom_problem(glob) is None and self.custom_match(glob, path, loose)), None)

    def written(self, shape: Shape, scope: Any) -> Any:
        """A custom change's scope as `check` reads it: each plural under its own name, a
        method in upper case, a path without the `/` it may start with. Any other shape's
        scope, and anything that cannot be read, is left as it came."""
        if not shape.bind.get("custom") or not isinstance(scope, dict):
            return scope
        out = dict(scope)
        for plural, name in self.PLURALS:
            if plural in out and name not in out:
                out[name] = out.pop(plural)
        for name, tidy in (("method", lambda v: v.strip().upper()), ("path", lambda v: v.strip().lstrip("/"))):
            given = [out[name]] if isinstance(out.get(name), str) else out.get(name)
            if isinstance(given, list) and all(isinstance(v, str) for v in given):
                out[name] = [tidy(v) for v in given]
        return out

    def said(self, shape: Shape, doc: dict) -> str | None:
        """The line of a custom change, made from what it names; None for a described
        change, whose line is its own `say`."""
        if not shape.bind.get("custom"):
            return None
        where = _mapping(doc.get("where"))
        service, methods, paths, keys = (list(where.get(name) or []) for name in self.CUSTOM)
        named = ", ".join(p if len(p) <= 80 else p[:80] + "..." for p in paths[:2]) \
            + (f" and {len(paths) - 2} more" if len(paths) > 2 else "")
        body = f", body keys {_and(keys)}" if keys else ""
        return f"Custom change on {_and(service) if service else 'no service'}: " \
               f"{_and(methods) if methods else 'no method'} {named or 'no path'}{body}"

    def marks(self, action: Any) -> dict:
        """What a listing of shapes says of this one besides."""
        return {"custom": True} if action.shape.bind.get("custom") else {}

    def notes(self, extra: dict, shape: Shape, where: dict) -> tuple[str, ...]:
        """What every request for a custom change tells its reviewer: that it is custom,
        and, when it names no key of the body, that the body is not held."""
        if not shape.bind.get("custom"):
            return ()
        return (CUSTOM_FLAG,) if where.get("body_key") else (CUSTOM_FLAG, self.BODY_FREE)

    def listing(self, dimension: str, raw: Any) -> dict:
        at = f"dimension {dimension} list"
        if not isinstance(raw, dict) or set(map(str, raw)) - set(self.LIST_KEYS):
            raise ShapeError(f"{at} takes {', '.join(self.LIST_KEYS)} and nothing else")
        through, service, path = raw.get("through"), raw.get("service"), raw.get("path")
        if not all(isinstance(v, str) and v for v in (through, service, path)):
            raise ShapeError(f"{at} must say through (the read permission its values are read with), service and path")
        query, search, keep = raw.get("query") or {}, raw.get("search") or {}, raw.get("keep") or {}
        for what, pairs in (("query", query), ("search", search)):
            if not isinstance(pairs, dict) or not all(isinstance(k, str) and _scalar(v) is not None for k, v in pairs.items()):
                raise ShapeError(f"{at} {what} must be a mapping of query parameters, each one value")
        if any("{search}" not in str(v) for v in search.values()):
            raise ShapeError(f"{at} search must hold {{search}} in each value: where the words searched for go")
        items, value, label = raw.get("items") or "", raw.get("value"), raw.get("label") or ""
        if not isinstance(items, str) or (items and not _KEY.match(items)) or not isinstance(value, str) \
                or not _KEY.match(value) or not isinstance(label, str) or (label and not _KEY.match(label)):
            raise ShapeError(f"{at} must say value, and may say items and label: dotted keys of the vendor's answer")
        one = raw.get("one")
        if not isinstance(one, dict) or set(map(str, one)) - set(self.ONE_KEYS) or not isinstance(one.get("path"), str) \
                or one["path"].count("*") != 1:
            raise ShapeError(f"{at} one must be {{path, query, keep}}: the read that says one value is still there, "
                             "with one * where the value goes")
        if not isinstance(one.get("query") or {}, dict) or not all(
                isinstance(k, str) and _scalar(v) is not None for k, v in (one.get("query") or {}).items()):
            raise ShapeError(f"{at} one.query must be a mapping of query parameters, each one value")
        for what, pairs in (("keep", keep), ("one.keep", one.get("keep") or {})):
            if not isinstance(pairs, dict) or not all(isinstance(k, str) and _KEY.match(k) and _scalar(v) is not None
                                                      for k, v in pairs.items()):
                raise ShapeError(f"{at} {what} must be a mapping of a dotted key to the one value it must have")
        for glob in (path, one["path"]):
            closed = never_opened(glob)
            if closed:
                raise ShapeError(f"{at} reads {glob!r}, which is never opened ({closed})")
        return {"through": through, "service": service, "path": path,
                "query": {k: _scalar(v) for k, v in query.items()}, "search": {k: _scalar(v) for k, v in search.items()},
                "items": items, "value": value, "label": label, "keep": {k: _scalar(v) for k, v in keep.items()},
                "one": {"path": one["path"], "query": {k: _scalar(v) for k, v in (one.get("query") or {}).items()},
                        "keep": {k: _scalar(v) for k, v in (one.get("keep") or {}).items()}}}

    def reaches(self, extra: dict, shape: Shape) -> list[str]:
        return [str(rule.get("path") or "") for _, rule in self.rules(extra)]

    def through(self, shape: Shape, actions: dict[str, Any], vendor: str) -> None:
        for dim in shape.dimensions:
            if not dim.listing:
                continue
            said = dim.listing
            reader = actions.get(said["through"])
            if reader is None or reader.vendor != vendor or reader.tier != "read":
                raise ShapeError(f"dimension {dim.name} list is read through {said['through']!r}, which is not a "
                                 f"read permission of {vendor or 'the same vendor'}")
            rest = reader.extra.get("rest")
            opened = [glob for entry in (rest if isinstance(rest, list) else []) if isinstance(entry, dict)
                      and entry.get("service") == said["service"] for glob in entry.get("allow") or []]
            for glob in (said["path"], said["one"]["path"]):
                # The value of the dimension this one is under stands where the read writes a *.
                if glob.replace(WITHIN, "*") not in opened:
                    raise ShapeError(f"dimension {dim.name} list reads {glob!r} on {said['service']}, which "
                                     f"{said['through']} does not open: write it as that permission's allow does")

    @staticmethod
    def _texts(shape: Shape, where: dict, key: str) -> list[str] | None:
        """The values a rule's `{text}` is held to under a scope: None when it is free, an
        empty list when the scope's values do not open the rule at all."""
        name = shape.bind.get("text") or ""
        values = list(where.get(name) or []) if name else []
        if not values:
            return None
        pattern = shape.dimension(name).pattern
        if key in shape.bind.get("unbounded", ()):
            return [v for v in values if pattern.whole(v)]
        return values

    def opens(self, extra: dict, shape: Shape, doc: dict) -> list[dict]:
        """The exact things a scope opens: for each write rule and each value its `*` may
        be, the method, the path with the value in it, what its `{text}` is held to, the
        body it takes and what a value of that body is held to."""
        where = _mapping(doc.get("where"))
        if shape.bind.get("custom"):
            # As it will be held: one entry for each method on each path, the keys a body
            # may set, and the address the service is at when the check knew it.
            service = str((where.get("service") or [""])[0])
            keys = list(where.get("body_key") or [])
            base = str(_mapping(doc.get("on")).get("base") or "")
            return [{"service": service, "method": method, "path": path, "body": {"keys": keys} if keys else "any",
                     "custom": True, **({"base": base} if base else {})}
                    for method in where.get("method") or [] for path in where.get("path") or []]
        out = []
        for entry, rule in self.rules(extra):
            key = _rule_key(rule.get("method"), rule.get("path"))
            texts = self._texts(shape, where, key)
            if texts == []:
                continue
            # A dimension the scope leaves out pins nothing: its * stays a *.
            parts = str(rule.get("path") or "").split("*")
            paths = [parts[0]]
            for part, name in zip(parts[1:], shape.bind.get("path", ()), strict=False):
                paths = [f"{path}{value}{part}" for path in paths for value in where.get(name) or ["*"]]
            held = {k: list(where[name]) for k, name in (shape.bind.get("body") or {}).items() if where.get(name)}
            for path in paths:
                out.append({"service": entry.get("service"), "method": rule.get("method"), "path": path,
                            **({"text": texts} if texts is not None else {}),
                            "body": rule.get("body"), **({"body_values": held} if held else {}),
                            **({"about": " ".join(str(rule["about"]).split())} if rule.get("about") else {})})
        return out

    def fits(self, shape: Shape, doc: Any, *, rule: str, stars: tuple[str, ...], text: Any, body: Any) -> bool:
        """Whether one change fits one scope: each `*` of its path is a value asked for, its
        `{text}` lies within one, and each bound value of its body is one. A dimension the
        scope leaves out holds nothing: the scope was approved as the whole of it."""
        where = doc.get("where") if isinstance(doc, dict) else None
        if not isinstance(where, dict) or not all(isinstance(values, list) for values in where.values()):
            return False
        names = shape.bind.get("path", ())
        if len(stars) > len(names) or any(where.get(name) and not self._held(shape, name, where[name], star)
                                          for star, name in zip(stars, names, strict=False)):
            return False
        texts = self._texts(shape, where, rule)
        if texts is not None:
            pattern = shape.dimension(shape.bind["text"]).pattern
            extent = None
            if shape.bind.get("table"):
                rows = _dig(body, shape.bind["table"])
                rows = rows if isinstance(rows, list) else []
                extent = (len(rows), max((len(row) for row in rows if isinstance(row, list)), default=0))
            if not any(pattern.holds(value, text, extent) for value in texts):
                return False
        for key, name in (shape.bind.get("body") or {}).items():
            values = where.get(name)
            if not values:
                continue
            # A key that holds a list is held whole: something is in it, and each is a value.
            sent = _dig(body, key)
            sent = sent if isinstance(sent, list) else [sent]
            if not sent or any(not self._held(shape, name, values, _scalar(item)) for item in sent):
                return False
        return True

    @staticmethod
    def _held(shape: Shape, name: str, values: list, asked: Any) -> bool:
        """Whether `asked`, a `*` of a path or a value of a body, is one of a dimension's
        `values`: the value itself, or for a `pattern` dimension text one of them holds."""
        d = shape.dimension(name)
        if d is not None and d.pattern is not None:
            return any(isinstance(value, str) and d.pattern.holds(value, asked) for value in values)
        return asked in values


    def unread(self, shape: Shape, docs: list, *, rule: str, text: Any) -> str | None:
        """Why a change's `{text}` cannot be held to any of `docs`, the scopes in force, or
        None: every one of them names values for it, and the text is not written in a way
        that can be compared with one. The end of a sentence, with an example of one that is."""
        name = shape.bind.get("text") or ""
        if not name or not docs:
            return None
        held = [self._texts(shape, _mapping(doc.get("where")), rule) if isinstance(doc, dict) else [] for doc in docs]
        if any(texts is None for texts in held):
            return None
        d = shape.dimension(name)
        why = d.pattern.asks(text)
        return f"is approved for named {d.name}s, so {why}, as in {d.example}" if why else None


FAMILIES: dict[str, Any] = {"rest": RestFamily()}


def family_of(shape: Shape) -> Any:
    return FAMILIES[shape.family]


def _dimension(raw: Any, family: Any) -> Dimension:
    if not isinstance(raw, dict) or not isinstance(raw.get("name"), str) or not _NAME.match(raw["name"]):
        raise ShapeError("dimensions must each be a mapping with a short lower-case name")
    name = raw["name"]
    at = f"dimension {name}"
    unknown = sorted(set(map(str, raw)) - set(DIMENSION_KEYS))
    if unknown:
        raise ShapeError(f"{at} has a key nothing reads: {unknown[0]} (it takes {', '.join(DIMENSION_KEYS)})")
    if not _one_line(raw.get("about"), 2 * SAY_MAX):
        raise ShapeError(f"{at} about must say what it is, in one line")
    required = raw.get("required", False)
    if not isinstance(required, bool):
        raise ShapeError(f"{at} required must be true or false")
    most = raw.get("max")
    if isinstance(most, bool) or not isinstance(most, int) or not 1 <= most <= MAX_VALUES:
        raise ShapeError(f"{at} max must be a whole number from 1 to {MAX_VALUES}: how many values one request may name")
    values = raw.get("values")
    if values not in VALUES:
        raise ShapeError(f"{at} values must be one of {', '.join(VALUES)}")
    for key, kind in (("enum", "enum"), ("pattern", "pattern"), ("list", "listed")):
        if (key in raw) != (values == kind):
            raise ShapeError(f"{at} says values: {values}, so it must say {'list' if values == 'listed' else values} "
                             "and neither of the other two")
    enum: tuple[str, ...] = ()
    pattern = None
    if values == "enum":
        listed = raw["enum"]
        if not isinstance(listed, list) or not listed or not all(_one_line(v, VALUE_MAX) for v in listed) \
                or len(set(listed)) != len(listed):
            raise ShapeError(f"{at} enum must list the values it may be, each once, as text")
        enum = tuple(listed)
    if values == "pattern":
        rule = raw["pattern"]
        if not isinstance(rule, dict) or len(rule) != 1 or next(iter(rule)) not in ("regex", "form"):
            raise ShapeError(f"{at} pattern must be {{regex: ...}} or {{form: ...}}, the form one of {', '.join(FORMS)}")
        if "form" in rule:
            if rule["form"] not in FORMS:
                raise ShapeError(f"{at} pattern form must be one of {', '.join(FORMS)}")
            pattern = Pattern(form=rule["form"])
        else:
            try:
                ok = isinstance(rule["regex"], str) and bool(rule["regex"]) and re.compile(rule["regex"]) is not None
            except re.error:
                ok = False
            if not ok:
                raise ShapeError(f"{at} pattern regex is not a pattern that can be read")
            pattern = Pattern(regex=rule["regex"])
    wildcard = raw.get("wildcard") or ""
    if wildcard not in ("", "flagged"):
        raise ShapeError(f"{at} wildcard must be flagged, or left out for a dimension that takes none")
    if wildcard and (values != "pattern" or pattern.form):
        raise ShapeError(f"{at} takes real values, never a wildcard: wildcard is for a pattern with a regex")
    inside = raw.get("inside") or ""
    if inside not in ("", *INSIDE) or (inside and not raw.get("under")):
        raise ShapeError(f"{at} inside must be one of {', '.join(INSIDE)}, and is for a dimension that is under another")
    absent = raw.get("absent")
    if not _one_line(absent):
        raise ShapeError(f"{at} absent must say, in one line, what stands in say when the dimension is left out: "
                         "the whole of it")
    example = raw.get("example")
    if not _one_line(example, VALUE_MAX):
        raise ShapeError(f"{at} example must be one value it takes")
    if values == "enum" and example not in enum:
        raise ShapeError(f"{at} example is not one of its own enum")
    if pattern is not None and pattern.takes(example):
        raise ShapeError(f"{at} example is not a value its own pattern takes")
    listing = family.listing(name, raw["list"]) if values == "listed" else {}
    return Dimension(name=name, about=" ".join(raw["about"].split()), required=required, max=most, values=values,
                     enum=enum, pattern=pattern, under=str(raw.get("under") or ""), inside=inside, wildcard=wildcard,
                     listing=listing, absent=" ".join(absent.split()), example=example)


def parse(tier: str, extra: dict) -> Shape:
    """`extra.shape` as a `Shape`, read and checked. Each thing wrong with it is a
    `ShapeError` with the rest of one line; the catalogue says which action it is on."""
    raw = extra.get("shape")
    if not isinstance(raw, dict):
        raise ShapeError("must be a mapping")
    if tier != "mutate":
        raise ShapeError(f"is for a permission of the mutate tier, not {tier}")
    unknown = sorted(set(map(str, raw)) - set(SHAPE_KEYS))
    if unknown:
        raise ShapeError(f"has a key nothing reads: {unknown[0]} (it takes {', '.join(SHAPE_KEYS)})")
    say = raw.get("say")
    if not _one_line(say):
        raise ShapeError(f"say must be one plain line of at most {SAY_MAX} characters")
    nots = raw.get("not")
    if not isinstance(nots, list) or not nots or not all(_one_line(line, 2 * SAY_MAX) for line in nots):
        raise ShapeError("not must list, each in one line, what the change does not open")
    bind = raw.get("bind")
    if not isinstance(bind, dict) or len(bind) != 1 or next(iter(bind)) not in FAMILIES:
        raise ShapeError(f"bind must say how a scope holds the permission's rules, under one of: {', '.join(FAMILIES)}")
    name = next(iter(bind))
    family = FAMILIES[name]
    listed = raw.get("dimensions")
    if not isinstance(listed, list) or not listed:
        raise ShapeError("dimensions must list at least one thing the change is narrowed by")
    dimensions = tuple(_dimension(entry, family) for entry in listed)
    names = [d.name for d in dimensions]
    if len(set(names)) != len(names):
        raise ShapeError("dimensions names one twice")
    if not any(d.required for d in dimensions):
        raise ShapeError("dimensions must hold at least one that is required: a change is always for something named")
    for d in dimensions:
        if d.under and (d.under not in names or d.under == d.name):
            raise ShapeError(f"dimension {d.name} is under {d.under!r}, which is not another dimension of the shape")
    places = _PLACE.findall(say)
    stray = next((p for p in places if p not in names), None)
    if stray is not None:
        raise ShapeError(f"say names {{{stray}}}, which is not a dimension")
    if "{" in _PLACE.sub("", say) or "}" in _PLACE.sub("", say):
        raise ShapeError("say holds a brace that is not a {dimension}")
    for d in dimensions:
        if d.name not in places:
            raise ShapeError(f"say must name {{{d.name}}}: every dimension is in the line a reviewer reads")
    shape = Shape(" ".join(say.split()), tuple(" ".join(line.split()) for line in nots), dimensions, name,
                  family.bind(extra, dimensions, bind[name]))
    for reached in family.reaches(extra, shape):
        closed = never_opened(reached)
        if closed:
            raise ShapeError(f"sits on {reached!r}, which is never opened ({closed}): no shape may be there")
    return shape


# ---- a scope ------------------------------------------------------------------------

def _and(names: Iterable[str]) -> str:
    names = list(names)
    return names[0] if len(names) == 1 else f"{', '.join(names[:-1])} and {names[-1]}"


def said(shape: Shape, doc: dict) -> str:
    """The shape's `say` line for one scope, with a label where a list gave one."""
    own = getattr(FAMILIES.get(shape.family), "said", None)
    line = own(shape, doc) if own is not None else None
    if line:
        return line  # a family whose line is made from the scope itself, not from `say`
    where, labels = _mapping(doc.get("where")), _mapping(doc.get("labels"))
    line = shape.say
    for d in shape.dimensions:
        values = where.get(d.name) or []
        named = _mapping(labels.get(d.name))
        text = _and(str(named.get(v) or v) for v in values) if values else d.absent
        line = line.replace(f"{{{d.name}}}", text)
    return line


def may(shape: Shape, docs: list[dict]) -> str:
    """What scopes open, as the end of a sentence: "change cells of any sheet in Budget 2027"."""
    lines = list(dict.fromkeys(said(shape, doc) for doc in docs))
    return ", or ".join(line[:1].lower() + line[1:] for line in lines)


def _values(raw: Any) -> list[str] | None:
    """What a scope says for one dimension, as a list of text, each once; None when it is not that."""
    if isinstance(raw, str):
        raw = [raw]
    if not isinstance(raw, list) or not all(isinstance(v, str) for v in raw):
        return None
    out = [v.strip() for v in raw]
    if any(not v or len(v) > VALUE_MAX or _BAD_TEXT.search(v) for v in out):
        return None
    return list(dict.fromkeys(out))


def _stamp(when: datetime) -> str:
    if when.tzinfo is None:
        when = when.replace(tzinfo=UTC)
    return when.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def days_of(days: Any) -> int | None:
    """The days a scoped grant is given an end after: None for no end, a whole number
    inside `DAYS`. Anything else is a `ScopeError`."""
    low, high = DAYS
    if days is None:
        return None
    if isinstance(days, bool) or not isinstance(days, int) or not low <= days <= high:
        raise ScopeError(f"days is a whole number from {low} to {high}, or left out for a change with no end date")
    return days


def ends(days: int | None, now: datetime) -> datetime | None:
    """When a scoped grant given `days` at `now` ends: never, for none."""
    return None if days is None else now + timedelta(days=days)


def term(days: int | None, expires: str | None) -> str:
    """How long a scoped grant lasts, as a person reads it."""
    if days is None and expires is None:
        return NO_END
    length = f"{days} day{'' if days == 1 else 's'}" if days else ""
    if expires is None:
        return f"{length} from the day it is approved"
    return f"{length}, until {expires}" if length else f"until {expires}"


@dataclass
class Checked:
    """What `check` found: whether the request may be filed (`ok`), each thing that stops
    it as a sentence with the dimension it is about (`problems`; None: the request as a
    whole), how it could be narrower (`suggestions`, with real values to offer where a
    list gave some), what a reviewer is shown as wider than it needs to be (`flags`), and
    what a reviewer and the agent's Access page show. `scope` is the scope as it is kept."""

    ok: bool = False
    problems: list[dict] = field(default_factory=list)
    suggestions: list[dict] = field(default_factory=list)
    flags: list[dict] = field(default_factory=list)
    said: str = ""
    opens: list[dict] = field(default_factory=list)
    does_not_open: list[str] = field(default_factory=list)
    expires: str | None = None
    days: int | None = None
    term: str = NO_END
    shape: str | None = None
    scope: dict | None = None

    def answer(self) -> dict:
        return {"ok": self.ok, "shape": self.shape, "problems": self.problems, "suggestions": self.suggestions,
                "flags": self.flags, "said": self.said,
                "opens": self.opens, "does_not_open": self.does_not_open, "days": self.days, "expires": self.expires,
                "term": self.term, "scope": self.scope}


def described(action: Any) -> dict:
    """A shape as an assistant is told it: what it is, what it takes, how long it may last."""
    shape = action.shape
    return {"shape": action.name, "label": action.label or action.name, "description": action.description,
            "say": shape.say, "does_not_open": list(shape.nots),
            "dimensions": [d.described() for d in shape.dimensions],
            "days": {"default": None, "min": DAYS[0], "max": DAYS[1]}}


def check(cat: Any, names: Any, scope: Any, *, reason: Any, days: Any = None, widened_because: Any = None,
          vendor: str | None = None, ceiling: Iterable[str] | None = None, connection: str = "the connection",
          lister: Callable[[Dimension, str, dict], str | None] | None = None,
          offers: Callable[[Dimension, dict], list[dict]] | None = None,
          now: datetime | None = None) -> Checked:
    """Whether a scoped request may be filed, what would make it narrower, and what it
    would open. The one place "as narrow as it can be" is said: the check route, filing
    and a reviewer's narrowing all ask this.

    It refuses only what is not a real request: a shape that is not offered, a scope that
    cannot be read, a value of a `listed` dimension that is not there, text a pattern does
    not take, no reason, days outside `DAYS`. Everything else is guidance: a required
    dimension left out, every value asked for where real ones can be named, more values
    than `max`, a value outside its parent and a wildcard are each a flag a reviewer is
    shown and a suggestion of the narrower request, and the request may still be filed. A
    dimension that is left out is the whole of it.

    `names` is the shapes the request names (one), `scope` what it says for each dimension
    (`{dimension: [values]}`), `vendor` and `ceiling` the connection's.
    `lister(dimension, value, where)` reads one value of a `listed` dimension with the
    connection's own access: its label when it is there ("" for one with no label), None
    when it is not, a `ListError` when it could not be read; with no lister a listed value
    cannot be checked and is refused. `offers(dimension, where)` reads some real values of
    a `listed` dimension, `{value, label}` each, for a suggestion to offer (None: a
    suggestion names none). `days` is the end asked for, None for none."""
    out = Checked()

    def problem(dimension: str | None, sentence: str) -> None:
        out.problems.append({"dimension": dimension, "sentence": sentence})

    def flag(dimension: str | None, sentence: str, value: str | None = None) -> None:
        out.flags.append({"dimension": dimension, "sentence": sentence, **({"value": value} if value is not None else {})})

    def suggest(d: Dimension | None, sentence: str, offer: bool = False) -> None:
        values: list[dict] = []
        if offer and d is not None and d.values == "listed" and offers is not None:
            try:
                values = list(offers(d, dict(where)))
            except ListError:
                values = []
        out.suggestions.append({"dimension": d.name if d is not None else None, "sentence": sentence,
                                **({"values": values} if values else {})})

    names = [names] if isinstance(names, str) else list(names or [])
    if len(names) != 1:
        problem(None, "a request for a change names one shape: file one request for each" if names
                else "a request for a change names the shape it asks for")
        return out
    name = names[0]
    action = cat.action(name) if isinstance(name, str) else None
    shape: Shape | None = getattr(action, "shape", None)
    if shape is None:
        problem(None, f"{str(name)[:64]} is not offered yet: no change of that name can be asked for this way")
        return out
    out.shape, out.does_not_open = action.name, list(shape.nots)
    label = action.label or action.name
    if vendor is not None and action.vendor != vendor:
        problem(None, f"{label} is a change on {action.vendor}, and {connection} is {vendor}")
    elif ceiling is not None and action.name not in set(ceiling):
        problem(None, f"{connection} grants nothing to agents as it is saved, so {label} cannot be asked for on "
                      "it: an admin saves the connection with what agents may hold there")
    where: dict[str, list[str]] = {}
    labels: dict[str, dict[str, str]] = {}
    clean = isinstance(scope, dict)
    if not clean:
        problem(None, f"scope names, for each thing {label} is narrowed by, the values asked for: "
                      f"{', '.join(d.name for d in shape.dimensions)}")
        scope = {}
    for key in scope:
        if not isinstance(key, str) or shape.dimension(key) is None:
            clean = False
            problem(str(key)[:32], f"{str(key)[:32]} is not something {label} is narrowed by; it takes "
                                   f"{', '.join(d.name for d in shape.dimensions)}")
    for d in shape.dimensions:
        given = scope.get(d.name)
        values = [] if given is None else _values(given)
        if values is None:
            clean = False
            problem(d.name, f"{d.name} takes text: one value, or a list of them, each at most {VALUE_MAX} characters")
            continue
        every = next((v for v in values if v.lower() in EVERYTHING or "*" in v), None) if d.values == "listed" else None
        if every is not None:
            # Every one of them was asked for where real ones can be named: the dimension is left open.
            flag(d.name, f"{d.name} was given as {every[:80]}: this request is for {d.absent}", every)
            suggest(d, f"name each {d.name} the agent needs, at most {d.max}", offer=True)
            continue
        if not values:
            if d.required:
                flag(d.name, f"no {d.name} named: this request is for {d.absent}")
                suggest(d, f"name each {d.name} the agent needs, at most {d.max}", offer=True)
            else:
                suggest(d, f"{d.name} can make this narrower. {d.about}")
            continue
        if len(values) > d.max:
            flag(d.name, f"{len(values)} {d.name}s named: a request is meant to name at most {d.max}")
            suggest(d, f"name at most {d.max} {d.name}s in one request, and file a second request for the rest")
        kept: list[str] = []
        for value in values:
            shown = value if len(value) <= 80 else value[:80] + "..."
            if d.values == "listed":
                if lister is None:
                    problem(d.name, f"the {d.name}s could not be read to check {shown}: {connection} cannot list them")
                    continue
                try:
                    found = lister(d, value, dict(where))
                except ListError as exc:
                    problem(d.name, f"the {d.name}s could not be read to check {shown}: {exc}")
                    continue
                if found is None:
                    problem(d.name, f"{shown} is not a {d.name} this agent's access on {connection} can change: list "
                                    "them and pick from the list")
                    continue
                if found:
                    labels.setdefault(d.name, {})[value] = found
            elif d.values == "enum":
                if value not in d.enum:
                    problem(d.name, f"{d.name} is one of {', '.join(d.enum)}, not {shown}")
                    continue
            else:
                if "*" in value and d.wildcard != "flagged":
                    problem(d.name, f"{d.name} {shown} is a wildcard, which this change does not take: name each one")
                    continue
                why = d.pattern.takes(value)
                if why:
                    problem(d.name, f"{d.name} {shown} cannot be asked for: {why}. One looks like {d.example}")
                    continue
                if d.inside:
                    parents = [*(_values(scope.get(d.under)) or []), *(labels.get(d.under) or {}).values()]
                    fits = value.endswith if d.inside == "suffix" else value.startswith
                    if parents and not any(fits(parent) for parent in parents):
                        flag(d.name, f"{d.name} {shown} lies outside the {d.under} asked for", value)
                        suggest(d, f"a {d.name} is expected to {'end' if d.inside == 'suffix' else 'start'} with "
                                   f"its {d.under}")
                if "*" in value:
                    flag(d.name, f"{d.name} {shown} stands for more than one {d.name}", value)
                    suggest(d, f"name each {d.name} the agent needs in place of {shown}")
            kept.append(value)
        if len(kept) != len(values):
            clean = False
        if kept:
            where[d.name] = kept
    because = widened_because.strip() if isinstance(widened_because, str) else ""
    if out.flags and not because:
        flag(None, "no reason given for the wider scope")
        suggest(None, "say in widened_because why the wider scope is needed, or make the request narrower")
    # What a family says of every request of the shape, whatever its scope: shown to the
    # reviewer, and nothing a request can answer by being narrower.
    for sentence in getattr(family_of(shape), "notes", lambda *_: ())(action.extra, shape, where):
        flag(None, sentence)
    if not isinstance(reason, str) or not reason.strip():
        problem(None, "a request says why the agent needs this, in a sentence a reviewer can read")
    try:
        out.days = days_of(days)
        end = ends(out.days, now or datetime.now(UTC))
        out.expires = _stamp(end) if end else None
        out.term = term(out.days, out.expires)
    except ScopeError as exc:
        problem(None, str(exc))
    if clean:
        out.scope = {"v": SCOPE_VERSION, "where": where, "labels": labels, "flags": list(out.flags),
                     "widened_because": because or None, "days": out.days}
        out.said = said(shape, out.scope)
        out.opens = family_of(shape).opens(action.extra, shape, out.scope)
    out.ok = not out.problems
    return out


def narrower(doc: dict, where: Any) -> dict[str, list[str]]:
    """What a reviewer's `where` leaves of a filed scope, as `{dimension: [values]}`: for a
    dimension the request named, some of its values and none that were not asked for; for
    one the request left open, the values the reviewer holds it to, which is narrowing
    too. Anything else is a `ScopeError`: a dimension the request named cannot be left
    out, since the grant would then be wider than what was asked."""
    filed = doc.get("where") or {}
    if not isinstance(where, dict):
        raise ScopeError("scope names, for each dimension, the values that stay")
    out: dict[str, list[str]] = {}
    for name, asked in filed.items():
        values = _values(where.get(name)) if name in where else None
        if not values:
            raise ScopeError(f"{name} keeps at least one of the values asked for: without it the grant would be "
                             "wider than the request")
        extra = next((v for v in values if v not in asked), None)
        if extra is not None:
            raise ScopeError(f"a reviewer removes values and adds none: {extra[:80]} was not asked for as {name}")
        out[name] = values
    for name, given in where.items():
        if name not in filed and given not in (None, [], ""):
            out[str(name)] = given
    return out


def shown(action: Any, doc: Any) -> dict:
    """What a listing says of a scoped row: the line, the exact things it opens, what it
    does not. A row whose shape the catalogue no longer has says so by opening nothing."""
    shape: Shape | None = getattr(action, "shape", None)
    if shape is None or not isinstance(doc, dict):
        return {"said": "", "opens": [], "does_not_open": []}
    return {"said": said(shape, doc), "opens": family_of(shape).opens(action.extra, shape, doc),
            "does_not_open": list(shape.nots)}


def settle(checked: Checked, action: Any) -> None:
    """Make a checked request say what its scope now is, after a family's reader added to
    it: whether it may be filed, the flag for a wider scope given with no reason, the flags
    the scope keeps, the line and what it opens."""
    doc = checked.scope
    asks = "no reason given for the wider scope"
    checked.flags = [f for f in checked.flags if f.get("sentence") != asks]
    checked.suggestions = [s for s in checked.suggestions if not str(s.get("sentence")).startswith("say in widened_because")]
    if any(f.get("dimension") for f in checked.flags) and not doc.get("widened_because"):
        checked.flags.append({"dimension": None, "sentence": asks})
        checked.suggestions.append({"dimension": None, "sentence": "say in widened_because why the wider scope is "
                                                                   "needed, or make the request narrower"})
    doc["flags"] = list(checked.flags)
    checked.said = said(action.shape, doc)
    checked.opens = family_of(action.shape).opens(action.extra, action.shape, doc)
    checked.ok = not checked.problems


# Families that live in a module of their own name themselves in `FAMILIES` when they are
# read. Here, at the end: each reads this module.
import bab.aws_scopes
import bab.carried  # noqa: F401
