"""The catalogue: resource levels + actions. The OpenFGA model is generated from it.

Humans (later: the console) edit the catalogue. Nobody hand-edits the model.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from bab import shapes
from bab.shapes import Shape

log = logging.getLogger(__name__)

TIERS = ("read", "mutate", "destroy")
# Per tier: how long a minted lease lives, and how long a grant stays valid (None = standing).
TIER_DEFAULTS: dict[str, tuple[int, int | None]] = {
    "read": (3600, None),
    "mutate": (3600, 30),
    "destroy": (1800, 7),
}
IDENT = re.compile(r"^[a-z][a-z0-9_]*$")
# Relations the generator emits itself; an action may not collide with them.
RESERVED = {"member", "team", "owner", "approver", "user", "agent"}
# What kind of level an action is: `all` is every read a vendor has, `area` is a part of them.
LEVELS = ("all", "area")


class CatalogueError(ValueError):
    """The catalogue is structurally wrong."""


@dataclass(frozen=True)
class Action:
    name: str
    tier: str
    description: str = ""
    global_: bool = False  # may be granted to every agent at once (agent:*)
    group: str = ""  # display grouping in a console (the vendor's own section), never a relation
    vendor: str = ""  # which integration family this permission belongs to (aws, datadog, github)
    extra: dict = field(default_factory=dict)  # minter data (e.g. aws: {"iam": ["ec2:Describe*"]})
    label: str = ""  # a short display name for a console ("Review pull requests"); "" = show the name
    # The room may allow this one itself on an agent's own repository set (the service's
    # POST /requests/decide), with no reviewer. Read tier only: a default never mutates.
    room_default: bool = False
    # A level: one permission that stands for several. `covers` names the read permissions
    # of the same vendor it includes; `level` says which kind it is ("all" or "area") and is
    # "" for an ordinary permission. Holding a level is holding everything it covers
    # (`Catalogue.expanded`). A grant, a request and the model keep the level's own name.
    covers: tuple[str, ...] = ()
    level: str = ""
    # Kept for the grants that name it, and no longer offered to a person choosing access.
    hidden: bool = False
    # A write shape (`extra.shape`, bab/shapes.py), read and checked: the permission is
    # never granted whole, only for a scope that names what the change is for. None for
    # any other permission.
    shape: Shape | None = None

    @property
    def gated(self) -> str:
        return f"{self.name}_gated"


VENDOR_KINDS = ("cloud", "service")
# How write access is asked for on a vendor's connections (`vendors.<name>.write`, and a
# connection's own `spec.write`). `choice`: the vendor's whole write permissions are offered
# and asked for as ordinary permissions, ticked, reviewed and granted whole. `assistant`:
# write is asked for one change at a time, by its scope (the vendor's write shapes), and
# the whole write permissions are not offered. A catalogue that does not say is `choice`.
WRITE_WAYS = ("choice", "assistant")

# ---- a vendor's API, said as data (`vendors.<name>.rest`) --------------------------
# How a token is sent: `Authorization: <scheme> <token>`. A closed set.
AUTH_SCHEMES = ("Bearer", "SSWS")
# A vendor that takes its token alone in a header of its own: `<header>: <token>`. A closed
# set too, so a catalogue picks one of these and can never name a header itself.
AUTH_HEADERS = ("Fastly-Key",)
API_KEYS = ("scope", "write_scope", "about", "hosts", "connect", "lease", "auth", "agent_in_user_agent", "page",
            "error_text", "smaller")
# A host that is never a vendor's, whatever a catalogue or a connection says: this machine,
# a name inside a cluster or a private network. A suffix may not end with one of these, and
# neither may a host.
CLOSED_HOSTS = (".svc", ".local", ".internal", ".localhost")
_SCOPE = re.compile(r"^[a-z][a-z0-9_-]{0,31}:[a-z][a-z0-9_-]{0,31}$")
# A suffix a connection's host must end with: at least two names after its leading dot, the
# last of them letters, so no suffix is a whole top-level domain or the end of an address
# written in numbers.
_HOST_SUFFIX = re.compile(r"^(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+\.[a-z]{2,24}$")
_HOST_LABEL = re.compile(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?")
# A host named whole, for a vendor whose API is at the same addresses for every room: two
# names or more, the last of them letters.
_HOST_NAME = re.compile(r"^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$")
_FIELD = re.compile(r"^[a-z][a-z0-9_]{0,31}$")
_CURSOR_NAME = re.compile(r"^[A-Za-z][A-Za-z0-9_.-]{0,63}$")
ABOUT_MAX = 600
SMALLER_MAX = 200


@dataclass(frozen=True)
class Api:
    """What a catalogue says a vendor's API is like, read and checked: enough for a toolset
    to be built from the vendor's permissions with no code of the vendor's own
    (bab/service/rest.py `toolset_for`) and for a connection's token to be kept
    (bab/service/minters.py `KeptTokenMinter`).

    `scope` is what a gateway asks of an agent for the toolset and `write_scope` for its one
    tool that changes things ("" when none is said); `about` is the toolset in a sentence.
    `auth` is how the token is sent: a scheme of `AUTH_SCHEMES` after `Authorization`, or one
    of `AUTH_HEADERS`, the header the token rides in alone.
    `agent_in_user_agent` puts the calling agent's name in each call's User-Agent.
    A next page is named by the `Link` header's `rel="next"`, from which only the query
    parameters in `page_link` are lifted, or by the body key `page_token`. `error_text` is
    where the vendor's own sentence is in the body of an error, as a path of keys, and
    `smaller` how an answer that is too long is made smaller, in the vendor's own words
    ("": the words every such toolset has).

    Where the token comes from is one of two things. `connect`: a room hands one token over
    and bab keeps it. `keep` names the fields of that credential, `host` the key of the
    connection's settings that holds its host, and `hosts` are the suffixes that host must
    end with, each with its leading dot. A `connect` that names no `host` is for a vendor
    whose API is at the same addresses for every room (`host` is ""): its `hosts` are named
    whole, as a leased vendor's are. `lease`: a minter of the vendor's own makes a
    token for each lease and nothing is kept (`keep` is empty, `host` is ""). `who` is the
    field of such a lease's credential that names who the vendor sees a call as, and
    `hosts` are the vendor's hosts named whole: every base is on one of them, and nothing
    of an address comes from a connection (`fixed`)."""

    scope: str
    write_scope: str
    about: str
    hosts: tuple[str, ...]
    keep: tuple[str, ...]
    host: str
    auth: str
    agent_in_user_agent: bool = False
    page_link: tuple[str, ...] = ()
    page_token: str = ""
    error_text: tuple[str, ...] = ()
    who: str = ""
    smaller: str = ""

    @property
    def leased(self) -> bool:
        """The vendor's own minter makes a token for each lease, and bab keeps none."""
        return not self.keep

    @property
    def fixed(self) -> bool:
        """The vendor's hosts are named whole: the same addresses for every room, so no
        connection has a host of its own. A leased vendor, or a kept token with no `host`."""
        return self.leased or not self.host

    def host_of(self, value) -> str | None:
        """`value` when it is a host of this vendor's and nothing more: exactly one name
        before one of the suffixes, in lower case. Anything else is None: a scheme, a port,
        a user, a path, an address written in numbers, a name with a dot in it. For a
        vendor whose hosts are named whole, it is one of them as it is written."""
        if not isinstance(value, str) or value.endswith(CLOSED_HOSTS) or value.rsplit(".", 1)[-1].isdigit():
            return None
        if self.fixed:
            return value if value in self.hosts else None
        for suffix in self.hosts:
            if value.endswith(suffix) and _HOST_LABEL.fullmatch(value[:-len(suffix)]):
                return value
        return None


def _api(vname: str, raw: dict) -> Api:
    """`vendors.<vname>.rest` as an `Api`. Each thing wrong with it is one line."""
    def bad(said: str) -> CatalogueError:
        return CatalogueError(f"vendor {vname!r}: rest {said}")

    unknown = sorted(set(map(str, raw)) - set(API_KEYS))
    if unknown:
        raise bad(f"has a key nothing reads: {unknown[0]} (it takes {', '.join(API_KEYS)})")
    scope, write_scope = raw.get("scope"), raw.get("write_scope") or ""
    if not isinstance(scope, str) or not _SCOPE.match(scope):
        raise bad("scope must be the scope a gateway asks for, e.g. acme:read")
    if not isinstance(write_scope, str) or (write_scope and not _SCOPE.match(write_scope)) or write_scope == scope:
        raise bad("write_scope must be a scope of its own, e.g. acme:write")
    about = raw.get("about")
    if not isinstance(about, str) or not about.strip() or len(about) > ABOUT_MAX:
        raise bad(f"about must say what the toolset is, in at most {ABOUT_MAX} characters")
    hosts, connect, lease = raw.get("hosts"), raw.get("connect"), raw.get("lease")
    if connect is not None and lease is not None:
        raise bad("says both connect and lease: a token is kept for a connection, or made for each lease, not both")

    def whole() -> None:
        if not isinstance(hosts, list) or not hosts or not all(
                isinstance(h, str) and _HOST_NAME.match(h) and not h.endswith(CLOSED_HOSTS) for h in hosts):
            raise bad("hosts must each be a whole host name in lower case, e.g. api.example.com, and none inside a "
                      "cluster or a private network")

    if lease is not None:
        # The vendor's own minter makes the token. Its hosts are the same for every room,
        # so they are named whole and nothing of an address is a connection's to say.
        if not isinstance(lease, dict) or set(map(str, lease)) != {"who"} or not isinstance(lease["who"], str) \
                or not _FIELD.match(lease["who"]):
            raise bad("lease must be {who}: the field of a lease's credential that names who the vendor sees a "
                      "call as, e.g. account")
        whole()
        keep, host, who = (), "", lease["who"]
    elif isinstance(connect, dict) and set(map(str, connect)) == {"keep"}:
        # A token is kept, and the vendor's API is at the same addresses for every room:
        # the connection has no host of its own, so the hosts are named whole here too.
        if connect["keep"] != ["token"]:
            raise bad("connect.keep must be [token]: one token is what is kept for such a vendor")
        whole()
        keep, host, who = ("token",), "", ""
    else:
        if not isinstance(hosts, list) or not hosts or not all(
                isinstance(h, str) and _HOST_SUFFIX.match(h) and not h.endswith(CLOSED_HOSTS) for h in hosts):
            raise bad("hosts must each be a suffix with its leading dot and at least two names, e.g. .example.com, "
                      "and none inside a cluster or a private network")
        if not isinstance(connect, dict) or set(map(str, connect)) != {"keep", "host"}:
            raise bad("connect must be {keep, host}: the credential fields a room hands over, and the key of a "
                      "connection's settings that holds its host; or {keep} alone for a vendor whose hosts are "
                      "named whole")
        if connect["keep"] != ["token"]:
            raise bad("connect.keep must be [token]: one token is what is kept for such a vendor")
        if not isinstance(connect["host"], str) or not _FIELD.match(connect["host"]):
            raise bad("connect.host must name a key of a connection's settings, e.g. domain")
        keep, host, who = ("token",), connect["host"], ""
    auth = raw.get("auth")
    if auth not in (*AUTH_SCHEMES, *AUTH_HEADERS):
        raise bad(f"auth must be one of {', '.join(AUTH_SCHEMES)}, or a header that takes the token alone: "
                  f"{', '.join(AUTH_HEADERS)}")
    named = raw.get("agent_in_user_agent", False)
    if not isinstance(named, bool):
        raise bad("agent_in_user_agent must be true or false")
    page = raw.get("page") or {}
    link, token = (page.get("link"), page.get("token")) if isinstance(page, dict) else (None, None)
    if (not isinstance(page, dict) or set(map(str, page)) - {"link", "token"} or (link is not None and token is not None)
            or (link is not None and not (isinstance(link, list) and link and all(
                isinstance(n, str) and _CURSOR_NAME.match(n) for n in link)))
            or (token is not None and not (isinstance(token, str) and _CURSOR_NAME.match(token)))):
        raise bad("page must be {link: [the query parameters lifted from the Link header's next]} or "
                  "{token: the body key that holds the next page's token}")
    error_text = raw.get("error_text") or ""
    if not isinstance(error_text, str) or (error_text and not all(_CURSOR_NAME.match(k) for k in error_text.split("."))):
        raise bad("error_text must be the key of the vendor's own sentence in an error, e.g. error.message")
    smaller = raw.get("smaller") or ""
    if not isinstance(smaller, str) or len(smaller) > SMALLER_MAX or "\n" in smaller:
        raise bad(f"smaller must say how an answer that is too long is made smaller, in at most {SMALLER_MAX} "
                  "characters on one line")
    return Api(scope=scope, write_scope=write_scope, about=about.strip(), hosts=tuple(hosts), keep=keep,
               host=host, auth=auth, agent_in_user_agent=named, page_link=tuple(link or ()),
               page_token=token or "", error_text=tuple(error_text.split(".")) if error_text else (),
               who=who, smaller=smaller.strip())


@dataclass(frozen=True)
class Vendor:
    """A family of integrations. A `cloud` is connected one account, project or
    subscription at a time (`account` names that unit the vendor's way); a
    `service` is one connection whose read capabilities its own API exposes."""

    name: str
    kind: str = "service"
    label: str = ""
    account: str = ""  # cloud only: "account" | "project" | "subscription"
    # What the vendor's API is like, for a toolset that is built from the catalogue
    # (bab/service/rest.py): the mapping under `vendors.<name>.rest` as it was written, and
    # `api`, the same read and checked (None for a vendor that says nothing). No route
    # shows either.
    rest: dict = field(default_factory=dict)
    api: Api | None = None
    # How write is asked for on this vendor's connections unless one says otherwise: one of
    # `WRITE_WAYS`. What holds on a connection is `Catalogue.write_of`, never this alone.
    write: str = "choice"


@dataclass(frozen=True)
class Tier:
    name: str
    lease_seconds: int
    validity_days: int | None  # None = a grant on this tier never expires on its own


@dataclass(frozen=True)
class Catalogue:
    resources: tuple[str, ...]  # root first; each level inherits from its parent
    actions: tuple[Action, ...] = field(default_factory=tuple)
    tiers: tuple[Tier, ...] = field(default_factory=lambda: tuple(
        Tier(n, lease, days) for n, (lease, days) in TIER_DEFAULTS.items()))
    vendors: tuple[Vendor, ...] = field(default_factory=tuple)

    def action(self, name: str) -> Action | None:
        return next((a for a in self.actions if a.name == name), None)

    def tier(self, name: str) -> Tier:
        return next(t for t in self.tiers if t.name == name)

    def for_vendor(self, vendor: str) -> tuple[Action, ...]:
        return tuple(a for a in self.actions if a.vendor == vendor)

    def shapes_for(self, vendor: str) -> tuple[Action, ...]:
        """The vendor's write shapes: the permissions that are granted for a scope and never whole."""
        return tuple(a for a in self.actions if a.vendor == vendor and a.shape is not None)

    def whole_writes(self, vendor: str) -> tuple[Action, ...]:
        """The vendor's whole write permissions: each one above the read tier that carries
        no shape, so it is granted whole or not at all."""
        return tuple(a for a in self.actions if a.vendor == vendor and a.tier != "read" and a.shape is None)

    def write_of(self, vendor: str, *said) -> str:
        """How write is asked for on one connection of `vendor`, `choice` or `assistant`:
        the one place the effective value is computed. `said` is what the connection says,
        its own `spec.write` first and then its parent's; the first of them that is one of
        `WRITE_WAYS` is taken, and with none the vendor's own default.

        A vendor with no shape is always `choice`, whatever its entry or a connection
        says: `assistant` with no change to ask for would leave no way to get write access."""
        if not self.shapes_for(vendor):
            return "choice"
        return next((way for way in said if way in WRITE_WAYS), self.vendor(vendor).write)

    def not_offered(self, vendor: str, write: str) -> tuple[str, ...]:
        """The vendor's permissions a connection does not offer because of how write is
        asked for there (`write`, as `write_of` answers): every whole write permission on
        an `assistant` connection, none on a `choice` one. A permission the catalogue
        marks `hidden` is not offered anywhere, and says so itself."""
        return tuple(a.name for a in self.whole_writes(vendor)) if write == "assistant" else ()

    def expanded(self, names) -> tuple[str, ...]:
        """`names` and everything a level among them covers, each once, a level before what
        it covers. This is the one place a level becomes the permissions it stands for:
        whatever asks "does the agent hold X" asks it of this. A name the catalogue does
        not know is passed on as it came."""
        out: dict[str, None] = {}
        for name in names:
            out.setdefault(name)
            act = self.action(name)
            for covered in (act.covers if act is not None else ()):
                out.setdefault(covered)
        return tuple(out)

    def levels_covering(self, name: str) -> tuple[str, ...]:
        """The levels that cover `name`, an area before the vendor's `all`: what else may be
        held, or asked for, in its place."""
        found = [a for a in self.actions if name in a.covers]
        return tuple(a.name for a in sorted(found, key=lambda a: a.level != "area"))

    def vendor(self, name: str) -> Vendor:
        """The vendor's entry, or a plain `service` one for a vendor only the actions name."""
        return next((v for v in self.vendors if v.name == name), Vendor(name, "service", name))

    def vendor_names(self) -> tuple[str, ...]:
        seen = [v.name for v in self.vendors]
        for a in self.actions:
            if a.vendor and a.vendor not in seen:
                seen.append(a.vendor)
        return tuple(seen)

    @property
    def root(self) -> str:
        return self.resources[0]

    @classmethod
    def from_dict(cls, raw: dict) -> Catalogue:
        resources = tuple(raw.get("resources") or ())
        if not resources:
            raise CatalogueError("resources must list at least one level (root first)")
        for r in resources:
            if not IDENT.match(r) or r in RESERVED:
                raise CatalogueError(f"bad resource name {r!r}")
        if len(set(resources)) != len(resources):
            raise CatalogueError("duplicate resource level")

        actions: list[Action] = []
        for entry in raw.get("actions") or ():
            name = entry.get("name", "")
            if not IDENT.match(name) or name in RESERVED or name in resources:
                raise CatalogueError(f"bad action name {name!r}")
            if name.startswith("ceiling_") or name.endswith("_gated"):
                raise CatalogueError(f"action {name!r} collides with a generated relation")
            tier = entry.get("tier")
            if tier not in TIERS:
                raise CatalogueError(f"action {name!r}: tier must be one of {TIERS}, got {tier!r}")
            extra = entry.get("extra") or {}
            if not isinstance(extra, dict):
                raise CatalogueError(f"action {name!r}: extra must be a mapping")
            room_default = entry.get("room_default", False)
            if not isinstance(room_default, bool):
                raise CatalogueError(f"action {name!r}: room_default must be true or false")
            if room_default and tier != "read":
                raise CatalogueError(f"action {name!r}: room_default is for the read tier, not {tier}")
            covers = entry.get("covers") or ()
            if not isinstance(covers, (list, tuple)) or not all(isinstance(c, str) for c in covers):
                raise CatalogueError(f"action {name!r}: covers must be a list of permission names")
            level = entry.get("level") or ""
            if level not in ("", *LEVELS):
                raise CatalogueError(f"action {name!r}: level must be one of {LEVELS}, got {level!r}")
            hidden = entry.get("hidden", False)
            if not isinstance(hidden, bool):
                raise CatalogueError(f"action {name!r}: hidden must be true or false")
            shape = None
            if "shape" in extra:
                if covers or level or entry.get("global"):
                    raise CatalogueError(f"action {name!r}: shape is for a permission that is not a level and not "
                                         "granted to every agent at once")
                try:
                    shape = shapes.parse(tier, extra)
                except shapes.ShapeError as exc:
                    raise CatalogueError(f"action {name!r}: shape {exc}") from None
            actions.append(Action(name, tier, entry.get("description", ""), bool(entry.get("global")),
                                  str(entry.get("group", "") or ""), str(entry.get("vendor", "") or ""),
                                  dict(extra), str(entry.get("label", "") or ""), room_default,
                                  tuple(dict.fromkeys(covers)), level, hidden, shape))
        names = [a.name for a in actions]
        if len(set(names)) != len(names):
            raise CatalogueError("duplicate action name")
        _check_levels(actions)
        _check_shapes(actions)

        overrides = raw.get("tiers") or {}
        for t in overrides:
            if t not in TIERS:
                raise CatalogueError(f"tiers: unknown tier {t!r}")
        tiers = []
        for t, (lease, days) in TIER_DEFAULTS.items():
            o = overrides.get(t) or {}
            lease = int(o.get("lease_seconds", lease))
            days = o.get("validity_days", days)
            days = None if days in (None, "standing") else int(days)
            if lease <= 0 or (days is not None and days <= 0):
                raise CatalogueError(f"tiers.{t}: lease_seconds and validity_days must be positive")
            tiers.append(Tier(t, lease, days))
        vendors: list[Vendor] = []
        for vname, spec in (raw.get("vendors") or {}).items():
            spec = spec or {}
            if not IDENT.match(str(vname)):
                raise CatalogueError(f"bad vendor name {vname!r}")
            kind = str(spec.get("kind", "service"))
            if kind not in VENDOR_KINDS:
                raise CatalogueError(f"vendor {vname!r}: kind must be one of {VENDOR_KINDS}, got {kind!r}")
            rest = spec.get("rest") or {}
            if not isinstance(rest, dict):
                raise CatalogueError(f"vendor {vname!r}: rest must be a mapping")
            write = spec.get("write", "choice")
            if write not in WRITE_WAYS:
                raise CatalogueError(f"vendor {vname!r}: write must be one of {WRITE_WAYS}, got {write!r}")
            vendors.append(Vendor(str(vname), kind, str(spec.get("label") or vname), str(spec.get("account") or ""),
                                  dict(rest), _api(str(vname), rest) if rest else None, write))
        log.debug("catalogue: %d levels, %d actions, %d vendors", len(resources), len(actions), len(vendors))
        return cls(resources, tuple(actions), tuple(tiers), tuple(vendors))


def _check_levels(actions: list[Action]) -> None:
    """A level is a read permission that covers other read permissions of its own vendor,
    none of them a level; a vendor has one `all` at most. Anything else is one line."""
    by_name = {a.name: a for a in actions}
    every: dict[str, str] = {}
    for a in actions:
        if a.level and not a.covers:
            raise CatalogueError(f"action {a.name!r}: a level must say what it covers")
        if a.covers and not a.level:
            raise CatalogueError(f"action {a.name!r}: covers is for a level; say level: all or level: area")
        if not a.level:
            continue
        if a.tier != "read":
            raise CatalogueError(f"action {a.name!r}: a level is for the read tier, not {a.tier}")
        for name in a.covers:
            covered = by_name.get(name)
            if covered is None:
                raise CatalogueError(f"action {a.name!r}: covers {name!r}, which is not in the catalogue")
            if covered.vendor != a.vendor:
                raise CatalogueError(f"action {a.name!r}: covers {name!r}, which belongs to "
                                     f"{covered.vendor or 'no vendor'}, not {a.vendor or 'no vendor'}")
            if covered.tier != "read":
                raise CatalogueError(f"action {a.name!r}: covers {name!r}, which is {covered.tier}; a level covers reads")
            if covered.level:
                raise CatalogueError(f"action {a.name!r}: covers {name!r}, which is itself a level")
        if a.level == "all":
            if a.vendor in every:
                raise CatalogueError(f"action {a.name!r}: {a.vendor or 'no vendor'} already has an all level, "
                                     f"{every[a.vendor]!r}")
            every[a.vendor] = a.name


def _check_shapes(actions: list[Action]) -> None:
    """What a shape says of another permission: the read its listed values are read
    through is a read permission of the same vendor that opens the paths the list names.
    Anything else is one line."""
    by_name = {a.name: a for a in actions}
    for a in actions:
        if a.shape is None:
            continue
        try:
            shapes.family_of(a.shape).through(a.shape, by_name, a.vendor)
        except shapes.ShapeError as exc:
            raise CatalogueError(f"action {a.name!r}: shape {exc}") from None


def load(path: str | Path) -> Catalogue:
    with open(path) as fh:
        return Catalogue.from_dict(yaml.safe_load(fh) or {})
