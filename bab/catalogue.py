"""The catalogue: resource levels + actions. The OpenFGA model is generated from it.

Humans (later: the console) edit the catalogue. Nobody hand-edits the model.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from pathlib import Path

import yaml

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

    @property
    def gated(self) -> str:
        return f"{self.name}_gated"


VENDOR_KINDS = ("cloud", "service")

# ---- a vendor's API, said as data (`vendors.<name>.rest`) --------------------------
# How a token is sent: `Authorization: <scheme> <token>`. A closed set.
AUTH_SCHEMES = ("Bearer", "SSWS")
API_KEYS = ("scope", "write_scope", "about", "hosts", "connect", "auth", "agent_in_user_agent", "page", "error_text")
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
_FIELD = re.compile(r"^[a-z][a-z0-9_]{0,31}$")
_CURSOR_NAME = re.compile(r"^[A-Za-z][A-Za-z0-9_.-]{0,63}$")
ABOUT_MAX = 600


@dataclass(frozen=True)
class Api:
    """What a catalogue says a vendor's API is like, read and checked: enough for a toolset
    to be built from the vendor's permissions with no code of the vendor's own
    (bab/service/rest.py `toolset_for`) and for a connection's token to be kept
    (bab/service/minters.py `KeptTokenMinter`).

    `scope` is what a gateway asks of an agent for the toolset and `write_scope` for its one
    tool that changes things ("" when none is said); `about` is the toolset in a sentence.
    `hosts` are the suffixes a connection's host must end with, each with its leading dot.
    `keep` names the fields of the credential a room hands over, and `host` the key of the
    connection's settings that holds its host. `auth` is how the token is sent.
    `agent_in_user_agent` puts the calling agent's name in each call's User-Agent.
    A next page is named by the `Link` header's `rel="next"`, from which only the query
    parameters in `page_link` are lifted, or by the body key `page_token`. `error_text` is
    where the vendor's own sentence is in the body of an error, as a path of keys."""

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

    def host_of(self, value) -> str | None:
        """`value` when it is a host of this vendor's and nothing more: exactly one name
        before one of the suffixes, in lower case. Anything else is None: a scheme, a port,
        a user, a path, an address written in numbers, a name with a dot in it."""
        if not isinstance(value, str) or value.endswith(CLOSED_HOSTS) or value.rsplit(".", 1)[-1].isdigit():
            return None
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
    hosts = raw.get("hosts")
    if not isinstance(hosts, list) or not hosts or not all(
            isinstance(h, str) and _HOST_SUFFIX.match(h) and not h.endswith(CLOSED_HOSTS) for h in hosts):
        raise bad("hosts must each be a suffix with its leading dot and at least two names, e.g. .example.com, "
                  "and none inside a cluster or a private network")
    connect = raw.get("connect")
    if not isinstance(connect, dict) or set(map(str, connect)) != {"keep", "host"}:
        raise bad("connect must be {keep, host}: the credential fields a room hands over, and the key of a "
                  "connection's settings that holds its host")
    if connect["keep"] != ["token"]:
        raise bad("connect.keep must be [token]: one token is what is kept for such a vendor")
    if not isinstance(connect["host"], str) or not _FIELD.match(connect["host"]):
        raise bad("connect.host must name a key of a connection's settings, e.g. domain")
    auth = raw.get("auth")
    if auth not in AUTH_SCHEMES:
        raise bad(f"auth must be one of {', '.join(AUTH_SCHEMES)}")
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
    return Api(scope=scope, write_scope=write_scope, about=about.strip(), hosts=tuple(hosts), keep=("token",),
               host=connect["host"], auth=auth, agent_in_user_agent=named, page_link=tuple(link or ()),
               page_token=token or "", error_text=tuple(error_text.split(".")) if error_text else ())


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
            actions.append(Action(name, tier, entry.get("description", ""), bool(entry.get("global")),
                                  str(entry.get("group", "") or ""), str(entry.get("vendor", "") or ""),
                                  dict(extra), str(entry.get("label", "") or ""), room_default,
                                  tuple(dict.fromkeys(covers)), level, hidden))
        names = [a.name for a in actions]
        if len(set(names)) != len(names):
            raise CatalogueError("duplicate action name")
        _check_levels(actions)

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
            vendors.append(Vendor(str(vname), kind, str(spec.get("label") or vname), str(spec.get("account") or ""),
                                  dict(rest), _api(str(vname), rest) if rest else None))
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


def load(path: str | Path) -> Catalogue:
    with open(path) as fh:
        return Catalogue.from_dict(yaml.safe_load(fh) or {})
