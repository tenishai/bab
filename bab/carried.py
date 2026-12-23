"""Write shapes on a carried MCP server: these tools, with these arguments held to a scope.

bab carries an agent's call to a vendor's own MCP server, or to one a room connects, and
decides it by the tool's name (bab/service/app.py `carry`, `refused_calls`). A write shape
of this family (`bind.carried`) says which of the server's tools a scope opens and what
the scope holds each tool's arguments to, so a grant of it is for the repositories, the
projects or the tools a person approved and for nothing else the tool could reach.

`bind.carried` takes:

- `tools`: for each tool the shape opens, by the name the server lists it under, `hold`
  and, if wanted, `when`. `hold` is a list of rules, each naming one `argument` (or
  several, `arguments`, read as one text joined by `join`) and what it is held to:
  a `dimension`, so the argument is one of the scope's values for it, or with `pattern`
  text that fits the pattern made from one of them (`{value}` standing for the value, as
  in `{value}-[1-9][0-9]*`: an issue key of a granted project); or `enum`, a list the
  argument is one of whatever the scope says. `fold` compares without regard to case,
  `optional` lets a call leave the argument out, `like` is how a pattern is shown to a
  person (`{value}-123`) and `say` what a call is told when its text is not in the
  pattern's form. `when` names, for a dimension, the values one of which a scope must
  hold for the tool to be open under it: a scope that leaves the dimension out opens it.
- `named_by`, in place of `tools`: the dimension whose values are the tools a scope
  opens, for a server whose tools the catalogue cannot know. Nothing holds their
  arguments, and a request says so to its reviewer (`notes`).
- `whole`: the permissions that open the same tools without a scope, on a connection
  that has no tool rules to say so: a grant of one made before shapes opens what it did.
- `credential`: for a setting of the connection a credential is made from, the
  dimension whose values take its place when a credential is made for the shape, so the
  vendor holds the scope too (GitHub: `repositories`).

A `listed` dimension's `list` is `{from: connection, key}`: the values are the ones the
connection itself keeps under `key` (an agent's repository set, the tools a server marks
as changing something), read from the row and never from the vendor.

An argument is read by its name in any case, as a server may read it, and one that is
named twice that way cannot be read at all. A tool is matched as the carrier matches it:
whatever its case and the space around it. An argument that is left out, is not text, or
does not fit is not within the scope.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from bab import shapes
from bab.shapes import Dimension, ListError, Shape, ShapeError

NAME = "carried"
BIND_KEYS = ("tools", "named_by", "whole", "credential")
TOOL_KEYS = ("when", "hold")
HOLD_KEYS = ("argument", "arguments", "join", "dimension", "pattern", "enum", "fold", "optional", "like", "say")
LIST_KEYS = ("from", "key")
VALUE = "{value}"
# One listing answers at most this many values; past them it says it was cut.
VALUES_MAX = 50
SHOWN_MAX = 80
UNHELD = "arguments are not constrained: each tool named may be called with any arguments"
_TOOL = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}$")
_ARGUMENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_-]{0,63}$")
_SETTING = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
_BAD_TEXT = re.compile(r"[\x00-\x1f\x7f]")


class Twice(ValueError):
    """A call names one argument more than once, read whatever its case."""


class NoList(ListError):
    """A connection keeps no list of a dimension's values: its own state, not a vendor's failure."""

    status = 409


class NothingLeft(ValueError):
    """A credential narrowed to a scope would be narrowed to nothing: none is made."""


def loose(name: str) -> str:
    """A tool's name as the carrier compares it: whatever its case and the space around it."""
    return name.strip().casefold()


def _shown(value: Any) -> str:
    text = _BAD_TEXT.sub(" ", value if isinstance(value, str) else repr(value))
    return text if len(text) <= SHOWN_MAX else text[:SHOWN_MAX] + "..."


def _same(asked: str, value: str, fold: bool) -> bool:
    return asked.casefold() == value.casefold() if fold else asked == value


def _argument(arguments: Any, name: str) -> Any:
    """One argument of a call by its name in any case; None when the call has none.
    `Twice` when two of its keys are that name."""
    if not isinstance(arguments, dict):
        return None
    found = [v for k, v in arguments.items() if isinstance(k, str) and k.casefold() == name.casefold()]
    if len(found) > 1:
        raise Twice(name)
    return found[0] if found else None


@dataclass(frozen=True)
class Miss:
    """Why one call is not within one scope: the argument at fault and how."""

    argument: str = ""
    how: str = "outside"  # absent | outside | form | when
    shown: str = ""
    say: str = ""


@dataclass
class Opened:
    """The grant a carried call is made under."""

    permission: str
    grant: int | None
    # A credential is made for this change alone, so the call is sent by itself with it.
    narrow: bool = False


class CarriedFamily:
    """A shape enforced by the carrier (see the module's own words for `bind.carried`)."""

    name = NAME
    # The scope is held by the carrier as it reads each call, and by nothing a lease
    # could hand to another caller: a credential for such a permission is leased to a
    # carried call alone.
    tools_alone = False
    carrier_alone = True

    # ---- reading a shape -----------------------------------------------------------

    def _rule(self, at: str, raw: Any, names: dict[str, Dimension]) -> dict:
        if not isinstance(raw, dict) or set(map(str, raw)) - set(HOLD_KEYS):
            raise ShapeError(f"{at} takes {', '.join(HOLD_KEYS)} and nothing else")
        one, many, join = raw.get("argument"), raw.get("arguments"), raw.get("join")
        if (one is None) == (many is None):
            raise ShapeError(f"{at} names one argument, or several as arguments with what joins them")
        arguments = [one] if many is None else many
        if not isinstance(arguments, list) or not all(isinstance(a, str) and _ARGUMENT.match(a) for a in arguments) \
                or len({a.casefold() for a in arguments}) != len(arguments) or (many is not None and len(arguments) < 2):
            raise ShapeError(f"{at} names its arguments as text, each once, and arguments names at least two")
        if (many is None) != (join is None) or (join is not None and (not isinstance(join, str) or not 1 <= len(join) <= 3)):
            raise ShapeError(f"{at} join is the one to three characters between arguments, and is for arguments alone")
        dimension, enum, pattern = raw.get("dimension"), raw.get("enum"), raw.get("pattern")
        if (dimension is None) == (enum is None):
            raise ShapeError(f"{at} holds its argument to a dimension or to an enum, one of the two")
        if dimension is not None and (not isinstance(dimension, str) or dimension not in names):
            raise ShapeError(f"{at} names a dimension the shape does not have")
        if enum is not None and (not isinstance(enum, list) or not enum or not all(isinstance(v, str) and v for v in enum)):
            raise ShapeError(f"{at} enum lists the values the argument may be, as text")
        like, say = raw.get("like"), raw.get("say")
        if pattern is not None:
            try:
                ok = dimension is not None and isinstance(pattern, str) and VALUE in pattern \
                    and re.compile(pattern.replace(VALUE, "x")) is not None
            except re.error:
                ok = False
            if not ok:
                raise ShapeError(f"{at} pattern is a pattern that can be read, holds {VALUE} where a value of its "
                                 "dimension goes, and is for a rule that names a dimension")
        elif dimension is not None and names[dimension].wildcard:
            raise ShapeError(f"{at} holds an argument to one of the values of {dimension}, which may be a wildcard: "
                             "give it a pattern")
        for key, text in (("like", like), ("say", say)):
            if text is not None and (pattern is None or not isinstance(text, str) or not text.strip()
                                     or _BAD_TEXT.search(text) or len(text) > shapes.SAY_MAX):
                raise ShapeError(f"{at} {key} is one line, and is for a rule with a pattern")
        if like is not None and VALUE not in like:
            raise ShapeError(f"{at} like holds {VALUE} where a value goes")
        for key in ("fold", "optional"):
            if not isinstance(raw.get(key, False), bool):
                raise ShapeError(f"{at} {key} is true or false")
        return {"arguments": list(arguments), "join": join or "", "dimension": dimension or "",
                "enum": list(enum or []), "pattern": pattern or "", "fold": raw.get("fold", False),
                "optional": raw.get("optional", False), "like": like or "", "say": " ".join((say or "").split())}

    def bind(self, extra: dict, dimensions: tuple[Dimension, ...], raw: Any) -> dict:
        names = {d.name: d for d in dimensions}
        if not isinstance(raw, dict) or set(map(str, raw)) - set(BIND_KEYS):
            raise ShapeError(f"bind.{NAME} takes {', '.join(BIND_KEYS)} and nothing else")
        tools, named_by = raw.get("tools"), raw.get("named_by")
        if (tools is None) == (named_by is None):
            raise ShapeError(f"bind.{NAME} names the tools a scope opens (tools) or the dimension that names them "
                             "(named_by), one of the two")
        used: set[str] = set()
        out_tools: dict[str, dict] = {}
        if tools is not None:
            if not isinstance(tools, dict) or not tools or not all(isinstance(t, str) and _TOOL.match(t) for t in tools) \
                    or len({loose(t) for t in tools}) != len(tools):
                raise ShapeError(f"bind.{NAME}.tools names each tool once, by the name its server lists it under")
            for tool, entry in tools.items():
                at = f"bind.{NAME}.tools.{tool}"
                if not isinstance(entry, dict) or set(map(str, entry)) - set(TOOL_KEYS):
                    raise ShapeError(f"{at} takes {', '.join(TOOL_KEYS)} and nothing else")
                hold = entry.get("hold")
                if not isinstance(hold, list) or not hold:
                    raise ShapeError(f"{at} hold lists what each argument is held to: a tool with none is not narrowed")
                rules = [self._rule(f"{at} hold {n}", rule, names) for n, rule in enumerate(hold, 1)]
                when = entry.get("when") or {}
                if not isinstance(when, dict):
                    raise ShapeError(f"{at} when names, for a dimension, the values that open the tool")
                kept: dict[str, list[str]] = {}
                for name, wanted in when.items():
                    wanted = [wanted] if isinstance(wanted, str) else wanted
                    d = names.get(name) if isinstance(name, str) else None
                    if d is None or d.values != "enum" or not isinstance(wanted, list) or not wanted \
                            or not all(v in d.enum for v in wanted):
                        raise ShapeError(f"{at} when names an enum dimension of the shape and values of its enum")
                    kept[name] = list(wanted)
                used |= {rule["dimension"] for rule in rules if rule["dimension"]} | set(kept)
                out_tools[tool] = {"when": kept, "hold": rules}
        else:
            d = names.get(named_by) if isinstance(named_by, str) else None
            if d is None or d.values == "enum" or d.wildcard:
                raise ShapeError(f"bind.{NAME}.named_by names the dimension whose values are the tools a scope opens: "
                                 "one that is listed, or written, and takes no wildcard")
            used.add(named_by)
        whole = raw.get("whole") or []
        if not isinstance(whole, list) or not all(isinstance(n, str) and n for n in whole):
            raise ShapeError(f"bind.{NAME}.whole lists the permissions that open the same tools without a scope")
        credential = raw.get("credential") or {}
        if not isinstance(credential, dict) or not all(isinstance(k, str) and _SETTING.match(k) and isinstance(v, str)
                                                       and v in names and names[v].values != "enum" and not names[v].wildcard
                                                       for k, v in credential.items()):
            raise ShapeError(f"bind.{NAME}.credential names, for a setting of the connection, the dimension whose "
                             "values take its place")
        used |= set(credential.values())
        idle = next((d.name for d in dimensions if d.name not in used), None)
        if idle is not None:
            raise ShapeError(f"dimension {idle} narrows nothing: bind.{NAME} says what each dimension holds")
        return {"tools": out_tools, "named_by": named_by or "", "whole": list(whole), "credential": dict(credential)}

    def listing(self, dimension: str, raw: Any) -> dict:
        at = f"dimension {dimension} list"
        if not isinstance(raw, dict) or set(map(str, raw)) - set(LIST_KEYS) or raw.get("from") != "connection" \
                or not isinstance(raw.get("key"), str) or not shapes._KEY.match(raw["key"]):
            raise ShapeError(f"{at} is {{from: connection, key}}: the values are the ones the connection keeps under "
                             "key, a dotted name")
        return {"from": "connection", "key": raw["key"]}

    def reaches(self, extra: dict, shape: Shape) -> list[str]:
        return []  # no path is opened: a tool that is open to nobody is the vendor's own word, asked on every call

    def through(self, shape: Shape, actions: dict[str, Any], vendor: str) -> None:
        for name in shape.bind.get("whole", ()):
            whole = actions.get(name)
            if whole is None or whole.vendor != vendor or whole.tier == "read" or whole.shape is not None:
                raise ShapeError(f"bind.{NAME}.whole names {name!r}, which is not a permission of "
                                 f"{vendor or 'the same vendor'} that changes things whole")

    # ---- what a scope opens --------------------------------------------------------

    @staticmethod
    def _values(rule: dict, where: dict) -> list[str] | None:
        """What a rule holds its argument to under a scope: the enum, the scope's values
        for its dimension, or None when the scope leaves the dimension out."""
        if rule["enum"]:
            return list(rule["enum"])
        values = where.get(rule["dimension"])
        return list(values) if values else None

    @staticmethod
    def _open_when(entry: dict, where: dict) -> bool:
        return all(not where.get(name) or set(where[name]) & set(wanted) for name, wanted in entry["when"].items())

    def named(self, shape: Shape, where: dict) -> list[str] | None:
        """The tools a scope of a `named_by` shape opens: None is every tool."""
        values = where.get(shape.bind["named_by"])
        return list(values) if values else None

    def opens(self, extra: dict, shape: Shape, doc: dict) -> list[dict]:
        """The exact things a scope opens: each tool, and what each held argument is held
        to (`one_of` the values, or text `like` each), with one plain `line` for it."""
        where = shapes._mapping(doc.get("where"))
        out = []
        if shape.bind["named_by"]:
            for tool in self.named(shape, where) or ["*"]:
                out.append({"tool": tool, "arguments": [],
                            "line": f"{'every tool' if tool == '*' else tool}, with any arguments"})
            return out
        for tool, entry in shape.bind["tools"].items():
            if not self._open_when(entry, where):
                continue
            held, said = [], []
            for rule in entry["hold"]:
                name = (rule["join"] or "").join(rule["arguments"])
                values = self._values(rule, where)
                if values is None:
                    held.append({"argument": name, "any": True})
                    continue
                if rule["pattern"]:
                    like = [(rule["like"] or rule["pattern"]).replace(VALUE, v) for v in values]
                    held.append({"argument": name, "like": like, **({"optional": True} if rule["optional"] else {})})
                    said.append(f"{name} like {shapes._and(like)}{' when it is given' if rule['optional'] else ''}")
                else:
                    held.append({"argument": name, "one_of": values, **({"optional": True} if rule["optional"] else {})})
                    said.append(f"{name} {shapes._and(values)}{' when it is given' if rule['optional'] else ''}")
            out.append({"tool": tool, "arguments": held,
                        "line": f"{tool}, with {'; '.join(said)}" if said else f"{tool}, with any arguments"})
        return out

    def marks(self, action: Any) -> dict:
        """What a listing of shapes says of this one besides: the tools it can open, by the
        names the server lists them under. For a shape whose tools the catalogue cannot
        know, none, and `tools_named_by`: the dimension whose values are the tools."""
        bind = action.shape.bind
        if bind["named_by"]:
            return {"tools": [], "tools_named_by": bind["named_by"]}
        return {"tools": list(bind["tools"])}

    def notes(self, extra: dict, shape: Shape, where: dict) -> list[str]:
        """What a reviewer is told of every request of the shape, whatever its scope."""
        return [UNHELD] if shape.bind["named_by"] else []

    def unset(self, shape: Shape, spec: dict) -> str | None:
        """The setting a credential for the shape is made from that the connection keeps
        no list under, or None: a change is asked for where there is a list to hold it to."""
        return next((key for key in shape.bind.get("credential", {})
                     if not (isinstance(spec.get(key), list) and spec.get(key))), None)

    def unset_why(self, shape: Shape, connection: str, spec: dict) -> str | None:
        """Why a shape whose credential is made for its scope cannot be asked for on a
        connection that keeps no list for the scope to be within, or None."""
        key = self.unset(shape, spec)
        return (f"{connection} keeps no set of {key} for a change to be within: it is asked for on an agent's own "
                "set") if key else None

    def narrowed(self, spec: dict, pairs: list[tuple[Shape, list[dict]]]) -> tuple[dict, tuple[str, ...]]:
        """The settings a credential is made from, with each one a shape's `credential`
        names taken from the scopes in force: `pairs` is each shape leased with its
        scopes. The values are the ones every scope names, and only those the connection
        itself has when it keeps a list; a scope that leaves the dimension out leaves the
        connection's own list. Also what was put in, as text, for telling one such
        credential from another. `NothingLeft` when a setting would be left with nothing,
        or a scope left open has no list of the connection's to be: a vendor reads an
        empty list as everything, and no credential made for a scope is for everything."""
        out, made = dict(spec), []
        for key in sorted({k for shape, _ in pairs for k in shape.bind.get("credential", {})}):
            values: dict[str, str] = {}
            whole = False
            for shape, docs in pairs:
                name = shape.bind.get("credential", {}).get(key)
                if name is None:
                    continue
                for doc in docs:
                    named = shapes._mapping(shapes._mapping(doc).get("where")).get(name)
                    if not named:
                        whole = True
                    for value in named or []:
                        values.setdefault(str(value).casefold(), str(value))
            own = spec.get(key)
            if whole:
                if not (isinstance(own, list) and own):
                    raise NothingLeft(key)
                continue
            if isinstance(own, list) and own:
                kept = {str(v).strip().casefold() for v in own}
                values = {k: v for k, v in values.items() if k in kept}
            if not values:
                raise NothingLeft(key)
            out[key] = sorted(values.values())
            made.append(f"{key}={','.join(out[key])}")
        return out, tuple(made)

    # ---- one call against one scope --------------------------------------------------

    def tool(self, shape: Shape, tool: str) -> dict | None:
        """The entry of `bind.tools` a call for `tool` goes by, or None."""
        want = loose(tool)
        return next((entry for name, entry in shape.bind["tools"].items() if loose(name) == want), None)

    def names(self, shape: Shape, tool: str, docs: list[dict]) -> bool:
        """Whether the shape is what opens `tool`: its `tools` name it, or for a
        `named_by` shape one of `docs`, the scopes in force, names it itself."""
        if not shape.bind["named_by"]:
            return self.tool(shape, tool) is not None
        want = loose(tool)
        return any(want in {loose(v) for v in self.named(shape, shapes._mapping(doc.get("where"))) or []}
                   for doc in docs if isinstance(doc, dict))

    def fits(self, shape: Shape, doc: Any, tool: str, arguments: Any) -> Miss | None:
        """None when one call fits one scope, or how it misses. A dimension the scope
        leaves out holds nothing: the scope was approved as the whole of it."""
        where = doc.get("where") if isinstance(doc, dict) else None
        if not isinstance(where, dict) or not all(isinstance(values, list) for values in where.values()):
            return Miss(how="when")
        if shape.bind["named_by"]:
            named = self.named(shape, where)
            return None if named is None or loose(tool) in {loose(v) for v in named} else Miss(how="when")
        entry = self.tool(shape, tool)
        if entry is None or not self._open_when(entry, where):
            return Miss(how="when")
        for rule in entry["hold"]:
            name = (rule["join"] or "").join(rule["arguments"])
            given = [_argument(arguments, a) for a in rule["arguments"]]
            if all(v is None for v in given):
                if rule["optional"]:
                    continue
                return Miss(name, "absent")
            if not all(isinstance(v, str) and v for v in given):
                return Miss(name, "absent")
            values = self._values(rule, where)
            if values is None:
                continue
            asked = rule["join"].join(given)
            if rule["pattern"]:
                if not any(re.fullmatch(rule["pattern"].replace(VALUE, re.escape(v)), asked,
                                        re.IGNORECASE if rule["fold"] else 0) for v in values):
                    return Miss(name, "form" if rule["say"] else "outside", _shown(asked), rule["say"])
                continue
            # A value written without what joins the arguments holds the last of them alone.
            if not any(_same(asked, v, rule["fold"])
                       or (rule["join"] and rule["join"] not in v and _same(given[-1], v, rule["fold"])) for v in values):
                return Miss(name, "outside", _shown(asked))
        return None


FAMILY = CarriedFamily()
shapes.FAMILIES[NAME] = FAMILY


# ---- the scoped grants one agent holds on one connection ------------------------------

@dataclass
class Held:
    """What the carrier asks of an agent's scoped grants on one connection, as the ledger
    has them for this call: `actions` are the vendor's shapes of this family, `live` the
    grants in force by permission, each `{grant, scope}` (`Ledger.live_scopes`), `held`
    the permissions the agent holds whole there. `writes` False is a lane that changes
    nothing, on which no scope opens a tool. `reads` is the tools the connection itself
    lists as reading only (`spec.tools.read`), by name. `choice` is whether write access
    is asked for by choice on the connection (`Catalogue.write_of`): a sentence that says
    what an owner can ask for then names the whole permission beside the change."""

    actions: tuple
    live: dict[str, list[dict]]
    held: list[str]
    agent: str
    where: str
    writes: bool = True
    reads: tuple[str, ...] = ()
    opened: list[Opened | None] = field(default_factory=list)
    choice: bool = False

    def _docs(self, action) -> list[dict]:
        return [row.get("scope") or {} for row in self.live.get(action.name, [])]

    def gates(self, tool: str) -> list:
        """The shapes that are what opens `tool`: a call for it goes on only under a
        permission that opens it whole, or under a scope it fits."""
        return [a for a in self.actions if FAMILY.names(a.shape, tool, self._docs(a))]

    def whole(self, gates: list) -> bool:
        """Whether a permission the agent holds whole opens what `gates` name, on a
        connection with no tool rules to say so."""
        return any(name in self.held for a in gates for name in a.shape.bind.get("whole", ()))

    def closed(self, tool: str) -> bool:
        """Whether a tool no shape names is closed to this agent, on a connection with no
        tool rules to say whose it is: on a lane that writes, an agent that holds changes
        alone is opened the tools its scopes open and the tools the connection lists as
        reading only, and no other. A tool nobody knows, one the vendor adds later
        among them, is not sent on for it. An agent that holds a permission whole is
        asked nothing here."""
        return self.writes and not self.held and loose(tool) not in {loose(name) for name in self.reads}

    def decide(self, tool: str, arguments: Any) -> Opened | str:
        """The grant a call for `tool` is made under, or the sentence that says why none
        opens it. `Twice` when an argument cannot be read."""
        naming = [a for a in self.actions if a.shape.bind["named_by"] or FAMILY.tool(a.shape, tool) is not None]
        base = f"{self.agent} may not call {tool[:64]} on {self.where}"
        if not naming:
            return (f"{base}: it holds only approved changes there, and no change names this tool" if self.closed(tool)
                    else base)
        labels = shapes._and(list(dict.fromkeys((a.label or a.name) for a in naming)))
        if not self.writes:
            return f"{base} here: a change is made on the lane that writes"
        misses: list[Miss] = []
        for action in naming:
            for row in self.live.get(action.name, []):
                miss = FAMILY.fits(action.shape, row.get("scope"), tool, arguments)
                if miss is None:
                    return Opened(action.name, row.get("grant"), bool(action.shape.bind.get("credential")))
                misses.append(miss)
        if not misses:
            # A server whose tools the catalogue cannot know: nothing says this tool is one a change opens.
            if all(a.shape.bind["named_by"] for a in naming):
                return base
            # Where write is asked for by choice, the permission that opens the tool whole is
            # the other way to it, and is named beside the change.
            wholes = list(dict.fromkeys(name for a in naming for name in a.shape.bind.get("whole", ()))) if self.choice else []
            return (f"{base}: no approved change opens it; its owner can ask for {labels}"
                    + (f", or for {shapes._and(wholes)} whole" if wholes else ""))
        may = ", or ".join(shapes.may(a.shape, self._docs(a)) for a in naming if self._docs(a))
        miss = next((m for m in misses if m.how != "when"), misses[0])
        if miss.how == "absent":
            return f"{base} without {miss.argument}, as text: this agent may {may} only"
        if miss.how == "form":
            return f"{base} with {miss.argument} {miss.shown}: this agent may {may} only; {miss.say}"
        if miss.how == "outside":
            return f"{base} with {miss.argument} {miss.shown}: this agent may {may} only; its owner can ask for more"
        return f"{base}: this agent may {may} only; its owner can ask for more"


# ---- the real values of a dimension, as the connection keeps them ---------------------

def connection_values(spec: dict, listing: dict, where: str, *, value: str | None = None, search: str = "") -> Any:
    """The values of a `listed` dimension whose `list` is `{from: connection, key}`: what
    the connection's own settings hold under `key`, each a text or a `{name, description}`
    mapping. With `value`: "" when that value is there, None when it is not; it has no
    label, so the line a reviewer reads names it as the server and the call do. Without:
    `(values, truncated)`, each `{value, label}` with its description for a label, at
    most `VALUES_MAX`, `search` keeping the ones that hold it, whatever the case. A
    connection that keeps none is a `ListError` with the sentence."""
    kept = shapes._dig(spec or {}, listing["key"])
    if not isinstance(kept, list) or not kept:
        raise NoList(f"{where} keeps no list of them ({listing['key']}): an admin or the agent's owner sets it "
                     "on the connection first")
    found: dict[str, str] = {}
    for item in kept:
        name = item.get("name") if isinstance(item, dict) else item
        label = item.get("description") if isinstance(item, dict) else ""
        if isinstance(name, str) and name.strip() and len(name.strip()) <= shapes.VALUE_MAX and not _BAD_TEXT.search(name.strip()):
            found.setdefault(name.strip(), " ".join(_BAD_TEXT.sub(" ", str(label or "")).split())[:200])
    if value is not None:
        return "" if value in found else None
    words = search.casefold()
    hits = [{"value": name, "label": label} for name, label in found.items()
            if not words or words in name.casefold() or words in label.casefold()]
    return hits[:VALUES_MAX], len(hits) > VALUES_MAX


# ---- what the service's routes ask of a family's reader (`SCOPE_READERS`) -------------

def scope_credential(minter: Any, where: str, spec: dict, listing: dict) -> dict:
    """What a `{from: connection}` list is read with: the connection's own settings.
    Nothing is made at the vendor and nothing here is a secret."""
    return dict(spec or {})


def scope_values(cat: Any, vendor: str, where: str, agent: str, credential: dict, listing: dict, *,
                 value: str | None = None, search: str = "", within: str = "") -> Any:
    """`connection_values`, in the form every family's reader is asked in: `credential`
    is what `scope_credential` handed back, the connection's settings."""
    return connection_values(credential, listing, where, value=value, search=search)


def vet(checked: Any, action: Any, *, connection: str = "the connection", spec: dict | None = None, **_: Any) -> None:
    """What only the connection says of a checked request: a shape whose credential is
    made for its scope is not filed on a row that keeps no list for the scope to be
    within (`CarriedFamily.unset_why`)."""
    why = FAMILY.unset_why(action.shape, connection, spec or {})
    if why:
        checked.ok = False
        checked.problems.append({"dimension": None, "sentence": why})
