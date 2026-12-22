"""Write shapes on a carried MCP server: the family (`bind.carried`, bab/carried.py) by itself.

A small catalogue of one made-up vendor, `acme`, whose server has tools that write to a
board. What is read here: how a shape of the family is parsed and refused, what a scope
opens, whether one call fits one scope, what the carrier answers (`refused_calls` with
the scopes in force), and what a credential made for scopes is narrowed to. The vendors
the room's catalogue carries are in tests/test_carried_vendors.py.
"""

import json

import pytest

from bab import carried, shapes
from bab.carried import FAMILY, Held, Miss, Opened
from bab.catalogue import Catalogue, CatalogueError
from bab.service.app import refused_calls

BOARD = {"name": "board", "about": "The boards the agent may change.", "required": True, "max": 2, "values": "listed",
         "list": {"from": "connection", "key": "boards"}, "absent": "every board", "example": "ops/roadmap"}
ACTION = {"name": "action", "about": "What the agent may do there.", "required": False, "max": 2, "values": "enum",
          "enum": ["add", "move"], "absent": "add and move", "example": "add"}
IN_BOARD = {"arguments": ["owner", "board"], "join": "/", "dimension": "board", "fold": True}
CARD = {"argument": "cardKey", "dimension": "board", "pattern": "{value}-[1-9][0-9]*", "like": "{value}-12",
        "say": "a card is named by its key, as in roadmap-12"}


def acme(bind=None, dimensions=None, shape=None, **action) -> dict:
    """One vendor: a read, a write granted whole, and a write shape over two of its server's tools."""
    said = {"say": "{action} cards on {board}", "not": ["Any other board."], "dimensions": dimensions or [BOARD, ACTION],
            "bind": {"carried": bind if bind is not None else {
                "whole": ["acme_cards_write"], "credential": {"boards": "board"},
                "tools": {"add_card": {"when": {"action": "add"}, "hold": [IN_BOARD]},
                          "move_card": {"when": {"action": ["move"]}, "hold": [IN_BOARD]}}}}}
    for key, value in (shape or {}).items():
        said.pop(key, None) if value is None else said.__setitem__(key, value)
    return {"resources": ["room", "integration"], "actions": [
        {"name": "acme_read", "tier": "read", "vendor": "acme"},
        {"name": "acme_cards_write", "tier": "mutate", "vendor": "acme", "hidden": True},
        {"name": "acme_cards_in", "tier": "mutate", "vendor": "acme", "label": "Change cards on a board",
         "extra": {"shape": said}, **action}]}


CAT = Catalogue.from_dict(acme())
SHAPE = CAT.action("acme_cards_in")


def held(live=None, whole=(), actions=None, **more) -> Held:
    rows = {"acme_cards_in": [{"grant": n, "scope": {"where": where}} for n, where in (live or {}).items()]}
    return Held(actions or (SHAPE,), rows if live else {}, list(whole), "ledger", "acme", **more)


def call(tool, rid=7, **arguments):
    return {"jsonrpc": "2.0", "id": rid, "method": "tools/call", "params": {"name": tool, "arguments": arguments}}


def carried_on(body, scoped, rules=None, ruled=False, held_whole=(), **more):
    """What the carrier answers for `body`: the refusal's sentence (or sentences), None when it goes on."""
    opened: list = []
    answer, sent = refused_calls(json.dumps(body).encode(), rules, list(held_whole), "ledger", "acme", ruled=ruled,
                                 scoped=scoped, opened=opened, **more)
    said = None if answer is None else ([a["error"]["message"] for a in answer] if isinstance(answer, list)
                                        else answer["error"]["message"])
    return said, opened, sent


# ---- the shape -----------------------------------------------------------------------

def test_a_carried_shape_is_read_with_the_tools_it_opens_and_what_each_argument_is_held_to():
    shape = SHAPE.shape
    assert (shape.family, FAMILY.tools_alone, FAMILY.carrier_alone) == ("carried", False, True)
    assert shape.bind["whole"] == ["acme_cards_write"] and shape.bind["credential"] == {"boards": "board"}
    assert shape.bind["tools"]["add_card"] == {"when": {"action": ["add"]}, "hold": [{
        "arguments": ["owner", "board"], "join": "/", "dimension": "board", "enum": [], "pattern": "", "fold": True,
        "optional": False, "like": "", "say": ""}]}
    assert shape.dimension("board").listing == {"from": "connection", "key": "boards"}
    # What a scope opens is each tool with what its arguments are held to, and one line for a person.
    opens = lambda where: FAMILY.opens(SHAPE.extra, shape, {"where": where})
    assert opens({"board": ["ops/roadmap"], "action": ["add"]}) == [{
        "tool": "add_card", "arguments": [{"argument": "owner/board", "one_of": ["ops/roadmap"]}],
        "line": "add_card, with owner/board ops/roadmap"}]
    assert [o["tool"] for o in opens({"board": ["ops/roadmap"]})] == ["add_card", "move_card"]
    assert opens({"action": ["move"]}) == [{"tool": "move_card", "arguments": [{"argument": "owner/board", "any": True}],
                                           "line": "move_card, with any arguments"}]
    # A check says the same, and a request is filed for it like any other shape's.
    checked = shapes.check(CAT, ["acme_cards_in"], {"board": ["ops/roadmap"], "action": "add"}, reason="It files cards.",
                           lister=lambda d, value, where: "" if value == "ops/roadmap" else None)
    assert (checked.ok, checked.said, checked.flags) == (True, "add cards on ops/roadmap", [])
    assert [o["line"] for o in checked.opens] == ["add_card, with owner/board ops/roadmap"]


@pytest.mark.parametrize("changed,msg", [
    ({"bind": {"tools": {"add_card": {"hold": [IN_BOARD]}}, "named_by": "board"}}, "names the tools a scope opens (tools) or the dimension"),
    ({"bind": {}}, "names the tools a scope opens (tools) or the dimension"),
    ({"bind": {"tools": {"add_card": {"hold": [IN_BOARD]}}, "paths": []}}, "bind.carried takes tools, named_by, whole, credential"),
    ({"bind": {"tools": {"add_card": {"hold": [IN_BOARD]}, " ADD_CARD": {"hold": [IN_BOARD]}}}}, "names each tool once"),
    ({"bind": {"tools": {"add_card": {"hold": []}}}}, "hold lists what each argument is held to: a tool with none is not narrowed"),
    ({"bind": {"tools": {"add_card": {"hold": [IN_BOARD], "if": {}}}}}, "bind.carried.tools.add_card takes when, hold"),
    ({"bind": {"tools": {"add_card": {"hold": [{"dimension": "board"}]}}}}, "names one argument, or several as arguments"),
    ({"bind": {"tools": {"add_card": {"hold": [{"argument": "board", "arguments": ["a", "b"], "dimension": "board"}]}}}},
     "names one argument, or several as arguments"),
    ({"bind": {"tools": {"add_card": {"hold": [{"arguments": ["owner", "board"], "dimension": "board"}]}}}},
     "join is the one to three characters between arguments"),
    ({"bind": {"tools": {"add_card": {"hold": [{"argument": "board", "dimension": "room"}]}}}}, "names a dimension the shape does not have"),
    ({"bind": {"tools": {"add_card": {"hold": [{"argument": "board", "dimension": "board", "enum": ["a"]}]}}}},
     "holds its argument to a dimension or to an enum, one of the two"),
    ({"bind": {"tools": {"add_card": {"hold": [{"argument": "k", "dimension": "board", "pattern": "[0-9]+"}]}}}},
     "pattern is a pattern that can be read, holds {value}"),
    ({"bind": {"tools": {"add_card": {"hold": [{"argument": "k", "dimension": "board", "pattern": "{value}-("}]}}}},
     "pattern is a pattern that can be read"),
    ({"bind": {"tools": {"add_card": {"hold": [{"argument": "k", "dimension": "board", "say": "x"}]}}}},
     "say is one line, and is for a rule with a pattern"),
    ({"bind": {"tools": {"add_card": {"hold": [IN_BOARD], "when": {"board": "x"}}}}}, "when names an enum dimension"),
    ({"bind": {"tools": {"add_card": {"hold": [IN_BOARD], "when": {"action": "delete"}}}}}, "when names an enum dimension"),
    ({"bind": {"tools": {"add_card": {"hold": [IN_BOARD]}}}}, "dimension action narrows nothing: bind.carried says what each dimension holds"),
    ({"bind": {"named_by": "action"}}, "named_by names the dimension whose values are the tools a scope opens"),
    ({"bind": {"tools": {"add_card": {"hold": [IN_BOARD], "when": {"action": "add"}}}, "whole": ["acme_read"]}},
     "whole names 'acme_read', which is not a permission of acme that changes things whole"),
    ({"bind": {"tools": {"add_card": {"hold": [IN_BOARD], "when": {"action": "add"}}}, "whole": ["nope"]}}, "whole names 'nope'"),
    ({"bind": {"tools": {"add_card": {"hold": [IN_BOARD], "when": {"action": "add"}}}, "credential": {"boards": "action"}}},
     "credential names, for a setting of the connection, the dimension whose values take its place"),
    ({"dimensions": [{**BOARD, "list": {"from": "vendor", "key": "boards"}}, ACTION]}, "list is {from: connection, key}"),
    ({"dimensions": [{**BOARD, "list": {"from": "connection"}}, ACTION]}, "list is {from: connection, key}"),
])
def test_a_carried_shape_the_catalogue_cannot_carry_is_refused_in_one_line(changed, msg):
    with pytest.raises(CatalogueError) as refused:
        Catalogue.from_dict(acme(**changed))
    said = str(refused.value)
    assert said.startswith("action 'acme_cards_in': shape ") and msg in said and "\n" not in said


# ---- one call against one scope --------------------------------------------------------

def test_a_call_fits_a_scope_when_its_tool_is_open_under_it_and_its_arguments_are_the_scopes_values():
    fits = lambda where, tool="add_card", **arguments: FAMILY.fits(SHAPE.shape, {"where": where}, tool, arguments)
    board = {"board": ["ops/roadmap"]}
    assert fits(board, owner="ops", board="roadmap") is None
    # Compared whatever the case, where the shape says so; and a tool by its name whatever its case and the space around it.
    assert fits(board, " Add_Card ", owner="OPS", board="Roadmap") is None
    # An argument that is another value, left out, or not text is not within the scope.
    assert fits(board, owner="ops", board="plans") == Miss("owner/board", "outside", "ops/plans")
    assert fits(board, owner="evil", board="roadmap") == Miss("owner/board", "outside", "evil/roadmap")
    assert fits(board, owner="ops") == Miss("owner/board", "absent") == fits(board)
    assert fits(board, owner="ops", board=7) == Miss("owner/board", "absent")
    assert fits(board, owner="ops", board=["roadmap"]) == Miss("owner/board", "absent")
    assert FAMILY.fits(SHAPE.shape, {"where": board}, "add_card", "not an object") == Miss("owner/board", "absent")
    # An argument is read by its name in any case, and one named twice that way is not read at all.
    assert fits(board, Owner="ops", BOARD="roadmap") is None
    with pytest.raises(carried.Twice):
        fits(board, owner="ops", board="roadmap", Board="plans")
    # A value written without its owner holds the last argument alone.
    assert fits({"board": ["roadmap"]}, owner="anyone", board="roadmap") is None
    assert fits({"board": ["roadmap"]}, owner="ops", board="plans") == Miss("owner/board", "outside", "ops/plans")
    # A tool is open under a scope that names its action, or that leaves the action out.
    assert fits({**board, "action": ["move"]}, owner="ops", board="roadmap") == Miss(how="when")
    assert fits({**board, "action": ["move"]}, "move_card", owner="ops", board="roadmap") is None
    assert fits(board, "drop_card", owner="ops", board="roadmap") == Miss(how="when")
    # A dimension the scope leaves out holds nothing: it was approved as the whole of it. The argument is still named.
    assert fits({}, owner="any", board="thing") is None and fits({}) == Miss("owner/board", "absent")
    assert FAMILY.fits(SHAPE.shape, {"where": "broken"}, "add_card", {}) == Miss(how="when")


def test_an_argument_is_held_to_a_pattern_made_from_the_scopes_values_or_to_a_fixed_list():
    cat = Catalogue.from_dict(acme(dimensions=[BOARD], shape={"say": "Change cards on {board}"}, bind={"tools": {
        "edit_card": {"hold": [CARD, {"argument": "parent", "dimension": "board", "pattern": "{value}-[1-9][0-9]*",
                                      "optional": True},
                               {"argument": "mode", "enum": ["append", "replace"]}]}}}))
    shape = cat.action("acme_cards_in").shape
    fits = lambda **arguments: FAMILY.fits(shape, {"where": {"board": ["roadmap", "a.b"]}}, "edit_card", arguments)
    assert fits(cardKey="roadmap-12", mode="append") is None and fits(cardKey="a.b-3", mode="replace", parent="roadmap-1") is None
    # Another board's card, digits alone, a link, a value the pattern's own signs could stand for: none fits.
    say = "a card is named by its key, as in roadmap-12"
    for key in ("plans-12", "10042", "https://acme.example/browse/roadmap-12", "roadmap-12 ", "roadmap-0", "axb-3", "ROADMAP-12"):
        assert fits(cardKey=key, mode="append") == Miss("cardKey", "form", key, say), key
    # An argument a call may leave out is held when it is given; one from a fixed list is one of the list.
    assert fits(cardKey="roadmap-12", mode="append", parent="plans-1") == Miss("parent", "outside", "plans-1")
    assert fits(cardKey="roadmap-12", mode="delete") == Miss("mode", "outside", "delete")
    assert fits(cardKey="roadmap-12") == Miss("mode", "absent")
    assert FAMILY.opens({}, shape, {"where": {"board": ["roadmap"]}}) == [{"tool": "edit_card", "arguments": [
        {"argument": "cardKey", "like": ["roadmap-12"]}, {"argument": "parent", "like": ["roadmap-[1-9][0-9]*"], "optional": True},
        {"argument": "mode", "one_of": ["append", "replace"]}],
        "line": "edit_card, with cardKey like roadmap-12; parent like roadmap-[1-9][0-9]* when it is given; mode append and replace"}]


# ---- the carrier, with the scopes in force ---------------------------------------------

def test_a_tool_a_shape_names_goes_on_under_a_scope_it_fits_and_under_nothing_else():
    live = held({11: {"board": ["ops/roadmap"], "action": ["add"]}})
    add = call("add_card", owner="ops", board="roadmap", title="Ship it")
    said, opened, sent = carried_on(add, live)
    assert said is None and opened == [Opened("acme_cards_in", 11, narrow=True)] and json.loads(sent) == add
    may = "this agent may add cards on ops/roadmap only"
    for body, says in (
            (call("add_card", owner="ops", board="plans"),
             f"ledger may not call add_card on acme with owner/board ops/plans: {may}; its owner can ask for more"),
            (call("add_card", owner="ops"), f"ledger may not call add_card on acme without owner/board, as text: {may}"),
            (call("add_card", owner="ops", board=3), f"ledger may not call add_card on acme without owner/board, as text: {may}"),
            ({"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "add_card"}},
             f"ledger may not call add_card on acme without owner/board, as text: {may}"),
            (call("move_card", owner="ops", board="roadmap"), f"ledger may not call move_card on acme: {may}; its owner can ask for more"),
            # Its name read loosely is the same tool, held the same way.
            (call(" ADD_CARD ", owner="ops", board="plans"),
             f"ledger may not call  ADD_CARD  on acme with owner/board ops/plans: {may}; its owner can ask for more")):
        said, opened, _ = carried_on(body, live)
        assert (said, opened) == (says, [None]), body
    # An argument named twice, read whatever its case, cannot be read against the scope.
    twice = '{"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "add_card", "arguments": {"owner": "ops", "board": "roadmap", "Board": "plans"}}}'
    answer, _ = refused_calls(twice.encode(), None, [], "ledger", "acme", ruled=False, scoped=live)
    assert answer["error"]["message"] == "this call to acme cannot be read against its tool rules"
    # No scope in force: the tool is one only a shape opens, so it opens for nobody. A tool no shape names goes on as
    # it did for an agent that holds a permission whole.
    assert carried_on(add, held()) == (
        "ledger may not call add_card on acme: no approved change opens it; its owner can ask for Change cards on a board",
        [None], json.dumps(add).encode())
    assert carried_on(call("list_cards"), held(whole=["acme_cards_read"]))[:2] == (None, [None])
    assert carried_on(call("a_tool_added_later"), held({11: {"board": ["ops/roadmap"]}}, whole=["acme_cards_read"]))[0] is None
    # For an agent that holds changes alone it is not sent on, unless the connection lists it as reading only;
    # on a lane that changes nothing it is carried as it was.
    alone = "ledger may not call list_cards on acme: it holds only approved changes there, and no change names this tool"
    assert carried_on(call("list_cards"), live)[:2] == (alone, [None])
    assert carried_on(call(" List_Cards "), held({11: {"board": ["ops/roadmap"]}}, reads=("list_cards",)))[:2] == (None, [None])
    assert carried_on(call("list_cards"), held({11: {"board": ["ops/roadmap"]}}, writes=False))[:2] == (None, [None])
    # The second of two grants opens what the first does not, and the call is made under it.
    two = held({11: {"board": ["ops/roadmap"], "action": ["add"]}, 12: {"board": ["ops/plans"]}})
    assert carried_on(call("add_card", owner="ops", board="plans"), two)[1] == [Opened("acme_cards_in", 12, narrow=True)]
    assert carried_on(call("move_card", owner="ops", board="plans"), two)[0] is None
    assert "this agent may add cards on ops/roadmap, or add and move cards on ops/plans only" in carried_on(
        call("move_card", owner="ops", board="roadmap"), two)[0]


def test_the_permission_that_opened_a_tool_whole_still_does_and_the_vendors_own_word_still_wins():
    add = call("add_card", owner="ops", board="anything")
    # No rules on the connection: the permission the shape names as opening its tools whole opens them, as before.
    assert carried_on(add, held(whole=["acme_read", "acme_cards_write"]))[:2] == (None, [None])
    assert carried_on(add, held(whole=["acme_read"]))[0].startswith("ledger may not call add_card on acme: no approved change")
    # With rules: a permission the rules name opens the tool whole, and a shape is never one a rule opens a tool to.
    rules = {"default": ["acme_read"], "tools": {"add_card": ["acme_cards_write", "acme_cards_in"], "move_card": []}}
    assert carried_on(add, held(), rules, True, ["acme_cards_write"])[:2] == (None, [None])
    assert carried_on(add, held(), rules, True, ["acme_read"])[0].startswith("ledger may not call add_card on acme: no approved")
    scope = held({11: {"board": ["ops/roadmap"]}})
    assert carried_on(call("add_card", owner="ops", board="roadmap"), scope, rules, True, ["acme_read"])[1] == [
        Opened("acme_cards_in", 11, narrow=True)]
    # A tool the rules name for nobody stays closed under a scope, and so does every tool of a connection that must have rules.
    move = call("move_card", owner="ops", board="roadmap")
    assert carried_on(move, scope, rules, True, ["acme_read"])[0] == "ledger may not call move_card on acme"
    assert carried_on(move, scope, None, True)[0] == "acme has no tool rules yet, so ledger may not call move_card on it"
    # What the vendor says is open to no agent is open to none, whatever a scope says.
    assert carried_on(call("add_card", owner="ops", board="roadmap"), scope, never=lambda tool: tool == "add_card")[0] == (
        "add_card on acme is open to no agent")
    # A lane that changes nothing opens no tool under a scope.
    assert carried_on(call("add_card", owner="ops", board="roadmap"), held({11: {"board": ["ops/roadmap"]}}, writes=False))[0] == (
        "ledger may not call add_card on acme here: a change is made on the lane that writes")


def test_a_batch_goes_whole_or_not_at_all_and_a_call_under_a_scope_whose_credential_is_its_own_goes_alone():
    scope = held({11: {"board": ["ops/roadmap"]}}, reads=("list_cards",))
    good, bad = call("add_card", 1, owner="ops", board="roadmap"), call("add_card", 2, owner="ops", board="plans")
    said = carried_on([good, bad, {"jsonrpc": "2.0", "id": 3, "method": "tools/list"}], scope)[0]
    assert len(said) == 3 and all("with owner/board ops/plans" in line for line in said)
    # Beside a method that calls no tool it goes on; beside another tool call it does not.
    assert carried_on([good, {"jsonrpc": "2.0", "id": 3, "method": "tools/list"}], scope)[:2] == (
        None, [Opened("acme_cards_in", 11, narrow=True)])
    apart = "add_card on acme is called under an approved change, in a request of its own: send it apart from other tool calls"
    assert carried_on([good, call("list_cards", 2)], scope)[0] == [apart, apart]
    # A shape that makes no credential of its own shares a batch.
    plain = Catalogue.from_dict(acme(bind={"tools": {"add_card": {"when": {"action": "add"}, "hold": [IN_BOARD]}}}))
    shared = held({11: {"board": ["ops/roadmap"]}}, actions=(plain.action("acme_cards_in"),), reads=("list_cards",))
    assert carried_on([good, call("list_cards", 2)], shared)[:2] == (None, [Opened("acme_cards_in", 11, narrow=False), None])


def test_a_signed_call_is_held_to_its_scope_as_it_leaves():
    scope = held({11: {"board": ["ops/roadmap"]}})
    body = call("add_card", owner="ops", board="roadmap", title="Ship it")
    # The words a person reads are signed, and the call goes on under its grant.
    said, opened, sent = carried_on(body, scope, sign={"add_card": {"title": {"before": "[{agent}] "}}})
    assert said is None and opened[0].grant == 11 and json.loads(sent)["params"]["arguments"]["title"] == "[ledger] Ship it"
    # A rule that sets an argument the scope holds is read after it is set: what leaves is what is held.
    said, opened, _ = carried_on(body, scope, sign={"add_card": {"board": {"value": "plans"}}})
    assert "with owner/board ops/plans" in said and opened == [None]


# ---- a server whose tools the catalogue cannot know -------------------------------------

def test_a_shape_named_by_a_dimension_opens_the_tools_a_scope_names_and_says_their_arguments_are_free():
    tool = {"name": "tool", "about": "The tools the agent may call.", "required": True, "max": 3, "values": "listed",
            "list": {"from": "connection", "key": "tools.write"}, "absent": "every tool", "example": "create_thing"}
    cat = Catalogue.from_dict(acme(dimensions=[tool], shape={"say": "Call {tool}"},
                                   bind={"named_by": "tool", "whole": ["acme_cards_write"]}))
    act = cat.action("acme_cards_in")
    assert FAMILY.opens(act.extra, act.shape, {"where": {"tool": ["create_thing"]}}) == [
        {"tool": "create_thing", "arguments": [], "line": "create_thing, with any arguments"}]
    assert FAMILY.opens(act.extra, act.shape, {"where": {}}) == [{"tool": "*", "arguments": [], "line": "every tool, with any arguments"}]
    # Every request of it tells its reviewer that nothing holds the arguments, and asks no reason for that.
    checked = shapes.check(cat, ["acme_cards_in"], {"tool": ["create_thing"]}, reason="It files things.",
                           lister=lambda d, value, where: "")
    assert checked.ok and checked.flags == [{"dimension": None, "sentence": carried.UNHELD}]
    assert checked.scope["flags"] == checked.flags and checked.suggestions == []
    rules = {"default": ["acme_cards_write"], "tools": {"list_things": ["acme_read", "acme_cards_write"], "drop_all": []}}
    live = lambda where: Held((act,), {"acme_cards_in": [{"grant": 5, "scope": {"where": where}}]}, ["acme_read"], "ledger", "acme")
    named = live({"tool": ["create_thing"]})
    assert carried_on(call("create_thing", anything=1), named, rules, True, ["acme_read"])[:2] == (
        None, [Opened("acme_cards_in", 5, narrow=False)])
    assert carried_on(call(" Create_Thing "), named, rules, True, ["acme_read"])[0] is None
    assert carried_on(call("update_thing"), named, rules, True, ["acme_read"])[0] == (
        "ledger may not call update_thing on acme: this agent may call create_thing only; its owner can ask for more")
    # A tool the read opens goes on as it did, under no grant; one named for nobody stays shut even to a scope left open.
    assert carried_on(call("list_things"), named, rules, True, ["acme_read"])[:2] == (None, [None])
    assert carried_on(call("update_thing"), live({}), rules, True, ["acme_read"])[1] == [Opened("acme_cards_in", 5, narrow=False)]
    assert carried_on(call("drop_all"), live({}), rules, True, ["acme_read"])[0] == "ledger may not call drop_all on acme"
    # With no scope in force the answer is the one it always was.
    none = Held((act,), {}, ["acme_read"], "ledger", "acme")
    assert carried_on(call("create_thing"), none, rules, True, ["acme_read"])[0] == "ledger may not call create_thing on acme"
    # On a connection with no rules, a tool a scope names is made under its grant and every other goes on as it did.
    assert carried_on(call("create_thing"), named)[1] == [Opened("acme_cards_in", 5, narrow=False)]
    assert carried_on(call("update_thing"), named)[:2] == (None, [None])


# ---- what a credential made for scopes is narrowed to, and the values a connection keeps ---

def test_a_credential_made_for_scopes_is_for_what_they_name_and_never_for_nothing():
    shape = SHAPE.shape
    spec = {"name": "acme", "boards": ["ops/roadmap", "ops/plans", "Ops/Archive"]}
    narrowed = lambda *wheres, own=spec: FAMILY.narrowed(own, [(shape, [{"where": w} for w in wheres])])
    assert narrowed({"board": ["ops/roadmap"]}) == ({"name": "acme", "boards": ["ops/roadmap"]}, ("boards=ops/roadmap",))
    # Every scope in force, each value once, and only what the connection itself still has.
    out, made = narrowed({"board": ["ops/roadmap"]}, {"board": ["ops/plans", "ops/roadmap", "ops/archive", "ops/gone"]})
    assert out["boards"] == ["ops/archive", "ops/plans", "ops/roadmap"] and made == ("boards=ops/archive,ops/plans,ops/roadmap",)
    # A scope that leaves the dimension out leaves the connection's own list: it was approved as the whole of it.
    assert narrowed({"board": ["ops/roadmap"]}, {}) == (spec, ())
    # With no list of the connection's, a scope left open would be everything: no credential is made for it.
    with pytest.raises(carried.NothingLeft):
        narrowed({}, own={"name": "acme"})
    assert FAMILY.unset(shape, spec) is None and FAMILY.unset(shape, {"name": "acme"}) == FAMILY.unset(shape, {"boards": []}) == "boards"
    # Nothing left is no credential: an empty list would be read as everything.
    with pytest.raises(carried.NothingLeft):
        narrowed({"board": ["ops/gone"]})
    # A connection that keeps no list of its own is narrowed to what the scopes name.
    assert narrowed({"board": ["ops/roadmap"]}, own={"name": "acme"})[0] == {"name": "acme", "boards": ["ops/roadmap"]}


def test_the_values_of_a_dimension_are_the_ones_the_connection_keeps():
    listing = {"from": "connection", "key": "tools.write"}
    spec = {"tools": {"write": ["create_thing", {"name": "update_thing", "description": "Change a\nthing"}, "", 7, "create_thing"]}}
    assert carried.connection_values(spec, listing, "pay") == ([
        {"value": "create_thing", "label": ""}, {"value": "update_thing", "label": "Change a thing"}], False)
    assert carried.connection_values(spec, listing, "pay", search="CHANGE")[0] == [{"value": "update_thing", "label": "Change a thing"}]
    # One value is there or it is not: it is named by its own name wherever it is said.
    assert carried.connection_values(spec, listing, "pay", value="update_thing") == ""
    assert carried.connection_values(spec, listing, "pay", value="create_thing") == ""
    assert carried.connection_values(spec, listing, "pay", value="drop_thing") is None
    many = {"tools": {"write": [f"tool_{n}" for n in range(60)]}}
    values, truncated = carried.connection_values(many, listing, "pay")
    assert len(values) == 50 and truncated is True
    for bare in ({}, {"tools": {}}, {"tools": {"write": []}}, {"tools": {"write": "create_thing"}}):
        with pytest.raises(shapes.ListError, match=r"pay keeps no list of them \(tools.write\)"):
            carried.connection_values(bare, listing, "pay")
