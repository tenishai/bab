"""The check a scoped request is filed through, the forms it compares, and a reviewer's
narrowing: bab/shapes.py over a small catalogue, with no service and no vendor."""

from datetime import UTC, datetime

import pytest

from bab import shapes
from bab.catalogue import Catalogue
from tests.test_catalogue import _shaped

NOW = datetime(2026, 10, 27, 12, 0, tzinfo=UTC)
BOARDS = {"b1": "Roadmap", "b2": "Launch", "b3": "", "b4": "Hiring"}


def cat(**changed) -> Catalogue:
    return Catalogue.from_dict(_shaped(**changed))


def lister(d, value, where):
    return BOARDS.get(value)


def offers(d, where):
    return [{"value": v, "label": label} for v, label in BOARDS.items()]


def check(scope, catalogue=None, **more):
    given = {"reason": "The agent files the launch cards.", "vendor": "acme", "ceiling": ["acme_card_write"],
             "connection": "acme-prod", "lister": lister, "offers": offers, "now": NOW, **more}
    return shapes.check(catalogue or cat(), more.pop("names", "acme_card_write"), scope, **{
        k: v for k, v in given.items() if k != "names"})


def sentences(found) -> list[str]:
    return [p["sentence"] for p in found.problems]


def test_a_narrow_request_can_be_filed_and_says_what_a_reviewer_reads():
    out = check({"board": ["b1", "b2"], "card": "c-1"}, days=30)
    assert (out.ok, out.problems, out.flags, out.suggestions) == (True, [], [], [])
    assert out.said == "Change c-1 on Roadmap and Launch" and out.does_not_open == ["Any other board."]
    assert out.opens == [
        {"service": "acme", "method": "PUT", "path": f"boards/{board}/cards/{{text}}", "text": ["c-1"], "body": "none",
         "about": "Change a card."} for board in ("b1", "b2")]
    assert (out.days, out.expires, out.term) == (30, "2026-11-26T12:00:00Z", "30 days, until 2026-11-26T12:00:00Z")
    assert out.scope == {"v": 1, "where": {"board": ["b1", "b2"], "card": ["c-1"]}, "flags": [], "days": 30,
                         "labels": {"board": {"b1": "Roadmap", "b2": "Launch"}}, "widened_because": None}
    assert out.answer()["shape"] == "acme_card_write" and set(out.answer()) == {
        "ok", "shape", "problems", "suggestions", "flags", "said", "opens", "does_not_open", "days", "expires", "term",
        "scope"}
    # No end is asked for: the grant has none, and the line says so.
    unending = check({"board": "b3"})
    assert (unending.ok, unending.days, unending.expires, unending.term) == (True, None, None, "no end date")
    # A value with no label is said by itself, and a dimension left out as its `absent` says.
    assert unending.said == "Change any card on b3" and unending.scope["labels"] == {}
    assert [s["sentence"] for s in unending.suggestions] == ["card can make this narrower. The cards it may change."]


@pytest.mark.parametrize("scope,more,says", [
    # What is not a real request is refused, each in a sentence.
    ({"board": ["b1"]}, {"names": ["acme_card_write", "acme_boards_read"]},
     "a request for a change names one shape: file one request for each"),
    ({"board": ["b1"]}, {"names": []}, "a request for a change names the shape it asks for"),
    ({"board": ["b1"]}, {"names": "acme_boards_read"},
     "acme_boards_read is not offered yet: no change of that name can be asked for this way"),
    ({"board": ["b1"]}, {"names": "acme_cards_delete"}, "acme_cards_delete is not offered yet"),
    ({"board": ["b1"]}, {"vendor": "okta"}, "Change cards is a change on acme, and acme-prod is okta"),
    ({"board": ["b1"]}, {"ceiling": []},
     ("acme-prod grants nothing to agents as it is saved, so Change cards cannot be asked for on it: an admin saves the "
     "connection with what agents may hold there")),
    ("b1", {}, "scope names, for each thing Change cards is narrowed by, the values asked for: board, card"),
    ({"board": ["b1"], "list": ["x"]}, {}, "list is not something Change cards is narrowed by; it takes board, card"),
    ({"board": [1]}, {}, "board takes text: one value, or a list of them, each at most 200 characters"),
    ({"board": ["b1", ""]}, {}, "board takes text: one value, or a list of them"),
    ({"board": ["b9"]}, {}, "b9 is not a board this agent's access on acme-prod can change: list them and pick from the list"),
    ({"board": ["b1"]}, {"lister": None}, "the boards could not be read to check b1: acme-prod cannot list them"),
    ({"board": ["b1"], "card": ["C 1"]}, {},
     "card C 1 cannot be asked for: it is not written the way this change takes it. One looks like c-1"),
    ({"board": ["b1"], "card": ["c-*"]}, {}, "card c-* is a wildcard, which this change does not take: name each one"),
    ({"board": ["b1"]}, {"reason": "  "}, "a request says why the agent needs this, in a sentence a reviewer can read"),
    ({"board": ["b1"]}, {"reason": None}, "a request says why the agent needs this"),
    ({"board": ["b1"]}, {"days": 0}, "days is a whole number from 1 to 365, or left out for a change with no end date"),
    ({"board": ["b1"]}, {"days": 366}, "days is a whole number from 1 to 365"),
    ({"board": ["b1"]}, {"days": "30"}, "days is a whole number from 1 to 365"),
    ({"board": ["b1"]}, {"days": True}, "days is a whole number from 1 to 365"),
])
def test_what_is_not_a_real_request_is_refused_in_a_sentence(scope, more, says):
    out = check(scope, **more)
    assert out.ok is False and says in sentences(out)[0] and all("\n" not in s for s in sentences(out))


def test_a_list_that_cannot_be_read_refuses_the_value_and_an_enum_takes_its_own_values():
    def broken(d, value, where):
        raise shapes.ListError("Acme did not answer (ConnectError)")

    out = check({"board": ["b1"]}, lister=broken)
    assert sentences(out) == ["the boards could not be read to check b1: Acme did not answer (ConnectError)"]
    kinds = cat(dimension={"of": "card", "values": "enum", "pattern": None, "enum": ["bug", "task"], "example": "bug"},
                rules=[{"method": "PUT", "path": "boards/*/cards", "segment": "^[a-z0-9]+$", "about": "x", "body": "none"}],
                bind={"text": None, "body": {"kind": "card"}})
    assert sentences(check({"board": "b1", "card": "epic"}, kinds)) == ["card is one of bug, task, not epic"]
    held = check({"board": "b1", "card": ["bug"]}, kinds)
    assert held.ok and held.opens == [{"service": "acme", "method": "PUT", "path": "boards/b1/cards", "body": "none",
                                       "body_values": {"kind": ["bug"]}, "about": "x"}]


def test_a_request_wider_than_it_needs_to_be_is_flagged_and_may_still_be_filed():
    # No board named: the whole of the dimension, said plainly, with real values to offer.
    out = check({})
    assert (out.ok, out.problems) == (True, [])
    assert out.flags == [{"dimension": "board", "sentence": "no board named: this request is for every board"},
                         {"dimension": None, "sentence": "no reason given for the wider scope"}]
    assert out.suggestions == [
        {"dimension": "board", "sentence": "name each board the agent needs, at most 2",
         "values": [{"value": v, "label": label} for v, label in BOARDS.items()]},
        {"dimension": "card", "sentence": "card can make this narrower. The cards it may change."},
        {"dimension": None, "sentence": "say in widened_because why the wider scope is needed, or make the request narrower"}]
    assert out.said == "Change any card on every board" and out.scope["where"] == {} and out.scope["flags"] == out.flags
    # The dimension left open pins nothing: its * stays a *.
    assert out.opens == [{"service": "acme", "method": "PUT", "path": "boards/*/cards/{text}", "body": "none",
                          "about": "Change a card."}]
    # Every one of them asked for where real ones can be named is the same request, and says what was written.
    for every in ("*", "all", "ALL", "b*"):
        same = check({"board": [every, "b1"], "card": "c-1"}, widened_because="Every board has launch cards.")
        assert same.ok and same.scope["where"] == {"card": ["c-1"]} and same.flags == [
            {"dimension": "board", "sentence": f"board was given as {every}: this request is for every board", "value": every}]
        assert same.scope["widened_because"] == "Every board has launch cards."
    # More values than a request is meant to name: all of them are kept.
    many = check({"board": ["b1", "b2", "b3"]}, widened_because="Three teams.")
    assert many.ok and many.scope["where"] == {"board": ["b1", "b2", "b3"]} and many.flags == [
        {"dimension": "board", "sentence": "3 boards named: a request is meant to name at most 2"}]
    assert many.suggestions[0] == {"dimension": "board", "sentence": "name at most 2 boards in one request, and file a "
                                                                     "second request for the rest"}
    # A list that cannot be read offers no values, and the suggestion is still made.
    def broken(d, where):
        raise shapes.ListError("no")

    assert check({}, offers=broken).suggestions[0] == {"dimension": "board", "sentence": "name each board the agent needs, at most 2"}
    assert "values" not in check({}, offers=None).suggestions[0]


def test_a_wildcard_and_a_value_outside_its_parent_are_flags_where_the_shape_takes_them():
    wild = cat(dimension={"of": "card", "wildcard": "flagged", "inside": "prefix"})
    out = check({"board": "b1", "card": ["b1-*", "x-9"]}, wild)
    assert out.ok and out.scope["where"]["card"] == ["b1-*", "x-9"]
    assert out.flags == [
        {"dimension": "card", "sentence": "card b1-* stands for more than one card", "value": "b1-*"},
        {"dimension": "card", "sentence": "card x-9 lies outside the board asked for", "value": "x-9"},
        {"dimension": None, "sentence": "no reason given for the wider scope"}]
    assert [s["sentence"] for s in out.suggestions] == [
        "name each card the agent needs in place of b1-*", "a card is expected to start with its board",
        "say in widened_because why the wider scope is needed, or make the request narrower"]
    told = check({"board": "b1", "card": "b1-*"}, wild, widened_because="Cards are made daily.")
    assert [f["sentence"] for f in told.flags] == ["card b1-* stands for more than one card"] and told.suggestions[-1][
        "dimension"] == "card"


@pytest.mark.parametrize("text,cells", [
    ("Sheet1!A1:D50", ("Sheet1", 1, 1, 4, 50)), ("Sheet1!d50:a1", ("Sheet1", 1, 1, 4, 50)),
    ("'Q3 plan'!B2", ("Q3 plan", 2, 2, 2, 2)), ("'it''s'!AA10", ("it's", 27, 10, 27, 10)),
    ("Sheet1!A:C", ("Sheet1", 1, 1, 3, 10 ** 9)), ("Sheet1!2:9", ("Sheet1", 1, 2, 10 ** 9, 9)),
    ("Sheet1!A5:A", ("Sheet1", 1, 5, 1, 10 ** 9)), ("Sheet1", ("Sheet1", 1, 1, 10 ** 9, 10 ** 9)),
    ("Budget 2027", ("Budget 2027", 1, 1, 10 ** 9, 10 ** 9)), ("A1:B2", ("", 1, 1, 2, 2)), ("B7", ("", 2, 7, 2, 7)),
    ("'Totals '!A1", ("Totals ", 1, 1, 1, 1)), ("Totals !A1", ("Totals ", 1, 1, 1, 1)), (" Totals!A1", None), ("Totals!A1 ", None),
    ("Sheet1!", None), ("!A1", None), ("Sheet1!A", None), ("Sheet1!A1:B2:C3", None), ("Sheet1!A0", None),
    ("", None), ("a\nb", None), (None, None), ("x" * 201, None), ("'open!A1", None),
])
def test_a_range_of_cells_is_read_with_its_sheet(text, cells):
    assert shapes.a1(text) == cells


def test_a_call_is_held_to_what_was_granted_by_the_form_of_its_pattern():
    cells = shapes.Pattern(form="a1")
    assert cells.takes("Sheet1!A1:D50") is None and cells.takes("Sheet1") is None
    assert cells.takes("A1:D50") == "it names no sheet, and a range is asked for with its sheet before the cells"
    assert cells.takes("Sheet1!A") == "it is not a range of cells"
    for inner in ("Sheet1!A1:D50", "Sheet1!B2", "Sheet1!B2:C9", "'Sheet1'!D50"):
        assert cells.holds("Sheet1!A1:D50", inner), inner
    for outer in ("Sheet1!A1:E50", "Sheet1!A1:D51", "Sheet1!A:D", "Sheet1", "Sheet2!A1", "sheet1!A1", "A1", "B2:C3", "",
                  None, 7, "Sheet1!A1:D50!x", " Sheet1!A1", "Sheet1!A1 ", "'Sheet1 '!A1", "Sheet1 !A1"):
        assert not cells.holds("Sheet1!A1:D50", outer), outer
    assert cells.holds("Sheet1", "Sheet1!A:ZZ") and cells.holds("Sheet1!A:C", "Sheet1!B:B") and not cells.holds("Sheet1!A:C", "Sheet1")
    # A call names its sheet and its cells: a name alone could be read as something else than the sheet.
    assert not cells.holds("Sheet1", "Sheet1") and cells.asks("Sheet1") == "a change names its sheet and its cells in text"
    assert cells.asks("A1:B2") and cells.asks(None) and cells.asks("Sheet1!A1") is None
    # A table is held to the value from the range's first cell: one cell is where it starts, not where it ends.
    assert cells.holds("Sheet1!A1:D50", "Sheet1!A1", (50, 4)) and cells.holds("Sheet1!A1:D50", "Sheet1!C49:D50", (2, 2))
    assert not cells.holds("Sheet1!A1:D50", "Sheet1!A1", (51, 4)) and not cells.holds("Sheet1!A1:D50", "Sheet1!A1", (1, 5))
    assert not cells.holds("Sheet1!A1:D50", "Sheet1!D50", (1, 2)) and cells.holds("Sheet1", "Sheet1!ZZ900", (5000, 500))
    assert cells.holds("Sheet1!A:C", "Sheet1!B7", (9000, 2)) and not cells.holds("Sheet1!A:C", "Sheet1!B7", (1, 3))
    assert cells.whole("Sheet1") and cells.whole("'Q3 plan'") and not cells.whole("Sheet1!A:C") and not cells.whole("A1")
    text = shapes.Pattern(regex=r"^[a-z0-9*.-]+$")
    assert text.takes("api.example.com") is None and text.takes("API") == "it is not written the way this change takes it"
    assert text.holds("api.example.com", "api.example.com") and not text.holds("api.example.com", "apix.example.com")
    assert text.holds("*.example.com", "api.example.com") and not text.holds("*.example.com", "example.org")
    assert text.whole("*") and not text.whole("*.example.com") and text.asks("anything") is None


def test_one_change_fits_one_scope_or_does_not():
    made = cat(bind={"body": {"list.name": "board"}, "unbounded": ["PUT boards/*/cards/{text}"]},
               dimension={"of": "card", "wildcard": "flagged"})
    shape = made.action("acme_card_write").shape
    family = shapes.family_of(shape)
    rule = "PUT boards/*/cards/{text}"

    def fits(where, stars=("b1",), text="c-1", body="its board", key=rule):
        body = {"list": {"name": stars[0] if stars else ""}} if body == "its board" else body
        return family.fits(shape, {"where": where}, rule=key, stars=stars, text=text, body=body)

    assert fits({"board": ["b1", "b2"]}) and not fits({"board": ["b2"]}) and not fits({"board": ["b1"]}, stars=())
    # A dimension the scope leaves out holds nothing: the scope was approved as the whole of it.
    assert fits({}) and fits({}, stars=("b9",), text="anything", body=None)
    # A body value bound to a dimension is one of its values, and is there to be read.
    assert not fits({"board": ["b1", "b2"]}, body={"list": {"name": "b3"}}) and fits({"board": ["b1", "b2"]}, body={"list": {"name": "b2"}})
    assert not fits({"board": ["b1"]}, body={"list": "b1"}) and not fits({"board": ["b1"]}, body=None)
    # A rule that can land past its text is opened only by a value with no edge of its own.
    assert not fits({"board": ["b1"], "card": ["c-1"]}) and fits({"board": ["b1"], "card": ["*"]})
    other = "POST boards/*/cards/{text}"
    assert fits({"board": ["b1"], "card": ["c-1"]}, key=other) and not fits({"board": ["b1"], "card": ["c-1"]}, text="c-2", key=other)
    assert fits({"board": ["b1"], "card": ["c-*"]}, text="c-2", key=other) and not fits({"board": ["b1"], "card": ["c-1"]}, text=None, key=other)
    assert not family.fits(shape, None, rule=rule, stars=("b1",), text="c-1", body=None)
    assert not family.fits(shape, {"where": "b1"}, rule=rule, stars=("b1",), text="c-1", body=None)
    assert family.tools_alone is True


def test_a_reviewer_takes_values_away_or_holds_an_open_dimension_and_never_adds():
    filed = {"where": {"board": ["b1", "b2"]}}
    assert shapes.narrower(filed, {"board": ["b2"]}) == {"board": ["b2"]}
    # A dimension the request left open may be held to values: that is narrowing too.
    assert shapes.narrower(filed, {"board": ["b1", "b2"], "card": ["c-1"]}) == {"board": ["b1", "b2"], "card": ["c-1"]}
    assert shapes.narrower({"where": {}}, {"board": "b1"}) == {"board": "b1"}
    for where, says in (
            ({"board": ["b1", "b3"]}, "a reviewer removes values and adds none: b3 was not asked for as board"),
            ({"board": []}, "board keeps at least one of the values asked for: without it the grant would be wider than the request"),
            ({}, "board keeps at least one of the values asked for"),
            ({"card": ["c-1"]}, "board keeps at least one of the values asked for"),
            (["b1"], "scope names, for each dimension, the values that stay")):
        with pytest.raises(shapes.ScopeError, match=says):
            shapes.narrower(filed, where)


def test_how_long_a_scoped_grant_lasts_is_said_in_words():
    assert shapes.DAYS == (1, 365) and shapes.days_of(None) is None and shapes.days_of(365) == 365
    assert shapes.ends(None, NOW) is None and shapes.ends(1, NOW) == datetime(2026, 10, 28, 12, 0, tzinfo=UTC)
    assert shapes.term(None, None) == "no end date" and shapes.term(1, "2026-10-28T12:00:00Z") == "1 day, until 2026-10-28T12:00:00Z"
    assert shapes.term(30, None) == "30 days from the day it is approved"
    assert shapes.described(cat().action("acme_card_write"))["days"] == {"default": None, "min": 1, "max": 365}
    # A row whose shape the catalogue no longer has opens nothing.
    assert shapes.shown(cat().action("acme_boards_read"), {"where": {}}) == {"said": "", "opens": [], "does_not_open": []}
