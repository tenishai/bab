"""Scoped write access: a change asked for one scope, checked, filed, reviewed and held.

The room of tests/test_tools_gworkspace.py: one Google Workspace connection, the real
`WorkspaceMinter` over a stand-in for Google's token service, and a stand-in for Drive and
Sheets behind httpx. The one shape is `gworkspace_sheet_write`: cells of the spreadsheets
a request names.
"""

import datetime
import json

import httpx
import pytest

from tests.test_tools_gworkspace import (
    ADMIN,
    DRIVE,
    FILE,
    OWN,
    OWNER,
    READ,
    SHEET,
    T0,
    WRITE,
    Room,
    room,
)

BUDGET, FORECAST = FILE, "1ForecastForecastForecastForecastForecast01"
VIEWED, DOC, GONE = ("1ViewOnlyViewOnlyViewOnlyViewOnlyViewOnly02", "1DocDocDocDocDocDocDocDocDocDocDocDocDoc003",
                     "1GoneGoneGoneGoneGoneGoneGoneGoneGoneGone04")
SPREADSHEET = "application/vnd.google-apps.spreadsheet"
ROOM_ACTOR = {"X-Bab-Console-Token": "console-secret", "X-Bab-Actor": "room@acme"}
WHY = "Ledger posts the weekly numbers into the budget."
NOTS = ["Any other spreadsheet, and any Doc, Slides file or other file.",
        "Deleting, renaming, moving or sharing a spreadsheet, or changing who can open it.",
        "Adding, deleting or renaming a sheet, and changing formatting, charts or protected ranges.",
        "Reading: what the agent may read is its read access, and is not changed by this."]


def drive(r: Room) -> Room:
    """What Drive holds for the agent's own address: two Sheets it can edit, one it can
    only read, a Doc, and nothing under one id."""
    def one(fid, name, kind=SPREADSHEET, edit=True):
        return {"id": fid, "name": name, "mimeType": kind, "capabilities": {"canEdit": edit}}

    r.google.answers.update({
        f"GET {DRIVE}/files": {"files": [one(BUDGET, "Budget 2027"), one(FORECAST, "Forecast"),
                                         one(VIEWED, "Board pack", edit=False)]},
        f"GET {DRIVE}/files/{BUDGET}": one(BUDGET, "Budget 2027"),
        f"GET {DRIVE}/files/{FORECAST}": one(FORECAST, "Forecast"),
        f"GET {DRIVE}/files/{VIEWED}": one(VIEWED, "Board pack", edit=False),
        f"GET {DRIVE}/files/{DOC}": one(DOC, "Notes", kind="application/vnd.google-apps.document"),
        f"GET {DRIVE}/files/{GONE}": httpx.Response(404, json={"error": {"code": 404, "message": f"File not found: {GONE}."}})})
    return r


@pytest.fixture
def r(monkeypatch):
    """Google Workspace connected for reading, and `ledger` holding the read level there."""
    made = room(monkeypatch)
    assert made.put(ceiling=(READ,)).status_code == 200
    made.grant([READ])
    return drive(made)


def check(r: Room, scope, **more):
    out = r.c.post("/requests/check", json={"agent": "ledger", "integration": "workspace", "shape": SHEET, "scope": scope,
                                            "reason": WHY, **more}, headers=OWNER)
    assert out.status_code == 200, out.text
    return out.json()


def ask(r: Room, scope, **more):
    return r.c.post("/requests", json={"agent": "ledger", "integration": "workspace", "permissions": [SHEET],
                                       "scope": scope, "reason": WHY, **more}, headers=OWNER)


def decide(r: Room, rid, verdict="approve", headers=ADMIN, **more):
    return r.c.post("/requests/decide", json={"ids": [rid], "verdict": verdict, **more}, headers=headers)


def approved(r: Room, scope, **more) -> dict:
    """File a scoped request and approve it as it is: the grant row as it is listed."""
    filed = ask(r, scope, **{k: v for k, v in more.items() if k != "at_review"})
    assert filed.status_code == 201, filed.text
    out = decide(r, filed.json()["id"], **more.get("at_review", {}))
    assert out.status_code == 200 and out.json()["results"][0]["status"] == "approved", out.text
    return r.c.get("/agents/ledger/grants", headers=OWNER).json()["grants"][-1]


def one_cell(path_id=BUDGET, text=None, method="PUT"):
    """What a scope opens on one spreadsheet for one rule, less the body and the sentence."""
    suffix = ":append" if method == "POST" else ""
    return {"service": "sheets", "method": method, "path": f"spreadsheets/{path_id}/values/{{text}}{suffix}",
            **({"text": text} if text else {})}


def opened(out) -> list[dict]:
    return [{k: v for k, v in entry.items() if k not in ("body", "about")} for entry in out["opens"]]


# ---- what can be asked for, and the real values ---------------------------------------

def test_a_connection_made_for_reading_takes_its_vendors_shapes_and_says_what_each_is(r):
    # Connected with the read level alone: the shape rides with any ceiling, and a reviewer is the control.
    row = next(i for i in r.c.get("/integrations", headers=ADMIN).json()["integrations"] if i["integration"] == "workspace")
    assert row["ceiling"] == [READ, SHEET]
    out = r.c.get("/integrations/workspace/shapes", headers=OWNER).json()
    assert (out["integration"], out["vendor"], out["why_not"]) == ("workspace", "gworkspace", None)
    (shape,) = out["shapes"]
    assert (shape["shape"], shape["label"], shape["say"], shape["offered"], shape["why_not"]) == (
        SHEET, "Change cells in a Sheet", "Change cells of {range} in {spreadsheet}", True, None)
    assert shape["does_not_open"] == NOTS and shape["days"] == {"default": None, "min": 1, "max": 365}
    sheet, cells = shape["dimensions"]
    assert {k: v for k, v in sheet.items() if k != "about"} == {
        "name": "spreadsheet", "required": True, "values": "listed", "max": 3, "wildcard": "refused",
        "when_absent": "every spreadsheet the agent can edit", "example": FILE}
    assert {k: v for k, v in cells.items() if k != "about"} == {
        "name": "range", "required": False, "values": "pattern", "max": 5, "wildcard": "refused",
        "pattern": {"form": "a1"}, "under": "spreadsheet", "when_absent": "any sheet", "example": "Sheet1!A1:D50"}
    # Nothing was asked of Google to say it, and it is the console's to read, not an agent's.
    assert r.google.sent == [] and r.c.get("/integrations/workspace/shapes").status_code == 401
    assert r.c.get("/integrations/nope/shapes", headers=OWNER).status_code == 404
    # A vendor with no shape says so; a connection that grants nothing is not offered one.
    assert r.c.put("/integrations/okta", json={"vendor": "okta", "spec": {"domain": "acme.okta.com"},
                                               "ceiling": ["okta_directory_read"]}, headers=ADMIN).status_code == 200
    assert r.c.get("/integrations/okta/shapes", headers=OWNER).json() == {
        "integration": "okta", "vendor": "okta", "shapes": [],
        "why_not": "Okta has no change that can be asked for this way yet"}
    assert r.c.put("/integrations/empty", json={"vendor": "gworkspace", "spec": {}, "ceiling": []}, headers=ADMIN).status_code == 200
    (closed,) = r.c.get("/integrations/empty/shapes", headers=OWNER).json()["shapes"]
    assert (closed["offered"], closed["why_not"]) == (False, (
        "empty grants nothing to agents as it is saved: an admin saves the connection with what agents may hold there"))


def test_a_room_that_cannot_lease_offers_no_shape_and_lists_nothing(monkeypatch):
    bare = room(monkeypatch, pattern="")
    assert bare.put(ceiling=(READ,)).status_code == 200
    cannot = ("the permission service cannot make a credential for workspace yet, so it can neither read what a change "
              "would be for nor carry one out; an admin finishes the connection")
    (shape,) = bare.c.get("/integrations/workspace/shapes", headers=OWNER).json()["shapes"]
    assert (shape["offered"], shape["why_not"]) == (False, cannot)
    listed = bare.c.post("/integrations/workspace/scope-values", json={"agent": "ledger", "shape": SHEET, "dimension": "spreadsheet"},
                         headers=OWNER)
    assert (listed.status_code, listed.json()["detail"]) == (409, cannot)
    # A value that cannot be checked is not filed; a request that names none still can be.
    out = check(bare, {"spreadsheet": [BUDGET]})
    assert out["ok"] is False and out["problems"] == [{"dimension": "spreadsheet", "sentence": (
        f"the spreadsheets could not be read to check {BUDGET}: workspace cannot list them")}]
    assert ask(bare, {"spreadsheet": [BUDGET]}).status_code == 422
    assert bare.google.sent == [] and bare.tokens.calls == []


def test_the_values_listed_are_the_spreadsheets_the_agents_own_address_can_edit(r, caplog):
    caplog.set_level("DEBUG")
    listed = r.c.post("/integrations/workspace/scope-values", json={"agent": "ledger", "shape": SHEET, "dimension": "spreadsheet"},
                      headers=OWNER)
    assert listed.status_code == 200, listed.text
    # The one it can only read is left out: it is not a value a change could be for.
    assert listed.json() == {"integration": "workspace", "shape": SHEET, "dimension": "spreadsheet", "truncated": False,
                             "values": [{"value": BUDGET, "label": "Budget 2027"}, {"value": FORECAST, "label": "Forecast"}]}
    sent = r.google.sent[-1]
    assert (sent.method, sent.url, sent.authorization) == ("GET", f"{DRIVE}/files", f"Bearer imp-2-{OWN}")
    assert sent.query == [
        ("q", f"mimeType = '{SPREADSHEET}' and trashed = false"), ("fields", "files(id,name,capabilities/canEdit),nextPageToken"),
        ("orderBy", "modifiedTime desc"), ("pageSize", "100"), ("corpora", "allDrives"),
        ("supportsAllDrives", "true"), ("includeItemsFromAllDrives", "true")]
    # The token is for that agent's own address, asked for with the read level's scopes and no more.
    assert r.scopes() == ["documents.readonly", "drive.readonly", "presentations.readonly", "spreadsheets.readonly"]
    # A search is plain words inside Drive's own query; a page after this one is said.
    r.google.answers[f"GET {DRIVE}/files"] = {"files": [{"id": BUDGET, "name": "Budget\n2027", "capabilities": {"canEdit": True}}],
                                              "nextPageToken": "page-2"}
    found = r.c.post("/integrations/workspace/scope-values", json={"agent": "ledger", "shape": SHEET, "dimension": "spreadsheet",
                                                                   "search": "Budget 2027"}, headers=OWNER).json()
    assert found["values"] == [{"value": BUDGET, "label": "Budget 2027"}] and found["truncated"] is True
    assert r.google.sent[-1].query[0] == ("q", f"mimeType = '{SPREADSHEET}' and trashed = false and name contains 'Budget 2027'")
    for body, status, says in (
            ({"search": "x' or name contains '"}, 422, "search is plain words: letters, digits, spaces and . _ -, at most 80 characters"),
            ({"dimension": "range"}, 422, "range is written, not picked from a list."),
            ({"dimension": "folder"}, 422, "folder is not something Change cells in a Sheet is narrowed by; it takes spreadsheet, range"),
            ({"shape": WRITE}, 422, f"{WRITE} is not offered yet: no change of that name can be asked for on workspace"),
            ({"shape": "okta_access_write"}, 422, "okta_access_write is not offered yet")):
        out = r.c.post("/integrations/workspace/scope-values", headers=OWNER,
                       json={"agent": "ledger", "shape": SHEET, "dimension": "spreadsheet", **body})
        assert out.status_code == status and says in out.json()["detail"], body
    assert len(r.google.sent) == 2
    # What Google refuses is said, with no token in it.
    echo = " ".join(f"imp-{r.tokens.n + n}-{OWN}" for n in (1, 2))  # whichever token the next call is made with
    r.google.answers[f"GET {DRIVE}/files"] = httpx.Response(403, json={"error": {"code": 403, "message": f"denied {echo}"}})
    failed = r.c.post("/integrations/workspace/scope-values", json={"agent": "ledger", "shape": SHEET, "dimension": "spreadsheet"},
                      headers=OWNER)
    assert failed.status_code == 502 and failed.json()["detail"].startswith(
        "the spreadsheets could not be read: Google Workspace refused drive files on workspace: denied ")
    assert "<token>" in failed.json()["detail"] and r.google.sent[-1].authorization.split()[1] not in failed.text
    # On record: who read which dimension for whom, and how many values, never one of them.
    assert r.events("scope.listed") == [
        {"agent": "ledger", "integration": "workspace", "shape": SHEET, "dimension": "spreadsheet", "values": 2, "truncated": False},
        {"agent": "ledger", "integration": "workspace", "shape": SHEET, "dimension": "spreadsheet", "values": 1, "truncated": True}]
    kept = r.written_down() + caplog.text + listed.text + json.dumps(found) + failed.text
    assert not [x.authorization.split()[1] for x in r.google.sent if x.authorization.split()[1] in kept]
    assert "Budget" not in r.written_down() and r.leases() == []


# ---- the check ---------------------------------------------------------------------

def test_the_check_says_what_a_narrow_request_opens_and_writes_nothing(r):
    before = r.written_down()
    out = check(r, {"spreadsheet": [BUDGET], "range": ["Totals!A1:D50"]})
    assert (out["ok"], out["problems"], out["suggestions"], out["flags"]) == (True, [], [], [])
    assert out["said"] == "Change cells of Totals!A1:D50 in Budget 2027" and out["does_not_open"] == NOTS
    # Values are written into the range and nowhere else; rows are added only where a whole sheet is named.
    assert opened(out) == [one_cell(text=["Totals!A1:D50"])]
    assert out["opens"][0]["body"]["schema"]["required"] == ["values"] and out["opens"][0]["about"].startswith("Write values")
    assert (out["days"], out["expires"], out["term"]) == (None, None, "no end date")
    assert out["scope"] == {"v": 1, "where": {"spreadsheet": [BUDGET], "range": ["Totals!A1:D50"]}, "flags": [],
                            "labels": {"spreadsheet": {BUDGET: "Budget 2027"}}, "widened_because": None, "days": None}
    # Each value is read by itself, as the agent's own address, with the read level's access.
    sent = r.google.sent[-1]
    assert (sent.method, sent.url, sent.authorization) == ("GET", f"{DRIVE}/files/{BUDGET}", f"Bearer imp-2-{OWN}")
    assert sent.query == [("fields", "id,name,mimeType,capabilities/canEdit"), ("supportsAllDrives", "true")]
    whole = check(r, {"spreadsheet": [BUDGET, FORECAST], "range": "Totals"}, days=90)
    assert whole["said"] == "Change cells of Totals in Budget 2027 and Forecast"
    assert opened(whole) == [one_cell(BUDGET, ["Totals"]), one_cell(FORECAST, ["Totals"]),
                             one_cell(BUDGET, ["Totals"], "POST"), one_cell(FORECAST, ["Totals"], "POST")]
    assert (whole["days"], whole["expires"], whole["term"]) == (90, "2027-01-25T12:00:00Z", "90 days, until 2027-01-25T12:00:00Z")
    assert r.written_down() == before and r.leases() == []


def test_the_check_refuses_what_is_not_a_real_request(r):
    for scope, more, dimension, says in (
            ({"spreadsheet": [GONE]}, {}, "spreadsheet",
             f"{GONE} is not a spreadsheet this agent's access on workspace can change: list them and pick from the list"),
            # One it can read and not edit, a Doc, and text that is no id: none is a value a change could be for.
            ({"spreadsheet": [VIEWED]}, {}, "spreadsheet", f"{VIEWED} is not a spreadsheet this agent's access on workspace can change"),
            ({"spreadsheet": [DOC]}, {}, "spreadsheet", f"{DOC} is not a spreadsheet this agent's access on workspace can change"),
            ({"spreadsheet": ["Budget 2027"]}, {}, "spreadsheet", "Budget 2027 is not a spreadsheet this agent's access"),
            ({"spreadsheet": [BUDGET], "range": ["A1:D50"]}, {}, "range",
             ("range A1:D50 cannot be asked for: it names no sheet, and a range is asked for with its sheet before the cells. "
             "One looks like Sheet1!A1:D50")),
            ({"spreadsheet": [BUDGET], "range": ["Totals!A1:"]}, {}, "range", "range Totals!A1: cannot be asked for: it is not a range of cells"),
            ({"spreadsheet": [BUDGET], "folder": ["x"]}, {}, "folder", "folder is not something Change cells in a Sheet is narrowed by"),
            ({"spreadsheet": {"id": BUDGET}}, {}, "spreadsheet", "spreadsheet takes text: one value, or a list of them"),
            ([BUDGET], {}, None, "scope names, for each thing Change cells in a Sheet is narrowed by, the values asked for"),
            ({"spreadsheet": [BUDGET]}, {"reason": ""}, None, "a request says why the agent needs this, in a sentence a reviewer can read"),
            ({"spreadsheet": [BUDGET]}, {"days": 366}, None, "days is a whole number from 1 to 365, or left out for a change with no end date"),
            ({"spreadsheet": [BUDGET]}, {"shape": WRITE}, None, f"{WRITE} is not offered yet: no change of that name can be asked for this way"),
            ({"spreadsheet": [BUDGET]}, {"shape": "gworkspace_docs_write"}, None, "gworkspace_docs_write is not offered yet")):
        out = check(r, scope, **more)
        assert out["ok"] is False and out["problems"][0]["dimension"] == dimension and says in out["problems"][0]["sentence"], scope
        # Filing is the same function: nothing is filed, and the first problem is what is said.
        filed = ask(r, scope, **{("permissions" if k == "shape" else k): ([v] if k == "shape" else v) for k, v in more.items()})
        assert filed.status_code == 422 and filed.json()["detail"] == out["problems"][0]["sentence"], scope
    assert r.c.post("/requests/check", json={"agent": "ledger", "integration": "nope", "shape": SHEET, "scope": {}, "reason": WHY},
                    headers=OWNER).status_code == 404
    two = r.c.post("/requests", json={"agent": "ledger", "integration": "workspace", "permissions": [SHEET, READ],
                                      "scope": {"spreadsheet": [BUDGET]}, "reason": WHY}, headers=OWNER)
    assert (two.status_code, two.json()["detail"]) == (422, "a request for a change names one shape: file one request for each")
    # Google not answering is said, and refuses the value: it could not be checked.
    r.google.answers[f"GET {DRIVE}/files/{BUDGET}"] = httpx.Response(500, json={"error": {"message": "backend"}})
    assert check(r, {"spreadsheet": [BUDGET]})["problems"][0]["sentence"] == (
        f"the spreadsheets could not be read to check {BUDGET}: Google Workspace answered drive files/* with HTTP 500: backend")
    assert [x for x in r.c.get("/requests?status=all", headers=ADMIN).json()["requests"] if x["kind"] == "scoped"] == []


def test_a_request_wider_than_it_needs_to_be_is_guided_flagged_and_can_still_be_filed(r):
    out = check(r, {})
    assert (out["ok"], out["problems"]) == (True, [])
    assert out["flags"] == [
        {"dimension": "spreadsheet", "sentence": "no spreadsheet named: this request is for every spreadsheet the agent can edit"},
        {"dimension": None, "sentence": "no reason given for the wider scope"}]
    # The narrower request is suggested with the real spreadsheets to offer.
    first, second, third = out["suggestions"]
    assert first == {"dimension": "spreadsheet", "sentence": "name each spreadsheet the agent needs, at most 3",
                     "values": [{"value": BUDGET, "label": "Budget 2027"}, {"value": FORECAST, "label": "Forecast"}]}
    assert second["dimension"] == "range" and second["sentence"].startswith("range can make this narrower. The cells the agent may change")
    assert third == {"dimension": None, "sentence": "say in widened_because why the wider scope is needed, or make the request narrower"}
    assert out["said"] == "Change cells of any sheet in every spreadsheet the agent can edit"
    assert opened(out) == [{"service": "sheets", "method": "PUT", "path": "spreadsheets/*/values/{text}"},
                           {"service": "sheets", "method": "POST", "path": "spreadsheets/*/values/{text}:append"}]
    # Said why, the one flag stays for the reviewer; every spreadsheet asked for by a word is the same request.
    told = check(r, {"spreadsheet": "all", "range": "Totals!A:D"}, widened_because="It keeps a sheet in every team's file.")
    assert told["ok"] and told["flags"] == [{"dimension": "spreadsheet", "value": "all", "sentence": (
        "spreadsheet was given as all: this request is for every spreadsheet the agent can edit")}]
    assert told["said"] == "Change cells of Totals!A:D in every spreadsheet the agent can edit"
    assert opened(told) == [{"service": "sheets", "method": "PUT", "path": "spreadsheets/*/values/{text}", "text": ["Totals!A:D"]}]
    # More than a request is meant to name is a flag too.
    r.google.answers.update({f"GET {DRIVE}/files/{sid}": {"id": sid, "name": f"Team {n}", "mimeType": SPREADSHEET,
                                                          "capabilities": {"canEdit": True}}
                             for n, sid in enumerate(("1TeamOneTeamOneTeamOne0001", "1TeamTwoTeamTwoTeamTwo0002"), 1)})
    many = check(r, {"spreadsheet": [BUDGET, FORECAST, "1TeamOneTeamOneTeamOne0001", "1TeamTwoTeamTwoTeamTwo0002"]})
    assert many["ok"] and many["flags"][0] == {"dimension": "spreadsheet", "sentence": (
        "4 spreadsheets named: a request is meant to name at most 3")}
    assert many["said"] == "Change cells of any sheet in Budget 2027, Forecast, Team 1 and Team 2"


# ---- filing ------------------------------------------------------------------------

def test_a_scoped_request_is_filed_with_its_scope_and_its_flags_reach_the_review_listing(r):
    narrow = ask(r, {"spreadsheet": BUDGET, "range": "Totals!A1:D50"}, days=30)
    assert narrow.status_code == 201, narrow.text
    row = narrow.json()
    assert (row["kind"], row["status"], row["permissions"], row["tiers"], row["requested_by"], row["note"]) == (
        "scoped", "pending", [SHEET], {"mutate": 1}, "owner@example.com", WHY)
    assert (row["shape"], row["said"], row["flags"], row["days"], row["term"], row["does_not_open"]) == (
        SHEET, "Change cells of Totals!A1:D50 in Budget 2027", [], 30, "30 days from the day it is approved", NOTS)
    assert opened(row) == [one_cell(text=["Totals!A1:D50"])]
    assert row["scope"] == {"v": 1, "where": {"spreadsheet": [BUDGET], "range": ["Totals!A1:D50"]}, "flags": [],
                            "labels": {"spreadsheet": {BUDGET: "Budget 2027"}}, "widened_because": None, "days": 30}
    wide = ask(r, {}, widened_because="It keeps a sheet in every team's file.", note="ignored when reason is said")
    assert wide.status_code == 201
    flags = [{"dimension": "spreadsheet", "sentence": "no spreadsheet named: this request is for every spreadsheet the agent can edit"}]
    listed = r.c.get("/requests", headers=ADMIN).json()["requests"]
    assert [(x["id"], x["kind"], x["said"], x["flags"], x["term"]) for x in listed] == [
        (row["id"], "scoped", "Change cells of Totals!A1:D50 in Budget 2027", [], "30 days from the day it is approved"),
        (wide.json()["id"], "scoped", "Change cells of any sheet in every spreadsheet the agent can edit", flags, "no end date")]
    assert listed[1]["scope"]["widened_because"] == "It keeps a sheet in every team's file." and listed[1]["note"] == WHY
    # The event says the scope as it was filed.
    created = r.events("request.created")[-2:]
    assert created[0] == {"agent": "ledger", "integration": "workspace", "permissions": 1, "request_kind": "scoped",
                          "shape": SHEET, "scope": row["scope"]}
    assert created[1]["scope"]["flags"] == flags and created[1]["scope"]["where"] == {}
    # Nothing is granted by asking, and a note stands in for a reason that is not given.
    assert [g["permission"] for g in r.c.get("/agents/ledger/grants", headers=OWNER).json()["grants"]] == [READ]
    noted = r.c.post("/requests", json={"agent": "ledger", "integration": "workspace", "permissions": [SHEET],
                                        "scope": {"spreadsheet": [FORECAST]}, "note": "From a note."}, headers=OWNER)
    assert noted.status_code == 201 and noted.json()["note"] == "From a note."
    # The shape is never asked for whole: the sentence names the scoped way.
    bare = r.c.post("/requests", json={"agent": "ledger", "integration": "workspace", "permissions": [SHEET]}, headers=OWNER)
    assert (bare.status_code, bare.json()["detail"]) == (422, (
        "Change cells in a Sheet is granted for a scope and never whole: ask for it with scope, naming spreadsheet, range; "
        "POST /requests/check says what a scope would open before it is filed"))
    assert r.c.post("/requests", json={"agent": "ledger", "integration": "workspace", "permissions": [READ, SHEET]},
                    headers=OWNER).status_code == 422
    assert ask(r, {"spreadsheet": [BUDGET]}).status_code == 201 and r.c.post("/requests", json={}).status_code == 401


# ---- review ------------------------------------------------------------------------

def test_a_reviewer_approves_a_scope_as_filed_and_the_grant_says_what_it_opens(r):
    rid = ask(r, {"spreadsheet": [BUDGET, FORECAST]}).json()["id"]
    # Only a reviewer decides: not the person who asked, and never the room by itself.
    assert decide(r, rid, headers=OWNER).status_code == 403 and decide(r, rid, headers=ROOM_ACTOR).status_code == 403
    assert decide(r, rid, "deny").json()["detail"] == "a denial needs a reason"
    out = decide(r, rid).json()["results"][0]
    assert out == {"id": rid, "status": "approved", "outcome": {SHEET: "granted"}, "leases_ended": 0}
    grant = r.c.get("/agents/ledger/grants", headers=OWNER).json()["grants"][-1]
    assert (grant["permission"], grant["kind"], grant["tier"], grant["gated"], grant["expires_at"], grant["state"]) == (
        SHEET, "scoped", "mutate", False, None, "active")
    assert (grant["said"], grant["term"], grant["days"], grant["flags"], grant["does_not_open"]) == (
        "Change cells of any sheet in Budget 2027 and Forecast", "no end date", None, [], NOTS)
    assert (grant["reason"], grant["requested_by"], grant["granted_by"], grant["request_id"]) == (
        WHY, "owner@example.com", "kyle@example.com", rid)
    assert opened(grant) == [one_cell(BUDGET), one_cell(FORECAST), one_cell(BUDGET, method="POST"), one_cell(FORECAST, method="POST")]
    assert grant["scope"]["where"] == {"spreadsheet": [BUDGET, FORECAST]}
    # A grant of any other permission is listed as it always was.
    read = r.c.get("/agents/ledger/grants", headers=OWNER).json()["grants"][0]
    assert set(read) == {"id", "agent", "integration", "permission", "tier", "gated", "expires_at", "granted_by",
                         "created_at", "request_id", "state"}
    decided = r.events("request.decided")[-1]
    assert decided["scoped"] == [{"id": rid, "shape": SHEET, "filed": grant["scope"], "granted": grant["scope"],
                                  "grant": grant["id"], "expires_at": None}]
    done = r.c.get("/requests?status=approved", headers=ADMIN).json()["requests"][-1]
    assert (done["id"], done["decided_by"], done["outcome"], done["term"]) == (rid, "kyle@example.com", {SHEET: "granted"}, "no end date")
    # A denial grants nothing and says the scope it turned down.
    other = ask(r, {"spreadsheet": [BUDGET], "range": "Totals"}).json()
    assert decide(r, other["id"], "deny", reason="Ask for the totals range.").json()["results"] == [{"id": other["id"], "status": "denied"}]
    assert r.events("request.decided")[-1]["scoped"] == [{"id": other["id"], "shape": SHEET, "filed": other["scope"], "granted": None}]
    assert len(r.c.get("/agents/ledger/grants", headers=OWNER).json()["grants"]) == 2


def test_a_reviewer_may_narrow_a_scope_and_set_or_clear_its_end_and_never_widen_it(r):
    filed = ask(r, {"spreadsheet": [BUDGET, FORECAST], "range": ["Totals", "Notes!A:B"]}, days=30).json()
    rid = filed["id"]
    for body, says in (
            ({"scope": {"spreadsheet": [BUDGET, VIEWED], "range": ["Totals"]}},
             f"a reviewer removes values and adds none: {VIEWED} was not asked for as spreadsheet"),
            ({"scope": {"spreadsheet": [BUDGET], "range": ["Totals!A1:B2"]}},
             "a reviewer removes values and adds none: Totals!A1:B2 was not asked for as range"),
            ({"scope": {"spreadsheet": [BUDGET]}},
             "range keeps at least one of the values asked for: without it the grant would be wider than the request"),
            ({"scope": {"spreadsheet": [], "range": ["Totals"]}},
             "spreadsheet keeps at least one of the values asked for: without it the grant would be wider than the request"),
            ({"scope": "Totals"}, "scope names, for each dimension, the values that stay"),
            ({"days": 0}, "days is a whole number from 1 to 365, or left out for a change with no end date"),
            ({"days": 400}, "days is a whole number from 1 to 365, or left out for a change with no end date")):
        out = decide(r, rid, **body)
        assert (out.status_code, out.json()["detail"]) == (422, says), body
    # A scope or days is for one scoped request, approved: not a batch, a denial or any other kind.
    plain = r.c.post("/requests", json={"agent": "ledger", "integration": "workspace", "permissions": [READ]}, headers=OWNER)
    one = "scope and days are set on the approval of one scoped request: decide it by itself"
    assert r.c.post("/requests/decide", json={"ids": [rid, rid], "verdict": "approve", "days": 7}, headers=ADMIN).json()["detail"] == one
    assert decide(r, rid, "deny", reason="no", days=7).json()["detail"] == one
    assert plain.status_code in (200, 201)
    assert r.c.get("/requests", headers=ADMIN).json()["requests"][0]["status"] == "pending"
    sent = len(r.google.sent)
    out = decide(r, rid, scope={"spreadsheet": [BUDGET], "range": ["Totals"]}, days=7).json()["results"][0]
    assert out["status"] == "approved" and out["outcome"] == {SHEET: "granted", "narrowed_from": filed["scope"]}
    # What was asked for is not read again to be taken away from.
    assert len(r.google.sent) == sent
    grant = r.c.get("/agents/ledger/grants", headers=OWNER).json()["grants"][-1]
    assert grant["scope"] == {"v": 1, "where": {"spreadsheet": [BUDGET], "range": ["Totals"]}, "flags": [],
                              "labels": {"spreadsheet": {BUDGET: "Budget 2027"}}, "widened_because": None, "days": 7}
    assert (grant["said"], grant["expires_at"], grant["term"]) == (
        "Change cells of Totals in Budget 2027", "2026-11-03T12:00:00Z", "7 days, until 2026-11-03T12:00:00Z")
    decided = r.events("request.decided")[-1]["scoped"][0]
    assert (decided["filed"], decided["granted"], decided["narrowed_from"], decided["expires_at"]) == (
        filed["scope"], grant["scope"], filed["scope"], "2026-11-03T12:00:00Z")
    done = r.c.get("/requests?status=approved", headers=ADMIN).json()["requests"][-1]
    assert done["scope"] == grant["scope"] and done["outcome"]["narrowed_from"] == filed["scope"]
    assert done["term"] == "7 days, until 2026-11-03T12:00:00Z"
    # The end that was asked for can be cleared, and stands when the reviewer says nothing of it.
    cleared = approved(r, {"spreadsheet": [FORECAST]}, days=30, at_review={"days": None})
    assert (cleared["expires_at"], cleared["term"], cleared["scope"]["days"]) == (None, "no end date", None)
    kept = approved(r, {"spreadsheet": [FORECAST], "range": "Notes"}, days=30)
    assert (kept["expires_at"], kept["term"]) == ("2026-11-26T12:00:00Z", "30 days, until 2026-11-26T12:00:00Z")


def test_a_reviewer_may_hold_a_dimension_the_request_left_open(r):
    wide = ask(r, {}, widened_because="Every team's file.").json()
    assert [f["dimension"] for f in wide["flags"]] == ["spreadsheet"]
    # A value the reviewer adds to an open dimension is checked as a request's is.
    out = decide(r, wide["id"], scope={"spreadsheet": [GONE]})
    assert out.status_code == 422 and out.json()["detail"].startswith(f"{GONE} is not a spreadsheet this agent's access")
    out = decide(r, wide["id"], scope={"spreadsheet": [BUDGET], "range": ["Totals!A:D"]}).json()["results"][0]
    assert out["outcome"]["narrowed_from"]["where"] == {}
    grant = r.c.get("/agents/ledger/grants", headers=OWNER).json()["grants"][-1]
    # Held to one spreadsheet and one range, it is no longer wide: the flag is gone with what it was about.
    assert (grant["said"], grant["flags"], grant["scope"]["where"]) == (
        "Change cells of Totals!A:D in Budget 2027", [], {"spreadsheet": [BUDGET], "range": ["Totals!A:D"]})
    assert grant["scope"]["labels"] == {"spreadsheet": {BUDGET: "Budget 2027"}}
    # Approved as it was filed, a wide request is a wide grant, and its flag stays on the row.
    again = approved(r, {}, widened_because="Every team's file.")
    assert again["said"] == "Change cells of any sheet in every spreadsheet the agent can edit"
    assert [f["sentence"] for f in again["flags"]] == ["no spreadsheet named: this request is for every spreadsheet the agent can edit"]
    assert opened(again) == [{"service": "sheets", "method": "PUT", "path": "spreadsheets/*/values/{text}"},
                             {"service": "sheets", "method": "POST", "path": "spreadsheets/*/values/{text}:append"}]


# ---- one tuple, many grants ------------------------------------------------------------

def shape_tuples(r: Room) -> list[str]:
    return sorted(str(t) for t in r.store.tuples if t.relation == SHEET and t.user == "agent:ledger")


def test_the_grants_of_a_shape_share_one_tuple_and_ending_one_leaves_the_others(r):
    tuple_ = f"agent:ledger {SHEET} integration:workspace"
    week = approved(r, {"spreadsheet": [BUDGET]}, days=7)
    assert shape_tuples(r) == [f"{tuple_} until 2026-11-03T12:00:00Z"]
    month = approved(r, {"spreadsheet": [FORECAST]}, days=30)
    assert shape_tuples(r) == [f"{tuple_} until 2026-11-26T12:00:00Z"]
    # A grant with no end beside two that have one: the tuple has none.
    unending = approved(r, {"spreadsheet": [BUDGET], "range": "Totals"})
    assert shape_tuples(r) == [tuple_]
    assert [g["id"] for g in r.c.get("/agents/ledger/grants", headers=OWNER).json()["grants"][1:]] == [
        week["id"], month["id"], unending["id"]]
    # Revoked, the tuple runs to the latest end among the ones left; the room may end a grant for an owner.
    assert r.c.delete(f"/grants/{unending['id']}", headers=OWNER).status_code == 403
    out = r.c.delete(f"/grants/{unending['id']}?on_behalf_of=owner@example.com", headers=ROOM_ACTOR)
    assert out.status_code == 200 and out.json()["revoked"] == unending["id"]
    assert shape_tuples(r) == [f"{tuple_} until 2026-11-26T12:00:00Z"]
    assert r.events("grant.revoked")[-1] == {"grant": unending["id"], "agent": "ledger", "permission": SHEET,
                                             "leases_ended": 0, "by_room": True, "on_behalf_of": "owner@example.com"}
    assert r.c.delete(f"/grants/{month['id']}", headers=ADMIN).status_code == 200
    assert shape_tuples(r) == [f"{tuple_} until 2026-11-03T12:00:00Z"]
    assert r.c.delete(f"/grants/{month['id']}", headers=ADMIN).status_code == 404
    # The last one to go takes the tuple with it, and nothing else on the connection.
    assert r.c.delete(f"/grants/{week['id']}", headers=ADMIN).status_code == 200
    assert shape_tuples(r) == [] and f"agent:ledger {READ} integration:workspace" in map(str, r.store.tuples)
    assert [g["permission"] for g in r.c.get("/agents/ledger/grants", headers=OWNER).json()["grants"]] == [READ]


def test_a_grant_that_runs_out_leaves_the_tuple_to_the_ones_that_have_not(r):
    tuple_ = f"agent:ledger {SHEET} integration:workspace"
    week = approved(r, {"spreadsheet": [BUDGET]}, days=7)
    approved(r, {"spreadsheet": [FORECAST]}, days=30)
    r.clock["now"] = T0 + datetime.timedelta(days=8)
    # The week's grant has run out. Nothing is swept, since the tuple stands for the month's.
    assert r.c.post("/sweep", headers=ADMIN).json()["expired_tuples_deleted"] == 0
    assert shape_tuples(r) == [f"{tuple_} until 2026-11-26T12:00:00Z"]
    states = {g["id"]: g["state"] for g in r.c.get("/agents/ledger/grants", headers=OWNER).json()["grants"]}
    assert states[week["id"]] == "expired" and list(states.values()).count("active") == 2
    # A grant made now, to end before the month's does, leaves the end where it is.
    approved(r, {"spreadsheet": [BUDGET], "range": "Totals"}, days=3)
    assert shape_tuples(r) == [f"{tuple_} until 2026-11-26T12:00:00Z"]
    r.clock["now"] = T0 + datetime.timedelta(days=31)
    assert r.c.post("/sweep", headers=ADMIN).json()["expired_tuples_deleted"] == 1 and shape_tuples(r) == []
    # A tuple that went missing while a grant is in force is put back by the next sweep.
    unending = approved(r, {"spreadsheet": [BUDGET]})
    r.store.tuples = {t for t in r.store.tuples if t.relation != SHEET or t.user != "agent:ledger"}
    assert r.c.post("/sweep", headers=ADMIN).status_code == 200 and shape_tuples(r) == [tuple_]
    # A store that cannot answer refuses the revoke whole: the row is still a grant.
    r.store.broken = True
    assert r.c.delete(f"/grants/{unending['id']}", headers=ADMIN).status_code == 503
    r.store.broken = False
    assert r.c.get("/agents/ledger/grants", headers=OWNER).json()["grants"][-1]["id"] == unending["id"]
