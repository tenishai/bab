"""Scoped write access on the vendors bab's own tools serve: Okta, Fastly, Google Workspace.

Each shape is data in the room's catalogue over a write rule the vendor already had, and
tests/test_scoped.py holds how a scoped request is checked, filed, reviewed and held, on
one Workspace shape. Here Okta is read in depth through the service (the values listed,
a change that goes through, one that is refused though its path matches a rule, a wide
request that is flagged and filed), and the other shapes are pinned: each parses, binds
and says what a scope opens.
"""

import json

import httpx
import pytest

from bab import catalogue, shapes
from tests import test_tools_fastly as fastly_room
from tests import test_tools_gworkspace as workspace_room
from tests import test_tools_okta as okta_room
from tests.test_tools_okta import (
    ADMIN,
    APP,
    APP_ASSIGN,
    GROUP,
    GROUP_ADD,
    OWNER,
    READ,
    TOKEN,
    USER,
    WRITE,
)

SALES, EVERYONE, PUSHED = "00g2salesSALES2sales5n6", "00g3everyoneEVERYONE7p8", "00g4pushedPUSHED4push9q0"
GRACE = "00u2graceGRACE2grace7r8"
WHY = "Ledger adds new joiners to the groups their team uses."
CAT = catalogue.load("catalogues/room.yaml")


def group(gid, name, kind="OKTA_GROUP"):
    return {"id": gid, "type": kind, "profile": {"name": name, "description": None}, "_links": {"self": {"href": "x"}}}


def person(uid, login):
    return {"id": uid, "status": "ACTIVE", "profile": {"login": login, "email": login}, "credentials": {"provider": {}}}


@pytest.fixture
def r(monkeypatch):
    """Okta connected for reading, `ledger` holding the directory read, and a directory:
    two groups Okta keeps the members of, one every person is in, one an app fills."""
    made = okta_room.room(monkeypatch)
    assert made.put(ceiling=(READ,)).status_code == 200
    made.grant([READ])
    groups = [group(GROUP, "Engineering"), group(SALES, "Sales"), group(EVERYONE, "Everyone", "BUILT_IN"),
              group(PUSHED, "Wiki users", "APP_GROUP")]
    made.okta.answers.update({
        "GET groups": groups, **{f"GET groups/{g['id']}": g for g in groups},
        "GET groups/00g9goneGONE9gone9gone": httpx.Response(404, json={"errorSummary": "Not found"}),
        "GET users": [person(USER, "ada@example.com"), person(GRACE, "grace@example.com")],
        f"GET users/{USER}": person(USER, "ada@example.com"), f"GET users/{GRACE}": person(GRACE, "grace@example.com"),
        "GET apps": [{"id": APP, "name": "bookmark", "label": "Wiki", "status": "ACTIVE"}],
        f"GET apps/{APP}": {"id": APP, "name": "bookmark", "label": "Wiki", "status": "ACTIVE"}})
    return made


def values(r, shape, dimension, **more):
    return r.c.post("/integrations/okta/scope-values", json={"agent": "ledger", "shape": shape, "dimension": dimension,
                                                             **more}, headers=OWNER)


def check(r, shape, scope, **more):
    out = r.c.post("/requests/check", json={"agent": "ledger", "integration": "okta", "shape": shape, "scope": scope,
                                            "reason": WHY, **more}, headers=OWNER)
    assert out.status_code == 200, out.text
    return out.json()


def approved(r, shape, scope, **more) -> dict:
    filed = r.c.post("/requests", json={"agent": "ledger", "integration": "okta", "permissions": [shape], "scope": scope,
                                        "reason": WHY, **more}, headers=OWNER)
    assert filed.status_code == 201, filed.text
    out = r.c.post("/requests/decide", json={"ids": [filed.json()["id"]], "verdict": "approve"}, headers=ADMIN)
    assert out.status_code == 200 and out.json()["results"][0]["status"] == "approved", out.text
    return r.c.get("/agents/ledger/grants", headers=OWNER).json()["grants"][-1]


def add(r, gid=GROUP, uid=USER):
    r.okta.answers[f"PUT groups/{gid}/users/{uid}"] = httpx.Response(204)
    return r.call("write", {"method": "PUT", "path": f"groups/{gid}/users/{uid}"})


# ---- okta: what can be asked for, and the real values ----------------------------------

def test_an_okta_connection_made_for_reading_takes_both_changes_and_lists_the_groups_a_person_fills(r):
    row = next(i for i in r.c.get("/integrations", headers=ADMIN).json()["integrations"] if i["integration"] == "okta")
    assert row["ceiling"] == [READ, GROUP_ADD, APP_ASSIGN, "okta_custom_change"]
    found = r.c.get("/integrations/okta/shapes", headers=OWNER).json()["shapes"]
    assert (found[-1]["shape"], found[-1]["custom"]) == ("okta_custom_change", True)
    found = found[:-1]
    assert [(s["shape"], s["label"], s["say"], s["offered"]) for s in found] == [
        (GROUP_ADD, "Add people to a group", "Add {person} to {group}", True),
        (APP_ASSIGN, "Assign people to an app", "Assign {person} to {app}", True)]
    assert [(d["name"], d["required"], d["values"], d["max"], d["when_absent"]) for d in found[0]["dimensions"]] == [
        ("group", True, "listed", 3, "any group"), ("person", False, "listed", 10, "anyone")]
    # The permission that changes both whole is in the catalogue beside them, and not hidden there.
    rows = {p["name"]: (p["hidden"], p.get("shape")) for g in r.c.get("/catalogue/okta", headers=OWNER).json()["groups"]
            for p in g["permissions"]}
    assert rows[WRITE] == (False, None) and rows[GROUP_ADD] == rows[APP_ASSIGN] == (False, True)
    # The groups listed are the ones Okta keeps the members of: not the one every person is in, nor one an app fills.
    listed = values(r, GROUP_ADD, "group")
    assert listed.status_code == 200, listed.text
    assert listed.json() == {"integration": "okta", "shape": GROUP_ADD, "dimension": "group", "truncated": False,
                             "values": [{"value": GROUP, "label": "Engineering"}, {"value": SALES, "label": "Sales"}]}
    sent = r.okta.sent[-1]
    assert (sent.method, sent.url, sent.query, sent.authorization) == (
        "GET", f"{okta_room.API}/groups", [("limit", "200")], f"SSWS {TOKEN}")
    # A search is Okta's own, and people and apps are listed the same way.
    assert values(r, GROUP_ADD, "group", search="Eng").status_code == 200
    assert r.okta.sent[-1].query == [("limit", "200"), ("q", "Eng")]
    assert values(r, GROUP_ADD, "person").json()["values"] == [
        {"value": USER, "label": "ada@example.com"}, {"value": GRACE, "label": "grace@example.com"}]
    assert values(r, APP_ASSIGN, "app").json()["values"] == [{"value": APP, "label": "Wiki"}]
    assert values(r, APP_ASSIGN, "group").status_code == 422
    # Nothing of the token is in an answer, an event or a ledger row.
    assert [e["dimension"] for e in r.events("scope.listed")] == ["group", "group", "person", "app"]
    assert TOKEN not in r.written_down()


def test_a_narrow_okta_request_says_what_it_opens_and_a_group_that_is_not_there_is_refused(r):
    out = check(r, GROUP_ADD, {"group": [GROUP]})
    assert (out["ok"], out["problems"], out["flags"], out["said"]) == (True, [], [], "Add anyone to Engineering")
    assert [(o["method"], o["path"], o["body"]) for o in out["opens"]] == [("PUT", f"groups/{GROUP}/users/*", "none")]
    # Narrower still is a suggestion, not a flag: the person is the request's to leave open.
    assert [s["dimension"] for s in out["suggestions"]] == ["person"]
    one = check(r, GROUP_ADD, {"group": [GROUP], "person": [USER]})
    assert one["said"] == "Add ada@example.com to Engineering" and one["suggestions"] == []
    assert [o["path"] for o in one["opens"]] == [f"groups/{GROUP}/users/{USER}"]
    # A group that is gone, one an app fills and one every person is in are not values a change could be for.
    for gone in ("00g9goneGONE9gone9gone", PUSHED, EVERYONE):
        bad = check(r, GROUP_ADD, {"group": [gone]})
        assert bad["ok"] is False and bad["problems"] == [{"dimension": "group", "sentence": (
            f"{gone} is not a group this agent's access on okta can change: list them and pick from the list")}]
    # An app is assigned to by the same check: the app's id pins the path and a person the body.
    app = check(r, APP_ASSIGN, {"app": [APP], "person": [GRACE]})
    assert app["ok"] and app["said"] == "Assign grace@example.com to Wiki"
    assert [(o["method"], o["path"], o["body_values"]) for o in app["opens"]] == [("POST", f"apps/{APP}/users", {"id": [GRACE]})]
    assert r.c.get("/requests", headers=ADMIN).json()["requests"] == []


def test_a_wide_okta_request_is_flagged_for_its_reviewer_and_can_still_be_filed(r):
    wide = check(r, GROUP_ADD, {})
    assert wide["ok"] is True and wide["said"] == "Add anyone to any group"
    assert [f["sentence"] for f in wide["flags"]] == ["no group named: this request is for any group",
                                                      "no reason given for the wider scope"]
    offered = next(s for s in wide["suggestions"] if s["dimension"] == "group")
    assert offered["sentence"] == "name each group the agent needs, at most 3"
    assert offered["values"] == [{"value": GROUP, "label": "Engineering"}, {"value": SALES, "label": "Sales"}]
    filed = r.c.post("/requests", json={"agent": "ledger", "integration": "okta", "permissions": [GROUP_ADD], "scope": {},
                                        "reason": WHY, "widened_because": "It onboards every team."}, headers=OWNER)
    assert filed.status_code == 201, filed.text
    assert [f["sentence"] for f in filed.json()["flags"]] == ["no group named: this request is for any group"]
    assert [o["path"] for o in filed.json()["opens"]] == ["groups/*/users/*"]
    # The shape asked for whole is not a request; the permission it took the place of still is, for a grant made before.
    whole = r.c.post("/requests", json={"agent": "ledger", "integration": "okta", "permissions": [GROUP_ADD]}, headers=OWNER)
    assert whole.status_code == 422 and "is granted for a scope and never whole" in whole.json()["detail"]


# ---- okta: a change is held to what was approved ---------------------------------------

def test_a_person_is_added_to_the_group_that_was_approved_and_to_no_other(r):
    grant = approved(r, GROUP_ADD, {"group": [GROUP]})
    assert (grant["kind"], grant["said"], grant["expires_at"]) == ("scoped", "Add anyone to Engineering", None)
    assert add(r) == (False, {"done": True, "status": 204})
    assert (r.okta.sent[-1].method, r.okta.sent[-1].url) == ("PUT", f"{okta_room.API}/groups/{GROUP}/users/{USER}")
    # The change is on record under the grant it was made under.
    assert r.events("tool.wrote") == [{"agent": "ledger", "toolset": "okta", "integration": "okta", "permission": GROUP_ADD,
                                       "method": "PUT", "glob": "groups/*/users/*", "status": 204, "grant": grant["id"]}]
    # Another group: the path matches the rule, and the scope does not hold it. Nothing is sent.
    sent = len(r.okta.sent)
    refused = (f"okta PUT groups/{SALES}/users/{USER} is outside what was approved on okta: this agent may add anyone to "
               "Engineering only; its owner can ask for more")
    assert add(r, SALES) == (True, refused)
    assert len(r.okta.sent) == sent and r.events("tool.refused")[-1]["reason"] == refused
    # The other change of the permission it took the place of is not opened by this one.
    assign = {"method": "POST", "path": f"apps/{APP}/users", "body": {"id": USER, "scope": "USER"}}
    assert "is opened by okta_access_write or okta_app_assign, and you hold none of them on okta" in r.said("write", assign)
    # A second grant opens the second group, and ending the first leaves it working.
    second = approved(r, GROUP_ADD, {"group": [SALES], "person": [GRACE]})
    assert add(r, SALES, GRACE) == (False, {"done": True, "status": 204})
    assert add(r, SALES, USER)[0] is True  # the second grant names its person
    assert r.c.delete(f"/grants/{grant['id']}", headers=ADMIN).status_code == 200
    assert add(r)[0] is True and add(r, SALES, GRACE) == (False, {"done": True, "status": 204})
    assert r.events("tool.wrote")[-1]["grant"] == second["id"]


def test_an_app_is_assigned_to_for_the_people_a_scope_names(r):
    grant = approved(r, APP_ASSIGN, {"app": [APP], "person": [GRACE]})
    r.okta.answers[f"POST apps/{APP}/users"] = {"id": GRACE, "scope": "USER", "status": "ACTIVE"}
    assign = lambda uid: r.call("write", {"method": "POST", "path": f"apps/{APP}/users", "body": {"id": uid, "scope": "USER"}})
    assert assign(GRACE)[0] is False and r.okta.sent[-1].body == {"id": GRACE, "scope": "USER"}
    sent = len(r.okta.sent)
    assert assign(USER) == (True, (f"okta POST apps/{APP}/users is outside what was approved on okta: this agent may assign "
                                   "grace@example.com to Wiki only; its owner can ask for more"))
    assert len(r.okta.sent) == sent and r.events("tool.wrote")[-1]["grant"] == grant["id"]


def test_a_grant_of_the_whole_okta_permission_changes_what_it_always_changed(monkeypatch):
    w = okta_room.holding(monkeypatch, (READ, WRITE))
    assert add(w) == (False, {"done": True, "status": 204}) and add(w, SALES) == (False, {"done": True, "status": 204})
    assert [e.get("grant") for e in w.events("tool.wrote")] == [None, None]


# ---- the other shapes: each parses, binds and says what it opens ------------------------

def opens(name, where):
    act = CAT.action(name)
    return [(o["service"], o["method"], o["path"], o.get("text"), o.get("body_values"))
            for o in shapes.family_of(act.shape).opens(act.extra, act.shape, {"where": where})]


def test_the_fastly_shape_is_one_purge_held_to_named_services_and_keys():
    act = CAT.action("fastly_key_purge")
    assert (act.tier, act.hidden, CAT.action("fastly_purge_write").hidden) == ("mutate", False, False)
    assert act.extra["rest"][0]["write"] == CAT.action("fastly_purge_write").extra["rest"][0]["write"]
    assert act.shape.bind == {"path": ["service"], "text": "surrogate_key", "unbounded": [], "body": {}, "table": ""}
    service, key = act.shape.dimensions
    assert (service.values, service.required, service.max, service.listing["through"], service.listing["path"]) == (
        "listed", True, 2, "fastly_services_read", "service")
    assert (key.values, key.required, key.wildcard, key.absent) == ("pattern", True, "flagged", "any surrogate key")
    sid = fastly_room.SERVICE
    assert opens("fastly_key_purge", {"service": [sid], "surrogate_key": ["product-1234", "news-*"]}) == [
        ("fastly", "POST", f"service/{sid}/purge/{{text}}", ["product-1234", "news-*"], None)]
    assert opens("fastly_key_purge", {}) == [("fastly", "POST", "service/*/purge/{text}", None, None)]
    # A key is written whole, or as one beginning with a * after it; a * in the middle is not a key.
    assert [key.pattern.takes(v) is None for v in ("product-1234", "news-*", "*", "a*b", "two words", "")] == [
        True, True, True, False, False, False]
    assert [key.pattern.holds("news-*", asked) for asked in ("news-1", "news-", "old-news-1", "product-1")] == [
        True, True, False, False]


def test_a_purge_is_held_to_the_service_and_the_keys_that_were_approved(monkeypatch):
    f = fastly_room.holding(monkeypatch, (fastly_room.ALL,))
    sid, other = fastly_room.SERVICE, "OtherServiceOtherSvc01"
    f.fastly.answers.update({f"GET service/{sid}": {"id": sid, "name": "www"}, f"GET service/{other}": {"id": other, "name": "api"}})
    scope = {"service": [sid], "surrogate_key": ["news-*"]}
    out = f.c.post("/requests/check", json={"agent": "ledger", "integration": "fastly", "shape": "fastly_key_purge",
                                            "scope": scope, "reason": WHY}, headers=OWNER).json()
    assert out["ok"] is True and out["said"] == "Purge news-* from www"
    assert out["flags"][0]["sentence"] == "surrogate_key news-* stands for more than one surrogate_key"
    filed = f.c.post("/requests", json={"agent": "ledger", "integration": "fastly", "permissions": ["fastly_key_purge"],
                                        "scope": scope, "reason": WHY, "widened_because": "News keys carry a date."},
                     headers=OWNER)
    assert filed.status_code == 201, filed.text
    assert f.c.post("/requests/decide", json={"ids": [filed.json()["id"]], "verdict": "approve"},
                    headers=ADMIN).json()["results"][0]["status"] == "approved"
    purge = lambda service, key: f.call("write", {"method": "POST", "path": f"service/{service}/purge/{{text}}", "text": key})
    f.fastly.answers[f"POST service/{sid}/purge/news-2026-12-22"] = {"status": "ok", "id": "1"}
    assert purge(sid, "news-2026-12-22")[0] is False
    sent = len(f.fastly.sent)
    for service, key in ((sid, "product-1234"), (other, "news-2026-12-22")):
        failed, said = purge(service, key)
        assert failed and "is outside what was approved on fastly: this agent may purge news-* from www only" in said
    assert len(f.fastly.sent) == sent and f.events("tool.wrote")[-1]["permission"] == "fastly_key_purge"
    assert "news-2026" not in json.dumps(f.events("tool.wrote"))


def test_the_workspace_shapes_hold_a_doc_by_its_id_and_a_new_file_by_its_folder():
    whole = CAT.action("gworkspace_files_write")
    doc, create = CAT.action("gworkspace_doc_write"), CAT.action("gworkspace_file_create")
    assert not whole.hidden and not doc.hidden and not create.hidden
    # Each is one entry of the permission that changed files whole, and reads nothing.
    assert doc.extra["rest"] == [whole.extra["rest"][6]] and create.extra["rest"] == [whole.extra["rest"][7]]
    assert (doc.extra["scopes"], create.extra["scopes"]) == (["documents"], ["drive.readonly", "drive.file"])
    assert doc.shape.bind["path"] == ["document"] and create.shape.bind["body"] == {"parents": "folder"}
    for act, kind in ((doc, "document"), (create, "folder")):
        (d,) = act.shape.dimensions
        assert (d.values, d.required, d.listing["through"]) == ("listed", True, "gworkspace_files_read")
        assert f"application/vnd.google-apps.{kind}" in d.listing["query"]["q"]
        assert d.listing["one"]["keep"] == {"mimeType": f"application/vnd.google-apps.{kind}", "capabilities.canEdit": "true"}
    one, folder = workspace_room.FILE, "1FolderFolderFolderFolderFolderFolder05"
    assert opens("gworkspace_doc_write", {"document": [one]}) == [("docs", "POST", f"documents/{one}:batchUpdate", None, None)]
    assert opens("gworkspace_file_create", {"folder": [folder]}) == [("drive", "POST", "files", None, {"parents": [folder]})]
    # A new file names one parent, and it is a folder that was asked for: no parent, another, or two, does not fit.
    fits = lambda body: shapes.family_of(create.shape).fits(create.shape, {"where": {"folder": [folder]}}, rule="POST files",
                                                            stars=(), text=None, body=body)
    assert [fits(body) for body in ({"name": "n", "parents": [folder]}, {"name": "n", "parents": ["1OtherOtherOtherOther"]},
                                    {"name": "n", "parents": [folder, "1OtherOtherOtherOther"]}, {"name": "n", "parents": []},
                                    {"name": "n"})] == [True, False, False, False, False]


def test_a_doc_and_a_new_file_go_where_they_were_approved_and_nowhere_else(monkeypatch):
    w = workspace_room.holding(monkeypatch, (workspace_room.READ,))
    doc, other, folder = workspace_room.FILE, "1OtherDocOtherDocOtherDocOtherDocOther06", "1FolderFolderFolderFolderFolderFolder05"
    kinds = {doc: "document", other: "document", folder: "folder"}
    w.google.answers.update({f"GET {workspace_room.DRIVE}/files/{fid}": {
        "id": fid, "name": f"A {kind}", "mimeType": f"application/vnd.google-apps.{kind}", "capabilities": {"canEdit": True}}
        for fid, kind in kinds.items()})

    def grant(shape, scope):
        filed = w.c.post("/requests", json={"agent": "ledger", "integration": "workspace", "permissions": [shape],
                                            "scope": scope, "reason": WHY}, headers=OWNER)
        assert filed.status_code == 201, filed.text
        assert w.c.post("/requests/decide", json={"ids": [filed.json()["id"]], "verdict": "approve"},
                        headers=ADMIN).json()["results"][0]["status"] == "approved"

    grant("gworkspace_doc_write", {"document": [doc]})
    grant("gworkspace_file_create", {"folder": [folder]})
    change = lambda fid: w.call("write", {"service": "docs", "method": "POST", "path": f"documents/{fid}:batchUpdate",
                                          "body": workspace_room.APPEND})
    w.google.answers[f"POST {workspace_room.DOCS}/documents/{doc}:batchUpdate"] = {"documentId": doc}
    assert change(doc)[0] is False
    failed, said = change(other)
    assert failed and "is outside what was approved on workspace: this agent may change the text of A document only" in said
    make = lambda parent: w.call("write", {"service": "drive", "method": "POST", "path": "files", "body": {
        "name": "Notes", "mimeType": "application/vnd.google-apps.document", "parents": [parent]}})
    w.google.answers[f"POST {workspace_room.DRIVE}/files"] = {"id": "1NewNewNewNewNewNewNew", "name": "Notes"}
    assert make(folder)[0] is False
    failed, said = make(other)
    assert failed and "is outside what was approved on workspace: this agent may make new files in A folder only" in said
    assert [e["permission"] for e in w.events("tool.wrote")] == ["gworkspace_doc_write", "gworkspace_file_create"]
    # A token for either carries the scopes its own rule needs, and the read's when the agent holds it.
    assert set(w.scopes()) >= {"documents", "drive.file", "drive.readonly"}
