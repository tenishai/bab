"""Write by choice or through an assistant: how write access is asked for is a setting of
each connection, with a default for each vendor.

`choice`: the vendor's whole write permissions are offered and asked for as any permission
is. `assistant`: write is asked for one change at a time, by its scope, and a whole write
permission is not offered and not filed. The catalogue's half is in
tests/test_catalogue.py; here it is the service: what a connection says and what the
listings answer, a request on each kind of connection, a grant that was there before, the
sentence a refusal names what can be asked for with, and the ceilings.
"""

import dataclasses

import httpx
from fastapi.testclient import TestClient

from bab import catalogue
from bab.service.app import Settings, create_app
from bab.service.identity import ConsoleAuth, StaticVerifier
from bab.service.ledger import Ledger
from bab.service.minters import StaticMinter
from bab.store import Tuple
from tests import test_tools_okta as okta_room
from tests.conftest import FakeStore
from tests.test_carried_vendors import INFRA, WEB, Carried, comment
from tests.test_service import T0, grant
from tests.test_tools_okta import (
    ADMIN,
    APP_ASSIGN,
    GROUP,
    GROUP_ADD,
    LOGS,
    OWNER,
    READ,
    USER,
    WRITE,
)

ROOM = {"X-Bab-Console-Token": "console-secret", "X-Bab-Actor": "room@acme"}
NOT_A_WAY = ("write is choice or assistant, or null for the vendor's default: choice offers the vendor's whole write "
             "permissions to pick from, assistant has write asked for one change at a time")
AS_A_CHANGE = ("Change group membership and assignments is not granted whole on okta: write there is asked for as a "
               "change, one scope at a time. Ask for Add people to a group, Assign people to an app or Custom change "
               "with scope; GET /integrations/okta/shapes says what each one names, and POST /requests/check what a "
               "scope would open before it is filed")


def row(c, name="okta") -> dict:
    return next(i for i in c.get("/integrations", headers=ADMIN).json()["integrations"] if i["integration"] == name)


def way(c, name="okta") -> tuple:
    found = row(c, name)
    return found["write"], found["write_set"], found["not_offered"]


def test_a_connection_says_how_write_is_asked_for_and_every_listing_answers_what_holds(monkeypatch):
    r = okta_room.room(monkeypatch)
    out = r.put()
    assert (out.status_code, out.json()["write"], out.json()["write_set"]) == (200, "choice", None)
    # Okta's default is by choice: nothing is left out, and the vendor's rows say the default.
    assert way(r.c) == ("choice", None, [])
    assert r.c.get("/catalogue/okta", headers=OWNER).json()["write"] == "choice"
    assert {v["vendor"]: v["write"] for v in r.c.get("/catalogue", headers=OWNER).json()["vendors"]} == {
        v: "assistant" if v in ("aws", "gcp", "azure") else "choice" for v in catalogue.load("catalogues/room.yaml").vendor_names()}
    # The room says otherwise by itself, as it sends rules: the whole write permission is then marked on the row.
    said = r.c.put("/integrations/okta/rules", json={"write": "assistant"}, headers=ROOM)
    assert (said.status_code, said.json()["write"], said.json()["write_set"]) == (200, "assistant", "assistant")
    assert way(r.c) == ("assistant", "assistant", [WRITE])
    assert r.events("integration.rules")[-1] == {"integration": "okta", "vendor": "okta", "tool_rules": None, "sign": None,
                                                 "write": "assistant"}
    # The shapes are offered either way, and the route says which way holds.
    shapes = r.c.get("/integrations/okta/shapes", headers=OWNER).json()
    assert shapes["write"] == "assistant" and [(s["shape"], s["offered"]) for s in shapes["shapes"]] == [
        (GROUP_ADD, True), (APP_ASSIGN, True), ("okta_custom_change", True)]
    # Left out, it stays: rules sent alone, and a save that describes the connection again.
    assert r.c.put("/integrations/okta/rules", json={"sign": None}, headers=ROOM).json()["write_set"] == "assistant"
    assert "write" not in r.events("integration.rules")[-1]
    assert r.put(token=None).json()["write_set"] == "assistant" and way(r.c) == ("assistant", "assistant", [WRITE])
    # Given, it replaces; null goes back to the vendor's default, on either route.
    body = {"vendor": "okta", "ceiling": [READ, LOGS, WRITE]}
    spec = {"domain": okta_room.HOST, "name": "Okta"}
    assert r.c.put("/integrations/okta", json={**body, "spec": {**spec, "write": "choice"}}, headers=ADMIN).json()["write_set"] == "choice"
    assert way(r.c) == ("choice", "choice", [])
    assert r.c.put("/integrations/okta", json={**body, "spec": {**spec, "write": None}}, headers=ADMIN).json()["write_set"] is None
    assert r.c.put("/integrations/okta/rules", json={"write": "assistant"}, headers=ROOM).status_code == 200
    assert r.c.put("/integrations/okta/rules", json={"write": None}, headers=ROOM).json()["write"] == "choice"
    assert way(r.c) == ("choice", None, []) and r.events("integration.rules")[-1]["write"] is None
    # Any other value is a sentence, and changes nothing.
    for bad in ("sometimes", "Assistant", 7, ["choice"]):
        for refused in (r.c.put("/integrations/okta/rules", json={"write": bad}, headers=ROOM),
                        r.c.put("/integrations/okta", json={**body, "spec": {**spec, "write": bad}}, headers=ADMIN)):
            assert (refused.status_code, refused.json()["detail"]) == (422, NOT_A_WAY), bad
    assert way(r.c) == ("choice", None, [])
    # A vendor with no change to ask for is by choice whatever its connection says: nothing is left out there.
    datadog = {"vendor": "datadog", "spec": {"write": "assistant"}, "ceiling": ["datadog_logs_read", "datadog_monitors_write"]}
    assert r.c.put("/integrations/datadog", json=datadog, headers=ADMIN).status_code == 200
    assert way(r.c, "datadog") == ("choice", "assistant", [])
    assert r.c.post("/requests", json={"agent": "ledger", "integration": "datadog", "permissions": ["datadog_monitors_write"]},
                    headers=OWNER).status_code == 201


def test_a_whole_write_permission_is_asked_for_by_choice_and_is_a_change_where_write_is_through_an_assistant(monkeypatch):
    r = okta_room.holding(monkeypatch, (READ,))
    change = {"method": "PUT", "path": f"groups/{GROUP}/users/{USER}"}
    r.okta.answers[f"PUT groups/{GROUP}/users/{USER}"] = httpx.Response(204)
    ask = {"agent": "ledger", "integration": "okta", "permissions": [WRITE]}
    # By choice, the vendor's default: what the agent lacks is named both ways, the whole permission and the change.
    both = (f"okta PUT groups/{GROUP}/users/{USER} is opened by okta_access_write or okta_group_member_add, and you hold "
            "none of them on okta; its owner can ask for it")
    assert r.said("write", change) == both
    # And the whole permission is asked for, reviewed and granted as it was before there were changes.
    filed = r.c.post("/requests", json=ask, headers=OWNER)
    assert (filed.status_code, filed.json()["kind"], filed.json()["tiers"]) == (201, "standing", {"mutate": 1})
    out = r.c.post("/requests/decide", json={"ids": [filed.json()["id"]], "verdict": "approve"}, headers=ADMIN).json()
    assert out["results"][0]["outcome"] == {WRITE: "granted"}
    held = r.c.get("/agents/ledger/grants", headers=OWNER).json()["grants"][-1]
    # Once a reviewer approved it, it stands until someone takes it back: no end date.
    assert (held["permission"], held["expires_at"]) == (WRITE, None) and "kind" not in held
    assert r.call("write", change) == (False, {"done": True, "status": 204})

    # The connection now asks for write through an assistant. The grant that is there works to its own end.
    assert r.c.put("/integrations/okta/rules", json={"write": "assistant"}, headers=ROOM).status_code == 200
    assert r.call("write", change) == (False, {"done": True, "status": 204})
    assert [e["permission"] for e in r.events("tool.wrote")] == [WRITE, WRITE]
    # A new request for the whole permission is not filed, alone or beside a read: the sentence names the changes.
    for names in ([WRITE], [LOGS, WRITE]):
        refused = r.c.post("/requests", json={**ask, "permissions": names}, headers=OWNER)
        assert (refused.status_code, refused.json()["detail"]) == (422, AS_A_CHANGE)
    assert r.c.get("/requests", headers=ADMIN).json()["requests"] == []
    # A read is asked for as ever, and so is a change: the narrower way is on every connection.
    assert r.c.post("/requests", json={**ask, "permissions": [LOGS]}, headers=OWNER).status_code == 201
    r.okta.answers[f"GET groups/{GROUP}"] = {"id": GROUP, "type": "OKTA_GROUP", "profile": {"name": "Engineering"}}
    scoped = r.c.post("/requests", json={**ask, "permissions": [GROUP_ADD], "scope": {"group": [GROUP]},
                                         "reason": "Ledger adds new joiners to the groups their team uses."}, headers=OWNER)
    assert (scoped.status_code, scoped.json()["kind"]) == (201, "scoped")
    # The grant can be revoked, and what the agent then lacks is named by the change alone.
    assert r.c.delete(f"/grants/{held['id']}", headers=ADMIN).status_code == 200
    assert r.said("write", change) == (f"okta PUT groups/{GROUP}/users/{USER} is opened by okta_group_member_add, which "
                                       "you do not hold on okta; its owner can ask for it")
    # Back by choice, it is both again.
    assert r.c.put("/integrations/okta/rules", json={"write": None}, headers=ROOM).status_code == 200
    assert r.said("write", change) == both


def test_an_agents_own_set_asks_for_write_as_its_connection_does_unless_it_says_otherwise(monkeypatch):
    gh = Carried(monkeypatch)
    levels = ["github_repos_read", "github_pulls_review", "github_pulls_write"]
    gh.put("github", vendor="github", ceiling=levels, spec={"name": "github", "installation_id": "777"})
    gh.put("github-ledger", vendor="github", parent="github", ceiling=levels,
           spec={"name": "ledger's repositories", "repositories": [INFRA, WEB]})
    grant(gh.c, "ledger", "github-ledger", ["github_repos_read"])
    lacking = ("ledger may not call add_issue_comment on github: no approved change opens it; its owner can ask for "
               "Review pull requests in a repository")
    # By choice, GitHub's default: the whole level is the other way to the tool, and is named beside the change.
    assert way(gh.c, "github-ledger") == ("choice", None, [])
    assert comment(gh)[0] == f"{lacking}, or for github_pulls_review and github_pulls_write whole"
    # The connection says assistant, and the set under it says nothing: the set asks as its connection does.
    assert gh.c.put("/integrations/github/rules", json={"write": "assistant"}, headers=ROOM).status_code == 200
    assert way(gh.c, "github-ledger") == ("assistant", None, ["github_pulls_review", "github_pulls_write"])
    assert comment(gh)[0] == lacking
    ask = {"agent": "ledger", "integration": "github-ledger", "permissions": ["github_pulls_review"]}
    refused = gh.c.post("/requests", json=ask, headers=OWNER)
    assert refused.status_code == 422 and refused.json()["detail"].startswith(
        "Review pull requests is not granted whole on github-ledger: write there is asked for as a change, one scope at "
        "a time. Ask for Review pull requests in a repository or Open pull requests in a repository with scope")
    # An owner's pick of repositories keeps the rest of the set as it was, and the set may say its own way.
    assert gh.c.put("/integrations/github-ledger/rules", json={"write": "choice"}, headers=ROOM).json()["write"] == "choice"
    pick = {"vendor": "github", "parent": "github", "spec": {"repositories": [INFRA]}}
    assert gh.c.put("/integrations/github-ledger", json=pick, headers=OWNER).status_code == 200
    assert way(gh.c, "github-ledger") == ("choice", "choice", []) and way(gh.c, "github")[0] == "assistant"
    assert gh.c.post("/requests", json=ask, headers=OWNER).status_code == 201


def test_a_connection_saved_for_reading_gains_no_whole_write_and_one_saved_for_writing_takes_a_request_as_it_is():
    """Two connections saved before there were changes, one for reading and one for reading
    and writing. Whichever release starts on them, and however often, the first gains its
    vendor's shapes and no whole write permission, and the second still carries the one it
    was saved with: it is asked for and granted with nobody saving the connection again."""
    clock = {"now": T0}
    store = FakeStore({Tuple("user:kyle@example.com", "member", "team:admins"), Tuple("team:sre", "team", "agent:ledger")})
    cat = catalogue.load("catalogues/room.yaml")
    before = dataclasses.replace(cat, actions=tuple(a for a in cat.actions if a.shape is None))
    ledger = Ledger()
    settings = Settings(room="acme", admin_team="admins", security_team="security", now=lambda: clock["now"])

    def start(with_cat):
        return TestClient(create_app(store, with_cat, ledger, StaticVerifier({"ledger-token": "ledger"}),
                                     ConsoleAuth("console-secret"), {"okta": StaticMinter()}, settings))

    c = start(before)
    for name, ceiling in (("okta-read", [READ, LOGS]), ("okta-write", [READ, LOGS, WRITE])):
        assert c.put(f"/integrations/{name}", json={"vendor": "okta", "spec": {"domain": "acme.okta.com"}, "ceiling": ceiling},
                     headers=ADMIN).status_code == 200
    changes = [a.name for a in cat.shapes_for("okta")]
    for _ in range(3):  # each start catches the ceilings up, and so does each topology push
        c = start(cat)
        assert c.put("/topology", json={"agents": [{"name": "ledger", "team": "sre"}]}, headers=ADMIN).status_code == 200
        assert {name: row(c, name)["ceiling"] for name in ("okta-read", "okta-write")} == {
            "okta-read": [READ, LOGS, *changes], "okta-write": [READ, LOGS, WRITE, *changes]}
    assert not any(Tuple("team:sre", f"ceiling_{WRITE}", "integration:okta-read") == t for t in store.tuples)

    def asked(name):
        rid = c.post("/requests", json={"agent": "ledger", "integration": name, "permissions": [WRITE]}, headers=OWNER).json()["id"]
        return c.post("/requests/decide", json={"ids": [rid], "verdict": "approve"}, headers=ADMIN).json()["results"][0]["outcome"][WRITE]

    assert asked("okta-write") == "granted"
    assert asked("okta-read").startswith("refused: team:sre holds no ceiling")


def test_a_cloud_asks_for_write_through_an_assistant_unless_its_connection_says_choice():
    store = FakeStore({Tuple("user:kyle@example.com", "member", "team:admins"), Tuple("team:sre", "team", "agent:ledger")})
    c = TestClient(create_app(store, catalogue.load("catalogues/room.yaml"), Ledger(), StaticVerifier({}),
                              ConsoleAuth("console-secret"), {"aws": StaticMinter()},
                              Settings(room="acme", admin_team="admins", security_team="security", now=lambda: T0)))
    whole = ["aws_ecs_update_service", "aws_ec2_stop_instances"]
    saved = c.put("/integrations/aws-prod", headers=ADMIN, json={
        "vendor": "aws", "spec": {"role_arn": "arn:aws:iam::123456789012:role/RoomAccess"}, "ceiling": ["aws_all_read", *whole]})
    assert (saved.status_code, saved.json()["write"], saved.json()["write_set"]) == (200, "assistant", None)
    assert way(c, "aws-prod") == ("assistant", None, whole)
    ask = {"agent": "ledger", "integration": "aws-prod", "permissions": ["aws_ecs_update_service"]}
    refused = c.post("/requests", json=ask, headers=OWNER)
    assert (refused.status_code, refused.json()["detail"]) == (422, (
        "aws_ecs_update_service is not granted whole on aws-prod: write there is asked for as a change, one scope at a "
        "time. Ask for Change DNS records in a hosted zone or Custom change with scope; GET /integrations/aws-prod/shapes "
        "says what each one names, and POST /requests/check what a scope would open before it is filed"))
    assert c.post("/requests", json={**ask, "permissions": ["aws_all_read"]}, headers=OWNER).status_code == 201
    # An admin says this account takes its whole write permissions by choice: they are offered and asked for again.
    assert c.put("/integrations/aws-prod/rules", json={"write": "choice"}, headers=ADMIN).json()["write"] == "choice"
    assert way(c, "aws-prod") == ("choice", "choice", []) and c.post("/requests", json=ask, headers=OWNER).status_code == 201
