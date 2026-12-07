"""A room may ask that a reviewer never approves a request they raised themselves
(tenishai/bab#121). Off by default: a room with one reviewer has nobody else to ask."""

from fastapi.testclient import TestClient

from bab import catalogue
from bab.service.app import OWN_REQUEST, Settings, create_app
from bab.service.config import _on
from bab.service.identity import ConsoleAuth, StaticVerifier
from bab.service.ledger import Ledger
from bab.service.minters import StaticMinter
from bab.store import Tuple
from tests.conftest import FakeStore
from tests.test_service import ADMIN, OWNER, T0

SECOND = {**ADMIN, "X-Bab-Actor": "dana@example.com"}


def room(reviewer_not_requester: bool):
    store = FakeStore({Tuple(f"user:{who}@example.com", "member", "team:admins") for who in ("kyle", "dana")})
    settings = Settings(room="acme", admin_team="admins", security_team="security", now=lambda: T0,
                        reviewer_not_requester=reviewer_not_requester)
    c = TestClient(create_app(store, catalogue.load("catalogues/room.yaml"), Ledger(), StaticVerifier({}),
                              ConsoleAuth("console-secret"), {"aws": StaticMinter()}, settings))
    c.put("/topology", json={"agents": [{"name": "ledger", "team": "sre", "namespace": "ledger",
                                         "service_account": "agent-ledger"}]}, headers=ADMIN)
    r = c.put("/integrations/aws-prod", json={"vendor": "aws", "spec": {"role_arn": "arn:aws:iam::111111111111:role/bab"},
                                              "ceiling": ["aws_inventory_read"]}, headers=ADMIN)
    assert r.status_code == 200, r.text
    return c


def ask(c, who):
    r = c.post("/requests", json={"agent": "ledger", "integration": "aws-prod", "permissions": ["aws_inventory_read"]},
               headers=who)
    assert r.status_code in (200, 201, 202), r.text
    return r.json()["id"]


def decide(c, who, ids, verdict="approve", **more):
    return c.post("/requests/decide", json={"ids": ids, "verdict": verdict, **more}, headers=who).json()["results"]


def status_of(c, rid):
    listed = c.get("/requests", params={"status": "all"}, headers=ADMIN).json()["requests"]
    return next(r["status"] for r in listed if r["id"] == rid)


def test_a_reviewer_cannot_approve_their_own_request_where_the_room_asks_for_that():
    c = room(reviewer_not_requester=True)
    mine, theirs = ask(c, ADMIN), ask(c, OWNER)
    # In one batch: the reviewer's own request is held back with a sentence, the other is decided.
    assert decide(c, ADMIN, [mine, theirs]) == [
        {"id": mine, "status": "skipped", "reason": OWN_REQUEST},
        {"id": theirs, "status": "approved", "outcome": {"aws_inventory_read": "granted"}, "leases_ended": 0}]
    assert status_of(c, mine) == "pending"
    event = c.get("/events", params={"kind": "request.decided"}, headers=ADMIN).json()["events"][0]
    assert event["actor"] == "kyle@example.com" and event["detail"]["own_request"] == [mine]
    # Another reviewer approves it; and a reviewer may still take back what they asked for.
    assert decide(c, SECOND, [mine])[0]["status"] == "approved"
    again = ask(c, ADMIN)
    assert decide(c, ADMIN, [again], "deny", reason="no longer needed") == [{"id": again, "status": "denied"}]


def test_off_by_default_a_reviewer_decides_any_request(monkeypatch):
    c = room(reviewer_not_requester=False)
    mine = ask(c, ADMIN)
    assert decide(c, ADMIN, [mine])[0]["status"] == "approved"
    assert Settings(room="acme", admin_team="admins", security_team="security").reviewer_not_requester is False
    # The switch a deployment sets: unset, empty or anything else is off.
    for value, on in (("1", True), ("true", True), ("on", True), ("", False), ("0", False), ("no", False)):
        monkeypatch.setenv("BAB_REVIEWER_NOT_REQUESTER", value)
        assert _on("BAB_REVIEWER_NOT_REQUESTER") is on
    monkeypatch.delenv("BAB_REVIEWER_NOT_REQUESTER")
    assert _on("BAB_REVIEWER_NOT_REQUESTER") is False
