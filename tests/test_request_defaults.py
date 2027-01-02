"""What `bab serve` starts with (tenishai/bab#125): a reviewer may not approve their own request
unless the room opts out, and a request for a level that waits past `BAB_REQUEST_TTL_HOURS`
lapses. `Settings` built by hand keep both off, so the other tests do not change."""

from datetime import timedelta

import pytest
from fastapi.testclient import TestClient

from bab import catalogue
from bab.service.app import EXPIRED_REQUEST, Settings, create_app
from bab.service.config import REQUEST_TTL_HOURS, _hours, _off
from bab.service.identity import ConsoleAuth, StaticVerifier
from bab.service.ledger import Ledger, Request
from bab.service.minters import StaticMinter
from bab.store import Tuple
from tests.conftest import FakeStore
from tests.test_service import ADMIN, T0

TTL = 24  # hours: the window the room tests use


def room(ttl_hours: int = TTL):
    """A room on a clock the test moves. Returns the client, the clock and the ledger."""
    clock = [T0]
    ledger = Ledger()
    store = FakeStore({Tuple("user:kyle@example.com", "member", "team:admins")})
    settings = Settings(room="acme", admin_team="admins", security_team="security",
                        now=lambda: clock[0], request_ttl_hours=ttl_hours)
    c = TestClient(create_app(store, catalogue.load("catalogues/room.yaml"), ledger, StaticVerifier({}),
                              ConsoleAuth("console-secret"), {"aws": StaticMinter()}, settings))
    c.put("/topology", json={"agents": [{"name": "ledger", "team": "sre", "namespace": "ledger",
                                         "service_account": "agent-ledger"}]}, headers=ADMIN)
    r = c.put("/integrations/aws-prod", json={"vendor": "aws", "spec": {"role_arn": "arn:aws:iam::111111111111:role/bab"},
                                              "ceiling": ["aws_inventory_read"]}, headers=ADMIN)
    assert r.status_code == 200, r.text
    return c, clock, ledger


def ask(c):
    r = c.post("/requests", json={"agent": "ledger", "integration": "aws-prod",
                                  "permissions": ["aws_inventory_read"]}, headers=ADMIN)
    assert r.status_code in (200, 201, 202), r.text
    return r.json()["id"]


def decide(c, ids, verdict="approve", **more):
    r = c.post("/requests/decide", json={"ids": ids, "verdict": verdict, **more}, headers=ADMIN)
    assert r.status_code == 200, r.text
    return r.json()["results"]


def listed(c, status="pending"):
    return c.get("/requests", params={"status": status}, headers=ADMIN).json()["requests"]


def expired_events(c):
    return c.get("/events", params={"kind": "request.expired"}, headers=ADMIN).json()["events"]


def test_a_switch_is_off_only_for_the_words_that_say_so(monkeypatch):
    name = "BAB_REVIEWER_NOT_REQUESTER"
    monkeypatch.delenv(name, raising=False)
    assert _off(name) is False  # unset: the rule stays on
    for value, off in (("0", True), ("false", True), ("no", True), ("off", True), (" OFF ", True),
                       ("", False), ("1", False), ("true", False), ("yes", False),
                       ("typo", False)):  # anything unrecognised keeps the safer setting
        monkeypatch.setenv(name, value)
        assert _off(name) is off, value


def test_the_hours_are_a_whole_number_and_anything_else_stops_the_service(monkeypatch):
    name = "BAB_REQUEST_TTL_HOURS"
    monkeypatch.delenv(name, raising=False)
    assert REQUEST_TTL_HOURS == 168  # a week
    assert _hours(name, REQUEST_TTL_HOURS) == 168
    for value, hours in (("", 168), ("0", 0), ("1", 1), (" 24 ", 24), ("336", 336)):
        monkeypatch.setenv(name, value)
        assert _hours(name, REQUEST_TTL_HOURS) == hours, value
    for bad in ("abc", "-1", "1.5", "24h", "1e3", "\u0663"):  # the last: an Arabic-Indic 3
        monkeypatch.setenv(name, bad)
        with pytest.raises(SystemExit):
            _hours(name, REQUEST_TTL_HOURS)


def test_settings_built_by_hand_keep_both_off():
    s = Settings(room="acme", admin_team="admins", security_team="security")
    assert s.reviewer_not_requester is False
    assert s.request_ttl_hours == 0


def test_a_request_waits_out_its_window_then_lapses_when_requests_are_listed():
    c, clock, _ = room()
    rid = ask(c)
    clock[0] = T0 + timedelta(hours=TTL - 1)
    assert [r["id"] for r in listed(c)] == [rid]
    clock[0] = T0 + timedelta(hours=TTL)
    assert listed(c) == []
    gone = listed(c, "expired")
    assert [r["id"] for r in gone] == [rid]
    assert gone[0]["decided_by"] == "room@acme"
    assert "ask again" in gone[0]["reason"]
    events = expired_events(c)  # listed three times, lapsed once
    assert len(events) == 1
    assert events[0]["actor"] == "room@acme" and events[0]["detail"]["request"] == rid


def test_decide_skips_a_lapsed_request_and_approves_a_fresh_one_in_the_same_batch():
    c, clock, _ = room()
    old = ask(c)
    clock[0] = T0 + timedelta(hours=TTL + 1)
    fresh = ask(c)
    got = decide(c, [old, fresh])  # nobody listed first: decide lapses it itself
    assert got[0] == {"id": old, "status": "skipped", "reason": EXPIRED_REQUEST}
    assert got[1]["id"] == fresh and got[1]["status"] == "approved"
    assert [e["detail"]["request"] for e in expired_events(c)] == [old]


def test_a_denial_of_a_lapsed_request_is_skipped_too():
    c, clock, _ = room()
    old = ask(c)
    clock[0] = T0 + timedelta(hours=TTL + 1)
    assert decide(c, [old], "deny", reason="no") == [{"id": old, "status": "skipped", "reason": EXPIRED_REQUEST}]
    assert [r["id"] for r in listed(c, "expired")] == [old]


def test_a_request_that_lapsed_earlier_is_still_skipped_with_the_same_sentence():
    c, clock, _ = room()
    old = ask(c)
    clock[0] = T0 + timedelta(hours=TTL + 1)
    assert listed(c) == []  # it lapses here
    assert decide(c, [old])[0]["reason"] == EXPIRED_REQUEST


def test_a_lapsed_request_is_asked_again_and_the_new_one_can_be_approved():
    c, clock, _ = room()
    old = ask(c)
    clock[0] = T0 + timedelta(hours=TTL + 1)
    assert listed(c) == []
    again = ask(c)
    assert again != old
    assert decide(c, [again])[0]["status"] == "approved"


def test_zero_hours_keeps_a_request_waiting_for_ever():
    c, clock, _ = room(ttl_hours=0)
    rid = ask(c)
    clock[0] = T0 + timedelta(days=3650)
    assert [r["id"] for r in listed(c)] == [rid]
    assert decide(c, [rid])[0]["status"] == "approved"
    assert expired_events(c) == []


def test_a_pick_of_repositories_is_not_timed():
    c, clock, ledger = room()
    with ledger.session() as s:
        pick = Request(agent="ledger", integration="aws-prod", permissions=[], requested_by="kyle@example.com",
                       kind="repositories", created_at=T0)
        s.add(pick)
        s.flush()
        pick_id = pick.id
        s.commit()
    clock[0] = T0 + timedelta(hours=TTL * 10)
    assert pick_id in [r["id"] for r in listed(c)]
    assert expired_events(c) == []
