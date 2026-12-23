"""Okta as data: the `okta` toolset is the catalogue's rows and rest.py, with no code of its own.

A room with one Okta connection, the minter the catalogue's vendor block makes
(`kept_token_minters`), the toolset `tools.load` builds from the same catalogue, and a
stand-in for Okta behind httpx. The tests read what reached Okta (method, address, query,
body, whose token, which agent), what the agent was answered, and what the ledger wrote.
"""

import dataclasses
import datetime
import json

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from bab import catalogue
from bab.service import rest, tools
from bab.service.app import Settings, create_app
from bab.service.identity import ConsoleAuth, StaticVerifier
from bab.service.keys import Connections
from bab.service.ledger import Base, Integration, Ledger
from bab.service.minters import KeptTokenMinter, Minted, default_minters, kept_token_minters
from bab.store import Tuple
from tests.conftest import FakeKeys, FakeStore

T0 = datetime.datetime(2026, 10, 27, 12, 0, tzinfo=datetime.UTC)
ADMIN = {"X-Bab-Console-Token": "console-secret", "X-Bab-Actor": "kyle@example.com"}
OWNER = {"X-Bab-Console-Token": "console-secret", "X-Bab-Actor": "owner@example.com"}
LEDGER = {"Authorization": "Bearer ledger-token"}
GATEWAY = {"Authorization": "Bearer gateway-token"}
TOKEN = "sample-token-for-tests-only-not-a-real-one"
HOST = "acme.okta.com"
API = f"https://{HOST}/api/v1"
USER, GROUP, APP = "00u1abcdEFGH2ijkl3m4", "00g1abcdEFGH2ijkl3m4", "0oa1abcdEFGH2ijkl3m4"
READ, LOGS, WRITE = "okta_directory_read", "okta_logs_read", "okta_access_write"
GROUP_ADD, APP_ASSIGN = "okta_group_member_add", "okta_app_assign"
ASK = "its owner can ask for it"


class ClosingStore(FakeStore):
    """Can stop saying yes for a permission the ledger still lists."""

    def __init__(self, tuples=()):
        super().__init__(tuples)
        self.closed: set[str] = set()

    def check(self, user, relation, object, context=None):
        return relation not in self.closed and super().check(user, relation, object, context)


@dataclasses.dataclass
class Sent:
    method: str
    url: str
    query: list
    authorization: str
    agent: str
    body: object = None
    length: str | None = None


class Okta:
    """Stands in for Okta behind httpx: records each request, answers from a script keyed
    by `METHOD path` (a list is answered one item a call, a function is called)."""

    def __init__(self):
        self.sent: list[Sent] = []
        self.answers: dict = {}

    def __call__(self, request: httpx.Request) -> httpx.Response:
        url = str(request.url.copy_with(query=None))
        self.sent.append(Sent(request.method, url, list(request.url.params.multi_items()),
                              request.headers.get("authorization", ""), request.headers.get("user-agent", ""),
                              json.loads(request.content) if request.content else None,
                              request.headers.get("content-length")))
        answer = self.answers.get(f"{request.method} {url.removeprefix(API + '/')}", [])
        if isinstance(answer, list) and answer and isinstance(answer[0], httpx.Response):
            answer = answer.pop(0) if len(answer) > 1 else answer[0]
        if callable(answer):
            answer = answer()
        return answer if isinstance(answer, httpx.Response) else httpx.Response(200, json=answer)


@dataclasses.dataclass
class Room:
    c: TestClient
    store: ClosingStore
    okta: Okta
    keys: FakeKeys
    ledger: Ledger
    clock: dict
    minters: dict

    def rpc(self, method, params=None, *, headers=LEDGER, request_id=1):
        body = {"jsonrpc": "2.0", "id": request_id, "method": method, **({} if params is None else {"params": params})}
        return self.c.post("/tools/okta", json=body, headers=headers)

    def call(self, tool, arguments=None, **kwargs):
        """One `tools/call`: whether it is an error, and what it said (JSON read when it is JSON)."""
        r = self.rpc("tools/call", {"name": tool, "arguments": arguments or {}}, **kwargs)
        assert r.status_code == 200, r.text
        result = r.json()["result"]
        text = result["content"][0]["text"]
        return result["isError"], text if result["isError"] else json.loads(text)

    def said(self, tool, arguments=None) -> str:
        """The sentence a call that is not served is answered with."""
        failed, text = self.call(tool, arguments)
        assert failed is True, text
        return text

    def put(self, *, domain=HOST, token=TOKEN, ceiling=(READ, LOGS, WRITE), name="okta", credential=None):
        body = {"vendor": "okta", "spec": {"domain": domain, "name": "Okta"}, "ceiling": list(ceiling)}
        if credential is not None or token is not None:
            body["credential"] = credential if credential is not None else {"token": token}
        return self.c.put(f"/integrations/{name}", json=body, headers=ADMIN)

    def grant(self, permissions, agent="ledger", integration="okta"):
        rid = self.c.post("/requests", json={"agent": agent, "integration": integration, "permissions": list(permissions)},
                          headers=OWNER).json()["id"]
        out = self.c.post("/requests/decide", json={"ids": [rid], "verdict": "approve"}, headers=ADMIN).json()["results"][0]
        assert out["status"] == "approved" and set(out["outcome"].values()) == {"granted"}, out

    def cards(self):
        return self.c.get("/tools/cards", headers=OWNER).json()["cards"]

    def leases(self):
        return self.c.get("/leases", headers=ADMIN).json()["leases"]

    def events(self, kind):
        """The events of one kind, oldest first."""
        return [e["detail"] for e in self.c.get(f"/events?kind={kind}&order=asc", headers=ADMIN).json()["events"]]

    def written_down(self) -> str:
        """Every ledger row and every listing a person can read, as one string."""
        with self.ledger.session() as s:
            rows = [repr(tuple(r)) for t in Base.metadata.sorted_tables for r in s.execute(select(t))]
        return "\n".join(rows + [self.c.get(p, headers=ADMIN).text
                                 for p in ("/integrations", "/events", "/leases", "/requests", "/tools/cards")])


def room(monkeypatch, *, cat=None) -> Room:
    clock = {"now": T0}
    store = ClosingStore({Tuple("user:kyle@example.com", "member", "team:admins"),
                          Tuple("team:sre", "team", "agent:ledger")})
    okta, keys, ledger = Okta(), FakeKeys(), Ledger()
    monkeypatch.setattr(rest, "TRANSPORT", httpx.MockTransport(okta))
    monkeypatch.setattr(rest, "_now", lambda: clock["now"])
    # Each call asks for its lease again, so a grant that changes between two calls shows.
    monkeypatch.setattr(tools, "RECHECK_SECONDS", 0)
    cat = cat or catalogue.load("catalogues/room.yaml")
    now = lambda: clock["now"].timestamp()
    minters = kept_token_minters(cat, Connections(keys, now=now), now=now)
    verifier = StaticVerifier({"ledger-token": "ledger", "gateway-token": "tool-gateway"})
    app = create_app(store, cat, ledger, verifier, ConsoleAuth("console-secret"), minters,
                     Settings(room="acme", admin_team="admins", security_team="security", now=lambda: clock["now"],
                              gateway_service_account="tool-gateway/tool-gateway"),
                     proxy_verifier=verifier, toolsets=tools.load(("okta",), cat))
    return Room(TestClient(app), store, okta, keys, ledger, clock, minters)


def holding(monkeypatch, permissions=(READ,), *, cat=None) -> Room:
    """A room where Okta is connected with its token and `ledger` holds `permissions` on it."""
    r = room(monkeypatch, cat=cat)
    assert r.put().status_code == 200
    r.grant(permissions)
    return r


@pytest.fixture
def one(monkeypatch):
    return holding(monkeypatch)


@pytest.fixture
def writer(monkeypatch):
    return holding(monkeypatch, (READ, WRITE))


def with_rest(name: str, entry: dict) -> catalogue.Catalogue:
    """The room's catalogue with one Okta permission's entry changed."""
    cat = catalogue.load("catalogues/room.yaml")
    return dataclasses.replace(cat, actions=tuple(
        dataclasses.replace(a, extra={**a.extra, "rest": [{**a.extra["rest"][0], **entry}]}) if a.name == name else a
        for a in cat.actions))


# ---- the catalogue ------------------------------------------------------------------

def test_okta_is_rows_in_the_catalogue_and_no_module():
    cat = catalogue.load("catalogues/room.yaml")
    assert "okta" not in tools.OWN and tools.described(cat) == ("okta", "gworkspace", "fastly")
    api = cat.vendor("okta").api
    assert (api.scope, api.write_scope, api.auth, api.agent_in_user_agent, api.page_link, api.error_text) == (
        "okta:read", "okta:write", "SSWS", True, ("after",), ("errorSummary",))
    assert (api.hosts, api.keep, api.host) == ((".okta.com", ".oktapreview.com", ".okta-emea.com"), ("token",), "domain")
    assert [(a.name, a.tier, a.group) for a in cat.for_vendor("okta")] == [
        (READ, "read", "Directory"), (LOGS, "read", "Audit"), (WRITE, "mutate", "Access"),
        (GROUP_ADD, "mutate", "Access"), (APP_ASSIGN, "mutate", "Access"), ("okta_custom_change", "mutate", "Custom")]
    # The permission that changes both whole is offered where write is asked for by choice, and
    # each change can be asked for as a scope (tests/test_scoped_vendors.py).
    assert [(a.hidden, bool(a.shape)) for a in cat.for_vendor("okta")[2:]] == [
        (False, False), (False, True), (False, True), (False, True)]
    profile = next(p for p, (read, _) in rest._parsed.items() if read is cat and p.vendor == "okta") \
        if tools.load(("okta",), cat) else None
    found = rest.rules(profile, cat)
    directory, log, access = found[READ][0], found[LOGS][0], found[WRITE][0]
    assert directory.allow == access.allow == (
        "users", "users/*", "users/*/groups", "groups", "groups/*", "groups/*/users", "apps", "apps/*", "apps/*/users",
        "apps/*/users/*", "apps/*/groups")
    assert directory.params == access.params == ("q", "search", "filter", "limit", "after", "sortBy", "sortOrder")
    assert (directory.defaults, directory.maxima, directory.writes) == ((("limit", "50"),), (("limit", 200),), ())
    assert directory.omit == access.omit == ("_links", "_embedded", "credentials", "settings.app", "settings.signon")
    assert (log.allow, log.params) == (("logs",), ("since", "until", "filter", "q", "limit", "after", "sortOrder"))
    assert log.windows == (rest.Window("logs", "since", "until", 60, 1440, 90),)
    ids = "^[A-Za-z0-9]{16,40}$"
    assert [(w.method, w.glob, w.kind, w.segment) for w in access.writes] == [
        ("PUT", "groups/*/users/*", "none", ids), ("POST", "apps/*/users", "schema", ids), ("POST", "users/*", "schema", ids)]
    assert access.writes[1].body == {"type": "object", "required": ["id", "scope"], "properties": {
        "id": {"type": "string", "pattern": ids}, "scope": {"const": "USER"}}}
    # The profile attribute rule is carried with no attribute listed, so no body fits it.
    assert access.writes[2].body == {"type": "object", "required": ["profile"], "properties": {
        "profile": {"type": "object", "properties": {}}}} and rest._takes_nothing(access.writes[2].body)
    assert {base for rests in found.values() for base in (r.base for r in rests)} == {"https://{host}/api/v1"}


def test_a_room_cannot_list_a_sign_in_attribute_and_can_list_another():
    def listing(attribute):
        cat = catalogue.load("catalogues/room.yaml")
        entry = cat.action(WRITE).extra["rest"][0]
        rule = {**entry["write"][2], "body": {"schema": {"type": "object", "required": ["profile"], "properties": {
            "profile": {"type": "object", "properties": {attribute: {"type": "string", "maxLength": 255}}}}}}}
        return with_rest(WRITE, {"write": [*entry["write"][:2], rule]})

    for attribute in ("login", "email", "secondEmail", "mobilePhone", "primaryPhone"):
        with pytest.raises(tools.ToolsetError) as exc:
            tools.load(("okta",), listing(attribute))
        assert str(exc.value) == (
            "BAB_TOOLS names okta, and the catalogue cannot serve it: okta_access_write extra.rest[0] write[2] "
            f"body.profile.{attribute} is never written: a credential, or what a person signs in with")
    assert tools.load(("okta",), listing("department"))


# ---- the card: listed only when the toolset can work ---------------------------------

def test_the_card_is_listed_once_a_token_is_kept_and_a_call_before_that_is_refused_in_a_sentence(monkeypatch):
    r = room(monkeypatch)
    listed = r.rpc("tools/list").json()["result"]["tools"]
    assert [t["name"] for t in listed] == ["api", "read", "write"]
    not_yet = ("Okta is not connected here with a token the permission service keeps, so okta.{} cannot run; "
               "an admin connects it under Admin > Integrations")
    assert r.cards() == [] and r.said("api") == not_yet.format("api")
    # A connection saved with no token is still not one the tools can use.
    assert r.put(token=None).json()["credential_kept"] is False
    r.grant([READ])
    assert r.cards() == [] and r.said("read", {"path": "users"}) == not_yet.format("read")
    assert r.events("tool.refused")[-1] == {"agent": "ledger", "toolset": "okta", "tool": "read", "integration": None,
                                            "reason": not_yet.format("read")}
    assert r.okta.sent == [] and r.leases() == []
    assert r.put().json()["credential_kept"] is True
    (card,) = r.cards()
    assert (card["name"], card["path"]) == ("okta", "/tools/okta")
    card = card["card"]
    assert {k: v for k, v in card.items() if k != "tools"} == {
        "handler": "okta", "description": catalogue.load("catalogues/room.yaml").vendor("okta").api.about,
        "required_scope": "okta:read", "labels": {"vendor": "okta"}}
    assert [{k: v for k, v in t.items() if k != "description"} for t in card["tools"]] == [
        {"name": "api", "permissions": ["*"], "risk": "low"}, {"name": "read", "permissions": ["*"], "risk": "low"},
        {"name": "write", "permissions": [WRITE, GROUP_ADD, APP_ASSIGN, "okta_custom_change"], "risk": "write",
         "required_scope": "okta:write"}]
    assert r.call("read", {"path": "users"}) == (False, {"items": [], "count": 0})
    # The connection gone, so is the card.
    assert r.c.delete("/integrations/okta", headers=ADMIN).status_code == 200
    assert r.cards() == [] and r.keys.stored == {}


# ---- keeping the token ---------------------------------------------------------------

def test_a_connection_is_saved_with_its_host_and_its_token_and_the_token_is_kept_and_never_shown(monkeypatch):
    r = room(monkeypatch)
    saved = r.put()
    assert saved.status_code == 200 and saved.json()["credential_kept"] is True and TOKEN not in saved.text
    assert r.keys.stored["okta"]["values"] == {"token": TOKEN, "host": HOST}
    row = next(i for i in r.c.get("/integrations", headers=ADMIN).json()["integrations"] if i["integration"] == "okta")
    assert row["credential_kept"] is True and TOKEN not in json.dumps(row)
    assert r.events("integration.put")[-1]["credential"] == "kept"
    for credential, says in (({"token": ""}, "Okta is connected with token: token missing"),
                             ({"token": TOKEN, "domain": HOST}, "Okta is connected with token and nothing else"),
                             ({"token": "two words"}, ("token must be the Okta API token alone: one run of characters "
                                                      "with no space in it, at most 4096 long")),
                             ({"token": "line\nbreak"}, "token must be the Okta API token alone")):
        refused = r.put(credential=credential)
        assert refused.status_code == 422 and says in refused.json()["detail"], refused.text
    # Only a reviewer hands a token over.
    body = {"vendor": "okta", "spec": {"domain": HOST}, "ceiling": [READ], "credential": {"token": TOKEN}}
    assert r.c.put("/integrations/okta", json=body, headers=OWNER).status_code == 403


@pytest.mark.parametrize("domain", [
    "acme.example.com", "okta.com", "a.b.okta.com", "acme.okta.com.evil.example", "evil.example/acme.okta.com",
    "10.0.0.7", "127.0.0.1", "[::1]", "acme.okta.com:8443", "acme.okta.com/api/v1", "https://acme.okta.com",
    "user@acme.okta.com", "Acme.okta.com", "acme.okta.com.", "localhost", "okta", "acme.svc", "acme.okta.local", "", None,
])
def test_a_host_that_is_not_one_name_before_an_okta_suffix_is_refused_when_the_connection_is_saved(monkeypatch, domain):
    r = room(monkeypatch)
    refused = r.put(domain=domain)
    assert refused.status_code == 422, refused.text
    assert refused.json()["detail"] == (
        "domain must be the Okta host alone: one name before .okta.com, .oktapreview.com or .okta-emea.com, in lower "
        "case, with no https://, no port and no path, e.g. acme.okta.com")
    assert r.keys.stored == {} and r.c.get("/integrations", headers=ADMIN).json()["integrations"] == []
    # A host that is written is held to this with or without a token beside it.
    if domain:
        bare = r.put(domain=domain, token=None)
        assert bare.status_code == 422 and bare.json()["detail"] == refused.json()["detail"]
        assert r.c.get("/integrations", headers=ADMIN).json()["integrations"] == []
    for good in ("acme.oktapreview.com", "acme-2.okta-emea.com"):
        assert r.put(domain=good, name=good.split(".")[0]).status_code == 200


def test_a_connection_saved_with_no_host_and_no_token_is_kept_as_it_was_and_can_do_nothing(monkeypatch):
    """A room that does not hand the token over yet saves what it saved before: a row bab
    cannot use. A token is never kept without the host it is for."""
    r = room(monkeypatch)
    body = {"vendor": "okta", "spec": {"name": "Okta"}, "ceiling": [READ]}
    saved = r.c.put("/integrations/okta", json=body, headers=ADMIN)
    assert saved.status_code == 200 and saved.json()["credential_kept"] is False
    refused = r.c.put("/integrations/okta", json={**body, "credential": {"token": TOKEN}}, headers=ADMIN)
    assert refused.status_code == 422 and refused.json()["detail"].startswith("domain must be the Okta host alone")
    assert r.keys.stored == {} and r.cards() == []
    r.grant([READ])
    assert r.said("read", {"path": "users"}).startswith("Okta is not connected here with a token the permission service keeps")
    # Even with a token kept under that name some other way, a row with no host mints nothing.
    r.keys.stored["okta"] = {"kept_at": 1.0, "values": {"token": TOKEN, "host": HOST}}
    r.keys.deliver()
    assert r.said("read", {"path": "users"}).startswith("okta.read: no lease: okta cannot be used: domain must be the Okta host alone")
    assert r.okta.sent == []


def test_a_host_that_stops_being_oktas_is_refused_when_a_lease_is_minted_and_again_before_a_send(one, monkeypatch):
    # At the mint: the row as the ledger holds it no longer names an Okta host.
    with one.ledger.session() as s:
        s.get(Integration, "okta").spec = {"domain": "evil.example", "name": "Okta"}
        s.commit()
    assert one.said("read", {"path": "users"}) == (
        "okta.read: no lease: okta cannot be used: domain must be the Okta host alone: one name before .okta.com, "
        ".oktapreview.com or .okta-emea.com, in lower case, with no https://, no port and no path, e.g. acme.okta.com; "
        "an admin can save the connection again")
    assert one.okta.sent == [] and one.leases() == []
    with one.ledger.session() as s:
        s.get(Integration, "okta").spec = {"domain": HOST, "name": "Okta"}
        s.commit()
    # At the send: a lease that carries any other host is not used, whoever made it.
    minter = one.minters["okta"]
    for host in ("evil.example", "10.0.0.7", "acme.okta.com:8443", "acme.okta.com/x", "acme.okta.com@evil.example", ""):
        monkeypatch.setattr(minter, "mint", lambda agent, iid, spec, permissions, seconds, host=host: Minted(
            credential={"token": TOKEN, "host": host}, expires_at=one.clock["now"].timestamp() + seconds, handle={}))
        one.clock["now"] += datetime.timedelta(hours=2)  # past the lease kept from the call before
        assert one.said("read", {"path": "users"}) == (
            "okta.read: the lease on okta names a host that is not an Okta host, so nothing is sent there; an admin "
            "can save the connection again")
    assert one.okta.sent == []


def test_a_changed_host_mints_nothing_until_the_token_is_handed_over_again_and_ends_what_is_in_hand(one, monkeypatch):
    # The tools hold a lease for a few seconds, as they do in a running service: a save
    # that changes the host drops what they hold of it too.
    monkeypatch.setattr(tools, "RECHECK_SECONDS", 5.0)
    assert one.call("read", {"path": "users"})[0] is False
    (lease,) = one.leases()
    assert lease["via"] == "tools" and lease["expires_at"] > "2026-10-27T12:00:00"
    one.clock["now"] += datetime.timedelta(minutes=5)
    # The host changes and no token comes with it: the token kept was handed over for the old one.
    moved = one.put(domain="acme.oktapreview.com", token=None)
    assert moved.status_code == 200 and moved.json()["credential_kept"] is False
    (ended,) = one.leases()
    assert ended["expires_at"].startswith("2026-10-27T12:05:00"), ended
    assert one.said("read", {"path": "users"}) == (
        "okta.read: no lease: the host of okta has changed since its token was kept: an admin can save the connection "
        "again with its token")
    assert len(one.okta.sent) == 1 and one.cards() != []
    assert one.events("lease.failed")[-1]["reason"].startswith("the host of okta has changed since its token was kept")
    # Handed over again for the new host, calls go there and nowhere else.
    assert one.put(domain="acme.oktapreview.com").json()["credential_kept"] is True
    assert one.call("read", {"path": "users"})[0] is False
    assert one.okta.sent[-1].url == "https://acme.oktapreview.com/api/v1/users"


def test_a_lease_on_such_a_connection_is_for_babs_own_tools_and_no_other_caller(one):
    said = "okta is used through the permission service's own tools; nothing is leased for it"
    mine = one.c.post("/leases", json={"integration": "okta"}, headers=LEDGER)
    assert (mine.status_code, mine.json()["detail"]) == (409, said) and TOKEN not in mine.text
    named = one.c.post("/leases", json={"integration": "okta", "permissions": [READ]}, headers=LEDGER)
    assert (named.status_code, named.json()["detail"]) == (409, said)
    gateway = one.c.post("/leases/for-agent", json={"agent": "ledger", "integration": "okta"}, headers=GATEWAY)
    assert (gateway.status_code, gateway.json()["detail"]) == (409, said) and TOKEN not in gateway.text
    # Nor a token to list tools with, nor a carried call.
    assert one.c.post("/leases/catalog", json={"integration": "okta"}, headers=GATEWAY).status_code == 501
    carried = one.c.post("/mcp/okta", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, headers=LEDGER)
    assert carried.status_code == 409 and TOKEN not in carried.text
    assert one.leases() == []
    # A lease taken by a tool is then handed to none of them from what is kept of it.
    assert one.call("read", {"path": "users"})[0] is False and [x["via"] for x in one.leases()] == ["tools"]
    again = one.c.post("/leases", json={"integration": "okta"}, headers=LEDGER)
    assert again.status_code == 409 and TOKEN not in again.text
    assert one.minters["okta"].tools_only is True and not hasattr(one.minters["okta"], "catalog_token")


def test_the_minter_is_made_from_the_vendor_block_and_takes_no_name_a_coded_minter_has():
    cat = catalogue.load("catalogues/room.yaml")
    made = default_minters(cat)
    assert type(made["okta"]) is KeptTokenMinter and (made["okta"].name, made["okta"].label) == ("okta", "Okta")
    assert "okta" not in default_minters() and set(default_minters()) == set(made) - {"okta", "fastly"}
    # A vendor that has a minter of its own keeps it, whatever the catalogue comes to say.
    described = dataclasses.replace(cat, vendors=tuple(
        dataclasses.replace(v, name="mcp") if v.name == "okta" else v for v in cat.vendors if v.name != "mcp"))
    assert type(default_minters(described)["mcp"]).__name__ == "McpMinter"
    assert set(kept_token_minters(cat)) == {"okta", "fastly"} and kept_token_minters(None) == {}
    with pytest.raises(ValueError, match="says nothing of its API in the catalogue"):
        KeptTokenMinter(cat.vendor("gcp"))


# ---- api: what may I call ------------------------------------------------------------

def test_api_says_what_each_permission_opens_with_no_lease_and_no_call(writer):
    failed, out = writer.call("api")
    assert failed is False and (out["connection"], out["name"]) == ("okta", "Okta")
    assert [p["permission"] for p in out["permissions"]] == [READ, WRITE]
    reads = out["permissions"][0]["opens"][0]
    assert reads["service"] == "okta" and reads["paths"][:3] == ["users", "users/*", "users/*/groups"]
    assert reads["query"] == ["q", "search", "filter", "limit", "after", "sortBy", "sortOrder"]
    assert (reads["defaults"], reads["max"]) == ({"limit": "50"}, {"limit": 200}) and "writes" not in reads
    assert len(reads["examples"]) == 8 and all("fields" not in e for e in reads["examples"])
    writes = out["permissions"][1]["opens"][0]["writes"]
    assert [(w["method"], w["path"]) for w in writes] == [
        ("PUT", "groups/*/users/*"), ("POST", "apps/*/users"), ("POST", "users/*")]
    assert writes[0]["body"] == "none: send no body" and writes[0]["segment"] == "^[A-Za-z0-9]{16,40}$"
    assert writes[1]["body"]["schema"]["properties"]["scope"] == {"const": "USER"} and "enabled" not in writes[1]
    assert (writes[2]["enabled"], writes[2]["note"]) == (
        False, "nothing is listed for it in this room, so it opens nothing")
    assert writer.okta.sent == [] and writer.leases() == [] and writer.events("tool.called")[-1]["integration"] == "okta"


def test_api_lists_the_log_window_and_the_connections_to_pick_from(monkeypatch):
    r = holding(monkeypatch, (LOGS,))
    opens = r.call("api")[1]["permissions"][0]["opens"][0]
    assert opens["paths"] == ["logs"] and opens["windows"] == [
        {"path": "logs", "from": "since", "to": "until", "default_minutes": 60, "max_minutes": 1440, "back_days": 90}]
    assert r.put(name="okta-preview", domain="acme.oktapreview.com").status_code == 200
    r.grant([READ], integration="okta-preview")
    out = r.call("api")[1]
    assert out["connections"] == [{"connection": "okta", "name": "Okta", "permissions": [LOGS]},
                                  {"connection": "okta-preview", "name": "Okta", "permissions": [READ]}]
    assert r.said("read", {"path": "users"}) == (
        "ledger holds more than one Okta connection, so name one as connection: okta (Okta), okta-preview (Okta)")
    assert r.said("read", {"path": "users", "connection": "elsewhere"}) == (
        f"ledger holds nothing on Okta connection elsewhere; {ASK}. It holds: okta (Okta), okta-preview (Okta)")
    assert r.call("read", {"path": "users", "connection": "okta-preview"})[0] is False
    assert r.okta.sent[-1].url == "https://acme.oktapreview.com/api/v1/users"


# ---- read ----------------------------------------------------------------------------

def test_every_worked_example_reaches_its_address_with_the_token_in_the_header_and_the_agent_named(monkeypatch):
    r = holding(monkeypatch, (READ, LOGS))
    examples = [e for p in r.call("api")[1]["permissions"] for e in p["opens"][0]["examples"]]
    assert len(examples) == 9
    for example in examples:
        failed, out = r.call("read", {k: example[k] for k in ("path", "query", "keep") if k in example})
        assert failed is False, (example, out)
        sent = r.okta.sent[-1]
        assert (sent.method, sent.url, sent.authorization, sent.agent, sent.body) == (
            "GET", f"{API}/{example['path']}", f"SSWS {TOKEN}", "bab-tools agent/ledger", None), example
        asked = {k: str(v) for k, v in example.get("query", {}).items()}
        expected = {"limit": "50", **asked}
        if example["path"] == "logs":
            expected.update(since="2026-10-27T11:00:00Z", until="2026-10-27T12:00:00Z")
        assert dict(sent.query) == expected and len(sent.query) == len(expected), example
        assert TOKEN not in sent.url and TOKEN not in json.dumps(sent.query)
    # What the old lookups did, as reads: a person by login or by email in the path,
    assert r.call("read", {"path": "users/ada@example.com"})[0] is False
    assert r.okta.sent[-1].url == f"{API}/users/ada@example.com"
    # an exact match over login, email and second email as one search,
    search = next(e for e in examples if "secondEmail" in str(e.get("query", {}).get("search")))
    assert search["query"]["search"] == ('profile.login eq "ada@example.com" or profile.email eq "ada@example.com" or '
                                         'profile.secondEmail eq "ada@example.com"')
    # and whether a person is assigned to an app, where not found is the answer.
    r.okta.answers[f"GET apps/{APP}/users/{USER}"] = httpx.Response(404, json={"errorSummary": "Not found"})
    assert r.said("read", {"path": f"apps/{APP}/users/{USER}"}) == (
        f"okta.read: okta apps/{APP}/users/{USER} was not found on okta: it is not there, or the connection's token "
        "cannot see it")
    assert [x["via"] for x in r.leases()] == ["tools"] * len(r.leases())


def test_a_list_is_items_and_what_names_the_next_page_which_is_never_the_address_okta_sent(one):
    page = [{"id": USER, "status": "ACTIVE", "profile": {"login": "ada@example.com", "firstName": "Ada"}}]
    one.okta.answers["GET users"] = httpx.Response(200, json=page, headers={
        "link": '<https://evil.example/api/v1/users?after=00u9zzzz&limit=1&token=x&expand=all>; rel="next", '
                f'<{API}/users?limit=1>; rel="self"'})
    failed, out = one.call("read", {"path": "users", "query": {"limit": 1}})
    assert failed is False and out == {"items": page, "count": 1, "next": {"after": "00u9zzzz"}}
    # The page after is asked for with what next held, and built from the connection's own base.
    one.okta.answers["GET users"] = httpx.Response(200, json=[])
    assert one.call("read", {"path": "users", "query": {"limit": 1, **out["next"]}}) == (False, {"items": [], "count": 0})
    assert [(s.url, s.query) for s in one.okta.sent] == [
        (f"{API}/users", [("limit", "1")]), (f"{API}/users", [("limit", "1"), ("after", "00u9zzzz")])]
    assert all("evil.example" not in s.url for s in one.okta.sent)
    # A cursor that is not a plain short value is not handed on.
    one.okta.answers["GET users"] = httpx.Response(200, json=page, headers={
        "link": f'<{API}/users?after=a%0d%0ab>; rel="next"'})
    assert "next" not in one.call("read", {"path": "users"})[1]
    # An answer cut to fit names no next page, and says how to get a shorter one.
    many = [{"id": f"00u{n:017d}", "profile": {"note": "x" * 400}} for n in range(300)]
    one.okta.answers["GET users"] = httpx.Response(200, json=many, headers={"link": f'<{API}/users?after=00u1>; rel="next"'})
    cut = one.call("read", {"path": "users", "query": {"limit": 200}})[1]
    assert cut["truncated"] is True and "next" not in cut and 0 < cut["count"] < 300
    assert cut["note"] == (f"the answer was too long: it is cut to the first {cut['count']} of 300 items and the next "
                           "page is not named; ask for fewer with a smaller limit, or name the keys you need in keep")
    kept = one.call("read", {"path": "users", "query": {"limit": 200}, "keep": ["id"]})[1]
    assert kept["count"] == 300 and kept["next"] == {"after": "00u1"} and kept["items"][0] == {"id": "00u00000000000000000"}


def test_keep_leaves_the_named_keys_and_credentials_are_in_no_answer(one):
    person = {"id": USER, "status": "ACTIVE", "_links": {"self": {"href": "x"}}, "_embedded": {"x": 1},
              "credentials": {"password": {}, "recovery_question": {"question": "first pet"},
                              "provider": {"type": "OKTA"}},
              "profile": {"login": "ada@example.com", "email": "ada@example.com", "secondEmail": None, "firstName": "Ada"}}
    one.okta.answers[f"GET users/{USER}"] = person
    failed, out = one.call("read", {"path": f"users/{USER}"})
    assert failed is False and out == {"id": USER, "status": "ACTIVE", "profile": person["profile"]}
    assert one.call("read", {"path": f"users/{USER}", "keep": ["id", "profile.login", "credentials", "nope"]})[1] == {
        "id": USER, "profile": {"login": "ada@example.com"}}
    app = {"id": APP, "label": "Wiki", "settings": {"app": {"apiToken": "x"}, "signOn": {"defaultRelayState": "y"},
                                                    "oauthClient": {"client_uri": "https://wiki.example.com",
                                                                    "client_secret": "s3cr3t", "clientSecret": "s3cr3t"}},
           "credentials": {"oauthClient": {"client_secret": "s3cr3t"}}, "password": "p", "passwordPolicy": "kept",
           "accessToken": "t", "api_key": "k", "nested": [{"private_key": "pk", "refreshToken": "rt", "id_token": "it"}]}
    one.okta.answers["GET apps"] = [app]
    (item,) = one.call("read", {"path": "apps"})[1]["items"]
    assert item == {"id": APP, "label": "Wiki",
                    "settings": {"oauthClient": {"client_uri": "https://wiki.example.com", "client_secret": rest.REDACTED,
                                                 "clientSecret": rest.REDACTED}},
                    "password": rest.REDACTED, "passwordPolicy": "kept", "accessToken": rest.REDACTED,
                    "api_key": rest.REDACTED,
                    "nested": [{"private_key": rest.REDACTED, "refreshToken": rest.REDACTED, "id_token": rest.REDACTED}]}
    assert one.said("read", {"path": "users", "keep": "id"}).startswith("keep must be a list of at most 40 dotted keys")


def test_only_the_query_parameters_a_permission_lists_pass_and_a_limit_is_held_to_its_max(one):
    assert one.call("read", {"path": "groups", "query": {"q": "eng", "limit": 5000, "sortBy": "name"}})[0] is False
    assert one.okta.sent[-1].query == [("q", "eng"), ("limit", "200"), ("sortBy", "name")]
    assert one.call("read", {"path": "groups", "query": {"limit": 0}})[0] is False
    assert one.okta.sent[-1].query == [("limit", "1")]
    assert one.call("read", {"path": "groups"})[0] is False and one.okta.sent[-1].query == [("limit", "50")]
    sent = len(one.okta.sent)
    for key in ("expand", "since", "Limit", "fields"):
        said = one.said("read", {"path": "groups", "query": {key: "x"}})
        assert said == (f"the query key {key} is not one okta takes on this path under the permission that opens it; "
                        "okta.api lists the ones it does")
    assert one.said("read", {"path": "groups", "query": {"limit": "many"}}) == "query.limit must be a whole number, at most 200"
    assert one.said("read", {"path": "groups", "query": {"limit": [1, 2]}}) == "query.limit is one value, not a list"
    assert one.said("read", {"path": "users/../logs"}).startswith("path is letters, digits and")
    assert one.said("read", {}).startswith("path is the part of the address after the service's base; okta.api lists")
    assert len(one.okta.sent) == sent
    assert one.events("tool.refused")[-1]["reason"].startswith("the query key fields is not one okta takes")


def test_the_system_log_is_its_own_permission_and_is_read_inside_a_window_the_tool_sets(monkeypatch):
    r = holding(monkeypatch, (READ,))
    assert r.said("read", {"path": "logs"}) == f"okta logs is opened by okta_logs_read, which you do not hold on okta; {ASK}"
    r.grant([LOGS])
    event = {"uuid": "e1", "eventType": "group.user_membership.add", "published": "2026-10-27T11:30:00.000Z",
             "client": {"userAgent": {"rawUserAgent": "bab-tools agent/ledger"}}, "_links": {"x": 1}}
    r.okta.answers["GET logs"] = [event]
    # No window named: the last hour, and both times are sent.
    failed, out = r.call("read", {"path": "logs"})
    assert failed is False and out == {
        "items": [{k: v for k, v in event.items() if k != "_links"}], "count": 1,
        "window": {"since": "2026-10-27T11:00:00Z", "until": "2026-10-27T12:00:00Z"}}
    assert r.okta.sent[-1].query == [("since", "2026-10-27T11:00:00Z"), ("until", "2026-10-27T12:00:00Z"), ("limit", "50")]
    # A window named, a day at most; since alone runs for the hour after it.
    r.call("read", {"path": "logs", "query": {"since": "2026-10-20T00:00:00Z", "until": "2026-10-21T00:00:00Z",
                                              "filter": 'eventType eq "user.session.start"', "limit": 10}})
    assert r.okta.sent[-1].query == [("filter", 'eventType eq "user.session.start"'), ("limit", "10"),
                                     ("since", "2026-10-20T00:00:00Z"), ("until", "2026-10-21T00:00:00Z")]
    assert r.call("read", {"path": "logs", "query": {"since": "2026-10-26T08:00:00Z"}})[1]["window"] == {
        "since": "2026-10-26T08:00:00Z", "until": "2026-10-26T09:00:00Z"}
    sent = len(r.okta.sent)
    for query, says in (
            ({"since": "2026-10-20T00:00:00Z", "until": "2026-10-21T00:00:01Z"},
             ("a window is at most a day wide: ask for 2026-10-20T00:00:00Z to 2026-10-21T00:00:00Z, then the next day in "
             "another call")),
            ({"since": "2026-07-01T00:00:00Z"}, ("a window starts at most 90 days back, which is as long as Okta keeps "
                                                "these; the earliest since is 2026-07-29T12:00:00Z")),
            ({"since": "2026-10-28T00:00:00Z"}, "since must be in the past; it is 2026-10-27T12:00:00Z now"),
            ({"since": "last week"}, "since must be a time in UTC such as 2026-12-01T01:18:00Z"),
            ({"since": ["2026-10-20T00:00:00Z", "2020-01-01T00:00:00Z"]}, "query.since is one value, not a list")):
        assert r.said("read", {"path": "logs", "query": query}) == says
    assert len(r.okta.sent) == sent
    # The log's own parameters are the log permission's, not the directory's.
    assert r.said("read", {"path": "users", "query": {"since": "2026-10-20T00:00:00Z"}}).startswith(
        "the query key since is not one okta takes")
    # The lease is what decides: a log permission that closed while the ledger still lists it reads nothing.
    r.store.closed.add(LOGS)
    assert r.said("read", {"path": "logs"}) == f"okta logs is opened by okta_logs_read, which you do not hold on okta; {ASK}"
    assert len(r.okta.sent) == sent and r.leases()[0]["permissions"] == [READ]


NEVER = ("tokens", "api-tokens", "keys", "secret", "secrets", "credentials", "factors", "sessions", "lifecycle", "roles", "authn",
         "oauth2", "grants")


def test_what_is_never_opened_stays_closed_whatever_a_row_says_and_a_neighbour_word_is_not_it(monkeypatch):
    assert rest.NEVER_OPENED == NEVER
    # A catalogue that opens every path: what is refused here is refused by the code.
    r = holding(monkeypatch, cat=with_rest(READ, {"allow": ["**"], "examples": []}))
    for word in NEVER:
        for path in (word, f"users/{USER}/{word}", f"users/{USER}/{word.upper()}/x", f"{word}/x/y"):
            assert r.said("read", {"path": path}) == (
                f"okta {path} is closed on Okta whatever a permission says; no permission in the room allows it")
    assert r.okta.sent == [] and r.leases() == []
    for path in ("tokensettings", f"users/{USER}/mykeys", "rolesets", "users/grants-report", "api-tokens-old"):
        assert r.call("read", {"path": path})[0] is False and r.okta.sent[-1].url == f"{API}/{path}"
    # With the rows as shipped the same paths are simply not opened, and a row cannot name one.
    shipped = holding(monkeypatch)
    assert shipped.said("read", {"path": f"users/{USER}/factors"}) == (
        f"okta users/{USER}/factors is closed on Okta whatever a permission says; no permission in the room allows it")
    assert shipped.said("read", {"path": "tokensettings"}) == (
        "none of the permissions you hold on okta (okta_directory_read) opens tokensettings on okta; "
        "okta.api lists the paths they open")
    for word in NEVER:
        with pytest.raises(tools.ToolsetError, match="names a call that is never sent"):
            tools.load(("okta",), with_rest(READ, {"allow": [f"users/*/{word}"], "examples": []}))


def test_a_token_okta_does_not_take_is_not_asked_for_again_and_a_403_says_oktas_own_words(one):
    one.okta.answers["GET users"] = httpx.Response(401, json={"errorCode": "E0000011", "errorSummary": "Invalid token provided"})
    assert one.said("read", {"path": "users"}) == (
        "okta.read: Okta did not accept the token kept for okta: it was revoked or has ended. An admin can replace it "
        "by saving the connection again with a new token")
    assert len(one.okta.sent) == 1 and len(one.leases()) == 1
    assert one.events("tool.called")[-1]["outcome"] == "denied"
    one.okta.answers["GET users"] = httpx.Response(403, json={
        "errorSummary": f"You do not have permission to perform the requested action with {TOKEN} " + "y" * 900})
    said = one.said("read", {"path": "users"})
    assert said.startswith("okta.read: Okta refused okta users on okta: You do not have permission to perform the "
                           "requested action with <token> yyy")
    assert said.endswith("y. The room allowed the call, so this is what the token kept for okta may do at Okta; "
                         "an admin can tell") and TOKEN not in said and len(said) < 700
    for status, says in ((429, "okta.read: Okta's rate limit was reached; wait before asking again"),
                         (302, "okta.read: Okta answered okta users with a redirect, which is not followed"),
                         (400, "Okta could not read okta users: Invalid search criteria.")):
        one.okta.answers["GET users"] = httpx.Response(status, json={"errorSummary": "Invalid search criteria."},
                                                       headers={"location": "https://evil.example/"})
        assert one.said("read", {"path": "users"}) == says
    assert all(s.url == f"{API}/users" for s in one.okta.sent)


# ---- write ---------------------------------------------------------------------------

def test_each_change_is_the_one_request_its_rule_allows_and_is_put_on_record_without_its_body(writer):
    writer.okta.answers[f"PUT groups/{GROUP}/users/{USER}"] = httpx.Response(204)
    failed, out = writer.call("write", {"method": "put", "path": f"groups/{GROUP}/users/{USER}"})
    assert (failed, out) == (False, {"done": True, "status": 204})
    sent = writer.okta.sent[-1]
    assert (sent.method, sent.url, sent.query, sent.body, sent.length, sent.authorization, sent.agent) == (
        "PUT", f"{API}/groups/{GROUP}/users/{USER}", [], None, "0", f"SSWS {TOKEN}", "bab-tools agent/ledger")
    assigned = {"id": USER, "scope": "USER", "status": "ACTIVE", "credentials": {"userName": "ada"}, "_links": {}}
    writer.okta.answers[f"POST apps/{APP}/users"] = assigned
    failed, out = writer.call("write", {"method": "POST", "path": f"apps/{APP}/users", "body": {"id": USER, "scope": "USER"}})
    assert (failed, out) == (False, {"done": True, "status": 200,
                                     "answer": {"id": USER, "scope": "USER", "status": "ACTIVE"}})
    sent = writer.okta.sent[-1]
    assert (sent.method, sent.url, sent.query, sent.body) == (
        "POST", f"{API}/apps/{APP}/users", [], {"id": USER, "scope": "USER"})
    assert writer.events("tool.wrote") == [
        {"agent": "ledger", "toolset": "okta", "integration": "okta", "permission": WRITE, "method": "PUT",
         "glob": "groups/*/users/*", "status": 204},
        {"agent": "ledger", "toolset": "okta", "integration": "okta", "permission": WRITE, "method": "POST",
         "glob": "apps/*/users", "status": 200}]
    called = writer.events("tool.called")[-2:]
    assert [(c["tool"], c["operation"], c["outcome"]) for c in called] == [
        ("write", "okta:PUT groups/*/users/*", "ok"), ("write", "okta:POST apps/*/users", "ok")]
    assert USER not in json.dumps(writer.events("tool.wrote")) + json.dumps(called)
    # A change Okta refuses, or never answers, is on record too: it may have been made.
    writer.okta.answers[f"PUT groups/{GROUP}/users/{USER}"] = httpx.Response(403, json={"errorSummary": "Not an admin"})
    assert writer.said("write", {"method": "PUT", "path": f"groups/{GROUP}/users/{USER}"}).startswith(
        f"okta.write: Okta refused okta PUT groups/{GROUP}/users/{USER} on okta: Not an admin.")
    writer.okta.answers[f"PUT groups/{GROUP}/users/{USER}"] = lambda: (_ for _ in ()).throw(httpx.ReadTimeout("slow"))
    assert writer.said("write", {"method": "PUT", "path": f"groups/{GROUP}/users/{USER}"}) == (
        "okta.write: Okta did not answer (ReadTimeout)")
    assert [w["status"] for w in writer.events("tool.wrote")] == [204, 200, 403, None]


def test_a_change_no_rule_allows_is_not_sent(writer):
    put, post = f"groups/{GROUP}/users/{USER}", f"apps/{APP}/users"
    fits = "okta.api shows the body it takes"
    for arguments, says in (
            ({"method": "POST", "path": post, "body": {"id": USER, "scope": "USER", "profile": {"role": "admin"}}},
             f"the body does not fit POST apps/*/users: body has a key the rule does not take: profile; {fits}"),
            ({"method": "POST", "path": post, "body": {"id": USER, "scope": "GROUP"}},
             f'the body does not fit POST apps/*/users: body.scope must be "USER"; {fits}'),
            ({"method": "POST", "path": post, "body": {"id": "ada@example.com", "scope": "USER"}},
             f"the body does not fit POST apps/*/users: body.id must match ^[A-Za-z0-9]{{16,40}}$; {fits}"),
            ({"method": "POST", "path": post, "body": {"id": USER}},
             f"the body does not fit POST apps/*/users: body needs scope; {fits}"),
            ({"method": "POST", "path": post}, f"the body does not fit POST apps/*/users: it needs a body; {fits}"),
            ({"method": "PUT", "path": put, "body": {"id": USER}},
             f"the body does not fit PUT groups/*/users/*: it takes no body; {fits}"),
            ({"method": "PUT", "path": f"groups/{GROUP}/users/ada@example.com"},
             ("PUT groups/*/users/* takes an id for each *: one that matches ^[A-Za-z0-9]{16,40}$. Look the id up with "
             "okta.read first")),
            ({"method": "PUT", "path": f"groups/engineering/users/{USER}"},
             ("PUT groups/*/users/* takes an id for each *: one that matches ^[A-Za-z0-9]{16,40}$. Look the id up with "
             "okta.read first")),
            ({"method": "POST", "path": f"apps/{APP}/users", "body": ["id"]},
             "body must be an object, or left out for a change that takes none"),
            ({"method": "POST", "path": post, "body": {"id": USER, "scope": "USER"}, "query": {"activate": "true"}},
             "a change takes no query: its method, its path and its body say all of it"),
            ({"method": "GET", "path": "users"}, ("method is one of POST, PUT, PATCH, DELETE; okta.api lists the changes "
                                                 "you may make")),
            ({"method": "DELETE", "path": put},
             f"no permission in the room allows DELETE {put} on okta; okta.api lists the changes yours allow"),
            ({"method": "POST", "path": f"groups/{GROUP}/users/{USER}"},
             f"no permission in the room allows POST {put} on okta; okta.api lists the changes yours allow"),
            ({"method": "PUT", "path": f"users/{USER}"},
             f"no permission in the room allows PUT users/{USER} on okta; okta.api lists the changes yours allow"),
            ({"method": "POST", "path": f"users/{USER}/lifecycle/deactivate"},
             (f"okta users/{USER}/lifecycle/deactivate is closed on Okta whatever a permission says; no permission in the "
             "room allows it")),
            ({"method": "POST", "path": f"users/{USER}/roles", "body": {"type": "SUPER_ADMIN"}},
             # An admin role decides who may do what: said as that, before the wall every closed path meets.
             f"okta users/{USER}/roles decides who may do what on Okta, and is never changed through the room"),
            ({"method": "POST", "path": post, "body": {"id": USER, "scope": "USER", "note": "x" * rest.BODY_MAX}},
             "body is at most 256 KiB")):
        assert writer.said("write", arguments) == says, arguments
    assert writer.okta.sent == [] and writer.events("tool.wrote") == [] and writer.leases() == []


def test_the_profile_attribute_rule_opens_nothing_as_shipped_and_what_a_room_lists_once_it_does(writer, monkeypatch):
    closed = ("POST users/* is carried by okta_access_write with nothing listed for it in this room, so it opens "
              "nothing; an admin lists what it may set in the room's catalogue")
    for body in ({"profile": {"department": "Platform"}}, {"profile": {"login": "eve@example.com"}}, {"profile": {}}, {},
                 None, {"credentials": {"password": {"value": "x"}}}):
        assert writer.said("write", {"method": "POST", "path": f"users/{USER}", "body": body}) == closed
    assert writer.okta.sent == [] and writer.events("tool.wrote") == []
    assert writer.events("tool.refused")[-1]["reason"] == closed
    # A room that lists an attribute: that one is set, and nothing beside it.
    entry = catalogue.load("catalogues/room.yaml").action(WRITE).extra["rest"][0]
    listed = {**entry["write"][2], "body": {"schema": {"type": "object", "required": ["profile"], "properties": {
        "profile": {"type": "object", "properties": {"department": {"type": "string", "maxLength": 255}}}}}}}
    r = holding(monkeypatch, (READ, WRITE), cat=with_rest(WRITE, {"write": [*entry["write"][:2], listed]}))
    assert r.call("write", {"method": "POST", "path": f"users/{USER}", "body": {"profile": {"department": "Platform"}}})[0] is False
    assert (r.okta.sent[-1].method, r.okta.sent[-1].url, r.okta.sent[-1].body) == (
        "POST", f"{API}/users/{USER}", {"profile": {"department": "Platform"}})
    for body, says in (({"profile": {"department": "Platform", "title": "Lead"}}, ("body.profile has a key the rule does "
                                                                                  "not take: title")),
                       ({"profile": {"login": "eve@example.com"}}, "body.profile has a key the rule does not take: login"),
                       ({"profile": {}}, "body.profile is empty: it says nothing to change"),
                       ({"profile": {"department": "x" * 256}}, "body.profile.department is at most 255 characters")):
        assert r.said("write", {"method": "POST", "path": f"users/{USER}", "body": body}) == (
            f"the body does not fit POST users/*: {says}; okta.api shows the body it takes")
    assert len(r.okta.sent) == 1


def test_a_change_is_decided_on_the_row_and_again_on_the_lease(monkeypatch):
    change = {"method": "PUT", "path": f"groups/{GROUP}/users/{USER}"}
    # What its owner can ask for, where write is by choice: the whole permission, or the change asked for as a scope.
    lacking = (f"okta PUT groups/{GROUP}/users/{USER} is opened by okta_access_write or okta_group_member_add, and you hold "
               f"none of them on okta; {ASK}")
    # Only the read permission held: refused on the row, before any lease.
    r = holding(monkeypatch, (READ,))
    assert r.said("write", change) == lacking
    assert r.okta.sent == [] and r.leases() == [] and r.events("tool.refused")[-1]["reason"] == lacking
    # Held, and then closed while the ledger still lists it: the lease grants the read alone.
    r.grant([WRITE])
    r.okta.answers[f"PUT groups/{GROUP}/users/{USER}"] = httpx.Response(204)
    assert r.call("write", change)[0] is False and len(r.okta.sent) == 1
    r.store.closed.add(WRITE)
    assert r.said("write", change) == lacking
    assert len(r.okta.sent) == 1 and len(r.events("tool.wrote")) == 1
    assert r.leases()[0]["permissions"] == [READ]
    # A read is still served on that lease, and a read permission alone closed sends nothing at all.
    assert r.call("read", {"path": "users"})[0] is False
    r.store.closed.add(READ)
    assert r.said("read", {"path": "users"}) == "ledger does not hold okta_directory_read, okta_access_write on okta"


# ---- the token -----------------------------------------------------------------------

def test_the_token_is_in_no_answer_no_log_line_no_event_and_no_ledger_row(monkeypatch, caplog):
    caplog.set_level("DEBUG")
    r = holding(monkeypatch, (READ, LOGS, WRITE))
    echo = {"errorSummary": f"Invalid token provided: {TOKEN}", "errorCauses": [{"errorSummary": TOKEN}]}
    r.okta.answers.update({
        "GET users": [{"id": USER, "profile": {"login": "ada@example.com"}}],
        f"GET users/{USER}": httpx.Response(403, json=echo),
        "GET groups": httpx.Response(401, json=echo),
        "GET apps": httpx.Response(400, json=echo),
        "GET logs": httpx.Response(500, json=echo),
        f"PUT groups/{GROUP}/users/{USER}": httpx.Response(403, json=echo),
        f"POST apps/{APP}/users": httpx.Response(204)})
    answers = [json.dumps(r.call(tool, arguments)) for tool, arguments in (
        ("api", {}), ("read", {"path": "users"}), ("read", {"path": f"users/{USER}"}), ("read", {"path": "groups"}),
        ("read", {"path": "apps"}), ("read", {"path": "logs"}), ("read", {"path": "users", "query": {"token": TOKEN}}),
        ("write", {"method": "PUT", "path": f"groups/{GROUP}/users/{USER}"}),
        ("write", {"method": "POST", "path": f"apps/{APP}/users", "body": {"id": USER, "scope": "USER"}}),
        ("write", {"method": "POST", "path": f"users/{USER}", "body": {"profile": {"department": "x"}}}))]
    answers += [r.put(domain="evil.example").text, r.put(credential={"token": TOKEN, "extra": "x"}).text,
                r.put(domain=TOKEN).text, r.c.post("/leases", json={"integration": "okta"}, headers=LEDGER).text,
                r.c.get("/integrations/okta", headers=ADMIN).text, r.rpc("tools/list").text]
    assert len(r.okta.sent) == 7 and all(s.authorization == f"SSWS {TOKEN}" for s in r.okta.sent)
    everything = "\n".join([*answers, r.written_down(), caplog.text])
    assert TOKEN not in everything and TOKEN[:12] not in everything
    assert "<token>" in everything  # where Okta echoed it, it was replaced
    assert r.keys.stored["okta"]["values"]["token"] == TOKEN  # kept, in the one place that keeps it
    # One line a call, with no argument in it, and none from httpx with the address.
    lines = [x.getMessage() for x in caplog.records if x.name == "bab.service.tools"]
    assert "tool okta.read by ledger on okta (okta:GET users): ok in" in lines[1]
    assert not [x for x in caplog.records if x.name == "httpx" and HOST in x.getMessage()]
    assert "ada@example.com" not in caplog.text and USER not in caplog.text
