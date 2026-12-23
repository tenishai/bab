"""Fastly as data: the `fastly` toolset is the catalogue's rows and rest.py, with no code of its own.

A room with one Fastly connection, the minter the catalogue's vendor block makes
(`kept_token_minters`), the toolset `tools.load` builds from the same catalogue, and a
stand-in for Fastly behind httpx. What differs from Okta is what these tests are for: the
API is at one address for every room, so a connection has no host; the token rides alone
in a header of Fastly's own; and the one change there is, a purge, names one key.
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
from bab.service.ledger import Base, Ledger
from bab.service.minters import KeptTokenMinter, kept_token_minters
from bab.store import Tuple
from tests.conftest import FakeKeys, FakeStore

T0 = datetime.datetime(2026, 12, 22, 12, 0, tzinfo=datetime.UTC)
ADMIN = {"X-Bab-Console-Token": "console-secret", "X-Bab-Actor": "kyle@example.com"}
OWNER = {"X-Bab-Console-Token": "console-secret", "X-Bab-Actor": "owner@example.com"}
LEDGER = {"Authorization": "Bearer ledger-token"}
GATEWAY = {"Authorization": "Bearer gateway-token"}
TOKEN = "sample-token-for-tests-only-not-a-real-one"
API = "https://api.fastly.com"
SERVICE = "SU1Z0isxPaozGVKXdv0eY"
ALL, SERVICES, VCL, TLS, STATS, ACCOUNT, PURGE = (
    "fastly_all_read", "fastly_services_read", "fastly_vcl_read", "fastly_tls_read", "fastly_stats_read",
    "fastly_account_read", "fastly_purge_write")
READS = (SERVICES, VCL, TLS, STATS, ACCOUNT)
KEY_PURGE = "fastly_key_purge"
EVERY = (ALL, *READS, PURGE)


@dataclasses.dataclass
class Sent:
    method: str
    url: str
    query: list
    headers: dict
    body: bytes


class Fastly:
    """Stands in for Fastly behind httpx: records each request and answers from a script
    keyed by `METHOD path`."""

    def __init__(self):
        self.sent: list[Sent] = []
        self.answers: dict = {}

    def __call__(self, request: httpx.Request) -> httpx.Response:
        url = str(request.url.copy_with(query=None))
        self.sent.append(Sent(request.method, url, list(request.url.params.multi_items()), dict(request.headers),
                              request.content))
        answer = self.answers.get(f"{request.method} {url.removeprefix(API + '/')}", [])
        return answer if isinstance(answer, httpx.Response) else httpx.Response(200, json=answer)


@dataclasses.dataclass
class Room:
    c: TestClient
    fastly: Fastly
    keys: FakeKeys
    ledger: Ledger
    minters: dict

    def rpc(self, method, params=None):
        body = {"jsonrpc": "2.0", "id": 1, "method": method, **({} if params is None else {"params": params})}
        return self.c.post("/tools/fastly", json=body, headers=LEDGER)

    def call(self, tool, arguments=None):
        """One `tools/call`: whether it is an error, and what it said (JSON read when it is JSON)."""
        r = self.rpc("tools/call", {"name": tool, "arguments": arguments or {}})
        assert r.status_code == 200, r.text
        result = r.json()["result"]
        text = result["content"][0]["text"]
        return result["isError"], text if result["isError"] else json.loads(text)

    def said(self, tool, arguments=None) -> str:
        """The sentence a call that is not served is answered with."""
        failed, text = self.call(tool, arguments)
        assert failed is True, text
        return text

    def put(self, *, token=TOKEN, ceiling=EVERY, spec=None, credential=None):
        body = {"vendor": "fastly", "spec": {"name": "Fastly", **(spec or {})}, "ceiling": list(ceiling)}
        if credential is not None or token is not None:
            body["credential"] = credential if credential is not None else {"token": token}
        return self.c.put("/integrations/fastly", json=body, headers=ADMIN)

    def grant(self, permissions):
        rid = self.c.post("/requests", json={"agent": "ledger", "integration": "fastly", "permissions": list(permissions)},
                          headers=OWNER).json()["id"]
        out = self.c.post("/requests/decide", json={"ids": [rid], "verdict": "approve"}, headers=ADMIN).json()["results"][0]
        assert out["status"] == "approved" and set(out["outcome"].values()) == {"granted"}, out

    def cards(self):
        return self.c.get("/tools/cards", headers=OWNER).json()["cards"]

    def events(self, kind):
        return [e["detail"] for e in self.c.get(f"/events?kind={kind}&order=asc", headers=ADMIN).json()["events"]]

    def written_down(self) -> str:
        """Every ledger row and every listing a person can read, as one string."""
        with self.ledger.session() as s:
            rows = [repr(tuple(r)) for t in Base.metadata.sorted_tables for r in s.execute(select(t))]
        return "\n".join(rows + [self.c.get(p, headers=ADMIN).text
                                 for p in ("/integrations", "/events", "/leases", "/requests", "/tools/cards")])


def room(monkeypatch, *, cat=None) -> Room:
    store = FakeStore({Tuple("user:kyle@example.com", "member", "team:admins"), Tuple("team:sre", "team", "agent:ledger")})
    fastly, keys, ledger = Fastly(), FakeKeys(), Ledger()
    monkeypatch.setattr(rest, "TRANSPORT", httpx.MockTransport(fastly))
    monkeypatch.setattr(rest, "_now", lambda: T0)
    monkeypatch.setattr(tools, "RECHECK_SECONDS", 0)
    cat = cat or catalogue.load("catalogues/room.yaml")
    minters = kept_token_minters(cat, Connections(keys, now=T0.timestamp), now=T0.timestamp)
    verifier = StaticVerifier({"ledger-token": "ledger", "gateway-token": "tool-gateway"})
    app = create_app(store, cat, ledger, verifier, ConsoleAuth("console-secret"), minters,
                     Settings(room="acme", admin_team="admins", security_team="security", now=lambda: T0,
                              gateway_service_account="tool-gateway/tool-gateway"),
                     proxy_verifier=verifier, toolsets=tools.load(("fastly",), cat))
    return Room(TestClient(app), fastly, keys, ledger, minters)


def holding(monkeypatch, permissions=READS, *, cat=None) -> Room:
    """A room where Fastly is connected with its token and `ledger` holds `permissions` on it."""
    r = room(monkeypatch, cat=cat)
    assert r.put().status_code == 200
    r.grant(permissions)
    return r


@pytest.fixture
def one(monkeypatch):
    return holding(monkeypatch)


# ---- the catalogue ------------------------------------------------------------------

def test_fastly_is_rows_in_the_catalogue_on_one_address_with_the_token_in_a_header_of_its_own():
    cat = catalogue.load("catalogues/room.yaml")
    assert "fastly" not in tools.OWN and "fastly" in tools.described(cat)
    api = cat.vendor("fastly").api
    assert (api.scope, api.write_scope, api.auth, api.agent_in_user_agent, api.page_link, api.error_text) == (
        "fastly:read", "fastly:write", "Fastly-Key", True, ("page",), ("msg",))
    # A token is kept, and no host is the connection's: the one address is named whole.
    assert (api.hosts, api.keep, api.host, api.leased, api.fixed) == (("api.fastly.com",), ("token",), "", False, True)
    assert [api.host_of(h) for h in ("api.fastly.com", "x.api.fastly.com", "fastly.com", "api.fastly.com:443", None)] == [
        "api.fastly.com", None, None, None, None]
    assert [(a.name, a.tier, a.group, a.label) for a in cat.for_vendor("fastly")] == [
        (ALL, "read", "Access level", "Full read access"),
        (SERVICES, "read", "Services", "Services and configuration"), (VCL, "read", "Services", "VCL"),
        (TLS, "read", "TLS", "TLS certificates and domains"), (STATS, "read", "Statistics", "Traffic statistics"),
        (ACCOUNT, "read", "Account", "Account"), (PURGE, "mutate", "Cache", "Purge by surrogate key"),
        (KEY_PURGE, "mutate", "Cache", "Purge surrogate keys from a service"),
        ("fastly_custom_change", "mutate", "Custom", "Custom change")]
    # The purge that is granted whole is offered where write is asked for by choice, beside the change.
    assert [(a.hidden, bool(a.shape)) for a in cat.for_vendor("fastly")[-3:]] == [(False, False), (False, True), (False, True)]
    assert cat.action(ALL).covers == READS and not any(a.room_default for a in cat.for_vendor("fastly"))
    assert [a.name for a in cat.for_vendor("fastly") if a.hidden] == [] and cat.vendor("fastly").write == "choice"
    tools.load(("fastly",), cat)
    profile = next(p for p, (read, _) in rest._parsed.items() if read is cat and p.vendor == "fastly")
    assert (profile.fixed_hosts, profile.hosts, profile.host_field, profile.kept_token, profile.auth) == (
        ("api.fastly.com",), (), "", True, "Fastly-Key")
    found = rest.rules(profile, cat)
    assert {r.base for rests in found.values() for r in rests} == {API}
    # One rule changes something, and it is the purge of one key on one service.
    assert [(name, w.method, w.glob, w.kind, w.segment) for name, rests in found.items() for r in rests for w in r.writes] == [
        (name, "POST", "service/*/purge/{text}", "none", "^[A-Za-z0-9]{16,40}$") for name in (PURGE, KEY_PURGE)]
    assert found[PURGE][0].allow == () and found[TLS][0].accept == "application/vnd.api+json"
    # Nothing listed reads a token, a logging endpoint, a dictionary's items or a secret store.
    listed = [glob for rests in found.values() for r in rests for glob in r.allow]
    assert not [g for g in listed if any(w in g for w in ("token", "logging", "item", "secret", "purge", "users", "key"))]


# ---- the connection: one token, no host ------------------------------------------------

def test_a_connection_is_one_token_kept_with_no_host_and_its_card_is_listed_once_it_is(monkeypatch):
    r = room(monkeypatch)
    not_yet = ("Fastly is not connected here with a token the permission service keeps, so fastly.read cannot run; "
               "an admin connects it under Admin > Integrations")
    assert r.cards() == [] and r.said("read", {"path": "service"}) == not_yet
    assert r.put(token=None).json()["credential_kept"] is False and r.cards() == []
    saved = r.put()
    assert saved.status_code == 200 and saved.json()["credential_kept"] is True and TOKEN not in saved.text
    assert r.keys.stored["fastly"]["values"] == {"token": TOKEN}
    (card,) = r.cards()
    assert (card["name"], card["path"], card["card"]["required_scope"], card["card"]["labels"]) == (
        "fastly", "/tools/fastly", "fastly:read", {"vendor": "fastly"})
    assert [{k: v for k, v in t.items() if k != "description"} for t in card["card"]["tools"]] == [
        {"name": "api", "permissions": ["*"], "risk": "low"}, {"name": "read", "permissions": ["*"], "risk": "low"},
        {"name": "write", "permissions": [PURGE, KEY_PURGE, "fastly_custom_change"], "risk": "write",
         "required_scope": "fastly:write"}]
    for credential, says in (({"token": ""}, "Fastly is connected with token: token missing"),
                             ({"token": TOKEN, "host": "api.fastly.com"}, "Fastly is connected with token and nothing else"),
                             ({"token": "two words"}, "token must be the Fastly API token alone")):
        refused = r.put(credential=credential)
        assert refused.status_code == 422 and says in refused.json()["detail"], refused.text
    # Nothing a connection's settings say is a host, so a save never ends what is in hand.
    assert r.put(token=None, spec={"domain": "evil.example", "host": "evil.example"}).status_code == 200
    minter = r.minters["fastly"]
    assert type(minter) is KeptTokenMinter and minter.tools_only and not minter.remade({"host": "a"}, {"host": "b"})
    r.grant([SERVICES])
    assert r.call("read", {"path": "service"}) == (False, {"items": [], "count": 0})
    assert r.fastly.sent[-1].url == f"{API}/service"
    # The token is for bab's own tools: no other caller is leased it.
    for path, body, headers in (("/leases", {"integration": "fastly"}, LEDGER),
                                ("/leases/for-agent", {"agent": "ledger", "integration": "fastly"}, GATEWAY)):
        refused = r.c.post(path, json=body, headers=headers)
        assert refused.status_code == 409 and TOKEN not in refused.text
    assert r.c.delete("/integrations/fastly", headers=ADMIN).status_code == 200
    assert r.cards() == [] and r.keys.stored == {}


# ---- read ----------------------------------------------------------------------------

def test_every_worked_example_reaches_fastlys_one_address_with_the_token_in_fastlys_own_header(one):
    examples = [e for p in one.call("api")[1]["permissions"] for e in p["opens"][0]["examples"]]
    assert len(examples) == 18
    for example in examples:
        failed, out = one.call("read", {k: example[k] for k in ("path", "query", "keep", "text") if k in example})
        assert failed is False, (example, out)
        sent = one.fastly.sent[-1]
        path = example["path"].replace("{text}", example.get("text", ""))
        assert (sent.method, sent.url, sent.body) == ("GET", f"{API}/{path}", b""), example
        # The token rides alone in Fastly-Key: no Authorization header, and no address or query holds it.
        assert sent.headers["fastly-key"] == TOKEN and "authorization" not in sent.headers
        assert sent.headers["user-agent"] == "bab-tools agent/ledger"
        assert dict(sent.query) == {k: str(v) for k, v in example.get("query", {}).items()}, example
        assert TOKEN not in sent.url and TOKEN not in json.dumps(sent.query)
        # A TLS path is asked for as JSON:API, every other as plain JSON.
        assert sent.headers["accept"] == ("application/vnd.api+json" if path.startswith("tls/") else "application/json")


def test_a_tls_answer_is_read_as_the_json_it_is_and_pages_with_the_names_fastly_gives_them(one):
    body = {"data": [{"id": "sub1", "type": "tls_subscription", "attributes": {"state": "issued"}}],
            "meta": {"current_page": 1, "per_page": 100, "record_count": 1, "total_pages": 1}}
    one.fastly.answers["GET tls/subscriptions"] = httpx.Response(
        200, content=json.dumps(body), headers={"content-type": "application/vnd.api+json"})
    asked = {"page[size]": 500, "page[number]": 2, "filter[state]": "issued"}
    assert one.call("read", {"path": "tls/subscriptions", "query": asked}) == (False, body)
    assert dict(one.fastly.sent[-1].query) == {"page[size]": "100", "page[number]": "2", "filter[state]": "issued"}
    assert one.said("read", {"path": "tls/subscriptions", "query": {"filter[anything]": "x"}}) == (
        "the query key filter[anything] is not one fastly takes on this path under the permission that opens it; "
        "fastly.api lists the ones it does")
    assert "a query key is a parameter name" in one.said("read", {"path": "tls/domains", "query": {"page[size]]": 1}})


def test_a_list_is_a_page_and_the_page_after_is_named_by_its_number_alone(one):
    services = [{"id": SERVICE, "name": "www", "publish_key": "a-publish-key", "versions": [{"number": 12, "active": True}]}]
    one.fastly.answers["GET service"] = httpx.Response(200, json=services, headers={
        "link": '<https://evil.example/service?page=2&per_page=1&token=x>; rel="next", '
                f'<{API}/service?page=9&per_page=1>; rel="last"'})
    failed, out = one.call("read", {"path": "service", "query": {"per_page": 1}})
    assert failed is False and out == {
        "items": [{"id": SERVICE, "name": "www", "versions": [{"number": 12, "active": True}]}], "count": 1,
        "next": {"page": "2"}}
    one.fastly.answers["GET service"] = []
    assert one.call("read", {"path": "service", "query": {"per_page": 5000, **out["next"]}}) == (
        False, {"items": [], "count": 0})
    assert [(s.url, s.query) for s in one.fastly.sent] == [
        (f"{API}/service", [("per_page", "1")]), (f"{API}/service", [("per_page", "200"), ("page", "2")])]


def test_what_is_left_closed_is_refused_in_a_sentence_and_nothing_is_sent(monkeypatch):
    r = holding(monkeypatch, (ALL, PURGE))
    closed = "is closed on Fastly whatever a permission says; no permission in the room allows it"
    held = "none of the permissions you hold on fastly"
    for path, says in ((f"service/{SERVICE}/version/12/logging/s3", held), (f"service/{SERVICE}/version/12/logging/s3/logs", held),
                       (f"service/{SERVICE}/dictionary/5f0bJbOwLWCeWYTqD1Wpu9/items", held),
                       (f"service/{SERVICE}/acl/5f0bJbOwLWCeWYTqD1Wpu9/entries", held),
                       ("customer/x4xCwxxJxGCx123Rx5xTx/users", held), ("user", held), ("tls/private_keys", held),
                       (f"service/{SERVICE}/purge_all", held), ("tokens", closed), ("tokens/self", closed),
                       ("customer/x4xCwxxJxGCx123Rx5xTx/tokens", closed), ("resources/stores/secret", closed),
                       ("resources/stores/secret/abc/secrets", closed)):
        said = r.said("read", {"path": path})
        assert says in said, (path, said)
    assert r.fastly.sent == []
    # Whatever a row came to open, a logging endpoint and a token stay closed, and a secret store too.
    cat = catalogue.load("catalogues/room.yaml")
    entry = cat.action(SERVICES).extra["rest"][0]
    wide = dataclasses.replace(cat, actions=tuple(
        dataclasses.replace(a, extra={"rest": [{**entry, "allow": ["**"], "examples": []}]}) if a.name == SERVICES else a
        for a in cat.actions))
    r = holding(monkeypatch, (SERVICES,), cat=wide)
    for path in (f"service/{SERVICE}/version/12/logging/s3", "tokens", "resources/stores/secret"):
        assert r.call("read", {"path": path})[0] is True
    assert r.fastly.sent == []


def test_the_service_reads_leave_out_a_private_key_and_the_text_of_vcl_which_is_its_own_permission(monkeypatch):
    r = holding(monkeypatch, (SERVICES,))
    detail = {"id": SERVICE, "name": "www", "publish_key": "a-publish-key", "active_version": {
        "number": 12, "backends": [{"name": "origin", "address": "origin.example.com", "ssl_client_key": "A PRIVATE KEY",
                                    "ssl_client_cert": "a certificate"}],
        "vcls": [{"name": "main", "main": True, "content": "sub vcl_recv { }"}],
        "snippets": [{"name": "block", "type": "recv", "content": "error 403;"}]}}
    r.fastly.answers[f"GET service/{SERVICE}"] = detail
    failed, out = r.call("read", {"path": f"service/{SERVICE}"})
    assert failed is False and out == {"id": SERVICE, "name": "www", "active_version": {
        "number": 12, "backends": [{"name": "origin", "address": "origin.example.com", "ssl_client_cert": "a certificate"}],
        "vcls": [{"name": "main", "main": True}], "snippets": [{"name": "block", "type": "recv"}]}}
    at = f"service/{SERVICE}/version/12/vcl"
    assert r.said("read", {"path": at}) == (
        f"fastly {at} is opened by fastly_vcl_read or Full read access, and you hold none of them on fastly; its owner "
        "can ask for it")
    # With the level, the VCL is read, one file by its name as one segment whatever the name says.
    r = holding(monkeypatch, (ALL,))
    r.fastly.answers[f"GET {at}/my%20vcl%2Fmain"] = {"name": "my vcl/main", "content": "sub vcl_recv { }"}
    assert r.call("read", {"path": f"{at}/{{text}}", "text": "my vcl/main"}) == (
        False, {"name": "my vcl/main", "content": "sub vcl_recv { }"})


def test_a_token_fastly_does_not_take_is_said_once_and_fastlys_own_words_are_passed_on(one):
    one.fastly.answers["GET current_user"] = httpx.Response(401, json={"msg": "Provided credentials are missing or invalid"})
    assert one.said("read", {"path": "current_user"}) == (
        "fastly.read: Fastly did not accept the token kept for fastly: it was revoked or has ended. An admin can "
        "replace it by saving the connection again with a new token")
    assert len(one.fastly.sent) == 1
    one.fastly.answers["GET current_user"] = httpx.Response(403, json={"msg": f"Token {TOKEN} lacks the scope"})
    said = one.said("read", {"path": "current_user"})
    assert said == ("fastly.read: Fastly refused fastly current_user on fastly: Token <token> lacks the scope. The room "
                    "allowed the call, so this is what the token kept for fastly may do at Fastly; an admin can tell")


# ---- write: one purge ------------------------------------------------------------------

def test_a_purge_is_one_key_on_one_service_only_with_the_purge_permission_and_is_put_on_record(monkeypatch):
    purge = {"method": "POST", "path": f"service/{SERVICE}/purge/{{text}}", "text": "product/1234 red"}
    reader = holding(monkeypatch, (ALL,))
    assert reader.said("write", purge) == (
        f"fastly POST service/{SERVICE}/purge/{{text}} is opened by fastly_purge_write or fastly_key_purge, and you hold "
        "none of them on fastly; its owner can ask for it")
    assert reader.fastly.sent == [] and reader.events("tool.wrote") == []
    r = holding(monkeypatch, (PURGE,))
    at = f"service/{SERVICE}/purge/product%2F1234%20red"
    r.fastly.answers[f"POST {at}"] = {"status": "ok", "id": "108-1391560174-974124"}
    assert r.call("write", purge) == (False, {"done": True, "status": 200,
                                               "answer": {"status": "ok", "id": "108-1391560174-974124"}})
    sent = r.fastly.sent[-1]
    assert (sent.method, sent.url, sent.query, sent.body) == ("POST", f"{API}/{at}", [], b"")
    assert sent.headers["fastly-key"] == TOKEN and "authorization" not in sent.headers
    # On record by its rule, never by the key that was purged.
    assert r.events("tool.wrote") == [{"agent": "ledger", "toolset": "fastly", "integration": "fastly",
                                       "permission": PURGE, "method": "POST", "glob": "service/*/purge/{text}",
                                       "status": 200}]
    assert "product" not in json.dumps(r.events("tool.called"))
    # The permission that purges reads nothing.
    assert "and you hold none of them on fastly" in r.said("read", {"path": "service"}) and len(r.fastly.sent) == 1


def test_purge_all_a_purge_by_address_and_every_other_change_are_not_sent(monkeypatch):
    r = holding(monkeypatch, (ALL, PURGE))
    none = "no permission in the room allows {} on fastly; fastly.api lists the changes yours allow"
    for arguments, says in (
            ({"method": "POST", "path": f"service/{SERVICE}/purge_all"}, none.format(f"POST service/{SERVICE}/purge_all")),
            ({"method": "POST", "path": "purge/www.example.com/image.jpg"}, none.format("POST purge/www.example.com/image.jpg")),
            ({"method": "POST", "path": f"service/{SERVICE}/purge"}, none.format(f"POST service/{SERVICE}/purge")),
            ({"method": "PUT", "path": f"service/{SERVICE}/version/12/activate"},
             none.format(f"PUT service/{SERVICE}/version/12/activate")),
            ({"method": "POST", "path": f"service/{SERVICE}/version/12/vcl", "body": {"name": "main", "content": "x"}},
             none.format(f"POST service/{SERVICE}/version/12/vcl")),
            ({"method": "POST", "path": f"service/{SERVICE}/version"}, none.format(f"POST service/{SERVICE}/version")),
            ({"method": "DELETE", "path": f"service/{SERVICE}"}, none.format(f"DELETE service/{SERVICE}")),
            ({"method": "POST", "path": "tokens", "body": {"name": "x"}},
             "fastly tokens is closed on Fastly whatever a permission says; no permission in the room allows it"),
            ({"method": "POST", "path": "service/www/purge/{text}", "text": "k"},
             ("POST service/*/purge/{text} takes an id for each *: one that matches ^[A-Za-z0-9]{16,40}$. Look the id up "
              "with fastly.read first")),
            ({"method": "POST", "path": f"service/{SERVICE}/purge/{{text}}", "text": "k", "body": {"all": True}},
             "the body does not fit POST service/*/purge/{text}: it takes no body; fastly.api shows the body it takes")):
        assert r.said("write", arguments) == says, arguments
    # A key cannot spell another path: it is one segment whatever it says.
    r.fastly.answers[f"POST service/{SERVICE}/purge/..%2Fpurge_all"] = {"status": "ok"}
    assert r.call("write", {"method": "POST", "path": f"service/{SERVICE}/purge/{{text}}", "text": "../purge_all"})[0] is False
    assert [s.url for s in r.fastly.sent] == [f"{API}/service/{SERVICE}/purge/..%2Fpurge_all"]
    assert len(r.events("tool.wrote")) == 1


# ---- the token -----------------------------------------------------------------------

def test_the_token_is_in_no_answer_no_log_line_no_event_and_no_ledger_row(monkeypatch, caplog):
    caplog.set_level("DEBUG")
    r = holding(monkeypatch, (ALL, PURGE))
    echo = {"msg": f"Bad token {TOKEN}", "detail": TOKEN}
    r.fastly.answers.update({
        "GET service": [{"id": SERVICE, "name": "www"}],
        "GET current_user": httpx.Response(403, json=echo),
        "GET current_customer": httpx.Response(401, json=echo),
        "GET stats": httpx.Response(400, json=echo),
        "GET tls/domains": httpx.Response(500, json=echo),
        f"POST service/{SERVICE}/purge/k": httpx.Response(403, json=echo)})
    answers = [json.dumps(r.call(tool, arguments)) for tool, arguments in (
        ("api", {}), ("read", {"path": "service"}), ("read", {"path": "current_user"}),
        ("read", {"path": "current_customer"}), ("read", {"path": "stats"}), ("read", {"path": "tls/domains"}),
        ("read", {"path": "service", "query": {"token": TOKEN}}), ("read", {"path": "tokens"}),
        ("write", {"method": "POST", "path": f"service/{SERVICE}/purge/{{text}}", "text": "k"}))]
    answers += [r.put(credential={"token": TOKEN, "extra": "x"}).text, r.rpc("tools/list").text,
                r.c.post("/leases", json={"integration": "fastly"}, headers=LEDGER).text,
                r.c.get("/integrations/fastly", headers=ADMIN).text]
    assert len(r.fastly.sent) == 6 and all(s.headers["fastly-key"] == TOKEN for s in r.fastly.sent)
    everything = "\n".join([*answers, r.written_down(), caplog.text])
    assert TOKEN not in everything and TOKEN[:12] not in everything
    assert "<token>" in everything  # where Fastly echoed it, it was replaced
    assert r.keys.stored["fastly"]["values"] == {"token": TOKEN}  # kept, in the one place that keeps it
    lines = [x.getMessage() for x in caplog.records if x.name == "bab.service.tools"]
    assert any("tool fastly.read by ledger on fastly (fastly:GET service): ok in" in line for line in lines)
    assert not [x for x in caplog.records if x.name == "httpx" and "api.fastly.com" in x.getMessage()]
