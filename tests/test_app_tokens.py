"""An MCP server whose app issues its own tokens (tenishai/bab#119): bab signs in with its
own signed identity, names the agent, and the app answers with a token for that agent and
that server which ends by itself within 15 minutes."""

import base64
import json

import pytest
from fastapi.testclient import TestClient

from bab import catalogue
from bab.service.app import Settings, create_app
from bab.service.identity import ConsoleAuth
from bab.service.keys import Connections
from bab.service.ledger import Ledger
from bab.service.minters import (
    CLIENT_ASSERTION_TYPE,
    BadCredential,
    McpMinter,
    MintError,
    NotConfigured,
    StaticMinter,
)
from bab.store import Tuple
from tests.conftest import FakeKeys, FakeStore, fake_jwt
from tests.test_service import (
    ADMIN,
    GATEWAY,
    OWNER,
    T0,
    PodVerifier,
    everything_written_down,
    grant,
)

TOKEN_URL = "https://app.example.com/oauth/token"
SERVER = "https://app.example.com/mcp"
ISSUER, SUBJECT = "https://issuer.example.com", "1234567890"
APP = {"sign_in": "identity", "token_url": TOKEN_URL, "resource": SERVER}


def identity_token(audience: str) -> str:
    """bab's signed identity as its metadata server makes it: for whatever audience is asked."""
    return fake_jwt({"iss": ISSUER, "sub": SUBJECT, "aud": audience, "email": "door@example.com"})


class FakeApp:
    """An app's token address as the McpMinter's `http` function. It trusts one issuer and
    subject for its own address as audience, or one client id and secret; it serves one MCP
    server and knows the scopes read and write; a token lives `expires_in` seconds."""

    def __init__(self, expires_in=900, subject: str = SUBJECT):
        self.expires_in, self.subject = expires_in, subject
        self.calls: list[tuple[str, dict]] = []
        self.n = 0

    def __call__(self, method, url, headers, form):
        form = dict(form or {})
        self.calls.append((url, form))
        if method != "POST" or url != TOKEN_URL or form.get("grant_type") != "client_credentials":
            return 400, {"error": "unsupported_grant_type"}
        if "client_assertion" in form:
            payload = form["client_assertion"].split(".")[1]
            claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
            if form.get("client_assertion_type") != CLIENT_ASSERTION_TYPE or claims["aud"] != TOKEN_URL:
                return 401, {"error": "invalid_client", "error_description": "audience not accepted"}
            if (claims["iss"], claims["sub"]) != (ISSUER, self.subject):
                return 401, {"error": "invalid_client",
                             "error_description": f"subject not accepted in {form['client_assertion']}"}
        elif (form.get("client_id"), form.get("client_secret")) != ("room-1", "app-s3cret"):
            return 401, {"error": "invalid_client", "error_description": f"bad secret {form.get('client_secret')}"}
        if not set((form.get("scope") or "").split()) or set(form["scope"].split()) - {"read", "write"}:
            return 400, {"error": "invalid_scope"}
        if form.get("resource") != SERVER:
            return 400, {"error": "invalid_target", "error_description": "not a server this app issues tokens for"}
        self.n += 1
        out = {"access_token": f"app-{self.n}-{form.get('agent', 'room')}"}
        return 200, out if self.expires_in is None else {**out, "expires_in": self.expires_in}


def levels():
    cat = catalogue.load("catalogues/room.yaml")
    return cat.action("mcp_tools_read"), cat.action("mcp_tools_write")


def test_a_lease_is_one_exchange_that_names_the_agent_its_scopes_and_the_server():
    app, read, write = FakeApp(), *levels()
    minter = McpMinter(http=app, now=lambda: 1000.0, token_source=identity_token)
    minted = minter.mint("ledger", "acme-app", APP, [read], 3600)
    # The call the app's owner was promised, field for field, signed with bab's identity for that address.
    url, form = app.calls[-1]
    assert url == TOKEN_URL and list(form) == ["grant_type", "client_assertion_type", "client_assertion",
                                               "agent", "scope", "resource"]
    assert form == {"grant_type": "client_credentials", "client_assertion_type": CLIENT_ASSERTION_TYPE,
                    "client_assertion": identity_token(TOKEN_URL), "agent": "ledger", "scope": "read", "resource": SERVER}
    # The token is the agent's own and the lease ends with it (half a minute early), not at the hour.
    assert (minted.credential, minted.expires_at, minted.handle) == ({"token": "app-1-ledger"}, 1870.0, {})
    assert "sees the agent by name" in minted.note
    # A level that changes things asks for write as well; the server's address falls back to the connection's url.
    minter.mint("watson", "acme-app", {"sign_in": "identity", "token_url": TOKEN_URL, "url": SERVER}, [read, write], 3600)
    assert [app.calls[-1][1][k] for k in ("agent", "scope", "resource")] == ["watson", "read write", SERVER]
    # The app may answer with a shorter life, and a lease shorter than the token stays its own length.
    app.expires_in = 300
    assert minter.mint("ledger", "acme-app", APP, [read], 3600).expires_at == 1270.0
    assert minter.mint("ledger", "acme-app", APP, [read], 60).expires_at == 1060.0
    # Listing the server's tools is the same call with scope=read and no agent, kept until it nears its end.
    token, ends = minter.catalog_token("acme-app", APP)
    assert "agent" not in app.calls[-1][1] and app.calls[-1][1]["scope"] == "read" and (token, ends) == ("app-5-room", 1270.0)
    assert minter.catalog_token("acme-app", APP) == (token, ends) and app.n == 5
    # A token that outlives 15 minutes, or does not say when it ends, is not handed out.
    for lives, said in ((3600, "lives 3600 seconds"), (None, "does not say when it ends")):
        app.expires_in = lives
        with pytest.raises(MintError, match=f"{said}.*ends within 900 seconds"):
            minter.mint("ledger", "acme-app", APP, [read], 3600)


def test_a_refusal_says_who_bab_signed_in_as_and_a_room_with_no_identity_uses_a_client_secret():
    read, _ = levels()
    # The app trusts another subject: the sentence carries what bab showed and the app's words, never the token.
    strict = FakeApp(subject="someone-else")
    minter = McpMinter(http=strict, token_source=identity_token)
    with pytest.raises(MintError) as refused:
        minter.probe(TOKEN_URL, SERVER, "identity")
    said = str(refused.value)
    assert f"issuer {ISSUER}, subject {SUBJECT}, audience {TOKEN_URL}" in said
    assert "invalid_client: subject not accepted" in said and identity_token(TOKEN_URL) not in said
    # A mounted identity token carries one audience: it is never shown to another address.
    mounted = McpMinter(http=strict, token_source=lambda audience: identity_token("https://other.example.com/token"))
    calls = len(strict.calls)
    with pytest.raises(MintError, match="not made for this token_url"):
        mounted.mint("ledger", "acme-app", APP, [read], 3600)
    assert len(strict.calls) == calls
    assert mounted.identity()["audience"] == "https://other.example.com/token"
    # No signed identity at all: the read and the lease say what to connect with instead.
    def none(audience):
        raise MintError("no identity token: the metadata server did not answer")
    bare = McpMinter(Connections(FakeKeys()), http=FakeApp(), token_source=none)
    for call in (bare.identity, lambda: bare.probe(TOKEN_URL, SERVER)):
        with pytest.raises(NotConfigured, match="no signed identity here.*client_id and client_secret"):
            call()
    # The same call with a client id and secret in place of the assertion; the secret is kept, and never repeated.
    spec = {**APP, "sign_in": "client_secret"}
    with pytest.raises(MintError) as wrong:
        bare.probe(TOKEN_URL, SERVER, "client_secret", "room-1", "wrong-s3cret")
    assert "client_id room-1" in str(wrong.value) and "wrong-s3cret" not in str(wrong.value)
    assert bare.probe(TOKEN_URL, SERVER, "client_secret", "room-1", "app-s3cret") == {
        "ok": True, "sign_in": "client_secret", "signed_in_as": "client_id room-1", "scope": "read", "expires_in": 900}
    with pytest.raises(BadCredential, match="connected with client_id and client_secret"):
        bare.keep("acme-app", {"token": "tok-1"}, spec)
    bare.keep("acme-app", {"client_id": "room-1", "client_secret": "app-s3cret"}, spec)
    assert bare.mint("ledger", "acme-app", spec, [read], 3600).credential == {"token": "app-2-ledger"}
    form = bare.http.calls[-1][1]
    assert list(form) == ["grant_type", "client_id", "client_secret", "agent", "scope", "resource"]
    # An address that is not https is refused before anything is asked or saved.
    for bad in ({**APP, "token_url": "http://app.example.com/token"}, {**APP, "token_url": ""},
                {"sign_in": "identity", "token_url": TOKEN_URL}, {**APP, "sign_in": "password"}):
        with pytest.raises(BadCredential):
            bare.check_spec(bad)
    bare.check_spec({**APP, "token_url": "http://app.tools.svc.cluster.local/token"})


def app_room(token_source=identity_token):
    clock = {"now": T0}
    now = lambda: clock["now"].timestamp()
    keys, app, ledger = FakeKeys(), FakeApp(), Ledger()
    minters = {"aws": StaticMinter(now=now),
               "mcp": McpMinter(Connections(keys, now=now), now=now, http=app, token_source=token_source)}
    verifier = PodVerifier({"gateway-pod": ("tool-gateway", "gateway")})
    service = create_app(FakeStore({Tuple("user:kyle@example.com", "member", "team:admins")}),
                         catalogue.load("catalogues/room.yaml"), ledger, verifier, ConsoleAuth("console-secret"), minters,
                         Settings(room="acme", admin_team="admins", security_team="security", now=lambda: clock["now"],
                                  gateway_service_account="gateway/tool-gateway"))
    c = TestClient(service)
    c.put("/topology", json={"agents": [{"name": "ledger", "team": "sre", "namespace": "ledger", "service_account": "agent-ledger"}]},
          headers=ADMIN)
    return c, keys, app, ledger


def test_a_room_connects_such_an_app_shows_who_it_is_and_leases_a_token_per_agent():
    c, keys, app, ledger = app_room()
    # What the room shows the app's owner to trust: bab's own issuer and subject.
    assert c.get("/identity/mcp", headers=ADMIN).json() == {
        "issuer": ISSUER, "subject": SUBJECT, "email": "door@example.com", "audience": None}
    # The form tries the app before anything is saved: one exchange with scope=read and no agent.
    probe = {"token_url": TOKEN_URL, "resource": SERVER, "sign_in": "identity"}
    r = c.post("/probe/mcp", json=probe, headers=ADMIN)
    assert r.status_code == 200 and r.json() == {
        "ok": True, "sign_in": "identity", "scope": "read", "expires_in": 900,
        "signed_in_as": f"issuer {ISSUER}, subject {SUBJECT}, audience {TOKEN_URL}"}, r.text
    assert "agent" not in app.calls[-1][1]
    assert c.post("/probe/mcp", json=probe, headers=OWNER).status_code == 403
    r = c.post("/probe/mcp", json={**probe, "resource": "https://elsewhere.example.com/mcp"}, headers=ADMIN)
    assert r.status_code == 409 and "invalid_target: not a server this app issues tokens for" in r.json()["detail"]
    r = c.post("/probe/mcp", json={"sign_in": "identity"}, headers=ADMIN)
    assert r.status_code == 422 and r.json()["detail"] == "a probe for 'mcp' needs token_url, resource"
    # Connected with settings alone: there is no credential to hand over, and one is refused.
    put = {"vendor": "mcp", "ceiling": ["mcp_tools_read", "mcp_tools_write"], "spec": {**APP, "url": SERVER}}
    r = c.put("/integrations/acme-app", json={**put, "credential": {"token": "tok-1"}}, headers=ADMIN)
    assert r.status_code == 422 and "connected with no credential" in r.json()["detail"]
    r = c.put("/integrations/acme-app", json={**put, "spec": {"sign_in": "identity", "url": SERVER}}, headers=ADMIN)
    assert r.status_code == 422 and r.json()["detail"] == "token_url is an https address: it is missing"
    r = c.put("/integrations/acme-app", json=put, headers=ADMIN)
    assert r.status_code == 200 and r.json()["credential_kept"] is False and keys.stored == {}, r.text
    grant(c, "ledger", "acme-app", ["mcp_tools_read"])
    ask = {"agent": "ledger", "integration": "acme-app"}
    first = c.post("/leases/for-agent", json=ask, headers=GATEWAY)
    assert first.status_code == 200, first.text
    # The agent's own token, and a lease that ends when the token does: 15 minutes, half a minute early.
    assert first.json()["credential"] == {"token": "app-2-ledger"} and first.json()["expires_at"] == "2026-10-27T12:14:30Z"
    assert [app.calls[-1][1][k] for k in ("agent", "scope", "resource")] == ["ledger", "read", SERVER]
    assert c.post("/leases/for-agent", json=ask, headers=GATEWAY).json()["reused"] is True
    listing = c.post("/leases/catalog", json={"integration": "acme-app"}, headers=GATEWAY).json()
    assert (listing["token"], listing["expires_at"]) == ("app-3-room", "2026-10-27T12:10:00Z")
    # Saved again as it is, the lease in hand stays; saved for another server, it ends and the next is made anew.
    assert c.put("/integrations/acme-app", json=put, headers=ADMIN).status_code == 200
    assert c.post("/leases/for-agent", json=ask, headers=GATEWAY).json()["reused"] is True
    moved = {**put, "spec": {**APP, "resource": "https://elsewhere.example.com/mcp"}}
    assert c.put("/integrations/acme-app", json=moved, headers=ADMIN).status_code == 200
    r = c.post("/leases/for-agent", json=ask, headers=GATEWAY)
    assert r.status_code == 502 and "invalid_target" in r.json()["detail"]
    # No token and no assertion is anywhere a person can read or the ledger keeps.
    written = everything_written_down(c, ledger)
    assert not any(secret in written for secret in ("app-2-ledger", "app-3-room", identity_token(TOKEN_URL)))


def test_a_room_with_no_signed_identity_connects_the_app_with_a_client_secret_and_says_so():
    def none(audience):
        raise MintError("no identity token: the metadata server did not answer")
    c, keys, app, ledger = app_room(token_source=none)
    r = c.get("/identity/mcp", headers=ADMIN)
    assert r.status_code == 409 and "no signed identity here" in r.json()["detail"]
    secret = {"client_id": "room-1", "client_secret": "app-s3cret"}
    probe = {"token_url": TOKEN_URL, "resource": SERVER, "sign_in": "client_secret"}
    assert c.post("/probe/mcp", json={**probe, **secret}, headers=ADMIN).json()["signed_in_as"] == "client_id room-1"
    r = c.post("/probe/mcp", json={**probe, "client_id": "room-1", "client_secret": "wrong-s3cret"}, headers=ADMIN)
    assert r.status_code == 409 and "wrong-s3cret" not in r.text
    put = {"vendor": "mcp", "ceiling": ["mcp_tools_read", "mcp_tools_write"], "spec": {**APP, "sign_in": "client_secret"}}
    r = c.put("/integrations/acme-app", json={**put, "credential": secret}, headers=ADMIN)
    assert r.status_code == 200 and r.json()["credential_kept"] is True and keys.stored["acme-app"]["values"] == secret
    grant(c, "ledger", "acme-app", ["mcp_tools_write"])
    r = c.post("/leases/for-agent", json={"agent": "ledger", "integration": "acme-app"}, headers=GATEWAY)
    assert r.status_code == 200 and r.json()["credential"] == {"token": "app-2-ledger"}, r.text
    assert [app.calls[-1][1].get(k) for k in ("client_id", "agent", "scope", "client_assertion")] == [
        "room-1", "ledger", "read write", None]
    assert "app-s3cret" not in everything_written_down(c, ledger)
    # The room gains a signed identity later: saved as identity, the secret it no longer uses is forgotten.
    r = c.put("/integrations/acme-app", json={**put, "spec": APP}, headers=ADMIN)
    assert r.status_code == 200 and keys.stored == {}
