"""Azure's minter and the shape of an Azure connection.

A real `AzureMinter` over a stand-in for bab's own Google identity token and a stand-in
for Microsoft Entra and Azure Resource Manager behind httpx. The tests read what reached
each (method, address, form, headers), what the minter answered, and what the service's
routes make of a management group with its subscriptions and of one subscription.
"""

import datetime
import logging
import urllib.parse

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from bab import catalogue
from bab.service import minters
from bab.service.app import Settings, create_app
from bab.service.identity import ConsoleAuth, StaticVerifier
from bab.service.ledger import Base, Ledger
from bab.service.minters import AzureMinter, MintError, NotConfigured
from bab.store import Tuple
from tests.conftest import FakeStore, fake_jwt

T0 = datetime.datetime(2026, 12, 22, 12, 0, tzinfo=datetime.UTC)
ADMIN = {"X-Bab-Console-Token": "console-secret", "X-Bab-Actor": "kyle@example.com"}
OWNER = {"X-Bab-Console-Token": "console-secret", "X-Bab-Actor": "owner@example.com"}
LEDGER = {"Authorization": "Bearer ledger-token"}
GATEWAY = {"Authorization": "Bearer gateway-token"}
TENANT = "11111111-2222-3333-4444-555555555555"
CLIENT = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
PROD, DEV, LOST = (f"0000000{n}-0000-4000-8000-00000000000{n}" for n in (1, 2, 3))
AUDIENCE = "api://AzureADTokenExchange"
SUBJECT = "104512345678901234567"
ASSERTION = fake_jwt({"iss": "https://accounts.google.com", "sub": SUBJECT, "aud": AUDIENCE,
                      "email": "bab@room-project.iam.gserviceaccount.com"})
ACCESS = "eyJ0.sample-azure-access-token-for-tests-only"
LOGIN = f"https://login.microsoftonline.com/{TENANT}/oauth2/v2.0/token"
ARM = "https://management.azure.com"
GROUP = "contoso-platform"
NOT_YET = {"error": "invalid_client", "error_codes": [70021],
           "error_description": "AADSTS70021: No matching federated identity record found for presented assertion. "
                                "Assertion Issuer: 'https://accounts.google.com'.\r\nTrace ID: 1\r\nCorrelation ID: 2"}


class Azure:
    """Stands in for Microsoft Entra and Azure Resource Manager behind httpx: records each
    request and answers from a script keyed by address (a list is answered one item a call)."""

    def __init__(self):
        self.sent: list[httpx.Request] = []
        self.answers: dict = {LOGIN: {"token_type": "Bearer", "expires_in": 3599, "access_token": ACCESS}}

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.sent.append(request)
        url = str(request.url.copy_with(query=None))
        answer = self.answers.get(str(request.url), self.answers.get(url, httpx.Response(404, json={})))
        if isinstance(answer, list):
            answer = answer.pop(0) if len(answer) > 1 else answer[0]
        return answer if isinstance(answer, httpx.Response) else httpx.Response(200, json=answer)

    def forms(self):
        return [dict(urllib.parse.parse_qsl(r.content.decode())) for r in self.sent if r.method == "POST"]

    def gets(self):
        return [str(r.url) for r in self.sent if r.method == "GET"]


def minter(azure=None, *, token=ASSERTION, now=T0.timestamp):
    azure = azure or Azure()
    source = (lambda audience: token) if isinstance(token, str) else token
    m = AzureMinter(token_source=source, now=now, transport=httpx.MockTransport(azure))
    m.slept = []
    m.sleep = m.slept.append
    return m, azure


def said_no(status, code, message):
    return httpx.Response(status, json={"error": {"code": code, "message": message}})


def subscription(sub, name, state="Enabled"):
    return {"id": f"/subscriptions/{sub}", "subscriptionId": sub, "displayName": name, "state": state, "tenantId": TENANT}


def descendant(name, kind, display, parent):
    return {"id": f"/providers/Microsoft.Management/managementGroups/{name}", "name": name,
            "type": f"Microsoft.Management/managementGroups{'/subscriptions' if kind == 'sub' else ''}",
            "properties": {"displayName": display,
                           "parent": {"id": f"/providers/Microsoft.Management/managementGroups/{parent}"}}}


SUBSCRIPTIONS = f"{ARM}/subscriptions"
DESCENDANTS = f"{ARM}/providers/Microsoft.Management/managementGroups/{GROUP}/descendants"
TREE = [descendant("Workloads", "group", "Workloads", GROUP), descendant("Prod", "group", "Production", "workloads"),
        descendant(PROD, "sub", "Contoso Prod", "Prod"), descendant(DEV, "sub", "Contoso Dev", GROUP),
        descendant(LOST, "sub", "Not visible", GROUP)]


def tree(azure):
    azure.answers[SUBSCRIPTIONS] = {"value": [subscription(PROD, "Contoso Prod"), subscription(DEV, "Contoso Dev", "Warned")]}
    azure.answers[DESCENDANTS] = {"value": TREE}
    return azure


# ---- the exchange ------------------------------------------------------------------

def test_a_lease_is_one_exchange_of_babs_own_identity_token_and_nothing_secret_is_sent_or_kept():
    asked = []
    m, azure = minter(token=lambda audience: asked.append(audience) or ASSERTION)
    out = m.mint("ledger", "azure-prod", {"tenant_id": TENANT, "client_id": CLIENT, "subscription": PROD}, [], 3600)
    assert asked == [AUDIENCE]
    assert len(azure.sent) == 1
    sent = azure.sent[0]
    assert (sent.method, str(sent.url)) == ("POST", LOGIN)
    assert sent.headers["content-type"] == "application/x-www-form-urlencoded" and "authorization" not in sent.headers
    # The whole form: the app registration, bab's identity token as the assertion, the one scope.
    assert azure.forms() == [{
        "client_id": CLIENT, "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
        "client_assertion": ASSERTION, "scope": "https://management.azure.com/.default",
        "grant_type": "client_credentials"}]
    assert out.credential == {"azure_access_token": ACCESS, "azure_subscription": PROD}
    assert out.expires_at == T0.timestamp() + 3599 and out.handle == {}
    assert out.note == (f"access token for app registration {CLIENT}, used by the permission service's own tools alone; "
                        "narrowing is bab's check only, the token carries the roles the app registration is assigned")
    # A shorter lease ends when the lease does; nothing can be ended early and nothing is kept.
    assert m.mint("ledger", "azure-prod", {"tenant_id": TENANT, "client_id": CLIENT, "subscription": PROD}, [],
                  600).expires_at == T0.timestamp() + 600
    assert m.end(out.handle) is None
    assert m.name == "azure" and m.tools_only is True
    assert not hasattr(m, "keep") and not hasattr(m, "has_credential") and not hasattr(m, "connections")
    for kept in vars(m).values():
        assert ACCESS not in repr(kept) and ASSERTION not in repr(kept)
    assert isinstance(minters.default_minters()["azure"], AzureMinter)


def test_an_identity_token_made_for_another_audience_is_shown_to_nobody():
    for aud in ("sts.amazonaws.com", ["bab", "https://example.com"], None):
        m, azure = minter(token=fake_jwt({"iss": "https://accounts.google.com", "sub": SUBJECT, "aud": aud}))
        spec = {"tenant_id": TENANT, "client_id": CLIENT, "subscription": PROD}
        for ask, given in ((m.mint, ("ledger", "azure-prod", spec, [], 3600)), (m.probe, (TENANT, CLIENT, PROD)),
                           (m.identity, ())):
            with pytest.raises(MintError, match="is not made for Azure's token exchange .* so it was not sent$"):
                ask(*given)
        assert azure.sent == [] and m.can_lease() is False

    def none(audience):
        raise MintError("no identity token: the metadata server did not answer")

    m, azure = minter(token=none)
    with pytest.raises(NotConfigured, match="has no Google identity here to sign in to Azure with"):
        m.identity()
    assert azure.sent == []


def test_a_new_federated_credential_is_tried_again_briefly_and_then_said_in_a_sentence():
    m, azure = minter()
    azure.answers[LOGIN] = [httpx.Response(400, json=NOT_YET), httpx.Response(400, json=NOT_YET),
                            {"access_token": ACCESS, "expires_in": 3599}]
    spec = {"tenant_id": TENANT, "client_id": CLIENT, "subscription": PROD}
    assert m.mint("ledger", "azure-prod", spec, [], 3600).credential["azure_access_token"] == ACCESS
    assert m.slept == [2.0, 4.0] and len(azure.sent) == 3
    # Still refused after the last pause: Entra's own first line, and what the credential must say.
    m, azure = minter()
    azure.answers[LOGIN] = httpx.Response(400, json=NOT_YET)
    with pytest.raises(MintError) as exc:
        m.mint("ledger", "azure-prod", spec, [], 3600)
    assert str(exc.value) == (
        f"Microsoft Entra refused the permission service as app registration {CLIENT} in tenant {TENANT}: HTTP 400 "
        "invalid_client: AADSTS70021: No matching federated identity record found for presented assertion. Assertion "
        "Issuer: 'https://accounts.google.com'.. The app registration's federated credential must name issuer "
        f"https://accounts.google.com, subject {SUBJECT} and audience {AUDIENCE}; a new one can take a few minutes to "
        "be accepted")
    assert m.slept == [2.0, 4.0] and len(azure.sent) == 3
    # Any other refusal is not tried again, and repeats nothing bab signed in with.
    m, azure = minter()
    azure.answers[LOGIN] = httpx.Response(401, json={"error": "invalid_client", "error_description":
                                                     f"AADSTS700016: Application not found. Assertion {ASSERTION}"})
    with pytest.raises(MintError) as exc:
        m.mint("ledger", "azure-prod", spec, [], 3600)
    assert m.slept == [] and len(azure.sent) == 1
    assert ASSERTION not in str(exc.value) and "AADSTS700016: Application not found. Assertion [hidden]" in str(exc.value)
    azure.answers[LOGIN] = {"token_type": "Bearer"}
    with pytest.raises(MintError, match="Microsoft Entra refused the permission service .*: HTTP 200$"):
        m.mint("ledger", "azure-prod", spec, [], 3600)


@pytest.mark.parametrize("spec,says", [
    ({"tenant_id": TENANT, "client_id": CLIENT}, "integration 'azure-prod' names no Azure subscription"),
    ({"tenant_id": TENANT, "client_id": CLIENT, "subscription": "prod"}, "integration 'azure-prod' names no Azure subscription"),
    ({"client_id": CLIENT, "subscription": PROD}, ("names no app registration to sign in as: tenant_id, the directory "
                                                   "\\(tenant\\) ID, is an id such as .*: it is missing")),
    ({"tenant_id": "contoso.example/../common", "client_id": CLIENT, "subscription": PROD}, "names no app registration"),
    ({"tenant_id": TENANT, "client_id": "app", "subscription": PROD}, "client_id, the application \\(client\\) ID, is an id"),
])
def test_a_connection_that_does_not_say_where_to_sign_in_mints_nothing_and_asks_nobody(spec, says):
    m, azure = minter()
    with pytest.raises(MintError, match=says):
        m.mint("ledger", "azure-prod", spec, [], 3600)
    assert azure.sent == []


def test_the_identity_is_what_an_admin_types_into_the_federated_credential():
    asked = []
    m, azure = minter(token=lambda audience: asked.append(audience) or ASSERTION)
    assert m.identity() == {"issuer": "https://accounts.google.com", "subject": SUBJECT, "audience": AUDIENCE,
                            "email": "bab@room-project.iam.gserviceaccount.com", "kind": "federated_credential"}
    # Whether a lease can be made is asked of the identity once and remembered; Azure is not asked.
    assert m.can_lease() is True and m.can_lease() is True
    assert asked == [AUDIENCE, AUDIENCE] and azure.sent == []


def test_a_no_is_asked_again_after_a_few_minutes_and_a_yes_is_kept():
    clock = {"now": T0.timestamp()}
    have = {"token": fake_jwt({"aud": "bab"})}
    m, _ = minter(token=lambda audience: have["token"], now=lambda: clock["now"])
    assert m.can_lease() is False
    have["token"] = ASSERTION
    assert m.can_lease() is False
    clock["now"] += minters.AZURE_RECHECK_SEC
    assert m.can_lease() is True
    have["token"] = fake_jwt({"aud": "bab"})
    assert m.can_lease() is True


# ---- a probe, and the subscriptions under a management group -----------------------

def test_a_probe_signs_in_once_and_reads_the_subscription_or_says_what_to_assign():
    m, azure = minter()
    azure.answers[f"{SUBSCRIPTIONS}/{PROD}"] = subscription(PROD, "Contoso Prod")
    assert m.probe(TENANT, CLIENT, subscription=PROD) == {
        "subscription": PROD, "name": "Contoso Prod", "state": "Enabled", "tenant": TENANT, "subject": CLIENT, "hops": 1}
    assert [(r.method, str(r.url)) for r in azure.sent] == [
        ("POST", LOGIN), ("GET", f"{SUBSCRIPTIONS}/{PROD}?api-version=2022-12-01")]
    assert azure.sent[1].headers["authorization"] == f"Bearer {ACCESS}"
    for status in (403, 404):
        azure.answers[f"{SUBSCRIPTIONS}/{DEV}"] = said_no(status, "AuthorizationFailed", "The client does not have authorization")
        with pytest.raises(MintError) as exc:
            m.probe(TENANT, CLIENT, subscription=DEV)
        assert str(exc.value) == (f"app registration {CLIENT} has no access on subscription {DEV} (or there is no such "
                                  "subscription): assign it Reader there, or on a management group above it")
    azure.answers[f"{SUBSCRIPTIONS}/{DEV}"] = said_no(503, "ServerBusy", "Try again")
    with pytest.raises(MintError, match=f"^Azure did not show subscription {DEV}: HTTP 503 ServerBusy: Try again$"):
        m.probe(TENANT, CLIENT, subscription=DEV)
    sent = len(azure.sent)
    for ask, says in ((lambda: m.probe(TENANT, CLIENT, subscription="../tenants"), "subscription, the subscription ID, is an id"),
                      (lambda: m.probe("common", CLIENT, subscription=PROD), "tenant_id, the directory"),
                      (lambda: m.probe(TENANT, CLIENT, subscription=PROD, parent=GROUP), "a management group or one subscription, not both"),
                      (lambda: m.probe(TENANT, CLIENT, parent="a/b"), "parent is a management group's ID"),
                      (lambda: m.probe(TENANT, CLIENT, parent="x" * 91), "parent is a management group's ID")):
        with pytest.raises(MintError, match=says):
            ask()
    # What is named is held to its shape before anyone is signed in to.
    assert azure.sent[sent:] == []


def test_a_management_groups_subscriptions_are_the_whole_tree_down_as_the_app_registration_sees_them():
    m, azure = minter(tree(Azure()))
    found = m.list_accounts(TENANT, CLIENT, parent=GROUP)
    assert found == [
        {"id": DEV, "name": "Contoso Dev", "status": "Warned", "folder": GROUP, "folder_path": []},
        {"id": PROD, "name": "Contoso Prod", "status": "ACTIVE", "folder": "prod", "folder_path": ["Workloads", "Production"]}]
    assert azure.gets() == [f"{SUBSCRIPTIONS}?api-version=2022-12-01", f"{DESCENDANTS}?api-version=2020-05-01"]
    assert m.probe(TENANT, CLIENT, parent=GROUP) == {"parent": GROUP, "subscriptions": 2, "tenant": TENANT,
                                                      "subject": CLIENT, "hops": 1}
    # With no management group: every subscription the app registration sees, to pick from.
    out = m.probe(TENANT, CLIENT)
    assert [(a["id"], a["status"], a["folder_path"]) for a in out["accounts"]] == [(DEV, "Warned", []), (PROD, "ACTIVE", [])]
    assert out["subscriptions"] == 2 and "warnings" not in out
    # A group id as long as Azure allows is one.
    long = "g" * 90
    azure.answers[DESCENDANTS.replace(GROUP, long)] = {"value": []}
    out = m.probe(TENANT, CLIENT, parent=long)
    assert out["subscriptions"] == 0 and out["warnings"] == [(
        f"app registration {CLIENT} can read management group {long} and sees no subscriptions under it, so there is "
        "nothing for an agent to be granted. Assign it Reader on the subscriptions, or on a management group that holds them.")]
    azure.answers[DESCENDANTS] = said_no(403, "AuthorizationFailed", "no")
    with pytest.raises(MintError) as exc:
        m.list_accounts(TENANT, CLIENT, parent=GROUP)
    assert str(exc.value) == (f"app registration {CLIENT} cannot read management group {GROUP} (or there is no such "
                              "group): assign it Reader on the management group")


def test_a_list_is_read_to_its_end_at_its_own_address_and_a_next_page_anywhere_else_is_not_followed():
    m, azure = minter()
    page = f"{SUBSCRIPTIONS}?api-version=2022-12-01"
    azure.answers[page] = {"value": [subscription(PROD, "Contoso Prod")],
                           "nextLink": f"{SUBSCRIPTIONS}?api-version=2022-12-01&$skiptoken=page%2F2"}
    azure.answers[f"{page}&$skiptoken=page%2F2"] = {"value": [subscription(DEV, "Contoso Dev")]}
    assert [a["id"] for a in m.list_accounts(TENANT, CLIENT)] == [DEV, PROD]
    assert azure.gets() == [page, f"{page}&$skiptoken=page%2F2"]
    for link in ("https://management.azure.com.example.net/subscriptions?$skiptoken=x", f"{ARM}/tenants?$skiptoken=x",
                 "http://management.azure.com/subscriptions?$skiptoken=x", f"{SUBSCRIPTIONS}?api-version=2022-12-01"):
        azure.answers[page] = {"value": [], "nextLink": link}
        sent = len(azure.sent)
        with pytest.raises(MintError, match="^Azure named the next page of a list at another address, which is not followed$"):
            m.list_accounts(TENANT, CLIENT)
        assert [str(r.url) for r in azure.sent[sent:]] == [LOGIN, page]
        assert all(r.url.host in ("login.microsoftonline.com", "management.azure.com") for r in azure.sent)


# ---- the service: a management group with subscriptions under it, or one subscription --

def room(azure=None):
    azure = tree(azure or Azure())
    store = FakeStore({Tuple("user:kyle@example.com", "member", "team:admins"), Tuple("team:sre", "team", "agent:ledger")})
    ledger = Ledger()
    m, _ = minter(azure)
    verifier = StaticVerifier({"ledger-token": "ledger", "gateway-token": "tool-gateway"})
    app = create_app(store, catalogue.load("catalogues/room.yaml"), ledger, verifier, ConsoleAuth("console-secret"),
                     {"azure": m},
                     Settings(room="acme", admin_team="admins", security_team="security", now=lambda: T0,
                              gateway_service_account="tool-gateway/tool-gateway"))
    return TestClient(app), azure, ledger


def put(c, name, spec, parent=None, ceiling=("azure_all_read",)):
    return c.put(f"/integrations/{name}", json={"vendor": "azure", "spec": spec, "ceiling": list(ceiling),
                                                **({"parent": parent} if parent else {})}, headers=ADMIN)


def grant(c, integration, permissions=("azure_all_read",)):
    rid = c.post("/requests", json={"agent": "ledger", "integration": integration, "permissions": list(permissions)},
                 headers=OWNER).json()["id"]
    out = c.post("/requests/decide", json={"ids": [rid], "verdict": "approve"}, headers=ADMIN).json()["results"][0]
    assert out["status"] == "approved", out


def test_the_service_says_who_bab_is_to_azure_and_probes_with_the_fields_azure_has():
    c, azure, _ = room()
    assert c.get("/identity/azure", headers=OWNER).json() == {
        "issuer": "https://accounts.google.com", "subject": SUBJECT, "audience": AUDIENCE,
        "email": "bab@room-project.iam.gserviceaccount.com", "kind": "federated_credential"}
    azure.answers[f"{SUBSCRIPTIONS}/{PROD}"] = subscription(PROD, "Contoso Prod")
    ask = {"tenant_id": TENANT, "client_id": CLIENT}
    assert c.post("/probe/azure", json={**ask, "subscription": PROD}, headers=OWNER).status_code == 403
    assert c.post("/probe/azure", json={**ask, "subscription": PROD}, headers=ADMIN).json()["name"] == "Contoso Prod"
    assert c.post("/probe/azure", json={**ask, "parent": GROUP}, headers=ADMIN).json()["subscriptions"] == 2
    assert len(c.post("/probe/azure", json=ask, headers=ADMIN).json()["accounts"]) == 2
    r = c.post("/probe/azure", json={"subscription": PROD}, headers=ADMIN)
    assert (r.status_code, r.json()["detail"]) == (422, "a probe for 'azure' needs tenant_id, client_id")
    r = c.post("/probe/azure", json={**ask, "subscription": DEV}, headers=ADMIN)
    assert r.status_code == 409 and "has no access on subscription" in r.json()["detail"]
    # A management group's id runs to 90 characters, and is held to that here.
    azure.answers[DESCENDANTS.replace(GROUP, "g" * 90)] = {"value": []}
    assert c.post("/probe/azure", json={**ask, "parent": "g" * 90}, headers=ADMIN).status_code == 200
    r = c.post("/probe/azure", json={**ask, "parent": "g" * 91}, headers=ADMIN)
    assert (r.status_code, r.json()["detail"]) == (422, "parent is at most 90 characters")


def test_a_parent_longer_than_sixty_four_characters_is_still_refused_for_every_other_vendor():
    from bab.service.minters import StaticMinter

    store = FakeStore({Tuple("user:kyle@example.com", "member", "team:admins")})
    app = create_app(store, catalogue.load("catalogues/room.yaml"), Ledger(), StaticVerifier({}), ConsoleAuth("console-secret"),
                     {"gcp": StaticMinter(), "aws": StaticMinter()},
                     Settings(room="acme", admin_team="admins", security_team="security", now=lambda: T0))
    c = TestClient(app)
    for vendor in ("gcp", "aws"):
        r = c.post(f"/probe/{vendor}", json={"role_arn": "arn:aws:iam::111111111111:role/x", "parent": "f" * 65}, headers=ADMIN)
        assert (r.status_code, r.json()["detail"]) == (422, "parent is at most 64 characters")
        assert c.post(f"/probe/{vendor}", json={"role_arn": "arn:aws:iam::111111111111:role/x", "parent": "f" * 64},
                      headers=ADMIN).status_code == 200


@pytest.mark.parametrize("spec,says", [
    ({"tenant_id": "contoso", "client_id": CLIENT, "subscription": PROD}, "tenant_id, the directory (tenant) ID, is an id such as"),
    ({"tenant_id": TENANT, "client_id": "my-app", "subscription": PROD}, "client_id, the application (client) ID, is an id such as"),
    ({"tenant_id": TENANT, "client_id": CLIENT, "subscription": "prod"}, "subscription, the subscription ID, is an id such as"),
    ({"tenant_id": TENANT, "client_id": CLIENT, "parent_resource": "groups/platform"}, "parent is a management group's ID"),
    ({"tenant_id": TENANT, "client_id": CLIENT, "parent_resource": GROUP, "subscription": PROD},
     "an Azure connection is a management group (parent_resource) or one subscription, not both"),
])
def test_a_connection_that_is_the_wrong_shape_is_not_saved(spec, says):
    c, azure, _ = room()
    r = put(c, "azure-prod", spec)
    assert r.status_code == 422 and says in r.json()["detail"]
    assert c.get("/integrations", headers=ADMIN).json()["integrations"] == [] and azure.sent == []


def test_a_management_group_is_an_organization_and_a_subscription_under_it_signs_in_as_its_app_registration(caplog):
    caplog.set_level(logging.DEBUG)
    c, azure, ledger = room()
    app = {"tenant_id": TENANT, "client_id": CLIENT}
    out = put(c, "azure-org", {**app, "parent_resource": GROUP, "name": "Contoso"}).json()
    assert out["kind"] == "org"
    # What a console offers next: the subscriptions under the group, none connected yet.
    listed = c.get("/integrations/azure-org/accounts", headers=ADMIN).json()
    assert [(a["id"], a["connected"], a["folder_path"]) for a in listed["accounts"]] == [
        (DEV, False, []), (PROD, False, ["Workloads", "Production"])]
    found = c.post("/integrations/azure-org/discover", json={}, headers=ADMIN).json()
    assert found["parent"] == GROUP and "external_id" not in found
    # One that is enabled is reachable; one that is not says its state.
    assert [(a["id"], a["reachable"], a["reason"]) for a in found["accounts"]] == [
        (DEV, None, "subscription is Warned"), (PROD, True, None)]
    out = put(c, "azure-prod", {"subscription": PROD, "name": "Contoso Prod"}, parent="azure-org").json()
    assert (out["kind"], out["parent"]) == ("account", "azure-org")
    listed = c.get("/integrations/azure-org/accounts", headers=ADMIN).json()
    assert [(a["id"], a["connected"], a["integration"]) for a in listed["accounts"]] == [
        (DEV, False, None), (PROD, True, "azure-prod")]
    # One subscription by itself is an account with its own app registration.
    assert put(c, "azure-solo", {**app, "subscription": DEV, "name": "Contoso Dev"}).json()["kind"] == "account"
    rows = {r["integration"]: r for r in c.get("/integrations", headers=ADMIN).json()["integrations"]}
    assert {name: (r["kind"], r["parent"], r["subscription"], r["parent_resource"], r["tenant_id"], r["client_id"])
            for name, r in rows.items()} == {
        "azure-org": ("org", None, None, GROUP, TENANT, CLIENT),
        "azure-prod": ("account", "azure-org", PROD, None, None, None),
        "azure-solo": ("account", None, DEV, None, TENANT, CLIENT)}
    # Nothing is leased for a management group, and a subscription's token is leased to no caller:
    # not the agent with its own token, and not a gateway asking for it.
    for name in ("azure-org", "azure-prod", "azure-solo"):
        grant(c, name) if name != "azure-org" else None
    r = c.post("/leases", json={"integration": "azure-org"}, headers=LEDGER)
    assert (r.status_code, r.json()["detail"]) == (409, "'azure-org' is an organization; a lease is for one of its accounts")
    sent = len(azure.sent)
    for name in ("azure-prod", "azure-solo"):
        said = f"{name} is used through the permission service's own tools; nothing is leased for it"
        r = c.post("/leases", json={"integration": name}, headers=LEDGER)
        assert (r.status_code, r.json()["detail"]) == (409, said)
        r = c.post("/leases/for-agent", json={"integration": name, "agent": "ledger"}, headers=GATEWAY)
        assert (r.status_code, r.json()["detail"]) == (409, said)
    assert len(azure.sent) == sent and c.get("/leases", headers=ADMIN).json()["leases"] == []
    # No token and no identity token is in a ledger row, a listing or a log line.
    with ledger.session() as s:
        rows = [repr(tuple(r)) for t in Base.metadata.sorted_tables for r in s.execute(select(t))]
    written = "\n".join(rows + [c.get(p, headers=ADMIN).text for p in ("/integrations", "/events", "/leases", "/requests")])
    for secret in (ACCESS, ASSERTION):
        assert secret not in written and secret not in caplog.text
    assert c.delete("/integrations/azure-org", headers=ADMIN).status_code == 409


def test_the_other_clouds_rows_are_listed_as_they_were():
    """The keys an Azure row adds to a listing are on Azure rows alone."""
    c, _, _ = room()
    put(c, "azure-solo", {"tenant_id": TENANT, "client_id": CLIENT, "subscription": DEV})
    c.put("/integrations/gcp-prod", json={"vendor": "gcp", "spec": {"project": "my-project-1234", "client_id": "x"},
                                          "ceiling": []}, headers=ADMIN)
    rows = {r["integration"]: r for r in c.get("/integrations", headers=ADMIN).json()["integrations"]}
    added = {"subscription", "tenant_id", "client_id"}
    assert added <= set(rows["azure-solo"]) and not added & set(rows["gcp-prod"])
    assert set(rows["azure-solo"]) - added == set(rows["gcp-prod"])
