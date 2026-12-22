"""bab's own tools: Azure on the MCP wire.

A room with Azure subscriptions, a real `AzureMinter` over a stand-in for bab's own Google
identity token and for Microsoft Entra, and a stand-in for Azure Resource Manager behind
httpx. The tests read what reached Azure (method, address, query, body, whose token), what
the agent was answered, and what the ledger wrote.
"""

import dataclasses
import datetime
import json
import urllib.parse

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from bab import catalogue
from bab.service import config, rest, tools, tools_azure, tools_gcp
from bab.service.app import Settings, create_app
from bab.service.identity import ConsoleAuth, StaticVerifier
from bab.service.ledger import Base, Ledger
from bab.service.minters import AzureMinter
from bab.service.tools import Invalid, Refused
from bab.service.tools_azure import GRAPH_URL, GRAPH_WITHOUT, NEVER_OPEN, REDACT, TOOLSET
from bab.store import Tuple
from tests.conftest import FakeStore, fake_jwt

T0 = datetime.datetime(2026, 12, 22, 12, 0, tzinfo=datetime.UTC)
ADMIN = {"X-Bab-Console-Token": "console-secret", "X-Bab-Actor": "kyle@example.com"}
OWNER = {"X-Bab-Console-Token": "console-secret", "X-Bab-Actor": "owner@example.com"}
LEDGER = {"Authorization": "Bearer ledger-token"}
WATSON = {"Authorization": "Bearer watson-token"}
TENANT = "11111111-2222-3333-4444-555555555555"
CLIENT = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
PROD, DEV = "00000001-0000-4000-8000-000000000001", "00000002-0000-4000-8000-000000000002"
APP = {"tenant_id": TENANT, "client_id": CLIENT}
ASSERTION = fake_jwt({"iss": "https://accounts.google.com", "sub": "104512345678901234567",
                      "aud": "api://AzureADTokenExchange"})
LOGIN = f"https://login.microsoftonline.com/{TENANT}/oauth2/v2.0/token"
ARM = f"https://management.azure.com/subscriptions/{PROD}"
VMS = f"{ARM}/providers/Microsoft.Compute/virtualMachines"
GROUPS = f"{ARM}/resourceGroups"
EVENTS = f"{ARM}/providers/Microsoft.Insights/eventtypes/management/values"
VM = "resourceGroups/my-group/providers/Microsoft.Compute/virtualMachines/web-1"
ASK = "its owner can ask for it"
ALL = "azure_all_read"
SELECT = ("eventTimestamp,operationName,status,subStatus,level,resourceId,resourceGroupName,resourceProviderName,"
          "correlationId,description,authorization,claims")


class Entra:
    """Microsoft Entra as the minter's transport: a new token for the app registration each time."""

    def __init__(self):
        self.minted = 0
        self.forms: list[dict] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        assert (request.method, str(request.url)) == ("POST", LOGIN), request.url
        self.forms.append(dict(urllib.parse.parse_qsl(request.content.decode())))
        self.minted += 1
        return httpx.Response(200, json={"access_token": f"eyJ0.leased-{self.minted}", "expires_in": 3599,
                                         "token_type": "Bearer"})


@dataclasses.dataclass
class Sent:
    method: str
    url: str
    query: list
    token: str
    body: dict | None = None


class Arm:
    """Stands in for Azure Resource Manager behind httpx: records each request, answers from
    a script keyed by address (a list is answered one item a call, a function is called)."""

    def __init__(self):
        self.sent: list[Sent] = []
        self.hosts: list[str] = []
        self.answers: dict = {}

    def __call__(self, request: httpx.Request) -> httpx.Response:
        url = str(request.url.copy_with(query=None))
        self.hosts.append(request.url.host)
        self.sent.append(Sent(request.method, url, list(request.url.params.multi_items()),
                              request.headers.get("authorization", ""),
                              json.loads(request.content) if request.content else None))
        # Azure reads a path in any case, so the script is looked up in any case.
        answer = next((said for address, said in self.answers.items() if address.lower() == url.lower()), {"value": []})
        if isinstance(answer, list):
            answer = answer.pop(0) if len(answer) > 1 else answer[0]
        if callable(answer):
            answer = answer()
        return answer if isinstance(answer, httpx.Response) else httpx.Response(200, json=answer)


def said_no(status: int, code: str = "", message: str = ""):
    return lambda: httpx.Response(status, json={"error": {"code": code, "message": message}})


@dataclasses.dataclass
class Room:
    c: TestClient
    entra: Entra
    arm: Arm
    ledger: Ledger
    clock: dict

    def rpc(self, method, params=None, *, headers=LEDGER):
        body = {"jsonrpc": "2.0", "id": 1, "method": method, **({} if params is None else {"params": params})}
        return self.c.post("/tools/azure", json=body, headers=headers)

    def call(self, tool, arguments=None, **kwargs):
        """One `tools/call`: whether it is an error, and what it said (JSON read when it is JSON)."""
        r = self.rpc("tools/call", {"name": tool, "arguments": arguments or {}}, **kwargs)
        assert r.status_code == 200, r.text
        result = r.json()["result"]
        text = result["content"][0]["text"]
        return result["isError"], text if result["isError"] else json.loads(text)

    def said(self, tool, arguments=None, **kwargs) -> str:
        """The sentence a call that is not served is answered with."""
        failed, text = self.call(tool, arguments, **kwargs)
        assert failed is True, text
        return text

    def got(self, tool, arguments=None, **kwargs):
        failed, out = self.call(tool, arguments, **kwargs)
        assert failed is False, out
        return out

    def connect(self, name, subscription, ceiling, *, parent=None, app=APP):
        spec = {"subscription": subscription, "name": name.title(), **(app or {})}
        r = self.c.put(f"/integrations/{name}", json={"vendor": "azure", "spec": spec, "ceiling": list(ceiling),
                                                      **({"parent": parent} if parent else {})}, headers=ADMIN)
        assert r.status_code == 200, r.text

    def grant(self, agent, integration, permissions):
        rid = self.c.post("/requests", json={"agent": agent, "integration": integration, "permissions": list(permissions)},
                          headers=OWNER).json()["id"]
        out = self.c.post("/requests/decide", json={"ids": [rid], "verdict": "approve"}, headers=ADMIN).json()["results"][0]
        assert out["status"] == "approved" and set(out["outcome"].values()) == {"granted"}, out

    def leases(self):
        return [(r["agent"], r["integration"], r["via"], r["permissions"])
                for r in self.c.get("/leases", headers=ADMIN).json()["leases"]]

    def events(self, kind):
        return [e["detail"] for e in self.c.get(f"/events?kind={kind}&order=asc", headers=ADMIN).json()["events"]]

    def cards(self):
        return self.c.get("/tools/cards", headers=OWNER).json()["cards"]

    def written_down(self) -> str:
        """Every ledger row and every listing a person can read, as one string."""
        with self.ledger.session() as s:
            rows = [repr(tuple(r)) for t in Base.metadata.sorted_tables for r in s.execute(select(t))]
        return "\n".join(rows + [self.c.get(p, headers=ADMIN).text
                                 for p in ("/integrations", "/events", "/leases", "/requests", "/tools/cards")])


def room(monkeypatch, *, cat=None, token=ASSERTION) -> Room:
    clock = {"now": T0}
    store = FakeStore({Tuple("user:kyle@example.com", "member", "team:admins"),
                       Tuple("team:sre", "team", "agent:ledger"), Tuple("team:sre", "team", "agent:watson")})
    entra, arm, ledger = Entra(), Arm(), Ledger()
    monkeypatch.setattr(tools_azure, "TRANSPORT", httpx.MockTransport(arm))
    monkeypatch.setattr(tools_azure, "_now", lambda: clock["now"])
    monkeypatch.setattr(tools, "RECHECK_SECONDS", 0)
    minter = AzureMinter(token_source=lambda audience: token, now=lambda: clock["now"].timestamp(),
                         transport=httpx.MockTransport(entra))
    verifier = StaticVerifier({"ledger-token": "ledger", "watson-token": "watson"})
    app = create_app(store, cat or catalogue.load("catalogues/room.yaml"), ledger, verifier, ConsoleAuth("console-secret"),
                     {"azure": minter},
                     Settings(room="acme", admin_team="admins", security_team="security", now=lambda: clock["now"]),
                     proxy_verifier=verifier, toolsets=(TOOLSET,))
    return Room(TestClient(app), entra, arm, ledger, clock)


def holding(monkeypatch, permissions=(ALL,), *, cat=None) -> Room:
    """A room where `ledger` holds `permissions` on one Azure subscription."""
    r = room(monkeypatch, cat=cat)
    r.connect("azure-prod", PROD, permissions)
    r.grant("ledger", "azure-prod", permissions)
    return r


@pytest.fixture
def one(monkeypatch):
    return holding(monkeypatch, ["azure_compute_read", "azure_resources_read"])


@pytest.fixture
def every(monkeypatch):
    return holding(monkeypatch)


def with_rest(name: str, entries, **extra) -> catalogue.Catalogue:
    """The room's catalogue with one Azure permission's `extra.rest` written anew."""
    cat = catalogue.load("catalogues/room.yaml")
    return dataclasses.replace(cat, actions=tuple(
        dataclasses.replace(a, extra={**a.extra, "rest": entries, **extra}) if a.name == name else a for a in cat.actions))


BASE = "https://management.azure.com/subscriptions/{subscription}"
WIDE = [{"service": "compute", "base": BASE, "allow": ["**"], "query": {"api-version": "2024-07-01"}}]


@pytest.fixture
def wide(monkeypatch):
    """A catalogue that allows every path under the subscription: what is refused here is
    refused by the code, whatever the catalogue says."""
    return holding(monkeypatch, ["azure_compute_read"], cat=with_rest("azure_compute_read", WIDE))


# ---- the wire and the card -----------------------------------------------------------

def test_the_wire_lists_the_six_tools_and_the_card_is_shown_once_a_lease_can_be_made(monkeypatch):
    r = room(monkeypatch)
    out = r.rpc("initialize", {"protocolVersion": "2025-06-18"}).json()["result"]
    assert out["serverInfo"]["name"] == "bab-azure" and out["capabilities"] == {"tools": {}}
    listed = r.rpc("tools/list").json()["result"]["tools"]
    assert [t["name"] for t in listed] == ["subscriptions", "read", "change", "query", "metrics", "activity"]
    assert listed == [{"name": t.name, "description": t.description, "inputSchema": t.input_schema} for t in TOOLSET.tools]
    assert r.rpc("tools/list", headers={}).status_code == 401
    # No Azure connection yet: no card, and a call says what is missing.
    assert TOOLSET.needs_connection is True and r.cards() == []
    assert r.said("subscriptions") == (
        "Azure cannot be leased here yet: it needs a Azure connection and what its leases are made with, so "
        "azure.subscriptions cannot run; an admin connects it under Admin > Integrations")
    r.connect("azure-prod", PROD, [ALL])
    cards = r.cards()
    assert [(c["name"], c["path"]) for c in cards] == [("azure", "/tools/azure")]
    card = cards[0]["card"]
    assert {k: v for k, v in card.items() if k != "tools"} == {
        "handler": "azure", "description": TOOLSET.description, "required_scope": "azure:read", "labels": {"vendor": "azure"}}
    assert [(t["name"], t["permissions"], t["risk"], t.get("required_scope")) for t in card["tools"]] == [
        (name, ["*"], "write" if name == "change" else "low", "azure:write" if name == "change" else None)
        for name in ("subscriptions", "read", "change", "query", "metrics", "activity")]
    assert r.entra.minted == 0 and r.arm.sent == []


def test_a_room_with_no_identity_to_sign_in_with_shows_no_card_though_azure_is_connected(monkeypatch):
    r = room(monkeypatch, token=fake_jwt({"aud": "bab"}))
    r.connect("azure-prod", PROD, [ALL])
    assert r.cards() == [] and "cannot be leased here yet" in r.said("subscriptions")


# ---- the catalogue says what a permission opens --------------------------------------

def test_every_azure_read_in_the_catalogue_says_what_it_opens_with_its_own_api_version():
    cat = catalogue.load("catalogues/room.yaml")
    assert tools.load(("azure",), cat) == (TOOLSET,)
    found = tools_azure.rules(cat)
    # A custom change has no rule of its own: what it opens is what a request names (tests/test_rest_changes.py).
    assert [a.name for a in cat.for_vendor("azure") if a.name not in found and not a.level] == ["azure_custom_change"]
    entries = [entry for rests in found.values() for entry in rests]
    assert all(dict(entry.query)["api-version"] for entry in entries)
    assert all(entry.base == BASE and not entry.post for entry in entries)
    assert all(entry.examples for entry in entries if entry.allow)
    assert {name: [t for entry in rests for t in entry.tools] for name, rests in found.items()
            if any(entry.tools for entry in rests)} == {
        "azure_policy_read": ["query"], "azure_resourcegraph_read": ["query"], "azure_monitor_read": ["metrics"],
        "azure_activity_read": ["activity"], "azure_subscription_read": ["query"]}
    # The values of a metric and the events of the log are read inside a window, so no path opens them.
    for service, path in (("monitor", f"{VM}/providers/Microsoft.Insights/metrics"),
                          ("activity", "providers/Microsoft.Insights/eventtypes/management/values")):
        assert tools_azure.opened(found, list(found), service, path, PROD) is None
    profile = tools_azure.AZURE
    assert (profile.exact_hosts, profile.hosts, profile.placeholder, profile.tie_field, profile.token_field) == (
        ("management.azure.com",), (), "{subscription}", "azure_subscription", "azure_access_token")
    assert (profile.dollar_query, profile.loose_paths, profile.never_whole, profile.page_next, profile.post_verbs) == (
        True, True, True, "nextLink", ())
    assert profile.never_open is NEVER_OPEN and profile.redact is REDACT and profile.never_query == ("$expand",)


@pytest.mark.parametrize("entries,extra,says", [
    ([{"service": "compute", "base": "https://compute.azure.com/subscriptions/{subscription}", "allow": ["x"]}], {},
     "base must be https on management.azure.com, with a plain path and no query"),
    ([{"service": "compute", "base": "https://contoso.management.azure.com/subscriptions/{subscription}", "allow": ["x"]}], {},
     "base must be https on management.azure.com"),
    ([{"service": "compute", "base": "https://management.azure.com/providers", "allow": ["x"]}], {},
     "does not hold a call to the subscription it is for"),
    ([{"service": "compute", "base": BASE, "allow": ["resourceGroups"]}], {}, "must set its api-version in query"),
    ([{"service": "compute", "base": BASE, "allow": ["resourceGroups/*/providers/Microsoft.KeyVault/vaults/*/secrets"],
       "query": {"api-version": "1"}}], {}, "names a call that is never sent"),
    ([{"service": "compute", "base": f"{BASE}/resourceGroups/rg/providers/Microsoft.KeyVault/vaults/v/secrets",
       "allow": ["*"], "query": {"api-version": "1"}}], {}, "names a call that is never sent"),
    ([{"service": "compute", "base": BASE, "allow": ["x"], "query": {"api-version": "1", "$expand": "userData"}}], {},
     "query must be a mapping of query parameters the tool sets itself"),
    ([{"service": "compute", "base": BASE, "allow": ["x"], "post": [{"path": "x/listKeys", "body": {}}],
       "query": {"api-version": "1"}}], {}, "names a call that is never sent"),
    ([{"service": "compute", "base": BASE, "allow": ["x"], "post": [{"path": "x/restart", "body": {}}],
       "query": {"api-version": "1"}}], {}, "is not a read Azure spells as a POST"),
    ([{"service": "compute", "base": BASE, "tools": ["logs"], "query": {"api-version": "1"}}], {},
     "tools must name tools of this toolset (query, metrics, activity)"),
    ([{"service": "graph", "base": BASE, "tools": ["query"], "query": {"api-version": "1"}}], {},
     "extra.graph must list the Resource Graph tables it reads"),
    ([{"service": "graph", "base": BASE, "tools": ["query"], "query": {"api-version": "1"}}], {"graph": ["resourcechanges"]},
     "extra.graph must list the Resource Graph tables it reads, each one of resources, resourcecontainers"),
    ([{"service": "compute", "base": BASE, "allow": ["x"], "query": {"api-version": "1"}}], {"graph": ["resources"]},
     "extra.graph names tables, and no entry of its extra.rest opens the query tool"),
])
def test_a_bad_entry_in_the_catalogue_stops_the_start_with_one_line(monkeypatch, entries, extra, says):
    cat = with_rest("azure_compute_read", entries, **extra)
    with pytest.raises(tools.ToolsetError) as exc:
        tools.load(("azure",), cat)
    said = str(exc.value)
    assert said.startswith("BAB_TOOLS names azure, and the catalogue cannot serve it: azure_compute_read extra.")
    assert says in said and "\n" not in said
    monkeypatch.setenv("BAB_TOOLS", "azure")
    with pytest.raises(SystemExit) as stopped:
        config.own_toolsets(cat)
    assert str(stopped.value) == said
    assert config.own_toolsets(catalogue.load("catalogues/room.yaml")) == (TOOLSET,)


# ---- subscriptions -------------------------------------------------------------------

def test_subscriptions_reads_the_ledger_and_the_catalogue_and_calls_nothing(one):
    out = one.got("subscriptions")
    assert (out["subscription"], out["integration"], out["name"]) == (PROD, "azure-prod", "Azure-Prod")
    assert [p["permission"] for p in out["permissions"]] == ["azure_compute_read", "azure_resources_read"]
    compute = out["permissions"][0]["opens"][0]
    assert compute["service"] == "compute" and "providers/Microsoft.Compute/virtualMachines" in compute["paths"]
    assert compute["examples"][0]["path"] == "providers/Microsoft.Compute/virtualMachines"
    # Several: the list to pick from, then one by its subscription id or by the room's name for it.
    one.connect("azure-dev", DEV, [ALL])
    one.grant("ledger", "azure-dev", [ALL])
    out = one.got("subscriptions")
    assert [(s["subscription"], s["integration"], s["permissions"]) for s in out["subscriptions"]] == [
        (DEV, "azure-dev", ["Full read access"]), (PROD, "azure-prod", ["azure_compute_read", "azure_resources_read"])]
    assert "graph" in out["subscriptions"][0]["services"] and out["subscriptions"][1]["services"] == ["compute", "resources"]
    dev = one.got("subscriptions", {"subscription": DEV})
    assert one.got("subscriptions", {"subscription": "azure-dev"}) == dev == one.got("subscriptions", {"subscription": DEV.upper()})
    # A level is shown by its label with what it covers; a read with the tables it reads.
    assert dev["permissions"][0] == {"permission": "Full read access", "covers": list(catalogue.load(
        "catalogues/room.yaml").action(ALL).covers)}
    tables = {p["permission"]: p["tables"] for p in dev["permissions"] if "tables" in p}
    assert tables == {"azure_policy_read": ["policyresources"], "azure_resourcegraph_read": ["resources"],
                      "azure_subscription_read": ["resourcecontainers"]}
    assert one.got("subscriptions", headers=WATSON) == {"subscriptions": [], "note": f"watson holds no Azure subscription; {ASK}"}
    assert one.entra.minted == 0 and one.arm.sent == [] and one.leases() == []


# ---- read: opened and refused --------------------------------------------------------

def test_a_read_takes_the_agents_own_lease_in_process_and_calls_azure_with_it(one, caplog):
    caplog.set_level("INFO")
    answer = {"value": [{"name": "web-1", "location": "eastus"}]}
    one.arm.answers[VMS] = answer
    ask = {"service": "compute", "path": "providers/Microsoft.Compute/virtualMachines", "query": {"$top": 5, "statusOnly": True}}
    assert one.got("read", ask) == answer
    assert one.arm.sent == [Sent("GET", VMS, [("$top", "5"), ("statusOnly", "true"), ("api-version", "2024-07-01")],
                                 "Bearer eyJ0.leased-1")]
    # One exchange with Entra, with bab's identity token and no secret; one ledger row, for bab's tools.
    assert one.entra.forms == [{"client_id": CLIENT, "client_assertion": ASSERTION, "grant_type": "client_credentials",
                                "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
                                "scope": "https://management.azure.com/.default"}]
    assert one.leases() == [("ledger", "azure-prod", "tools", ["azure_compute_read", "azure_resources_read"])]
    # Azure reads a path in any case, and a resource's id is a path: the same call, however it is written.
    for path in ("PROVIDERS/microsoft.compute/VIRTUALMACHINES", f"/subscriptions/{PROD}/providers/Microsoft.Compute/virtualMachines",
                 f"/SUBSCRIPTIONS/{PROD.upper()}/providers/microsoft.compute/virtualmachines"):
        assert one.got("read", {**ask, "path": path, "subscription": PROD}) == answer
    assert {s.url.lower() for s in one.arm.sent} == {VMS.lower()} and len(one.arm.sent) == 4
    assert set(one.arm.hosts) == {"management.azure.com"}
    # One log line a call: who, what, where, how it ended. Never what was asked or answered.
    lines = [r.getMessage() for r in caplog.records if r.name == "bab.service.tools"]
    assert lines[0].startswith("tool azure.read by ledger on azure-prod (compute:GET providers/Microsoft.Compute/virtualMachines): ok in ")
    assert not [r for r in caplog.records if "management.azure.com" in r.getMessage()]
    for argument in ("statusOnly", "web-1", "eastus"):
        assert argument not in caplog.text


@pytest.mark.parametrize("ask,says", [
    ({"service": "keyvault", "path": "providers/Microsoft.KeyVault/vaults"},
     f"keyvault is opened by Security or Full read access, and you hold none of them on azure-prod; {ASK}"),
    ({"service": "bigtable", "path": "instances"},
     "no permission in the room opens an Azure service called bigtable; azure.subscriptions lists the services yours open"),
    ({"service": "compute", "path": "providers/Microsoft.Compute/disks"},
     ("none of the permissions you hold on azure-prod (azure_compute_read) opens providers/Microsoft.Compute/disks on "
      "compute; azure.subscriptions lists the paths they open")),
    # Another subscription's path is not this one's, and a verb after a resource is opened nowhere.
    ({"service": "compute", "path": f"/subscriptions/{DEV}/providers/Microsoft.Compute/virtualMachines"},
     (f"none of the permissions you hold on azure-prod (azure_compute_read) opens subscriptions/{DEV}/providers/"
      "Microsoft.Compute/virtualMachines on compute; azure.subscriptions lists the paths they open")),
    ({"service": "compute", "path": f"{VM}/restart"},
     (f"none of the permissions you hold on azure-prod (azure_compute_read) opens {VM}/restart on compute; "
     "azure.subscriptions lists the paths they open")),
    ({"service": "compute", "path": f"{VM}/runCommands/x"},
     f"compute {VM}/runCommands/x is closed on Azure whatever a permission says; no permission in the room allows it"),
    ({"service": "resources", "path": "resourceGroups/rg/../../../tenants"},
     "path is letters, digits and . _ - : @ / and nothing else: no .., no //, no % and no query (that goes in query)"),
    ({"service": "compute", "path": "providers/Microsoft.Compute/virtualMachines", "query": {"$expand": "userData"}},
     "the query key $expand is never sent to Azure; no permission in the room allows it"),
    ({"service": "compute", "path": "providers/Microsoft.Compute/virtualMachines", "query": {"$Expand": "instanceView"}},
     "the query key $Expand is never sent to Azure; no permission in the room allows it"),
    ({"service": "compute", "path": "providers/Microsoft.Compute/virtualMachines", "query": {"api-version": "2015-06-15"}},
     "the query key api-version is set by the room on compute and a call cannot change it"),
])
def test_what_no_permission_held_opens_is_a_sentence_and_nothing_is_sent(one, ask, says):
    assert one.said("read", ask) == says
    assert one.entra.minted == 0 and one.arm.sent == [] and one.leases() == []


def test_a_permission_the_agent_does_not_hold_opens_nothing_though_the_token_could_read_it(monkeypatch):
    r = holding(monkeypatch, ["azure_compute_read"])
    r.connect("azure-dev", DEV, [ALL])
    vaults = {"service": "keyvault", "path": "providers/Microsoft.KeyVault/vaults"}
    assert r.said("read", vaults) == (f"keyvault is opened by Security or Full read access, and you hold none of them on "
                                      f"azure-prod; {ASK}")
    assert r.said("read", {**vaults, "subscription": DEV}).startswith(f"ledger holds nothing on Azure subscription {DEV}; {ASK}")
    assert r.said("query", {"query": "resources | count"}) == (
        f"azure.query is opened by Security, Account or Full read access, and you hold none of them on azure-prod; {ASK}")
    assert r.said("activity") == (f"azure.activity is opened by Observability or Full read access, and you hold none of "
                                  f"them on azure-prod; {ASK}")
    assert r.entra.minted == 0 and r.arm.sent == []
    # An area opens what the reads it covers open, and no more.
    r.c.put("/integrations/azure-prod", json={"vendor": "azure", "spec": {"subscription": PROD, **APP},
                                              "ceiling": ["azure_compute_read", "azure_area_security_read"]}, headers=ADMIN)
    r.grant("watson", "azure-prod", ["azure_area_security_read"])
    assert r.got("read", vaults, headers=WATSON) == {"value": []}
    assert "compute is opened by" in r.said("read", {"service": "compute", "path": "providers/Microsoft.Compute/virtualMachines"},
                                            headers=WATSON)
    assert [s.url for s in r.arm.sent] == [f"{ARM}/providers/Microsoft.KeyVault/vaults"]


def test_a_grant_that_closed_since_the_row_was_read_sends_nothing(monkeypatch):
    """The lease is asked what it granted, and a call is decided on that."""
    r = holding(monkeypatch, ["azure_compute_read", "azure_keyvault_read"])
    lease_for = {"granted": ["azure_compute_read"]}

    class Narrow(tools_azure.Lease):
        @property
        def granted(self):
            return lease_for["granted"]

    monkeypatch.setattr(tools_azure, "Lease", Narrow)
    said = r.said("read", {"service": "keyvault", "path": "providers/Microsoft.KeyVault/vaults"})
    assert said.startswith("keyvault is opened by") and r.arm.sent == []
    assert r.got("read", {"service": "compute", "path": "providers/Microsoft.Compute/virtualMachines"}) == {"value": []}


# ---- the walls: what is never opened, whatever is granted ---------------------------

CLOSED = {
    "secrets": "resourceGroups/rg/providers/Microsoft.KeyVault/vaults/v/secrets/db-password",
    "keys": "resourceGroups/rg/providers/Microsoft.KeyVault/vaults/v/keys",
    "credentials": "resourceGroups/rg/providers/Microsoft.Automation/automationAccounts/a/credentials/c",
    "readonlykeys": "resourceGroups/rg/providers/Microsoft.DocumentDB/databaseAccounts/db/readonlykeys",
    "sharedkey": "resourceGroups/rg/providers/Microsoft.Network/connections/vpn/sharedkey",
    "listkeys": "resourceGroups/rg/providers/Microsoft.Storage/storageAccounts/acct/listKeys",
    "listsecrets": "resourceGroups/rg/providers/Microsoft.App/containerApps/app/listSecrets",
    "accessprofiles": "resourceGroups/rg/providers/Microsoft.ContainerService/managedClusters/c/accessProfiles/clusterAdmin",
    "keyvalues": "resourceGroups/rg/providers/Microsoft.AppConfiguration/configurationStores/s/keyValues/k",
    "namedvalues": "resourceGroups/rg/providers/Microsoft.ApiManagement/service/s/namedValues/n",
    "runcommands": "resourceGroups/rg/providers/Microsoft.Compute/virtualMachines/web-1/runCommands/fix",
    "commandresults": "resourceGroups/rg/providers/Microsoft.ContainerService/managedClusters/c/commandResults/1",
    "hostruntime": "resourceGroups/rg/providers/Microsoft.Web/sites/app/hostruntime/admin/host/status",
    "**/sites/*/extensions/**": "resourceGroups/rg/providers/Microsoft.Web/sites/app/extensions/api/settings",
    "**/microsoft.resources/deployments": "resourceGroups/rg/providers/Microsoft.Resources/deployments",
    "**/microsoft.resources/deployments/**": "providers/Microsoft.Resources/deployments/main",
    "**/automationaccounts/*/variables": "resourceGroups/rg/providers/Microsoft.Automation/automationAccounts/a/variables",
    "**/automationaccounts/*/variables/**": "resourceGroups/rg/providers/Microsoft.Automation/automationAccounts/a/variables/v",
    "**/automationaccounts/*/connections": "resourceGroups/rg/providers/Microsoft.Automation/automationAccounts/a/connections",
    "**/automationaccounts/*/connections/**": "resourceGroups/rg/providers/Microsoft.Automation/automationAccounts/a/connections/c",
    "**/automationaccounts/*/runbooks/*/content": "resourceGroups/rg/providers/Microsoft.Automation/automationAccounts/a/runbooks/r/content",
    "**/automationaccounts/*/runbooks/*/draft": "resourceGroups/rg/providers/Microsoft.Automation/automationAccounts/a/runbooks/r/draft",
    "**/automationaccounts/*/runbooks/*/draft/**": "resourceGroups/rg/providers/Microsoft.Automation/automationAccounts/a/runbooks/r/draft/content",
    "**/automationaccounts/*/jobs/*/output": "resourceGroups/rg/providers/Microsoft.Automation/automationAccounts/a/jobs/j/output",
    "**/automationaccounts/*/jobs/*/streams": "resourceGroups/rg/providers/Microsoft.Automation/automationAccounts/a/jobs/j/streams",
    "**/automationaccounts/*/jobs/*/streams/**": "resourceGroups/rg/providers/Microsoft.Automation/automationAccounts/a/jobs/j/streams/s1",
    "**/workspaces/*/api/**": "resourceGroups/rg/providers/Microsoft.OperationalInsights/workspaces/w/api/query",
    "**/workspaces/*/query": "resourceGroups/rg/providers/Microsoft.OperationalInsights/workspaces/w/query",
    "**/workspaces/*/search": "resourceGroups/rg/providers/Microsoft.OperationalInsights/workspaces/w/search",
    "**/components/*/api/**": "resourceGroups/rg/providers/Microsoft.Insights/components/c/api/query",
    "**/components/*/query": "resourceGroups/rg/providers/Microsoft.Insights/components/c/query",
    "**/components/*/events/**": "resourceGroups/rg/providers/Microsoft.Insights/components/c/events/traces",
    "**/containergroups/*/containers/*/logs": "resourceGroups/rg/providers/Microsoft.ContainerInstance/containerGroups/g/containers/c/logs",
    "**/deploymentscripts/*/logs": "resourceGroups/rg/providers/Microsoft.Resources/deploymentScripts/s/logs",
    "**/deploymentscripts/*/logs/**": "resourceGroups/rg/providers/Microsoft.Resources/deploymentScripts/s/logs/default",
}


def test_there_is_a_closed_path_here_for_every_word_of_the_list():
    assert tuple(CLOSED) == NEVER_OPEN


@pytest.mark.parametrize("word", NEVER_OPEN)
def test_what_is_never_opened_is_never_sent_whatever_the_catalogue_says(wide, word):
    path = CLOSED[word]
    for written in (path, path.upper(), f"/subscriptions/{PROD}/{path}"):
        said = wide.said("read", {"service": "compute", "path": written})
        assert said.endswith("is closed on Azure whatever a permission says; no permission in the room allows it"), said
    # The same resource is closed to the tools that take a resource, which no path of the catalogue opens.
    if "/providers/" in path and path.lower().startswith("resourcegroups/"):
        for tool, ask in (("metrics", {"resource": path, "metrics": "Percentage CPU"}), ("activity", {"resource": path})):
            said = wide.said(tool, ask)
            assert "is closed on Azure whatever a permission says" in said or said.startswith("resource is one resource"), said
    assert wide.entra.minted == 0 and wide.arm.sent == []
    assert {e["tool"] for e in wide.events("tool.refused")} <= {"read", "metrics", "activity"}


def test_a_base_written_deeper_is_looked_at_whole_so_a_closed_word_in_it_still_closes_the_path(monkeypatch):
    """What is never opened is looked for in the whole path of the address, the base's part too."""
    deep = [{"service": "compute", "base": f"{BASE}/resourceGroups/rg/providers/Microsoft.Automation/automationAccounts",
             "allow": ["*", "*/**"], "query": {"api-version": "2023-11-01"}}]
    r = holding(monkeypatch, ["azure_compute_read"], cat=with_rest("azure_compute_read", deep))
    assert r.said("read", {"service": "compute", "path": "a/variables/db-password"}) == (
        "compute a/variables/db-password is closed on Azure whatever a permission says; no permission in the room allows it")
    assert r.arm.sent == []
    assert r.got("read", {"service": "compute", "path": "a/runbooks"}) == {"value": []}


def test_only_a_get_leaves_a_read_and_only_to_azure_resource_manager(wide):
    assert wide.got("read", {"service": "compute", "path": "resourceGroups/rg/providers/Microsoft.Web/sites/app/config/web"}) == {"value": []}
    assert [s.method for s in wide.arm.sent] == ["GET"]
    # The method is not an argument, and a path with a verb in it is still a GET of that path.
    wide.got("read", {"service": "compute", "path": f"{VM}/restart", "method": "POST", "body": {"x": 1}})
    assert [(s.method, s.body) for s in wide.arm.sent] == [("GET", None), ("GET", None)]
    assert set(wide.arm.hosts) == {"management.azure.com"}
    # A base on any other host is not sent to, whatever was read when the catalogue was.
    entry = dataclasses.replace(tools_azure.rules(with_rest("azure_compute_read", WIDE))["azure_compute_read"][0],
                                base="https://contoso.blob.core.windows.net/subscriptions/{subscription}")
    lease = type("L", (), {"key": PROD, "where": "azure-prod"})()
    with pytest.raises(tools.Failed, match="names a base for compute that is not on an Azure host, so nothing is sent there"):
        rest._address(tools_azure.AZURE, entry, lease, "x")


SECRET = "hunter2-not-a-real-secret"


def redacted_sample() -> dict:
    """An answer with a value under every key of the list, and the same words where they are not keys."""
    plain = {key: SECRET for key in REDACT if "." not in key}
    under = {}
    for key in (k for k in REDACT if "." in k):
        parent, leaf = key.split(".")
        under[parent] = [{"name": "DB_PASSWORD", leaf: SECRET}]
    return {"value": [{"name": "web-1", "properties": {**plain, **under, "adminPassword": SECRET, "clientSecret": SECRET,
                                                       "primaryConnectionString": SECRET, "sku": {"value": "kept"},
                                                       "allowSharedKeyAccess": False}}]}


def test_every_key_of_the_list_is_left_out_of_an_answer_and_a_list_is_still_a_list(one):
    one.arm.answers[VMS] = redacted_sample()
    out = one.got("read", {"service": "compute", "path": "providers/Microsoft.Compute/virtualMachines"})
    said = json.dumps(out)
    assert SECRET not in said
    props = out["value"][0]["properties"]
    for key in REDACT:
        if "." in key:
            parent, leaf = key.split(".")
            assert props[parent] == [{"name": "DB_PASSWORD", leaf: rest.REDACTED}], key
        else:
            assert props[key] == rest.REDACTED, key
    assert {props[k] for k in ("adminPassword", "clientSecret", "primaryConnectionString")} == {rest.REDACTED}
    # `value` is a key of every list and of many settings: it is left out only under the parents named.
    assert out["value"][0]["name"] == "web-1" and props["sku"] == {"value": "kept"} and props["allowSharedKeyAccess"] is False
    assert {key.split(".")[0] for key in REDACT if "." in key} == {"environmentvariables", "env", "environmentsettings", "appsettings"}
    assert "value" not in REDACT and all(key == key.lower() for key in REDACT)


# ---- query keys and the next page ----------------------------------------------------

def test_a_dollar_key_is_a_query_key_here_and_still_not_one_for_google_cloud(one):
    one.got("read", {"service": "resources", "path": "resources",
                     "query": {"$filter": "resourceType eq 'Microsoft.Compute/virtualMachines'", "$top": 10}})
    assert one.arm.sent[-1].query == [("$filter", "resourceType eq 'Microsoft.Compute/virtualMachines'"), ("$top", "10"),
                                      ("api-version", "2021-04-01")]
    assert one.said("read", {"service": "resources", "path": "resources", "query": {"$$top": 1}}) == (
        "a query key is a parameter name as the Azure API spells it, e.g. $filter, $top, $skiptoken")
    for profile, api in ((tools_gcp.GCP, "Google"),):
        with pytest.raises(Invalid, match=f"a query key is a parameter name as the {api} API spells it"):
            rest._asked(profile, {"query": {"$filter": "x"}})
    cat = catalogue.load("catalogues/room.yaml")
    okta = rest.toolset_for(cat, "okta")
    assert okta.name == "okta"
    profile = next(p for p, (read, _) in rest._parsed.items() if read is cat and p.vendor == "okta")
    with pytest.raises(Invalid, match="a query key is a parameter name as the Okta API spells it"):
        rest._asked(profile, {"query": {"$filter": "x"}})


def test_the_next_page_is_asked_for_at_the_calls_own_address_with_what_the_link_holds(one):
    link = (f"https://management.azure.com/subscriptions/{PROD}/resourcegroups?api-version=2021-04-01&%24skiptoken=abc%3D%3D"
            "&$top=2")
    one.arm.answers[GROUPS] = [{"value": [{"name": "rg-1"}, {"name": "rg-2"}], "nextLink": link}, {"value": [{"name": "rg-3"}]}]
    out = one.got("read", {"service": "resources", "path": "resourceGroups", "query": {"$top": 2}})
    # The address is gone from the answer; what names the page after is first, as a query to pass.
    assert list(out) == ["next", "value"] and out["next"] == {"$skiptoken": "abc==", "$top": "2"}
    assert "nextLink" not in out and "management.azure.com" not in json.dumps(out)
    assert one.got("read", {"service": "resources", "path": "resourceGroups", "query": out["next"]}) == {"value": [{"name": "rg-3"}]}
    assert [(s.url, s.query) for s in one.arm.sent] == [
        (GROUPS, [("$top", "2"), ("api-version", "2021-04-01")]),
        (GROUPS, [("$skiptoken", "abc=="), ("$top", "2"), ("api-version", "2021-04-01")])]
    assert set(one.arm.hosts) == {"management.azure.com"}


@pytest.mark.parametrize("link", [
    f"https://evil.example.net/subscriptions/{PROD}/resourceGroups?$skiptoken=abc",
    f"https://management.azure.com.example.net/subscriptions/{PROD}/resourceGroups?$skiptoken=abc",
    f"http://management.azure.com/subscriptions/{PROD}/resourceGroups?$skiptoken=abc",
    f"https://management.azure.com/subscriptions/{DEV}/resourceGroups?$skiptoken=abc",
    f"https://management.azure.com/subscriptions/{PROD}/resourceGroups/rg/providers/Microsoft.KeyVault/vaults/v/secrets?$skiptoken=abc",
    f"https://management.azure.com/subscriptions/{PROD}/resourceGroups?$skiptoken=abc&$expand=userData",
])
def test_a_next_page_off_the_calls_own_address_is_not_followed_and_never_called(one, link):
    one.arm.answers[GROUPS] = {"value": [{"name": "rg-1"}], "nextLink": link}
    out = one.got("read", {"service": "resources", "path": "resourceGroups"})
    assert out == {"more": "Azure names a next page at another address than this call's, so it is not read; ask for a "
                           "smaller page with $top, or name a narrower path", "value": [{"name": "rg-1"}]}
    assert "next" not in out and link not in json.dumps(out)
    assert len(one.arm.sent) == 1 and set(one.arm.hosts) == {"management.azure.com"}


# ---- what Azure answers --------------------------------------------------------------

def test_a_token_azure_says_has_ended_is_asked_for_once_more_and_a_refusal_says_whose_move_it_is(one):
    one.arm.answers[VMS] = [said_no(401, "ExpiredAuthenticationToken", "The access token has expired"), {"value": []}]
    ask = {"service": "compute", "path": "providers/Microsoft.Compute/virtualMachines"}
    assert one.got("read", ask) == {"value": []}
    assert [s.token for s in one.arm.sent] == ["Bearer eyJ0.leased-1", "Bearer eyJ0.leased-2"]
    one.arm.answers[VMS] = said_no(403, "AuthorizationFailed", (
        f"The client '{CLIENT}' with object id 'x' does not have authorization to perform action "
        f"'Microsoft.Compute/virtualMachines/read' over scope '/subscriptions/{PROD}' or the scope is invalid."))
    assert one.said("read", ask) == (
        "azure.read: Azure refused compute providers/Microsoft.Compute/virtualMachines on azure-prod: the app "
        "registration the room uses there lacks Microsoft.Compute/virtualMachines/read. Either Reader is not assigned to "
        f"it on subscription {PROD} or on a management group above it, or it does not carry that. Someone who manages "
        "the subscription can tell; tell your owner")
    one.arm.answers[VMS] = said_no(403, "RequestDisallowedByPolicy", "eyJ0.leased-3 was disallowed")
    said = one.said("read", ask)
    assert said.startswith("azure.read: Azure refused compute providers/Microsoft.Compute/virtualMachines on azure-prod "
                           "(RequestDisallowedByPolicy) and did not name what is missing") and "leased" not in said
    for status, error, says in (
            (404, "ResourceNotFound", ("azure.read: compute providers/Microsoft.Compute/virtualMachines was not found on "
                                      "azure-prod: the resource is not there, or the path is wrong")),
            (429, "TooManyRequests", "azure.read: Azure's rate limit was reached; wait before asking again"),
            (400, "InvalidApiVersionParameter", ("Azure could not read compute providers/Microsoft.Compute/virtualMachines: "
                                                "the api-version is not supported")),
            (302, "", ("azure.read: Azure answered compute providers/Microsoft.Compute/virtualMachines with a redirect, "
                      "which is not followed"))):
        one.arm.answers[VMS] = said_no(status, error, "the api-version is not supported")
        assert one.said("read", ask) == says


def test_a_lease_for_another_subscription_or_a_row_with_no_subscription_id_is_not_used(monkeypatch):
    class Elsewhere(tools_azure.Lease):
        def take(self, fresh=False):
            self.key = DEV
            super().take(fresh)

    r = holding(monkeypatch, ["azure_compute_read"])
    monkeypatch.setattr(tools_azure, "Lease", Elsewhere)
    ask = {"service": "compute", "path": "providers/Microsoft.Compute/virtualMachines"}
    assert r.said("read", ask) == "azure.read: the lease on azure-prod is for another subscription than the room's row names"
    assert r.arm.sent == []


# ---- query: Resource Graph ------------------------------------------------------------

HELD = ("resources", "resourcecontainers", "policyresources")


@pytest.mark.parametrize("query,sent,used", [
    ("resources | where type =~ 'microsoft.compute/virtualmachines' | project name, location",
     f"resources{GRAPH_WITHOUT} | where type =~ 'microsoft.compute/virtualmachines' | project name, location", ["resources"]),
    ("Resources\n| summarize count() by type\n| order by count_ desc",
     f"Resources{GRAPH_WITHOUT}\n| summarize count() by type\n| order by count_ desc", ["resources"]),
    ("resourcecontainers | where type == 'microsoft.resources/subscriptions' | project name, properties.managementGroupAncestorsChain",
     "resourcecontainers | where type == 'microsoft.resources/subscriptions' | project name, properties.managementGroupAncestorsChain",
     ["resourcecontainers"]),
    ("resources | join kind=inner (resourcecontainers | project subscriptionId, sub=name) on subscriptionId | project name, sub",
     (f"resources{GRAPH_WITHOUT} | join kind=inner (resourcecontainers | project subscriptionId, sub=name) on subscriptionId "
     "| project name, sub"), ["resources", "resourcecontainers"]),
    ("resourcecontainers | union resources, (policyresources | take 1) | project name, tags[0], properties.x[1]",
     f"resourcecontainers | union (resources{GRAPH_WITHOUT}), (policyresources | take 1) | project name, tags[0], properties.x[1]",
     ["resourcecontainers", "resources", "policyresources"]),
    ("resourcecontainers | where id in ((resources | project id)) | count",
     f"resourcecontainers | where id in ((resources{GRAPH_WITHOUT} | project id)) | count", ["resourcecontainers", "resources"]),
    ("resources | where name contains 'let; // table(' | count", f"resources{GRAPH_WITHOUT} | where name contains 'let; // table(' | count",
     ["resources"]),
    ("policyresources", "policyresources", ["policyresources"]),
])
def test_a_query_starts_with_a_table_held_and_resources_is_read_without_the_types_that_hold_values(query, sent, used):
    assert tools_azure.checked(query, HELD, "azure-prod") == (sent, used)
    assert GRAPH_WITHOUT.startswith(" | where type !in~ ('microsoft.containerinstance/containergroups', 'microsoft.app/containerapps'")


@pytest.mark.parametrize("query,says", [
    ("resources | count; resourcecontainers | count", "the query is more than one statement (;)"),
    ("let x = 1; resources | count", "the query is more than one statement (;)"),
    ("let x = resources\n| count", "the query defines a name (let)"),
    ("resources | count // securityresources", "the query holds a comment (//)"),
    ("resources | project properties['adminPassword']", "the query names a key in brackets"),
    ("resources | project properties[strcat('admin', 'Password')]", "the query names a key in brackets"),
    ("resources | project p = ['properties']", "the query names a key in brackets"),
    ("table('resourcechanges') | count", "the query names a table by a function"),
    ("resources | union cluster('x').database('y').T", "the query names a table by a function"),
    ("resources | join (database('y').T) on id", "the query names a table by a function"),
    ("resources | evaluate bag_unpack(properties)", "the query runs a plugin (evaluate)"),
    ("resources | project properties.osProfile.adminPassword", "the query names password, a key whose value is never shown"),
    ("resources | project v = properties.containers[0].properties.environmentVariables", "the query names environmentvariables, a key whose value is never shown"),
    ("resources | project e = properties.template.containers[0].env", "the query names env, a key whose value is never shown"),
    ("resources | extend s = extractjson('$.osProfile.customData', tostring(properties))", "the query names customdata, a key whose value is never shown"),
    ("resources | where name == 'clientSecret'", "the query names secret, a key whose value is never shown"),
    ("securityresources | count", "no permission in the room opens the Resource Graph table securityresources"),
    ("resourcechanges | take 5", "no permission in the room opens the Resource Graph table resourcechanges"),
    ("resources | join (resourcechanges | project id) on id", "no permission in the room opens the Resource Graph table resourcechanges"),
    ("resources | union resourcechanges", "no permission in the room opens the Resource Graph table resourcechanges"),
    ("resources | union kind=outer withsource=t resourcecontainers, deploymentresources", "the Resource Graph table deploymentresources"),
    ("resources | union res*", "query names the table of a union plainly, with no pattern"),
    ("resources | where id in (resourcechanges) | count", "the query names the table resourcechanges where it is not read as one"),
    ("resources | extend n = toscalar(resourcechanges | count)", "no permission in the room opens the Resource Graph table resourcechanges"),
    ("mytable | count", "the query reads something that is not a Resource Graph table you hold"),
    ("resources | join (mytable | project id) on id", "the query reads something that is not a Resource Graph table you hold"),
    ("| count", "query starts with the table it reads"),
    ("print 1", "query starts with the table it reads"),
    ("resources | where name == @'x'", "query writes text in single or double quotes"),
    ("resources | where name == `x`", "query writes text in single or double quotes"),
    ("resources | where name == 'x", "query opens a quote and does not close it"),
    ("resources | where name == 'x\ny'", "query has text in quotes that runs over the end of a line"),
    ("resources | join (resourcecontainers | project id on id", "query opens a parenthesis and does not close it"),
])
def test_a_query_that_reaches_past_what_is_held_is_refused_in_a_sentence_that_repeats_none_of_it(query, says):
    with pytest.raises((Refused, Invalid)) as exc:
        tools_azure.checked(query, HELD, "azure-prod")
    assert says in str(exc.value)
    for word in ("mytable", "strcat", "bag_unpack", "extractjson"):
        assert word not in str(exc.value)


def test_a_query_is_one_post_to_resource_graph_held_to_the_subscription_and_capped(every):
    rows = [{"name": f"vm-{n}", "properties": {"osProfile": {"adminUsername": "ops", "adminPassword": SECRET}},
             "whole": json.dumps({"template": {"containers": [{"env": [{"name": "A", "value": SECRET}]}]}})} for n in range(3)]
    every.arm.answers[GRAPH_URL] = {"totalRecords": 7, "count": 3, "data": rows, "resultTruncated": "false", "$skipToken": "tok-2"}
    text = "resources | where type =~ 'microsoft.compute/virtualmachines' | project name, properties"
    out = every.got("query", {"query": text, "limit": 2})
    assert every.arm.sent == [Sent("POST", GRAPH_URL, [("api-version", "2022-10-01")], "Bearer eyJ0.leased-1", {
        "subscriptions": [PROD],
        "query": f"resources{GRAPH_WITHOUT} | where type =~ 'microsoft.compute/virtualmachines' | project name, properties",
        "options": {"$top": 2, "resultFormat": "objectArray"}})]
    assert (out["subscription"], out["tables"], out["count"], out["total"], out["page_token"]) == (PROD, ["resources"], 2, 7, "tok-2")
    assert SECRET not in json.dumps(out)
    assert out["rows"][0]["properties"]["osProfile"] == {"adminUsername": "ops", "adminPassword": rest.REDACTED}
    assert json.loads(out["rows"][0]["whole"]) == {"template": {"containers": [{"env": [{"name": "A", "value": rest.REDACTED}]}]}}
    # The page after is asked for in the body, and the cap holds whatever is asked.
    every.got("query", {"query": text, "limit": 100000, "page_token": "tok-2"})
    assert every.arm.sent[-1].body["options"] == {"$top": 500, "resultFormat": "objectArray", "$skipToken": "tok-2"}
    assert tools_azure.GRAPH_CAP == 500
    lines = every.events("tool.called")
    assert [e["operation"] for e in lines] == ["graph:resources", "graph:resources"]


def test_a_query_reads_only_the_tables_the_agents_permissions_read(monkeypatch):
    r = holding(monkeypatch, ["azure_area_account_read"])
    assert r.got("query", {"query": "resourcecontainers | project name, type"})["tables"] == ["resourcecontainers"]
    assert r.said("query", {"query": "resources | count"}) == (
        f"the Resource Graph table resources is opened by Security or Full read access, and you hold none of them on azure-prod; {ASK}")
    assert r.said("query", {"query": "resourcecontainers | join (policyresources | project id) on id"}) == (
        f"the Resource Graph table policyresources is opened by Security or Full read access, and you hold none of them on azure-prod; {ASK}")
    assert r.said("query", {"query": "resources | project properties.adminPassword"}).startswith("the query names password")
    assert r.said("query", {"query": "x" * 4001}).startswith("query is a Resource Graph query of at most 4000 characters")
    assert len(r.arm.sent) == 1 and r.arm.sent[0].body["query"] == "resourcecontainers | project name, type"
    refused = [e["reason"] for e in r.events("tool.refused")]
    assert len(refused) == 3 and not any("adminPassword" in reason for reason in refused)


# ---- metrics and the activity log ------------------------------------------------------

def test_metrics_are_read_inside_a_window_at_a_step_azure_takes(every):
    url = f"{ARM}/{VM}/providers/Microsoft.Insights/metrics"
    every.arm.answers[url] = {"interval": "PT1M", "value": [{
        "name": {"value": "Percentage CPU", "localizedValue": "Percentage CPU"}, "unit": "Percent", "errorCode": "Success",
        "timeseries": [{"metadatavalues": [], "data": [{"timeStamp": "2026-12-22T11:00:00Z", "average": 12.5},
                                                      {"timeStamp": "2026-12-22T11:01:00Z", "average": 14.0}]}]}]}
    out = every.got("metrics", {"resource": f"/subscriptions/{PROD}/{VM}", "metrics": "Percentage CPU"})
    assert every.arm.sent == [Sent("GET", url, [
        ("api-version", "2023-10-01"), ("metricnames", "Percentage CPU"), ("timespan", "2026-12-22T11:00:00Z/2026-12-22T12:00:00Z"),
        ("interval", "PT1M"), ("aggregation", "Average")], "Bearer eyJ0.leased-1")]
    assert out == {"subscription": PROD, "resource": VM, "from": "2026-12-22T11:00:00Z", "to": "2026-12-22T12:00:00Z",
                   "minutes": 60, "step": "PT1M", "aggregation": "Average", "count": 1,
                   "series": [{"metric": "Percentage CPU", "unit": "Percent", "dimensions": {},
                               "points": [{"time": "2026-12-22T11:00:00Z", "value": 12.5},
                                          {"time": "2026-12-22T11:01:00Z", "value": 14.0}]}]}
    # A day is read at a step that keeps a series within the point cap.
    every.got("metrics", {"resource": VM, "metrics": "Percentage CPU,Network In Total", "minutes": 1440, "aggregation": "maximum"})
    assert dict(every.arm.sent[-1].query) | {} == {
        "api-version": "2023-10-01", "metricnames": "Percentage CPU,Network In Total",
        "timespan": "2026-12-21T12:00:00Z/2026-12-22T12:00:00Z", "interval": "PT15M", "aggregation": "Maximum"}
    for ask, says in (({"resource": VM}, "metrics names at most 10 metrics of the resource"),
                      ({"resource": VM, "metrics": "a'b"}, "metrics names at most 10 metrics"),
                      ({"metrics": "Percentage CPU"}, "resource is the resource's id, or its path under the subscription"),
                      ({"resource": "resourceGroups/rg", "metrics": "x"}, "resource is one resource in a resource group"),
                      ({"resource": f"/subscriptions/{DEV}/{VM}", "metrics": "x"}, "resource is one resource in a resource group"),
                      ({"resource": VM, "metrics": "x", "aggregation": "p99"}, "aggregation must be one of"),
                      ({"resource": VM, "metrics": "x", "from": "2026-01-01T00:00:00Z"}, "a window starts at most 93 days back")):
        assert every.said("metrics", ask).startswith(says), ask
    assert len(every.arm.sent) == 2


def test_the_activity_log_is_read_inside_a_window_and_what_a_request_held_is_never_shown(every):
    event = {"eventTimestamp": "2026-12-22T11:30:00Z", "operationName": {"value": "Microsoft.Compute/virtualMachines/write"},
             "status": {"value": "Succeeded"}, "subStatus": {"value": "Created"}, "level": "Informational",
             "category": {"value": "Administrative"}, "resourceId": f"/subscriptions/{PROD}/{VM}", "resourceGroupName": "my-group",
             "resourceProviderName": {"value": "Microsoft.Compute"}, "correlationId": "c-1", "description": "x" * 900,
             "authorization": {"action": "Microsoft.Compute/virtualMachines/write", "scope": f"/subscriptions/{PROD}/{VM}"},
             "claims": {"http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn": "ada@example.com", "ipaddr": "203.0.113.9"},
             "properties": {"requestbody": json.dumps({"properties": {"osProfile": {"adminPassword": SECRET}}}),
                            "responseBody": SECRET, "statusMessage": SECRET},
             "httpRequest": {"clientIpAddress": "203.0.113.9"}}
    link = f"{EVENTS}?api-version=2015-04-01&$filter=x&$skiptoken=page-2"
    every.arm.answers[EVENTS] = {"value": [event, {**event, "caller": "bob@example.com"}], "nextLink": link}
    out = every.got("activity", {"resource_group": "my-group"})
    within = ("eventTimestamp ge '2026-12-22T11:00:00Z' and eventTimestamp le '2026-12-22T12:00:00Z' and "
              "resourceGroupName eq 'my-group'")
    assert every.arm.sent == [Sent("GET", EVENTS, [("api-version", "2015-04-01"), ("$select", SELECT), ("$filter", within)],
                                   "Bearer eyJ0.leased-1")]
    assert list(out) == ["page_token", "subscription", "from", "to", "minutes", "events", "count"]
    assert (out["page_token"], out["count"], out["minutes"]) == ("page-2", 2, 60)
    assert out["events"][0] == {
        "time": "2026-12-22T11:30:00Z", "operation": "Microsoft.Compute/virtualMachines/write", "status": "Succeeded",
        "sub_status": "Created", "level": "Informational", "category": "Administrative", "caller": "ada@example.com",
        "resource": f"/subscriptions/{PROD}/{VM}", "resource_group": "my-group", "provider": "Microsoft.Compute",
        "action": "Microsoft.Compute/virtualMachines/write", "correlation_id": "c-1", "description": "x" * 400}
    assert out["events"][1]["caller"] == "bob@example.com"
    said = json.dumps(out)
    assert SECRET not in said and "requestbody" not in said.lower() and "203.0.113.9" not in said and "properties" not in said
    # The page after, and one resource: the filter is the tool's own, with one plain name after the times.
    every.got("activity", {"resource": VM, "page_token": "page-2", "minutes": 30})
    assert every.arm.sent[-1].query == [
        ("api-version", "2015-04-01"), ("$select", SELECT),
        ("$filter", ("eventTimestamp ge '2026-12-22T11:30:00Z' and eventTimestamp le '2026-12-22T12:00:00Z' and "
                    f"resourceUri eq '/subscriptions/{PROD}/{VM}'")), ("$skiptoken", "page-2")]
    # A page with more events than were asked for names no page after; a next page elsewhere names none either.
    out = every.got("activity", {"limit": 1})
    assert out["count"] == 1 and out["cut"] == 1 and "page_token" not in out
    every.arm.answers[EVENTS] = {"value": [event], "nextLink": "https://evil.example.net/values?$skiptoken=page-2"}
    assert "page_token" not in every.got("activity")
    for ask, says in (({"resource_group": "my-group' or '1' eq '1"}, "resource_group is a resource group's name"),
                      ({"resource_group": "rg", "resource": VM}, "name a resource or a resource_group, not both"),
                      ({"resource": "resourceGroups/rg' or '1' eq '1/providers/Microsoft.Compute/virtualMachines/x"},
                       "path is letters, digits and . _ - : @ / and nothing else"),
                      ({"minutes": 60, "from": "2026-06-01T00:00:00Z"}, "a window starts at most 90 days back"),
                      ({"from": "2026-12-20T00:00:00Z", "to": "2026-12-22T00:00:00Z"}, "a window is at most a day wide")):
        assert every.said("activity", ask).startswith(says), ask
    assert len(every.arm.sent) == 4


# ---- the organization shape -----------------------------------------------------------

def test_a_subscription_under_a_management_group_is_read_as_its_organizations_app_registration(monkeypatch):
    r = room(monkeypatch)
    out = r.c.put("/integrations/azure-org", json={"vendor": "azure", "ceiling": [ALL],
                                                   "spec": {**APP, "parent_resource": "contoso-platform", "name": "Contoso"}},
                  headers=ADMIN).json()
    assert out["kind"] == "org"
    r.connect("azure-prod", PROD, [ALL], parent="azure-org", app=None)
    r.grant("ledger", "azure-prod", [ALL])
    assert r.got("read", {"service": "resources", "path": "resourceGroups"}) == {"value": []}
    assert [(s.url, s.token) for s in r.arm.sent] == [(GROUPS, "Bearer eyJ0.leased-1")]
    assert r.entra.forms[0]["client_id"] == CLIENT and r.leases() == [("ledger", "azure-prod", "tools", [ALL])]
    # The management group itself is not a subscription, by its name or its id.
    assert r.got("subscriptions")["subscription"] == PROD
    assert r.said("read", {"service": "resources", "path": "resourceGroups", "subscription": "azure-org"}).startswith(
        "ledger holds nothing on Azure subscription azure-org")
    # A subscription row with nowhere to sign in mints nothing, in a sentence.
    r.connect("azure-dev", DEV, [ALL], app=None)
    r.grant("ledger", "azure-dev", [ALL])
    said = r.said("read", {"service": "resources", "path": "resourceGroups", "subscription": DEV})
    assert "names no app registration to sign in as" in said and len(r.arm.sent) == 1


# ---- the token ------------------------------------------------------------------------

def test_a_token_is_in_no_answer_no_log_line_no_event_and_no_ledger_row(monkeypatch, caplog):
    caplog.set_level("DEBUG")
    r = holding(monkeypatch)
    r.arm.answers[VMS] = [{"value": [{"name": "web-1"}]},
                          said_no(403, "AuthorizationFailed", "token eyJ0.leased-1 does not have authorization"),
                          said_no(500, "InternalServerError", "eyJ0.leased-1 broke")]
    r.arm.answers[GRAPH_URL] = {"data": [{"name": "web-1"}], "totalRecords": 1}
    said = []
    ask = {"service": "compute", "path": "providers/Microsoft.Compute/virtualMachines"}
    for tool, arguments in (("subscriptions", {}), ("read", ask), ("read", ask), ("read", ask),
                            ("query", {"query": "resources | project name"}), ("metrics", {"resource": VM, "metrics": "Percentage CPU"}),
                            ("activity", {}), ("read", {"service": "compute", "path": f"{VM}/runCommands/x"})):
        said.append(json.dumps(r.call(tool, arguments)))
    assert r.entra.minted >= 1 and len(r.arm.sent) == 6
    # The lease itself is handed to nobody: asked for by the agent's own token, it is refused.
    lease = r.c.post("/leases", json={"integration": "azure-prod"}, headers=LEDGER)
    assert lease.status_code == 409 and "nothing is leased for it" in lease.json()["detail"]
    everything = "\n".join([*said, lease.text, r.written_down(), caplog.text])
    for secret in ("eyJ0.leased", ASSERTION, "client_assertion"):
        assert secret not in everything, secret
    assert [e["outcome"] for e in r.events("tool.called")] == ["ok", "ok", "denied", "failed", "ok", "ok", "ok", "refused"]
