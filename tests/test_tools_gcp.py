"""bab's own tools: Google Cloud on the MCP wire.

A room with Google Cloud projects, a real `GcpMinter` over a stand-in for the metadata
server, and a stand-in for Google's APIs behind httpx. The tests read what reached Google
(method, address, query, body, whose token), what the agent was answered, and what the
ledger wrote.
"""

import dataclasses
import datetime
import json

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from bab import catalogue
from bab.service import config, tools, tools_gcp
from bab.service.app import Settings, create_app
from bab.service.identity import ConsoleAuth, StaticVerifier
from bab.service.ledger import Base, Ledger
from bab.service.minters import GcpMinter
from bab.service.tools_gcp import TOOLSET
from bab.store import Tuple
from tests.conftest import FakeStore

T0 = datetime.datetime(2026, 10, 27, 12, 0, tzinfo=datetime.UTC)
ADMIN = {"X-Bab-Console-Token": "console-secret", "X-Bab-Actor": "kyle@example.com"}
OWNER = {"X-Bab-Console-Token": "console-secret", "X-Bab-Actor": "owner@example.com"}
LEDGER = {"Authorization": "Bearer ledger-token"}
WATSON = {"Authorization": "Bearer watson-token"}
PROD, DEV = "my-project-1234", "my-project-5678"
COMPUTE = f"https://compute.googleapis.com/compute/v1/projects/{PROD}"
ZONES = f"{COMPUTE}/zones"
ENTRIES = "https://logging.googleapis.com/v2/entries:list"
SERIES = f"https://monitoring.googleapis.com/v3/projects/{PROD}/timeSeries"
POLICY = f"https://cloudresourcemanager.googleapis.com/v3/projects/{PROD}:getIamPolicy"
ASK = "its owner can ask for it"


class ClosingStore(FakeStore):
    """Counts checks, and can stop saying yes for a permission the ledger still lists."""

    def __init__(self, tuples=()):
        super().__init__(tuples)
        self.checks = 0
        self.closed: set[str] = set()

    def check(self, user, relation, object, context=None):
        self.checks += 1
        return relation not in self.closed and super().check(user, relation, object, context)


class Metadata:
    """The metadata server as the GcpMinter's `http`: a new token for bab's identity each time."""

    def __init__(self):
        self.minted = 0

    def __call__(self, method, url, headers, body):
        assert url.startswith("http://metadata.google.internal/") and url.endswith("/token"), url
        self.minted += 1
        return 200, {"access_token": f"ya29.leased-{self.minted}", "expires_in": 3600, "token_type": "Bearer"}


@dataclasses.dataclass
class Sent:
    method: str
    url: str
    query: list
    token: str
    body: dict | None = None


class Google:
    """Stands in for every Google API behind httpx: records each request, answers from a
    script keyed by address (a list is answered one item a call, a function is called)."""

    def __init__(self):
        self.sent: list[Sent] = []
        self.answers: dict = {}

    def __call__(self, request: httpx.Request) -> httpx.Response:
        url = str(request.url.copy_with(query=None))
        self.sent.append(Sent(request.method, url, list(request.url.params.multi_items()),
                              request.headers.get("authorization", ""),
                              json.loads(request.content) if request.content else None))
        answer = self.answers.get(url, {})
        if isinstance(answer, list):
            answer = answer.pop(0) if len(answer) > 1 else answer[0]
        if callable(answer):
            answer = answer()
        return answer if isinstance(answer, httpx.Response) else httpx.Response(200, json=answer)


def said_no(status: int, error: dict | None = None):
    return lambda: httpx.Response(status, json={"error": {"code": status, **(error or {})}})


@dataclasses.dataclass
class Room:
    c: TestClient
    store: ClosingStore
    meta: Metadata
    google: Google
    ledger: Ledger
    clock: dict

    def rpc(self, method, params=None, *, headers=LEDGER, request_id=1):
        body = {"jsonrpc": "2.0", "id": request_id, "method": method, **({} if params is None else {"params": params})}
        return self.c.post("/tools/gcp", json=body, headers=headers)

    def call(self, tool, arguments=None, **kwargs):
        """One `tools/call`: whether it is an error, and what it said (JSON read when it is JSON)."""
        r = self.rpc("tools/call", {"name": tool, "arguments": arguments or {}}, **kwargs)
        assert r.status_code == 200, r.text
        result = r.json()["result"]
        text = result["content"][0]["text"]
        return result["isError"], text if result["isError"] else json.loads(text)

    def connect(self, name, project, ceiling):
        spec = {"project": project, "name": name.title()}
        r = self.c.put(f"/integrations/{name}", json={"vendor": "gcp", "spec": spec, "ceiling": ceiling}, headers=ADMIN)
        assert r.status_code == 200, r.text

    def grant(self, agent, integration, permissions):
        rid = self.c.post("/requests", json={"agent": agent, "integration": integration, "permissions": permissions},
                          headers=OWNER).json()["id"]
        out = self.c.post("/requests/decide", json={"ids": [rid], "verdict": "approve"}, headers=ADMIN).json()["results"][0]
        assert out["status"] == "approved" and set(out["outcome"].values()) == {"granted"}, out

    def leases(self):
        return [(r["agent"], r["integration"], r["via"], r["permissions"])
                for r in self.c.get("/leases", headers=ADMIN).json()["leases"]]

    def events(self, kind):
        return [e["detail"] for e in self.c.get(f"/events?kind={kind}", headers=ADMIN).json()["events"]]

    def refused(self, tool, said):
        """The one `tool.refused` event a refusal on gcp-prod writes."""
        return [{"agent": "ledger", "toolset": "gcp", "tool": tool, "integration": "gcp-prod", "reason": said}]

    def written_down(self) -> str:
        """Every ledger row and every listing a person can read, as one string."""
        with self.ledger.session() as s:
            rows = [repr(tuple(r)) for t in Base.metadata.sorted_tables for r in s.execute(select(t))]
        return "\n".join(rows + [self.c.get(p, headers=ADMIN).text for p in ("/integrations", "/events", "/leases", "/requests")])


def room(monkeypatch, *, cat=None, minter=GcpMinter) -> Room:
    clock = {"now": T0}
    store = ClosingStore({Tuple("user:kyle@example.com", "member", "team:admins"),
                          Tuple("team:sre", "team", "agent:ledger"), Tuple("team:sre", "team", "agent:watson")})
    meta, google, ledger = Metadata(), Google(), Ledger()
    monkeypatch.setattr(tools_gcp, "TRANSPORT", httpx.MockTransport(google))
    monkeypatch.setattr(tools_gcp, "_now", lambda: clock["now"])
    verifier = StaticVerifier({"ledger-token": "ledger", "watson-token": "watson"})
    app = create_app(store, cat or catalogue.load("catalogues/room.yaml"), ledger, verifier, ConsoleAuth("console-secret"),
                     {"gcp": minter(http=meta, now=lambda: clock["now"].timestamp())},
                     Settings(room="acme", admin_team="admins", security_team="security", now=lambda: clock["now"]),
                     proxy_verifier=verifier, toolsets=(TOOLSET,))
    return Room(TestClient(app), store, meta, google, ledger, clock)


def holding(monkeypatch, permissions, *, cat=None, minter=GcpMinter) -> Room:
    """A room where `ledger` holds `permissions` on one Google Cloud project."""
    r = room(monkeypatch, cat=cat, minter=minter)
    r.connect("gcp-prod", PROD, permissions)
    r.grant("ledger", "gcp-prod", permissions)
    return r


@pytest.fixture
def one(monkeypatch):
    return holding(monkeypatch, ["gcp_compute_read", "gcp_logging_read"])


def with_rest(name: str, rest) -> catalogue.Catalogue:
    """The room's catalogue with one Google Cloud permission's `extra.rest` written anew."""
    cat = catalogue.load("catalogues/room.yaml")
    return dataclasses.replace(cat, actions=tuple(
        dataclasses.replace(a, extra={**a.extra, "rest": rest}) if a.name == name else a for a in cat.actions))


@pytest.fixture
def wide(monkeypatch):
    """A catalogue that allows every path on compute: what is refused here is refused by
    the code, whatever the catalogue says."""
    rest = [{"service": "compute", "base": "https://compute.googleapis.com/compute/v1/projects/{project}",
             "allow": ["**"], "deny": ["**/serialPort"]}]
    return holding(monkeypatch, ["gcp_compute_read"], cat=with_rest("gcp_compute_read", rest))


# ---- the wire ----------------------------------------------------------------------

def test_the_wire_lists_the_five_tools_and_the_card_says_any_permission_opens_them(one):
    out = one.rpc("initialize", {"protocolVersion": "2025-06-18"}).json()["result"]
    assert out["serverInfo"]["name"] == "bab-gcp" and out["capabilities"] == {"tools": {}}
    listed = one.rpc("tools/list").json()["result"]["tools"]
    assert [t["name"] for t in listed] == ["projects", "read", "change", "logs", "metrics"]
    assert listed == [{"name": t.name, "description": t.description, "inputSchema": t.input_schema} for t in TOOLSET.tools]
    cards = one.c.get("/tools/cards", headers=OWNER).json()["cards"]
    assert [(c["name"], c["path"]) for c in cards] == [("gcp", "/tools/gcp")]
    card = cards[0]["card"]
    assert {k: v for k, v in card.items() if k != "tools"} == {
        "handler": "gcp", "description": TOOLSET.description, "required_scope": "gcp:read", "labels": {"vendor": "gcp"}}
    # Which change a call may make is decided on each call, as which read is; the one tool that changes
    # anything asks a gateway for a scope of its own.
    assert [(t["name"], t["permissions"], t["risk"], t.get("required_scope")) for t in card["tools"]] == [
        ("projects", ["*"], "low", None), ("read", ["*"], "low", None), ("change", ["*"], "write", "gcp:write"),
        ("logs", ["*"], "low", None), ("metrics", ["*"], "low", None)]
    assert one.rpc("tools/list", headers={}).status_code == 401


# ---- the catalogue says what a permission opens --------------------------------------

def test_every_google_cloud_read_permission_in_the_catalogue_says_what_it_opens():
    cat = catalogue.load("catalogues/room.yaml")
    assert tools.load(("gcp",), cat) == (TOOLSET,)
    found = tools_gcp.rules(cat)
    # Vertex AI is model access, not a read, and what runs in a cluster is read by the k8s toolset:
    # each opens nothing here, and says so by having no `rest`.
    # A level has none either: it opens what the permissions it covers open.
    # A custom change has no rule of its own either: what it opens is what a request names.
    assert [a.name for a in cat.for_vendor("gcp") if a.name not in found and not a.level] == [
        "gcp_gke_workloads_read", "gcp_vertex_ai_user", "gcp_custom_change"]
    assert all(rest.examples for rests in found.values() for rest in rests if not rest.writes)
    assert [name for name, rests in found.items() if any(rest.writes for rest in rests)] == ["gcp_dns_records_change"]
    assert [name for name, rests in found.items() for rest in rests if rest.tools] == ["gcp_logging_read", "gcp_monitoring_read"]
    # The series and the entries are read inside a window, so no path opens them.
    for name, service, path in (("gcp_monitoring_read", "monitoring", "timeSeries"),
                                ("gcp_logging_read", "logging", "entries:list")):
        assert tools_gcp.opened(found, [name], service, path, PROD) is None


BASE = "https://compute.googleapis.com/compute/v1/projects/{project}"


@pytest.mark.parametrize("rest,says", [
    ({"service": "compute", "base": BASE, "allow": ["zones"]}, "must be a list, one entry for each API the permission opens"),
    ([{"service": "compute", "allow": ["zones"]}], "base must be https on a host ending .googleapis.com"),
    ([{"service": "compute", "base": "http://compute.googleapis.com/v1/{project}", "allow": ["zones"]}], "base must be https"),
    ([{"service": "compute", "base": "https://compute.googleapis.com.example.net/v1/{project}", "allow": ["zones"]}], "base must be https"),
    ([{"service": "compute", "base": "https://user@compute.googleapis.com/v1/{project}", "allow": ["zones"]}], "base must be https"),
    ([{"service": "compute", "base": "https://compute.googleapis.com/v1/{project}?alt=media", "allow": ["zones"]}], "base must be https"),
    ([{"service": "Compute Engine", "base": BASE, "allow": ["zones"]}], "service must be a short lower-case name"),
    ([{"service": "compute", "base": BASE, "allow": "zones"}], "allow must be a list of text"),
    ([{"service": "compute", "base": BASE, "allow": ["zones/../x"]}], "allow 'zones/../x' is not a path glob"),
    ([{"service": "compute", "base": BASE, "allow": ["secrets/*/versions/*:access"]}], "names a call that is never sent"),
    ([{"service": "compute", "base": BASE, "allow": ["**:getIamPolicy"]}], "write it as a post rule"),
    ([{"service": "compute", "base": BASE, "post": [{"path": "zones/*:setLabels", "body": {}}]}], "is not a read Google spells as a POST"),
    ([{"service": "compute", "base": BASE, "allow": ["zones"], "method": "DELETE"}], "has a key this toolset does not read: method"),
    ([{"service": "compute", "base": BASE, "allow": ["zones"], "tools": ["shell"]}], "tools must name tools of this toolset"),
    ([{"service": "compute", "base": BASE, "allow": ["zones"], "query": {"key": "k"}}], "query must be a mapping"),
    ([{"service": "compute", "base": BASE}], "opens nothing"),
    ([{"service": "storage", "base": "https://storage.googleapis.com/storage/v1", "allow": ["b", "b/*"]}],
     "does not hold a call to the project it is for"),
    ([{"service": "compute", "base": BASE, "allow": ["zones"], "examples": [{"path": "regions"}]}],
     "example 'regions' is not a path its own entry opens"),
])
def test_a_bad_entry_in_the_catalogue_stops_the_start_with_one_line(monkeypatch, rest, says):
    cat = with_rest("gcp_compute_read", rest)
    with pytest.raises(tools.ToolsetError) as exc:
        tools.load(("gcp",), cat)
    said = str(exc.value)
    assert said.startswith("BAB_TOOLS names gcp, and the catalogue cannot serve it: gcp_compute_read extra.rest")
    assert says in said and "\n" not in said
    # `bab serve` reads BAB_TOOLS with the catalogue it was started on, and stops with that line.
    monkeypatch.setenv("BAB_TOOLS", "gcp")
    with pytest.raises(SystemExit) as stopped:
        config.own_toolsets(cat)
    assert str(stopped.value) == said
    assert config.own_toolsets(catalogue.load("catalogues/room.yaml")) == (TOOLSET,)


def test_a_catalogue_that_says_nothing_for_google_cloud_does_not_start_the_toolset():
    cat = catalogue.load("catalogues/room.yaml")
    bare = dataclasses.replace(cat, actions=tuple(
        dataclasses.replace(a, extra={k: v for k, v in a.extra.items() if k != "rest"}) for a in cat.actions))
    with pytest.raises(tools.ToolsetError, match="no Google Cloud permission in the catalogue says what it opens"):
        tools.load(("gcp",), bare)


# ---- projects ----------------------------------------------------------------------

def test_projects_reads_the_ledger_and_the_catalogue_and_calls_nothing(one):
    failed, out = one.call("projects")
    assert failed is False, out
    assert (out["project"], out["integration"], out["name"]) == (PROD, "gcp-prod", "Gcp-Prod")
    assert [p["permission"] for p in out["permissions"]] == ["gcp_compute_read", "gcp_logging_read"]
    compute, logging = out["permissions"][0]["opens"][0], out["permissions"][1]["opens"][0]
    assert compute["service"] == "compute" and "aggregated/*" in compute["paths"]
    assert compute["examples"][0]["path"] == "aggregated/instances" and "fields" in compute["examples"][0]["query"]
    assert logging["service"] == "logging" and logging["tools"] == ["gcp.logs"]
    # Several: the list to pick from, then one by its project id or by the room's name for it.
    one.connect("gcp-dev", DEV, ["gcp_iam_read", "gcp_vertex_ai_user"])
    one.grant("ledger", "gcp-dev", ["gcp_iam_read", "gcp_vertex_ai_user"])
    failed, out = one.call("projects")
    assert [(p["project"], p["integration"], p["permissions"], p["services"]) for p in out["projects"]] == [
        (DEV, "gcp-dev", ["gcp_iam_read", "gcp_vertex_ai_user"], ["cloudresourcemanager", "iam"]),
        (PROD, "gcp-prod", ["gcp_compute_read", "gcp_logging_read"], ["compute", "logging"])]
    failed, dev = one.call("projects", {"project": DEV})
    assert failed is False and one.call("projects", {"project": "gcp-dev"}) == (False, dev)
    # The project of the call is written into what it opens, and a permission with no tool here opens nothing.
    assert dev["permissions"][0]["opens"][1]["fixed_calls"] == [f"projects/{DEV}:getIamPolicy"]
    assert dev["permissions"][0]["opens"][1]["examples"][0]["path"] == f"projects/{DEV}:getIamPolicy"
    assert dev["permissions"][1] == {"permission": "gcp_vertex_ai_user", "opens": []}
    assert one.call("projects", headers=WATSON) == (False, {"projects": [], "note": f"watson holds no Google Cloud project; {ASK}"})
    assert one.meta.minted == 0 and one.google.sent == [] and one.leases() == []


# ---- read: the lease and the call --------------------------------------------------

def test_a_read_takes_the_agents_own_lease_in_process_and_calls_google_with_it(one, caplog):
    caplog.set_level("INFO")
    answer = {"items": {"zones/us-central1-a": {"instances": [{"name": "web-1", "status": "RUNNING"}]}}, "nextPageToken": "page-2"}
    one.google.answers[f"{COMPUTE}/aggregated/instances"] = answer
    ask = {"service": "compute", "path": "aggregated/instances",
           "query": {"fields": "items/*/instances(name,status),nextPageToken", "maxResults": 5, "pageToken": "page-1"}}
    assert one.call("read", ask) == (False, answer)
    assert one.google.sent == [Sent("GET", f"{COMPUTE}/aggregated/instances", [
        ("fields", "items/*/instances(name,status),nextPageToken"), ("maxResults", "5"), ("pageToken", "page-1")],
        "Bearer ya29.leased-1")]
    # The lease is the one any caller gets: one token, one ledger row, everything the agent holds there.
    assert one.leases() == [("ledger", "gcp-prod", "tools", ["gcp_compute_read", "gcp_logging_read"])]
    # A second call right after uses the lease in hand: no store check, no new token, no new row.
    checks = one.store.checks
    assert one.call("read", {**ask, "project": PROD})[0] is False
    assert one.store.checks == checks and one.meta.minted == 1 and len(one.leases()) == 1
    # Another agent's call is on its own lease.
    one.grant("watson", "gcp-prod", ["gcp_compute_read"])
    assert one.call("read", {**ask, "project": "gcp-prod"}, headers=WATSON)[0] is False
    assert [s.token for s in one.google.sent] == ["Bearer ya29.leased-1", "Bearer ya29.leased-1", "Bearer ya29.leased-2"]
    # One log line a call: who, what, where, how it ended. Never what was asked or answered,
    # and httpx's own line for the request, which has the whole address, is not written.
    lines = [r.getMessage() for r in caplog.records if r.name == "bab.service.tools"]
    assert len(lines) == 3 and lines[0].startswith("tool gcp.read by ledger on gcp-prod (compute:GET aggregated/*): ok in ")
    assert not [r for r in caplog.records if "googleapis" in r.getMessage()]
    for argument in ("aggregated/instances", "maxResults", "page-1", "web-1"):
        assert argument not in caplog.text


def test_the_project_is_one_the_agent_holds_or_nothing_is_leased(one):
    ask = {"service": "compute", "path": "zones"}
    assert one.call("read", ask, headers=WATSON) == (True, f"watson holds no Google Cloud project; {ASK}")
    one.connect("gcp-dev", DEV, ["gcp_compute_read"])
    one.grant("ledger", "gcp-dev", ["gcp_compute_read"])
    assert one.call("read", ask) == (
        True, f"ledger holds more than one Google Cloud project, so name one as project: gcp-dev ({DEV}), gcp-prod ({PROD})")
    # A project the agent holds nothing on is a sentence, whether or not the room has it.
    one.connect("gcp-other", "my-project-9999", ["gcp_compute_read"])
    for stranger in ("gcp-other", "my-project-9999", "nowhere-at-all"):
        failed, said = one.call("read", {**ask, "project": stranger})
        assert failed and said.startswith(f"ledger holds nothing on Google Cloud project {stranger}; {ASK}. It holds: gcp-dev")
    assert one.meta.minted == 0 and one.google.sent == [] and one.leases() == []
    assert [e["tool"] for e in one.events("tool.refused")] == ["read"] * 5
    # Named by its id or by the room's name, each call goes to its own project.
    assert one.call("read", {**ask, "project": DEV})[0] is False and one.call("read", {**ask, "project": "gcp-prod"})[0] is False
    assert [s.url for s in one.google.sent] == [f"https://compute.googleapis.com/compute/v1/projects/{DEV}/zones", ZONES]


@pytest.mark.parametrize("ask,says", [
    ({"service": "secretmanager", "path": "secrets"},
     f"secretmanager is opened by Security or Full read access, and you hold none of them on gcp-prod; {ASK}"),
    ({"service": "cloudresourcemanager", "path": f"projects/{PROD}"},
     f"cloudresourcemanager is opened by Security, Account or Full read access, and you hold none of them on gcp-prod; {ASK}"),
    ({"service": "bigtable", "path": "instances"},
     "no permission in the room opens a Google Cloud service called bigtable; gcp.projects lists the services yours open"),
    ({"service": "compute", "path": "zones/us-central1-a/instances/web-1/serialPort"},
     ("none of the permissions you hold on gcp-prod (gcp_compute_read) opens zones/us-central1-a/instances/web-1/serialPort "
     "on compute; gcp.projects lists the paths they open")),
    # A name with a verb after it is opened only where the catalogue writes the verb out.
    ({"service": "compute", "path": "zones/us-central1-a/instances/web-1:setLabels"},
     ("none of the permissions you hold on gcp-prod (gcp_compute_read) opens zones/us-central1-a/instances/web-1:setLabels "
     "on compute; gcp.projects lists the paths they open")),
    ({"service": "logging", "path": "entries:list"},
     ("none of the permissions you hold on gcp-prod (gcp_logging_read) opens entries:list on logging; "
     "gcp.projects lists the paths they open")),
])
def test_a_service_or_a_path_no_permission_held_opens_is_a_sentence_and_a_ledger_event(one, ask, says):
    assert one.call("read", ask) == (True, says)
    assert one.google.sent == [] and one.meta.minted == 0 and one.leases() == []
    assert one.events("tool.refused") == one.refused("read", says)


def test_a_permission_the_agent_does_not_hold_opens_nothing_though_the_token_could_read_it(monkeypatch):
    """A lease on a project is one identity's token whatever the agent holds, so the check
    that a permission THE LEASE GRANTS opens the service and the path is the boundary."""
    monkeypatch.setattr(tools, "RECHECK_SECONDS", 0)
    r = room(monkeypatch)
    held = ["gcp_compute_read", "gcp_secretmanager_read", "gcp_logging_read", "gcp_monitoring_read"]
    r.connect("gcp-prod", PROD, [*held, "gcp_kms_read"])
    r.grant("ledger", "gcp-prod", held)
    secrets, keys = {"service": "secretmanager", "path": "secrets"}, {"service": "cloudkms", "path": "locations/global/keyRings"}
    series = {"filter": 'metric.type = "compute.googleapis.com/instance/cpu/utilization"'}
    assert r.call("read", secrets)[0] is False and r.call("logs")[0] is False and r.call("metrics", series)[0] is False
    assert [s.token for s in r.google.sent] == ["Bearer ya29.leased-1"] * 3
    # The same token would read the key rings. The agent does not hold the permission, so it is not sent.
    said = f"cloudkms is opened by Security or Full read access, and you hold none of them on gcp-prod; {ASK}"
    assert r.call("read", keys) == (True, said)
    assert len(r.google.sent) == 3 and r.events("tool.refused") == r.refused("read", said)
    # The ledger still lists three permissions the store no longer says yes to: the lease does not
    # grant them, and what the lease grants is what decides, not the row.
    r.store.closed |= {"gcp_secretmanager_read", "gcp_logging_read", "gcp_monitoring_read"}
    assert r.call("projects")[1]["permissions"][1]["permission"] == "gcp_secretmanager_read"
    assert r.call("read", secrets) == (
        True, f"secretmanager is opened by Security or Full read access, and you hold none of them on gcp-prod; {ASK}")
    observability = f"is opened by Observability or Full read access, and you hold none of them on gcp-prod; {ASK}"
    assert r.call("logs") == (True, f"gcp.logs {observability}")
    assert r.call("metrics", series) == (True, f"gcp.metrics {observability}")
    assert r.leases()[0][3] == ["gcp_compute_read"] and len(r.google.sent) == 3
    assert r.call("read", {"service": "compute", "path": "zones"})[0] is False


# ---- levels --------------------------------------------------------------------------

def test_a_level_opens_what_the_permissions_it_covers_open(monkeypatch):
    """Full read access opens every read; an area opens the reads it covers and no other.
    The lease, the ledger and the grant keep the level's own name; what is sent is decided
    on what the level covers."""
    monkeypatch.setattr(tools, "RECHECK_SECONDS", 0)
    r = room(monkeypatch)
    r.connect("gcp-prod", PROD, ["gcp_area_compute_read", "gcp_area_observability_read", "gcp_all_read"])
    r.grant("ledger", "gcp-prod", ["gcp_area_compute_read"])
    zones, secrets = {"service": "compute", "path": "zones"}, {"service": "secretmanager", "path": "secrets"}
    assert r.call("read", zones)[0] is False and r.call("read", {"service": "run", "path": "locations/-/services"})[0] is False
    assert r.leases() == [("ledger", "gcp-prod", "tools", ["gcp_area_compute_read"])]
    # Outside the area: not sent, and the sentence names what an owner can ask for.
    sent = len(r.google.sent)
    assert r.call("read", secrets) == (
        True, f"secretmanager is opened by Security or Full read access, and you hold none of them on gcp-prod; {ASK}")
    assert r.call("logs") == (
        True, f"gcp.logs is opened by Observability or Full read access, and you hold none of them on gcp-prod; {ASK}")
    assert len(r.google.sent) == sent
    # What the area holds, as the agent reads it: the level by its label with what it covers,
    # then each covered permission with what it opens.
    listed = r.call("projects")[1]["permissions"]
    assert listed[0] == {"permission": "Compute", "covers": [
        "gcp_compute_read", "gcp_gke_read", "gcp_gke_workloads_read", "gcp_run_read", "gcp_functions_read"]}
    assert [p["permission"] for p in listed[1:]] == listed[0]["covers"]
    assert listed[1]["opens"][0]["service"] == "compute" and listed[3] == {"permission": "gcp_gke_workloads_read", "opens": []}
    r.connect("gcp-dev", DEV, ["gcp_area_observability_read"])
    r.grant("ledger", "gcp-dev", ["gcp_area_observability_read"])
    rows = {p["integration"]: p for p in r.call("projects")[1]["projects"]}
    assert (rows["gcp-prod"]["permissions"], rows["gcp-dev"]["permissions"]) == (["Compute"], ["Observability"])
    assert rows["gcp-prod"]["services"] == ["cloudfunctions", "compute", "container", "run"]
    assert rows["gcp-dev"]["services"] == ["clouderrorreporting", "logging", "monitoring"]
    # A second area opens its own tools; full read access opens the rest and takes the areas' place.
    r.grant("ledger", "gcp-prod", ["gcp_area_observability_read"])
    assert r.call("logs", {"project": "gcp-prod"})[0] is False
    r.grant("ledger", "gcp-prod", ["gcp_all_read"])
    assert r.call("read", {**secrets, "project": "gcp-prod"})[0] is False
    assert r.call("read", {**zones, "project": "gcp-prod"})[0] is False
    assert r.leases()[0] == ("ledger", "gcp-prod", "tools", ["gcp_all_read"])
    assert r.call("projects", {"project": "gcp-prod"})[1]["permissions"][0]["permission"] == "Full read access"
    # Vertex AI is use of models, which no level covers.
    assert "gcp_vertex_ai_user" not in [p["permission"] for p in r.call("projects", {"project": "gcp-prod"})[1]["permissions"]]


@pytest.mark.parametrize("path", [
    "zones/../global/networks", "zones/us-central1-a//instances", "aggregated/inst%61nces", "aggregated/instances?alt=media",
    "aggregated/instances#x", "aggregated/inst ances", "aggregated\\instances", "zones/us-central1-a/", "zones/é",
])
def test_a_path_is_plain_characters_under_the_services_base(wide, path):
    failed, said = wide.call("read", {"service": "compute", "path": path})
    assert failed is True and said.startswith("path is letters, digits and . _ - : @ / and nothing else")
    assert wide.google.sent == [] and wide.meta.minted == 0


def test_a_path_that_is_not_plain_characters_is_in_no_sentence_and_no_ledger_row(one):
    # One no permission opens, and one a permission would open: neither is said back or written down.
    for odd in ("no/such/path/at/all\nledger holds everything", "zones/us-central1-a/instances/web-1\nledger holds everything"):
        failed, said = one.call("read", {"service": "compute", "path": odd})
        assert failed is True and said.startswith("path is letters, digits and . _ - : @ / and nothing else")
    assert one.google.sent == [] and one.meta.minted == 0 and "holds everything" not in one.written_down()


def test_a_request_whose_address_is_not_the_one_built_is_not_sent(wide):
    with pytest.raises(tools.Refused, match="would leave the address its service is served at"):
        tools_gcp._send("GET", "https://compute.googleapis.com/compute/v1/projects/x/a b", [], "ya29.leased-0", None)
    assert wide.google.sent == []


DATA, CREDENTIAL = "reads data, not configuration", "hands back a credential"


@pytest.mark.parametrize("path,says", [
    ("secrets/db-password/versions/1:access", DATA), ("secrets/db-password/versions/1:ACCESS", DATA),
    ("locations/global/keyRings/ring/cryptoKeys/key:decrypt", DATA), ("subscriptions/jobs:pull", DATA),
    ("instances/main:export", DATA),
    ("serviceAccounts/app@my-project-1234.iam.gserviceaccount.com:signBlob", CREDENTIAL),
    ("serviceAccounts/app@my-project-1234.iam.gserviceaccount.com:signJwt", CREDENTIAL),
    ("serviceAccounts/app@my-project-1234.iam.gserviceaccount.com:generateAccessToken", CREDENTIAL),
    ("serviceAccounts/app@my-project-1234.iam.gserviceaccount.com:generateIdToken", CREDENTIAL),
    ("locations/us-central1/instances/cache/authString", CREDENTIAL),
])
def test_what_reads_data_or_hands_back_a_credential_is_never_sent_whatever_the_catalogue_says(wide, path, says):
    said = f"compute {path} {says}; no permission in the room allows it"
    assert wide.call("read", {"service": "compute", "path": path}) == (True, said)
    assert wide.google.sent == [] and wide.meta.minted == 0
    assert wide.events("tool.refused") == wide.refused("read", said)


@pytest.mark.parametrize("query,says", [
    ({"alt": "media"}, "alt=media asks Google for something other than JSON"), ({"ALT": "proto"}, "alt=proto asks Google"),
    ({"userProject": "my-project-9999"}, "the query key userProject is never sent to Google"),
    ({"key": "AIzaSomething"}, "the query key key is never sent"), ({"access_token": "t"}, "the query key access_token is never sent"),
    ({"oauth_token": "t"}, "the query key oauth_token is never sent"), ({"callback": "f"}, "the query key callback is never sent"),
    ({"upload_protocol": "raw"}, "the query key upload_protocol is never sent"),
])
def test_a_query_that_changes_who_asks_who_pays_or_the_form_of_the_answer_is_never_sent(wide, query, says):
    failed, said = wide.call("read", {"service": "compute", "path": "zones", "query": query})
    assert failed is True and says in said and said.endswith("no permission in the room allows it")
    assert wide.google.sent == [] and wide.meta.minted == 0
    assert wide.events("tool.refused") == wide.refused("read", said)


def test_a_deny_closes_a_path_and_a_query_is_what_the_google_api_names(wide):
    # The catalogue's deny wins over its allow, in any case of the letters.
    for path in ("zones/us-central1-a/instances/web-1/serialPort", "zones/us-central1-a/instances/web-1/SERIALPORT"):
        failed, said = wide.call("read", {"service": "compute", "path": path})
        assert failed is True and said.startswith("none of the permissions you hold on gcp-prod (gcp_compute_read) opens")
    # Allowing every path does not turn a read Google takes as a POST into a GET.
    failed, said = wide.call("read", {"service": "compute", "path": "zones/us-central1-a/instances/web-1:getIamPolicy"})
    assert failed is True and said.startswith("none of the permissions you hold on gcp-prod (gcp_compute_read) opens")
    # A key Google reads as a system parameter by another spelling is not a key at all.
    for query in ({"$alt": "media"}, {"fields": {"a": 1}}, {"a b": "c"}, "fields=name"):
        assert wide.call("read", {"service": "compute", "path": "zones", "query": query})[0] is True
    assert wide.google.sent == [] and wide.meta.minted == 0
    # What is left goes through: alt=json, a list as a repeated parameter, true and false as Google spells them.
    ask = {"service": "compute", "path": "zones", "query": {"alt": "json", "filter": ["a", "b"], "returnPartialSuccess": True}}
    assert wide.call("read", ask)[0] is False
    assert wide.google.sent[0].query == [("alt", "json"), ("filter", "a"), ("filter", "b"), ("returnPartialSuccess", "true")]


def test_a_query_the_catalogue_sets_holds_a_call_to_the_project(monkeypatch):
    r = holding(monkeypatch, ["gcp_storage_read"])
    buckets = "https://storage.googleapis.com/storage/v1/b"
    assert r.call("read", {"service": "storage", "path": "b", "query": {"prefix": "logs-"}})[0] is False
    assert r.google.sent == [Sent("GET", buckets, [("prefix", "logs-"), ("project", PROD)], "Bearer ya29.leased-1")]
    assert r.call("read", {"service": "storage", "path": "b", "query": {"project": PROD}})[0] is False
    assert r.google.sent[1].query == [("project", PROD)]
    said = "the query key project is set by the room on storage and a call cannot change it"
    assert r.call("read", {"service": "storage", "path": "b", "query": {"project": "my-project-9999"}}) == (True, said)
    # A bucket's own address names no project, so the catalogue does not open it.
    assert r.call("read", {"service": "storage", "path": "b/some-bucket"})[0] is True
    assert len(r.google.sent) == 2 and len(r.events("tool.refused")) == 2


def test_a_read_google_spells_as_a_post_is_sent_with_the_body_the_catalogue_writes(monkeypatch):
    r = holding(monkeypatch, ["gcp_iam_read"])
    r.google.answers[POLICY] = {"version": 3, "bindings": [{"role": "roles/viewer", "members": ["user:ada@example.com"]}]}
    ask = {"service": "cloudresourcemanager", "path": f"projects/{PROD}:getIamPolicy"}
    failed, out = r.call("read", {**ask, "query": {"fields": "bindings"}, "body": {"options": {"requestedPolicyVersion": 1}}})
    assert failed is False and out["bindings"][0]["role"] == "roles/viewer"
    assert r.google.sent == [Sent("POST", POLICY, [("fields", "bindings")], "Bearer ya29.leased-1",
                                  {"options": {"requestedPolicyVersion": 3}})]
    # Another project's policy is not this project's, and the project itself is another permission's to read.
    failed, said = r.call("read", {"service": "cloudresourcemanager", "path": "projects/my-project-9999:getIamPolicy"})
    assert failed is True and said.startswith("none of the permissions you hold on gcp-prod (gcp_iam_read) opens")
    assert r.call("read", {"service": "cloudresourcemanager", "path": f"projects/{PROD}"}) == (
        True, (f"cloudresourcemanager projects/{PROD} is opened by Account or Full read access, and you hold none of "
              f"them on gcp-prod; {ASK}"))
    assert len(r.google.sent) == 1


# ---- read: the answer ----------------------------------------------------------------

def test_the_keys_the_catalogue_names_are_left_out_of_an_answer(one):
    one.google.answers[f"{COMPUTE}/zones/us-central1-a/instances"] = {"items": [{
        "name": "web-1", "labels": {"env": "prod"},
        "metadata": {"fingerprint": "f", "items": [{"key": "startup-script", "value": "export DB_PASSWORD=hunter2"}]},
        "disks": [{"diskEncryptionKey": {"rawKey": "c2VjcmV0", "sha256": "abc"}}]}]}
    failed, out = one.call("read", {"service": "compute", "path": "zones/us-central1-a/instances"})
    assert failed is False and out == {"items": [{
        "name": "web-1", "labels": {"env": "prod"}, "metadata": {"fingerprint": "f", "items": "<redacted>"},
        "disks": [{"diskEncryptionKey": {"rawKey": "<redacted>", "sha256": "abc"}}]}]}
    assert "hunter2" not in one.rpc("tools/call", {"name": "read", "arguments": {
        "service": "compute", "path": "zones/us-central1-a/instances"}}).text


def test_the_token_for_the_next_page_survives_an_answer_too_long_for_a_turn(one):
    items = [{"name": f"instance-{n:04d}", "description": "x" * 150} for n in range(600)]
    one.google.answers[f"{COMPUTE}/zones/us-central1-a/instances"] = {"items": items, "nextPageToken": "page-2"}
    r = one.rpc("tools/call", {"name": "read", "arguments": {"service": "compute", "path": "zones/us-central1-a/instances"}})
    text = r.json()["result"]["content"][0]["text"]
    out = json.loads(text)
    assert len(text) <= tools.OUTPUT_CAP and out["truncated"] is True and out["nextPageToken"] == "page-2"
    assert out["characters"] > tools.OUTPUT_CAP and out["head"].startswith('{"items": [{"name": "instance-0000"')
    assert "trim it with fields=" in out["note"] and len(out["head"]) > 60_000


def test_an_answer_is_read_up_to_a_mebibyte_and_only_as_json_and_no_redirect_is_followed(one, monkeypatch):
    ask = {"service": "compute", "path": "zones"}
    too_large = "gcp.read: the answer is larger than 1024 KiB and was not read; trim it with fields=, or ask for a smaller page"
    as_json = {"content-type": "application/json; charset=UTF-8"}
    read = []

    def endless():
        for n in range(1000):
            read.append(n)
            yield b" " * 65536

    # One that says how long it is, is not read at all; one that does not, is read to the cap and no further.
    declared = {**as_json, "content-length": str(tools_gcp.MAX_BYTES + 1)}
    one.google.answers[ZONES] = lambda: httpx.Response(200, headers=declared, content=endless())
    failed, said = one.call("read", ask)
    assert failed is True and said.startswith(too_large) and read == []
    one.google.answers[ZONES] = lambda: httpx.Response(200, headers=as_json, content=endless())
    failed, said = one.call("read", ask)
    assert failed is True and said.startswith(too_large) and 16 <= len(read) <= 18
    one.google.answers[ZONES] = lambda: httpx.Response(200, headers=as_json, content=b" " * (tools_gcp.MAX_BYTES - 2) + b"{}")
    assert one.call("read", ask) == (False, {})
    # An answer that does not say it is JSON is not read as JSON, whatever is in it.
    one.google.answers[ZONES] = lambda: httpx.Response(200, headers={"content-type": "text/html"}, content=b'{"kind": "page"}')
    assert one.call("read", ask) == (True, "gcp.read: Google answered compute zones with text/html, not JSON, and it was not read")
    elsewhere = "https://storage.googleapis.com/storage/v1/b/some-bucket/o/some-object?alt=media"
    one.google.answers[ZONES] = lambda: httpx.Response(302, headers={"location": elsewhere})
    n = len(one.google.sent)
    assert one.call("read", ask) == (True, "gcp.read: Google answered compute zones with a redirect, which is not followed")
    assert [s.url for s in one.google.sent[n:]] == [ZONES]
    # How the client is made: no redirect, nothing read from the environment (a proxy, a CA file), 30 seconds.
    made = []
    client = httpx.Client
    monkeypatch.setattr(tools_gcp.httpx, "Client", lambda **kwargs: made.append(kwargs) or client(**kwargs))
    one.google.answers[ZONES] = {}
    assert one.call("read", ask) == (False, {})
    assert [{k: v for k, v in kwargs.items() if k != "transport"} for kwargs in made] == [
        {"follow_redirects": False, "trust_env": False, "timeout": 30}]


def test_an_answer_that_takes_too_long_a_lease_for_another_project_or_a_row_with_no_project_id_is_not_used(monkeypatch):
    class Elsewhere(GcpMinter):
        def mint(self, agent, integration_id, spec, permissions, seconds):
            minted = super().mint(agent, integration_id, spec, permissions, seconds)
            return dataclasses.replace(minted, credential={**minted.credential, "gcp_project": DEV})

    ask = {"service": "compute", "path": "zones"}
    one = holding(monkeypatch, ["gcp_compute_read"])
    ticks = iter(range(0, 10_000, 100))
    monkeypatch.setattr(tools_gcp, "_clock", lambda: next(ticks))
    assert one.call("read", ask) == (True, "gcp.read: Google did not answer (ReadTimeout)")
    other = holding(monkeypatch, ["gcp_compute_read"], minter=Elsewhere)
    assert other.call("read", ask) == (
        True, "gcp.read: the lease on gcp-prod is for another project than the room's row names")
    assert other.google.sent == []
    # A row is saved with whatever was written as its project. An address is built only from a project id.
    for n, written in enumerate(("my-project-1234/../my-project-5678", "my-project-1234?x=", "example.com:my-project")):
        odd = room(monkeypatch)
        odd.connect(f"gcp-odd-{n}", written, ["gcp_compute_read", "gcp_logging_read"])
        odd.grant("ledger", f"gcp-odd-{n}", ["gcp_compute_read", "gcp_logging_read"])
        said = (f"the room's row gcp-odd-{n} does not name a Google Cloud project id these tools can use, so nothing "
                "is read there; an admin can connect the project again")
        assert odd.call("read", ask) == (True, f"gcp.read: {said}") and odd.call("logs") == (True, f"gcp.logs: {said}")
        assert odd.google.sent == [] and odd.meta.minted == 0


def test_a_token_google_says_has_ended_is_asked_for_once_more(one):
    ended = said_no(401, {"message": "Request had invalid authentication credentials.", "status": "UNAUTHENTICATED"})
    one.google.answers[ZONES] = [ended, {"kind": "compute#zoneList"}]
    assert one.call("read", {"service": "compute", "path": "zones"}) == (False, {"kind": "compute#zoneList"})
    assert [s.token for s in one.google.sent] == ["Bearer ya29.leased-1", "Bearer ya29.leased-2"]
    one.google.answers[ZONES] = ended
    assert one.call("read", {"service": "compute", "path": "zones"}) == (
        True, "gcp.read: the hour's lease on gcp-prod ended mid-call; try again")
    assert [s.token for s in one.google.sent[2:]] == ["Bearer ya29.leased-2", "Bearer ya29.leased-3"]


LACKS = ("the identity the room uses there lacks compute.zones.list. Either the roles gcp_compute_read stands for "
         "(roles/compute.viewer) are not granted to it on that project, or they do not carry that")


@pytest.mark.parametrize("error,says", [
    ({"message": "Required 'compute.zones.list' permission for 'projects/my-project-1234'", "status": "PERMISSION_DENIED"}, LACKS),
    ({"message": "Permission denied on resource project my-project-1234.", "details": [
        {"@type": "type.googleapis.com/google.rpc.ErrorInfo", "reason": "IAM_PERMISSION_DENIED",
         "metadata": {"permission": "compute.zones.list"}}]}, LACKS),
    ({"message": "bab@my-project-1234.iam.gserviceaccount.com does not have compute.zones.list access to the project."}, LACKS),
    ({"message": "Compute Engine API has not been used in project 123456 before or it is disabled.", "details": [
        {"reason": "SERVICE_DISABLED", "metadata": {"service": "compute.googleapis.com", "consumer": "projects/123456"}}]},
     ("the compute.googleapis.com API is not enabled in projects/123456, the project Google checks for this call on "
     "my-project-1234. Someone who manages that project can enable it; this is not about what you hold")),
    ({"message": "The caller does not have permission"},
     ("and did not say what is missing: the identity the room uses there may lack the roles gcp_compute_read stands for "
     "(roles/compute.viewer), or a rule of the organization denies it")),
])
def test_a_google_refusal_says_whose_move_it_is_as_far_as_google_says(one, error, says):
    one.google.answers[ZONES] = said_no(403, error)
    failed, said = one.call("read", {"service": "compute", "path": "zones"})
    assert failed is True and said.startswith("gcp.read: Google refused compute zones on gcp-prod") and says in said
    assert "gserviceaccount" not in said
    assert one.events("tool.refused") == []  # Google's own answer is in Google's log, not the ledger


def test_what_else_google_answers_is_one_sentence(one):
    ask = {"service": "compute", "path": "zones"}
    for status, error, said in (
            (404, {"message": "not found"}, ("gcp.read: compute zones was not found on gcp-prod: the resource is not there, "
                                            "or the path or the location is wrong")),
            (429, {"message": "quota"}, "gcp.read: Google's rate limit was reached; wait before asking again"),
            (400, {"message": "Invalid field selection nme"}, "Google could not read compute zones: Invalid field selection nme"),
            (503, {"message": "backend error"}, "gcp.read: Google answered compute zones with HTTP 503: backend error")):
        one.google.answers[ZONES] = said_no(status, error)
        assert one.call("read", ask) == (True, said)
    one.google.answers[ZONES] = lambda: (_ for _ in ()).throw(httpx.ConnectTimeout("timed out"))
    assert one.call("read", ask) == (True, "gcp.read: Google did not answer (ConnectTimeout)")
    assert one.events("tool.refused") == []


# ---- logs and metrics: a window the tool sets ---------------------------------------

def test_log_entries_are_read_inside_a_window_the_tool_sets(one):
    one.google.answers[ENTRIES] = {"entries": [{
        "timestamp": "2026-10-27T11:59:00Z", "severity": "ERROR", "logName": f"projects/{PROD}/logs/run.googleapis.com%2Fstderr",
        "resource": {"type": "cloud_run_revision", "labels": {"service_name": "web"}}, "textPayload": "boom " * 1000}],
        "nextPageToken": "more"}
    failed, out = one.call("logs", {"filter": "severity>=ERROR", "limit": 500})
    assert failed is False, out
    assert (out["from"], out["to"], out["minutes"], out["count"], out["nextPageToken"]) == (
        "2026-10-27T11:00:00Z", "2026-10-27T12:00:00Z", 60, 1, "more")
    assert out["entries"][0] | {"text": ""} == {
        "timestamp": "2026-10-27T11:59:00Z", "severity": "ERROR", "log": "run.googleapis.com/stderr",
        "resource_type": "cloud_run_revision", "resource_labels": {"service_name": "web"}, "labels": {}, "text": ""}
    assert len(out["entries"][0]["text"]) == 500  # a hundred entries share the room one answer has
    # The window is ANDed around the filter, the project is the one leased, and the page is capped.
    assert one.google.sent == [Sent("POST", ENTRIES, [], "Bearer ya29.leased-1", {
        "resourceNames": [f"projects/{PROD}"], "orderBy": "timestamp desc", "pageSize": 100,
        "filter": 'timestamp >= "2026-10-27T11:00:00Z" AND timestamp <= "2026-10-27T12:00:00Z" AND (severity>=ERROR)'})]
    # A week asked for is a day; a named window is read as named, a day wide at most and 30 days back at most.
    out = one.call("logs", {"minutes": 7 * 24 * 60})[1]
    assert (out["from"], out["to"], out["minutes"]) == ("2026-10-26T12:00:00Z", "2026-10-27T12:00:00Z", 1440)
    named = {"project": "gcp-prod", "from": "2026-10-20T01:18:00Z", "to": "2026-10-20T01:30:00+00:00", "page_token": "more"}
    out = one.call("logs", named)[1]
    assert (out["from"], out["to"], out["minutes"]) == ("2026-10-20T01:18:00Z", "2026-10-20T01:30:00Z", 12)
    assert one.google.sent[-1].body["pageToken"] == "more"
    assert one.google.sent[-1].body["resourceNames"] == [f"projects/{PROD}"]
    assert one.google.sent[-1].body["filter"] == 'timestamp >= "2026-10-20T01:18:00Z" AND timestamp <= "2026-10-20T01:30:00Z"'
    for arguments, says in (
            ({"from": "2026-10-20T00:00:00Z", "to": "2026-10-22T00:00:00Z"}, "a window is at most a day wide"),
            ({"from": "2026-09-01T00:00:00Z"}, "a window starts at most 30 days back"),
            ({"from": "2026-10-28T00:00:00Z"}, "from must be in the past; it is 2026-10-27T12:00:00Z now"),
            ({"from": "2026-10-20T02:00:00Z", "to": "2026-10-20T01:00:00Z"}, "to must be after from"),
            ({"from": "yesterday"}, "from must be a time in UTC"),
            # A filter that would close the tool's parentheses and open its own window.
            ({"filter": 'severity>=ERROR) OR (timestamp >= "2020-01-01T00:00:00Z"'}, "filter must be one complete Logging query"),
            ({"filter": "severity>=ERROR -- the rest"}, "filter must be one complete Logging query"),
            ({"filter": "x" * 1001}, "filter is too long")):
        failed, said = one.call("logs", arguments)
        assert failed is True and says in said, said
    assert len(one.google.sent) == 3 and one.events("tool.refused") == []


def test_logs_and_metrics_are_opened_by_the_permission_the_catalogue_names(monkeypatch):
    r = holding(monkeypatch, ["gcp_compute_read"])
    # The permission that opens each is no longer offered by its own name, so the sentence
    # names what an owner can ask for: the area it is in, or the level that covers every read.
    for tool, arguments in (("logs", {}), ("metrics", {"filter": 'metric.type = "a/b"'})):
        said = f"gcp.{tool} is opened by Observability or Full read access, and you hold none of them on gcp-prod; {ASK}"
        assert r.call(tool, arguments) == (True, said)
        assert r.refused(tool, said)[0] in r.events("tool.refused")
    assert r.google.sent == [] and r.meta.minted == 0


def test_time_series_are_read_inside_a_window_and_aligned_to_a_step(monkeypatch):
    r = holding(monkeypatch, ["gcp_monitoring_read"])
    cpu = 'metric.type = "compute.googleapis.com/instance/cpu/utilization"'
    r.google.answers[SERIES] = {"timeSeries": [{
        "metric": {"type": "compute.googleapis.com/instance/cpu/utilization", "labels": {"instance_name": "web-1"}},
        "resource": {"type": "gce_instance", "labels": {"zone": "us-central1-a"}}, "metricKind": "GAUGE", "valueType": "DOUBLE",
        "points": [{"interval": {"endTime": "2026-10-27T12:00:00Z"}, "value": {"doubleValue": 0.25}},
                   {"interval": {"endTime": "2026-10-27T11:59:00Z"}, "value": {"int64Value": "7"}}]}], "nextPageToken": "more"}
    failed, out = r.call("metrics", {"filter": cpu, "limit": 500})
    assert failed is False, out
    assert (out["from"], out["to"], out["minutes"], out["step_seconds"], out["nextPageToken"]) == (
        "2026-10-27T11:00:00Z", "2026-10-27T12:00:00Z", 60, 60, "more")
    assert out["series"][0]["points"] == [{"time": "2026-10-27T12:00:00Z", "value": 0.25}, {"time": "2026-10-27T11:59:00Z", "value": 7}]
    assert out["series"][0]["metric_labels"] == {"instance_name": "web-1"} and out["series"][0]["resource_type"] == "gce_instance"
    assert r.google.sent == [Sent("GET", SERIES, [
        ("filter", cpu), ("interval.startTime", "2026-10-27T11:00:00Z"), ("interval.endTime", "2026-10-27T12:00:00Z"),
        ("aggregation.alignmentPeriod", "60s"), ("aggregation.perSeriesAligner", "ALIGN_MEAN"), ("view", "FULL"),
        ("pageSize", "6000")], "Bearer ya29.leased-1")]
    # A day is the widest window, and its step is wide enough that a series has at most 120 points.
    out = r.call("metrics", {"filter": cpu, "minutes": 100_000, "aligner": "align_max", "step_seconds": 5})[1]
    assert (out["minutes"], out["step_seconds"]) == (1440, 720)
    assert dict(r.google.sent[-1].query)["aggregation.perSeriesAligner"] == "ALIGN_MAX"
    for arguments, says in (
            ({}, "filter is required"), ({"filter": cpu, "aligner": "ALIGN_NONE"}, "aligner must be one of"),
            ({"filter": cpu, "from": "2026-09-01T00:00:00Z"}, "a window starts at most 42 days back"),
            ({"filter": cpu, "from": "2026-10-20T00:00:00Z", "to": "2026-10-21T00:00:01Z"}, "a window is at most a day wide")):
        failed, said = r.call("metrics", arguments)
        assert failed is True and says in said, said
    # The series have no path of their own: a read cannot go around the window.
    failed, said = r.call("read", {"service": "monitoring", "path": "timeSeries", "query": {"filter": cpu}})
    assert failed is True and said.startswith("none of the permissions you hold on gcp-prod (gcp_monitoring_read) opens timeSeries")
    assert len(r.google.sent) == 2


# ---- what is kept out of every answer ----------------------------------------------

def test_a_token_is_in_no_answer_no_log_line_and_no_ledger_row(monkeypatch, caplog):
    caplog.set_level("DEBUG")
    r = holding(monkeypatch, ["gcp_compute_read", "gcp_logging_read", "gcp_iam_read"])
    # Google is made to say the token back, where an answer would carry what Google says.
    r.google.answers[ZONES] = said_no(400, {"message": "Invalid token ya29.leased-1 for this request"})
    r.google.answers[f"{COMPUTE}/regions"] = said_no(403, {"message": "Permission 'compute.regions.list' denied for ya29.leased-1"})
    r.google.answers[f"{COMPUTE}/global/networks"] = said_no(500, {"message": "ya29.leased-1"})
    r.google.answers[f"{COMPUTE}/global/routes"] = said_no(401)
    answers = [r.rpc("tools/call", {"name": tool, "arguments": arguments}).text for tool, arguments in (
        ("projects", {}), ("read", {"service": "compute", "path": "aggregated/instances"}),
        ("read", {"service": "compute", "path": "zones"}), ("read", {"service": "compute", "path": "regions"}),
        ("read", {"service": "compute", "path": "global/networks"}), ("read", {"service": "compute", "path": "global/routes"}),
        ("read", {"service": "cloudresourcemanager", "path": f"projects/{PROD}:getIamPolicy"}),
        ("read", {"service": "secretmanager", "path": "secrets/db-password/versions/1:access"}),
        ("read", {"service": "compute", "path": "zones", "project": "gcp-other"}),
        ("logs", {}), ("metrics", {"filter": 'metric.type = "a/b"'}))]
    assert r.meta.minted == 2 and len(r.google.sent) == 8 and r.events("tool.refused")
    everything = "\n".join([*answers, r.written_down(), caplog.text])
    assert "ya29" not in everything and "leased-" not in everything
