"""bab's own tools: Kubernetes on a Google Cloud project's GKE clusters, on the MCP wire.

A room with Google Cloud projects, a real `GcpMinter` over a stand-in for the metadata
server, and one stand-in behind httpx for Google's Container API and for Connect Gateway
with the clusters behind it. The tests read what was sent (method, address, query, whose
token), what the agent was answered, and what the ledger wrote.
"""

import dataclasses
import json

import httpx
import pytest
from fastapi.testclient import TestClient

from bab import catalogue
from bab.service import config, tools, tools_gcp, tools_k8s
from bab.service.app import Settings, create_app
from bab.service.identity import ConsoleAuth, StaticVerifier
from bab.service.ledger import Ledger
from bab.service.minters import GcpMinter
from bab.service.tools_k8s import PERMISSION, TOOLSET
from bab.store import Tuple
from tests import test_tools_gcp as gcp
from tests.test_tools_gcp import (
    ASK,
    LEDGER,
    OWNER,
    T0,
    WATSON,
    ClosingStore,
    Google,
    Metadata,
    Sent,
    said_no,
)

PROD, DEV = "my-project-1234", "my-project-5678"
# The fleet a cluster is registered to is named by its project's number, and that project
# need not be the one the cluster is in.
FLEET = "123456789012"
LISTED = f"https://container.googleapis.com/v1/projects/{PROD}/locations/-/clusters"
FIELDS = [("fields", "clusters(name,location,status,fleet(membership)),missingZones")]
MEMBERSHIP = f"//gkehub.googleapis.com/projects/{FLEET}/locations/us-central1/memberships/my-cluster"
GATEWAY = f"https://connectgateway.googleapis.com/v1/projects/{FLEET}/locations/us-central1/gkeMemberships/my-cluster"
PODS = f"{GATEWAY}/api/v1/namespaces/web/pods"
LOG = f"{PODS}/web-1/log"
ONE = {"name": "my-cluster", "location": "us-central1", "status": "RUNNING",
       "fleet": {"project": "my-fleet-1234", "membership": MEMBERSHIP}}
# A cluster that is in no fleet has no `fleet` at all.
LOOSE = {"name": "other-cluster", "location": "us-central1-a", "status": "RUNNING"}
# The permission is no longer offered by its own name, so a refusal names what an owner can
# ask for: the area that covers it, or the level that covers every read.
NOT_HELD = f"is opened by Compute or Full read access, and you hold none of them on gcp-prod; {ASK}"
# With no call there is no catalogue to read the levels from, and the permission is named.
NOT_HELD_BY_NAME = f"is opened by {PERMISSION}, which you do not hold on gcp-prod; {ASK}"
IDENTITY = "bab@my-project-1234.iam.gserviceaccount.com"


class Cloud(Google):
    """Google's APIs and the clusters behind Connect Gateway, with the form of answer each
    request asked for."""

    def __init__(self):
        super().__init__()
        self.accepts: list[str] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.accepts.append(request.headers.get("accept", ""))
        return super().__call__(request)

    def cluster_calls(self) -> list[Sent]:
        return [s for s in self.sent if "connectgateway" in s.url]


@dataclasses.dataclass
class Room(gcp.Room):
    ticks: dict = dataclasses.field(default_factory=dict)

    def rpc(self, method, params=None, *, headers=LEDGER, request_id=1, toolset="k8s"):
        body = {"jsonrpc": "2.0", "id": request_id, "method": method, **({} if params is None else {"params": params})}
        return self.c.post(f"/tools/{toolset}", json=body, headers=headers)

    def said(self, tool, arguments=None, **kwargs):
        """One `tools/call`: whether it is an error, and its text as it is."""
        r = self.rpc("tools/call", {"name": tool, "arguments": arguments or {}}, **kwargs)
        assert r.status_code == 200, r.text
        result = r.json()["result"]
        return result["isError"], result["content"][0]["text"]

    def refused(self, tool, said, integration="gcp-prod"):
        return [{"agent": "ledger", "toolset": "k8s", "tool": tool, "integration": integration, "reason": said}]


def room(monkeypatch, *, cat=None) -> Room:
    clock, ticks = {"now": T0}, {"at": 0.0}
    store = ClosingStore({Tuple("user:kyle@example.com", "member", "team:admins"),
                          Tuple("team:sre", "team", "agent:ledger"), Tuple("team:sre", "team", "agent:watson")})
    meta, cloud, ledger = Metadata(), Cloud(), Ledger()
    cloud.answers[LISTED] = {"clusters": [ONE, LOOSE]}
    monkeypatch.setattr(tools_gcp, "TRANSPORT", httpx.MockTransport(cloud))
    monkeypatch.setattr(tools_k8s, "_seen", {})
    monkeypatch.setattr(tools_k8s, "_tick", lambda: ticks["at"])
    verifier = StaticVerifier({"ledger-token": "ledger", "watson-token": "watson"})
    app = create_app(store, cat or catalogue.load("catalogues/room.yaml"), ledger, verifier, ConsoleAuth("console-secret"),
                     {"gcp": GcpMinter(http=meta, now=lambda: clock["now"].timestamp())},
                     Settings(room="acme", admin_team="admins", security_team="security", now=lambda: clock["now"]),
                     proxy_verifier=verifier, toolsets=(tools_gcp.TOOLSET, TOOLSET))
    return Room(TestClient(app), store, meta, cloud, ledger, clock, ticks)


def holding(monkeypatch, permissions=(PERMISSION,)) -> Room:
    """A room where `ledger` holds `permissions` on one Google Cloud project."""
    r = room(monkeypatch)
    r.connect("gcp-prod", PROD, list(permissions))
    r.grant("ledger", "gcp-prod", list(permissions))
    return r


@pytest.fixture
def one(monkeypatch):
    return holding(monkeypatch)


# ---- the wire, and what turns the toolset on -----------------------------------------

def test_the_wire_lists_the_six_tools_and_the_card_names_the_one_permission_that_opens_them(one):
    out = one.rpc("initialize", {"protocolVersion": "2025-06-18"}).json()["result"]
    assert out["serverInfo"]["name"] == "bab-k8s" and out["capabilities"] == {"tools": {}}
    listed = one.rpc("tools/list").json()["result"]["tools"]
    assert [t["name"] for t in listed] == ["clusters", "get", "logs", "events", "describe", "resources"]
    assert listed == [{"name": t.name, "description": t.description, "inputSchema": t.input_schema} for t in TOOLSET.tools]
    card = {c["name"]: c for c in one.c.get("/tools/cards", headers=OWNER).json()["cards"]}["k8s"]
    assert card["path"] == "/tools/k8s"
    assert {k: v for k, v in card["card"].items() if k != "tools"} == {
        "handler": "k8s", "description": TOOLSET.description, "required_scope": "k8s:read", "labels": {"vendor": "gcp"}}
    # Not `*`: holding another Google Cloud permission opens none of these.
    assert [(t["name"], t["permissions"], t["risk"]) for t in card["card"]["tools"]] == [
        (name, [PERMISSION, "gcp_area_compute_read", "gcp_all_read"], "low")
        for name in ("clusters", "get", "logs", "events", "describe", "resources")]
    assert one.rpc("tools/list", headers={}).status_code == 401


def test_the_catalogue_has_the_permission_and_the_google_cloud_toolset_still_starts(monkeypatch):
    cat = catalogue.load("catalogues/room.yaml")
    action = cat.action(PERMISSION)
    assert (action.tier, action.vendor, action.group) == ("read", "gcp", "Compute") and "rest" not in action.extra
    assert tools.load(("gcp", "k8s"), cat) == (tools_gcp.TOOLSET, TOOLSET)
    monkeypatch.setenv("BAB_TOOLS", "aws,gcp,k8s")
    assert [t.name for t in config.own_toolsets(cat)] == ["aws", "gcp", "k8s"]
    # Without the permission no agent could be granted these tools, so the toolset does not start.
    bare = dataclasses.replace(cat, actions=tuple(a for a in cat.actions if a.name != PERMISSION))
    other = dataclasses.replace(cat, actions=tuple(
        dataclasses.replace(a, vendor="aws") if a.name == PERMISSION else a for a in cat.actions))
    for wrong in (bare, other):
        with pytest.raises(tools.ToolsetError, match=f"BAB_TOOLS names k8s, and the catalogue has no Google Cloud "
                                                     f"permission {PERMISSION}"):
            tools.load(("k8s",), wrong)


# ---- which clusters ----------------------------------------------------------------

def test_clusters_reads_the_projects_clusters_from_google_and_calls_no_cluster(one):
    failed, out = one.call("clusters")
    assert failed is False, out
    assert out["projects"] == [{"project": PROD, "integration": "gcp-prod", "name": "Gcp-Prod", "clusters": [
        {"cluster": "my-cluster", "location": "us-central1", "status": "RUNNING", "reachable": True},
        {"cluster": "other-cluster", "location": "us-central1-a", "status": "RUNNING", "reachable": False,
         "why": ("it is not registered to a fleet, so Connect Gateway cannot reach it; someone who manages the "
                 "Google Cloud project can register it")}]}]
    assert one.google.sent == [Sent("GET", LISTED, FIELDS, "Bearer ya29.leased-1")]
    assert one.leases() == [("ledger", "gcp-prod", "tools", [PERMISSION])]
    # Named by its id or by the room's name, it is the same project; and what was listed is kept a minute.
    assert one.call("clusters", {"project": PROD}) == (False, out) and one.call("clusters", {"project": "gcp-prod"}) == (False, out)
    assert len(one.google.sent) == 1 and one.google.cluster_calls() == []


def test_resources_is_the_fixed_list_and_takes_no_lease(one):
    failed, out = one.call("resources", headers=WATSON)
    assert failed is False
    read = {r["resource"]: r for group in out["read"].values() for r in group}
    assert sorted(read) == sorted([
        "pods", "services", "endpoints", "configmaps", "events", "nodes", "namespaces", "persistentvolumes",
        "persistentvolumeclaims", "deployments", "replicasets", "statefulsets", "daemonsets", "jobs", "cronjobs",
        "ingresses", "networkpolicies", "endpointslices", "horizontalpodautoscalers", "poddisruptionbudgets"])
    assert [name for name, r in read.items() if not r["namespaced"]] == ["nodes", "namespaces", "persistentvolumes"]
    assert read["deployments"]["also"] == ["deployment", "deploy"] and list(out["read"])[1] == "/apis/apps/v1"
    assert out["never_read"] == sorted([
        "secrets", "secret", "serviceaccounts", "serviceaccount", "sa", "roles", "role", "rolebindings", "rolebinding",
        "clusterroles", "clusterrole", "clusterrolebindings", "clusterrolebinding"])
    assert not set(read) & set(out["never_read"])
    assert one.google.sent == [] and one.meta.minted == 0 and one.leases() == []


def test_a_read_finds_the_cluster_builds_its_gateway_address_and_asks_with_the_agents_lease(one, caplog):
    caplog.set_level("INFO")
    answer = {"kind": "PodList", "apiVersion": "v1", "metadata": {"resourceVersion": "9", "continue": "bmV4dA=="},
              "items": [{"metadata": {"name": "web-1", "namespace": "web"}, "status": {"phase": "Running"}}]}
    one.google.answers[PODS] = answer
    ask = {"cluster": "my-cluster", "resource": "pods", "namespace": "web", "selector": "app=web,tier!=cache", "limit": 5}
    assert one.call("get", ask) == (False, answer)
    assert one.google.sent == [
        Sent("GET", LISTED, FIELDS, "Bearer ya29.leased-1"),
        Sent("GET", PODS, [("labelSelector", "app=web,tier!=cache"), ("limit", "5")], "Bearer ya29.leased-1")]
    assert one.google.accepts == ["application/json", "application/json"]
    assert one.leases() == [("ledger", "gcp-prod", "tools", [PERMISSION])]
    # The one cluster that can be reached need not be named; a short name is the same kind; the next
    # page is asked for by the token of the one before. One object by name takes no list parameters.
    assert one.call("get", {"resource": "po", "namespace": "web", "page_token": "bmV4dA=="})[0] is False
    assert one.google.sent[-1] == Sent("GET", PODS, [("limit", "100"), ("continue", "bmV4dA==")], "Bearer ya29.leased-1")
    assert one.call("get", {"resource": "Deployment", "namespace": "web", "name": "web", "selector": "app=web"})[0] is False
    assert one.google.sent[-1] == Sent("GET", f"{GATEWAY}/apis/apps/v1/namespaces/web/deployments/web", [],
                                       "Bearer ya29.leased-1")
    # No namespace is every namespace, and a kind that lives outside one is read there whatever is named.
    assert one.call("get", {"resource": "pods"})[0] is False and one.call("get", {"resource": "nodes", "namespace": "web"})[0] is False
    assert [s.url for s in one.google.sent[-2:]] == [f"{GATEWAY}/api/v1/pods", f"{GATEWAY}/api/v1/nodes"]
    # The clusters were asked of Google once, and every request was a GET.
    assert [s.url for s in one.google.sent].count(LISTED) == 1 and {s.method for s in one.google.sent} == {"GET"}
    # One log line a call: who, what, where, how it ended. Never a name, a selector or an answer.
    lines = [r.getMessage() for r in caplog.records if r.name == "bab.service.tools"]
    assert len(lines) == 5 and lines[0].startswith("tool k8s.get by ledger on gcp-prod (get pods): ok in ")
    assert not [r for r in caplog.records if "googleapis" in r.getMessage()]
    for argument in ("my-cluster", "app=web", "web-1", "bmV4dA", "namespaces/web", FLEET):
        assert argument not in caplog.text


def test_holding_other_google_cloud_permissions_opens_no_cluster_and_takes_no_lease(monkeypatch):
    r = holding(monkeypatch, ["gcp_compute_read", "gcp_gke_read", "gcp_logging_read"])
    none = f"ledger holds Compute or Full read access on no Google Cloud project; {ASK}"
    assert r.call("clusters") == (False, {"projects": [], "note": none})
    ask = {"resource": "pods", "namespace": "web"}
    tried = [("get", ask), ("logs", {"namespace": "web", "pod": "web-1"}), ("events", {}),
             ("describe", {**ask, "name": "web-1"})]
    for tool, arguments in tried:
        assert r.said(tool, arguments) == (True, none)
        # Naming the project it does hold changes nothing.
        assert r.said(tool, {**arguments, "project": PROD, "cluster": "my-cluster"}) == (True, f"k8s.{tool} {NOT_HELD}")
    assert r.said("clusters", {"project": "gcp-prod"}) == (True, f"k8s.clusters {NOT_HELD}")
    assert r.google.sent == [] and r.meta.minted == 0 and r.leases() == []
    assert len(r.events("tool.refused")) == 9 and r.refused("get", f"k8s.get {NOT_HELD}")[0] in r.events("tool.refused")
    # The Google Cloud toolset lists the permission as one that opens nothing there, and still reads.
    r.grant("watson", "gcp-prod", ["gcp_compute_read"])
    held = holding(monkeypatch, [PERMISSION, "gcp_compute_read"])
    failed, out = held.call("projects", toolset="gcp")
    assert failed is False and out["permissions"][0] == {"permission": PERMISSION, "opens": []}
    assert held.call("read", {"service": "compute", "path": "zones"}, toolset="gcp")[0] is False
    # And this permission opens no Google Cloud read: not even the clusters it is about.
    failed, said = holding(monkeypatch).said("read", {"service": "container", "path": "locations/-/clusters"}, toolset="gcp")
    assert failed is True and said == (
        f"container is opened by Compute or Full read access, and you hold none of them on gcp-prod; {ASK}")


@pytest.mark.parametrize("membership", [
    "//gkehub.googleapis.com/projects/my-fleet-1234/locations/us-central1/memberships/my-cluster",  # an id, not a number
    f"//gkehub.googleapis.com/projects/{FLEET}/locations/us-central1/memberships/my-cluster/extra",
    f"//gkehub.googleapis.com/projects/{FLEET}/locations/us-central1/memberships/..",
    f"//gkehub.googleapis.com/projects/{FLEET}/locations/../memberships/my-cluster",
    f"//gkehub.googleapis.com/projects/{FLEET}/locations/us-central1/memberships/my-cluster?x=1",
    f"//gkehub.googleapis.com/projects/{FLEET}/locations/us-central1/memberships/my-cluster#x",
    f"//gkehub.googleapis.com/projects/{FLEET}/locations/us-central1/memberships/My_Cluster",
    f"//gkehub.googleapis.com/projects/{FLEET}/locations/us-central1/memberships/my-cluster\n",
    f"//gkehub.googleapis.com/projects/{FLEET}%2f../locations/us-central1/memberships/my-cluster",
    f"//gkehub.googleapis.com/projects/0{FLEET}/locations/us-central1/memberships/my-cluster",
    "//gkehub.googleapis.com/projects//locations/us-central1/memberships/my-cluster",
    f"//gkehub.googleapis.com.example.net/projects/{FLEET}/locations/us-central1/memberships/my-cluster",
    f"//container.googleapis.com/projects/{FLEET}/locations/us-central1/memberships/my-cluster",
    f"https://gkehub.googleapis.com/projects/{FLEET}/locations/us-central1/memberships/my-cluster",
    f"projects/{FLEET}/locations/us-central1/memberships/my-cluster",
    f"//gkehub.googleapis.com/projects/{FLEET}/locations/us-central1/gkeMemberships/my-cluster",
    {"name": MEMBERSHIP}, 7,
])
def test_a_fleet_membership_that_is_not_exactly_one_is_never_turned_into_an_address(one, membership):
    assert tools_k8s.gateway_address(membership) is None
    one.google.answers[LISTED] = {"clusters": [{**ONE, "fleet": {"membership": membership}}]}
    why = ("the fleet membership Google lists for it is not one an address can be built from, so it is not reached; "
           "someone who manages the Google Cloud project can check its fleet registration")
    assert one.call("clusters")[1]["projects"][0]["clusters"] == [
        {"cluster": "my-cluster", "location": "us-central1", "status": "RUNNING", "reachable": False, "why": why}]
    assert one.said("get", {"cluster": "my-cluster", "resource": "pods"}) == (
        True, f"k8s.get: my-cluster on gcp-prod cannot be read: {why}")
    assert one.said("get", {"resource": "pods"})[1].startswith("k8s.get: none of the GKE clusters of gcp-prod (my-cluster")
    assert [s.url for s in one.google.sent] == [LISTED] and "example.net" not in one.written_down()


def test_the_address_is_built_from_the_membership_whatever_project_the_fleet_is_in():
    assert tools_k8s.gateway_address(MEMBERSHIP) == (GATEWAY, FLEET)
    assert tools_k8s.gateway_address("//gkehub.googleapis.com/projects/7/locations/global/memberships/a") == (
        "https://connectgateway.googleapis.com/v1/projects/7/locations/global/gkeMemberships/a", "7")


def test_the_cluster_is_one_the_agent_can_reach_or_the_ones_it_can_are_listed(one):
    ask = {"resource": "pods", "namespace": "web"}
    said = "nowhere is not a cluster you can reach on gcp-prod; you can reach: my-cluster (us-central1)"
    assert one.said("get", {**ask, "cluster": "nowhere"}) == (True, said)
    assert one.events("tool.refused") == one.refused("get", said)
    # One that is there and in no fleet is a sentence about the fleet, not about what the agent holds.
    failed, said = one.said("get", {**ask, "cluster": "other-cluster"})
    assert failed is True and said.startswith("k8s.get: other-cluster on gcp-prod cannot be read: it is not registered to a fleet")
    assert one.said("get", {**ask, "cluster": "my-cluster", "location": "europe-west1"})[1].startswith("my-cluster is not a cluster")
    # Two that can be reached: one has to be named, and two of one name are told apart by their location.
    twin = f"//gkehub.googleapis.com/projects/{FLEET}/locations/europe-west1/memberships/my-cluster-eu"
    one.google.answers[LISTED] = {"clusters": [ONE, {**ONE, "location": "europe-west1", "fleet": {"membership": twin}}]}
    one.ticks["at"] = 61.0
    both = "my-cluster (europe-west1), my-cluster (us-central1)"
    assert one.said("get", ask) == (True, f"you can reach more than one cluster on gcp-prod, so name one as cluster: {both}")
    assert one.said("get", {**ask, "cluster": "my-cluster"}) == (
        True, f"gcp-prod has more than one cluster called my-cluster, so name its location: {both}")
    assert one.google.cluster_calls() == [] and len(one.events("tool.refused")) == 4
    assert one.call("get", {**ask, "cluster": "my-cluster", "location": "europe-west1"})[0] is False
    assert one.google.sent[-1].url == ("https://connectgateway.googleapis.com/v1/projects/123456789012/locations/europe-west1/"
                                       "gkeMemberships/my-cluster-eu/api/v1/namespaces/web/pods")
    # A project with no cluster at all.
    one.google.answers[LISTED] = {}
    one.ticks["at"] = 122.0
    assert one.said("get", ask) == (True, "k8s.get: Google lists no GKE cluster on gcp-prod")
    assert one.call("clusters")[1]["projects"][0]["clusters"] == []


@pytest.mark.parametrize("level", ["gcp_area_compute_read", "gcp_all_read"])
def test_a_level_that_covers_the_permission_opens_the_clusters(monkeypatch, level):
    """Compute and Full read access both cover what runs in a cluster, so each opens these
    tools as the permission itself does. The lease keeps the level's name."""
    r = holding(monkeypatch, [level])
    failed, out = r.call("clusters")
    assert failed is False and [c["cluster"] for c in out["projects"][0]["clusters"]] == ["my-cluster", "other-cluster"]
    assert r.call("get", {"resource": "pods", "namespace": "web"})[0] is False
    assert r.google.sent[-1].url == PODS
    assert r.leases()[0] == ("ledger", "gcp-prod", "tools", [level])


def test_a_level_that_does_not_cover_the_permission_opens_no_cluster(monkeypatch):
    r = holding(monkeypatch, ["gcp_area_security_read", "gcp_area_observability_read"])
    none = f"ledger holds Compute or Full read access on no Google Cloud project; {ASK}"
    assert r.call("clusters") == (False, {"projects": [], "note": none})
    assert r.said("get", {"resource": "pods"}) == (True, none)
    assert r.said("get", {"resource": "pods", "project": PROD, "cluster": "my-cluster"}) == (True, f"k8s.get {NOT_HELD}")
    assert r.google.sent == [] and r.meta.minted == 0 and r.leases() == []


def test_the_project_is_one_the_agent_holds_the_permission_on(one):
    ask = {"resource": "pods"}
    # Another project held for something else does not make the call ask which.
    one.connect("gcp-dev", DEV, ["gcp_compute_read", PERMISSION])
    one.grant("ledger", "gcp-dev", ["gcp_compute_read"])
    assert one.call("get", ask)[0] is False and one.google.sent[-1].url == f"{GATEWAY}/api/v1/pods"
    one.grant("ledger", "gcp-dev", [PERMISSION])
    said = ("ledger may read clusters on more than one Google Cloud project, so name one as project: "
            f"gcp-dev ({DEV}), gcp-prod ({PROD})")
    assert one.said("get", ask) == (True, said)
    assert one.said("get", {**ask, "project": "my-project-9999"})[1].startswith(
        f"ledger holds nothing on Google Cloud project my-project-9999; {ASK}")
    # Each project's clusters are its own: asked of Google with that project's lease, and listed apart.
    dev = f"https://container.googleapis.com/v1/projects/{DEV}/locations/-/clusters"
    one.google.answers[dev] = said_no(403, {"message": "Required 'container.clusters.list' permission"})
    out = one.call("clusters")[1]["projects"]
    assert [(p["integration"], "clusters" in p) for p in out] == [("gcp-dev", False), ("gcp-prod", True)]
    assert out[0]["problem"].startswith("Google refused the project's clusters on gcp-dev: the identity the room uses "
                                        "there lacks container.clusters.list. Either the roles gcp_gke_workloads_read "
                                        "stands for (roles/container.viewer, roles/gkehub.gatewayReader)")
    assert one.said("get", {**ask, "project": DEV})[1].startswith("k8s.get: Google refused the project's clusters on gcp-dev")
    assert [s.token for s in one.google.sent if s.url == dev] == ["Bearer ya29.leased-2"] * 2
    assert one.said("get", ask, headers=WATSON) == (
        True, f"watson holds Compute or Full read access on no Google Cloud project; {ASK}")


# ---- what is read, and what never is -------------------------------------------------

NEVER = "is never read through these tools: secrets, service accounts and access rules are not"
PART = "names a part of an object"
NOT_A_KIND = "is not a kind of object these tools read; k8s.resources lists the ones they do"


@pytest.mark.parametrize("resource,says", [
    ("secrets", NEVER), ("secret", NEVER), ("Secrets", NEVER), ("SECRET", NEVER), (" secrets ", NEVER),
    ("secrets.v1", NEVER), ("secret.v1.", NEVER), ("secrets.core", NEVER), ("v1/secrets", NEVER),
    ("secrets/db-password", NEVER), ("secrets/db-password/status", NEVER), ("namespaces/web/secrets", NEVER),
    ("serviceaccounts", NEVER), ("serviceaccount", NEVER), ("sa", NEVER), ("serviceaccounts/token", NEVER),
    ("roles", NEVER), ("role", NEVER), ("rolebindings", NEVER), ("rolebinding", NEVER),
    ("clusterroles", NEVER), ("clusterrole", NEVER), ("clusterrolebindings", NEVER), ("clusterrolebinding", NEVER),
    ("roles.rbac.authorization.k8s.io", NEVER), ("clusterrolebindings.rbac.authorization.k8s.io", NEVER),
    # What would run something, or reach through a pod or a node, is not an address these tools build.
    ("pods/exec", PART), ("pods/attach", PART), ("pods/portforward", PART), ("pods/proxy", PART), ("nodes/proxy", PART),
    ("services/proxy", PART), ("pods/log", PART), ("pods/ephemeralcontainers", PART), ("deployments/scale", PART),
    # Anything else that is not on the list fails closed, a real kind or not.
    ("customresourcedefinitions", NOT_A_KIND), ("certificatesigningrequests", NOT_A_KIND), ("tokenreviews", NOT_A_KIND),
    ("validatingwebhookconfigurations", NOT_A_KIND), ("leases", NOT_A_KIND), ("deployments.apps", NOT_A_KIND),
    ("podtemplates", NOT_A_KIND), ("anything", NOT_A_KIND),
])
def test_a_kind_that_is_not_on_the_list_is_refused_and_secrets_are_by_every_spelling(one, resource, says):
    asked = resource.strip().lower()
    for tool, arguments in (("get", {"resource": resource, "namespace": "web"}),
                            ("describe", {"resource": resource, "namespace": "web", "name": "db-password"})):
        failed, said = one.said(tool, arguments)
        assert failed is True and said.startswith(f"{asked} {says}"), said
    assert one.google.sent == [] and one.meta.minted == 0 and one.leases() == []
    assert sorted(e["tool"] for e in one.events("tool.refused")) == ["describe", "get"]


def test_no_kind_on_the_list_is_one_that_is_never_read_and_every_address_is_under_a_fixed_api():
    names = {name for kind in tools_k8s.KINDS for name in (kind.plural, *kind.also)}
    assert not names & tools_k8s.DENIED and len(tools_k8s.KINDS) == 20
    assert {kind.api for kind in tools_k8s.KINDS} == {
        "/api/v1", "/apis/apps/v1", "/apis/batch/v1", "/apis/networking.k8s.io/v1", "/apis/discovery.k8s.io/v1",
        "/apis/autoscaling/v2", "/apis/policy/v1"}
    assert all(name.isalpha() and name.islower() for name in names)


@pytest.mark.parametrize("tool,arguments,says", [
    ("get", {"resource": "pods", "namespace": "../kube-system"}, "namespace is a namespace: lower-case letters, digits and -"),
    ("get", {"resource": "pods", "namespace": "Web"}, "namespace is a namespace"),
    ("get", {"resource": "pods", "namespace": "web.prod"}, "namespace is a namespace"),
    ("get", {"resource": "pods", "namespace": "web", "name": "web-1/exec"}, "name is the name of an object"),
    ("get", {"resource": "pods", "namespace": "web", "name": "web-1?watch=true"}, "name is the name of an object"),
    ("get", {"resource": "pods", "namespace": "web", "name": "web-1%2Fexec"}, "name is the name of an object"),
    ("get", {"resource": "pods", "namespace": "web", "name": "web-1\n"}, "name is the name of an object"),
    ("get", {"resource": "pods", "namespace": "web", "name": "a" * 254}, "name is the name of an object"),
    ("get", {"resource": "pods", "namespace": "web", "name": ["web-1"]}, "name is the name of an object"),
    ("get", {"resource": "pods", "name": "web-1"}, "namespace is needed to read one of the pods by name"),
    ("get", {"resource": "pods", "selector": "app=web&watch=true"}, "selector is a label selector"),
    ("get", {"resource": "pods", "selector": "app in (web);drop"}, "selector is a label selector"),
    ("get", {"resource": "pods", "page_token": "abc&watch=1"}, "page_token is the metadata.continue"),
    ("get", {"resource": "pods secrets"}, "resource is a kind of object"),
    ("get", {"resource": "pods\nsecrets"}, "resource is a kind of object"),
    ("get", {}, "resource is a kind of object"),
    ("get", {"resource": "pods", "cluster": "My_Cluster"}, "cluster is the name of a GKE cluster"),
    ("get", {"resource": "pods", "cluster": "my-cluster/../other"}, "cluster is the name of a GKE cluster"),
    ("get", {"resource": "pods", "location": "us-central1/x"}, "location is the region or zone"),
    ("logs", {"namespace": "web", "pod": "web-1/../web-2"}, "pod is the name of a pod"),
    ("logs", {"namespace": "web", "pod": "web-1", "container": "app/proxy"}, "container is the name of a container"),
    ("logs", {"namespace": "web"}, "logs needs both namespace and pod"),
    ("logs", {"pod": "web-1"}, "logs needs both namespace and pod"),
    ("events", {"namespace": "web", "object": "web-1,involvedObject.kind=Secret"}, "object is the name of the object"),
    ("describe", {"resource": "pods", "namespace": "web"}, "describe needs the name of one object"),
    ("describe", {"resource": "pods", "namespace": "web", "name": "web-1/log"}, "name is the name of an object"),
])
def test_a_name_is_what_kubernetes_calls_a_name_or_nothing_is_sent(one, tool, arguments, says):
    failed, said = one.said(tool, arguments)
    assert failed is True and said.startswith(says), said
    assert one.google.sent == [] and one.meta.minted == 0 and one.events("tool.refused") == []
    # What was written is in no sentence and no ledger row.
    assert "watch" not in said and "exec" not in said and "watch" not in one.written_down()


# ---- the answer ----------------------------------------------------------------------

def test_an_object_is_answered_without_what_only_a_controller_reads_and_a_secret_never_is(one):
    applied = "kubectl.kubernetes.io/last-applied-configuration"
    pod = {"kind": "Pod", "metadata": {"name": "web-1", "namespace": "web", "labels": {"app": "web"},
                                       "annotations": {applied: "{\"kind\":\"Pod\"}", "team": "sre"},
                                       "managedFields": [{"manager": "kubectl", "fieldsV1": {"f:spec": {}}}]},
           "spec": {"containers": [{"name": "app", "image": "web:1", "env": [
               {"name": "MODE", "value": "live"},
               {"name": "KEY", "valueFrom": {"secretKeyRef": {"name": "web", "key": "key"}}}]}]}}
    # A variable's name and where its value is kept stay; a value written into the object does not.
    kept = {**pod, "metadata": {"name": "web-1", "namespace": "web", "labels": {"app": "web"}, "annotations": {"team": "sre"}},
            "spec": {"containers": [{"name": "app", "image": "web:1", "env": [
                {"name": "MODE", "value": "<redacted>"},
                {"name": "KEY", "valueFrom": {"secretKeyRef": {"name": "web", "key": "key"}}}]}]}}
    one.google.answers[f"{PODS}/web-1"] = pod
    one.google.answers[PODS] = {"kind": "PodList", "metadata": {}, "items": [pod, pod]}
    assert one.call("get", {"resource": "pods", "namespace": "web", "name": "web-1"}) == (False, kept)
    assert one.call("get", {"resource": "pods", "namespace": "web"})[1]["items"] == [kept, kept]
    # Whatever answered, an answer is not made of a Secret.
    for kind in ("Secret", "SecretList"):
        one.google.answers[PODS] = {"kind": kind, "data": {"password": "aHVudGVyMg=="}, "items": [{"data": {"password": "aHVudGVyMg=="}}]}
        r = one.rpc("tools/call", {"name": "get", "arguments": {"resource": "pods", "namespace": "web"}})
        assert "aHVudGVyMg" not in r.text
        assert r.json()["result"]["content"][0]["text"] == "k8s.get: my-cluster answered pods with a secret, which is never returned"


def test_a_list_too_long_for_a_turn_is_cut_to_whole_objects_and_says_so(one):
    items = [{"metadata": {"name": f"web-{n:04d}", "namespace": "web"}, "spec": {"note": "x" * 300}} for n in range(400)]
    one.google.answers[PODS] = {"kind": "PodList", "metadata": {"continue": "bmV4dA==", "resourceVersion": "9"}, "items": items}
    text = one.said("get", {"resource": "pods", "namespace": "web", "limit": 400})[1]
    out = json.loads(text)
    assert len(text) <= tools.OUTPUT_CAP and out["truncated"] is True and out["of"] == 400
    assert out["shown"] == len(out["items"]) and 150 < out["shown"] < 400 and out["items"] == items[:out["shown"]]
    # The token for the next page would skip what was left out, so it is not handed on.
    assert out["metadata"] == {"resourceVersion": "9"} and "ask for fewer with limit" in out["note"]
    # One object too long for a turn is its head.
    one.google.answers[f"{PODS}/web-1"] = {"kind": "Pod", "metadata": {"name": "web-1"}, "spec": {"note": "x" * 200_000}}
    text = one.said("get", {"resource": "pods", "namespace": "web", "name": "web-1"})[1]
    out = json.loads(text)
    assert len(text) <= tools.OUTPUT_CAP and out["truncated"] is True and out["head"].startswith('{"kind": "Pod"')


def test_events_are_the_few_things_read_off_each_newest_first(one):
    def event(n, at, **more):
        return {"metadata": {"name": f"web-1.{n}", "managedFields": [{}]}, "type": "Warning", "reason": "BackOff",
                "message": f"back-off {n}", "count": n, "involvedObject": {"kind": "Pod", "namespace": "web", "name": "web-1", "uid": "u"},
                "source": {"component": "kubelet"}, **at, **more}

    listed = {"metadata": {"continue": "bmV4dA=="}, "items": [
        event(1, {"lastTimestamp": "2026-10-27T11:00:00Z"}), event(3, {"eventTime": "2026-10-27T11:59:00.000000Z"}),
        event(2, {"firstTimestamp": "2026-10-27T11:30:00Z"})]}
    one.google.answers[f"{GATEWAY}/api/v1/namespaces/web/events"] = listed
    one.google.answers[f"{GATEWAY}/api/v1/events"] = listed
    failed, out = one.call("events", {"namespace": "web", "object": "web-1", "limit": 9999, "page_token": "cGFnZQ=="})
    assert failed is False and out["count"] == 3 and out["metadata"] == {"continue": "bmV4dA=="}
    assert [e["count"] for e in out["items"]] == [3, 2, 1]
    assert out["items"][2] == {"time": "2026-10-27T11:00:00Z", "type": "Warning", "reason": "BackOff", "message": "back-off 1",
                               "count": 1, "object": {"kind": "Pod", "namespace": "web", "name": "web-1"}, "from": "kubelet"}
    assert one.google.sent[-1] == Sent("GET", f"{GATEWAY}/api/v1/namespaces/web/events", [
        ("limit", "500"), ("fieldSelector", "involvedObject.name=web-1"), ("continue", "cGFnZQ==")], "Bearer ya29.leased-1")
    assert one.call("events")[0] is False
    assert one.google.sent[-1] == Sent("GET", f"{GATEWAY}/api/v1/events", [("limit", "100")], "Bearer ya29.leased-1")


def test_describe_is_the_object_and_the_events_about_it(one):
    web = f"{GATEWAY}/apis/apps/v1/namespaces/web/deployments/web"
    about = f"{GATEWAY}/api/v1/namespaces/web/events"
    one.google.answers[web] = {"kind": "Deployment", "metadata": {"name": "web", "managedFields": [{}]}, "status": {"replicas": 2}}
    one.google.answers[about] = {"items": [{"reason": "ScalingReplicaSet", "lastTimestamp": "2026-10-27T11:00:00Z",
                                            "involvedObject": {"kind": "Deployment", "name": "web"}}]}
    failed, out = one.call("describe", {"resource": "deploy", "namespace": "web", "name": "web"})
    assert failed is False and out["object"] == {"kind": "Deployment", "metadata": {"name": "web"}, "status": {"replicas": 2}}
    assert [e["reason"] for e in out["events"]] == ["ScalingReplicaSet"] and "events_not_read" not in out
    assert one.google.sent[1:] == [
        Sent("GET", web, [], "Bearer ya29.leased-1"),
        Sent("GET", about, [("limit", "25"), ("fieldSelector", "involvedObject.name=web")], "Bearer ya29.leased-1")]
    # A node lives outside any namespace, and so its events are looked for in all of them.
    assert one.call("describe", {"resource": "node", "namespace": "web", "name": "node-1.internal"})[0] is False
    assert [s.url for s in one.google.sent[-2:]] == [f"{GATEWAY}/api/v1/nodes/node-1.internal", f"{GATEWAY}/api/v1/events"]
    # Events the cluster does not answer are said beside the object, not instead of it.
    one.google.answers[about] = said_no(500)
    failed, out = one.call("describe", {"resource": "deploy", "namespace": "web", "name": "web"})
    assert failed is False and out["object"]["kind"] == "Deployment" and out["events"] == []
    assert out["events_not_read"] == "my-cluster answered events with HTTP 500"
    one.google.answers[web] = lambda: httpx.Response(404, json={"kind": "Status", "code": 404, "message": 'deployments.apps "web" not found'})
    assert one.said("describe", {"resource": "deploy", "namespace": "web", "name": "web"}) == (
        True, "k8s.describe: deployments web was not found on my-cluster: it is not there, or the namespace is wrong")


# ---- logs ----------------------------------------------------------------------------

def plain(text: str | bytes):
    raw = text if isinstance(text, bytes) else text.encode()
    return lambda: httpx.Response(200, headers={"content-type": "text/plain"}, content=raw)


def test_a_log_is_text_the_last_lines_asked_for(one):
    one.google.answers[LOG] = plain("line 1\nline 2\nline 3\n")
    ask = {"namespace": "web", "pod": "web-1"}
    assert one.said("logs", ask) == (False, "line 1\nline 2\nline 3")
    limit = ("limitBytes", str(tools_gcp.MAX_BYTES - 4096))
    assert one.google.sent[-1] == Sent("GET", LOG, [("tailLines", "200"), limit], "Bearer ya29.leased-1")
    assert one.google.accepts[-1] == "*/*"
    # The lines are capped, whatever is asked for; the container, the window and the run before are passed on.
    assert one.said("logs", {**ask, "tail": 99_999, "container": "app", "since_seconds": 600, "previous": True})[0] is False
    assert one.google.sent[-1].query == [("tailLines", "2000"), limit, ("container", "app"), ("sinceSeconds", "600"),
                                         ("previous", "true")]
    assert one.said("logs", {**ask, "tail": -5, "previous": False})[0] is False
    assert one.google.sent[-1].query == [("tailLines", "1"), limit]
    for since in (7 * 24 * 3600 + 1, 0, -1, "600", 1.5, True):
        failed, said = one.said("logs", {**ask, "since_seconds": since})
        assert failed is True and said.startswith("since_seconds is a whole number of seconds, at most 604800 (7 days)")
    assert one.said("logs", {**ask, "previous": "yes"}) == (True, "previous is true or false")
    assert len(one.google.cluster_calls()) == 3
    one.google.answers[LOG] = plain("")
    assert one.said("logs", ask) == (False, "[no log lines]")
    # A cluster that answers with more lines than were asked for is still cut to them.
    one.google.answers[LOG] = plain("\n".join(f"line {n}" for n in range(50)))
    assert one.said("logs", {**ask, "tail": 3}) == (False, "line 47\nline 48\nline 49")


def test_a_long_log_is_cut_to_its_last_bytes_so_the_newest_lines_are_kept(one):
    lines = [f"{n:05d} " + "x" * 93 for n in range(2000)]  # 100 bytes a line with its newline
    one.google.answers[LOG] = plain("\n".join(lines))
    failed, text = one.said("logs", {"namespace": "web", "pod": "web-1", "tail": 2000})
    got = text.split("\n")
    assert failed is False and got[0] == ("[the log was cut to its last bytes; ask for fewer lines with tail, or a shorter "
                                         "since_seconds]")
    assert got[-1] == lines[-1] and got[1:] == lines[-len(got[1:]):] and 490 < len(got) <= 501
    assert len(text.encode()) <= tools_k8s.LOG_BYTES + 200
    # A log the cluster itself stopped short says the newest line may be missing; bytes that are not text are replaced.
    one.google.answers[LOG] = plain(b"a\xff\n" + b"y" * (tools_gcp.MAX_BYTES - 4096))
    failed, text = one.said("logs", {"namespace": "web", "pod": "web-1"})
    assert failed is False and "[the cluster stopped before the newest line; ask for fewer lines with tail]" in text.split("\n")[:2]
    # Past what one answer may be, nothing is read.
    one.google.answers[LOG] = plain(b"z" * (tools_gcp.MAX_BYTES + 1))
    assert one.said("logs", {"namespace": "web", "pod": "web-1"}) == (
        True, ("k8s.logs: the answer is larger than 1024 KiB and was not read; ask for fewer with limit, or narrow with a "
              "namespace, a label selector or a name"))


# ---- how Google and a cluster say no ---------------------------------------------------

def status(code: int, message: str = "", reason: str = ""):
    return lambda: httpx.Response(code, json={"kind": "Status", "apiVersion": "v1", "status": "Failure", "message": message,
                                              "reason": reason, "code": code})


def test_a_token_google_says_has_ended_is_asked_for_once_more(one):
    ended = said_no(401, {"message": "Request had invalid authentication credentials.", "status": "UNAUTHENTICATED"})
    one.google.answers[PODS] = [ended, {"kind": "PodList", "items": []}]
    assert one.call("get", {"resource": "pods", "namespace": "web"}) == (False, {"kind": "PodList", "items": []})
    assert [(s.url, s.token) for s in one.google.sent] == [
        (LISTED, "Bearer ya29.leased-1"), (PODS, "Bearer ya29.leased-1"), (PODS, "Bearer ya29.leased-2")]
    one.google.answers[PODS] = ended
    assert one.said("get", {"resource": "pods", "namespace": "web"}) == (
        True, "k8s.get: the hour's lease on gcp-prod ended mid-call; try again")
    assert [s.token for s in one.google.sent[3:]] == ["Bearer ya29.leased-2", "Bearer ya29.leased-3"]
    # The same when it is the list of clusters that Google will not take the token for.
    one.ticks["at"] = 61.0
    one.google.answers[LISTED] = [ended, {"clusters": [ONE]}]
    one.google.answers[PODS] = {}
    assert one.call("get", {"resource": "pods", "namespace": "web"})[0] is False
    assert [(s.url, s.token) for s in one.google.sent[5:]] == [
        (LISTED, "Bearer ya29.leased-3"), (LISTED, "Bearer ya29.leased-4"), (PODS, "Bearer ya29.leased-4")]
    # A cluster that does not take the identity is not a lease that ended: it is not asked again.
    one.google.answers[PODS] = status(401, "Unauthorized", "Unauthorized")
    n = len(one.google.sent)
    failed, said = one.said("get", {"resource": "pods", "namespace": "web"})
    assert failed is True and said.startswith("k8s.get: cluster my-cluster did not take the identity the room uses on gcp-prod")
    assert len(one.google.sent) == n + 1 and one.meta.minted == 4


GATEWAY_SAYS = (f"k8s.get: Connect Gateway refused pods on my-cluster: the identity the room uses on gcp-prod may not use "
                f"the gateway of the fleet in project {FLEET}")
NEEDS = "It needs roles/gkehub.gatewayReader there; someone who manages that project can grant it. This is not about what you hold"


@pytest.mark.parametrize("answer,says", [
    # Google's own refusal: the identity may not use the fleet's gateway.
    (said_no(403, {"message": f"Permission 'gkehub.gateway.get' denied on resource '//gkehub.googleapis.com/projects/{FLEET}"
                              f"/locations/us-central1/memberships/my-cluster' for {IDENTITY}", "status": "PERMISSION_DENIED"}),
     f"{GATEWAY_SAYS} (it lacks gkehub.gateway.get). {NEEDS}"),
    (said_no(403, {"message": "The caller does not have permission", "status": "PERMISSION_DENIED"}), f"{GATEWAY_SAYS}. {NEEDS}"),
    (said_no(403, {"message": "Connect Gateway API has not been used in project 123456789012 before or it is disabled.", "details": [
        {"reason": "SERVICE_DISABLED", "metadata": {"service": "connectgateway.googleapis.com", "consumer": "projects/123456789012"}}]}),
     ("k8s.get: Google refused pods on gcp-prod: the connectgateway.googleapis.com API is not enabled in projects/123456789012, "
      "the project Google checks for this call on my-project-1234. Someone who manages that project can enable it; this is "
      "not about what you hold")),
    # The cluster's own refusal: its access rules do not let the identity read this.
    (status(403, f'pods is forbidden: User "{IDENTITY}" cannot list resource "pods" in API group "" in the namespace "web"',
            "Forbidden"),
     ("k8s.get: cluster my-cluster refused pods: its own access rules do not let the identity the room uses on gcp-prod read "
      "that. It needs read access inside the cluster, from a role binding there or a Google Cloud role that carries it; "
      "someone who manages the cluster can grant it. This is not about what you hold")),
    (lambda: httpx.Response(403, headers={"content-type": "text/plain"}, content=f"Forbidden for {IDENTITY}".encode()),
     ("k8s.get: pods on my-cluster was refused, and the answer did not say by which side: the identity the room uses on "
      "gcp-prod may lack roles/gkehub.gatewayReader on the fleet's project, or read access inside the cluster; its owner "
      "can check")),
])
def test_a_403_says_whether_the_gateway_or_the_cluster_refused_and_whose_move_it_is(one, answer, says):
    one.google.answers[PODS] = answer
    assert one.said("get", {"resource": "pods", "namespace": "web"}) == (True, says)
    assert "gserviceaccount" not in says
    assert one.events("tool.refused") == []  # the other side's answer is in its own log, not the ledger


def test_what_else_a_cluster_or_the_gateway_answers_is_one_sentence(one):
    ask = {"resource": "pods", "namespace": "web", "name": "web-1"}
    web = f"{PODS}/web-1"
    for answer, said in (
            (status(404, 'pods "web-1" not found', "NotFound"),
             "k8s.get: pods web-1 was not found on my-cluster: it is not there, or the namespace is wrong"),
            (status(429, "too many requests"), "k8s.get: the rate limit was reached; wait before asking again"),
            (status(400, 'container "app" in pod "web-1" is waiting to start: ContainerCreating', "BadRequest"),
             'my-cluster could not read pods web-1: container "app" in pod "web-1" is waiting to start: ContainerCreating'),
            (status(504, "Timeout: request did not complete within requested timeout"),
             "k8s.get: my-cluster answered pods web-1 with HTTP 504: Timeout: request did not complete within requested timeout"),
            (lambda: httpx.Response(200, headers={"content-type": "text/html"}, content=b'{"kind": "Pod"}'),
             "k8s.get: my-cluster answered pods web-1 with text/html, not JSON, and it was not read"),
            (lambda: httpx.Response(302, headers={"location": "https://example.net/elsewhere"}),
             "k8s.get: my-cluster answered pods web-1 with a redirect, which is not followed"),
            (lambda: (_ for _ in ()).throw(httpx.ConnectTimeout("timed out")), "k8s.get: Google did not answer (ConnectTimeout)")):
        one.google.answers[web] = answer
        assert one.said("get", ask) == (True, said)
    assert [s.url for s in one.google.sent[1:]] == [web] * 7 and one.events("tool.refused") == []
    # A membership the gateway no longer knows: what was listed is dropped, so the next call asks Google again.
    one.google.answers[web] = said_no(404, {"message": "Membership not found", "status": "NOT_FOUND"})
    assert one.said("get", ask) == (True, ("k8s.get: Connect Gateway does not know the fleet membership of my-cluster; its "
                                          "registration may have changed, so ask again in a moment"))
    one.google.answers[web] = {}
    assert one.call("get", ask)[0] is False
    assert [s.url for s in one.google.sent[-2:]] == [LISTED, web]


# ---- the boundary ----------------------------------------------------------------------

def test_what_was_listed_for_one_agent_is_never_what_lets_another_read(monkeypatch):
    """The clusters of a project are listed once a minute, whoever asks. An agent is
    answered from that list only after its own lease says it holds the permission."""
    monkeypatch.setattr(tools, "RECHECK_SECONDS", 0)
    r = room(monkeypatch)
    r.connect("gcp-prod", PROD, [PERMISSION, "gcp_compute_read"])
    r.grant("ledger", "gcp-prod", [PERMISSION, "gcp_compute_read"])
    r.grant("watson", "gcp-prod", ["gcp_compute_read"])
    ask = {"project": "gcp-prod", "cluster": "my-cluster", "resource": "pods", "namespace": "web"}
    assert r.call("get", ask)[0] is False and r.call("get", ask)[0] is False
    assert [(s.url, s.token) for s in r.google.sent] == [
        (LISTED, "Bearer ya29.leased-1"), (PODS, "Bearer ya29.leased-1"), (PODS, "Bearer ya29.leased-1")]
    # watson holds something else on the same project. The list is there, and it is not for watson.
    assert r.said("get", ask, headers=WATSON) == (True, f"k8s.get {NOT_HELD}")
    assert r.said("clusters", {"project": "gcp-prod"}, headers=WATSON) == (True, f"k8s.clusters {NOT_HELD}")
    assert r.call("clusters", headers=WATSON)[1]["projects"] == []
    assert len(r.google.sent) == 3 and r.meta.minted == 1 and [x[0] for x in r.leases()] == ["ledger"]
    # The ledger's row says watson holds it and the store no longer says yes: the lease does not grant
    # it, and what the lease grants is what decides. Nothing is sent, to Google or to the cluster.
    r.grant("watson", "gcp-prod", [PERMISSION])
    r.store.closed.add(PERMISSION)
    for agent in (WATSON, LEDGER):
        assert r.said("get", ask, headers=agent) == (True, f"k8s.get {NOT_HELD}")
        assert r.said("logs", {**ask, "pod": "web-1"}, headers=agent) == (True, f"k8s.logs {NOT_HELD}")
        assert r.said("clusters", headers=agent) == (True, f"k8s.clusters {NOT_HELD}")
    assert len(r.google.sent) == 3 and r.leases()[0][3] == ["gcp_compute_read"]
    # Granted for real, watson reads on its own lease, and Google is not asked for the list again.
    r.store.closed.clear()
    assert r.call("get", ask, headers=WATSON)[0] is False
    assert [(s.method, s.url, s.query) for s in r.google.sent[3:]] == [("GET", PODS, [("limit", "100")])]
    assert r.google.sent[3].token.startswith("Bearer ya29.leased-") and r.google.sent[3].token != "Bearer ya29.leased-1"
    assert r.leases()[0][:3] == ("watson", "gcp-prod", "tools")
    # After a minute the list is Google's again, and a cluster that has gone is no longer reached.
    r.ticks["at"] = 60.0
    r.google.answers[LISTED] = {"clusters": [LOOSE]}
    failed, said = r.said("get", ask)
    assert failed is True and said == "my-cluster is not a cluster you can reach on gcp-prod; you can reach none there"
    assert r.google.sent[-1].url == LISTED


def test_each_request_and_each_look_at_the_list_is_decided_on_what_the_lease_granted(one):
    class Lapsed:
        where, project, token, granted = "gcp-prod", PROD, "ya29.leased-0", ["gcp_compute_read", "gcp_gke_read"]

    assert one.call("get", {"resource": "pods"})[0] is False  # the list is there now
    n = len(one.google.sent)
    cluster = tools_k8s.Cluster("my-cluster", "us-central1", base=GATEWAY, fleet=FLEET)
    with pytest.raises(tools.Refused, match=f"k8s.get {NOT_HELD_BY_NAME}"):
        tools_k8s.ask(None, "get", Lapsed(), cluster, "/api/v1/pods", [], "pods")
    with pytest.raises(tools.Refused, match=f"k8s.clusters {NOT_HELD_BY_NAME}"):
        tools_k8s.found(None, "clusters", Lapsed())
    assert len(one.google.sent) == n


def test_a_lease_for_another_project_or_a_row_with_no_project_id_is_not_used(monkeypatch):
    for n, written in enumerate(("my-project-1234/../my-project-5678", "my-project-1234?x=", "example.com:my-project")):
        odd = room(monkeypatch)
        odd.connect(f"gcp-odd-{n}", written, [PERMISSION])
        odd.grant("ledger", f"gcp-odd-{n}", [PERMISSION])
        said = (f"the room's row gcp-odd-{n} does not name a Google Cloud project id these tools can use, so nothing "
                "is read there; an admin can connect the project again")
        assert odd.said("get", {"resource": "pods"}) == (True, f"k8s.get: {said}")
        assert odd.said("clusters") == (True, f"k8s.clusters: {said}")
        assert odd.google.sent == [] and odd.meta.minted == 0


def test_a_token_is_in_no_answer_no_log_line_and_no_ledger_row(one, caplog):
    caplog.set_level("DEBUG")
    # Google and the cluster are made to say the token back, where an answer would carry what they say.
    one.google.answers[PODS] = status(400, "bad request for ya29.leased-1")
    one.google.answers[f"{GATEWAY}/api/v1/namespaces/web/services"] = status(500, "ya29.leased-1")
    one.google.answers[f"{GATEWAY}/api/v1/namespaces/web/configmaps"] = said_no(403, {"message": "Permission 'gkehub.gateway.get' denied for ya29.leased-1"})
    one.google.answers[f"{GATEWAY}/api/v1/namespaces/web/endpoints"] = status(403, "forbidden: ya29.leased-1")
    one.google.answers[f"{GATEWAY}/api/v1/namespaces/web/events"] = said_no(401)
    one.google.answers[f"{GATEWAY}/api/v1/nodes"] = said_no(503, {"message": "backend error for ya29.leased-1"})
    one.google.answers[f"{GATEWAY}/api/v1/namespaces"] = said_no(400, {"message": "bad request for ya29.leased-1"})
    one.google.answers[LOG] = plain("started\n")
    web = {"namespace": "web"}
    answers = [one.rpc("tools/call", {"name": tool, "arguments": arguments}).text for tool, arguments in (
        ("get", {"resource": "nodes"}), ("get", {"resource": "ns"}),
        ("clusters", {}), ("resources", {}), ("get", {**web, "resource": "pods"}), ("get", {**web, "resource": "services"}),
        ("get", {**web, "resource": "configmaps"}), ("get", {**web, "resource": "endpoints"}), ("get", {**web, "resource": "secrets"}),
        ("get", {**web, "resource": "pods", "cluster": "nowhere"}), ("describe", {**web, "resource": "pods", "name": "web-1"}),
        ("events", web), ("logs", {**web, "pod": "web-1"}))]
    assert "backend error for <token>" in answers[0] and "bad request for <token>" in answers[1]
    assert one.meta.minted == 3 and len(one.google.cluster_calls()) == 13 and len(one.events("tool.refused")) == 2
    everything = "\n".join([*answers, one.written_down(), caplog.text])
    assert "ya29" not in everything and "leased-" not in everything
