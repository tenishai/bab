"""k8s: the workloads on a Google Cloud project's GKE clusters, read through the agent's
own lease on that project.

A cluster is reached through GKE Connect Gateway, with the token of the lease the
Google Cloud toolset takes (tools_gcp.py `Lease`): no kubeconfig, no credential of the
cluster's own. There is no table of clusters. The clusters an agent may read are the
GKE clusters of a project it holds `gcp_gke_workloads_read` on that are registered to a
fleet, read from Google each time (and kept for a minute): the cluster's own
`fleet.membership` is where its gateway address comes from.

That token could ask a cluster for anything its identity may read, so the narrowing is
done here, and none of it is the catalogue's to widen:

- one permission opens every tool, held by its own name or through a level that covers
  it, and holding another Google Cloud permission opens none;
- a kind of object is read only when it is on the list below (`KINDS`). Secrets, service
  accounts and access rules are refused by name; anything else not on the list is
  refused too;
- every request is a GET on an address built from that list and from names held to the
  shape Kubernetes gives a name. A pod's log is the one part of an object that is read.
  Nothing is run, attached to, forwarded or proxied, because no such address is built;
- the same question is asked of the lease before each request, since the lease is what
  the token is for.
"""

from __future__ import annotations

import json
import re
import threading
import time
from dataclasses import dataclass
from typing import Any

from bab.catalogue import Catalogue
from bab.service.rest import (
    ASK,
    MAX_BYTES,
    REDACTED,
    Expired,
    _at,
    _json,
    _lacking,
    _named,
    _or,
    asked_for,
)
from bab.service.tools import (
    OUTPUT_CAP,
    Call,
    Failed,
    Invalid,
    Refused,
    Tool,
    ToolError,
    Toolset,
    ToolsetError,
)
from bab.service.tools_gcp import (
    _IAM_NAMED,
    Lease,
    _forbidden,
    _listed,
    _send,
    answered,
    held_projects,
    project_id,
    project_row,
)

NAME = "k8s"
VENDOR = "gcp"
READ_SCOPE = "k8s:read"
# The one permission that opens these tools. Every tool's card names it.
PERMISSION = "gcp_gke_workloads_read"
OPENED_BY = (PERMISSION,)

CLUSTERS_URL = "https://container.googleapis.com/v1/projects/{project}/locations/-/clusters"
CLUSTERS_FIELDS = "clusters(name,location,status,fleet(membership)),missingZones"
GATEWAY = "https://connectgateway.googleapis.com/v1"
# What the identity behind a connection needs to use a fleet's gateway to read.
GATEWAY_ROLE = "roles/gkehub.gatewayReader"
# The clusters of a project are asked of Google once in this long.
FOUND_SECONDS = 60.0

LIST_DEFAULT = 100
LIST_CAP = 500
EVENTS_DESCRIBED = 25
TAIL_DEFAULT = 200
TAIL_CAP = 2000
# A log is cut to its last bytes, so the newest lines are the ones kept.
LOG_BYTES = 50_000
SINCE_CAP = 7 * 24 * 3600
SELECTOR_MAX = 500
PAGE_TOKEN_MAX = 4000
LAST_APPLIED = "kubectl.kubernetes.io/last-applied-configuration"
NARROW = "ask for fewer with limit, or narrow with a namespace, a label selector or a name"

_CORE = "/api/v1"
_APPS = "/apis/apps/v1"
_BATCH = "/apis/batch/v1"
_NET = "/apis/networking.k8s.io/v1"
_DISCOVERY = "/apis/discovery.k8s.io/v1"
_AUTOSCALING = "/apis/autoscaling/v2"
_POLICY = "/apis/policy/v1"


@dataclass(frozen=True)
class Kind:
    """A kind of object these tools read: where its API is served, its plural name, the
    other names it is asked for by, and whether it lives outside any namespace."""

    api: str
    plural: str
    also: tuple[str, ...] = ()
    cluster_wide: bool = False


# Everything that is read. A kind that is not here is not read: the list is the code's,
# and neither a call nor the catalogue adds to it.
KINDS = (
    Kind(_CORE, "pods", ("pod", "po")),
    Kind(_CORE, "services", ("service", "svc")),
    Kind(_CORE, "endpoints", ("ep",)),
    Kind(_CORE, "configmaps", ("configmap", "cm")),
    Kind(_CORE, "events", ("event", "ev")),
    Kind(_CORE, "nodes", ("node", "no"), cluster_wide=True),
    Kind(_CORE, "namespaces", ("namespace", "ns"), cluster_wide=True),
    Kind(_CORE, "persistentvolumes", ("persistentvolume", "pv"), cluster_wide=True),
    Kind(_CORE, "persistentvolumeclaims", ("persistentvolumeclaim", "pvc")),
    Kind(_APPS, "deployments", ("deployment", "deploy")),
    Kind(_APPS, "replicasets", ("replicaset", "rs")),
    Kind(_APPS, "statefulsets", ("statefulset", "sts")),
    Kind(_APPS, "daemonsets", ("daemonset", "ds")),
    Kind(_BATCH, "jobs", ("job",)),
    Kind(_BATCH, "cronjobs", ("cronjob", "cj")),
    Kind(_NET, "ingresses", ("ingress", "ing")),
    Kind(_NET, "networkpolicies", ("networkpolicy", "netpol")),
    Kind(_DISCOVERY, "endpointslices", ("endpointslice",)),
    Kind(_AUTOSCALING, "horizontalpodautoscalers", ("horizontalpodautoscaler", "hpa")),
    Kind(_POLICY, "poddisruptionbudgets", ("poddisruptionbudget", "pdb")),
)
_BY_NAME = {name: kind for kind in KINDS for name in (kind.plural, *kind.also)}
# Refused by name, in every spelling, so the answer says why: what holds a credential,
# and what says who may do what.
DENIED = frozenset({
    "secrets", "secret",
    "serviceaccounts", "serviceaccount", "sa",
    "roles", "role", "rolebindings", "rolebinding",
    "clusterroles", "clusterrole", "clusterrolebindings", "clusterrolebinding",
})
# The kinds of object an answer is never made of, whatever address answered.
NEVER_ANSWERED = ("Secret", "SecretList")

_RESOURCE_RE = re.compile(r"[A-Za-z][A-Za-z0-9./-]{0,99}")
_LABEL_RE = re.compile(r"[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?")
_SUBDOMAIN_RE = re.compile(r"[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*")
_SUBDOMAIN_MAX = 253
_SELECTOR_RE = re.compile(r"[A-Za-z0-9._/=,!() -]+")
_PAGE_TOKEN_RE = re.compile(r"[A-Za-z0-9_=+/-]+")
_CLUSTER_RE = re.compile(r"[a-z]([-a-z0-9]{0,38}[a-z0-9])?")
_PLACE_RE = re.compile(r"[a-z]([a-z0-9-]{0,30}[a-z0-9])?")
# A fleet membership as a cluster names its own, and the three parts an address is built
# from: the number of the project the fleet is in (which need not be the cluster's own
# project), where the membership is, and its name. Every pattern here is matched whole.
_MEMBERSHIP_RE = re.compile(r"//gkehub\.googleapis\.com/projects/([^/]+)/locations/([^/]+)/memberships/([^/]+)")
_PROJECT_NUMBER_RE = re.compile(r"[1-9][0-9]{0,19}")

NOT_REGISTERED = ("it is not registered to a fleet, so Connect Gateway cannot reach it; someone who manages the "
                  "Google Cloud project can register it")
NOT_READABLE = ("the fleet membership Google lists for it is not one an address can be built from, so it is not "
                "reached; someone who manages the Google Cloud project can check its fleet registration")


# ---- what a call names -------------------------------------------------------------

def kind_of(arguments: dict[str, Any]) -> Kind:
    """The kind of object a call names, when it is one that is read. What holds a
    credential or says who may do what is refused by name, in any spelling: plural,
    singular, short, with its API group after it, or with a part of the object after it."""
    raw = arguments.get("resource")
    if not isinstance(raw, str) or not _RESOURCE_RE.fullmatch(raw.strip()):
        raise Invalid("resource is a kind of object such as pods, deployments or services; k8s.resources lists "
                      "the ones that are read")
    asked = raw.strip().lower()
    if DENIED & set(re.split(r"[./]", asked)):
        raise Refused(f"{asked} is never read through these tools: secrets, service accounts and access rules are "
                      "not; no permission in the room allows it")
    if "/" in asked:
        raise Refused(f"{asked} names a part of an object. These tools read whole objects, and a pod's log through "
                      "k8s.logs; nothing is run, attached to, forwarded or proxied, and no permission in the room "
                      "allows it")
    hit = _BY_NAME.get(asked)
    if hit is None:
        raise Refused(f"{asked} is not a kind of object these tools read; k8s.resources lists the ones they do")
    return hit


def _name(arguments: dict[str, Any], key: str, what: str, *, label: bool = False) -> str:
    """A name a call wrote, held to the shape Kubernetes gives a name, or "" for none.
    It goes into an address, so nothing else is taken."""
    raw = arguments.get(key)
    if raw is None or raw == "":
        return ""
    ok = isinstance(raw, str) and (_LABEL_RE.fullmatch(raw) if label else
                                   len(raw) <= _SUBDOMAIN_MAX and _SUBDOMAIN_RE.fullmatch(raw))
    if not ok:
        raise Invalid(f"{key} is {what}: lower-case letters, digits and -" + ("" if label else " and .")
                      + ", starting and ending with a letter or a digit")
    return raw


def _selector(arguments: dict[str, Any]) -> str:
    raw = arguments.get("selector")
    if raw is None or raw == "":
        return ""
    if not isinstance(raw, str) or len(raw) > SELECTOR_MAX or not _SELECTOR_RE.fullmatch(raw):
        raise Invalid("selector is a label selector such as app=web,tier!=cache: letters, digits and . _ / = , ! ( ) "
                      "- and spaces")
    return raw.strip()


def _page_token(arguments: dict[str, Any]) -> str:
    raw = arguments.get("page_token")
    if raw is None or raw == "":
        return ""
    if not isinstance(raw, str) or len(raw) > PAGE_TOKEN_MAX or not _PAGE_TOKEN_RE.fullmatch(raw):
        raise Invalid("page_token is the metadata.continue of the answer before")
    return raw


def _count(arguments: dict[str, Any], key: str, default: int, cap: int) -> int:
    try:
        n = int(arguments.get(key) or default)
    except (TypeError, ValueError):
        n = default
    return max(1, min(n, cap))


def _where(arguments: dict[str, Any]) -> tuple[str, str]:
    """The cluster a call names and, when it names one, the location: `(cluster, location)`,
    each "" for none."""
    cluster, place = arguments.get("cluster"), arguments.get("location")
    if cluster not in (None, "") and not (isinstance(cluster, str) and _CLUSTER_RE.fullmatch(cluster)):
        raise Invalid("cluster is the name of a GKE cluster, as k8s.clusters lists it")
    if place not in (None, "") and not (isinstance(place, str) and _PLACE_RE.fullmatch(place)):
        raise Invalid("location is the region or zone of the cluster, as k8s.clusters lists it, e.g. us-central1")
    return cluster or "", place or ""


# ---- which project, and which of its clusters --------------------------------------

def _not_held(call: Call | None, tool: str, where: str) -> Refused:
    return _lacking(getattr(call, "catalogue", None), f"{NAME}.{tool}", [PERMISSION], where)


def _on_no_project(call: Call) -> str:
    """The sentence for an agent that holds the permission nowhere, naming what its owner
    can ask for: the permission where it is still offered, and the levels that cover it."""
    return f"{call.agent} holds {_or(asked_for(call.catalogue, [PERMISSION]))} on no Google Cloud project; {ASK}"


def opening(call: Call) -> list[dict]:
    """The Google Cloud projects whose clusters the agent may read: the rows it holds the
    one permission on, by its own name or through a level that covers it (a row's
    `expanded`). Holding anything else on a project does not put it here."""
    return [row for row in held_projects(call) if PERMISSION in row["expanded"]]


def _row(call: Call, tool: str) -> dict:
    """The project a call is for. Named, it is settled the way the Google Cloud toolset
    settles it (`project_row`). Not named, it is the one project the agent holds the
    permission on. Either way a row that does not carry the permission is refused here,
    before any lease."""
    if str(call.arguments.get("project") or "").strip():
        row = project_row(call)
    else:
        mine = opening(call)
        if not mine:
            raise Refused(_on_no_project(call))
        if len(mine) > 1:
            raise Refused(f"{call.agent} may read clusters on more than one Google Cloud project, so name one as "
                          f"project: {_listed(mine)}")
        row = mine[0]
    call.integration = row["id"]
    if PERMISSION not in row["expanded"]:
        raise _not_held(call, tool, row["id"])
    return row


@dataclass(frozen=True)
class Cluster:
    """One GKE cluster of a project, as Google lists it. `base` is its Connect Gateway
    address, or "" when it has none, and then `why` says so."""

    name: str
    location: str
    status: str = ""
    base: str = ""
    fleet: str = ""  # the number of the project the fleet is in, as the membership names it
    why: str = ""

    def shown(self) -> dict:
        return {"cluster": self.name, "location": self.location, **({"status": self.status} if self.status else {}),
                "reachable": bool(self.base), **({} if self.base else {"why": self.why})}


def gateway_address(membership: Any) -> tuple[str, str] | None:
    """The Connect Gateway address of a fleet membership, and the number of the project its
    fleet is in: `(address, project number)`. None unless the membership is exactly the
    resource name Google gives one, `//gkehub.googleapis.com/projects/<number>/locations/
    <location>/memberships/<name>`, and each of its three parts is what that part can be:
    an address is built from nothing else."""
    hit = _MEMBERSHIP_RE.fullmatch(membership) if isinstance(membership, str) else None
    if hit is None:
        return None
    project, place, name = hit.groups()
    if not (_PROJECT_NUMBER_RE.fullmatch(project) and _PLACE_RE.fullmatch(place) and _LABEL_RE.fullmatch(name)):
        return None
    return f"{GATEWAY}/projects/{project}/locations/{place}/gkeMemberships/{name}", project


def _cluster(raw: dict) -> Cluster | None:
    name, place, status = raw.get("name"), raw.get("location"), raw.get("status")
    if not (isinstance(name, str) and _CLUSTER_RE.fullmatch(name) and isinstance(place, str)
            and _PLACE_RE.fullmatch(place)):
        return None
    status = status if isinstance(status, str) and re.fullmatch(r"[A-Z_]{1,40}", status) else ""
    fleet = raw.get("fleet")
    membership = fleet.get("membership") if isinstance(fleet, dict) else None
    if not membership:
        # A cluster that is in no fleet has no `fleet` at all.
        return Cluster(name, place, status, why=NOT_REGISTERED)
    reached = gateway_address(membership)
    if reached is None:
        return Cluster(name, place, status, why=NOT_READABLE)
    return Cluster(name, place, status, base=reached[0], fleet=reached[1])


# What Google listed, by `(integration, project)`: `(when, clusters)`. It is the project's
# list, the same whoever asks, and it is read only through `found`, which asks the lease
# first: an agent whose lease does not grant the permission is never answered from it.
_seen: dict[tuple[str, str], tuple[float, tuple[Cluster, ...]]] = {}
_seen_lock = threading.Lock()
_tick = time.monotonic


def _granted(call: Call | None, tool: str, lease: Lease) -> None:
    """The lease is what the token is for, and the token could read more than the lease
    grants. So each request is decided on what the lease granted."""
    if PERMISSION not in lease.granted:
        raise _not_held(call, tool, lease.where)


def found(call: Call, tool: str, lease: Lease) -> tuple[Cluster, ...]:
    """The GKE clusters of the lease's project, in name order: from what was listed in the
    last minute, or from Google with the lease's token."""
    _granted(call, tool, lease)
    key, at = (lease.where, lease.project), _tick()
    with _seen_lock:
        hit = _seen.get(key)
    if hit is not None and at - hit[0] < FOUND_SECONDS:
        return hit[1]
    asked = _at(call, "the project's clusters", lease, PERMISSION)
    url = CLUSTERS_URL.replace("{project}", lease.project)
    data = answered(*_send("GET", url, [("fields", CLUSTERS_FIELDS)], lease.token, None), asked, lease.token)
    listed = data.get("clusters") if isinstance(data, dict) else None
    clusters = [c for c in (_cluster(raw) for raw in (listed or []) if isinstance(raw, dict)) if c is not None]
    out = tuple(sorted(clusters, key=lambda c: (c.name, c.location)))
    with _seen_lock:
        for old in [k for k, (taken, _) in _seen.items() if at - taken >= FOUND_SECONDS]:
            _seen.pop(old, None)
        _seen[key] = (at, out)
    return out


def _forget(lease: Lease) -> None:
    with _seen_lock:
        _seen.pop((lease.where, lease.project), None)


def _names(clusters) -> str:
    return ", ".join(f"{c.name} ({c.location})" for c in clusters)


def pick(clusters: tuple[Cluster, ...], cluster: str, place: str, where: str) -> Cluster:
    """The cluster a call is for: the one named, or the one cluster that can be reached
    when it names none."""
    reach = [c for c in clusters if c.base]
    if not cluster:
        if len(reach) == 1 and place in ("", reach[0].location):
            return reach[0]
        if reach:
            raise Refused(f"you can reach more than one cluster on {where}, so name one as cluster: {_names(reach)}")
        if clusters:
            raise Failed(f"none of the GKE clusters of {where} ({_names(clusters)}) is registered to a fleet, so "
                         "Connect Gateway cannot reach them; someone who manages the Google Cloud project can "
                         "register them")
        raise Failed(f"Google lists no GKE cluster on {where}")
    named = [c for c in clusters if c.name == cluster and place in ("", c.location)]
    if not named:
        can = f"you can reach: {_names(reach)}" if reach else "you can reach none there"
        raise Refused(f"{cluster} is not a cluster you can reach on {where}; {can}")
    if len(named) > 1:
        raise Refused(f"{where} has more than one cluster called {cluster}, so name its location: {_names(named)}")
    if not named[0].base:
        raise Failed(f"{cluster} on {where} cannot be read: {named[0].why}")
    return named[0]


# ---- one request to a cluster ------------------------------------------------------

def _refused_by(data: Any, token: str) -> tuple[str, str]:
    """Who said no, and what it said: `("gateway" | "cluster" | "", message)`. Google's
    own services answer `{"error": {...}}`; a Kubernetes API server answers a `Status`."""
    if isinstance(data, dict) and isinstance(data.get("error"), dict):
        return "gateway", str(data["error"].get("message") or "").replace(token, "<token>")
    if isinstance(data, dict) and data.get("kind") == "Status":
        return "cluster", str(data.get("message") or "").replace(token, "<token>")
    return "", ""


def _denied(side: str, data: Any, message: str, what: str, cluster: Cluster, call: Call, lease: Lease) -> Failed:
    """A 403 as one sentence that says whose move it is, as far as the answer tells. The
    room's check has passed by now, so what is missing is on the other side: the identity
    behind the connection may not use the fleet's gateway, or the cluster's own access
    rules do not let it read this. The identity is not named back."""
    if side == "gateway":
        err = data["error"]
        details = [d for d in (err.get("details") or []) if isinstance(d, dict)]
        reasons = {str(d.get("reason") or "") for d in (*details, *(e for e in (err.get("errors") or [])
                                                                    if isinstance(e, dict)))}
        if reasons & {"SERVICE_DISABLED", "accessNotConfigured"}:
            return _forbidden(err, message, _at(call, what, lease, PERMISSION))
        lacking = next((hit.group(1) for hit in (p.search(message) for p in _IAM_NAMED) if hit), "")
        lacks = f" (it lacks {lacking[:100]})" if lacking else ""
        return Failed(f"Connect Gateway refused {what} on {cluster.name}: the identity the room uses on {lease.where} "
                      f"may not use the gateway of the fleet in project {cluster.fleet}{lacks}. It needs "
                      f"{GATEWAY_ROLE} there; someone who manages that project can grant it. This is not about "
                      "what you hold", "denied")
    if side == "cluster":
        return Failed(f"cluster {cluster.name} refused {what}: its own access rules do not let the identity the room "
                      f"uses on {lease.where} read that. It needs read access inside the cluster, from a role "
                      "binding there or a Google Cloud role that carries it; someone who manages the cluster can "
                      "grant it. This is not about what you hold", "denied")
    return Failed(f"{what} on {cluster.name} was refused, and the answer did not say by which side: the identity "
                  f"the room uses on {lease.where} may lack {GATEWAY_ROLE} on the fleet's project, or read access "
                  "inside the cluster; its owner can check", "denied")


def ask(call: Call, tool: str, lease: Lease, cluster: Cluster, path: str, pairs: list[tuple[str, str]], what: str, *,
        text: bool = False) -> Any:
    """One GET on one cluster through Connect Gateway: its answer as JSON, or as text for
    a log. `path` is built by the caller from `KINDS` and names it has checked."""
    _granted(call, tool, lease)
    status, content_type, raw = _send("GET", f"{cluster.base}{path}", pairs, lease.token, None,
                                      accept="*/*" if text else "application/json", narrow=NARROW)
    data = _json(content_type, raw)
    if 200 <= status < 300:
        if text:
            return raw.decode("utf-8", "replace")
        if data is None:
            form = content_type.split(";")[0].strip()[:60] or "no content type"
            raise Failed(f"{cluster.name} answered {what} with {form}, not JSON, and it was not read")
        if isinstance(data, dict) and data.get("kind") in NEVER_ANSWERED:
            raise Failed(f"{cluster.name} answered {what} with a secret, which is never returned")
        return data
    if 300 <= status < 400:
        raise Failed(f"{cluster.name} answered {what} with a redirect, which is not followed")
    side, message = _refused_by(data, lease.token)
    if status == 401:
        if side == "cluster":
            raise Failed(f"cluster {cluster.name} did not take the identity the room uses on {lease.where}; "
                         "someone who manages the cluster can check how it signs callers in")
        raise Expired(f"the hour's lease on {lease.where} ended mid-call; try again")
    if status == 403:
        raise _denied(side, data, message, what, cluster, call, lease)
    if status == 404:
        if side == "gateway":
            _forget(lease)
            raise Failed(f"Connect Gateway does not know the fleet membership of {cluster.name}; its registration "
                         "may have changed, so ask again in a moment")
        raise Failed(f"{what} was not found on {cluster.name}: it is not there, or the namespace is wrong")
    if status == 429:
        raise Failed("the rate limit was reached; wait before asking again")
    if status == 400:
        raise Invalid(f"{cluster.name} could not read {what}: {message[:400] or 'it did not say why'}")
    raise Failed(f"{cluster.name} answered {what} with HTTP {status}" + (f": {message[:400]}" if message else ""))


class Reach:
    """One call's way to a cluster: the project's row, the lease on it, and the cluster
    named. `read` sends one request; `run` runs a whole tool, and once more on a new lease
    when Google says the token has ended, deciding again on what that lease granted."""

    def __init__(self, call: Call, tool: str):
        self.call, self.tool = call, tool
        self.cluster_asked, self.place_asked = _where(call.arguments)
        self.row = _row(call, tool)
        self.lease = Lease(call, self.row, project_id(self.row))
        self.cluster: Cluster | None = None

    def read(self, path: str, pairs: list[tuple[str, str]], what: str, *, text: bool = False) -> Any:
        if self.cluster is None:
            clusters = found(self.call, self.tool, self.lease)
            self.cluster = pick(clusters, self.cluster_asked, self.place_asked, self.lease.where)
        return ask(self.call, self.tool, self.lease, self.cluster, path, pairs, what, text=text)

    def run(self, once):
        def again():
            self.cluster = None
            return once()
        return self.lease.ask(again)


# ---- the answer --------------------------------------------------------------------

def _without_env_values(value: Any) -> Any:
    """`value` with the value of every environment variable written into a container
    left out. The name stays, and so does a reference (`valueFrom`), which says where
    the value is kept and not what it is."""
    if isinstance(value, dict):
        return {key: ([{**entry, "value": REDACTED} if isinstance(entry, dict) and "value" in entry else entry
                       for entry in inner] if key == "env" and isinstance(inner, list)
                      else _without_env_values(inner))
                for key, inner in value.items()}
    if isinstance(value, list):
        return [_without_env_values(inner) for inner in value]
    return value


def trimmed(value: Any) -> Any:
    """An object, or a list's objects, without what only a controller reads (the record
    of which manager set which field, and the copy of the whole object that `kubectl apply`
    keeps in an annotation) and without the values of the environment variables written
    into its containers. Nothing else is taken out or changed."""
    if not isinstance(value, dict):
        return value
    meta = value.get("metadata")
    if isinstance(meta, dict):
        meta = {k: v for k, v in meta.items() if k != "managedFields"}
        notes = meta.get("annotations")
        if isinstance(notes, dict) and LAST_APPLIED in notes:
            meta["annotations"] = {k: v for k, v in notes.items() if k != LAST_APPLIED}
        value = {**value, "metadata": meta}
    if isinstance(value.get("items"), list):
        return {**value, "items": [trimmed(item) for item in value["items"]]}
    return _without_env_values(value)


def fitted(answer: dict) -> str:
    """An answer as the text an agent reads. A list too long for a turn is cut to the
    objects that fit, whole, and says how many; its token for the next page is dropped,
    since following it would skip the ones left out. Anything else too long is its head."""
    text = json.dumps(answer)
    if len(text) <= OUTPUT_CAP:
        return text
    items = answer.get("items")
    if isinstance(items, list) and items:
        meta = answer.get("metadata")
        rest = {**answer, **({"metadata": {k: v for k, v in meta.items() if k != "continue"}}
                             if isinstance(meta, dict) else {})}

        def cut(n: int) -> str:
            return json.dumps({**rest, "items": items[:n], "truncated": True, "shown": n, "of": len(items),
                               "note": f"the answer was too long: {n} of {len(items)} are shown; {NARROW}"})

        low, high = 0, len(items) - 1
        while low < high:
            mid = (low + high + 1) // 2
            low, high = (mid, high) if len(cut(mid)) <= OUTPUT_CAP else (low, mid - 1)
        if len(cut(low)) <= OUTPUT_CAP:
            return cut(low)
    out = {"truncated": True, "characters": len(text), "note": f"the answer was too long and was cut; {NARROW}", "head": ""}
    out["head"] = text[:max(0, OUTPUT_CAP - len(json.dumps(out)) - 2000)]
    while len(json.dumps(out)) > OUTPUT_CAP and out["head"]:
        out["head"] = out["head"][:len(out["head"]) * 3 // 4]
    return json.dumps(out)


def _event(raw: dict) -> dict:
    """An event as the few things read off it."""
    about = raw.get("involvedObject") if isinstance(raw.get("involvedObject"), dict) else {}
    source = raw.get("source") if isinstance(raw.get("source"), dict) else {}
    return {"time": raw.get("lastTimestamp") or raw.get("eventTime") or raw.get("firstTimestamp"),
            "type": raw.get("type"), "reason": raw.get("reason"), "message": raw.get("message"),
            "count": raw.get("count"),
            "object": {k: about.get(k) for k in ("kind", "namespace", "name") if about.get(k)},
            **({"from": source.get("component")} if source.get("component") else {})}


def _events(data: Any) -> list[dict]:
    """A list of events, newest first."""
    raw = [e for e in ((data.get("items") if isinstance(data, dict) else None) or []) if isinstance(e, dict)]
    return sorted((_event(e) for e in raw), key=lambda e: str(e["time"] or ""), reverse=True)


def _events_path(namespace: str) -> str:
    return f"{_CORE}/namespaces/{namespace}/events" if namespace else f"{_CORE}/events"


def _path(kind: Kind, namespace: str, name: str = "") -> str:
    """The address of a kind of object, or of one object, under a cluster. A kind that
    lives outside any namespace is read there, whatever namespace a call names."""
    base = f"{kind.api}/{kind.plural}" if kind.cluster_wide or not namespace else \
        f"{kind.api}/namespaces/{namespace}/{kind.plural}"
    return f"{base}/{name}" if name else base


def _one(kind: Kind, namespace: str, name: str) -> None:
    if name and not kind.cluster_wide and not namespace:
        raise Invalid(f"namespace is needed to read one of the {kind.plural} by name")


# ---- the tools ---------------------------------------------------------------------

def clusters(call: Call) -> dict[str, Any]:
    """The GKE clusters the agent may read: each project it holds the permission on, and
    that project's clusters as Google lists them. No call is made to any cluster."""
    call.operation = "clusters"
    if str(call.arguments.get("project") or "").strip():
        rows = [_row(call, "clusters")]
    else:
        rows = opening(call)
    if not rows:
        return {"projects": [], "note": _on_no_project(call)}
    out = []
    for row in rows:
        entry = {"project": row["key"] or None, "integration": row["id"], "name": row["name"]}
        try:
            lease = Lease(call, row, project_id(row))
            listed = lease.ask(lambda lease=lease: found(call, "clusters", lease))
            entry["clusters"] = [c.shown() for c in listed]
        except ToolError as exc:
            if len(rows) == 1:
                raise
            entry["problem"] = str(exc)
        out.append(entry)
    return {"projects": out,
            "note": "name a cluster as cluster on k8s.get, k8s.logs, k8s.events and k8s.describe (and its project "
                    "when you hold more than one); a cluster that is not reachable says why"}


def resources(call: Call) -> dict[str, Any]:
    """The kinds of object that are read, and the ones that never are. No call is made."""
    call.operation = "resources"
    by_api: dict[str, list[dict]] = {}
    for kind in KINDS:
        by_api.setdefault(kind.api, []).append({"resource": kind.plural, "also": list(kind.also),
                                                "namespaced": not kind.cluster_wide})
    return {"read": by_api, "never_read": sorted(DENIED),
            "note": "any kind not listed under read is refused, and so is any part of an object but a pod's log "
                    "(k8s.logs); nothing is run, attached to, forwarded or proxied"}


def get(call: Call) -> str:
    """One object by name, or one page of a kind of object."""
    arguments = call.arguments
    kind = kind_of(arguments)
    call.operation = f"get {kind.plural}"
    namespace = _name(arguments, "namespace", "a namespace", label=True)
    name = _name(arguments, "name", "the name of an object")
    selector, page = _selector(arguments), _page_token(arguments)
    limit = _count(arguments, "limit", LIST_DEFAULT, LIST_CAP)
    _one(kind, namespace, name)
    reach = Reach(call, "get")
    # One object is not a list: a selector, a limit and a page mean nothing there.
    pairs = [] if name else [*([("labelSelector", selector)] if selector else []), ("limit", str(limit)),
                             *([("continue", page)] if page else [])]
    what = f"{kind.plural} {name}" if name else kind.plural
    return fitted(trimmed(reach.run(lambda: reach.read(_path(kind, namespace, name), pairs, what))))


def logs(call: Call) -> str:
    """The last lines of one container's log, as text."""
    arguments = call.arguments
    call.operation = "logs"
    namespace = _name(arguments, "namespace", "the pod's namespace", label=True)
    pod = _name(arguments, "pod", "the name of a pod")
    container = _name(arguments, "container", "the name of a container in the pod", label=True)
    if not namespace or not pod:
        raise Invalid("logs needs both namespace and pod")
    tail = _count(arguments, "tail", TAIL_DEFAULT, TAIL_CAP)
    since = arguments.get("since_seconds")
    if since not in (None, "") and (isinstance(since, bool) or not isinstance(since, int)
                                    or not 1 <= since <= SINCE_CAP):
        raise Invalid(f"since_seconds is a whole number of seconds, at most {SINCE_CAP} (7 days); leave it out to "
                      "read the last lines whenever they were written")
    previous = arguments.get("previous")
    if previous not in (None, True, False):
        raise Invalid("previous is true or false")
    # The cluster stops at just under what one answer may be, so a log is never refused for
    # its size; it is cut again here to its last bytes.
    asked_bytes = MAX_BYTES - 4096
    pairs = [("tailLines", str(tail)), ("limitBytes", str(asked_bytes)),
             *([("container", container)] if container else []),
             *([("sinceSeconds", str(since))] if since else []), *([("previous", "true")] if previous else [])]
    reach = Reach(call, "logs")
    path = f"{_CORE}/namespaces/{namespace}/pods/{pod}/log"
    text = reach.run(lambda: reach.read(path, pairs, f"the log of pod {pod}", text=True))
    stopped = len(text.encode("utf-8")) >= asked_bytes
    lines = text.splitlines()[-tail:]
    kept = "\n".join(lines).encode("utf-8")
    cut = len(kept) > LOG_BYTES
    if cut:
        # The first line left may be the end of a longer one, so it goes too.
        lines = kept[-LOG_BYTES:].decode("utf-8", "ignore").split("\n")[1:]
    notes = [*(["the log was cut to its last bytes; ask for fewer lines with tail, or a shorter since_seconds"]
               if cut else []),
             *(["the cluster stopped before the newest line; ask for fewer lines with tail"] if stopped else [])]
    if not lines:
        notes.append("no log lines")
    return "\n".join([*(f"[{note}]" for note in notes), *lines])


def events(call: Call) -> str:
    """Events of a cluster or a namespace, newest first, or the ones about one object."""
    arguments = call.arguments
    call.operation = "events"
    namespace = _name(arguments, "namespace", "a namespace", label=True)
    about = _name(arguments, "object", "the name of the object the events are about")
    limit = _count(arguments, "limit", LIST_DEFAULT, LIST_CAP)
    page = _page_token(arguments)
    pairs = [("limit", str(limit)), *([("fieldSelector", f"involvedObject.name={about}")] if about else []),
             *([("continue", page)] if page else [])]
    reach = Reach(call, "events")
    data = reach.run(lambda: reach.read(_events_path(namespace), pairs, "events"))
    meta = data.get("metadata") if isinstance(data, dict) and isinstance(data.get("metadata"), dict) else {}
    listed = _events(data)
    return fitted({"items": listed, "count": len(listed),
                   **({"metadata": {"continue": meta["continue"]}} if meta.get("continue") else {})})


def describe(call: Call) -> str:
    """One object, and the events about it."""
    arguments = call.arguments
    kind = kind_of(arguments)
    call.operation = f"describe {kind.plural}"
    namespace = _name(arguments, "namespace", "a namespace", label=True)
    name = _name(arguments, "name", "the name of an object")
    if not name:
        raise Invalid("describe needs the name of one object; k8s.get lists a kind")
    _one(kind, namespace, name)
    reach = Reach(call, "describe")
    within = "" if kind.cluster_wide else namespace
    pairs = [("limit", str(EVENTS_DESCRIBED)), ("fieldSelector", f"involvedObject.name={name}")]

    def once() -> dict:
        found_object = trimmed(reach.read(_path(kind, namespace, name), [], f"{kind.plural} {name}"))
        try:
            about = {"events": _events(reach.read(_events_path(within), pairs, "events"))}
        except (Expired, Refused):
            raise
        except ToolError as exc:
            # The object was read. Its events are a second question, and one the cluster does
            # not answer is said beside the object, not instead of it.
            about = {"events": [], "events_not_read": str(exc)}
        return {"object": found_object, **about}

    return fitted(reach.run(once))


def ready(cat: Catalogue | None = None) -> None:
    """Whether this toolset can run here: the catalogue has to have the permission that
    opens it, as a Google Cloud one, or no agent could ever be granted it."""
    if cat is None:
        return
    action = cat.action(PERMISSION)
    if action is None or action.vendor != VENDOR:
        raise ToolsetError(f"BAB_TOOLS names k8s, and the catalogue has no Google Cloud permission {PERMISSION}, "
                           "which is what opens it")


_PROJECT = {"type": "string", "description": "The Google Cloud project the cluster is in: its project id, or the name "
                                             "the room knows it by. Optional when you hold the permission on one "
                                             "project; k8s.clusters lists them."}
_CLUSTER = {"type": "string", "description": "The GKE cluster's name, as k8s.clusters lists it. Optional when you can "
                                             "reach exactly one."}
_LOCATION = {"type": "string", "description": "The cluster's region or zone. Only needed when two clusters of the "
                                              "project have the same name."}
_TARGET = {"project": _PROJECT, "cluster": _CLUSTER, "location": _LOCATION}
_RESOURCE = {"type": "string", "description": "The kind of object, e.g. pods, deployments, services, nodes; "
                                              "k8s.resources lists the ones that are read."}
_PAGE = {"type": "string", "description": "The metadata.continue of the answer before, with every other argument the "
                                          "same."}


def _tool(name: str, description: str, properties: dict, run, required: tuple[str, ...] = ()) -> Tool:
    schema = {"type": "object", "properties": properties, **({"required": list(required)} if required else {})}
    return Tool(name=name, description=description, input_schema=schema, run=_named(name, run, NAME),
                permissions=OPENED_BY)


# One permission opens every tool, and no other Google Cloud permission opens any. Which
# project and which cluster a call may read is decided on each call.
TOOLSET = Toolset(
    name=NAME, vendor=VENDOR, scope=READ_SCOPE,
    description="Read-only Kubernetes on a Google Cloud project's GKE clusters, through Connect Gateway: the "
                f"workloads of the clusters of a project the calling agent holds {PERMISSION} on, each call on an "
                "hour's lease minted for that agent. Only the kinds of object on a fixed list are read. Secrets, "
                "service accounts and access rules never are, and nothing is run or changed.",
    tools=(
        _tool("clusters",
              "The GKE clusters you may read: for each Google Cloud project you hold the permission on, its "
              "clusters with their location and whether they can be reached (a cluster has to be registered to a "
              "fleet). Read this before the other tools. No call is made to any cluster.",
              {"project": _PROJECT}, clusters),
        _tool("get",
              "Read Kubernetes objects of one kind in a cluster: one object by name, or a page of them, in one "
              "namespace or in all. Answers Kubernetes' own JSON. Page with page_token: a list's "
              "metadata.continue is the next one.",
              {**_TARGET, "resource": _RESOURCE,
               "namespace": {"type": "string", "description": "The namespace. Leave out for every namespace, or "
                                                              "for a kind that lives outside one (nodes)."},
               "name": {"type": "string", "description": "One object's name. Leave out to list."},
               "selector": {"type": "string", "description": "A label selector for a list, e.g. app=web."},
               "limit": {"type": "integer", "description": f"Most objects in a list (default {LIST_DEFAULT}, at "
                                                           f"most {LIST_CAP})."},
               "page_token": _PAGE},
              get, ("resource",)),
        _tool("logs",
              f"The last lines of a container's log in a pod, as text: {TAIL_DEFAULT} lines unless asked, at most "
              f"{TAIL_CAP}, cut to the last {LOG_BYTES // 1000} kB.",
              {**_TARGET,
               "namespace": {"type": "string", "description": "The pod's namespace."},
               "pod": {"type": "string", "description": "The pod's name."},
               "container": {"type": "string", "description": "The container. Leave out when the pod has one."},
               "tail": {"type": "integer", "description": f"How many lines from the end (default {TAIL_DEFAULT}, "
                                                          f"at most {TAIL_CAP})."},
               "since_seconds": {"type": "integer", "description": "Only lines written in the last this many "
                                                                   f"seconds (at most {SINCE_CAP})."},
               "previous": {"type": "boolean", "description": "The log of the container's run before this one, "
                                                              "for a container that restarted."}},
              logs, ("namespace", "pod")),
        _tool("events",
              "Kubernetes events in a cluster, newest first: every namespace or one, and with object, only the "
              "ones about the object of that name. Each is its time, type, reason, message, count and object.",
              {**_TARGET,
               "namespace": {"type": "string", "description": "The namespace. Leave out for every namespace."},
               "object": {"type": "string", "description": "Only events about the object with this name."},
               "limit": {"type": "integer", "description": f"Most events (default {LIST_DEFAULT}, at most "
                                                           f"{LIST_CAP})."},
               "page_token": _PAGE},
              events),
        _tool("describe",
              "One Kubernetes object and the events about it, in one answer.",
              {**_TARGET, "resource": _RESOURCE,
               "namespace": {"type": "string", "description": "The object's namespace. Leave out for a kind that "
                                                              "lives outside one (nodes)."},
               "name": {"type": "string", "description": "The object's name."}},
              describe, ("resource", "name")),
        _tool("resources",
              "The kinds of Kubernetes object these tools read, by API, and the ones they never read. No call is "
              "made.",
              {}, resources),
    ),
)
