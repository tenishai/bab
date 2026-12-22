"""Changes bab's own tools make over REST on Google Cloud, Azure and Okta: a described
change held to its scope, and the custom change, whose rules are the request's own.

The rooms of tests/test_tools_gcp.py, tests/test_tools_azure.py and tests/test_tools_okta.py,
each over a stand-in for its vendor. The tests read what reached the vendor (method,
address, query, body, whose token), what the agent and the console were answered, and
what the ledger wrote.
"""

import httpx
import pytest
from fastapi.testclient import TestClient

from bab import catalogue, shapes
from bab.service import rest, tools_gcp
from bab.service.app import Settings, create_app
from bab.service.identity import ConsoleAuth, StaticVerifier
from bab.service.ledger import Ledger
from bab.service.minters import GcpMinter
from bab.store import Tuple
from tests import test_tools_azure as azure_room
from tests import test_tools_gcp as gcp_room
from tests import test_tools_gworkspace as workspace_room
from tests import test_tools_okta as okta_room

ADMIN, OWNER, LEDGER = gcp_room.ADMIN, gcp_room.OWNER, gcp_room.LEDGER
CAT = catalogue.load("catalogues/room.yaml")
CUSTOM_FLAG = {"dimension": None, "sentence": "custom change: not one of the room's described changes"}
BODY_FREE = {"dimension": None,
             "sentence": "no body_key named: a call may send any body, less the keys that are never written"}
WHY = "Ledger keeps the records of the services it deploys."
PROJECT = gcp_room.PROD
DNS = f"https://dns.googleapis.com/dns/v1/projects/{PROJECT}"
CHANGER = f"room-changes@{PROJECT}.iam.gserviceaccount.com"
GCP_DNS, GCP_CUSTOM, GCP_READ = "gcp_dns_records_change", "gcp_custom_change", "gcp_all_read"
RECORD = {"name": "app.dev.example.com.", "type": "A", "ttl": 300, "rrdatas": ["192.0.2.10"]}


# ---- the family, with no service ---------------------------------------------------

def test_a_custom_change_is_held_by_its_service_its_methods_its_paths_and_the_keys_of_its_body():
    family, shape = shapes.FAMILIES["rest"], CAT.action(GCP_CUSTOM).shape
    assert shape.bind["custom"] is True and [d.name for d in shape.dimensions] == ["service", "method", "path", "body_key"]
    doc = {"where": {"service": ["compute"], "method": ["POST", "PATCH"],
                     "path": ["zones/us-central1-a/instances/web-1/reset", "zones/*/disks/*"], "body_key": ["labels", "spec.size"]}}

    def fits(method="POST", path="zones/us-central1-a/instances/web-1/reset", body=None, service="compute", **more):
        return family.custom_fits(shape, doc, service=service, method=method, path=path, body=body, **more)

    # The path that names the call's is handed back: it is what goes on record, never the call's own.
    assert fits() == "zones/us-central1-a/instances/web-1/reset"
    assert fits("PATCH", "zones/europe-west1-b/disks/data-1", {"labels": {"team": "sre"}, "spec": {"size": 2}}) == "zones/*/disks/*"
    # Another service, another method, another path, a * that is not one segment, a :verb the path does not write.
    for call in (fits(service="dns"), fits("PUT"), fits(path="zones/us-central1-a/instances/web-2/reset"),
                 fits("PATCH", "zones/a/disks/b/resize"), fits("PATCH", "zones/a/disks/b:setLabels"),
                 fits(path="ZONES/us-central1-a/instances/web-1/reset")):
        assert call is None
    assert fits(path="ZONES/us-central1-a/instances/web-1/reset", loose=True)
    # A key the scope does not name, at the top or inside one it names in part; a list is read through.
    assert fits("PATCH", "zones/a/disks/b", {"labels": [{"team": "sre"}]}) == "zones/*/disks/*"
    assert fits("PATCH", "zones/a/disks/b", {"labels": {}, "name": "x"}) is None
    assert fits("PATCH", "zones/a/disks/b", {"spec": {"size": 2, "type": "ssd"}}) is None
    # A scope that names no key holds no body.
    free = {"where": {**doc["where"], "body_key": []}}
    assert family.custom_fits(shape, free, service="compute", method="PATCH", path="zones/a/disks/b", body={"any": 1})
    # What a request may not name as a path or a key, each as the end of a sentence.
    assert [family.custom_problem(p) for p in ("zones/*/instances/*", "instances/web-1:reset", "*:reset")] == [None, None, None]
    assert "is not a path under the service's base" in family.custom_problem("/zones/a")
    assert "is not a path under the service's base" in family.custom_problem("zones/a?x=1")
    assert family.custom_problem("zones/**").startswith("holds **")
    assert family.custom_problem("zones/us-*/instances").startswith("holds a * beside other text")
    assert family.custom_problem("serviceAccounts/x/keys") == "names keys, which is never opened"
    assert family.key_problem("spec.replicas") is None and "is not a key of a body" in family.key_problem("a b")
    assert family.key_problem("profile.login").startswith("is never written")


def test_a_pattern_may_pin_a_star_and_a_rule_with_fewer_stars_is_pinned_by_the_first_dimensions():
    family, shape = shapes.FAMILIES["rest"], CAT.action(GCP_DNS).shape
    assert shape.bind == {"path": ["managed_zone", "record_name", "record_type"], "text": "", "unbounded": [],
                          "body": {"name": "record_name", "type": "record_type"}, "table": ""}
    doc = {"where": {"managed_zone": ["my-zone"], "record_name": ["app.dev.example.com.", "*.lab.example.com."],
                     "record_type": ["A", "CNAME"]}}

    def fits(rule, stars, body):
        return family.fits(shape, doc, rule=rule, stars=stars, text=None, body=body)

    made, updated = "POST managedZones/*/rrsets", "PATCH managedZones/*/rrsets/*/*"
    assert fits(made, ("my-zone",), RECORD) and fits(updated, ("my-zone", "app.dev.example.com.", "A"), RECORD)
    # A value with a * of its own stands for any text there, in a path and in a body.
    wild = {**RECORD, "name": "db.lab.example.com.", "type": "CNAME"}
    assert fits(made, ("my-zone",), wild) and fits(updated, ("my-zone", "db.lab.example.com.", "CNAME"), wild)
    # Another zone, a name or a type that was not asked for, in the path or in the body.
    assert not fits(made, ("other-zone",), RECORD)
    assert not fits(made, ("my-zone",), {**RECORD, "name": "www.example.com."})
    assert not fits(made, ("my-zone",), {**RECORD, "type": "TXT"})
    assert not fits(updated, ("my-zone", "www.example.com.", "A"), RECORD)
    assert not fits(updated, ("my-zone", "app.dev.example.com.", "MX"), RECORD)


# ---- Google Cloud ------------------------------------------------------------------

class Identity:
    """The metadata server and Google's credentials API as the GcpMinter's `http`: bab's
    own token, and a token for whichever service account it asks to be."""

    def __init__(self):
        self.asked: list[str] = []

    def __call__(self, method, url, headers, body):
        if url.startswith("http://metadata.google.internal/"):
            return 200, {"access_token": "ya29.own", "expires_in": 3600, "token_type": "Bearer"}
        assert url.startswith("https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/"), url
        account = url.rsplit("/", 1)[-1].removesuffix(":generateAccessToken")
        self.asked.append(account)
        return 200, {"accessToken": f"ya29.as-{account}"}


def google_cloud(monkeypatch, *, changer: str | None = CHANGER) -> gcp_room.Room:
    """Google Cloud connected for reading, with or without an identity for changes, `ledger`
    holding the read level there, and two managed zones in the project."""
    clock = {"now": gcp_room.T0}
    store = gcp_room.ClosingStore({Tuple("user:kyle@example.com", "member", "team:admins"),
                                   Tuple("team:sre", "team", "agent:ledger")})
    identity, google, ledger = Identity(), gcp_room.Google(), Ledger()
    monkeypatch.setattr(tools_gcp, "TRANSPORT", httpx.MockTransport(google))
    monkeypatch.setattr(tools_gcp, "_now", lambda: clock["now"])
    monkeypatch.setattr(gcp_room.tools, "RECHECK_SECONDS", 0)
    verifier = StaticVerifier({"ledger-token": "ledger"})
    app = create_app(store, CAT, ledger, verifier, ConsoleAuth("console-secret"),
                     {"gcp": GcpMinter(http=identity, now=lambda: clock["now"].timestamp())},
                     Settings(room="acme", admin_team="admins", security_team="security", now=lambda: clock["now"]),
                     proxy_verifier=verifier, toolsets=(tools_gcp.TOOLSET,))
    r = gcp_room.Room(TestClient(app), store, identity, google, ledger, clock)
    spec = {"project": PROJECT, "name": "Production", **({"change_service_account": changer} if changer else {})}
    assert r.c.put("/integrations/gcp-prod", json={"vendor": "gcp", "spec": spec, "ceiling": [GCP_READ]},
                   headers=ADMIN).status_code == 200
    r.grant("ledger", "gcp-prod", [GCP_READ])
    zones = [{"name": "my-zone", "dnsName": "example.com."}, {"name": "other-zone", "dnsName": "example.org."}]
    google.answers.update({f"{DNS}/managedZones": {"managedZones": zones},
                           **{f"{DNS}/managedZones/{z['name']}": z for z in zones},
                           f"{DNS}/managedZones/gone-zone": gcp_room.said_no(404, {"message": "not found"})})
    return r


def check(r, integration, shape, scope, **more):
    out = r.c.post("/requests/check", json={"agent": "ledger", "integration": integration, "shape": shape, "scope": scope,
                                            "reason": WHY, **more}, headers=OWNER)
    assert out.status_code == 200, out.text
    return out.json()


def approved(r, integration, shape, scope, **more) -> dict:
    filed = r.c.post("/requests", json={"agent": "ledger", "integration": integration, "permissions": [shape],
                                        "scope": scope, "reason": WHY, **more}, headers=OWNER)
    assert filed.status_code == 201, filed.text
    out = r.c.post("/requests/decide", json={"ids": [filed.json()["id"]], "verdict": "approve"}, headers=ADMIN)
    assert out.status_code == 200 and out.json()["results"][0]["status"] == "approved", out.text
    return r.c.get("/agents/ledger/grants", headers=OWNER).json()["grants"][-1]


ZONE_SCOPE = {"managed_zone": ["my-zone"], "record_name": ["app.dev.example.com."], "record_type": ["A"]}


def test_a_project_connected_for_reading_takes_the_dns_change_and_says_when_it_names_no_identity_for_changes(monkeypatch):
    r = google_cloud(monkeypatch, changer=None)
    row = next(i for i in r.c.get("/integrations", headers=ADMIN).json()["integrations"] if i["integration"] == "gcp-prod")
    assert row["ceiling"] == [GCP_READ, GCP_DNS, GCP_CUSTOM]
    found = r.c.get("/integrations/gcp-prod/shapes", headers=OWNER).json()["shapes"]
    assert [(s["shape"], s["label"], s["offered"], s.get("custom", False)) for s in found] == [
        (GCP_DNS, "Change DNS records in a managed zone", True, False), (GCP_CUSTOM, "Custom change", True, True)]
    assert [(d["name"], d["values"], d["required"], d["max"]) for d in found[0]["dimensions"]] == [
        ("managed_zone", "listed", True, 2), ("record_name", "pattern", True, 5), ("record_type", "enum", True, 4)]
    # The zones are the project's own, read as the identity reads run as.
    listed = r.c.post("/integrations/gcp-prod/scope-values", json={"agent": "ledger", "shape": GCP_DNS,
                                                                  "dimension": "managed_zone"}, headers=OWNER)
    assert listed.status_code == 200, listed.text
    assert listed.json()["values"] == [{"value": "my-zone", "label": "example.com."},
                                       {"value": "other-zone", "label": "example.org."}]
    assert (r.google.sent[-1].method, r.google.sent[-1].url, r.google.sent[-1].token) == (
        "GET", f"{DNS}/managedZones", "Bearer ya29.own")
    out = check(r, "gcp-prod", GCP_DNS, ZONE_SCOPE)
    assert (out["ok"], out["problems"], out["said"]) == (
        True, [], "Change DNS records in example.com.: A records named app.dev.example.com.")
    assert [(o["method"], o["path"], o["body_values"]) for o in out["opens"]] == [
        ("POST", "managedZones/my-zone/rrsets", {"name": ["app.dev.example.com."], "type": ["A"]}),
        ("PATCH", "managedZones/my-zone/rrsets/app.dev.example.com./A", {"name": ["app.dev.example.com."], "type": ["A"]})]
    # No identity for changes is named on the connection: the reviewer is told, and the request is still filed.
    assert out["flags"] == [{"dimension": None, "sentence": (
        "this project names no service account for changes (change_service_account) yet, so the change would be "
        "refused until it does")}]
    # A zone that is not there is not a real request; a name outside its zone and a wildcard are flags.
    assert check(r, "gcp-prod", GCP_DNS, {**ZONE_SCOPE, "managed_zone": ["gone-zone"]})["problems"][0]["sentence"].startswith(
        "gone-zone is not a managed_zone this agent's access on gcp-prod can change")
    wide = check(r, "gcp-prod", GCP_DNS, {**ZONE_SCOPE, "record_name": ["*.example.org."]})
    assert wide["ok"] and [f["sentence"] for f in wide["flags"]][:2] == [
        "record_name *.example.org. lies outside the managed_zone asked for",
        "record_name *.example.org. stands for more than one record_name"]
    grant = approved(r, "gcp-prod", GCP_DNS, ZONE_SCOPE)
    assert grant["permission"] == GCP_DNS and grant["expires_at"] is None
    # Approved, and still nothing to make it as: the call says so, and nothing is sent.
    before = len(r.google.sent)
    failed, said = r.call("change", {"service": "dns", "method": "POST", "path": "managedZones/my-zone/rrsets", "body": RECORD})
    assert failed and "names no service account for changes (change_service_account)" in said
    assert len(r.google.sent) == before and r.events("tool.wrote") == []


def test_a_record_is_changed_as_the_identity_for_changes_in_the_zone_and_under_the_names_approved(monkeypatch):
    r = google_cloud(monkeypatch)
    assert check(r, "gcp-prod", GCP_DNS, ZONE_SCOPE)["flags"] == []
    grant = approved(r, "gcp-prod", GCP_DNS, ZONE_SCOPE)
    r.google.answers[f"{DNS}/managedZones/my-zone/rrsets"] = {"kind": "dns#resourceRecordSet", **RECORD}
    failed, out = r.call("change", {"service": "dns", "method": "POST", "path": "managedZones/my-zone/rrsets", "body": RECORD})
    assert not failed and out == {"done": True, "status": 200, "answer": {"kind": "dns#resourceRecordSet", **RECORD}}
    sent = r.google.sent[-1]
    assert (sent.method, sent.url, sent.query, sent.body) == ("POST", f"{DNS}/managedZones/my-zone/rrsets", [], RECORD)
    # The token is the identity for changes', asked for by a lease that names the change and nothing else.
    assert sent.token == f"Bearer ya29.as-{CHANGER}" and r.meta.asked == [CHANGER]
    assert r.leases()[0] == ("ledger", "gcp-prod", "tools", [GCP_DNS])
    assert r.events("tool.wrote") == [{"agent": "ledger", "toolset": "gcp", "integration": "gcp-prod", "permission": GCP_DNS,
                                       "method": "POST", "glob": "managedZones/*/rrsets", "status": 200, "grant": grant["id"]}]
    # An update names the record in the path and in the body.
    updated = "managedZones/my-zone/rrsets/app.dev.example.com./A"
    r.google.answers[f"{DNS}/{updated}"] = {**RECORD, "ttl": 60}
    assert r.call("change", {"service": "dns", "method": "PATCH", "path": updated, "body": {**RECORD, "ttl": 60}})[0] is False
    # A read is still sent as the identity reads run as, which no change is ever sent with.
    assert r.call("read", {"service": "dns", "path": "managedZones"})[0] is False
    assert r.google.sent[-1].token == "Bearer ya29.own"
    listed = r.call("projects")[1]["permissions"]
    assert next(p for p in listed if p["permission"] == GCP_DNS)["approved_for"] == [
        {"change": "Change DNS records in example.com.: A records named app.dev.example.com.", "ends": "no end date"}]
    # Another zone, another name, another type, and a body that is not a record set: each a sentence, nothing sent.
    before = len(r.google.sent)
    only = ("is outside what was approved on gcp-prod: this agent may change DNS records in example.com.: A records named "
            "app.dev.example.com. only; its owner can ask for more")
    for path, body in (("managedZones/other-zone/rrsets", RECORD),
                       ("managedZones/my-zone/rrsets", {**RECORD, "name": "www.example.com."}),
                       ("managedZones/my-zone/rrsets", {**RECORD, "type": "TXT"})):
        failed, said = r.call("change", {"service": "dns", "method": "POST", "path": path, "body": body})
        assert failed and said == f"dns POST {path} {only}", said
    failed, said = r.call("change", {"service": "dns", "method": "POST", "path": "managedZones/my-zone/rrsets",
                                     "body": {**RECORD, "routingPolicy": {}}})
    assert failed and "the body does not fit POST managedZones/*/rrsets" in said
    # Nothing is deleted, and nothing no rule names is changed.
    failed, said = r.call("change", {"service": "dns", "method": "DELETE", "path": updated})
    assert failed and said == "no permission in the room allows DELETE managedZones/my-zone/rrsets/app.dev.example.com./A " \
                              "on dns; gcp.projects lists the changes yours allow"
    assert r.call("change", {"service": "dns", "method": "POST", "path": "managedZones"})[0] is True
    assert len(r.google.sent) == before and len(r.events("tool.wrote")) == 2
    # Revoked: the next call is refused, whatever lease was in hand.
    assert r.c.delete(f"/grants/{grant['id']}", headers=ADMIN).status_code == 200
    failed, said = r.call("change", {"service": "dns", "method": "POST", "path": "managedZones/my-zone/rrsets", "body": RECORD})
    assert failed and len(r.google.sent) == before


def test_a_change_is_leased_to_the_tools_alone_by_its_own_name_and_no_other_lease_is_the_change_identitys(monkeypatch):
    r = google_cloud(monkeypatch)
    approved(r, "gcp-prod", GCP_DNS, ZONE_SCOPE)
    # The agent's own lease on everything it holds: the change is left out, and the token is the read identity's.
    lease = r.c.post("/leases", json={"integration": "gcp-prod"}, headers=LEDGER).json()
    assert (lease["granted"], lease["refused"]) == ([GCP_READ], [GCP_DNS])
    assert lease["credential"]["gcp_access_token"] == "ya29.own"
    # Asked for by name by the agent itself: refused, and no token is made for the identity changes run as.
    named = r.c.post("/leases", json={"integration": "gcp-prod", "permissions": [GCP_DNS]}, headers=LEDGER)
    assert named.status_code == 403 and named.json()["detail"]["refused"] == [GCP_DNS] and r.meta.asked == []


CUSTOM_SCOPE = {"service": "compute", "method": ["post"], "path": ["/zones/us-central1-a/instances/web-1/reset"]}


def test_a_custom_request_is_read_whole_shown_as_it_will_be_held_and_flagged_as_custom(monkeypatch):
    r = google_cloud(monkeypatch)
    out = check(r, "gcp-prod", GCP_CUSTOM, CUSTOM_SCOPE)
    assert (out["ok"], out["problems"]) == (True, [])
    assert out["said"] == "Custom change on compute: POST zones/us-central1-a/instances/web-1/reset"
    # As it will be held: the method on the path, the address it is at, and that no key of the body is held.
    assert out["opens"] == [{"service": "compute", "method": "POST", "path": "zones/us-central1-a/instances/web-1/reset",
                             "body": "any", "custom": True,
                             "base": f"https://compute.googleapis.com/compute/v1/projects/{PROJECT}"}]
    assert out["flags"] == [CUSTOM_FLAG, BODY_FREE]
    assert out["scope"]["where"] == {"service": ["compute"], "method": ["POST"],
                                     "path": ["zones/us-central1-a/instances/web-1/reset"]}
    # A * is one segment and is flagged again; keys of the body are held when they are named.
    wide = check(r, "gcp-prod", GCP_CUSTOM, {"service": "compute", "methods": ["POST", "PATCH"],
                                             "paths": ["zones/*/instances/*"], "body_keys": ["labels", "labelFingerprint"]})
    assert wide["ok"] and wide["flags"] == [
        {"dimension": "path", "sentence": "path zones/*/instances/* stands for more than one path", "value": "zones/*/instances/*"},
        CUSTOM_FLAG, {"dimension": None, "sentence": "no reason given for the wider scope"}]
    assert wide["said"] == "Custom change on compute: POST and PATCH zones/*/instances/*, body keys labels and labelFingerprint"
    assert [(o["method"], o["path"], o["body"]) for o in wide["opens"]] == [
        (m, "zones/*/instances/*", {"keys": ["labels", "labelFingerprint"]}) for m in ("POST", "PATCH")]
    # What a described change covers is offered in its place.
    covered = check(r, "gcp-prod", GCP_CUSTOM, {"service": "dns", "method": "POST", "path": "managedZones/my-zone/rrsets"})
    assert covered["ok"] and covered["suggestions"][-1]["sentence"] == (
        "Change DNS records in a managed zone (gcp_dns_records_change) is a described change that covers POST "
        "managedZones/my-zone/rrsets: ask for that when it fits, and for a custom change only when it does not")
    filed = r.c.post("/requests", json={"agent": "ledger", "integration": "gcp-prod", "permissions": [GCP_CUSTOM],
                                        "scope": CUSTOM_SCOPE, "reason": WHY}, headers=OWNER)
    assert filed.status_code == 201 and filed.json()["flags"] == [CUSTOM_FLAG, BODY_FREE]
    # The row says it is custom, in the queue and on the grant; a described change's row does not.
    assert filed.json()["custom"] is True and r.c.get("/requests", headers=ADMIN).json()["requests"][0]["custom"] is True
    assert approved(r, "gcp-prod", GCP_CUSTOM, CUSTOM_SCOPE)["custom"] is True
    assert "custom" not in approved(r, "gcp-prod", GCP_DNS, ZONE_SCOPE)
    assert [(s["shape"], s["family"]) for s in r.c.get("/integrations/gcp-prod/shapes", headers=OWNER).json()["shapes"]] == [
        (GCP_DNS, "rest"), (GCP_CUSTOM, "rest")]


@pytest.mark.parametrize("scope,dimension,says", [
    ({"method": "POST", "path": "zones"}, "service", "a custom change names the service it is on: one of compute, container, "),
    ({"service": "nope", "method": "POST", "path": "x"}, "service", "nope is not a service of Google Cloud the room knows"),
    ({"service": "monitoring", "method": "POST", "path": "x"}, "service",
     "monitoring cannot take a custom change: it is read at more than one address, or at one that is not held to this project"),
    ({"service": "storage", "method": "POST", "path": "b"}, "service", "storage cannot take a custom change"),
    ({"service": ["dns", "compute"], "method": "POST", "path": "x"}, "service", "a custom change is on one service"),
    ({"service": "dns", "path": "managedZones"}, "method", "a custom change names the methods it is for: POST, PUT, PATCH"),
    ({"service": "dns", "method": "DELETE", "path": "managedZones/x"}, "method", "method is one of POST, PUT, PATCH, not DELETE"),
    ({"service": "dns", "method": "POST"}, "path", "a custom change names the paths it is for"),
    ({"service": "dns", "method": "POST", "path": "managedZones/**"}, "path", "path managedZones/** holds **"),
    ({"service": "dns", "method": "POST", "path": "managedZones/my-*/rrsets"}, "path", "holds a * beside other text"),
    ({"service": "dns", "method": "POST", "path": "https://example.com/x"}, "path", "is not a path under the service's base"),
    # What the Google Cloud tool never sends, and what no catalogue may open, is never named.
    ({"service": "secretmanager", "method": "POST", "path": "secrets/db/versions/1:access"}, "path",
     "names secrets, which is never opened"),
    ({"service": "compute", "method": "POST", "path": "serviceAccounts/x/keys"}, "path", "names keys, which is never opened"),
    ({"service": "compute", "method": "POST", "path": "serviceAccounts/x:signBlob"}, "path",
     "hands back a credential: the gcp tools never send it, and no change may name it"),
    ({"service": "cloudkms", "method": "POST", "path": "locations/x/keyRings/y/cryptoKeys/z:decrypt"}, "path",
     "reads what a service holds: the gcp tools never send it, and no change may name it"),
    ({"service": "dns", "method": "POST", "path": "managedZones", "body_key": ["password"]}, "body_key",
     "body_key password is never written"),
    ({"service": "dns", "method": "POST", "path": "managedZones", "body_key": ["a b"]}, "body_key", "cannot be asked for"),
])
def test_what_is_not_a_real_custom_request_or_names_what_is_never_sent_is_refused_in_a_sentence(monkeypatch, scope, dimension, says):
    r = google_cloud(monkeypatch)
    out = check(r, "gcp-prod", GCP_CUSTOM, scope)
    assert out["ok"] is False and [(p["dimension"], says in p["sentence"]) for p in out["problems"]] == [(dimension, True)], out
    filed = r.c.post("/requests", json={"agent": "ledger", "integration": "gcp-prod", "permissions": [GCP_CUSTOM],
                                        "scope": scope, "reason": WHY}, headers=OWNER)
    assert filed.status_code == 422 and says in filed.json()["detail"]


def test_a_custom_change_is_made_on_the_paths_and_with_the_keys_approved_and_on_no_other(monkeypatch):
    r = google_cloud(monkeypatch)
    compute = f"https://compute.googleapis.com/compute/v1/projects/{PROJECT}"
    scope = {"service": "compute", "method": ["POST"], "body_key": ["labels", "labelFingerprint"],
             "path": ["zones/us-central1-a/instances/web-1/setLabels", "zones/us-central1-a/instances/*/reset"]}
    grant = approved(r, "gcp-prod", GCP_CUSTOM, scope, widened_because="Ledger restarts whichever instance is unhealthy.")
    assert grant["flags"][0]["dimension"] == "path" and CUSTOM_FLAG in grant["flags"]
    labels = {"labels": {"team": "sre"}, "labelFingerprint": "42WmSpB8rSM="}
    failed, out = r.call("change", {"service": "compute", "method": "POST", "body": labels,
                                    "path": "zones/us-central1-a/instances/web-1/setLabels"})
    assert not failed and out == {"done": True, "status": 200}
    sent = r.google.sent[-1]
    assert (sent.method, sent.url, sent.query, sent.body, sent.token) == (
        "POST", f"{compute}/zones/us-central1-a/instances/web-1/setLabels", [], labels, f"Bearer ya29.as-{CHANGER}")
    assert r.call("change", {"service": "compute", "method": "POST", "path": "zones/us-central1-a/instances/web-7/reset"})[0] is False
    # On record under the scope's own path, never the call's.
    assert [(e["permission"], e["method"], e["glob"], e["status"], e["grant"]) for e in reversed(r.events("tool.wrote"))] == [
        (GCP_CUSTOM, "POST", "zones/us-central1-a/instances/web-1/setLabels", 200, grant["id"]),
        (GCP_CUSTOM, "POST", "zones/us-central1-a/instances/*/reset", 200, grant["id"])]
    approved_for = next(p for p in r.call("projects")[1]["permissions"] if p["permission"] == GCP_CUSTOM)["approved_for"]
    assert [c["path"] for c in approved_for[0]["calls"]] == scope["path"]
    # Another instance's labels, a key that was not named, another method, another service: a sentence, nothing sent.
    before = len(r.google.sent)
    for call in ({"path": "zones/us-central1-a/instances/web-2/setLabels", "body": labels},
                 {"path": "zones/us-central1-a/instances/web-1/setLabels", "body": {**labels, "metadata": {}}},
                 {"path": "zones/us-central1-a/instances/web-1/reset", "method": "PATCH"},
                 {"path": "zones/us-central1-a/instances/web-1/reset", "service": "container"}):
        failed, said = r.call("change", {"service": "compute", "method": "POST", **call})
        assert failed and "is outside what was approved on gcp-prod: this agent may custom change on compute: POST " in said, said
    # What is never sent stays closed whatever a scope's * stands in for.
    wide = approved(r, "gcp-prod", GCP_CUSTOM, {"service": "run", "method": "POST", "path": ["services/*/*"]},
                    widened_because="A test of the wall.")
    assert wide["permission"] == GCP_CUSTOM
    failed, said = r.call("change", {"service": "run", "method": "POST", "path": "services/builder/keys"})
    assert failed and said == ("run POST services/builder/keys names keys, which is never opened; no change in the "
                               "room allows it")
    failed, said = r.call("change", {"service": "run", "method": "POST", "path": "services/builder/x", "body": {"password": "p"}})
    assert failed and said == ("body.password is never written: a credential, or what a person signs in with; no change in "
                               "the room sends it")
    assert len(r.google.sent) == before


# ---- Azure -------------------------------------------------------------------------

SUB = azure_room.PROD
ARM = azure_room.ARM
AZ_DNS, AZ_CUSTOM, AZ_READ = "azure_dns_records_change", "azure_custom_change", azure_room.ALL
ZONES = f"{ARM}/resourceGroups/my-group/providers/Microsoft.Network/dnsZones"
RECORDS = {"properties": {"TTL": 300, "ARecords": [{"ipv4Address": "192.0.2.10"}]}}
AZ_SCOPE = {"resource_group": ["my-group"], "zone": ["example.com"], "record_type": ["A"], "record_name": ["app"]}


@pytest.fixture
def az(monkeypatch):
    """Azure connected for reading, `ledger` holding the read level, one resource group with two zones."""
    r = azure_room.holding(monkeypatch)
    zones = [{"id": f"/subscriptions/{SUB}/resourceGroups/my-group/providers/Microsoft.Network/dnsZones/{name}", "name": name}
             for name in ("example.com", "example.org")]
    r.arm.answers.update({f"{ARM}/resourceGroups": {"value": [{"name": "my-group"}, {"name": "other_group"}]},
                          f"{ARM}/resourceGroups/my-group": {"name": "my-group"},
                          ZONES: {"value": zones}, **{f"{ZONES}/{z['name']}": z for z in zones},
                          f"{ZONES}/gone.example": azure_room.said_no(404, "ResourceNotFound", "not found")})
    return r


def test_an_azure_record_set_is_changed_in_the_zone_of_the_type_and_under_the_name_approved(az):
    r = az
    row = next(i for i in r.c.get("/integrations", headers=ADMIN).json()["integrations"] if i["integration"] == "azure-prod")
    assert row["ceiling"] == [AZ_READ, AZ_DNS, AZ_CUSTOM]
    # A zone is listed inside the resource group that was named.
    listed = r.c.post("/integrations/azure-prod/scope-values", json={"agent": "ledger", "shape": AZ_DNS, "dimension": "zone",
                                                                    "within": "my-group"}, headers=OWNER)
    assert listed.status_code == 200, listed.text
    assert [v["value"] for v in listed.json()["values"]] == ["example.com", "example.org"]
    assert (r.arm.sent[-1].url, r.arm.sent[-1].query) == (ZONES, [("api-version", "2018-05-01")])
    out = check(r, "azure-prod", AZ_DNS, AZ_SCOPE)
    assert (out["ok"], out["flags"], out["said"]) == (True, [], "Change DNS records in example.com in my-group: A records named app")
    assert [(o["method"], o["path"]) for o in out["opens"]] == [
        (m, "resourceGroups/my-group/providers/Microsoft.Network/dnsZones/example.com/A/app") for m in ("PUT", "PATCH")]
    assert check(r, "azure-prod", AZ_DNS, {**AZ_SCOPE, "zone": ["gone.example"]})["ok"] is False
    grant = approved(r, "azure-prod", AZ_DNS, AZ_SCOPE)
    record = f"{ZONES}/example.com/A/app"
    r.arm.answers[record] = {"name": "app", **RECORDS}
    path = "resourceGroups/my-group/providers/Microsoft.Network/dnsZones/example.com/A/app"
    failed, out = r.call("change", {"service": "dns", "method": "PUT", "path": path, "body": RECORDS})
    assert not failed and out["done"] is True
    sent = r.arm.sent[-1]
    # Sent with the api-version its entry sets, and with nothing of the call's own.
    assert (sent.method, sent.url, sent.query, sent.body) == ("PUT", record, [("api-version", "2018-05-01")], RECORDS)
    assert r.events("tool.wrote") == [{
        "agent": "ledger", "toolset": "azure", "integration": "azure-prod", "permission": AZ_DNS, "method": "PUT",
        "glob": "resourceGroups/*/providers/Microsoft.Network/dnsZones/*/*/*", "status": 200, "grant": grant["id"]}]
    # A resource's id is a path too, and Azure reads it in any case.
    assert r.call("change", {"service": "dns", "method": "PATCH", "body": RECORDS,
                             "path": f"/subscriptions/{SUB}/resourcegroups/my-group/providers/microsoft.network/dnszones/example.com/A/app"})[0] is False
    # Another zone, another type, another name, a body that is not a record set, a query: a sentence, nothing sent.
    before = len(r.arm.sent)
    for other in (path.replace("example.com", "example.org"), path.replace("/A/", "/TXT/"), path.replace("/app", "/www")):
        failed, said = r.call("change", {"service": "dns", "method": "PUT", "path": other, "body": RECORDS})
        assert failed and "is outside what was approved on azure-prod: this agent may change DNS records in example.com in " \
                          "my-group: A records named app only" in said, said
    assert "the body does not fit" in r.call("change", {"service": "dns", "method": "PUT", "path": path,
                                                        "body": {"properties": {"TTL": 1}, "tags": {}}})[1]
    assert r.call("change", {"service": "dns", "method": "PUT", "path": path, "body": RECORDS, "query": {"x": 1}})[1] == (
        "a change takes no query: its method, its path and its body say all of it")
    assert len(r.arm.sent) == before


def test_an_azure_custom_change_is_sent_with_its_services_api_version_and_never_where_azure_is_closed(az):
    r = az
    restart = "resourceGroups/my-group/providers/Microsoft.Compute/virtualMachines/web-1/restart"
    out = check(r, "azure-prod", AZ_CUSTOM, {"service": "compute", "method": "POST", "path": restart})
    assert out["ok"] and out["flags"] == [CUSTOM_FLAG, BODY_FREE]
    assert out["opens"] == [{"service": "compute", "method": "POST", "path": restart, "body": "any", "custom": True,
                             "base": f"https://management.azure.com/subscriptions/{SUB}"}]
    # Where Azure keeps or hands back credentials is closed to a change as it is to a read.
    for path, word in (("resourceGroups/g/providers/Microsoft.KeyVault/vaults/v/secrets/s", "names secrets, which is never opened"),
                       ("resourceGroups/g/providers/Microsoft.Storage/storageAccounts/a/listKeys", "is closed on Azure"),
                       ("resourceGroups/g/providers/Microsoft.Compute/virtualMachines/m/runCommands/x", "is closed on Azure")):
        refused = check(r, "azure-prod", AZ_CUSTOM, {"service": "compute", "method": "POST", "path": path})
        assert refused["ok"] is False and word in refused["problems"][0]["sentence"], refused["problems"]
    grant = approved(r, "azure-prod", AZ_CUSTOM, {"service": "compute", "method": "POST", "path": restart})
    r.arm.answers[f"{ARM}/{restart}"] = httpx.Response(202)
    failed, out = r.call("change", {"service": "compute", "method": "POST", "path": restart})
    assert not failed and out == {"done": True, "status": 202}
    sent = r.arm.sent[-1]
    assert (sent.method, sent.url, sent.query, sent.body) == ("POST", f"{ARM}/{restart}", [("api-version", "2024-07-01")], None)
    assert r.events("tool.wrote")[0] == {"agent": "ledger", "toolset": "azure", "integration": "azure-prod",
                                         "permission": AZ_CUSTOM, "method": "POST", "glob": restart, "status": 202,
                                         "grant": grant["id"]}
    before = len(r.arm.sent)
    failed, said = r.call("change", {"service": "compute", "method": "POST", "path": restart.replace("web-1", "web-2")})
    assert failed and "is outside what was approved on azure-prod" in said and len(r.arm.sent) == before


# ---- a vendor that is data: Okta ---------------------------------------------------

def test_an_okta_custom_change_is_held_like_any_other_and_what_okta_never_opens_stays_closed(monkeypatch):
    r = okta_room.room(monkeypatch)
    assert r.put(ceiling=(okta_room.READ,)).status_code == 200
    r.grant([okta_room.READ])
    group, user = okta_room.GROUP, okta_room.USER
    # Okta has one service: it is the one meant.
    out = check(r, "okta", "okta_custom_change", {"method": "PUT", "path": f"groups/{group}/users/*"})
    assert out["ok"] and out["scope"]["where"]["service"] == ["okta"]
    assert out["said"] == f"Custom change on okta: PUT groups/{group}/users/*"
    assert any(s["sentence"].startswith("Add people to a group (okta_group_member_add) is a described change")
               for s in out["suggestions"])
    for scope, says in (({"method": "POST", "path": f"users/{user}/lifecycle/deactivate"}, "names lifecycle, which is never opened"),
                        ({"method": "POST", "path": f"users/{user}/factors"}, "names factors, which is never opened"),
                        ({"method": "POST", "path": "users", "body_key": ["profile.login"]}, "body_key profile.login is never written")):
        refused = check(r, "okta", "okta_custom_change", scope)
        assert refused["ok"] is False and says in refused["problems"][0]["sentence"]
    grant = approved(r, "okta", "okta_custom_change", {"method": "POST", "path": f"groups/{group}/owners", "body_key": ["id", "type"]})
    r.okta.answers[f"POST groups/{group}/owners"] = {"id": user, "type": "USER"}
    failed, out = r.call("write", {"method": "POST", "path": f"groups/{group}/owners", "body": {"id": user, "type": "USER"}})
    assert not failed and out["done"] is True
    sent = r.okta.sent[-1]
    assert (sent.method, sent.url, sent.body) == ("POST", f"{okta_room.API}/groups/{group}/owners", {"id": user, "type": "USER"})
    assert r.events("tool.wrote") == [{"agent": "ledger", "toolset": "okta", "integration": "okta", "permission": "okta_custom_change",
                                       "method": "POST", "glob": f"groups/{group}/owners", "status": 200, "grant": grant["id"]}]
    before = len(r.okta.sent)
    for call in ({"path": f"groups/{group}/owners", "body": {"id": user, "role": "x"}}, {"path": f"groups/{okta_room.GROUP[:-1]}9/owners"}):
        failed, said = r.call("write", {"method": "POST", **call})
        assert failed and "is outside what was approved on okta: this agent may custom change on okta: POST" in said, said
    assert len(r.okta.sent) == before


# ---- what decides who may do what is never changed through the room -----------------

def who(label: str) -> str:
    return f"decides who may do what on {label}, and is never changed through the room"


def refused(r, integration, shape, scope) -> list[tuple]:
    out = check(r, integration, shape, scope)
    assert out["ok"] is False
    return [(p["dimension"], p["sentence"]) for p in out["problems"]]


def test_a_google_cloud_change_never_sets_an_iam_policy_or_touches_the_identity_services(monkeypatch):
    r = google_cloud(monkeypatch)
    said = who("Google Cloud")
    policy = "zones/us-central1-a/instances/web-1:setIamPolicy"
    assert refused(r, "gcp-prod", GCP_CUSTOM, {"service": "compute", "method": "POST", "path": policy}) == [
        ("path", f"path {policy} {said}")]
    for service in ("iam", "iamcredentials"):
        assert refused(r, "gcp-prod", GCP_CUSTOM, {"service": service, "method": "POST", "path": "serviceAccounts/x"}) == [
            ("service", f"{service} {said}")]
    # Whatever is approved, the call itself is asked again, on the path as it was called.
    approved(r, "gcp-prod", GCP_CUSTOM, {"service": "compute", "method": "POST", "path": ["zones/*/instances/*"]},
             widened_because="Ledger restarts whichever instance is unhealthy.")
    before = len(r.google.sent)
    for service, path in (("compute", policy), ("compute", "zones/a/instances/web-1:SETIAMPOLICY"), ("iam", "serviceAccounts/x")):
        failed, answer = r.call("change", {"service": service, "method": "POST", "path": path})
        assert failed and answer == f"{service} {path} {said}", answer
    assert len(r.google.sent) == before and r.events("tool.wrote") == []
    # A described change is held to the same list: a catalogue that names one is not read.
    rule = {"method": "POST", "path": "services/*:setIamPolicy", "segment": "^[a-z-]+$", "about": "x", "body": "none"}
    base = "https://run.googleapis.com/v2/projects/{project}"
    with pytest.raises(ValueError, match="decides who may do what on Google Cloud: no change may name it"):
        rest._writes(tools_gcp.GCP, {"service": "run", "write": [rule]}, "mutate", base)
    with pytest.raises(ValueError, match="decides who may do what"):
        rest._writes(tools_gcp.GCP, {"service": "iam", "write": [{**rule, "path": "serviceAccounts/*"}]}, "mutate",
                     "https://iam.googleapis.com/v1/projects/{project}")
    # A read of the same service is the read permissions' to open, as before.
    r.google.answers[f"https://iam.googleapis.com/v1/projects/{PROJECT}/serviceAccounts"] = {"accounts": []}
    assert r.call("read", {"service": "iam", "path": "serviceAccounts"})[0] is False


def test_an_azure_change_never_names_the_providers_that_decide_access_in_any_case(az):
    r, said = az, who("Azure")
    for path in ("providers/Microsoft.Authorization/roleAssignments/11111111-1111-1111-1111-111111111111",
                 "resourceGroups/my-group/providers/microsoft.authorization/locks/keep",
                 "resourceGroups/g/providers/Microsoft.Network/dnsZones/z/providers/MICROSOFT.AUTHORIZATION/policyAssignments/p",
                 "resourceGroups/my-group/providers/Microsoft.ManagedIdentity/userAssignedIdentities/builder"):
        assert refused(r, "azure-prod", AZ_CUSTOM, {"service": "resources", "method": "PUT", "path": path}) == [
            ("path", f"path {path} {said}")]
    # A * that stands where the provider would is asked again on the call's own path.
    approved(r, "azure-prod", AZ_CUSTOM, {"service": "resources", "method": "PUT", "path": ["resourceGroups/my-group/providers/*/*/*"]},
             widened_because="A test of the wall.")
    before = len(r.arm.sent)
    for path in ("resourceGroups/my-group/providers/microsoft.authorization/locks/keep",
                 "resourceGroups/my-group/providers/Microsoft.ManagedIdentity/userAssignedIdentities/builder"):
        failed, answer = r.call("change", {"service": "resources", "method": "PUT", "path": path, "body": {}})
        assert failed and answer == f"resources {path} {said}", answer
    assert len(r.arm.sent) == before and r.events("tool.wrote") == []
    # A read of role assignments is as it was.
    assert r.call("read", {"service": "authorization", "path": "providers/Microsoft.Authorization/roleAssignments"})[0] is False


def test_an_okta_change_never_assigns_an_admin_role_or_names_anything_under_iam(monkeypatch):
    r = okta_room.room(monkeypatch)
    assert r.put(ceiling=(okta_room.READ,)).status_code == 200
    r.grant([okta_room.READ])
    group, user, said = okta_room.GROUP, okta_room.USER, who("Okta")
    for path in (f"users/{user}/roles", f"users/{user}/roles/ra1/targets/groups/{group}", f"groups/{group}/roles",
                 "iam/resource-sets", "iam/roles/custom/permissions/x"):
        assert refused(r, "okta", "okta_custom_change", {"method": "POST", "path": path}) == [("path", f"path {path} {said}")]
    approved(r, "okta", "okta_custom_change", {"method": "POST", "path": ["users/*/*", "*/*"]}, widened_because="A test of the wall.")
    before = len(r.okta.sent)
    for path in (f"users/{user}/roles", "iam/resource-sets"):
        failed, answer = r.call("write", {"method": "POST", "path": path, "body": {"type": "SUPER_ADMIN"}})
        assert failed and answer == f"okta {path} {said}", answer
    assert len(r.okta.sent) == before and r.events("tool.wrote") == []


def test_a_workspace_request_that_shares_a_file_is_flagged_for_its_reviewer_and_still_filed(monkeypatch):
    r = workspace_room.room(monkeypatch)
    assert r.put(ceiling=(workspace_room.READ,)).status_code == 200
    r.grant([workspace_room.READ])
    path = f"files/{workspace_room.FILE}/permissions"
    out = check(r, "workspace", "gworkspace_custom_change", {"service": "drive", "method": "POST", "path": path,
                                                             "body_key": ["role", "type", "emailAddress"]})
    assert (out["ok"], out["problems"]) == (True, [])
    assert out["flags"] == [CUSTOM_FLAG, {"dimension": None, "sentence": (
        f"path {path} shares files with other people or accounts, or changes who can open them")}]
    # One permission of a file is the same thing; any other path of Drive says nothing of sharing.
    assert check(r, "workspace", "gworkspace_custom_change", {"service": "drive", "method": "PATCH", "path": f"{path}/anyone",
                                                              "body_key": ["role"]})["flags"][-1]["sentence"].endswith(
        "or changes who can open them")
    plain = check(r, "workspace", "gworkspace_custom_change", {"service": "drive", "method": "PATCH",
                                                               "path": f"files/{workspace_room.FILE}", "body_key": ["name"]})
    assert plain["ok"] and plain["flags"] == [CUSTOM_FLAG]
    filed = r.c.post("/requests", json={"agent": "ledger", "integration": "workspace", "permissions": ["gworkspace_custom_change"],
                                        "scope": {"service": "drive", "method": "POST", "path": path}, "reason": WHY}, headers=OWNER)
    assert filed.status_code == 201 and any(f["sentence"].endswith("or changes who can open them") for f in filed.json()["flags"])
