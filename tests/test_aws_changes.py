"""AWS changes: a write shape whose scope is the session's own policy, and a custom change.

Three layers, each with stand-ins and no call to AWS. The family by itself
(bab/aws_scopes.py): what a catalogue may say, what a scope becomes, what a custom change
may name. The minter: a real `AwsMinter` over a stand-in for STS. And the room of
tests/test_tools.py: the service, the ledger, bab's own `aws` tools and a stand-in for
every botocore client.
"""

import copy
import datetime

import pytest
from botocore.exceptions import ClientError

from bab import aws_scopes, catalogue
from bab.catalogue import Action, Catalogue, CatalogueError
from bab.service import aws_changes, tools
from bab.service.minters import (
    CREDENTIAL_READS,
    DATA_PLANE_DENY,
    POLICY_MAX,
    READ_ONLY_CREDENTIALS,
    READ_ONLY_DATA,
    AwsMinter,
    MintError,
    policy_text,
    session_policy,
)
from tests.test_tools import ADMIN, LEDGER, OWNER, PROD, T0, Room, room

UTC = datetime.UTC
FLAT = {"role_arn": "arn:aws:iam::111111111111:role/RoomAccess"}
SPOKE = {"hub_role_arn": "arn:aws:iam::999999999999:role/BabHub", "spoke_role_arn": "arn:aws:iam::111111111111:role/BabSpoke",
         "external_id": "x1"}
ZONE = {"name": "zone", "about": "The hosted zones it may change.", "required": True, "max": 2, "values": "listed",
        "absent": "every hosted zone", "example": "Z1",
        "list": {"service": "route53", "action": "ListHostedZones", "items": "HostedZones", "value": "Id",
                 "strip": "/hostedzone/", "label": "Name", "label_strip": "."}}
KIND = {"name": "kind", "about": "The record types it may change.", "required": False, "max": 3, "values": "enum",
        "enum": ["A", "CNAME", "TXT"], "absent": "every type", "example": "A"}


def shaped(*, actions=("route53:ChangeResourceRecordSets",), extra=None, bind=None, zone=None) -> dict:
    """A small catalogue with one AWS read and one AWS change, each part of the change
    replaceable: its actions, its permission's `extra`, its `bind.aws`, its listed dimension."""
    said = {"say": "Change {kind} records in {zone}", "not": ["Any other hosted zone."],
            "dimensions": [{**ZONE, **(zone or {})}, KIND],
            "bind": {"aws": {"actions": list(actions),
                             "resource": {"dimension": "zone", "arn": "arn:aws:route53:::hostedzone/{value}",
                                          "param": "HostedZoneId", "strip": "/hostedzone/"},
                             "conditions": [{"dimension": "kind", "key": "route53:ChangeResourceRecordSetsRecordTypes",
                                             "set": "all"}], **(bind or {})}}}
    return {"resources": ["room", "integration"], "actions": [
        {"name": "aws_dns_read", "tier": "read", "vendor": "aws", "extra": {"iam": ["route53:Get*", "route53:List*"]}},
        {"name": "aws_dns_change", "tier": "mutate", "vendor": "aws", "label": "Change DNS records",
         "extra": {"shape": said, **(extra or {})}}]}


def sts(calls) -> AwsMinter:
    """STS as the AwsMinter's two calls, each recording what it was asked with."""
    def creds(key, arn):
        return {"Credentials": {"AccessKeyId": key, "SecretAccessKey": "s", "SessionToken": "t",
                                "Expiration": datetime.datetime(2026, 10, 27, 13, 0, tzinfo=UTC)}, "AssumedRoleUser": {"Arn": arn}}

    def assume(role_arn, token, name, seconds, policy, policy_arns=None):
        calls.append(("web-identity", role_arn, name, seconds, policy, policy_arns))
        return creds("ONE", role_arn.replace(":iam:", ":sts:").replace(":role/", ":assumed-role/") + f"/{name}")

    def assume_role(creds_, role_arn, name, seconds, policy, external_id, policy_arns=None):
        calls.append(("assume-role", role_arn, name, seconds, policy, policy_arns))
        return creds("TWO", role_arn.replace(":iam:", ":sts:").replace(":role/", ":assumed-role/") + f"/{name}")

    return AwsMinter(token_source=lambda aud: "jwt", assume=assume, assume_role=assume_role)


# ---- before any account carries a policy for changes -----------------------------------

@pytest.mark.parametrize("spec", [FLAT, SPOKE])
def test_no_session_is_made_without_a_policy_of_its_own_on_either_path(spec):
    """Permissions that list no IAM action would make a session with no inline policy,
    and that session would carry everything the account's role has. It is refused before
    STS is asked, the hub included."""
    bare = Action("aws_bare_read", "read", "a permission that lists no IAM actions", vendor="aws")
    assert session_policy([bare]) is None
    calls = []
    said = ("no session is made for sherlock on aws-prod: what it would carry (aws_bare_read) lists no AWS actions, so "
            "no session policy would narrow it, and a session with no policy of its own carries everything the "
            "account's role has")
    for held in ([bare], []):
        with pytest.raises(MintError) as refused:
            sts(calls).mint("sherlock", "aws-prod", spec, held, 3600)
        assert str(refused.value) == said.replace("aws_bare_read", held[0].name if held else "nothing") and calls == []
    # A session bab makes for itself is held to a policy too.
    with pytest.raises(MintError, match="no session is made without a policy that narrows it"):
        sts(calls).session_for(spec, "bab-list", None)
    assert calls == []
    # One that lists an action is sent as it always was, with its policy, on the call that makes the agent's session.
    read = Action("aws_dns_read", "read", vendor="aws", extra={"iam": ["route53:List*"]})
    sts(calls).mint("sherlock", "aws-prod", spec, [read], 3600)
    assert calls[-1][4] == session_policy([read]) and calls[-1][4]["Statement"][0]["Action"] == ["route53:List*"]


def test_the_services_no_change_may_name_are_said_once():
    assert aws_scopes.IDENTITY == ("iam", "sts", "sso", "sso-admin", "sso-directory", "sso-oauth", "identitystore", "signin")
    assert aws_scopes.ORGANIZATION == ("organizations", "account")
    assert aws_scopes.BILLING == ("billing", "billingconductor", "payments", "aws-portal", "budgets", "ce", "cur", "tax",
                                  "invoicing", "purchase-orders", "consolidatedbilling", "freetier", "savingsplans")
    assert aws_scopes.REFUSED_SERVICES == (*aws_scopes.IDENTITY, *aws_scopes.ORGANIZATION, *aws_scopes.BILLING)
    # Every entry of the minter's own lists is refused, by its name and by a pattern that reaches it.
    for entry in (*DATA_PLANE_DENY, *READ_ONLY_DATA, *CREDENTIAL_READS, *READ_ONLY_CREDENTIALS):
        assert aws_scopes.refused(entry.replace("*", "X")) is not None, entry
        assert aws_scopes.refused(entry.partition(":")[0] + ":*") is not None, entry
    assert aws_scopes.refused("s3:Get*") == "it reads data, and no permission in the room allows that"
    assert aws_scopes.refused("ecr:Get*") == "it reads data, and no permission in the room allows that"
    assert aws_scopes.refused("ec2:GetPasswordData") == "it hands back a credential, and no permission in the room allows that"
    for allowed in ("route53:ChangeResourceRecordSets", "ecs:UpdateService", "s3:PutBucketTagging", "ec2:StopInstances"):
        assert aws_scopes.refused(allowed) is None, allowed


@pytest.mark.parametrize("action,says", [
    ("iam:AttachRolePolicy", "iam decides who may sign in and as what, and is never changed through the room"),
    ("sts:AssumeRole", "sts decides who may sign in and as what"),
    ("sso-admin:CreatePermissionSet", "sso-admin decides who may sign in and as what"),
    ("organizations:MoveAccount", "organizations is the AWS organization and the account's own standing"),
    ("account:PutAlternateContact", "account is the AWS organization and the account's own standing"),
    ("billing:UpdateBillingPreferences", "billing is billing, and is never changed through the room"),
    ("payments:MakePayment", "payments is billing"), ("aws-portal:ModifyBilling", "aws-portal is billing"),
    ("budgets:ModifyBudget", "budgets is billing"), ("ce:CreateAnomalyMonitor", "ce is billing"),
    ("s3:GetObject", "s3:GetObject cannot be asked for: it reads data, and no permission in the room allows that"),
    ("kms:Decrypt", "it reads data"), ("dynamodb:Query", "it reads data"), ("es:ESHttpPost", "it reads data"),
    ("secretsmanager:Get*", "it reads data"),
    ("ecr:GetAuthorizationToken", "it hands back a credential, and no permission in the room allows that"),
    ("ec2:GetPasswordData", "it hands back a credential"), ("lightsail:DownloadDefaultKeyPair", "it hands back a credential"),
    ("s3:*", "s3:* is every action of s3, which is not a change a reviewer can read: name each action the agent needs"),
    ("*", "* is not an AWS action: one is written service:Action, as in route53:ChangeResourceRecordSets"),
    ("route53 ChangeResourceRecordSets", "is not an AWS action"),
])
def test_no_shape_may_name_what_is_never_changed_or_never_read(action, says):
    with pytest.raises(CatalogueError) as refused:
        Catalogue.from_dict(shaped(actions=[action]))
    said = str(refused.value)
    assert said.startswith("action 'aws_dns_change': shape bind.aws.actions: ") and says in said and "\n" not in said


@pytest.mark.parametrize("changed,says", [
    ({"extra": {"iam": ["route53:ChangeResourceRecordSets"]}},
     ("shape is on a permission that also lists iam actions: a change's actions are in bind.aws and nowhere else, so no "
      "other session carries them")),
    ({"bind": {"why": 1}}, "shape bind.aws takes actions, resource, conditions, custom and nothing else"),
    ({"actions": []}, "shape bind.aws.actions lists the IAM actions the change is, each as service:Action"),
    ({"bind": {"resource": {"dimension": "kind", "arn": "arn:aws:route53:::hostedzone/{value}"}}},
     "shape bind.aws.resource.dimension names the dimension whose values are the resources"),
    ({"bind": {"resource": {"dimension": "zone", "arn": "arn:aws:route53:::hostedzone/{id}"}}},
     "shape bind.aws.resource.arn is an ARN with {value} where a value goes, and may hold {account} and {partition}"),
    ({"bind": {"conditions": [{"dimension": "kind", "key": "nope"}]}}, "shape bind.aws.conditions: 'nope' is not a condition key"),
    ({"bind": {"conditions": [{"dimension": "kind", "key": "route53:X", "set": "some"}]}},
     "shape bind.aws.conditions for kind: set is all or any, normalize is dns or lower"),
    ({"bind": {"conditions": [{"dimension": "kind", "key": "route53:X", "absent": ["MX"]}]}},
     "shape bind.aws.conditions for kind: absent lists the values that hold when the dimension is left out, each one it takes"),
    ({"bind": {"conditions": []}}, "shape dimension kind narrows nothing: bind.aws says what each dimension holds"),
    ({"bind": {"conditions": [{"dimension": "zone", "key": "route53:X"}]}}, "shape bind.aws names a dimension twice: each holds one thing"),
    ({"zone": {"list": {"service": "route53"}}}, "shape dimension zone list must say service and action"),
    ({"zone": {"list": {**ZONE["list"], "through": "aws_dns_read"}}}, "shape dimension zone list takes service, action, iam, params"),
    ({"zone": {"list": {**ZONE["list"], "action": "ChangeResourceRecordSets"}}},
     "shape dimension zone list iam must be the one IAM action that read is, a List, Describe or Get"),
    ({"zone": {"list": {**ZONE["list"], "service": "s3", "action": "GetObject"}}},
     "shape dimension zone list reads with s3:GetObject: it reads data"),
    ({"zone": {"list": {**ZONE["list"], "service": "sts", "action": "GetSessionToken"}}},
     "shape dimension zone list reads with sts:GetSessionToken: it hands back a credential"),
])
def test_an_aws_shape_the_catalogue_cannot_carry_is_refused_in_one_line(changed, says):
    with pytest.raises(CatalogueError) as refused:
        Catalogue.from_dict(shaped(**changed))
    said = str(refused.value)
    assert said.startswith("action 'aws_dns_change': ") and says in said and "\n" not in said


def test_an_aws_shape_is_read_with_what_binds_it_and_no_read_session_carries_its_actions():
    cat = Catalogue.from_dict(shaped())
    change = cat.action("aws_dns_change")
    assert (change.shape.family, aws_scopes.FAMILY.tools_alone, aws_scopes.FAMILY.own_session) == ("aws", True, True)
    assert change.shape.bind == {
        "custom": False, "actions": ["route53:ChangeResourceRecordSets"],
        "resource": {"dimension": "zone", "arn": "arn:aws:route53:::hostedzone/{value}", "param": "HostedZoneId",
                     "strip": "/hostedzone/"},
        "conditions": [{"dimension": "kind", "key": "route53:ChangeResourceRecordSetsRecordTypes", "set": "all",
                        "normalize": "", "absent": []}]}
    assert change.shape.dimension("zone").listing == {
        "service": "route53", "action": "ListHostedZones", "iam": "route53:ListHostedZones", "params": {},
        "items": "HostedZones", "value": "Id", "label": "Name", "strip": "/hostedzone/", "label_strip": ".", "page": {}}
    # Held beside a read, the change adds nothing to the read session's policy: it has a session of its own.
    read = cat.action("aws_dns_read")
    assert policy_text(session_policy([read, change])) == policy_text(session_policy([read]))
    assert session_policy([change]) is None
    assert copy.deepcopy(change.extra).get("iam") is None and POLICY_MAX == aws_scopes.POLICY_MAX == 2048
    assert catalogue.load("catalogues/room.yaml").action("aws_ecs_update_service").shape is None


# ---- a scope as a session policy --------------------------------------------------------

ROOM = catalogue.load("catalogues/room.yaml")
DNS = "aws_route53_records_change"
ZA, ZB = "Z0AAAAAAAAAAAAAAAAAA", "Z0BBBBBBBBBBBBBBBBBB"
NAMES, TYPES, DOES = ("route53:ChangeResourceRecordSetsNormalizedRecordNames", "route53:ChangeResourceRecordSetsRecordTypes",
                      "route53:ChangeResourceRecordSetsActions")
ONE_SCOPE = ('{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["route53:ChangeResourceRecordSets"],'
             '"Resource":["arn:aws:route53:::hostedzone/Z0AAAAAAAAAAAAAAAAAA"],"Condition":{"ForAllValues:StringEquals":{'
             '"route53:ChangeResourceRecordSetsNormalizedRecordNames":["app.example.com"],'
             '"route53:ChangeResourceRecordSetsRecordTypes":["A","CNAME"],'
             '"route53:ChangeResourceRecordSetsActions":["CREATE","UPSERT"]}}}]}')


def scope(zone=ZA, names=("app.example.com",), types=("A", "CNAME"), does=None) -> dict:
    """A scope as the ledger keeps it."""
    where = {"hosted_zone": [zone] if zone else [], "record_name": list(names), "record_type": list(types),
             "change_action": list(does or [])}
    return {"v": 1, "where": {k: v for k, v in where.items() if v}, "labels": {}, "flags": []}


def rows(*docs) -> dict:
    return {DNS: [{"grant": n, "scope": doc, "expires_at": None} for n, doc in enumerate(docs, 1)]}


def test_one_route_53_scope_is_one_statement_byte_for_byte():
    """The zone is the resource, the names, types and actions are AWS's own condition
    keys, and nothing else is in the session: no read, no deny, no space."""
    shape = ROOM.action(DNS)
    policy = aws_scopes.FAMILY.policy(shape.shape, [scope()], "111111111111", "aws")
    assert isinstance(policy, aws_scopes.Policy) and policy_text(policy) == ONE_SCOPE and len(ONE_SCOPE) == 410
    # Left out, a record may be created or replaced and never deleted; asked for, DELETE is said.
    assert policy["Statement"][0]["Condition"]["ForAllValues:StringEquals"][DOES] == ["CREATE", "UPSERT"]
    asked = aws_scopes.FAMILY.statement(shape.shape, scope(does=["DELETE"]))
    assert asked["Condition"]["ForAllValues:StringEquals"][DOES] == ["DELETE"]
    # A name is compared as AWS normalizes it: lower case, no trailing dot, other characters as octal codes.
    assert [aws_scopes.dns(n) for n in ("App.Example.COM.", "_dmarc.example.com", "a b.example.com", "*.dev.example.com")] == [
        "app.example.com", "_dmarc.example.com", "a\\040b.example.com", "*.dev.example.com"]
    odd = aws_scopes.FAMILY.statement(shape.shape, scope(names=["App.Example.com."]))
    assert odd["Condition"]["ForAllValues:StringEquals"][NAMES] == ["app.example.com"]
    # A name with a * is held with StringLike, and the other keys as they were.
    wide = aws_scopes.FAMILY.statement(shape.shape, scope(names=["*.dev.example.com", "app.example.com"], types=["TXT"]))
    assert wide["Condition"] == {"ForAllValues:StringLike": {NAMES: ["*.dev.example.com", "app.example.com"]},
                                 "ForAllValues:StringEquals": {TYPES: ["TXT"], DOES: ["CREATE", "UPSERT"]}}
    # A dimension the scope leaves out holds nothing: every zone, any name, every type.
    assert aws_scopes.FAMILY.statement(shape.shape, scope(zone=None, names=(), types=())) == {
        "Effect": "Allow", "Action": ["route53:ChangeResourceRecordSets"], "Resource": ["arn:aws:route53:::hostedzone/*"],
        "Condition": {"ForAllValues:StringEquals": {DOES: ["CREATE", "UPSERT"]}}}
    # Another partition's ARN is its own; a scope that cannot be read opens nothing.
    assert aws_scopes.FAMILY.statement(shape.shape, scope(), "111111111111", "aws-us-gov")["Resource"] == [
        f"arn:aws-us-gov:route53:::hostedzone/{ZA}"]
    assert aws_scopes.FAMILY.statement(shape.shape, {"where": "everything"}) is None
    assert aws_scopes.FAMILY.policy(shape.shape, [], "111111111111") is None


@pytest.mark.parametrize("spec,made_by", [(FLAT, "web-identity"), (SPOKE, "assume-role")])
def test_a_session_for_a_change_is_its_scopes_and_nothing_else_for_fifteen_minutes_on_either_path(spec, made_by, caplog):
    import logging

    shape = ROOM.action(DNS)
    calls = []
    with caplog.at_level(logging.INFO, logger="bab.service.minters"):
        made = sts(calls).mint("sherlock", "aws-prod", spec, [shape], 3600, scopes=rows(scope(), scope(ZB, types=["TXT"])))
    kind, _role, name, seconds, policy, managed = calls[-1]
    assert (kind, name, seconds, managed) == (made_by, "bab-sherlock", 900, None)
    assert [s["Resource"] for s in policy["Statement"]] == [[f"arn:aws:route53:::hostedzone/{ZA}"], [f"arn:aws:route53:::hostedzone/{ZB}"]]
    assert {s["Effect"] for s in policy["Statement"]} == {"Allow"} and all(set(s) == {"Effect", "Action", "Resource", "Condition"}
                                                                           for s in policy["Statement"])
    assert made.note == "session for one approved change: its policy is the scopes in force, and nothing else"
    size = len(policy_text(policy))
    assert caplog.records[-1].getMessage() == (
        f"aws session policy for sherlock on aws-prod: {size} characters inline (STS takes 2048), 0 managed")
    # The hop into a hub carries no policy, as before; the session that is the agent's always does.
    assert [c[4] is None for c in calls] == ([False] if spec is FLAT else [True, False])
    # A read is no part of it, whatever is handed over beside the shape, and a shape with no scope in force is no session.
    calls.clear()
    with pytest.raises(MintError, match="a session for a change on aws-prod is made for one change AWS holds to its scope"):
        sts(calls).mint("sherlock", "aws-prod", spec, [shape, ROOM.action("aws_route53_read")], 3600, scopes=rows(scope()))
    with pytest.raises(MintError, match="holds Change DNS records in a hosted zone on aws-prod with no approved scope in force"):
        sts(calls).mint("sherlock", "aws-prod", spec, [shape], 3600, scopes={DNS: []})
    assert calls == []


@pytest.mark.parametrize("spec", [FLAT, SPOKE])
def test_scopes_that_make_a_policy_longer_than_sts_takes_are_refused_before_sts_on_either_path(spec):
    shape = ROOM.action(DNS)
    many = [scope(f"Z0{n:018d}", names=[f"service-{n}-{k}.internal.example.com" for k in range(4)]) for n in range(5)]
    assert len(policy_text(aws_scopes.FAMILY.policy(shape.shape, many[:4]))) <= POLICY_MAX
    size = len(policy_text(aws_scopes.FAMILY.policy(shape.shape, many)))
    calls = []
    with pytest.raises(MintError) as refused:
        sts(calls).mint("sherlock", "aws-prod", spec, [shape], 3600, scopes=rows(*many))
    assert size > POLICY_MAX and calls == [] and str(refused.value) == (
        f"sherlock holds too many approved changes of one kind on aws-prod for one session: the 5 in force make a "
        f"session policy of {size:,} characters and AWS takes 2,048. Revoking one, or asking for one with fewer values "
        "in its place, makes it fit")
    assert sts(calls).mint("sherlock", "aws-prod", spec, [shape], 3600, scopes=rows(*many[:4])).handle == {}


def test_the_read_session_is_the_size_it_was():
    """A change is never part of the session reads run on, so that session's policy is
    what it was before there were changes: the same text, the same 1,768 characters
    under Full read access."""
    held = [a for a in map(ROOM.action, ROOM.expanded(["aws_all_read"]))]
    before = policy_text(session_policy(held))
    assert len(before) == 1768
    assert policy_text(session_policy([*held, ROOM.action(DNS)])) == before
    assert not isinstance(session_policy(held), aws_scopes.Policy) and '", "' in before


# ---- the room: a change asked for, approved, made and put on record ----------------------

READ = "aws_all_read"
ROLE = f"arn:aws:iam::{PROD}:role/RoomAccess"
WHY = "Ledger keeps the records of the services it deploys."
SAID = "Change DNS records in example.com: A and CNAME records named app.example.com (CREATE and UPSERT)"
MAY = "change DNS records in example.com: A and CNAME records named app.example.com (CREATE and UPSERT)"
# The managed policies each role has attached, by the role's name: what the stand-in for IAM answers.
ATTACHED: dict = {}


@pytest.fixture(autouse=True)
def iam(monkeypatch):
    """IAM as the minter's one read of it: the policies attached to a role. Every role
    carries the policy for changes unless a test says otherwise."""
    ATTACHED.clear()
    ATTACHED.update({name: ["ReadOnlyAccess", "bab-changes"] for name in ("RoomAccess", "BabSpoke")})

    def attached(credential, role_name):
        found = ATTACHED[role_name]
        if isinstance(found, Exception):
            raise found
        return list(found)

    monkeypatch.setattr(AwsMinter, "_list_attached", staticmethod(attached))


def zones(r: Room) -> Room:
    r.aws.answers["route53:ListHostedZones"] = {"IsTruncated": False, "HostedZones": [
        {"Id": f"/hostedzone/{ZA}", "Name": "example.com.", "Config": {"PrivateZone": False}},
        {"Id": f"/hostedzone/{ZB}", "Name": "internal.example.net.", "Config": {"PrivateZone": True}}]}
    r.aws.answers["route53:ChangeResourceRecordSets"] = {"ChangeInfo": {"Id": "/change/C1", "Status": "PENDING"}}
    return r


@pytest.fixture
def r(monkeypatch):
    """One AWS account connected for reading, `ledger` holding Full read access there."""
    made = room(monkeypatch)
    made.connect("aws-prod", PROD, [READ])
    made.grant("ledger", "aws-prod", [READ])
    return zones(made)


def check(r: Room, where, shape=DNS, **more):
    out = r.c.post("/requests/check", json={"agent": "ledger", "integration": "aws-prod", "shape": shape, "scope": where,
                                            "reason": WHY, **more}, headers=OWNER)
    assert out.status_code == 200, out.text
    return out.json()


def ask(r: Room, where, shape=DNS, **more):
    return r.c.post("/requests", json={"agent": "ledger", "integration": "aws-prod", "permissions": [shape],
                                       "scope": where, "reason": WHY, **more}, headers=OWNER)


def approved(r: Room, where, shape=DNS, **more) -> dict:
    """File a scoped request and approve it as it is: the grant as it is listed."""
    filed = ask(r, where, shape, **more)
    assert filed.status_code == 201, filed.text
    out = r.c.post("/requests/decide", json={"ids": [filed.json()["id"]], "verdict": "approve"}, headers=ADMIN)
    assert out.status_code == 200 and out.json()["results"][0]["status"] == "approved", out.text
    return r.c.get("/agents/ledger/grants", headers=OWNER).json()["grants"][-1]


def asked(zone=ZA, names=("app.example.com",), types=("A", "CNAME"), **more) -> dict:
    return {"hosted_zone": [zone], "record_name": list(names), "record_type": list(types), **more}


def change(r: Room, zone=ZA, name="app.example.com", kind="A", does="UPSERT", **kwargs):
    """One change of one record: whether it was an error, and what was said."""
    batch = {"Changes": [{"Action": does, "ResourceRecordSet": {"Name": name, "Type": kind, "TTL": 60,
                                                                 "ResourceRecords": [{"Value": "192.0.2.10"}]}}]}
    return r.call("call", {"service": "route53", "action": "ChangeResourceRecordSets",
                           "params": {"HostedZoneId": zone, "ChangeBatch": batch}}, **kwargs)


def sessions(r: Room, name="bab-ledger") -> list[dict]:
    """The sessions STS was asked for under one name."""
    return [a for a in r.sts.assumed if a["name"] == name]


def changes(r: Room) -> list[dict]:
    """The sessions made for a change: the ones whose policy is an `aws_scopes.Policy`."""
    return [a for a in r.sts.assumed if isinstance(a["policy"], aws_scopes.Policy)]


def wrote(r: Room) -> list[dict]:
    """Every change on record, oldest first."""
    return list(reversed(r.events("tool.wrote")))


def denied(why: str) -> ClientError:
    arn = f"arn:aws:sts::{PROD}:assumed-role/RoomAccess/bab-ledger"
    return ClientError({"Error": {"Code": "AccessDenied", "Message": (
        f"User: {arn} is not authorized to perform: route53:ChangeResourceRecordSets on resource: "
        f"arn:aws:route53:::hostedzone/{ZA} {why}")}, "ResponseMetadata": {"HTTPStatusCode": 403}}, "ChangeResourceRecordSets")


def test_an_account_connected_for_reading_takes_the_change_and_lists_its_real_hosted_zones(r):
    row = next(i for i in r.c.get("/integrations", headers=ADMIN).json()["integrations"] if i["integration"] == "aws-prod")
    assert DNS in row["ceiling"]
    shape = next(x for x in r.c.get("/integrations/aws-prod/shapes", headers=OWNER).json()["shapes"] if x["shape"] == DNS)
    assert (shape["label"], shape["offered"], shape["why_not"], shape.get("custom")) == (
        "Change DNS records in a hosted zone", True, None, None)
    assert shape["say"] == "Change DNS records in {hosted_zone}: {record_type} records named {record_name} ({change_action})"
    assert [(d["name"], d["values"], d["required"], d["max"], d["wildcard"], d["when_absent"]) for d in shape["dimensions"]] == [
        ("hosted_zone", "listed", True, 2, "refused", "every hosted zone in the account"),
        ("record_name", "pattern", True, 5, "flagged", "anything"),
        ("record_type", "enum", True, 4, "refused", "all"),
        ("change_action", "enum", False, 3, "refused", "CREATE and UPSERT")]
    assert r.sts.assumed == [] and r.aws.calls == []
    # The zones are read with a session nobody is behind, held to the one action that lists them.
    listed = r.c.post("/integrations/aws-prod/scope-values", json={"agent": "ledger", "shape": DNS, "dimension": "hosted_zone"},
                      headers=OWNER)
    assert listed.status_code == 200, listed.text
    assert listed.json() == {"integration": "aws-prod", "shape": DNS, "dimension": "hosted_zone", "truncated": False,
                             "values": [{"value": ZA, "label": "example.com"}, {"value": ZB, "label": "internal.example.net"}]}
    assert r.sts.assumed == [{"role": ROLE, "name": "bab-list", "managed": None, "policy": {
        "Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": ["route53:ListHostedZones"], "Resource": ["*"]}]}}]
    assert r.aws.calls == [("route53", "us-east-1", "ListHostedZones", {}, "ASIAKEY1")]
    # A search keeps the ones whose id or name holds the words; a list that goes on is read page by page.
    found = r.c.post("/integrations/aws-prod/scope-values", headers=OWNER,
                     json={"agent": "ledger", "shape": DNS, "dimension": "hosted_zone", "search": "internal"}).json()
    assert found["values"] == [{"value": ZB, "label": "internal.example.net"}]
    r.aws.answers["route53:ListHostedZones"] = [
        {"IsTruncated": True, "NextMarker": "m2", "HostedZones": [{"Id": f"/hostedzone/{ZA}", "Name": "example.com."}]},
        {"IsTruncated": False, "HostedZones": [{"Id": f"/hostedzone/{ZB}", "Name": "internal.example.net."}]}]
    paged = r.c.post("/integrations/aws-prod/scope-values", headers=OWNER,
                     json={"agent": "ledger", "shape": DNS, "dimension": "hosted_zone"}).json()
    assert [v["value"] for v in paged["values"]] == [ZA, ZB] and paged["truncated"] is False
    assert [c[3] for c in r.aws.calls[-2:]] == [{}, {"Marker": "m2"}]
    # The other dimensions answer from the catalogue, or say they are written.
    types = r.c.post("/integrations/aws-prod/scope-values", headers=OWNER,
                     json={"agent": "ledger", "shape": DNS, "dimension": "change_action"}).json()
    assert [v["value"] for v in types["values"]] == ["CREATE", "UPSERT", "DELETE"]
    assert r.c.post("/integrations/aws-prod/scope-values", headers=OWNER,
                    json={"agent": "ledger", "shape": DNS, "dimension": "record_name"}).status_code == 422
    # What AWS refuses is said, with no key in it.
    r.aws.answers["route53:ListHostedZones"] = ClientError({"Error": {"Code": "AccessDenied", "Message": "no ASIAKEY"}}, "x")
    failed = r.c.post("/integrations/aws-prod/scope-values", headers=OWNER,
                      json={"agent": "ledger", "shape": DNS, "dimension": "hosted_zone"})
    assert (failed.status_code, failed.json()["detail"]) == (
        502, "the hosted_zones could not be read: AWS refused route53:ListHostedZones on aws-prod: AccessDenied")
    assert all(a["name"] == "bab-list" and a["policy"]["Statement"][0]["Action"] == ["route53:ListHostedZones"]
               for a in r.sts.assumed)


def test_the_check_says_the_statement_a_scope_would_be_and_guides_a_wider_one(r):
    out = check(r, asked(names=["App.Example.com."], zone=f"/hostedzone/{ZA}"))
    assert (out["ok"], out["problems"], out["flags"], out["said"], out["term"]) == (True, [], [], SAID, "no end date")
    assert out["opens"] == [{"service": "aws", "actions": ["route53:ChangeResourceRecordSets"],
                             "resources": [f"arn:aws:route53:::hostedzone/{ZA}"],
                             "conditions": {"ForAllValues:StringEquals": {
                                 NAMES: ["app.example.com"], TYPES: ["A", "CNAME"], DOES: ["CREATE", "UPSERT"]}}}]
    # The scope is kept as it is compared, with the account it is for.
    assert out["scope"]["where"] == {"hosted_zone": [ZA], "record_name": ["app.example.com"], "record_type": ["A", "CNAME"]}
    assert out["scope"]["labels"] == {"hosted_zone": {ZA: "example.com"}}
    assert out["scope"]["account"] == {"name": "aws-prod", "id": PROD, "partition": "aws"}
    assert len(out["does_not_open"]) == 4 and r.c.get("/requests?status=all", headers=ADMIN).json()["requests"][1:] == []
    # A zone that is not in the account, a type AWS has none of, text that is no name: not real requests.
    for where, dimension, says in (
            (asked(zone="Z0NOPE"), "hosted_zone", "Z0NOPE is not a hosted_zone this agent's access on aws-prod can change"),
            (asked(types=["ALIAS"]), "record_type", "record_type is one of A, AAAA, CNAME, TXT, MX, SRV, CAA, NS, PTR"),
            (asked(names=["app example.com"]), "record_name", "record_name app example.com cannot be asked for")):
        found = check(r, where)
        assert found["ok"] is False and found["problems"][0]["dimension"] == dimension and says in found["problems"][0]["sentence"]
        assert ask(r, where).status_code == 422
    # A wildcard label, a name outside its zone, a zone left out: each is flagged, guided and can be filed.
    wide = check(r, asked(names=["*.dev.example.com", "app.example.org"]))
    assert wide["ok"] is True and [(f["dimension"], f["sentence"]) for f in wide["flags"]] == [
        ("record_name", "record_name *.dev.example.com stands for more than one record_name"),
        ("record_name", "record_name app.example.org lies outside the hosted_zone asked for"),
        (None, "no reason given for the wider scope")]
    assert wide["opens"][0]["conditions"]["ForAllValues:StringLike"] == {NAMES: ["*.dev.example.com", "app.example.org"]}
    open_zone = check(r, {"record_name": ["app.example.com"], "record_type": ["A"], "change_action": ["DELETE"]},
                      widened_because="Ledger owns this name in every zone.")
    assert open_zone["ok"] is True and [f["sentence"] for f in open_zone["flags"]] == [
        "no hosted_zone named: this request is for every hosted zone in the account"]
    assert open_zone["suggestions"][0]["values"] == [{"value": ZA, "label": "example.com"},
                                                     {"value": ZB, "label": "internal.example.net"}]
    assert open_zone["said"] == "Change DNS records in every hosted zone in the account: A records named app.example.com (DELETE)"
    assert open_zone["opens"][0]["resources"] == ["arn:aws:route53:::hostedzone/*"]
    assert ask(r, asked(names=["*.dev.example.com"])).status_code == 201


def test_a_change_runs_on_a_session_of_its_own_and_is_on_record_under_its_grant(r, caplog):
    caplog.set_level("INFO")
    grant = approved(r, asked())
    assert (grant["kind"], grant["said"], grant["expires_at"], grant["term"]) == ("scoped", SAID, None, "no end date")
    before = len(r.sts.assumed)
    failed, out = change(r)
    assert failed is False and out == {"ChangeInfo": {"Id": "/change/C1", "Status": "PENDING"}}
    # One new session, for the agent, whose whole policy is the one scope: no read, no managed policy.
    (made,) = r.sts.assumed[before:]
    assert (made["role"], made["name"], made["managed"]) == (ROLE, "bab-ledger", None)
    assert policy_text(made["policy"]) == ONE_SCOPE
    assert r.aws.calls[-1][:3] == ("route53", "us-east-1", "ChangeResourceRecordSets") and r.aws.calls[-1][4] == f"ASIAKEY{len(r.sts.assumed)}"
    # The lease names that one shape, is bab's own tools' alone, and lasts fifteen minutes.
    lease = r.c.get("/leases", headers=ADMIN).json()["leases"][0]
    assert (lease["permissions"], lease["via"], lease["task"]) == ([DNS], "tools", "route53:ChangeResourceRecordSets")
    assert lease["expires_at"].startswith((T0 + datetime.timedelta(minutes=15)).strftime("%Y-%m-%dT%H:%M"))
    # On record: the change under the grant it was made under, and never the zone, the name or the address.
    assert wrote(r) == [{"agent": "ledger", "toolset": "aws", "integration": "aws-prod", "permission": DNS,
                                      "method": "route53:ChangeResourceRecordSets", "glob": None, "status": 200,
                                      "grant": grant["id"]}]
    record = str(wrote(r)) + str(r.events("tool.called")) + caplog.text
    assert "192.0.2.10" not in record and "app.example.com" not in "".join(
        rec.getMessage() for rec in caplog.records if rec.name == "bab.service.tools")
    # A read right after runs on the read session, which is what it was: AWS's ReadOnlyAccess and the same inline policy.
    r.aws.answers["route53:ListResourceRecordSets"] = {"ResourceRecordSets": []}
    assert r.call("call", {"service": "route53", "action": "ListResourceRecordSets", "params": {"HostedZoneId": ZA}})[0] is False
    read = r.sts.assumed[-1]
    assert read["managed"] == [{"arn": "arn:aws:iam::aws:policy/ReadOnlyAccess"}] and len(policy_text(read["policy"])) == 1768
    assert "route53:ChangeResourceRecordSets" not in policy_text(read["policy"])
    assert [x["permissions"] for x in r.c.get("/leases", headers=ADMIN).json()["leases"]] == [[READ], [DNS]]
    # The agent is told what is approved, with no call to AWS.
    calls = len(r.aws.calls)
    told = r.call("whoami")[1]["accounts"][0]
    assert told["approved_changes"] == [{"change": SAID, "ends": "no end date"}] and told["can_change_things"] is True
    assert r.call("whoami", {"account": "aws-prod"})[1]["approved_changes"] == told["approved_changes"]
    assert len(r.aws.calls) == calls


def test_a_change_in_another_zone_is_refused_before_aws_and_a_record_outside_the_scope_by_aws(r):
    grant = approved(r, asked())
    outside = (f"route53:ChangeResourceRecordSets is outside what was approved on aws-prod: this agent may {MAY} only; "
               "its owner can ask for more")
    assert change(r, ZB) == (True, outside) and change(r, f"/hostedzone/{ZB}") == (True, outside)
    assert [c for c in r.aws.calls if c[2] == "ChangeResourceRecordSets"] == [] and changes(r) == []
    assert r.events("tool.refused")[0] == {"agent": "ledger", "toolset": "aws", "tool": "call", "integration": "aws-prod",
                                            "reason": outside}
    # The zone as AWS lists it is the zone that was approved.
    assert change(r, f"/hostedzone/{ZA}")[0] is False
    # The names and types are AWS's to hold: the session says them, and a refusal is said with what is approved.
    held = changes(r)[-1]["policy"]["Statement"][0]["Condition"]["ForAllValues:StringEquals"]
    assert held == {NAMES: ["app.example.com"], TYPES: ["A", "CNAME"], DOES: ["CREATE", "UPSERT"]}
    r.aws.answers["route53:ChangeResourceRecordSets"] = denied("because no session policy allows the action")
    assert change(r, name="other.example.com") == (True, (
        "aws.call: AWS refused route53:ChangeResourceRecordSets on aws-prod: it is outside what was approved there. "
        f"This agent may {MAY} only; its owner can ask for more"))
    # An account whose role does not take changes yet, and a rule of the account's own: each says whose move it is.
    r.aws.answers["route53:ChangeResourceRecordSets"] = denied("because no identity-based policy allows the action")
    assert "the change is approved, and the role the room uses in that account does not carry it" in change(r)[1]
    r.aws.answers["route53:ChangeResourceRecordSets"] = denied("with an explicit deny in an identity-based policy")
    assert "it is denied outright there" in change(r)[1]
    # Each request that reached AWS is on record with how AWS answered; what was refused here never left.
    assert [(w["status"], w["grant"]) for w in wrote(r)] == [(200, grant["id"])] + [(403, grant["id"])] * 3
    # Another change altogether is not this one, and is said so.
    said = r.call("call", {"service": "route53", "action": "DeleteHostedZone", "params": {"Id": ZA}})[1]
    assert said == (f"route53:DeleteHostedZone is not a change that was approved on aws-prod: this agent may {MAY} only; "
                    "its owner can ask for more")
    # What is never sent is never sent, approved change or not.
    assert "hands back a credential" in r.call("call", {"service": "iam", "action": "CreateAccessKey"})[1]


def test_revoking_one_of_two_grants_leaves_the_other_working_and_a_lease_in_hand_is_not_used_for_it(r, monkeypatch):
    monkeypatch.setattr(tools, "RECHECK_SECONDS", 3600)  # a lease a tool took is used again for as long as it lasts
    first = approved(r, asked())
    second = approved(r, asked(ZB, names=["db.internal.example.net"], types=["CNAME"]))
    assert change(r)[0] is False and change(r, ZB, "db.internal.example.net", "CNAME")[0] is False
    # Both grants are one session: a statement each, in the order they were approved.
    (both,) = changes(r)
    assert [s["Resource"] for s in both["policy"]["Statement"]] == [[f"arn:aws:route53:::hostedzone/{ZA}"],
                                                                     [f"arn:aws:route53:::hostedzone/{ZB}"]]
    assert [(w["grant"], w["grants"]) for w in wrote(r)] == [
        (first["id"], [first["id"], second["id"]]), (second["id"], [first["id"], second["id"]])]
    assert r.c.delete(f"/grants/{first['id']}", headers=ADMIN).status_code == 200
    # The revoked zone is refused here on the next call, though the tools still hold the lease made with it.
    said = change(r)[1]
    assert said.startswith("route53:ChangeResourceRecordSets is outside what was approved on aws-prod: this agent may "
                           "change DNS records in internal.example.net:") and len(changes(r)) == 1
    # The other is made on a new session whose policy no longer says the revoked one.
    assert change(r, ZB, "db.internal.example.net", "CNAME")[0] is False
    assert len(changes(r)) == 2 and [s["Resource"] for s in changes(r)[-1]["policy"]["Statement"]] == [
        [f"arn:aws:route53:::hostedzone/{ZB}"]]
    assert wrote(r)[-1]["grant"] == second["id"] and "grants" not in wrote(r)[-1]
    # With the last one gone nothing is approved, and nothing is sent.
    assert r.c.delete(f"/grants/{second['id']}", headers=ADMIN).status_code == 200
    sent = len(r.aws.calls)
    assert change(r, ZB, "db.internal.example.net", "CNAME") == (True, (
        "route53:ChangeResourceRecordSets is not a read, and you hold only read permissions on aws-prod; its owner can "
        "ask for it"))
    assert len(r.aws.calls) == sent and len(changes(r)) == 2


def test_a_grant_that_runs_out_leaves_the_session_and_the_scopes_are_read_for_every_call(r, monkeypatch):
    monkeypatch.setattr(tools, "RECHECK_SECONDS", 3600)
    day = approved(r, asked(), days=1)
    kept = approved(r, asked(ZB, names=["db.internal.example.net"], types=["CNAME"]))
    assert day["expires_at"] == "2026-10-28T12:00:00Z" and kept["expires_at"] is None
    # Five minutes before the day's grant ends: one session for both, good for fifteen minutes.
    r.clock["now"] = T0 + datetime.timedelta(days=1) - datetime.timedelta(minutes=5)
    assert change(r)[0] is False and change(r, ZB, "db.internal.example.net", "CNAME")[0] is False
    assert len(changes(r)) == 1 and len(changes(r)[0]["policy"]["Statement"]) == 2
    # Seven minutes on the grant has run out and the session has not. The scopes are read
    # from the ledger for this call: its zone is refused here, and the grant that stands gets
    # a session made without it, though the lease in hand had eight minutes left.
    r.clock["now"] += datetime.timedelta(minutes=7)
    assert "is outside what was approved on aws-prod" in change(r)[1] and len(changes(r)) == 1
    assert change(r, ZB, "db.internal.example.net", "CNAME")[0] is False
    assert len(changes(r)) == 2 and [s["Resource"] for s in changes(r)[-1]["policy"]["Statement"]] == [
        [f"arn:aws:route53:::hostedzone/{ZB}"]]
    assert [w["grant"] for w in wrote(r)] == [day["id"], kept["id"], kept["id"]]
    # A second call on the same scopes uses the session in hand: no new one.
    assert change(r, ZB, "db.internal.example.net", "CNAME")[0] is False and len(changes(r)) == 2


def test_a_change_is_leased_to_bab_s_own_tools_alone_and_only_by_its_own_name(r):
    approved(r, asked())
    # The agent's own lease on everything it holds is the read session, and leaves the change out.
    mine = r.c.post("/leases", json={"integration": "aws-prod"}, headers=LEDGER)
    assert mine.status_code == 200 and (mine.json()["granted"], mine.json()["refused"]) == ([READ], [DNS])
    assert "scopes" not in mine.json()
    # Named by the agent itself it is not leased: the tools put every change on record.
    named = r.c.post("/leases", json={"integration": "aws-prod", "permissions": [DNS]}, headers=LEDGER)
    assert named.status_code == 403 and named.json()["detail"]["refused"] == [DNS]
    assert changes(r) == []
    # An agent that holds the change and nothing that reads can make it, and is told why it cannot read.
    made = room_with_change_alone(r)
    assert made == [False, True]


def room_with_change_alone(r: Room) -> list[bool]:
    r.store.write([__import__("bab.store", fromlist=["Tuple"]).Tuple("team:sre", "team", "agent:watson")])
    filed = r.c.post("/requests", json={"agent": "watson", "integration": "aws-prod", "permissions": [DNS],
                                        "scope": asked(), "reason": WHY}, headers=OWNER)
    assert filed.status_code == 201, filed.text
    assert r.c.post("/requests/decide", json={"ids": [filed.json()["id"]], "verdict": "approve"}, headers=ADMIN).json()[
        "results"][0]["status"] == "approved"
    watson = {"Authorization": "Bearer watson-token"}
    wrote, _ = change(r, headers=watson)
    read, said = r.call("call", {"service": "route53", "action": "ListHostedZones"}, headers=watson)
    assert said == ("watson holds approved changes on aws-prod and nothing that reads there, so nothing can be read; its "
                    "owner can ask for read access. aws.whoami says what is approved")
    assert r.call("whoami", {"account": "aws-prod"}, headers=watson)[1]["approved_changes"] == [{"change": SAID, "ends": "no end date"}]
    return [wrote, read]


def test_the_budget_is_said_at_filing_and_at_the_session(r):
    """Every grant of one shape an agent holds on one account is a statement of one
    session policy, and STS takes 2,048 characters."""
    long = [f"service-{n:02d}-blue-green-canary.payments.internal.app.example.com" for n in range(24)]
    first = check(r, asked(names=long[:12]), widened_because="Twelve names of one service.")
    assert first["ok"] is True
    approved(r, asked(names=long[:12]), widened_because="Twelve names of one service.")
    # A second like it would not fit beside the first: refused at the check and at filing, with the numbers.
    second = check(r, asked(names=long[12:]), widened_because="Twelve more.")
    said = second["problems"][0]["sentence"]
    assert second["ok"] is False and second["problems"][0]["dimension"] is None
    assert said.startswith("this agent already holds 1 of Change DNS records in a hosted zone on aws-prod, and with this "
                           "one the session for them would need a policy of ") and said.endswith(
        " characters where AWS takes 2,048: ask for fewer values, or revoke one first")
    filed = ask(r, asked(names=long[12:]), widened_because="Twelve more.")
    assert (filed.status_code, filed.json()["detail"]) == (422, said)
    # One that is too long by itself says so.
    alone = check(r, asked(ZB, names=[f"{'x' * 90}-{n}.internal.example.net" for n in range(20)]), widened_because="Many.")
    assert alone["problems"][-1]["sentence"].startswith("this request alone would need a session policy of ")
    # Two requests filed while neither was granted may both be approved. The session then says it
    # cannot be made, in a sentence, and STS is not asked.
    for part in (long[12:18], long[18:24]):
        assert ask(r, asked(names=part), widened_because="Six more.").status_code == 201
    waiting = [q["id"] for q in r.c.get("/requests", headers=ADMIN).json()["requests"]]
    for rid in waiting:
        assert r.c.post("/requests/decide", json={"ids": [rid], "verdict": "approve"}, headers=ADMIN).json()["results"][0][
            "status"] == "approved"
    before = len(r.sts.assumed)
    failed, said = change(r, name=long[0])
    assert failed is True and "ledger holds too many approved changes of one kind on aws-prod for one session: the 3 in " \
                              "force make a session policy of " in said and "AWS takes 2,048" in said
    assert len(r.sts.assumed) == before and wrote(r) == []


def test_an_account_whose_role_does_not_carry_the_change_policy_is_flagged_and_still_filed(r):
    flag = {"dimension": None, "sentence": ("this account's role does not carry the change policy (bab-changes) yet, so "
                                            "the change would be refused by AWS until it does")}
    # The role carries it: nothing is said. It was asked once, on a session held to the one read of the role itself.
    assert check(r, asked())["flags"] == [] and check(r, asked())["flags"] == []
    (asked_iam,) = sessions(r, "bab-changes")
    assert asked_iam["policy"] == {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["iam:ListAttachedRolePolicies"], "Resource": [ROLE]}]}
    # Another account's role does not: a flag for the reviewer, no problem, and the request is filed with it.
    r.connect("aws-dev", "222222222222", [READ])
    ATTACHED["RoomAccess"] = ["ReadOnlyAccess"]
    r.aws.answers["route53:ListHostedZones"]["HostedZones"][0]["Name"] = "example.com."
    out = r.c.post("/requests/check", json={"agent": "ledger", "integration": "aws-dev", "shape": DNS, "scope": asked(),
                                            "reason": WHY}, headers=OWNER).json()
    assert (out["ok"], out["problems"], out["flags"]) == (True, [], [flag])
    assert out["scope"]["flags"] == [flag] and out["scope"]["account"]["id"] == "222222222222"
    filed = r.c.post("/requests", json={"agent": "ledger", "integration": "aws-dev", "permissions": [DNS], "scope": asked(),
                                        "reason": WHY}, headers=OWNER)
    assert filed.status_code == 201 and filed.json()["flags"] == [flag]
    assert r.c.get("/requests", headers=ADMIN).json()["requests"][-1]["flags"] == [flag]
    # Where it cannot be told (the role may not read its own attachments), nothing is said.
    r.connect("aws-lab", "333333333333", [READ])
    ATTACHED["RoomAccess"] = MintError("AWS refused listing the role's policies: AccessDenied")
    lab = r.c.post("/requests/check", json={"agent": "ledger", "integration": "aws-lab", "shape": DNS, "scope": asked(),
                                            "reason": WHY}, headers=OWNER).json()
    assert (lab["ok"], lab["flags"]) == (True, [])
    assert aws_changes.NO_BOUNDARY.format(name="bab-changes") == flag["sentence"]


# ---- a custom change: what the request itself names ---------------------------------------

CUSTOM = "aws_custom_change"
SERVICE = f"arn:aws:ecs:us-east-1:{PROD}:service/main/web"
TEAM = {"operator": "StringEquals", "key": "aws:ResourceTag/team", "values": ["platform"]}
TEAM_TEXT = '{"operator":"StringEquals","key":"aws:ResourceTag/team","values":["platform"]}'
IS_CUSTOM = {"dimension": None, "sentence": "custom change: not one of the room's described changes"}
EVERY = {"dimension": "resource", "sentence": "no resource named: every resource the action reaches in this account",
         "value": "*"}
NO_REASON = {"dimension": None, "sentence": "no reason given for the wider scope"}
CUSTOM_POLICY = ('{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["ecs:UpdateService"],'
                 '"Resource":["arn:aws:ecs:us-east-1:111111111111:service/main/web"],'
                 '"Condition":{"StringEquals":{"aws:ResourceTag/team":["platform"]}}}]}')


def custom(actions=("ecs:UpdateService",), resources=(SERVICE,), conditions=(), **more) -> dict:
    return {"actions": list(actions), **({"resources": list(resources)} if resources is not None else {}),
            **({"conditions": list(conditions)} if conditions else {}), **more}


def sentences(found, key="problems") -> list[str]:
    return [p["sentence"] for p in found[key]]


def test_a_custom_change_is_a_shape_whose_scope_is_the_actions_the_resources_and_the_conditions():
    change = ROOM.action(CUSTOM)
    assert (change.tier, change.vendor, change.shape.family, change.extra.get("iam")) == ("mutate", "aws", "aws", None)
    assert change.shape.bind == {"custom": True, "actions": [], "resource": None, "conditions": []}
    assert [(d.name, d.required, d.values, d.wildcard) for d in change.shape.dimensions] == [
        ("action", True, "pattern", "flagged"), ("resource", True, "pattern", "flagged"),
        ("condition", False, "pattern", "flagged")]
    assert [a.name for a in ROOM.shapes_for("aws")] == [DNS, CUSTOM]
    # It says nothing else in its bind, and takes those three dimensions and no others.
    raw = shaped(bind={"custom": True})
    with pytest.raises(CatalogueError, match="bind.aws.custom is true, and says nothing else"):
        Catalogue.from_dict(raw)
    del raw["actions"][1]["extra"]["shape"]["bind"]["aws"]["actions"]
    raw["actions"][1]["extra"]["shape"]["bind"]["aws"] = {"custom": True}
    with pytest.raises(CatalogueError, match="a custom change takes the dimensions action, resource, condition"):
        Catalogue.from_dict(raw)
    # The line is made from what the scope names, with the account it is for.
    doc = {"where": {"action": ["ecs:UpdateService", "ecs:TagResource", "ecs:UntagResource", "ecs:PutClusterCapacityProviders"],
                     "resource": [SERVICE, SERVICE + "2"], "condition": [TEAM_TEXT]}, "account": {"name": "aws-prod"}}
    said = aws_scopes.FAMILY.said(change.shape, doc)
    assert said == ("Custom change in aws-prod: ecs:UpdateService, ecs:TagResource, ecs:UntagResource and 1 more on 2 "
                    "resources, under 1 condition")
    assert aws_scopes.FAMILY.said(change.shape, {"where": {"action": ["ecs:UpdateService"]}}) == (
        "Custom change in the account: ecs:UpdateService on every resource it reaches")
    assert aws_scopes.FAMILY.said(ROOM.action(DNS).shape, scope()) is None
    # No data about AWS's actions rides in this build: the seam for it is empty.
    assert aws_scopes.REFERENCE is None


def test_a_custom_request_is_checked_whole_shown_as_it_will_be_sent_and_flagged_as_custom(r):
    listed = r.c.get("/integrations/aws-prod/shapes", headers=OWNER).json()["shapes"]
    assert [(x["shape"], x.get("custom"), x["offered"]) for x in listed] == [(DNS, None, True), (CUSTOM, True, True)]
    assert listed[-1]["description"].endswith("Prefer a described change whenever one fits, and ask for this only for a "
                                              "change the list does not have.")
    out = check(r, custom(conditions=[TEAM]), CUSTOM)
    assert (out["ok"], out["problems"], out["flags"]) == (True, [], [IS_CUSTOM])
    assert out["said"] == "Custom change in aws-prod: ecs:UpdateService on 1 resource, under 1 condition"
    assert out["opens"] == [{"service": "aws", "actions": ["ecs:UpdateService"], "resources": [SERVICE],
                             "conditions": {"StringEquals": {"aws:ResourceTag/team": ["platform"]}}}]
    assert out["scope"]["where"] == {"action": ["ecs:UpdateService"], "resource": [SERVICE], "condition": [TEAM_TEXT]}
    assert policy_text(aws_scopes.FAMILY.policy(ROOM.action(CUSTOM).shape, [out["scope"]])) == CUSTOM_POLICY
    # The singular names and a condition as its one line are the same request.
    same = check(r, {"action": "ecs:UpdateService", "resource": [SERVICE], "condition": [TEAM_TEXT]}, CUSTOM)
    assert same["scope"]["where"] == out["scope"]["where"] and same["opens"] == out["opens"]
    # Two conditions on one key are one, and one on another operator is beside it.
    merged = check(r, custom(conditions=[TEAM, {**TEAM, "values": ["data"]},
                                         {"operator": "StringLike", "key": "ecs:cluster", "values": "arn:aws:ecs:*:*:cluster/main*"}]),
                   CUSTOM)
    assert merged["opens"][0]["conditions"] == {"StringEquals": {"aws:ResourceTag/team": ["platform", "data"]},
                                                "StringLike": {"ecs:cluster": ["arn:aws:ecs:*:*:cluster/main*"]}}
    assert merged["flags"] == [IS_CUSTOM]  # a pattern in a condition narrows: it is no wider request


@pytest.mark.parametrize("where,dimension,says", [
    (custom(actions=["UpdateService"]), "action",
     "UpdateService is not an AWS action: one is written service:Action, as in route53:ChangeResourceRecordSets"),
    (custom(actions=["*"]), "action", "* is not an AWS action"),
    (custom(actions=["s3:*"]), "action",
     "s3:* is every action of s3, which is not a change a reviewer can read: name each action the agent needs"),
    (custom(actions=[]), "action", "a custom change names the AWS actions it is for, each as service:Action"),
    (custom(actions=["iam:AttachRolePolicy"]), "action",
     "iam:AttachRolePolicy cannot be asked for: iam decides who may sign in and as what, and is never changed through the room"),
    (custom(actions=["iam:Pass*"]), "action", "iam:Pass* cannot be asked for: iam decides who may sign in"),
    (custom(actions=["sts:AssumeRole"]), "action", "sts decides who may sign in and as what"),
    (custom(actions=["organizations:LeaveOrganization"]), "action", "organizations is the AWS organization"),
    (custom(actions=["account:DeleteAlternateContact"]), "action", "account is the AWS organization and the account's own standing"),
    (custom(actions=["budgets:ModifyBudget"]), "action", "budgets is billing, and is never changed through the room"),
    (custom(actions=["ce:UpdateCostCategoryDefinition"]), "action", "ce is billing"),
    (custom(actions=["aws-portal:ModifyAccount"]), "action", "aws-portal is billing"),
    (custom(actions=["s3:GetObject"]), "action", "s3:GetObject cannot be asked for: it reads data"),
    (custom(actions=["s3:Get*"]), "action", "s3:Get* cannot be asked for: it reads data"),
    (custom(actions=["ecr:GetAuthorizationToken"]), "action", "it hands back a credential"),
    (custom(resources=["web"]), "resource", "web is not an ARN: one is written arn:partition:service:region:account:resource"),
    (custom(resources=["arn:aws:ecs:us-east-1:222222222222:service/main/web"]), "resource",
     "is in account 222222222222, and this connection is account 111111111111: a change is for this account"),
    (custom(resources=["arn:aws:ecs:us-east-1:*:service/main/web"]), "resource",
     "does not name one account: write this account's id, 111111111111, where the ARN takes one"),
    (custom(resources=["arn:aws-cn:ecs:cn-north-1:111111111111:service/main/web"]), "resource",
     "is in the aws-cn partition, and this account is in aws"),
    (custom(resources=["arn:AWS:Ecs:us-east-1:111111111111:service/main/web"]), "resource", "is not an ARN AWS would read"),
    (custom(conditions=[{"operator": "Sometimes", "key": "aws:ResourceTag/team", "values": ["x"]}]), "condition",
     "Sometimes is not a condition operator this takes: one of StringEquals"),
    (custom(conditions=[{"operator": "StringEquals", "key": "team", "values": ["x"]}]), "condition",
     "team is not a condition key"),
    (custom(conditions=[{"operator": "StringEquals", "key": "aws:ResourceTag/team", "values": []}]), "condition",
     "the condition on aws:ResourceTag/team names no value it can be read with"),
    (custom(conditions=['{"operator":"StringEquals"}']), "condition", "is not a condition: a condition is written"),
    (custom(conditions=["{not json}"]), "condition", "cannot be read: a condition is written"),
])
def test_what_a_custom_change_may_not_name_is_a_problem_in_a_sentence_and_is_not_filed(r, where, dimension, says):
    out = check(r, where, CUSTOM)
    assert out["ok"] is False and out["opens"] == []
    hit = next((p for p in out["problems"] if p["dimension"] == dimension and says in p["sentence"]), None)
    assert hit is not None, out["problems"]
    filed = ask(r, where, CUSTOM)
    assert filed.status_code == 422 and filed.json()["detail"] == out["problems"][0]["sentence"]
    assert r.c.get("/requests", headers=ADMIN).json()["requests"] == []


def test_a_wide_custom_request_is_flagged_for_its_reviewer_and_may_still_be_filed(r):
    # No resource, or every one: allowed, said in its own words, and it asks why.
    for where in (custom(resources=None), custom(resources=["*"]), custom(resources=["*", SERVICE])):
        out = check(r, where, CUSTOM)
        assert (out["ok"], out["flags"]) == (True, [EVERY, IS_CUSTOM, NO_REASON]), where
        assert out["opens"][0]["resources"] == ["*"] and "resource" not in out["scope"]["where"]
        assert out["said"] == "Custom change in aws-prod: ecs:UpdateService on every resource it reaches"
        assert "name the ARN of each resource the change is for, where the action can be held to one" in sentences(
            out, "suggestions")
    reasoned = check(r, custom(resources=["*"]), CUSTOM, widened_because="The service is created by the change itself.")
    assert reasoned["flags"] == [EVERY, IS_CUSTOM]
    # A pattern of actions or of resources stands for more than one: flagged as any wildcard is.
    wild = check(r, custom(actions=["ecs:Update*"], resources=[f"arn:aws:ecs:*:{PROD}:service/main/*"]), CUSTOM,
                 widened_because="Every service of one cluster.")
    assert wild["ok"] is True and sentences(wild, "flags") == [
        "action ecs:Update* stands for more than one action",
        f"resource arn:aws:ecs:*:{PROD}:service/main/* stands for more than one resource", IS_CUSTOM["sentence"]]
    # ARNs that name no account are this account's: a hosted zone, a bucket and its objects, an API.
    free = check(r, custom(actions=["s3:PutBucketTagging", "apigateway:PATCH"],
                           resources=["arn:aws:s3:::acme-logs", "arn:aws:s3:::acme-logs/*", "arn:aws:apigateway:us-east-1::/restapis/a1b2c3"]),
                 CUSTOM, widened_because="The bucket's objects.")
    assert free["ok"] is True and len(free["opens"][0]["resources"]) == 3
    # Where a described change is the same action, the check says to ask for that one.
    dns = check(r, custom(actions=["route53:ChangeResourceRecordSets"], resources=[f"arn:aws:route53:::hostedzone/{ZA}"]), CUSTOM)
    assert dns["ok"] is True and dns["flags"] == [IS_CUSTOM] and sentences(dns, "suggestions")[-1] == (
        "Change DNS records in a hosted zone (aws_route53_records_change) is a described change for "
        "route53:ChangeResourceRecordSets: ask for that when it fits, and for a custom change only when it does not")
    # Filed, the request carries its flags to the review listing, with what it opens as it will be sent.
    filed = ask(r, custom(resources=["*"]), CUSTOM, widened_because="The service is created by the change itself.")
    assert filed.status_code == 201, filed.text
    row = r.c.get("/requests", headers=ADMIN).json()["requests"][-1]
    assert (row["kind"], row["shape"], row["flags"]) == ("scoped", CUSTOM, [EVERY, IS_CUSTOM])
    assert row["said"] == "Custom change in aws-prod: ecs:UpdateService on every resource it reaches"
    assert row["opens"] == [{"service": "aws", "actions": ["ecs:UpdateService"], "resources": ["*"], "conditions": {}}]


def test_a_custom_change_is_made_on_its_own_session_and_a_reviewer_may_narrow_it(r):
    other = f"arn:aws:ecs:us-east-1:{PROD}:service/main/batch"
    filed = ask(r, custom(resources=[SERVICE, other], conditions=[TEAM]), CUSTOM)
    assert filed.status_code == 201, filed.text
    # The reviewer takes one resource away, and gives it a week.
    out = r.c.post("/requests/decide", headers=ADMIN, json={
        "ids": [filed.json()["id"]], "verdict": "approve", "days": 7,
        "scope": {"action": ["ecs:UpdateService"], "resource": [SERVICE], "condition": [TEAM_TEXT]}})
    assert out.status_code == 200 and out.json()["results"][0]["status"] == "approved", out.text
    grant = r.c.get("/agents/ledger/grants", headers=OWNER).json()["grants"][-1]
    assert (grant["said"], grant["days"], grant["flags"]) == (
        "Custom change in aws-prod: ecs:UpdateService on 1 resource, under 1 condition", 7, [IS_CUSTOM])
    r.aws.answers["ecs:UpdateService"] = {"service": {"serviceName": "web", "desiredCount": 2}}
    failed, said = r.call("call", {"service": "ecs", "action": "UpdateService",
                                   "params": {"cluster": "main", "service": "web", "desiredCount": 2}})
    assert failed is False, said
    (made,) = changes(r)
    assert policy_text(made["policy"]) == CUSTOM_POLICY and made["managed"] is None
    assert wrote(r) == [{"agent": "ledger", "toolset": "aws", "integration": "aws-prod", "permission": CUSTOM,
                         "method": "ecs:UpdateService", "glob": None, "status": 200, "grant": grant["id"]}]
    # Another action is not this change; what it names AWS holds, and a refusal says what is approved.
    assert r.call("call", {"service": "ecs", "action": "DeleteService", "params": {"service": "web"}})[1] == (
        "ecs:DeleteService is not a change that was approved on aws-prod: this agent may make a custom change in aws-prod: "
        "ecs:UpdateService on 1 resource, under 1 condition only; its owner can ask for more")
    # A described change and a custom one for the same action are two sessions: the call goes to the one its zone fits.
    approved(r, asked())
    approved(r, custom(actions=["route53:ChangeResourceRecordSets"], resources=[f"arn:aws:route53:::hostedzone/{ZB}"]), CUSTOM)
    assert change(r, ZB, "db.internal.example.net", "CNAME")[0] is False
    assert [s["Resource"] for s in changes(r)[-1]["policy"]["Statement"]] == [[SERVICE], [f"arn:aws:route53:::hostedzone/{ZB}"]]
    assert change(r, ZA)[0] is False and policy_text(changes(r)[-1]["policy"]) == ONE_SCOPE
    assert [w["permission"] for w in wrote(r)] == [CUSTOM, CUSTOM, DNS]
    # A scope kept by an older release that names what is refused now opens nothing: no statement is written for it.
    stale = {"where": {"action": ["iam:CreateUser"], "resource": ["*"]}}
    assert aws_scopes.FAMILY.statement(ROOM.action(CUSTOM).shape, stale) is None
    assert aws_scopes.FAMILY.opens({}, ROOM.action(CUSTOM).shape, stale) == []


@pytest.mark.parametrize("spec,role,hops", [(FLAT, FLAT["role_arn"], 1), (SPOKE, SPOKE["spoke_role_arn"], 2)])
def test_a_session_bab_makes_for_itself_is_held_to_one_action_on_either_path(spec, role, hops):
    """Reading a list and reading a role's attached policies: each is a brief session with
    nobody behind it, whose policy allows that one action. Under an organization the hop
    into the hub carries none, and the session on the account's role does."""
    calls = []
    minter = sts(calls)
    listing = Catalogue.from_dict(shaped()).action("aws_dns_change").shape.dimension("zone").listing
    made = aws_changes.scope_credential(minter, "aws-prod", spec, listing)
    assert set(made) == {"aws_access_key_id", "aws_secret_access_key", "aws_session_token"} and len(calls) == hops
    kind, to, name, seconds, policy, managed = calls[-1]
    assert (to, name, seconds, managed) == (role, "bab-list", 900, None)
    assert policy == {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["route53:ListHostedZones"], "Resource": ["*"]}]}
    assert [c[4] is None for c in calls[:-1]] == [True] * (hops - 1) and kind == ("assume-role" if hops == 2 else "web-identity")
    # Whether the role carries the policy for changes: yes, no, or it cannot be told. Asked once and used again.
    calls.clear()
    assert aws_changes.accepts(minter, spec, "bab-changes") is True and aws_changes.accepts(minter, spec, "bab-changes") is True
    assert len(calls) == hops and calls[-1][2] == "bab-changes" and calls[-1][4]["Statement"] == [
        {"Effect": "Allow", "Action": ["iam:ListAttachedRolePolicies"], "Resource": [role]}]
    assert aws_changes.accepts(minter, spec, "another-name") is False
    ATTACHED[role.rsplit("/", 1)[1]] = MintError("AWS refused listing the role's policies: AccessDenied")
    assert aws_changes.accepts(sts([]), spec, "bab-changes") is None
    # A minter that cannot say, and a room that names no policy, are asked nothing.
    assert aws_changes.accepts(object(), spec, "bab-changes") is None and aws_changes.accepts(minter, spec, "") is None
    assert aws_changes.account_of(spec) == ("111111111111", "aws") and aws_changes.account_of({}) == ("", "aws")
