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

from bab import aws_scopes, catalogue
from bab.catalogue import Action, Catalogue, CatalogueError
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
        "items": "HostedZones", "value": "Id", "label": "Name", "strip": "/hostedzone/", "label_strip": ".", "marks": {},
        "page": {}}
    # Held beside a read, the change adds nothing to the read session's policy: it has a session of its own.
    read = cat.action("aws_dns_read")
    assert policy_text(session_policy([read, change])) == policy_text(session_policy([read]))
    assert session_policy([change]) is None
    assert copy.deepcopy(change.extra).get("iam") is None and POLICY_MAX == aws_scopes.POLICY_MAX == 2048
    assert catalogue.load("catalogues/room.yaml").action("aws_ecs_update_service").shape is None
