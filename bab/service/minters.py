"""Minters: one per credential family. Each turns a granted permission set into a
short-lived vendor credential, scoped as far as the vendor allows, and can end
one early where the vendor allows that too.

bab is the only principal the vendor trusts; agents never hold anything standing.
Where a vendor's own key does not expire (Datadog), bab may keep one per agent and
hand it out lease after lease: the lease is still the hour, and the key goes when
what the agent may do changes (see DatadogMinter.mint_standing).

Three vendors have no identity of bab's to trust and are connected with a credential the
room hands over: any MCP server (a bearer token), Amplitude (a service account) and
Atlassian (an account's email and API token). bab keeps that credential in the secret
store, never in its ledger (see KeptCredential). A vendor whose API the catalogue describes
(`vendors.<name>.rest`) is connected the same way with one token, and needs no minter of
its own here: `KeptTokenMinter` is made from what the catalogue says.

An MCP server whose app issues its own tokens is the third way: bab signs in with its own
signed identity, names the agent, and the app answers with a token for that agent that
ends by itself within 15 minutes. Nothing is kept (see McpMinter).
"""

from __future__ import annotations

import base64
import calendar
import fnmatch
import json
import logging
import os
import re
import secrets
import threading
import time
import urllib.parse
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any, Protocol

import httpx

from bab import aws_scopes
from bab.catalogue import Action, Catalogue, Vendor
from bab.service import models as discovery
from bab.service.keys import (
    NAME_OK,
    SERO_ACTING_EMAIL_ENV,
    SERO_AUDIENCE_ENV,
    SERO_NAMESPACE_ENV,
    SERO_URL_ENV,
    Connections,
    Kept,
    KeyStore,
    KeyStoreError,
    connections_from_env,
    sero_keys_from_env,
)

log = logging.getLogger(__name__)


class MintError(RuntimeError):
    """The vendor refused, or the integration is not set up for minting."""


class NotConfigured(MintError):
    """bab holds nothing for this vendor yet; connecting it is what is missing, not a retry."""


class NameTaken(MintError):
    """The vendor already has a credential under the name asked for."""


class BadCredential(MintError):
    """What a room handed over to connect with is not what the vendor's connection takes.
    The sentence names fields, never a value."""


class Unreachable(MintError):
    """The identity is granted on the connection but a vendor surface it should reach did not answer
    (a probe's second step); the console shows it as the vendor's failure, not the connection's."""


@dataclass(frozen=True)
class Minted:
    credential: dict[str, Any]  # vendor shape, handed to the agent
    expires_at: float  # epoch seconds
    handle: dict[str, Any]  # what `end` needs; {} when the vendor cannot end early
    note: str = ""  # one line the console shows about how far the vendor narrows


class Minter(Protocol):
    """A minter may also offer `mint_standing` (the same arguments as `mint`: a lease on
    everything the agent holds, which may hand out a key kept across leases) and
    `drop(agent, integration_id)` (what the agent may do there changed or ended: a kept
    key goes). The service calls them when they are there.

    A vendor connected with a credential of its own offers `keep(integration_id, credential)`
    (validate it and keep it), `forget(integration_id)` (the connection is gone) and
    `catalog_token(integration_id, spec)` (a token and when it ends, for the gateway to list
    the vendor's tools with; no agent is behind that call). `check_spec(spec)` refuses a
    connection's settings before anything is saved."""

    name: str

    def mint(self, agent: str, integration_id: str, spec: dict, permissions: list[Action],
             seconds: int) -> Minted: ...

    def end(self, handle: dict) -> None: ...


class StaticMinter:
    """Tests and local runs: an opaque credential naming what it covers."""

    name = "static"

    def __init__(self, now=time.time):
        self.now = now
        self.ended: list[dict] = []
        self.minted: list[dict] = []
        self.probed: list[tuple] = []
        # Accounts whose spoke role is missing, for discover tests.
        self.refusing_accounts: set[str] = {"222222222222"}

    def mint(self, agent, integration_id, spec, permissions, seconds):
        self.minted.append({"agent": agent, "integration": integration_id, "spec": dict(spec)})
        token = base64.urlsafe_b64encode(json.dumps({
            "agent": agent, "integration": integration_id, "permissions": [p.name for p in permissions],
        }).encode()).decode()
        return Minted({"token": token}, self.now() + seconds, {"token": token}, "a test credential")

    def end(self, handle):
        self.ended.append(handle)

    def identity(self, audience: str = "sts.amazonaws.com") -> dict:
        return {"subject": "static-minter", "email": None, "audience": audience}

    def probe(self, role_arn: str, audience: str = "sts.amazonaws.com", hub_role_arn: str | None = None,
              external_id: str | None = None) -> dict:
        self.probed.append((role_arn, hub_role_arn, external_id))
        for arn in (hub_role_arn, role_arn):
            if arn and "refuse" in arn:
                raise MintError(f"AWS refused {arn}: AccessDenied")
        if hub_role_arn and role_arn.split(":")[4] in self.refusing_accounts:
            raise MintError(f"AWS refused {role_arn}: AccessDenied")
        return {"account": role_arn.split(":")[4], "assumed_arn": role_arn.replace(":role/", ":assumed-role/") + "/bab-probe",
                "hops": 2 if hub_role_arn else 1}

    def list_accounts(self, hub_role_arn: str, audience: str = "sts.amazonaws.com") -> list[dict]:
        return [{"id": "111111111111", "name": "acme-prod", "email": None, "status": "ACTIVE"},
                {"id": "222222222222", "name": "acme-data", "email": None, "status": "ACTIVE"}]


# ---- AWS: AssumeRoleWithWebIdentity with a session policy -----------------------

METADATA_IDENTITY_URL = (
    "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/identity"
)
TOKEN_FILE_ENV = "BAB_AWS_WEB_IDENTITY_TOKEN_FILE"
DEFAULT_AUDIENCE = "sts.amazonaws.com"
_ROLE_ARN = re.compile(r"^arn:aws[a-z-]*:iam::\d{12}:role/[\w+=,.@/-]+$")
_SESSION_NAME_BAD = re.compile(r"[^\w+=,.@-]")
_AWS_REGION = re.compile(r"^[a-z]{2}(-gov)?-[a-z]+-\d$")
MIN_SECONDS, MAX_SECONDS = 900, 43200


def session_name(prefix: str, agent: str) -> str:
    return _SESSION_NAME_BAD.sub("-", f"{prefix}{agent}")[:64].ljust(2, "x")


def jwt_claims(token: str) -> dict:
    """The claims of an unverified JWT bab was handed by its own metadata server."""
    try:
        payload = token.split(".")[1]
        return json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    except (IndexError, ValueError) as exc:
        raise MintError("bab's identity token is not a JWT") from exc


def web_identity_token(audience: str) -> str:
    """bab's own Google ID token, from the metadata server (or a file for tests)."""
    path = os.environ.get(TOKEN_FILE_ENV, "").strip()
    if path:
        with open(path) as fh:
            return fh.read().strip()
    try:
        resp = httpx.get(METADATA_IDENTITY_URL, params={"audience": audience, "format": "full"},
                         headers={"Metadata-Flavor": "Google"}, timeout=5.0)
    except httpx.HTTPError as exc:
        raise MintError(f"no identity token: the metadata server did not answer ({exc})") from exc
    if resp.status_code != 200:
        raise MintError("no identity token: bab's service account has no Google identity linked")
    return resp.text.strip()


# Data-plane reads a read permission never means: object bodies, secret and parameter
# values, table items, queue messages, stream records, query result rows, decryption.
# Denied in every session whatever a permission's `iam` list says, so a wildcard like
# s3:Get* in a catalogue entry can widen configuration reads but never reach the data.
DATA_PLANE_DENY = (
    "s3:GetObject", "s3:GetObjectVersion", "s3:GetObjectTorrent", "s3:SelectObjectContent",
    "secretsmanager:GetSecretValue", "secretsmanager:BatchGetSecretValue",
    "ssm:GetParameter", "ssm:GetParameters", "ssm:GetParametersByPath", "ssm:GetParameterHistory",
    "kms:Decrypt", "kms:GenerateDataKey*", "kms:GetPublicKey",
    "dynamodb:GetItem", "dynamodb:BatchGetItem", "dynamodb:Query", "dynamodb:Scan",
    "dynamodb:ExecuteStatement", "dynamodb:PartiQLSelect",
    "sqs:ReceiveMessage", "kinesis:GetRecords", "kinesis:GetShardIterator",
    "athena:GetQueryResults", "athena:GetQueryResultsStream",
    "rds-data:ExecuteStatement", "rds-data:BatchExecuteStatement", "redshift-data:GetStatementResult",
    "timestream-query:Query", "lambda:GetFunction", "lambda:GetLayerVersion",
)
# The rest of what AWS's own ReadOnlyAccess opens that is not configuration, read from the
# policy itself (version v193 of 2026-12-09, 3,325 action patterns): the contents of the
# stores the list above does not name, source and package contents, mail, and the reads
# that hand back a credential. A session carries the entries its Allow can reach
# (`data_deny`): all of them under Full read access, an area's services under an area, and
# for a permission held by its own name only what one of its actions matches. Read again
# from the policy when AWS adds a store; an entry may use `*` anywhere in the action name.
READ_ONLY_DATA = (
    "s3-object-lambda:GetObject*", "s3express:CreateSession", "s3tables:GetTableData", "s3vectors:*Vectors",
    "dynamodb:GetRecords", "dynamodb:ReadDataForReplication", "dynamodb:SearchVectors",
    "dax:*GetItem", "dax:Query", "dax:Scan", "sdb:Select", "sdb:GetAttributes", "cassandra:Select", "es:ESHttp*",
    "kinesisvideo:Get*", "glacier:GetJobOutput", "healthlake:ReadResource", "healthlake:Search*",
    "kendra:Query", "bedrock:*Retrieve*", "bedrock:GetAgentMemory",
    "codecommit:GitPull", "codecommit:GetBlob", "codecommit:GetFile",
    "ecr:GetDownloadUrlForLayer", "codeartifact:GetPackageVersionAsset", "codeartifact:ReadFromRepository",
    "workmail:GetRawMessageContent",
)
READ_ONLY_CREDENTIALS = (
    "ecr:GetAuthorizationToken", "codeartifact:GetAuthorizationToken",
    "cognito-identity:GetCredentials*", "cognito-identity:GetOpenIdToken*",
    "connect:GetFederationToken", "lightsail:GetBucketAccessKeys", "ec2:GetPasswordData", "appsync:ListApiKeys",
)
# Actions whose answer is a credential. A lease is the only credential an agent's call
# runs on: bab's AWS tools send none of these (tools_aws.py), and no change may name one.
CREDENTIAL_READS = (
    "sts:Assume*", "sts:Get*Token", "ecr:GetAuthorizationToken", "ecr-public:GetAuthorizationToken",
    "codeartifact:GetAuthorizationToken", "redshift:GetClusterCredentials*",
    "redshift-serverless:GetCredentials", "sso:GetRoleCredentials",
    "cognito-identity:GetCredentialsForIdentity", "cognito-identity:GetOpenIdToken*",
    "iam:CreateAccessKey", "iam:CreateLoginProfile", "iam:CreateServiceSpecificCredential",
    "lightsail:DownloadDefaultKeyPair", "lightsail:GetInstanceAccessDetails",
)


# A level is leased as AWS's own read-only policy, passed to STS by name, with a short
# inline policy beside it. The inline policy then no longer grows with what is held: the
# managed policy is the Allow, and the inline one only takes away.
READ_ONLY_POLICY = "arn:{partition}:iam::aws:policy/ReadOnlyAccess"
# The longest inline session policy STS is sent, in characters as sent.
POLICY_MAX = 2048


def _prefix(action: str) -> str:
    """The service an IAM action belongs to: `ec2` of `ec2:Describe*`."""
    return action.partition(":")[0]


def area_scope(permissions: list[Action]) -> tuple[str, ...] | None:
    """What a session for these permissions is held to when the only levels among them are
    areas: `<service>:*` for every service of the permissions those areas cover, then the
    exact actions of whatever else is held (a write, a read outside the areas) on a
    service the areas do not already open. None when no level is held, or when the
    vendor's `all` is: then nothing is held to areas. `permissions` is a lease's expanded
    list (`Catalogue.expanded`): each level with the permissions it covers."""
    levels = [p for p in permissions if p.level]
    if not levels or any(p.level == "all" for p in levels):
        return None
    covered = {name for p in levels for name in p.covers}
    services = sorted({_prefix(a) for p in permissions if p.name in covered for a in (p.extra.get("iam") or [])})
    if not services:
        held = ", ".join(p.name for p in levels)
        raise MintError(f"{held} covers no permission that lists AWS actions here, so no session can be held to it")
    apart = sorted({a for p in permissions if not p.level and p.name not in covered
                    for a in (p.extra.get("iam") or []) if _prefix(a) not in services})
    return (*(f"{service}:*" for service in services), *apart)


def _reaches(allowed: str, entry: str) -> bool:
    """Whether an allowed action pattern can match anything a deny entry names. Action
    names are compared without case, as IAM does. Two patterns that both carry `*` on one
    service are taken to meet: an entry too many costs characters, one too few costs the wall."""
    allowed, entry = allowed.lower(), entry.lower()
    if _prefix(allowed) not in ("*", _prefix(entry)):
        return False
    if "*" not in entry:
        return fnmatch.fnmatchcase(entry, allowed)
    return "*" in allowed or fnmatch.fnmatchcase(allowed, entry)


def data_deny(permissions: list[Action]) -> list[str]:
    """The actions a session for these permissions is denied whatever else it holds:
    `DATA_PLANE_DENY` always, then each entry of `READ_ONLY_DATA` and
    `READ_ONLY_CREDENTIALS` the session's Allow can reach. Under Full read access that is
    every one, since the Allow is all of ReadOnlyAccess; under areas, the ones on a service
    the areas open or that a permission held apart names; with no level, the ones an action
    of a held permission matches."""
    more = (*READ_ONLY_DATA, *READ_ONLY_CREDENTIALS)
    if any(p.level == "all" for p in permissions):
        return [*DATA_PLANE_DENY, *more]
    scope = area_scope(permissions)
    allowed = scope if scope is not None else sorted({a for p in permissions for a in (p.extra.get("iam") or [])})
    return [*DATA_PLANE_DENY, *(e for e in more if any(_reaches(a, e) for a in allowed))]


def policy_arns(permissions: list[Action], partition: str = "aws") -> list[dict]:
    """The managed policies a session for these permissions is given by name: AWS's own
    ReadOnlyAccess when a level is held, none otherwise."""
    if not any(p.level for p in permissions):
        return []
    return [{"arn": READ_ONLY_POLICY.format(partition=partition)}]


def session_policy(permissions: list[Action]) -> dict | None:
    """The inline IAM session policy that narrows the role to the granted permissions.
    Each permission's `extra.iam` lists its IAM actions; a permission without one
    adds nothing, and if none has one there is no policy (None): `AwsMinter.mint` then
    makes no session. A write shape AWS enforces lists its actions in its bind and not
    under `extra.iam`, so it adds nothing here either: it is a session of its own. Every
    policy carries the data-plane Deny (`data_deny`): a lease is for configuration and listings.

    With a level held (`permissions` is then the lease's expanded list) the Allow is AWS's
    own ReadOnlyAccess, named beside this policy (`policy_arns`), so this one stays short
    however much the level covers: the data-plane Deny always; for areas alone, a Deny of
    everything outside them (`area_scope`); and an Allow only for what the managed policy
    does not carry or the level does not cover, which is a write, or a read still held by
    its own name."""
    deny = {"Sid": "BabNoData", "Effect": "Deny", "Action": data_deny(permissions), "Resource": "*"}
    if not any(p.level for p in permissions):
        actions = sorted({a for p in permissions for a in (p.extra.get("iam") or [])})
        if not actions:
            return None
        return {"Version": "2012-10-17",
                "Statement": [{"Sid": "BabLease", "Effect": "Allow", "Action": actions, "Resource": "*"}, deny]}
    covered = {name for p in permissions for name in p.covers}
    apart = sorted({a for p in permissions if not p.level and p.name not in covered for a in (p.extra.get("iam") or [])})
    scope = area_scope(permissions)
    return {"Version": "2012-10-17", "Statement": [
        *([{"Sid": "BabLease", "Effect": "Allow", "Action": apart, "Resource": "*"}] if apart else []),
        deny,
        *([{"Sid": "BabAreas", "Effect": "Deny", "NotAction": list(scope), "Resource": "*"}] if scope else [])]}


def change_policy(agent: str, integration_id: str, permissions: list[Action], scopes: dict, account: str,
                  partition: str = "aws") -> dict:
    """The inline policy of a session for a change: `permissions` is one write shape AWS
    enforces, and `scopes` the scoped grants of it that are in force, by the shape's name.
    One statement a grant, written from its scope (`aws_scopes.AwsFamily.policy`), and
    nothing else: no read rides in the session, so what it can do is what was approved.
    Anything else is refused in a sentence: more than the one shape, a permission that is
    not such a shape, a shape with no scope in force."""
    shaped = [p for p in permissions if p.shape is not None and p.shape.family == aws_scopes.NAME]
    if len(permissions) != 1 or len(shaped) != 1:
        raise MintError(f"a session for a change on {integration_id} is made for one change AWS holds to its scope, "
                        f"not for {', '.join(p.name for p in permissions) or 'nothing'}")
    shape = shaped[0]
    docs = [row.get("scope") for row in scopes.get(shape.name) or [] if isinstance(row, dict)]
    policy = aws_scopes.FAMILY.policy(shape.shape, docs, account, partition)
    if policy is None:
        raise MintError(f"{agent} holds {shape.label or shape.name} on {integration_id} with no approved scope in "
                        "force, so no session is made for it")
    return policy


def policy_text(policy: dict | None) -> str:
    """An inline session policy as STS is sent it. One spelling, so the length that is
    checked is the length that is sent. The policy of a session for a change
    (`aws_scopes.Policy`) is written with no spaces."""
    if isinstance(policy, aws_scopes.Policy):
        return aws_scopes.text(policy)
    return json.dumps(policy) if policy else ""


def sts_arguments(role_arn: str, name: str, seconds: int, policy: dict | None, policy_arns: list[dict] | None = None,
                  *, token: str | None = None, external_id: str | None = None) -> dict:
    """What an assume call is sent: the same arguments on both paths, `WebIdentityToken` on
    the first and `ExternalId` on the second hop when there is one."""
    kwargs: dict[str, Any] = {"RoleArn": role_arn, "RoleSessionName": name}
    if token is not None:
        kwargs["WebIdentityToken"] = token
    kwargs["DurationSeconds"] = seconds
    if external_id:
        kwargs["ExternalId"] = external_id
    if policy:
        kwargs["Policy"] = policy_text(policy)
    if policy_arns:
        kwargs["PolicyArns"] = [dict(a) for a in policy_arns]
    return kwargs


# The arguments of an assume call, longest name first so `PolicyArns` is found before `Policy`.
_STS_ARGUMENTS = ("WebIdentityToken", "RoleSessionName", "DurationSeconds", "PolicyArns", "ExternalId", "RoleArn",
                  "Policy")


def sts_refusal(role_arn: str, sent: dict, code: str, message: str) -> MintError:
    """STS's refusal of an assume call as one sentence: which role, and, when STS says it,
    which of the arguments it was sent it did not take. A role that does not admit the
    caller (AccessDenied) names no argument and reads as it always has."""
    message = " ".join(str(message or "").split())
    said = f"{code or 'error'} {message}".strip()
    if code == "PackedPolicyTooLarge":
        return MintError(f"AWS refused {role_arn}: the session policy is too large for one session once AWS packs "
                         f"it (Policy and PolicyArns together): {said}")
    if code == "MalformedPolicyDocument":
        return MintError(f"AWS refused {role_arn}: it could not read the session policy (Policy): {said}")
    if code != "AccessDenied":
        low = message.lower()
        named = next((a for a in _STS_ARGUMENTS if a in sent and a.lower() in low), None)
        if named:
            return MintError(f"AWS refused {role_arn}: it did not take {named} as it was sent: {said}")
    return MintError(f"AWS refused {role_arn}: {said}")


def sts_unsent(role_arn: str, exc: Exception) -> MintError:
    """A call the SDK did not send, or that never got an answer, as one line."""
    return MintError(f"AWS call failed for {role_arn}: {' '.join(str(exc).split())[:600]}")


class AwsMinter:
    """Two shapes of connection. Flat: `role_arn`, assumed with bab's identity. Hub and spoke
    (one hub role per AWS organization, in its management account): `hub_role_arn` assumed
    with bab's identity, then `spoke_role_arn` in the member account assumed from the hub
    with `external_id`; the session policy and the agent's session name go on the second
    hop, which is the one CloudTrail in the member account records. No cross-organization
    assumes: a second organization is a second hub."""

    name = "aws"

    def __init__(self, token_source=web_identity_token, assume=None, assume_role=None, list_org_accounts=None,
                 list_bedrock=None, list_attached=None):
        self.token_source = token_source
        self.assume = assume or self._assume
        self.assume_role = assume_role or self._assume_role
        self.list_org_accounts = list_org_accounts or self._list_org_accounts
        self.list_bedrock = list_bedrock or self._list_bedrock
        self.list_attached = list_attached or self._list_attached

    @staticmethod
    def _assume(role_arn: str, token: str, name: str, seconds: int, policy: dict | None,
                policy_arns: list[dict] | None = None) -> dict:
        """AssumeRoleWithWebIdentity. It takes no SourceIdentity (AssumeRole does); the agent's
        name rides in RoleSessionName, which CloudTrail records as the assumed-role ARN's suffix.
        `policy_arns` are managed policies named beside the inline one (`PolicyArns`)."""
        try:
            import botocore.session
            from botocore import UNSIGNED
            from botocore.config import Config
            from botocore.exceptions import BotoCoreError, ClientError
        except ImportError as exc:  # pragma: no cover
            raise MintError("botocore is not installed; install bab with the [aws] extra") from exc
        sts = botocore.session.get_session().create_client(
            "sts", region_name="us-east-1", config=Config(signature_version=UNSIGNED))
        kwargs = sts_arguments(role_arn, name, seconds, policy, policy_arns, token=token)
        try:
            return sts.assume_role_with_web_identity(**kwargs)
        except ClientError as exc:
            err = exc.response.get("Error", {})
            raise sts_refusal(role_arn, kwargs, str(err.get("Code", "error")), str(err.get("Message", ""))) from exc
        except BotoCoreError as exc:
            raise sts_unsent(role_arn, exc) from exc

    @staticmethod
    def _assume_role(creds: dict, role_arn: str, name: str, seconds: int, policy: dict | None,
                     external_id: str | None, policy_arns: list[dict] | None = None) -> dict:
        """The second hop: AssumeRole from the hub's session into the member account's role,
        with the same inline policy and the same `policy_arns` the one-hop path sends."""
        try:
            import botocore.session
            from botocore.exceptions import BotoCoreError, ClientError
        except ImportError as exc:  # pragma: no cover
            raise MintError("botocore is not installed; install bab with the [aws] extra") from exc
        sts = botocore.session.get_session().create_client(
            "sts", region_name="us-east-1", aws_access_key_id=creds["AccessKeyId"],
            aws_secret_access_key=creds["SecretAccessKey"], aws_session_token=creds["SessionToken"])
        kwargs = sts_arguments(role_arn, name, seconds, policy, policy_arns, external_id=external_id)
        try:
            return sts.assume_role(**kwargs)
        except ClientError as exc:
            err = exc.response.get("Error", {})
            raise sts_refusal(role_arn, kwargs, str(err.get("Code", "error")), str(err.get("Message", ""))) from exc
        except BotoCoreError as exc:
            raise sts_unsent(role_arn, exc) from exc

    @staticmethod
    def _list_org_accounts(creds: dict) -> list[dict]:
        """Every account in the organization the hub's session can see."""
        try:
            import botocore.session
            from botocore.exceptions import BotoCoreError, ClientError
        except ImportError as exc:  # pragma: no cover
            raise MintError("botocore is not installed; install bab with the [aws] extra") from exc
        org = botocore.session.get_session().create_client(
            "organizations", region_name="us-east-1", aws_access_key_id=creds["AccessKeyId"],
            aws_secret_access_key=creds["SecretAccessKey"], aws_session_token=creds["SessionToken"])
        out, token = [], None
        try:
            while True:
                page = org.list_accounts(NextToken=token) if token else org.list_accounts()
                out += [{"id": a["Id"], "name": a.get("Name"), "email": a.get("Email"), "status": a.get("Status")}
                        for a in page.get("Accounts", [])]
                token = page.get("NextToken")
                if not token:
                    return sorted(out, key=lambda a: (a["name"] or "", a["id"]))
        except ClientError as exc:
            err = exc.response.get("Error", {})
            raise MintError(f"AWS refused listing the organization's accounts: {err.get('Code', 'error')} "
                            f"{err.get('Message', '')}".strip()) from exc
        except BotoCoreError as exc:
            raise MintError(f"AWS call failed: {exc}") from exc

    @staticmethod
    def _list_bedrock(creds: dict, region: str) -> tuple[list[dict], list[dict]]:
        """Bedrock's foundation models and system inference profiles in a region, as the
        session sees them (`ListFoundationModels`, `ListInferenceProfiles`), raw."""
        try:
            import botocore.session
            from botocore.exceptions import BotoCoreError, ClientError
        except ImportError as exc:  # pragma: no cover
            raise MintError("botocore is not installed; install bab with the [aws] extra") from exc
        bedrock = botocore.session.get_session().create_client(
            "bedrock", region_name=region, aws_access_key_id=creds["AccessKeyId"],
            aws_secret_access_key=creds["SecretAccessKey"], aws_session_token=creds["SessionToken"])
        profiles: list[dict] = []
        token = None
        try:
            models = list(bedrock.list_foundation_models().get("modelSummaries") or [])
            while True:
                kwargs = {"typeEquals": "SYSTEM_DEFINED", "maxResults": 1000}
                if token:
                    kwargs["nextToken"] = token
                page = bedrock.list_inference_profiles(**kwargs)
                profiles += list(page.get("inferenceProfileSummaries") or [])
                token = page.get("nextToken")
                if not token:
                    return models, profiles
        except ClientError as exc:
            err = exc.response.get("Error", {})
            raise MintError(f"AWS refused listing Bedrock models in {region}: {err.get('Code', 'error')} "
                            f"{err.get('Message', '')}".strip()) from exc
        except BotoCoreError as exc:
            raise MintError(f"AWS call failed: {exc}") from exc

    def _hub(self, hub_role_arn: str, audience: str, agent: str) -> dict:
        """First hop: bab's identity into the organization's hub role, briefly, no policy."""
        if not _ROLE_ARN.match(hub_role_arn):
            raise MintError(f"{hub_role_arn!r} is not an IAM role ARN")
        token = self.token_source(audience)
        return self.assume(hub_role_arn, token, session_name("bab-", agent), MIN_SECONDS, None)["Credentials"]

    def mint(self, agent, integration_id, spec, permissions, seconds, scopes=None):
        """`permissions` is what the lease grants, each level with the permissions it covers
        (`Catalogue.expanded`). With a level among them the session is given AWS's own
        ReadOnlyAccess by name (`PolicyArns`) and a short inline policy, on whichever path
        the connection takes; with none, the inline policy alone, as before. On the one-hop
        path a policy longer than STS takes is refused here, in a sentence, and nothing is
        sent; on an organization's second hop STS decides.

        Every session carries an inline policy. Permissions that would make none (not one
        of them lists an IAM action) are refused here on both paths: a session with no
        narrowing policy would carry everything the account's role has.

        `scopes` makes it a session for a change: `permissions` is then one write shape,
        and `scopes` the scoped grants of it in force, `{shape: [{grant, scope, ...}]}`, as
        the ledger has them now. The inline policy says those scopes and nothing else
        (`aws_scopes`), no managed policy is named beside it, the session lasts the
        shortest time STS makes one for, and a policy longer than STS takes is refused
        here on both paths."""
        audience = str(spec.get("audience") or DEFAULT_AUDIENCE)
        seconds = max(MIN_SECONDS, min(MAX_SECONDS, seconds))
        hub, spoke = str(spec.get("hub_role_arn", "")).strip(), str(spec.get("spoke_role_arn", "")).strip()
        role_arn = spoke if hub and spoke else str(spec.get("role_arn", "")).strip()
        if not _ROLE_ARN.match(role_arn):
            raise MintError(f"integration {integration_id!r} has no IAM role ARN to assume")
        partition, account = role_arn.split(":")[1], role_arn.split(":")[4]
        if scopes is not None:
            policy, arns, seconds = change_policy(agent, integration_id, permissions, scopes, account, partition), [], \
                aws_scopes.SESSION_SECONDS
        else:
            policy, arns = session_policy(permissions), policy_arns(permissions, partition)
        if not policy:
            held = ", ".join(p.name for p in permissions) or "nothing"
            raise MintError(f"no session is made for {agent} on {integration_id}: what it would carry ({held}) lists no "
                            "AWS actions, so no session policy would narrow it, and a session with no policy of its own "
                            "carries everything the account's role has")
        size = len(policy_text(policy))
        log.info("aws session policy for %s on %s: %d characters inline (STS takes %d), %d managed", agent,
                 integration_id, size, POLICY_MAX, len(arns))
        if size > POLICY_MAX and scopes is not None:
            count = sum(len(rows) for rows in scopes.values())
            raise MintError(f"{agent} holds too many approved changes of one kind on {integration_id} for one session: "
                            f"the {count} in force make a session policy of {size:,} characters and AWS takes "
                            f"{POLICY_MAX:,}. Revoking one, or asking for one with fewer values in its place, makes it fit")
        # STS states this limit for the one-hop call. For the second hop of an organization's
        # account it states none, so there STS decides and its refusal is said in a sentence.
        if size > POLICY_MAX and not (hub and spoke):
            raise MintError(f"{agent} holds too many separate AWS permissions on {integration_id} for one session: "
                            f"together they make a session policy of {size:,} characters and AWS takes {POLICY_MAX:,}. "
                            "Asking for Full read access, or for an area, replaces them with one permission")
        # A fake or an older stand-in for STS takes no `policy_arns`: it is named only when there is one.
        named = {"policy_arns": arns} if arns else {}
        if hub and spoke:
            hub_creds = self._hub(hub, audience, agent)
            # Role chaining caps a session at an hour; the lease is an hour anyway.
            resp = self.assume_role(hub_creds, spoke, session_name("bab-", agent), min(seconds, 3600), policy,
                                    str(spec.get("external_id") or "") or None, **named)
        else:
            token = self.token_source(audience)
            resp = self.assume(role_arn, token, session_name("bab-", agent), seconds, policy, **named)
        creds = resp["Credentials"]
        exp = creds["Expiration"]
        expires = exp.timestamp() if hasattr(exp, "timestamp") else float(exp)
        if scopes is not None:
            note = "session for one approved change: its policy is the scopes in force, and nothing else"
        elif arns:
            note = "read-only session for the levels held: AWS's ReadOnlyAccess, less data and anything outside them"
        else:
            note = "session policy narrows to the granted permissions"
        return Minted(
            credential={"aws_access_key_id": creds["AccessKeyId"], "aws_secret_access_key": creds["SecretAccessKey"],
                        "aws_session_token": creds["SessionToken"], "assumed_role_arn": resp["AssumedRoleUser"]["Arn"]},
            expires_at=expires, handle={}, note=note,
        )

    def session_for(self, spec: dict, name: str, policy: dict) -> dict:
        """A brief session on the connection's role for bab's own use, with no agent behind
        it, held to `policy`: the way a probe assumes the role (through the hub for an
        account under an organization), but never without a policy. The credential in a
        lease's own form, used once and kept nowhere."""
        if not policy:
            raise MintError("no session is made without a policy that narrows it")
        hub, spoke = str(spec.get("hub_role_arn") or "").strip(), str(spec.get("spoke_role_arn") or "").strip()
        role_arn = spoke if hub and spoke else str(spec.get("role_arn") or "").strip()
        if not _ROLE_ARN.match(role_arn):
            raise MintError("the connection names no IAM role to assume")
        audience = str(spec.get("audience") or DEFAULT_AUDIENCE)
        if hub and spoke:
            resp = self.assume_role(self._hub(hub, audience, name.removeprefix("bab-")), spoke, name, MIN_SECONDS, policy,
                                    str(spec.get("external_id") or "") or None)
        else:
            resp = self.assume(role_arn, self.token_source(audience), name, MIN_SECONDS, policy)
        creds = resp["Credentials"]
        return {"aws_access_key_id": creds["AccessKeyId"], "aws_secret_access_key": creds["SecretAccessKey"],
                "aws_session_token": creds["SessionToken"]}

    def carries(self, spec: dict, policy_name: str) -> bool | None:
        """Whether the connection's role has the managed policy `policy_name` attached: the
        one that lets it make changes at all. Read with the access the role already has
        (`iam:ListAttachedRolePolicies` on itself), on a session held to that one action.
        True or False when AWS answers; None when it cannot be told (the role may not read
        its own attachments, or AWS did not answer)."""
        hub, spoke = str(spec.get("hub_role_arn") or "").strip(), str(spec.get("spoke_role_arn") or "").strip()
        role_arn = spoke if hub and spoke else str(spec.get("role_arn") or "").strip()
        if not _ROLE_ARN.match(role_arn) or not policy_name:
            return None
        policy = {"Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": ["iam:ListAttachedRolePolicies"], "Resource": [role_arn]}]}
        try:
            names = self.list_attached(self.session_for(spec, "bab-changes", policy), role_arn.rsplit("/", 1)[1])
        except MintError:
            return None
        return policy_name in names

    @staticmethod
    def _list_attached(credential: dict, role_name: str) -> list[str]:
        """The names of the managed policies attached to a role, as the session sees them."""
        try:
            import botocore.session
            from botocore.exceptions import BotoCoreError, ClientError
        except ImportError as exc:  # pragma: no cover
            raise MintError("botocore is not installed; install bab with the [aws] extra") from exc
        iam = botocore.session.get_session().create_client(
            "iam", region_name="us-east-1", aws_access_key_id=credential["aws_access_key_id"],
            aws_secret_access_key=credential["aws_secret_access_key"],
            aws_session_token=credential["aws_session_token"])
        names: list[str] = []
        marker = None
        try:
            while True:
                page = iam.list_attached_role_policies(RoleName=role_name, **({"Marker": marker} if marker else {}))
                names += [str(p.get("PolicyName") or "") for p in page.get("AttachedPolicies") or []]
                marker = page.get("Marker") if page.get("IsTruncated") else None
                if not marker:
                    return names
        except ClientError as exc:
            err = exc.response.get("Error", {})
            raise MintError(f"AWS refused listing the role's policies: {err.get('Code', 'error')}") from exc
        except BotoCoreError as exc:
            raise MintError(f"AWS call failed: {exc}") from exc

    def end(self, handle):  # AWS cannot recall a session; the lease length is the revocation.
        return None

    def identity(self, audience: str = DEFAULT_AUDIENCE) -> dict:
        """Who bab is to AWS: the claims of its own identity token (the `sub` an account
        owner writes into a role's trust policy, with `oaud` = the audience)."""
        claims = jwt_claims(self.token_source(audience))
        return {"subject": str(claims.get("sub", "")), "email": claims.get("email"), "audience": audience,
                "issuer": claims.get("iss")}

    def probe(self, role_arn: str, audience: str = DEFAULT_AUDIENCE, hub_role_arn: str | None = None,
              external_id: str | None = None) -> dict:
        """Assume the role once, briefly, with no policy: does its trust admit bab (a hub or a
        flat role), or the hub (a spoke, when `hub_role_arn` is given)?"""
        if not _ROLE_ARN.match(role_arn):
            raise MintError(f"{role_arn!r} is not an IAM role ARN")
        if hub_role_arn:
            hub_creds = self._hub(hub_role_arn, audience, "probe")
            resp = self.assume_role(hub_creds, role_arn, "bab-probe", MIN_SECONDS, None, external_id or None)
            hops = 2
        else:
            token = self.token_source(audience)
            resp = self.assume(role_arn, token, "bab-probe", MIN_SECONDS, None)
            hops = 1
        arn = resp["AssumedRoleUser"]["Arn"]
        return {"account": arn.split(":")[4], "assumed_arn": arn, "hops": hops}

    def list_accounts(self, hub_role_arn: str, audience: str = DEFAULT_AUDIENCE) -> list[dict]:
        """The organization's accounts, as the hub can see them."""
        return self.list_org_accounts(self._hub(hub_role_arn, audience, "discover"))

    def list_models(self, region: str = "us-east-1", role_arn: str | None = None, spoke_role_arn: str | None = None,
                    hub_role_arn: str | None = None, external_id: str | None = None,
                    audience: str = DEFAULT_AUDIENCE) -> list[dict]:
        """Bedrock's chat text models in `region`, as the connection's role sees them: the
        role is assumed briefly with no policy, the way a probe assumes it (through the hub
        for an account under an organization), then `ListFoundationModels` and
        `ListInferenceProfiles` are read and cut down by `discovery.bedrock_models`."""
        region = str(region or "").strip()
        if not _AWS_REGION.match(region):
            raise MintError(f"{region!r} is not an AWS region")
        hub, spoke = str(hub_role_arn or "").strip(), str(spoke_role_arn or "").strip()
        if hub and spoke:
            if not _ROLE_ARN.match(spoke):
                raise MintError(f"{spoke!r} is not an IAM role ARN")
            resp = self.assume_role(self._hub(hub, audience, "models"), spoke, "bab-models", MIN_SECONDS, None,
                                    str(external_id or "") or None)
        else:
            flat = str(role_arn or spoke or "").strip()
            if not _ROLE_ARN.match(flat):
                raise MintError("the connection names no IAM role to list Bedrock models with")
            resp = self.assume(flat, self.token_source(audience), "bab-models", MIN_SECONDS, None)
        models, profiles = self.list_bedrock(resp["Credentials"], region)
        return discovery.bedrock_models(models, profiles, region)


# ---- Datadog: a scoped application key on bab's service account ------------------

DD_SITE_ENV, DD_API_KEY_ENV = "DD_SITE", "DD_API_KEY"
DD_MGMT_APP_KEY_ENV, DD_SERVICE_ACCOUNT_ID_ENV = "DD_MGMT_APP_KEY", "DD_SERVICE_ACCOUNT_ID"
DD_DIR_ENV, DD_DEFAULT_DIR = "BAB_DATADOG_DIR", "/etc/bab/datadog"
DD_DEFAULT_SITE = "datadoghq.com"
DD_MCP_URL = "https://mcp.{site}/v1/mcp"  # Datadog's own MCP server, on the site the keys are for
DD_NOT_CONFIGURED = "Datadog is not configured on the permission service yet: connect it under Admin > Integrations"
DD_KEYS_DIR_ENV, DD_DEFAULT_KEYS_DIR = "BAB_DATADOG_KEYS_DIR", "/etc/bab/datadog-keys"
DD_MAX_SECONDS = 3600  # Datadog keys do not expire; the lease is what ends, so a lease stays short
# A Datadog key with no scopes carries everything its owner may do, so a probe key is
# scoped to the narrowest read the owner's role holds anyway (the first thing the room grants).
DD_PROBE_SCOPES = ("monitors_read",)
_DD_KEY_NAME_BAD = re.compile(r"[^\w.-]")


# Datadog's hosted MCP server admits a key only if it carries `mcp_read` (every tool) and
# `mcp_write` (the tools that create or change something) on top of the resource
# permissions, so every lease carries them: the resource scopes still decide what the key
# may touch, and a read-only lease stays read-only there too.
DD_MCP_READ = "mcp_read"
DD_MCP_WRITE = "mcp_write"


def dd_scopes(permissions: list[Action]) -> list[str]:
    """The union of the granted permissions' `extra.scopes`, plus the MCP scope(s) that let
    the key be used through Datadog's MCP server: what the key may do."""
    scopes = {s for p in permissions for s in (p.extra.get("scopes") or [])}
    if scopes:
        scopes.add(DD_MCP_READ)
        if any(p.tier == "mutate" for p in permissions):
            scopes.add(DD_MCP_WRITE)
    return sorted(scopes)


# Datadog refuses a new application key for a moment after it creates it. Measured on
# 2026-11-16 from the permission service's own pod: five keys of five answered 403 for 0.7
# to 1.8 seconds after the create returned, then 200, and never 403 again. A lease handed
# out inside that moment failed the agent's first call, and the refusal read like a missing
# permission. So a key is read with before it is handed out.
#
# A key can only be read with on a scope it carries, and a read on the wrong scope is
# refused for good, so each row here is a pairing the tool gateway's own Datadog reads have
# proven. Add a row when another is proven; a key that carries none of them is held for the
# usual delay instead.
DD_KEY_READS = (
    ("monitors_read", "/api/v1/monitor?page=0&page_size=1"),
    ("events_read", "/api/v1/events?start={then}&end={now}"),
    ("timeseries_query", "/api/v1/query?from={then}&to={now}&query=avg%3Asystem.cpu.idle%7B%2A%7D"),
)
# The longest a mint waits for its key: three times the slowest one measured, and inside
# the ten seconds the tool gateway gives a lease it has none of.
DD_KEY_WAIT_SECONDS = 6.0
DD_KEY_STEP_SECONDS = 0.2
DD_KEY_SETTLE_SECONDS = 2.5
DD_KEY_NOTE = "application key scoped to the granted permissions"
DD_KEY_LATE_NOTE = DD_KEY_NOTE + "; Datadog had not accepted it yet when it was handed out"
DD_STANDING_NOTE = "the agent's own application key, scoped to the granted permissions and kept until they change"


@dataclass(frozen=True)
class DatadogConfig:
    service_account_id: str
    site: str
    api_key: str = field(repr=False)
    mgmt_app_key: str = field(repr=False)


@dataclass
class _Standing:
    """One agent's kept key on one Datadog connection, in memory and as stored."""

    key_id: str
    key: str = field(repr=False)
    scopes: tuple[str, ...]
    service_account_id: str
    site: str
    agent: str = ""
    integration: str = ""
    proven: bool = True  # False for one read back from the store: Datadog is asked whether it is still there
    dropped: bool = False  # its access changed and Datadog would not delete it then: never handed out again


class DatadogMinter:
    """Datadog has no short-lived tokens, but an application key on a service account can
    carry exactly the permissions a lease needs, is created and deleted by API, and names
    itself in Datadog's audit trail. bab holds one management application key
    (`service_account_write`) to make and delete them with.

    With no key store, a lease is one such key, `bab-<agent>-<minute>`, scoped to the
    granted permissions' scopes and deleted when the lease ends (expiry, revoke, sweep).

    With a key store (`keys`), an agent has one key per connection, `bab-<agent>`, and every
    lease on everything it holds there hands out that same key (`mint_standing`). The lease
    is still an hour and still what the ledger records; the key is deleted, and the next
    one made, only when what the agent may do there changes or ends (`drop`, or a lease
    asked with a different set of scopes). A key an hour made Datadog write to its audit
    trail and to the service account's owner every hour for every agent. The store is what
    lets a restart find the key again; a key the store would not take is kept for its one
    lease, like the keys above.

    A kept key is only made when no other can be standing under its name. The store is asked
    what it has first, and while it holds a key this process cannot read (the mount is
    behind, or missing), or Datadog will not say whether a key read back is still there, a
    lease gets a key of its own. Datadog is the last word: it keeps one key per name, so a
    create it answers 409 means a key named `bab-<agent>` stands that nothing here holds
    (another room on the same service account, or one whose delete never went through), and
    the lease gets a key of its own then too. `kept` and `settle` let the service check
    every kept key against what its agent holds now, which is what retries a delete Datadog
    refused and takes a key whose access ran out while its agent was not asking.

    Its configuration is read on every call, never at boot: the room writes the Secret the
    moment an admin connects Datadog and probes at once, and a disconnect removes it again,
    so a value cached at boot would be absent first and stale afterwards."""

    name = "datadog"

    def __init__(self, directory: str | None = None, env: Mapping[str, str] | None = None, http=None, now=time.time,
                 sleep=time.sleep, clock=time.monotonic, keys: KeyStore | None = None):
        self.directory = directory
        self.env: Mapping[str, str] = {} if env is None else env
        self.http = http or self._http
        self.now = now
        self.sleep = sleep  # the wait for a new key, between reads
        self.clock = clock
        self.keys = keys  # where a kept key lives between restarts; None: every lease has a key of its own
        self._standing: dict[str, _Standing] = {}  # by `<integration>.<agent>`
        self._gone: set[str] = set()  # key ids this process saw deleted: a store record still naming one is stale
        # One lock per name, held across Datadog and the store: a slow answer holds up that
        # agent's key and nobody else's lease.
        self._locks: dict[str, threading.RLock] = {}
        self._mu = threading.Lock()
        self._told: set[str] = set()  # what was already said once in the log

    @classmethod
    def from_env(cls, env: Mapping[str, str] = os.environ, **kwargs) -> DatadogMinter:
        """Environment only (tests, single-process runs)."""
        return cls(None, env, **kwargs)

    @classmethod
    def from_dir(cls, directory: str, env: Mapping[str, str] = os.environ, **kwargs) -> DatadogMinter:
        """A mounted Secret: one file per key under `directory`, the environment behind it."""
        return cls(directory, env, **kwargs)

    def _read(self, key: str) -> str:
        """The file named `key` in the directory (a Secret key mounted by Kubernetes, trailing
        newline and all), else the environment variable of the same name, else empty."""
        value = ""
        if self.directory:
            try:
                with open(os.path.join(self.directory, key)) as fh:
                    value = fh.read()
            except OSError:  # no directory, or no such file: fall back
                value = ""
        return (value or self.env.get(key, "") or "").strip()

    def config(self) -> DatadogConfig:
        """Resolved per call so a connect, a rotation or a disconnect takes effect without a
        restart. Nothing configured is NotConfigured (the room's probe treats it as waiting);
        a service account id without both keys is a plain refusal, never a boot failure."""
        sa, api, mgmt, site = (self._read(k) for k in (DD_SERVICE_ACCOUNT_ID_ENV, DD_API_KEY_ENV,
                                                       DD_MGMT_APP_KEY_ENV, DD_SITE_ENV))
        if not sa:
            raise NotConfigured(DD_NOT_CONFIGURED)
        missing = [k for k, v in ((DD_API_KEY_ENV, api), (DD_MGMT_APP_KEY_ENV, mgmt)) if not v]
        if missing:
            raise MintError(f"Datadog is half configured on the permission service: {DD_SERVICE_ACCOUNT_ID_ENV} "
                            f"is set but {' and '.join(missing)} missing")
        return DatadogConfig(sa, site or DD_DEFAULT_SITE, api, mgmt)

    @staticmethod
    def _http(method: str, url: str, headers: dict, body: dict | None) -> tuple[int, dict]:
        try:
            resp = httpx.request(method, url, headers=headers, json=body, timeout=10.0)
        except (httpx.HTTPError, httpx.InvalidURL, ValueError) as exc:
            raise MintError(f"Datadog did not answer: {exc.__class__.__name__}") from exc
        try:
            data = resp.json() if resp.content else {}
        except ValueError:
            data = {}
        return resp.status_code, data if isinstance(data, dict) else {}

    def _call(self, cfg: DatadogConfig, method: str, path: str, body: dict | None = None) -> tuple[int, dict]:
        headers = {"DD-API-KEY": cfg.api_key, "DD-APPLICATION-KEY": cfg.mgmt_app_key, "Accept": "application/json"}
        return self.http(method, f"https://api.{cfg.site}{path}", headers, body)

    @staticmethod
    def _error(status: int, data: dict) -> str:
        """Datadog's own sentence (v1 `errors: [str]` or v2 `errors: [{title, detail}]`), never a key."""
        parts = []
        for e in data.get("errors") or []:
            parts.append(e if isinstance(e, str) else " ".join(str(e.get(k)) for k in ("title", "detail") if e.get(k)))
        return f"HTTP {status}" + (f" {'; '.join(parts)}" if parts else "")

    @staticmethod
    def _keys_path(cfg: DatadogConfig, key_id: str = "", service_account_id: str = "") -> str:
        account = service_account_id or cfg.service_account_id
        return f"/api/v2/service_accounts/{account}/application_keys" + (f"/{key_id}" if key_id else "")

    def _create_key(self, cfg: DatadogConfig, name: str, scopes: list[str]) -> tuple[str, str]:
        body = {"data": {"type": "application_keys", "attributes": {"name": name, "scopes": list(scopes)}}}
        status, data = self._call(cfg, "POST", self._keys_path(cfg), body)
        if status == 409:  # Datadog keeps one application key per name
            raise NameTaken(f"Datadog refused creating an application key: {self._error(status, data)}")
        if status not in (200, 201):
            raise MintError(f"Datadog refused creating an application key: {self._error(status, data)}")
        d = data.get("data") or {}
        key_id, key = str(d.get("id") or ""), str((d.get("attributes") or {}).get("key") or "")
        if not (key_id and key):
            raise MintError("Datadog answered without the application key")
        return key_id, key

    def _delete_key(self, cfg: DatadogConfig, key_id: str) -> None:
        status, data = self._call(cfg, "DELETE", self._keys_path(cfg, key_id))
        if status not in (200, 204, 404):  # 404: already gone, which is what we wanted
            raise MintError(f"Datadog refused deleting application key {key_id}: {self._error(status, data)}")

    @staticmethod
    def _credential(cfg: DatadogConfig, key: str) -> dict:
        return {"dd_api_key": cfg.api_key, "dd_app_key": key, "dd_site": cfg.site}

    def mint(self, agent, integration_id, spec, permissions, seconds):
        cfg = self.config()
        scopes = dd_scopes(permissions)
        if not scopes:  # an unscoped key would be everything the service account may do
            raise MintError("none of the granted permissions names a Datadog scope; nothing to mint")
        now = self.now()
        name = _DD_KEY_NAME_BAD.sub("-", f"bab-{agent}-{time.strftime('%Y%m%d%H%M', time.gmtime(now))}")
        try:
            key_id, key = self._create_key(cfg, name, scopes)
        except NameTaken:  # a second key for this agent within the minute
            name = f"{name}-{secrets.token_hex(2)}"
            key_id, key = self._create_key(cfg, name, scopes)
        accepted = self._await_key(cfg, name, key, scopes)
        return Minted(credential=self._credential(cfg, key),
                      expires_at=now + max(1, min(int(seconds), DD_MAX_SECONDS)), handle={"key_id": key_id},
                      note=DD_KEY_NOTE if accepted else DD_KEY_LATE_NOTE)

    # ---- the kept key: one per agent per connection, for as long as its access stands ----

    @staticmethod
    def _standing_name(agent: str, integration_id: str) -> str | None:
        """`<integration>.<agent>`, or None for a pair the store cannot name. An agent with a
        dot in its name has no kept key: the name must split one way, and `datadog.eu` with
        `fred` would be `datadog` with `eu.fred`."""
        name = f"{integration_id}.{agent}"
        return name if "." not in agent and NAME_OK.match(name) else None

    def _lock_for(self, name: str) -> threading.RLock:
        with self._mu:
            return self._locks.setdefault(name, threading.RLock())

    def _once(self, what: str, message: str, *args) -> None:
        """A warning that would otherwise repeat with every lease or every check."""
        if what not in self._told:
            self._told.add(what)
            log.warning(message, *args)

    @staticmethod
    def _parse(name: str, record: dict | None) -> _Standing | None:
        """One of the store's records as a kept key not yet checked with Datadog, or None for
        one that is not a key."""
        if not record:
            return None
        key_id, key, scopes = str(record.get("key_id") or ""), str(record.get("key") or ""), record.get("scopes")
        if not (key_id and key) or not isinstance(scopes, list):
            return None
        integration, _, agent = name.rpartition(".")
        return _Standing(key_id, key, tuple(str(s) for s in scopes), str(record.get("service_account_id") or ""),
                         str(record.get("site") or ""), agent=str(record.get("agent") or agent),
                         integration=str(record.get("integration") or integration), proven=False)

    def _adopt(self) -> None:
        """Take up every key the store holds and memory does not. A record whose key this
        process saw deleted is the store catching up, and is left. A name another lease holds
        right now is skipped, not waited on: that lease reads it itself."""
        for name, record in self.keys.all().items():
            lock = self._lock_for(name)
            if not lock.acquire(blocking=False):
                continue
            try:
                read = None if name in self._standing else self._parse(name, record)
                if read is not None and read.key_id not in self._gone:
                    self._standing[name] = read
            finally:
                lock.release()

    def _exists(self, cfg: DatadogConfig, key_id: str) -> bool | None:
        """Whether Datadog still has this key, asked with the management key so the answer
        does not depend on the key's own scopes. None when Datadog did not say."""
        try:
            status, _ = self._call(cfg, "GET", self._keys_path(cfg, key_id))
        except MintError:
            return None
        return True if status == 200 else False if status == 404 else None

    def _leave(self, cfg: DatadogConfig, name: str, held: _Standing) -> None:
        """The connection names another service account or site than the one this key was made
        on. It is deleted where it was made when this connection's management key can still
        reach it, and named in the log for a person when it cannot: nothing here will hold its
        id again."""
        try:
            if held.site != cfg.site:
                raise MintError(f"it is on {held.site or 'another site'}")
            status, data = self._call(cfg, "DELETE", self._keys_path(cfg, held.key_id, held.service_account_id))
            if status not in (200, 204):
                raise MintError(self._error(status, data))
        except MintError as exc:
            log.warning("datadog key %s of %s, made on service account %s, could not be deleted from here (%s): "
                        "delete it in Datadog if it is still there", held.key_id, name, held.service_account_id, exc)
        self._gone.add(held.key_id)
        self._standing.pop(name, None)

    def _held(self, cfg: DatadogConfig, name: str) -> tuple[_Standing | None, str]:
        """The key kept under `name`, from memory or else the store, and when there is none,
        why: "" the store showed no key, "stale" it showed one that is no longer a key,
        "unsure" Datadog did not say. One made on another service account or site is not this
        connection's. One read back from the store is checked with Datadog first: the store
        lags a delete by a minute or so, and a key Datadog no longer has would fail every call
        made with it."""
        held = self._standing.get(name)
        if held is None:
            read = self._parse(name, self.keys.get(name))
            if read is None:
                return None, ""
            if read.key_id in self._gone:
                return None, "stale"
            held = self._standing[name] = read
        if (held.service_account_id, held.site) != (cfg.service_account_id, cfg.site):
            self._leave(cfg, name, held)
            return None, "stale"
        if not held.proven:
            there = self._exists(cfg, held.key_id)
            if there is None:
                return None, "unsure"
            if there is False:
                self._gone.add(held.key_id)
                self._standing.pop(name, None)
                return None, "stale"
            held.proven = True
        return held, ""

    def _free(self, name: str, why: str) -> bool:
        """Whether to ask Datadog for a kept key under `name` now. Yes when the store's record
        was read and is no longer a key ("stale"): if the store holds a newer one the mount has
        not shown yet, Datadog refuses the name and nothing is overwritten. Otherwise only when
        the store, asked directly, holds nothing under the name: a record there that the mount
        does not show is a key this process cannot read."""
        if why == "stale":
            return True
        if why == "unsure":
            self._once(f"unsure:{name}", "datadog did not say whether the kept key of %s is still there: "
                                         "its leases get a key of their own until it does", name)
            return False
        try:
            stored = name in self.keys.names()
        except Exception as exc:  # noqa: BLE001 - whatever the store raised, it did not answer
            self._once(f"names:{name}", "the store did not say whether it holds a datadog key for %s (%s): "
                                        "its leases get a key of their own until it does", name,
                       exc if isinstance(exc, KeyStoreError) else exc.__class__.__name__)
            return False
        if stored:
            self._once(f"unseen:{name}", "the store holds a datadog key for %s that this process cannot read yet: "
                                         "its leases get a key of their own until the mounted Secret shows it", name)
            self._redeliver()
        return not stored

    def _redeliver(self) -> None:
        """The mount does not show what the store holds. A delivery that was refused is asked
        for again only with a write, and a process that cannot read a kept key never writes
        one: so ask here. The store paces it."""
        try:
            self.keys.redeliver()
        except Exception as exc:  # noqa: BLE001 - asked again with the next lease
            log.warning("%s", exc if isinstance(exc, KeyStoreError) else exc.__class__.__name__)

    def _forget(self, name: str, key_id: str) -> None:
        """A kept key Datadog has deleted: out of memory, and out of the store when it answers."""
        self._gone.add(key_id)
        self._standing.pop(name, None)
        try:
            self.keys.remove(name)
        except Exception as exc:  # noqa: BLE001 - the record names a key that is gone; `_held` settles that
            log.warning("%s", exc if isinstance(exc, KeyStoreError) else exc.__class__.__name__)

    def mint_standing(self, agent, integration_id, spec, permissions, seconds):
        """A lease on everything the agent holds on this connection: its kept key when the
        scopes are the ones that key carries, else a new key after the old one is deleted.
        With no store, a name the store cannot hold, or a kept key that may be standing
        unseen (`_free`, or Datadog refusing the name), this is `mint`."""
        name = self._standing_name(agent, integration_id)
        if self.keys is None or name is None:
            return self.mint(agent, integration_id, spec, permissions, seconds)
        cfg = self.config()
        scopes = dd_scopes(permissions)
        if not scopes:
            raise MintError("none of the granted permissions names a Datadog scope; nothing to mint")
        now = self.now()
        expires_at = now + max(1, min(int(seconds), DD_MAX_SECONDS))
        with self._lock_for(name):
            held, why = self._held(cfg, name)
            if held is not None and not held.dropped and held.scopes == tuple(scopes):
                return Minted(credential=self._credential(cfg, held.key), expires_at=expires_at,
                              handle={"key_id": held.key_id}, note=DD_STANDING_NOTE)
            if held is not None or self._free(name, why):
                if held is not None:
                    # What the agent may do changed. The key that carried the old set goes before
                    # the new one is made, so a refused delete fails this lease and is tried again
                    # with the next, never left behind a key that replaced it.
                    held.dropped = True
                    self._delete_key(cfg, held.key_id)
                    self._gone.add(held.key_id)
                    self._standing.pop(name, None)
                key_name = _DD_KEY_NAME_BAD.sub("-", f"bab-{agent}")
                try:
                    key_id, key = self._create_key(cfg, key_name, scopes)
                except NameTaken:
                    key_id = key = ""
                    self._once(f"taken:{name}", "datadog already has a key named %s on service account %s that this "
                                                "process does not hold (a kept key the mounted Secret does not show yet, "
                                                "or one bab did not make): the agent's leases get a key of their own "
                                                "until it can read it or it is gone", key_name, cfg.service_account_id)
                if key_id:
                    return self._keep(cfg, name, agent, integration_id, key_name, key_id, key, scopes, now, expires_at)
        return self.mint(agent, integration_id, spec, permissions, seconds)

    def _keep(self, cfg, name, agent, integration_id, key_name, key_id, key, scopes, now, expires_at) -> Minted:
        """Store a key just made and hold it until Datadog accepts it. Under the name's lock: a
        second lease for the same agent must not take the key up before then."""
        try:
            self.keys.put(name, {"agent": agent, "integration": integration_id, "key_id": key_id, "key": key,
                                 "scopes": list(scopes), "service_account_id": cfg.service_account_id,
                                 "site": cfg.site, "created_at": int(now)})
        except Exception as exc:  # noqa: BLE001 - whatever the store raised, the key exists and has to end
            # Not kept: this lease's `end` deletes it, and the next lease tries the store again.
            log.warning("datadog key %s is for one lease only, the store would not take it: %s", key_name,
                        exc if isinstance(exc, KeyStoreError) else exc.__class__.__name__)
        else:
            self._standing[name] = _Standing(key_id, key, tuple(scopes), cfg.service_account_id, cfg.site,
                                             agent=agent, integration=integration_id)
        accepted = self._await_key(cfg, key_name, key, scopes)
        return Minted(credential=self._credential(cfg, key), expires_at=expires_at, handle={"key_id": key_id},
                      note=DD_STANDING_NOTE if accepted else DD_KEY_LATE_NOTE)

    def drop(self, agent: str, integration_id: str) -> None:
        """What `agent` may do on this connection changed or ended: its kept key goes, whether
        or not a lease is live. Never raises. A delete Datadog refuses leaves the key marked,
        so it is not handed out again, and `settle`, the next `end` or the next lease tries
        the delete again."""
        name = self._standing_name(agent, integration_id)
        if self.keys is None or name is None:
            return
        with self._lock_for(name):
            held = self._standing.get(name)
            if held is None:
                held = self._parse(name, self.keys.get(name))
                if held is None:
                    self._unreachable(name)
                    return
                if held.key_id in self._gone:
                    return
                self._standing[name] = held
            held.dropped = True
            try:
                cfg = self.config()
                if (held.service_account_id, held.site) != (cfg.service_account_id, cfg.site):
                    self._leave(cfg, name, held)
                else:
                    self._delete_key(cfg, held.key_id)
            except Exception as exc:  # noqa: BLE001 - never raises; the key stays marked and is tried again
                self._once(f"kept:{held.key_id}", "datadog key %s of %s is still there, and the delete is tried again: %s",
                           held.key_id, name, exc if isinstance(exc, MintError) else exc.__class__.__name__)
                return
            self._forget(name, held.key_id)

    def _unreachable(self, name: str) -> None:
        """`drop` found no record in the mount. When the store holds one, a key is standing in
        Datadog that this process cannot read: said, and the delivery asked for again, so the
        ledger check deletes it once the mount shows it."""
        try:
            stored = name in self.keys.names()
        except Exception:  # noqa: BLE001 - the store did not say; nothing to add
            return
        if stored:
            log.warning("the store holds a datadog key for %s that this process cannot read, so it was not deleted: "
                        "it goes once the mounted Secret shows it", name)
            self._redeliver()

    def kept(self) -> list[tuple[str, str]]:
        """(agent, integration) of every key kept here, what a restart left in the store included."""
        if self.keys is None:
            return []
        self._adopt()
        return sorted({(k.agent, k.integration) for k in list(self._standing.values())})

    def settle(self, agent: str, integration_id: str, permissions: list[Action] | None) -> None:
        """Check one kept key against what its agent holds on the connection now (`permissions`;
        None or empty when it holds nothing there, or the connection is gone). A key whose
        delete was refused, or that carries a scope the agent no longer holds, goes (`drop`).
        One that carries less is left for the agent's next lease to replace. Never raises."""
        name = self._standing_name(agent, integration_id)
        if self.keys is None or name is None:
            return
        with self._lock_for(name):  # the key judged is the key dropped, not one that replaced it
            held = self._standing.get(name)
            if held is not None and (held.dropped or not set(held.scopes) <= set(dd_scopes(permissions or []))):
                self.drop(agent, integration_id)

    def _await_key(self, cfg: DatadogConfig, name: str, key: str, scopes: list[str]) -> bool:
        """Hold a new key until Datadog answers a read made with it (see DD_KEY_READS). True
        when it answered, or when it carries no scope there is a proven read for and was held
        for the usual delay instead. False when Datadog still refused it after
        DD_KEY_WAIT_SECONDS: the key is handed out all the same, as every key was before this,
        because it is real and its lease is about to be recorded, and a late key is likelier
        than a dead one. Never raises, and logs the key's name, never the key."""
        path = next((p for scope, p in DD_KEY_READS if scope in scopes), None)
        if path is None:
            self.sleep(DD_KEY_SETTLE_SECONDS)
            return True
        headers = {"DD-API-KEY": cfg.api_key, "DD-APPLICATION-KEY": key, "Accept": "application/json"}
        started, reads, status = self.clock(), 0, 0
        while True:
            at = int(self.now())
            try:
                status, _ = self.http("GET", f"https://api.{cfg.site}{path.format(then=at - 1, now=at)}", headers, None)
            except MintError:  # Datadog did not answer this read: not a word about the key
                status = 0
            reads += 1
            waited = self.clock() - started
            if status == 200:
                log.info("datadog key %s answered after %.1fs (%d reads)", name, waited, reads)
                return True
            # 429 is Datadog asking for fewer reads, so this stops asking.
            if status == 429 or waited + DD_KEY_STEP_SECONDS > DD_KEY_WAIT_SECONDS:
                log.warning("datadog key %s handed out unanswered: HTTP %d after %.1fs (%d reads)",
                            name, status, waited, reads)
                return False
            self.sleep(DD_KEY_STEP_SECONDS)

    def end(self, handle):
        """A lease ended. A key of its own is deleted. A kept key is not: the lease was the
        hour, and the key stands until the agent's access changes."""
        key_id = str((handle or {}).get("key_id") or "")
        if not key_id:
            return
        if self.keys is None:
            self._delete_key(self.config(), key_id)
            return
        if key_id in self._gone:
            return
        name = self._name_of(key_id)
        if name is None:  # after a restart a kept key is in the mount before it is in memory
            name = next((n for n, r in self.keys.all().items() if str(r.get("key_id") or "") == key_id), None)
        if name is None:  # a key of this lease's own
            self._delete_key(self.config(), key_id)
            self._gone.add(key_id)
            return
        with self._lock_for(name):
            held = self._standing.get(name)
            if held is None:
                read = self._parse(name, self.keys.get(name))
                if read is not None and read.key_id not in self._gone:
                    held = self._standing[name] = read
            if key_id in self._gone or (held is not None and held.key_id == key_id and not held.dropped):
                return  # deleted while this waited, or the agent's kept key
            self._delete_key(self.config(), key_id)
            if held is not None and held.key_id == key_id:
                self._forget(name, key_id)
            else:
                self._gone.add(key_id)

    def _name_of(self, key_id: str) -> str | None:
        return next((n for n, k in list(self._standing.items()) if k.key_id == key_id), None)

    def holds(self, handle) -> bool:
        """Whether the key a lease was just given is still one to hand out: not deleted since,
        and not a kept key marked to go. An approval that lands while a lease is made drops the
        key without taking anything away, so the grant check alone would pass it."""
        key_id = str((handle or {}).get("key_id") or "")
        name = self._name_of(key_id) if key_id else None
        if name is None:
            return key_id not in self._gone
        with self._lock_for(name):
            held = self._standing.get(name)
            return key_id not in self._gone and not (held is not None and held.key_id == key_id and held.dropped)

    def identity(self, audience: str | None = None) -> dict:
        """Who bab is to Datadog: the service account whose keys it mints."""
        cfg = self.config()
        return {"subject": cfg.service_account_id, "site": cfg.site, "kind": "datadog_service_account"}

    def probe(self, role_arn: str = "", audience: str | None = None, hub_role_arn: str | None = None,
              external_id: str | None = None) -> dict:
        """Create and delete a key named `bab-probe`: can the management key mint on the service
        account? The AWS-shaped first argument, when given, is the service account id a console
        was handed, and it must be the one bab is configured for; the rest is ignored."""
        cfg = self.config()
        if role_arn and role_arn.strip() != cfg.service_account_id:
            raise MintError(f"bab mints for Datadog service account {cfg.service_account_id}, not {role_arn.strip()}")
        key_id, _ = self._create_key(cfg, "bab-probe", list(DD_PROBE_SCOPES))
        self._delete_key(cfg, key_id)
        return {"subject": cfg.service_account_id, "site": cfg.site, "probe_key_id": key_id}


# ---- github -----------------------------------------------------------------

GH_DIR_ENV = "BAB_GITHUB_DIR"
GH_DEFAULT_DIR = "/etc/bab/github"
GH_APP_ID_ENV = "GITHUB_APP_ID"
GH_INSTALLATION_ID_ENV = "GITHUB_APP_INSTALLATION_ID"
GH_PRIVATE_KEY_ENV = "GITHUB_APP_PRIVATE_KEY"
GH_API_URL_ENV = "GITHUB_API_URL"
GH_DEFAULT_API_URL = "https://api.github.com"
GH_MCP_URL = "https://api.githubcopilot.com/mcp"  # GitHub's own MCP server
GH_NOT_CONFIGURED = "GitHub is not configured on the permission service yet: connect it under Admin > Integrations"
GH_MAX_SECONDS = 3600  # an installation token lives an hour on GitHub's clock and cannot be shortened
GH_PROBE_PERMISSIONS = {"metadata": "read"}
_GH_RANK = {"read": 1, "write": 2, "admin": 3}


def gh_permissions(permissions: list[Action]) -> dict[str, str]:
    """The union of the granted permissions' `extra.permissions` (GitHub App fine-grained
    permission -> read|write|admin), the stronger access winning per permission: what the
    installation token may do."""
    out: dict[str, str] = {}
    for p in permissions:
        for name, access in (p.extra.get("permissions") or {}).items():
            access = str(access).lower()
            if _GH_RANK.get(access, 0) > _GH_RANK.get(out.get(str(name), ""), 0):
                out[str(name)] = access
    return dict(sorted(out.items()))


@dataclass(frozen=True)
class GitHubConfig:
    app_id: str
    installation_id: str
    api_url: str
    private_key: str = field(repr=False)


class GitHubMinter:
    """A GitHub App installation token is the vendor's own short-lived credential: an hour,
    narrowed at creation to a subset of the app's permissions and, when asked, to named
    repositories, and attributed to the app in GitHub's audit log. A lease is one such token,
    narrowed to the granted permissions' union (and to the integration's `repositories` when
    the connection names some); it ends on GitHub's clock, so bab keeps no handle. bab holds
    the app's id, one installation id and its private key, read on every call from the
    mounted Secret the room writes on connect (never cached at boot, as for Datadog)."""

    name = "github"

    def __init__(self, directory: str | None = None, env: Mapping[str, str] | None = None, http=None, now=time.time):
        self.directory = directory
        self.env: Mapping[str, str] = {} if env is None else env
        self.http = http or self._http
        self.now = now

    @classmethod
    def from_env(cls, env: Mapping[str, str] = os.environ, **kwargs) -> GitHubMinter:
        return cls(None, env, **kwargs)

    @classmethod
    def from_dir(cls, directory: str, env: Mapping[str, str] = os.environ, **kwargs) -> GitHubMinter:
        return cls(directory, env, **kwargs)

    def _read(self, key: str) -> str:
        value = ""
        if self.directory:
            try:
                with open(os.path.join(self.directory, key)) as fh:
                    value = fh.read()
            except OSError:
                value = ""
        return (value or self.env.get(key, "") or "").strip()

    def config(self) -> GitHubConfig:
        app_id, inst, key, api = (self._read(k) for k in (GH_APP_ID_ENV, GH_INSTALLATION_ID_ENV,
                                                          GH_PRIVATE_KEY_ENV, GH_API_URL_ENV))
        if not app_id:
            raise NotConfigured(GH_NOT_CONFIGURED)
        missing = [k for k, v in ((GH_INSTALLATION_ID_ENV, inst), (GH_PRIVATE_KEY_ENV, key)) if not v]
        if missing:
            raise MintError(f"GitHub is half configured on the permission service: {GH_APP_ID_ENV} is set "
                            f"but {' and '.join(missing)} missing")
        # A PEM that travelled through an environment variable carries literal backslash-n.
        key = key.replace("\\n", "\n")
        return GitHubConfig(app_id, inst, (api or GH_DEFAULT_API_URL).rstrip("/"), key)

    def can_lease(self) -> bool:
        """Is there anything to make a lease with? The app's id, its installation id and
        its key can all be read. GitHub is not asked: this is read each time bab's own
        tools are listed, and a lease that GitHub then refuses says so in its own sentence."""
        try:
            self.config()
        except MintError:
            return False
        return True

    @staticmethod
    def _http(method: str, url: str, headers: dict, body: dict | None) -> tuple[int, dict]:
        try:
            resp = httpx.request(method, url, headers=headers, json=body, timeout=10.0)
        except httpx.HTTPError as exc:
            raise MintError(f"GitHub did not answer: {exc.__class__.__name__}") from exc
        try:
            data = resp.json() if resp.content else {}
        except ValueError:
            data = {}
        return resp.status_code, data if isinstance(data, dict) else {}

    def _jwt(self, cfg: GitHubConfig) -> str:
        """The app's own short JWT (RS256, ten minutes): what mints installation tokens."""
        import jwt  # PyJWT[crypto], in the service extra

        now = int(self.now())
        try:
            return jwt.encode({"iat": now - 60, "exp": now + 540, "iss": cfg.app_id}, cfg.private_key, algorithm="RS256")
        except (ValueError, TypeError) as exc:
            raise MintError(f"the GitHub App private key did not sign: {exc.__class__.__name__}") from exc

    def _call(self, cfg: GitHubConfig, method: str, path: str, token: str, body: dict | None = None) -> tuple[int, dict]:
        headers = {"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json",
                   "X-GitHub-Api-Version": "2022-11-28"}
        return self.http(method, f"{cfg.api_url}{path}", headers, body)

    @staticmethod
    def _error(status: int, data: dict) -> str:
        """GitHub's own sentence (`message`, plus any `errors`), never a token."""
        parts = [str(data["message"])] if data.get("message") else []
        for e in data.get("errors") or []:
            parts.append(e if isinstance(e, str) else str(e.get("message") or e.get("code") or ""))
        return f"HTTP {status}" + (f" {'; '.join(p for p in parts if p)}" if parts else "")

    def _token(self, cfg: GitHubConfig, permissions: dict[str, str], repositories: list[str]) -> tuple[str, float]:
        body: dict[str, Any] = {"permissions": dict(permissions)}
        if repositories:
            body["repositories"] = list(repositories)
        status, data = self._call(cfg, "POST", f"/app/installations/{cfg.installation_id}/access_tokens",
                                  self._jwt(cfg), body)
        if status != 201:
            raise MintError(f"GitHub refused an installation token: {self._error(status, data)}")
        token = str(data.get("token") or "")
        if not token:
            raise MintError("GitHub answered without the token")
        return token, _iso_epoch(str(data.get("expires_at") or ""))

    def mint(self, agent, integration_id, spec, permissions, seconds):
        cfg = self.config()
        # Every repository the installation can see is for Read alone. The service refuses more on
        # such a set; minting from the read-tier permissions alone keeps the token read-only even
        # if a row ever said otherwise.
        every = (spec or {}).get("all_repositories") is True
        if every:
            permissions = [p for p in permissions if p.tier == "read"]
        perms = gh_permissions(permissions)
        if not perms:  # a token with no permissions named would be the app's whole set
            raise MintError("none of the granted permissions names a GitHub App permission; nothing to mint")
        # GitHub's installation-token API narrows by repository NAME, never
        # `owner/name`: the owner is the installation's. A console that stores
        # the full name (the room's picker does) would get a 422 "repository
        # does not exist" for every lease, so the owner is dropped here.
        repos = [] if every else [
            str(r).strip().rsplit("/", 1)[-1] for r in ((spec or {}).get("repositories") or []) if str(r).strip()]
        now = self.now()
        token, github_ends = self._token(cfg, perms, repos)
        ends = now + max(1, min(int(seconds), GH_MAX_SECONDS))
        if github_ends:
            ends = min(ends, github_ends)
        note = "installation token narrowed to the granted permissions"
        if every:
            note = "read-only installation token for every repository the installation can see"
        elif repos:
            note += f" and {len(repos)} repositor{'y' if len(repos) == 1 else 'ies'}"
        return Minted(credential={"github_token": token, "github_api_url": cfg.api_url},
                      expires_at=ends, handle={}, note=note)

    def end(self, handle):
        """Nothing to end: an installation token cannot be revoked without holding it, and bab
        keeps no copy. It dies on GitHub's clock within the hour; the lease's end stops the
        hand-out at once."""
        return

    def identity(self, audience: str | None = None) -> dict:
        """Who bab is to GitHub: the app whose installation it mints from."""
        cfg = self.config()
        status, data = self._call(cfg, "GET", "/app", self._jwt(cfg))
        if status != 200:
            raise MintError(f"GitHub did not recognise the app: {self._error(status, data)}")
        return {"subject": str(data.get("slug") or cfg.app_id), "app_id": cfg.app_id,
                "installation_id": cfg.installation_id, "kind": "github_app"}

    def probe(self, role_arn: str = "", audience: str | None = None, hub_role_arn: str | None = None,
              external_id: str | None = None) -> dict:
        """Can the app mint on its installation? Reads the installation with the app's JWT,
        then mints a metadata-only token and counts the repositories it can see. The
        AWS-shaped first argument, when given, is the installation id a console was handed,
        and it must be the one bab is configured for."""
        cfg = self.config()
        if role_arn and role_arn.strip() != cfg.installation_id:
            raise MintError(f"bab mints for GitHub App installation {cfg.installation_id}, not {role_arn.strip()}")
        status, inst = self._call(cfg, "GET", f"/app/installations/{cfg.installation_id}", self._jwt(cfg))
        if status != 200:
            raise MintError(f"GitHub did not show installation {cfg.installation_id} to the app: {self._error(status, inst)}")
        token, _ = self._token(cfg, dict(GH_PROBE_PERMISSIONS), [])
        status, repos = self._call(cfg, "GET", "/installation/repositories?per_page=1", token)
        if status != 200:
            raise MintError(f"the probe token could not list repositories: {self._error(status, repos)}")
        return {"subject": str(inst.get("app_slug") or cfg.app_id), "installation_id": cfg.installation_id,
                "account": str(((inst.get("account") or {}).get("login")) or ""),
                "repositories": int(repos.get("total_count") or 0)}



# ---- Google Cloud: an access token for bab's own identity, or for a narrower one -------

GCP_METADATA_SA_URL = "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default"
GCP_CREDENTIALS_URL = "https://iamcredentials.googleapis.com/v1"
GCP_RESOURCE_MANAGER_URL = "https://cloudresourcemanager.googleapis.com"
GCP_SCOPE = "https://www.googleapis.com/auth/cloud-platform"
GCP_MAX_SECONDS = 3600  # generateAccessToken's ceiling without an org policy change; the lease is an hour anyway
GCP_PROBE_SECONDS = 600
GCP_IDENTITY_AUDIENCE = "bab"  # the identity token is read for its claims, never presented anywhere
GCP_OWN = "bab's own identity"
# Each agent's own service account, `{agent}` standing for its name
# (agent-{agent}@<project>.iam.gserviceaccount.com). Unset, no lease goes through one.
GCP_AGENT_ACCOUNT_ENV = "BAB_GCP_AGENT_ACCOUNT"
GCP_NARROWING_NOTE = "narrowing is bab's check only, the token carries the role pack"
# The key of a connection's settings that names the service account its changes run as.
GCP_CHANGE_ACCOUNT = "change_service_account"
GCP_NO_CHANGE_ACCOUNT = ("this project names no service account for changes (change_service_account) yet, so the "
                         "change would be refused until it does")
GCP_CHANGE_NOTE = ("used by the permission service's own tools alone, for a change a reviewer approved; the tools hold "
                   "every call to the approved scope")
# The tree walk under a folder or organization: how deep, how many folders in all, and the page size.
# A folder tree is read with two searches (every project and every folder bab may see), not a
# walk of two calls per folder: a 2026-11-09 walk of a 100-folder tree hit Resource Manager's
# rate limit (429) and held bab's workers until its liveness probe killed it. The answer is
# kept GCP_TREE_TTL_SEC per parent, and one walk at a time runs per parent, so a console that
# asks twice (or retries) does not ask Google twice.
GCP_SEARCH_PAGE_SIZE = 500
GCP_FOLDER_PAGE_SIZE = 300
GCP_TREE_TTL_SEC = 120
GCP_RETRY_PAUSES_SEC = (1.0, 2.0, 4.0)
_GCP_PROJECT = re.compile(r"^[a-z][a-z0-9-]{4,28}[a-z0-9]$")
_GCP_PARENT = re.compile(r"^(folders|organizations)/\d+$")
_GCP_SA = re.compile(r"^[\w.+-]+@[\w.-]+\.gserviceaccount\.com$")
_GCP_LOCATION = re.compile(r"^(global|[a-z]+-[a-z]+\d+)$")


def vertex_models_url(project: str, location: str) -> str:
    """Vertex AI's model list for a project and location: the regional host, or the plain host
    for `global`. The project's own models (an empty list is a fine answer): listing them needs
    the Vertex AI role in that project and proves the API is on there, which is what a model
    call needs. The publisher catalogue is not project-scoped and answers 404 under a project
    (seen live 2026-11-02), so it is not the probe. Built here, never taken from a caller: a
    probe presents a token for bab's identity to this URL, so the host is bab's choice."""
    host = "aiplatform.googleapis.com" if location == "global" else f"{location}-aiplatform.googleapis.com"
    return f"https://{host}/v1/projects/{project}/locations/{location}/models?pageSize=1"


class GcpMinter:
    """Google Cloud has no session policy: a token carries whatever roles its identity holds.
    So an admin grants bab's own service account the role pack on the project (or on a folder
    or organization above it), and a lease is an access token for that identity, narrowed by
    bab's verdict before minting rather than by Google during the hour. When a connection names
    a `service_account`, bab impersonates it instead (`generateAccessToken`, which needs
    roles/iam.serviceAccountTokenCreator on that account) and the lease carries that narrower
    identity's roles. bab's own token comes from the metadata server (workload identity), the
    same source as its AWS web identity token; nothing is stored.

    Cloud Audit Logs record the identity. They also name the agent when `agent_account` is set
    (`BAB_GCP_AGENT_ACCOUNT`): the token is then asked for through the agent's own account
    (`delegates`), and every call made with it is logged with that account in
    `serviceAccountDelegationInfo`. The chain needs bab to hold Token Creator on the agent's
    account and the agent's account to hold it on the account the token is for: the
    connection's `service_account`, or bab's own where the connection names none (bab, through
    the agent, back to bab). Nothing may run as the agent's account, or it could ask for the
    token itself. Where Google refuses the chain (an agent that is not a link yet) bab asks
    directly, as before, and the note says the log does not name the agent.

    A change runs as an identity of its own. A read lease may be handed to an agent or a
    gateway, so the identity reads run as must never be able to change anything. A
    connection that takes changes names a second service account
    (`change_service_account`) that carries the roles for them, and a token for it is made
    only for a lease that names write shapes and nothing else (`changes_apart`): the
    service leases such a shape to bab's own tools alone, and only by its own name. A
    connection that names no such account makes no token for a change (`cannot_change`)."""

    name = "gcp"
    # A write shape is leased by its own name and never beside a read (app.py `lease_for`).
    changes_apart = True

    def __init__(self, http=None, now=time.time, agent_account: str = ""):
        self.http = http or self._http
        self.now = now
        self.agent_account = agent_account.strip()
        self._own_email_seen = ""
        self.sleep = time.sleep
        self._tree_cache: dict[str, tuple[float, list[dict]]] = {}
        self._tree_locks: dict[str, threading.Lock] = {}
        self._locks_guard = threading.Lock()

    @staticmethod
    def _http(method: str, url: str, headers: dict, body: dict | None) -> tuple[int, dict]:
        try:
            resp = httpx.request(method, url, headers=headers, json=body, timeout=10.0)
        except httpx.HTTPError as exc:
            raise MintError(f"Google did not answer: {exc.__class__.__name__}") from exc
        try:
            data = resp.json() if resp.content else {}
        except ValueError:  # the metadata server's identity endpoint answers a bare JWT
            data = {"text": resp.text}
        return resp.status_code, data if isinstance(data, dict) else {}

    @staticmethod
    def _error(status: int, data: dict) -> str:
        """Google's own sentence (`error.message`), never a token."""
        err = data.get("error") or {}
        msg = str(err.get("message") or "") if isinstance(err, dict) else str(err)
        return f"HTTP {status}" + (f" {msg}" if msg else "")

    @staticmethod
    def _bearer(token: str) -> dict:
        return {"Authorization": f"Bearer {token}", "Accept": "application/json"}

    def _metadata(self, path: str) -> tuple[int, dict]:
        return self.http("GET", f"{GCP_METADATA_SA_URL}{path}", {"Metadata-Flavor": "Google"}, None)

    def _own_token(self) -> tuple[str, float]:
        """bab's own access token from the metadata server, and when Google ends it."""
        status, data = self._metadata("/token")
        token = str(data.get("access_token") or "")
        if status != 200 or not token:
            raise MintError("no access token: the metadata server did not hand one to bab's service account")
        return token, self.now() + float(data.get("expires_in") or GCP_MAX_SECONDS)

    def _email(self) -> str:
        """bab's own service account email, from the metadata server."""
        status, data = self._metadata("/?recursive=true")
        if status != 200 or not data.get("email"):
            raise MintError("the metadata server did not name bab's service account")
        return str(data["email"])

    def _own_email(self) -> str:
        """bab's own email, asked of the metadata server once: it does not change while bab runs."""
        if not self._own_email_seen:
            self._own_email_seen = self._email()
        return self._own_email_seen

    def _impersonate(self, bearer: str, service_account: str, seconds: int,
                     through: str | None = None, scopes: tuple[str, ...] = (GCP_SCOPE,)) -> tuple[str, float] | None:
        """`generateAccessToken` on the connection's service account, with bab's own token.
        With `through`, the token is asked for by way of that account (`delegates`), and None is
        the answer when Google refuses the chain (403, or 404 for a link that is not there): the
        caller asks directly instead. Any other refusal raises. `scopes` is what the token may
        reach: Google Cloud unless the caller names something narrower."""
        if not _GCP_SA.match(service_account):
            raise MintError(f"{service_account!r} is not a service account email")
        url = f"{GCP_CREDENTIALS_URL}/projects/-/serviceAccounts/{service_account}:generateAccessToken"
        body: dict = {"scope": list(scopes), "lifetime": f"{seconds}s"}
        if through:
            body["delegates"] = [f"projects/-/serviceAccounts/{through}"]
        status, data = self.http("POST", url, self._bearer(bearer), body)
        if through and status in (403, 404):
            return None
        if status != 200:
            raise MintError(f"Google refused a token for {service_account}: {self._error(status, data)}")
        token = str(data.get("accessToken") or "")
        if not token:
            raise MintError("Google answered without the token")
        return token, _iso_epoch(str(data.get("expireTime") or "")) or self.now() + seconds

    def _agent_account(self, agent: str | None) -> str | None:
        """The agent's own service account, from the configured pattern, or None when there is
        no pattern, no agent (a probe) or the result is not a service account email."""
        if not (self.agent_account and agent):
            return None
        email = self.agent_account.replace("{agent}", agent)
        return email if _GCP_SA.match(email) else None

    def _token_for(self, service_account: str | None, seconds: int,
                   agent: str | None = None) -> tuple[str, float, str]:
        """A token for the connection's identity, and who it is for: the service account it
        names, impersonated with bab's own token (through the agent's own account where that
        chain is set up, so the cloud's log names the agent), or bab's own token itself, which
        ends when the metadata server says."""
        seconds = max(1, min(int(seconds), GCP_MAX_SECONDS))
        own, own_ends = self._own_token()
        link = self._agent_account(agent)
        if not service_account:
            # bab's own identity, asked for through the agent's account and back to bab: the
            # same roles, and the cloud's log gains the agent (proven live 2026-11-24).
            chained = self._impersonate(own, self._own_email(), seconds, through=link) if link else None
            if chained:
                token, ends = chained
                return token, min(ends, self.now() + seconds), f"{GCP_OWN} through {link}, which Cloud Audit Logs name"
            who = f"{GCP_OWN} (Cloud Audit Logs do not name the agent: {link} is not a link to it)" if link else GCP_OWN
            return own, min(own_ends, self.now() + seconds), who
        chained = self._impersonate(own, service_account, seconds, through=link) if link else None
        if chained:
            token, ends = chained
            return token, min(ends, self.now() + seconds), f"{service_account} through {link}, which Cloud Audit Logs name"
        token, ends = self._impersonate(own, service_account, seconds)
        who = f"{service_account} (Cloud Audit Logs do not name the agent: {link} is not a link to it)" if link else service_account
        return token, min(ends, self.now() + seconds), who

    def cannot_change(self, spec: dict | None) -> str | None:
        """Why no change can be made on a connection as it is saved, or None: it names no
        service account for changes. Read from the row alone; Google is not asked whether
        that account holds a role."""
        named = str((spec or {}).get(GCP_CHANGE_ACCOUNT) or "").strip()
        return None if named else GCP_NO_CHANGE_ACCOUNT

    def mint(self, agent, integration_id, spec, permissions, seconds):
        project = str((spec or {}).get("project") or "").strip()
        if not project:
            raise MintError(f"integration {integration_id!r} names no Google Cloud project")
        changing = [p for p in permissions if getattr(p, "shape", None) is not None]
        if changing:
            # A change: the token is for the connection's identity for changes, and for
            # nothing that reads. One lease is never both.
            if len(changing) != len(permissions):
                raise MintError("a change is leased by itself: no read is made with the identity changes run as")
            sa = str((spec or {}).get(GCP_CHANGE_ACCOUNT) or "").strip()
            if not sa:
                raise MintError(f"integration {integration_id!r} names no service account for changes "
                                f"({GCP_CHANGE_ACCOUNT}), so no change can be made there; an admin saves the "
                                "connection with one")
            token, ends, who = self._token_for(sa, seconds, agent)
            return Minted(credential={"gcp_access_token": token, "gcp_project": project}, expires_at=ends, handle={},
                          note=f"access token for {who}; {GCP_CHANGE_NOTE}")
        sa = str((spec or {}).get("service_account") or "").strip() or None
        token, ends, who = self._token_for(sa, seconds, agent)
        return Minted(credential={"gcp_access_token": token, "gcp_project": project}, expires_at=ends, handle={},
                      note=f"access token for {who}; {GCP_NARROWING_NOTE}")

    def end(self, handle):
        """Nothing to end: Google cannot recall an access token before it expires, and bab keeps
        no copy. The lease length is the revocation; the lease's end stops the hand-out at once."""
        return

    def identity(self, audience: str | None = None) -> dict:
        """Who bab is to Google Cloud: its own service account, the principal an admin grants the
        role pack to. Email and unique id (`sub`, which survives a delete-and-recreate of the
        email) come from the metadata server's identity token, as for AWS."""
        status, data = self._metadata(f"/identity?audience={audience or GCP_IDENTITY_AUDIENCE}&format=full")
        token = str(data.get("text") or "")
        if status != 200 or not token:
            raise MintError("no identity token: bab's service account has no Google identity linked")
        claims = jwt_claims(token)
        return {"subject": str(claims.get("sub", "")), "email": claims.get("email"), "kind": "google_service_account"}

    def probe(self, project: str | None = None, service_account: str | None = None, parent: str | None = None,
              vertex_location: str | None = None) -> dict:
        """Mint once and read the project: is bab's identity (or the service account it would
        impersonate) granted anything there? With `parent` and no project: can bab list the
        folder's or organization's projects? Google answers 403 for a project that does not
        exist too, so the sentence covers both. With `vertex_location`, the same token then lists
        Vertex AI's publisher models there (a project that serves models): `vertex.ok` in the
        answer, or Unreachable naming the location."""
        if parent and not project:
            projects = self.list_accounts(parent)
            out = {"parent": parent, "projects": len(projects), "subject": self._email(), "hops": 1}
            if not projects:
                # Reachable, and empty: the identity may read the folder or organization
                # itself and none of the projects under it.
                out["warnings"] = [(f"bab's identity can read {parent} and sees no projects under it, so there is "
                                    "nothing for an agent to be granted. Grant the role pack on the projects, or on "
                                    "a folder that holds them.")]
            return out
        project = str(project or "").strip()
        if not project:
            raise MintError("a Google Cloud probe names a project, or a folder or organization")
        if not _GCP_PROJECT.match(project):
            raise MintError(f"{project!r} is not a Google Cloud project id")
        token, _, who = self._token_for(service_account or None, GCP_PROBE_SECONDS)
        if who == GCP_OWN:
            who = self._email()
        status, data = self.http("GET", f"{GCP_RESOURCE_MANAGER_URL}/v1/projects/{project}", self._bearer(token), None)
        if status in (403, 404):
            raise MintError(f"{who} has no access on project {project} (or there is no such project): grant it "
                            "the role pack there, or on a folder or organization above it")
        if status != 200:
            raise MintError(f"Google did not show project {project}: {self._error(status, data)}")
        out = {"project": str(data.get("projectId") or project), "project_number": str(data.get("projectNumber") or ""),
               "subject": who, "hops": 2 if service_account else 1}
        if vertex_location:
            location = str(vertex_location).strip()
            if not _GCP_LOCATION.match(location):
                raise MintError(f"{location!r} is not a Vertex AI location")
            status, data = self.http("GET", vertex_models_url(out["project"], location), self._bearer(token), None)
            if status != 200:
                raise Unreachable(f"{who} cannot reach Vertex AI in {location} for project {out['project']}: "
                                  f"{self._error(status, data)}")
            out["vertex"] = {"location": location, "ok": True}
        return out

    def list_models(self, project: str, location: str = "global", service_account: str | None = None) -> list[dict]:
        """Vertex AI's chat text models for a project: the publisher models of google and
        anthropic from the global endpoint (the one that lists them; the regional hosts answer
        an empty list), billed to `project` through `x-goog-user-project`, read with the same
        token a probe presents (bab's own, or the connection's service account impersonated),
        and cut down by `discovery.vertex_models`. `location` is checked and kept for the
        console's row; the listing itself has no location."""
        project = str(project or "").strip()
        if not _GCP_PROJECT.match(project):
            raise MintError(f"{project!r} is not a Google Cloud project id")
        location = str(location or "").strip()
        if not _GCP_LOCATION.match(location):
            raise MintError(f"{location!r} is not a Vertex AI location")
        token, _, who = self._token_for(service_account or None, GCP_PROBE_SECONDS)
        headers = {**self._bearer(token), "x-goog-user-project": project}
        listed: list[tuple[str, dict]] = []
        for publisher in discovery.VERTEX_PUBLISHERS:
            page = ""
            while True:
                status, data = self.http("GET", discovery.vertex_publisher_models_url(publisher, page), headers, None)
                if status != 200:
                    if who == GCP_OWN:
                        who = self._email()
                    raise Unreachable(f"{who} cannot list Vertex AI's {publisher} models for project {project}: "
                                      f"{self._error(status, data)}")
                listed += [(publisher, m) for m in (data.get("publisherModels") or []) if isinstance(m, dict)]
                page = str(data.get("nextPageToken") or "")
                if not page:
                    break
        return discovery.vertex_models(listed)

    def list_accounts(self, parent: str) -> list[dict]:
        """The active projects under a folder or organization, the whole tree down, as bab's
        own identity can see them: Resource Manager v3's `projects:search` and `folders:search`
        (what roles/browser lets the caller see), two paged reads for the whole organization
        instead of two calls per folder, then the tree is assembled here. Each project names the
        folders between the parent and itself (`folder_path`, display names, the parent
        excluded) and its number; the list is sorted by that path, then by name. A project whose
        chain of folders bab cannot see is left out: nothing can be granted under it anyway.
        The answer is kept GCP_TREE_TTL_SEC per parent and one read runs per parent at a time."""
        parent = str(parent or "").strip()
        if not _GCP_PARENT.match(parent):
            raise MintError(f"{parent!r} is not a folder or organization (folders/<number> or organizations/<number>)")
        with self._locks_guard:
            lock = self._tree_locks.setdefault(parent, threading.Lock())
        with lock:
            hit = self._tree_cache.get(parent)
            if hit is not None and self.now() < hit[0]:
                return [dict(p, folder_path=list(p["folder_path"])) for p in hit[1]]
            out = self._tree(parent)
            self._tree_cache[parent] = (self.now() + GCP_TREE_TTL_SEC, out)
            return [dict(p, folder_path=list(p["folder_path"])) for p in out]

    def _tree(self, parent: str) -> list[dict]:
        token, _ = self._own_token()
        folders = {str(f["name"]): f for f in self._search(token, "folders", GCP_FOLDER_PAGE_SIZE)
                   if f.get("name") and f.get("state", "ACTIVE") == "ACTIVE"}
        out: list[dict] = []
        for p in self._search(token, "projects", GCP_SEARCH_PAGE_SIZE):
            if p.get("state") != "ACTIVE" or not p.get("projectId"):
                continue
            path = self._path_to(parent, str(p.get("parent") or ""), folders)
            if path is None:
                continue
            out.append({"id": str(p["projectId"]), "name": str(p.get("displayName") or p["projectId"]),
                        "status": "ACTIVE", "project_number": str(p.get("name") or "").rsplit("/", 1)[-1],
                        "folder": str(p.get("parent") or parent), "folder_path": path})
        return sorted(out, key=lambda p: (p["folder_path"], p["name"], p["id"]))

    @staticmethod
    def _path_to(parent: str, node: str, folders: dict[str, dict]) -> list[str] | None:
        """The display names of the folders from just under `parent` down to `node`, or None
        when `node` is not under `parent` (or a folder on the way is not visible)."""
        names: list[str] = []
        seen = 0
        while node != parent:
            f = folders.get(node)
            if f is None or seen > 64:
                return None
            names.append(str(f.get("displayName") or node))
            node = str(f.get("parent") or "")
            seen += 1
        names.reverse()
        return names

    def _search(self, token: str, what: str, page_size: int) -> list[dict]:
        """Every page of Resource Manager v3's `projects:search` or `folders:search`. A 429 or
        a 5xx is retried after GCP_RETRY_PAUSES_SEC, then given up with Google's sentence."""
        rows: list[dict] = []
        page = ""
        while True:
            url = f"{GCP_RESOURCE_MANAGER_URL}/v3/{what}:search?pageSize={page_size}" + (f"&pageToken={page}" if page else "")
            status, data = self._read_with_patience(url, token)
            if status != 200:
                raise MintError(f"Google refused searching the {what}: {self._error(status, data)}")
            rows += [r for r in (data.get(what) or []) if isinstance(r, dict)]
            page = str(data.get("nextPageToken") or "")
            if not page:
                return rows

    def _read_with_patience(self, url: str, token: str) -> tuple[int, dict]:
        pauses = iter(GCP_RETRY_PAUSES_SEC)
        while True:
            status, data = self.http("GET", url, self._bearer(token), None)
            if status != 429 and status < 500:
                return status, data
            pause = next(pauses, None)
            if pause is None:
                return status, data
            self.sleep(pause)


def _iso_epoch(iso: str) -> float:
    """An RFC 3339 instant (`2026-10-31T17:00:00Z`, Google's `...00.123456Z` too) as an epoch,
    0 when absent or odd."""
    if not iso:
        return 0.0
    try:
        return float(calendar.timegm(time.strptime(re.sub(r"\.\d+Z$", "Z", iso), "%Y-%m-%dT%H:%M:%SZ")))
    except ValueError:
        return 0.0



# ---- Google Workspace: a token for the agent's own account, for Workspace and nothing else ----

GWORKSPACE_SCOPE_BASE = "https://www.googleapis.com/auth/"
# Everything a Workspace lease may ever carry, by the short name the catalogue uses. None of
# them reaches Google Cloud: a token for the agent's own account that could call the
# credentials API could ask for whatever that account may ask for, the chain above included.
GWORKSPACE_SCOPES = frozenset({
    "drive.readonly", "drive.file",
    "documents.readonly", "documents",
    "spreadsheets.readonly", "spreadsheets",
    "presentations.readonly", "presentations",
})
GWORKSPACE_NOTE = "it reaches the files shared with that address, and nothing in Google Cloud"
GWORKSPACE_NO_ADDRESS = ("agents have no Google address of their own here: "
                         f"{GCP_AGENT_ACCOUNT_ENV} names the pattern and it is not set")


def gworkspace_scopes(permissions: list[Action]) -> tuple[str, ...]:
    """The union of the granted permissions' `extra.scopes`, as full scope addresses. A name
    outside `GWORKSPACE_SCOPES` is refused, whatever a catalogue says."""
    names = sorted({str(s) for p in permissions for s in (p.extra.get("scopes") or [])})
    wrong = [n for n in names if n not in GWORKSPACE_SCOPES]
    if wrong:
        raise MintError(f"not a Google Workspace scope a lease may carry: {', '.join(wrong)}")
    return tuple(f"{GWORKSPACE_SCOPE_BASE}{n}" for n in names)


class WorkspaceMinter:
    """Drive, Docs, Sheets and Slides. Google decides what an account may open by who a file,
    a folder or a shared drive is shared with, so the lease is a token for the agent's own
    account (`BAB_GCP_AGENT_ACCOUNT`, the same pattern the Google Cloud chain uses): a person
    shares with that address as with a colleague, and Drive's own history names the agent.
    bab asks for the token with its own identity (Token Creator on the agent's account, which
    the chain already needs) and only ever with Workspace scopes. There is no connection
    credential and nothing is stored."""

    name = "gworkspace"

    def __init__(self, gcp: GcpMinter):
        self.gcp = gcp

    def address(self, agent: str) -> str:
        """The agent's own Google address: what a person shares a file with."""
        account = self.gcp._agent_account(agent)
        if not account:
            raise NotConfigured(GWORKSPACE_NO_ADDRESS)
        return account

    def mint(self, agent, integration_id, spec, permissions, seconds):
        account = self.address(agent)
        scopes = gworkspace_scopes(permissions)
        if not scopes:
            raise MintError(f"nothing the agent holds on {integration_id!r} names a Google Workspace scope")
        seconds = max(1, min(int(seconds), GCP_MAX_SECONDS))
        own, _ = self.gcp._own_token()
        token, ends = self.gcp._impersonate(own, account, seconds, scopes=scopes)
        return Minted(credential={"token": token, "google_address": account},
                      expires_at=min(ends, self.gcp.now() + seconds), handle={},
                      note=f"access token for {account}, the agent's own Google address; {GWORKSPACE_NOTE}")

    def end(self, handle):
        """Nothing to end: Google cannot recall an access token before it expires. Taking a
        share away in Drive, or the grant here, is what stops the agent."""
        return

    def identity(self) -> dict:
        """The pattern of the agents' Google addresses, `{agent}` standing for a name: a
        console shows each agent's own."""
        if not self.gcp.agent_account:
            raise NotConfigured(GWORKSPACE_NO_ADDRESS)
        return {"subject": self.gcp.agent_account, "kind": "google_account_per_agent"}

    def can_lease(self) -> bool:
        """Is there an address to make a lease for? The pattern is set. Google is not
        asked: this is read each time bab's own tools are listed, and a lease that Google
        then refuses says so in its own sentence."""
        return bool(self.gcp.agent_account)

    def probe(self) -> dict:
        """Is there anything to mint with? The pattern is set and the metadata server hands
        bab a token. No agent is behind a probe, so no agent's token is asked for."""
        pattern = self.identity()["subject"]
        self.gcp._own_token()
        return {"ok": True, "subject": pattern}


# ---- Azure: a token for an app registration that trusts bab's own Google identity ------

AZURE_LOGIN_URL = "https://login.microsoftonline.com"
AZURE_MANAGEMENT_URL = "https://management.azure.com"
# The audience Microsoft Entra asks of a federated credential's token, and the one scope a
# lease's token is for: Azure Resource Manager.
AZURE_AUDIENCE = "api://AzureADTokenExchange"
AZURE_SCOPE = "https://management.azure.com/.default"
AZURE_MAX_SECONDS = 3600  # the lease is an hour; Entra's own token runs a little longer
# A federated credential that was just added is refused for a few minutes (AADSTS70021):
# the exchange is tried again after each of these, then given up with Entra's sentence.
AZURE_NOT_YET = "AADSTS70021"
AZURE_RETRY_PAUSES_SEC = (2.0, 4.0)
AZURE_SUBSCRIPTIONS_VERSION = "2022-12-01"
AZURE_DESCENDANTS_VERSION = "2020-05-01"
AZURE_PARENT_MAX = 90  # a management group's id is at most this long
AZURE_PAGES_MAX = 50
AZURE_RECHECK_SEC = 300
AZURE_GROUPS = "/providers/microsoft.management/managementgroups"
AZURE_NARROWING_NOTE = "narrowing is bab's check only, the token carries the roles the app registration is assigned"
AZURE_NO_IDENTITY = ("the permission service has no Google identity here to sign in to Azure with: Azure is connected "
                     "by a federated credential that trusts that identity")
_AZ_ID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_AZ_GROUP = re.compile(r"^[A-Za-z0-9_()-]([A-Za-z0-9_().-]{0,88}[A-Za-z0-9_()-])?$")
_AZ_ID_EXAMPLE = "00000000-0000-0000-0000-000000000000"


class AzureMinter:
    """Azure has no session policy either: a token carries whatever roles its identity is
    assigned. An admin registers an app in Microsoft Entra, adds a federated credential to
    it that trusts bab's own Google identity (`identity()` says the issuer, the subject and
    the audience to type), and assigns it Reader on a management group or on one
    subscription. A lease is then one exchange: bab shows Entra its own Google identity
    token, made for Entra's exchange audience and for nothing else, and Entra answers with
    an access token for the app registration, for Azure Resource Manager.

    Nothing is handed over and nothing is kept: no client secret, no certificate. The
    identity token is asked of the metadata server for each exchange, its audience is read
    before it is shown to anyone, and it is in no sentence. The token Entra answers with
    can read everything Reader can, whatever an agent was granted, so it never leaves this
    process (`tools_only`): a lease on an Azure connection is minted for bab's own tools
    and for no other caller, and the tools are what hold a call to the grant.

    A connection is a management group (`spec.parent_resource`, an organization row, with
    the subscriptions under it as its accounts) or one subscription (`spec.subscription`).
    The app registration (`spec.tenant_id`, `spec.client_id`) is the connection's own, or
    its organization's."""

    name = "azure"
    tools_only = True
    parent_max = AZURE_PARENT_MAX

    def __init__(self, token_source=web_identity_token, http=None, now=time.time,
                 transport: httpx.BaseTransport | None = None):
        self.token_source = token_source
        self.transport = transport
        self.http = http or self._http
        self.now = now
        self.sleep = time.sleep
        self._can: tuple[bool, float] | None = None

    def _http(self, method: str, url: str, headers: dict, form: dict | None) -> tuple[int, dict]:
        """One request: no redirect followed, nothing read from the environment."""
        try:
            with httpx.Client(transport=self.transport, follow_redirects=False, trust_env=False, timeout=10.0) as client:
                resp = client.request(method, url, headers=headers, data=form)
        except (httpx.HTTPError, httpx.InvalidURL) as exc:
            raise MintError(f"Azure did not answer: {exc.__class__.__name__}") from exc
        try:
            data = resp.json() if resp.content else {}
        except ValueError:
            data = {}
        return resp.status_code, data if isinstance(data, dict) else {}

    def _assertion(self) -> tuple[str, dict]:
        """bab's own Google identity token for Entra's exchange, and its claims. A token
        made for any other audience is shown to nobody."""
        try:
            token = self.token_source(AZURE_AUDIENCE)
        except (MintError, OSError) as exc:
            raise NotConfigured(AZURE_NO_IDENTITY) from exc
        claims = jwt_claims(token)
        if AZURE_AUDIENCE not in _audiences(claims):
            raise MintError("the permission service's identity token is not made for Azure's token exchange "
                            f"(its audience is {', '.join(_audiences(claims))[:200] or 'missing'}), so it was not sent")
        return token, claims

    @staticmethod
    def _id(value: object, what: str) -> str:
        text = str(value or "")
        if not _AZ_ID.match(text):
            raise MintError(f"{what} is an id such as {_AZ_ID_EXAMPLE}" + ("" if text else ": it is missing"))
        return text

    def _app(self, spec: dict | None) -> tuple[str, str]:
        """The app registration a connection signs in as: its tenant and its client id."""
        spec = spec or {}
        return (self._id(spec.get("tenant_id"), "tenant_id, the directory (tenant) ID,"),
                self._id(spec.get("client_id"), "client_id, the application (client) ID,"))

    @staticmethod
    def _said(status: int, data: dict, hidden: tuple[str, ...] = ()) -> str:
        """Azure's own words (`error.message`, or Entra's `error` and the first line of its
        `error_description`), never what bab signed in with."""
        err = data.get("error")
        if isinstance(err, dict):
            parts = [str(err.get(k)) for k in ("code", "message") if err.get(k)]
        else:
            first = re.split(r"[\r\n]| Trace ID:", str(data.get("error_description") or ""), maxsplit=1)[0].strip()
            parts = [text for text in (str(err or ""), first) if text]
        said = f"HTTP {status}" + (f" {': '.join(parts)}" if parts else "")
        for value in hidden:
            said = said.replace(value, "[hidden]") if value else said
        return said[:400]

    def _exchange(self, tenant_id: str, client_id: str) -> tuple[str, float]:
        """One exchange with Microsoft Entra: an access token for the app registration, for
        Azure Resource Manager, and how many seconds it lives."""
        assertion, claims = self._assertion()
        form = {"client_id": client_id, "client_assertion_type": CLIENT_ASSERTION_TYPE, "client_assertion": assertion,
                "scope": AZURE_SCOPE, "grant_type": "client_credentials"}
        url = f"{AZURE_LOGIN_URL}/{tenant_id}/oauth2/v2.0/token"
        pauses = iter(AZURE_RETRY_PAUSES_SEC)
        while True:
            status, data = self.http("POST", url, {"Accept": "application/json"}, form)
            token = str(data.get("access_token") or "")
            if status == 200 and token:
                break
            not_yet = AZURE_NOT_YET in str(data.get("error_description") or "") or 70021 in (data.get("error_codes") or [])
            pause = next(pauses, None) if not_yet else None
            if pause is None:
                hint = (f". The app registration's federated credential must name issuer {claims.get('iss')}, subject "
                        f"{claims.get('sub')} and audience {AZURE_AUDIENCE}; a new one can take a few minutes to be "
                        "accepted") if not_yet else ""
                raise MintError(f"Microsoft Entra refused the permission service as app registration {client_id} in "
                                f"tenant {tenant_id}: {self._said(status, data, (assertion,))}{hint}")
            self.sleep(pause)
        try:
            lives = float(data.get("expires_in") or 0)
        except (TypeError, ValueError):
            lives = 0.0
        return token, lives if lives > 0 else float(AZURE_MAX_SECONDS)

    def check_spec(self, spec: dict | None) -> None:
        """What a connection says of Azure is the right shape before it is saved: a field
        that is written is an id, and a connection is a management group or one
        subscription, not both."""
        spec = spec or {}
        for key, what in (("tenant_id", "tenant_id, the directory (tenant) ID,"),
                          ("client_id", "client_id, the application (client) ID,"),
                          ("subscription", "subscription, the subscription ID,")):
            if spec.get(key) not in (None, ""):
                self._id(spec.get(key), what)
        group = spec.get("parent_resource")
        if group not in (None, ""):
            self._group(group)
            if spec.get("subscription") not in (None, ""):
                raise MintError("an Azure connection is a management group (parent_resource) or one subscription, not both")

    @staticmethod
    def _group(value: object) -> str:
        text = str(value or "")
        if not _AZ_GROUP.match(text):
            raise MintError(f"parent is a management group's ID: at most {AZURE_PARENT_MAX} letters, digits and - _ ( ) . "
                            "and no / in it")
        return text

    def remade(self, old: dict | None, new: dict | None) -> bool:
        """Did a save change which app registration or which subscription a token is for?
        Then the leases in hand were made for the old one."""
        return any((old or {}).get(key) != (new or {}).get(key) for key in ("tenant_id", "client_id", "subscription"))

    def settled(self, integration_id: str, spec: dict | None) -> None:
        """Such a save is on the books. Nothing is kept, so there is nothing to drop."""
        return

    def mint(self, agent, integration_id, spec, permissions, seconds):
        spec = spec or {}
        subscription = str(spec.get("subscription") or "")
        if not _AZ_ID.match(subscription):
            raise MintError(f"integration {integration_id!r} names no Azure subscription")
        try:
            tenant, client = self._app(spec)
        except MintError as exc:
            raise MintError(f"integration {integration_id!r} names no app registration to sign in as: {exc}") from None
        token, lives = self._exchange(tenant, client)
        seconds = max(1, min(int(seconds), AZURE_MAX_SECONDS))
        return Minted(credential={"azure_access_token": token, "azure_subscription": subscription},
                      expires_at=self.now() + min(lives, seconds), handle={},
                      note=f"access token for app registration {client}, used by the permission service's own tools "
                           f"alone; {AZURE_NARROWING_NOTE}")

    def end(self, handle):
        """Nothing to end: Entra cannot recall an access token before it expires, and bab
        keeps no copy. The lease length is the revocation."""
        return

    def can_lease(self) -> bool:
        """Is there an identity to sign in to Azure with? Asked of the metadata server
        once, then remembered: this is read each time bab's own tools are listed. A no is
        asked again after a few minutes. Entra is not asked: a lease it then refuses says
        so in its own sentence."""
        now = self.now()
        if self._can is None or (not self._can[0] and now >= self._can[1]):
            try:
                self._assertion()
                self._can = (True, now)
            except MintError:
                self._can = (False, now + AZURE_RECHECK_SEC)
        return self._can[0]

    def identity(self) -> dict:
        """Who bab is to Azure: what an admin types into the app registration's federated
        credential. The issuer and the subject are read from bab's own Google identity
        token (the subject is its service account's unique id, the same one Google Cloud's
        identity answers); the audience is the one Entra asks for."""
        _, claims = self._assertion()
        return {"issuer": str(claims.get("iss") or ""), "subject": str(claims.get("sub") or ""),
                "audience": AZURE_AUDIENCE, "email": claims.get("email"), "kind": "federated_credential"}

    @staticmethod
    def _bearer(token: str) -> dict:
        return {"Authorization": f"Bearer {token}", "Accept": "application/json"}

    def _pages(self, token: str, url: str) -> tuple[int, dict, list[dict]]:
        """Every page of one Azure Resource Manager list: `(status, the last answer, the
        rows)`. A next page is asked for at the same address with the one token that names
        it; an answer that names one anywhere else is not followed."""
        rows: list[dict] = []
        ask = url
        for _ in range(AZURE_PAGES_MAX):
            status, data = self.http("GET", ask, self._bearer(token), None)
            if status != 200:
                return status, data, rows
            rows += [r for r in (data.get("value") or []) if isinstance(r, dict)]
            link = str(data.get("nextLink") or "")
            if not link:
                return status, data, rows
            there, here = urllib.parse.urlsplit(link), urllib.parse.urlsplit(url)
            asked = {k.lower(): v for k, v in urllib.parse.parse_qsl(there.query)}
            if (there.scheme, there.netloc.lower(), there.path.lower()) != ("https", here.netloc, here.path.lower()) \
                    or not asked.get("$skiptoken"):
                raise MintError("Azure named the next page of a list at another address, which is not followed")
            ask = f"{url}&$skiptoken={urllib.parse.quote(asked['$skiptoken'], safe='')}"
        raise MintError(f"Azure's list is more than {AZURE_PAGES_MAX} pages long, and was not read to its end")

    def _accounts(self, token: str, who: str, parent: str | None = None) -> list[dict]:
        """The subscriptions the app registration can see: all of them, or with `parent`
        the ones under that management group, the whole tree down. Each names its state
        (`ACTIVE` for one that is enabled) and, under a management group, the groups
        between the parent and itself (`folder_path`, display names, the parent excluded).
        A subscription under the group that the app registration cannot see is left out:
        nothing can be read in it anyway."""
        status, data, seen = self._pages(token, f"{AZURE_MANAGEMENT_URL}/subscriptions?api-version={AZURE_SUBSCRIPTIONS_VERSION}")
        if status != 200:
            raise MintError(f"Azure did not list the subscriptions {who} can see: {self._said(status, data)}")
        visible = {str(sub.get("subscriptionId") or "").lower(): sub for sub in seen if sub.get("subscriptionId")}

        def row(sub: dict, folder: str | None, path: list[str]) -> dict:
            state = str(sub.get("state") or "")
            return {"id": str(sub["subscriptionId"]), "name": str(sub.get("displayName") or sub["subscriptionId"]),
                    "status": "ACTIVE" if state in ("", "Enabled") else state, "folder": folder, "folder_path": path}

        if not parent:
            return sorted((row(sub, None, []) for sub in visible.values()), key=lambda r: (r["name"], r["id"]))
        parent = self._group(parent)
        url = (f"{AZURE_MANAGEMENT_URL}/providers/Microsoft.Management/managementGroups/{parent}/descendants"
               f"?api-version={AZURE_DESCENDANTS_VERSION}")
        status, data, found = self._pages(token, url)
        if status in (403, 404):
            raise MintError(f"{who} cannot read management group {parent} (or there is no such group): assign it "
                            "Reader on the management group")
        if status != 200:
            raise MintError(f"Azure did not list what is under management group {parent}: {self._said(status, data)}")

        def above(item: dict) -> str:
            under = ((item.get("properties") or {}).get("parent") or {}).get("id")
            return str(under or "").rstrip("/").rsplit("/", 1)[-1].lower()

        groups = {str(g.get("name") or "").lower(): g for g in found
                  if str(g.get("type") or "").lower().endswith("/managementgroups")}
        out = []
        for item in found:
            sub = visible.get(str(item.get("name") or "").lower())
            if sub is None or not str(item.get("type") or "").lower().endswith("/subscriptions"):
                continue
            names, node, steps = [], above(item), 0
            while node != parent.lower() and node in groups and steps < 64:
                names.append(str((groups[node].get("properties") or {}).get("displayName") or groups[node].get("name")))
                node, steps = above(groups[node]), steps + 1
            if node != parent.lower():
                continue
            out.append(row(sub, above(item), names[::-1]))
        return sorted(out, key=lambda r: (r["folder_path"], r["name"], r["id"]))

    def list_accounts(self, tenant_id: str, client_id: str, parent: str | None = None) -> list[dict]:
        """A management group's subscriptions, the whole tree down, as the app registration
        can see them; with no `parent`, every subscription it can see."""
        tenant, client = self._app({"tenant_id": tenant_id, "client_id": client_id})
        parent = self._group(parent) if parent else None
        token, _ = self._exchange(tenant, client)
        return self._accounts(token, f"app registration {client}", parent)

    def probe(self, tenant_id: str, client_id: str, subscription: str | None = None, parent: str | None = None) -> dict:
        """Sign in once and look: does Entra take bab's identity for the app registration,
        and is the app registration assigned anything? With `subscription`, that one is
        read. With `parent`, a management group, the subscriptions under it are counted.
        With neither, the subscriptions the app registration can see are listed, for a
        person to pick from. Azure answers 403 or 404 for a subscription that does not
        exist too, so the sentence covers both."""
        tenant, client = self._app({"tenant_id": tenant_id, "client_id": client_id})
        if subscription and parent:
            raise MintError("an Azure probe names a management group or one subscription, not both")
        # What is named is held to its shape before anyone is signed in to: each goes into an address.
        sub = self._id(subscription, "subscription, the subscription ID,") if subscription else ""
        parent = self._group(parent) if parent else None
        token, _ = self._exchange(tenant, client)
        who = f"app registration {client}"
        base = {"tenant": tenant, "subject": client, "hops": 1}
        if sub:
            status, data = self.http("GET", f"{AZURE_MANAGEMENT_URL}/subscriptions/{sub}"
                                            f"?api-version={AZURE_SUBSCRIPTIONS_VERSION}", self._bearer(token), None)
            if status in (403, 404):
                raise MintError(f"{who} has no access on subscription {sub} (or there is no such subscription): assign "
                                "it Reader there, or on a management group above it")
            if status != 200:
                raise MintError(f"Azure did not show subscription {sub}: {self._said(status, data)}")
            return {"subscription": str(data.get("subscriptionId") or sub), "name": str(data.get("displayName") or ""),
                    "state": str(data.get("state") or ""), **base}
        found = self._accounts(token, who, parent)
        out = {**({"parent": parent} if parent else {"accounts": found}), "subscriptions": len(found), **base}
        if not found:
            where = f"can read management group {parent} and sees no subscriptions under it" if parent \
                else "signs in and sees no subscriptions"
            out["warnings"] = [(f"{who} {where}, so there is nothing for an agent to be granted. Assign it Reader on "
                                "the subscriptions, or on a management group that holds them.")]
        return out

# ---- connections made with a credential of their own: an MCP server, Amplitude, Atlassian ----

CONNECTIONS_NOT_CONFIGURED = (
    "the permission service has no secret store to keep a connection's credential in "
    f"({SERO_URL_ENV}, {SERO_AUDIENCE_ENV}, {SERO_NAMESPACE_ENV} and {SERO_ACTING_EMAIL_ENV}): nothing was saved")
# How long the gateway may hold a token it asked for to list a connection's tools. Short: a
# connection saved again with a new credential is then picked up within minutes.
CATALOG_TOKEN_SECONDS = 600
MCP_NOTE = ("the connection's one shared token: the server sees the connection, not the agent, "
            "and the gateway is what holds the agent to its tools")
# An MCP server whose app issues its own tokens (tenishai/bab#119): how a connection signs in.
# `token` is the fixed bearer above; the other two are one exchange per lease at the app's
# token address, with bab's own signed identity or, where a room has none, a client id and secret.
MCP_SIGN_INS = ("token", "identity", "client_secret")
MCP_APP_FIELDS = ("client_id", "client_secret")
MCP_APP_MAX_SECONDS = 900  # the longest a token the app issues may live, and so the longest such lease
MCP_APP_MARGIN_S = 30  # a token is handed out as ending this long before the app ends it
MCP_APP_NOTE = ("a token the app issued for this agent and this server alone: the app sees the agent by "
                "name, and the token ends by itself within 15 minutes")
MCP_NO_IDENTITY = ("the permission service has no signed identity here: connect the app with client_id "
                   "and client_secret instead (sign_in client_secret)")
CLIENT_ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
# A deployment may mount bab's signed identity as a file (a projected Kubernetes service account
# token). Its audience is the projection's, so it serves the one app whose token address that is.
IDENTITY_TOKEN_FILE_ENV = "BAB_IDENTITY_TOKEN_FILE"
MCP_IDENTITY_AUDIENCE = "bab"  # asked for only to read bab's own issuer and subject, never presented
_LOCAL_HOST = re.compile(r"^(localhost|127\.0\.0\.1|[a-z0-9.-]+\.svc(\.cluster\.local)?)$")
AMPLITUDE_TOKEN_URLS = {"us": "https://mcp.amplitude.com/token", "eu": "https://mcp.eu.amplitude.com/token"}
# The read scope, and the name older accounts know it by: tried in turn when the first is refused as invalid.
AMPLITUDE_SCOPES = ("all:read", "mcp:read")
# Amplitude's MCP server, asked once at a probe what the service account can see.
AMPLITUDE_MCP_URLS = {"us": "https://mcp.amplitude.com/mcp", "eu": "https://mcp.eu.amplitude.com/mcp"}
AMPLITUDE_CONTEXT_TOOL = "get_amplitude_context"
AMPLITUDE_NO_PROJECTS = (
    "Amplitude shows this service account no projects, so agents will get empty answers. In Amplitude: "
    "Settings, Members & Groups, tick SA: and its name, Manage Project Access, pick the projects, Viewer."
)


def projects_listed(found) -> int | None:
    """How many projects a tool answer lists: the length of the first `projects` list in it,
    wherever it sits, or None when the answer carries no such list. Text content that is
    JSON is read as JSON, so the count is the same whichever way a server answers."""
    if isinstance(found, str):
        try:
            found = json.loads(found)
        except ValueError:
            return None
    if isinstance(found, dict):
        if isinstance(found.get("projects"), list):
            return len(found["projects"])
        for value in found.values():
            count = projects_listed(value) if isinstance(value, (dict, list, str)) else None
            if count is not None:
                return count
    if isinstance(found, list):
        for value in found:
            count = projects_listed(value) if isinstance(value, (dict, list, str)) else None
            if count is not None:
                return count
    return None
AMPLITUDE_MARGIN_S = 60  # a token is handed out as ending this long before Amplitude ends it
AMPLITUDE_NOTE = ("a read-only token for the room's one Amplitude service account: Amplitude sees that "
                  "account, not the agent, and the gateway is what holds the agent to its grant")
ATLASSIAN_MCP_URL = "https://mcp.atlassian.com/v2/mcp"  # Atlassian's own MCP server
ATLASSIAN_NOTE = ("the room's one Atlassian account: Atlassian sees that account, not the agent, "
                  "and the gateway is what holds the agent to its grant")
# ---- Wiz: its own hosted MCP server, signed in to as the room's one "Wiz MCP" integration ----
# Where the server is, and the two ways it can be asked for its tools (`?toolset=`): the
# first is what a connection gets when it names none. `devops` reads only.
WIZ_MCP_URL = "https://mcp.app.wiz.io/"
WIZ_TOOLSETS = ("devops", "core")
# The three headers every call to it is signed in with, by the field each one carries.
# This is the one place they are spelled.
WIZ_SIGN_IN_HEADERS = {"client_id": "Wiz-Client-Id", "client_secret": "Wiz-Client-Secret",
                       "data_center": "Wiz-DataCenter"}
# Where a client id and secret are tried before they are kept: Wiz's own token address.
WIZ_TOKEN_URL = "https://auth.app.wiz.io/oauth/token"
WIZ_AUDIENCE = "wiz-api"
# A tenant's data center, as Wiz shows it under Tenant Info: us17, eu1.
_WIZ_DATA_CENTER = re.compile(r"[a-z]{2,8}[0-9]{1,3}")
WIZ_FIELD_MAX = 2048
WIZ_NOTE = ("the room's one Wiz integration: Wiz sees that integration, not the agent, "
            "and the carrier is what holds the agent to its grant")
WIZ_MCP_REFUSED = (
    "Wiz took the client ID and secret, and its MCP server did not open for them. In Wiz: Settings, Tenant, "
    "AI Features, turn on Remote MCP Server; check the data center under Tenant Info; and make sure the "
    "integration is the Wiz MCP type."
)
# Never opened to any agent, whatever it was granted and whatever a connection's rules say:
# secret findings, the people and accounts of the tenant and their roles, the system
# activity log, contacts, sensitive-data findings, a resource's raw record, and the one
# tool that writes.
WIZ_NEVER_OPENED = (
    "list_secret_findings", "get_secret_finding", "list_secret_findings_grouped", "list_secrets_detection_rules",
    "list_users", "get_wiz_service_account", "list_wiz_portal_roles", "get_wiz_portal_role",
    "list_identities", "get_identity", "list_principals", "get_principal",
    "list_system_activity_logs", "get_tenant_contacts", "get_account_team_contacts",
    "list_data_findings", "get_data_finding", "get_data_scan_results",
    "create_penetration_test_finding", "get_graph_entity_raw_data",
)
# A tool whose name carries one of these is closed the same way, so one Wiz adds beside
# those above starts closed.
WIZ_NEVER_OPENED_WORDS = (
    "secret", "service_account", "portal_role", "system_activity", "contact", "data_finding", "data_scan",
    "penetration_test", "raw_data",
)


class KeptCredential:
    """What the minters of such vendors share. The room hands the credential over once, in
    the body of the connect (`keep`); bab validates its shape, keeps it in the secret store
    under the integration's id and reads it back on every lease. It is never in the ledger,
    a log line or an answer. `fields` are the names a credential must carry, all of them."""

    name = ""
    label = ""
    fields: tuple[str, ...] = ()

    def __init__(self, connections: Connections | None = None, now=time.time):
        self.connections = connections if connections is not None else Connections(None)
        self.now = now

    def keep(self, integration_id: str, credential: dict) -> None:
        self._keep(integration_id, credential, self.fields, self.label)

    def _keep(self, integration_id: str, credential: dict, fields: tuple[str, ...], label: str,
              also: dict[str, str] | None = None) -> None:
        """`also` is kept beside the credential's own fields: what bab itself knows of the
        connection the credential was handed over for, and holds a later lease to."""
        given = credential if isinstance(credential, dict) else {}
        values = {f: str(given.get(f) or "").strip() for f in fields}
        missing = [f for f, v in values.items() if not v]
        if missing or set(given) - set(fields):
            takes = " and ".join(fields)
            raise BadCredential(f"{label} is connected with {takes}" + (
                f": {' and '.join(missing)} missing" if missing else " and nothing else"))
        if not NAME_OK.match(integration_id):
            raise BadCredential(f"{integration_id!r} cannot name a kept credential")
        if not self.connections.configured:
            raise NotConfigured(CONNECTIONS_NOT_CONFIGURED)
        try:
            self.connections.put(integration_id, {**values, **(also or {})})
        except KeyStoreError as exc:
            raise MintError(f"the credential for {integration_id} was not kept: {exc}") from exc

    def forget(self, integration_id: str) -> None:
        """The connection is gone. Never raises: a store that refuses leaves a record no row
        names, which the next connection under that id replaces."""
        try:
            self.connections.remove(integration_id)
        except KeyStoreError as exc:
            log.warning("the credential kept for %s was not removed from the store: %s", integration_id, exc)

    def _credential(self, integration_id: str, fields: tuple[str, ...] | None = None) -> Kept:
        kept = self.connections.get(integration_id)
        if kept is None or any(not kept.values.get(f) for f in (self.fields if fields is None else fields)):
            raise NotConfigured(f"no credential is kept for {integration_id}: connect it again under Admin > Integrations")
        return kept

    def has_credential(self, integration_id: str) -> bool:
        """Is one kept for this connection? What a listing says of it: that, and never a value."""
        return self.connections.get(integration_id) is not None


def own_identity_token(audience: str) -> str:
    """bab's own signed identity for `audience`: the token a deployment mounted
    (`BAB_IDENTITY_TOKEN_FILE`, whose audience is the mount's own), else a cloud identity
    token from the metadata server, made for the audience asked."""
    path = os.environ.get(IDENTITY_TOKEN_FILE_ENV, "").strip()
    if not path:
        return web_identity_token(audience)
    try:
        with open(path) as fh:
            return fh.read().strip()
    except OSError as exc:
        raise MintError(f"no identity token: {IDENTITY_TOKEN_FILE_ENV} names a file that cannot be read") from exc


def app_scope(permissions: list[Action]) -> str:
    """What an app that issues its own tokens is asked for: `read`, and `read write` once
    anything the agent holds on the connection changes things."""
    return "read write" if any(a.tier != "read" for a in permissions) else "read"


def app_address(value: object, field_name: str) -> str:
    """One address of such an app, as the connection's settings give it: https, or http to
    this machine or a name inside the cluster. No user, no fragment."""
    text = str(value or "").strip()
    try:
        url = httpx.URL(text)
        host = url.host
    except (httpx.InvalidURL, ValueError):
        host, url = "", None
    plain = url is not None and url.scheme == "http" and _LOCAL_HOST.match(host or "")
    if not host or url.userinfo or url.fragment or not (url.scheme == "https" or plain):
        raise BadCredential(f"{field_name} is an https address" + (f", not {text[:64]!r}" if text else ": it is missing"))
    return text


def _audiences(claims: dict) -> list[str]:
    aud = claims.get("aud")
    return [aud] if isinstance(aud, str) else [str(a) for a in aud or []]


class McpMinter(KeptCredential):
    """Any MCP server a room connects. `spec.sign_in` says how bab comes by the token a call carries.

    `token` (the default): a bearer token the room hands over. The server knows one caller,
    the connection, so there is nothing to narrow at the vendor: a lease hands the connection's
    token to the gateway for the hour, and the gateway reads what the agent was granted
    (`mcp_tools_read`, `mcp_tools_write`) to decide which of the server's tools it may call.
    The grant is on one connection, so holding it on one server opens no other. Nothing is
    made at the vendor, so there is nothing to end.

    `identity` and `client_secret`: the app behind the server issues its own tokens. A lease
    is one client credentials exchange at `spec.token_url` that names the agent, the scopes it
    holds (`read`, or `read write`) and the server the token is for (`spec.resource`, else
    `spec.url`), so the app sees the agent by name and the token is good at that server alone.
    With `identity` bab signs in with its own signed identity token, made for that token
    address, and nothing is kept: the app holds a rule naming bab's issuer and subject
    (`identity`). With `client_secret`, for a room that has no signed identity, the room hands
    over a client id and secret, kept like the bearer. The app's token must end within 15
    minutes and the lease ends when it does; it cannot be ended early, it runs out."""

    name = "mcp"
    label = "an MCP server"
    fields = ("token",)

    def __init__(self, connections: Connections | None = None, now=time.time, http=None,
                 token_source=own_identity_token):
        super().__init__(connections, now)
        self.http = http or self._http
        self.token_source = token_source
        self._listing: dict[str, tuple[tuple, str, float]] = {}  # id -> the settings it was made for, token, ends
        self._lock = threading.Lock()

    @staticmethod
    def _http(method: str, url: str, headers: dict, form: dict | None) -> tuple[int, dict]:
        try:
            resp = httpx.request(method, url, headers=headers, data=form, timeout=10.0)
        except (httpx.HTTPError, httpx.InvalidURL, ValueError) as exc:
            raise MintError(f"the app's token address did not answer: {exc.__class__.__name__}") from exc
        try:
            data = resp.json() if resp.content else {}
        except ValueError:
            data = {}
        return resp.status_code, data if isinstance(data, dict) else {}

    @staticmethod
    def sign_in(spec: dict | None) -> str:
        kind = str((spec or {}).get("sign_in") or "token").strip().lower()
        if kind not in MCP_SIGN_INS:
            raise BadCredential(f"an MCP server signs in with token, identity or client_secret, not {kind[:24]!r}")
        return kind

    @staticmethod
    def _target(spec: dict | None) -> tuple[str, str]:
        """Where the app issues tokens, and the server a token is for."""
        spec = spec or {}
        return app_address(spec.get("token_url"), "token_url"), app_address(spec.get("resource") or spec.get("url"), "resource")

    def check_spec(self, spec: dict | None) -> None:
        if self.sign_in(spec) != "token":
            self._target(spec)

    def keep(self, integration_id: str, credential: dict, spec: dict | None = None) -> None:
        kind = self.sign_in(spec)
        if kind == "identity":
            raise BadCredential("an MCP server that takes the permission service's own identity is connected with no credential")
        if kind == "client_secret":
            self._keep(integration_id, credential, MCP_APP_FIELDS, "an MCP server that issues its own tokens")
        else:
            super().keep(integration_id, credential)
        with self._lock:
            self._listing.pop(integration_id, None)

    def forget(self, integration_id: str) -> None:
        super().forget(integration_id)
        with self._lock:
            self._listing.pop(integration_id, None)

    @staticmethod
    def _shape(spec: dict | None) -> tuple:
        spec = spec or {}
        kind = str(spec.get("sign_in") or "token").strip().lower()
        return (kind,) if kind == "token" else (kind, spec.get("token_url"), spec.get("resource") or spec.get("url"))

    def remade(self, old: dict | None, new: dict | None) -> bool:
        """Did a save change how a token is come by, or the server it is for? Then the
        tokens in hand were made for the old settings."""
        return self._shape(old) != self._shape(new)

    def settled(self, integration_id: str, spec: dict | None) -> None:
        """Such a save is on the books: a credential the new settings do not use is forgotten."""
        with self._lock:
            self._listing.pop(integration_id, None)
        if self.sign_in(spec) == "identity":
            self.forget(integration_id)

    def _assertion(self, token_url: str) -> tuple[str, dict]:
        """bab's own signed identity for one app's token address, and its claims."""
        try:
            token = self.token_source(token_url)
        except (MintError, OSError) as exc:
            raise NotConfigured(MCP_NO_IDENTITY) from exc
        claims = jwt_claims(token)
        if token_url not in _audiences(claims):
            # A mounted token carries one audience: it is shown to that app and to no other.
            raise MintError("the permission service's identity token is not made for this token_url "
                            f"(its audience is {', '.join(_audiences(claims))[:200] or 'missing'})")
        return token, claims

    def _proof(self, kind: str, token_url: str, client: tuple[str, str]) -> tuple[dict, str, tuple[str, ...]]:
        """What bab signs in with: the form fields, who that is in words, and what no sentence may repeat."""
        if kind == "identity":
            assertion, claims = self._assertion(token_url)
            who = f"issuer {claims.get('iss')}, subject {claims.get('sub')}, audience {token_url}"
            return {"client_assertion_type": CLIENT_ASSERTION_TYPE, "client_assertion": assertion}, who, (assertion,)
        client_id, client_secret = client
        return {"client_id": client_id, "client_secret": client_secret}, f"client_id {client_id}", (client_secret,)

    @staticmethod
    def _said(status: int, data: dict, hidden: tuple[str, ...]) -> str:
        """The app's own words (`error`, `error_description`), never what bab signed in with."""
        parts = [str(data.get(k)) for k in ("error", "error_description") if data.get(k)]
        said = f"HTTP {status}" + (f" {': '.join(parts)}" if parts else "")
        for value in hidden:
            said = said.replace(value, "[hidden]") if value else said
        return said[:400]

    def _exchange(self, kind: str, spec: dict | None, client: tuple[str, str], agent: str | None,
                  scope: str) -> tuple[str, float, str]:
        """One exchange: the token, how many seconds it lives, and who bab signed in as."""
        token_url, resource = self._target(spec)
        proof, who, hidden = self._proof(kind, token_url, client)
        form = {"grant_type": "client_credentials", **proof, **({"agent": agent} if agent else {}),
                "scope": scope, "resource": resource}
        status, data = self.http("POST", token_url,
                                 {"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"}, form)
        token = str(data.get("access_token") or "")
        if status != 200 or not token:
            raise MintError(f"the app refused the permission service ({who}): {self._said(status, data, hidden)}")
        try:
            lives = float(data.get("expires_in") or 0)
        except (TypeError, ValueError):
            lives = 0.0
        if not 0 < lives <= MCP_APP_MAX_SECONDS:
            what = f"lives {int(lives)} seconds" if lives > 0 else "does not say when it ends (expires_in)"
            raise MintError(f"the app answered with a token that {what}: this kind of connection takes "
                            f"one that ends within {MCP_APP_MAX_SECONDS} seconds")
        return token, lives, who

    def _client(self, kind: str, integration_id: str) -> tuple[tuple[str, str], float]:
        """The client id and secret a `client_secret` connection keeps, and when they were kept."""
        if kind != "client_secret":
            return ("", ""), 0.0
        kept = self._credential(integration_id, MCP_APP_FIELDS)
        return (kept.values["client_id"], kept.values["client_secret"]), kept.kept_at

    def _ends(self, now: float, seconds: float, lives: float) -> float:
        return min(now + max(1, int(seconds)), now + max(1.0, lives - MCP_APP_MARGIN_S))

    def mint(self, agent, integration_id, spec, permissions, seconds):
        kind = self.sign_in(spec)
        if kind == "token":
            token = self._credential(integration_id).values["token"]
            return Minted(credential={"token": token}, expires_at=self.now() + max(1, int(seconds)), handle={}, note=MCP_NOTE)
        client, _ = self._client(kind, integration_id)
        token, lives, _ = self._exchange(kind, spec, client, agent, app_scope(permissions))
        return Minted(credential={"token": token}, expires_at=self._ends(self.now(), seconds, lives), handle={},
                      note=MCP_APP_NOTE)

    def end(self, handle):
        return

    def catalog_token(self, integration_id: str, spec: dict) -> tuple[str, float]:
        """The connection's bearer, or for an app that issues its own tokens the same exchange
        with `scope=read` and no agent, kept until it is near its end or the settings change."""
        kind = self.sign_in(spec)
        if kind == "token":
            return self._credential(integration_id).values["token"], self.now() + CATALOG_TOKEN_SECONDS
        client, kept_at = self._client(kind, integration_id)
        made_for, now = (*self._shape(spec), kept_at), self.now()
        with self._lock:
            held = self._listing.get(integration_id)
            if held and held[0] == made_for and held[2] - now > MCP_APP_MARGIN_S:
                return held[1], held[2]
        token, lives, _ = self._exchange(kind, spec, client, None, "read")
        ends = self._ends(now, CATALOG_TOKEN_SECONDS, lives)
        with self._lock:
            self._listing[integration_id] = (made_for, token, ends)
        return token, ends

    def identity(self) -> dict:
        """Who bab is to an app that issues its own tokens: the issuer and subject of its signed
        identity, which the app's owner writes into the rule that trusts this room. `audience`
        is None where bab asks for a token per app (each connection's `token_url` is then the
        audience), or the one audience a mounted token carries."""
        try:
            claims = jwt_claims(self.token_source(MCP_IDENTITY_AUDIENCE))
        except (MintError, OSError) as exc:
            raise NotConfigured(MCP_NO_IDENTITY) from exc
        made_for = _audiences(claims)
        return {"issuer": str(claims.get("iss") or ""), "subject": str(claims.get("sub") or ""),
                "email": claims.get("email"),
                "audience": None if MCP_IDENTITY_AUDIENCE in made_for or not made_for else made_for[0]}

    def probe(self, token_url: str, resource: str, sign_in: str | None = None, client_id: str | None = None,
              client_secret: str | None = None) -> dict:
        """Does the app take this room? One exchange with `scope=read` and no agent, before
        anything is saved. A refusal carries what bab signed in as and the app's own words."""
        spec = {"sign_in": sign_in or "identity", "token_url": token_url, "resource": resource}
        kind = self.sign_in(spec)
        if kind == "token":
            raise BadCredential("a fixed token has no token address to try: sign_in is identity or client_secret")
        client = ((client_id or "").strip(), (client_secret or "").strip())
        if kind == "client_secret" and not all(client):
            raise BadCredential("an MCP server that issues its own tokens is connected with client_id and client_secret")
        _, lives, who = self._exchange(kind, spec, client, None, "read")
        return {"ok": True, "sign_in": kind, "signed_in_as": who, "scope": "read", "expires_in": int(lives)}


class AmplitudeMinter(KeptCredential):
    """Amplitude's MCP server takes a token it issues to a service account (OAuth client
    credentials). The room keeps one service account, a client id and secret, with bab; a
    lease is one exchange, a token of Amplitude's own that ends on Amplitude's clock and
    reads only (the `all:read` scope; `mcp:read` where an account still names it so). The
    integration's `region` (us, the default, or eu) picks the host. Amplitude attributes
    every call to the service account, so the agent is told apart by the gateway alone.
    A token cannot be ended early: it runs out, within the lease."""

    name = "amplitude"
    label = "Amplitude"
    fields = ("client_id", "client_secret")

    def __init__(self, connections: Connections | None = None, http=None, now=time.time, context=None):
        super().__init__(connections, now)
        self.http = http or self._http
        # What the account can see, asked of Amplitude's MCP server. A minter handed its own
        # transport (a test, a dry run) asks nothing over the network unless it is handed this too.
        self.context = context or (self._context if http is None else (lambda _token, _region: None))
        self._listing: dict[str, tuple[float, str, str, float]] = {}  # id -> kept_at, region, token, ends
        self._lock = threading.Lock()

    @staticmethod
    def _http(method: str, url: str, headers: dict, form: dict | None) -> tuple[int, dict]:
        try:
            resp = httpx.request(method, url, headers=headers, data=form, timeout=10.0)
        except httpx.HTTPError as exc:
            raise MintError(f"Amplitude did not answer: {exc.__class__.__name__}") from exc
        try:
            data = resp.json() if resp.content else {}
        except ValueError:
            data = {}
        return resp.status_code, data if isinstance(data, dict) else {}

    @staticmethod
    def region(spec: dict | None) -> str:
        region = str((spec or {}).get("region") or "us").strip().lower()
        if region not in AMPLITUDE_TOKEN_URLS:
            raise BadCredential(f"an Amplitude region is us or eu, not {region[:16]!r}")
        return region

    def check_spec(self, spec: dict | None) -> None:
        self.region(spec)

    @staticmethod
    def _error(status: int, data: dict, secret: str) -> str:
        """Amplitude's own words (`error`, `error_description`), never the secret."""
        parts = [str(data.get(k)) for k in ("error", "error_description") if data.get(k)]
        said = f"HTTP {status}" + (f" {': '.join(parts)}" if parts else "")
        return said.replace(secret, "[the secret]") if secret else said

    def _exchange(self, client_id: str, client_secret: str, region: str) -> tuple[str, float, str]:
        """One client credentials exchange: the token, how many seconds it lives, the scope it carries."""
        said = ""
        for scope in AMPLITUDE_SCOPES:
            status, data = self.http("POST", AMPLITUDE_TOKEN_URLS[region],
                                     {"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"},
                                     {"grant_type": "client_credentials", "client_id": client_id,
                                      "client_secret": client_secret, "scope": scope})
            token = str(data.get("access_token") or "")
            if status == 200 and token:
                try:
                    lives = float(data.get("expires_in") or 0)
                except (TypeError, ValueError):
                    lives = 0.0
                return token, lives, scope
            said = self._error(status, data, client_secret)
            if str(data.get("error") or "") != "invalid_scope":
                break
        raise MintError(f"Amplitude refused the service account: {said}")

    def _ends(self, now: float, seconds: float, lives: float) -> float:
        ends = now + max(1, int(seconds))
        return min(ends, now + max(1.0, lives - AMPLITUDE_MARGIN_S)) if lives > 0 else ends

    def mint(self, agent, integration_id, spec, permissions, seconds):
        kept = self._credential(integration_id)
        token, lives, _ = self._exchange(kept.values["client_id"], kept.values["client_secret"], self.region(spec))
        return Minted(credential={"token": token}, expires_at=self._ends(self.now(), seconds, lives), handle={},
                      note=AMPLITUDE_NOTE)

    def end(self, handle):
        return

    def keep(self, integration_id: str, credential: dict) -> None:
        super().keep(integration_id, credential)
        with self._lock:
            self._listing.pop(integration_id, None)

    def forget(self, integration_id: str) -> None:
        super().forget(integration_id)
        with self._lock:
            self._listing.pop(integration_id, None)

    def catalog_token(self, integration_id: str, spec: dict) -> tuple[str, float]:
        """The same exchange, kept until it is near its end (or the service account or region
        changed): the gateway asks every few minutes, and Amplitude need not hear each one."""
        kept, region, now = self._credential(integration_id), self.region(spec), self.now()
        with self._lock:
            held = self._listing.get(integration_id)
            if held and held[:2] == (kept.kept_at, region) and held[3] - now > AMPLITUDE_MARGIN_S:
                return held[2], held[3]
        token, lives, _ = self._exchange(kept.values["client_id"], kept.values["client_secret"], region)
        ends = self._ends(now, CATALOG_TOKEN_SECONDS, lives)
        with self._lock:
            self._listing[integration_id] = (kept.kept_at, region, token, ends)
        return token, ends

    def probe(self, client_id: str, client_secret: str, region: str | None = None) -> dict:
        """Does Amplitude take this service account? One exchange with what the room was
        handed, before anything is kept."""
        client_id, client_secret = client_id.strip(), client_secret.strip()
        if not client_id or not client_secret:
            raise BadCredential("Amplitude is connected with client_id and client_secret")
        where = self.region({"region": region})
        token, _, scope = self._exchange(client_id, client_secret, where)
        out: dict = {"ok": True, "subject": client_id, "region": where, "scope": scope}
        # Amplitude takes a service account that can see nothing: a new one is a plain member
        # with no project, and every tool then answers with empty lists. That is not a
        # refusal, so the connect goes on, and the room is told in a sentence.
        seen = projects_listed(self.context(token, where))
        if seen is not None:
            out["projects"] = seen
            if seen == 0:
                out["warnings"] = [AMPLITUDE_NO_PROJECTS]
        return out

    @staticmethod
    def _context(token: str, region: str) -> dict | None:
        """What Amplitude's MCP server says this token can see: one `get_amplitude_context`
        call on a session opened for it. None for anything that is not an answer (the server
        did not answer, refused, or spoke another shape): not being able to ask is not a
        fact about the account, so a probe never fails here."""
        url = AMPLITUDE_MCP_URLS[region]
        headers = {"Authorization": f"Bearer {token}", "Accept": "application/json, text/event-stream"}

        def answer(raw: str, request_id: int) -> dict | None:
            for body in [line[5:].strip() for line in raw.splitlines() if line.startswith("data:")] or [raw]:
                try:
                    parsed = json.loads(body)
                except ValueError:
                    continue
                if isinstance(parsed, dict) and parsed.get("id") == request_id:
                    return parsed
            return None

        try:
            opened = httpx.post(url, headers=headers, timeout=10.0, json={
                "jsonrpc": "2.0", "id": 1, "method": "initialize",
                "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "bab", "version": "0"}}})
            if opened.status_code != 200:
                return None
            session = opened.headers.get("Mcp-Session-Id")
            if session:
                headers["Mcp-Session-Id"] = session
            httpx.post(url, headers=headers, timeout=10.0, json={"jsonrpc": "2.0", "method": "notifications/initialized"})
            called = httpx.post(url, headers=headers, timeout=10.0, json={
                "jsonrpc": "2.0", "id": 2, "method": "tools/call",
                "params": {"name": AMPLITUDE_CONTEXT_TOOL, "arguments": {}}})
        except httpx.HTTPError:
            return None
        found = answer(called.text, 2) if called.status_code == 200 else None
        result = (found or {}).get("result")
        if not isinstance(result, dict) or result.get("isError"):
            return None
        return result


class AtlassianMinter(KeptCredential):
    """Atlassian's MCP server takes one of two sign-ins, and the room keeps one of them with
    bab: a service account's API key, which is `token` alone, or a user account's email and
    API token, the pair. The carrier takes a lease on it for the agent whose call it carries
    and sends it as the server's sign-in (`carried_sign_in`: the key as a Bearer, the pair as
    Basic). No other caller is leased it. Nothing is made at Atlassian, so there is nothing
    to end. Atlassian attributes every call to the account, so the agent is told apart by
    the gateway alone."""

    name = "atlassian"
    label = "Atlassian"
    fields = ("email", "token")
    # What a service account's key is kept as: the key, and no email beside it.
    key_fields = ("token",)
    # The credential is the whole account, so only the carrier takes a lease on it (`lease_for`).
    carried_only = True

    def keep(self, integration_id: str, credential: dict) -> None:
        given = credential if isinstance(credential, dict) else {}
        if set(given) == set(self.key_fields):
            self._keep(integration_id, given, self.key_fields, self.label)
            return
        try:
            self._keep(integration_id, credential, self.fields, self.label)
        except BadCredential as exc:
            raise BadCredential(f"{exc}, or with a service account's token alone") from exc

    def mint(self, agent, integration_id, spec, permissions, seconds):
        kept = self._credential(integration_id, self.key_fields).values
        credential = {f: kept[f] for f in self.fields if kept.get(f)}
        return Minted(credential=credential,
                      expires_at=self.now() + max(1, int(seconds)), handle={}, note=ATLASSIAN_NOTE)

    def end(self, handle):
        return


class WizMinter(KeptCredential):
    """Wiz's hosted MCP server is signed in to with three headers on every call: the client
    id and secret of a "Wiz MCP" integration an admin makes in Wiz, and the tenant's data
    center. The room keeps the pair with bab; the data center and the toolset are the
    connection's settings (`spec.data_center`, `spec.toolset`). The carrier takes a lease on
    the pair for the agent whose call it carries and sends the three headers
    (`carried_sign_in`); no other caller is leased it. Nothing is made at Wiz, so there is
    nothing to end. Wiz attributes every call to the integration, so the agent is told apart
    by the carrier alone, and the tools in `WIZ_NEVER_OPENED` are open to nobody
    (`never_open`)."""

    name = "wiz"
    label = "Wiz"
    fields = ("client_id", "client_secret")
    # The credential is the whole integration, so only the carrier takes a lease on it (`lease_for`).
    carried_only = True

    def __init__(self, connections: Connections | None = None, http=None, now=time.time, opened=None):
        super().__init__(connections, now)
        self.http = http or self._http
        # Whether the MCP server opens for the three headers, asked once at a probe. A minter
        # handed its own transport (a test, a dry run) asks nothing over the network unless
        # it is handed this too.
        self.opened = opened or (self._opened if http is None else (lambda _headers, _toolset: None))

    @staticmethod
    def _http(method: str, url: str, headers: dict, form: dict | None) -> tuple[int, dict]:
        try:
            resp = httpx.request(method, url, headers=headers, data=form, timeout=10.0)
        except httpx.HTTPError as exc:
            raise MintError(f"Wiz did not answer: {exc.__class__.__name__}") from exc
        try:
            data = resp.json() if resp.content else {}
        except ValueError:
            data = {}
        return resp.status_code, data if isinstance(data, dict) else {}

    @staticmethod
    def data_center(spec: dict | None) -> str:
        """The tenant's data center, or `BadCredential` in a sentence that repeats nothing a
        person typed: a secret pasted into the wrong field is then in no answer."""
        said = str((spec or {}).get("data_center") or "").strip().lower()
        if not _WIZ_DATA_CENTER.fullmatch(said):
            raise BadCredential("a Wiz data center is the short name under Tenant Info, such as us17 or eu1")
        return said

    @staticmethod
    def toolset(spec: dict | None) -> str:
        said = str((spec or {}).get("toolset") or WIZ_TOOLSETS[0]).strip().lower()
        if said not in WIZ_TOOLSETS:
            raise BadCredential(f"a Wiz toolset is {' or '.join(WIZ_TOOLSETS)}, not {said[:16]!r}")
        return said

    @staticmethod
    def never_open(tool: str) -> bool:
        """Is `tool` one no agent may call here? Read as the carrier reads a tool's name:
        whatever its case and the space around it."""
        name = tool.strip().casefold()
        return name in WIZ_NEVER_OPENED or any(word in name for word in WIZ_NEVER_OPENED_WORDS)

    def check_spec(self, spec: dict | None) -> None:
        self.data_center(spec)
        self.toolset(spec)

    def remade(self, old: dict | None, new: dict | None) -> bool:
        """Did a save change the data center? Then what is in hand names the old one."""
        return str((old or {}).get("data_center") or "") != str((new or {}).get("data_center") or "")

    def settled(self, integration_id: str, spec: dict | None) -> None:
        """Such a save is on the books. The pair stays kept: it is the tenant's, wherever it lives."""
        return

    def keep(self, integration_id: str, credential: dict) -> None:
        given = credential if isinstance(credential, dict) else {}
        for field_name in self.fields:
            value = given.get(field_name)
            # Each is sent in a header, so nothing in it may end one.
            if isinstance(value, str) and value.strip() and (
                    len(value.strip()) > WIZ_FIELD_MAX or not _KEPT_TOKEN.fullmatch(value.strip())):
                raise BadCredential(f"{field_name} must be the Wiz integration's own alone: one run of characters "
                                    f"with no space in it, at most {WIZ_FIELD_MAX} long")
        super().keep(integration_id, credential)

    def mint(self, agent, integration_id, spec, permissions, seconds):
        try:
            data_center = self.data_center(spec)
        except BadCredential as exc:
            raise NotConfigured(f"{integration_id} cannot be used: {exc}; an admin can save the connection again") from None
        kept = self._credential(integration_id).values
        return Minted(credential={"client_id": kept["client_id"], "client_secret": kept["client_secret"],
                                  "data_center": data_center},
                      expires_at=self.now() + max(1, int(seconds)), handle={}, note=WIZ_NOTE)

    def end(self, handle):
        return

    @staticmethod
    def _error(status: int, data: dict, secret: str) -> str:
        """Wiz's own words (`error`, `error_description`), never the secret."""
        parts = [str(data.get(k)) for k in ("error", "error_description") if data.get(k)]
        said = f"HTTP {status}" + (f" {': '.join(parts)}" if parts else "")
        return said.replace(secret, "[the secret]") if secret else said

    def probe(self, client_id: str, client_secret: str, data_center: str, toolset: str | None = None) -> dict:
        """Does Wiz take this client id and secret? One client credentials exchange at Wiz's
        token address with what the room was handed, before anything is kept; the token it
        answers with is read for being there and dropped. Then the MCP server is asked to
        open for the three headers: a refusal there is a setting an admin can turn on in
        Wiz without connecting again, so the connect goes on and the room is told in a
        sentence."""
        client_id, client_secret = client_id.strip(), client_secret.strip()
        if not client_id or not client_secret:
            raise BadCredential("Wiz is connected with client_id and client_secret")
        where, tools = self.data_center({"data_center": data_center}), self.toolset({"toolset": toolset})
        status, data = self.http("POST", WIZ_TOKEN_URL,
                                 {"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"},
                                 {"grant_type": "client_credentials", "audience": WIZ_AUDIENCE,
                                  "client_id": client_id, "client_secret": client_secret})
        if status != 200 or not data.get("access_token"):
            raise MintError(f"Wiz refused the client ID and secret: {self._error(status, data, client_secret)}")
        out: dict = {"ok": True, "subject": client_id, "data_center": where, "toolset": tools}
        sign_in = dict(zip(WIZ_SIGN_IN_HEADERS.values(), (client_id, client_secret, where), strict=True))
        answered = self.opened(sign_in, tools)
        if answered is not None:
            out["mcp"] = answered == 200
            if answered != 200:
                out["warnings"] = [WIZ_MCP_REFUSED]
        return out

    @staticmethod
    def _opened(sign_in: dict, toolset: str) -> int | None:
        """The status Wiz's MCP server answers an `initialize` with when it is signed in to
        with these headers. None when it did not answer at all: not being able to ask is
        not a fact about the tenant."""
        try:
            opened = httpx.post(f"{WIZ_MCP_URL}?toolset={toolset}", timeout=10.0,
                                headers={**sign_in, "Accept": "application/json, text/event-stream"},
                                json={"jsonrpc": "2.0", "id": 1, "method": "initialize",
                                      "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                                                 "clientInfo": {"name": "bab", "version": "0"}}})
        except httpx.HTTPError:
            return None
        return opened.status_code


KEPT_TOKEN_MAX = 4096
# A token is one run of visible characters: it is sent in a header, so nothing in it may end one.
_KEPT_TOKEN = re.compile(r"[\x21-\x7e]+")
KEPT_TOKEN_NOTE = ("the connection's one token, kept by the permission service and used by its own tools alone: "
                   "the vendor sees the connection, and the tools hold the agent to what it was granted")


class KeptTokenMinter(KeptCredential):
    """A vendor whose API takes one static token, made from what the catalogue says of it
    (`Vendor.api`): no code of the vendor's own. The room hands the token over once, in the
    body of the connect, and it is kept as every such credential is.

    The token is the whole connection at the vendor, whatever an agent was granted, so it
    never leaves this process (`tools_only`): a lease on such a connection is minted for
    bab's own tools and for no other caller, and the tools are what hold a call to the
    grant. A lease's credential is `{token, host}`.

    The host is the connection's own (`spec[<api.host>]`) and is held to the vendor's
    suffixes when the connection is saved (`check_spec`, for a host that is written), when
    the token is kept and on every mint. It is kept beside the token: a token is handed over for one host, so a
    connection whose host has changed since mints nothing until the token is handed over
    again (`remade` ends what is in hand). Nothing is made at the vendor, so there is
    nothing to end there: `end` is how the service marks such a lease over.

    A vendor whose API is at the same addresses for every room names its hosts whole and
    no key for a connection's host (`api.host` is ""): nothing of a connection's settings
    is a host, so none is read, checked or kept, a save never changes one, and a lease's
    credential is `{token}`. Where a call goes is then the catalogue's alone."""

    fields = ("token",)
    tools_only = True

    def __init__(self, vendor: Vendor, connections: Connections | None = None, now=time.time):
        if vendor.api is None:
            raise ValueError(f"{vendor.name} says nothing of its API in the catalogue (vendors.{vendor.name}.rest)")
        if vendor.api.leased:
            raise ValueError(f"{vendor.name} is leased by a minter of its own (vendors.{vendor.name}.rest.lease): "
                             "no token is kept for it")
        super().__init__(connections, now)
        self.name, self.label, self.api = vendor.name, vendor.label or vendor.name, vendor.api

    def host(self, spec: dict | None) -> str:
        """The connection's host, or `BadCredential` in a sentence that repeats nothing a
        person typed: a token pasted into the wrong field is then in no answer. "" for a
        vendor whose hosts are named whole: its connections have no host of their own."""
        if not self.api.host:
            return ""
        host = self.api.host_of((spec or {}).get(self.api.host))
        if host is None:
            names = list(self.api.hosts)
            ends = names[0] if len(names) == 1 else f"{', '.join(names[:-1])} or {names[-1]}"
            raise BadCredential(f"{self.api.host} must be the {self.label} host alone: one name before {ends}, in lower "
                                f"case, with no https://, no port and no path, e.g. acme{names[0]}")
        return host

    def check_spec(self, spec: dict | None) -> None:
        """A host that is written must be the vendor's. One that is not written at all is
        a connection saved before bab kept this vendor's token, or one a room has yet to
        finish: it is saved as it was, no token is kept for it (`keep` needs the host) and
        nothing is minted for it."""
        if self.api.host and (spec or {}).get(self.api.host) not in (None, ""):
            self.host(spec)

    def keep(self, integration_id: str, credential: dict, spec: dict | None = None) -> None:
        host = self.host(spec)
        token = credential.get("token") if isinstance(credential, dict) else None
        if isinstance(token, str) and token.strip() and (
                len(token.strip()) > KEPT_TOKEN_MAX or not _KEPT_TOKEN.fullmatch(token.strip())):
            raise BadCredential(f"token must be the {self.label} API token alone: one run of characters with no "
                                f"space in it, at most {KEPT_TOKEN_MAX} long")
        self._keep(integration_id, credential, self.fields, self.label, also={"host": host} if host else None)

    def remade(self, old: dict | None, new: dict | None) -> bool:
        """Did a save change the host? Then what is in hand was made for the old one."""
        return bool(self.api.host) and (old or {}).get(self.api.host) != (new or {}).get(self.api.host)

    def settled(self, integration_id: str, spec: dict | None) -> None:
        """Such a save is on the books. The token stays kept, for the host it was handed
        over for: `mint` is what refuses it for another."""
        return

    def mint(self, agent, integration_id, spec, permissions, seconds):
        try:
            host = self.host(spec)
        except BadCredential as exc:
            raise NotConfigured(f"{integration_id} cannot be used: {exc}; an admin can save the connection again") from None
        kept = self._credential(integration_id).values
        if (kept.get("host") or "") != host:
            raise NotConfigured(f"the host of {integration_id} has changed since its token was kept: an admin can "
                                "save the connection again with its token")
        return Minted(credential={"token": kept["token"], **({"host": host} if host else {})},
                      expires_at=self.now() + max(1, int(seconds)),
                      handle={"connection": integration_id}, note=KEPT_TOKEN_NOTE)

    def end(self, handle):
        return


def kept_token_minters(cat: Catalogue | None, connections: Connections | None = None, now=time.time) -> dict[str, Minter]:
    """A minter for each vendor whose API the catalogue describes and whose connection is
    one token a room hands over (`connect`), by the vendor's name. A vendor the catalogue
    says is leased by its own minter (`lease`) gets none here."""
    return {v.name: KeptTokenMinter(v, connections, now) for v in (cat.vendors if cat is not None else ())
            if v.api is not None and not v.api.leased}


def default_minters(cat: Catalogue | None = None) -> dict[str, Minter]:
    """Datadog and GitHub are always registered; whether each can mint is decided per call
    from its mounted Secret (`BAB_DATADOG_DIR` /etc/bab/datadog, `BAB_GITHUB_DIR`
    /etc/bab/github) or, failing that, the environment. AWS, Google Cloud and Azure mint with bab's
    own identity from the metadata server and need nothing mounted; `BAB_GCP_AGENT_ACCOUNT`
    names each agent's own service account for the Google Cloud chain, and a Google Workspace
    lease is a token for that account. Datadog keeps one key
    per agent when the secret store is named (`BAB_SERO_*`, see bab/service/keys.py), read
    back from `BAB_DATADOG_KEYS_DIR` /etc/bab/datadog-keys after a restart. An MCP server,
    Amplitude, Atlassian and Wiz are connected with a credential the room hands over: kept in the
    same store at a path of its own, read back from `BAB_CONNECTIONS_DIR` /etc/bab/connections; without a
    store such a connection is refused. An MCP server whose app issues its own tokens is
    signed in to with bab's own identity: the metadata server's, or the token mounted at
    `BAB_IDENTITY_TOKEN_FILE`. A vendor whose API `cat` describes (`vendors.<name>.rest`) is
    connected with one token kept in that store too (`KeptTokenMinter`), unless a minter
    above already has its name."""
    dd_keys = sero_keys_from_env(os.environ, os.environ.get(DD_KEYS_DIR_ENV, "").strip() or DD_DEFAULT_KEYS_DIR,
                                 web_identity_token)
    connections = connections_from_env(os.environ, web_identity_token)
    gcp = GcpMinter(agent_account=os.environ.get(GCP_AGENT_ACCOUNT_ENV, ""))
    coded = {"aws": AwsMinter(),
             "gcp": gcp,
             "gworkspace": WorkspaceMinter(gcp),
             "azure": AzureMinter(),
             "datadog": DatadogMinter.from_dir(os.environ.get(DD_DIR_ENV, "").strip() or DD_DEFAULT_DIR, keys=dd_keys),
             "github": GitHubMinter.from_dir(os.environ.get(GH_DIR_ENV, "").strip() or GH_DEFAULT_DIR),
             "mcp": McpMinter(connections),
             "amplitude": AmplitudeMinter(connections),
             "atlassian": AtlassianMinter(connections),
             "wiz": WizMinter(connections)}
    return {**kept_token_minters(cat, connections), **coded}
