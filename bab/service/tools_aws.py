"""aws: an agent's AWS, through its own lease on the account it names.

Each AWS account a room lends to agents is an integration. A tool that reaches AWS
takes the agent's lease on that account (`call.lease`): an hour's session on the
account's role, which the minter has narrowed with an IAM session policy to the
actions of the permissions the agent holds there, with a standing deny on reading
data. AWS decides each action, so one general tool serves every permission the
catalogue offers and any it adds later. Nothing here names a permission.

Four things are settled here, before AWS, because a sentence reads better than an
AccessDenied:

- reading data (an object's bytes, a secret's value, a table's rows) is not sent:
  the minter's own deny lists, `DATA_PLANE_DENY` and `READ_ONLY_DATA`;
- an action that returns a credential is not sent (the minter's `CREDENTIAL_READS` and
  `READ_ONLY_CREDENTIALS`);
- an action that is not a read is sent only when the lease holds a permission above
  the read tier, or an approved change covers it (below);
- a lease is used only when its permissions carry IAM actions, or one of them is a level,
  so every session a tool uses is one a session policy narrows;
- with areas held and not the account's full read access, a service outside them is not
  sent: the session's own Deny would refuse it (`area_scope`, the minter's one copy).

A change is a session of its own (`change`). An action that is not a read is looked up
among the scoped grants the agent holds on the account, read from the ledger for that
call: the write shapes AWS enforces (bab/aws_scopes.py) whose actions it is. The call then
runs on a lease that names that one shape, a fifteen-minute session whose policy is the
scopes in force and nothing else, so no read rides with it and the read session is as
short as it was. A call for a resource no scope names is refused here, in a sentence that
says what is approved; AWS holds the rest (the conditions). Every action that is not a
read and was sent leaves a `tool.wrote` event, with the grant it was made under.
"""

from __future__ import annotations

import fnmatch
import json
import re
import threading
import time
from dataclasses import dataclass
from typing import Any

from bab import aws_scopes, shapes
from bab.service.minters import (
    CREDENTIAL_READS,
    DATA_PLANE_DENY,
    READ_ONLY_CREDENTIALS,
    READ_ONLY_DATA,
    MintError,
    area_scope,
    session_policy,
)
from bab.service.tools import (
    Call,
    Failed,
    Invalid,
    Refused,
    Tool,
    Toolset,
    ToolsetError,
    expanded,
    shown,
)

NAME = "aws"
READ_SCOPE = "aws:read"
DEFAULT_REGION = "us-east-1"
CONNECT_TIMEOUT_SEC = 5
READ_TIMEOUT_SEC = 30
# A Lake query is waited on this long, then handed back by id.
QUERY_WAIT_SEC = 45
QUERY_POLL_SEC = 2
QUERY_ROW_CAP = 200
OPERATION_CAP = 400

_ACCOUNT_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,62}$")
_ACCOUNT_ID_RE = re.compile(r"^[0-9]{12}$")
_SERVICE_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,40}$")
_ACTION_RE = re.compile(r"^[A-Z][A-Za-z0-9]{2,80}$")
_REGION_RE = re.compile(r"^[a-z]{2}(-[a-z]+)+-[0-9]$")
_ASSUMED_RE = re.compile(r"^arn:aws[a-z-]*:sts::([0-9]{12}):assumed-role/([^/]+)/(.+)$")

# What a read is called. Checked as a prefix of the API operation name.
READ_VERBS = (
    "Describe", "List", "Get", "BatchGet", "BatchDescribe", "Lookup", "Search", "Check", "Estimate",
    "Preview", "View", "Validate", "Verify", "Count", "Discover", "Scan", "Query", "Head", "Filter",
    "Select", "Simulate",
)
# Reads AWS names like changes: starting or stopping a query, asking for a report,
# detecting drift. The catalogue's read permissions carry them.
READ_ACTIONS = (
    "cloudtrail:StartQuery", "cloudtrail:CancelQuery",
    "logs:StartQuery", "logs:StopQuery", "logs:StartLiveTail",
    "iam:GenerateCredentialReport", "iam:GenerateServiceLastAccessedDetails",
    "iam:GenerateOrganizationsAccessReport",
    "cloudformation:Detect*", "cloudformation:EstimateTemplateCost",
    "ce:StartSavingsPlansPurchaseRecommendationGeneration",
    "resource-explorer-2:Search", "support:RefreshTrustedAdvisorCheck",
)
_DENIED_CODES = ("AccessDenied", "AccessDeniedException", "UnauthorizedOperation", "UnauthorizedAccess",
                 "AuthorizationError", "AuthorizationErrorException", "NotAuthorized", "Client.UnauthorizedOperation",
                 "AccessDeniedFault", "UnauthorizedException", "ForbiddenException")
_EXPIRED_CODES = ("ExpiredToken", "ExpiredTokenException", "RequestExpired", "InvalidClientTokenId",
                  "UnrecognizedClientException")
ASK = "its owner can ask for it"
# The IAM service of an SDK service name, where it is neither that name nor the name the
# SDK signs its requests for (`iam_services` reads all three).
IAM_SERVICE = {"resourcegroupstaggingapi": "tag"}
# What AWS answers whatever a session's policies say, so no area closes it.
ALWAYS_ANSWERED = ("sts:GetCallerIdentity",)


class Expired(Failed):
    """AWS no longer takes the lease's session."""


def ready(cat=None) -> None:
    """Whether this toolset can run here: it calls AWS with botocore. The catalogue is not asked."""
    try:
        import botocore.session  # noqa: F401
    except ImportError as exc:
        raise ToolsetError("BAB_TOOLS names aws, and botocore is not installed: "
                           "install bab with the [aws] extra") from exc


# ---- what a call names ------------------------------------------------------------

def _service(arguments: dict[str, Any]) -> str:
    service = str(arguments.get("service") or "").strip()
    if not _SERVICE_RE.match(service):
        raise Invalid("service is the AWS service as the CLI spells it, e.g. ec2, iam, s3, cloudtrail, logs")
    return service


def _action(arguments: dict[str, Any], *, required: bool = True) -> str:
    action = str(arguments.get("action") or "").strip()
    if not action and not required:
        return ""
    if not _ACTION_RE.match(action):
        raise Invalid("action is the API operation name as AWS spells it, e.g. DescribeInstances")
    return action


def _region(arguments: dict[str, Any]) -> str:
    region = str(arguments.get("region") or DEFAULT_REGION).strip()
    if not _REGION_RE.match(region):
        raise Invalid("region must be an AWS region, e.g. us-east-1")
    return region


def _params(arguments: dict[str, Any]) -> dict[str, Any]:
    params = arguments.get("params")
    if params is None:
        return {}
    if not isinstance(params, dict):
        raise Invalid("params must be an object: the action's request parameters, as the AWS API names them")
    return params


def _matches(service: str, action: str, patterns: tuple[str, ...]) -> bool:
    name = f"{service}:{action}"
    return any(fnmatch.fnmatchcase(name, p) for p in patterns)


def is_read(service: str, action: str) -> bool:
    return action.startswith(READ_VERBS) or _matches(service, action, READ_ACTIONS)


def holds_more_than_reads(call: Call, permissions) -> bool:
    """Whether a permission among these changes something: the catalogue's tier of each
    says so. AWS decides which change; this only decides whether one is worth asking for."""
    tiers = (getattr(call.catalogue.action(name), "tier", "read") for name in permissions)
    return any(tier != "read" for tier in tiers)


def _actions(call: Call, permissions) -> list:
    """The catalogue's entries for these permissions and for what a level among them covers."""
    return [a for a in map(call.catalogue.action, expanded(call, permissions)) if a is not None]


def narrowed(call: Call, permissions) -> bool:
    """Whether a session for these permissions carries a session policy: at least one of
    them lists IAM actions in the catalogue, or is a level, whose session is AWS's own
    read-only policy and a Deny beside it."""
    try:
        return session_policy(_actions(call, permissions)) is not None
    except MintError:
        return False  # areas that cover nothing with IAM actions: no session is made for them


@dataclass(frozen=True)
class Areas:
    """What a session is held to when the levels an agent holds on an account are areas and
    not its full read access: `scope` is the minter's own list (`area_scope`), `held` the
    areas' labels, `offered` each area the catalogue has with the IAM services it covers,
    and `every` the label of the level that covers them all."""

    scope: tuple[str, ...]
    held: tuple[str, ...]
    offered: tuple[tuple[str, frozenset[str]], ...]
    every: str


def areas(call: Call, permissions) -> Areas | None:
    """The areas a session for these permissions is held to, or None when it is held to
    none: no level among them, or the level that covers every read."""
    cat = call.catalogue
    actions = _actions(call, permissions)
    try:
        scope = area_scope(actions)
    except MintError:
        return None
    if scope is None:
        return None
    levels = [a for a in cat.for_vendor(NAME) if a.level]
    offered = tuple((a.label or a.name, frozenset(
        iam.partition(":")[0] for name in a.covers for iam in (getattr(cat.action(name), "extra", {}).get("iam") or [])))
        for a in levels if a.level == "area")
    every = next((a.label or a.name for a in levels if a.level == "all"), "")
    mine = {a.name for a in actions}
    # In the catalogue's order, whatever order the lease names them in.
    return Areas(scope, tuple(a.label or a.name for a in levels if a.level == "area" and a.name in mine), offered, every)


def iam_services(service: str) -> set[str]:
    """The names IAM may know an SDK service by: its own, the one requests to it are signed
    for, and the few that are neither. A service the SDK does not know is `Invalid`."""
    from botocore.exceptions import UnknownServiceError

    try:
        with _session_lock:
            signing = _botocore().get_service_model(service).signing_name
    except UnknownServiceError as exc:
        raise Invalid(f"{service!r} is not an AWS service name (use the CLI spelling, e.g. ec2, iam, s3)") from exc
    return {name for name in (service, signing, IAM_SERVICE.get(service)) if name}


def outside_areas(service: str, action: str, account: str, limits: Areas) -> Refused | None:
    """Why a call falls outside the areas held on an account, or None when it does not. The
    sentence names the areas held, the area the service is in when the catalogue has one,
    and what an owner can ask for: that area, or the level that covers them all."""
    names = iam_services(service)
    if _matches(service, action, ALWAYS_ANSWERED):
        return None
    if any(fnmatch.fnmatchcase(f"{name}:{action}", pattern) for name in names for pattern in limits.scope):
        return None
    holds = ", ".join(limits.held)
    full = f"for {limits.every}" if limits.every else "for every area"
    home = next((label for label, services in limits.offered if names & services), None)
    if home is None:
        return Refused(f"{service} is in none of the areas you hold on {account} ({holds}); "
                       f"its owner can ask {full}")
    return Refused(f"{service} is in {home}, and on {account} you hold {holds}; "
                   f"its owner can ask for {home}, or {full}")


def never_sent(service: str, action: str) -> None:
    """What no session is asked, whatever is held: a read of data, and an action whose
    answer is a credential."""
    if _matches(service, action, (*DATA_PLANE_DENY, *READ_ONLY_DATA)):
        raise Refused(f"{service}:{action} reads data, not configuration; no permission in the room allows it")
    if _matches(service, action, (*CREDENTIAL_READS, *READ_ONLY_CREDENTIALS)):
        raise Refused(f"{service}:{action} hands back a credential; no permission in the room allows it")


def gate(service: str, action: str, account: str, changes: bool, limits: Areas | None = None) -> None:
    """Settle here what is not sent to AWS at all. `limits` is what `areas` answered for
    the lease: with areas held, a service outside them stops here."""
    never_sent(service, action)
    if not is_read(service, action) and not changes:
        raise Refused(f"{service}:{action} is not a read, and you hold only read permissions on {account}; "
                      f"{ASK}")
    refusal = outside_areas(service, action, account, limits) if limits is not None else None
    if refusal is not None:
        raise refusal


# ---- which account ----------------------------------------------------------------

def accounts(call: Call) -> list[dict]:
    """The AWS accounts the agent holds a grant on. An organization holds accounts and is
    not one, so it is never among them."""
    return [row for row in call.held(NAME) if row["kind"] != "org"]


def _listed(rows: list[dict]) -> str:
    return ", ".join(f"{r['id']} ({r['key']})" if r["key"] else r["id"] for r in rows)


def account_row(call: Call) -> dict:
    """The account a call is for: the one named, by the room's name for it or by its
    12-digit account id, or the one account the agent holds when it names none."""
    rows = call.held(NAME)
    held = [row for row in rows if row["kind"] != "org"]
    asked = str(call.arguments.get("account") or "").strip()
    if not asked:
        if len(held) == 1:
            return held[0]
        if not held:
            raise Refused(f"{call.agent} holds no AWS account; {ASK}")
        raise Refused(f"{call.agent} holds more than one AWS account, so name one as account: {_listed(held)}")
    if not _ACCOUNT_RE.match(asked):
        raise Invalid("account is the name the room knows the AWS account by, or its 12-digit account id")
    hit = next((row for row in rows if row["id"] == asked), None)
    if hit is None and _ACCOUNT_ID_RE.match(asked):
        same = [row for row in held if row["key"] == asked]
        if len(same) > 1:
            raise Refused(f"{call.agent} holds AWS account {asked} under more than one name, so name one: {_listed(same)}")
        hit = same[0] if same else None
    if hit is None:
        also = f". It holds: {_listed(held)}" if held else ""
        raise Refused(f"{call.agent} holds nothing on AWS account {asked}; {ASK}{also}")
    if hit["kind"] == "org":
        raise Refused(f"{asked} is an AWS organization, not an account; name one of its accounts")
    return hit


class Session:
    """One account for one call: the row, the lease on it and what that lease granted.
    A lease is taken only for permissions a session policy narrows, and used only when the
    permissions it was granted are narrowed too."""

    def __init__(self, call: Call):
        self.call = call
        self.row = account_row(call)
        self.account = self.row["id"]
        call.integration = self.account
        # A change AWS holds to its scope is a session of its own (`change`): it is no part of this one.
        held = [name for name in self.row["permissions"] if not is_change(call, name)]
        if self.row["permissions"] and not held:
            raise Refused(f"{call.agent} holds approved changes on {self.account} and nothing that reads there, so "
                          "nothing can be read; its owner can ask for read access. aws.whoami says what is approved")
        if held and not narrowed(call, held):
            raise self._not_narrowed(held)
        self.lease: dict = {}
        self.take()

    def _not_narrowed(self, permissions) -> Refused:
        permissions = shown(self.call.catalogue, permissions)
        return Refused(f"the permissions {self.call.agent} holds on {self.account} ({', '.join(permissions)}) list no "
                       "AWS actions, so no session policy would narrow the session and none is used; "
                       "an admin can give those permissions their actions in the catalogue")

    def take(self, fresh: bool = False) -> None:
        lease = self.call.lease(self.account, fresh=fresh)
        granted = list(lease.get("granted") or [])
        if not narrowed(self.call, granted):
            raise self._not_narrowed(granted)
        credential = lease.get("credential") or {}
        if not credential.get("aws_access_key_id") or not credential.get("aws_secret_access_key"):
            raise Failed(f"the lease on {self.account} carries no AWS session")
        self.lease = lease

    @property
    def granted(self) -> list[str]:
        return list(self.lease.get("granted") or [])

    @property
    def changes(self) -> bool:
        return holds_more_than_reads(self.call, self.granted)

    @property
    def areas(self) -> Areas | None:
        """The areas this lease is held to, or None when it is held to none (`areas`)."""
        return areas(self.call, self.granted)

    @property
    def shown(self) -> list[str]:
        """What the lease granted, as it is said to the agent: a level by its label."""
        return shown(self.call.catalogue, self.granted)

    def invoke(self, service: str, action: str, params: dict[str, Any], region: str, sent: dict | None = None) -> Any:
        """One AWS call on the lease's session. A session AWS says has ended is dropped and
        asked for once more. `sent` is the record of a change, given AWS's status."""
        self.call.operation = f"{service}:{action}"
        try:
            return _invoke(self.lease["credential"], self.account, self.shown, service, action, params, region,
                           self.areas, sent=sent)
        except Expired:
            self.take(fresh=True)
            return _invoke(self.lease["credential"], self.account, self.shown, service, action, params, region,
                           self.areas, sent=sent)


# ---- AWS (botocore) ---------------------------------------------------------------

_session_lock = threading.Lock()
_session: Any = None


def _botocore() -> Any:
    """One botocore session for the process: it holds the service models, which are slow
    to load and the same for every agent. It never holds a credential. Call it, and build
    anything from it, under `_session_lock`."""
    global _session
    if _session is None:
        import botocore.session

        _session = botocore.session.Session()
    return _session


def _client(credential: dict, service: str, region: str) -> Any:
    from botocore.config import Config
    from botocore.exceptions import BotoCoreError, UnknownServiceError

    try:
        with _session_lock:
            return _botocore().create_client(
                service, region_name=region,
                aws_access_key_id=credential["aws_access_key_id"],
                aws_secret_access_key=credential["aws_secret_access_key"],
                aws_session_token=credential.get("aws_session_token"),
                config=Config(connect_timeout=CONNECT_TIMEOUT_SEC, read_timeout=READ_TIMEOUT_SEC,
                              retries={"max_attempts": 2, "mode": "standard"}, user_agent_extra="bab-tools"),
            )
    except UnknownServiceError as exc:
        raise Invalid(f"{service!r} is not an AWS service name (use the CLI spelling, e.g. ec2, iam, s3)") from exc
    except BotoCoreError as exc:
        raise Failed(f"could not reach {service} in {region}: {exc}") from exc


def _describe_client_error(service: str, action: str, account: str, granted: list[str], exc: Any,
                           limits: Areas | None = None) -> Failed:
    """AWS's refusal as one sentence that says whose move it is. AWS words the reason: the
    session policy (the agent's permissions), the role's own policy (the account), or an
    explicit deny (data, a rule of the organization, or with areas held (`limits`) the
    session's own Deny of what is outside them). `granted` is what the lease granted as
    it is shown: a level by its label."""
    err = (getattr(exc, "response", None) or {}).get("Error", {}) or {}
    code, message = str(err.get("Code") or "error"), str(err.get("Message") or "")
    if code in _EXPIRED_CODES:
        return Expired(f"the hour's lease on {account} ended mid-call; try again")
    if code in _DENIED_CODES or code.endswith(("AccessDenied", "UnauthorizedOperation")):
        held = ", ".join(granted) or "nothing"
        what = f"AWS refused {service}:{action} on {account}"
        if "explicit deny in a session policy" in message and limits is not None:
            full = f"for {limits.every}" if limits.every else "for every area"
            return Failed(f"{what}: it is outside the areas you hold there ({', '.join(limits.held)}), or it reads "
                          f"data. Its owner can ask for the area it is in, or {full}; data stays closed", "denied")
        if "explicit deny" in message:
            return Failed(f"{what}: it is denied outright there (a read of data, or a rule of the AWS organization), "
                          "and no permission in the room changes that", "denied")
        if "no session policy allows" in message:
            return Failed(f"{what}: none of the permissions you hold there ({held}) covers it; "
                          "its owner can ask for the one that does", "denied")
        if "no identity-based policy allows" in message:
            return Failed(f"{what}: the role the room uses in that account does not allow it, whatever the room "
                          f"grants (you hold {held}). Someone who manages the AWS account has to add it to the role; "
                          "tell your owner", "denied")
        return Failed(f"{what}: either none of the permissions you hold there ({held}) covers it, or the role the "
                      "room uses in that account does not allow it; its owner can check what it holds", "denied")
    return Failed(f"{service}:{action} failed: {code} {message[:400]}".strip())


def _status(response: Any) -> int | None:
    """The HTTP status AWS answered with, from what the SDK keeps of an answer."""
    meta = response.get("ResponseMetadata") if isinstance(response, dict) else None
    status = meta.get("HTTPStatusCode") if isinstance(meta, dict) else None
    return status if isinstance(status, int) and not isinstance(status, bool) else None


def _invoke(credential: dict, account: str, granted: list[str], service: str, action: str,
            params: dict[str, Any], region: str, limits: Areas | None = None, *, sent: dict | None = None,
            approved: str | None = None) -> Any:
    """One call to AWS. `sent` is the record of a change (`Call.wrote`): it is marked
    `reached` once the request is on its way, and given the status AWS answered with
    (None when AWS did not answer). `approved` is what the scopes of a change's session
    open, for the sentence when AWS refuses it."""
    from botocore import xform_name
    from botocore.exceptions import BotoCoreError, ClientError, ParamValidationError

    client = _client(credential, service, region)
    if action not in client.meta.service_model.operation_names:
        raise Invalid(f"{service} has no action {action}; aws.operations lists the ones it has")
    if sent is not None:
        sent["reached"] = True
    try:
        out = getattr(client, xform_name(action))(**params)
    except ClientError as exc:
        if sent is not None:
            sent["status"] = _status(getattr(exc, "response", None))
        if approved is not None:
            raise _describe_change_refusal(service, action, account, exc, approved) from exc
        raise _describe_client_error(service, action, account, granted, exc, limits) from exc
    except ParamValidationError as exc:
        if sent is not None:
            sent["reached"] = False  # the SDK refused the parameters: nothing reached AWS
        raise Invalid(f"{service}:{action} does not take those params: {str(exc)[:600]}") from exc
    except (BotoCoreError, TypeError) as exc:
        raise Failed(f"{service}:{action} failed: {str(exc)[:400]}") from exc
    if sent is not None:
        sent["status"] = _status(out) or 200
    if isinstance(out, dict):
        out.pop("ResponseMetadata", None)
    return out


def _describe_change_refusal(service: str, action: str, account: str, exc: Any, approved: str) -> Failed:
    """AWS's refusal of a change as one sentence that says whose move it is: the session's
    policy (what was approved), the role's own policy (the account does not take changes
    yet), or an explicit deny (the account's own rule, or the organization's)."""
    err = (getattr(exc, "response", None) or {}).get("Error", {}) or {}
    code, message = str(err.get("Code") or "error"), str(err.get("Message") or "")
    if code in _EXPIRED_CODES:
        return Expired(f"the session for this change on {account} ended mid-call; try again")
    if code in _DENIED_CODES or code.endswith(("AccessDenied", "UnauthorizedOperation")):
        what = f"AWS refused {service}:{action} on {account}"
        if "no identity-based policy allows" in message:
            return Failed(f"{what}: the change is approved, and the role the room uses in that account does not "
                          "carry it. Someone who manages the AWS account has to attach the policy for changes to the "
                          "role; tell your owner", "denied")
        if "explicit deny" in message and "session policy" not in message:
            return Failed(f"{what}: it is denied outright there (a rule of the account's own policy for changes, or "
                          "of the AWS organization), and no approval in the room changes that", "denied")
        return Failed(f"{what}: it is outside what was approved there. This agent may {approved} only; its owner "
                      "can ask for more", "denied")
    return Failed(f"{service}:{action} failed: {code} {message[:400]}".strip())


def _plain(value: Any) -> Any:
    if hasattr(value, "isoformat"):
        return value.isoformat()
    if isinstance(value, (bytes, bytearray)):
        return f"<{len(value)} bytes>"
    return f"<{type(value).__name__}>"


def jsonable(value: Any) -> dict[str, Any]:
    """AWS answers carry datetimes, bytes and streams; an agent reads JSON. Always an object."""
    plain = json.loads(json.dumps(value, default=_plain))
    return plain if isinstance(plain, dict) else {"result": plain}


# ---- the tools --------------------------------------------------------------------

def _named(tool: str, run):
    """A tool whose AWS trouble is said under its own name, the way an agent calls it."""
    def named(call: Call) -> Any:
        try:
            return run(call)
        except Failed as exc:
            raise Failed(f"{NAME}.{tool}: {exc}", exc.outcome) from exc
    return named


def whoami(call: Call) -> dict[str, Any]:
    """What the agent holds: every account, from the ledger, or one account with the role
    and session its calls show up as, from the lease. No AWS call."""
    if not str(call.arguments.get("account") or "").strip():
        held = accounts(call)
        return {"accounts": [{"account": row["id"], "name": row["name"], "account_id": row["key"] or None,
                              "permissions": shown(call.catalogue, row["permissions"]),
                              **({"waiting_for_approval": shown(call.catalogue, row["waiting"])} if row["waiting"] else {}),
                              "can_change_things": holds_more_than_reads(call, row["permissions"]),
                              **approved_changes(call, row.get("scopes") or {})}
                             for row in held],
                **({} if held else {"note": f"{call.agent} holds no AWS account; {ASK}"})}
    row = account_row(call)
    live = call.scopes(row["id"])
    if row["permissions"] and all(is_change(call, name) for name in row["permissions"]):
        # Approved changes and nothing that reads: there is no session to say more about.
        call.integration = row["id"]
        return {"account": row["id"], "name": row["name"], "account_id": row["key"] or None, "permissions": [],
                "can_change_things": bool(approved_changes(call, live)), **approved_changes(call, live)}
    session = Session(call)
    out: dict[str, Any] = {"account": session.account, "name": session.row["name"], "permissions": session.shown}
    hit = _ASSUMED_RE.match(str(session.lease["credential"].get("assumed_role_arn") or ""))
    if hit:
        out |= {"account_id": hit.group(1), "role": hit.group(2), "session": hit.group(3)}
    elif session.row["key"]:
        out["account_id"] = session.row["key"]
    out["expires_at"] = session.lease.get("expires_at")
    out["can_change_things"] = session.changes or bool(approved_changes(call, live))
    return out | approved_changes(call, live)


# ---- a change: a session of its own ---------------------------------------------------

def is_change(call: Call, name: str) -> bool:
    """Whether a permission is a write shape AWS holds to its scope: one that is leased by
    itself, for a change, and is no part of the session reads run on."""
    shape = getattr(call.catalogue.action(name), "shape", None)
    return shape is not None and shape.family == aws_scopes.NAME


def changes_held(call: Call, live: dict[str, list[dict]]) -> list[tuple[Any, list[dict]]]:
    """The AWS changes in force among an account's scoped grants (`Call.scopes`): each
    shape with its grants, `{grant, scope, expires_at}`, in the catalogue's order."""
    return [(a, live[a.name]) for a in call.catalogue.shapes_for(NAME) if is_change(call, a.name) and live.get(a.name)]


def approved_changes(call: Call, live: dict[str, list[dict]]) -> dict[str, list[dict]]:
    """What an agent is told of the changes approved for it on an account: each one's line
    and when it ends. Nothing when there is none."""
    lines = [{"change": shapes.said(a.shape, row["scope"]), "ends": row.get("expires_at") or shapes.NO_END}
             for a, rows in changes_held(call, live) for row in rows]
    return {"approved_changes": lines} if lines else {}


def _open(shape: Any, rows: list[dict]) -> str:
    """What one shape's scopes open, as the end of a sentence: "change DNS records in ...",
    "make a custom change in ...". A custom change's line is a name, not a verb."""
    said = shapes.may(shape.shape, [row["scope"] for row in rows])
    return f"make a {said}" if shape.shape.bind.get("custom") else said


def _may(held: list[tuple[Any, list[dict]]]) -> str:
    """What changes open, as the end of a sentence."""
    return ", or ".join(_open(a, rows) for a, rows in held)


def change(call: Call, row: dict, service: str, action: str, params: dict[str, Any], region: str) -> dict | None:
    """One action that is not a read, on the session of the approved change it is, or None
    when no approved change is for that action and the call is the read session's to settle.

    The scoped grants are read from the ledger now, whatever lease is in hand. Of the
    shapes in force on the account, the ones whose actions the call is are candidates;
    one whose every scope names another resource than the call does is refused here, in
    a sentence that says what is approved. The call then runs on a lease that names that
    one shape: a session whose policy is its scopes in force. A lease made from other
    grants than the ledger has now is not used: it is asked for again."""
    account = row["id"]
    family = aws_scopes.FAMILY
    live = call.scopes(account)
    held = changes_held(call, live)
    names = {f"{name}:{action}" for name in iam_services(service)}
    for_it = [(a, rows) for a, rows in held if any(family.covers(a.shape, r["scope"], names) for r in rows)]
    if not for_it:
        others = [name for name in row["permissions"] if not is_change(call, name)]
        if held and not holds_more_than_reads(call, others):
            raise Refused(f"{service}:{action} is not a change that was approved on {account}: this agent may "
                          f"{_may(held)} only; its owner can ask for more")
        if not others:
            raise Refused(f"{call.agent} holds no change that is in force on {account}, so {service}:{action} is not "
                          f"sent; {ASK}")
        return None
    fitting = [(a, rows, [r for r in rows if family.covers(a.shape, r["scope"], names) and family.fits(a.shape, r["scope"], params)])
               for a, rows in for_it]
    fitting = [(a, rows, fits) for a, rows, fits in fitting if fits]
    if not fitting:
        raise Refused(f"{service}:{action} is outside what was approved on {account}: this agent may {_may(for_it)} "
                      "only; its owner can ask for more")
    refusal: Failed | None = None
    for a, rows, fits in fitting:
        ids = sorted(r["grant"] for r in rows)
        approved = _open(a, rows)
        try:
            return jsonable(_change(call, account, a, ids, fits[0]["grant"], approved, service, action, params, region))
        except Failed as exc:
            if exc.outcome != "denied":
                raise
            refusal = exc  # AWS refused it under this change: another approved change may be the one it is for
    raise refusal


def _change_lease(call: Call, account: str, name: str, ids: list[int], task: str, fresh: bool = False) -> dict:
    lease = call.lease(account, fresh=fresh, permissions=[name], task=task)
    if sorted((lease.get("scopes") or {}).get(name) or []) != ids and not fresh:
        # Made from other grants than are in force now (one was approved, revoked or ran
        # out since): it is dropped and asked for again, so the session says what the ledger does.
        lease = call.lease(account, fresh=True, permissions=[name], task=task)
    credential = lease.get("credential") or {}
    if not credential.get("aws_access_key_id") or not credential.get("aws_secret_access_key"):
        raise Failed(f"the lease on {account} carries no AWS session")
    return lease


def _change(call: Call, account: str, shape: Any, ids: list[int], grant: int, approved: str, service: str,
            action: str, params: dict[str, Any], region: str) -> Any:
    """Send one change on the session of one shape, and put it on record: the shape, the
    action, the status AWS answered with, the grant the call could be for and, when the
    session was made from more than one, all of them."""
    operation = f"{service}:{action}"

    def send(lease: dict) -> Any:
        sent = {"integration": account, "permission": shape.name, "method": operation, "glob": None, "status": None,
                "grant": grant, **({"grants": ids} if len(ids) > 1 else {})}
        try:
            return _invoke(lease["credential"], account, [shape.label or shape.name], service, action, params, region,
                           sent=sent, approved=approved)
        finally:
            if sent.pop("reached", False):
                call.wrote.append(sent)

    try:
        return send(_change_lease(call, account, shape.name, ids, operation))
    except Expired:
        return send(_change_lease(call, account, shape.name, ids, operation, fresh=True))


def call_action(call: Call) -> dict[str, Any]:
    arguments = call.arguments
    service, action, region, params = _service(arguments), _action(arguments), _region(arguments), _params(arguments)
    call.operation = f"{service}:{action}"
    wrote: dict | None = None
    if not is_read(service, action):
        row = account_row(call)
        call.integration = row["id"]
        never_sent(service, action)
        done = change(call, row, service, action, params, region)
        if done is not None:
            return done
        # A change that is granted whole rides the read session, as it always has. It is on record too.
        wrote = {"integration": row["id"], "permission": None, "method": f"{service}:{action}", "glob": None, "status": None}
    session = Session(call)
    gate(service, action, session.account, session.changes, session.areas)
    if wrote is None:
        return jsonable(session.invoke(service, action, params, region))
    wrote["permission"] = next((a.name for a in _actions(call, session.granted) if a.tier != "read" and any(
        fnmatch.fnmatchcase(f"{name}:{action}".lower(), str(pattern).lower())
        for name in iam_services(service) for pattern in a.extra.get("iam") or [])), None)
    try:
        return jsonable(session.invoke(service, action, params, region, sent=wrote))
    finally:
        if wrote.pop("reached", False):
            call.wrote.append(wrote)


def _shape(shape: Any, depth: int = 0) -> Any:
    """An input shape, three levels deep: enough to write the params without the docs."""
    kind = shape.type_name
    if kind == "structure":
        if depth >= 3:
            return "object"
        required = set(getattr(shape, "required_members", []) or [])
        return {name + ("" if name in required else "?"): _shape(member, depth + 1)
                for name, member in shape.members.items()}
    if kind == "list":
        return [_shape(shape.member, depth + 1)]
    if kind == "map":
        return {"<key>": _shape(shape.value, depth + 1)}
    enum = getattr(shape, "enum", None)
    return "|".join(enum[:12]) if enum else kind


def operations(call: Call) -> dict[str, Any]:
    """A service's actions, or one action's params, from the SDK's own model: no AWS call, no lease."""
    from botocore.exceptions import UnknownServiceError

    arguments = call.arguments
    service, action = _service(arguments), _action(arguments, required=False)
    call.operation = f"{service}:{action}" if action else service
    try:
        with _session_lock:
            model = _botocore().get_service_model(service)
    except UnknownServiceError as exc:
        raise Invalid(f"{service!r} is not an AWS service name (use the CLI spelling, e.g. ec2, iam, s3)") from exc
    names = sorted(model.operation_names)
    if not action:
        prefix = str(arguments.get("prefix") or "").strip()
        hits = [n for n in names if n.startswith(prefix)] if prefix else names
        return {"service": service, "actions": hits[:OPERATION_CAP], "truncated": len(hits) > OPERATION_CAP}
    if action not in names:
        near = [n for n in names if action.lower() in n.lower()][:20]
        raise Invalid(f"{service} has no action {action}" + (f"; close: {', '.join(near)}" if near else ""))
    op = model.operation_model(action)
    return {"service": service, "action": action, "read": is_read(service, action),
            "params": _shape(op.input_shape) if op.input_shape is not None else {},
            "note": "a name ending in ? is optional"}


def lake_query(call: Call) -> dict[str, Any]:
    """One CloudTrail Lake query, start to rows: StartQuery, wait, GetQueryResults."""
    arguments = call.arguments
    sql = str(arguments.get("sql") or "").strip()
    if not sql:
        raise Invalid("sql is required: a SELECT whose FROM names the event data store's id")
    if not re.match(r"(?is)^\s*select\b", sql) or ";" in sql.rstrip(";"):
        raise Invalid("sql must be one SELECT statement")
    region = _region(arguments)
    call.operation = "cloudtrail:StartQuery"
    session = Session(call)
    gate("cloudtrail", "StartQuery", session.account, session.changes, session.areas)
    started = session.invoke("cloudtrail", "StartQuery", {"QueryStatement": sql.rstrip(";")}, region)
    query_id = str(started.get("QueryId") or "")
    deadline = time.monotonic() + QUERY_WAIT_SEC
    status = "QUEUED"
    described: dict[str, Any] = {}
    while True:
        described = session.invoke("cloudtrail", "DescribeQuery", {"QueryId": query_id}, region)
        status = str(described.get("QueryStatus") or "")
        if status not in ("QUEUED", "RUNNING") or time.monotonic() >= deadline:
            break
        time.sleep(QUERY_POLL_SEC)
    if status in ("QUEUED", "RUNNING"):
        return {"query_id": query_id, "status": status, "region": region,
                "note": "still running; read it later with aws.call cloudtrail GetQueryResults "
                        f"{{\"QueryId\": \"{query_id}\"}} in the same region"}
    if status != "FINISHED":
        raise Failed(f"the query ended {status}: {str(described.get('ErrorMessage') or 'no reason given')[:400]}")
    try:
        limit = max(1, min(int(arguments.get("limit") or QUERY_ROW_CAP), QUERY_ROW_CAP))
    except (TypeError, ValueError):
        limit = QUERY_ROW_CAP
    got = session.invoke("cloudtrail", "GetQueryResults", {"QueryId": query_id, "MaxQueryResults": limit}, region)
    call.operation = "cloudtrail:StartQuery"
    rows = [{k: v for cell in row if isinstance(cell, dict) for k, v in cell.items()}
            for row in (got.get("QueryResultRows") or [])][:limit]
    stats = described.get("QueryStatistics") or {}
    return jsonable({"query_id": query_id, "status": status, "rows": rows, "returned": len(rows),
                     "matched": stats.get("EventsMatched"), "scanned": stats.get("EventsScanned"),
                     "more": bool(got.get("NextToken")),
                     **({"note": "more rows matched than were returned; add a LIMIT, narrow the WHERE, or page "
                                 "with aws.call cloudtrail GetQueryResults and its NextToken"}
                        if got.get("NextToken") else {})})


_ACCOUNT = {"type": "string", "description": "The AWS account: the name the room knows it by, or its 12-digit account "
                                             "id. Optional when you hold one account; aws.whoami lists them."}
_REGION = {"type": "string", "description": f"AWS region (default {DEFAULT_REGION})."}
_SERVICE = {"type": "string", "description": "CLI spelling: ec2, iam, s3, cloudtrail, logs, ce."}

# Any AWS permission opens every tool: AWS narrows each call's session to the permissions the
# agent holds. `call` can do as much as the strongest of those, so it says so; the others read.
TOOLSET = Toolset(
    name=NAME, vendor="aws", scope=READ_SCOPE,
    description="AWS through the room's permissions: any API action the calling agent's permissions on the named "
                "account cover, each call on an hour's session minted for that agent and narrowed to those "
                "permissions. Data is never read.",
    tools=(
        Tool(name="whoami",
             description="What you hold on AWS. With an account: its id, the role and session your calls show up as, "
                         "the permissions the room has granted you there and the changes approved for you. With "
                         "none: every account you hold, with its id, name, permissions and approved changes. No AWS "
                         "call is made.",
             input_schema={"type": "object", "properties": {"account": _ACCOUNT}},
             run=_named("whoami", whoami)),
        Tool(name="call",
             description="Run one AWS API action on an account and return its answer as JSON. Any service, any action "
                         "your permissions on that account cover: Describe*, List*, Get* and the like for a read "
                         "permission, and a change only when one was approved for you there (aws.whoami lists "
                         "them): it runs on a short session of its own, held to what was approved. Data is never read "
                         "(object contents, secret values, table rows). Page with the token the action returns "
                         "(NextToken, Marker).",
             input_schema={"type": "object", "properties": {
                 "account": _ACCOUNT,
                 "service": _SERVICE,
                 "action": {"type": "string", "description": "API spelling: DescribeInstances, ListBuckets, LookupEvents."},
                 "params": {"type": "object", "description": "The action's request parameters, as the AWS API names them."},
                 "region": _REGION,
             }, "required": ["service", "action"]},
             risk="irreversible", run=_named("call", call_action)),
        Tool(name="operations",
             description="Look up how to call AWS without calling it: a service's actions (optionally only those "
                         "starting with a prefix), or one action's request parameters. Use it before aws.call when "
                         "unsure of a name or a parameter.",
             input_schema={"type": "object", "properties": {
                 "service": _SERVICE,
                 "action": {"type": "string", "description": "One action, for its request parameters."},
                 "prefix": {"type": "string", "description": "Without action: only actions starting with this, e.g. Describe."},
             }, "required": ["service"]},
             run=operations),
        Tool(name="cloudtrail_lake_query",
             description="Run one CloudTrail Lake SQL query on an account and return its rows: starts the query, "
                         "waits for it, reads the result. The FROM names the event data store's id (aws.call "
                         "cloudtrail ListEventDataStores finds it); use the region the store is in.",
             input_schema={"type": "object", "properties": {
                 "account": _ACCOUNT,
                 "sql": {"type": "string", "description": "One SELECT, e.g. SELECT eventName, count(*) FROM <event data store id> WHERE eventTime > '2026-01-01 00:00:00' GROUP BY eventName."},
                 "region": _REGION,
                 "limit": {"type": "integer", "description": f"Most rows to return (default and at most {QUERY_ROW_CAP})."},
             }, "required": ["sql"]},
             run=_named("cloudtrail_lake_query", lake_query)),
    ),
)
