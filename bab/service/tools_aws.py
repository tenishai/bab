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
  the minter's own deny list, `DATA_PLANE_DENY`;
- an action that returns a credential is not sent;
- an action that is not a read is sent only when the lease holds a permission above
  the read tier;
- a lease is used only when its permissions carry IAM actions, so every session a
  tool uses is one a session policy narrows.
"""

from __future__ import annotations

import fnmatch
import json
import re
import threading
import time
from typing import Any

from bab.service.minters import DATA_PLANE_DENY, session_policy
from bab.service.tools import Call, Failed, Invalid, Refused, Tool, Toolset, ToolsetError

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

# Actions whose answer is a credential. A lease is the only credential an agent's call runs on.
CREDENTIAL_READS = (
    "sts:Assume*", "sts:Get*Token", "ecr:GetAuthorizationToken", "ecr-public:GetAuthorizationToken",
    "codeartifact:GetAuthorizationToken", "redshift:GetClusterCredentials*",
    "redshift-serverless:GetCredentials", "sso:GetRoleCredentials",
    "cognito-identity:GetCredentialsForIdentity", "cognito-identity:GetOpenIdToken*",
    "iam:CreateAccessKey", "iam:CreateLoginProfile", "iam:CreateServiceSpecificCredential",
    "lightsail:DownloadDefaultKeyPair", "lightsail:GetInstanceAccessDetails",
)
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


def narrowed(call: Call, permissions) -> bool:
    """Whether a session for these permissions carries a session policy: at least one of
    them lists IAM actions in the catalogue."""
    actions = [a for a in map(call.catalogue.action, permissions) if a is not None]
    return session_policy(actions) is not None


def gate(service: str, action: str, account: str, changes: bool) -> None:
    """Settle here what is not sent to AWS at all."""
    if _matches(service, action, DATA_PLANE_DENY):
        raise Refused(f"{service}:{action} reads data, not configuration; no permission in the room allows it")
    if _matches(service, action, CREDENTIAL_READS):
        raise Refused(f"{service}:{action} hands back a credential; no permission in the room allows it")
    if not is_read(service, action) and not changes:
        raise Refused(f"{service}:{action} is not a read, and you hold only read permissions on {account}; "
                      f"{ASK}")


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
        if self.row["permissions"] and not narrowed(call, self.row["permissions"]):
            raise self._not_narrowed(self.row["permissions"])
        self.lease: dict = {}
        self.take()

    def _not_narrowed(self, permissions) -> Refused:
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

    def invoke(self, service: str, action: str, params: dict[str, Any], region: str) -> Any:
        """One AWS call on the lease's session. A session AWS says has ended is dropped and
        asked for once more."""
        self.call.operation = f"{service}:{action}"
        try:
            return _invoke(self.lease["credential"], self.account, self.granted, service, action, params, region)
        except Expired:
            self.take(fresh=True)
            return _invoke(self.lease["credential"], self.account, self.granted, service, action, params, region)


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


def _describe_client_error(service: str, action: str, account: str, granted: list[str], exc: Any) -> Failed:
    """AWS's refusal as one sentence that says whose move it is. AWS words the reason: the
    session policy (the agent's permissions), the role's own policy (the account), or an
    explicit deny (data, or a rule of the organization)."""
    err = (getattr(exc, "response", None) or {}).get("Error", {}) or {}
    code, message = str(err.get("Code") or "error"), str(err.get("Message") or "")
    if code in _EXPIRED_CODES:
        return Expired(f"the hour's lease on {account} ended mid-call; try again")
    if code in _DENIED_CODES or code.endswith(("AccessDenied", "UnauthorizedOperation")):
        held = ", ".join(granted) or "nothing"
        what = f"AWS refused {service}:{action} on {account}"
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


def _invoke(credential: dict, account: str, granted: list[str], service: str, action: str,
            params: dict[str, Any], region: str) -> Any:
    from botocore import xform_name
    from botocore.exceptions import BotoCoreError, ClientError, ParamValidationError

    client = _client(credential, service, region)
    if action not in client.meta.service_model.operation_names:
        raise Invalid(f"{service} has no action {action}; aws.operations lists the ones it has")
    try:
        out = getattr(client, xform_name(action))(**params)
    except ClientError as exc:
        raise _describe_client_error(service, action, account, granted, exc) from exc
    except ParamValidationError as exc:
        raise Invalid(f"{service}:{action} does not take those params: {str(exc)[:600]}") from exc
    except (BotoCoreError, TypeError) as exc:
        raise Failed(f"{service}:{action} failed: {str(exc)[:400]}") from exc
    if isinstance(out, dict):
        out.pop("ResponseMetadata", None)
    return out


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
                              "permissions": row["permissions"],
                              **({"waiting_for_approval": row["waiting"]} if row["waiting"] else {}),
                              "can_change_things": holds_more_than_reads(call, row["permissions"])}
                             for row in held],
                **({} if held else {"note": f"{call.agent} holds no AWS account; {ASK}"})}
    session = Session(call)
    out: dict[str, Any] = {"account": session.account, "name": session.row["name"], "permissions": session.granted}
    hit = _ASSUMED_RE.match(str(session.lease["credential"].get("assumed_role_arn") or ""))
    if hit:
        out |= {"account_id": hit.group(1), "role": hit.group(2), "session": hit.group(3)}
    elif session.row["key"]:
        out["account_id"] = session.row["key"]
    out["expires_at"] = session.lease.get("expires_at")
    out["can_change_things"] = session.changes
    return out


def call_action(call: Call) -> dict[str, Any]:
    arguments = call.arguments
    service, action, region, params = _service(arguments), _action(arguments), _region(arguments), _params(arguments)
    call.operation = f"{service}:{action}"
    session = Session(call)
    gate(service, action, session.account, session.changes)
    return jsonable(session.invoke(service, action, params, region))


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
    gate("cloudtrail", "StartQuery", session.account, session.changes)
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
                         "and the permissions the room has granted you there. With none: every account you hold, "
                         "with its id, name and permissions. No AWS call is made.",
             input_schema={"type": "object", "properties": {"account": _ACCOUNT}},
             run=_named("whoami", whoami)),
        Tool(name="call",
             description="Run one AWS API action on an account and return its answer as JSON. Any service, any action "
                         "your permissions on that account cover: Describe*, List*, Get* and the like for a read "
                         "permission, and a change only when you hold a permission for it. Data is never read "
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
