"""bab's own tools: the MCP wire they are served on, and AWS on it.

A room with two AWS accounts, a real `AwsMinter` over a stand-in for STS, and a stand-in
for every botocore client. The tests read what reached AWS (service, region, action,
params, whose keys), what the agent was answered, and what the ledger wrote.
"""

import dataclasses
import datetime
import json
import threading

import pytest
from botocore.exceptions import ClientError
from fastapi.testclient import TestClient
from sqlalchemy import select

from bab import catalogue
from bab.catalogue import Action
from bab.service import tools, tools_aws
from bab.service.app import Settings, create_app
from bab.service.identity import ConsoleAuth, StaticVerifier
from bab.service.ledger import Base, Event, Ledger
from bab.service.minters import AwsMinter
from bab.service.tools import Tool, Toolset
from bab.service.tools_aws import TOOLSET
from bab.store import Tuple
from tests.conftest import FakeStore

T0 = datetime.datetime(2026, 10, 27, 12, 0, tzinfo=datetime.UTC)
ADMIN = {"X-Bab-Console-Token": "console-secret", "X-Bab-Actor": "kyle@example.com"}
OWNER = {"X-Bab-Console-Token": "console-secret", "X-Bab-Actor": "owner@example.com"}
LEDGER = {"Authorization": "Bearer ledger-token"}
WATSON = {"Authorization": "Bearer watson-token"}
PROD, DEV = "111111111111", "222222222222"


class CountingStore(FakeStore):
    def __init__(self, tuples=()):
        super().__init__(tuples)
        self.checks = 0

    def check(self, user, relation, object, context=None):
        self.checks += 1
        return super().check(user, relation, object, context)


class FakeSts:
    """STS as the AwsMinter's `assume`: a new session each time, and a record of the
    session policy each was asked with."""

    def __init__(self, clock):
        self.clock = clock
        self.assumed: list[dict] = []

    def assume(self, role_arn, token, name, seconds, policy, policy_arns=None):
        n = len(self.assumed) + 1
        self.assumed.append({"role": role_arn, "name": name, "policy": policy, "managed": policy_arns})
        account, role = role_arn.split(":")[4], role_arn.rsplit("/", 1)[1]
        return {"Credentials": {"AccessKeyId": f"ASIAKEY{n}", "SecretAccessKey": f"secret-key-{n}",
                                "SessionToken": f"session-token-{n}",
                                "Expiration": self.clock["now"].timestamp() + seconds},
                "AssumedRoleUser": {"Arn": f"arn:aws:sts::{account}:assumed-role/{role}/{name}"}}


class FakeAws:
    """Stands in for every botocore client: records each call, answers from a script keyed
    by `service:Action` (a list is answered one item a call)."""

    def __init__(self):
        self.calls: list[tuple[str, str, str, dict, str]] = []
        self.answers: dict = {}

    def client(self, credential, service, region):
        from botocore import xform_name

        with tools_aws._session_lock:
            real = tools_aws._botocore().get_service_model(service)
        fake = self

        class Client:
            class meta:  # botocore's own spelling
                service_model = real

            def __getattr__(self, method):
                def run(**params):
                    action = next(n for n in real.operation_names if xform_name(n) == method)
                    fake.calls.append((service, region, action, params, credential["aws_access_key_id"]))
                    answer = fake.answers.get(f"{service}:{action}", {})
                    if isinstance(answer, list):
                        answer = answer.pop(0) if len(answer) > 1 else answer[0]
                    if isinstance(answer, Exception):
                        raise answer
                    return dict(answer, ResponseMetadata={"RequestId": "r"})
                return run

        return Client()


@dataclasses.dataclass
class Room:
    c: TestClient
    app: object
    store: CountingStore
    sts: FakeSts
    aws: FakeAws
    ledger: Ledger
    clock: dict

    def rpc(self, method, params=None, *, toolset="aws", headers=LEDGER, request_id=1):
        body = {"jsonrpc": "2.0", "id": request_id, "method": method, **({} if params is None else {"params": params})}
        return self.c.post(f"/tools/{toolset}", json=body, headers=headers)

    def call(self, tool, arguments=None, **kwargs):
        """One `tools/call`: whether it is an error, and what it said (JSON read when it is JSON)."""
        r = self.rpc("tools/call", {"name": tool, "arguments": arguments or {}}, **kwargs)
        assert r.status_code == 200, r.text
        result = r.json()["result"]
        text = result["content"][0]["text"]
        return result["isError"], text if result["isError"] else json.loads(text)

    def connect(self, name, account_id, ceiling, write=None):
        """`write="choice"` is an account whose whole write permissions are asked for as any
        permission is. AWS asks for write through an assistant unless the connection says so."""
        spec = {"role_arn": f"arn:aws:iam::{account_id}:role/RoomAccess", "account_id": account_id, "name": name.title(),
                **({"write": write} if write else {})}
        r = self.c.put(f"/integrations/{name}", json={"vendor": "aws", "spec": spec, "ceiling": ceiling}, headers=ADMIN)
        assert r.status_code == 200, r.text

    def grant(self, agent, integration, permissions):
        rid = self.c.post("/requests", json={"agent": agent, "integration": integration, "permissions": permissions},
                          headers=OWNER).json()["id"]
        out = self.c.post("/requests/decide", json={"ids": [rid], "verdict": "approve"}, headers=ADMIN).json()["results"][0]
        assert out["status"] == "approved" and set(out["outcome"].values()) == {"granted"}, out

    def events(self, kind):
        return [e["detail"] for e in self.c.get(f"/events?kind={kind}", headers=ADMIN).json()["events"]]

    def written_down(self) -> str:
        """Every ledger row and every listing a person can read, as one string."""
        with self.ledger.session() as s:
            rows = [repr(tuple(r)) for t in Base.metadata.sorted_tables for r in s.execute(select(t))]
        return "\n".join(rows + [self.c.get(p, headers=ADMIN).text for p in ("/integrations", "/events", "/leases", "/requests")])


def room(monkeypatch, *, toolsets=(TOOLSET,), workers=8, forwards=True, cat=None) -> Room:
    clock = {"now": T0}
    store = CountingStore({Tuple("user:kyle@example.com", "member", "team:admins"),
                           Tuple("team:sre", "team", "agent:ledger"), Tuple("team:sre", "team", "agent:watson")})
    sts, aws, ledger = FakeSts(clock), FakeAws(), Ledger()
    monkeypatch.setattr(tools_aws, "_client", aws.client)
    verifier = StaticVerifier({"ledger-token": "ledger", "watson-token": "watson"})
    app = create_app(store, cat or catalogue.load("catalogues/room.yaml"), ledger, verifier, ConsoleAuth("console-secret"),
                     {"aws": AwsMinter(token_source=lambda audience: "identity-token", assume=sts.assume)},
                     Settings(room="acme", admin_team="admins", security_team="security", now=lambda: clock["now"],
                              tools_workers=workers),
                     proxy_verifier=verifier if forwards else None, toolsets=toolsets)
    return Room(TestClient(app), app, store, sts, aws, ledger, clock)


@pytest.fixture
def one(monkeypatch):
    """A room where `ledger` holds two read permissions on one AWS account."""
    r = room(monkeypatch)
    r.connect("aws-prod", PROD, ["aws_ec2_read", "aws_cloudtrail_read", "aws_ecs_read", "aws_ecs_update_service"],
              write="choice")
    r.grant("ledger", "aws-prod", ["aws_ec2_read", "aws_cloudtrail_read"])
    return r


# ---- the wire ----------------------------------------------------------------------

def test_a_toolset_is_an_mcp_server_one_message_a_post(one):
    r = one.rpc("initialize", {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "0"}})
    assert r.status_code == 200 and r.headers["content-type"] == "application/json"
    assert "mcp-session-id" not in r.headers
    out = r.json()
    assert out["id"] == 1 and out["result"]["protocolVersion"] == "2025-06-18"
    assert out["result"]["capabilities"] == {"tools": {}} and out["result"]["serverInfo"]["name"] == "bab-aws"
    # A version this server does not speak is answered with the newest it does.
    assert one.rpc("initialize", {"protocolVersion": "1999-01-01"}).json()["result"]["protocolVersion"] == tools.PROTOCOL_VERSIONS[0]
    assert one.rpc("ping", request_id="p-1").json() == {"jsonrpc": "2.0", "id": "p-1", "result": {}}

    listed = one.rpc("tools/list").json()["result"]["tools"]
    assert [t["name"] for t in listed] == ["whoami", "call", "operations", "cloudtrail_lake_query"]
    assert listed == [{"name": t.name, "description": t.description, "inputSchema": t.input_schema} for t in TOOLSET.tools]

    r = one.c.post("/tools/aws", json={"jsonrpc": "2.0", "method": "notifications/initialized"}, headers=LEDGER)
    assert (r.status_code, r.content) == (202, b"")
    assert one.rpc("resources/list").json()["error"]["code"] == -32601
    assert one.rpc("tools/call", {"name": "nope", "arguments": {}}).json()["error"]["code"] == -32602
    r = one.c.post("/tools/aws", content=b'{"jsonrpc": "2.0", "id": 1, "method": "ping", "method": "tools/list"}', headers=LEDGER)
    assert r.status_code == 400 and r.json()["error"]["code"] == -32700
    for method in (one.c.get, one.c.delete):
        assert method("/tools/aws", headers=LEDGER).status_code == 405


def test_every_method_needs_the_agents_forwarded_token(one, monkeypatch):
    for method in ("initialize", "tools/list", "tools/call", "notifications/initialized"):
        for headers in ({}, {"Authorization": "Bearer nobody"}, {"Authorization": "Basic ledger-token"}):
            r = one.rpc(method, headers=headers)
            assert r.status_code == 401 and r.json()["error"]["code"] == -32001 and r.json()["id"] is None
    # A toolset this service was not started with is not there, and without an audience
    # for forwarded tokens no toolset is served.
    assert one.rpc("tools/list", toolset="gcp").status_code == 404
    closed = room(monkeypatch, forwards=False)
    assert closed.rpc("tools/list").status_code == 501
    assert closed.c.get("/tools/cards", headers=ADMIN).json() == {"cards": []}
    assert room(monkeypatch, toolsets=()).rpc("tools/list").status_code == 404


def test_the_cards_are_the_toolsets_that_are_on_for_the_console(one):
    assert one.c.get("/tools/cards").status_code == 401
    cards = one.c.get("/tools/cards", headers=OWNER).json()["cards"]
    assert [(c["name"], c["path"]) for c in cards] == [("aws", "/tools/aws")]
    card = cards[0]["card"]
    assert {k: v for k, v in card.items() if k != "tools"} == {
        "handler": "aws", "description": TOOLSET.description, "required_scope": "aws:read", "labels": {"vendor": "aws"}}
    assert [(t["name"], t["permissions"], t["risk"]) for t in card["tools"]] == [
        ("whoami", ["*"], "low"), ("call", ["*"], "irreversible"), ("operations", ["*"], "low"),
        ("cloudtrail_lake_query", ["*"], "low")]
    assert all(set(t) == {"name", "description", "permissions", "risk"} for t in card["tools"])
    # A tool with a scope of its own says so; one with the toolset's does not repeat it.
    other = Toolset("x", "x", "x:read", "", (Tool("a", "", {}, run=dict), Tool("b", "", {}, run=dict, scope="x:write")))
    assert [t.get("required_scope") for t in other.card()["tools"]] == [None, "x:write"]


def test_a_full_pool_answers_busy_and_the_health_route_keeps_answering(monkeypatch):
    entered, release = threading.Event(), threading.Event()

    def slow(call):
        entered.set()
        release.wait(10)
        return {"done": True}

    held = Toolset("slow", "aws", "aws:read", "", (Tool("wait", "", {"type": "object"}, run=slow),))
    r = room(monkeypatch, toolsets=(held,), workers=1)
    first: dict = {}
    other = TestClient(r.app)
    thread = threading.Thread(target=lambda: first.update(
        answer=other.post("/tools/slow", json={"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "wait"}},
                          headers=LEDGER).json()))
    thread.start()
    try:
        assert entered.wait(10)
        assert r.call("wait", toolset="slow") == (True, tools.BUSY)
        assert r.c.get("/healthz").status_code == 200
        assert r.rpc("tools/list", toolset="slow").status_code == 200
    finally:
        release.set()
        thread.join(10)
    assert first["answer"]["result"] == {"content": [{"type": "text", "text": '{"done": true}'}], "isError": False}
    assert r.call("wait", toolset="slow") == (False, {"done": True})
    # The call that found no thread free is on record as that, beside the two that ran.
    assert sorted(e["outcome"] for e in r.events("tool.called")) == ["busy", "ok", "ok"]


def test_a_long_answer_is_cut_with_a_note():
    assert tools.bounded("short") == "short"
    out = json.loads(tools.bounded("x" * 900, cap=500))
    assert out["truncated"] is True and out["characters"] == 900 and len(out["head"]) == 500 and "narrow the call" in out["note"]


def test_bab_tools_names_the_toolsets_that_are_on(monkeypatch):
    assert tools.named("") == () and tools.named(" aws, AWS ,") == ("aws",)
    assert tools.load(("aws",)) == (TOOLSET,)
    with pytest.raises(tools.ToolsetError, match="BAB_TOOLS names 'jira'; the toolsets bab has are: aws, azure, gcp, github-clone, k8s"):
        tools.load(("jira",))
    monkeypatch.setitem(__import__("sys").modules, "botocore.session", None)
    with pytest.raises(tools.ToolsetError, match=r"botocore is not installed: install bab with the \[aws\] extra"):
        tools.load(("aws",))


# ---- aws: the lease and the call ---------------------------------------------------

def test_a_call_takes_the_agents_own_lease_in_process_and_calls_aws_with_it(one, caplog):
    caplog.set_level("INFO")
    one.aws.answers["ec2:DescribeInstances"] = {"Reservations": [{"Instances": [
        {"InstanceId": "i-1", "LaunchTime": datetime.datetime(2026, 1, 2, tzinfo=datetime.UTC)}]}]}
    ask = {"service": "ec2", "action": "DescribeInstances", "params": {"MaxResults": 5}, "region": "us-east-2"}
    failed, out = one.call("call", ask)
    assert failed is False, out
    assert out == {"Reservations": [{"Instances": [{"InstanceId": "i-1", "LaunchTime": "2026-01-02T00:00:00+00:00"}]}]}
    assert one.aws.calls == [("ec2", "us-east-2", "DescribeInstances", {"MaxResults": 5}, "ASIAKEY1")]
    # The lease is the one any caller gets: one session, narrowed to what the agent holds, one ledger row.
    assert [(a["role"], a["name"]) for a in one.sts.assumed] == [(f"arn:aws:iam::{PROD}:role/RoomAccess", "bab-ledger")]
    allowed = one.sts.assumed[0]["policy"]["Statement"][0]["Action"]
    assert "ec2:Describe*" in allowed and "cloudtrail:StartQuery" in allowed and "ecs:UpdateService" not in allowed
    rows = one.c.get("/leases", headers=ADMIN).json()["leases"]
    assert [(r["agent"], r["integration"], r["via"], r["permissions"]) for r in rows] == [
        ("ledger", "aws-prod", "tools", ["aws_ec2_read", "aws_cloudtrail_read"])]
    # A second call right after uses the lease in hand: no store check, no new session, no new row.
    checks = one.store.checks
    assert one.call("call", {**ask, "account": "aws-prod"})[0] is False
    assert one.store.checks == checks and len(one.sts.assumed) == 1
    assert len(one.c.get("/leases", headers=ADMIN).json()["leases"]) == 1
    # One log line a call: who, what, where, how it ended. Never what was asked or answered.
    lines = [r.getMessage() for r in caplog.records if r.name == "bab.service.tools"]
    assert len(lines) == 2 and lines[0].startswith("tool aws.call by ledger on aws-prod (ec2:DescribeInstances): ok in ")
    assert "MaxResults" not in "".join(lines) and "i-1" not in "".join(lines)


def test_whoami_reads_what_the_agent_holds_and_calls_nothing(one):
    # One account: named or not, it is that one.
    assert one.call("whoami") == (False, {"accounts": [
        {"account": "aws-prod", "name": "Aws-Prod", "account_id": PROD,
         "permissions": ["aws_ec2_read", "aws_cloudtrail_read"], "can_change_things": False}]})
    assert one.sts.assumed == []
    failed, out = one.call("whoami", {"account": "aws-prod"})
    assert failed is False and out == {
        "account": "aws-prod", "name": "Aws-Prod", "permissions": ["aws_ec2_read", "aws_cloudtrail_read"],
        "account_id": PROD, "role": "RoomAccess", "session": "bab-ledger", "expires_at": "2026-10-27T13:00:00Z",
        "can_change_things": False}
    # Several: whoami lists them, and a call names one, by the room's name or the account's id.
    one.connect("aws-dev", DEV, ["aws_ec2_read", "aws_ecs_update_service"], write="choice")
    one.grant("ledger", "aws-dev", ["aws_ec2_read", "aws_ecs_update_service"])
    failed, out = one.call("whoami")
    assert [(a["account"], a["account_id"], a["can_change_things"]) for a in out["accounts"]] == [
        ("aws-dev", DEV, True), ("aws-prod", PROD, False)]
    ask = {"service": "ec2", "action": "DescribeInstances"}
    assert one.call("call", ask) == (
        True, f"ledger holds more than one AWS account, so name one as account: aws-dev ({DEV}), aws-prod ({PROD})")
    assert one.call("call", {**ask, "account": DEV})[0] is False
    assert one.call("call", {**ask, "account": "aws-prod"})[0] is False
    assert [(c[2], c[4]) for c in one.aws.calls] == [("DescribeInstances", "ASIAKEY2"), ("DescribeInstances", "ASIAKEY1")]
    assert [a["role"].split(":")[4] for a in one.sts.assumed] == [PROD, DEV]
    # An account the agent holds nothing on is a sentence, whether or not the room has it.
    for stranger in ("aws-other", "333333333333"):
        failed, said = one.call("call", {**ask, "account": stranger})
        assert failed and said.startswith(f"ledger holds nothing on AWS account {stranger}; its owner can ask for it")
    assert one.call("whoami", headers={"Authorization": "Bearer watson-token"})[1]["accounts"] == []
    assert len(one.aws.calls) == 2


@pytest.mark.parametrize("service,action,says", [
    ("s3", "GetObject", "reads data, not configuration"),
    ("kms", "GenerateDataKeyWithoutPlaintext", "reads data, not configuration"),
    ("sts", "AssumeRole", "hands back a credential"),
    ("ecr", "GetAuthorizationToken", "hands back a credential"),
    # What AWS's ReadOnlyAccess opens beyond configuration is settled here as well.
    ("dax", "Scan", "reads data, not configuration"),
    ("codecommit", "GetFile", "reads data, not configuration"),
    ("ec2", "GetPasswordData", "hands back a credential"),
    ("ecs", "UpdateService", "is not a read, and you hold only read permissions on aws-prod"),
])
def test_what_is_settled_before_aws_is_a_sentence_and_a_ledger_event(one, service, action, says):
    failed, said = one.call("call", {"service": service, "action": action})
    assert failed is True and f"{service}:{action} {says}" in said
    assert one.aws.calls == []
    assert one.events("tool.refused") == [
        {"agent": "ledger", "toolset": "aws", "tool": "call", "integration": "aws-prod", "reason": said}]


def test_a_change_is_sent_once_a_permission_above_the_read_tier_is_held(one, monkeypatch):
    monkeypatch.setattr(tools, "RECHECK_SECONDS", 0)
    ask = {"service": "ecs", "action": "UpdateService", "params": {"service": "web", "desiredCount": 2}}
    assert one.call("call", ask)[0] is True and one.aws.calls == []
    one.grant("ledger", "aws-prod", ["aws_ecs_update_service"])
    failed, out = one.call("call", ask)
    assert failed is False, out
    assert [c[2] for c in one.aws.calls] == ["UpdateService"]
    assert "ecs:UpdateService" in one.sts.assumed[-1]["policy"]["Statement"][0]["Action"]
    # The data deny rides in the session whatever is held, and the tool still settles it first.
    assert "s3:GetObject" in one.sts.assumed[-1]["policy"]["Statement"][1]["Action"]
    assert one.call("call", {"service": "s3", "action": "GetObject"})[0] is True


@pytest.mark.parametrize("service,action", [
    ("cloudtrail", "StartQuery"), ("logs", "StartQuery"), ("logs", "FilterLogEvents"),
    ("iam", "GenerateCredentialReport"), ("iam", "SimulatePrincipalPolicy"),
    ("cloudformation", "DetectStackDrift"), ("config", "SelectResourceConfig"), ("apigateway", "GetRestApis"),
])
def test_the_reads_aws_names_like_changes_count_as_reads(service, action):
    """Every action the catalogue's read permissions carry passes on a read lease."""
    assert tools_aws.is_read(service, action)
    tools_aws.gate(service, action, "aws-prod", changes=False)


def test_a_session_is_used_only_when_a_session_policy_narrows_it(monkeypatch):
    cat = catalogue.load("catalogues/room.yaml")
    bare = Action("aws_bare_read", "read", "a permission that lists no IAM actions", vendor="aws")
    r = room(monkeypatch, cat=dataclasses.replace(cat, actions=(*cat.actions, bare)))
    r.connect("aws-prod", PROD, ["aws_bare_read"])
    r.grant("ledger", "aws-prod", ["aws_bare_read"])
    for tool, arguments in (("call", {"service": "ec2", "action": "DescribeInstances"}),
                            ("whoami", {"account": "aws-prod"}),
                            ("cloudtrail_lake_query", {"sql": "SELECT 1 FROM x"})):
        failed, said = r.call(tool, arguments)
        assert failed is True and "aws_bare_read" in said and "no session policy would narrow the session" in said
    assert r.sts.assumed == [] and r.aws.calls == []
    assert r.c.get("/leases", headers=ADMIN).json()["leases"] == []
    assert len(r.events("tool.refused")) == 3


# ---- aws: levels ---------------------------------------------------------------------

READ_ONLY = [{"arn": "arn:aws:iam::aws:policy/ReadOnlyAccess"}]


@pytest.fixture
def areas(monkeypatch):
    """A room where `ledger` holds two areas on one AWS account, and may be given more."""
    monkeypatch.setattr(tools, "RECHECK_SECONDS", 0)
    r = room(monkeypatch)
    r.connect("aws-prod", PROD, ["aws_area_security_read", "aws_area_observability_read", "aws_all_read",
                                 "aws_s3_read", "aws_ecs_update_service"], write="choice")
    r.grant("ledger", "aws-prod", ["aws_area_security_read", "aws_area_observability_read"])
    return r


def test_areas_hold_a_call_to_their_services_before_aws(areas):
    """With areas held and not full read access, a service outside them is answered here,
    in a sentence that names the areas held, the area the service is in and what an owner
    can ask for. A service inside them is sent, on a session made the level's way."""
    r = areas
    # A level is shown by its label, here and in every sentence.
    assert r.call("whoami") == (False, {"accounts": [
        {"account": "aws-prod", "name": "Aws-Prod", "account_id": PROD, "permissions": ["Security", "Observability"],
         "can_change_things": False}]})
    assert r.call("whoami", {"account": "aws-prod"})[1]["permissions"] == ["Security", "Observability"]
    # Inside the areas, under the SDK's own names for the services: IAM knows CloudWatch as
    # cloudwatch and the SDK signs for it as monitoring, and Access Analyzer is access-analyzer.
    inside = [("iam", "ListRoles"), ("kms", "ListKeys"), ("cloudtrail", "LookupEvents"), ("config", "DescribeConfigRules"),
              ("accessanalyzer", "ListAnalyzers"), ("cloudwatch", "DescribeAlarms"), ("logs", "DescribeLogGroups")]
    for service, action in inside:
        assert r.call("call", {"service": service, "action": action})[0] is False, service
    assert [(c[0], c[2]) for c in r.aws.calls] == inside
    # The session: AWS's read-only policy by name, the Deny on data, and a Deny of what is outside the areas.
    (session,) = r.sts.assumed
    assert session["managed"] == READ_ONLY
    assert [st["Sid"] for st in session["policy"]["Statement"]] == ["BabNoData", "BabAreas"]
    assert session["policy"]["Statement"][1]["NotAction"] == [
        "access-analyzer:*", "acm:*", "cloudtrail:*", "cloudwatch:*", "config:*", "guardduty:*", "iam:*", "kms:*",
        "logs:*", "secretsmanager:*", "securityhub:*", "ssm:*", "wafv2:*", "xray:*"]
    assert [row["permissions"] for row in r.c.get("/leases", headers=ADMIN).json()["leases"]] == [
        ["aws_area_security_read", "aws_area_observability_read"]]
    # Outside them: not sent, one sentence, one ledger event.
    held = "on aws-prod you hold Security, Observability"
    outside = [
        ({"service": "ec2", "action": "DescribeInstances"},
         f"ec2 is in Compute, and {held}; its owner can ask for Compute, or for Full read access"),
        ({"service": "elbv2", "action": "DescribeLoadBalancers"},
         f"elbv2 is in Compute, and {held}; its owner can ask for Compute, or for Full read access"),
        ({"service": "s3", "action": "ListBuckets"},
         f"s3 is in Data platforms, and {held}; its owner can ask for Data platforms, or for Full read access"),
        ({"service": "resourcegroupstaggingapi", "action": "GetResources"},
         f"resourcegroupstaggingapi is in Account, and {held}; its owner can ask for Account, or for Full read access"),
        ({"service": "bedrock", "action": "ListFoundationModels"},
         ("bedrock is in none of the areas you hold on aws-prod (Security, Observability); its owner can ask for "
         "Full read access")),
    ]
    sent = len(r.aws.calls)
    for ask, says in outside:
        assert r.call("call", ask) == (True, says)
    assert len(r.aws.calls) == sent and len(r.sts.assumed) == 1
    assert [e["reason"] for e in reversed(r.events("tool.refused"))] == [says for _, says in outside]
    # Who the session is, AWS answers whatever the session's policies say: no area closes it.
    assert r.call("call", {"service": "sts", "action": "GetCallerIdentity"})[0] is False
    assert r.call("call", {"service": "sts", "action": "GetSessionToken"})[1].startswith("sts:GetSessionToken hands back")
    # What is settled first is still settled first: data is data in any area.
    assert r.call("call", {"service": "secretsmanager", "action": "GetSecretValue"}) == (
        True, "secretsmanager:GetSecretValue reads data, not configuration; no permission in the room allows it")
    assert r.call("call", {"service": "nope", "action": "ListThings"})[1] == (
        "'nope' is not an AWS service name (use the CLI spelling, e.g. ec2, iam, s3)")
    # AWS's own refusal of a session held to areas says the areas too.
    r.aws.answers["iam:ListRoles"] = _denied("with an explicit deny in a session policy")
    assert r.call("call", {"service": "iam", "action": "ListRoles"}) == (
        True, ("aws.call: AWS refused iam:ListRoles on aws-prod: it is outside the areas you hold there (Security, "
              "Observability), or it reads data. Its owner can ask for the area it is in, or for Full read access; "
              "data stays closed"))
    r.aws.answers["iam:ListRoles"] = _denied("because no session policy allows the iam:ListRoles action")
    assert "none of the permissions you hold there (Security, Observability) covers it" in r.call(
        "call", {"service": "iam", "action": "ListRoles"})[1]


def test_a_read_or_a_write_held_beside_an_area_is_open_by_its_own_actions(areas):
    r = areas
    r.grant("ledger", "aws-prod", ["aws_s3_read", "aws_ecs_update_service"])
    assert r.call("whoami")[1]["accounts"][0]["permissions"] == [
        "Security", "Observability", "aws_s3_read", "aws_ecs_update_service"]
    for service, action in (("s3", "ListBuckets"), ("ecs", "UpdateService"), ("iam", "ListRoles")):
        assert r.call("call", {"service": service, "action": action})[0] is False, service
    # The rest of a service a write is on stays outside: the write is one action.
    assert r.call("call", {"service": "ecs", "action": "ListClusters"}) == (
        True, ("ecs is in Compute, and on aws-prod you hold Security, Observability; its owner can ask for Compute, "
              "or for Full read access"))
    allow, _, deny = r.sts.assumed[-1]["policy"]["Statement"]
    assert allow["Action"] == ["ecs:UpdateService", "s3:GetAccountPublicAccessBlock", "s3:GetBucket*",
                               "s3:GetEncryptionConfiguration", "s3:GetLifecycleConfiguration", "s3:GetObjectAcl",
                               "s3:GetObjectTagging", "s3:GetReplicationConfiguration", "s3:List*"]
    assert deny["NotAction"][-9:] == allow["Action"] and r.sts.assumed[-1]["managed"] == READ_ONLY


def test_full_read_access_is_a_narrowed_session_held_to_no_area(areas):
    r = areas
    r.grant("ledger", "aws-prod", ["aws_all_read"])
    assert r.call("whoami")[1]["accounts"][0]["permissions"] == ["Full read access"]
    for service, action in (("ec2", "DescribeInstances"), ("bedrock", "ListFoundationModels"), ("iam", "ListRoles")):
        assert r.call("call", {"service": service, "action": action})[0] is False, service
    session = r.sts.assumed[-1]
    assert session["managed"] == READ_ONLY and [st["Sid"] for st in session["policy"]["Statement"]] == ["BabNoData"]
    # Data and changes are still settled here.
    assert r.call("call", {"service": "s3", "action": "GetObject"})[1].startswith("s3:GetObject reads data")
    assert r.call("call", {"service": "ec2", "action": "StopInstances"})[1].startswith("ec2:StopInstances is not a read")


def test_the_gate_names_the_areas_held_and_what_to_ask_for():
    """`gate` with what `areas` answered for a lease: the sentence a call outside them gets."""
    limits = tools_aws.Areas(scope=("budgets:*", "ce:*", "ecs:UpdateService"), held=("Cost",),
                             offered=(("Compute", frozenset({"ec2", "ecs"})), ("Cost", frozenset({"ce", "budgets"}))),
                             every="Full read access")
    tools_aws.gate("ce", "GetCostAndUsage", "aws-prod", False, limits)
    tools_aws.gate("ecs", "UpdateService", "aws-prod", True, limits)
    with pytest.raises(tools.Refused) as refused:
        tools_aws.gate("ec2", "DescribeInstances", "aws-prod", False, limits)
    assert str(refused.value) == ("ec2 is in Compute, and on aws-prod you hold Cost; its owner can ask for Compute, "
                                  "or for Full read access")
    with pytest.raises(tools.Refused, match=r"sns is in none of the areas you hold on aws-prod \(Cost\); its owner can "
                                            "ask for Full read access"):
        tools_aws.gate("sns", "ListTopics", "aws-prod", False, limits)
    # Held to no area (no level, or full read access), nothing more is settled here.
    tools_aws.gate("ec2", "DescribeInstances", "aws-prod", False, None)


def _denied(why: str) -> ClientError:
    arn = f"arn:aws:sts::{PROD}:assumed-role/RoomAccess/bab-ledger"
    return ClientError({"Error": {"Code": "AccessDenied", "Message":
                                  f"User: {arn} is not authorized to perform: rds:DescribeDBInstances {why}"}}, "Any")


@pytest.mark.parametrize("why,says", [
    ("because no session policy allows the rds:DescribeDBInstances action",
     "none of the permissions you hold there (aws_ec2_read, aws_cloudtrail_read) covers it"),
    ("because no identity-based policy allows the rds:DescribeDBInstances action",
     "the role the room uses in that account does not allow it"),
    ("with an explicit deny in a session policy", "it is denied outright there"),
    ("", "either none of the permissions you hold there"),
])
def test_an_aws_refusal_says_whose_move_it_is(one, why, says):
    one.aws.answers["rds:DescribeDBInstances"] = _denied(why)
    failed, said = one.call("call", {"service": "rds", "action": "DescribeDBInstances"})
    assert failed is True and said.startswith("aws.call: AWS refused rds:DescribeDBInstances on aws-prod") and says in said
    assert "arn:aws" not in said
    assert one.events("tool.refused") == []  # AWS's own answer is in AWS's log, not the ledger


def test_a_session_aws_says_has_ended_is_asked_for_once_more(one):
    ended = ClientError({"Error": {"Code": "ExpiredToken", "Message": "expired"}}, "DescribeInstances")
    one.aws.answers["ec2:DescribeInstances"] = [ended, {"Reservations": []}]
    assert one.call("call", {"service": "ec2", "action": "DescribeInstances"}) == (False, {"Reservations": []})
    assert [c[4] for c in one.aws.calls] == ["ASIAKEY1", "ASIAKEY2"]
    one.aws.answers["ec2:DescribeInstances"] = [ended]
    failed, said = one.call("call", {"service": "ec2", "action": "DescribeInstances"})
    assert failed is True and said == "aws.call: the hour's lease on aws-prod ended mid-call; try again"
    assert len(one.aws.calls) == 4


def test_operations_lists_and_describes_with_no_account_and_no_lease(monkeypatch):
    r = room(monkeypatch)  # nothing connected, nothing granted
    failed, names = r.call("operations", {"service": "cloudtrail", "prefix": "Start"})
    assert failed is False and "StartQuery" in names["actions"] and names["truncated"] is False
    failed, one = r.call("operations", {"service": "cloudtrail", "action": "StartQuery"})
    assert failed is False and "QueryStatement?" in one["params"] and one["read"] is True
    assert r.call("operations", {"service": "ec2", "action": "DescribeEverything"})[0] is True
    assert r.call("operations", {"service": "not a service"})[0] is True
    assert r.sts.assumed == [] and r.aws.calls == [] and r.events("tool.refused") == []


# ---- aws: CloudTrail Lake ----------------------------------------------------------

SQL = "SELECT eventName, count(*) AS n FROM f9459ee0 WHERE eventTime > '2026-01-01 00:00:00' GROUP BY eventName"


def test_a_lake_query_starts_waits_and_returns_rows(one, monkeypatch):
    monkeypatch.setattr(tools_aws, "QUERY_POLL_SEC", 0)
    one.aws.answers["cloudtrail:StartQuery"] = {"QueryId": "q-1"}
    one.aws.answers["cloudtrail:DescribeQuery"] = [
        {"QueryStatus": "RUNNING"},
        {"QueryStatus": "FINISHED", "QueryStatistics": {"EventsMatched": 2, "EventsScanned": 900}}]
    one.aws.answers["cloudtrail:GetQueryResults"] = {"QueryResultRows": [
        [{"eventName": "AssumeRole"}, {"n": "7"}], [{"eventName": "GetCallerIdentity"}, {"n": "3"}]]}
    failed, out = one.call("cloudtrail_lake_query", {"sql": SQL + ";", "region": "us-east-2"})
    assert failed is False, out
    assert out["rows"] == [{"eventName": "AssumeRole", "n": "7"}, {"eventName": "GetCallerIdentity", "n": "3"}]
    assert out["matched"] == 2 and out["more"] is False
    assert [(c[1], c[2]) for c in one.aws.calls] == [
        ("us-east-2", "StartQuery"), ("us-east-2", "DescribeQuery"), ("us-east-2", "DescribeQuery"),
        ("us-east-2", "GetQueryResults")]
    assert one.aws.calls[0][3] == {"QueryStatement": SQL}
    assert len(one.sts.assumed) == 1


def test_a_lake_query_still_running_is_handed_back_by_id_and_a_failed_one_says_why(one, monkeypatch):
    monkeypatch.setattr(tools_aws, "QUERY_WAIT_SEC", 0)
    one.aws.answers["cloudtrail:StartQuery"] = {"QueryId": "q-2"}
    one.aws.answers["cloudtrail:DescribeQuery"] = {"QueryStatus": "RUNNING"}
    failed, out = one.call("cloudtrail_lake_query", {"sql": SQL})
    assert failed is False and out["query_id"] == "q-2" and out["status"] == "RUNNING" and "GetQueryResults" in out["note"]
    one.aws.answers["cloudtrail:DescribeQuery"] = {"QueryStatus": "FAILED", "ErrorMessage": "column nope not found"}
    assert one.call("cloudtrail_lake_query", {"sql": SQL}) == (
        True, "aws.cloudtrail_lake_query: the query ended FAILED: column nope not found")


@pytest.mark.parametrize("sql", ["", "DELETE FROM x", "SELECT 1; SELECT 2"])
def test_a_lake_query_is_one_select(one, sql):
    assert one.call("cloudtrail_lake_query", {"sql": sql})[0] is True
    assert one.aws.calls == [] and one.sts.assumed == []


# ---- what is kept out of every answer ----------------------------------------------

def test_a_credential_is_in_no_answer_no_log_line_and_no_ledger_row(one, caplog):
    caplog.set_level("DEBUG")
    one.aws.answers["rds:DescribeDBInstances"] = _denied("because no session policy allows it")
    answers = [one.rpc("tools/call", {"name": tool, "arguments": arguments}).text for tool, arguments in (
        ("whoami", {}), ("whoami", {"account": PROD}),
        ("call", {"service": "ec2", "action": "DescribeInstances"}),
        ("call", {"service": "rds", "action": "DescribeDBInstances"}),
        ("call", {"service": "s3", "action": "GetObject", "params": {"Bucket": "b", "Key": "k"}}),
        ("call", {"service": "ec2", "action": "DescribeInstances", "account": "aws-other"}),
        ("cloudtrail_lake_query", {"sql": "DELETE FROM x"}))]
    assert len(one.sts.assumed) == 1 and one.events("tool.refused")
    assert len(one.events("tool.called")) == len(answers)
    everything = "\n".join([*answers, one.written_down(), caplog.text])
    for secret in ("ASIAKEY1", "secret-key-1", "session-token-1", "identity-token", "ledger-token"):
        assert secret not in everything


# ---- every call is on record -------------------------------------------------------

CALLED = {"agent", "via", "toolset", "integration", "tool", "operation", "outcome", "ms"}


def test_a_call_that_is_served_is_one_row_on_record_with_no_argument_and_no_answer(one):
    """Wire shape of `tool.called`, the one event a tool call leaves: who, which tool of
    which toolset, the integration and the operation it ran on, how it ended and how long
    it took. Nothing of what was asked or answered is in the row."""
    one.aws.answers["ec2:DescribeInstances"] = {"Reservations": [{"Instances": [{"InstanceId": "i-0abc"}]}]}
    ask = {"service": "ec2", "action": "DescribeInstances", "params": {"MaxResults": 5}, "region": "us-east-2"}
    assert one.call("call", ask)[0] is False
    (row,) = one.c.get("/events?kind=tool.called", headers=ADMIN).json()["events"]
    assert (row["kind"], row["actor"]) == ("tool.called", "ledger")
    ms = row["detail"].pop("ms")
    assert isinstance(ms, int) and ms >= 0
    assert row["detail"] == {"agent": "ledger", "via": "tools", "toolset": "aws", "integration": "aws-prod",
                             "tool": "call", "operation": "ec2:DescribeInstances", "outcome": "ok"}
    with one.ledger.session() as s:
        kept = repr([tuple(r) for r in s.execute(select(Event.__table__).where(Event.kind == "tool.called"))])
    assert not any(word in kept for word in ("MaxResults", "us-east-2", "i-0abc", "Reservations"))
    # A call that ran on no integration and no operation says so with nothing in their place.
    assert one.call("whoami")[0] is False
    assert one.events("tool.called")[0] | {"ms": 0} == {
        "agent": "ledger", "via": "tools", "toolset": "aws", "integration": None, "tool": "whoami",
        "operation": None, "outcome": "ok", "ms": 0}
    assert one.events("tool.refused") == []


def test_a_call_that_is_not_served_is_on_record_with_how_it_ended(one, monkeypatch):
    """Every outcome the log line has is the row's: `refused` beside the `tool.refused` row
    that keeps the sentence, `denied` for the vendor's own no, `invalid` for a call that
    cannot be read or a tool the toolset does not have, `error` for a tool that broke."""
    failed, said = one.call("call", {"service": "s3", "action": "GetObject", "params": {"Bucket": "b", "Key": "k"}})
    assert failed is True
    assert one.events("tool.refused") == [
        {"agent": "ledger", "toolset": "aws", "tool": "call", "integration": "aws-prod", "reason": said}]
    (refused,) = one.events("tool.called")
    assert set(refused) == CALLED and said not in repr(refused)
    assert (refused["tool"], refused["integration"], refused["operation"], refused["outcome"]) == (
        "call", "aws-prod", "s3:GetObject", "refused")

    one.aws.answers["rds:DescribeDBInstances"] = _denied("because no session policy allows it")
    assert one.call("call", {"service": "rds", "action": "DescribeDBInstances"})[0] is True
    assert one.call("call", {"service": "ec2"})[0] is True
    assert one.rpc("tools/call", {"name": " Nope ", "arguments": {"x": "an-argument"}}).json()["error"]["code"] == -32602
    assert one.rpc("tools/call", {"name": "whoami", "arguments": ["an-argument"]}).json()["error"]["code"] == -32602
    monkeypatch.setattr(tools_aws, "account_row", lambda call: 1 / 0)
    assert one.call("call", {"service": "ec2", "action": "DescribeInstances"})[0] is True
    # A `tools/call` that names no tool is no call to a tool, and no other method is one.
    assert one.rpc("tools/call", {"arguments": {}}).json()["error"]["code"] == -32602
    assert one.rpc("tools/list").status_code == 200 and one.rpc("initialize").status_code == 200
    rows = one.c.get("/events?kind=tool.called&order=asc", headers=ADMIN).json()["events"]
    assert [(r["detail"]["tool"], r["detail"]["operation"], r["detail"]["outcome"]) for r in rows] == [
        ("call", "s3:GetObject", "refused"), ("call", "rds:DescribeDBInstances", "denied"), ("call", None, "invalid"),
        ("Nope", None, "invalid"), ("whoami", None, "invalid"), ("call", "ec2:DescribeInstances", "error")]
    assert all(set(r["detail"]) == CALLED and r["actor"] == "ledger" for r in rows)
    assert "an-argument" not in repr(rows) and len(one.events("tool.refused")) == 1


def test_a_ledger_that_cannot_take_the_row_does_not_fail_the_call(one, caplog):
    real = one.ledger.event

    def broken(s, at, kind, actor, **detail):
        if kind == "tool.called":
            raise RuntimeError("the database is away")
        return real(s, at, kind, actor, **detail)

    one.ledger.event = broken
    assert one.call("whoami")[0] is False
    assert one.call("call", {"service": "s3", "action": "GetObject"})[0] is True
    assert one.rpc("tools/call", {"name": "nope"}).json()["error"]["code"] == -32602
    assert one.events("tool.called") == [] and len(one.events("tool.refused")) == 1
    assert caplog.text.count("were not put on record: RuntimeError") == 3


def test_the_room_reads_an_agents_calls_in_a_window_and_its_last_one(one):
    """What a room sends to show what an agent did: `GET /events` by kind and agent, in a
    window, newest first or oldest first, a page at a time; and `GET
    /agents/<agent>/last-call` for the one line on the agent's page."""
    at = lambda minutes: (T0 + datetime.timedelta(minutes=minutes)).isoformat()
    assert one.c.get("/agents/ledger/last-call").status_code == 401
    r = one.c.get("/agents/ledger/last-call", headers=OWNER)
    assert (r.status_code, r.json()["detail"]) == (404, "no tool call by ledger is on record")
    for minute, headers, tool, arguments in ((0, LEDGER, "whoami", {}), (1, WATSON, "whoami", {}),
                                             (2, LEDGER, "call", {"service": "ec2", "action": "DescribeInstances"}),
                                             (3, LEDGER, "call", {"service": "s3", "action": "GetObject"}),
                                             (4, LEDGER, "operations", {"service": "ec2"})):
        one.clock["now"] = T0 + datetime.timedelta(minutes=minute)
        one.call(tool, arguments, headers=headers)

    def calls(**params):
        rows = one.c.get("/events", params={"kind": "tool.called", **params}, headers=OWNER).json()["events"]
        assert all(set(r) == {"id", "at", "kind", "actor", "detail"} and r["kind"] == "tool.called" for r in rows)
        return [(r["at"], r["detail"]["agent"], r["detail"]["tool"], r["detail"]["outcome"]) for r in rows]

    mine = [(at(4)[:19], "ledger", "operations", "ok"), (at(3)[:19], "ledger", "call", "refused"),
            (at(2)[:19], "ledger", "call", "ok"), (at(0)[:19], "ledger", "whoami", "ok")]
    assert calls(agent="ledger") == mine
    assert calls(agent="ledger", order="asc") == mine[::-1]
    assert calls(agent="watson") == [(at(1)[:19], "watson", "whoami", "ok")] and calls(agent="nobody") == []
    assert len(calls()) == 5
    # A window takes its start and leaves out its end; a limit is the newest, or the oldest, so many.
    assert calls(agent="ledger", since=at(2), until=at(4)) == mine[1:3]
    assert calls(agent="ledger", limit=2) == mine[:2]
    assert calls(agent="ledger", limit=2, order="asc") == mine[:1:-1]
    assert one.c.get("/events?order=sideways", headers=OWNER).status_code == 422
    # The filter on the agent still finds every other kind that names one.
    refused = one.c.get("/events?kind=tool.refused&agent=ledger", headers=OWNER).json()["events"]
    assert len(refused) == 1 and one.c.get("/events?kind=tool.refused&agent=watson", headers=OWNER).json()["events"] == []

    assert one.c.get("/agents/ledger/last-call", headers=OWNER).json() == {
        "agent": "ledger", "at": at(4)[:19], "via": "tools", "toolset": "aws", "integration": None,
        "tool": "operations", "outcome": "ok"}
    assert one.c.get("/agents/watson/last-call", headers=OWNER).json() == {
        "agent": "watson", "at": at(1)[:19], "via": "tools", "toolset": "aws", "integration": None,
        "tool": "whoami", "outcome": "ok"}
    assert one.c.get("/agents/nobody/last-call", headers=OWNER).status_code == 404


def test_calls_kept_long_enough_are_taken_off_the_record_and_nothing_else_is(one):
    """`Settings.tool_call_days` (30): a `tool.called` row older than that is deleted when
    a later call is put on record, at most once an hour. Every other kind of event stays."""
    day = datetime.timedelta(days=1)

    def kinds():
        rows = one.c.get("/events?limit=1000&order=asc", headers=ADMIN).json()["events"]
        return [(r["kind"], r["detail"].get("tool")) for r in rows if r["kind"].startswith("tool.")]

    one.call("whoami")
    one.call("call", {"service": "s3", "action": "GetObject"})
    others = [r for r in one.c.get("/events?limit=1000", headers=ADMIN).json()["events"] if r["kind"] != "tool.called"]
    assert kinds() == [("tool.called", "whoami"), ("tool.refused", "call"), ("tool.called", "call")]
    # A day short of the limit nothing goes; past it, the next call that is recorded takes the old ones.
    one.clock["now"] = T0 + 29 * day
    one.call("operations", {"service": "ec2"})
    assert len(kinds()) == 4
    one.clock["now"] = T0 + 31 * day
    one.call("whoami")
    assert kinds() == [("tool.refused", "call"), ("tool.called", "operations"), ("tool.called", "whoami")]
    assert [r for r in one.c.get("/events?limit=1000", headers=ADMIN).json()["events"] if r["kind"] != "tool.called"] == others
    # Within the hour of a pass there is no other: a row that is old then waits for the next.
    with one.ledger.session() as s:
        one.ledger.event(s, T0, "tool.called", "ledger", agent="ledger", tool="old")
        s.commit()
    one.clock["now"] += datetime.timedelta(minutes=59)
    one.call("whoami")
    assert ("tool.called", "old") in kinds()
    one.clock["now"] += datetime.timedelta(minutes=2)
    one.call("whoami")
    assert [tool for _, tool in kinds()] == ["call", "operations", "whoami", "whoami", "whoami"]


def test_the_days_a_call_is_kept_is_a_setting(monkeypatch):
    from bab.service import config

    monkeypatch.delenv("BAB_TOOL_CALL_DAYS", raising=False)
    assert config._days() == 30 == Settings(room="acme", admin_team="admins", security_team="security").tool_call_days
    monkeypatch.setenv("BAB_TOOL_CALL_DAYS", " 7 ")
    assert config._days() == 7
    for bad in ("0", "-1", "a week", "1.5"):
        monkeypatch.setenv("BAB_TOOL_CALL_DAYS", bad)
        with pytest.raises(SystemExit, match="BAB_TOOL_CALL_DAYS .*: a whole number of days, 1 or more"):
            config._days()
