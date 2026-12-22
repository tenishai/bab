"""github-clone: a token to clone with, for an agent that runs its own code.

A room with one GitHub connection and a repository set under it, a real `GitHubMinter`
over a stand-in for GitHub's App API, and a stand-in behind httpx for the one call the
tool makes with the token. The tests read what the minter was asked for, what the agent
was answered, and what the ledger and the log wrote.
"""

import dataclasses
import datetime
import json
import logging

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from bab import catalogue
from bab.service import tools, tools_github_clone
from bab.service.app import Settings, create_app
from bab.service.identity import ConsoleAuth, StaticVerifier
from bab.service.ledger import AgentRow, Base, Ledger
from bab.service.minters import GitHubMinter
from bab.service.tools import Tool, Toolset
from bab.store import Tuple
from bab.sync import topology
from tests.conftest import FakeGitHub, FakeStore

T0 = datetime.datetime(2026, 10, 27, 12, 0, tzinfo=datetime.UTC)
ADMIN = {"X-Bab-Console-Token": "console-secret", "X-Bab-Actor": "kyle@example.com"}
OWNER = {"X-Bab-Console-Token": "console-secret", "X-Bab-Actor": "owner@example.com"}
LEDGER = {"Authorization": "Bearer ledger-token"}  # runs its own code
WATSON = {"Authorization": "Bearer watson-token"}  # the room builds it
READ, WRITE = "github_repos_read", "github_pulls_write"
READS = {"actions": "read", "checks": "read", "contents": "read", "issues": "read", "metadata": "read",
         "pull_requests": "read"}
CONFIGURED = {"GITHUB_APP_ID": "4242", "GITHUB_APP_INSTALLATION_ID": "777", "GITHUB_APP_PRIVATE_KEY": "k"}
LISTING = "https://api.github.com/installation/repositories?per_page=100"


@dataclasses.dataclass
class Room:
    c: TestClient
    gh: FakeGitHub
    ledger: Ledger
    sent: list

    def rpc(self, method, params=None, *, headers=LEDGER, toolset="github-clone"):
        body = {"jsonrpc": "2.0", "id": 1, "method": method, **({} if params is None else {"params": params})}
        return self.c.post(f"/tools/{toolset}", json=body, headers=headers)

    def call(self, tool="clone_token", arguments=None, **kwargs):
        """One `tools/call`: whether it is an error, and what it said (JSON read when it is JSON)."""
        result = self.rpc("tools/call", {"name": tool, "arguments": arguments or {}}, **kwargs).json()["result"]
        text = result["content"][0]["text"]
        return result["isError"], text if result["isError"] else json.loads(text)

    def connect(self, name, repositories=None, ceiling=(READ, WRITE)):
        body = {"vendor": "github", "ceiling": list(ceiling), "spec": {"name": name, "installation_id": "777"}}
        if repositories is not None:
            body.update(parent="github", spec={"name": name, "repositories": repositories})
        assert self.c.put(f"/integrations/{name}", json=body, headers=ADMIN).status_code == 200

    def grant(self, agent, integration, permissions):
        rid = self.c.post("/requests", json={"agent": agent, "integration": integration, "permissions": permissions},
                          headers=OWNER).json()["id"]
        out = self.c.post("/requests/decide", json={"ids": [rid], "verdict": "approve"}, headers=ADMIN).json()["results"][0]
        assert out["status"] == "approved" and set(out["outcome"].values()) == {"granted"}, out

    def events(self, kind):
        return [e["detail"] for e in self.c.get(f"/events?kind={kind}", headers=ADMIN).json()["events"]]

    def leases(self):
        return self.c.get("/leases", headers=ADMIN).json()["leases"]

    def minted_with(self):
        """What GitHub was asked to narrow each installation token to."""
        return [body for method, url, body in self.gh.calls if method == "POST" and url.endswith("/access_tokens")]

    def written_down(self) -> str:
        """Every ledger row and every listing a person can read, as one string."""
        with self.ledger.session() as s:
            rows = [repr(tuple(r)) for t in Base.metadata.sorted_tables for r in s.execute(select(t))]
        return "\n".join(rows + [self.c.get(p, headers=ADMIN).text for p in ("/integrations", "/events", "/leases", "/requests")])


def room(monkeypatch, *, env=CONFIGURED, toolsets=None, listing=None) -> Room:
    """`ledger` runs its own code and `watson` is an agent the room builds. GitHub is
    connected, with a repository set for each of them under it."""
    clock = {"now": T0}
    monkeypatch.setattr(GitHubMinter, "_jwt", lambda self, cfg: "app-jwt")
    sent: list[tuple[str, str]] = []

    def github(request: httpx.Request) -> httpx.Response:
        sent.append((str(request.url), request.headers["authorization"]))
        return listing or httpx.Response(200, json={"total_count": 2, "repositories": [
            {"full_name": "acme/acme-infra", "private": True}, {"full_name": "acme/acme-web"}]})

    monkeypatch.setattr(tools_github_clone, "TRANSPORT", httpx.MockTransport(github))
    cat, ledger, gh = catalogue.load("catalogues/room.yaml"), Ledger(), FakeGitHub()
    verifier = StaticVerifier({"ledger-token": "ledger", "watson-token": "watson"})
    app = create_app(FakeStore({Tuple("user:kyle@example.com", "member", "team:admins")}), cat, ledger, verifier,
                     ConsoleAuth("console-secret"),
                     {"github": GitHubMinter.from_env(env, http=gh, now=lambda: clock["now"].timestamp())},
                     Settings(room="acme", admin_team="admins", security_team="security", now=lambda: clock["now"]),
                     proxy_verifier=verifier,
                     toolsets=tools.load(("github-clone",), cat) if toolsets is None else toolsets)
    r = Room(TestClient(app), gh, ledger, sent)
    pushed = r.c.put("/topology", headers=ADMIN, json={"agents": [
        {"name": "ledger", "team": "sre", "own_code": True}, {"name": "watson", "team": "sre"}]})
    assert pushed.status_code == 200, pushed.text
    if env:
        r.connect("github")
        r.connect("github-ledger", ["acme/acme-infra"])
        r.connect("github-watson", ["acme/acme-web"])
    return r


def test_the_card_names_who_the_toolset_is_for_and_what_opens_its_tool(monkeypatch):
    r = room(monkeypatch)
    (listed,) = r.c.get("/tools/cards", headers=OWNER).json()["cards"]
    assert (listed["name"], listed["path"]) == ("github-clone", "/tools/github-clone")
    card = listed["card"]
    assert (card["handler"], card["required_scope"]) == ("github-clone", "github:read")
    assert card["labels"] == {"vendor": "github", "audience": "own-code"}
    assert [(t["name"], t["permissions"], t["risk"]) for t in card["tools"]] == [("clone_token", [READ], "low")]
    # The card is a promise that the tool can work: with no GitHub connection and nothing
    # to make a lease with, it is not listed.
    assert room(monkeypatch, env={}).c.get("/tools/cards", headers=OWNER).json() == {"cards": []}
    with pytest.raises(tools.ToolsetError, match="BAB_TOOLS names github-clone, and the catalogue has no GitHub"):
        tools.load(("github-clone",), catalogue.load("catalogues/example.yaml"))


def test_an_agent_that_runs_its_own_code_and_holds_read_gets_a_token_that_reads(monkeypatch, caplog):
    r = room(monkeypatch)
    r.grant("ledger", "github-ledger", [READ])
    with caplog.at_level(logging.INFO):
        failed, answer = r.call()
    assert not failed, answer
    assert answer == {
        "username": "x-access-token", "token": "ghs-1", "host": "github.com", "access": "read",
        "expires_at": answer["expires_at"], "usage": answer["usage"],
        "repositories": {"count": 2, "names": ["acme/acme-infra", "acme/acme-web"]}}
    assert answer["expires_at"] > "2026-10-27T12:00:00Z" and "GIT_ASKPASS" in answer["usage"]
    # The lease named Read alone, for a clone, and is on the books as the tools' own.
    assert r.minted_with() == [{"permissions": READS, "repositories": ["acme-infra"]}]
    (lease,) = r.leases()
    assert (lease["agent"], lease["integration"], lease["permissions"], lease["task"], lease["via"]) == (
        "ledger", "github-ledger", [READ], "git clone", "tools")
    # What the token opens was asked of GitHub with the token itself.
    assert r.sent == [(LISTING, "Bearer ghs-1")]
    (called,) = r.events("tool.called")
    assert (called["toolset"], called["tool"], called["operation"], called["integration"], called["outcome"]) == (
        "github-clone", "clone_token", "clone_token", "github-ledger", "ok")
    # The token is in the answer and nowhere else.
    assert "ghs-1" not in r.written_down() and "ghs-1" not in caplog.text and r.events("tool.wrote") == []


def test_an_agent_that_also_holds_a_write_permission_still_gets_a_lease_on_read_alone(monkeypatch):
    r = room(monkeypatch, listing=httpx.Response(503))
    r.grant("ledger", "github-ledger", [READ, WRITE])
    failed, answer = r.call()
    assert not failed and answer["access"] == "read"
    assert r.minted_with() == [{"permissions": READS, "repositories": ["acme-infra"]}]
    assert [lease["permissions"] for lease in r.leases()] == [[READ]]
    # GitHub did not list what the token opens: the token is still handed over, with a note.
    assert (answer["token"], answer["repositories"]) == ("ghs-1", {"count": None, "names": []})
    assert answer["note"] == "the repositories this token opens could not be listed: GitHub answered 503"


def test_an_agent_the_room_builds_is_refused_and_lists_no_tools(monkeypatch):
    r = room(monkeypatch)
    r.grant("watson", "github-watson", [READ])
    assert [t["name"] for t in r.rpc("tools/list").json()["result"]["tools"]] == ["clone_token"]
    assert r.rpc("tools/list", headers=WATSON).json()["result"] == {"tools": []}
    said = ("github-clone.clone_token is for an agent that runs its own code; watson is an agent the room builds, "
            "and reads GitHub through its tools")
    assert r.call(headers=WATSON) == (True, said)
    assert r.minted_with() == [] and r.leases() == [] and r.sent == []
    assert [(e["agent"], e["toolset"], e["tool"], e["reason"]) for e in r.events("tool.refused")] == [
        ("watson", "github-clone", "clone_token", said)]
    assert [(e["agent"], e["tool"], e["outcome"]) for e in r.events("tool.called")] == [("watson", "clone_token", "refused")]


def test_an_agent_without_read_is_refused_in_a_sentence(monkeypatch):
    r = room(monkeypatch)
    opened = "github-clone.clone_token is opened by github_repos_read, which you do not hold on"
    assert r.call() == (True, f"{opened} any GitHub connection; its owner can ask for it")
    # Read on two connections: the agent says which, and only one it holds Read on.
    r.grant("ledger", "github-ledger", [READ])
    r.grant("ledger", "github-watson", [READ])
    several = ("ledger holds github_repos_read on more than one GitHub connection, so name one as integration: "
               "github-ledger, github-watson")
    assert r.call() == (True, several)
    assert r.call(arguments={"integration": "github"}) == (
        True, f"{opened} GitHub connection github; its owner can ask for it")
    assert r.minted_with() == []
    failed, _ = r.call(arguments={"integration": "github-watson"})
    assert not failed and r.minted_with() == [{"permissions": READS, "repositories": ["acme-web"]}]


def test_a_lease_on_everything_is_never_the_answer_to_a_call_that_named_its_permissions(monkeypatch):
    """Two tools of a made-up toolset lease the same connection inside the few seconds a
    lease is kept: one on everything the agent holds, one on Read alone."""
    def granted(permissions):
        return lambda call: call.lease("github-ledger", permissions=permissions)["granted"]

    both = Toolset(name="probe", vendor="github", scope="github:read", description="", tools=(
        Tool("whole", "", {"type": "object"}, granted(None)), Tool("read", "", {"type": "object"}, granted([READ]))))
    r = room(monkeypatch, toolsets=(both,))
    r.grant("ledger", "github-ledger", [READ, WRITE])
    asked = [r.call(tool, toolset="probe")[1] for tool in ("whole", "read", "whole", "read")]
    assert asked == [[READ, WRITE], [READ], [READ, WRITE], [READ]]
    assert len(r.minted_with()) == 2  # each was taken once and then used again


def test_a_topology_push_says_which_agents_run_their_own_code(monkeypatch):
    r = room(monkeypatch)

    def stored():
        with r.ledger.session() as s:
            return {row.name: row.own_code for row in s.scalars(select(AgentRow))}

    assert stored() == {"ledger": True, "watson": False}
    # The next push is the whole truth again: an agent it no longer marks is no longer one.
    r.c.put("/topology", json={"agents": [{"name": "ledger", "team": "sre"}]}, headers=ADMIN)
    assert stored() == {"ledger": False}
    # The file `bab sync topology` reads says it the same way.
    assert [a["own_code"] for a in topology.agents({"agents": [
        {"name": "ledger", "team": "sre", "own_code": True}, {"name": "watson", "team": "sre"}]})] == [True, False]


def test_an_agents_table_born_without_the_column_gains_it(tmp_path):
    from sqlalchemy import create_engine, inspect, text

    url = f"sqlite+pysqlite:///{tmp_path / 'bab.db'}"
    Ledger(url)
    engine = create_engine(url)
    with engine.begin() as conn:
        conn.execute(text("ALTER TABLE agents DROP COLUMN own_code"))
        conn.execute(text("INSERT INTO agents (name, team, updated_at) VALUES ('ledger', 'sre', '2026-10-27 12:00:00')"))
    with Ledger(url).session() as s:
        assert "own_code" in {col["name"] for col in inspect(engine).get_columns("agents")}
        assert s.get(AgentRow, "ledger").own_code is False
