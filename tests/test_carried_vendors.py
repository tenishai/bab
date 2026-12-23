"""Scoped write access on the servers bab carries: GitHub, Jira, and a server a room connects.

The room of tests/test_service.py's carried tests (`connections_room`): the real minters
over stand-ins, and a stand-in server behind httpx that records what reached it. The
tests read what the carrier answered, what reached the server and with which credential,
what GitHub was asked to make a token for, and what the ledger wrote. The family itself
is in tests/test_carried.py.
"""

import json
from datetime import timedelta

import httpx
import pytest

from bab import catalogue
from bab.service.minters import GitHubMinter
from tests.test_service import ADMIN, OWNER, connections_room, grant

MINE = {"Authorization": "Bearer ledger-pod"}
GATEWAY = {"Authorization": "Bearer gateway-pod"}
WHY = "Ledger works on what its team asked for."
READ_TOKEN = {"actions": "read", "checks": "read", "contents": "read", "issues": "read", "metadata": "read",
              "pull_requests": "read"}
REVIEW_TOKEN = {**READ_TOKEN, "pull_requests": "write"}
OPEN_TOKEN = {**REVIEW_TOKEN, "contents": "write"}


class Carried:
    """A room that carries, with a server that answers every call and keeps what it was sent."""

    def __init__(self, monkeypatch):
        monkeypatch.setattr(GitHubMinter, "_jwt", lambda self, cfg: "app-jwt")
        self.c, self.clock, self.keys, _, self.ledger = connections_room(carries=True)
        self.seen: list[httpx.Request] = []

        class Answer(httpx.AsyncByteStream):
            async def __aiter__(self):
                yield b'{"jsonrpc": "2.0", "id": 7, "result": {"content": []}}'

        def server(request):
            self.seen.append(request)
            return httpx.Response(200, stream=Answer(), headers={"content-type": "application/json"})

        real = httpx.AsyncClient
        monkeypatch.setattr(httpx, "AsyncClient", lambda **kw: real(transport=httpx.MockTransport(server), **kw))

    def put(self, name, **body):
        r = self.c.put(f"/integrations/{name}", json=body, headers=ADMIN)
        assert r.status_code == 200, r.text
        return r.json()

    def check(self, integration, shape, scope, **more):
        out = self.c.post("/requests/check", json={"agent": "ledger", "integration": integration, "shape": shape,
                                                   "scope": scope, "reason": WHY, **more}, headers=OWNER)
        assert out.status_code == 200, out.text
        return out.json()

    def approved(self, integration, shape, scope, agent="ledger", **more) -> dict:
        """File a scoped request and approve it as it is: the grant as it is listed."""
        filed = self.c.post("/requests", json={"agent": agent, "integration": integration, "permissions": [shape],
                                               "scope": scope, "reason": WHY, **more}, headers=OWNER)
        assert filed.status_code == 201, filed.text
        out = self.c.post("/requests/decide", json={"ids": [filed.json()["id"]], "verdict": "approve"}, headers=ADMIN)
        assert out.status_code == 200 and out.json()["results"][0]["status"] == "approved", out.text
        return self.c.get(f"/agents/{agent}/grants", headers=OWNER).json()["grants"][-1]

    def call(self, at, tool, rid=7, **arguments):
        return self.post(at, {"jsonrpc": "2.0", "id": rid, "method": "tools/call",
                              "params": {"name": tool, "arguments": arguments}})

    def post(self, at, body):
        """One carried POST: the sentence it was refused with (None when it went on), and what went on."""
        before = len(self.seen)
        r = self.c.post(f"/mcp/{at}", json=body, headers=MINE)
        assert r.status_code == 200, r.text
        sent = self.seen[before:]
        if sent:
            return None, sent[0]
        answer = r.json()
        return (answer[0] if isinstance(answer, list) else answer)["error"]["message"], None

    def tokens(self) -> list[dict]:
        """What GitHub was asked to make each installation token for, oldest first."""
        return [body for _, url, body in self.c.app.state.github.calls if url.endswith("/access_tokens")]

    def events(self, kind):
        return [e["detail"] for e in self.c.get(f"/events?kind={kind}&order=asc", headers=ADMIN).json()["events"]]


# ---- github ----------------------------------------------------------------------------

REVIEW, OPEN = "github_pulls_review_in", "github_pulls_open_in"
INFRA, WEB = "acme/acme-infra", "acme/acme-web"


@pytest.fixture
def gh(monkeypatch):
    """GitHub connected, `ledger` reading its own repository set of two."""
    r = Carried(monkeypatch)
    r.put("github", vendor="github", ceiling=["github_repos_read"], spec={"name": "github", "installation_id": "777"})
    r.put("github-ledger", vendor="github", parent="github", ceiling=["github_repos_read"],
          spec={"name": "ledger's repositories", "repositories": [INFRA, WEB]})
    grant(r.c, "ledger", "github-ledger", ["github_repos_read"])
    return r


def comment(r, repo="acme-infra", owner="acme", at="github/write", tool="add_issue_comment", **more):
    return r.call(at, tool, owner=owner, repo=repo, issue_number=3, body="Looks right.", **more)


def test_a_repository_set_takes_githubs_two_changes_and_lists_its_own_repositories(gh):
    assert gh.c.get("/integrations", headers=ADMIN).json()["integrations"][1]["ceiling"] == ["github_repos_read", REVIEW, OPEN]
    found = gh.c.get("/integrations/github-ledger/shapes", headers=OWNER).json()["shapes"]
    assert [(s["shape"], s["label"], s["say"], s["offered"]) for s in found] == [
        (REVIEW, "Review pull requests in a repository", "Comment on and review pull requests in {repo}", True),
        (OPEN, "Open pull requests in a repository", "Create branches and commits and open pull requests in {repo}", True)]
    (repo,) = found[0]["dimensions"]
    assert (repo["name"], repo["values"], repo["required"], repo["max"], repo["when_absent"]) == (
        "repo", "listed", True, 3, "every repository in the agent's set")
    # The values are the agent's own repository set, as the row keeps it: GitHub is asked nothing.
    listed = gh.c.post("/integrations/github-ledger/scope-values", json={"agent": "ledger", "shape": REVIEW, "dimension": "repo"},
                       headers=OWNER)
    assert listed.status_code == 200 and listed.json() == {
        "integration": "github-ledger", "shape": REVIEW, "dimension": "repo", "truncated": False,
        "values": [{"value": INFRA, "label": ""}, {"value": WEB, "label": ""}]}
    found = gh.c.post("/integrations/github-ledger/scope-values", headers=OWNER,
                      json={"agent": "ledger", "shape": REVIEW, "dimension": "repo", "search": "WEB"}).json()
    assert found["values"] == [{"value": WEB, "label": ""}] and gh.tokens() == [] and gh.seen == []
    # The connection itself keeps no set: there is nothing to pick from, and no change is asked for on it.
    bare = gh.c.post("/integrations/github/scope-values", json={"agent": "ledger", "shape": REVIEW, "dimension": "repo"}, headers=OWNER)
    assert (bare.status_code, bare.json()["detail"]) == (409, (
        "the repos could not be read: github keeps no list of them (repositories): an admin or the agent's owner sets it on "
        "the connection first"))
    unset = "github keeps no set of repositories for a change to be within: it is asked for on an agent's own set"
    assert [s["why_not"] for s in gh.c.get("/integrations/github/shapes", headers=OWNER).json()["shapes"]] == [unset, unset]
    assert gh.check("github", REVIEW, {})["problems"] == [{"dimension": None, "sentence": unset}]
    # What a narrow request opens is each tool with its owner and repo held, said in one line each.
    out = gh.check("github-ledger", REVIEW, {"repo": [INFRA]})
    assert (out["ok"], out["flags"], out["said"]) == (True, [], f"Comment on and review pull requests in {INFRA}")
    assert [o["line"] for o in out["opens"]] == [f"add_issue_comment, with owner/repo {INFRA}",
                                                 f"pull_request_review_write, with owner/repo {INFRA}"]
    # A repository outside the set is not a value; a request that names none is flagged and can be filed.
    bad = gh.check("github-ledger", OPEN, {"repo": ["acme/secrets"]})
    assert bad["ok"] is False and bad["problems"][0]["sentence"].startswith("acme/secrets is not a repo this agent's access")
    wide = gh.check("github-ledger", OPEN, {})
    assert wide["ok"] and wide["flags"][0]["sentence"] == "no repo named: this request is for every repository in the agent's set"
    assert len(wide["opens"]) == 6 and wide["opens"][0]["arguments"] == [{"argument": "owner/repo", "any": True}]
    # Every repository is for Read alone, and names no set: no change is asked for on such a row.
    gh.put("github-watson", vendor="github", parent="github", ceiling=["github_repos_read"], spec={"all_repositories": True})
    every = "github-watson keeps no set of repositories for a change to be within: it is asked for on an agent's own set"
    assert [s["why_not"] for s in gh.c.get("/integrations/github-watson/shapes", headers=OWNER).json()["shapes"]] == [every, every]
    assert every in [p["sentence"] for p in gh.check("github-watson", REVIEW, {})["problems"]]


def test_a_scoped_call_goes_to_github_with_a_token_for_the_scoped_repositories_and_a_read_with_the_one_it_always_had(gh):
    grant_ = gh.approved("github-ledger", REVIEW, {"repo": [INFRA]})
    assert (grant_["kind"], grant_["said"]) == ("scoped", f"Comment on and review pull requests in {INFRA}")
    # The read lane and a read on the write lane: the agent's level on its whole set, as before the grant.
    assert gh.post("github", {"jsonrpc": "2.0", "id": 1, "method": "tools/list"})[1].headers["authorization"] == "Bearer ghs-1"
    said, sent = gh.call("github/write", "get_file_contents", owner="acme", repo="acme-web", path="README.md")
    assert said is None and sent.headers["authorization"] == "Bearer ghs-1" and "x-mcp-readonly" not in sent.headers
    assert gh.tokens() == [{"permissions": READ_TOKEN, "repositories": ["acme-infra", "acme-web"]}]
    # The comment goes on, signed in with a token made for the one repository and what a review needs.
    said, sent = comment(gh)
    assert said is None and sent.headers["authorization"] == "Bearer ghs-2"
    assert json.loads(sent.content)["params"] == {"name": "add_issue_comment", "arguments": {
        "owner": "acme", "repo": "acme-infra", "issue_number": 3, "body": "Looks right."}}
    assert gh.tokens()[1:] == [{"permissions": REVIEW_TOKEN, "repositories": ["acme-infra"]}]
    # It is a lease of its own on the books, and the change is on the record that is kept, under its grant.
    leases = gh.c.get("/leases", headers=ADMIN).json()["leases"]
    assert sorted((row["permissions"], row["via"]) for row in leases) == [(["github_pulls_review_in"], "proxy"),
                                                                         (["github_repos_read"], "proxy")]
    assert gh.events("tool.wrote") == [{"agent": "ledger", "via": "proxy", "integration": "github-ledger", "permission": REVIEW,
                                        "tool": "add_issue_comment", "outcome": "ok", "grant": grant_["id"]}]
    # Used again within the hour, the same two tokens: nothing more is asked of GitHub.
    assert comment(gh, tool="pull_request_review_write")[0] is None and comment(gh, owner="Acme", repo="Acme-Infra")[0] is None
    assert len(gh.tokens()) == 2 and [e["tool"] for e in gh.events("tool.wrote")][1:] == ["pull_request_review_write", "add_issue_comment"]
    # A read leaves no such row, and neither kind of row holds an argument.
    assert "Looks right" not in json.dumps(gh.events("tool.wrote") + gh.events("tool.called"))
    # A gateway that asks for a token to call GitHub itself is leased the read: the change is the carrier's to hold.
    lease = gh.c.post("/leases/for-agent", json={"agent": "ledger", "integration": "github"}, headers=GATEWAY).json()
    assert (lease["granted"], lease["refused"]) == (["github_repos_read"], [REVIEW])


def test_a_call_outside_the_scope_is_answered_in_a_sentence_and_github_is_asked_for_nothing(gh):
    gh.approved("github-ledger", REVIEW, {"repo": [INFRA]})
    may = f"this agent may comment on and review pull requests in {INFRA} only"
    base = "ledger may not call add_issue_comment on github"
    for arguments, says in (
            ({"repo": "acme-web"}, f"{base} with owner/repo acme/acme-web: {may}; its owner can ask for more"),
            ({"owner": "elsewhere"}, f"{base} with owner/repo elsewhere/acme-infra: {may}; its owner can ask for more"),
            ({"repo": None}, f"{base} without owner/repo, as text: {may}"),
            ({"repo": 42}, f"{base} without owner/repo, as text: {may}"),
            ({"repo": ["acme-infra"]}, f"{base} without owner/repo, as text: {may}")):
        assert comment(gh, **arguments) == (says, None), arguments
    # A tool's name read loosely is the same tool, held the same way; an argument named twice cannot be read.
    assert comment(gh, repo="acme-web", tool=" Add_Issue_Comment ")[0] == (
        f"ledger may not call  Add_Issue_Comment  on github with owner/repo acme/acme-web: {may}; its owner can ask for more")
    twice = ('{"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "add_issue_comment", "arguments": '
             '{"owner": "acme", "repo": "acme-infra", "Repo": "acme-web"}}}')
    r = gh.c.post("/mcp/github/write", content=twice, headers={**MINE, "Content-Type": "application/json"})
    assert r.json()["error"]["message"] == "this call to github cannot be read against its tool rules"
    # The other change, which no scope of the agent's opens, and a change asked for on the lane that reads.
    assert gh.call("github/write", "create_branch", owner="acme", repo="acme-infra", branch="fix")[0] == (
        "ledger may not call create_branch on github: no approved change opens it; its owner can ask for Open pull requests "
        "in a repository, or for github_pulls_write whole")
    assert comment(gh, at="github")[0] == f"{base} here: a change is made on the lane that writes"
    # A call under a scope is sent by itself; beside a method that calls no tool it goes on.
    one = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "add_issue_comment", "arguments": {
        "owner": "acme", "repo": "acme-infra", "issue_number": 3, "body": "x"}}}
    two = {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "get_me", "arguments": {}}}
    assert gh.post("github/write", [one, two])[0] == (
        "add_issue_comment on github is called under an approved change, in a request of its own: send it apart from other "
        "tool calls")
    # Nothing reached GitHub's server, no token was made for a change, and each refusal is on record as one.
    assert gh.seen == [] and [t["permissions"] for t in gh.tokens()] == [READ_TOKEN]
    assert {e["outcome"] for e in gh.events("tool.called")} == {"refused"} and gh.events("tool.wrote") == []
    assert gh.post("github/write", [one, {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}])[0] is None


def test_scopes_are_read_for_every_call_so_a_grant_that_ended_opens_nothing_and_the_other_still_works(gh):
    first = gh.approved("github-ledger", REVIEW, {"repo": [INFRA]})
    second = gh.approved("github-ledger", REVIEW, {"repo": [WEB]}, days=1)
    assert comment(gh)[0] is None and comment(gh, repo="acme-web")[0] is None
    # One token for the shape, for the repositories its scopes in force name.
    assert gh.tokens()[-1] == {"permissions": REVIEW_TOKEN, "repositories": ["acme-infra", "acme-web"]}
    # One of the two is taken back: its repository is closed on the next call, and the other is not.
    assert gh.c.delete(f"/grants/{first['id']}", headers=ADMIN).status_code == 200
    assert comment(gh)[0] == (f"ledger may not call add_issue_comment on github with owner/repo {INFRA}: this agent may comment "
                              f"on and review pull requests in {WEB} only; its owner can ask for more")
    said, sent = comment(gh, repo="acme-web")
    assert said is None and gh.tokens()[-1] == {"permissions": REVIEW_TOKEN, "repositories": ["acme-web"]}
    assert gh.events("tool.wrote")[-1]["grant"] == second["id"]
    # The other runs out while its token is still good: the ledger is read for the call, not the token.
    made = len(gh.tokens())
    gh.clock["now"] += timedelta(minutes=30)
    assert comment(gh, repo="acme-web")[0] is None and len(gh.tokens()) == made
    with gh.ledger.session() as s:
        from bab.service.ledger import GrantRow
        s.get(GrantRow, second["id"]).expires_at = "2026-10-27T12:31:00Z"
        s.commit()
    gh.clock["now"] += timedelta(minutes=2)
    assert comment(gh, repo="acme-web")[0] == (
        "ledger may not call add_issue_comment on github: no approved change opens it; its owner can ask for Review pull "
        "requests in a repository, or for github_pulls_review and github_pulls_write whole")
    assert len(gh.tokens()) == made and sent is not None


def test_an_agent_that_holds_only_a_scoped_change_reaches_the_server_with_the_token_made_for_it(gh):
    for g in gh.c.get("/agents/ledger/grants", headers=OWNER).json()["grants"]:
        assert gh.c.delete(f"/grants/{g['id']}", headers=ADMIN).status_code == 200
    gh.approved("github-ledger", OPEN, {"repo": [WEB]})
    # The server's greeting and its list of tools are sent with the token made for the scope: it reads nothing else.
    said, sent = gh.post("github/write", {"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    assert said is None and sent.headers["authorization"] == "Bearer ghs-1"
    said, sent = gh.call("github/write", "create_pull_request", owner="acme", repo="acme-web", title="Fix", head="fix", base="main")
    assert said is None and sent.headers["authorization"] == "Bearer ghs-1"
    assert gh.tokens() == [{"permissions": OPEN_TOKEN, "repositories": ["acme-web"]}]
    assert gh.call("github/write", "push_files", owner="acme", repo="acme-infra", branch="fix", files=[], message="m")[0].startswith(
        "ledger may not call push_files on github with owner/repo acme/acme-infra")
    # A tool no change names is not sent on for an agent that holds only changes: one the server lists
    # tomorrow is closed until a change names it, on the lane that writes.
    for tool in ("merge_pull_request", "a_tool_added_later", "get_file_contents"):
        assert gh.call("github/write", tool, owner="acme", repo="acme-web")[0] == (
            f"ledger may not call {tool} on github: it holds only approved changes there, and no change names this tool")
    # A tool the connection lists as reading only is still carried, with the token made for the scope.
    listed = gh.c.put("/integrations/github/rules", json={"tools": {"read": ["get_file_contents", {"name": "list_commits"}]}},
                      headers=ADMIN)
    assert listed.status_code == 200, listed.text
    said, sent = gh.call("github/write", "Get_File_Contents", owner="acme", repo="acme-web", path="README.md")
    assert said is None and sent.headers["authorization"] == "Bearer ghs-1"
    assert gh.call("github/write", "list_commits", owner="acme", repo="acme-web")[0] is None
    assert gh.call("github/write", "merge_pull_request", owner="acme", repo="acme-web")[0].endswith("no change names this tool")
    assert gh.tokens() == [{"permissions": OPEN_TOKEN, "repositories": ["acme-web"]}]
    # The lane that reads only is as it was: the server is asked to change nothing there.
    said, sent = gh.call("github", "a_tool_added_later", owner="acme", repo="acme-web")
    assert said is None and sent.headers["x-mcp-readonly"] == "true"
    # The repository leaves the agent's set: the scope names nothing the set has, so no token is made and nothing is carried.
    gh.put("github-ledger", vendor="github", parent="github", ceiling=["github_repos_read"],
           spec={"name": "ledger's repositories", "repositories": [INFRA]})
    r = gh.c.post("/mcp/github/write", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, headers=MINE)
    assert (r.status_code, r.json()["error"]["message"]) == (403, "no permission on github")
    assert len(gh.tokens()) == 1 and gh.events("lease.refused")[-1]["permissions"] == [OPEN]


def test_a_grant_of_a_whole_github_level_opens_what_it_always_opened(gh):
    """A grant made before the shapes: its token is the level's, on the agent's whole
    repository set, on both lanes; the carrier holds none of its calls to a scope and
    writes no `tool.wrote` for them."""
    gh.put("github-ledger", vendor="github", parent="github", spec={"name": "set", "repositories": [INFRA, WEB]},
           ceiling=["github_repos_read", "github_pulls_review", "github_pulls_write"])
    grant(gh.c, "ledger", "github-ledger", ["github_pulls_review"])
    for repo in ("acme-infra", "acme-web"):
        said, sent = comment(gh, repo=repo)
        assert said is None and sent.headers["authorization"] == "Bearer ghs-1"
    assert gh.tokens() == [{"permissions": REVIEW_TOKEN, "repositories": ["acme-infra", "acme-web"]}]
    assert gh.events("tool.wrote") == []
    # What Review never opened is now answered here, in a sentence, where GitHub used to refuse the token.
    assert gh.call("github/write", "create_branch", owner="acme", repo="acme-infra", branch="fix")[0].startswith(
        "ledger may not call create_branch on github: no approved change opens it")
    grant(gh.c, "ledger", "github-ledger", ["github_pulls_write"])
    said, sent = gh.call("github/write", "create_branch", owner="acme", repo="acme-web", branch="fix")
    assert said is None and gh.tokens()[-1] == {"permissions": OPEN_TOKEN, "repositories": ["acme-infra", "acme-web"]}
    assert gh.events("tool.wrote") == []


# ---- jira ------------------------------------------------------------------------------

JIRA = "atlassian_jira_project_write"
JIRA_READ, JIRA_WRITE = "atlassian_area_jira_read", "atlassian_jira_issues_write"
# The rules a room sends for the connection: the reads open every tool that is not named, the
# writing level the four tools that write, and nothing the tools that run any operation by its name.
JIRA_RULES = {"default": [JIRA_READ, "atlassian_all_read"],
              "tools": {**{tool: [JIRA_WRITE] for tool in ("createJiraIssue", "addOrEditJiraIssueComment", "editJiraIssue",
                                                           "transitionJiraIssue")},
                        "executeWrite": [], "executeDestructive": []}}
JIRA_SIGN = {"createJiraIssue": {"summary": {"before": "[{agent}] ", "once": True}, "contentFormat": {"value": "markdown"}},
             "addOrEditJiraIssueComment": {"commentBody": {"before": "{agent}: "}}}
SITE = "acme.atlassian.net"


@pytest.fixture
def jira(monkeypatch):
    """Atlassian connected with one account, its rules and its signing, `ledger` reading Jira."""
    r = Carried(monkeypatch)
    r.put("atlassian", vendor="atlassian", ceiling=["atlassian_all_read", JIRA_READ],
          credential={"email": "bot@example.com", "token": "atl-s3cret"}, spec={"tool_rules": JIRA_RULES, "sign": JIRA_SIGN})
    grant(r.c, "ledger", "atlassian", [JIRA_READ])
    return r


def issue(r, project="OPS", **more):
    return r.call("atlassian", "createJiraIssue", cloudId=SITE, projectKey=project, issueType="Task", summary="Rotate the key",
                  **more)


def on_issue(r, tool, key, **more):
    return r.call("atlassian", tool, cloudId=SITE, issueIdOrKey=key, **more)


def test_work_on_jira_issues_is_one_change_asked_for_by_project_and_by_what_is_done(jira):
    (shape,) = jira.c.get("/integrations/atlassian/shapes", headers=OWNER).json()["shapes"]
    assert (shape["shape"], shape["label"], shape["say"], shape["offered"]) == (
        JIRA, "Work on the issues of a Jira project", "Work on issues of {project}: {action}", True)
    project, action = shape["dimensions"]
    assert {k: project[k] for k in ("name", "required", "values", "max", "pattern", "example")} == {
        "name": "project", "required": True, "values": "pattern", "max": 3, "pattern": {"regex": "^[A-Z][A-Z0-9_]{1,9}$"},
        "example": "OPS"}
    assert (action["values"], action["enum"], action["required"], action["when_absent"]) == (
        "enum", ["create", "comment", "edit", "transition"], False, "create, comment, edit and transition")
    # A project is written, not listed; what is done is one of four.
    values = lambda dimension: jira.c.post("/integrations/atlassian/scope-values", headers=OWNER,
                                           json={"agent": "ledger", "shape": JIRA, "dimension": dimension})
    assert values("project").status_code == 422 and "project is written, not picked from a list." in values("project").json()["detail"]
    assert [v["value"] for v in values("action").json()["values"]] == ["create", "comment", "edit", "transition"]
    out = jira.check("atlassian", JIRA, {"project": ["OPS"], "action": ["create", "comment"]})
    assert (out["ok"], out["flags"], out["said"]) == (True, [], "Work on issues of OPS: create and comment")
    assert [o["line"] for o in out["opens"]] == ["createJiraIssue, with projectKey OPS; parent like OPS-123 when it is given",
                                                 "addOrEditJiraIssueComment, with issueIdOrKey like OPS-123"]
    # A key in another form is not a project; a request that names none is flagged and can be filed.
    for bad in ("ops", "OPS-12", "O"):
        assert jira.check("atlassian", JIRA, {"project": [bad]})["problems"] == [{"dimension": "project", "sentence": (
            f"project {bad} cannot be asked for: it is not written the way this change takes it. One looks like OPS")}]
    assert jira.check("atlassian", JIRA, {"project": ["OPS"], "action": ["delete"]})["problems"][0]["sentence"] == (
        "action is one of create, comment, edit, transition, not delete")
    wide = jira.check("atlassian", JIRA, {})
    assert wide["ok"] and len(wide["opens"]) == 4
    assert wide["flags"][0]["sentence"] == "no project named: this request is for every project the connection's account can change"
    # The level that writes every project is in the catalogue beside it, and not hidden there.
    rows = {p["name"]: (p["hidden"], p.get("shape")) for g in jira.c.get("/catalogue/atlassian", headers=OWNER).json()["groups"]
            for p in g["permissions"]}
    assert rows[JIRA_WRITE] == (False, None) and rows[JIRA] == (False, True)


def test_a_jira_call_is_held_to_the_projects_and_the_actions_that_were_approved_and_is_still_signed(jira):
    held = jira.approved("atlassian", JIRA, {"project": ["OPS"], "action": ["create", "comment"]})
    base, may = "ledger may not call {} on atlassian", "this agent may work on issues of OPS: create and comment only"
    # A new issue in the project: it goes on with the account's sign-in, signed with the agent's name.
    said, sent = issue(jira, description="The old one leaked.")
    assert said is None and sent.headers["authorization"].startswith("Basic ")
    assert json.loads(sent.content)["params"]["arguments"] == {
        "cloudId": SITE, "projectKey": "OPS", "issueType": "Task", "summary": "[ledger] Rotate the key",
        "description": "The old one leaked.", "contentFormat": "markdown"}
    assert jira.events("tool.wrote") == [{"agent": "ledger", "via": "proxy", "integration": "atlassian", "permission": JIRA,
                                          "tool": "createJiraIssue", "outcome": "ok", "grant": held["id"]}]
    # One lease, as before: the account is the same one whatever the agent holds.
    assert [row["permissions"] for row in jira.c.get("/leases", headers=ADMIN).json()["leases"]] == [[JIRA_READ, JIRA]]
    # Another project, no project, and a project that is not text.
    create = base.format("createJiraIssue")
    assert issue(jira, "SEC")[0] == f"{create} with projectKey SEC: {may}; its owner can ask for more"
    assert jira.call("atlassian", "createJiraIssue", cloudId=SITE, summary="x")[0] == f"{create} without projectKey, as text: {may}"
    assert issue(jira, ["OPS"])[0] == f"{create} without projectKey, as text: {may}"
    # A parent, when one is named, is an issue of an approved project.
    assert issue(jira, parent="OPS-7")[0] is None
    assert issue(jira, parent="SEC-7")[0] == (f"{create} with parent SEC-7: {may}; a parent is named by its key, as in OPS-123, and "
                                              "is an issue of a project that was approved")
    # A comment names its issue by its key: the key of another project, the issue's number and a link are not held.
    comment_on = base.format("addOrEditJiraIssueComment")
    key = "an issue is named by its key, as in OPS-123: its number alone or a link cannot be held to a project"
    said, sent = on_issue(jira, "addOrEditJiraIssueComment", "OPS-12", commentBody="Done.")
    assert said is None and json.loads(sent.content)["params"]["arguments"]["commentBody"] == "ledger: Done."
    for bad in ("SEC-12", "10042", f"https://{SITE}/browse/OPS-12", "OPS-12/comment", "ops-12", "OPS-0", " OPS-12"):
        assert on_issue(jira, "addOrEditJiraIssueComment", bad, commentBody="x")[0] == (
            f"{comment_on} with issueIdOrKey {bad}: {may}; {key}"), bad
    assert jira.call("atlassian", "addOrEditJiraIssueComment", cloudId=SITE, commentBody="x")[0] == (
        f"{comment_on} without issueIdOrKey, as text: {may}")
    # What was not asked for is not open: editing and moving an issue, in the project or out of it.
    for tool in ("editJiraIssue", "transitionJiraIssue"):
        assert on_issue(jira, tool, "OPS-12")[0] == f"{base.format(tool)}: {may}; its owner can ask for more"
    # A tool the connection's rules name for nobody stays closed, and a read is carried as it was.
    assert jira.call("atlassian", "executeWrite", name="createIssue", cloudId=SITE, inputs={})[0] == base.format("executeWrite")
    assert jira.call("atlassian", "getJiraIssue", cloudId=SITE, issueIdOrKey="SEC-1")[0] is None
    assert [e["tool"] for e in jira.events("tool.wrote")] == ["createJiraIssue", "createJiraIssue", "addOrEditJiraIssueComment"]
    # A second grant opens the rest for the same project, and each call is made under the grant that opens it.
    more = jira.approved("atlassian", JIRA, {"project": ["OPS", "WEB"], "action": ["edit", "transition"]})
    assert on_issue(jira, "transitionJiraIssue", "WEB-3", targetStatus={"name": "Done"})[0] is None
    assert jira.events("tool.wrote")[-1]["grant"] == more["id"]
    assert on_issue(jira, "addOrEditJiraIssueComment", "WEB-3", commentBody="x")[0].startswith(f"{comment_on} with issueIdOrKey WEB-3")
    # Taken back, it closes on the next call; the first grant still opens what it opened.
    assert jira.c.delete(f"/grants/{more['id']}", headers=ADMIN).status_code == 200
    assert on_issue(jira, "transitionJiraIssue", "WEB-3")[0] == f"{base.format('transitionJiraIssue')}: {may}; its owner can ask for more"
    assert issue(jira)[0] is None


def test_the_jira_level_that_wrote_every_project_still_does_for_a_grant_that_names_it(jira):
    jira.put("atlassian", vendor="atlassian", ceiling=["atlassian_all_read", JIRA_READ, JIRA_WRITE],
             spec={"tool_rules": JIRA_RULES, "sign": JIRA_SIGN})
    create = "ledger may not call createJiraIssue on atlassian"
    # No scope and no level: the sentence names what its owner can ask for.
    assert issue(jira)[0] == f"{create}: no approved change opens it; its owner can ask for Work on the issues of a Jira project"
    grant(jira.c, "ledger", "atlassian", [JIRA_WRITE])
    for project in ("OPS", "SEC"):
        said, sent = issue(jira, project)
        assert said is None and json.loads(sent.content)["params"]["arguments"]["summary"] == "[ledger] Rotate the key"
    assert on_issue(jira, "editJiraIssue", "10042")[0] is None
    assert jira.events("tool.wrote") == [] and len(jira.events("tool.called")) == 4
    # A connection with no rules yet opens no tool, under a level or under a scope.
    jira.put("atlassian", vendor="atlassian", ceiling=["atlassian_all_read", JIRA_READ, JIRA_WRITE], spec={})
    jira.approved("atlassian", JIRA, {"project": ["OPS"]})
    assert issue(jira)[0] == "atlassian has no tool rules yet, so ledger may not call createJiraIssue on it"


# ---- a server a room connects -----------------------------------------------------------

CALL, MCP_READ, MCP_WRITE = "mcp_tools_call", "mcp_tools_read", "mcp_tools_write"
PAY_RULES = {"default": [MCP_WRITE], "tools": {"list_things": [MCP_READ, MCP_WRITE], "drop_everything": []}}
PAY_TOOLS = {"read": ["list_things"], "write": [{"name": "create_thing", "description": "Make a thing"}, "update_thing",
                                                 "drop_everything"]}


@pytest.fixture
def pay(monkeypatch):
    """One server a room connected, with its rules and the tools it marks as changing something; `ledger` reads it."""
    r = Carried(monkeypatch)
    r.put("pay", vendor="mcp", ceiling=[MCP_READ], credential={"token": "tok-pay"},
          spec={"url": "https://mcp.pay.example", "tool_rules": PAY_RULES, "tools": PAY_TOOLS})
    grant(r.c, "ledger", "pay", [MCP_READ])
    return r


def test_a_servers_tools_are_asked_for_by_name_and_every_request_says_their_arguments_are_not_held(pay):
    (shape,) = pay.c.get("/integrations/pay/shapes", headers=OWNER).json()["shapes"]
    assert (shape["shape"], shape["label"], shape["say"], shape["offered"]) == (CALL, "Call named tools", "Call {tool}", True)
    # The tools listed are the ones the connection keeps as changing something, as the room sent them.
    listed = pay.c.post("/integrations/pay/scope-values", json={"agent": "ledger", "shape": CALL, "dimension": "tool"}, headers=OWNER)
    assert listed.json()["values"] == [{"value": "create_thing", "label": "Make a thing"}, {"value": "update_thing", "label": ""},
                                       {"value": "drop_everything", "label": ""}]
    out = pay.check("pay", CALL, {"tool": ["create_thing"]})
    unheld = {"dimension": None, "sentence": "arguments are not constrained: each tool named may be called with any arguments"}
    assert (out["ok"], out["said"], out["flags"], out["suggestions"]) == (True, "Call create_thing", [unheld], [])
    assert out["opens"] == [{"tool": "create_thing", "arguments": [], "line": "create_thing, with any arguments"}]
    # A tool the server does not list as changing something is not a value; a wide request is flagged as wide too.
    assert pay.check("pay", CALL, {"tool": ["list_things"]})["problems"][0]["sentence"].startswith(
        "list_things is not a tool this agent's access on pay can change")
    wide = pay.check("pay", CALL, {})
    assert [f["sentence"] for f in wide["flags"]] == ["no tool named: this request is for every tool the server offers",
                                                      "no reason given for the wider scope", unheld["sentence"]]
    # The flag is on the request its reviewer reads, and on the grant.
    filed = pay.c.post("/requests", json={"agent": "ledger", "integration": "pay", "permissions": [CALL],
                                          "scope": {"tool": ["create_thing"]}, "reason": WHY}, headers=OWNER)
    assert filed.status_code == 201 and filed.json()["flags"] == [unheld]
    assert pay.c.get("/requests", headers=ADMIN).json()["requests"][0]["flags"] == [unheld]
    # A server the room sent no list for has nothing to pick from, and a list is saved only in its shape.
    pay.put("bare", vendor="mcp", ceiling=[MCP_READ], credential={"token": "tok-bare"}, spec={"url": "https://mcp.bare.example"})
    none = pay.c.post("/integrations/bare/scope-values", json={"agent": "ledger", "shape": CALL, "dimension": "tool"}, headers=OWNER)
    assert (none.status_code, none.json()["detail"]) == (409, (
        "the tools could not be read: bare keeps no list of them (tools.write): an admin or the agent's owner sets it on the "
        "connection first"))
    for bad, says in (({"write": "create_thing"}, "tools.write is a list of at most 2000 tools"),
                      ({"all": []}, "tools is an object with read and write and nothing else"),
                      ({"write": [{"name": "x", "arguments": {}}]}, "tools.write names each tool as text of at most 128 characters")):
        r = pay.c.put("/integrations/bare", json={"vendor": "mcp", "ceiling": [MCP_READ], "spec": {"url": "https://x.example", "tools": bad}},
                      headers=ADMIN)
        assert r.status_code == 422 and says in r.json()["detail"], bad


def test_what_a_listing_says_a_change_opens_and_that_it_is_custom_is_a_contract_the_room_reads(pay):
    """The room renders a request and a grant from these keys: `opens[].tool` (with `*` for
    every tool of a named-tools change left open) and `custom` on the row of a custom change."""
    def rows():
        return ({r["id"]: r for r in pay.c.get("/requests?status=all", headers=ADMIN).json()["requests"]},
                {g["request_id"]: g for g in pay.c.get("/agents/ledger/grants", headers=OWNER).json()["grants"]})

    def ask(integration, shape, scope, **more):
        filed = pay.c.post("/requests", json={"agent": "ledger", "integration": integration, "permissions": [shape],
                                              "scope": scope, "reason": WHY, **more}, headers=OWNER)
        assert filed.status_code == 201, filed.text
        return filed.json()

    one = ask("pay", CALL, {"tool": ["create_thing", "update_thing"]})
    every = ask("pay", CALL, {}, widened_because="Ledger runs the whole of the pay runbook.")
    named = [{"tool": "create_thing", "arguments": [], "line": "create_thing, with any arguments"},
             {"tool": "update_thing", "arguments": [], "line": "update_thing, with any arguments"}]
    whole = [{"tool": "*", "arguments": [], "line": "every tool, with any arguments"}]
    # The answer to filing, the queue and, once approved, the grant: the same entries, a tool by its name.
    assert (one["opens"], every["opens"]) == (named, whole) and "custom" not in one
    requests, _ = rows()
    assert (requests[one["id"]]["opens"], requests[every["id"]]["opens"]) == (named, whole)
    # A custom change says so on its own row, whichever family holds it.
    pay.put("aws-prod", vendor="aws", ceiling=["aws_inventory_read"], spec={"role_arn": "arn:aws:iam::123456789012:role/Room"})
    custom = ask("aws-prod", "aws_custom_change", {"action": ["route53:ChangeResourceRecordSets"],
                                                   "resource": ["arn:aws:route53:::hostedzone/Z0123456789ABCDEFGHIJ"]})
    assert custom["custom"] is True and rows()[0][custom["id"]]["custom"] is True
    decided = pay.c.post("/requests/decide", json={"ids": [one["id"], every["id"], custom["id"]], "verdict": "approve"},
                         headers=ADMIN).json()["results"]
    assert [d["status"] for d in decided] == ["approved"] * 3
    requests, grants = rows()
    assert (grants[one["id"]]["opens"], grants[every["id"]]["opens"]) == (named, whole)
    assert grants[custom["id"]]["custom"] is True and requests[custom["id"]]["custom"] is True
    assert "custom" not in grants[one["id"]] and "custom" not in requests[every["id"]]


def test_the_shapes_route_says_each_shapes_family_its_tools_and_where_an_agent_asks(gh):
    cat = catalogue.load("catalogues/room.yaml")
    found = gh.c.get("/integrations/github-ledger/shapes", headers=OWNER).json()
    assert "ask_on" not in found
    assert [(s["shape"], s["family"], s["tools"]) for s in found["shapes"]] == [
        (name, "carried", list(cat.action(name).shape.bind["tools"])) for name in (REVIEW, OPEN)]
    assert all(s["tools"] and "tools_named_by" not in s and "ask_on" not in s for s in found["shapes"])
    # A change whose tools are the scope's own values names the dimension, and lists none.
    gh.put("pay", vendor="mcp", ceiling=["mcp_tools_read"], credential={"token": "tok-pay"}, spec={"url": "https://mcp.pay.example"})
    (named,) = gh.c.get("/integrations/pay/shapes", headers=OWNER).json()["shapes"]
    assert (named["family"], named["tools"], named["tools_named_by"]) == ("carried", [], "tool")
    # The other families say theirs.
    gh.put("aws-prod", vendor="aws", ceiling=["aws_inventory_read"], spec={"role_arn": "arn:aws:iam::123456789012:role/Room"})
    assert [(s["family"], "tools" in s) for s in gh.c.get("/integrations/aws-prod/shapes", headers=OWNER).json()["shapes"]] == [
        ("aws", False), ("aws", False)]
    # The connection keeps no set. With an agent named, the answer says which set that agent asks on.
    lead = "github keeps no set of repositories for a change to be within"
    plain = gh.c.get("/integrations/github/shapes", headers=OWNER).json()
    assert "ask_on" not in plain and {s["why_not"] for s in plain["shapes"]} == {f"{lead}: it is asked for on an agent's own set"}
    mine = gh.c.get("/integrations/github/shapes?agent=ledger", headers=OWNER).json()
    assert mine["ask_on"] == "github-ledger"
    assert [(s["offered"], s["why_not"], s["ask_on"]) for s in mine["shapes"]] == [
        (False, f"{lead}: for ledger it is asked for on github-ledger", "github-ledger")] * 2
    # An agent with no set there yet is told so, and a row that is asked on itself names no other.
    none = gh.c.get("/integrations/github/shapes?agent=watson", headers=OWNER).json()
    assert none["ask_on"] is None and {s["why_not"] for s in none["shapes"]} == {
        f"{lead}: watson has no set of its own under github yet"}
    own = gh.c.get("/integrations/github-ledger/shapes?agent=ledger", headers=OWNER).json()
    assert own["ask_on"] is None and all(s["offered"] and "ask_on" not in s for s in own["shapes"])


def test_a_named_tool_is_called_under_its_grant_and_every_other_tool_is_as_it_was(pay):
    held = pay.approved("pay", CALL, {"tool": ["create_thing"]})
    said, sent = pay.call("pay", "create_thing", name="A thing", anything={"at": "all"})
    assert said is None and sent.headers["authorization"] == "Bearer tok-pay"
    assert pay.events("tool.wrote") == [{"agent": "ledger", "via": "proxy", "integration": "pay", "permission": CALL,
                                         "tool": "create_thing", "outcome": "ok", "grant": held["id"]}]
    # A tool's name read loosely is the same tool; another tool that writes is not open; one named for nobody stays shut.
    assert pay.call("pay", " Create_Thing ")[0] is None
    assert pay.call("pay", "update_thing")[0] == (
        "ledger may not call update_thing on pay: this agent may call create_thing only; its owner can ask for more")
    assert pay.call("pay", "drop_everything")[0] == "ledger may not call drop_everything on pay"
    # A read tool is carried as it was, under no grant; a gateway that asks for the token is leased the read's.
    assert pay.call("pay", "list_things")[0] is None and len(pay.events("tool.wrote")) == 2
    lease = pay.c.post("/leases/for-agent", json={"agent": "ledger", "integration": "pay"}, headers=GATEWAY).json()
    assert (lease["granted"], lease["refused"]) == ([MCP_READ], [CALL])
    # Taken back, the tool is closed on the next call, with the sentence it always had.
    assert pay.c.delete(f"/grants/{held['id']}", headers=ADMIN).status_code == 200
    assert pay.call("pay", "create_thing")[0] == "ledger may not call create_thing on pay"
    # A request left open, once approved, opens every tool the rules do not name for nobody.
    wide = pay.approved("pay", CALL, {}, widened_because="It runs the whole workflow.")
    assert pay.call("pay", "update_thing")[0] is None and pay.events("tool.wrote")[-1]["grant"] == wide["id"]
    assert pay.call("pay", "drop_everything")[0] == "ledger may not call drop_everything on pay"


def test_every_tool_still_opens_every_tool_for_a_grant_that_names_it(pay):
    pay.put("pay", vendor="mcp", ceiling=[MCP_READ, MCP_WRITE], spec={"url": "https://mcp.pay.example", "tool_rules": PAY_RULES})
    grant(pay.c, "ledger", "pay", [MCP_WRITE])
    for tool in ("create_thing", "update_thing", "list_things"):
        assert pay.call("pay", tool)[0] is None
    assert pay.call("pay", "drop_everything")[0] == "ledger may not call drop_everything on pay"
    assert pay.events("tool.wrote") == [] and len(pay.events("tool.called")) == 4
    # A connection with no rules sends every call on, as it did; a tool a scope names there is made under its grant.
    pay.put("free", vendor="mcp", ceiling=[MCP_READ], credential={"token": "tok-free"},
            spec={"url": "https://mcp.free.example", "tools": {"write": ["create_thing"]}})
    grant(pay.c, "ledger", "free", [MCP_READ])
    assert pay.call("free", "anything_at_all")[0] is None
    held = pay.approved("free", CALL, {"tool": ["create_thing"]})
    assert pay.call("free", "create_thing")[0] is None and pay.call("free", "anything_at_all")[0] is None
    assert pay.events("tool.wrote") == [{"agent": "ledger", "via": "proxy", "integration": "free", "permission": CALL,
                                         "tool": "create_thing", "outcome": "ok", "grant": held["id"]}]
