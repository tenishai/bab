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
    # The connection itself keeps no set: there is nothing to pick from, and the sentence says so.
    bare = gh.c.post("/integrations/github/scope-values", json={"agent": "ledger", "shape": REVIEW, "dimension": "repo"}, headers=OWNER)
    assert (bare.status_code, bare.json()["detail"]) == (409, (
        "the repos could not be read: github keeps no list of them (repositories): an admin or the agent's owner sets it on "
        "the connection first"))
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
    # Every repository is for Read alone: no change is asked for on such a set.
    gh.put("github-watson", vendor="github", parent="github", ceiling=["github_repos_read"], spec={"all_repositories": True})
    every = "github-watson is every repository, which is for Read alone: a change is asked for on a picked set of repositories"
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
        "in a repository")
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
        "requests in a repository")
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
