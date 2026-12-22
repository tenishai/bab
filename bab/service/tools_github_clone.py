"""github-clone: a short-lived token that an agent which runs its own code clones with.

An agent the room builds reads GitHub through its tools. An agent that runs its own
code runs git itself, and git over HTTPS asks for a credential. This toolset has one
tool, `clone_token`, which hands that agent a GitHub App installation token that reads
and does nothing else:

- the lease behind it names the Read permission alone, whatever else the agent holds on
  the connection, so the minter narrows the token to what Read opens and to the
  repositories of the row it is for (minters.py `GitHubMinter.mint`);
- the lease's answer is checked before anything is handed over: it has to say Read and
  nothing more;
- the toolset names its audience (`own-code`), so the room shows it to such an agent
  alone and the wire holds every call to it (tools.py `mount`).

The token is in the tool's answer and nowhere else: no log line, no event. Nothing is
changed at GitHub, so the call leaves no `tool.wrote` row.
"""

from __future__ import annotations

import json
import re
import time
import urllib.parse
from typing import Any

import httpx

from bab.catalogue import Catalogue
from bab.service.rest import _lacking, _listed, _named, _sending
from bab.service.tools import (
    OWN_CODE,
    Call,
    Failed,
    Invalid,
    Refused,
    Tool,
    Toolset,
    ToolsetError,
)

NAME = "github-clone"
VENDOR = "github"
READ_SCOPE = "github:read"
# The one permission that opens the tool, and the only one its lease ever names.
PERMISSION = "github_repos_read"
OPENED_BY = (PERMISSION,)
TOOL = "clone_token"
TASK = "git clone"  # what the lease's ledger row says it was for
USERNAME = "x-access-token"  # the user name GitHub takes an installation token under
REPOSITORIES_SHOWN = 100
TIMEOUT_SEC = 10.0
MAX_BYTES = 4 * 1024 * 1024
# Set by the tests: what stands in for GitHub behind httpx. None outside them.
TRANSPORT: httpx.BaseTransport | None = None
_clock = time.monotonic

_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_HOST_RE = re.compile(r"^(?=.{1,253}$)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$")


class _NotListed(Exception):
    """GitHub did not say which repositories the token opens: one short reason."""


def ready(cat: Catalogue | None = None) -> None:
    """Whether this toolset can run here: the catalogue has to have the permission that
    opens it, as a GitHub one, or no agent could ever be granted it."""
    if cat is None:
        return
    action = cat.action(PERMISSION)
    if action is None or action.vendor != VENDOR:
        raise ToolsetError(f"BAB_TOOLS names {NAME}, and the catalogue has no GitHub permission {PERMISSION}, "
                           "which is what opens it")


def reading_row(call: Call) -> dict:
    """The GitHub row the token is for: the one the agent holds Read on, or the one of
    those it names as `integration` when it holds Read on several. A row is asked for a
    lease only when the agent holds Read there."""
    asked = call.arguments.get("integration")
    if asked is not None and (not isinstance(asked, str) or not _ID_RE.match(asked.strip())):
        raise Invalid("integration is the name the room knows a GitHub connection by: letters, digits, dots, "
                      "dashes and underscores, at most 64")
    reading = [row for row in call.held(VENDOR) if PERMISSION in row["expanded"]]
    what = f"{NAME}.{TOOL}"
    if asked is not None:
        hit = next((row for row in reading if row["id"] == asked.strip()), None)
        if hit is None:
            raise _lacking(call.catalogue, what, OPENED_BY, f"GitHub connection {asked.strip()}")
        return hit
    if not reading:
        raise _lacking(call.catalogue, what, OPENED_BY, "any GitHub connection")
    if len(reading) > 1:
        raise Refused(f"{call.agent} holds {PERMISSION} on more than one GitHub connection, so name one as "
                      f"integration: {_listed(reading)}")
    return reading[0]


def git_host(api: Any) -> str:
    """The host git clones from, read from the API address a lease carries: github.com
    for `https://api.github.com`, `<name>` for `https://api.<name>`, and the host itself
    for a GitHub Enterprise Server's `https://<host>/api/v3`. Any other address is a
    `Failed`, so a token is never sent toward a host that was guessed."""
    try:
        parts = urllib.parse.urlsplit(api if isinstance(api, str) else "")
        host, port = (parts.hostname or "").lower(), parts.port
    except ValueError:
        host, port, parts = "", None, urllib.parse.urlsplit("")
    path = parts.path.rstrip("/")
    plain = parts.scheme == "https" and port is None and not (parts.username or parts.password or parts.query
                                                              or parts.fragment)
    if plain and _HOST_RE.match(host):
        if path == "" and host.startswith("api.") and _HOST_RE.match(host[4:]):
            return host[4:]
        if path == "/api/v3":
            return host
    raise Failed("the lease's GitHub API address is not one a clone host can be read from, so no token is given")


def repositories(api: str, token: str) -> dict:
    """The repositories the token opens, asked of GitHub with the token itself: how many,
    and the first `REPOSITORIES_SHOWN` by full name. `_NotListed` when GitHub does not say."""
    started = _clock()
    _sending.on = True
    try:
        with httpx.Client(transport=TRANSPORT, follow_redirects=False, trust_env=False, timeout=TIMEOUT_SEC) as client:
            request = client.build_request(
                "GET", f"{api}/installation/repositories", params={"per_page": REPOSITORIES_SHOWN},
                headers={"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json",
                         "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "bab-tools"})
            response = client.send(request, stream=True)
            try:
                if response.status_code != 200:
                    raise _NotListed(f"GitHub answered {response.status_code}")
                chunks, size = [], 0
                for chunk in response.iter_bytes():
                    size += len(chunk)
                    if size > MAX_BYTES or _clock() - started > TIMEOUT_SEC:
                        raise _NotListed("GitHub's answer was too long to read")
                    chunks.append(chunk)
                data = json.loads(b"".join(chunks))
            finally:
                response.close()
    except (httpx.HTTPError, httpx.InvalidURL) as exc:
        raise _NotListed(f"GitHub did not answer ({exc.__class__.__name__})") from None
    except ValueError:
        raise _NotListed("GitHub's answer was not JSON") from None
    finally:
        _sending.on = False
    listed = data.get("repositories") if isinstance(data, dict) else None
    if not isinstance(listed, list):
        raise _NotListed("GitHub's answer listed no repositories")
    names = [r["full_name"] for r in listed if isinstance(r, dict) and isinstance(r.get("full_name"), str)]
    total = data.get("total_count")
    count = total if isinstance(total, int) and not isinstance(total, bool) else len(names)
    return {"count": count, "names": names[:REPOSITORIES_SHOWN]}


def clone_token(call: Call) -> dict:
    """One token to clone with. The lease names Read alone, and its answer has to say
    Read alone, before the token is handed over."""
    call.operation = TOOL
    row = reading_row(call)
    lease = call.lease(row["id"], permissions=list(OPENED_BY), task=TASK)
    if list(lease.get("granted") or []) != list(OPENED_BY):
        raise Failed(f"the lease on {row['id']} was not for {PERMISSION} alone, so no token is given")
    credential = lease.get("credential") if isinstance(lease.get("credential"), dict) else {}
    token = credential.get("github_token")
    if not isinstance(token, str) or not token:
        raise Failed(f"the lease on {row['id']} carried no GitHub token")
    api = credential.get("github_api_url")
    host = git_host(api)
    answer: dict[str, Any] = {
        "username": USERNAME, "token": token, "host": host, "access": "read", "expires_at": lease["expires_at"],
        "usage": f"Clone over HTTPS from {host} with this username and the token as the password, handed to git "
                 "through a credential helper or GIT_ASKPASS and never written into the URL; ask again shortly "
                 "before expires_at."}
    try:
        answer["repositories"] = repositories(api.rstrip("/"), token)
    except _NotListed as exc:
        # The token is good whether or not GitHub listed what it opens.
        answer["repositories"] = {"count": None, "names": []}
        answer["note"] = f"the repositories this token opens could not be listed: {exc}"
    return answer


TOOLSET = Toolset(
    name=NAME, vendor=VENDOR, scope=READ_SCOPE, audience=OWN_CODE, needs_connection=True,
    description="A short-lived, read-only GitHub token for an agent that runs its own code to clone with over "
                f"HTTPS. The lease behind it names {PERMISSION} alone, whatever else the calling agent holds, so "
                "the token reads the repositories of the agent's GitHub connection and changes nothing.",
    tools=(
        Tool(name=TOOL,
             description="A read-only GitHub token to clone with over HTTPS, good until expires_at (an hour at "
                         "most). Answers the username and token to give git, the host to clone from, and the "
                         "repositories the token opens. Hand it to git through a credential helper or GIT_ASKPASS, "
                         "never in a URL, and ask again shortly before it ends.",
             input_schema={"type": "object", "properties": {
                 "integration": {"type": "string",
                                 "description": "The GitHub connection the token is for, by the name the room "
                                                "knows it by. Only needed when you hold Read on more than one."}}},
             run=_named(TOOL, clone_token, NAME), permissions=OPENED_BY),
    ),
)
