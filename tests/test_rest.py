"""rest.py: a vendor's API read from what the catalogue says, with nothing of a vendor's in it.

Google Cloud is held to what it did before by tests/test_gcp_golden.py. Here a made-up
vendor, with its own host suffix, placeholder, auth scheme, credential fields and words,
is read through the same functions: what a profile says is what decides, and nothing
of Google's is left in the path.

The second half is a vendor that is data alone: a made-up one whose API the catalogue
describes (`vendors.<name>.rest`), read by `toolset_for`. What is held here is what the
catalogue may say and how each wrong shape is refused; tests/test_tools_okta.py holds a
real vendor's rows on the wire.

The last part is such a vendor whose token a minter of its own makes for each lease
(`lease`): its hosts named whole, free text as one segment of a path (`{text}`), an
answer that is text, and a body value that is one of several plain kinds.
tests/test_tools_gworkspace.py holds a real vendor's rows on the wire.

The end is what a profile may switch on, each off unless it says so: a query key that
starts with `$`, a next page named by an address in the answer, hosts named whole beside a
key for the connection, paths read in any case, keys left out of every answer, and what is
never opened looked for in the whole path of an address. Each is held both ways: what it
does for the profile that says it, and that a profile which does not is as it was.
"""

import dataclasses
import datetime
import json

import httpx
import pytest

from bab import catalogue, shapes
from bab.catalogue import Catalogue, CatalogueError
from bab.service import rest, tools, tools_gcp
from bab.service.tools import Call, Failed, Invalid, Refused, ToolsetError

T0 = datetime.datetime(2026, 10, 27, 12, 0, tzinfo=datetime.UTC)
BASE = "https://api.acme.example/v1/orgs/{org}"
ACME = rest.Profile(
    vendor="acme", toolset="acme", label="Acme", api="Acme", noun="org", lister="api", own_tools=("audit",),
    placeholder="{org}", sample="org-1234", hosts=(".acme.example", ".acme-api.example"),
    auth="SSWS", token_field="acme_token", tie_field="acme_org", user_agent="bab-tools-test",
    never_data=("/export",), never_credential=("/tokens",), never_credential_ends=("/secret",),
    never_query=("as_user",), form_key="format", form_value="json", post_verbs=(":search",),
    page_token="after", error_text=("errorSummary",),
    service_example="directory", query_examples="limit, after",
    narrow="ask for fewer with limit", shorten="ask for fewer with limit",
    forbidden=lambda data, message, at: Failed(
        f"Acme refused {at.what} on {at.where} ({at.key}, {at.permission}, {at.extra.get('role')}): {message}", "denied"),
    now=lambda: T0)
DIRECTORY = {"service": "directory", "base": BASE, "allow": ["users", "users/*", "groups/**"], "deny": ["users/*/factors"],
             "redact": ["credentials"], "query": {"org": "{org}"},
             "post": [{"path": "users:search", "body": {"limit": 10}}], "tools": ["audit"],
             "examples": [{"path": "users", "about": "Everyone.", "fields": "id,name", "query": {"limit": 5}}]}


def acme(*entries, vendors=None) -> Catalogue:
    """A catalogue with two Acme reads, the first opening `entries`, and a level over both."""
    return Catalogue.from_dict({"resources": ["room", "integration"], "vendors": vendors or {}, "actions": [
        {"name": "acme_all_read", "tier": "read", "vendor": "acme", "label": "Everything", "level": "all",
         "covers": ["acme_directory_read", "acme_logs_read"]},
        {"name": "acme_directory_read", "tier": "read", "vendor": "acme",
         "extra": {"rest": list(entries or (DIRECTORY,)), "role": "Read-only admin"}},
        {"name": "acme_logs_read", "tier": "read", "vendor": "acme", "hidden": True,
         "extra": {"rest": [{"service": "logs", "base": BASE, "allow": ["logs"]}]}}]})


class Vendor:
    """Stands in for a vendor behind httpx: what was sent, and what is answered."""

    def __init__(self, answer=None):
        self.sent: list[httpx.Request] = []
        self.answer = answer if answer is not None else httpx.Response(200, json={})

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.sent.append(request)
        return self.answer() if callable(self.answer) else self.answer


def calling(leases, cat=None) -> Call:
    """A call whose lease is the next of `leases` each time one is asked for."""
    taken = iter(leases)
    return Call(agent="ledger", arguments={}, catalogue=cat or acme(), lease=lambda where, fresh=False: next(taken),
                held=lambda vendor: [])


# ---- the profile -------------------------------------------------------------------

@pytest.mark.parametrize("changed,says", [
    ({"hosts": ("acme.example",)}, "hosts must each be a suffix with its leading dot"),
    ({"hosts": ()}, "hosts must each be a suffix with its leading dot"),
    ({"placeholder": "org"}, "placeholder must be a name in braces"),
    ({"auth": ""}, "auth, token_field and tie_field must each be set"),
    ({"tie_field": ""}, "auth, token_field and tie_field must each be set"),
    ({"never_query": ("As_User",)}, "written in lower case"),
    ({"form_value": ""}, "form_key and form_value are set together"),
])
def test_a_profile_that_would_widen_what_is_sent_is_refused_when_it_is_made(changed, says):
    with pytest.raises(ValueError, match=says):
        dataclasses.replace(ACME, **changed)


def test_google_cloud_is_one_profile_and_says_what_was_in_the_code_before():
    gcp = tools_gcp.GCP
    assert (gcp.vendor, gcp.toolset, gcp.label, gcp.api, gcp.noun, gcp.lister) == (
        "gcp", "gcp", "Google Cloud", "Google", "project", "projects")
    assert (gcp.placeholder, gcp.hosts, gcp.auth, gcp.token_field, gcp.tie_field, gcp.user_agent) == (
        "{project}", (".googleapis.com",), "Bearer", "gcp_access_token", "gcp_project", "bab-tools")
    assert (gcp.never_data, gcp.never_credential, gcp.never_credential_ends, gcp.never_query, gcp.post_verbs) == (
        tools_gcp.DATA_VERBS, tools_gcp.CREDENTIAL_VERBS, tools_gcp.CREDENTIAL_ENDS, tools_gcp.NEVER_QUERY,
        tools_gcp.POST_VERBS)
    assert (gcp.form_key, gcp.form_value, gcp.own_tools, gcp.page_token, gcp.error_text) == (
        "alt", "json", ("logs", "metrics"), "nextPageToken", ("error", "message"))
    # The names the toolset had before the move are the same functions with that profile in them.
    cat = catalogue.load("catalogues/room.yaml")
    assert tools_gcp.rules(cat) is rest.rules(gcp, cat)
    assert tools_gcp.opened(tools_gcp.rules(cat), ["gcp_compute_read"], "compute", "zones", "my-project-1234") == rest.opened(
        gcp, rest.rules(gcp, cat), ["gcp_compute_read"], "compute", "zones", "my-project-1234")


# ---- what the catalogue says, read with a profile ----------------------------------

def test_a_base_is_held_to_the_hosts_its_own_profile_names():
    found = rest.rules(ACME, acme())
    assert list(found) == ["acme_directory_read", "acme_logs_read"]
    assert found["acme_directory_read"][0] == rest.Rest(
        service="directory", base=BASE, allow=("users", "users/*", "groups/**"), deny=("users/*/factors",),
        redact=("credentials",), query=(("org", "{org}"),), post=(("users:search", {"limit": 10}),), tools=("audit",),
        examples=({"about": "Everyone.", "path": "users", "query": {"limit": 5, "fields": "id,name"}},))
    assert rest.rules(ACME, acme({**DIRECTORY, "base": "https://eu.acme-api.example/v1/{org}"}))
    rest.ready(ACME, acme())
    for base in ("https://compute.googleapis.com/v1/{org}", "https://acme.example/v1/{org}",
                 "https://api.acme.example.net/v1/{org}", "https://api.acme.example:8443/v1/{org}",
                 "https://api.acme.example/v1/{project}"):
        with pytest.raises(ToolsetError) as exc:
            rest.ready(ACME, acme({**DIRECTORY, "base": base}))
        assert str(exc.value) == ("BAB_TOOLS names acme, and the catalogue cannot serve it: acme_directory_read extra.rest[0] "
                                  "base must be https on a host ending .acme.example or .acme-api.example, with a plain "
                                  "path and no query")
    # The same entry under Google Cloud's profile is on a host that is not Google's.
    google = dataclasses.replace(tools_gcp.GCP, vendor="acme")
    with pytest.raises(ToolsetError, match="base must be https on a host ending .googleapis.com"):
        rest.rules(google, acme())


@pytest.mark.parametrize("entry,says", [
    ({"service": "Directory"}, "service must be a short lower-case name, e.g. directory"),
    ({"allow": ["projects/{project}/users"]}, ("is not a path glob: letters, digits and . _ - : @ /, * for one segment, "
                                              "** for anything, {org} for the org")),
    ({"allow": ["users/*/export"]}, "allow 'users/*/export' names a call that is never sent"),
    ({"allow": ["users/*/tokens"]}, "allow 'users/*/tokens' names a call that is never sent"),
    ({"allow": ["apps/*/secret"]}, "allow 'apps/*/secret' names a call that is never sent"),
    ({"allow": ["groups:search"]}, "allow names a call Acme takes as a POST (:search): write it as a post rule"),
    ({"post": [{"path": "users:lock", "body": {}}]}, "post 'users:lock' is not a read Acme spells as a POST (:search)"),
    ({"query": {"as_user": "root"}}, "query must be a mapping of query parameters the tool sets itself"),
    ({"query": {"Format": "json"}}, "query must be a mapping of query parameters the tool sets itself"),
    ({"tools": ["logs"]}, "tools must name tools of this toolset (audit)"),
    ({"base": "https://api.acme.example/v1", "query": {}, "post": []},
     "does not hold a call to the org it is for: put {org} in base, in every allow and post path, or in a query value"),
    ({"examples": [{"path": "apps"}]}, "example 'apps' is not a path its own entry opens"),
])
def test_an_entry_is_refused_in_the_profiles_own_words(entry, says):
    with pytest.raises(ToolsetError) as exc:
        rest.rules(ACME, acme({**DIRECTORY, **entry}))
    assert str(exc.value).startswith("acme_directory_read extra.rest[0] ") and says in str(exc.value)


def test_a_catalogue_is_read_once_for_each_profile_and_a_vendor_with_no_entry_is_not_served():
    cat = acme()
    assert rest.rules(ACME, cat) is rest.rules(ACME, cat)
    assert rest.rules(ACME, acme()) is not rest.rules(ACME, cat)
    # Another profile reads its own vendor's permissions from the same catalogue.
    other = dataclasses.replace(ACME, vendor="other", toolset="other", label="Other")
    assert rest.rules(other, cat) == {}
    with pytest.raises(ToolsetError) as exc:
        rest.ready(other, cat)
    assert str(exc.value) == "BAB_TOOLS names other, and no Other permission in the catalogue says what it opens (extra.rest)"
    rest.ready(other, None)
    with pytest.raises(Failed, match="^the catalogue cannot serve Acme: acme_directory_read extra.rest must be a list"):
        rest._rules(ACME, calling([], acme_with_no_list()))


def acme_with_no_list() -> Catalogue:
    cat = acme()
    return dataclasses.replace(cat, actions=tuple(
        dataclasses.replace(a, extra={"rest": DIRECTORY}) if a.name == "acme_directory_read" else a for a in cat.actions))


def test_the_placeholder_is_the_key_of_the_connection_a_call_is_for():
    found = rest.rules(ACME, acme({**DIRECTORY, "base": "https://api.acme.example/v1",
                                   "allow": ["orgs/{org}/users", "orgs/{org}/users/*"], "deny": ["orgs/{org}/users/root"],
                                   "post": [{"path": "orgs/{org}:search", "body": {"limit": 10}}], "examples": []}))
    held = ["acme_directory_read"]
    hit = rest.opened(ACME, found, held, "directory", "orgs/org-77/users/ada", "org-77")
    assert (hit.permission, hit.method, hit.body, hit.glob) == ("acme_directory_read", "GET", None, "orgs/{org}/users/*")
    # Another connection's key in the path is not this one's, a deny closes in any case of the
    # letters, and `*` is one segment and never the verb after a colon.
    for path in ("orgs/org-78/users/ada", "orgs/{org}/users/ada", "orgs/org-77/users/ROOT", "orgs/org-77/users/a/b",
                 "orgs/org-77/users/ada:lock"):
        assert rest.opened(ACME, found, held, "directory", path, "org-77") is None
    assert rest.opened(ACME, found, held, "logs", "orgs/org-77/users", "org-77") is None
    assert rest.opened(ACME, found, ["acme_logs_read"], "directory", "orgs/org-77/users", "org-77") is None
    # A read the vendor spells as a POST is opened by a post rule alone, with its one body.
    hit = rest.opened(ACME, found, held, "directory", "orgs/org-77:search", "org-77")
    assert (hit.method, hit.body, hit.glob) == ("POST", {"limit": 10}, "orgs/{org}:search")
    assert rest.opened(ACME, found, held, "directory", "orgs/org-78:search", "org-77") is None
    # What the lister shows, and the query the catalogue sets, carry the key in its place.
    assert rest._opens(ACME, found["acme_directory_read"], "org-77") == [{
        "service": "directory", "paths": ["orgs/org-77/users", "orgs/org-77/users/*"],
        "fixed_calls": ["orgs/org-77:search"], "tools": ["acme.audit"]}]
    entry = found["acme_directory_read"][0]
    assert rest.settled(ACME, [("limit", "5")], entry, "directory", "org-77") == [("limit", "5"), ("org", "org-77")]
    assert rest.settled(ACME, [("ORG", "org-77"), ("format", "JSON")], entry, "directory", "org-77") == [
        ("format", "JSON"), ("org", "org-77")]


@pytest.mark.parametrize("pairs,says", [
    ([("org", "org-78")], "the query key org is set by the room on directory and a call cannot change it"),
    ([("As_User", "root")], "the query key As_User is never sent to Acme; no permission in the room allows it"),
    ([("Format", "xml")], "format=xml asks Acme for something other than JSON; no permission in the room allows it"),
])
def test_a_query_the_profile_never_sends_or_the_catalogue_sets_is_refused(pairs, says):
    entry = rest.rules(ACME, acme())["acme_directory_read"][0]
    with pytest.raises(Refused) as exc:
        rest.settled(ACME, pairs, entry, "directory", "org-77")
    assert str(exc.value) == says


def test_a_query_an_agent_wrote_is_read_as_pairs_or_said_back_in_the_vendors_name():
    assert rest._asked(ACME, {}) == []
    assert rest._asked(ACME, {"query": {"limit": 5, "expand": ["a", "b"], "active": True, "none": None}}) == [
        ("limit", "5"), ("expand", "a"), ("expand", "b"), ("active", "true")]
    for query, says in (("limit=5", "query must be an object: the call's query parameters, as the Acme API names them"),
                        ({"$top": 1}, "a query key is a parameter name as the Acme API spells it, e.g. limit, after"),
                        ({"limit": {"a": 1}}, "query.limit must be text, a number, true or false, or a list of them")):
        with pytest.raises(Invalid) as exc:
            rest._asked(ACME, {"query": query})
        assert str(exc.value) == says


def test_why_a_call_is_not_opened_is_said_with_the_profiles_names():
    cat = acme()
    found = rest.rules(ACME, cat)
    held = ["acme_directory_read"]

    def why(permissions, service, path):
        return str(rest.not_opened(ACME, found, "acme-prod", permissions, service, path, "org-77", cat))

    assert why(held, "billing", "invoices") == (
        "no permission in the room opens an Acme service called billing; acme.api lists the services yours open")
    # A hidden permission is named by the level that covers it.
    assert why(held, "logs", "logs") == f"logs is opened by Everything, which you do not hold on acme-prod; {rest.ASK}"
    assert why([], "directory", "users") == (
        f"directory is opened by acme_directory_read or Everything, and you hold none of them on acme-prod; {rest.ASK}")
    assert why(held, "directory", "apps") == (
        "none of the permissions you hold on acme-prod (acme_directory_read) opens apps on directory; "
        "acme.api lists the paths they open")
    assert why(held, "directory", "users/ada/export") == (
        "directory users/ada/export reads data, not configuration; no permission in the room allows it")
    assert why(held, "directory", "users/ada/Tokens") == (
        "directory users/ada/Tokens hands back a credential; no permission in the room allows it")
    assert why(held, "directory", "apps/a/secret").startswith("directory apps/a/secret hands back a credential")
    assert isinstance(rest.not_opened(ACME, found, "acme-prod", held, "directory", "users/../x", "org-77", cat), Invalid)
    # The toolset's own tools are opened by an entry's `tools`.
    assert rest.tool_opened(ACME, found, "acme-prod", ["acme_all_read", *held], "audit", cat) == "acme_directory_read"
    with pytest.raises(Refused) as exc:
        rest.tool_opened(ACME, found, "acme-prod", ["acme_logs_read"], "audit", cat)
    assert str(exc.value) == (
        f"acme.audit is opened by acme_directory_read or Everything, and you hold none of them on acme-prod; {rest.ASK}")
    with pytest.raises(Refused, match="^no permission in the room opens acme.shell$"):
        rest.tool_opened(ACME, found, "acme-prod", held, "shell", cat)


# ---- the lease ---------------------------------------------------------------------

def test_a_lease_gives_the_token_from_the_field_the_profile_names_and_is_for_the_rows_connection():
    row = {"id": "acme-prod"}
    good = {"credential": {"acme_token": "tok-1", "acme_org": "org-77"}, "granted": ["acme_all_read"]}
    lease = rest.Lease(ACME, calling([good]), row, "org-77")
    assert (lease.where, lease.key, lease.token) == ("acme-prod", "org-77", "tok-1")
    # What it granted is read with what a level covers.
    assert lease.granted == ["acme_all_read", "acme_directory_read", "acme_logs_read"]
    for credential, says in (
            ({"gcp_access_token": "tok-1", "acme_org": "org-77"}, "the lease on acme-prod carries no Acme token"),
            ({"acme_token": "tok-1", "acme_org": "org-78"}, "the lease on acme-prod is for another org than the room's row names"),
            ({"acme_token": "tok-1", "gcp_project": "org-77"}, "the lease on acme-prod is for another org than the room's row names")):
        with pytest.raises(Failed) as exc:
            rest.Lease(ACME, calling([{"credential": credential}]), row, "org-77")
        assert str(exc.value) == says
    # A token the vendor says has ended is asked for once more, and no more than once.
    asked = []

    def taking(where, fresh=False):
        asked.append((where, fresh))
        return {"credential": {"acme_token": f"tok-{len(asked)}", "acme_org": "org-77"}}

    lease = rest.Lease(ACME, dataclasses.replace(calling([]), lease=taking), row, "org-77")
    used = []

    def once():
        used.append(lease.token)
        if len(used) < 3:
            raise rest.Expired("ended")
        return "answer"

    with pytest.raises(rest.Expired):
        lease.ask(once)
    assert (used, asked) == (["tok-1", "tok-2"], [("acme-prod", False), ("acme-prod", True)])
    assert lease.ask(once) == "answer"


# ---- the vendor --------------------------------------------------------------------

def test_the_token_goes_in_the_header_the_profiles_scheme_says_and_nowhere_else(monkeypatch):
    vendor, google = Vendor(httpx.Response(200, json={"users": []})), Vendor()
    monkeypatch.setattr(rest, "TRANSPORT", httpx.MockTransport(vendor))
    monkeypatch.setattr(tools_gcp, "TRANSPORT", httpx.MockTransport(google))
    url = "https://api.acme.example/v1/orgs/org-77/users"
    status, kind, raw = rest._send(ACME, "GET", url, [("limit", "5"), ("expand", "a/b")], "tok-1", None)
    assert (status, kind.split(";")[0], json.loads(raw)) == (200, "application/json", {"users": []})
    request = vendor.sent[0]
    assert (request.method, str(request.url.copy_with(query=None)), request.url.params.multi_items()) == (
        "GET", url, [("limit", "5"), ("expand", "a/b")])
    assert (request.headers["authorization"], request.headers["accept"], request.headers["user-agent"]) == (
        "SSWS tok-1", "application/json", "bab-tools-test")
    assert "tok-1" not in str(request.url) and request.content == b""
    rest._send(ACME, "POST", f"{url}:search", [], "tok-1", {"limit": 10}, accept="*/*")
    assert (vendor.sent[1].method, json.loads(vendor.sent[1].content), vendor.sent[1].headers["accept"]) == (
        "POST", {"limit": 10}, "*/*")
    # Each profile reads its own stand-in each time: Google Cloud's is the one set on tools_gcp.
    tools_gcp._send("GET", "https://compute.googleapis.com/compute/v1/projects/p/zones", [], "ya29.x", None)
    assert len(vendor.sent) == 2 and google.sent[0].headers["authorization"] == "Bearer ya29.x"
    other = Vendor()
    monkeypatch.setattr(rest, "TRANSPORT", httpx.MockTransport(other))
    rest._send(ACME, "GET", url, [], "tok-2", None)
    assert len(vendor.sent) == 2 and other.sent[0].headers["authorization"] == "SSWS tok-2"


def test_a_request_stays_at_its_address_and_an_answer_is_read_up_to_the_cap(monkeypatch):
    vendor = Vendor()
    monkeypatch.setattr(rest, "TRANSPORT", httpx.MockTransport(vendor))
    url = "https://api.acme.example/v1/orgs/org-77/users"
    with pytest.raises(Refused, match="would leave the address its service is served at"):
        rest._send(ACME, "GET", f"{url}/a b", [], "tok-1", None)
    assert vendor.sent == []
    vendor.answer = lambda: httpx.Response(200, headers={"content-length": str(rest.MAX_BYTES + 1)}, content=b"{}")
    with pytest.raises(Failed) as exc:
        rest._send(ACME, "GET", url, [], "tok-1", None)
    assert str(exc.value) == "the answer is larger than 1024 KiB and was not read; ask for fewer with limit"
    with pytest.raises(Failed, match="was not read; name fewer$"):
        rest._send(ACME, "GET", url, [], "tok-1", None, narrow="name fewer")
    vendor.answer = lambda: (_ for _ in ()).throw(httpx.ConnectTimeout("timed out"))
    with pytest.raises(Failed, match=r"^Acme did not answer \(ConnectTimeout\)$"):
        rest._send(ACME, "GET", url, [], "tok-1", None)
    # The clock a read is timed on is the profile's, read as the answer comes in.
    ticks = iter(range(0, 10_000, 100))
    slow = dataclasses.replace(ACME, clock=lambda: next(ticks))
    vendor.answer = httpx.Response(200, json={})
    with pytest.raises(Failed, match=r"^Acme did not answer \(ReadTimeout\)$"):
        rest._send(slow, "GET", url, [], "tok-1", None)


def test_an_answer_is_json_or_one_sentence_with_the_vendors_own_words_from_where_the_profile_says():
    cat = acme()
    lease = rest.Lease(ACME, calling([{"credential": {"acme_token": "tok-1", "acme_org": "org-77"}}], cat),
                       {"id": "acme-prod"}, "org-77")
    at = rest._at(calling([], cat), "directory users", lease, "acme_directory_read")
    assert at == rest.At("directory users", "acme-prod", "org-77", "acme_directory_read",
                         {"rest": [DIRECTORY], "role": "Read-only admin"})

    def answered(status, body, kind="application/json"):
        raw = body if isinstance(body, bytes) else json.dumps(body).encode()
        return rest.answered(ACME, status, kind, raw, at, "tok-1")

    assert answered(200, {"users": []}) == {"users": []} and answered(204, b"") == {}
    for status, body, kind, error, says in (
            (200, b"<html>", "text/html", Failed, "Acme answered directory users with text/html, not JSON, and it was not read"),
            (302, b"", "", Failed, "Acme answered directory users with a redirect, which is not followed"),
            (401, {"errorSummary": "Invalid token provided"}, "application/json", rest.Expired,
             "the hour's lease on acme-prod ended mid-call; try again"),
            (403, {"errorSummary": "tok-1 may not list users"}, "application/json", Failed,
             "Acme refused directory users on acme-prod (org-77, acme_directory_read, Read-only admin): <token> may not list users"),
            (404, {}, "application/json", Failed,
             "directory users was not found on acme-prod: it is not there, or the path is wrong"),
            (429, {}, "application/json", Failed, "Acme's rate limit was reached; wait before asking again"),
            (400, {"errorSummary": "bad filter for tok-1"}, "application/json", Invalid,
             "Acme could not read directory users: bad filter for <token>"),
            # Google's place for a sentence is not this vendor's, so nothing is read from it.
            (400, {"error": {"message": "bad filter"}}, "application/json", Invalid,
             "Acme could not read directory users: it did not say why"),
            (500, {"errorSummary": "down"}, "application/json", Failed, "Acme answered directory users with HTTP 500: down"),
            (502, b"bad gateway", "text/plain", Failed, "Acme answered directory users with HTTP 502")):
        with pytest.raises(error) as exc:
            answered(status, body, kind)
        assert str(exc.value) == says and type(exc.value) is error
    with pytest.raises(Failed) as exc:
        answered(403, {})
    assert exc.value.outcome == "denied"


def test_keys_are_left_out_of_an_answer_by_the_end_of_their_path():
    answer = {"id": 1, "credentials": {"password": "x"}, "profile": {"Credentials": [1], "rootPassword": "y"},
              "items": [{"metadata": {"items": [{"key": "k"}], "name": "n"}}]}
    assert rest.redacted(answer, ("credentials", "password", "metadata.items")) == {
        "id": 1, "credentials": rest.REDACTED, "profile": {"Credentials": rest.REDACTED, "rootPassword": rest.REDACTED},
        "items": [{"metadata": {"items": rest.REDACTED, "name": "n"}}]}
    assert rest.redacted(answer, ()) == answer


def test_an_answer_too_long_for_a_turn_keeps_the_token_for_the_next_page_under_the_profiles_key():
    assert rest.fitted(ACME, {"users": [], "after": "page-2"}) == '{"users": [], "after": "page-2"}'
    assert rest.fitted(ACME, ["a"]) == '{"result": ["a"]}'
    long = {"users": [{"id": n, "name": "x" * 150} for n in range(600)], "after": "page-2", "nextPageToken": "not-acme's"}
    cut = json.loads(rest.fitted(ACME, long))
    assert len(rest.fitted(ACME, long)) <= tools.OUTPUT_CAP
    assert (cut["truncated"], cut["after"], cut["note"]) == (
        True, "page-2", "the answer was too long and was cut; ask for fewer with limit")
    assert "nextPageToken" not in cut and cut["head"].startswith('{"users": [{"id": 0')
    # A vendor with no token in its answers has none lifted out.
    unpaged = json.loads(rest.fitted(dataclasses.replace(ACME, page_token=""), long))
    assert set(unpaged) == {"truncated", "characters", "note", "head"}


def test_a_window_is_read_on_the_profiles_clock():
    assert rest.window(ACME, {}, 30) == ("2026-10-27T11:00:00Z", "2026-10-27T12:00:00Z", 60)
    assert rest.window(ACME, {"minutes": 100_000}, 30) == ("2026-10-26T12:00:00Z", "2026-10-27T12:00:00Z", 1440)
    assert rest.window(ACME, {"from": "2026-10-20T01:18:00", "to": "2026-10-20T01:30:00+00:00"}, 30) == (
        "2026-10-20T01:18:00Z", "2026-10-20T01:30:00Z", 12)
    assert rest.window(ACME, {"to": "2026-10-28T00:00:00Z", "minutes": 5}, 30) == (
        "2026-10-27T11:55:00Z", "2026-10-27T12:00:00Z", 5)
    later = dataclasses.replace(ACME, now=lambda: T0 + datetime.timedelta(hours=1))
    assert rest.window(later, {}, 30) == ("2026-10-27T12:00:00Z", "2026-10-27T13:00:00Z", 60)
    for arguments, says in (
            ({"from": "2026-10-10T00:00:00Z"}, ("a window starts at most 7 days back, which is as long as Acme keeps "
                                                "these; the earliest from is 2026-10-20T12:00:00Z")),
            ({"from": "2026-10-25T00:00:00Z", "to": "2026-10-27T00:00:00Z"}, "a window is at most a day wide"),
            ({"from": "2026-10-28T00:00:00Z"}, "from must be in the past; it is 2026-10-27T12:00:00Z now"),
            ({"from": "yesterday"}, "from must be a time in UTC such as")):
        with pytest.raises(Invalid) as exc:
            rest.window(ACME, arguments, 7)
        assert says in str(exc.value)


# ---- what the engine needs for a vendor that is data: each part by itself ----------

def test_a_kept_token_the_vendor_does_not_take_is_not_asked_for_again_and_a_403_has_a_sentence_of_its_own():
    kept = dataclasses.replace(ACME, kept_token=True, forbidden=None, not_found="it is not there")
    cat = acme()
    asked = []

    def taking(where, fresh=False):
        asked.append(fresh)
        return {"credential": {"acme_token": "tok-1", "acme_org": "org-77"}}

    lease = rest.Lease(kept, dataclasses.replace(calling([], cat), lease=taking), {"id": "acme-prod"}, "org-77")
    at = rest._at(calling([], cat), "directory users", lease, "acme_directory_read")

    def once(status, body):
        return lambda: rest.answered(kept, status, "application/json", json.dumps(body).encode(), at, "tok-1")

    with pytest.raises(Failed) as exc:
        lease.ask(once(401, {"errorSummary": "Invalid token provided"}))
    assert type(exc.value) is Failed and exc.value.outcome == "denied" and asked == [False]
    assert str(exc.value) == ("Acme did not accept the token kept for acme-prod: it was revoked or has ended. An admin "
                              "can replace it by saving the connection again with a new token")
    # A profile with no function of its own for a 403 says the vendor's words, cut short,
    # with the token taken out of them.
    with pytest.raises(Failed) as exc:
        once(403, {"errorSummary": "tok-1 may not do this " + "x" * 600})()
    said = str(exc.value)
    assert exc.value.outcome == "denied" and "tok-1" not in said
    assert said.startswith("Acme refused directory users on acme-prod: <token> may not do this xxx")
    assert said.endswith("x. The room allowed the call, so this is what the token kept for acme-prod may do at Acme; "
                         "an admin can tell") and len(said) < rest.SAID_MAX + 200
    with pytest.raises(Failed, match="^Acme refused directory users on acme-prod: it did not say why. The room"):
        once(403, {})()
    with pytest.raises(Failed, match="^directory users was not found on acme-prod: it is not there$"):
        once(404, {})()
    # A lease that is made for the call is still asked for once more, in the words it had.
    with pytest.raises(rest.Expired, match="^the hour's lease on acme-prod ended mid-call; try again$"):
        rest.answered(ACME, 401, "application/json", b"{}", at, "tok-1")


def test_what_is_never_opened_is_a_whole_segment_or_a_glob_and_a_word_inside_another_is_not_it():
    words = dataclasses.replace(ACME, never_data=(), never_credential=(), never_credential_ends=(),
                                never_open=("tokens", "API-Tokens", "users/*/factors"))
    for path in ("tokens", "users/ada/tokens", "users/ada/Tokens/t1", "api-tokens/x", "users/ada/factors",
                 "users/ada/FACTORS"):
        assert rest._never_kind(words, path) == "closed", path
        with pytest.raises(Refused) as exc:
            rest.never(words, "directory", path)
        assert str(exc.value) == (f"directory {path} is closed on Acme whatever a permission says; "
                                  "no permission in the room allows it")
    for path in ("tokensettings", "users/ada/mytokens", "users/tokens-old", "groups/g/factors", "users/a/b/factors"):
        assert rest._never_kind(words, path) is None, path
    # Google Cloud's are still parts of a word: `:verb` is not a segment.
    assert rest._never_kind(tools_gcp.GCP, "secrets/s/versions/1:access") == "data"
    assert rest._never_kind(tools_gcp.GCP, "tokens") is None
    # An entry that names one is refused when the catalogue is read.
    with pytest.raises(ToolsetError, match="allow 'users/\\*/tokens' names a call that is never sent"):
        rest.rules(words, acme({**DIRECTORY, "allow": ["users/*/tokens"], "post": [], "examples": []}))


def test_the_next_page_is_the_named_parameters_of_the_link_header_and_never_its_address():
    paged = dataclasses.replace(ACME, page_link=("after",))

    def lifted(*links):
        return rest.next_cursor(paged, httpx.Headers([("link", link) for link in links]))

    assert lifted('<https://api.acme.example/v1/users?limit=2>; rel="self"',
                  '<https://api.acme.example/v1/users?after=00u2&limit=2>; rel="next"') == {"after": "00u2"}
    # One header with both, another host, other parameters beside the cursor: the cursor alone.
    assert lifted('<https://a.example/x?limit=2>; rel="self", <https://evil.example/steal?after=abc_1-2&token=t&limit=9>; '
                  'rel="next"') == {"after": "abc_1-2"}
    assert lifted('<https://api.acme.example/v1/users?after=x>; rel=next') == {"after": "x"}
    for links in (('<https://api.acme.example/v1/users?after=x>; rel="prev"',),
                  ('<https://api.acme.example/v1/users?cursor=x>; rel="next"',),
                  ('<https://api.acme.example/v1/users?after=a%20b>; rel="next"',),
                  ('<https://api.acme.example/v1/users?after=a&after=b>; rel="next"',),
                  (f'<https://api.acme.example/v1/users?after={"a" * (rest.CURSOR_MAX + 1)}>; rel="next"',),
                  ()):
        assert lifted(*links) == {}, links
    # A profile that pages by a body token lifts nothing from a header.
    assert rest.next_cursor(ACME, httpx.Headers({"link": '<https://x.example/?after=1>; rel="next"'})) == {}


def test_a_request_can_hand_back_its_headers_and_name_the_agent_it_is_for(monkeypatch):
    vendor = Vendor(httpx.Response(200, json=[], headers={"link": '<https://x.example/?after=1>; rel="next"'}))
    monkeypatch.setattr(rest, "TRANSPORT", httpx.MockTransport(vendor))
    url = "https://api.acme.example/v1/orgs/org-77/users"
    status, kind, raw, headers = rest._exchange(ACME, "GET", url, [], "tok-1", None, agent="ledger")
    assert (status, json.loads(raw), headers["link"]) == (200, [], '<https://x.example/?after=1>; rel="next"')
    # What every toolset sent before is what `_send` still sends and returns.
    assert rest._send(ACME, "GET", url, [], "tok-1", None) == (status, kind, raw)
    assert [r.headers["user-agent"] for r in vendor.sent] == ["bab-tools-test", "bab-tools-test"]
    named = dataclasses.replace(ACME, agent_in_user_agent=True)
    for agent, says in (("ledger", "bab-tools-test agent/ledger"), ("Le dger\r\nX-Evil: 1", "bab-tools-test agent/unnamed"),
                        ("", "bab-tools-test agent/unnamed")):
        rest._exchange(named, "GET", url, [], "tok-1", None, agent=agent)
        assert vendor.sent[-1].headers["user-agent"] == says


def test_keys_are_dropped_hidden_by_their_own_name_and_kept_by_their_dotted_path():
    answer = {"id": 1, "_links": {"self": "x"}, "settings": {"app": {"a": 1}, "signOn": {}, "other": 2},
              "items": [{"_links": {}, "name": "n", "Settings": {"App": 1}}]}
    assert rest.omitted(answer, ("_links", "settings.app", "settings.signon")) == {
        "id": 1, "settings": {"other": 2}, "items": [{"name": "n", "Settings": {}}]}
    secrets = {"password": "p", "Password": "p", "rootPassword": "kept", "passwordPolicy": {"minLength": 8},
               "clientSecret": "s", "client-secret": "s", "API_KEY": "k", "idToken": "t", "tokens": [1],
               "nested": [{"private_key": "pk", "secretary": "Ada"}]}
    assert rest.hidden(secrets, rest.ALWAYS_REDACTED) == {
        "password": rest.REDACTED, "Password": rest.REDACTED, "rootPassword": "kept", "passwordPolicy": {"minLength": 8},
        "clientSecret": rest.REDACTED, "client-secret": rest.REDACTED, "API_KEY": rest.REDACTED, "idToken": rest.REDACTED,
        "tokens": [1], "nested": [{"private_key": rest.REDACTED, "secretary": "Ada"}]}
    assert rest.ALWAYS_REDACTED == ("password", "secret", "client_secret", "private_key", "access_token", "refresh_token",
                                    "id_token", "api_key")
    person = {"id": "u1", "status": "ACTIVE", "profile": {"login": "ada", "email": "a@x", "phones": [{"n": 1}]}, "x": 1}
    keys = rest._keep({"keep": ["id", "profile.login", "profile.phones", "profile.phones.n", "missing.key"]})
    assert rest.kept(person, keys) == {"id": "u1", "profile": {"login": "ada", "phones": [{"n": 1}]}}
    assert rest.kept(person, ()) == person and rest._keep({}) == () and rest.kept("text", keys) == "text"
    for bad in ("id", ["id", 5], ["a b"], ["x"] * (rest.KEEP_MAX + 1)):
        with pytest.raises(Invalid, match="^keep must be a list of at most 40 dotted keys to keep from each item"):
            rest._keep({"keep": bad})


def test_a_list_too_long_for_a_turn_is_cut_to_whole_items_and_the_next_page_is_not_named():
    short = {"items": [{"id": 1}], "count": 1, "next": {"after": "x"}}
    assert json.loads(rest.fitted_list(ACME, short)) == short
    long = {"items": [{"id": n, "name": "x" * 150} for n in range(900)], "count": 900, "window": {"since": "a"},
            "next": {"after": "page-2"}}
    text = rest.fitted_list(ACME, long)
    cut = json.loads(text)
    assert len(text) <= tools.OUTPUT_CAP and "next" not in cut and cut["truncated"] is True and cut["window"] == {"since": "a"}
    assert 0 < cut["count"] < 900 and cut["items"] == long["items"][:cut["count"]]
    assert cut["note"] == (f"the answer was too long: it is cut to the first {cut['count']} of 900 items and the next "
                           "page is not named; ask for fewer with limit")
    # One item that is itself too long is not cut in half.
    huge = json.loads(rest.fitted_list(ACME, {"items": [{"text": "x" * tools.OUTPUT_CAP}], "count": 1}))
    assert (huge["items"], huge["count"], huge["truncated"]) == ([], 0, True)


def test_a_window_can_have_its_own_width_and_its_own_names_for_the_two_times():
    def read(arguments, **how):
        return rest.window(ACME, arguments, 7, default=30, widest=120, start_key="since", end_key="until", **how)

    assert read({}) == ("2026-10-27T11:30:00Z", "2026-10-27T12:00:00Z", 30)
    assert read({"since": "2026-10-27T09:00:00Z"}) == ("2026-10-27T09:00:00Z", "2026-10-27T09:30:00Z", 30)
    assert read({"since": "2026-10-27T10:00:00Z", "until": "2026-10-27T12:00:00Z"})[2] == 120
    for arguments, says in (
            ({"since": "2026-10-27T09:00:00Z", "until": "2026-10-27T12:00:00Z"},
             ("a window is at most 120 minutes wide: ask for 2026-10-27T09:00:00Z to 2026-10-27T11:00:00Z, then the next "
             "in another call")),
            ({"since": "2026-10-19T09:00:00Z"}, ("a window starts at most 7 days back, which is as long as Acme keeps "
                                                "these; the earliest since is 2026-10-20T12:00:00Z")),
            ({"since": "2026-10-28T00:00:00Z"}, "since must be in the past; it is 2026-10-27T12:00:00Z now"),
            ({"since": "2026-10-27T11:00:00Z", "until": "2026-10-27T10:00:00Z"},
             "until must be after since, e.g. since 2026-12-01T01:18:00Z until 2026-12-01T01:30:00Z"),
            ({"until": "soon"}, "until must be a time in UTC such as 2026-12-01T01:18:00Z")):
        with pytest.raises(Invalid) as exc:
            read(arguments)
        assert str(exc.value) == says


# ---- a vendor that is data alone: what its catalogue may say ------------------------

BLOCK = {"scope": "acme:read", "write_scope": "acme:write", "about": "Acme through the room's permissions.",
         "hosts": [".acme.example", ".acme-eu.example"], "connect": {"keep": ["token"], "host": "site"}, "auth": "Bearer",
         "agent_in_user_agent": True, "page": {"link": ["cursor"]}, "error_text": "error.detail"}
ID = "^[a-z0-9]{4,12}$"
PEOPLE = {"service": "acme", "base": "https://{host}/v2", "allow": ["people", "people/*", "audit"],
          "params": ["q", "limit", "cursor", "from", "to"], "defaults": {"limit": 20}, "max": {"limit": 100},
          "omit": ["_links"],
          "window": [{"path": "audit", "from": "from", "to": "to", "default_minutes": 30, "max_minutes": 120, "back_days": 7}],
          "examples": [{"path": "people", "about": "Everyone.", "query": {"q": "ada"}, "keep": ["id", "name"]}]}
RENAME = {"method": "PATCH", "path": "people/*", "segment": ID, "about": "Rename a person.",
          "body": {"schema": {"type": "object", "required": ["name"], "properties": {
              "name": {"type": "string", "maxLength": 80}, "tags": {"type": "array", "maxItems": 3, "items": {"enum": ["a", "b"]}},
              "active": {"type": "boolean"}, "rank": {"type": "integer"}}}}}
MEMBERS = {"service": "acme", "base": "https://{host}/v2", "write": [
    RENAME, {"method": "PUT", "path": "teams/*/people/*", "segment": ID, "about": "Add a person to a team.", "body": "none"},
    {"method": "POST", "path": "people/*/welcome", "segment": ID, "about": "Send the welcome.", "body": {"fixed": {"send": True}}}]}


def described(read=None, write=None, *, block=None, tier="mutate") -> Catalogue:
    """A catalogue that describes Acme's API, with a read permission and one above it."""
    return Catalogue.from_dict({
        "resources": ["room", "integration"],
        "vendors": {"acme": {"kind": "service", "label": "Acme", "rest": BLOCK if block is None else block}},
        "actions": [{"name": "acme_people_read", "tier": "read", "vendor": "acme", "extra": {"rest": [read or PEOPLE]}},
                    {"name": "acme_people_write", "tier": tier, "vendor": "acme", "extra": {"rest": [write or MEMBERS]}}]})


def test_a_vendor_says_what_its_api_is_like_and_the_catalogue_reads_and_keeps_it():
    cat = described()
    api = cat.vendor("acme").api
    assert cat.vendor("acme").rest == BLOCK and api == catalogue.Api(
        scope="acme:read", write_scope="acme:write", about="Acme through the room's permissions.",
        hosts=(".acme.example", ".acme-eu.example"), keep=("token",), host="site", auth="Bearer", agent_in_user_agent=True,
        page_link=("cursor",), page_token="", error_text=("error", "detail"))
    paged = described(block={**BLOCK, "page": {"token": "next"}, "agent_in_user_agent": False}).vendor("acme").api
    assert (paged.page_link, paged.page_token, paged.agent_in_user_agent) == ((), "next", False)
    assert cat.vendor("nowhere").api is None and acme().vendor("acme").api is None
    shipped = catalogue.load("catalogues/room.yaml")
    assert shipped.vendor("gcp").api is None and [v.name for v in shipped.vendors if v.api] == ["okta", "gworkspace", "fastly"]
    with pytest.raises(CatalogueError, match="vendor 'acme': rest must be a mapping"):
        acme(vendors={"acme": {"rest": ["hosts"]}})


@pytest.mark.parametrize("changed,says", [
    ({"anything": 1}, ("has a key nothing reads: anything (it takes scope, write_scope, about, hosts, connect, lease, "
                      "auth, agent_in_user_agent, page, error_text, smaller)")),
    ({"scope": "read"}, "scope must be the scope a gateway asks for, e.g. acme:read"),
    ({"write_scope": "acme:read"}, "write_scope must be a scope of its own, e.g. acme:write"),
    ({"about": ""}, "about must say what the toolset is, in at most 600 characters"),
    ({"hosts": []}, "hosts must each be a suffix with its leading dot and at least two names"),
    ({"hosts": ["acme.example"]}, "hosts must each be a suffix with its leading dot and at least two names"),
    ({"hosts": [".example"]}, "hosts must each be a suffix with its leading dot and at least two names"),
    ({"hosts": [".0.1"]}, "hosts must each be a suffix with its leading dot and at least two names"),
    ({"hosts": [".acme.svc"]}, "and none inside a cluster or a private network"),
    ({"hosts": [".svc.cluster.local"]}, "and none inside a cluster or a private network"),
    ({"hosts": [".acme.internal"]}, "and none inside a cluster or a private network"),
    ({"connect": {"keep": ["token"], "site": "room"}}, "connect must be {keep, host}"),
    ({"connect": {"keep": ["token"]}}, "hosts must each be a whole host name in lower case, e.g. api.example.com"),
    ({"connect": {"keep": ["user", "password"]}}, "connect.keep must be [token]"),
    ({"connect": {"keep": ["user", "password"], "host": "site"}}, "connect.keep must be [token]"),
    ({"connect": {"keep": ["token"], "host": "The Site"}}, "connect.host must name a key of a connection's settings"),
    ({"auth": "Basic"}, "auth must be one of Bearer, SSWS, or a header that takes the token alone: Fastly-Key"),
    ({"auth": "Cookie"}, "auth must be one of Bearer, SSWS"),
    ({"auth": "fastly-key"}, "auth must be one of Bearer, SSWS"),
    ({"agent_in_user_agent": "yes"}, "agent_in_user_agent must be true or false"),
    ({"page": {"link": []}}, "page must be {link: [the query parameters lifted from the Link header's next]} or"),
    ({"page": {"link": ["after"], "token": "next"}}, "page must be {link:"),
    ({"page": {"follow": True}}, "page must be {link:"),
    ({"error_text": ["error"]}, "error_text must be the key of the vendor's own sentence in an error"),
])
def test_a_vendor_block_that_is_the_wrong_shape_is_one_line_when_the_catalogue_is_read(changed, says):
    with pytest.raises(CatalogueError) as exc:
        described(block={**BLOCK, **changed})
    assert str(exc.value).startswith("vendor 'acme': rest ") and says in str(exc.value) and "\n" not in str(exc.value)


def test_a_connections_host_is_one_name_before_a_suffix_the_vendor_declares_and_nothing_else():
    api = described().vendor("acme").api
    for host in ("room.acme.example", "room-2.acme-eu.example", "0.acme.example"):
        assert api.host_of(host) == host
    for host in ("acme.example", ".acme.example", "a.b.acme.example", "Room.acme.example", "room.acme.example.",
                 "room.acme.example:443", "user@room.acme.example", "https://room.acme.example", "room.acme.example/x",
                 "room.acme.example.evil.example", "evil.example", "room.acme.exampleX", "localhost", "room", "127.0.0.1",
                 "[::1]", "room.svc", "room.svc.cluster.local", "room.internal", "-a.acme.example", "a b.acme.example",
                 "a_b.acme.example", "", None, 7, ["room.acme.example"]):
        assert api.host_of(host) is None, host
    # Whatever a block was made to say, a name inside a cluster is not a vendor's host.
    inside = dataclasses.replace(api, hosts=(".acme.svc", ".cluster.local", ".0.0.1"))
    assert [inside.host_of(h) for h in ("room.acme.svc", "room.cluster.local", "127.0.0.1")] == [None, None, None]


def test_a_toolset_is_made_from_the_catalogue_with_write_only_where_a_permission_holds_a_rule():
    cat = described()
    made = rest.toolset_for(cat, "acme")
    (loaded,) = tools.load(("acme",), cat)
    assert (loaded.card(), loaded.listed()) == (made.card(), made.listed()) and tools.described(cat) == ("acme",)
    assert (made.name, made.vendor, made.scope, made.description, made.needs_connection) == (
        "acme", "acme", "acme:read", "Acme through the room's permissions.", True)
    assert [(t.name, t.permissions, t.risk, t.scope) for t in made.tools] == [
        ("api", ("*",), "low", None), ("read", ("*",), "low", None),
        ("write", ("acme_people_write",), "write", "acme:write")]
    card = made.card()
    assert {k: v for k, v in card.items() if k != "tools"} == {
        "handler": "acme", "description": "Acme through the room's permissions.", "required_scope": "acme:read",
        "labels": {"vendor": "acme"}}
    assert [{k: v for k, v in t.items() if k != "description"} for t in card["tools"]] == [
        {"name": "api", "permissions": ["*"], "risk": "low"}, {"name": "read", "permissions": ["*"], "risk": "low"},
        {"name": "write", "permissions": ["acme_people_write"], "risk": "write", "required_scope": "acme:write"}]
    assert made.tool("read").input_schema["required"] == ["path"] and "service" not in made.tool("read").input_schema["properties"]
    # No permission with a write rule: two tools, and no scope for a change is needed.
    reads = rest.toolset_for(described(write={**PEOPLE, "examples": []}, block={**BLOCK, "write_scope": ""}), "acme")
    assert [t.name for t in reads.tools] == ["api", "read"]
    # A name that is neither a module's nor a vendor the catalogue describes is the error it was.
    with pytest.raises(ToolsetError, match="^BAB_TOOLS names 'jira'; the toolsets bab has are: acme, aws, azure, gcp, github-clone, k8s$"):
        tools.load(("jira",), cat)
    with pytest.raises(ToolsetError, match="^BAB_TOOLS names 'acme'; the toolsets bab has are: aws, azure, gcp, github-clone, k8s$"):
        tools.load(("acme",))
    for cat, says in (
            (acme(), "BAB_TOOLS names acme, and the catalogue says nothing of its API (vendors.acme.rest)"),
            (described(block={**BLOCK, "write_scope": ""}),
             ("BAB_TOOLS names acme, and the catalogue cannot serve it: acme_people_write holds a write rule and "
             "vendors.acme.rest names no write_scope")),
            (dataclasses.replace(described(), actions=()),
             "BAB_TOOLS names acme, and no Acme permission in the catalogue says what it opens (extra.rest)")):
        with pytest.raises(ToolsetError) as exc:
            rest.toolset_for(cat, "acme")
        assert str(exc.value) == says


@pytest.mark.parametrize("entry,says", [
    ({"base": "https://api.acme.example/v2"}, ("base must be https://{host} and a plain path with no query: the host is "
                                              "the connection's own, ending .acme.example or .acme-eu.example")),
    ({"base": "https://{host}.evil.example/v2"}, "base must be https://{host} and a plain path"),
    ({"base": "https://{host}/v2/{host}"}, "base must be https://{host} and a plain path"),
    ({"base": "http://{host}/v2"}, "base must be https://{host} and a plain path"),
    ({"fields": ["id"]}, "has a key this toolset does not read: fields"),
    ({"params": ["q", "q"]}, "params must list the query parameters an agent may send, each once"),
    ({"params": "q"}, "params must be a list of text"),
    ({"params": ["a b"]}, "params must list the query parameters an agent may send"),
    ({"defaults": {"sort": "name"}}, "defaults must be a mapping of a listed query parameter"),
    ({"max": {"limit": "many"}}, "max must be a mapping of a listed query parameter to the largest whole number"),
    ({"max": {"expand": 5}}, "max must be a mapping of a listed query parameter"),
    ({"defaults": {"limit": 500}}, "a default must be a whole number no larger than the max of the same parameter"),
    ({"omit": ["a b"]}, "omit must list key names, or the dotted end of a key path, e.g. settings.app"),
    ({"window": [{"path": "audit", "from": "from", "to": "to"}]},
     "window must be a list of {path, from, to, default_minutes, max_minutes, back_days}"),
    ({"window": [{**PEOPLE["window"][0], "to": "until"}]}, "window 'audit' must name two of its entry's params as from and to"),
    ({"window": [{**PEOPLE["window"][0], "to": "from"}]}, "window 'audit' must name two of its entry's params"),
    ({"window": [{**PEOPLE["window"][0], "default_minutes": 500}]}, "the default no wider than the max"),
    ({"window": [{**PEOPLE["window"][0], "back_days": 0}]}, "needs whole numbers for default_minutes, max_minutes and back_days"),
    ({"write": [RENAME]}, "write is for a permission above the read tier: a read permission changes nothing"),
    ({"allow": ["people/*/tokens"]}, "allow 'people/*/tokens' names a call that is never sent"),
    ({"examples": [{"path": "people", "query": {"expand": "all"}}]}, ("example 'people' must have text for about, and a "
                                                                    "query of its entry's params")),
    ({"examples": [{"path": "people", "fields": "id"}]}, "examples must each be {path, about, query, keep}, with a path"),
    ({"examples": [{"path": "people", "keep": "id"}]}, "example 'people' keep must list dotted keys"),
    ({"examples": [{"path": "teams"}]}, "example 'teams' is not a path its own entry opens"),
])
def test_an_entry_of_a_vendor_that_is_data_is_refused_in_one_line_for_each_wrong_shape(entry, says):
    with pytest.raises(ToolsetError) as exc:
        rest.toolset_for(described(read={**PEOPLE, **entry}), "acme")
    said = str(exc.value)
    assert said.startswith("BAB_TOOLS names acme, and the catalogue cannot serve it: acme_people_read extra.rest[0] ")
    assert says in said and "\n" not in said


def test_what_only_a_vendor_that_is_data_may_say_is_not_read_for_any_other():
    for key, value in (("params", ["limit"]), ("defaults", {}), ("max", {}), ("omit", ["x"]), ("window", []), ("write", [])):
        with pytest.raises(ToolsetError, match=f"has a key this toolset does not read: {key}$"):
            rest.rules(ACME, acme({**DIRECTORY, key: value}))
    # And what such a vendor's entries are read into is not Google Cloud's shape.
    cat = described()
    found = rest.rules(_profile(cat), cat)
    assert all(type(entry) is rest.Described for entries in found.values() for entry in entries)
    assert all(type(entry) is rest.Rest for entries in rest.rules(ACME, acme()).values() for entry in entries)


def _profile(cat: Catalogue) -> rest.Profile:
    """The profile `toolset_for` made for Acme, read back from what it parsed."""
    rest.toolset_for(cat, "acme")
    return next(profile for profile, (read, _) in rest._parsed.items() if read is cat and profile.vendor == "acme")


def test_the_profile_made_from_a_block_is_held_to_what_no_catalogue_can_change():
    profile = _profile(described())
    assert (profile.data, profile.kept_token, profile.host_field, profile.token_field, profile.tie_field) == (
        True, True, "host", "token", "")
    assert (profile.auth, profile.agent_in_user_agent, profile.page_link, profile.error_text, profile.hosts) == (
        "Bearer", True, ("cursor",), ("error", "detail"), (".acme.example", ".acme-eu.example"))
    assert profile.never_open is rest.NEVER_OPENED and profile.always_redact is rest.ALWAYS_REDACTED
    assert rest.NEVER_OPENED == ("tokens", "api-tokens", "keys", "secret", "secrets", "credentials", "factors",
                                 "sessions", "lifecycle", "roles", "authn", "oauth2", "grants")
    assert profile.forbidden is None and profile.placeholder == "{host}" and profile.sample == "acme.acme.example"
    with pytest.raises(ValueError, match="host_field and host_of are set together"):
        dataclasses.replace(profile, host_of=None)


def test_a_host_from_the_lease_is_held_to_the_vendors_hosts_when_it_is_read_and_again_where_it_is_used():
    cat = described()
    profile = _profile(cat)
    entry = rest.rules(profile, cat)["acme_people_read"][0]

    def leased(host):
        return rest.Lease(profile, calling([{"credential": {"token": "tok-1", "host": host}, "granted": []}], cat),
                          {"id": "acme-prod"})

    lease = leased("room.acme.example")
    assert (lease.key, lease.token) == ("room.acme.example", "tok-1")
    assert rest._address(profile, entry, lease, "people/p1") == "https://room.acme.example/v2/people/p1"
    refused = ("the lease on acme-prod names a host that is not an Acme host, so nothing is sent there; an admin can "
               "save the connection again")
    for host in ("evil.example", "room.acme.example:8443", "room.acme.example@evil.example", "10.0.0.7", "localhost",
                 "room.acme.example/x", "", None):
        with pytest.raises(Failed) as exc:
            leased(host)
        assert str(exc.value) == refused
        # Whatever a lease came to hold, the address is not made for a host that is not the vendor's.
        lease.key = host
        with pytest.raises(Failed) as exc:
            rest._address(profile, entry, lease, "people/p1")
        assert str(exc.value) == refused
    with pytest.raises(Failed, match="^the lease on acme-prod carries no Acme token$"):
        rest.Lease(profile, calling([{"credential": {"host": "room.acme.example"}}], cat), {"id": "acme-prod"})


@pytest.mark.parametrize("rule,says", [
    ({"method": "GET"}, "write[0] method must be one of POST, PUT, PATCH"),
    ({"method": "DELETE"}, "write[0] method DELETE is for a permission of the destroy tier, not mutate"),
    ({"path": "people/**"}, "write[0] path 'people/**' may not use **: a change names every segment of its path"),
    ({"path": "people/*/keys"}, "write[0] 'people/*/keys' names a call that is never sent"),
    ({"segment": None}, "write[0] path 'people/*' has a *, so it must say what one is: segment"),
    ({"segment": "("}, "write[0] path 'people/*' has a *, so it must say what one is: segment"),
    ({"path": "people", "segment": ID}, "write[0] segment is for a path with a * in it"),
    ({"about": ""}, "write[0] about must say what the change does, in a sentence"),
    ({"headers": {"x": 1}}, ("write[0] must be {method, path, about, body}, with segment when the path has a *; it "
                             "may also say query and example")),
    ({"query": {"x": [1]}}, "write[0] query must be a mapping of query parameters the change is sent with"),
    ({"query": {"x": "{host}"}}, "write[0] query must be a mapping of query parameters the change is sent with"),
    ({"example": {"body": {"name": "Ada"}}}, "write[0] example must be {path, text, body}, with a path"),
    ({"example": {"path": "people/NOT-AN-ID", "body": {"name": "Ada"}}},
     "write[0] example 'people/NOT-AN-ID' is not a path its own rule allows"),
    ({"example": {"path": "people/ada1", "body": {"name": 5}}},
     "write[0] example body does not fit its own rule: body.name must be text"),
    ({"example": {"path": "people/ada1", "text": "x", "body": {"name": "Ada"}}},
     "write[0] example 'people/ada1' must say text when its path holds {text}, and only then"),
    ({"body": None}, "write[0] body must be none, {fixed: {...}} or {schema: {...}}"),
    ({"body": {"fixed": {}, "schema": {}}}, "write[0] body must be none, {fixed: {...}} or {schema: {...}}"),
    ({"body": {"fixed": {"profile": {"password": "x"}}}}, "write[0] body.fixed.profile.password is never written"),
    ({"body": {"schema": {"type": "string", "maxLength": 5}}}, "write[0] body schema must be an object at the top"),
    ({"body": {"schema": {"$ref": "#/x"}}}, ("write[0] body schema says $ref, which is not read here: a schema takes type, "
                                            "properties, required, enum, const, pattern, maxLength, maxItems, items")),
    ({"body": {"schema": {"anyOf": [{"type": "object"}]}}}, "write[0] body schema says anyOf, which is not read here"),
    ({"body": {"schema": {"type": "object", "properties": {}, "additionalProperties": True}}},
     "write[0] body schema says additionalProperties, which is not read here"),
    ({"body": {"schema": {"type": "object"}}}, "write[0] body schema: an object lists every key it takes under properties"),
    ({"body": {"schema": {"type": "object", "properties": {"a": {"type": "string"}}}}},
     "write[0] body.a schema: text needs maxLength, pattern or enum"),
    ({"body": {"schema": {"type": "object", "properties": {"a": {"type": "string", "pattern": "("}}}}},
     "write[0] body.a schema: pattern is not a pattern that can be read"),
    ({"body": {"schema": {"type": "object", "properties": {"a": {"type": "array", "items": {"type": "boolean"}}}}}},
     "write[0] body.a schema: a list needs maxItems"),
    ({"body": {"schema": {"type": "object", "properties": {"a": {"type": "integer", "maxLength": 3}}}}},
     "write[0] body.a schema: maxLength is not for integer"),
    ({"body": {"schema": {"type": "object", "properties": {"a": {"type": "date"}}}}},
     "write[0] body.a schema must say its type: one of object, array, string, integer, number, boolean"),
    ({"body": {"schema": {"type": "object", "required": ["b"], "properties": {"a": {"const": 1}}}}},
     "write[0] body schema: required names keys that are under properties"),
    ({"body": {"schema": {"type": "object", "properties": {"a": {"enum": []}}}}},
     "write[0] body.a schema: const is one value and enum a list of them"),
    ({"body": {"schema": {"type": "object", "properties": {"password": {"type": "string", "maxLength": 9}}}}},
     "write[0] body.password is never written: a credential, or what a person signs in with"),
    ({"body": {"schema": {"type": "object", "properties": {"x": {"type": "object", "properties": {
        "clientSecret": {"type": "string", "maxLength": 9}}}}}}}, None),
    ({"body": {"schema": {"type": "object", "properties": {"profile": {"type": "object", "properties": {
        "secondEmail": {"type": "string", "maxLength": 99}}}}}}},
     "write[0] body.profile.secondEmail is never written: a credential, or what a person signs in with"),
])
def test_a_write_rule_that_is_the_wrong_shape_is_refused_when_the_catalogue_is_read(rule, says):
    entry = {**MEMBERS, "write": [{**RENAME, **rule}]}
    if says is None:  # `client_secret` is never written; `clientSecret` is another spelling this list does not hold
        rest.toolset_for(described(write=entry), "acme")
        return
    with pytest.raises(ToolsetError) as exc:
        rest.toolset_for(described(write=entry), "acme")
    said = str(exc.value)
    assert said.startswith("BAB_TOOLS names acme, and the catalogue cannot serve it: acme_people_write extra.rest[0] ")
    assert says in said and "\n" not in said


def test_every_sign_in_attribute_and_every_credential_key_is_refused_in_a_write_rule():
    for key in ("login", "email", "secondEmail", "mobilePhone", "primaryPhone", "password", "credentials"):
        schema = {"type": "object", "properties": {"profile": {"type": "object", "properties": {
            key: {"type": "string", "maxLength": 99}}}}}
        with pytest.raises(ToolsetError, match=f"body.profile.{key} is never written"):
            rest.toolset_for(described(write={**MEMBERS, "write": [{**RENAME, "body": {"schema": schema}}]}), "acme")
    # An attribute that is none of them can be listed, and DELETE is a rule for the destroy tier.
    ok = {"type": "object", "properties": {"profile": {"type": "object", "properties": {"department": {
        "type": "string", "maxLength": 99}}}}}
    rest.toolset_for(described(write={**MEMBERS, "write": [{**RENAME, "body": {"schema": ok}}]}), "acme")
    gone = {"method": "DELETE", "path": "people/*", "segment": ID, "about": "Remove a person.", "body": "none"}
    made = rest.toolset_for(described(write={**MEMBERS, "write": [gone]}, tier="destroy"), "acme")
    assert made.tool("write").permissions == ("acme_people_write",)


def test_a_body_is_held_to_the_shape_its_rule_says_and_a_sentence_names_keys_never_values():
    schema = RENAME["body"]["schema"]
    for body in ({"name": "Ada"}, {"name": "Ada", "tags": ["a", "b"], "active": False, "rank": 3}):
        assert rest._fits(schema, body) is None
    for body, says in (
            ("Ada", "body must be an object"),
            ({}, "body needs name"),
            ({"name": "Ada", "role": "admin"}, "body has a key the rule does not take: role"),
            ({"name": "Ada", "x y\n": 1}, "body has a key the rule does not take: one that is not a plain name"),
            ({"name": 5}, "body.name must be text"),
            ({"name": "x" * 81}, "body.name is at most 80 characters"),
            ({"name": "Ada", "tags": ["a", "c"]}, 'body.tags[] must be "a" or "b"'),
            ({"name": "Ada", "tags": ["a"] * 4}, "body.tags must be a list of at most 3"),
            ({"name": "Ada", "active": "yes"}, "body.active must be true or false"),
            ({"name": "Ada", "rank": True}, "body.rank must be a whole number"),
            ({"name": "Ada", "rank": 1.5}, "body.rank must be a whole number")):
        assert rest._fits(schema, body) == says
    ids = {"type": "object", "required": ["id", "scope"], "properties": {
        "id": {"type": "string", "pattern": "^[a-z0-9]{4,12}$"}, "scope": {"const": "USER"}, "n": {"const": 1}}}
    assert rest._fits(ids, {"id": "abcd", "scope": "USER"}) is None
    assert rest._fits(ids, {"id": "abcd\n", "scope": "USER"}) == "body.id must match ^[a-z0-9]{4,12}$"
    assert rest._fits(ids, {"id": "abcd", "scope": "GROUP"}) == 'body.scope must be "USER"'
    assert rest._fits(ids, {"id": "abcd", "scope": "USER", "n": True}) == "body.n must be 1"
    # An object that lists no key takes no body at all: such a rule opens nothing.
    closed = {"type": "object", "required": ["profile"], "properties": {"profile": {"type": "object", "properties": {}}}}
    assert rest._takes_nothing(closed) and not rest._takes_nothing(schema) and not rest._takes_nothing(ids)
    assert rest._fits(closed, {"profile": {}}) == "body.profile is empty: it says nothing to change"
    assert rest._fits(closed, {"profile": {"department": "x"}}) == "body.profile has a key the rule does not take: department"


# ---- a vendor whose token is made for each lease: fixed hosts, free text, text answers ----

LEASED = {"scope": "acme:read", "write_scope": "acme:write", "about": "Acme files through the room's permissions.",
          "hosts": ["files.acme.example", "tables.acme.example"], "lease": {"who": "account"}, "auth": "Bearer",
          "page": {"token": "next"}, "error_text": "error.message", "smaller": "ask for a smaller range"}
NOTES = {"service": "files", "base": "https://files.acme.example/v1", "allow": ["notes", "notes/*", "notes/*/cells/{text}"],
         "params": ["as", "limit"], "defaults": {"limit": 20},
         "text": [{"path": "notes/*", "query": {"as": ["text/plain", "text/markdown"]}}],
         "examples": [{"path": "notes/n1/cells/{text}", "text": "Sheet1!A1", "about": "One cell."}]}
FILL = {"service": "tables", "base": "https://tables.acme.example/v2", "write": [
    {"method": "PUT", "path": "tables/*/cells/{text}", "segment": ID, "about": "Write cells.", "query": {"as": "typed"},
     "body": {"schema": {"type": "object", "required": ["values"], "properties": {"values": {
         "type": "array", "maxItems": 4, "items": {"type": ["string", "integer", "boolean", "null"], "maxLength": 5}}}}},
     "example": {"path": "tables/t123/cells/{text}", "text": "A1:B2", "body": {"values": ["a", 1, True, None]}}}]}


def leased(read=None, write=None, *, block=None) -> Catalogue:
    return described(read or NOTES, write or FILL, block=LEASED if block is None else block)


def test_a_vendor_can_say_its_token_is_made_for_each_lease_and_name_its_hosts_whole():
    api = leased().vendor("acme").api
    assert (api.leased, api.keep, api.host, api.who, api.hosts, api.smaller) == (
        True, (), "", "account", ("files.acme.example", "tables.acme.example"), "ask for a smaller range")
    assert not described().vendor("acme").api.leased and described().vendor("acme").api.who == ""
    # A host of such a vendor is one of them as it is written, and nothing near one.
    assert [api.host_of(h) for h in ("files.acme.example", "x.files.acme.example", "acme.example", "files.acme.example:443",
                                     "FILES.acme.example", None)] == ["files.acme.example", None, None, None, None, None]
    profile = _profile(leased())
    assert (profile.fixed_hosts, profile.hosts, profile.host_field, profile.tie_field, profile.who_field,
            profile.kept_token, profile.data, profile.narrow, profile.shorten) == (
        api.hosts, (), "", "", "account", False, True, "ask for a smaller range", "ask for a smaller range")
    for changed, says in (
            ({"connect": {"keep": ["token"], "host": "site"}}, "says both connect and lease"),
            ({"lease": {}}, "lease must be {who}: the field of a lease's credential that names who the vendor sees"),
            ({"lease": {"who": "The Account"}}, "lease must be {who}"),
            ({"lease": {"who": "account", "host": "site"}}, "lease must be {who}"),
            ({"hosts": [".acme.example"]}, "hosts must each be a whole host name in lower case, e.g. api.example.com"),
            ({"hosts": ["Files.acme.example"]}, "hosts must each be a whole host name"),
            ({"hosts": ["files.acme.example:8443"]}, "hosts must each be a whole host name"),
            ({"hosts": ["10.0.0.7"]}, "hosts must each be a whole host name"),
            ({"hosts": ["files.acme.svc"]}, "and none inside a cluster or a private network"),
            ({"hosts": ["localhost"]}, "hosts must each be a whole host name"),
            ({"hosts": []}, "hosts must each be a whole host name"),
            ({"smaller": "x" * 201}, "smaller must say how an answer that is too long is made smaller"),
            ({"smaller": ["limit"]}, "smaller must say how an answer that is too long is made smaller")):
        with pytest.raises(CatalogueError) as exc:
            leased(block={**LEASED, **changed})
        assert str(exc.value).startswith("vendor 'acme': rest ") and says in str(exc.value) and "\n" not in str(exc.value)
    # A profile cannot have both a suffix and whole hosts, or whole hosts that are not names.
    for changed in ({"hosts": (".acme.example",)}, {"tie_field": "org"}, {"fixed_hosts": ("localhost",)},
                    {"fixed_hosts": ("files.acme.example:443",)}):
        with pytest.raises(ValueError, match="fixed_hosts are whole host names"):
            dataclasses.replace(profile, **changed)


# ---- a kept token on hosts named whole, in a header of the vendor's own -------------------

ONE_HOST = {"scope": "acme:read", "write_scope": "acme:write", "about": "Acme at one address for every room.",
            "hosts": ["api.acme.example"], "connect": {"keep": ["token"]}, "auth": "Fastly-Key",
            "page": {"link": ["page"]}, "error_text": "msg"}
PAGES = {"service": "acme", "base": "https://api.acme.example/v1", "accept": "application/vnd.api+json",
         "allow": ["certificates"], "params": ["page[number]", "page[size]", "filter[tls_domains.id]", "sort"],
         "max": {"page[size]": 100}, "examples": [{"path": "certificates", "query": {"page[size]": 20}}]}
PURGE = {"service": "acme", "base": "https://api.acme.example/v1", "write": [
    {"method": "POST", "path": "sites/*/purge/{text}", "segment": ID, "about": "Purge one key.", "body": "none"}]}


def test_a_vendor_can_keep_a_token_and_name_its_hosts_whole_so_a_connection_has_no_host():
    cat = described(PAGES, PURGE, block=ONE_HOST)
    api = cat.vendor("acme").api
    assert (api.leased, api.fixed, api.keep, api.host, api.who, api.hosts, api.auth) == (
        False, True, ("token",), "", "", ("api.acme.example",), "Fastly-Key")
    assert (described().vendor("acme").api.fixed, leased().vendor("acme").api.fixed) == (False, True)
    assert [api.host_of(h) for h in ("api.acme.example", "x.api.acme.example", "acme.example", "api.acme.example:443",
                                     "API.acme.example", None)] == ["api.acme.example", None, None, None, None, None]
    profile = _profile(cat)
    assert (profile.fixed_hosts, profile.hosts, profile.host_field, profile.tie_field, profile.who_field,
            profile.kept_token, profile.auth, profile.not_found) == (
        api.hosts, (), "", "", "", True, "Fastly-Key", "it is not there, or the connection's token cannot see it")
    # Such a block is held like any other: a suffix is not a whole host, and a host a room could name is not taken.
    for changed, says in (({"hosts": [".acme.example"]}, "hosts must each be a whole host name in lower case"),
                          ({"hosts": ["api.acme.svc"]}, "and none inside a cluster or a private network"),
                          ({"connect": {"keep": ["token"], "host": "site"}}, "hosts must each be a suffix with its leading dot"),
                          ({"connect": {"keep": []}}, "connect.keep must be [token]"),
                          ({"auth": "X-Api-Key"}, "auth must be one of Bearer, SSWS, or a header that takes the token alone")):
        with pytest.raises(CatalogueError) as exc:
            described(PAGES, PURGE, block={**ONE_HOST, **changed})
        assert str(exc.value).startswith("vendor 'acme': rest ") and says in str(exc.value)
    # Its entries are on the hosts as written, and no placeholder stands anywhere.
    for entry, says in (({"base": "https://{host}/v1"}, "base must be https on api.acme.example"),
                        ({"base": "https://api.acme.example.evil.example/v1"}, "base must be https on api.acme.example"),
                        ({"accept": "text/html"}, "accept must be one of application/json, application/vnd.api+json"),
                        ({"params": ["page[size][x]"], "max": {}, "examples": []}, "params must list the query parameters"),
                        ({"params": ["[size]"], "max": {}, "examples": []}, "params must list the query parameters"),
                        ({"query": {"page[size]": 5}}, "query must be a mapping of query parameters the tool sets itself")):
        with pytest.raises(ToolsetError) as exc:
            rest.toolset_for(described({**PAGES, **entry}, PURGE, block=ONE_HOST), "acme")
        assert says in str(exc.value), entry
    found = rest.rules(profile, cat)
    assert (found["acme_people_read"][0].accept, found["acme_people_write"][0].accept) == (
        "application/vnd.api+json", "application/json")
    assert rest.rules(_profile(described()), described())  # an entry that says no accept asks for plain JSON
    assert rest.ACCEPTS == ("application/json", "application/vnd.api+json") and catalogue.AUTH_HEADERS == ("Fastly-Key",)
    assert not set(catalogue.AUTH_HEADERS) & set(catalogue.AUTH_SCHEMES)
    # The one header a token rides in, by the profile's auth and nothing a catalogue names itself.
    assert rest._signed(profile, "t") == {"Fastly-Key": "t"}
    assert rest._signed(_profile(described()), "t") == {"Authorization": "Bearer t"}
    # A body that says it is JSON by its suffix is read; one that does not is not.
    assert rest._json("application/vnd.api+json; charset=utf-8", b'{"data": []}') == {"data": []}
    assert rest._json("application/json", b"[1]") == [1] and rest._json("text/html+json", b"{}") is None
    assert rest._json("application/vnd.api+xml", b"{}") is None


def test_the_minter_of_such_a_vendor_keeps_the_token_alone_and_reads_no_host_from_a_connection():
    from bab.service.keys import Connections
    from bab.service.minters import KeptTokenMinter, NotConfigured
    from tests.conftest import FakeKeys

    keys = FakeKeys()
    minter = KeptTokenMinter(described(PAGES, PURGE, block=ONE_HOST).vendor("acme"), Connections(keys))
    for spec in (None, {}, {"site": "evil.example", "host": "evil.example", "domain": "evil.example"}):
        minter.check_spec(spec)
        assert minter.host(spec) == "" and not minter.remade(spec, {"site": "other.example"})
    with pytest.raises(NotConfigured):
        minter.mint("ledger", "acme", {}, [], 60)
    minter.keep("acme", {"token": "kept-token"}, {"site": "evil.example"})
    keys.deliver()
    assert keys.stored["acme"]["values"] == {"token": "kept-token"}
    minted = minter.mint("ledger", "acme", {"site": "evil.example"}, [], 60)
    assert (minted.credential, minted.handle) == ({"token": "kept-token"}, {"connection": "acme"})


@pytest.mark.parametrize("entry,says", [
    ({"base": "https://files.acme.example.evil.example/v1"}, "base must be https on files.acme.example or tables.acme.example"),
    ({"base": "https://{host}/v1"}, "base must be https on files.acme.example or tables.acme.example"),
    ({"base": "https://files.acme.example/v1/{host}"}, "base must be https on files.acme.example"),
    ({"allow": ["notes/{host}"], "text": [], "examples": []}, "allow 'notes/{host}' is not a path glob"),
    ({"query": {"site": "{host}"}}, "query names {host}, and a connection of Acme has no key to stand there"),
    ({"allow": ["notes/{text}{text}"], "text": [], "examples": []}, "may hold {text} once, as a whole segment or before a :verb"),
    ({"text": [{"path": "notes/*", "query": {"as": ["text/plain"]}, "cap": 5}]}, "text must be a list of {path, query}"),
    ({"text": [{"path": "notes", "query": {"format": ["text"]}}]}, "text 'notes' query must name params of its entry"),
    ({"text": [{"path": "notes/**", "query": {"as": ["text/plain"]}}]}, "text 'notes/**' must be one of its entry's allow paths"),
    ({"examples": [{"path": "notes/n1/cells/{text}"}]}, "must say text when its path holds {text}, and only then"),
    ({"examples": [{"path": "notes/n1", "text": "x"}]}, "must say text when its path holds {text}, and only then"),
    ({"examples": [{"path": "notes/{text}", "text": "n1"}]}, "example 'notes/{text}' is not a path its own entry opens"),
])
def test_an_entry_of_such_a_vendor_is_held_to_its_hosts_and_to_where_free_text_may_stand(entry, says):
    with pytest.raises(ToolsetError) as exc:
        rest.toolset_for(leased(read={**NOTES, **entry}), "acme")
    said = str(exc.value)
    assert said.startswith("BAB_TOOLS names acme, and the catalogue cannot serve it: acme_people_read extra.rest[0] ")
    assert says in said and "\n" not in said


def test_free_text_and_text_answers_are_in_a_tool_only_for_a_vendor_whose_rows_use_them():
    plain = rest.toolset_for(described(), "acme")
    assert {"text", "start"} & set(plain.tool("read").input_schema["properties"]) == set()
    assert "text" not in plain.tool("write").input_schema["properties"]
    made = rest.toolset_for(leased(), "acme")
    assert {"text", "start"} <= set(made.tool("read").input_schema["properties"])
    assert "text" in made.tool("write").input_schema["properties"] and "start" not in made.tool("write").input_schema["properties"]
    assert made.tool("read").input_schema["required"] == ["service", "path"]


def test_free_text_is_encoded_whole_and_a_glob_takes_it_only_where_it_writes_it():
    assert rest._free("Sheet1!A1:C10") == "Sheet1%21A1%3AC10"
    assert rest._free("a/b?c#d%e f") == "a%2Fb%3Fc%23d%25e%20f" and rest._free("..x") == "..x"
    for text in (None, "", " ", ".", "..", "....", "a\nb", "a\rb", "a\x00", "\ud800", "x" * (rest.TEXT_MAX + 1), 5, ["a"]):
        assert rest._free(text) is None, text
    profile = _profile(leased())
    assert rest._matches(profile, "notes/*/cells/{text}", "", "notes/n1/cells/{text}")
    for glob in ("notes/*", "notes/**", "**", "notes/*/cells/*"):
        assert not rest._matches(profile, glob, "", "notes/{text}") and not rest._matches(profile, glob, "", "notes/n1/cells/{text}")
    # Any other vendor's globs are read as they were, and take no free text at all.
    assert rest._matches(ACME, "users/**", "org-77", "users/{text}")
    with pytest.raises(Invalid, match="^path is letters, digits"):
        rest.shaped("users/{text}", ACME)
    rest.shaped("notes/n1/cells/{text}", profile)
    rest.shaped("notes/n1/cells/{text}:append", profile)
    for path in ("notes/{text}/cells/{text}", "notes/n{text}", "notes/{text}s", "notes/{text"):
        with pytest.raises(Invalid):
            rest.shaped(path, profile)
    assert rest._filled({"text": "A1:B2"}, "t/{text}") == "A1%3AB2" and rest._filled({}, "t/x") == ""
    with pytest.raises(Invalid, match="this path has none"):
        rest._filled({"text": "A1"}, "t/x")


def test_a_body_value_can_be_one_of_several_plain_kinds_and_nothing_else():
    rule = rest.rules(_profile(leased()), leased())["acme_people_write"][0].writes[0]
    assert (rule.query, rule.example) == ((("as", "typed"),), {
        "path": "tables/t123/cells/{text}", "text": "A1:B2", "body": {"values": ["a", 1, True, None]}})
    for values in (["a", 1, True], [None, "abcde", 0, False]):
        assert rest._fits(rule.body, {"values": values}) is None
    one_of = "body.values[] must be one of: text, a whole number, true or false, null"
    for values, says in (([1.5], one_of), ([{"a": 1}], one_of), ([["a"]], one_of),
                         (["abcdef"], "body.values[] is at most 5 characters")):
        assert rest._fits(rule.body, {"values": values}) == says
    cell = FILL["write"][0]["body"]["schema"]["properties"]["values"]["items"]
    for changed, says in (({"type": ["string"]}, "a list of types is two or more of string, integer, number, boolean, null, each once"),
                          ({"type": ["string", "string"]}, "a list of types is two or more of"),
                          ({"type": ["string", "object"]}, "a list of types is two or more of"),
                          ({"type": ["string", None]}, "a list of types is two or more of"),
                          ({"type": ["string", "integer"], "maxLength": None}, "text needs maxLength, pattern or enum"),
                          ({"type": ["integer", "boolean"]}, "maxLength is not for integer or boolean"),
                          ({"type": ["string", "integer"], "properties": {}}, "properties is not for string or integer")):
        schema = {"type": "object", "properties": {"values": {"type": "array", "maxItems": 3, "items": {
            k: v for k, v in {**cell, **changed}.items() if v is not None or k == "type"}}}}
        with pytest.raises(ToolsetError, match=says):
            rest.toolset_for(leased(write={**FILL, "write": [{**FILL["write"][0], "body": {"schema": schema}, "example": None}]}), "acme")


def test_an_answer_that_is_text_is_cut_to_what_fits_whatever_it_is_made_of(monkeypatch):
    profile = _profile(leased())
    at = rest.At("files notes/n1", "acme-prod", "", "acme_people_read", {}, "ada@acme.example")
    out = json.loads(rest.fitted_text(profile, "text/plain; charset=utf-8", "\ufeffhello\n".encode(), at, None))
    assert out == {"text": "hello\n", "format": "text/plain", "characters": 6}
    # Quotes and line breaks are twice as long written as JSON: the cut still fits one answer.
    for body in ('"\n' * 100_000, "\\" * 150_000, "é" * 200_000, "x" * 200_000):
        said = rest.fitted_text(profile, "text/plain", body.encode(), at, None)
        out = json.loads(said)
        assert len(said) <= tools.OUTPUT_CAP and out["truncated"] is True and out["next_start"] == len(out["text"]) > 30_000
        assert body.startswith(out["text"]) and out["characters"] == len(body)
        after = json.loads(rest.fitted_text(profile, "text/plain", body.encode(), at, out["next_start"]))
        assert after["start"] == out["next_start"] and body[out["next_start"]:].startswith(after["text"])
    for kind in ("application/pdf", "image/png", "", "texty/plain"):
        with pytest.raises(Failed, match="which is not read as text$"):
            rest.fitted_text(profile, kind, b"x", at, None)
    for kind in ("text/csv", "TEXT/Markdown; charset=UTF-8", "application/json", "application/x-yaml"):
        assert json.loads(rest.fitted_text(profile, kind, b"x", at, None))["text"] == "x"
    # What is read of an answer that is text is its first bytes and one more, so its reader knows.
    vendor = Vendor(httpx.Response(200, content=b"y" * (3 * rest.MAX_BYTES), headers={"content-type": "text/plain"}))
    monkeypatch.setattr(rest, "TRANSPORT", httpx.MockTransport(vendor))
    url = "https://files.acme.example/v1/notes/n1"
    _, _, raw, _ = rest._exchange(profile, "GET", url, [], "tok-1", None, cut=rest.TEXT_BYTES)
    assert len(raw) == rest.TEXT_BYTES + 1
    with pytest.raises(Failed, match="^the answer is larger than 1024 KiB and was not read; ask for a smaller range$"):
        rest._exchange(profile, "GET", url, [], "tok-1", None)


def test_a_lease_that_is_made_for_the_call_is_not_tied_to_a_connection_and_says_who_it_is_for():
    cat = leased()
    profile = _profile(cat)
    entry = rest.rules(profile, cat)["acme_people_read"][0]

    def taken(credential):
        return rest.Lease(profile, calling([{"credential": credential, "granted": []}], cat), {"id": "acme-prod"})

    lease = taken({"token": "tok-1", "account": "ada@acme.example"})
    assert (lease.key, lease.token, lease.who) == ("", "tok-1", "ada@acme.example")
    assert rest._address(profile, entry, lease, "notes/n1") == "https://files.acme.example/v1/notes/n1"
    assert rest._address(profile, entry, lease, "notes/n1/cells/{text}", "A1%3AB2") == (
        "https://files.acme.example/v1/notes/n1/cells/A1%3AB2")
    # A name that is not a plain one is in no sentence; a lease with no token is no lease.
    assert taken({"token": "tok-1", "account": "ada\n<script>"}).who == "" and taken({"token": "tok-1"}).who == ""
    with pytest.raises(Failed, match="^the lease on acme-prod carries no Acme token$"):
        taken({"account": "ada@acme.example"})
    # Whatever an entry came to say, nothing is sent to a host that is not the vendor's, or with {text} unfilled.
    for base in ("https://evil.example/v1", "https://files.acme.example.evil.example/v1"):
        with pytest.raises(Failed, match="^the catalogue names a base for files that is not on an Acme host"):
            rest._address(profile, dataclasses.replace(entry, base=base), lease, "notes/n1")
    with pytest.raises(Failed, match="was not filled, so nothing is sent$"):
        rest._address(profile, entry, lease, "notes/n1/cells/{text}")
    at = rest._at(calling([], cat), "files notes/n1", lease, "acme_people_read")
    assert at.who == "ada@acme.example"
    with pytest.raises(Failed) as exc:
        rest.answered(profile, 403, "application/json", b'{"error": {"message": "tok-1 is not an editor"}}', at, "tok-1")
    assert str(exc.value) == ("Acme refused files notes/n1 on acme-prod: <token> is not an editor. The room allowed the "
                              "call, so this is what ada@acme.example may do at Acme") and exc.value.outcome == "denied"
    with pytest.raises(Failed, match="^files notes/n1 was not found on acme-prod: it is not there, or ada@acme.example may not see it$"):
        rest.answered(profile, 404, "application/json", b"{}", at, "tok-1")
    with pytest.raises(rest.Expired):
        rest.answered(profile, 401, "application/json", b"{}", at, "tok-1")
    nobody = dataclasses.replace(at, who="")
    with pytest.raises(Failed, match="so this is what the lease may do at Acme$"):
        rest.answered(profile, 403, "application/json", b"{}", nobody, "tok-1")


def test_text_and_start_are_not_arguments_of_a_vendor_whose_rows_use_neither(monkeypatch):
    cat = described()
    profile = _profile(cat)
    vendor = Vendor(httpx.Response(200, json=[{"id": "p1"}]))
    monkeypatch.setattr(rest, "TRANSPORT", httpx.MockTransport(vendor))
    row = {"id": "acme-prod", "name": "Acme", "permissions": ["acme_people_read"], "expanded": ["acme_people_read"],
           "waiting": []}
    lease = {"credential": {"token": "tok-1", "host": "room.acme.example"}, "granted": ["acme_people_read"]}
    call = Call(agent="ledger", arguments={"path": "people", "text": "A1", "start": 5}, catalogue=cat,
                lease=lambda where, fresh=False: lease, held=lambda vendor: [row])
    assert json.loads(rest.read(profile, call)) == {"items": [{"id": "p1"}], "count": 1}
    assert str(vendor.sent[-1].url) == "https://room.acme.example/v2/people?limit=20"


# ---- what a profile may switch on, each off unless it says so -----------------------

SWITCHES = {"exact_hosts": (), "never_whole": False, "redact": (), "dollar_query": False, "loose_paths": False,
            "page_next": ""}
WHOLE = "https://api.acme.example/v1/orgs/{org}"
# Acme again, with every switch on: its hosts named whole, and its own words for the rest.
ZED = dataclasses.replace(
    ACME, hosts=(), exact_hosts=("api.acme.example",), dollar_query=True, loose_paths=True, never_whole=True,
    redact=("env.value", "password"), page_next="nextLink", never_query=("as_user", "$expand"),
    never_data=(), never_credential=(), never_credential_ends=(), never_open=("**/vaults/*/items", "runcommands"),
    post_verbs=(), page_token="", shorten="ask for a smaller page with $top")


def switched(*entries) -> Catalogue:
    return acme(*(entries or ({"service": "directory", "base": WHOLE, "allow": ["users", "Users/*", "vaults/*"],
                               "query": {"api-version": "2024-01-01", "$select": "id,name"}},)))


def test_every_switch_is_off_for_a_profile_that_does_not_say_it_and_for_every_vendor_there_was():
    cat = catalogue.load("catalogues/room.yaml")
    made = [tools_gcp.GCP, ACME]
    for vendor in ("okta", "fastly", "gworkspace"):
        rest.toolset_for(cat, vendor)
        made.append(next(p for p, (read, _) in rest._parsed.items() if read is cat and p.vendor == vendor))
    assert [p.vendor for p in made] == ["gcp", "acme", "okta", "fastly", "gworkspace"]
    for profile in made:
        assert {name: getattr(profile, name) for name in SWITCHES} == SWITCHES, profile.vendor
    assert {f.name: f.default for f in dataclasses.fields(rest.Profile) if f.name in SWITCHES} == SWITCHES


@pytest.mark.parametrize("changed,says", [
    ({"hosts": (".acme.example",)}, "exact_hosts are whole host names"),
    ({"exact_hosts": ("localhost",)}, "exact_hosts are whole host names"),
    ({"exact_hosts": (".acme.example",)}, "exact_hosts are whole host names"),
    ({"tie_field": ""}, "exact_hosts are whole host names"),
    ({"fixed_hosts": ("api.acme.example",), "tie_field": ""}, "fixed_hosts are whole host names"),
    ({"redact": ("Env.Value",)}, "redact lists key names, or the dotted end of a key path, in lower case"),
    ({"redact": ("a b",)}, "redact lists key names"),
    ({"never_query": ("$Expand",)}, "written in lower case"),
])
def test_a_switch_that_is_said_wrongly_is_refused_when_the_profile_is_made(changed, says):
    with pytest.raises(ValueError, match=says):
        dataclasses.replace(ZED, **changed)


def test_hosts_named_whole_take_a_base_on_one_of_them_and_still_hold_a_call_to_its_connection():
    found = rest.rules(ZED, switched())
    entry = found["acme_directory_read"][0]
    assert entry.query == (("api-version", "2024-01-01"), ("$select", "id,name"))
    # A name before the host, a name after it, a port and another host are each not the host.
    for base in ("https://eu.api.acme.example/v1/orgs/{org}", "https://api.acme.example.net/v1/orgs/{org}",
                 "https://api.acme.example:8443/v1/orgs/{org}", "https://acme.example/v1/orgs/{org}",
                 "http://api.acme.example/v1/orgs/{org}"):
        with pytest.raises(ToolsetError) as exc:
            rest.rules(ZED, switched({"service": "directory", "base": base, "allow": ["users"]}))
        assert str(exc.value) == ("acme_directory_read extra.rest[0] base must be https on api.acme.example, with a "
                                  "plain path and no query")
    # The placeholder is still what holds a call to its connection, and the lease is still tied to it.
    with pytest.raises(ToolsetError, match="does not hold a call to the org it is for"):
        rest.rules(ZED, switched({"service": "directory", "base": "https://api.acme.example/v1", "allow": ["users"]}))
    row = {"id": "acme-prod"}
    lease = rest.Lease(ZED, calling([{"credential": {"acme_token": "tok-1", "acme_org": "org-77"}}]), row, "org-77")
    assert rest._address(ZED, entry, lease, "users") == "https://api.acme.example/v1/orgs/org-77/users"
    with pytest.raises(Failed, match="is for another org than the room's row names$"):
        rest.Lease(ZED, calling([{"credential": {"acme_token": "tok-1", "acme_org": "org-78"}}]), row, "org-77")
    # A base that is not on one of them is not sent to, whatever was read when the catalogue was.
    with pytest.raises(Failed, match="names a base for directory that is not on an Acme host"):
        rest._address(ZED, dataclasses.replace(entry, base="https://eu.api.acme.example/v1"), lease, "users")


def test_a_query_key_may_start_with_a_dollar_only_for_a_profile_that_says_so():
    assert rest._asked(ZED, {"query": {"$filter": "name eq 'a'", "$top": 5, "api-version": "2024-01-01"}}) == [
        ("$filter", "name eq 'a'"), ("$top", "5"), ("api-version", "2024-01-01")]
    for key in ("$", "$$top", "$1", "top$", "$to p"):
        with pytest.raises(Invalid, match="a query key is a parameter name as the Acme API spells it"):
            rest._asked(ZED, {"query": {key: 1}})
    entry = rest.rules(ZED, switched())["acme_directory_read"][0]
    assert rest.settled(ZED, [("$top", "5")], entry, "directory", "org-77") == [
        ("$top", "5"), ("api-version", "2024-01-01"), ("$select", "id,name")]
    # What the room sets a call cannot change, and what is never sent is refused in any case.
    for pairs, says in (([("$SELECT", "password")], "the query key $SELECT is set by the room on directory and a call cannot change it"),
                        ([("API-Version", "2015-01-01")], "the query key API-Version is set by the room on directory and a call cannot change it"),
                        ([("$Expand", "userData")], "the query key $Expand is never sent to Acme; no permission in the room allows it")):
        with pytest.raises(Refused) as exc:
            rest.settled(ZED, pairs, entry, "directory", "org-77")
        assert str(exc.value) == says
    with pytest.raises(ToolsetError, match="query must be a mapping of query parameters the tool sets itself"):
        rest.rules(ZED, switched({"service": "directory", "base": WHOLE, "allow": ["users"], "query": {"$expand": "x"}}))
    # A profile that does not say so takes no such key: from an agent, or from its catalogue.
    with pytest.raises(Invalid, match="a query key is a parameter name as the Acme API spells it"):
        rest._asked(ACME, {"query": {"$top": 5}})
    with pytest.raises(Invalid, match="a query key is a parameter name as the Google API spells it"):
        rest._asked(tools_gcp.GCP, {"query": {"$filter": "x"}})
    for raw in ({"query": {"$select": "id"}}, {"examples": [{"path": "users", "query": {"$top": 5}}]}):
        with pytest.raises(ToolsetError):
            rest.rules(ACME, acme({**DIRECTORY, **raw}))
    assert rest.rules(ZED, switched({"service": "directory", "base": WHOLE, "allow": ["users"],
                                     "examples": [{"path": "users", "query": {"$top": 5}}]}))


def test_a_path_is_opened_in_any_case_only_for_a_profile_whose_vendor_reads_it_so():
    held = ["acme_directory_read"]
    found = rest.rules(ZED, switched())
    for path in ("users", "USERS", "users/Ada", "USERS/ada", "Vaults/v1"):
        assert rest.opened(ZED, found, held, "directory", path, "org-77") is not None, path
    assert rest.opened(ZED, found, held, "directory", "users/a/b", "org-77") is None
    strict = dataclasses.replace(ZED, loose_paths=False)
    found = rest.rules(strict, switched())
    assert [path for path in ("users", "USERS", "users/Ada", "Users/ada", "Vaults/v1")
            if rest.opened(strict, found, held, "directory", path, "org-77")] == ["users", "Users/ada"]
    # Acme as it was, and Google Cloud: a path in another case is not the path.
    assert rest.opened(ACME, rest.rules(ACME, acme()), held, "directory", "Users", "org-77") is None
    cat = catalogue.load("catalogues/room.yaml")
    assert tools_gcp.opened(tools_gcp.rules(cat), ["gcp_compute_read"], "compute", "Zones", "my-project-1234") is None


def test_keys_a_profile_names_are_left_out_of_every_answer_by_the_end_of_their_path():
    entry = dataclasses.replace(rest.rules(ZED, switched())["acme_directory_read"][0], redact=("token",))
    answer = {"value": [{"name": "web", "env": [{"name": "A", "value": "hunter2"}], "sku": {"value": "S1"},
                         "adminPassword": "hunter2", "Env": {"Value": "hunter2"}, "token": "t"}], "count": {"value": 1}}
    assert rest.veiled(ZED, entry, answer) == {
        "value": [{"name": "web", "env": [{"name": "A", "value": rest.REDACTED}], "sku": {"value": "S1"},
                   "adminPassword": rest.REDACTED, "Env": {"Value": rest.REDACTED}, "token": rest.REDACTED}],
        "count": {"value": 1}}
    # A profile that names none leaves an answer as its entry does, as before.
    plain = dataclasses.replace(ZED, redact=())
    assert rest.veiled(plain, dataclasses.replace(entry, redact=()), answer) is answer
    assert rest.veiled(plain, entry, answer)["value"][0] == {**answer["value"][0], "token": rest.REDACTED}
    assert rest.veiled(ACME, rest.rules(ACME, acme())["acme_directory_read"][0], {"credentials": 1, "password": 2}) == {
        "credentials": rest.REDACTED, "password": 2}


def test_what_is_never_opened_is_looked_for_in_the_whole_path_of_an_address_for_a_profile_that_says_so():
    deep = {"service": "directory", "base": f"{WHOLE}/vaults", "allow": ["*", "*/items"]}
    with pytest.raises(ToolsetError, match="allow '\\*/items' names a call that is never sent"):
        rest.rules(ZED, switched(deep))
    found = rest.rules(ZED, switched({**deep, "allow": ["*", "*/**"]}))
    entry = found["acme_directory_read"][0]
    assert rest._never_kind(ZED, "v1/items", entry.base) == "closed"
    assert rest._never_kind(ZED, "v1/ITEMS", entry.base) == "closed" and rest._never_kind(ZED, "v1/items") is None
    assert rest._never_kind(ZED, "v1/notes", entry.base) is None
    with pytest.raises(Refused) as exc:
        rest.never(ZED, "directory", "v1/items", entry.base)
    assert str(exc.value) == "directory v1/items is closed on Acme whatever a permission says; no permission in the room allows it"
    # Why a call is not opened says it is closed, under whichever base the service has.
    said = rest.not_opened(ZED, {"acme_directory_read": (dataclasses.replace(entry, allow=("*",)),)}, "acme-prod",
                           ["acme_directory_read"], "directory", "v1/items", "org-77")
    assert str(said) == str(exc.value)
    # An example under such a base is held to it too.
    with pytest.raises(ToolsetError, match="example 'v1/items' is not a path its own entry opens"):
        rest.rules(ZED, switched({**deep, "allow": ["*", "*/**"], "examples": [{"path": "v1/items"}]}))
    # A profile that does not say so looks in the path a call names and no further, as before.
    part = dataclasses.replace(ZED, never_whole=False)
    assert rest.rules(part, switched(deep)) and rest._never_kind(part, "v1/items", entry.base) is None
    assert rest._never_kind(ACME, "ada/secret", "https://api.acme.example/v1/users") == "credential"
    assert rest._never_kind(ACME, "ada", "https://api.acme.example/v1/tokens") is None


HERE = "https://api.acme.example/v1/orgs/org-77/users"


@pytest.mark.parametrize("link", [
    "https://evil.example/v1/orgs/org-77/users?$skiptoken=abc",
    "http://api.acme.example/v1/orgs/org-77/users?$skiptoken=abc",
    "https://api.acme.example:8443/v1/orgs/org-77/users?$skiptoken=abc",
    "https://user@api.acme.example/v1/orgs/org-77/users?$skiptoken=abc",
    "https://api.acme.example.evil.example/v1/orgs/org-77/users?$skiptoken=abc",
    "https://api.acme.example/v1/orgs/org-78/users?$skiptoken=abc",
    "https://api.acme.example/v1/orgs/org-77/users/ada/tokens?$skiptoken=abc",
    "https://api.acme.example/v1/orgs/org-77/users/../../org-78/users?$skiptoken=abc",
    "https://api.acme.example/v1/orgs/org-77/users?$skiptoken=abc&$expand=userData",
    "https://api.acme.example/v1/orgs/org-77/users?$skiptoken=abc&as_user=root",
    "https://api.acme.example/v1/orgs/org-77/users?$skiptoken=abc&$skiptoken=def",
    "https://api.acme.example/v1/orgs/org-77/users?a b=1",
    "https://api.acme.example/v1/orgs/org-77/users?$skiptoken=abc#frag",
    "https://api.acme.example/v1/orgs/org-77/users?$skiptoken=" + "a" * (rest.QUERY_VALUE_MAX + 1),
    "https://api.acme.example/v1/orgs/org-77/users",
    "https://api.acme.example/v1/orgs/org-77/users?api-version=2024-01-01",
    "//api.acme.example/v1/orgs/org-77/users?$skiptoken=abc",
    "", None, 7, {"href": HERE},
])
def test_a_next_page_at_any_address_but_the_calls_own_is_not_used(link):
    assert rest.next_query(ZED, link, HERE, ("api-version",)) is None
    said = rest.paged(ZED, {"value": [1], "nextLink": link}, HERE, ("api-version",))
    if link:
        assert said == {"more": "Acme names a next page at another address than this call's, so it is not read; "
                                "ask for a smaller page with $top", "value": [1]}
    else:
        assert said == {"value": [1]}


def test_the_next_page_is_the_query_of_the_calls_own_address_and_the_address_is_never_called(monkeypatch):
    link = "https://API.acme.example/V1/orgs/org-77/Users?api-version=2024-01-01&%24skiptoken=a%2Bb%3D&$filter=name%20eq%20'a'"
    assert rest.next_query(ZED, link, HERE, ("api-version",)) == {"$skiptoken": "a+b=", "$filter": "name eq 'a'"}
    assert rest.next_query(ZED, link, HERE) == {"api-version": "2024-01-01", "$skiptoken": "a+b=", "$filter": "name eq 'a'"}
    # `next` comes first, so an answer cut for length still names the page after.
    said = rest.paged(ZED, {"value": [1, 2], "nextLink": link}, HERE, ("api-version",))
    assert list(said) == ["next", "value"] and said["next"] == {"$skiptoken": "a+b=", "$filter": "name eq 'a'"}
    assert rest.paged(ZED, {"value": [1]}, HERE) == {"value": [1]} and rest.paged(ZED, [1], HERE) == [1]
    # A path in another case is the call's own only for a vendor that reads paths so.
    assert rest.next_query(dataclasses.replace(ZED, loose_paths=False), link, HERE) is None
    # What it holds is sent like any query an agent writes: to the base, with what the room sets.
    vendor = Vendor(httpx.Response(200, json={"value": []}))
    monkeypatch.setattr(rest, "TRANSPORT", httpx.MockTransport(vendor))
    entry = rest.rules(ZED, switched())["acme_directory_read"][0]
    pairs = rest.settled(ZED, rest._asked(ZED, {"query": said["next"]}), entry, "directory", "org-77")
    rest._send(ZED, "GET", HERE, pairs, "tok-1", None)
    assert str(vendor.sent[0].url.copy_with(query=None)) == HERE
    assert list(vendor.sent[0].url.params.multi_items()) == [
        ("$skiptoken", "a+b="), ("$filter", "name eq 'a'"), ("api-version", "2024-01-01"), ("$select", "id,name")]
    # A profile that names no such key leaves an answer as it is: Google's token stays where it was.
    answer = {"items": [1], "nextPageToken": "t", "nextLink": "https://evil.example/x?a=1"}
    assert rest.paged(tools_gcp.GCP, answer, HERE) is answer and rest.paged(ACME, answer, HERE) is answer


# ---- a write shape: a change held to the scopes in force ------------------------------

def shaped() -> Catalogue:
    """Acme as data, with the level that renames anyone and a shape that renames the people a scope names."""
    raw = {"resources": ["room", "integration"],
           "vendors": {"acme": {"kind": "service", "label": "Acme", "rest": BLOCK}},
           "actions": [
               {"name": "acme_people_read", "tier": "read", "vendor": "acme", "extra": {"rest": [PEOPLE]}},
               {"name": "acme_people_write", "tier": "mutate", "vendor": "acme", "hidden": True, "extra": {"rest": [MEMBERS]}},
               {"name": "acme_person_write", "tier": "mutate", "vendor": "acme", "label": "Rename people", "extra": {
                   "rest": [{"service": "acme", "base": "https://{host}/v2", "write": [RENAME]}],
                   "shape": {"say": "Rename {person} to {name}", "not": ["Any other person."],
                             "dimensions": [
                                 {"name": "person", "about": "The people it may rename.", "required": True, "max": 2,
                                  "values": "listed", "absent": "anyone", "example": "ada1",
                                  "list": {"through": "acme_people_read", "service": "acme", "path": "people",
                                           "query": {"limit": 100}, "search": {"q": "{search}"}, "items": "people",
                                           "value": "id", "label": "name", "keep": {"active": True},
                                           "one": {"path": "people/*", "keep": {"active": True}}}},
                                 {"name": "name", "about": "The names it may give.", "max": 2, "values": "enum",
                                  "enum": ["Ada", "Grace"], "absent": "any name", "example": "Ada"}],
                             "bind": {"rest": {"path": ["person"], "body": {"name": "name"}}}}}}]}
    return Catalogue.from_dict(raw)


def test_a_change_under_a_shape_fits_a_scope_in_force_or_is_not_allowed():
    cat = shaped()
    profile = rest.profile_for(cat, "acme")
    assert profile == rest.profile_for(cat, "acme") and profile.data and profile.kept_token
    found = rest.rules(profile, cat)
    shape, whole = "acme_person_write", "acme_people_write"

    def allowed(held, scopes, path="people/ada1", body=None):
        return rest.scoped_write(profile, found, "acme-prod", held, "acme", "PATCH", path,
                                 {"name": "Ada"} if body is None else body, "acme.acme.example", cat, scopes=scopes)

    one = {"grant": 7, "scope": {"where": {"person": ["ada1"], "name": ["Ada"]}, "labels": {"person": {"ada1": "Ada L."}}}}
    two = {"grant": 9, "scope": {"where": {"person": ["bob2"]}}}
    name, _, rule, sent, grant = allowed([shape], {shape: [one, two]})
    assert (name, rule.glob, sent, grant) == (shape, "people/*", {"name": "Ada"}, 7)
    # The second scope leaves the name open: any name the rule's body takes.
    assert allowed([shape], {shape: [one, two]}, "people/bob2", {"name": "Robert"})[4] == 9
    assert rest.allowed_write(profile, found, "acme-prod", [shape], "acme", "PATCH", "people/bob2", {"name": "Bo"},
                              "acme.acme.example", cat, scopes={shape: [two]})[0] == shape
    may = "rename Ada L. to Ada, or rename bob2 to any name"
    for path, body in (("people/cara3", None), ("people/ada1", {"name": "Grace"}), ("people/ada1", {"name": "Zed"})):
        with pytest.raises(Refused) as exc:
            allowed([shape], {shape: [one, two]}, path, body)
        assert str(exc.value) == (f"acme PATCH {path} is outside what was approved on acme-prod: this agent may {may} "
                                  "only; its owner can ask for more")
    # No scope in force, a scope that is not one, and scopes for another permission: nothing is open.
    for scopes in (None, {}, {shape: []}, {whole: [one]}):
        with pytest.raises(Refused, match="Rename people is held on acme-prod with no approved scope in force, so it "
                                          "opens nothing; its owner can ask for it"):
            allowed([shape], scopes)
    with pytest.raises(Refused, match="is outside what was approved"):
        allowed([shape], {shape: [{"grant": 1, "scope": None}, {"grant": 2, "scope": {"where": "ada1"}}]})
    # What the rule itself refuses is said as it always was, before any scope is read.
    with pytest.raises(Invalid, match="the body does not fit PATCH people/\\*: body.name must be text"):
        allowed([shape], {shape: [one]}, body={"name": 5})
    with pytest.raises(Invalid, match="takes an id for each \\*"):
        allowed([shape], {shape: [one]}, "people/NOT-AN-ID")
    with pytest.raises(Refused, match="is opened by acme_person_write, which you do not hold on acme-prod"):
        allowed(["acme_people_read"], {shape: [one]})
    # The level that is granted whole allows what it allowed, with no grant named, held alone or beside the shape.
    assert allowed([whole], None, "people/cara3")[::4] == (whole, None)
    assert allowed([whole, shape], {shape: [one]}, "people/cara3")[::4] == (whole, None)
    assert allowed([shape, whole], {shape: [one]}, "people/cara3")[::4] == (whole, None)
    assert allowed([shape, whole], {shape: [one]})[::4] == (shape, 7)
    # With no catalogue to say which permission is a shape, nothing changes for a caller that hands none.
    assert rest.allowed_write(profile, found, "acme-prod", [whole], "acme", "PATCH", "people/ada1", {"name": "Ada"},
                              "acme.acme.example")[0] == whole


def test_the_real_values_of_a_dimension_are_read_with_the_credential_handed_over(monkeypatch):
    cat = shaped()
    listing = cat.action("acme_person_write").shape.dimension("person").listing
    credential = {"token": "kept-token-1", "host": "acme.acme.example"}
    people = {"people": [{"id": "ada1", "name": "Ada\tL.", "active": True}, {"id": "bob2", "name": "Bob", "active": False},
                         {"id": "ada1", "name": "Again", "active": True}, {"id": "not an id", "name": "x", "active": True},
                         {"id": "cara3", "active": True}, "odd"]}
    vendor = Vendor(httpx.Response(200, json=people, headers={"link": '<https://acme.acme.example/v2/people?cursor=c2>; rel="next"'}))
    monkeypatch.setattr(rest, "TRANSPORT", httpx.MockTransport(vendor))

    def values(**asked):
        return rest.scope_values(cat, "acme", "acme-prod", "ledger", credential, listing, **asked)

    # Only what the list keeps, each once, a label on one line; a page after this one is said.
    assert values() == ([{"value": "ada1", "label": "Ada L."}, {"value": "cara3", "label": ""}], True)
    sent = vendor.sent[-1]
    assert (sent.method, str(sent.url), sent.headers["authorization"], sent.headers["user-agent"]) == (
        "GET", "https://acme.acme.example/v2/people?limit=100", "Bearer kept-token-1", "bab-tools agent/ledger")
    values(search="ada l")
    assert str(vendor.sent[-1].url) == "https://acme.acme.example/v2/people?limit=100&q=ada+l"
    # One value: its label, "" for one with none, None for one the list would not keep or that is not there.
    for answer, found in (({"id": "ada1", "name": "Ada L.", "active": True}, "Ada L."), ({"id": "ada1", "active": True}, ""),
                          ({"id": "ada1", "name": "Ada", "active": False}, None), ({"id": "zed9", "active": True}, None),
                          (httpx.Response(404, json={"error": {"detail": "no such person"}}), None)):
        vendor.answer = answer if isinstance(answer, httpx.Response) else httpx.Response(200, json=answer)
        assert values(value="ada1") == found
    assert str(vendor.sent[-1].url) == "https://acme.acme.example/v2/people/ada1"
    asked = len(vendor.sent)
    # A value that is not one plain segment is not there, and nothing is asked.
    assert values(value="../audit") is None and values(value="a/b") is None and len(vendor.sent) == asked
    # What cannot be read is a sentence with no token in it, and a host that is not the vendor's is sent nothing.
    vendor.answer = httpx.Response(403, json={"error": {"detail": "token kept-token-1 may not list"}})
    with pytest.raises(shapes.ListError) as exc:
        values()
    assert "kept-token-1" not in str(exc.value) and "<token>" in str(exc.value)
    vendor.answer = httpx.Response(200, json={"people": "none"})
    with pytest.raises(shapes.ListError, match="Acme answered acme people with no list of values"):
        values()
    with pytest.raises(shapes.ListError, match="names a host that is not an Acme host"):
        rest.scope_values(cat, "acme", "acme-prod", "ledger", {"token": "kept-token-1", "host": "evil.example"}, listing)
    assert len(vendor.sent) == asked + 2
