"""rest.py: a vendor's API read from what the catalogue says, with nothing of a vendor's in it.

Google Cloud is held to what it did before by tests/test_gcp_golden.py. Here a made-up
vendor, with its own host suffix, placeholder, auth scheme, credential fields and words,
is read through the same functions: what a profile says is what decides, and nothing
of Google's is left in the path.
"""

import dataclasses
import datetime
import json

import httpx
import pytest

from bab import catalogue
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
             "directory users was not found on acme-prod: the resource is not there, or the path or the location is wrong"),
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


# ---- the catalogue's own word for a vendor's API -----------------------------------

def test_a_vendor_may_carry_what_its_api_is_like_and_nothing_reads_it_yet():
    said = {"hosts": [".acme.example"], "auth": "SSWS", "anything": {"else": 1}}
    cat = acme(vendors={"acme": {"kind": "service", "label": "Acme", "rest": said}, "plain": {"kind": "cloud"}})
    assert cat.vendor("acme").rest == said and cat.vendor("acme").rest is not said
    assert cat.vendor("plain").rest == {} and cat.vendor("nowhere").rest == {}
    assert catalogue.load("catalogues/room.yaml").vendor("gcp").rest == {}
    with pytest.raises(CatalogueError, match="vendor 'acme': rest must be a mapping"):
        acme(vendors={"acme": {"rest": ["hosts"]}})
    # Reading the catalogue's entries does not depend on it.
    assert rest.rules(ACME, cat) == rest.rules(ACME, acme())
