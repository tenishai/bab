"""Google Workspace as data: the `gworkspace` toolset is the catalogue's rows and rest.py,
with no code of its own.

A room with one Google Workspace connection, the real `WorkspaceMinter` over a stand-in
for Google's token service, the toolset `tools.load` builds from the catalogue, and a
stand-in for Drive, Docs and Sheets behind httpx. The tests read what reached Google
(method, address as it was sent, query, body, whose token), what the agent was answered,
and what the ledger and the log wrote.
"""

import dataclasses
import datetime
import json

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from bab import catalogue
from bab.service import rest, tools
from bab.service.app import Settings, create_app
from bab.service.identity import ConsoleAuth, StaticVerifier
from bab.service.ledger import Base, Ledger
from bab.service.minters import (
    GcpMinter,
    KeptTokenMinter,
    WorkspaceMinter,
    default_minters,
    kept_token_minters,
)
from bab.store import Tuple
from tests.conftest import FakeGoogle, FakeStore

T0 = datetime.datetime(2026, 10, 27, 12, 0, tzinfo=datetime.UTC)
ADMIN = {"X-Bab-Console-Token": "console-secret", "X-Bab-Actor": "kyle@example.com"}
OWNER = {"X-Bab-Console-Token": "console-secret", "X-Bab-Actor": "owner@example.com"}
LEDGER = {"Authorization": "Bearer ledger-token"}
GATEWAY = {"Authorization": "Bearer gateway-token"}
PATTERN = "agent-{agent}@room-project.iam.gserviceaccount.com"
OWN = "agent-ledger@room-project.iam.gserviceaccount.com"
DRIVE, SHEETS, DOCS = ("https://www.googleapis.com/drive/v3", "https://sheets.googleapis.com/v4",
                       "https://docs.googleapis.com/v1")
FILE, FOLDER = "1AbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcdEF", "1AbCdEfGhIjKlMnOpQrStUvWxYz012345"
READ, WRITE = "gworkspace_files_read", "gworkspace_files_write"
SHEET = "gworkspace_sheet_write"
DOC, CREATE = "gworkspace_doc_write", "gworkspace_file_create"
ASK = "its owner can ask for it"
IDS = "^[A-Za-z0-9_-]{10,128}$"
FILE_FIELDS = "id,name,mimeType,modifiedTime,webViewLink,size,parents,capabilities/canEdit"
LIST_FIELDS = "files(id,name,mimeType,modifiedTime,webViewLink,size,capabilities/canEdit),nextPageToken"
SECRET_LINE = "The launch date is the ninth of March."


class ClosingStore(FakeStore):
    """Can stop saying yes for a permission the ledger still lists."""

    def __init__(self, tuples=()):
        super().__init__(tuples)
        self.closed: set[str] = set()

    def check(self, user, relation, object, context=None):
        return relation not in self.closed and super().check(user, relation, object, context)


@dataclasses.dataclass
class Sent:
    method: str
    url: str  # as it was sent: what an agent wrote into a {text} is here encoded
    query: list
    authorization: str
    accept: str
    body: object = None


class Workspace:
    """Stands in for Drive, Docs and Sheets behind httpx: records each request, answers
    from a script keyed by `METHOD address` (a list is answered one item a call)."""

    def __init__(self):
        self.sent: list[Sent] = []
        self.answers: dict = {}

    def __call__(self, request: httpx.Request) -> httpx.Response:
        url = f"https://{request.url.host}{request.url.raw_path.split(b'?', 1)[0].decode()}"
        self.sent.append(Sent(request.method, url, list(request.url.params.multi_items()),
                              request.headers.get("authorization", ""), request.headers.get("accept", ""),
                              json.loads(request.content) if request.content else None))
        answer = self.answers.get(f"{request.method} {url}", {})
        if isinstance(answer, list) and answer and isinstance(answer[0], httpx.Response):
            answer = answer.pop(0) if len(answer) > 1 else answer[0]
        return answer if isinstance(answer, httpx.Response) else httpx.Response(200, json=answer)


def text(body: str | bytes, kind: str = "text/plain") -> httpx.Response:
    return httpx.Response(200, content=body if isinstance(body, bytes) else body.encode(), headers={"content-type": kind})


@dataclasses.dataclass
class Room:
    c: TestClient
    store: ClosingStore
    google: Workspace
    tokens: FakeGoogle
    ledger: Ledger
    clock: dict

    def rpc(self, method, params=None, *, headers=LEDGER, request_id=1):
        body = {"jsonrpc": "2.0", "id": request_id, "method": method, **({} if params is None else {"params": params})}
        return self.c.post("/tools/gworkspace", json=body, headers=headers)

    def call(self, tool, arguments=None, **kwargs):
        """One `tools/call`: whether it is an error, and what it said (JSON read when it is JSON)."""
        r = self.rpc("tools/call", {"name": tool, "arguments": arguments or {}}, **kwargs)
        assert r.status_code == 200, r.text
        result = r.json()["result"]
        said = result["content"][0]["text"]
        return result["isError"], said if result["isError"] else json.loads(said)

    def ok(self, tool, arguments=None):
        failed, out = self.call(tool, arguments)
        assert failed is False, out
        return out

    def said(self, tool, arguments=None) -> str:
        """The sentence a call that is not served is answered with."""
        failed, said = self.call(tool, arguments)
        assert failed is True, said
        return said

    def put(self, name="workspace", ceiling=(READ, WRITE)):
        return self.c.put(f"/integrations/{name}", json={"vendor": "gworkspace", "spec": {"name": "Google Workspace"},
                                                         "ceiling": list(ceiling)}, headers=ADMIN)

    def grant(self, permissions, agent="ledger", integration="workspace"):
        rid = self.c.post("/requests", json={"agent": agent, "integration": integration, "permissions": list(permissions)},
                          headers=OWNER).json()["id"]
        out = self.c.post("/requests/decide", json={"ids": [rid], "verdict": "approve"}, headers=ADMIN).json()["results"][0]
        assert out["status"] == "approved" and set(out["outcome"].values()) == {"granted"}, out

    def cards(self):
        return self.c.get("/tools/cards", headers=OWNER).json()["cards"]

    def leases(self):
        return self.c.get("/leases", headers=ADMIN).json()["leases"]

    def events(self, kind):
        """The events of one kind, oldest first."""
        return [e["detail"] for e in self.c.get(f"/events?kind={kind}&order=asc", headers=ADMIN).json()["events"]]

    def scopes(self) -> list[str]:
        """The scopes the last token was asked of Google with, short."""
        asked = [body for _, url, body in self.tokens.calls if ":generateAccessToken" in url][-1]
        return sorted(s.rsplit("/", 1)[1] for s in asked["scope"])

    def written_down(self) -> str:
        """Every ledger row and every listing a person can read, as one string."""
        with self.ledger.session() as s:
            rows = [repr(tuple(r)) for t in Base.metadata.sorted_tables for r in s.execute(select(t))]
        return "\n".join(rows + [self.c.get(p, headers=ADMIN).text
                                 for p in ("/integrations", "/events", "/leases", "/requests", "/tools/cards")])


def room(monkeypatch, *, cat=None, pattern=PATTERN) -> Room:
    clock = {"now": T0}
    store = ClosingStore({Tuple("user:kyle@example.com", "member", "team:admins"),
                          Tuple("team:sre", "team", "agent:ledger")})
    google, tokens, ledger = Workspace(), FakeGoogle(), Ledger()
    monkeypatch.setattr(rest, "TRANSPORT", httpx.MockTransport(google))
    monkeypatch.setattr(rest, "_now", lambda: clock["now"])
    # Each call asks for its lease again, so a grant that changes between two calls shows.
    monkeypatch.setattr(tools, "RECHECK_SECONDS", 0)
    cat = cat or catalogue.load("catalogues/room.yaml")
    minters = {"gworkspace": WorkspaceMinter(GcpMinter(http=tokens, now=lambda: clock["now"].timestamp(),
                                                       agent_account=pattern))}
    verifier = StaticVerifier({"ledger-token": "ledger", "gateway-token": "tool-gateway"})
    app = create_app(store, cat, ledger, verifier, ConsoleAuth("console-secret"), minters,
                     Settings(room="acme", admin_team="admins", security_team="security", now=lambda: clock["now"],
                              gateway_service_account="tool-gateway/tool-gateway"),
                     proxy_verifier=verifier, toolsets=tools.load(("gworkspace",), cat))
    return Room(TestClient(app), store, google, tokens, ledger, clock)


def holding(monkeypatch, permissions=(READ,), *, cat=None) -> Room:
    """A room where Google Workspace is connected and `ledger` holds `permissions` on it."""
    r = room(monkeypatch, cat=cat)
    assert r.put().status_code == 200
    r.grant(permissions)
    return r


@pytest.fixture
def one(monkeypatch):
    return holding(monkeypatch)


@pytest.fixture
def writer(monkeypatch):
    return holding(monkeypatch, (READ, WRITE))


def with_rest(name: str, index: int, entry: dict) -> catalogue.Catalogue:
    """The room's catalogue with one entry of one Google Workspace permission changed."""
    cat = catalogue.load("catalogues/room.yaml")

    def changed(action):
        entries = list(action.extra["rest"])
        entries[index] = {**entries[index], **entry}
        return dataclasses.replace(action, extra={**action.extra, "rest": entries})

    return dataclasses.replace(cat, actions=tuple(changed(a) if a.name == name else a for a in cat.actions))


def read(r: Room, service: str, path: str, **more):
    return r.ok("read", {"service": service, "path": path, **more})


def profile_of(cat) -> rest.Profile:
    tools.load(("gworkspace",), cat)
    return next(p for p, (seen, _) in rest._parsed.items() if seen is cat and p.vendor == "gworkspace")


# ---- the catalogue ------------------------------------------------------------------

def test_google_workspace_is_rows_in_the_catalogue_and_no_module():
    cat = catalogue.load("catalogues/room.yaml")
    assert "gworkspace" not in tools.OWN and "gworkspace" in tools.described(cat)
    api = cat.vendor("gworkspace").api
    assert (api.scope, api.write_scope, api.auth, api.page_token, api.page_link, api.error_text) == (
        "gworkspace:read", "gworkspace:write", "Bearer", "nextPageToken", (), ("error", "message"))
    # No token is kept: the vendor's own minter makes one for each lease, and the hosts are named whole.
    assert (api.leased, api.keep, api.host, api.who) == (True, (), "", "google_address")
    assert api.hosts == ("www.googleapis.com", "docs.googleapis.com", "sheets.googleapis.com", "slides.googleapis.com")
    # The two levels rooms already hold grants on, by the names, tiers and scopes they had.
    acts = cat.for_vendor("gworkspace")
    assert [(a.name, a.tier, a.group, a.label) for a in acts] == [
        (READ, "read", "Files", "Read shared files"), (WRITE, "mutate", "Files", "Change shared files"),
        (SHEET, "mutate", "Files", "Change cells in a Sheet"), (DOC, "mutate", "Files", "Change the text of a Doc"),
        (CREATE, "mutate", "Files", "Make files in a folder"), ("gworkspace_custom_change", "mutate", "Custom", "Custom change")]
    # The level that changes files is offered where write is asked for by choice, and each
    # change can be asked for as a scope (tests/test_scoped.py, tests/test_scoped_vendors.py).
    assert [a.hidden for a in acts] == [False, False, False, False, False, False]
    assert [bool(a.shape) for a in acts] == [False, False, True, True, True, True]
    assert acts[0].extra["scopes"] == ["drive.readonly", "documents.readonly", "spreadsheets.readonly",
                                       "presentations.readonly"]
    assert acts[1].extra["scopes"] == ["drive.readonly", "drive.file", "documents", "spreadsheets", "presentations"]
    profile = profile_of(cat)
    assert (profile.data, profile.kept_token, profile.host_field, profile.tie_field, profile.token_field,
            profile.who_field, profile.hosts, profile.fixed_hosts) == (
        True, False, "", "", "token", "google_address", (), api.hosts)
    assert profile.never_open is rest.NEVER_OPENED and profile.always_redact is rest.ALWAYS_REDACTED
    found = rest.rules(profile, cat)
    reads, writes = found[READ], found[WRITE]
    assert [(e.service, e.base, e.allow) for e in reads] == [
        ("drive", DRIVE, ("files",)), ("drive", DRIVE, ("files/*",)), ("drive", DRIVE, ("files/*/export",)),
        ("sheets", SHEETS, ("spreadsheets/*",)), ("sheets", SHEETS, ("spreadsheets/*/values/{text}",))]
    # The level above reads what the level below reads, and nothing of a read is a change.
    assert writes[:5] == reads and not any(e.writes for e in reads)
    assert [(e.params, e.defaults, e.maxima, e.query) for e in reads[:2]] == [
        (("q", "pageSize", "pageToken", "orderBy", "corpora", "driveId", "fields"),
         (("pageSize", "20"), ("corpora", "allDrives"), ("fields", LIST_FIELDS)), (("pageSize", 100),),
         (("supportsAllDrives", "true"), ("includeItemsFromAllDrives", "true"))),
        (("fields", "alt"), (("fields", FILE_FIELDS),), (), (("supportsAllDrives", "true"),))]
    assert [e.texts for e in reads] == [
        (), (rest.Text("files/*", (("alt", ("media",)),)),),
        (rest.Text("files/*/export", (("mimeType", ("text/markdown", "text/csv", "text/plain")),)),), (), ()]
    assert reads[0].omit == reads[1].omit == ("permissions", "permissionids")
    assert [(e.service, e.base, [(w.method, w.glob, w.kind, w.segment, w.query) for w in e.writes]) for e in writes[5:]] == [
        ("sheets", SHEETS, [
            ("PUT", "spreadsheets/*/values/{text}", "schema", IDS, (("valueInputOption", "USER_ENTERED"),)),
            ("POST", "spreadsheets/*/values/{text}:append", "schema", IDS,
             (("valueInputOption", "USER_ENTERED"), ("insertDataOption", "INSERT_ROWS")))]),
        ("docs", DOCS, [("POST", "documents/*:batchUpdate", "schema", IDS, ())]),
        ("drive", DRIVE, [("POST", "files", "schema", "", (("supportsAllDrives", "true"),
                                                          ("fields", "id,name,mimeType,webViewLink")))])]
    # Every address is on one of the four hosts, and no rule deletes, shares or changes who can open a file.
    hosts = {httpx.URL(e.base).host for entries in found.values() for e in entries}
    assert hosts <= set(api.hosts) and hosts == {"www.googleapis.com", "sheets.googleapis.com", "docs.googleapis.com"}
    every = [glob for entries in found.values() for e in entries for glob in (*e.allow, *(w.glob for w in e.writes))]
    assert not [glob for glob in every if "permissions" in glob or "copy" in glob or "trash" in glob.lower()]
    assert {w.method for e in writes for w in e.writes} == {"PUT", "POST"}


def test_the_minter_is_the_vendors_own_and_no_token_is_kept_for_it():
    cat = catalogue.load("catalogues/room.yaml")
    made = default_minters(cat)
    assert type(made["gworkspace"]) is WorkspaceMinter and not getattr(made["gworkspace"], "tools_only", False)
    assert "gworkspace" not in kept_token_minters(cat)
    with pytest.raises(ValueError, match="gworkspace is leased by a minter of its own"):
        KeptTokenMinter(cat.vendor("gworkspace"))


@pytest.mark.parametrize("index,entry,says", [
    (0, {"base": "https://www.googleapis.com.evil.example/drive/v3"},
     "base must be https on www.googleapis.com, docs.googleapis.com, sheets.googleapis.com or slides.googleapis.com"),
    (0, {"base": "https://oauth2.googleapis.com/token"}, "base must be https on www.googleapis.com, docs.googleapis.com"),
    (0, {"base": "https://evil.example/drive/v3"}, "base must be https on www.googleapis.com"),
    (0, {"base": "http://www.googleapis.com/drive/v3"}, "base must be https on www.googleapis.com"),
    (0, {"base": "https://www.googleapis.com:8443/drive/v3"}, "base must be https on www.googleapis.com"),
    (0, {"base": "https://{host}/drive/v3"}, "base must be https on www.googleapis.com"),
    (0, {"allow": ["files/{host}"], "examples": []}, "allow 'files/{host}' is not a path glob"),
    (0, {"query": {"driveId": "{host}"}}, "query names {host}, and a connection of Google Workspace has no key to stand there"),
    (4, {"allow": ["spreadsheets/*/values/{text}/{text}"], "examples": []},
     "allow 'spreadsheets/*/values/{text}/{text}' may hold {text} once, as a whole segment or before a :verb"),
    (4, {"allow": ["spreadsheets/*/values/a{text}"], "examples": []}, "may hold {text} once, as a whole segment"),
    (4, {"allow": ["spreadsheets/*/values/{range}"], "examples": []}, "is not a path glob"),
    (4, {"examples": [{"path": f"spreadsheets/{FILE}/values/{{text}}"}]},
     "must say text when its path holds {text}, and only then"),
    (4, {"examples": [{"path": f"spreadsheets/{FILE}/values/{{text}}", "text": ".."}]}, "must say text when its path holds {text}"),
    (3, {"examples": [{"path": f"spreadsheets/{FILE}", "text": "Sheet1"}]}, "must say text when its path holds {text}"),
    (2, {"text": [{"path": "files/*"}]}, "text must be a list of {path, query}"),
    (2, {"text": [{"path": "files/*", "query": {"mimeType": ["text/plain"]}}]},
     "text 'files/*' must be one of its entry's allow paths, written the same"),
    (2, {"text": [{"path": "files/*/export", "query": {"alt": ["media"]}}]},
     "text 'files/*/export' query must name params of its entry, each with the list of values that ask for text"),
    (2, {"text": [{"path": "files/*/export", "query": {"mimeType": "text/plain"}}]}, "each with the list of values"),
    (2, {"text": [{"path": "files/*/export", "query": {}}]}, "each with the list of values"),
])
def test_an_entry_that_would_reach_another_host_or_misuse_free_text_stops_the_start_in_one_line(index, entry, says):
    with pytest.raises(tools.ToolsetError) as exc:
        tools.load(("gworkspace",), with_rest(READ, index, entry))
    said = str(exc.value)
    assert said.startswith(f"BAB_TOOLS names gworkspace, and the catalogue cannot serve it: {READ} extra.rest[{index}] ")
    assert says in said and "\n" not in said


# ---- the card: listed only when a lease can be made ----------------------------------

def test_the_card_is_listed_once_there_is_a_connection_and_agents_have_an_address(monkeypatch):
    r = room(monkeypatch)
    assert [t["name"] for t in r.rpc("tools/list").json()["result"]["tools"]] == ["api", "read", "write"]
    not_yet = ("Google Workspace cannot be leased here yet: it needs a Google Workspace connection and what its leases "
               "are made with, so gworkspace.{} cannot run; an admin connects it under Admin > Integrations")
    # No connection: no card, and a call says why in a sentence.
    assert r.cards() == [] and r.said("api") == not_yet.format("api")
    assert r.events("tool.refused")[-1] == {"agent": "ledger", "toolset": "gworkspace", "tool": "api",
                                            "integration": None, "reason": not_yet.format("api")}
    assert r.put().status_code == 200
    (card,) = r.cards()
    assert (card["name"], card["path"]) == ("gworkspace", "/tools/gworkspace")
    card = card["card"]
    assert {k: v for k, v in card.items() if k != "tools"} == {
        "handler": "gworkspace", "description": catalogue.load("catalogues/room.yaml").vendor("gworkspace").api.about,
        "required_scope": "gworkspace:read", "labels": {"vendor": "gworkspace"}}
    assert [{k: v for k, v in t.items() if k != "description"} for t in card["tools"]] == [
        {"name": "api", "permissions": ["*"], "risk": "low"}, {"name": "read", "permissions": ["*"], "risk": "low"},
        {"name": "write", "permissions": [WRITE, SHEET, DOC, CREATE, "gworkspace_custom_change"], "risk": "write",
         "required_scope": "gworkspace:write"}]
    # Nothing was asked of Google to list it, and nothing is leased until a tool calls.
    assert r.tokens.calls == [] and r.google.sent == [] and r.leases() == []
    # The connection gone, so is the card.
    assert r.c.delete("/integrations/workspace", headers=ADMIN).status_code == 200
    assert r.cards() == []


def test_a_room_whose_agents_have_no_google_address_lists_no_card_and_sends_nothing(monkeypatch):
    r = room(monkeypatch, pattern="")
    assert r.put().status_code == 200
    r.grant([READ])
    assert r.cards() == []
    assert r.said("read", {"service": "drive", "path": "files"}).startswith(
        "Google Workspace cannot be leased here yet: it needs a Google Workspace connection and what its leases are made with")
    assert r.google.sent == [] and r.tokens.calls == [] and r.leases() == []


# ---- api: what may I call ------------------------------------------------------------

def test_api_says_what_each_level_opens_with_no_lease_and_no_call(writer):
    out = writer.ok("api")
    assert (out["connection"], out["name"], [p["permission"] for p in out["permissions"]]) == (
        "workspace", "Google Workspace", [READ, WRITE])
    reads, both = (p["opens"] for p in out["permissions"])
    assert both[:5] == reads and [(e["service"], e["paths"]) for e in reads] == [
        ("drive", ["files"]), ("drive", ["files/*"]), ("drive", ["files/*/export"]), ("sheets", ["spreadsheets/*"]),
        ("sheets", ["spreadsheets/*/values/{text}"])]
    assert reads[0]["query"] == ["q", "pageSize", "pageToken", "orderBy", "corpora", "driveId", "fields"]
    assert reads[0]["defaults"] == {"pageSize": "20", "corpora": "allDrives", "fields": LIST_FIELDS}
    assert reads[1]["text"] == [{"path": "files/*", "when": {"alt": ["media"]}}]
    assert reads[2]["text"] == [{"path": "files/*/export", "when": {"mimeType": ["text/markdown", "text/csv", "text/plain"]}}]
    assert [(e["path"], e["query"]) for e in reads[2]["examples"]] == [
        (f"files/{FILE}/export", {"mimeType": "text/markdown"}), (f"files/{FILE}/export", {"mimeType": "text/csv"}),
        (f"files/{FILE}/export", {"mimeType": "text/plain"})]
    (cells,) = reads[4]["examples"]
    assert (cells["path"], cells["text"]) == (f"spreadsheets/{FILE}/values/{{text}}", "Sheet1!A1:C10")
    changes = [(e["service"], [(w["method"], w["path"]) for w in e["writes"]]) for e in both[5:]]
    assert changes == [("sheets", [("PUT", "spreadsheets/*/values/{text}"), ("POST", "spreadsheets/*/values/{text}:append")]),
                       ("docs", [("POST", "documents/*:batchUpdate")]), ("drive", [("POST", "files")])]
    # Each change is shown with a call it allows: the path, the text for its {text}, the body.
    assert both[5]["writes"][0]["example"] == {
        "path": f"spreadsheets/{FILE}/values/{{text}}", "text": "Sheet1!A1:B2", "body": {"values": [["Name", "Total"], ["Ada", 42]]}}
    assert both[6]["writes"][0]["example"]["body"]["requests"][0] == {
        "insertText": {"endOfSegmentLocation": {"segmentId": ""}, "text": "\nA new last paragraph."}}
    assert both[5]["writes"][0]["body"]["schema"]["properties"]["values"]["items"]["items"] == {
        "type": ["string", "number", "boolean", "null"], "maxLength": 50000}
    for said in ("{text} in a path is written as it is, and what it stands for goes in text",
                 "A path listed under text answers as {text, format, characters}",
                 "A change is gworkspace.write with a method, a path and a body one of the writes listed allows"):
        assert said in out["note"]
    assert writer.google.sent == [] and writer.tokens.calls == [] and writer.leases() == []


def test_every_example_an_agent_can_copy_is_a_call_the_toolset_sends(writer):
    out = writer.ok("api")
    opens = out["permissions"][1]["opens"]
    examples = [(e["service"], x) for e in opens for x in e.get("examples", [])]
    for service, example in examples:
        assert writer.call("read", {"service": service, **{k: v for k, v in example.items() if k != "about"}})[0] is False
    changes = [(e["service"], w) for e in opens for w in e.get("writes", [])]
    for service, change in changes:
        assert writer.ok("write", {"service": service, "method": change["method"], **change["example"]})["done"] is True
    assert len(writer.google.sent) == len(examples) + len(changes) == 14
    assert {httpx.URL(s.url).host for s in writer.google.sent} == {
        "www.googleapis.com", "sheets.googleapis.com", "docs.googleapis.com"}


# ---- reading a Doc, a Sheet and a Slides file ----------------------------------------

def test_a_doc_a_sheet_and_a_slides_file_are_read_as_text_through_drives_export(one):
    export = f"{DRIVE}/files/{FILE}/export"
    for mime, body, kind in (("text/markdown", "# Plan\n\n" + SECRET_LINE + "\n\n- one\n- two\n", "text/markdown; charset=utf-8"),
                             ("text/csv", "Name,Total\r\nAda,42\r\n", "text/csv"),
                             ("text/plain", "﻿Launch\r\n\r\nSlide two: the numbers\r\n", "text/plain; charset=utf-8")):
        one.google.answers[f"GET {export}"] = text(body, kind)
        out = read(one, "drive", f"files/{FILE}/export", query={"mimeType": mime})
        # The text as Google wrote it, its kind and its length: no structure to pick through.
        assert out == {"text": body.removeprefix("﻿"), "format": mime, "characters": len(body.removeprefix("﻿"))}
        sent = one.google.sent[-1]
        # One GET, with the one parameter the agent sent and the agent's own token.
        assert (sent.method, sent.url, sent.query, sent.authorization, sent.body) == (
            "GET", export, [("mimeType", mime)], f"Bearer imp-2-{OWN}", None)
    assert [e["operation"] for e in one.events("tool.called")] == ["drive:GET files/*/export"] * 3
    # A form that is not text is not asked for, and one with no form is Google's to refuse.
    assert one.said("read", {"service": "drive", "path": f"files/{FILE}/export", "query": {"mimeType": "application/pdf"}}) == (
        "the query key mimeType on this path is text/markdown, text/csv or text/plain: the answer is read as text, and "
        "no permission in the room opens another form of it")
    assert len(one.google.sent) == 3
    one.google.answers[f"GET {export}"] = httpx.Response(400, json={"error": {"code": 400, "message": "Required parameter: mimeType"}})
    assert one.said("read", {"service": "drive", "path": f"files/{FILE}/export"}) == (
        f"Google Workspace could not read drive files/{FILE}/export: Required parameter: mimeType")


def test_a_plain_file_is_read_as_text_and_a_file_that_is_not_text_is_not_read(one):
    at = f"{DRIVE}/files/{FILE}"
    one.google.answers[f"GET {at}"] = text("alpha: 1\nbeta: [2, 3]\n", "application/x-yaml")
    out = read(one, "drive", f"files/{FILE}", query={"alt": "media"})
    assert out == {"text": "alpha: 1\nbeta: [2, 3]\n", "format": "application/x-yaml", "characters": 22}
    # Sent with what the room sets and what the agent asked: the default that picks JSON keys is not.
    assert one.google.sent[-1].query == [("alt", "media"), ("supportsAllDrives", "true")]
    for kind in ("application/pdf", "image/png", "application/octet-stream", "application/vnd.google-apps.document", ""):
        one.google.answers[f"GET {at}"] = httpx.Response(200, content=b"%PDF-1.7 \x00\x01", headers={"content-type": kind} if kind else {})
        assert one.said("read", {"service": "drive", "path": f"files/{FILE}", "query": {"alt": "media"}}) == (
            f"gworkspace.read: drive files/{FILE} is {kind or 'of no kind it names'}, which is not read as text")
    assert one.said("read", {"service": "drive", "path": f"files/{FILE}", "query": {"alt": "json"}}) == (
        "the query key alt on this path is media: the answer is read as text, and no permission in the room opens "
        "another form of it")
    # Without alt it is the file's own card: JSON, with the keys the room asks for by default.
    one.google.answers[f"GET {at}"] = {"id": FILE, "name": "Plan", "mimeType": "application/vnd.google-apps.document",
                                       "capabilities": {"canEdit": False},
                                       "permissions": [{"emailAddress": "ada@example.com", "role": "owner"}],
                                       "permissionIds": ["0123"]}
    assert read(one, "drive", f"files/{FILE}") == {"id": FILE, "name": "Plan", "mimeType": "application/vnd.google-apps.document",
                                                   "capabilities": {"canEdit": False}}
    assert one.google.sent[-1].query == [("supportsAllDrives", "true"), ("fields", FILE_FIELDS)]
    assert one.google.sent[-1].accept == "application/json"
    # A text answer where the entry names none is still refused: only JSON is read there.
    one.google.answers[f"GET {SHEETS}/spreadsheets/{FILE}"] = text("a,b\n", "text/csv")
    assert one.said("read", {"service": "sheets", "path": f"spreadsheets/{FILE}"}) == (
        f"gworkspace.read: Google Workspace answered sheets spreadsheets/{FILE} with text/csv, not JSON, and it was not read")
    assert one.said("read", {"service": "sheets", "path": f"spreadsheets/{FILE}", "start": 10}) == (
        "start is for a call that is answered as text; gworkspace.api lists the paths that are, and the query that "
        "asks for it")


def test_a_text_too_long_for_one_answer_is_cut_with_where_to_read_on_and_a_file_past_the_cap_says_so(one):
    export, call = f"{DRIVE}/files/{FILE}/export", {"service": "drive", "path": f"files/{FILE}/export",
                                                    "query": {"mimeType": "text/plain"}}
    whole = "".join(f'line {n}: she said "yes"\n' for n in range(9000))
    one.google.answers[f"GET {export}"] = text(whole)
    pieces, start = [], None
    while True:
        out = one.ok("read", {**call, **({} if start is None else {"start": start})})
        assert len(json.dumps(out, ensure_ascii=False)) <= tools.OUTPUT_CAP and out["characters"] == len(whole)
        pieces.append(out["text"])
        if not out.get("truncated"):
            break
        begin = start or 0
        assert out["next_start"] == begin + len(out["text"]) and out["note"] == (
            f"the text is cut: this is characters {begin} to {out['next_start']} of {len(whole)}. Call again with start "
            f"{out['next_start']} for what follows")
        start = out["next_start"]
    # Read on from each cut, the pieces are the whole text, and each was one whole answer.
    assert "".join(pieces) == whole and len(pieces) == 4 and all(len(p) > 60_000 for p in pieces[:-1])
    past = one.ok("read", {**call, "start": len(whole) + 5})
    assert (past["text"], past["note"]) == ("", f"start is at or past the end: the text has {len(whole)} characters")
    for start in (-1, "10", 1.5, True):
        assert one.said("read", {**call, "start": start}) == (
            "start is the character a text answer starts from: a whole number, 0 or more")
    # A file longer than is read: read up to the cap and no further, and the answer says it.
    big = ("é" * 700_000).encode()
    assert len(big) > rest.TEXT_BYTES
    one.google.answers[f"GET {export}"] = text(big)
    out = one.ok("read", call)
    assert out["characters"] == rest.TEXT_BYTES // 2 and set(out["text"]) == {"é"} and out["truncated"] is True
    assert out["note"].endswith("; the file is longer than 1024 KiB and only that much of it was read")
    last = one.ok("read", {**call, "start": out["characters"] - 10})
    assert (last["text"], last["truncated"], last["note"]) == (
        "é" * 10, True, "the file is longer than 1024 KiB and only that much of it was read")
    # Any other answer past the cap is still not read at all.
    one.google.answers[f"GET {DRIVE}/files"] = httpx.Response(200, content=b'{"files": ["' + b"x" * rest.MAX_BYTES + b'"]}',
                                                              headers={"content-type": "application/json"})
    assert one.said("read", {"service": "drive", "path": "files"}) == (
        "gworkspace.read: the answer is larger than 1024 KiB and was not read; ask for fewer files with pageSize or a "
        "smaller range of cells, or read a text on with start")


def test_a_sheets_names_and_cells_are_read_as_json_with_the_range_as_free_text(one):
    one.google.answers[f"GET {SHEETS}/spreadsheets/{FILE}"] = {"properties": {"title": "Budget"}, "sheets": [
        {"properties": {"sheetId": 0, "title": "Q3 / plan", "index": 0, "gridProperties": {"rowCount": 100, "columnCount": 26}}}]}
    assert read(one, "sheets", f"spreadsheets/{FILE}")["sheets"][0]["properties"]["title"] == "Q3 / plan"
    # What a sheet card holds is the room's to say: the agent cannot ask for the cells this way.
    assert one.google.sent[-1].query == [
        ("fields", "properties/title,sheets/properties(sheetId,title,index,gridProperties(rowCount,columnCount))")]
    assert one.said("read", {"service": "sheets", "path": f"spreadsheets/{FILE}", "query": {"includeGridData": "true"}}) == (
        "the query key includeGridData is not one sheets takes on this path under the permission that opens it; "
        "gworkspace.api lists the ones it does")
    cells = {"range": "Sheet1!A1:C10", "majorDimension": "ROWS", "values": [["Name", "Total"], ["Ada", "42"]]}
    one.google.answers[f"GET {SHEETS}/spreadsheets/{FILE}/values/Sheet1%21A1%3AC10"] = cells
    out = read(one, "sheets", f"spreadsheets/{FILE}/values/{{text}}", text="Sheet1!A1:C10",
               query={"valueRenderOption": "UNFORMATTED_VALUE"})
    assert out == cells
    sent = one.google.sent[-1]
    assert (sent.url, sent.query) == (f"{SHEETS}/spreadsheets/{FILE}/values/Sheet1%21A1%3AC10",
                                      [("valueRenderOption", "UNFORMATTED_VALUE")])
    # The record of the call has the rule's own path, never the range.
    called = one.events("tool.called")[-1]
    assert (called["operation"], called["outcome"]) == ("sheets:GET spreadsheets/*/values/{text}", "ok")
    assert "Sheet1" not in json.dumps(one.events("tool.called"))


@pytest.mark.parametrize("free,sent_as", [
    ("Sheet1!A1:C10", "Sheet1%21A1%3AC10"),
    ("'Q3 / plan'!A:C", "%27Q3%20%2F%20plan%27%21A%3AC"),
    ("../../../drive/v3/files", "..%2F..%2F..%2Fdrive%2Fv3%2Ffiles"),
    ("A1?alt=media&fields=*", "A1%3Falt%3Dmedia%26fields%3D%2A"),
    ("A1#frag", "A1%23frag"),
    ("A1%2F..%2F..", "A1%252F..%252F.."),
    ("a\\b", "a%5Cb"),
    ("{text}", "%7Btext%7D"),
    ("Übersicht!A1", "%C3%9Cbersicht%21A1"),
    ("..a", "..a"),
    (" A1 ", "%20A1%20"),
    ("x" * 300, "x" * 300),
])
def test_free_text_is_one_segment_of_the_address_whatever_it_says(one, free, sent_as):
    before = f"{SHEETS}/spreadsheets/{FILE}/values/"
    assert one.call("read", {"service": "sheets", "path": f"spreadsheets/{FILE}/values/{{text}}", "text": free})[0] is False
    (sent,) = one.google.sent
    # The same host, the same path before it, exactly one segment after, and no query of its making.
    assert sent.url == before + sent_as and "/" not in sent.url.removeprefix(before) and sent.query == []
    assert httpx.URL(sent.url).host == "sheets.googleapis.com"


def test_text_that_cannot_be_one_segment_or_stands_where_no_row_writes_it_is_not_sent(writer):
    cells = f"spreadsheets/{FILE}/values/{{text}}"
    unread = "text is what the {text} in the path stands for: at most 300 characters on one line, and not dots alone"
    for free in (None, "", "   ", ".", "..", "...", "x" * 301, "A1\nB2", "A1\x00", "A1\x7f", 7, ["A1"], {"a": 1}):
        assert writer.said("read", {"service": "sheets", "path": cells, "text": free}) == unread, free
        assert writer.said("write", {"service": "sheets", "method": "PUT", "path": cells, "text": free,
                                     "body": {"values": [["x"]]}}) == unread, free
    misplaced = ("{text} is written once in a path, as a whole segment or before a :verb, where gworkspace.api shows it; "
                 "what it stands for goes in text")
    plain = ("path is letters, digits and . _ - : @ / and nothing else: no .., no //, no % and no query (that goes in "
             "query). Free text goes in text, with {text} in its place in the path, where gworkspace.api shows it")
    for service, path, free, says in (
            # Free text only where a row writes {text}: not for an id, not for a whole path, not twice.
            ("drive", "files/{text}", FILE, ("none of the permissions you hold on workspace (gworkspace_files_read, "
                                            "gworkspace_files_write) opens files/{text} on drive; gworkspace.api lists "
                                            "the paths they open")),
            ("drive", "files/{text}/export", FILE, "opens files/{text}/export on drive"),
            ("drive", "{text}", "files", "opens {text} on drive"),
            ("sheets", "spreadsheets/{text}/values/{text}", "A1", misplaced),
            ("sheets", f"spreadsheets/{FILE}/values/x{{text}}", "A1", misplaced),
            ("sheets", f"spreadsheets/{FILE}/values/{{text}}x", "A1", misplaced),
            ("sheets", f"spreadsheets/{FILE}/{{text}}/A1", "values", f"opens spreadsheets/{FILE}/{{text}}/A1 on sheets"),
            # And a range written into the path is not a path: it goes in text.
            ("sheets", f"spreadsheets/{FILE}/values/Sheet1!A1:C10", None, plain),
            ("sheets", f"spreadsheets/{FILE}/values/A1%3AC10", None, plain),
            ("sheets", f"spreadsheets/{FILE}/values/{{range}}", None, plain),
            ("sheets", f"spreadsheets/{FILE}/values/A1", "A1", "text is what the {text} of a path stands for, and this path has none"),
            ("sheets", f"spreadsheets/{FILE}", "A1", "text is what the {text} of a path stands for, and this path has none")):
        said = writer.said("read", {"service": service, "path": path, **({} if free is None else {"text": free})})
        assert says in said, (path, said)
    # A change is held to the same: the text fills the rule's own {text} and nothing else.
    for path, says in (("spreadsheets/{text}/values/{text}", misplaced),
                       (f"spreadsheets/{FILE}/values/{{text}}:clear", (
                           f"no permission in the room allows PUT spreadsheets/{FILE}/values/{{text}}:clear on sheets; "
                           "gworkspace.api lists the changes yours allow")),
                       ("spreadsheets/{text}", "no permission in the room allows PUT spreadsheets/{text} on sheets")):
        said = writer.said("write", {"service": "sheets", "method": "PUT", "path": path, "text": "A1", "body": {"values": [["x"]]}})
        assert says in said, (path, said)
    assert writer.google.sent == [] and writer.events("tool.wrote") == [] and writer.leases() == []


def test_free_text_does_not_open_what_is_never_opened(monkeypatch):
    # A catalogue that opens every path under a free-text segment: the words are still closed.
    r = holding(monkeypatch, cat=with_rest(READ, 4, {"allow": ["spreadsheets/*/values/{text}", "**"], "examples": []}))
    for path in (f"spreadsheets/{FILE}/keys", "tokens", f"files/{FILE}/secrets/x"):
        assert r.said("read", {"service": "sheets", "path": path}) == (
            f"sheets {path} is closed on Google Workspace whatever a permission says; no permission in the room allows it")
    # `**` takes no {text}, so text cannot be put where the catalogue did not write it.
    assert "opens files/{text} on sheets" in r.said("read", {"service": "sheets", "path": "files/{text}", "text": "keys"})
    assert r.google.sent == []


# ---- finding files -------------------------------------------------------------------

def test_files_are_found_with_drives_own_query_inside_what_the_room_sets(one):
    found = {"files": [{"id": FILE, "name": "Budget", "mimeType": "application/vnd.google-apps.spreadsheet",
                        "permissions": [{"emailAddress": "ada@example.com"}]}], "nextPageToken": "page-2"}
    one.google.answers[f"GET {DRIVE}/files"] = found
    out = read(one, "drive", "files", query={"q": "name contains 'budget' and trashed = false"})
    # Who a file is shared with is left out of every answer.
    assert out == {"files": [{"id": FILE, "name": "Budget", "mimeType": "application/vnd.google-apps.spreadsheet"}],
                   "nextPageToken": "page-2"}
    assert one.google.sent[-1].query == [
        ("q", "name contains 'budget' and trashed = false"), ("supportsAllDrives", "true"),
        ("includeItemsFromAllDrives", "true"), ("pageSize", "20"), ("corpora", "allDrives"), ("fields", LIST_FIELDS)]
    # The page after, a page size cut to the most a call may ask for, and an order.
    read(one, "drive", "files", query={"q": "trashed = false", "pageToken": "page-2", "pageSize": 5000,
                                       "orderBy": "modifiedTime desc", "corpora": "user"})
    assert one.google.sent[-1].query == [
        ("q", "trashed = false"), ("pageToken", "page-2"), ("pageSize", "100"), ("orderBy", "modifiedTime desc"),
        ("corpora", "user"), ("supportsAllDrives", "true"), ("includeItemsFromAllDrives", "true"), ("fields", LIST_FIELDS)]
    for query, says in (
            ({"spaces": "appDataFolder"}, ("the query key spaces is not one drive takes on this path under the permission "
                                          "that opens it; gworkspace.api lists the ones it does")),
            ({"alt": "media"}, "the query key alt is not one drive takes on this path"),
            ({"supportsAllDrives": "false"}, "the query key supportsAllDrives is set by the room on drive and a call cannot change it"),
            ({"access_token": "x"}, "the query key access_token is not one drive takes on this path")):
        assert says in one.said("read", {"service": "drive", "path": "files", "query": query})
    assert len(one.google.sent) == 2
    # A path no row opens, a service no row names, and no service at all.
    for arguments, says in (
            ({"service": "drive", "path": f"files/{FILE}/permissions"},
             (f"none of the permissions you hold on workspace (gworkspace_files_read) opens files/{FILE}/permissions on "
              "drive; gworkspace.api lists the paths they open")),
            ({"service": "drive", "path": f"files/{FILE}/revisions"}, f"opens files/{FILE}/revisions on drive"),
            ({"service": "drive", "path": "about"}, "opens about on drive"),
            ({"service": "drive", "path": "drives"}, "opens drives on drive"),
            # Docs is named by the level above for its changes alone: no level reads through it.
            ({"service": "docs", "path": f"documents/{FILE}"},
             "no permission in the room opens a Google Workspace service called docs"),
            ({"service": "slides", "path": f"presentations/{FILE}"},
             ("no permission in the room opens a Google Workspace service called slides; gworkspace.api lists the "
              "services yours open")),
            ({"path": "files"}, "service is one of drive, sheets, docs; gworkspace.api lists what each opens")):
        assert says in one.said("read", arguments), arguments
    assert len(one.google.sent) == 2


# ---- write ---------------------------------------------------------------------------

CELLS = f"spreadsheets/{FILE}/values/{{text}}"
APPEND = {"requests": [{"insertText": {"endOfSegmentLocation": {"segmentId": ""}, "text": "\n" + SECRET_LINE}}]}
REPLACE = {"requests": [{"replaceAllText": {"containsText": {"text": "DRAFT", "matchCase": True}, "replaceText": ""}}]}
NEW = {"name": "Notes", "mimeType": "application/vnd.google-apps.document", "parents": [FOLDER]}


def test_each_change_is_the_one_request_its_rule_allows_and_is_put_on_record_without_what_it_wrote(writer, caplog):
    caplog.set_level("DEBUG")
    g = writer.google
    put = f"{SHEETS}/spreadsheets/{FILE}/values/Budget%21A1%3AB2"
    g.answers[f"PUT {put}"] = {"spreadsheetId": FILE, "updatedRange": "Budget!A1:B2", "updatedCells": 4}
    rows = [["Name", "Total"], ["Ada", 42, True, None, 1.5, "=SUM(B1:B9)"]]
    out = writer.ok("write", {"service": "sheets", "method": "put", "path": CELLS, "text": "Budget!A1:B2", "body": {"values": rows}})
    assert out == {"done": True, "status": 200, "answer": {"spreadsheetId": FILE, "updatedRange": "Budget!A1:B2", "updatedCells": 4}}
    sent = g.sent[-1]
    # The range is one segment, the room says how a cell is read, and the body is the agent's.
    assert (sent.method, sent.url, sent.query, sent.body, sent.authorization) == (
        "PUT", put, [("valueInputOption", "USER_ENTERED")], {"values": rows}, f"Bearer imp-2-{OWN}")
    writer.ok("write", {"service": "sheets", "method": "POST", "path": CELLS + ":append", "text": "Budget!A:C",
                        "body": {"values": [["Grace", 17]]}})
    sent = g.sent[-1]
    assert (sent.method, sent.url, sent.query, sent.body) == (
        "POST", f"{SHEETS}/spreadsheets/{FILE}/values/Budget%21A%3AC:append",
        [("valueInputOption", "USER_ENTERED"), ("insertDataOption", "INSERT_ROWS")], {"values": [["Grace", 17]]})
    g.answers[f"POST {DOCS}/documents/{FILE}:batchUpdate"] = {"documentId": FILE, "replies": [{}]}
    for body in (APPEND, REPLACE):
        assert writer.ok("write", {"service": "docs", "method": "POST", "path": f"documents/{FILE}:batchUpdate", "body": body}) == {
            "done": True, "status": 200, "answer": {"documentId": FILE, "replies": [{}]}}
        sent = g.sent[-1]
        assert (sent.method, sent.url, sent.query, sent.body) == ("POST", f"{DOCS}/documents/{FILE}:batchUpdate", [], body)
    g.answers[f"POST {DRIVE}/files"] = {"id": "1NewFileIdNewFileIdNewFileId", "name": "Notes"}
    assert writer.ok("write", {"service": "drive", "method": "POST", "path": "files", "body": NEW})["answer"]["name"] == "Notes"
    sent = g.sent[-1]
    assert (sent.method, sent.url, sent.query, sent.body) == (
        "POST", f"{DRIVE}/files", [("supportsAllDrives", "true"), ("fields", "id,name,mimeType,webViewLink")], NEW)
    wrote = writer.events("tool.wrote")
    assert wrote == [{"agent": "ledger", "toolset": "gworkspace", "integration": "workspace", "permission": WRITE,
                      "method": method, "glob": glob, "status": 200} for method, glob in (
        ("PUT", "spreadsheets/*/values/{text}"), ("POST", "spreadsheets/*/values/{text}:append"),
        ("POST", "documents/*:batchUpdate"), ("POST", "documents/*:batchUpdate"), ("POST", "files"))]
    called = writer.events("tool.called")
    assert [(c["tool"], c["operation"], c["outcome"]) for c in called] == [
        ("write", "sheets:PUT spreadsheets/*/values/{text}", "ok"), ("write", "sheets:POST spreadsheets/*/values/{text}:append", "ok"),
        ("write", "docs:POST documents/*:batchUpdate", "ok"), ("write", "docs:POST documents/*:batchUpdate", "ok"),
        ("write", "drive:POST files", "ok")]
    # Neither the range, the cells, the text, the file's id nor its name is in the record or the log.
    record = json.dumps(wrote) + json.dumps(called) + caplog.text
    for written in ("Budget", "Ada", "Grace", "SUM", SECRET_LINE, "DRAFT", "Notes", FILE, FOLDER):
        assert written not in record, written
    # A change Google refuses, or never answers, is on record too: it may have been made.
    g.answers[f"PUT {put}"] = httpx.Response(403, json={"error": {"code": 403, "message": "The caller does not have permission"}})
    assert writer.said("write", {"service": "sheets", "method": "PUT", "path": CELLS, "text": "Budget!A1:B2",
                                 "body": {"values": [["x"]]}}) == (
        f"gworkspace.write: Google Workspace refused sheets PUT spreadsheets/{FILE}/values/{{text}} on workspace: The caller "
        f"does not have permission. The room allowed the call, so this is what {OWN} may do at Google Workspace")
    assert [w["status"] for w in writer.events("tool.wrote")] == [200] * 5 + [403]


def test_a_change_no_rule_allows_is_not_sent(writer):
    fits = "gworkspace.api shows the body it takes"
    none = "gworkspace.api lists the changes yours allow"
    doc, cells = f"documents/{FILE}:batchUpdate", {"service": "sheets", "method": "PUT", "path": CELLS, "text": "A1"}
    for arguments, says in (
            # Nothing deletes a file, shares one, renames, moves or copies one.
            ({"service": "drive", "method": "DELETE", "path": f"files/{FILE}"},
             f"no permission in the room allows DELETE files/{FILE} on drive; {none}"),
            ({"service": "drive", "method": "POST", "path": f"files/{FILE}/permissions", "body": {"role": "writer", "type": "anyone"}},
             f"no permission in the room allows POST files/{FILE}/permissions on drive; {none}"),
            ({"service": "drive", "method": "PATCH", "path": f"files/{FILE}", "body": {"trashed": True}},
             f"no permission in the room allows PATCH files/{FILE} on drive; {none}"),
            ({"service": "drive", "method": "POST", "path": f"files/{FILE}/copy", "body": {"name": "x"}},
             f"no permission in the room allows POST files/{FILE}/copy on drive; {none}"),
            ({"service": "drive", "method": "DELETE", "path": "files/trash"},
             f"no permission in the room allows DELETE files/trash on drive; {none}"),
            ({"service": "sheets", "method": "POST", "path": f"spreadsheets/{FILE}:batchUpdate", "body": {"requests": [{"deleteSheet": {"sheetId": 0}}]}},
             f"no permission in the room allows POST spreadsheets/{FILE}:batchUpdate on sheets; {none}"),
            ({"service": "sheets", "method": "POST", "path": CELLS + ":clear", "text": "A1"},
             f"no permission in the room allows POST spreadsheets/{FILE}/values/{{text}}:clear on sheets; {none}"),
            ({"service": "slides", "method": "POST", "path": f"presentations/{FILE}:batchUpdate", "body": {"requests": []}},
             f"no permission in the room allows POST presentations/{FILE}:batchUpdate on slides; {none}"),
            # A body is the one shape its rule says.
            ({**cells, "body": {"values": [[{"formula": "=A1"}]]}},
             ("the body does not fit PUT spreadsheets/*/values/{text}: body.values[][] must be one of: text, a number, true "
              f"or false, null; {fits}")),
            ({**cells, "body": {"values": [["x" * 50_001]]}},
             f"the body does not fit PUT spreadsheets/*/values/{{text}}: body.values[][] is at most 50000 characters; {fits}"),
            ({**cells, "body": {"values": ["x"]}},
             f"the body does not fit PUT spreadsheets/*/values/{{text}}: body.values[] must be a list of at most 500; {fits}"),
            ({**cells, "body": {"values": [["x"]], "range": "B2", "majorDimension": "COLUMNS"}},
             f"the body does not fit PUT spreadsheets/*/values/{{text}}: body has a key the rule does not take: range; {fits}"),
            ({**cells}, f"the body does not fit PUT spreadsheets/*/values/{{text}}: it needs a body; {fits}"),
            ({**cells, "path": "spreadsheets/Budget/values/{text}", "body": {"values": [["x"]]}},
             ("PUT spreadsheets/*/values/{text} takes an id for each *: one that matches ^[A-Za-z0-9_-]{10,128}$. Look the "
              "id up with gworkspace.read first")),
            ({**cells, "body": {"values": [["x"]]}, "query": {"valueInputOption": "RAW"}},
             "a change takes no query: its method, its path and its body say all of it"),
            ({"service": "docs", "method": "POST", "path": doc, "body": {"requests": [{"deleteContentRange": {"range": {"startIndex": 1, "endIndex": 9}}}]}},
             f"the body does not fit POST documents/*:batchUpdate: body.requests[] has a key the rule does not take: deleteContentRange; {fits}"),
            ({"service": "docs", "method": "POST", "path": doc, "body": {"requests": [{"insertText": {"location": {"index": 1}, "text": "x"}}]}},
             f"the body does not fit POST documents/*:batchUpdate: body.requests[].insertText has a key the rule does not take: location; {fits}"),
            ({"service": "docs", "method": "POST", "path": doc, "body": {"requests": [{"insertText": {"endOfSegmentLocation": {"segmentId": "kix.header"}, "text": "x"}}]}},
             f'the body does not fit POST documents/*:batchUpdate: body.requests[].insertText.endOfSegmentLocation.segmentId must be ""; {fits}'),
            ({"service": "docs", "method": "POST", "path": doc, "body": {"requests": [{}] * 21}},
             f"the body does not fit POST documents/*:batchUpdate: body.requests must be a list of at most 20; {fits}"),
            ({"service": "docs", "method": "POST", "path": doc, "body": {"requests": [], "writeControl": {"requiredRevisionId": "x"}}},
             f"the body does not fit POST documents/*:batchUpdate: body has a key the rule does not take: writeControl; {fits}"),
            ({"service": "drive", "method": "POST", "path": "files", "body": {**NEW, "mimeType": "application/vnd.google-apps.folder"}},
             ('the body does not fit POST files: body.mimeType must be "application/vnd.google-apps.document", '
              f'"application/vnd.google-apps.spreadsheet" or "application/vnd.google-apps.presentation"; {fits}')),
            ({"service": "drive", "method": "POST", "path": "files", "body": {**NEW, "parents": ["root"]}},
             f"the body does not fit POST files: body.parents[] must match ^[A-Za-z0-9_-]{{10,128}}$; {fits}"),
            ({"service": "drive", "method": "POST", "path": "files", "body": {**NEW, "parents": [FOLDER, FOLDER]}},
             f"the body does not fit POST files: body.parents must be a list of at most 1; {fits}"),
            ({"service": "drive", "method": "POST", "path": "files", "body": {**NEW, "permissions": [{"type": "anyone"}]}},
             f"the body does not fit POST files: body has a key the rule does not take: permissions; {fits}"),
            ({"service": "drive", "method": "POST", "path": "files", "body": {"name": "Notes", "parents": [FOLDER]}},
             f"the body does not fit POST files: body needs mimeType; {fits}"),
            ({"service": "drive", "method": "POST", "path": "files", "body": {**NEW, "name": "x" * 201}},
             f"the body does not fit POST files: body.name is at most 200 characters; {fits}")):
        assert writer.said("write", arguments) == says, arguments
    assert writer.google.sent == [] and writer.events("tool.wrote") == [] and writer.leases() == []


def test_the_read_level_changes_nothing_and_a_change_is_decided_again_on_the_lease(monkeypatch):
    change = {"service": "docs", "method": "POST", "path": f"documents/{FILE}:batchUpdate", "body": APPEND}
    # What its owner can ask for, where write is by choice: the whole permission, or the change asked for as a scope.
    lacking = (f"docs POST documents/{FILE}:batchUpdate is opened by gworkspace_files_write or gworkspace_doc_write, and "
               f"you hold none of them on workspace; {ASK}")
    # The read level alone: refused on the row, before a lease, and its lease reads and no more.
    r = holding(monkeypatch, (READ,))
    assert r.said("write", change) == lacking
    assert r.google.sent == [] and r.leases() == [] and r.events("tool.refused")[-1]["reason"] == lacking
    assert read(r, "drive", "files") == {} and r.leases()[0]["permissions"] == [READ]
    assert r.scopes() == ["documents.readonly", "drive.readonly", "presentations.readonly", "spreadsheets.readonly"]
    # The level above alone reads everything the read level reads, and changes.
    w = holding(monkeypatch, (WRITE,))
    assert read(w, "drive", f"files/{FILE}/export", query={"mimeType": "text/markdown"})["text"] == "{}"
    assert w.ok("write", change)["done"] is True and w.leases()[0]["permissions"] == [WRITE]
    assert w.scopes() == ["documents", "drive.file", "drive.readonly", "presentations", "spreadsheets"]
    # Both held, and the level above then closed while the ledger still lists it: the
    # lease grants the read alone, and the change is refused on the lease.
    r.grant([WRITE])
    assert r.ok("write", change)["done"] is True and len(r.events("tool.wrote")) == 1
    r.store.closed.add(WRITE)
    sent = len(r.google.sent)
    assert r.said("write", change) == lacking
    assert len(r.google.sent) == sent and len(r.events("tool.wrote")) == 1
    assert read(r, "drive", "files") == {}
    r.store.closed.add(READ)
    assert r.said("read", {"service": "drive", "path": "files"}) == (
        "ledger does not hold gworkspace_files_read, gworkspace_files_write on workspace")


# ---- the lease -----------------------------------------------------------------------

def test_each_call_is_made_as_the_agents_own_address_and_the_lease_is_still_any_callers(one):
    read(one, "drive", "files")
    (lease,) = one.leases()
    assert (lease["agent"], lease["integration"], lease["permissions"], lease["minter"], lease["via"]) == (
        "ledger", "workspace", [READ], "gworkspace", "tools")
    asked = [(url, body) for _, url, body in one.tokens.calls if ":generateAccessToken" in url]
    assert len(asked) == 1 and asked[0][0].endswith(f"/serviceAccounts/{OWN}:generateAccessToken")
    assert one.google.sent[-1].authorization == f"Bearer imp-2-{OWN}"
    # Not a token for bab's own tools alone: a gateway still leases for the agent, as before.
    gateway = one.c.post("/leases/for-agent", json={"agent": "ledger", "integration": "workspace"}, headers=GATEWAY)
    assert gateway.status_code == 200 and gateway.json()["credential"]["google_address"] == OWN
    mine = one.c.post("/leases", json={"integration": "workspace"}, headers=LEDGER)
    assert mine.status_code == 200 and mine.json()["granted"] == [READ]


def test_a_token_google_no_longer_takes_is_asked_for_once_more_and_googles_refusals_name_the_address(one):
    export = f"{DRIVE}/files/{FILE}/export"
    call = {"service": "drive", "path": f"files/{FILE}/export", "query": {"mimeType": "text/markdown"}}
    expired = httpx.Response(401, json={"error": {"code": 401, "message": "Invalid Credentials"}})
    one.google.answers[f"GET {export}"] = [expired, text("# After\n", "text/markdown")]
    assert one.ok("read", call)["text"] == "# After\n"
    first, second = (s.authorization for s in one.google.sent)
    assert first == f"Bearer imp-2-{OWN}" and second.startswith("Bearer imp-") and second.endswith(OWN) and second != first
    # Twice in a row is said, not tried a third time.
    one.google.answers[f"GET {export}"] = expired
    assert one.said("read", call) == "gworkspace.read: the hour's lease on workspace ended mid-call; try again"
    assert len(one.google.sent) == 4
    for status, message, says in (
            (403, "The caller does not have permission",
             (f"gworkspace.read: Google Workspace refused drive files/{FILE}/export on workspace: The caller does not have "
              f"permission. The room allowed the call, so this is what {OWN} may do at Google Workspace")),
            (404, f"File not found: {FILE}.",
             (f"gworkspace.read: drive files/{FILE}/export was not found on workspace: it is not there, or {OWN} may not "
              "see it")),
            (400, "The requested conversion is not supported.",
             f"Google Workspace could not read drive files/{FILE}/export: The requested conversion is not supported."),
            (429, "Quota exceeded", "gworkspace.read: Google Workspace's rate limit was reached; wait before asking again"),
            (302, "", f"gworkspace.read: Google Workspace answered drive files/{FILE}/export with a redirect, which is not followed"),
            (500, "Internal error", f"gworkspace.read: Google Workspace answered drive files/{FILE}/export with HTTP 500: Internal error")):
        one.google.answers[f"GET {export}"] = httpx.Response(status, json={"error": {"code": status, "message": message}},
                                                             headers={"location": "https://evil.example/"})
        assert one.said("read", call) == says
    assert {httpx.URL(s.url).host for s in one.google.sent} == {"www.googleapis.com"}
    assert [e["outcome"] for e in one.events("tool.called")][-6:] == ["denied", "failed", "invalid", "failed", "failed", "failed"]


def test_the_token_and_what_a_file_says_are_in_no_log_line_no_event_and_no_ledger_row(monkeypatch, caplog):
    caplog.set_level("DEBUG")
    r = holding(monkeypatch, (READ, WRITE))
    token = f"imp-2-{OWN}"
    echo = {"error": {"code": 403, "message": f"Request had invalid authentication credentials: {token}"}}
    r.google.answers.update({
        f"GET {DRIVE}/files/{FILE}/export": text("# Plan\n\n" + SECRET_LINE + "\n", "text/markdown"),
        f"GET {SHEETS}/spreadsheets/{FILE}/values/Plan%21A1": {"range": "Plan!A1", "values": [[SECRET_LINE]]},
        f"GET {DRIVE}/files": {"files": [{"id": FILE, "name": SECRET_LINE}]},
        f"GET {DRIVE}/files/{FILE}": httpx.Response(403, json=echo),
        f"POST {DOCS}/documents/{FILE}:batchUpdate": httpx.Response(403, json=echo)})
    answers = [json.dumps(r.call(tool, arguments)) for tool, arguments in (
        ("api", {}),
        ("read", {"service": "drive", "path": f"files/{FILE}/export", "query": {"mimeType": "text/markdown"}}),
        ("read", {"service": "sheets", "path": CELLS, "text": "Plan!A1"}),
        ("read", {"service": "drive", "path": "files", "query": {"q": f"fullText contains '{SECRET_LINE}'"}}),
        ("read", {"service": "drive", "path": f"files/{FILE}"}),
        ("write", {"service": "docs", "method": "POST", "path": f"documents/{FILE}:batchUpdate", "body": APPEND}))]
    assert len(r.google.sent) == 5 and all(s.authorization == f"Bearer {token}" for s in r.google.sent)
    assert SECRET_LINE in answers[1] and SECRET_LINE in answers[2] and SECRET_LINE in answers[3]
    kept = r.written_down() + "\n" + caplog.text + "\n" + r.rpc("tools/list").text
    # The agent is answered with what it read; nothing else holds it, or the range, or the query.
    assert SECRET_LINE not in kept and "Plan!A1" not in kept and "fullText" not in kept
    assert token not in "\n".join(answers) + kept and "<token>" in answers[4] and "<token>" in answers[5]
    # One line a call, with no argument in it, and none from httpx with the address.
    lines = [x.getMessage() for x in caplog.records if x.name == "bab.service.tools"]
    assert "tool gworkspace.read by ledger on workspace (drive:GET files/*/export): ok in" in lines[1]
    assert "tool gworkspace.read by ledger on workspace (sheets:GET spreadsheets/*/values/{text}): ok in" in lines[2]
    assert "tool gworkspace.write by ledger on workspace (docs:POST documents/*:batchUpdate): denied in" in lines[5]
    assert not [x for x in caplog.records if x.name == "httpx" and "googleapis.com" in x.getMessage()]
