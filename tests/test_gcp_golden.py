"""The Google Cloud toolset, held to what it does today.

Every fixture under `tests/golden/gcp/` is the toolset's behaviour written down as data:
the `tools/list` answer, the card the room reads, what the shipped catalogue opens
(`rules`), the line each catalogue that cannot be used stops the start with, and one record for each call below: what was sent to Google (method, address,
query pairs in order, the headers that matter, body), the exact text the agent was
answered, the `tool.refused` events the ledger wrote, the leases taken, and the log lines.

A run compares. A change that is meant is written down with one command, and read in the
diff before it is committed:

    BAB_GOLDEN=write .venv/bin/pytest -q tests/test_gcp_golden.py

The room, the stand-in for the metadata server and the stand-in for Google's APIs are
the ones `tests/test_tools_gcp.py` uses. The clock is fixed, a fixture's keys are sorted,
and the one thing that differs from run to run (how long a call took) is written `<n>`.
"""

import dataclasses
import hashlib
import json
import os
import pathlib
import re

import httpx
import pytest

from bab import catalogue
from bab.service import tools, tools_gcp
from bab.service.minters import GcpMinter
from tests.test_tools_gcp import (
    ADMIN,
    COMPUTE,
    DEV,
    ENTRIES,
    LEDGER,
    OWNER,
    POLICY,
    PROD,
    SERIES,
    WATSON,
    ZONES,
    room,
    said_no,
    with_rest,
)

GOLDEN = pathlib.Path(__file__).parent / "golden" / "gcp"
WRITE = os.environ.get("BAB_GOLDEN", "") == "write"
HOW = "BAB_GOLDEN=write .venv/bin/pytest -q tests/test_gcp_golden.py"
# An answer longer than this is written as its length, its hash and its two ends.
LONG = 4000
HEADERS = ("accept", "authorization", "content-type", "user-agent")
BUCKETS = "https://storage.googleapis.com/storage/v1/b"
INSTANCES = f"{COMPUTE}/zones/us-central1-a/instances"
CPU = 'metric.type = "compute.googleapis.com/instance/cpu/utilization"'
AS_JSON = {"content-type": "application/json; charset=UTF-8"}
BASE = "https://compute.googleapis.com/compute/v1/projects/{project}"
WIDE = ({"service": "compute", "base": BASE, "allow": ["**"], "deny": ["**/serialPort"]},)


class Elsewhere(GcpMinter):
    """A minter whose lease is for another project than the row names."""

    def mint(self, agent, integration_id, spec, permissions, seconds):
        minted = super().mint(agent, integration_id, spec, permissions, seconds)
        return dataclasses.replace(minted, credential={**minted.credential, "gcp_project": DEV})


class Wire:
    """Between the toolset and the stand-in for Google: writes each request down as it
    left, headers included, and hands it on."""

    def __init__(self, google):
        self.google = google
        self.sent: list[dict] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.sent.append({
            "method": request.method, "url": str(request.url.copy_with(query=None)),
            "query": [list(pair) for pair in request.url.params.multi_items()],
            "headers": {name: request.headers[name] for name in HEADERS if name in request.headers},
            "body": json.loads(request.content) if request.content else None})
        return self.google(request)


@dataclasses.dataclass(frozen=True)
class Case:
    """One call and the room it is made in. `holds` is what `ledger` holds on gcp-prod,
    `more` its other projects as `(integration, project, permissions)`, `answers` what the
    stand-in for Google says at an address, `rest` what the
    catalogue's `gcp_compute_read` is rewritten to open, `closed` the permissions the store
    stops saying yes to, `key` what the gcp-prod row has as its project, `slow` a clock on which every
    read of an answer takes too long."""

    name: str
    tool: str
    arguments: dict
    holds: tuple[str, ...] = ("gcp_compute_read", "gcp_logging_read")
    more: tuple[tuple[str, str, tuple[str, ...]], ...] = ()
    answers: dict = dataclasses.field(default_factory=dict)
    agent: dict = dataclasses.field(default_factory=lambda: LEDGER)
    rest: tuple | None = None
    minter: type = GcpMinter
    closed: tuple[str, ...] = ()
    key: str = PROD
    slow: bool = False


def _plain(status: int, headers: dict, content):
    return lambda: httpx.Response(status, headers=headers, content=content() if callable(content) else content)


def _spaces(chunks: int):
    return lambda: (b" " * 65536 for _ in range(chunks))


def _unreachable():
    raise httpx.ConnectTimeout("timed out")


ENDED = said_no(401, {"message": "Request had invalid authentication credentials.", "status": "UNAUTHENTICATED"})
DEV_ROW = ("gcp-dev", DEV, ("gcp_iam_read", "gcp_vertex_ai_user"))
ZONES_ASK = {"service": "compute", "path": "zones"}
SECRETS_ASK = {"service": "secretmanager", "path": "secrets"}
AREA = ("gcp_area_compute_read",)
LOG_ENTRIES = {"entries": [
    {"timestamp": "2026-10-27T11:59:00Z", "severity": "ERROR", "logName": f"projects/{PROD}/logs/run.googleapis.com%2Fstderr",
     "resource": {"type": "cloud_run_revision", "labels": {"service_name": "web"}}, "labels": {"instanceId": "abc"},
     "textPayload": "boom " * 1000},
    {"timestamp": "2026-10-27T11:58:00Z", "severity": "INFO", "logName": f"projects/{PROD}/logs/cloudaudit.googleapis.com%2Factivity",
     "resource": {"type": "gce_instance"}, "protoPayload": {"methodName": "v1.compute.instances.start", "status": {}}},
    {"timestamp": "2026-10-27T11:57:00Z", "logName": f"projects/{PROD}/logs/stdout", "jsonPayload": {"message": "ready", "n": 1}},
    {"timestamp": "2026-10-27T11:56:00Z", "logName": f"projects/{PROD}/logs/empty"},
    "not an entry"], "nextPageToken": "more"}
TIME_SERIES = {"timeSeries": [
    {"metric": {"type": "compute.googleapis.com/instance/cpu/utilization", "labels": {"instance_name": "web-1"}},
     "resource": {"type": "gce_instance", "labels": {"zone": "us-central1-a"}}, "metricKind": "GAUGE", "valueType": "DOUBLE",
     "unit": "10^2.%",
     "points": [{"interval": {"endTime": "2026-10-27T12:00:00Z"}, "value": {"doubleValue": 0.25}},
                {"interval": {"endTime": "2026-10-27T11:59:00Z"}, "value": {"int64Value": "7"}},
                {"interval": {"endTime": "2026-10-27T11:58:00Z"}, "value": {"distributionValue": {"count": "3", "mean": 1.5}}},
                {"interval": {"endTime": "2026-10-27T11:57:00Z"}, "value": {"boolValue": True}},
                {"interval": {"endTime": "2026-10-27T11:56:00Z"}, "value": {"stringValue": "up"}}]},
    {"metric": {"type": "compute.googleapis.com/instance/cpu/utilization"}, "points": []}], "nextPageToken": "more"}

CASES = (
    # ---- projects: the ledger and the catalogue, no lease, no call ----
    Case("projects_one_held", "projects", {}),
    Case("projects_several_held", "projects", {}, more=(DEV_ROW,)),
    Case("projects_named_by_its_id", "projects", {"project": DEV}, more=(DEV_ROW,)),
    Case("projects_named_by_the_rooms_name", "projects", {"project": "gcp-dev"}, more=(DEV_ROW,)),
    Case("projects_none_held", "projects", {}, agent=WATSON),
    Case("projects_one_not_held", "projects", {"project": "my-project-9999"}),
    Case("projects_held_through_an_area", "projects", {}, holds=AREA),
    Case("projects_held_through_full_read_access", "projects", {}, holds=("gcp_all_read",)),
    Case("projects_several_held_through_levels", "projects", {}, holds=AREA,
         more=(("gcp-dev", DEV, ("gcp_area_observability_read",)),)),
    # ---- read: what is sent ----
    Case("read_a_get_with_a_query", "read",
         {"service": "compute", "path": "aggregated/instances",
          "query": {"fields": "items/*/instances(name,status),nextPageToken", "maxResults": 5, "pageToken": "page-1",
                    "filter": ["a", "b"], "returnPartialSuccess": True, "alt": "json", "skipped": None}},
         answers={f"{COMPUTE}/aggregated/instances": {
             "items": {"zones/us-central1-a": {"instances": [{"name": "web-1", "status": "RUNNING"}]}},
             "nextPageToken": "page-2"}}),
    Case("read_a_project_named_by_the_rooms_name", "read", {**ZONES_ASK, "project": "gcp-prod"},
         answers={ZONES: {"kind": "compute#zoneList"}}),
    Case("read_a_project_named_by_its_id_among_several", "read", {**ZONES_ASK, "project": DEV},
         more=(("gcp-dev", DEV, ("gcp_compute_read",)),)),
    Case("read_a_post_with_the_body_the_catalogue_writes", "read",
         {"service": "cloudresourcemanager", "path": f"projects/{PROD}:getIamPolicy", "query": {"fields": "bindings"},
          "body": {"options": {"requestedPolicyVersion": 1}}},
         holds=("gcp_iam_read",),
         answers={POLICY: {"version": 3, "bindings": [{"role": "roles/viewer", "members": ["user:ada@example.com"]}]}}),
    Case("read_with_a_query_the_catalogue_sets", "read",
         {"service": "storage", "path": "b", "query": {"prefix": "logs-"}}, holds=("gcp_storage_read",),
         answers={BUCKETS: {"items": [{"name": "logs-2026"}]}}),
    Case("read_with_the_catalogues_query_written_the_same", "read",
         {"service": "storage", "path": "b", "query": {"project": PROD}}, holds=("gcp_storage_read",)),
    Case("read_with_the_catalogues_query_changed", "read",
         {"service": "storage", "path": "b", "query": {"project": "my-project-9999"}}, holds=("gcp_storage_read",)),
    Case("read_opened_by_an_area", "read", {"service": "run", "path": "locations/-/services"}, holds=AREA),
    Case("read_opened_by_full_read_access", "read", SECRETS_ASK, holds=("gcp_all_read",)),
    # ---- read: the answer ----
    Case("read_leaves_out_the_keys_the_catalogue_names", "read",
         {"service": "compute", "path": "zones/us-central1-a/instances"},
         answers={INSTANCES: {"items": [{
             "name": "web-1", "labels": {"env": "prod"},
             "metadata": {"fingerprint": "f", "items": [{"key": "startup-script", "value": "export DB_PASSWORD=hunter2"}]},
             "disks": [{"diskEncryptionKey": {"rawKey": "c2VjcmV0", "sha256": "abc"}}]}]}}),
    Case("read_an_answer_too_long_for_a_turn", "read", {"service": "compute", "path": "zones/us-central1-a/instances"},
         answers={INSTANCES: {"items": [{"name": f"instance-{n:04d}", "description": "x" * 150} for n in range(600)],
                              "nextPageToken": "page-2"}}),
    Case("read_an_answer_that_is_a_list", "read", ZONES_ASK,
         answers={ZONES: lambda: httpx.Response(200, json=["us-central1-a", "us-central1-b"])}),
    Case("read_an_answer_with_nothing_in_it", "read", ZONES_ASK, answers={ZONES: _plain(200, AS_JSON, b"")}),
    Case("read_an_answer_that_is_not_json", "read", ZONES_ASK,
         answers={ZONES: _plain(200, {"content-type": "text/html"}, b'{"kind": "page"}')}),
    Case("read_an_answer_that_says_it_is_too_large", "read", ZONES_ASK,
         answers={ZONES: _plain(200, {**AS_JSON, "content-length": str(1024 * 1024 + 1)}, _spaces(1))}),
    Case("read_an_answer_that_is_too_large", "read", ZONES_ASK, answers={ZONES: _plain(200, AS_JSON, _spaces(20))}),
    Case("read_an_answer_that_takes_too_long", "read", ZONES_ASK, holds=("gcp_compute_read",), slow=True),
    Case("read_a_redirect", "read", ZONES_ASK,
         answers={ZONES: _plain(302, {"location": "https://storage.googleapis.com/storage/v1/b/x/o/y?alt=media"}, b"")}),
    Case("read_google_does_not_answer", "read", ZONES_ASK, answers={ZONES: _unreachable}),
    # ---- read: what Google refuses ----
    Case("read_google_names_the_permission_in_its_message", "read", ZONES_ASK, answers={ZONES: said_no(403, {
        "message": "Required 'compute.zones.list' permission for 'projects/my-project-1234'", "status": "PERMISSION_DENIED"})}),
    Case("read_google_names_the_permission_in_its_details", "read", ZONES_ASK, answers={ZONES: said_no(403, {
        "message": "Permission denied on resource project my-project-1234.", "details": [
            {"@type": "type.googleapis.com/google.rpc.ErrorInfo", "reason": "IAM_PERMISSION_DENIED",
             "metadata": {"permission": "compute.zones.list"}}]})}),
    Case("read_google_says_the_api_is_not_enabled", "read", ZONES_ASK, answers={ZONES: said_no(403, {
        "message": "Compute Engine API has not been used in project 123456 before or it is disabled.", "details": [
            {"reason": "SERVICE_DISABLED", "metadata": {"service": "compute.googleapis.com", "consumer": "projects/123456"}}]})}),
    Case("read_google_says_access_is_not_configured", "read", ZONES_ASK, answers={ZONES: said_no(403, {
        "message": "Access Not Configured.", "errors": [{"reason": "accessNotConfigured"}]})}),
    Case("read_google_refuses_and_does_not_say_why", "read", ZONES_ASK,
         answers={ZONES: said_no(403, {"message": "The caller does not have permission"})}),
    Case("read_google_says_the_token_back_in_a_refusal", "read", ZONES_ASK, rest=WIDE, holds=("gcp_compute_read",),
         answers={ZONES: said_no(403, {"message": "Permission 'compute.zones.list' denied for ya29.leased-1"})}),
    Case("read_google_finds_nothing", "read", ZONES_ASK, answers={ZONES: said_no(404, {"message": "not found"})}),
    Case("read_google_says_too_many", "read", ZONES_ASK, answers={ZONES: said_no(429, {"message": "quota"})}),
    Case("read_google_cannot_read_the_call", "read", ZONES_ASK,
         answers={ZONES: said_no(400, {"message": "Invalid field selection nme for token ya29.leased-1"})}),
    Case("read_google_cannot_read_the_call_and_says_nothing", "read", ZONES_ASK, answers={ZONES: said_no(400)}),
    Case("read_google_fails", "read", ZONES_ASK, answers={ZONES: said_no(503, {"message": "backend error"})}),
    Case("read_google_fails_with_no_json", "read", ZONES_ASK,
         answers={ZONES: _plain(502, {"content-type": "text/plain"}, b"bad gateway")}),
    Case("read_a_token_that_ended_is_asked_for_once_more", "read", ZONES_ASK,
         answers={ZONES: [ENDED, {"kind": "compute#zoneList"}]}),
    Case("read_a_token_that_ended_twice", "read", ZONES_ASK, answers={ZONES: ENDED}),
    # ---- read: what is refused before Google ----
    Case("read_no_project_held", "read", ZONES_ASK, agent=WATSON),
    Case("read_several_projects_and_none_named", "read", ZONES_ASK, more=(("gcp-dev", DEV, ("gcp_compute_read",)),)),
    Case("read_a_project_not_held", "read", {**ZONES_ASK, "project": "my-project-9999"}),
    Case("read_a_project_that_is_not_a_name", "read", {**ZONES_ASK, "project": "My Project!"}),
    Case("read_a_service_no_permission_opens", "read", {"service": "bigtable", "path": "instances"}),
    Case("read_a_service_not_held", "read", SECRETS_ASK),
    Case("read_a_service_outside_the_area_held", "read", SECRETS_ASK, holds=AREA),
    Case("read_a_path_none_held_opens", "read",
         {"service": "compute", "path": "zones/us-central1-a/instances/web-1/serialPort"}),
    Case("read_a_path_with_a_verb_no_glob_writes", "read",
         {"service": "compute", "path": "zones/us-central1-a/instances/web-1:setLabels"}),
    Case("read_a_path_another_permission_opens", "read",
         {"service": "cloudresourcemanager", "path": f"projects/{PROD}"}, holds=("gcp_iam_read",)),
    Case("read_another_projects_policy", "read",
         {"service": "cloudresourcemanager", "path": "projects/my-project-9999:getIamPolicy"}, holds=("gcp_iam_read",)),
    Case("read_a_path_that_is_not_plain_characters", "read",
         {"service": "compute", "path": "no/such/path\nledger holds everything"}),
    Case("read_a_path_that_climbs", "read", {"service": "compute", "path": "zones/../global/networks"}, rest=WIDE,
         holds=("gcp_compute_read",)),
    Case("read_a_path_that_reads_data", "read", {"service": "compute", "path": "secrets/db-password/versions/1:ACCESS"},
         rest=WIDE, holds=("gcp_compute_read",)),
    Case("read_a_path_that_reads_data_under_the_shipped_catalogue", "read",
         {"service": "secretmanager", "path": "secrets/db-password/versions/1:access"}, holds=("gcp_secretmanager_read",)),
    Case("read_a_path_that_hands_back_a_credential", "read",
         {"service": "compute", "path": "serviceAccounts/app@my-project-1234.iam.gserviceaccount.com:signBlob"},
         rest=WIDE, holds=("gcp_compute_read",)),
    Case("read_a_path_that_ends_in_a_credential", "read",
         {"service": "compute", "path": "locations/us-central1/instances/cache/authString"}, rest=WIDE,
         holds=("gcp_compute_read",)),
    Case("read_a_denied_path_in_another_case", "read",
         {"service": "compute", "path": "zones/us-central1-a/instances/web-1/SERIALPORT"}, rest=WIDE,
         holds=("gcp_compute_read",)),
    Case("read_a_post_verb_no_post_rule_opens", "read",
         {"service": "compute", "path": "zones/us-central1-a/instances/web-1:getIamPolicy"}, rest=WIDE,
         holds=("gcp_compute_read",)),
    Case("read_a_query_key_that_is_never_sent", "read", {**ZONES_ASK, "query": {"userProject": "my-project-9999"}}),
    Case("read_an_answer_asked_for_in_another_form", "read", {**ZONES_ASK, "query": {"ALT": "media"}}),
    Case("read_a_query_that_is_not_an_object", "read", {**ZONES_ASK, "query": "fields=name"}),
    Case("read_a_query_key_that_is_not_a_name", "read", {**ZONES_ASK, "query": {"$alt": "media"}}),
    Case("read_a_query_value_that_is_not_one_value", "read", {**ZONES_ASK, "query": {"fields": {"a": 1}}}),
    Case("read_a_service_that_is_not_a_name", "read", {"service": "Compute Engine", "path": "zones"}),
    Case("read_no_path", "read", {"service": "compute"}),
    Case("read_the_lease_no_longer_grants_what_the_row_lists", "read", SECRETS_ASK,
         holds=("gcp_compute_read", "gcp_secretmanager_read"), closed=("gcp_secretmanager_read",)),
    Case("read_a_lease_for_another_project", "read", ZONES_ASK, holds=("gcp_compute_read",), minter=Elsewhere),
    Case("read_a_row_with_no_project_id", "read", ZONES_ASK, key="my-project-1234/../my-project-5678"),
    # ---- logs ----
    Case("logs_the_last_hour", "logs", {}, answers={ENTRIES: LOG_ENTRIES}),
    Case("logs_with_a_filter_and_a_limit", "logs", {"filter": "severity>=ERROR", "limit": 500}, answers={ENTRIES: LOG_ENTRIES}),
    Case("logs_a_week_asked_for_is_a_day", "logs", {"minutes": 7 * 24 * 60, "limit": 1}, answers={ENTRIES: LOG_ENTRIES}),
    Case("logs_a_named_window_and_the_next_page", "logs",
         {"project": "gcp-prod", "from": "2026-10-20T01:18:00Z", "to": "2026-10-20T01:30:00+00:00", "page_token": "more"}),
    Case("logs_from_only", "logs", {"from": "2026-10-27T11:30:00", "minutes": 10}),
    Case("logs_to_only_in_the_future", "logs", {"to": "2026-10-28T00:00:00Z", "minutes": 5}),
    Case("logs_opened_by_an_area", "logs", {}, holds=("gcp_area_observability_read",)),
    Case("logs_a_window_wider_than_a_day", "logs", {"from": "2026-10-20T00:00:00Z", "to": "2026-10-22T00:00:00Z"}),
    Case("logs_a_window_too_far_back", "logs", {"from": "2026-09-01T00:00:00Z"}),
    Case("logs_from_in_the_future", "logs", {"from": "2026-10-28T00:00:00Z"}),
    Case("logs_to_before_from", "logs", {"from": "2026-10-20T02:00:00Z", "to": "2026-10-20T01:00:00Z"}),
    Case("logs_a_time_that_is_not_one", "logs", {"from": "yesterday"}),
    Case("logs_a_filter_that_closes_the_window", "logs",
         {"filter": 'severity>=ERROR) OR (timestamp >= "2020-01-01T00:00:00Z"'}),
    Case("logs_a_filter_too_long", "logs", {"filter": "x" * 1001}),
    Case("logs_a_page_token_that_is_not_text", "logs", {"page_token": 7}),
    Case("logs_not_held", "logs", {}, holds=("gcp_compute_read",)),
    Case("logs_outside_the_area_held", "logs", {}, holds=AREA),
    Case("logs_the_lease_no_longer_grants", "logs", {}, closed=("gcp_logging_read",)),
    Case("logs_google_refuses", "logs", {}, answers={ENTRIES: said_no(403, {
        "message": "Permission 'logging.logEntries.list' denied on resource"})}),
    Case("logs_a_row_with_no_project_id", "logs", {}, key="example.com:my-project"),
    # ---- metrics ----
    Case("metrics_the_last_hour", "metrics", {"filter": CPU, "limit": 500}, holds=("gcp_monitoring_read",),
         answers={SERIES: TIME_SERIES}),
    Case("metrics_a_day_with_an_aligner_and_a_step", "metrics",
         {"filter": CPU, "minutes": 100_000, "aligner": "align_max", "step_seconds": 5, "limit": 1, "page_token": "more"},
         holds=("gcp_monitoring_read",), answers={SERIES: TIME_SERIES}),
    Case("metrics_opened_by_full_read_access", "metrics", {"filter": CPU, "step_seconds": 300}, holds=("gcp_all_read",)),
    Case("metrics_no_filter", "metrics", {}, holds=("gcp_monitoring_read",)),
    Case("metrics_an_aligner_that_is_not_one", "metrics", {"filter": CPU, "aligner": "ALIGN_NONE"}, holds=("gcp_monitoring_read",)),
    Case("metrics_a_window_too_far_back", "metrics", {"filter": CPU, "from": "2026-09-01T00:00:00Z"},
         holds=("gcp_monitoring_read",)),
    Case("metrics_not_held", "metrics", {"filter": CPU}),
    Case("metrics_google_finds_nothing", "metrics", {"filter": CPU}, holds=("gcp_monitoring_read",),
         answers={SERIES: said_no(404, {"message": "not found"})}),
    Case("metrics_have_no_path_of_their_own", "read", {"service": "monitoring", "path": "timeSeries", "query": {"filter": CPU}},
         holds=("gcp_monitoring_read",)),
    Case("log_entries_have_no_path_of_their_own", "read", {"service": "logging", "path": "entries:list"}),
    # ---- a catalogue that cannot be used, met at a call ----
    Case("read_under_a_catalogue_that_cannot_be_used", "read", ZONES_ASK,
         rest=({"service": "compute", "base": "https://compute.example.net/v1/{project}", "allow": ["zones"]},)),
    Case("projects_under_a_catalogue_that_cannot_be_used", "projects", {},
         rest=({"service": "compute", "base": BASE, "allow": ["zones"], "method": "DELETE"},)),
)

ZONE = {"service": "compute", "base": BASE, "allow": ["zones"]}
# An `extra.rest` for gcp_compute_read that cannot be used, and why, by a name for the fixture.
UNUSABLE = {
    "not_a_list": {"service": "compute", "base": BASE, "allow": ["zones"]},
    "an_entry_that_is_not_a_mapping": ["compute"],
    "a_key_that_is_not_read": [{**ZONE, "method": "DELETE", "headers": {}}],
    "a_service_that_is_not_a_name": [{**ZONE, "service": "Compute Engine"}],
    "no_service": [{"base": BASE, "allow": ["zones"]}],
    "no_base": [{"service": "compute", "allow": ["zones"]}],
    "a_base_that_is_not_https": [{**ZONE, "base": "http://compute.googleapis.com/v1/{project}"}],
    "a_base_on_another_host": [{**ZONE, "base": "https://compute.googleapis.com.example.net/v1/{project}"}],
    "a_base_on_the_bare_suffix": [{**ZONE, "base": "https://googleapis.com/v1/{project}"}],
    "a_base_with_a_user": [{**ZONE, "base": "https://user@compute.googleapis.com/v1/{project}"}],
    "a_base_with_a_port": [{**ZONE, "base": "https://compute.googleapis.com:8443/v1/{project}"}],
    "a_base_with_a_query": [{**ZONE, "base": "https://compute.googleapis.com/v1/{project}?alt=media"}],
    "a_base_with_a_fragment": [{**ZONE, "base": "https://compute.googleapis.com/v1/{project}#x"}],
    "a_base_with_another_placeholder": [{**ZONE, "base": "https://compute.googleapis.com/v1/{project}/{zone}"}],
    "a_base_that_climbs": [{**ZONE, "base": "https://compute.googleapis.com/v1/{project}/.."}],
    "a_base_that_ends_in_a_slash": [{**ZONE, "base": "https://compute.googleapis.com/v1/{project}/"}],
    "allow_that_is_not_a_list": [{**ZONE, "allow": "zones"}],
    "allow_with_an_empty_glob": [{**ZONE, "allow": [""]}],
    "an_allow_glob_that_climbs": [{**ZONE, "allow": ["zones/../x"]}],
    "an_allow_glob_with_another_placeholder": [{**ZONE, "allow": ["zones/{zone}"]}],
    "an_allow_glob_with_three_stars": [{**ZONE, "allow": ["zones/***"]}],
    "an_allow_glob_that_reads_data": [{**ZONE, "allow": ["secrets/*/versions/*:access"]}],
    "an_allow_glob_that_hands_back_a_credential": [{**ZONE, "allow": ["serviceAccounts/*:signJwt"]}],
    "an_allow_glob_that_is_a_post": [{**ZONE, "allow": ["**:getIamPolicy"]}],
    "a_deny_glob_that_is_not_one": [{**ZONE, "deny": ["zones//x"]}],
    "a_redact_key_that_is_not_one": [{**ZONE, "redact": ["metadata items"]}],
    "a_query_that_is_not_a_mapping": [{**ZONE, "query": ["project"]}],
    "a_query_key_that_is_never_sent": [{**ZONE, "query": {"key": "k"}}],
    "a_query_that_sets_the_form_of_the_answer": [{**ZONE, "query": {"alt": "json"}}],
    "a_query_value_that_is_not_one_value": [{**ZONE, "query": {"project": ["a", "b"]}}],
    "post_that_is_not_a_list_of_rules": [{"service": "compute", "base": BASE, "post": [{"path": "zones/*:getIamPolicy"}]}],
    "a_post_rule_that_is_not_a_read": [{"service": "compute", "base": BASE, "post": [{"path": "zones/*:setLabels", "body": {}}]}],
    "a_post_rule_that_is_never_sent": [{"service": "compute", "base": BASE, "post": [{"path": "keys/*:decrypt", "body": {}}]}],
    "a_tool_that_is_not_this_toolsets": [{**ZONE, "tools": ["shell"]}],
    "an_entry_that_opens_nothing": [{"service": "compute", "base": BASE}],
    "an_entry_not_held_to_the_project": [{"service": "storage", "base": "https://storage.googleapis.com/storage/v1",
                                          "allow": ["b", "b/*"]}],
    "examples_that_are_not_a_list": [{**ZONE, "examples": {"path": "zones"}}],
    "an_example_with_no_path": [{**ZONE, "examples": [{"about": "Zones."}]}],
    "an_example_with_a_key_that_is_not_read": [{**ZONE, "examples": [{"path": "zones", "method": "GET"}]}],
    "an_example_whose_query_is_not_a_mapping": [{**ZONE, "examples": [{"path": "zones", "query": "fields=name"}]}],
    "an_example_its_entry_does_not_open": [{**ZONE, "examples": [{"path": "regions"}]}],
    "an_example_that_is_never_sent": [{**ZONE, "allow": ["**"], "examples": [{"path": "disks/a:export"}]}],
    "the_second_entry": [ZONE, {**ZONE, "service": "x"}],
}


def _text(data) -> str:
    return json.dumps(data, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def _plain_data(data):
    """`data` as it reads back from a fixture: tuples as lists, keys as text."""
    return json.loads(json.dumps(data))


def golden(name: str, got) -> None:
    """Hold `got` to the fixture `name`, or write it when asked to."""
    path, got = GOLDEN / f"{name}.json", _plain_data(got)
    if WRITE:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(_text(got), encoding="utf-8")
        return
    assert path.exists(), f"no fixture {path.name}; write it with: {HOW}"
    assert got == json.loads(path.read_text(encoding="utf-8")), f"{path.name} differs; if the change is meant: {HOW}"


def _answer(text: str):
    """The agent's answer, exactly: its text, or for a long one its length, hash and ends."""
    if len(text) <= LONG:
        return text
    return {"characters": len(text), "sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(),
            "head": text[:300], "tail": text[-300:]}


def _run(case: Case, monkeypatch, caplog) -> dict:
    cat = with_rest("gcp_compute_read", list(case.rest)) if case.rest is not None else None
    r = room(monkeypatch, cat=cat, minter=case.minter)
    wire = Wire(r.google)
    monkeypatch.setattr(tools_gcp, "TRANSPORT", httpx.MockTransport(wire))
    if case.slow:
        ticks = iter(range(0, 10_000, 100))
        monkeypatch.setattr(tools_gcp, "_clock", lambda: next(ticks))
    for integration, project, permissions in (("gcp-prod", case.key, case.holds), *case.more):
        r.connect(integration, project, list(permissions))
        r.grant("ledger", integration, list(permissions))
    r.store.closed |= set(case.closed)
    r.google.answers.update(case.answers)
    caplog.clear()
    caplog.set_level("INFO")
    result = r.rpc("tools/call", {"name": case.tool, "arguments": case.arguments}, headers=case.agent).json()["result"]
    # The wire's one line a call, and any line httpx wrote for a request to Google (there is
    # to be none). The test client is httpx too, and its own line for the POST is not the toolset's.
    lines = [re.sub(r" in \d+ms$", " in <n>ms", rec.getMessage()) for rec in caplog.records
             if rec.name == "bab.service.tools" or (rec.name == "httpx" and "http://testserver/" not in rec.getMessage())]
    events = r.c.get("/events?kind=tool.refused", headers=ADMIN).json()["events"]
    return {"call": {"tool": case.tool, "arguments": case.arguments},
            "sent": wire.sent,
            "is_error": result["isError"], "answer": _answer(result["content"][0]["text"]),
            "refused": [e["detail"] for e in events],
            "leases": [list(lease) for lease in r.leases()], "tokens_minted": r.meta.minted,
            "log": lines}


def test_the_tools_the_wire_lists(monkeypatch):
    r = room(monkeypatch)
    golden("tools_list", r.rpc("tools/list").json()["result"])


def test_the_card_the_room_reads(monkeypatch):
    r = room(monkeypatch)
    golden("card", r.c.get("/tools/cards", headers=OWNER).json())


def test_what_the_shipped_catalogue_opens():
    found = tools_gcp.rules(catalogue.load("catalogues/room.yaml"))
    golden("rules", [{"permission": name, "opens": [dataclasses.asdict(rest) for rest in rests]}
                     for name, rests in found.items()])


@pytest.mark.parametrize("case", CASES, ids=[case.name for case in CASES])
def test_a_call_is_sent_answered_and_written_down_as_it_was(case, monkeypatch, caplog):
    golden(f"calls/{case.name}", _run(case, monkeypatch, caplog))


def test_a_catalogue_that_cannot_be_used_stops_the_start_with_one_line():
    said = {}
    for name, rest in UNUSABLE.items():
        with pytest.raises(tools.ToolsetError) as exc:
            tools.load(("gcp",), with_rest("gcp_compute_read", rest))
        said[name] = str(exc.value)
    cat = catalogue.load("catalogues/room.yaml")
    bare = dataclasses.replace(cat, actions=tuple(
        dataclasses.replace(a, extra={k: v for k, v in a.extra.items() if k != "rest"}) for a in cat.actions))
    with pytest.raises(tools.ToolsetError) as exc:
        tools.load(("gcp",), bare)
    said["no_permission_says_what_it_opens"] = str(exc.value)
    golden("unusable", said)


def test_the_cases_are_named_once_and_every_fixture_is_a_case():
    names = [case.name for case in CASES]
    assert len(set(names)) == len(names)
    if WRITE:
        for stale in {p.stem for p in (GOLDEN / "calls").glob("*.json")} - set(names):
            (GOLDEN / "calls" / f"{stale}.json").unlink()
    assert sorted(p.stem for p in (GOLDEN / "calls").glob("*.json")) == sorted(names), f"write them with: {HOW}"
