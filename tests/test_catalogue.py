import pytest

from bab.catalogue import Catalogue, CatalogueError, load


def test_loads_example_profile():
    cat = load("catalogues/example.yaml")
    assert cat.resources == ("project", "cluster", "namespace")
    assert cat.action("pod_delete").tier == "mutate"
    assert cat.action("log_read").global_ is True
    assert cat.action("log_read").label == ""  # no label: a console shows the name
    assert cat.action("nope") is None


def test_an_action_may_carry_a_label():
    cat = Catalogue.from_dict({"resources": ["room"], "actions": [
        {"name": "github_pulls_review", "tier": "mutate", "vendor": "github", "label": "Review pull requests"},
        {"name": "github_repos_read", "tier": "read", "vendor": "github", "label": None}]})
    assert cat.action("github_pulls_review").label == "Review pull requests"
    assert cat.action("github_repos_read").label == ""


def test_a_read_action_may_be_a_room_default():
    """`room_default: true` marks the levels a room may allow itself; in the room's catalogue
    that is GitHub's Read and nothing else."""
    cat = Catalogue.from_dict({"resources": ["room"], "actions": [
        {"name": "github_repos_read", "tier": "read", "vendor": "github", "room_default": True},
        {"name": "github_pulls_write", "tier": "mutate", "vendor": "github"}]})
    assert cat.action("github_repos_read").room_default is True
    assert cat.action("github_pulls_write").room_default is False
    assert [a.name for a in load("catalogues/room.yaml").actions if a.room_default] == ["github_repos_read"]


def test_okta_is_a_service_with_two_standing_reads_and_a_thirty_day_write():
    cat = load("catalogues/room.yaml")
    assert cat.vendor("okta").kind == "service" and cat.vendor("okta").label == "Okta"
    assert {a.name: a.tier for a in cat.for_vendor("okta")} == {
        "okta_directory_read": "read", "okta_logs_read": "read", "okta_access_write": "mutate"}
    # Each says what it opens to bab's own tools and nothing a minter reads; none is a room default.
    assert not any(a.room_default for a in cat.for_vendor("okta"))
    assert all(set(a.extra) == {"rest"} for a in cat.for_vendor("okta")) and cat.vendor("okta").api is not None


def test_an_mcp_server_and_amplitude_are_services_whose_levels_are_granted_per_connection():
    """Any MCP server shares two names, read tools and every tool, whatever the server: the
    model is written once, so a server a room connects later needs no new relation."""
    cat = load("catalogues/room.yaml")
    assert (cat.vendor("mcp").kind, cat.vendor("mcp").label) == ("service", "MCP server")
    assert (cat.vendor("amplitude").kind, cat.vendor("amplitude").label) == ("service", "Amplitude")
    assert {a.name: (a.tier, a.group, a.label) for a in cat.for_vendor("mcp")} == {
        "mcp_tools_read": ("read", "Tools", "Use its read tools"),
        "mcp_tools_write": ("mutate", "Tools", "Use every tool")}
    assert {a.name: (a.tier, a.group, a.label) for a in cat.for_vendor("amplitude")} == {
        "amplitude_read": ("read", "Analytics", "Read and query analytics")}
    assert not any(a.room_default or a.extra for v in ("mcp", "amplitude") for a in cat.for_vendor(v))


def test_wiz_is_a_service_with_full_read_access_over_seven_reads_and_no_write():
    """Wiz's hosted MCP server is carried: each read is a part of what it offers, the
    connection's tool rules say which tools a read opens, and nothing a minter or one of
    bab's own tools reads rides on a row."""
    cat = load("catalogues/room.yaml")
    assert (cat.vendor("wiz").kind, cat.vendor("wiz").label, cat.vendor("wiz").api) == ("service", "Wiz", None)
    assert {a.name: (a.tier, a.label) for a in cat.for_vendor("wiz")} == {
        "wiz_all_read": ("read", "Full read access"),
        "wiz_issues_read": ("read", "Issues and threats"),
        "wiz_vulnerabilities_read": ("read", "Vulnerabilities"),
        "wiz_configuration_read": ("read", "Cloud configuration and compliance"),
        "wiz_inventory_read": ("read", "Inventory and the security graph"),
        "wiz_code_read": ("read", "Code and pipelines"),
        "wiz_runtime_read": ("read", "Kubernetes and runtime events"),
        "wiz_cost_read": ("read", "Cost")}
    assert not any(a.room_default or a.extra or a.hidden for a in cat.for_vendor("wiz"))


@pytest.mark.parametrize("raw,msg", [
    ({"resources": []}, "at least one level"),
    ({"resources": ["project"], "actions": [{"name": "Pod-Delete", "tier": "mutate"}]}, "bad action name"),
    ({"resources": ["project"], "actions": [{"name": "approver", "tier": "read"}]}, "bad action name"),
    ({"resources": ["project"], "actions": [{"name": "x_gated", "tier": "read"}]}, "collides"),
    ({"resources": ["project"], "actions": [{"name": "x", "tier": "yolo"}]}, "tier must be"),
    ({"resources": ["project"], "actions": [{"name": "x", "tier": "read"}] * 2}, "duplicate action"),
    ({"resources": ["project", "project"]}, "duplicate resource"),
    ({"resources": ["project"], "actions": [{"name": "x", "tier": "mutate", "room_default": True}]}, "room_default is for the read tier"),
    ({"resources": ["project"], "actions": [{"name": "x", "tier": "read", "room_default": "yes"}]}, "room_default must be true or false"),
])
def test_rejects_bad_catalogues(raw, msg):
    with pytest.raises(CatalogueError, match=msg):
        Catalogue.from_dict(raw)


def test_vendors_have_a_kind_and_a_default():
    from bab.catalogue import Catalogue, CatalogueError

    cat = Catalogue.from_dict({"resources": ["room"], "vendors": {"aws": {"kind": "cloud", "label": "AWS", "account": "account"}},
                               "actions": [{"name": "aws_s3_read", "tier": "read", "vendor": "aws"},
                                           {"name": "pagerduty_incidents_read", "tier": "read", "vendor": "pagerduty"}]})
    assert cat.vendor("aws").kind == "cloud" and cat.vendor("aws").account == "account"
    assert cat.vendor("pagerduty").kind == "service" and cat.vendor("pagerduty").label == "pagerduty"
    assert cat.vendor_names() == ("aws", "pagerduty")
    import pytest

    with pytest.raises(CatalogueError, match="kind"):
        Catalogue.from_dict({"resources": ["room"], "vendors": {"x": {"kind": "planet"}}})


# ---- levels: one permission that stands for several ---------------------------------

def _levels(*extra, level=None):
    """A catalogue of two aws reads, a write and a datadog read, with one more entry or two."""
    return {"resources": ["room"], "actions": [
        {"name": "aws_ec2_read", "tier": "read", "vendor": "aws"},
        {"name": "aws_s3_read", "tier": "read", "vendor": "aws"},
        {"name": "aws_ec2_stop", "tier": "destroy", "vendor": "aws"},
        {"name": "datadog_logs_read", "tier": "read", "vendor": "datadog"},
        *extra]}


def test_a_level_covers_reads_of_its_own_vendor_and_holding_it_is_holding_them():
    cat = Catalogue.from_dict(_levels(
        {"name": "aws_all_read", "tier": "read", "vendor": "aws", "level": "all", "covers": ["aws_ec2_read", "aws_s3_read"]},
        {"name": "aws_area_compute_read", "tier": "read", "vendor": "aws", "level": "area", "covers": ["aws_ec2_read"],
         "hidden": True}))
    every, area, plain = cat.action("aws_all_read"), cat.action("aws_area_compute_read"), cat.action("aws_ec2_read")
    assert (every.level, every.covers, every.hidden) == ("all", ("aws_ec2_read", "aws_s3_read"), False)
    assert (area.level, area.covers, area.hidden) == ("area", ("aws_ec2_read",), True)
    assert (plain.level, plain.covers, plain.hidden) == ("", (), False)
    # A level comes before what it covers; each name is there once; a name the catalogue lacks stays.
    assert cat.expanded(["aws_area_compute_read", "aws_ec2_stop"]) == ("aws_area_compute_read", "aws_ec2_read", "aws_ec2_stop")
    assert cat.expanded(["aws_ec2_read", "aws_all_read", "aws_area_compute_read", "gone"]) == (
        "aws_ec2_read", "aws_all_read", "aws_s3_read", "aws_area_compute_read", "gone")
    assert cat.expanded([]) == () and cat.expanded(["datadog_logs_read"]) == ("datadog_logs_read",)
    # What may be held in a permission's place: the area before the level that covers every read.
    assert cat.levels_covering("aws_ec2_read") == ("aws_area_compute_read", "aws_all_read")
    assert cat.levels_covering("aws_s3_read") == ("aws_all_read",) and cat.levels_covering("aws_ec2_stop") == ()


@pytest.mark.parametrize("entries,msg", [
    ([{"name": "aws_all_read", "tier": "read", "vendor": "aws", "level": "all", "covers": ["aws_rds_read"]}],
     "covers 'aws_rds_read', which is not in the catalogue"),
    ([{"name": "aws_all_read", "tier": "read", "vendor": "aws", "level": "all", "covers": ["datadog_logs_read"]}],
     "covers 'datadog_logs_read', which belongs to datadog, not aws"),
    ([{"name": "aws_all_read", "tier": "read", "vendor": "aws", "level": "all", "covers": ["aws_ec2_stop"]}],
     "covers 'aws_ec2_stop', which is destroy; a level covers reads"),
    ([{"name": "aws_area_compute_read", "tier": "read", "vendor": "aws", "level": "area", "covers": ["aws_ec2_read"]},
      {"name": "aws_all_read", "tier": "read", "vendor": "aws", "level": "all", "covers": ["aws_area_compute_read"]}],
     "covers 'aws_area_compute_read', which is itself a level"),
    ([{"name": "aws_all", "tier": "mutate", "vendor": "aws", "level": "all", "covers": ["aws_ec2_read"]}],
     "a level is for the read tier, not mutate"),
    ([{"name": "aws_all_read", "tier": "read", "vendor": "aws", "level": "all"}], "a level must say what it covers"),
    ([{"name": "aws_all_read", "tier": "read", "vendor": "aws", "level": "all", "covers": []}], "a level must say what it covers"),
    ([{"name": "aws_all_read", "tier": "read", "vendor": "aws", "covers": ["aws_ec2_read"]}], "covers is for a level"),
    ([{"name": "aws_all_read", "tier": "read", "vendor": "aws", "level": "all", "covers": ["aws_ec2_read"]},
      {"name": "aws_every_read", "tier": "read", "vendor": "aws", "level": "all", "covers": ["aws_s3_read"]}],
     "aws already has an all level, 'aws_all_read'"),
    ([{"name": "aws_all_read", "tier": "read", "vendor": "aws", "level": "some", "covers": ["aws_ec2_read"]}],
     "level must be one of"),
    ([{"name": "aws_all_read", "tier": "read", "vendor": "aws", "level": "all", "covers": "aws_ec2_read"}],
     "covers must be a list of permission names"),
    ([{"name": "aws_rds_read", "tier": "read", "vendor": "aws", "hidden": "yes"}], "hidden must be true or false"),
])
def test_a_level_that_cannot_be_held_is_refused_in_one_line(entries, msg):
    with pytest.raises(CatalogueError, match=msg) as refused:
        Catalogue.from_dict(_levels(*entries))
    assert "\n" not in str(refused.value)


AREAS = ("compute", "networking", "data", "security", "observability", "cost", "account")


def test_the_rooms_levels_are_full_read_access_and_the_areas_of_each_vendor():
    cat = load("catalogues/room.yaml")
    levels = {v: {a.name: a for a in cat.for_vendor(v) if a.level} for v in cat.vendor_names()}
    assert {v: sorted(found) for v, found in levels.items() if found} == {
        "aws": sorted(["aws_all_read", *(f"aws_area_{a}_read" for a in AREAS)]),
        "gcp": sorted(["gcp_all_read", *(f"gcp_area_{a}_read" for a in AREAS)]),
        "azure": sorted(["azure_all_read", *(f"azure_area_{a}_read" for a in AREAS)]),
        "datadog": ["datadog_all_read"],
        "fastly": ["fastly_all_read"],
        "wiz": ["wiz_all_read"],
        "atlassian": ["atlassian_all_read", "atlassian_area_confluence_read", "atlassian_area_jira_read"]}
    for vendor, found in levels.items():
        if not found:
            continue
        # The levels are a vendor's first group, so a console lists them first.
        assert [a.name for a in cat.for_vendor(vendor)][:len(found)] == list(found)
        assert {a.group for a in found.values()} == {"Access level"} and not any(a.hidden or a.extra for a in found.values())
        every = found[f"{vendor}_all_read"]
        assert (every.level, every.label) == ("all", "Full read access")
        # Full read access is every read the vendor has. Vertex AI is use of models, not a read of
        # configuration, and stays a permission of its own.
        reads = [a.name for a in cat.for_vendor(vendor) if a.tier == "read" and not a.level and a.name != "gcp_vertex_ai_user"]
        assert sorted(every.covers) == sorted(reads), vendor
        areas = [a for a in found.values() if a.level == "area"]
        if areas:
            # Every read is in one area and one only, but the one bundle that spans several.
            once = sorted(name for a in areas for name in a.covers)
            assert once == sorted(n for n in reads if n != "aws_inventory_read"), vendor
    labels = {a.name: a.label for found in levels.values() for a in found.values() if a.level == "area"}
    assert [labels[f"azure_area_{a}_read"] for a in AREAS] == [labels[f"gcp_area_{a}_read"] for a in AREAS]
    assert {labels[f"{v}_area_{a}_read"] for v in ("aws", "gcp", "azure") for a in AREAS} == {
        "Compute", "Networking", "Data platforms", "Security", "Observability", "Cost", "Account"}
    assert (labels["atlassian_area_jira_read"], labels["atlassian_area_confluence_read"]) == ("Jira", "Confluence")
    # The area names are the vendor's own groups, the data platforms and the account put together.
    groups = {name: cat.action(name).group for name in cat.action("aws_area_data_read").covers}
    assert set(groups.values()) == {"Storage", "Database", "Messaging", "Analytics"}
    assert {cat.action(n).group for n in cat.action("aws_area_account_read").covers} == {"Management"}
    # What runs in a cluster is read through Compute and through Full read access.
    assert cat.levels_covering("gcp_gke_workloads_read") == ("gcp_area_compute_read", "gcp_all_read")
    assert cat.levels_covering("gcp_vertex_ai_user") == ()
    # The inventory of every resource is read through Security, as Google Cloud's is, and through Full read access.
    assert cat.levels_covering("azure_resourcegraph_read") == ("azure_area_security_read", "azure_all_read")
    assert cat.levels_covering("gcp_asset_read") == ("gcp_area_security_read", "gcp_all_read")


def test_what_a_level_covers_is_hidden_where_the_level_is_what_a_person_is_offered():
    cat = load("catalogues/room.yaml")
    hidden = {v: sorted(a.name for a in cat.for_vendor(v) if a.hidden) for v in cat.vendor_names()}
    reads = lambda v: sorted(a.name for a in cat.for_vendor(v) if a.tier == "read" and not a.level)
    assert hidden["aws"] == reads("aws") and len(hidden["aws"]) == 43
    assert hidden["gcp"] == [n for n in reads("gcp") if n != "gcp_vertex_ai_user"] and len(hidden["gcp"]) == 25
    assert hidden["atlassian"] == reads("atlassian") and len(hidden["atlassian"]) == 9
    assert hidden["azure"] == reads("azure") and len(hidden["azure"]) == 16
    # Datadog's twelve reads stay offered one by one beside the level.
    assert not any(hidden[v] for v in cat.vendor_names() if v not in ("aws", "gcp", "azure", "atlassian"))
    assert len(cat.action("datadog_all_read").covers) == 12 and len(cat.action("azure_all_read").covers) == 16


def test_a_levels_description_names_every_service_it_covers():
    """The text a person reads is checked against the data: each permission a level covers
    is named in the level's description by its own label, or by its group where it has no
    label. Full read access on a cloud says every service and names none."""
    cat = load("catalogues/room.yaml")
    for level in (a for a in cat.actions if a.level):
        text = level.description
        assert text and text[0].isupper() and text.endswith(".") and "\N{EM DASH}" not in text and "  " not in text, level.name
        if level.level == "all" and cat.vendor(level.vendor).kind == "cloud":
            continue
        for name in level.covers:
            covered = cat.action(name)
            if covered.group == "Bundles":
                continue  # a pack kept for old grants, not a service
            family = covered.label or covered.group
            assert family.lower() in text.lower(), (level.name, name, family)
    # A read a cloud's level covers has a label, so no area's text can leave one out unnoticed.
    assert all(cat.action(n).label for v in ("aws", "gcp", "azure") for a in cat.for_vendor(v) if a.level
               for n in a.covers if cat.action(n).group != "Bundles")
    assert cat.action("aws_all_read").description == (
        "Read-only access to the configuration and metadata of every service in the account. Stored data is "
        "excluded: object contents, database records, secret values and message payloads.")
    assert cat.action("aws_area_compute_read").description == (
        "EC2, Auto Scaling, Elastic Load Balancing, ECS, EKS, Lambda and ECR: configuration and status.")


def test_azure_is_a_cloud_whose_reads_say_what_they_open_and_none_changes_anything():
    """Azure has the shape Google Cloud has: one read for each service, each saying the role
    an admin assigns and what it opens to bab's own tools, with the areas and Full read
    access over them. There is no write: no Azure permission is above the read tier."""
    cat = load("catalogues/room.yaml")
    azure = cat.vendor("azure")
    assert (azure.kind, azure.label, azure.account, azure.api) == ("cloud", "Azure", "subscription", None)
    acts = cat.for_vendor("azure")
    assert {a.tier for a in acts} == {"read"} and not any(a.room_default for a in acts)
    reads = [a for a in acts if not a.level]
    assert [a.name for a in reads] == [f"azure_{n}_read" for n in (
        "compute", "aks", "network", "dns", "storage", "sql", "cosmos", "keyvault", "authorization", "policy",
        "resourcegraph", "monitor", "activity", "cost", "resources", "subscription")]
    # Every read is the one role, assigned once: nothing is assigned for a lease.
    assert all(a.extra["roles"] == ["Reader"] and a.extra["rest"] and a.label and a.hidden for a in reads)
    assert all(set(a.extra) <= {"roles", "rest", "graph"} for a in reads)
    assert {a.name: a.extra["graph"] for a in reads if "graph" in a.extra} == {
        "azure_policy_read": ["policyresources"], "azure_resourcegraph_read": ["resources"],
        "azure_subscription_read": ["resourcecontainers"]}
    # Every entry is on Azure Resource Manager, under the subscription of the call, with its own api-version.
    entries = [entry for a in reads for entry in a.extra["rest"]]
    assert {entry["base"] for entry in entries} == {"https://management.azure.com/subscriptions/{subscription}"}
    assert all(entry["query"]["api-version"] for entry in entries)
    assert cat.action("azure_all_read").description == (
        "Read-only access to the configuration and metadata of the subscription's resources: compute, networking, "
        "data platforms, security, observability, cost and account. Metrics and the activity log are included. Stored "
        "data is excluded: secret values, keys, connection strings, environment values, blob contents, database "
        "records and log tables.")
