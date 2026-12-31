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
        "okta_directory_read": "read", "okta_logs_read": "read", "okta_access_write": "mutate",
        "okta_group_member_add": "mutate", "okta_app_assign": "mutate", "okta_custom_change": "mutate"}
    # Each says what it opens to bab's own tools and nothing a minter reads; none is a room default.
    assert not any(a.room_default for a in cat.for_vendor("okta"))
    # The custom change alone lists no rule: its rules are a request's own.
    assert all(set(a.extra) - {"shape"} == (set() if a.name == "okta_custom_change" else {"rest"})
               for a in cat.for_vendor("okta")) and cat.vendor("okta").api is not None


def test_an_mcp_server_and_amplitude_are_services_whose_levels_are_granted_per_connection():
    """Any MCP server shares the same names, whatever the server: its read tools, every tool
    (kept for the grants that name it), and the tools a request names. The model is written
    once, so a server a room connects later needs no new relation."""
    cat = load("catalogues/room.yaml")
    assert (cat.vendor("mcp").kind, cat.vendor("mcp").label) == ("service", "MCP server")
    assert (cat.vendor("amplitude").kind, cat.vendor("amplitude").label) == ("service", "Amplitude")
    assert {a.name: (a.tier, a.group, a.label) for a in cat.for_vendor("mcp")} == {
        "mcp_tools_read": ("read", "Tools", "Use its read tools"),
        "mcp_tools_write": ("mutate", "Tools", "Use every tool"),
        "mcp_tools_call": ("mutate", "Tools", "Call named tools")}
    assert {a.name: (a.tier, a.group, a.label) for a in cat.for_vendor("amplitude")} == {
        "amplitude_read": ("read", "Analytics", "Read and query analytics")}
    assert not any(a.room_default or set(a.extra) - {"shape"} for v in ("mcp", "amplitude") for a in cat.for_vendor(v))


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
    # Datadog's twelve reads stay offered one by one beside the level, and nothing above the
    # read tier is hidden for any vendor: whether a whole write permission is offered is the
    # connection's to say (`Catalogue.write_of`), not the catalogue's.
    assert not any(hidden[v] for v in cat.vendor_names() if v not in ("aws", "gcp", "azure", "atlassian"))
    assert not any(a.hidden for a in cat.actions if a.tier != "read")
    assert len(cat.action("datadog_all_read").covers) == 12 and len(cat.action("azure_all_read").covers) == 16


def test_a_vendor_says_how_write_is_asked_for_and_one_with_no_change_is_always_by_choice():
    cat = load("catalogues/room.yaml")
    # The room's catalogue: through an assistant on the three clouds, by choice everywhere else.
    assert {v: cat.vendor(v).write for v in cat.vendor_names()} == {
        v: "assistant" if v in ("aws", "gcp", "azure") else "choice" for v in cat.vendor_names()}
    # A connection may say otherwise, its own word before its parent's; anything else is the vendor's default.
    assert [cat.write_of("aws"), cat.write_of("aws", "choice"), cat.write_of("aws", None, "choice"),
            cat.write_of("aws", "assistant", "choice"), cat.write_of("aws", "sometimes")] == [
        "assistant", "choice", "choice", "assistant", "assistant"]
    assert [cat.write_of("okta"), cat.write_of("okta", "assistant"), cat.write_of("okta", None, "assistant")] == [
        "choice", "assistant", "assistant"]
    # What an assistant connection does not offer is the vendor's whole write permissions, and never a shape.
    assert cat.not_offered("okta", "assistant") == ("okta_access_write",) and cat.not_offered("okta", "choice") == ()
    assert cat.not_offered("aws", "assistant") == ("aws_ecs_update_service", "aws_ec2_stop_instances")
    assert [a.name for v in ("gcp", "azure") for a in cat.whole_writes(v)] == []
    # A vendor with no change to ask for is by choice whatever its entry or a connection says.
    raw = {"resources": ["room", "integration"], "vendors": {"acme": {"write": "assistant"}, "plain": {}},
           "actions": [{"name": "acme_write", "tier": "mutate", "vendor": "acme"}]}
    bare = Catalogue.from_dict(raw)
    assert (bare.vendor("acme").write, bare.write_of("acme"), bare.write_of("acme", "assistant")) == ("assistant", "choice", "choice")
    assert (bare.vendor("plain").write, bare.vendor("unsaid").write, cat.write_of("datadog", "assistant")) == ("choice",) * 3
    assert bare.not_offered("acme", bare.write_of("acme", "assistant")) == ()
    with pytest.raises(CatalogueError, match="vendor 'acme': write must be one of \\('choice', 'assistant'\\), got 'ask'"):
        Catalogue.from_dict({**raw, "vendors": {"acme": {"write": "ask"}}})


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


def test_azure_is_a_cloud_whose_reads_say_what_they_open_and_a_change_is_only_ever_a_shape():
    """Azure has the shape Google Cloud has: one read for each service, each saying the role
    an admin assigns and what it opens to bab's own tools, with the areas and Full read
    access over them. Nothing above the read tier is granted whole: the two that are there
    are write shapes, asked for one scope at a time."""
    cat = load("catalogues/room.yaml")
    azure = cat.vendor("azure")
    assert (azure.kind, azure.label, azure.account, azure.api) == ("cloud", "Azure", "subscription", None)
    acts = cat.for_vendor("azure")
    assert [a.name for a in acts if a.tier != "read"] == ["azure_dns_records_change", "azure_custom_change"]
    assert all(a.shape is not None for a in acts if a.tier != "read") and not any(a.room_default for a in acts)
    reads = [a for a in acts if not a.level and a.tier == "read"]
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


# ---- write shapes -------------------------------------------------------------------

def _shaped(shape=None, dimension=None, list_=None, bind=None, rules=None, **action):
    """A small catalogue with one read and one write shape over it, one thing changed."""
    write = rules if rules is not None else [
        {"method": "PUT", "path": "boards/*/cards/{text}", "segment": "^[a-z0-9]+$", "about": "Change a card.",
         "body": "none"}]
    listing = {"through": "acme_boards_read", "service": "acme", "path": "boards", "items": "boards", "value": "id",
               "label": "name", "one": {"path": "boards/*"}, **(list_ or {})}
    board = {"name": "board", "about": "The boards the agent may change.", "required": True, "max": 2,
             "values": "listed", "list": listing, "absent": "every board", "example": "b1"}
    card = {"name": "card", "about": "The cards it may change.", "max": 3, "values": "pattern",
            "pattern": {"regex": r"^[a-z0-9*-]+$"}, "under": "board", "absent": "any card", "example": "c-1"}
    if dimension:
        target = board if dimension.pop("of", "board") == "board" else card
        for key, value in dimension.items():
            target.pop(key, None) if value is None else target.__setitem__(key, value)
    said = {"say": "Change {card} on {board}", "not": ["Any other board."], "dimensions": [board, card],
            "bind": {"rest": {"path": ["board"], "text": "card", **(bind or {})}}}
    for key, value in (shape or {}).items():
        said.pop(key, None) if value is None else said.__setitem__(key, value)
    return {"resources": ["room", "integration"], "actions": [
        {"name": "acme_boards_read", "tier": "read", "vendor": "acme",
         "extra": {"rest": [{"service": "acme", "base": "https://api.acme.example/v1", "allow": ["boards", "boards/*"]}]}},
        {"name": "acme_card_write", "tier": "mutate", "vendor": "acme", "label": "Change cards",
         "extra": {"rest": [{"service": "acme", "base": "https://api.acme.example/v1", "write": write}], "shape": said},
         **action}]}


def test_a_write_shape_is_read_with_the_permission_it_is_on():
    cat = Catalogue.from_dict(_shaped())
    shape = cat.action("acme_card_write").shape
    assert cat.action("acme_boards_read").shape is None and [a.name for a in cat.shapes_for("acme")] == ["acme_card_write"]
    assert (shape.say, shape.nots, shape.family) == ("Change {card} on {board}", ("Any other board.",), "rest")
    assert shape.bind == {"path": ["board"], "text": "card", "unbounded": [], "body": {}, "table": ""}
    board, card = shape.dimensions
    assert (board.name, board.required, board.max, board.values, board.wildcard, board.absent, board.example) == (
        "board", True, 2, "listed", "", "every board", "b1")
    assert board.listing == {"through": "acme_boards_read", "service": "acme", "path": "boards", "query": {},
                             "search": {}, "items": "boards", "value": "id", "label": "name", "keep": {},
                             "one": {"path": "boards/*", "query": {}, "keep": {}}}
    assert (card.required, card.values, card.pattern.regex, card.under, card.absent) == (
        False, "pattern", r"^[a-z0-9*-]+$", "board", "any card")
    assert card.described() == {"name": "card", "about": "The cards it may change.", "required": False,
                                "values": "pattern", "max": 3, "wildcard": "refused",
                                "pattern": {"regex": r"^[a-z0-9*-]+$"}, "under": "board", "when_absent": "any card",
                                "example": "c-1"}


def test_the_rooms_first_shape_is_cells_of_named_spreadsheets():
    cat = load("catalogues/room.yaml")
    assert [a.name for a in cat.actions if a.shape and a.shape.family == "carried"] == [
        "atlassian_jira_project_write", "github_pulls_review_in", "github_pulls_open_in", "mcp_tools_call"]
    # Datadog, Amplitude and Wiz have no change that is asked for this way.
    assert not any(cat.shapes_for(v) for v in ("datadog", "amplitude", "wiz"))
    assert [a.name for a in cat.actions if a.shape and a.shape.family == "rest"] == [
        "gcp_dns_records_change", "gcp_custom_change", "azure_dns_records_change", "azure_custom_change",
        "okta_group_member_add", "okta_app_assign", "okta_custom_change", "fastly_key_purge", "fastly_custom_change",
        "gworkspace_sheet_write", "gworkspace_doc_write", "gworkspace_file_create", "gworkspace_custom_change"]
    # A custom change is one a vendor: the one shape of its vendor that has no rule of its own.
    assert [a.name for a in cat.actions if a.shape and a.shape.bind.get("custom")] == [
        "aws_custom_change", "gcp_custom_change", "azure_custom_change", "okta_custom_change", "fastly_custom_change",
        "gworkspace_custom_change"]
    assert [a.name for a in cat.shapes_for("gworkspace")] == ["gworkspace_sheet_write", "gworkspace_doc_write",
                                                             "gworkspace_file_create", "gworkspace_custom_change"]
    act = cat.action("gworkspace_sheet_write")
    assert (act.tier, act.hidden, act.extra["scopes"]) == ("mutate", False, ["spreadsheets"])
    # It changes what the level before it changed in a sheet, and reads nothing.
    assert act.extra["rest"] == [cat.action("gworkspace_files_write").extra["rest"][5]]
    shape = act.shape
    assert shape.say == "Change cells of {range} in {spreadsheet}" and len(shape.nots) == 4
    assert [(d.name, d.required, d.max, d.values, d.absent) for d in shape.dimensions] == [
        ("spreadsheet", True, 3, "listed", "every spreadsheet the agent can edit"),
        ("range", False, 5, "pattern", "any sheet")]
    sheet, cells = shape.dimensions
    assert (sheet.listing["through"], sheet.listing["path"], sheet.listing["one"]["path"]) == (
        "gworkspace_files_read", "files", "files/*")
    assert sheet.listing["keep"] == {"capabilities.canEdit": "true"} and sheet.listing["one"]["keep"] == {
        "mimeType": "application/vnd.google-apps.spreadsheet", "capabilities.canEdit": "true"}
    assert (cells.pattern.form, cells.under, cells.example) == ("a1", "spreadsheet", "Sheet1!A1:D50")
    assert shape.bind == {"path": ["spreadsheet"], "text": "range", "body": {}, "table": "values",
                          "unbounded": ["POST spreadsheets/*/values/{text}:append"]}


@pytest.mark.parametrize("changed,msg", [
    ({"tier": "read"}, "shape is for a permission of the mutate tier, not read"),
    ({"tier": "destroy"}, "shape is for a permission of the mutate tier, not destroy"),
    ({"global": True}, "shape is for a permission that is not a level and not granted to every agent at once"),
    ({"shape": {"say": None}}, "shape say must be one plain line of at most 200 characters"),
    ({"shape": {"say": "Change {card}\non {board}"}}, "shape say must be one plain line"),
    ({"shape": {"say": "Change {card} on {board} in {room}"}}, "shape say names {room}, which is not a dimension"),
    ({"shape": {"say": "Change {card} on {board} {"}}, "shape say holds a brace that is not a {dimension}"),
    ({"shape": {"say": "Change {card}"}}, "shape say must name {board}: every dimension is in the line a reviewer reads"),
    ({"shape": {"not": []}}, "shape not must list, each in one line, what the change does not open"),
    ({"shape": {"not": None}}, "shape not must list"),
    ({"shape": {"why": "x"}}, "shape has a key nothing reads: why (it takes say, not, dimensions, bind)"),
    ({"shape": {"dimensions": []}}, "shape dimensions must list at least one thing the change is narrowed by"),
    ({"shape": {"bind": {"telepathy": {}}}}, "shape bind must say how a scope holds the permission's rules, under one of: rest"),
    ({"shape": {"bind": None}}, "shape bind must say how a scope holds"),
    ({"dimension": {"name": "Board"}}, "shape dimensions must each be a mapping with a short lower-case name"),
    ({"dimension": {"about": None}}, "shape dimension board about must say what it is, in one line"),
    ({"dimension": {"required": "yes"}}, "shape dimension board required must be true or false"),
    ({"dimension": {"max": 0}}, "shape dimension board max must be a whole number from 1 to 20"),
    ({"dimension": {"max": None}}, "shape dimension board max must be a whole number from 1 to 20"),
    ({"dimension": {"values": "any"}}, "shape dimension board values must be one of listed, enum, pattern"),
    ({"dimension": {"list": None}}, "shape dimension board says values: listed, so it must say list and neither of the other two"),
    ({"dimension": {"enum": ["a"]}}, "shape dimension board says values: listed, so it must say list and neither"),
    ({"dimension": {"of": "card", "pattern": None}}, "shape dimension card says values: pattern, so it must say pattern"),
    ({"dimension": {"of": "card", "pattern": {"regex": "("}}}, "shape dimension card pattern regex is not a pattern that can be read"),
    ({"dimension": {"of": "card", "pattern": {"form": "cidr"}}}, "shape dimension card pattern form must be one of a1"),
    ({"dimension": {"of": "card", "pattern": "^x$"}}, "shape dimension card pattern must be {regex: ...} or {form: ...}"),
    ({"dimension": {"of": "card", "values": "enum", "pattern": None, "enum": ["a", "a"]}},
     "shape dimension card enum must list the values it may be, each once, as text"),
    ({"dimension": {"of": "card", "values": "enum", "pattern": None, "enum": ["a", "b"]}},
     "shape dimension card example is not one of its own enum"),
    ({"dimension": {"of": "card", "example": "C 1"}}, "shape dimension card example is not a value its own pattern takes"),
    ({"dimension": {"example": None}}, "shape dimension board example must be one value it takes"),
    ({"dimension": {"wildcard": "flagged"}},
     "shape dimension board takes real values, never a wildcard: wildcard is for a pattern with a regex"),
    ({"dimension": {"of": "card", "wildcard": "yes"}}, "shape dimension card wildcard must be flagged"),
    ({"dimension": {"of": "card", "under": "room"}}, "shape dimension card is under 'room', which is not another dimension"),
    ({"dimension": {"of": "card", "inside": "middle"}}, "shape dimension card inside must be one of prefix, suffix"),
    ({"dimension": {"of": "card", "absent": None}},
     "shape dimension card absent must say, in one line, what stands in say when the dimension is left out"),
    ({"dimension": {"absent": None}}, "shape dimension board absent must say, in one line"),
    ({"dimension": {"required": False}}, "shape dimensions must hold at least one that is required"),
    ({"dimension": {"colour": "red"}}, "shape dimension board has a key nothing reads: colour"),
    # How real values are read.
    ({"list_": {"through": "acme_card_write"}},
     "shape dimension board list is read through 'acme_card_write', which is not a read permission of acme"),
    ({"list_": {"through": "nope"}}, "shape dimension board list is read through 'nope', which is not a read permission"),
    ({"list_": {"path": "cards"}},
     "shape dimension board list reads 'cards' on acme, which acme_boards_read does not open"),
    ({"list_": {"one": {"path": "boards/*/cards/*"}}}, "shape dimension board list one must be {path, query, keep}"),
    ({"list_": {"one": None}}, "shape dimension board list one must be {path, query, keep}"),
    ({"list_": {"value": None}}, "shape dimension board list must say value, and may say items and label"),
    ({"list_": {"search": {"q": "name"}}}, "shape dimension board list search must hold {search} in each value"),
    ({"list_": {"query": {"q": ["a"]}}}, "shape dimension board list query must be a mapping of query parameters"),
    ({"list_": {"keep": {"a b": 1}}}, "shape dimension board list keep must be a mapping of a dotted key"),
    ({"list_": {"page": 2}}, "shape dimension board list takes through, service, path"),
    ({"list_": {"path": "users/tokens"}}, "shape dimension board list reads 'users/tokens', which is never opened (tokens)"),
    # How a scope holds the rules.
    ({"bind": {"path": []}}, "has 1 * in its path and bind.rest.path names 0: every * is pinned by a dimension"),
    ({"dimension": {"of": "card", "pattern": {"form": "a1"}, "example": "S!A1"}, "bind": {"path": ["card"]}},
     "shape bind.rest.path names card, whose values are a a1 form"),
    ({"bind": {"path": ["board", "card"]}}, "shape bind.rest.path names 2 dimensions and no rule has that many * in its path"),
    ({"bind": {"path": ["room"]}}, "shape bind.rest.path names a dimension for each * of a rule's path, in order"),
    ({"bind": {"text": "board"}}, "shape bind.rest.text names the pattern dimension a rule's {text} must lie within"),
    ({"bind": {"text": None}}, "shape dimension card narrows nothing: bind.rest says what each dimension holds"),
    ({"bind": {"unbounded": ["PUT boards/*"]}}, "shape bind.rest.unbounded lists rules of this permission, each as METHOD path"),
    ({"bind": {"body": {"profile.email": "board"}}}, "shape bind.rest.body.profile.email is never written"),
    ({"bind": {"body": {"password": "board"}}}, "shape bind.rest.body.password is never written"),
    ({"bind": {"body": {"owner": "room"}}}, "shape bind.rest.body names a dimension for a dotted key of a rule's body"),
    ({"bind": {"tools": ["x"]}}, "shape bind.rest takes path, text, unbounded, body, table and nothing else"),
    ({"bind": {"table": "rows"}}, "shape bind.rest.table names the key of a rule's body that holds the rows written at {text}"),
    ({"rules": []}, "shape is on a permission with no write rule"),
    ({"rules": [{"method": "PUT", "path": "boards/*", "segment": "^x$", "about": "x", "body": "none"}]},
     "shape rule 'PUT boards/*' has no {text} for card to hold"),
    ({"rules": [{"method": "PUT", "path": "boards/*/keys/{text}", "segment": "^x$", "about": "x", "body": "none"}]},
     "shape sits on 'boards/*/keys/{text}', which is never opened (keys): no shape may be there"),
    ({"rules": [{"method": "POST", "path": "users/*/lifecycle/{text}:reset", "segment": "^x$", "about": "x", "body": "none"}]},
     "which is never opened (lifecycle): no shape may be there"),
])
def test_a_shape_the_catalogue_cannot_carry_is_refused_in_one_line(changed, msg):
    with pytest.raises(CatalogueError) as refused:
        Catalogue.from_dict(_shaped(**changed))
    said = str(refused.value)
    assert said.startswith("action 'acme_card_write': shape ") and msg in said and "\n" not in said


def test_a_shape_may_not_read_and_its_a1_form_takes_no_wildcard():
    raw = _shaped()
    raw["actions"][1]["extra"]["rest"].append({"service": "acme", "base": "https://api.acme.example/v1", "allow": ["boards"]})
    with pytest.raises(CatalogueError, match="shape is on a permission that also reads: a shape's extra.rest holds write "
                                             "rules and nothing else"):
        Catalogue.from_dict(raw)
    with pytest.raises(CatalogueError, match="never a wildcard"):
        Catalogue.from_dict(_shaped(dimension={"of": "card", "pattern": {"form": "a1"}, "example": "S!A1", "wildcard": "flagged"}))
    # A body value held to a dimension, and a rule that lands past its text: both are carried.
    cat = Catalogue.from_dict(_shaped(bind={"body": {"list.name": "board"}, "unbounded": ["PUT boards/*/cards/{text}"]}))
    assert cat.action("acme_card_write").shape.bind == {
        "path": ["board"], "text": "card", "unbounded": ["PUT boards/*/cards/{text}"], "body": {"list.name": "board"},
        "table": ""}


def test_an_approved_write_stands_and_a_delete_stands_a_year():
    """The room's own terms: read and write stand until someone takes them back, and a
    permission that deletes is asked for again after a year. A lease is an hour at most
    either way, so what an agent holds at any moment is short whatever the grant."""
    cat = load("catalogues/room.yaml")
    assert {t.name: t.validity_days for t in cat.tiers} == {"read": None, "mutate": None, "destroy": 365}
    assert all(t.lease_seconds <= 3600 for t in cat.tiers)
