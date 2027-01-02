# Changelog

All notable changes to bab are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Changed

- **A reviewer may not approve their own access request, unless the room opts out** (#125). `bab serve` now starts with the rule from 0.4.33 (#121) on. A room with a single reviewer sets `BAB_REVIEWER_NOT_REQUESTER=0` (also `false`, `no` or `off`); any other value keeps it on. `Settings` built in code keeps its default of off.
- **A request for a level that no reviewer decides lapses after a week** (#125). `BAB_REQUEST_TTL_HOURS` sets the hours (default 168; 0 keeps requests waiting for ever; anything that is not a whole number stops the start). A request that waited longer is marked `expired` by the room with a sentence in `reason` and one `request.expired` event the next time requests are listed or decided, and `POST /requests/decide` skips it, a denial of it too, with `EXPIRED_REQUEST`. Whoever still wants it files it again. A pick of repositories is not timed.

## [0.4.57] - 2026-12-31

### Changed

- **An approved write permission stands until someone takes it back.** In the room's catalogue a write permission ended 30 days after it was approved, and one that deletes after 7, so an agent lost working access on a date nobody was watching, and its owner had to ask again for what a reviewer had already approved. A change asked for through an assistant has had no end date by default since 0.4.54; the whole write permissions on an agent's Access tab now follow the same rule. A write stands like read, and a permission that deletes stands a year. What an agent holds at any moment is still a lease of an hour at most. A grant made before this keeps the end date it was given: nothing already approved is lengthened by the upgrade, so one that should stand is asked for once more.

- **The image builds on the shared tenish base, with Python 3.14.** `ghcr.io/tenishai/tenish-base`
  carries Python, curl and the current Debian patches, so a host that runs several tenish
  images downloads that part once. OS fixes now arrive by bumping the base's digest in the
  `Dockerfile`, which Dependabot proposes every month. A release no longer upgrades OS packages itself; its scan still fails on a
  high or critical one that has a fix. CI runs the tests on 3.14 as well as 3.12.

### Fixed

- **The guidance for the AWS policy for changes names only patterns AWS accepts.** The
  design note told whoever attaches the policy to deny "the same verbs" for `sso`,
  `sso-admin`, `sso-directory` and `identitystore`. `sso-admin` is not an IAM prefix (those
  actions are under `sso`), and several of the verbs match no action there, which AWS's
  policy validator refuses. The note now lists each service's own patterns, names the
  actions that hand access to another principal, says the role's read is AWS's
  `ReadOnlyAccess`, and points at the cloud-access template the room vendors as the one
  place the standard is kept. No code changed.

## [0.4.56] - 2026-12-23

Write access is asked for by choice or through an assistant, per vendor and per
connection. No setting has to change to upgrade. What to know before it:

- **For people.** On every vendor but AWS, Google Cloud and Azure, the whole write
  permissions are offered again and asked for as any permission is:
  `gworkspace_files_write`, `okta_access_write`, `fastly_purge_write`,
  `github_pulls_review`, `github_pulls_write`, `atlassian_jira_issues_write` and
  `mcp_tools_write`. A change can still be asked for by its scope on each of them. On
  the three clouds write is asked for one change at a time, as in 0.4.55.
- **Two AWS permissions are no longer offered unless a connection says so.**
  `aws_ecs_update_service` and `aws_ec2_stop_instances` were still granted whole on AWS.
  AWS now asks for write through an assistant, so a new request for either is refused
  with a sentence that names the changes to ask for. A grant that names one works to its
  own end. An admin who wants them offered on an account sets that connection's `write`
  to `choice`.
- **For a room.** A room that reads only the catalogue's `hidden` lists the seven
  permissions again on every connection, which is what `choice` means, and is fine. A
  room that offers per connection reads `write` and `not_offered` on each row of
  `GET /integrations`.
- **Ceilings are as they were.** A connection saved for reading and writing before 0.4.54
  still carries its whole write permission, so it is asked for there with nobody saving
  the connection again. A connection saved for reading gains none. A connection that was
  saved again on 0.4.54 or 0.4.55 from a page that no longer offered the whole permission
  does not carry it, and is saved once more to offer it.
- **One ceiling to look at, where 0.4.54 ran.** That release let a shape bring its tier
  into a ceiling, so a Google Workspace connection saved for reading may have gained
  `gworkspace_files_write` there. 0.4.55 fixed the cause and left such a ceiling as it
  was. The permission was hidden then and is offered now.
  `GET /events?kind=integration.ceiling_caught_up` shows a row that gained it, and saving
  the connection again for reading drops it.

### Added

- **How write is asked for is a setting.** `choice`: a vendor's whole write permissions
  (above the read tier, with no shape) are offered and asked for as ordinary permissions,
  ticked, reviewed and granted whole. `assistant`: write is asked for one change at a
  time, by its scope, and the whole write permissions are not offered.
  - **A vendor says its default.** `vendors.<name>.write` in a catalogue, `choice` when
    it does not say. The room's catalogue says `assistant` for `aws`, `gcp` and `azure`
    and `choice` for every other vendor. `GET /catalogue` and `GET /catalogue/{vendor}`
    answer it as `write`.
  - **A connection may say otherwise.** `spec.write` is `"choice"`, `"assistant"`, or
    absent for the vendor's default. It is taken on `PUT /integrations/{id}` and, by
    itself, on `PUT /integrations/{id}/rules` as `write`. On both: given, it replaces
    what the connection said; `null`, the connection goes back to its vendor's default;
    left out, it stays as it is. Any other value is 422 with a sentence. Both answer
    `write` and `write_set`.
  - **A row under another takes what the row above says** when it says nothing itself:
    an account under its organization, an agent's repository set under its connection.
  - **A vendor with no change to ask for is always `choice`**, whatever its entry or a
    connection says, so there is always a way to ask for write access.
  - **Listings.** Each row of `GET /integrations` carries `write` (what holds there),
    `write_set` (the row's own value, or null) and `not_offered` (the whole write
    permissions a page leaves out on that row: every one of the vendor's on an
    `assistant` row, none on a `choice` one). `GET /integrations/{id}/shapes` carries
    `write`.
  - **A request.** On a `choice` connection a whole write permission is asked for,
    reviewed, granted and ended as it was before 0.4.54. On an `assistant` connection a
    request that names one is 422 and nothing is filed: "<permission> is not granted
    whole on <connection>: write there is asked for as a change, one scope at a time.
    Ask for <the vendor's changes> with scope; ...".
  - **What is there stays.** A grant under a whole write permission works on either kind
    of connection, to its own end, and can be revoked. A request that was already
    waiting is decided as its reviewer says.
  - **Changes stay offered on every connection that has them,** `choice` included: the
    narrower way is always there.

### Changed

- **Seven permissions are no longer `hidden`.** `gworkspace_files_write`,
  `okta_access_write`, `fastly_purge_write`, `github_pulls_review`, `github_pulls_write`,
  `atlassian_jira_issues_write` and `mcp_tools_write` are not `hidden` in the room's
  catalogue. Whether one is offered is the connection's to say. `hidden` itself works as
  it did for any permission a catalogue still marks, such as the reads a level covers.
- **A refusal names both ways on a `choice` connection.** Where an agent lacks what a
  change needs, the sentence names what its owner can ask for there: the whole permission
  and the change where write is by choice ("is opened by okta_access_write or
  okta_group_member_add"), the change alone where it is through an assistant. A carried
  server's sentence ends ", or for <permission> whole" where write is by choice.

## [0.4.55] - 2026-12-22

Changes are asked for by their scope on every vendor that takes them. No setting has to
change to upgrade. What to know before it:

- Six whole write permissions are no longer offered (`okta_access_write`,
  `fastly_purge_write`, `github_pulls_review`, `github_pulls_write`,
  `atlassian_jira_issues_write`, `mcp_tools_write`). A grant that names one works as
  before and runs to its own end; a new one is asked for as a change.
- A room in front of this release should be one that gives an approved change the reach
  to its tools. An older room keeps working, and a change approved there on GitHub, Jira
  or a connected MCP server opens nothing until the room is upgraded.
- A change on AWS needs the connected role to carry one managed policy for changes
  (`BAB_AWS_CHANGE_POLICY`, default `bab-changes`), and a change on Google Cloud needs
  the connection to name a service account for changes. Without them a request is still
  filed, with a flag for its reviewer.

### Added

- **A waiting request can be taken back.** `POST /requests/{id}/withdraw`, with an
  optional `reason`, ends a request that is still pending: it then reads `withdrawn`
  wherever requests are listed, with who took it back and when, and never `denied`.
  Whoever may file a request may take one back: the person who filed it, or anyone else
  the room lets ask for that agent. Nothing is granted or revoked, and a reviewer who
  decides it afterwards decides nothing. A request that was already decided or taken
  back answers 409, one that is not there 404. It works for scoped and for ordinary
  requests, and leaves a `request.withdrawn` event that says who had filed it.
- **A custom change for the vendors bab reaches over REST.** `gcp_custom_change`,
  `azure_custom_change`, `okta_custom_change`, `fastly_custom_change` and
  `gworkspace_custom_change` are for a change no shape describes. The request names the
  `service`, the `method`s (POST, PUT, PATCH), the `path`s under that service's address
  and, where it can, the keys of the body (`body_key`).
  - **Checked for form, shown as it will be held.** `opens` lists each method on each
    path with the address and the keys a body may set (`{service, method, path, body,
    custom, base}`; `body` is `"any"` or `{keys}`). The line reads "Custom change on
    compute: POST zones/...".
  - **Always flagged.** Every such request carries "custom change: not one of the room's
    described changes". A path with a `*` is flagged again: a `*` is one whole segment.
    A request that names no key of the body says the body is not held.
  - **Refused only for what is not a request, or is never sent.** No service, no method,
    no path, a path or a key that is not one, `**`, a DELETE. And what the vendor's own
    tool never opens: a path segment that is never opened, a key that is never written,
    a Google Cloud call that reads data or hands back a credential, a path the Azure
    tool keeps closed. The same lists are asked again on every call.
  - **What decides who may do what is never named.** No custom change, and no described
    one, may set an IAM policy on Google Cloud (a path that ends `:setIamPolicy`) or
    change its `iam` and `iamcredentials` services; name a path under Azure's
    `Microsoft.Authorization` or `Microsoft.ManagedIdentity` providers, in any case;
    or, on Okta, assign an admin role to a person or a group or name anything under
    `iam`. Each is refused when a request is checked and again on every call. Sharing a
    file in Google Workspace (a Drive `permissions` path) may be asked for, and its
    reviewer is told that it shares files with other people or accounts.
  - **Held on every call.** A call is sent when a custom change the agent holds has a
    scope in force that names its service, its method and its path and holds the keys
    of its body. It is on record as `tool.wrote` under the scope's own path.
  - **A described change is suggested where one covers what is asked.**
  - `GET /integrations/{id}/shapes` lists it last, marked `custom`, as it does for AWS.
- **Changes on Google Cloud.** The `gcp` toolset has a tool that changes things,
  `gcp.change` (scope `gcp:write`): one POST, PUT or PATCH that a change approved for
  the agent allows, on record as `tool.wrote` with the grant.
  - **DNS records in a Cloud DNS managed zone** (`gcp_dns_records_change`): the managed
    zones a request names, listed from the project, and the record names and types it
    names. A record set is made or updated; none is deleted. A wildcard name is taken
    and flagged.
  - **A change runs as an identity of its own.** A connection that takes changes names
    `change_service_account`. A token for it is made only for a lease that names write
    shapes and nothing else, and such a lease is given to bab's own tools alone. The
    identity reads run as is given no role that changes anything, and a lease handed to
    an agent or a gateway is always that one's.
  - **A project that names no identity for changes is flagged.** A request there tells
    its reviewer so and may still be filed. `docs/design-leases.md` says what that
    identity should be allowed to do.
- **Changes on Azure.** The `azure` toolset has `azure.change` (scope `azure:write`),
  held the same way and sent with the `api-version` its entry sets.
  - **DNS records in an Azure DNS zone** (`azure_dns_records_change`): one resource
    group and the zones in it, both listed, and the record types and names a request
    names. A record set is made, replaced or updated; none is deleted.
  - The app registration is the outer wall: `docs/design-leases.md` says what to assign.
- **A toolset with code of its own can hold write rules.** A Google Cloud or Azure
  permission above the read tier may list `write` rules under `extra.rest`, as an Okta
  one does, and a write shape holds them to a scope.
- **A change on AWS can be asked for one scope at a time.** A third family of write shapes,
  `aws`, is enforced by AWS itself: the scope a reviewer approves is the policy of the
  session a change runs on.
  - **A change is a session of its own.** An action that is not a read is looked up among
    the scoped grants the agent holds on the account, read from the ledger for that call.
    The call runs on a lease that names that one shape: a fifteen-minute session whose
    inline policy is one Allow for each grant in force (the shape's actions, on the ARNs a
    dimension names, under the condition keys the others are bound to) and nothing else.
    No read rides with it, and the read session's policy is the text it was. A call for a
    resource no scope names is refused before AWS in a sentence that says what is approved;
    a session made before a grant was approved, revoked or ran out is not used again.
  - **DNS records in a Route 53 hosted zone** (`aws_route53_records_change`) is the first:
    the hosted zones a request names, listed from the account, and the record names, record
    types and change actions it names, held by Route 53's own condition keys. Left out, the
    change action is CREATE and UPSERT. A wildcard label is taken and flagged.
  - **A custom change** (`aws_custom_change`) is for a change no shape describes. The
    request names the IAM actions, the ARNs and any conditions; bab checks each one, the
    reviewer reads them as they will be sent, and the request carries a flag that says it
    is custom. An action is never a whole service. A request with no resource may be
    filed and is flagged. `GET /integrations/{id}/shapes` lists it last, marked `custom`.
  - **What no change may name.** No shape and no custom change may name an action that
    reads data or hands back a credential, or any action of the services that decide
    identity (`iam`, `sts`, `sso`, `sso-admin`, `sso-directory`, `sso-oauth`,
    `identitystore`, `signin`), the organization and the account's own standing
    (`organizations`, `account`) or billing (`billing`, `billingconductor`, `payments`,
    `aws-portal`, `budgets`, `ce`, `cur`, `tax`, `invoicing`, `purchase-orders`,
    `consolidatedbilling`, `freetier`, `savingsplans`). A catalogue that says otherwise is
    not read, and a request that does is not filed.
  - **The budget.** Every grant of one shape an agent holds on one account is a statement
    of one session policy, and STS takes 2,048 characters. A request that would not fit is
    refused at the check and at filing with the numbers, and a session that would not fit
    is refused before STS on a flat connection and on an organization's second hop.
  - **The values a scope names are real ones.** A hosted zone is read from the account
    with a session nobody is behind, held to the one action that lists them.
  - **Whether an account takes changes.** The role a room is connected with carries one
    managed policy for changes, attached once; no IAM change is made for an approval. bab
    reads the role's attached policies for it by name (`BAB_AWS_CHANGE_POLICY`, default
    `bab-changes`). A request on an account whose role does not carry it is flagged for
    its reviewer and may still be filed; where bab cannot tell, nothing is said.
    `docs/design-leases.md` says what the policy should hold.
  - **Every change is on record.** Each action that is not a read and reached AWS leaves a
    `tool.wrote` event with the status AWS answered and the grant it was made under (and
    `grants`, when the session was made from more than one). A change that is granted
    whole is on record the same way.
- **More changes are asked for one scope at a time.** Nine shapes beside
  `gworkspace_sheet_write`, each over what its vendor already opened:
  - **Okta.** `okta_group_member_add`: `group` (the groups Okta keeps the members of,
    listed with a search) and `person` (listed, or left out for anyone).
    `okta_app_assign`: `app` and `person`.
  - **Fastly.** `fastly_key_purge`: `service` (listed) and `surrogate_key`, each key
    written whole, or one beginning with `*` after it, which a reviewer is shown.
  - **Google Workspace.** `gworkspace_doc_write`: `document`, the Docs the agent's own
    Google address can edit. `gworkspace_file_create`: `folder`, the one parent a new
    file is made in.
  - **GitHub.** `github_pulls_review_in` (comment on and review pull requests) and
    `github_pulls_open_in` (branches, commits, open and update a pull request): `repo`,
    listed from the agent's own repository set.
  - **Jira.** `atlassian_jira_project_write`: `project`, a project key, and `action`
    (`create`, `comment`, `edit`, `transition`; left out, all four).
  - **A connected MCP server.** `mcp_tools_call`: `tool`, listed from the tools the
    connection keeps as changing something (`spec.tools.write`).
- **A write shape may be on a carried MCP server.** A family beside `rest` and `aws`, `bind.carried`
  (bab/carried.py), says which of a server's tools a scope opens and what the scope
  holds each tool's arguments to: one of the scope's values, text that fits a pattern
  made from one of them, or one of a fixed list. `when` opens a tool only under a scope
  that names an action. `named_by` is for a server whose tools the catalogue cannot
  know: the scope's own values are the tools.
  - **Held on every call.** The carrier reads the agent's scoped grants from the ledger
    for each call it carries. A call the agent's whole permissions do not open goes on
    when its tool is one a shape opens and its arguments fit a scope in force. A call
    outside every scope is answered in a sentence that says what is approved, and
    nothing is sent. An argument that is left out, is not text, or is named twice does
    not fit. A tool only a shape opens, with no scope in force, opens for nobody.
  - **What still decides first.** A vendor's own word that a tool is open to no agent,
    a connection's `tool_rules` (a shape never opens a tool through them, and a tool
    they name for nobody stays closed), and a batch going on whole or not at all. A
    call that is signed is held to its scope again as it leaves.
  - **GitHub holds the scope too.** A call a scope opens is sent with an installation
    token made for the repositories the agent's scopes of that shape name, with the app
    permissions the shape needs. The token a read is sent with is unchanged, on both
    lanes. Such a call is sent in a request of its own.
  - **Jira by the issue's key.** A new issue is held by `projectKey`, and by `parent`
    when it names one. An issue that is there is named by its key, whose project is an
    approved one. An issue's number alone, or a link to it, is answered with a sentence
    that says to use the key.
  - **A flag on every request for named tools.** Nothing knows the arguments of a
    connected server's tools, so a request for `mcp_tools_call` always carries
    "arguments are not constrained" for its reviewer.
  - **On record.** A carried call a scoped grant opened leaves a `tool.wrote` event:
    the agent, `via: proxy`, the integration, the permission, the tool, how the call
    ended and the grant's id. Never an argument.
- **`opens` for a carried shape.** Each entry is `{tool, arguments, line}`: the tool, what
  each held argument is held to (`one_of`, or `like` for a pattern), and one plain line
  that says it.
  The room renders from this, so it is a contract held by a test: every entry of
  `opens` in a request row, a grant row and the check's answer names its `tool`, and a
  change for named tools that leaves the tools open has one entry whose `tool` is `"*"`.
- **A custom change says so on its own row.** A request and a grant of a custom change
  carry `custom: true`, in `GET /requests`, in the answer to filing and in an agent's
  grants, for every family that has one. Any other row has no such key.
- **The shapes route says more.** Each shape of `GET /integrations/{id}/shapes` names its
  `family` (`rest`, `aws`, `carried`). A carried shape lists the `tools` it can open; one
  whose tools are the scope's own values lists none and names the dimension under
  `tools_named_by`. With `?agent=<name>`, a shape that is asked for on an agent's own
  repository set says which set that agent's is: `why_not` names it, and the shape and
  the answer carry its id as `ask_on` (`null` when the agent has no set there yet).
  Without `agent` the answer is as it was.
- **`spec.tools` on a connection.** `{read, write}`, each a list of tools, a tool its
  name or `{name, description}`. It is checked when the connection is saved.
  `POST /integrations/{id}/scope-values` lists `write` for `mcp_tools_call`.
- **A connection's `tools` can be sent by themselves.** `PUT /integrations/{id}/rules`
  takes `tools` beside `tool_rules` and `sign`, checked as the connection's save checks
  it, with the authority that route always had: the console token, and the room may send
  it as itself. A list that is given replaces the one kept, `null` removes it, and a call
  that leaves `tools` out changes no list. The answer says the list now kept, and the
  `integration.rules` event how many tools of each kind it names. `GET /integrations`
  lists each row's `tools` as they are kept, `null` for a row without.
- **Values a connection keeps.** A `listed` dimension may say `list: {from: connection,
  key}`: its values are read from the connection's own row, and nothing is asked of the
  vendor. A connection that keeps none answers 409 with the sentence, where a vendor that
  could not be read answers 502.

### Changed

- **No AWS session is made without a policy of its own.** Permissions that list no IAM
  action are refused when a session is asked for, before STS, on a flat connection and on
  an organization's second hop.
- **A write shape does not bring its tier into a ceiling.** When ceilings catch up with
  the catalogue, a connection saved for reading gains its vendor's shapes and no other
  permission that changes things.
- **Six more permissions are no longer offered.** `okta_access_write`,
  `fastly_purge_write`, `github_pulls_review`, `github_pulls_write`,
  `atlassian_jira_issues_write` and `mcp_tools_write` are `hidden` in the room's
  catalogue, as `gworkspace_files_write` is. A grant that names one works as before
  and runs to its own end.
- **A tool no change names is not sent on for an agent that holds only changes.** On a
  lane that writes, on a connection with no tool rules, an agent whose only grants there
  are scoped changes is carried for the tools its scopes open and for the tools the
  connection lists as reading only (`spec.tools.read`), and for no other: the call is
  answered in a sentence. An agent that holds a permission whole is carried as before,
  and so is every call on a lane that reads only.
- **A refusal names the change that can be asked for.** Where a write is opened by a
  hidden permission and by a shape, the sentence names the shape.
- **A GitHub tool a shape names is answered by the carrier.** A call for one that
  nothing the agent holds opens is refused in a sentence and is not sent on. Every
  other GitHub call is carried as before.
- **A change is asked for where there is a set to hold it to.** A GitHub shape is
  offered on an agent's own repository set. A row that is every repository, or that
  names no repositories, says why not.
- **A path's `*` may be left open.** A dimension that pins a `*` of a write rule's path
  need not be `required`: left out, it holds nothing, as a scope that leaves it out says.
- **A `*` of a path may be pinned by written text.** A dimension whose values are a
  pattern may pin a `*` of a write rule's path or hold a value of its body: a value with
  a `*` of its own stands for any text there. A rule with fewer `*` than a shape pins is
  pinned by the first of them.
- **A listed value may hold `_`**, and a list may be read inside the value of the
  dimension it is under (`{within}`) where the read it goes through writes a `*`.
- **The `gcp` and `azure` tool lists are one longer.** Each gains `change`. Every
  connection of the five vendors above gains its vendor's new shapes in its ceiling when
  the service starts, as shapes always do.
- **A list in a body is held whole.** A bound key of a write rule's body that holds a
  list fits a scope when it holds something and every item is a value of the scope.

## [0.4.54] - 2026-12-22

### Added

- **A change is asked for one scope at a time.** A permission above the read tier may carry
  a write shape in the catalogue (`extra.shape`). It is then never granted whole: a request
  names the shape and a scope, the values of each dimension the change is for, a person
  approves it, and every call is held to what was approved.
  - **The shape.** `say` is the one line a reviewer reads, `not` what the change does not
    open, and each of `dimensions` says how its values are given: `listed` (real values,
    read with the connection's own access for the agent), `enum`, or `pattern` (a `regex`,
    or the form `a1`, a range of cells). `required` and `max` say what a request is guided
    to, and `absent` what leaving a dimension out means. `bind` says how a scope holds the
    permission's write rules: which dimension each `*` of a path is one of, which a
    `{text}` lies within, which body value it narrows. A shape that is the wrong form is one
    line when the catalogue is read, and none may sit where nothing is ever opened or
    written.
  - **One check.** `POST /requests/check` says what a request would be before it is filed:
    `ok`, `problems`, `suggestions`, `flags`, `said`, `opens`, `does_not_open`, `days`,
    `expires`, `term`. It refuses what is not a real request (a shape that is not offered, a
    value that is not there, a scope that cannot be read, no reason, days outside 1 to
    365). A request that is wider than it needs to be may still be filed: the check
    suggests the narrower one, with real values to offer, and flags it for its reviewer.
    The same function decides at `POST /requests`.
  - **The real values.** `POST /integrations/{id}/scope-values` lists up to 50 values of
    one dimension for one agent, each `{value, label}`, with `truncated`. `GET
    /integrations/{id}/shapes` lists the changes a connection can take, each with
    `offered` and `why_not`.
  - **Filing and review.** `POST /requests` takes `scope`, `reason`, `days` and
    `widened_because`; the request is of kind `scoped`. `POST /requests/decide` on one
    scoped request takes `scope`, to take values away or to hold a dimension the request
    left open, and `days`. A reviewer never adds a value to a dimension the request named.
    What was asked is kept in `outcome.narrowed_from`.
  - **No end unless one is set.** A scoped grant has no end date unless the request asks
    for `days` (1 to 365) or a reviewer sets them. A reviewer may also clear them.
  - **Listings.** A scoped request in `GET /requests` and a scoped grant in `GET
    /agents/{agent}/grants` say `shape`, `scope`, `said`, `opens`, `does_not_open`, `flags`,
    `days` and `term`; a grant also says `kind: scoped`, `reason` and `requested_by`. `GET
    /catalogue/{vendor}` marks a shape's row `shape: true`.
  - **Several grants, each its own.** An agent may hold several scoped grants of one shape
    on one connection, each with a scope and an end of its own. `DELETE /grants/{id}` ends
    one and the others keep working.
  - **Held on every call.** bab's own tools read the scopes in force from the ledger for
    each call. A change is sent only when it fits one of them, and a grant that was revoked
    or ran out allows nothing on the next call. The refusal says what is open. A credential
    for a shape is leased to bab's own tools alone.
  - **On record.** `request.created` and `request.decided` carry the scope as filed and as
    granted. `tool.wrote` names the grant a change was made under. `scope.listed` says who
    read which dimension for which agent, and how many values, never one of them.
- **Google Workspace: cells of the Sheets a request names.** `gworkspace_sheet_write` is
  the first shape. `spreadsheet` is listed from the Sheets the agent's own Google address
  can edit, and `range` is cells in A1 form with the sheet's name first, or a sheet's name
  for the whole sheet. Values are written inside the range, and rows are added where a
  whole sheet is named.

### Changed

- **`gworkspace_files_write` is no longer offered.** It is `hidden` in the room's
  catalogue. A grant that names it works as before and runs to its own end.
- **A connection takes its vendor's shapes.** A connection with a ceiling gains the
  vendor's write shapes when it is saved and when the service starts, whichever tiers it
  was saved with, so a connection made for reading accepts a scoped request. Nothing
  else is added to a ceiling that was not added before.
- **A lease names a permission once.** A lease on everything an agent holds lists each
  permission once, however many grants name it.

## [0.4.53] - 2026-12-22

### Added

- **Azure is a cloud bab serves itself, in the shape Google Cloud has.** Name `azure` in
  `BAB_TOOLS` and bab serves it at `/tools/azure`. Every call is a read.
  - **The connection keeps no secret.** An admin registers an app in Microsoft Entra, adds
    a federated credential that trusts bab's own Google identity (`GET /identity/azure`
    answers the issuer, the subject and the audience to type), and assigns it Reader on a
    management group or on one subscription. A lease is one exchange: bab shows Entra its
    Google identity token, made for Entra's exchange audience and for nothing else, and
    Entra answers with an access token for Azure Resource Manager. A token made for any
    other audience is sent to nobody. A federated credential that was just added is tried
    again briefly before bab gives up in a sentence.
  - **A connection is a management group with subscriptions under it, or one
    subscription.** A management group is an organization row (`spec.parent_resource`),
    and `GET /integrations/{id}/accounts` and `POST /integrations/{id}/discover` list the
    subscriptions under it, the whole tree down. A subscription row names
    `spec.subscription`. The app registration (`spec.tenant_id`, `spec.client_id`) is the
    connection's own, or its organization's. `POST /probe/azure` takes `tenant_id`,
    `client_id` and a `subscription`, or a `parent` (a management group's ID, up to 90
    characters), or neither to list the subscriptions the app registration sees.
  - **The token is used by bab's own tools alone.** It carries Reader whatever an agent
    was granted, so `POST /leases` and `POST /leases/for-agent` answer 409 for an Azure
    connection, and the tools hold each call to the grant.
  - **Five tools.** `subscriptions` lists what the agent may read. `read` is one GET on a
    service and path a permission the agent holds opens; a resource's id is a path, a path
    is read in any case, and an answer with more pages says what to pass for the next one.
    `query` runs one Azure Resource Graph query. `metrics` reads Azure Monitor metrics of
    a resource and `activity` the subscription's activity log, each inside a window.
  - **What is never read, whatever is granted.** No path where a service keeps or hands
    back credentials or stored values: Key Vault secrets and keys, Cosmos DB read-only
    keys, a VPN connection's shared key, a deployment's parameters and outputs, an
    Automation account's variables, connections, runbook text and job output, run
    commands, App Configuration key-values, API Management named values, Log Analytics and
    Application Insights tables, and container logs. `$expand` is never sent. Passwords,
    secrets, keys, connection strings, user data and environment values are left out of
    every answer. An activity log event is shown without what its request or its answer
    held.
  - **A Resource Graph query** is one statement that starts with a table the agent's
    permissions read and reads no other table but one they read. It names no key whose
    value is never shown, and writes a key with dots, not in brackets. Resources whose
    properties are stored values (container groups, container apps and jobs, run commands,
    deployment scripts, Logic Apps workflows, Batch pools) are left out of `resources`. At
    most 500 rows a call.
  - **The catalogue.** Sixteen reads, one for each service, each hidden, each saying what
    it opens with its own `api-version`: virtual machines and scale sets, AKS, virtual
    networks with subnets, network security groups, load balancers and public IP
    addresses, DNS zones, storage accounts, SQL servers and databases, Cosmos DB accounts,
    Key Vault vaults, role assignments and role definitions, Azure Policy and the resource
    inventory through Resource Graph, Azure Monitor, the activity log, budgets and Azure
    Advisor, resource groups and resources, and the subscription with the management
    groups above it. Seven areas (Compute, Networking, Data platforms, Security,
    Observability, Cost, Account) and Full read access cover them. There is no write.

### Changed

- **The catalogue's Azure permissions changed.** `azure_resources_read`,
  `azure_monitor_read`, `azure_keyvault_read`, `azure_aks_read`, `azure_network_read` and
  `azure_cost_read` stay, and now say what they open. `azure_loganalytics_read` and
  `azure_security_read` are gone: Log Analytics tables and Defender for Cloud are opened
  by no permission. No Azure permission names a role assigned for a lease any more. The
  Cost Management query is not opened; Cost is budgets and Azure Advisor.
- **rest.py: a profile may turn on six switches**, each off for every vendor there was: a
  query key that starts with `$`, a next page named by an address in the answer (only that
  address's query is used, and only when it is the call's own address), hosts named whole
  beside a key for the connection, paths read in any case, keys left out of every answer,
  and what is never opened looked for in the whole path of an address.

## [0.4.52] - 2026-12-22

### Added

- **Wiz is a connection bab carries.** Wiz's own hosted MCP server
  (`https://mcp.app.wiz.io`) joins the servers reached at `/mcp/<integration>`. A Wiz
  connection is the client ID and client secret of a "Wiz MCP" integration an admin makes
  in Wiz, which bab keeps, the tenant's data center (`spec.data_center`, for example
  `us17`) and a toolset (`spec.toolset`: `devops`, the default, or `core`). Each carried
  call is signed in with three headers, `Wiz-Client-Id`, `Wiz-Client-Secret` and
  `Wiz-DataCenter`, and goes to the server with the connection's toolset as its query
  string. Nothing a caller sends under those names, or as a query string, goes on.
  - `POST /probe/wiz` takes `client_id`, `client_secret`, `data_center` and, if wanted,
    `toolset`. It tries the pair at Wiz's token address before anything is kept (a client
    credentials exchange for the audience `wiz-api`; the token is dropped), then asks the
    MCP server to open for the three headers. A server that does not open is not a
    refusal: the answer carries `mcp: false` and a sentence under `warnings` that says
    where in Wiz the Remote MCP Server setting is.
  - The pair is the whole integration, so it is leased to the carrier alone, as
    Atlassian's account is: `POST /leases` and `POST /leases/for-agent` answer 409. It is
    never in the ledger, an event, a log line or an answer.
  - `wiz_all_read` ("Full read access") is the level over seven reads, each offered beside
    it: `wiz_issues_read` (Issues and threats), `wiz_vulnerabilities_read`
    (Vulnerabilities), `wiz_configuration_read` (Cloud configuration and compliance),
    `wiz_inventory_read` (Inventory and the security graph), `wiz_code_read` (Code and
    pipelines), `wiz_runtime_read` (Kubernetes and runtime events) and `wiz_cost_read`
    (Cost). Which of the server's tools each one opens is the connection's `tool_rules`,
    which the room sends; until a connection has rules, no tool on it is open.
  - Open to no agent, whatever is granted and whatever a connection's rules say: the
    tools about secret findings, users, service accounts and portal roles, identities and
    principals, the system activity log, tenant and account team contacts, sensitive-data
    findings and a graph entity's raw data, and the one tool that writes (creating
    penetration test findings). The carrier answers a call for one in the server's place:
    "<tool> on <integration> is open to no agent". A tool whose name carries one of the
    same words is closed the same way.
  - No write permission is offered for Wiz.

## [0.4.51] - 2026-12-22

### Added

- **Fastly is a toolset made from the catalogue, with no code of its own.** Name `fastly`
  in `BAB_TOOLS` and bab serves it at `/tools/fastly` with the three tools every such
  vendor has: `api`, `read` and `write`. A Fastly connection is one API token, which bab
  keeps and uses in its own tools alone, as it does Okta's.
  - `fastly_all_read` ("Full read access") is the level over the five reads below.
  - `fastly_services_read` opens services, their versions and what a version is made of:
    backends, domains and whether each points at Fastly, health checks, headers,
    conditions, directors, cache and request settings, response objects, gzip, settings,
    and ACLs and dictionaries by name. A backend's client key and Fastly's `publish_key`
    are left out of every answer, and so is the text of VCL and snippets.
  - `fastly_vcl_read` opens a version's custom VCL and snippets, one by name or all of
    them, and the VCL Fastly generates. It is a permission of its own because VCL holds
    whatever a person wrote into it.
  - `fastly_tls_read` opens TLS subscriptions, certificates, domains and activations.
  - `fastly_stats_read` opens traffic statistics for every service or for one, by field,
    by region and by month, and the account's usage.
  - `fastly_account_read` opens the account the connection is for and the user its token
    belongs to.
  - `fastly_purge_write` (mutate tier) holds the one change there is: a purge of one
    surrogate key on one service, `POST service/<id>/purge/<key>`. The service's id must
    be an id, and the key is sent as one segment of the address whatever it says. It
    reads nothing. Each purge is a `tool.wrote` event with the rule's path and Fastly's
    status, never the key.
  - Left closed: API tokens, logging endpoints, the items of a dictionary, the entries of
    an ACL, secret stores, people other than the token's own user, a purge of a whole
    service, a purge by address, and every other change. No VCL is uploaded and no
    version is made, edited or activated.
  - Each call's User-Agent is `bab-tools agent/<name>`.
- **A described vendor can have one address for every room.** `connect: {keep: [token]}`
  with no `host` is a kept token for a vendor whose `hosts` are named whole, as a leased
  vendor's are (`Api.fixed`). Such a connection has no host of its own: nothing of its
  settings is read as one, the token is kept alone, and a lease's credential is `{token}`.
  A `connect` that names a `host` is held exactly as before.
- **A described vendor can take its token in a header of its own.** `auth` is one of
  `AUTH_SCHEMES` (`Bearer`, `SSWS`), sent after `Authorization` as before, or one of
  `AUTH_HEADERS` (`Fastly-Key`), a header the token is sent in alone. Both sets are
  closed, so a catalogue cannot name a header itself.
- **An entry of a described vendor can ask for JSON:API.** `accept` is `application/json`
  (what an entry that says nothing asks for) or `application/vnd.api+json`, and a query
  parameter such an entry lists may end with one name in square brackets (`page[size]`,
  `filter[state]`). An answer whose content type is `application/<name>+json` is read as
  the JSON it is.

### Changed

- **A path segment named `secret` is never opened by a toolset made from the catalogue**,
  beside `secrets` and the others, whatever a row says.
- **Install notes: what a room does for Fastly to work.**
  - **What a room sends for Fastly.** `PUT /integrations/{id}` with `vendor: fastly` and
    `credential: {"token": "<the API token>"}`. No host is sent. bab needs its secret
    store named (`BAB_SERO_*`) to keep the token; without one the save is answered 409.
  - The token is the outer wall. One made with Fastly's read-only scope changes nothing
    whatever is granted here; a room that wants agents to purge gives it the purge scope
    too.
  - Add `fastly` to `BAB_TOOLS` to turn the toolset on. It is off by default, and its card
    is in `GET /tools/cards` only once a Fastly connection is saved with its token.

## [0.4.50] - 2026-12-22

### Added

- **Atlassian by a service account's key.** An Atlassian connection is kept as a user
  account's email and API token, as before, or as a service account's API key alone
  (`credential: {"token": ...}`). A carried call signs in with the key as a Bearer and with
  the pair as Basic. Saving either shape replaces the other. As with the pair, only the
  carrier is leased the key.

## [0.4.49] - 2026-12-22

### Changed

- **A carried call by an agent that holds nothing on a connection leaves no lease event.**
  A tool gateway asks every MCP server it fronts what it offers each time an agent lists its
  tools. That ask is not an agent asking for a credential, so it is no longer written down
  as `lease.refused`, and a room's record of refused attempts holds only what an agent
  asked for. The call is still answered 403, and a `tools/call` made there is still on
  record as `tool.called`, refused. A lease an agent or a gateway asks for by name is
  recorded as before.

## [0.4.48] - 2026-12-22

### Added

- **A clone token for an agent that runs its own code.** `github-clone` is the fourth
  toolset `BAB_TOOLS` can name, served at `/tools/github-clone`. It has one tool,
  `clone_token`, opened by `github_repos_read`: a GitHub token an agent gives git to clone
  with over HTTPS. The answer is `username` (always `x-access-token`), `token`, `host`,
  `access` (`read`), `expires_at`, one sentence of `usage`, and `repositories`
  (`{count, names}`: how many the token opens and the first hundred by full name, asked of
  GitHub with the token itself; when GitHub does not list them the token is still
  answered, with a `note`).
  - The lease behind it names Read alone, whatever else the agent holds on the
    connection, so the token reads the repositories of the agent's GitHub connection and
    changes nothing. The lease's ledger row says `via: tools` and the task `git clone`.
  - An agent that holds Read on more than one GitHub connection names one as
    `integration`.
  - The token is in the answer and in no log line, event or ledger row.
  - The card is listed once there is a GitHub connection and bab can read the app's id,
    installation id and key.
  - To install: add `github-clone` to `BAB_TOOLS`. It is off by default.
- **A toolset can say whom it is for.** `Toolset.audience` is told to the room in the
  card's labels (`{"vendor": "github", "audience": "own-code"}`), and bab holds it too:
  for an agent the toolset is not for, `tools/list` answers no tools and a call is
  refused in one sentence, on record like every refusal. `github-clone` is the one
  toolset with an audience, `own-code`.
- **The topology says which agents run their own code.** An agent's entry in
  `PUT /topology`, and in the file `bab sync topology` reads, may carry `own_code: true`
  (left out, it is false). It is kept on the agent's row; an `agents` table from an older
  bab gains the column at start.
- **A tool's lease can name its permissions and its task.**
  `call.lease(integration, fresh=False, permissions=None, task=None)`: with `permissions`
  the lease is for those alone, and `task` is written on its ledger row. The few seconds
  the tools keep a lease are kept apart for each set of named permissions, so a lease on
  everything an agent holds is never the answer to a call that named its permissions.

## [0.4.47] - 2026-12-22

### Added

- **Google Workspace is a toolset made from the catalogue, with no code of its own.** Name
  `gworkspace` in `BAB_TOOLS` and bab serves Drive, Docs and Sheets at `/tools/gworkspace`
  with the three tools every such toolset has: `api`, `read` and `write`. A lease is what
  it was, a token for the agent's own Google address with the scopes of the permissions
  it holds, and it is still given to any caller that asks for the agent. The two
  permissions keep their names and tiers.
  - `gworkspace_files_read` finds files with Drive's own query, reads a file's name, kind
    and link, and reads a file as text: a Doc as Markdown, the first sheet of a Sheet as
    CSV, a Slides file or a plain file as text. It reads a spreadsheet's sheet names and
    the cells of a range.
  - `gworkspace_files_write` reads the same and makes four changes: write cells, add
    rows, add text at the end of a Doc or replace text in it, and make a new Doc, Sheet
    or Slides file in a shared drive folder. Each change is a `tool.wrote` event with its
    method, the rule's path and Google's status, never its body.
  - Only `www.googleapis.com`, `docs.googleapis.com`, `sheets.googleapis.com` and
    `slides.googleapis.com` can be called. Nothing deletes a file, shares one, copies one
    or changes who can open it, and who a file is shared with is left out of every answer.
  - The card is listed once there is a Google Workspace connection and
    `BAB_GCP_AGENT_ACCOUNT` is set.
- **A vendor that is data can be one whose token is made for each lease.**
  `vendors.<name>.rest` takes `lease: {who: <field>}` in place of `connect`: the vendor's
  own minter makes the token, nothing is kept, and `hosts` are then whole host names.
  `who` is the field of a lease that names who the vendor sees a call as, which a refusal
  from the vendor now says. `smaller` says how an answer that is too long is made smaller.
- **Free text in a path, answers that are text, and more for a change**, for any vendor
  that is data:
  - A path may hold `{text}`: one segment the agent fills with free text, passed as
    `text` beside the path and sent encoded, so it is one segment whatever it says. It is
    never in a log line or an event.
  - An entry's `text` names a path whose answer is text and the query that asks for it.
    The answer is `{text, format, characters}`; a text too long for one answer is cut and
    `start` reads on from where it was cut.
  - A write rule may say the `query` its change is sent with and an `example`, which
    `api` shows. A body value may be one of several plain kinds, such as
    `type: [string, number, boolean, "null"]`.

### Changed

- **An AWS session's Deny on data is read from AWS's own ReadOnlyAccess policy.** The
  list every session carries (`DATA_PLANE_DENY`) is joined by two more, taken from the
  policy as AWS publishes it (v193): `READ_ONLY_DATA`, the contents of the stores that
  policy opens (DynamoDB streams and DAX, OpenSearch documents, SimpleDB, Keyspaces,
  S3 Tables, S3 Vectors and directory-bucket sessions, Kinesis Video, Glacier job
  output, HealthLake, Kendra and Bedrock retrieval, CodeCommit files, container layers
  and CodeArtifact packages, WorkMail messages), and `READ_ONLY_CREDENTIALS`, the reads
  that hand back a credential (registry tokens, Cognito identity credentials, a Connect
  federation token, Lightsail bucket keys, an instance's Windows password, AppSync API
  keys). A session carries the entries its Allow can reach (`data_deny`): all of them
  under Full read access, the ones on an area's services under an area, and for a
  permission held by its own name only what one of its actions matches, which today is
  `ec2:GetPasswordData` beside `ec2:Get*`. The `aws` toolset settles the same lists
  before AWS, with the sentences it already uses. Inline lengths as sent: Full read
  access 1,768 characters, one area 967 to 1,177, all seven areas 1,804, all seven and
  both writes 1,915; STS takes 2,048.
- A read of a service that only a permission's changes name is answered as a service no
  permission opens, where it named the permission that holds the changes.

## [0.4.46] - 2026-12-22

### Added

- **Okta is a toolset made from the catalogue, with no code of its own.** Name `okta` in
  `BAB_TOOLS` and bab serves it at `/tools/okta` with three tools. `api` says what the
  calling agent may call: the paths, the query parameters, the changes and their body,
  with examples. `read` is one GET, one page: a list comes back as `{items, count, next}`,
  and `keep` names the keys to keep from each item. `write` makes one change that a rule
  of a permission the agent holds allows, and each change is a `tool.wrote` event in the
  ledger with its method, the rule's path and Okta's status, never its body.
  - `okta_directory_read` opens people, groups, apps and app assignments.
  - `okta_logs_read` is new (read tier, group Audit): the system log, inside a window
    the tool sets. An hour unless asked, a day at most, 90 days back at most.
  - `okta_access_write` adds a person to a group and assigns a person to an app, both by
    Okta id. Its rule for profile attributes ships with no attribute listed, so it opens
    nothing. A room that wants one lists it in its catalogue; what a person signs in
    with (`login`, `email`, `secondEmail`, `mobilePhone`, `primaryPhone`) can never be
    listed.
  - Whatever a catalogue says, the toolset opens no path with a segment named `tokens`,
    `api-tokens`, `keys`, `secrets`, `credentials`, `factors`, `sessions`, `lifecycle`,
    `roles`, `authn`, `oauth2` or `grants`, and leaves `_links`, `credentials` and app
    sign-on settings out of every answer.
  - Each call's User-Agent is `bab-tools agent/<name>`, so Okta's system log shows which
    agent called.
- **A vendor can be described as data.** `vendors.<name>.rest` in a catalogue says what
  the vendor's API is like: `scope`, `write_scope`, `about`, `hosts`,
  `connect: {keep: [token], host: <key>}`, `auth` (`Bearer` or `SSWS`),
  `agent_in_user_agent`, `page` and `error_text`. An `extra.rest` entry of such a vendor
  may also say `params`, `defaults`, `max`, `omit`, `window` and `write`. A block or an
  entry that is the wrong shape stops the start with one line. `bab/service/rest.py`
  `toolset_for` builds the toolset, and `KeptTokenMinter` keeps the connection's token.
- **A token bab keeps for such a vendor is used by bab's own tools and handed to no
  caller.** `POST /leases` and `POST /leases/for-agent` answer 409 for the connection.

### Changed

- **Install notes: what a room does for Okta to work.**
  - **What a room sends for Okta.** `PUT /integrations/{id}` with `vendor: okta`,
    `spec.domain` and `credential: {"token": "<the API token>"}`. `domain` is the host
    alone, in lower case: one name before `.okta.com`, `.oktapreview.com` or
    `.okta-emea.com`, for example `acme.okta.com`. A scheme, a port, a path or upper case
    is answered 422. bab needs its secret store named (`BAB_SERO_*`) to keep the token;
    without one the save is answered 409. A save with no `domain` and no `credential` is
    still taken, as it was before: it is a connection the tools cannot use.
  - **An Okta connection made before this release has to be saved again with its token.**
    bab holds no token for it yet. Until it does, `GET /tools/cards` does not list `okta`
    and a call to `/tools/okta` is refused in a sentence, so a room that reads the cards
    keeps sending Okta's calls where it sent them before.
  - **Changing an Okta connection's host needs the token again.** A save that changes
    `domain` without a `credential` ends the leases in hand, and nothing is minted for the
    connection until it is saved with its token.
  - **`okta_logs_read` is a new permission.** An Okta connection whose ceiling already
    holds a read permission gains it when bab starts, like any permission a new catalogue
    adds. An agent that should read the system log needs it granted.
  - Add `okta` to `BAB_TOOLS` to turn the toolset on. It is off by default.
- **A lease on a connection whose token bab keeps for its own tools is marked ended in
  the ledger** when the connection is saved with a new token or a new host, or when the
  agent's access to it changes.
- **`rest.py` reads more of what a vendor can be.** A `Profile` may take its host from
  the lease's credential (`host_field`, `host_of`), page by the `Link` header
  (`page_link`), say that its token is one bab keeps (`kept_token`: a 401 is then not
  asked again with a new lease), name paths that are never opened as whole segments
  (`never_open`), and leave out `forbidden` for a 403 sentence every vendor can have.
  `_exchange` is `_send` with the answer's headers. Google Cloud's toolset is unchanged:
  `tests/test_gcp_golden.py` passes with its fixtures as they were.

- **What the Google Cloud toolset does that is no vendor's is one module,
  `bab/service/rest.py`.** For people building on bab: nothing an agent, a room or a
  catalogue sees has changed, and `tests/test_gcp_golden.py` holds the `gcp` toolset to
  what it did. Reading `extra.rest`, matching a path, settling a query, taking the lease,
  sending the request and wording the answer now take a `rest.Profile`, which says what
  differs by vendor: host suffixes, the placeholder, the auth scheme, the credential
  fields, what is never sent, and its words. `tools_gcp.GCP` is Google Cloud's. The names
  `tools_gcp` had (`rules`, `opened`, `Lease`, `_send`, `answered` and the rest) are
  still there with that profile in them; `tools_gcp.At` carries `key` and `extra` where
  it had `project` and `roles`. `Vendor` gains `rest`, the mapping under
  `vendors.<name>.rest` in a catalogue, kept as written, and no route shows it.

## [0.4.45] - 2026-12-21

### Added

- **Every tool call is on record.** bab writes one `tool.called` event for each tool call
  it serves or refuses, so a room can show what an agent did and when it last used a
  tool. Two kinds of call are recorded: a call to one of bab's own tools
  (`/tools/<toolset>`) and a `tools/call` carried to a connection's MCP server
  (`/mcp/<integration>`); a batch is one event a call, and no other method is recorded.
  The event's actor is the agent and its detail is `agent`, `via` (`tools` or `proxy`),
  `toolset` (bab's own tools), `integration`, `tool`, `operation` (bab's own tools, such
  as `ec2:DescribeInstances`), `outcome` and `ms`. There is never an argument, a
  parameter, a body or an answer in it, and no token or credential.
  - `outcome` for bab's own tools is the word the log line already has: `ok`, `refused`,
    `invalid`, `denied`, `failed`, `busy`, and `error` for a tool that broke. A refused
    call still writes `tool.refused`, unchanged, which keeps the sentence.
  - `outcome` for a carried call is `ok` when the server answered the call with no error,
    `error` when it answered an HTTP status that is not 2xx, a JSON-RPC error object or a
    result with `isError`, `refused` when bab answered in the server's place (the
    connection's tool rules, a call that cannot be signed, or an agent that holds nothing
    on the connection) and `failed` when the server could not be reached or stopped
    answering part way.
  - A carried answer is passed on as it comes and is never held back to be read. bab
    keeps a copy of at most the first 64 KiB as the bytes pass and reads the outcome from
    it once the answer has ended: a JSON answer, or a stream of events that ended inside
    the copy. A longer answer, or one in another form, is `ok` on a 2xx.
  - The event is written after the answer is decided. A ledger that cannot take it is a
    log line and never fails the call.
- `GET /events` takes `order=asc` for oldest first; newest first is still the default.
  With `kind=tool.called&agent=<name>&since=&until=&limit=` it lists an agent's calls in
  a window.
- `GET /agents/{agent}/last-call` (console): the agent's newest tool call on record as
  `agent`, `at`, `via`, `toolset`, `integration`, `tool` and `outcome`, the ones that do
  not apply null. 404 with a sentence when none is on record.
- `BAB_TOOL_CALL_DAYS` (default 30): how many days a `tool.called` event is kept. Nothing
  in the service runs on a timer, so older ones are deleted as new ones are written, at
  most once an hour. No other kind of event is ever deleted.

### Changed

- The `events` table has an `agent` column, the agent a row is about (`detail.agent`),
  and two indexes: (`agent`, `kind`, `id`) and (`kind`, `at`). `GET /events?agent=` reads
  the column, and answers what it answered before. There is no migration to run: the
  service adds the column and the indexes when it starts, and fills the column once for
  the rows already there.

## [0.4.44] - 2026-12-21

### Added

- **Levels: one permission that stands for several.** A catalogue action may carry
  `covers` (read permissions of the same vendor it includes), `level` (`all` or `area`)
  and `hidden` (kept for the grants that name it, no longer offered). Holding a level is
  holding everything it covers, wherever a held permission is asked about: a connection's
  `tool_rules`, bab's own tools (`aws`, `gcp`, `k8s`), `POST /check`, a lease that names a
  permission, and what a minter makes a credential from (a Datadog key's scopes).
  `Catalogue.expanded(names)` is the one place that is read. What is stored keeps the
  level's own name: grants, requests, leases, events and the model. The loader refuses,
  in one line, a level that covers a name the catalogue lacks, another vendor's
  permission, a permission above the read tier or another level; a level above the read
  tier; a `level` with no `covers` or `covers` with no `level`; a second `all` for a vendor.
- **The room's catalogue has levels.** Each is labelled and described for a person
  choosing access, and is its vendor's first group (`Access level`):
  - AWS and Google Cloud: `<vendor>_all_read` (Full read access) and seven areas,
    `<vendor>_area_compute_read`, `_networking_`, `_data_` (storage, databases, messaging
    and analytics), `_security_`, `_observability_`, `_cost_` and `_account_`. The
    per-service reads and the two AWS bundles are `hidden`. `gcp_vertex_ai_user` is
    covered by no level and stays offered. What runs in GKE clusters
    (`gcp_gke_workloads_read`) is covered by Compute and by Full read access.
  - Atlassian: `atlassian_all_read`, `atlassian_area_jira_read`,
    `atlassian_area_confluence_read`; the nine reads are `hidden`.
  - Datadog: `datadog_all_read` over the twelve reads, which stay offered one by one.
  - Azure: `azure_all_read` over the eight reads.
  The AWS, Google Cloud and Azure reads gained a `label`, the service's product name. A
  level's description names every service it covers, and a test holds it to the data.
- `GET /catalogue/{vendor}` gives `covers` (a list, empty for an ordinary permission),
  `level` (`"all"`, `"area"` or null) and `hidden` on every permission. Nothing was
  removed: a console that does not read them shows every row as before.
- `GET /tools/cards` lists, after the permissions a tool names, the levels that cover any
  of them.
- An agent's own tools show a level by its label (`aws.whoami`, `gcp.projects`), and a
  refusal names what an owner can ask for: the area a service is in, or Full read access.

### Changed

- **A level's AWS session no longer grows with what it covers.** With a level held, the
  session is given AWS's own `ReadOnlyAccess` by name (`PolicyArns`), on the one call of
  a flat connection and on the second hop of an account under an organization, beside a
  short inline policy: the Deny on reading data always; when the levels held are areas
  alone, a Deny of every service outside them; and an Allow only for a write, or for a
  read still held by its own name. Inline lengths as sent: Full read access 860
  characters, one area 967 to 1,093, all seven areas 1,638, all seven and both writes
  1,749. With no level held the session policy is what it was, character for character.
- The `aws` toolset refuses, before AWS, a service outside the areas an agent holds, in a
  sentence that names the areas held, the area the service is in, and that its owner can
  ask for that area or for Full read access.
- When a level is approved, the grants the agent holds on that connection for what the
  level covers are ended in the same step, with one `grant.superseded` event (the level
  and the permissions ended); the decision's result lists them under `superseded`. Full
  read access takes the place of an area the same way. A grant that would outlast the
  level is left.
- `POST /requests` leaves out a permission the agent already holds through a level and
  names it under `already_held`. When nothing else was asked for, no request is made: the
  answer is 200 with a request's keys, `id` null and `status` `held`. Approving a request
  for such a permission grants nothing beside the level and says which level holds it.
- `DELETE /grants/{id}` takes the room acting as itself (`room@<room>`), as well as a
  reviewer: an agent's owner giving a permission back needs no review, and the room has
  settled who the owner is before it asks. An optional `on_behalf_of` query value names
  that person. The `grant.revoked` event then carries `by_room: true` and
  `on_behalf_of`. A person who is on neither reviewing team is refused as before, and the
  credential in hand ends as with any revoke.
- A refusal from STS is one sentence that names the argument it did not take (`Policy`,
  `PolicyArns`, `DurationSeconds`), and a call the SDK did not send is one line.
- An AWS lease on an account connected by its own role, whose inline session policy
  would be longer than STS takes (2,048 characters as sent), is refused before STS is
  asked, with `lease.failed` as for any failed lease. An account under an organization
  is sent as before, and STS decides: the agent holds too many separate AWS permissions on that account for
  one session, and asking for Full read access, or for an area, replaces them. The
  length is logged on every mint.
- The Google Cloud and Kubernetes tools name, in a refusal, what an owner can ask for in
  place of a permission that is no longer offered by its own name.

## [0.4.43] - 2026-12-21

### Added

- **Kubernetes as tools: `clusters`, `get`, `logs`, `events`, `describe`, `resources`.**
  `k8s` is the third toolset `BAB_TOOLS` can name (`BAB_TOOLS=aws,gcp,k8s`), served at
  `POST /tools/k8s`. It reads what runs in a Google Cloud project's GKE clusters through
  GKE Connect Gateway, on the lease the `gcp` toolset takes: no kubeconfig, and no
  credential of a cluster's own. One new permission opens it, `gcp_gke_workloads_read`
  in `catalogues/room.yaml` (read tier, group Compute). Every tool's card names that
  permission and not `*`, so holding other Google Cloud permissions opens no cluster,
  and this permission opens nothing in the `gcp` toolset.
  There is no table of clusters. The clusters an agent may read are the GKE clusters of
  a project it holds the permission on. They are asked of Google with the lease's token
  (`GET container.googleapis.com/v1/projects/<project>/locations/-/clusters`) and kept
  for 60 seconds for each project. A cluster is reached at
  `connectgateway.googleapis.com/v1/projects/<number>/locations/<location>/gkeMemberships/<name>`,
  built from the cluster's own `fleet.membership` and from nothing else. A membership
  that is not exactly `//gkehub.googleapis.com/projects/<number>/locations/<location>/memberships/<name>`
  is never turned into an address. The fleet may be in another project than the cluster.
  A cluster in no fleet is listed as not reachable, with a sentence that says it has to
  be registered to one. What was listed is read only after the calling agent's own lease
  says it holds the permission.
  `clusters` lists each project's clusters with their location and whether they can be
  reached, and calls no cluster. `get` reads one object by name or a page of a kind
  (`resource`, `namespace`, `name`, `selector`, `limit` up to 500, `page_token`).
  `logs` returns the last lines of a container's log as text (`namespace`, `pod`,
  `container`, `tail` 200 unless asked and 2000 at most, `since_seconds` up to 7 days,
  `previous`), cut to its last 50 kB so the newest lines are kept. `events` lists events
  newest first, for a namespace or all, or about one object. `describe` is one object
  and the events about it. `resources` lists what is read and what never is, with no
  lease and no call. `cluster` may be left out when exactly one can be reached, and
  `project` when the permission is held on one project.
  The kinds of object that are read are a fixed list in the code, twenty of them: pods,
  services, endpoints, configmaps, events, nodes, namespaces, persistent volumes and
  claims, deployments, replica sets, stateful sets, daemon sets, jobs, cron jobs,
  ingresses, network policies, endpoint slices, horizontal pod autoscalers and pod
  disruption budgets, each by its plural, its singular or its short name. Secrets,
  service accounts, roles, role bindings, cluster roles and cluster role bindings are
  refused by name in every spelling (with an API group after, or a part of the object
  after), and any other kind is refused too. Every request is a GET on an address built
  from that list and from names held to the shape Kubernetes gives a name. A pod's log
  is the one part of an object that is read, so nothing is run, attached to, forwarded
  or proxied. An object is answered as Kubernetes wrote it, without `managedFields`,
  without the `kubectl.kubernetes.io/last-applied-configuration` annotation, and with the
  value of each environment variable written into a container left out (its name stays,
  and so does a reference to where the value is kept). A list too
  long for a turn is cut to the objects that fit and says how many.
  The lease is asked again what it granted before each request. A 401 from Google drops
  the lease and asks once more. A 403 says which side refused: Connect Gateway (the
  identity behind the connection may not use the fleet's gateway) or the cluster (its
  own access rules do not let that identity read this). A refusal by the room writes a
  `tool.refused` event. The token is in the Authorization header and in no answer, log
  line or event.
  To install: add `k8s` to `BAB_TOOLS`, and put `gcp_gke_workloads_read` in the ceiling
  of the Google Cloud connections whose clusters agents may read. The identity behind
  such a connection (bab's own, or the connection's `service_account`) needs three
  things. On the project: a role that lists its clusters (`roles/container.clusterViewer`,
  or `roles/container.viewer`, which also carries the third). On the project the
  clusters' fleet is in: `roles/gkehub.gatewayReader`, with the Connect Gateway API
  (`connectgateway.googleapis.com`) enabled there. Inside each cluster: read access to
  the kinds above and to pod logs, from `roles/container.viewer` on the cluster's
  project, or from a Kubernetes role binding for that identity (the built-in `view`
  ClusterRole covers most of them; nodes and persistent volumes need a ClusterRole of
  their own). A cluster has to be registered to a fleet to be reached.
  For this, `tools_gcp._send` takes `accept` (the form of answer asked for) and `narrow`
  (how to make an answer that was too large smaller), and `tools_gcp._named` takes the
  toolset's name. The defaults are what the `gcp` toolset sent before.

## [0.4.42] - 2026-12-21

### Added

- **Google Cloud as tools: `projects`, `read`, `logs`, `metrics`.** `gcp` is the second
  toolset `BAB_TOOLS` can name (`BAB_TOOLS=aws,gcp`), served at `POST /tools/gcp`. A lease
  on a Google Cloud project is a token for the identity behind the connection, the same
  whichever permissions an agent holds. So the toolset does the narrowing, and the
  catalogue says how: each Google Cloud read permission lists what it opens under
  `extra.rest`, one entry for each API. An entry has `service` (the short name an agent
  passes), `base` (https on a `googleapis.com` host, where `{project}` is the project of
  the call), `allow` and `deny` (path globs: `*` is one path segment with no colon in it,
  `**` is anything, `{project}` the project), `redact` (keys whose values are left out of
  an answer, matched by the end of the dotted key path in any case), `query` (query
  parameters the tool sets itself and a call cannot change), `post` (a read Google spells
  as a POST, with the one body it is sent with; `:getIamPolicy` is the only such call),
  `tools` (`logs`, `metrics`) and `examples` (a path, the `fields` that trim its answer,
  any other `query`). `catalogues/room.yaml` now carries this for every `gcp_*` read
  permission. `gcp_vertex_ai_user` is model access and opens nothing here. Every entry
  has to hold its calls to the project it is for: `{project}` in `base`, in every path, or
  in a `query` value.
  `projects` reads the ledger and the catalogue, with no lease and no Google call: the
  permissions an agent holds on a project and, for each, the services, paths and example
  calls it opens. `read` takes `project`, `service`, `path` and an optional `query`
  object, and sends one GET for one page. The agent trims the answer with `fields=` and
  pages with `pageToken`. `project` is the project id or the integration's id, and may be
  left out by an agent that holds one project. A call is settled in this order, each
  refusal one sentence: the project is one the agent holds; a permission it holds there
  opens the service and the path; the path is plain characters (no `..`, no `//`, no `%`)
  under the service's `base`; and the call is not one that is never sent. Never sent,
  whatever the catalogue says: a path with `:access`, `:decrypt`, `:pull`, `:export`,
  `:signBlob`, `:signJwt`, `:generateAccessToken` or `:generateIdToken`, or ending
  `/authString`; `alt` other than `json`; the query keys `userProject`, `key`,
  `access_token`, `oauth_token`, `callback`, `upload_protocol` and `uploadType`. Then the
  lease is taken, and the same question is asked of the permissions the lease granted
  before each request. A refusal writes a `tool.refused` event, as for AWS.
  A request follows no redirect and reads no proxy setting from the environment. An
  answer is read up to 1 MiB in 30 seconds and only as `application/json`. One that is
  too long for a turn is cut by the tool, with its `nextPageToken` kept. A 401 from
  Google drops the lease and asks once more. A 403 is one answer that says what Google
  said is missing: an API that is not enabled, or an IAM permission the identity behind
  the connection lacks. The token is sent in the Authorization header and is in no
  answer, log line or event, and the line httpx writes for a request is not written for
  these.
  `logs` reads Cloud Logging entries and `metrics` Cloud Monitoring time series, each
  inside a window the tool sets: the last 60 minutes unless asked, a day wide at most,
  and no further back than 30 days for entries and 42 for series. `logs` returns up to
  100 entries a call (50 unless asked) and puts the window around the caller's filter.
  `metrics` returns up to 50 series (20 unless asked) of 120 points, aligned to a step.
  Neither has a path of its own under `read`.
  `tools.load(names, cat)` now hands each toolset the catalogue (`ready(cat)`). With `gcp`
  in `BAB_TOOLS`, an `extra.rest` entry that cannot be used stops the start with one line
  that names the permission and the entry, and so does a catalogue with no `extra.rest`
  at all.

## [0.4.41] - 2026-12-21

### Added

- **The service serves tools of its own, and AWS is the first.** bab mints every cloud
  credential, so a tool that runs inside bab takes the agent's lease in process and the
  credential stays in the service. `BAB_TOOLS` names the toolsets that are on, comma
  separated, none by default; `aws` is the one there is. Each is an MCP server at
  `POST /tools/{toolset}`: one JSON-RPC message a POST, answered as JSON, with no session
  and no stream. It answers `initialize`, `ping`, `tools/list` and `tools/call`, takes a
  `notifications/*` message with 202, and answers any other method with -32601. GET and
  DELETE are 405. Every method needs the agent's own token as a gateway forwards it, the
  way a carried call does (`BAB_PROXY_TOKEN_AUDIENCE`): 401 without one, 501 while no
  audience is set, 404 for a toolset that is not on. The gateway in front says which agent
  sees which tool.
  A tool's lease is the lease `POST /leases` gives: the same grant checks, the same cached
  credential, the same ledger row, marked `via: "tools"`. A lease a tool took is used
  again by the same agent on the same integration for 5 seconds. What a tool will not do
  for the agent is a normal result, `isError: true` with one sentence the model reads, and
  one `tool.refused` event `{agent, toolset, tool, integration, reason}` for the room's
  audit. Each call writes one log line (agent, toolset, tool, integration, operation,
  outcome, milliseconds) and never an argument or an answer. An answer longer than 80,000
  characters is cut, with a note.
  Tool calls run on a thread pool of their own, `BAB_TOOLS_WORKERS` threads (default 8),
  so the health route keeps answering while a vendor is slow. A call that finds every
  thread taken is answered at once with a result that says the service is busy.
  `GET /tools/cards` (console) lists the toolsets that are on as
  `{"cards": [{name, path, card}]}`, each card `{handler, description, required_scope,
  labels, tools: [{name, description, permissions, risk}]}`.
- **AWS as tools: `whoami`, `call`, `operations`, `cloudtrail_lake_query`.** `call` runs
  one AWS API action on an account the agent holds, on the agent's own session, which the
  minter has narrowed to the agent's permissions there. Three things are settled before
  AWS and answered in a sentence: an action on the minter's data deny list
  (`DATA_PLANE_DENY`), an action that returns a credential, and an action that is not a
  read when the lease holds no permission above the read tier (the catalogue's tier
  decides). A session is used only when a session policy narrows it: when none of the
  permissions held lists IAM actions (`extra.iam`), no session is asked for. `account` is
  the integration's id or the 12-digit AWS account id, and may be left out by an agent
  that holds one account. `whoami` with no account lists every account the agent holds
  with its id, name and permissions; with one, it adds the role and session name its
  calls show up as. `operations` lists a service's actions or one action's parameters
  from the SDK's own model, with no lease. `cloudtrail_lake_query` starts one SELECT,
  waits up to 45 seconds and returns up to 200 rows. A session AWS says has ended is
  dropped and asked for once more. With `aws` in `BAB_TOOLS` and botocore not installed
  (the `[aws]` extra), the service stops at start with one line.

## [0.4.40] - 2026-12-21

### Added

- **The service signs what an agent writes.** A vendor shows one author for everything
  written with a room's credential, so a connection can say which fields of which tools
  carry words a person reads. `spec.sign` is
  `{tool: {field: {"before": text, "once": bool} | {"value": text}}}`. On
  `/mcp/{integration}` a `tools/call` for a tool `sign` names goes on with each named field
  of `params.arguments` as its rule says. `before` opens the field with its text, `{agent}`
  replaced by the agent's name, followed by the field's own text with the space around it
  trimmed. With `once`, a field that already starts with that text is left as it is. A field
  that is absent, null or blank becomes the text alone. `value` sets the field, whatever
  was sent. `{agent}` is the only placeholder. A field that is present and not text refuses
  the call: HTTP 200 with a JSON-RPC error (code -32001) under the request's id and a
  sentence naming the tool and the field, and the server is sent nothing. A batch is signed
  call by call and goes on whole or not at all. Signing follows the tool rules, so a call
  they do not open is never signed. Every other method goes on as it came, and so does a
  GET or a DELETE. A signed body goes on as JSON with its own length. A connection with
  `sign` and no `tool_rules` signs and opens every tool as before. `sign` is checked when
  it is saved, in its shape and with `before` and `value` at most 4000 characters, or 422.
  It works for any vendor.
- **The room can replace a connection's rules by themselves.**
  `PUT /integrations/{id}/rules` takes `{"tool_rules": {...} | null, "sign": {...} | null}`
  with the console token, from any actor, the room itself included. The connection's
  `tool_rules` and `sign` become exactly the two given; one that is null or left out is
  removed. Both are checked as `PUT /integrations/{id}` checks them. Every other part of
  the connection stays as it is: the rest of its spec, its ceiling, its parent, its kept
  credential and the leases in hand. One `integration.rules` event records who called and
  the names of the tools the rules mention. A connection that is not there is 404.
- **`GET /integrations` lists each connection's `tool_rules` and `sign`**, as they were
  saved, or null.

## [0.4.39] - 2026-12-20

### Added

- **A connection can say which permissions open which of its tools.** `spec.tool_rules` on
  `PUT /integrations/{id}` is `{"default": [permission], "tools": {tool: [permission]}}`. On
  `/mcp/{integration}` the service holds an agent to the tools its permissions open: a
  `tools/call` goes on when the agent's lease was granted any one of the permissions listed
  for the tool, or any one of `default` for a tool the rules do not name. An empty list is
  nobody. A call that is not open is answered by the service, HTTP 200 with a JSON-RPC
  error (code -32001) under the request's id and a sentence naming the agent, the tool and
  the connection, and the server is sent nothing. A batch goes on whole or not at all.
  Every other method goes on as it came, and so does a GET or a DELETE. The rules are
  checked when they are saved: the two keys in their shape, and every permission one the
  catalogue has for the connection's vendor, or 422. They work for any vendor.

### Changed

- **An Atlassian connection opens no tool until it has `tool_rules`.** Every agent is signed
  in to it as the room's one account, so the rules alone say whose tools are whose. Listing
  its tools and every other method work as before.
- **A carried call asks the server for an answer that is not compressed**
  (`Accept-Encoding: identity`), whatever the caller sent. The answer is passed on as the
  server wrote it.

## [0.4.38] - 2026-12-20

### Added

- **The vendors' own MCP servers can be reached through this service too.** `/mcp/{integration}`
  now carries a connection whose vendor is `amplitude`, `github`, `datadog` or `atlassian`, as
  well as `mcp`. A vendor's server is called at the vendor's own address, whatever the
  connection names: GitHub's, Atlassian's, Amplitude's for the connection's region, and
  Datadog's for the site its keys are for. An `mcp` connection is called at its `url`, as before. The lease is the agent's own, as before, and its
  credential is sent the way each server takes it: a Bearer token for Amplitude and GitHub,
  `DD_API_KEY` and `DD_APPLICATION_KEY` for Datadog, Basic sign-in for Atlassian. A GitHub
  token is for the levels the agent holds, on its own repository set.
- **GitHub has a second lane: `/mcp/{integration}/write`.** The default lane asks GitHub's
  server to read only (`X-MCP-Readonly: true`); the `write` lane does not. Any other lane, or
  `write` on another vendor, answers 404.
- **Atlassian is connected with an account's email and API token**, handed over once in
  `credential` on `PUT /integrations/{id}` and kept in the secret store like an MCP server's
  token. The service signs a carried call in with the pair. It is the room's one account, so
  nothing is leased for it: `POST /leases` and `/leases/for-agent` answer 409 for an Atlassian
  connection.
- **`GET /integrations` says whether a credential is kept** for a connection made with one:
  `credential_kept` is true or false, and null for every other vendor. The credential itself
  is never in an answer.

### Changed

- **A connection with no address to call answers 409 on `/mcp/{integration}`**, with a
  sentence that says so, before any lease is made. It used to answer 403.

## [0.4.37] - 2026-12-19

### Added

- **A connected MCP server can be reached through this service: `/mcp/{integration}`.** A tool
  gateway that speaks plain MCP is given this address as the server's, and passes on the token
  the agent sent it. The service works out which agent that is (`BAB_PROXY_TOKEN_AUDIENCE`
  names the audience the token was made for), leases it the connection's credential exactly as
  `POST /leases` does (same grant checks, same cache, a ledger row marked `via: proxy`), and
  sends the call on to the server with that credential and the agent's name in `X-Agent`. The
  gateway holds no credential and the agent never sees one. Only the MCP headers travel, each
  way. The server is called at `spec.url` exactly as written; a connection that has only
  `address` gets `/mcp` on the end, as before. With the audience unset the route answers 501.
- **A room with no directory names its own admins: `PUT /reviewers`.** With
  `BAB_REVIEWERS_FROM_ROOM=1` the console says who is on the admin and security teams, and the
  two teams become exactly those people. Unset, the route answers 409 and the teams are what
  the directory sync wrote, as today.

### Changed

- **The service waits for OpenFGA when it starts** (up to 90 seconds) instead of exiting when
  the store is not listening yet. On a slow start it used to be restarted two or three times
  before it came up.

## [0.4.36] - 2026-12-16

### Added

- **A probe can pass with a warning.** `POST /probe/{vendor}` may now answer with `warnings`, a list of sentences, beside its usual fields: the connection is good, and something about what it can reach is worth a person's eye before agents use it. Two vendors say one today. **Amplitude** asks its MCP server what the service account can see (`get_amplitude_context`) and warns when that is no project at all: a new service account is a plain member with none, every tool then answers with empty lists, and nothing said why. The answer also carries `projects`, the count. **Google Cloud**, probed with a folder or an organization, warns when it can read the parent and sees no project under it. A warning never fails a probe, and an answer that could not be had (the server did not answer, or answered in another shape) warns of nothing.

## [0.4.35] - 2026-12-16

### Fixed

- **A permission added to the catalogue later can be granted on a connection made before it.** A connection's ceiling was written once, when it was made, from the catalogue of that day. A permission a later release added was above every older connection: an owner could request it, a reviewer could approve it, and the grant was refused with "holds no ceiling", so the agent held nothing new. A ceiling now follows the catalogue: at start, and on each topology push, every connection gains the vendor's permissions it lacks in the tiers its ceiling already carries, and every team gets the matching ceiling. A read-only connection gains new read permissions and never one that changes things; a connection with an empty ceiling stays empty. Each catch-up is in the ledger as `integration.ceiling_caught_up`.

## [0.4.34] - 2026-12-11

### Added

- **Google Workspace: Drive, Docs, Sheets and Slides.** A new service vendor, `gworkspace`, with two permissions: `gworkspace_files_read` ("Read shared files", read tier) and `gworkspace_files_write` ("Change shared files", mutate tier). A lease is an access token for the agent's own Google account (the pattern in `BAB_GCP_AGENT_ACCOUNT`), so what the agent opens is what people share with that address, and Drive's history names the agent. The connection takes no credential. bab asks for the token with its own identity and only with Workspace scopes: a scope that reaches Google Cloud is refused whatever a catalogue names. `GET /identity/gworkspace` answers the address pattern for a console to show each agent's own; `POST /probe/gworkspace` says whether there is anything to mint with. A room with no pattern set answers 409 with the sentence.

## [0.4.33] - 2026-12-07

### Added

- **Cloud Error Reporting.** A new `gcp` permission, `gcp_errorreporting_read` ("Cloud Error Reporting: error groups and their events", read tier, Observability), with the role `roles/errorreporting.viewer`. A GCP lease is a token for bab's service account and carries its whole role pack, so this adds no reach to the token; it gives a tool gateway a permission to check before it offers Error Reporting reads, and puts them in the room's picker.
- **An MCP server whose app issues its own tokens gives each agent a token of its own** (#119). A `mcp` connection now says how bab signs in to it: `spec.sign_in` is `token` (the fixed bearer, and the default, exactly as before), `identity` (bab's own signed identity, nothing kept) or `client_secret` (`credential` is `{"client_id", "client_secret"}`). For the last two, each lease is one exchange at the app's `spec.token_url`: a form with `grant_type=client_credentials`, the agent's name in `agent`, `scope` of `read` or `read write`, and the server's address in `resource`. The app answers `{"access_token", "expires_in"}`; the lease ends half a minute before the token does. A token that lives longer than 900 seconds, or does not say when it ends, is refused in a sentence. `GET /identity/mcp` answers `{"issuer", "subject", "email", "audience"}`, what an app's owner writes into the rule that trusts the room (409 when bab has no signed identity). `POST /probe/mcp` tries the exchange with `scope=read` and no agent before anything is saved. `POST /leases/catalog` on such a connection is that same read exchange, kept until it nears its end. A save that changes the sign-in, the token address or the server ends the leases in hand.
- **A room can ask that a reviewer never approves their own access request** (#121). Optional and off by default: with `BAB_REVIEWER_NOT_REQUESTER=1`, an approval by the person who raised the request is skipped with a sentence and the request stays pending for another reviewer. A denial of one's own request still lands.
- **Upgrading.** One new permission name, so the authorization model is written again at start (a deployment that pins `BAB_FGA_STORE_ID` writes the new model itself, before the upgrade). Grant `roles/errorreporting.viewer` to bab's service account, and to the `service_account` of any GCP connection that names one, on the projects the room lends. Without it, an agent holding the permission gets a valid lease and Google answers 403. The Error Reporting API must also be enabled in the project Google checks for the call.
- **Upgrading, app tokens.** Nothing to set for a room that does not use them. `token_url` and `resource` must be https (plain http only for this machine or a name inside the cluster). `BAB_IDENTITY_TOKEN_FILE` is optional and unset by default: a deployment that mounts bab's signed identity as a file names it there; unset, bab asks its metadata server for an identity token per app.

## [0.4.32] - 2026-12-04

### Added

- **A release tag publishes the package to PyPI.** `release.yml` has a `pypi` job that uploads the same wheel and sdist the GitHub release carries, built and checked (`twine check --strict`, the tag's version in the file names) by the release job, to `tenish-bab` by Trusted Publishing, after the image and the GitHub release. Before this, a version reached PyPI only when someone uploaded it by hand.

### Fixed

- **A `datadog_logs_read` lease can search logs through Datadog's hosted MCP server.** The key carried `logs_read_data` only. Datadog's REST logs API accepts that, but the MCP server's log tools (`search_datadog_logs`, `analyze_datadog_logs`) refuse it with 403 `Missing required permissions: logs_read_index_data.` The permission now grants `logs_read_data` and `logs_read_index_data`. It stays read-only, but it now reads every log index the service account can see (Datadog: "Read logs from any index"), not only those a restriction query allows. Nothing to do on upgrade: no permission name changed, so the authorization model is the same.
- **A fresh `pip install` of the service starts.** `opentelemetry-api` 1.46.0, released 2026-12-04, changed `get_logger`, and FastAPI 0.165 fails every request with it (`TypeError: get_logger() takes 1 positional argument`). The `service` extra holds `opentelemetry-api` below 1.46 until a FastAPI release works with it. The image was not affected: it installs from the lock file, which has 1.45.2.

## [0.4.31] - 2026-12-02

### Added

- **A room can connect any MCP server.** A new vendor, `mcp`, is one connection per server: the row's id is the room's name for it, its `spec` carries what the room and the tool gateway need (the server's URL, which tools change things), and bab reads none of it. Two permissions cover every server, `mcp_tools_read` ("Use its read tools", read tier) and `mcp_tools_write` ("Use every tool", mutate tier), and a grant is on one connection: an agent that holds a level on one server holds nothing on another. A lease carries `{"token": <the connection's bearer token>}` for an hour. The server sees the connection, not the agent; the gateway is what holds the agent to the tools its level allows, and the lease's note says so.
- **Amplitude.** A new vendor, `amplitude`, with one permission, `amplitude_read` ("Read and query analytics"). The connection is an Amplitude service account (`client_id`, `client_secret`) and a `spec.region` of `us` (the default) or `eu`. A lease exchanges the service account for a read-only token at Amplitude's token endpoint for that region and carries `{"token": ...}`; it ends when the token does, a minute early, or at the hour, whichever is sooner. `POST /probe/amplitude` with `client_id`, `client_secret` and `region` tries the exchange before anything is saved, and a refusal is Amplitude's own sentence with the secret taken out of it.
- **A connection can carry a credential of its own.** `PUT /integrations/{id}` takes an optional `credential` (a map of strings), for a vendor whose minter keeps one: `{"token"}` for `mcp`, `{"client_id", "client_secret"}` for `amplitude`. It is a reviewer's to hand over. It goes to the room's secret store and nowhere else: not the ledger, not an event (the `integration.put` event says `credential: kept`), not a log line, not an answer (the answer says `credential_kept`). A PUT without one leaves the kept credential alone; a PUT with one ends the leases that carried the old one, so the next lease carries the new. DELETE forgets it. A credential for a vendor that keeps none, or in the wrong shape, is a 422 that names the fields and never a value; and a refused request body is no longer repeated back in the 422, on any route.
- **`POST /leases/catalog`: the gateway's token to list a connection's tools with.** The tool gateway's pod identity only, like `POST /leases/for-agent`. The body is `{"integration"}` and the answer `{"integration", "vendor", "token", "expires_at"}`: the connection's bearer for `mcp`, a read token for `amplitude` (one exchange, kept until it nears its end). No agent is named and no grant is read, because listing what a server offers is not using it; nothing is written to the ledger. 404 for a connection that does not exist, 501 for a vendor with no such token, 409 when the connection has no credential kept.
- **Upgrading.** Connection credentials use the key store's four `BAB_SERO_*` settings and a path and a Secret of their own: `apps/bab/connections`, delivered as the Secret `bab-connections`, read back at `BAB_CONNECTIONS_DIR` (default `/etc/bab/connections`). Mount that Secret there with `optional: true`; it does not exist before the first credential is kept, and bab needs the mount only after a restart. With the four settings unset a PUT that carries a credential is refused in one sentence (409) and nothing is saved. The catalogue has three new permission names, so the authorization model is written again at start (a deployment that pins `BAB_FGA_STORE_ID` writes the new model itself, before the upgrade).

## [0.4.30] - 2026-12-02

### Fixed

- **A topology push no longer fails on a connection made under an older catalogue.** When a team first appears, the push gives it the ceiling every connected integration already has. A connection made before a permission was dropped from the catalogue still named it, the store refused that one tuple, and the whole push failed with a 500, after the agents had already been moved to their new teams. Those teams were left with no ceiling, so new access for their agents was refused. It never showed while every agent was filed under one team. The push now skips a permission the catalogue no longer has, and a write the store refuses answers 503 like every other store failure.
- **The arm64 image carries arm64 tools.** `fga` in the arm64 image were the amd64 builds, up to 0.4.29: the Dockerfile gave the target architecture a default, and that default replaced the value the builder sets. They ran only where the machine could emulate amd64.

### Changed

- **A release builds faster.** The arm64 half of the image is built on an arm64 machine, where it was built under emulation.

## [0.4.29] - 2026-11-24

### Fixed

- **Google Cloud's log names the agent on a connection with no service account of its own.** 0.4.28 asked through the agent's account only where the connection named a `service_account`; a project connected under an organization names none, so its leases were bab's own token and the log named no agent. Such a lease is now asked for through the agent's account and back to bab's own (bab, the agent, bab): the same roles, and `serviceAccountDelegationInfo` carries the agent. It needs the agents' accounts, or a group they are in, to hold Service Account Token Creator on bab's own account. Where that grant is missing, the lease is bab's own token as before and its note says the log does not name the agent.

## [0.4.28] - 2026-11-24

### Added

- **Google Cloud's own log names the agent.** With `BAB_GCP_AGENT_ACCOUNT` set to the pattern of each agent's service account (`agent-{agent}@<project>.iam.gserviceaccount.com`), a lease on a connection that names a `service_account` is asked for through the agent's account, and Cloud Audit Logs record that account on every call made with the token (`serviceAccountDelegationInfo`). bab needs Token Creator on the agent's account, and the agent's account needs it on the connection's. Where Google refuses the chain bab asks directly, as before, and the lease note says the cloud's log does not name the agent. Unset, nothing changes (#93).

### Changed

- **`.gitignore` opens with a block shared by every tenish repo** (keys, env files, local databases, Terraform state, editor folders), with this repo's own lines under it.

## [0.4.27] - 2026-11-23

### Changed

- **Licence: MIT.** The project moves from AGPL-3.0-or-later to MIT, with the agreement of every contributor (tenishai/agora discussion 69). Releases already published keep the licence they shipped under.
- **CI runs on GitHub-hosted runners, behind one `ci` check.** The `CI_RUNNER` variable is gone: every job names a hosted image. A last job, `ci`, needs every other job and is the one check the branch rules require, with `dco` (tenishai/agora discussion 71). CI also pins its actions by commit, reads the repository with a read-only token, and checks the architecture cards. New: `CODEOWNERS` and weekly Dependabot updates for actions and Python dependencies.
- **Community files.** A code of conduct, issue templates (bug, feature, question) and a pull request template, the same as the sibling projects.
- **A release checks what it ships.** A pushed tag now runs all of CI on the tagged commit, then builds the image and refuses to publish it when it does not start, when a Python package in it has a licence we cannot ship (`scripts/check_licences.py`), or when it has a high or critical vulnerability that has a fix (`.grype.yaml` says what the scan leaves out). The published image carries an SBOM and build provenance; the release carries the wheel, the sdist, the SBOM and `SHA256SUMS`, with its notes taken from this file. The OS package upgrade in the image runs again on every release instead of coming out of the build cache. `RELEASING.md` is how to cut one.

### Fixed

- `bab serve` ignores the `BAB_PORT=tcp://<ip>:<port>` Kubernetes injects for a Service named bab, and listens on 8080. It used to take that Service's port, so a Service on 80 in front of the container moved bab to 80 and every probe on 8080 was refused.

## [0.4.26] - 2026-11-20

### Added
- **A repository set can be every repository, for Read alone.** An agent that reads code across
  an organization had to have every repository picked by name, and a new repository waited for
  someone to add it. A child of a service connection may now say `all_repositories: true`: the
  token is an installation token with no repository list and only the read tier's permissions.
  Nothing on such a set can change a repository:
  - a level beyond Read is refused when it is asked for, and again when it is decided;
  - a set that holds or awaits more than Read cannot become every repository, whoever writes it;
  - the minter mints from the read-tier permissions alone, whatever the row says.

  It is only ever an agent's set under a service connection, never the connection itself (every
  child would inherit it) and never beside a list (422 either way). A lease on such a set carries
  Read alone and names only that as granted.

  An owner picks it as they pick repositories. Once the set carries a grant, every repository
  widens it, so it waits for a reviewer as a `repositories` request with the proposal
  `{"all": true}`. Back to named repositories is a narrowing and lands. `GET /integrations`
  says `all_repositories` on each row, and the answer to a write says it back.

## [0.4.25] - 2026-11-16

### Changed
- **An agent keeps one Datadog application key, where bab has somewhere to keep it.** A lease
  was a new application key, so Datadog recorded a key made and a key deleted every hour for
  every agent, and told the service account's owner each time. Datadog's keys do not expire,
  and the hour was always bab's: the lease. So with a key store configured (below), an agent
  has one key per Datadog connection, named `bab-<agent>`, and each lease on everything it
  holds there hands out that same key. Nothing else about a lease changes: it is an hour, it
  is a row in the ledger, and when it runs out the next call asks for another. The key is
  deleted, and the next one made with the new scopes, when what the agent may do there
  changes: a permission approved, a grant revoked or lapsed, the agent removed, Datadog
  disconnected. A revoke still deletes the key in the agent's hand at once. A key Datadog
  refuses to delete at that moment is never handed out again. Every kept key is checked
  against the ledger after a lease is given (any agent's lease, at most every five minutes,
  after the answer is sent, so a slow Datadog never slows a lease) and on `POST /sweep`: one whose delete was
  refused, or that carries a scope its agent no longer holds because a grant ran out while
  the agent was not asking, is deleted then. A
  lease that names its permissions (`permissions` on `POST /leases`) still gets a key of its
  own, deleted with the lease. The wait for Datadog to accept a new key (below) is now paid
  once per key, not once an hour.

  Without a key store nothing changes: a key per lease, as before. bab does not keep a
  secret in its ledger, and a key held only in memory would be remade for every agent at
  each restart, with the old ones left behind.

### Added
- **A key store: bab keeps a vendor key in the room's secret store (sero).** Four settings
  turn it on, all or none: `BAB_SERO_URL`, `BAB_SERO_AUDIENCE` (the audience sero's machine
  lane pins to bab's own identity; it needs one of its own, not another caller's),
  `BAB_SERO_NAMESPACE` (the namespace that caller is pinned to) and `BAB_SERO_ACTING_EMAIL`
  (the address sero records beside each write; no person is behind these writes, so name the
  service's own). bab writes each agent's key as one value at `apps/bab/datadog-keys`
  (`BAB_SERO_APP` renames the application) and asks sero once to deliver that path to its own
  namespace as the Secret `bab-datadog-keys`, re-read every minute. sero never returns a
  value, so bab reads its keys back from that Secret, mounted at `BAB_DATADOG_KEYS_DIR`
  (default `/etc/bab/datadog-keys`; mount it `optional: true`, it does not exist before the
  first key). bab only needs the mount after a restart. A key read from it is checked with
  Datadog once before it is handed out, because the mount lags a delete by about a minute.
  A key the store would not take is used for its one lease and deleted with it. bab tells
  sero the namespace it runs in when it asks for the delivery, and asks again (at most once
  a minute) whenever the store holds a key the mount does not show, so a delivery that was
  refused once does not leave a kept key out of reach.

  An agent never has two kept keys. Only its record knows a kept key's id, so a second one
  would leave the first in Datadog for good. Datadog itself keeps one application key per
  name on a service account (a second create answers 409; measured). So whenever bab cannot
  tell whether a kept key is already standing, the lease gets a key of its own, deleted
  with the lease, and the log says why once: after a restart until the mount shows the
  store's record, while the store does not answer, while Datadog will not say whether a key
  read back is still there, and when Datadog already has a key under that name that bab
  does not hold. A connection moved to another service account deletes the kept keys on the
  old one while its management key still can, and names them in the log when it cannot. An
  agent with a dot in its name gets a key per lease.

  Limits. One bab process, as the lease cache already assumes. A kept key is checked
  against the ledger only when some lease is asked for, or on a sweep. A key under an
  agent's kept name that bab does not hold has to be deleted in Datadog by a person; the
  log names it. Two rooms that mint on one Datadog service account and each have an agent
  of the same name share that agent's kept name, and the second room's agent gets a key per
  lease.
- **A lease is checked against the grants again once it is recorded.** A revoke or an
  approval that landed while the credential was made found no lease to end, and the one
  made a moment later carried what had just been taken back (for a kept Datadog key, for as
  long as the key was kept), or was a key the approval had just deleted. Now the grants, and
  for Datadog whether the key is still one to hand out, are asked again after the lease is
  recorded; a change from then on finds the lease and ends it. When the answer changed the
  lease is ended at once and refused (409, "no lease: access changed while this lease was
  made; ask again"), and the ledger records `lease.failed`.
  When the store cannot answer the second check the lease is refused with 503. This holds
  for every vendor.

### Fixed
- **A Datadog lease is not handed out before Datadog accepts its key.** Datadog refuses a new
  application key for a moment after it creates it: measured from the service's own pod, five
  keys of five answered 403 for 0.7 to 1.8 seconds after the create returned (3.1 in a later run), then 200, and
  never 403 again. A lease handed out inside that moment failed the agent's first call, and
  read as a missing permission. The minter now reads with the new key until Datadog answers
  200, then hands it out. The read is one the key's own scopes allow (`monitors_read`,
  `events_read` or `timeseries_query`); a key that carries none of those is held for 2.5
  seconds instead. The wait is bounded at 6 seconds. A key Datadog still has not accepted by
  then is handed out anyway, with a note on the lease and a warning in the log, so a slow
  Datadog never costs an agent its lease. A Datadog lease request now takes 1 to 3 seconds
  longer the first time in each hour; a caller that waits less than that on a lease should
  wait longer.
- **Two Datadog keys made for one agent in the same minute no longer collide.** A key made
  for one lease is named for its agent and the minute, and Datadog refuses a second key
  under a name. The second now carries a short suffix.

## [0.4.24] - 2026-11-16

### Added
- **Okta in the room catalogue.** A new service vendor, `okta`, with two levels:
  `okta_directory_read` (read tier, label "Look up people and groups") and
  `okta_access_write` (mutate tier, label "Change group membership and assignments").
  Nothing is minted for it: a room holds one API token for the org and its gateway opens
  the matching tools only to an agent granted the level. The token's own admin role in
  Okta is the outer wall.

## [0.4.23] - 2026-11-13

### Added
- **The room allows its own default.** A room that gives a newborn agent Read on its own
  repository asks for it as itself, with nobody there to click yes, and `POST /requests/decide`
  took an admin or security reviewer from every caller, so the default never landed. One
  caller on no team may now approve: the room, whose actor is `room@<BAB_ROOM>`
  (`Settings.room_actor`; no new setting), and only its own default. Every request in the batch
  must be pending, a level request (not a pick of repositories), raised by that same actor,
  made only of permissions the catalogue marks `room_default`, and on an agent's repository
  set: a child of a service connection that names its repositories, never the connection
  itself. Anything else in the batch, a denial included, refuses the whole batch with the 403
  every non-reviewer gets. The grant's `granted_by`, the request's `decided_by` and the
  `request.decided` event name the room, and the event carries `room_default: true`.
- **`room_default` in the catalogue.** An action may carry `room_default: true` (read tier
  only; anything else is a catalogue error). The room's catalogue sets it on
  `github_repos_read` and nothing else. `GET /catalogue/{vendor}` carries it on every
  permission.
- **`DELETE /agents/{agent}`: the room says an agent is gone.** Nothing removed what a
  departed agent held: its repository set, its grants on other integrations and its pending
  requests stayed behind, and a later agent of the same name would have inherited them. Like
  the topology, this is the room's own fact: the console token is the authority and the actor
  is recorded. It answers 409 while the topology still lists the agent. Otherwise it revokes
  every active grant the agent holds on any integration and deletes the tuples, ends the
  credentials it has in hand where the vendor allows, withdraws its pending requests, removes
  its repository set (`<connection>-<agent>`) and its `agents` integration with the grants on
  it, and writes one `agent.removed` event. A set another agent still holds a level on, or is
  waiting for one on, is kept and named under `kept`. The answer is
  `{agent, grants_revoked, requests_withdrawn, integrations_removed, tuples_deleted,
  leases_ended, removed, kept}`; calling it again answers zeros.

### Fixed
- **A missing integration is 404 whoever asks.** `DELETE /integrations/{id}` ran the reviewer
  gate before looking for the row, so a caller on no team got 403 for a row that was not
  there and could not tell "already gone" from "not yours". A row that exists still takes a
  reviewer (or is an `agents` row).

## [0.4.22] - 2026-11-12

### Fixed
- **An agent's owner can pick its repositories.** `PUT /integrations/{id}` took an admin or
  security reviewer for every vendor but `agents`, so a console that lets an agent's owner pick
  the repositories the agent may reach (a set under the GitHub connection) was refused for
  anyone not on those teams. A caller on no team may now write that one shape: a child of a
  service connection whose spec names its `repositories`, for a vendor whose credential is
  narrowed by them (GitHub). Picking grants nothing; the level is still asked for and decided
  by a reviewer, who sees the set. An empty set stays a reviewer's (it would be the whole
  connection), and of such a write the repositories alone are taken: an existing set keeps its
  ceiling and the rest of its spec, a new one starts with the repositories only.
- **Naming the `agents` vendor no longer opens another vendor's row.** Any actor may write an
  `agents` integration, and the check read the vendor from the request, so a caller on no team
  could re-describe any integration as an `agents` one and then delete it. The lane is now for
  rows that are, or are about to be, `agents` rows.
- **Disconnecting an integration takes back what waited on it.** Requests still pending on a
  deleted integration are marked `withdrawn`, so none can be approved onto a row that later
  takes the same name.

### Added
- **A repository added to a set that carries grants waits for a reviewer.** Once an agent
  holds a level on its set, or has asked for one a reviewer has yet to decide, an owner's pick
  is split: what it removes leaves the set at once, and what it adds becomes one request of
  kind `repositories` (`proposal: {added, removed}`; `permissions` the levels held or asked
  for on the set, read again each time the request is listed and frozen when it is decided, so
  the reviewer sees what the new repositories would be reached with). The `PUT` answers 202 with the set as it stands and the request under
  `pending`; picking again replaces what waits, and saving the set without the addition (or a
  reviewer writing the set) marks it `withdrawn`. `POST /requests/decide` applies an approved
  one to the set; a denial leaves it. `GET /requests` rows carry `proposal` (null on a
  permission request). The `requests` table gains a `proposal` column at boot.
- **A changed set reaches the agent on its next call.** Writing a set that carries grants, or
  approving an addition to it, drops the credential cached for it, so the next lease is minted
  for the new set instead of the old one being handed out until its hour ran out.

## [0.4.21] - 2026-11-12

### Fixed
- **A new grant replaces the credential in hand.** Approving a request now ends what the agent
  holds on that integration, the way a revoke always has (Datadog deletes the key; the cached
  credential is dropped), and the decide answer carries `leases_ended`. Before, a credential
  minted with two permissions stayed in use beside a grant of two more: an agent granted
  metrics a few minutes after its first Datadog call kept answering 403 until the hour ran out.
  A tool gateway that holds a lease for its whole hour still has to ask again to see the new
  one: `POST /leases/for-agent` answers the lease in hand while the grants stand, so asking
  every few seconds is cheap.

## [0.4.20] - 2026-11-09

### Changed
- **Google Cloud discover** no longer probes each project after the tree search: `projects:search`
  lists only what bab's identity may read, so every project it returns is reachable by
  construction. Probing 737 projects one by one took minutes and tripped Resource Manager's
  rate limit, which marked readable projects "not granted" in the console. AWS discover still
  probes each account through the hub (that is the only way to know the spoke role exists).

## [0.4.19] - 2026-11-09

The Google Cloud tree is read in two searches, not two calls per folder: the 0.4.18 walk of
a hundred-folder tree hit Resource Manager's rate limit and held bab's workers until its
liveness probe killed the pod.

### Changed
- **`GcpMinter.list_accounts`** reads `projects:search` and `folders:search` once each (paged)
  and assembles the tree under the parent itself; a project whose folders bab cannot see is
  left out. A 429 or 5xx is retried after 1, 2 and 4 seconds, then refused with Google's
  sentence. The answer is kept two minutes per parent and one read runs per parent at a
  time, so a console that asks twice does not ask Google twice. `GCP_TREE_DEPTH` and
  `GCP_TREE_FOLDERS` are gone with the walk.

## [0.4.18] - 2026-11-09

A Google Cloud folder's projects, the whole tree down, so a console can offer them for
picking instead of connecting every project the identity can read (tenishai/kobo, the
project picker).

### Changed
- **`GcpMinter.list_accounts`** walks the tree under a folder or organization: Resource
  Manager v3 `folders.list` and `projects.list` per folder (both in roles/browser), at most
  `GCP_TREE_DEPTH` (10) folders down and `GCP_TREE_FOLDERS` (500) folders in all, deleted
  folders never entered, active projects only. Each project now carries `project_number`,
  `folder` (the resource it sits in) and `folder_path` (the display names of the folders
  between the connected parent and the project, the parent excluded), and the list is sorted
  by that path, then by name. `GET /integrations/{org}/accounts`, `POST
  /integrations/{org}/discover` and a parent probe (`projects` count) answer for the tree.
  Nothing changes for AWS.

### Added
- A deploy contract: `gojira.yaml`, `k8s/base` (bab's service account and OpenFGA, pinned by digest, migrating its Postgres schema before every start) and `k8s/cluster/tokenreview.yaml`, so Gojira, or the stack installer's published-image path, deploys bab and its store together. The Datadog and GitHub minters load as optional env Secrets; an install without one runs without that vendor.
- The room catalogue's first Atlassian writing level, `atlassian_jira_issues_write` (mutate tier, label "Write issues"): create and edit issues, add comments and move issues between statuses. A room's gateway opens the matching tools only to an agent granted it.

## [0.4.17] - 2026-11-02

The room's Models pane: which chat models each connected cloud offers, so an admin ticks the
ones New agent shows (tenishai/kobo#405, section C).

### Added

- **`GET /integrations/{integration}/models`** (console auth, admin or security team, the
  discover route's gate): the chat models a connected cloud offers, listed with the identity
  the probes use. The answer is `{"integration", "provider", "models", "fetched_at"}` with
  `provider` `vertex_ai` or `bedrock` and a row `{"id", "label", "publisher", "family",
  "stage", "via"}`. A Google Cloud row lists Vertex AI's publisher models (google and
  anthropic) from the global endpoint, the one that lists them, billed to the row's Vertex
  project (`spec.models.project`, then `spec.identity.project`, then `spec.project`) through
  `x-goog-user-project`; `location` (default global, or the row's `spec.models.location`)
  is checked and kept for the console, since the listing has no location. Kept: launch stage
  GA, or PUBLIC_PREVIEW only when a family has nothing GA; no `supportedActions` (every
  current Gemini row) or a generate-type one among them (deploy- or notebook-only rows go); a
  chat text name (embedding, imagen, veo, tts, gecko, bison, codey and the image, video,
  speech, transcribe and translate names go). `id` is the bare name (`claude-sonnet-4-6`), `via`
  null. An AWS row lists Bedrock's models in `region` (default us-east-1) through its role,
  assumed briefly with no policy the way a probe does (through the hub for an account under
  an organization): `ListFoundationModels` cut to output TEXT, lifecycle ACTIVE, a chat name
  and ON_DEMAND (`id` = the model id, `via` on-demand) or INFERENCE_PROFILE (`id` = the
  region's system profile from `ListInferenceProfiles`, `us.<modelId>` in us-east-1, `via`
  inference-profile; no profile, dropped). `family` is a best-effort grouping from the name
  (claude, gemini, llama, nova, ...), `label` a readable name. A vendor that is not a cloud
  with models is 501; an organization row with no role, or a Google Cloud row naming no
  Vertex project, is 409; the vendor refusing is 502 with its own sentence. The pure filters
  live in `bab/service/models.py`; `GcpMinter.list_models` and `AwsMinter.list_models` make
  the vendor calls.

## [0.4.16] - 2026-11-02

### Fixed
- The Vertex AI probe at connect lists the project's own models (`projects/{p}/locations/{l}/models`) instead of the publisher catalogue under a project, which Google answers with 404; every Google Cloud connect with the models tick failed on it.

## [0.4.15] - 2026-11-01

Google Cloud, the way the room's cloud-access design describes it: bab's own identity is
granted, a lease is a token for it (kobo `docs/superpowers/specs/2026-10-25-cloud-access-design.md`,
"GCP, the way Wiz does it").

### Added

- **Google Cloud minter.** A `gcp` integration is a project (`spec.project`, kind `account`),
  flat or under an organization row that names a folder or organization (`spec.parent_resource`
  = `folders/<n>` or `organizations/<n>`, kind `org`). An admin grants bab's own service account
  the role pack on the project, folder or organization; a lease is then a fresh access token for
  that identity from the metadata server (workload identity, the same source as the AWS web
  identity token), capped at the token's own expiry and the hour. When the project's spec names
  a `service_account`, bab impersonates it instead (`generateAccessToken`, `cloud-platform`
  scope, lifetime at most an hour) and the lease carries that narrower identity's roles. The
  credential is `{gcp_access_token, gcp_project}`; the note says `access token for <who>;
  narrowing is bab's check only, the token carries the role pack`, because Google has no
  session policy and the console must say so. `end` is a no-op: Google cannot recall a token.
  `GET /identity/gcp` is bab's service account (`email`, `subject` = its unique id);
  `POST /probe/gcp {project, service_account?}` mints once and reads the project with Resource
  Manager (a 403 is one sentence naming the identity and the project; `{parent}` instead asks
  whether bab can list a folder's or organization's projects; `vertex_location` then lists Vertex
  AI's publisher models there with the same token, `vertex: {location, ok}` in the answer or a
  502 saying the identity cannot reach Vertex AI in that location; the Vertex URL is built by bab
  from the location and the project, and a `vertex_url` in the body is accepted but never
  fetched, since the probe presents a token for bab's identity); `GET /integrations/{org}/accounts`
  and `POST /integrations/{org}/discover` list the active projects directly under the folder or
  organization and mark the ones bab's identity can already read. Nothing is mounted or stored.
- **`gcp_vertex_ai_user`** in the room catalogue (tier read, group AI, label "Use Vertex AI
  models", `roles/aiplatform.user`): the role pack for a project that also serves models
  includes it. The other 23 Google Cloud rows are unchanged.

### Changed

- **`POST /probe/{vendor}`, `GET /integrations/{org}/accounts` and `POST /integrations/{org}/discover`
  take every vendor's shape.** The probe body carries every vendor's fields (`role_arn`,
  `audience`, `hub_role_arn`, `external_id` for AWS; `project`, `service_account`, `parent` for
  Google Cloud) and each minter is handed the ones its `probe` accepts; a field it requires and
  did not get is a 422 naming it (an AWS probe without `role_arn` was a 409 before). An
  organization's accounts are listed with the vendor's own parent (`hub_role_arn` for AWS,
  `parent_resource` for Google Cloud) and discover probes each account the vendor's way: the
  AWS lane still builds `arn:aws:iam::<account>:role/<role_name>` and needs the organization's
  external id; the Google Cloud lane probes `project=<id>` and needs neither. A vendor whose
  minter lacks the method still answers 501. `GET /integrations` rows carry `project` and, on an
  organization, `parent_resource`.

## [0.4.14] - 2026-11-01

### Fixed

- **A GitHub lease narrowed to a repository set works when the console stores full names.**
  GitHub's installation-token API narrows by bare repository name; a set stored as
  `owner/name` (the room's picker) was sent through as is and GitHub answered 422
  "repository does not exist" on every lease. The minter now drops the owner.

## [0.4.13] - 2026-11-01

The room's audit reads what agents did with their connections (tenishai/kobo#371, section 3).

### Added

- **`GET /events`** (console auth): the ledger's events, newest first, with `since`, `until`
  (exclusive), `kind` (repeatable or a comma list), `agent` (reads `detail.agent`) and `limit`
  (default 200, at most 1000). A row is `{"id", "at", "kind", "actor", "detail"}`. A mint
  still writes no event; a console reads mints from `GET /leases`.

### Changed

- **Every `lease.refused` and `lease.failed` row names the agent and the integration in
  `detail`**, with the `permissions` asked for and a `reason` (`not granted`, the borrowing
  sentence, or the minter's). A lease the agent holds nothing for, and one asked for
  permissions it does not hold, are now recorded as `lease.refused` too (they were a bare 403);
  a 202 with permissions waiting for approval is not a refusal and writes nothing.

## [0.4.12] — 2026-11-01

GitHub as three levels, a repository set per agent under the one connection, and a lease
that finds it (tenishai/kobo#365, section "bab").

### Changed

- **The GitHub catalogue is three nested levels.** `github_repos_read` ("Read": code, issues,
  pull requests, checks and workflow runs), `github_pulls_review` ("Review pull requests":
  Read plus `pull_requests: write`) and `github_pulls_write` ("Open pull requests": Review plus
  `contents: write`). Each level's app permissions are a superset of the one before.
  `github_actions_read` is folded into Read; `github_repos_delete` is gone. A catalogue row
  may now carry a `label`, and `GET /catalogue/{vendor}` returns it on every permission
  (`null` where a row has none) so a console can show a name instead of the identifier.
- **A child may hang under a service connection.** `PUT /integrations/{id}` accepts a
  `parent` that is an organization (as before) or a service connection with no parent of its
  own, one level deep; a parent that itself has a parent is a 422, and the vendor must still
  match. Children keep kind `account`, so `GET /integrations` lists a repository set
  (`github-<agent>`, spec `repositories`) under the `github` connection the way a spoke lists
  under its hub; the listing now carries `repositories` too. Disconnecting a parent with
  children stays a 409.

### Added

- **A lease asked for by the parent's name lands on the agent's own child.** `POST
  /leases/for-agent` (and the agent's own `POST /leases`) with an integration the agent holds
  no active grant on, which is the parent of exactly one child the agent does hold a grant on,
  leases that child: the minter narrows the token to the child's `repositories`, the row and
  the live cache are the child's, and the response says `resolved_from`. Two or more such
  children are a 409 that names them; no grant anywhere is the existing 403. The gateway asks
  for `github`; the agent's repository set is `github-<agent>`.

## [0.4.11] - 2026-10-31

The release of the GitHub minter. 0.4.10 was tagged on a commit that still declared
0.4.9, so the tag guard refused it and no image was published; 0.4.11 is the same code
with the version declared.


## [0.4.10] - 2026-10-31

### Added

- **GitHub minter** (#49, kobo#338 vendor 1). A lease on a `github` integration is a GitHub App
  installation token narrowed to the union of the granted permissions' `extra.permissions`
  (write wins over read per permission) and, when the connection's spec names
  `repositories`, to those repositories; it lives at most an hour on GitHub's clock, so bab
  keeps no handle and `end` is a no-op. bab reads the app id, one installation id, the
  private key and an optional API URL on every call from the mounted Secret
  (`BAB_GITHUB_DIR`, default `/etc/bab/github`) or the environment, as the Datadog minter
  does. `GET /identity/github` names the app; `POST /probe/github` reads the installation,
  mints a metadata-only token and counts the repositories it can see. The catalogue's GitHub
  rows now carry the app permissions each needs, plus a new `github_actions_read`.


## [0.4.9] - 2026-10-30

### Changed

- **Every Datadog lease can be used through Datadog's MCP server.** The scoped application key a lease mints now carries `mcp_read` next to the granted permissions' scopes, and `mcp_write` as well when a granted permission is a mutate; Datadog's hosted MCP server admits a key only with those, on top of the resource permission each tool needs. The resource scopes still decide what the key may touch, so a read-only lease stays read-only there too. A lease whose permissions name no scope is still refused. The service account's own role must hold `mcp_read` (and `mcp_write`) for a key to carry them, and the organization must have MCP Access enabled; both are the console's connect instructions.

## [0.4.8] - 2026-10-30

### Fixed

- **The Datadog minter reads its configuration on every call, from a mounted Secret.** It read `DD_SITE`, `DD_API_KEY`, `DD_MGMT_APP_KEY` and `DD_SERVICE_ACCOUNT_ID` from the environment at boot, so before a restart Datadog was absent (`501`) and after one it held stale keys for good; a console that writes the Secret on connect and probes at once was refused and undid its own connect. Now the minter is always registered and resolves those four values per call from the files of the same names under `BAB_DATADOG_DIR` (default `/etc/bab/datadog`, one file per Secret key, trailing newline stripped), each falling back to the environment variable of the same name. Nothing configured answers `409` with `Datadog is not configured on the permission service yet: connect it under Admin > Integrations` on `POST /probe/datadog` and `GET /identity/datadog` (a lease keeps its lane: `502 no lease: <that sentence>`, recorded as `lease.failed`); a service account id without both keys is refused the same way at call time, no longer a boot failure. A connect, a key rotation or a disconnect takes effect on the next call, no restart.

## [0.4.7] - 2026-10-30

### Added

- **Datadog leases: a scoped application key per lease, deleted when the lease ends.** A `DatadogMinter` is registered when the bab pod names a service account (`DD_SERVICE_ACCOUNT_ID`, with `DD_API_KEY`, `DD_MGMT_APP_KEY` and `DD_SITE`, default `datadoghq.com`). A lease creates an application key on that service account named `bab-<agent>-<yyyymmddhhmm>`, scoped to the union of the granted permissions' `extra.scopes`, for at most an hour; the credential is `{dd_api_key, dd_app_key, dd_site}`, the handle the key id. Every Datadog permission in the room catalogue now carries its scopes (`monitors_read`, `metrics_read` + `timeseries_query`, `logs_read_data`, ..., `monitors_write` for the one mutate). A lease whose permissions name no scope is refused: an unscoped key would be the whole service account. `GET /identity/datadog` is the service account; `POST /probe/datadog` creates and deletes a key named `bab-probe` (the body's `role_arn` may be omitted, or carry the service account id for bab to confirm). Without `DD_SERVICE_ACCOUNT_ID` nothing changes: a Datadog lease still answers 501.
- **The tool gateway may lease for the agent it is serving.** `POST /leases/for-agent` `{agent, integration, permissions?, task?}` takes the gateway's own pod identity (the same TokenReview path agents use; `BAB_GATEWAY_SERVICE_ACCOUNT` = `<namespace>/<service account>`, e.g. `liminal/liminal`), refuses every other identity with 403 (501 while no gateway is named), and then runs exactly the checks `POST /leases` runs for the named agent, sharing its live credential. The lease row and `GET /leases` carry `via: "gateway"`. On this lane a 403 is always one plain sentence naming the agent and the integration (nothing held, a permission not held, or an agent the topology does not know) and a 404 is only an integration that is not connected; `on_behalf_of` is refused here too.

### Changed

- **A lease that has run out is ended at the vendor, not only at the sweep.** Every lease request first ends the leases past their expiry whose minter can (Datadog deletes the key; AWS left no handle), and a revoke ends the leases the agent still holds on that integration (`DELETE /grants/{id}` answers `leases_ended`), so the next call mints afresh, narrower, or gets nothing. `POST /sweep` ends whatever is left; a vendor's refusal is recorded as `lease.end_failed` and retried next time.

## [0.4.6] - 2026-10-30

### Fixed

- An `agents` integration is the room's own fact: `PUT` and `DELETE /integrations/{agent}` for that vendor take the console token from any actor, the way the topology push does, so the room registers its agents at boot as itself. Every other vendor still takes an admin or security reviewer.

## [0.4.5] - 2026-10-30

### Added

- **Talking to another team's agent is a permission; a consulted agent never borrows a credential.** The room catalogue gains an `agents` vendor ("Other agents"): one integration per agent (id = the agent's name) with one read permission, `a2a_ask`, which the asker's owner requests and a reviewer approves like any other. `GET /agents/{agent}/talks-to` lists the agents it holds an active, ungated `a2a_ask` on, for the switchboard to build its dispatch pairs from grants. Nothing is ever minted for this vendor: a lease on an `agents` integration is a 409 ("talking is granted, not leased"). As a second wall behind the runtime's, `POST /leases` takes `on_behalf_of` (the agents whose task the lease would serve) and refuses any lease that names one with a 403 ("a credential is never borrowed for another agent's task"), recorded in the ledger as `lease.refused`.

## [0.4.4] - 2026-10-29

### Added

- **One external id per organization, and discover.** An organization's row may carry `external_id`; a spoke connected without one of its own leases with the organization's, so one spoke template deploys the role to every member account. `POST /integrations/{org}/discover` lists the accounts through the hub and probes each active one for the spoke role (`role_name`, default `KoboAccess-Role`) with that id, eight at a time, and says which are reachable, which are connected, and why the rest are not. The listing carries an organization's external id.

## [0.4.3] - 2026-10-29

### Changed

- **A live credential is handed back, not minted again.** `POST /leases` returns the credential already minted for the same agent, integration and permissions while it has more than two minutes left (`reused: true`), after checking the grants as always. A runtime may therefore ask on every call, which is what makes a revoke stop the next call: the grant check fails, and a revoke also drops the held credential. One lease row per mint, as before.

## [0.4.2] - 2026-10-29

### Fixed

- **Connecting an account with a full ceiling returned 500.** Registering an integration writes a ceiling tuple per permission per team, more than the 100 operations OpenFGA allows in one write once the catalogue has forty read permissions. Writes and deletes go in batches of 100 now.

## [0.4.1] - 2026-10-29

### Changed

- `GET /integrations` carries an organization row's `hub_role_arn` (not a secret; a console renders the trust a member account's role must carry from it).

## [0.4.0] - 2026-10-29

### Added

- **Organizations and their accounts (hub and spoke).** An AWS integration may be an organization: its row holds a hub role in the management account that bab assumes with its own identity. Accounts connect under it (`parent`) with a spoke role and an external ID; a lease on an account is two hops, the second carrying the session policy and the agent's name, which the member account's CloudTrail records. One hub per organization; a second organization is a second row, never a cross-organization assume. `GET /integrations/{org}/accounts` lists the organization's accounts through the hub, each marked connected or not; `POST /probe/{vendor}` takes `hub_role_arn` and `external_id` to try a spoke; `GET /integrations` carries `kind` (org, account, connection), `parent`, `name` and `account_id`. A lease on an organization row is refused; an organization with accounts under it cannot be disconnected. Flat connections (one role bab assumes directly) keep working unchanged.

## [0.3.2] - 2026-10-29

### Added

- `GET /identity/{vendor}`: who bab is to that vendor (for AWS, the `sub` an account owner writes into a role's trust policy). `POST /probe/{vendor}` (reviewer): try a role once before saving a connection; AWS's refusal comes back as a 409 with its sentence. `DELETE /integrations/{id}` (reviewer): disconnect, revoking every active grant on it and removing every tuple that named it.

### Changed

- **Faster release builds.** The lockfile export runs once on the build host instead of once per target architecture, and unchanged layers come from a registry cache (`ghcr.io/tenishai/bab:buildcache`). The image's contents do not change.

## [0.3.1] - 2026-10-29

### Added

- **Vendors have a kind.** The catalogue's `vendors:` map says whether a vendor is a `cloud` (connected one account, project or subscription at a time, with the unit named: `account`, `project`, `subscription`) or a `service` (one connection whose read capabilities its own API or MCP server exposes). `GET /catalogue` lists vendors with kind, label and permission counts; `GET /catalogue/{vendor}` carries them too.
- **One read permission per cloud service.** The room catalogue offers AWS by service (EC2, S3, RDS, IAM, CloudTrail, ...; 40 entries), Google Cloud by service (viewer roles; 23) and Azure by area (built-in reader roles; 8), plus the read capabilities of Datadog (13) and Atlassian (9). The cloud-access bundles stay under "Bundles" for grants that already name them.

### Changed

- **The AWS session policy denies data-plane reads.** Every minted session carries a Deny for object bodies, secret and parameter values, table items, queue messages, stream records, query result rows and decryption, whatever a permission's IAM list says. A read permission is configuration and listings.
- `aws_cloudtrail_read` now covers trails, event history and Lake queries; `aws_cloudtrail_lake_query` (0.3.0) is folded into it.

## [0.3.0] - 2026-10-29

### Fixed

- **Connecting an integration a second time, or after a topology sync had already written its room link, returned 500.** OpenFGA refuses a write whose tuple already exists. `OpenFgaStore.write` now skips tuples already in the store and replaces one whose expiry changed, so a repeated connect or re-grant is harmless. Found on the first live lease in a dev room.

### Added

- Catalogue: `aws_cloudtrail_lake_query` (read tier), the CloudTrail Lake query actions an auditing agent needs; the existing `aws_cloudtrail_read` covers LookupEvents and trail metadata only.

- `PUT /topology` (console): the room pushes its agents and teams. Each agent may name the pod identity that is it (`namespace`, `service_account`); bab resolves a lease caller through that mapping, so a pod whose service account is `agent-ledger` leases as the agent `ledger`, and a pod the topology does not name is refused (#18). A team that appears after an integration was connected gets that integration's ceiling, the same tuples connect writes. `GET /agents` lists what was pushed; `GET /integrations` lists what is connected and each ceiling.

- A release workflow: a `vX.Y.Z` tag builds the multi-arch image (linux/amd64, linux/arm64), publishes it to ghcr under the tag and the short sha, and records the digest on the GitHub release. No image is built on a push to main.

### Changed

- The topology sync owns the `team` and `owner` relations only. It no longer writes or deletes the level under the root (`room` -> `integration`): that link is written when a person connects an integration, and a sync that also owned it deleted connected integrations on its next run (#19).
- The image is pinned end to end: base image by digest, Python packages from `uv.lock` (new) with hashes verified by pip, the fga CLI by version.

## [0.2.0] - 2026-10-27

bab becomes the permission authority for agents: permissions are requested, approved,
recorded, leased and audited here. Design: `docs/design-leases.md`.

### Added

- **Grants expire.** The generated model defines the one condition `grant_window`
  and every grant relation accepts `agent with grant_window`; every check passes
  `current_time`, so a grant written with an expiry stops answering yes at that instant.
  `bab/grants.py` is the one writer of grant tuples (ceiling-checked) and `sweep` tidies
  expired ones. Catalogue actions take `group`, `vendor` and `extra`; a `tiers` block sets
  lease length and grant validity per tier (read 1 h and standing, mutate 1 h and 30 days,
  destroy 30 min and 7 days).
- **`bab serve`**, the HTTP service (`[service]` extra): `PUT /integrations/{id}` (connect
  and set the ceiling), `POST`/`GET /requests`, `POST /requests/decide` (bulk; admin or
  security team, destroy tier needs security), `GET /agents/{agent}/grants`,
  `DELETE /grants/{id}`, `POST /leases` (agent token only; mints for the granted subset,
  turns gated permissions into a one-hour request), `GET /leases`, `POST /check`,
  `POST /sweep`, `GET /catalogue/{vendor}`. Agents are verified by TokenReview or JWKS;
  the console by a shared token plus the signed-in person.
- **Ledger** (integrations, requests, grants, leases, events) in a `bab` PostgreSQL
  database; SQLite only for tests and laptops.
- **AWS minter**: `AssumeRoleWithWebIdentity` with bab's own Google identity token, the
  agent in the session name, a session policy built from the granted permissions.
- At boot the service finds or creates its OpenFGA store by name and writes the model
  from the catalogue (the image carries the `fga` CLI). `bab sweep` on the CLI.
- `catalogues/room.yaml`: a room-shaped catalogue (room → integration).

## [0.1.0] - 2026-10-27

Increment one as built in September 2026: the catalogue, the generated model with
ceilings, `Door.decide` (allow / approve / deny, fail-closed), the write-time ceiling
check, identity and topology syncs, the CLI and the demo.
