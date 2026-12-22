"""AWS changes, the part that asks AWS: the real values a scope may name, and whether an
account's role can make changes at all.

bab/aws_scopes.py says what an AWS write shape is and what a scope becomes. This module
is what the service reads it through (`app.SCOPE_READERS`):

- `scope_credential` and `scope_values` read a `listed` dimension's real values (the
  hosted zones of an account) with a session on the connection's role that no agent is
  behind, held to the one action the list is;
- `vet` adds to a checked request what only the service knows: the account the
  connection is, the scopes of the shape the agent already holds there, and whether the
  account's role carries the policy for changes (`accepts`). A role that is known not to
  carry it is a flag for the reviewer, never a refusal; where it cannot be told, nothing
  is said.

No credential is in anything this returns, raises or logs.
"""

from __future__ import annotations

import time
from typing import Any

from bab import aws_scopes, shapes
from bab.catalogue import Catalogue
from bab.service.minters import MintError

SCOPE_VALUES_MAX = 50
# A list is read this many pages deep and no further.
LIST_PAGES = 20
# How long an answer about a role's policy for changes is used again: a role that
# carries it, or does not, for five minutes; one that could not be told, for one.
SEEN_SECONDS, UNSEEN_SECONDS = 300.0, 60.0
NO_BOUNDARY = ("this account's role does not carry the change policy ({name}) yet, so the change would be refused by "
               "AWS until it does")


def account_of(spec: dict) -> tuple[str, str]:
    """The account id and the partition of the role a connection's sessions are made on."""
    hub, spoke = str(spec.get("hub_role_arn") or "").strip(), str(spec.get("spoke_role_arn") or "").strip()
    parts = (spoke if hub and spoke else str(spec.get("role_arn") or "").strip()).split(":")
    if len(parts) < 6 or parts[0] != "arn":
        return "", "aws"
    return parts[4], parts[1] or "aws"


def scope_credential(minter: Any, integration: str, mint_spec: dict, listing: dict) -> dict:
    """The credential a `listed` dimension is read with: a brief session on the
    connection's role, with no agent behind it, whose policy allows the list's one
    action and nothing else."""
    session_for = getattr(minter, "session_for", None)
    if session_for is None:
        raise shapes.ListError(f"{integration} is not connected in a way that can list them")
    policy = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": [listing["iam"]], "Resource": ["*"]}]}
    try:
        return session_for(mint_spec, "bab-list", policy)
    except MintError as exc:
        raise shapes.ListError(str(exc)) from None


def _label(item: Any, listing: dict) -> str:
    label = shapes._scalar(shapes._dig(item, listing["label"])) if listing["label"] else ""
    label = " ".join((label or "").split())[:shapes.VALUE_MAX]
    if listing["label_strip"] and label.endswith(listing["label_strip"]):
        label = label[:-len(listing["label_strip"])]
    return label


def scope_values(cat: Catalogue, vendor: str, where: str, agent: str, credential: dict, listing: dict, *,
                 value: str | None = None, search: str = "", within: str = "") -> Any:
    """The real values of a `listed` dimension of an AWS write shape, read as its `list`
    says with `credential` (`scope_credential`). With `value`: that one value's label
    when it is there ("" when it has none), None when it is not. Without: `(values,
    truncated)`, each value `{value, label}`, at most `SCOPE_VALUES_MAX`; `search` keeps
    the ones whose value or label holds the words. The list is read page by page, and
    what cannot be read is a `shapes.ListError` with the sentence."""
    from bab.service import tools_aws  # here: it reads the service's own modules
    from bab.service.tools import ToolError

    try:
        from botocore import xform_name
        from botocore.exceptions import BotoCoreError, ClientError
    except ImportError:
        raise shapes.ListError("botocore is not installed: install bab with the [aws] extra") from None
    what = listing["iam"]
    try:
        client = tools_aws._client(credential, listing["service"], tools_aws.DEFAULT_REGION)
    except ToolError as exc:
        raise shapes.ListError(str(exc)) from None
    params: dict[str, Any] = dict(listing["params"])
    page = listing["page"]
    found: dict[str, str] = {}
    more = False
    for _ in range(LIST_PAGES):
        try:
            data = getattr(client, xform_name(listing["action"]))(**params)
        except ClientError as exc:
            code = str((getattr(exc, "response", None) or {}).get("Error", {}).get("Code") or "error")
            raise shapes.ListError(f"AWS refused {what} on {where}: {code}") from None
        except (BotoCoreError, TypeError) as exc:
            raise shapes.ListError(f"{what} on {where} failed: {exc.__class__.__name__}") from None
        rows = shapes._dig(data, listing["items"]) if listing["items"] else data
        if not isinstance(rows, list):
            raise shapes.ListError(f"AWS answered {what} on {where} with no list of values")
        for item in rows:
            named = shapes._scalar(shapes._dig(item, listing["value"])) or ""
            named = named.removeprefix(listing["strip"])
            if shapes.SEGMENT.match(named) and named not in found:
                found[named] = _label(item, listing)
        token = shapes._dig(data, page["from"]) if page else None
        more = bool(token) and (not page["more"] or shapes._dig(data, page["more"]) is True)
        if not more:
            break
        params[page["to"]] = token
    if value is not None:
        return found.get(value.removeprefix(listing["strip"]))
    words = search.lower()
    values = [{"value": v, "label": label} for v, label in found.items()
              if not words or words in v.lower() or words in label.lower()]
    return values[:SCOPE_VALUES_MAX], more or len(values) > SCOPE_VALUES_MAX


def accepts(minter: Any, spec: dict, policy_name: str, clock=time.monotonic) -> bool | None:
    """Whether the connection's role carries the policy for changes: True, False, or None
    when it cannot be told (`AwsMinter.carries`). An answer is used again for a while, so
    a check that is run on every keystroke of a request asks AWS once."""
    carries = getattr(minter, "carries", None)
    if carries is None or not policy_name:
        return None
    seen: dict = vars(minter).setdefault("_changes_seen", {})
    key = (str(spec.get("hub_role_arn") or ""), str(spec.get("spoke_role_arn") or spec.get("role_arn") or ""), policy_name)
    at = clock()
    hit = seen.get(key)
    if hit is not None and at - hit[0] < (UNSEEN_SECONDS if hit[1] is None else SEEN_SECONDS):
        return hit[1]
    try:
        found = carries(spec, policy_name)
    except Exception:  # noqa: BLE001 - what cannot be told is said as that, never as a failed check
        found = None
    seen[key] = (at, found)
    return found


def vet(checked: shapes.Checked, action: Any, *, cat: Catalogue, connection: str, spec: dict, held: list,
        minter: Any, settings: Any) -> None:
    """What the service adds to a checked AWS request (`aws_scopes.AwsFamily.vet`), and a
    flag for the reviewer when the account's role is known not to carry the policy for
    changes. The request may still be filed: the approval is good from the day the
    policy is attached."""
    family = aws_scopes.FAMILY
    account, partition = account_of(spec)
    family.vet(checked, action, cat=cat, connection=connection, account=account, partition=partition, held=held)
    if checked.scope is None or checked.problems:
        return
    name = str(getattr(settings, "aws_change_policy", "") or "")
    if accepts(minter, spec, name) is False:
        checked.flags.append({"dimension": None, "sentence": NO_BOUNDARY.format(name=name)})
        family.settle(checked, action)
