"""AWS changes: write shapes whose scope is written into the session itself.

A change on AWS is a session of its own. The role a room is connected with may carry a
broad policy for changes, attached once; nothing in it is open to an agent until a
reviewer approves a scope, and then a session is made for that one shape whose inline
policy allows exactly what the scopes in force say: the shape's actions, on the ARNs a
dimension names, under the condition keys the others are bound to. AWS holds every call
to it. No IAM change is made for an approval, a revoke or an end.

Two kinds of shape are read here, both under `bind.aws`:

- a described change: `actions` (the IAM actions it is, never widened by a request),
  `resource` (`{dimension, arn, param, strip}`: the dimension whose values are put into
  the ARN template at `{value}`, with `{account}` and `{partition}` for the connection's
  own; `param` is the request parameter that names the same thing in a call, so a call
  for another one is refused before AWS, and `strip` a prefix a value may carry), and
  `conditions` (each `{dimension, key, set, normalize, absent}`: the condition key the
  dimension's values are held to, `set: all` for a key with many values in one request
  (`ForAllValues:`), `normalize: dns` for a DNS name as AWS compares it, and `absent`,
  the values that hold when the dimension is left out);
- a custom change (`custom: true`): the request itself names the `action`s, the
  `resource`s (ARNs) and the `condition`s, and they are checked here and shown to the
  reviewer as they will be sent.

A `listed` dimension's `list` is one read of the account: `service` and `action` as the
SDK spells them, `iam` (the IAM action that read is, `service:action` when left out),
`items`, `value` and `label` (dotted keys of the answer), `strip` and `label_strip`
(what a value starts with, and what a label ends with, that is not part of it),
`marks` (a word put beside a label when a key of the item is true) and `page`
(`{more, from, to}`: the answer's key that says there is more, the key of its token,
and the parameter the token goes back in).

What no shape and no custom change may name is `refused`: the minter's lists of data
reads and of actions that hand back a credential, and every action of the services in
`REFUSED_SERVICES`.

Nothing here calls AWS or reads the ledger: bab/service/aws_changes.py does both.
"""

from __future__ import annotations

import fnmatch
import json
import re
from typing import Any

from bab import shapes

NAME = "aws"
# The longest inline session policy STS takes, in characters as sent.
POLICY_MAX = 2048
# A session for a change lasts this long: the shortest STS makes one for, so a grant
# that was revoked or ran out stops working within it.
SESSION_SECONDS = 900

# Services no change may name, whatever a catalogue or a request says. Who may sign in
# and as what; the organization and the account's own standing; and money.
IDENTITY = ("iam", "sts", "sso", "sso-admin", "sso-directory", "sso-oauth", "identitystore", "signin")
ORGANIZATION = ("organizations", "account")
BILLING = ("billing", "billingconductor", "payments", "aws-portal", "budgets", "ce", "cur", "tax", "invoicing",
           "purchase-orders", "consolidatedbilling", "freetier", "savingsplans")
REFUSED_SERVICES = (*IDENTITY, *ORGANIZATION, *BILLING)

# The condition operators a custom change may use: AWS's own, with `ForAllValues:` or
# `ForAnyValue:` before one and `IfExists` after it.
OPERATORS = ("StringEquals", "StringNotEquals", "StringEqualsIgnoreCase", "StringNotEqualsIgnoreCase", "StringLike",
             "StringNotLike", "NumericEquals", "NumericNotEquals", "NumericLessThan", "NumericLessThanEquals",
             "NumericGreaterThan", "NumericGreaterThanEquals", "DateEquals", "DateNotEquals", "DateLessThan",
             "DateLessThanEquals", "DateGreaterThan", "DateGreaterThanEquals", "Bool", "IpAddress", "NotIpAddress",
             "ArnEquals", "ArnLike", "ArnNotEquals", "ArnNotLike", "Null")
SETS = {"": "", "all": "ForAllValues:", "any": "ForAnyValue:"}
NORMALIZE = ("", "dns", "lower")
BIND_KEYS = ("actions", "resource", "conditions", "custom")
RESOURCE_KEYS = ("dimension", "arn", "param", "strip")
CONDITION_KEYS = ("dimension", "key", "set", "normalize", "absent")
LIST_KEYS = ("service", "action", "iam", "params", "items", "value", "label", "strip", "label_strip", "marks", "page")
PAGE_KEYS = ("more", "from", "to")
# What a custom change's scope is made of, and the plural each may be sent as.
CUSTOM = ("action", "resource", "condition")
PLURALS = {"actions": "action", "resources": "resource", "conditions": "condition"}
CUSTOM_FLAG = "custom change: not one of the room's described changes"
NO_RESOURCE = "no resource named: every resource the action reaches in this account"
EXAMPLE_ACTION = "route53:ChangeResourceRecordSets"

_ACTION = re.compile(r"^([a-z0-9-]{2,40}):([A-Za-z0-9*]{1,128})$")
_SDK_NAME = re.compile(r"^[a-z0-9][a-z0-9-]{1,40}$")
_OPERATION = re.compile(r"^[A-Z][A-Za-z0-9]{2,80}$")
_CONDITION_KEY = re.compile(r"^[A-Za-z0-9-]{2,40}:[\w.+=,@/:-]{1,128}$")
_ARN = re.compile(r"^arn:(?P<partition>[^:]*):(?P<service>[^:]*):(?P<region>[^:]*):(?P<account>[^:]*):(?P<resource>.+)$")
_PARTITION = re.compile(r"^aws(-[a-z]+)*$")
_ARN_SERVICE = re.compile(r"^[a-z0-9-]{2,40}$")
_REGION = re.compile(r"^([a-z0-9-]{0,24}|\*)$")
_ACCOUNT_ID = re.compile(r"^[0-9]{12}$")
_PLACE = re.compile(r"\{([a-z]+)\}")
_DNS_PLAIN = re.compile(r"[a-z0-9_.*-]")
_READS = ("List", "Describe", "Get")


class Policy(dict):
    """The inline policy of a session for a change. It is sent with no spaces
    (`text`), so the characters counted are the ones that say something."""


def text(policy: dict | None) -> str:
    """A change's session policy as STS is sent it: one spelling, so the length that is
    checked is the length that is sent."""
    return json.dumps(policy, separators=(",", ":")) if policy else ""


def refused(action: str, change: bool = True) -> str | None:
    """Why no change may name `action` (an IAM action, or a pattern of them), as the end
    of a sentence, or None when one may. The lists are the minter's own, read where they
    are kept, so a session and a catalogue are held to the same ones. With `change`
    False the action is a read a list is made with: the services no change may name are
    not asked about, and what reads data or hands back a credential is still refused."""
    from bab.service.minters import (  # here: the minter reads the catalogue, which reads this module
        CREDENTIAL_READS,
        DATA_PLANE_DENY,
        READ_ONLY_CREDENTIALS,
        READ_ONLY_DATA,
        _reaches,
    )

    service = action.partition(":")[0].lower()
    if change and service in IDENTITY:
        return f"{service} decides who may sign in and as what, and is never changed through the room"
    if change and service in ORGANIZATION:
        return f"{service} is the AWS organization and the account's own standing, and is never changed through the room"
    if change and service in BILLING:
        return f"{service} is billing, and is never changed through the room"
    if any(_reaches(action, entry) for entry in (*DATA_PLANE_DENY, *READ_ONLY_DATA)):
        return "it reads data, and no permission in the room allows that"
    if any(_reaches(action, entry) for entry in (*CREDENTIAL_READS, *READ_ONLY_CREDENTIALS)):
        return "it hands back a credential, and no permission in the room allows that"
    return None


def action_problem(action: str) -> str | None:
    """Why `action` is not an IAM action a change may name, as a whole sentence, or None."""
    hit = _ACTION.match(action)
    if hit is None:
        return f"{action[:80]} is not an AWS action: one is written service:Action, as in {EXAMPLE_ACTION}"
    if not hit.group(2).strip("*"):
        return (f"{action} is every action of {hit.group(1)}, which is not a change a reviewer can read: name each "
                "action the agent needs")
    why = refused(action)
    if why:
        return f"{action} cannot be asked for: {why}"
    known = REFERENCE.exists(action) if REFERENCE is not None and "*" not in action else None
    if known is False:
        return f"AWS has no action {action}: check its spelling against the service's own list"
    return None


def arn_problem(arn: str, account: str, partition: str) -> str | None:
    """Why `arn` is not a resource of the connection's account, as a whole sentence, or
    None. An ARN that names no account (a Route 53 hosted zone, an S3 bucket, an API
    Gateway API) is one of the account the session is in. One that names an account
    names this one."""
    shown = arn if len(arn) <= 80 else arn[:80] + "..."
    hit = _ARN.match(arn)
    if hit is None:
        return (f"{shown} is not an ARN: one is written arn:partition:service:region:account:resource, as in "
                "arn:aws:route53:::hostedzone/Z0123456789ABCDEFGHIJ")
    if not _PARTITION.match(hit["partition"]) or not _ARN_SERVICE.match(hit["service"]) or not _REGION.match(hit["region"]):
        return f"{shown} is not an ARN AWS would read: its partition, service or region is not written as AWS writes one"
    if partition and hit["partition"] != partition:
        return f"{shown} is in the {hit['partition']} partition, and this account is in {partition}"
    named = hit["account"]
    if named and not _ACCOUNT_ID.match(named):
        return (f"{shown} does not name one account: write this account's id, {account}, where the ARN takes one, or "
                "leave it empty where AWS does") if account else f"{shown} does not name one account"
    if named and account and named != account:
        return f"{shown} is in account {named}, and this connection is account {account}: a change is for this account"
    return None


def dns(name: str) -> str:
    """A DNS name as AWS compares it in a condition: lower case, no trailing dot, and any
    character but a letter, a digit, `-`, `_` and `.` as a backslash and its three-digit
    octal code. A `*` is left as it is: it stands for any text in a name asked for."""
    name = name.lower()
    name = name[:-1] if name.endswith(".") and len(name) > 1 else name
    return "".join(ch if _DNS_PLAIN.match(ch) else f"\\{ord(ch):03o}" for ch in name)


def _normal(value: str, how: str) -> str:
    return dns(value) if how == "dns" else value.lower() if how == "lower" else value


def condition_text(operator: Any, key: Any, values: Any) -> str:
    """One condition of a custom change as the one line a scope keeps."""
    return json.dumps({"operator": operator, "key": key, "values": values}, separators=(",", ":"))


def condition_of(line: str) -> tuple[str, str, list[str]] | str:
    """A custom change's condition as `(operator, key, values)`, or the sentence that says
    why it is not one."""
    form = ('a condition is written {"operator": "StringEquals", "key": "aws:ResourceTag/team", "values": '
            '["platform"]}')
    try:
        raw = json.loads(line)
    except ValueError:
        return f"{line[:80]} cannot be read: {form}"
    if not isinstance(raw, dict) or set(raw) != {"operator", "key", "values"}:
        return f"{line[:80]} is not a condition: {form}"
    operator, key, values = raw["operator"], raw["key"], raw["values"]
    values = [values] if isinstance(values, (str, bool, int, float)) else values
    if not isinstance(operator, str) or _operator(operator) is None:
        return (f"{str(operator)[:60]} is not a condition operator this takes: one of {', '.join(OPERATORS)}, with "
                "ForAllValues: or ForAnyValue: before it or IfExists after it")
    if not isinstance(key, str) or not _CONDITION_KEY.match(key):
        return f"{str(key)[:80]} is not a condition key: one is written as in aws:ResourceTag/team or route53:ChangeResourceRecordSetsRecordTypes"
    said = [shapes._scalar(v) for v in values] if isinstance(values, list) else []
    if not said or any(v is None or not v or len(v) > shapes.VALUE_MAX for v in said):
        return f"the condition on {key} names no value it can be read with: values is a list of text"
    return operator, key, said


def _operator(operator: str) -> str | None:
    base = operator
    for prefix in ("ForAllValues:", "ForAnyValue:"):
        if base.startswith(prefix):
            base = base[len(prefix):]
            break
    base = base[:-len("IfExists")] if base.endswith("IfExists") and base != "IfExists" else base
    return base if base in OPERATORS else None


class Reference:
    """What AWS publishes about its own actions, when a build carries it: whether an
    action is one (`exists`: True, False, or None when it cannot say) and the kinds of
    resource it can be narrowed to (`resource_types`: a list, or None). `REFERENCE` is
    None in a build that carries no such data: an action is then checked for how it is
    written and against what is refused, and no more."""

    def exists(self, action: str) -> bool | None:  # pragma: no cover - a seam
        return None

    def resource_types(self, action: str) -> list[str] | None:  # pragma: no cover - a seam
        return None


REFERENCE: Reference | None = None


class AwsFamily:
    """A shape AWS enforces: the scope is the session policy (`statement`, `policy`), so a
    credential for it is a session of its own (`own_session`) and is leased to bab's own
    tools alone, which put every change on record."""

    name = NAME
    tools_alone = True
    # A lease carries such a shape only when it names that shape and nothing else.
    own_session = True
    seconds = SESSION_SECONDS

    # ---- reading the catalogue --------------------------------------------------------

    def bind(self, extra: dict, dimensions: tuple, raw: Any) -> dict:
        names = {d.name: d for d in dimensions}
        if not isinstance(raw, dict) or set(map(str, raw)) - set(BIND_KEYS):
            raise shapes.ShapeError(f"bind.aws takes {', '.join(BIND_KEYS)} and nothing else")
        if extra.get("iam"):
            raise shapes.ShapeError("is on a permission that also lists iam actions: a change's actions are in bind.aws "
                                    "and nowhere else, so no other session carries them")
        if raw.get("custom"):
            if raw.get("custom") is not True or set(raw) != {"custom"}:
                raise shapes.ShapeError("bind.aws.custom is true, and says nothing else: the request names what it is for")
            if tuple(names) != CUSTOM or any(d.values != "pattern" or d.wildcard != "flagged" for d in dimensions):
                raise shapes.ShapeError(f"a custom change takes the dimensions {', '.join(CUSTOM)}, in that order, each "
                                        "a pattern whose wildcard is flagged")
            return {"custom": True, "actions": [], "resource": None, "conditions": []}
        actions = raw.get("actions")
        if not isinstance(actions, list) or not actions or not all(isinstance(a, str) for a in actions):
            raise shapes.ShapeError("bind.aws.actions lists the IAM actions the change is, each as service:Action")
        for action in actions:
            why = action_problem(action)
            if why:
                raise shapes.ShapeError(f"bind.aws.actions: {why}")
        resource = raw.get("resource")
        if resource is not None:
            if not isinstance(resource, dict) or set(map(str, resource)) - set(RESOURCE_KEYS):
                raise shapes.ShapeError(f"bind.aws.resource takes {', '.join(RESOURCE_KEYS)} and nothing else")
            d, arn = names.get(resource.get("dimension")), resource.get("arn")
            if d is None or d.values == "enum":
                raise shapes.ShapeError("bind.aws.resource.dimension names the dimension whose values are the resources")
            if not isinstance(arn, str) or not arn.startswith("arn:") or "{value}" not in arn \
                    or set(_PLACE.findall(arn)) - {"value", "account", "partition"}:
                raise shapes.ShapeError("bind.aws.resource.arn is an ARN with {value} where a value goes, and may hold "
                                        "{account} and {partition}")
            param, strip = resource.get("param") or "", resource.get("strip") or ""
            if not isinstance(param, str) or not isinstance(strip, str):
                raise shapes.ShapeError("bind.aws.resource.param and strip are text")
            resource = {"dimension": d.name, "arn": arn, "param": param, "strip": strip}
        conditions = []
        listed = raw.get("conditions") or []
        if not isinstance(listed, list):
            raise shapes.ShapeError("bind.aws.conditions lists, for a dimension, the condition key its values are held to")
        for entry in listed:
            if not isinstance(entry, dict) or set(map(str, entry)) - set(CONDITION_KEYS):
                raise shapes.ShapeError(f"bind.aws.conditions entries take {', '.join(CONDITION_KEYS)} and nothing else")
            d, key = names.get(entry.get("dimension")), entry.get("key")
            if d is None:
                raise shapes.ShapeError("bind.aws.conditions names a dimension of the shape for each key")
            if not isinstance(key, str) or not _CONDITION_KEY.match(key):
                raise shapes.ShapeError(f"bind.aws.conditions: {str(key)[:80]!r} is not a condition key")
            many, how = entry.get("set") or "", entry.get("normalize") or ""
            if many not in SETS or how not in NORMALIZE:
                raise shapes.ShapeError(f"bind.aws.conditions for {d.name}: set is all or any, normalize is dns or lower")
            absent = entry.get("absent") or []
            if not isinstance(absent, list) or not all(isinstance(v, str) and v for v in absent) \
                    or (d.values == "enum" and set(absent) - set(d.enum)):
                raise shapes.ShapeError(f"bind.aws.conditions for {d.name}: absent lists the values that hold when the "
                                        "dimension is left out, each one it takes")
            conditions.append({"dimension": d.name, "key": key, "set": many, "normalize": how, "absent": list(absent)})
        used = {*([resource["dimension"]] if resource else []), *(c["dimension"] for c in conditions)}
        if len(used) != len(conditions) + (1 if resource else 0):
            raise shapes.ShapeError("bind.aws names a dimension twice: each holds one thing")
        idle = next((d.name for d in dimensions if d.name not in used), None)
        if idle is not None:
            raise shapes.ShapeError(f"dimension {idle} narrows nothing: bind.aws says what each dimension holds")
        return {"custom": False, "actions": list(actions), "resource": resource, "conditions": conditions}

    def listing(self, dimension: str, raw: Any) -> dict:
        at = f"dimension {dimension} list"
        if not isinstance(raw, dict) or set(map(str, raw)) - set(LIST_KEYS):
            raise shapes.ShapeError(f"{at} takes {', '.join(LIST_KEYS)} and nothing else")
        service, action = raw.get("service"), raw.get("action")
        if not isinstance(service, str) or not _SDK_NAME.match(service) or not isinstance(action, str) \
                or not _OPERATION.match(action):
            raise shapes.ShapeError(f"{at} must say service and action: the one read its values come from, as the SDK "
                                    "spells them")
        iam = raw.get("iam") or f"{service}:{action}"
        hit = _ACTION.match(iam) if isinstance(iam, str) else None
        if hit is None or "*" in iam or not hit.group(2).startswith(_READS):
            raise shapes.ShapeError(f"{at} iam must be the one IAM action that read is, a List, Describe or Get")
        why = refused(iam, change=False)
        if why:
            raise shapes.ShapeError(f"{at} reads with {iam}: {why}")
        items, value, label = raw.get("items") or "", raw.get("value"), raw.get("label") or ""
        if not isinstance(items, str) or (items and not shapes._KEY.match(items)) or not isinstance(value, str) \
                or not shapes._KEY.match(value) or not isinstance(label, str) or (label and not shapes._KEY.match(label)):
            raise shapes.ShapeError(f"{at} must say value, and may say items and label: dotted keys of AWS's answer")
        params, marks, page = raw.get("params") or {}, raw.get("marks") or {}, raw.get("page") or {}
        if not isinstance(params, dict) or not all(isinstance(k, str) and shapes._scalar(v) is not None for k, v in params.items()):
            raise shapes.ShapeError(f"{at} params must be a mapping of the read's parameters, each one value")
        if not isinstance(marks, dict) or not all(isinstance(k, str) and shapes._one_line(k, 24) and isinstance(v, str)
                                                  and shapes._KEY.match(v) for k, v in marks.items()):
            raise shapes.ShapeError(f"{at} marks must be a mapping of a word to the dotted key that says it is so")
        if not isinstance(page, dict) or set(map(str, page)) - set(PAGE_KEYS) or (page and not all(
                isinstance(page.get(k), str) and shapes._KEY.match(page[k]) for k in ("from", "to"))) \
                or not isinstance(page.get("more") or "", str):
            raise shapes.ShapeError(f"{at} page must be {{more, from, to}}: the key that says there is more, the key of "
                                    "its token and the parameter the token goes back in")
        strip, label_strip = raw.get("strip") or "", raw.get("label_strip") or ""
        if not isinstance(strip, str) or not isinstance(label_strip, str):
            raise shapes.ShapeError(f"{at} strip and label_strip are text")
        return {"service": service, "action": action, "iam": iam, "params": dict(params), "items": items, "value": value,
                "label": label, "strip": strip, "label_strip": label_strip, "marks": dict(marks),
                "page": {k: str(page.get(k) or "") for k in PAGE_KEYS} if page else {}}

    def reaches(self, extra: dict, shape: Any) -> list[str]:
        return []  # no path of an API: what a shape may not name is settled in `bind`, by `refused`

    def through(self, shape: Any, actions: dict[str, Any], vendor: str) -> None:
        return None  # a list is read with a session held to its one action, and through no permission

    # ---- a scope as it is sent, kept and shown -----------------------------------------

    def written(self, shape: Any, scope: Any) -> Any:
        """A scope as `shapes.check` reads it: each dimension's values as text, written the
        one way they are compared. A resource without the prefix AWS lists it with, a DNS
        name in lower case with no trailing dot; for a custom change, each plural under
        its own name and each condition as its one line. Anything it cannot read is left
        as it came, for the check to refuse in a sentence."""
        if not isinstance(scope, dict):
            return scope
        out = dict(scope)
        if shape.bind.get("custom"):
            for plural, name in PLURALS.items():
                if plural in out and name not in out:
                    out[name] = out.pop(plural)
            given = out.get("condition")
            given = [given] if isinstance(given, dict) else given
            if isinstance(given, list):
                out["condition"] = [condition_text(c.get("operator"), c.get("key"), c.get("values"))
                                    if isinstance(c, dict) else c for c in given]
            return out
        resource = shape.bind.get("resource")
        how = {c["dimension"]: c["normalize"] for c in shape.bind.get("conditions", ()) if c["normalize"]}
        for name, given in scope.items():
            values = [given] if isinstance(given, str) else given
            if not isinstance(values, list) or not all(isinstance(v, str) for v in values):
                continue
            if resource and name == resource["dimension"] and resource["strip"]:
                values = [v.strip().removeprefix(resource["strip"]) for v in values]
            if name in how:
                values = [_normal(v.strip(), how[name]) for v in values]
            out[name] = values
        return out

    @staticmethod
    def _account(doc: dict, account: str = "", partition: str = "") -> tuple[str, str]:
        kept = shapes._mapping(doc.get("account"))
        return account or str(kept.get("id") or ""), partition or str(kept.get("partition") or "aws")

    def statement(self, shape: Any, doc: Any, account: str = "", partition: str = "") -> dict | None:
        """The one Allow a scope is, or None for a scope that opens nothing. The actions,
        the resources and the conditions are all the statement says."""
        where = doc.get("where") if isinstance(doc, dict) else None
        if not isinstance(where, dict) or not all(isinstance(values, list) for values in where.values()):
            return None
        account, partition = self._account(doc, account, partition)
        conditions: dict[str, dict[str, list[str]]] = {}
        if shape.bind.get("custom"):
            actions = [a for a in where.get("action") or [] if isinstance(a, str)]
            if not actions or any(action_problem(a) for a in actions):
                return None
            resources = list(where.get("resource") or []) or ["*"]
            if any(r != "*" and arn_problem(r, account, partition) for r in resources):
                return None
            for line in where.get("condition") or []:
                read = condition_of(line) if isinstance(line, str) else "not text"
                if isinstance(read, str):
                    return None
                operator, key, values = read
                held = conditions.setdefault(operator, {}).setdefault(key, [])
                held += [v for v in values if v not in held]
        else:
            actions = list(shape.bind["actions"])
            resource = shape.bind.get("resource")
            if resource:
                values = where.get(resource["dimension"]) or ["*"]
                resources = [resource["arn"].replace("{value}", v).replace("{account}", account).replace(
                    "{partition}", partition) for v in values]
            else:
                resources = ["*"]
            for bound in shape.bind.get("conditions", ()):
                values = [_normal(v, bound["normalize"]) for v in where.get(bound["dimension"]) or bound["absent"]]
                if not values:
                    continue
                like = any("*" in v for v in values)
                operator = f"{SETS[bound['set']]}{'StringLike' if like else 'StringEquals'}"
                conditions.setdefault(operator, {})[bound["key"]] = list(dict.fromkeys(values))
        return {"Effect": "Allow", "Action": actions, "Resource": resources,
                **({"Condition": conditions} if conditions else {})}

    def policy(self, shape: Any, docs: list, account: str = "", partition: str = "") -> Policy | None:
        """The inline policy of a session for `shape` under the scopes in force: one
        statement a scope, and nothing else. None when no scope opens anything."""
        statements = [s for s in (self.statement(shape, doc, account, partition) for doc in docs) if s is not None]
        return Policy({"Version": "2012-10-17", "Statement": statements}) if statements else None

    def opens(self, extra: dict, shape: Any, doc: dict) -> list[dict]:
        """What a scope opens, as a reviewer reads it: the actions, the resources and the
        conditions, as the session's policy will say them."""
        made = self.statement(shape, doc)
        if made is None:
            return []
        return [{"service": NAME, "actions": made["Action"], "resources": made["Resource"],
                 "conditions": made.get("Condition") or {}}]

    def said(self, shape: Any, doc: dict) -> str | None:
        """The line of a custom change, made from what it names; None for a described
        change, whose line is its own `say`."""
        if not shape.bind.get("custom"):
            return None
        where = shapes._mapping(doc.get("where"))
        actions, resources, conditions = (list(where.get(name) or []) for name in CUSTOM)
        named = ", ".join(actions[:3]) + (f" and {len(actions) - 3} more" if len(actions) > 3 else "")
        on = "every resource it reaches" if not resources else f"{len(resources)} resource{'' if len(resources) == 1 else 's'}"
        under = f", under {len(conditions)} condition{'' if len(conditions) == 1 else 's'}" if conditions else ""
        account = str(shapes._mapping(doc.get("account")).get("name") or "the account")
        return f"Custom change in {account}: {named or 'no action'} on {on}{under}"

    def marks(self, action: Any) -> dict:
        """What a listing of shapes says of this one besides."""
        return {"custom": True} if action.shape.bind.get("custom") else {}

    # ---- a call ------------------------------------------------------------------------

    def covers(self, shape: Any, doc: Any, names: Any) -> bool:
        """Whether a scope is for the IAM action a call is, by any of the `names` IAM may
        know it by (`service:Action`). Names are compared without case, as IAM does."""
        if shape.bind.get("custom"):
            where = doc.get("where") if isinstance(doc, dict) else None
            held = where.get("action") if isinstance(where, dict) else None
            patterns = [a for a in held or [] if isinstance(a, str)]
        else:
            patterns = shape.bind["actions"]
        return any(fnmatch.fnmatchcase(name.lower(), pattern.lower()) for name in names for pattern in patterns)

    def fits(self, shape: Any, doc: Any, params: dict) -> bool:
        """Whether a call's parameters could be for one scope, as far as can be said here:
        the parameter that names the resource is a value the scope names. Where the shape
        names no such parameter, or the scope leaves the resource open, AWS decides."""
        resource = shape.bind.get("resource")
        if not resource or not resource["param"]:
            return True
        where = doc.get("where") if isinstance(doc, dict) else None
        granted = where.get(resource["dimension"]) if isinstance(where, dict) else None
        asked = params.get(resource["param"])
        if not granted or not isinstance(asked, str):
            return True
        return asked.removeprefix(resource["strip"]) in granted

    # ---- the check ---------------------------------------------------------------------

    def vet(self, checked: Any, action: Any, *, cat: Any = None, connection: str = "the account", account: str = "",
            partition: str = "aws", held: list | None = None) -> None:
        """What `shapes.check` cannot say of an AWS scope, added to what it found. The
        scope keeps the account it is for. A custom change is read whole: each action, ARN
        and condition that is not a real one is a problem, a request with no resource is
        flagged in its own words, and every one carries the flag that says it is custom.
        Then the budget: with the scopes of this shape the agent already holds there
        (`held`), the session's policy must fit in what STS takes."""
        shape, doc = action.shape, checked.scope
        if doc is None:
            return
        doc["account"] = {"name": connection, "id": account, "partition": partition}

        def problem(dimension: str | None, sentence: str) -> None:
            checked.problems.append({"dimension": dimension, "sentence": sentence})

        def flag(dimension: str | None, sentence: str, value: str | None = None) -> None:
            checked.flags.append({"dimension": dimension, "sentence": sentence,
                                  **({"value": value} if value is not None else {})})

        if shape.bind.get("custom"):
            self._vet_custom(checked, action, cat, account, partition, problem, flag)
        mine = self.statement(shape, doc, account, partition)
        others = [s for s in (self.statement(shape, d, account, partition) for d in held or []) if s is not None]
        if mine is not None:
            size = len(text({"Version": "2012-10-17", "Statement": [*others, mine]}))
            if size > POLICY_MAX:
                label = action.label or action.name
                problem(None, (f"this agent already holds {len(others)} of {label} on {connection}, and with this one "
                               f"the session for them would need a policy of {size:,} characters where AWS takes "
                               f"{POLICY_MAX:,}: ask for fewer values, or revoke one first") if others else (
                    f"this request alone would need a session policy of {size:,} characters where AWS takes "
                    f"{POLICY_MAX:,}: name fewer values"))
        self.settle(checked, action)

    def settle(self, checked: Any, action: Any) -> None:
        """Make a checked request say what its scope now is, after something was added to
        it: whether it may be filed, the flag for a wider scope given with no reason, the
        flags the scope keeps, the line and what it opens."""
        doc = checked.scope
        asks = "no reason given for the wider scope"
        checked.flags = [f for f in checked.flags if f.get("sentence") != asks]
        checked.suggestions = [s for s in checked.suggestions if not str(s.get("sentence")).startswith("say in widened_because")]
        if any(f.get("dimension") for f in checked.flags) and not doc.get("widened_because"):
            checked.flags.append({"dimension": None, "sentence": asks})
            checked.suggestions.append({"dimension": None, "sentence": "say in widened_because why the wider scope is "
                                                                       "needed, or make the request narrower"})
        doc["flags"] = list(checked.flags)
        checked.said = shapes.said(action.shape, doc)
        checked.opens = self.opens(action.extra, action.shape, doc)
        checked.ok = not checked.problems

    def _vet_custom(self, checked: Any, action: Any, cat: Any, account: str, partition: str, problem, flag) -> None:
        where = checked.scope["where"]
        # A condition's `*` is a pattern of its own operator, not a wider request.
        checked.flags = [f for f in checked.flags if not (
            f.get("dimension") == "condition" and "stands for more than one" in str(f.get("sentence")))
            and not (f.get("dimension") == "resource" and (f.get("value") == "*" or str(f.get("sentence")).startswith(
                "no resource named")))]
        checked.suggestions = [s for s in checked.suggestions if not (
            s.get("dimension") == "condition" and str(s.get("sentence")).startswith("name each condition"))
            and not (s.get("dimension") == "resource" and (str(s.get("sentence")).endswith("in place of *")
                                                            or str(s.get("sentence")).startswith("name each resource the agent needs, at most")))]
        actions = list(where.get("action") or [])
        if not actions:
            problem("action", f"a custom change names the AWS actions it is for, each as service:Action, as in {EXAMPLE_ACTION}")
        for name in actions:
            why = action_problem(name)
            if why:
                problem("action", why)
        resources = list(where.get("resource") or [])
        if "*" in resources or not resources:
            where.pop("resource", None)
            resources = []
            flag("resource", NO_RESOURCE, "*")
            types = [t for a in actions if REFERENCE is not None and "*" not in a for t in REFERENCE.resource_types(a) or []]
            checked.suggestions.append({"dimension": "resource", "sentence": (
                "name the ARN of each resource the change is for, where the action can be held to one"
                + (f": it takes {', '.join(dict.fromkeys(types))}" if types else ""))})
        for arn in resources:
            why = arn_problem(arn, account, partition)
            if why:
                problem("resource", why)
        for line in where.get("condition") or []:
            read = condition_of(line)
            if isinstance(read, str):
                problem("condition", read)
        flag(None, CUSTOM_FLAG)
        exact = [name for name in actions if "*" not in name]
        described = [a for a in (cat.shapes_for(NAME) if cat is not None else ()) if a.shape.family == NAME
                     and not a.shape.bind.get("custom") and exact and all(self.covers(a.shape, {}, [n]) for n in exact)]
        for other in described:
            checked.suggestions.append({"dimension": None, "sentence": (
                f"{other.label or other.name} ({other.name}) is a described change for {', '.join(actions)}: ask for "
                "that when it fits, and for a custom change only when it does not")})


FAMILY = AwsFamily()
shapes.FAMILIES[NAME] = FAMILY
