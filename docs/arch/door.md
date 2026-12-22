---
card: arch-card:bab-door
updated: 2026-12-22
anchor: bab/door.py sha=59159e39664abd6270bd02aa0deb66f5ca47392b
anchor: bab/model.py sha=3110c52dd3ab4310cd8ffed19677925176fba4ce
anchor: bab/grants.py sha=9eca5cee68d8a2bc876577bd7d46117e0a54403a
---
# door — one fail-closed decision per tool dispatch

WHAT / SEAM: `Door(store: Store, catalogue: Catalogue, fallback_approvers=())`, `.decide(agent, action, object, now=None) -> Decision(verdict: Verdict, reason, approvers: tuple, degraded: bool)`. Verdict is a str Enum: "allow" | "approve" | "deny". Agent may be "atlas" or "agent:atlas"; object is "<level>:<id>".
The relation names Door checks are emitted by bab/model.py `generate(catalogue)`. Per action A, on EVERY resource level:
- `A` [agent, agent with grant_window] → allow; `A_gated` same subjects → approve; `can_A` = A or A_gated (not used by Door). The model ends with the one condition `grant_window(current_time, expires_at) { current_time < expires_at }`; a tuple written with `expires_at` answers yes only while the check's `current_time` is before it.
- `ceiling_A` [team]; `ceiling_A_gated` [team] or ceiling_A (allow ceiling implies approve ceiling)
- non-root levels add `or <rel> from <parent>` (inheritance down the tree); root has `owner: [team]`, `approver: member from owner`; children `approver: approver from <parent>`
- `global: true` actions accept `agent:*` as a subject (never conditional).
- Every Door check passes `context={"current_time": rfc3339(now)}` (door.rfc3339: RFC 3339 UTC, whole seconds). Ceilings and the tree never carry conditions.
- bab/grants.py is the ONE writer of grant tuples: `grant(store, cat, team, Grant, now, expires_at="tier")` runs `ceiling.permitted` first (CeilingError otherwise) and takes the expiry from the action's tier (`Catalogue.tier(name).validity_days`; None = standing); `expired(store, now)` / `sweep(store, now)` delete tuples whose window closed (tidiness only, they already answer no).
- A WRITE SHAPE'S GRANTS SHARE ONE TUPLE: a catalogue action that carries `extra.shape` (bab/shapes.py) is granted for a scope, and one agent may hold several such grants of it on one object, each a ledger row with a scope and an end of its own (or none). The store holds one tuple for a subject, a relation and an object, so `settle_shape_tuple(store, agent, shape, object, ends, have=None)` makes that one tuple say what the caller's `ends` say: no tuple when the list is empty, else a tuple with no end when any end is None, else the latest end; every other tuple under the key is deleted. It runs no ceiling check: its caller (bab/service/app.py `decide_scoped`) asks `ceiling.permitted` before it writes the grant row, and calls this after an approval, a revoke and a sweep (`settle_shape`). The tuple says only that some grant is in force: which things it opens is read from the ledger's rows on every call by whatever enforces the shape (bab's own tools for the `rest` family, the carrier for the `carried` one), so Door's ALLOW for a shape is not by itself leave to make a change.
- A catalogue action may be a level: `covers` names read actions of its own vendor that holding it includes (bab/catalogue.py `Action.covers`, `level`, `hidden`; `Catalogue.expanded(names)`, `Catalogue.levels_covering(name)`). The model gives a level the same five relations as any action and says nothing of what it covers: a tuple names the level, and Door reads the catalogue.
OPS / FLOW: decide → action not in catalogue → DENY; object type not a catalogue level → DENY → check(agent, A, obj) → ALLOW → else, for each level L in `catalogue.levels_covering(A)` (an area before the vendor's `all`), check(agent, L, obj) → ALLOW ("holds L ..., which covers A") → else check(agent, A_gated, obj) → list_users(obj, "approver") → none → DENY ("nobody can say yes"), else APPROVE with approvers → else DENY. Any StoreError → degraded path.
INVARIANTS:
- Default is deny: unknown action, unknown level, no tuple.
- Holding a level is holding each action it covers, and nothing it does not: only an outright grant of the level counts (a gated one does not), on the same object, inside its window.
- APPROVE with zero approvers is DENY: an approval nobody can give is a refusal.
- Fail-closed when the store can't answer (StoreError): tier `read` → ALLOW degraded; otherwise fallback_approvers → APPROVE degraded; none → DENY degraded. `degraded=True` marks it for audit. Only reads are ever allowed blind.
- Door does not check ceilings. Ceilings are a WRITE-time rule: bab/grants.py `grant` is the writer that enforces them; a tuple written any other way is honoured regardless.
- Relation-name contract: Door (`act.name`, `act.gated`), ceiling.Grant.relation, sync/topology.relations(), the fixture model/example.fga.yaml and any future caller all hard-code these names. Renaming a suffix in model.py breaks every one; catalogue.py forbids actions named `*_gated`, `ceiling_*`, or RESERVED (member, team, owner, approver, user, agent) so generated names can't collide.
- The generated model is committed and drift-checked (tests/test_model.py, CI `git diff --exit-code model/example.fga`).
CONSUMERS: bab/cli.py cmd_check; README "In an agent" example; tests/test_door.py (FakeStore, no inheritance); `fga model test` on model/example.fga.yaml for inheritance semantics. Planned, not built: agent SDK at tool dispatch, kobo /guardrails/check (docs/design.md).
API: bab.Door, bab.Decision, bab.Verdict, bab.door.rfc3339; bab.store.{Store, StoreError, Tuple(expires_at), OpenFgaStore, CONDITION}; bab.model.generate; bab.grants.{grant, expiry_for, settle_shape_tuple, expired, sweep, CeilingError}; bab.catalogue.{Tier, TIER_DEFAULTS}.
