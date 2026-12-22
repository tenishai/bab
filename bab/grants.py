"""Grants: the one writer of permission tuples, and the sweep that tidies expired ones.

A grant is written only after the ceiling check (`ceiling.permitted`). Its expiry
comes from the action's tier unless the caller sets one; the tuple carries it as
OpenFGA's `grant_window` condition, so the store stops honouring it on time with
no sweeper in the path. `sweep` deletes what has already expired, for tidiness.

A write shape (bab/shapes.py) may be granted to one agent on one object several
times, each grant for a scope and with an end of its own. The store holds one
tuple for a subject, a relation and an object, so those grants share one:
`settle_shape_tuple` keeps it while any of them is in force and removes it when
none is. Which grant opens what, and until when, is the ledger's to say.
"""

from __future__ import annotations

import logging
from datetime import datetime, timedelta

from bab import ceiling
from bab.catalogue import Catalogue
from bab.door import rfc3339
from bab.store import Store, Tuple

log = logging.getLogger(__name__)


class CeilingError(PermissionError):
    """The team holds no ceiling that covers this grant."""


def expiry_for(cat: Catalogue, action: str, now: datetime) -> datetime | None:
    """When a grant on this action expires by default: the tier's validity, or never."""
    act = cat.action(action)
    if act is None:
        raise ValueError(f"action {action!r} is not in the catalogue")
    days = cat.tier(act.tier).validity_days
    return None if days is None else now + timedelta(days=days)


def grant(store: Store, cat: Catalogue, team: str, g: ceiling.Grant, now: datetime,
          expires_at: datetime | None | str = "tier") -> Tuple:
    """Write one grant after the ceiling check. `expires_at="tier"` takes the tier default."""
    if cat.action(g.action) is None:
        raise ValueError(f"action {g.action!r} is not in the catalogue")
    if not ceiling.permitted(store, team, g):
        raise CeilingError(f"{team} holds no ceiling for {g.relation} on {g.object}")
    if expires_at == "tier":
        expires_at = expiry_for(cat, g.action, now)
    t = Tuple(g.subject, g.relation, g.object, rfc3339(expires_at) if expires_at else None)
    store.write([t])
    log.info("granted %s", t)
    return t


def settle_shape_tuple(store: Store, agent: str, shape: str, object: str, ends, have=None) -> Tuple | None:
    """Make the store hold the one tuple that stands for every scoped grant of `shape`
    that `agent` has in force on `object`, and answer it. `ends` is the end of each such
    grant, None for one that has none: with any, the tuple runs to the latest of them, or
    has no end when one of them has none; with none, there is no tuple. Whatever else the
    store holds under that subject, relation and object is deleted, so a grant that was
    revoked or ran out never leaves a tuple behind and one that stays keeps its own.
    `have` is the store's tuples when the caller has already read them. The ceiling is
    the caller's to check before it writes the grant this settles."""
    ends = list(ends)
    subject = "agent:*" if agent == "*" else (agent if ":" in agent else f"agent:{agent}")
    key = (subject, shape, object)
    want = None
    if ends:
        want = Tuple(*key, None if any(end is None for end in ends) else max(ends))
    there = [t for t in (store.read_all() if have is None else have) if t.key == key]
    gone = [t for t in there if t != want]
    if gone:
        store.delete(gone)
    if want is not None and want not in there:
        store.write([want])
    if gone or (want is not None and want not in there):
        log.info("settled %s %s %s: %s", subject, shape, object, want or "no grant in force")
    return want


def expired(store: Store, now: datetime) -> list[Tuple]:
    """Tuples whose window has closed. They already answer no; this is what `sweep` removes."""
    cutoff = rfc3339(now)
    return [t for t in store.read_all() if t.expires_at and t.expires_at <= cutoff]


def sweep(store: Store, now: datetime) -> list[Tuple]:
    dead = expired(store, now)
    if dead:
        store.delete(dead)
        log.info("swept %d expired grants", len(dead))
    return dead
