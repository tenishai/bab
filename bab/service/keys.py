"""Where a vendor key that outlives a lease is kept, so a restart finds it again.

A lease is short, but a vendor's own key need not be: Datadog's application keys do not
expire, and making one an hour per agent is noise in Datadog's audit trail and in the
inbox of whoever owns the service account. So the minter keeps one key per agent and
hands the same one out lease after lease. That key has to survive bab's own restart,
and bab's ledger records leases, not secrets. It goes to the room's secret store.

The store is written through sero's machine lane and read from a mounted Secret: sero
never returns a value, it delivers one to the cluster, so what bab wrote comes back as
a file a minute or so later. bab only needs the file after a restart; while it runs,
the key it made is in memory.

The same lane keeps a second kind of record at a path of its own: the credential a room
handed bab when it connected a vendor that has no identity of bab's to trust (a bearer
token for an MCP server, a service account's client id and secret). See `Connections`.
"""

from __future__ import annotations

import json
import logging
import os
import re
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Protocol

import httpx

log = logging.getLogger("bab.keys")

SERO_URL_ENV, SERO_AUDIENCE_ENV = "BAB_SERO_URL", "BAB_SERO_AUDIENCE"
SERO_NAMESPACE_ENV, SERO_ACTING_EMAIL_ENV, SERO_APP_ENV = "BAB_SERO_NAMESPACE", "BAB_SERO_ACTING_EMAIL", "BAB_SERO_APP"
SERO_DEFAULT_APP = "bab"
# How often the cluster re-reads the stored path: the longest a restart can miss a key
# bab has just made (it then makes another, and the first is deleted with its lease).
SERO_REFRESH = "1m"
SERO_REDELIVER_S = 60  # how often a mount that does not show the store asks for delivery again
# The credentials connections were made with: their own path, Secret and mount.
CONNECTIONS_DIR_ENV = "BAB_CONNECTIONS_DIR"
CONNECTIONS_DEFAULT_DIR = "/etc/bab/connections"
CONNECTIONS_SECRET = "bab-connections"
CONNECTIONS_RECORDS = "connections"
# A record's name is a key in a Kubernetes Secret and a file name in its mount.
NAME_OK = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._-]{0,252}\Z")


class KeyStoreError(RuntimeError):
    """The store did not take a write. The sentence names a path and a status, never a value."""


class KeyStore(Protocol):
    """Records by name. `get` and `all` are what a restart would find, which lags `put` and
    `remove`; `names` asks the store itself, so it shows a record before a restart could."""

    def get(self, name: str) -> dict | None: ...

    def all(self) -> dict[str, dict]: ...

    def names(self) -> set[str]: ...

    def put(self, name: str, record: dict) -> None: ...

    def redeliver(self) -> None: ...

    def remove(self, name: str) -> None: ...


def _http(method: str, url: str, headers: dict, body: dict | None, params: dict | None) -> tuple[int, dict]:
    try:
        resp = httpx.request(method, url, headers=headers, json=body, params=params, timeout=10.0)
    except (httpx.HTTPError, httpx.InvalidURL, ValueError) as exc:
        raise KeyStoreError(f"the secret store did not answer: {exc.__class__.__name__}") from exc
    try:
        data = resp.json() if resp.content else {}
    except ValueError:
        data = {}
    return resp.status_code, data if isinstance(data, dict) else {}


class SeroKeys:
    """One path in sero, one key per record, delivered to bab's own namespace as one Secret.

    bab calls as itself: a Google ID token for `audience`, which sero pins to bab's subject
    and to one namespace. sero records `acting_email` beside every write and trusts it for
    nothing; no person is behind these writes, so a deployment names the address they are
    recorded under. The first write also asks sero to deliver the path, which onboards the
    application there when it is new."""

    def __init__(self, url: str, audience: str, namespace: str, acting_email: str, directory: str, *,
                 token: Callable[[str], str], app: str = SERO_DEFAULT_APP, secret: str = "bab-datadog-keys",
                 path: str | None = None, http=None, k8s_namespace: str | None = None):
        self.url, self.audience, self.namespace = url.rstrip("/"), audience, namespace
        self.acting_email, self.directory, self.token = acting_email, directory, token
        self.app, self.secret = app, secret
        # Where bab runs, when it knows. sero delivers to the namespace named after the
        # application unless told; naming it turns a Secret delivered somewhere bab cannot
        # mount it into a refusal bab can log.
        self.k8s_namespace = k8s_namespace
        self.path = path or f"apps/{app}/datadog-keys"
        self.http = http or _http
        self._delivered = False
        self._asked = float("-inf")

    # ---- the mount: what a restart finds --------------------------------------

    def get(self, name: str) -> dict | None:
        if not NAME_OK.match(name):
            return None
        try:
            with open(os.path.join(self.directory, name)) as fh:
                record = json.loads(fh.read())
        except (OSError, ValueError):  # no mount, no such file, or not a record
            return None
        return record if isinstance(record, dict) else None

    def all(self) -> dict[str, dict]:
        try:
            names = sorted(os.listdir(self.directory))
        except OSError:
            return {}
        found = {name: self.get(name) for name in names if not name.startswith(".")}
        return {name: record for name, record in found.items() if record is not None}

    # ---- the lane: what bab writes --------------------------------------------

    def _send(self, method: str, route: str, what: str, body: dict | None = None, params: dict | None = None,
              absent_ok: bool = False) -> dict | None:
        try:
            bearer = self.token(self.audience)
        except Exception as exc:  # a token file that is not there is an OSError, not a refusal
            said = exc if isinstance(exc, RuntimeError) else exc.__class__.__name__
            raise KeyStoreError(f"{what}: no identity token for the secret store ({said})") from exc
        status, data = self.http(method, f"{self.url}{route}",
                                 {"Authorization": f"Bearer {bearer}", "Accept": "application/json"}, body, params)
        if absent_ok and status == 404:
            return None
        if not 200 <= status < 300:
            raise KeyStoreError(f"{what}: the secret store answered HTTP {status}")
        return data

    def _where(self) -> dict:
        return {"acting_email": self.acting_email, "namespace": self.namespace, "path": self.path}

    def put(self, name: str, record: dict) -> None:
        if not NAME_OK.match(name):
            raise KeyStoreError(f"{name!r} cannot name a stored key")
        self._send("POST", "/api/service/secrets", f"could not store {name} at {self.path}",
                   {**self._where(), "values": {name: json.dumps(record, sort_keys=True)}, "remove_keys": [], "apply": True})
        self._deliver()

    def _deliver(self) -> None:
        """Ask sero to deliver the path to bab's namespace, once per process. A refusal is
        logged and asked again with the next write. The key is stored either way; until it
        is delivered a restart cannot read it, and the agent's leases get a key of their own."""
        if self._delivered:
            return
        try:
            report = self._send("POST", "/api/service/sync", f"could not deliver {self.path} to the cluster",
                                {**self._where(), "app": self.app, "name": self.secret, "target_name": self.secret,
                                 **({"k8s_namespace": self.k8s_namespace} if self.k8s_namespace else {}),
                                 "refresh_interval": SERO_REFRESH, "apply": True}) or {}
            blocked = [b for b in report.get("blocked") or [] if isinstance(b, str)]
            if blocked:
                raise KeyStoreError(f"could not deliver {self.path} to the cluster: it did not accept {', '.join(blocked)}")
        except KeyStoreError as exc:
            log.warning("%s", exc)
            return
        self._delivered = True

    def redeliver(self) -> None:
        """The store holds a record the mount does not show: a restart before the delivery
        was asked for, or after it was refused. Asked again, at most once a minute."""
        if time.monotonic() - self._asked < SERO_REDELIVER_S:
            return
        self._asked = time.monotonic()
        self._delivered = False
        self._deliver()

    def names(self) -> set[str]:
        """What sero holds at the path right now (it gives names, never values)."""
        held = self._send("GET", "/api/service/secrets", f"could not read which keys are stored at {self.path}",
                          params=self._where(), absent_ok=True)
        return {k for k in (held or {}).get("keys") or [] if isinstance(k, str)}

    def remove(self, name: str) -> None:
        """Take one record out. sero refuses a merge that would leave a path empty, so the
        last record goes with its path."""
        names = self.names()
        if name not in names:
            return
        what = f"could not remove {name} from {self.path}"
        if names == {name}:
            self._send("DELETE", "/api/service/secrets", what, {**self._where(), "apply": True})
        else:
            self._send("POST", "/api/service/secrets", what,
                       {**self._where(), "values": {}, "remove_keys": [name], "apply": True})


def _own_namespace(path: str = "/var/run/secrets/kubernetes.io/serviceaccount/namespace") -> str | None:
    """The Kubernetes namespace this process runs in, or None outside a cluster."""
    try:
        with open(path) as fh:
            return fh.read().strip() or None
    except OSError:
        return None


def sero_keys_from_env(env, directory: str, token: Callable[[str], str], *, secret: str = "bab-datadog-keys",
                       records: str = "datadog-keys", warn: bool = True) -> SeroKeys | None:
    """The secret store when a deployment names all of it, else None: bab then keeps no key
    past its lease, which is how it ran before there was a store to keep one in. `records`
    names the path under the application (`apps/<app>/<records>`) and `secret` the Secret
    it is delivered as, so two kinds of record never share a path or a mount."""
    url, audience, namespace, email = (env.get(k, "").strip() for k in (
        SERO_URL_ENV, SERO_AUDIENCE_ENV, SERO_NAMESPACE_ENV, SERO_ACTING_EMAIL_ENV))
    named = [v for v in (url, audience, namespace, email) if v]
    if len(named) < 4:
        if named and warn:
            log.warning("the secret store is half configured (%s, %s, %s and %s go together): no key is kept past its lease",
                        SERO_URL_ENV, SERO_AUDIENCE_ENV, SERO_NAMESPACE_ENV, SERO_ACTING_EMAIL_ENV)
        return None
    app = env.get(SERO_APP_ENV, "").strip() or SERO_DEFAULT_APP
    return SeroKeys(url, audience, namespace, email, directory, token=token, app=app, secret=secret,
                    path=f"apps/{app}/{records}", k8s_namespace=_own_namespace())


@dataclass(frozen=True)
class Kept:
    """One connection's credential and when it was kept."""

    values: dict[str, str] = field(repr=False)
    kept_at: float = 0.0


class Connections:
    """The credential each connection was made with, one record per integration id.

    A room connects some vendors by handing bab a credential (there is no identity of bab's
    for the vendor to trust). bab's ledger never holds it: it goes to the secret store and
    comes back as a mounted file. A write is in memory at once and on the mount a minute or
    so later, so a read takes whichever of the two was kept last: this process's own write
    before the mount shows it, another replica's write once the mount does. Forgetting is
    remembered the same way, so a record the mount still shows for a minute is not read
    back. With no store named, nothing can be kept and `put` says so; it never pretends."""

    def __init__(self, keys: KeyStore | None, now: Callable[[], float] = time.time):
        self.keys = keys
        self.now = now
        self._held: dict[str, Kept] = {}
        self._gone: dict[str, float] = {}

    @property
    def configured(self) -> bool:
        return self.keys is not None

    def put(self, name: str, values: dict[str, str]) -> Kept:
        if self.keys is None:
            raise KeyStoreError("no secret store is named to keep a credential in")
        kept = Kept(dict(values), float(self.now()))
        self.keys.put(name, {"kept_at": kept.kept_at, "values": kept.values})
        self._held[name] = kept
        self._gone.pop(name, None)
        return kept

    def get(self, name: str) -> Kept | None:
        held = self._held.get(name)
        record = self.keys.get(name) if self.keys is not None else None
        values = (record or {}).get("values")
        if isinstance(values, dict) and all(isinstance(v, str) for v in values.values()):
            try:
                mounted = Kept(dict(values), float(record.get("kept_at") or 0.0))
            except (TypeError, ValueError):
                mounted = Kept(dict(values), 0.0)
            if mounted.kept_at > self._gone.get(name, float("-inf")) and (held is None or mounted.kept_at > held.kept_at):
                return mounted
        return held

    def remove(self, name: str) -> None:
        """Forget one record: gone from this process at once, from the store when it answers."""
        self._held.pop(name, None)
        self._gone[name] = float(self.now())
        if self.keys is not None:
            self.keys.remove(name)


def connections_from_env(env, token: Callable[[str], str]) -> Connections:
    """Where connections' credentials are kept: the secret store when one is named
    (`BAB_SERO_*`), read back from `BAB_CONNECTIONS_DIR` after a restart; else nowhere."""
    return Connections(sero_keys_from_env(env, env.get(CONNECTIONS_DIR_ENV, "").strip() or CONNECTIONS_DEFAULT_DIR, token,
                                          secret=CONNECTIONS_SECRET, records=CONNECTIONS_RECORDS, warn=False))
