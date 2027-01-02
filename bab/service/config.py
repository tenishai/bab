"""Build the service from the environment. One place that reads BAB_* for `bab serve`."""

from __future__ import annotations

import os

from bab import catalogue as cat_mod
from bab.service.app import Settings, create_app
from bab.service.identity import ConsoleAuth, JwksVerifier, StaticVerifier, TokenReviewVerifier
from bab.service.ledger import Ledger
from bab.service.minters import default_minters
from bab.store import OpenFgaStore

K8S_TOKEN = "/var/run/secrets/kubernetes.io/serviceaccount/token"
K8S_CA = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt"


def _required(name: str) -> str:
    v = os.environ.get(name, "").strip()
    if not v:
        raise SystemExit(f"{name} is required")
    return v


def _on(name: str) -> bool:
    """An optional switch: off unless the variable says 1, true, yes or on."""
    return os.environ.get(name, "").strip().lower() in ("1", "true", "yes", "on")


def _off(name: str) -> bool:
    """A switch that is on unless the variable says 0, false, no or off. This is the test for
    "says so": unset, empty or anything else is not off, so a typo keeps the safer setting."""
    return os.environ.get(name, "").strip().lower() in ("0", "false", "no", "off")


# `bab serve`: a level request that no reviewer decides lapses after this many hours (a week).
REQUEST_TTL_HOURS = 168


def _hours(name: str, default: int) -> int:
    """A whole number of hours from the environment: `default` when unset or empty, 0 allowed.
    Anything else stops the start with one line."""
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    if not (raw.isascii() and raw.isdigit()):
        raise SystemExit(f"{name} {raw!r}: a whole number of hours, 0 to never lapse")
    return int(raw)


def agent_verifier():
    mode = os.environ.get("BAB_IDENTITY", "tokenreview").strip()
    audience = os.environ.get("BAB_TOKEN_AUDIENCE", "bab")
    if mode == "tokenreview":
        api = os.environ.get("BAB_K8S_API", "https://kubernetes.default.svc")
        with open(os.environ.get("BAB_K8S_TOKEN_FILE", K8S_TOKEN)) as fh:
            bearer = fh.read().strip()
        return TokenReviewVerifier(api, bearer, audience, os.environ.get("BAB_K8S_CA_FILE", K8S_CA))
    if mode.startswith("jwks:"):
        return JwksVerifier(mode[len("jwks:"):], audience, os.environ.get("BAB_JWKS_URI") or None)
    if mode.startswith("static:"):  # "static:token=agent,token2=agent2" for local runs only
        pairs = (p.split("=", 1) for p in mode[len("static:"):].split(",") if "=" in p)
        return StaticVerifier({k: v for k, v in pairs})
    raise SystemExit(f"BAB_IDENTITY {mode!r}: tokenreview | jwks:<issuer> | static:<token=agent,...>")


def proxy_verifier():
    """How an agent is known on a call a tool gateway forwards (`/mcp/<integration>`): the same
    way as on a lease, but by the token the agent sent the gateway, whose audience is the
    gateway's. None when no such audience is named, and the route then refuses."""
    audience = os.environ.get("BAB_PROXY_TOKEN_AUDIENCE", "").strip()
    if not audience:
        return None
    verifier = agent_verifier()
    verifier.audience = audience
    return verifier


def own_toolsets(cat=None):
    """bab's own tools that are on: `BAB_TOOLS`, comma separated, none by default. A name
    bab does not have, or a toolset that lacks what it needs here (a package, or what the
    catalogue has to say for it), stops the start with one line."""
    from bab.service import tools

    try:
        return tools.load(tools.named(os.environ.get("BAB_TOOLS", "")), cat)
    except tools.ToolsetError as exc:
        raise SystemExit(str(exc)) from exc


def _workers() -> int:
    raw = os.environ.get("BAB_TOOLS_WORKERS", "").strip()
    if not raw:
        return 8
    if not raw.isdigit() or int(raw) < 1:
        raise SystemExit(f"BAB_TOOLS_WORKERS {raw!r}: a whole number, 1 or more")
    return int(raw)


def _days() -> int:
    """How many days a tool call stays on record: `BAB_TOOL_CALL_DAYS`, 30 unless it says."""
    raw = os.environ.get("BAB_TOOL_CALL_DAYS", "").strip()
    if not raw:
        return 30
    if not raw.isdigit() or int(raw) < 1:
        raise SystemExit(f"BAB_TOOL_CALL_DAYS {raw!r}: a whole number of days, 1 or more")
    return int(raw)


def build_app():
    cat = cat_mod.load(os.environ.get("BAB_CATALOGUE", "catalogues/room.yaml"))
    url, token = _required("BAB_FGA_URL"), os.environ.get("BAB_FGA_TOKEN") or None
    store_id, model_id = os.environ.get("BAB_FGA_STORE_ID"), os.environ.get("BAB_FGA_MODEL_ID")
    if not store_id:  # nothing pre-provisioned: find or create the store by name, write the model
        from bab.service.fga_boot import ensure_store_and_model

        store_id, model_id = ensure_store_and_model(url, cat, os.environ.get("BAB_FGA_STORE_NAME", "bab"), token,
                                                    os.environ.get("BAB_FGA_CLI") or None)
    store = OpenFgaStore(url, store_id, model_id or None, token)
    db = _required("BAB_DATABASE_URL")  # the room's PostgreSQL, a `bab` database beside OpenFGA's
    if db.startswith("sqlite") and os.environ.get("BAB_ALLOW_SQLITE") != "1":
        raise SystemExit("BAB_DATABASE_URL points at SQLite; a deployment uses PostgreSQL "
                         "(set BAB_ALLOW_SQLITE=1 for a laptop run)")
    ledger = Ledger(db)
    settings = Settings(room=_required("BAB_ROOM"), admin_team=_required("BAB_ADMIN_TEAM"),
                        security_team=_required("BAB_SECURITY_TEAM"),
                        gateway_service_account=os.environ.get("BAB_GATEWAY_SERVICE_ACCOUNT", "").strip() or None,
                        reviewer_not_requester=not _off("BAB_REVIEWER_NOT_REQUESTER"),
                        request_ttl_hours=_hours("BAB_REQUEST_TTL_HOURS", REQUEST_TTL_HOURS),
                        reviewers_from_room=_on("BAB_REVIEWERS_FROM_ROOM"), tools_workers=_workers(),
                        tool_call_days=_days(),
                        aws_change_policy=os.environ.get("BAB_AWS_CHANGE_POLICY", "bab-changes").strip())
    return create_app(store, cat, ledger, agent_verifier(), ConsoleAuth(_required("BAB_CONSOLE_TOKEN")),
                      default_minters(cat), settings, proxy_verifier=proxy_verifier(), toolsets=own_toolsets(cat))
