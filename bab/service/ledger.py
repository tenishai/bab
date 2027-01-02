"""The ledger: bab's own record of what was asked, decided, granted and leased.

OpenFGA answers the question; these tables are the audit. In a deployment they
live in a `bab` database on the room's PostgreSQL instance, next to OpenFGA's
own database (BAB_DATABASE_URL, `postgresql+psycopg://...`); `bab serve` refuses
SQLite unless told it is a laptop run. Tests use SQLite in memory. Tables are
created at boot, and a column or an index added since a database was born is
added then too (`Ledger._ensure_columns`); there is no migration tool.
"""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    Index,
    Integer,
    String,
    Text,
    create_engine,
    delete,
    false,
    func,
    select,
    update,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column, sessionmaker

# The kind of the one event a tool call leaves, served or refused: the only kind that is
# written once a call and so the only one that is pruned (`Ledger.prune_tool_calls`).
TOOL_CALLED = "tool.called"
AGENT_MAX = 100  # an agent's name is at most this long (`AgentRow.name`)


class Base(DeclarativeBase):
    pass


class Integration(Base):
    """One connected vendor or account: what bab needs to mint for it."""

    __tablename__ = "integrations"
    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    vendor: Mapped[str] = mapped_column(String(32), nullable=False)
    spec: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)  # role_arn, audience, ...
    ceiling: Mapped[list] = mapped_column(JSON, nullable=False, default=list)  # permissions the connection can honour
    # A cloud account under its organization's row (hub-and-spoke): the parent holds the hub
    # role bab assumes with its own identity, this row the spoke role the hub assumes next. Or a
    # repository set under a service connection (github-<agent> under github): the parent is the
    # connection, this row's spec names the `repositories` a lease is narrowed to. One level deep.
    parent: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime, nullable=False)

    @property
    def kind(self) -> str:
        """`org` (holds an AWS hub role, or names a Google Cloud folder or organization or an
        Azure management group as `parent_resource`), `account` (a cloud account, project or
        subscription under an org or flat, or any child of a connection), or `connection` (a
        service connected once, with no parent)."""
        if self.parent:
            return "account"
        spec = self.spec or {}
        if spec.get("hub_role_arn") or spec.get("parent_resource"):
            return "org"
        if spec.get("role_arn") or spec.get("spoke_role_arn") or spec.get("project") or spec.get("subscription"):
            return "account"
        return "connection"


class AgentRow(Base):
    """One agent the room knows, and which pod identity is that agent (from the topology push)."""

    __tablename__ = "agents"
    name: Mapped[str] = mapped_column(String(100), primary_key=True)
    team: Mapped[str] = mapped_column(String(100), nullable=False)
    namespace: Mapped[str | None] = mapped_column(String(63), nullable=True, index=True)
    service_account: Mapped[str | None] = mapped_column(String(253), nullable=True)
    # The agent runs its own code: the room does not build it (from the topology push).
    own_code: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, server_default=false())
    updated_at: Mapped[datetime] = mapped_column(DateTime, nullable=False)


class Request(Base):
    __tablename__ = "requests"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    agent: Mapped[str] = mapped_column(String(100), nullable=False, index=True)
    integration: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    permissions: Mapped[list] = mapped_column(JSON, nullable=False)
    requested_by: Mapped[str] = mapped_column(String(320), nullable=False)
    note: Mapped[str | None] = mapped_column(Text, nullable=True)
    # standing | lease | repositories | scoped
    kind: Mapped[str] = mapped_column(String(16), nullable=False, default="standing")
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="pending", index=True)  # + withdrawn, expired
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    decided_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    decided_by: Mapped[str | None] = mapped_column(String(320), nullable=True)
    reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    outcome: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)  # per permission: granted|refused + why
    # kind repositories: what an owner's pick would change on a set that carries grants,
    # {"added": [...], "removed": [...]}; a reviewer's approval applies it to the integration.
    proposal: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    # kind scoped: what the one write shape in `permissions` is asked for (bab/shapes.py):
    # {"v", "where": {dimension: [values]}, "labels", "flags", "widened_because", "days"}. A
    # dimension `where` leaves out is the whole of it. Once a reviewer narrows it, this is
    # what was granted and `outcome.narrowed_from` what was asked.
    scope: Mapped[dict | None] = mapped_column(JSON, nullable=True)


class GrantRow(Base):
    __tablename__ = "grants"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    request_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    agent: Mapped[str] = mapped_column(String(100), nullable=False, index=True)
    integration: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    permission: Mapped[str] = mapped_column(String(100), nullable=False)
    gated: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    expires_at: Mapped[str | None] = mapped_column(String(32), nullable=True)  # RFC 3339 or None = standing
    granted_by: Mapped[str] = mapped_column(String(320), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    revoked_by: Mapped[str | None] = mapped_column(String(320), nullable=True)
    # A grant of a write shape: the scope it was approved for, as `Request.scope` has it.
    # None on any other grant. Several rows may name one shape for one agent on one
    # integration, each with a scope and an end of its own; the store holds one tuple for
    # them all, and this row says what the grant opens and until when.
    scope: Mapped[dict | None] = mapped_column(JSON, nullable=True)


class Lease(Base):
    __tablename__ = "leases"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    agent: Mapped[str] = mapped_column(String(100), nullable=False, index=True)
    integration: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    permissions: Mapped[list] = mapped_column(JSON, nullable=False)
    task: Mapped[str | None] = mapped_column(Text, nullable=True)
    minter: Mapped[str] = mapped_column(String(32), nullable=False)  # the vendor key in the minters registry
    issued_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, index=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    handle: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)  # what the minter needs to end it early
    # None: the agent asked with its own token. "gateway": the tool gateway asked for it.
    # "proxy": a carried MCP call needed it. "tools": one of bab's own tools took it.
    via: Mapped[str | None] = mapped_column(String(16), nullable=True)


class Event(Base):
    __tablename__ = "events"
    # Two readers want an index. The room lists one agent's rows of a kind, newest first,
    # and asks for the newest alone (agent, kind, id); the pruning of `tool.called` rows
    # deletes one kind's rows older than a day (kind, at).
    __table_args__ = (Index("ix_events_agent_kind_id", "agent", "kind", "id"),
                      Index("ix_events_kind_at", "kind", "at"))
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    at: Mapped[datetime] = mapped_column(DateTime, nullable=False, index=True)
    kind: Mapped[str] = mapped_column(String(32), nullable=False)
    actor: Mapped[str | None] = mapped_column(String(320), nullable=True)
    # The agent the row is about: `detail.agent`, kept beside it so a reader that asks for
    # one agent's rows reads an index and no JSON. None on a row that names no agent.
    agent: Mapped[str | None] = mapped_column(String(AGENT_MAX), nullable=True)
    detail: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)


class Ledger:
    def __init__(self, url: str = "sqlite+pysqlite:///:memory:"):
        kwargs = {"connect_args": {"check_same_thread": False}} if url.startswith("sqlite") else {}
        from sqlalchemy.pool import StaticPool

        if ":memory:" in url:
            kwargs["poolclass"] = StaticPool
        self.engine = create_engine(url, **kwargs)
        Base.metadata.create_all(self.engine)
        self._ensure_columns()
        self.sessions = sessionmaker(self.engine, expire_on_commit=False)

    def _ensure_columns(self) -> None:
        """create_all never alters an existing table; a column added after a database was
        born is added here, once, by name, and so is an index. Small enough not to want a
        migration tool yet."""
        from sqlalchemy import inspect, text
        from sqlalchemy.schema import CreateIndex

        have = {c["name"] for c in inspect(self.engine).get_columns("integrations")}
        if "parent" not in have:
            with self.engine.begin() as conn:
                conn.execute(text("ALTER TABLE integrations ADD COLUMN parent VARCHAR(64)"))
        have = {c["name"] for c in inspect(self.engine).get_columns("leases")}
        if "via" not in have:
            with self.engine.begin() as conn:
                conn.execute(text("ALTER TABLE leases ADD COLUMN via VARCHAR(16)"))
        have = {c["name"] for c in inspect(self.engine).get_columns("requests")}
        if "proposal" not in have:
            with self.engine.begin() as conn:
                conn.execute(text("ALTER TABLE requests ADD COLUMN proposal JSON"))
        if "scope" not in have:
            with self.engine.begin() as conn:
                conn.execute(text("ALTER TABLE requests ADD COLUMN scope JSON"))
        have = {c["name"] for c in inspect(self.engine).get_columns("grants")}
        if "scope" not in have:
            with self.engine.begin() as conn:
                conn.execute(text("ALTER TABLE grants ADD COLUMN scope JSON"))
        have = {c["name"] for c in inspect(self.engine).get_columns("agents")}
        if "own_code" not in have:
            with self.engine.begin() as conn:
                conn.execute(text("ALTER TABLE agents ADD COLUMN own_code BOOLEAN NOT NULL DEFAULT FALSE"))
        have = {c["name"] for c in inspect(self.engine).get_columns("events")}
        if "agent" not in have:
            # The rows already there say their agent in `detail` alone: each is given its
            # column once, here, so the filter on the column finds the old rows too.
            named = Event.detail["agent"].as_string()
            with self.engine.begin() as conn:
                conn.execute(text(f"ALTER TABLE events ADD COLUMN agent VARCHAR({AGENT_MAX})"))
                conn.execute(update(Event).where(named.is_not(None), func.length(named) <= AGENT_MAX).values(agent=named))
        with self.engine.begin() as conn:
            for index in sorted(Event.__table__.indexes, key=lambda i: i.name):
                conn.execute(CreateIndex(index, if_not_exists=True))

    def session(self) -> Session:
        return self.sessions()

    def event(self, s: Session, at: datetime, kind: str, actor: str | None, **detail) -> None:
        agent = detail.get("agent")
        s.add(Event(at=at, kind=kind, actor=actor, detail=detail,
                    agent=agent if isinstance(agent, str) and len(agent) <= AGENT_MAX else None))

    def last_tool_call(self, s: Session, agent: str) -> Event | None:
        """The newest `tool.called` row about `agent`, or None: one read of the index."""
        return s.scalar(select(Event).where(Event.agent == agent, Event.kind == TOOL_CALLED)
                        .order_by(Event.id.desc()).limit(1))

    def prune_tool_calls(self, s: Session, before: datetime) -> int:
        """Delete the `tool.called` rows written before `before`, and say how many went.
        No other kind is touched: every other row is the audit, and stays."""
        gone = s.execute(delete(Event).where(Event.kind == TOOL_CALLED, Event.at < before.replace(tzinfo=None))
                         .execution_options(synchronize_session=False))
        return gone.rowcount or 0

    def resolve_agent(self, s: Session, name: str, namespace: str | None) -> str | None:
        """Which agent a pod identity is. `name` is the service account; a row whose
        (namespace, service_account) matches wins, then a row named like the service
        account. None when the room's topology knows agents and this is not one of them;
        `name` itself when no topology has been pushed yet."""
        if s.scalar(select(AgentRow.name).limit(1)) is None:
            return name
        if namespace:
            hit = s.scalar(select(AgentRow.name).where(AgentRow.namespace == namespace,
                                                       AgentRow.service_account == name))
            if hit:
                return hit
        return s.scalar(select(AgentRow.name).where(AgentRow.name == name))

    def active_grants_on(self, s: Session, integration: str) -> list[GrantRow]:
        return list(s.scalars(select(GrantRow).where(GrantRow.integration == integration, GrantRow.revoked_at.is_(None))))

    def active_grants(self, s: Session, agent: str, integration: str | None = None) -> list[GrantRow]:
        q = select(GrantRow).where(GrantRow.agent == agent, GrantRow.revoked_at.is_(None))
        if integration:
            q = q.where(GrantRow.integration == integration)
        return list(s.scalars(q.order_by(GrantRow.id)))

    def live_scopes(self, s: Session, agent: str, integration: str, cutoff: str) -> dict[str, list[dict]]:
        """The scoped grants `agent` holds on `integration` that are in force at `cutoff`
        (RFC 3339): not revoked, not gated, not past their end. By permission, each
        `{"grant": id, "scope": the scope, "expires_at": its end or None}`, oldest first.
        What enforces a write shape reads this on every call: the row says what is open."""
        out: dict[str, list[dict]] = {}
        for g in self.active_grants(s, agent, integration):
            if not isinstance(g.scope, dict) or g.gated or (g.expires_at and g.expires_at <= cutoff):
                continue
            out.setdefault(g.permission, []).append({"grant": g.id, "scope": g.scope, "expires_at": g.expires_at})
        return out
