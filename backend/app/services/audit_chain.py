"""Append-only, hash-chained audit trail (ASVS V7.1–V7.4).

Each row stores ``entry_hash = SHA-256(prev_hash || canonical_json(payload))`` where the
payload is also persisted verbatim in ``entry_payload``. Verification therefore detects
tampering with any column, the stored payload, the hash, or the chain linkage.

The migration comments document the PostgreSQL grant that restricts the application role
to INSERT + SELECT on ``audit_events`` (no UPDATE / DELETE).
"""

from __future__ import annotations

import asyncio
import hashlib
import json
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from ..models import AuditEvent

if TYPE_CHECKING:  # pragma: no cover
    from ..models import User

GENESIS_HASH = b"\x00" * 32
# PostgreSQL transaction-scoped advisory lock key that serialises audit appends across
# API workers. Without it, two workers could read the same tail hash and fork the chain.
AUDIT_CHAIN_LOCK_KEY = 0x5E17A0D1


def ensure_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def iso_utc(value: datetime) -> str:
    return ensure_utc(value).isoformat(timespec="microseconds")


def canonical_json(payload: dict[str, Any]) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def compute_entry_hash(prev_hash: bytes, payload_json: str) -> bytes:
    return hashlib.sha256(prev_hash + payload_json.encode("utf-8")).digest()


def build_payload(
    *,
    actor_id: str | None,
    actor_email: str | None,
    action: str,
    entity_type: str,
    entity_id: str | None,
    diff: dict[str, Any],
    ip: str | None,
    created_at: datetime,
) -> dict[str, Any]:
    return {
        "actor_id": actor_id,
        "actor_email": actor_email,
        "action": action,
        "entity_type": entity_type,
        "entity_id": entity_id,
        "diff": diff,
        "ip": ip,
        "created_at": iso_utc(created_at),
    }


async def append_audit(
    session: AsyncSession,
    lock: asyncio.Lock | None,
    *,
    actor: "User | None" = None,
    action: str,
    entity_type: str,
    entity_id: str | None = None,
    diff: dict[str, Any] | None = None,
    ip: str | None = None,
    created_at: datetime | None = None,
) -> AuditEvent:
    """Append one audit event to the chain (flushed, not committed).

    Callers commit the surrounding transaction after their business changes succeed so
    the audit row and the mutation it describes become visible atomically.
    """
    created = ensure_utc(created_at or datetime.now(UTC))
    payload = build_payload(
        actor_id=actor.id if actor else None,
        actor_email=actor.email if actor else None,
        action=action,
        entity_type=entity_type,
        entity_id=str(entity_id) if entity_id is not None else None,
        diff=diff or {},
        ip=ip,
        created_at=created,
    )
    payload_json = canonical_json(payload)

    guard = lock if lock is not None else _noop_lock()
    async with guard:
        bind = session.get_bind()
        if bind is not None and bind.dialect.name == "postgresql":
            # Transaction-scoped: released automatically on COMMIT/ROLLBACK.
            await session.execute(
                text("SELECT pg_advisory_xact_lock(:key)"), {"key": AUDIT_CHAIN_LOCK_KEY}
            )
        previous = (
            await session.execute(
                select(AuditEvent.entry_hash).order_by(AuditEvent.id.desc()).limit(1)
            )
        ).scalar_one_or_none()
        prev_hash = bytes(previous) if previous is not None else GENESIS_HASH
        entry_hash = compute_entry_hash(prev_hash, payload_json)
        event = AuditEvent(
            actor_id=payload["actor_id"],
            actor_email=payload["actor_email"],
            action=action,
            entity_type=entity_type,
            entity_id=payload["entity_id"],
            diff=payload["diff"],
            ip=ip,
            created_at=created,
            prev_hash=prev_hash,
            entry_hash=entry_hash,
            entry_payload=payload_json,
        )
        session.add(event)
        await session.flush()
        return event


class _NoopLock:
    async def __aenter__(self) -> None:
        return None

    async def __aexit__(self, *exc: object) -> None:
        return None


def _noop_lock() -> _NoopLock:
    return _NoopLock()


def _reconstruct_payload(row: AuditEvent) -> dict[str, Any]:
    return build_payload(
        actor_id=row.actor_id,
        actor_email=row.actor_email,
        action=row.action,
        entity_type=row.entity_type,
        entity_id=row.entity_id,
        diff=row.diff or {},
        ip=row.ip,
        created_at=row.created_at,
    )


async def verify_chain(session: AsyncSession) -> dict[str, Any]:
    """Walk the whole chain and report the first inconsistency, if any."""
    rows = (await session.execute(select(AuditEvent).order_by(AuditEvent.id))).scalars().all()
    previous = GENESIS_HASH
    for index, row in enumerate(rows, start=1):
        stored_prev = bytes(row.prev_hash)
        stored_hash = bytes(row.entry_hash)
        if stored_prev != previous:
            return {
                "valid": False,
                "checked": index,
                "total": len(rows),
                "first_broken_id": row.id,
                "reason": "previous-hash linkage mismatch",
            }
        expected_payload = canonical_json(_reconstruct_payload(row))
        if row.entry_payload != expected_payload:
            return {
                "valid": False,
                "checked": index,
                "total": len(rows),
                "first_broken_id": row.id,
                "reason": "event payload does not match its stored columns",
            }
        if compute_entry_hash(stored_prev, row.entry_payload) != stored_hash:
            return {
                "valid": False,
                "checked": index,
                "total": len(rows),
                "first_broken_id": row.id,
                "reason": "entry hash mismatch",
            }
        previous = stored_hash
    return {
        "valid": True,
        "checked": len(rows),
        "total": len(rows),
        "first_broken_id": None,
        "reason": None,
    }
