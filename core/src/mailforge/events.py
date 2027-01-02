"""In-process pub/sub for SSE tenant events, with DB-poll fallback.

Honest scope: this bus lives in one API process. Ingest publishes here for
instant delivery to SSE clients connected to the same process; the SSE
endpoint also polls ``outbox_events`` (the durable record ingest writes in
the same transaction as the message), so events from other processes are
delivered within the poll interval and a dropped queue item is recovered
by polling. Event payloads carry IDs only — never OTP codes or bodies.
"""

from __future__ import annotations

import asyncio
from typing import Any
from uuid import UUID

MAX_QUEUED_EVENTS_PER_SUBSCRIBER = 100


class EventBus:
    """Per-user fan-out of tenant events to live SSE subscribers."""

    def __init__(self) -> None:
        self._subscribers: dict[str, set[asyncio.Queue[dict[str, Any]]]] = {}

    def subscribe(self, user_id: UUID | str) -> asyncio.Queue[dict[str, Any]]:
        queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue(
            maxsize=MAX_QUEUED_EVENTS_PER_SUBSCRIBER
        )
        self._subscribers.setdefault(str(user_id), set()).add(queue)
        return queue

    def unsubscribe(self, user_id: UUID | str, queue: asyncio.Queue[dict[str, Any]]) -> None:
        subscribers = self._subscribers.get(str(user_id))
        if subscribers is None:
            return
        subscribers.discard(queue)
        if not subscribers:
            del self._subscribers[str(user_id)]

    def publish(self, user_id: UUID | str, event: dict[str, Any]) -> int:
        """Deliver ``event`` to this user's subscribers; returns fan-out count.

        A full queue drops the event for that subscriber only; the SSE
        DB-poll fallback re-reads it from ``outbox_events``.
        """
        delivered = 0
        for queue in list(self._subscribers.get(str(user_id), ())):
            try:
                queue.put_nowait(event)
                delivered += 1
            except asyncio.QueueFull:
                continue
        return delivered

    def subscriber_count(self, user_id: UUID | str) -> int:
        return len(self._subscribers.get(str(user_id), ()))


# Process-wide default used when app.state has no bus (tests, worker).
default_event_bus = EventBus()


def build_tenant_event(
    *,
    event_id: str,
    event_type: str,
    message_id: str | None,
    alias_id: str | None,
    created_at: str | None = None,
) -> dict[str, Any]:
    """ID-only SSE event payload (never OTP code, subject, or body)."""
    return {
        "id": event_id,
        "type": event_type,
        "message_id": message_id,
        "alias_id": alias_id,
        "created_at": created_at,
    }
