import asyncio
import json
from typing import Dict, Set, Optional, Any
from datetime import datetime, timezone
from app.core.logging import logger

class TelemetryBroadcaster:
    """
    In-memory broadcast hub for real-time agent execution events.
    Enforces case-level channel isolation and thread-safe async queue dispatch.
    """
    def __init__(self):
        # Maps case_id -> set of asyncio.Queue
        self._case_subscribers: Dict[str, Set[asyncio.Queue]] = {}
        self._lock = asyncio.Lock()

    async def subscribe(self, case_id: str) -> asyncio.Queue:
        queue: asyncio.Queue = asyncio.Queue(maxsize=100)
        async with self._lock:
            if case_id not in self._case_subscribers:
                self._case_subscribers[case_id] = set()
            self._case_subscribers[case_id].add(queue)
            logger.info(f"[SSE Telemetry] New subscriber for case {case_id} (Active: {len(self._case_subscribers[case_id])})")
        return queue

    async def unsubscribe(self, case_id: str, queue: asyncio.Queue):
        async with self._lock:
            if case_id in self._case_subscribers:
                self._case_subscribers[case_id].discard(queue)
                if not self._case_subscribers[case_id]:
                    del self._case_subscribers[case_id]
                logger.info(f"[SSE Telemetry] Subscriber removed for case {case_id}")

    async def broadcast_event(self, case_id: str, event_data: Dict[str, Any]):
        """
        Broadcasts an agent execution event to all listeners connected to case_id.
        Prevents slow listeners from blocking the pipeline via put_nowait with overflow dropping.
        """
        event_payload = {
            **event_data,
            "timestamp": event_data.get("timestamp") or datetime.now(timezone.utc).isoformat()
        }
        raw_msg = json.dumps(event_payload)

        async with self._lock:
            subscribers = list(self._case_subscribers.get(case_id, []))

        for q in subscribers:
            try:
                q.put_nowait(raw_msg)
            except asyncio.QueueFull:
                logger.warning(f"[SSE Telemetry] Queue full for subscriber on case {case_id}, dropping message")

telemetry_broadcaster = TelemetryBroadcaster()
