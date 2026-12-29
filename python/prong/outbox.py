"""Reports waiting to be sent to Prong, sent off the request path with retries. Not generated, standard library only.

    outbox = Outbox(Client(os.environ["PRONG_KEY"]))
    await outbox.add({"kind": "install", "request": install_request(plan, {"outcome": "installed"})})
    await outbox.flush()

Prong's client blocks, so the outbox sends from a worker thread (asyncio.to_thread) and never holds up your event loop.
"""

from __future__ import annotations

import asyncio
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Literal, NotRequired, Protocol, TypedDict

from ._core import RpcError, Transport
from .reports import DroppedFriction, DroppedText, FeedbackRequest, InstallRequest, SessionRequest

__all__ = ["FeedbackReport", "InstallReport", "MemoryOutboxStore", "Outbox", "OutboxEntry", "OutboxEvent", "OutboxReport",
           "OutboxStore", "SessionReport"]


class InstallReport(TypedDict):
    """An install's report, for reports.Install."""

    kind: Literal["install"]
    request: InstallRequest


class SessionReport(TypedDict):
    """A session's report on one plugin, for reports.Session."""

    kind: Literal["session"]
    request: SessionRequest


class FeedbackReport(TypedDict):
    """Feedback, for reports.Feedback."""

    kind: Literal["feedback"]
    request: FeedbackRequest


OutboxReport = InstallReport | SessionReport | FeedbackReport
"""One report to send: a request for reports.Install, reports.Session or reports.Feedback, by kind."""


@dataclass(frozen=True)
class OutboxEntry:
    """A queued report as its store holds it. id is the store's own, for remove and later; attempts is how many times
    sending it has failed."""

    id: str | int
    report: OutboxReport
    attempts: int


class OutboxEvent(TypedDict):
    """Something an Outbox tells its log: what happened, never a report's contents or Prong's message.

    session_texts_dropped: Prong didn't keep some of a session report's texts (texts says which and why), a sign the
    prompt that wrote them let a specific through. session_friction_dropped: Prong didn't keep some of a session
    report's friction evidence, or its messages (friction says which and why). install_report_refused,
    session_report_refused and feedback_report_refused: Prong refused a report (reason says why), which sending again
    wouldn't change, so it was dropped.
    """

    event: Literal["session_texts_dropped", "session_friction_dropped", "install_report_refused",
                   "session_report_refused", "feedback_report_refused"]
    texts: NotRequired[list[DroppedText]]
    friction: NotRequired[list[DroppedFriction]]
    reason: NotRequired[str]


class OutboxStore(Protocol):
    """Holds the reports an Outbox sends. MemoryOutboxStore is the default; keep them in your database instead so
    reports outlive a restart and several instances of your backend share one queue. A session report may say how a
    session went in the model's words (its review and narrative), so a store that writes to disk should seal it."""

    async def add(self, report: OutboxReport) -> None:
        """Queues a report, due at once."""
        ...

    async def due(self, limit: int) -> list[OutboxEntry]:
        """Up to limit reports whose time has come, longest waiting first."""
        ...

    async def remove(self, entry: OutboxEntry) -> None:
        """Drops a report, sent or refused."""
        ...

    async def later(self, entry: OutboxEntry, delay: float) -> None:
        """Counts a failed attempt and puts the report off for delay seconds."""
        ...

    async def waiting_install(self, install_id: str) -> bool:
        """Whether an install report for install_id is still queued."""
        ...


_METHODS = {"install": "reports.Install", "session": "reports.Session", "feedback": "reports.Feedback"}


class Outbox:
    """Sends reports to Prong from a queue, so your request path never waits on Prong.

    A report that fails is tried again later, backing off from 5 seconds to an hour, or after Prong's Retry-After when
    rate limited. Sending a report twice changes nothing at Prong (an install's outcomes and a session's report are
    each taken once), so a retry after a send that timed out is safe. A report Prong refuses is dropped, but for a
    session report whose install's own report is still queued: Prong takes a session report only once the install is
    reported.

    store holds the queue (a MemoryOutboxStore unless given); batch is the most reports one flush sends; timeout is how
    long one report may take to send, in seconds; log hears what happened to reports Prong took only in part, or
    refused.
    """

    def __init__(self, client: Transport, *, store: OutboxStore | None = None, batch: int = 16,
                 timeout: float = 5.0, log: Callable[[OutboxEvent], None] | None = None) -> None:
        self.store: OutboxStore = store if store is not None else MemoryOutboxStore()
        self._client = client
        self._batch = batch
        self._timeout = timeout
        self._log = log or (lambda _: None)
        self._running: asyncio.Task[int] | None = None

    async def add(self, report: OutboxReport) -> None:
        """Queues a report, to go with the next flush."""
        await self.store.add(report)

    async def flush(self) -> int:
        """Sends the reports that are due, one batch, and says how many Prong took. Calls made while one runs share
        it."""
        if self._running is None or self._running.done():
            self._running = asyncio.ensure_future(self._send())
        # Shielded, so that a caller who gives up waiting doesn't stop the batch the others are waiting on.
        return await asyncio.shield(self._running)

    async def _send(self) -> int:
        sent = 0
        for entry in await self.store.due(self._batch):
            report = entry.report
            try:
                result = await asyncio.to_thread(self._client.call, _METHODS[report["kind"]], report["request"],
                                                 self._timeout)
                dropped = result.get("textsDropped") if report["kind"] == "session" and isinstance(result, dict) else None
                if isinstance(dropped, list) and dropped:
                    self._log({"event": "session_texts_dropped",
                               "texts": [{"field": d.get("field"), "reason": d.get("reason")} for d in dropped]})
                friction = result.get("frictionDropped") if report["kind"] == "session" and isinstance(result, dict) else None
                if isinstance(friction, list) and friction:
                    self._log({"event": "session_friction_dropped",
                               "friction": [{"index": d.get("index"), **({"message": True} if d.get("message") else {}),
                                             "reason": d.get("reason")} for d in friction]})
                await self.store.remove(entry)
                sent += 1
            except Exception as error:  # noqa: BLE001 - any failure is retried later
                if (isinstance(error, RpcError) and error.reason == "invalidArgument"
                        and not (report["kind"] == "session"
                                 and await self.store.waiting_install(report["request"]["installId"]))):
                    self._log({"event": f"{report['kind']}_report_refused", "reason": error.reason})  # type: ignore[typeddict-item]
                    await self.store.remove(entry)
                    continue
                if isinstance(error, RpcError) and error.reason == "rateLimited":
                    seconds = max(1, error.retry_after_seconds if error.retry_after_seconds is not None else 60)
                else:
                    seconds = min(3600, 5 * 2 ** min(10, entry.attempts))
                await self.store.later(entry, seconds)
        return sent


@dataclass
class _Queued:
    id: int
    report: OutboxReport
    attempts: int
    due_at: float


class MemoryOutboxStore:
    """An OutboxStore in this process's memory: what's queued is lost when the process ends. max_size is the most
    reports it holds (past it, the longest waiting is dropped); now is the clock, in seconds since the epoch."""

    def __init__(self, max_size: int = 10_000, now: Callable[[], float] = time.time) -> None:
        self._entries: list[_Queued] = []
        self._next = 0
        self._max = max_size
        self._now = now

    @property
    def size(self) -> int:
        """How many reports are queued."""
        return len(self._entries)

    async def add(self, report: OutboxReport) -> None:
        self._next += 1
        self._entries.append(_Queued(self._next, report, 0, self._now()))
        if len(self._entries) > self._max:
            self._entries.pop(0)

    async def due(self, limit: int) -> list[OutboxEntry]:
        at = self._now()
        waiting = sorted((e for e in self._entries if e.due_at <= at), key=lambda e: (e.due_at, e.id))
        return [OutboxEntry(e.id, e.report, e.attempts) for e in waiting[:limit]]

    async def remove(self, entry: OutboxEntry) -> None:
        self._entries = [e for e in self._entries if e.id != entry.id]

    async def later(self, entry: OutboxEntry, delay: float) -> None:
        for e in self._entries:
            if e.id == entry.id:
                e.attempts += 1
                e.due_at = self._now() + delay

    async def waiting_install(self, install_id: str) -> bool:
        return any(r["kind"] == "install" and r["request"]["installId"] == install_id
                   for r in (e.report for e in self._entries))
