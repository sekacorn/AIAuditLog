"""Safe in-memory filtering."""

from __future__ import annotations

from collections.abc import Iterable

from ai_audit_log.evidence import EFFECTIVE_EVIDENCE_SOURCES, effective_evidence_source
from ai_audit_log.models import AuditEvent


def filter_events(
    events: Iterable[AuditEvent],
    *,
    event_type: str | None = None,
    status: str | None = None,
    stream_id: str | None = None,
    limit: int = 100,
    evidence_source: str | None = None,
) -> list[AuditEvent]:
    """Filter events with deterministic ordering and a hard limit.

    ``evidence_source`` matches the effective value, so ``"unspecified"`` must
    be asked for explicitly to select events that do not state one.
    """

    if limit < 1 or limit > 10_000:
        raise ValueError("limit must be between 1 and 10000")
    if evidence_source is not None and evidence_source not in EFFECTIVE_EVIDENCE_SOURCES:
        raise ValueError(f"unsupported evidence_source filter: {evidence_source}")
    result: list[AuditEvent] = []
    for event in sorted(events, key=lambda item: (item.recorded_time, item.event_id)):
        if event_type is not None and event.event_type != event_type:
            continue
        if status is not None and event.outcome.status != status:
            continue
        if stream_id is not None and event.integrity.stream_id != stream_id:
            continue
        if evidence_source is not None and effective_evidence_source(event) != evidence_source:
            continue
        result.append(event)
        if len(result) >= limit:
            break
    return result
