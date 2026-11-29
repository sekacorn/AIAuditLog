"""Reader helpers for the attested ``evidence_source`` claim.

``evidence_source`` is what the producer says about where an event's evidence
came from. AIAuditLog stores and digests the value but never checks it, so it
is an attested claim, not proof. A missing value is reported as
``"unspecified"``, which is never written to an event.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable
from typing import Literal

from ai_audit_log.constants import EVIDENCE_SOURCES, EVIDENCE_UNSPECIFIED
from ai_audit_log.models import AuditEvent

EffectiveEvidenceSource = Literal["model", "runtime", "independent", "unspecified"]

EFFECTIVE_EVIDENCE_SOURCES: tuple[str, ...] = (*EVIDENCE_SOURCES, EVIDENCE_UNSPECIFIED)


def effective_evidence_source(event: AuditEvent) -> EffectiveEvidenceSource:
    """Return the event's evidence_source, or ``"unspecified"`` when it is missing.

    A missing value is never treated as any of the writable values.
    """

    if event.evidence_source is None:
        return "unspecified"
    return event.evidence_source


def evidence_source_counts(events: Iterable[AuditEvent]) -> dict[str, int]:
    """Count events per effective evidence source, including zero counts."""

    counts: Counter[str] = Counter(effective_evidence_source(event) for event in events)
    return {value: counts.get(value, 0) for value in EFFECTIVE_EVIDENCE_SOURCES}
