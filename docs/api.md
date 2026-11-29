# Python API

Primary imports:

```python
from ai_audit_log import AuditEvent, AuditRecorder, EventBuilder, JsonlStore, Outcome, Source
from ai_audit_log.models import Actor
```

Use `EventBuilder` to create validated privacy-filtered events, `AuditRecorder`
to append chained events with local cooperating-writer coordination, `JsonlStore` for JSONL streams, `SQLiteIndex` for
query indexing, `ChainVerifier` for integrity checks, and `Checkpoint` helpers
for stream summaries.

Additional helpers:

- `ai_audit_log.rotation` for stream rotation policies.
- `ai_audit_log.compression` for deterministic gzip files.
- `ai_audit_log.migration` for conservative early-schema migration.
- `ai_audit_log.checkpoint_policy` for signed checkpoint policy checks.
- `ai_audit_log.otel` for W3C Trace Context correlation helpers.
- `ai_audit_log.otlp` for the offline OTLP/JSON file exporter (`export_otlp`).
- `ai_audit_log.ecosystem` for neutral dictionary adapters.
- `ai_audit_log.evidence` for reading the attested `evidence_source` claim
  (`effective_evidence_source(event)` returns `unspecified` when it is missing).

`EventBuilder.create(..., evidence_source=..., evidence_observer=...)` records
the caller's claim and writes schema version 1.1. Without them it writes 1.0.

Use `verify_signed_checkpoint(checkpoint, events, public_keys=...)` when both
stream and signature verification are required. `verify_checkpoint_policy` is a
signature policy helper and does not receive event records, so it cannot replace
full stream verification.
