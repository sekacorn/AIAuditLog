# Event Envelope

Required fields are `schema_version`, `event_id`, `event_type`, `event_time`,
`recorded_time`, `source`, `actor`, `outcome`, and `data`. Chained events also
include `integrity.stream_id`, `integrity.sequence`,
`integrity.previous_event_digest`, and `integrity.event_digest`.

Event IDs use UUID strings. Python 3.11 lacks a standard UUIDv7 generator, so
0.1.0a1 uses UUIDv4 for generated IDs and documents that generated IDs are
unique but not time-sortable. Externally supplied UUIDs are preserved.

Timestamps must be timezone-aware and are serialized as UTC RFC
3339-compatible strings with a `Z` suffix. Timestamps are not an ordering or
integrity mechanism.

Sequence numbers begin at `1`, increment by one within an individual JSONL
stream file, are included in event digests, and are checked during chain
verification. Automatic rotation creates a new independent JSONL chain at
sequence `1`; verify each rotated file separately rather than concatenating
files.

## Schema versions

Events use schema version `1.0` or `1.1`. Version `1.0` is frozen and never
carries the evidence fields. Version `1.1` adds two optional fields:

- `evidence_source`: one of `model`, `runtime` or `independent`. It names where
  the evidence for the event's outcome and typed data came from: model output,
  the software that performed or mediated the action, or a separately operated
  observer that took no part in the action. When evidence is mixed, producers
  use the weakest source (`model` < `runtime` < `independent`). Only the
  producer that builds the event sets it. AIAuditLog never infers it.
- `evidence_observer`: an optional name for the observer, 1 to 256 printable
  characters, allowed only with `independent`. Privacy profiles may redact,
  mask, hash or omit it. The balanced mode masks it by default, both in
  `PrivacyProfile.balanced()` and in a profile file that sets `mode: balanced`.
  Redaction never changes a top-level `evidence_source`, even under catch-all
  patterns such as `*`.

**Both are attested claims, not proof.** The hash chain shows that a value
has not changed since it was recorded. It does not show that the value was
true.

Readers report a missing `evidence_source` as `unspecified`. That value
is never written, and it is never treated as `runtime` or any other value.
Explicit JSON `null` is rejected; omit the field instead.

A missing field is not part of the event digest, so `1.0` events and their
digests are unchanged. A present value is digested like any other field.
`1.0` events are never upgraded in place, because changing `schema_version`
changes the digest. One stream may mix `1.0` and `1.1` events.
**Readers at or below 0.2.0b2 cannot read `1.1` events.** They reject them
with `unsupported schema_version`.

The packaged schemas are `audit-event-v1` (for `1.0`) and `audit-event-v1.1`.
