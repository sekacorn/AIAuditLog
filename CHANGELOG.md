# Changelog

All notable changes to AIAuditLog are documented here.

## Unreleased

## 0.2.0b4 - 2026-11-29

### Privacy behavior change

**A YAML `mode: balanced` profile now matches `PrivacyProfile.balanced()` and masks `evidence_observer` and `subject_id`.** Versions 0.2.0b3 and earlier left both fields unmasked in YAML balanced mode unless the file listed them.

**Upgrade advice:** if you exported or redacted events with a YAML `mode: balanced` profile (`aiaudit redact --profile` or `aiaudit export-otlp --profile`) and those fields must be masked, re-export them with 0.2.0b4. Outputs made with the built-in `PrivacyProfile.balanced()` are not affected.

### Details

- A profile file with `mode: balanced` now masks `evidence_observer` and `subject_id`, as documented.** It gets the same defaults as `PrivacyProfile.balanced()`: `mask_fields` `*.subject_id` and `evidence_observer`, and `redact_fields` `*.raw_*`. Lists in the file add to those defaults and no longer replace them. Before this change, a `mode: balanced` file got only the lists it named, so `evidence_observer` and `subject_id` were exported unmasked unless listed. This applies to `aiaudit redact --profile`, `aiaudit export-otlp --profile` and `PrivacyProfile.from_file`. Profiles built directly with `PrivacyProfile(mode=PrivacyMode.BALANCED, ...)` in Python are unchanged; use `PrivacyProfile.balanced()` for the defaults.

## 0.2.0b3 - 2026-11-29

### Breaking and behavior changes

Read these before upgrading:

- **New event schema version `1.1`.** Readers at or below 0.2.0b2 reject `1.1` events with `unsupported schema_version`. Upgrade every reader before any writer sets `evidence_source` or `evidence_observer`. Events without those fields are still written as `1.0`, and `1.0` events, digests, chains and checkpoints are unchanged.
- **The published `audit-event-v1` JSON Schema is stricter.** `data` is now required, and `schema_version` must be the constant `"1.0"`. Documents that omit `data`, or that carry another version, now fail validation against the packaged schema. The Python model is unchanged and still fills in `data` when an input omits it.
- **`PrivacyProfile.balanced()` masks `evidence_observer`.** `evidence_source` is never redacted by any profile.
- **The OTLP exporter rewrites secret-shaped values** in every exported string and lists the changed attributes in a new `aiauditlog.scrubbed_keys` attribute.
- **The OTLP exporter accepts only local file paths.** For the input log, `--output` and `--profile` it rejects URLs (any `scheme:/` or `scheme:\` other than a Windows drive letter), UNC shares (`//server/share`, `\\server\share`) and Windows device paths (`\\?\`, `\\.\`).

### Details

- Add event schema version `1.1` with an optional `evidence_source` field (`model`, `runtime` or `independent`) and an optional, bounded `evidence_observer` name, allowed only with `independent`. Both are the producer's attested claims; AIAuditLog digests them but never checks them. `EventBuilder.create` writes `1.1` only when one is set, and `1.0` otherwise.
- **Readers at or below 0.2.0b2 cannot read `1.1` events.** They reject them with `unsupported schema_version`. Upgrade every reader before any writer emits `evidence_source`. `1.0` events, their digests, chains and checkpoints are unchanged.
- Readers report a missing value as `unspecified` (`ai_audit_log.evidence.effective_evidence_source`). It is never written and never treated as another value. `query --evidence-source` and the summary and Markdown reports show it separately.
- Add the packaged `audit-event-v1.1` JSON Schema. `migrate` never upgrades `1.0` events in place and refuses to downgrade `1.1`.
- Redaction never changes a top-level `evidence_source` (it is exempt, so existing catch-all profiles such as `*` keep loading and working). `evidence_observer` can be redacted like any other field, and `PrivacyProfile.balanced()` masks it by default.
- The published `audit-event-v1` and `audit-event-v1.1` schemas are now identical across the supported pydantic range (2.7 and later): the generated schema is post-processed to keep the Decimal string `pattern` and explicit `additionalProperties: true` on free-form objects. CI adds a pydantic 2.7.0 job.
- Track `tests/fixtures/**/*.jsonl` despite the repository-wide `*.jsonl` ignore rule.
- Checkpoints now use their own `CHECKPOINT_SCHEMA_VERSION` constant (still `"1.0"`).
- Fix the published `audit-event-v1` JSON Schema: `schema_version` is now the constant `"1.0"` and `data` is required, matching `docs/event-envelope.md` and the library's own output. The Python model is unchanged and still fills in `data` when an input omits it.
- Add `aiaudit export-otlp` and `ai_audit_log.otlp.export_otlp`, an offline OTLP/JSON Lines file exporter mapped to the GenAI semantic conventions. Attribute names are pinned to `semantic-conventions-genai` v0.1.0 (experimental, "Status: Development"), semconv v1.45.0 and `opentelemetry-proto` v1.11.1. It writes logs by default, or derived spans with `--signal traces`. Nothing is sent over the network, and no OpenTelemetry package is imported.
- The exporter verifies the chain first and refuses a failing one. `--allow-unverified` exports anyway and marks the output itself: `aiauditlog.chain.verified = false` on the scope and on every record, and in the manifest. Each export writes a `.manifest.json` sidecar (`otlp-export-manifest.v1`). An export is a derived view, not evidence of the chain.
- The exporter maps `evidence_source` and `evidence_observer` to `aiauditlog.evidence_source` and `aiauditlog.evidence_observer` (attested, no GenAI convention name). `evidence_source` is copied as-is; `evidence_observer` follows the privacy profile. Events without `evidence_source` carry neither attribute.
- The exporter accepts only local file paths: it rejects URLs, UNC shares (`//server/share`, `\\server\share`) and Windows device paths (`\\?\`, `\\.\`).
- Add packaged JSON Schemas `otlp-logs-export-v1`, `otlp-traces-export-v1` and `otlp-export-manifest-v1`.
- Add `jsonschema` to the `dev` extra (tests only; not a runtime dependency).
- The exporter scrubs every exported string value: URLs anywhere in a string lose userinfo, `;params`, query and fragment; webhook and credential-like path segments, known token shapes, `Bearer`/`Basic` values and `password=`-style pairs are replaced with `[REDACTED]`. Changed keys are listed in `aiauditlog.scrubbed_keys`. This is pattern-based, not a guarantee.
- The exporter no longer crashes when a privacy profile redacts whole sections (for example a catch-all `*` entry).

## 0.2.0b2 - 2026-11-21

- Bound privacy-profile reads to the configured byte limit plus one size-check byte before YAML parsing, with a regression test.

## 0.2.0b1 - 2026-08-12

- First Beta candidate.
- Coordinate chained JSONL recorder and CLI appends across cooperating local writers.
- Make automatically rotated JSONL files independently verifiable chains.
- Reject unsupported declared chain and digest algorithms during verification.
- Harden checkpoint and signature verification and add complete stream-plus-signature verification.
- Add practical event and privacy-profile resource limits and stricter profile loading.
- Expand integrity, privacy, rotation, and concurrency regression coverage.

## 0.1.0a4 - 2026-08-06

- Publish corrected Apache-2.0 package metadata under the public maintainer identity `sekacorn`.
- Preserve the existing tamper-evident audit toolkit and its documented alpha limitations.

## 0.1.0a3

- Add a versioned, typed audit-event envelope and packaged JSON Schema.
- Add RFC 8785-backed serialization after AIAuditLog-specific value normalization.
- Add SHA-256 event digests, optional hash chains, stream verification, and checkpoints.
- Add optional Ed25519 checkpoint signatures and signature policies.
- Add JSONL storage, optional SQLite indexing, querying, summaries, rotation, and migration helpers.
- Add privacy profiles, heuristic secret filtering and classification redaction.
- Add JSON, JSONL, CSV-safe, Markdown, redacted, and deterministic gzip exports.
- Add W3C Trace Context helpers and neutral dictionary-based ecosystem adapters.
- Add the `aiaudit` CLI and typed Python API.

This is alpha software. Hash chaining is tamper-evident, not immutable. Signatures
authenticate bytes to a key but do not prove real-world identity or legal
non-repudiation. Privacy filtering is heuristic. This release does not provide
automatic compliance, immutable storage, trusted timestamping, or external
anchoring. Neutral adapters have not been tested against sibling packages.
