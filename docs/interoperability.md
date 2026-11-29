# Interoperability

AIAuditLog uses RFC 3339-compatible UTC timestamps and fields for W3C Trace
Context or OpenTelemetry trace and span identifiers. CloudEvents influenced the
envelope concept, but 0.1.0a1 does not claim CloudEvents compliance.

Supply-chain provenance concepts influenced checkpoint and digest reporting, but
the project does not claim SLSA, in-toto, or SPDX compliance.

Adapter protocols are prepared for Forge, AgentPolicyPack, ModelSwapBench,
OpenOntologyLite, PrivateAIStack, and OpenAIMeter. No adapter is claimed as
externally tested in this Beta.

The `ai_audit_log.ecosystem` module adds neutral dictionary adapters for:

- Forge-like agent step records.
- AgentPolicyPack-like policy decisions.
- ModelSwapBench-like benchmark results.
- OpenOntologyLite-like ontology context.
- PrivateAIStack-like deployment metadata.

These adapters intentionally accept plain dictionaries and do not import the
external packages. OpenTelemetry/W3C Trace Context helpers live in
`ai_audit_log.otel`.

## OTLP/JSON export

`aiaudit export-otlp` (or `ai_audit_log.otlp.export_otlp`) writes OTLP/JSON
Lines files. Each line is one `LogsData` object, or `TracesData` with
`--signal traces`. It uses the standard library only: it imports no
OpenTelemetry package and never opens a network connection.

Attribute names follow these pinned releases:

- `open-telemetry/semantic-conventions-genai` v0.1.0
- `open-telemetry/semantic-conventions` v1.45.0
- `opentelemetry-proto` v1.11.1

**The GenAI conventions are experimental** (every page is "Status:
Development"), and names may change in any release. The pins are written into
every file and its manifest. The output *maps to* those names. It is not a
conformant GenAI instrumentation: for example, `gen_ai.operation.name` is not
set for model calls, because the audit event does not record whether a call
was chat, completion or embeddings.

`evidence_source` and `evidence_observer` (event schema 1.1) are exported as
`aiauditlog.evidence_source` and `aiauditlog.evidence_observer`. They are the
producer's attested claims, not verified by AIAuditLog or by the exporter.
There is no GenAI semantic-convention name for either. Events without an
`evidence_source` carry neither attribute.

The mapping is documented in
[`docs/design/otlp-genai-exporter.md`](design/otlp-genai-exporter.md). An export
is a lossy, possibly redacted, derived view and **not evidence of the hash
chain**. Verify the source JSONL with `aiaudit verify`.
