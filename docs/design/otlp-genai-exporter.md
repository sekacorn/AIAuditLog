# Design: OTLP-JSON file exporter with GenAI semantic-convention mapping

Status: **accepted by the owner (2026-11-29) and implemented on this branch** (`ai_audit_log.otlp`, `aiaudit export-otlp`). The decisions are in section 14, and the facts re-checked against the pinned sources are in section 13.
Target: an unreleased AIAuditLog version after 0.2.0b2 (number to be chosen by the owner).
Branch: `docs/otlp-genai-exporter-design`.

## 1. Summary

Add `aiaudit export-otlp`, an optional exporter that reads a verified AIAuditLog
JSONL stream and writes an OTLP/JSON file that OpenTelemetry tooling can load.
Fields with a GenAI semantic-convention equivalent use the `gen_ai.*` attribute
names. Everything else goes under an `aiauditlog.*` namespace or is left out on
purpose.

The exporter:

- writes files only. It has no network code, no endpoint option, and ignores
  every `OTEL_EXPORTER_OTLP_*` environment variable;
- imports no OpenTelemetry SDK, API or protobuf package. OTLP/JSON is plain JSON
  with documented encoding rules, so the standard library is enough;
- exports only fields named in the mapping table. It never copies free-form
  payload, extension or details objects;
- produces a derived view. **The export is not evidence of the hash chain**
  (section 7).

## 2. Pinned external versions

| Thing | Pinned to | Why it matters |
|---|---|---|
| GenAI semantic conventions | **`open-telemetry/semantic-conventions-genai` release `v0.1.0`** | Defines every `gen_ai.*` name used here. |
| Core semantic conventions (for `service.*`, `error.type`, `http.*`) | **`open-telemetry/semantic-conventions` `v1.45.0`** | The GenAI `v0.1.0` release notes say it depends on semconv v1.45.0. |
| OTLP protocol / JSON encoding | **OTLP specification 1.11.1 / `opentelemetry-proto` `v1.11.1`** | Field names and JSON encoding rules. |
| File layout | **OTLP File Exporter specification** (status: Development) | JSON Lines, one top-level `LogsData` (or `TracesData`) object per line. |

**The GenAI conventions are experimental.** Every GenAI page in the pinned
release is marked `Status: Development`. Names, requirement levels and well-known
values can change in any release with no deprecation period. They already have:

- In semconv v1.42.0 every `gen_ai.*` attribute, metric, event and span was
  deprecated in the core repository and moved to the new
  `semantic-conventions-genai` repository. v1.41.0 was the last core release that
  carried them.
- The first release of the new repository, `v0.1.0`, renamed
  `gen_ai.usage.cache_creation.input_tokens` to
  `gen_ai.usage.cache_write.input_tokens`, renamed the provider value
  `mistral_ai` to `mistral`, renamed the span types, and merged `invoke_workflow`
  into `invoke_agent`.

So the exporter pins one release, records the pin in every file, and treats a
bump as a new mapping version (section 9). It never emits two spellings of one
attribute.

The pin is an open decision (D1). The alternative is core semconv v1.41.0, the
last release before the move.

## 3. Constraints and non-goals

- **No new runtime dependency.** The exporter uses `json`, `hashlib` and
  `pathlib`. If a later version wants protobuf output or SDK interop, that goes
  behind a new optional extra (for example `aiauditlog[otel]`), core never
  imports it, and adding it needs the owner's approval. This design does not ask
  for one.
- **Offline only.** No sockets, no HTTP, no gRPC, no collector. `--output` must
  be a local path. A value that parses as a URL (`scheme://`) is rejected.
- **Not a conformance claim.** The output uses GenAI attribute *names*. It is not
  a conformant GenAI instrumentation: AIAuditLog records events after the fact
  and lacks data that some required attributes need (section 6). Docs and CLI
  help say "maps to", never "compliant with".
- Out of scope: metrics, OTLP/protobuf, reading OTLP back into AIAuditLog, live
  streaming, and SDK exporters.

## 4. Signal choice

An audit event records one moment: `event_time` and `recorded_time`. A GenAI
span needs a start and end time. Turning events into spans means deriving times.

| Option | What it does | For | Against |
|---|---|---|---|
| **A. Logs only** | One `LogRecord` per audit event. | Exactly 1:1. No made-up times. Every event type maps. | GenAI dashboards built on spans won't show them. |
| **B. Spans only** | One span per completed or failed model, tool or agent event. Start time = `event_time` minus the recorded duration. | Matches what GenAI tools expect. | Start times are derived. Events without a duration (most of them) are lost. |
| **C. Logs by default; spans opt-in** | A, plus `--signal spans`, which writes a separate traces file for events that record a duration. Every derived span is marked `aiauditlog.span.timing = "derived"`. | Faithful by default. Spans are there when wanted, and labeled. | Two code paths and two fixture sets. |

**Recommendation: C, shipped in two checkpoints** (logs first, spans second) (D2).
The File Exporter spec allows one signal type per file, so spans always go in
their own file.

## 5. Mapping (pinned: GenAI v0.1.0, semconv v1.45.0)

Notation: `→` maps to an attribute; `(skip)` is never exported; `aiauditlog.x`
is our own namespace. A missing source field means no attribute. The exporter
never writes empty strings or placeholders.

### 5.1 File structure

Each output line is one `LogsData` object:
`{"resourceLogs":[{"resource":{...},"scopeLogs":[{"scope":{...},"logRecords":[...]}]}]}`.

- Events are grouped into resources by their `source` block, in the order they
  first appear.
- A line holds at most 512 log records. Longer streams take more lines.
- Records are written in `integrity.sequence` order. The File Exporter spec makes
  no ordering promise to readers, so `aiauditlog.integrity.sequence` is always
  present.

### 5.2 Resource and scope

| Audit field | OTLP | Notes |
|---|---|---|
| `source.service` | resource `service.name` | Required in the audit envelope, so always present. |
| `source.version` | resource `service.version` | |
| `source.instance_id` | resource `service.instance.id` | Subject to the privacy profile. |
| `source.environment` | resource `deployment.environment.name` | Attribute name not re-checked in this pass (see section 13). |
| `source.component` | resource `aiauditlog.source.component` | No semconv equivalent. |
| (constant) | scope `name` = `ai_audit_log.otlp`, `version` = package version | |
| (constant) | scope attrs `aiauditlog.otlp.mapping_version` = `otlp-genai.v1`, `aiauditlog.otlp.genai_semconv` = `semantic-conventions-genai@v0.1.0`, `aiauditlog.otlp.semconv` = `semantic-conventions@v1.45.0` | The pin travels with the data. |
| (constant) | `schemaUrl` left empty | The GenAI v0.1.0 `model/manifest.yaml` declares `https://opentelemetry.io/schemas/semconv-genai-dev/0.1.0-dev`, but that URL returned HTTP 404 when checked (2026-11-29), and the README's "Schema URL" section still says "TODO". Setting the core 1.45.0 URL would claim more than we map (D3). |

### 5.3 Envelope → LogRecord (every event type)

| Audit field | OTLP LogRecord | Notes |
|---|---|---|
| `event_time` | `timeUnixNano` | Decimal string, as OTLP/JSON requires for 64-bit integers. |
| `recorded_time` | `observedTimeUnixNano` | |
| `correlation.trace_id` | `traceId` | Lowercase hex, as OTLP/JSON requires (not base64). Must be 32 hex digits and not all zero, or it is left out and counted. |
| `correlation.span_id` | `spanId` | 16 hex digits, same rule. |
| (constant) | `eventName` = `aiauditlog.event` | Proto field presence to be re-checked against v1.11.1 at build time (section 13). |
| `outcome.status` | `severityNumber` / `severityText` | success, skipped → 9 INFO; pending, partial, cancelled → 10 INFO2; denied, indeterminate → 13 WARN; failure → 17 ERROR. A presentation hint only (D4). |
| (none) | `body` | Not set. Event content never goes in the body. |
| `schema_version` | `aiauditlog.schema_version` | |
| `event_id` | `aiauditlog.event_id` | |
| `event_type` | `aiauditlog.event_type` | |
| `evidence_source` (schema 1.1) | `aiauditlog.evidence_source` | The producer's attested claim, copied as-is (it is exempt from redaction). No GenAI semantic convention covers it, so it stays in the `aiauditlog` namespace. An event without it gets no key; the reader-side label `unspecified` is never written. |
| `evidence_observer` (schema 1.1) | `aiauditlog.evidence_observer` | Attested. Goes through the privacy profile like any field; the balanced profile masks it. |
| `actor.actor_id` / `actor_type` / `roles` / `delegated_by` / `session_id` | `aiauditlog.actor.id` / `.type` / `.roles` (string array) / `.delegated_by` / `.session_id` | `session_id` is not mapped to `gen_ai.conversation.id`. An audit session is not the same thing as a model conversation. |
| `subject.subject_type` / `subject_id` / `classification` | `aiauditlog.subject.type` / `.id` / `.classification` | The balanced privacy profile masks `subject_id`. |
| `correlation.request_id` / `workflow_id` / `run_id` / `parent_event_id` | `aiauditlog.correlation.*` | |
| `outcome.code` / `reason` | `aiauditlog.outcome.code` / `.reason` | `reason` is free text, so the privacy profile applies. |
| `outcome.error_type` | `error.type` | Only when `status` is `failure`. A failure with no `error_type` gets `_OTHER`, the documented fallback. |
| `outcome.http_status` | `http.response.status_code` | |
| `outcome.retryable` / `provider_code` | `aiauditlog.outcome.retryable` / `.provider_code` | |
| `outcome.details` | (skip) | Free-form object. |
| `classification.highest` | `aiauditlog.classification.highest` | |
| `integrity.stream_id` / `sequence` / `event_digest` / `previous_event_digest` / `chain_algorithm` | `aiauditlog.integrity.*` | References back to the source chain. See section 7. |
| `integrity.signatures` | `aiauditlog.integrity.signature_count` | Count only. Signature bytes and key IDs are not exported. |
| `data`, `policy`, `extensions`, `ontology`, `benchmark` | (skip), except fields named in 5.4 to 5.7 | |

### 5.4 `model.*` events (`ModelInvocationPayload`)

| Audit field (`data.`) | OTLP | Notes |
|---|---|---|
| (event type) | `gen_ai.operation.name` | **Not set.** AIAuditLog doesn't record whether a call was `chat`, `text_completion`, `embeddings` or `generate_content`, and guessing would be a false statement. The attribute is Required on GenAI inference spans, so this gap is listed in section 6 (D5). |
| `provider` | `gen_ai.provider.name` | Copied as recorded. Not checked against the well-known values (`mistral_ai` vs `mistral` shows why). |
| `model_name` | `gen_ai.request.model` | `gen_ai.response.model` is not set because the envelope doesn't say whether they differ. |
| `model_version` | `aiauditlog.model.version` | |
| `input_tokens` / `output_tokens` | `gen_ai.usage.input_tokens` / `gen_ai.usage.output_tokens` | |
| `cached_tokens` | `aiauditlog.model.cached_tokens` | Not `gen_ai.usage.cache_read.input_tokens`: the audit field doesn't say whether it counts reads, writes or both (D6). |
| `temperature` (Decimal) | `gen_ai.request.temperature` (double) | The exact decimal also goes to `aiauditlog.model.temperature` as a string, because the double may round. |
| `finish_reason` | `gen_ai.response.finish_reasons` (one-element string array) | |
| `latency_ms` | `aiauditlog.model.latency_ms`; span duration (option C) | |
| `estimated_cost` / `actual_cost` | `aiauditlog.model.estimated_cost` / `.actual_cost` (decimal string) | No semconv equivalent. Kept exact. |
| `hosting_mode` / `is_external` / `endpoint_classification` | `aiauditlog.model.*` | `server.address` is not set. The envelope has no endpoint. |
| `prompt_hash` / `response_hash` | `aiauditlog.model.prompt_hash` / `.response_hash` | Digests only. |
| `prompt_excerpt` / `response_excerpt` | (skip) | **Never** goes to `gen_ai.input.messages` / `gen_ai.output.messages`. Those are Opt-In and flagged as likely to hold PII, and an excerpt isn't a structured message anyway. |
| `retry_number` / `routing_reason` / `validation_result` / `request_purpose` / `prompt_template_id` / `structured_output_schema_id` | `aiauditlog.model.*` | `request_purpose` is free text, so the privacy profile applies. |
| `parameters` / `fallback` | (skip) | Free-form objects. |

### 5.5 `tool.*` events (`ToolCallPayload`)

| Audit field (`data.`) | OTLP | Notes |
|---|---|---|
| (event type) | `gen_ai.operation.name` = `execute_tool` | Only for `tool.call.started`, `.completed` and `.failed`. `requested`, `allowed`, `denied` and `tool.result.redacted` are governance steps, not executions, so they get no operation name. |
| `tool_name` | `gen_ai.tool.name` | |
| (none) | `gen_ai.tool.call.id` | Not set. No audit field holds the model's tool-call ID. |
| `tool_namespace` / `tool_version` / `capability` / `risk_classification` / `side_effect` / `policy_decision` / `human_approval` / `status` / `retry_number` / `target_resource` | `aiauditlog.tool.*` | `target_resource` goes through the privacy profile. |
| `arguments_hash` / `result_hash` | `aiauditlog.tool.arguments_hash` / `.result_hash` | |
| `argument_summary` / `result_summary` | (skip) | Never mapped to `gen_ai.tool.call.arguments` / `.result`, which are Opt-In and flagged as sensitive. |
| `duration_ms` | `aiauditlog.tool.duration_ms`; span duration (option C) | |
| `sandbox` | (skip) | Free-form. |

### 5.6 `agent.*` events (`AgentPayload`)

| Audit field (`data.`) | OTLP | Notes |
|---|---|---|
| (event type) | `gen_ai.operation.name` | `agent.created` → `create_agent`. `agent.started`, `.completed`, `.failed` → `invoke_agent`. Step, delegation and escalation events get none. |
| `agent_id` | `gen_ai.agent.id` | |
| (none) | `gen_ai.agent.name` | Not set. `role` and `agent_type` aren't names. |
| `framework` / `role` / `agent_type` / `supervisor_id` / `parent_agent_id` / `step_number` / `plan_id` / `tool_count` / `model_call_count` / `completion_reason` / `failure_reason` / `objective_hash` | `aiauditlog.agent.*` | |
| `objective_summary` / `memory_references` / `budget` / `accumulated_cost` | (skip), except `accumulated_cost` → `aiauditlog.agent.accumulated_cost` (decimal string) | |

### 5.7 `policy.*`, `retrieval.*` and all other types

- `policy.*` (`PolicyPayload`): `policy_engine`, `bundle_id`, `bundle_version`,
  `bundle_digest`, `decision_id`, `final_decision`, `controlling_policy`,
  `conflict_strategy` and `evidence_digest` → `aiauditlog.policy.*`.
  `matched_policies` and `review_requirements` → string arrays.
  `obligations`, `effective_limits`, `missing_context` and `warnings` → counts
  only. There is no GenAI equivalent.
- `retrieval.started` and `retrieval.completed`: `gen_ai.operation.name` =
  `retrieval`, if the pinned release still lists `retrieval` as a well-known
  value. It was confirmed only in the older registry, so check before building
  (section 13). Otherwise envelope attributes only.
- Every other core type (`system`, `configuration`, `component`, `data`,
  `review`, `security`, `evaluation`, `benchmark`, `replacement`, `audit`) and
  every custom namespaced type gets envelope attributes only.

### 5.8 Value encoding

- `int` → `intValue` as a decimal string. `bool` → `boolValue`. `str` →
  `stringValue`. `Decimal` → `stringValue` (the exact normalized form from
  `canonical.normalize_for_json`). The one exception is temperature (5.4).
- Lists of strings → `arrayValue`. Objects are never turned into `kvlistValue`
  in v1.
- Attribute keys are sorted, so output bytes are deterministic for the same
  input and options.

## 6. What can't be mapped

| GenAI concept | Why not | Effect |
|---|---|---|
| `gen_ai.operation.name` for model calls | The operation kind isn't recorded. | Model records lack a Required inference attribute. Consumers filtering on it won't find them. |
| `gen_ai.response.model`, `gen_ai.response.id` | Not recorded. | |
| `gen_ai.tool.call.id`, `gen_ai.tool.type`, `gen_ai.agent.name`, `gen_ai.conversation.id` | Not recorded, or recorded with different meaning. | |
| `server.address`, `server.port` | The envelope has no endpoint. | |
| Message, argument and result content | On purpose: privacy (section 8). | |
| Span start times | Audit events are moments. | Spans only under option C, marked derived. |
| Signatures, checkpoints, rotation links | No OTLP equivalent, and must not imply verification. | Count only. |
| `data` keys outside the typed payload models, plus `extensions`, `ontology`, `benchmark` | Free-form. Unbounded attribute sets would leak data. | Counted in the manifest's `unmapped` section by key path. Values are never copied. |

## 7. Integrity: the export is not evidence of the chain

- OTLP attributes are a **lossy, transformed and possibly redacted** projection.
  `event_digest` can't be recomputed from them: free-form fields are dropped,
  Decimals change shape, and redaction replaces values. Redacted AIAuditLog
  exports already break digests for the same reason.
- The `aiauditlog.integrity.*` attributes are **references** back to the source
  stream, not proof. Anyone can write an OTLP file with those attributes.
- **Verify before export, fail closed.** The exporter runs `ChainVerifier` on the
  input first. If any issue is found it refuses, writes nothing and exits
  non-zero. With `--allow-unverified` it exports anyway and **marks the output
  itself**: `aiauditlog.chain.verified = false` on the instrumentation scope of
  every line and on every record, and the issue codes in the manifest. A
  verified export carries `aiauditlog.chain.verified = true` in the same places.
  The default is to refuse.
- **Rotated files** are separate chains. Each input file is verified and
  exported on its own. The exporter never concatenates chains.
- **Manifest sidecar** `<output>.manifest.json` (format `otlp-export-manifest.v1`)
  records: the input file's SHA-256, `stream_id`, event count, first and last
  sequence, terminal digest, the chain verification result and issue codes, the
  semconv and proto pins, the mapping version, the redaction manifest (same shape
  as `privacy.redaction_manifest`), unmapped key paths with counts, skipped trace
  IDs, and the output file's SHA-256. It has no wall-clock time by default, so
  golden tests are byte-stable. `--exported-at` adds one.
- **What the manifest is:** the exporter's own record of what it saw. It is
  unsigned and it is attested, not verified. To check the evidence, someone must
  run `aiaudit verify` (and checkpoint verification) on the original JSONL. If the
  exit-report suite ever reads these files, it must treat them as attested
  (section 11).
- Docs, CLI help and the manifest (`"evidence": "derived-view; verify the source
  stream"`) all say this.

## 8. Credentials, redaction and content

1. **Allowlist, not denylist.** Only the fields in section 5 can become
   attributes. Unknown `data` keys, `extensions`, `details`, `parameters` and
   similar objects are never copied, so a secret hidden in a free-form field
   can't get out.
2. **The privacy profile runs first.** Each event goes through
   `redact_value(doc, profile)` before mapping. The default is
   `PrivacyProfile.minimal()`, which redacts the `SECRET_KEYS` patterns.
   `--profile` takes a privacy profile file, the same option as `aiaudit redact`.
   `full-content` mode is refused by the exporter. Content fields are skipped
   regardless, so it would add nothing but risk.
3. **Redacted values.** If a mapped value comes back as the replacement marker
   (`[REDACTED]`) or as an omitted field, the attribute is **left out**, not
   written as the marker. This avoids type confusion, such as a string in a
   token-count field. Its key is added to `aiauditlog.redacted_keys` (a string
   array), and `aiauditlog.redacted = true` is set. Hashed fields
   (`hash_fields`) are exported as the salted hash, and their keys go in
   `aiauditlog.hashed_keys`.
4. **Key-name guard.** As a second check, any attribute whose final key segment
   matches `SECRET_KEYS` (for example `*.token`) is dropped and counted.
5. **Classified payloads.** When the profile's `classification_redact` matches
   the event's classification (default `restricted`), all payload-derived
   attributes (5.4 to 5.7) are left out. Only envelope attributes remain.
6. **Content is never exported:** excerpts, summaries, arguments, results and
   message bodies. There is no flag to turn it on in v1.
7. **Paths, URLs and secret-shaped values.** Output must be a local path, and
   the exporter rejects URL-shaped values for it. Profiles match key names, not
   values, so the exporter also scrubs **every exported string attribute**
   (resource, envelope and payload) as a last step:
   - every URL anywhere in the string, including one inside longer text, loses
     its userinfo, `;params`, query string and fragment;
   - credential-like path segments are replaced with `[REDACTED]`: everything
     after a `services`, `webhooks`, `webhook` or `hooks` segment (Slack,
     Discord and similar webhook URLs), known token shapes, any alphanumeric
     segment of 24 or more characters, and any of 16 or more that mixes letters
     and digits;
   - known token shapes in free text are replaced: `sk-`/`pk-`/`rk-`, `xox?-`,
     `ghp_`-style and `github_pat_`, `glpat-`, `AKIA…`, `AIza…`, JWTs and PEM
     private keys;
   - `Bearer <token>`, `Basic <base64>`, and `password=`/`api_key:`/`token=`-style
     pairs are replaced as well.

   Changed keys are listed in `aiauditlog.scrubbed_keys`, and masked values in
   `aiauditlog.masked_keys`. This is a pattern-based net, not a guarantee. A
   secret with no recognizable shape in an allow-listed free-text field (for
   example `outcome.reason`) still gets through, and long hyphenated path
   slugs can be over-redacted. A fixture caught the original query-string leak
   during implementation, and a test now plants secret-shaped values in every
   exported string field. The manifest records only the input file's basename, never
   a local absolute path.

## 9. Versioning

- `MAPPING_VERSION = "otlp-genai.v1"`. It is written on the scope and in the
  manifest.
- `GENAI_SEMCONV_PIN = "semantic-conventions-genai@v0.1.0"`,
  `SEMCONV_PIN = "semantic-conventions@v1.45.0"` and
  `OTLP_PROTO_PIN = "opentelemetry-proto@v1.11.1"` are constants, written on the
  scope and in the manifest.
- Any change to an emitted attribute name, type or meaning, including a semconv
  re-pin, is a new mapping version (`otlp-genai.v2`). The old mapping stays
  available for one minor release behind `--mapping-version v1` and is then
  removed per semver. One mapping never mixes two semconv pins.
- The manifest has its own `schema_version: "otlp-export-manifest.v1"`.
- The audit event schema (`1.0`) does not change for this feature.

## 10. JSON Schema and fixtures

As far as this pass found, OpenTelemetry publishes no JSON Schema for OTLP/JSON.
We ship schemas for **what we emit**, not for all of OTLP:

- `src/ai_audit_log/schemas/otlp-logs-export-v1.schema.json`: one line. The
  `LogsData` subset we emit: camelCase keys, hex ID patterns
  (`^[0-9a-f]{32}$`, `^[0-9a-f]{16}$`), decimal-string 64-bit integers,
  `AnyValue` restricted to the kinds in 5.8, and the scope pin attributes
  required.
- `src/ai_audit_log/schemas/otlp-traces-export-v1.schema.json`: option C only.
- `src/ai_audit_log/schemas/otlp-export-manifest-v1.schema.json`.
- `schema_names()` and `aiaudit schema export` list the new schemas.

Fixtures (`tests/fixtures/otlp/`), each an input JSONL with golden outputs:

| Fixture | Covers |
|---|---|
| `model-tool-agent.jsonl` | Every 5.4 to 5.6 mapping, including Decimal temperature and cost, and finish reason. |
| `policy-and-other.jsonl` | Policy counts, retrieval, a custom namespaced type, and envelope-only types. |
| `secrets.jsonl` | `api_key`, `authorization` and `token` keys inside `data`, `extensions` and `parameters`. None may appear in the output. |
| `restricted.jsonl` | Restricted classification: payload attributes left out. |
| `bad-trace-ids.jsonl` | All-zero and wrong-length IDs: left out and counted. |
| `tampered.jsonl` | A digest mismatch. The exporter refuses. With `--allow-unverified`, records are flagged and the manifest lists issues. |
| `rotated/` | Two rotated files exported separately. |
| `*.otlp.jsonl`, `*.manifest.json` | Byte-exact golden outputs. |

## 11. Effects on other repos

- **AI-Infrastructure-Suite (exit-report):** none. Its `audit_history` vector
  reads the restore-profile audit format, not AIAuditLog events, and not OTLP. If
  a later reader takes these exports as evidence, they can be at most `attested`,
  because the scanner can't recompute event digests from them.
- **AgentForge:** none. It doesn't import `aiauditlog`. Its own `forge` OTel
  extra is unrelated and is not touched.

## 12. Tests (all offline)

- Golden tests for every fixture, comparing bytes, on Python 3.11, 3.12 and 3.13.
- Schema tests: every emitted line and manifest validates against its schema.
  This needs a JSON Schema validator in tests. The suite and AgentForge use
  `jsonschema` as a **dev** dependency. Adding it to AIAuditLog's `dev` extra is
  a dependency change and needs the owner's OK (D7). The fallback is a small
  structural checker in the tests, which is weaker.
- Encoding tests: IDs are lowercase hex, int64 values and timestamps are strings,
  enums are integers, keys are camelCase.
- Privacy tests: secret values (seeded with a unique token) never appear anywhere
  in the output or manifest bytes. Redacted fields are left out and listed.
  `full-content` is refused.
- Integrity tests: a tampered chain is refused by default. `--allow-unverified`
  flags it. The manifest digests match the files. The exporter never changes the
  source file (its hash is unchanged before and after).
- No-network test: `socket.socket` and `socket.create_connection` are patched to
  raise during export, and the export still passes. Setting
  `OTEL_EXPORTER_OTLP_ENDPOINT` changes nothing.
- Import test: importing `ai_audit_log` and running the exporter loads no
  `opentelemetry*` or `google.protobuf` module (checked through `sys.modules`).
- Bounds: 512 records per line, and existing event bounds apply. A 10k-event
  stream exports without unbounded memory, using a streaming writer.
- Optional interop check: never in CI. A contributor can load an output file
  with an OTel Collector `otlpjsonfile` receiver by hand. Document how. No result
  is claimed.
- Ruff, Ruff format, strict mypy and Bandit pass. No test is weakened.

## 13. Facts re-checked against official sources (2026-11-29)

None of these results changed a decision.

| Item | Result | Source |
|---|---|---|
| `deployment.environment.name`, `service.instance.id`, `service.name`, `service.version` in semconv v1.45.0 | Present. The `service.*` attributes are `stable`, and `deployment.environment.name` is `development`, with stable well-known values. | `semantic-conventions` tag v1.45.0, `model/deployment/registry.yaml` and `model/service/registry.yaml` |
| `http.response.status_code`; `error.type` value `_OTHER` | Present; `error.type` is `stable`, and `_OTHER` is its stable fallback value. | v1.45.0, `model/http/registry.yaml` and `model/error/registry.yaml` |
| `LogRecord.event_name` in opentelemetry-proto v1.11.1 | Present (field 12, "[Since v1.5.0]"). Its presence marks a log record as an event. | `opentelemetry/proto/logs/v1/logs.proto` at tag v1.11.1 |
| Severity numbers 9, 10, 13, 17 | `SEVERITY_NUMBER_INFO = 9`, `INFO2 = 10`, `WARN = 13`, `ERROR = 17`. | the same `logs.proto` |
| Span kinds and status codes (option C) | `SPAN_KIND_INTERNAL = 1`, `SPAN_KIND_CLIENT = 3`, `STATUS_CODE_UNSET = 0`, `STATUS_CODE_OK = 1`, `STATUS_CODE_ERROR = 2`. | `opentelemetry/proto/trace/v1/trace.proto` at tag v1.11.1 |
| `retrieval` as a `gen_ai.operation.name` value in GenAI v0.1.0 | Present, alongside `chat`, `generate_content`, `text_completion`, `embeddings`, `create_agent`, `invoke_agent`, `execute_tool` and others. | `semantic-conventions-genai` tag v0.1.0, `model/gen-ai/registry.yaml` |
| Every `gen_ai.*` name used in section 5 | Present in that registry, including `gen_ai.usage.cache_read.input_tokens` and `gen_ai.usage.cache_write.input_tokens`. | the same file |
| Release dates | GenAI v0.1.0 published 2026-11-21T00:29:01Z. semconv v1.45.0 published 2026-11-02T16:11:42Z. opentelemetry-proto v1.11.1 published 2026-09-29T08:46:40Z. | GitHub releases API |
| GenAI schema URL | The manifest declares a `-dev` URL that returns 404. The README says "TODO". D3 stays "empty". | `model/manifest.yaml`, README, HTTP check |
| Official OTLP/JSON JSON Schema | None in the opentelemetry-proto v1.11.1 tree, which holds only `.proto` files and `examples/*.json`. We ship schemas for the subset we emit. | the git tree of tag v1.11.1 |

## 14. Decisions (owner, 2026-11-29)

The owner accepted every recommended option.

| ID | Decision |
|---|---|
| D1 | Pin GenAI v0.1.0 and semconv v1.45.0. Every re-pin bumps the mapping version. |
| D2 | Logs by default; derived spans opt-in with `--signal traces`. Both landed together on this branch, not as two checkpoints. |
| D3 | `schemaUrl` empty (rationale updated in 5.2). |
| D4 | The severity table in 5.3. |
| D5 | `gen_ai.operation.name` is left out for model calls. |
| D6 | `cached_tokens` stays under `aiauditlog.model.cached_tokens`. |
| D7 | `jsonschema` added to the `dev` extra only (approved). |
| D8 | A new `aiaudit export-otlp` command. |
| Addition | With `--allow-unverified`, the output itself is marked unverified (section 7). |
