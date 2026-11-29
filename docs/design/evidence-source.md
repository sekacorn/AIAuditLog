# Design: `evidence_source` event field

Status: **accepted by the owner (2026-11-29) and implemented on this branch.** The decisions are recorded in section 13.
Target: an unreleased AIAuditLog version after 0.2.0b2 (number to be chosen by the owner).
Branch: `docs/evidence-source-design`.

## 1. Summary

Add an optional top-level field, `evidence_source`, to the audit event. It takes
one of three values: `model`, `runtime` or `independent`. It records **where the
observation an event asserts came from**:

- `model`: the model said so;
- `runtime`: the software that performed or mediated the action saw it happen;
- `independent`: a party outside both saw it.

The field is an **attested claim made by the producer**. AIAuditLog stores it,
hashes it into the chain and reports it. It never checks whether the claim is
true. The hash chain proves only that the value hasn't changed since it was
recorded, not that it was right.

The field arrives with event schema version **`1.1`**. Events at `1.0` are not
changed and stay valid. Their digests are identical. Readers report a missing
value as `unspecified` (section 5).

## 2. Current behavior this design depends on (0.2.0b2, checked in code)

- `AuditEvent` is `extra="forbid"` (`models.py`). An unknown top-level key fails
  validation. **A 0.2.0b2 reader rejects any event that carries
  `evidence_source`**, whatever its `schema_version`.
- `AuditEvent.validate_schema_version` accepts exactly `"1.0"`. A 0.2.0b2 reader
  rejects a `1.1` event with `unsupported schema_version`. That fails closed and
  is explicit. It is not a silent misread.
- `digest_projection` (`digest.py`) dumps with `exclude_none=True`. A field whose
  value is `None` is **not in the digest projection**, so the canonical bytes are
  the same as before the field existed.
- `checkpoint.py` checks its own `schema_version` against the same
  `SCHEMA_VERSION` constant (`"1.0"`). The event version and the checkpoint
  version are separate formats and must be decoupled before the event version
  moves (section 8).
- The packaged `audit-event-v1.schema.json` is generated from the model. It does
  not constrain `schema_version` to `"1.0"`, and it doesn't list `data` as
  required even though `docs/event-envelope.md` says it is. This is a
  pre-existing gap. Section 12 describes it; the owner chose to fix it in this work.

## 3. Definitions

The value names where the **evidence for the event's assertions** came from: its
`outcome` and the typed fields in `data`. It does not name where the record came
from. That is what `source` and `actor` say.

| Value | Means | Examples | Does not mean |
|---|---|---|---|
| `model` | What the event asserts comes from **model-generated output**: text, a structured output, a tool-call request or a self-report produced by generation. Nothing outside the model confirmed it. | A model's claim that it finished a task. `finish_reason` or a validation verdict parsed from generated text. An LLM-as-judge score. A tool call the model *requested*, recorded from the request alone. | That the model is wrong, or that a runtime saw nothing. |
| `runtime` | What the event asserts was **seen directly by the software that performed or mediated the action**, on its own execution path: the orchestrator, tool executor, gateway or in-process policy engine. It was not parsed from model text. | AgentForge timing a tool it ran. An executor recording a tool's exit status. An in-process AgentPolicyPack decision. Usage counts read from a provider API's structured response fields (see D3). | That the runtime is honest, configured correctly, or uncompromised. |
| `independent` | What the event asserts was **seen by a party that took no part in performing the action and did not rely on the performing runtime's or the model's own report of it**: separately operated, with its own data path. | An egress proxy run by another team that logs the outbound call. An OS or cloud control-plane audit record. A human reviewer recording their own decision in a separate review system. An offline re-check that recomputes a result. | That the party is trustworthy, competent, truly separate, or that its observation is complete. "Independent" describes the claimed arrangement. It is not a verification level. |

Rules for choosing a value:

1. **Mixed evidence takes the weakest source**, in the order
   `model` < `runtime` < `independent`. If any typed assertion in the event rests
   on model output, the event is `model`. The order ranks how much the producer
   claims, not how much AIAuditLog trusts it.
2. **Relaying never raises the value.** A runtime that writes down what an
   independent monitor told it may say `independent` only if it copies the
   monitor's observation unchanged. It may name the monitor in the optional
   `evidence_observer` field (D4). Otherwise it says `runtime`.
3. **Unsure means leave it out.** A missing value is honest. A guessed value is
   not.

## 4. Who may set it

- **Only the producer that builds the event**: the `EventBuilder.create(...,
  evidence_source=...)` caller, or whoever writes the JSON directly.
  AIAuditLog's library, CLI, adapters and migration helpers **never infer,
  default or change** it.
- `ai_audit_log.ecosystem` adapters gain an optional `evidence_source` argument
  that is passed through unchanged. The default is `None`. They never pick a
  value from the shape of the input.
- A producer must not write `independent` about its own actions (rule 2).
- `aiaudit redact`, exports and the planned OTLP exporter keep the value as it
  is. It isn't sensitive. Redaction **exempts** a top-level `evidence_source`
  whose value is one of the three sources, so no profile rule can hide or
  rewrite it, and existing profiles with catch-all patterns such as `*` keep
  working (D5, revised). The optional `evidence_observer` name *is* subject to
  redaction like any other field, and the balanced profile masks it by
  default. A redacted or omitted observer leaves the event valid.

## 5. Reading a missing value

- A `1.0` event never has the field. A `1.1` event may leave it out.
- Readers report a missing value as the **reader-side sentinel `unspecified`**,
  through one helper:
  `effective_evidence_source(event) -> Literal["model", "runtime", "independent", "unspecified"]`.
- `unspecified` **can't be written**. The model and the 1.1 schema reject it.
  Leaving the field out is the only way to say it, so an event can't spell
  "unknown" two ways.
- Explicit JSON `null` is **rejected** in JSON input. It would otherwise digest
  the same as a missing field and give two byte forms for one meaning. The 1.1
  schema is not nullable. Python input that passes `None` is treated as
  missing, so `AuditEvent.model_validate(event.model_dump())` keeps working for
  existing callers. Rejecting it there would break a public API.
  Serialization never writes `null` for these fields.
- `unspecified` is never treated as `runtime` or as any other value. Reports
  count it in its own bucket. A filter like `--evidence-source runtime` does not
  match it. A filter on `unspecified` must be asked for explicitly.

## 6. Schema versioning and compatibility

**Placement options:**

| Option | How it works | For | Against |
|---|---|---|---|
| **A. Top-level field, schema `1.1`** | A new minor event version. The field is allowed only when `schema_version == "1.1"`. | A first-class, typed, enumerated field. Old readers reject it loudly and don't misread it. | 0.2.0b2 readers can't read 1.1 events. Users have to upgrade the reader. |
| B. `extensions["aiauditlog.evidence_source"]`, schema stays `1.0` | Put the value in the free-form extensions object. | 0.2.0b2 readers accept it, and it's already digested. | Not schema-enforced in 1.0, so any string is accepted. Easy to forge-by-typo. Versioning would have to live inside the extension. Old readers ignore it silently, and that is the risky direction for a trust signal. |
| C. Inside `integrity` | | | Wrong meaning. `integrity` describes the chain, not the evidence. |

**Recommendation: A** (D1).

Compatibility rules under A:

- `1.0` stays frozen. A `1.0` event that carries `evidence_source` is
  **invalid**, so the meaning of a `1.0` document never changes.
- New readers accept `1.0` and `1.1`. Unknown versions keep failing closed.
- Writers keep emitting `1.0` by default. They emit `1.1` **only for an event
  that sets `evidence_source`**. Existing users' output doesn't change unless
  they opt in, and 0.2.0b2 readers keep working for them.
- One stream may mix `1.0` and `1.1` events. The chain is unaffected (section 7),
  but a 0.2.0b2 reader stops at the first `1.1` line. The release notes say so.
- **No in-place upgrade.** `migrate_event_document` never rewrites a `1.0` event
  as `1.1`, and never adds the field. That would change the digest and break the
  chain. A `1.1` target for a `1.0` source returns the document unchanged, with
  a warning. Downgrading `1.1` → `1.0` is refused.
- The public API keeps working. `SCHEMA_VERSION` stays `"1.0"`. It is the write
  default and the checkpoint version. New `EVENT_SCHEMA_VERSIONS = {"1.0", "1.1"}`
  and `EVIDENCE_SOURCES = ("model", "runtime", "independent")` constants are
  added.

## 7. Effect on the canonical hash and chain

- **Missing:** not in the digest projection (`exclude_none`). A `1.0` event's
  RFC 8785 bytes and `event_digest` are unchanged byte for byte. Every existing
  chain, checkpoint and signature still verifies. A test pins this against
  digests recorded from 0.2.0b2 (section 10).
- **Present:** included in the projection as a top-level string member. RFC 8785
  orders it among the other keys. It is covered by `event_digest`, which links
  into the next event's `previous_event_digest`, into checkpoint terminal
  digests and so into checkpoint signatures.
- **Tampering shows.** Adding, removing or changing the value after recording
  fails `event_digest` for that event. Recomputing that digest then fails the
  link to the next event. This is the same guarantee every other digested field
  has.
- **What the chain does not show:** whether the value was true when it was
  written. A producer can record `independent` falsely, and the chain will
  faithfully preserve the false claim.
- `schema_version` is digested as well, so a `1.0` event and a `1.1` event with
  the same content have different digests. That is one more reason never to
  upgrade in place.
- `CHAIN_ALGORITHM` stays `aiauditlog-sha256-chain-v1`. The projection rule
  (all present fields except `event_digest` and `signatures`) hasn't changed. Only
  the set of possible fields has.

## 8. Implementation outline (for a later checkpoint, not now)

1. `constants.py`: `EVENT_SCHEMA_VERSIONS` and `EVIDENCE_SOURCES`. Keep
   `SCHEMA_VERSION = "1.0"`. Add `CHECKPOINT_SCHEMA_VERSION = "1.0"` and point
   `checkpoint.py` at it, so the event version can move alone. This is a
   behavior-neutral refactor and gets its own commit.
2. `models.py`: `evidence_source: Literal["model", "runtime", "independent"] | None = None`.
   A before-validator rejects explicit `null` and `"unspecified"`. The
   `schema_version` validator accepts `EVENT_SCHEMA_VERSIONS`. A model validator
   requires `1.1` when the field is set and forbids the field at `1.0`.
3. `builder.py`: `create(..., evidence_source=None)`. It sets
   `schema_version="1.1"` only when a value is given.
4. `query.py` and the CLI: an `--evidence-source {model,runtime,independent,unspecified}`
   filter. The markdown report adds counts per value, `unspecified` included.
5. `ecosystem.py`: pass-through argument (section 4).
6. `migration.py`: the rules in section 6.
7. `privacy.py`: exempt a top-level `evidence_source` from redaction (D5, revised).
8. Docs: `event-envelope.md` and `security.md` get the definitions, plus
   "attested, not proof".

## 9. JSON Schema and fixtures

- Keep `audit-event-v1.schema.json` for `1.0`, regenerated to show the field as
  **absent**. Add `audit-event-v1.1.schema.json`. `schema_names()` returns both.
  Because the model accepts both versions, the two files are produced from
  version-specific views or committed by hand and checked by a test. They are not
  one generated schema with a loose `schema_version`. Whether to also tighten
  `schema_version` to a `const` in the 1.0 file is part of the pre-existing gap
  (section 12).
- 1.1 schema: `"schema_version": {"const": "1.1"}`,
  `"evidence_source": {"type": "string", "enum": ["model", "runtime", "independent"]}`.
  Not nullable, not required.
- New examples: `examples/evidence-source/model.json`, `runtime.json`,
  `independent.json` and `unspecified-1.1.json` (field left out).
  `examples/basic/event.json` is unchanged.
- Test fixtures in `tests/fixtures/evidence_source/`:
  - `legacy-chain-0.2.0b2.jsonl`: a chain written by 0.2.0b2, with its recorded
    digests and checkpoint.
  - `mixed-chain.jsonl`: `1.0` and `1.1` events in one stream.
  - Invalid cases, each rejected: `1.0` with the field; `1.1` with `null`;
    `"unspecified"`; `"human"`; `"Runtime"` (case); a non-string value.
  - `tampered-value.jsonl`: `runtime` flipped to `independent` after recording.

## 10. Tests (offline)

- **Backward compatibility:** the 0.2.0b2 legacy chain verifies, and every
  recomputed digest equals the recorded one byte for byte. Checkpoint and
  signature verification pass.
- **Version gating:** each invalid fixture fails with a specific error. `1.0`
  stays the default write version. Setting a value writes `1.1`.
- **Missing value:** `effective_evidence_source` returns `unspecified` for `1.0`
  events and for `1.1` events without the field. The `runtime` filter doesn't
  match them.
- **Hash:** adding the field changes the digest. A flipped value fails
  `event_digest` at that index, and then the next event's `previous_digest` once
  it is recomputed. Mixed chains verify.
- **Migration:** no in-place upgrade, downgrade refused, and the document is
  unchanged.
- **Pass-through:** redact, export and the ecosystem adapters keep the value,
  including under catch-all profiles.
- **Schema:** every fixture validates, or fails, against the right schema file.
  This needs a JSON Schema validator in tests, the same `jsonschema`
  dev-dependency question as the OTLP design (D7 there).
- Python 3.11, 3.12 and 3.13. Ruff, Ruff format, strict mypy and Bandit pass.

## 11. Effects on other repos

**AI-Infrastructure-Suite (exit-report reader):**

- **No effect today.** The suite does not parse AIAuditLog events. The
  `audit_history` vector checks the restore-profile audit file (rows with
  `previous_hash`/`hash`, in `restore_verification.py`), which is a separate
  format.
- **If a reader is added later,** it must:
  - (a) accept `1.0` and `1.1`;
  - (b) map a missing value to `unspecified`, never to a default;
  - (c) **never let `evidence_source` raise a verification level or lower a
    lock-in score.** `independent` is an operator claim inside the record, which
    the suite's vocabulary calls `attested`. "A producer string inside a record is
    not trusted";
  - (d) list the per-value counts under `attested_claims`;
  - (e) add the 1.1 schema to its suite-contract / producer-agreement fixtures.
- Don't confuse the field with the suite's own `verified (...)` levels. An event
  marked `independent` has not been re-checked by the scanner.
- No exit-report schema change is needed now.

**AgentForge (producer):**

- **No change required.** AgentForge doesn't import `aiauditlog`. Its own audit
  trail (`forge/compliance/audit.py`, `AuditEntry`) is a separate hash-chained
  format, and this design does not touch it.
- If AgentForge emits AIAuditLog events later (directly, or through
  `ecosystem.forge_agent_step_event`), the suggested values are:
  - tool executions it runs: `runtime`;
  - in-process policy decisions: `runtime`;
  - provider usage fields read from API responses: `runtime` (subject to D3);
  - completion claims or verdicts taken from model output: `model`;
  - never `independent` about its own steps.
- Adding `evidence_source` to AgentForge's own `AuditEntry.metadata` is a
  separate decision for that repo.

**AgentPolicyPack:** none. Its decisions, when audited, are `runtime` if
evaluated in-process.

## 12. Pre-existing issue found (separate from this feature)

`audit-event-v1.schema.json` doesn't constrain `schema_version` (no `const` or
`enum`), and it doesn't list `data` as required, while `docs/event-envelope.md`
lists `data` as required. The Pydantic model is stricter than the published
schema on the first point (it rejects anything but `"1.0"`), and it gives `data`
a default on the second. A schema-only consumer would accept documents the
library rejects. **Owner decision: fixed on this branch in its own commit** (section 13).

## 13. Decisions (owner, 2026-11-29)

The owner accepted every recommended option, with these additions:

| ID | Decision |
|---|---|
| D1 | Top-level field and schema `1.1`. |
| D2 | One value per event; the weakest source wins. |
| D3 | Provider-reported usage counts as `runtime`. |
| D4 | A typed, optional `evidence_observer` field in 1.1: 1 to 256 printable characters, no surrounding whitespace, allowed only with `independent`. Redaction applies to the observer name, not to `evidence_source`. |
| D5 | Revised after review: a top-level `evidence_source` is exempt from redaction. Profiles are no longer refused, because refusing would break existing catch-all profiles such as `*`. The balanced profile masks `evidence_observer` by default. |
| D6 | Writers emit `1.0` unless an evidence field is set. |
| Schema fix | Fixed in this work, as its own commit: the `1.0` schema pins `schema_version` to `"1.0"` and requires `data`. A new `audit-event-v1.1` file is added. The Python model still fills in `data` when an input omits it. |
| Dev dependency | `jsonschema` was approved as a dev-only dependency. |
| CHANGELOG | It states that readers at or below 0.2.0b2 cannot read 1.1 events. |

Step 1 (re-checking facts against official sources) changed no decision here.
