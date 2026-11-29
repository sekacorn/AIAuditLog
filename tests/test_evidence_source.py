"""evidence_source: schema 1.1, compatibility, digests and reader behavior."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import jsonschema
import pytest
from pydantic import ValidationError
from typer.testing import CliRunner

from ai_audit_log import EventBuilder, effective_evidence_source
from ai_audit_log.chain import ChainVerifier
from ai_audit_log.checkpoint import Checkpoint, verify_checkpoint
from ai_audit_log.cli import app
from ai_audit_log.digest import digest_projection, event_digest
from ai_audit_log.ecosystem import forge_agent_step_event
from ai_audit_log.evidence import evidence_source_counts
from ai_audit_log.migration import migrate_event_document
from ai_audit_log.models import Actor, AuditEvent, Outcome, Source
from ai_audit_log.privacy import PrivacyProfile, redact_value
from ai_audit_log.query import filter_events
from ai_audit_log.reports import markdown_report, summarize_events
from ai_audit_log.schema import audit_event_schema

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "fixtures" / "evidence_source"
EXAMPLES = ROOT / "examples" / "evidence-source"
RUNNER = CliRunner()


def _read_jsonl(path: Path) -> list[AuditEvent]:
    return [
        AuditEvent.model_validate_json(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()
    ]


def _load(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def _builder(**privacy: Any) -> EventBuilder:
    return EventBuilder(
        source=Source(service="test-service"),
        actor=Actor(actor_id="agent-1", actor_type="ai_agent"),
        privacy=PrivacyProfile(**privacy) if privacy else None,
    )


# Backward compatibility -------------------------------------------------------


def test_legacy_chain_digests_are_unchanged_byte_for_byte() -> None:
    events = _read_jsonl(FIXTURES / "legacy-chain-0.2.0b2.jsonl")
    recorded = _load(FIXTURES / "legacy-chain-0.2.0b2.digests.json")
    assert [event_digest(event) for event in events] == recorded
    assert all(event.schema_version == "1.0" for event in events)
    assert all("evidence_source" not in digest_projection(event) for event in events)
    report = ChainVerifier().verify(events)
    assert report.ok, report.issues
    checkpoint = Checkpoint.model_validate_json(
        (FIXTURES / "legacy-chain-0.2.0b2.checkpoint.json").read_text(encoding="utf-8")
    )
    assert verify_checkpoint(checkpoint, events).ok


def test_python_round_trip_through_model_dump_still_works() -> None:
    event = AuditEvent.model_validate(_load(ROOT / "examples" / "basic" / "event.json"))
    again = AuditEvent.model_validate(event.model_dump())
    assert again.evidence_source is None
    assert event_digest(again) == event_digest(event)


def test_builder_writes_1_0_unless_evidence_is_given() -> None:
    builder = _builder()
    plain = builder.create(event_type="system.started", outcome=Outcome(status="success", code="OK"))
    assert plain.schema_version == "1.0"
    assert "evidence_source" not in plain.model_dump(mode="json", exclude_none=True)
    claimed = builder.create(
        event_type="tool.call.completed",
        outcome=Outcome(status="success", code="OK"),
        evidence_source="runtime",
    )
    assert claimed.schema_version == "1.1"
    assert claimed.evidence_source == "runtime"


# Validation -------------------------------------------------------------------


@pytest.mark.parametrize("path", sorted((FIXTURES / "invalid").glob("*.json")), ids=lambda p: p.stem)
def test_invalid_documents_are_rejected(path: Path) -> None:
    with pytest.raises(ValidationError):
        AuditEvent.model_validate_json(path.read_text(encoding="utf-8"))


@pytest.mark.parametrize("path", sorted(EXAMPLES.glob("*.json")), ids=lambda p: p.stem)
def test_examples_are_valid_1_1_events(path: Path) -> None:
    event = AuditEvent.model_validate_json(path.read_text(encoding="utf-8"))
    assert event.schema_version == "1.1"


@pytest.mark.parametrize(
    "observer",
    ["", " padded", "line\nbreak", "tab\there", "x" * 257],
)
def test_observer_bounds(observer: str) -> None:
    with pytest.raises(ValidationError):
        _builder().create(
            event_type="tool.call.completed",
            outcome=Outcome(status="success", code="OK"),
            evidence_source="independent",
            evidence_observer=observer,
        )


def test_observer_at_limit_is_accepted() -> None:
    event = _builder().create(
        event_type="tool.call.completed",
        outcome=Outcome(status="success", code="OK"),
        evidence_source="independent",
        evidence_observer="x" * 256,
    )
    assert event.evidence_observer == "x" * 256


def test_1_1_without_evidence_source_is_valid() -> None:
    event = AuditEvent.model_validate_json((EXAMPLES / "unspecified-1.1.json").read_text(encoding="utf-8"))
    assert event.evidence_source is None


# Reading a missing value ------------------------------------------------------


def test_missing_value_reads_as_unspecified_and_is_not_runtime() -> None:
    events = _read_jsonl(FIXTURES / "mixed-chain.jsonl")
    assert [effective_evidence_source(event) for event in events] == [
        "unspecified",
        "runtime",
        "independent",
        "unspecified",
    ]
    assert len(filter_events(events, evidence_source="runtime")) == 1
    assert len(filter_events(events, evidence_source="unspecified")) == 2
    assert evidence_source_counts(events) == {"model": 0, "runtime": 1, "independent": 1, "unspecified": 2}
    with pytest.raises(ValueError, match="unsupported evidence_source filter"):
        filter_events(events, evidence_source="Runtime")


def test_reports_label_counts_as_attested() -> None:
    events = _read_jsonl(FIXTURES / "mixed-chain.jsonl")
    assert summarize_events(events)["evidence_sources"]["unspecified"] == 2
    report = markdown_report(events)
    assert "## Evidence Sources (attested by producers, not verified)" in report
    assert "- unspecified: 2" in report


def test_cli_query_filters_on_evidence_source() -> None:
    result = RUNNER.invoke(app, ["query", str(FIXTURES / "mixed-chain.jsonl"), "--evidence-source", "independent"])
    assert result.exit_code == 0, result.output
    rows = json.loads(result.output)
    assert [row["evidence_observer"] for row in rows] == ["egress-proxy"]


# Hash and chain ---------------------------------------------------------------


def test_present_value_is_digested() -> None:
    builder = _builder()
    outcome = Outcome(status="success", code="OK")
    common: dict[str, Any] = {
        "event_type": "tool.call.completed",
        "outcome": outcome,
        "event_id": "0190f1a0-0000-4000-8000-000000000999",
    }
    first = builder.create(**common, schema_version="1.1")
    second = first.model_copy(update={"evidence_source": "runtime"})
    assert digest_projection(second)["evidence_source"] == "runtime"
    assert event_digest(first) != event_digest(second)


def test_mixed_chain_verifies() -> None:
    report = ChainVerifier().verify(_read_jsonl(FIXTURES / "mixed-chain.jsonl"))
    assert report.ok, report.issues


def test_flipped_value_breaks_the_chain() -> None:
    report = ChainVerifier().verify(_read_jsonl(FIXTURES / "tampered-value.jsonl"))
    assert not report.ok
    assert [(issue.index, issue.code) for issue in report.issues] == [(1, "event_digest")]


# Migration --------------------------------------------------------------------


def test_no_in_place_upgrade_and_no_downgrade() -> None:
    document = _load(ROOT / "examples" / "basic" / "event.json")
    result = migrate_event_document(document, target_schema_version="1.1")
    assert result.document == document
    assert not result.changed
    assert result.warnings
    upgraded = _load(EXAMPLES / "runtime.json")
    with pytest.raises(ValueError, match="refusing to migrate"):
        migrate_event_document(upgraded, target_schema_version="1.0")


# Pass-through and privacy -----------------------------------------------------


@pytest.mark.parametrize("rule", ["redact_fields", "hash_fields", "mask_fields", "omit_fields", "redact_key_patterns"])
@pytest.mark.parametrize("pattern", ["*", "evidence_*", "evidence_source"])
def test_catch_all_profiles_still_load_and_keep_evidence_source(rule: str, pattern: str) -> None:
    profile = PrivacyProfile(**{rule: (pattern,)})
    document = _load(EXAMPLES / "independent.json")
    redacted = redact_value(document, profile)
    assert redacted["evidence_source"] == "independent"


def test_exemption_covers_only_a_top_level_evidence_source_value() -> None:
    profile = PrivacyProfile(redact_fields=("*",))
    nested = redact_value({"data": {"evidence_source": "secret-ish"}}, profile)
    assert nested["data"] == "[REDACTED]"
    bogus = redact_value({"evidence_source": "not-a-source"}, profile)
    assert bogus["evidence_source"] == "[REDACTED]"


def test_balanced_profile_masks_the_observer_by_default() -> None:
    document = _load(EXAMPLES / "independent.json")
    redacted = redact_value(document, PrivacyProfile.balanced())
    assert redacted["evidence_source"] == "independent"
    assert redacted["evidence_observer"] != "egress-proxy"
    assert set(redacted["evidence_observer"][2:-2]) == {"*"}
    AuditEvent.model_validate(redacted)


def test_redaction_keeps_evidence_source_and_may_redact_observer() -> None:
    document = _load(EXAMPLES / "independent.json")
    redacted = redact_value(document, PrivacyProfile(redact_fields=("evidence_observer",)))
    assert redacted["evidence_source"] == "independent"
    assert redacted["evidence_observer"] == "[REDACTED]"
    AuditEvent.model_validate(redacted)
    omitted = redact_value(document, PrivacyProfile(omit_fields=("evidence_observer",)))
    assert "evidence_observer" not in omitted
    assert AuditEvent.model_validate(omitted).evidence_source == "independent"


def test_redact_cli_keeps_evidence_source(tmp_path: Path) -> None:
    profile = tmp_path / "profile.yaml"
    profile.write_text("mode: minimal\nmask_fields: [evidence_observer]\n", encoding="utf-8")
    output = tmp_path / "out.jsonl"
    result = RUNNER.invoke(
        app,
        ["redact", str(FIXTURES / "mixed-chain.jsonl"), "--profile", str(profile), "--output", str(output)],
    )
    assert result.exit_code == 0, result.output
    rows = [json.loads(line) for line in output.read_text(encoding="utf-8").splitlines()]
    assert [row.get("evidence_source") for row in rows] == [None, "runtime", "independent", None]
    assert rows[2]["evidence_observer"] != "egress-proxy"


def test_ecosystem_adapter_passes_value_through_without_inferring() -> None:
    builder = _builder()
    record = {"agent_id": "a-1", "status": "success"}
    assert forge_agent_step_event(record, builder=builder).evidence_source is None
    assert forge_agent_step_event(record, builder=builder, evidence_source="model").evidence_source == "model"


# JSON Schema ------------------------------------------------------------------


def _validator(version: str) -> jsonschema.Draft202012Validator:
    schema = audit_event_schema(version)
    jsonschema.Draft202012Validator.check_schema(schema)
    return jsonschema.Draft202012Validator(schema)


@pytest.mark.parametrize("path", sorted(EXAMPLES.glob("*.json")), ids=lambda p: p.stem)
def test_examples_validate_against_1_1_schema_only(path: Path) -> None:
    document = _load(path)
    _validator("1.1").validate(document)
    assert not _validator("1.0").is_valid(document)


@pytest.mark.parametrize("path", sorted((FIXTURES / "invalid").glob("*.json")), ids=lambda p: p.stem)
def test_invalid_fixtures_fail_both_schemas(path: Path) -> None:
    document = _load(path)
    assert not _validator("1.0").is_valid(document)
    assert not _validator("1.1").is_valid(document)


def test_legacy_events_validate_against_1_0_schema() -> None:
    validator = _validator("1.0")
    for line in (FIXTURES / "legacy-chain-0.2.0b2.jsonl").read_text(encoding="utf-8").splitlines():
        validator.validate(json.loads(line))
