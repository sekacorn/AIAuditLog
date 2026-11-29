"""A profile file with ``mode: balanced`` behaves exactly like PrivacyProfile.balanced()."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from ai_audit_log.chain import append_integrity
from ai_audit_log.cli import app
from ai_audit_log.models import AuditEvent
from ai_audit_log.otlp import export_otlp
from ai_audit_log.privacy import PrivacyMode, PrivacyProfile, redact_value
from ai_audit_log.storage import JsonlStore

RUNNER = CliRunner()
OBSERVER = "sidecar-observer-01"
SUBJECT = "customer-4711"


def _events() -> list[AuditEvent]:
    source = {"service": "parity", "component": "router", "environment": "development"}
    actor = {"actor_id": "agent-1", "actor_type": "ai_agent", "session_id": "session-1"}
    events: list[AuditEvent] = []
    previous = None
    for index, extra in enumerate(
        (
            {},
            {"schema_version": "1.1", "evidence_source": "runtime"},
            {"schema_version": "1.1", "evidence_source": "independent", "evidence_observer": OBSERVER},
        ),
        start=1,
    ):
        stamp = datetime(2026, 11, 30, 9, 0, index, tzinfo=UTC)
        event = AuditEvent.model_validate(
            {
                "event_id": f"0190f1a0-0000-4000-8000-{700 + index:012d}",
                "event_type": "tool.call.completed",
                "event_time": stamp,
                "recorded_time": stamp,
                "source": source,
                "actor": actor,
                "subject": {"subject_type": "customer", "subject_id": SUBJECT},
                "correlation": {"trace_id": "0123456789abcdef0123456789abcdef", "span_id": f"{index:016x}"},
                "outcome": {"status": "success", "code": "OK"},
                "data": {"tool_name": "lookup", "duration_ms": index, "raw_response": "RAW-MUST-NOT-SURVIVE"},
                **extra,
            }
        )
        append_integrity(event, stream_id="parity", sequence=index, previous_event_digest=previous)
        previous = event.integrity.event_digest
        events.append(event)
    return events


def _write_log(path: Path) -> list[AuditEvent]:
    events = _events()
    path.write_text(
        "".join(json.dumps(e.model_dump(mode="json", exclude_none=True), sort_keys=True) + "\n" for e in events),
        encoding="utf-8",
    )
    return JsonlStore(path).read_all()


def _profile_file(tmp_path: Path, text: str, name: str = "balanced.yaml") -> Path:
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    return path


def test_yaml_balanced_mode_equals_builtin_balanced(tmp_path: Path) -> None:
    loaded = PrivacyProfile.from_file(str(_profile_file(tmp_path, "mode: balanced\n")))
    assert loaded == PrivacyProfile.balanced()
    assert "evidence_observer" in loaded.mask_fields
    assert "*.subject_id" in loaded.mask_fields


def test_yaml_lists_add_to_balanced_defaults(tmp_path: Path) -> None:
    text = (
        "mode: balanced\n"
        "mask_fields: [actor.session_id, evidence_observer]\n"
        "redact_fields: ['*.raw_*', data.tool_name]\n"
    )
    loaded = PrivacyProfile.from_file(str(_profile_file(tmp_path, text)))
    builtin = PrivacyProfile.balanced()
    assert loaded.mask_fields == (*builtin.mask_fields, "actor.session_id")
    assert loaded.redact_fields == (*builtin.redact_fields, "data.tool_name")


@pytest.mark.parametrize("mode", ["minimal", "full-content"])
def test_other_modes_get_no_balanced_defaults(tmp_path: Path, mode: str) -> None:
    text = f"mode: {mode}\n" + ("allow_full_content: true\n" if mode == "full-content" else "")
    loaded = PrivacyProfile.from_file(str(_profile_file(tmp_path, text)))
    assert loaded.mode is PrivacyMode(mode)
    assert loaded.mask_fields == ()
    assert loaded.redact_fields == ()


def test_redact_output_is_identical(tmp_path: Path) -> None:
    log = tmp_path / "audit.jsonl"
    events = _write_log(log)
    profile = _profile_file(tmp_path, "mode: balanced\n")
    output = tmp_path / "redacted.jsonl"
    result = RUNNER.invoke(app, ["redact", str(log), "--profile", str(profile), "--output", str(output)])
    assert result.exit_code == 0, result.output
    from_yaml = [json.loads(line) for line in output.read_text(encoding="utf-8").splitlines()]
    builtin = PrivacyProfile.balanced()
    expected = [redact_value(e.model_dump(mode="json", exclude_none=True), builtin) for e in events]
    assert from_yaml == expected
    text = output.read_text(encoding="utf-8")
    assert OBSERVER not in text
    assert SUBJECT not in text
    assert "RAW-MUST-NOT-SURVIVE" not in text
    assert [doc.get("evidence_source") for doc in from_yaml] == [None, "runtime", "independent"]


@pytest.mark.parametrize("signal", ["logs", "traces"])
def test_export_otlp_output_is_identical(tmp_path: Path, signal: str) -> None:
    log = tmp_path / "audit.jsonl"
    events = _write_log(log)
    profile = _profile_file(tmp_path, "mode: balanced\n")
    from_yaml = tmp_path / "yaml.otlp.jsonl"
    result = RUNNER.invoke(
        app, ["export-otlp", str(log), "--output", str(from_yaml), "--profile", str(profile), "--signal", signal]
    )
    assert result.exit_code == 0, result.output
    builtin = tmp_path / "builtin.otlp.jsonl"
    export_otlp(events, output=builtin, source_path=log, signal=signal, privacy_profile=PrivacyProfile.balanced())  # type: ignore[arg-type]
    assert from_yaml.read_bytes() == builtin.read_bytes()

    def manifest(path: Path) -> dict[str, Any]:
        loaded: dict[str, Any] = json.loads(Path(f"{path}.manifest.json").read_text(encoding="utf-8"))
        loaded["output"].pop("file")
        return loaded

    assert manifest(from_yaml) == manifest(builtin)
    assert manifest(from_yaml)["output"]["records"] == 3
    text = from_yaml.read_text(encoding="utf-8")
    assert "aiauditlog.evidence_observer" in text  # present, but masked
    assert OBSERVER not in text
    assert SUBJECT not in text
