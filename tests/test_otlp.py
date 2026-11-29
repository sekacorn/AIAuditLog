"""Offline OTLP/JSON exporter: mapping, privacy, integrity and encoding."""

from __future__ import annotations

import hashlib
import json
import socket
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import jsonschema
import pytest
from typer.testing import CliRunner

from ai_audit_log.chain import append_integrity
from ai_audit_log.cli import app
from ai_audit_log.exceptions import IntegrityError, PrivacyError
from ai_audit_log.models import AuditEvent
from ai_audit_log.otlp import MAX_RECORDS_PER_LINE, _strip_url_secrets, export_otlp
from ai_audit_log.privacy import PrivacyProfile
from ai_audit_log.schema import OTLP_SCHEMA_NAMES, packaged_schema, schema_names
from ai_audit_log.storage import JsonlStore

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "fixtures" / "otlp"
EXPECTED = FIXTURES / "expected"
SEED = "SEKRET-7f3a9c-DO-NOT-EXPORT"
RUNNER = CliRunner()

GOLDEN_CASES = [
    ("model-tool-agent", "logs"),
    ("model-tool-agent", "traces"),
    ("policy-and-other", "logs"),
    ("secrets", "logs"),
    ("restricted", "logs"),
    ("bad-trace-ids", "logs"),
]


def _events(name: str) -> list[AuditEvent]:
    return JsonlStore(FIXTURES / name).read_all()


def _sha(path: Path) -> str:
    return "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()


def _lines(path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def _records(document: dict[str, Any]) -> list[dict[str, Any]]:
    top, scope_key, key = (
        ("resourceLogs", "scopeLogs", "logRecords")
        if "resourceLogs" in document
        else ("resourceSpans", "scopeSpans", "spans")
    )
    return [item for resource in document[top] for scope in resource[scope_key] for item in scope[key]]


def _attrs(record: dict[str, Any]) -> dict[str, Any]:
    return {item["key"]: item["value"] for item in record["attributes"]}


def _validator(name: str) -> jsonschema.Draft202012Validator:
    schema = packaged_schema(name)
    jsonschema.Draft202012Validator.check_schema(schema)
    return jsonschema.Draft202012Validator(schema)


def _compare_manifest(actual: dict[str, Any], expected: dict[str, Any], source: Path) -> None:
    # The source digest depends on checkout line endings, so check it against
    # the file on disk and compare everything else exactly.
    assert actual["source"].pop("sha256") == _sha(source)
    expected["source"].pop("sha256")
    assert actual == expected


# Golden outputs ---------------------------------------------------------------


@pytest.mark.parametrize(("name", "signal"), GOLDEN_CASES)
def test_golden_output(tmp_path: Path, name: str, signal: str) -> None:
    source = FIXTURES / f"{name}.jsonl"
    output = tmp_path / f"{name}.{signal}.otlp.jsonl"
    export_otlp(_events(f"{name}.jsonl"), output=output, source_path=source, signal=signal)  # type: ignore[arg-type]
    expected = EXPECTED / output.name
    assert output.read_text(encoding="utf-8") == expected.read_text(encoding="utf-8")
    manifest = json.loads((tmp_path / f"{output.name}.manifest.json").read_text(encoding="utf-8"))
    _compare_manifest(manifest, json.loads(Path(f"{expected}.manifest.json").read_text(encoding="utf-8")), source)
    assert manifest["output"]["sha256"] == _sha(output)


def test_export_is_deterministic(tmp_path: Path) -> None:
    events = _events("model-tool-agent.jsonl")
    first, second = tmp_path / "a.jsonl", tmp_path / "b.jsonl"
    export_otlp(events, output=first, source_path=FIXTURES / "model-tool-agent.jsonl")
    export_otlp(events, output=second, source_path=FIXTURES / "model-tool-agent.jsonl")
    assert first.read_bytes() == second.read_bytes()


# Schemas ----------------------------------------------------------------------


def test_every_golden_file_validates_against_its_schema() -> None:
    logs, traces, manifest = (_validator(name) for name in OTLP_SCHEMA_NAMES)
    for path in sorted(EXPECTED.glob("*.otlp.jsonl")):
        validator = traces if ".traces." in path.name else logs
        for line in _lines(path):
            validator.validate(line)
        manifest.validate(json.loads(Path(f"{path}.manifest.json").read_text(encoding="utf-8")))


def test_schema_export_includes_otlp_schemas(tmp_path: Path) -> None:
    assert set(OTLP_SCHEMA_NAMES) <= set(schema_names())
    result = RUNNER.invoke(app, ["schema", "export", "--output", str(tmp_path)])
    assert result.exit_code == 0, result.output
    for name in OTLP_SCHEMA_NAMES:
        assert json.loads((tmp_path / f"{name}.schema.json").read_text(encoding="utf-8")) == packaged_schema(name)


# Mapping and encoding ---------------------------------------------------------


def test_mapping_uses_pinned_genai_names_and_never_guesses() -> None:
    records = [
        _attrs(record) for line in _lines(EXPECTED / "model-tool-agent.logs.otlp.jsonl") for record in _records(line)
    ]
    model = records[0]
    assert model["gen_ai.provider.name"] == {"stringValue": "example"}
    assert model["gen_ai.request.model"] == {"stringValue": "example-model"}
    assert model["gen_ai.usage.input_tokens"] == {"intValue": "128"}
    assert model["gen_ai.request.temperature"] == {"doubleValue": 0.2}
    assert model["aiauditlog.model.temperature"] == {"stringValue": "0.2"}
    assert model["aiauditlog.model.estimated_cost"] == {"stringValue": "0.0025"}
    assert model["aiauditlog.model.cached_tokens"] == {"intValue": "32"}
    assert "gen_ai.operation.name" not in model
    assert "gen_ai.usage.cache_read.input_tokens" not in model
    assert records[1]["error.type"] == {"stringValue": "_OTHER"}
    assert records[2]["error.type"] == {"stringValue": "rate_limited"}
    assert records[2]["http.response.status_code"] == {"intValue": "429"}
    assert "gen_ai.operation.name" not in records[3]  # tool.call.denied is governance, not execution
    assert records[4]["gen_ai.operation.name"] == {"stringValue": "execute_tool"}
    assert records[5]["gen_ai.operation.name"] == {"stringValue": "create_agent"}
    assert "gen_ai.operation.name" not in records[6]
    assert records[7]["gen_ai.operation.name"] == {"stringValue": "invoke_agent"}
    assert all(key != "gen_ai.input.messages" and "tool.call.arguments" not in key for r in records for key in r)


def test_otlp_json_encoding_rules() -> None:
    for path in sorted(EXPECTED.glob("*.otlp.jsonl")):
        for line in _lines(path):
            for record in _records(line):
                for key in ("traceId", "spanId", "parentSpanId"):
                    if key in record:
                        assert record[key] == record[key].lower()
                for key, value in record.items():
                    if key.endswith("UnixNano"):
                        assert isinstance(value, str) and value.isdigit()
                    assert "_" not in key  # lowerCamelCase keys
                if "severityNumber" in record:
                    assert isinstance(record["severityNumber"], int)
                for value in _attrs(record).values():
                    if "intValue" in value:
                        assert isinstance(value["intValue"], str)


def test_invalid_trace_ids_are_left_out_and_counted() -> None:
    records = [record for line in _lines(EXPECTED / "bad-trace-ids.logs.otlp.jsonl") for record in _records(line)]
    assert "traceId" not in records[0] and "traceId" not in records[1]
    assert records[2]["traceId"] == "0123456789abcdef0123456789abcdef"
    manifest = json.loads((EXPECTED / "bad-trace-ids.logs.otlp.jsonl.manifest.json").read_text(encoding="utf-8"))
    assert manifest["dropped"] == {"invalid_span_id": 2, "invalid_trace_id": 2}


def test_traces_are_marked_derived(tmp_path: Path) -> None:
    for line in _lines(EXPECTED / "model-tool-agent.traces.otlp.jsonl"):
        for span in _records(line):
            assert _attrs(span)["aiauditlog.span.timing"] == {"stringValue": "derived"}
            assert int(span["startTimeUnixNano"]) <= int(span["endTimeUnixNano"])


# Privacy ----------------------------------------------------------------------


def test_secrets_and_content_never_reach_any_output(tmp_path: Path) -> None:
    for name in ("secrets.jsonl", "model-tool-agent.jsonl"):
        for signal in ("logs", "traces"):
            output = tmp_path / f"{name}.{signal}.jsonl"
            export_otlp(_events(name), output=output, source_path=FIXTURES / name, signal=signal)  # type: ignore[arg-type]
            for path in (output, tmp_path / f"{output.name}.manifest.json"):
                text = path.read_text(encoding="utf-8")
                assert SEED not in text
                assert "MUST-NOT-EXPORT" not in text


def test_url_query_strings_are_stripped() -> None:
    assert _strip_url_secrets("https://user:pw@example.test:8443/a/b?token=x#frag") == "https://example.test:8443/a/b"
    assert _strip_url_secrets("http://[::1]:9000/p?q=1") == "http://[::1]:9000/p"
    assert _strip_url_secrets("not a url") == "not a url"
    record = _attrs(_records(_lines(EXPECTED / "secrets.logs.otlp.jsonl")[0])[1])
    assert record["aiauditlog.tool.target_resource"] == {"stringValue": "https://example.test/x"}
    assert record["aiauditlog.url_sanitized_keys"] == {
        "arrayValue": {"values": [{"stringValue": "aiauditlog.tool.target_resource"}]}
    }


def test_redacted_fields_are_left_out_not_written_as_markers(tmp_path: Path) -> None:
    profile = PrivacyProfile(redact_fields=("data.input_tokens", "data.model_name"), hash_fields=("actor.session_id",))
    output = tmp_path / "out.jsonl"
    export_otlp(
        _events("model-tool-agent.jsonl"),
        output=output,
        source_path=FIXTURES / "model-tool-agent.jsonl",
        privacy_profile=profile,
    )
    first = _attrs(_records(_lines(output)[0])[0])
    assert "gen_ai.usage.input_tokens" not in first
    assert "gen_ai.request.model" not in first
    assert first["aiauditlog.redacted"] == {"boolValue": True}
    assert first["aiauditlog.redacted_keys"] == {
        "arrayValue": {
            "values": [{"stringValue": "gen_ai.request.model"}, {"stringValue": "gen_ai.usage.input_tokens"}]
        }
    }
    assert first["aiauditlog.actor.session_id"]["stringValue"].startswith("sha256:")
    assert first["aiauditlog.hashed_keys"] == {
        "arrayValue": {"values": [{"stringValue": "aiauditlog.actor.session_id"}]}
    }
    assert "[REDACTED]" not in output.read_text(encoding="utf-8")


def test_redacted_model_name_does_not_leak_into_span_names(tmp_path: Path) -> None:
    output = tmp_path / "spans.jsonl"
    export_otlp(
        _events("model-tool-agent.jsonl"),
        output=output,
        source_path=FIXTURES / "model-tool-agent.jsonl",
        signal="traces",
        privacy_profile=PrivacyProfile(redact_fields=("data.model_name", "data.tool_name")),
    )
    assert "example-model" not in output.read_text(encoding="utf-8")
    assert "search" not in output.read_text(encoding="utf-8")


def test_restricted_payload_is_withheld() -> None:
    record = _attrs(_records(_lines(EXPECTED / "restricted.logs.otlp.jsonl")[0])[0])
    assert record["aiauditlog.payload_withheld"] == {"boolValue": True}
    assert not any(key.startswith(("gen_ai.", "aiauditlog.tool.")) for key in record)


def test_full_content_profiles_are_refused(tmp_path: Path) -> None:
    with pytest.raises(PrivacyError):
        export_otlp(
            _events("model-tool-agent.jsonl"),
            output=tmp_path / "o.jsonl",
            source_path=FIXTURES / "model-tool-agent.jsonl",
            privacy_profile=PrivacyProfile.full_content(),
        )


# Integrity --------------------------------------------------------------------


def test_unverified_chain_is_refused_by_default(tmp_path: Path) -> None:
    output = tmp_path / "o.jsonl"
    with pytest.raises(IntegrityError, match="event_digest"):
        export_otlp(_events("tampered.jsonl"), output=output, source_path=FIXTURES / "tampered.jsonl")
    assert not output.exists()
    result = RUNNER.invoke(app, ["export-otlp", str(FIXTURES / "tampered.jsonl"), "--output", str(output)])
    assert result.exit_code == 1
    assert not output.exists()


def test_allow_unverified_marks_the_output_itself(tmp_path: Path) -> None:
    output = tmp_path / "o.jsonl"
    result = RUNNER.invoke(
        app, ["export-otlp", str(FIXTURES / "tampered.jsonl"), "--output", str(output), "--allow-unverified"]
    )
    assert result.exit_code == 0, result.output
    assert json.loads(result.output)["chain_verified"] is False
    for line in _lines(output):
        for resource in line["resourceLogs"]:
            for scope in resource["scopeLogs"]:
                scope_attrs = {item["key"]: item["value"] for item in scope["scope"]["attributes"]}
                assert scope_attrs["aiauditlog.chain.verified"] == {"boolValue": False}
                for record in scope["logRecords"]:
                    assert _attrs(record)["aiauditlog.chain.verified"] == {"boolValue": False}
    manifest = json.loads((tmp_path / "o.jsonl.manifest.json").read_text(encoding="utf-8"))
    assert manifest["chain"]["verified"] is False
    assert manifest["chain"]["issues"] == ["event_digest"]
    expected = EXPECTED / "tampered.allow-unverified.logs.otlp.jsonl"
    assert output.read_text(encoding="utf-8") == expected.read_text(encoding="utf-8")


def test_rotated_files_are_exported_separately(tmp_path: Path) -> None:
    for name in ("audit.0001.jsonl", "audit.0002.jsonl"):
        result = export_otlp(
            _events(f"rotated/{name}"), output=tmp_path / name, source_path=FIXTURES / "rotated" / name
        )
        assert result.chain_verified
    joined = _events("rotated/audit.0001.jsonl") + _events("rotated/audit.0002.jsonl")
    with pytest.raises(IntegrityError):
        export_otlp(joined, output=tmp_path / "joined.jsonl", source_path=FIXTURES / "rotated" / "audit.0001.jsonl")


def test_source_file_is_not_modified(tmp_path: Path) -> None:
    source = FIXTURES / "model-tool-agent.jsonl"
    before = _sha(source)
    RUNNER.invoke(app, ["export-otlp", str(source), "--output", str(tmp_path / "o.jsonl")])
    assert _sha(source) == before


# Offline and dependency guarantees -------------------------------------------


def test_export_makes_no_network_calls(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("network access attempted")

    monkeypatch.setattr(socket, "socket", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)
    monkeypatch.setattr(socket, "getaddrinfo", refuse)
    monkeypatch.setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "http://127.0.0.1:4318")
    monkeypatch.setenv("OTEL_EXPORTER_OTLP_LOGS_ENDPOINT", "http://127.0.0.1:4318/v1/logs")
    for signal in ("logs", "traces"):
        output = tmp_path / f"{signal}.jsonl"
        result = RUNNER.invoke(
            app, ["export-otlp", str(FIXTURES / "model-tool-agent.jsonl"), "--output", str(output), "--signal", signal]
        )
        assert result.exit_code == 0, result.output
        assert output.read_text(encoding="utf-8") == (EXPECTED / f"model-tool-agent.{signal}.otlp.jsonl").read_text(
            encoding="utf-8"
        )


def test_no_opentelemetry_or_protobuf_import(tmp_path: Path) -> None:
    script = (
        "import sys\n"
        "from pathlib import Path\n"
        "from ai_audit_log.otlp import export_otlp\n"
        "from ai_audit_log.storage import JsonlStore\n"
        f"src = Path({str(FIXTURES / 'model-tool-agent.jsonl')!r})\n"
        f"export_otlp(JsonlStore(src).read_all(), output=Path({str(tmp_path / 'o.jsonl')!r}), source_path=src)\n"
        "bad = sorted(m for m in sys.modules if m.startswith(('opentelemetry', 'google.protobuf', 'grpc')))\n"
        "assert not bad, bad\n"
    )
    completed = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True, check=False)  # noqa: S603
    assert completed.returncode == 0, completed.stderr


@pytest.mark.parametrize("target", ["http://collector.test:4318/v1/logs", "https://example.test/out.jsonl"])
def test_url_outputs_are_rejected(tmp_path: Path, target: str) -> None:
    with pytest.raises(ValueError, match="local file path"):
        export_otlp(_events("model-tool-agent.jsonl"), output=target, source_path=FIXTURES / "model-tool-agent.jsonl")
    result = RUNNER.invoke(app, ["export-otlp", str(FIXTURES / "model-tool-agent.jsonl"), "--output", target])
    assert result.exit_code != 0


def test_unknown_signal_is_rejected(tmp_path: Path) -> None:
    result = RUNNER.invoke(
        app, ["export-otlp", str(FIXTURES / "model-tool-agent.jsonl"), "--output", str(tmp_path / "o"), "--signal", "x"]
    )
    assert result.exit_code != 0


# Bounds -----------------------------------------------------------------------


def test_lines_are_bounded(tmp_path: Path) -> None:
    events: list[AuditEvent] = []
    previous = None
    stamp = datetime(2026, 11, 3, tzinfo=UTC)
    for index in range(1, 1101):
        event = AuditEvent(
            event_id=f"0190f1a0-0000-4000-8000-{index:012d}",
            event_type="system.started",
            event_time=stamp,
            recorded_time=stamp,
            source={"service": "bulk"},
            actor={"actor_id": "a", "actor_type": "system"},
            outcome={"status": "success", "code": "OK"},
        )
        append_integrity(event, stream_id="bulk", sequence=index, previous_event_digest=previous)
        previous = event.integrity.event_digest
        events.append(event)
    source = tmp_path / "bulk.jsonl"
    source.write_text("", encoding="utf-8")
    output = tmp_path / "bulk.otlp.jsonl"
    result = export_otlp(events, output=output, source_path=source)
    lines = _lines(output)
    assert result.line_count == len(lines) == 3
    assert all(len(_records(line)) <= MAX_RECORDS_PER_LINE for line in lines)
    assert sum(len(_records(line)) for line in lines) == 1100
