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
from ai_audit_log.otlp import MAX_RECORDS_PER_LINE, _scrub_secrets, _strip_url_secrets, export_otlp, local_path
from ai_audit_log.privacy import PrivacyMode, PrivacyProfile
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
    ("evidence-source", "logs"),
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


def test_golden_output_evidence_balanced(tmp_path: Path) -> None:
    source = FIXTURES / "evidence-source.jsonl"
    output = tmp_path / "evidence-source.balanced.logs.otlp.jsonl"
    export_otlp(
        _events("evidence-source.jsonl"), output=output, source_path=source, privacy_profile=PrivacyProfile.balanced()
    )
    expected = EXPECTED / output.name
    assert output.read_text(encoding="utf-8") == expected.read_text(encoding="utf-8")
    manifest = json.loads((tmp_path / f"{output.name}.manifest.json").read_text(encoding="utf-8"))
    _compare_manifest(manifest, json.loads(Path(f"{expected}.manifest.json").read_text(encoding="utf-8")), source)


# Evidence source ----------------------------------------------------------------


def _evidence(record: dict[str, Any]) -> tuple[Any, Any]:
    attrs = _attrs(record)
    source = attrs.get("aiauditlog.evidence_source")
    observer = attrs.get("aiauditlog.evidence_observer")
    return (
        source["stringValue"] if source else None,
        observer["stringValue"] if observer else None,
    )


def test_evidence_fields_are_exported_as_attested_attributes(tmp_path: Path) -> None:
    source = FIXTURES / "evidence-source.jsonl"
    output = tmp_path / "out.jsonl"
    export_otlp(_events("evidence-source.jsonl"), output=output, source_path=source)
    records = [record for document in _lines(output) for record in _records(document)]
    assert [_evidence(record) for record in records] == [
        (None, None),
        ("model", None),
        ("runtime", None),
        ("independent", None),
        ("independent", "sidecar-observer-01"),
    ]
    text = output.read_text(encoding="utf-8")
    assert "unspecified" not in text
    assert "gen_ai.evidence" not in text
    assert not any(key.startswith("gen_ai.") and "evidence" in key for record in records for key in _attrs(record))


def test_balanced_profile_masks_observer_but_not_source(tmp_path: Path) -> None:
    source = FIXTURES / "evidence-source.jsonl"
    output = tmp_path / "out.jsonl"
    export_otlp(
        _events("evidence-source.jsonl"), output=output, source_path=source, privacy_profile=PrivacyProfile.balanced()
    )
    records = [record for document in _lines(output) for record in _records(document)]
    evidence_source, observer = _evidence(records[-1])
    assert evidence_source == "independent"
    assert observer is not None and observer != "sidecar-observer-01"
    assert "sidecar-observer-01" not in output.read_text(encoding="utf-8")
    masked = _attrs(records[-1])["aiauditlog.masked_keys"]["arrayValue"]["values"]
    assert {"stringValue": "aiauditlog.evidence_observer"} in masked


def test_catch_all_profile_keeps_evidence_source_and_drops_observer(tmp_path: Path) -> None:
    profile = PrivacyProfile(mode=PrivacyMode.BALANCED, redact_fields=("*",))
    source = FIXTURES / "evidence-source.jsonl"
    output = tmp_path / "out.jsonl"
    export_otlp(_events("evidence-source.jsonl"), output=output, source_path=source, privacy_profile=profile)
    records = [record for document in _lines(output) for record in _records(document)]
    assert _evidence(records[-1]) == ("independent", None)
    assert "sidecar-observer-01" not in output.read_text(encoding="utf-8")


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


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("https://user:pw@example.test:8443/a/b?token=x#frag", "https://example.test:8443/a/b"),
        ("http://[::1]:9000/p?q=1", "http://[::1]:9000/p"),
        ("not a url", "not a url"),
        # Embedded in longer text, with trailing punctuation kept outside the URL.
        ("failed calling (https://u:p@x.test/p?k=v).", "failed calling (https://x.test/p)."),
        ("a https://a.test/?t=1 and b https://b.test/x#f", "a https://a.test/ and b https://b.test/x"),
        # ;params on any segment.
        ("https://h.test/a;jsessionid=SECRET123/b;x=1", "https://h.test/a/b"),
        # Slack-style webhook: everything after /services/ is the credential.
        (
            "https://hooks.slack-style.example.test/services/T00000000/B00000000/XXXXXXXXXXXXXXXXXXXXXXXX",
            "https://hooks.slack-style.example.test/services/[REDACTED]/[REDACTED]/[REDACTED]",
        ),
        ("https://discord.test/api/webhooks/123456/abcDEF", "https://discord.test/api/webhooks/[REDACTED]/[REDACTED]"),
        # Credential-shaped path segments.
        ("https://api.example.test/v1/sk-abcdefghijklmnop1234/run", "https://api.example.test/v1/[REDACTED]/run"),
        ("https://x.test/k/a1b2c3d4e5f6g7h8i9/run", "https://x.test/k/[REDACTED]/run"),
        # Ordinary paths survive.
        (
            "https://docs.example.test/guide/getting-started/install",
            "https://docs.example.test/guide/getting-started/install",
        ),
    ],
)
def test_url_secrets_are_stripped(raw: str, expected: str) -> None:
    assert _strip_url_secrets(raw) == expected


@pytest.mark.parametrize(
    ("raw", "leaked"),
    [
        ("Authorization: Bearer abcdefgh12345678", "abcdefgh12345678"),
        ("Basic dXNlcjpwYXNzd29yZA==", "dXNlcjpwYXNzd29yZA"),
        ("password=hunter2-plain, user=bob", "hunter2-plain"),
        ('api_key: "k-123-456"', "k-123-456"),
        ("using sk-proj-ABCDEFGHIJKLMNOP1234", "ABCDEFGHIJKLMNOP1234"),
        ("xoxb-123456789012-abcdefghij", "123456789012-abcdefghij"),
        ("ghp_abcdefghijklmnopqrstuvwxyz0123", "abcdefghijklmnopqrstuvwxyz0123"),
        ("AKIAIOSFODNN7EXAMPLE", "IOSFODNN7EXAMPLE"),
        ("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N", "dozjgNryP4J3jVmNHl0w5N"),
    ],
)
def test_secret_shapes_are_scrubbed_from_free_text(raw: str, leaked: str) -> None:
    assert leaked not in _scrub_secrets(raw)


def test_ordinary_text_is_left_alone() -> None:
    for text in (
        "token exhaustion at step 3",
        "basic arithmetic failed",
        "sha256:" + "a" * 64,
        "0190f1a0-0000-4000-8000-000000000001",
    ):
        assert _scrub_secrets(text) == text


def test_scrubbed_target_resource_is_listed() -> None:
    record = _attrs(_records(_lines(EXPECTED / "secrets.logs.otlp.jsonl")[0])[1])
    assert record["aiauditlog.tool.target_resource"] == {"stringValue": "https://example.test/x"}
    assert record["aiauditlog.scrubbed_keys"] == {
        "arrayValue": {"values": [{"stringValue": "aiauditlog.tool.target_resource"}]}
    }


_PLANTED = {
    "url_query": "https://svc.test/cb?access=PLANTQUERY0001",
    "url_userinfo": "https://alice:PLANTUSERINFO0002@svc.test/x",
    "url_params": "https://svc.test/a;session=PLANTPARAMS0003/b",
    "url_fragment": "https://svc.test/a#PLANTFRAGMENT0004",
    "slack": "https://hooks.slack-style.example.test/services/T0PLANT05/B0PLANT05/PLANTWEBHOOKTOKEN0005xyz",
    "path_sk": "https://svc.test/v1/sk-PLANTPATHSEGMENT0006/run",
    "bearer": "call failed: Authorization: Bearer PLANTBEARER0007abcd",
    "kv": "retry with password=PLANTKV0008 later",
    "sk": "key sk-PLANTSKTOKEN0009abcdefgh used",
    "slack_bot": "bot xoxb-PLANT0010-abcdefghijkl joined",
    "github": "pushed with ghp_PLANTGITHUB0011abcdefghijklm",
    "aws": "AKIAPLANT0012ABCDEFG in env",
    "jwt": "eyJPLANTJWT0013aaaa.eyJbbbbbbbbbbbb.PLANTJWTSIG0013cc",
}


def test_secrets_planted_under_innocent_keys_never_reach_any_output(tmp_path: Path) -> None:
    """Plant secret-shaped values in every exported string field, then export."""

    secrets = list(_PLANTED.values())

    def pick(index: int) -> str:
        return secrets[index % len(secrets)]

    stamp = datetime(2026, 11, 4, tzinfo=UTC)
    documents: list[dict[str, Any]] = []
    for offset, event_type in enumerate(
        ["model.invocation.failed", "tool.call.completed", "agent.completed", "policy.decision.denied"]
    ):
        n = offset * 40
        documents.append(
            {
                "event_id": f"0190f1a0-0000-4000-8000-{offset + 900:012d}",
                "event_type": event_type,
                "event_time": stamp,
                "recorded_time": stamp,
                "source": {
                    "service": "planted",
                    "component": pick(n + 1),
                    "instance_id": pick(n + 2),
                    "environment": pick(n + 3),
                    "version": pick(n + 4),
                },
                "actor": {
                    "actor_id": pick(n + 5),
                    "actor_type": pick(n + 6),
                    "roles": [pick(n + 7), pick(n + 8)],
                    "delegated_by": pick(n + 9),
                    "session_id": pick(n + 10),
                },
                "subject": {"subject_type": pick(n + 11), "subject_id": pick(n + 12)},
                "correlation": {
                    "request_id": pick(n + 13),
                    "workflow_id": pick(n + 14),
                    "run_id": pick(n + 15),
                    "parent_event_id": pick(n + 16),
                },
                "outcome": {
                    "status": "failure",
                    "code": pick(n + 17),
                    "reason": pick(n + 18),
                    "error_type": pick(n + 19),
                    "provider_code": pick(n + 20),
                },
                "data": {
                    # Model fields.
                    "provider": pick(n + 21),
                    "model_name": pick(n + 22),
                    "model_version": pick(n + 23),
                    "hosting_mode": pick(n + 24),
                    "endpoint_classification": pick(n + 25),
                    "routing_reason": pick(n + 26),
                    "validation_result": pick(n + 27),
                    "request_purpose": pick(n + 28),
                    "prompt_template_id": pick(n + 29),
                    "finish_reason": pick(n + 30),
                    # Tool fields.
                    "tool_name": pick(n + 31),
                    "capability": pick(n + 32),
                    "human_approval": pick(n + 33),
                    "target_resource": pick(n + 34),
                    "side_effect": pick(n + 35),
                    # Agent fields.
                    "agent_id": pick(n + 36),
                    "completion_reason": pick(n + 37),
                    "failure_reason": pick(n + 38),
                    "plan_id": pick(n + 39),
                    # Policy fields.
                    "controlling_policy": pick(n + 40),
                    "matched_policies": [pick(n + 41), pick(n + 42)],
                    "bundle_id": pick(n + 43),
                },
            }
        )
    events: list[AuditEvent] = []
    previous = None
    for index, document in enumerate(documents, start=1):
        event = AuditEvent.model_validate(document)
        append_integrity(event, stream_id="planted", sequence=index, previous_event_digest=previous)
        previous = event.integrity.event_digest
        events.append(event)
    source = tmp_path / "planted.jsonl"
    source.write_text(
        "".join(json.dumps(event.model_dump(mode="json", exclude_none=True)) + "\n" for event in events),
        encoding="utf-8",
    )
    for signal in ("logs", "traces"):
        output = tmp_path / f"planted.{signal}.jsonl"
        export_otlp(events, output=output, source_path=source, signal=signal)  # type: ignore[arg-type]
        exported = output.read_text(encoding="utf-8")
        exported += (tmp_path / f"{output.name}.manifest.json").read_text(encoding="utf-8")
        leaks = sorted(name for name, value in _PLANTED.items() if _marker(value) in exported)
        assert not leaks, f"{signal}: planted secrets reached the output: {leaks}"
    assert "PLANT" in source.read_text(encoding="utf-8")  # the plant itself is real


def _marker(value: str) -> str:
    """The unique secret core of a planted value (the token after PLANT)."""

    start = value.index("PLANT")
    end = start
    while end < len(value) and value[end].isalnum():
        end += 1
    return value[start:end]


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


_URL_TARGETS = ["http://collector.test:4318/v1/logs", "https://example.test/out.jsonl", "s3://bucket/out.jsonl"]


@pytest.mark.parametrize("target", _URL_TARGETS)
def test_url_outputs_are_rejected_and_nothing_is_written(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, target: str
) -> None:
    # Run inside an empty directory so a regression that writes to a collapsed
    # "https:/..." path lands here, where the final assertion catches it.
    monkeypatch.chdir(tmp_path)
    source = FIXTURES / "model-tool-agent.jsonl"
    for output in (target, Path(target)):  # Path() collapses "//" on POSIX
        with pytest.raises(ValueError, match="local file path"):
            export_otlp(_events("model-tool-agent.jsonl"), output=output, source_path=source)
    result = RUNNER.invoke(app, ["export-otlp", str(source), "--output", target])
    assert result.exit_code != 0
    assert "local file path" in result.output
    result = RUNNER.invoke(app, ["export-otlp", target, "--output", "out.jsonl"])
    assert result.exit_code != 0
    result = RUNNER.invoke(app, ["export-otlp", str(source), "--output", "out.jsonl", "--profile", target])
    assert result.exit_code != 0
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize(
    ("value", "rejected"),
    [
        ("https://x.test/y", True),
        ("https:/x.test/y", True),  # POSIX Path("https://x.test/y")
        ("https:\\x.test\\y", True),  # Windows Path("https://x.test/y")
        ("file:/etc/passwd", True),
        ("s3://bucket/key", True),
        ("//server/share/out.jsonl", True),  # UNC, POSIX spelling
        ("\\\\server\\share\\out.jsonl", True),  # UNC, Windows spelling
        ("\\/server/share/out.jsonl", True),  # mixed separators
        ("\\\\?\\UNC\\server\\share\\out.jsonl", True),  # extended-length UNC
        ("\\\\.\\pipe\\out", True),  # device path
        ("C:\\tmp\\out.jsonl", False),
        ("C:/tmp/out.jsonl", False),
        ("out.jsonl", False),
        ("dir/out.jsonl", False),
        ("/abs/out.jsonl", False),
        ("a:b.jsonl", False),
    ],
)
def test_local_path_check(value: str, rejected: bool) -> None:
    if rejected:
        with pytest.raises(ValueError, match="local file path"):
            local_path(value, "output")
    else:
        assert local_path(value, "output") == Path(value)


@pytest.mark.parametrize("target", ["//server.invalid/share/out.jsonl", "\\\\server.invalid\\share\\out.jsonl"])
def test_unc_outputs_are_rejected(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, target: str) -> None:
    monkeypatch.chdir(tmp_path)
    source = FIXTURES / "model-tool-agent.jsonl"
    for output in (target, Path(target)):
        with pytest.raises(ValueError, match="network"):
            export_otlp(_events("model-tool-agent.jsonl"), output=output, source_path=source)
    result = RUNNER.invoke(app, ["export-otlp", str(source), "--output", target])
    assert result.exit_code != 0
    assert "network" in result.output
    result = RUNNER.invoke(app, ["export-otlp", target, "--output", "out.jsonl"])
    assert result.exit_code != 0
    assert list(tmp_path.iterdir()) == []


def test_unknown_signal_is_rejected(tmp_path: Path) -> None:
    result = RUNNER.invoke(
        app, ["export-otlp", str(FIXTURES / "model-tool-agent.jsonl"), "--output", str(tmp_path / "o"), "--signal", "x"]
    )
    assert result.exit_code != 0


def test_profile_that_redacts_whole_sections_does_not_crash(tmp_path: Path) -> None:
    # "*" turns data, outcome and the other sections into the replacement
    # string; the exporter must treat them as empty, not index into them.
    profile = PrivacyProfile(mode=PrivacyMode.BALANCED, redact_fields=("*",))
    for name in ("model-tool-agent", "policy-and-other"):
        source = FIXTURES / f"{name}.jsonl"
        output = tmp_path / f"{name}.jsonl"
        export_otlp(_events(f"{name}.jsonl"), output=output, source_path=source, privacy_profile=profile)
        records = [record for document in _lines(output) for record in _records(document)]
        assert records
        assert all(_attrs(record)["aiauditlog.redacted"] == {"boolValue": True} for record in records)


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
