"""Published JSON Schema files."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import jsonschema
import pytest

from ai_audit_log.schema import DECIMAL_STRING_PATTERN, audit_event_schema, export_schemas, schema_names

ROOT = Path(__file__).resolve().parents[1]
PACKAGED = ROOT / "src" / "ai_audit_log" / "schemas"


def _load(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def _validator(version: str) -> jsonschema.Draft202012Validator:
    schema = audit_event_schema(version)
    jsonschema.Draft202012Validator.check_schema(schema)
    return jsonschema.Draft202012Validator(schema)


def test_packaged_schemas_match_generated(tmp_path: Path) -> None:
    export_schemas(tmp_path)
    for name in schema_names():
        packaged = (PACKAGED / f"{name}.schema.json").read_text(encoding="utf-8")
        assert packaged == (tmp_path / f"{name}.schema.json").read_text(encoding="utf-8"), name


def test_v1_schema_pins_version_and_requires_data() -> None:
    schema = audit_event_schema("1.0")
    assert schema["properties"]["schema_version"]["const"] == "1.0"
    assert "data" in schema["required"]


def test_v1_schema_keeps_decimal_pattern_and_open_objects() -> None:
    schema = audit_event_schema("1.0")
    cost = schema["$defs"]["BenchmarkContext"]["properties"]["cost_per_successful_outcome"]["anyOf"]
    assert {"pattern": DECIMAL_STRING_PATTERN, "type": "string"} in cost
    assert schema["properties"]["data"]["additionalProperties"] is True
    assert schema["properties"]["extensions"]["additionalProperties"] is True


def test_v1_schema_accepts_example_event() -> None:
    _validator("1.0").validate(_load(ROOT / "examples" / "basic" / "event.json"))


def test_v1_schema_rejects_other_version_and_missing_data() -> None:
    validator = _validator("1.0")
    event = _load(ROOT / "examples" / "basic" / "event.json")
    with pytest.raises(jsonschema.ValidationError):
        validator.validate({**event, "schema_version": "9.9"})
    without_data = {key: value for key, value in event.items() if key != "data"}
    with pytest.raises(jsonschema.ValidationError):
        validator.validate(without_data)


def test_unknown_schema_version_is_refused() -> None:
    with pytest.raises(ValueError, match="unsupported schema_version"):
        audit_event_schema("9.9")
