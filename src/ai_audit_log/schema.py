"""JSON Schema export."""

from __future__ import annotations

import json
from importlib.resources import files
from pathlib import Path
from typing import Any

from ai_audit_log.constants import (
    EVIDENCE_SCHEMA_VERSION,
    EVIDENCE_SOURCES,
    MAX_EVIDENCE_OBSERVER_CHARS,
    SCHEMA_VERSION,
)
from ai_audit_log.models import AuditEvent

_SCHEMA_FILES = {SCHEMA_VERSION: "audit-event-v1", EVIDENCE_SCHEMA_VERSION: "audit-event-v1.1"}
_EVIDENCE_FIELDS = ("evidence_source", "evidence_observer")

# The string form of a Decimal, as published in audit-event-v1 since 0.1.0a3.
# Newer pydantic releases stopped emitting it; the 1.0 schema must not loosen.
DECIMAL_STRING_PATTERN = r"^(?!^[-+.]*$)[+-]?0*\d*\.?\d*$"


def _normalize(node: Any) -> Any:
    """Make generated schemas identical across the supported pydantic range.

    * A ``number | string`` union (how pydantic renders ``Decimal``) gets the
      Decimal string pattern on its string branch.
    * A free-form object (``dict[str, Any]``) states
      ``additionalProperties: true`` explicitly, as older releases did.
    """

    if isinstance(node, list):
        return [_normalize(item) for item in node]
    if not isinstance(node, dict):
        return node
    result = {key: _normalize(value) for key, value in node.items()}
    branches = result.get("anyOf")
    if isinstance(branches, list):
        types = [branch.get("type") for branch in branches if isinstance(branch, dict)]
        if "number" in types and "string" in types:
            for branch in branches:
                if isinstance(branch, dict) and branch.get("type") == "string":
                    branch["pattern"] = DECIMAL_STRING_PATTERN
    if (
        result.get("type") == "object"
        and "properties" not in result
        and "additionalProperties" not in result
        and "$ref" not in result
    ):
        result["additionalProperties"] = True
    return result


OTLP_SCHEMA_NAMES = ("otlp-logs-export-v1", "otlp-traces-export-v1", "otlp-export-manifest-v1")
"""Hand-written schemas for the subset of OTLP/JSON the exporter emits."""


def schema_names() -> list[str]:
    """Return packaged schema names."""

    return [*_SCHEMA_FILES.values(), *OTLP_SCHEMA_NAMES]


def audit_event_schema(schema_version: str = "1.0") -> dict[str, Any]:
    """Return the AuditEvent JSON Schema for one event schema version.

    The published schema pins ``schema_version`` to a constant and lists
    ``data`` as required, as documented in ``docs/event-envelope.md``.
    Serialized events always carry ``data``. Version 1.0 has no evidence
    fields; version 1.1 adds the optional, non-nullable ``evidence_source``
    and ``evidence_observer`` (the latter only with ``independent``).
    """

    if schema_version not in _SCHEMA_FILES:
        raise ValueError(f"unsupported schema_version: {schema_version}")
    schema: dict[str, Any] = _normalize(AuditEvent.model_json_schema())
    properties: dict[str, Any] = schema["properties"]
    properties["schema_version"] = {
        "const": schema_version,
        "default": schema_version,
        "title": "Schema Version",
        "type": "string",
    }
    required: list[str] = schema["required"]
    if "data" not in required:
        required.append("data")
    if schema_version == EVIDENCE_SCHEMA_VERSION:
        properties["evidence_source"] = {
            "description": "Producer's attested claim about where the event's evidence came from. Not verified.",
            "enum": list(EVIDENCE_SOURCES),
            "title": "Evidence Source",
            "type": "string",
        }
        properties["evidence_observer"] = {
            "description": "Optional name of the independent observer. Attested, not verified.",
            "maxLength": MAX_EVIDENCE_OBSERVER_CHARS,
            "minLength": 1,
            "title": "Evidence Observer",
            "type": "string",
        }
        schema["dependentSchemas"] = {
            "evidence_observer": {
                "properties": {"evidence_source": {"const": "independent"}},
                "required": ["evidence_source"],
            }
        }
    else:
        for name in _EVIDENCE_FIELDS:
            properties.pop(name, None)
    return schema


def packaged_schema(name: str) -> dict[str, Any]:
    """Return one packaged, hand-written schema by name."""

    if name not in OTLP_SCHEMA_NAMES:
        raise ValueError(f"unknown packaged schema: {name}")
    text = (files("ai_audit_log") / "schemas" / f"{name}.schema.json").read_text(encoding="utf-8")
    loaded: dict[str, Any] = json.loads(text)
    return loaded


def export_schemas(output: str | Path) -> None:
    """Export schemas to a directory."""

    path = Path(output)
    path.mkdir(parents=True, exist_ok=True)
    for version, name in _SCHEMA_FILES.items():
        (path / f"{name}.schema.json").write_text(
            json.dumps(audit_event_schema(version), indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
    for name in OTLP_SCHEMA_NAMES:
        (path / f"{name}.schema.json").write_text(
            json.dumps(packaged_schema(name), indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
