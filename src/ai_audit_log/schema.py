"""JSON Schema export."""

from __future__ import annotations

import json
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


def schema_names() -> list[str]:
    """Return packaged schema names."""

    return list(_SCHEMA_FILES.values())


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
    schema = AuditEvent.model_json_schema()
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


def export_schemas(output: str | Path) -> None:
    """Export schemas to a directory."""

    path = Path(output)
    path.mkdir(parents=True, exist_ok=True)
    for version, name in _SCHEMA_FILES.items():
        (path / f"{name}.schema.json").write_text(
            json.dumps(audit_event_schema(version), indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
