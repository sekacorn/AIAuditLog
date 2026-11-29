"""JSON Schema export."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from ai_audit_log.models import AuditEvent

_SCHEMA_FILES = {"1.0": "audit-event-v1"}


def schema_names() -> list[str]:
    """Return packaged schema names."""

    return list(_SCHEMA_FILES.values())


def audit_event_schema(schema_version: str = "1.0") -> dict[str, Any]:
    """Return the AuditEvent JSON Schema for one event schema version.

    The published schema pins ``schema_version`` to a constant and lists
    ``data`` as required, as documented in ``docs/event-envelope.md``.
    Serialized events always carry ``data``.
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
