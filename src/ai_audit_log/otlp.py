"""Offline OTLP/JSON file exporter mapped to the GenAI semantic conventions.

The exporter writes OpenTelemetry Protocol JSON files (one ``LogsData`` or
``TracesData`` object per line). It never opens a network connection, never
reads ``OTEL_EXPORTER_OTLP_*`` settings and imports no OpenTelemetry package.

Attribute names follow these pinned, experimental releases:

* ``semantic-conventions-genai`` v0.1.0 (every GenAI page is "Status:
  Development"; names may change without deprecation),
* core ``semantic-conventions`` v1.45.0, and
* ``opentelemetry-proto`` v1.11.1 for the JSON encoding.

An export is a lossy, possibly redacted, derived view. It is **not evidence**
of the hash chain: event digests cannot be recomputed from it. Verify the
source JSONL stream to check integrity.
"""

from __future__ import annotations

import fnmatch
import hashlib
import json
import re
from collections import Counter
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from datetime import datetime, timedelta
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlsplit, urlunsplit

from ai_audit_log.chain import ChainReport, ChainVerifier
from ai_audit_log.constants import PACKAGE_VERSION, SECRET_KEYS
from ai_audit_log.exceptions import IntegrityError, PrivacyError
from ai_audit_log.models import AuditEvent
from ai_audit_log.privacy import PrivacyMode, PrivacyProfile, redact_value, redaction_manifest

MAPPING_VERSION = "otlp-genai.v1"
GENAI_SEMCONV_PIN = "semantic-conventions-genai@v0.1.0"
SEMCONV_PIN = "semantic-conventions@v1.45.0"
OTLP_PROTO_PIN = "opentelemetry-proto@v1.11.1"
MANIFEST_SCHEMA_VERSION = "otlp-export-manifest.v1"
SCOPE_NAME = "ai_audit_log.otlp"
EVENT_NAME = "aiauditlog.event"
MAX_RECORDS_PER_LINE = 512
EVIDENCE_NOTICE = "derived-view; not evidence of the hash chain; verify the source stream"

Signal = Literal["logs", "traces"]

# OTLP SeverityNumber values (opentelemetry-proto v1.11.1, logs.proto).
_SEVERITY: dict[str, tuple[int, str]] = {
    "success": (9, "INFO"),
    "skipped": (9, "INFO"),
    "pending": (10, "INFO2"),
    "partial": (10, "INFO2"),
    "cancelled": (10, "INFO2"),
    "denied": (13, "WARN"),
    "indeterminate": (13, "WARN"),
    "failure": (17, "ERROR"),
}
# OTLP SpanKind and Status codes (trace.proto).
_SPAN_KIND_INTERNAL = 1
_SPAN_KIND_CLIENT = 3
_STATUS_UNSET = 0
_STATUS_ERROR = 2

_TOOL_EXECUTION_TYPES = {"tool.call.started", "tool.call.completed", "tool.call.failed"}
_AGENT_OPERATIONS = {
    "agent.created": "create_agent",
    "agent.started": "invoke_agent",
    "agent.completed": "invoke_agent",
    "agent.failed": "invoke_agent",
}
_RETRIEVAL_TYPES = {"retrieval.started", "retrieval.completed"}

_Kind = Literal["str", "int", "bool", "decimal", "float", "str_list", "one_str_list"]

# (data field, attribute key, kind) per payload family. Only these fields can
# ever leave the audit stream; everything else is counted, never copied.
_MODEL_FIELDS: tuple[tuple[str, str, _Kind], ...] = (
    ("provider", "gen_ai.provider.name", "str"),
    ("model_name", "gen_ai.request.model", "str"),
    ("model_version", "aiauditlog.model.version", "str"),
    ("input_tokens", "gen_ai.usage.input_tokens", "int"),
    ("output_tokens", "gen_ai.usage.output_tokens", "int"),
    ("cached_tokens", "aiauditlog.model.cached_tokens", "int"),
    ("latency_ms", "aiauditlog.model.latency_ms", "int"),
    ("estimated_cost", "aiauditlog.model.estimated_cost", "decimal"),
    ("actual_cost", "aiauditlog.model.actual_cost", "decimal"),
    ("hosting_mode", "aiauditlog.model.hosting_mode", "str"),
    ("is_external", "aiauditlog.model.is_external", "bool"),
    ("endpoint_classification", "aiauditlog.model.endpoint_classification", "str"),
    ("prompt_hash", "aiauditlog.model.prompt_hash", "str"),
    ("response_hash", "aiauditlog.model.response_hash", "str"),
    ("retry_number", "aiauditlog.model.retry_number", "int"),
    ("routing_reason", "aiauditlog.model.routing_reason", "str"),
    ("validation_result", "aiauditlog.model.validation_result", "str"),
    ("request_purpose", "aiauditlog.model.request_purpose", "str"),
    ("prompt_template_id", "aiauditlog.model.prompt_template_id", "str"),
    ("structured_output_schema_id", "aiauditlog.model.structured_output_schema_id", "str"),
    ("temperature", "gen_ai.request.temperature", "float"),
    ("temperature", "aiauditlog.model.temperature", "decimal"),
    ("finish_reason", "gen_ai.response.finish_reasons", "one_str_list"),
)
_TOOL_FIELDS: tuple[tuple[str, str, _Kind], ...] = (
    ("tool_name", "gen_ai.tool.name", "str"),
    ("tool_namespace", "aiauditlog.tool.namespace", "str"),
    ("tool_version", "aiauditlog.tool.version", "str"),
    ("capability", "aiauditlog.tool.capability", "str"),
    ("risk_classification", "aiauditlog.tool.risk_classification", "str"),
    ("side_effect", "aiauditlog.tool.side_effect", "str"),
    ("policy_decision", "aiauditlog.tool.policy_decision", "str"),
    ("human_approval", "aiauditlog.tool.human_approval", "str"),
    ("status", "aiauditlog.tool.status", "str"),
    ("retry_number", "aiauditlog.tool.retry_number", "int"),
    ("target_resource", "aiauditlog.tool.target_resource", "str"),
    ("arguments_hash", "aiauditlog.tool.arguments_hash", "str"),
    ("result_hash", "aiauditlog.tool.result_hash", "str"),
    ("duration_ms", "aiauditlog.tool.duration_ms", "int"),
)
_AGENT_FIELDS: tuple[tuple[str, str, _Kind], ...] = (
    ("agent_id", "gen_ai.agent.id", "str"),
    ("framework", "aiauditlog.agent.framework", "str"),
    ("role", "aiauditlog.agent.role", "str"),
    ("agent_type", "aiauditlog.agent.type", "str"),
    ("supervisor_id", "aiauditlog.agent.supervisor_id", "str"),
    ("parent_agent_id", "aiauditlog.agent.parent_agent_id", "str"),
    ("step_number", "aiauditlog.agent.step_number", "int"),
    ("plan_id", "aiauditlog.agent.plan_id", "str"),
    ("tool_count", "aiauditlog.agent.tool_count", "int"),
    ("model_call_count", "aiauditlog.agent.model_call_count", "int"),
    ("completion_reason", "aiauditlog.agent.completion_reason", "str"),
    ("failure_reason", "aiauditlog.agent.failure_reason", "str"),
    ("objective_hash", "aiauditlog.agent.objective_hash", "str"),
    ("accumulated_cost", "aiauditlog.agent.accumulated_cost", "decimal"),
)
_POLICY_FIELDS: tuple[tuple[str, str, _Kind], ...] = (
    ("policy_engine", "aiauditlog.policy.engine", "str"),
    ("bundle_id", "aiauditlog.policy.bundle_id", "str"),
    ("bundle_version", "aiauditlog.policy.bundle_version", "str"),
    ("bundle_digest", "aiauditlog.policy.bundle_digest", "str"),
    ("decision_id", "aiauditlog.policy.decision_id", "str"),
    ("final_decision", "aiauditlog.policy.final_decision", "str"),
    ("controlling_policy", "aiauditlog.policy.controlling_policy", "str"),
    ("conflict_strategy", "aiauditlog.policy.conflict_strategy", "str"),
    ("evidence_digest", "aiauditlog.policy.evidence_digest", "str"),
    ("matched_policies", "aiauditlog.policy.matched_policies", "str_list"),
    ("review_requirements", "aiauditlog.policy.review_requirements", "str_list"),
)
_POLICY_COUNTS = ("obligations", "effective_limits", "missing_context", "warnings")


@dataclass(frozen=True)
class OtlpExportResult:
    """Summary of one OTLP/JSON export."""

    output: Path
    manifest: Path
    signal: Signal
    record_count: int
    line_count: int
    chain_verified: bool


class _Stats:
    """Counters collected while mapping, reported in the manifest."""

    def __init__(self) -> None:
        self.unmapped: Counter[str] = Counter()
        self.dropped: Counter[str] = Counter()


def _any_value(value: Any) -> dict[str, Any]:
    if isinstance(value, bool):
        return {"boolValue": value}
    if isinstance(value, int):
        return {"intValue": str(value)}
    if isinstance(value, float):
        return {"doubleValue": value}
    if isinstance(value, list):
        return {"arrayValue": {"values": [_any_value(item) for item in value]}}
    return {"stringValue": str(value)}


def _unix_nano(value: datetime) -> int:
    delta = value - datetime(1970, 1, 1, tzinfo=value.tzinfo)
    return (delta.days * 86_400 + delta.seconds) * 1_000_000_000 + delta.microseconds * 1_000


def _valid_hex_id(value: Any, length: int) -> str | None:
    if not isinstance(value, str):
        return None
    lowered = value.lower()
    if len(lowered) != length or any(char not in "0123456789abcdef" for char in lowered) or set(lowered) == {"0"}:
        return None
    return lowered


def _decimal_text(value: Any) -> str | None:
    if isinstance(value, bool) or not isinstance(value, str | int | float):
        return None
    try:
        number = Decimal(str(value))
    except InvalidOperation:
        return None
    if not number.is_finite():
        return None
    return format(number.normalize(), "f")


class _Mapper:
    """Map one redacted event document to OTLP attributes."""

    def __init__(self, profile: PrivacyProfile, stats: _Stats, chain_verified: bool) -> None:
        self.profile = profile
        self.stats = stats
        self.chain_verified = chain_verified

    def _patterns_match(self, path: str, patterns: tuple[str, ...]) -> bool:
        key = path.rsplit(".", 1)[-1]
        return any(_glob(path, pattern) or _glob(key, pattern) for pattern in patterns)

    def attributes(self, event: AuditEvent) -> tuple[dict[str, Any], dict[str, Any]]:
        """Return (attributes, redacted document) for one event."""

        original = event.model_dump(mode="json", exclude_none=True)
        redacted: dict[str, Any] = redact_value(original, self.profile)
        attrs: dict[str, Any] = {}
        changes: dict[str, set[str]] = {"redacted": set(), "hashed": set(), "masked": set()}

        def put(path: str, key: str, kind: _Kind) -> None:
            present_before, before = _lookup(original, path)
            present_after, after = _lookup(redacted, path)
            if not present_before:
                return
            if not present_after:
                changes["redacted"].add(key)
                return
            converted = _convert(after, kind)
            if after != before:
                if after == self.profile.replacement or converted is None or kind != "str":
                    changes["redacted"].add(key)
                    return
                if self._patterns_match(path, self.profile.hash_fields):
                    changes["hashed"].add(key)
                else:
                    changes["masked"].add(key)
            if converted is None:
                self.stats.dropped["type_mismatch"] += 1
                return
            attrs[key] = converted

        put("schema_version", "aiauditlog.schema_version", "str")
        put("event_id", "aiauditlog.event_id", "str")
        put("event_type", "aiauditlog.event_type", "str")
        # Producer-attested provenance (schema 1.1). No GenAI semantic
        # convention covers it, so it stays in the aiauditlog namespace. An
        # event without it exports neither key; "unspecified" is a reader-side
        # label and is never written. evidence_source is exempt from redaction;
        # evidence_observer goes through the privacy profile like any field.
        put("evidence_source", "aiauditlog.evidence_source", "str")
        put("evidence_observer", "aiauditlog.evidence_observer", "str")
        for field, key in (
            ("actor_id", "aiauditlog.actor.id"),
            ("actor_type", "aiauditlog.actor.type"),
            ("delegated_by", "aiauditlog.actor.delegated_by"),
            ("session_id", "aiauditlog.actor.session_id"),
        ):
            put(f"actor.{field}", key, "str")
        put("actor.roles", "aiauditlog.actor.roles", "str_list")
        for field, key in (
            ("subject_type", "aiauditlog.subject.type"),
            ("subject_id", "aiauditlog.subject.id"),
            ("classification", "aiauditlog.subject.classification"),
        ):
            put(f"subject.{field}", key, "str")
        for field in ("request_id", "workflow_id", "run_id", "parent_event_id"):
            put(f"correlation.{field}", f"aiauditlog.correlation.{field}", "str")
        put("outcome.status", "aiauditlog.outcome.status", "str")
        put("outcome.code", "aiauditlog.outcome.code", "str")
        put("outcome.reason", "aiauditlog.outcome.reason", "str")
        put("outcome.retryable", "aiauditlog.outcome.retryable", "bool")
        put("outcome.provider_code", "aiauditlog.outcome.provider_code", "str")
        put("outcome.http_status", "http.response.status_code", "int")
        if event.outcome.status == "failure":
            present, error_type = _lookup(redacted, "outcome.error_type")
            attrs["error.type"] = (
                error_type
                if present and isinstance(error_type, str) and error_type != self.profile.replacement
                else "_OTHER"
            )
        put("classification.highest", "aiauditlog.classification.highest", "str")
        put("integrity.stream_id", "aiauditlog.integrity.stream_id", "str")
        put("integrity.sequence", "aiauditlog.integrity.sequence", "int")
        put("integrity.event_digest", "aiauditlog.integrity.event_digest", "str")
        put("integrity.previous_event_digest", "aiauditlog.integrity.previous_event_digest", "str")
        put("integrity.chain_algorithm", "aiauditlog.integrity.chain_algorithm", "str")
        attrs["aiauditlog.integrity.signature_count"] = len(event.integrity.signatures)
        attrs["aiauditlog.chain.verified"] = self.chain_verified

        for section in ("extensions", "policy", "ontology", "benchmark"):
            for key in sorted(_mapping(redacted.get(section))):
                self.stats.unmapped[f"{section}.{key}"] += 1
        for key in sorted(_mapping(_mapping(redacted.get("outcome")).get("details"))):
            self.stats.unmapped[f"outcome.details.{key}"] += 1

        if self._payload_withheld(event):
            attrs["aiauditlog.payload_withheld"] = True
            self.stats.dropped["classified_payloads"] += 1
        else:
            self._payload(event, redacted, put, attrs)

        # Last step, so every string attribute (including error.type and the
        # payload fields) passes through the value scrubber.
        scrubbed = _scrub_attributes(attrs)
        if scrubbed:
            changes["scrubbed"] = scrubbed
        for kind, keys in changes.items():
            if keys:
                attrs[f"aiauditlog.{kind}_keys"] = sorted(keys)
        if changes["redacted"]:
            attrs["aiauditlog.redacted"] = True
        for key in list(attrs):
            if key.rsplit(".", 1)[-1].lower() in SECRET_KEYS:
                del attrs[key]
                self.stats.dropped["secret_key_attributes"] += 1
        return attrs, redacted

    def _payload_withheld(self, event: AuditEvent) -> bool:
        if not self.profile.redact_classified_payloads:
            return False
        levels = {
            event.classification.highest,
            event.classification.payload,
            event.classification.event,
            event.subject.classification if event.subject else None,
        }
        return any(level in self.profile.classification_redact for level in levels if level)

    def _payload(
        self,
        event: AuditEvent,
        redacted: dict[str, Any],
        put: Callable[[str, str, _Kind], None],
        attrs: dict[str, Any],
    ) -> None:
        event_type = event.event_type
        data = _mapping(redacted.get("data"))
        mapped: set[str] = set()
        fields: tuple[tuple[str, str, _Kind], ...] = ()
        if event_type.startswith("model."):
            fields = _MODEL_FIELDS
        elif event_type.startswith("tool."):
            fields = _TOOL_FIELDS
            if event_type in _TOOL_EXECUTION_TYPES:
                attrs["gen_ai.operation.name"] = "execute_tool"
        elif event_type.startswith("agent."):
            fields = _AGENT_FIELDS
            if event_type in _AGENT_OPERATIONS:
                attrs["gen_ai.operation.name"] = _AGENT_OPERATIONS[event_type]
        elif event_type.startswith("policy."):
            fields = _POLICY_FIELDS
            for name in _POLICY_COUNTS:
                value = data.get(name)
                mapped.add(name)
                if isinstance(value, list | dict):
                    attrs[f"aiauditlog.policy.{name}_count"] = len(value)
        elif event_type in _RETRIEVAL_TYPES:
            attrs["gen_ai.operation.name"] = "retrieval"
        for field, key, kind in fields:
            mapped.add(field)
            put(f"data.{field}", key, kind)
        for key in sorted(data):
            if key not in mapped:
                self.stats.unmapped[f"data.{key}"] += 1


def _glob(value: str, pattern: str) -> bool:
    return fnmatch.fnmatch(value.lower(), pattern.lower())


# Secret shapes recognised inside any exported string. Privacy profiles match
# key names, not values, so values under innocent keys are scrubbed here.
_URL_RE = re.compile(r"[A-Za-z][A-Za-z0-9+.\-]*://[^\s<>\"'`]+")
_TOKEN_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)", re.DOTALL),
    re.compile(r"\b(?:sk|pk|rk)-[A-Za-z0-9_\-]{16,}"),
    re.compile(r"\bxox[abprs]-[A-Za-z0-9\-]{10,}"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"\bglpat-[A-Za-z0-9_\-]{20,}"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_\-]{35}"),
    re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}"),
)
# "Bearer <token>", or "Basic <base64>" containing a digit or padding, so that
# ordinary words after "basic" or "token" are left alone.
_AUTH_SCHEME_RE = re.compile(
    r"(?i)\b(bearer)(\s+)[A-Za-z0-9._~+/=\-]{8,}|\b(basic)(\s+)(?=[A-Za-z0-9+/]*[0-9=])[A-Za-z0-9+/]{8,}={0,2}"
)
# Path segments after these markers are webhook credentials (Slack
# /services/T../B../<token>, Discord /api/webhooks/<id>/<token>, and similar).
_WEBHOOK_MARKERS = frozenset({"services", "webhooks", "webhook", "hooks"})
_KEY_VALUE_RE = re.compile(
    r"(?i)\b(password|passwd|pwd|secret|api[_\-]?key|apikey|token|access[_\-]?token|refresh[_\-]?token|"
    r"private[_\-]?key|authorization|cookie|credential|client[_\-]?secret|signature|sig)s?"
    r"(\s*[:=]\s*)(\"[^\"]*\"|'[^']*'|[^\s,;&]+)"
)
_REDACTED = "[REDACTED]"
_TRAILING_PUNCTUATION = ".,;:!?)]}'\""


def _token_like(segment: str) -> bool:
    """Return whether a URL path segment looks like a credential."""

    if any(pattern.search(segment) for pattern in _TOKEN_PATTERNS):
        return True
    compact = segment.replace("-", "").replace("_", "")
    if not compact.isalnum():
        return False
    if len(segment) >= 24:
        return True
    has_digit = any(char.isdigit() for char in segment)
    has_alpha = any(char.isalpha() for char in segment)
    return len(segment) >= 16 and has_digit and has_alpha


def _sanitize_url(value: str) -> str:
    try:
        parts = urlsplit(value)
        host = parts.hostname or ""
        port = parts.port
    except ValueError:
        return "[UNPARSEABLE-URL]"
    if not parts.scheme or not parts.netloc:
        return value
    netloc = f"[{host}]" if ":" in host else host
    if port is not None:
        netloc = f"{netloc}:{port}"
    segments: list[str] = []
    after_webhook_marker = False
    for raw_segment in parts.path.split("/"):
        segment = raw_segment.split(";", 1)[0]
        if segment and (after_webhook_marker or _token_like(segment)):
            segments.append(_REDACTED)
        else:
            segments.append(segment)
        if segment.lower() in _WEBHOOK_MARKERS:
            after_webhook_marker = True
    return urlunsplit((parts.scheme, netloc, "/".join(segments), "", ""))


def _strip_url_secrets(value: str) -> str:
    """Sanitize every URL inside a string, including URLs inside longer text.

    For each URL: drop userinfo, ``;params``, query and fragment, and replace
    credential-like path segments (``/sk-.../``, webhook tokens) with
    ``[REDACTED]``. Scheme, host, port and ordinary path segments are kept.
    """

    if "://" not in value:
        return value

    def replace(match: re.Match[str]) -> str:
        url = match.group(0)
        tail = ""
        while url and url[-1] in _TRAILING_PUNCTUATION:
            tail = url[-1] + tail
            url = url[:-1]
        return _sanitize_url(url) + tail

    return _URL_RE.sub(replace, value)


def _scrub_secrets(value: str) -> str:
    """Remove secret-shaped substrings from one exported string value."""

    scrubbed = _strip_url_secrets(value)
    for pattern in _TOKEN_PATTERNS:
        scrubbed = pattern.sub(_REDACTED, scrubbed)
    scrubbed = _AUTH_SCHEME_RE.sub(
        lambda match: f"{match.group(1) or match.group(3)}{match.group(2) or match.group(4)}{_REDACTED}", scrubbed
    )
    return _KEY_VALUE_RE.sub(lambda match: f"{match.group(1)}{match.group(2)}{_REDACTED}", scrubbed)


def _scrub_attributes(attrs: dict[str, Any]) -> set[str]:
    """Scrub every string (and string list) attribute in place; return changed keys."""

    changed: set[str] = set()
    for key, value in attrs.items():
        if isinstance(value, str):
            cleaned: Any = _scrub_secrets(value)
        elif isinstance(value, list) and all(isinstance(item, str) for item in value):
            cleaned = [_scrub_secrets(item) for item in value]
        else:
            continue
        if cleaned != value:
            attrs[key] = cleaned
            changed.add(key)
    return changed


def _mapping(value: Any) -> dict[str, Any]:
    """Return ``value`` if it is a dict, else an empty one.

    A profile can redact a whole section (``"*"`` turns ``data`` or
    ``outcome`` into the replacement string), so never assume a dict.
    """

    return value if isinstance(value, dict) else {}


def _lookup(document: dict[str, Any], path: str) -> tuple[bool, Any]:
    current: Any = document
    for part in path.split("."):
        if not isinstance(current, dict) or part not in current:
            return False, None
        current = current[part]
    return True, current


def _convert(value: Any, kind: _Kind) -> Any:
    if kind == "str":
        return value if isinstance(value, str) else None
    if kind == "int":
        return value if isinstance(value, int) and not isinstance(value, bool) else None
    if kind == "bool":
        return value if isinstance(value, bool) else None
    if kind == "decimal":
        return _decimal_text(value)
    if kind == "float":
        text = _decimal_text(value)
        return None if text is None else float(text)
    if kind == "one_str_list":
        return [value] if isinstance(value, str) else None
    if isinstance(value, list) and all(isinstance(item, str) for item in value):
        return list(value)
    return None


def _key_values(attrs: dict[str, Any]) -> list[dict[str, Any]]:
    return [{"key": key, "value": _any_value(attrs[key])} for key in sorted(attrs)]


def _resource(event: AuditEvent) -> dict[str, Any]:
    source = event.source
    attrs: dict[str, Any] = {"service.name": source.service}
    if source.version is not None:
        attrs["service.version"] = source.version
    if source.instance_id is not None:
        attrs["service.instance.id"] = source.instance_id
    if source.environment is not None:
        attrs["deployment.environment.name"] = source.environment
    if source.component is not None:
        attrs["aiauditlog.source.component"] = source.component
    return attrs


def _scope(chain_verified: bool) -> dict[str, Any]:
    return {
        "name": SCOPE_NAME,
        "version": PACKAGE_VERSION,
        "attributes": _key_values(
            {
                "aiauditlog.chain.verified": chain_verified,
                "aiauditlog.otlp.evidence": EVIDENCE_NOTICE,
                "aiauditlog.otlp.genai_semconv": GENAI_SEMCONV_PIN,
                "aiauditlog.otlp.mapping_version": MAPPING_VERSION,
                "aiauditlog.otlp.otlp_proto": OTLP_PROTO_PIN,
                "aiauditlog.otlp.semconv": SEMCONV_PIN,
            }
        ),
    }


def _redacted_resource(event: AuditEvent, profile: PrivacyProfile) -> dict[str, Any]:
    attrs = _resource(event)
    source = redact_value(event.source.model_dump(mode="json", exclude_none=True), profile, "source")
    for field, key in (
        ("version", "service.version"),
        ("instance_id", "service.instance.id"),
        ("environment", "deployment.environment.name"),
        ("component", "aiauditlog.source.component"),
    ):
        if key in attrs and source.get(field) != attrs[key]:
            if field in source and source[field] != profile.replacement:
                attrs[key] = source[field]
            else:
                del attrs[key]
    _scrub_attributes(attrs)
    return attrs


def _log_record(event: AuditEvent, attrs: dict[str, Any], stats: _Stats) -> dict[str, Any]:
    severity_number, severity_text = _SEVERITY.get(event.outcome.status, (9, "INFO"))
    record: dict[str, Any] = {
        "timeUnixNano": str(_unix_nano(event.event_time)),
        "observedTimeUnixNano": str(_unix_nano(event.recorded_time)),
        "severityNumber": severity_number,
        "severityText": severity_text,
        "eventName": EVENT_NAME,
        "attributes": _key_values(attrs),
    }
    trace_id = _valid_hex_id(event.correlation.trace_id, 32)
    span_id = _valid_hex_id(event.correlation.span_id, 16)
    if event.correlation.trace_id is not None and trace_id is None:
        stats.dropped["invalid_trace_id"] += 1
    if event.correlation.span_id is not None and span_id is None:
        stats.dropped["invalid_span_id"] += 1
    if trace_id is not None:
        record["traceId"] = trace_id
        if span_id is not None:
            record["spanId"] = span_id
    return record


def _span(event: AuditEvent, attrs: dict[str, Any], stats: _Stats) -> dict[str, Any] | None:
    # Names and durations come from the already-redacted attributes, never from
    # the raw event, so a redacted model or tool name cannot leak into a span name.
    if event.event_type in {"model.invocation.completed", "model.invocation.failed"}:
        duration, kind = attrs.get("aiauditlog.model.latency_ms"), _SPAN_KIND_CLIENT
        model_name = attrs.get("gen_ai.request.model")
        name = f"{event.event_type} {model_name}" if isinstance(model_name, str) else event.event_type
    elif event.event_type in {"tool.call.completed", "tool.call.failed"}:
        duration, kind = attrs.get("aiauditlog.tool.duration_ms"), _SPAN_KIND_INTERNAL
        tool_name = attrs.get("gen_ai.tool.name")
        name = f"execute_tool {tool_name}" if isinstance(tool_name, str) else "execute_tool"
    else:
        return None
    if isinstance(duration, bool) or not isinstance(duration, int) or duration < 0:
        stats.dropped["span_without_duration"] += 1
        return None
    trace_id = _valid_hex_id(event.correlation.trace_id, 32)
    if trace_id is None:
        stats.dropped["span_without_trace_id"] += 1
        return None
    end = event.event_time
    start = end - timedelta(milliseconds=duration)
    span: dict[str, Any] = {
        "traceId": trace_id,
        # Derived deterministically from the event ID; not an ID the runtime used.
        "spanId": event.event_id.replace("-", "")[-16:].lower(),
        "name": name,
        "kind": kind,
        "startTimeUnixNano": str(_unix_nano(start)),
        "endTimeUnixNano": str(_unix_nano(end)),
        "attributes": _key_values({**attrs, "aiauditlog.span.timing": "derived"}),
        "status": {"code": _STATUS_ERROR if event.outcome.status == "failure" else _STATUS_UNSET},
    }
    parent = _valid_hex_id(event.correlation.span_id, 16)
    if parent is not None:
        span["parentSpanId"] = parent
    return span


def _chunks(items: list[AuditEvent], size: int) -> Iterator[list[AuditEvent]]:
    for start in range(0, len(items), size):
        yield items[start : start + size]


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(65_536), b""):
            digest.update(block)
    return f"sha256:{digest.hexdigest()}"


# A scheme followed by ":/" or ":\". This also catches the forms pathlib
# produces from a URL: "https:/x/y" on POSIX and "https:\x\y" on Windows.
_URL_LIKE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.\-]*:[\\/]")
# A Windows drive letter ("C:\..." or "C:/...") is a local path, not a scheme.
_WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:[\\/]")
# Two leading separators in any mix: a UNC share ("//server/share",
# "\\server\share") or a Windows device path ("\\?\...", "\\.\..."). The
# exporter promises local output, so network shares are refused, and device
# paths are refused with them because "\\?\UNC\..." is a share too.
_UNC_RE = re.compile(r"^[\\/]{2}")


def _reject_url(path: Path | str, label: str) -> None:
    text = str(path)
    if "://" in text or (_URL_LIKE_RE.match(text) and not _WINDOWS_DRIVE_RE.match(text)):
        raise ValueError(f"{label} must be a local file path, not a URL")
    if _UNC_RE.match(text):
        raise ValueError(f"{label} must be a local file path, not a network (UNC) or device path")


def local_path(value: str, label: str) -> Path:
    """Return ``value`` as a Path after rejecting URLs.

    Check the raw string *before* building a Path: on POSIX,
    ``Path("https://x/y")`` collapses the double slash and would hide the URL.
    """

    _reject_url(value, label)
    return Path(value)


def export_otlp(
    events: list[AuditEvent],
    *,
    output: str | Path,
    source_path: str | Path,
    signal: Signal = "logs",
    privacy_profile: PrivacyProfile | None = None,
    allow_unverified: bool = False,
    exported_at: str | None = None,
) -> OtlpExportResult:
    """Write events from one verified stream as an OTLP/JSON Lines file.

    The chain is verified first. A failing chain is refused unless
    ``allow_unverified`` is set, in which case the output itself is marked
    ``aiauditlog.chain.verified = false`` on its scope and every record, and
    the manifest lists the issues. A ``<output>.manifest.json`` sidecar
    records what was exported; it is the exporter's own unsigned record
    (attested, not verified).
    """

    if signal not in ("logs", "traces"):
        raise ValueError("signal must be 'logs' or 'traces'")
    _reject_url(output, "output")
    _reject_url(source_path, "source_path")
    profile = privacy_profile or PrivacyProfile.minimal()
    if profile.mode is PrivacyMode.FULL_CONTENT or profile.allow_full_content:
        raise PrivacyError("the OTLP exporter refuses full-content privacy profiles")

    report: ChainReport = ChainVerifier().verify(events)
    if not report.ok and not allow_unverified:
        codes = ", ".join(sorted({issue.code for issue in report.issues}))
        raise IntegrityError(f"refusing to export an unverified chain ({codes}); pass allow_unverified to override")

    out_path = Path(output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    stats = _Stats()
    mapper = _Mapper(profile, stats, report.ok)
    scope = _scope(report.ok)
    record_count = 0
    line_count = 0
    with out_path.open("w", encoding="utf-8", newline="\n") as handle:
        for chunk in _chunks(events, MAX_RECORDS_PER_LINE):
            groups: dict[str, tuple[dict[str, Any], list[dict[str, Any]]]] = {}
            for event in chunk:
                attrs, _ = mapper.attributes(event)
                item = _log_record(event, attrs, stats) if signal == "logs" else _span(event, attrs, stats)
                if item is None:
                    continue
                resource_attrs = _redacted_resource(event, profile)
                group_key = json.dumps(resource_attrs, sort_keys=True)
                groups.setdefault(group_key, (resource_attrs, []))[1].append(item)
                record_count += 1
            if not groups:
                continue
            records_key, scope_key, top_key = (
                ("logRecords", "scopeLogs", "resourceLogs")
                if signal == "logs"
                else ("spans", "scopeSpans", "resourceSpans")
            )
            document = {
                top_key: [
                    {
                        "resource": {"attributes": _key_values(resource)},
                        scope_key: [{"scope": scope, records_key: items}],
                    }
                    for resource, items in groups.values()
                ]
            }
            handle.write(json.dumps(document, sort_keys=True, separators=(",", ":"), ensure_ascii=False))
            handle.write("\n")
            line_count += 1

    sequences = [event.integrity.sequence for event in events if event.integrity.sequence is not None]
    source = Path(source_path)
    manifest: dict[str, Any] = {
        "schema_version": MANIFEST_SCHEMA_VERSION,
        "evidence": EVIDENCE_NOTICE,
        "mapping_version": MAPPING_VERSION,
        "pins": {"genai_semconv": GENAI_SEMCONV_PIN, "semconv": SEMCONV_PIN, "otlp_proto": OTLP_PROTO_PIN},
        "signal": signal,
        "source": {
            "file": source.name,
            "sha256": _sha256_file(source),
            "stream_id": report.stream_id,
            "event_count": report.event_count,
            "first_sequence": min(sequences) if sequences else None,
            "last_sequence": max(sequences) if sequences else None,
            "terminal_digest": report.terminal_digest,
        },
        "chain": {
            "verified": report.ok,
            "verified_by": "exporter at export time (attested)",
            "issues": sorted({issue.code for issue in report.issues}),
        },
        "output": {
            "file": out_path.name,
            "sha256": _sha256_file(out_path),
            "lines": line_count,
            "records": record_count,
        },
        "redaction": redaction_manifest(profile),
        "unmapped": dict(sorted(stats.unmapped.items())),
        "dropped": dict(sorted(stats.dropped.items())),
    }
    if exported_at is not None:
        manifest["exported_at"] = exported_at
    manifest_path = out_path.with_name(out_path.name + ".manifest.json")
    manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    return OtlpExportResult(
        output=out_path,
        manifest=manifest_path,
        signal=signal,
        record_count=record_count,
        line_count=line_count,
        chain_verified=report.ok,
    )
