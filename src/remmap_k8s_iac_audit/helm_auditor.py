"""Offline Helm templates/*.yaml security auditor with values.yaml cross-checking."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from .k8s_auditor import HELM_PLACEHOLDER, audit_k8s_documents
from .rules import Finding
from .yaml_parser import ParseError, parse_yaml_documents

_GO_COMMENT_RE = re.compile(r"\{\{-?\s*/\*.*?\*/\s*-?\}\}", re.DOTALL)
_GO_BLOCK_LINE_RE = re.compile(
    r"^\s*\{\{-?\s*(?:if|else|else\s+if|end|range|with|define|template|block|include\s+[^}]*\|\s*n?indent)\b.*\}\}\s*$"
)
_GO_EXPR_RE = re.compile(r"\{\{-?\s*(.*?)\s*-?\}\}")
_VALUES_REF_RE = re.compile(r"^\.Values\.([A-Za-z0-9_.-]+)$")
_TOYAML_VALUES_RE = re.compile(r"toYaml\s+\.Values\.([A-Za-z0-9_.-]+)")


def is_helm_template_text(text: str, path: str = "") -> bool:
    """Return True if path/text looks like a Helm Go-templated Kubernetes manifest."""
    p_lower = path.replace("\\", "/").lower()
    has_go_tpl = "{{" in text and "}}" in text
    if not has_go_tpl:
        return False
    if "/templates/" in p_lower or p_lower.startswith("templates/"):
        return True
    if any(k in text for k in (".Values.", ".Release.", ".Chart.", "include ", "nindent ")):
        if "apiVersion:" in text or "kind:" in text:
            return True
    return False


def _lookup_value(values: dict[str, Any] | None, dotted: str) -> tuple[bool, Any]:
    if not isinstance(values, dict):
        return False, None
    cur: Any = values
    for part in dotted.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return False, None
    return True, cur


def _format_yaml_scalar(val: Any) -> str:
    if isinstance(val, bool):
        return "true" if val else "false"
    if isinstance(val, (int, float)):
        return str(val)
    if val is None:
        return "null"
    if isinstance(val, str):
        return json.dumps(val)
    if isinstance(val, (list, dict)):
        return json.dumps(val)
    return json.dumps(str(val))


def load_companion_values(template_path: str) -> dict[str, Any] | None:
    """Load ../values.yaml next to a Helm chart's templates/ directory if it exists."""
    p = Path(template_path)
    candidates = [
        p.parent.parent / "values.yaml",
        p.parent.parent / "values.yml",
        p.parent / "values.yaml",
    ]
    for cand in candidates:
        if cand.is_file():
            try:
                docs = parse_yaml_documents(cand.read_text(encoding="utf-8"))
                if docs and isinstance(docs[0], dict):
                    return docs[0]
            except (OSError, UnicodeDecodeError, ParseError):
                return None
    return None


def _normalize_helm_template(
    text: str,
    values: dict[str, Any] | None,
) -> tuple[str, list[tuple[int, str, Any]]]:
    """Normalize Go template expressions into parseable YAML while preserving 1-to-1 line numbers."""
    def _comment_sub(m: re.Match[str]) -> str:
        return "\n" * m.group(0).count("\n")

    cleaned = _GO_COMMENT_RE.sub(_comment_sub, text)
    out_lines: list[str] = []
    resolved_refs: list[tuple[int, str, Any]] = []

    for lineno, raw_line in enumerate(cleaned.splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped:
            out_lines.append("")
            continue

        if _GO_BLOCK_LINE_RE.match(raw_line):
            m_ty = _TOYAML_VALUES_RE.search(raw_line)
            if m_ty:
                vkey = m_ty.group(1)
                found, val = _lookup_value(values, vkey)
                if found:
                    resolved_refs.append((lineno, vkey, val))
            out_lines.append("")
            continue

        if stripped.startswith("{{") and stripped.endswith("}}") and ":" not in _GO_EXPR_RE.sub("", stripped):
            m_ty = _TOYAML_VALUES_RE.search(raw_line)
            if m_ty:
                vkey = m_ty.group(1)
                found, val = _lookup_value(values, vkey)
                if found:
                    resolved_refs.append((lineno, vkey, val))
            out_lines.append("")
            continue

        def _expr_sub(m: re.Match[str]) -> str:
            inner = m.group(1).strip()
            primary = inner.split("|", 1)[0].strip()
            vm = _VALUES_REF_RE.match(primary)
            if vm:
                vkey = vm.group(1)
                found, val = _lookup_value(values, vkey)
                if found:
                    resolved_refs.append((lineno, vkey, val))
                    if isinstance(val, str):
                        return val
                    return _format_yaml_scalar(val)
            dm = re.search(r"""\bdefault\s+(["']?)([^"'\s|]+)\1""", inner)
            if dm:
                return dm.group(2)
            return HELM_PLACEHOLDER

        norm_line = _GO_EXPR_RE.sub(_expr_sub, raw_line)
        out_lines.append(norm_line)

    return "\n".join(out_lines) + "\n", resolved_refs


def _check_resolved_values_security(
    resolved_refs: list[tuple[int, str, Any]],
    path: str,
    findings: list[Finding],
) -> None:
    """Emit HLM001 when a Helm template expands a values.yaml securityContext/podSecurityContext dict with insecure defaults."""
    seen: set[tuple[int, str]] = set()
    for lineno, vkey, val in resolved_refs:
        if not isinstance(val, dict):
            continue
        if val.get("privileged") is True and (lineno, "privileged") not in seen:
            seen.add((lineno, "privileged"))
            findings.append(
                Finding(
                    rule_id="HLM001",
                    severity="warning",
                    message=f"Helm template injects .Values.{vkey} whose values.yaml default sets privileged: true.",
                    path=path,
                    line=lineno,
                    resource=f"helm-template:.Values.{vkey}",
                )
            )
        if val.get("allowPrivilegeEscalation") is True and (lineno, "ape") not in seen:
            seen.add((lineno, "ape"))
            findings.append(
                Finding(
                    rule_id="HLM001",
                    severity="warning",
                    message=f"Helm template injects .Values.{vkey} whose values.yaml default sets allowPrivilegeEscalation: true.",
                    path=path,
                    line=lineno,
                    resource=f"helm-template:.Values.{vkey}",
                )
            )
        if val.get("runAsNonRoot") is False or val.get("runAsUser") == 0:
            if (lineno, "root") not in seen:
                seen.add((lineno, "root"))
                findings.append(
                    Finding(
                        rule_id="HLM001",
                        severity="warning",
                        message=f"Helm template injects .Values.{vkey} whose values.yaml default allows running as root.",
                        path=path,
                        line=lineno,
                        resource=f"helm-template:.Values.{vkey}",
                    )
                )
        if val.get("readOnlyRootFilesystem") is False and (lineno, "rorfs") not in seen:
            seen.add((lineno, "rorfs"))
            findings.append(
                Finding(
                    rule_id="HLM001",
                    severity="warning",
                    message=f"Helm template injects .Values.{vkey} whose values.yaml default sets readOnlyRootFilesystem: false.",
                    path=path,
                    line=lineno,
                    resource=f"helm-template:.Values.{vkey}",
                )
            )


def audit_helm_template(
    text: str,
    path: str,
    values: dict[str, Any] | None = None,
) -> list[Finding]:
    """Audit a Helm templates/*.yaml file offline, optionally cross-checking against values.yaml."""
    if values is None and path and path != "<stdin>":
        values = load_companion_values(path)

    normalized, resolved_refs = _normalize_helm_template(text, values)
    findings: list[Finding] = []
    _check_resolved_values_security(resolved_refs, path, findings)

    try:
        docs = parse_yaml_documents(normalized)
    except ParseError:
        docs = []
        for chunk in re.split(r"(?m)^---\s*$", normalized):
            if not chunk.strip():
                continue
            try:
                docs.extend(parse_yaml_documents(chunk))
            except ParseError:
                continue

    k8s_docs = [d for d in docs if isinstance(d, dict) and d.get("apiVersion") and d.get("kind")]
    if k8s_docs:
        findings.extend(audit_k8s_documents(k8s_docs, path))
    return findings
