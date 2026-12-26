"""Deterministic safe auto-fix engine for --fix diffs, --fix-apply, and SARIF 2.1.0 fixes."""

from __future__ import annotations

import difflib
import re
from dataclasses import replace
from pathlib import Path

from .rules import Finding, FixSuggestion


def _leading_ws(line: str) -> str:
    return line[: len(line) - len(line.lstrip(" "))]


def _suggest_fix_for_finding(f: Finding, lines: list[str]) -> FixSuggestion | None:
    """Compute a deterministic, safe single-line or small-block replacement for fixable findings."""
    if f.line is None or f.line < 1 or f.line > len(lines):
        return None
    idx = f.line - 1
    orig = lines[idx]
    indent = _leading_ws(orig)
    stripped = orig.strip()
    rid = f.rule_id

    # K8S001: privileged: true -> privileged: false
    if rid == "K8S001" and re.search(r"\bprivileged\s*:\s*true\b", orig, re.IGNORECASE):
        rep = re.sub(r"(\bprivileged\s*:\s*)true\b", r"\1false", orig, flags=re.IGNORECASE)
        return FixSuggestion("Set privileged: false", f.line, f.line, rep)

    # K8S002: allowPrivilegeEscalation: true -> false, or insert under securityContext:
    if rid == "K8S002":
        if re.search(r"\ballowPrivilegeEscalation\s*:\s*true\b", orig, re.IGNORECASE):
            rep = re.sub(r"(\ballowPrivilegeEscalation\s*:\s*)true\b", r"\1false", orig, flags=re.IGNORECASE)
            return FixSuggestion("Set allowPrivilegeEscalation: false", f.line, f.line, rep)
        if re.match(r"^securityContext\s*:\s*$", stripped):
            child_indent = indent + "  "
            return FixSuggestion(
                "Add allowPrivilegeEscalation: false to securityContext",
                f.line,
                f.line,
                f"{orig}\n{child_indent}allowPrivilegeEscalation: false",
            )

    # K8S003: runAsNonRoot: false -> true
    if rid == "K8S003":
        if re.search(r"\brunAsNonRoot\s*:\s*false\b", orig, re.IGNORECASE):
            rep = re.sub(r"(\brunAsNonRoot\s*:\s*)false\b", r"\1true", orig, flags=re.IGNORECASE)
            return FixSuggestion("Set runAsNonRoot: true", f.line, f.line, rep)
        if re.match(r"^securityContext\s*:\s*$", stripped):
            child_indent = indent + "  "
            return FixSuggestion(
                "Add runAsNonRoot: true to securityContext",
                f.line,
                f.line,
                f"{orig}\n{child_indent}runAsNonRoot: true",
            )

    # K8S008: readOnlyRootFilesystem: false -> true, or insert under securityContext:
    if rid == "K8S008":
        if re.search(r"\breadOnlyRootFilesystem\s*:\s*false\b", orig, re.IGNORECASE):
            rep = re.sub(r"(\breadOnlyRootFilesystem\s*:\s*)false\b", r"\1true", orig, flags=re.IGNORECASE)
            return FixSuggestion("Set readOnlyRootFilesystem: true", f.line, f.line, rep)
        if re.match(r"^securityContext\s*:\s*$", stripped):
            child_indent = indent + "  "
            return FixSuggestion(
                "Add readOnlyRootFilesystem: true to securityContext",
                f.line,
                f.line,
                f"{orig}\n{child_indent}readOnlyRootFilesystem: true",
            )

    # K8S011: automountServiceAccountToken: true -> false
    if rid == "K8S011" and re.search(r"\bautomountServiceAccountToken\s*:\s*true\b", orig, re.IGNORECASE):
        rep = re.sub(r"(\bautomountServiceAccountToken\s*:\s*)true\b", r"\1false", orig, flags=re.IGNORECASE)
        return FixSuggestion("Set automountServiceAccountToken: false", f.line, f.line, rep)

    # K8S014: seccompProfile.type: Unconfined -> RuntimeDefault
    if rid == "K8S014" and re.search(r'\btype\s*:\s*["\']?Unconfined["\']?', orig, re.IGNORECASE):
        rep = re.sub(r'(\btype\s*:\s*)["\']?Unconfined["\']?', r"\1RuntimeDefault", orig, flags=re.IGNORECASE)
        return FixSuggestion("Set seccompProfile.type to RuntimeDefault", f.line, f.line, rep)

    # IAC002: S3 public access block false -> true, or public ACL -> private
    if rid == "IAC002":
        if re.search(r"\b(block_public_acls|block_public_policy|ignore_public_acls|restrict_public_buckets)\s*=\s*false\b", orig):
            rep = re.sub(r"(=\s*)false\b", r"\1true", orig)
            return FixSuggestion("Enable S3 public access block flag", f.line, f.line, rep)
        if re.search(r'\bacl\s*=\s*"(?:public-read|public-read-write|authenticated-read)"', orig):
            rep = re.sub(r'"(?:public-read|public-read-write|authenticated-read)"', '"private"', orig)
            return FixSuggestion("Set S3 bucket ACL to private", f.line, f.line, rep)

    # IAC003 / IAC014: encrypted = false -> true, storage_encrypted = false -> true, Encrypted: false -> true
    if rid in ("IAC003", "IAC014"):
        if re.search(r"\b(encrypted|storage_encrypted|enable_https_traffic_only|https_traffic_only_enabled|ssl_enforcement_enabled)\s*=\s*false\b", orig):
            rep = re.sub(r"(=\s*)false\b", r"\1true", orig)
            return FixSuggestion("Enable encryption at rest / HTTPS in transit", f.line, f.line, rep)
        if re.search(r"\b(Encrypted|StorageEncrypted)\s*:\s*false\b", orig, re.IGNORECASE):
            rep = re.sub(r"(:\s*)false\b", r"\1true", orig, flags=re.IGNORECASE)
            return FixSuggestion("Enable encryption in CloudFormation", f.line, f.line, rep)
        if rid == "IAC014" and re.match(r'^resource\s+"aws_ebs_volume"\s+', stripped) and stripped.endswith("{"):
            return FixSuggestion(
                "Add encrypted = true to aws_ebs_volume",
                f.line,
                f.line,
                f"{orig}\n{indent}  encrypted = true",
            )

    # IAC005: publicly_accessible = true -> false, PubliclyAccessible: true -> false
    if rid == "IAC005":
        if re.search(r"\bpublicly_accessible\s*=\s*true\b", orig):
            rep = re.sub(r"(=\s*)true\b", r"\1false", orig)
            return FixSuggestion("Disable publicly_accessible on database", f.line, f.line, rep)
        if re.search(r"\bPubliclyAccessible\s*:\s*true\b", orig, re.IGNORECASE):
            rep = re.sub(r"(:\s*)true\b", r"\1false", orig, flags=re.IGNORECASE)
            return FixSuggestion("Set PubliclyAccessible: false", f.line, f.line, rep)

    # IAC009: EC2 IMDSv2 http_tokens = "optional" -> "required", or insert metadata_options block
    if rid == "IAC009":
        if re.search(r'\bhttp_tokens\s*=\s*"optional"', orig, re.IGNORECASE):
            rep = re.sub(r'"optional"', '"required"', orig, flags=re.IGNORECASE)
            return FixSuggestion('Enforce IMDSv2 (http_tokens = "required")', f.line, f.line, rep)
        if re.search(r'\bHttpTokens\s*:\s*["\']?optional["\']?', orig, re.IGNORECASE):
            rep = re.sub(r'(\bHttpTokens\s*:\s*)["\']?optional["\']?', r"\1required", orig, flags=re.IGNORECASE)
            return FixSuggestion("Enforce IMDSv2 (HttpTokens: required)", f.line, f.line, rep)
        if re.match(r'^resource\s+"aws_(?:instance|launch_template)"\s+', stripped) and stripped.endswith("{"):
            block_insert = (
                f"{orig}\n"
                f"{indent}  metadata_options {{\n"
                f'{indent}    http_tokens = "required"\n'
                f"{indent}  }}"
            )
            return FixSuggestion('Add metadata_options { http_tokens = "required" } for IMDSv2', f.line, f.line, block_insert)

    # IAC011: KMS enable_key_rotation = false -> true, or insert enable_key_rotation = true
    if rid == "IAC011":
        if re.search(r"\benable_key_rotation\s*=\s*false\b", orig):
            rep = re.sub(r"(=\s*)false\b", r"\1true", orig)
            return FixSuggestion("Enable KMS automatic key rotation (enable_key_rotation = true)", f.line, f.line, rep)
        if re.search(r"\bEnableKeyRotation\s*:\s*false\b", orig, re.IGNORECASE):
            rep = re.sub(r"(:\s*)false\b", r"\1true", orig, flags=re.IGNORECASE)
            return FixSuggestion("Enable KMS automatic key rotation (EnableKeyRotation: true)", f.line, f.line, rep)
        if re.match(r'^resource\s+"aws_kms_key"\s+', stripped) and stripped.endswith("{"):
            return FixSuggestion(
                "Add enable_key_rotation = true to aws_kms_key",
                f.line,
                f.line,
                f"{orig}\n{indent}  enable_key_rotation = true",
            )

    # IAC020: ECR image_tag_mutability = "MUTABLE" -> "IMMUTABLE", scan_on_push = false -> true
    if rid == "IAC020":
        if re.search(r'\bimage_tag_mutability\s*=\s*"MUTABLE"', orig, re.IGNORECASE):
            rep = re.sub(r'"MUTABLE"', '"IMMUTABLE"', orig, flags=re.IGNORECASE)
            return FixSuggestion('Set image_tag_mutability = "IMMUTABLE"', f.line, f.line, rep)
        if re.search(r"\bscan_on_push\s*=\s*false\b", orig):
            rep = re.sub(r"(=\s*)false\b", r"\1true", orig)
            return FixSuggestion("Set scan_on_push = true", f.line, f.line, rep)

    # IAC024: CloudFront viewer_protocol_policy = "allow-all" -> "redirect-to-https"
    if rid == "IAC024":
        if re.search(r'\bviewer_protocol_policy\s*=\s*"allow-all"', orig, re.IGNORECASE):
            rep = re.sub(r'"allow-all"', '"redirect-to-https"', orig, flags=re.IGNORECASE)
            return FixSuggestion('Set viewer_protocol_policy = "redirect-to-https"', f.line, f.line, rep)
        if re.search(r'\bViewerProtocolPolicy\s*:\s*["\']?allow-all["\']?', orig, re.IGNORECASE):
            rep = re.sub(r'(\bViewerProtocolPolicy\s*:\s*)["\']?allow-all["\']?', r"\1redirect-to-https", orig, flags=re.IGNORECASE)
            return FixSuggestion("Set ViewerProtocolPolicy: redirect-to-https", f.line, f.line, rep)

    return None


def attach_fixes(findings: list[Finding], text: str) -> list[Finding]:
    """Attach deterministic FixSuggestion objects to fixable findings for a single file's text."""
    lines = text.splitlines()
    out: list[Finding] = []
    for f in findings:
        if f.fix is not None:
            out.append(f)
            continue
        fix = _suggest_fix_for_finding(f, lines)
        out.append(replace(f, fix=fix) if fix is not None else f)
    return out


def compute_fixed_text(text: str, findings: list[Finding]) -> tuple[str, int]:
    """Apply all non-overlapping fixes for a single file in memory; returns (new_text, applied_count)."""
    lines = text.splitlines()
    trailing_nl = text.endswith("\n")
    # Group fixes by line number (supporting multiple insertions on the same securityContext: line)
    by_line: dict[int, list[FixSuggestion]] = {}
    for f in findings:
        if f.fix is None:
            continue
        if f.fix.start_line == f.fix.end_line and 1 <= f.fix.start_line <= len(lines):
            by_line.setdefault(f.fix.start_line, []).append(f.fix)

    if not by_line:
        return text, 0

    new_lines = list(lines)
    applied = 0
    for lineno in sorted(by_line.keys(), reverse=True):
        idx = lineno - 1
        orig = lines[idx]
        fixes_here = by_line[lineno]
        # Combine multi-line insertions on the same header line (e.g., securityContext:)
        insertions: list[str] = []
        direct_rep: str | None = None
        for fx in fixes_here:
            if fx.replacement.startswith(orig + "\n"):
                extra = fx.replacement[len(orig) + 1 :]
                if extra not in insertions:
                    insertions.append(extra)
                    applied += 1
            elif direct_rep is None:
                direct_rep = fx.replacement
                applied += 1
        if direct_rep is not None and insertions:
            combined = direct_rep + "\n" + "\n".join(insertions)
            new_lines[idx : idx + 1] = combined.splitlines()
        elif insertions:
            combined = orig + "\n" + "\n".join(insertions)
            new_lines[idx : idx + 1] = combined.splitlines()
        elif direct_rep is not None:
            new_lines[idx : idx + 1] = direct_rep.splitlines()

    result = "\n".join(new_lines)
    if trailing_nl:
        result += "\n"
    return result, applied


def generate_unified_diff(path: str, original_text: str, fixed_text: str) -> str:
    if original_text == fixed_text:
        return ""
    diff = difflib.unified_diff(
        original_text.splitlines(keepends=True),
        fixed_text.splitlines(keepends=True),
        fromfile=f"a/{path}",
        tofile=f"b/{path}",
    )
    return "".join(diff)


def build_fixes_for_paths(
    findings: list[Finding],
    *,
    apply_in_place: bool = False,
) -> tuple[str, int, list[str]]:
    """Generate unified diffs across all files with fixable findings, optionally applying in place.

    Returns (combined_diff_text, total_fixes_applied, modified_file_paths).
    """
    by_path: dict[str, list[Finding]] = {}
    for f in findings:
        if f.fix is not None and f.path and f.path != "<stdin>":
            by_path.setdefault(f.path, []).append(f)

    diffs: list[str] = []
    total_applied = 0
    modified_paths: list[str] = []

    for path_str in sorted(by_path.keys()):
        p = Path(path_str)
        if not p.is_file():
            continue
        orig = p.read_text(encoding="utf-8")
        fixed, count = compute_fixed_text(orig, by_path[path_str])
        if count == 0 or fixed == orig:
            continue
        diff_str = generate_unified_diff(path_str, orig, fixed)
        if diff_str:
            diffs.append(diff_str)
        total_applied += count
        modified_paths.append(path_str)
        if apply_in_place:
            p.write_text(fixed, encoding="utf-8")

    return "".join(diffs), total_applied, modified_paths
