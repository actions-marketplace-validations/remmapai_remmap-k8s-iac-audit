"""Offline Kustomize (kustomization.yaml + overlays) security auditor."""

from __future__ import annotations

import copy
import re
from pathlib import Path
from typing import Any

from .k8s_auditor import _is_secret_env_name, audit_k8s_documents
from .rules import Finding
from .yaml_parser import LineDict, LineList, ParseError, parse_yaml_documents

_REMOTE_URL_RE = re.compile(r"^(?:https?://|git::|ssh://|github\.com/)", re.IGNORECASE)
_PINNED_REF_RE = re.compile(r"[?&]ref=([^&]+)", re.IGNORECASE)
_MUTABLE_REFS = {"main", "master", "head", "develop", "dev", "latest"}


def is_kustomize_file(doc: Any, filename: str) -> bool:
    base = Path(filename).name.lower()
    if base in ("kustomization.yaml", "kustomization.yml", "kustomization"):
        return True
    if isinstance(doc, dict):
        kind = str(doc.get("kind") or "")
        api = str(doc.get("apiVersion") or "")
        if kind == "Kustomization" or "kustomize.config.k8s.io" in api:
            return True
    return False


def _line_of(obj: Any, key: str | None = None, default: int = 1) -> int:
    if isinstance(obj, LineDict):
        return obj.key_line(key, obj.line) if key else obj.line
    if isinstance(obj, LineList):
        return obj.line
    return default


def _deep_merge(base_obj: Any, patch_obj: Any) -> Any:
    """Apply a simplified Kubernetes strategic merge patch for overlay auditing."""
    if isinstance(base_obj, dict) and isinstance(patch_obj, dict):
        merged = copy.deepcopy(base_obj)
        for k, v in patch_obj.items():
            if k in merged:
                merged[k] = _deep_merge(merged[k], v)
            else:
                merged[k] = copy.deepcopy(v)
        return merged
    if isinstance(base_obj, list) and isinstance(patch_obj, list):
        if all(isinstance(x, dict) and "name" in x for x in base_obj) and all(
            isinstance(x, dict) and "name" in x for x in patch_obj
        ):
            out = copy.deepcopy(base_obj)
            by_name = {item["name"]: idx for idx, item in enumerate(out)}
            for p_item in patch_obj:
                pname = p_item["name"]
                if pname in by_name:
                    out[by_name[pname]] = _deep_merge(out[by_name[pname]], p_item)
                else:
                    out.append(copy.deepcopy(p_item))
            return out
        return copy.deepcopy(patch_obj)
    return copy.deepcopy(patch_obj)


def _match_target(doc: dict[str, Any], patch_doc: dict[str, Any]) -> bool:
    if str(doc.get("kind") or "") != str(patch_doc.get("kind") or ""):
        return False
    d_meta = doc.get("metadata") if isinstance(doc.get("metadata"), dict) else {}
    p_meta = patch_doc.get("metadata") if isinstance(patch_doc.get("metadata"), dict) else {}
    return str(d_meta.get("name") or "") == str(p_meta.get("name") or "")


def audit_kustomization(doc: Any, path: str) -> list[Finding]:
    """Audit a Kustomize kustomization.yaml and, when on disk, its local overlay patches."""
    if not isinstance(doc, dict):
        return []
    findings: list[Finding] = []
    root_line = _line_of(doc, None, 1)

    for field in ("resources", "bases", "components"):
        items = doc.get(field)
        if not isinstance(items, list):
            continue
        f_line = _line_of(doc, field, root_line)
        for idx, raw in enumerate(items):
            if not isinstance(raw, str):
                continue
            item_line = items.item_line(idx, f_line) if isinstance(items, LineList) else f_line
            if _REMOTE_URL_RE.match(raw.strip()):
                m = _PINNED_REF_RE.search(raw)
                if not m or m.group(1).strip().lower() in _MUTABLE_REFS:
                    findings.append(
                        Finding(
                            rule_id="HLM002",
                            severity="error",
                            message=f"Kustomize {field} references unpinned or mutable remote URL '{raw}'.",
                            path=path,
                            line=item_line,
                            resource=f"kustomization:{field}",
                        )
                    )

    sec_gens = doc.get("secretGenerator")
    if isinstance(sec_gens, list):
        sg_line = _line_of(doc, "secretGenerator", root_line)
        for sg in sec_gens:
            if not isinstance(sg, dict):
                continue
            sg_name = str(sg.get("name") or "secret")
            literals = sg.get("literals")
            if isinstance(literals, list):
                lit_line = _line_of(sg, "literals", sg_line)
                for idx, lit in enumerate(literals):
                    if isinstance(lit, str) and "=" in lit:
                        k, v = lit.split("=", 1)
                        if v.strip() and (_is_secret_env_name(k.strip()) or len(v.strip()) > 0):
                            item_line = literals.item_line(idx, lit_line) if isinstance(literals, LineList) else lit_line
                            findings.append(
                                Finding(
                                    rule_id="HLM002",
                                    severity="error",
                                    message=f"Kustomize secretGenerator '{sg_name}' embeds plaintext literal '{k.strip()}'.",
                                    path=path,
                                    line=item_line,
                                    resource=f"secretGenerator/{sg_name}",
                                )
                            )

    p_file = Path(path) if path and path != "<stdin>" else None
    base_dir = p_file.parent if (p_file and p_file.exists()) else None
    base_docs: list[dict[str, Any]] = []

    if base_dir is not None:
        for field in ("resources", "bases"):
            items = doc.get(field)
            if not isinstance(items, list):
                continue
            for raw in items:
                if not isinstance(raw, str) or _REMOTE_URL_RE.match(raw.strip()):
                    continue
                target = (base_dir / raw).resolve()
                if target.is_file() and target.suffix.lower() in (".yaml", ".yml"):
                    try:
                        parsed = parse_yaml_documents(target.read_text(encoding="utf-8"))
                        for pd in parsed:
                            if isinstance(pd, dict) and pd.get("apiVersion") and pd.get("kind"):
                                base_docs.append(pd)
                    except (OSError, UnicodeDecodeError, ParseError):
                        continue

    patch_docs: list[dict[str, Any]] = []
    for pfield in ("patchesStrategicMerge", "patches"):
        plist = doc.get(pfield)
        if not isinstance(plist, list):
            continue
        for item in plist:
            if isinstance(item, str) and base_dir is not None:
                pt = (base_dir / item).resolve()
                if pt.is_file():
                    try:
                        for pd in parse_yaml_documents(pt.read_text(encoding="utf-8")):
                            if isinstance(pd, dict) and pd.get("kind"):
                                patch_docs.append(pd)
                    except (OSError, UnicodeDecodeError, ParseError):
                        continue
            elif isinstance(item, dict):
                if isinstance(item.get("patch"), str):
                    try:
                        for pd in parse_yaml_documents(item["patch"]):
                            if isinstance(pd, dict) and pd.get("kind"):
                                patch_docs.append(pd)
                    except ParseError:
                        continue
                elif isinstance(item.get("path"), str) and base_dir is not None:
                    pt = (base_dir / item["path"]).resolve()
                    if pt.is_file():
                        try:
                            for pd in parse_yaml_documents(pt.read_text(encoding="utf-8")):
                                if isinstance(pd, dict) and pd.get("kind"):
                                    patch_docs.append(pd)
                        except (OSError, UnicodeDecodeError, ParseError):
                            continue

    if base_docs and patch_docs:
        merged_docs: list[dict[str, Any]] = []
        for bdoc in base_docs:
            cur = bdoc
            patched = False
            for pdoc in patch_docs:
                if _match_target(cur, pdoc):
                    cur = _deep_merge(cur, pdoc)
                    patched = True
            if patched:
                merged_docs.append(cur)
        if merged_docs:
            findings.extend(audit_k8s_documents(merged_docs, path))

    return findings
