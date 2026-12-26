"""Offline Terraform Plan JSON (terraform show -json) security & PQC auditor."""

from __future__ import annotations

import json
from typing import Any

from .iac_auditor import (
    OPEN_CIDRS,
    PUBLIC_S3_ACLS,
    UNENCRYPTED_FALSE_ATTRS,
    WEAK_TLS_ATTRS,
    _WEAK_TLS_RE,
    _is_secret_attr_name,
    _port_range_is_risky,
)
from .pqc_checks import (
    QUANTUM_VULNERABLE_AWS_KMS_SPECS,
    QUANTUM_VULNERABLE_GCP_KMS_ALGORITHMS,
    is_pqc_vulnerable_tls_policy,
)
from .rules import Finding


def is_terraform_plan_json(doc: Any) -> bool:
    """Return True if parsed JSON looks like 'terraform show -json' output."""
    if not isinstance(doc, dict):
        return False
    if "format_version" in doc and ("planned_values" in doc or "resource_changes" in doc):
        return True
    return False


def _collect_planned_resources(doc: dict[str, Any]) -> list[tuple[str, str, dict[str, Any]]]:
    """Return deduplicated list of (address, resource_type, values_dict) from planned_values and resource_changes."""
    by_addr: dict[str, tuple[str, dict[str, Any]]] = {}

    def _walk_module(mod: Any) -> None:
        if not isinstance(mod, dict):
            return
        for res in mod.get("resources") or []:
            if not isinstance(res, dict):
                continue
            if res.get("mode") == "data":
                continue
            addr = str(res.get("address") or f"{res.get('type', '')}.{res.get('name', '')}")
            rtype = str(res.get("type") or "")
            vals = res.get("values")
            if rtype and isinstance(vals, dict):
                by_addr[addr] = (rtype, vals)
        for child in mod.get("child_modules") or []:
            _walk_module(child)

    pv = doc.get("planned_values")
    if isinstance(pv, dict):
        _walk_module(pv.get("root_module"))

    for rc in doc.get("resource_changes") or []:
        if not isinstance(rc, dict) or rc.get("mode") == "data":
            continue
        change = rc.get("change")
        if not isinstance(change, dict):
            continue
        actions = change.get("actions") or []
        if "delete" in actions and "create" not in actions:
            continue
        after = change.get("after")
        addr = str(rc.get("address") or f"{rc.get('type', '')}.{rc.get('name', '')}")
        rtype = str(rc.get("type") or "")
        if rtype and isinstance(after, dict) and addr not in by_addr:
            by_addr[addr] = (rtype, after)

    return [(addr, rt, vals) for addr, (rt, vals) in sorted(by_addr.items())]


def _as_list(val: Any) -> list[Any]:
    if isinstance(val, list):
        return val
    return [val] if val is not None else []


def _parse_policy_json(val: Any) -> dict[str, Any] | None:
    if isinstance(val, dict):
        return val
    if isinstance(val, str):
        try:
            parsed = json.loads(val)
            if isinstance(parsed, dict):
                return parsed
        except json.JSONDecodeError:
            return None
    return None


def audit_terraform_plan(doc: Any, path: str) -> list[Finding]:
    """Audit a Terraform plan JSON document offline."""
    if not isinstance(doc, dict):
        return []
    findings: list[Finding] = []
    resources = _collect_planned_resources(doc)

    # Track S3 PAB & SSE targets for cross-resource checks
    pab_buckets: set[str] = set()
    sse_buckets: set[str] = set()
    for addr, rtype, vals in resources:
        if rtype == "aws_s3_bucket_public_access_block":
            b = str(vals.get("bucket") or "")
            if b:
                pab_buckets.add(b)
        elif rtype == "aws_s3_bucket_server_side_encryption_configuration":
            b = str(vals.get("bucket") or "")
            if b:
                sse_buckets.add(b)

    for addr, rtype, vals in resources:
        # IAC001: Security group unrestricted ingress
        if rtype == "aws_security_group":
            for ing in _as_list(vals.get("ingress")):
                if not isinstance(ing, dict):
                    continue
                cidrs = [str(c).strip() for c in _as_list(ing.get("cidr_blocks")) + _as_list(ing.get("ipv6_cidr_blocks"))]
                open_c = next((c for c in cidrs if c.lower() in OPEN_CIDRS), None)
                if open_c and _port_range_is_risky(ing.get("from_port"), ing.get("to_port"), ing.get("protocol")):
                    findings.append(
                        Finding(
                            rule_id="IAC001",
                            severity="error",
                            message=f"Planned {addr} ingress allows unrestricted '{open_c}' on sensitive/all ports.",
                            path=path,
                            line=1,
                            resource=addr,
                        )
                    )

        # IAC002: Public S3 ACL / disabled PAB
        if rtype in ("aws_s3_bucket", "aws_s3_bucket_acl"):
            acl = str(vals.get("acl") or "").strip().lower()
            if acl in PUBLIC_S3_ACLS:
                findings.append(
                    Finding(
                        rule_id="IAC002",
                        severity="error",
                        message=f"Planned {addr} uses public S3 ACL '{acl}'.",
                        path=path,
                        line=1,
                        resource=addr,
                    )
                )
        if rtype == "aws_s3_bucket_public_access_block":
            for fl in ("block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets"):
                if vals.get(fl) is False:
                    findings.append(
                        Finding(
                            rule_id="IAC002",
                            severity="error",
                            message=f"Planned {addr} sets {fl} = false.",
                            path=path,
                            line=1,
                            resource=addr,
                        )
                    )
        if rtype == "aws_s3_bucket":
            bname = str(vals.get("bucket") or "")
            if bname and bname not in pab_buckets:
                findings.append(
                    Finding(
                        rule_id="IAC012",
                        severity="error",
                        message=f"Planned S3 bucket '{bname}' has no companion aws_s3_bucket_public_access_block.",
                        path=path,
                        line=1,
                        resource=addr,
                    )
                )
            if bname and bname not in sse_buckets and not vals.get("server_side_encryption_configuration"):
                findings.append(
                    Finding(
                        rule_id="IAC013",
                        severity="warning",
                        message=f"Planned S3 bucket '{bname}' has no server-side encryption configuration.",
                        path=path,
                        line=1,
                        resource=addr,
                    )
                )

        # IAC003: Unencrypted explicit false
        for attr_name in UNENCRYPTED_FALSE_ATTRS:
            if vals.get(attr_name) is False:
                findings.append(
                    Finding(
                        rule_id="IAC003",
                        severity="error",
                        message=f"Planned {addr} disables encryption ({attr_name} = false).",
                        path=path,
                        line=1,
                        resource=addr,
                    )
                )

        # IAC004 / IAC021: IAM policies & trust policies
        if rtype in ("aws_iam_policy", "aws_iam_role_policy", "aws_s3_bucket_policy"):
            pol = _parse_policy_json(vals.get("policy"))
            if isinstance(pol, dict):
                stmts = _as_list(pol.get("Statement"))
                for st in stmts:
                    if isinstance(st, dict) and str(st.get("Effect") or "Allow").lower() == "allow":
                        acts = [str(a) for a in _as_list(st.get("Action"))]
                        ress = [str(r) for r in _as_list(st.get("Resource"))]
                        if "*" in acts and "*" in ress:
                            findings.append(
                                Finding(
                                    rule_id="IAC004",
                                    severity="error",
                                    message=f"Planned {addr} grants wildcard Action '*' on Resource '*'.",
                                    path=path,
                                    line=1,
                                    resource=addr,
                                )
                            )
        if rtype == "aws_iam_role":
            arp = _parse_policy_json(vals.get("assume_role_policy"))
            if isinstance(arp, dict):
                for st in _as_list(arp.get("Statement")):
                    if isinstance(st, dict) and str(st.get("Effect") or "Allow").lower() == "allow" and not st.get("Condition"):
                        pr = st.get("Principal")
                        if pr == "*" or (isinstance(pr, dict) and any(v == "*" or (isinstance(v, list) and "*" in v) for v in pr.values())):
                            findings.append(
                                Finding(
                                    rule_id="IAC021",
                                    severity="error",
                                    message=f"Planned {addr} trust policy allows wildcard Principal '*' without Condition.",
                                    path=path,
                                    line=1,
                                    resource=addr,
                                )
                            )

        # IAC005: Public DB
        if rtype in ("aws_db_instance", "aws_rds_cluster") and vals.get("publicly_accessible") is True:
            findings.append(
                Finding(
                    rule_id="IAC005",
                    severity="error",
                    message=f"Planned {addr} sets publicly_accessible = true.",
                    path=path,
                    line=1,
                    resource=addr,
                )
            )

        # IAC006: Hardcoded secret in planned values
        for k, v in vals.items():
            if _is_secret_attr_name(str(k)) and isinstance(v, str) and v.strip():
                findings.append(
                    Finding(
                        rule_id="IAC006",
                        severity="error",
                        message=f"Planned {addr} contains literal credential value in '{k}'.",
                        path=path,
                        line=1,
                        resource=addr,
                    )
                )

        # IAC007 & PQC001: Weak / pre-TLS-1.3 policies
        for k in list(WEAK_TLS_ATTRS) + ["minimum_protocol_version"]:
            v = vals.get(k)
            if isinstance(v, str) and v.strip():
                if _WEAK_TLS_RE.search(v):
                    findings.append(
                        Finding(
                            rule_id="IAC007",
                            severity="warning",
                            message=f"Planned {addr} uses weak TLS policy {k} = '{v}'.",
                            path=path,
                            line=1,
                            resource=addr,
                        )
                    )
                elif is_pqc_vulnerable_tls_policy(v):
                    findings.append(
                        Finding(
                            rule_id="PQC001",
                            severity="info",
                            message=f"Planned {addr} uses pre-TLS-1.3 policy {k} = '{v}' (NIST FIPS 203 / CNSA 2.0).",
                            path=path,
                            line=1,
                            resource=addr,
                        )
                    )

        # IAC009: EC2 IMDSv2
        if rtype in ("aws_instance", "aws_launch_template"):
            mos = _as_list(vals.get("metadata_options"))
            if not mos or not any(
                isinstance(m, dict) and str(m.get("http_tokens") or "").strip().lower() == "required" for m in mos
            ):
                findings.append(
                    Finding(
                        rule_id="IAC009",
                        severity="error",
                        message=f"Planned {addr} does not enforce IMDSv2 (metadata_options.http_tokens = 'required').",
                        path=path,
                        line=1,
                        resource=addr,
                    )
                )

        # IAC010: Public snapshots
        if rtype in ("aws_db_snapshot_attribute", "aws_db_cluster_snapshot_attribute"):
            if any(str(x).lower() == "all" for x in _as_list(vals.get("values_to_add"))):
                findings.append(
                    Finding(
                        rule_id="IAC010",
                        severity="error",
                        message=f"Planned {addr} shares RDS snapshot publicly ('all').",
                        path=path,
                        line=1,
                        resource=addr,
                    )
                )
        elif rtype == "aws_snapshot_create_volume_permission":
            if str(vals.get("group") or vals.get("account_id") or "").lower() == "all":
                findings.append(
                    Finding(
                        rule_id="IAC010",
                        severity="error",
                        message=f"Planned {addr} shares EBS snapshot publicly ('all').",
                        path=path,
                        line=1,
                        resource=addr,
                    )
                )

        # IAC011 & PQC003: KMS rotation & quantum-vulnerable specs
        if rtype == "aws_kms_key":
            spec = str(vals.get("customer_master_key_spec") or vals.get("key_spec") or "SYMMETRIC_DEFAULT").upper()
            if spec in QUANTUM_VULNERABLE_AWS_KMS_SPECS:
                findings.append(
                    Finding(
                        rule_id="PQC003",
                        severity="warning",
                        message=f"Planned {addr} uses quantum-vulnerable KMS spec '{spec}' (NIST FIPS 203-204 / CNSA 2.0).",
                        path=path,
                        line=1,
                        resource=addr,
                    )
                )
            if spec == "SYMMETRIC_DEFAULT" and vals.get("enable_key_rotation") is not True:
                findings.append(
                    Finding(
                        rule_id="IAC011",
                        severity="warning",
                        message=f"Planned {addr} does not enable automatic key rotation.",
                        path=path,
                        line=1,
                        resource=addr,
                    )
                )
        elif rtype == "google_kms_crypto_key":
            if not vals.get("rotation_period"):
                findings.append(
                    Finding(
                        rule_id="IAC011",
                        severity="warning",
                        message=f"Planned {addr} is missing rotation_period.",
                        path=path,
                        line=1,
                        resource=addr,
                    )
                )
            for vt in _as_list(vals.get("version_template")):
                if isinstance(vt, dict) and str(vt.get("algorithm") or "").upper() in QUANTUM_VULNERABLE_GCP_KMS_ALGORITHMS:
                    findings.append(
                        Finding(
                            rule_id="PQC003",
                            severity="warning",
                            message=f"Planned {addr} uses quantum-vulnerable algorithm '{vt.get('algorithm')}' (CNSA 2.0).",
                            path=path,
                            line=1,
                            resource=addr,
                        )
                    )

        # IAC014: EBS volume missing encrypted=true
        if rtype == "aws_ebs_volume" and vals.get("encrypted") is None:
            findings.append(
                Finding(
                    rule_id="IAC014",
                    severity="error",
                    message=f"Planned {addr} does not set encrypted = true.",
                    path=path,
                    line=1,
                    resource=addr,
                )
            )

        # IAC019: Lambda URL NONE
        if rtype == "aws_lambda_function_url" and str(vals.get("authorization_type") or "").upper() == "NONE":
            findings.append(
                Finding(
                    rule_id="IAC019",
                    severity="error",
                    message=f"Planned {addr} allows unauthenticated access (authorization_type = 'NONE').",
                    path=path,
                    line=1,
                    resource=addr,
                )
            )

        # IAC020: ECR
        if rtype == "aws_ecr_repository":
            if str(vals.get("image_tag_mutability") or "").upper() != "IMMUTABLE":
                findings.append(
                    Finding(
                        rule_id="IAC020",
                        severity="warning",
                        message=f"Planned {addr} does not enforce image_tag_mutability = 'IMMUTABLE'.",
                        path=path,
                        line=1,
                        resource=addr,
                    )
                )

    return findings
