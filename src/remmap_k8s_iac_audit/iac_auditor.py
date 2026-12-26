"""Terraform / HCL IaC security auditor (IAC001-IAC008) across AWS, GCP, Azure, and Cloudflare."""

from __future__ import annotations

import re
from typing import Any

from .hcl_parser import (
    HclAttr,
    HclBlock,
    HclFile,
    HclString,
    extract_json_policy,
    is_literal_string,
    unwrap_value,
)
from .rules import Finding

SENSITIVE_PORTS = {22, 3389, 5432, 3306, 6379, 27017, 2375, 2376, 6443, 9200, 1433, 5900}
OPEN_CIDRS = {"0.0.0.0/0", "::/0", "*", "internet"}

PUBLIC_S3_ACLS = {"public-read", "public-read-write", "authenticated-read", "website"}
PUBLIC_GCP_MEMBERS = {"allusers", "allauthenticatedusers"}

UNENCRYPTED_FALSE_ATTRS = {
    "encrypted",
    "storage_encrypted",
    "enable_https_traffic_only",
    "https_traffic_only_enabled",
    "ssl_enforcement_enabled",
    "at_rest_encryption_enabled",
    "transit_encryption_enabled",
    "require_tls",
}

WEAK_TLS_ATTRS = {
    "ssl_policy",
    "minimum_tls_version",
    "min_tls_version",
    "tls_policy",
    "security_policy",
    "min_protocol_version",
    "tls_version",
}

_WEAK_TLS_RE = re.compile(
    r"(?:^|[^0-9])(?:SSLv2|SSLv3|TLSv1(?:\.0|\.1)?|TLS[_-]?1[_.-]?[01]|"
    r"ELBSecurityPolicy-2016-08|ELBSecurityPolicy-TLS-1-[01])(?:$|[^0-9])",
    re.IGNORECASE,
)

_SECRET_ATTR_RE = re.compile(
    r"(?:^|_)(?:password|passwd|secret_key|access_key|api_key|apikey|api_token|"
    r"auth_token|private_key|client_secret|db_password|master_password|"
    r"admin_password|signing_key|secret|token)(?:$|_)",
    re.IGNORECASE,
)

_BENIGN_SECRET_ATTR_RE = re.compile(
    r"(?:_arn|_id|_name|_path|_file|_url|_uri|_length|_policy|_ttl|_days|"
    r"_rotation|_version|_enabled|_required|_type|_mode|_ref|_count)$|^public_key$|"
    r"^kms_key_id$|^key_name$|^manage_master_user_password$",
    re.IGNORECASE,
)

_INTERP_ONLY_RE = re.compile(r"^\s*\$\{[^}]+\}\s*$")


def _as_str_list(val: Any) -> list[str]:
    u = unwrap_value(val)
    if isinstance(u, list):
        return [str(x) for x in u if x is not None]
    if isinstance(u, str):
        return [u]
    return []


def _has_open_cidr(val: Any) -> str | None:
    for item in _as_str_list(val):
        if item.strip().lower() in OPEN_CIDRS:
            return item.strip()
    return None


def _port_range_is_risky(from_port: Any, to_port: Any, protocol: Any = None) -> bool:
    proto = str(unwrap_value(protocol) or "").strip().lower()
    if proto in ("-1", "all", "*"):
        return True
    try:
        fp = int(unwrap_value(from_port))
        tp = int(unwrap_value(to_port))
    except (TypeError, ValueError):
        return False
    if fp == -1 or tp == -1:
        return True
    if fp == 0 and tp in (0, 65535):
        return True
    lo, hi = min(fp, tp), max(fp, tp)
    return any(lo <= p <= hi for p in SENSITIVE_PORTS)


def _port_spec_is_risky(port_spec: str) -> bool:
    s = port_spec.strip()
    if s in ("*", "-1", "0-65535"):
        return True
    if "-" in s:
        parts = s.split("-", 1)
        return _port_range_is_risky(parts[0], parts[1])
    try:
        return int(s) in SENSITIVE_PORTS
    except ValueError:
        return False


def _is_secret_attr_name(name: str) -> bool:
    if not name or _BENIGN_SECRET_ATTR_RE.search(name):
        return False
    return bool(_SECRET_ATTR_RE.search(name))


def _is_hardcoded_secret_value(val: Any) -> bool:
    if not is_literal_string(val):
        return False
    assert isinstance(val, HclString)
    s = val.value.strip()
    if not s:
        return False
    if _INTERP_ONLY_RE.match(s):
        return False
    return True


def _check_iac001(block: HclBlock, res_type: str, path: str, findings: list[Finding]) -> None:
    res = block.display_name
    if res_type == "aws_security_group":
        for ing in block.get_blocks("ingress"):
            cidr_attr = ing.get_attr("cidr_blocks") or ing.get_attr("ipv6_cidr_blocks")
            open_cidr = _has_open_cidr(cidr_attr.value) if cidr_attr else None
            if not open_cidr and ing.get_attr("ipv6_cidr_blocks"):
                cidr_attr = ing.get_attr("ipv6_cidr_blocks")
                open_cidr = _has_open_cidr(cidr_attr.value) if cidr_attr else None
            if not open_cidr:
                continue
            fp = ing.get_attr("from_port").value if ing.get_attr("from_port") else None
            tp = ing.get_attr("to_port").value if ing.get_attr("to_port") else None
            proto = ing.get_attr("protocol").value if ing.get_attr("protocol") else None
            if _port_range_is_risky(fp, tp, proto):
                findings.append(
                    Finding(
                        rule_id="IAC001",
                        severity="error",
                        message=f"Security group ingress allows unrestricted '{open_cidr}' on sensitive/all ports ({fp}-{tp}, protocol={unwrap_value(proto)}).",
                        path=path,
                        line=cidr_attr.line if cidr_attr else ing.line,
                        resource=res,
                    )
                )

    elif res_type in ("aws_security_group_rule", "aws_vpc_security_group_ingress_rule"):
        if res_type == "aws_security_group_rule":
            t_attr = block.get_attr("type")
            if t_attr and str(unwrap_value(t_attr.value)).lower() != "ingress":
                return
        cidr_attr = block.get_attr("cidr_blocks") or block.get_attr("cidr_ipv4") or block.get_attr("ipv6_cidr_blocks") or block.get_attr("cidr_ipv6")
        open_cidr = _has_open_cidr(cidr_attr.value) if cidr_attr else None
        if open_cidr:
            fp = block.get_attr("from_port").value if block.get_attr("from_port") else None
            tp = block.get_attr("to_port").value if block.get_attr("to_port") else None
            proto = (block.get_attr("protocol") or block.get_attr("ip_protocol"))
            proto_v = proto.value if proto else None
            if _port_range_is_risky(fp, tp, proto_v):
                findings.append(
                    Finding(
                        rule_id="IAC001",
                        severity="error",
                        message=f"Security group ingress rule allows unrestricted '{open_cidr}' on sensitive/all ports ({fp}-{tp}).",
                        path=path,
                        line=cidr_attr.line if cidr_attr else block.line,
                        resource=res,
                    )
                )

    elif res_type == "google_compute_firewall":
        dir_attr = block.get_attr("direction")
        if dir_attr and str(unwrap_value(dir_attr.value)).upper() == "EGRESS":
            return
        src_attr = block.get_attr("source_ranges")
        open_cidr = _has_open_cidr(src_attr.value) if src_attr else None
        if not open_cidr:
            return
        for allow in block.get_blocks("allow"):
            ports_attr = allow.get_attr("ports")
            if ports_attr is None:
                findings.append(
                    Finding(
                        rule_id="IAC001",
                        severity="error",
                        message=f"GCP firewall allows unrestricted '{open_cidr}' on all ports.",
                        path=path,
                        line=src_attr.line if src_attr else allow.line,
                        resource=res,
                    )
                )
            else:
                for p in _as_str_list(ports_attr.value):
                    if _port_spec_is_risky(p):
                        findings.append(
                            Finding(
                                rule_id="IAC001",
                                severity="error",
                                message=f"GCP firewall allows unrestricted '{open_cidr}' on sensitive port '{p}'.",
                                path=path,
                                line=ports_attr.line,
                                resource=res,
                            )
                        )
                        break

    elif res_type in ("azurerm_network_security_group", "azurerm_network_security_rule"):
        rule_blocks = block.get_blocks("security_rule") if res_type == "azurerm_network_security_group" else [block]
        for rb in rule_blocks:
            direction = str(unwrap_value(rb.get_attr("direction").value) if rb.get_attr("direction") else "").lower()
            access = str(unwrap_value(rb.get_attr("access").value) if rb.get_attr("access") else "").lower()
            if direction != "inbound" or access != "allow":
                continue
            src_attr = rb.get_attr("source_address_prefix") or rb.get_attr("source_address_prefixes")
            open_cidr = _has_open_cidr(src_attr.value) if src_attr else None
            if not open_cidr:
                continue
            port_attr = rb.get_attr("destination_port_range") or rb.get_attr("destination_port_ranges")
            if port_attr:
                for p in _as_str_list(port_attr.value):
                    if _port_spec_is_risky(p):
                        findings.append(
                            Finding(
                                rule_id="IAC001",
                                severity="error",
                                message=f"Azure NSG rule allows unrestricted '{open_cidr}' on sensitive/all port '{p}'.",
                                path=path,
                                line=port_attr.line,
                                resource=res,
                            )
                        )
                        break


def _check_iac002(block: HclBlock, res_type: str, path: str, findings: list[Finding]) -> None:
    res = block.display_name
    if res_type in ("aws_s3_bucket", "aws_s3_bucket_acl"):
        acl_attr = block.get_attr("acl")
        if acl_attr and str(unwrap_value(acl_attr.value)).lower() in PUBLIC_S3_ACLS:
            findings.append(
                Finding(
                    rule_id="IAC002",
                    severity="error",
                    message=f"S3 bucket configures public ACL '{unwrap_value(acl_attr.value)}'.",
                    path=path,
                    line=acl_attr.line,
                    resource=res,
                )
            )
    elif res_type == "aws_s3_bucket_public_access_block":
        for field in ("block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets"):
            attr = block.get_attr(field)
            if attr and attr.value is False:
                findings.append(
                    Finding(
                        rule_id="IAC002",
                        severity="error",
                        message=f"S3 public access block disables '{field} = false'.",
                        path=path,
                        line=attr.line,
                        resource=res,
                    )
                )
    elif res_type in ("google_storage_bucket_iam_member", "google_storage_bucket_iam_binding"):
        m_attr = block.get_attr("member") or block.get_attr("members")
        if m_attr:
            for m in _as_str_list(m_attr.value):
                if m.strip().lower() in PUBLIC_GCP_MEMBERS:
                    findings.append(
                        Finding(
                            rule_id="IAC002",
                            severity="error",
                            message=f"GCS bucket IAM grants public access to '{m}'.",
                            path=path,
                            line=m_attr.line,
                            resource=res,
                        )
                    )
    elif res_type == "azurerm_storage_container":
        acc = block.get_attr("container_access_type")
        if acc and str(unwrap_value(acc.value)).lower() in ("blob", "container"):
            findings.append(
                Finding(
                    rule_id="IAC002",
                    severity="error",
                    message=f"Azure storage container sets public container_access_type = '{unwrap_value(acc.value)}'.",
                    path=path,
                    line=acc.line,
                    resource=res,
                )
            )
    elif res_type == "azurerm_storage_account":
        for field in ("allow_nested_items_to_be_public", "allow_blob_public_access"):
            attr = block.get_attr(field)
            if attr and attr.value is True:
                findings.append(
                    Finding(
                        rule_id="IAC002",
                        severity="error",
                        message=f"Azure storage account enables public access ({field} = true).",
                        path=path,
                        line=attr.line,
                        resource=res,
                    )
                )


def _check_iac003(block: HclBlock, path: str, findings: list[Finding]) -> None:
    res = block.display_name
    for name, attr in block.attributes.items():
        if name in UNENCRYPTED_FALSE_ATTRS and attr.value is False:
            findings.append(
                Finding(
                    rule_id="IAC003",
                    severity="error",
                    message=f"Resource disables encryption/HTTPS ({name} = false).",
                    path=path,
                    line=attr.line,
                    resource=res,
                )
            )
    for sub in block.blocks:
        if sub.block_type in ("encrypt_at_rest", "node_to_node_encryption"):
            en = sub.get_attr("enabled")
            if en and en.value is False:
                findings.append(
                    Finding(
                        rule_id="IAC003",
                        severity="error",
                        message=f"Resource disables {sub.block_type} (enabled = false).",
                        path=path,
                        line=en.line,
                        resource=res,
                    )
                )


def _check_iam_policy_dict(policy: dict[str, Any], line: int, res: str, path: str, findings: list[Finding]) -> None:
    stmts = policy.get("Statement")
    if isinstance(stmts, dict):
        stmts = [stmts]
    if not isinstance(stmts, list):
        return
    for st in stmts:
        if not isinstance(st, dict):
            continue
        effect = str(st.get("Effect") or "Allow").lower()
        if effect != "allow":
            continue
        actions = st.get("Action")
        if isinstance(actions, str):
            actions = [actions]
        resources = st.get("Resource")
        if isinstance(resources, str):
            resources = [resources]
        has_star_action = isinstance(actions, list) and any(str(a).strip() == "*" for a in actions)
        has_star_resource = isinstance(resources, list) and any(str(r).strip() == "*" for r in resources)
        if has_star_action:
            findings.append(
                Finding(
                    rule_id="IAC004",
                    severity="error",
                    message="IAM policy statement allows wildcard Action '*'.",
                    path=path,
                    line=line,
                    resource=res,
                )
            )
        if has_star_resource:
            findings.append(
                Finding(
                    rule_id="IAC004",
                    severity="error",
                    message="IAM policy statement allows wildcard Resource '*'.",
                    path=path,
                    line=line,
                    resource=res,
                )
            )


def _check_iac004(block: HclBlock, res_type: str, path: str, findings: list[Finding]) -> None:
    res = block.display_name
    if block.block_type == "data" and res_type == "aws_iam_policy_document":
        for st in block.get_blocks("statement"):
            eff = st.get_attr("effect")
            if eff and str(unwrap_value(eff.value)).lower() == "deny":
                continue
            act_attr = st.get_attr("actions")
            if act_attr and any(a.strip() == "*" for a in _as_str_list(act_attr.value)):
                findings.append(
                    Finding(
                        rule_id="IAC004",
                        severity="error",
                        message="IAM policy document statement grants wildcard actions ['*'].",
                        path=path,
                        line=act_attr.line,
                        resource=res,
                    )
                )
            res_attr = st.get_attr("resources")
            if res_attr and any(r.strip() == "*" for r in _as_str_list(res_attr.value)):
                findings.append(
                    Finding(
                        rule_id="IAC004",
                        severity="error",
                        message="IAM policy document statement grants wildcard resources ['*'].",
                        path=path,
                        line=res_attr.line,
                        resource=res,
                    )
                )
        return

    if res_type in (
        "aws_iam_policy",
        "aws_iam_role_policy",
        "aws_iam_user_policy",
        "aws_iam_group_policy",
        "aws_s3_bucket_policy",
        "aws_kms_key",
    ):
        pol_attr = block.get_attr("policy")
        if pol_attr:
            policy = extract_json_policy(pol_attr.value)
            if policy:
                _check_iam_policy_dict(policy, pol_attr.line, res, path, findings)

    if res_type in (
        "aws_iam_role_policy_attachment",
        "aws_iam_user_policy_attachment",
        "aws_iam_group_policy_attachment",
    ):
        arn_attr = block.get_attr("policy_arn")
        if arn_attr and "AdministratorAccess" in str(unwrap_value(arn_attr.value)):
            findings.append(
                Finding(
                    rule_id="IAC004",
                    severity="error",
                    message="IAM attachment binds overly broad 'AdministratorAccess' managed policy.",
                    path=path,
                    line=arn_attr.line,
                    resource=res,
                )
            )


def _check_iac005(block: HclBlock, res_type: str, path: str, findings: list[Finding]) -> None:
    res = block.display_name
    pub_attr = block.get_attr("publicly_accessible")
    if pub_attr and pub_attr.value is True:
        findings.append(
            Finding(
                rule_id="IAC005",
                severity="error",
                message="Database resource enables publicly_accessible = true.",
                path=path,
                line=pub_attr.line,
                resource=res,
            )
        )
    if res_type == "google_sql_database_instance":
        for settings in block.get_blocks("settings"):
            for ip_cfg in settings.get_blocks("ip_configuration"):
                ipv4 = ip_cfg.get_attr("ipv4_enabled")
                if ipv4 and ipv4.value is True:
                    findings.append(
                        Finding(
                            rule_id="IAC005",
                            severity="error",
                            message="Cloud SQL instance enables public IPv4 (ipv4_enabled = true).",
                            path=path,
                            line=ipv4.line,
                            resource=res,
                        )
                    )
    if res_type in (
        "azurerm_mssql_server",
        "azurerm_postgresql_flexible_server",
        "azurerm_mysql_flexible_server",
        "azurerm_cosmosdb_account",
    ):
        pna = block.get_attr("public_network_access_enabled")
        if pna and pna.value is True:
            findings.append(
                Finding(
                    rule_id="IAC005",
                    severity="error",
                    message="Azure database enables public_network_access_enabled = true.",
                    path=path,
                    line=pna.line,
                    resource=res,
                )
            )


def _check_iac006_attrs(attrs: dict[str, HclAttr], resource: str, path: str, findings: list[Finding]) -> None:
    for name, attr in attrs.items():
        if _is_secret_attr_name(name) and _is_hardcoded_secret_value(attr.value):
            findings.append(
                Finding(
                    rule_id="IAC006",
                    severity="error",
                    message=f"Attribute '{name}' contains a hardcoded literal secret.",
                    path=path,
                    line=attr.line,
                    resource=resource,
                )
            )


def _check_iac006_block(block: HclBlock, path: str, findings: list[Finding]) -> None:
    res = block.display_name
    if block.block_type == "variable" and block.labels:
        var_name = block.labels[0]
        def_attr = block.get_attr("default")
        if _is_secret_attr_name(var_name) and def_attr and _is_hardcoded_secret_value(def_attr.value):
            findings.append(
                Finding(
                    rule_id="IAC006",
                    severity="error",
                    message=f"Secret variable '{var_name}' defines a hardcoded literal default value.",
                    path=path,
                    line=def_attr.line,
                    resource=res,
                )
            )
    _check_iac006_attrs(block.attributes, res, path, findings)
    for sub in block.blocks:
        _check_iac006_block(sub, path, findings)


def _check_iac007(block: HclBlock, res_type: str, path: str, findings: list[Finding]) -> None:
    res = block.display_name
    if res_type in ("aws_lb_listener", "aws_alb_listener"):
        proto_attr = block.get_attr("protocol")
        if proto_attr and str(unwrap_value(proto_attr.value)).upper() == "HTTP":
            redirects_to_https = False
            for da in block.get_blocks("default_action"):
                t_attr = da.get_attr("type")
                if t_attr and str(unwrap_value(t_attr.value)).lower() == "redirect":
                    for red in da.get_blocks("redirect"):
                        rp = red.get_attr("protocol")
                        if rp and str(unwrap_value(rp.value)).upper() == "HTTPS":
                            redirects_to_https = True
            if not redirects_to_https:
                findings.append(
                    Finding(
                        rule_id="IAC007",
                        severity="warning",
                        message="Load balancer listener uses plaintext HTTP without redirecting to HTTPS.",
                        path=path,
                        line=proto_attr.line,
                        resource=res,
                    )
                )

    def _scan_tls(blk: HclBlock) -> None:
        for name, attr in blk.attributes.items():
            if name in WEAK_TLS_ATTRS and is_literal_string(attr.value):
                val_s = str(unwrap_value(attr.value)).strip()
                if val_s in ("1.0", "1.1") or _WEAK_TLS_RE.search(val_s):
                    findings.append(
                        Finding(
                            rule_id="IAC007",
                            severity="warning",
                            message=f"Weak TLS protocol or policy configured ({name} = '{val_s}').",
                            path=path,
                            line=attr.line,
                            resource=res,
                        )
                    )
        if res_type == "cloudflare_zone_settings_override" and blk.block_type == "settings":
            ssl_attr = blk.get_attr("ssl")
            if ssl_attr and str(unwrap_value(ssl_attr.value)).lower() in ("off", "flexible"):
                findings.append(
                    Finding(
                        rule_id="IAC007",
                        severity="warning",
                        message=f"Cloudflare zone disables strict TLS (ssl = '{unwrap_value(ssl_attr.value)}').",
                        path=path,
                        line=ssl_attr.line,
                        resource=res,
                    )
                )
        for sub in blk.blocks:
            _scan_tls(sub)

    _scan_tls(block)


def _check_iac008(block: HclBlock, res_type: str, path: str, findings: list[Finding]) -> None:
    res = block.display_name
    if block.block_type == "module":
        src_attr = block.get_attr("source")
        if src_attr and is_literal_string(src_attr.value):
            src = str(unwrap_value(src_attr.value)).strip()
            if src.startswith(("git::", "github.com/", "gitlab.com/", "bitbucket.org/")):
                if "?ref=" not in src:
                    findings.append(
                        Finding(
                            rule_id="IAC008",
                            severity="error",
                            message=f"Remote Terraform module '{src}' is not pinned with '?ref=<tag-or-sha>'.",
                            path=path,
                            line=src_attr.line,
                            resource=res,
                        )
                    )
                else:
                    ref_val = src.split("?ref=", 1)[1].split("&", 1)[0].strip().lower()
                    if ref_val in ("", "main", "master", "head"):
                        findings.append(
                            Finding(
                                rule_id="IAC008",
                                severity="error",
                                message=f"Remote Terraform module '{src}' uses mutable branch ref '{ref_val}'.",
                                path=path,
                                line=src_attr.line,
                                resource=res,
                            )
                        )
        return

    if res_type == "aws_eks_cluster":
        for vc in block.get_blocks("vpc_config"):
            pub = vc.get_attr("endpoint_public_access")
            cidrs = vc.get_attr("public_access_cidrs")
            if pub and pub.value is False:
                continue
            if pub and pub.value is True:
                if cidrs is None or _has_open_cidr(cidrs.value):
                    findings.append(
                        Finding(
                            rule_id="IAC008",
                            severity="error",
                            message="EKS control plane enables public endpoint access open to 0.0.0.0/0.",
                            path=path,
                            line=cidrs.line if cidrs else pub.line,
                            resource=res,
                        )
                    )
            elif cidrs and _has_open_cidr(cidrs.value):
                findings.append(
                    Finding(
                        rule_id="IAC008",
                        severity="error",
                        message="EKS control plane allows 0.0.0.0/0 in public_access_cidrs.",
                        path=path,
                        line=cidrs.line,
                        resource=res,
                    )
                )

    elif res_type == "google_container_cluster":
        for manc in block.get_blocks("master_authorized_networks_config"):
            for cb in manc.get_blocks("cidr_blocks"):
                c_attr = cb.get_attr("cidr_block")
                if c_attr and _has_open_cidr(c_attr.value):
                    findings.append(
                        Finding(
                            rule_id="IAC008",
                            severity="error",
                            message="GKE control plane master_authorized_networks_config allows 0.0.0.0/0.",
                            path=path,
                            line=c_attr.line,
                            resource=res,
                        )
                    )

    elif res_type == "azurerm_kubernetes_cluster":
        priv = block.get_attr("private_cluster_enabled")
        if priv and priv.value is True:
            return
        ranges = block.get_attr("api_server_authorized_ip_ranges")
        if ranges and _has_open_cidr(ranges.value):
            findings.append(
                Finding(
                    rule_id="IAC008",
                    severity="error",
                    message="AKS control plane api_server_authorized_ip_ranges allows 0.0.0.0/0.",
                    path=path,
                    line=ranges.line,
                    resource=res,
                )
            )



from .pqc_checks import (
    QUANTUM_VULNERABLE_AWS_KMS_SPECS,
    QUANTUM_VULNERABLE_GCP_KMS_ALGORITHMS,
    is_pqc_vulnerable_tls_policy,
)


def _check_iac009(block: HclBlock, res_type: str, path: str, findings: list[Finding]) -> None:
    """IAC009: EC2 instance or Launch Template missing IMDSv2 requirement."""
    if res_type not in ("aws_instance", "aws_launch_template"):
        return
    res = block.display_name
    mo_blocks = block.get_blocks("metadata_options")
    if not mo_blocks:
        findings.append(
            Finding(
                rule_id="IAC009",
                severity="error",
                message=f"{res_type} does not configure metadata_options with http_tokens = \"required\" (IMDSv2).",
                path=path,
                line=block.line,
                resource=res,
            )
        )
        return
    for mo in mo_blocks:
        tokens = mo.get_attr("http_tokens")
        if tokens is None or str(unwrap_value(tokens.value) or "").strip().lower() != "required":
            findings.append(
                Finding(
                    rule_id="IAC009",
                    severity="error",
                    message=f"{res_type} metadata_options does not enforce http_tokens = \"required\" (IMDSv2).",
                    path=path,
                    line=tokens.line if tokens else mo.line,
                    resource=res,
                )
            )


def _check_iac010(block: HclBlock, res_type: str, path: str, findings: list[Finding]) -> None:
    """IAC010: Public RDS or EBS snapshot."""
    res = block.display_name
    if res_type in ("aws_db_snapshot_attribute", "aws_db_cluster_snapshot_attribute"):
        vals = block.get_attr("values_to_add")
        if vals and any(v.strip().lower() == "all" for v in _as_str_list(vals.value)):
            findings.append(
                Finding(
                    rule_id="IAC010",
                    severity="error",
                    message=f"{res_type} shares database snapshot publicly ('all').",
                    path=path,
                    line=vals.line,
                    resource=res,
                )
            )
    elif res_type == "aws_snapshot_create_volume_permission":
        grp = block.get_attr("group") or block.get_attr("account_id")
        if grp and str(unwrap_value(grp.value) or "").strip().lower() == "all":
            findings.append(
                Finding(
                    rule_id="IAC010",
                    severity="error",
                    message="EBS snapshot create-volume permission is shared publicly ('all').",
                    path=path,
                    line=grp.line,
                    resource=res,
                )
            )


def _check_iac011_and_pqc003(block: HclBlock, res_type: str, path: str, findings: list[Finding]) -> None:
    """IAC011: KMS automatic key rotation; PQC003: Asymmetric RSA-2048/P-256 KMS keys."""
    res = block.display_name
    if res_type == "aws_kms_key":
        spec_attr = block.get_attr("customer_master_key_spec") or block.get_attr("key_spec")
        spec_val = str(unwrap_value(spec_attr.value) or "SYMMETRIC_DEFAULT").strip().upper() if spec_attr else "SYMMETRIC_DEFAULT"
        if spec_val in QUANTUM_VULNERABLE_AWS_KMS_SPECS:
            findings.append(
                Finding(
                    rule_id="PQC003",
                    severity="warning",
                    message=f"AWS KMS key uses quantum-vulnerable spec '{spec_val}' below CNSA 2.0 / NIST FIPS 203-204 guidance.",
                    path=path,
                    line=spec_attr.line if spec_attr else block.line,
                    resource=res,
                )
            )
        if spec_val == "SYMMETRIC_DEFAULT":
            rot = block.get_attr("enable_key_rotation")
            if rot is None or unwrap_value(rot.value) is not True:
                findings.append(
                    Finding(
                        rule_id="IAC011",
                        severity="warning",
                        message="AWS KMS symmetric key does not enable automatic key rotation (enable_key_rotation = true).",
                        path=path,
                        line=rot.line if rot else block.line,
                        resource=res,
                    )
                )

    elif res_type == "google_kms_crypto_key":
        rot = block.get_attr("rotation_period")
        if rot is None or not str(unwrap_value(rot.value) or "").strip():
            findings.append(
                Finding(
                    rule_id="IAC011",
                    severity="warning",
                    message="GCP KMS crypto key does not configure rotation_period.",
                    path=path,
                    line=block.line,
                    resource=res,
                )
            )
        for vt in block.get_blocks("version_template"):
            alg = vt.get_attr("algorithm")
            if alg:
                alg_val = str(unwrap_value(alg.value) or "").strip().upper()
                if alg_val in QUANTUM_VULNERABLE_GCP_KMS_ALGORITHMS:
                    findings.append(
                        Finding(
                            rule_id="PQC003",
                            severity="warning",
                            message=f"GCP KMS key uses quantum-vulnerable algorithm '{alg_val}' (NIST FIPS 203-204 / CNSA 2.0).",
                            path=path,
                            line=alg.line,
                            resource=res,
                        )
                    )

    elif res_type == "azurerm_key_vault_key":
        kt = block.get_attr("key_type")
        ks = block.get_attr("key_size")
        curve = block.get_attr("curve")
        kt_val = str(unwrap_value(kt.value) or "").strip().upper() if kt else ""
        ks_val = unwrap_value(ks.value) if ks else None
        curve_val = str(unwrap_value(curve.value) or "").strip().upper() if curve else ""
        if (kt_val in ("RSA", "RSA-HSM") and isinstance(ks_val, int) and ks_val <= 2048) or curve_val in ("P-256", "P-256K"):
            findings.append(
                Finding(
                    rule_id="PQC003",
                    severity="warning",
                    message=f"Azure Key Vault key uses quantum-vulnerable parameters ({kt_val} {ks_val or curve_val}) below CNSA 2.0 guidance.",
                    path=path,
                    line=(ks or curve or kt or block).line,
                    resource=res,
                )
            )
        if not block.get_blocks("rotation_policy"):
            findings.append(
                Finding(
                    rule_id="IAC011",
                    severity="warning",
                    message="Azure Key Vault key does not define a rotation_policy block.",
                    path=path,
                    line=block.line,
                    resource=res,
                )
            )


def _check_iac014(block: HclBlock, res_type: str, path: str, findings: list[Finding]) -> None:
    """IAC014: Unencrypted EBS volume or EC2 block device (missing encrypted = true)."""
    res = block.display_name
    if res_type == "aws_ebs_volume":
        enc = block.get_attr("encrypted")
        if enc is None:
            findings.append(
                Finding(
                    rule_id="IAC014",
                    severity="error",
                    message="aws_ebs_volume does not explicitly set encrypted = true.",
                    path=path,
                    line=block.line,
                    resource=res,
                )
            )
    elif res_type == "aws_instance":
        for bd_name in ("root_block_device", "ebs_block_device"):
            for bd in block.get_blocks(bd_name):
                enc = bd.get_attr("encrypted")
                if enc is None:
                    findings.append(
                        Finding(
                            rule_id="IAC014",
                            severity="error",
                            message=f"aws_instance {bd_name} does not explicitly set encrypted = true.",
                            path=path,
                            line=bd.line,
                            resource=res,
                        )
                    )


def _check_iac015(block: HclBlock, res_type: str, path: str, findings: list[Finding]) -> None:
    """IAC015: Subnet auto-assigns public IPs or default Security Group allows traffic."""
    res = block.display_name
    if res_type == "aws_subnet":
        mp = block.get_attr("map_public_ip_on_launch")
        if mp and unwrap_value(mp.value) is True:
            findings.append(
                Finding(
                    rule_id="IAC015",
                    severity="warning",
                    message="aws_subnet enables map_public_ip_on_launch = true.",
                    path=path,
                    line=mp.line,
                    resource=res,
                )
            )
    elif res_type == "aws_default_security_group":
        if block.get_blocks("ingress") or block.get_blocks("egress"):
            findings.append(
                Finding(
                    rule_id="IAC015",
                    severity="warning",
                    message="aws_default_security_group defines ingress or egress rules; default security groups should restrict all traffic.",
                    path=path,
                    line=block.line,
                    resource=res,
                )
            )


def _check_iac016(block: HclBlock, res_type: str, path: str, findings: list[Finding]) -> None:
    """IAC016: RDS backup retention disabled or deletion protection disabled."""
    if res_type not in ("aws_db_instance", "aws_rds_cluster"):
        return
    res = block.display_name
    brp = block.get_attr("backup_retention_period")
    if brp is not None and unwrap_value(brp.value) == 0:
        findings.append(
            Finding(
                rule_id="IAC016",
                severity="warning",
                message=f"{res_type} disables automated backups (backup_retention_period = 0).",
                path=path,
                line=brp.line,
                resource=res,
            )
        )
    dp = block.get_attr("deletion_protection")
    if dp is not None and unwrap_value(dp.value) is False:
        findings.append(
            Finding(
                rule_id="IAC016",
                severity="warning",
                message=f"{res_type} explicitly disables deletion_protection.",
                path=path,
                line=dp.line,
                resource=res,
            )
        )


def _check_iac017(block: HclBlock, res_type: str, path: str, findings: list[Finding]) -> None:
    """IAC017: CloudTrail multi-region, logging, or log validation disabled."""
    if res_type != "aws_cloudtrail":
        return
    res = block.display_name
    for attr_name, desc in (
        ("is_multi_region_trail", "is_multi_region_trail = true"),
        ("enable_log_file_validation", "enable_log_file_validation = true"),
    ):
        a = block.get_attr(attr_name)
        if a is None or unwrap_value(a.value) is not True:
            findings.append(
                Finding(
                    rule_id="IAC017",
                    severity="error",
                    message=f"aws_cloudtrail does not enforce {desc}.",
                    path=path,
                    line=a.line if a else block.line,
                    resource=res,
                )
            )
    en = block.get_attr("enable_logging")
    if en is not None and unwrap_value(en.value) is False:
        findings.append(
            Finding(
                rule_id="IAC017",
                severity="error",
                message="aws_cloudtrail disables logging (enable_logging = false).",
                path=path,
                line=en.line,
                resource=res,
            )
        )


def _check_iac018(block: HclBlock, res_type: str, path: str, findings: list[Finding]) -> None:
    """IAC018: CloudWatch Log Group, SNS topic, or SQS queue missing KMS encryption."""
    res = block.display_name
    if res_type == "aws_cloudwatch_log_group":
        if block.get_attr("kms_key_id") is None:
            findings.append(
                Finding(
                    rule_id="IAC018",
                    severity="warning",
                    message="aws_cloudwatch_log_group is missing kms_key_id for KMS encryption at rest.",
                    path=path,
                    line=block.line,
                    resource=res,
                )
            )
    elif res_type == "aws_sns_topic":
        if block.get_attr("kms_master_key_id") is None:
            findings.append(
                Finding(
                    rule_id="IAC018",
                    severity="warning",
                    message="aws_sns_topic is missing kms_master_key_id for KMS encryption at rest.",
                    path=path,
                    line=block.line,
                    resource=res,
                )
            )
    elif res_type == "aws_sqs_queue":
        kms = block.get_attr("kms_master_key_id")
        sse = block.get_attr("sqs_managed_sse_enabled")
        if kms is None and not (sse and unwrap_value(sse.value) is True):
            findings.append(
                Finding(
                    rule_id="IAC018",
                    severity="warning",
                    message="aws_sqs_queue is missing kms_master_key_id (or sqs_managed_sse_enabled = true).",
                    path=path,
                    line=block.line,
                    resource=res,
                )
            )


def _check_iac019(block: HclBlock, res_type: str, path: str, findings: list[Finding]) -> None:
    """IAC019: Lambda Function URL or API Gateway without authentication."""
    res = block.display_name
    if res_type == "aws_lambda_function_url":
        auth = block.get_attr("authorization_type")
        if auth and str(unwrap_value(auth.value) or "").strip().upper() == "NONE":
            findings.append(
                Finding(
                    rule_id="IAC019",
                    severity="error",
                    message="aws_lambda_function_url allows unauthenticated invocation (authorization_type = \"NONE\").",
                    path=path,
                    line=auth.line,
                    resource=res,
                )
            )
    elif res_type == "aws_api_gateway_method":
        auth = block.get_attr("authorization")
        method = block.get_attr("http_method")
        m_val = str(unwrap_value(method.value) or "").strip().upper() if method else ""
        if auth and str(unwrap_value(auth.value) or "").strip().upper() == "NONE" and m_val != "OPTIONS":
            findings.append(
                Finding(
                    rule_id="IAC019",
                    severity="error",
                    message=f"aws_api_gateway_method ({m_val or 'ANY'}) allows unauthenticated access (authorization = \"NONE\").",
                    path=path,
                    line=auth.line,
                    resource=res,
                )
            )


def _check_iac020(block: HclBlock, res_type: str, path: str, findings: list[Finding]) -> None:
    """IAC020: ECR repository mutable image tags or scan_on_push disabled."""
    if res_type != "aws_ecr_repository":
        return
    res = block.display_name
    mut = block.get_attr("image_tag_mutability")
    if mut is None or str(unwrap_value(mut.value) or "").strip().upper() != "IMMUTABLE":
        findings.append(
            Finding(
                rule_id="IAC020",
                severity="warning",
                message="aws_ecr_repository does not enforce image_tag_mutability = \"IMMUTABLE\".",
                path=path,
                line=mut.line if mut else block.line,
                resource=res,
            )
        )
    scan_blocks = block.get_blocks("image_scanning_configuration")
    if not scan_blocks or not any(
        sb.get_attr("scan_on_push") and unwrap_value(sb.get_attr("scan_on_push").value) is True
        for sb in scan_blocks
    ):
        findings.append(
            Finding(
                rule_id="IAC020",
                severity="warning",
                message="aws_ecr_repository does not enable image_scanning_configuration.scan_on_push = true.",
                path=path,
                line=scan_blocks[0].line if scan_blocks else block.line,
                resource=res,
            )
        )


def _check_iac021(block: HclBlock, res_type: str, path: str, findings: list[Finding]) -> None:
    """IAC021: IAM role trust policy allows wildcard Principal without Condition."""
    if res_type != "aws_iam_role":
        return
    arp = block.get_attr("assume_role_policy")
    if not arp:
        return
    policy = extract_json_policy(arp.value)
    if not isinstance(policy, dict):
        return
    stmts = policy.get("Statement")
    if isinstance(stmts, dict):
        stmts = [stmts]
    if not isinstance(stmts, list):
        return
    for st in stmts:
        if not isinstance(st, dict):
            continue
        if str(st.get("Effect") or "Allow").lower() != "allow":
            continue
        if st.get("Condition"):
            continue
        principal = st.get("Principal")
        is_wild = False
        if principal == "*":
            is_wild = True
        elif isinstance(principal, dict):
            for pv in principal.values():
                if pv == "*" or (isinstance(pv, list) and "*" in pv):
                    is_wild = True
        if is_wild:
            findings.append(
                Finding(
                    rule_id="IAC021",
                    severity="error",
                    message="IAM role assume_role_policy allows wildcard Principal '*' without a restricting Condition.",
                    path=path,
                    line=arp.line,
                    resource=block.display_name,
                )
            )


def _check_iac022(block: HclBlock, res_type: str, path: str, findings: list[Finding]) -> None:
    """IAC022: EKS cluster missing control plane logging or secrets encryption."""
    if res_type != "aws_eks_cluster":
        return
    # Only evaluate full cluster definitions (with name or explicit log/encryption attrs) so minimal vpc_config snippets stay clean
    logs = block.get_attr("enabled_cluster_log_types")
    enc = block.get_blocks("encryption_config")
    has_name = block.get_attr("name") is not None
    if logs is not None:
        if not _as_str_list(logs.value):
            findings.append(
                Finding(
                    rule_id="IAC022",
                    severity="warning",
                    message="EKS cluster enabled_cluster_log_types is empty; enable control plane audit/api logging.",
                    path=path,
                    line=logs.line,
                    resource=block.display_name,
                )
            )
    elif has_name:
        findings.append(
            Finding(
                rule_id="IAC022",
                severity="warning",
                message="EKS cluster does not configure enabled_cluster_log_types for control plane logging.",
                path=path,
                line=block.line,
                resource=block.display_name,
            )
        )
    if has_name and not enc:
        findings.append(
            Finding(
                rule_id="IAC022",
                severity="warning",
                message="EKS cluster does not configure encryption_config for Kubernetes secrets.",
                path=path,
                line=block.line,
                resource=block.display_name,
            )
        )


def _check_iac023(block: HclBlock, path: str, findings: list[Finding]) -> None:
    """IAC023: Terraform S3 backend missing encrypt = true."""
    if block.block_type != "terraform":
        return
    for be in block.get_blocks("backend"):
        if be.labels and be.labels[0] == "s3":
            enc = be.get_attr("encrypt")
            if enc is None or unwrap_value(enc.value) is not True:
                findings.append(
                    Finding(
                        rule_id="IAC023",
                        severity="warning",
                        message="Terraform S3 backend does not set encrypt = true for state file encryption.",
                        path=path,
                        line=enc.line if enc else be.line,
                        resource="terraform.backend.s3",
                    )
                )


def _check_iac024(block: HclBlock, res_type: str, path: str, findings: list[Finding]) -> None:
    """IAC024: CloudFront distribution permits plaintext HTTP."""
    if res_type != "aws_cloudfront_distribution":
        return
    res = block.display_name
    for cb_name in ("default_cache_behavior", "ordered_cache_behavior"):
        for cb in block.get_blocks(cb_name):
            vpp = cb.get_attr("viewer_protocol_policy")
            if vpp and str(unwrap_value(vpp.value) or "").strip().lower() == "allow-all":
                findings.append(
                    Finding(
                        rule_id="IAC024",
                        severity="error",
                        message=f"CloudFront {cb_name} sets viewer_protocol_policy = \"allow-all\" (permits plaintext HTTP).",
                        path=path,
                        line=vpp.line,
                        resource=res,
                    )
                )
    for orig in block.get_blocks("origin"):
        for coc in orig.get_blocks("custom_origin_config"):
            opp = coc.get_attr("origin_protocol_policy")
            if opp and str(unwrap_value(opp.value) or "").strip().lower() == "http-only":
                findings.append(
                    Finding(
                        rule_id="IAC024",
                        severity="error",
                        message="CloudFront origin sets origin_protocol_policy = \"http-only\" (unencrypted origin traffic).",
                        path=path,
                        line=opp.line,
                        resource=res,
                    )
                )


def _check_pqc_hcl(block: HclBlock, res_type: str, path: str, findings: list[Finding]) -> None:
    """PQC001 (pre-TLS-1.3 policies) and PQC004 (tls_private_key RSA-2048/P-256) on HCL resources."""
    res = block.display_name
    if res_type == "tls_private_key":
        alg = block.get_attr("algorithm")
        alg_val = str(unwrap_value(alg.value) or "").strip().upper() if alg else ""
        if alg_val == "RSA":
            bits = block.get_attr("rsa_bits")
            bits_val = unwrap_value(bits.value) if bits else 2048
            if isinstance(bits_val, int) and bits_val <= 2048:
                findings.append(
                    Finding(
                        rule_id="PQC004",
                        severity="info",
                        message=f"tls_private_key generates classical RSA-{bits_val} key (NIST FIPS 204 / CNSA 2.0).",
                        path=path,
                        line=(bits or alg or block).line,
                        resource=res,
                    )
                )
        elif alg_val == "ECDSA":
            curve = block.get_attr("ecdsa_curve")
            curve_val = str(unwrap_value(curve.value) or "P224").strip().upper() if curve else "P224"
            if curve_val in ("P224", "P256"):
                findings.append(
                    Finding(
                        rule_id="PQC004",
                        severity="info",
                        message=f"tls_private_key generates classical ECDSA {curve_val} key below CNSA 2.0 guidance (NIST FIPS 204).",
                        path=path,
                        line=(curve or alg or block).line,
                        resource=res,
                    )
                )

    def _walk_tls(b: HclBlock) -> None:
        for attr in b.attributes.values():
            if attr.name in WEAK_TLS_ATTRS or attr.name == "minimum_protocol_version":
                val = unwrap_value(attr.value)
                if isinstance(val, str) and not _WEAK_TLS_RE.search(val) and is_pqc_vulnerable_tls_policy(val):
                    findings.append(
                        Finding(
                            rule_id="PQC001",
                            severity="info",
                            message=f"TLS policy {attr.name} = '{val}' does not enforce TLS 1.3 minimum / post-quantum readiness (NIST FIPS 203 / CNSA 2.0).",
                            path=path,
                            line=attr.line,
                            resource=res,
                        )
                    )
        for sub in b.blocks:
            _walk_tls(sub)

    _walk_tls(block)


def _check_s3_cross_resource(hcl_file: HclFile, path: str, findings: list[Finding]) -> None:
    """IAC012 (missing S3 Public Access Block) and IAC013 (missing S3 encryption / disabled versioning)."""
    s3_buckets: list[HclBlock] = []
    pab_targets: set[str] = set()
    sse_targets: set[str] = set()

    for block in hcl_file.blocks:
        if block.block_type != "resource" or not block.labels:
            continue
        rt = block.labels[0]
        if rt == "aws_s3_bucket":
            s3_buckets.append(block)
            if block.get_blocks("server_side_encryption_configuration"):
                if len(block.labels) >= 2:
                    sse_targets.add(block.labels[1])
                b_attr = block.get_attr("bucket")
                if b_attr and isinstance(unwrap_value(b_attr.value), str):
                    sse_targets.add(str(unwrap_value(b_attr.value)))
        elif rt == "aws_s3_bucket_public_access_block":
            b_attr = block.get_attr("bucket")
            if b_attr:
                raw_b = str(unwrap_value(b_attr.value) or "")
                pab_targets.add(raw_b)
                for part in raw_b.split("."):
                    pab_targets.add(part)
        elif rt == "aws_s3_bucket_server_side_encryption_configuration":
            b_attr = block.get_attr("bucket")
            if b_attr:
                raw_b = str(unwrap_value(b_attr.value) or "")
                sse_targets.add(raw_b)
                for part in raw_b.split("."):
                    sse_targets.add(part)
        elif rt == "aws_s3_bucket_versioning":
            for vc in block.get_blocks("versioning_configuration"):
                st = vc.get_attr("status")
                if st and str(unwrap_value(st.value) or "").strip().lower() in ("disabled", "suspended"):
                    findings.append(
                        Finding(
                            rule_id="IAC013",
                            severity="warning",
                            message=f"S3 bucket versioning is {unwrap_value(st.value)}.",
                            path=path,
                            line=st.line,
                            resource=block.display_name,
                        )
                    )

    for bucket in s3_buckets:
        b_label = bucket.labels[1] if len(bucket.labels) >= 2 else ""
        b_name_attr = bucket.get_attr("bucket")
        b_name = str(unwrap_value(b_name_attr.value) or "") if b_name_attr else ""
        keys = {k for k in (b_label, b_name, f"aws_s3_bucket.{b_label}.id", f"aws_s3_bucket.{b_label}.bucket") if k}
        if not (keys & pab_targets):
            findings.append(
                Finding(
                    rule_id="IAC012",
                    severity="error",
                    message=f"S3 bucket '{b_label or b_name}' has no companion aws_s3_bucket_public_access_block resource.",
                    path=path,
                    line=bucket.line,
                    resource=bucket.display_name,
                )
            )
        if not (keys & sse_targets):
            findings.append(
                Finding(
                    rule_id="IAC013",
                    severity="warning",
                    message=f"S3 bucket '{b_label or b_name}' has no server-side encryption configuration.",
                    path=path,
                    line=bucket.line,
                    resource=bucket.display_name,
                )
            )


def audit_hcl_file(hcl_file: HclFile, path: str) -> list[Finding]:
    findings: list[Finding] = []
    # Top-level .tfvars attributes (IAC006)
    _check_iac006_attrs(hcl_file.attributes, "tfvars", path, findings)

    for block in hcl_file.blocks:
        res_type = block.labels[0] if block.block_type in ("resource", "data") and block.labels else ""
        if block.block_type == "resource":
            _check_iac001(block, res_type, path, findings)
            _check_iac002(block, res_type, path, findings)
            _check_iac003(block, path, findings)
            _check_iac004(block, res_type, path, findings)
            _check_iac005(block, res_type, path, findings)
            _check_iac007(block, res_type, path, findings)
            _check_iac008(block, res_type, path, findings)
            _check_iac009(block, res_type, path, findings)
            _check_iac010(block, res_type, path, findings)
            _check_iac011_and_pqc003(block, res_type, path, findings)
            _check_iac014(block, res_type, path, findings)
            _check_iac015(block, res_type, path, findings)
            _check_iac016(block, res_type, path, findings)
            _check_iac017(block, res_type, path, findings)
            _check_iac018(block, res_type, path, findings)
            _check_iac019(block, res_type, path, findings)
            _check_iac020(block, res_type, path, findings)
            _check_iac021(block, res_type, path, findings)
            _check_iac022(block, res_type, path, findings)
            _check_iac024(block, res_type, path, findings)
            _check_pqc_hcl(block, res_type, path, findings)
        elif block.block_type == "data":
            _check_iac004(block, res_type, path, findings)
        elif block.block_type == "module":
            _check_iac008(block, "", path, findings)
        elif block.block_type == "terraform":
            _check_iac023(block, path, findings)
        _check_iac006_block(block, path, findings)

    _check_s3_cross_resource(hcl_file, path, findings)
    return findings
