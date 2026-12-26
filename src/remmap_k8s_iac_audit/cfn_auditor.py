"""Offline AWS CloudFormation YAML/JSON security & PQC auditor."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from .iac_auditor import (
    OPEN_CIDRS,
    PUBLIC_S3_ACLS,
    _WEAK_TLS_RE,
    _is_secret_attr_name,
    _port_range_is_risky,
)
from .pqc_checks import QUANTUM_VULNERABLE_AWS_KMS_SPECS, is_pqc_vulnerable_tls_policy
from .rules import Finding
from .yaml_parser import LineDict, LineList

_STATEFUL_CFN_TYPES = {
    "AWS::RDS::DBInstance",
    "AWS::RDS::DBCluster",
    "AWS::S3::Bucket",
    "AWS::DynamoDB::Table",
    "AWS::KMS::Key",
}

_CFN_INTRINSIC_RE = re.compile(r"^!(?:Ref|Sub|GetAtt|ImportValue|FindInMap|Join|If|Select)\b")


def is_cloudformation_doc(doc: Any, filename: str = "") -> bool:
    if not isinstance(doc, dict):
        return False
    if "AWSTemplateFormatVersion" in doc:
        return True
    res = doc.get("Resources")
    if isinstance(res, dict) and any(
        isinstance(v, dict) and str(v.get("Type") or "").startswith("AWS::")
        for v in res.values()
    ):
        return True
    if Path(filename).suffix.lower() == ".template" and isinstance(res, dict):
        return True
    return False


def _line_of(obj: Any, key: str | None = None, default: int = 1) -> int:
    if isinstance(obj, LineDict):
        return obj.key_line(key, obj.line) if key else obj.line
    if isinstance(obj, LineList):
        return obj.line
    return default


def _is_cfn_secret_name(name: str) -> bool:
    snake = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name)
    return _is_secret_attr_name(snake)


def _is_literal_secret(val: Any) -> bool:
    if not isinstance(val, str):
        return False
    s = val.strip()
    if not s or _CFN_INTRINSIC_RE.match(s) or s.startswith("{{resolve:"):
        return False
    return True


def _check_iam_policy_doc(
    pol: Any,
    path: str,
    line: int,
    resource: str,
    findings: list[Finding],
    *,
    is_trust: bool = False,
) -> None:
    if not isinstance(pol, dict):
        return
    stmts = pol.get("Statement")
    if isinstance(stmts, dict):
        stmts = [stmts]
    if not isinstance(stmts, list):
        return
    for st in stmts:
        if not isinstance(st, dict):
            continue
        if str(st.get("Effect") or "Allow").lower() != "allow":
            continue
        if is_trust:
            if st.get("Condition"):
                continue
            principal = st.get("Principal")
            wild = principal == "*" or (
                isinstance(principal, dict)
                and any(pv == "*" or (isinstance(pv, list) and "*" in pv) for pv in principal.values())
            )
            if wild:
                findings.append(
                    Finding(
                        rule_id="IAC021",
                        severity="error",
                        message="CloudFormation IAM Role AssumeRolePolicyDocument allows wildcard Principal '*' without Condition.",
                        path=path,
                        line=_line_of(st, "Principal", line),
                        resource=resource,
                    )
                )
        else:
            actions = st.get("Action")
            resources = st.get("Resource")
            act_list = actions if isinstance(actions, list) else ([actions] if isinstance(actions, str) else [])
            res_list = resources if isinstance(resources, list) else ([resources] if isinstance(resources, str) else [])
            if any(str(a).strip() == "*" for a in act_list) and any(str(r).strip() == "*" for r in res_list):
                findings.append(
                    Finding(
                        rule_id="IAC004",
                        severity="error",
                        message="CloudFormation IAM policy grants wildcard Action '*' on Resource '*'.",
                        path=path,
                        line=_line_of(st, "Action", line),
                        resource=resource,
                    )
                )


def audit_cloudformation(doc: Any, path: str) -> list[Finding]:
    """Audit an AWS CloudFormation template (YAML or JSON) offline."""
    if not isinstance(doc, dict):
        return []
    findings: list[Finding] = []
    root_line = _line_of(doc, None, 1)

    # 1. Parameters (CFN001)
    params = doc.get("Parameters")
    if isinstance(params, dict):
        for pname, pdef in params.items():
            if not isinstance(pdef, dict):
                continue
            if not _is_cfn_secret_name(str(pname)):
                continue
            p_line = _line_of(params, str(pname), root_line)
            if pdef.get("NoEcho") is not True:
                findings.append(
                    Finding(
                        rule_id="CFN001",
                        severity="error",
                        message=f"CloudFormation secret parameter '{pname}' does not set NoEcho: true.",
                        path=path,
                        line=_line_of(pdef, "NoEcho", p_line),
                        resource=f"Parameters.{pname}",
                    )
                )
            if _is_literal_secret(pdef.get("Default")):
                findings.append(
                    Finding(
                        rule_id="CFN001",
                        severity="error",
                        message=f"CloudFormation secret parameter '{pname}' defines a hardcoded literal Default value.",
                        path=path,
                        line=_line_of(pdef, "Default", p_line),
                        resource=f"Parameters.{pname}",
                    )
                )

    # 2. Resources
    resources = doc.get("Resources")
    if not isinstance(resources, dict):
        return findings

    for logical_id, rdef in resources.items():
        if not isinstance(rdef, dict):
            continue
        rtype = str(rdef.get("Type") or "")
        props = rdef.get("Properties") if isinstance(rdef.get("Properties"), dict) else {}
        r_line = _line_of(resources, str(logical_id), root_line)
        res = f"{rtype}/{logical_id}"

        # CFN002: DeletionPolicy: Delete on stateful resources
        if rtype in _STATEFUL_CFN_TYPES:
            dp = rdef.get("DeletionPolicy")
            if isinstance(dp, str) and dp.strip().lower() == "delete":
                findings.append(
                    Finding(
                        rule_id="CFN002",
                        severity="warning",
                        message=f"Stateful CloudFormation resource {res} explicitly sets DeletionPolicy: Delete.",
                        path=path,
                        line=_line_of(rdef, "DeletionPolicy", r_line),
                        resource=res,
                    )
                )

        # Hardcoded secret properties (IAC006)
        for pk, pv in props.items():
            if _is_cfn_secret_name(str(pk)) and _is_literal_secret(pv):
                findings.append(
                    Finding(
                        rule_id="IAC006",
                        severity="error",
                        message=f"CloudFormation resource {res} sets hardcoded credential in property '{pk}'.",
                        path=path,
                        line=_line_of(props, str(pk), r_line),
                        resource=res,
                    )
                )

        # SecurityGroup / SecurityGroupIngress (IAC001)
        if rtype == "AWS::EC2::SecurityGroup":
            ing_list = props.get("SecurityGroupIngress")
            if isinstance(ing_list, list):
                for rule in ing_list:
                    if not isinstance(rule, dict):
                        continue
                    cidr = str(rule.get("CidrIp") or rule.get("CidrIpv6") or "").strip()
                    if cidr.lower() in OPEN_CIDRS and _port_range_is_risky(
                        rule.get("FromPort"), rule.get("ToPort"), rule.get("IpProtocol")
                    ):
                        findings.append(
                            Finding(
                                rule_id="IAC001",
                                severity="error",
                                message=f"SecurityGroup ingress allows unrestricted '{cidr}' on sensitive/all ports ({rule.get('FromPort')}-{rule.get('ToPort')}).",
                                path=path,
                                line=_line_of(rule, "CidrIp", _line_of(rule, "CidrIpv6", r_line)),
                                resource=res,
                            )
                        )
        elif rtype == "AWS::EC2::SecurityGroupIngress":
            cidr = str(props.get("CidrIp") or props.get("CidrIpv6") or "").strip()
            if cidr.lower() in OPEN_CIDRS and _port_range_is_risky(
                props.get("FromPort"), props.get("ToPort"), props.get("IpProtocol")
            ):
                findings.append(
                    Finding(
                        rule_id="IAC001",
                        severity="error",
                        message=f"SecurityGroupIngress allows unrestricted '{cidr}' on sensitive/all ports.",
                        path=path,
                        line=_line_of(props, "CidrIp", r_line),
                        resource=res,
                    )
                )

        # S3 Bucket (IAC002, IAC012, IAC013)
        elif rtype == "AWS::S3::Bucket":
            acl = str(props.get("AccessControl") or "").strip().lower()
            if acl in PUBLIC_S3_ACLS or acl in ("publicread", "publicreadwrite", "authenticatedread"):
                findings.append(
                    Finding(
                        rule_id="IAC002",
                        severity="error",
                        message=f"S3 bucket uses public AccessControl '{props.get('AccessControl')}'.",
                        path=path,
                        line=_line_of(props, "AccessControl", r_line),
                        resource=res,
                    )
                )
            pab = props.get("PublicAccessBlockConfiguration")
            pab_flags = ("BlockPublicAcls", "BlockPublicPolicy", "IgnorePublicAcls", "RestrictPublicBuckets")
            if not isinstance(pab, dict) or not all(pab.get(k) is True for k in pab_flags):
                findings.append(
                    Finding(
                        rule_id="IAC012",
                        severity="error",
                        message="S3 bucket is missing a complete PublicAccessBlockConfiguration (all 4 flags must be true).",
                        path=path,
                        line=_line_of(props, "PublicAccessBlockConfiguration", r_line),
                        resource=res,
                    )
                )
            if not isinstance(props.get("BucketEncryption"), dict):
                findings.append(
                    Finding(
                        rule_id="IAC013",
                        severity="warning",
                        message="S3 bucket does not configure BucketEncryption.",
                        path=path,
                        line=r_line,
                        resource=res,
                    )
                )
            vc = props.get("VersioningConfiguration")
            if isinstance(vc, dict) and str(vc.get("Status") or "").strip().lower() in ("suspended", "disabled"):
                findings.append(
                    Finding(
                        rule_id="IAC013",
                        severity="warning",
                        message=f"S3 bucket VersioningConfiguration Status is '{vc.get('Status')}'.",
                        path=path,
                        line=_line_of(vc, "Status", r_line),
                        resource=res,
                    )
                )

        # EC2 Instance / LaunchTemplate (IAC009, IAC014)
        elif rtype == "AWS::EC2::Instance":
            mo = props.get("MetadataOptions")
            if not isinstance(mo, dict) or str(mo.get("HttpTokens") or "").strip().lower() != "required":
                findings.append(
                    Finding(
                        rule_id="IAC009",
                        severity="error",
                        message="EC2 Instance does not enforce MetadataOptions.HttpTokens: required (IMDSv2).",
                        path=path,
                        line=_line_of(props, "MetadataOptions", r_line),
                        resource=res,
                    )
                )
            bdms = props.get("BlockDeviceMappings")
            if isinstance(bdms, list):
                for bdm in bdms:
                    if isinstance(bdm, dict) and isinstance(bdm.get("Ebs"), dict):
                        if bdm["Ebs"].get("Encrypted") is not True:
                            findings.append(
                                Finding(
                                    rule_id="IAC014",
                                    severity="error",
                                    message="EC2 Instance EBS block device does not set Encrypted: true.",
                                    path=path,
                                    line=_line_of(bdm["Ebs"], "Encrypted", r_line),
                                    resource=res,
                                )
                            )
        elif rtype == "AWS::EC2::LaunchTemplate":
            ltd = props.get("LaunchTemplateData") if isinstance(props.get("LaunchTemplateData"), dict) else {}
            mo = ltd.get("MetadataOptions")
            if not isinstance(mo, dict) or str(mo.get("HttpTokens") or "").strip().lower() != "required":
                findings.append(
                    Finding(
                        rule_id="IAC009",
                        severity="error",
                        message="EC2 LaunchTemplate does not enforce MetadataOptions.HttpTokens: required (IMDSv2).",
                        path=path,
                        line=_line_of(ltd, "MetadataOptions", r_line),
                        resource=res,
                    )
                )
        elif rtype == "AWS::EC2::Volume":
            if props.get("Encrypted") is not True:
                findings.append(
                    Finding(
                        rule_id="IAC014",
                        severity="error",
                        message="EBS Volume does not set Encrypted: true.",
                        path=path,
                        line=_line_of(props, "Encrypted", r_line),
                        resource=res,
                    )
                )
        elif rtype == "AWS::EC2::Subnet":
            if props.get("MapPublicIpOnLaunch") is True:
                findings.append(
                    Finding(
                        rule_id="IAC015",
                        severity="warning",
                        message="Subnet enables MapPublicIpOnLaunch: true.",
                        path=path,
                        line=_line_of(props, "MapPublicIpOnLaunch", r_line),
                        resource=res,
                    )
                )

        # RDS (IAC003, IAC005, IAC016)
        elif rtype in ("AWS::RDS::DBInstance", "AWS::RDS::DBCluster"):
            if props.get("StorageEncrypted") is not True:
                findings.append(
                    Finding(
                        rule_id="IAC003",
                        severity="error",
                        message=f"{rtype} does not set StorageEncrypted: true.",
                        path=path,
                        line=_line_of(props, "StorageEncrypted", r_line),
                        resource=res,
                    )
                )
            if props.get("PubliclyAccessible") is True:
                findings.append(
                    Finding(
                        rule_id="IAC005",
                        severity="error",
                        message=f"{rtype} sets PubliclyAccessible: true.",
                        path=path,
                        line=_line_of(props, "PubliclyAccessible", r_line),
                        resource=res,
                    )
                )
            if props.get("BackupRetentionPeriod") == 0:
                findings.append(
                    Finding(
                        rule_id="IAC016",
                        severity="warning",
                        message=f"{rtype} disables backups (BackupRetentionPeriod: 0).",
                        path=path,
                        line=_line_of(props, "BackupRetentionPeriod", r_line),
                        resource=res,
                    )
                )
            if props.get("DeletionProtection") is False:
                findings.append(
                    Finding(
                        rule_id="IAC016",
                        severity="warning",
                        message=f"{rtype} explicitly sets DeletionProtection: false.",
                        path=path,
                        line=_line_of(props, "DeletionProtection", r_line),
                        resource=res,
                    )
                )

        # KMS Key (IAC011, PQC003)
        elif rtype == "AWS::KMS::Key":
            ks = str(props.get("KeySpec") or "SYMMETRIC_DEFAULT").strip().upper()
            if ks in QUANTUM_VULNERABLE_AWS_KMS_SPECS:
                findings.append(
                    Finding(
                        rule_id="PQC003",
                        severity="warning",
                        message=f"CloudFormation KMS Key uses quantum-vulnerable KeySpec '{ks}' (NIST FIPS 203-204 / CNSA 2.0).",
                        path=path,
                        line=_line_of(props, "KeySpec", r_line),
                        resource=res,
                    )
                )
            if ks == "SYMMETRIC_DEFAULT" and props.get("EnableKeyRotation") is not True:
                findings.append(
                    Finding(
                        rule_id="IAC011",
                        severity="warning",
                        message="KMS Key does not enable automatic key rotation (EnableKeyRotation: true).",
                        path=path,
                        line=_line_of(props, "EnableKeyRotation", r_line),
                        resource=res,
                    )
                )

        # IAM (IAC004, IAC021)
        elif rtype in ("AWS::IAM::Policy", "AWS::IAM::ManagedPolicy"):
            _check_iam_policy_doc(props.get("PolicyDocument"), path, r_line, res, findings)
        elif rtype == "AWS::IAM::Role":
            _check_iam_policy_doc(props.get("AssumeRolePolicyDocument"), path, r_line, res, findings, is_trust=True)
            inline_pols = props.get("Policies")
            if isinstance(inline_pols, list):
                for ip in inline_pols:
                    if isinstance(ip, dict):
                        _check_iam_policy_doc(ip.get("PolicyDocument"), path, r_line, res, findings)

        # ELBv2 Listener (IAC007, PQC001)
        elif rtype == "AWS::ElasticLoadBalancingV2::Listener":
            proto = str(props.get("Protocol") or "").strip().upper()
            if proto == "HTTP":
                actions = props.get("DefaultActions")
                has_redirect = isinstance(actions, list) and any(
                    isinstance(a, dict)
                    and str(a.get("Type") or "").lower() == "redirect"
                    and isinstance(a.get("RedirectConfig"), dict)
                    and str(a["RedirectConfig"].get("Protocol") or "").upper() == "HTTPS"
                    for a in actions
                )
                if not has_redirect:
                    findings.append(
                        Finding(
                            rule_id="IAC007",
                            severity="warning",
                            message="ELBv2 Listener uses plaintext HTTP without an HTTPS redirect DefaultAction.",
                            path=path,
                            line=_line_of(props, "Protocol", r_line),
                            resource=res,
                        )
                    )
            ssl_pol = props.get("SslPolicy")
            if isinstance(ssl_pol, str):
                if _WEAK_TLS_RE.search(ssl_pol):
                    findings.append(
                        Finding(
                            rule_id="IAC007",
                            severity="warning",
                            message=f"ELBv2 Listener uses weak SslPolicy '{ssl_pol}'.",
                            path=path,
                            line=_line_of(props, "SslPolicy", r_line),
                            resource=res,
                        )
                    )
                elif is_pqc_vulnerable_tls_policy(ssl_pol):
                    findings.append(
                        Finding(
                            rule_id="PQC001",
                            severity="info",
                            message=f"ELBv2 Listener SslPolicy '{ssl_pol}' is pre-TLS-1.3 / classical-only (NIST FIPS 203 / CNSA 2.0).",
                            path=path,
                            line=_line_of(props, "SslPolicy", r_line),
                            resource=res,
                        )
                    )

        # CloudFront (IAC007, IAC024, PQC001)
        elif rtype == "AWS::CloudFront::Distribution":
            dc = props.get("DistributionConfig") if isinstance(props.get("DistributionConfig"), dict) else {}
            dcb = dc.get("DefaultCacheBehavior") if isinstance(dc.get("DefaultCacheBehavior"), dict) else {}
            if str(dcb.get("ViewerProtocolPolicy") or "").strip().lower() == "allow-all":
                findings.append(
                    Finding(
                        rule_id="IAC024",
                        severity="error",
                        message="CloudFront Distribution sets ViewerProtocolPolicy: allow-all (permits plaintext HTTP).",
                        path=path,
                        line=_line_of(dcb, "ViewerProtocolPolicy", r_line),
                        resource=res,
                    )
                )
            vc = dc.get("ViewerCertificate") if isinstance(dc.get("ViewerCertificate"), dict) else {}
            mpv = vc.get("MinimumProtocolVersion")
            if isinstance(mpv, str):
                if _WEAK_TLS_RE.search(mpv):
                    findings.append(
                        Finding(
                            rule_id="IAC007",
                            severity="warning",
                            message=f"CloudFront uses weak MinimumProtocolVersion '{mpv}'.",
                            path=path,
                            line=_line_of(vc, "MinimumProtocolVersion", r_line),
                            resource=res,
                        )
                    )
                elif is_pqc_vulnerable_tls_policy(mpv):
                    findings.append(
                        Finding(
                            rule_id="PQC001",
                            severity="info",
                            message=f"CloudFront MinimumProtocolVersion '{mpv}' is pre-TLS-1.3 (NIST FIPS 203 / CNSA 2.0).",
                            path=path,
                            line=_line_of(vc, "MinimumProtocolVersion", r_line),
                            resource=res,
                        )
                    )

        # CloudTrail (IAC017)
        elif rtype == "AWS::CloudTrail::Trail":
            if props.get("IsMultiRegionTrail") is not True:
                findings.append(
                    Finding(
                        rule_id="IAC017",
                        severity="error",
                        message="CloudTrail Trail does not set IsMultiRegionTrail: true.",
                        path=path,
                        line=_line_of(props, "IsMultiRegionTrail", r_line),
                        resource=res,
                    )
                )
            if props.get("EnableLogFileValidation") is not True:
                findings.append(
                    Finding(
                        rule_id="IAC017",
                        severity="error",
                        message="CloudTrail Trail does not set EnableLogFileValidation: true.",
                        path=path,
                        line=_line_of(props, "EnableLogFileValidation", r_line),
                        resource=res,
                    )
                )
            if props.get("IsLogging") is False:
                findings.append(
                    Finding(
                        rule_id="IAC017",
                        severity="error",
                        message="CloudTrail Trail sets IsLogging: false.",
                        path=path,
                        line=_line_of(props, "IsLogging", r_line),
                        resource=res,
                    )
                )

        # Logs / SNS / SQS (IAC018)
        elif rtype == "AWS::Logs::LogGroup" and not props.get("KmsKeyId"):
            findings.append(
                Finding(
                    rule_id="IAC018",
                    severity="warning",
                    message="CloudWatch LogGroup is missing KmsKeyId for KMS encryption.",
                    path=path,
                    line=r_line,
                    resource=res,
                )
            )
        elif rtype == "AWS::SNS::Topic" and not props.get("KmsMasterKeyId"):
            findings.append(
                Finding(
                    rule_id="IAC018",
                    severity="warning",
                    message="SNS Topic is missing KmsMasterKeyId for KMS encryption.",
                    path=path,
                    line=r_line,
                    resource=res,
                )
            )
        elif rtype == "AWS::SQS::Queue" and not props.get("KmsMasterKeyId") and props.get("SqsManagedSseEnabled") is not True:
            findings.append(
                Finding(
                    rule_id="IAC018",
                    severity="warning",
                    message="SQS Queue is missing KmsMasterKeyId (or SqsManagedSseEnabled: true).",
                    path=path,
                    line=r_line,
                    resource=res,
                )
            )

        # Lambda URL (IAC019)
        elif rtype == "AWS::Lambda::Url" and str(props.get("AuthType") or "").strip().upper() == "NONE":
            findings.append(
                Finding(
                    rule_id="IAC019",
                    severity="error",
                    message="Lambda Function URL allows unauthenticated access (AuthType: NONE).",
                    path=path,
                    line=_line_of(props, "AuthType", r_line),
                    resource=res,
                )
            )

        # ECR Repository (IAC020)
        elif rtype == "AWS::ECR::Repository":
            if str(props.get("ImageTagMutability") or "").strip().upper() != "IMMUTABLE":
                findings.append(
                    Finding(
                        rule_id="IAC020",
                        severity="warning",
                        message="ECR Repository does not set ImageTagMutability: IMMUTABLE.",
                        path=path,
                        line=_line_of(props, "ImageTagMutability", r_line),
                        resource=res,
                    )
                )
            isc = props.get("ImageScanningConfiguration")
            if not isinstance(isc, dict) or isc.get("ScanOnPush") is not True:
                findings.append(
                    Finding(
                        rule_id="IAC020",
                        severity="warning",
                        message="ECR Repository does not enable ImageScanningConfiguration.ScanOnPush: true.",
                        path=path,
                        line=_line_of(props, "ImageScanningConfiguration", r_line),
                        resource=res,
                    )
                )

    return findings
