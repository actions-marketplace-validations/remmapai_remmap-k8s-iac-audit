"""Rule catalog, finding model, inline suppression, and baseline helpers for remmap-k8s-iac-audit."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

SEVERITIES: tuple[str, ...] = ("error", "warning", "info")
SEVERITY_RANK: dict[str, int] = {s: i for i, s in enumerate(SEVERITIES)}

INLINE_IGNORE_RE = re.compile(r"#\s*remmap:ignore\s+([A-Za-z0-9_,\s-]+)", re.IGNORECASE)

RULES: dict[str, dict[str, Any]] = {
    "K8S000": {
        "title": "Unparsable or rejected configuration file",
        "severity": "error",
        "category": "parser",
        "help": "Fix syntax errors or invalid formatting so the configuration can be audited.",
    },
    "K8S001": {
        "title": "Privileged container",
        "severity": "error",
        "category": "kubernetes",
        "help": "Set securityContext.privileged to false (or omit it) to prevent full host access.",
    },
    "K8S002": {
        "title": "Privilege escalation not disabled",
        "severity": "error",
        "category": "kubernetes",
        "help": "Set securityContext.allowPrivilegeEscalation: false on every container.",
    },
    "K8S003": {
        "title": "Container running as root",
        "severity": "error",
        "category": "kubernetes",
        "help": "Set securityContext.runAsNonRoot: true and a non-zero runAsUser (e.g., 10001).",
    },
    "K8S004": {
        "title": "Host namespace sharing enabled",
        "severity": "error",
        "category": "kubernetes",
        "help": "Disable hostNetwork, hostPID, and hostIPC on pods unless strictly required for node agents.",
    },
    "K8S005": {
        "title": "Dangerous Linux capabilities or missing ALL drop",
        "severity": "error",
        "category": "kubernetes",
        "help": "Drop ALL capabilities (capabilities.drop: [ALL]) and avoid adding dangerous Linux capabilities.",
    },
    "K8S006": {
        "title": "Sensitive hostPath volume mount",
        "severity": "error",
        "category": "kubernetes",
        "help": "Avoid mounting sensitive host paths (such as /, /etc, /proc, /sys, or container runtime sockets); use emptyDir, ConfigMap, Secret, or PVC instead.",
    },
    "K8S007": {
        "title": "Mutable container image tag",
        "severity": "warning",
        "category": "kubernetes",
        "help": "Pin container images to an explicit immutable version tag or @sha256: digest instead of :latest or untagged references.",
    },
    "K8S008": {
        "title": "Writable root filesystem",
        "severity": "warning",
        "category": "kubernetes",
        "help": "Set securityContext.readOnlyRootFilesystem: true and mount writable emptyDir volumes only where needed.",
    },
    "K8S009": {
        "title": "Missing container CPU or memory limits",
        "severity": "warning",
        "category": "kubernetes",
        "help": "Define explicit resources.limits.cpu and resources.limits.memory on every container.",
    },
    "K8S010": {
        "title": "Overbroad RBAC role or cluster-admin binding",
        "severity": "error",
        "category": "kubernetes",
        "help": "Replace wildcard (*) verbs, resources, or apiGroups with least-privilege rules and avoid binding cluster-admin.",
    },
    "K8S011": {
        "title": "Plaintext secret in env or automounted service account token",
        "severity": "error",
        "category": "kubernetes",
        "help": "Reference secrets via valueFrom.secretKeyRef instead of literal env values, and set automountServiceAccountToken: false when API access is not needed.",
    },
    "K8S012": {
        "title": "Unencrypted Ingress or exposed NodePort Service",
        "severity": "warning",
        "category": "kubernetes",
        "help": "Configure spec.tls on Ingress resources and prefer ClusterIP services behind a TLS-terminating Ingress or load balancer instead of NodePort.",
    },
    "K8S013": {
        "title": "Missing default-deny NetworkPolicy for namespace workloads",
        "severity": "warning",
        "category": "kubernetes",
        "help": "Define a default-deny NetworkPolicy (podSelector: {}, policyTypes: [Ingress, Egress]) in each namespace running workloads.",
    },
    "K8S014": {
        "title": "Missing or unconfined seccompProfile",
        "severity": "warning",
        "category": "kubernetes",
        "help": "Set securityContext.seccompProfile.type to RuntimeDefault or Localhost to comply with Pod Security Standards (Restricted).",
    },
    "K8S015": {
        "title": "Non-sensitive hostPath volume violates Pod Security Standards",
        "severity": "warning",
        "category": "kubernetes",
        "help": "Avoid hostPath volumes even for non-system paths; use PersistentVolumeClaim, emptyDir, ConfigMap, or CSI volumes instead.",
    },
    "K8S016": {
        "title": "Container binds hostPort on node network interface",
        "severity": "error",
        "category": "kubernetes",
        "help": "Remove container ports[].hostPort bindings and expose workloads via Kubernetes Service and Ingress/Gateway.",
    },
    "K8S017": {
        "title": "High-risk RBAC permission (secrets read, pods/exec, or impersonate)",
        "severity": "error",
        "category": "kubernetes",
        "help": "Avoid granting broad read access to secrets, create on pods/exec or pods/attach, or impersonate/escalate/bind verbs.",
    },
    "K8S018": {
        "title": "Unsafe procMount or non-safe sysctl configured",
        "severity": "warning",
        "category": "kubernetes",
        "help": "Keep securityContext.procMount at Default and restrict sysctls to Kubernetes-approved safe sysctls.",
    },
    "K8S019": {
        "title": "AppArmor unconfined or privileged SELinux type",
        "severity": "warning",
        "category": "kubernetes",
        "help": "Set appArmorProfile.type to RuntimeDefault/Localhost and avoid spc_t or unconfined_t SELinux types.",
    },
    "K8S020": {
        "title": "Workload uses default namespace or shares process namespace",
        "severity": "warning",
        "category": "kubernetes",
        "help": "Deploy workloads into dedicated namespaces instead of 'default' and disable shareProcessNamespace unless required.",
    },
    "K8S021": {
        "title": "RBAC binding grants access to anonymous or unauthenticated subjects",
        "severity": "error",
        "category": "kubernetes",
        "help": "Remove system:anonymous and system:unauthenticated subjects from RoleBindings and ClusterRoleBindings.",
    },
    "K8S022": {
        "title": "Ingress disables HTTPS redirect or allows plaintext HTTP",
        "severity": "warning",
        "category": "kubernetes",
        "help": "Enable ssl-redirect / force-ssl-redirect on Ingress controllers and avoid exposing unredirected HTTP listeners.",
    },
    "IAC001": {
        "title": "Unrestricted ingress on sensitive or all ports",
        "severity": "error",
        "category": "terraform",
        "help": "Restrict ingress CIDR ranges to trusted networks instead of 0.0.0.0/0 or ::/0 on administrative, database, or all ports.",
    },
    "IAC002": {
        "title": "Public cloud storage bucket or container",
        "severity": "error",
        "category": "terraform",
        "help": "Enforce private bucket ACLs, enable all public-access blocks, and remove allUsers/allAuthenticatedUsers or public container access.",
    },
    "IAC003": {
        "title": "Unencrypted storage, volume, or database",
        "severity": "error",
        "category": "terraform",
        "help": "Enable encryption at rest and HTTPS/TLS in transit on storage buckets, volumes, caches, and databases.",
    },
    "IAC004": {
        "title": "Overbroad IAM policy",
        "severity": "error",
        "category": "terraform",
        "help": "Scope IAM policy statements to specific actions and resource ARNs instead of wildcard (*) permissions or AdministratorAccess.",
    },
    "IAC005": {
        "title": "Publicly accessible database",
        "severity": "error",
        "category": "terraform",
        "help": "Disable public accessibility / public IP assignment on databases and place them in private subnets.",
    },
    "IAC006": {
        "title": "Hardcoded secret or credential in IaC",
        "severity": "error",
        "category": "terraform",
        "help": "Remove literal credentials from .tf/.tfvars files; inject secrets via variables, environment, or a secrets manager.",
    },
    "IAC007": {
        "title": "Plaintext HTTP listener without redirect or weak TLS",
        "severity": "warning",
        "category": "terraform",
        "help": "Redirect HTTP listeners to HTTPS and enforce TLS 1.2 or TLS 1.3 minimum protocol versions.",
    },
    "IAC008": {
        "title": "Public Kubernetes control plane or unpinned remote module",
        "severity": "error",
        "category": "terraform",
        "help": "Restrict Kubernetes API server public_access_cidrs (or disable public endpoint access) and pin remote git:: Terraform modules with ?ref=<tag-or-sha>.",
    },
    "IAC009": {
        "title": "EC2 instance or Launch Template does not enforce IMDSv2",
        "severity": "error",
        "category": "terraform",
        "help": "Set metadata_options { http_tokens = \"required\" } (or HttpTokens: required in CloudFormation) to require IMDSv2 and mitigate SSRF credential theft.",
    },
    "IAC010": {
        "title": "Public RDS or EBS snapshot shared with all accounts",
        "severity": "error",
        "category": "terraform",
        "help": "Remove public ('all') restore/create-volume permissions from RDS and EBS snapshots.",
    },
    "IAC011": {
        "title": "KMS key missing automatic key rotation",
        "severity": "warning",
        "category": "terraform",
        "help": "Enable automatic key rotation (enable_key_rotation = true / EnableKeyRotation: true / rotation_period) on symmetric KMS keys.",
    },
    "IAC012": {
        "title": "S3 bucket missing Public Access Block configuration",
        "severity": "error",
        "category": "terraform",
        "help": "Attach an aws_s3_bucket_public_access_block (or CloudFormation PublicAccessBlockConfiguration) with all four public-access flags set to true.",
    },
    "IAC013": {
        "title": "S3 bucket missing encryption or versioning disabled",
        "severity": "warning",
        "category": "terraform",
        "help": "Configure server-side encryption (AES256 or aws:kms) and avoid disabling bucket versioning on S3 buckets.",
    },
    "IAC014": {
        "title": "Unencrypted EBS volume or EC2 block device",
        "severity": "error",
        "category": "terraform",
        "help": "Set encrypted = true (or Encrypted: true in CloudFormation) on every EBS volume and EC2 root/data block device.",
    },
    "IAC015": {
        "title": "Subnet auto-assigns public IPs or default Security Group allows traffic",
        "severity": "warning",
        "category": "terraform",
        "help": "Disable map_public_ip_on_launch on subnets and remove all ingress/egress rules from aws_default_security_group.",
    },
    "IAC016": {
        "title": "Database backup retention disabled or deletion protection disabled",
        "severity": "warning",
        "category": "terraform",
        "help": "Set backup_retention_period >= 7 and enable deletion_protection on production RDS instances and clusters.",
    },
    "IAC017": {
        "title": "CloudTrail logging disabled, single-region, or log validation off",
        "severity": "error",
        "category": "terraform",
        "help": "Enable multi-region CloudTrail logging (is_multi_region_trail = true, enable_logging = true) and log file integrity validation (enable_log_file_validation = true).",
    },
    "IAC018": {
        "title": "CloudWatch Log Group, SNS topic, or SQS queue missing KMS encryption",
        "severity": "warning",
        "category": "terraform",
        "help": "Configure kms_key_id / kms_master_key_id to encrypt logs and messaging queues at rest with a customer-managed KMS key.",
    },
    "IAC019": {
        "title": "Lambda Function URL or API Gateway method allows unauthenticated access",
        "severity": "error",
        "category": "terraform",
        "help": "Require AWS_IAM, Cognito, or custom authorizer authentication instead of authorization_type = \"NONE\".",
    },
    "IAC020": {
        "title": "ECR repository allows mutable tags or disables scan-on-push",
        "severity": "warning",
        "category": "terraform",
        "help": "Set image_tag_mutability = \"IMMUTABLE\" and image_scanning_configuration { scan_on_push = true } on ECR repositories.",
    },
    "IAC021": {
        "title": "IAM role trust policy allows wildcard Principal without Condition",
        "severity": "error",
        "category": "terraform",
        "help": "Restrict assume_role_policy Principals to specific AWS accounts, services, or federated OIDC providers with strict Condition keys.",
    },
    "IAC022": {
        "title": "EKS cluster missing control plane logging or secrets KMS encryption",
        "severity": "warning",
        "category": "terraform",
        "help": "Enable enabled_cluster_log_types (audit, api, authenticator) and encryption_config for Kubernetes secrets on EKS clusters.",
    },
    "IAC023": {
        "title": "Terraform remote state backend missing encryption",
        "severity": "warning",
        "category": "terraform",
        "help": "Set encrypt = true in Terraform S3 backend blocks so state files containing sensitive attributes are encrypted at rest.",
    },
    "IAC024": {
        "title": "CloudFront distribution permits plaintext HTTP traffic",
        "severity": "error",
        "category": "terraform",
        "help": "Set viewer_protocol_policy to 'redirect-to-https' or 'https-only' and avoid origin_protocol_policy = 'http-only'.",
    },
    "CFN001": {
        "title": "CloudFormation secret parameter missing NoEcho or has literal default",
        "severity": "error",
        "category": "cloudformation",
        "help": "Set NoEcho: true on secret-like CloudFormation Parameters and remove literal Default credential values.",
    },
    "CFN002": {
        "title": "CloudFormation stateful resource has DeletionPolicy set to Delete",
        "severity": "warning",
        "category": "cloudformation",
        "help": "Set DeletionPolicy: Retain or Snapshot on RDS databases, S3 buckets, DynamoDB tables, and KMS keys.",
    },
    "HLM001": {
        "title": "Helm template renders insecure security setting from values.yaml defaults",
        "severity": "warning",
        "category": "helm",
        "help": "Harden default security values in values.yaml and enforce safe fallbacks in Helm templates/*.yaml.",
    },
    "HLM002": {
        "title": "Kustomize uses unpinned remote resource or plaintext secretGenerator literal",
        "severity": "error",
        "category": "kustomize",
        "help": "Pin remote Kustomize bases/resources with ?ref=<tag-or-sha> and avoid embedding literal secrets in secretGenerator.",
    },
    "PQC001": {
        "title": "Quantum-vulnerable TLS policy (TLS < 1.3 or classical-only cipher policy)",
        "severity": "info",
        "category": "pqc",
        "standards": ["NIST FIPS 203 (ML-KEM)", "CNSA 2.0"],
        "help": "Upgrade TLS policies to TLS 1.3 minimum with hybrid post-quantum key exchange (e.g. X25519MLKEM768 / AWS ELBSecurityPolicy-TLS13-1-3-PQ-2025-09) per NIST FIPS 203 and CNSA 2.0.",
    },
    "PQC002": {
        "title": "cert-manager Certificate uses classical RSA-2048/ECDSA without PQC migration readiness",
        "severity": "info",
        "category": "pqc",
        "standards": ["NIST FIPS 204 (ML-DSA)", "NIST FIPS 205 (SLH-DSA)", "CNSA 2.0"],
        "help": "Plan migration from classical RSA-2048/ECDSA P-256 certificates to CNSA 2.0 / NIST FIPS 204 (ML-DSA) or FIPS 205 (SLH-DSA) and track readiness via metadata annotations.",
    },
    "PQC003": {
        "title": "Cloud KMS asymmetric RSA-2048 or P-256 key requires PQC / CNSA 2.0 upgrade plan",
        "severity": "warning",
        "category": "pqc",
        "standards": ["NIST FIPS 203 (ML-KEM)", "NIST FIPS 204 (ML-DSA)", "CNSA 2.0"],
        "help": "RSA-2048 and NIST P-256 asymmetric KMS keys do not meet CNSA 2.0 / post-quantum guidance; upgrade to RSA-3072+/P-384 interim or ML-DSA/ML-KEM key specs where supported.",
    },
    "PQC004": {
        "title": "Classical-only TLS key exchange curve or RSA-2048 private key in IaC",
        "severity": "info",
        "category": "pqc",
        "standards": ["NIST FIPS 203 (ML-KEM)", "NIST FIPS 204 (ML-DSA)", "CNSA 2.0"],
        "help": "Enable hybrid ML-KEM curves (X25519MLKEM768) on Ingress/Gateway TLS configurations and avoid generating new classical RSA-2048/P-256 keys without PQC migration planning.",
    },
    "DCK001": {
        "title": "Container runs as root or missing non-root USER",
        "severity": "error",
        "category": "docker",
        "help": "Switch to a non-root USER (e.g. USER 10001:10001) in the final Dockerfile stage or Compose service.",
    },
    "DCK002": {
        "title": "Mutable or unpinned container base image",
        "severity": "warning",
        "category": "docker",
        "help": "Pin container images to an explicit immutable tag or @sha256: digest instead of :latest or untagged references.",
    },
    "DCK003": {
        "title": "Hardcoded secret or credential in Docker ENV/ARG/Compose environment",
        "severity": "error",
        "category": "docker",
        "help": "Inject runtime secrets via BuildKit --mount=type=secret or orchestrator secret stores instead of literal ENV/ARG/environment values.",
    },
    "DCK004": {
        "title": "Remote script piped to shell or remote URL in ADD",
        "severity": "error",
        "category": "docker",
        "help": "Avoid curl/wget piped directly into sh/bash and replace remote ADD URLs with verified checksummed downloads.",
    },
    "DCK005": {
        "title": "Missing HEALTHCHECK instruction in Dockerfile",
        "severity": "warning",
        "category": "docker",
        "help": "Define a HEALTHCHECK instruction in the final runtime stage so orchestrators can detect unhealthy containers.",
    },
    "DCK006": {
        "title": "Sensitive administrative or daemon port exposed",
        "severity": "warning",
        "category": "docker",
        "help": "Avoid exposing SSH (22), Telnet (23), RDP (3389), or Docker daemon ports (2375/2376) from application containers.",
    },
    "DCK007": {
        "title": "Privileged Docker Compose service or dangerous Linux capabilities",
        "severity": "error",
        "category": "docker",
        "help": "Remove privileged: true and drop ALL Linux capabilities (cap_drop: [ALL]), avoiding SYS_ADMIN, NET_ADMIN, SYS_PTRACE, and SYS_MODULE.",
    },
    "DCK008": {
        "title": "Host namespace sharing in Docker Compose",
        "severity": "error",
        "category": "docker",
        "help": "Avoid network_mode: host, pid: host, ipc: host, and userns_mode: host to maintain container isolation.",
    },
    "DCK009": {
        "title": "Sensitive host path or Docker socket mount in Docker Compose",
        "severity": "error",
        "category": "docker",
        "help": "Never mount /var/run/docker.sock, /, /etc, /proc, /sys, or /root into application containers.",
    },
    "DCK010": {
        "title": "Missing read_only root filesystem or no-new-privileges in Docker Compose",
        "severity": "warning",
        "category": "docker",
        "help": "Set read_only: true and security_opt: ['no-new-privileges:true'] on Docker Compose services.",
    },
}


@dataclass(frozen=True)
class FixSuggestion:
    """Deterministic line-range replacement used for --fix diffs and SARIF 2.1.0 fixes."""

    description: str
    start_line: int
    end_line: int
    replacement: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "description": self.description,
            "start_line": self.start_line,
            "end_line": self.end_line,
            "replacement": self.replacement,
        }


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: str
    message: str
    path: str
    line: int | None = None
    resource: str | None = None
    remediation: str | None = None
    fix: FixSuggestion | None = None

    def fingerprint(self) -> str:
        raw = f"{self.rule_id}|{self.path}|{self.resource or ''}|{self.message}"
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "message": self.message,
            "path": self.path,
            "fingerprint": self.fingerprint(),
        }
        if self.line is not None:
            d["line"] = self.line
        if self.resource:
            d["resource"] = self.resource
        meta = RULES.get(self.rule_id, {})
        rem = self.remediation or meta.get("help")
        if rem:
            d["remediation"] = rem
        if meta.get("standards"):
            d["standards"] = list(meta["standards"])
        if self.fix is not None:
            d["fix"] = self.fix.to_dict()
        return d


def sort_findings(findings: list[Finding]) -> list[Finding]:
    return sorted(
        findings,
        key=lambda f: (
            f.path,
            f.line if f.line is not None else 0,
            SEVERITY_RANK.get(f.severity, 99),
            f.rule_id,
            f.message,
        ),
    )


def exceeds_threshold(findings: list[Finding], fail_on: str) -> bool:
    if fail_on == "none":
        return False
    limit = SEVERITY_RANK.get(fail_on, 0)
    return any(SEVERITY_RANK.get(f.severity, 99) <= limit for f in findings)


def parse_inline_ignores(text: str) -> dict[int, set[str]]:
    """Map 1-based line numbers to sets of ignored rule IDs (or {'ALL'}) from '# remmap:ignore ...' comments."""
    ignored: dict[int, set[str]] = {}
    for idx, line in enumerate(text.splitlines(), start=1):
        m = INLINE_IGNORE_RE.search(line)
        if not m:
            continue
        tokens = [t.strip().upper() for t in re.split(r"[,\s]+", m.group(1)) if t.strip()]
        if not tokens:
            continue
        s = set(tokens)
        ignored.setdefault(idx, set()).update(s)
        ignored.setdefault(idx + 1, set()).update(s)
    return ignored


def filter_inline_ignores(findings: list[Finding], text: str) -> tuple[list[Finding], int]:
    """Filter findings suppressed by inline '# remmap:ignore' directives; returns (kept, suppressed_count)."""
    ignores = parse_inline_ignores(text)
    if not ignores:
        return findings, 0
    kept: list[Finding] = []
    suppressed = 0
    for f in findings:
        line_no = f.line or 1
        rules_here = ignores.get(line_no, set())
        if "ALL" in rules_here or f.rule_id.upper() in rules_here:
            suppressed += 1
        else:
            kept.append(f)
    return kept, suppressed


def load_baseline(path: str | Path) -> set[str]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if isinstance(data, dict) and isinstance(data.get("fingerprints"), list):
        return {str(x) for x in data["fingerprints"]}
    if isinstance(data, list):
        return {str(x) for x in data}
    raise ValueError("Baseline JSON must contain a 'fingerprints' list or be a list of fingerprint strings.")


def write_baseline(path: str | Path, findings: list[Finding]) -> None:
    payload = {
        "schema": "remmap-k8s-iac-audit-baseline/1",
        "fingerprints": sorted({f.fingerprint() for f in findings}),
    }
    Path(path).write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
