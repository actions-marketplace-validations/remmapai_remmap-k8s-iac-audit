> **Consolidated into flagship [`remmapai/remmap`](https://github.com/remmapai/remmap) (`v0.10.0+`).**
>
> All rules and capabilities from `remmap-k8s-iac-audit` (K8S000-K8S022, IAC001-IAC024, CFN001-CFN002, HLM001-HLM002, PQC001-PQC004, 55 rules; container checks in CTR001-CTR024) now live in the unified modular flagship CLI (`pip install remmap` / `uvx remmap`) under `remmap k8s <path>` (module: `infra`).
> This standalone repository is archived for historical reference. Please open issues and pull requests in [`remmapai/remmap`](https://github.com/remmapai/remmap).

---

# remmap-k8s-iac-audit

Offline, zero-dependency security & Post-Quantum Cryptography (PQC) readiness auditor for **Kubernetes manifests**, **Helm charts (`values.yaml` + `templates/*.yaml`)**, **Kustomize overlays**, **Terraform HCL & Plan JSON**, **AWS CloudFormation**, **Dockerfiles**, and **Docker Compose** with **auto-fix diffs (`--fix`)**, **PR diff mode (`--changed-since`)**, **SARIF 2.1.0 with actionable fixes**, a **GitHub Action**, and an offline read-only **stdio MCP server**.

- **100% offline & zero runtime dependencies** (Python 3.10+ standard library only)
- **Built-in line-tracked parsers** for multi-document YAML, JSON, HCL/Terraform (`.tf` / `.tfvars`), Terraform Plan JSON (`terraform show -json`), CloudFormation YAML/JSON (`.template`), Kustomize (`kustomization.yaml` + overlays), and offline Helm `templates/*.yaml`
- **65 built-in rules**: Kubernetes & Pod Security Standards (`K8S000`–`K8S022`), Terraform & CloudFormation IaC (`IAC001`–`IAC024`, `CFN001`–`CFN002`), Helm & Kustomize (`HLM001`–`HLM002`), Post-Quantum Cryptography readiness (`PQC001`–`PQC004`, mapped to NIST FIPS 203/204/205 & CNSA 2.0), and Dockerfile / Docker Compose (`DCK001`–`DCK010`)
- **Actionable PR fixes**: `--fix` outputs unified diffs, `--fix-apply` writes safe deterministic fixes in-place, and `--format sarif` populates SARIF 2.1.0 `fixes` (`artifactChanges`) for GitHub Code Scanning
- **PR diff mode**: `--changed-since <git-ref>` audits only files added or modified since the base ref

## Install

```bash
# PyPI
pip install remmap-k8s-iac-audit

# Homebrew (macOS / Linux)
brew install remmapai/tap/remmap-k8s-iac-audit

# Scoop (Windows)
scoop bucket add remmap https://github.com/remmapai/scoop-bucket
scoop install remmap/remmap-k8s-iac-audit
```

## CLI Usage

```bash
# Auto-detect and audit files or entire repositories
remmap-k8s-iac-audit audit ./deploy ./terraform ./cloudformation ./charts

# Explicit kind selection
remmap-k8s-iac-audit audit stack.template --kind cloudformation
remmap-k8s-iac-audit audit tfplan.json --kind tfplan
remmap-k8s-iac-audit audit charts/app/templates/deployment.yaml --kind helm-template

# PR diff mode: audit only files added/modified since origin/main
remmap-k8s-iac-audit audit . --changed-since origin/main

# Output unified diffs for deterministic auto-fixes (or apply in-place with --fix-apply)
remmap-k8s-iac-audit audit ./infra --fix
remmap-k8s-iac-audit audit ./infra --fix-apply

# JSON or SARIF 2.1.0 output (includes SARIF fixes/artifactChanges for fixable findings)
remmap-k8s-iac-audit audit ./infra --format json
remmap-k8s-iac-audit audit ./infra --format sarif --output audit.sarif

# Control CI gate threshold (error | warning | info | none)
remmap-k8s-iac-audit audit ./infra --fail-on warning

# List all 65 built-in rules
remmap-k8s-iac-audit list-rules
```

## Rules (65 Total)

### Kubernetes & Pod Security Standards (`K8S000`–`K8S022`)

| Rule | Severity | Description |
| --- | --- | --- |
| `K8S000` | error | Unparsable or rejected configuration file |
| `K8S001` | error | Privileged container (`privileged: true`) |
| `K8S002` | error | Privilege escalation not disabled (`allowPrivilegeEscalation` not `false`) |
| `K8S003` | error | Container running as root (`runAsNonRoot` not `true` or `runAsUser: 0`) |
| `K8S004` | error | Host namespace sharing (`hostNetwork`, `hostPID`, or `hostIPC: true`) |
| `K8S005` | error / warning | Dangerous Linux capabilities added or `capabilities.drop` missing `ALL` |
| `K8S006` | error | Sensitive `hostPath` volume mount (`/`, `/etc`, `/var/run/docker.sock`, `/proc`, `/sys`, etc.) |
| `K8S007` | warning | Mutable container image tag (`:latest` or untagged without `@sha256:` digest) |
| `K8S008` | warning | Writable root filesystem (`readOnlyRootFilesystem` not `true`) |
| `K8S009` | warning | Missing container CPU or memory resource limits |
| `K8S010` | error | Overbroad RBAC role (`*` wildcards) or `cluster-admin` binding |
| `K8S011` | error | Hardcoded plaintext secret in `env` or `automountServiceAccountToken: true` |
| `K8S012` | warning | Unencrypted Ingress (missing `spec.tls`) or exposed `NodePort` Service |
| `K8S013` | warning | Missing default-deny `NetworkPolicy` for namespace workloads |
| `K8S014` | warning | Missing or unconfined `seccompProfile` (PSS Restricted) |
| `K8S015` | warning | Non-sensitive `hostPath` volume violates Pod Security Standards (Restricted) |
| `K8S016` | error | Container binds `hostPort` directly on node network interface |
| `K8S017` | error | High-risk RBAC permission (secrets read, `pods/exec`, `pods/attach`, `impersonate`/`escalate`/`bind`) |
| `K8S018` | warning | Unsafe `procMount: Unmasked` or non-safe `sysctls` configured |
| `K8S019` | warning | AppArmor `Unconfined` or privileged SELinux type (`spc_t`, `unconfined_t`) |
| `K8S020` | warning | Workload explicitly deploys to `default` namespace or enables `shareProcessNamespace: true` |
| `K8S021` | error | RBAC binding grants access to `system:anonymous` or `system:unauthenticated` |
| `K8S022` | warning | Ingress disables HTTPS redirect (`ssl-redirect: "false"`) |

### Terraform, Plan JSON & CloudFormation IaC (`IAC001`–`IAC024`, `CFN001`–`CFN002`)

| Rule | Severity | Description |
| --- | --- | --- |
| `IAC001` | error | Unrestricted ingress (`0.0.0.0/0` / `::/0`) on sensitive or all ports |
| `IAC002` | error | Public cloud storage bucket or container (AWS S3, GCP GCS, Azure Storage) |
| `IAC003` | error | Unencrypted storage, volume, cache, or database |
| `IAC004` | error | Overbroad IAM policy (`Action: "*"`, `Resource: "*"`, or `AdministratorAccess`) |
| `IAC005` | error | Publicly accessible database (AWS RDS, GCP Cloud SQL, Azure SQL/PG/MySQL) |
| `IAC006` | error | Hardcoded secrets or credentials in `.tf` / `.tfvars` / CloudFormation / plan JSON |
| `IAC007` | warning | Plaintext HTTP listener without HTTPS redirect or weak TLS (`TLSv1` / `TLSv1.1`) |
| `IAC008` | error | Public Kubernetes control plane open to `0.0.0.0/0` or unpinned remote `git::` Terraform module |
| `IAC009` | error | EC2 instance or Launch Template does not enforce IMDSv2 (`http_tokens = "required"`) |
| `IAC010` | error | Public RDS or EBS snapshot shared with `all` accounts |
| `IAC011` | warning | KMS key missing automatic key rotation (`enable_key_rotation = true` / `rotation_period`) |
| `IAC012` | error | S3 bucket missing Public Access Block configuration |
| `IAC013` | warning | S3 bucket missing server-side encryption or versioning disabled |
| `IAC014` | error | Unencrypted EBS volume or EC2 block device (`encrypted = true` missing) |
| `IAC015` | warning | Subnet auto-assigns public IPs (`map_public_ip_on_launch = true`) or default SG allows traffic |
| `IAC016` | warning | RDS database disables automated backups (`backup_retention_period = 0`) or `deletion_protection` |
| `IAC017` | error | CloudTrail logging disabled, single-region, or log file integrity validation off |
| `IAC018` | warning | CloudWatch Log Group, SNS topic, or SQS queue missing KMS encryption |
| `IAC019` | error | Lambda Function URL or API Gateway method allows unauthenticated access (`NONE`) |
| `IAC020` | warning | ECR repository allows mutable image tags or disables `scan_on_push` |
| `IAC021` | error | IAM role trust policy allows wildcard Principal `*` without `Condition` |
| `IAC022` | warning | EKS cluster missing control plane logging or Kubernetes secrets KMS encryption |
| `IAC023` | warning | Terraform S3 remote state backend missing `encrypt = true` |
| `IAC024` | error | CloudFront distribution permits plaintext HTTP (`allow-all` / `http-only`) |
| `CFN001` | error | CloudFormation secret parameter missing `NoEcho: true` or defines literal `Default` |
| `CFN002` | warning | CloudFormation stateful resource explicitly sets `DeletionPolicy: Delete` |

### Helm Templates & Kustomize (`HLM001`–`HLM002`)

| Rule | Severity | Description |
| --- | --- | --- |
| `HLM001` | warning | Helm `templates/*.yaml` renders insecure security setting from `values.yaml` defaults |
| `HLM002` | error | Kustomize uses unpinned remote resource URL or plaintext `secretGenerator` literal |

### Post-Quantum Cryptography (PQC) Readiness (`PQC001`–`PQC004`)

Mapped to **NIST FIPS 203 (ML-KEM)**, **NIST FIPS 204 (ML-DSA)**, **NIST FIPS 205 (SLH-DSA)**, and **CNSA 2.0**:

| Rule | Severity | Standards | Description |
| --- | --- | --- | --- |
| `PQC001` | info | NIST FIPS 203, CNSA 2.0 | Quantum-vulnerable TLS policy (TLS < 1.3 or classical-only cipher policy on Ingress/Gateway/ALB/CloudFront/Azure/Cloudflare) |
| `PQC002` | info | NIST FIPS 204/205, CNSA 2.0 | `cert-manager` `Certificate` uses classical RSA-2048/ECDSA P-256 without PQC migration readiness metadata |
| `PQC003` | warning | NIST FIPS 203/204, CNSA 2.0 | Cloud KMS asymmetric RSA-2048 or P-256 key (AWS/GCP/Azure) requires PQC / CNSA 2.0 upgrade plan |
| `PQC004` | info | NIST FIPS 203/204, CNSA 2.0 | Classical-only TLS ECDH curve annotation or `tls_private_key` RSA-2048/P-256 without hybrid ML-KEM |

### Dockerfile & Docker Compose (`DCK001`–`DCK010`)

| Rule | Severity | Description |
| --- | --- | --- |
| `DCK001` | error | Container runs as root or missing non-root `USER` |
| `DCK002` | warning | Mutable or unpinned container base image |
| `DCK003` | error | Hardcoded secret or credential in Docker `ENV`/`ARG`/Compose `environment` |
| `DCK004` | error | Remote script piped to shell (`curl|sh`) or remote URL in `ADD` |
| `DCK005` | warning | Missing `HEALTHCHECK` instruction in Dockerfile |
| `DCK006` | warning | Sensitive administrative or daemon port exposed (22, 23, 3389, 2375/2376) |
| `DCK007` | error | Privileged Docker Compose service or dangerous Linux capabilities |
| `DCK008` | error | Host namespace sharing in Docker Compose |
| `DCK009` | error | Sensitive host path or Docker socket mount in Docker Compose |
| `DCK010` | warning | Missing `read_only` root filesystem or `no-new-privileges` in Docker Compose |

## GitHub Action

```yaml
name: Kubernetes and IaC audit

on: [push, pull_request]

permissions:
  contents: read
  security-events: write

jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - uses: remmapai/remmap-k8s-iac-audit@v0.3.0
        with:
          path: ./infra
          fail-on: error
          sarif-file: k8s-iac.sarif

      - name: Upload SARIF to GitHub Code Scanning
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: k8s-iac.sarif
```

## MCP Server

Start the offline read-only stdio MCP server (JSON-RPC 2.0):

```bash
remmap-k8s-iac-audit mcp-server
```

Exposed tools: `audit_config`, `audit_file`, `list_rules`.

## Inline Suppressions & Baselines

- **Inline suppressions:** add `# remmap:ignore DCK005` (or comma-separated rule IDs / `ALL`) on the same or preceding line; disable with `--no-inline-ignore`.
- **Baseline tracking:** snapshot existing findings with `--write-baseline .k8s-baseline.json` and filter them in CI with `--baseline .k8s-baseline.json`.

## License

MIT — see [LICENSE](LICENSE). [RemMap](https://remmap.com/tools)

- Maintainer: RemMap (`contact@remmap.com`)
- Tools: https://remmap.com/tools
