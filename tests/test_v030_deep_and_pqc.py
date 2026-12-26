"""Comprehensive positive & negative unit tests for remmap-k8s-iac-audit v0.3.0."""

from __future__ import annotations

import io
import json
import subprocess
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from remmap_k8s_iac_audit import __version__
from remmap_k8s_iac_audit.cli import main as cli_main
from remmap_k8s_iac_audit.engine import audit_paths, audit_text
from remmap_k8s_iac_audit.mcp_server import call_tool
from remmap_k8s_iac_audit.report import to_sarif
from remmap_k8s_iac_audit.rules import RULES


def _rids(findings) -> set[str]:
    return {f.rule_id for f in findings}


class TestK8sNewRules(unittest.TestCase):
    HARDENED_POD = """apiVersion: v1
kind: Pod
metadata:
  name: safe-pod
  namespace: payments
spec:
  automountServiceAccountToken: false
  securityContext:
    runAsNonRoot: true
    runAsUser: 10001
    seccompProfile:
      type: RuntimeDefault
  containers:
    - name: app
      image: ghcr.io/org/app:1.2.3
      securityContext:
        privileged: false
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        capabilities:
          drop: ["ALL"]
      resources:
        limits:
          cpu: "200m"
          memory: "256Mi"
"""

    def test_k8s013_missing_network_policy_vs_present(self) -> None:
        base_manifest = self.HARDENED_POD + """---
apiVersion: v1
kind: Service
metadata:
  name: safe-svc
  namespace: payments
spec:
  type: ClusterIP
  ports:
    - port: 8443
"""
        _, findings = audit_text(base_manifest, path="app.yaml")
        self.assertIn("K8S013", _rids(findings))

        with_np = base_manifest + """---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny
  namespace: payments
spec:
  podSelector: {}
  policyTypes:
    - Ingress
"""
        _, clean = audit_text(with_np, path="app.yaml")
        self.assertNotIn("K8S013", _rids(clean))

    def test_k8s014_unconfined_and_missing_seccomp(self) -> None:
        unconfined = self.HARDENED_POD.replace("type: RuntimeDefault", "type: Unconfined")
        _, f1 = audit_text(unconfined, path="pod.yaml")
        self.assertIn("K8S014", _rids(f1))

        missing = self.HARDENED_POD.replace("    seccompProfile:\n      type: RuntimeDefault\n", "")
        _, f2 = audit_text(missing, path="pod.yaml")
        self.assertIn("K8S014", _rids(f2))

        _, ok = audit_text(self.HARDENED_POD, path="pod.yaml")
        self.assertEqual(ok, [])

    def test_k8s015_non_sensitive_hostpath(self) -> None:
        yml = self.HARDENED_POD + "  volumes:\n    - name: data\n      hostPath:\n        path: /srv/cache\n"
        _, f = audit_text(yml, path="pod.yaml")
        self.assertIn("K8S015", _rids(f))
        self.assertNotIn("K8S006", _rids(f))

    def test_k8s016_hostport_positive_and_negative(self) -> None:
        bad = self.HARDENED_POD + "      ports:\n        - containerPort: 8080\n          hostPort: 8080\n"
        _, f = audit_text(bad, path="pod.yaml")
        self.assertIn("K8S016", _rids(f))

        good = self.HARDENED_POD + "      ports:\n        - containerPort: 8080\n"
        _, f_ok = audit_text(good, path="pod.yaml")
        self.assertNotIn("K8S016", _rids(f_ok))

    def test_k8s017_rbac_secrets_exec_impersonate(self) -> None:
        bad_role = """apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: risky-role
rules:
  - apiGroups: [""]
    resources: ["secrets"]
    verbs: ["get", "list"]
  - apiGroups: [""]
    resources: ["pods/exec"]
    verbs: ["create"]
  - apiGroups: [""]
    resources: ["users"]
    verbs: ["impersonate"]
"""
        _, f = audit_text(bad_role, path="role.yaml")
        self.assertEqual(_rids(f), {"K8S017"})
        self.assertEqual(len(f), 3)

    def test_k8s018_procmount_and_unsafe_sysctl(self) -> None:
        bad = self.HARDENED_POD.replace(
            "privileged: false",
            "privileged: false\n        procMount: Unmasked",
        ).replace(
            "    seccompProfile:",
            "    sysctls:\n      - name: kernel.msgmax\n        value: '65536'\n    seccompProfile:",
        )
        _, f = audit_text(bad, path="pod.yaml")
        self.assertIn("K8S018", _rids(f))
        self.assertEqual(sum(1 for x in f if x.rule_id == "K8S018"), 2)

        safe_sysctl = self.HARDENED_POD.replace(
            "    seccompProfile:",
            "    sysctls:\n      - name: net.ipv4.tcp_syncookies\n        value: '1'\n    seccompProfile:",
        )
        _, f_ok = audit_text(safe_sysctl, path="pod.yaml")
        self.assertEqual(f_ok, [])

    def test_k8s019_apparmor_and_selinux(self) -> None:
        bad = self.HARDENED_POD.replace(
            "privileged: false",
            "privileged: false\n        appArmorProfile:\n          type: Unconfined\n        seLinuxOptions:\n          type: spc_t",
        )
        _, f = audit_text(bad, path="pod.yaml")
        self.assertIn("K8S019", _rids(f))
        self.assertEqual(sum(1 for x in f if x.rule_id == "K8S019"), 2)

    def test_k8s020_default_namespace_and_share_process_namespace(self) -> None:
        bad = self.HARDENED_POD.replace("namespace: payments", "namespace: default").replace(
            "automountServiceAccountToken: false",
            "automountServiceAccountToken: false\n  shareProcessNamespace: true",
        )
        _, f = audit_text(bad, path="pod.yaml")
        self.assertEqual(_rids(f), {"K8S020"})
        self.assertEqual(len(f), 2)

    def test_k8s021_anonymous_rbac_binding(self) -> None:
        bad = """apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: anon-binding
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: view
subjects:
  - kind: User
    name: system:anonymous
"""
        _, f = audit_text(bad, path="crb.yaml")
        self.assertEqual(_rids(f), {"K8S021"})

    def test_k8s022_ingress_ssl_redirect_false(self) -> None:
        bad = """apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: web
  annotations:
    nginx.ingress.kubernetes.io/ssl-redirect: "false"
spec:
  tls:
    - hosts: ["app.example.com"]
      secretName: web-tls
"""
        _, f = audit_text(bad, path="ing.yaml")
        self.assertIn("K8S022", _rids(f))


class TestTerraformNewRules(unittest.TestCase):
    def test_iac009_ec2_imdsv2_positive_and_negative(self) -> None:
        bad = """resource "aws_instance" "web" {
  ami           = "ami-123456"
  instance_type = "t3.micro"
}
resource "aws_launch_template" "lt" {
  name_prefix = "app-"
  metadata_options {
    http_tokens = "optional"
  }
}
"""
        _, f = audit_text(bad, path="ec2.tf")
        self.assertEqual(_rids(f), {"IAC009"})
        self.assertEqual(len(f), 2)

        good = """resource "aws_instance" "web" {
  ami           = "ami-123456"
  instance_type = "t3.micro"
  metadata_options {
    http_tokens = "required"
  }
}
"""
        _, f_ok = audit_text(good, path="ec2.tf")
        self.assertEqual(f_ok, [])

    def test_iac010_public_rds_and_ebs_snapshots(self) -> None:
        bad = """resource "aws_db_snapshot_attribute" "pub" {
  db_snapshot_identifier = "snap-1"
  attribute_name         = "restore"
  values_to_add          = ["all"]
}
resource "aws_snapshot_create_volume_permission" "pub_ebs" {
  snapshot_id = "snap-ebs-1"
  group       = "all"
}
"""
        _, f = audit_text(bad, path="snap.tf")
        self.assertEqual(_rids(f), {"IAC010"})
        self.assertEqual(len(f), 2)

    def test_iac011_kms_rotation_positive_and_negative(self) -> None:
        bad = """resource "aws_kms_key" "k1" {
  description = "app key"
}
resource "google_kms_crypto_key" "gk1" {
  name     = "app-key"
  key_ring = "ring-1"
}
"""
        _, f = audit_text(bad, path="kms.tf")
        self.assertEqual(_rids(f), {"IAC011"})
        self.assertEqual(len(f), 2)

        good = """resource "aws_kms_key" "k1" {
  description         = "app key"
  enable_key_rotation = true
}
resource "google_kms_crypto_key" "gk1" {
  name            = "app-key"
  key_ring        = "ring-1"
  rotation_period = "7776000s"
}
"""
        _, f_ok = audit_text(good, path="kms.tf")
        self.assertEqual(f_ok, [])

    def test_iac012_and_iac013_s3_bucket_pab_and_sse(self) -> None:
        bad = """resource "aws_s3_bucket" "data" {
  bucket = "corp-data"
}
"""
        _, f = audit_text(bad, path="s3.tf")
        self.assertEqual(_rids(f), {"IAC012", "IAC013"})

        good = """resource "aws_s3_bucket" "data" {
  bucket = "corp-data"
}
resource "aws_s3_bucket_public_access_block" "data" {
  bucket                  = aws_s3_bucket.data.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}
resource "aws_s3_bucket_server_side_encryption_configuration" "data" {
  bucket = aws_s3_bucket.data.id
}
"""
        _, f_ok = audit_text(good, path="s3.tf")
        self.assertEqual(f_ok, [])

    def test_iac014_ebs_unencrypted(self) -> None:
        bad = """resource "aws_ebs_volume" "v1" {
  availability_zone = "us-east-1a"
  size              = 40
}
"""
        _, f = audit_text(bad, path="ebs.tf")
        self.assertEqual(_rids(f), {"IAC014"})

        good = """resource "aws_ebs_volume" "v1" {
  availability_zone = "us-east-1a"
  size              = 40
  encrypted         = true
}
"""
        _, f_ok = audit_text(good, path="ebs.tf")
        self.assertEqual(f_ok, [])

    def test_iac015_to_iac024_comprehensive(self) -> None:
        bad = """terraform {
  backend "s3" {
    bucket = "tf-state"
    key    = "prod/terraform.tfstate"
  }
}
resource "aws_subnet" "pub" {
  vpc_id                  = "vpc-1"
  map_public_ip_on_launch = true
}
resource "aws_default_security_group" "def" {
  vpc_id = "vpc-1"
  egress {
    from_port = 0
    to_port   = 0
    protocol  = "-1"
  }
}
resource "aws_db_instance" "db" {
  storage_encrypted       = true
  publicly_accessible     = false
  backup_retention_period = 0
  deletion_protection     = false
}
resource "aws_cloudtrail" "ct" {
  name                       = "audit"
  is_multi_region_trail      = false
  enable_log_file_validation = false
  enable_logging             = false
}
resource "aws_cloudwatch_log_group" "lg" {
  name = "/app/logs"
}
resource "aws_lambda_function_url" "fn" {
  function_name      = "api"
  authorization_type = "NONE"
}
resource "aws_ecr_repository" "repo" {
  name                 = "app"
  image_tag_mutability = "MUTABLE"
}
resource "aws_iam_role" "open_role" {
  name = "open"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = "*"
      Action    = "sts:AssumeRole"
    }]
  })
}
resource "aws_eks_cluster" "cluster" {
  name = "prod-eks"
}
resource "aws_cloudfront_distribution" "cdn" {
  default_cache_behavior {
    viewer_protocol_policy = "allow-all"
  }
}
"""
        _, f = audit_text(bad, path="all.tf")
        expected = {"IAC015", "IAC016", "IAC017", "IAC018", "IAC019", "IAC020", "IAC021", "IAC022", "IAC023", "IAC024"}
        self.assertTrue(expected.issubset(_rids(f)), f"Missing: {expected - _rids(f)}")


class TestPqcReadinessChecks(unittest.TestCase):
    def test_pqc001_tls12_flagged_and_tls13_pq_passes(self) -> None:
        bad_tf = """resource "aws_lb_listener" "https" {
  port       = 443
  protocol   = "HTTPS"
  ssl_policy = "ELBSecurityPolicy-FS-1-2-Res-2020-10"
}
"""
        _, f = audit_text(bad_tf, path="alb.tf")
        self.assertEqual(_rids(f), {"PQC001"})
        self.assertEqual(f[0].severity, "info")
        self.assertIn("NIST FIPS 203 (ML-KEM)", f[0].to_dict()["standards"])

        good_tf = """resource "aws_lb_listener" "https" {
  port       = 443
  protocol   = "HTTPS"
  ssl_policy = "ELBSecurityPolicy-TLS13-1-3-PQ-2025-09"
}
"""
        _, f_ok = audit_text(good_tf, path="alb.tf")
        self.assertEqual(f_ok, [])

    def test_pqc002_cert_manager_certificate_positive_and_negative(self) -> None:
        bad_cert = """apiVersion: cert-manager.io/v1
kind: Certificate
metadata:
  name: api-tls
spec:
  secretName: api-tls-secret
  privateKey:
    algorithm: RSA
    size: 2048
"""
        _, f = audit_text(bad_cert, path="cert.yaml")
        self.assertEqual(_rids(f), {"PQC002"})
        self.assertIn("NIST FIPS 204 (ML-DSA)", f[0].to_dict()["standards"])

        annotated_cert = bad_cert.replace(
            "  name: api-tls",
            "  name: api-tls\n  annotations:\n    pqc.remmap.com/migration-status: planned-2027",
        )
        _, f_ok = audit_text(annotated_cert, path="cert.yaml")
        self.assertEqual(f_ok, [])

    def test_pqc003_kms_asymmetric_rsa2048_and_p256(self) -> None:
        bad = """resource "aws_kms_key" "sign" {
  customer_master_key_spec = "RSA_2048"
}
resource "google_kms_crypto_key" "gcp_sign" {
  name            = "sign"
  rotation_period = "7776000s"
  version_template {
    algorithm = "RSA_SIGN_PSS_2048_SHA256"
  }
}
"""
        _, f = audit_text(bad, path="kms_pqc.tf")
        self.assertEqual(_rids(f), {"PQC003"})
        self.assertEqual(len(f), 2)

        good = """resource "aws_kms_key" "sign" {
  customer_master_key_spec = "RSA_4096"
}
"""
        _, f_ok = audit_text(good, path="kms_pqc.tf")
        self.assertEqual(f_ok, [])

    def test_pqc004_classical_curve_and_tls_private_key(self) -> None:
        bad_ing = """apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: api
  annotations:
    nginx.ingress.kubernetes.io/ssl-ecdh-curve: "prime256v1"
spec:
  tls:
    - hosts: ["api.example.com"]
      secretName: api-tls
"""
        _, f1 = audit_text(bad_ing, path="ing.yaml")
        self.assertIn("PQC004", _rids(f1))

        hybrid_ing = bad_ing.replace("prime256v1", "X25519MLKEM768:prime256v1")
        _, f1_ok = audit_text(hybrid_ing, path="ing.yaml")
        self.assertNotIn("PQC004", _rids(f1_ok))

        bad_key = """resource "tls_private_key" "k" {
  algorithm = "RSA"
  rsa_bits  = 2048
}
"""
        _, f2 = audit_text(bad_key, path="tls_key.tf")
        self.assertEqual(_rids(f2), {"PQC004"})


class TestNewParsers(unittest.TestCase):
    def test_offline_helm_template_with_values_crosscheck(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            chart = Path(td) / "mychart"
            (chart / "templates").mkdir(parents=True)
            (chart / "values.yaml").write_text(
                """image:
  repository: ghcr.io/org/api
  tag: latest
securityContext:
  privileged: true
  allowPrivilegeEscalation: true
  runAsNonRoot: false
""",
                encoding="utf-8",
            )
            tpl = chart / "templates" / "deployment.yaml"
            tpl.write_text(
                """{{- /* Deployment template */ -}}
apiVersion: apps/v1
kind: Deployment
metadata:
  name: {{ include "mychart.fullname" . }}
spec:
  template:
    spec:
      {{- if .Values.hostNetwork }}
      hostNetwork: true
      {{- end }}
      containers:
        - name: api
          image: "{{ .Values.image.repository }}:{{ .Values.image.tag }}"
          securityContext:
            {{- toYaml .Values.securityContext | nindent 12 }}
            privileged: {{ .Values.securityContext.privileged }}
""",
                encoding="utf-8",
            )
            kind, findings = audit_text(tpl.read_text(encoding="utf-8"), path=str(tpl))
            self.assertEqual(kind, "helm-template")
            rids = _rids(findings)
            self.assertIn("HLM001", rids)
            self.assertIn("K8S001", rids)
            self.assertIn("K8S007", rids)

    def test_cloudformation_yaml_positive_and_negative(self) -> None:
        bad_cfn = """AWSTemplateFormatVersion: '2010-09-09'
Parameters:
  DbPassword:
    Type: String
    Default: SuperSecret123
Resources:
  WebInstance:
    Type: AWS::EC2::Instance
    Properties:
      InstanceType: t3.micro
  AppBucket:
    Type: AWS::S3::Bucket
    DeletionPolicy: Delete
    Properties:
      AccessControl: PublicRead
  AppKey:
    Type: AWS::KMS::Key
    Properties:
      KeySpec: RSA_2048
  HttpsListener:
    Type: AWS::ElasticLoadBalancingV2::Listener
    Properties:
      Protocol: HTTPS
      SslPolicy: ELBSecurityPolicy-FS-1-2-Res-2020-10
"""
        kind, f = audit_text(bad_cfn, path="stack.template")
        self.assertEqual(kind, "cloudformation")
        expected = {"CFN001", "CFN002", "IAC002", "IAC009", "IAC012", "IAC013", "PQC001", "PQC003"}
        self.assertTrue(expected.issubset(_rids(f)), f"Missing: {expected - _rids(f)}")

        good_cfn = """AWSTemplateFormatVersion: '2010-09-09'
Parameters:
  DbPassword:
    Type: String
    NoEcho: true
Resources:
  WebInstance:
    Type: AWS::EC2::Instance
    Properties:
      InstanceType: t3.micro
      MetadataOptions:
        HttpTokens: required
  AppKey:
    Type: AWS::KMS::Key
    DeletionPolicy: Retain
    Properties:
      EnableKeyRotation: true
"""
        kind2, f_ok = audit_text(good_cfn, path="safe.template")
        self.assertEqual(kind2, "cloudformation")
        self.assertEqual(f_ok, [])

    def test_kustomize_overlay_and_secret_generator(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "deploy.yaml").write_text(
                """apiVersion: apps/v1
kind: Deployment
metadata:
  name: api
spec:
  template:
    spec:
      automountServiceAccountToken: false
      securityContext:
        runAsNonRoot: true
        runAsUser: 10001
        seccompProfile:
          type: RuntimeDefault
      containers:
        - name: api
          image: ghcr.io/org/api:1.0.0
          securityContext:
            privileged: false
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities:
              drop: ["ALL"]
          resources:
            limits:
              cpu: "200m"
              memory: "256Mi"
""",
                encoding="utf-8",
            )
            (root / "patch.yaml").write_text(
                """apiVersion: apps/v1
kind: Deployment
metadata:
  name: api
spec:
  template:
    spec:
      containers:
        - name: api
          securityContext:
            privileged: true
""",
                encoding="utf-8",
            )
            kust = root / "kustomization.yaml"
            kust.write_text(
                """apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
resources:
  - deploy.yaml
  - https://github.com/org/repo//base
secretGenerator:
  - name: db-creds
    literals:
      - DB_PASSWORD=plaintext-secret
patchesStrategicMerge:
  - patch.yaml
""",
                encoding="utf-8",
            )
            kind, f = audit_text(kust.read_text(encoding="utf-8"), path=str(kust))
            self.assertEqual(kind, "kustomize")
            self.assertIn("HLM002", _rids(f))
            self.assertIn("K8S001", _rids(f))

    def test_terraform_plan_json_positive_and_negative(self) -> None:
        plan = {
            "format_version": "1.2",
            "planned_values": {
                "root_module": {
                    "resources": [
                        {
                            "address": "aws_instance.app",
                            "mode": "managed",
                            "type": "aws_instance",
                            "name": "app",
                            "values": {"ami": "ami-123", "metadata_options": []},
                        },
                        {
                            "address": "aws_kms_key.sign",
                            "mode": "managed",
                            "type": "aws_kms_key",
                            "name": "sign",
                            "values": {"customer_master_key_spec": "RSA_2048"},
                        },
                        {
                            "address": "aws_db_instance.db",
                            "mode": "managed",
                            "type": "aws_db_instance",
                            "name": "db",
                            "values": {"publicly_accessible": True, "storage_encrypted": False},
                        },
                    ]
                }
            },
        }
        kind, f = audit_text(json.dumps(plan), path="tfplan.json")
        self.assertEqual(kind, "tfplan")
        self.assertTrue({"IAC003", "IAC005", "IAC009", "PQC003"}.issubset(_rids(f)))

        clean_plan = {
            "format_version": "1.2",
            "planned_values": {
                "root_module": {
                    "resources": [
                        {
                            "address": "aws_instance.app",
                            "mode": "managed",
                            "type": "aws_instance",
                            "name": "app",
                            "values": {"metadata_options": [{"http_tokens": "required"}]},
                        },
                        {
                            "address": "aws_kms_key.sym",
                            "mode": "managed",
                            "type": "aws_kms_key",
                            "name": "sym",
                            "values": {"enable_key_rotation": True},
                        },
                    ]
                }
            },
        }
        kind2, f_ok = audit_text(json.dumps(clean_plan), path="clean.json")
        self.assertEqual(kind2, "tfplan")
        self.assertEqual(f_ok, [])


class TestFixSarifAndChangedSince(unittest.TestCase):
    def test_cli_fix_unified_diff_and_apply_and_sarif_fixes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tf_file = Path(td) / "main.tf"
            tf_file.write_text(
                """resource "aws_instance" "web" {
  ami = "ami-123"
  metadata_options {
    http_tokens = "optional"
  }
}
resource "aws_kms_key" "k" {
  description         = "app"
  enable_key_rotation = false
}
""",
                encoding="utf-8",
            )
            # 1. SARIF 2.1.0 fixes populated
            rep = audit_paths([str(tf_file)])
            sarif = to_sarif(rep)
            results = sarif["runs"][0]["results"]
            fix_results = [r for r in results if r.get("fixes")]
            self.assertGreaterEqual(len(fix_results), 2)
            ac = fix_results[0]["fixes"][0]["artifactChanges"][0]
            self.assertIn("replacements", ac)
            self.assertIn("deletedRegion", ac["replacements"][0])
            self.assertIn("insertedContent", ac["replacements"][0])

            # 2. --fix prints unified diff without modifying file
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cli_main(["audit", str(tf_file), "--fix"])
            self.assertEqual(rc, 0)
            diff_out = buf.getvalue()
            self.assertIn('http_tokens = "required"', diff_out)
            self.assertIn("enable_key_rotation = true", diff_out)
            self.assertIn('http_tokens = "optional"', tf_file.read_text(encoding="utf-8"))

            # 3. --fix-apply writes in-place and resolves findings
            buf2 = io.StringIO()
            err2 = io.StringIO()
            with redirect_stdout(buf2), redirect_stderr(err2):
                rc2 = cli_main(["audit", str(tf_file), "--fix-apply"])
            self.assertEqual(rc2, 0)
            after = audit_paths([str(tf_file)])
            self.assertEqual(after["findings"], [])

    def test_changed_since_filters_git_changes_and_errors_outside_repo(self) -> None:
        # Outside git repo -> exit 1 with clean error
        with tempfile.TemporaryDirectory() as td:
            f1 = Path(td) / "a.tf"
            f1.write_text('resource "aws_kms_key" "k" { description = "x" }\n', encoding="utf-8")
            err = io.StringIO()
            with redirect_stderr(err):
                rc = cli_main(["audit", str(td), "--changed-since", "HEAD"])
            self.assertEqual(rc, 1)
            self.assertIn("git repository", err.getvalue().lower())

        # Inside temp git repo -> only audits modified/added file since base commit
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            subprocess.run(["git", "init", "-q"], cwd=str(repo), check=True)
            subprocess.run(["git", "config", "user.name", "Test"], cwd=str(repo), check=True)
            subprocess.run(["git", "config", "user.email", "t@example.com"], cwd=str(repo), check=True)
            old_vuln = repo / "old.tf"
            old_vuln.write_text('resource "aws_kms_key" "old" { description = "old" }\n', encoding="utf-8")
            subprocess.run(["git", "add", "old.tf"], cwd=str(repo), check=True)
            subprocess.run(["git", "commit", "-q", "-m", "base"], cwd=str(repo), check=True)

            new_safe = repo / "new.tf"
            new_safe.write_text('resource "aws_kms_key" "new" { enable_key_rotation = true }\n', encoding="utf-8")
            rep = audit_paths([str(repo)], changed_since="HEAD")
            self.assertEqual(rep["summary"]["files"], 1)
            self.assertEqual(rep["summary"]["findings"], 0)
            self.assertTrue(rep["files"][0]["path"].endswith("new.tf"))

    def test_mcp_server_supports_new_kinds(self) -> None:
        cfn = '{"AWSTemplateFormatVersion": "2010-09-09", "Resources": {"K": {"Type": "AWS::KMS::Key", "Properties": {"KeySpec": "RSA_2048"}}}}'
        payload, is_err = call_tool("audit_config", {"content": cfn, "kind": "cloudformation", "filename": "s.template"})
        self.assertFalse(is_err)
        self.assertEqual({f["rule_id"] for f in payload["findings"]}, {"PQC003"})
        self.assertEqual(__version__, "0.3.0")
        self.assertEqual(len(RULES), 65)


if __name__ == "__main__":
    unittest.main()
