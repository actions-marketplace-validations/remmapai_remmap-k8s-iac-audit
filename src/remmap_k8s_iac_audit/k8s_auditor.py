"""Kubernetes manifest and Helm values.yaml security auditor (K8S001-K8S022, PQC001-PQC004)."""

from __future__ import annotations

import re
from typing import Any

from .pqc_checks import (
    has_pqc_migration_metadata,
    is_classical_only_curve_policy,
    is_pqc_vulnerable_tls_policy,
)
from .rules import Finding
from .yaml_parser import LineDict, LineList

HELM_PLACEHOLDER = "__helm_placeholder__"

WORKLOAD_KINDS = {
    "Pod",
    "Deployment",
    "StatefulSet",
    "DaemonSet",
    "ReplicaSet",
    "Job",
    "CronJob",
    "ReplicationController",
    "PodTemplate",
}

DANGEROUS_CAPABILITIES = {
    "ALL",
    "SYS_ADMIN",
    "NET_ADMIN",
    "SYS_PTRACE",
    "SYS_MODULE",
    "DAC_OVERRIDE",
    "DAC_READ_SEARCH",
    "SYS_RAWIO",
    "SYS_CHROOT",
    "NET_RAW",
    "SETUID",
    "SETGID",
    "FOWNER",
    "SYS_BOOT",
    "MKNOD",
    "BPF",
    "PERFMON",
}

SAFE_SYSCTLS = {
    "kernel.shm_rmid_forced",
    "net.ipv4.ip_local_port_range",
    "net.ipv4.ip_unprivileged_port_start",
    "net.ipv4.tcp_syncookies",
    "net.ipv4.ping_group_range",
    "net.ipv4.tcp_keepalive_time",
    "net.ipv4.tcp_fin_timeout",
    "net.ipv4.tcp_keepalive_intvl",
    "net.ipv4.tcp_keepalive_probes",
    "net.ipv4.tcp_rmem",
    "net.ipv4.tcp_wmem",
}

SENSITIVE_HOST_PATHS = (
    "/",
    "/etc",
    "/var/run/docker.sock",
    "/run/containerd/containerd.sock",
    "/var/run/crio/crio.sock",
    "/var/run",
    "/proc",
    "/sys",
    "/root",
    "/var/log",
    "/dev",
    "/boot",
    "/lib",
    "/usr",
    "/var/lib/kubelet",
    "/var/lib/etcd",
    "/etc/kubernetes",
)

_SECRET_ENV_RE = re.compile(
    r"(?:^|_)(?:PASSWORD|PASSWD|SECRET|TOKEN|API_KEY|APIKEY|PRIVATE_KEY|ACCESS_KEY|"
    r"AUTH_KEY|CLIENT_SECRET|DB_PASS|SIGNING_KEY|CREDENTIAL|CREDENTIALS|JWT_SECRET)(?:$|_)",
    re.IGNORECASE,
)

_BENIGN_ENV_SUFFIX_RE = re.compile(
    r"(?:_PATH|_FILE|_DIR|_URL|_URI|_HOST|_PORT|_NAME|_ID|_ARN|_REF|_TTL|_TIMEOUT|_ENABLED|_MODE|_TYPE|_FORMAT)$",
    re.IGNORECASE,
)

_TLS_PROTOCOL_ANNOTATIONS = (
    "nginx.ingress.kubernetes.io/ssl-protocols",
    "alb.ingress.kubernetes.io/ssl-policy",
    "ingress.kubernetes.io/ssl-protocols",
    "haproxy.org/ssl-min-ver",
)

_TLS_CURVE_ANNOTATIONS = (
    "nginx.ingress.kubernetes.io/ssl-ecdh-curve",
    "nginx.org/ssl-ecdh-curve",
    "ingress.kubernetes.io/ssl-ecdh-curve",
)


def _line_of(obj: Any, key: str | None = None, default: int = 1) -> int:
    if isinstance(obj, LineDict):
        if key is not None:
            return obj.key_line(key, obj.line)
        return obj.line
    if isinstance(obj, LineList):
        return obj.line
    return default


def _is_placeholder(val: Any) -> bool:
    return isinstance(val, str) and HELM_PLACEHOLDER in val


def _is_sensitive_host_path(path_str: str) -> bool:
    norm = "/" + path_str.strip().strip("/")
    if path_str.strip() == "/":
        return True
    for bad in SENSITIVE_HOST_PATHS:
        if bad == "/":
            continue
        if norm == bad or norm.startswith(bad + "/"):
            return True
    return False


def _is_mutable_image(image: str) -> bool:
    img = image.strip()
    if not img or _is_placeholder(img):
        return False
    if "@sha256:" in img:
        return False
    last_segment = img.rsplit("/", 1)[-1]
    if ":" not in last_segment:
        return True
    tag = last_segment.rsplit(":", 1)[1].strip().lower()
    return tag == "" or tag == "latest"


def _is_secret_env_name(name: str) -> bool:
    if not name or _BENIGN_ENV_SUFFIX_RE.search(name):
        return False
    return bool(_SECRET_ENV_RE.search(name))


def _check_seccomp(
    sec: dict[str, Any],
    pod_sec: dict[str, Any],
    path: str,
    res_label: str,
    cname: str,
    sec_line: int,
    findings: list[Finding],
) -> None:
    c_sp = sec.get("seccompProfile")
    p_sp = pod_sec.get("seccompProfile")
    eff_sp = c_sp if isinstance(c_sp, dict) else (p_sp if isinstance(p_sp, dict) else None)
    if eff_sp is None:
        findings.append(
            Finding(
                rule_id="K8S014",
                severity="warning",
                message=f"Container '{cname}' does not set seccompProfile.type to RuntimeDefault or Localhost.",
                path=path,
                line=sec_line,
                resource=res_label,
            )
        )
        return
    sp_type = str(eff_sp.get("type") or "").strip()
    if sp_type == "Unconfined" or sp_type not in ("RuntimeDefault", "Localhost"):
        findings.append(
            Finding(
                rule_id="K8S014",
                severity="warning",
                message=f"Container '{cname}' uses insecure seccompProfile.type '{sp_type or 'unset'}'.",
                path=path,
                line=_line_of(eff_sp, "type", sec_line),
                resource=res_label,
            )
        )


def _check_apparmor_selinux(
    sec: dict[str, Any],
    pod_sec: dict[str, Any],
    path: str,
    res_label: str,
    cname: str,
    sec_line: int,
    findings: list[Finding],
) -> None:
    for scope_name, sc in (("container", sec), ("pod", pod_sec)):
        aa = sc.get("appArmorProfile")
        if isinstance(aa, dict) and str(aa.get("type") or "").strip().lower() == "unconfined":
            findings.append(
                Finding(
                    rule_id="K8S019",
                    severity="warning",
                    message=f"Container '{cname}' ({scope_name} securityContext) sets appArmorProfile.type: Unconfined.",
                    path=path,
                    line=_line_of(aa, "type", sec_line),
                    resource=res_label,
                )
            )
        sel = sc.get("seLinuxOptions")
        if isinstance(sel, dict):
            sel_type = str(sel.get("type") or "").strip()
            if sel_type in ("spc_t", "unconfined_t"):
                findings.append(
                    Finding(
                        rule_id="K8S019",
                        severity="warning",
                        message=f"Container '{cname}' uses privileged SELinux type '{sel_type}'.",
                        path=path,
                        line=_line_of(sel, "type", sec_line),
                        resource=res_label,
                    )
                )


def _audit_container(
    container: dict[str, Any],
    pod_sec: dict[str, Any],
    path: str,
    resource: str,
    findings: list[Finding],
    fallback_line: int,
) -> None:
    cname = str(container.get("name") or "container")
    res_label = f"{resource} (container:{cname})"
    c_line = _line_of(container, "name", fallback_line)
    sec = container.get("securityContext")
    if not isinstance(sec, dict):
        sec = {}
    sec_line = _line_of(container, "securityContext", c_line)

    # K8S001: Privileged container
    if sec.get("privileged") is True:
        findings.append(
            Finding(
                rule_id="K8S001",
                severity="error",
                message=f"Container '{cname}' runs with privileged: true.",
                path=path,
                line=_line_of(sec, "privileged", sec_line),
                resource=res_label,
            )
        )

    # K8S002: allowPrivilegeEscalation not false
    if sec.get("allowPrivilegeEscalation") is not False:
        line = _line_of(sec, "allowPrivilegeEscalation", sec_line) if "allowPrivilegeEscalation" in sec else sec_line
        findings.append(
            Finding(
                rule_id="K8S002",
                severity="error",
                message=f"Container '{cname}' does not set securityContext.allowPrivilegeEscalation: false.",
                path=path,
                line=line,
                resource=res_label,
            )
        )

    # K8S003: Running as root
    c_run_as_user = sec.get("runAsUser")
    p_run_as_user = pod_sec.get("runAsUser")
    c_non_root = sec.get("runAsNonRoot")
    p_non_root = pod_sec.get("runAsNonRoot")
    effective_non_root = c_non_root if c_non_root is not None else p_non_root

    if c_run_as_user == 0:
        findings.append(
            Finding(
                rule_id="K8S003",
                severity="error",
                message=f"Container '{cname}' sets runAsUser: 0 (root).",
                path=path,
                line=_line_of(sec, "runAsUser", sec_line),
                resource=res_label,
            )
        )
    elif p_run_as_user == 0 and (c_run_as_user is None or c_run_as_user == 0):
        findings.append(
            Finding(
                rule_id="K8S003",
                severity="error",
                message=f"Container '{cname}' inherits pod securityContext.runAsUser: 0 (root).",
                path=path,
                line=_line_of(pod_sec, "runAsUser", c_line),
                resource=res_label,
            )
        )
    elif effective_non_root is not True:
        line = _line_of(sec, "runAsNonRoot", sec_line) if "runAsNonRoot" in sec else sec_line
        findings.append(
            Finding(
                rule_id="K8S003",
                severity="error",
                message=f"Container '{cname}' does not enforce runAsNonRoot: true.",
                path=path,
                line=line,
                resource=res_label,
            )
        )

    # K8S005: Dangerous Linux capabilities or missing capabilities.drop: [ALL]
    caps = sec.get("capabilities")
    if isinstance(caps, dict):
        caps_line = _line_of(sec, "capabilities", sec_line)
        added = caps.get("add")
        if isinstance(added, list):
            for idx, cap in enumerate(added):
                cap_u = str(cap).strip().upper()
                if cap_u in DANGEROUS_CAPABILITIES:
                    item_line = added.item_line(idx, caps_line) if isinstance(added, LineList) else _line_of(caps, "add", caps_line)
                    findings.append(
                        Finding(
                            rule_id="K8S005",
                            severity="error",
                            message=f"Container '{cname}' adds dangerous Linux capability '{cap_u}'.",
                            path=path,
                            line=item_line,
                            resource=res_label,
                        )
                    )
        dropped = caps.get("drop")
        dropped_upper = {str(c).strip().upper() for c in dropped} if isinstance(dropped, list) else set()
        if "ALL" not in dropped_upper:
            findings.append(
                Finding(
                    rule_id="K8S005",
                    severity="warning",
                    message=f"Container '{cname}' does not drop ALL Linux capabilities.",
                    path=path,
                    line=_line_of(caps, "drop", caps_line),
                    resource=res_label,
                )
            )
    else:
        findings.append(
            Finding(
                rule_id="K8S005",
                severity="warning",
                message=f"Container '{cname}' does not drop ALL Linux capabilities (capabilities.drop: [ALL]).",
                path=path,
                line=sec_line,
                resource=res_label,
            )
        )

    # K8S007: Mutable image tag
    image = container.get("image")
    if isinstance(image, str) and _is_mutable_image(image):
        findings.append(
            Finding(
                rule_id="K8S007",
                severity="warning",
                message=f"Container '{cname}' uses mutable image reference '{image}'.",
                path=path,
                line=_line_of(container, "image", c_line),
                resource=res_label,
            )
        )

    # K8S008: Writable root filesystem
    if sec.get("readOnlyRootFilesystem") is not True:
        line = _line_of(sec, "readOnlyRootFilesystem", sec_line) if "readOnlyRootFilesystem" in sec else sec_line
        findings.append(
            Finding(
                rule_id="K8S008",
                severity="warning",
                message=f"Container '{cname}' does not set securityContext.readOnlyRootFilesystem: true.",
                path=path,
                line=line,
                resource=res_label,
            )
        )

    # K8S009: Missing CPU or memory resource limits
    resources = container.get("resources")
    limits = resources.get("limits") if isinstance(resources, dict) else None
    has_cpu = isinstance(limits, dict) and limits.get("cpu") not in (None, "")
    has_mem = isinstance(limits, dict) and limits.get("memory") not in (None, "")
    if not (has_cpu and has_mem):
        missing = []
        if not has_cpu:
            missing.append("cpu")
        if not has_mem:
            missing.append("memory")
        res_line = _line_of(container, "resources", c_line) if isinstance(resources, dict) else c_line
        findings.append(
            Finding(
                rule_id="K8S009",
                severity="warning",
                message=f"Container '{cname}' is missing resources.limits for {', '.join(missing)}.",
                path=path,
                line=res_line,
                resource=res_label,
            )
        )

    # K8S011: Hardcoded plaintext secrets in env
    env_list = container.get("env")
    if isinstance(env_list, list):
        for env_item in env_list:
            if not isinstance(env_item, dict):
                continue
            env_name = str(env_item.get("name") or "")
            if not _is_secret_env_name(env_name):
                continue
            if "valueFrom" in env_item and env_item.get("valueFrom"):
                continue
            val = env_item.get("value")
            if (
                isinstance(val, str)
                and val.strip()
                and not _is_placeholder(val)
                and not (val.strip().startswith("$(") and val.strip().endswith(")"))
            ):
                e_line = _line_of(env_item, "value", _line_of(env_item, "name", c_line))
                findings.append(
                    Finding(
                        rule_id="K8S011",
                        severity="error",
                        message=f"Container '{cname}' sets secret-like env var '{env_name}' as a plaintext literal value.",
                        path=path,
                        line=e_line,
                        resource=res_label,
                    )
                )

    # K8S014: seccompProfile
    _check_seccomp(sec, pod_sec, path, res_label, cname, sec_line, findings)

    # K8S016: hostPort binding
    ports = container.get("ports")
    if isinstance(ports, list):
        for p_item in ports:
            if isinstance(p_item, dict):
                hp = p_item.get("hostPort")
                if isinstance(hp, int) and hp > 0:
                    findings.append(
                        Finding(
                            rule_id="K8S016",
                            severity="error",
                            message=f"Container '{cname}' binds hostPort {hp} directly on the node.",
                            path=path,
                            line=_line_of(p_item, "hostPort", c_line),
                            resource=res_label,
                        )
                    )

    # K8S018: procMount: Unmasked
    if str(sec.get("procMount") or "").strip().lower() == "unmasked":
        findings.append(
            Finding(
                rule_id="K8S018",
                severity="warning",
                message=f"Container '{cname}' sets securityContext.procMount: Unmasked.",
                path=path,
                line=_line_of(sec, "procMount", sec_line),
                resource=res_label,
            )
        )

    # K8S019: AppArmor / SELinux
    _check_apparmor_selinux(sec, pod_sec, path, res_label, cname, sec_line, findings)


def _audit_pod_spec(
    pod_spec: dict[str, Any],
    path: str,
    resource: str,
    findings: list[Finding],
    fallback_line: int,
    pod_annotations: dict[str, Any] | None = None,
) -> None:
    # K8S004: Host namespace sharing
    for field in ("hostNetwork", "hostPID", "hostIPC"):
        if pod_spec.get(field) is True:
            findings.append(
                Finding(
                    rule_id="K8S004",
                    severity="error",
                    message=f"Workload enables {field}: true (host namespace sharing).",
                    path=path,
                    line=_line_of(pod_spec, field, fallback_line),
                    resource=resource,
                )
            )

    # K8S020: shareProcessNamespace: true
    if pod_spec.get("shareProcessNamespace") is True:
        findings.append(
            Finding(
                rule_id="K8S020",
                severity="warning",
                message="Workload enables shareProcessNamespace: true across containers.",
                path=path,
                line=_line_of(pod_spec, "shareProcessNamespace", fallback_line),
                resource=resource,
            )
        )

    # K8S006 / K8S015: hostPath volume mounts
    volumes = pod_spec.get("volumes")
    if isinstance(volumes, list):
        for vol in volumes:
            if not isinstance(vol, dict):
                continue
            hp = vol.get("hostPath")
            if isinstance(hp, dict) and isinstance(hp.get("path"), str):
                hp_path = hp["path"]
                if _is_placeholder(hp_path):
                    continue
                if _is_sensitive_host_path(hp_path):
                    findings.append(
                        Finding(
                            rule_id="K8S006",
                            severity="error",
                            message=f"Volume '{vol.get('name', 'unnamed')}' mounts sensitive hostPath '{hp_path}'.",
                            path=path,
                            line=_line_of(hp, "path", _line_of(vol, "hostPath", fallback_line)),
                            resource=resource,
                        )
                    )
                else:
                    findings.append(
                        Finding(
                            rule_id="K8S015",
                            severity="warning",
                            message=f"Volume '{vol.get('name', 'unnamed')}' uses hostPath '{hp_path}' (violates Pod Security Standards Restricted).",
                            path=path,
                            line=_line_of(hp, "path", _line_of(vol, "hostPath", fallback_line)),
                            resource=resource,
                        )
                    )

    # K8S011: automountServiceAccountToken: true
    if pod_spec.get("automountServiceAccountToken") is True:
        findings.append(
            Finding(
                rule_id="K8S011",
                severity="error",
                message="Workload explicitly sets automountServiceAccountToken: true.",
                path=path,
                line=_line_of(pod_spec, "automountServiceAccountToken", fallback_line),
                resource=resource,
            )
        )

    # K8S019: legacy AppArmor unconfined annotation
    if isinstance(pod_annotations, dict):
        for ak, av in pod_annotations.items():
            if str(ak).startswith("container.apparmor.security.beta.kubernetes.io/") and str(av).strip().lower() == "unconfined":
                findings.append(
                    Finding(
                        rule_id="K8S019",
                        severity="warning",
                        message=f"Pod annotation '{ak}' disables AppArmor (unconfined).",
                        path=path,
                        line=_line_of(pod_annotations, str(ak), fallback_line),
                        resource=resource,
                    )
                )

    pod_sec = pod_spec.get("securityContext")
    if not isinstance(pod_sec, dict):
        pod_sec = {}

    # K8S018: unsafe sysctls
    sysctls = pod_sec.get("sysctls")
    if isinstance(sysctls, list):
        for sc in sysctls:
            if isinstance(sc, dict) and isinstance(sc.get("name"), str):
                sname = sc["name"].strip()
                if sname and sname not in SAFE_SYSCTLS:
                    findings.append(
                        Finding(
                            rule_id="K8S018",
                            severity="warning",
                            message=f"Pod configures unsafe sysctl '{sname}'.",
                            path=path,
                            line=_line_of(sc, "name", _line_of(pod_sec, "sysctls", fallback_line)),
                            resource=resource,
                        )
                    )

    for group in ("containers", "initContainers", "ephemeralContainers"):
        c_list = pod_spec.get(group)
        if isinstance(c_list, list):
            for idx, c in enumerate(c_list):
                if isinstance(c, dict):
                    c_fb = c_list.item_line(idx, fallback_line) if isinstance(c_list, LineList) else fallback_line
                    _audit_container(c, pod_sec, path, resource, findings, c_fb)


def _audit_rbac(doc: dict[str, Any], kind: str, path: str, resource: str, findings: list[Finding]) -> None:
    doc_line = _line_of(doc, "kind", 1)
    if kind in ("Role", "ClusterRole"):
        rules = doc.get("rules")
        if isinstance(rules, list):
            for idx, rule in enumerate(rules):
                if not isinstance(rule, dict):
                    continue
                r_line = rules.item_line(idx, doc_line) if isinstance(rules, LineList) else doc_line
                has_wildcard = False
                for field in ("verbs", "resources", "apiGroups"):
                    vals = rule.get(field)
                    if isinstance(vals, list) and any(str(v).strip() == "*" for v in vals):
                        has_wildcard = True
                        findings.append(
                            Finding(
                                rule_id="K8S010",
                                severity="error",
                                message=f"{kind} grants wildcard '*' in RBAC rule {field}.",
                                path=path,
                                line=_line_of(rule, field, r_line),
                                resource=resource,
                            )
                        )
                if not has_wildcard:
                    verbs = {str(v).strip().lower() for v in (rule.get("verbs") or [])} if isinstance(rule.get("verbs"), list) else set()
                    resources = {str(r).strip().lower() for r in (rule.get("resources") or [])} if isinstance(rule.get("resources"), list) else set()
                    if "secrets" in resources and verbs & {"get", "list", "watch"}:
                        findings.append(
                            Finding(
                                rule_id="K8S017",
                                severity="error",
                                message=f"{kind} grants read access ({', '.join(sorted(verbs & {'get', 'list', 'watch'}))}) to Kubernetes secrets.",
                                path=path,
                                line=_line_of(rule, "resources", r_line),
                                resource=resource,
                            )
                        )
                    if ({"pods/exec", "pods/attach"} & resources) and ("create" in verbs):
                        findings.append(
                            Finding(
                                rule_id="K8S017",
                                severity="error",
                                message=f"{kind} grants create permission on {', '.join(sorted({'pods/exec', 'pods/attach'} & resources))}.",
                                path=path,
                                line=_line_of(rule, "resources", r_line),
                                resource=resource,
                            )
                        )
                    if verbs & {"impersonate", "escalate", "bind"}:
                        findings.append(
                            Finding(
                                rule_id="K8S017",
                                severity="error",
                                message=f"{kind} grants privilege-escalation RBAC verb(s): {', '.join(sorted(verbs & {'impersonate', 'escalate', 'bind'}))}.",
                                path=path,
                                line=_line_of(rule, "verbs", r_line),
                                resource=resource,
                            )
                        )
    elif kind in ("RoleBinding", "ClusterRoleBinding"):
        role_ref = doc.get("roleRef")
        if isinstance(role_ref, dict) and str(role_ref.get("name") or "") == "cluster-admin":
            findings.append(
                Finding(
                    rule_id="K8S010",
                    severity="error",
                    message=f"{kind} binds the privileged 'cluster-admin' role.",
                    path=path,
                    line=_line_of(role_ref, "name", _line_of(doc, "roleRef", doc_line)),
                    resource=resource,
                )
            )
        subjects = doc.get("subjects")
        if isinstance(subjects, list):
            for subj in subjects:
                if isinstance(subj, dict):
                    sname = str(subj.get("name") or "").strip()
                    if sname in ("system:anonymous", "system:unauthenticated"):
                        findings.append(
                            Finding(
                                rule_id="K8S021",
                                severity="error",
                                message=f"{kind} grants permissions to unauthenticated subject '{sname}'.",
                                path=path,
                                line=_line_of(subj, "name", doc_line),
                                resource=resource,
                            )
                        )


def _audit_ingress_and_gateway(doc: dict[str, Any], kind: str, path: str, resource: str, findings: list[Finding]) -> None:
    doc_line = _line_of(doc, "kind", 1)
    meta = doc.get("metadata")
    annotations = meta.get("annotations") if isinstance(meta, dict) and isinstance(meta.get("annotations"), dict) else {}

    if kind == "Ingress":
        spec = doc.get("spec")
        tls = spec.get("tls") if isinstance(spec, dict) else None
        if not isinstance(tls, list) or len(tls) == 0:
            findings.append(
                Finding(
                    rule_id="K8S012",
                    severity="warning",
                    message="Ingress resource has no spec.tls configuration (unencrypted HTTP).",
                    path=path,
                    line=_line_of(doc, "spec", doc_line),
                    resource=resource,
                )
            )

        # K8S022: HTTPS redirect disabled
        for key in ("nginx.ingress.kubernetes.io/ssl-redirect", "nginx.ingress.kubernetes.io/force-ssl-redirect"):
            if key in annotations and str(annotations[key]).strip().lower() == "false":
                findings.append(
                    Finding(
                        rule_id="K8S022",
                        severity="warning",
                        message=f"Ingress annotation '{key}: false' disables HTTPS redirect.",
                        path=path,
                        line=_line_of(annotations, key, doc_line),
                        resource=resource,
                    )
                )

    # PQC001: Quantum-vulnerable TLS policy annotations on Ingress/Gateway
    for key in _TLS_PROTOCOL_ANNOTATIONS:
        if key in annotations:
            val = str(annotations[key])
            if is_pqc_vulnerable_tls_policy(val):
                findings.append(
                    Finding(
                        rule_id="PQC001",
                        severity="info",
                        message=f"{kind} annotation '{key}' uses quantum-vulnerable / pre-TLS-1.3 policy '{val}' (NIST FIPS 203 / CNSA 2.0).",
                        path=path,
                        line=_line_of(annotations, key, doc_line),
                        resource=resource,
                    )
                )

    # PQC004: Classical-only ECDH curves on Ingress/Gateway
    for key in _TLS_CURVE_ANNOTATIONS:
        if key in annotations:
            val = str(annotations[key])
            if is_classical_only_curve_policy(val):
                findings.append(
                    Finding(
                        rule_id="PQC004",
                        severity="info",
                        message=f"{kind} annotation '{key}' specifies classical-only curve '{val}' without hybrid ML-KEM (NIST FIPS 203 / CNSA 2.0).",
                        path=path,
                        line=_line_of(annotations, key, doc_line),
                        resource=resource,
                    )
                )


def _audit_cert_manager_certificate(doc: dict[str, Any], path: str, resource: str, findings: list[Finding]) -> None:
    """PQC002: cert-manager Certificate requesting classical RSA-2048/ECDSA P-256 without PQC readiness metadata."""
    api = str(doc.get("apiVersion") or "")
    if "cert-manager.io" not in api:
        return
    meta = doc.get("metadata")
    annotations = meta.get("annotations") if isinstance(meta, dict) and isinstance(meta.get("annotations"), dict) else {}
    if has_pqc_migration_metadata(annotations):
        return
    doc_line = _line_of(doc, "kind", 1)
    spec = doc.get("spec")
    if not isinstance(spec, dict):
        return
    pk = spec.get("privateKey")
    pk_dict = pk if isinstance(pk, dict) else {}
    alg = str(pk_dict.get("algorithm") or "RSA").strip().upper()
    size = pk_dict.get("size")
    if alg == "RSA" and (size is None or (isinstance(size, int) and size <= 2048)):
        findings.append(
            Finding(
                rule_id="PQC002",
                severity="info",
                message=f"cert-manager Certificate uses classical RSA-{size or 2048} without PQC migration metadata (NIST FIPS 204 / CNSA 2.0).",
                path=path,
                line=_line_of(pk_dict, "algorithm", _line_of(spec, "privateKey", doc_line)),
                resource=resource,
            )
        )
    elif alg == "ECDSA" and (size is None or (isinstance(size, int) and size <= 256)):
        findings.append(
            Finding(
                rule_id="PQC002",
                severity="info",
                message=f"cert-manager Certificate uses classical ECDSA P-{size or 256} without PQC migration metadata (NIST FIPS 204 / CNSA 2.0).",
                path=path,
                line=_line_of(pk_dict, "algorithm", _line_of(spec, "privateKey", doc_line)),
                resource=resource,
            )
        )


def _is_default_deny_network_policy(doc: dict[str, Any]) -> bool:
    if str(doc.get("kind") or "") != "NetworkPolicy":
        return False
    spec = doc.get("spec")
    if not isinstance(spec, dict):
        return False
    selector = spec.get("podSelector")
    if not isinstance(selector, dict) or len(selector) != 0:
        return False
    ptypes = spec.get("policyTypes")
    if isinstance(ptypes, list) and any(str(t).strip() == "Ingress" for t in ptypes):
        ing = spec.get("ingress")
        if ing is None or (isinstance(ing, list) and len(ing) == 0):
            return True
    if "ingress" not in spec and ptypes is None:
        return True
    return False


def _audit_k8s_document(doc: dict[str, Any], path: str, findings: list[Finding]) -> None:
    kind = str(doc.get("kind") or "")
    if kind == "List" and isinstance(doc.get("items"), list):
        for item in doc["items"]:
            if isinstance(item, dict):
                _audit_k8s_document(item, path, findings)
        return

    meta = doc.get("metadata")
    name = str(meta.get("name")) if isinstance(meta, dict) and meta.get("name") else "unnamed"
    namespace = str(meta.get("namespace")) if isinstance(meta, dict) and meta.get("namespace") else ""
    resource = f"{kind}/{name}" if kind else name
    doc_line = _line_of(doc, "kind", 1)

    if kind in WORKLOAD_KINDS:
        # K8S020: Explicit default namespace
        if namespace == "default":
            findings.append(
                Finding(
                    rule_id="K8S020",
                    severity="warning",
                    message=f"{kind} '{name}' explicitly deploys into the 'default' namespace.",
                    path=path,
                    line=_line_of(meta, "namespace", doc_line) if isinstance(meta, dict) else doc_line,
                    resource=resource,
                )
            )
        pod_annotations: dict[str, Any] | None = None
        if kind == "PodTemplate":
            tpl = doc.get("template")
            pod_spec = tpl.get("spec") if isinstance(tpl, dict) else None
            pod_meta = tpl.get("metadata") if isinstance(tpl, dict) else None
            if isinstance(pod_meta, dict) and isinstance(pod_meta.get("annotations"), dict):
                pod_annotations = pod_meta["annotations"]
        else:
            spec = doc.get("spec")
            if not isinstance(spec, dict):
                return
            if kind == "Pod":
                pod_spec = spec
                if isinstance(meta, dict) and isinstance(meta.get("annotations"), dict):
                    pod_annotations = meta["annotations"]
            elif kind == "CronJob":
                jt = spec.get("jobTemplate")
                tpl = jt.get("spec", {}).get("template") if isinstance(jt, dict) and isinstance(jt.get("spec"), dict) else None
                pod_spec = tpl.get("spec") if isinstance(tpl, dict) else None
                pod_meta = tpl.get("metadata") if isinstance(tpl, dict) else None
                if isinstance(pod_meta, dict) and isinstance(pod_meta.get("annotations"), dict):
                    pod_annotations = pod_meta["annotations"]
            else:
                tpl = spec.get("template")
                pod_spec = tpl.get("spec") if isinstance(tpl, dict) else None
                pod_meta = tpl.get("metadata") if isinstance(tpl, dict) else None
                if isinstance(pod_meta, dict) and isinstance(pod_meta.get("annotations"), dict):
                    pod_annotations = pod_meta["annotations"]
        if isinstance(pod_spec, dict):
            _audit_pod_spec(pod_spec, path, resource, findings, _line_of(pod_spec, None, doc_line), pod_annotations)

    elif kind == "ServiceAccount":
        if doc.get("automountServiceAccountToken") is True:
            findings.append(
                Finding(
                    rule_id="K8S011",
                    severity="error",
                    message="ServiceAccount explicitly sets automountServiceAccountToken: true.",
                    path=path,
                    line=_line_of(doc, "automountServiceAccountToken", doc_line),
                    resource=resource,
                )
            )

    elif kind in ("Role", "ClusterRole", "RoleBinding", "ClusterRoleBinding"):
        _audit_rbac(doc, kind, path, resource, findings)

    elif kind == "Service":
        spec = doc.get("spec")
        if isinstance(spec, dict) and str(spec.get("type") or "") == "NodePort":
            findings.append(
                Finding(
                    rule_id="K8S012",
                    severity="warning",
                    message="Service exposes workload via type: NodePort.",
                    path=path,
                    line=_line_of(spec, "type", _line_of(doc, "spec", doc_line)),
                    resource=resource,
                )
            )

    elif kind in ("Ingress", "Gateway"):
        _audit_ingress_and_gateway(doc, kind, path, resource, findings)

    elif kind == "Certificate":
        _audit_cert_manager_certificate(doc, path, resource, findings)


def _flatten_k8s_docs(docs: list[Any]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for doc in docs:
        if not isinstance(doc, dict):
            continue
        if str(doc.get("kind") or "") == "List" and isinstance(doc.get("items"), list):
            for item in doc["items"]:
                if isinstance(item, dict):
                    out.append(item)
        else:
            out.append(doc)
    return out


def audit_k8s_documents(docs: list[Any], path: str) -> list[Finding]:
    findings: list[Finding] = []
    flat = _flatten_k8s_docs(docs)
    for doc in flat:
        _audit_k8s_document(doc, path, findings)

    # K8S013: Missing default-deny NetworkPolicy in multi-resource / namespace workload manifests
    has_namespace_or_network = any(
        str(d.get("kind") or "") in ("Namespace", "Service", "Ingress", "Gateway") for d in flat
    )
    if len(flat) > 1 and has_namespace_or_network:
        covered_namespaces: set[str] = set()
        for d in flat:
            if _is_default_deny_network_policy(d):
                meta = d.get("metadata")
                ns = str(meta.get("namespace") or "default") if isinstance(meta, dict) else "default"
                covered_namespaces.add(ns)

        flagged_ns: set[str] = set()
        for d in flat:
            kind = str(d.get("kind") or "")
            if kind not in WORKLOAD_KINDS:
                continue
            meta = d.get("metadata")
            ns = str(meta.get("namespace") or "default") if isinstance(meta, dict) else "default"
            if ns not in covered_namespaces and ns not in flagged_ns:
                flagged_ns.add(ns)
                name = str(meta.get("name") or "unnamed") if isinstance(meta, dict) else "unnamed"
                findings.append(
                    Finding(
                        rule_id="K8S013",
                        severity="warning",
                        message=f"Namespace '{ns}' contains workloads ({kind}/{name}) without a default-deny NetworkPolicy.",
                        path=path,
                        line=_line_of(d, "kind", 1),
                        resource=f"Namespace/{ns}",
                    )
                )

    return findings


def audit_helm_values(doc: Any, path: str) -> list[Finding]:
    """Audit a Helm values.yaml document for insecure default security values."""
    if not isinstance(doc, dict):
        return []
    findings: list[Finding] = []
    resource = "helm-values"
    root_line = _line_of(doc, None, 1)

    sec = doc.get("securityContext")
    pod_sec = doc.get("podSecurityContext")
    sec_dict = sec if isinstance(sec, dict) else {}
    pod_sec_dict = pod_sec if isinstance(pod_sec, dict) else {}
    sec_line = _line_of(doc, "securityContext", root_line)

    if sec_dict.get("privileged") is True:
        findings.append(
            Finding(
                rule_id="K8S001",
                severity="error",
                message="Helm values enable securityContext.privileged: true.",
                path=path,
                line=_line_of(sec_dict, "privileged", sec_line),
                resource=resource,
            )
        )

    if "securityContext" in doc and sec_dict.get("allowPrivilegeEscalation") is not False:
        findings.append(
            Finding(
                rule_id="K8S002",
                severity="error",
                message="Helm values do not set securityContext.allowPrivilegeEscalation: false.",
                path=path,
                line=_line_of(sec_dict, "allowPrivilegeEscalation", sec_line),
                resource=resource,
            )
        )

    if sec_dict.get("runAsUser") == 0 or pod_sec_dict.get("runAsUser") == 0:
        line = _line_of(sec_dict, "runAsUser", sec_line) if sec_dict.get("runAsUser") == 0 else _line_of(pod_sec_dict, "runAsUser", _line_of(doc, "podSecurityContext", root_line))
        findings.append(
            Finding(
                rule_id="K8S003",
                severity="error",
                message="Helm values set runAsUser: 0 (root).",
                path=path,
                line=line,
                resource=resource,
            )
        )
    elif ("securityContext" in doc or "podSecurityContext" in doc) and (
        sec_dict.get("runAsNonRoot") is False
        or (sec_dict.get("runAsNonRoot") is None and pod_sec_dict.get("runAsNonRoot") is False)
        or (sec_dict.get("runAsNonRoot") is not True and pod_sec_dict.get("runAsNonRoot") is not True)
    ):
        findings.append(
            Finding(
                rule_id="K8S003",
                severity="error",
                message="Helm values do not enforce runAsNonRoot: true.",
                path=path,
                line=sec_line,
                resource=resource,
            )
        )

    for field in ("hostNetwork", "hostPID", "hostIPC"):
        if doc.get(field) is True:
            findings.append(
                Finding(
                    rule_id="K8S004",
                    severity="error",
                    message=f"Helm values enable {field}: true.",
                    path=path,
                    line=_line_of(doc, field, root_line),
                    resource=resource,
                )
            )

    caps = sec_dict.get("capabilities")
    if isinstance(caps, dict):
        added = caps.get("add")
        if isinstance(added, list):
            for cap in added:
                if str(cap).strip().upper() in DANGEROUS_CAPABILITIES:
                    findings.append(
                        Finding(
                            rule_id="K8S005",
                            severity="error",
                            message=f"Helm values add dangerous Linux capability '{str(cap).strip().upper()}'.",
                            path=path,
                            line=_line_of(caps, "add", _line_of(sec_dict, "capabilities", sec_line)),
                            resource=resource,
                        )
                    )
        dropped = caps.get("drop")
        dropped_u = {str(c).strip().upper() for c in dropped} if isinstance(dropped, list) else set()
        if "ALL" not in dropped_u:
            findings.append(
                Finding(
                    rule_id="K8S005",
                    severity="warning",
                    message="Helm values do not drop ALL Linux capabilities.",
                    path=path,
                    line=_line_of(caps, "drop", _line_of(sec_dict, "capabilities", sec_line)),
                    resource=resource,
                )
            )

    vols = doc.get("volumes")
    if isinstance(vols, list):
        for vol in vols:
            if isinstance(vol, dict) and isinstance(vol.get("hostPath"), dict):
                hp_path = vol["hostPath"].get("path")
                if isinstance(hp_path, str) and _is_sensitive_host_path(hp_path):
                    findings.append(
                        Finding(
                            rule_id="K8S006",
                            severity="error",
                            message=f"Helm values mount sensitive hostPath '{hp_path}'.",
                            path=path,
                            line=_line_of(vol["hostPath"], "path", _line_of(doc, "volumes", root_line)),
                            resource=resource,
                        )
                    )

    image = doc.get("image")
    if isinstance(image, dict):
        tag = image.get("tag")
        digest = image.get("digest")
        if not (isinstance(digest, str) and digest.strip()):
            if tag is None or str(tag).strip() == "" or str(tag).strip().lower() == "latest":
                findings.append(
                    Finding(
                        rule_id="K8S007",
                        severity="warning",
                        message=f"Helm values use mutable image tag '{tag if tag is not None else ''}'.",
                        path=path,
                        line=_line_of(image, "tag", _line_of(doc, "image", root_line)),
                        resource=resource,
                    )
                )
    elif isinstance(image, str) and _is_mutable_image(image):
        findings.append(
            Finding(
                rule_id="K8S007",
                severity="warning",
                message=f"Helm values use mutable image '{image}'.",
                path=path,
                line=_line_of(doc, "image", root_line),
                resource=resource,
            )
        )

    if "securityContext" in doc and sec_dict.get("readOnlyRootFilesystem") is not True:
        findings.append(
            Finding(
                rule_id="K8S008",
                severity="warning",
                message="Helm values do not set securityContext.readOnlyRootFilesystem: true.",
                path=path,
                line=_line_of(sec_dict, "readOnlyRootFilesystem", sec_line),
                resource=resource,
            )
        )

    if "resources" in doc or "image" in doc or "securityContext" in doc:
        res_block = doc.get("resources")
        limits = res_block.get("limits") if isinstance(res_block, dict) else None
        has_cpu = isinstance(limits, dict) and limits.get("cpu") not in (None, "")
        has_mem = isinstance(limits, dict) and limits.get("memory") not in (None, "")
        if not (has_cpu and has_mem):
            findings.append(
                Finding(
                    rule_id="K8S009",
                    severity="warning",
                    message="Helm values resources block is missing limits.cpu or limits.memory.",
                    path=path,
                    line=_line_of(doc, "resources", root_line),
                    resource=resource,
                )
            )

    sa = doc.get("serviceAccount")
    if isinstance(sa, dict) and sa.get("automountServiceAccountToken") is True:
        findings.append(
            Finding(
                rule_id="K8S011",
                severity="error",
                message="Helm values explicitly set serviceAccount.automountServiceAccountToken: true.",
                path=path,
                line=_line_of(sa, "automountServiceAccountToken", _line_of(doc, "serviceAccount", root_line)),
                resource=resource,
            )
        )
    if doc.get("automountServiceAccountToken") is True:
        findings.append(
            Finding(
                rule_id="K8S011",
                severity="error",
                message="Helm values explicitly set automountServiceAccountToken: true.",
                path=path,
                line=_line_of(doc, "automountServiceAccountToken", root_line),
                resource=resource,
            )
        )

    env_val = doc.get("env")
    if isinstance(env_val, dict):
        for k, v in env_val.items():
            if _is_secret_env_name(str(k)) and isinstance(v, str) and v.strip():
                findings.append(
                    Finding(
                        rule_id="K8S011",
                        severity="error",
                        message=f"Helm env sets secret-like key '{k}' as a plaintext literal.",
                        path=path,
                        line=_line_of(env_val, str(k), _line_of(doc, "env", root_line)),
                        resource=resource,
                    )
                )

    svc = doc.get("service")
    if isinstance(svc, dict) and str(svc.get("type") or "") == "NodePort":
        findings.append(
            Finding(
                rule_id="K8S012",
                severity="warning",
                message="Helm service exposes workload via type: NodePort.",
                path=path,
                line=_line_of(svc, "type", _line_of(doc, "service", root_line)),
                resource=resource,
            )
        )

    ing = doc.get("ingress")
    if isinstance(ing, dict) and ing.get("enabled") is True:
        tls = ing.get("tls")
        if not isinstance(tls, list) or len(tls) == 0:
            findings.append(
                Finding(
                    rule_id="K8S012",
                    severity="warning",
                    message="Helm ingress is enabled without TLS configuration (ingress.tls).",
                    path=path,
                    line=_line_of(doc, "ingress", root_line),
                    resource=resource,
                )
            )

    return findings
