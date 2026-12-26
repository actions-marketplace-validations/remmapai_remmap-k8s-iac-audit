"""Shared Post-Quantum Cryptography (PQC) readiness checks mapped to NIST FIPS 203/204/205 and CNSA 2.0."""

from __future__ import annotations

import re

# Policies that enforce TLS 1.2 (or older) without TLS 1.3 minimum, or classical-only TLS 1.2 suites.
# Note: Policies that explicitly require TLS 1.3 minimum (e.g. TLS13-1-3-*, TLS1_3, 1.3, TLSv1.3)
# or hybrid PQ policies (e.g. *-PQ-*) are treated as PQC-transition ready for PQC001.
_TLS13_ONLY_RE = re.compile(
    r"""(?:TLS13[-_.]1[-_.]3|TLSv?1[._-]?3|^[\s"']*1\.3[\s"']*$|PQ[-_.]?202\d|MLKEM|X25519MLKEM768)""",
    re.IGNORECASE,
)

_TLS_PRE13_RE = re.compile(
    r"""(?:TLSv?1[._-]?2|TLS1[._-]?2|^[\s"']*1\.2[\s"']*$|ELBSecurityPolicy-(?:FS|TLS|2016)|"""
    r"TLS13-1-2|TLSv1\.2_\d{4}|TLSv1\.1|TLSv1\.0|TLSv1$|SSLv[23])",
    re.IGNORECASE,
)

_CLASSICAL_CURVE_RE = re.compile(
    r"(?:prime256v1|secp256r1|P-?256|secp384r1|X25519(?!MLKEM))",
    re.IGNORECASE,
)

_HYBRID_PQ_CURVE_RE = re.compile(
    r"(?:MLKEM|X25519MLKEM768|SecP256r1MLKEM768|SecP384r1MLKEM1024|Kyber)",
    re.IGNORECASE,
)

# AWS / GCP / Azure KMS asymmetric key specs below CNSA 2.0 / quantum-vulnerable
QUANTUM_VULNERABLE_AWS_KMS_SPECS = {
    "RSA_2048",
    "ECC_NIST_P256",
    "ECC_SECG_P256K1",
}

QUANTUM_VULNERABLE_GCP_KMS_ALGORITHMS = {
    "RSA_SIGN_PSS_2048_SHA256",
    "RSA_SIGN_PKCS1_2048_SHA256",
    "RSA_SIGN_RAW_PKCS1_2048",
    "RSA_DECRYPT_OAEP_2048_SHA256",
    "RSA_DECRYPT_OAEP_2048_SHA1",
    "EC_SIGN_P256_SHA256",
    "EC_SIGN_SECP256K1_SHA256",
}

PQC_READY_ANNOTATIONS = (
    "pqc.remmap.com/migration-status",
    "pqc.remmap.com/readiness",
    "crypto.remmap.com/pqc-ready",
    "security.remmap.com/pqc-plan",
)


def is_pqc_vulnerable_tls_policy(value: str) -> bool:
    """Return True if a TLS policy string enforces < TLS 1.3 or allows TLS 1.2 downgrade without PQ."""
    s = value.strip()
    if not s:
        return False
    # Explicitly PQ or TLS 1.3-only policies pass
    if "PQ" in s.upper() or "MLKEM" in s.upper():
        return False
    if re.search(r"TLS13[-_.]1[-_.]2", s, re.IGNORECASE):
        return True
    if _TLS13_ONLY_RE.search(s):
        return False
    return bool(_TLS_PRE13_RE.search(s))


def is_classical_only_curve_policy(value: str) -> bool:
    """Return True if an explicit ECDH/TLS curve setting lists classical curves without hybrid ML-KEM."""
    s = value.strip()
    if not s:
        return False
    if _HYBRID_PQ_CURVE_RE.search(s):
        return False
    return bool(_CLASSICAL_CURVE_RE.search(s))


def has_pqc_migration_metadata(annotations: dict | None) -> bool:
    if not isinstance(annotations, dict):
        return False
    lower_keys = {str(k).lower(): str(v).strip().lower() for k, v in annotations.items()}
    for key in PQC_READY_ANNOTATIONS:
        if key in lower_keys and lower_keys[key] not in ("", "none", "false"):
            return True
    return False
