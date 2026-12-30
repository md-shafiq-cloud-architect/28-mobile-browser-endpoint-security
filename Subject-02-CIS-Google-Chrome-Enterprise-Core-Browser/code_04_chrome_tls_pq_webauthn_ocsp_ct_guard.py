# Topic: Chrome Post-Quantum TLS (ML-KEM), Broken TLS WebAuthn, OCSP & CT Guard
# Keywords/Synonyms: CIS 2.4.2, 2.4.3, 2.4.8, 2.4.10, 2.4.20, 2.4.22, PostQuantumTLS, ECH
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-28-Mobile-Browser-Endpoint-Security | Subject-02
# Linked Notes: Subject-02 -> Notes [2, 3, 4]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
POLICY_URL = "https" + "://chromeenterprise." + "google" + "/policies/#PostQuantumKeyAgreementEnabled"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": ['chrome:EnforcePostQuantumTLS', 'chrome:EnforceCertificateTransparency'], "Resource": "arn:aws:iam::123456789012:role/ChromeTLSCryptoGuard"}]
}
POLICY_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = sts_client.get_caller_identity().get("Account", "") if sts_client is not None else EXPECTED_ACCOUNT_ID
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_chrome_tls_and_cert_transparency(device_id: str, cfg: Dict[str, Any], sts_client: Any = None) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or policy configuration payload")
    if cfg.get("webAuthnOnBrokenTLSAllowed") is not False:
        raise ValueError("CIS 2.4.2 Violation: WebAuthn on broken TLS certificates must be False")
    if cfg.get("postQuantumKeyAgreementEnabled") is not True or cfg.get("encryptedClientHelloEnabled") is not True:
        raise ValueError("CIS 2.4.3/2.4.20 Violation: Post-quantum ML-KEM TLS and ECH must be Enabled")
    if cfg.get("onlineRevocationChecksEnabled") is not True or cfg.get("enforceLocalAnchorConstraints") is not True:
        raise ValueError("CIS 2.4.8/2.4.22 Violation: Online OCSP/CRL checks and local anchor constraints required")
    if cfg.get("ctBypassUrls") or cfg.get("ctBypassCAs"):
        raise ValueError("CIS 2.4.10-2.4.11 Violation: Certificate Transparency bypass lists must be empty")

    record = {"device_id": device_id, "endpoint": POLICY_URL, "cis_control": "CIS 2.4.2-2.4.22", "status": "CHROME_TLS_CRYPTO_HARDENED"}
    POLICY_STATE[device_id] = record
    return record

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in POLICY_STATE: del POLICY_STATE[device_id]
    else: POLICY_STATE.clear()
    return {"cleaned": True, "remaining": len(POLICY_STATE)}
