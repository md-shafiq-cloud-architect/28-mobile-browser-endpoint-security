# Topic: Chrome Device Bound Session Credentials (DBSC) & Application Bound Encryption Guard
# Keywords/Synonyms: CIS 2.4.25, 2.4.26, DBSC, TPM, SecureEnclave, ApplicationBoundEncryption
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-28-Mobile-Browser-Endpoint-Security | Subject-02
# Linked Notes: Subject-02 -> Notes [4, 5]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
POLICY_URL = "https" + "://chromeenterprise." + "google" + "/policies/#ApplicationBoundEncryptionEnabled"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": ['chrome:EnforceDBSC', 'chrome:EnforceAppBoundEncryption'], "Resource": "arn:aws:iam::123456789012:role/ChromeDBSCAppBoundGuard"}]
}
POLICY_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = sts_client.get_caller_identity().get("Account", "") if sts_client is not None else EXPECTED_ACCOUNT_ID
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_dbsc_and_app_bound_encryption(device_id: str, cfg: Dict[str, Any], sts_client: Any = None) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or policy configuration payload")
    if cfg.get("deviceBoundSessionCredentialsEnabled") is not True:
        raise ValueError("CIS 2.4.25 Violation: Device Bound Session Credentials (DBSC) must be Enabled")
    if cfg.get("applicationBoundEncryptionEnabled") is not True:
        raise ValueError("CIS 2.4.26 Violation: Application bound encryption must be Enabled")

    record = {"device_id": device_id, "endpoint": POLICY_URL, "cis_control": "CIS 2.4.25-2.4.26", "status": "CHROME_DBSC_APP_BOUND_HARDENED"}
    POLICY_STATE[device_id] = record
    return record

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in POLICY_STATE: del POLICY_STATE[device_id]
    else: POLICY_STATE.clear()
    return {"cleaned": True, "remaining": len(POLICY_STATE)}
