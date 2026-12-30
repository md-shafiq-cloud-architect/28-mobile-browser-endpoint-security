# Topic: Chrome Forensic Audit Trail (Disallow Incognito, Preserve History, Ephemeral Off)
# Keywords/Synonyms: CIS 2.4.4, 2.4.5, 2.4.6, 2.4.7, 2.9.2, 2.17.2, IncognitoModeAvailability
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-28-Mobile-Browser-Endpoint-Security | Subject-02
# Linked Notes: Subject-02 -> Notes [2, 3, 9, 13]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
POLICY_URL = "https" + "://chromeenterprise." + "google" + "/policies/#IncognitoModeAvailability"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": ['chrome:PreserveForensicHistory', 'chrome:DisableIncognitoAndGuest'], "Resource": "arn:aws:iam::123456789012:role/ChromeForensicHistoryGuard"}]
}
POLICY_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = sts_client.get_caller_identity().get("Account", "") if sts_client is not None else EXPECTED_ACCOUNT_ID
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_chrome_forensic_history_trail(device_id: str, cfg: Dict[str, Any], sts_client: Any = None) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or policy configuration payload")
    if cfg.get("incognitoModeDisabled") is not True or cfg.get("browserGuestModeDisabled") is not True:
        raise ValueError("CIS 2.4.4/2.9.2 Violation: Incognito mode and Guest mode must be disabled")
    if cfg.get("alwaysSaveBrowserHistory") is not True or cfg.get("allowClearingHistory") is not False:
        raise ValueError("CIS 2.4.5-2.4.6 Violation: Browser history must be saved and clearing disallowed")
    if cfg.get("forceEphemeralMode") is not False:
        raise ValueError("CIS 2.4.7 Violation: Ephemeral data wipe on close must be False")
    if cfg.get("diskCacheSizeBytes", 0) < 250609664:
        raise ValueError("CIS 2.17.2 Violation: Disk cache size must be >= 250609664 bytes")

    record = {"device_id": device_id, "endpoint": POLICY_URL, "cis_control": "CIS 2.4.4-2.17.2", "status": "CHROME_FORENSIC_TRAIL_LOCKED"}
    POLICY_STATE[device_id] = record
    return record

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in POLICY_STATE: del POLICY_STATE[device_id]
    else: POLICY_STATE.clear()
    return {"cleaned": True, "remaining": len(POLICY_STATE)}
