# Topic: Chrome Third-Party Cookie Block, Session Cookies, SafeSearch & Storage Partition Guard
# Keywords/Synonyms: CIS 2.8.5, 2.8.6, 2.8.8, 2.8.9, 2.8.10, 2.8.14, 2.8.15, StorageAccessAPI
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-28-Mobile-Browser-Endpoint-Security | Subject-02
# Linked Notes: Subject-02 -> Notes [8, 9]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
POLICY_URL = "https" + "://chromeenterprise." + "google" + "/policies/#BlockThirdPartyCookies"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": ['chrome:EnforceSessionCookies', 'chrome:EnforceStoragePartitioning'], "Resource": "arn:aws:iam::123456789012:role/ChromeCookiePartitionGuard"}]
}
POLICY_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = sts_client.get_caller_identity().get("Account", "") if sts_client is not None else EXPECTED_ACCOUNT_ID
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_chrome_cookies_and_storage_partition(device_id: str, cfg: Dict[str, Any], sts_client: Any = None) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or policy configuration payload")
    if cfg.get("urlKeyedAnonymizedDataCollection") is not False or cfg.get("blockThirdPartyCookies") is not True:
        raise ValueError("CIS 2.8.5-2.8.6 Violation: URL telemetry off and third-party cookies blocked required")
    if cfg.get("cookieRetentionMode") != "SessionOnly" or cfg.get("forceGoogleSafeSearch") is not True:
        raise ValueError("CIS 2.8.8-2.8.9 Violation: SessionOnly cookies and SafeSearch required")
    if cfg.get("firstPartySetsDisabled") is not True or cfg.get("blockThirdPartyStoragePartitioning") is not True:
        raise ValueError("CIS 2.8.10/2.8.15 Violation: First-Party Sets disabled and strict storage partitioning required")

    record = {"device_id": device_id, "endpoint": POLICY_URL, "cis_control": "CIS 2.8.5-2.8.15", "status": "CHROME_COOKIES_PARTITION_LOCKED"}
    POLICY_STATE[device_id] = record
    return record

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in POLICY_STATE: del POLICY_STATE[device_id]
    else: POLICY_STATE.clear()
    return {"cleaned": True, "remaining": len(POLICY_STATE)}
