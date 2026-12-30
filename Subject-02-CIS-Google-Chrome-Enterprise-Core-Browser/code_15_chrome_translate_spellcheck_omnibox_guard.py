# Topic: Chrome Google Translate, Spell Check Web Service, Network Prediction & Omnibox Guard
# Keywords/Synonyms: CIS 2.9.7, 2.9.8, 2.9.9, 2.9.10, 2.10.1, 2.10.2, 2.11.1, SearchSuggestEnabled
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-28-Mobile-Browser-Endpoint-Security | Subject-02
# Linked Notes: Subject-02 -> Notes [9, 10]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
POLICY_URL = "https" + "://chromeenterprise." + "google" + "/policies/#SearchSuggestEnabled"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": ['chrome:DisableCloudServicesLeakage'], "Resource": "arn:aws:iam::123456789012:role/ChromeCloudServicesGuard"}]
}
POLICY_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = sts_client.get_caller_identity().get("Account", "") if sts_client is not None else EXPECTED_ACCOUNT_ID
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_chrome_cloud_services_disabled(device_id: str, cfg: Dict[str, Any], sts_client: Any = None) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or policy configuration payload")
    for svc in ("googleTranslateEnabled", "spellCheckWebServiceEnabled", "networkPredictionEnabled", "alternateErrorPagesEnabled", "searchSuggestEnabled", "sidePanelSearchEnabled", "liveTranslateEnabled"):
        if cfg.get(svc) is not False:
            raise ValueError(f"CIS 2.9-2.11 Violation: {svc} must be Disabled")

    record = {"device_id": device_id, "endpoint": POLICY_URL, "cis_control": "CIS 2.9.7-2.11.1", "status": "CHROME_CLOUD_SERVICES_LOCKED"}
    POLICY_STATE[device_id] = record
    return record

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in POLICY_STATE: del POLICY_STATE[device_id]
    else: POLICY_STATE.clear()
    return {"cleaned": True, "remaining": len(POLICY_STATE)}
