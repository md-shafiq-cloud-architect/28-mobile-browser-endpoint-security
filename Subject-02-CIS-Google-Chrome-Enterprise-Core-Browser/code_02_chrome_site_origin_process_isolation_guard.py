# Topic: Chrome Enterprise Site Isolation & Origin-Keyed Process Isolation Guard
# Keywords/Synonyms: CIS 2.3.1, 2.3.2, SitePerProcess, OriginKeyedProcessesEnabled, SpectreMeltdown
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-28-Mobile-Browser-Endpoint-Security | Subject-02
# Linked Notes: Subject-02 -> Notes [2]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
POLICY_URL = "https" + "://chromeenterprise." + "google" + "/policies/#SitePerProcess"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": ['chrome:EnforceSiteIsolation', 'chrome:EnforceOriginKeyedProcesses'], "Resource": "arn:aws:iam::123456789012:role/ChromeSiteIsolationGuard"}]
}
POLICY_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = sts_client.get_caller_identity().get("Account", "") if sts_client is not None else EXPECTED_ACCOUNT_ID
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_chrome_site_and_origin_isolation(device_id: str, cfg: Dict[str, Any], sts_client: Any = None) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or policy configuration payload")
    if cfg.get("sitePerProcess") is not True:
        raise ValueError("CIS 2.3.1 Violation: Require Site Isolation for all websites must be True")
    if cfg.get("originKeyedProcessesEnabled") is not True:
        raise ValueError("CIS 2.3.2 Violation: Isolate origins in separate processes must be True")

    record = {"device_id": device_id, "endpoint": POLICY_URL, "cis_control": "CIS 2.3.1-2.3.2", "status": "CHROME_PROCESS_ISOLATION_LOCKED"}
    POLICY_STATE[device_id] = record
    return record

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in POLICY_STATE: del POLICY_STATE[device_id]
    else: POLICY_STATE.clear()
    return {"cleaned": True, "remaining": len(POLICY_STATE)}
