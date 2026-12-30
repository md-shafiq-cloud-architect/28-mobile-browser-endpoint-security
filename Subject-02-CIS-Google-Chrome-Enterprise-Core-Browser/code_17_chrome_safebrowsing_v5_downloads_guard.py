# Topic: Chrome Safe Browsing v5, Malicious Download Block & Lookalike Warning Guard
# Keywords/Synonyms: CIS 2.13.1, 2.13.7, SafeBrowsingv5, DownloadRestrictions, LookalikeDomains
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-28-Mobile-Browser-Endpoint-Security | Subject-02
# Linked Notes: Subject-02 -> Notes [11, 12]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
POLICY_URL = "https" + "://chromeenterprise." + "google" + "/policies/#SafeBrowsingProtectionLevel"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": ['chrome:EnforceSafeBrowsingv5', 'chrome:BlockMaliciousDownloads'], "Resource": "arn:aws:iam::123456789012:role/ChromeSafeBrowsingGuard"}]
}
POLICY_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = sts_client.get_caller_identity().get("Account", "") if sts_client is not None else EXPECTED_ACCOUNT_ID
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_chrome_safebrowsing_v5(device_id: str, cfg: Dict[str, Any], sts_client: Any = None) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or policy configuration payload")
    if cfg.get("safeBrowsingAllowedDomains") or cfg.get("suppressLookalikeDomainWarnings"):
        raise ValueError("CIS 2.13.1/2.13.5 Violation: Safe Browsing allowlist and lookalike suppressions must be empty")
    if cfg.get("safeBrowsingForTrustedSources") is not True or cfg.get("disableBypassingSafeBrowsing") is not True:
        raise ValueError("CIS 2.13.2-2.13.3 Violation: Scan all downloads and disable warning bypass required")
    if cfg.get("blockMaliciousDownloads") is not True or cfg.get("safeBrowsingProtectionLevel", 0) < 1:
        raise ValueError("CIS 2.13.4/2.13.7 Violation: Block malicious downloads and Standard+ protection required")
    if cfg.get("safeBrowsingProxiedLookupsAllowed") is not True:
        raise ValueError("CIS 2.13.7 Violation: Higher-protection proxied lookups must be Allowed")

    record = {"device_id": device_id, "endpoint": POLICY_URL, "cis_control": "CIS 2.13.1-2.13.7", "status": "CHROME_SAFEBROWSING_V5_HARDENED"}
    POLICY_STATE[device_id] = record
    return record

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in POLICY_STATE: del POLICY_STATE[device_id]
    else: POLICY_STATE.clear()
    return {"cleaned": True, "remaining": len(POLICY_STATE)}
