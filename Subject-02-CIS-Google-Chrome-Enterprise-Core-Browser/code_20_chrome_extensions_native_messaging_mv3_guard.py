# Topic: Chrome Native Messaging Wildcard Block, External/Unpublished Extensions & MV3 Guard
# Keywords/Synonyms: CIS 2.17.7, 3.1.1, 3.1.2, 3.1.3, 3.1.4, NativeMessagingBlacklist, ManifestV3
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-28-Mobile-Browser-Endpoint-Security | Subject-02
# Linked Notes: Subject-02 -> Notes [14]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
POLICY_URL = "https" + "://chromeenterprise." + "google" + "/policies/#ExtensionInstallForcelist"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": ['chrome:LockExtensionsAndNativeHosts', 'chrome:EnforceManifestV3'], "Resource": "arn:aws:iam::123456789012:role/ChromeExtensionSecurityGuard"}]
}
POLICY_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = sts_client.get_caller_identity().get("Account", "") if sts_client is not None else EXPECTED_ACCOUNT_ID
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_chrome_extensions_and_mv3(device_id: str, cfg: Dict[str, Any], sts_client: Any = None) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or policy configuration payload")
    if cfg.get("nativeMessagingBlockedHosts") != ["*"]:
        raise ValueError("CIS 2.17.7 Violation: Prohibited Native Messaging hosts must be set to ['*']")
    if cfg.get("blockExternalExtensions") is not True or cfg.get("disableUnpublishedExtensions") is not True:
        raise ValueError("CIS 3.1.1/3.1.4 Violation: External and unpublished extensions must be blocked")
    if cfg.get("extensionInstallSources") or cfg.get("manifestV2Enabled") is not False:
        raise ValueError("CIS 3.1.3 / Aug 2026 MV3 Violation: Install sources empty and Manifest V2 disabled required")

    record = {"device_id": device_id, "endpoint": POLICY_URL, "cis_control": "CIS 2.17.7-3.1.4", "status": "CHROME_EXTENSIONS_MV3_HARDENED"}
    POLICY_STATE[device_id] = record
    return record

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in POLICY_STATE: del POLICY_STATE[device_id]
    else: POLICY_STATE.clear()
    return {"cleaned": True, "remaining": len(POLICY_STATE)}
