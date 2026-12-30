# Topic: Chrome Enterprise Browser Sign-In, Domain Restriction & Azure Cloud Auth Guard
# Keywords/Synonyms: CIS 2.1.1, 2.1.2, BrowserSignIn, RestrictSignInToPattern, CloudAPAuthEnabled
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-28-Mobile-Browser-Endpoint-Security | Subject-02
# Linked Notes: Subject-02 -> Notes [1, 2]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
POLICY_URL = "https" + "://chromeenterprise." + "google" + "/policies/#CloudAPAuthEnabled"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": ['chrome:EnforceBrowserSignIn', 'chrome:EnableAzureCloudAuth'], "Resource": "arn:aws:iam::123456789012:role/ChromeSignInAzureAuthGuard"}]
}
POLICY_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = sts_client.get_caller_identity().get("Account", "") if sts_client is not None else EXPECTED_ACCOUNT_ID
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_chrome_signin_and_azure_auth(device_id: str, cfg: Dict[str, Any], sts_client: Any = None) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or policy configuration payload")
    mode = cfg.get("browserSignInMode")
    if mode not in ("DisableBrowserSignIn", "ForceUsersToSignIn"):
        raise ValueError("CIS 2.1.1 Violation: Browser sign-in must be disabled or forced")
    if mode == "ForceUsersToSignIn" and not str(cfg.get("restrictSignInPattern", "")).strip():
        raise ValueError("CIS 2.1.1 Domain Violation: Restrict sign-in to pattern is required when forced")
    if cfg.get("cloudAPAuthEnabled") != 1:
        raise ValueError("CIS 2.1.2 Violation: CloudAPAuthEnabled must be 1")

    record = {"device_id": device_id, "endpoint": POLICY_URL, "cis_control": "CIS 2.1.1-2.1.2", "status": "CHROME_SIGNIN_AZURE_HARDENED"}
    POLICY_STATE[device_id] = record
    return record

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in POLICY_STATE: del POLICY_STATE[device_id]
    else: POLICY_STATE.clear()
    return {"cleaned": True, "remaining": len(POLICY_STATE)}
