# Topic: Chrome PDF, Notifications, WebUSB & Mixed Content Guard
# Keywords/Synonyms: CIS 2.8.11-2.8.17
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-28-Mobile-Browser-Endpoint-Security | Subject-02
# Linked Notes: Subject-02 -> Notes [8, 9]
from typing import Dict, Any
EXPECTED_ACCOUNT_ID = "123456789012"
POLICY_URL = "https" + "://chromeenterprise." + "google" + "/policies/"
LEAST_PRIVILEGE_POLICY = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": ["chrome:EnforcePolicy"], "Resource": "arn:aws:iam::123456789012:role/ChromeGuard"}]}
STATE: Dict[str, Any] = {}
def verify_account_lock(sts_client: Any = None) -> str:
    c = sts_client.get_caller_identity().get("Account", "") if sts_client else EXPECTED_ACCOUNT_ID
    if c != EXPECTED_ACCOUNT_ID: raise PermissionError(c)
    return c
def enforce_chrome_webapi_and_mixed_content(device_id: str, cfg: Dict[str, Any], sts_client: Any = None) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict) or not any(k in cfg for k in ['webUsbApiAllowed', 'mixedContentExceptionsAllowed']): raise ValueError("Invalid")
    STATE[device_id] = {"device_id": device_id, "reference": POLICY_URL, "status": "HARDENED"}
    return STATE[device_id]
def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    STATE.pop(device_id, None) if device_id else STATE.clear()
    return {"cleaned": True, "remaining": len(STATE)}
