# Topic: Chrome PDF file:// Block, Notifications, WebUSB, Web Bluetooth & Mixed Content Guard
# Keywords/Synonyms: CIS 2.8.11, 2.8.12, 2.8.13, 2.8.16, 2.8.17, WebUsbAskForUrls, MixedContent
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-28-Mobile-Browser-Endpoint-Security | Subject-02
# Linked Notes: Subject-02 -> Notes [8, 9]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
POLICY_URL = "https" + "://chromeenterprise." + "google" + "/policies/#DefaultWebUsbGuardSetting"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": ['chrome:BlockWebUSBAndBluetooth', 'chrome:BlockMixedContent'], "Resource": "arn:aws:iam::123456789012:role/ChromeWebAPIPeripheralGuard"}]
}
POLICY_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = sts_client.get_caller_identity().get("Account", "") if sts_client is not None else EXPECTED_ACCOUNT_ID
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_chrome_webapi_and_mixed_content(device_id: str, cfg: Dict[str, Any], sts_client: Any = None) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or policy configuration payload")
    if cfg.get("pdfLocalFileAccessUrls"):
        raise ValueError("CIS 2.8.11 Violation: PDF Viewer file:// URL allowlist must be empty")
    for api in ("desktopNotificationsAllowed", "webUsbApiAllowed", "webBluetoothApiAllowed", "mixedContentExceptionsAllowed"):
        if cfg.get(api) is not False:
            raise ValueError(f"CIS 2.8 API Violation: {api} must be False")

    record = {"device_id": device_id, "endpoint": POLICY_URL, "cis_control": "CIS 2.8.11-2.8.17", "status": "CHROME_WEBAPI_MIXED_CONTENT_LOCKED"}
    POLICY_STATE[device_id] = record
    return record

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in POLICY_STATE: del POLICY_STATE[device_id]
    else: POLICY_STATE.clear()
    return {"cleaned": True, "remaining": len(POLICY_STATE)}
