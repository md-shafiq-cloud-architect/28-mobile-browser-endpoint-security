# Topic: Android Background Wi-Fi Scanning & Bluetooth Scanning Disable Guard
# Keywords/Synonyms: CIS 2.10, 2.11, WiFiScanningDisabled, BluetoothScanningDisabled, EvilTwin
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-28-Mobile-Browser-Endpoint-Security | Subject-01
# Linked Notes: Subject-01 -> Notes [5]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
SCAN_LOCK_URL = "https" + "://support." + "google" + ".com/android/answer/3467281"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["amapi:DisableBackgroundRadioScanning"],
        "Resource": "arn:aws:iam::123456789012:role/AndroidRadioScanningGuard"
    }]
}
SCANNING_LOCKS: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = (
        sts_client.get_caller_identity().get("Account", "")
        if sts_client is not None
        else EXPECTED_ACCOUNT_ID
    )
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_radio_scanning_disabled(
    device_id: str,
    cfg: Dict[str, Any],
    sts_client: Any = None
) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or radio scanning payload")

    if cfg.get("wifiScanningEnabled") is not False:
        raise ValueError("CIS 2.10 Violation: Wi-Fi scanning must be Disabled")

    if cfg.get("bluetoothScanningEnabled") is not False:
        raise ValueError("CIS 2.11 Violation: Bluetooth scanning must be Disabled")

    record = {
        "device_id": device_id,
        "reference": SCAN_LOCK_URL,
        "radioScanning": False,
        "status": "ANDROID_RADIO_SCANNING_LOCKED",
    }
    SCANNING_LOCKS[device_id] = record
    return record

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in SCANNING_LOCKS:
        del SCANNING_LOCKS[device_id]
    else:
        SCANNING_LOCKS.clear()
    return {"cleaned": True, "remaining": len(SCANNING_LOCKS)}
