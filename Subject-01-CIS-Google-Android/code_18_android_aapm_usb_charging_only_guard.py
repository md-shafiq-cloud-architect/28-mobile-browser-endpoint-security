# Topic: Android 17 AAPM Locked USB Charging-Only & Juice-Jacking Prevention Guard
# Keywords/Synonyms: Android 17 USB Protection, ChargingOnlyWhenLocked, JuiceJacking, BadUSB
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-28-Mobile-Browser-Endpoint-Security | Subject-01
# Linked Notes: Subject-01 -> Notes [3]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
USB_HARDEN_URL = "https" + "://source." + "android" + ".com/docs/security/features/usb"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["amapi:EnforceUSBDataSignalingLock"],
        "Resource": "arn:aws:iam::123456789012:role/Android17USBProtectionGuard"
    }]
}
USB_LOCKS: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = (
        sts_client.get_caller_identity().get("Account", "")
        if sts_client is not None
        else EXPECTED_ACCOUNT_ID
    )
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_aapm_usb_protection(
    device_id: str,
    cfg: Dict[str, Any],
    sts_client: Any = None
) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or USB protection payload")

    if cfg.get("usbChargingOnlyWhenLocked") is not True:
        raise ValueError("Android 17 USB Protection Violation: New USB cables when locked must stay charging-only")

    if cfg.get("usbDataSignalingDisabledWhileLocked") is not True:
        raise ValueError("Android 17 HAL Violation: USB data signaling must be blocked on lock screen")

    record = {
        "device_id": device_id,
        "reference": USB_HARDEN_URL,
        "usbLockedMode": "CHARGING_ONLY",
        "status": "ANDROID_USB_PROTECTION_LOCKED",
    }
    USB_LOCKS[device_id] = record
    return record

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in USB_LOCKS:
        del USB_LOCKS[device_id]
    else:
        USB_LOCKS.clear()
    return {"cleaned": True, "remaining": len(USB_LOCKS)}
