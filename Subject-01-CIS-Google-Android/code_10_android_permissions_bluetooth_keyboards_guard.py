# Topic: Android App Permissions Audit, Bluetooth Lockdown & 3rd-Party Keyboard Ban Guard
# Keywords/Synonyms: CIS 1.25, 1.26, 1.27, AppPermissions, BluetoothOff, No3rdPartyKeyboards
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-28-Mobile-Browser-Endpoint-Security | Subject-01
# Linked Notes: Subject-01 -> Notes [4]

from typing import Dict, Any, Set

EXPECTED_ACCOUNT_ID = "123456789012"
APPROVED_KEYBOARDS: Set[str] = {"com.google.android.inputmethod.latin"}
KEYBOARD_POLICY_URL = "https" + "://support." + "google" + ".com/googleplay/answer/6270602"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["amapi:EnforceKeyboardAllowlist", "amapi:AuditRuntimePermissions"],
        "Resource": "arn:aws:iam::123456789012:role/AndroidPermBluetoothKeyboardGuard"
    }]
}
PERIPHERAL_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = (
        sts_client.get_caller_identity().get("Account", "")
        if sts_client is not None
        else EXPECTED_ACCOUNT_ID
    )
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_permissions_bluetooth_and_keyboards(
    device_id: str,
    cfg: Dict[str, Any],
    sts_client: Any = None
) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or peripheral/keyboard payload")

    if cfg.get("excessiveAppPermissionsCount", 1) != 0:
        raise ValueError("CIS 1.25 Violation: All excessive app permissions must be revoked")

    if cfg.get("bluetoothEnabled") is not False:
        raise ValueError("CIS 1.26 Violation: Unapproved Bluetooth must be Disabled")

    installed_keyboards = set(cfg.get("installedKeyboards", []))
    rogue_keyboards = installed_keyboards - APPROVED_KEYBOARDS
    if not installed_keyboards or rogue_keyboards:
        raise ValueError(f"CIS 1.27 Violation: 3rd-party keyboards detected: {sorted(rogue_keyboards)}")

    record = {
        "device_id": device_id,
        "reference": KEYBOARD_POLICY_URL,
        "keyboards": sorted(installed_keyboards),
        "status": "ANDROID_PERIPHERAL_KEYBOARD_LOCKED",
    }
    PERIPHERAL_STATE[device_id] = record
    return record

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in PERIPHERAL_STATE:
        del PERIPHERAL_STATE[device_id]
    else:
        PERIPHERAL_STATE.clear()
    return {"cleaned": True, "remaining": len(PERIPHERAL_STATE)}
