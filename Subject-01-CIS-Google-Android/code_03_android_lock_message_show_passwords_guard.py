# Topic: Android Lock Screen Lost Message & Show Passwords Disable Guard
# Keywords/Synonyms: CIS 1.6, 1.8, 1.20, LockScreenMessage, ShowPasswordsDisabled, ScreenTimeout2m
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-28-Mobile-Browser-Endpoint-Security | Subject-01
# Linked Notes: Subject-01 -> Notes [2, 3]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
ANDROID_PRIV_URL = "https" + "://support." + "google" + ".com/android/answer/9079129"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["amapi:SetDeviceOwnerMessage", "amapi:HideVisiblePasswords"],
        "Resource": "arn:aws:iam::123456789012:role/AndroidLockDisplayGuard"
    }]
}
LOCK_DISPLAY_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = (
        sts_client.get_caller_identity().get("Account", "")
        if sts_client is not None
        else EXPECTED_ACCOUNT_ID
    )
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_lock_message_and_password_masking(
    device_id: str,
    cfg: Dict[str, Any],
    sts_client: Any = None
) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or lock display payload")

    if not str(cfg.get("lockScreenMessage", "")).strip():
        raise ValueError("CIS 1.6 Violation: Lock Screen Message must be configured")

    if cfg.get("showPasswords") is not False:
        raise ValueError("CIS 1.8 Violation: Show passwords must be Disabled")

    if cfg.get("screenTimeoutSeconds", 999) > 120:
        raise ValueError("CIS 1.20 Violation: Screen timeout must be <= 2 minutes (120 seconds)")

    record = {
        "device_id": device_id,
        "reference": ANDROID_PRIV_URL,
        "showPasswords": False,
        "status": "ANDROID_LOCK_DISPLAY_HARDENED",
    }
    LOCK_DISPLAY_STATE[device_id] = record
    return record

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in LOCK_DISPLAY_STATE:
        del LOCK_DISPLAY_STATE[device_id]
    else:
        LOCK_DISPLAY_STATE.clear()
    return {"cleaned": True, "remaining": len(LOCK_DISPLAY_STATE)}
