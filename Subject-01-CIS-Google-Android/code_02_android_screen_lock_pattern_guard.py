# Topic: Android Screen Lock Enablement, Hidden Pattern & Immediate Lock Guard
# Keywords/Synonyms: CIS 1.2, 1.3, 1.4, 1.5, MakePatternVisible, AutomaticallyLockImmediately
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-28-Mobile-Browser-Endpoint-Security | Subject-01
# Linked Notes: Subject-01 -> Notes [2]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
ANDROID_SEC_URL = "https" + "://support." + "google" + ".com/android/answer/9079129"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["amapi:EnforcePasswordRequirements", "amapi:LockScreenTimeout"],
        "Resource": "arn:aws:iam::123456789012:role/AndroidScreenLockGuard"
    }]
}
SCREEN_LOCK_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = (
        sts_client.get_caller_identity().get("Account", "")
        if sts_client is not None
        else EXPECTED_ACCOUNT_ID
    )
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_android_screen_lock_controls(
    device_id: str,
    cfg: Dict[str, Any],
    sts_client: Any = None
) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or screen lock payload")

    if cfg.get("screenLockEnabled") is not True:
        raise ValueError("CIS 1.2 Violation: Screen Lock must be Enabled")

    if cfg.get("makePatternVisible") is not False:
        raise ValueError("CIS 1.3 Violation: Make pattern visible must be Disabled (anti-shoulder surfing)")

    if cfg.get("automaticallyLockDelaySeconds", 99) != 0 or cfg.get("powerButtonInstantlyLocks") is not True:
        raise ValueError("CIS 1.4-1.5 Violation: Auto-lock Immediately (0s) and Power button instant lock required")

    record = {
        "device_id": device_id,
        "reference": ANDROID_SEC_URL,
        "instantLock": True,
        "status": "ANDROID_SCREEN_LOCK_HARDENED",
    }
    SCREEN_LOCK_STATE[device_id] = record
    return record

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in SCREEN_LOCK_STATE:
        del SCREEN_LOCK_STATE[device_id]
    else:
        SCREEN_LOCK_STATE.clear()
    return {"cleaned": True, "remaining": len(SCREEN_LOCK_STATE)}
