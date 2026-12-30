# Topic: Android Screen Pinning Unpin Auth, Lock-Screen Add User & Guest Removal Guard
# Keywords/Synonyms: CIS 1.19, 1.23, 1.24, 1.28, ScreenPinningAuth, AddUsersFromLockScreen, GuestProfiles
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-28-Mobile-Browser-Endpoint-Security | Subject-01
# Linked Notes: Subject-01 -> Notes [3, 4]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
MULTIUSER_SPEC_URL = "https" + "://support." + "google" + ".com/pixelphone/answer/2865944"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["amapi:LockMultiUserCreation", "amapi:RemoveGuestProfiles"],
        "Resource": "arn:aws:iam::123456789012:role/AndroidMultiUserPinningGuard"
    }]
}
MULTIUSER_LOCKS: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = (
        sts_client.get_caller_identity().get("Account", "")
        if sts_client is not None
        else EXPECTED_ACCOUNT_ID
    )
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_screen_pinning_and_multiuser_lock(
    device_id: str,
    cfg: Dict[str, Any],
    sts_client: Any = None
) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or multiuser/pinning payload")

    if cfg.get("askUnlockBeforeUnpinning") is not True:
        raise ValueError("CIS 1.19 Violation: Ask for unlock PIN/password before unpinning must be Enabled")

    if cfg.get("addUsersFromLockScreen") is not False:
        raise ValueError("CIS 1.23 Violation: Add users from lock screen must be Disabled")

    if cfg.get("guestProfilesCount", 1) != 0 or cfg.get("staleUserProfilesCount", 1) != 0:
        raise ValueError("CIS 1.24/1.28 Violation: Guest profiles and stale user profiles must be 0")

    record = {
        "device_id": device_id,
        "reference": MULTIUSER_SPEC_URL,
        "guestProfiles": 0,
        "status": "ANDROID_PINNING_USERS_LOCKED",
    }
    MULTIUSER_LOCKS[device_id] = record
    return record

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in MULTIUSER_LOCKS:
        del MULTIUSER_LOCKS[device_id]
    else:
        MULTIUSER_LOCKS.clear()
    return {"cleaned": True, "remaining": len(MULTIUSER_LOCKS)}
