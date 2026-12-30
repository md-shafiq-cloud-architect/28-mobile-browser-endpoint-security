# Topic: Android Developer Options, Unknown Apps Sideloading & Root Integrity Guard
# Keywords/Synonyms: CIS 1.9, 1.10, 1.11, DeveloperOptions, InstallUnknownApps, DeveloperVerification
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-28-Mobile-Browser-Endpoint-Security | Subject-01
# Linked Notes: Subject-01 -> Notes [2]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
PLAY_INTEGRITY_URL = "https" + "://developer." + "android" + ".com/google/play/integrity"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["amapi:DisableDebuggingFeatures", "amapi:BlockUnknownSources", "amapi:VerifyPlayIntegrity"],
        "Resource": "arn:aws:iam::123456789012:role/AndroidRootSideloadGuard"
    }]
}
INTEGRITY_LOCKS: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = (
        sts_client.get_caller_identity().get("Account", "")
        if sts_client is not None
        else EXPECTED_ACCOUNT_ID
    )
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_dev_options_sideload_and_root(
    device_id: str,
    cfg: Dict[str, Any],
    sts_client: Any = None
) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or device integrity payload")

    if cfg.get("developerOptionsEnabled") is not False:
        raise ValueError("CIS 1.9 Violation: Developer Options and USB debugging must be Disabled")

    if cfg.get("installUnknownAppsEnabled") is not False or cfg.get("androidDeveloperVerificationEnforced") is not True:
        raise ValueError("CIS 1.10 / Sept 2026 Violation: Unknown apps disabled and Developer Verification required")

    if cfg.get("isDeviceRooted") is not False or cfg.get("playIntegrityStrong") is not True:
        raise ValueError("CIS 1.11 Critical Violation: Rooted device blocked; STRONG Play Integrity required")

    record = {
        "device_id": device_id,
        "reference": PLAY_INTEGRITY_URL,
        "rooted": False,
        "status": "ANDROID_INTEGRITY_HARDENED",
    }
    INTEGRITY_LOCKS[device_id] = record
    return record

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in INTEGRITY_LOCKS:
        del INTEGRITY_LOCKS[device_id]
    else:
        INTEGRITY_LOCKS.clear()
    return {"cleaned": True, "remaining": len(INTEGRITY_LOCKS)}
