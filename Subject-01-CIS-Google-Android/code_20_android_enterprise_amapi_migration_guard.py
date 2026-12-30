# Topic: Android Enterprise AMAPI SDK v1.10+ Migration & Device Admin Deprecation Guard
# Keywords/Synonyms: CIS v1.6.0 Final Release, AMAPI SDK, DeviceAdminDeprecated, ManagedGooglePlay
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-28-Mobile-Browser-Endpoint-Security | Subject-01
# Linked Notes: Subject-01 -> Notes [1, 5, 6]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
AMAPI_SDK_URL = "https" + "://developers." + "google" + ".com/android/management"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["amapi:VerifyEnterpriseEnrollment", "amapi:BlockLegacyDeviceAdmin"],
        "Resource": "arn:aws:iam::123456789012:role/AndroidEnterpriseMigrationGuard"
    }]
}
AMAPI_MIGRATION_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = (
        sts_client.get_caller_identity().get("Account", "")
        if sts_client is not None
        else EXPECTED_ACCOUNT_ID
    )
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_android_enterprise_amapi_migration(
    device_id: str,
    cfg: Dict[str, Any],
    sts_client: Any = None
) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or AMAPI migration payload")

    if cfg.get("androidEnterpriseAMAPIEnrolled") is not True:
        raise ValueError("CIS v1.6.0 Final Note Violation: Must migrate to Android Enterprise AMAPI management")

    if cfg.get("legacyDeviceAdminUsed") is True:
        raise ValueError("Deprecation Violation: Legacy Device Admin API is deprecated and blocked")

    if cfg.get("managedGooglePlayEnabled") is not True:
        raise ValueError("Enterprise App Violation: Managed Google Play must be active")

    record = {
        "device_id": device_id,
        "endpoint": AMAPI_SDK_URL,
        "managementPlane": "AMAPI-v1.10+",
        "status": "ANDROID_ENTERPRISE_AMAPI_VERIFIED",
    }
    AMAPI_MIGRATION_STATE[device_id] = record
    return record

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in AMAPI_MIGRATION_STATE:
        del AMAPI_MIGRATION_STATE[device_id]
    else:
        AMAPI_MIGRATION_STATE.clear()
    return {"cleaned": True, "remaining": len(AMAPI_MIGRATION_STATE)}
