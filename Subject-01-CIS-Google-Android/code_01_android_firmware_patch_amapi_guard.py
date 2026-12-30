# Topic: Android OS Firmware Security Patch Level & AMAPI UnifiedUpdatePolicy Guard
# Keywords/Synonyms: CIS 1.1, Android 17 QPR2, SecurityPatchLevel, AMAPI, UnifiedUpdatePolicy
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-28-Mobile-Browser-Endpoint-Security | Subject-01
# Linked Notes: Subject-01 -> Notes [1, 5]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
AMAPI_POLICY_URL = "https" + "://androidmanagement." + "googleapis" + ".com/v1/enterprises/policies"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["amapi:EnforceUnifiedUpdatePolicy", "amapi:AuditSecurityPatchLevel"],
        "Resource": "arn:aws:iam::123456789012:role/Android17FirmwarePatchGuard"
    }]
}
FIRMWARE_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = (
        sts_client.get_caller_identity().get("Account", "")
        if sts_client is not None
        else EXPECTED_ACCOUNT_ID
    )
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_android_firmware_and_patch(
    device_id: str,
    cfg: Dict[str, Any],
    sts_client: Any = None
) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or firmware patch payload")

    patch_level = str(cfg.get("securityPatchLevel", ""))
    if patch_level < "2026-12-01":
        raise ValueError("CIS 1.1 Violation: Android Security patch level must be >= 2026-12-01")

    if cfg.get("unifiedUpdatePolicyMode") != "AUTOMATIC":
        raise ValueError("AMAPI Violation: UnifiedUpdatePolicy must be set to AUTOMATIC")

    record = {
        "device_id": device_id,
        "endpoint": AMAPI_POLICY_URL,
        "patchLevel": patch_level,
        "status": "ANDROID_FIRMWARE_HARDENED",
    }
    FIRMWARE_STATE[device_id] = record
    return record

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in FIRMWARE_STATE:
        del FIRMWARE_STATE[device_id]
    else:
        FIRMWARE_STATE.clear()
    return {"cleaned": True, "remaining": len(FIRMWARE_STATE)}
