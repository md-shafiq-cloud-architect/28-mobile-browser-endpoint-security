# Topic: Android Google Play Protect Threat Scan, Live Threat Detection & App Updates Guard
# Keywords/Synonyms: CIS 1.17, 1.18, 1.22, PlayProtect, LiveThreatDetection, AutoAppUpdates
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-28-Mobile-Browser-Endpoint-Security | Subject-01
# Linked Notes: Subject-01 -> Notes [3]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
PLAY_PROTECT_URL = "https" + "://support." + "google" + ".com/googleplay/answer/2812853"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["amapi:EnforcePlayProtect", "amapi:EnforcePlayAutoUpdates"],
        "Resource": "arn:aws:iam::123456789012:role/AndroidPlayProtectGuard"
    }]
}
PLAY_PROTECT_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = (
        sts_client.get_caller_identity().get("Account", "")
        if sts_client is not None
        else EXPECTED_ACCOUNT_ID
    )
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_play_protect_and_app_updates(
    device_id: str,
    cfg: Dict[str, Any],
    sts_client: Any = None
) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or Play Protect payload")

    required_true = [
        "scanDeviceForSecurityThreats",
        "improveHarmfulAppDetection",
        "liveThreatDetectionEnabled",
        "playStoreAutoUpdateApps",
    ]
    for flag in required_true:
        if cfg.get(flag) is not True:
            raise ValueError(f"CIS 1.17-1.18/1.22 Violation: {flag} must be Enabled")

    record = {
        "device_id": device_id,
        "reference": PLAY_PROTECT_URL,
        "liveThreatDetection": True,
        "status": "ANDROID_PLAY_PROTECT_HARDENED",
    }
    PLAY_PROTECT_STATE[device_id] = record
    return record

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in PLAY_PROTECT_STATE:
        del PLAY_PROTECT_STATE[device_id]
    else:
        PLAY_PROTECT_STATE.clear()
    return {"cleaned": True, "remaining": len(PLAY_PROTECT_STATE)}
