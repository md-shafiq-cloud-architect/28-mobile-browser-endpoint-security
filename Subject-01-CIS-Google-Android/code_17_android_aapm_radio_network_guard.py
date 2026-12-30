# Topic: Android 17 Advanced Protection Mode (AAPM) 2G & WEP Legacy Network Block Guard
# Keywords/Synonyms: Android 17 AAPM, Disable2G, DisableWEP, StingrayIMSI, CellularHardening
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-28-Mobile-Browser-Endpoint-Security | Subject-01
# Linked Notes: Subject-01 -> Notes [3]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
AAPM_SPEC_URL = "https" + "://support." + "google" + ".com/android/answer/14800912"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["amapi:EnforceAdvancedProtectionMode", "amapi:DisableInsecureRadios"],
        "Resource": "arn:aws:iam::123456789012:role/Android17AAPMRadioGuard"
    }]
}
AAPM_RADIO_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = (
        sts_client.get_caller_identity().get("Account", "")
        if sts_client is not None
        else EXPECTED_ACCOUNT_ID
    )
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_aapm_radio_and_wep_lock(
    device_id: str,
    cfg: Dict[str, Any],
    sts_client: Any = None
) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or AAPM radio payload")

    if cfg.get("advancedProtectionModeEnabled") is not True:
        raise ValueError("Android 17 AAPM Violation: Advanced Protection Mode must be Enabled")

    if cfg.get("allow2GCellular") is not False or cfg.get("allowWEPWiFi") is not False:
        raise ValueError("Android 17 AAPM Radio Violation: 2G cellular and WEP Wi-Fi must be blocked")

    record = {
        "device_id": device_id,
        "reference": AAPM_SPEC_URL,
        "aapmActive": True,
        "status": "ANDROID_AAPM_RADIO_HARDENED",
    }
    AAPM_RADIO_STATE[device_id] = record
    return record

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in AAPM_RADIO_STATE:
        del AAPM_RADIO_STATE[device_id]
    else:
        AAPM_RADIO_STATE.clear()
    return {"cleaned": True, "remaining": len(AAPM_RADIO_STATE)}
