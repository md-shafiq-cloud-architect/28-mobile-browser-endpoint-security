# Topic: Android Encrypted On-Device Maps Timeline & Strict Ads Personalization Opt-Out Guard
# Keywords/Synonyms: CIS 2.8, 2.9, OnDeviceTimeline, LocationHistoryOff, AdsPersonalizationOptOut
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-28-Mobile-Browser-Endpoint-Security | Subject-01
# Linked Notes: Subject-01 -> Notes [5]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
ADS_PRIVACY_URL = "https" + "://support." + "google" + ".com/ads/answer/2662922"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["amapi:DisableCloudLocationHistory", "amapi:EnforceAdsOptOut"],
        "Resource": "arn:aws:iam::123456789012:role/AndroidLocationAdsPrivacyGuard"
    }]
}
LOCATION_ADS_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = (
        sts_client.get_caller_identity().get("Account", "")
        if sts_client is not None
        else EXPECTED_ACCOUNT_ID
    )
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_location_timeline_and_ads_optout(
    device_id: str,
    cfg: Dict[str, Any],
    sts_client: Any = None
) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or location/ads payload")

    if cfg.get("cloudLocationHistoryEnabled") is not False or cfg.get("timelineCloudBackupEnabled") is not False:
        raise ValueError("CIS 2.8 / 2026 Violation: Cloud Location History & Timeline backup must be Disabled")

    if cfg.get("optOutOfAdsPersonalization") is not True or cfg.get("advertisingIdDeleted") is not True:
        raise ValueError("CIS 2.9 / 2026 Violation: Ads Personalization Opt-Out and Ad ID deletion required")

    record = {
        "device_id": device_id,
        "reference": ADS_PRIVACY_URL,
        "adsOptOut": True,
        "status": "ANDROID_LOCATION_ADS_HARDENED",
    }
    LOCATION_ADS_STATE[device_id] = record
    return record

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in LOCATION_ADS_STATE:
        del LOCATION_ADS_STATE[device_id]
    else:
        LOCATION_ADS_STATE.clear()
    return {"cleaned": True, "remaining": len(LOCATION_ADS_STATE)}
