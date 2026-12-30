# Topic: Android Chrome Site Permissions (Mic/Location Ask First) & Third-Party Cookie Block Guard
# Keywords/Synonyms: CIS 3.1, 3.2, 3.3, ChromeAndroid, AskFirst, BlockThirdPartyCookies
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-28-Mobile-Browser-Endpoint-Security | Subject-01
# Linked Notes: Subject-01 -> Notes [5]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
CHROME_SITE_URL = "https" + "://support." + "google" + ".com/chrome/answer/114662"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["amapi:ConfigureChromeMobileSiteSettings"],
        "Resource": "arn:aws:iam::123456789012:role/AndroidChromeSitePermGuard"
    }]
}
CHROME_SITE_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = (
        sts_client.get_caller_identity().get("Account", "")
        if sts_client is not None
        else EXPECTED_ACCOUNT_ID
    )
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_android_chrome_site_and_cookies(
    device_id: str,
    cfg: Dict[str, Any],
    sts_client: Any = None
) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or Chrome site settings payload")

    if cfg.get("chromeMicrophoneAskFirst") is not True or cfg.get("chromeLocationAskFirst") is not True:
        raise ValueError("CIS 3.1-3.2 Violation: Chrome Microphone and Location Ask First must be Enabled")

    if cfg.get("chromeAllowThirdPartyCookies") is not False:
        raise ValueError("CIS 3.3 Violation: Chrome Allow third-party cookies must be Disabled")

    record = {
        "device_id": device_id,
        "reference": CHROME_SITE_URL,
        "thirdPartyCookies": False,
        "status": "ANDROID_CHROME_SITE_HARDENED",
    }
    CHROME_SITE_STATE[device_id] = record
    return record

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in CHROME_SITE_STATE:
        del CHROME_SITE_STATE[device_id]
    else:
        CHROME_SITE_STATE.clear()
    return {"cleaned": True, "remaining": len(CHROME_SITE_STATE)}
