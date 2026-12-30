# Topic: Android Chrome Safe Browsing, Search Suggestions Block & Do Not Track Guard
# Keywords/Synonyms: CIS 3.4, 3.5, 3.6, SafeBrowsing, SearchURLSuggestionsDisabled, DoNotTrack
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-28-Mobile-Browser-Endpoint-Security | Subject-01
# Linked Notes: Subject-01 -> Notes [5]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
SAFE_BROWSING_URL = "https" + "://safebrowsing." + "google" + ".com"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["amapi:EnforceChromeSafeBrowsing", "amapi:ConfigureChromePrivacy"],
        "Resource": "arn:aws:iam::123456789012:role/AndroidChromeSafeBrowsingGuard"
    }]
}
CHROME_PRIV_LOCKS: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = (
        sts_client.get_caller_identity().get("Account", "")
        if sts_client is not None
        else EXPECTED_ACCOUNT_ID
    )
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_android_chrome_safebrowsing_privacy(
    device_id: str,
    cfg: Dict[str, Any],
    sts_client: Any = None
) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or Chrome privacy payload")

    if cfg.get("chromeSafeBrowsingEnabled") is not True:
        raise ValueError("CIS 3.4 Violation: Chrome Safe Browsing must be Enabled")

    if cfg.get("chromeSearchAndUrlSuggestions") is not False:
        raise ValueError("CIS 3.5 Violation: Chrome Search and URL suggestions must be Disabled")

    if cfg.get("chromeDoNotTrackEnabled") is not True:
        raise ValueError("CIS 3.6 Violation: Chrome Do Not Track must be Enabled")

    record = {
        "device_id": device_id,
        "reference": SAFE_BROWSING_URL,
        "safeBrowsing": True,
        "status": "ANDROID_CHROME_PRIVACY_HARDENED",
    }
    CHROME_PRIV_LOCKS[device_id] = record
    return record

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in CHROME_PRIV_LOCKS:
        del CHROME_PRIV_LOCKS[device_id]
    else:
        CHROME_PRIV_LOCKS.clear()
    return {"cleaned": True, "remaining": len(CHROME_PRIV_LOCKS)}
