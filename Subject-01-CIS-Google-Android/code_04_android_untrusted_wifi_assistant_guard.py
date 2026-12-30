# Topic: Android Untrusted Wi-Fi Block & Wi-Fi Assistant Disable Guard
# Keywords/Synonyms: CIS 1.7, 1.21, UntrustedWiFi, WiFiAssistantDisabled, AlwaysOnVPN
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-28-Mobile-Browser-Endpoint-Security | Subject-01
# Linked Notes: Subject-01 -> Notes [2, 3]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
ANDROID_NET_URL = "https" + "://support." + "google" + ".com/android/answer/9075847"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["amapi:EnforceOpenNetworkPolicy", "amapi:DisableWiFiAssistant"],
        "Resource": "arn:aws:iam::123456789012:role/AndroidWiFiSecurityGuard"
    }]
}
WIFI_SEC_LOCKS: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = (
        sts_client.get_caller_identity().get("Account", "")
        if sts_client is not None
        else EXPECTED_ACCOUNT_ID
    )
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_android_wifi_security(
    device_id: str,
    cfg: Dict[str, Any],
    sts_client: Any = None
) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or Wi-Fi security payload")

    if cfg.get("allowUntrustedOpenWiFi") is not False:
        raise ValueError("CIS 1.7 Violation: Connecting to untrusted open Wi-Fi networks must be blocked")

    if cfg.get("wifiAssistantEnabled") is not False:
        raise ValueError("CIS 1.21 Violation: Wi-Fi assistant auto-connect must be Disabled")

    record = {
        "device_id": device_id,
        "reference": ANDROID_NET_URL,
        "wifiAssistant": False,
        "status": "ANDROID_WIFI_HARDENED",
    }
    WIFI_SEC_LOCKS[device_id] = record
    return record

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in WIFI_SEC_LOCKS:
        del WIFI_SEC_LOCKS[device_id]
    else:
        WIFI_SEC_LOCKS.clear()
    return {"cleaned": True, "remaining": len(WIFI_SEC_LOCKS)}
