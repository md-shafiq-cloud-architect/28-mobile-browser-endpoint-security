# Topic: Android Lock-Screen Notification Suppression & Google Drive Backup Disable Guard
# Keywords/Synonyms: CIS 2.1, 2.2, DontShowNotifications, BackUpToGoogleDriveDisabled, DLP
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-28-Mobile-Browser-Endpoint-Security | Subject-01
# Linked Notes: Subject-01 -> Notes [4]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
ANDROID_PRIVACY_URL = "https" + "://support." + "google" + ".com/pixelphone/answer/6111294"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["amapi:SuppressLockScreenNotifications", "amapi:BlockConsumerCloudBackup"],
        "Resource": "arn:aws:iam::123456789012:role/AndroidLockNotifBackupGuard"
    }]
}
PRIVACY_LOCK_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = (
        sts_client.get_caller_identity().get("Account", "")
        if sts_client is not None
        else EXPECTED_ACCOUNT_ID
    )
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_lockscreen_notifications_and_backup(
    device_id: str,
    cfg: Dict[str, Any],
    sts_client: Any = None
) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or lockscreen notification/backup payload")

    if cfg.get("lockScreenNotificationPolicy") != "DontShowNotificationsAtAll":
        raise ValueError("CIS 2.1 Violation: Lock screen must be set to Don't show notifications at all")

    if cfg.get("backUpToGoogleDriveEnabled") is not False:
        raise ValueError("CIS 2.2 Violation: Back up to Google Drive must be Disabled")

    record = {
        "device_id": device_id,
        "reference": ANDROID_PRIVACY_URL,
        "googleDriveBackup": False,
        "status": "ANDROID_NOTIF_BACKUP_LOCKED",
    }
    PRIVACY_LOCK_STATE[device_id] = record
    return record

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in PRIVACY_LOCK_STATE:
        del PRIVACY_LOCK_STATE[device_id]
    else:
        PRIVACY_LOCK_STATE.clear()
    return {"cleaned": True, "remaining": len(PRIVACY_LOCK_STATE)}
