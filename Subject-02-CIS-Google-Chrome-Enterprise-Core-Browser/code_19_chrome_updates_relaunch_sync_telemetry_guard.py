# Topic: Chrome Component Updates, <=168h Relaunch, Variations, Sync & Telemetry Guard
# Keywords/Synonyms: CIS 2.15.1, 2.15.3, 2.16.1, 2.17.1, 2.17.8, RelaunchNotificationPeriod, SyncDisabled
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-28-Mobile-Browser-Endpoint-Security | Subject-02
# Linked Notes: Subject-02 -> Notes [13, 14]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
POLICY_URL = "https" + "://chromeenterprise." + "google" + "/policies/#RelaunchNotificationPeriod"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": ['chrome:EnforceRelaunchCadence', 'chrome:DisableMetricsAndBackgroundMode'], "Resource": "arn:aws:iam::123456789012:role/ChromeUpdateTelemetryGuard"}]
}
POLICY_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = sts_client.get_caller_identity().get("Account", "") if sts_client is not None else EXPECTED_ACCOUNT_ID
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_chrome_updates_and_telemetry(device_id: str, cfg: Dict[str, Any], sts_client: Any = None) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or policy configuration payload")
    if cfg.get("componentUpdatesEnabled") is not True or cfg.get("variationsEnabled") is not True:
        raise ValueError("CIS 2.15.1/2.16.1 Violation: Component updates and Chrome variations must be Enabled")
    period, quiet = cfg.get("relaunchTimePeriodHours", 999), cfg.get("relaunchInitialQuietHours", 999)
    if not (1 <= period <= 168) or quiet >= period:
        raise ValueError("CIS 2.15.2 Violation: Relaunch period <= 168h and quiet period < time period required")
    if cfg.get("googleTimeServiceEnabled") is not True or cfg.get("cloudManagedSyncDisabled") is not True:
        raise ValueError("CIS 2.17.1/2.17.5 Violation: Google time service Enabled and Cloud Sync Disallowed required")
    if cfg.get("metricsReportingEnabled") is not False or cfg.get("backgroundModeEnabled") is not False:
        raise ValueError("CIS 2.17.4/2.17.8 Violation: Metrics reporting and Background mode must be Disabled")

    record = {"device_id": device_id, "endpoint": POLICY_URL, "cis_control": "CIS 2.15.1-2.17.8", "status": "CHROME_UPDATES_TELEMETRY_LOCKED"}
    POLICY_STATE[device_id] = record
    return record

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in POLICY_STATE: del POLICY_STATE[device_id]
    else: POLICY_STATE.clear()
    return {"cleaned": True, "remaining": len(POLICY_STATE)}
