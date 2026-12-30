# Topic: Chrome Download Prompt, Credit Card/Address Autofill & File Dialog Block Guard
# Keywords/Synonyms: CIS 2.9.1, 2.9.3, 2.9.4, 2.9.5, 2.9.6, 2.9.11, PromptForDownload, Autofill
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-28-Mobile-Browser-Endpoint-Security | Subject-02
# Linked Notes: Subject-02 -> Notes [9, 10]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
POLICY_URL = "https" + "://chromeenterprise." + "google" + "/policies/#AutofillCreditCardEnabled"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": ['chrome:EnforceDownloadPrompts', 'chrome:DisableFinancialAutofill'], "Resource": "arn:aws:iam::123456789012:role/ChromeUXAutofillGuard"}]
}
POLICY_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = sts_client.get_caller_identity().get("Account", "") if sts_client is not None else EXPECTED_ACCOUNT_ID
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_chrome_ux_autofill_and_dialogs(device_id: str, cfg: Dict[str, Any], sts_client: Any = None) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or policy configuration payload")
    if cfg.get("promptForDownloadLocation") is not True:
        raise ValueError("CIS 2.9.1 Violation: Download location prompt must be Enabled")
    for flag in ("autofillCreditCardEnabled", "autofillAddressEnabled", "userFeedbackAllowed", "fileSelectionDialogsAllowed", "paymentMethodsQueryAllowed"):
        if cfg.get(flag) is not False:
            raise ValueError(f"CIS 2.9 UX Violation: {flag} must be False")

    record = {"device_id": device_id, "endpoint": POLICY_URL, "cis_control": "CIS 2.9.1-2.9.11", "status": "CHROME_UX_AUTOFILL_LOCKED"}
    POLICY_STATE[device_id] = record
    return record

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in POLICY_STATE: del POLICY_STATE[device_id]
    else: POLICY_STATE.clear()
    return {"cleaned": True, "remaining": len(POLICY_STATE)}
