# Topic: Chrome GenAI Defaults, Gemini Nano Local Model, Built-in AI APIs & Shadow AI Guard
# Keywords/Synonyms: CIS 2.14.1, 2.14.8, GenAiDefaultSettings, GeminiSettings, ShadowAIDLP
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-28-Mobile-Browser-Endpoint-Security | Subject-02
# Linked Notes: Subject-02 -> Notes [12, 13, 14]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
POLICY_URL = "https" + "://chromeenterprise." + "google" + "/policies/#GenAiDefaultSettings"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": ['chrome:EnforceGenAIGovernance', 'chrome:BlockLocalModelsAndShadowAI'], "Resource": "arn:aws:iam::123456789012:role/ChromeGenAIGovernanceGuard"}]
}
POLICY_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = sts_client.get_caller_identity().get("Account", "") if sts_client is not None else EXPECTED_ACCOUNT_ID
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_chrome_genai_and_shadow_ai(device_id: str, cfg: Dict[str, Any], sts_client: Any = None) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or policy configuration payload")
    if cfg.get("genAiDefaultSettings") not in ("AllowWithoutImprovingModels", "DoNotAllow"):
        raise ValueError("CIS 2.14.1 Violation: GenAI policy defaults must block model training or disallow GenAI")
    if cfg.get("localFoundationalModelDownload") != "DoNotDownload":
        raise ValueError("CIS 2.14.6 Violation: Local foundational model (Gemini Nano) must be Do not download")
    if cfg.get("builtInAiApisAllowed") is not False:
        raise ValueError("CIS 2.14.8 Violation: Built-in AI APIs (Writer/Rewriter/Summarizer) must be False")
    if cfg.get("shadowAiDlpBlocked") is not True:
        raise ValueError("Dec 2026 Enterprise Violation: Unapproved Shadow AI web apps must be blocked")

    record = {"device_id": device_id, "endpoint": POLICY_URL, "cis_control": "CIS 2.14.1-2.14.8", "status": "CHROME_GENAI_SHADOW_AI_LOCKED"}
    POLICY_STATE[device_id] = record
    return record

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in POLICY_STATE: del POLICY_STATE[device_id]
    else: POLICY_STATE.clear()
    return {"cleaned": True, "remaining": len(POLICY_STATE)}
