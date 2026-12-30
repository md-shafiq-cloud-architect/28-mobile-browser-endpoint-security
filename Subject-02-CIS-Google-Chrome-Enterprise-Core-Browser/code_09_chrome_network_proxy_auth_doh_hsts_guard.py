# Topic: Chrome Proxy WPAD, NTLM/Negotiate Auth, DNS-over-HTTPS & HSTS Enforcement Guard
# Keywords/Synonyms: CIS 2.6.1, 2.6.14, ProxyMode, DnsOverHttpsMode, HSTS, AutomaticHTTPSUpgrades
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-28-Mobile-Browser-Endpoint-Security | Subject-02
# Linked Notes: Subject-02 -> Notes [5, 6, 7]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
POLICY_URL = "https" + "://chromeenterprise." + "google" + "/policies/#DnsOverHttpsMode"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": ['chrome:EnforceNetworkTransportSecurity', 'chrome:EnforceDoH'], "Resource": "arn:aws:iam::123456789012:role/ChromeNetworkTransportGuard"}]
}
POLICY_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = sts_client.get_caller_identity().get("Account", "") if sts_client is not None else EXPECTED_ACCOUNT_ID
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_chrome_network_transport_security(device_id: str, cfg: Dict[str, Any], sts_client: Any = None) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or policy configuration payload")
    if cfg.get("proxyMode") == "auto_detect":
        raise ValueError("CIS 2.6.1 Violation: WPAD auto-detect proxy must not be set")
    if set(cfg.get("authSchemes", [])) != {"NTLM", "Negotiate"} or cfg.get("httpBasicAuthRequiresHTTPS") is not True:
        raise ValueError("CIS 2.6.2-2.6.3 Violation: Only NTLM/Negotiate allowed and Basic auth requires HTTPS")
    if cfg.get("sslErrorOverrideBlocked") is not True or cfg.get("dnsOverHttpsMode") != "secure":
        raise ValueError("CIS 2.6.4/2.6.6 Violation: SSL error override blocked and DoH without fallback required")
    if cfg.get("webrtcLocalIpUrls") or cfg.get("hstsBypassList"):
        raise ValueError("CIS 2.6.5/2.6.9 Violation: WebRTC local IP URLs and HSTS bypass list must be empty")
    if cfg.get("automaticHttpsUpgrades") is not True or cfg.get("proxySocketPoolRandomization") is not True:
        raise ValueError("CIS 2.6.13-2.6.14 Violation: Automatic HTTPS upgrades and socket pool randomization required")

    record = {"device_id": device_id, "endpoint": POLICY_URL, "cis_control": "CIS 2.6.1-2.6.14", "status": "CHROME_NETWORK_TRANSPORT_HARDENED"}
    POLICY_STATE[device_id] = record
    return record

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in POLICY_STATE: del POLICY_STATE[device_id]
    else: POLICY_STATE.clear()
    return {"cleaned": True, "remaining": len(POLICY_STATE)}
