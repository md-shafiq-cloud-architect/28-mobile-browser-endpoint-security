![Hardened](https://img.shields.io/badge/HARDENED%20%26%20VERIFIED-100%25-brightgreen?style=for-the-badge) ![Vulnerable](https://img.shields.io/badge/VULNERABLE%20%2F%20FAILED-0-success?style=for-the-badge) ![Guards](https://img.shields.io/badge/1749%20GUARDS-VERIFIED-blue?style=for-the-badge) ![Watchdog](https://img.shields.io/badge/WATCHDOG%20BOT%20V4.0-ACTIVE-red?style=for-the-badge)

# Subject-02-CIS-Google-Chrome-Enterprise-Core-Browser

Zero-Trust Chrome Enterprise & DevSecOps guards mapped to **CIS Google Chrome Enterprise Core Browser Benchmark (v1.1.1)**.

---

## `code_01_chrome_signin_domain_azure_auth_guard.py`
### Architect X-Ray (CIS 2.1.1-2.1.2 | Notes: `[1, 2]`)
- **Threat Blocked:** Enforces forced or disabled Chrome browser sign-in with domain pattern restrictions and Azure Cloud Auth (CloudAPAuthEnabled = 1).
- **Trade-off:** Users cannot sign into Chrome using personal @gmail.com profiles.
- **Async Q&A:** Q: How do you block personal Gmail sign-ins in Chrome? A: Force sign-in with RestrictSignInToPattern. | Q: Azure auth flag? A: CloudAPAuthEnabled = 1.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_chrome_signin_and_azure_auth()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(device_id)` to clear active locks.

---

## `code_02_chrome_site_origin_process_isolation_guard.py`
### Architect X-Ray (CIS 2.3.1-2.3.2 | Notes: `[2]`)
- **Threat Blocked:** Enforces full Site Isolation (SitePerProcess) and Origin-Keyed Processes to mitigate Spectre/Meltdown cross-site memory leaks.
- **Trade-off:** Slightly higher RAM consumption per open origin tab.
- **Async Q&A:** Q: What side-channel vulnerability does Site Isolation mitigate? A: Spectre and Meltdown cross-origin memory reads. | Q: Policy key? A: SitePerProcess.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_chrome_site_and_origin_isolation()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(device_id)` to clear active locks.

---

## `code_03_chrome_password_manager_leak_detection_guard.py`
### Architect X-Ray (CIS 2.4.1, 2.4.13 | Notes: `[2, 3]`)
- **Threat Blocked:** Requires explicit Password Manager governance and enables real-time breached credential leak detection.
- **Trade-off:** If PasswordManagerEnabled is set to False, an enterprise password manager is required.
- **Async Q&A:** Q: How does CIS 2.4.13 alert users of compromised passwords? A: PasswordLeakDetectionEnabled = True. | Q: Unconfigured state? Disallowed.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_chrome_password_and_leak_detection()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(device_id)` to clear active locks.

---

## `code_04_chrome_tls_pq_webauthn_ocsp_ct_guard.py`
### Architect X-Ray (CIS 2.4.2-2.4.22 | Notes: `[2, 3, 4]`)
- **Threat Blocked:** Blocks WebAuthn on broken TLS, enforces Post-Quantum ML-KEM key agreement, ECH, online OCSP/CRL checks, and Certificate Transparency.
- **Trade-off:** Legacy internal servers lacking TLS 1.3 or Certificate Transparency logs may be blocked.
- **Async Q&A:** Q: Which post-quantum key exchange is enforced in CIS 2.4.3? A: ML-KEM (PostQuantumKeyAgreementEnabled). | Q: Broken TLS WebAuthn? A: False.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_chrome_tls_and_cert_transparency()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(device_id)` to clear active locks.

---

## `code_05_chrome_forensic_history_incognito_guard.py`
### Architect X-Ray (CIS 2.4.4-2.17.2 | Notes: `[2, 3, 9, 13]`)
- **Threat Blocked:** Disables Incognito and Guest modes, preserves browser history, disables ephemeral wipe, and sets >=250MB forensic disk cache.
- **Trade-off:** Users cannot clear their browsing history or browse off-the-record on corporate devices.
- **Async Q&A:** Q: Minimum forensic disk cache size in CIS 2.17.2? A: 250609664 bytes (~250 MB). | Q: Incognito mode? A: Disabled.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_chrome_forensic_history_trail()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(device_id)` to clear active locks.

---

## `code_06_chrome_sandbox_acg_debug_flags_guard.py`
### Architect X-Ray (CIS 2.4.12-2.6.11 | Notes: `[3, 4, 5, 6]`)
- **Threat Blocked:** Locks Renderer AppContainer, Audio, and Network Service sandboxes, enforces Arbitrary Code Guard (ACG), and blocks remote debugging.
- **Trade-off:** Blocks DevTools remote debugging ports and arbitrary dynamic code generation in renderers.
- **Async Q&A:** Q: How does CIS 2.4.27 stop JIT/memory injection? A: Blocks dynamic code generation (ACG). | Q: Remote debugging? A: False.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_chrome_sandboxes_and_debug_lock()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(device_id)` to clear active locks.

---

## `code_07_chrome_dbsc_app_bound_encryption_guard.py`
### Architect X-Ray (CIS 2.4.25-2.4.26 | Notes: `[4, 5]`)
- **Threat Blocked:** Enforces Device Bound Session Credentials (DBSC) and Application Bound Encryption tied to TPM/Secure Enclave.
- **Trade-off:** Prevents infostealer malware from replaying stolen session cookies on attacker machines.
- **Async Q&A:** Q: How does DBSC stop session cookie theft? A: Binds session tokens cryptographically to hardware TPM/Secure Enclave keys. | Q: App-bound encryption? A: Enabled.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_dbsc_and_app_bound_encryption()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(device_id)` to clear active locks.

---

## `code_08_chrome_remote_desktop_lockdown_guard.py`
### Architect X-Ray (CIS 2.5.1-2.5.3 | Notes: `[5]`)
- **Threat Blocked:** Locks Chrome Remote Desktop to approved corporate domains while blocking STUN firewall traversal and ad-hoc remote support.
- **Trade-off:** Blocks external remote support sessions and NAT firewall hole-punching.
- **Async Q&A:** Q: How does CIS 2.5.2 block NAT traversal for Chrome Remote Desktop? A: Disables FirewallTraversal (STUN). | Q: Remote support? A: Prevented.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_chrome_remote_desktop_lockdown()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(device_id)` to clear active locks.

---

## `code_09_chrome_network_proxy_auth_doh_hsts_guard.py`
### Architect X-Ray (CIS 2.6.1-2.6.14 | Notes: `[5, 6, 7]`)
- **Threat Blocked:** Blocks WPAD auto-proxy, restricts auth to NTLM/Negotiate, blocks SSL error bypass, enforces DoH without fallback, and locks HSTS/HTTPS upgrades.
- **Trade-off:** Users cannot click through invalid TLS certificate warnings or fall back to plaintext DNS.
- **Async Q&A:** Q: What DNS-over-HTTPS mode is required in CIS 2.6.6? A: Secure DoH without insecure fallback. | Q: WPAD auto-detect? A: Blocked.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_chrome_network_transport_security()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(device_id)` to clear active locks.

---

## `code_10_chrome_import_settings_lockdown_guard.py`
### Architect X-Ray (CIS 2.7.1-2.7.4 | Notes: `[7]`)
- **Threat Blocked:** Blocks importing autofill data, homepages, saved passwords, and search engines from unmanaged third-party browsers.
- **Trade-off:** Prevents unvetted personal passwords and search hijackers from migrating into corporate Chrome.
- **Async Q&A:** Q: Why block importing saved passwords from other browsers? A: Prevents unencrypted/compromised personal credentials from entering enterprise profiles.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_chrome_imports_disabled()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(device_id)` to clear active locks.

---
## `code_11_chrome_content_screen_cast_clipboard_guard.py`
### Architect X-Ray (CIS 2.8.1-2.8.7 | Notes: `[7, 8]`)
- **Threat Blocked:** Blocks unauthorized web screen video capture, Google Cast media router broadcasting, Translator APIs, and silent clipboard reads.
- **Trade-off:** Web apps cannot silently read clipboard contents or cast tabs to nearby smart TVs.
- **Async Q&A:** Q: How does CIS 2.8.2 stop accidental screen casting to conference room TVs? A: Disables Google Cast (EnabledMediaRouter = False).

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_chrome_capture_cast_and_clipboard()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(device_id)` to clear active locks.

---

## `code_12_chrome_cookies_safesearch_storage_partition_guard.py`
### Architect X-Ray (CIS 2.8.5-2.8.15 | Notes: `[8, 9]`)
- **Threat Blocked:** Blocks third-party cookies, enforces SessionOnly cookie cleanup on exit, forces Google SafeSearch, and blocks First-Party Sets storage leaks.
- **Trade-off:** Requires users to re-authenticate to web sessions after closing Chrome.
- **Async Q&A:** Q: What cookie retention mode is enforced in CIS 2.8.8? A: SessionOnly (cleared when browser closes). | Q: First-Party Sets? A: Disabled.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_chrome_cookies_and_storage_partition()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(device_id)` to clear active locks.

---

## `code_13_chrome_pdf_notifications_webusb_bluetooth_guard.py`
### Architect X-Ray (CIS 2.8.11-2.8.17 | Notes: `[8, 9]`)
- **Threat Blocked:** Blocks PDF Viewer file:// URLs, desktop push notifications, WebUSB, Web Bluetooth, and HTTP mixed content exceptions.
- **Trade-off:** Mitigates fake notification phishing and direct browser-to-USB/BLE hardware attacks.
- **Async Q&A:** Q: Why block desktop notifications in CIS 2.8.12? A: Stops malicious websites from sending fake system/antivirus alert pop-ups.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_chrome_webapi_and_mixed_content()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(device_id)` to clear active locks.

---

## `code_14_chrome_ux_autofill_downloads_dialogs_guard.py`
### Architect X-Ray (CIS 2.9.1-2.9.11 | Notes: `[9, 10]`)
- **Threat Blocked:** Enforces download save-location prompts and blocks credit card/address autofill, user feedback uploads, file dialogs, and payment queries.
- **Trade-off:** Prevents silent drive-by downloads into the Downloads folder without user confirmation.
- **Async Q&A:** Q: How does CIS 2.9.1 mitigate drive-by downloads? A: Forces PromptForDownload = True. | Q: Credit card autofill? A: Disabled.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_chrome_ux_autofill_and_dialogs()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(device_id)` to clear active locks.

---

## `code_15_chrome_translate_spellcheck_omnibox_guard.py`
### Architect X-Ray (CIS 2.9.7-2.11.1 | Notes: `[9, 10]`)
- **Threat Blocked:** Disables cloud Google Translate, enhanced spell-check web service, network prediction, alternate error pages, and omnibox search suggestions.
- **Trade-off:** Prevents partial keystrokes and sensitive intranet text from being sent to cloud spellcheck/search APIs.
- **Async Q&A:** Q: Why disable enhanced spell check in CIS 2.9.8? A: Prevents sending typed form text to Google cloud servers.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_chrome_cloud_services_disabled()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(device_id)` to clear active locks.

---

## `code_16_chrome_hardware_camera_mic_serial_fs_guard.py`
### Architect X-Ray (CIS 2.12.1-2.12.6 | Notes: `[10, 11]`)
- **Threat Blocked:** Blocks Enterprise Hardware Platform API, camera, microphone, motion/light sensors, Web Serial ports, and File System write access.
- **Trade-off:** Web pages cannot access physical sensors, serial ports, or write directly to local files.
- **Async Q&A:** Q: Which CIS 2.12 control prevents web apps from modifying local files? A: FileSystemWriteAccessAllowed = False.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_chrome_hardware_and_filesystem_lock()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(device_id)` to clear active locks.

---

## `code_17_chrome_safebrowsing_v5_downloads_guard.py`
### Architect X-Ray (CIS 2.13.1-2.13.7 | Notes: `[11, 12]`)
- **Threat Blocked:** Enforces Safe Browsing v5, scans trusted downloads, blocks warning bypasses, blocks malicious downloads, and enables proxied lookups.
- **Trade-off:** Users cannot override Safe Browsing red warning screens to download flagged binaries.
- **Async Q&A:** Q: What protocol replaces legacy Safe Browsing v4 in Chrome Enterprise? A: Safe Browsing v5 with real-time proxied lookups.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_chrome_safebrowsing_v5()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(device_id)` to clear active locks.

---

## `code_18_chrome_genai_gemini_shadow_ai_guard.py`
### Architect X-Ray (CIS 2.14.1-2.14.8 | Notes: `[12, 13, 14]`)
- **Threat Blocked:** Governs GenAI defaults (no model training), blocks local Gemini Nano downloads, disables Built-in AI APIs, and blocks Shadow AI apps.
- **Trade-off:** Prevents corporate data from training external AI models or leaking via unapproved AI tools.
- **Async Q&A:** Q: How does CIS 2.14.6 control the local Gemini Nano model? A: Sets local foundational model download to Do not download.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_chrome_genai_and_shadow_ai()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(device_id)` to clear active locks.

---

## `code_19_chrome_updates_relaunch_sync_telemetry_guard.py`
### Architect X-Ray (CIS 2.15.1-2.17.8 | Notes: `[13, 14]`)
- **Threat Blocked:** Enforces component updates, <=168h relaunch cadence, Chrome Variations, NTP time sync, while disabling cloud Sync, metrics, and background mode.
- **Trade-off:** Forces browser restart within 7 days of security updates and stops background processes after exit.
- **Async Q&A:** Q: Maximum relaunch notification period in CIS 2.15.2? A: <= 168 hours (7 days). | Q: Background mode? A: Disabled.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_chrome_updates_and_telemetry()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(device_id)` to clear active locks.

---

## `code_20_chrome_extensions_native_messaging_mv3_guard.py`
### Architect X-Ray (CIS 2.17.7-3.1.4 | Notes: `[14]`)
- **Threat Blocked:** Blocks wildcard Native Messaging hosts ['*'], external/unpublished extensions, custom install sources, and deprecated Manifest V2 extensions.
- **Trade-off:** Only vetted Manifest V3 extensions from the Chrome Web Store allowlist can run.
- **Async Q&A:** Q: When did Manifest V2 reach full enterprise EOL? A: August 31, 2026 (MV3 is mandatory). | Q: Native messaging blocklist? A: ['*'].

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_chrome_extensions_and_mv3()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(device_id)` to clear active locks.

---
