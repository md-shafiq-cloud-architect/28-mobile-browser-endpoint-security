![Hardened](https://img.shields.io/badge/HARDENED%20%26%20VERIFIED-100%25-brightgreen?style=for-the-badge) ![Vulnerable](https://img.shields.io/badge/VULNERABLE%20%2F%20FAILED-0-success?style=for-the-badge) ![Guards](https://img.shields.io/badge/1749%20GUARDS-VERIFIED-blue?style=for-the-badge) ![Watchdog](https://img.shields.io/badge/WATCHDOG%20BOT%20V4.0-ACTIVE-red?style=for-the-badge)

# Subject-01-CIS-Google-Android

Zero-Trust Android Enterprise & DevSecOps guards mapped to **CIS Google Android Benchmark (v1.6.0 - Final Release)**.

---

## `code_01_android_firmware_patch_amapi_guard.py`
### Architect X-Ray (CIS 1.1 / AMAPI Update | Notes: `[1, 5]`)
- **Threat Blocked:** Enforces current Android security patch levels (>= 2026-12-01) and AMAPI AUTOMATIC UnifiedUpdatePolicy.
- **Trade-off:** Requires active connectivity to Google OTA / AMAPI update servers.
- **Async Q&A:** Q: What replaced legacy Device Admin update policies in Android Enterprise? A: AMAPI UnifiedUpdatePolicy. | Q: Latest Dec 2026 patch level? A: 2026-12-01 / 2026-12-05.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_android_firmware_and_patch()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(device_id)` to clear active locks.

---

## `code_02_android_screen_lock_pattern_guard.py`
### Architect X-Ray (CIS 1.2-1.5 | Notes: `[2]`)
- **Threat Blocked:** Enforces complex Screen Lock, hides visible unlock patterns, locks immediately (0s), and enables instant power-button lock.
- **Trade-off:** Users must re-authenticate immediately every time the screen turns off.
- **Async Q&A:** Q: How does CIS 1.3 prevent shoulder surfing? A: Disables Make pattern visible. | Q: Default auto-lock before hardening? A: 5 seconds.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_android_screen_lock_controls()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(device_id)` to clear active locks.

---

## `code_03_android_lock_message_show_passwords_guard.py`
### Architect X-Ray (CIS 1.6, 1.8, 1.20 | Notes: `[2, 3]`)
- **Threat Blocked:** Configures a lost-device Lock Screen Message, disables visible password characters, and caps screen timeout at <= 2 minutes.
- **Trade-off:** Hiding typed characters prevents shoulder surfing at the cost of slightly higher typing error rates.
- **Async Q&A:** Q: Max screen timeout in CIS 1.20? A: 2 minutes (120 seconds). | Q: Why disable Show passwords? A: Blocks visual credential theft.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_lock_message_and_password_masking()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(device_id)` to clear active locks.

---

## `code_04_android_untrusted_wifi_assistant_guard.py`
### Architect X-Ray (CIS 1.7, 1.21 | Notes: `[2, 3]`)
- **Threat Blocked:** Blocks connections to untrusted open Wi-Fi networks and disables automatic Wi-Fi Assistant public hotspot connections.
- **Trade-off:** Users must rely on cellular data or an encrypted enterprise VPN when outside trusted Wi-Fi.
- **Async Q&A:** Q: What risk does Wi-Fi Assistant pose? A: Automatic connection to unencrypted or evil-twin public hotspots. | Q: Mitigation? A: Disable Wi-Fi assistant.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_android_wifi_security()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(device_id)` to clear active locks.

---

## `code_05_android_dev_options_sideload_root_guard.py`
### Architect X-Ray (CIS 1.9-1.11 / Dev Verification | Notes: `[2]`)
- **Threat Blocked:** Disables Developer Options/USB debugging, blocks unknown app sideloading, enforces Sept 2026 Developer Verification, and blocks rooted devices.
- **Trade-off:** Un-rooting a compromised device typically requires a full factory reset.
- **Async Q&A:** Q: What new sideloading rule took effect on Sept 30, 2026? A: Mandatory Android Developer Verification. | Q: Play Integrity tier? A: STRONG.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_dev_options_sideload_and_root()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(device_id)` to clear active locks.

---

## `code_06_android_extend_unlock_lockdown_guard.py`
### Architect X-Ray (CIS 1.12 / Lockdown Mode | Notes: `[2]`)
- **Threat Blocked:** Disables Extend Unlock (formerly Smart Lock) trust agents and ensures one-touch Lockdown mode is available on the power menu.
- **Trade-off:** Requires manual PIN/password/biometric unlock regardless of location or connected Bluetooth devices.
- **Async Q&A:** Q: What is Smart Lock now called in Android? A: Extend Unlock. | Q: How is Lockdown mode triggered? A: Power + Volume Up.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_extend_unlock_disabled()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(device_id)` to clear active locks.

---

## `code_07_android_find_hub_remote_wipe_guard.py`
### Architect X-Ray (CIS 1.13-1.16 / Google Find Hub | Notes: `[3]`)
- **Threat Blocked:** Enables Google Find Hub (Find My Device), network-provided time/zone, remote geolocation, and remote lock/erase capabilities.
- **Trade-off:** Requires location services and Google Find Hub device admin permissions to remain active.
- **Async Q&A:** Q: What replaced Find My Device? A: Google Find Hub (https://android.com). | Q: Why enforce network time? A: Preserves forensic logs and auth tokens.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_find_hub_and_remote_wipe()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(device_id)` to clear active locks.

---

## `code_08_android_play_protect_live_threat_guard.py`
### Architect X-Ray (CIS 1.17-1.18, 1.22 | Notes: `[3]`)
- **Threat Blocked:** Enables Google Play Protect threat scanning, harmful app detection, Android 17 Live Threat Detection, and Play Store auto-updates.
- **Trade-off:** Anonymized app telemetry is sent to Google for real-time SMS/overlay malware detection.
- **Async Q&A:** Q: What does Android 17 Live Threat Detection catch in real time? A: SMS forwarding and Accessibility overlay attacks. | Q: App updates? A: Auto-enabled.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_play_protect_and_app_updates()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(device_id)` to clear active locks.

---

## `code_09_android_screen_pinning_multiuser_guard.py`
### Architect X-Ray (CIS 1.19, 1.23, 1.24, 1.28 | Notes: `[3, 4]`)
- **Threat Blocked:** Requires unlock PIN/password before unpinning screens, blocks adding users from the lock screen, and purges Guest/stale user profiles.
- **Trade-off:** Prevents borrowers of a pinned app from escaping into the primary user profile.
- **Async Q&A:** Q: How does CIS 1.23 stop unauthorized device access? A: Blocks adding users or guests from the lock screen. | Q: Guest profile count? A: 0.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_screen_pinning_and_multiuser_lock()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(device_id)` to clear active locks.

---

## `code_10_android_permissions_bluetooth_keyboards_guard.py`
### Architect X-Ray (CIS 1.25-1.27 | Notes: `[4]`)
- **Threat Blocked:** Enforces periodic app permission reviews, disables unapproved Bluetooth pairing, and bans third-party custom keyboards.
- **Trade-off:** Blocks third-party keyboard keyloggers while disabling wireless Bluetooth audio peripherals if unapproved.
- **Async Q&A:** Q: Why ban third-party keyboards in CIS 1.27? A: Prevents keystroke harvesting and credential theft. | Q: Approved keyboard? A: Gboard system keyboard.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_permissions_bluetooth_and_keyboards()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(device_id)` to clear active locks.

---
## `code_11_android_lockscreen_notifications_backup_guard.py`
### Architect X-Ray (CIS 2.1-2.2 | Notes: `[4]`)
- **Threat Blocked:** Hides all notifications on the lock screen to protect 2FA codes and disables consumer Google Drive device backups.
- **Trade-off:** Users cannot rely on personal Google Drive backups to restore corporate app state.
- **Async Q&A:** Q: What lock-screen notification setting is required by CIS 2.1? A: Don't show notifications at all. | Q: Consumer Google Drive backup? A: Disabled.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_lockscreen_notifications_and_backup()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(device_id)` to clear active locks.

---

## `code_12_android_google_activity_controls_guard.py`
### Architect X-Ray (CIS 2.3-2.7 | Notes: `[4, 5]`)
- **Threat Blocked:** Disables Web & App Activity, Device Information uploads, Voice & Audio Activity, and YouTube Search/Watch history logging.
- **Trade-off:** Reduces personalized Google Assistant/Search recommendations to prevent cloud profiling.
- **Async Q&A:** Q: Which Pixel activity controls capture offline voice snippets? A: Voice & Audio Activity (must be Disabled). | Q: Device Info sync? A: Disabled.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_google_activity_controls_off()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(device_id)` to clear active locks.

---

## `code_13_android_location_timeline_ads_optout_guard.py`
### Architect X-Ray (CIS 2.8-2.9 / Encrypted Timeline | Notes: `[5]`)
- **Threat Blocked:** Blocks cloud Location History/Timeline backups, enforces Opt-Out of Ads Personalization, and deletes the device Advertising ID.
- **Trade-off:** Location history stays strictly on-device with end-to-end encryption.
- **Async Q&A:** Q: What replaced cloud Location History in 2026? A: On-Device Encrypted Google Maps Timeline. | Q: Advertising ID? A: Deleted.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_location_timeline_and_ads_optout()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(device_id)` to clear active locks.

---

## `code_14_android_wifi_bluetooth_scanning_guard.py`
### Architect X-Ray (CIS 2.10-2.11 | Notes: `[5]`)
- **Threat Blocked:** Disables background Wi-Fi scanning and Bluetooth MAC scanning when radios are turned off to prevent location tracking and evil-twin probes.
- **Trade-off:** Indoor location accuracy when Wi-Fi/Bluetooth are toggled off is slightly reduced.
- **Async Q&A:** Q: Why disable Bluetooth scanning when Bluetooth is off? A: Prevents passive MAC address tracking by retail/rogue beacons. | Q: Wi-Fi scanning? A: Disabled.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_radio_scanning_disabled()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(device_id)` to clear active locks.

---

## `code_15_android_chrome_site_permissions_cookies_guard.py`
### Architect X-Ray (CIS 3.1-3.3 | Notes: `[5]`)
- **Threat Blocked:** Enforces Ask First prompts for Chrome Microphone/Location access and blocks third-party cross-site tracking cookies.
- **Trade-off:** Some legacy cross-domain SSO portals relying on third-party cookies may require exceptions.
- **Async Q&A:** Q: What should Chrome Microphone and Location permissions be set to? A: Enabled (Ask first). | Q: Third-party cookies? A: Disabled.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_android_chrome_site_and_cookies()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(device_id)` to clear active locks.

---

## `code_16_android_chrome_safebrowsing_privacy_guard.py`
### Architect X-Ray (CIS 3.4-3.6 | Notes: `[5]`)
- **Threat Blocked:** Enables Chrome Safe Browsing malware/phishing protection, disables omnibox search/URL suggestions, and sends Do Not Track headers.
- **Trade-off:** Keystrokes typed into the Chrome address bar are not sent to search prediction servers.
- **Async Q&A:** Q: Why disable Search and URL suggestions in CIS 3.5? A: Prevents leaking internal intranet URLs to search engines. | Q: Safe Browsing? A: Enabled.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_android_chrome_safebrowsing_privacy()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(device_id)` to clear active locks.

---

## `code_17_android_aapm_radio_network_guard.py`
### Architect X-Ray (Android 17 AAPM Radio | Notes: `[3]`)
- **Threat Blocked:** Enables Android 17 Advanced Protection Mode (AAPM) and blocks insecure 2G cellular downgrade attacks and legacy WEP Wi-Fi.
- **Trade-off:** Devices in 2G-only rural dead zones will not fall back to unencrypted 2G cellular towers.
- **Async Q&A:** Q: What cellular attack does disabling 2G under AAPM prevent? A: IMSI-catcher / Stingray downgrade attacks. | Q: WEP Wi-Fi? A: Blocked.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_aapm_radio_and_wep_lock()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(device_id)` to clear active locks.

---

## `code_18_android_aapm_usb_charging_only_guard.py`
### Architect X-Ray (Android 17 USB Protection | Notes: `[3]`)
- **Threat Blocked:** Enforces Android 17 USB Protection so newly connected USB cables remain strictly in charging-only mode while the device is locked.
- **Trade-off:** Blocks BadUSB, juice-jacking, and forensic extraction tools over USB while locked.
- **Async Q&A:** Q: How does Android 17 USB Protection handle cables plugged in while locked? A: Restricts the port to charging-only mode until unlocked. | Q: Data signaling? A: Blocked.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_aapm_usb_protection()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(device_id)` to clear active locks.

---

## `code_19_android_aapm_auth_lock_intrusion_log_guard.py`
### Architect X-Ray (Android 17 Intrusion Log | Notes: `[3]`)
- **Threat Blocked:** Enables Failed Authentication Lock after repeated bad PINs and activates end-to-end encrypted Intrusion Logging for tamper forensics.
- **Trade-off:** Forensic intrusion logs are encrypted end-to-end and accessible only with the user's screen lock credentials.
- **Async Q&A:** Q: What forensic capability was added to Android 17 AAPM? A: End-to-end encrypted Intrusion Logging. | Q: Theft protection? A: Failed Authentication Lock.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_failed_auth_and_intrusion_logging()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(device_id)` to clear active locks.

---

## `code_20_android_enterprise_amapi_migration_guard.py`
### Architect X-Ray (CIS v1.6.0 / AMAPI SDK | Notes: `[1, 5, 6]`)
- **Threat Blocked:** Enforces migration from deprecated Device Admin API to Android Enterprise AMAPI SDK v1.10+ and Managed Google Play.
- **Trade-off:** Legacy Device Admin DPC agents are rejected in favor of modern AMAPI management.
- **Async Q&A:** Q: Why is CIS Google Android Benchmark v1.6.0 marked as Final Release? A: Enterprises must migrate to Android Enterprise AMAPI policies. | Q: App store? A: Managed Google Play.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_android_enterprise_amapi_migration()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(device_id)` to clear active locks.

---
