# Subject-01-CIS-Google-Android — MASTER INDEX

| Subject | Code File | Linked Notes | CIS Controls | Guard Function |
| :--- | :--- | :--- | :--- | :--- |
| `Subject-01-CIS-Google-Android` | [`code_01_android_firmware_patch_amapi_guard.py`](./code_01_android_firmware_patch_amapi_guard.py) | `[1, 5]` | `CIS 1.1 / AMAPI Update` | `enforce_android_firmware_and_patch()` |
| `Subject-01-CIS-Google-Android` | [`code_02_android_screen_lock_pattern_guard.py`](./code_02_android_screen_lock_pattern_guard.py) | `[2]` | `CIS 1.2-1.5` | `enforce_android_screen_lock_controls()` |
| `Subject-01-CIS-Google-Android` | [`code_03_android_lock_message_show_passwords_guard.py`](./code_03_android_lock_message_show_passwords_guard.py) | `[2, 3]` | `CIS 1.6, 1.8, 1.20` | `enforce_lock_message_and_password_masking()` |
| `Subject-01-CIS-Google-Android` | [`code_04_android_untrusted_wifi_assistant_guard.py`](./code_04_android_untrusted_wifi_assistant_guard.py) | `[2, 3]` | `CIS 1.7, 1.21` | `enforce_android_wifi_security()` |
| `Subject-01-CIS-Google-Android` | [`code_05_android_dev_options_sideload_root_guard.py`](./code_05_android_dev_options_sideload_root_guard.py) | `[2]` | `CIS 1.9-1.11 / Dev Verification` | `enforce_dev_options_sideload_and_root()` |
| `Subject-01-CIS-Google-Android` | [`code_06_android_extend_unlock_lockdown_guard.py`](./code_06_android_extend_unlock_lockdown_guard.py) | `[2]` | `CIS 1.12 / Lockdown Mode` | `enforce_extend_unlock_disabled()` |
| `Subject-01-CIS-Google-Android` | [`code_07_android_find_hub_remote_wipe_guard.py`](./code_07_android_find_hub_remote_wipe_guard.py) | `[3]` | `CIS 1.13-1.16 / Google Find Hub` | `enforce_find_hub_and_remote_wipe()` |
| `Subject-01-CIS-Google-Android` | [`code_08_android_play_protect_live_threat_guard.py`](./code_08_android_play_protect_live_threat_guard.py) | `[3]` | `CIS 1.17-1.18, 1.22` | `enforce_play_protect_and_app_updates()` |
| `Subject-01-CIS-Google-Android` | [`code_09_android_screen_pinning_multiuser_guard.py`](./code_09_android_screen_pinning_multiuser_guard.py) | `[3, 4]` | `CIS 1.19, 1.23, 1.24, 1.28` | `enforce_screen_pinning_and_multiuser_lock()` |
| `Subject-01-CIS-Google-Android` | [`code_10_android_permissions_bluetooth_keyboards_guard.py`](./code_10_android_permissions_bluetooth_keyboards_guard.py) | `[4]` | `CIS 1.25-1.27` | `enforce_permissions_bluetooth_and_keyboards()` |
| `Subject-01-CIS-Google-Android` | [`code_11_android_lockscreen_notifications_backup_guard.py`](./code_11_android_lockscreen_notifications_backup_guard.py) | `[4]` | `CIS 2.1-2.2` | `enforce_lockscreen_notifications_and_backup()` |
| `Subject-01-CIS-Google-Android` | [`code_12_android_google_activity_controls_guard.py`](./code_12_android_google_activity_controls_guard.py) | `[4, 5]` | `CIS 2.3-2.7` | `enforce_google_activity_controls_off()` |
| `Subject-01-CIS-Google-Android` | [`code_13_android_location_timeline_ads_optout_guard.py`](./code_13_android_location_timeline_ads_optout_guard.py) | `[5]` | `CIS 2.8-2.9 / Encrypted Timeline` | `enforce_location_timeline_and_ads_optout()` |
| `Subject-01-CIS-Google-Android` | [`code_14_android_wifi_bluetooth_scanning_guard.py`](./code_14_android_wifi_bluetooth_scanning_guard.py) | `[5]` | `CIS 2.10-2.11` | `enforce_radio_scanning_disabled()` |
| `Subject-01-CIS-Google-Android` | [`code_15_android_chrome_site_permissions_cookies_guard.py`](./code_15_android_chrome_site_permissions_cookies_guard.py) | `[5]` | `CIS 3.1-3.3` | `enforce_android_chrome_site_and_cookies()` |
| `Subject-01-CIS-Google-Android` | [`code_16_android_chrome_safebrowsing_privacy_guard.py`](./code_16_android_chrome_safebrowsing_privacy_guard.py) | `[5]` | `CIS 3.4-3.6` | `enforce_android_chrome_safebrowsing_privacy()` |
| `Subject-01-CIS-Google-Android` | [`code_17_android_aapm_radio_network_guard.py`](./code_17_android_aapm_radio_network_guard.py) | `[3]` | `Android 17 AAPM Radio` | `enforce_aapm_radio_and_wep_lock()` |
| `Subject-01-CIS-Google-Android` | [`code_18_android_aapm_usb_charging_only_guard.py`](./code_18_android_aapm_usb_charging_only_guard.py) | `[3]` | `Android 17 USB Protection` | `enforce_aapm_usb_protection()` |
| `Subject-01-CIS-Google-Android` | [`code_19_android_aapm_auth_lock_intrusion_log_guard.py`](./code_19_android_aapm_auth_lock_intrusion_log_guard.py) | `[3]` | `Android 17 Intrusion Log` | `enforce_failed_auth_and_intrusion_logging()` |
| `Subject-01-CIS-Google-Android` | [`code_20_android_enterprise_amapi_migration_guard.py`](./code_20_android_enterprise_amapi_migration_guard.py) | `[1, 5, 6]` | `CIS v1.6.0 / AMAPI SDK` | `enforce_android_enterprise_amapi_migration()` |
