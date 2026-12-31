/*
 * Copyright 2026 Julien Bombled
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

//! The preferences and trusted certificates of the C# Heimdall's `settings.json` and of its
//! "Export settings" file, read from JSON written as the C# writes it.

use std::time::{Duration, UNIX_EPOCH};

use heimdall_core::credential_provider::ProviderKind;
use heimdall_core::import::csharp_settings::{
    CsharpSettingsError, PreferenceOutcome, Preferences, RdpTarget, carried_keys, preferences,
    thumbprint, trusted_certificates,
};
use heimdall_core::profile::{AudioPlayback, ColorDepth};
use heimdall_core::settings::{
    Accent, AgentPreference, AppTheme, BroadcastScope, ColorScheme, Language, Settings,
    TransferError, UpdateCheck,
};

/// A C# thumbprint whose 32 bytes are all `byte`, as `CertificateFingerprint.ComputeSha256`
/// writes one.
fn thumb(byte: u8) -> String {
    let bytes: Vec<String> = (0..32).map(|_| format!("{byte:02X}")).collect();
    format!("SHA256:{}", bytes.join(":"))
}

/// The C# `settings.json` holding `fields`, in camel case as the C# writes it.
fn settings_json(fields: &str) -> String {
    format!(r#"{{"schemaVersion": 1, {fields}}}"#)
}

/// The C# "Export settings" file holding `settings`, in Pascal case as the C# writes it.
fn export_file(settings: &str) -> String {
    format!(r#"{{"format": "heimdall-settings", "version": 1, "settings": {{{settings}}}}}"#)
}

/// The preferences of `text` over the default settings.
fn read(text: &str) -> Preferences {
    preferences(text, &Settings::default()).expect("C# settings")
}

/// The outcome of the preference `key`, `None` when it is not listed.
fn outcome(read: &Preferences, key: &str) -> Option<PreferenceOutcome> {
    read.rows
        .iter()
        .find(|row| row.key == key)
        .map(|row| row.outcome)
}

#[test]
fn the_preferences_the_csharp_user_changed_are_laid_over_the_settings() {
    let read = read(&settings_json(
        r#""defaultTheme": "Vesper", "accentTint": "pink", "defaultLocale": "fr",
           "terminalFontFamily": "Cascadia Mono", "terminalFontSize": 16,
           "terminalColorScheme": "Solarized Dark", "sshAutoReconnect": true,
           "sshAutoReconnectAttempts": 5, "rdpAutoReconnectMaxAttempts": 7,
           "rdpConnectWatchdogTimeoutMs": 30000, "rdpKeepAliveIntervalMs": 120000,
           "sshKeepAliveIntervalSeconds": 45, "autoLockIdleMinutes": 15,
           "disconnectOnLock": true, "useExternalCredentialProvider": true,
           "credentialProviderType": "WindowsCredentialManager",
           "credentialProviderTimeoutMs": 20000, "sessionLoggingEnabled": true,
           "sessionLogDirectory": "D:\\logs\\heimdall", "sessionLogRetentionDays": 30,
           "updateCheckIntervalHours": 48, "broadcastScope": "SelectedPanes",
           "sshAgentPreference": 3, "rdpDefaultAudioMode": 1, "rdpDefaultColorDepth": 16,
           "rdpDefaultRedirectDrives": true, "rdpResolutionPresets": ["1280x720", "1024x768"],
           "windowsHelloGraceMinutes": 30, "maxEmbeddedSessions": 12"#,
    ));
    let settings = &read.settings;
    assert_eq!(settings.theme, AppTheme::Vesper);
    assert_eq!(settings.accent, Accent::Pink, "a name read without case");
    assert_eq!(settings.language, Some(Language::French));
    assert_eq!(settings.terminal_font_family, "Cascadia Mono");
    assert_eq!(settings.terminal_font_size, 16);
    assert_eq!(settings.color_scheme, ColorScheme::SolarizedDark);
    assert!(settings.ssh_auto_reconnect);
    assert_eq!(settings.ssh_auto_reconnect_attempts, 5);
    assert_eq!(settings.rdp_auto_reconnect_attempts, 7);
    assert_eq!(settings.rdp_connect_timeout, 30, "milliseconds as seconds");
    assert_eq!(settings.rdp_keep_alive_interval_ms, 120_000);
    assert_eq!(settings.ssh_keep_alive_interval, 45);
    assert_eq!(settings.auto_lock_idle_minutes, 15);
    assert!(settings.disconnect_on_lock);
    assert!(settings.credential_provider.enabled);
    assert_eq!(
        settings.credential_provider.kind,
        ProviderKind::WindowsCredentialManager
    );
    assert_eq!(
        settings.credential_provider.timeout,
        Duration::from_secs(20)
    );
    assert!(settings.session_logging);
    assert_eq!(settings.session_log_directory, "D:\\logs\\heimdall");
    assert_eq!(settings.session_log_retention_days, 30);
    assert_eq!(settings.updates.interval_hours, 48);
    assert_eq!(settings.broadcast_scope, BroadcastScope::SelectedTabs);
    assert_eq!(
        settings.ssh_agent_preference,
        AgentPreference::PageantOnly,
        "an enum by its C# number"
    );
    assert_eq!(settings.rdp_defaults.audio, AudioPlayback::Local);
    assert_eq!(settings.rdp_defaults.color_depth, ColorDepth::Bpp16);
    assert!(settings.rdp_defaults.redirect_drives);
    assert_eq!(settings.rdp_resolution_presets, [(1280, 720), (1024, 768)]);
    assert_eq!(settings.windows_hello.grace_minutes, 30);
    assert_eq!(settings.max_sessions, 12);
    assert_eq!(read.count(PreferenceOutcome::Taken), 29);
    assert_eq!(read.rows.len(), 29, "nothing left out: {:?}", read.rows);
    assert!(!read.export_file);
}

#[test]
fn a_value_at_the_csharp_default_says_nothing_of_the_user() {
    // What the C# writes for a user who never changed them: the defaults of `AppSettings`.
    let read = read(&settings_json(
        r#""defaultLocale": "en", "terminalFontFamily": "Consolas",
           "terminalFontSize": 14, "terminalColorScheme": "Dracula",
           "externalEditorPath": "%windir%\\system32\\notepad.exe",
           "sessionLogDirectory": "logs\\sessions", "rdpConnectWatchdogTimeoutMs": 45000,
           "puttyPath": null, "rdpResolutionPresets": ["1920x1080", "1680x1050", "1600x900",
           "1440x900", "1366x768", "1280x1024", "1280x720", "1024x768", "2560x1440",
           "3840x2160"], "rdpDefaultColorDepth": 32, "credentialProviderCommand": """#,
    ));
    assert_eq!(read.rows, [], "nothing to say");
    assert_eq!(read.settings, Settings::default());
}

#[test]
fn a_csharp_theme_is_kept_even_drakul_and_a_missing_one_is_magellan() {
    let drakul = read(&settings_json(r#""defaultTheme": "Drakul""#));
    assert_eq!(
        drakul.settings.theme,
        AppTheme::Drakul,
        "the C# default is a choice kept here: ours is Magellan"
    );
    assert_eq!(
        outcome(&drakul, "DefaultTheme"),
        Some(PreferenceOutcome::Taken)
    );
    let missing = read(&settings_json(r#""terminalFontSize": 18"#));
    assert_eq!(missing.settings.theme, AppTheme::Magellan);
    assert_eq!(outcome(&missing, "DefaultTheme"), None);
}

#[test]
fn a_preference_changed_here_is_kept_and_said() {
    let current = Settings {
        theme: AppTheme::Mortis,
        terminal_font_size: 18,
        ..Settings::default()
    };
    let read = preferences(
        &settings_json(r#""defaultTheme": "Vesper", "terminalFontSize": 18, "accentTint": "Red""#),
        &current,
    )
    .expect("C# settings");
    assert_eq!(
        read.settings.theme,
        AppTheme::Mortis,
        "the choice made here stays"
    );
    assert_eq!(
        outcome(&read, "DefaultTheme"),
        Some(PreferenceOutcome::KeptHere)
    );
    assert_eq!(
        outcome(&read, "TerminalFontSize"),
        None,
        "the same value here: nothing to say"
    );
    assert_eq!(
        read.settings.accent,
        Accent::Red,
        "one still at its default here"
    );
    assert_eq!(outcome(&read, "AccentTint"), Some(PreferenceOutcome::Taken));
}

#[test]
fn the_sftp_companion_width_is_taken_within_the_csharp_range_only() {
    let taken = read(&settings_json(r#""sftpCompanionWidthPercent": 50"#));
    assert_eq!(taken.settings.sftp_browser.companion_width_percent, 50);
    assert_eq!(
        outcome(&taken, "SftpCompanionWidthPercent"),
        Some(PreferenceOutcome::Taken)
    );
    let default = read(&settings_json(r#""sftpCompanionWidthPercent": 33"#));
    assert_eq!(default.settings, Settings::default(), "the C# default");
    assert_eq!(outcome(&default, "SftpCompanionWidthPercent"), None);
    for typed in ["24", "81", "-5", r#""50""#, "50.5"] {
        let refused = read(&settings_json(&format!(
            r#""sftpCompanionWidthPercent": {typed}"#
        )));
        assert_eq!(refused.settings, Settings::default(), "{typed}");
        assert_eq!(
            outcome(&refused, "SftpCompanionWidthPercent"),
            Some(PreferenceOutcome::Invalid),
            "{typed}"
        );
    }
}

#[test]
fn a_value_heimdall_rs_does_not_read_is_invalid_and_changes_nothing() {
    let read = read(&settings_json(
        r#""defaultTheme": "Neon", "terminalFontSize": 200, "rdpDefaultColorDepth": 8,
           "broadcastScope": 7, "defaultLocale": "de", "sshKeepAliveIntervalSeconds": "45",
           "rdpResolutionPresets": ["1280x720", "wide"], "rdpConnectWatchdogTimeoutMs": 1200,
           "sshAutoReconnect": "yes", "rdpDefaultAudioMode": 5, "terminalFontFamily": 12,
           "credentialProviderTimeoutMs": 500"#,
    ));
    assert_eq!(read.settings, Settings::default());
    assert_eq!(
        read.count(PreferenceOutcome::Invalid),
        12,
        "{:?}",
        read.rows
    );
    assert_eq!(read.rows.len(), 12);
}

#[test]
fn secrets_are_never_carried_over_and_are_named() {
    let read = read(&settings_json(
        r#""pinHash": "c2VjcmV0", "pinSalt": "", "hmacKey": "a2V5",
           "cmdLibGitSyncToken": "ghp_0123456789", "credentialProviderUnlockSecretEncrypted":
           "AQAAANCMnd8BFdERjHoAwE", "vaultWrappedDek": "AQAA", "vaultHelloSalt": null,
           "credentialProviderCommand": "keepassxc-cli show -s \"{Database}\" \"{Title}\"""#,
    ));
    let secrets: Vec<&str> = read.named(PreferenceOutcome::Secret).collect();
    assert_eq!(
        secrets,
        [
            "PinHash",
            "HmacKey",
            "CmdLibGitSyncToken",
            "CredentialProviderUnlockSecretEncrypted",
            "VaultWrappedDek"
        ],
        "an empty or null one holds nothing"
    );
    assert_eq!(read.settings.pin, None);
    // A command template is no secret: carried over, shown first on review.
    assert_eq!(
        read.settings.credential_provider.command,
        r#"keepassxc-cli show -s "{Database}" "{Title}""#
    );
    let review = Settings::default().csharp_import(&read);
    assert!(
        review
            .changes
            .iter()
            .all(|change| !change.key.starts_with("pin")),
        "{:?}",
        review.changes
    );
    assert!(review.ignored.iter().any(|name| name == "PinHash"));
    assert!(
        review
            .sensitive()
            .any(|change| change.key == "credential_provider.command")
    );
}

#[test]
fn a_path_of_the_csharp_installation_is_not_carried_over() {
    let read = read(&settings_json(
        r#""sessionLogDirectory": "logs\\custom", "puttyPath": "tools\\putty.exe",
           "x11ServerPath": "C:\\Program Files\\VcXsrv\\vcxsrv.exe",
           "externalEditorPath": "code""#,
    ));
    // Neither the editor's launch nor PuTTY's looks a bare name up on PATH here.
    assert_eq!(
        outcome(&read, "ExternalEditorPath"),
        Some(PreferenceOutcome::RelativePath)
    );
    assert_eq!(
        outcome(&read, "SessionLogDirectory"),
        Some(PreferenceOutcome::RelativePath)
    );
    assert_eq!(
        outcome(&read, "PuttyPath"),
        Some(PreferenceOutcome::RelativePath)
    );
    assert_eq!(
        read.settings.x11_server_path,
        "C:\\Program Files\\VcXsrv\\vcxsrv.exe"
    );
    assert_eq!(read.settings.external_editor, "");
    assert_eq!(read.settings.putty_path, "");

    let read = preferences(
        &settings_json(
            r#""externalEditorPath": "%ProgramFiles%\\Notepad++\\notepad++.exe",
           "puttyPath": "%ProgramFiles%\\PuTTY\\putty.exe", "x11ServerPath": "vcxsrv.exe""#,
        ),
        &Settings::default(),
    )
    .expect("C# settings");
    assert_eq!(
        read.settings.external_editor, "%ProgramFiles%\\Notepad++\\notepad++.exe",
        "the editor's launch expands it"
    );
    assert_eq!(
        outcome(&read, "PuttyPath"),
        Some(PreferenceOutcome::RelativePath),
        "PuTTY is taken from an absolute path only"
    );
    assert_eq!(
        outcome(&read, "X11ServerPath"),
        Some(PreferenceOutcome::RelativePath)
    );
}

#[test]
fn the_changes_alone_are_laid_over_the_settings_as_they_are_when_taken() {
    let read = Settings::default()
        .import(&export_file(r#""DefaultTheme": "Vesper""#))
        .expect("a C# export file");
    // Written meanwhile, without the user: kept.
    let now = Settings {
        update_check: UpdateCheck {
            last_check: None,
            skipped: Some("v2026.101701".to_owned()),
        },
        ..Settings::default()
    };
    let taken = now.with_changes_of(&read).expect("settings");
    assert_eq!(taken.theme, AppTheme::Vesper);
    assert_eq!(taken.update_check, now.update_check);
}

#[test]
fn an_export_file_starting_with_a_byte_order_mark_is_read() {
    let text = format!("\u{feff}{}", export_file(r#""DefaultTheme": "Vesper""#));
    let read = Settings::default().import(&text).expect("a C# export file");
    assert_eq!(read.settings.theme, AppTheme::Vesper);
}

#[test]
fn a_malformed_file_is_an_error_of_its_own() {
    for text in [r#"{"defaultTheme": "Vesper""#, "", "not json"] {
        assert!(
            matches!(
                preferences(text, &Settings::default()),
                Err(CsharpSettingsError::NotJson(_))
            ),
            "{text}"
        );
        assert!(trusted_certificates(text, &[]).is_err(), "{text}");
    }
    assert!(matches!(
        preferences("[1, 2]", &Settings::default()),
        Err(CsharpSettingsError::NotSettings)
    ));
}

#[test]
fn the_export_file_is_read_in_pascal_case_and_says_what_has_no_equivalent() {
    let read = read(&export_file(
        r#""DefaultTheme": "Vesper", "NotesSidebarWidth": 400, "PinHash": "c2VjcmV0",
           "TerminalFontSize": 16"#,
    ));
    assert!(read.export_file);
    assert_eq!(read.settings.theme, AppTheme::Vesper);
    assert_eq!(read.settings.terminal_font_size, 16);
    assert_eq!(
        outcome(&read, "NotesSidebarWidth"),
        Some(PreferenceOutcome::NoEquivalent)
    );
    assert_eq!(outcome(&read, "PinHash"), Some(PreferenceOutcome::Secret));

    let newer = r#"{"format": "heimdall-settings", "version": 2, "settings": {}}"#;
    assert!(matches!(
        preferences(newer, &Settings::default()),
        Err(CsharpSettingsError::Newer(2))
    ));
    let other = r#"{"format": "something-else", "version": 1, "settings": {}}"#;
    assert!(matches!(
        preferences(other, &Settings::default()),
        Err(CsharpSettingsError::NotSettings)
    ));
}

#[test]
fn the_settings_import_reads_the_csharp_export_file_and_only_it() {
    let current = Settings {
        accent: Accent::Green,
        ..Settings::default()
    };
    let read = current
        .import(&export_file(
            r#""DefaultTheme": "Vesper", "AccentTint": "Red", "PinHash": "c2VjcmV0",
               "SidebarWidth": 300"#,
        ))
        .expect("a C# export file");
    assert_eq!(read.settings.theme, AppTheme::Vesper);
    assert_eq!(read.settings.accent, Accent::Green, "changed here: kept");
    let changed: Vec<&str> = read
        .changes
        .iter()
        .map(|change| change.key.as_str())
        .collect();
    assert_eq!(changed, ["general.theme"]);
    assert_eq!(read.ignored, ["AccentTint", "PinHash", "SidebarWidth"]);

    assert_eq!(
        current.import(&settings_json(r#""defaultTheme": "Vesper""#)),
        Err(TransferError::NotSettings),
        "the C# settings.json is read by the import from the C# Heimdall"
    );
    assert_eq!(
        current.import(r#"{"format": "heimdall-settings", "version": 3, "settings": {}}"#),
        Err(TransferError::Newer)
    );
    assert_eq!(current.import("{ broken"), Err(TransferError::NotSettings));
}

/// One valid value for each C# preference carried over, none at its C# default.
const EVERY_PREFERENCE: &[(&str, &str)] = &[
    ("DefaultLocale", r#""es""#),
    ("DefaultTheme", r#""Vesper""#),
    ("AccentTint", r#""Red""#),
    ("UpdateCheckEnabled", "false"),
    ("UpdateCheckIntervalHours", "48"),
    ("CredentialProviderTimeoutMs", "20000"),
    ("RdpResizeEnableDelayMs", "2000"),
    ("RdpConnectWatchdogTimeoutMs", "0"),
    ("RdpAutoReconnectMaxAttempts", "5"),
    ("RdpKeepAliveIntervalMs", "30000"),
    ("SshKeepAliveIntervalSeconds", "60"),
    ("EphemeralHttpPort", "9090"),
    ("EnableLogging", "false"),
    ("RequireCredentialGuard", "true"),
    ("TerminalFontFamily", r#""Cascadia Mono""#),
    ("TerminalFontSize", "18"),
    ("TerminalColorScheme", r#""Nord""#),
    ("TerminalScrollbackLines", "20000"),
    ("TerminalAllowOsc52Clipboard", "true"),
    ("PowerShellExecutionPolicy", r#""RemoteSigned""#),
    ("SshDefaultMode", r#""External""#),
    ("SshAgentPreference", r#""AutoPageantFirst""#),
    ("SyncKnownHostsAtStartup", "true"),
    ("AntiIdleIntervalSeconds", "0"),
    ("SshTmoutResetIntervalSeconds", "120"),
    ("SshHealthMonitorIntervalSeconds", "60"),
    ("SshAutoReconnect", "true"),
    ("SshAutoReconnectAttempts", "6"),
    ("TunnelAutoReconnectMaxAttempts", "8"),
    ("RdpDefaultMode", r#""External""#),
    ("RdpDefaultRedirectClipboard", "false"),
    ("RdpDefaultRedirectDrives", "true"),
    ("RdpDefaultRedirectPrinters", "true"),
    ("RdpDefaultRedirectComPorts", "true"),
    ("RdpDefaultRedirectSmartCards", "true"),
    ("RdpDefaultRedirectWebcam", "true"),
    ("RdpDefaultRedirectUsb", "true"),
    ("RdpDefaultAudioMode", "2"),
    ("RdpDefaultAudioCapture", "true"),
    ("RdpDefaultMultiMonitor", "true"),
    ("RdpDefaultDynamicResolution", "false"),
    ("RdpDefaultNla", "false"),
    ("RdpDefaultStrictServerAuthentication", "true"),
    ("RdpDefaultColorDepth", "24"),
    ("RdpDefaultBitmapCaching", "false"),
    ("RdpDefaultCompression", "false"),
    ("RdpDefaultHardwareAcceleration", "true"),
    ("RdpDefaultAutoReconnect", "false"),
    ("DefaultResolutionWidth", "1280"),
    ("DefaultResolutionHeight", "720"),
    ("RdpResolutionPresets", r#"["1280x720"]"#),
    (
        "SharedSessionSources",
        r#"[{"Id": "team", "Name": "Team", "Path": "D:\\share\\team.mxtsessions", "Enabled": true}]"#,
    ),
    ("MaxEmbeddedSessions", "4"),
    ("SftpBrowserEnabled", "false"),
    ("SftpAutoOpenOnSsh", "false"),
    ("SftpFollowSshDirectory", "true"),
    ("SftpCompanionWidthPercent", "50"),
    ("ExternalEditorPath", r#""C:\\Tools\\edit.exe""#),
    ("MobaXtermUserVariables", r#"{"DAS": "jbombled"}"#),
    ("PreventSleepDuringSession", "false"),
    ("SessionLoggingEnabled", "true"),
    ("SessionLogDirectory", r#""\\\\share\\logs""#),
    ("SessionLogRetentionDays", "90"),
    ("BroadcastScope", r#""AllTabs""#),
    ("CollapseTunnelsPanelByDefault", "false"),
    ("ShowGatewayBadge", "false"),
    ("GroupSessionTabsByFolder", "true"),
    ("CompactSessionTree", "true"),
    ("ActivateOpenSessionOnTreeClick", "true"),
    ("SessionTabGroupsOnOwnRow", "true"),
    ("FolderOrder", r#"["Prod", "Prod/Web"]"#),
    ("SessionTabGroupNaming", r#""FullPath""#),
    ("UseExternalCredentialProvider", "true"),
    ("CredentialProviderType", "1"),
    ("CredentialProviderCommand", r#""pass show {Title}""#),
    ("CredentialProviderDatabase", r#""D:\\vault.kdbx""#),
    ("CredentialProviderKeyFile", r#""D:\\vault.key""#),
    (
        "CredentialProviderUsernameCommand",
        r#""pass show {Title}/user""#,
    ),
    ("CredentialProviderFirstLineOnly", "true"),
    ("RequireWindowsHelloOnConnect", "true"),
    ("WindowsHelloGraceMinutes", "0"),
    ("PuttyPath", r#""C:\\PuTTY\\putty.exe""#),
    ("X11ServerPath", r#""D:\\X\\vcxsrv.exe""#),
    ("X11AutoStart", "false"),
    ("SessionHealthMonitorEnabled", "false"),
    ("SessionHealthCheckIntervalSeconds", "120"),
    ("SessionHealthProbeTimeoutMs", "500"),
    ("SessionHealthMaxConcurrent", "4"),
    ("VaultHelloMaxDaysBeforeMasterPassword", "30"),
    ("AutoLockIdleMinutes", "10"),
    ("DisconnectOnLock", "true"),
    ("SshAutoReconnectFirstDelaySeconds", "3"),
    ("SshAutoReconnectSecondDelaySeconds", "10"),
    ("SshAutoReconnectSubsequentDelaySeconds", "60"),
    ("RdpConfirmDisconnect", "false"),
    ("RdpRedirectionIndicatorsAlwaysExpanded", "true"),
];

#[test]
fn the_tree_and_tab_strip_preferences_are_carried_over_with_the_folder_order_in_its_order() {
    let read = read(&export_file(
        r#""CompactSessionTree": true, "ActivateOpenSessionOnTreeClick": true,
           "SessionTabGroupsOnOwnRow": true, "FolderOrder": ["Prod", "", "  ", "prod", "Prod", "Prod/Web"]"#,
    ));
    assert!(read.settings.compact_session_tree);
    assert!(read.settings.activate_open_session_on_tree_click);
    assert!(read.settings.session_tab_groups_on_own_row);
    assert_eq!(read.settings.folder_order, ["Prod", "prod", "Prod/Web"]);
    assert_eq!(read.count(PreferenceOutcome::Taken), 4);
    let empty = self::read(&export_file(r#""FolderOrder": []"#));
    assert!(empty.settings.folder_order.is_empty());
    assert_eq!(
        outcome(&empty, "FolderOrder"),
        None,
        "the C# default is not listed"
    );
}

#[test]
fn every_preference_carried_over_is_shown_as_a_change_before_it_is_taken() {
    // Nothing is laid over silently: what the review does not show is not taken.
    for (key, value) in EVERY_PREFERENCE {
        let text = export_file(&format!(r#""{key}": {value}"#));
        let read = read(&text);
        assert_eq!(outcome(&read, key), Some(PreferenceOutcome::Taken), "{key}");
        let review = Settings::default().csharp_import(&read);
        assert!(!review.changes.is_empty(), "{key}: taken but not shown");
        assert_ne!(review.settings, Settings::default(), "{key}");
    }
    let all = EVERY_PREFERENCE
        .iter()
        .map(|(key, value)| format!(r#""{key}": {value}"#))
        .collect::<Vec<_>>()
        .join(", ");
    let read = read(&export_file(&all));
    assert_eq!(read.count(PreferenceOutcome::Taken), EVERY_PREFERENCE.len());
    let mut listed: Vec<&str> = EVERY_PREFERENCE.iter().map(|(key, _)| *key).collect();
    let mut carried = carried_keys();
    listed.sort_unstable();
    carried.sort_unstable();
    assert_eq!(
        listed, carried,
        "every preference carried over is tried here"
    );
    assert_eq!(
        read.count(PreferenceOutcome::NoEquivalent),
        0,
        "{:?}",
        read.rows
    );
}

/// The RDP profiles imported, as the certificates are bound to them.
const TARGETS: &[RdpTarget<'static>] = &[("r1", "dc.lab", 3390), ("r2", "pool.lab", 3389)];

#[test]
fn rdp_certificates_are_bound_to_the_server_of_their_profile() {
    let text = settings_json(&format!(
        r#""trustedRdpCertificates": {{
            "r1": [{{"thumbprint": "{one}", "firstTrusted": "2026-01-01T00:00:01+00:00",
                     "subject": "CN=dc.lab", "issuer": "CN=Lab CA"}}],
            "r2": [{{"thumbprint": "{two}"}}, {{"thumbprint": "{three}"}}],
            "deleted": [{{"thumbprint": "{one}"}}]
        }}"#,
        one = thumb(1),
        two = thumb(2),
        three = thumb(3).to_lowercase(),
    ));
    let read = trusted_certificates(&text, TARGETS).expect("read");
    let bound: Vec<(&str, u16, u8)> = read
        .rdp
        .iter()
        .map(|certificate| {
            (
                certificate.host.as_str(),
                certificate.port,
                certificate.sha256[0],
            )
        })
        .collect();
    assert_eq!(
        bound,
        [
            ("dc.lab", 3390, 1),
            ("pool.lab", 3389, 2),
            ("pool.lab", 3389, 3)
        ],
        "a set per profile, a thumbprint in any case"
    );
    let first = &read.rdp[0];
    assert_eq!(
        first.trusted,
        Some(UNIX_EPOCH + Duration::from_secs(1_767_225_601))
    );
    assert_eq!(first.subject.as_deref(), Some("CN=dc.lab"));
    assert_eq!(first.issuer.as_deref(), Some("CN=Lab CA"));
    assert_eq!(read.skipped, 1, "the profile is not imported");
    assert_eq!(read.invalid, 0);
}

#[test]
fn ftps_certificates_keep_the_host_and_port_the_csharp_stored_them_under() {
    let text = export_file("");
    assert_eq!(
        trusted_certificates(&text, &[]).expect("read"),
        heimdall_core::import::csharp_settings::TrustedCertificates::default()
    );
    let text = settings_json(&format!(
        r#""trustedFtpsCertificates": {{
            "files.lab:990": {{"fingerprint": "{one}", "source": "UserConfirmed",
                               "subject": "(unknown)", "firstSeen": "0001-01-01T00:00:00+00:00"}},
            "[fd00::1]:21": {{"fingerprint": "{two}", "source": 1}},
            "public.lab:990": {{"fingerprint": "{three}", "source": "SystemValidated"}},
            "old.lab:990": {{"fingerprint": "{three}"}}
        }}"#,
        one = thumb(1),
        two = thumb(2),
        three = thumb(3),
    ));
    let read = trusted_certificates(&text, &[]).expect("read");
    let mut bound: Vec<(&str, u16)> = read
        .ftps
        .iter()
        .map(|certificate| (certificate.host.as_str(), certificate.port))
        .collect();
    bound.sort_unstable();
    assert_eq!(bound, [("fd00::1", 21), ("files.lab", 990)]);
    let files = read
        .ftps
        .iter()
        .find(|certificate| certificate.host == "files.lab")
        .expect("files.lab");
    assert_eq!(files.subject, None, "the C# placeholder is no name");
    assert_eq!(files.trusted, None, "the C# MinValue is no date");
    assert_eq!(files.sha256, [1; 32]);
    assert_eq!(
        read.skipped, 2,
        "validated by the system, or of no known source: the user never trusted it"
    );
}

#[test]
fn an_invalid_certificate_is_counted_and_never_trusted() {
    let sha1 = "SHA1:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01";
    let short = "SHA256:AB:CD";
    let bare = "AB".repeat(32);
    let not_hex = thumb(1).replacen("01", "ZZ", 1);
    let long = format!("{}:01", thumb(1));
    let text = settings_json(&format!(
        r#""trustedRdpCertificates": {{
            "r1": [{{"thumbprint": "{sha1}"}}, {{"thumbprint": "{short}"}},
                   {{"thumbprint": "{bare}"}}, {{"thumbprint": "{not_hex}"}},
                   {{"thumbprint": "{long}"}}, {{"subject": "CN=no thumbprint"}}, "text",
                   {{"thumbprint": 12}}],
            "r2": "not a list"
        }},
        "trustedRdpCertificatesForTypedDestinations": {{
            "typed.lab": [{{"thumbprint": "{good}"}}, {{"thumbprint": "{short}"}}]
        }},
        "trustedFtpsCertificates": {{
            "nohost": {{"fingerprint": "{good}", "source": "UserConfirmed"}},
            "zero.lab:0": {{"fingerprint": "{good}", "source": "UserConfirmed"}},
            "bad host:21": {{"fingerprint": "{good}", "source": "UserConfirmed"}},
            "short.lab:990": {{"fingerprint": "{short}", "source": "UserConfirmed"}}
        }}"#,
        good = thumb(9),
    ));
    let read = trusted_certificates(&text, TARGETS).expect("read");
    assert!(read.rdp.is_empty() && read.ftps.is_empty(), "{read:?}");
    assert_eq!(read.invalid, 8 + 1 + 1 + 4);
    assert_eq!(read.skipped, 1, "a destination typed by hand has no port");

    let text = settings_json(r#""trustedFtpsCertificates": [], "trustedRdpCertificates": 3"#);
    let read = trusted_certificates(&text, TARGETS).expect("read");
    assert_eq!(read.invalid, 2, "a store of another shape");
}

#[test]
fn a_thumbprint_is_sha256_in_hexadecimal_bytes_and_nothing_else() {
    assert_eq!(thumbprint(&thumb(0xAB)), Some([0xAB; 32]));
    assert_eq!(
        thumbprint(&format!("  {}  ", thumb(0xab).to_lowercase())),
        Some([0xAB; 32])
    );
    for text in [
        String::new(),
        "SHA256:".to_owned(),
        thumb(1).replace("SHA256:", "SHA512:"),
        thumb(1).replace("SHA256:", ""),
        thumb(1).replace(':', ""),
        format!("{}:", thumb(1)),
        thumb(1).replacen("01", "1", 1),
        thumb(1).replacen("01", "+1", 1),
    ] {
        assert_eq!(thumbprint(&text), None, "{text}");
    }
}

#[test]
fn the_ssh_reconnect_waits_and_the_rdp_options_are_carried_over() {
    let read = read(&settings_json(
        r#""sshAutoReconnectFirstDelaySeconds": 3, "sshAutoReconnectSecondDelaySeconds": 10,
           "sshAutoReconnectSubsequentDelaySeconds": 60, "rdpConfirmDisconnect": false,
           "rdpRedirectionIndicatorsAlwaysExpanded": true"#,
    ));
    let settings = &read.settings;
    assert_eq!(settings.ssh_auto_reconnect_first_delay, 3);
    assert_eq!(settings.ssh_auto_reconnect_second_delay, 10);
    assert_eq!(settings.ssh_auto_reconnect_subsequent_delay, 60);
    assert!(!settings.rdp_confirm_disconnect);
    assert!(settings.rdp_redirection_indicators_expanded);
    assert_eq!(
        outcome(&read, "SshAutoReconnectFirstDelaySeconds"),
        Some(PreferenceOutcome::Taken)
    );
    assert_eq!(
        outcome(&read, "RdpConfirmDisconnect"),
        Some(PreferenceOutcome::Taken)
    );

    // Out of the C# range (1 to 600), the default is kept.
    let read = read_text_out_of_range();
    assert_eq!(read.settings.ssh_auto_reconnect_first_delay, 2);
    assert_eq!(read.settings.ssh_auto_reconnect_subsequent_delay, 15);
}

fn read_text_out_of_range() -> Preferences {
    read(&settings_json(
        r#""sshAutoReconnectFirstDelaySeconds": 0, "sshAutoReconnectSubsequentDelaySeconds": 601"#,
    ))
}

#[test]
fn shared_session_sources_are_taken_whole_or_not_at_all() {
    let taken = read(&settings_json(
        r#""sharedSessionSources": [
            {"id": "team", "name": " Team ", "path": "\\\\srv\\share\\team.mxtsessions", "enabled": false},
            {"id": "ops", "name": "Ops", "path": "%USERPROFILE%\\ops.ini"}]"#,
    ));
    assert_eq!(
        outcome(&taken, "SharedSessionSources"),
        Some(PreferenceOutcome::Taken)
    );
    let sources = &taken.settings.shared_sources;
    assert_eq!(sources.len(), 2);
    // Files other people write decide what this computer offers to connect to: the review
    // shows them first.
    let review = Settings::default().csharp_import(&taken);
    let change = review
        .changes
        .iter()
        .find(|change| change.key == "shared_sessions.sources")
        .expect("shown");
    assert_eq!(
        change.sensitivity,
        Some(heimdall_core::settings::Sensitivity::RunsOnThisComputer)
    );
    assert_eq!(sources[0].name, "Team");
    assert!(!sources[0].enabled);
    assert!(sources[1].enabled, "on unless the file says otherwise");
    for bad in [
        // A relative path, a repeated or foreign identifier, a control character.
        r#"[{"id": "team", "path": "team.ini"}]"#,
        r#"[{"id": "a", "path": "/x"}, {"id": "a", "path": "/y"}]"#,
        r#"[{"id": "Shared-1", "path": "/x"}]"#,
        r#"[{"id": "a", "path": "/x\ny"}]"#,
        r#"[{"id": "a", "path": "/x", "enabled": "yes"}]"#,
        r#"["a"]"#,
    ] {
        let read = read(&settings_json(&format!(r#""sharedSessionSources": {bad}"#)));
        assert_eq!(
            outcome(&read, "SharedSessionSources"),
            Some(PreferenceOutcome::Invalid),
            "{bad}"
        );
        assert!(read.settings.shared_sources.is_empty());
    }
}

#[test]
fn the_mobaxterm_variables_are_carried_unless_the_csharp_default_or_unusable() {
    let key = "MobaXtermUserVariables";
    // The C# default says nothing about the user.
    let default = read(&export_file(&format!(
        r#""{key}": {{"DAS": "%USERNAME%"}}"#
    )));
    assert_eq!(outcome(&default, key), None);
    // Every name is one the import recognises and every login says something.
    for bad in [
        r#"{"1x": "a"}"#,
        r#"{"DAS": ""}"#,
        r#"{"DAS": 3}"#,
        r#"["DAS"]"#,
    ] {
        let refused = read(&export_file(&format!(r#""{key}": {bad}"#)));
        assert_eq!(
            outcome(&refused, key),
            Some(PreferenceOutcome::Invalid),
            "{bad}"
        );
    }
    // None at all is the user's choice.
    let none = read(&export_file(&format!(r#""{key}": {{}}"#)));
    assert_eq!(outcome(&none, key), Some(PreferenceOutcome::Taken));
    assert!(none.settings.mobaxterm_variables.is_empty());
}

#[test]
fn the_x11_auto_start_and_the_execution_policy_are_shown_first_whichever_way_they_change() {
    // C# `SettingsImportPreview.SensitiveKeys`: both are listed, so a change that tightens
    // them is shown first too.
    let taken = read(&settings_json(
        r#""x11AutoStart": false, "powerShellExecutionPolicy": "AllSigned""#,
    ));
    let review = Settings::default().csharp_import(&taken);
    let flagged: Vec<&str> = review
        .flagged(heimdall_core::settings::Sensitivity::RunsOnThisComputer)
        .map(|change| change.key.as_str())
        .collect();
    assert!(flagged.contains(&"ssh.x11_auto_start"), "{review:?}");
    assert!(
        flagged.contains(&"terminal.powershell_execution_policy"),
        "{review:?}"
    );
}
