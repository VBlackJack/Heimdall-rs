# Copyright 2026 Julien Bombled
# Licensed under the Apache License, Version 2.0. See LICENSE.

ui-window-title = Heimdall-rs
ui-window-title-detached = { $tab } - Detached
# A test build's title, its test data folder after it.
ui-window-title-test-data = { $title } [test data: { $folder }]
# An alternate instance's title, its data folder (--data-dir) after it.
ui-window-title-data = { $title } [data: { $folder }]
# Why a --data-dir folder did not start the application, in a message box and on the console.
ui-data-dir-error-title = Heimdall cannot start
ui-data-dir-error-no-value = { $option } needs the full path of a folder after it.
ui-data-dir-error-not-text = The folder after { $option } is not valid text: { $folder }
ui-data-dir-error-unknown = Unknown option { $given }: the data folder is given with { $option } <full path>.
ui-data-dir-error-not-absolute = The data folder must be a full path: { $folder }
ui-data-dir-error-overlaps = The data folder { $folder } overlaps one of your own folders: { $real }. Choose a separate folder.
ui-data-dir-error-unusable = The data folder cannot be used: { $detail }
ui-data-dir-error-already-set = A data folder is already in use.
ui-data-dir-error-test-build = A test build takes its folders from its test data folder, not from { $option }.

ui-sidebar-title = Sessions
ui-sidebar-tools-tab = Tools
ui-desktop-send-keys = Send keys
ui-desktop-send-keys-tooltip = Send keys to remote
ui-desktop-anti-idle = Anti-idle
ui-desktop-anti-idle-tooltip = Anti-idle is keeping this session alive. Click to disable for the current session.
ui-desktop-stabilizing = Stabilizing session... { $seconds }s
ui-desktop-stabilizing-tooltip = Automatic resizing is paused while the session settles. Use the Resolution menu, Skip stabilization, to resume now.
ui-vnc-clipboard = Clipboard
ui-vnc-clipboard-tooltip = Sync clipboard
ui-desktop-match-window = Match window
ui-desktop-fit-window = Fit to Window
ui-desktop-fullscreen-tooltip = Toggle fullscreen (F11)
ui-desktop-keys-ctrl-alt-del = Ctrl+Alt+Del
ui-desktop-keys-windows = Windows key
ui-desktop-keys-alt-tab = Alt+Tab
ui-desktop-keys-ctrl-esc = Ctrl+Esc (Start menu)
ui-desktop-keys-escape = Escape
ui-desktop-keys-print-screen = Print Screen
ui-desktop-keys-f11 = F11
ui-desktop-keys-win-l = Win+L (lock workstation)
ui-desktop-keys-win-d = Win+D (show desktop)
ui-desktop-keys-win-e = Win+E (file explorer)
ui-tree-search-placeholder = Search
ui-tree-search-tooltip = Search sessions (Ctrl+F)
ui-tree-search-clear = Clear search
ui-tree-search-clear-button = x
ui-tree-search-no-results = No sessions match your search.
ui-tree-filter-tooltip = Filters
ui-tree-filter-protocols = Protocols
ui-tree-filter-connected = Connected
ui-tree-filter-gateway = Via gateway
ui-tree-filter-gateway-badge = Show gateway badge
ui-tree-filter-no-results = No sessions match your search and filters.
ui-tree-filter-reset = Reset all filters
ui-sidebar-lock-tooltip = Lock workspace (Ctrl+L)
ui-settings-search-placeholder = Search settings...
ui-settings-search-tooltip = Search settings (Ctrl+F)
ui-settings-search-clear = Clear search filter
ui-settings-search-results = Results: { $count }
ui-settings-search-no-results = No matching settings
ui-settings-find-modified = Find modified settings
ui-settings-find-modified-hint = Lists the settings that differ from their default value.
ui-settings-modified-badge = Modified
ui-settings-modified-from-default = Modified from default: { $value }
ui-settings-reset-to-default = Reset
ui-settings-reset-to-default-tooltip = Reset to the default value: { $value }
ui-settings-tab-general = General
ui-settings-tab-terminal = Terminal
ui-settings-tab-ssh = SSH
ui-settings-tab-rdp = RDP
ui-settings-tab-security = Security
ui-settings-section-appearance = Appearance
ui-settings-section-behavior = Behavior
ui-settings-section-updates = Updates
ui-settings-section-import = Settings file & import
ui-settings-section-shared-sources = Shared sources
ui-settings-section-tools = Tools & integrations
ui-settings-section-onboarding = Welcome tour
ui-settings-section-terminal = Terminal
ui-settings-section-ssh-connection = Connection
ui-settings-section-ssh-session = Session
ui-settings-section-sftp-x11 = SFTP & X11
ui-settings-section-ssh-host-keys = Host keys
ui-settings-section-rdp-display = Display & Audio
ui-settings-section-rdp-behavior = Behavior
ui-settings-section-rdp-certificates = Certificates
ui-settings-section-gateways = Gateways
ui-settings-section-overview = Overview
ui-settings-section-vault = Master password & PIN
ui-settings-section-provider = Credential provider
ui-settings-section-connection-checks = Connection checks
ui-settings-applies-new-connections = Applies to connections opened after the change
ui-settings-applies-new-sessions = Applies to sessions opened after the change
ui-settings-applies-as-changed = Settings apply as you change them
ui-settings-posture-title = Security overview
ui-settings-posture-description = The choices on this panel that affect security, as they stand now. A line that needs attention says why and leads to the setting.
ui-settings-posture-summary-none = No risky setting
ui-settings-posture-summary = { $count ->
    [one] { $count } item needs attention
   *[other] { $count } items need attention
}
ui-settings-posture-line = { $label }: { $state }
ui-settings-posture-go-to = Go to setting
ui-settings-posture-state-enabled = Enabled
ui-settings-posture-state-disabled = Disabled
ui-settings-posture-state-after-minutes = { $minutes ->
    [one] After { $minutes } minute of inactivity
   *[other] After { $minutes } minutes of inactivity
}
ui-settings-posture-state-never = Never
ui-settings-posture-state-requires-vault = Needs the master password
ui-settings-posture-state-required = Required
ui-settings-posture-state-not-required = Not required
ui-settings-posture-label-rdp-nla = RDP Network Level Authentication (NLA)
ui-settings-posture-label-rdp-strict-server-auth = RDP strict server authentication
ui-settings-posture-label-transcripts = Session transcripts
ui-settings-posture-label-ps-policy = PowerShell execution policy
ui-settings-posture-label-vault = Master password
ui-settings-posture-label-auto-lock = Auto-lock when idle
ui-settings-posture-label-disconnect-on-lock = Disconnect sessions when locking
ui-settings-posture-label-credential-guard = Credential Guard
ui-settings-posture-label-windows-hello = Windows Hello before connecting
ui-settings-posture-label-update-checks = Automatic update checks
ui-settings-posture-label-known-hosts-sync = known_hosts import at startup
ui-settings-posture-warning-rdp-nla = Without NLA, you sign in on a server that has not proved its identity.
ui-settings-posture-warning-transcripts = Every terminal session is written to a file, including passwords or tokens echoed to the terminal.
ui-settings-posture-warning-ps-policy = This policy turns off the script signing check in the PowerShell sessions Heimdall opens.
ui-settings-posture-warning-auto-lock = The master password stays unlocked for as long as Heimdall runs.
ui-settings-posture-warning-update-checks = A security release goes unnoticed until you check by hand.
ui-settings-posture-warning-known-hosts-sync = At every start, host keys from known_hosts, a file other programs also write, are trusted without asking.
ui-settings-pin-title = Application PIN
ui-settings-pin-enabled = A PIN is currently set.
ui-settings-pin-disabled = No PIN is set.
ui-settings-pin-configure = Configure PIN...
ui-pin-enter-title = Enter PIN
ui-pin-setup-title = Configure PIN
ui-pin-field-pin = PIN
ui-pin-field-current = Current PIN
ui-pin-field-new = New PIN
ui-pin-field-confirm = Confirm PIN
ui-pin-unlock-button = Unlock
ui-pin-save-button = Save
ui-pin-remove-button = Remove PIN
ui-pin-problem-wrong = Incorrect PIN. { $remaining ->
    [one] { $remaining } attempt remaining.
   *[other] { $remaining } attempts remaining.
}
ui-pin-problem-locked-out = Too many incorrect attempts. Try again in { $minutes ->
    [one] { $minutes } minute.
   *[other] { $minutes } minutes.
}
ui-pin-problem-wrong-current = Current PIN is incorrect.
ui-pin-problem-too-short = PIN must be at least { $min } digits.
ui-pin-problem-too-long = PIN must be at most { $max } digits.
ui-pin-problem-not-digits = PIN must contain digits only.
ui-pin-problem-mismatch = The PINs do not match.
ui-pin-problem-system = The PIN could not be saved: { $detail }
ui-settings-vault-title = Master password
ui-settings-provider-title = External Credential Provider
ui-settings-connection-checks = Connection checks
ui-settings-require-credential-guard = Require Credential Guard
ui-settings-require-credential-guard-hint = When enabled, any RDP session, in the built-in client or in Remote Desktop Connection, starts only while Credential Guard is running on this computer. If it is not running, or its state cannot be read, the session is blocked.
ui-settings-credential-guard-enabled = Credential Guard: Enabled
ui-settings-credential-guard-disabled = Credential Guard: Not available
ui-settings-credential-guard-disabled-reason = Credential Guard: Not available ({ $reason })
ui-settings-credential-guard-reason-not-windows = this system is not Windows
ui-settings-credential-guard-reason-no-system-folder = the Windows system folder is unknown
ui-settings-credential-guard-reason-not-started = PowerShell could not start: { $detail }
ui-settings-credential-guard-reason-timed-out = no answer within { $seconds } seconds
ui-settings-credential-guard-reason-exited = PowerShell ended with code { $code }
ui-settings-credential-guard-reason-stopped = PowerShell ended without an exit code
ui-settings-credential-guard-reason-no-instance = Device Guard reports no state
ui-settings-credential-guard-reason-unread = the answer could not be read: { $detail }
ui-settings-credential-guard-reason-no-value = no security service is reported
ui-settings-credential-guard-reason-invalid-value = the security services reported cannot be read
ui-settings-require-windows-hello = Require Windows Hello before connecting
ui-settings-require-windows-hello-hint = When enabled, a successful Windows Hello (biometric or PIN) verification is required before stored credentials are used. If Windows Hello is not available or not enrolled, connections are blocked.
ui-settings-require-windows-hello-windows-only = Windows Hello is available on Windows only: here connections are blocked while this is on.
ui-settings-windows-hello-grace = Re-verify after
ui-settings-windows-hello-grace-refused = Windows Hello grace period must be between { $min } and { $max } minutes.
ui-profile-field-vault-entry = Vault entry name
ui-profile-vault-entry-placeholder = Leave empty to use the display name
ui-profile-vault-entry-help = Optional name of this server's entry in the external password manager. Used for the credential provider's {"{"}Title{"}"} lookup; when empty, the display name is used.
ui-status-provider-no-password = The external credential provider returned no password for "{ $name }". Check the command configuration in Settings > Security.
ui-status-provider-failed = External credential provider failed: { $detail }
ui-status-provider-timed-out = The external credential provider ({ $program }) did not answer within { $milliseconds } ms. Raise the timeout in Settings > Security if your vault asks you to confirm each request.
ui-status-provider-option-like-value = The external credential provider was not run: the value of { $placeholder } for "{ $name }" starts with a dash and the tool would read it as an option. Rename the vault entry or the path.
ui-status-provider-unquotable-value = The external credential provider was not run: the value of { $placeholder } for "{ $name }" holds characters the command shell cannot take as plain text. Rename the vault entry or the path.
ui-status-provider-output-too-long = The external credential provider printed far more than a password for "{ $name }". Check the command configuration in Settings > Security.
ui-status-windows-hello-unavailable = Windows Hello is required but unavailable. Enroll Windows Hello or disable the requirement in Settings.
ui-status-windows-hello-failed = Windows Hello verification failed. Connection cancelled.
ui-status-windows-hello-cancelled = Windows Hello verification was cancelled. Connection cancelled.
ui-status-credential-guard-required = Credential Guard is required but is not running on this computer, or its state could not be checked
ui-status-scheduled-triggered = Scheduled task triggered. Connecting to { $name }...
ui-status-scheduled-failed = Scheduled task error: { $reason }
ui-status-scheduled-refused = Scheduled task error: a schedule does not open "{ $name }": { $reason }
ui-status-scheduled-suspended = The scheduled task for { $name } was turned off after { $count } failures in a row
ui-nav-scheduled = Scheduled
ui-scheduled-title = Scheduled Connections
ui-scheduled-add = + Add
ui-scheduled-edit = Edit
ui-scheduled-delete = Delete
ui-scheduled-empty = No scheduled tasks configured.
ui-scheduled-empty-add = Create Task
ui-scheduled-column-enabled = On
ui-scheduled-column-server = Session
ui-scheduled-column-type = Type
ui-scheduled-column-schedule = Schedule
ui-scheduled-column-last-run = Last Run
ui-scheduled-column-next-run = Next Run
ui-scheduled-column-outcome = Last Result
ui-scheduled-schedule-daily = Daily { $time }
ui-scheduled-schedule-interval = Every { $minutes } min
ui-scheduled-dialog-add-title = Add Scheduled Task
ui-scheduled-dialog-edit-title = Edit Scheduled Task
ui-scheduled-field-server = Session:
ui-scheduled-field-server-placeholder = Select the session to connect to
ui-scheduled-field-kind = Schedule Type:
ui-scheduled-kind-daily = Daily
ui-scheduled-kind-interval = Interval
ui-scheduled-field-time = Time of Day:
ui-scheduled-field-time-hint = 24-hour format, e.g. 08:00
ui-scheduled-field-interval = Interval (minutes):
ui-scheduled-field-interval-suffix = min
ui-scheduled-field-enabled = Enabled
ui-scheduled-next-run-daily = Next execution: { $day } at { $time }
ui-scheduled-next-run-today = today
ui-scheduled-next-run-tomorrow = tomorrow
ui-scheduled-next-run-interval = { $minutes ->
    [one] Next execution: in { $minutes } minute (every { $minutes } min)
   *[other] Next execution: in { $minutes } minutes (every { $minutes } min)
}
ui-scheduled-problem-server = Please select a session.
ui-scheduled-problem-time = Invalid time format. Use HH:mm (24-hour).
ui-scheduled-problem-interval = Interval must be a positive number of minutes.
ui-scheduled-save = Save
ui-scheduled-delete-title = Delete Scheduled Task
ui-scheduled-delete-body = Are you sure you want to delete the scheduled task "{ $name }"?
ui-scheduled-discard-title = Unsaved Changes
ui-scheduled-discard-body = You have unsaved changes. Discard them and close?
ui-scheduled-discard-keep = Keep editing
ui-scheduled-discard-confirm = Discard
ui-scheduled-outcome-ran = Connected
ui-scheduled-outcome-missed = Missed: Heimdall was closed
ui-scheduled-outcome-deferred = Waiting for the unlock
ui-scheduled-outcome-suspended = Turned off after { $count } failures: { $reason }
ui-status-scheduled-added = Scheduled task "{ $name }" created.
ui-status-scheduled-updated = Scheduled task "{ $name }" updated.
ui-status-scheduled-deleted = Scheduled task "{ $name }" deleted.
ui-scheduled-refusal-local-program = it is a local shell or program
ui-scheduled-refusal-external-client = it opens in an external client (PuTTY or Remote Desktop Connection)
ui-scheduled-refusal-rd-gateway = it goes through a Remote Desktop Gateway, which opens in Remote Desktop Connection
ui-scheduled-refusal-citrix = it is a Citrix application, launched by the Citrix Workspace client
ui-scheduled-refusal-winrm-no-account = it logs in as the Windows account running Heimdall, or names no account
ui-scheduled-refusal-winrm-password = its password is not stored
ui-scheduled-refusal-x11 = it forwards X11, which would start the local X server
ui-scheduled-refusal-steps = its post-connect steps are not approved
ui-scheduled-refusal-remote-forward = its remote forward (-R) is not allowed yet
ui-scheduled-refusal-files-browser = the file browser is turned off
ui-status-scheduled-deferred = The scheduled connection to { $name } waits for the workspace to be unlocked
ui-scheduled-failure-not-found = Server "{ $name }" not found
ui-scheduled-failure-name-ambiguous = several sessions are named "{ $name }": edit the task to choose one
ui-scheduled-failure-credential-unavailable = no saved credentials for "{ $name }"
ui-scheduled-failure-verification-required = "{ $name }" would need Windows Hello or Credential Guard to ask
ui-scheduled-failure-confirmation-required = the key or certificate of "{ $name }" is not trusted yet
ui-scheduled-failure-session-limit = the session limit is reached
ui-scheduled-failure-connection-failed = the connection to "{ $name }" failed
ui-status-vault-hello-enrol-again-failed = The vault was unlocked, but Windows Hello unlock could not be re-enabled.
ui-windows-hello-verify-reason = Verify your identity to connect
ui-status-link-not-a-folder = { $name } does not point at a directory.
ui-status-winrm-gateway-ntlm = WinRM over a gateway: Kerberos is unavailable, authentication falls back to NTLM.
ui-status-winrm-certificate-skipped = WinRM TLS certificate validation was skipped for this session.
ui-status-ftp-cleartext = FTP session to { $host }:{ $port } is using a cleartext channel. Credentials and file contents are transmitted unencrypted. Prefer SFTP or FTPS when available.
ui-status-citrix-launching = Launching Citrix session...
ui-status-citrix-launched = Citrix session launched: { $name }
ui-status-citrix-workspace-not-found = Citrix Workspace not found. Install Citrix Workspace App.
ui-status-citrix-invalid-storefront = Invalid Citrix StoreFront URL. Use an absolute HTTP or HTTPS URL.
ui-status-citrix-storefront-credentials = Citrix StoreFront URL cannot contain credentials.
ui-status-citrix-invalid-ica-file = The ICA file must be an .ica file on this computer, not on a network share.
ui-status-citrix-not-configured = No Citrix StoreFront URL or ICA file configured.
ui-status-citrix-launch-failed = Failed to launch the Citrix session.
ui-status-citrix-not-started = Failed to launch Citrix session: { $reason }
ui-status-citrix-command-rejected = The Citrix launch command contains forbidden characters (|, &, ;, `, $, newlines).
ui-status-citrix-vault-locked = Unlock the vault before launching this Citrix session.
ui-citrix-tab-storefront = StoreFront: { $url }
ui-citrix-tab-application = Application: { $name }
ui-citrix-tab-mode-cache = Mode: SelfService cache
ui-citrix-tab-mode-ica-file = Mode: ICA file
ui-citrix-tab-mode-storefront = Mode: StoreFront
ui-citrix-tab-launched-at = Launched: { $time }
ui-citrix-tab-launcher-exit = Launcher exit code: { $code }
ui-citrix-tab-launching = Launching Citrix session...
ui-citrix-tab-running = Connected. Citrix client PID: { $pid }
ui-citrix-tab-not-found = Citrix client not found yet. The session may still be starting.
ui-citrix-tab-ended = Disconnected. The Citrix client (PID: { $pid }) ended.
ui-citrix-tab-shared = The session uses a Citrix client that was already running: it cannot be told apart from the other sessions.
ui-citrix-tab-launcher-failed = The Citrix launcher failed with exit code { $code }.
ui-citrix-tab-windows-only = Citrix client tracking is available on Windows only.
ui-citrix-tab-unavailable = The running Citrix clients could not be listed: this session's client is not tracked.
ui-citrix-tab-timed-out = The running Citrix clients were not listed in time, several times in a row: this session's client is not tracked any more.
ui-citrix-tab-terminate = Terminate
ui-citrix-tab-force-terminate = Force terminate
ui-citrix-terminate-title = Terminate the Citrix session?
ui-citrix-terminate-body = Unsaved work in the remote application will be lost. Are you sure you want to terminate?
ui-citrix-force-terminate-title = Force terminate the Citrix session?
ui-citrix-force-terminate-body = The Citrix client did not close when asked. Forcing it ends it at once, with every session it runs: unsaved work in the remote application will be lost. Are you sure you want to force it?
ui-citrix-tab-terminating = Asking the Citrix client to close...
ui-citrix-tab-force-terminating = Forcing the Citrix client to close...
ui-citrix-tab-terminate-asked = The Citrix client was asked to close.
ui-citrix-tab-terminate-forced = The Citrix client was forced to close.
ui-citrix-tab-terminate-still-running = The Citrix client is still running after it was asked to close.
ui-citrix-tab-terminate-refused = The request to end the Citrix client failed: taskkill ended with exit code { $code }.
ui-citrix-tab-terminate-timed-out = The request to end the Citrix client failed: taskkill did not answer in time.
ui-citrix-tab-terminate-not-run = The request to end the Citrix client failed: taskkill could not be started.
ui-status-rdp-external-launched = External client launched: { $name } opened in Remote Desktop Connection.
ui-status-rdp-external-launched-gateway = External client launched: { $name } goes through the Remote Desktop Gateway { $gateway }, which the built-in client does not go through yet, so it opened in Remote Desktop Connection.
ui-status-rdp-external-not-windows = This profile opens in Remote Desktop Connection (mstsc.exe), which only Windows has: it cannot be opened on this system.
ui-status-rdp-external-launched-through = External client launched: { $name } opened in Remote Desktop Connection through the SSH gateway { $gateway }.
ui-status-rdp-external-gateway = Remote Desktop Connection was not opened, its SSH gateway not reached: { $reason }
ui-status-rdp-external-forward = Remote Desktop Connection was not opened, no local port could be opened for its SSH gateway: { $reason }
ui-status-rdp-external-not-found = mstsc.exe was not found on this computer.
ui-status-rdp-external-not-written = Failed to write the Remote Desktop connection file: { $reason }
ui-status-rdp-external-not-started = mstsc.exe did not start: { $reason }
ui-status-putty-launched = External client launched: { $name } opened in PuTTY.
ui-status-putty-launched-through = External client launched: { $name } opened in PuTTY through the SSH gateway { $gateway }.
ui-status-putty-invalid-host = Invalid target host (rejected by input validation).
ui-status-putty-invalid-username = Invalid SSH username (rejected by input validation).
ui-status-putty-proxy = This profile goes out through an outbound proxy, which PuTTY is not given. Open it in a tab, or remove the proxy.
ui-status-putty-key-file = The key file { $path } is missing or not named by an absolute path: PuTTY was not opened.
ui-status-putty-host-key = PuTTY was not opened: { $reason }
ui-status-putty-gateway = PuTTY was not opened, its SSH gateway not reached: { $reason }
ui-status-putty-forward = PuTTY was not opened, no local port could be opened for its SSH gateway: { $reason }
ui-status-putty-chosen-agent-key = PuTTY was not opened: this session uses one chosen agent key, and Heimdall cannot guarantee that PuTTY offers only that one. Open it in a tab, or clear the chosen key.
ui-status-agent-key-refused = Signed in without the chosen SSH agent key: the server refused it, and another method was used.
ui-status-agent-key-not-signed = Signed in without the chosen SSH agent key: the agent did not sign with it, and another method was used.
ui-status-agent-key-not-accepted = Signed in without the chosen SSH agent key: this server does not accept keys, and another method was used.
ui-status-agent-key-at-gateway = At the gateway { $name }: { $reason }
ui-status-putty-not-found = PuTTY not found. Set the path in Settings or install PuTTY in a folder of PATH.
ui-status-putty-not-started = PuTTY did not start: { $reason }
ui-status-x11-server-not-found = No X11 server found. Install VcXsrv or Xming for X11 forwarding support.
ui-settings-provider-enabled = Use external credential provider
ui-settings-provider-disabled-hint = Enable 'Use external credential provider' to configure these options
ui-settings-provider-preset = Quick setup preset
ui-settings-provider-type = Provider type
ui-settings-provider-type-command = External command
ui-settings-provider-type-credman = Windows Credential Manager
ui-settings-provider-credman-help = Reads generic credentials from Windows Credential Manager. The entry is looked up by the profile's vault entry name, or its display name when not set.
ui-settings-provider-preset-custom = Custom
ui-settings-provider-command = Provider command
ui-settings-provider-command-placeholder = e.g. keepassxc-cli show -s {"{"}title{"}"}
ui-settings-provider-placeholders = Placeholders: {"{"}Host{"}"}  {"{"}Port{"}"}  {"{"}User{"}"}  {"{"}Title{"}"}  {"{"}Database{"}"}  {"{"}KeyFile{"}"}
ui-settings-provider-username = Username command (optional)
ui-settings-provider-username-placeholder = e.g. keepassxc-cli show -s -a UserName {"{"}title{"}"}
ui-settings-provider-username-help = Optional second command that retrieves the username from the vault. Run only when the profile has no username; its output replaces the username. A failure falls back to the stored username.
ui-settings-provider-unlock = Unlock secret
ui-settings-provider-unlock-placeholder = Database master password or GPG passphrase
ui-settings-provider-unlock-help = Sent to the command's standard input for tools that prompt to unlock (e.g. keepassxc-cli or pass). Kept with your saved passwords; leave empty if not required.
ui-settings-provider-unlock-save = Save
ui-settings-provider-unlock-saved = An unlock secret is saved.
ui-settings-provider-unlock-forget = Forget
ui-settings-provider-database = Database path
ui-settings-provider-key-file = Key file path
ui-settings-provider-key-file-hint = Required when a KeePassXC key-file preset is selected.
ui-settings-browse-database-filter = Database files
ui-settings-browse-key-file-filter = Key files
ui-settings-provider-test = Test
ui-settings-provider-test-running = Testing...
ui-settings-provider-test-success = Password retrieved for "{ $entry }".
ui-settings-provider-test-success-user = Password and username ({ $username }) retrieved for "{ $entry }".
ui-settings-provider-test-shape-multiline = The value read spans { $lines } lines: if the tool prints more than the password, turn on "Use only the first line of output".
ui-settings-provider-test-shape-edge-space = The value read begins or ends with a space: it is sent as is.
ui-settings-provider-test-entry = Vault entry to look up
ui-settings-provider-test-entry-placeholder = Name of an entry in your vault, as a server profile would look it up
ui-settings-provider-test-no-entry = Enter the name of an entry in your vault first.
ui-settings-provider-test-option-like-value = The value of { $placeholder } starts with a dash and the tool would read it as an option. Rename the vault entry or the path.
ui-settings-provider-test-unquotable-value = The value of { $placeholder } holds characters the command shell cannot take as plain text. Rename the vault entry or the path.
ui-settings-provider-test-output-too-long = The command printed far more than a password, so nothing was taken. Check the command.
ui-settings-provider-test-no-result = No password for "{ $entry }": the command failed or printed nothing. Check the entry name, the unlock secret and the database path.
ui-settings-provider-test-timeout = The command ({ $program }) did not answer within { $milliseconds } ms. Check that the CLI tool is installed and responsive.
ui-settings-provider-test-no-command = Enter a command template first.
ui-settings-provider-test-no-key-file = Select a key file first.
ui-settings-provider-test-unclosed-quote = A quote in the command is not closed.
ui-settings-provider-test-error = Test failed: { $detail }
ui-provider-launch-not-found = program not found: { $program }
ui-provider-launch-permission-denied = permission denied: { $program }
ui-provider-store-unreadable = could not read the Windows Credential Manager
ui-provider-launch-other = could not start { $program }
ui-settings-provider-first-line = Use only the first line of output
ui-settings-provider-first-line-help = Take only the first non-empty line of the command output, ignoring trailing status text. Required for KeePass2 KPScript (which appends an "OK: ..." line) and useful for pass (notes after the password).
ui-settings-provider-keepass2-hint = KeePass2: KPScript takes the master password on its command line (-pw:), which exposes it. For .kdbx databases, keepassxc-cli is more secure - it reads the database password from standard input via the Unlock secret field above.
ui-settings-vault-explanation = Encrypt your stored credentials under a master password. You will be asked for it each time the app starts.
ui-settings-vault-enabled = Enabled
ui-settings-vault-disabled = Disabled
ui-settings-vault-enable = Enable master password
ui-settings-vault-change = Change
ui-settings-vault-disable = Disable
ui-settings-vault-hello-enable = Enable Windows Hello unlock
ui-settings-vault-hello-disable = Disable Windows Hello unlock
ui-settings-vault-hello-max-days = Ask for the master password again after (0 = never)
ui-settings-vault-hello-max-days-hint = Windows Hello unlocks the vault until this many days have passed since the master password was last typed; then the master password is asked once.
ui-settings-vault-hello-max-days-refused = The master password reminder must be between { $min } and { $max } days.
ui-settings-vault-hello-status-available = Windows Hello unlock is available for this vault.
ui-settings-vault-hello-status-enabled = Windows Hello unlock is enabled.
ui-settings-vault-hello-status-unavailable = Windows Hello unlock requires a TPM 2.0 device and Windows Hello.
ui-settings-vault-hello-status-enrolling = Enabling Windows Hello unlock
ui-settings-vault-hello-status-unlock-required = Unlock the vault with your master password before enabling Windows Hello unlock.
ui-settings-auto-lock = Auto-lock after idle (0 = off)
ui-settings-auto-lock-hint = Lock the workspace after this many minutes of system-wide inactivity. 0 disables auto-lock.
ui-settings-auto-lock-requires-vault = Auto-lock and disconnect on lock need the master password above: turn it on to use them.
ui-settings-auto-lock-refused = Idle auto-lock threshold must be between { $min } and { $max } minutes.
ui-settings-disconnect-on-lock = Disconnect sessions when locking
ui-settings-disconnect-on-lock-hint = By default, sessions keep running hidden behind the lock. Enable this to disconnect them when the workspace locks.
ui-profile-field-password = Password
ui-profile-password-saved = Password saved
ui-profile-password-clear = Clear
ui-profile-password-clear-tooltip = Remove the password saved for this session
ui-profile-password-locked = Unlock the vault to save or change a password.
ui-profile-password-no-store = This system has no credential store: set a master password to save passwords.
ui-profile-field-passphrase = Key passphrase
ui-profile-passphrase-saved = Passphrase saved
ui-profile-passphrase-clear-tooltip = Remove the passphrase saved for this session
ui-profile-passphrase-hint = Used only to decrypt the selected SSH key. Leave blank if the key has no passphrase or is unlocked by an SSH agent.
ui-profile-error-username-for-password = A saved password needs a user name.
ui-vault-unlock-title = Enter your master password
ui-vault-unlock-button = Unlock
ui-vault-unlock-busy = Unlocking the vault
ui-vault-locked-title = Workspace locked
ui-vault-locked-body = Enter your master password to unlock.
ui-vault-enable-title = Set a master password
ui-vault-enable-body = Your stored credentials will be encrypted under this password. You will need it every time the app starts. It cannot be recovered or reset: if you forget it, Heimdall will no longer open and the stored credentials are lost.
ui-vault-enable-button = Enable
ui-vault-enable-busy = Encrypting your stored credentials
ui-vault-change-title = Change your master password
ui-vault-change-button = Change
ui-vault-change-busy = Updating the master password
ui-vault-disable-title = Disable your master password
ui-vault-disable-warning =
    Your stored credentials will revert to the system's credential store only and will no longer require a master password at startup.

    Passwords in copies of your Heimdall data files made while the master password was on, such as backups, stay sealed with its key and can no longer be read once it is turned off.
ui-vault-disable-button = Disable
ui-vault-disable-busy = Removing master-password protection
ui-vault-field-master = Master password
ui-vault-field-current = Current master password
ui-vault-field-new = New master password
ui-vault-field-confirm = Confirm master password
ui-vault-policy-hint = Use at least { $min } characters.
ui-vault-policy-ok = Password strength is sufficient.
ui-vault-policy-too-short = Too short: use at least { $min } characters.
ui-vault-policy-complexity = Use at least { $classes } character types (lower, upper, digit, symbol), or { $long } characters or more.
ui-vault-problem-unreadable = Master password incorrect or vault corrupted.
ui-vault-problem-mismatch = Passwords do not match.
ui-vault-problem-no-system-store = This system has no credential store to take the passwords back: the master password stays.
ui-vault-problem-exists = A vault already exists.
ui-vault-problem-secret-damaged = A saved secret can no longer be read in memory. Lock and unlock the vault, then try again.
ui-vault-hello-unlock-button = Unlock with Windows Hello
ui-vault-hello-unlock-busy = Waiting for Windows Hello
ui-vault-problem-hello-locked = Windows Hello is temporarily locked. Use your master password.
ui-vault-problem-hello-not-found = Windows Hello is no longer set up. Unlock with your master password.
ui-vault-problem-hello-failed = Could not unlock with Windows Hello. Use your master password.
ui-vault-hello-enrol-again-title = Re-enable Windows Hello unlock?
ui-vault-hello-enrol-again-body = Windows Hello was reset or removed on this device. Re-enable Windows Hello unlock for this vault now?
ui-vault-hello-enrol-again-button = Re-enable
ui-vault-problem-system = The vault file could not be used: { $detail }
ui-vault-save-failed-title = The password could not be saved.
ui-sidebar-group-none = (No Folder)

ui-home-welcome = Welcome to Heimdall-rs
ui-home-subtitle = Add a session, import your existing connections, or explore the built-in tools to get started.
ui-home-add-button = Add Session
ui-home-import-button = Import Connections
ui-home-explore-tools-button = Explore Tools
ui-home-shortcuts = Ctrl+N to add a session · Ctrl+K to quick connect · F1 for all shortcuts
ui-home-select = Select a session in the sidebar to see its details.
ui-home-select-hint = Ctrl+K connects to a host or opens a tool.

ui-tab-close-button = ✕
ui-tab-bell-badge = bell

ui-connect-progress = Connecting to { $target }...
ui-connect-cancel-button = Cancel
ui-connect-security-key-touch = Touch your security key to sign in to { $target }.

ui-hostkey-title = Unknown SSH host
ui-hostkey-body = This is the first time connecting to { $host }:{ $port }. Verify the fingerprint below matches what the server administrator provided before accepting.
ui-hostkey-fingerprint = Fingerprint: { $fingerprint }
ui-hostkey-accept-button = Accept
ui-hostkey-trust-once-button = Trust this session
ui-hostkey-reject-button = Reject
ui-certificate-title = Unrecognised Server Certificate
ui-certificate-body = "{ $name }" answered at { $host }:{ $port }, presenting a certificate this profile has never approved.
ui-certificate-caution = Heimdall cannot tell whether this is the machine you expect. Approve it only if you recognise the fingerprint below, or if you know that several machines answer to this name.
ui-certificate-fingerprint = SHA-256 fingerprint: { $fingerprint }
ui-certificate-key-fingerprint = Public key SHA-256: { $fingerprint }
ui-certificate-trust-button = Trust this certificate
ui-certificate-trust-once-button = Just this once
ui-certificate-refuse-button = Do not connect

ui-prompt-submit-button = Continue
ui-prompt-cancel-button = Cancel
ui-prompt-username-title = User name for { $target }
ui-prompt-password-title = Password for { $user } on { $target }
ui-prompt-password-retry = The password was refused. Try again.
ui-prompt-passphrase-title = Passphrase of the key { $path }
ui-prompt-passphrase-retry = The passphrase did not unlock the key. Try again.
ui-prompt-server-password-title = Password of the VNC server { $target }
ui-prompt-interactive-title = { $user } on { $host }: the server asks
ui-prompt-server-text = Server says: { $text }

ui-session-closed = Session ended.
ui-session-closed-status = Session ended: process exited with code { $status }.
ui-session-cancelled = The connection was cancelled.
ui-session-failed-title = The connection failed
ui-session-close-button = Close the tab

ui-error-invalid-host = The host name is not valid.
ui-error-invalid-username = The user name is not valid.
ui-winrm-diagnostic-ntlm-loopback = WinRM authentication failed for the current Windows identity. Use a stored account for localhost or off-domain hosts.
ui-winrm-diagnostic-wsman-invalid = WinRM received an invalid WSMan response. If this session uses a gateway, verify that WinRM uses HTTP through the tunnel.
ui-error-winrm-https-gateway = WinRM over an SSH gateway does not support HTTPS. Use HTTP, or connect directly.
ui-error-winrm-unresolved = Cannot resolve WinRM host '{ $host }'.
ui-error-winrm-unreachable = WinRM host '{ $host }' is unreachable on port { $port } (connection refused or timed out).
ui-error-winrm-tls-failed = The WinRM TLS connection to '{ $host }' on port { $port } failed (untrusted certificate or handshake error).
ui-profile-winrm-gateway-http = WinRM SSL is disabled when an SSH gateway is selected. Gateway-routed WinRM uses HTTP over the local SSH tunnel.
ui-error-network = The server could not be reached: { $detail }
ui-error-timeout = The server did not answer in time.
ui-error-hostkey-changed = The server's key is not the one on record. Someone may be intercepting the connection. Recorded: { $recorded }. Presented: { $offered }. If the change is expected, forget this server: its new key is then asked about.
ui-error-hostkey-algorithm = The server, or a gateway on its route, no longer offers the key type on record ({ $recorded }). Someone may be intercepting the connection. Ask its administrator for the new key's fingerprint. Only if the change is confirmed, remove this server's old keys in Settings, SSH, Trusted host keys, or restart Heimdall if it was trusted for this run only, then reconnect and compare the fingerprint.
ui-error-pinned-certificate-invalid = The certificate trusted for { $target } is no longer valid: connection refused. { $issue } Valid until: { $until }. Key: { $fingerprint }. If the server has a new certificate, forget this server: its certificate is then asked about.
ui-hostcert-reason = Host certificate not trusted: { $reason }.
ui-hostcert-reason-not-presented = an authority is named for this server, but it presented a key and no certificate
ui-hostcert-reason-unknown-authority = its certificate is not signed by an authority named for this server
ui-hostcert-reason-not-host = its certificate is not a host certificate
ui-hostcert-reason-critical-options = its certificate carries critical options
ui-hostcert-reason-weak-signature = its certificate is signed with a weak or unknown algorithm
ui-hostcert-reason-bad-signature = the signature of its certificate does not verify
ui-hostcert-reason-not-yet-valid = its certificate is not valid yet
ui-hostcert-reason-expired = its certificate has expired
ui-hostcert-reason-no-principals = its certificate names no principal
ui-hostcert-reason-principal-mismatch = its certificate does not name this server
ui-hostcert-reason-key-not-offered = the key its certificate carries is of a type that was not offered
ui-error-hostkey-revoked = The host key of { $target } is revoked: the connection was refused. Key: { $fingerprint }.
ui-error-known-hosts = The known hosts file could not be used: { $detail }
ui-error-trust-rules = The trust rules file could not be used: { $detail }. If a line is not valid, correct it. Moving the file away also removes every authority and every revoked key it holds.
ui-error-key-unreadable = The key file { $path } could not be read.
ui-error-key-unknown-format = The file { $path } is not a private key in a supported format.
ui-error-key-needs-passphrase = The key { $path } is encrypted and no passphrase was given.
ui-error-key-wrong-passphrase = The passphrase did not unlock the key { $path }.
ui-error-key-invalid = The key { $path } could not be loaded.
ui-error-key-security-key = The key { $path } is held on a security key. Load it in an SSH agent that Heimdall uses (ssh-add, or the Windows OpenSSH Agent), check the SSH agent setting, and connect again.
ui-error-security-key-timeout = The security key was not touched in time. Connect again and touch the key when it asks.
ui-error-agent-sign-timeout = The SSH agent did not answer in time. Check that it is not waiting for a confirmation, then connect again.
ui-error-auth-failed = Authentication failed. Methods tried: { $methods }.
ui-error-auth-failed-none = Authentication failed: the server accepted no method Heimdall could offer.
ui-error-disconnected = The server closed the connection.
ui-error-disconnected-message = The server closed the connection: { $message }
ui-error-connection-lost = Session disconnected unexpectedly.
ui-error-cancelled = Cancelled.
ui-error-prompt-timeout = A question was left unanswered for too long.
ui-error-pty-refused = The server refused to open a terminal.
ui-error-shell-refused = The server refused to start a shell.
ui-error-subsystem-refused = The server refused to start { $name }.
ui-error-protocol = SSH protocol error: { $detail }

ui-auth-method-agent = SSH agent
ui-auth-method-key-file = key file
ui-auth-method-keyboard-interactive = keyboard-interactive
ui-auth-method-password = password

ui-dialog-ok-button = OK
ui-dialog-cancel-button = Cancel
ui-dialog-close-tab-title = Close this session?
ui-dialog-close-tab-body = The session is still open. Closing the tab disconnects it.
ui-dialog-close-tab-confirm = Close
ui-dialog-close-transfers-title = Transfer In Progress
ui-dialog-close-transfers-body = A file transfer is running on "{ $name }". Closing now cancels it. Close anyway?
ui-dialog-exit-title = Quit Heimdall?
ui-dialog-exit-body = { $count ->
    [one] { $count } session is still open and will be disconnected.
   *[other] { $count } sessions are still open and will be disconnected.
}
ui-dialog-exit-confirm = Quit
ui-dialog-new-folder-title = New folder
ui-dialog-new-folder-confirm = Create
ui-dialog-rename-title = Rename
ui-dialog-rename-confirm = Rename
ui-dialog-name-placeholder = Name
ui-dialog-delete-title = Delete?
ui-dialog-delete-file-body = { $name } will be deleted. This cannot be undone.
ui-dialog-delete-folder-body = The folder { $name } and everything in it will be deleted. Links inside are removed, never what they point to. This cannot be undone.
ui-dialog-delete-confirm = Delete
ui-dialog-paste-title = Paste several lines?
ui-dialog-paste-body = { $count ->
    [one] The text holds { $count } line. The shell may run it as a command as soon as it arrives.
   *[other] The text holds { $count } lines. The shell may run each one as a command as soon as it arrives.
}
ui-dialog-paste-confirm = Paste
ui-dialog-paste-dangerous-title = Paste a dangerous command?
ui-dialog-paste-dangerous-body = The text holds { $command }, a command that can destroy data or stop the machine. Check it before it reaches the shell.
ui-dialog-paste-dangerous-confirm = Paste anyway
ui-dialog-paste-truncated = Preview is truncated. The full clipboard content will be pasted if you continue.
ui-dialog-import-title = Import finished
ui-dialog-scan-added-title = Sessions added
ui-dialog-import-counts = Added: { $added }. Updated: { $updated }. Unchanged: { $unchanged }.
ui-dialog-import-actions = { $imported } imported, { $replaced } replaced, { $renamed } auto-renamed, { $skipped } skipped.
ui-dialog-import-agent-key-unlimited =
    { $count ->
        [one] { $count } session is no longer limited to one agent key.
       *[other] { $count } sessions are no longer limited to one agent key.
    }
ui-dialog-import-gateways = SSH gateways: { $created } created, { $merged } merged, { $orphans ->
    [one] { $orphans } orphan reference
   *[other] { $orphans } orphan references
}.
ui-dialog-import-gateways-orphans-action = Some imported sessions still reference missing SSH gateways. Re-export from a build that includes gateways, or recreate/reassign the gateway in Settings before connecting.
ui-dialog-import-skipped = Left out:
ui-dialog-import-host-keys = Trusted SSH servers carried over: { $keys ->
    [one] { $keys } key
   *[other] { $keys } keys
} and { $pins ->
    [one] { $pins } fingerprint
   *[other] { $pins } fingerprints
}.
ui-dialog-import-host-keys-failed = The trusted SSH servers could not be carried over: { $detail }
ui-dialog-import-scheduled = Scheduled connections carried over: { $count }
ui-dialog-import-scheduled-failed = The scheduled connections could not be carried over: { $detail }
ui-dialog-import-skipped-item = { $name }: { $reason }
ui-dialog-import-dropped = Imported with settings the built-in client does not use yet:
ui-dialog-import-dropped-item = { $name }: { $settings }
ui-dialog-import-dropped-separator = {", "}
ui-import-dropped-external-client = opened in an external program
ui-import-dropped-x11 = X11 forwarding
ui-import-dropped-rdp-printers = printers
ui-import-dropped-rdp-com-ports = serial ports
ui-import-dropped-rdp-smart-cards = smart cards
ui-import-dropped-rdp-webcam = webcam
ui-import-dropped-rdp-usb = USB devices
ui-import-dropped-rdp-microphone = microphone
ui-import-dropped-rdp-multi-monitor = several monitors
ui-import-dropped-rdp-resize-delay = a resize delay of { $ms } ms, out of range (the global setting applies)
ui-import-dropped-citrix-cache-launch = launch from the Citrix Workspace cache, not imported
ui-import-dropped-local-post-connect = { $count ->
    [one] post-connect sequence of { $count } step, which a local shell never runs
   *[other] post-connect sequence of { $count } steps, which a local shell never runs
}
ui-import-dropped-command-library-links = { $count ->
    [one] { $count } post-connect step linked to the Command Library, imported without its link
   *[other] { $count } post-connect steps linked to the Command Library, imported without their links
}
ui-import-dropped-elevation = elevation "{ $mode }", now run as administrator in its own window
ui-import-dropped-scheduled-time = scheduled connection time unreadable, now { $time }
ui-import-elevation-auto = Auto (gsudo, then external window fallback)
ui-import-elevation-gsudo = gsudo only (embedded terminal)
ui-import-elevation-runas = External window (AdminByRequest compatible)
ui-import-elevation-unknown = unknown
ui-citrix-import-title = Citrix Applications
ui-citrix-import-none = No Citrix applications found in the local cache. Open Citrix Workspace and connect to a store first.
ui-citrix-import-confirm = { $count ->
    [one] Import { $count } Citrix application from local Workspace cache?
   *[other] Import { $count } Citrix applications from local Workspace cache?
}
ui-citrix-import-summary = Citrix import finished: { $added } added, { $updated } updated, { $unchanged } already up to date.
ui-citrix-import-no-launch-lines = The vault is locked or unavailable: the launch lines from the Workspace cache were not saved. These applications launch through their StoreFront.
ui-citrix-cache-folder-missing = Citrix SelfService cache directory not found.
ui-citrix-cache-no-files = No Citrix cache files found. Open Citrix Workspace and connect to a store first.
ui-citrix-cache-unreadable = { $file }: { $detail }
ui-dialog-import-failed-title = The import could not run
ui-import-file-title = Import Sessions
ui-import-file-filter-all = All supported
ui-import-file-filter-json = JSON
ui-import-file-filter-rdp = RDP files
ui-import-file-filter-any = All files
ui-import-file-confirm = { $count ->
    [one] Import { $count } session? Existing sessions with the same ID will be updated.
   *[other] Import { $count } sessions? Existing sessions with the same ID will be updated.
}
ui-import-file-confirm-folders = { $count ->
    [one] Create { $count } empty folder from this file? No session in it can be imported.
   *[other] Create { $count } empty folders from this file? No session in it can be imported.
}
ui-import-file-confirm-mobaxterm = { $count ->
    [one] Import { $count } session from MobaXterm? Passwords cannot be imported and must be re-entered.
   *[other] Import { $count } sessions from MobaXterm? Passwords cannot be imported and must be re-entered.
}
ui-import-file-button = Import
ui-import-file-nothing = No sessions found in the selected file.
ui-import-file-folders-created = { $count ->
    [one] { $count } empty folder created.
   *[other] { $count } empty folders created.
}
ui-import-file-too-many-folders = The file holds more folders than Heimdall creates from one file: only the first { $limit } were kept.
ui-import-file-unreadable = The file could not be read: { $detail }
ui-import-file-encrypted = The file is fully encrypted. Decrypt it in mRemoteNG first (File > Save As with no encryption).
ui-import-mobaxterm-unresolved-variable = Session "{ $session }": the variable [{ $name }] has no value, so its login was kept as written. Define it in Settings > MobaXterm variables and import again.
ui-import-mobaxterm-invalid-gateway = Session "{ $session }" was not imported: its SSH gateway "{ $host }" is not a valid host. Importing it would reach the server around the gateway the file asked for.
ui-import-mobaxterm-invalid-rd-gateway = Session "{ $session }" was not imported: its RD Gateway "{ $host }" is not a valid host. Importing it would reach the server around the gateway the file asked for.
ui-import-mobaxterm-rd-gateway-unsupported = Session "{ $session }" was not imported: it signs in to its RD Gateway "{ $host }" in a way Heimdall does not reproduce (a smart card, or a setting it does not recognise). Importing it would reach the server around the gateway the file asked for.
ui-import-mobaxterm-unsupported-type = Session "{ $session }" was not imported: session type { $kind } is not supported.
ui-import-mobaxterm-ftp = Session "{ $session }" was not imported: FTP sends its password in clear, and FTP sessions are not imported yet.
ui-import-mobaxterm-wsl = Session "{ $session }" was not imported: it is a WSL distribution, a Linux system on the computer that runs MobaXterm, with nothing to connect to.
ui-import-mobaxterm-jump-host = Session "{ $session }" was not imported: it goes through the SSH jump host "{ $host }"; Heimdall does not route this protocol through a jump host, and a direct connection would go around it.
ui-import-mobaxterm-proxy = Session "{ $session }" was not imported: it goes through the proxy "{ $host }"; Heimdall does not use a proxy for this protocol, and a direct connection would go around it.
ui-import-mobaxterm-proxy-no-host = Session "{ $session }" was not imported: it goes through a proxy; Heimdall does not use a proxy for this protocol, and a direct connection would go around it.
ui-import-mobaxterm-duplicate = Session "{ $session }" was not imported: another session of the file has the same folder and name, and the first one is kept.
ui-import-mobaxterm-password-kept = The password saved for "{ $profile }" could not be cleared, and the session now points to another host, account or route: clear it in the session's settings.
ui-import-file-too-large = The file is too large to import ({ $size } bytes).
ui-import-mobaxterm-passwords = MobaXterm passwords are encrypted with a proprietary algorithm and could not be imported. Please re-enter credentials for each session.
ui-import-mobaxterm-passwords-detected = { $count ->
    [one] Detected { $count } stored password in the MobaXterm file. MobaXterm encrypts it with a proprietary algorithm, so it was not imported - please re-enter credentials for the affected session.
   *[other] Detected { $count } stored passwords in the MobaXterm file. MobaXterm encrypts them with a proprietary algorithm, so they were not imported - please re-enter credentials for the affected sessions.
}
ui-dialog-store-title = A configuration file could not be used
ui-dialog-store-body = { $file } could not be used and is left untouched. Heimdall started without it. Your changes are saved in { $saved }, opened again at each start until { $file } can be used.
ui-dialog-store-body-reopened = { $file } could not be used and is left untouched. Heimdall opened { $saved } instead, where your changes were saved after an earlier start like this one, and goes on saving there.
ui-dialog-store-body-copy = { $saved } could not be read or was missing, and was loaded from its last good copy: changes saved after that copy was made may be missing.
ui-dialog-store-body-next = { $file } and { $previous } could not be used and are left untouched. Heimdall started without them. Your changes are saved in { $saved }, opened again at each start until { $file } can be used.
ui-dialog-store-body-nowhere = { $file } could not be used and is left untouched. Heimdall started without it. Your changes cannot be saved: { $saved } cannot be used either.
ui-dialog-store-return = Once { $file } can be used again, it is opened alone: what { $saved } holds is not added to it.
ui-dialog-store-vault = No master password was set: Heimdall does not know the passwords of the profiles in { $file }.
ui-dialog-save-failed-title = Save Error
ui-dialog-save-failed-body = Failed to save: { $detail }
ui-dialog-store-changed-title = Profiles not saved
ui-dialog-store-changed-body = The profile file was changed by another program or another Heimdall since it was read, so this change was not saved and the file was left as it is. Reopen Heimdall to load the current file, then make the change again.
ui-dialog-config-recovered-title = Configuration restored
ui-dialog-config-recovered-body = { $documents } could not be read or was missing, and was loaded from its last good copy. Changes saved after that copy was made may be missing. A damaged file that is not blank is copied beside it, under a name containing .unreadable, before being replaced. To reset to defaults instead, close Heimdall and delete both the file and its .bak copy. To erase everything, delete any .unreadable copy too.
ui-dialog-config-recovered-separator = {", "}
ui-dialog-detail = Detail: { $detail }

ui-import-skip-not-ssh = not an SSH profile ({ $kind })
ui-import-skip-web-console = web console ({ $kind }) not imported: create a Web session by hand
ui-import-skip-missing-host = has no host
ui-import-skip-missing-id = has no identifier
ui-import-skip-invalid-port = invalid port { $port }
ui-import-skip-invalid-local-port = local tunnel port { $port } must be between 1 and 65535
ui-import-skip-invalid-host = host "{ $host }" is neither a host name nor an address
ui-import-trust-switches-off = { $profile }: turned off { $switches }. Turn them back on in the profile if you trust its source.
ui-import-path-cleared = { $profile }: the { $field } pointed at a network share or a device and was cleared ({ $value }). Enter it again in the profile if you trust that location.
ui-import-kept-as-saved = { $profile }: left as saved here: { $settings }.
ui-import-kept-session-logging = session logging off
ui-import-kept-nla = Network Level Authentication required
ui-import-kept-strict-server-auth = strict server authentication
ui-import-kept-vnc-tls = TLS required
ui-import-kept-vnc-password = a password required
ui-dialog-import-recording = Profiles that record their sessions: { $names }
ui-import-trust-agent = SSH agent forwarding
ui-import-trust-x11 = X11 forwarding
ui-import-trust-session-logging = the profile's own session logging (now set to Inherit)
ui-import-trust-drives = drive redirection
ui-import-trust-usb = USB redirection
ui-import-trust-webcam = webcam redirection
ui-import-trust-com-ports = serial port redirection
ui-import-path-ssh-key = private key
ui-import-path-ssh-certificate = user certificate
ui-import-path-gateway-key = gateway private key
ui-import-path-gateway-certificate = gateway user certificate
ui-import-path-folder-key = the folder's default private key
ui-import-path-ica-file = ICA file

ui-tab-files-title = { $name } (files)
ui-tab-rdp-forced-embedded-title = { $name } (forced embedded)

ui-files-local-title = This computer
ui-files-remote-title = Server
ui-files-ftp-cleartext-badge = Sent in clear text (no TLS)
ui-files-up-tooltip = Navigate up one level
ui-files-back-tooltip = Navigate back
ui-files-home-tooltip = Go to home directory
ui-files-refresh-tooltip = Refresh directory
ui-files-new-folder-button = New folder
ui-files-new-folder-tooltip = Create new folder
ui-files-download-button = Download
ui-files-upload-button = Upload
ui-files-upload-files-tooltip = Upload files
ui-files-download-selected-tooltip = Download the selected entries (Ctrl+Shift+D)
ui-files-loading = Loading...
ui-files-listing-in-progress-tooltip = Listing in progress: wait for the folder to load
ui-files-empty = Empty folder
ui-files-cancel-button = Cancel
ui-files-transfers-title = Transfers
ui-files-transfer-download = Download of { $name }
ui-files-transfer-upload = Upload of { $name }
ui-files-state-running = { $done } of { $total }
ui-files-state-running-unknown = { $done }
ui-files-state-done = Done
ui-files-state-incomplete = Done, { $count ->
    [one] { $count } entry left out (a link, an unusable name or a failure)
   *[other] { $count } entries left out (links, unusable names or failures)
}
ui-files-state-cancelled = Cancelled; start it again to resume
ui-files-state-failed = Failed: { $reason }
ui-files-size-bytes = { $value } B
ui-files-size-kib = { $value } KiB
ui-files-size-mib = { $value } MiB
ui-files-size-gib = { $value } GiB

ui-files-error-server = The server refused: { $message }
ui-files-error-no-such-file = the file does not exist
ui-files-error-permission-denied = permission denied
ui-files-error-unsupported = the server does not support this operation
ui-files-error-failure = the operation failed
ui-files-error-session = The SFTP session ended.
ui-files-error-local = This computer refused: { $detail }
ui-files-error-local-disk-full = The local disk is full. Free some space and try again.
ui-files-error-unsafe-name = The server's name "{ $name }" cannot be used here: { $reason }.
ui-files-error-not-a-file = Only files and folders can be transferred, not links or special files.
ui-files-error-is-link = The permissions of a symbolic link cannot be changed: the server would change those of what it points to.
ui-files-conflict-title = File conflicts
ui-files-conflict-hint = Choose what Heimdall should do before the transfer starts.
ui-files-conflict-summary = { $count ->
    [one] { $count } conflicting destination
   *[other] { $count } conflicting destinations
}
ui-files-conflict-apply-all = Apply to all:
ui-files-conflict-skip = Skip
ui-files-conflict-replace = Replace
ui-files-conflict-rename = Auto-rename
ui-files-conflict-destination = Destination
ui-files-conflict-action = Action
ui-files-conflict-apply = Apply
ui-files-conflict-folder-skip = This folder and all of its planned contents will be skipped.
ui-files-error-destination-not-a-file = Upload refused: the destination already exists and is not a regular file.
ui-files-error-replace-not-safe = Upload refused: the destination already exists and the server cannot replace it safely, so it was left as it is.
ui-files-error-left-aside = The replacement was interrupted. If the file is missing, its previous version is on the server as the hidden file "{ $name }": show hidden files and rename it.
ui-files-set-aside-missing = Heimdall found "{ $name }" on the server: a copy set aside while replacing a file, whose replacement never arrived. The file it was made from is not in this folder, so this copy holds its only contents. Heimdall left it where it is.
ui-files-set-aside-present = Heimdall found "{ $name }" on the server: a copy set aside while replacing a file, which should have been deleted afterwards. The file it was made from is in this folder, so nothing is missing; this copy holds the previous version. Heimdall left it where it is.
ui-files-set-aside-unread = Heimdall found "{ $name }" on the server: a copy set aside while replacing a file. Some lines of this folder could not be read, so check whether the original is there.
ui-files-error-name-unreadable = This server sent a name Heimdall cannot read. Nothing was done to it.
ui-files-error-name-unreadable-started = This server sent a name Heimdall cannot read. Some entries may already be deleted.
ui-files-error-session-refused = The server refused another session on this connection. Copying on the server and sudo need one.
ui-files-loss = Replacing this file loses: { $what }.
ui-files-loss-save = Saving over "{ $name }" loses: { $what }.
ui-files-loss-owner = its owner
ui-files-loss-acl = its access list (ACL)
ui-files-loss-capabilities = its capabilities
ui-files-loss-attributes = its extended attributes
ui-files-loss-label = its security label
ui-files-error-too-large = The folder holds too many entries to walk.
ui-files-error-invalid-name = That name cannot be used.
ui-files-error-exists = An entry of that name exists already.
ui-files-name-not-a-name = it is not a file name
ui-files-name-separator = it contains a folder separator
ui-files-name-control = it contains a control character
ui-files-name-forbidden = it contains "{ $character }"
ui-files-name-reserved = it is a name Windows reserves
ui-files-name-trailing = it ends with a dot or a space
ui-files-name-too-long = it is too long

ui-profile-new-title = Add Session
ui-profile-edit-title = Edit Session
ui-profile-field-name = Display name *
ui-profile-field-group = Folder
ui-profile-field-host = Server *
ui-profile-field-username = Username
ui-profile-field-key = SSH key
ui-profile-optional = optional
ui-profile-host-placeholder = server.example.org
ui-profile-save-button = Save
ui-profile-error-name-missing = Give the profile a name.
ui-profile-error-host-missing = Enter the server address.
ui-profile-error-host-invalid = The server address cannot hold a space.
ui-profile-error-host-has-user = Put the user name in its own field, not in the address.
ui-profile-error-host-has-port = Put the port in its own field, not in the address.
ui-profile-error-port-invalid = The port is a number from 1 to 65535.
ui-profile-error-username-invalid = The user name cannot hold a space.
ui-profile-error-control = A field holds a control character.
ui-dialog-delete-profile-title = Delete the profile?
ui-dialog-delete-profile-body = The profile { $name } will be deleted. Open sessions stay open. This cannot be undone.
ui-dialog-delete-profile-confirm = Delete

ui-session-forget-server-button = Forget this server
ui-session-reconnect-button = Reconnect
ui-session-trusted-host-keys-button = Open trusted host keys
ui-session-accept-new-key-button = Accept new key (destructive)
ui-error-security-refused = The server refused the security Heimdall requires (Network Level Authentication): { $detail }
ui-error-rdp-protocol = RDP error: { $detail }
ui-error-vnc-protocol = VNC error: { $detail }
ui-error-vnc-security-refused = The VNC server offers no security Heimdall accepts (offered: { $offered }). Heimdall accepts VNC Authentication, directly or inside Tight or VeNCrypt, VeNCrypt's TLS with a server certificate (X509Vnc, X509Plain, X509None), and a server that asks no password only when the profile allows it. Anonymous TLS (TLSVnc, TLSPlain, TLSNone) is not supported.
ui-error-vnc-tls-required = A certificate is trusted for this VNC server, but it no longer offers TLS (offered: { $offered }). Heimdall does not fall back to an unencrypted connection: someone may stand between you and the server. If the server was reconfigured, forget its certificate in Settings, SSH tab, Trusted VNC certificates.
ui-error-vnc-tls-required-by-profile = This VNC profile requires TLS, and the server offers none (offered: { $offered }). Heimdall does not fall back to an unencrypted connection. If the server cannot encrypt, turn off "Require TLS" in the profile.
ui-session-vnc-unencrypted = Not encrypted: this desktop and what you type cross the network in clear.
ui-session-vnc-encrypted = Encrypted with { $version }, server certificate verified.
ui-session-vnc-quality = Quality
ui-session-vnc-quality-best = Best Quality
ui-session-vnc-quality-balanced = Balanced
ui-session-vnc-quality-performance = Performance
ui-session-vnc-quality-low-bandwidth = Low Bandwidth
ui-local-starting = Starting { $name }...
ui-local-admin-badge = ADMIN
ui-local-elevated-starting = { $name }: Windows asks for administrator rights.
ui-local-elevated-started = { $name } runs as administrator in its own window.
ui-local-elevated-cancelled = Elevation was cancelled by the user.
ui-local-elevated-failed = Failed to start the elevated process: { $detail }
ui-local-elevated-unsupported = Run as administrator is available on Windows only. Nothing was started.
ui-local-elevated-program = Program: { $program }
ui-local-elevated-open-again-button = Open it again
ui-error-local-shell = The local shell could not be started: { $detail }
ui-import-skip-unsafe-local = its program, arguments or folder cannot be run as written (relative path, quote, NUL character, or a folder on another machine)
ui-dialog-local-title = Run this program?
ui-dialog-local-body = The profile { $name } runs the command below. Heimdall runs it only once you agree, and asks again if it changes.
ui-dialog-local-folder = Starts in: { $folder }
ui-dialog-local-rereads = This program reads its command line again with its own rules: & | ^ < > and % in it are commands, not text.
ui-dialog-local-elevated = It runs as administrator, in its own window, once Windows asks for administrator rights.
ui-dialog-local-confirm = Run
ui-dialog-citrix-ica-title = Open this Citrix file?
ui-dialog-citrix-ica-body = The profile { $name } opens the ICA file below with Citrix Workspace. Heimdall opens it only once you agree, and asks again if the profile names another file.
ui-dialog-citrix-ica-confirm = Allow and run
ui-dialog-citrix-ica-decline = Do not run
ui-dialog-run-script-title = Run this script?
ui-dialog-run-script-body = { $name } runs in a new tab with the command below, with your rights. Heimdall asks each time it runs.
ui-dialog-send-command-title = Send this command?
ui-dialog-send-command-body = The command below is typed into { $name } and run there with Enter, with that session's rights. Heimdall asks each time.
ui-dialog-send-command-dangerous = This command is marked dangerous: it can destroy data or stop a service.
ui-dialog-send-command-typed-as-is = This step is a command typed as is, not one of the library's actions. Read it before sending.
ui-dialog-send-command-confirm = Send
ui-dialog-broadcast-command-title = Send this command to several sessions?
ui-dialog-broadcast-command-body = The command below is typed into each session listed ({ $count }) and run there with Enter, with each session's rights. Heimdall asks each time.
ui-dialog-broadcast-command-confirm = Send to all
ui-error-remote-forward = The SSH server would not listen on its port { $port } for the remote forward: forwarding is off on it, or the port is taken there.
ui-error-proxy-port = The SOCKS proxy could not open local port { $port }: another program may be using it. ({ $detail })
ui-error-proxy-incomplete = The outbound proxy is turned on but has no host or no port. Fix it in the profile: Heimdall never connects directly in its place.
ui-error-proxy-unreachable = The outbound proxy could not be reached.
ui-error-proxy-timeout = The outbound proxy did not answer in time.
ui-error-proxy-closed = The connection to the outbound proxy broke before it carried the connection.
ui-error-proxy-bad-answer = The outbound proxy answered in a way this protocol does not allow. Check its type.
ui-error-proxy-auth-required = The outbound proxy asks for a user name and password.
ui-error-proxy-auth-refused = The outbound proxy refused the user name and password.
ui-error-proxy-no-method = The outbound proxy accepts none of the ways to sign in that Heimdall offers.
ui-error-proxy-refused = The outbound proxy refused to carry the connection.
ui-error-proxy-not-allowed = The outbound proxy's rules do not allow this destination.
ui-error-proxy-target-unreachable = The destination cannot be reached from the outbound proxy.
ui-error-proxy-target-refused = The destination refused the connection made by the outbound proxy.
ui-error-proxy-http-status = The outbound proxy refused the connection (HTTP { $code }).
ui-error-proxy-unsendable = This destination or account cannot be sent through this type of outbound proxy.
ui-error-proxy-target-lookup = This host name could not be looked up here, or has no IPv4 address: SOCKS4 sends an address, so use SOCKS4a or SOCKS5 to have the proxy look it up.
ui-error-jump-refused = The SSH gateway would not connect onward to { $target }: forwarding is off on it, or that host cannot be reached from it.
ui-import-skip-missing-username = logs in with an account it does not name
ui-import-skip-unknown-identity = logs in with an identity mode Heimdall does not know
ui-import-skip-unknown-proxy = uses an outbound proxy type Heimdall does not know
ui-error-hostkey-changed-at = The host key of { $target } is not the one recorded: the connection may be intercepted. Recorded: { $recorded }. Presented: { $offered }.
ui-error-gateway-missing = The SSH gateway { $id } this profile goes through is not in the profiles.
ui-error-gateway-loop = The SSH gateway { $id } is reached through itself, by way of its parents.
ui-error-gateway-too-deep = Maximum gateway chain depth exceeded. Reduce the number of chained gateways.
ui-tree-connect = Connect
ui-tree-connect-with = Connect with...
ui-tree-connect-with-tooltip = Override the profile's RDP mode for this connection only.
ui-tree-connect-embedded = Connect (embedded)
ui-tree-connect-external-mstsc = Connect (external mstsc)
ui-tree-connect-as = Connect as...
ui-tree-edit = Edit
ui-tree-duplicate = Duplicate
ui-tree-duplicate-suffix = {" "}(copy)
ui-tree-copy-hostname = Copy hostname
ui-tree-copy-username = Copy username
ui-tree-copy-address = Copy address
ui-tree-copy-ssh-command = Copy SSH command
ui-tree-delete = Delete
ui-tree-menu-move-up = Move up
ui-tree-menu-move-down = Move down
ui-tree-add-session = Add Session
ui-tree-add-tool = Add Tool
ui-tree-tool-open = Open in tab
ui-tree-tool-remove = Remove tool
ui-tool-picker-title = Add a tool
ui-tool-picker-prompt = Choose the tool to save in the tree.
ui-tool-picker-search = Search tools
ui-tool-picker-host = Host
ui-tool-picker-confirm = Add
ui-tree-import-sessions = Import Sessions
ui-tree-export-sessions = Export Sessions
ui-dialog-export-title = Export Sessions
ui-dialog-export-done = { $count ->
    [one] { $count } session exported successfully.
   *[other] { $count } sessions exported successfully.
}
ui-dialog-export-credentials = Credentials were not included in the export file.
ui-dialog-export-proxy = A SOCKS4a proxy, if any, is written as SOCKS4: read back, the server name is looked up on this computer, not by the proxy.
ui-dialog-export-failed = Export failed: { $detail }
ui-export-filter-json = JSON Files
ui-tree-import-openssh = Import OpenSSH config...
ui-openssh-title = Import OpenSSH config
ui-openssh-summary = { $total ->
    [one] { $total } candidate
   *[other] { $total } candidates
} - { $new } new, { $duplicate ->
    [one] { $duplicate } duplicate
   *[other] { $duplicate } duplicates
}
ui-openssh-hint = ProxyJump entries are imported as SSH gateway chains.
ui-openssh-choose-all = Import all
ui-openssh-column-alias = Alias
ui-openssh-column-host = HostName
ui-openssh-column-port = Port
ui-openssh-column-user = User
ui-openssh-column-key = IdentityFile
ui-openssh-column-chain = Gateway chain
ui-openssh-route-lost = Route not imported: would connect directly
ui-openssh-route-hidden = Route may be incomplete: check your file
ui-openssh-column-status = Status
ui-openssh-status-new = New
ui-openssh-status-duplicate = Duplicate
ui-openssh-reusing = reusing existing gateway "{ $name }"
ui-openssh-diagnostics = Diagnostics ({ $count })
ui-openssh-diag-line = Line { $line }: { $said }
ui-openssh-diag-match = Match block not read
ui-openssh-diag-include = Include directive not followed: { $value }
ui-openssh-diag-quote = Line not read, a quote is not closed: { $value }
ui-openssh-diag-include-refused = Include refused (outside the allowed folders, a network path, a link, a file another user owns or others can write, or a limit reached): { $value }
ui-openssh-diag-include-nomatch = No file matches the Include: { $value }
ui-openssh-diag-file-line = { $file }, line { $line }: { $said }
ui-openssh-diag-wildcard = Wildcard alias ignored: { $value }
ui-openssh-diag-unknown = Unknown directive ignored: { $value }
ui-openssh-diag-remote-command = RemoteCommand left out, not a single line that can be typed: { $value }
ui-openssh-diag-remote-token = RemoteCommand imported as written, its % tokens are not expanded: { $value }
ui-openssh-diag-port = Invalid port { $value }; falling back to 22
ui-openssh-diag-duplicate = Duplicate alias within file ignored: { $value }
ui-openssh-diag-proxycommand = ProxyCommand is not supported; Heimdall only supports native TCP jumps via ProxyJump: { $value }
ui-openssh-diag-mixed = ProxyJump and ProxyCommand combined; use only ProxyJump for Heimdall import: { $value }
ui-openssh-diag-jump-token = ProxyJump with OpenSSH tokens (%h/%p/%r) is not supported: { $value }
ui-openssh-diag-cycle = ProxyJump cycle detected in chain for Host { $value }
ui-openssh-diag-syntax = Unrecognised ProxyJump syntax: { $value }
ui-openssh-diag-jump-long = ProxyJump chain has more gateways than Heimdall-rs takes; route not imported: { $value }
ui-openssh-diag-tilde = IdentityFile ~ expanded to the home folder: { $value }
ui-openssh-diag-identity-token = Key path keeps an OpenSSH token Heimdall does not expand (such as %d or %u); check the imported path: { $value }
ui-openssh-diag-jump-certificate = The certificate of a jump host is not imported: name it on its SSH gateway.
ui-openssh-diag-fallback = HostName missing; falling back to alias: { $value }
ui-openssh-diag-host-token = HostName uses an OpenSSH token Heimdall cannot expand (only %h is supported); host skipped: { $value }
ui-openssh-diag-host-long = HostName is too long once expanded; host skipped: { $value }
ui-openssh-diag-rforward-not-imported = RemoteForward not imported (Heimdall remote forwards always target a local loopback port; other hosts, sockets and dynamic forwards are not supported): { $value }
ui-openssh-diag-rforward-extra = Extra RemoteForward ignored (Heimdall keeps one remote forward per host): { $value }
ui-openssh-diag-rforward-bind = RemoteForward bind address ignored (the server decides where it listens): { $value }
ui-openssh-diag-rforward-consent = RemoteForward imported; you will be asked before it opens, at the first connection ({ $value })
ui-openssh-diag-lforward-not-imported = LocalForward not imported (the value is not a valid listener and target): { $value }
ui-openssh-diag-lforward-bind = LocalForward bind address ignored (Heimdall always listens on the loopback address): { $value }
ui-openssh-diag-dforward-not-imported = DynamicForward not imported (the value has no valid port): { $value }
ui-openssh-diag-dforward-bind = DynamicForward bind address ignored (Heimdall always listens on the loopback address): { $value }
ui-openssh-diag-dforward-extra = Extra DynamicForward ignored (Heimdall keeps one SOCKS port per host): { $value }
ui-openssh-diag-shared-forward = { $value } applies to { $count ->
    [one] { $count } host
   *[other] { $count } hosts
}: each of their sessions listens on it
ui-openssh-diag-too-large = This file is past a limit of the import (lines, names or their length, hosts, patterns, forwards or gateway chains): nothing of it is imported
ui-openssh-diag-more = { $count ->
    [one] { $count } more note is not shown
   *[other] { $count } more notes are not shown
}
ui-openssh-diag-certificate-dropped = CertificateFile is not an absolute path or uses an OpenSSH token; certificate not imported: { $value }
ui-openssh-import-button = Import
ui-openssh-done = { $imported } imported, { $duplicates } skipped (duplicates), { $warnings ->
    [one] { $warnings } warning
   *[other] { $warnings } warnings
}
ui-openssh-done-gateways = { $count ->
    [one] { $count } SSH gateway created for the ProxyJump chains.
   *[other] { $count } SSH gateways created for the ProxyJump chains.
}
ui-openssh-unreadable = Unable to read the selected file: { $detail }
ui-openssh-too-large = The selected file is larger than { $limit } MiB: { $path }
ui-openssh-not-file = The selected path is not a regular file: { $path }
ui-openssh-insecure = The selected file belongs to another user, or others can write it, and is not read: { $path }
ui-openssh-empty = The selected file contains no importable entries.
ui-tree-import-putty = Import PuTTY sessions...
ui-tree-import-citrix = Import Citrix Apps
ui-putty-title = Import PuTTY sessions
ui-sessions-summary-invalid = { $total ->
    [one] { $total } candidate
   *[other] { $total } candidates
} - { $new } new, { $duplicate ->
    [one] { $duplicate } duplicate
   *[other] { $duplicate } duplicates
}, { $invalid } invalid
ui-sessions-status-invalid = Invalid
ui-sessions-no-host = (no host)
ui-putty-diag-default = PuTTY default settings skipped: { $session }
ui-putty-diag-not-ssh = Session "{ $session }" ignored because protocol "{ $value }" is not SSH
ui-putty-diag-missing-host = Session "{ $session }" has no host name and will be marked invalid
ui-putty-diag-port = Session "{ $session }" has invalid port "{ $value }"; falling back to 22
ui-putty-diag-ppk = Session "{ $session }" references a .ppk key preserved without conversion: { $value }
ui-putty-diag-proxy = Session "{ $session }" defines proxy settings that were captured but not mapped: { $value }
ui-putty-diag-forwards = Session "{ $session }" defines { $count ->
    [one] { $count } tunnel
   *[other] { $count } tunnels
} captured but not mapped
ui-putty-diag-command = Session "{ $session }" defines a startup command that was captured but not mapped: { $value }
ui-putty-done = { $imported } imported, { $duplicates } skipped (duplicates), { $invalid } invalid, { $warnings ->
    [one] { $warnings } warning
   *[other] { $warnings } warnings
}
ui-putty-unreadable = PuTTY's sessions could not be read: { $detail }
ui-putty-empty = No PuTTY SSH sessions were found.
ui-tree-import-rdp = Import RDP files...
ui-rdp-title = Import .rdp files
ui-rdp-filter = Remote Desktop files
ui-rdp-summary = { $chosen } selected / { $files ->
    [one] { $files } file
   *[other] { $files } files
}, { $conflicts ->
    [one] { $conflicts } conflict
   *[other] { $conflicts } conflicts
}, { $passwords ->
    [one] { $passwords } password warning.
   *[other] { $passwords } password warnings.
}
ui-rdp-unreadable = { $count ->
    [one] { $count } file could not be read.
   *[other] { $count } files could not be read.
}
ui-rdp-select-all = Select all
ui-rdp-select-none = Select none
ui-rdp-apply-all = Apply to all conflicts:
ui-rdp-column-source = Source
ui-rdp-column-name = Name
ui-rdp-column-host = Host
ui-rdp-column-status = Status
ui-rdp-column-conflict = Conflict
ui-rdp-conflict-skip = Skip
ui-rdp-conflict-replace = Replace
ui-rdp-conflict-rename = Auto-rename
ui-rdp-status-invalid-address = Missing or invalid RDP target address.
ui-rdp-status-rd-gateway = Goes through a Remote Desktop Gateway, not supported yet
ui-rdp-status-conflict = Conflict with { $name }
ui-rdp-status-password = Password not imported
ui-rdp-status-partial = Partial mapping
ui-rdp-status-nla-off = Turns Network Level Authentication off
ui-rdp-status-reset = Will be turned off: { $switches }
ui-rdp-status-moved = Address changes: { $from } -> { $to }
ui-rdp-status-clears-password = The password saved here will be cleared
ui-rdp-status-unknown = { $count ->
    [one] { $count } unknown key
   *[other] { $count } unknown keys
}
ui-rdp-import-button = Import selected
ui-rdp-rename = { $name } (Imported { $n })
ui-rdp-fallback-name = Imported RDP
ui-rdp-done = { $imported } imported, { $replaced } replaced, { $renamed } auto-renamed, { $skipped } skipped, { $passwords ->
    [one] { $passwords } password ignored.
   *[other] { $passwords } passwords ignored.
}
ui-rdp-done-moved = { $profile }: address changed from { $from } to { $to }.
ui-rdp-done-password-cleared = { $profile }: the saved password was cleared, it was for another server, port or account. Enter it again in the session's settings.
ui-rdp-done-password-not-cleared = { $profile }: the session now points to another server, port or account, and its saved password could not be checked or cleared. If one is saved, clear it in the session's settings.
ui-rdp-nothing = No valid .rdp files were found to import.
ui-profile-import-title = Import profiles
ui-profile-import-subtitle = { $count ->
    [one] { $count } profile ready to import.
   *[other] { $count } profiles ready to import.
}
ui-profile-import-summary = { $chosen ->
    [one] { $chosen } profile selected out of { $total }
   *[other] { $chosen } profiles selected out of { $total }
}, { $conflicts ->
    [one] { $conflicts } conflict
   *[other] { $conflicts } conflicts
}.
ui-profile-import-button = Import selected
ui-profile-import-source = { $file }#{ $position }
ui-tree-import-known-hosts = Import trusted SSH hosts...
ui-hostkeys-title = Import trusted SSH hosts
ui-hostkeys-pick-title = Select known_hosts file
ui-hostkeys-summary = { $total ->
    [one] { $total } entry
   *[other] { $total } entries
}: { $new } new, { $existing } already trusted, { $conflicts } conflict
ui-hostkeys-column-host = Host
ui-hostkeys-column-type = Type
ui-hostkeys-column-fingerprint = Fingerprint
ui-hostkeys-column-notes = Notes
ui-hostkeys-status-new = New
ui-hostkeys-status-existing = Already trusted
ui-hostkeys-status-conflict = Conflict
ui-hostkeys-status-revoked = Revoked
ui-hostkeys-note-existing = Same fingerprint already trusted
ui-hostkeys-note-conflict-store = Conflict with the fingerprint already trusted
ui-hostkeys-note-conflict-file = Multiple different fingerprints for this host in the source file
ui-hostkeys-note-revoked = This key is revoked: not imported
ui-hostkeys-diag-hashed = Hashed known_hosts entry is not supported (line { $line }).
ui-hostkeys-diag-pattern = Unsupported host pattern on line { $line }: { $value }
ui-hostkeys-diag-key-type = Unsupported key type on line { $line }: { $value }
ui-hostkeys-diag-malformed = Malformed line { $line }: { $value }
ui-hostkeys-malformed-too-long = line too long
ui-hostkeys-malformed-fields = { $count ->
    [one] { $count } field instead of 3
   *[other] { $count } fields instead of 3
}
ui-hostkeys-malformed-bad-key = the key cannot be read
ui-hostkeys-malformed-marker = unknown marker { $marker }
ui-hostkeys-done = { $imported } imported, { $existing } skipped (already trusted), { $conflicts } skipped (conflict), { $warnings ->
    [one] { $warnings } warning
   *[other] { $warnings } warnings
}
ui-hostkeys-empty = No usable entries were found in the selected known_hosts file.
ui-hostkeys-unreadable = The file could not be read: { $detail }
ui-hostkeys-too-large = The file is too large to import ({ $size } bytes).
ui-hostkeys-undecodable = its byte order mark does not match its content
ui-hostkeys-choose-all = Import all new keys
ui-hostkeys-rules-title = Trust rules in the file
ui-hostkeys-rules-intro = A certificate authority is a key that vouches for servers: Heimdall accepts the servers it signed without asking you. None is ticked. Revoked keys are ticked: Heimdall refuses them.
ui-hostkeys-rules-too-many = This file has more than { $max } trust rules: none of them is offered.
ui-hostkeys-rules-unread-revoked = { $count ->
    [one] { $count } @revoked line of this file could not be read: what it revokes is not refused.
   *[other] { $count } @revoked lines of this file could not be read: what they revoke is not refused.
}
ui-hostkeys-rules-unread-authorities = { $count ->
    [one] { $count } @cert-authority line of this file could not be read and is not offered.
   *[other] { $count } @cert-authority lines of this file could not be read and are not offered.
}
ui-hostkeys-rules-more-revoked = { $count ->
    [one] and { $count } more revoked key, imported too
   *[other] and { $count } more revoked keys, imported too
}
ui-hostkeys-rules-existing = { $count ->
    [one] { $count } revoked key is already in your rules.
   *[other] { $count } revoked keys are already in your rules.
}
ui-hostkeys-rule-existing = Already in your rules
ui-hostkeys-rule-revoked = Revoked: cannot be trusted
ui-hostkeys-rule-key-type = Key type { $kind } is not supported: it would never be used
ui-hostkeys-rule-small-key = This RSA key is under 1024 bits: it would never be used
ui-hostkeys-rule-warning = If you tick this, Heimdall accepts any server named here that this key signed, even if the server's own key changed. Compare the fingerprint with the one your administrator gave you. Servers named: { $servers }.
ui-hostkeys-rule-broad = This covers every server you connect to. Whoever holds this key can pose as any of them.
ui-hostkeys-import-and-trust = { $count ->
    [one] Import and trust { $count } authority
   *[other] Import and trust { $count } authorities
}
ui-hostkeys-done-rules = Trust rules added: certificate authorities { $authorities }, revoked keys { $revocations }.
ui-hostkeys-summary-revoked = { $count ->
    [one] { $count } revoked: not imported
   *[other] { $count } revoked: not imported
}
ui-hostkeys-rules-more-unusable = { $count ->
    [one] and { $count } more revoked key that would never be used
   *[other] and { $count } more revoked keys that would never be used
}
ui-hostkeys-done-revoked = { $count ->
    [one] { $count } key skipped (revoked)
   *[other] { $count } keys skipped (revoked)
}
ui-hostkeys-done-unwritten = { $count ->
    [one] { $count } ticked entry was not written: revoked, recorded or contradicted since the preview.
   *[other] { $count } ticked entries were not written: revoked, recorded or contradicted since the preview.
}
ui-hostkeys-rules-failed = Nothing was imported: the trust rules file cannot be used. { $detail }. If a line is not valid, correct it. Moving the file away also removes every authority and every revoked key it holds.
ui-hostkeys-keys-not-recorded = The keys were not recorded. The file could not be read: { $detail }
ui-hostkeys-keys-not-recorded-rules = The keys were not recorded: the trust rules file cannot be used. { $detail }
ui-hostkeys-keys-not-saved = The keys were not recorded: { $detail }
ui-hostkeys-keys-partly-recorded = { $count ->
    [one] { $count } key was recorded before the failure, the others were not: { $detail }
   *[other] { $count } keys were recorded before the failure, the others were not: { $detail }
}
ui-trusted-host-keys-import = Import known_hosts
ui-tree-add-tooltip = Add session
ui-tree-more-tooltip = More actions
ui-tree-tooltip-host = Host: { $host }
ui-tree-tooltip-user = User: { $user }
ui-tree-tooltip-protocol = Protocol: { $protocol }
ui-profile-protocol-picker-title = Choose a protocol
ui-profile-protocol-picker-desc = Select the connection type you want to configure.
ui-profile-protocol-rdp-name = Remote Desktop
ui-profile-protocol-rdp-desc = Windows remote desktop session
ui-profile-protocol-ssh-name = SSH
ui-profile-protocol-ssh-desc = Secure shell terminal
ui-profile-protocol-winrm-name = WinRM
ui-profile-protocol-winrm-desc = PowerShell remoting session
ui-profile-protocol-sftp-name = SFTP
ui-profile-protocol-sftp-desc = Secure file transfer over SSH
ui-profile-protocol-ftp-name = FTP
ui-profile-protocol-ftp-desc = Classic file transfer
ui-profile-port-ftp = FTP port
ui-profile-credentials-ftp = FTP Authentication
ui-profile-credentials-ftp-desc = Enter the FTP username and password. Leave blank for anonymous access.
ui-profile-options-ftp = FTP Options
ui-profile-options-ftp-desc = Configure FTP connection behavior.
ui-profile-toggle-passive = Passive mode (recommended for firewalled networks)
ui-profile-toggle-ftps = Enable SSL/TLS (FTPS)
ui-profile-protocol-citrix-name = Citrix
ui-profile-protocol-citrix-desc = Citrix Workspace published app
ui-profile-citrix-title = Citrix Workspace
ui-profile-citrix-desc = Configure the StoreFront URL and application name, or provide a direct ICA file.
ui-profile-field-storefront-url = StoreFront URL
ui-profile-field-app-name = Application name
ui-profile-citrix-advanced-title = Advanced Citrix options
ui-profile-citrix-advanced-desc = ICA file, seamless mode, and single sign-on settings.
ui-profile-field-ica-file = ICA file path
ui-profile-citrix-hint = Provide either a StoreFront URL + application name, or a direct ICA file path.
ui-profile-toggle-seamless = Seamless mode
ui-profile-toggle-sso = Use SSO (Kerberos)
ui-profile-toggle-sso-hint = Use Single Sign-On with the current Windows Kerberos identity. Requires a domain-joined client.
ui-profile-protocol-local-name = Local Shell
ui-profile-protocol-local-desc = Local terminal session
ui-profile-section-basics-local-desc = Name the session as the tree lists it.
ui-profile-local-title = Local shell
ui-profile-local-desc = Configure the shell executable and startup arguments.
ui-profile-local-executable = Executable
ui-profile-local-default-shell = The default shell
ui-profile-local-arguments = Arguments
ui-profile-local-advanced-title = Advanced shell options
ui-profile-local-advanced-desc = The folder the shell starts in.
ui-profile-local-working-directory = Working directory
ui-profile-local-run-as-admin = Run as administrator (opens its own window)
ui-profile-local-run-as-admin-hint = Windows asks for administrator rights, then starts the shell in a separate window, not in a tab.
ui-profile-local-run-as-admin-windows-only = Run as administrator is available on Windows only: here this profile opens nothing.
ui-profile-error-local-arguments = The arguments leave a quote open.
ui-profile-protocol-vnc-name = VNC
ui-profile-protocol-vnc-desc = Remote screen sharing
ui-profile-protocol-telnet-name = Telnet
ui-profile-protocol-telnet-desc = Legacy unencrypted terminal
ui-profile-protocol-web-name = Web
ui-profile-protocol-web-desc = Web console (iLO, iDRAC, switch)
ui-profile-port-web = Web port
ui-profile-web-address-title = Web address
ui-profile-web-address-desc = The address is built from the host and port above, plus these settings.
ui-profile-web-use-http = Use plain HTTP (unencrypted)
ui-profile-web-http-warning = Plain HTTP sends everything in clear, the console's password included.
ui-profile-field-web-path = Path (optional)
ui-profile-web-path-placeholder = /login.html
ui-profile-web-address-incomplete = Enter a host name or address to see the address.
ui-profile-credentials-web = HTTP sign-in
ui-profile-credentials-web-desc = The account is kept with the profile. The browser asks for its password itself: Heimdall never puts it in the address.
ui-profile-web-opening-title = Opening
ui-profile-web-opening-desc = The console opens in this computer's default browser, never inside Heimdall.
ui-profile-web-password-hint = Heimdall keeps no password for a web console: sign in in the browser.
ui-profile-web-gateway-hint = Through an SSH gateway, the browser opens a tunnel of this computer (an address of its own on 127.x.x.x, on a port the system picks) instead of the console's own name: expect a warning about the certificate's name, and a console that redirects to its own name leaves the tunnel. The tunnel stays open on the Tunnels page until you close it there or quit Heimdall.
ui-profile-path-session-web = Web console in the browser
ui-profile-path-client-web-tunnel = Local tunnel on an address of its own on 127.x.x.x, on a port the system picks
ui-status-web-opened = Web console { $name } opened in the browser.
ui-status-tool-unknown = The tool { $tool } is not available in this version.
ui-status-tool-pack-off = { $pack } tools are turned off. Turn the pack on in Settings, under Tool packs.
ui-status-tool-pack-policy = { $pack } tools are forbidden on this computer by your organization's policy.
ui-status-web-opened-through = Web console { $name } opened in the browser through the SSH gateway's tunnel on port { $port }. The browser names the tunnel, not the console: a warning about the certificate's name is expected.
ui-status-web-invalid-address = The host, port and path of this profile do not form a web address. Edit the profile: the host field takes a name or an address only, without http:// or a path.
ui-status-web-not-loopback = The tunnel did not listen on this computer's loopback address: the browser was not opened.
ui-status-web-not-started = The browser could not be started: { $reason }
ui-import-dropped-web-external-program = its own browser program, now the system's default browser
ui-scheduled-refusal-web = it is a web console, opened in the system's browser
ui-scheduled-refusal-tool = it is a tool, which opens in a tab: there is no connection to schedule
ui-profile-protocol-badge = Protocol
ui-profile-protocol-rdp-badge = RDP
ui-profile-protocol-local-badge = Local
ui-profile-protocol-change-tooltip = Click to change the protocol
ui-profile-tab-general = General
ui-profile-tab-options = Options
ui-profile-tab-network = Network
ui-profile-tab-info = Info
ui-profile-section-basics = Connection basics
ui-profile-section-basics-desc = Set the destination host and the service port Heimdall should open.
ui-profile-port-rdp = Remote RDP port
ui-profile-port-ssh = Remote SSH port
ui-profile-port-winrm = WinRM port
ui-profile-port-vnc = VNC port
ui-profile-port-telnet = Telnet port
ui-profile-credentials-rdp = RDP credentials
ui-profile-credentials-rdp-desc = Credentials used by the Remote Desktop session after routing is complete.
ui-profile-credentials-ssh = SSH credentials
ui-profile-credentials-ssh-desc = These credentials are used for the SSH or SFTP session itself.
ui-profile-credentials-winrm = WinRM credentials
ui-profile-credentials-winrm-desc = PowerShell remoting uses the current Windows identity or a stored credential.
ui-profile-credentials-vnc = VNC Authentication
ui-profile-credentials-vnc-desc = Configure the VNC password for authentication.
ui-profile-username-rdp-placeholder = username, DOMAIN\username, or user@domain
ui-profile-username-vnc-placeholder = optional: only for a server asking for a user name (VeNCrypt Plain, over TLS)
ui-profile-field-domain = Windows domain
ui-profile-domain-placeholder = CORP or corp.example.com
ui-profile-domain-hint = The NetBIOS name (CORP) or the DNS domain (corp.example.com). Leave empty if the username above already carries one.
ui-profile-winrm-identity = Identity
ui-profile-winrm-identity-current = Current Windows identity
ui-profile-winrm-identity-stored = Stored credential
ui-profile-winrm-password-hint = Leave the password empty to type it in PowerShell when connecting. A stored password the host refuses is not tried again until a new one is saved.
ui-profile-options-rdp = RDP session options
ui-profile-options-rdp-desc = Display, transport, and session mode settings for the Remote Desktop client.
ui-profile-options-vnc = VNC Options
ui-profile-options-vnc-desc = Configure VNC display behavior.
ui-profile-options-telnet = Telnet Options
ui-profile-options-telnet-desc = Telnet connection settings.
ui-profile-toggle-clipboard = Redirect clipboard
ui-profile-toggle-drives = Redirect drives
ui-profile-toggle-nla = Enable Network Level Authentication
ui-profile-toggle-several-servers = Several servers answer at this address: ask about each new certificate
ui-profile-toggle-anti-idle = Enable anti-idle keepalive
ui-profile-toggle-auto-reconnect = Automatically reconnect
ui-profile-experience = Visual experience
ui-profile-experience-no-wallpaper = Disable wallpaper
ui-profile-experience-no-themes = Disable themes
ui-profile-experience-no-animations = Disable menu animations
ui-profile-experience-no-drag = Disable full-window drag
ui-profile-experience-no-cursor-shadow = Disable cursor shadow
ui-profile-experience-font-smoothing = Enable font smoothing (ClearType)
ui-profile-experience-composition = Enable desktop composition
ui-profile-rdp-follow-defaults = Use global RDP defaults
ui-profile-rdp-defaults-banner = This server is using your global RDP defaults. Uncheck "Use global RDP defaults" to set per-server options.
ui-profile-rdp-defaults-not-in-effect = The greyed options below come from the global defaults: the values shown for them are this server's own, not the ones in effect.
ui-profile-rdp-tab-display-audio = Display & Audio
ui-profile-rdp-display-section = Display
ui-profile-rdp-audio-section = Audio
ui-profile-rdp-microphone = Capture local microphone
ui-profile-rdp-multi-monitor = Enable multi-monitor mode
ui-profile-rdp-multi-monitor-note = Multi-monitor uses the selected local displays. Changes require reconnection.
ui-profile-rdp-monitors-title = Selected monitors
ui-profile-rdp-monitors-caption = Choose which monitors the remote session uses. Leaving none checked = all monitors.
ui-profile-rdp-monitors-offline-kept = Monitors saved for this session that are not connected right now are kept.
ui-profile-rdp-monitor = Monitor { $number }: { $width }x{ $height }
ui-profile-rdp-monitor-primary = { $monitor } (primary)
ui-profile-rdp-monitor-vertical = { $monitor } (vertical)
ui-profile-rdp-tab-devices = Devices
ui-profile-rdp-tab-performance = Performance
ui-profile-rdp-connection-section = Connection
ui-profile-rdp-bitmap-cache = Keep bitmap cache on disk between sessions
ui-profile-rdp-compression = Enable RDP compression
ui-profile-rdp-hardware-acceleration = Use hardware-accelerated rendering
ui-profile-rdp-hardware-acceleration-unsupported = Not supported yet: the built-in client has no such switch, and Remote Desktop Connection (mstsc.exe) reads no setting for it from its .rdp file.
ui-profile-rdp-disable-udp = Avoid UDP transport probing
ui-profile-rdp-tab-behavior = Behavior
ui-profile-rdp-security-section = Security
ui-profile-rdp-full-screen = Open in fullscreen
ui-profile-rdp-mstsc-only = External client (mstsc.exe) only
ui-settings-rdp-defaults = RDP Defaults
ui-settings-rdp-defaults-hint = The options of every RDP server that uses the global defaults.
ui-settings-rdp-default-mode = Default RDP mode
ui-settings-rdp-default-mode-embedded = Embedded
ui-settings-rdp-default-mode-external = External
ui-settings-rdp-default-mode-hint = Embedded: RDP client runs inside Heimdall. External: opens mstsc.exe in a separate window.
ui-settings-rdp-auto-reconnect = Auto-reconnect
ui-settings-rdp-multi-monitor = Multi-monitor
ui-settings-rdp-audio-capture = Audio capture (microphone)
ui-settings-rdp-redirect-printers = Redirect printers
ui-settings-rdp-redirect-com-ports = Redirect COM ports
ui-settings-rdp-redirect-smart-cards = Redirect smart cards
ui-settings-rdp-redirect-webcam = Redirect webcam
ui-settings-rdp-redirect-usb = Redirect USB devices
ui-settings-rdp-bitmap-cache = Keep bitmap cache on disk
ui-settings-rdp-compression = Compression
ui-settings-rdp-hardware-acceleration = Hardware-accelerated rendering
ui-settings-rdp-strict-server-auth = Strict server authentication
ui-profile-toggle-admin = Run as administrator session (/admin)
# An RDP profile's sound and colours, as the C# Display & Audio card.
ui-profile-audio = Audio mode
ui-profile-audio-off = Disabled
ui-profile-audio-local = Local playback
ui-profile-audio-on-server = Remote playback
ui-profile-audio-local-unavailable = Local playback is not available in this build: the built-in client plays no sound.
ui-profile-color-depth = Color depth
ui-profile-color-16 = 16-bit
ui-profile-color-24 = 24-bit
ui-profile-color-32 = 32-bit
# How an RDP profile's desktop is sized, as the C# Resolution profile card.
ui-profile-resolution-title = Resolution profile
ui-profile-resolution-desc = Choose how this server sizes the embedded Remote Desktop session.
ui-profile-resolution-mode = Resolution mode
ui-profile-resolution-fit-window = Fit window
ui-profile-resolution-fixed = Fixed
ui-profile-resolution-smart-sizing = Smart sizing
ui-profile-resolution-presets = Common resolutions
ui-profile-resolution-custom = Custom...
ui-profile-resolution-preset = { $width }x{ $height }
ui-profile-resolution-width = Width
ui-profile-resolution-height = Height
ui-profile-resize-delay = Dynamic resize delay (ms)
ui-profile-resize-delay-global = { $ms } (global default)
ui-profile-resolution-scale-fixed = Scale fixed resolution to fit the pane
ui-profile-resolution-dynamic = Allow dynamic resolution updates
ui-profile-nla-off-hint = Without Network Level Authentication, a saved password is not sent: Heimdall asks for it.
ui-profile-toggle-use-ssl = Use SSL
ui-profile-toggle-skip-cert = Skip certificate validation (insecure)
ui-profile-use-ssl-hint = Uses WinRM over HTTPS, normally port 5986. HTTP normally uses port 5985.
ui-profile-skip-cert-hint = Disables TLS certificate verification. Use only for trusted internal hosts with self-signed certificates.
ui-profile-winrm-tls-on-http-port = TLS is enabled but the port is the plaintext default { $http }; WinRM over TLS listens on { $https }.
ui-profile-toggle-view-only = View-only mode (no keyboard or mouse input)
ui-profile-toggle-no-password = Allow a server that asks no password
ui-profile-toggle-require-tls = Require TLS (refuse a server that does not encrypt)
ui-profile-telnet-warning = Telnet sends everything unencrypted, passwords included.
ui-profile-section-organization = Organization
ui-profile-section-organization-desc = Use grouping metadata to keep the session list organized.
ui-profile-section-metadata = Metadata
ui-profile-section-metadata-desc = Optional tags and Wake-on-LAN metadata for this session entry.
ui-profile-folder-placeholder = Production/Databases
ui-profile-browse-button = Browse...
ui-profile-browse-key-title = Select SSH Key
ui-profile-browse-key-all = All files
ui-profile-browse-key-ppk = PPK files
ui-profile-browse-key-pem = PEM files
ui-profile-folder-hint = Use / to nest folders: Production/Databases puts this session in Databases, inside Production.
ui-profile-error-username-missing = Username is required.
ui-profile-error-domain-invalid = The domain cannot hold a space or a double quote.
ui-profile-error-fixed-width = RDP fixed width must be between { $min } and { $max }.
ui-profile-error-fixed-height = RDP fixed height must be between { $min } and { $max }.
ui-profile-error-resize-delay = Leave the RDP resize delay empty to inherit the global default, enter 0 to disable the lockout, or enter a value from { $min } to { $max } ms.
ui-profile-error-socks-port = The SOCKS5 port must be a number from 0 to 65535; 0 disables the proxy.
ui-profile-error-proxy-host = The proxy host must be a host name or an address, without a space, a user name or a port.
ui-profile-error-proxy-host-ascii = With an outbound proxy, the server name must be ASCII: write an international name in its xn-- form.
ui-profile-error-proxy-port = The proxy port must be a number from 1 to 65535.
ui-profile-error-proxy-username = The proxy user name must not hold a control character.
ui-proxy-title = Outbound proxy
ui-proxy-desc = Reaches the server through an HTTP CONNECT or SOCKS proxy. With one turned on, Heimdall never connects directly: a proxy that fails refuses the connection.
ui-proxy-type = Proxy type
ui-proxy-type-none = None (direct)
ui-proxy-type-http = HTTP CONNECT
ui-proxy-type-socks4 = SOCKS4
ui-proxy-type-socks4a = SOCKS4a
ui-proxy-type-socks5 = SOCKS5
ui-proxy-host = Proxy host
ui-proxy-port = Proxy port
ui-proxy-username = Proxy user name
ui-proxy-password = Proxy password
ui-proxy-password-saved = Proxy password saved
ui-proxy-password-clear = Remove
ui-proxy-hint-gateway = Used when this session connects directly. Through an SSH gateway, set the proxy on the gateway instead.
ui-proxy-hint-nested = A gateway's proxy is used when the gateway is the first hop. Behind another gateway, its own proxy is ignored.
ui-proxy-hint-socks4 = SOCKS4 sends the user name only, never a password. SOCKS4a also lets the proxy look the host name up.
ui-profile-error-remote-bind-port = The remote port must be a number from 0 to 65535; 0 disables the forward.
ui-profile-error-remote-local-port = The local port must be a number from 0 to 65535; 0 uses the remote port.
ui-profile-error-local-forward = A local port forward rule is not valid. Expected localPort:remoteHost:remotePort.
ui-profile-gateway-routing = Gateway routing
ui-profile-gateway-routing-desc = Use an SSH gateway when the target server is only reachable through a bastion or jump host.
ui-profile-direct-connect = Connect directly without an SSH gateway
ui-profile-gateway-direct-hint = Direct connection is selected. Clear it to route this session through a gateway.
ui-profile-gateway-explain-tunnel = Traffic will be routed through this SSH gateway.
ui-profile-tunnel-port-title = Local tunnel port
ui-profile-tunnel-port-desc = Heimdall uses this local port to reach the remote service through the SSH tunnel.
ui-profile-tunnel-port-auto-toggle = Choose the tunnel port automatically
ui-profile-tunnel-port-manual = Manual local port
ui-profile-tunnel-port-auto = Auto ({ $port })
ui-profile-tunnel-port-ssh-hint = Used when the shell opens in PuTTY. A shell or files in a tab open no port: the connection stays inside Heimdall.
ui-profile-tunnel-port-rdp-hint = Used when the desktop opens in Remote Desktop Connection. A desktop in a tab opens no port: the connection stays inside Heimdall.
ui-profile-tunnel-port-busy-hint = If the port is taken when the session starts, the system chooses another one.
ui-profile-error-tunnel-port-missing = Enter a local tunnel port or switch back to Auto.
ui-profile-error-tunnel-port = Local tunnel port must be between 1 and 65535.
ui-profile-socks-title = SOCKS5 Proxy
ui-dialog-post-connect-title = Run post-connect commands?
ui-dialog-post-connect-body = { $count ->
    [one] "{ $name }" was imported and will automatically run { $count } command in this session. Only continue if you trust this profile. Run it and remember this choice?
   *[other] "{ $name }" was imported and will automatically run { $count } commands in this session. Only continue if you trust this profile. Run them and remember this choice?
}
ui-dialog-post-connect-run = Run and remember
ui-dialog-post-connect-skip = Connect without them
ui-dialog-post-connect-shared-body = { $count ->
    [one] "{ $name }" comes from a shared file that other people can edit. It will automatically run { $count } command in this session. Only continue if you trust that file: you are asked again whenever the file changes it. Run it and remember this choice?
   *[other] "{ $name }" comes from a shared file that other people can edit. It will automatically run { $count } commands in this session. Only continue if you trust that file: you are asked again whenever the file changes them. Run them and remember this choice?
}
ui-dialog-remote-forward-title = Open remote forward?
ui-dialog-remote-forward-body = The profile "{ $name }" is not trusted yet, for example because it comes from a file. It asks the server to open port { $bind } and send every connection made to it to port { $local } on this computer. If you allow it, it does so now and at every later connection, without asking again.
ui-dialog-remote-forward-caution = Only allow it if you trust the server and this profile.
ui-dialog-remote-forward-allow = Allow and open
ui-dialog-remote-forward-decline = Connect without it
ui-dialog-post-connect-remote-forward = Remote forward: server port { $bind } to local port { $local }
ui-dialog-post-connect-remote-forward-note = It also asks the server to open that port and send every connection made to it to this computer. Allowing it opens the forward now and at every later connection.
ui-profile-toggle-forward-agent = Forward SSH agent
ui-profile-ssh-mode = SSH mode
ui-profile-ssh-mode-embedded = Embedded (integrated)
ui-profile-ssh-mode-external = External (PuTTY)
ui-profile-ssh-mode-external-desc = Opens PuTTY in a separate window. PuTTY asks for the password itself.
ui-profile-remote-os = Operating system of the far end
ui-profile-remote-os-auto = Automatic
ui-profile-remote-os-windows = Windows
ui-profile-remote-os-linux = Linux
ui-profile-remote-os-hint = Automatic keeps the guess from the protocol (SSH reads as Linux; RDP, WinRM and a local shell read as running on Windows). Say what the far end runs when the guess is wrong, such as Windows for an SSH server running Windows or Linux for a WSL shell: the command library then offers the commands that fit it.
ui-profile-toggle-x11 = Enable X11 forwarding
ui-profile-toggle-x11-hint = Forward X11 display to local machine for graphical applications (-X flag)
ui-profile-x11-warning = X11 forwarding lets the remote host see this computer's display and the keys typed in its windows. Turn it on only for a server you trust.
ui-profile-toggle-compression = Enable compression
ui-profile-toggle-legacy-algorithms = Allow legacy algorithms for older devices
ui-profile-legacy-algorithms-hint = SHA-1 key exchanges, CBC ciphers, HMAC-SHA1 and SHA-1 RSA host keys are offered after the current ones. Use it only for a device that speaks nothing newer.
ui-profile-options-ssh = SSH options
ui-profile-options-ssh-desc = Session mode and SSH feature flags used by the shell or file transfer connection.
ui-post-connect-title = Post-connect sequence
ui-post-connect-hint = These steps run after the embedded SSH session is ready. Delays apply before each step.
ui-post-connect-empty = No steps yet. Add a step to send commands automatically once this session is connected.
ui-post-connect-command = Command
ui-post-connect-command-placeholder = Command to send, for example: sudo -i
ui-post-connect-delay = Delay (ms)
ui-post-connect-on-failure = On failure
ui-post-connect-failure-continue = Continue
ui-post-connect-failure-stop = Stop sequence
ui-post-connect-order-hint = Order matters. Delays are applied before each enabled step.
ui-post-connect-add = Add
ui-post-connect-remove = Remove
ui-post-connect-move-up = Move up
ui-post-connect-move-down = Move down
ui-post-connect-tooltip = { $progress } - { $status } - { $command }
ui-post-connect-running = Running
ui-post-connect-completed = Completed
ui-post-connect-failed = Failed
ui-post-connect-skipped = Skipped
ui-post-connect-cancelled = Cancelled
ui-profile-socks-desc = Opens a local SOCKS5 proxy port: through the gateway when there is one, over the server's own connection when there is none. Set to 0 to disable.
ui-profile-socks-port = Local port
ui-profile-socks-off = Disabled
ui-profile-remote-title = Remote Port Forwarding
ui-profile-remote-desc = Opens a port on the SSH server and forwards connections to a local port. Remote port is required; leave local port at 0 to use the same value.
ui-profile-remote-bind-port = Remote port (server)
ui-profile-remote-local-port = Local port
ui-profile-remote-local-hint = 0 = same as remote port
ui-profile-remote-route = server:{ $remote } -> local:{ $local }
ui-profile-local-forwards-title = Direct SSH local port forwards (-L)
ui-profile-local-forwards-hint = One rule per line: localPort:remoteHost:remotePort (e.g. 8080:127.0.0.1:80 or [::1]:8443:db.internal:5432).
ui-profile-local-forwards-invalid = Invalid local port forward rule: "{ $line }". Expected localPort:remoteHost:remotePort.
ui-profile-gateway-explain-direct = Select a gateway if the server is only reachable through an SSH jump host.
ui-profile-edit-gateway = Edit gateway credentials...
ui-gateway-list-empty = No gateways configured
ui-gateway-empty-hint = Add an SSH gateway to establish secure tunneled connections to your sessions.
ui-gateway-add = Add Gateway
ui-gateway-add-title = Add SSH Gateway
ui-gateway-edit-title = Edit SSH Gateway
ui-gateway-field-name = Name
ui-gateway-field-host = Host
ui-gateway-field-port = Port
ui-gateway-field-username = Username
ui-gateway-field-key = Key Path
ui-gateway-field-password = Password
ui-gateway-password-hint = Used for SSH password authentication. Leave blank if using key-only or SSH agent auth.
ui-gateway-field-parent = Parent Gateway
ui-gateway-parent-none = None (direct connection)
ui-gateway-error-loop = A gateway cannot be reached through itself.
ui-gateway-field-host-key-fingerprint = Host Key Fingerprint
ui-gateway-host-key-fingerprint-hint = Auto-populated after the first connection. Used to verify server identity and prevent host key spoofing.
ui-tree-gateway-via = via { $name }
ui-tree-gateway-missing = gateway missing

## A tab's menu, as the C# Heimdall's.
ui-tab-menu-disconnect = Disconnect
ui-tab-menu-rename = Rename tab
ui-tab-menu-reset-title = Reset title
ui-tab-menu-fullscreen = Fullscreen
ui-tab-menu-reconnect = Reconnect Session
ui-tab-menu-duplicate = Duplicate Session
ui-tab-menu-detach = Detach to Window
ui-detach-reattach = Reattach to Main Window
ui-tab-menu-close-others = Close others
ui-tab-menu-close-right = Close to the right
ui-split-merge-with = Merge with...
ui-split-horizontal = Horizontal
ui-split-vertical = Vertical
ui-split-unsplit = Unsplit
ui-split-swap-panes = Swap Panes
ui-split-toggle-orientation = Toggle Split Orientation
ui-split-close-secondary = Close Secondary Pane
ui-split-detach-secondary = Detach Secondary Pane
ui-split-max-panes-reached = Maximum number of panes reached ({ $max }).
ui-status-detach-split-refused = A split tab cannot be moved to its own window. Unsplit it first.
ui-split-menu = Split...
ui-split-session-tooltip = Split session view
ui-split-palette-hint = Search server or pick active session to split with...
ui-split-drop-to-split = Drop to split
ui-tab-drag-detach-hint = Release to detach to a window
ui-split-open-in-split = Open in split
ui-split-open-in-split-disabled = Open a session first: a split divides the active session.
ui-dialog-rename-tab-title = Rename Tab
ui-dialog-rename-tab-prompt = Enter new tab name:
ui-dialog-close-tabs-title = Close Sessions
ui-dialog-close-tabs-body = Sessions to close: { $count }. Still connected: { $live }. Continue?

## The failure card's other ways out, and the report "Copy error" copies.
ui-session-copy-error-button = Copy error
ui-session-edit-profile-button = Edit profile
ui-error-report-header = Heimdall { $protocol } error report
ui-error-report-time = Time:
ui-error-report-server = Server:
ui-error-report-app = App:
ui-error-report-tunnel = Tunnel:
ui-error-report-tunnel-route = via { $route }
ui-error-report-tunnel-hops = { $count ->
    [one] through { $count } SSH gateway
   *[other] through { $count } SSH gateways
}
ui-error-report-session = Session:
ui-error-report-session-duration = connected for { $duration }
ui-error-report-duration = { $minutes }m { $seconds }s

## How a connection failed, as the C# Heimdall tells them apart, and why a server ended one.
ui-error-network-refused = Connection refused.
ui-error-network-reset = Connection reset.
ui-error-network-timed-out = Connection timed out. Check that the host is reachable.
ui-error-network-unreachable = Host or network is unreachable. Check DNS and routing.
ui-session-closed-reason = Reason: { $reason }

## Why an RDP server refused a logon or ended a session, as the C# Heimdall says it.
ui-rdp-severity-warning = Warning:
ui-rdp-severity-error = Error:
ui-rdp-reason-bad-credentials = The credentials were not accepted. Verify your username, password, and domain (NetBIOS DOMAIN\user or UPN user@domain.com), then try reconnecting.
ui-rdp-reason-password-expired = The password has expired and must be changed before connecting.
ui-rdp-reason-account-locked-out = The account is currently locked out. Wait for the lockout to expire, or ask your administrator to unlock it.
ui-rdp-reason-account-disabled = The account is disabled on the remote computer. Ask your administrator to enable it, then try connecting again.
ui-rdp-reason-account-expired = The account has expired. Ask your administrator to renew it.
ui-rdp-reason-time-of-day = The account is not allowed to sign in at this time. A logon-hours restriction on the account ended the session.
ui-rdp-reason-no-authority = No authentication authority could be reached to validate the account. The remote computer may have lost contact with its domain controller.
ui-rdp-reason-clock-skew = The clocks of this computer and the remote computer are too far apart for authentication to succeed. Correct the system time on either side, then try reconnecting.
ui-rdp-reason-security-error = A security error prevented the connection. The remote computer reported that the security data exchanged during the connection was not valid.
ui-rdp-reason-admin-disconnect = The remote computer ended the session. An administrator may have ended it, the connection may have failed while it was being established, or a network problem may have interrupted it.
ui-rdp-reason-license = A Remote Desktop licensing error blocked the session. Contact your administrator; the license server may be unreachable or out of CALs.
ui-rdp-reason-with-severity = { $severity } { $reason }
ui-rdp-severity-notice = Notice:
ui-rdp-reason-socket-connect-failed = Could not connect to the remote computer. It may be turned off, not on the network, or Remote Desktop may be disabled.
ui-rdp-reason-dns-lookup-failed = Could not resolve the remote computer name. Check the hostname for typos and verify your DNS settings or VPN connection.
ui-rdp-reason-connection-timeout = The connection timed out. Verify that the remote host is reachable and that no firewall is blocking the Remote Desktop port (default 3389).
ui-rdp-reason-socket-closed = The network connection was lost. Check your network connection or VPN and try reconnecting.
ui-rdp-reason-connect-timeout = The connection timed out while starting the session. The remote computer did not respond. Check the host and network, then try reconnecting.
ui-rdp-reason-nla-not-supported = The remote computer requires Network Level Authentication, which this connection is not using. Enable NLA in the server profile, or ask your administrator whether the remote computer can accept connections without it.
ui-rdp-reason-gateway-target-unreachable = The gateway could not reach { $target }. The target host or its RDP port is unreachable from the SSH gateway.
ui-failure-details-header = Diagnostic details
ui-failure-details-stage = Stage
ui-failure-details-code = Code
ui-failure-details-detail = Detail
ui-failure-details-line = { $label }: { $value }
ui-rdp-stage-tunnel = RDP tunnel
ui-rdp-stage-connection = RDP connection
ui-rdp-stage-negotiation = Security negotiation
ui-rdp-stage-certificate = TLS and server certificate
ui-rdp-stage-authentication = Network Level Authentication
ui-rdp-stage-disconnect = RDP disconnect
ui-rdp-certificate-refused = Connection cancelled: you did not approve the certificate this server presented.

## A dropped desktop opening again by itself, as the C# countdown.
ui-session-reconnecting = Reconnecting (attempt { $attempt }/{ $max })...
ui-session-reconnecting-in = in { $seconds }s
ui-session-reconnecting-cancel = Cancel

## A folder's menu and dialogs, as the C# Heimdall's.
ui-folder-connect-all = Connect all ({ $count })
ui-folder-new = New folder
ui-folder-sort = Sort A to Z
ui-folder-sort-top-level = Sort top-level folders A to Z
ui-folder-rename = Rename
ui-folder-move-to = Move to
ui-folder-move-top = Top level
ui-folder-delete = Delete folder
ui-folder-new-title = New Folder
ui-folder-rename-title = Rename Folder
ui-folder-name-field = Folder name:
ui-folder-error-collision = A folder with this name already exists at the same level.
ui-folder-error-invalid = A folder name cannot be empty or contain "/".
ui-folder-delete-body = Delete folder "{ $name }"? Affected entries in this folder and its subfolders, including entries hidden by the current filter: { $count }. All will be moved to "(No Folder)".
ui-folder-connect-all-title = Connect All
ui-folder-connect-all-body = Connect to all { $count } sessions in this folder?
ui-folder-connect-all-confirm = Connect

## A profile's Rename and "Move to folder", as the C# tree menu's.
ui-tree-rename = Rename
ui-tree-rename-title = Rename Session
ui-tree-move-to-folder = Move to folder

## Several profiles selected together, as the C# bulk menu.
ui-selection-count = { $count ->
    [one] { $count } item selected
   *[other] { $count } items selected
}
ui-selection-connect = Connect selected ({ $count })
ui-selection-duplicate = Duplicate selected
ui-selection-delete = Delete selected ({ $count })
ui-dialog-delete-selection-title = Delete Selected Items
ui-dialog-delete-selection-body = Are you sure you want to delete { $count ->
    [one] { $count } selected item
   *[other] { $count } selected items
}?

## Quick Connect, as the C# Ctrl+K palette.
ui-palette-placeholder = Search host, IP, or tool... (Ctrl+K)
ui-palette-ssh-to = [SSH] Connect to { $target }
ui-palette-rdp-to = [RDP] Connect to { $target }
ui-palette-quick-connect = Quick Connect
ui-palette-nothing = No results found. Try a host, ssh user@host, or tools.
ui-palette-mode-split = Split Mode
# The C# hints and no-result text also give a tool with its argument
# (ping 1.1.1.1): that example comes back with the network tools.
ui-palette-hints = Enter = open · Ctrl+Enter = split · tools = all tools · ping 1.1.1.1 = launch a tool · Esc = close
ui-palette-servers = Servers
ui-palette-active-sessions = Active Sessions
ui-palette-recent-tools = Recent Tools
ui-palette-tools = Tools
ui-palette-merge-session = ↔ { $title }
ui-palette-merge-detail = Active session - merge without reconnecting
ui-palette-account = · { $account }
ui-palette-tool-badge = TOOL

## The status bar, as the C# one.
ui-status-ready = Ready. Select a session or open a tool to get started.
ui-status-connected = Connected to: { $name }
ui-status-connected-short = Connected
ui-status-state = { $name }: { $state }
ui-status-connecting = Connecting...
ui-status-reconnecting = Reconnecting...
ui-status-disconnected = Disconnected
ui-status-error = Error
ui-status-copied = Copied to clipboard: { $text }
ui-status-report-now = Now: { $text }
ui-status-report-line = { $time } { $text }
ui-status-folder-created = Folder "{ $path }" created.
ui-status-sessions = { $count ->
    [one] { $count } session
   *[other] { $count } sessions
}
ui-status-sessions-filtered = { $shown } of { $count ->
    [one] { $count } session
   *[other] { $count } sessions
}
ui-status-separator = {" | "}

## The terminal's search bar, as the C# one.
ui-find-placeholder = Search...
ui-find-previous = ▲
ui-find-next = ▼
ui-find-close = ✕
ui-find-nothing = No match

## The terminal's appearance in the Settings page, as the C# one.
ui-settings-terminal = Terminal Appearance
ui-settings-color-scheme = Color scheme
ui-settings-minimum-contrast = Minimum contrast
ui-settings-minimum-contrast-off = Off
ui-settings-minimum-contrast-low = 3:1 (large text)
ui-settings-minimum-contrast-standard = 4.5:1
ui-settings-minimum-contrast-high = 7:1 (strict)
ui-settings-lines-unit = lines
ui-settings-terminal-scrollback = Scrollback buffer
ui-settings-terminal-scrollback-hint = Memory is used by each tab as its history fills: for a terminal 200 columns wide, up to about 48 MB at 10,000 lines and 480 MB at 100,000.
ui-settings-terminal-scrollback-refused = Terminal scrollback must be between { $min } and { $max } lines.
ui-settings-terminal-osc52-write = Let terminal programs write to the clipboard (OSC 52)
ui-settings-terminal-osc52-write-hint = A program in a terminal, on a server included, can then replace what you are about to paste. Reading the clipboard stays blocked.
ui-settings-terminal-copy-on-select = Copy text as soon as it is selected
ui-settings-terminal-copy-on-select-hint = When off, right-click or Ctrl+C copies your visible selection (not a search match), then drops it. Without one, right-click pastes and Ctrl+C reaches the shell.

## Terminal highlight rules in the Settings page, as the C# "Highlight rules" of its Terminal card.
ui-settings-terminal-highlights = Highlight log keywords in terminals
ui-settings-terminal-highlights-hint = Draws the text that matches a rule below in the rule's colour. Only what is shown changes: the session, its transcript and what you copy keep the text as it was sent. Full-screen programs are left as they draw themselves.
ui-terminal-highlight-title = Highlight rules
ui-terminal-highlight-description = When several rules match a stretch of text, the match that starts first wins, and on a tie the rule higher in the list. At most { $max } rules; each pattern is a regular expression, matched in one line of the screen at a time.
ui-terminal-highlight-name = Name
ui-terminal-highlight-pattern = Pattern (regular expression)
ui-terminal-highlight-add = Add rule
ui-terminal-highlight-remove = Remove
ui-terminal-highlight-up = Up
ui-terminal-highlight-down = Down
ui-terminal-highlight-reset = Reset to default rules
ui-terminal-highlight-max-rules = At most { $max } highlight rules.
ui-terminal-highlight-pattern-required = Pattern is required.
ui-terminal-highlight-pattern-too-long = Pattern must be at most { $max } characters.
ui-terminal-highlight-pattern-invalid = Invalid pattern: { $reason }
ui-terminal-highlight-name-too-long = Name must be at most { $max } characters.
ui-terminal-highlight-color-red = Red
ui-terminal-highlight-color-yellow = Yellow
ui-terminal-highlight-color-green = Green
ui-terminal-highlight-color-cyan = Cyan
ui-terminal-highlight-color-magenta = Magenta
ui-terminal-highlight-color-blue = Blue
ui-settings-appearance = Appearance
ui-vault-problem-locked-out = Too many incorrect attempts. Try again in { $minutes ->
    [one] { $minutes } minute.
   *[other] { $minutes } minutes.
}
ui-settings-language = Language
# Each language in its own name, whatever the language shown, as the C# list.
ui-settings-language-en = English
ui-settings-language-fr = Français
ui-settings-language-es = Español
# The window's theme and accent, as the C# lists them: the theme names are not translated.
ui-settings-theme = Theme
ui-theme-dracula = Dracula
ui-theme-drakul = Drakul
ui-theme-striga = Striga
ui-theme-cinder = Cinder
ui-theme-bracken = Bracken
ui-theme-tarn = Tarn
ui-theme-mortis = Mortis
ui-theme-slate = Slate
ui-theme-magellan = Magellan
ui-theme-voivode = Voivode
ui-theme-carmilla = Carmilla
ui-theme-whitby = Whitby
ui-theme-vesper = Vesper
ui-theme-parchment = Parchment
ui-theme-folio = Folio
ui-theme-wormwood = Wormwood
ui-theme-sconce = Sconce
ui-theme-high-contrast = High contrast
ui-settings-accent = Accent
ui-accent-default = Default
ui-accent-blue = Blue
ui-accent-cyan = Cyan
ui-accent-green = Green
ui-accent-orange = Orange
ui-accent-pink = Pink
ui-accent-purple = Purple
ui-accent-red = Red
ui-accent-yellow = Yellow
ui-settings-font-size = Font size
ui-settings-font-size-unit = px
ui-settings-font-size-refused = Terminal font size must be between { $min } and { $max }.
ui-settings-font-family = Font family
ui-settings-font-family-missing = { $family } is not installed on this computer: the terminal uses { $fallback }.
ui-scheme-default = Default
ui-scheme-dracula = Dracula
ui-scheme-solarized-dark = Solarized Dark
ui-scheme-monokai = Monokai
ui-scheme-nord = Nord

## Session transcripts, as the C# session log.
ui-tab-menu-start-transcript = Start Transcript
ui-tab-menu-stop-transcript = Stop Transcript
ui-tab-recording = REC
ui-tab-recording-tooltip = Session output is being recorded
ui-status-transcript-started = Transcript started: { $path }
ui-status-transcript-stopped = Transcript stopped
ui-status-transcript-failed = The transcript could not be written and stopped: { $reason }
ui-transcript-header = ===== Session started { $started } | { $protocol } | host { $host } | { $title } =====
ui-transcript-footer = ===== Session ended { $ended } | duration { $duration } =====

## Session recording (.cast), as the C# asciinema recorder.
ui-tab-menu-start-cast = Record session (.cast)
ui-tab-menu-stop-cast = Stop recording and export...
ui-tab-menu-stop-cast-capped = Recording stopped at its size limit: export...
ui-tab-menu-export-cast = Export the last recording...
ui-cast-export-title = Mask secrets in .cast recording?
ui-cast-export-message = Export the asciinema (.cast) recording with detected secrets (tokens, passwords, private keys) masked, or unmasked? Cancel or Esc discards the recording without exporting it.
ui-cast-export-message-kept = Export the last asciinema (.cast) recording with detected secrets (tokens, passwords, private keys) masked, or unmasked? Cancel or Esc keeps the recording so it can be exported later.
ui-cast-export-best-effort = What you type is not recorded as such, but everything the shell displays is, including what it echoes of your typing. Masking is best effort and works on the raw output: a secret of a shape no rule knows, or cut by display control codes, is not masked. Read a masked file before you share it.
ui-cast-export-truncated = The recording reached its size limit and stops at that point.
ui-cast-export-working = Preparing the recording...
ui-cast-export-mask = Mask secrets
ui-cast-export-unmasked = Export unmasked
ui-cast-export-save-title = Save the recording
ui-cast-export-filter = asciinema v2 (*.cast)
ui-status-cast-started = Recording the session (.cast)...
ui-status-cast-empty = The recording was empty, so it was not kept.
ui-status-cast-kept = The recording of { $name } was kept. Use "Export the last recording" in a tab's menu.
ui-status-cast-cap = The recording reached its size limit and takes nothing more. Stop it to export what it holds.
ui-status-cast-saved = Recording saved to { $path } ({ $events ->
    [one] { $events } event
   *[other] { $events } events
}).
ui-status-cast-cancelled = Export cancelled; the last recording is still kept.
ui-status-cast-refused = Export refused: the masking rule "{ $rule }" took too long. Nothing was written and the recording is kept.
ui-status-cast-too-large = The recording is too long to be masked, so nothing was written. It is kept: export it unmasked if you accept that.
ui-status-cast-failed = The recording could not be saved: { $reason }. It is kept.
ui-status-cast-not-prepared = The recording could not be prepared. It is kept.
ui-transcript-dropped = [... { $count } characters of output not recorded: the log folder could not be written ...]
ui-settings-session-logging = Session Logging
ui-settings-session-logging-record = Record session transcripts (what each terminal shows, typed input included)
ui-settings-session-logging-warning = Transcripts keep what you type as well as what is shown, including passwords or tokens echoed to the terminal. Keep the log folder private.
ui-settings-ssh-auto-reconnect = SSH auto-reconnect
ui-settings-ssh-auto-reconnect-description = Automatically retry an SSH session that disconnects unexpectedly. Disabled by default.
ui-settings-ssh-auto-reconnect-enable = Enable bounded auto-reconnect
ui-settings-ssh-auto-reconnect-attempts = Max attempts before falling back to manual reconnect
ui-settings-ssh-session = Session
ui-settings-sftp = SFTP browser
ui-settings-sftp-browser-enabled = Enable integrated SFTP browser
ui-settings-sftp-auto-open = Auto-open SFTP panel on SSH connection
ui-settings-sftp-follow = SFTP follows SSH working directory
ui-settings-dock-local-browser = Dock a file browser beside local shells
ui-settings-local-follow = Local file browser follows the shell's working directory
ui-settings-sftp-companion-width = SFTP panel width
ui-settings-sftp-companion-width-hint = Share of the session area the SFTP panel takes beside an SSH shell. Applies to panels opened after the change; editable when the SFTP browser and its auto-open are on.
ui-settings-sftp-companion-width-refused = The SFTP panel width must be between { $min } and { $max } percent.
ui-settings-percent-unit = %
ui-settings-ssh-keep-alive-interval = SSH keep-alive interval
ui-settings-ssh-keep-alive-hint = How often Heimdall sends SSH protocol keep-alives on sessions, SFTP, tunnels and gateways, so an idle connection is not dropped by a firewall or the server. Applies to connections opened after the change.
ui-settings-ssh-keep-alive-refused = SSH keep-alive interval must be between { $min } and { $max } seconds.
ui-settings-ssh-tmout-reset-interval = TMOUT reset interval (0 = off)
ui-settings-ssh-tmout-reset-refused = SSH TMOUT reset interval must be between { $min } and { $max } seconds.
ui-settings-anti-idle-interval = Anti-idle interval (0 = off)
ui-settings-anti-idle-unit = s
ui-settings-anti-idle-refused = Anti-idle interval must be 0, or between { $min } and { $max } seconds.
ui-settings-session-log-directory = Session log directory:
ui-settings-session-log-directory-hint = Directory for session log files, relative to the settings folder unless absolute. Press Enter to apply.
ui-settings-browse-log-directory-title = Select Session Log Directory
ui-settings-session-log-retention = Delete transcripts older than
ui-settings-days-unit = days
ui-settings-minutes-unit = min
ui-settings-session-log-retention-hint = 0 keeps every transcript. Only session transcripts are deleted; the event and file-operation logs are kept.
ui-settings-session-log-retention-refused = Transcript retention must be 0 (keep all) or between { $min } and { $max } days.

## Broadcast input, as the C# one.
ui-broadcast-button = BROADCAST
ui-broadcast-toggle-tooltip = Toggle Broadcast Mode (send to all terminals), Ctrl+Alt+B
ui-broadcast-on = Broadcast mode ON - { $scope }
ui-broadcast-off = Broadcast mode OFF
ui-broadcast-scope-current = Current tab
ui-broadcast-scope-all = All tabs
ui-broadcast-scope-selected = Selected tabs ({ $count })
ui-broadcast-scope-status = Broadcast scope: { $scope }
ui-broadcast-scope-tooltip = Broadcast scope (click to switch between the current tab, all tabs and the tabs marked)
ui-broadcast-target-on = ◉
ui-broadcast-target-off = ○
ui-broadcast-target-tooltip = Send broadcast input to this session (broadcast target)
ui-dialog-broadcast-title = Broadcast to all tabs?
ui-dialog-broadcast-body = Input you type will be sent to terminal panes in every open tab, including tabs running in the background. Continue?
ui-dialog-broadcast-confirm = Broadcast
ui-dialog-session-logging-title = Record session transcripts?
ui-dialog-session-logging-body = Every terminal session will be written to a file: what you type as well as what is shown, including passwords or tokens echoed to the terminal. Turn it on?
ui-dialog-session-logging-confirm = Turn on

## The Files tab's path bar, as the C# one.
ui-files-go-tooltip = Navigate to path

## The Files tab's columns, as the C# ones.
ui-files-column-name = Name
ui-files-column-size = Size
ui-files-column-modified = Modified
ui-files-column-permissions = Permissions
ui-files-column-owner = Owner
ui-files-sorted-ascending = { $column } ▲
ui-files-sorted-descending = { $column } ▼

## The menu of an entry of the Files tab, as the C# one.
ui-files-menu-open = Open
ui-files-menu-download = Download
ui-files-menu-upload = Upload
ui-files-menu-rename = Rename
ui-files-menu-delete = Delete
ui-files-menu-copy-path = Copy path
ui-files-menu-new-folder = New Folder
ui-files-menu-refresh = Refresh

## Permissions and properties of a server's entry, as the C# Files tab.
ui-files-menu-permissions = Change permissions...
ui-files-menu-properties = Properties
ui-dialog-permissions-title = Change Permissions
ui-dialog-permissions-label = Permissions (octal, e.g. 755):
ui-dialog-permissions-placeholder = 755
ui-dialog-permissions-confirm = Apply
ui-files-error-invalid-permissions = Permissions are one to four octal digits, such as 755 or 4755.
ui-files-properties-title = Properties - { $name }
ui-files-properties-name = Name:
ui-files-properties-type = Type:
ui-files-properties-size = Size:
ui-files-properties-modified = Modified:
ui-files-properties-permissions = Permissions:
ui-files-properties-owner = Owner:
ui-files-properties-group = Group:
ui-files-properties-path = Path:
ui-files-properties-created = Created:
ui-files-properties-accessed = Accessed:
ui-files-properties-attributes = Attributes:
ui-files-properties-link-target = Link target:
ui-files-attribute-read-only = Read-only
ui-files-attribute-hidden = Hidden
ui-files-attribute-normal = Normal
ui-files-type-file = File
ui-files-type-directory = Directory
ui-files-type-link = Symbolic link
ui-files-type-other = Unknown type

## Several entries of the Files tab selected together, as the C# tab.
ui-files-selected-count = { $count } selected
ui-dialog-delete-many-body = Delete { $count } items? Folders are deleted with everything they contain. This cannot be undone.

## Bookmarks of the server's folders, as the C# Files tab.
ui-files-bookmark-button = Bookmark this path
ui-files-bookmarks-empty = No bookmarks saved
ui-files-bookmark-added = Bookmark added: { $path }
ui-files-bookmark-not-saved = The bookmarks file could not be written, so the bookmark change was not saved.

## Narrowing a Files pane down, as the C# tab.
ui-files-filter-placeholder = Filter files...
ui-files-hidden-toggle = .*
ui-files-hidden-tooltip = Show hidden files
ui-files-local-toggle = Local files
ui-files-local-toggle-tooltip = Show this computer's files beside the server's
ui-files-sudo-toggle = sudo
ui-files-sudo-tooltip = Browse as root (sudo)
ui-files-follow-toggle = cwd
ui-files-follow-tooltip = Follow the SSH terminal directory
ui-files-follow-local-tooltip = Follow the terminal directory
ui-files-sudo-on = Sudo mode enabled - browsing as root
ui-files-sudo-off = Sudo mode disabled
ui-files-item-count = { $count ->
    [one] { $count } item
   *[other] { $count } items
}
ui-files-item-count-filtered = { $count ->
    [one] { $shown }/{ $count } item
   *[other] { $shown }/{ $count } items
}
ui-files-hidden-unsafe = { $count ->
    [one] { $count } entry hidden: its name is not safe to use here
   *[other] { $count } entries hidden: their names are not safe to use here
}
ui-files-hidden-unsafe-terminal = { $count ->
    [one] { $count } entry hidden: its name is not safe to use here; use the terminal
   *[other] { $count } entries hidden: their names are not safe to use here; use the terminal
}
ui-files-unread-lines = { $count ->
    [one] { $count } line of the listing could not be read
   *[other] { $count } lines of the listing could not be read
}

## Files dragged from Explorer over a Files tab, as the C# `DescribeExternalDrop`.
ui-files-drop-items = { $count ->
    [one] { $count } item
   *[other] { $count } items
}
ui-files-drop-overlay-target = Upload { $items } to { $folder }
ui-files-drop-overlay-queued = Add { $items } to the queue for { $folder }

## Files dropped on a SSH terminal, uploaded by SFTP.
ui-terminal-drop-title = Upload files via SFTP
ui-terminal-drop-body = Upload { $items } ({ $names }) to remote directory { $folder }?
ui-terminal-drop-no-profile = Cannot upload dropped files: no SSH profile found for this session.
ui-terminal-drop-lost = Upload cancelled: the session is no longer connected.
ui-terminal-drop-locked = Upload cancelled: the workspace was locked.
ui-save-dropped-by-lock = The workspace was locked: nothing was saved. Save again.
ui-terminal-drop-tab-closed = Upload cancelled: the Files tab was closed.
ui-terminal-drop-no-user = Cannot upload dropped files: the SSH profile has no user name.
ui-terminal-drop-profile-changed = Cannot upload dropped files: the SSH profile changed since this session was opened.
ui-terminal-drop-connect-failed = Upload cancelled: could not connect to the server.

## The keys trusted for servers, on the Settings page, as the C# Host keys and Certificates pages.
ui-trusted-host-keys-title = Trusted host keys
ui-trusted-host-keys-hint = Review the SSH host keys Heimdall trusts for future connections.
ui-settings-sync-known-hosts = Import the OpenSSH known_hosts file at startup
ui-settings-sync-known-hosts-hint = Each time Heimdall starts, host keys from your user's .ssh/known_hosts are added to this list. A key that differs from one already trusted here is not replaced.
ui-trusted-host-keys-search = Search trusted hosts
ui-trusted-host-keys-host = Host:Port
ui-trusted-host-keys-algorithm = Algorithm
ui-trusted-host-keys-fingerprint = Fingerprint
ui-trusted-host-keys-source = Source
ui-trusted-host-keys-first-seen = First seen
ui-trusted-host-keys-last-seen = Last seen
ui-trusted-host-keys-source-user = User confirmed
ui-trusted-host-keys-source-imported = Imported known_hosts
ui-trusted-host-keys-source-unknown = Unknown
ui-trusted-host-keys-date-unknown = Unknown
ui-trusted-host-keys-details = Details
ui-trusted-host-keys-copy = Copy fingerprint
ui-trusted-host-keys-remove = Remove
ui-trusted-host-keys-empty-title = No trusted host keys
ui-trusted-host-keys-empty-body = Connect to a server first: its key is asked about, then listed here.
ui-trusted-host-key-details-title = Trusted host key details
ui-trusted-host-key-details-public-key = Public key blob
ui-trusted-host-key-details-public-key-unavailable = (not available - reconnect to capture)
ui-trusted-host-key-details-close = Close
ui-trusted-certificates-title = Trusted RDP certificates
ui-trusted-certificates-hint = Certificates you accepted for a remote desktop, kept across restarts. Forgetting one removes that certificate from the trust list of its server.
ui-trusted-certificates-search = Search by server or fingerprint
ui-trusted-certificates-server = Server
ui-trusted-certificates-fingerprint = Fingerprint
ui-trusted-certificates-thumbprint = Certificate: { $thumbprint }
ui-trusted-certificates-subject = Subject
ui-trusted-certificates-issuer = Issuer
ui-trusted-certificates-trusted = Trusted since
ui-trusted-certificates-forget = Forget
ui-trusted-certificates-forget-server = Forget server
ui-trusted-certificates-empty-title = No trusted RDP certificates
ui-trusted-certificates-empty-body = Certificates you accept when connecting to a remote desktop are listed here, and can be revoked from here.
ui-trusted-ftps-certificates-title = Trusted FTPS certificates
ui-trusted-ftps-certificates-hint = Certificates you accepted for an FTPS server, kept across restarts. Forgetting one removes that certificate from the trust list of its server.
ui-trusted-ftps-certificates-empty-title = No trusted FTPS certificates
ui-trusted-ftps-certificates-empty-body = Certificates you accept when connecting to an FTPS server are listed here, and can be revoked from here.
ui-trusted-vnc-certificates-title = Trusted VNC certificates
ui-trusted-vnc-certificates-hint = Certificates you accepted for a VNC server encrypting with TLS, kept across restarts. While one is trusted, its server must keep using TLS. Forgetting one removes that certificate from the trust list of its server.
ui-trusted-vnc-certificates-empty-title = No trusted VNC certificates
ui-trusted-vnc-certificates-empty-body = Certificates you accept when connecting to a VNC server over TLS are listed here, and can be revoked from here.
ui-trusted-keys-unreadable = The trusted keys could not all be read: { $detail }
ui-trust-rules-title = Certificate authorities and revoked keys
ui-trust-rules-hint = An authority vouches for servers, so you are not asked about each one. A revoked key is refused for the servers named.
ui-trust-rules-authority = Certificate authority for { $servers }
ui-trust-rules-revoked = Revoked key for { $servers }
ui-trust-rules-every-server = every server (*)
ui-trust-rules-hidden-server = one server, its name is hidden in the file
ui-trust-rules-authority-also-revoked = Its key is also revoked: it is not trusted for the servers that revocation names.
ui-trust-rules-more = { $count ->
    [one] { $count } more revoked key
   *[other] { $count } more revoked keys
}
ui-trust-rules-empty-title = No authority is trusted and no key is revoked
ui-trust-rules-empty-body = Most people need none: if your company signs its servers' keys, import the known_hosts file it gave you, the one with a line starting with @cert-authority.
ui-trust-rules-authorities-not-imported = { $count ->
    [one] ~/.ssh/known_hosts names { $count } certificate authority that was not imported. To review it, use "Import known_hosts" and pick that file.
   *[other] ~/.ssh/known_hosts names { $count } certificate authorities that were not imported. To review them, use "Import known_hosts" and pick that file.
}
ui-dialog-remove-authority-title = Stop trusting this authority?
ui-dialog-remove-revocation-title = Stop refusing this key?
ui-dialog-remove-authority-body = Heimdall will check each server's own key again, and ask you about those it does not know. Open sessions stay open.
ui-dialog-remove-authority-servers = It vouches for these servers:
ui-dialog-remove-authority-still = Another rule still trusts this authority for { $servers }.
ui-dialog-remove-revocation-body = A server using this key can be trusted again, without a question if its key is still in your list.
ui-dialog-remove-revocation-servers = It was marked as unsafe for these servers:
ui-dialog-remove-rule-every-server = This rule covers every server.
ui-dialog-remove-fingerprint = Fingerprint: { $fingerprint }
ui-dialog-remove-revocation-authority = The certificate authority with the same key will be trusted again.
ui-dialog-remove-revocation-returns = If the line is still in ~/.ssh/known_hosts, this rule comes back at the next start: delete it there too.
ui-dialog-forget-host-key-title = Remove trusted host key
ui-dialog-forget-host-key-body = Remove the trusted host key for { $server }?
ui-dialog-forget-host-key-fingerprint = Fingerprint: { $fingerprint }
ui-dialog-forget-host-key-consequence = Removing this trusted host key will require re-verification on the next connection to { $server }.
ui-dialog-forget-host-key-confirm = Remove
ui-dialog-forget-certificate-title = Forget this certificate?
ui-dialog-forget-certificate-body = Heimdall will forget the certificate { $fingerprint } for { $server }. Only that certificate is affected; any other certificate trusted for the same server stays trusted.
ui-dialog-forget-certificate-keep = Keep
ui-dialog-forget-certificate-confirm = Forget
ui-dialog-forget-server-certificates-title = Forget this server's certificates?
ui-dialog-forget-server-certificates-body = { $count ->
    [one] Heimdall will forget the { $count } certificate trusted for { $server }. The next connection to it asks again.
   *[other] Heimdall will forget the { $count } certificates trusted for { $server }. The next connection to it asks again.
}
ui-status-fingerprint-copied = Copied full fingerprint for { $server }.
ui-status-host-key-removed = Removed trusted host key for { $server }.
ui-status-certificate-forgotten = Certificate forgotten for { $server }.
ui-status-server-certificates-forgotten = Every certificate forgotten for { $server }.

## Tunnels opened by hand, as the C# "New tunnel" dialog and tunnels panel say them.
ui-tunnel-new-title = New tunnel
ui-tunnel-new-description = Create a session-scoped local port forward through one of your configured SSH gateways.
ui-tunnel-gateway-label = Gateway
ui-tunnel-remote-host-label = Remote host
ui-tunnel-remote-port-label = Remote port
ui-tunnel-local-port-label = Local port
ui-tunnel-label-label = Label (optional)
ui-tunnel-open-button = Open tunnel
ui-tunnel-no-gateways = No SSH gateway configured. Add one in Settings before creating a tunnel.
ui-tunnel-problem-gateway = Gateway is required.
ui-tunnel-problem-remote-host = Remote host is required.
ui-tunnel-problem-remote-host-invalid = Remote host must be a host name or an IP address, without a port.
ui-tunnel-problem-remote-port = Remote port must be between { $min } and { $max }.
ui-tunnel-problem-local-port = Local port must be between { $min } and { $max }.
ui-tunnel-problem-local-port-in-use = Local port { $port } is already in use by an active tunnel.
ui-tunnel-problem-remote-port-in-use = Remote port { $port } is already in use by an active tunnel.
ui-tunnel-opened = Tunnel opened on local port { $port } → { $host }:{ $remote }.
ui-tunnel-proxy-opened = SOCKS5 proxy opened on 127.0.0.1:{ $port }
ui-tunnel-remote-opened = Reverse tunnel opened: remote:{ $remote } → 127.0.0.1:{ $local }
ui-tunnel-failed = Tunnel creation failed: { $reason }
ui-tunnel-closed = Tunnel on port { $port } closed.
ui-tunnels-all-closed = All tunnels closed.
ui-tunnel-port-copied = Port { $port } copied to clipboard.
ui-tunnel-closed-reason = { $closed } ({ $reason })
ui-tunnel-auto-reconnect-label = Reconnect automatically
ui-tunnel-auto-reconnect-hint = { $attempts ->
    [one] If the connection drops, the tunnel opens again by itself: { $first } s before the first attempt, { $attempts } attempt at most. Not saved: it applies to this tunnel only.
   *[other] If the connection drops, the tunnel opens again by itself: { $first } s before the first attempt, up to { $last } s between later ones, { $attempts } attempts at most. Not saved: it applies to this tunnel only.
}
ui-tunnel-reconnected = Tunnel on port { $port } is open again.
ui-tunnel-reconnect-stopped = Tunnel on port { $port } will not reconnect by itself: { $reason }
ui-tunnel-reconnect-exhausted = { $attempts ->
    [one] Tunnel on port { $port } could not be opened again after { $attempts } attempt.
   *[other] Tunnel on port { $port } could not be opened again after { $attempts } attempts.
}
ui-tunnel-reconnect-host-key = Tunnel on port { $port }: auto-reconnect stopped, the gateway's host key is not trusted. Open the tunnel again by hand to review it.
ui-tunnel-reconnect-needs-sign-in = Tunnel on port { $port }: auto-reconnect stopped, the gateway needs a sign-in that is not saved. Open the tunnel again by hand.
ui-error-local-port-unavailable = Local port { $port } is already in use, or reserved by the system.

## The tunnels panel and its status-bar button, as the C# ones.
ui-tunnels-header = Tunnels ({ $count })
ui-tunnels-close-all = Close All
ui-tunnels-close-selected = Close Selected
ui-tunnels-close-selected-tooltip = Close selected tunnel
ui-tunnels-new = + New
ui-tunnels-collapse-tooltip = Collapse tunnel panel
ui-tunnels-toggle-tooltip = Toggle tunnel panel
ui-tunnels-column-gateway = Gateway
ui-tunnels-column-label = Label
ui-tunnels-column-local = Local
ui-tunnels-column-remote = Remote
ui-tunnels-column-port = Port
ui-tunnels-close-tooltip = Close tunnel
ui-tunnels-menu-close = Close Tunnel
ui-tunnels-menu-copy-port = Copy Local Port
ui-tunnels-menu-close-all = Close All Tunnels
ui-tunnels-empty = No active tunnels
ui-tunnels-count =
    { $count ->
        [one] { $count } tunnel
       *[other] { $count } tunnels
    }
ui-tunnels-collapse-button = ▼

## Port forwards added to a live SSH session, as the C# "Add session port forward" says them.
ui-forward-title = Session port forwards
ui-forward-description = Attach a new -L, -D or -R forward directly to this active SSH session without reconnecting.
ui-forward-toggle = Port forwards ({ $count })
ui-forward-toggle-tooltip = Show or hide the port forwards of this session
ui-forward-mode-local = Local forward (-L)
ui-forward-mode-socks = Dynamic SOCKS5 proxy (-D)
ui-forward-mode-remote = Remote / Reverse (-R)
ui-forward-local-port-label = Local port
ui-forward-socks-port-label = SOCKS5 port
ui-forward-remote-host-label = Remote host
ui-forward-remote-port-label = Remote port
ui-forward-remote-target-port-label = Local target port
ui-forward-remote-bind-port-label = Remote bind port
ui-forward-gateway-ports-hint = Heimdall asks the server to listen on 127.0.0.1 only. With GatewayPorts yes the server listens on every interface instead; clientspecified honours the loopback request.
ui-forward-label-label = Label (optional)
ui-forward-loopback-note = Local listeners are restricted to loopback (127.0.0.1) for security.
ui-forward-add-button = Add forward
ui-forward-close-tooltip = Close this forward
ui-forward-empty = No port forward on this session.
ui-forward-opening = Opening...
ui-forward-row-local = { $bind }:{ $port } → { $host }:{ $remote }
ui-forward-row-socks = SOCKS5 proxy on { $bind }:{ $port }
ui-forward-row-remote = Server port { $remote } → { $bind }:{ $port }
ui-forward-lifetime = Forwards close when this session closes or reconnects.
ui-forward-session-closed = This session is closed: its port forwards are closed.
ui-forward-problem-port = Port must be a number between { $min } and { $max }.
ui-forward-problem-host = Enter a valid remote hostname or IP address.
ui-forward-problem-port-in-use = Local port { $port } is already used by a forward of this session.
ui-forward-problem-not-connected = SSH session is not connected.
ui-forward-failed = Port forward failed: { $reason }
ui-forward-tunnels-title = Session port forwards ({ $count })
ui-forward-kind-local = -L
ui-forward-kind-socks = -D
ui-forward-kind-remote = -R
ui-forward-status-opened = Session port forward active on port { $port }
ui-forward-status-closed = Session port forward closed (port { $port })
ui-forward-save-to-profile = Save as preset / profile
ui-forward-status-saved = Port forward saved to server profile '{ $name }'.
ui-forward-status-save-unavailable = This tunnel cannot be saved as a preset or local profile forward.

## An SSH key file not there, and what the agents offered a gateway that refused, as the C# says them.
ui-error-key-not-found = SSH key file not found: { $path }
ui-error-auth-agent-none = No SSH agent key was offered to this gateway.
ui-error-auth-agent-one = One SSH agent key was offered to this gateway and refused.
ui-error-auth-agent-many = { $count } SSH agent keys were offered to this gateway; none was accepted.
ui-error-auth-with-agent = { $refused } { $agent }
ui-error-too-many-auth = Too many authentication failures: the server closed the connection before a method it accepts was tried. Each refused key or password counts against its limit (MaxAuthTries).
ui-error-too-many-auth-agent = { $count ->
    [one] Too many authentication failures: { $count } SSH agent key was offered and refused, counting against the server's limit (MaxAuthTries). Give the session its own key file, or raise MaxAuthTries on the server.
   *[other] Too many authentication failures: { $count } SSH agent keys were offered and refused, each counting against the server's limit (MaxAuthTries). Give the session its own key file, or raise MaxAuthTries on the server.
}
ui-error-too-many-auth-at-gateway = At a gateway on the way: { $reason }
ui-error-agent-key-not-loaded = The SSH agent key { $fingerprint } is not loaded in any agent. This session uses only that key, so no other agent key was tried. Load it in the agent, or choose another key in the settings of the session or gateway, then connect again.
ui-error-agent-key-not-loaded-at-gateway = At a gateway on the way: { $reason }

## "Test address" in the profile form, as the C# dialog says it.
ui-address-test-button = Test address
ui-address-test-hint = Checks that the address and port answer. Does not check your username or password.
ui-address-test-running = Testing the address...
ui-address-test-success = Address answers: { $address } ({ $millis } ms). Credentials were not checked.
ui-address-test-success-ssh = Address answers and an SSH server replied: { $banner }. Credentials were not checked.
ui-address-test-failure = The address did not answer: { $reason }
ui-address-test-direct-scope = Tested directly from this computer, not through { $gateway }.
ui-address-test-cancel = Cancel
ui-address-test-dns-timeout = DNS lookup timed out.
ui-address-test-dns-failed = DNS lookup failed: { $reason }
ui-address-test-dns-no-results = DNS lookup returned no addresses.
ui-address-test-tcp-timeout = TCP connect timed out (host: { $address }). The host may be off, unreachable, or the port may be blocked.
ui-address-test-tcp-failed = Could not connect to { $address }: { $reason }
ui-address-test-cancelled = Test cancelled.
ui-address-test-scoped = { $verdict } { $scope }

## The gateway dialog's "Test route", as the C# card.
ui-route-test-title = Test and understand this route
ui-route-test-workstation = This workstation
ui-route-test-target-host = Optional destination host (leave empty to test gateways only)
ui-route-test-target-port = Destination TCP port
ui-route-test-test = Test route
ui-route-test-stop = Stop test
ui-route-test-copy = Copy diagnostic report
ui-route-test-running = Testing the route. Results appear after each step.
ui-route-test-hop-step = Gateway { $number }: SSH connection and authentication
ui-route-test-target-step = Destination TCP access
ui-route-test-passed = Passed
ui-route-test-trust-required = Not tested: no trusted host key. Verify and register it in SSH trusted keys first.
ui-route-test-trust-changed = Host key differs. Verify the server identity before updating SSH trusted keys.
ui-route-test-trust-revoked = A trusted host key of this server is revoked. It is not dialled.
ui-route-test-trust-policy = Not tested: the trust rules file known_hosts.policy next to the SSH trusted keys cannot be read or is not valid. Repair or remove it first.
ui-route-test-network = Connection unavailable. Check the host, port, VPN and firewall.
ui-route-test-forwarding = Destination access was not confirmed. Check the address, port and TCP forwarding permissions on the gateway.
ui-route-test-cancelled = Cancelled.
ui-route-test-interactive = Interactive authentication is required. Use an interactive SSH connection to investigate the required method.
ui-route-test-auth = Authentication failed. Check the account, key, passphrase and SSH agent.
ui-route-test-crypto-policy = The SSH crypto policy refuses this gateway. Connect to it to see why.
ui-route-test-unavailable = Diagnostic unavailable or unclassified failure. Check configuration and authentication prerequisites.
ui-route-test-invalid-route = Invalid route: check missing parents, cycles and the maximum chain depth.
ui-route-test-invalid-target = Enter a valid destination hostname or IP address and a TCP port from 1 to 65535.
ui-route-test-report-header = Heimdall SSH route diagnostic (anonymized: no hostnames, accounts, key paths or raw errors)
ui-route-test-tcp-only = The destination step checks TCP access only. It does not validate the application protocol or a login on the destination.
ui-route-test-no-target = No destination specified. Only gateway SSH connections were tested.
ui-route-test-hop = { $name } ({ $host }:{ $port })
ui-route-test-step-line = { $step }: { $outcome } ({ $millis } ms)
ui-route-test-hint = Tests the current form without saving it. Uses trusted host keys only. Existing sessions stay open.
ui-route-test-timeout = Timed out. Check VPN, routing and firewall.
ui-route-test-separator = {" "}→{" "}

## "Test reachability" in a profile's menu, as the C# tree says it in the status bar.
ui-tree-test-reachability = Test reachability
ui-status-reachability-testing = Testing { $host }:{ $port } ...
ui-status-reachability-proxy = This server goes out through an outbound proxy: a test from this computer would not go through it.
ui-status-reachability-success = { $host }:{ $port } reachable in { $millis } ms
ui-status-reachability-failed = { $host }:{ $port } unreachable: { $reason }

## An RDP tab's "Resolution" menu, as the C# one.
ui-resolution-menu = Resolution
ui-resolution-active-mode = Active mode
ui-resolution-header = { $label }: { $mode }
ui-resolution-header-size = { $label }: { $mode } ({ $width }x{ $height })
ui-resolution-mode-fit-window = Fit window
ui-resolution-mode-fixed = Fixed
ui-resolution-match-window = Match window
ui-resolution-custom = Custom...
ui-resolution-skip-stabilization = Skip stabilization
ui-resolution-custom-title = Custom resolution
ui-resolution-custom-prompt = Enter resolution as WIDTHxHEIGHT.
ui-resolution-custom-invalid = Invalid resolution. Use WIDTHxHEIGHT.
ui-resolution-save-default = Save as default for this server
ui-resolution-save-default-done = RDP resolution default saved for this server.
ui-resolution-save-default-unavailable = Cannot save a default resolution for this session.

## The SSH agent chip of the profile form, as the C# one.
ui-agent-chip-off = No SSH agent detected
ui-agent-chip-warn = SSH agent: { $agent } (no keys loaded)
ui-agent-chip-ok = { $count ->
    [one] SSH agent: { $agent } ({ $count } key)
   *[other] SSH agent: { $agent } ({ $count } keys)
}
ui-agent-chip-tooltip = Click to re-scan SSH agents
ui-files-menu-cut = Cut
ui-files-menu-paste = Paste
ui-status-files-cut = { $count ->
    [one] { $count } item cut
   *[other] { $count } items cut
}
ui-status-files-pasted = Paste complete
ui-status-files-pasted-left-out = { $count ->
    [one] Paste complete, { $count } entry left out (a link, a special file or an unusable name)
   *[other] Paste complete, { $count } entries left out (links, special files or unusable names)
}
ui-status-path-copied = Path copied: { $path }
ui-files-menu-copy = Copy
ui-files-menu-duplicate = Duplicate
ui-status-files-copied = { $count ->
    [one] { $count } item copied
   *[other] { $count } items copied
}
ui-status-files-duplicated = Duplicate complete
ui-files-error-copy-refused = Copy refused: this server did not perform the server-side copy, and Heimdall will not fall back to a transfer that could overwrite an existing destination. Copy the file locally, or check that the server allows running cp, ln and mkdir.
ui-files-error-paste-into-itself = Cannot paste { $name } into itself or its own subfolder.
ui-files-error-paste-link = Cannot paste { $name }: links and junctions are not copied through. Paste what they point at instead.
ui-error-key-not-absolute = SSH key path must be absolute: { $path }
ui-error-certificate-not-absolute = The user certificate path must be absolute: { $path }
ui-error-certificate-not-found = The user certificate file was not found: { $path }
ui-error-certificate-not-regular-file = The user certificate path is not a regular file: { $path }
ui-error-certificate-unreadable = The user certificate file { $path } could not be read.
ui-error-certificate-too-large = The user certificate file { $path } is too large to be a certificate.
ui-error-certificate-not-a-certificate = The file { $path } is not an OpenSSH user certificate.
ui-error-certificate-key-mismatch = The user certificate { $path } was issued for another key than the one this session uses.
ui-files-error-changed-on-server = The file changed on the server since it was opened: it was left as it is.
ui-files-error-changed-since-confirmed = It changed on the server since the deletion was confirmed: it was left as it is.
ui-files-error-file-too-large = Files larger than 16 MiB must be downloaded instead.
ui-files-menu-open-in-terminal = Open in terminal
ui-files-menu-open-in-explorer = Open in Explorer
ui-files-menu-run-in-shell = Run in Shell
ui-files-menu-open-with = Open With...
ui-files-menu-open-in-editor = Open in Editor
ui-status-resolution-reconnected = Resolution change required reconnect.
ui-status-stabilization-skipped = Stabilization skipped - dynamic resolution is now active.
ui-status-rdp-compression-off = The server sent compressed data this client could not read: compression is off for this connection.
ui-resolution-mode-smart-sizing = Smart sizing
ui-resolution-tooltip = Change resolution - { $mode }
ui-resolution-tooltip-size = Change resolution - { $mode } ({ $width }x{ $height })
ui-resolution-larger-than-window = Larger than window - image will be scaled.
ui-files-menu-upload-here = Upload here...
ui-files-menu-edit-external = Edit with external editor
ui-status-files-editing = Editing: { $name } - save in your editor to auto-upload
ui-status-files-auto-uploaded = Auto-uploaded: { $name }
ui-status-files-auto-upload-refused = Auto-upload of { $name } was refused and will not be retried until you save again: { $reason }
ui-files-error-working-folder-unprotected = The file was not opened: its local working folder could not be restricted to your account, so its content could have been readable by other users of this computer.
ui-files-error-editor-failed = The external editor could not be started: { $detail }. Check the editor path in Settings.
ui-files-error-editor-runs-files = Launching shell interpreters or script hosts as editors is blocked for security reasons.
ui-files-error-open-failed = Could not open it on this computer: { $detail }
ui-files-error-script-character = This script was not run: its path holds { $character }, which its interpreter would read as more than part of the path. Rename the file or its folder to run it.
ui-files-error-script-not-text = This script was not run: its path is not valid text, which its interpreter could not be handed as it is.
ui-settings-external-editor = External editor
ui-settings-external-editor-path = External editor path
ui-settings-external-editor-hint = Path to text editor for SFTP remote editing (leave empty for system default)
ui-settings-browse-editor-title = Select External Editor
ui-settings-putty-path = PuTTY path (for External SSH mode)
ui-settings-putty-path-hint = Required when SSH mode is set to External. Looked for in the folders of PATH if left blank.
ui-settings-browse-putty-title = Select putty.exe or puttycac.exe
ui-settings-browse-executables = Executables
ui-settings-browse-all-files = All files
ui-settings-ssh-default-mode = Default SSH mode
ui-settings-ssh-default-mode-embedded = Embedded
ui-settings-ssh-default-mode-external = External
ui-settings-ssh-default-mode-hint = Embedded: terminal runs inside Heimdall. External: opens PuTTY in a separate window.
ui-settings-apply-mode-to-all = Apply to all saved sessions
ui-settings-apply-mode-to-all-tooltip = Saves this mode as the default and rewrites it into every saved session of this protocol
ui-settings-x11 = X11 server
ui-settings-x11-server-path = X11 server path
ui-settings-x11-server-path-hint = Leave blank to try VcXsrv, Xming and Cygwin/X where they install, then the folders of PATH.
ui-settings-browse-x11-title = Select X11 Server
ui-settings-x11-auto-start = Auto-start X11 server when needed
ui-settings-citrix = Citrix Workspace
ui-settings-citrix-self-service-path = SelfService.exe path
ui-settings-citrix-self-service-path-hint = Optional. An absolute local path to SelfService.exe, used for launches from the Workspace cache. Leave blank to look where Citrix Workspace installs it.
ui-settings-citrix-cache-directory = SelfService cache folder
ui-settings-citrix-cache-directory-hint = Optional. An absolute local folder the Citrix applications are imported from. Leave blank to use this account's Citrix\SelfService folder.
ui-settings-citrix-cache-store-prefix = Store file-name prefix
ui-settings-citrix-cache-store-prefix-hint = Optional. Only the store files named <prefix>*_Cache.xml are scanned when several stores are present. Letters, digits, space, dot, dash and underscore only.
ui-settings-citrix-ignored = The saved value is not valid and is ignored. Enter a new one or leave this blank.
ui-settings-citrix-refused = Not applied: this value is not valid (an absolute local path of this computer, or a name made of letters, digits, space, dot, dash and underscore). The previous value is kept.
ui-citrix-cache-truncated = { $file }: too many applications, the rest was not read.
ui-citrix-cache-total-cap = Too many applications in all the cache files: the rest was not read.
ui-citrix-cache-duplicates = { $count ->
    [one] { $count } application repeating an earlier Citrix identifier was skipped.
   *[other] { $count } applications repeating an earlier Citrix identifier were skipped.
}
ui-citrix-cache-setting-ignored = The saved setting { $setting } is not valid and was ignored.
ui-dialog-close-edits-body = "{ $name }" has a file open in an external editor. Close the pane anyway? The editor stays open, but nothing will send its next save to the server.
ui-dialog-close-edits-unsent-body = "{ $name }" has a file open in an external editor, and its last save has not been sent to the server. Close the pane anyway? The copy stays in the editor folder and may be deleted when another file is edited; nothing will send it to the server.
ui-files-edits-title = Edited in an external editor
ui-files-edit-watching = Each save in the editor is sent to the server.
ui-files-edit-send-anyway = Send my version
ui-files-edit-open-folder = Open folder
ui-files-edit-stop = Stop editing
ui-files-error-sudo-password-needed = sudo asks for a password on this server.
ui-files-error-sudo-password-rejected = sudo rejected the password.
ui-files-error-sudo-needs-terminal = sudo on this server requires a terminal (requiretty): Heimdall does not give it one, so nothing ran as root. Allow sudo without a terminal for your account, or edit the file in a shell.
ui-files-error-sudo-untrusted = The sudo found on the server is not the system's (not set-user-id root): nothing ran as root.
ui-files-error-sudo-tooling = Privileged transfer refused: the server is missing a tool it needs (GNU coreutils: stat, cp, sync, mv). See the log for the tool named.
ui-files-error-sudo-failed = Sudo authentication failed.
ui-files-error-sudo-not-permitted = This account is not allowed to use sudo on the server.
ui-files-error-sudo-missing = sudo was not found on the server: it is not installed, or not on this account's path.
ui-files-error-sudo-locked-out = The account is locked on the server: no password will help until it is unlocked.
ui-files-error-sudo-protected = Not deleted as root: "/", a top-level system folder, a home folder itself, or a path that is not absolute or goes up with "..".
ui-files-error-sudo-path-link = Nothing ran as root: a symbolic link on the way to this entry is not trusted (it is not owned by root or by you, or its folder can be written by others). Open the folder by its real path instead.
ui-files-error-sudo-hard-link = Nothing ran as root: this file has another hard link, in a folder that other accounts can write to.
ui-files-error-sudo-special-file = Nothing ran as root: this entry is a pipe, a socket or a device, not a file or a folder.
ui-files-error-sudo-mount-point = Not deleted as root: this entry is a mount point, or a folder that holds one.
ui-files-error-sudo-changed-during = Nothing was changed as root: a folder on the way, or the entry itself, was replaced while it was being checked.
ui-files-error-sudo-incomplete = The content reached the server incomplete or with extra data; the file was left as it is.
ui-files-error-sudo-pin-failed = Nothing ran as root on this file: the server would not link it for the check (it may be immutable, or have too many links).
ui-files-menu-paste-explorer = Paste from Explorer
ui-status-explorer-no-files = No files are copied in Explorer.
ui-status-drag-out-several-folders = Not dragged out: the files are not all in the same folder.
ui-status-drag-out-unavailable = Files cannot be dragged out of this window on this system.
ui-status-drag-out-failed = Not dragged out: { $reason }
ui-status-rdp-files-too-many = Files not copied to the server: one copy takes { $count } files and folders at most.
ui-status-rdp-files-too-large = Files not copied to the server: one copy takes { $size } at most.
ui-files-menu-edit-sudo = Edit with sudo
ui-files-edit-save-sudo = Save with sudo
ui-status-files-saved-sudo = Saved via sudo: { $name }
ui-dialog-sudo-title = sudo password
ui-dialog-sudo-body = sudo on this server asks for your password for "{ $name }". It is kept for this tab only, until the tab closes or sudo refuses it.
ui-dialog-sudo-delete-title = Delete as root?
ui-dialog-sudo-delete-body = These items will be deleted as root, a folder with all of its contents. Nothing undoes it.
ui-dialog-sudo-delete-more = and { $count } more
ui-dialog-sudo-delete-confirm = Delete as root
ui-desktop-save-files = Save copied files...
ui-desktop-save-files-tooltip = Save the files copied on the server into a folder of this computer
ui-desktop-saving-files = Saving files: { $saved } of { $total }
ui-desktop-save-files-cancel = Stop
ui-status-rdp-files-saved = Server's files saved: { $count }.
ui-status-rdp-files-save-failed = Server's files not all saved: { $saved } of { $total } saved before it failed.
ui-status-rdp-files-save-cancelled = Saving stopped: { $saved } of { $total } saved.
ui-status-rdp-files-not-saved-too-many = Server's files not saved: one copy takes { $count } files and folders at most.
ui-status-rdp-files-not-saved-too-large = Server's files not saved: one copy takes { $size } at most.
ui-status-rdp-files-not-saved-unknown-size = Server's files not saved: the server did not say their size.
ui-files-menu-edit-integrated = Edit
ui-editor-save = Save
ui-editor-close = Close
ui-editor-overwrite = Overwrite
ui-editor-save-utf8 = Save as UTF-8
ui-editor-reload = Reload
ui-editor-opening = Opening { $name }...
ui-editor-position = Ln { $line }, Col { $column }
ui-editor-lines = { $count ->
    [one] { $count } line
   *[other] { $count } lines
}
ui-editor-plain-text = Plain text
ui-editor-encoding-utf8 = UTF-8
ui-editor-encoding-utf8-bom = UTF-8 with BOM
ui-editor-encoding-utf16le = UTF-16 LE
ui-editor-encoding-utf16be = UTF-16 BE
ui-editor-encoding-utf32le = UTF-32 LE
ui-editor-encoding-utf32be = UTF-32 BE
ui-editor-encoding-latin1 = Latin-1
ui-editor-ending-lf = LF
ui-editor-ending-crlf = CRLF
ui-editor-ending-cr = CR
ui-editor-notice-latin1 = This file is not valid UTF-8 and was opened as Latin-1. Saving writes it back as Latin-1.
ui-editor-notice-saved = Saved.
ui-editor-notice-changed = The file changed on the server since it was opened: not saved. Overwrite it, reload the server's version, or close without saving.
ui-editor-notice-reloaded = { $name } was reloaded from the server. Your unsaved edit was replaced.
ui-editor-notice-reload-failed = The server's file could not be read again: your text is kept as it was. { $reason }
ui-editor-notice-unencodable = Not saved: the character at line { $line }, column { $column } cannot be stored as Latin-1.
ui-editor-notice-utf8-loss = Saving as UTF-8 keeps it, but a program that reads the file as Latin-1 will show its accented characters wrongly.
ui-editor-notice-utf8-refused = It cannot be saved as UTF-8 either: the file also holds characters of another encoding, such as Windows-1252, that would be damaged.
ui-editor-notice-save-running = The save is still running.
ui-editor-notice-session-ended = The session ended: your changes are kept. Reconnect to save them.
ui-editor-notice-failed = Failed to save: { $reason }
ui-editor-notice-no-recovery-copy = Nothing can keep a copy of this unsaved text if Heimdall ends unexpectedly: there is no system credential store and no master password.
ui-editor-notice-recovered = Recovered from a copy kept before Heimdall closed.
ui-editor-notice-recovered-changed = Recovered from a copy kept before Heimdall closed. The server's file changed or was replaced since the copy was made: saving asks before it overwrites it.
ui-dialog-discard-editor-title = Unsaved Changes
ui-dialog-discard-editor-body = File has unsaved changes. Close anyway?
ui-dialog-close-editor-body = The editor on "{ $name }" has unsaved changes. Close and discard them?
ui-dialog-close-tool-body = "{ $name }" has unsaved changes. Save them before closing the tab?
ui-dialog-close-tool-discard = Discard
ui-dialog-unsaved-editors = { $count ->
    [one] { $count } editor holds unsaved changes, which would be lost.
   *[other] { $count } editors hold unsaved changes, which would be lost.
}
ui-files-error-looks-binary = This file looks like a binary file (an archive, an image or a program): download it instead.
ui-files-error-not-text = This file's encoding mark does not match its content: it cannot be opened as text.
ui-files-error-too-large-for-editor = Too large for the integrated editor (over { $size }): use Edit with external editor.
ui-dialog-binary-title = Binary file
ui-dialog-binary-body = "{ $name }" looks like a binary file (an archive, an image or a program) and cannot be shown as text. Download it instead?
ui-dialog-binary-confirm = Download
ui-dialog-open-link-title = Open link
ui-dialog-open-link-body = The text clicked leads to this address, which will open in your browser:
    { $url }
ui-dialog-open-link-confirm = Open
ui-dialog-open-runnable-title = Open a program
ui-dialog-open-runnable-body = This file runs as a program on this computer, with your rights. Open it only if you trust it:
    { $path }
ui-dialog-open-runnable-confirm = Open
ui-tab-menu-show-health = Show server health
ui-tab-menu-hide-health = Hide server health
ui-health-cpu = CPU
ui-health-memory = Memory
ui-health-disk = Disk
ui-health-waiting = Reading...
ui-health-unsupported = Unsupported
ui-health-cpu-value = { $percent }%
ui-health-memory-value = { $used } / { $total } MB
ui-health-disk-value = { $used } / { $total }
ui-find-count = { $index } / { $total }
ui-winrm-diagnostic-logon-failed = The remote host rejected the credentials. Check the user name and password (use the user@domain form for a domain account) and that the account is not locked.
ui-winrm-diagnostic-access-denied = Access denied by the remote host. The account needs the right to use WinRM: ask your administrator to add it to the Remote Management Users group on the host.
ui-winrm-diagnostic-trusted-hosts = WinRM refused the connection because the host is not trusted for this authentication. Use the host DNS name instead of its IP address, use HTTPS, or ask your administrator to add the host to the TrustedHosts list of this computer.
ui-winrm-diagnostic-kerberos-principal = Kerberos authentication failed for this host. Connect with the fully qualified DNS name of the host instead of its IP address or a short alias, and check that the host belongs to your domain.
ui-winrm-diagnostic-session-not-entered = The remote WinRM session could not be opened. Read the PowerShell message above for the cause, then check the host name, the port and the identity of this profile.
ui-profile-winrm-identity-hint = Kerberos or NTLM is negotiated automatically. Kerberos needs the host DNS name, not its IP address. Over HTTP the content is still encrypted by Kerberos or NTLM, but NTLM does not verify the server identity.
ui-profile-winrm-trusted-hosts-hint = Outside a domain, NTLM over HTTP requires the host to be in the TrustedHosts list of this computer, or use HTTPS. Heimdall never edits TrustedHosts.
ui-profile-winrm-https-off-by-gateway = HTTPS was turned off because an SSH gateway is selected: gateway-routed WinRM uses HTTP through the tunnel. Remove the gateway to restore HTTPS.
ui-error-winrm-tls-no-verify = The WinRM TLS connection to '{ $host }' on port { $port } failed even though certificate validation is skipped: the port probably does not answer in TLS. Check that port { $port } is the HTTPS WinRM listener (usually 5986).
ui-files-state-rate = { $progress } - { $rate }/s, { $left } left
ui-files-eta-seconds = { $seconds } s
ui-files-eta-minutes = { $minutes } min { $seconds } s
ui-files-eta-hours = { $hours } h { $minutes } min
ui-files-conflict-replace-if-newer = Replace if newer
ui-files-conflict-incoming = New: { $size }, modified { $modified }
ui-files-conflict-existing = Existing: { $size }, modified { $modified }
ui-files-conflict-newer = The new file is newer.
ui-files-conflict-older = The new file is older.
ui-files-conflict-same-time = Same modification time.
ui-files-conflict-unknown = unknown
ui-settings-ssh-agent-preference = SSH agent preference
ui-settings-ssh-agent-openssh-first = Auto: Windows OpenSSH first
ui-settings-ssh-agent-pageant-first = Auto: Pageant first
ui-settings-ssh-agent-openssh-only = Windows OpenSSH only
ui-settings-ssh-agent-pageant-only = Pageant only
ui-settings-ssh-agent-preference-hint = Controls which loaded SSH agent keys Heimdall tries first. Changes apply to the next connection.
ui-status-screenshot-copied = Screenshot copied to clipboard
ui-status-screenshot-failed = Failed to capture screenshot
ui-status-key-replacement-exit = A key is being removed from a server: Heimdall will close once that has ended.
ui-status-clipboard-busy = The clipboard is in use by another program; try again.
ui-status-secret-copy-failed = Not copied: the clipboard could not take the secret with its protection. Nothing was put on it.
ui-status-keys-sent = { $keys } sent to remote
ui-status-keys-not-sent = Could not send keys to the remote session.
ui-files-state-queued = Queued
ui-files-state-preparing = Preparing transfer...
ui-files-state-scanning = { $count ->
    [one] Scanning folders: { $count } entry found...
   *[other] Scanning folders: { $count } entries found...
}
ui-files-retry-button = Retry
ui-files-clear-finished-button = Clear finished
ui-files-error-interrupted = The transfer stopped unexpectedly.
ui-rdp-session-closed = The Remote Desktop session has ended.
ui-trusted-host-keys-export = Export known_hosts
ui-status-known-hosts-exported = { $count ->
    [one] Exported { $count } key to { $path }.
   *[other] Exported { $count } keys to { $path }.
}
ui-status-known-hosts-export-skipped = { $count ->
    [one] { $count } entry skipped (no public key captured - reconnect to enable export).
   *[other] { $count } entries skipped (no public key captured - reconnect to enable export).
}
ui-status-known-hosts-export-failed = known_hosts export failed: { $detail }
ui-startup-reading-known-hosts = Still reading ~/.ssh/known_hosts. SSH connections start when it is done.
ui-status-revocations-lines = { $count ->
        [one] { $count } @revoked line of { $path } could not be read and is not applied: line { $lines }.
       *[other] { $count } @revoked lines of { $path } could not be read and are not applied, among them lines { $lines }.
    }
ui-status-revocations-source-unreadable = { $path } exists but cannot be read, so its revocations apply only as they were last read, if they ever were.
ui-status-revocations-home-unknown = The home folder is not known, so ~/.ssh/known_hosts was not read at this start: a new revocation in it is not applied.
ui-status-revocations-not-saved = The revocations of your OpenSSH known_hosts are enforced for this session, but could not be saved: { $detail }
ui-status-revocations-not-merged = The revocations of your OpenSSH known_hosts could not be applied, so they may not be enforced in this session: { $detail }
ui-status-revocations-policy-unusable = The trust rules file cannot be used, so no SSH connection is made until it is fixed: { $detail }. If a line is not valid, correct it. Moving the file away also removes every authority and every revoked key it holds.
ui-status-known-hosts-export-no-home = known_hosts export failed: the home folder is not known.
ui-tree-favorite-add = Add to favorites
ui-tree-favorite-remove = Remove from favorites
ui-tree-favorite = Favorite
ui-tree-filter-favorites = Favorites
ui-profile-toggle-favorite = Mark as favorite
ui-status-favorite-save-failed = Could not save the favorite.
ui-selection-edit = Edit
ui-selection-edit-port = Port...
ui-selection-edit-username = Username... ({ $count })
ui-bulk-port-header = { $count ->
    [one] Editing port on { $count } item
   *[other] Editing port on { $count } items
}
ui-bulk-port-label = Port
ui-bulk-port-mixed = Mixed values
ui-bulk-port-invalid = Port must be between 1 and 65535.
ui-bulk-username-header = { $count ->
    [one] Editing username on { $count } server
   *[other] Editing username on { $count } servers
}
ui-bulk-username-label = Username:
ui-bulk-username-mixed = mixed values
ui-bulk-username-invalid = Username cannot be empty and cannot contain control characters (including line breaks and tabs).
ui-status-bulk-port-updated = { $count ->
    [one] Updated port on { $count } item.
   *[other] Updated port on { $count } items.
}
ui-status-bulk-port-unchanged = No port changes were applied.
ui-status-bulk-username-updated = { $count ->
    [one] Username updated on { $count } server.
   *[other] Username updated on { $count } servers.
}
ui-status-bulk-username-unchanged = No changes applied - every selected server already uses this username.
ui-selection-edit-password = Password... ({ $count })
ui-bulk-password-header = { $count ->
    [one] Setting password on { $count } server
   *[other] Setting password on { $count } servers
}
ui-bulk-password-label = New password:
ui-bulk-password-confirm-label = Confirm password:
ui-bulk-password-control = Password cannot contain control characters.
ui-bulk-password-mismatch = Passwords do not match.
ui-bulk-password-skipped-winrm = { $count ->
    [one] Skipped { $count } WinRM profile because no username is configured.
   *[other] Skipped { $count } WinRM profiles because no username is configured.
}
ui-bulk-password-skipped-no-account = { $count ->
    [one] Skipped { $count } profile because no username is configured.
   *[other] Skipped { $count } profiles because no username is configured.
}
ui-bulk-password-skipped-other = { $count ->
    [one] Skipped { $count } profile whose protocol has no saved password.
   *[other] Skipped { $count } profiles whose protocol has no saved password.
}
ui-status-bulk-password-updated = { $count ->
    [one] Password updated on { $count } server.
   *[other] Password updated on { $count } servers.
}
ui-status-bulk-password-updated-with-skipped = { $updated } { $skipped }
ui-status-bulk-password-partial = Password saved on { $count } of { $total } servers.
ui-desktop-disconnect = Disconnect
ui-desktop-disconnect-tooltip = Disconnect session
ui-desktop-disconnect-title = Disconnect Remote Desktop?
ui-desktop-disconnect-body = You are about to disconnect from { $name }. Continue?
ui-settings-rdp-auto-reconnect-attempts = Auto-reconnect maximum attempts
ui-files-type-pipe = Named pipe (FIFO)
ui-files-type-socket = Socket
ui-files-type-device = Device
ui-files-bookmark-removed = Bookmark removed: { $path }
ui-files-bookmark-remove-menu = Remove a bookmark
ui-files-empty-no-match = No entries match "{ $filter }".
ui-files-empty-clear-filter = Clear filter
ui-files-empty-hidden-only = This folder only contains hidden entries.
ui-files-empty-show-hidden = Show hidden files
ui-tunnels-status-active = Active
ui-tunnels-status-interrupted = Interrupted
ui-tunnels-status-reconnecting = Reconnecting { $attempt }/{ $max }...
ui-tunnels-status-reconnecting-wait = Reconnecting { $attempt }/{ $max } in { $seconds } s
ui-tunnels-menu-reopen = Reopen
ui-settings-behavior = Behavior
ui-settings-collapse-tunnels-panel = Collapse Tunnels panel by default
ui-settings-collapse-tunnels-panel-hint = How the Tunnels panel starts. Opening or closing it later keeps it that way until the application closes.
ui-settings-session-tree = Session tree
ui-settings-show-properties-panel = Show properties panel
ui-settings-show-properties-panel-hint = Docks a panel with the selected session's details under the tree. Also in the tree filter menu and on Ctrl+Shift+B.
ui-settings-show-gateway-badge = Show gateway badge
ui-settings-show-gateway-badge-hint = Shows on each session row the gateway it goes through. Also in the tree filter menu.
ui-settings-compact-session-tree = Compact session tree
ui-settings-compact-session-tree-hint = Tighter rows in the session tree, so more sessions fit on screen. Off by default.
ui-settings-click-shows-open-tab = A click on an open session shows its tab
ui-settings-click-shows-open-tab-hint = A single click on a session that already has a tab open brings that tab to the front. Double click and Enter still open a new tab. Off by default.
ui-settings-prevent-sleep = Prevent system sleep during active sessions
ui-settings-prevent-sleep-hint = Keeps Windows from sleeping while a session is connected; the screen may still turn off or lock.
ui-settings-max-sessions = Warn above this many open sessions
ui-profile-session-logging = Session logging
ui-profile-session-logging-inherit = Inherit
ui-profile-session-logging-on = On
ui-profile-session-logging-off = Off
ui-profile-session-logging-hint = Inherit follows the global session logging setting.
ui-hostkey-copy-fingerprint-button = Copy
ui-certificate-already-trusted = { $count ->
    [one] This profile already trusts { $count } other certificate for this name, which usually means more than one machine answers to it.
   *[other] This profile already trusts { $count } other certificates for this name, which usually means several machines answer to it.
}
ui-certificate-route = Reached through: { $route }
ui-certificate-owner-tab = This question belongs to the tab "{ $tab }".
ui-settings-rdp-resolution-presets = Resolution presets
ui-settings-rdp-resolution-presets-hint = One preset per line, format WIDTHxHEIGHT (e.g. 1920x1080). Leave the box empty to use the built-in list.
ui-settings-rdp-resolution-presets-reset = Reset to defaults
ui-settings-rdp-resolution-presets-invalid = Resolution presets: these lines are not WIDTHxHEIGHT with a width from { $min } to { $width } and a height from { $min } to { $height } pixels: { $lines }
ui-settings-rdp-reset-defaults = Reset RDP defaults
ui-settings-rdp-reset-defaults-tooltip = Reverts only the RDP defaults to their factory values. Other settings are untouched.
ui-dialog-provider-preset-title = Replace the command?
ui-dialog-provider-preset-body = The provider command is one you wrote, not a preset. Choosing this preset replaces it. Continue?
ui-dialog-provider-preset-replace = Replace
ui-dialog-reset-rdp-title = Reset RDP defaults?
ui-dialog-reset-rdp-body = Restore all RDP-related defaults to their factory values? Existing servers are not affected.
ui-settings-reset-all = Reset defaults
ui-dialog-reset-all-title = Reset all settings?
ui-dialog-reset-all-body = Restore every Settings tab to factory defaults? Text typed and not applied yet is discarded. On the Security tab this turns off the external credential provider, the Credential Guard requirement and the Windows Hello requirement on connect, and resets the Windows Hello grace period, the auto-lock delay and disconnect on lock. Your language, theme, sessions, SSH gateways, master password, PIN and Windows Hello enrolment are kept. The change is saved at once.
ui-dialog-apply-ssh-mode-title = Apply to all saved SSH sessions?
ui-dialog-apply-ssh-mode-body = { $changes } of { $total } saved SSH sessions will switch to the { $mode } mode, and { $mode } becomes the default for new sessions. This cannot be undone.
ui-dialog-apply-rdp-mode-title = Apply to all saved RDP sessions?
ui-dialog-apply-rdp-mode-body = { $changes } of { $total } saved RDP sessions will switch to the { $mode } mode, and { $mode } becomes the default for new sessions. This cannot be undone.
ui-about-version = Version { $version }
ui-about-section-system = System
ui-about-platform = Platform
ui-about-iced = iced
ui-about-russh = russh
ui-about-ironrdp = IronRDP
ui-about-build-date = Build date
ui-about-author = Author
ui-about-license = License
ui-about-section-data = Data
ui-about-sessions = Sessions
ui-about-gateways = Gateways
ui-about-config-path = Config
ui-about-log-path = Logs
ui-about-section-links = Quick access
ui-about-open-config = Open config folder
ui-about-open-logs = Open logs folder
ui-about-repository = GitHub
ui-about-section-diagnostics = Diagnostics
ui-about-diagnostics-log = Write the application diagnostics log (Heimdall's own events and errors)
ui-about-diagnostics-log-hint = Applied at once. A crash report is written whatever this says: it is the only trace of a crash.
ui-settings-provider-timeout = Command timeout
ui-settings-provider-timeout-seconds = { $seconds } s
ui-settings-provider-timeout-hint = How long the password command may run before Heimdall gives up on it. Raise it for a vault that asks for confirmation.
ui-folder-color = Colour
ui-folder-color-none = No colour
ui-folder-color-blue = Blue
ui-folder-color-green = Green
ui-folder-color-red = Red
ui-folder-color-amber = Amber
ui-folder-color-purple = Purple
ui-folder-color-pink = Pink
ui-folder-color-cyan = Cyan
ui-folder-color-orange = Orange
ui-folder-tab-name = Name on the tabs...
ui-folder-tab-name-title = Name on the tabs
ui-folder-tab-name-prompt = Name shown for this folder on the session tabs. Leave it empty to show the folder name:
ui-folder-tab-name-placeholder = Name on the tabs
ui-folder-tab-name-invalid = The name cannot contain control or invisible characters.
ui-folder-tab-name-too-long = The name cannot exceed { $max } characters.
ui-shortcuts-title = Keyboard Shortcuts
ui-shortcuts-hint = F1 for shortcuts
ui-shortcuts-session-keys = In a terminal or a remote desktop, F1 and the keys the session uses go to the server: open this list from the status bar.
ui-shortcuts-group-sessions = Sessions
ui-shortcuts-group-tabs = Tabs
ui-shortcuts-group-terminal = Terminal
ui-shortcuts-group-files = Files
ui-shortcuts-group-window = Window
ui-shortcuts-new-session = Add new session
ui-shortcuts-edit-session = Edit selected session
ui-shortcuts-quick-connect = Quick Connect
ui-shortcuts-search = Search sessions, or filter the files list
ui-shortcuts-next-tab = Next tab
ui-shortcuts-previous-tab = Previous tab
ui-shortcuts-close-tab = Close current tab
ui-shortcuts-toggle-split = Toggle split orientation
ui-shortcuts-next-pane = Next pane of the split tab
ui-shortcuts-previous-pane = Previous pane of the split tab
ui-shortcuts-find = Find in the terminal
ui-shortcuts-text-size = Larger, smaller, original text size
ui-shortcuts-broadcast = Broadcast input on or off
ui-shortcuts-terminal-copy = Copy the selection
ui-shortcuts-terminal-paste = Paste
ui-shortcuts-scroll-history = Scroll the history a page
ui-shortcuts-files-copy-cut = Copy, cut the selected entries
ui-shortcuts-files-paste = Paste entries, or files copied in Explorer
ui-shortcuts-files-select-all = Select all
ui-shortcuts-files-copy-path = Copy the full path
ui-shortcuts-files-download-upload = Download, upload the selection
ui-shortcuts-files-rename = Rename
ui-shortcuts-files-new-folder = New folder
ui-shortcuts-files-delete = Delete
ui-shortcuts-files-refresh = Refresh
ui-shortcuts-files-back = Back, parent folder
ui-shortcuts-files-path = Type a path
ui-shortcuts-files-switch-pane = Other pane
ui-shortcuts-full-screen = Toggle fullscreen
ui-shortcuts-full-screen-over-sessions = Toggle fullscreen over embedded sessions
ui-shortcuts-settings = Open settings
ui-shortcuts-screenshot = Capture screenshot
ui-shortcuts-copy-status = Copy the status and its recent messages, for a screen reader
ui-shortcuts-lock = Lock
ui-shortcuts-help = Show this help
ui-shortcuts-close = Close a dialog or a menu; exit fullscreen outside a terminal or a remote desktop
ui-resolution-match-aspect = Match window, { $wide }:{ $high }
ui-tab-menu-pin = Pin tab
ui-tab-menu-unpin = Unpin tab
ui-tab-menu-save-as-profile = Save as profile...
ui-tab-menu-reveal-in-tree = Reveal in tree
ui-tab-pinned-badge = pinned
ui-selection-set-gateway = Set gateway... ({ $count })
ui-selection-gateway-direct = Direct connection (no gateway)
ui-status-bulk-gateway-updated = { $count ->
    [one] Connection route updated on { $count } server.
   *[other] Connection route updated on { $count } servers.
}
ui-status-bulk-gateway-unchanged = No route changes were applied.
ui-shortcuts-select-all-sessions = Select every session shown
ui-shortcuts-session-menu = The selected session's menu
ui-shortcuts-find-by-name = Go to the session whose name starts with what is typed
ui-shortcuts-toggle-sidebar = Show or hide the sidebar
ui-shortcuts-toggle-tools-panel = Toggle tools panel
ui-restore-title = Restore previous sessions
ui-restore-message = Heimdall found a saved session snapshot from the previous run. Select the sessions to restore.
ui-restore-saved-at = Saved at { $time }
ui-restore-select-all = Select all
ui-restore-missing = Missing server ({ $id })
ui-restore-files = { $protocol } files
ui-restore-dont = Don't restore
ui-restore-selected = Restore selected
ui-recovered-title = Recovered edits
ui-recovered-message = These changes were not saved on the server when Heimdall locked or ended. They are kept sealed on this computer for 7 days.
ui-recovered-external-stored = The last save of "{ $name }" was not sent to the server. It was kept, encrypted, in the recovered edits for about a week.
ui-recovered-external-maybe-sent = The last save of "{ $name }" may already have been sent to the server. It was also kept, encrypted, in the recovered edits for about a week.
ui-recovered-external-full = The recovered edits are full: the last save of "{ $name }" was not kept there. A temporary copy is on this computer and may be deleted when another file is edited.
ui-recovered-external-in-folder = Your unsaved edit could not be kept encrypted. A temporary copy was saved on this computer and may be deleted when another file is edited.
ui-recovered-external-several-kept = { $count ->
    [one] { $count } unsent save was kept, encrypted, in the recovered edits.
   *[other] { $count } unsent saves were kept, encrypted, in the recovered edits.
}
ui-recovered-external-several-maybe-sent = { $count ->
    [one] { $count } of them may already have been sent to the server.
   *[other] { $count } of them may already have been sent to the server.
}
ui-recovered-external-several-not-kept = { $count ->
    [one] { $count } unsent save was not kept there: its temporary copy may be deleted when another file is edited.
   *[other] { $count } unsent saves were not kept there: their temporary copies may be deleted when another file is edited.
}
ui-recovered-saved-at = Kept { $time }
ui-recovered-unreadable = { $count ->
    [one] { $count } kept copy could not be read and was deleted.
   *[other] { $count } kept copies could not be read and were deleted.
}
ui-recovered-profile-missing = The server this file came from is no longer in your list: it can only be discarded.
ui-recovered-host-changed = This server's address is no longer the one the file came from: the copy can only be discarded.
ui-recovered-needs-sudo = This copy was made in sudo mode: open this server's files in sudo mode first to restore it.
ui-recovered-restore = Restore
ui-recovered-discard = Discard
ui-recovered-discard-all = Discard all
ui-recovered-close = Decide later
ui-profile-field-environment = Environment
ui-profile-environment-none = (None)
ui-profile-environment-production = Production
ui-profile-environment-staging = Staging
ui-profile-environment-lab = Lab
ui-profile-environment-personal = Personal
ui-profile-field-tags = Tags
ui-profile-tags-placeholder = Words the search finds this session by
ui-profile-field-mac-address = MAC address
ui-profile-mac-address-placeholder = AA:BB:CC:DD:EE:FF, for Wake on LAN
ui-profile-error-mac-address = The MAC address must be twelve hexadecimal digits, as AA:BB:CC:DD:EE:FF.
ui-tree-wake-on-lan = Wake on LAN
ui-status-wake-on-lan-sent = Wake-on-LAN magic packet sent.
ui-status-wake-on-lan-failed = Failed to send Wake-on-LAN packet: { $reason }
ui-tree-tooltip-environment = Environment: { $environment }
ui-tree-tooltip-tags = Tags: { $tags }
ui-files-batch-deleting = Deleting { $name } ({ $index }/{ $total })...
ui-files-batch-permissions = Changing the permissions of { $name } ({ $index }/{ $total })...
ui-files-batch-stop = Cancel
ui-files-batch-stopping = Stopping after this one...
ui-status-files-delete-failed = Could not delete "{ $name }": { $reason }
ui-status-files-permissions-failed = Could not change the permissions of "{ $name }": { $reason }
ui-status-files-delete-partial = { $failed ->
    [one] { $failed } item out of { $total } could not be deleted. "{ $name }": { $reason }
   *[other] { $failed } items out of { $total } could not be deleted. First, "{ $name }": { $reason }
}
ui-status-files-permissions-partial = { $failed ->
    [one] Permissions could not be changed on { $failed } item out of { $total }. "{ $name }": { $reason }
   *[other] Permissions could not be changed on { $failed } items out of { $total }. First, "{ $name }": { $reason }
}
ui-status-files-sudo-batch-stopped =
    { $summary } { $count ->
        [one] Root was not tried again for the { $count } remaining item that needed it.
       *[other] Root was not tried again for the { $count } remaining items that needed it.
    }
ui-status-files-delete-stopped = { $total ->
    [one] Deletion cancelled: { $done } of { $total } item deleted.
   *[other] Deletion cancelled: { $done } of { $total } items deleted.
}
ui-status-files-permissions-stopped = { $total ->
    [one] Permission change cancelled: { $done } of { $total } item changed.
   *[other] Permission change cancelled: { $done } of { $total } items changed.
}
ui-macros-menu = Macros
ui-macros-record = Record macro
ui-macros-stop-recording = { $count ->
    [one] Stop recording ({ $count } input)
   *[other] Stop recording ({ $count } inputs)
}
ui-macros-stop = Stop "{ $name }"
ui-macros-play = Play "{ $name }"
ui-macros-none = No macros recorded yet
ui-macros-empty = No macros yet. Record one from a terminal tab's menu: Macros, Record macro.
ui-macros-unusable-damaged-line = macros.toml is damaged at line { $line }: its macros are not shown. It is copied before the next change replaces it.
ui-macros-unusable-damaged = macros.toml is damaged: its macros are not shown. It is copied before the next change replaces it.
ui-macros-unusable-newer = macros.toml was written by a newer version of Heimdall and is left as it is. The macros recorded meanwhile last until Heimdall closes.
ui-macros-unusable-unreadable = macros.toml could not be read: its macros are not shown, and nothing is written over it while it cannot be read.
ui-macros-unusable-menu = macros.toml could not be used
ui-macros-inputs = { $count ->
    [one] { $count } input
   *[other] { $count } inputs
}
ui-macros-delete = Delete
ui-tab-recording-badge = REC
ui-tab-macro-badge = macro
ui-dialog-save-macro-title = Save macro
ui-dialog-save-macro-prompt = { $count ->
    [one] { $count } input recorded. Name the macro:
   *[other] { $count } inputs recorded. Name the macro:
}
ui-dialog-save-macro-confirm = Save
ui-dialog-macros-title = Macros
ui-dialog-macros-copied = What macros.toml held was first copied to { $copy }, in the same folder. A macro missing from the list, or replaced by one of the same name, may be found in that copy.
ui-dialog-macros-copied-passwords = That copy can hold passwords typed in macros: delete it once you no longer need it.
ui-dialog-macros-run = macros.toml was written by a newer version of Heimdall and is left as it is. This change lasts until Heimdall closes.
ui-status-macro-nothing = Nothing was typed: no macro was recorded.
ui-status-macro-saved = Macro "{ $name }" saved.
ui-status-macro-deleted = Macro "{ $name }" deleted.
ui-status-macro-completed = Macro "{ $name }" played.
ui-status-macro-stopped = Macro "{ $name }" stopped.
ui-status-macro-timed-out = Macro "{ $name }" stopped: what input { $entry } waits for did not come in time.
ui-status-macro-closed = Macro "{ $name }" stopped: the session ended.
ui-macros-edit = Edit
ui-dialog-save-macro-warning = Everything typed was recorded, passwords included: the macro keeps it as typed.
ui-dialog-delete-macro-body = Delete the macro "{ $name }"? This cannot be undone.
ui-macro-editor-title = Edit macro
ui-macro-editor-name = Name
ui-macro-editor-input-hint = Control characters are written \r (Enter), \n, \t, \xNN, and a backslash \\.
ui-macro-editor-input = Input
ui-macro-editor-delay = Delay (ms)
ui-macro-editor-move-up = Move up
ui-macro-editor-move-down = Move down
ui-macro-editor-delete-entry = Delete entry
ui-macro-editor-expects = Wait for text first
ui-macro-editor-pattern = Expect pattern
ui-macro-editor-regex = Regex
ui-macro-editor-timeout = Timeout (ms)
ui-macro-editor-timeout-abort = Abort
ui-macro-editor-timeout-continue = Continue
ui-macro-editor-add-expect = Add expect step
ui-macro-editor-add-send = Add send step
ui-macro-editor-delete-macro = Delete macro
ui-macro-editor-name-required = Macro name is required.
ui-macro-editor-entry-invalid = Entry { $entry }: { $reason }
ui-macro-editor-input-trailing = the input ends with a lone backslash.
ui-macro-editor-input-hex = \x needs two hexadecimal digits.
ui-macro-editor-input-escape = \{ $escape } is not an escape the editor knows.
ui-macro-editor-delay-invalid = the delay is not a number of milliseconds.
ui-macro-editor-timeout-range = Range: { $min }-{ $max } ms
ui-macro-editor-regex-invalid = Invalid regex: { $reason }
ui-macro-editor-not-saved = Not saved: { $detail }
ui-about-section-settings-file = Settings file
ui-about-export-settings = Export settings...
ui-about-import-settings = Import settings...
ui-about-settings-file-hint = Carries your preferences to another computer. The file holds no secret: no master password, PIN or saved password.
ui-settings-file-filter = Heimdall settings
ui-dialog-settings-export-title = Export settings
ui-dialog-settings-export-paths = { $count ->
    [one] { $count } setting names a folder in your user profile on this computer (tool paths, log folder, files). Include it in the file?
   *[other] { $count } settings name folders in your user profile on this computer (tool paths, log folder, files). Include them in the file?
}
ui-dialog-settings-export-without = Leave out
ui-dialog-settings-export-with = Include
ui-dialog-settings-import-title = Import settings
ui-dialog-settings-import-body = { $count ->
    [one] { $count } setting will change:
   *[other] { $count } settings will change:
}
ui-dialog-settings-import-line = { $key }: { $before } -> { $after }
ui-dialog-settings-import-sensitive = Check these first: they decide what Heimdall runs on this computer.
ui-dialog-settings-import-weakens = These weaken a security check:
ui-dialog-settings-import-more = and { $count } more
ui-dialog-settings-import-ignored = { $count ->
    [one] The file also holds { $count } setting this version does not import. It is left out:
   *[other] The file also holds { $count } settings this version does not import. They are left out:
}
ui-dialog-settings-import-confirm = Import
ui-settings-value-on = On
ui-settings-value-off = Off
ui-settings-value-empty = (empty)
ui-settings-value-items = { $count ->
    [one] { $count } item
   *[other] { $count } items
}
ui-status-settings-exported = Settings exported. The file holds no secret: no master password, PIN or saved password.
ui-status-settings-export-failed = The settings could not be exported: { $reason }
ui-status-settings-imported = { $count ->
    [one] { $count } setting imported.
   *[other] { $count } settings imported.
}
ui-status-settings-import-nothing = The file holds the settings you already have. Nothing to change.
ui-status-settings-import-invalid = This file is not a Heimdall settings file, or it comes from a version this one cannot read. Nothing was changed.
ui-status-settings-import-failed = The settings file could not be read: { $reason }
ui-gateways-title = SSH Gateways
ui-gateways-description = Review which sessions use each SSH gateway and find unresolved gateway references.
ui-gateways-summary = { $gateways ->
    [one] { $gateways } gateway
   *[other] { $gateways } gateways
}, { $routed ->
    [one] { $routed } routed session
   *[other] { $routed } routed sessions
}, { $unresolved ->
    [one] { $unresolved } unresolved reference
   *[other] { $unresolved } unresolved references
}
ui-gateways-configured = Configured gateways
ui-gateways-empty = No SSH gateways are configured.
ui-gateways-parent = Parent: { $name }
ui-gateways-sessions = { $count ->
    [one] { $count } session
   *[other] { $count } sessions
}
ui-gateways-no-sessions = No sessions use this gateway.
ui-gateways-edit = Edit
ui-gateways-delete = Delete
ui-gateways-unresolved = Unresolved references
ui-gateways-missing-description = These sessions or child gateways reference a gateway id that is not configured.
ui-gateways-missing-header = Missing gateway id: { $id }
ui-gateways-child = Child gateway: { $name }
ui-gateways-reassign-to = Gateway
ui-gateways-reassign = Reassign
ui-gateways-clear = Clear
ui-dialog-delete-gateway-title = Delete gateway
ui-dialog-delete-gateway-body = Delete gateway "{ $name }"?

    References to clear:
    - Servers: { $servers }
    - Child gateways: { $gateways }
    - Folder defaults: { $folder_count ->
        [0] 0
       *[other] { $folder_count } ({ $folders })
      }
ui-status-gateway-deleted = Gateway "{ $name }" deleted.
ui-status-gateways-reassigned = { $count ->
    [one] Reassigned { $count } session.
   *[other] Reassigned { $count } sessions.
}
ui-status-gateways-cleared = { $count ->
    [one] Cleared gateway reference on { $count } session.
   *[other] Cleared gateway reference on { $count } sessions.
}
ui-status-gateways-unchanged = No sessions needed changes.
ui-settings-reachability = Session Health Monitor
ui-settings-reachability-enabled = Enable background reachability probes
ui-settings-reachability-hint = Every server is dialled from this computer, a few at a time, and its dot in the list shows whether it answered. Servers behind a gateway are not dialled. Nothing is sent but the connection.
ui-settings-reachability-policy = Set by your organisation: background probes are turned off and cannot be turned on here.
ui-settings-reachability-policy-unreadable = The organisation's policy could not be read: background probes stay off. Restart Heimdall to try again.
ui-settings-reachability-interval = Check interval
ui-settings-reachability-timeout = Probe timeout
ui-settings-reachability-probes = Max concurrent probes
ui-settings-milliseconds-unit = ms
ui-settings-reachability-interval-refused = Check interval must be between { $min } and { $max } seconds.
ui-settings-reachability-timeout-refused = Probe timeout must be between { $min } and { $max } ms.
ui-settings-reachability-probes-refused = Max concurrent probes must be between { $min } and { $max }.
ui-settings-updates = Updates
ui-settings-updates-enabled = Check for updates automatically
ui-settings-updates-interval = Check interval
ui-settings-hours-unit = h
ui-settings-updates-interval-refused = Update check interval must be between { $min } and { $max } hours.
ui-settings-updates-current-version = Current version
ui-settings-updates-development-build = { $version } (development build)
ui-settings-updates-check-now = Check now
ui-settings-updates-skipped-version = Skipped version: { $version }
ui-settings-updates-clear-skipped = Offer it again
ui-settings-updates-checking = Checking for updates...
ui-settings-updates-up-to-date = You are running the latest version.
ui-settings-updates-available = Update available: { $version }
ui-settings-updates-unknown-version = Current version is unknown; cannot check for updates.
ui-settings-updates-failed-network = Could not reach the update server. Check your internet connection and try again.
ui-settings-updates-failed-secure-channel = Could not establish a secure connection to the update server. A proxy, a missing certificate or an incorrect system clock can cause this.
ui-settings-updates-failed-proxy = A proxy refused the connection to the update server. Check your proxy settings, or whether it needs credentials.
ui-settings-updates-failed-rate-limited = The update server is temporarily refusing requests from this network. Try again later.
ui-settings-updates-failed-rate-limited-minute = The update server is temporarily refusing requests from this network. Try again in about a minute.
ui-settings-updates-failed-rate-limited-minutes = The update server is temporarily refusing requests from this network. Try again in about { $minutes } minutes.
ui-settings-updates-failed-access-denied = The update server refused the request. See the log for details.
ui-settings-updates-failed-unavailable = The update server is unavailable. Try again later.
ui-settings-updates-failed-malformed = The update server answered with something Heimdall could not read. See the log for details.
ui-settings-updates-failed-timed-out = The update server did not answer in time. Try again later.
ui-update-banner-text = A new version is available: { $version }
ui-update-banner-view-release = View release
ui-update-banner-later = Later
ui-update-banner-skip = Skip this version
ui-session-load-notice-text = { $open ->
    [one] { $open } embedded session is open
   *[other] { $open } embedded sessions are open
}, past the threshold of { $threshold } set in Settings. Each one uses memory, RDP sessions most: close the ones you no longer need if Heimdall slows down.
ui-session-load-notice-hide = Hide
ui-tree-reachability-checking = Checking...
ui-tree-reachability-up = Reachable ({ $millis } ms)
ui-tree-reachability-down = Unreachable: { $reason }
ui-tree-reachability-unchecked = Unknown: { $reason }
ui-reachability-reason-timeout = Connection timed out
ui-reachability-reason-refused = Connection refused
ui-reachability-reason-unreachable = Host unreachable
ui-reachability-reason-dns = DNS resolution failed
ui-reachability-reason-behind-gateway = Behind SSH gateway - not probed
ui-reachability-reason-behind-rd-gateway = Behind RD Gateway - not probed
ui-reachability-reason-through-proxy = Outbound proxy - not probed
ui-reachability-reason-no-port = No probe port for this protocol
ui-reachability-reason-no-host = No host configured
ui-status-dropped-profiles = { $count ->
    [one] Moved { $count } session to { $folder }. Ctrl+Z undoes it.
   *[other] Moved { $count } sessions to { $folder }. Ctrl+Z undoes it.
}
ui-status-dropped-profiles-none = { $count ->
    [one] Moved { $count } session out of its folder. Ctrl+Z undoes it.
   *[other] Moved { $count } sessions out of their folders. Ctrl+Z undoes it.
}
ui-status-dropped-folder = Moved the folder { $name }. Ctrl+Z undoes it.
ui-status-drop-refused = A folder of that name is already there: nothing was moved.
ui-status-move-undone = Move undone.
ui-status-sort-undone = Sort undone.
ui-status-listing-cancelled = Loading cancelled.
ui-status-listing-in-progress = Listing in progress: wait for the folder to load, then try again.
ui-status-sftp-auto-open-failed = SFTP auto-open failed: { $reason }
ui-status-sftp-browser-disabled = The integrated SFTP browser is disabled in settings.
ui-status-remote-forward-declined = The remote forward of { $name } was not opened: it was not allowed.
ui-status-profile-forward-failed = One or more configured SSH port forwards failed to bind: { $items }
ui-status-profile-forward-item = { $item } ({ $reason })
ui-status-reconnect-needs-remote-forward = Auto-reconnect of { $name } stopped: its remote forward needs your confirmation. Use Reconnect to be asked.
ui-status-nothing-to-undo = Nothing to undo.
ui-shortcuts-undo-move = Undo the last move made by dragging in the tree
ui-vnc-scaling-tooltip = Scaling mode
ui-vnc-scaling-remote-resize = Remote Resize
ui-vnc-scaling-scale = Scale
ui-vnc-scaling-none = No Scaling
ui-detail-folder = Folder:
ui-detail-environment = Environment:
ui-detail-username = Username:
ui-detail-gateway = Gateway:
ui-detail-tags = Tags:
ui-detail-favorite = Favorite:
ui-detail-connect = Connect
ui-detail-hints = Ctrl+E edit · Del delete · F1 all shortcuts
ui-detail-edit = Edit
## The properties panel under the tree, as the C# SessionPropertiesView docked there.
ui-properties-title = Properties
ui-properties-hide-tooltip = Hide the properties panel (Ctrl+Shift+B shows it again)
ui-properties-edit-here = Edit here
ui-properties-edit-here-tooltip = Edit the name, address, port, username and folder in this panel
ui-properties-edit-full-tooltip = Open the full session dialog (Ctrl+E)
ui-properties-edit-connected-note = This session is open. The change takes effect at the next connection, and the open tab is not touched.
ui-properties-edit-discarded = Changes to { $name } were discarded.
ui-properties-edit-protocol-changed = The protocol of { $name } changed since the edit began, so the changes were not saved.
ui-properties-edit-unsaved-title = Unsaved changes
ui-properties-edit-unsaved-message = Save changes to { $name }?
ui-properties-edit-discarded-invalid = Changes to { $name } were discarded because they were not valid.
ui-properties-edit-session-gone = Session not found in the inventory.
ui-properties-empty = Select a session to see its properties.
ui-properties-auth = Authentication:
ui-properties-ssh-key = SSH key:
ui-properties-origin = Origin:
ui-properties-latency = Latency:
ui-properties-latency-value = { $millis } ms
ui-properties-auth-username = Username
ui-properties-auth-ssh-key = SSH key
ui-properties-auth-password = Password
ui-properties-auth-ssh-agent = SSH agent
ui-properties-auth-current-user = Current user
ui-properties-auth-provider = Credential provider
ui-properties-auth-none-saved = No saved credentials
ui-properties-copy-hint = Click to copy
ui-properties-summary-sessions = Sessions:
ui-properties-summary-connected = Connected:
ui-tree-filter-properties-panel = Show properties panel
ui-menu-keys-properties-panel = Ctrl+Shift+B
ui-shortcuts-properties-panel = Show or hide the properties panel
ui-tree-notes = Notes
ui-notes-new = New
ui-notes-daily = Daily
ui-notes-incident = Incident
ui-notes-procedure = Procedure
ui-notes-tpl-working-note = Working Note
ui-notes-tpl-notes = Notes
ui-notes-tpl-commands = Commands
ui-notes-tpl-next = Next
ui-notes-tpl-daily-note = Daily Note
ui-notes-tpl-focus = Focus
ui-notes-tpl-journal = Journal
ui-notes-tpl-follow-up = Follow-up
ui-notes-tpl-incident = Incident
ui-notes-tpl-incident-report = Incident Report
ui-notes-tpl-summary = Summary
ui-notes-tpl-impact = Impact
ui-notes-tpl-timeline = Timeline
ui-notes-tpl-incident-started = Incident started
ui-notes-tpl-investigation = Investigation
ui-notes-tpl-actions = Actions
ui-notes-tpl-resolution = Resolution
ui-notes-tpl-procedure = Procedure
ui-notes-tpl-purpose = Purpose
ui-notes-tpl-scope = Scope
ui-notes-tpl-preconditions = Preconditions
ui-notes-tpl-steps = Steps
ui-notes-tpl-validation = Validation
ui-notes-tpl-rollback = Rollback
ui-notes-tpl-references = References
ui-about-open-notes = Open notes folder
ui-status-note-opened = Note { $name } opened in the editor.
ui-status-note-failed = The note could not be opened: { $reason }
ui-file-dialog-no-session-bus = No file dialog: the D-Bus session bus cannot be reached ({ $reason }). Heimdall shows its file dialogs through the desktop portal, xdg-desktop-portal.
ui-file-dialog-no-portal = No file dialog: the desktop portal does not answer ({ $reason }). Install xdg-desktop-portal and the portal of your desktop (GNOME, KDE or GTK).
ui-file-dialog-failed = The file dialog could not be opened: { $reason }
ui-file-dialog-closed = The file dialog closed: the session bus went away before it answered.
ui-file-dialog-ended = The file dialog ended without an answer (code { $code }).
ui-file-dialog-no-location = The file dialog answered without a file.
ui-file-dialog-not-local = The place chosen is not a file of this computer: { $uri }
ui-nav-sessions = Sessions
ui-nav-tunnels = Tunnels
ui-nav-tools = Tools
ui-nav-settings = Settings
ui-nav-about = About
ui-tools-filter-placeholder = Filter tools...
ui-tools-no-results = No matching tool
ui-tools-no-results-hint = Try another term or an alias such as ping, dns, json, or password.
ui-tools-context-with = Network tools will use the selected target: { $host }
ui-tools-context-none = Network tools will open without an inherited target.
# A tool tab opened on a host or an argument, as the C# PaletteTool*With keys.
ui-tools-tab-with = { $tool }: { $target }
ui-tools-favorites = Favorites
ui-tools-recent = Recently Used
ui-tools-all = All Tools
ui-tools-empty-favorites = Pin your favorite tools for quick access
ui-tools-pin-tooltip = Pin to favorites
ui-tools-unpin-tooltip = Unpin from favorites
ui-tools-page-title = Tools
ui-tools-search-placeholder = Search tools...
ui-tools-count =
    { $count ->
        [one] { $count } tool
       *[other] { $count } tools
    }
ui-tools-category-network = Network
ui-tools-category-security = Security
ui-tools-category-encoding = Encoding & Format
ui-tools-category-system = System
ui-tools-category-external = External
ui-tools-hidden-matches =
    { $count ->
        [one] { $count } matching tool is hidden because its pack is turned off. See Settings, under Tool packs.
       *[other] { $count } matching tools are hidden because their pack is turned off. See Settings, under Tool packs.
    }
ui-tool-help-tooltip = Show help
ui-tool-help-close = Close
ui-tool-copy-tooltip = Copy to clipboard
ui-tool-export-tooltip = Save to a file
ui-tool-export-filter-csv = CSV files
ui-tool-export-filter-html = HTML files
ui-tool-export-failed = Export failed: { $detail }
ui-tool-secret-copy-failed = Not copied: the clipboard could not take the secret with its protection. Nothing was put on it.
ui-tool-file-failure-disk-full = The disk is full. Free some space and try again.
ui-tool-file-failure-access-denied = The system refused access to the file or folder. Check that it is not read-only and that your account has access to it.
ui-tool-file-failure-in-use = The file is in use by another program. Wait a moment or close that program, then try again.
ui-tool-file-failure-not-found = The file or folder no longer exists: it may have been moved or deleted outside Heimdall.
ui-tool-file-failure-invalid-name = This name is not accepted. It may be empty, too long, or contain a character that is not allowed.
ui-tool-file-failure-already-exists = A file or folder with this name already exists.
ui-tool-file-failure-network = The network location cannot be reached. Check the connection and try again.
ui-tool-file-failure-other = The operation failed.
ui-tool-file-failure-other-code = The operation failed (system error { $code }).
ui-tool-base64-name = Base64 Encoder / Decoder
ui-tool-base64-description = Base64 encoder and decoder for text and files
ui-tool-base64-title = Base64 Encoder / Decoder
ui-tool-base64-input = Input
ui-tool-base64-output = Output
ui-tool-base64-encode = Encode →
ui-tool-base64-decode = ← Decode
ui-tool-base64-copy = Copy output
ui-tool-base64-browse = Browse file...
ui-tool-base64-file-mode = File mode
ui-tool-base64-url-safe = URL-safe (RFC 4648)
ui-tool-base64-placeholder = text to encode/decode
ui-tool-base64-empty = Enter text and press Encode or Decode.
ui-tool-base64-status-encoded =
    { $count ->
        [one] Encoded { $count } byte
       *[other] Encoded { $count } bytes
    }
ui-tool-base64-status-decoded =
    { $count ->
        [one] Decoded { $count } byte
       *[other] Decoded { $count } bytes
    }
ui-tool-base64-status-saved = Saved to { $path }
ui-tool-base64-status-error = Error: { $error }
ui-tool-base64-status-invalid = Invalid Base64 input
ui-tool-base64-save-title = Save decoded file
ui-tool-base64-open-title = Select file to encode
ui-tool-base64-file-loaded =
    { $count ->
        [one] File loaded: { $name } ({ $count } byte)
       *[other] File loaded: { $name } ({ $count } bytes)
    }
ui-tool-base64-too-large = File exceeds the 5 MB size limit.
ui-tool-base64-help =
    Base64 Encoder/Decoder

    Encodes text to Base64 or decodes Base64 back to text.

    Usage:
    Paste text and click Encode or Decode. Supports URL-safe Base64 variant.
ui-tool-urlenc-name = URL Encoder / Decoder
ui-tool-urlenc-description = URL encoder and decoder for query strings and paths
ui-tool-urlenc-title = URL Encoder / Decoder
ui-tool-urlenc-decoded = Decoded
ui-tool-urlenc-encoded = Encoded
ui-tool-urlenc-copy = Copy
ui-tool-urlenc-component = Strict component encoding (encode all reserved characters)
ui-tool-urlenc-decoded-placeholder = URL or text to encode/decode
ui-tool-urlenc-encoded-placeholder = encoded URL
ui-tool-urlenc-help =
    URL Encoder/Decoder

    Encodes or decodes URL-encoded (percent-encoded) strings.

    Usage:
    Paste a URL or text and click Encode or Decode.
ui-tool-uuid-name = UUID Generator
ui-tool-uuid-description = UUID/GUID generator with multiple format options
ui-tool-uuid-title = UUID Generator
ui-tool-uuid-result-v4 = Generated UUID (v4)
ui-tool-uuid-result-v7 = Generated UUID (v7)
ui-tool-uuid-v4 = v4 (Random)
ui-tool-uuid-v7 = v7 (Timestamp)
ui-tool-uuid-generate = Generate
ui-tool-uuid-copy = Copy
ui-tool-uuid-uppercase = Uppercase
ui-tool-uuid-hyphens = With hyphens
ui-tool-uuid-batch = Batch Generation
ui-tool-uuid-count = Count
ui-tool-uuid-generate-batch = Generate Batch
ui-tool-uuid-copy-batch = Copy all
ui-tool-uuid-help =
    UUID Generator

    Generates universally unique identifiers.

    Usage:
    Click Generate to create UUIDs. Supports v4 (random) with multiple format options (standard, uppercase, no dashes, URN).
ui-tool-hash-name = Hash Generator
ui-tool-hash-description = File and text hash generator (MD5, SHA-1, SHA-256, SHA-512)
ui-tool-hash-title = Hash Generator
ui-tool-hash-input = Input text
ui-tool-hash-placeholder = text to hash
ui-tool-hash-drop-zone = Drop a file here or click Browse to hash a file
ui-tool-hash-browse = Browse File
ui-tool-hash-clear-file = Clear file
ui-tool-hash-hashing = Hashing file...
ui-tool-hash-empty = Enter text or browse a file to compute hashes.
ui-tool-hash-results = Hash results
ui-tool-hash-copy = Copy
ui-tool-hash-save = Save
ui-tool-hash-verify = Expected hash (verify)
ui-tool-hash-verify-placeholder = paste hash to verify
ui-tool-hash-byte-length = { $count } bytes
ui-tool-hash-file-status = { $name } - { $size }
ui-tool-hash-too-large = File exceeds maximum size ({ $size }).
ui-tool-hash-not-found = File not found.
ui-tool-hash-access-denied = Access denied to file.
ui-tool-hash-error = Could not hash the file.
ui-tool-hash-match = ✓ Match ({ $algorithm })
ui-tool-hash-no-match = ✗ No match
ui-tool-hash-all-files = All files (*.*)
ui-tool-hash-help =
    Hash Generator

    Computes cryptographic hashes for text input or files.

    Usage:
    1. Type or paste text in the input field, OR
    2. Drag and drop a file (or click Browse)
    3. All hash values are computed simultaneously

    Supported algorithms:
    - MD5 (128-bit)
    - SHA-1 (160-bit)
    - SHA-256 (256-bit)
    - SHA-384 (384-bit)
    - SHA-512 (512-bit)
    - SHA3-256 (256-bit, if supported)

    Verify mode:
    Paste a known hash in the Verify field to check if it matches. The matching algorithm is auto-detected by hash length.

    Examples:
    - Type "hello" - SHA-256: 2cf24dba...
    - Drop a file - Verify against known checksum
ui-tool-hmac-name = HMAC Generator
ui-tool-hmac-description = HMAC message authentication code generator
ui-tool-hmac-title = HMAC Generator
ui-tool-hmac-algorithm = Algorithm
ui-tool-hmac-key = Secret key
ui-tool-hmac-key-placeholder = secret key
ui-tool-hmac-toggle-key = Show/hide key
ui-tool-hmac-input = Message text
ui-tool-hmac-input-placeholder = message
ui-tool-hmac-format = Output format
ui-tool-hmac-format-hex = Hex
ui-tool-hmac-format-base64 = Base64
ui-tool-hmac-empty = Enter a key and a message to compute HMAC.
ui-tool-hmac-output = HMAC output
ui-tool-hmac-copy = Copy
ui-tool-hmac-byte-length = { $bytes } bytes ({ $bits } bits)
ui-tool-hmac-verify = Expected HMAC (verify)
ui-tool-hmac-verify-placeholder = paste HMAC to verify
ui-tool-hmac-match = Match
ui-tool-hmac-no-match = No match
ui-tool-hmac-help =
    HMAC Generator

    Computes keyed-hash message authentication codes.

    Usage:
    Enter a message and secret key, then select an algorithm (SHA-256, SHA-512, etc.) to compute the HMAC.
ui-tool-jwt-name = JWT Parser
ui-tool-jwt-description = JSON Web Token decoder and validator
ui-tool-jwt-title = JWT Parser
ui-tool-jwt-input = Paste JWT token
ui-tool-jwt-placeholder = paste JWT token (header.payload.signature)
ui-tool-jwt-empty = Paste a JWT token to decode its header, payload, and signature.
ui-tool-jwt-error-format = Invalid JWT format. A JWT must contain exactly 3 parts separated by dots.
ui-tool-jwt-error-decode = Failed to decode JWT. Check that the token is valid Base64Url.
ui-tool-jwt-expired = Expired: { $date }
ui-tool-jwt-valid = Valid until: { $date }
ui-tool-jwt-no-expiry = No expiration claim (exp) found
ui-tool-jwt-header = Header
ui-tool-jwt-payload = Payload
ui-tool-jwt-signature = Signature
ui-tool-jwt-copy = Copy
ui-tool-jwt-verify-title = Signature Verification
ui-tool-jwt-unsupported = RSA/ECDSA verification requires a public key (not supported)
ui-tool-jwt-secret = HMAC Secret
ui-tool-jwt-verify = Verify
ui-tool-jwt-signature-valid = Signature is valid
ui-tool-jwt-signature-invalid = Signature is invalid
ui-tool-jwt-help =
    JWT Parser

    Decodes and inspects JSON Web Tokens.

    Usage:
    Paste a JWT to view its header, payload, and signature. Expiry and claims are displayed in a readable format.
ui-tool-totp-name = TOTP Generator
ui-tool-totp-description = Time-based one-time password generator (2FA/MFA)
ui-tool-totp-title = TOTP Generator
ui-tool-totp-secret = Secret Key (Base32)
ui-tool-totp-secret-placeholder = Base32 secret key
ui-tool-totp-start = Start
ui-tool-totp-code = Current Code
ui-tool-totp-copy = Copy
ui-tool-totp-remaining = { $seconds }s remaining
ui-tool-totp-info = Enter a Base32-encoded secret key (as provided by Google Authenticator, Authy, etc.) to generate time-based one-time passwords (TOTP). Codes refresh every 30 seconds.
ui-tool-totp-error-required = Please enter a secret key.
ui-tool-totp-error-base32 = Invalid Base32 encoding. Use characters A-Z and 2-7 only.
ui-tool-totp-help =
    TOTP Generator

    Generates time-based one-time passwords (RFC 6238).

    Usage:
    Enter a Base32 secret key to generate TOTP codes that refresh every 30 seconds.
ui-tool-copy-value = Copy
ui-tool-number-group-separator = {","}
ui-tool-number-decimal-separator = {"."}
ui-tool-subnet-name = Subnet Calculator
ui-tool-subnet-description = Subnet calculator with CIDR notation and address range breakdown
ui-tool-subnet-title = Subnet Calculator
ui-tool-subnet-input = IP address / CIDR notation (e.g. 192.168.1.0/24)
ui-tool-subnet-placeholder = 192.168.1.0/24
ui-tool-subnet-network = Network Address
ui-tool-subnet-broadcast = Broadcast Address
ui-tool-subnet-mask = Subnet Mask
ui-tool-subnet-first-host = First Host
ui-tool-subnet-last-host = Last Host
ui-tool-subnet-total-hosts = Total Hosts
ui-tool-subnet-cidr = CIDR Notation
ui-tool-subnet-wildcard = Wildcard Mask
ui-tool-subnet-too-many = Too many to list
ui-tool-subnet-error-invalid = Invalid IP address or CIDR notation. Use format: 192.168.1.0/24
ui-tool-subnet-empty = Enter a CIDR notation to calculate subnet details
ui-tool-subnet-help =
    Subnet Calculator

    Calculates IPv4 and IPv6 network information from CIDR notation.

    Usage:
    1. Enter an IP address with CIDR prefix (e.g. 192.168.1.0/24)
    2. Results update automatically

    Displayed information:
    - Network address
    - Broadcast address
    - Subnet mask and wildcard mask
    - First and last usable host
    - Total number of usable hosts
    - CIDR notation

    Examples:
    - 192.168.1.0/24 - 254 hosts (Class C)
    - 10.0.0.0/8 - 16,777,214 hosts (Class A)
    - 172.16.0.0/16 - 65,534 hosts (Class B)
    - 192.168.1.64/26 - 62 hosts (subnet)
    - 2001:db8::/32 - IPv6 prefix
ui-tool-ipconv-name = IP Address Converter
ui-tool-ipconv-description = IP address format converter (decimal, binary, hexadecimal)
ui-tool-ipconv-title = IP Address Converter
ui-tool-ipconv-input = Enter IPv4 address (dotted, integer, hex, or binary)
ui-tool-ipconv-placeholder = IP address or integer
ui-tool-ipconv-dotted = Dotted Decimal
ui-tool-ipconv-integer = Integer
ui-tool-ipconv-hex = Hexadecimal
ui-tool-ipconv-binary = Binary
ui-tool-ipconv-mapped = IPv4-Mapped IPv6
ui-tool-ipconv-error-invalid = Invalid input. Enter a valid IPv4 address, integer, hex (0x...), or dotted binary.
ui-tool-ipconv-empty = Enter an IP address, integer, hex, or dotted binary to convert.
ui-tool-ipconv-help =
    IP Converter

    Converts IP addresses between decimal, hexadecimal, binary, and integer formats.

    Usage:
    Enter an IP address in any supported format and all conversions are displayed instantly.
ui-tool-netcalc-name = Network Calculator
ui-tool-netcalc-description = Advanced network calculator with VLAN and supernet support
ui-tool-netcalc-title = Network Calculator
ui-tool-netcalc-mode = Mode
ui-tool-netcalc-mode-supernet = Supernet Calculator
ui-tool-netcalc-mode-range = IP Range to CIDR
ui-tool-netcalc-mode-vlan = VLAN Planner
ui-tool-netcalc-supernet-input = CIDR ranges (one per line)
ui-tool-netcalc-compute = Compute
ui-tool-netcalc-start-ip = Start IP
ui-tool-netcalc-end-ip = End IP
ui-tool-netcalc-start-placeholder = e.g. 192.168.1.0
ui-tool-netcalc-end-placeholder = e.g. 192.168.1.255
ui-tool-netcalc-hosts-needed = Hosts needed
ui-tool-netcalc-hosts-placeholder = e.g. 50
ui-tool-netcalc-base-network = Base network
ui-tool-netcalc-base-placeholder = e.g. 10.0.0.0
ui-tool-netcalc-error-no-cidrs = Enter at least one CIDR range.
ui-tool-netcalc-error-invalid-cidr = Invalid CIDR notation: { $line }
ui-tool-netcalc-error-invalid-range = Enter valid IPv4 addresses for start and end.
ui-tool-netcalc-error-start-after-end = Start IP must be less than or equal to End IP.
ui-tool-netcalc-error-host-count = Enter a positive number of hosts.
ui-tool-netcalc-error-base-network = Enter a valid IPv4 base network address.
ui-tool-netcalc-supernet-result = Supernet: { $network }/{ $prefix }
ui-tool-netcalc-supernet-range = Range: { $first } - { $last }
ui-tool-netcalc-supernet-hosts = Total usable hosts: { $hosts }
ui-tool-netcalc-range-result = CIDR blocks covering the range:
ui-tool-netcalc-vlan-network = Network: { $network }/{ $prefix }
ui-tool-netcalc-vlan-mask = Subnet mask: { $mask }
ui-tool-netcalc-vlan-broadcast = Broadcast: { $broadcast }
ui-tool-netcalc-vlan-usable-range = Usable range: { $first } - { $last }
ui-tool-netcalc-vlan-usable-hosts = Usable hosts: { $hosts }
ui-tool-netcalc-vlan-requested = Requested: { $hosts }
ui-tool-netcalc-vlan-utilization = Utilization: { $percent }%
ui-tool-netcalc-empty = Enter subnets or IP ranges to calculate.
ui-tool-netcalc-help =
    Network Calculator

    Advanced network calculations including VLAN, supernetting, and subnet splitting.

    Usage:
    Enter network parameters to perform calculations across multiple subnets.
ui-tool-chmod-name = Chmod Calculator
ui-tool-chmod-description = Interactive chmod permission calculator for Unix file modes
ui-tool-chmod-title = Chmod Calculator
ui-tool-chmod-read = Read
ui-tool-chmod-write = Write
ui-tool-chmod-execute = Execute
ui-tool-chmod-owner = Owner
ui-tool-chmod-group = Group
ui-tool-chmod-others = Others
ui-tool-chmod-octal = Octal:
ui-tool-chmod-symbolic = Symbolic:
ui-tool-chmod-copy-octal = Copy octal
ui-tool-chmod-copy-symbolic = Copy symbolic
ui-tool-chmod-presets = Common presets
ui-tool-chmod-symbolic-input = Symbolic notation (e.g. u+x,g-w,o=r):
ui-tool-chmod-symbolic-placeholder = u+x,g-w,o=r
ui-tool-chmod-error-symbolic = Invalid symbolic notation
ui-tool-chmod-command-preview = Command preview:
ui-tool-chmod-copy-command = Copy command
ui-tool-chmod-command = chmod { $mode } filename
ui-tool-chmod-help =
    Chmod Calculator

    Interactive Unix file permission calculator.

    Usage:
    Toggle read/write/execute permissions for owner, group, and others. The numeric and symbolic chmod values update in real time.
ui-tool-datetime-name = DateTime Converter
ui-tool-datetime-description = Date/time and Unix epoch converter with timezone support
ui-tool-datetime-title = DateTime Converter
ui-tool-datetime-input = Unix timestamp (seconds) or ISO 8601 datetime
ui-tool-datetime-placeholder = timestamp, ISO 8601, or date string
ui-tool-datetime-now = Now
ui-tool-datetime-copy = Copy
ui-tool-datetime-unix = Unix Timestamp (seconds)
ui-tool-datetime-iso-utc = ISO 8601 (UTC)
ui-tool-datetime-iso-local = ISO 8601 (Local)
ui-tool-datetime-local-time = Local Time
ui-tool-datetime-timezone = Timezone
ui-tool-datetime-relative = Relative time
ui-tool-datetime-detected-unix = Detected: Unix timestamp
ui-tool-datetime-detected-ms = Detected: Unix timestamp (milliseconds)
ui-tool-datetime-detected-iso = Detected: ISO 8601 datetime
ui-tool-datetime-error-invalid = Invalid input. Enter a Unix timestamp or ISO 8601 datetime.
ui-tool-datetime-empty = Enter a Unix timestamp or ISO 8601 date to convert.
ui-tool-datetime-relative-seconds = { $count } seconds
ui-tool-datetime-relative-minutes = { $count } minutes
ui-tool-datetime-relative-hours = { $count } hours
ui-tool-datetime-relative-days = { $count } days
ui-tool-datetime-relative-months = { $count } months
ui-tool-datetime-relative-years = { $count } years
ui-tool-datetime-relative-ago = { $duration } ago
ui-tool-datetime-relative-in = in { $duration }
ui-tool-datetime-long = { $weekday }, { $d } { $month } { $year } { $time }
ui-tool-datetime-weekday-0 = Sunday
ui-tool-datetime-weekday-1 = Monday
ui-tool-datetime-weekday-2 = Tuesday
ui-tool-datetime-weekday-3 = Wednesday
ui-tool-datetime-weekday-4 = Thursday
ui-tool-datetime-weekday-5 = Friday
ui-tool-datetime-weekday-6 = Saturday
ui-tool-datetime-month-1 = January
ui-tool-datetime-month-2 = February
ui-tool-datetime-month-3 = March
ui-tool-datetime-month-4 = April
ui-tool-datetime-month-5 = May
ui-tool-datetime-month-6 = June
ui-tool-datetime-month-7 = July
ui-tool-datetime-month-8 = August
ui-tool-datetime-month-9 = September
ui-tool-datetime-month-10 = October
ui-tool-datetime-month-11 = November
ui-tool-datetime-month-12 = December
ui-tool-datetime-help =
    Date/Time Converter

    Converts between human-readable dates and Unix timestamps.

    Usage:
    Enter a date or Unix epoch value. Supports multiple date formats and timezone conversion.
ui-tool-ulid-name = ULID Generator
ui-tool-ulid-description = ULID generator - 128-bit lexicographically sortable identifier (Crockford base32)
ui-tool-ulid-title = ULID Generator
ui-tool-ulid-result = Generated ULID
ui-tool-ulid-generate = Generate
ui-tool-ulid-copy = Copy
ui-tool-ulid-batch = Batch Generation
ui-tool-ulid-count = Count
ui-tool-ulid-generate-batch = Generate Batch
ui-tool-ulid-copy-batch = Copy all
ui-tool-ulid-help =
    ULID Generator

    Generates 128-bit lexicographically sortable identifiers.

    Format: 26 characters in Crockford base32 (no I, L, O, U).

    Structure:
    - First 10 chars: 48-bit Unix timestamp in milliseconds
    - Last 16 chars: 80 bits of cryptographically random data

    ULIDs generated in order sort in order. Useful as primary keys in distributed systems.
ui-tool-crontab-name = Crontab Builder
ui-tool-crontab-description = Crontab expression builder with human-readable preview
ui-tool-crontab-title = Crontab Builder
ui-tool-crontab-presets = Quick presets
ui-tool-crontab-preset-every-minute = Every minute
ui-tool-crontab-preset-every-hour = Every hour
ui-tool-crontab-preset-daily-midnight = Daily midnight
ui-tool-crontab-preset-weekdays-9am = Weekdays 9am
ui-tool-crontab-preset-weekly-sunday = Weekly Sunday
ui-tool-crontab-preset-monthly-1st = Monthly 1st
ui-tool-crontab-minute = Minute
ui-tool-crontab-hour = Hour
ui-tool-crontab-day-of-month = Day of Month
ui-tool-crontab-month = Month
ui-tool-crontab-day-of-week = Day of Week
ui-tool-crontab-every-minute = Every minute (*)
ui-tool-crontab-every-5-min = Every 5 minutes (*/5)
ui-tool-crontab-every-15-min = Every 15 minutes (*/15)
ui-tool-crontab-every-30-min = Every 30 minutes (*/30)
ui-tool-crontab-every-hour = Every hour (*)
ui-tool-crontab-every-day = Every day (*)
ui-tool-crontab-every-month = Every month (*)
ui-tool-crontab-every-day-of-week = Every day (*)
ui-tool-crontab-month-1 = Jan
ui-tool-crontab-month-2 = Feb
ui-tool-crontab-month-3 = Mar
ui-tool-crontab-month-4 = Apr
ui-tool-crontab-month-5 = May
ui-tool-crontab-month-6 = Jun
ui-tool-crontab-month-7 = Jul
ui-tool-crontab-month-8 = Aug
ui-tool-crontab-month-9 = Sep
ui-tool-crontab-month-10 = Oct
ui-tool-crontab-month-11 = Nov
ui-tool-crontab-month-12 = Dec
ui-tool-crontab-day-abbr-0 = Sun
ui-tool-crontab-day-abbr-1 = Mon
ui-tool-crontab-day-abbr-2 = Tue
ui-tool-crontab-day-abbr-3 = Wed
ui-tool-crontab-day-abbr-4 = Thu
ui-tool-crontab-day-abbr-5 = Fri
ui-tool-crontab-day-abbr-6 = Sat
ui-tool-crontab-day-0 = Sunday
ui-tool-crontab-day-1 = Monday
ui-tool-crontab-day-2 = Tuesday
ui-tool-crontab-day-3 = Wednesday
ui-tool-crontab-day-4 = Thursday
ui-tool-crontab-day-5 = Friday
ui-tool-crontab-day-6 = Saturday
ui-tool-crontab-copy = Copy
ui-tool-crontab-manual-edit = Manual edit (5-field cron expression)
ui-tool-crontab-placeholder = { "* * * * *" }
ui-tool-crontab-next-runs = Next 5 executions (this workstation's local time)
ui-tool-crontab-desc-every-minute = Runs every minute
ui-tool-crontab-desc-every-hour = Runs at the start of every hour
ui-tool-crontab-desc-every-day = Runs daily at midnight
ui-tool-crontab-desc-every-n-min = Runs every { $interval } minutes
ui-tool-crontab-desc-daily-at = Runs daily at { $time }
ui-tool-crontab-desc-weekly-at = Runs every { $day } at { $time }
ui-tool-crontab-desc-monthly-at = Runs on the { $day }th of every month at { $time }
ui-tool-crontab-desc-custom = Custom schedule: { $expression }
ui-tool-crontab-error-field-count = A cron expression must have exactly 5 fields separated by spaces
ui-tool-crontab-error-invalid-field = Invalid characters in field "{ $field }": { $value }
ui-tool-crontab-error-out-of-range = Field "{ $field }" values must be between { $min } and { $max }
ui-tool-crontab-error-malformed-field = Field "{ $field }" is not a number, a range or a step: { $value }
ui-tool-crontab-help =
    Crontab Builder

    Builds cron expressions with a human-readable preview.

    Usage:
    Configure minute, hour, day, month, and weekday fields. The next scheduled execution times are displayed.
ui-tool-sshconfig-name = SSH Config Generator
ui-tool-sshconfig-description = SSH client configuration file generator
ui-tool-sshconfig-title = SSH Config Generator
ui-tool-sshconfig-host-alias = Host alias
ui-tool-sshconfig-host-name = HostName
ui-tool-sshconfig-user = User
ui-tool-sshconfig-port = Port
ui-tool-sshconfig-identity-file = IdentityFile
ui-tool-sshconfig-proxy-jump = ProxyJump
ui-tool-sshconfig-forward-agent = ForwardAgent
ui-tool-sshconfig-alive-interval = ServerAliveInterval
ui-tool-sshconfig-generate = Generate
ui-tool-sshconfig-generate-all = Generate All from Heimdall
ui-tool-sshconfig-copy = Copy
ui-tool-sshconfig-error-host-required = HostName is required.
ui-tool-sshconfig-generate-all-hint =
    Open this tool from a session context to pre-fill fields.
    Use the form above to generate config blocks manually for each host.
ui-tool-sshconfig-empty = Configure options above to generate an SSH config block
ui-tool-sshconfig-help =
    SSH Config Generator

    Generates SSH client configuration files.

    Usage:
    Configure host entries with hostname, user, port, key file, and proxy settings. Export to ~/.ssh/config format.
ui-tool-json-name = JSON Formatter
ui-tool-json-description = JSON formatter, validator, and minifier
ui-tool-json-title = JSON Formatter
ui-tool-json-input = Input JSON
ui-tool-json-output = Output
ui-tool-json-prettify = Prettify
ui-tool-json-minify = Minify
ui-tool-json-copy = Copy output
ui-tool-json-placeholder = paste JSON here
ui-tool-json-empty = Paste JSON and press Prettify or Minify.
ui-tool-json-processing = Processing...
ui-tool-json-status-prettified =
    { $count ->
        [one] Prettified ({ $count } character)
       *[other] Prettified ({ $count } characters)
    }
ui-tool-json-status-minified =
    { $count ->
        [one] Minified ({ $count } character)
       *[other] Minified ({ $count } characters)
    }
ui-tool-json-status-error = Invalid JSON: { $error }
ui-tool-json-status-error-at = Error at line { $line }, position { $column }: { $error }
ui-tool-json-too-large = Input exceeds the 5 MB size limit.
ui-tool-json-help =
    JSON Formatter

    Formats (prettifies) or minifies JSON data.

    Usage:
    1. Paste or type JSON in the input field
    2. Click Prettify to format with indentation
    3. Click Minify to compact into a single line
    4. Copy the result to clipboard

    Features:
    - Syntax validation with error messages
    - Handles large JSON documents (up to 5 MB)
    - Preserves Unicode characters

    Keyboard:
    - Ctrl+Enter: Prettify
    - Ctrl+Shift+Enter: Minify

    Examples:
    - { "{" }"name":"value"{ "}" } → Prettified with 2-space indentation
    - Paste API responses for quick formatting
ui-tool-regex-name = Regex Tester
ui-tool-regex-description = Regular expression tester with match highlighting
ui-tool-regex-title = Regex Tester
ui-tool-regex-pattern = Pattern
ui-tool-regex-pattern-placeholder = regex pattern
ui-tool-regex-ignore-case = Ignore case
ui-tool-regex-multiline = Multiline
ui-tool-regex-singleline = Singleline
ui-tool-regex-test-text = Test text
ui-tool-regex-test-placeholder = test string
ui-tool-regex-matches = Matches
ui-tool-regex-copy = Copy matches
ui-tool-regex-count =
    { $count ->
        [one] { $count } match
       *[other] { $count } matches
    }
ui-tool-regex-match-entry = { "[" }{ $number }] Index { $index }: "{ $value }"
ui-tool-regex-group-entry = { "  " }Group { $number }: "{ $value }"
ui-tool-regex-status-valid = Valid regex
ui-tool-regex-status-invalid = Invalid regex: { $error }
ui-tool-regex-status-timeout = Regex evaluation timed out (ReDoS protection)
ui-tool-regex-unsupported-variable-lookbehind = Invalid regex: a look-behind whose length varies is not supported by this engine
ui-tool-regex-unsupported-balancing-group = Invalid regex: balancing groups (?<open-close>...) are not supported by this engine
ui-tool-regex-truncated = Showing first { $shown } of { $total } matches
ui-tool-regex-empty = Enter a regex pattern and test string above
ui-tool-regex-help =
    Regex Tester

    Tests regular expressions against sample text with real-time matching.

    Usage:
    1. Enter a regex pattern
    2. Enter test text
    3. Matches are highlighted and listed automatically

    Options:
    - Ignore Case: case-insensitive matching
    - Multiline: ^ and $ match line boundaries
    - Singleline: . matches newline characters

    Features:
    - Real-time highlighting of matches in the test text
    - Numbered match list with capture group details
    - Match count display
    - Copy all matches to clipboard

    Examples:
    - \b\w+@\w+\.\w+\b - Match email addresses
    - \d{ "{" }1,3{ "}" }\.\d{ "{" }1,3{ "}" }\.\d{ "{" }1,3{ "}" }\.\d{ "{" }1,3{ "}" } - Match IPv4 addresses
    - ^#.*$ (Multiline) - Match comment lines

    Engine:
    - Look-ahead, look-behind, backreferences, atomic groups and conditionals are supported.
    - Not supported: look-behind of varying length, balancing groups.
    - A test that takes longer than one second stops (ReDoS protection).
ui-tool-diff-name = Text Diff
ui-tool-diff-description = Side-by-side text comparison and difference viewer
ui-tool-diff-title = Text Diff
ui-tool-diff-original = Original
ui-tool-diff-modified = Modified
ui-tool-diff-original-placeholder = original text
ui-tool-diff-modified-placeholder = modified text
ui-tool-diff-output = Diff output
ui-tool-diff-compare = Compare
ui-tool-diff-swap = Swap
ui-tool-diff-clear = Clear
ui-tool-diff-copy = Copy diff
ui-tool-diff-ignore-whitespace = Ignore whitespace
ui-tool-diff-ignore-case = Ignore case
ui-tool-diff-auto-compare = Auto-compare
ui-tool-diff-stats = +{ $added } additions, -{ $removed } deletions, { $unchanged } unchanged
ui-tool-diff-status-done =
    { $count ->
        [one] Diff complete: { $count } line
       *[other] Diff complete: { $count } lines
    }
ui-tool-diff-status-too-large = Input exceeds { $max } lines. Please reduce the text size.
ui-tool-diff-comparing = Comparing...
ui-tool-diff-original-header = --- original
ui-tool-diff-modified-header = +++ modified
ui-tool-diff-empty = Enter original and modified text, then press Compare.
ui-tool-diff-help =
    Text Diff

    Compares two texts side by side and highlights differences.

    Usage:
    Paste text in both panels. Additions, deletions, and changes are color-coded.
ui-tool-textcase-name = Text Case Converter
ui-tool-textcase-description = Text case converter (upper, lower, camel, snake, kebab)
ui-tool-textcase-title = Text Case Converter
ui-tool-textcase-input = Input Text
ui-tool-textcase-placeholder = text to convert
ui-tool-textcase-conversions = Conversions
ui-tool-textcase-output = Output
ui-tool-textcase-copy = Copy
ui-tool-textcase-camel = camelCase
ui-tool-textcase-pascal = PascalCase
ui-tool-textcase-snake = snake_case
ui-tool-textcase-kebab = kebab-case
ui-tool-textcase-upper = UPPER CASE
ui-tool-textcase-lower = lower case
ui-tool-textcase-title-case = Title Case
ui-tool-textcase-constant = CONSTANT_CASE
ui-tool-textcase-empty = Enter text and select a case conversion.
ui-tool-textcase-help =
    Text Case Converter

    Converts text between multiple case formats.

    Supported formats: UPPER, lower, Title Case, camelCase, PascalCase, snake_case, kebab-case, CONSTANT_CASE, and more.
ui-tool-password-name = Password Generator
ui-tool-password-description = Secure random password generator with customizable rules
ui-tool-password-title = Password Generator
ui-tool-password-generate = Generate
ui-tool-password-generate-tooltip = Generate new password
ui-tool-password-copy = Copy
ui-tool-password-length = Length
ui-tool-password-total-length = Total length: { $count } characters
ui-tool-password-uppercase = Uppercase (A-Z)
ui-tool-password-lowercase = Lowercase (a-z)
ui-tool-password-digits = Digits (0-9)
ui-tool-password-symbols = Specials (!@#$...)
ui-tool-password-mode = Mode:
ui-tool-password-mode-random = Random
ui-tool-password-mode-syllable = Syllable
ui-tool-password-mode-passphrase = Passphrase
ui-tool-password-mode-leet = Leet
ui-tool-password-mode-random-desc = Random characters from selected character sets
ui-tool-password-mode-syllable-desc = Pronounceable consonant-vowel pairs (easy to remember)
ui-tool-password-mode-passphrase-desc = Dictionary words separated by a delimiter
ui-tool-password-mode-leet-desc = One word rewritten in leet, with digits and specials added
ui-tool-password-case = Case
ui-tool-password-case-mixed = Mixed
ui-tool-password-case-lower = Lowercase
ui-tool-password-case-upper = Uppercase
ui-tool-password-case-title = Title Case
ui-tool-password-case-alternating = Alternating
ui-tool-password-case-word = Word Case
ui-tool-password-case-inverse = Inverse
ui-tool-password-case-blocks = Pattern
ui-tool-password-word-count = Word count
ui-tool-password-separator = Separator
ui-tool-password-language = Language
ui-tool-password-word-list-size = { $words } words, { $bits } bits each
ui-tool-password-lang-english = English
ui-tool-password-lang-french = French
ui-tool-password-lang-spanish = Spanish
ui-tool-password-lang-latin = Latin
ui-tool-password-strength-critical = Critical
ui-tool-password-strength-weak = Weak
ui-tool-password-strength-fair = Fair
ui-tool-password-strength-good = Good
ui-tool-password-strength-strong = Strong
ui-tool-password-bits = { $bits } bits
ui-tool-password-issue-too-short = Too short (< 8 characters)
ui-tool-password-issue-no-upper = No uppercase letters
ui-tool-password-issue-no-lower = No lowercase letters
ui-tool-password-issue-no-digit = No digits
ui-tool-password-issue-no-special = No special characters
ui-tool-password-issue-chosen-word = A word you chose yourself counts for nothing in the strength shown
ui-tool-password-issue-floor-unreachable = These settings cannot guarantee { $floor } bits. The most they can reach is { $ceiling }, so nothing was changed
ui-tool-password-classes-not-promised = This password is an ordinary draw: the length cannot hold one of every kind selected.
ui-tool-password-counts-cut = This length has room for { $digits } digits and { $specials } specials.
ui-tool-password-floor-raised = This password used { $used } where you set { $chosen }, to reach the minimum. Your setting is unchanged.
ui-tool-password-floor-set-length = Length set to { $length } to guarantee { $floor } bits.
ui-tool-password-floor-set-syllable = Set to { $length } characters with { $digits } digits and { $specials } specials, to guarantee { $floor } bits.
ui-tool-password-floor-set-passphrase = Set to { $words } words with { $digits } digits and { $specials } specials, to guarantee { $floor } bits.
ui-tool-password-floor-set-leet = Set to { $digits } digits and { $specials } specials, to guarantee { $floor } bits.
ui-tool-password-presets-unreadable = The saved presets could not be read. They are left untouched, and changes to presets or settings will not be saved.
ui-tool-password-exclude-ambiguous = Exclude ambiguous (0O, 1lI)
ui-tool-password-cli-safe = CLI-safe (exclude shell chars)
ui-tool-password-layout-safe = Layout-safe (AZERTY/QWERTY compatible)
ui-tool-password-custom-specials = Custom specials:
ui-tool-password-specials-usable = Of these, the generator will use: { $specials }
ui-tool-password-specials-none-usable = None of these can be used: a special character has to be ASCII punctuation, typeable on any keyboard
ui-tool-password-clipboard-auto-clear = Auto-clear clipboard
ui-tool-password-clipboard-clear-hint = Clipboard clears in { $seconds } s
ui-tool-password-clipboard-cleared = Clipboard cleared
ui-tool-password-seconds = s
ui-tool-password-remember-settings = Remember my settings
ui-tool-password-advanced = Advanced
ui-tool-password-advanced-tooltip = Open the advanced options
ui-tool-password-preset-label = Preset:
ui-tool-password-preset-tooltip = Pick a preset, or Save to keep the settings you have now
ui-tool-password-preset-custom = Custom
ui-tool-password-presets-saved = Saved: { $name }
ui-tool-password-preset-pin4 = PIN 4
ui-tool-password-preset-pin6 = PIN 6
ui-tool-password-preset-wifi = WiFi
ui-tool-password-preset-api-key = API Key
ui-tool-password-preset-mysql = MySQL
ui-tool-password-preset-ssh = SSH
ui-tool-password-preset-syl-easy = Easy 18
ui-tool-password-preset-syl-balanced = Balanced 24
ui-tool-password-preset-syl-strong = Strong 30
ui-tool-password-preset-passphrase4 = 4 words
ui-tool-password-preset-passphrase6 = 6 words
ui-tool-password-save-preset = Save Preset
ui-tool-password-save-preset-tooltip = Save custom preset
ui-tool-password-save-preset-prompt = Enter a name for this preset:
ui-tool-password-delete-preset = Delete
ui-tool-password-delete-preset-tooltip = Delete the saved preset that is selected
ui-tool-password-delete-preset-title = Delete Preset
ui-tool-password-delete-preset-confirm = Delete preset "{ $name }"?
ui-tool-password-entropy-floor = Minimum strength:
ui-tool-password-entropy-floor-off = No minimum
ui-tool-password-phonetic = Phonetic:
ui-tool-password-copy-phonetic = Copy phonetic
ui-tool-password-keyboard-hint = Enter: regenerate - Escape: clear
ui-tool-password-quick-length = Quick:
ui-tool-password-history = Recent passwords
ui-tool-password-clear-history = Clear
ui-tool-password-clear-history-tooltip = Clear history
ui-tool-password-history-empty = Generated passwords will appear here
ui-tool-password-syl-step-note = Increments by 2 (consonant-vowel pairs)
ui-tool-password-syl-step-note-cvc = Mix of 2 and 3 character syllables
ui-tool-password-syl-cvc = Closed syllables (CVC)
ui-tool-password-syl-cvc-hint = bat, fen instead of ba, fe - sounds more natural
ui-tool-password-syl-structure = Structure:
ui-tool-password-leet-word = Base word
ui-tool-password-leet-random-word = Draw the word at random
ui-tool-password-leet-full-substitution = Rewrite every letter the table covers
ui-tool-password-leet-word-source = Word drawn:
ui-tool-password-blocks = Case pattern:
ui-tool-password-blocks-hint = Click a block to cycle it: U upper, l lower, T title
ui-tool-password-blocks-random = Shuffle
ui-tool-password-blocks-auto-sync = One block per syllable
ui-tool-password-blocks-auto-sync-words = One block per word
ui-tool-password-blocks-add = Add a block
ui-tool-password-blocks-remove = Remove a block
ui-tool-password-blocks-all-upper = All blocks uppercase
ui-tool-password-blocks-all-lower = All blocks lowercase
ui-tool-password-blocks-all-title = All blocks title case
ui-tool-password-placement = Placement
ui-tool-password-placement-random = Random
ui-tool-password-placement-start = Start
ui-tool-password-placement-end = End
ui-tool-password-placement-middle = Middle
ui-tool-password-placement-positions = By position
ui-tool-password-placement-bar = Placement bar:
ui-tool-password-placement-bar-hint = Drag a cursor, or focus it and use the arrows
ui-tool-password-placement-distribute = Spread evenly
ui-tool-password-batch-count = How many:
ui-tool-password-batch = Generated batch:
ui-tool-password-batch-mask = Hide
ui-tool-password-batch-copy-all = Copy all
ui-tool-password-batch-export = Export
ui-tool-password-batch-export-failed = Export failed: { $error }
ui-tool-password-text-filter = Text files
ui-tool-password-crack-time = Crack time: { $time }
ui-tool-password-crack-assumption = average case, at { $rate } guesses per second against a stolen hash
ui-tool-password-crack-instant = instant
ui-tool-password-crack-forever = billions of years
ui-tool-password-help =
    Password Generator

    Generates secure passwords using four modes.

    Modes:
    1. Random: fully random characters from a configurable charset
    2. Syllable: pronounceable passwords built from consonant-vowel pairs
    3. Passphrase: word-based passwords using a dictionary
    4. Leet: one word rewritten in leet, with digits and specials added

    Features:
    - Real-time strength indicator with entropy calculation
    - Estimated crack time display
    - NATO phonetic alphabet readout
    - Layout-safe mode (avoids QWERTY/AZERTY differences)
    - CLI-safe mode (avoids shell metacharacters)
    - Quick presets (PIN, Wi-Fi, API Key, SSH, etc.)
    - Custom presets: save and recall your own configurations
    - Password history (last 10)

    Keyboard:
    - Enter: regenerate password
    - Escape: clear output

ui-tool-sshkey-name = SSH Key Generator
ui-tool-sshkey-description = SSH key pair generator (RSA, Ed25519, ECDSA)
ui-tool-sshkey-title = SSH Key Generator
ui-tool-sshkey-algorithm = Algorithm
ui-tool-sshkey-rsa-2048 = RSA (2048)
ui-tool-sshkey-rsa-4096 = RSA (4096)
ui-tool-sshkey-ed25519 = Ed25519
ui-tool-sshkey-comment = Comment
ui-tool-sshkey-comment-placeholder = user@hostname
ui-tool-sshkey-passphrase = Passphrase
ui-tool-sshkey-passphrase-hint = Optional. Encrypts the private key with AES-256-CBC.
ui-tool-sshkey-generate = Generate
ui-tool-sshkey-generating = Generating...
ui-tool-sshkey-copy = Copy
ui-tool-sshkey-save = Save
ui-tool-sshkey-show = Show
ui-tool-sshkey-hide = Hide
ui-tool-sshkey-fingerprint = Fingerprint
ui-tool-sshkey-public-key = Public Key
ui-tool-sshkey-private-key = Private Key
ui-tool-sshkey-ed25519-notice = Ed25519 keys provide strong security with compact 256-bit keys.
ui-tool-sshkey-public-filter = SSH Public Key
ui-tool-sshkey-private-filter = PEM Private Key
ui-tool-sshkey-help =
    SSH Key Generator

    Generates SSH key pairs for secure authentication.

    Usage:
    1. Select algorithm: RSA 2048, RSA 4096, or Ed25519
    2. Enter an optional comment (default: user@hostname)
    3. Enter an optional passphrase for private key encryption
    4. Click Generate

    Output:
    - Public key in OpenSSH format (ssh-rsa / ssh-ed25519)
    - Private key in PKCS#8 PEM format
    - SHA-256 fingerprint

    Note:
    - RSA 4096 is recommended for maximum compatibility
    - Keys with passphrases are encrypted using AES-256-CBC

    Tip: Copy the public key and add it to ~/.ssh/authorized_keys on the remote server.
ui-tool-certgen-name = Certificate Generator
ui-tool-certgen-description = Self-signed certificate generator for development and testing
ui-tool-certgen-title = Certificate Generator
ui-tool-certgen-subject = Subject
ui-tool-certgen-cn = Common Name (CN)
ui-tool-certgen-org = Organization (O)
ui-tool-certgen-country = Country (C)
ui-tool-certgen-options = Options
ui-tool-certgen-key-size = Key Size
ui-tool-certgen-rsa-2048 = RSA 2048
ui-tool-certgen-rsa-4096 = RSA 4096
ui-tool-certgen-validity = Validity (days)
ui-tool-certgen-san = Subject Alt Names
ui-tool-certgen-san-hint = Comma-separated hostnames or IPs (e.g. server1.local, 10.0.0.1)
ui-tool-certgen-type = Certificate Type
ui-tool-certgen-type-self-signed = Self-signed leaf
ui-tool-certgen-type-ca-leaf = CA + Leaf pair
ui-tool-certgen-generate = Generate
ui-tool-certgen-generating = Generating...
ui-tool-certgen-fingerprint = Fingerprint
ui-tool-certgen-copy = Copy
ui-tool-certgen-show = Show
ui-tool-certgen-hide = Hide
ui-tool-certgen-cert-pem = Certificate (PEM)
ui-tool-certgen-key-pem = Private Key (PEM)
ui-tool-certgen-ca-cert-pem = CA Certificate (PEM)
ui-tool-certgen-ca-key-pem = CA Private Key (PEM)
ui-tool-certgen-leaf-cert-pem = Leaf Certificate (PEM)
ui-tool-certgen-leaf-key-pem = Leaf Private Key (PEM)
ui-tool-certgen-save-pem = Save .pem
ui-tool-certgen-save-pfx = Save .pfx
ui-tool-certgen-ok = OK
ui-tool-certgen-cancel = Cancel
ui-tool-certgen-pfx-password-title = PFX Password
ui-tool-certgen-pfx-password-prompt = Enter a password for the PFX file (can be empty):
ui-tool-certgen-error-cn-required = Please enter a Common Name (CN).
ui-tool-certgen-error-invalid-validity = Please enter a valid number of days (1 or more).
ui-tool-certgen-error-generation = Certificate generation failed: { $error }
ui-tool-certgen-error-export = PFX export failed: { $error }
ui-tool-certgen-pem-filter = PEM Certificate
ui-tool-certgen-pfx-filter = PFX/PKCS#12
ui-tool-certgen-help =
    Certificate Generator

    Generates self-signed X.509 certificates for development and testing.

    Usage:
    Configure subject, validity, key size, and SANs, then generate and export the certificate.
ui-tool-pwdaudit-name = Password Auditor
ui-tool-pwdaudit-description = Password strength analyzer with policy compliance checks
ui-tool-pwdaudit-title = Password Policy Checker
ui-tool-pwdaudit-input = Password
ui-tool-pwdaudit-placeholder = Enter a password
ui-tool-pwdaudit-show = Show password
ui-tool-pwdaudit-hide = Hide password
ui-tool-pwdaudit-policy = Policy
ui-tool-pwdaudit-policy-nist = NIST 800-63B
ui-tool-pwdaudit-policy-anssi = ANSSI
ui-tool-pwdaudit-policy-custom = Custom
ui-tool-pwdaudit-strength = Strength
ui-tool-pwdaudit-length = Length
ui-tool-pwdaudit-uppercase = Uppercase
ui-tool-pwdaudit-lowercase = Lowercase
ui-tool-pwdaudit-digits = Digits
ui-tool-pwdaudit-symbols = Symbols
ui-tool-pwdaudit-entropy = Entropy
ui-tool-pwdaudit-common = Common password
ui-tool-pwdaudit-patterns = Patterns detected
ui-tool-pwdaudit-pass = Pass
ui-tool-pwdaudit-fail = Fail
ui-tool-pwdaudit-warn = Warning
ui-tool-pwdaudit-score-weak = Weak
ui-tool-pwdaudit-score-fair = Fair
ui-tool-pwdaudit-score-good = Good
ui-tool-pwdaudit-score-strong = Strong
ui-tool-pwdaudit-empty = Enter a password to analyze its strength
ui-tool-pwdaudit-entropy-bits = { $bits } bits
ui-tool-pwdaudit-length-detail = { $length } characters (minimum: { $minimum })
ui-tool-pwdaudit-pattern-repeat = Repeated characters
ui-tool-pwdaudit-pattern-sequence = Sequential characters
ui-tool-pwdaudit-pattern-keyboard = Keyboard pattern
ui-tool-pwdaudit-not-in-common-list = Not in common password list
ui-tool-pwdaudit-in-common-list = Found in common password list
ui-tool-pwdaudit-help =
    Password Policy Checker

    Analyzes password strength against industry standards.

    Policies:
    - NIST 800-63B: Focuses on length over complexity. Minimum 8 characters, checks against common passwords.
    - ANSSI: French standard requiring 12+ characters with uppercase, lowercase, digits, and symbols.
    - Custom: Configure your own rules.

    Analysis includes:
    - Character class coverage
    - Shannon entropy calculation
    - Common password dictionary check (top 100)
    - Pattern detection (keyboard walks, sequences, repeats)
    - Overall strength score (0-100)
ui-tool-password-saved-elsewhere =
    { $count ->
        [one] { $count } more saved in another mode.
       *[other] { $count } more saved in other modes.
    }
ui-tool-password-crack-seconds =
    { $count ->
        [one] { $count } second
       *[other] { $count } seconds
    }
ui-tool-password-crack-minutes =
    { $count ->
        [one] { $count } minute
       *[other] { $count } minutes
    }
ui-tool-password-crack-hours =
    { $count ->
        [one] { $count } hour
       *[other] { $count } hours
    }
ui-tool-password-crack-days =
    { $count ->
        [one] { $count } day
       *[other] { $count } days
    }
ui-tool-password-crack-years =
    { $count ->
        [one] { $count } year
       *[other] { $count } years
    }
ui-tool-password-crack-centuries =
    { $count ->
        [one] { $count } century
       *[other] { $count } centuries
    }
ui-tool-password-remember-settings-note = Reopens the tool where you left it. Kept on this computer, in the Heimdall settings folder, readable by your account alone.
ui-tool-sshkey-error = Key generation failed: { $error }
ui-tool-sshkey-save-failed = Saving failed: { $error }
ui-tool-certgen-save-failed = Saving failed: { $error }
ui-tunnels-page-title = Active Tunnels
ui-import-dropped-rd-gateway = through a Remote Desktop Gateway
ui-error-rd-gateway = This server is reached through the Remote Desktop Gateway { $gateway }, which the built-in client does not go through yet.
ui-error-credential-guard-required = Credential Guard is required but is not running on this computer, or its state could not be checked
ui-profile-resolution-auto = Auto (recommended)
ui-profile-resolution-auto-desc = Heimdall picks the best mode based on the host monitor and whether the session is fullscreen or windowed.
ui-profile-resolution-multi-monitor = Multi-monitor
ui-profile-resolution-multi-monitor-unavailable = Multi-monitor (requires multiple monitors)
ui-resolution-mode-auto = Auto
ui-resolution-mode-multi-monitor = Multi-monitor
ui-profile-aspect-ratio = Aspect ratio
ui-profile-aspect-stretch = Stretch (fill)
ui-profile-aspect-ratio-choice = { $wide }:{ $high }
ui-profile-rdp-session-mode = Session mode
ui-profile-rdp-mode-embedded = Embedded (integrated)
ui-profile-rdp-mode-external = External (mstsc.exe)
ui-profile-rdp-mode-external-desc = Launch RDP in a separate mstsc.exe window. Remote Desktop Connection asks for the password itself.
ui-profile-field-rd-gateway = RD Gateway server
ui-profile-rd-gateway-placeholder = rdgateway.example.com (empty = direct connection)
ui-profile-rd-gateway-hint = Microsoft Remote Desktop Gateway used to reach this host over HTTPS. Not the same as the SSH jump host configured above.
ui-profile-rd-gateway-mstsc = With a gateway, this server opens in Remote Desktop Connection (mstsc.exe): the built-in client does not go through one yet.
ui-profile-error-rd-gateway = The RD Gateway must be a valid host name or IP address.
ui-fullscreen-exit = Exit fullscreen
ui-fullscreen-exit-tooltip = F11, Ctrl+Shift+F11, or Escape outside a terminal or a remote desktop
ui-files-selected-with-size = { $selection } ({ $size })
ui-files-special-mark = { $name } ({ $kind })
ui-files-tooltip-type = Type: { $kind }
ui-files-tooltip-size = Size: { $size }
ui-files-tooltip-modified = Modified: { $at }
ui-files-tooltip-permissions = Permissions: { $permissions }
ui-files-tooltip-owner = Owner: { $owner }
ui-files-tooltip-time = { $day } { $time } UTC
ui-tree-expand-all = Expand all
ui-tree-collapse-all = Collapse all
ui-sidebar-hide-tooltip = Hide sidebar (Ctrl+B)
ui-sidebar-show-tooltip = Show sidebar (Ctrl+B)
ui-nav-quick-connect = Quick Connect (Ctrl+K)
ui-nav-quick-connect-tooltip = Quick Connect (Ctrl+K)
ui-profile-toggle-strict-server-auth = Require server identity validation
ui-error-rdp-server-not-authenticated = The server's identity could not be validated: this computer's certificate authorities do not vouch for its certificate. Strict server authentication refuses it, even when it was trusted before.
ui-certificate-subject = Subject: { $subject }
ui-certificate-issuer = Issuer: { $issuer }
ui-certificate-validity = Valid from / until: { $from } - { $until }{ $period ->
    [expired] {" "}(expired)
    [future] {" "}(not yet valid)
   *[current] {""}
}
ui-certificate-validation-issue = Validation issue: { $issue }
ui-certificate-renewed = Renewed certificate: same key, new certificate. The server presents another certificate on the key you trusted. A renewal is routine, but whoever holds the key could also have made it: approve it only if you expect this renewal.
ui-certificate-renewed-previous = Certificate on record valid from / until: { $from } - { $until }
ui-certificate-issue-self-signed = The certificate is self-signed: no certificate authority vouches for it.
ui-certificate-issue-unknown-issuer = It was issued by a certificate authority this computer does not trust.
ui-certificate-issue-expired = The certificate has expired.
ui-certificate-issue-not-yet-valid = The certificate is not valid yet.
ui-certificate-issue-name-mismatch = The certificate was issued for another name than this server's.
ui-certificate-issue-wrong-purpose = The certificate is not meant for a server: its key usage names other purposes.
ui-certificate-issue-revoked = Its issuer has revoked the certificate.
ui-certificate-issue-no-system-store = This computer has no certificate authority to check it against.
ui-certificate-issue-other = The certificate did not pass this computer's validation.
ui-session-copy-anonymous-button = Copy anonymized report
ui-error-report-anonymous-header = { $protocol } diagnostic report (anonymized)
ui-error-report-kind = Failure:
ui-error-report-anonymous-hint = Includes the time, the number of gateways, how long the session was connected, the application version and the kind of failure. Excludes server addresses, gateway names, account names and error message text.
ui-hostkey-algorithm = Algorithm: { $algorithm }
ui-tunnels-column-started = Started
ui-tunnels-column-state = State
ui-tunnels-column-connections = Connections
ui-tunnels-manage-gateways = Manage gateways in Settings...
ui-settings-powershell-policy = PowerShell Execution Policy
ui-settings-powershell-policy-hint = Applied when launching local PowerShell/pwsh sessions
ui-settings-powershell-policy-default = Default
ui-settings-ctrl-v = Ctrl+V in a terminal
ui-settings-ctrl-v-always = Pastes
ui-settings-ctrl-v-outside = Pastes, except in full-screen programs (vim, less...)
ui-settings-ctrl-v-never = Is sent to the session (Ctrl+Shift+V pastes)
ui-settings-ctrl-k = Ctrl+K in a terminal
ui-settings-ctrl-k-quick-connect = Opens Quick Connect
ui-settings-ctrl-k-send = Is sent to the session (Ctrl+Shift+K opens Quick Connect)
ui-connect-via = via { $route }
ui-tree-changed-move = Sessions moved.
ui-tree-changed-reorder = Sessions reordered.
ui-tree-changed-rename = Session renamed.
ui-tree-changed-folder-move = Folder moved.
ui-tree-changed-folder-rename = Folder renamed.
ui-tree-changed-folder-sort = Sorted A to Z.
ui-tree-undo = Undo
ui-status-reordered-one = Moved { $name } within { $folder }
ui-status-reordered = Moved { $count } sessions within { $folder }
ui-status-folder-sorted = Sorted { $folder } from A to Z
ui-status-top-level-sorted = Top-level folders sorted from A to Z
ui-status-top-level-sort-failed = Could not sort the top-level folders.
ui-status-undo-conflict = Cannot undo: the affected sessions or folders have changed since this action.
ui-tree-no-folder-zone = Drop here to take it out of its folder
ui-tree-no-folder-zone-tooltip = Drop a session or a folder here to take it out of its folder.
ui-tree-filter-chip-remove = ✕
ui-tree-filter-chip-tooltip = Remove filter: { $filter }
ui-tree-filter-result-count = { $shown } / { $total ->
    [one] { $total } session
   *[other] { $total } sessions
}
ui-tree-selection-count = { $count } sessions selected
ui-tree-selection-move = Move
ui-tree-selection-more = More actions
ui-tunnels-session-routes = Sessions through a gateway ({ $count })
ui-tunnels-session-route-local = -
ui-tunnels-session-route-local-tooltip = Carried inside Heimdall: no local port
ui-tunnels-close-all-tooltip = Closes the tunnels opened by hand; sessions through a gateway stay open
ui-tab-route-badge = via
ui-tab-route-badge-healthy = Active tunnels
ui-tab-route-badge-unhealthy = Active tunnels - at least one is unhealthy
ui-tab-tooltip-endpoint = { $endpoint } ({ $protocol })
ui-tab-tooltip-user = User: { $user }
ui-tab-tooltip-folder = Folder: { $folder }
ui-tab-tooltip-state = State: { $state }
ui-tab-close-named = Close { $name }
ui-origin-rdp-file = Imported from RDP file
ui-origin-openssh = Imported from OpenSSH config
ui-origin-putty = Imported from PuTTY registry
ui-origin-mremoteng = Imported from mRemoteNG
ui-origin-mobaxterm = Imported from MobaXterm
ui-origin-rdcman = Imported from RDCMan
ui-desktop-shortcuts = Keyboard shortcuts...
ui-desktop-shares-clipboard = Clipboard
ui-desktop-shares-clipboard-tooltip = Clipboard redirection
ui-desktop-shares-drives = Drives
ui-desktop-shares-drives-tooltip = Drive redirection
ui-desktop-shares-audio = Sound
ui-desktop-shares-audio-tooltip = Audio redirection
ui-desktop-shares-printers = Printers
ui-desktop-shares-printers-tooltip = Printer redirection
ui-desktop-shares-com-ports = COM ports
ui-desktop-shares-com-ports-tooltip = COM port redirection
ui-desktop-shares-smart-cards = Smart cards
ui-desktop-shares-smart-cards-tooltip = Smart card redirection
ui-desktop-shares-usb = USB
ui-desktop-shares-usb-tooltip = USB redirection
ui-desktop-shares-multi-monitor = Multi-monitor
ui-desktop-shares-multi-monitor-tooltip = Multi-monitor
ui-rdp-redirection-on = { $name }: enabled
ui-rdp-redirection-off = { $name }: disabled
ui-rdp-redirection-unsupported = { $name }: not supported yet by the built-in client
ui-rdp-redirections-more = +{ $count }
ui-rdp-redirections-more-tooltip = Show disabled redirections
ui-rdp-health-healthy = Connected
ui-rdp-health-transitional = In transition
ui-rdp-health-faulted = Faulted
ui-rdp-health-idle = Idle
ui-rdp-health-tooltip = Session health: { $state }
ui-rdp-phase-preparing = Preparing the embedded Remote Desktop session.
ui-rdp-phase-connecting = Connecting...
ui-rdp-phase-loading = Loading the remote desktop session...
ui-rdp-phase-connected = Connected
ui-rdp-phase-progress = { $phase } ({ $step } of { $steps })
ui-rdp-reconnect-elapsed = { $seconds }s elapsed
ui-rdp-letterbox-hint = Fixed { $width }x{ $height } - resize the window or change resolution to fill.
ui-settings-rdp-connect-timeout = RDP connection watchdog timeout (0 = off)
ui-settings-rdp-resize-delay = Resolution stabilization delay after connect (0 = off)
ui-settings-rdp-resize-delay-refused = RDP resize delay must be zero or between { $min } and { $max } ms.
ui-settings-rdp-keep-alive-interval = Session keep-alive interval
ui-settings-rdp-keep-alive-interval-refused = RDP keep-alive interval must be between { $min } and { $max } ms.
ui-settings-rdp-builtin-compression = Compress in the built-in client
ui-settings-rdp-builtin-compression-hint = Applies to the built-in RDP client only, for profiles with RDP compression enabled. Remote Desktop Connection follows the profile.
ui-settings-rdp-connect-timeout-off = Off
ui-settings-rdp-connect-timeout-seconds = { $seconds } s
ui-shortcuts-release-desktop = Give the keyboard back from a remote desktop

## The migration from the legacy PowerShell Heimdall, as the C# says it.
ui-legacy-migration-title = Legacy Migration
ui-legacy-migration-offer = A legacy Heimdall installation was detected in { $path }, holding { $profiles ->
    [one] { $profiles } server
   *[other] { $profiles } servers
} and { $gateways ->
    [one] { $gateways } SSH gateway
   *[other] { $gateways } SSH gateways
}. Would you like to import your servers and settings?
ui-legacy-migration-import = Import
ui-legacy-migration-decline = Do not import
ui-legacy-migration-success = { $count ->
    [one] { $count } server imported successfully.
   *[other] { $count } servers imported successfully.
}
ui-legacy-migration-partial = Migration completed with skipped profiles: { $examined } examined, { $imported } imported, { $skipped } skipped.
ui-legacy-migration-partial-item = #{ $index } - { $name }: { $reason }
ui-legacy-migration-left-off = Settings not changed, because the change would weaken security:
ui-legacy-migration-exposed = Profiles that share drives, USB, webcam or serial ports, or have NLA off: { $names }
ui-legacy-migration-review = Review settings
ui-legacy-migration-kept = Kept as changed here: { $names }
ui-legacy-migration-unnamed = Unnamed profile
ui-legacy-migration-invalid-field = invalid legacy field value
ui-legacy-migration-omitted = { $count ->
    [one] { $count } additional skipped profile not shown.
   *[other] { $count } additional skipped profiles not shown.
}
ui-legacy-migration-projects = { $count ->
    [one] { $count } project was not imported: Heimdall has no projects.
   *[other] { $count } projects were not imported: Heimdall has no projects.
}
ui-legacy-migration-secrets = Passwords, passphrases, the PIN and program paths of the legacy version are not imported: Heimdall asks for each password again at the next connection.
ui-legacy-migration-key-paths = { $count ->
    [one] { $count } key path was left out: it was not a file on a local drive (network, device or relative path). Choose the key again in the profile or gateway.
   *[other] { $count } key paths were left out: they were not files on a local drive (network, device or relative paths). Choose the keys again in the profiles or gateways.
}
ui-legacy-migration-settings-not-saved = The settings of the legacy version could not be saved. See the log for details.
ui-settings-legacy-migration = Legacy migration
ui-settings-legacy-migration-description = Allow the legacy migration offer to appear again at the next startup if the legacy source is still available and the current server inventory is empty.
ui-settings-legacy-migration-reoffer = Offer legacy migration at next startup
ui-settings-legacy-migration-unavailable = This becomes available only after you decline a migration offer at startup.
ui-status-legacy-migration-reoffered = The legacy migration offer can appear again at the next startup. No migration was started now.
ui-status-legacy-migration-reoffer-failed = The legacy migration preference could not be saved. The existing startup behavior was not changed.
ui-onboarding-sessions-title = Connect to Sessions
ui-onboarding-sessions-body = Manage RDP, SSH, SFTP, VNC and more from a single interface. Add your first session or import from MobaXterm, mRemoteNG, or RDCMan.
ui-onboarding-add-title = Add your first session
ui-onboarding-add-body = The + button at the top of the sessions list creates a session, a tool, a folder or an SSH gateway. You can also import from MobaXterm, mRemoteNG or RDCMan.
ui-onboarding-search-title = Find anything quickly
ui-onboarding-search-body = Filter sessions and tools as you type. It matches names, hosts and tags.
ui-onboarding-tools-title = Built-in Tools
ui-onboarding-tools-body = { $count } network, security, encoding and system tools at your fingertips. Access them from the Tools tab or press Ctrl+K.
ui-onboarding-quick-connect-title = Quick Connect
ui-onboarding-quick-connect-body = Press Ctrl+K to open the Command Palette. Type a hostname, IP address, or tool name to instantly connect or launch.
ui-onboarding-settings-title = Settings, and this tour
ui-onboarding-settings-body = Protocol defaults, appearance and security live in the Settings tab. So does Show the tour again, under Welcome tour, whenever you want it.
ui-onboarding-skip = Skip
ui-onboarding-next = Next
ui-onboarding-get-started = Get Started
ui-onboarding-save-failed = Heimdall couldn't save setup completion. Check access to the configuration folder, then try again.
ui-settings-onboarding = Welcome tour
ui-settings-onboarding-replay = Show the tour again
ui-settings-onboarding-hint = Replays the short introduction shown on first launch. You can leave it at any time and come back here.
ui-profile-rdp-monitors-refresh = Refresh
ui-profile-resolution-switch-auto = Switch to Auto
ui-macros-edit-named = Edit "{ $name }"
# The C# Network tab's connection path diagram.
ui-profile-path-title = Connection path
ui-profile-path-headline-tunnel = Heimdall will create an SSH tunnel before opening the session.
ui-profile-path-headline-direct = Heimdall will connect directly to the destination host.
ui-profile-path-your-pc = Your PC
ui-profile-path-gateway = Gateway
ui-profile-path-destination = Destination
ui-profile-path-client-tunnel = Local tunnel on localhost:{ $port }
ui-profile-path-client-direct = Direct outbound connection
ui-profile-path-destination-server = Destination server
ui-profile-path-ssh-tunnel = SSH tunnel
ui-profile-path-no-gateway = No gateway selected
ui-profile-path-no-ssh-gateway = No SSH gateway selected
ui-profile-path-arrow = →
ui-profile-path-session-rdp = RDP session
ui-profile-path-session-ftp = FTP session
ui-profile-path-session-sftp = SFTP session
ui-profile-path-session-ssh = SSH session
ui-profile-path-session-winrm = WinRM session
ui-profile-path-session-vnc = VNC session
ui-profile-path-session-telnet = Telnet session
ui-profile-path-session-citrix = Citrix session
ui-profile-path-session-local = Local shell

ui-tool-sshaudit-name = SSH Key Auditor
ui-tool-sshaudit-description = SSH key auditor with algorithm strength rating
ui-tool-sshaudit-title = SSH Key Auditor
ui-tool-sshaudit-input = Paste SSH key (public or private, OpenSSH or PEM format)
ui-tool-sshaudit-browse = Browse...
ui-tool-sshaudit-details = Key Details
ui-tool-sshaudit-findings = Security Findings
ui-tool-sshaudit-algorithm = Algorithm
ui-tool-sshaudit-key-size = Key Size
ui-tool-sshaudit-fingerprint = Fingerprint
ui-tool-sshaudit-format = Format
ui-tool-sshaudit-type = Type
ui-tool-sshaudit-public = Public key
ui-tool-sshaudit-private = Private key
ui-tool-sshaudit-encrypted = Encrypted
ui-tool-sshaudit-yes = Yes
ui-tool-sshaudit-no = No
ui-tool-sshaudit-strong = Strong
ui-tool-sshaudit-acceptable = Acceptable
ui-tool-sshaudit-weak = Weak
ui-tool-sshaudit-deprecated = Deprecated
ui-tool-sshaudit-not-evaluated = Not evaluated
ui-tool-sshaudit-bits = { $bits } bits
ui-tool-sshaudit-copy-fingerprint = Copy fingerprint
ui-tool-sshaudit-empty-state = Paste an SSH key or browse for a key file to audit its security
ui-tool-sshaudit-parse-error = Could not parse the provided key. Ensure it is a valid SSH public or private key.
ui-tool-sshaudit-file-too-large = The file is larger than { $limit } bytes and cannot be audited.
ui-tool-sshaudit-file-read-error = The key file could not be read: { $error }
ui-tool-sshaudit-finding-ed25519 = Ed25519 is the recommended algorithm - fast, secure, compact
ui-tool-sshaudit-finding-rsa-strong = RSA key size is strong ({ $bits } bits)
ui-tool-sshaudit-finding-rsa-ok = RSA 2048-bit meets minimum requirements but 4096 is recommended
ui-tool-sshaudit-finding-rsa-weak = RSA key is too short ({ $bits } bits) - minimum 2048 required
ui-tool-sshaudit-finding-dsa = DSA is deprecated and should not be used - migrate to Ed25519
ui-tool-sshaudit-finding-ecdsa-strong = ECDSA with { $bits }-bit curve is strong
ui-tool-sshaudit-finding-ecdsa-ok = ECDSA 256-bit is acceptable - consider Ed25519 for better performance
ui-tool-sshaudit-finding-unencrypted = Private key is not encrypted - add a passphrase for protection
ui-tool-sshaudit-finding-encrypted = Private key is encrypted with a passphrase
ui-tool-sshaudit-finding-old-format = Old PEM format uses weak MD5-based encryption - convert to OpenSSH format
ui-tool-sshaudit-fleet-title = SSH Fleet Compliance (Local Profiles)
ui-tool-sshaudit-fleet-scan = Scan Fleet
ui-tool-sshaudit-fleet-export = Export CSV
ui-tool-sshaudit-fleet-empty = Click Scan Fleet to audit local SSH profiles, gateways, certificates, and pinned host keys offline.
ui-tool-sshaudit-fleet-clean = No compliance issues found across your local SSH fleet.
ui-tool-sshaudit-fleet-incomplete = Nothing wrong was found in what was checked; the rest was not checked.
ui-tool-sshaudit-fleet-error = Fleet compliance scan failed: { $error }
ui-tool-sshaudit-fleet-target-profile = Profile
ui-tool-sshaudit-fleet-target-gateway = Gateway
ui-tool-sshaudit-fleet-target-host-key = HostKey
ui-tool-sshaudit-fleet-line = [{ $kind }] { $name }: { $what }
ui-tool-sshaudit-fleet-finding-legacy = Allows legacy cryptographic algorithms (SHA-1 / CBC / ssh-rsa).
ui-tool-sshaudit-fleet-finding-key-missing = Configured SSH key file is missing or unreadable.
ui-tool-sshaudit-fleet-finding-key-unparseable = Configured SSH key file is corrupt or not a recognized SSH key format.
ui-tool-sshaudit-fleet-finding-unencrypted = Private SSH key file is stored without a passphrase.
ui-tool-sshaudit-fleet-finding-cert-missing = Configured OpenSSH user certificate file is missing or unreadable.
ui-tool-sshaudit-fleet-finding-cert-invalid = OpenSSH user certificate file could not be parsed.
ui-tool-sshaudit-fleet-finding-revoked = Pinned host key matches a local @revoked rule.
ui-tool-sshaudit-fleet-finding-weak-key = Configured SSH key uses a weak algorithm or key size ({ $algorithm }, { $bits } bits).
ui-tool-sshaudit-fleet-finding-weak-key-unsized = Configured SSH key uses a weak algorithm or key size ({ $algorithm }).
ui-tool-sshaudit-fleet-more =
    { $count ->
        [one] { $count } more finding is not shown; the CSV export holds them all.
       *[other] { $count } more findings are not shown; the CSV export holds them all.
    }
ui-tool-sshaudit-fleet-finding-cert-expired = OpenSSH user certificate expired on { $date }.
ui-tool-sshaudit-fleet-finding-hostkey-algorithm = Pinned host key uses legacy algorithm { $algorithm } (prefer ssh-ed25519 or rsa-sha2-*).
ui-tool-sshaudit-fleet-finding-hostkey-short = Pinned RSA host key is too short ({ $bits } bits, minimum { $minimum }).
ui-tool-sshaudit-fleet-profiles =
    { $count ->
        [one] { $count } profile
       *[other] { $count } profiles
    }
ui-tool-sshaudit-fleet-gateways =
    { $count ->
        [one] { $count } gateway
       *[other] { $count } gateways
    }
ui-tool-sshaudit-fleet-host-keys =
    { $count ->
        [one] { $count } host key
       *[other] { $count } host keys
    }
ui-tool-sshaudit-fleet-critical =
    { $count ->
        [one] { $count } critical
       *[other] { $count } critical
    }
ui-tool-sshaudit-fleet-warnings =
    { $count ->
        [one] { $count } warning
       *[other] { $count } warnings
    }
ui-tool-sshaudit-fleet-not-checked =
    { $count ->
        [one] { $count } not checked
       *[other] { $count } not checked
    }
ui-tool-sshaudit-fleet-finding-cert-expiring =
    { $days ->
        [one] OpenSSH user certificate expires in { $days } day ({ $date }).
       *[other] OpenSSH user certificate expires in { $days } days ({ $date }).
    }
ui-tool-sshaudit-help =
    SSH Key Auditor

    Analyzes SSH key security and provides recommendations.

    Usage:
    1. Paste an SSH key (public or private) into the text area, OR
    2. Click Browse to load a key file

    Supported formats:
    - OpenSSH public keys (ssh-rsa, ssh-ed25519, ecdsa-sha2-*)
    - OpenSSH private keys
    - PEM format (PKCS#1, PKCS#8)

    Security checks:
    - Algorithm strength (Ed25519 > ECDSA > RSA > DSA)
    - Key size adequacy (RSA: min 2048, recommended 4096)
    - Encryption status (unencrypted private keys flagged)
    - Format security (old PEM encryption vs modern OpenSSH)

    The fleet compliance scan reads the key and certificate files your local profiles and gateways name, and the host keys you trust, without connecting. Profiles and gateways of shared sources are not included.

ui-tool-sshserveraudit-name = SSH Server Audit
ui-tool-sshserveraudit-description = Cryptographic audit of an SSH server's key exchange, host key, cipher and MAC algorithms
ui-tool-sshserveraudit-title = SSH Server Audit
ui-tool-sshserveraudit-host = Host
ui-tool-sshserveraudit-host-watermark = Hostname or IP address
ui-tool-sshserveraudit-port = Port
ui-tool-sshserveraudit-audit = Audit
ui-tool-sshserveraudit-cancel = Cancel
ui-tool-sshserveraudit-progress = Reading the server's algorithms...
ui-tool-sshserveraudit-empty-state = Enter a host and port to audit the algorithms its SSH server offers
ui-tool-sshserveraudit-grade = Grade
ui-tool-sshserveraudit-findings = Findings
ui-tool-sshserveraudit-algorithms = Advertised algorithms
ui-tool-sshserveraudit-recommendation = Recommended sshd_config hardening
ui-tool-sshserveraudit-copy-report = Copy report
ui-tool-sshserveraudit-export-html = Export HTML
ui-tool-sshserveraudit-export-csv = Export CSV
ui-tool-sshserveraudit-copy-drop-in = Copy sshd_config drop-in
ui-tool-sshserveraudit-error-host = Enter a valid host name or IP address
ui-tool-sshserveraudit-error-port = Port must be between 1 and 65535
ui-tool-sshserveraudit-error-timeout = The server did not answer in time
ui-tool-sshserveraudit-error-connect = The connection could not be opened
ui-tool-sshserveraudit-error-failed = The server did not answer like an SSH server, or closed the connection
ui-tool-sshserveraudit-badge-anssi-pass = ANSSI / SecNumCloud: PASS
ui-tool-sshserveraudit-badge-anssi-fail = ANSSI / SecNumCloud: FAIL
ui-tool-sshserveraudit-badge-pq-yes = Post-quantum KEX: yes
ui-tool-sshserveraudit-badge-pq-no = Post-quantum KEX: no
ui-tool-sshserveraudit-badge-strict-yes = Strict KEX: yes
ui-tool-sshserveraudit-badge-strict-no = Strict KEX: no
ui-tool-sshserveraudit-finding-ssh1 = Legacy SSH-1 protocol advertised. Disable Protocol 1 immediately.
ui-tool-sshserveraudit-finding-pq-supported = Hybrid post-quantum key exchange is advertised.
ui-tool-sshserveraudit-finding-pq-missing = No hybrid post-quantum KEX advertised (mlkem768x25519-sha256 / sntrup761x25519-sha512).
ui-tool-sshserveraudit-finding-strict-kex = Strict KEX extension (CVE-2023-48795 Terrapin mitigation) is advertised.
ui-tool-sshserveraudit-finding-terrapin = Strict KEX extension missing while ChaCha20-Poly1305 or CBC+EtM is offered (CVE-2023-48795 Terrapin).
ui-tool-sshserveraudit-finding-unknown = { $count ->
    [one] { $count } algorithm not in Heimdall's tables: check it manually. Until Heimdall rates it, it keeps the server from A+ and from the ANSSI pass.
   *[other] { $count } algorithms not in Heimdall's tables: check them manually. Until Heimdall rates them, they keep the server from A+ and from the ANSSI pass.
}
ui-tool-sshserveraudit-finding-ed25519 = Modern Ed25519 host key algorithm is available.
ui-tool-sshserveraudit-finding-ed25519-missing = Server does not advertise an ssh-ed25519 host key.
ui-tool-sshserveraudit-finding-insecure = { $count ->
    [one] { $count } insecure algorithm advertised (SHA-1, MD5, CBC-legacy, RC4, 3DES, Blowfish, or ssh-dss/ssh-rsa).
   *[other] { $count } insecure algorithms advertised (SHA-1, MD5, CBC-legacy, RC4, 3DES, Blowfish, or ssh-dss/ssh-rsa).
}
ui-tool-sshserveraudit-finding-weak = { $count ->
    [one] { $count } weak or deprecated algorithm advertised (CBC ciphers, non-EtM/short MACs, or pre-auth zlib).
   *[other] { $count } weak or deprecated algorithms advertised (CBC ciphers, non-EtM/short MACs, or pre-auth zlib).
}
ui-tool-sshserveraudit-finding-anssi = Advertised algorithms meet ANSSI / SecNumCloud baseline requirements.
ui-tool-sshserveraudit-note-pq-hybrid = Hybrid post-quantum KEX
ui-tool-sshserveraudit-note-sha1-dh = Weak SHA-1 or small DH group
ui-tool-sshserveraudit-note-dh2048 = 2048-bit DH group; prefer Curve25519 or ML-KEM
ui-tool-sshserveraudit-note-legacy-host-key = Legacy SHA-1 or DSA signature
ui-tool-sshserveraudit-note-broken-cipher = Broken or legacy cipher
ui-tool-sshserveraudit-note-cbc = CBC mode deprecated; prefer AEAD or CTR
ui-tool-sshserveraudit-note-non-etm = Non-EtM MAC; prefer -etm@openssh.com
ui-tool-sshserveraudit-note-weak-mac = Weak or truncated MAC
ui-tool-sshserveraudit-note-zlib = Pre-authentication zlib; prefer zlib@openssh.com or none
ui-tool-sshserveraudit-note-unknown = Not in Heimdall's algorithm tables; check it manually
ui-tool-sshserveraudit-category-kex = Key exchange
ui-tool-sshserveraudit-category-host-key = Host key
ui-tool-sshserveraudit-category-encryption = Encryption
ui-tool-sshserveraudit-category-mac = MAC
ui-tool-sshserveraudit-category-compression = Compression
ui-tool-sshserveraudit-rating-post-quantum = Post-quantum
ui-tool-sshserveraudit-rating-strong = Strong
ui-tool-sshserveraudit-rating-acceptable = Acceptable
ui-tool-sshserveraudit-rating-weak = Weak
ui-tool-sshserveraudit-rating-insecure = Insecure
ui-tool-sshserveraudit-report-title = SSH Server Audit - { $host }:{ $port }
ui-tool-sshserveraudit-report-banner = Banner
ui-tool-sshserveraudit-report-anssi = ANSSI / SecNumCloud
ui-tool-sshserveraudit-report-pq = Post-Quantum KEX
ui-tool-sshserveraudit-report-strict = Strict KEX (Terrapin)
ui-tool-sshserveraudit-report-pass = PASS
ui-tool-sshserveraudit-report-fail = FAIL
ui-tool-sshserveraudit-report-yes = YES
ui-tool-sshserveraudit-report-no = NO
ui-tool-sshserveraudit-column-category = Category
ui-tool-sshserveraudit-column-algorithm = Algorithm
ui-tool-sshserveraudit-column-rating = Rating
ui-tool-sshserveraudit-column-notes = Notes
ui-tool-sshserveraudit-batch-title = Several servers
ui-tool-sshserveraudit-batch-choose = Choose sessions
ui-tool-sshserveraudit-batch-close = Hide the choice
ui-tool-sshserveraudit-batch-sessions = Saved SSH and SFTP sessions
ui-tool-sshserveraudit-batch-no-sessions = There is no saved SSH or SFTP session
ui-tool-sshserveraudit-batch-typed = Other servers, one host or host:port per line
ui-tool-sshserveraudit-batch-review = Review targets
ui-tool-sshserveraudit-batch-targets = { $count ->
    [one] { $count } server
   *[other] { $count } servers
 }
ui-tool-sshserveraudit-batch-sign-in = Gateways to sign in to: { $names }. Your SSH agent may ask you.
ui-tool-sshserveraudit-batch-start = Start
ui-tool-sshserveraudit-batch-progress = { $total ->
    [one] { $done } of { $total } server done
   *[other] { $done } of { $total } servers done
 }
ui-tool-sshserveraudit-batch-error-none = Tick a session or type a server
ui-tool-sshserveraudit-batch-error-too-many = { $count } servers: at most { $max } can be audited at once
ui-tool-sshserveraudit-batch-error-line = Line { $line } is not a host or host:port
ui-tool-sshserveraudit-batch-error-changed = The sessions or routes changed since they were listed: check the list, then start
ui-tool-sshserveraudit-batch-waiting = Waiting
ui-tool-sshserveraudit-batch-cancelled = Cancelled
ui-tool-sshserveraudit-batch-locked = Stopped by the lock
ui-tool-sshserveraudit-batch-proxy = Not supported: the session uses a proxy
ui-tool-sshserveraudit-batch-missing = The gateway of this server cannot be found
ui-tool-sshserveraudit-batch-via = via { $gateway }
ui-tool-sshserveraudit-batch-verdict = Grade { $grade } - ANSSI { $anssi } - Post-quantum { $pq } - Strict KEX { $strict }
ui-tool-sshserveraudit-batch-drift-regressed = Regressed
ui-tool-sshserveraudit-batch-drift-improved = Improved
ui-tool-sshserveraudit-batch-drift-changed = Changed
ui-tool-sshserveraudit-batch-drift-same = Same
ui-tool-sshserveraudit-batch-drift-new = New
ui-tool-sshserveraudit-batch-drift-not-compared = Not compared
ui-tool-sshserveraudit-batch-use-reference = Use as reference
ui-tool-sshserveraudit-batch-reference-note = References are kept in this tab only: closing it loses them
ui-tool-sshserveraudit-help =
    SSH Server Audit

    Reads an SSH server's identification banner and the algorithms it offers, without logging in, and grades them.

    Usage:
    1. Enter a hostname or IP address
    2. Enter the SSH port (default: 22)
    3. Click Audit

    Checks performed:
    - Key exchange, host key, cipher, MAC and compression algorithms, each rated
    - Post-quantum key exchange and strict KEX (Terrapin, CVE-2023-48795)
    - ANSSI / SecNumCloud baseline and an overall grade (A+ through F)
    - A hardened sshd_config drop-in, limited to the recommended algorithms the server already offers

    Route via reaches the server through a gateway. "Several servers" audits ticked sessions and typed servers at once: the list and each route are shown before Start, and each result is compared with the first one of the tool tab.

ui-tool-tlsaudit-name = TLS Auditor
ui-tool-tlsaudit-description = TLS/SSL configuration auditor with cipher suite analysis
ui-tool-tlsaudit-title = SSL/TLS Auditor
ui-tool-tlsaudit-host = Host
ui-tool-tlsaudit-port = Port
ui-tool-tlsaudit-audit = Audit
ui-tool-tlsaudit-cancel = Cancel
ui-tool-tlsaudit-grade = Grade
ui-tool-tlsaudit-protocols = Protocol Support
ui-tool-tlsaudit-ciphers = Cipher Suites (TLS 1.2)
ui-tool-tlsaudit-supported = Supported
ui-tool-tlsaudit-not-supported = Not supported
ui-tool-tlsaudit-not-tested = Not tested
ui-tool-tlsaudit-strong = Strong
ui-tool-tlsaudit-acceptable = Acceptable
ui-tool-tlsaudit-weak = Weak
ui-tool-tlsaudit-findings = Findings
ui-tool-tlsaudit-finding-ssl3 = SSL 3.0 is supported - vulnerable to POODLE attack
ui-tool-tlsaudit-finding-tls10 = TLS 1.0 is supported - deprecated since 2020
ui-tool-tlsaudit-finding-tls11 = TLS 1.1 is supported - deprecated since 2020
ui-tool-tlsaudit-finding-no-tls13 = TLS 1.3 is not supported - recommended for best security
ui-tool-tlsaudit-finding-tls13-not-tested = TLS 1.3 could not be tested - nothing is said about it
ui-tool-tlsaudit-finding-ciphers-not-tested = Cipher suites could not be tested - the grade is capped at A
ui-tool-tlsaudit-finding-weak-cipher = Weak cipher suite detected: { $suite }
ui-tool-tlsaudit-finding-no-pfs = Non-PFS cipher suites accepted (no ECDHE/DHE key exchange)
ui-tool-tlsaudit-finding-all-good = Strong TLS configuration - only modern protocols and ciphers
ui-tool-tlsaudit-cert-section = Certificate
ui-tool-tlsaudit-cert-subject = Subject
ui-tool-tlsaudit-cert-issuer = Issuer
ui-tool-tlsaudit-cert-expires = Expires
ui-tool-tlsaudit-cert-key-size = Key size
ui-tool-tlsaudit-bits = { $bits } bits
ui-tool-tlsaudit-progress = Testing { $step }...
ui-tool-tlsaudit-progress-ciphers = Enumerating cipher suites...
ui-tool-tlsaudit-copy-report = Copy report
ui-tool-tlsaudit-empty-state = Enter a host and port to audit its TLS configuration
ui-tool-tlsaudit-error-host-required = Host is required
ui-tool-tlsaudit-error-invalid-port = Port must be between 1 and 65535
ui-tool-tlsaudit-error-connection = Connection failed: { $error }
ui-tool-tlsaudit-report-title = SSL/TLS Audit Report: { $host }:{ $port }
ui-tool-tlsaudit-report-grade = Grade: { $grade }
ui-tool-tlsaudit-report-protocols = === Protocol Support ===
ui-tool-tlsaudit-report-ciphers = === Cipher Suites (TLS 1.2) ===
ui-tool-tlsaudit-report-cert = === Certificate ===
ui-tool-tlsaudit-report-findings = === Findings ===
ui-tool-tlsaudit-help =
    SSL/TLS Auditor

    Audits a server's TLS configuration, cipher suites, and certificate.

    Usage:
    1. Enter a target hostname or IP address
    2. Enter the target port (default: 443)
    3. Click Audit to run the probe

    Checks performed:
    - Protocol support (SSL 3.0, TLS 1.0, 1.1, 1.2, 1.3)
    - TLS 1.2 cipher suite enumeration (PFS, key exchange, encryption strength)
    - Server certificate inspection (subject, issuer, validity, key length)
    - Security grade calculation (A+ through F) and recommendations

ui-tool-dnssec-name = DNS Security Checker
ui-tool-dnssec-description = DNS security checker for SPF, DKIM, and DMARC records
ui-tool-dnssec-title = DNS Security Checker
ui-tool-dnssec-domain = Domain
ui-tool-dnssec-domain-watermark = example.com
ui-tool-dnssec-check = Check
ui-tool-dnssec-cancel = Cancel
ui-tool-dnssec-copy-report = Copy report
ui-tool-dnssec-empty-state = Enter a domain to analyze its DNS security records
ui-tool-dnssec-summary-all-pass = All checks passed ({ $passed }/{ $total })
ui-tool-dnssec-summary-good = Good security posture ({ $passed }/{ $total })
ui-tool-dnssec-summary-partial = Partial security coverage ({ $passed }/{ $total })
ui-tool-dnssec-summary-bad = Poor security posture ({ $passed }/{ $total })
ui-tool-dnssec-pass = Pass
ui-tool-dnssec-warn = Warning
ui-tool-dnssec-fail = Fail
ui-tool-dnssec-no-record = No record found
ui-tool-dnssec-progress = Querying { $record } for { $domain }...
ui-tool-dnssec-error-domain-required = Domain is required
ui-tool-dnssec-error-invalid-domain = Invalid domain name format
ui-tool-dnssec-finding-missing = Record missing or not configured
ui-tool-dnssec-finding-spf-permissive = SPF policy uses +all (permissive - any server can send mail)
ui-tool-dnssec-finding-spf-neutral = SPF policy uses ?all (neutral - no enforcement)
ui-tool-dnssec-finding-spf-no-all = SPF record lacks an all mechanism
ui-tool-dnssec-finding-spf-good = SPF record restricts unauthorized senders
ui-tool-dnssec-finding-dmarc-none = DMARC policy is none (monitoring only, no rejection)
ui-tool-dnssec-finding-dmarc-enforced = DMARC policy enforces { $policy }
ui-tool-dnssec-finding-dmarc-pct-zero = DMARC policy set to { $policy } but pct=0 (not enforced)
ui-tool-dnssec-finding-dkim-found = DKIM public key configured for selector { $selector }
ui-tool-dnssec-finding-dkim-revoked = DKIM key for selector { $selector } has empty public key (revoked)
ui-tool-dnssec-finding-dkim-none = No DKIM records found for common selectors
ui-tool-dnssec-finding-caa-missing = CAA record missing (any Certificate Authority may issue certificates)
ui-tool-dnssec-finding-caa-present = CAA authorizes: { $issuers }
ui-tool-dnssec-finding-dnssec-present = DNSSEC enabled with cryptographic signatures
ui-tool-dnssec-finding-dnssec-missing = DNSSEC is not enabled
ui-tool-dnssec-finding-mx-servers = Mail exchangers: { $servers }
ui-tool-dnssec-finding-no-mx = No MX records found
ui-tool-dnssec-finding-error = Error: { $error }
ui-tool-dnssec-report-title = === DNS Security Report for { $domain } ===
ui-tool-dnssec-report-summary = Summary: { $passed } / { $total } checks passed
ui-tool-dnssec-help =
    DNS Security Checker

    Audits domain security posture across six key DNS controls.

    Usage:
    1. Enter a domain name (e.g. example.com)
    2. Click Check to query DNS records

    Controls evaluated:
    - SPF: Validates authorized email sending servers
    - DKIM: Checks cryptographic signatures for outgoing email
    - DMARC: Verifies alignment and rejection policies (none, quarantine, reject)
    - CAA: Verifies authorized Certificate Authorities for TLS issuance
    - DNSSEC: Checks DNS response cryptographic authenticity
    - MX: Identifies mail delivery endpoints

## The offline CVE lookup tool, as the C# CveLookupView.
ui-tool-cve-name = CVE Lookup
ui-tool-cve-description = Searches an offline database of known vulnerabilities for common infrastructure software
ui-tool-cve-title = CVE Lookup
ui-tool-cve-input-placeholder = Software and version (or paste banner)
ui-tool-cve-btn-search = Search
ui-tool-cve-summary = { $count ->
    [one] { $count } CVE found for { $query }
   *[other] { $count } CVEs found for { $query }
}
ui-tool-cve-no-results = No known CVEs found for this software version.
ui-tool-cve-empty-state = Enter a software name and version to search for known vulnerabilities
ui-tool-cve-db-info = Offline database: { $cves } CVEs covering { $products } products
ui-tool-cve-col-affected = Affected Versions
ui-tool-cve-severity-critical = Critical
ui-tool-cve-severity-high = High
ui-tool-cve-severity-medium = Medium
ui-tool-cve-severity-low = Low
ui-tool-cve-btn-copy = Copy report
ui-tool-cve-help =
    CVE Lookup

    Searches an offline database of known vulnerabilities for common infrastructure software.

    Usage:
    1. Enter a software name and version (e.g. 'OpenSSH 8.9')
    2. Or paste a service banner (e.g. 'SSH-2.0-OpenSSH_8.9p1')
    3. Click Search

    The tool auto-detects software names and versions from common banner formats (HTTP Server headers, SSH banners, FTP greetings, etc.).

    CVSS Scoring:
    - Critical (9.0-10.0): Immediate patching required
    - High (7.0-8.9): Patch at next opportunity
    - Medium (4.0-6.9): Schedule patching
    - Low (0.1-3.9): Monitor only

    Database:
    Offline curated database covering OpenSSH, Apache, nginx, MySQL, PostgreSQL, Redis, ProFTPD, and more. No internet connection required.



## The Default Credentials tool, as the catalog of the C# DefaultCredentialView,
## never the login attempts it makes: list-only by owner decision (2026-10-17, item 10).
ui-tool-defaultcreds-name = Default Credential Scanner
ui-tool-defaultcreds-description = Lists the known vendor default credentials for a product or service
ui-tool-defaultcreds-title = Default Credentials
ui-tool-defaultcreds-note = This tool lists known vendor default credentials. It never tries to log in with them, to avoid account lockouts and unauthorized login attempts.
ui-tool-defaultcreds-filter-label = Service
ui-tool-defaultcreds-filter-placeholder = Filter by service name (e.g. SSH, HTTP, MySQL)
ui-tool-defaultcreds-col-service = Service
ui-tool-defaultcreds-col-port = Port
ui-tool-defaultcreds-col-user = Username
ui-tool-defaultcreds-col-pass = Password
ui-tool-defaultcreds-btn-copy = Copy report
ui-tool-defaultcreds-btn-export = Export CSV
ui-tool-defaultcreds-empty-state = No catalogued service matches this filter
ui-tool-defaultcreds-empty = (empty)
ui-tool-defaultcreds-count = { $count ->
    [one] { $count } default credential listed
   *[other] { $count } default credentials listed
}
ui-tool-defaultcreds-help =
    Default Credentials

    Lists the known vendor default credentials for a product or service, from a
    bundled catalog (SSH, Telnet, FTP, HTTP, SNMP, MySQL, PostgreSQL, Redis, MSSQL, VNC).

    Usage:
    1. Optionally filter by service name
    2. Copy the report, or export it as CSV

    This tool never attempts a login: unlike the upstream C# tool, it only lists the
    catalog, to avoid account lockouts and unauthorized login attempts.
ui-tool-secnumcloud-name = SecNumCloud Audit
ui-tool-secnumcloud-description = SecNumCloud v3.2 compliance audit across network, crypto, access, and operations
ui-tool-secnumcloud-title = SecNumCloud v3.2 Compliance Audit
ui-tool-secnumcloud-scope-label = Audit Scope
ui-tool-secnumcloud-scope-placeholder = One host or IP per line, or one IPv4 subnet
ui-tool-secnumcloud-depth-label = Depth
ui-tool-secnumcloud-depth-quick = Quick
ui-tool-secnumcloud-depth-standard = Standard
ui-tool-secnumcloud-depth-deep = Deep
ui-tool-secnumcloud-chk-network = Network (Ch.9)
ui-tool-secnumcloud-chk-crypto = Cryptography (Ch.10)
ui-tool-secnumcloud-chk-access = Access Control (Ch.11)
ui-tool-secnumcloud-chk-operations = Operations (Ch.12)
ui-tool-secnumcloud-btn-start = Start Audit
ui-tool-secnumcloud-btn-stop = Stop
ui-tool-secnumcloud-stopped = Audit stopped.
ui-tool-secnumcloud-compliance = Compliance
ui-tool-secnumcloud-status-pass = Pass
ui-tool-secnumcloud-status-warn = Warning
ui-tool-secnumcloud-status-fail = Fail
ui-tool-secnumcloud-status-error = Error
ui-tool-secnumcloud-status-skipped = Skipped
ui-tool-secnumcloud-badge-pass = PASS
ui-tool-secnumcloud-badge-warn = WARN
ui-tool-secnumcloud-badge-fail = FAIL
ui-tool-secnumcloud-badge-error = ERROR
ui-tool-secnumcloud-badge-skip = SKIP
ui-tool-secnumcloud-ch-network = Network Security
ui-tool-secnumcloud-ch-crypto = Cryptography
ui-tool-secnumcloud-ch-access = Access Control
ui-tool-secnumcloud-ch-operations = Operations Security
ui-tool-secnumcloud-net01-name = Open ports inventory
ui-tool-secnumcloud-net02-name = Unnecessary services
ui-tool-secnumcloud-net03-name = HTTP security headers
ui-tool-secnumcloud-net04-name = Network segmentation
ui-tool-secnumcloud-cry01-name = TLS protocol versions
ui-tool-secnumcloud-cry02-name = Weak cipher suites
ui-tool-secnumcloud-cry03-name = Certificate validity
ui-tool-secnumcloud-cry04-name = SSH key strength
ui-tool-secnumcloud-acc01-name = Default credentials
ui-tool-secnumcloud-acc02-name = SMB signing
ui-tool-secnumcloud-acc03-name = SNMP community strings
ui-tool-secnumcloud-ops01-name = SPF/DKIM/DMARC records
ui-tool-secnumcloud-ops02-name = CAA records
ui-tool-secnumcloud-ops03-name = Known CVE detection
ui-tool-secnumcloud-ops04-name = Service inventory
ui-tool-secnumcloud-btn-export-csv = Export CSV
ui-tool-secnumcloud-btn-export-html = Export HTML
ui-tool-secnumcloud-empty-state = Enter a subnet or host list to start a SecNumCloud compliance audit
ui-tool-secnumcloud-error-scope = Enter at least one target host.
ui-tool-secnumcloud-phase-discovery = Phase 1/5: Network discovery...
ui-tool-secnumcloud-phase-network = Phase 2/5: Network security checks...
ui-tool-secnumcloud-phase-crypto = Phase 3/5: Cryptography checks...
ui-tool-secnumcloud-phase-access = Phase 4/5: Access control checks...
ui-tool-secnumcloud-phase-operations = Phase 5/5: Operations checks...
ui-tool-secnumcloud-phase-complete = Audit complete.
ui-tool-secnumcloud-summary = Compliance: { $compliance } ({ $pass } pass, { $warn } warn, { $fail } fail, { $error } error)
ui-tool-secnumcloud-help =
    SecNumCloud v3.2 Compliance Audit

    Automated security audit against ANSSI SecNumCloud v3.2 requirements.

    Scope:
    Enter one host name or IP address per line, or one single IPv4 subnet from /16 to /32.

    Chapters audited:
    - Network Security (Ch.9): Port inventory, HTTP headers, segmentation
    - Cryptography (Ch.10): TLS versions, cipher suites, certificates, SSH keys
    - Access Control (Ch.11): SMB and SNMP services found. Default credentials, SMB signing and SNMP communities are not tested
    - Operations (Ch.12): CVE lookup, service inventory. SPF/DKIM/DMARC and CAA are not tested

    Depth (the ports probed on each host):
    - Quick: The most common ports
    - Standard: Quick, plus the TLS ports of mail, directory, FTP and web administration services
    - Deep: Standard, plus other common enterprise ports (slower)

    Exports:
    - HTML: Standalone report for auditors
    - CSV: Evidence data for GRC tools

ui-tool-smb-name = SMB Enumerator
ui-tool-smb-description = SMB protocol enumerator with signing and version detection
ui-tool-smb-title = SMB Enumerator
ui-tool-smb-host-label = Host
ui-tool-smb-host-placeholder = 192.168.1.100 or hostname
ui-tool-smb-btn-enum = Enumerate
ui-tool-smb-btn-stop = Stop
ui-tool-smb-btn-copy = Copy report
ui-tool-smb-empty-state = Enter a hostname or IP to enumerate SMB information
ui-tool-smb-card-identity = Host Identity
ui-tool-smb-card-protocol = SMB Protocol
ui-tool-smb-card-findings = Security Findings
ui-tool-smb-computer-name = Computer Name
ui-tool-smb-domain = Domain
ui-tool-smb-dns-name = DNS Name
ui-tool-smb-dns-domain = DNS Domain
ui-tool-smb-forest = Forest
ui-tool-smb-os-build = OS Build
ui-tool-smb-mac = MAC Address
ui-tool-smb-dialect = SMB Dialect
ui-tool-smb-signing = Signing Required
ui-tool-smb-server-guid = Server GUID
ui-tool-smb-system-time = System Time
ui-tool-smb-boot-time = Boot Time
ui-tool-smb-yes = Yes
ui-tool-smb-no = No
ui-tool-smb-not-available = N/A
ui-tool-smb-signing-disabled = SMB signing is not required - vulnerable to relay attacks
ui-tool-smb-signing-enabled = SMB signing is required
ui-tool-smb-v1-detected = SMBv1 dialect detected - deprecated and vulnerable (EternalBlue)
ui-tool-smb-modern-dialect = Using modern SMB dialect: { $dialect }
ui-tool-smb-netbios-failed = NetBIOS query timed out (UDP 137 may be blocked)
ui-tool-smb-error-connection = Could not connect to port 445: { $error }
ui-tool-smb-error-ntlm = NTLM probe failed: { $error }
ui-tool-smb-error-host-required = Enter a host to enumerate.
ui-tool-smb-report-identity = === Host Identity ===
ui-tool-smb-report-protocol = === SMB Protocol ===
ui-tool-smb-report-findings = === Security Findings ===
ui-tool-smb-help =
    SMB Enumerator

    Extracts host identity and SMB protocol information without credentials.

    Usage:
    1. Enter a hostname or IP address
    2. Click Enumerate

    Information extracted:
    - Computer name, domain, DNS names (via NTLM negotiation)
    - OS build number
    - MAC address (via NetBIOS)
    - SMB dialect version, signing requirements
    - Server GUID, system time, boot time

    Security checks:
    - SMB signing disabled (relay attack risk)
    - Negotiated SMB2/SMB3 dialect

# --- Review follow-ups (#402): security tools ---
ui-tool-dnssec-report-record = Record
ui-tool-dnssec-report-detail = Detail
ui-tool-dnssec-error-nslookup-missing = nslookup was not found. Install it (bind-utils / dnsutils on Linux) or ensure it is on PATH.
ui-tool-secnumcloud-error-cidr = The subnet cannot be read. Enter one IPv4 subnet with a prefix from /16 to /32, for example 192.168.1.0/24.
ui-tool-secnumcloud-error-cidr-prefix = The subnet prefix is not accepted. Use a prefix from /16 to /32, for example 192.168.1.0/24.
ui-tool-secnumcloud-error-cidr-reserved = This subnet cannot be audited: addresses of this computer (127.x.x.x), 0.0.0.0, multicast and broadcast are refused. Enter the subnet of a network to audit.
ui-tool-secnumcloud-error-url = A URL is not a host. Enter a host name or an IP address, one per line, without http:// or a path.
ui-tool-secnumcloud-error-zone = An address with a zone id (%) is not accepted. Enter the address without the part after the percent sign.
ui-tool-secnumcloud-error-port = A host with a port is not accepted: the audit probes its own ports. Enter a host name or an IP address only.
ui-tool-secnumcloud-error-mixed = A scope is either host lines or one single subnet. Remove the extra entries.
ui-tool-secnumcloud-no-score = No score
ui-tool-secnumcloud-percent = { $percent } %
ui-tool-secnumcloud-informational = Informational, not counted in the score
ui-tool-secnumcloud-no-answer = No target answered: nothing was tested.
ui-tool-secnumcloud-not-read = { $total ->
    [one] { $total } endpoint answered nothing readable
   *[other] { $total } endpoints answered nothing readable
}: not tested.
ui-tool-secnumcloud-partial = No finding on { $tested ->
    [one] { $tested } endpoint read
   *[other] { $tested } endpoints read
}, but { $unread } of { $total } could not be read.
ui-tool-secnumcloud-net01-unreachable = No answer on any probed port.
ui-tool-secnumcloud-net01-partial = { $hosts ->
    [one] { $reached } of { $hosts } target answered
   *[other] { $reached } of { $hosts } targets answered
}, { $open ->
    [one] { $open } open port inventoried
   *[other] { $open } open ports inventoried
}. The others were not tested.
ui-tool-secnumcloud-net03-unread = Port { $port }: no HTTP answer was read.
ui-tool-secnumcloud-cry01-fail = { $count ->
    [one] { $count } TLS endpoint still accepts
   *[other] { $count } TLS endpoints still accept
} SSL 3.0, TLS 1.0 or TLS 1.1.
ui-tool-secnumcloud-cry01-evidence = Port { $port }: accepts { $versions }
ui-tool-secnumcloud-cry02-skipped = No TLS services found to check.
ui-tool-secnumcloud-cry02-ok = No weak cipher suite accepted on { $count ->
    [one] { $count } TLS endpoint
   *[other] { $count } TLS endpoints
}.
ui-tool-secnumcloud-cry02-fail = { $count ->
    [one] { $count } TLS endpoint accepts
   *[other] { $count } TLS endpoints accept
} weak cipher suites (export, DES, 3DES, RC4, NULL or anonymous).
ui-tool-secnumcloud-cry02-evidence = Port { $port }: accepts { $suites }
ui-tool-secnumcloud-cry03-fail = { $count ->
    [one] { $count } certificate problem
   *[other] { $count } certificate problems
}: expired, or signed with MD2, MD5 or SHA-1.
ui-tool-secnumcloud-cry03-warn-soon = { $count ->
    [one] { $count } certificate expires
   *[other] { $count } certificates expire
} { $days ->
    [one] within { $days } day
   *[other] within { $days } days
}.
ui-tool-secnumcloud-cry03-evidence-signature = Port { $port }: certificate signed with { $algorithm }
ui-tool-secnumcloud-cry03-evidence-expired = Port { $port }: certificate expired on { $date }
ui-tool-secnumcloud-cry03-evidence-soon = Port { $port }: certificate expires on { $date }
ui-tool-secnumcloud-tls-unread = Port { $port }: no TLS answer was read.
ui-tool-secnumcloud-acc01-skipped = Never tried by design: no Heimdall tool logs in with default credentials. The Default Credential Scanner only lists the known ones.
ui-tool-secnumcloud-acc02-not-tested = { $count ->
    [one] { $count } SMB service found
   *[other] { $count } SMB services found
}, none tested: SMB signing is not negotiated here.
ui-tool-secnumcloud-acc03-not-tested = { $count ->
    [one] { $count } SNMP service found
   *[other] { $count } SNMP services found
}, none tested: no community string is sent here.
ui-tool-secnumcloud-clause = Clause { $clause }
ui-tool-secnumcloud-unknown = unknown
ui-tool-secnumcloud-net01-summary = Inventoried { $open ->
    [one] { $open } open port
   *[other] { $open } open ports
} across { $hosts ->
    [one] { $hosts } host
   *[other] { $hosts } hosts
}.
ui-tool-secnumcloud-net01-evidence = { $count ->
    [one] { $count } open port
   *[other] { $count } open ports
}: { $ports }
ui-tool-secnumcloud-net02-pass = No unnecessary or non-standard services detected.
ui-tool-secnumcloud-net02-warn = { $count ->
    [one] { $count } non-standard port found
   *[other] { $count } non-standard ports found
} - review for operational necessity.
ui-tool-secnumcloud-net02-evidence = Non-standard ports: { $ports }
ui-tool-secnumcloud-net03-skipped = No HTTP/HTTPS services found to check.
ui-tool-secnumcloud-net03-pass = { $count ->
    [one] { $count } web service has
   *[other] { $count } web services have
} the required security headers.
ui-tool-secnumcloud-net03-fail = { $missing ->
    [one] { $missing } web service out of { $checked } is
   *[other] { $missing } web services out of { $checked } are
} missing required security headers (HSTS, CSP, XFO, XCTO).
ui-tool-secnumcloud-net03-evidence = Port { $port }: missing headers: { $headers }
ui-tool-secnumcloud-net04-summary = Detected { $count ->
    [one] { $count } subnet
   *[other] { $count } subnets
}. Verify network segmentation according to ANSSI guidelines.
ui-tool-secnumcloud-cry01-skipped = No TLS services found to check.
ui-tool-secnumcloud-cry01-pass = { $count ->
    [one] { $count } TLS endpoint verified
   *[other] All { $count } TLS endpoints verified
} for acceptable protocols.
ui-tool-secnumcloud-cry03-pass = { $count ->
    [one] { $count } certificate read is valid and signed
   *[other] { $count } certificates read are valid and signed
} with an acceptable algorithm.
ui-tool-secnumcloud-phase-sweep = Phase 1/5: Network discovery, { $total ->
    [one] { $done } of { $total } address swept
   *[other] { $done } of { $total } addresses swept
}...
ui-tool-secnumcloud-subnet-mostly-alive = { $total ->
    [one] { $alive } of { $total } address answered
   *[other] { $alive } of { $total } addresses answered
}. This is rarely a real network: a firewall may answer for hosts that do not exist, so the inventory may be inflated.
ui-tool-secnumcloud-cry04-skipped = No SSH services found to check.
ui-tool-secnumcloud-cry04-pass = No weak host key algorithm and no short RSA key on { $count ->
    [one] { $count } SSH endpoint
   *[other] { $count } SSH endpoints
}.
ui-tool-secnumcloud-cry04-fail = { $count ->
    [one] { $count } SSH endpoint advertises
   *[other] { $count } SSH endpoints advertise
} a weak host key algorithm (DSA or SHA-1 RSA), an RSA host key under { $min } bits, or SSH protocol 1 only.
ui-tool-secnumcloud-cry04-evidence-weak = Port { $port }: weak host key algorithms: { $algorithms }
ui-tool-secnumcloud-cry04-evidence-short-rsa = Port { $port }: RSA host key of { $bits } bits, under the { $min } bits required
ui-tool-secnumcloud-cry04-evidence-algorithms = Port { $port }: host key algorithms: { $algorithms }
ui-tool-secnumcloud-cry04-evidence-rsa-unread = Port { $port }: the size of the RSA host key could not be read.
ui-tool-secnumcloud-cry04-evidence-unread = Port { $port }: no SSH key exchange offer was read.
ui-tool-secnumcloud-cry04-evidence-ssh1 = Port { $port }: the server speaks SSH protocol 1 only.
ui-tool-secnumcloud-cry04-raw-banner = Banner: { $banner }
ui-tool-secnumcloud-acc02-skipped = No SMB services found to check.
ui-tool-secnumcloud-acc03-skipped = No SNMP services found to check.
ui-tool-secnumcloud-ops01-skipped = No public domains configured in target scope for DNS checks.
ui-tool-secnumcloud-ops02-skipped = No public domains configured in target scope for CAA checks.
ui-tool-secnumcloud-ops03-pass = No known high-severity CVEs matched across scanned service banners.
ui-tool-secnumcloud-ops03-warn = { $count ->
    [one] { $count } known CVE matched
   *[other] { $count } known CVEs matched
} across scanned services: verify the real versions, a banner may be out of date.
ui-tool-secnumcloud-ops03-not-tested = No service banner was read: nothing was matched against known CVEs.
ui-tool-secnumcloud-ops03-evidence = Port { $port }: { $software } { $version } affected by { $cve } ({ $severity })
ui-tool-secnumcloud-ops04-summary = Inventoried { $count ->
    [one] { $count } service
   *[other] { $count } services
} across { $hosts ->
    [one] { $hosts } host
   *[other] { $hosts } hosts
}.
ui-tool-secnumcloud-ops04-evidence = Port { $port }: { $service }
ui-tool-secnumcloud-html-doc-title = SecNumCloud Audit Report
ui-tool-secnumcloud-html-heading = SecNumCloud v3.2 - Compliance Audit Report
ui-tool-secnumcloud-html-clause = Clause
ui-tool-secnumcloud-html-generated-by = Generated by Heimdall
    - SMBv1 detected (EternalBlue vulnerability)

ui-tool-http-name = HTTP Status Codes
ui-tool-http-description = HTTP status code reference with descriptions and categories
ui-tool-http-filter-placeholder = Search by code or description...
ui-tool-http-copy-hint = Click code to copy
ui-tool-http-no-results = No matching status codes
ui-tool-http-cat-1xx = 1xx Informational
ui-tool-http-cat-2xx = 2xx Success
ui-tool-http-cat-3xx = 3xx Redirection
ui-tool-http-cat-4xx = 4xx Client Error
ui-tool-http-cat-5xx = 5xx Server Error
ui-tool-http-help =
    HTTP Status Codes Reference

    Quick reference guide for standard HTTP response status codes.

    Categories:
    - 1xx: Informational (request received, continuing process)
    - 2xx: Success (action successfully received, understood, accepted)
    - 3xx: Redirection (further action must be taken)
    - 4xx: Client Error (request contains bad syntax or cannot be fulfilled)
    - 5xx: Server Error (server failed to fulfill an apparently valid request)

    Usage:
    - Type in the filter box to search by numeric code or name.
    - Click any entry to copy its code and name to the clipboard.

ui-tool-net-error-host-required = Please enter a hostname or IP address.
ui-tool-net-error-invalid-host = Invalid hostname or IP address. Only letters, digits, dots, and hyphens are allowed.
ui-tool-net-error-port = The port must be a number between 1 and 65535.
ui-tool-net-error-port-range = Please enter a port or port range.
ui-tool-net-reason-other = Connection failed: { $detail }
ui-tool-net-no-value = -
ui-tool-net-millis = { $ms } ms

ui-tool-tcpping-name = TCP Ping
ui-tool-tcpping-description = Measure TCP handshake latency to a host:port with statistics
ui-tool-tcpping-host-label = Host
ui-tool-tcpping-host-placeholder = example.com or 192.168.1.1
ui-tool-tcpping-port-label = Port
ui-tool-tcpping-count-label = Count
ui-tool-tcpping-btn-start = Start
ui-tool-tcpping-btn-stop = Stop
ui-tool-tcpping-btn-copy = Copy results
ui-tool-tcpping-summary = Min: { $min } ms, Avg: { $avg } ms, Max: { $max } ms, Lost: { $lost }/{ $total } ({ $pct }%)
ui-tool-tcpping-summary-all-lost = Min: -, Avg: -, Max: -, Lost: { $lost }/{ $total } ({ $pct }%)
ui-tool-tcpping-probe-ok = [{ $seq }/{ $total }] { $target } - { $ms } ms
ui-tool-tcpping-probe-failed = [{ $seq }/{ $total }] { $target } - FAILED: { $reason }
ui-tool-tcpping-empty-state = Enter a host and port, then click Start to measure TCP handshake latency
ui-tool-tcpping-error-count = Count must be a number between 1 and 10000.
ui-tool-tcpping-help =
    TCP Ping Tool

    Measures TCP connection handshake latency to a target host and port.
    Unlike ICMP ping, TCP ping works through firewalls that block ICMP echo requests.

    Usage:
    1. Enter target host name or IP address.
    2. Enter port number (default: 443).
    3. Specify number of probes to send (default: 10, at most 10000).
    4. Click Start to begin probing; Stop ends the run at once.

    The host name is looked up once, before the first probe: the times shown are the
    handshakes alone. Probes are one second apart, and each has five seconds to answer.

ui-tool-wol-name = Wake-on-LAN
ui-tool-wol-description = Send a magic packet to wake a remote machine from sleep or standby
ui-tool-wol-mac-label = MAC Address
ui-tool-wol-mac-placeholder = AA:BB:CC:DD:EE:FF
ui-tool-wol-broadcast-label = Broadcast Address
ui-tool-wol-port-label = UDP Port
ui-tool-wol-btn-send = Send Wake-on-LAN
ui-tool-wol-status-sending = Sending magic packet...
ui-tool-wol-status-sent = Magic packet sent to { $mac } via { $dest }
ui-tool-wol-status-error = Failed to send packet: { $error }
ui-tool-wol-error-invalid-mac = Invalid MAC address. Use format AA:BB:CC:DD:EE:FF or AABBCCDDEEFF.
ui-tool-wol-error-invalid-broadcast = Invalid broadcast address. Enter an IPv4 or IPv6 address.
ui-tool-wol-help =
    Wake-on-LAN

    Transmits UDP magic broadcast packets to wake sleeping machines on the network.

    Requirements:
    - Target machine must have Wake-on-LAN enabled in BIOS/UEFI.
    - Network card must support WOL and be connected to network power.
    - Router/switch must allow UDP broadcast packets.

    Usage:
    1. Enter target machine's MAC address.
    2. Optionally adjust the broadcast address, an IP address (default: 255.255.255.255).
    3. Optionally adjust the UDP port, from 1 to 65535 (default: 9).
    4. Click Send Wake-on-LAN.

ui-tool-whois-name = WHOIS Lookup
ui-tool-whois-description = WHOIS domain and IP registration lookup
ui-tool-whois-domain-placeholder = example.com or 1.1.1.1
ui-tool-whois-btn-lookup = Lookup
ui-tool-whois-btn-copy = Copy output
ui-tool-whois-empty-state = Enter a domain name or IP address to query WHOIS registration data
ui-tool-whois-status-querying = Querying WHOIS server...
ui-tool-whois-status-complete = Query completed in { $elapsed } ms
ui-tool-whois-result-header = WHOIS results for { $domain }
ui-tool-whois-truncated = The reply was longer than { $kib } KiB: only its beginning is shown.
ui-tool-whois-error-required = Please enter a domain name or IP address.
ui-tool-whois-error-invalid = Invalid domain name or IP address.
ui-tool-whois-error-timeout = WHOIS query timed out. The WHOIS server may be unreachable or rate-limiting requests.
ui-tool-whois-error-failed = WHOIS query failed: { $reason }. Try again or use a different domain/IP.
ui-tool-whois-help =
    WHOIS Lookup

    Queries a WHOIS server directly over TCP port 43 for domain registration data:
    registrar, dates, name servers.

    How it works:
    - The server is chosen by the domain's TLD from a built-in list (com, net, org, fr,
      io, dev and others); whois.iana.org is asked for any other TLD and for an IP
      address.
    - The reply is shown as the server sent it: a referral to another server is not
      followed.
    - The whole lookup has 10 seconds, and at most 64 KiB of the reply is kept.

ui-tool-banner-name = Banner Grabber
ui-tool-banner-description = TCP banner grabber for service identification
ui-tool-banner-host-label = Target Host
ui-tool-banner-host-placeholder = example.com or 192.168.1.1
ui-tool-banner-ports-label = Ports
ui-tool-banner-ports-placeholder = 21,22,25,80,443,3306,8080
ui-tool-banner-btn-grab = Grab Banners
ui-tool-banner-btn-stop = Stop
ui-tool-banner-btn-copy = Copy results
ui-tool-banner-btn-export = Export CSV
ui-tool-banner-col-port = Port
ui-tool-banner-col-service = Service
ui-tool-banner-col-time = Time
ui-tool-banner-col-banner = Banner
ui-tool-banner-preset-common = Common
ui-tool-banner-preset-web = Web
ui-tool-banner-preset-mail = Mail
ui-tool-banner-preset-database = Database
ui-tool-banner-empty-state = Enter a host and port list, then click Grab Banners to inspect service banners
ui-tool-banner-progress = { $completed } / { $total } ports probed
ui-tool-banner-help =
    Banner Grabber

    Probes open network ports and reads initial greeting banners to identify
    running software, server daemons, and exact version numbers.

    Features:
    - Custom port lists and port ranges (e.g. 80,443,8000-8005)
    - Presets for Common, Web, Mail, and Database ports
    - 20 ports probed at a time, each result shown as it comes; Stop ends the scan at once
    - Automatic service fingerprinting (OpenSSH, Apache, nginx, MySQL, Redis, etc.)
    - Export results to CSV or formatted text

ui-tool-ping-name = Ping Monitor
ui-tool-ping-description = Continuous ping monitor with latency graph and statistics
ui-tool-ping-host = Target Host
ui-tool-ping-host-watermark = example.com or 192.168.1.1
ui-tool-ping-timeout = Timeout (ms)
ui-tool-ping-timeout-watermark = 2000
ui-tool-ping-count = Count
ui-tool-ping-count-watermark = 4
ui-tool-ping-start = Start Ping
ui-tool-ping-stop = Stop
ui-tool-ping-min = Min
ui-tool-ping-avg = Avg
ui-tool-ping-max = Max
ui-tool-ping-jitter = Jitter
ui-tool-ping-loss = Packet Loss
ui-tool-ping-sent = Sent/Recv
ui-tool-ping-results-title = Probe History
ui-tool-ping-copy-results = Copy Results
ui-tool-ping-export-csv = Export CSV
ui-tool-ping-status-timeout = Timed out
ui-tool-ping-error-host-required = Please enter a target host or IP address.
ui-tool-ping-error-timeout-invalid = Timeout must be between 100 ms and 30000 ms.
ui-tool-ping-error-count-invalid = Count must be between 0 and 100000.
ui-tool-ping-help =
    Ping Monitor

    Sends ICMP Echo Request packets to a target host to test round-trip latency,
    packet loss, and network stability.

    Features:
    - Configurable timeout and packet count (0 for continuous monitoring)
    - Real-time statistics: minimum, average, maximum, jitter, and loss percentage
    - History table with sequence number, timestamps, TTL, and status badges
    - Export results to formatted text or CSV spreadsheet

ui-tool-dns-name = DNS Lookup
ui-tool-dns-description = DNS record lookup with custom server selection
ui-tool-dns-host = Domain or Hostname
ui-tool-dns-host-watermark = example.com
ui-tool-dns-type = Record Type
ui-tool-dns-server = DNS Server
ui-tool-dns-lookup = Query DNS
ui-tool-dns-searching = Querying...
ui-tool-dns-copy = Copy Output
ui-tool-dns-results-title = DNS Results for { $host } ({ $record_type }, { $time } ms)
ui-tool-dns-no-records = No records returned.
ui-tool-dns-error-host-required = Please enter a domain name.
ui-tool-dns-help =
    DNS Lookup

    Queries Domain Name System (DNS) servers to inspect DNS records for any domain or IP.

    Features:
    - Standard record types: A, AAAA, MX, CNAME, TXT, NS, PTR, SOA, SRV, ANY
    - Public nameserver presets (Cloudflare, Google, Quad9, OpenDNS)
    - Response timing and alias chain tracking
    - Clean formatted output with one-click clipboard copy

ui-tool-dnsbatch-name = DNS Batch Resolver
ui-tool-dnsbatch-description = Resolve multiple hostnames to IP addresses concurrently
ui-tool-dnsbatch-hostnames-label = Hostnames to resolve (one per line or comma-separated)
ui-tool-dnsbatch-resolve = Resolve Batch
ui-tool-dnsbatch-copy-csv = Export CSV
ui-tool-dnsbatch-total = Total
ui-tool-dnsbatch-resolved = Resolved
ui-tool-dnsbatch-failed = Failed
ui-tool-dnsbatch-results-title = Batch Results
ui-tool-dnsbatch-status-resolved = Resolved
ui-tool-dnsbatch-status-failed = Failed
ui-tool-dnsbatch-status-pending = Pending
ui-tool-dnsbatch-error-required = Please enter at least one hostname to resolve.
ui-tool-dnsbatch-help =
    DNS Batch Resolver

    Resolves large batches of hostnames and domains in parallel to their IPv4 and IPv6 addresses.

    Features:
    - Flexible multiline and comma-separated input
    - Concurrent asynchronous resolution
    - Summary breakdown of resolved versus failed queries
    - CSV spreadsheet export with status and response duration

ui-tool-portscan-name = Port Scanner
ui-tool-portscan-description = Port scanner with service detection and range support
ui-tool-portscan-host = Target Host
ui-tool-portscan-host-watermark = example.com or 192.168.1.1
ui-tool-portscan-ports = Port Range
ui-tool-portscan-ports-watermark = 20-80,443
ui-tool-portscan-timeout = Timeout (ms)
ui-tool-portscan-timeout-watermark = 2000
ui-tool-portscan-start = Start Scan
ui-tool-portscan-stop = Stop
ui-tool-portscan-export-csv = Export CSV
ui-tool-portscan-total = Total
ui-tool-portscan-open = Open
ui-tool-portscan-closed = Closed
ui-tool-portscan-filtered = Filtered
ui-tool-portscan-results-title = Port Scan Results
ui-tool-portscan-status-open = Open
ui-tool-portscan-status-closed = Closed
ui-tool-portscan-status-filtered = Filtered
ui-tool-portscan-error-host-required = Please enter a target host.
ui-tool-portscan-error-ports-invalid = Please enter a valid port number or range (e.g. 80,443,8000-8080).
ui-tool-portscan-help =
    Port Scanner

    Probes TCP ports on target hosts to map open network services, firewall rules,
    and filtered ports.

    Features:
    - Presets for common services (SSH, HTTP, HTTPS, RDP, MySQL, etc.)
    - Support for custom port numbers, lists, and ranges (e.g. 1-1024)
    - Real-time classification into Open, Closed, and Filtered
    - Summary metrics and CSV export

ui-tool-headers-name = HTTP Header Analyzer
ui-tool-headers-description = HTTP security header analyzer with grading and recommendations
ui-tool-headers-url = Target URL
ui-tool-headers-url-watermark = https://example.com
ui-tool-headers-analyze = Analyze Headers
ui-tool-headers-analyzing = Analyzing...
ui-tool-headers-copy-report = Copy Full Report
ui-tool-headers-sec-headers-title = Security Headers Evaluation
ui-tool-headers-disclosure-title = Information Disclosure
ui-tool-headers-raw-title = Raw Response Headers
ui-tool-headers-status-pass = PASS
ui-tool-headers-status-warn = WARN
ui-tool-headers-status-fail = FAIL
ui-tool-headers-status-clean = CLEAN
ui-tool-headers-status-exposed = EXPOSED
ui-tool-headers-missing = (missing)
ui-tool-headers-not-exposed = (not exposed)
ui-tool-headers-grade-aplus = Outstanding: all key security headers enforced with best practices.
ui-tool-headers-grade-a = Excellent: robust modern security headers in place.
ui-tool-headers-grade-b = Good: minor omissions in modern browser defense headers.
ui-tool-headers-grade-c = Moderate: several foundational security headers are missing.
ui-tool-headers-grade-d = Poor: missing most standard security protections.
ui-tool-headers-grade-f = Critical: no modern security headers detected.
ui-tool-headers-rec-hsts = Recommendation: enable Strict-Transport-Security with max-age=31536000 and includeSubDomains.
ui-tool-headers-rec-csp = Recommendation: define a restrictive Content-Security-Policy to prevent XSS and code injection.
ui-tool-headers-rec-xfo = Recommendation: set X-Frame-Options to DENY or SAMEORIGIN to prevent clickjacking.
ui-tool-headers-rec-xcto = Recommendation: set X-Content-Type-Options to nosniff to prevent MIME-sniffing attacks.
ui-tool-headers-rec-referrer = Recommendation: configure Referrer-Policy to strict-origin-when-cross-origin.
ui-tool-headers-rec-permissions = Recommendation: configure Permissions-Policy to restrict sensitive browser APIs.
ui-tool-headers-rec-xxss = Recommendation: set X-XSS-Protection to 0 or rely on Content-Security-Policy.
ui-tool-headers-rec-cookie = Recommendation: set Secure, HttpOnly, and SameSite=Lax/Strict on cookies.
ui-tool-headers-rec-disclosure = Recommendation: disable or sanitize server header to hide internal software versions.
ui-tool-headers-reason-hsts-http = Browsers ignore this header over plain HTTP: analyze the HTTPS address.
ui-tool-headers-reason-hsts-max-age-invalid = max-age is missing, repeated or not a number: browsers ignore this header.
ui-tool-headers-reason-hsts-max-age-zero = max-age=0 tells browsers to forget the HTTPS-only policy.
ui-tool-headers-reason-hsts-max-age-short = max-age is shorter than { $seconds } seconds (six months).
ui-tool-headers-reason-csp-empty = The policy is empty and restricts nothing.
ui-tool-headers-reason-csp-no-script = Neither script-src nor default-src: scripts are not restricted.
ui-tool-headers-reason-csp-unsafe = Scripts allow 'unsafe-inline' without a nonce or a hash, or 'unsafe-eval'.
ui-tool-headers-reason-xfo-allow-from = Current browsers ignore ALLOW-FROM: use the frame-ancestors directive of the CSP.
ui-tool-headers-reason-xfo-invalid = The value is neither DENY nor SAMEORIGIN: browsers ignore this header.
ui-tool-headers-reason-xcto-invalid = The value is not nosniff: browsers ignore this header.
ui-tool-headers-reason-referrer-invalid = No known policy: browsers ignore this header.
ui-tool-headers-reason-referrer-unsafe = This policy sends the full URL to other sites.
ui-tool-headers-reason-permissions-empty = The policy is empty and restricts nothing.
ui-tool-headers-error-url-required = Please enter a target URL.
ui-tool-headers-error-invalid-url = Please enter a valid HTTP or HTTPS URL.
ui-tool-headers-help =
    HTTP Header Analyzer

    Fetches HTTP response headers and evaluates security posture, browser defense policies,
    and server information disclosure.

    Evaluated Headers:
    - Strict-Transport-Security (HSTS)
    - Content-Security-Policy (CSP)
    - X-Frame-Options (Clickjacking defense)
    - X-Content-Type-Options (nosniff)
    - Referrer-Policy
    - Permissions-Policy
    - Cookie security flags (Secure, HttpOnly, SameSite)
    - Server information disclosure (Server, X-Powered-By, X-AspNet-Version)

## SSL/TLS Certificate Inspector
ui-tool-cert-name = Certificate Inspector
ui-tool-cert-description = SSL/TLS certificate inspector with chain validation
ui-tool-cert-host = Host
ui-tool-cert-host-watermark = example.com or IP
ui-tool-cert-ports = Ports
ui-tool-cert-ports-watermark = 443, 8443
ui-tool-cert-profiles = Scan profile
ui-tool-cert-profile-quick = Quick ({ $count } ports)
ui-tool-cert-profile-extended = Extended ({ $count } ports)
ui-tool-cert-inspect = Inspect
ui-tool-cert-copy-details = Copy Details
ui-tool-cert-export-csv = Export CSV
ui-tool-cert-subject = Subject
ui-tool-cert-issuer = Issuer
ui-tool-cert-valid-from = Valid From
ui-tool-cert-valid-to = Valid To
ui-tool-cert-days-remaining = Days Remaining
ui-tool-cert-tls-version = TLS Version
ui-tool-cert-key-size = Key Size
ui-tool-cert-hostname-match = Hostname Match
ui-tool-cert-sans = SANs
ui-tool-cert-match-yes = Match
ui-tool-cert-match-no = Mismatch
ui-tool-cert-status-valid = Valid
ui-tool-cert-status-warning = Expiring Soon
ui-tool-cert-status-expired = Expired
ui-tool-cert-error-host-required = Please enter a target hostname.

## TCP Traceroute
ui-tool-tcptrace-name = Traceroute
ui-tool-tcptrace-description = TCP traceroute with hop-by-hop latency and hostname resolution
ui-tool-tcptrace-host = Target Host
ui-tool-tcptrace-host-watermark = example.com or IP
ui-tool-tcptrace-max-hops = Max Hops
ui-tool-tcptrace-start = Start Trace
ui-tool-tcptrace-stop = Stop
ui-tool-tcptrace-export-csv = Export CSV
ui-tool-tcptrace-col-hop = Hop
ui-tool-tcptrace-col-address = Address
ui-tool-tcptrace-col-hostname = Hostname
ui-tool-tcptrace-col-latency = Latency
ui-tool-tcptrace-col-status = Status
ui-tool-tcptrace-status-reply = Reply
ui-tool-tcptrace-status-timeout = Timeout
ui-tool-tcptrace-status-destination = Destination
ui-tool-tcptrace-error-host-required = Please enter a target host.

## SNMP MIB Walker
ui-tool-snmpwalk-name = SNMP Walker
ui-tool-snmpwalk-description = SNMP tree walker with community string testing
ui-tool-snmpwalk-host = Target Host
ui-tool-snmpwalk-host-watermark = 192.168.1.1
ui-tool-snmpwalk-community = Community
ui-tool-snmpwalk-oid = Root OID
ui-tool-snmpwalk-start = Start Walk
ui-tool-snmpwalk-stop = Stop
ui-tool-snmpwalk-export-csv = Export CSV
ui-tool-snmpwalk-col-oid = OID
ui-tool-snmpwalk-col-name = Name
ui-tool-snmpwalk-col-type = Type
ui-tool-snmpwalk-col-value = Value
ui-tool-snmpwalk-error-host-required = Please enter an SNMP target host.

## ARP Table Monitor
ui-tool-arpmon-name = ARP Monitor
ui-tool-arpmon-description = Real-time ARP table monitor with spoofing detection
ui-tool-arpmon-scan = Scan Now
ui-tool-arpmon-scanning = Scanning...
ui-tool-arpmon-copy-csv = Export CSV
ui-tool-arpmon-col-ip = IP Address
ui-tool-arpmon-col-mac = MAC Address
ui-tool-arpmon-col-vendor = Vendor
ui-tool-arpmon-col-status = Status
ui-tool-arpmon-col-first-seen = First Seen
ui-tool-arpmon-col-last-seen = Last Seen
ui-tool-arpmon-status-new = New
ui-tool-arpmon-status-stable = Stable
ui-tool-arpmon-status-changed = Changed
ui-tool-arpmon-status-conflict = Conflict

## Firewall Egress Tester
ui-tool-fwtest-name = Firewall Tester
ui-tool-fwtest-description = Firewall rule tester for bulk port reachability checks
ui-tool-fwtest-hosts = Target Hosts
ui-tool-fwtest-hosts-watermark = One host per line, or separated by commas (e.g. 1.1.1.1, 8.8.8.8)
ui-tool-fwtest-ports = Test Ports
ui-tool-fwtest-ports-watermark = 80,443,8080
ui-tool-fwtest-start = Test Egress
ui-tool-fwtest-stop = Stop
ui-tool-fwtest-export-csv = Export Matrix CSV
ui-tool-fwtest-total = Total Probes
ui-tool-fwtest-open = Open
ui-tool-fwtest-closed = Closed
ui-tool-fwtest-timeout = Filtered
ui-tool-fwtest-error-hosts-required = Please enter at least one target host.

## Network Cartography
ui-tool-netmap-name = Network Cartography
ui-tool-netmap-description = Network discovery and topology mapper with device fingerprinting
ui-tool-netmap-subnet = Subnet CIDR
ui-tool-netmap-subnet-watermark = 192.168.1.0/24
ui-tool-netmap-discover = Discover Network
ui-tool-netmap-export-csv = Export CSV
ui-tool-netmap-hosts-scanned = Scanned
ui-tool-netmap-hosts-up = Active Hosts
ui-tool-netmap-ports-open = Open Ports
ui-tool-netmap-col-ip = IP Address
ui-tool-netmap-col-hostname = Hostname
ui-tool-netmap-col-mac = MAC
ui-tool-netmap-col-vendor = Vendor
ui-tool-netmap-col-role = Role
ui-tool-netmap-col-ports = Open Ports
ui-tool-netmap-col-latency = Latency
ui-tool-netmap-error-cidr-required = Please enter a valid subnet CIDR (e.g. 192.168.1.0/24).

## Open Ports
ui-tool-openports-name = Open Ports
ui-tool-openports-description = List all open TCP/UDP ports with process information (native netstat alternative)
ui-tool-openports-title = Open Ports
ui-tool-openports-help =
    Lists the open TCP and UDP ports of this computer with the process that owns each.

    On Windows the tables come from Windows PowerShell (Get-NetTCPConnection, Get-NetUDPEndpoint, Get-Process); on Linux from ss, which names other users' processes only to root.

    Use the filter to search by process name, address, port, or connection state.
ui-tool-openports-refresh = Refresh
ui-tool-openports-scanning = Refreshing...
ui-tool-openports-copy-csv = Export CSV
ui-tool-openports-filter-placeholder = Filter by process, address, port, state...
ui-tool-openports-status = { $count ->
    [one] { $count } connection at { $time }
   *[other] { $count } connections at { $time }
}
ui-tool-openports-empty-state = Click Refresh to inspect open ports and active connections.
ui-tool-openports-col-proto = Protocol
ui-tool-openports-col-local-addr = Local Address
ui-tool-openports-col-local-port = Local Port
ui-tool-openports-col-remote-addr = Remote Address
ui-tool-openports-col-remote-port = Remote Port
ui-tool-openports-col-state = State
ui-tool-openports-col-pid = PID
ui-tool-openports-col-process = Process

## Network Interfaces
ui-tool-netif-name = Network Interfaces
ui-tool-netif-description = List all network adapters with IP, MAC, speed, status, and DHCP info
ui-tool-netif-title = Network Interfaces
ui-tool-netif-help =
    Lists the network interfaces of this computer as the system reports them: type, operational status, link speed, MAC address, IPv4 address, subnet mask, gateway, and DHCP.

    A speed the system does not know is shown as unknown, never guessed. On Linux the facts come from ip and /sys/class/net.
ui-tool-netif-refresh = Refresh
ui-tool-netif-scanning = Refreshing...
ui-tool-netif-copy-csv = Export CSV
ui-tool-netif-status = { $count ->
    [one] { $count } interface at { $time }
   *[other] { $count } interfaces at { $time }
}
ui-tool-netif-empty-state = Click Refresh to inspect local network interfaces.
ui-tool-netif-col-name = Name
ui-tool-netif-col-type = Type
ui-tool-netif-col-status = Status
ui-tool-netif-col-speed = Speed
ui-tool-netif-col-mac = MAC
ui-tool-netif-col-ipv4 = IPv4
ui-tool-netif-col-subnet = Subnet
ui-tool-netif-col-gateway = Gateway
ui-tool-netif-col-dhcp = DHCP

## Route Table
ui-tool-routes-name = Route Table
ui-tool-routes-description = Display the IPv4 routing table with destination, mask, gateway, interface, and metric
ui-tool-routes-title = Route Table
ui-tool-routes-help =
    Displays the active IPv4 routing table: destination, netmask, gateway, interface address, and metric of each route.

    On Windows the table comes from Get-NetRoute, the metric including the interface's as route print shows it; on Linux from ip route.
ui-tool-routes-refresh = Refresh
ui-tool-routes-scanning = Refreshing...
ui-tool-routes-copy-csv = Export CSV
ui-tool-routes-status = { $count ->
    [one] { $count } route at { $time }
   *[other] { $count } routes at { $time }
}
ui-tool-routes-empty-state = Click Refresh to inspect active IPv4 routes.
ui-tool-routes-col-dest = Destination
ui-tool-routes-col-mask = Netmask
ui-tool-routes-col-gateway = Gateway
ui-tool-routes-col-interface = Interface
ui-tool-routes-col-metric = Metric

## Wi-Fi Scanner
ui-tool-wifi-name = WiFi Networks
ui-tool-wifi-description = Scan nearby WiFi networks with SSID, signal strength, channel, and encryption
ui-tool-wifi-title = Wi-Fi Networks
ui-tool-wifi-help =
    Scans nearby Wi-Fi networks using netsh wlan show networks mode=bssid, or nmcli on Linux.

    Shows SSID, BSSID (MAC), signal strength, channel, authentication, encryption, and radio type. Windows may need the location permission to list the access points.
ui-tool-wifi-scan = Scan
ui-tool-wifi-scanning = Scanning...
ui-tool-wifi-copy-csv = Export CSV
ui-tool-wifi-status = { $count ->
    [one] { $count } network at { $time }
   *[other] { $count } networks at { $time }
}
ui-tool-wifi-empty-state = Click Scan to discover nearby Wi-Fi networks in range.
ui-tool-wifi-col-ssid = SSID
ui-tool-wifi-col-bssid = BSSID
ui-tool-wifi-col-signal = Signal
ui-tool-wifi-col-channel = Channel
ui-tool-wifi-col-auth = Authentication
ui-tool-wifi-col-encryption = Encryption
ui-tool-wifi-col-radio = Radio Type

## Hosts File Editor
ui-tool-hosts-name = Hosts File Editor
ui-tool-hosts-description = View, toggle, and edit operating system hosts file domain mappings
ui-tool-hosts-title = Hosts File Editor
ui-tool-hosts-help =
    Edits the system hosts file with syntax validation.

    The file is read when the tool opens. Entries can be enabled, disabled, removed or added; comments, aliases and line endings are kept as they are. Saving requires administrator privileges, keeps a dated backup copy beside the file, and is refused if another program changed the file since it was read.
ui-tool-hosts-reload = Reload
ui-tool-hosts-save = Save Changes
ui-tool-hosts-copy-all = Copy Hosts
ui-tool-hosts-btn-add = Add Entry
ui-tool-hosts-btn-delete = Delete
ui-tool-hosts-invalid-ip = Invalid IP address format.
ui-tool-hosts-missing-host = Hostname cannot be empty.
ui-tool-hosts-invalid-host = Invalid hostname: use letters, digits, dots, hyphens or underscores, without spaces or '#'.
ui-tool-hosts-invalid-comment = A comment cannot contain a line break or a control character.
ui-tool-hosts-loaded = Loaded { $count } entries from { $path }
ui-tool-hosts-save-success = Hosts file saved. Backup copy of the previous version: { $backup }
ui-tool-hosts-unchanged = No changes to save: the hosts file was left as it is.
ui-tool-hosts-save-failed = The hosts file could not be saved.
ui-tool-hosts-error-not-found = Hosts file not found.
ui-tool-hosts-error-read-denied = Access denied (read). Run as administrator.
ui-tool-hosts-error-read = The hosts file could not be read.
ui-tool-hosts-error-admin-required = Cannot write the hosts file. Run Heimdall as administrator to save changes.
ui-tool-hosts-error-changed = The hosts file was changed by another program since it was read. Nothing was written: reload it, then make your changes again.
ui-tool-hosts-error-backup = The backup copy could not be written, so the hosts file was not changed.
ui-tool-hosts-empty-state = No entries found in the hosts file.
ui-tool-hosts-loading-hint = Reading the hosts file...
ui-tool-hosts-col-enabled = Active
ui-tool-hosts-col-ip = IP Address
ui-tool-hosts-col-hostname = Hostname
ui-tool-hosts-col-comment = Comment
ui-tool-hosts-col-action = Action
ui-tool-hosts-col-names = Hostnames (separated by spaces)
ui-tool-hosts-btn-edit = Edit
ui-tool-hosts-btn-apply = Apply
ui-tool-hosts-btn-cancel = Cancel
ui-tool-hosts-btn-delete-selected = Delete Selected
ui-tool-hosts-select-all = Select all entries
ui-tool-hosts-selected-count = { $count ->
    [one] { $count } entry selected
   *[other] { $count } entries selected
}
ui-tool-hosts-copy-ip = Copy IP Address
ui-tool-hosts-copy-hostname = Copy Hostname
ui-tool-hosts-last-modified = Last modified: { $time }

## Service Status Dashboard
ui-tool-services-name = Service Status Dashboard
ui-tool-services-description = Windows service status dashboard with start/stop controls
ui-tool-services-title = Service Status Dashboard
ui-tool-services-help =
    Monitors Windows background service status with start and stop controls.

    View running services, their operational status, and startup type. Start, stop, or restart a service: Windows asks for administrator rights first, and the action only runs on a service of the list just read.
ui-tool-services-refresh = Refresh
ui-tool-services-scanning = Refreshing...
ui-tool-services-copy-csv = Export CSV
ui-tool-services-filter-placeholder = Filter by service or display name...
ui-tool-services-running-only = Running only
ui-tool-services-total = Total:
ui-tool-services-running-label = Running:
ui-tool-services-stopped-label = Stopped:
ui-tool-services-col-name = Service Name
ui-tool-services-col-display-name = Display Name
ui-tool-services-col-status = Status
ui-tool-services-col-start-type = Start Type
ui-tool-services-col-actions = Actions
ui-tool-services-act-start = Start
ui-tool-services-act-stop = Stop
ui-tool-services-act-restart = Restart
ui-tool-services-empty-state = Click Refresh to inspect Windows system services.
ui-tool-services-action-success = Service action completed successfully.
ui-tool-services-error-invalid-name = This service name holds characters that cannot be passed safely to the system: no action was run.
ui-tool-services-error-unknown-name = This service is not in the list just read: refresh the list, then try again.
ui-tool-services-error-no-powershell = Windows PowerShell could not be found in the system folder.
ui-tool-services-error-no-systemctl = systemctl could not be found in /usr/bin or /bin.
ui-tool-services-error-not-started = The command could not be started: { $error }
ui-tool-services-error-timeout = The command did not finish in time and was stopped. An action may still complete: refresh the list to check.
ui-tool-services-error-not-elevated = The action was not run: the administrator prompt was declined, or Windows could not start it.
ui-tool-services-error-action-failed = The action on the service failed (exit code { $code }).
ui-tool-services-error-action-failed-detail = The action on the service failed: { $error }
ui-tool-services-error-list-failed = Failed to load services: { $error }
ui-tool-services-exit-code-none = none

## Network tools, third batch: review follow-ups
ui-tool-cert-stop = Stop
ui-tool-cert-col-port = Port
ui-tool-cert-sig-alg = Signature Algorithm
ui-tool-cert-serial = Serial Number
ui-tool-cert-sha256 = SHA-256 Fingerprint
ui-tool-cert-chain = Chain
ui-tool-cert-chain-element = { $subject } (expires { $expiry })
ui-tool-cert-port-title = Port { $port }: { $name }
ui-tool-cert-port-header = === Port { $port } ===
ui-tool-cert-detail-host = Host
ui-tool-cert-key-bits = { $bits } bits
ui-tool-cert-days-left =
    { $count ->
        [one] { $count } day remaining
       *[other] { $count } days remaining
    }
ui-tool-cert-days-expired =
    { $count ->
        [one] expired { $count } day ago
       *[other] expired { $count } days ago
    }
ui-tool-cert-progress = { $done } of { $total } ports probed
ui-tool-cert-scan-found =
    { $certificates ->
        [one] { $certificates } certificate found
       *[other] { $certificates } certificates found
    } on { $ports ->
        [one] { $ports } port probed.
       *[other] { $ports } ports probed.
    }
ui-tool-cert-stopped = Inspection stopped: { $found }
ui-tool-cert-error-invalid-host = Enter an IP address or a host name.
ui-tool-cert-error-invalid-port = Enter ports from 1 to 65535, separated by commas, or ranges such as 8000-8010.
ui-tool-cert-error-too-many-ports = { $count } ports typed: at most { $max } are inspected at once.
ui-tool-cert-error-connection = Connection to { $host }:{ $port } failed: { $detail }
ui-tool-cert-error-handshake = TLS handshake with { $host }:{ $port } failed: { $detail }
ui-tool-cert-error-legacy = { $host }:{ $port } offers only an obsolete TLS version, and its certificate could not be read from its answer: { $detail }
ui-tool-cert-error-legacy-version = { $host }:{ $port } offers only { $version }, older than TLS 1.0: its certificate is not read.
ui-tool-cert-legacy-alert = the server refused the connection (TLS alert { $code }).
ui-tool-cert-legacy-not-tls = the answer is not TLS.
ui-tool-cert-legacy-too-large = the answer is larger than any certificate chain.
ui-tool-cert-legacy-malformed = the answer is malformed.
ui-tool-cert-legacy-no-certificate = the server presented no certificate.
ui-tool-cert-legacy-closed = the server closed the connection before presenting its certificate.
ui-tool-cert-legacy-title = Legacy TLS: { $version }, { $cipher }
ui-tool-cert-legacy-warning = This server answered with an obsolete TLS version or cipher suite, which Heimdall does not negotiate. Its certificate was read in clear from a handshake that was never completed, so nothing proves the server holds the matching private key: it is shown for information only and is never trusted.
ui-tool-cert-legacy-audit = Audit with the TLS Auditor
ui-tool-cert-cipher-suite = Cipher Suite
ui-tool-cert-col-read = Read
ui-tool-cert-read-verified = Verified TLS handshake
ui-tool-cert-read-unverified = In clear from a legacy TLS answer, not verified ({ $cipher })
ui-tool-cert-error-no-certificate = The server presented no certificate.
ui-tool-cert-error-unreadable = The certificate presented could not be read.
ui-tool-cert-error-timeout = The server did not answer in time.
ui-tool-tcptrace-error-invalid-host = Enter an IP address or a host name.
ui-tool-tcptrace-error-not-found = The system's traceroute program was not found.
ui-tool-tcptrace-error-failed = The trace could not run.
ui-tool-tcptrace-stopped = Trace stopped.
ui-tool-tcptrace-timed-out = The trace took too long and was ended.
ui-tool-tcptrace-no-hops = No hop answered.
ui-tool-tcptrace-hop-count =
    { $count ->
        [one] { $count } hop
       *[other] { $count } hops
    }
ui-tool-snmpwalk-community-watermark = Empty: { $community }
ui-tool-snmpwalk-stopped = Walk stopped.
ui-tool-snmpwalk-agent-silent = The agent stopped answering: the entries read are kept.
ui-tool-snmpwalk-entry-count =
    { $count ->
        [one] { $count } entry
       *[other] { $count } entries
    }
ui-tool-snmpwalk-error-invalid-host = Enter an IP address or a host name.
ui-tool-snmpwalk-error-invalid-oid = Enter a numeric OID such as 1.3.6.1.2.1.1.
ui-tool-snmpwalk-error-community-too-long = The community is limited to { $max } bytes.
ui-tool-snmpwalk-error-unresolved = The host name could not be resolved.
ui-tool-snmpwalk-error-socket = The SNMP request could not be sent.
ui-tool-snmpwalk-error-no-response = The agent did not answer: check the host, the community and that SNMP v2c is enabled.
ui-tool-snmpwalk-error-failed = The walk could not run.
ui-tool-arpmon-error-read = The ARP table could not be read.
ui-tool-arpmon-vendor-unknown = Unknown
ui-tool-fwtest-stopped = Test stopped.
ui-tool-fwtest-error-invalid-host = None of the hosts typed is an IP address or a host name.
ui-tool-fwtest-error-no-ports = Enter at least one port from 1 to 65535.
ui-tool-fwtest-error-failed = The test could not run.
ui-tool-fwtest-limited = Invalid hosts are left out, and a test probes at most { $max_hosts } hosts and { $max_ports } ports.
ui-tool-fwtest-progress = { $done } of { $total } probes done
ui-tool-fwtest-unresolved = Not resolved
ui-tool-fwtest-unresolved-count =
    { $count ->
        [one] { $count } probe could not resolve its host name.
       *[other] { $count } probes could not resolve their host name.
    }
ui-tool-fwtest-col-host = Host
ui-tool-fwtest-col-port = Port
ui-tool-fwtest-col-status = Status
ui-tool-fwtest-col-latency = Latency
ui-tool-fwtest-latency-ms = { $ms } ms
ui-tool-fwtest-cell-open-ms = { $label } ({ $ms } ms)
ui-tool-fwtest-not-tested = Not tested
ui-tool-netmap-stop = Stop
ui-tool-netmap-stopped = Discovery stopped.
ui-tool-netmap-error-failed = The discovery could not run.
ui-tool-netmap-error-prefix = Enter a subnet from /{ $min } to /{ $max }.
ui-tool-netmap-warning-large = { $count } hosts to probe: this can take a long time.
ui-tool-netmap-scan-anyway = Scan Anyway
ui-tool-netmap-progress = { $done } of { $total } hosts probed
ui-tool-netmap-latency-ms = { $ms } ms
ui-tool-netmap-role-directory = Domain Controller / Directory
ui-tool-netmap-role-database = Database Server
ui-tool-netmap-role-mail = Mail Server
ui-tool-netmap-role-file = File / Storage Server
ui-tool-netmap-role-web = Web Server
ui-tool-netmap-role-remote = Remote Management Host
ui-tool-netmap-role-appliance = Network Gateway / Appliance
ui-tool-netmap-role-active = Active Node
ui-tool-netmap-role-no-ports = Host (No Port Open)
ui-tool-mac-vendor-randomized = Private (randomized MAC)
ui-tool-arpmon-status-gone = Gone
ui-tool-arpmon-start = Start
ui-tool-arpmon-stop = Stop
ui-tool-arpmon-interval = Refresh
ui-tool-arpmon-interval-secs = { $secs } sec
ui-tool-arpmon-dismiss-alert = Dismiss
ui-tool-arpmon-alert-title = ARP anomaly detected
ui-tool-arpmon-changes-title = ARP table changes
ui-tool-arpmon-alert-mac-changed = MAC address of { $ip } changed from { $previous } to { $current } (possible ARP spoofing)
ui-tool-arpmon-alert-conflict = { $ip } is claimed by several MAC addresses at once: { $macs } (possible ARP spoofing)
ui-tool-arpmon-alert-new =
    { $count ->
        [one] { $count } new host: { $list }
       *[other] { $count } new hosts: { $list }
    }
ui-tool-arpmon-alert-gone =
    { $count ->
        [one] { $count } host gone: { $list }
       *[other] { $count } hosts gone: { $list }
    }
ui-tool-arpmon-alert-more = { $list } and { $more } more
ui-tool-arpmon-mac-was = was { $mac }
ui-tool-arpmon-mac-also = also { $macs }
ui-tool-arpmon-total =
    { $count ->
        [one] { $count } entry
       *[other] { $count } entries
    }
ui-tool-arpmon-last-refresh = Last refresh: { $time }
ui-tool-arpmon-empty = Click Start to monitor the local ARP table, or Scan Now to read it once.
ui-tool-arpmon-empty-running = Monitoring is active: waiting for entries in the local ARP table.
ui-tool-netmap-reverse-dns = Reverse DNS
ui-tool-netmap-use-kb = Use knowledge base
ui-tool-netmap-kb-empty = Knowledge base: empty
ui-tool-netmap-kb-stats =
    { $count ->
        [one] Knowledge base: { $count } host, updated { $updated }
       *[other] Knowledge base: { $count } hosts, updated { $updated }
    }
ui-tool-netmap-kb-just-now = just now
ui-tool-netmap-kb-minutes-ago = { $count } min ago
ui-tool-netmap-kb-hours-ago = { $count } h ago
ui-tool-netmap-kb-days-ago =
    { $count ->
        [one] { $count } day ago
       *[other] { $count } days ago
    }
ui-tool-netmap-kb-clear = Clear Knowledge Base
ui-tool-netmap-kb-keep = Keep
ui-tool-netmap-kb-clear-confirm = Clear all the host data gathered in the knowledge base?
ui-tool-netmap-kb-cleared = Knowledge base cleared.
ui-tool-netmap-error-kb-clear = The knowledge base could not be cleared: { $reason }
ui-tool-netmap-saved = Scan saved to the history.
ui-tool-netmap-history-entry = { $time } - { $subnet }
ui-tool-netmap-compare-with = Compare with
ui-tool-netmap-compare = Compare
ui-tool-netmap-diff-none = No change since that scan.
ui-tool-netmap-diff-new =
    { $count ->
        [one] { $count } new host
       *[other] { $count } new hosts
    }
ui-tool-netmap-diff-removed =
    { $count ->
        [one] { $count } host gone
       *[other] { $count } hosts gone
    }
ui-tool-netmap-diff-changed =
    { $count ->
        [one] { $count } host changed
       *[other] { $count } hosts changed
    }
ui-tool-netmap-error-history-read = That scan of the history could not be read.
ui-tool-netmap-naming =
    { $count ->
        [one] Reading the ARP table and looking up the name of { $count } host...
       *[other] Reading the ARP table and looking up the names of { $count } hosts...
    }
ui-tool-snmpwalk-test-communities = Test Common Communities
ui-tool-snmpwalk-testing = Testing...
ui-tool-snmpwalk-test-stopped = Community test stopped.
ui-tool-snmpwalk-accepted-count =
    { $count ->
        [one] { $count } community accepted
       *[other] { $count } communities accepted
    }
ui-tool-snmpwalk-col-status = Status
ui-tool-snmpwalk-col-sys-name = sysName
ui-tool-snmpwalk-community-accepted = Accepted
ui-tool-snmpwalk-community-rejected = No answer
## Log viewer
ui-tool-logview-name = Log Viewer
ui-tool-logview-description = Real-time log file viewer with filtering and tail mode
ui-tool-logview-title = Log Viewer / Tail
ui-tool-logview-help =
    Log Viewer

    Shows the newest 10,000 lines of a log file, read in the encoding chosen.

    Usage:
    Browse for a file or type its path and press Enter. Filter keeps the lines that contain the text typed, or that match it as a regular expression when Regex is checked. Tail reads what is appended every half second; a file that gets shorter is read again from its start. Only the end of a very large file is read.
ui-tool-logview-path-placeholder = Log file path
ui-tool-logview-browse = Browse
ui-tool-logview-open = Open
ui-tool-logview-tail = Tail
ui-tool-logview-filter-placeholder = Filter text
ui-tool-logview-filter = Filter
ui-tool-logview-clear = Clear
ui-tool-logview-case-sensitive = Case sensitive
ui-tool-logview-regex = Regular expression
ui-tool-logview-encoding = Encoding:
ui-tool-logview-encoding-utf8 = UTF-8
ui-tool-logview-encoding-ascii = ASCII
ui-tool-logview-encoding-utf16 = UTF-16
ui-tool-logview-encoding-windows1252 = Windows-1252
ui-tool-logview-auto-scroll = Follow the last line
ui-tool-logview-tail-active = Tail active
ui-tool-logview-copy = Copy
ui-tool-logview-file-filter = Log files
ui-tool-logview-empty-state = Browse or enter a log file path to start viewing
ui-tool-logview-no-matches = No log lines match the current filter
ui-tool-logview-stats =
    { $total ->
        [one] { $shown } / { $total } line | { $size } KB | Last update: { $time }
       *[other] { $shown } / { $total } lines | { $size } KB | Last update: { $time }
    }
ui-tool-logview-error-not-found = File not found.
ui-tool-logview-error-open = Cannot open file: { $error }
ui-tool-logview-error-regex = Invalid regular expression.

## Cron job manager
ui-tool-cronjob-name = Cron Job Manager
ui-tool-cronjob-description = Analyze a crontab and list the Windows scheduled tasks
ui-tool-cronjob-title = Cron Job Manager
ui-tool-cronjob-help =
    Cron Job Manager

    Reads a crontab and the scheduled tasks of this computer.

    Usage:
    Paste the output of crontab -l and press Parse: each schedule is listed with its command, its next run and what it does; select one to see its next five runs. Windows Tasks lists the scheduled tasks of this computer with their status and their last result. Copy puts the list shown on the clipboard, one row a line.
ui-tool-cronjob-tab-paste = Paste Crontab
ui-tool-cronjob-tab-tasks = Windows Tasks
ui-tool-cronjob-paste-instructions = Paste raw crontab output (from crontab -l via SSH terminal) to parse and analyze entries.
ui-tool-cronjob-paste-placeholder = Crontab content
ui-tool-cronjob-parse = Parse
ui-tool-cronjob-clear = Clear
ui-tool-cronjob-refresh = Refresh
ui-tool-cronjob-copy = Copy
ui-tool-cronjob-col-schedule = Schedule
ui-tool-cronjob-col-command = Command
ui-tool-cronjob-col-next-run = Next Run
ui-tool-cronjob-col-description = Description
ui-tool-cronjob-col-task-name = Task Name
ui-tool-cronjob-col-status = Status
ui-tool-cronjob-col-last-run = Last Run
ui-tool-cronjob-col-last-result = Last Result
ui-tool-cronjob-detail-header = Entry Details
ui-tool-cronjob-detail-schedule = Schedule: { $schedule }
ui-tool-cronjob-detail-command = Command: { $command }
ui-tool-cronjob-detail-next-runs = Next runs (this workstation's local time, not the server's):
ui-tool-cronjob-empty-state = Paste a crontab to list its schedules
ui-tool-cronjob-tasks-empty = Refresh to list the Windows scheduled tasks
ui-tool-cronjob-loading = Loading scheduled tasks...
ui-tool-cronjob-error-empty = Please paste crontab content to parse.
ui-tool-cronjob-error-no-entry = No valid crontab entries found.
ui-tool-cronjob-invalid-schedule = Invalid schedule: { $reason }
ui-tool-cronjob-error-timeout = Loading tasks timed out.
ui-tool-cronjob-error-failed = Failed to load tasks: { $error }
ui-tool-cronjob-error-unsupported = Scheduled tasks can only be listed on Windows.
ui-tool-cronjob-error-no-system-folder = Windows did not give its system folder: the scheduled tasks cannot be listed.
ui-tool-cronjob-status-parsed =
    { $count ->
        [one] { $count } entry parsed.
       *[other] { $count } entries parsed.
    }
ui-tool-cronjob-status-tasks =
    { $count ->
        [one] { $count } scheduled task found.
       *[other] { $count } scheduled tasks found.
    }

## Authorized keys manager
ui-tool-authkeys-name = Authorized Keys
ui-tool-authkeys-description = Manage the authorized_keys of an open SSH session
ui-tool-authkeys-title = Remote authorized_keys
ui-tool-authkeys-help =
    Remote authorized_keys

    Lists, adds and removes the public keys that let you sign in to a server.

    Usage:
    Pick an open SSH session: the keys of the files its server really reads for the account you are connected as are listed (the AuthorizedKeysFile setting, read from the server; the default files when it cannot be read). Paste a public key, add options if you want (for example from="10.0.0.0/8"), and press Add Key. Remove asks first, and warns when the key is the last one: removing it may lock you out of key-based sign-in. A file that is a symbolic link is never written through, and a key already there is never added twice.
ui-tool-authkeys-session = Session
ui-tool-authkeys-session-placeholder = Choose an open SSH session
ui-tool-authkeys-no-session = Open an SSH session to manage the authorized keys of its account.
ui-tool-authkeys-refresh = Refresh
ui-tool-authkeys-refreshing = Working...
ui-tool-authkeys-remove = Remove
ui-tool-authkeys-cancel = Cancel
ui-tool-authkeys-replace-title = Replace a key on this server
ui-tool-authkeys-replace-old = Key to remove
ui-tool-authkeys-replace-path = Private key file of the new key
ui-tool-authkeys-replace-passphrase = Passphrase of that file, if it has one
ui-tool-authkeys-replace-start = Replace
ui-tool-authkeys-replace-browse = Browse for a key file...
ui-tool-authkeys-replace-add-question = { $server }: the public half of the new key is added if it is not there yet, then Heimdall signs in with that key alone. Nothing is removed before you are asked again.
ui-tool-authkeys-replace-add-confirm = Add and test
ui-tool-authkeys-replace-preparing = { $server }: adding and testing the new key...
ui-tool-authkeys-replace-removing = { $server }: removing the old key and testing the new one again...
ui-tool-authkeys-replace-remove-confirm = Remove the old key
ui-tool-authkeys-replace-old-not-accepted = The server does not accept the old key at present.
ui-tool-authkeys-replace-close = Close
ui-tool-authkeys-replace-old-key = Old key: { $key }
ui-tool-authkeys-replace-files-assumed = The server's setting could not be read: the usual files are assumed.
ui-tool-authkeys-replace-profiles = Sessions and gateways set to sign in with the old key must be changed.
ui-tool-authkeys-replace-certificate = A certificate made for the old key is not covered.
ui-tool-authkeys-replace-key-stays = The new key was added to the server, and it stays.
ui-tool-authkeys-replace-other-server = This session and the new sign-in do not see the same files: another machine may have answered.
ui-tool-authkeys-replace-not-removed = Nothing was removed. { $why }
ui-tool-authkeys-replace-no-session = The server, account or route of this session cannot be rebuilt.
ui-tool-authkeys-replace-no-answer = The server did not answer, or its identity is not the one trusted.
ui-tool-authkeys-replace-key-unavailable = The new key cannot be used: check the file and its passphrase, or the agent.
ui-tool-authkeys-replace-anyone = The server lets this account in without a key, or a random key was offered and accepted: nothing can be proven.
ui-tool-authkeys-replace-refused = The server refused the new key.
ui-tool-authkeys-replace-second-factor = The server asks for a second factor after the new key.
ui-tool-authkeys-replace-policy-refused = The strict crypto policy accepts none of the algorithms this server or a gateway offers.
ui-tool-authkeys-replace-policy-missing = No crypto policy was resolved for this server or a gateway, so no connection was made.
ui-tool-authkeys-replace-policy-changed = The crypto policy of this server or a gateway changed since the new key was tested. Start the replacement again.
ui-tool-authkeys-replace-files-not-read = The files the server reads for keys are not all known.
ui-tool-authkeys-replace-new-absent = The new key is not in the files the server reads.
ui-tool-authkeys-replace-new-options = A line of the new key has options that may limit it.
ui-tool-authkeys-replace-old-absent = The old key is not in these files.
ui-tool-authkeys-replace-same-key = Both are the same key.
ui-tool-authkeys-replace-authority = A line of the old key names a certification authority.
ui-tool-authkeys-replace-changed = A file changed since it was read.
ui-tool-authkeys-replace-symlink = A file or a folder above it is a symbolic link.
ui-tool-authkeys-replace-unsafe = A file cannot be safely replaced by this account.
ui-tool-authkeys-replace-no-tool = The server has no awk or no cksum.
ui-tool-authkeys-replace-failed = The server could not change the files.
ui-tool-authkeys-replace-unreadable = The files could not be read.
ui-tool-authkeys-replace-revoked = Old key revoked: the server accepted it before, and the server that answered refuses it now. The new key signs in.
ui-tool-authkeys-replace-removed = Old key removed from these files. The new key signs in. The server may still accept the old one through system files or a key command.
ui-tool-authkeys-replace-put-back = The new key did not sign in after the removal: the files were put back as they were.
ui-tool-authkeys-replace-remove-question =
    { $count ->
        [one] { $server }: the new key signed in. Remove the old key from { $count } file, { $files }? The original is kept beside it until the new key has signed in once more. If this home folder is shared with other machines, they lose the key too.
       *[other] { $server }: the new key signed in. Remove the old key from { $files }? The originals are kept beside them until the new key has signed in once more. If this home folder is shared with other machines, they lose the key too.
    }
ui-tool-authkeys-replace-originals-left =
    { $count ->
        [one] The new key signs in, but { $count } copy of an original could not be deleted: { $files }
       *[other] The new key signs in, but these copies of the originals could not be deleted: { $files }
    }
ui-tool-authkeys-replace-not-put-back =
    { $count ->
        [one] The new key did not sign in after the removal and { $count } file was not put back. The original is here: { $files }
       *[other] The new key did not sign in after the removal and the files were not put back. The originals are here: { $files }
    }
ui-tool-authkeys-replace-unknown =
    { $count ->
        [one] What the server holds now is not known. Nothing more was done. If the change was cut short, an original named here may still be the file in use: do not edit or delete it before looking. If { $count } file was changed, the original is here: { $files }
       *[other] What the server holds now is not known. Nothing more was done. If the change was cut short, an original named here may still be the file in use: do not edit or delete it before looking. If the files were changed, the originals are here: { $files }
    }
ui-tool-authkeys-add = Add Key
ui-tool-authkeys-key-label = Public key
ui-tool-authkeys-key-placeholder = ssh-ed25519 AAAA... comment
ui-tool-authkeys-options-label = Options (optional)
ui-tool-authkeys-options-placeholder = from="10.0.0.0/8",no-pty
ui-tool-authkeys-col-type = Key Type
ui-tool-authkeys-col-fingerprint = SHA-256 Fingerprint
ui-tool-authkeys-col-options = Options
ui-tool-authkeys-col-comment = Comment
ui-tool-authkeys-col-file = File
ui-tool-authkeys-file-may-be-ignored = may be ignored by sshd
ui-tool-authkeys-empty = No authorized key in the files inspected.
ui-tool-authkeys-list-cut = The first { $shown } of { $count } keys are shown.
ui-tool-authkeys-status-loaded =
    { $count ->
        [one] { $count } authorized key loaded.
       *[other] { $count } authorized keys loaded.
    }
ui-tool-authkeys-status-added = Public key added to { $file }.
ui-tool-authkeys-status-already = Public key is already present in { $file }.
ui-tool-authkeys-status-other-options = The key is already present in { $file } with other options. Nothing was written.
ui-tool-authkeys-status-removed = Public key removed from { $file }.
ui-tool-authkeys-status-default-files = The server's effective key file could not be read, so the default files were used.
ui-tool-authkeys-file-unknown = the remote authorized_keys
ui-tool-authkeys-confirm-remove = Remove authorized key { $fingerprint } from this server?
ui-tool-authkeys-confirm-remove-last = Warning: { $fingerprint } is the last remaining authorized key on this server. Removing it may lock you out of key-based SSH login. Remove anyway?
ui-tool-authkeys-confirm-remove-last-in-file = Warning: { $fingerprint } is the last remaining key in { $file }. Removing it may lock you out of key-based SSH login. Remove anyway?
ui-tool-authkeys-files-inspected = Files inspected (server configuration): { $files }
ui-tool-authkeys-files-default = The effective server configuration could not be read; default files inspected: { $files }. Keys in authorized_keys2 may be ignored by the server.
ui-tool-authkeys-files-unsupported = The server reads key files outside your home directory, which Heimdall does not touch; default files inspected: { $files }.
ui-tool-authkeys-files-disabled = The server is configured to read no authorized_keys file (AuthorizedKeysFile none), so there is no key list to manage.
ui-tool-authkeys-files-not-inspected = Not inspected (symbolic link or unreadable): { $files }
ui-tool-authkeys-error-invalid-key = Invalid OpenSSH public key line.
ui-tool-authkeys-error-invalid-options = Invalid authorized_keys options: use comma-separated options without unquoted spaces, control characters or hidden characters.
ui-tool-authkeys-error-symlink = Remote authorized_keys is a symbolic link and was left untouched.
ui-tool-authkeys-error-unsafe-file = Remote authorized_keys is not safe to change (not writable, owned by someone else, hard-linked or not a regular file). It was left untouched.
ui-tool-authkeys-error-last-key = Refused to remove the last remaining key in remote authorized_keys.
ui-tool-authkeys-error-not-found = The key was not found in remote authorized_keys, so nothing was removed. It may already have been removed; the list was refreshed.
ui-tool-authkeys-error-no-awk = awk is not available on the remote host, so the key cannot be removed safely. authorized_keys was left untouched.
ui-tool-authkeys-error-no-result = The remote shell returned no result, so nothing was changed. Check that base64 is available on the remote host.
ui-tool-authkeys-error-invalid-target = The selected key line cannot be used as a removal target. Nothing was removed.
ui-tool-authkeys-error-control-char = The selected key line holds a carriage return or a NUL character, so it cannot be matched exactly. Nothing was removed. Fix the line on the server, or remove it there.
ui-tool-authkeys-error-files-disabled = The server reads no authorized_keys file, so nothing was written.
ui-tool-authkeys-error-remote-exit = Remote command exited with status { $code }.
ui-tool-authkeys-error-remote-refused = The server refused or could not run the command.
ui-tool-authkeys-error-connection = The command could not be run on the server: the session may have ended.
ui-tool-authkeys-error-unexpected = The server's answer was not in the expected form, so nothing was changed.

## Notes
ui-tool-notes-name = Notes
ui-tool-notes-description = Markdown work notes kept as files, with tags and HTML export
ui-tool-notes-title = Work Notes
ui-tool-notes-help =
    Notes

    Work notes in Markdown, one file each in the notes folder of Heimdall's data.

    Usage:
    New makes a note; the first line starting with "# " is its title, and a line such as "> tags: network, prod" gives its tags. A note is saved shortly after each change, when another is selected and when the tab closes. Search finds a note by its text, its title or its file name. The note shown is copied as Markdown or as an HTML page.
ui-tool-notes-new-title = Working Note
ui-tool-notes-search-placeholder = Search notes
ui-tool-notes-new = New
ui-tool-notes-count =
    { $count ->
        [one] { $count } note
       *[other] { $count } notes
    }
ui-tool-notes-delete = Delete
ui-tool-notes-delete-confirm = Delete note "{ $title }"?
ui-tool-notes-cancel = Cancel
ui-tool-notes-copy-markdown = Copy Markdown
ui-tool-notes-copy-html = Copy HTML
ui-tool-notes-content-placeholder = Write the note in Markdown
ui-tool-notes-empty-title = No note selected
ui-tool-notes-empty-body = Create a note or select one from the list.
ui-tool-notes-error-no-folder = This system gives Heimdall no data folder to keep notes in.
ui-tool-notes-error-list = Cannot read the notes: { $error }
ui-tool-notes-error-save = Cannot save the note: { $error }
ui-tool-notes-unsaved-blocked = This note could not be saved. Retry, or discard its changes to go on.
ui-tool-notes-retry = Retry
ui-tool-notes-discard = Discard changes

## Diagram editor
ui-tool-diagram-name = Diagram Editor
ui-tool-diagram-description = Edit a diagram's source text (Mermaid, Graphviz, PlantUML or ASCII) from templates
ui-tool-diagram-title = Diagram Editor
ui-tool-diagram-help =
    Diagram Editor

    A text editor for the source of a diagram, in Mermaid, Graphviz DOT, PlantUML or ASCII art. It does not draw the diagram: paste the source in a tool or a page that renders its format.

    Usage:
    Start from a template or open a text file. Save writes to the current file; Save As asks for a new one. A template or a file never replaces changes that are not saved without asking first.
ui-tool-diagram-templates = Templates
ui-tool-diagram-template-perimeter = Perimeter and DMZ
ui-tool-diagram-template-cloud = Cloud VPC
ui-tool-diagram-template-ascii = ASCII network topology
ui-tool-diagram-template-ad = Active Directory
ui-tool-diagram-format-mermaid = Mermaid
ui-tool-diagram-format-dot = Graphviz DOT
ui-tool-diagram-format-plantuml = PlantUML
ui-tool-diagram-format-ascii = ASCII art
ui-tool-diagram-open = Open
ui-tool-diagram-save = Save
ui-tool-diagram-save-as = Save As
ui-tool-diagram-copy = Copy
ui-tool-diagram-untitled = Untitled diagram
ui-tool-diagram-modified = { $name } (modified)
ui-tool-diagram-confirm-replace = This diagram has changes that are not saved. Replace it anyway?
ui-tool-diagram-replace = Replace
ui-tool-diagram-keep = Keep my changes
ui-tool-diagram-placeholder = Diagram source
ui-tool-diagram-open-title = Open a diagram
ui-tool-diagram-save-title = Save the diagram
ui-tool-diagram-default-file-name = diagram
ui-tool-diagram-saved = Saved to { $path }
ui-tool-diagram-error-open = Could not open the diagram: { $error }
ui-tool-diagram-error-save = Could not save the diagram: { $error }
ui-tool-diagram-error-too-large = the file is too large to open

## Command snippet library
ui-tool-cmdlib-name = Command Library
ui-tool-cmdlib-description = Searchable library of 500+ PowerShell and Bash commands with parameterized generation
ui-tool-cmdlib-title = Command Snippet Library
ui-tool-cmdlib-help =
    Command Snippet Library

    Common administration, network and security commands, ready to copy.

    Usage:
    Choose a platform or type a word to find a command. Type its values: the command shows them as it will be copied. A value left empty takes the example shown.
    Opened from a session, the library starts on its platform and fills its host and user. Insert (Shift+Enter) types the command at the prompt of the terminal without running it: you read it, change it and press Enter yourself.
ui-tool-cmdlib-search-placeholder = Search commands
ui-tool-cmdlib-platform-all = All Platforms
ui-tool-cmdlib-category-security = Security & Encryption
ui-tool-cmdlib-category-active-directory = Active Directory & GPO
ui-tool-cmdlib-category-services-automation = Services & Automation
ui-tool-cmdlib-category-windows-updates = Windows Updates
ui-tool-cmdlib-category-monitoring-logs = Monitoring & Logs
ui-tool-cmdlib-category-files-storage = Files & Storage
ui-tool-cmdlib-category-network-dns = Network & DNS
ui-tool-cmdlib-category-package-management = Package Management
ui-tool-cmdlib-category-development = Development
ui-tool-cmdlib-category-performance = Performance
ui-tool-cmdlib-category-containers-vms = Containers & VMs
ui-tool-cmdlib-category-database = Database
ui-tool-cmdlib-category-windows-debloat = Windows Debloat
ui-tool-cmdlib-platform-linux = Linux
ui-tool-cmdlib-platform-windows = Windows
ui-tool-cmdlib-copy = Copy
ui-tool-cmdlib-empty = No command matches the filters.
ui-tool-cmdlib-show-more = Show more ({ $count } left)
ui-tool-cmdlib-transfer-too-many = This file holds more than { $max } commands: it was not imported.
ui-tool-cmdlib-import-skipped = { $done } First one left out: { $title } ({ $reason })
ui-tool-cmdlib-issue-title-missing = it has no title
ui-tool-cmdlib-issue-parameter-unnamed = a value has no name
ui-tool-cmdlib-issue-parameter-duplicate = the value { $name } is declared twice
ui-tool-cmdlib-issue-parameter-type = the type { $kind } is not supported
ui-tool-cmdlib-issue-choice-empty = the choice { $name } offers no value
ui-tool-cmdlib-issue-default-refused = its default values are refused as unsafe
ui-tool-cmdlib-catalogue-unbuildable = This catalogue command cannot be built safely by Heimdall.
ui-tool-cmdlib-platform-both = Both
ui-tool-cmdlib-filter-category-all = All Categories
ui-tool-cmdlib-filter-tag-all = All tags
ui-tool-cmdlib-filter-level-all = All Levels
ui-tool-cmdlib-result-count = { $shown }/{ $total }
ui-tool-cmdlib-badge-info = INFO
ui-tool-cmdlib-badge-run = RUN
ui-tool-cmdlib-badge-danger = DANGER
ui-tool-cmdlib-badge-windows = WIN
ui-tool-cmdlib-badge-linux = LIN
ui-tool-cmdlib-badge-both = WIN/LIN
ui-tool-cmdlib-details-close = Close details
ui-tool-cmdlib-template-windows = PowerShell
ui-tool-cmdlib-template-linux = Shell
ui-tool-cmdlib-section-mine = My commands
ui-tool-cmdlib-new = New command
ui-tool-cmdlib-edit = Edit
ui-tool-cmdlib-delete = Delete
ui-tool-cmdlib-delete-keep = Keep
ui-tool-cmdlib-delete-question = Delete { $title }?
ui-tool-cmdlib-send = Send
ui-tool-cmdlib-send-to = Send to:
ui-tool-cmdlib-send-none = Open a connected terminal tab to send a command to it. Nothing is sent before you agree.
ui-tool-cmdlib-insert = Insert
ui-tool-cmdlib-inserted = Typed at the prompt of { $target }. Press Enter there to run it.
ui-tool-cmdlib-session = Opened for the session of { $host }
ui-tool-cmdlib-library-unreadable = The file of your commands could not be read. It is left as it is and cannot be changed here.
ui-tool-cmdlib-library-unsaved = Your commands could not be saved. The change was not made.
ui-tool-cmdlib-editor-new = New command
ui-tool-cmdlib-editor-edit = Edit command
ui-tool-cmdlib-field-title = Title
ui-tool-cmdlib-field-description = Description
ui-tool-cmdlib-field-category = Category
ui-tool-cmdlib-field-tags = Tags (comma separated)
ui-tool-cmdlib-field-platform = Platforms
ui-tool-cmdlib-field-level = Risk Level
ui-tool-cmdlib-field-pattern = Command Pattern
ui-tool-cmdlib-field-template-name = Template Name
ui-tool-cmdlib-section-windows = Windows Template
ui-tool-cmdlib-section-linux = Linux Template
ui-tool-cmdlib-param-name = Name
ui-tool-cmdlib-param-label = Label
ui-tool-cmdlib-param-type = Type
ui-tool-cmdlib-param-default = Default value
ui-tool-cmdlib-param-allowed = Values to choose from, separated by commas
ui-tool-cmdlib-param-description = Description (shown as a tooltip)
ui-tool-cmdlib-param-required = Required
ui-tool-cmdlib-param-add = + Parameter
ui-tool-cmdlib-warn-undeclared = Written in the command but not declared as parameters, so they will be added as text parameters when you save: { $names }
ui-tool-cmdlib-warn-unused = Declared as parameters but written nowhere in the command, so filling them changes nothing: { $names }
ui-tool-cmdlib-error-param-duplicate = Two parameters have the same name.
ui-tool-cmdlib-discard-title = Unsaved Changes
ui-tool-cmdlib-discard-question = You have unsaved changes. Discard them and close?
ui-tool-cmdlib-discard-yes = Yes
ui-tool-cmdlib-discard-no = No
ui-tool-cmdlib-error-param-name-missing = Give every parameter a name.
ui-tool-cmdlib-save = Save
ui-tool-cmdlib-cancel = Cancel
ui-tool-cmdlib-level-info = Info
ui-tool-cmdlib-level-run = Run
ui-tool-cmdlib-level-dangerous = Dangerous
ui-tool-cmdlib-error-title-missing = Give the command a title.
ui-tool-cmdlib-error-title-long = The title is too long.
ui-tool-cmdlib-error-category-missing = Give the command a category.
ui-tool-cmdlib-error-category-long = The category is too long.
ui-tool-cmdlib-error-description-long = The description is too long.
ui-tool-cmdlib-error-pattern-missing = Write the command for each platform chosen.
ui-tool-cmdlib-error-pattern-long = A command is longer than { $max } characters.
ui-tool-cmdlib-error-pattern-multiline = A command must be on one line.
ui-tool-cmdlib-error-pattern-hidden = A command must not hold a character that shows nothing, such as a text direction override or a zero-width character.
ui-tool-cmdlib-error-too-many-parameters = The command asks for too many values.
ui-tool-cmdlib-error-too-many-tags = There are too many tags.
ui-tool-cmdlib-error-gone = This command no longer exists.
ui-tool-cmdlib-error-empty-pattern = This command has nothing to run.
ui-tool-cmdlib-error-command-long = The command with its values is longer than { $max } characters.
ui-tool-cmdlib-value-required = { $label } is required.
ui-tool-cmdlib-value-not-offered = { $label } is not one of the values offered: { $values }.
ui-tool-cmdlib-choice-leave-out = (leave out)
ui-tool-cmdlib-value-not-integer = { $label } must be a whole number.
ui-tool-cmdlib-value-not-number = { $label } must be a number.
ui-tool-cmdlib-value-hostname = { $label } must be a host name.
ui-tool-cmdlib-value-ip = { $label } must be an IP address.
ui-tool-cmdlib-value-drive = { $label } must be one drive letter.
ui-tool-cmdlib-value-path = { $label } must be a path of at most { $max } characters.
ui-tool-cmdlib-value-long = { $label } is longer than { $max } characters.
ui-tool-cmdlib-value-dangerous = { $label } holds a character the shell would read as syntax.
ui-tool-cmdlib-value-control = { $label } holds a line break or another control character.
ui-tool-cmdlib-value-option-or-traversal = { $label } must not start with a dash or contain two consecutive dots.
ui-tool-cmdlib-import = Import
ui-tool-cmdlib-export = Export
ui-tool-cmdlib-import-title = Import commands
ui-tool-cmdlib-export-title = Export commands
ui-tool-cmdlib-import-done = Imported { $imported }, updated { $updated }, skipped { $skipped }.
ui-tool-cmdlib-export-done = Commands exported.
ui-tool-cmdlib-transfer-too-large = The file is too large.
ui-tool-cmdlib-transfer-format = The file is not an export of the command library.
ui-tool-cmdlib-transfer-failed = The file could not be used: { $detail }
ui-tool-cmdlib-import-runbooks = { $done } Runbooks: added { $imported }, replaced { $updated }, skipped { $skipped }.
ui-tool-cmdlib-import-skipped-runbook = { $done } First runbook left out: { $title } ({ $reason })
ui-tool-cmdlib-import-replaced = { $done } First runbook replaced: { $old } -> { $name }.
ui-tool-cmdlib-runbooks-issue-duplicate = an earlier runbook of the same file has the same identity, which is kept
ui-tool-cmdlib-transfer-too-many-runbooks = This file holds more than { $max } runbooks: it was not imported.
ui-tool-cmdlib-transfer-version = This file is written by another version of the format ({ $version }): it was not imported.
ui-tool-cmdlib-transfer-runbooks-unsaved = The runbooks of this file could not be saved. Check that the file of your runbooks can be read and written.
ui-tool-cmdlib-transfer-runbooks-unsaved-kept = The runbooks of this file could not be saved, and the library could not be restored: the commands of this file were kept.
ui-tool-cmdlib-export-nothing = There is nothing to export for this choice.
ui-tool-cmdlib-export-scope-title = What should the export contain?
ui-tool-cmdlib-export-scope-mine = My actions
ui-tool-cmdlib-export-scope-filtered = Current filter
ui-tool-cmdlib-export-scope-all = Everything
ui-tool-cmdlib-export-scope-hint = My actions: what you created or imported, and your runbooks. Current filter: the actions listed now, without runbooks. Everything: the shipped catalogue too.
ui-tool-cmdlib-export-secrets-note = Values are written as they are: remove any secret from them first.
ui-tool-cmdlib-sync = Git sync
ui-tool-cmdlib-sync-title = Git synchronization
ui-tool-cmdlib-sync-hint = Shares your actions and their runbooks through a Git repository, with the git program installed on this computer and your own credentials (credential manager or SSH agent). Nothing that is pulled is ever run. An action or runbook that is newer here than in the repository is kept as it is.
ui-tool-cmdlib-sync-url = Repository
ui-tool-cmdlib-sync-branch = Branch
ui-tool-cmdlib-sync-author-name = Author name
ui-tool-cmdlib-sync-author-email = Author e-mail
ui-tool-cmdlib-sync-save = Save settings
ui-tool-cmdlib-sync-pull = Pull
ui-tool-cmdlib-sync-push = Push
ui-tool-cmdlib-sync-sync = Sync
ui-tool-cmdlib-sync-working = Synchronizing...
ui-tool-cmdlib-sync-saved = The synchronization settings are saved.
ui-tool-cmdlib-sync-state-unreadable = The file of the synchronization settings could not be read: it was left as it is and nothing was saved.
ui-tool-cmdlib-sync-state-unsaved = The synchronization settings could not be saved.
ui-tool-cmdlib-sync-library-unsaved = The pulled commands could not be saved: nothing was changed.
ui-tool-cmdlib-sync-nothing-to-push = There is nothing to push: the library holds no action and no runbook of yours.
ui-tool-cmdlib-sync-pulled = Pull completed. New commits: { $commits }. { $done }
ui-tool-cmdlib-sync-pulled-empty = Nothing to pull: the repository has no library on this branch yet.
ui-tool-cmdlib-sync-pushed = Push completed: the library was sent to the repository.
ui-tool-cmdlib-sync-pushed-nothing = Nothing to push: the repository already holds this library.
ui-tool-cmdlib-sync-kept-local = Kept as they are here, newer than the repository's copy: { $count } ({ $titles }).
ui-tool-cmdlib-sync-titles-more = { $titles } and { $count } more
ui-tool-cmdlib-sync-deleted = Deleted here because they were deleted elsewhere: { $count } ({ $titles }).
ui-tool-cmdlib-sync-tombstones-unreadable = The repository's _deleted.json could not be read: no delete was applied, and the file was left as it is.
ui-tool-cmdlib-sync-tombstones-full = The repository's list of deletes (_deleted.json) would pass 4 MiB, so it was left as it is. The deletes made here are kept and will be sent when it shrinks. You can start a new repository, or ask whoever manages it to trim the file by hand.
ui-tool-cmdlib-sync-csharp-layout = The repository also holds folders of the C# application (actions, batches, templates or categories). This version does not read them: a repository belongs to one application. Use a separate repository for each.
ui-tool-cmdlib-sync-issue-url-missing = Enter the address of the repository.
ui-tool-cmdlib-sync-issue-url-option = The address of the repository cannot start with a dash.
ui-tool-cmdlib-sync-issue-url-hidden = The address of the repository cannot hold a space, a control character or an invisible character.
ui-tool-cmdlib-sync-issue-url-long = The address of the repository is too long.
ui-tool-cmdlib-sync-issue-url-scheme = Only https and ssh addresses are accepted.
ui-tool-cmdlib-sync-issue-url-format = The address of the repository is not valid. Use https://host/path, ssh://host/path or user@host:path.
ui-tool-cmdlib-sync-issue-url-credentials = The address of the repository cannot hold a user name or a token. Sign in through your credential manager instead.
ui-tool-cmdlib-sync-issue-branch-missing = Enter the branch.
ui-tool-cmdlib-sync-issue-branch-format = The branch is not a valid name: use letters, digits, ".", "_", "-" and "/", and do not start with a dash.
ui-tool-cmdlib-sync-issue-author-name = The author name is empty, too long or holds a character that is not allowed.
ui-tool-cmdlib-sync-issue-author-email = The author e-mail address is not valid.
ui-tool-cmdlib-sync-failed-busy = Another synchronization is already running.
ui-tool-cmdlib-sync-failed-git-missing = The git program was not found. Install Git and make sure it is on the PATH.
ui-tool-cmdlib-sync-failed-folder-not-ours = The folder where Heimdall keeps its copy of the repository holds something Heimdall did not make: it was left alone. Move or delete it.
ui-tool-cmdlib-sync-failed-io = The local folder could not be used: { $detail }
ui-tool-cmdlib-sync-failed-timeout = Git did not answer in time and was stopped.
ui-tool-cmdlib-sync-failed-auth = The repository refused the credentials, or asked for some that cannot be typed here. Sign in with your credential manager or SSH agent first. { $detail }
ui-tool-cmdlib-sync-failed-not-found = The repository was not found. { $detail }
ui-tool-cmdlib-sync-failed-network = The repository could not be reached. { $detail }
ui-tool-cmdlib-sync-failed-rejected = The repository holds changes that this computer has not pulled yet: pull first, then push.
ui-tool-cmdlib-sync-failed-too-large = The library file is too large.
ui-tool-cmdlib-sync-failed-git = Git failed: { $detail }
ui-tool-cmdlib-issue-in-catalogue = it is already in the shipped catalogue, which is kept as it is
ui-tool-cmdlib-favorite = Favorite
ui-tool-cmdlib-unfavorite = Unfavorite
ui-tool-cmdlib-favorites-only = Favorites only
ui-tool-cmdlib-duplicate = Duplicate
ui-tool-cmdlib-duplicate-title = Copy of { $title }
ui-tool-cmdlib-history = History
ui-tool-cmdlib-history-note = The values you type are never kept: a replay asks for the command as it is written now, and the question that follows shows it whole.
ui-tool-cmdlib-history-empty = Nothing sent yet.
ui-tool-cmdlib-history-sent = Sent to { $target } on { $when }
ui-tool-cmdlib-history-replay = Replay
ui-tool-cmdlib-history-clear = Clear history
ui-tool-cmdlib-history-clear-question = Clear the whole history? The favorites stay.
ui-tool-cmdlib-history-clear-confirm = Clear
ui-tool-cmdlib-history-inserted = Typed at the prompt of { $target } on { $when }
ui-tool-cmdlib-history-copied = Copied on { $when }
ui-tool-cmdlib-history-host = Host: { $host }
ui-tool-cmdlib-history-this-host = This host only
ui-tool-cmdlib-history-empty-host = Nothing for this host yet. Untick "This host only" to see the others.
ui-tool-cmdlib-replay-gone = The command of this entry no longer exists.
ui-tool-cmdlib-replay-blocked = This entry cannot be sent now: open a connected terminal tab and fill in the values it asks for.
ui-tool-cmdlib-capture-blocked = The action being edited has unsaved changes. Save or cancel it, then save the selection again.
ui-tool-cmdlib-activity-unsaved = The favorites and the history could not be saved.
ui-tool-cmdlib-broadcast-to = Broadcast to:
ui-tool-cmdlib-broadcast = Broadcast
ui-tool-cmdlib-broadcast-all = Select all
ui-tool-cmdlib-broadcast-none = Clear
ui-tool-cmdlib-broadcast-sent =
    { $count ->
        [one] Sent to { $count } terminal.
       *[other] Sent to { $count } terminals.
    }
ui-tool-cmdlib-broadcast-partial = Sent to { $delivered } of { $total } terminals. Not reached: { $names }
## Network tools batch 2: review follow-ups
ui-tool-ping-error-host-invalid = Invalid hostname or IP address. Only letters, digits, dots, and hyphens are allowed.
ui-tool-ping-latency = { $ms } ms
ui-tool-ping-detail-unreachable = Destination host unreachable
ui-tool-ping-detail-unresolved = Host not found
ui-tool-ping-detail-no-program = The system ping program was not found.
ui-tool-ping-detail-failed = Ping failed: { $reason }
ui-tool-ping-copy-header = --- Ping statistics for { $host } ---
ui-tool-ping-copy-counts = Sent = { $sent }, Received = { $received }, Lost = { $lost } ({ $loss }% loss)
ui-tool-ping-copy-times = Min = { $min } ms, Max = { $max } ms, Avg = { $avg } ms, Jitter = { $jitter } ms
ui-tool-ping-copy-line = [{ $time }] { $host }: { $status }, TTL={ $ttl }
ui-tool-ping-loss-value = { $loss } %
ui-tool-ping-shown-last = Showing the last { $shown } of { $total } probes. The exports hold them all.
ui-tool-ping-seq = #{ $seq }
ui-tool-ping-ttl = TTL: { $ttl }
ui-tool-portscan-error-host-invalid = Invalid hostname or IP address. Only letters, digits, dots, and hyphens are allowed.
ui-tool-portscan-error-timeout-invalid = Timeout must be between 100 ms and 10000 ms.
ui-tool-portscan-error-unresolved = The host name could not be resolved.
ui-tool-portscan-error-unresolved-reason = The host name could not be resolved: { $reason }
ui-tool-portscan-large-warning = You are about to scan { $count } ports. This may take a long time. Continue?
ui-tool-portscan-confirm = Scan anyway
ui-tool-portscan-progress = { $done } of { $total } ports scanned
ui-tool-portscan-shown-open = Showing the { $shown } open ports of { $total } scanned. The CSV export holds every port.
ui-tool-portscan-latency = { $ms } ms
ui-tool-portscan-no-latency = -
ui-tool-portscan-port = Port { $port }
ui-tool-dns-server-preset = { $name } ({ $address })
ui-tool-dns-server-system = Default System Resolver
ui-tool-dns-error-timeout = Query timed out after 5 seconds. Check that the DNS server is reachable.
ui-tool-dns-error-no-program = The system nslookup program was not found.
ui-tool-dns-error-failed = Lookup failed: { $reason }. Verify the domain name and try a different record type.
ui-tool-dns-error-host-invalid = Invalid hostname or IP address. Only letters, digits, dots, and hyphens are allowed.
ui-tool-dns-stop = Stop
ui-tool-dnsbatch-no-address = No address found
ui-tool-dnsbatch-timed-out = Timed out
ui-tool-dnsbatch-error-too-many = { $count } hostnames entered: at most { $max } can be resolved at once.
ui-tool-dnsbatch-stop = Stop
ui-tool-dnsbatch-progress = { $done } of { $total } hostnames resolved
ui-tool-dnsbatch-time = { $ms } ms
ui-tool-headers-report-title = === HTTP Header Security Report: { $target } ===
ui-tool-headers-report-grade = Grade: { $grade }
ui-tool-headers-cookie-missing = Missing flags: { $flags }
ui-tool-headers-certificate-trusted = TLS certificate: trusted by this computer.
ui-tool-headers-certificate-untrusted = TLS certificate not trusted: { $reason } The headers below were read all the same.
ui-tool-headers-error-timeout = The request timed out after 15 seconds.
ui-tool-headers-error-unresolved = The host name { $host } could not be resolved.
ui-tool-headers-error-connection = Connection failed: { $reason }
ui-tool-headers-error-tls = The TLS handshake failed: { $reason }
ui-tool-headers-error-certificate = The server presented another certificate during the analysis: { $reason }
ui-tool-headers-error-empty = The server closed the connection without answering.
ui-tool-headers-error-oversized = The response headers exceed { $kib } KiB: they were not analyzed.
ui-tool-headers-error-incomplete = The server closed the connection before the end of the response headers: they were not analyzed.
ui-tool-headers-http-status = HTTP Status: { $code }
ui-tool-headers-stop = Stop
ui-tool-systable-error-not-available = This information cannot be read on this system.
ui-tool-systable-error-not-started = The command could not be started: { $error }
ui-tool-systable-error-timeout = The command did not finish in time and was stopped.
ui-tool-systable-error-failed = The command failed (exit code { $code }).
ui-tool-systable-error-failed-detail = The command failed: { $error }
ui-tool-systable-error-unreadable = The command's output could not be read: { $error }
ui-tool-systable-exit-code-none = none
ui-tool-openports-process-idle = System Idle
ui-tool-openports-process-pid = [{ $pid }]
ui-tool-netif-kind-ethernet = Ethernet
ui-tool-netif-kind-wireless = Wi-Fi
ui-tool-netif-kind-loopback = Loopback
ui-tool-netif-kind-tunnel = Tunnel
ui-tool-netif-kind-ppp = PPP
ui-tool-netif-kind-mobile = Mobile broadband
ui-tool-netif-kind-unknown = Unknown
ui-tool-netif-kind-other = Other ({ $code })
ui-tool-netif-status-up = Up
ui-tool-netif-status-down = Down
ui-tool-netif-status-testing = Testing
ui-tool-netif-status-unknown = Unknown
ui-tool-netif-status-dormant = Dormant
ui-tool-netif-status-not-present = Not present
ui-tool-netif-status-lower-layer-down = Lower layer down
ui-tool-netif-speed-kbps = { $value } Kbps
ui-tool-netif-speed-mbps = { $value } Mbps
ui-tool-netif-speed-gbps = { $value } Gbps
ui-tool-netif-speed-unknown = Unknown
ui-tool-netif-dhcp-yes = DHCP
ui-tool-netif-dhcp-no = Static
ui-tool-netif-dhcp-unknown = Unknown
ui-tool-routes-on-link = On-link
## A tab's menu: its last entries, as the C# SessionCloseTab and SessionCloseAllTabs.
ui-tab-menu-close-tab = Close tab
ui-tab-menu-close-all = Close all tabs
## Why "Copy username" is greyed, said on hover as the C# TreeCtxCopyUsernameDisabledReason.
ui-tree-copy-username-disabled = This session has no saved username.
## A folder's count while searching or filtering: those found, then how many it holds.
ui-tree-folder-count-filtered = { $shown }/{ $total }
## The keys said at the right of a menu's entries, as the C# InputGestureText.
ui-menu-keys-rename = F2
ui-menu-keys-move-up = Alt+Up
ui-menu-keys-move-down = Alt+Down
ui-menu-keys-edit = Ctrl+E
ui-menu-keys-delete = Del
ui-menu-keys-fullscreen = F11
ui-menu-keys-close-tab = Ctrl+F4
ui-menu-keys-toggle-orientation = Ctrl+Shift+O
## The tab keys of the keyboard shortcuts list.
ui-shortcuts-go-to-tab = Go to tab 1 to 8
ui-shortcuts-last-tab = Go to the last tab
ui-shortcuts-move-tab = Move the tab one place left or right
ui-shortcuts-tab-menu = The menu of the tab shown
## A tab's menu: the tabs of the last close opened again, as the C# SessionReopenClosedTab
## and SessionReopenClosedTabs; the second when that close took several.
ui-tab-menu-reopen-closed = Reopen closed tab
ui-tab-menu-reopen-closed-many = Reopen { $count } closed tabs
ui-menu-keys-reopen-closed = Ctrl+Shift+R
## The keyboard shortcuts list: Ctrl+Shift+R.
ui-shortcuts-reopen-closed-tab = Reopen the tabs of the last close
## The external tools: the Settings card, the session and tab menus, Quick Connect and the
## status bar, as the C# "External Tools".
ui-external-tools-title = External Tools
ui-external-tools-description = Programs started for a session from its menu, its tab's menu and Quick Connect. The placeholders below are filled with the session's values, each inside its own argument.
ui-settings-tool-packs = Tool packs
ui-settings-tool-pack-core = Core
ui-settings-tool-pack-essentials = Essentials
ui-settings-tool-pack-essentials-hint = Converters, generators and checkers that work offline on this computer: encoders, hashes, calculators, password and key generators, password and SSH key audits, CVE lookup.
ui-settings-tool-pack-network-diagnostics = Network diagnostics
ui-settings-tool-pack-network-diagnostics-hint = Ping, DNS, WHOIS, traceroute, HTTP headers, certificates, ARP table, DNS security check and similar diagnostics.
ui-settings-tool-pack-administration = Administration
ui-settings-tool-pack-administration-hint = Log viewer, hosts file, cron jobs and scheduled tasks, Windows services, diagram editor.
ui-settings-tool-pack-audit = Audit and reconnaissance
ui-settings-tool-pack-audit-hint = Port scanner, banner grabber, SNMP walker, firewall tester, network map, TLS audit, SSH server audit, SMB enumerator, default credentials list, SecNumCloud audit.
ui-settings-tool-pack-audit-warning = These tools probe or enumerate targets. Use them only where you are authorized.
ui-settings-tool-pack-count =
    { $count ->
        [one] { $count } tool
       *[other] { $count } tools
    }
ui-settings-tool-pack-policy = Set by your organization's policy: this pack cannot be turned on here. Ask whoever manages this computer.
ui-external-tools-empty = No external tool yet.
ui-external-tools-row = { $name } - { $program }
ui-external-tools-add = Add
ui-external-tools-move-up = Move up
ui-external-tools-move-down = Move down
ui-external-tools-remove = Remove
ui-external-tools-name = Name
ui-external-tools-program = Executable
ui-external-tools-arguments = Arguments
ui-external-tools-working-directory = Work directory
ui-external-tools-run-as-administrator = Run as administrator
ui-external-tools-run-hidden = Run hidden
ui-external-tools-var-host = Remote host address
ui-external-tools-var-port = Remote port number
ui-external-tools-var-user = Username
ui-external-tools-var-server-name = Session display name
ui-external-tools-var-protocol = Connection protocol (RDP, SSH, etc.)
ui-external-tools-var-key-file = SSH key file path
ui-external-tools-var-project = Project name (always empty in this version)
ui-external-tools-var-gateway = SSH gateway name
ui-external-tools-test = Test
ui-external-tools-new-name = New Tool
ui-external-tools-incomplete = Each external tool must have a name and an executable path.
ui-external-tools-duplicate = Duplicate external tool name: "{ $name }". Each tool must have a unique name.
ui-external-tools-not-found = External tool "{ $name }": executable not found at "{ $program }". Check the path or install the program.
ui-external-tools-shell-blocked = Launching shell interpreters or script hosts as external tools is blocked for security reasons.
ui-external-tools-program-missing = The executable "{ $program }" was not found.
ui-external-tools-program-invalid = The executable "{ $program }" must be a full path or a bare program name.
ui-external-tools-option-like = The value of { $placeholder } would be read as an option of the program: not launched.
ui-external-tools-folder-missing = The work directory "{ $folder }" does not exist.
ui-external-tools-elevation-unsupported = Run as administrator is only available on Windows.
ui-external-tools-menu = External Tools
ui-palette-external-tools = External Tools
ui-status-external-tool-started = External tool launched: { $name }
ui-status-external-tool-failed = Failed to launch external tool "{ $name }": { $reason }
ui-external-tools-arguments-invalid = The arguments or the work directory hold a NUL character.
ui-settings-value-tool = { $name } ({ $program })
ui-settings-value-tool-admin = { $name } ({ $program }, as administrator)
## The migration of the C# Heimdall's settings: its preferences.
ui-dialog-import-settings-unreadable = The settings of the C# Heimdall could not be read: the profiles were imported without their folder defaults, and its trusted SSH servers and scheduled connections were not carried over. { $detail }
ui-dialog-import-preferences = { $count ->
    [one] { $count } preference of the C# Heimdall can be carried over: review it before it is applied.
   *[other] { $count } preferences of the C# Heimdall can be carried over: review them before they are applied.
}
ui-dialog-import-preferences-kept = Kept as changed here: { $names }
ui-dialog-import-preferences-secret = Secrets, never carried over: { $names }
ui-dialog-import-preferences-invalid = Values not read: { $names }
ui-dialog-import-preferences-relative = Paths of the C# installation, not carried over: { $names }
ui-dialog-import-preferences-failed = The preferences of the C# Heimdall could not be read: { $detail }
ui-dialog-import-preferences-review = Review preferences
## The migration of the C# Heimdall's trusted certificates.
ui-trusted-certificates-key-unrecorded = Key not recorded (carried over from the C# Heimdall)
ui-dialog-import-certificates = Trusted certificates carried over: { $rdp } RDP, { $ftps } FTPS. Skipped: { $skipped }. Invalid: { $invalid }.
ui-dialog-import-certificates-failed = The trusted certificates could not be carried over: { $detail }
ui-certificate-replaced = Another certificate than the one trusted: this server was trusted, in the C# Heimdall, for another certificate. A self-signed Remote Desktop certificate is renewed every few months, and several machines may answer at this address; approve this one only if you expect it.
ui-certificate-replaced-previous = Certificate trusted before: { $thumbprint }

## The network scanner, Ctrl+Shift+N.
ui-shortcuts-network-scan = Scan the network for hosts to add
ui-network-scan-title = Network scanner
ui-network-scan-prompt = Subnet to scan (CIDR, for example 192.168.1.0/24) or one IPv4 address. Hosts that answer a ping are probed on the SSH, Telnet, HTTP, HTTPS, RDP, VNC and WinRM ports.
ui-network-scan-start = Scan
ui-network-scan-stop = Stop
ui-network-scan-error-empty = Type a subnet such as 192.168.1.0/24.
ui-network-scan-error-invalid = Not an IPv4 address or subnet. Use a form such as 192.168.1.0/24.
ui-network-scan-error-range = The subnet is too wide: use a prefix of /{ $prefix } or longer.
ui-network-scan-progress = Scanning { $cidr }: { $done } of { $total } addresses.
ui-network-scan-none = No host answered in { $cidr }.
ui-network-scan-complete = { $count ->
    [one] { $count } host found.
   *[other] { $count } hosts found.
}
ui-network-scan-column-address = Address
ui-network-scan-column-name = Name
ui-network-scan-column-ports = Open ports
ui-network-scan-column-session = Session
ui-network-scan-column-status = Status
ui-network-scan-status-saved = Already saved
ui-network-scan-status-no-port = No remote access port
ui-network-scan-add = { $count ->
    [one] Add { $count } session
   *[other] Add { $count } sessions
}
ui-network-scan-kind-rdp = RDP
ui-network-scan-kind-ssh = SSH
ui-network-scan-kind-vnc = VNC
ui-network-scan-kind-winrm = WinRM
ui-network-scan-kind-telnet = Telnet
ui-network-scan-kind-web = Web
# Tab strip: the list of every open tab and the arrangement by folder, as the C# one.
ui-tab-menu-group-by-folder = Arrange tabs by folder
ui-tab-menu-collapse-folder = Collapse this folder's tabs
ui-tab-menu-expand-folder = Expand this folder's tabs
ui-tab-menu-collapse-other-folders = Collapse the other folders
ui-tab-menu-close-folder = Close this folder's tabs
ui-tab-menu-group-naming = Name shown for a folder
ui-tab-group-naming-folder-name = Folder name
ui-tab-group-naming-parents-when-ambiguous = Parents when names match
ui-tab-group-naming-full-path = Full path
ui-tab-folder-named = { $name } ({ $path })
ui-tab-folder-chip-open = Tabs of folder { $folder }, expanded
ui-tab-folder-chip-folded = Tabs of folder { $folder }, collapsed
ui-tab-folder-chip-lone = Tabs of folder { $folder }, expanded; they are the only tabs open, so they cannot be folded away
ui-tab-menu-groups-own-row = Show folders on their own row
ui-tab-group-tools = Tools
ui-tab-menu-collapse-tools = Collapse the tool tabs
ui-tab-menu-expand-tools = Expand the tool tabs
ui-tab-menu-close-tools = Close the tool tabs
ui-tab-tools-chip-open = Tool tabs, expanded
ui-tab-tools-chip-folded = Tool tabs, collapsed
ui-tab-tools-chip-lone = Tool tabs, expanded; they are the only tabs open, so they cannot be folded away
ui-tab-group-header-shown = { $count ->
    [one] Folder { $folder }, { $count } tab, shown
   *[other] Folder { $folder }, { $count } tabs, shown
}
ui-tab-group-header-hidden = { $count ->
    [one] Folder { $folder }, { $count } tab, hidden; select to show it
   *[other] Folder { $folder }, { $count } tabs, hidden; select to show them
}
ui-tab-group-header-hidden-failed = { $count ->
    [one] Folder { $folder }, { $count } tab, hidden; it failed, select to show it
   *[other] Folder { $folder }, { $count } tabs, hidden; at least one tab failed, select to show them
}
ui-tab-group-header-hidden-disconnected = { $count ->
    [one] Folder { $folder }, { $count } tab, hidden; it is disconnected, select to show it
   *[other] Folder { $folder }, { $count } tabs, hidden; at least one tab is disconnected, select to show them
}
ui-tab-tools-header-shown = { $count ->
    [one] Tool tabs, { $count } tab, shown
   *[other] Tool tabs, { $count } tabs, shown
}
ui-tab-tools-header-hidden = { $count ->
    [one] Tool tabs, { $count } tab, hidden; select to show it
   *[other] Tool tabs, { $count } tabs, hidden; select to show them
}
ui-tab-tools-header-hidden-failed = { $count ->
    [one] Tool tabs, { $count } tab, hidden; it failed, select to show it
   *[other] Tool tabs, { $count } tabs, hidden; at least one tab failed, select to show them
}
ui-tab-tools-header-hidden-disconnected = { $count ->
    [one] Tool tabs, { $count } tab, hidden; it is disconnected, select to show it
   *[other] Tool tabs, { $count } tabs, hidden; at least one tab is disconnected, select to show them
}
ui-tab-list-tooltip = All open tabs
ui-tab-list-entry = { $name } - { $state }

ui-settings-ssh-auto-reconnect-first-delay = Wait before the first attempt
ui-settings-ssh-auto-reconnect-second-delay = Wait before the second attempt
ui-settings-ssh-auto-reconnect-subsequent-delay = Wait before each later attempt
ui-settings-ssh-auto-reconnect-delay-refused = The wait must be between { $min } and { $max } seconds.
ui-settings-tunnel-reconnect-attempts = Tunnel auto-reconnect max attempts
ui-settings-tunnel-reconnect-attempts-refused = Tunnel auto-reconnect max attempts must be between { $min } and { $max }.
ui-settings-health-interval = Server health poll interval
ui-settings-health-interval-hint = How often an open server health panel asks the server for its figures.
ui-settings-health-interval-refused = Server health poll interval must be between { $min } and { $max } seconds.
ui-settings-rdp-confirm-disconnect = Confirm before disconnecting an RDP session
ui-settings-rdp-confirm-disconnect-hint = Ask for confirmation when the Disconnect button of an RDP session is pressed.
ui-settings-rdp-redirection-indicators = Always show every redirection indicator
ui-settings-rdp-redirection-indicators-hint = Show the redirections that are not shared too on the bar of an RDP session, instead of behind the "+N" badge.
# "Route via" of the network tools: their TCP connections made from an SSH gateway.
ui-tool-route-label = Route via
ui-tool-route-unknown = Unavailable gateway
ui-tool-route-cannot-use = This gateway cannot be used by the tools. Choose another, or Direct.
ui-tool-route-direct = Direct (from this computer)
ui-tool-route-hint = Connections are made from the gateway, which resolves the host name. Nothing is run on the gateway.
ui-tool-route-refused = This tool needs ICMP, ARP, raw sockets or UDP, which an SSH gateway cannot carry, so it does not run through a gateway. Choose Direct to run it from this computer.
ui-tool-route-unavailable = The gateway chosen is no longer available. Choose it again, or choose Direct.
ui-tool-route-error-untrusted = The host key of the gateway { $host }:{ $port } is not trusted yet. Connect to it once from a session to trust its key, then try again.
ui-tool-route-error-gateway = Gateway: { $detail }
# Network cartography: what the read-only probes learn of a host (columns of the CSV export, then the line shown under the host).
ui-tool-netmap-col-os = Operating System
ui-tool-netmap-col-os-confidence = OS Confidence
ui-tool-netmap-col-netbios-name = NetBIOS Name
ui-tool-netmap-col-netbios-domain = NetBIOS Domain
ui-tool-netmap-col-snmp-descr = SNMP Description
ui-tool-netmap-col-snmp-name = SNMP Name
ui-tool-netmap-col-snmp-location = SNMP Location
ui-tool-netmap-col-ntlm-dns-name = Windows DNS Name
ui-tool-netmap-col-os-build = Windows Build
ui-tool-netmap-col-smb-dialect = SMB Dialect
ui-tool-netmap-col-smb-signing = SMB Signing Required
ui-tool-netmap-col-ssh-banner = SSH Banner
ui-tool-netmap-col-ssh-hassh = SSH HASSH
ui-tool-netmap-col-tls-subject = TLS Certificate Subject
ui-tool-netmap-fp-os = System: { $os } ({ $confidence }%)
ui-tool-netmap-fp-netbios = NetBIOS: { $name }
ui-tool-netmap-fp-netbios-domain = NetBIOS: { $domain }\{ $name }
ui-tool-netmap-fp-workgroup = NetBIOS domain: { $domain }
ui-tool-netmap-fp-snmp = SNMP: { $descr }
ui-tool-netmap-fp-snmp-name = SNMP name: { $name }
ui-tool-netmap-fp-windows = Windows name: { $name }
ui-tool-netmap-fp-build = Windows build: { $build }
ui-tool-netmap-fp-smb =
    SMB { $dialect }, { $required ->
        [yes] signing required
       *[no] signing not required
    }
ui-tool-netmap-fp-ssh = SSH: { $banner }
ui-tool-netmap-fp-hassh = HASSH: { $hash }
ui-tool-netmap-fp-tls = TLS: { $subject }
ui-settings-rdp-default-width = Default resolution width
ui-settings-rdp-default-height = Default resolution height
ui-settings-rdp-default-resolution-refused = The default resolution must be between { $min } and { $max } pixels.
ui-settings-pixels-unit = px
ui-tool-route-udp-skipped = The NetBIOS name query uses UDP, which an SSH gateway cannot carry, so it was not sent. Choose Direct to send it from this computer.

ui-shared-title = Shared sessions
ui-shared-source-header = { $name } ({ $count })
ui-shared-badge = shared
ui-shared-row-tooltip = Read-only: this session comes from the shared file of { $source }. { $address }
ui-shared-disabled = Turned off.
ui-shared-problem-invalid-id = The source has an identifier that is not valid.
ui-shared-problem-duplicate-id = Another source has the same identifier.
ui-shared-problem-no-path = The source has no file path.
ui-shared-problem-missing = The file { $path } was not found.
ui-shared-problem-too-large = The file { $path } is larger than { $limit } MB and was not read.
ui-shared-problem-unreadable = The file { $path } could not be read. { $reason }
ui-shared-problem-unparsable = The file { $path } could not be understood. { $reason }
ui-shared-problem-empty = The file { $path } holds no SSH, SFTP, RDP, Telnet or VNC session that can be used.
ui-shared-kept-previous = The last change could not be taken, the previous sessions are kept. { $reason }
ui-shared-refused =
    { $count ->
        [one] { $count } session of the file was left out: another protocol or an invalid host.
       *[other] { $count } sessions of the file were left out: another protocol or an invalid host.
    }
ui-shared-passwords =
    { $count ->
        [one] { $count } password stored in the file is never read.
       *[other] { $count } passwords stored in the file are never read.
    }
ui-shared-skipped =
    { $count ->
        [one] { $count } entry of the file could not be read and was skipped.
       *[other] { $count } entries of the file could not be read and were skipped.
    }
ui-shared-truncated = The file holds more than a shared source may, the rest was not read.
ui-mobaxterm-variables-title = MobaXterm import variables
ui-mobaxterm-variables-description = When a MobaXterm session file is imported, [NAME] in a user field is replaced by the value of NAME: [DAS] becomes the value of DAS.
ui-mobaxterm-variables-name = Name
ui-mobaxterm-variables-value = Value
ui-mobaxterm-variables-resolved = Resolves to
ui-mobaxterm-variables-unresolved = Not resolved
ui-mobaxterm-variables-add = Add
ui-mobaxterm-variables-remove = Remove
ui-mobaxterm-variables-name-required = Enter a name.
ui-mobaxterm-variables-name-invalid = Use letters, digits and underscores, starting with a letter or an underscore.
ui-mobaxterm-variables-name-duplicate = Another variable has this name.
ui-mobaxterm-variables-value-required = Enter a value.
ui-mobaxterm-variables-missing = Used by shared sources but not defined: { $list }
ui-mobaxterm-variables-missing-item = { $name } ({ $sources })
ui-mobaxterm-variables-missing-separator = { ", " }
ui-mobaxterm-variables-add-missing = Add { $name }
ui-shared-sources-title = Shared session sources
ui-shared-sources-description = MobaXterm session files kept by a team, read and never written. Their SSH, SFTP, RDP, Telnet and VNC sessions appear in the tree, read-only. The path is absolute or starts with a variable such as %USERPROFILE%.
ui-shared-sources-name = Name
ui-shared-sources-path = Path of the file
ui-shared-sources-enabled = Read this source
ui-shared-sources-report = Import report
ui-shared-sources-remove = Remove
ui-shared-sources-add = Add a source
ui-shared-sources-browse-title = Select a shared session file
ui-shared-sources-browse-filter = MobaXterm session files
ui-shared-sources-status =
    { $count ->
        [one] { $count } session held.
       *[other] { $count } sessions held.
    }
ui-shared-sources-name-required = Enter a name.
ui-shared-sources-name-duplicate = Another source has this name.
ui-shared-sources-path-required = Enter the path of the file.
ui-shared-sources-path-invalid = The path must be absolute, or start with a variable such as %USERPROFILE%.
ui-shared-sources-id-invalid = The identifier of the source is not valid.
ui-shared-sources-id-duplicate = Another source has the same identifier.
ui-shared-offline = The file cannot be reached: these sessions come from the copy kept on { $date }. { $reason }
ui-shared-report-title = Import report: { $name }
ui-shared-report-taken =
    { $count ->
        [one] { $count } session taken from the file.
       *[other] { $count } sessions taken from the file.
    }
ui-shared-report-empty = Nothing to report: every session of the file was taken as it stands.
ui-shared-report-close = Close
ui-shared-report-reason-other-protocol = Session type { $kind } is not supported, only SSH, SFTP, RDP, Telnet and VNC are taken.
ui-shared-report-reason-ftp = FTP sessions are not taken yet: FTP sends its password in clear.
ui-shared-report-reason-wsl = WSL distribution: a Linux system on the computer that runs MobaXterm, nothing to connect to.
ui-shared-report-reason-invalid-host = The host { $host } is not a host name or an address.
ui-shared-report-reason-invalid-gateway = The SSH gateway { $host } is not a host name or an address, so the session was not taken: it would reach its host around the gateway.
ui-shared-report-reason-duplicate-session = Another session of the file has the same folder and name.
ui-shared-report-reason-over-limit = The source already holds as many sessions as one may.
ui-shared-report-detail-unresolved =
    { $count ->
        [one] [{ $name }] has no value in the MobaXterm import variables: { $count } session loaded with the token as written.
       *[other] [{ $name }] has no value in the MobaXterm import variables: { $count } sessions loaded with the token as written.
    }
ui-shared-report-detail-mismatch = The name is not the host { $host } nor its first label.
ui-shared-report-detail-copy-error = Named { $name } but reaches { $host }, which is session { $other } in this folder: likely copy error.
ui-shared-report-detail-duplicate-host = Reaches { $host }, same host as session { $others }.
ui-shared-report-detail-gateway-outlier = It connects through { $route }, while most of its folder connects through { $usual }.
ui-shared-report-route-direct = no gateway (direct connection)
ui-shared-report-reason-jump-host = The session goes through the SSH jump host { $host }; Heimdall does not route this protocol through a jump host, and a direct connection would go around it.
ui-shared-report-reason-proxy = The session goes through the proxy { $host }; Heimdall does not use a proxy for this protocol, and a direct connection would go around it.
ui-shared-report-reason-proxy-no-host = The session goes through a proxy; Heimdall does not use a proxy for this protocol, and a direct connection would go around it.
ui-shared-report-reason-rd-gateway = The session goes through the RD Gateway { $host } and signs in to it in a way Heimdall does not reproduce (a smart card, or a setting it does not recognise); a direct connection would go around the gateway.
ui-shared-report-reason-invalid-rd-gateway = The RD Gateway { $host } is not a host name or an address, so the session was not taken: it would reach its host around the gateway.
ui-shared-report-check-skipped = Skipped sessions
ui-shared-report-check-unresolved = Unresolved variables
ui-shared-report-check-copy-error = Likely copy errors
ui-shared-report-check-mismatch = Name and host mismatch
ui-shared-report-check-gateway-outlier = Gateway outliers
ui-shared-report-check-duplicate-host = Duplicate hosts
ui-shared-report-top-folder = (top level)
ui-shared-report-total = { $warnings }, { $info }
ui-shared-report-warning-count =
    { $count ->
        [one] { $count } warning
       *[other] { $count } warnings
    }
ui-shared-report-info-count =
    { $count ->
        [one] { $count } info
       *[other] { $count } info
    }
ui-shared-report-group-header = { $check } ({ $severity }): { $count }
ui-shared-report-summary-line = { $check }: { $count }
ui-shared-report-plain-entry = { $folder } / { $session }: { $explanation }
ui-shared-report-plain-session = { "  " }- { $folder } / { $session }
ui-shared-report-severity-warning = Warning
ui-shared-report-severity-info = Info
ui-shared-report-several-folders = (several folders)
ui-shared-report-session-count =
    { $count ->
        [one] { $count } session
       *[other] { $count } sessions
    }
ui-shared-report-column-severity = Severity
ui-shared-report-column-check = Check
ui-shared-report-column-folder = Folder
ui-shared-report-column-session = Session
ui-shared-report-column-detail = Detail
ui-shared-report-column-explanation = Explanation
ui-shared-report-copy = Copy
ui-shared-report-export-csv = Export CSV...
ui-shared-report-copied = Report copied to the clipboard.
ui-shared-report-exported = Report exported to { $path }.
ui-shared-report-export-failed = The report could not be exported: { $detail }
ui-shared-report-export-title = Export the import report
ui-shared-report-csv-filter = CSV files

## Share folder: a folder served read-only over HTTP, for a limited time.
ui-share-toggle-tooltip = Share a folder over HTTP
ui-share-starting = Starting...
ui-share-stop-tooltip = Stop sharing
ui-share-copy-url-tooltip = Copy the share URL (it holds the access token)
ui-share-copy-command-tooltip = Copy the curl command (the access token is in its header)
ui-share-title = Share a folder
ui-share-description = The folder is served read-only, behind a random access token, until the time is over or you stop it.
ui-share-warning = Cleartext HTTP: the files and the access token cross the network unencrypted. Use it only on a trusted network. Share only a folder that nobody else can change.
ui-share-folder-label = Folder
ui-share-folder-none = No folder chosen
ui-share-folder-choose-button = Choose...
ui-share-folder-choose-title = Folder to share
ui-share-bind-label = Listen on
ui-share-bind-loopback = This computer only (127.0.0.1)
ui-share-bind-interface = { $name } ({ $address })
ui-share-bind-listing = Looking for the addresses of this computer...
ui-share-port-label = Port (0 for a free one)
ui-share-minutes-label = Stops after (minutes)
ui-share-start-button = Start sharing
ui-share-problem-folder = Choose the folder to share.
ui-share-problem-port = The port must be a number from 0 to { $max }.
ui-share-problem-minutes = The time must be from { $min } to { $max } minutes.
ui-share-started-title = Folder shared
ui-share-started-body = { $folder } is shared read-only at { $address } until you stop it or { $minutes } minutes have passed.
ui-share-started-copy-url-button = Copy URL
ui-share-started-copy-command-button = Copy curl command
ui-share-started-stop-button = Stop sharing
ui-share-started-keep-button = Close
ui-share-notice-started = Sharing at { $address }
ui-share-notice-stopped = Sharing stopped
ui-share-notice-expired = Sharing stopped: the time is over
ui-share-notice-url-copied = Share URL copied
ui-share-notice-command-copied = curl command copied
ui-share-notice-failed-folder = The folder cannot be read
ui-share-notice-failed-not-folder = The path is not a folder
ui-share-notice-failed-every-interface = Sharing on every interface is refused
ui-share-notice-failed-bind = The address or the port cannot be used: is the port taken?
ui-share-notice-failed-random = No access token could be made
ui-share-listing-index-of = Index of
ui-share-listing-name = Name
ui-share-listing-size = Size (bytes)
ui-share-listing-not-served = not served: Windows link or cloud placeholder
ui-share-refused-count = { $count ->
    [one] { $count } link refused
   *[other] { $count } links refused
}
ui-share-refused-tooltip = Not served (Windows link or cloud placeholder), last: { $path }
ui-profile-from-folder = Taken from folder "{ $folder }".

ui-prompt-remember-password = Remember this password on this computer
ui-shared-sources-forget-passwords = Forget remembered passwords
ui-shared-sources-passwords =
    { $count ->
        [one] { $count } password remembered on this computer.
       *[other] { $count } passwords remembered on this computer.
    }
ui-shared-sources-forget-failed-title = Some remembered passwords could not be forgotten.
ui-shared-sources-forget-failed-body =
    { $count ->
        [one] { $count } remembered password could not be deleted from the credential store. It stays listed: use Forget again to retry.
       *[other] { $count } remembered passwords could not be deleted from the credential store. They stay listed: use Forget again to retry.
    }
ui-shared-sources-purge-unrecorded-title = The remembered passwords are not forgotten yet.
ui-shared-sources-purge-unrecorded-body = Deleting the remembered passwords of shared sessions waits for the vault, and the note that would carry it over a restart could not be written. It is done once the vault is unlocked in this run; otherwise they stay on this computer.
## Copy output, secrets masked (Ctrl+Shift+M): the review dialog, its menu entry and its status words.
ui-masked-copy-menu = Copy output, secrets masked...
ui-menu-keys-masked-copy = Ctrl+Shift+M
ui-masked-copy-title = Copy output, secrets masked
ui-masked-copy-intro = Check the masked text below. Nothing is sent anywhere and nothing is written to disk: Copy only places this text on the clipboard.
ui-masked-copy-best-effort = Masking is best effort. A secret of a shape no rule knows is not masked, and a masked copy can still hold one. Read the whole text before you share it.
ui-masked-copy-nothing-masked = No rule found a secret in this text. Read it before you share it.
ui-masked-copy-count-line = { $rule }: { $count ->
    [one] { $count } occurrence
   *[other] { $count } occurrences
}
ui-masked-copy-hosts-option = Also mask host names and addresses
ui-masked-copy-truncated = The output was longer than the size limit: only the most recent part is shown.
ui-masked-copy-working = Masking the text...
ui-masked-copy-refused = Masking stopped: the rule "{ $rule }" took too long on this text, so nothing can be copied.
ui-masked-copy-copy = Copy
ui-masked-copy-copied = Output copied with secrets masked.
ui-masked-copy-no-terminal = This tab has no terminal text to copy.
ui-capture-menu = Save selection to Command Library
ui-menu-keys-capture = Ctrl+Shift+L
ui-status-capture-nothing-selected = Select the command in the terminal first, then save it to the Command Library.
ui-shortcuts-capture = Save the selected text of the session to the Command Library, as a new action to review
ui-shortcuts-masked-copy = Copy the output of the session with its secrets masked, to read before sharing
ui-masked-copy-rule-private-key-block = Private key
ui-masked-copy-rule-authorization-header = Authorization header
ui-masked-copy-rule-cookie-header = Cookie
ui-masked-copy-rule-url-credentials = Credentials in a URL
ui-masked-copy-rule-cli-password = Password on a command line
ui-masked-copy-rule-key-value-secret = Key-value secret
ui-masked-copy-rule-aws-access-key = AWS access key
ui-masked-copy-rule-github-token = GitHub token
ui-masked-copy-rule-slack-token = Slack token
ui-masked-copy-rule-jwt = JSON Web Token
ui-masked-copy-rule-password-prompt = Password typed at a prompt
ui-masked-copy-rule-ipv4-address = IPv4 address
ui-masked-copy-rule-host-name = Host name
ui-masked-copy-failed = The masking failed, so nothing can be copied.
ui-tool-cmdlib-runbooks = Runbooks
ui-tool-cmdlib-runbooks-title = Runbooks
ui-tool-cmdlib-runbooks-new = New runbook
ui-tool-cmdlib-runbooks-duplicate = Duplicate runbook
ui-tool-cmdlib-runbooks-edit = Edit runbook
ui-tool-cmdlib-runbooks-delete = Delete runbook
ui-tool-cmdlib-runbooks-copy-name = { $name } (copy)
ui-tool-cmdlib-runbooks-delete-question = Delete the runbook { $name }?
ui-tool-cmdlib-runbooks-unreadable = The file of your runbooks could not be read. It is left as it is and cannot be changed here.
ui-tool-cmdlib-runbooks-unsaved = Your runbooks could not be saved. The change was not made.
ui-tool-cmdlib-runbooks-skipped =
    { $count ->
        [one] { $count } runbook of the file could not be used. It is kept as it is.
       *[other] { $count } runbooks of the file could not be used. They are kept as they are.
    }
ui-tool-cmdlib-runbooks-empty = No runbook yet. A runbook chains the steps you would otherwise send one by one on every incident.
ui-tool-cmdlib-runbooks-steps =
    { $count ->
        [one] { $count } step
       *[other] { $count } steps
    }
ui-tool-cmdlib-runbooks-mode-stop = Stop the run
ui-tool-cmdlib-runbooks-mode-continue = Carry on
ui-tool-cmdlib-runbooks-err-name = Give the runbook a name.
ui-tool-cmdlib-runbooks-err-name-long = The name is longer than { $max } characters.
ui-tool-cmdlib-runbooks-err-text = A text holds a control or invisible character. Remove it.
ui-tool-cmdlib-runbooks-err-variable-name = The variable name "{ $name }" is not valid or is used twice. A name starts with a letter or an underscore and holds letters, digits and underscores.
ui-tool-cmdlib-runbooks-err-variables-many = A runbook holds at most { $max } variables.
ui-tool-cmdlib-runbooks-err-variable-long = The default value of { $name } is longer than { $max } characters.
ui-tool-cmdlib-runbooks-err-steps-many = A runbook holds at most { $max } steps.
ui-tool-cmdlib-runbooks-err-full = The file already holds { $max } runbooks. Delete one first.
ui-tool-cmdlib-runbooks-err-step-empty = Step { $number } has no command.
ui-tool-cmdlib-runbooks-err-step-long = The command of step { $number } is longer than { $max } characters.
ui-tool-cmdlib-runbooks-err-step-hidden = Step { $number } holds a control or invisible character. Remove it.
ui-tool-cmdlib-runbooks-err-step-value-long = In step { $number }, the value of { $name } is longer than { $max } characters.
ui-tool-cmdlib-runbooks-err-step-values = Step { $number }: { $reason }
ui-tool-cmdlib-runbooks-err-step-other = Step { $number } is not valid.
ui-tool-cmdlib-runbooks-editor-new = New runbook
ui-tool-cmdlib-runbooks-editor-edit = Edit runbook
ui-tool-cmdlib-runbooks-field-name = Name
ui-tool-cmdlib-runbooks-field-description = Description
ui-tool-cmdlib-runbooks-field-mode = When a step fails
ui-tool-cmdlib-runbooks-variables = Variables
ui-tool-cmdlib-runbooks-variables-hint = A value written {"{{"}name{"}}"} in a step is asked once when the run starts, prefilled from the session host and user.
ui-tool-cmdlib-runbooks-variable-name = Name
ui-tool-cmdlib-runbooks-variable-default = Default value
ui-tool-cmdlib-runbooks-variable-add = Add a variable
ui-tool-cmdlib-runbooks-remove = Remove
ui-tool-cmdlib-runbooks-steps-title = Steps
ui-tool-cmdlib-runbooks-steps-empty = No step yet. Add a library action or a command.
ui-tool-cmdlib-runbooks-pick-placeholder = Search an action to add as a step
ui-tool-cmdlib-runbooks-pick-none = No action matches.
ui-tool-cmdlib-runbooks-pick-add = Add: { $title }
ui-tool-cmdlib-runbooks-literal-add = Add a command typed as is
ui-tool-cmdlib-runbooks-undeclared = Variables used but not declared above: { $names }. A run cannot fill them.
ui-tool-cmdlib-runbooks-move-up = Up
ui-tool-cmdlib-runbooks-move-down = Down
ui-tool-cmdlib-runbooks-step-number = Step { $number }
ui-tool-cmdlib-runbooks-step-missing = This action is no longer in the library.
ui-tool-cmdlib-runbooks-step-no-values = This action asks for no value.
ui-tool-cmdlib-runbooks-step-literal = Command for
ui-tool-cmdlib-runbooks-step-command = Command
ui-tool-cmdlib-runbooks-step-note = Note
ui-tool-cmdlib-runbooks-err-description-long = The description is longer than { $max } characters.
ui-tool-cmdlib-runbooks-err-tags-many = A runbook holds at most { $max } tags.
ui-tool-cmdlib-runbooks-err-tag-long = A tag is longer than { $max } characters.
ui-tool-cmdlib-runbooks-err-step-note-long = The note of step { $number } is longer than { $max } characters.
ui-tool-cmdlib-runbooks-secrets-hint = Values are stored in plain text. For a secret such as a password, write a variable with no default value, so it is asked when the run starts and never kept.
ui-tool-cmdlib-runbooks-err-deleted = This runbook was deleted from another window. Save again to keep it as a new runbook.
ui-tool-cmdlib-runbooks-run = Run runbook
ui-tool-cmdlib-runbooks-run-title = Run: { $name }
ui-tool-cmdlib-runbooks-run-mode = When a step fails: { $mode }
ui-tool-cmdlib-runbooks-run-manual = Nothing is sent by itself. Send a step, read the output in the terminal, then send the next one or stop.
ui-tool-cmdlib-runbooks-run-variables = Values for this run
ui-tool-cmdlib-runbooks-run-variables-hint = Each value is asked once and checked again at every step. Names that fit the session host or user are prefilled.
ui-tool-cmdlib-runbooks-run-start = Start
ui-tool-cmdlib-runbooks-run-stop = Stop
ui-tool-cmdlib-runbooks-run-close = Close
ui-tool-cmdlib-runbooks-run-send = Send to terminal
ui-tool-cmdlib-runbooks-run-skip = Skip
ui-tool-cmdlib-runbooks-run-literal = A command typed as is: sending it always asks you first.
ui-tool-cmdlib-runbooks-run-finished = The run is finished.
ui-tool-cmdlib-runbooks-run-no-steps = This runbook has no step.
ui-tool-cmdlib-runbooks-run-step-line = { $number }. { $title }
ui-tool-cmdlib-runbooks-run-status-pending = Pending
ui-tool-cmdlib-runbooks-run-status-sent = Sent
ui-tool-cmdlib-runbooks-run-status-inserted = Inserted
ui-tool-cmdlib-runbooks-run-status-copied = Copied
ui-tool-cmdlib-runbooks-run-status-skipped = Skipped
ui-tool-cmdlib-runbooks-run-err-empty = This step has no command.
ui-tool-cmdlib-runbooks-run-err-long = The command of this step is longer than { $max } characters.
ui-tool-cmdlib-runbooks-run-err-hidden = The command of this step holds a control or invisible character. It cannot be sent.
ui-tool-cmdlib-runbooks-run-err-action-gone = The action of this step is no longer in the library. Skip the step or stop the run.
ui-tool-cmdlib-runbooks-run-err-no-template = The action of this step has no command to run.
ui-tool-cmdlib-runbooks-run-err-unknown = This step uses variables the runbook does not declare: { $names }.
ui-tool-cmdlib-runbooks-run-err-values = This step cannot be sent: { $reason }
ui-tool-cmdlib-runbooks-run-target-gone = The terminal this run was started for is no longer open. Pick a terminal above to go on, or stop the run.
ui-tool-cmdlib-runbooks-run-session-changed = The session of the library changed during this run. The values asked at the start still hold the first session's host and user. Pick a terminal above to go on, or stop the run.
ui-tool-cmdlib-runbooks-run-pick-terminal = No terminal was open when this run started. Pick a terminal above to go on, or stop the run.

## The SSH user certificate of a profile or a gateway: its field, its chip, and what is told of it.
ui-profile-field-certificate = SSH certificate
ui-profile-certificate-hint = If empty, the <key>-cert.pub file next to the key is used, then a certificate held by an SSH agent.
ui-profile-certificate-needs-key = A certificate is used only together with a key file.
ui-gateway-field-certificate = Certificate Path
ui-profile-browse-certificate-title = Select SSH Certificate
ui-profile-browse-certificate-pub = Certificate files
ui-profile-browse-certificate-all = All files
ui-ssh-certificate-date = { $date } UTC
ui-ssh-certificate-valid = SSH user certificate valid until { $date }.
ui-ssh-certificate-no-expiry = SSH user certificate with no expiry.
ui-ssh-certificate-expiring-soon = { $days ->
    [one] SSH user certificate expires in { $days } day.
   *[other] SSH user certificate expires in { $days } days.
}
ui-ssh-certificate-expired = SSH user certificate expired on { $date }: it is not offered.
ui-ssh-certificate-not-yet-valid = SSH user certificate is not valid before { $date }: it is not offered.
ui-ssh-certificate-key-mismatch = SSH user certificate is for another key: it is not offered.
ui-ssh-certificate-host = This SSH certificate is a host certificate: servers do not accept it to log a user in.
ui-ssh-certificate-principal = SSH user certificate does not name the account { $user }: the server may refuse it.
ui-ssh-certificate-gateway = Gateway { $gateway }: { $text }
ui-ssh-certificate-file-not-absolute = The certificate path must be absolute.
ui-ssh-certificate-file-not-found = The certificate file was not found.
ui-ssh-certificate-file-not-regular-file = The certificate path is not a regular file.
ui-ssh-certificate-file-unreadable = The certificate file cannot be read.
ui-ssh-certificate-file-too-large = The certificate file is too large to be a certificate.
ui-ssh-certificate-file-not-a-certificate = The file is not an OpenSSH user certificate.
ui-ssh-certificate-file-key-mismatch = The certificate is for another key than the key file.
ui-error-auth-with-certificates = { $refused } { $certificates }

ui-agent-key-label = Agent key
ui-gateway-field-agent-key = SSH Agent Key
ui-agent-key-any = Any key (default)
ui-agent-key-item = { $fingerprint } - { $kind } - { $comment }
ui-agent-key-item-short = { $fingerprint } - { $kind }
ui-agent-key-no-comment = (no comment)
ui-agent-key-not-loaded = Not loaded now
ui-agent-key-refresh = Refresh
ui-agent-key-hint = This is the only agent key offered to the server. If it is not loaded in the agent, the connection is refused.
ui-agent-key-forwarding-warning = Agent forwarding is on: the remote host can still use every key of the agent, not only the chosen one.
ui-find-case = Aa
ui-find-regex = .*
ui-find-case-tip = Match case (Aa)
ui-find-regex-tip = Use regular expression (.*)
ui-find-invalid = Invalid regex
ui-find-too-costly = Pattern too costly
ui-files-root-badge = root { $count }
ui-files-root-badge-listings = root
ui-files-root-tip = Root (sudo) used in this pane. Operations: { $count }, failed: { $failed }, directory listings: { $listings }.
ui-files-root-title = Recent root actions
ui-files-root-listing = Directory listings as root: { $count }, latest: { $path }
ui-files-root-open = Open for editing: { $path }
ui-files-root-save = Save: { $path }
ui-files-root-chmod = Permission change: { $path }
ui-files-root-delete = Delete: { $path }
ui-files-root-line = { $time } { $action } ({ $outcome })
ui-files-root-ok = succeeded
ui-files-root-failed = failed

ui-import-dropped-strict-crypto = strict modern SSH cryptographic policy
ui-import-dropped-legacy-crypto = legacy compatible SSH cryptographic policy
ui-import-dropped-startup-command = startup command
ui-import-dropped-set-env = { $count ->
    [one] { $count } environment variable (SetEnv)
   *[other] { $count } environment variables (SetEnv)
}

ui-health-uptime = Uptime
ui-health-load = Load Avg
ui-health-uptime-value = { $days } d { $hours } h { $minutes } min
ui-health-load-value = { $one } { $five } { $fifteen }

ui-tool-portscan-open-browser = Open in Browser ({ $url })
ui-session-crypto-button = Encryption
ui-session-crypto-tooltip = SSH transport & crypto diagnostics (click to copy)
ui-session-crypto-summary =
    Server: { $server }
    KEX: { $kex }
    Host key: { $hostkey }
    Cipher: { $cipher }
    MAC: { $mac }
    Compression: { $compression }
    Active forwards: { $forwards }
ui-session-crypto-mac-included = included in the cipher
ui-session-crypto-weak = Warning: legacy or weak SSH algorithm negotiated.
ui-session-crypto-pq = Post-quantum hybrid key exchange active.
ui-agent-manage-title = Loaded SSH Agents
ui-agent-manage-refresh = Refresh
ui-agent-manage-empty = No keys currently loaded in any reachable SSH agent.
ui-agent-manage-remove = Remove
ui-agent-manage-clear = Clear Agent
ui-agent-manage-cancel = Cancel
ui-agent-manage-confirm = Remove { $fingerprint } from { $agent }? The key leaves the agent.
ui-agent-manage-clear-confirm = Remove all keys from { $agent }? They leave the agent.
ui-agent-manage-removed = Removed key { $fingerprint } from SSH agent.
ui-agent-manage-cleared = All keys removed from { $agent }.
ui-agent-manage-error-remove = The SSH agent refused to remove the key.
ui-agent-manage-error-clear = Could not clear SSH agent.
ui-agent-manage-error-list = The SSH agent refused to list its keys.
ui-agent-manage-error-unreachable = No writable SSH agent is running.
ui-agent-manage-error-protocol = The SSH agent's answer could not be read.
ui-agent-manage-unknown = The agent did not answer in time. Check the list.
ui-agent-manage-unreadable = Keys that could not be read: { $count }
ui-agent-manage-certificate = certificate
ui-tree-deploy-key = Deploy SSH public key...
ui-tool-authkeys-browse = Browse for a .pub file...
ui-tool-authkeys-agent = Keys of the SSH agent
ui-tool-authkeys-agent-choose = Choose a key
ui-tool-authkeys-agent-empty = No key in the agent.
ui-tool-authkeys-confirm-add = Add { $fingerprint } to the authorized keys of { $session } ({ $account })?
ui-tool-authkeys-confirm-options = Written with the options: { $options }
ui-tool-authkeys-confirm-no-options = Written with no options.
ui-agent-manage-error-lost = The connection to the agent was lost before it answered. Check the list.
ui-tool-authkeys-confirm-comment = Comment: { $comment }

ui-error-ssh-policy-refused = { $target }: the strict crypto policy accepts none of the server's { $kind } algorithms. It offers: { $offered }. Update this server or gateway, or choose another crypto policy for it.
ui-error-ssh-policy-hop = { $target }: { $reason }
ui-ssh-policy-kind-key-exchange = key exchange
ui-ssh-policy-kind-host-key = host key
ui-ssh-policy-kind-cipher = cipher
ui-ssh-policy-kind-mac = MAC
ui-error-ssh-policy-own = The crypto policy of this session or gateway is not one this version knows: connection refused.
ui-error-ssh-policy-global = The global crypto policy is not one this version knows: connection refused.
ui-error-ssh-policy-variables = The variables of this session cannot be read: connection refused.
ui-error-ssh-policy-file = The SSH policy file cannot be used: { $reason }. No SSH connection is made until it is repaired or reset.
ui-ssh-policy-file-missing = it is missing
ui-ssh-policy-file-unreadable = it cannot be read
ui-ssh-policy-file-damaged = it is damaged
ui-ssh-policy-file-newer = a newer version wrote it
ui-ssh-policy-file-too-large = it is too large
ui-ssh-policy-label = Crypto policy
ui-ssh-policy-inherit = Use global default
ui-ssh-policy-standard = Standard (PQ + modern preferred)
ui-ssh-policy-strict = Strict Modern (SecNumCloud / ANSSI)
ui-ssh-policy-legacy = Legacy Compatible (old appliances)
ui-ssh-policy-unknown = Unknown crypto policy "{ $value }": connection refused.
ui-ssh-policy-global-level = Global policy: { $level }
ui-ssh-policy-weaker = The global policy is Strict. This weaker choice applies here.
ui-ssh-policy-box-ignored = Old algorithms were allowed here: ignored under the Strict global policy.
ui-ssh-policy-putty-warning = PuTTY is refused under the strict crypto policy: it cannot be held to it. Open the session in a tab.
ui-settings-ssh-crypto-policy = SSH cryptographic policy
ui-settings-ssh-crypto-policy-hint = Strict Modern allows only the strongest key exchanges and never signs with SHA-1. Legacy Compatible adds SHA-1, CBC and 3DES. Sessions opened in PuTTY are refused under Strict.
ui-ssh-policy-blocked-title = SSH connections are blocked
ui-ssh-policy-reset-button = Reset SSH policy
ui-ssh-policy-reset-question = Reset the SSH policy?
ui-ssh-policy-reset-body = The global level, the level of each session and gateway, the agent confirmation and the variables are lost. Connections then use Standard, or Legacy for sessions that allowed old algorithms. Sessions, gateways and passwords are kept.
ui-ssh-policy-reset-copy = A copy of the file is kept beside it.
ui-ssh-policy-reset-no-copy = The file is missing: there is nothing to copy.
ui-ssh-policy-close = Close
ui-ssh-policy-kept = The SSH cryptographic policy is kept.
ui-status-putty-strict-policy = PuTTY was not opened: the strict crypto policy applies to this session, and PuTTY cannot be held to it. Open it in a tab.
ui-status-putty-policy = PuTTY was not opened. { $reason }
ui-status-ssh-policy-refused = Nothing was opened. { $reason }
ui-status-ssh-policy-not-recorded = The SSH policy is applied, but the profile file could not record it: if the policy file is lost, Heimdall will not notice.
ui-status-ssh-policy-not-updated = The profiles were saved, but the SSH policy file could not be updated.
ui-tunnel-save-preset = Save as favorite preset
ui-tunnel-presets-title = Saved tunnel presets
ui-tunnel-preset-start = Start
ui-tunnel-preset-delete = Delete
ui-tunnel-preset-gateway-missing = The gateway of this preset no longer exists.
ui-tunnel-preset-local = Port { $local } here to { $host }:{ $port }
ui-tunnel-preset-socks = SOCKS proxy on port { $local } here
ui-tunnel-preset-remote = Reverse: port { $port } on the gateway to port { $local } here
ui-dialog-delete-gateway-presets = { $count ->
    [one] - Tunnel presets: { $count } (kept, but it cannot start without its gateway)
   *[other] - Tunnel presets: { $count } (kept, but they cannot start without their gateway)
  }
ui-import-tunnel-presets-left-out = { $count ->
    [one] { $count } saved tunnel preset was not imported: reverse tunnels and incomplete entries are left out.
   *[other] { $count } saved tunnel presets were not imported: reverse tunnels and incomplete entries are left out.
  }
ui-tree-confirm-lookup = Confirm credential lookup...
ui-lookup-notice = This session was imported: the password manager is not asked until you allow it.
ui-lookup-values =
    Entry: { $title }
    Host: { $host }
    Port: { $port }
    User: { $user }
    Gateway: { $gateway }
ui-lookup-none = none
ui-lookup-allow = Allow
ui-lookup-confirm-title = Allow the credential lookup?
ui-lookup-confirm-body = The password manager will be asked with these values, and the password it gives is sent to this host.
ui-lookup-confirm-body-user = This session has no user name: if the password manager gives one, it may be sent to this host too.
ui-status-lookup-waiting = The password manager was not asked: this session comes from an imported file. Right-click the imported session in the list, then Confirm credential lookup.
ui-profile-error-lookup-not-saved = The password manager choice could not be saved. Your changes are still here.
ui-import-tunnel-presets-without-gateway = { $count ->
    [one] { $count } saved tunnel preset was not imported: its gateway is neither saved nor in the file.
   *[other] { $count } saved tunnel presets were not imported: their gateway is neither saved nor in the file.
  }
ui-tool-authkeys-search-title = Search on several servers
ui-tool-authkeys-search-choose = Choose servers
ui-tool-authkeys-search-hide = Hide
ui-tool-authkeys-search-limits = Only the account each session is signed in as is looked at. Other accounts, system key files, AuthorizedKeysCommand and certificates are not seen. Nothing is written to a server.
ui-tool-authkeys-search-key-label = Key to find
ui-tool-authkeys-search-key-placeholder = Public key line, or SHA256: fingerprint
ui-tool-authkeys-search-sessions = Connected SSH sessions
ui-tool-authkeys-search-start = Search
ui-tool-authkeys-search-open = Open
ui-tool-authkeys-search-error-key = Enter a public key line or a full SHA256: fingerprint.
ui-tool-authkeys-search-error-none = Tick at least one session.
ui-tool-authkeys-search-progress = { $done } of { $total ->
    [one] { $total } server searched
   *[other] { $total } servers searched
}
ui-tool-authkeys-search-searched = Key searched: { $fingerprint }
ui-tool-authkeys-search-waiting = Waiting...
ui-tool-authkeys-search-found = Found
ui-tool-authkeys-search-place = { $file }: { $count ->
    [one] { $count } line
   *[other] { $count } lines
}
ui-tool-authkeys-search-options = Options: { $options }
ui-tool-authkeys-search-not-found = Not found in the files this server reads.
ui-tool-authkeys-search-not-certain = Not found, but the list is not certain.
ui-tool-authkeys-search-doubt-default = The server's key file setting could not be read: only the default files were looked at.
ui-tool-authkeys-search-doubt-outside = The server reads key files outside the home folder, which were not looked at.
ui-tool-authkeys-search-failed = Failed: { $reason }
ui-tool-authkeys-search-cancelled = Cancelled.
ui-tool-authkeys-search-locked = Stopped by the lock.
ui-tool-authkeys-search-closed = The session was closed.
ui-tool-authkeys-search-no-key-file = The server reads no authorized_keys file (AuthorizedKeysFile none).
ui-tool-authkeys-search-found-outside = The server's setting points outside the home folder: the file found may not be read by the server.
ui-tool-authkeys-search-found-more = Other files or lines may hold it too.
ui-tool-authkeys-search-doubt-unread = { $count ->
    [one] { $count } line was not understood: the key may be on it.
   *[other] { $count } lines were not understood: the key may be on one of them.
}
ui-tool-authkeys-search-timed-out = The server took too long to answer.
ui-tool-authkeys-search-open-named = Open { $server }
ui-import-tunnel-presets-imported = { $count ->
    [one] { $count } saved tunnel preset imported.
   *[other] { $count } saved tunnel presets imported.
  }
