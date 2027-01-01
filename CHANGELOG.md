# Changelog

All notable changes to Heimdall-rs are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Versions follow the C# Heimdall's
calendar scheme: a release is tagged `vYYYY.MMDDNN` (year, month, day and the day's build
number), and its package version is `YYYY.MMDDNN.0`, the minor written without a leading zero
as Cargo requires (`2027.10101.0` for `v2027.010101`).

This is an engineering journal, kept in English only. It is not translated: a release note
meant for users is published separately.

## [Unreleased]

### Added

- Vault: while it is open, each saved secret stays sealed in memory under a random key of
  the run, opened only when it is used or the vault saved; the file format is unchanged.

## [2027.010101] - 2027-01-01

Unsigned pre-release, for testing only.

### Changed

- A tunnel refused by the SSH cryptographic policy is not retried, and the message names the
  hop that refused.
- The old "legacy algorithms" boxes of the editors give way to the crypto policy choice.
- The C# import keeps the strict SSH policy of sessions, and of this computer's gateways;
  the levels of sessions and gateways it does not keep are listed in the summary. The global
  level is not imported, and the summary does not say so.
- The sidebar of a new installation opens 320 px wide (250 before). An existing installation
  keeps its width, also one that never dragged the sidebar.

### Added

- **SSH cryptographic policy**, as in the C#: Standard, Strict Modern or Legacy Compatible,
  globally in the settings and per session and gateway. PuTTY is refused under Strict. The
  levels are kept in `ssh-policy.toml`; **when that file cannot be used, no SSH connection is
  made** until it is repaired or reset, and an older version of Heimdall-rs does not read it.
  Exports do not carry the levels. See [SSH cryptographic policy](docs/ssh-crypto-policy.md).
- Authorized Keys: **Replace a key on this server** adds the new key (a private key file or
  an SSH agent key), signs in with it alone, then, once you agree, removes the old one and
  signs in again. The files are put back if the new key is not let in; whatever is not certain is
  said, and the kept originals are named. "Revoked" is said only when the server accepted the
  old key before and refuses it after. The proof offers a random key first, so a server that
  accepts any key stops the replacement. Heimdall waits for a removal under way before it
  closes, and stays open when something is left to look at. Each hop's SSH crypto policy
  applies to the proof: Strict never signs with SHA-1, and a refusal by the policy is said as
  such. A policy changed before you agree to the removal stops it.
- **Saved tunnel presets**, as in the C#: **Save as favorite preset** in the New tunnel dialog,
  and the list on the Tunnels page, each started in one click and checked as a typed tunnel
  is. Carried over from the C# `SavedTunnelPresets`, reverse ones left out and counted. They come even
  when an import writes no session, with the gateways they need. The import summary says
  how many came in. They are
  written to `profiles.toml`; **an older version of Heimdall-rs drops them at its first save**.
- **Agreement before a password manager lookup** of an imported session: until you allow it,
  the external credential provider is not asked, and the password is typed as usual. The
  editor and the session's menu (**Confirm credential lookup...**) show the entry, host, port,
  account and gateway. A tab already open, and a session opened from a waiting one with
  **Connect as...**, wait too. Applies to sessions imported from now on, and asks again when a
  re-import changes one of these values. Existing sessions are unchanged, and the automatic
  migration from RDPManager does not wait. An older version of Heimdall-rs, a copy made
  before, or a hand edit of `profiles.toml` leaves no session waiting.
- The session tree, as the C# v2026.123001: after a session or a folder is deleted, the Undo
  bar no longer offers the change made before (Ctrl+Z still undoes it, unless what it
  left has changed; after the folder a move emptied is deleted, it brings back what was
  moved and that folder); after a drag, the arrows go on from the folder moved,
  or from the closed folder hiding the session; Escape reduces a selection of several to the
  focused session, else clears the search. In the new session window the name takes the
  focus once the protocol is chosen.
- On Windows an administrator can turn off the background check of the servers with a
  `REG_DWORD` value of 0 named `SessionHealthMonitor` under `HKLM\Software\Policies\Heimdall`,
  as the C#; 1 or no value restricts nothing. Unlike the C#, any other value, or a key that
  cannot be read, keeps the probes off too. It is read at start; the box then reads off and
  cannot be ticked, the user's own choice is kept for when the policy goes, and "Test
  reachability" still works. A convenience, not a security boundary.
- Authorized Keys: **Search on several servers** looks for one key (a `.pub` file, a pasted
  public key or a full SHA256 fingerprint) in the connected SSH sessions you tick, four at a
  time, with the same read-only listing as the tool. Each server says where the key is (file,
  lines, options), that it is not there, or why that is not certain. Nothing is written and no
  new sign-in is made.
- SSH Server Audit: **Several servers** audits ticked SSH and SFTP sessions and typed
  `host[:port]` lines at once (200 at most, four at a time on each route). Each server and its
  route are listed before Start, rows arrive as servers answer, and each result is compared with
  the first one of the tool tab (kept in memory only). Exported as CSV.
- SSH Server Audit: **Route via** a gateway, and Cancel now stops the probe itself.
- **Copy text as soon as it is selected** setting (Terminal settings), on by default: off,
  selecting copies nothing, and a right click or Ctrl+C copies the selected text, then drops
  the selection; without a selection, a right click pastes and Ctrl+C reaches the shell. It
  is written to the settings file only when off; an older version drops it at its first save
  and copies on selection again.

### Fixed

- A server that no longer offers its recorded host key type now says what to check, and
  offers **Open trusted host keys**. Nothing is forgotten for you.
- A server with a known key that lacks a common cipher, MAC or key exchange, or signs with its
  recorded RSA key in SHA-1 only, is no longer said to have dropped its key type.
- SSH Config Generator: a host name typed as `""` is asked for like a missing one, instead
  of writing a `HostName` line OpenSSH refuses.
- Command Library: a value prefilled from the session in another case than the choice
  offered is put into the command as the list spells it.
- An import where every session is skipped no longer refreshes folder colours and defaults,
  unless it brings a new tool entry: then those of its folders and the folders above come,
  with the gateways they use.
- Allowing the password manager no longer frees a tab opened with **Connect as...** when the
  account of the saved session changed since: it would look up an account you were not
  shown.
- A session with no user name now takes the one the external password manager gives (SSH,
  and RDP with Network Level Authentication), and the password given with it. Not for the
  gateway's own question, with a saved password, a locked vault, a gateway on the server's
  own host and port, an RDP domain and a name that has its own, with no user name command,
  or when the password command uses `{User}`. A name the server did not accept is asked of
  you next time. The question allowing an imported session says the name may be sent.
- SecNumCloud audit: the depth now chooses the ports probed (Standard adds the TLS ports of
  mail, directory, FTP and web administration, Deep other enterprise ports), so those ports
  can change the network and cryptography results; the help and the default-credential line
  say what is and is not tested.
- Command Library: a parameter with a fixed set of values is a list to choose from, its
  description is its tooltip, and a refused value is named with the values offered.
- SSH Config Generator: a key path with a space, a quote or a network path is quoted so
  OpenSSH reads it as typed; a `ProxyJump` loses quotes and joins its jumps with commas, and a port out of range
  is left out.
- A tab's "Reveal in tree" resets the tree filter when it hides the session.
- An mRemoteNG HTTP or HTTPS connection left out of an import now says to create a Web
  session.
- Choosing a credential provider preset over a command you wrote yourself now asks before
  replacing it.
- The background check no longer dials a desktop reached through an RD Gateway: it says
  it is behind one.
- An SSH session lost within 15 seconds of coming back, with nothing typed into it, goes on
  with the same reconnect attempts instead of starting over: a server that accepts and drops at
  once is no longer dialled for ever.
- A lock that disconnects keeps open the tool tabs holding typed text in: the Hosts File Editor,
  the Command Library (a command or runbook being written), DNS Batch, Firewall Tester, the SSH
  Server Audit list, the Network Calculator, Diff, JSON, Regex, Text Case, Base64, Hash, the HMAC
  message, URL, Cron Job, Crontab, SSH Config and the Authorized Keys options. Text pasted in these
  tools stays in memory, hidden, while locked. A typed HMAC key, parameter values and a run's
  values are still wiped. Quitting while locked asks first.
- A save window left open behind a lock no longer writes its file; it is said after the unlock.
- A folder pasted from another server now says how many links, special files or unusable names
  it left out, instead of only "Paste complete".
- An FTP replace interrupted after the old file was set aside now names the hidden backup, and
  a folder upload stops there.
- A file whose name is close to 255 bytes is uploaded, downloaded and copied: the names of the
  temporary, part, backup and staging files made from it are shortened.
- An FTP folder holding a copy set aside by an interrupted replace now says so, even with
  hidden files not shown. Copies left by the C# application are not recognised.
- An FTP server sending a name that is not UTF-8 is now said so when it refuses the name back,
  and deleting a folder that holds such a file stops before anything is deleted.
- A server refusing another session now says so for a copy on the server and for sudo, instead
  of "The SFTP session ended"; nothing is counted as run as root, and a save is tried again.
- Over SFTP, an upload over a file now says in the conflict question what replacing it loses
  (owner, access list, capabilities, extended attributes, security label), and opening a file
  in an editor says what saving over it loses. Saves are sent as before; nothing is said when
  the server cannot answer.
- A new folder or a renamed entry is selected once the folder is listed again, and Refresh
  keeps the entries selected (the list is not scrolled to them). A selection changed while the
  operation ran is left as it is.
- Linux: zbus updated to 5.19.3, which fixes the deadlock of RUSTSEC-2026-0752. It concerns programs
  that offer D-Bus services; Heimdall-rs only calls them.

## [2026.123101] - 2026-12-31

Unsigned pre-release, for testing only.

### Added

- SSH Key Auditor: **Scan Fleet** looks over the key and certificate files of the saved SSH
  profiles and gateways and the trusted host keys, offline, and exports the findings as CSV.
  No score; what cannot be looked at (network paths, hashed or wildcard hosts, pinned
  fingerprints) is counted as not checked. Carried over from the C# fleet compliance panel.
- Terminal search: **match case** (`Aa`) and **regular expression** (`.*`) options, as the C#
  search bar. An invalid expression, or a search too costly to make, is said in the bar.
- Files tabs: once something ran as root in a server pane, a **root** badge counts the
  operations and lists the latest ones (open, save, permissions, delete) and the folder
  listings. Kept in memory only. A change of permissions made as root is now marked
  privileged in the session log.
- **Scrollback buffer** setting (Terminal settings): 1,000 to 100,000 lines of history per
  terminal, 10,000 by default as before. It applies to the tabs opened after the change, is
  carried over from the C# `TerminalScrollbackLines`, and is written to the settings file
  only when it differs from the default.
- **Let terminal programs write to the clipboard (OSC 52)** setting (Terminal settings),
  off by default: a program such as tmux or vim, on a server included, can copy text to this
  computer's clipboard, up to 128 KiB. Reading the clipboard is never answered, nothing is
  written while the workspace is locked, and switching it off reaches the open terminals.
  Carried over from the C# `TerminalAllowOsc52Clipboard`.
- **Tunnel auto-reconnect max attempts** setting (SSH auto-reconnect settings): 1 to 20
  attempts for a dropped tunnel, 5 by default as before. It is read when a tunnel drops, is
  carried over from the C# `TunnelAutoReconnectMaxAttempts`, and is written to the settings
  file only when it differs from the default.
- **Server health poll interval** setting (SSH session settings): 5 to 300 seconds, 15 by
  default as before. It applies at once, is carried over from the C#
  `SshHealthMonitorIntervalSeconds`, and is written to the settings file only when it differs
  from the default.
- **New tunnel** dialog: besides a local forward (`-L`), a SOCKS5 proxy (`-D`) and a remote
  forward (`-R`), as in the C#. The proxy listens on this computer's loopback address and
  asks no sign-in, so any local program can use it; a `-R` asks the gateway to listen on its
  own loopback address, which `GatewayPorts yes` on the server widens to every interface. A
  dropped `-R` whose old port the server still holds is refused at each automatic attempt,
  then stays interrupted until opened again by hand.
- Files and folders dropped on a connected SSH terminal are uploaded by SFTP after a
  confirmation naming the account, the server and the folder, as in the C#: the folder the
  shell reports (OSC 7), else the one of the SFTP pane beside it, else the account's own. The
  SFTP pane or a Files tab already open on that server takes them, or a Files tab opened for them,
  which stays. A profile edited since the shell opened is refused, though not an edit of its
  gateway alone. Nothing is typed into the shell, and a lock before the upload
  starts cancels it. Not on a tab detached to a window of its own.
- The server health panel shows the uptime and the load averages of a Linux server.
- Port scanner: an open port 80, 443, 8080, 8443, 8006, 5000, 3000 or 9090 has an **Open in
  Browser** button, over HTTPS for 443 and 8443. A scan through a gateway has none.
- SSH terminals: an **Encryption** button under the terminal says what the session negotiated
  (server identification, key exchange, host key, cipher, MAC, compression, active forwards)
  and copies it on a click, as the C#. It is amber for a weak algorithm and green for a
  post-quantum key exchange. A gateway's own connection is not shown.
- SSH Key Audit: a **Loaded SSH Agents** card lists, on Refresh, the keys each running agent
  holds, removes one, or empties an agent, each after a question naming the agent. Adding a key
  to an agent is not offered.
- "Deploy SSH public key..." on a connected shell's tab menu and on its server in the tree opens
  the authorized keys tool on that session. A key is taken from a `.pub` file or an SSH agent, and
  its addition is asked first, with the fingerprint, the session, the account and the options.

### Fixed

- A save made in an external editor and not yet sent to the server is kept, encrypted, in the
  recovered edits when a lock that disconnects closes its tab, and offered after the unlock.
  Closing such a tab says that the save was not sent, and quitting asks about it on a tab no
  longer connected. Nothing is sealed on close, on quit or after a crash. A file that is not
  text, larger than 512 KB or of a profile not saved stays only in the editor folder, where it may be deleted when another
  file is edited.

- A lock that disconnects the sessions no longer closes a tool tab with unsaved text: the notes
  are written first, and a tool whose text is still unsaved stays open behind the lock screen.

- A file picker left open while the workspace locks no longer acts on its answer: nothing is
  uploaded, downloaded or saved from a remote desktop behind the lock, and neither are files
  read from the clipboard.

- Files dropped on the window while the workspace is locked, or while the application PIN is
  asked, are no longer taken: they reached the Files tab or the hash tool hidden behind the
  lock. Nor do files dropped on the Tunnels, Scheduled, Tools or About page reach the tab behind
  it, as was already the case on the Settings page.
- Command Library: a parameter can refuse a value that starts with a dash or holds two dots in
  a row (`refuseOptionOrTraversal`), as in the C#. The four SSH key parameters of the shipped
  catalogue, resynchronised with v2026.122302, now ask for it: for them `..` is newly refused,
  while a leading dash was already refused and now gets a clearer message.
- Most tools: an error, notice or status left on screen follows a language change instead of
  staying in the previous language, as does the progress line of a running DNS security,
  TLS or SecNumCloud audit. The same now holds for the gateway failure of Banner and TCP ping,
  the save and load failures of notes and SSH key, and a file dialog that cannot be shown in
  Base64, Diagram and the command library. WHOIS, a failed export and the "file loaded" line of
  Base64 still keep the previous language until the next run.
- Files tabs: Ctrl+V no longer pastes the server entries cut or copied earlier when files were
  copied in Explorer since: those are uploaded instead, and the cut or copied entries stay held.
  Windows only; the "Paste" button and menu entry still paste the entries.
- Files tabs on one server share their bookmarks: a bookmark added or removed in one tab shows
  in the others, and a tab no longer writes its own list over theirs. When writing the
  bookmarks file fails, nothing changes and the status bar says so. A file written by a newer
  version, or one that could not be read at start, is still left as it is: the change then
  lasts for the run only.
- SSH key audit: an encrypted key whose strength cannot be read is rated **Not evaluated**
  instead of **Acceptable**, as is an RSA or ECDSA key whose size cannot be read.
- New tunnel: a remote host written with a port, such as `db:5432`, is refused instead of
  getting the remote port added after it. An IPv6 address in brackets is taken without them.
- Import of the C# data and of OpenSSH: a session's startup command (`RemoteCommand`) is
  imported as its first post-connect step, typed only after the usual approval. It was left out.
- Import of the C# data: the summary says when a session had a strict or legacy SSH crypto
  policy or `SetEnv` variables, or a startup command no step can carry, and when a gateway had
  such a policy. These were left out without a word. The variables are never kept.
- Credential provider: the KeePassXC and KPScript commands run when these programs are not on the
  `PATH`: a bare `keepassxc-cli` or `KPScript` is taken from their usual Program Files folder.
- FTP: deleting a folder no longer stops halfway over entries the listing did not show. Without
  `MLSD`, hidden files are found with `LIST -a`; with it, a folder that only holds links the
  listing left out is emptied of them. Links written as `symlink` or `OS.unix=slink` are read as
  links: they are deleted, never entered, and now show in the panes.
- FTP: a cancelled upload or save no longer leaves its hidden temporary file when the server
  refuses to delete it at first: the delete is tried again, and a file that stays is said in the
  log, also on servers without `MLSD`.
- Saving a file as root works on servers with coreutils older than 8.24, whose `sync` has no
  `-f`: the new content is flushed with `dd`. The folder is not flushed on those servers.
- Windows: copying text (from a terminal, or "Copy path") while another program holds the
  clipboard no longer fails in silence: the write is tried again, and the status bar says when
  the text could not be copied.
- Integrated editor: a file read as Latin-1 whose text holds a character Latin-1 cannot store
  can now be saved, with a "Save as UTF-8" button beside the notice that says so.
  Not offered for a file that also holds characters of another code page, such as Windows-1252,
  which the conversion would damage.
- Windows Hello: enrolment was refused on a Windows whose `tpmtool` output has accented
  characters, French included. A Spanish Windows is now read too, and the yes is read on the line
  that says whether the TPM is present.

## [2026.123001] - 2026-12-30

Unsigned pre-release, for testing only.

### Security

- Linux: `zbus` 5.19.2 and `zvariant` 5.15.2, for RUSTSEC-2026-0724, RUSTSEC-2026-0740 and
  RUSTSEC-2026-0741. A D-Bus message could cut the program off from the bus, make it use a lot
  of memory or cause a panic.

### Fixed

- Import of an `.rdp` file, **Replace**, on a session that follows the default RDP settings: what
  the file does not name (clipboard, drives, printers, smart cards, microphone, audio, colour
  depth, dynamic resolution and the rest) stays as the defaults had it. The session took
  the values stored in it, not in use while it followed the defaults.
- Import of an `.rdp` file, **Replace**: the preview and the summary say when the file points the
  session at another address, with the old and the new one. The password saved in Heimdall is
  cleared when the server, the port or the account changes, and the summary says so, or that it
  could not be checked or cleared. The account stays unless the file names one, and the external
  password manager entry stays. A saved password stays in use when the file writes the same
  server and account in another way.

## [2026.122501] - 2026-12-25

Unsigned pre-release, for testing only.

### Fixed

- Import of an `.rdp` file, **Replace**: NLA and strict server authentication stay as saved when
  the file is less strict, also for a session that followed stricter default settings. The
  summary lists them, and the preview shows them before the import.

## [2026.122401] - 2026-12-24

Unsigned pre-release, for testing only.

### Fixed

- The migration from the PowerShell Heimdall no longer changes a setting when the change would
  weaken security: the result shows each such setting with the value the old file asked for, and
  **Review settings** applies them once confirmed. A setting already changed here is kept, and
  named. The result also names up to five imported RDP profiles that share drives, USB, webcam
  or serial ports or have NLA off, then counts the rest.
- **Import Sessions** of a Heimdall file, **Replace** on a profile of the same protocol:
  **Session logging** saved as **Off**, NLA, strict server authentication, and the VNC TLS and
  password requirements stay as saved when the file is less strict. The summary lists them.
  Replacing from an `.rdp` file is not changed: it takes NLA and strict server authentication
  from the file.
- The import of the C# data on Windows now names up to five profiles that record their sessions
  by their own setting, then counts the rest. Nothing else changes in what it imports.
- The import summary scrolls its warning lines, so that **OK** stays on screen.
- A damaged `profiles.toml` or `settings.toml` is now copied beside it before being replaced.
  Unless it is blank, it is copied byte for byte to `profiles.unreadable.toml` or
  `settings.unreadable.toml` (`-2`, `-3` and so on when that name is taken). A copy that cannot
  be written refuses the save of the profiles; the settings are saved all the same, so that
  wrong PINs and vault passwords go on being counted, and the loss is logged. A `profiles.toml`
  or `settings.toml` that cannot even be read at that moment gets no copy: it is logged and the
  save is attempted as before, which writes over the file if the system allows it. The
  "Configuration restored" message speaks of the copies; to erase everything, delete them too.
- A `profiles.toml` repaired by hand while Heimdall-rs runs on its `.bak` copy is no longer
  overwritten: the save is refused as for any file changed outside. `settings.toml` has no such
  check: repair it by hand with Heimdall-rs closed.
- `files-state.toml` (Files bookmarks, last download folder): a file of a newer version, or one
  that cannot be read, is no longer overwritten, and a damaged one is copied to
  `files-state.unreadable.toml` before being replaced. It has no check for a change made by
  hand while Heimdall-rs runs either: repair it with Heimdall-rs closed.
- `split-layouts.toml`: a file of a newer version whose shape differs is no longer replaced.

## [2026.122302] - 2026-12-23

Unsigned pre-release, for testing only.

### Security

- Import of a picked file, and the automatic C# import on Linux: a profile whose own session
  logging is on comes in set to Inherit, and the import summary lists it. It used to stay on
  without a word, so its sessions were written to a transcript in clear from the first
  connection. A profile set to Off stays off, and the automatic import of this computer's own
  C# data on Windows keeps what it had. Profiles that v2026.122301 imported with it on stay on:
  set them to Off in the profile if you do not want their transcripts, as Inherit follows the
  general setting.
- Automatic C# import on Linux: the RDP and FTPS certificates of the C# folder, a copy made by
  hand there, are no longer trusted, as its SSH host keys already were not. The import summary
  counts them as skipped. Certificates that v2026.122301 carried over stay trusted: forget them
  in the settings if you do not want them (RDP, Certificates; SSH, Host keys for FTPS).

### Fixed

- Changes saved while `profiles.toml` or `settings.toml` cannot be used are opened again at the
  next starts instead of being replaced: they are kept in `profiles.recovered.toml` or
  `settings.recovered.toml`, and a recovery file that cannot be used either is left as it is and
  the next one numbered. A start that does not read the settings from `settings.toml` itself
  cleans up neither the passwords and offline copies of shared sources nor old transcripts. A
  missing file is read from its last good copy, as the C# Heimdall does, and the message names
  the files. Deleting `settings.toml` alone no longer resets the settings, a PIN included, as
  its `.bak` is read: delete both to start afresh.
- The macros of a `macros.toml` that is damaged or of a newer version are no longer lost at the
  next macro saved: a damaged file is first copied to `macros.unreadable.toml` (then `-2`...), one
  of a newer version is left as it is and the macros recorded meanwhile last for the run, one that
  cannot be read is never written over. The file is read again before each change. The Macros
  page, the tab's Macros menu and a message say so. A recording or an edit that cannot be saved is
  asked about again, with the reason, instead of being dropped, and the log no longer quotes the
  faulty line of the file.

### Documentation

- Host certificates: the Linux location of `known_hosts.policy`.

## [2026.122301] - 2026-12-23

Unsigned pre-release, for testing only.

Heimdall-rs is a rewrite of the C# Heimdall in Rust, for Windows and Linux, published so its
work can be followed. It does not yet do everything the C# Heimdall does, and no official
release is published.

### Added

- SSH certificate authorities and revoked keys: "Import known_hosts" offers the file's
  `@cert-authority` and `@revoked` lines. No authority is ticked, each says what trusting it
  does, and Enter imports nothing while one is; an authority or key revoked for any server
  cannot be chosen.
  The Trusted keys page lists the rules and removes them after a question.
- Core: server profiles in `profiles.toml`, imported from the C# Heimdall, their secrets in
  the encrypted vault (`sealvault`) or the system's credential store, with the settings,
  folder layout and defaults mirrored from the C#.
- SSH: terminal tabs from a saved profile, host key checks, password, key file (OpenSSH and
  PuTTY), agent and keyboard-interactive authentication, and a terminal with scrollback,
  selection, copy and paste, and mouse reporting.
- SSH user certificates: an SSH profile or gateway can name the OpenSSH certificate to offer
  with its key (a field kept in `profiles.toml`, read from the C# Heimdall's
  `sshCertificatePath` and OpenSSH's `CertificateFile`); a file that is missing, not a
  certificate or for another key stops the connection before any certificate is offered. A
  version that predates the field drops it when it saves the profile.
  The profile form and the gateway dialog edit the path and show a chip saying what the
  certificate is worth; a certificate about to expire or not offered is told after a
  connection, and with the principals it does not name after a refused sign-in.
- OpenSSH config import: `LocalForward`, `DynamicForward` and `RemoteForward` of a `Host` block
  are carried onto the imported profile, as the C# importer does (every valid `-L`, duplicates once, the
  first `-D` and the first `-R` to a loopback port); what cannot be kept is reported with its
  line, and an imported remote forward still asks for consent at its first connection.
- OpenSSH config import: each host gets every section that applies to it, as OpenSSH reads the
  file: its own block, the `Host` lines whose patterns match it (`*`, `?`, `!`, with their
  case), `Host *` and the lines before the first `Host`, the first value of each setting kept,
  `LocalForward` added up. `User`, `Port`, `IdentityFile`, `ProxyJump` and the forwards of
  `Host *` or a wildcard block are no longer lost, and jump hosts are read the same way. A
  host whose jump host has a `HostName` that cannot be expanded is left out rather than
  imported to be dialled directly. The own `ProxyJump` of the first jump host is chained
  before it, as OpenSSH opens it, up to the five gateways a chain takes. A `LocalForward`
  bind address that is not loopback is reported: Heimdall listens on loopback only.
- OpenSSH config import: a host whose route cannot be imported (`ProxyCommand`, a `ProxyJump`
  with a token or bad syntax, a cycle, more than five gateways, or one of these on the first
  jump host) is listed unticked,
  marked **Route not imported: would connect directly**, and **Import all** leaves it. The C#
  ticks it.
- OpenSSH config import: a `LocalForward` or `DynamicForward` of a `Host *` or wildcard block is
  said once with the number of hosts that will listen, and a file with an excessive number of
  hosts, patterns, forwards or chained jumps is refused.
- OpenSSH config import: a byte order mark no longer spreads the first block to every host,
  the names on `Host` and `Include` lines are split and unquoted as OpenSSH splits them, a
  jump host written `ssh://[user@]host[:port]` or in brackets is read, and an `Include` with
  `%` or `${...}` is reported instead of being silently missed.
- OpenSSH config import: a host is also listed unticked when part of its route may be hidden
  from the import (a `Match` block, an `Include` not followed, `CanonicalizeHostname`),
  marked **Route may be incomplete: check your file**.
- OpenSSH config import: the `CertificateFile` of a jump host, not given to its gateway, is
  reported, `LocalForward *:port` is accepted on loopback, and a dropped `RemoteForward` bind address or an unexpanded token in
  `IdentityFile` is reported.
- SSH agent key per session: a profile or gateway can be limited to one key of the SSH agents;
  a key that is not loaded refuses the connection, and no other agent key is offered in its
  place.
- SSH security keys (FIDO/U2F): a key held on a security key signs in through an SSH agent,
  with a fourth agent key offered when the first security key lies beyond the third. An agent
  that does not sign ends the attempt with a message after 60 s for a security key's touch (the
  prompt limit for any other agent), and cancelling ends the wait at once; an agent that never
  lists its keys is left out after 5 s. A key file naming a security key is never signed with
  locally and asks no passphrase when no agent holds it. The connecting card tells which
  server's key waits for a touch.
- SSH too many authentication failures: a server that closes the connection for it is named as
  such, with how many SSH agent keys were offered and refused (the keys sent, not those the
  agents hold), at a gateway or at the server; it is never retried by itself. A gateway's
  refusal counts the same offered keys.
- SSH host certificates and trust rules (engine): a server's OpenSSH host certificate is
  trusted when an authority named for that server signed it (`@cert-authority` rules, patterns
  as in `known_hosts`: lists, `*`, `?`, `!`, `[host]:port`, hashed `|1|` names), and its key is
  then neither asked about nor learnt. Certificate algorithms are offered only to a server an
  authority is named for, never `ssh-rsa`; the certificate must be a host certificate with no
  critical option, a validity covering now, a principal naming the server (a certificate with
  no principal is refused), and an authority signature that is not `ssh-rsa` with SHA-1. A
  certificate that fails any of these is judged as the key it carries, as OpenSSH does, and
  the reason is carried with the question or refusal. `@revoked` rules now refuse the plain
  keys they name too, even one recorded, pinned or trusted for the run: connections to hosts
  that connected before can now be refused. The rules live in `known_hosts.policy` beside
  `known_hosts`, never inside it, and the file is read as a whole before every connection: one
  that cannot be read or has a line that is not valid refuses every SSH connection, naming the
  file. The export to `~/.ssh/known_hosts` leaves out the keys the rules revoke, and takes out of
  that file the lines an earlier export wrote for them. A `@revoked` line may hold a host
  certificate: the key it certifies is the one revoked, as in OpenSSH; a `@cert-authority`
  line holding a certificate is not valid. The route test says when the rules file is at
  fault.
- SSH host certificates, startup (L2): at every start, whatever the import's setting says, the
  `@revoked` lines of `~/.ssh/known_hosts` are copied into `known_hosts.policy`; the file's own
  text is kept byte for byte and only the new lines are appended, a revocation already held is
  not written again, and `@cert-authority` lines are counted and never trusted. Every SSH
  connection, key probe and route test waits for that copy to end; after three seconds the
  connecting card says so, a PuTTY or Remote Desktop launch asked meanwhile says it at once,
  and such a launch is given up when a new launch replaces it, when its session is saved from
  the form or deleted (the status bar then says it was not opened), with the vault lock and at
  the exit. A copy that hangs does not keep the process alive. The plain-key import skips the
  keys the same file revokes. Revocations stay enforced in the run even when the rules file
  cannot be written, and the `@revoked` lines are read as OpenSSH reads their pattern lists and
  RSA and WebAuthn signature names. One startup notice says what was not saved or not applied, with the
  first line numbers, or that the rules file is unusable and connections are refused, that
  the user's file exists and cannot be read, or that the home folder is not known. The unknown-key question and the host key errors
  now say why no host certificate was trusted (English, French, Spanish).
- SFTP: a Files tab, local and remote panes, transfers and edits.
- Copy output, secrets masked (Ctrl+Shift+M, the tab menu): the session text is masked by
  rule, reviewed in a preview and copied only on Copy. Best effort: the preview has to be read
  before it is shared.
- Capture a command from the terminal (Ctrl+Shift+L, or Shift+right-click then "Save
  selection to Command Library"): the selection of an SSH, Telnet, WinRM or local shell opens
  the editor of a new action, its pattern for the session's platform, risk at Run, the
  protocol as a tag. A multi-line selection is joined with `;` (Windows) or `&&` (Linux) for
  review. Terminal escape sequences and control characters are removed; nothing is sent or run.
- Command Library Git synchronization (Pull, Push, Sync) through the installed `git` program,
  called with an argument list and no shell: `https` and `ssh` URLs only, hooks and
  prompts disabled, time limits, credentials masked in messages. The repository holds the
  library's export (actions and runbooks); a pulled file is untrusted and goes through the
  checks of an import. A copy newer here than the repository's is kept and listed. See
  `docs/command-library-git-sync.md`.
- Command Library sync tombstones: deletes travel in a root `_deleted.json` in the C# shape (union, never pruned, 4 MiB cap); every Rust client on a shared library must upgrade, as older clients ignore tombstones and resurrect deleted items.
- RDP and VNC: remote desktop sessions.
- Protocols: SSH tunnels, jump hosts, agents (Pageant and the Windows OpenSSH agent included)
  and X11 forwarding; FTP/FTPS file panes and a sudo mode in the file panes; the built-in RDP
  client with clipboard, drives and, on Windows, audio (the Linux package plays no sound);
  `mstsc.exe` for a profile with an RD Gateway, or set to the external client; Telnet;
  WinRM (PowerShell remoting in a local ConPTY); local shell; Citrix launched in Citrix
  Workspace, not embedded; web consoles opened in the system's browser, through the gateway's
  tunnel when one is set.
- Credentials: Windows Credential Manager and Secret Service, Windows Hello, external
  credential provider commands (KeePassXC, Bitwarden, 1Password and pass presets), PIN and
  lockout, folder ACLs.
- Tools: the network and security tools ported from the C#; 59 built-in tools in all: the
  C#'s 59 but its Privilege Launcher, plus the `authorized_keys` manager. The ten of the
  Audit and reconnaissance pack (scanning, enumeration, audits and the list of default
  credentials, which are never tried) are off until it is turned on in Settings, under Tool
  packs.
- Tool packs: Essentials, Network diagnostics, Administration, and Audit and reconnaissance
  are switched on and off in Settings (the Core tools stay). On Windows an administrator can
  forbid a pack with a `REG_DWORD` value of 0 named `ToolPackEssentials`,
  `ToolPackNetworkDiagnostics`, `ToolPackAdministration` or `ToolPackAudit`, under
  `HKLM\Software\Policies\Heimdall`, as the C#; it is read at start. A convenience, not a
  security boundary: the tools stay in the binary.
- SSH Server Audit: reads the banner and the algorithm lists of a host and port without
  signing in, grades them (ANSSI/SecNumCloud, post-quantum, strict key exchange), exports
  HTML and CSV reports, and copies a text report and an `sshd_config` hardening drop-in to
  the clipboard. It connects from this computer only; the C#'s fleet audit is not ported.
- Authorized keys: on an open SSH session, lists the keys of the files the server's `sshd`
  reads for the account, adds one, and removes one after a question.
- Integrated editor: "Edit" in a Files tab opens the server's file in place, with syntax
  colouring, and saves only over the file it was opened from. Unsaved text is kept sealed on
  disk, so that a lock or a crash does not lose it, and is offered again.
- Session tree: two settings, off by default and imported from the C#: "Compact session tree"
  and "A click on an open session shows its tab". A folder's menu moves it up or down.
- Tab strip: with the tabs grouped by folder, the tool tabs in no folder form a "Tools"
  group, and "Show folders on their own row" puts the folders on a row above the tabs.
- SSH agent key picker: the profile form and the gateway dialog list the keys the agents
  hold to choose one from; an import says when it frees a session of its one key, and
  external PuTTY is refused for a session limited to one.
- Command Library: the 527 shipped actions, runbooks, history, import and export.
- Command Library: the shipped catalogue and the debloat pack resynchronised with the C# seed
  as of its commit `edb753df` (2026-10-28, the v2026.102702 seed plus its later fixes);
  Spanish titles and descriptions for every shipped action; `xtask catalogue-diff` measures
  the drift.
- Imports: the C# Heimdall's data, MobaXterm, mRemoteNG, RDCMan, PuTTY sessions, OpenSSH
  config, `.rdp` files, `known_hosts`; shared MobaXterm session sources with an offline copy
  and an import report.
- Sessions: tree with folders, colours, drag and drop, search and filters, favourites,
  reachability; split panes, floating windows, tab drag; macros with expect steps; scheduled
  connections; session logs and transcripts; screenshot; quick connect (Ctrl+K); HTTP file
  share.
- Session tree: the menu of its empty area offers "Sort top-level folders A to Z" where a
  folder at the top was placed by hand; sessions and deeper levels are left alone, and Undo
  puts the order back.
- Tab strip: the tab list button is 32 wide and as high as the tabs, as the C#'s; the button
  showing the sidebar takes the same size beside them, by choice.
- Session tree: a folder sorted, or moved up or down, takes the tree's cursor and is scrolled
  into view, as the C#.
- Appearance: 17 themes with accent colours, terminal colour schemes and font choice, high
  contrast, reduced motion.
- Localisation: English, French and Spanish, every string a Fluent key.
- `--data-dir <full path>` in every build: an alternate instance (a hand test, a demo
  profile) with its own configuration, data and saved passwords, as the C# `--data-dir`. The
  automated UI tests keep their own sandbox, the debug-only `test-data-dir` feature.
- Shared sessions import report (C# v2026.110501 and v2026.110502): a gateway outlier is
  information and every other finding a warning, the header reads "N warnings, M info", a
  copied line is one likely copy error, a missing variable is one finding with its session
  count, the CSV gains a Severity first column, and the MobaXterm variables card names the
  variables the shared sources use and no row defines, with an Add button.
- Shared sessions: the password of a shared SSH, SFTP or VNC session can be remembered on this
  computer (opt in, kept once the server accepted it, filed under protocol, host, port and
  login, forgotten when refused, forgettable per source in the settings), as the C#.
- Citrix import (C# v2026.102301): only the applications the user is subscribed to are
  imported (a legacy cache with no subscription state imports as before); a second import
  finds each application by its Citrix identifier and refreshes its launch metadata in place,
  keeping names, folders and notes, and says how many were added, updated or already up to
  date; optional `SelfService.exe` path, cache folder and store file-name prefix in Settings,
  checked and carried by the settings export.
- Default theme: Magellan, an intentional divergence from the C# default (Drakul). It applies
  when no theme is set or the name is unknown; a theme already chosen is kept, and an imported
  C# theme is kept as it is. Reset to defaults on the theme goes back to Magellan.
- MobaXterm re-import (C# v2026.121401): a session is named by its folder and name (a hash, as
  the C# `BuildId`), so importing the same file again merges into the saved sessions instead
  of adding them again. A session found again takes only the name, host, port, account and
  route from the file and keeps what the user set; its post-connect approval holds unless the
  file brings another command; the saved password is forgotten when the destination changes.
  A session missing from the file is not removed. mRemoteNG and RDCMan still give every
  import new identifiers.
- No official release is published until the build artifacts are signed (issue #454).
  This pre-release is unsigned and for testing only.
- Not in place: signed release artifacts and a first official release (#454, #514); Citrix
  window embedding (#449); built-in RDP smart cards, RD Gateway, microphone, printers (#443 to
  #446); TFTP in the file share (#494); gsudo in-tab elevation (#448); OCSP/CRL revocation
  checks (#447); Sysinternals/NirSoft/NanaRun detection (#450); WYSIWYG notes and a diagram
  canvas (#451, #452, by design: no embedded web engine); projects (#498); the C#'s timing
  settings (#499); screen reader support (iced has no AccessKit integration yet).

### Fixed

- Small windows and long messages: the buttons of the OpenSSH import preview, of the gateway
  cards and of the Trusted keys page stay whole, and a status bar notice takes up to ten
  lines.
- Turning the master password on takes the WinRM passwords and the credential provider's secret
  into the vault too; creating, changing and removing it no longer lose a password saved
  meanwhile, nor act on a vault after Cancel or a lock.
- A dialog raised late (a file read, a failed save) no longer replaces the lock screen or the
  master password asked at start: it is shown after the unlock.

[Unreleased]: https://github.com/VBlackJack/Heimdall-rs/compare/v2026.123101...master
[2026.123101]: https://github.com/VBlackJack/Heimdall-rs/compare/v2026.123001...v2026.123101
[2026.123001]: https://github.com/VBlackJack/Heimdall-rs/compare/v2026.122501...v2026.123001
[2026.122501]: https://github.com/VBlackJack/Heimdall-rs/compare/v2026.122401...v2026.122501
[2026.122401]: https://github.com/VBlackJack/Heimdall-rs/compare/v2026.122302...v2026.122401
[2026.122302]: https://github.com/VBlackJack/Heimdall-rs/compare/v2026.122301...v2026.122302
[2026.122301]: https://github.com/VBlackJack/Heimdall-rs/releases/tag/v2026.122301
