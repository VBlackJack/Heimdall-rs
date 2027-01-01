[Version française](README.fr.md)

# Heimdall-rs

A rewrite of [Heimdall](https://github.com/VBlackJack/Heimdall), the multi-protocol
remote connection manager, in Rust, for Windows and Linux.

## Status

> **Pre-release, for testing only.** Heimdall-rs is a rewrite in progress. It does not yet
> do everything the C# Heimdall does, its formats may change without notice, and its files
> are not signed. Keep [Heimdall](https://github.com/VBlackJack/Heimdall) for daily work.

State of v2027.010101. What follows is in place; the automated tests run on Linux and
Windows. No official release is published yet: it waits for signed files (#454).

- **Protocols:** SSH (terminal; local, SOCKS5 and remote tunnels with saved presets; jump
  hosts; agents including Pageant and the Windows OpenSSH agent; OpenSSH user and host
  certificates; a cryptographic policy: Standard, Strict Modern or Legacy Compatible; X11
  forwarding); SFTP and FTP/FTPS file panes with transfers, edits
  and a sudo mode; RDP (a built-in client with clipboard, drives and, on Windows,
  audio (the Linux package plays no sound); on Windows a profile with an RD Gateway opens in
  `mstsc.exe` by itself, while for the other options the built-in client lacks, such as smart
  cards, microphone and printers, the profile has to be
  set to the external client); VNC; Telnet; WinRM (PowerShell
  remoting in a local ConPTY); local shell; Citrix (launched in Citrix Workspace, not
  embedded); web consoles (opened in the system's browser, through the gateway's tunnel when
  one is set).
- **Credentials:** the credential vault (`sealvault`), the system credential store (Windows
  Credential Manager, Secret Service), Windows Hello, external credential provider commands
  (KeePassXC, Bitwarden, 1Password and pass presets; an imported session asks them only once
  you allow it), PIN and lockout, folder ACLs.
- **Built-in tools:** 59; ten of them are off until the Audit and reconnaissance pack is turned
  on in Settings, under Tool packs. All of the C# Heimdall's 59 are ported but its Privilege
  Launcher, and the `authorized_keys` manager, a menu entry in the C#, is a tool here. It
  also replaces a key on one server, with proof that the new one signs in, and searches for a
  key on several; the SSH Server Audit can check several servers at once.
- **Command Library:** the 527 shipped actions, runbooks, history, capture from a terminal,
  import and export, Git synchronization.
- **Imports:** the C# Heimdall's data, MobaXterm, mRemoteNG, RDCMan, PuTTY sessions, OpenSSH
  config, `.rdp` files, `known_hosts`; shared MobaXterm session sources with an offline copy
  and an import report.
- **Sessions:** a tree with folders, colours, drag and drop, search and filters, favourites
  and reachability; split panes, floating windows, tab drag; macros with expect steps;
  scheduled connections; session logs and transcripts; masked copy; screenshot; quick connect
  (Ctrl+K); an HTTP file share.
- **Appearance and languages:** 17 themes with accent colours, terminal colour schemes and a
  font choice, high contrast, reduced motion; English, French and Spanish.
- **Separate instance:** `--data-dir` runs one beside the user's own.

Not in place yet:

- Signed release artifacts and a first official release (#454, #514).
- Citrix window embedding (#449).
- In the built-in RDP client: smart cards, RD Gateway, microphone, printers (#443 to #446).
- TFTP in the file share (#494).
- In-tab elevation with gsudo (#448).
- OCSP and CRL revocation checks (#447).
- Detection of Sysinternals, NirSoft and NanaRun (#450).
- WYSIWYG notes and a diagram canvas (#451, #452), by design: they would need an embedded
  web engine.
- Projects (#498).
- The C# Heimdall's timing settings (#499), the tunnel reconnect attempts and the server
  health poll interval aside.
- Screen reader support: iced has no AccessKit integration yet.

Known limitation: characters the embedded Source Code Pro font lacks (CJK, Braille) are
drawn with whatever the system provides.

The application's visible name is Heimdall-rs, never Heimdall alone, so it runs side by side
with the C# Heimdall.

The user interface is native, built with [iced](https://iced.rs), with no
embedded web engine.

Coming from the C# Heimdall? See [Moving from Heimdall (C#) to Heimdall-rs](docs/migration-from-csharp.md).
Team on MobaXterm? See [MobaXterm shared session sources](docs/MOBAXTERM-SHARED-SESSIONS.md).
Sharing the Command Library through Git? See [Command Library: Git synchronization](docs/command-library-git-sync.md).
Signing in to SSH with a certificate? See [SSH user certificates](docs/ssh-user-certificates.md).
Servers with host certificates or revoked keys? See [Host certificates and trust rules](docs/host-certificates.md).
An SSH agent with many keys? See [One SSH agent key per session](docs/ssh-agent-key.md).
Restricting SSH to modern algorithms, or reaching an old appliance? See [SSH cryptographic policy](docs/ssh-crypto-policy.md).
Checking the keys and host keys of all your servers? See [Offline SSH compliance scan](docs/ssh-compliance-scan.md).
Coming with an OpenSSH `config` file? See [Importing an OpenSSH configuration](docs/openssh-import.md).
Stripping a personal Windows workstation? See [Windows workstation debloat pack](docs/windows-debloat-pack.md).

## Layout

| Crate | Role |
|---|---|
| `heimdall-core` | Server profiles, settings, paths, credential vault, tool engines |
| `heimdall-app` | Application state, tab lifecycle, session manager, tool registry |
| `heimdall-i18n` | Supported languages and the check that keeps them complete |
| `heimdall-net` | TCP connections to a host by name, Happy Eyeballs (RFC 8305) |
| `heimdall-ssh` | SSH sessions, tunnels, jump hosts |
| `heimdall-sftp` | SFTP, FTP and FTPS |
| `heimdall-files` | The remote file operations of the Files tab, whatever the protocol; the HTTP file share |
| `heimdall-keyring` | Named secrets in the system's credential store |
| `sealvault` | The cryptography behind one API, and the password-sealed file of secrets |
| `heimdall-term` | Terminal emulation and local pseudo-terminals |
| `heimdall-rdp` | RDP sessions |
| `heimdall-twinshell` | Placeholder, empty; the command library lives in `heimdall-core` |
| `heimdall-remote` | VNC and Telnet |
| `heimdall-tls` | Server certificate check of FTPS and VNC over TLS |
| `heimdall-dragout` | Local files dragged out to Explorer; unsafe code, an approved exception (Windows shell calls) |
| `heimdall-test-ftp` | The FTP and FTPS server the Files tests run against; a dev-dependency, never in the application |
| `heimdall-titlebar` | Title bars in the theme's colours; unsafe code, an approved exception (one `DwmSetWindowAttribute` call, as the C# `WindowThemeHelper`) |
| `heimdall-ui` | The desktop application |
| `xtask` | Developer tooling |

Only `heimdall-ui` depends on iced; no protocol crate depends on the application or the
interface.

## Built-in Tools

Heimdall-rs embeds 59 sysadmin and security assessment tools, in the five categories
of the C# Heimdall (which also has 59: its Privilege Launcher is not ported, and the
`authorized_keys` manager is a tool here). Ten of them are off until the Audit and
reconnaissance pack is turned on in Settings, under Tool packs. Not all of them are
offline: the network tools, such as the TLS Auditor, DNS Security Checker, SMB
Enumerator and SecNumCloud Audit, connect to the hosts you give them, and the
`authorized_keys` manager works on an open SSH session; the others work on this computer,
apart from the Command Library's Git synchronization. Most TCP tools can route through an
SSH gateway.

Tools are grouped in packs, which a user can switch off and, on Windows, an administrator
can forbid; this is a convenience, not a security boundary, since the tools stay in the
binary.

The CVE Lookup uses an embedded, hand-curated database of 67 entries (63 distinct
CVEs) for common infrastructure software, spanning 2015 to 2024. It carries no
CISA KEV (Known Exploited Vulnerabilities) data and is not a live feed.

The Default Credential Scanner lists the known vendor default credentials for a
product or service; unlike the upstream C# tool, it never attempts a login, to avoid
account lockouts and unauthorized login attempts.

- **Network (17):** Ping Monitor, DNS Lookup, Certificate Inspector, Port Scanner, Subnet Calculator, IP Address Converter, HTTP Status Codes, WHOIS Lookup, HTTP Header Analyzer, Banner Grabber, Traceroute, SNMP Walker, ARP Monitor, Firewall Tester, Network Cartography, Network Calculator, TCP Ping.
- **Security (17):** Hash Generator, HMAC Generator, Password Generator, SSH Key Generator, Certificate Generator, JWT Parser, TOTP Generator, Password Auditor, SSH Key Auditor, Authorized Keys, SSH Server Audit, TLS Auditor, DNS Security Checker (DNSSEC/DANE), SMB Enumerator, Default Credential Scanner, CVE Lookup, SecNumCloud Audit (ANSSI v3.2).
- **Encoding (6):** Base64 Encoder / Decoder, URL Encoder / Decoder, JSON Formatter, Regex Tester, Text Diff, Text Case Converter.
- **System (13):** Chmod Calculator, DateTime Converter, UUID Generator, ULID Generator, Crontab Builder, SSH Config Generator, Hosts File Editor, Service Status Dashboard, Log Viewer, Cron Job Manager, Notes, Diagram Editor, Command Library.
- **External (6):** Wake-on-LAN, DNS Batch Resolver, Open Ports, Network Interfaces, Route Table, WiFi Networks.

## Download

Pre-releases are on the [releases page](https://github.com/VBlackJack/Heimdall-rs/releases), with two archives,
`Heimdall-rs_<version>_windows-x86_64.zip` and `Heimdall-rs_<version>_linux-x86_64.tar.gz`,
and `SHA256SUMS.txt` to check them against. The files are not signed.

Windows needs the latest x64 Microsoft Visual C++ Redistributable. Linux needs the libraries
and the glibc version of [Native libraries](docs/native-libraries.md). The update check does
not announce pre-releases: watch the releases page.

## Build

On Linux, the default build needs no C development package, only a C compiler
(`gcc` or `clang`, for `ring`): the windowing libraries are opened at run time, not
linked. RDP sound is off by default there; a build that asks for it with
`--features audio` (`cargo build -p heimdall-ui --features audio`) links ALSA and needs
`alsa-lib-devel` (Fedora, RHEL, AlmaLinux) or `libasound2-dev` (Debian, Ubuntu). On
Windows, the build needs the MSVC build tools, and RDP sound is always built in.

Running on Linux needs the libraries the desktop loads at run time: `libxkbcommon`,
`libxkbcommon-x11` and the Wayland or X11 client libraries, and a Vulkan or OpenGL
driver, such as Mesa (without one, the window is drawn in software). Which libraries,
and when, is listed in [Native libraries](docs/native-libraries.md).

```bash
cargo run --package heimdall-ui
```

On Windows, two scripts at the root build and run it for testing by hand, then show the
end of its log (`%LOCALAPPDATA%\Heimdall-rs\data\logs\heimdall.log`) once it closes:

- `run-debug.bat`: debug build, with its console, panics shown there; log level `debug`.
- `run-release.bat`: release build, as a user runs it, without a console; level `info`.

Both take a log level as their argument, `error` to `trace`: `run-debug.bat trace`.

Automated UI tests run a debug build with the `test-data-dir` feature on a scratch folder,
never on the real profiles, vault or saved passwords: see
[Test data folder](docs/test-data-folder.md).

Any build, release included, runs an alternate instance (a hand test, a demo profile) beside
the user's own with `--data-dir <full path>`, as the C# Heimdall does: its own configuration
and data under that folder. Its saved passwords, without a master password, are not in the
folder but in the system's credential store, in entries whose name contains `Heimdall-rs-data-`:
remove them there when you delete the folder. See
[`--data-dir` in a normal build](docs/test-data-folder.md#--data-dir-in-a-normal-build).

The published packages are compiled with `HEIMDALL_RELEASE` set to their tag, such as
`v2027.010101`: the update check compares it with the latest official release on GitHub,
which leaves pre-releases out, and offers a newer one. A build without it, such as
`cargo run` or the two scripts, never checks.

```bash
cargo test --workspace
```

`cargo xtask catalogue-diff <path to a C# Heimdall checkout>` measures how far the shipped
command catalogue and the debloat pack have drifted from the C# seed: it compares each file
as JSON, prints those that differ or exist on one side only with a count, and exits with an
error when there is any.

## Localisation

Each crate that shows text owns its Fluent files, in
`i18n/<language>/<crate>.ftl`. Keys use hyphens:
`module-component-element-action`. An unknown key fails the build, and a test
fails when a language misses a key the others have.

## License

Apache License 2.0, see [LICENSE](LICENSE).

Security policy: [SECURITY.md](SECURITY.md).
