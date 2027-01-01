[Version française](SECURITY.fr.md)

# Security Policy

## Reporting a vulnerability

Report a suspected vulnerability through GitHub private vulnerability
reporting: [open a private report](https://github.com/VBlackJack/Heimdall-rs/security/advisories/new).
The report stays visible to you and the maintainer only, and the fix is
discussed in that same thread. Do not open a public issue for a suspected
vulnerability.

Include in the report:

- affected version or commit;
- reproduction steps;
- expected impact;
- any relevant logs with credentials and hostnames redacted.

## Where to raise everything else

| Subject | Channel |
| --- | --- |
| Suspected vulnerability | [Private vulnerability reporting](https://github.com/VBlackJack/Heimdall-rs/security/advisories/new) |
| Bug, crash, regression | [Issues](https://github.com/VBlackJack/Heimdall-rs/issues) |
| Question, idea, feedback | [Issues](https://github.com/VBlackJack/Heimdall-rs/issues) |

## There is no mail channel

This project publishes no contact address, and mail is not a supported way to
reach the maintainer. Addresses that appear in commit metadata are an artifact
of how Git records authorship, not an invitation: they are not monitored, and
mail sent to them receives no reply. Use one of the GitHub channels above.

## Supported versions

Pre-releases are for testing and carry no support commitment. A fix goes to `master` and to
a later build; older builds are not patched. The application does not announce pre-releases:
watch the [releases page](https://github.com/VBlackJack/Heimdall-rs/releases).

## Scope and controls

What this build does:

- **Secrets at rest**: saved passwords go to the vault, a file sealed with AES-256-GCM under a key derived from the master password by Argon2id, or, when no master password is set, to the system's credential store (Windows Credential Manager, the Secret Service on Linux). Windows Hello can unlock the vault; any failure falls back to the master password. Secrets the C# Heimdall protected with DPAPI are never imported.
- **Unsaved edits**: the text of a server file open in the integrated editor (a file edited with sudo included) is kept as a copy on this computer while it is not saved, so that a lock that disconnects, a crash or a power loss does not lose it. Each copy is sealed with AES-256-GCM under a random key held in the system's credential store (in the vault when a master password is set), in a private folder, and is deleted when the text is saved, discarded or the editor closed clean. Any other copy stays sealed on disk for up to 7 days, then is removed; with no credential store and no master password nothing is kept, and the editor says so.
- **Host keys and certificates**: an unknown SSH host key is shown and asked about; a changed key or a key of another algorithm refuses the connection. An SSH host certificate is accepted without a question only when it is valid for the server and signed by an authority you trusted for that server; otherwise the key it carries is judged like any other. A key marked `@revoked` in `~/.ssh/known_hosts`, read at each start, or in the trust rules is refused, and a trust rules file that cannot be used refuses every SSH connection (see [Host certificates and trust rules](docs/host-certificates.md)). An FTPS or VNC (VeNCrypt) certificate the system does not trust is pinned only once you accept it, checked again at every connection, and decided before any password is sent; a new key raises the key-changed alarm. An RDP server's certificate is pinned whole at the first acceptance, with no certificate authority consulted, and another key refuses the connection. On Windows, the import of this computer's own C# data carries over the RDP and FTPS certificates you had confirmed there, without their key, which the C# did not record. When such a server then presents another certificate, even a plain renewal, RDP asks you; FTPS, unless the system trusts the new one, refuses it as a changed key until you forget the old certificate. On Linux that folder is a copy made by hand: none of its certificates is trusted, and the import summary counts them as skipped.
- **SSH algorithms**: a cryptographic policy, global and per session or gateway. Strict Modern offers only the strongest key exchanges and never signs with SHA-1; a policy file that cannot be used refuses every SSH connection (see [SSH cryptographic policy](docs/ssh-crypto-policy.md)).
- **Process execution**: programs on this computer are started from a path and a list of arguments, never through a command line a shell reads, with two exceptions. A batch script you choose to run from the local file browser is given to `cmd.exe` by its path (a path holding a quote, `%`, `!` or a control character is refused). A WinRM session, some Windows tools and the Credential Guard check give PowerShell a command that Heimdall-rs writes: the host name is checked, and an account or service name is quoted so that it is read as text. A command you configure that itself starts a shell is read by that shell. The system programs the tools run through the shared runner (`system_program`) are named by their full path, in the system's own folder, never looked up on the `PATH`; the Git sync of the command library allows only the `https` and `ssh` transports, without hooks.
- **Imported data**: a command that comes from an import or a shared session file never runs before you confirm it (see [Differences on purpose](docs/migration-from-csharp.md#differences-on-purpose)). A session imported since v2027.010101 is not looked up in your external password manager until you allow it; the question shows the entry, host, port, account and gateway. Sessions imported before are not held back.
- **File share**: read-only, a random 256-bit token per share, the loopback address by default and every interface at once refused. A link, junction or other reparse point under the shared folder is never served nor followed.
- **Diagnostics log**: messages, typed input and clipboard text are logged in redacted forms, and, at the default log level, terminal output is never written to it. The masked copy of a terminal's output replaces the secrets its rules recognise; it is a heuristic, to be reviewed before the text is shared. Session transcripts are another thing: off by default, they are recorded when you turn them on (in the settings, in a profile or from a tab's menu), or when an import had them on: a profile that the automatic import of this computer's own C# data brings on Windows, or settings taken over from the C# or from the older PowerShell Heimdall. A profile imported from a file you pick, or on Linux from a copy of the C# folder, never turns them on by itself: it follows your setting, and the import summary says so. Transcripts keep in clear what a terminal shows, typed input included, with any password echoed there, in `logs/sessions` under the configuration folder unless you choose another, readable by your account (and, on Windows, by administrators and the system), until you delete them or set a retention.
- **Memory safety**: `unsafe_code = "forbid"` for the whole workspace (`Cargo.toml`), except `heimdall-dragout` (the Windows shell's drag and drop) and `heimdall-titlebar` (the title bar colours), each allowing it in one module. Secrets the cryptography hands out are wiped when dropped. The native libraries loaded on Linux are listed in [docs/native-libraries.md](docs/native-libraries.md).
- **Dependencies**: `cargo-deny` runs in CI against `deny.toml`: security advisories, licences, and no crate from an unknown registry or Git repository. Each advisory ignored states its reason and a review date.

Known limitations:

- The published files are not signed (#454): Windows SmartScreen warns about them, and `SHA256SUMS.txt` only shows that a download is the file published on the release page, not who built it.
- Signing in with an RSA key read from a key file uses a version of the `rsa` library affected by RUSTSEC-2023-0071 (a timing weakness); the fixed version is not in this build. Prefer an Ed25519 key.
- The vault holds the decrypted secrets in memory while it is unlocked (#536).
- Under the Strict Modern SSH policy, a server with an RSA key may still sign the key exchange with SHA-1: the SSH library does not check it.
- Tunnels stay open while the workspace is locked. A SOCKS5 proxy tunnel asks for no sign-in: any program on this computer can use it while it is open.
- No certificate revocation check, neither OCSP nor CRL (#447).
- The share folder serves 16 connections at once; a newcomer takes the slot of the one that has waited longest for its request, and is closed when all are being answered. Its token is also accepted as a `token` query parameter, so it can land in a browser's history or a proxy's log, and outside the loopback address the traffic is plain HTTP.
