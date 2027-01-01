[Version française](fr/migration-from-csharp.md)

# Moving from Heimdall (C#) to Heimdall-rs

Heimdall-rs reads the data of the C# [Heimdall](https://github.com/VBlackJack/Heimdall)
and keeps the C# behaviour wherever it can. This guide lists how to bring your
connections over, what does not cross, and the places where Heimdall-rs differs on purpose.

## Import your connections

1. The C# Heimdall can stay installed and keep its data: Heimdall-rs only reads it.
2. Start Heimdall-rs. While no session is saved, the welcome page shows **Import
   Connections**. When the C# data is found (`servers.json`, and `settings.json` beside it, in
   `%LOCALAPPDATA%\Heimdall`), it imports that data; without it, it opens the file picker.
   The welcome page is no longer shown once a session is saved.
3. Press it. A dialog reports what was added, updated and left out, with the reason for
   each profile that was skipped.

You can also use **Import Sessions** in the session tree and pick a `servers.json`
(or a file exported by the C# Heimdall). The file import also reads the `settings.json`
beside it.

Importing again is safe: a profile with the same ID is updated, not duplicated.

After an import of the C# data on Windows, the dialog also names the profiles whose own
**Session logging** is **On**: their sessions are recorded. It names five at most, then says how
many more there are. SFTP sessions, shells opened in PuTTY and shells run as administrator are
not recorded and are not named. Nothing is changed.

### Replacing a profile with Import Sessions

In the preview of a Heimdall file, **Replace** writes the file's profile onto the saved one.
When both use the same protocol, what is stricter on the saved profile stays: **Session
logging** set to **Off**, Network Level Authentication, strict server authentication, and for
VNC the TLS requirement and the refusal of a server that asks no password. The summary lists
what was left as saved. A saved RDP profile that follows the defaults is compared as it
connects. The replaced profile then holds the file's own values and follows the defaults no
longer: a C# file always gives each RDP profile its own values.

### What is imported

| Item | Notes |
|---|---|
| Profiles | SSH, SFTP, RDP, VNC, Telnet, FTP, WinRM, Citrix, local shell, and WEB. |
| Folders and colours | Folder paths and the colours of the C# palette. |
| Folder defaults | Copied into each profile at import (see below). |
| SSH gateways | Created or merged; a profile that referenced a missing gateway is reported. |
| SSH user certificate path | The certificate path of a profile and of a gateway is carried over (see [SSH user certificates](ssh-user-certificates.md)). |
| Trusted SSH host keys | Keys and fingerprints are carried over, so known servers do not ask again. |
| Trusted RDP and FTPS certificates | By **Import Connections** on Windows only: those you confirmed in the C# for an RDP profile or an FTPS server are carried over, so these servers do not ask again while they keep the same certificate. With another one, RDP asks, and FTPS, unless the system trusts it, refuses until you forget the old one. An RDP certificate confirmed for an address typed by hand is not carried over. On Linux none is trusted. The import dialog counts them, those left out as skipped. |
| Scheduled connections | Carried over with their schedule. |
| External password lookups | An imported session is not looked up in your password manager until you allow it, from its menu (**Confirm credential lookup...**) or its editor. The C# confirmation is not read: a file cannot approve itself. |
| Saved tunnel presets | Carried over, listed on the Tunnels page. Reverse (`-R`) presets are left out and counted; you can save one again from the New tunnel dialog. |
| C# preferences | Shown for review first, and applied only when you confirm. A preference you already changed in Heimdall-rs is kept. |

Only **Import Connections** brings the trusted keys and certificates and the scheduled
connections of the C#; a file you pick with **Import Sessions** does not. On Linux it brings
none of them: the C# folder there is a copy made by hand, which decided nothing on this
computer, so its SSH host keys, RDP and FTPS certificates and scheduled connections are left out.
**Import Connections** also brings the C# preferences, as does a C# **Export settings** file you
pick with **Import settings...** on the **About** page.

Folder defaults work differently: the C# resolves them when it connects, from the folder
of the profile, deepest folder first. Heimdall-rs resolves them once, at import, and
writes the result into each profile. Changing a folder default in the C# afterwards does
not change the profiles already imported; import again to take it over.

Importing a file you picked, your own C# export or `servers.json` included, resets the
switches that give a remote host a reach into this computer: SSH agent forwarding, X11
forwarding, and RDP drive, USB, webcam and serial port redirection are turned off, and a
key, certificate or ICA file path on a network share or a device is cleared. A profile whose own
**Session logging** is **On** comes in set to **Inherit**: its sessions are written to a transcript,
in clear, only if your own setting says so. One set to **Off** stays off. Re-importing your own
export therefore resets these switches; the import summary lists them per profile, and you
turn them back on in the profile. The automatic **Import Connections** of this computer's
own C# data on Windows keeps them.

### Importing a MobaXterm file again

As in the C# Heimdall, a MobaXterm session is named by its folder and its name: the same file
read again is the same sessions, so a second import merges into the first instead of adding
every session once more. A session found again takes from the file only what the file owns
(its name, host, port, account and route through a gateway; for SSH also the SFTP flag, for
RDP also the RD Gateway) and keeps everything you set since: its folder, key file,
compression, agent forwarding, favorite mark, tags and order. Its post-connect commands stay
as saved, and their approval holds unless the file brings a different command, which then
asks again. A session that is not in the file is never removed, and the summary counts what
was added, updated and left as it was.

When a re-import moves a session to another host, port, account or route, the password saved
for it is forgotten, since it was typed for the old destination. If the vault is locked and the
password cannot be checked, the summary says so and you clear it yourself.

Some cases still add a session:

- A session renamed or moved to another folder in MobaXterm is a new session here (the
  identifier comes from the folder and the name).
- Sessions imported from MobaXterm by earlier builds of Heimdall-rs have random identifiers:
  they are added once more by the first re-import, and you can delete the old ones.
- Two sessions with the same folder and name in one file come in once: the first is kept and
  the summary names the other.
- A UTF-8 file without a byte order mark that the C# Heimdall imported: the C# read it as
  Windows-1252, Heimdall-rs reads it as UTF-8. A session whose folder or name has accented
  letters therefore gets another identifier here and comes in once more.

mRemoteNG and RDCMan files are different: each import gives every session a new identifier,
as the C# does, so importing the same file twice adds its sessions twice.

### What is not imported

- **HTTP and HTTPS connections of mRemoteNG.** Create a Web session for each.
- **Passwords, passphrases, the PIN and other secrets.** The C# protects them with
  Windows DPAPI, which only that Windows account can reverse. Enter each password again
  at the first connection and save it in the vault.
- **The PIN hash, the HMAC key, the Git access token** and the credential provider's
  unlock secret, from the preferences.
- Paths that belong to the C# installation, and preference values Heimdall-rs does not
  read. The review dialog names them.

RDP printers, serial ports, smart cards, microphone, webcam, USB and several monitors are
kept in the profile, but only Remote Desktop Connection (`mstsc.exe`) uses them; the import
dialog lists them. X11 forwarding is imported for SSH terminals, not for SFTP profiles. A
file you pick turns some of these switches off (see above); on Windows the automatic import
leaves them as they were in the C#: check them before you connect.

## Differences on purpose

| Area | Heimdall-rs | Why |
|---|---|---|
| DEFAULTCREDS | Lists the known vendor default credentials only. It never tries a login. | No account lockouts, no unauthorised login attempts. |
| Route via (network tools) | The TCP tools connect through an SSH gateway using SSH channels only. Nothing is run on the gateway. Tools that need ICMP, ARP, raw sockets or UDP refuse to run through a gateway. | A gateway can carry TCP, not those protocols, and running commands on it would need rights nobody asked for. |
| Network scanner | Subnets wider than /22 are refused, and you choose which found hosts to add as sessions. | A bounded scan, and nothing is saved that you did not pick. |
| RDP compression | The built-in RDP client compresses by default (up to RDP 6.1 XCRUSH), for profiles with compression enabled, as the C# client. **Compress in the built-in client** in the settings turns it off. | If the server sends data the client cannot read, compression turns itself off for that connection and the client reconnects once without it. |
| RDP extras | An RD Gateway opens in Remote Desktop Connection (`mstsc.exe`). Options only that client honours (smart cards, printers, microphone and the like) are marked "External client (mstsc.exe) only" in the profile. | The built-in client does not implement them yet. `mstsc.exe` exists on Windows only. |
| NOTES | Work notes are Markdown files, edited as plain text; a note can be copied as Markdown or as an HTML page. | No embedded web engine. |
| DIAGRAM | A text editor for the source (Mermaid, Graphviz DOT, PlantUML, ASCII). It does not draw the diagram: render it in an external tool. | No embedded web engine. |
| CERT | Also reads the certificate of a TLS 1.0 to 1.2 server, for display only, with a warning. Heimdall-rs never negotiates those versions for a real connection. | Lets you inspect and audit old servers without weakening any connection. |
| Session logging of an imported profile | A file you pick or, on Linux, the C# folder never turns on the transcripts of a profile by itself: its **Session logging** goes from **On** to **Inherit**, and the import summary lists the profile. The C# keeps it on. | A transcript keeps in clear what the terminal shows, what you type included: recording it is your decision. |
| Commands imported or shared | A command that arrives from outside (a C# or MobaXterm import, a shared session file) is never typed until you press **Run and remember** in the confirmation, and each such step is asked about on its own: changing another step, a delay, the order or the enabled flag does not trust it, and saving the profile form does not either. A remembered approval of a shared session is bound to the exact text of the command, the destination (host, port, account, gateway) and the shared file, and is not remembered at all for a session whose account is asked at connection. | The C# approved imported commands when the profile form was saved, and a shared file is edited by other people: a command must never run because something else was saved. |
| Imported local programs and Citrix ICA files | A local shell or program profile that arrives from an import runs only once approved, and an imported Citrix profile that names an ICA file asks before its first launch, showing the file; **Allow and run** approves exactly that file, and the question comes back if the profile names another file. Saving the profile form approves a command, a program, a folder, the administrator box or an ICA path only when you wrote or changed it there: a rename, a folder move or any other field does not approve anything. A Citrix profile saved by an older build is asked once. The C# approves only through **Allow to run** on the notice or the question asked at connection, never by editing the field. | An approval names what you saw. Typing a new command in the form is a deliberate act, and the form shows it whole; opening a profile to rename it is not consent to what an import put there. |
| Passwords of shared sessions | The password of a shared SSH, SFTP or VNC session can be remembered on this computer: tick **Remember this password on this computer** when it is asked (the box starts cleared). It is kept once the server accepted it, in the system's credential store or in the vault, never in the settings, an export, the offline copy or a log. It is filed under the protocol, host, port and login, not under the session: a shared file that moves a session to another server or account finds no password and you are asked again. A password the server refuses is forgotten, and **Forget remembered passwords** in the shared sources settings forgets a whole source. A bastion on the route and RDP sessions remember nothing. | A shared file is edited by other people: a password must never follow a session to a server it was not typed for. |
| Field in focus | The border of the field you are typing in is 2 px, in the accent colour (yellow in high contrast). The C# draws 1 px. | The keyboard's field is seen at a glance, in every theme. |
| Share folder (links) | A symbolic link, a junction or any other Windows reparse point (a OneDrive placeholder, a deduplicated file) under the shared folder is never served and never followed. The listing shows it with the reason "not served: Windows link or cloud placeholder", a request for it gets a 403 page that says the same, and the status bar counts the refusals and shows the last refused path up to the link (never what lies below it, nor any content); under a flood of requests the count is a lower bound. TFTP is not ported. | The C# server followed links, so a link could serve a file from outside the folder. Heimdall-rs refuses them all, visibly, without any native call. To share such a file, copy it into the shared folder. |
| Session tree, long names | When a name is wider than the sidebar, the tree scrolls sideways (a thin bar, shown only then) and the name stays whole. The gateway badge keeps the name-first rule: it gets what the name leaves and is hidden below 56 px. The C# turned its horizontal bar off on 2026-10-01 and ends a long name with an ellipsis. | Every character of a name stays reachable. |
| Default theme | A new installation, a settings file with no theme, or an unknown theme name starts in Magellan. The C# default is Drakul. A theme you chose is kept, and an imported C# theme (Drakul included) is kept as it is. **Reset** on the theme goes back to Magellan. | The owner's decision of 2026-10-25. |
| Window title | The main window is always titled "Heimdall-rs", whatever tab is active; the C# is titled "Heimdall - Remote Access Control Center". A terminal's own title (set by the shell) never replaces the session name in the tab, the pane header or the status bar, as in the C#. | The visible name stays "Heimdall-rs", never plain "Heimdall", so both apps can run side by side; the welcome screen says "Heimdall-rs" for the same reason. |
| Copying in a terminal | **Copy text as soon as it is selected** (Terminal settings) is on by default; the C# choice is not carried over. Off, a right click or Ctrl+C copies the selection, then drops it; without a selection, a right click pastes and Ctrl+C reaches the shell. | Selecting is enough, as in PuTTY and MobaXterm; the Windows Terminal gestures stay within reach. |
| Settings | Every setting applies as soon as it is changed. There is no **Save settings** / **Undo changes** toolbar; **Reset** on a setting marked **Modified** puts that one back, and **Reset defaults** puts back every tab, language and theme aside. | Intentional: nothing waits to be saved, so nothing is lost by closing the window. |
| Web consoles (WEB profiles) | Opened in the system's browser, never embedded in a tab; the C# opens them in an embedded WebView2 tab. Behind an SSH gateway, a console is reached through a tunnel on this computer's loopback network, each console on a loopback address of its own: the browser then shows that address and the tunnel's port, not the console's name, which a console checking its own name, or a certificate naming it, notices. The C# "Open with an external program" of a profile (its program and `WebExternalArguments`) is not read, and the import dialog names each profile whose program is left out. | No embedded web engine. An address of its own per console keeps each console's cookies apart in the browser. |
| Citrix | A published application or desktop is launched in Citrix Workspace (its `storebrowse.exe` or `SelfService.exe` on Windows; on Linux, an ICA file is opened with `xdg-open`), and its window stays Citrix's own: it is never embedded. The tab shows the launch and whether the Citrix client (`wfica32.exe`) runs. The C# can embed the client's window in its tab. Embedding is tracked by issue #449. | Taking another program's window into a tab needs Win32 calls this build does not make. |
| Update check | A build compiled with `HEIMDALL_RELEASE` set (a published release) asks GitHub for the latest release of Heimdall-rs and offers a newer one as a link to its release page. A pre-release is never offered: GitHub does not count one as the latest release. Nothing is downloaded and nothing is installed. A development build never looks. The C# downloads and installs a verified installer. | Installing from inside the application waits on signed release artifacts (issue #454). A development build cannot tell an older release from a newer one. |
| Local shell elevation | **Run as administrator** on a local shell profile (Windows only) starts the shell in a window of its own, through the Windows elevation prompt, as the C# "External window" mode (Runas); the tab only says where it runs. A declined prompt runs nothing: never an unelevated shell in its place. The C# modes Auto and gsudo, which keep the elevated shell in the tab, are imported as **Run as administrator**, and the import dialog names each elevated profile, Runas included; None stays unelevated. gsudo in the tab is issue #448. | Windows hands back no process to follow for an elevated start, so the shell cannot live in a tab without a helper such as gsudo, which is not ported yet. |
| Policy on the background check of servers | Both read `SessionHealthMonitor` (`REG_DWORD`) under `HKLM\Software\Policies\Heimdall`: 0 turns the check off, 1 or no value restricts nothing. Heimdall-rs also keeps it off when the value or the key cannot be read, or holds anything else. It is read at start; "Test reachability" still works. A convenience, not a security boundary. | A veto written wrong must not be taken for none. |
| Screen readers | No screen reader support: iced, the toolkit Heimdall-rs is drawn with, exposes no accessibility tree yet, so no control has a name a screen reader can read. **Ctrl+Shift+A** copies what the status bar said lately to the clipboard, for a screen reader to read. The keyboard moves between controls, a high contrast theme is taken while Windows high contrast is on, and Windows reduced motion stops the cursor blinking and the tab dot pulsing. The C# is WCAG 2.1 AA through UI Automation (accessible names, live regions). | A limit of the toolkit, not a choice. |
| Timing settings | The time limits, delays and retry counts the C# exposes as close to thirty settings (`ExternalToolTimeoutMs`, `HostKeyProbeTimeoutMs`, `TelnetConnectTimeoutMs`, `TunnelRetryDelayMs`, `SftpUploadDebounceMs`, `SharedSourceReloadRetryCount`, `ProcessKillTimeoutMs`, `SleepPreventionIntervalSeconds` and the like) are fixed values in Heimdall-rs. A C# settings import does not read them: the review of a C# **Export settings** file lists each as having no equivalent here, and from `settings.json` they are left out without a line. The tunnel reconnect attempts (`TunnelAutoReconnectMaxAttempts`) are the exception: a setting here, carried over. The server health poll interval (`SshHealthMonitorIntervalSeconds`) is a setting too, carried over. | Not exposed yet: issue #499 decides which become settings. |
| Command Library sync, deletes | Deleting an action or a runbook is remembered in a `_deleted.json` file at the root of the Git repository, in the shape the C# writes, so the delete reaches the other computers. The file is merged by union and entries never expire by age; an item edited after its delete is kept and withdraws the delete at the next push. The two apps do not share a sync layout (the C# writes a folder tree, Heimdall-rs one `command-library.json`): use one repository for one app, and upgrade every Heimdall-rs client that shares a library. See [Command Library: Git synchronization](command-library-git-sync.md#deletes). | A delete made on one computer is not undone by the next sync of another. |
| Log lines | Every line of the log passes through a scrubber that masks secrets (passwords, tokens, keys, URL credentials) and personal folders; the C# masks personal folders only. In the RDP, file transfer and TLS parts, a line names a connection by a short id and a kind, as the C#, never by host, path or error text. The other parts of the application are not converted yet. | A log you attach to a report must not leak a host, a path or a secret. |
| SSH user certificates | A certificate expiring in 7 days or fewer is reported as expiring soon; the C# says so at 30 days. The profile and gateway forms show a chip with what was found in the certificate. A certificate that an SSH agent holds for the key is offered too, and a certificate named on the profile for another key stops the connection. See [SSH user certificates](ssh-user-certificates.md). | A certificate whose whole window is 7 days or less is never warned about as expiring. |
| OpenSSH config import, lost route | A host whose route cannot be imported (`ProxyCommand`, a `ProxyJump` with a token or bad syntax, a blank value, a cycle, more than five gateways, or one of these on the first jump host) is listed unticked, its gateway chain reads **Route not imported: would connect directly**, and **Import all** does not tick it. You can tick it by hand. The C# imports it ticked. | A host meant to be reached through another must not be dialled directly without you asking for it. |
| OpenSSH config import, what is read | Every `Host` block that matches a host applies to it, wildcard blocks included, a second block for the same name is merged, `Keyword=value` is read, one host reached through two different chains, or with two key files, gets two gateways, a forward shared by several hosts is said once, and a file past fixed limits is refused as a whole. See [Importing an OpenSSH configuration](openssh-import.md). | A host gets the settings `ssh` itself would use, and a file cannot cost unbounded work. |
| OpenSSH config import, hidden route | A host is listed unticked, marked **Route may be incomplete: check your file**, when a `ProxyJump` or `ProxyCommand` may come from lines that are not imported, for itself or for its first jump host: a `Match` block, an `Include` refused or placed inside a block, a line whose keyword is not read, a `Host` line that cannot be read, or names read a second time (`CanonicalizeHostname`, `Match final` or `canonical`, a `HostName` in a `Match` block). **Import all** does not tick it. | A route that was not read must not become a direct connection without you asking for it. |
| SSH host certificates and trust rules | An imported certificate authority is trusted only after you tick it. Revoked keys of `~/.ssh/known_hosts` are copied at every start, and SSH connections wait for that. A key revoked for one server is not imported as trusted for any other. A rules file that cannot be used refuses every SSH connection. See [Host certificates and trust rules](host-certificates.md). | A revocation must never be missed, and trusting an authority is your decision. |
| SSH agent key per session | The profile form and the gateway dialog offer the same choice of one agent key, but the key chosen in the C# is not carried over by the import: choose it again. See [One SSH agent key per session](ssh-agent-key.md). | An import never brings a choice of key. |
| Deploying a public key | "Deploy SSH public key...", on a connected shell's tab menu and on a server's menu in the tree, opens the Authorized Keys tool on that session; the key comes from a `.pub` file or an SSH agent, and the addition is asked about first. It is offered only while a session of the server is connected. | The key is written through the session you already approved, never through a second connection. |
| Offline SSH compliance | "Scan Fleet" in the SSH Key Auditor, with no score and no finding about saved passwords; what cannot be looked at is counted as not checked. See [Offline SSH compliance scan](ssh-compliance-scan.md). | A score drops with the size of the fleet, and finding saved passwords means reading secrets. |
| Audit of several SSH servers | In the SSH Server Audit, "Several servers": tick saved SSH and SFTP sessions or type `host[:port]` lines, check each route, then start. Nothing is probed before Start, at most 200 servers. Each result is compared with the first one of the tool tab; no baseline is written to disk, and the batch is exported as CSV only. | The C# probes every saved server on one click and overwrites its baseline on each run. |
| A key on several servers | In the Authorized Keys tool, "Search on several servers": tick connected SSH sessions and look for one key. It only reads; "Open" shows a server's keys, where the removal is made. | What is seen is the account of each session: not system files, AuthorizedKeysCommand or certificates. |
| Keys of the SSH agent | The SSH Key Auditor lists what each agent holds, removes one key and clears one agent, each after a question. Adding a key to an agent is not offered. | Adding a key means handling a private key and its passphrase. |
| SSH engine | SSH goes through the built-in engine, or through PuTTY for a profile set to the external client. The C# can also run the external `ssh.exe` (OpenSSH for Windows); that engine is not ported, and the features of an enterprise setup (user certificates, and security keys held by an SSH agent) are built into the built-in one. | No second OpenSSH engine to secure and to test; the built-in one is the same on Windows and Linux. |

## Not ported yet

- **Revoking a key on many servers at once** (the bulk revocation of the C#): not taken over, by decision. Keys are removed one server at a time; "Replace a key on this server" adds the new key, proves that it signs in, then removes the old one.
- **SSH crypto policy, what is not carried over**: Heimdall-rs has the three levels, but the import keeps the strict one only, of sessions and of this computer's gateways. Legacy levels and the strict level of a gateway from a picked file are listed as left out. The global level of the settings is not imported: the session import and the migration of this computer's store leave it out without a line, and the review of a C# **Export settings** file names it among the settings it does not import. An export does not write the levels. See [SSH cryptographic policy](ssh-crypto-policy.md). No issue yet.
- **Notes tool**: notes can be created, edited, searched, deleted and copied. Renaming, duplicating, folders, sorting, templates, links between notes and export to a file are not ported. No issue yet.
- **Shared sources in the tree**: each source is a flat list of its sessions. Its folders are not shown, and neither the tree search nor Quick Connect finds its sessions. No issue yet.
- **Command Library**: examples and documentation links are not shown, and there is no sync at start. No issue yet.
- **Cut, then Paste on another server**: only Copy goes from one server to another; a cut stays on its own server. No issue yet.
- **Tab strip**: a dragged tab does not move to the end when it is let go on the empty part, and the strip does not scroll while you drag. No issue yet.
- **SecNumCloud audit**: SMB signing, SNMP communities, SPF/DKIM/DMARC and CAA are not checked. No issue yet.
- **SetEnv variables** of a session: the import says which sessions had them, without keeping their text. No issue yet.
- **SSH startup command** as a setting of its own: the import makes it the first post-connect step of the session, typed once you approve it. It is left out, and said, for a session opened in PuTTY and for a command that is not one line of at most 1024 characters without a tab. An SFTP session has no startup command.
- **Privilege Launcher** (`PRIVLAUNCH`): the C# has 59 tools, this build has the other 58. With the `authorized_keys` manager, a menu entry in the C# and a tool here, this build has 59 as well. A C# tool entry for it is imported and kept, and opening it says the tool is not in this build. No issue yet.
- **Recipes** (user-defined program tools of the C#): not ported, by decision. The C# restricts them with Windows file permissions and job objects, which need native calls this build does not make, and there is no equivalent rule on Linux. The external tool launchers are available.
- **Asciinema (`.cast`) player**: not ported, by decision. Heimdall-rs does not play a recording back inside the application; open a `.cast` file in an external player.
- **Retry as root with consent** (the C# setting that offers to repeat a refused file operation as root: Ask, Automatic, Never): not ported, by decision. Root access in the file panel goes only through the sudo mode, which you switch on yourself; `SftpSudoFallbackMax` is not read.
- **Projects**, grouping profiles by project: issue #498.
- **Timing settings** (see the table), the tunnel reconnect attempts and the server health poll interval aside: issue #499.
- **TFTP** in the share folder: issue #494.
- **Detection of Sysinternals, NirSoft and NanaRun** among the external tools: issue #450.
- **Built-in RDP client**: smart cards (#443), RD Gateway (#444), microphone (#445) and printers (#446). Until then, see "RDP extras" in the table.
- **Certificate revocation checks** (OCSP, CRL) for RDP, FTPS and VeNCrypt: issue #447.

## Run a separate profile for testing

Any build takes `--data-dir <full path>`: Heimdall-rs then keeps its configuration and data
under that folder, and runs beside your own instance without ever touching its profiles or
credentials. Without a master password, the passwords it saves are not in the folder but in
the system's credential store, in entries whose name contains `Heimdall-rs-data-`: remove
them there when you delete the folder. Use it to try the import on a copy of your data
first. See
[`--data-dir` in a normal build](test-data-folder.md#--data-dir-in-a-normal-build).
