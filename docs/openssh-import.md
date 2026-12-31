[Version française](fr/openssh-import.md)

# Importing an OpenSSH configuration

Heimdall reads your OpenSSH client configuration (usually `~/.ssh/config`) and creates one
SSH profile per host, with the SSH gateways its `ProxyJump` needs. This page says what is
read, what is left out, and why a host may arrive unticked.

## How to import

1. Above the session tree, open **More actions**.
2. Choose **Import OpenSSH config...**. The file dialog opens in `~/.ssh` and offers
   `config`.
3. Check the preview: **Alias**, **HostName**, **Port**, **User**, **IdentityFile**,
   **Gateway chain** and **Status**.
4. Tick the hosts you want. New hosts are already ticked, except those left unticked for
   their route (see below). **Import all** ticks the others and leaves those alone.
5. Press **Import**.

A host whose name is already a profile's (upper or lower case) shows **Duplicate**. It is
not imported, even if it is ticked: the existing profile is not changed. **Import all** ticks
such a row all the same, and the import then skips it.

Under the list, **Diagnostics** says what was left out or read differently, with the line of
the file (and the file name for an included file).

## What is read

### Which lines apply to a host

As OpenSSH does, Heimdall gives a host every section that applies to it, in the order of the
file, and keeps **the first value of each setting**:

- the host's own `Host` block;
- every other `Host` line whose pattern matches its name, `Host *` included;
- the lines before the first `Host`.

So put specific blocks first and defaults last, as for `ssh`.

| On a `Host` line | Effect |
|---|---|
| A plain name | One profile per name. |
| `*` (any characters), `?` (one character) | No profile. The lines apply to the names that match. |
| `!pattern` | A name that matches it gets nothing from this line. |
| Patterns | Compared with their case: `Web*` does not match `web1`. |
| The same name in a second block | One profile. Both blocks are read. |
| The same name spelled with another case | One profile, and the file says **Duplicate alias within file ignored**. |

`LocalForward` is the exception to "first value": every matching line adds its forward.

### How `Host` and `Include` lines are split

As OpenSSH splits them:

- names are separated by spaces or tabs;
- single or double quotes group a name that holds a space;
- a backslash escapes a quote or a backslash, and a space outside quotes;
- `#` starts a comment only where a name would start.

A quote left open is reported as **Line not read, a quote is not closed**. For a `Host` line,
its whole block is then skipped. A byte order mark at the start of a file is ignored.

A line whose keyword holds a quote, such as `Ho"st"`, or starts with `=`, is not read: it is
listed as **Unknown directive ignored**, and the lines after it are skipped up to the next
`Host` or `Match`.

### `Include`

`Include` is followed when it stands **before the first `Host` or `Match` line** of a file.
Inside a block it is not followed, and the diagnostics say so.

| Refused or limited | Why |
|---|---|
| A network path, or a device name on Windows | Opening it could send your credentials elsewhere. |
| A link (symbolic link, junction) | It could lead anywhere. |
| A name with `%` or `${` | OpenSSH replaces them; Heimdall does not, so it does not guess. |
| A path outside the folder of the chosen file and your home folder | Only those are trusted. |
| On Linux, a file another user owns, or that others can write | As OpenSSH refuses it. |
| A file that cannot be read, or that is not a file | What it holds is unknown. |
| `~user/`, another user's home folder | It is not looked for. |
| More than 4 levels, 32 files or patterns (a pattern that matches nothing counts), or 2 MiB in total | A limit. |

- A relative path starts from the folder of the file you chose.
- A `*` or `?` works in the file name only, not in a folder name.
- A file that does not exist is ignored, as OpenSSH does. A pattern that matches no file is
  reported.

`Match` blocks are not read, and the diagnostics say so (**Match block not read**).

## Options: kept, reported, ignored

| Option | What happens |
|---|---|
| `HostName` | Kept. `%h` (the name) and `%%` are replaced. Any other `%` token: **the host is left out**, and said. A value longer than 255 bytes once replaced also leaves the host out: "HostName is too long once expanded". Without `HostName`, the name is the address, and said. |
| `Port` | Kept. A value that is not 1 to 65535 becomes 22, and said. |
| `User` | Kept. |
| `IdentityFile` | The first one is kept. A leading `~` becomes your home folder, and said. Other tokens such as `%d` or `%u` are kept as written, and said: check the imported path. `IdentityFile none` gives no key, but a later `IdentityFile` does. |
| `CertificateFile` | Kept for a host when it is an absolute path without `%` tokens (`%%` excepted). Otherwise dropped, and said. Not imported for a jump host (see below). |
| `ProxyJump` | Becomes a chain of SSH gateways (see below). |
| `ProxyCommand` | Not imported, and said. |
| `RemoteCommand` | Becomes the first post-connect step of the server, typed once you approve it. `%%` becomes `%`; other tokens such as `%h` are kept as written, and said. `none` types nothing. A command longer than 1024 characters or holding a tab is not imported, and said. |
| `LocalForward`, `DynamicForward`, `RemoteForward` | See below. |
| `Match` | Not read, and said. |
| Every other option (`ForwardAgent`, `Compression`, ...) | Ignored, listed as **Unknown directive ignored**. |

`HostName`, `User` and `Port` are split as `ssh` splits them: quotes are read, a backslash
escapes (`CORP\\bob` is `CORP\bob`), and only the first word counts. A path keeps its
backslashes.

**Passwords and passphrases are never imported.** Enter them at the first connection.

A key or certificate path **on a network share or a device is cleared**, so that a file
cannot make this computer reach a share. A key file that does not exist is kept and counted
as a warning in the summary.

## Jump hosts (`ProxyJump`)

`ProxyJump [user@]host[:port]`, with several hosts separated by commas, becomes a chain of
SSH gateways. A jump host may also be written `ssh://[user@]host[:port]`, and an address may
stand in brackets (`[fe80::1]:22`).

- Each jump host is read like any host: `HostName`, `Port`, `User` and `IdentityFile` come
  from the sections that match its name. A user or port written in `ProxyJump` wins. Its
  port forwards are not imported.
- The `CertificateFile` of a jump host is **not imported**: its gateway gets none. The
  preview says so, once for each such line: "The certificate of a jump host is not imported:
  name it on its SSH gateway." Nothing is said when the file is the `IdentityFile` followed
  by `-cert.pub`: Heimdall finds that one beside the key by itself.
- The `ProxyJump` of the **first** jump host is opened before it, as OpenSSH does. The
  `ProxyJump` of a later jump host is not read.
- A chain holds up to **five** gateways.
- An existing gateway is reused when the host, port, account and previous gateway are the
  same. The preview says **reusing existing gateway**. Its own settings stay as they are.
  When several fit, the one with the same key file is taken first.
- Two gateways made by one import are one only when they also have the same key file.
- `ProxyJump` and `ProxyCommand` share one setting: the first of the two read settles the
  route, `none` included. After `ProxyJump none` or `ProxyCommand none`, the other one is
  not used and the host connects directly. `none` in quotes, or followed by a
  comment, is not `none`: the route is not imported.

## Hosts left unticked for their route

In both cases the route the file means may not be the one Heimdall would use, so it does not
choose the host for you. **Import all** leaves the row. You can tick it by hand.

### Route not imported

The row shows **Route not imported: would connect directly** instead of a gateway chain. This
happens for the host, or for its first jump host, with:

- a `ProxyCommand` other than `none`;
- a `ProxyJump` or `ProxyCommand` with a blank value;
- a `ProxyJump` together with a `ProxyCommand` in the same block;
- a `%` token in `ProxyJump`;
- a `ProxyJump` that cannot be read: in quotes, with spaces, or an IPv6 address without
  brackets (or in a `ssh://` address);
- a chain that comes back to itself;
- more than five gateways.

**What to do:** tick the host, then add a gateway to the profile.

### Route may be incomplete

The row shows **Route may be incomplete: check your file**. Lines that are not imported may
give the host a route, or change the one it has:

- a `Match` block that holds a `ProxyJump`, a `ProxyCommand` or an `Include`. With only
  `host` or `originalhost` criteria, it concerns the hosts it names; otherwise any host;
- an `Include` inside a `Host` or `Match` block: any host;
- an `Include` that is refused, or has a quote left open: any host. This covers a file that
  cannot be read and `~user/`;
- a `Host` line that cannot be read, when its block holds a `ProxyJump`, a `ProxyCommand`,
  a `HostName` or an `Include`: any host;
- a line whose keyword is not read (see above): any host;
- names that `ssh` reads a second time, when the file holds a route anywhere: any host. That
  is `CanonicalizeHostname` set to anything but `no`, `Match final` or `Match canonical`, or
  a `HostName` in a `Match` block.

Where those lines stand in the file does not matter, and `ProxyJump none` or
`ProxyCommand none` on the host does not clear the mark.

A host that has its own gateways is marked too when such lines name its **first** jump host.
The row then shows this text instead of the gateway chain.
Ticking a marked host imports the chain it has, or a direct connection when it has none.

**What to do:** look at those lines. If the host is reached as the file says, tick it. If it
goes through another host, move the `ProxyJump` into a `Host` block and import again, or
tick the host and set its gateway in the profile.

If a jump host has a `HostName` with a token Heimdall cannot replace, or longer than 255
bytes, the host behind it is
**left out** of the list.

## Port forwards

| Option | Kept |
|---|---|
| `LocalForward` | Every valid line. The same forward twice counts once. |
| `DynamicForward` | The first one, as the SOCKS port. |
| `RemoteForward` | The first one whose target is a port, or a port on this computer (`localhost`, a loopback address). Heimdall asks you before it opens, at the first connection. |

What is left out is said with its line.

**Listening address.** For `LocalForward` and `DynamicForward`, Heimdall listens on this
computer only (the loopback address).

- `LocalForward` with `localhost`, `127.0.0.1` or `::1` is kept.
- A `LocalForward` bind address that is `*`, another host name or IP address, or empty
  (`:8080`), is replaced by the loopback address, and said.
- A `DynamicForward` bind address is dropped, and said when it is not loopback.
- A `RemoteForward` bind address is dropped, and said when it is not loopback: the server
  decides where it listens.

**A forward in `Host *`, a wildcard block or a `Host` line with several names** can apply to
many hosts. The diagnostics say it
once, with the number of hosts: each of their sessions listens on that port.

## Limits of a file

A file past one of these limits imports **nothing**. The preview says
**This file is past a limit of the import (lines, names or their length, hosts, patterns,
forwards or gateway chains): nothing of it is imported**.

| Limit | Value |
|---|---|
| Lines, included files counted | 100 000 |
| Length of a line | 8 192 bytes |
| Hosts | 10 000 |
| Patterns on `Host` lines | 20 000 |
| Length of a name or pattern on a `Host` line | 255 bytes |
| `LocalForward` lines | 1 000 |
| `LocalForward` rules once given to every host | 100 000 |
| Gateways of all the chains, counted for each host | 20 000 |
| Unread lines that may hold a route, and patterns of their `Match` lines | 1 000 |

A file is also refused when matching every name against every pattern would take too long.
The file you choose must be a regular file of at most 2 MiB, readable as UTF-8 text. The
limits of `Include` (depth, number of files) refuse the file concerned only.

The preview shows at most 1,000 notes, warnings first, then says how many are left: "N more
notes are not shown".

## Known limits

- The system-wide `ssh_config` is not read, only the file you choose and what it includes.
- `Match` is not evaluated: its settings are never applied.
- `#` inside a word cuts the value of `IdentityFile` or `CertificateFile`. Put the value in
  double quotes.
- **Import all** ticks a **Duplicate** row, which is then skipped.

## Differences from the C# Heimdall

- `Keyword=value` is read as OpenSSH reads it.
- Every wildcard `Host` block applies, not only `Host *`.
- A second block for the same name is merged; the C# leaves it out.
- A gateway is reused only when its previous gateway is the same, so one host reached two
  ways gets two gateways. Two new ones with different key files stay two.
- A forward shared by several hosts is said once, with their number.
- A file past the limits above is refused as a whole.
- A host whose route cannot be imported is listed unticked; the C# ticks it.
