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
4. Tick the hosts you want. New hosts are already ticked, except those whose route cannot be
   imported (see below). **Import all** ticks the others and leaves those alone.
5. Press **Import**.

A host whose name is already a profile's (upper or lower case) shows **Duplicate**. It is
not imported, even if it is ticked: the existing profile is not changed.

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

### `Include`

`Include` is followed when it stands **before the first `Host` or `Match` line** of a file.
Inside a block it is not followed, and the diagnostics say so.

| Refused or limited | Why |
|---|---|
| A network path, or a device name on Windows | Opening it could send your credentials elsewhere. |
| A link (symbolic link, junction) | It could lead anywhere. |
| A path outside the folder of the chosen file and your home folder | Only those are trusted. |
| On Linux, a file another user owns, or that others can write | As OpenSSH refuses it. |
| More than 4 levels, 32 files, or 2 MiB in total | A limit. |

- A relative path starts from the folder of the file you chose.
- A `*` or `?` works in the file name only, not in a folder name.
- A file that does not exist is ignored, as OpenSSH does. A pattern that matches no file is
  reported.

`Match` blocks are not read, and the diagnostics say so.

## Options: kept, reported, ignored

| Option | What happens |
|---|---|
| `HostName` | Kept. `%h` (the name) and `%%` are replaced. Any other `%` token: **the host is left out**, and said. Without `HostName`, the name is the address, and said. |
| `Port` | Kept. A value that is not 1 to 65535 becomes 22, and said. |
| `User` | Kept. |
| `IdentityFile` | The first one is kept. A leading `~` becomes your home folder, and said. Other tokens such as `%d` are kept as written. |
| `CertificateFile` | Kept for the profile when it is an absolute path without `%` tokens (`%%` excepted). Otherwise dropped, and said. |
| `ProxyJump` | Becomes a chain of SSH gateways (see below). |
| `ProxyCommand` | Not imported, and said. |
| `LocalForward`, `DynamicForward`, `RemoteForward` | See below. |
| `Match` | Not read, and said. |
| Every other option (`ForwardAgent`, `Compression`, ...) | Ignored, listed as **Unknown directive ignored**. |

**Passwords and passphrases are never imported.** Enter them at the first connection.

A key or certificate path **on a network share or a device is cleared**, so that a file
cannot make this computer reach a share. A key file that does not exist is kept and counted
as a warning in the summary.

## Jump hosts (`ProxyJump`)

`ProxyJump [user@]host[:port]`, with several hosts separated by commas, becomes a chain of
SSH gateways.

- Each jump host is read like any host: `HostName`, `Port`, `User` and `IdentityFile` come
  from the sections that match its name. A user or port written in `ProxyJump` wins.
- A `CertificateFile` of a jump host is **not** imported. Set it on the gateway after the
  import.
- The `ProxyJump` of the **first** jump host is opened before it, as OpenSSH does. The
  `ProxyJump` of a later jump host is not read.
- A chain holds up to **five** gateways.
- An existing gateway is reused when the host, port, account and previous gateway are the
  same. The preview says **reusing existing gateway**. Its own settings stay as they are.
- `ProxyJump none` means no jump.

## Routes that cannot be imported

The row shows **Route not imported: would connect directly** instead of a gateway chain, and
is **not ticked**. The host was meant to be reached through another one, so Heimdall does not
choose a direct connection for you. **Import all** leaves it. You can tick it by hand, then
add a gateway to the profile.

This happens for the host, or for its first jump host, with:

- a `ProxyCommand`;
- a `ProxyJump` together with a `ProxyCommand` in the same block;
- a `%` token in `ProxyJump`;
- a `ProxyJump` that is not `[user@]host[:port]`: quotes, spaces, or an IPv6 address;
- a chain that comes back to itself;
- more than five gateways.

If a jump host has a `HostName` with a token Heimdall cannot replace, the host behind it is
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
- A `LocalForward` bind address that is another host name or IP address, or empty
  (`:8080`), is replaced by the loopback address, and said.
- A `LocalForward` written with `*` as its bind address (`*:8080`) is **not imported**.
- A `DynamicForward` bind address is dropped, and said when it is not loopback.
- A `RemoteForward` bind address is dropped without a message.

**A forward in `Host *` or a wildcard block** applies to many hosts. The diagnostics say it
once, with the number of hosts: each of their sessions listens on that port.

## Limits of a file

A file past one of these limits gives **nothing**: the preview says
**Too many hosts, patterns, forwards or jump chains: nothing of this file is imported**.

| Limit | Value |
|---|---|
| Lines, included files counted | 100 000 |
| Length of a line | 8 192 bytes |
| Hosts | 10 000 |
| Patterns on `Host` lines | 20 000 |
| Length of a name or pattern | 255 bytes |
| `LocalForward` lines | 1 000 |
| `LocalForward` rules once given to every host | 100 000 |

A file is also refused when matching every name against every pattern would take too long.
The file you choose must be a regular file of at most 2 MiB, readable as UTF-8 text.

## Differences from the C# Heimdall

- `Keyword=value` is read as OpenSSH reads it.
- Every wildcard `Host` block applies, not only `Host *`.
- A second block for the same name is merged; the C# leaves it out.
- A gateway is reused only when its previous gateway is the same, so one host reached two
  ways gets two gateways.
- A forward shared by several hosts is said once, with their number.
- A file past the limits above is refused as a whole.
- A host whose route cannot be imported is listed unticked; the C# ticks it.
