[Version française](fr/host-certificates.md)

# Host certificates and trust rules

A host certificate is a server's public key signed by a certification authority (CA). It
says which server names the key belongs to and for how long. Heimdall accepts such a server
without asking you when you have told it to trust that authority for that server.

This page is about SSH servers. The certificate you sign in with is another thing: see
[SSH user certificates](ssh-user-certificates.md).

## When a certificate is accepted

Heimdall asks a server for a certificate only when a rule names an authority for it. The
certificate is accepted, without a question, when all of this is true:

- it is signed by an authority named for this server and port, and that key is not revoked
  for it;
- it is a host certificate, with no critical options;
- the authority signed it with Ed25519, ECDSA, a security key, or RSA with SHA-256 or
  SHA-512 (never `ssh-rsa`, which is SHA-1);
- one of its principals names the server as the profile writes it;
- it is valid now.

An accepted certificate wins over the key on record for that server, and its key is not
added to your list. When Heimdall already has keys on record for the server, it asks only for
certificates of those key types.

A revoked key or authority is refused before anything else is looked at:
"The host key of { $target } is revoked: the connection was refused. Key: { $fingerprint }."

## When a certificate is not trusted

Heimdall then judges the server's own key, the one inside the certificate, as if it had been
sent alone. A key already trusted lets you in without a question, and the reason is only
written in the log. Otherwise the question about the key, or the error about a changed key,
ends with "Host certificate not trusted: ...".

| Reason shown | What to do |
| --- | --- |
| an authority is named for this server, but it presented a key and no certificate | Ask the administrator whether this server is set up to present its certificate. |
| its certificate is not signed by an authority named for this server | Check the authority and the server names of your rule. Ask the administrator which authority signs this server. |
| its certificate is not a host certificate | The server was given a user certificate. The administrator has to issue a host certificate. |
| its certificate carries critical options | The administrator has to issue it again without them. |
| its certificate is signed with a weak or unknown algorithm | The administrator has to sign it again with Ed25519, ECDSA or RSA with SHA-2. |
| the signature of its certificate does not verify | Do not accept the key on that basis. Tell the administrator. |
| its certificate is not valid yet | Check the clock of your computer, then tell the administrator. |
| its certificate has expired | Check the clock of your computer, then ask for a renewed certificate. |
| its certificate names no principal | The administrator has to issue it with the server's names. |
| its certificate does not name this server | Connect with a name the certificate lists, or ask for a certificate with the name you use. |
| the key its certificate carries is of a type that was not offered | Heimdall asked only for the key types it has on record. Remove the old key of this server from the trusted host keys, or ask for a certificate of that type. |

Before you accept a key in the question, compare its fingerprint with one your administrator
gave you.

## Trusting an authority

Your administrator gives you a `known_hosts` file with a line starting with
`@cert-authority`, and the fingerprint of that key.

1. Open the **More actions** button above the session tree, then **Import trusted SSH
   hosts...**. The **Import known_hosts** button on the trusted keys page does the same.
2. Pick the file.
3. Under **Trust rules in the file**, read the authority: the servers it covers, its key
   type and its fingerprint.
4. **Compare the fingerprint** with the one your administrator gave you.
5. Tick the authority.
6. Click **Import and trust 1 authority** (the button names the number ticked).

- **No authority is ticked** when the dialog opens. Revoked keys are ticked.
- Each new authority carries a warning: Heimdall will accept any server matching those names
  that the key signed, even if the server's own key changed.
- A pattern made of wildcards only, such as `*`, is warned first: "This covers every server
  you connect to. Whoever holds this key can pose as any of them."
- While an authority is ticked, **Enter does nothing**. Only the button imports.

| What the dialog says | Meaning |
| --- | --- |
| Already in your rules | Nothing to add. |
| Revoked: cannot be trusted | The file or your rules revoke this key, for any server. |
| Key type ... is not supported: it would never be used | DSA or a type Heimdall does not know. |
| This RSA key is under 1024 bits: it would never be used | An authority with too small a key. |

A plain key line of a DSA key, or of a type Heimdall does not know, is never offered: it is
listed as "Unsupported key type".

If writing the keys fails halfway, the dialog says how many were recorded before the failure.
Those stay, and so do the trust rules already added.

A line that cannot be read is counted and said: an `@cert-authority` line is not offered, and
what an unread `@revoked` line revokes is not refused.

A key revoked in the file or in your rules, **for any server**, is shown as **Revoked**,
"This key is revoked: not imported", for every other server too. This is stricter than OpenSSH, which
revokes a key for the servers its line names. When you connect, a revocation applies to the
servers it names.

## Revoked keys from your OpenSSH file

At every start, whatever the setting **Import the OpenSSH known_hosts file at startup** says,
Heimdall copies the `@revoked` lines of `~/.ssh/known_hosts` into its trust rules.

- Only `@revoked` lines. An `@cert-authority` line is **never** trusted this way.
- A line already in the rules is not written again.
- A line for a key type Heimdall never uses is left out.
- A missing file is nothing to copy.

Every SSH connection, including one through an SSH gateway, waits until this is done, so a
revocation cannot be missed. After three seconds the connecting card says "Still reading
~/.ssh/known_hosts. SSH connections start when it is done." Until then, nothing can be
imported, not even plain keys, and no trust rule can be removed.

At the end, Heimdall says what went wrong, if anything:

| Message | What to do |
| --- | --- |
| ... @revoked lines of ... could not be read and are not applied ... | Correct the lines named (the first five are). What they revoke is not refused until then. |
| ... exists but cannot be read ... | Check the file: permissions, that it is a file, its size (50 MiB at most) and its encoding. |
| The home folder is not known, so ~/.ssh/known_hosts was not read at this start ... | Heimdall could not find your home folder, so it did not look for the file: a revocation added to it since it was last read is not refused. Check that your account has its user profile (Windows) or home folder (Linux), then restart Heimdall. |
| The revocations of your OpenSSH known_hosts are enforced for this session, but could not be saved | Check that the rules file and its folder can be written. |
| The revocations of your OpenSSH known_hosts could not be applied ... | Restart Heimdall. Until it succeeds, do not rely on those revocations. |
| The trust rules file cannot be used, so no SSH connection is made until it is fixed | See [Repairing the file](#repairing-the-file). |

**A revocation you removed comes back** at the next start if its line is still in
`~/.ssh/known_hosts`. Delete it there too.

## The trusted keys page

It is in the settings: **SSH** tab, **Host keys**. Under the trusted host keys, the card
**Certificate authorities and revoked keys** lists your rules: the servers, the key type and
the fingerprint.

- Every authority is listed. At most 100 revoked keys are; the rest are counted.
- The search box of the trusted host keys also filters the revoked keys, by server or
  fingerprint. It does not filter authorities.
- A hashed server name is shown as "one server, its name is hidden in the file".
- An authority whose key is also revoked says so.
- The page also says when `~/.ssh/known_hosts` names authorities that you have not imported.

**Copy fingerprint** copies the whole fingerprint. **Remove** asks first, and the default
answer is **Cancel**.

| You remove | What changes |
| --- | --- |
| An authority | Heimdall checks each server's own key again and asks about those it does not know. Open sessions stay open. Another rule may still trust the same authority: the question says so. |
| A revoked key | A server using it can be trusted again, without a question if its key is still in your list. An authority with the same key is trusted again. |

## The file `known_hosts.policy`

The rules are in a file of their own, beside Heimdall's own `known_hosts`, not in your
`~/.ssh`:

- Windows: `%APPDATA%\Heimdall-rs\config\known_hosts.policy`
- Linux: `~/.config/heimdall-rs/known_hosts.policy`, or `heimdall-rs/known_hosts.policy` under
  `$XDG_CONFIG_HOME` when you set it
- with `--data-dir`: `config\known_hosts.policy` under that folder

One rule per line: a marker, the server patterns, then a key or a SHA-256 fingerprint.

```text
# Servers of the lab, signed by our CA
@cert-authority *.lab.example,!old.lab.example ssh-ed25519 AAAA...
@revoked db.lab.example,[web.lab.example]:2222 SHA256:...
```

- Patterns are those of OpenSSH: `*`, `?`, `!` to exclude, `[name]:port` for a port other
  than 22. They are separated by commas, with no space.
- Blank lines and lines starting with `#` are kept.
- A rule of a key type that is never used is kept and ignored.

### Editing it by hand

1. Close Heimdall. While it runs, it writes this file, and it keeps in memory the revocations
   read from `~/.ssh/known_hosts`.
2. Edit the file and save it as UTF-8 text.
3. Start Heimdall.

Heimdall adds new rules at the end and removes only the lines of the rule you remove.
Everything else, comments and spacing included, stays byte for byte.

### Repairing the file

If the file cannot be read, is not UTF-8, or holds **one** line that is not a sound rule,
**every SSH connection is refused**: no rules would lift every revocation. An ordinary
`known_hosts` line, without `@cert-authority` or `@revoked`, is not a sound rule.

The message is titled "The trust rules file could not be used" on a refused connection. It
names the file, and the line when one is not valid, then says what to do:

> The trust rules file could not be used: ...`known_hosts.policy`: line 3 of the trust rules
> is not valid. If a line is not valid, correct it. Moving the file away also removes every
> authority and every revoked key it holds.

The import dialog ("Nothing was imported: ...") and the message at start say the same advice.
The trusted keys page shows it only while the file is unusable: a repaired file is read at
once.

1. Correct the line named, or check the permissions of the file.
2. If you cannot, move the file away.

Moving it away loses **every authority and every revocation**. The revocations of
`~/.ssh/known_hosts` are copied again at the next start. Authorities have to be imported
again, and revocations that came from elsewhere have to be added again.

## Limits

- You cannot add a rule by hand in the interface: import a file, or edit
  `known_hosts.policy`.
- At start, only `~/.ssh/known_hosts` is read: not `known_hosts2`, and not the system-wide
  files.
- A picked file with more than 10,000 trust rules offers none of them.
- The import dialog lists at most 100 new revoked keys, and at most 100 that would never be
  used; the rest are counted. The counted new ones are imported too.
