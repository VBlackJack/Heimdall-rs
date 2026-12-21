[Version française](fr/ssh-user-certificates.md)

# SSH user certificates

Heimdall signs in to an SSH server with an OpenSSH user certificate: a public key signed by
a certification authority (CA), which the server trusts instead of listing your key. This
page says where Heimdall finds the certificate, what it does with it, and what you are told.

## Where the certificate comes from

For each hop of a connection (the server itself, and each gateway on the way), Heimdall takes
the first of these that exists:

1. **The certificate file named on the profile or the gateway.** The profile form has an
   **SSH certificate** field; a gateway has a **Certificate Path** field. Gateways have their
   own field: a profile's certificate is never used for its gateway.
2. **`<key>-cert.pub` next to the key file**, the place OpenSSH looks (`id_ed25519` →
   `id_ed25519-cert.pub`).
3. **A certificate that an SSH agent holds for the key** (Pageant, the Windows OpenSSH agent
   and the like).

When the profile names no key file, no certificate file is read. The certificates an SSH agent
holds are still offered, within the same cap as the agent's other keys (3).

A certificate path without a key file is ignored: a certificate is always used together with
its key. The form says so under the field.

## How it is offered

- The certificate is tried **once**, before the plain key. If the server refuses it, Heimdall
  goes on with the plain key and the other sign-in methods.
- A certificate named on the profile replaces the file next to the key. If the named one
  cannot be offered (see below), a certificate the agent holds for the key is still tried.
- Heimdall does not offer a certificate that no server would accept:
  - one that has **expired**;
  - one that is **not valid yet**;
  - one issued for **another key** than the one the profile uses (for a file next to the key
    or from the agent; a named file is different, see below);
  - a **host certificate**, which servers do not accept to log a user in.

  The plain key is then used, and the notices below say why.
- **The server decides.** Which principals a certificate must name, and which CA is trusted,
  are the server's configuration (`TrustedUserCAKeys`, `AuthorizedPrincipalsFile`). Heimdall
  does not check them: it only tells you when the account is not among the certificate's
  principals after a refusal.

## A named file that cannot be used stops the connection

A typing mistake in a path must not silently fall back to the plain key. When a certificate
file is named on the profile (or a gateway), and the profile has a key file, the connection
stops before anything is dialled if the file:

- is not an absolute path (a relative path is refused);
- does not exist;
- is not a regular file (a folder, for example);
- cannot be read;
- is larger than 64 KiB;
- is not an OpenSSH certificate;
- is a certificate issued for another key than the profile's key file.

The error names the file and the reason. For a key whose public part is only known once it is
decrypted, the last check happens after the passphrase is entered, still before the
certificate is offered.

A certificate the server refuses, or one that has expired or is not valid yet, is not an
error of this kind: the plain key is tried.

## What you see

- **In the form.** Under the key field of the profile form and the gateway dialog, a chip shows
  what Heimdall found: valid until a date (or no expiry), expires in N days, expired,
  not valid yet, for another key, a host certificate, or a problem with the named file.
  Nothing is read for a key or a certificate on a network share or a
  device path.
- **After connecting.** A notice in the status bar when the certificate is about to expire (7
  days or fewer left, a started day counts), or when it was not offered because it is expired,
  not valid yet, for another key or a host certificate. A gateway's finding is prefixed with
  the gateway's name.
- **After a refused sign-in.** The same findings are added to the error text, and when a
  certificate was offered but none of its principals is the account, the text says the server
  may refuse it for that reason.
- **Short-lived certificates.** A certificate whose whole validity window is 7 days or less
  (the kind an SSH CA issues for a session or an hour) is always about to expire, so it is
  never warned about as expiring. It is still reported once it has expired.

## Imported profiles

- The C# Heimdall data and OpenSSH `CertificateFile` lines are imported with the certificate
  path. An OpenSSH `CertificateFile` is kept only when it is an absolute path once `~` is
  replaced and has no `%` token (`%%` excepted); otherwise it is dropped and the import says
  so.
- Like the key, a certificate path **on a network share or a device is cleared** when you
  import a file you picked, so that a file cannot make this computer reach a share.
- **Shared sessions** (MobaXterm shared sources) never carry a certificate path.

## Limits

- **Built-in SSH client only.** A profile opened in PuTTY (external mode) passes the key file
  and not the certificate, as the C# version does.
- A certificate file may be up to **64 KiB**.
- The server decides the CA it trusts and the principals it accepts.
