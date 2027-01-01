[Version française](fr/ssh-compliance-scan.md)

# Offline SSH compliance scan

The SSH Key Auditor can look over your whole SSH setup at once. Its "SSH Fleet Compliance"
card has a **Scan Fleet** button. The scan reads files only: it connects to nothing and opens
no saved password.

## What it reads

- the key and certificate files named by your saved SSH and SFTP profiles and gateways;
- a certificate found beside a key, as `<key>-cert.pub`;
- the host keys you trust, and your `@revoked` rules.

Profiles and gateways of shared sources are not included.

## Findings

| Finding | Severity |
|---|---|
| Weak key (DSA, or RSA under 2048 bits) | Critical |
| Trusted host key that is revoked | Critical |
| Certificate named by a profile that has expired | Critical |
| Certificate found beside a key that has expired, or one ending within 30 days | Warning |
| Key missing, unreadable, over 256 KB, or not a private key | Warning |
| Key without a passphrase | Warning |
| Certificate named by a profile that is missing or not readable as a certificate | Warning |
| Profile or gateway that also offers the older algorithms (crypto policy Legacy Compatible) | Warning |
| Trusted RSA host key under 2048 bits, or a DSA one | Warning |

A broken or oversized certificate found beside a key has no finding: a connection ignores it.

A key held on a security key (`sk-ssh-ed25519`, `sk-ecdsa`) has no finding.

## Not checked

Some things cannot be looked at. They are counted in the summary as "not checked", and are
neither clean nor a finding:

- a key or certificate on a network share or a device path, which is never opened;
- a host named in `known_hosts` by a hash or a wildcard;
- a host trusted by its fingerprint only;
- an encrypted key whose strength cannot be read without its passphrase.

If the trusted host keys cannot be read, the scan fails and shows why.

## Export

**Export CSV** saves the findings where you choose. The file holds the names of your servers
and what is weak about them, in clear: keep it accordingly. It holds no file path.
