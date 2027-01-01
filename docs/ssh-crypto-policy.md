[Version française](fr/ssh-crypto-policy.md)

# SSH cryptographic policy

The policy says which algorithms Heimdall-rs offers to an SSH server.

| Level | What is offered |
|---|---|
| **Standard (PQ + modern preferred)** | The default algorithms, the post-quantum hybrid key exchange first. A session that an earlier version set to allow old algorithms still gets them after the others, and its editor shows Legacy Compatible. |
| **Strict Modern (SecNumCloud / ANSSI)** | Only the strongest key exchanges: ML-KEM768 with X25519, Curve25519, Diffie-Hellman groups 16 and 18 with SHA-512. Ciphers, MACs and host keys are those of Standard. Heimdall-rs never signs with SHA-1. The old algorithms an earlier version allowed for a session are ignored. |
| **Legacy Compatible (old appliances)** | Standard, then SHA-1 Diffie-Hellman, CBC and 3DES ciphers, HMAC-SHA1 and RSA SHA-1 host keys. |

## Where to choose it

- **Settings > SSH > Session**, card "SSH auto-reconnect", "SSH cryptographic policy": the global
  level.
- A session's editor, **Options** tab, and the SSH gateway dialog, "Crypto policy":
  **Use global default**, or a level of its own.

A level of its own wins over the global one, also when it is weaker: the editor then says so.
Each hop of a route, gateway or target, uses its own level. A change applies to connections
opened after it. Of the launches still waiting to start, only the PuTTY and Remote Desktop ones
are given up, and saving a gateway's level gives up none.

## What Strict refuses

- A server or gateway that has none of the algorithms of the policy. The message names the
  hop and what the server offers. A tunnel refused this way is not retried.
- A session set to open in PuTTY: PuTTY cannot be held to the policy. Open it in a tab.

## The file

The levels are kept in `ssh-policy.toml`, beside the profiles. The file exists only once
something differs from the default: a new installation has none, and connects as Standard.

When that file cannot be used (missing although a level was set, unreadable, damaged, too large, or written by a newer version), **no SSH connection
is made** until it is repaired or reset. Heimdall-rs says so at start and in the settings, and
offers **Reset SSH policy**. The reset loses the global level, the level of each session and
gateway, the agent confirmation and the variables; sessions, gateways and passwords are kept,
and so is a copy of the file beside it (none when the file is missing). After a reset, or when the global
level is no longer Strict, sessions that an earlier version set to allow old algorithms get
them again.

**Reset defaults** in the settings keeps the policy.

## Coming from the C# Heimdall

The import keeps **Strict** only:

- for sessions, from any C# file;
- for gateways, from the C# data of this computer (also a copy of it), not from a file you
  pick. A gateway that is already saved keeps its own level.

Everything else is listed in the import summary as left out: Legacy Compatible levels, the
strict level of a gateway of a picked file, and any strict level that could not be written.
The **global** level of the C# is not imported, and the import does not say so: set it in the settings.

## Limits

- Under Strict, a server with an RSA key may still sign the key exchange with SHA-1: the SSH
  library does not check that signature's algorithm.
- The levels are not written by **Export**, neither a level of its own nor the inherited one.
- An older version of Heimdall-rs does not read the policy file.
