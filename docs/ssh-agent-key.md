[Version française](fr/ssh-agent-key.md)

# One SSH agent key per session

An SSH agent (the Windows OpenSSH agent, Pageant and the like) can hold many keys. You can
limit a session, or a gateway, to **one** of them. Heimdall then offers that key from the
agent, and no other one.

## Why

- A server counts every refused key against its limit (`MaxAuthTries`). With several keys, it
  may close the connection for too many failures before the right one is offered.
- Without a choice, and without a key file, Heimdall offers only the first three keys of the
  agents (a fourth when the first security key comes later). A key further down the list is
  never offered. A chosen key is offered wherever it stands.

## How to choose

**For a session** (SSH or SFTP profile):

1. Open the profile form.
2. In the SSH credentials, find **Agent key**.
3. Pick a key. Each entry shows the start of its fingerprint (`SHA256:...`, as `ssh-add -l`
   prints it), its type, then its comment. Once a key is chosen, its whole fingerprint and
   comment are shown under the list.
4. Save.

**For a gateway:** open the gateway dialog and pick a key in **SSH Agent Key**.

- The form says: "This is the only agent key offered to the server. If it is not loaded in
  the agent, the connection is refused."
- **Any key (default)** removes the limit.
- **Refresh** asks the agents again, for example after you loaded a key.
- A certificate held by an agent is listed as the key it certifies. A key held twice, or by
  two agents, is listed once.
- A chosen key that no agent holds now stays in the list, by its short fingerprint, with
  **Not loaded now** under the list. It stays chosen.
- Which agents are asked follows the **SSH agent preference** setting.

## Each hop has its own choice

The choice of a profile is used for its server only. Each gateway on the way has its own,
made in the gateway dialog. A gateway's choice applies to what goes through it: SSH sessions,
and also RDP sessions, tunnels and tools routed through it.

In the gateway dialog, the route test uses the key picked there, even before you save.

## Open tabs keep the limit

- If you delete a session while its tab is open, the tab still uses only the key saved last
  for that session when it connects again, as long as Heimdall runs.
- **Connect as...**, choosing SSH, keeps the chosen key of the session. Saving such a tab as
  a profile keeps it too.

## The order of sign-in

With a chosen key, Heimdall tries, in this order:

1. **The key file**, if the profile or gateway has one, with its certificate if there is one.
2. **The chosen agent key**: first its certificate, when an agent holds one, then the key.
   It is not offered again when the key file is that same key.
3. **The other methods** the server allows (keyboard-interactive, password).

**A key file is still tried first.** If the server accepts it, the chosen key is not used and
nothing is said. To sign in with the agent key only, leave the key file empty.

Some servers ask for a first factor and accept keys only after it. The chosen key is then
offered after that first factor, and before a password.

No other key of the agent is offered.

## When the chosen key is not loaded

The connection is **refused before any server is contacted**, even when a key file is set. The
message names the fingerprint:

> The SSH agent key SHA256:... is not loaded in any agent. This session uses only that key, so
> no other agent key was tried. Load it in the agent, or choose another key in the settings of
> the session or gateway, then connect again.

For a gateway, the message starts with **At a gateway on the way:**.

**To repair:** load the key in the agent (`ssh-add`, or add it in Pageant), or choose another
key, then connect again. Heimdall does not retry by itself.

A key that the agent holds only through an expired certificate, without the key itself, gives
the same message.

## When the key is refused

If the server refuses the chosen key, the agent does not sign with it, or the server does not
accept keys, or stops accepting them before the chosen one is offered, Heimdall goes on with
the other methods of step 3.

- If none succeeds, the sign-in fails.
- If one succeeds, an SSH terminal tab or a Files (SFTP) tab tells you in the status bar:
  **Signed in without the chosen SSH agent key**, and why: "the server refused it", "the
  agent did not sign with it" or "this server does not accept keys". For a gateway, the
  message starts with **At the gateway** and its name.
- There is no notice for a gateway used by a tunnel, an RDP session, a WinRM session or an
  external program.

## Agent forwarding

Choosing a key does **not** limit agent forwarding. With forwarding on, the remote host can
still use every key of the agent. The profile form says so in red, under the list and in the
**Options** tab.

## PuTTY

A profile with a chosen key is **not opened in PuTTY** (external mode): Heimdall cannot
guarantee that PuTTY offers only that key. Open it in a tab, or clear the choice. This is
about the profile's own choice, not a gateway's.

## External tools

A program you set up as an external tool starts as you configured it: the limit does not
apply to it.

## Copies and imports

- **Duplicating** a session copies its choice.
- The choice is kept on this computer. An export in the C# format does not carry it.
- **Imports never bring a choice**, including the key chosen in the C# Heimdall: choose it
  again.
- Importing the C# Heimdall data again **clears** the choice of the profiles it updates.
  Importing a MobaXterm file again keeps it.
- When an import writes over a limited session, for example with **Replace**, and the limit
  is gone, the report says so: "1 session is no longer limited to one agent key." (with the
  number of sessions).
