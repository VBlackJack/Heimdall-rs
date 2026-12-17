[Version française](fr/command-library-git-sync.md)

# Command Library: Git synchronization

The Command Library can share your own actions and their runbooks through a Git repository, so
a team keeps one library. Open the library, then **Git sync**.

## Settings

| Setting | Meaning |
|---|---|
| Repository | `https://` or `ssh://` URL, or `user@host:path`. Nothing else is accepted (no `http`, no `git://`, no `file://`, no `ext::`). An https URL cannot carry a user name or a token: sign in through your credential manager. |
| Branch | Default `main`. |
| Author name, e-mail | Sign the commits. While they hold the shipped placeholder, the global Git identity (`git config --global user.name`, `user.email`) is offered. |

The settings are kept in `command-library-sync.json` beside the library. Heimdall keeps its own copy of the repository in a folder it makes there, marked as its own; it never uses a folder you picked or a repository that was already there, and it makes the copy again if you change the repository or the branch.

## Pull, Push, Sync

- **Pull** reads `command-library.json` from the repository and merges it like an import: the
  file is untrusted and every action and runbook goes through the same checks. Nothing that is
  pulled is ever run, and a destructive command is marked dangerous whatever level the file
  gives it.
- **Push** writes your actions and runbooks to that file, commits and pushes. It is refused,
  with a message, when the repository has commits you have not pulled yet.
- **Sync** is a pull, a merge, then a push.

## Which copy wins

An action whose copy here is newer than the repository's (`updatedAt`) is kept as it is. A
runbook is compared with what it was when the repository last agreed with it, so running or
importing a runbook never counts as an edit. After a pull, the library says how many actions
and runbooks were kept and lists their titles; they travel to the repository with the next push.

## Deletes

Deleting an action or a runbook is remembered in `_deleted.json` at the root of the repository,
in the same shape the C# Heimdall writes, so a delete made on one computer reaches the others
instead of being undone by their next sync. Each entry holds the public identity and the time
of the delete.

- The file is merged by union and never pruned: a computer that syncs a year late still learns
  of the delete. It is read up to 4 MiB; a file that cannot be read is left exactly as it is
  (it is never overwritten), no delete is applied, and the library says so.
- An action is deleted when its `updatedAt` is not after the delete: an edit made after the
  delete wins. A delete time later than now by more than 5 minutes is brought back to that
  limit, so a clock set far ahead cannot delete newer edits for ever.
- A runbook has no timestamp: it is deleted only when it is as it was when the repository last
  agreed with it. A runbook you edited here since (its recorded agreement differs) survives the
  delete, and so does an action edited after the delete; the next push withdraws the delete from
  `_deleted.json`, so no other computer deletes the new copy. A runbook with no recorded
  agreement (a computer that joins with an old copy, a restored backup) is not deleted by the
  pull and never withdraws a delete for the others. Deletes are never removed by age, only
  withdrawn this way.
- A delete is sent once: after a push that wrote or confirmed it, it leaves the list kept
  beside the settings (the repository holds it). It stays there while the repository's file
  could not be read or would pass 4 MiB. In that last case the library says the list is full:
  the deletes made here are held and sent once the file has shrunk. You can start a new
  repository, or have the file trimmed by hand by whoever manages the repository.
- Every Heimdall-rs client that shares a library must be upgraded: an older one ignores the
  file and puts deleted items back.

## One application per repository

The C# Heimdall keeps a folder tree (`actions`, `batches`, `templates`, `categories`) in its
repository; this application keeps the single file `command-library.json`. The two do not read
each other's content, so a sync repository belongs to one application. When a pull finds those
folders in the repository, the library warns you; use a separate repository for each
application.

## Security

- The installed `git` program is called, found on the `PATH`, with an argument list and never
  through a shell. If it is missing, the library says so.
- Only the `https` and `ssh` transports are allowed, hooks are disabled, nothing pulled is ever
  checked out (the file is read from Git's objects), no prompt waits for input and every call
  has a time limit. A call that times out is killed; a process it started (such as `ssh`) is
  not, and ends by itself. One synchronization runs at a time, across Heimdall windows. Sign in with your credential manager or your
  SSH agent beforehand.
- Credentials embedded in a URL are masked in every message.
