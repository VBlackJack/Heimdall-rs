/*
 * Copyright 2026 Julien Bombled
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

//! The scripts of a Files tab's sudo mode, as the C# Heimdall's sudo listing, sudo delete and
//! chmod fallback: a folder listed, an entry deleted, permissions changed, as root.
//!
//! Each is written as the scripts of [`crate::privileged`] are, and starts as they do: the
//! system's `sudo`, tried without a password, else with the password alone, once. What runs
//! as root is a fixed `sh -c` word holding no single quote; the path and every other value
//! are given to it as arguments of their own (`$1`, `$2`...), never written into its code.
//!
//! - **A listing never parses `ls`**: GNU `find -printf` writes each entry's fields, its name
//!   last, each ended by a NUL, which no name holds. The folder listed comes first, as `pwd
//!   -P` names it once entered, so a link given as the folder lists what it points to.
//! - **A delete removes only what was confirmed**: the entry's kind and inode, as listed when
//!   the user confirmed, are checked again just before; one that changed is left as it is
//!   ([`CHANGED`]). The folder holding the entry is walked and held as the scripts of
//!   [`crate::privileged`] do, and the entry is removed as `./name` from it. A folder that is
//!   a mount point, or holds one, is refused before anything is removed ([`MOUNT_POINT`]); else
//!   it goes with `rm -rf --one-file-system`, anything else with `rm
//!   -f`; neither follows a link. Paths [`deletable_as_root`] refuses never reach it. This
//!   still requires GNU coreutils, by its banner: uutils `rm` (0.8 to 0.10) takes
//!   `--one-file-system` without enforcing it and lacks the fix against a link swapped
//!   during the walk, so on such a server the delete stops with [`TOOLING`] and nothing
//!   is removed. The read and the replace of [`crate::privileged`] do work there.
//! - **Permissions are never changed through a link**, which `chmod` would follow: a folder is
//!   changed from inside, a file through a link of its own in a folder made beside it. This
//!   needs a `stat -c` that works, which the chmod did not before (a probe stops it with
//!   [`TOOLING`] where it does not).
//!
//! Success is the line [`SudoScript::done`] at the end of the output, which the script as
//! written never holds.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use heimdall_sftp::path::{display_bytes, is_child_name};

use crate::privileged::{
    Sudo, SudoScript, cleanup_fn, enter_work_folder, entry_stat, hex, leave_work_folder, pin_entry,
    prelude, probe_head, probe_walk, probe_work_ln, regular_file_only, walk_to_parent,
};
use crate::server_copy::{TOKEN_LEN, Unquotable, quote};
use crate::{ItemKind, RemoteItem, Special};

/// Exit status: the entry is no longer the one confirmed, or is gone; it was left as it is.
pub const CHANGED: u32 = crate::privileged::CHANGED;
/// Exit status: the folder to list cannot be entered: it is not a folder, or is not there. A
/// name on the way to an entry that is not a folder ends the other scripts with it too.
pub const NOT_A_FOLDER: u32 = 74;
/// Exit status: the entry is a mount point, or a folder holding one; nothing was removed.
pub const MOUNT_POINT: u32 = crate::privileged::MOUNT_POINT;

/// The system's own top-level folders, which a delete through sudo never removes, nor `/`
/// itself: removed as root, any of them leaves the server unable to start, to be reached or
/// to log anyone in. `/home` is here for itself; each home folder in it is refused too.
pub const PROTECTED_ROOTS: &[&[u8]] = &[
    b"/bin", b"/boot", b"/dev", b"/etc", b"/home", b"/lib", b"/lib64", b"/opt", b"/proc", b"/root",
    b"/run", b"/sbin", b"/srv", b"/sys", b"/usr", b"/var",
];

/// The folder whose every direct child is someone's home folder.
const HOMES: &[u8] = b"/home";

/// Why a path is not deleted as root.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Undeletable {
    /// Not an absolute path.
    NotAbsolute,
    /// A `..` in it: where it leads is not what it says.
    Parent,
    /// `/` or one of [`PROTECTED_ROOTS`].
    SystemFolder,
    /// A home folder itself: one of `/home`'s, or the account's own.
    HomeFolder,
}

/// `path` as a delete through sudo removes it: absolute, its empty and `.` segments dropped;
/// refused for `/`, the [`PROTECTED_ROOTS`], a home folder itself (one in `/home`, or `home`,
/// the account's own) and a path that is not absolute or goes up with `..`.
///
/// # Errors
///
/// [`Undeletable`] says why it is refused.
pub fn deletable_as_root(path: &[u8], home: Option<&[u8]>) -> Result<Vec<u8>, Undeletable> {
    let normal = normalised(path)?;
    if normal == b"/" || PROTECTED_ROOTS.contains(&normal.as_slice()) {
        return Err(Undeletable::SystemFolder);
    }
    let in_homes = normal
        .strip_prefix(HOMES)
        .and_then(|rest| rest.strip_prefix(b"/"))
        .is_some_and(|name| !name.contains(&b'/'));
    let own_home = home
        .and_then(|home| normalised(home).ok())
        .is_some_and(|home| home == normal);
    if in_homes || own_home {
        return Err(Undeletable::HomeFolder);
    }
    Ok(normal)
}

/// `path` absolute, its empty and `.` segments dropped; `/` for the root.
fn normalised(path: &[u8]) -> Result<Vec<u8>, Undeletable> {
    if path.first() != Some(&b'/') {
        return Err(Undeletable::NotAbsolute);
    }
    let mut normal = Vec::with_capacity(path.len());
    for segment in path.split(|byte| *byte == b'/') {
        match segment {
            b"" | b"." => {}
            b".." => return Err(Undeletable::Parent),
            segment => {
                normal.push(b'/');
                normal.extend_from_slice(segment);
            }
        }
    }
    if normal.is_empty() {
        normal.push(b'/');
    }
    Ok(normal)
}

/// What the root side runs to list: `$1` the folder, `$2` the token to say done with. The
/// folder is entered first: what is listed is where that led, named as `pwd -P` names it.
const LIST: &str = concat!(
    "set -eu; unset CDPATH; LC_ALL=C; export LC_ALL; target=$1; token=$2; ",
    "command -v find >/dev/null 2>&1 || { echo \"missing: find\" >&2; exit 77; }; ",
    "case \"$(find --version 2>/dev/null)\" in *GNU*) ;; *) echo \"GNU findutils needed\" >&2; exit 77;; esac; ",
    "cd -P -- \"$target\" 2>/dev/null || exit 74; ",
    "here=$(pwd -P; echo .); here=${here%?.}; ",
    "printf \"%s\\0\" \"$here\"; ",
    "find . -mindepth 1 -maxdepth 1 -printf \"%y\\0%i\\0%m\\0%U\\0%G\\0%s\\0%T@\\0%f\\0\" || :; ",
    "printf \"listed %s\\n\" \"$token\"",
);

/// The account's uid, which the prelude of every sudo script reads: the walk of the root side
/// trusts a link that is root's or the account's own.
const UID_ARGUMENT: &[u8] = b"\"$uid\"";

/// The fields `find` writes for each entry, its name last.
const FIELDS: usize = 8;

/// What the root side runs to delete: `$1` the entry, `$2` its kind as `find -printf %y`
/// names it (`D` for a device of either kind), `$3` its inode, `$4` the token to say done
/// with, `$5` the account's uid.
///
/// The folder holding the entry is reached by `walk_to_parent!` and held, and the entry is
/// removed as `./name` from it. A folder that is a mount point, or holds one, is refused
/// ([`MOUNT_POINT`]) before anything is removed; `--one-file-system` stays as a second barrier.
pub(crate) const REMOVE: &str = concat!(
    "set -eu; LC_ALL=C; export LC_ALL; target=$1; kind=$2; inode=$3; token=$4; uid=$5; held=; ",
    "for t in stat readlink id; do command -v \"$t\" >/dev/null 2>&1 || { echo \"missing: $t\" >&2; exit 77; }; done; ",
    "for t in find rm; do command -v \"$t\" >/dev/null 2>&1 || { echo \"missing: $t\" >&2; exit 77; }; ",
    "case \"$(\"$t\" --version 2>/dev/null)\" in *GNU*) ;; *) echo \"GNU $t needed\" >&2; exit 77;; esac; done; ",
    probe_head!(),
    probe_walk!(),
    walk_to_parent!(),
    entry_stat!(81),
    "found=$(find -P \"./$name\" -maxdepth 0 -printf \"%y %i\" 2>/dev/null) || exit 81; ",
    "case \"$found\" in b\\ *|c\\ *) found=\"D ${found#? }\";; esac; ",
    "[ \"$found\" = \"$kind $inode\" ] || exit 81; ",
    "case \"$kind\" in d) edev=${ei%%:*}; [ \"${held%%:*}\" = \"$edev\" ] || exit 86; ",
    "devs=$(find \"./$name\" -type d -printf \"%D\\n\" 2>/dev/null) || exit 86; ",
    "for d in $devs; do [ \"$d\" = \"$edev\" ] || exit 86; done; ",
    "rm -rf --one-file-system -- \"./$name\";; ",
    "*) rm -f -- \"./$name\";; esac; ",
    "printf \"removed %s\\n\" \"$token\"",
);

/// What the root side runs to change permissions: `$1` the entry, `$2` the octal mode, `$3`
/// the token to say done with, `$4` the account's uid. A link is refused: `chmod` would change
/// what it points to.
///
/// The folder holding the entry is reached by `walk_to_parent!` and held. A folder is changed from
/// inside (`chmod mode .`); a file through a link of its own in a folder made beside it, which
/// is checked not to be a link, so that the only operand of `chmod` is that private link.
pub(crate) const CHMOD: &str = concat!(
    "set -eu; umask 077; LC_ALL=C; export LC_ALL; unset POSIXLY_CORRECT; ",
    "target=$1; mode=$2; token=$3; uid=$4; held=; work=; entered=; ",
    "for t in stat chmod ln mktemp rm rmdir readlink id; do ",
    "command -v \"$t\" >/dev/null 2>&1 || { echo \"missing: $t\" >&2; exit 77; }; done; ",
    probe_head!(),
    probe_walk!(),
    "case \"$mode\" in [0-7]|[0-7][0-7]|[0-7][0-7][0-7]|[0-7][0-7][0-7][0-7]) ;; *) fail mode;; esac; ",
    walk_to_parent!(),
    entry_stat!(73),
    "if [ \"$ek\" = directory ]; then cd -P -- \"./$name\" 2>/dev/null || exit 87; ",
    "[ \"$(stat -c %d:%i -- . 2>/dev/null)\" = \"$ei\" ] || exit 87; ",
    "chmod -- \"$mode\" .; printf \"changed %s\\n\" \"$token\"; exit 0; fi; ",
    regular_file_only!(),
    cleanup_fn!(),
    enter_work_folder!("chmod"),
    probe_work_ln!(),
    pin_entry!("source"),
    "chmod -- \"$mode\" source; rm -f -- source; ",
    leave_work_folder!(),
    "printf \"changed %s\\n\" \"$token\"",
);

/// A sudo script running `root` as root with `arguments`, each one word of `sh` already;
/// done when it writes `done_word` and the token.
fn as_root(
    root: &str,
    arguments: &[&[u8]],
    password: Option<&[u8]>,
    token: &str,
    (done_word, sudo): (&str, Sudo<'_>),
) -> Result<SudoScript, Unquotable> {
    let mut script = prelude(password, sudo)?;
    let mut command = [b"-- sh -c '", root.as_bytes(), b"' sh"].concat();
    for argument in arguments {
        command.push(b' ');
        command.extend_from_slice(argument);
    }
    let mut line = |parts: &[&[u8]]| {
        for part in parts {
            script.extend_from_slice(part);
        }
        script.push(b'\n');
    };
    line(&[b"if [ \"$m\" = S ]; then"]);
    line(&[b"printf '%s\\n' \"$pw\" | \"$s\" -S -k -p '' ", &command]);
    line(&[b"else"]);
    line(&[b"\"$s\" -n ", &command, b" </dev/null"]);
    line(&[b"fi"]);
    Ok(SudoScript {
        script,
        done: format!("{done_word} {token}\n").into_bytes(),
    })
}

/// The script listing `folder` on the server as root, with `password` when the account's
/// sudo asks for one; its output, read by [`list_output`].
///
/// # Errors
///
/// [`Unquotable`] for a path that is empty or holds a control character, and for a password
/// holding a line end.
pub fn list_script(
    folder: &[u8],
    password: Option<&[u8]>,
    token: [u8; TOKEN_LEN],
    sudo: Sudo<'_>,
) -> Result<SudoScript, Unquotable> {
    let token = hex(&token);
    let folder = quote(folder)?;
    as_root(
        LIST,
        &[&folder, token.as_bytes()],
        password,
        &token,
        ("listed", sudo),
    )
}

/// The script deleting `target`, an absolute path on the server, as root, only while it is
/// still of `kind` and `inode`; with `password` when the account's sudo asks for one. Paths
/// are checked with [`deletable_as_root`] first: this script does not refuse them itself.
///
/// # Errors
///
/// As [`list_script`].
pub fn remove_script(
    target: &[u8],
    (kind, inode): (ItemKind, u64),
    password: Option<&[u8]>,
    token: [u8; TOKEN_LEN],
    sudo: Sudo<'_>,
) -> Result<SudoScript, Unquotable> {
    let token = hex(&token);
    let target = quote(target)?;
    let inode = inode.to_string();
    as_root(
        REMOVE,
        &[
            &target,
            kind_letter(kind).as_bytes(),
            inode.as_bytes(),
            token.as_bytes(),
            UID_ARGUMENT,
        ],
        password,
        &token,
        ("removed", sudo),
    )
}

/// The script giving `target`, an absolute path on the server, the permission bits `mode`
/// as root, with `password` when the account's sudo asks for one.
///
/// # Errors
///
/// As [`list_script`].
pub fn chmod_script(
    target: &[u8],
    mode: u32,
    password: Option<&[u8]>,
    token: [u8; TOKEN_LEN],
    sudo: Sudo<'_>,
) -> Result<SudoScript, Unquotable> {
    let token = hex(&token);
    let target = quote(target)?;
    // Octal digits only: the permission bits, set-user, set-group and sticky bits included.
    let mode = format!("{:o}", mode & 0o7777);
    as_root(
        CHMOD,
        &[&target, mode.as_bytes(), token.as_bytes(), UID_ARGUMENT],
        password,
        &token,
        ("changed", sudo),
    )
}

/// `kind` as `find -printf %y` names it; `D` for a device of either kind, `?` for what
/// `find` never names, which no entry then matches.
fn kind_letter(kind: ItemKind) -> &'static str {
    match kind {
        ItemKind::Directory => "d",
        ItemKind::File => "f",
        ItemKind::Link => "l",
        ItemKind::Other(Special::Pipe) => "p",
        ItemKind::Other(Special::Socket) => "s",
        ItemKind::Other(Special::Device) => "D",
        ItemKind::Other(Special::Unknown) => "?",
    }
}

/// An entry of a folder listed as root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListedEntry {
    /// What it is, as a listing over SFTP says it.
    pub item: RemoteItem,
    /// Its inode, which a delete checks again.
    pub inode: u64,
}

/// A folder listed as root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SudoListing {
    /// The folder, as `pwd -P` named it once entered.
    pub folder: Vec<u8>,
    /// Its entries, in the order `find` wrote them.
    pub entries: Vec<ListedEntry>,
    /// Names that are not one clean segment, left out: counted, never kept, so that the
    /// user can be told some entries are not shown.
    pub hidden_unsafe: usize,
}

/// The listing a list script's `output` brings, ended by the line `done`; `None` when it is
/// not, or a record is not whole.
#[must_use]
pub fn list_output(output: &[u8], done: &[u8]) -> Option<SudoListing> {
    let body = output.strip_suffix(done)?.strip_suffix(b"\0")?;
    let mut fields = body.split(|byte| *byte == 0);
    let folder = fields
        .next()
        .filter(|folder| folder.first() == Some(&b'/'))?;
    let fields: Vec<&[u8]> = fields.collect();
    let (records, rest) = fields.as_chunks::<FIELDS>();
    if !rest.is_empty() {
        return None;
    }
    // A name that is not one clean segment is left out, the rest of the listing kept, as
    // the C# `SudoDirectoryListing` skips it.
    let (records, unsafe_names): (Vec<_>, Vec<_>) = records
        .iter()
        .partition(|record| record.last().is_some_and(|name| is_child_name(name)));
    if !unsafe_names.is_empty() {
        // A warning naming the folder, as the C# `SftpBrowser.ListDirectoryAsync`: an entry
        // a listing hides may be what an administrator looks for. Server data: the count
        // only, never the names.
        log::warn!(
            "sudo listing of {:?} left out {} entry name(s) that are not one clean segment",
            display_bytes(folder),
            unsafe_names.len()
        );
    }
    let entries = records
        .into_iter()
        .map(listed_entry)
        .collect::<Option<Vec<_>>>()?;
    Some(SudoListing {
        folder: folder.to_vec(),
        entries,
        hidden_unsafe: unsafe_names.len(),
    })
}

/// One entry's record: kind, inode, mode, owner, group, size, time, name.
fn listed_entry(record: &[&[u8]; FIELDS]) -> Option<ListedEntry> {
    let [kind, inode, mode, owner, group, size, time, name] = record;
    if name.is_empty() || name.contains(&b'/') {
        return None;
    }
    let number = |text: &[u8]| std::str::from_utf8(text).ok()?.parse::<u64>().ok();
    let small = |text: &[u8]| std::str::from_utf8(text).ok()?.parse::<u32>().ok();
    let kind = match *kind {
        b"d" => ItemKind::Directory,
        b"f" => ItemKind::File,
        b"l" => ItemKind::Link,
        b"p" => ItemKind::Other(Special::Pipe),
        b"s" => ItemKind::Other(Special::Socket),
        b"b" | b"c" => ItemKind::Other(Special::Device),
        _ => ItemKind::Other(Special::Unknown),
    };
    let permissions = u32::from_str_radix(std::str::from_utf8(mode).ok()?, 8).ok()?;
    Some(ListedEntry {
        item: RemoteItem {
            name: name.to_vec(),
            kind,
            size: number(size),
            modified: modified(time),
            permissions: Some(permissions & 0o7777),
            owner: small(owner),
            owner_name: None,
            group: small(group),
        },
        inode: number(inode)?,
    })
}

/// A time as `find -printf %T@` writes it: seconds since 1970, a fraction after a dot.
fn modified(text: &[u8]) -> Option<SystemTime> {
    let text = std::str::from_utf8(text).ok()?;
    let (seconds, fraction) = text.split_once('.').unwrap_or((text, ""));
    let seconds = seconds.parse::<u64>().ok()?;
    let digits: String = fraction
        .chars()
        .chain(std::iter::repeat('0'))
        .take(9)
        .collect();
    let nanos = digits.parse::<u32>().ok()?;
    UNIX_EPOCH.checked_add(Duration::new(seconds, nanos))
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, UNIX_EPOCH};

    use super::{
        CHMOD, LIST, REMOVE, Undeletable, deletable_as_root, list_output, list_script,
        remove_script,
    };
    use crate::privileged::Sudo;
    use crate::{ItemKind, Special};

    #[test]
    fn protected_roots_home_folders_and_paths_that_are_not_plain_are_refused() {
        let refused = |path: &str| deletable_as_root(path.as_bytes(), Some(b"/srv/admin"));
        for path in [
            "/", "//", "/.", "/etc", "/etc/", "//etc/.", "/usr", "/var/", "/home",
        ] {
            assert_eq!(refused(path), Err(Undeletable::SystemFolder), "{path}");
        }
        for path in [
            "/home/user",
            "/home/user/",
            "/home//user/.",
            "/srv/admin",
            "/srv/admin/",
        ] {
            assert_eq!(refused(path), Err(Undeletable::HomeFolder), "{path}");
        }
        for path in ["etc", "home/user", "./x", ""] {
            assert_eq!(refused(path), Err(Undeletable::NotAbsolute), "{path}");
        }
        for path in ["/tmp/../etc", "/home/user/..", "/var/log/../../x"] {
            assert_eq!(refused(path), Err(Undeletable::Parent), "{path}");
        }
        assert_eq!(
            refused("/etc/nginx//sites/./old"),
            Ok(b"/etc/nginx/sites/old".to_vec())
        );
        assert_eq!(
            refused("/home/user/notes"),
            Ok(b"/home/user/notes".to_vec())
        );
        assert_eq!(refused("/srv/admin/old"), Ok(b"/srv/admin/old".to_vec()));
        assert_eq!(refused("/srv"), Err(Undeletable::SystemFolder));
        assert_eq!(
            deletable_as_root(b"/opt/app", None),
            Ok(b"/opt/app".to_vec()),
            "a folder under a protected root is not protected itself"
        );
    }

    #[test]
    fn what_runs_as_root_is_one_quoted_word_and_names_travel_as_arguments() {
        for root in [LIST, REMOVE, CHMOD] {
            assert!(!root.contains('\''), "one single-quoted word: {root}");
        }
        let name = b"/srv/it's $(reboot) `id`; rm -rf /";
        let script = remove_script(
            name,
            (ItemKind::Directory, 42),
            None,
            [0; 16],
            Sudo::Unchecked("/usr/bin/sudo"),
        )
        .expect("script");
        let text = String::from_utf8(script.script).expect("text");
        assert!(
            text.contains(" sh '/srv/it'\\''s $(reboot) `id`; rm -rf /' d 42 "),
            "{text}"
        );
        assert!(
            list_script(b"/srv/a\nb", None, [0; 16], Sudo::System).is_err(),
            "a line end in a path is refused"
        );
    }

    #[test]
    fn a_listing_is_read_from_nul_ended_records_and_a_partial_one_refused() {
        let done = b"listed 00\n";
        let mut output = b"/srv\0".to_vec();
        output.extend_from_slice(
            b"d\x0012\x00755\x000\x000\x004096\x001700000000.5000000000\x00logs\x00",
        );
        output
            .extend_from_slice(b"f\x0013\x004644\x001000\x0010\x005\x001700000001\x00a b.txt\x00");
        // Names that are not one clean segment: left out, the listing kept.
        output.extend_from_slice(b"f\x0015\x00644\x000\x000\x001\x001700000001\x00a\nb.txt\x00");
        output.extend_from_slice(b"f\x0016\x00644\x000\x000\x001\x001700000001\x00..\x00");
        output.extend_from_slice(b"f\x0017\x00644\x000\x000\x001\x001700000001\x00a\\b\x00");
        output.extend_from_slice(b"c\x0014\x00620\x000\x005\x000\x001700000002.25\x00tty\x00");
        output.extend_from_slice(done);
        let listing = list_output(&output, done).expect("listed");
        assert_eq!(listing.folder, b"/srv");
        let [logs, file, tty] = listing.entries.as_slice() else {
            panic!("{listing:?}");
        };
        assert_eq!(listing.hidden_unsafe, 3, "counted, so the user is told");
        assert_eq!(
            (logs.item.kind, logs.inode, logs.item.permissions),
            (ItemKind::Directory, 12, Some(0o755))
        );
        assert_eq!(
            logs.item.modified,
            Some(UNIX_EPOCH + Duration::from_millis(1_700_000_000_500))
        );
        assert_eq!(file.item.name, b"a b.txt", "a space in a name is kept");
        assert_eq!(
            (
                file.item.permissions,
                file.item.owner,
                file.item.group,
                file.item.size
            ),
            (Some(0o4644), Some(1000), Some(10), Some(5))
        );
        assert_eq!(tty.item.kind, ItemKind::Other(Special::Device));
        assert_eq!(
            list_output(b"/srv\0", b"")
                .map(|listing| (listing.entries.len(), listing.hidden_unsafe)),
            Some((0, 0)),
            "an empty folder"
        );
        let cut = &output[..output.len() - done.len() - 4];
        assert_eq!(list_output(cut, b""), None, "a record cut short");
        assert_eq!(
            list_output(&output[..output.len() - 1], done),
            None,
            "not done"
        );
        assert_eq!(list_output(b"srv\0listed 00\n", done), None, "not absolute");
    }

    /// What the delete and the permission change of this computer's `sh` do, as the root side runs
    /// them (the account's own uid standing for root's).
    #[cfg(unix)]
    mod run {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        use std::path::Path;
        use std::process::Output;

        use super::super::{CHMOD, MOUNT_POINT, REMOVE};
        use crate::privileged::harness::{TOKEN, my_uid, run_word};
        use crate::privileged::{CHANGED_DURING, HARD_LINK, NOT_A_FILE, PATH_LINK, SPECIAL_FILE};

        fn code(output: &Output) -> Option<u32> {
            output
                .status
                .code()
                .and_then(|code| u32::try_from(code).ok())
        }

        fn chmod(path: &Path, mode: &str, uid: u32) -> Output {
            run_word(
                "",
                CHMOD,
                &[path.to_str().expect("utf-8"), mode, TOKEN, &uid.to_string()],
                b"",
            )
        }

        fn remove(path: &Path, kind: &str, uid: u32) -> Output {
            let inode = std::fs::symlink_metadata(path).expect("there").ino();
            run_word(
                "",
                REMOVE,
                &[
                    path.to_str().expect("utf-8"),
                    kind,
                    &inode.to_string(),
                    TOKEN,
                    &uid.to_string(),
                ],
                b"",
            )
        }

        fn mode(path: &Path) -> u32 {
            std::fs::metadata(path).expect("there").permissions().mode() & 0o7777
        }

        fn leftovers(dir: &Path) -> bool {
            std::fs::read_dir(dir)
                .expect("listed")
                .flatten()
                .any(|entry| {
                    entry
                        .file_name()
                        .to_string_lossy()
                        .starts_with(".heimdall-")
                })
        }

        #[test]
        fn a_file_and_a_folder_are_changed_and_nothing_is_left() {
            let dir = tempfile::tempdir().expect("dir");
            let uid = my_uid(dir.path());
            let file = dir.path().join("f");
            std::fs::write(&file, b"x").expect("file");
            let out = chmod(&file, "640", uid);
            assert_eq!(code(&out), Some(0), "{out:?}");
            assert_eq!(out.stdout, format!("changed {TOKEN}\n").into_bytes());
            assert_eq!(mode(&file), 0o640);
            let folder = dir.path().join("d");
            std::fs::create_dir(&folder).expect("folder");
            let out = chmod(&folder, "4750", uid);
            assert_eq!(code(&out), Some(0), "{out:?}");
            assert_eq!(mode(&folder), 0o4750);
            assert!(!leftovers(dir.path()));
        }

        #[test]
        fn a_link_is_never_changed_nor_what_it_points_to() {
            let dir = tempfile::tempdir().expect("dir");
            let uid = my_uid(dir.path());
            let file = dir.path().join("f");
            std::fs::write(&file, b"x").expect("file");
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).expect("mode");
            let link = dir.path().join("l");
            std::os::unix::fs::symlink(&file, &link).expect("link");
            let out = chmod(&link, "777", uid);
            assert_eq!(code(&out), Some(NOT_A_FILE), "{out:?}");
            assert_eq!(mode(&file), 0o600);
            // A link to a folder too, and a folder reached through a link in a folder others
            // can write to.
            let folder = dir.path().join("d");
            std::fs::create_dir(&folder).expect("folder");
            let to_folder = dir.path().join("ld");
            std::os::unix::fs::symlink(&folder, &to_folder).expect("link");
            assert_eq!(code(&chmod(&to_folder, "777", uid)), Some(NOT_A_FILE));
            assert_ne!(mode(&folder), 0o777);
            std::fs::create_dir(dir.path().join("open")).expect("open");
            std::os::unix::fs::symlink(&folder, dir.path().join("open/l")).expect("link");
            std::fs::set_permissions(
                dir.path().join("open"),
                std::fs::Permissions::from_mode(0o777),
            )
            .expect("mode");
            let out = chmod(&dir.path().join("open/l/x"), "777", uid);
            assert_eq!(code(&out), Some(PATH_LINK), "{out:?}");
            assert!(!leftovers(dir.path()));
        }

        #[test]
        fn a_hard_link_in_a_folder_others_can_write_and_a_special_file_are_refused() {
            let dir = tempfile::tempdir().expect("dir");
            let uid = my_uid(dir.path());
            let open = dir.path().join("tmp");
            std::fs::create_dir(&open).expect("folder");
            let file = open.join("f");
            std::fs::write(&file, b"x").expect("file");
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).expect("mode");
            std::fs::hard_link(&file, open.join("second")).expect("hard link");
            // Like /tmp: others can write, and the sticky bit does not matter to the check.
            std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o1777)).expect("mode");
            let out = chmod(&file, "777", uid);
            assert_eq!(code(&out), Some(HARD_LINK), "{out:?}");
            assert_eq!(mode(&file), 0o600);
            // A closed folder keeps working with hard links, as the package files of /usr do.
            std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o755)).expect("mode");
            assert_eq!(code(&chmod(&file, "644", uid)), Some(0));
            assert_eq!(mode(&file), 0o644);
            // A socket is not a file.
            let socket = dir.path().join("sock");
            let _listener = std::os::unix::net::UnixListener::bind(&socket).expect("socket");
            assert_eq!(code(&chmod(&socket, "777", uid)), Some(SPECIAL_FILE));
            assert!(!leftovers(&open));
        }

        #[test]
        fn a_folder_swapped_before_it_is_entered_is_not_changed_nor_removed() {
            use crate::privileged::harness::swap_before_cd;
            let dir = tempfile::tempdir().expect("dir");
            let uid = my_uid(dir.path()).to_string();
            let real = dir.path().join("real");
            let other = dir.path().join("other");
            for folder in [&real, &other] {
                std::fs::create_dir(folder).expect("folder");
                std::fs::write(folder.join("f"), b"x").expect("file");
                std::fs::set_permissions(folder.join("f"), std::fs::Permissions::from_mode(0o600))
                    .expect("mode");
            }
            let swap = swap_before_cd("real", other.to_str().expect("utf-8"));
            let target = real.join("f");
            let out = run_word(
                &swap,
                CHMOD,
                &[target.to_str().expect("utf-8"), "777", TOKEN, &uid],
                b"",
            );
            assert_eq!(code(&out), Some(CHANGED_DURING), "{out:?}");
            assert_eq!(mode(&other.join("f")), 0o600);
            // Put the folder back, for the delete to be swapped in its turn.
            std::fs::remove_file(&real).expect("link removed");
            std::fs::rename(dir.path().join("real.gone"), &real).expect("restored");
            let inode = std::fs::metadata(&target).expect("there").ino().to_string();
            let out = run_word(
                &swap,
                REMOVE,
                &[target.to_str().expect("utf-8"), "f", &inode, TOKEN, &uid],
                b"",
            );
            assert_eq!(code(&out), Some(CHANGED_DURING), "{out:?}");
            assert!(other.join("f").exists());
        }

        /// Whether this computer mounts something of its own at `mount`, below `parent`.
        fn is_mounted(mount: &str, parent: &str) -> bool {
            match (
                std::fs::symlink_metadata(mount),
                std::fs::symlink_metadata(parent),
            ) {
                (Ok(inside), Ok(outside)) => inside.is_dir() && inside.dev() != outside.dev(),
                _ => false,
            }
        }

        #[test]
        fn a_mount_point_is_refused_before_anything_is_removed() {
            // /proc is a mount of its own wherever Linux runs; the script stops before it
            // removes, and it could not remove it as an account anyway: the status is the proof.
            let mounts: Vec<&str> = [("/dev/shm", "/dev"), ("/proc", "/"), ("/sys", "/")]
                .into_iter()
                .filter(|(mount, parent)| is_mounted(mount, parent))
                .map(|(mount, _)| mount)
                .collect();
            if mounts.is_empty() {
                assert!(
                    !Path::new("/proc/self").exists(),
                    "/proc is there and is no mount: the check cannot tell a mount point"
                );
                eprintln!("skipped: no mount point on this computer (no /proc)");
                return;
            }
            for mount in mounts {
                let out = remove(Path::new(mount), "d", 99999);
                assert_eq!(code(&out), Some(MOUNT_POINT), "{mount}: {out:?}");
                assert!(Path::new(mount).exists());
            }
        }

        /// A folder that holds a mount, found by the walk of `find` over what would be removed:
        /// `/sys/fs` holds the cgroup file system where there is one.
        #[test]
        fn a_folder_holding_a_mount_is_refused_before_anything_is_removed() {
            if !is_mounted("/sys/fs/cgroup", "/sys/fs") || is_mounted("/sys/fs", "/sys") {
                eprintln!("skipped: /sys/fs holds no mount of its own on this computer");
                return;
            }
            let out = remove(Path::new("/sys/fs"), "d", 99999);
            assert_eq!(code(&out), Some(MOUNT_POINT), "{out:?}");
            assert!(Path::new("/sys/fs/cgroup").exists());
        }

        /// A signal ends the permission change after its cleanup: nothing runs from `/`.
        #[test]
        fn a_signal_ends_the_permission_change_without_going_on() {
            let dir = tempfile::tempdir().expect("dir");
            let uid = my_uid(dir.path());
            let file = dir.path().join("f");
            std::fs::write(&file, b"x").expect("file");
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).expect("mode");
            let shim = "ln() { command ln \"$@\"; case \"$*\" in *../*) kill -TERM $$;; esac; }; ";
            let out = run_word(
                shim,
                CHMOD,
                &[
                    file.to_str().expect("utf-8"),
                    "777",
                    TOKEN,
                    &uid.to_string(),
                ],
                b"",
            );
            assert_eq!(out.status.code(), Some(129), "{out:?}");
            assert_eq!(mode(&file), 0o600);
            assert!(!leftovers(dir.path()));
        }

        /// A server whose `ln -P -T` fails (no hard links, a minimal `ln`) is a tooling refusal,
        /// not a link refused.
        #[test]
        fn a_server_without_hard_links_stops_the_permission_change_with_tooling() {
            let dir = tempfile::tempdir().expect("dir");
            let uid = my_uid(dir.path());
            let file = dir.path().join("f");
            std::fs::write(&file, b"x").expect("file");
            let out = run_word(
                "ln() { return 1; }; ",
                CHMOD,
                &[
                    file.to_str().expect("utf-8"),
                    "777",
                    TOKEN,
                    &uid.to_string(),
                ],
                b"",
            );
            assert_eq!(out.status.code(), Some(77), "{out:?}");
            assert!(!leftovers(dir.path()));
        }

        #[test]
        fn an_entry_is_removed_from_the_folder_held_and_a_link_on_the_way_is_checked() {
            let dir = tempfile::tempdir().expect("dir");
            let uid = my_uid(dir.path());
            let folder = dir.path().join("old");
            std::fs::create_dir_all(folder.join("deep")).expect("folder");
            std::fs::write(folder.join("deep/f"), b"x").expect("file");
            let out = remove(&folder, "d", uid);
            assert_eq!(code(&out), Some(0), "{out:?}");
            assert_eq!(out.stdout, format!("removed {TOKEN}\n").into_bytes());
            assert!(!folder.exists());

            // Through a link in a folder others can write to: refused, nothing removed.
            let real = dir.path().join("real");
            std::fs::create_dir(&real).expect("real");
            std::fs::write(real.join("f"), b"x").expect("file");
            let open = dir.path().join("open");
            std::fs::create_dir(&open).expect("open");
            std::os::unix::fs::symlink(&real, open.join("l")).expect("link");
            std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o777)).expect("mode");
            let inode = std::fs::metadata(real.join("f"))
                .expect("there")
                .ino()
                .to_string();
            let out = run_word(
                "",
                REMOVE,
                &[
                    open.join("l/f").to_str().expect("utf-8"),
                    "f",
                    &inode,
                    TOKEN,
                    &uid.to_string(),
                ],
                b"",
            );
            assert_eq!(code(&out), Some(PATH_LINK), "{out:?}");
            assert!(real.join("f").exists());
        }
    }
}
