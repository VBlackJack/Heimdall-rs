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

//! The script that replaces a file with sudo, as the C# Heimdall's privileged transfer,
//! for a file the account cannot write itself.
//!
//! It is written for a POSIX `sh` reading it on its input (`sh -s`), and holds everything:
//! the password and the content travel inside the script, never on a command line, in an
//! environment variable or in a here-document a shell could spool to disk; nothing follows
//! the script on the input, which `dash` reads ahead.
//!
//! - **sudo is the system's**: found on a fixed `PATH`, set-user-id and owned by root, or
//!   the script stops ([`UNTRUSTED_SUDO`]).
//! - **The password is tried once, alone**: `sudo -n` first, for an account without one;
//!   else the password, one line, with nothing after it. Then the content goes to a `sudo
//!   -k -S` that reads exactly that line again. A wrong password is one failed attempt,
//!   never the file's lines read as more (the C#'s `sudo -S` did, which can lock an account).
//! - **The folders on the way are checked, one at a time** (the C# `HeldParentWalk`): the root
//!   side walks from `/`, reads each name without following it, follows a symbolic link only
//!   when the link and the folder holding it are root's or the account's own and that folder
//!   cannot be written by group or others ([`PATH_LINK`]), enters a folder with `cd -P` and
//!   compares it with what it read before ([`CHANGED_DURING`]: a folder swapped for a link in
//!   between). It then acts on `./name` of the folder it holds, never on a path again, and
//!   refuses a file with another hard link in a folder others can write to ([`HARD_LINK`]).
//! - **sudo speaks English**: `LC_ALL=C` is set before sudo runs, so that its messages, which
//!   the application reads, are the ones it knows.
//! - **Nothing is replaced but the file opened**: the root side refuses a link or anything
//!   but a regular file ([`NOT_A_FILE`], [`SPECIAL_FILE`]), and a file whose content is no
//!   longer the one opened (its SHA-256, checked before writing and again just before the
//!   rename): [`CHANGED`].
//! - **The file keeps what it was**: owner, group, mode and extended attributes (ACLs,
//!   `SELinux` context, capabilities) copied from the file replaced, in a folder of root's own
//!   beside it, then renamed over it in one step. Unlike the C#, its modification time is the
//!   time of the save, so the change can be seen.
//!
//! It needs the coreutils behaviour of GNU, as the C#'s does, but checks the behaviour of the
//! tools it uses and not the name (the C# tests for the GNU banner): uutils, the default
//! coreutils of Ubuntu 25.10 and later, passes, and a tool that really lacks an option
//! (`BusyBox`) stops it ([`TOOLING`]) before anything is written. The delete of
//! [`crate::privileged_mode`] is not so relaxed: it still requires GNU `rm`.
//! After the attributes are copied, the `SELinux` context and the ACLs of the payload are
//! compared with the original's, when the server has them, and a difference is [`METADATA`]. Success is the line [`SudoScript::done`] and nothing else, which the script as
//! written never holds.

use std::fmt::Write as _;

use crate::server_copy::{TOKEN_LEN, Unquotable, quote};

/// Exit status: the entry is not there, is a link itself, or is not a regular file (a folder
/// for a read or a replace).
pub const NOT_A_FILE: u32 = 73;
/// Exit status: the metadata of the file replaced could not be kept; nothing was replaced.
pub const METADATA: u32 = 76;
/// Exit status: the server lacks a tool of GNU coreutils the script needs.
pub const TOOLING: u32 = 77;
/// Exit status: the `sudo` found is not the system's: not set-user-id root.
pub const UNTRUSTED_SUDO: u32 = 79;
/// Exit status: sudo refused the password, or wants a terminal; its error stream says which.
pub const AUTHENTICATION: u32 = 80;
/// Exit status: the file's content is no longer the one opened; it was left as it is.
pub const CHANGED: u32 = 81;
/// Exit status: sudo wants a password and none was given.
pub const PASSWORD_NEEDED: u32 = 82;
/// Exit status: a symbolic link on the way to the entry is not trusted: it is not owned by root
/// or by the account, or the folder holding it can be written by others. Nothing was touched.
pub const PATH_LINK: u32 = 83;
/// Exit status: the file has another hard link, in a folder others can write to.
pub const HARD_LINK: u32 = 84;
/// Exit status: the entry is a special file (pipe, socket, device), which is not read, replaced
/// or changed.
pub const SPECIAL_FILE: u32 = 85;
/// Exit status: the entry is a mount point (or holds one), which a delete refuses.
pub const MOUNT_POINT: u32 = 86;
/// Exit status: a folder or the entry was swapped while the script worked on it (the folder
/// reached is not the one checked a moment before); nothing was changed through it.
pub const CHANGED_DURING: u32 = 87;
/// Exit status: the content that reached the server is not the length sent (incomplete, or
/// with extra data such as a password line sudo did not read); the file was left as it is.
pub const LENGTH_MISMATCH: u32 = 88;
/// Exit status: the server would not link the entry for the check (an immutable file, too many
/// links), a refusal the probe of `ln` cannot see; nothing was touched.
pub const PIN_FAILED: u32 = 89;

/// The `PATH` the script runs with: the system's own folders only.
const SYSTEM_PATH: &str = "/usr/sbin:/usr/bin:/sbin:/bin";

/// Bytes of the content's base64 written on one line of the script.
const LINE: usize = 64 * 1024;

/// Which `sudo` the script runs.
#[derive(Debug, Clone, Copy)]
pub enum Sudo<'a> {
    /// The system's, checked: set-user-id and owned by root.
    System,
    /// This program, unchecked: a stand-in for tests.
    #[doc(hidden)]
    Unchecked(&'a str),
}

/// A sudo script, and the line it writes once done.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SudoScript {
    /// The script, for `sh -s` on its input.
    pub script: Vec<u8>,
    /// The output of a finished replace, exactly.
    pub done: Vec<u8>,
}

/// Defines the `fail` helper of the scripts below and probes `stat`, which both use, by what
/// it does and not by what it calls itself. The GNU banner is no test of the tools used by
/// the read and the replace: uutils (the default coreutils of Ubuntu 25.10 and later) answers
/// the same on each option probed here and says `uutils` instead. A tool that lacks an option, or reads it differently, fails the probe
/// ([`TOOLING`]) before anything is written.
macro_rules! probe_head {
    () => {
        concat!(
            "fail() { echo \"unusable: $1\" >&2; exit 77; }; ",
            "case \"$(stat -c \"%u:%g %a %s\" -- / 2>/dev/null)\" in ",
            "[0-9]*:[0-9]*\\ [0-7]*\\ [0-9]*) ;; *) fail \"stat -c\";; esac; ",
            "[ \"$(stat -Lc %F -- / 2>/dev/null)\" = directory ] || fail \"stat -L\"; ",
        )
    };
}

/// Probes, in the work folder, what only the read needs: hard links and `base64`.
macro_rules! probe_work_read {
    () => {
        concat!(
            "printf x > probe-a; ",
            "ln -P -T -- probe-a probe-c 2>/dev/null || fail \"ln -P\"; ",
            "[ \"$(printf f | base64 2>/dev/null)\" = \"Zg==\" ] || fail base64; ",
            "rm -f -- probe-a probe-b probe-c probe-d; ",
        )
    };
}

/// Probes, in the work folder, what the replace needs (and leaves it empty): hard links, the attributes-only copy,
/// the rename of a file over another, a flush of one file system, and `sha256sum`.
///
/// A `sync` without `-f` (coreutils before 8.24) is replaced by a function of the same name
/// that flushes the payload with `dd` and leaves the folder unflushed: on those servers, a
/// crash just after a save may bring the old file back. A `sync` whose help names
/// `--file-system` and that fails is a real failure, not an old tool.
macro_rules! probe_work_replace {
    () => {
        concat!(
            "printf x > probe-a; chmod 640 probe-a; : > probe-b; printf y > probe-d; ",
            "ln -P -T -- probe-a probe-c 2>/dev/null || fail \"ln -P\"; ",
            "mv -fT -- probe-c probe-d 2>/dev/null || fail \"mv -T\"; ",
            "if ! sync -f probe-d 2>/dev/null; then ",
            "case \"$(sync --help 2>/dev/null)\" in *--file-system*) fail \"sync -f\";; esac; ",
            "command -v dd >/dev/null 2>&1 || fail dd; ",
            "sync() { case \"$2\" in payload) dd if=/dev/null of=payload conv=notrunc,fsync 2>/dev/null ",
            "|| { echo \"flush failed: dd\" >&2; return 1; };; esac; }; fi; ",
            "cp --attributes-only --preserve=mode,ownership,xattr -- probe-a probe-b 2>/dev/null ",
            "&& [ \"$(stat -c %a -- probe-b)\" = 640 ] && [ \"$(stat -c %s -- probe-b)\" = 0 ] ",
            "|| fail \"cp --attributes-only\"; ",
            "[ \"$(printf abc | sha256sum | cut -d \" \" -f 1)\" = ",
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad ] || fail sha256sum; ",
            "rm -f -- probe-a probe-b probe-c probe-d; ",
        )
    };
}

/// Probes `stat`'s `%F`, `%d:%i` and `%h` on `/`, which the walk of `walk_to_parent!` reads. They
/// belong to the same behaviour probe as `probe_head!`, and not to a GNU banner: a `stat`
/// that reads them differently (a minimal `BusyBox` build) stops the script with [`TOOLING`] before
/// the folder is walked.
macro_rules! probe_walk {
    () => {
        concat!(
            "case \"$(stat -c \"%u %a %d:%i %h %F\" -- / 2>/dev/null)\" in ",
            "[0-9]*\\ [0-7]*\\ [0-9]*:[0-9]*\\ [0-9]*\\ directory) ;; *) fail \"stat -c %F\";; esac; ",
        )
    };
}

/// The walk to the folder holding the entry, shared by the read, the replace, the permission
/// change and the delete (the C# `HeldParentWalk`). It needs `target` (an absolute path), `uid`
/// (the account that called sudo) and `fail`, and ends with the shell inside the folder, held:
/// what follows acts on `./name` of that folder and never on a path again.
///
/// From `/`, one name at a time: the name is read without following it (`stat -c`), a symbolic
/// link is followed only when the link is owned by root or the account and the folder holding it
/// too and grants no write to group or others ([`PATH_LINK`] otherwise, 40 links at most), and
/// a folder is entered with `cd -P`, then compared with what was read before the `cd`: a folder
/// swapped for a link or another folder in between (the sticky `/tmp` attack) is
/// [`CHANGED_DURING`]. A folder on another device after the `cd` (an automount) is accepted
/// only when its `..` is the folder held before (the C# `HeldParentWalk`). A name that is
/// missing or is not a folder is [`NOT_A_FOLDER`](crate::privileged_mode::NOT_A_FOLDER).
/// `SUDO_UID`, when sudo sets it, is the account; else the uid given.
macro_rules! walk_to_parent {
    () => {
        concat!(
            "open_folder() { case \"$1\" in 0|\"$uid\"|\"$3\") ;; *) return 0;; esac; ",
            "case \"$2\" in [0-7][0-7][0-7]|[0-7][0-7][0-7][0-7]) ;; *) return 0;; esac; ",
            "return $(( (0$2 & 022) == 0 )); }; ",
            "uid=${SUDO_UID:-$uid}; me=$(id -u); case \"$uid\" in \"\"|*[!0-9]*) fail uid;; esac; ",
            "case \"$target\" in /*) ;; *) exit 73;; esac; ",
            "name=${target##*/}; case \"$name\" in \"\"|.|..) exit 73;; esac; ",
            "dir=${target%/*}; rest=${dir#/}; hops=0; cd /; ",
            "set -f; IFS=/; set -- $rest; unset IFS; set +f; ",
            "while [ $# -gt 0 ]; do c=$1; shift; ",
            "case \"$c\" in \"\"|.) continue;; esac; ",
            "[ -e \"./$c\" ] || [ -L \"./$c\" ] || exit 74; ",
            "before=$(stat -c %d:%i -- . 2>/dev/null) || exit 87; ",
            "info=$(stat -c \"%u %a %d:%i %F\" -- \"./$c\" 2>/dev/null) || exit 87; ",
            "o=${info%% *}; r=${info#* }; r=${r#* }; i=${r%% *}; k=${r#* }; ",
            "case \"$k\" in ",
            "\"symbolic link\") hops=$((hops + 1)); [ \"$hops\" -le 40 ] || exit 83; ",
            "f=$(stat -c \"%u %a\" -- . 2>/dev/null) || exit 87; ",
            "case \"$o\" in 0|\"$uid\") ;; *) exit 83;; esac; ",
            "if open_folder \"${f%% *}\" \"${f#* }\" \"\"; then exit 83; fi; ",
            "t=$(readlink -- \"./$c\" 2>/dev/null && echo .) || exit 87; t=${t%?.}; ",
            "case \"$t\" in /*) cd /;; esac; ",
            "set -f; IFS=/; set -- $t \"$@\"; unset IFS; set +f; continue;; ",
            "directory) cd -P -- \"./$c\" 2>/dev/null || exit 87; ",
            "now=$(stat -c %d:%i -- . 2>/dev/null) || exit 87; ",
            "if [ \"$now\" = \"$i\" ]; then :; ",
            "elif [ \"${now%%:*}\" = \"${i%%:*}\" ]; then exit 87; ",
            "else [ \"$(stat -c %d:%i -- .. 2>/dev/null)\" = \"$before\" ] || exit 87; ",
            // The name beside it must be that folder too: a link put in place of a mount
            // point answers with its own inode.
            "case \"$c\" in ..) ;; *) [ \"$(stat -c %d:%i -- \"../$c\" 2>/dev/null)\" = \"$now\" ] || exit 87;; esac; fi;; ",
            "*) exit 74;; esac; done; ",
        )
    };
}

/// What the held folder and the entry named `name` in it are, read without following the entry:
/// `held` the folder's device and inode, `fo` its owner and mode, `eo` the entry's owner, `ei` its
/// device and inode, `eh` its link count and `ek` its kind as `stat -c %F` says it. An entry that
/// is not there ends the script with the status given.
macro_rules! entry_stat {
    ($missing:literal) => {
        concat!(
            "held=$(stat -c %d:%i -- . 2>/dev/null) || exit 87; ",
            "fo=$(stat -c \"%u %a\" -- . 2>/dev/null) || exit 87; ",
            "info=$(stat -c \"%u %d:%i %h %F\" -- \"./$name\" 2>/dev/null) || exit ",
            $missing,
            "; ",
            "eo=${info%% *}; r=${info#* }; ei=${r%% *}; r=${r#* }; eh=${r%% *}; ek=${r#* }; ",
        )
    };
}

/// A read, a replace and a permission change on a file go no further for a link or a folder
/// ([`NOT_A_FILE`]), a special file ([`SPECIAL_FILE`]), or a file with another hard link in a
/// folder others can write to ([`HARD_LINK`], by the count read before the file is linked again).
macro_rules! regular_file_only {
    () => {
        concat!(
            "case \"$ek\" in \"regular file\"|\"regular empty file\") ;; ",
            "\"symbolic link\"|directory) exit 73;; *) exit 85;; esac; ",
            "if [ \"$eh\" -gt 1 ] && open_folder \"${fo%% *}\" \"${fo#* }\" \"$eo\"; then exit 84; fi; ",
        )
    };
}

/// The cleanup of a script that makes a folder of its own beside the entry. It removes by relative
/// name only, in the folder of its own while that is entered, and then from the held folder, after
/// checking that it is still the one held: never by a path that could lead elsewhere. A signal
/// only exits (129): the cleanup then runs as the exit trap and the script goes no further, and
/// a second signal cannot cut the cleanup short.
macro_rules! cleanup_fn {
    () => {
        concat!(
            "cleanup() { trap \"\" HUP INT TERM; [ -z \"$entered\" ] || rm -f -- original payload source probe-a probe-b probe-c probe-d || :; ",
            "if [ -n \"$work\" ]; then w=$work; work=; ",
            "if [ -n \"$entered\" ]; then entered=; cd -P .. 2>/dev/null || cd /; fi; ",
            "if [ \"$(stat -c %d:%i -- . 2>/dev/null)\" = \"$held\" ]; then ",
            "rm -f -- \"./$w/original\" \"./$w/payload\" \"./$w/source\" || :; ",
            "rmdir -- \"./$w\" 2>/dev/null || :; fi; fi; cd /; }; ",
            "trap cleanup EXIT; trap \"exit 129\" HUP INT TERM PIPE; ",
        )
    };
}

/// The folder of the script's own, made in the held folder and trusted only once entered and
/// checked: owned by the running account, closed to group and others, inside the held folder.
/// Only then are `entered` and `work` set, so that the cleanup removes nothing before. A folder
/// that fails the checks is left, empty, rather than risk removing one that is not ours.
macro_rules! enter_work_folder {
    ($tag:literal) => {
        concat!(
            "made=$(mktemp -d -- \"./.heimdall-",
            $tag,
            ".XXXXXXXXXX\"); ",
            "cd -P -- \"$made\" || exit 87; ",
            "wi=$(stat -c \"%u %a\" -- . 2>/dev/null) || exit 87; ",
            "case \"${wi#* }\" in [0-7][0-7][0-7]|[0-7][0-7][0-7][0-7]) ;; *) exit 87;; esac; ",
            "[ \"${wi%% *}\" = \"$me\" ] && [ $((0${wi#* } & 022)) -eq 0 ] || exit 87; ",
            "[ \"$(stat -c %d:%i -- .. 2>/dev/null)\" = \"$held\" ] || exit 87; ",
            "work=${made#./}; entered=1; ",
        )
    };
}

/// What a script that made a folder of its own does last: leave it from the held folder, checked,
/// and remove it. The flag that arms the removal of relative names is cleared first.
macro_rules! leave_work_folder {
    () => {
        concat!(
            "trap \"\" HUP INT TERM; entered=; w=$work; work=; ",
            "cd -P .. 2>/dev/null && [ \"$(stat -c %d:%i -- . 2>/dev/null)\" = \"$held\" ] ",
            "&& rmdir -- \"./$w\" 2>/dev/null || :; cd /; trap - EXIT HUP INT TERM; ",
        )
    };
}

/// The entry held by a link of its own in the work folder, named `$file`, never followed: it must
/// still be the file read a moment before (same device and inode), and not have gained a hard
/// link in a folder others can write to meanwhile (its own link counts for one).
macro_rules! pin_entry {
    ($file:literal) => {
        concat!(
            "ln -P -T -- \"../$name\" ",
            $file,
            " 2>/dev/null || exit 89; ",
            "if [ -L ",
            $file,
            " ]; then exit 87; fi; [ -f ",
            $file,
            " ] || exit 87; ",
            "pin=$(stat -c \"%d:%i %h\" -- ",
            $file,
            " 2>/dev/null) || exit 87; ",
            "[ \"${pin%% *}\" = \"$ei\" ] || exit 87; ",
            "if [ \"${pin#* }\" -gt 2 ] && open_folder \"${fo%% *}\" \"${fo#* }\" \"$eo\"; then exit 84; fi; ",
        )
    };
}

/// Probes, in the work folder, the hard link of the permission change, which a server without
/// `ln -P -T` (`BusyBox`, a file system with no hard links) must stop with [`TOOLING`], and not
/// have read as a link refused.
macro_rules! probe_work_ln {
    () => {
        concat!(
            "printf x > probe-a; ",
            "ln -P -T -- probe-a probe-c 2>/dev/null || fail \"ln -P\"; ",
            "rm -f -- probe-a probe-b probe-c probe-d; ",
        )
    };
}

pub(crate) use {
    cleanup_fn, enter_work_folder, entry_stat, leave_work_folder, pin_entry, probe_head,
    probe_walk, probe_work_ln, regular_file_only, walk_to_parent,
};

/// The probe of `stat` on its own, for the tests.
#[cfg(all(test, unix))]
const PROBE_HEAD: &str = probe_head!();
/// The probes run in the work folder by the replace, for the tests.
#[cfg(all(test, unix))]
const PROBE_WORK_REPLACE: &str = probe_work_replace!();

/// What the root side runs: `$1` the file, `$2` the SHA-256 its content must still have,
/// `$3` the token to say done with, `$4` the account's uid; the new content on its input.
/// Single quotes never appear in it: it is given whole as one quoted word.
///
/// The folder holding the file is reached by [`walk_to_parent`] and held; the file is then
/// read as `./name` from it, pinned by a link of its own in a folder made beside it, and the
/// payload is renamed over `./name` from that same held folder, never by a path again.
pub(crate) const REPLACE: &str = concat!(
    "set -eu; umask 077; LC_ALL=C; export LC_ALL; target=$1; expected=$2; token=$3; uid=$4; len=$5; held=; work=; entered=; ",
    "for t in stat cp sync mv ln mktemp chmod chown rm rmdir sha256sum cut cat readlink id; do ",
    "command -v \"$t\" >/dev/null 2>&1 || { echo \"missing: $t\" >&2; exit 77; }; done; ",
    probe_head!(),
    probe_walk!(),
    "case \"$len\" in \"\"|*[!0-9]*) fail len;; esac; ",
    walk_to_parent!(),
    entry_stat!(73),
    regular_file_only!(),
    cleanup_fn!(),
    enter_work_folder!("write"),
    probe_work_replace!(),
    pin_entry!("original"),
    "[ \"$(sha256sum < original | cut -d \" \" -f 1)\" = \"$expected\" ] || exit 81; ",
    "owner=$(stat -c %u:%g -- original); mode=$(stat -c %a -- original); ",
    // Exactly the content: sudo that does not read the password line leaves it at the head of
    // the input (the C# fix of v2026.111201), and a cut input is no content either.
    "cat > payload; size=$(stat -c %s -- payload); [ \"$size\" = \"$len\" ] || exit 88; ",
    "chown -- \"$owner\" payload; chmod -- \"$mode\" payload; ",
    "cp --attributes-only --preserve=mode,ownership,xattr -- original payload || exit 76; ",
    "[ \"$(stat -c %s -- payload)\" = \"$size\" ] || exit 76; ",
    "if command -v selinuxenabled >/dev/null 2>&1 && selinuxenabled 2>/dev/null; then ",
    "label=$(stat -c %C -- original); case \"$label\" in \"\"|\"?\") exit 76;; esac; ",
    "[ \"$label\" = \"$(stat -c %C -- payload)\" ] || exit 76; fi; ",
    "if command -v getfacl >/dev/null 2>&1; then ",
    "[ \"$(getfacl -cp -- original 2>/dev/null)\" = \"$(getfacl -cp -- payload 2>/dev/null)\" ] || exit 76; fi; ",
    // Renamed from inside the work folder (the C# `mv -fT -- payload "$target"`): the folder
    // above is the one held, the name in it is still the file opened (by inode, without opening
    // it: a pipe put there would hang), and the content held is still the one expected.
    "sync -f payload; ",
    "[ \"$(stat -c %d:%i -- .. 2>/dev/null)\" = \"$held\" ] || exit 87; ",
    "[ \"$(stat -c %d:%i -- \"../$name\" 2>/dev/null)\" = \"$ei\" ] || exit 87; ",
    "[ \"$(sha256sum < original | cut -d \" \" -f 1)\" = \"$expected\" ] || exit 81; ",
    "mv -fT -- payload \"../$name\"; rm -f -- original; sync -f ..; ",
    leave_work_folder!(),
    "printf \"saved %s\\n\" \"$token\"",
);

/// The script replacing `target`, an absolute path on the server, with `content`, only while
/// its content still has the SHA-256 `expected`; with `password` when the account's sudo
/// asks for one. `token`, random for each save, marks success.
///
/// # Errors
///
/// [`Unquotable`] for a path that is empty or holds a control character, and for a password
/// holding a line end, which sudo would read as two.
pub fn replace_script(
    target: &[u8],
    content: &[u8],
    expected: &[u8; 32],
    password: Option<&[u8]>,
    token: [u8; TOKEN_LEN],
    sudo: Sudo<'_>,
) -> Result<SudoScript, Unquotable> {
    let target = quote(target)?;
    let token = hex(&token);
    let mut script = prelude(password, sudo)?;
    let mut line = |text: &[u8]| {
        script.extend_from_slice(text);
        script.push(b'\n');
    };
    // The content, decoded by the server from lines of base64.
    line(b"content() {");
    let encoded = base64(content);
    for chunk in encoded.as_bytes().chunks(LINE) {
        line(&[b"printf %s '", chunk, b"'"].concat());
    }
    line(b"}");
    let replace = [
        b"-- sh -c '",
        REPLACE.as_bytes(),
        b"' sh ",
        target.as_slice(),
        format!(" {} {token} \"$uid\" {}", hex(expected), content.len()).as_bytes(),
    ]
    .concat();
    line(b"if [ \"$m\" = S ]; then");
    line(
        &[
            b"{ printf '%s\\n' \"$pw\"; content | base64 -d; } | \"$s\" -S -k -p '' ",
            replace.as_slice(),
        ]
        .concat(),
    );
    line(b"else");
    line(&[b"content | base64 -d | \"$s\" -n ", replace.as_slice()].concat());
    line(b"fi");
    Ok(SudoScript {
        script,
        done: format!("saved {token}\n").into_bytes(),
    })
}

/// The start of every sudo script: the system's `PATH` and sudo, then sudo asked without a
/// password, else with `password` alone, once; `m` says how it answered (`n` or `S`).
pub(crate) fn prelude(password: Option<&[u8]>, sudo: Sudo<'_>) -> Result<Vec<u8>, Unquotable> {
    if password.is_some_and(|password| password.contains(&b'\n') || password.contains(&b'\r')) {
        return Err(Unquotable::Control);
    }
    let mut script = Vec::new();
    let mut line = |text: &[u8]| {
        script.extend_from_slice(text);
        script.push(b'\n');
    };
    // English from sudo itself: its messages are read by `sudo_error`, and a server in another
    // language says "Désolé, essayez de nouveau" (the C# forces the locale the same way).
    line(b"LC_ALL=C; export LC_ALL");
    line(format!("PATH={SYSTEM_PATH}; export PATH").as_bytes());
    // The account that called sudo, for the walk of the root side: a link of its own is trusted.
    line(format!("uid=$(id -u) || exit {TOOLING}").as_bytes());
    match sudo {
        Sudo::System => {
            line(format!("s=$(command -v sudo) || exit {UNTRUSTED_SUDO}").as_bytes());
            line(
                format!(
                    "[ -u \"$s\" ] && [ \"$(stat -c %u -- \"$s\")\" = 0 ] || exit {UNTRUSTED_SUDO}"
                )
                .as_bytes(),
            );
        }
        Sudo::Unchecked(path) => {
            let path = quote(path.as_bytes())?;
            line(&[b"s=", path.as_slice()].concat());
        }
    }
    match password {
        Some(password) => {
            line(format!("pw=$(printf %s '{}' | base64 -d)", base64(password)).as_bytes());
        }
        None => line(b"pw="),
    }
    // Without a password first; else the password alone, one line, nothing after it.
    line(b"if \"$s\" -n true </dev/null 2>/dev/null; then m=n");
    line(format!("elif [ -z \"$pw\" ]; then exit {PASSWORD_NEEDED}").as_bytes());
    line(
        format!("elif printf '%s\\n' \"$pw\" | \"$s\" -S -k -p '' true; then m=S; else exit {AUTHENTICATION}; fi")
            .as_bytes(),
    );
    Ok(script)
}

/// What the root side runs to read: `$1` the file, `$2` the most bytes it may hold, `$3` the
/// token to say done with, `$4` the account's uid. The folder holding the file is reached by
/// `walk_to_parent!` and held; the file is then held open by a link of its own, never followed,
/// so what is read is the file found, all of it, whatever is renamed meanwhile.
pub(crate) const READ: &str = concat!(
    "set -eu; umask 077; LC_ALL=C; export LC_ALL; target=$1; cap=$2; token=$3; uid=$4; held=; work=; entered=; ",
    "for t in stat ln mktemp rm rmdir base64 readlink id; do ",
    "command -v \"$t\" >/dev/null 2>&1 || { echo \"missing: $t\" >&2; exit 77; }; done; ",
    probe_head!(),
    probe_walk!(),
    walk_to_parent!(),
    entry_stat!(73),
    regular_file_only!(),
    cleanup_fn!(),
    enter_work_folder!("read"),
    probe_work_read!(),
    pin_entry!("source"),
    "exec 3< source; rm -f -- source; ",
    "[ \"$(stat -Lc %s /proc/self/fd/3)\" -le \"$cap\" ] || exit 75; ",
    "base64 <&3; exec 3<&-; ",
    leave_work_folder!(),
    "printf \"read %s\\n\" \"$token\"",
);

/// Exit status: the file is larger than what is read.
pub const TOO_LARGE: u32 = 75;

/// The script reading `target`, an absolute path on the server, of `cap` bytes at most, with
/// `password` when the account's sudo asks for one; its output is the content in base64,
/// then the line [`SudoScript::done`], which [`read_output`] takes apart.
///
/// # Errors
///
/// As [`replace_script`].
pub fn read_script(
    target: &[u8],
    cap: u64,
    password: Option<&[u8]>,
    token: [u8; TOKEN_LEN],
    sudo: Sudo<'_>,
) -> Result<SudoScript, Unquotable> {
    let target = quote(target)?;
    let token = hex(&token);
    let mut script = prelude(password, sudo)?;
    let mut line = |text: &[u8]| {
        script.extend_from_slice(text);
        script.push(b'\n');
    };
    let read = [
        b"-- sh -c '",
        READ.as_bytes(),
        b"' sh ",
        target.as_slice(),
        format!(" {cap} {token} \"$uid\"").as_bytes(),
    ]
    .concat();
    line(b"if [ \"$m\" = S ]; then");
    line(
        &[
            b"printf '%s\\n' \"$pw\" | \"$s\" -S -k -p '' ",
            read.as_slice(),
        ]
        .concat(),
    );
    line(b"else");
    line(&[b"\"$s\" -n ", read.as_slice(), b" </dev/null"].concat());
    line(b"fi");
    Ok(SudoScript {
        script,
        done: format!("read {token}\n").into_bytes(),
    })
}

/// The content a read script's `output` brings: its base64 before the line `done`, which
/// must end it; `None` when it does not, or the base64 is not.
#[must_use]
pub fn read_output(output: &[u8], done: &[u8]) -> Option<Vec<u8>> {
    let encoded = output.strip_suffix(done)?;
    let mut out = Vec::with_capacity(encoded.len() / 4 * 3);
    let mut group = 0u32;
    let mut held = 0;
    let mut padding = 0;
    for byte in encoded.iter().filter(|byte| !byte.is_ascii_whitespace()) {
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => {
                padding += 1;
                0
            }
            _ => return None,
        };
        if padding > 0 && *byte != b'=' {
            return None;
        }
        group = group << 6 | u32::from(value);
        held += 1;
        if held == 4 {
            let bytes = group.to_be_bytes();
            out.extend_from_slice(&bytes[1..4 - padding.min(2)]);
            group = 0;
            held = 0;
        }
    }
    (held == 0).then_some(out)
}

/// `bytes` in lowercase hexadecimal.
pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut out, byte| {
        let _ = write!(out, "{byte:02x}");
        out
    })
}

/// `bytes` in standard base64, padded: what `base64 -d` reads.
fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for group in bytes.chunks(3) {
        let triple = group.iter().enumerate().fold(0u32, |all, (index, byte)| {
            all | u32::from(*byte) << (16 - 8 * index)
        });
        for index in 0..4 {
            if index <= group.len() {
                let sextet = (triple >> (18 - 6 * index)) & 0x3f;
                let sextet = usize::try_from(sextet).unwrap_or_default();
                out.push(char::from(ALPHABET[sextet]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// What the tests of the root-side words share: one run as `sh -c` runs it, without sudo.
#[cfg(all(test, unix))]
pub(crate) mod harness {
    use std::io::Write as _;
    use std::process::{Command, Output, Stdio};

    /// The token the words are given to say done with.
    pub(crate) const TOKEN: &str = "00112233";

    /// Runs `word`, as the sudo of the real script gives it to `sh -c`, with `args` as its
    /// parameters, `before` ahead of it and `input` on its input.
    pub(crate) fn run_word(before: &str, word: &str, args: &[&str], input: &[u8]) -> Output {
        let mut child = Command::new("/bin/sh")
            .arg("-c")
            .arg(format!("{before}{word}"))
            .arg("sh")
            .args(args)
            .env("PATH", "/usr/bin:/bin")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("sh");
        let mut stdin = child.stdin.take().expect("stdin");
        let input = input.to_vec();
        let feeder = std::thread::spawn(move || {
            let _ = stdin.write_all(&input);
        });
        let output = child.wait_with_output().expect("ran");
        feeder.join().expect("fed");
        output
    }

    /// Shell text that, once ahead of a word, swaps the folder `name` of the folder the word
    /// is in for `swap_to` (a link to it, when it is a path) just before the word enters it
    /// with `cd`: what an account that can write the folder does between the check and the
    /// entry.
    pub(crate) fn swap_before_cd(name: &str, swap_to: &str) -> String {
        format!(
            "cd() {{ if [ \"$#\" -ge 2 ] && [ -d \"./{name}\" ] && [ ! -L \"./{name}\" ]; then \
             mv \"./{name}\" \"./{name}.gone\"; ln -s \"{swap_to}\" \"./{name}\"; fi; \
             command cd \"$@\"; }}; "
        )
    }

    /// The uid of this process, as the owner of a file made now says.
    pub(crate) fn my_uid(dir: &std::path::Path) -> u32 {
        use std::os::unix::fs::MetadataExt as _;
        std::fs::metadata(dir).expect("there").uid()
    }
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    use super::{PROBE_HEAD, PROBE_WORK_REPLACE, TOOLING};
    use super::{base64, read_output};

    #[test]
    fn read_output_is_the_base64_before_the_line_that_ends_it() {
        let done = b"read 00\n";
        for content in [
            &b""[..],
            b"f",
            b"fo",
            b"foo",
            b"foobar",
            &[0xff, 0xfe, 0x00, 0x01],
        ] {
            let mut output = base64(content).into_bytes();
            output.push(b'\n');
            output.extend_from_slice(done);
            assert_eq!(read_output(&output, done).as_deref(), Some(content));
        }
        assert_eq!(read_output(b"Zm9v\n", done), None, "not done");
        assert_eq!(read_output(b"Zm9!\nread 00\n", done), None, "not base64");
        assert_eq!(read_output(b"Zm9\nread 00\n", done), None, "cut short");
    }

    #[test]
    fn base64_is_the_standard_padded_one() {
        assert_eq!(base64(b""), "");
        assert_eq!(base64(b"f"), "Zg==");
        assert_eq!(base64(b"fo"), "Zm8=");
        assert_eq!(base64(b"foo"), "Zm9v");
        assert_eq!(base64(b"foobar"), "Zm9vYmFy");
        assert_eq!(base64(&[0xff, 0xfe, 0x00]), "//4A");
    }

    /// Runs `script` with `sh`, in `dir`, with `stubs` ahead of the system's `PATH`; its exit status.
    #[cfg(unix)]
    fn run_probe(script: &str, dir: &std::path::Path, stubs: Option<&std::path::Path>) -> i32 {
        let path = stubs.map_or_else(
            || "/usr/bin:/bin".to_owned(),
            |stubs| format!("{}:/usr/bin:/bin", stubs.display()),
        );
        std::process::Command::new("/bin/sh")
            .args(["-c", &format!("set -eu; {script}")])
            .current_dir(dir)
            .env("PATH", path)
            .status()
            .expect("sh runs")
            .code()
            .expect("sh exits")
    }

    /// A `stat` that answers the two questions of the probe the way `body` says.
    #[cfg(unix)]
    fn stub_stat(dir: &std::path::Path, body: &str) {
        use std::os::unix::fs::PermissionsExt as _;
        let path = dir.join("stat");
        std::fs::write(
            &path,
            format!(
                "#!/bin/sh
{body}
"
            ),
        )
        .expect("stub written");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    }

    /// The banner is not what decides: a `stat` that behaves as GNU's does passes whatever it
    /// calls itself, as uutils' does on Ubuntu 25.10 and later.
    #[cfg(unix)]
    #[test]
    fn stat_is_probed_by_what_it_does_not_by_its_banner() {
        let behaves = r#"
case "$1" in
  --version) echo "stat (uutils coreutils) 0.2.2" ;;
  -c) [ "$2" = "%u:%g %a %s" ] && echo "0:0 755 4096" ;;
  -Lc) [ "$2" = "%F" ] && echo directory ;;
esac"#;
        let gnu = behaves.replace("(uutils coreutils) 0.2.2", "(GNU coreutils) 9.4");
        for (name, body) in [("uutils", behaves.to_owned()), ("gnu", gnu)] {
            let stubs = tempfile::tempdir().expect("stub folder");
            stub_stat(stubs.path(), &body);
            let work = tempfile::tempdir().expect("work folder");
            assert_eq!(
                run_probe(PROBE_HEAD, work.path(), Some(stubs.path())),
                0,
                "{name}"
            );
        }
    }

    /// A `stat` that lacks an option, or reads it differently, stops the script with
    /// [`TOOLING`], even when its banner says GNU.
    #[cfg(unix)]
    #[test]
    fn a_stat_lacking_an_option_stops_the_script_with_tooling() {
        let lacks = [
            // No `-c`: prints nothing, as a stat that only knows `--version`.
            r#"[ "$1" = --version ] && echo "stat (GNU coreutils) 9.4" || exit 1"#,
            // `-c` reads the format differently (BusyBox-like): wrong fields.
            r#"case "$1" in -c) echo "File: /" ;; -Lc) echo directory ;; esac"#,
            // No `-L` support: a directory is not named.
            r#"case "$1" in -c) echo "0:0 755 4096" ;; *) exit 1 ;; esac"#,
        ];
        for body in lacks {
            let stubs = tempfile::tempdir().expect("stub folder");
            stub_stat(stubs.path(), body);
            let work = tempfile::tempdir().expect("work folder");
            assert_eq!(
                run_probe(PROBE_HEAD, work.path(), Some(stubs.path())),
                i32::try_from(TOOLING).expect("fits"),
                "{body}"
            );
        }
    }

    /// The tools of the server this runs on (GNU, or uutils on a recent Ubuntu) pass the probes
    /// of the replace, in a work folder as the script makes one.
    #[cfg(unix)]
    #[test]
    fn the_servers_own_coreutils_pass_the_probes_of_the_replace() {
        let work = tempfile::tempdir().expect("work folder");
        let script = format!("{PROBE_HEAD}{PROBE_WORK_REPLACE}");
        assert_eq!(run_probe(&script, work.path(), None), 0);
    }

    /// The order the safety of the replace rests on: the work folder is covered by the trap
    /// before it is made and entered, and the metadata is compared before the rename.
    #[test]
    fn the_trap_comes_first_and_the_metadata_is_checked_before_the_rename() {
        use super::REPLACE;
        let at = |needle: &str| REPLACE.find(needle).unwrap_or_else(|| panic!("{needle}"));
        let rename = r#"mv -fT -- payload "../$name""#;
        assert!(at("trap cleanup") < at("mktemp -d"));
        assert!(at("trap cleanup") < at(r#"cd -P -- "$made""#));
        assert!(at("stat -c %C") < at(rename));
        assert!(REPLACE.contains(r#"case "$label" in ""|"?") exit 76;; esac"#));
        assert!(at("getfacl -cp") < at(rename));
        assert!(REPLACE.contains(r#"%C -- payload)" ] || exit 76"#));
        // The folder is walked, and held, before anything is made in it, and the rename is
        // made from that held folder once it was checked to be the one walked.
        assert!(at("while [ $# -gt 0 ]") < at("mktemp -d"));
        // Renamed from inside the work folder, once the folder above is the one held, the name
        // is the entry opened (by inode, never by opening it) and the content is the expected.
        let held = r#"stat -c %d:%i -- .. 2>/dev/null)" = "$held" ] || exit 87"#;
        let entry = r#"stat -c %d:%i -- "../$name" 2>/dev/null)" = "$ei" ] || exit 87"#;
        assert!(REPLACE.rfind(held).expect("held") < at(rename));
        assert!(at(entry) < at(rename));
        assert!(!REPLACE.contains(r#"sha256sum < "./$name""#));
        // A signal only exits; the cleanup is the exit trap and nothing runs after it.
        assert!(REPLACE.contains(r#"trap cleanup EXIT; trap "exit 129" HUP INT TERM PIPE;"#));
        assert!(REPLACE.contains(r#"cleanup() { trap "" HUP INT TERM;"#));
        // The traps are removed last, once the folder is left.
        assert!(REPLACE.rfind(r"cd /; trap - EXIT HUP INT TERM;") > REPLACE.rfind("entered=; "));
    }

    /// The cleanup runs as root: it removes by relative name, in the work folder only once
    /// that was entered, and in the held folder only once that was checked to be the one held,
    /// never by a path that could be read from elsewhere.
    #[test]
    fn the_cleanup_removes_relative_names_only_once_entered() {
        use super::{READ, REPLACE};
        for script in [REPLACE, READ] {
            let start = script.find("cleanup() {").expect("cleanup");
            let body = &script[start..script[start..].find("}; ").map(|e| start + e).expect("end")];
            assert!(body.contains(r#"[ -z "$entered" ] || rm -f -- "#), "{body}");
            assert!(!body.contains("$work/"), "{body}");
            // The held folder is checked before a name is removed from it, by relative name.
            assert!(
                body.find(r#"= "$held" ]"#).expect("checked")
                    < body.find(r#"rmdir -- "./$w""#).expect("rmdir"),
                "{body}"
            );
            assert!(!body.contains(r#"rmdir -- "$"#), "{body}");
            assert!(
                script.find("entered=1").expect("set")
                    > script.find(r#"cd -P -- "$made""#).expect("cd")
            );
            // The flag is cleared and the trap removed before the script leaves the folder.
            let tail = script.rfind("entered=; ").expect("tail");
            assert!(tail > script.find("entered=1").expect("set"));
        }
    }
    /// The walk follows a link of the account's own in a closed folder, and refuses one that
    /// is not root's or the account's, or that lies in a folder others can write to.
    #[cfg(unix)]
    #[test]
    fn the_walk_follows_a_trusted_link_and_refuses_the_others() {
        use super::harness::{TOKEN, my_uid, run_word};
        use super::{PATH_LINK, READ};
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().expect("dir");
        let uid = my_uid(dir.path());
        std::fs::create_dir(dir.path().join("real")).expect("real");
        std::fs::write(dir.path().join("real/f"), b"content").expect("file");
        std::os::unix::fs::symlink("real", dir.path().join("link")).expect("link");
        let target = dir.path().join("link/f");
        let read = |uid: u32| {
            let out = run_word(
                "",
                READ,
                &[
                    target.to_str().expect("utf-8"),
                    "1048576",
                    TOKEN,
                    &uid.to_string(),
                ],
                b"",
            );
            (
                out.status.code(),
                String::from_utf8_lossy(&out.stdout).into_owned(),
            )
        };
        let set = |mode: u32| {
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(mode))
                .expect("mode");
        };
        let refused = Some(i32::try_from(PATH_LINK).expect("fits"));

        // The account's own link, in a folder only it can write: followed.
        set(0o755);
        let (status, out) = read(uid);
        assert_eq!(status, Some(0), "{out}");
        assert!(out.ends_with(&format!("read {TOKEN}\n")), "{out}");
        // The same link for another account's sudo: not root's, not the caller's.
        assert_eq!(read(uid + 1).0, refused);
        // In a folder others can write: refused, whoever owns the link.
        for mode in [0o777, 0o775, 0o757] {
            set(mode);
            assert_eq!(read(uid).0, refused, "{mode:o}");
        }
        set(0o700);
        assert_eq!(read(uid).0, Some(0));
        // A link that goes round is refused, not walked for ever.
        std::os::unix::fs::symlink("loop", dir.path().join("loop")).expect("loop");
        let looped = run_word(
            "",
            READ,
            &[
                dir.path().join("loop/f").to_str().expect("utf-8"),
                "1",
                TOKEN,
                &uid.to_string(),
            ],
            b"",
        );
        assert_eq!(looped.status.code(), refused);
        assert!(!work_folders(dir.path()), "nothing was made");
    }

    /// Whether a folder the scripts make is left in `dir` or one of its folders.
    #[cfg(unix)]
    fn work_folders(dir: &std::path::Path) -> bool {
        std::fs::read_dir(dir)
            .expect("listed")
            .flatten()
            .any(|entry| {
                let name = entry.file_name().to_string_lossy().into_owned();
                name.starts_with(".heimdall-")
                    || (entry.path().is_dir()
                        && !entry.path().is_symlink()
                        && work_folders(&entry.path()))
            })
    }

    /// A link of root's, in a folder of root's closed to others, is followed: `/bin` where it
    /// is one. The entry asked for is not there, which the walk reports as the status of a
    /// missing entry and not of a link refused.
    #[cfg(unix)]
    #[test]
    fn a_link_of_root_in_a_folder_of_root_is_followed() {
        use super::harness::{TOKEN, run_word};
        use super::{NOT_A_FILE, READ};
        use std::os::unix::fs::MetadataExt as _;

        let Ok(bin) = std::fs::symlink_metadata("/bin") else {
            return;
        };
        if !bin.is_symlink() || bin.uid() != 0 {
            return;
        }
        let out = run_word(
            "",
            READ,
            &["/bin/no-such-entry-heimdall", "1", TOKEN, "99999"],
            b"",
        );
        assert_eq!(
            out.status.code(),
            Some(i32::try_from(NOT_A_FILE).expect("fits"))
        );
    }

    /// A folder swapped for a link, or for another folder, between the check and the `cd`, is
    /// not entered: nothing is read or made through it.
    #[cfg(unix)]
    #[test]
    fn a_folder_swapped_between_the_check_and_the_entry_is_refused() {
        use super::harness::{TOKEN, my_uid, run_word, swap_before_cd};
        use super::{CHANGED_DURING, READ, REPLACE};

        let changed = Some(i32::try_from(CHANGED_DURING).expect("fits"));
        for to_link in [true, false] {
            for word in [READ, REPLACE] {
                let dir = tempfile::tempdir().expect("dir");
                let uid = my_uid(dir.path()).to_string();
                let real = dir.path().join("real");
                let other = dir.path().join("other");
                for folder in [&real, &other] {
                    std::fs::create_dir(folder).expect("folder");
                    std::fs::write(folder.join("f"), b"content").expect("file");
                }
                let swap = if to_link {
                    swap_before_cd("real", other.to_str().expect("utf-8"))
                } else {
                    // Another real folder under the same name.
                    "cd() { if [ \"$#\" -ge 2 ] && [ -d ./real ] && [ ! -L ./real ]; then \
                     mv ./real ./real.gone; mkdir ./real; : > ./real/f; fi; command cd \"$@\"; }; "
                        .to_owned()
                };
                let target = real.join("f");
                let target = target.to_str().expect("utf-8");
                let args: Vec<&str> = if word == READ {
                    vec![target, "1048576", TOKEN, &uid]
                } else {
                    vec![
                        target,
                        "0000000000000000000000000000000000000000000000000000000000000000",
                        TOKEN,
                        &uid,
                        "3",
                    ]
                };
                let out = run_word(&swap, word, &args, b"new");
                assert_eq!(out.status.code(), changed, "{to_link} {out:?}");
                assert!(!String::from_utf8_lossy(&out.stdout).contains("content"));
                assert_eq!(std::fs::read(other.join("f")).expect("kept"), b"content");
                assert!(!work_folders(dir.path()), "nothing was made");
            }
        }
    }

    /// The exit codes of the walk and of the checks that follow are the ones the application
    /// reads, each its own, and each is the one the scripts end with.
    #[test]
    fn the_exit_codes_are_distinct_and_the_ones_the_scripts_use() {
        use super::{
            CHANGED, CHANGED_DURING, HARD_LINK, LENGTH_MISMATCH, MOUNT_POINT, NOT_A_FILE,
            PATH_LINK, PIN_FAILED, REPLACE, SPECIAL_FILE,
        };
        let codes = [
            NOT_A_FILE,
            CHANGED,
            PATH_LINK,
            HARD_LINK,
            SPECIAL_FILE,
            MOUNT_POINT,
            CHANGED_DURING,
            LENGTH_MISMATCH,
            PIN_FAILED,
        ];
        for (index, code) in codes.iter().enumerate() {
            assert!(!codes[..index].contains(code), "{code} is used twice");
        }
        for code in [
            PATH_LINK,
            HARD_LINK,
            SPECIAL_FILE,
            CHANGED_DURING,
            LENGTH_MISMATCH,
            PIN_FAILED,
        ] {
            assert!(REPLACE.contains(&format!("exit {code}")), "{code}");
        }
        assert!(crate::privileged_mode::REMOVE.contains(&format!("exit {MOUNT_POINT}")));
    }

    /// The script forces the locale ahead of sudo and of the root side, which `stat -c %F` and
    /// sudo's messages follow.
    #[test]
    fn the_locale_is_forced_before_sudo_and_in_every_root_word() {
        use super::{READ, REPLACE, Sudo, prelude};
        let script = prelude(None, Sudo::System).expect("prelude");
        let text = String::from_utf8(script).expect("text");
        let locale = text.find("LC_ALL=C; export LC_ALL").expect("locale");
        assert_eq!(locale, 0, "first line");
        assert!(locale < text.find("\"$s\" -n true").expect("sudo"));
        assert!(text.contains("uid=$(id -u)"));
        for word in [
            READ,
            REPLACE,
            crate::privileged_mode::REMOVE,
            crate::privileged_mode::CHMOD,
        ] {
            assert!(word.contains("LC_ALL=C; export LC_ALL"), "{word}");
            assert!(!word.contains('\''), "one single-quoted word");
        }
    }
    /// Runs `word` over a file of a folder of its own, with `shim` ahead of it; the folder and the
    /// status it ended with.
    #[cfg(unix)]
    fn run_over_file(
        word: &str,
        shim: &str,
        folder: &std::path::Path,
    ) -> (Option<i32>, std::process::Output) {
        use super::harness::{TOKEN, my_uid, run_word};
        let uid = my_uid(folder).to_string();
        let file = folder.join("f");
        let args: Vec<&str> = if word == super::READ {
            vec![file.to_str().expect("utf-8"), "1048576", TOKEN, &uid]
        } else {
            vec![
                file.to_str().expect("utf-8"),
                // The SHA-256 of "content".
                "ed7002b439e9ac845f22357d822bac1444730fbdb6016d3ec9432297b9ec9f73",
                TOKEN,
                &uid,
                "3",
            ]
        };
        let out = run_word(shim, word, &args, b"new");
        (out.status.code(), out)
    }

    /// A `sync` of coreutils before 8.24: no `-f`, and no `--file-system` in its help.
    #[cfg(unix)]
    const OLD_SYNC: &str = "sync() { case \"$1\" in --help) echo \"Usage: sync [OPTION]\";; \
                            *) echo \"sync: invalid option\" >&2; return 1;; esac; }; ";

    #[cfg(unix)]
    #[test]
    fn a_server_with_an_old_sync_saves_the_file() {
        use super::REPLACE;
        let dir = tempfile::tempdir().expect("dir");
        std::fs::write(dir.path().join("f"), b"content").expect("file");
        let (status, out) = run_over_file(REPLACE, OLD_SYNC, dir.path());
        assert_eq!(status, Some(0), "{out:?}");
        assert_eq!(std::fs::read(dir.path().join("f")).expect("saved"), b"new");
        assert!(!work_folders(dir.path()));
    }

    #[cfg(unix)]
    #[test]
    fn a_flush_by_dd_that_fails_leaves_the_file_as_it_was() {
        use super::REPLACE;
        let dir = tempfile::tempdir().expect("dir");
        std::fs::write(dir.path().join("f"), b"content").expect("file");
        let shim = format!("{OLD_SYNC}dd() {{ return 1; }}; ");
        let (status, out) = run_over_file(REPLACE, &shim, dir.path());
        assert_eq!(status, Some(1), "{out:?}");
        assert!(out.stdout.is_empty(), "{out:?}");
        assert_eq!(
            std::fs::read(dir.path().join("f")).expect("kept"),
            b"content"
        );
        assert!(!work_folders(dir.path()));
    }

    #[cfg(unix)]
    #[test]
    fn a_sync_that_knows_the_option_and_fails_stops_the_script_with_tooling() {
        use super::REPLACE;
        let dir = tempfile::tempdir().expect("dir");
        std::fs::write(dir.path().join("f"), b"content").expect("file");
        let shim = "sync() { case \"$1\" in --help) echo \"  -f, --file-system\";; \
                    *) return 1;; esac; }; ";
        let (status, out) = run_over_file(REPLACE, shim, dir.path());
        assert_eq!(
            status,
            Some(i32::try_from(TOOLING).expect("fits")),
            "{out:?}"
        );
        assert_eq!(
            std::fs::read(dir.path().join("f")).expect("kept"),
            b"content"
        );
    }

    /// A signal ends the script, after its cleanup and not past it: it does not go on from `/`.
    #[cfg(unix)]
    #[test]
    fn a_signal_ends_the_script_after_the_cleanup_and_nothing_runs_after() {
        use super::{READ, REPLACE};
        for word in [READ, REPLACE] {
            let dir = tempfile::tempdir().expect("dir");
            std::fs::write(dir.path().join("f"), b"content").expect("file");
            // TERM to the shell once the entry is pinned.
            let shim = "ln() { command ln \"$@\"; case \"$*\" in *../*) kill -TERM $$;; esac; }; ";
            let (status, out) = run_over_file(word, shim, dir.path());
            assert_eq!(status, Some(129), "{out:?}");
            assert!(out.stdout.is_empty(), "{out:?}");
            assert_eq!(
                std::fs::read(dir.path().join("f")).expect("kept"),
                b"content"
            );
            assert!(!work_folders(dir.path()), "the cleanup ran");
        }
    }

    /// The entry swapped between the check of the entry and the pin, or the rename, for a pipe,
    /// a link to another file or a hard link to another file: refused, nothing hangs, and the
    /// other file is untouched.
    #[cfg(unix)]
    #[test]
    fn an_entry_swapped_for_something_else_is_refused_and_never_opened() {
        use super::{CHANGED_DURING, HARD_LINK, READ, REPLACE};
        let swaps = [
            ("fifo", "mkfifo ../f"),
            ("link", "command ln -s \"$OTHER\" ../f"),
            ("hard link", "command ln \"$OTHER\" ../f"),
        ];
        for (word, hook) in [(READ, "ln"), (REPLACE, "ln"), (REPLACE, "sync")] {
            for (what, swap) in swaps {
                let dir = tempfile::tempdir().expect("dir");
                std::fs::write(dir.path().join("f"), b"content").expect("file");
                let other = dir.path().join("other");
                std::fs::write(&other, b"other").expect("other");
                let call = if hook == "ln" {
                    "case \"$*\" in *../*) swap;; esac; command ln \"$@\""
                } else {
                    "case \"$*\" in *payload) swap;; esac; command sync \"$@\""
                };
                let shim = format!(
                    "OTHER={other}; swap() {{ rm -f ../f; {swap}; }}; {hook}() {{ {call}; }}; ",
                    other = other.display()
                );
                let (status, out) = run_over_file(word, &shim, dir.path());
                let refused = [CHANGED_DURING, HARD_LINK]
                    .map(|code| Some(i32::try_from(code).expect("fits")));
                assert!(refused.contains(&status), "{hook} {what}: {out:?}");
                assert_eq!(std::fs::read(&other).expect("kept"), b"other", "{what}");
                assert!(!String::from_utf8_lossy(&out.stdout).contains("other"));
            }
        }
    }

    /// A folder or a file missing on the way is not there, and says so; it is not a swap.
    #[cfg(unix)]
    #[test]
    fn a_missing_folder_or_a_file_on_the_way_is_not_found() {
        use super::harness::{TOKEN, my_uid, run_word};
        use super::{READ, REPLACE};
        use crate::privileged_mode::NOT_A_FOLDER;
        let dir = tempfile::tempdir().expect("dir");
        let uid = my_uid(dir.path()).to_string();
        std::fs::write(dir.path().join("file"), b"x").expect("file");
        let expected = Some(i32::try_from(NOT_A_FOLDER).expect("fits"));
        for through in ["missing/f", "file/f", "missing/deeper/f"] {
            let path = dir.path().join(through);
            let path = path.to_str().expect("utf-8");
            let out = run_word("", READ, &[path, "1", TOKEN, &uid], b"");
            assert_eq!(out.status.code(), expected, "read {through}: {out:?}");
            let out = run_word("", REPLACE, &[path, &"0".repeat(64), TOKEN, &uid, "0"], b"");
            assert_eq!(out.status.code(), expected, "replace {through}: {out:?}");
        }
    }

    /// A folder on another device once entered (an automount) is taken when its `..` is the
    /// folder held before, and refused when it is not.
    #[cfg(unix)]
    #[test]
    fn a_folder_on_another_device_is_taken_only_when_its_parent_is_the_folder_held() {
        use super::{CHANGED_DURING, READ};
        // A `stat` that says device 99 for what it is asked, `.`, and `..` and `../name`
        // when asked to.
        let stat = |dotdot: bool, beside: bool| {
            let mut cases = String::from("\"-c %d:%i -- .\"");
            if dotdot {
                cases.push_str("|\"-c %d:%i -- ..\"");
            }
            if beside {
                cases.push_str("|\"-c %d:%i -- ../\"*");
            }
            format!(
                "stat() {{ case \"$*\" in {cases}) o=$(command stat \"$@\") || return 1; \
                 echo \"99:${{o#*:}}\";; *) command stat \"$@\";; esac; }}; "
            )
        };
        let dir = tempfile::tempdir().expect("dir");
        std::fs::create_dir(dir.path().join("sub")).expect("sub");
        std::fs::write(dir.path().join("sub/f"), b"content").expect("file");
        let target = dir.path().join("sub");
        let changed = Some(i32::try_from(CHANGED_DURING).expect("fits"));
        // `.`, `..` and the name beside it all say device 99: what an automount shows.
        let (status, out) = run_over_file(READ, &stat(true, true), &target);
        assert_eq!(status, Some(0), "{out:?}");
        // Only `.` does: the folder entered is not under the one held.
        let (status, out) = run_over_file(READ, &stat(false, false), &target);
        assert_eq!(status, changed, "{out:?}");
        // The name beside it is not that folder (a link put in place of the mount point
        // answers with its own inode).
        let (status, out) = run_over_file(READ, &stat(true, false), &target);
        assert_eq!(status, changed, "{out:?}");
    }

    /// An `ln` the probe cannot see failing (an immutable file, too many links) is a refusal of
    /// its own, not a link or a missing file.
    #[cfg(unix)]
    #[test]
    fn an_entry_the_server_will_not_link_is_a_refusal_of_its_own() {
        use super::{PIN_FAILED, READ, REPLACE};
        for word in [READ, REPLACE] {
            let dir = tempfile::tempdir().expect("dir");
            std::fs::write(dir.path().join("f"), b"content").expect("file");
            let shim = "ln() { case \"$*\" in *../*) return 1;; esac; command ln \"$@\"; }; ";
            let (status, out) = run_over_file(word, shim, dir.path());
            assert_eq!(
                status,
                Some(i32::try_from(PIN_FAILED).expect("fits")),
                "{out:?}"
            );
            assert!(!work_folders(dir.path()));
        }
    }
}
