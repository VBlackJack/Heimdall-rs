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

//! What replacing a server's file would lose, asked of its shell before the user decides: a
//! replace makes a new file, which an ordinary account cannot give the old one's owner, and
//! which does not take its access list, attributes or security label.
//!
//! A tool that is missing, or an answer that does not come, leaves the file "not fully
//! checked", never "nothing to lose". Hard links and set-user-id bits are not reported.

use std::fmt::Write as _;

use crate::server_copy::{TOKEN_LEN, quote};

/// The most files one script asks about: its answer stays under what a command keeps.
pub const PROBE_PATHS: usize = 1000;

/// What the script defines before it asks: the tools from fixed directories only, as the C#
/// `SftpMetadataPreflight.TrustedSearchPath`, and one line per file, `index size time letters`.
/// Every tool reads nothing: the script itself arrives on the input.
const PREAMBLE: &str = r#"PATH=/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/sbin:/usr/local/bin; export PATH
LC_ALL=C; export LC_ALL
unset -f getcap getfattr getfacl stat id command printf 2>/dev/null
me=$(id -u </dev/null 2>/dev/null)
nl='
'
context_type() {
  c=$(stat -c %C -- "$1" </dev/null 2>/dev/null) || return 1
  case $c in *:*:*) c=${c#*:*:}; printf '%s' "${c%%:*}" ;; *) return 1 ;; esac
}
label() {
  folder=${1%/*}; [ -n "$folder" ] || folder=/
  own=$(context_type "$1") && up=$(context_type "$folder") || return 1
  # A new file of a home or of a temporary folder takes another type than the folder's own.
  case $up in *_home_dir_t|tmp_t) return 0 ;; esac
  [ "$own" = "$up" ] || flags=${flags}l
}
# A new file of a folder with a default access list takes one: what would differ is not
# told from here.
acl_lost() {
  folder=${1%/*}; [ -n "$folder" ] || folder=/
  if eval "$2" </dev/null >/dev/null 2>&1; then flags=${flags}u; else flags=${flags}a; fi
}
probe() {
  s=$(stat -c '%u %s %Y' -- "$2" </dev/null 2>/dev/null) || s=$(stat -f '%u %z %m' -- "$2" </dev/null 2>/dev/null) || { printf '%s - - u\n' "$1"; return; }
  owner=${s%% *}; s=${s#* }
  flags=
  if [ -z "$me" ]; then flags=u; elif [ "$owner" != "$me" ]; then flags=o; fi
  if command -v getfattr >/dev/null 2>&1; then
    if names=$(getfattr --absolute-names -m - -- "$2" </dev/null 2>/dev/null); then
      old=$IFS; IFS=$nl; set -f
      for name in $names; do
        case $name in
          '#'*|'') ;;
          security.capability) flags=${flags}c ;;
          security.selinux) label "$2" || flags=${flags}u ;;
          system.posix_acl_access)
            acl_lost "$2" 'getfattr --absolute-names -n system.posix_acl_default -- "$folder"' ;;
          system.nfs4_acl) flags=${flags}u ;;
          *) flags=${flags}x ;;
        esac
      done
      set +f; IFS=$old
    else
      flags=${flags}u
    fi
  else
    # Its other attributes cannot be listed without it.
    flags=${flags}u
    if command -v getfacl >/dev/null 2>&1 && acl=$(getfacl -c -- "$2" </dev/null 2>/dev/null); then
      old=$IFS; IFS=$nl; set -f
      for line in $acl; do
        case $line in
          ''|'#'*|user::*|group::*|other::*) ;;
          *) acl_lost "$2" 'getfacl -c -d -- "$folder" | grep .' ;;
        esac
      done
      set +f; IFS=$old
    fi
    if command -v getcap >/dev/null 2>&1 && caps=$(getcap -- "$2" </dev/null 2>/dev/null); then
      [ -z "$caps" ] || flags=${flags}c
    fi
    label "$2"
  fi
  printf '%s %s %s\n' "$1" "$s" "${flags:--}"
}
"#;

/// What replacing one file would lose.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[expect(clippy::struct_excessive_bools, reason = "one flag per thing lost")]
pub struct Losses {
    /// It belongs to another account.
    pub owner: bool,
    /// It has an access list beyond its mode.
    pub acl: bool,
    /// It has file capabilities.
    pub capabilities: bool,
    /// It has other extended attributes.
    pub attributes: bool,
    /// Its security label is not the one a new file of its folder gets.
    pub label: bool,
    /// Something above could not be asked.
    pub unchecked: bool,
}

impl Losses {
    /// Nothing known: not fully checked.
    pub const UNCHECKED: Self = Self {
        owner: false,
        acl: false,
        capabilities: false,
        attributes: false,
        label: false,
        unchecked: true,
    };

    /// Whether something is known to be lost.
    #[must_use]
    pub const fn any(self) -> bool {
        self.owner || self.acl || self.capabilities || self.attributes || self.label
    }
}

/// A file asked about: its path, and what the file session says of it, so that a shell
/// seeing another tree (a session kept in a folder of its own) is told apart.
#[derive(Debug, Clone, Copy)]
pub struct Probed<'a> {
    /// On the server.
    pub path: &'a [u8],
    /// Its size in bytes, when known.
    pub size: Option<u64>,
    /// Its modification time in seconds since 1970, when known.
    pub modified: Option<u64>,
}

/// The script asking about `files`, for `sh -s`. A path the shell cannot be given (a control
/// character) is left out of it, and so not checked.
#[must_use]
pub fn probe_script(files: &[Probed<'_>], token: [u8; TOKEN_LEN]) -> Vec<u8> {
    let mut script = PREAMBLE.as_bytes().to_vec();
    for (index, file) in files.iter().enumerate() {
        let Ok(path) = quote(file.path) else {
            continue;
        };
        script.extend_from_slice(format!("probe {index} ").as_bytes());
        script.extend(path);
        script.push(b'\n');
    }
    // Printed from two words: the line looked for is never in the script as written.
    script.extend_from_slice(format!("printf 'probed %s\\n' {}\n", hex(token)).as_bytes());
    script
}

fn hex(token: [u8; TOKEN_LEN]) -> String {
    token.iter().fold(String::new(), |mut hex, byte| {
        let _ = write!(hex, "{byte:02x}");
        hex
    })
}

/// What `output` says of each of `files`, in their order. Without the last line, the answer
/// was cut: nothing in it counts.
#[must_use]
pub fn read_probe(output: &[u8], files: &[Probed<'_>], token: [u8; TOKEN_LEN]) -> Vec<Losses> {
    let mut found = vec![Losses::UNCHECKED; files.len()];
    let text = String::from_utf8_lossy(output);
    let done = format!("probed {}", hex(token));
    if text.lines().next_back() != Some(done.as_str()) {
        return found;
    }
    for line in text.lines() {
        let mut words = line.split(' ');
        let (Some(index), Some(size), Some(modified), Some(flags)) =
            (words.next(), words.next(), words.next(), words.next())
        else {
            continue;
        };
        let Some((file, slot)) = index
            .parse::<usize>()
            .ok()
            .and_then(|at| Some((files.get(at)?, found.get_mut(at)?)))
        else {
            continue;
        };
        let differs = |seen: &str, known: Option<u64>| {
            known.is_some_and(|known| seen.parse::<u64>().ok() != Some(known))
        };
        // Another file than the session's, or none: its losses are not the one's replaced.
        if differs(size, file.size) || differs(modified, file.modified) {
            continue;
        }
        *slot = Losses {
            owner: flags.contains('o'),
            acl: flags.contains('a'),
            capabilities: flags.contains('c'),
            attributes: flags.contains('x'),
            label: flags.contains('l'),
            unchecked: flags.contains('u'),
        };
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    const TOKEN: [u8; TOKEN_LEN] = [7; TOKEN_LEN];

    fn file(path: &[u8]) -> Probed<'_> {
        Probed {
            path,
            size: Some(5),
            modified: Some(100),
        }
    }

    fn read(lines: &str, count: usize) -> Vec<Losses> {
        let output = format!("{lines}probed {}\n", hex(TOKEN));
        read_probe(output.as_bytes(), &vec![file(b"/f"); count], TOKEN)
    }

    #[test]
    fn each_thing_lost_is_read_from_its_letter() {
        let found = read(
            "0 5 100 o\n1 5 100 a\n2 5 100 c\n3 5 100 x\n4 5 100 l\n5 5 100 -\n",
            6,
        );
        assert!(found[0].owner && found[1].acl && found[2].capabilities);
        assert!(found[3].attributes && found[4].label);
        assert_eq!(found[5], Losses::default());
        assert!(found.iter().all(|one| !one.unchecked));
    }

    #[test]
    fn a_missing_tool_a_missing_line_or_another_file_is_unchecked_never_no() {
        assert!(read("0 5 100 u\n", 1)[0].unchecked);
        assert_eq!(read("", 1), [Losses::UNCHECKED]);
        assert_eq!(read("0 6 100 -\n", 1), [Losses::UNCHECKED]);
        assert_eq!(read("0 5 101 o\n", 1), [Losses::UNCHECKED]);
        assert_eq!(read("0 - - u\n", 1), [Losses::UNCHECKED]);
        assert_eq!(
            read_probe(b"0 5 100 -\n", &[file(b"/f")], TOKEN),
            [Losses::UNCHECKED],
            "an answer cut short"
        );
    }

    /// The script over tools of its own: `/home/u`, `/tmp`, `/etc` and `/shared`, the
    /// last with a default access list, each file with one thing its name says.
    #[cfg(unix)]
    #[test]
    fn a_new_file_of_the_folder_is_not_counted_as_a_loss() {
        use std::io::Write as _;
        use std::process::{Command, Stdio};

        const TOOLS: &str = r#"
id() { echo 1000; }
stat() {
  case $2 in
    %C) case $4 in
          /home/u) echo u:object_r:user_home_dir_t:s0 ;;
          /tmp) echo u:object_r:tmp_t:s0 ;;
          /etc) echo u:object_r:etc_t:s0 ;;
          *) echo u:object_r:user_home_t:s0 ;;
        esac ;;
    *) echo '1000 5 100' ;;
  esac
}
getfattr() {
  case $3 in
    system.posix_acl_default) [ "$5" = /shared ] ;;
    *) case $5 in
         */labelled) echo security.selinux ;;
         */acl) echo system.posix_acl_access ;;
         */nfs) echo system.nfs4_acl ;;
       esac ;;
  esac
}
"#;
        let files: Vec<Probed<'_>> = [
            &b"/home/u/labelled"[..],
            b"/tmp/labelled",
            b"/etc/labelled",
            b"/shared/acl",
            b"/etc/acl",
            b"/etc/nfs",
        ]
        .into_iter()
        .map(file)
        .collect();
        let script = String::from_utf8(probe_script(&files, TOKEN)).expect("text");
        let script = script.replacen("\nme=$(", &format!("{TOOLS}me=$("), 1);
        let mut shell = Command::new("/bin/sh")
            .arg("-s")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("sh");
        shell
            .stdin
            .take()
            .expect("input")
            .write_all(script.as_bytes())
            .expect("script");
        let output = shell.wait_with_output().expect("ran").stdout;
        let found = read_probe(&output, &files, TOKEN);

        let lost = Losses::default();
        let label = Losses {
            label: true,
            ..lost
        };
        let acl = Losses { acl: true, ..lost };
        let unchecked = Losses::UNCHECKED;
        assert_eq!(found, [lost, lost, label, unchecked, acl, unchecked]);
    }

    #[test]
    fn a_path_is_one_word_of_the_script_whatever_quotes_it_holds() {
        let script = probe_script(&[file(b"/a/it's $(x)"), file(b"/a/\n")], TOKEN);
        let script = String::from_utf8(script).expect("text");
        assert!(
            script.contains("\nprobe 0 '/a/it'\\''s $(x)'\n"),
            "{script}"
        );
        assert!(!script.contains("\nprobe 1 "), "a newline cannot be given");
        assert!(!script.contains(&format!("probed {}", hex(TOKEN))));
    }
}
