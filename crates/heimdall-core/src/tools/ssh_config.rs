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

//! An OpenSSH client configuration block, as the C# `SshConfigGeneratorView`
//! (`Views/Tools/SshConfigGeneratorView.xaml.cs:170-215`) writes it: `Host`, then
//! `HostName`, then only the options that are not OpenSSH's defaults.

use super::number_text;
use crate::import::openssh::read_arguments;

/// SSH's port, which the block leaves out, as the C# `DefaultPorts.Ssh`.
pub const DEFAULT_PORT: i64 = 22;

/// The keep-alive interval a new form offers, as the C# `DefaultAliveIntervalInput`.
pub const DEFAULT_ALIVE_INTERVAL_INPUT: i64 = 60;

/// The keep-alive interval of a box not read, which leaves it out, as the C#
/// `DefaultAliveInterval`.
pub const DEFAULT_ALIVE_INTERVAL: i64 = 0;

/// The indent of an option, as the C# `ConfigIndent`.
const INDENT: &str = "    ";

/// What the form says of a host.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HostBlock {
    /// The `Host` alias.
    pub alias: String,
    /// The `HostName`.
    pub host_name: String,
    /// The `User`, left out when blank.
    pub user: String,
    /// The `Port`, left out when 22.
    pub port: i64,
    /// The `IdentityFile`, left out when blank.
    pub identity_file: String,
    /// The `ProxyJump`, left out when blank.
    pub proxy_jump: String,
    /// `ForwardAgent yes`, when set.
    pub forward_agent: bool,
    /// The `ServerAliveInterval`, left out unless positive.
    pub alive_interval: i64,
}

/// The block of `host`, as the C# `GenerateConfigBlock`: one option a line, the options
/// indented, no line break after the last. Unlike the C#, a value OpenSSH would not read
/// back as typed is quoted: an open quote or a word too many makes it refuse the whole file.
#[must_use]
pub fn generate(host: &HostBlock, new_line: &str) -> String {
    let host_name = argument(&host.host_name);
    let mut lines = vec![
        format!("Host {}", patterns(&host.alias, &host.host_name)),
        format!("{INDENT}HostName {host_name}"),
    ];
    if !host.user.trim().is_empty() && !reads_empty(&host.user) {
        lines.push(format!("{INDENT}User {}", argument(&host.user)));
    }
    if host.port != DEFAULT_PORT && (1..=i64::from(u16::MAX)).contains(&host.port) {
        lines.push(format!("{INDENT}Port {}", host.port));
    }
    if !host.identity_file.trim().is_empty() && !reads_empty(&host.identity_file) {
        lines.push(format!(
            "{INDENT}IdentityFile {}",
            argument(&host.identity_file)
        ));
    }
    let jump = jump(&host.proxy_jump);
    if !jump.is_empty() {
        lines.push(format!("{INDENT}ProxyJump {jump}"));
    }
    if host.forward_agent {
        lines.push(format!("{INDENT}ForwardAgent yes"));
    }
    if host.alive_interval > 0 {
        lines.push(format!(
            "{INDENT}ServerAliveInterval {}",
            host.alive_interval
        ));
    }
    lines.join(new_line).trim_end().to_owned()
}

/// `value` up to its first line break: what follows would be another line of the file.
fn first_line(value: &str) -> &str {
    value.split(['\r', '\n']).next().unwrap_or_default()
}

/// Whether `value` is one argument that says nothing, as a typed `""`: OpenSSH refuses it.
#[must_use]
pub fn reads_empty(value: &str) -> bool {
    matches!(read_arguments(first_line(value)).as_deref(), Some([read]) if read.is_empty())
}

/// `value` as the one argument of a `HostName`, `User` or `IdentityFile` line. Written as
/// typed when OpenSSH reads it back whole, which also keeps one the user quoted or escaped;
/// quoted otherwise. A backslash escapes only a backslash, a quote and, outside quotes, a
/// space (`argv_split`, OpenSSH 8.7 and later; an older client reads an escaped backslash
/// as two).
fn argument(value: &str) -> String {
    let value = first_line(value);
    if value.trim().is_empty() {
        return value.to_owned();
    }
    let quote = |c: char| matches!(c, '"' | '\'');
    // A network path typed bare would lose one of its two leading backslashes.
    if value.starts_with(r"\\")
        && !value.starts_with(r"\\\")
        && !value.contains(|c: char| c.is_whitespace() || quote(c))
    {
        return format!(r"\\{value}");
    }
    let quotes = |text: &str| text.chars().filter(|c| quote(*c)).count();
    if let Some([read]) = read_arguments(value).as_deref()
        && (value.trim_start().starts_with(quote) || quotes(read) == quotes(value))
        // A word after it is still read: a `#` in the value would start a comment.
        && read_arguments(&format!("{value}\tx")).is_some_and(|words| words.len() == 2)
    {
        return value.to_owned();
    }
    let mut written = String::from('"');
    let mut chars = value.chars().peekable();
    while let Some(c) = chars.next() {
        let escaped = match c {
            '"' => true,
            '\\' => chars
                .peek()
                .is_none_or(|next| *next == '\\' || quote(*next)),
            _ => false,
        };
        if escaped {
            written.push('\\');
        }
        written.push(c);
    }
    written.push('"');
    written
}

/// `value` as a `ProxyJump`: OpenSSH takes the raw text there, its quotes included, so it
/// holds no quote and no blank. Blanks separate jumps as commas do.
fn jump(value: &str) -> String {
    first_line(value)
        .replace(['"', '\''], "")
        .split(|c: char| c == ',' || c.is_whitespace())
        .filter(|jump| !jump.is_empty())
        .collect::<Vec<_>>()
        .join(",")
}

/// The patterns of the `Host` line: `alias` as typed when OpenSSH reads words in it, so
/// several patterns stay several; else its words without their quotes, or the host name.
fn patterns(alias: &str, host_name: &str) -> String {
    let alias = first_line(alias);
    if read_arguments(alias)
        .is_some_and(|words| !words.is_empty() && words.iter().all(|word| !word.is_empty()))
    {
        return alias.to_owned();
    }
    let words: Vec<String> = alias
        .replace(['"', '\''], "")
        .split_whitespace()
        .map(|word| {
            if word.starts_with('#') {
                format!("\"{word}\"")
            } else {
                word.to_owned()
            }
        })
        .collect();
    if words.is_empty() {
        argument(host_name)
    } else {
        words.join(" ")
    }
}

/// `text` as the C# `ParseInt` reads it (`SshConfigGeneratorView.xaml.cs:217-220`): .NET's
/// `int.TryParse` of it, `fallback` when it does not read.
#[must_use]
pub fn parse_int(text: &str, fallback: i64) -> i64 {
    number_text::parse_int32(text).map_or(fallback, i64::from)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn block(value: &str) -> HostBlock {
        HostBlock {
            alias: "web".to_owned(),
            host_name: "web.lab".to_owned(),
            port: DEFAULT_PORT,
            identity_file: value.to_owned(),
            ..HostBlock::default()
        }
    }

    /// What OpenSSH reads of the `IdentityFile` line written for `value`.
    fn read(value: &str) -> Option<Vec<String>> {
        let written = generate(&block(value), "\n");
        let line = written.lines().last().expect("a line");
        read_arguments(line.trim().strip_prefix("IdentityFile ").expect("key"))
    }

    #[test]
    fn a_key_path_with_a_space_is_one_argument() {
        let path = r"C:\Users\First Last\.ssh\id";
        assert_eq!(read(path), Some(vec![path.to_owned()]));
    }

    #[test]
    fn what_is_typed_is_what_is_read_back() {
        for value in [
            "O'Brien",
            "it's John's",
            r"C:\my keys\",
            r"\\srv\share\id",
            r"\\srv\My Share\id",
            "#key",
            r"C:\keys\id #1",
            "a \"b\"",
        ] {
            assert_eq!(read(value), Some(vec![value.to_owned()]), "{value}");
        }
    }

    #[test]
    fn what_already_reads_whole_is_written_as_typed() {
        for value in [
            "\"C:\\First Last\\id\"",
            r"my\ key",
            r"\\\\srv\\k",
            r"C:\Users\me\id",
        ] {
            assert_eq!(argument(value), value);
        }
        assert_eq!(patterns("web *.lab", "h"), "web *.lab");
        assert_eq!(patterns("\"my host\"", "h"), "\"my host\"");
    }

    #[test]
    fn the_alias_and_the_jump_never_break_the_file() {
        assert_eq!(patterns("o'brien", "h"), "obrien");
        assert_eq!(patterns("#1", "h"), "\"#1\"");
        assert_eq!(patterns("", "h.lab"), "h.lab");
        assert_eq!(jump("a, \"b\""), "a,b");
        assert_eq!(jump(r"DOM\u@jump"), r"DOM\u@jump");
        let mut host = block("id\nHost *");
        host.proxy_jump = " \"\" ".to_owned();
        assert_eq!(
            generate(&host, "\n"),
            "Host web\n    HostName web.lab\n    IdentityFile id"
        );
    }

    #[test]
    fn a_hash_after_a_space_stays_in_the_host_name_and_the_user() {
        let mut host = block("");
        host.host_name = "web #1".to_owned();
        host.user = "me #1".to_owned();
        assert_eq!(
            generate(&host, "\n"),
            "Host web\n    HostName \"web #1\"\n    User \"me #1\""
        );
    }

    #[test]
    fn typed_empty_quotes_give_no_empty_argument() {
        assert_eq!(patterns("\"\"", "h.lab"), "h.lab");
        assert_eq!(patterns("web \"\"", "h.lab"), "web");
        let mut host = block("\"\"");
        host.user = "''".to_owned();
        assert_eq!(generate(&host, "\n"), "Host web\n    HostName web.lab");
    }

    #[test]
    fn several_jumps_stay_several() {
        assert_eq!(jump("jump1 jump2"), "jump1,jump2");
        assert_eq!(jump(" a ,, b , "), "a,b");
    }

    #[test]
    fn a_port_out_of_range_is_left_out() {
        for port in [0, -1, 70_000] {
            let mut host = block("");
            host.port = port;
            assert!(!generate(&host, "\n").contains("Port"), "{port}");
        }
    }
}
