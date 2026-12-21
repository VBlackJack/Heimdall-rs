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

//! A profile's local port forward (`ssh -L`), as the C# `SshLocalForwardSpec`
//! (`Heimdall.Core/Ssh/SshLocalForwardSpec.cs`): `[bind_address:]local_port remote_host:remote_port`
//! or the compact `[bind_address:]local_port:remote_host:remote_port`, kept in a profile as the
//! text it was written in.
//!
//! The listener is restricted to the loopback addresses, as the C#: a blank, wildcard or external
//! bind address becomes `127.0.0.1`, and only `::1` stays `::1`. The host rule is the C#
//! `InputValidator.IsValidSshHost`, which differs from the shared-session one (no underscore,
//! but `127.1` and `0x7f.1` read as addresses, as `IPAddress.TryParse` does).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Lowest port, as the C# `InputValidator.ValidatePortRange`.
const PORT_MIN: u32 = 1;
/// Highest port.
const PORT_MAX: u32 = 65535;
/// Longest host name, as the C# `InputValidator.MaxFqdnLength`.
const MAX_FQDN_LEN: usize = 255;
/// Longest label of a host name, as the C# `InputValidator.MaxDnsLabelLength`.
const MAX_LABEL_LEN: usize = 63;
/// Longest dotted IPv4 form, in parts.
const IPV4_PARTS_MAX: usize = 4;

/// The loopback address a forward listens on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LoopbackBind {
    /// `127.0.0.1`, the default.
    #[default]
    V4,
    /// `::1`.
    V6,
}

impl LoopbackBind {
    /// The address.
    #[must_use]
    pub const fn address(self) -> IpAddr {
        match self {
            Self::V4 => IpAddr::V4(Ipv4Addr::LOCALHOST),
            Self::V6 => IpAddr::V6(Ipv6Addr::LOCALHOST),
        }
    }
}

/// Why a rule is not a local forward; the kind only, never the text, so a log can say it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocalForwardError {
    /// Nothing but blanks.
    Blank,
    /// Not one of the two shapes.
    Shape,
    /// A port is not a number from 1 to 65535.
    Port,
    /// A host is not a host name or an address.
    Host,
}

/// A validated local forward.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalForward {
    /// The loopback address it listens on.
    pub bind: LoopbackBind,
    /// The port of this computer it listens on.
    pub local_port: u16,
    /// Where its connections go, from the server (no brackets).
    pub remote_host: String,
    /// The port there.
    pub remote_port: u16,
}

impl LocalForward {
    /// Reads a rule such as `8080 127.0.0.1:80`, `127.0.0.1:8080 db.internal:5432` or
    /// `8080:db.internal:5432`, as the C# `SshLocalForwardSpec.TryParse`.
    ///
    /// # Errors
    ///
    /// The [`LocalForwardError`] that says what is wrong.
    pub fn parse(raw: &str) -> Result<Self, LocalForwardError> {
        Self::parse_noting_bind(raw).map(|(forward, _)| forward)
    }

    /// [`Self::parse`], and whether the rule asked to listen somewhere that is not loopback,
    /// which the forward does not do.
    ///
    /// # Errors
    ///
    /// The [`LocalForwardError`] that says what is wrong.
    pub fn parse_noting_bind(raw: &str) -> Result<(Self, bool), LocalForwardError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(LocalForwardError::Blank);
        }
        let tokens: Vec<&str> = trimmed.split_whitespace().collect();
        let (local, remote) = match tokens.as_slice() {
            [local, remote] => ((*local).to_owned(), (*remote).to_owned()),
            [_] => {
                // Compact form, bracketed IPv6 literals respected.
                let parts =
                    split_colon_outside_brackets(trimmed).ok_or(LocalForwardError::Shape)?;
                match parts.as_slice() {
                    [a, b, c] => ((*a).to_owned(), format!("{b}:{c}")),
                    [a, b, c, d] => (format!("{a}:{b}"), format!("{c}:{d}")),
                    _ => return Err(LocalForwardError::Shape),
                }
            }
            _ => return Err(LocalForwardError::Shape),
        };
        let (bind, local_port, bind_dropped) = parse_bind_and_port(&local)?;
        let (remote_host, remote_port) = parse_host_and_port(&remote)?;
        let forward = Self {
            bind,
            local_port,
            remote_host,
            remote_port,
        };
        Ok((forward, bind_dropped))
    }

    /// The compact rule, as the C# `ToCanonicalString`: `local:host:port`, with the bind
    /// address in front only when it is not `127.0.0.1`.
    #[must_use]
    pub fn canonical(&self) -> String {
        let host = format_host(&self.remote_host);
        match self.bind {
            LoopbackBind::V4 => format!("{}:{host}:{}", self.local_port, self.remote_port),
            LoopbackBind::V6 => format!("[::1]:{}:{host}:{}", self.local_port, self.remote_port),
        }
    }
}

/// `host`, in brackets when it is an IPv6 literal, as the C# `FormatHost`.
fn format_host(host: &str) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_owned()
    }
}

/// Splits `input` at the colons outside brackets, as the C# `SplitColonOutsideBrackets`.
fn split_colon_outside_brackets(input: &str) -> Option<Vec<&str>> {
    let mut parts = Vec::with_capacity(4);
    let mut start = 0;
    let mut inside = false;
    for (at, ch) in input.char_indices() {
        match ch {
            '[' => {
                if inside {
                    return None;
                }
                inside = true;
            }
            ']' => {
                if !inside {
                    return None;
                }
                inside = false;
            }
            ':' if !inside => {
                parts.push(&input[start..at]);
                start = at + 1;
            }
            _ => {}
        }
    }
    if inside {
        return None;
    }
    parts.push(&input[start..]);
    Some(parts)
}

/// `text` as a port: digits alone, as the C# `NumberStyles.None`, from 1 to 65535.
fn parse_port(text: &str) -> Option<u16> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let value = text.parse::<u32>().ok()?;
    if (PORT_MIN..=PORT_MAX).contains(&value) {
        u16::try_from(value).ok()
    } else {
        None
    }
}

/// The bind address and port of the local part, as the C# `TryParseBindAndPort`, and whether
/// an address that is not loopback was asked for.
fn parse_bind_and_port(value: &str) -> Result<(LoopbackBind, u16, bool), LocalForwardError> {
    let Some(colon) = value.rfind(':') else {
        return parse_port(value)
            .map(|port| (LoopbackBind::V4, port, false))
            .ok_or(LocalForwardError::Port);
    };
    let host = value[..colon].trim_matches(['[', ']']);
    let port = parse_port(&value[colon + 1..]).ok_or(LocalForwardError::Port)?;
    // Only loopback binds are kept: anything else valid falls back to 127.0.0.1.
    if host.trim().is_empty()
        || host.eq_ignore_ascii_case("localhost")
        || host == "127.0.0.1"
        || host == "::1"
    {
        let bind = if host == "::1" {
            LoopbackBind::V6
        } else {
            LoopbackBind::V4
        };
        // A blank address listens on every interface.
        return Ok((bind, port, host.trim().is_empty()));
    }
    if !is_valid_ssh_host(host) {
        return Err(LocalForwardError::Host);
    }
    let loopback = dotnet_ip_address(host).is_some_and(|address| address.is_loopback());
    Ok((LoopbackBind::V4, port, !loopback))
}

/// The host and port of the remote part, as the C# `TryParseHostAndPort`.
fn parse_host_and_port(value: &str) -> Result<(String, u16), LocalForwardError> {
    let colon = match value.rfind(':') {
        Some(colon) if colon > 0 && colon + 1 < value.len() => colon,
        _ => return Err(LocalForwardError::Shape),
    };
    let host = value[..colon].trim_matches(['[', ']']);
    if !is_valid_ssh_host(host) {
        return Err(LocalForwardError::Host);
    }
    let port = parse_port(&value[colon + 1..]).ok_or(LocalForwardError::Port)?;
    Ok((host.to_owned(), port))
}

/// Whether `host` can be an SSH target, as the C# `InputValidator.IsValidSshHost`: a domain
/// name or an IPv4 address by the `Address` pattern, or anything `IPAddress.TryParse` reads.
#[must_use]
pub fn is_valid_ssh_host(host: &str) -> bool {
    !host.trim().is_empty() && (is_valid_domain(host) || dotnet_ip_address(host).is_some())
}

/// The C# `ValidateDomain`: a leading wildcard or dot is stripped, then the `Address` pattern
/// and the DNS rules apply.
fn is_valid_domain(host: &str) -> bool {
    let stripped = host.trim().trim_start_matches(['*', '.']);
    if stripped.is_empty() {
        return false;
    }
    let value = stripped.trim();
    if value.is_empty() || value.len() > MAX_FQDN_LEN {
        return false;
    }
    if !(is_strict_ipv4(value) || is_hostname(value)) {
        return false;
    }
    // The DNS rules: no empty or edge-hyphen label, none too long.
    if ["..", ".-", "-."].iter().any(|bad| value.contains(bad)) {
        return false;
    }
    value.split('.').all(|label| {
        label.len() <= MAX_LABEL_LEN && !label.starts_with('-') && !label.ends_with('-')
    })
}

/// Four decimal octets of up to three digits, none above 255, as the C# `Address` pattern.
fn is_strict_ipv4(value: &str) -> bool {
    let parts: Vec<&str> = value.split('.').collect();
    parts.len() == IPV4_PARTS_MAX
        && parts.iter().all(|part| {
            (1..=3).contains(&part.len())
                && part.bytes().all(|byte| byte.is_ascii_digit())
                && part.parse::<u16>().is_ok_and(|octet| octet <= 255)
        })
}

/// A letter first, then letters, digits and hyphens; further labels start with a letter or a
/// digit, as the C# `Address` pattern.
fn is_hostname(value: &str) -> bool {
    let mut labels = value.split('.');
    let first_ok = labels.next().is_some_and(|label| {
        label
            .bytes()
            .next()
            .is_some_and(|byte| byte.is_ascii_alphabetic())
            && label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    });
    first_ok
        && labels.all(|label| {
            label
                .bytes()
                .next()
                .is_some_and(|byte| byte.is_ascii_alphanumeric())
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
}

/// What .NET `IPAddress.TryParse` reads as an address: IPv6 (in brackets or not, with a
/// scope), and IPv4 in one to four parts, each decimal, octal (leading 0) or hexadecimal (0x),
/// the last filling the bytes left.
pub(crate) fn dotnet_ip_address(host: &str) -> Option<IpAddr> {
    if host.contains(':') {
        let inner = host
            .strip_prefix('[')
            .and_then(|rest| rest.strip_suffix(']'))
            .unwrap_or(host);
        let address = inner.split_once('%').map_or(inner, |(address, _)| address);
        return address.parse::<Ipv6Addr>().ok().map(IpAddr::V6);
    }
    let parts: Vec<&str> = host.split('.').collect();
    if parts.is_empty() || parts.len() > IPV4_PARTS_MAX {
        return None;
    }
    let mut values = Vec::with_capacity(parts.len());
    for part in &parts {
        values.push(dotnet_number(part)?);
    }
    let (last, leading) = values.split_last()?;
    // Every part but the last is one byte; the last fills the remaining bytes.
    let room = IPV4_PARTS_MAX - leading.len();
    let last_max = if room >= 4 {
        u64::from(u32::MAX)
    } else {
        (1_u64 << (8 * room)) - 1
    };
    if !(leading.iter().all(|value| *value <= 255) && *last <= last_max) {
        return None;
    }
    // Leading parts are the high bytes, the last fills the low ones.
    let mut packed = *last;
    for (index, value) in leading.iter().enumerate() {
        packed |= *value << (8 * (IPV4_PARTS_MAX - 1 - index));
    }
    u32::try_from(packed)
        .ok()
        .map(|bits| IpAddr::V4(Ipv4Addr::from(bits)))
}

/// One part of a dotted address: decimal, octal with a leading 0, hexadecimal with 0x.
fn dotnet_number(part: &str) -> Option<u64> {
    if part.is_empty() {
        return None;
    }
    let (digits, radix) =
        if let Some(hex) = part.strip_prefix("0x").or_else(|| part.strip_prefix("0X")) {
            (hex, 16)
        } else if part.len() > 1 && part.starts_with('0') {
            (&part[1..], 8)
        } else {
            (part, 10)
        };
    if digits.is_empty() || !digits.chars().all(|ch| ch.is_digit(radix)) {
        return None;
    }
    u64::from_str_radix(digits, radix).ok()
}
