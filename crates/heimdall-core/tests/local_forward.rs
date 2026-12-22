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

//! The local forward rule, with the cases of the C# `SshLocalForwardSpecTests` and the host and
//! port rules of `InputValidator` it leans on.

use heimdall_core::local_forward::{
    LocalForward, LocalForwardError, LoopbackBind, is_valid_ssh_host,
};

fn parsed(raw: &str) -> LocalForward {
    LocalForward::parse(raw).unwrap_or_else(|error| panic!("{raw:?}: {error:?}"))
}

#[test]
fn the_csharp_valid_specs_are_read() {
    for (raw, bind, local, host, remote) in [
        ("8080 127.0.0.1:80", LoopbackBind::V4, 8080, "127.0.0.1", 80),
        (
            "127.0.0.1:5432 db.internal:5432",
            LoopbackBind::V4,
            5432,
            "db.internal",
            5432,
        ),
        ("9090:10.0.0.5:443", LoopbackBind::V4, 9090, "10.0.0.5", 443),
        (
            "::1:8443 app.local:443",
            LoopbackBind::V6,
            8443,
            "app.local",
            443,
        ),
        (
            "[::1]:8443:app.local:443",
            LoopbackBind::V6,
            8443,
            "app.local",
            443,
        ),
        (
            "  8080:db.internal:5432  ",
            LoopbackBind::V4,
            8080,
            "db.internal",
            5432,
        ),
        (
            "127.0.0.1:8080:db.internal:5432",
            LoopbackBind::V4,
            8080,
            "db.internal",
            5432,
        ),
        (
            "8080:[2001:db8::1]:22",
            LoopbackBind::V4,
            8080,
            "2001:db8::1",
            22,
        ),
    ] {
        let forward = parsed(raw);
        assert_eq!(
            (
                forward.bind,
                forward.local_port,
                forward.remote_host.as_str(),
                forward.remote_port
            ),
            (bind, local, host, remote),
            "{raw}"
        );
    }
}

#[test]
fn the_csharp_invalid_specs_are_refused() {
    for raw in [
        "",
        "   ",
        "0 127.0.0.1:80",
        "70000 127.0.0.1:80",
        "8080 bad host:80",
        "8080 127.0.0.1:0",
    ] {
        assert!(LocalForward::parse(raw).is_err(), "{raw:?}");
    }
}

#[test]
fn the_reason_names_the_kind_of_fault() {
    assert_eq!(LocalForward::parse("  "), Err(LocalForwardError::Blank));
    assert_eq!(
        LocalForward::parse("8080:db"),
        Err(LocalForwardError::Shape)
    );
    assert_eq!(LocalForward::parse("a b c"), Err(LocalForwardError::Shape));
    assert_eq!(
        LocalForward::parse("8080 db:70000"),
        Err(LocalForwardError::Port)
    );
    assert_eq!(
        LocalForward::parse("8080 bad_host:80"),
        Err(LocalForwardError::Host)
    );
}

#[test]
fn a_port_is_digits_alone_from_1_to_65535() {
    // The C# `NumberStyles.None`: no sign, no space, no digit group.
    for raw in [
        "+8080 db:80",
        "8080 db:+80",
        "-1 db:80",
        "8 080 db:80",
        "8080 db:65536",
        "99999999999 db:80",
        "8080 db:",
    ] {
        assert!(LocalForward::parse(raw).is_err(), "{raw:?}");
    }
    assert_eq!(parsed("1 db:65535").remote_port, 65535);
}

#[test]
fn an_external_bind_address_falls_back_to_the_loopback_and_a_bad_one_is_refused() {
    for raw in [
        "0.0.0.0:8080 db:80",
        "192.168.1.5:8080 db:80",
        "example.com:8080 db:80",
        "localhost:8080 db:80",
        "LOCALHOST:8080 db:80",
        "0.0.0.0:8080:db:80",
    ] {
        assert_eq!(parsed(raw).bind, LoopbackBind::V4, "{raw}");
    }
    assert_eq!(parsed("[::1]:8080 db:80").bind, LoopbackBind::V6);
    // A bind host that is no host at all is a bad rule, not a loopback one.
    for raw in ["bad_host:8080 db:80", "a;b:8080 db:80"] {
        assert_eq!(
            LocalForward::parse(raw),
            Err(LocalForwardError::Host),
            "{raw}"
        );
    }
}

#[test]
fn the_canonical_form_is_the_compact_one_and_reads_back_the_same() {
    for (raw, canonical) in [
        ("8080 127.0.0.1:80", "8080:127.0.0.1:80"),
        ("localhost:8080 db.internal:5432", "8080:db.internal:5432"),
        ("0.0.0.0:8080 db.internal:5432", "8080:db.internal:5432"),
        ("::1:8443 app.local:443", "[::1]:8443:app.local:443"),
        ("8080 [2001:db8::1]:22", "8080:[2001:db8::1]:22"),
    ] {
        let forward = parsed(raw);
        assert_eq!(forward.canonical(), canonical, "{raw}");
        assert_eq!(parsed(canonical), forward, "{canonical}");
    }
}

#[test]
fn the_bind_is_a_loopback_address() {
    assert!(LoopbackBind::V4.address().is_loopback());
    assert!(LoopbackBind::V6.address().is_loopback());
    assert!(LoopbackBind::V4.address().is_ipv4());
    assert!(LoopbackBind::V6.address().is_ipv6());
}

#[test]
fn a_host_is_valid_as_the_csharp_validator_reads_it() {
    for accepted in [
        "db.internal",
        "localhost",
        "a",
        "a-b.example.com",
        "host1.example.com",
        "db.1abc.com",
        "10.0.0.5",
        "255.255.255.255",
        "010.001.000.001",
        // `IPAddress.TryParse` reads these as addresses.
        "127.1",
        "1",
        "0x7f.0.0.1",
        "017700000001",
        "::1",
        "[::1]",
        "fe80::1%2",
        "2001:db8::1",
        "::ffff:1.2.3.4",
        // The validator strips a leading wildcard or dot before it checks.
        "*.example.com",
        ".example.com",
    ] {
        assert!(is_valid_ssh_host(accepted), "{accepted:?}");
    }
    for refused in [
        "",
        "   ",
        // An underscore is no part of a name here (the shared-session rule would allow it).
        "bad_host",
        "a b",
        "a;b",
        "-x.com",
        "x-.com",
        "db..internal",
        "db.-x",
        // A name must start with a letter.
        "3com.local",
        "300.1.1.1",
        "1.2.3.4.5",
        "0x",
        "::g",
        "[::1",
        "db.internal:80",
    ] {
        assert!(!is_valid_ssh_host(refused), "{refused:?}");
    }
    assert!(
        !is_valid_ssh_host(&format!("a{}", ".b".repeat(130))),
        "over 255"
    );
    assert!(!is_valid_ssh_host(&"a".repeat(64)), "a label over 63");
    assert!(is_valid_ssh_host(&"a".repeat(63)));
}

#[test]
fn a_star_listener_is_refused_outside_the_openssh_import() {
    assert_eq!(
        LocalForward::parse("*:8080:db:80"),
        Err(LocalForwardError::Host)
    );
}
