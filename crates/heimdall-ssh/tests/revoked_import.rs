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

//! The import of a `known_hosts` file leaves out the plain keys the same file revokes, for the
//! server and the port the revocation names, whatever form its pattern or its key takes.

mod common;

use common::{host_private_key, host_public_key};
use heimdall_ssh::known_hosts_import::{parse, without_revoked};
use russh::keys::ssh_key::certificate::{Builder, CertType};

const KEY: &str = "host-ed25519";

fn key_text() -> String {
    host_public_key(KEY)
        .to_openssh()
        .expect("openssh")
        .split_whitespace()
        .take(2)
        .collect::<Vec<_>>()
        .join(" ")
}

/// The servers `text` still gives a key for, as `host:port`.
fn kept(text: &str) -> Vec<String> {
    let (candidates, _) = without_revoked(text, parse(text).candidates);
    candidates
        .iter()
        .map(|candidate| format!("{}:{}", candidate.host, candidate.port))
        .collect()
}

#[test]
fn a_hashed_revocation_leaves_out_the_server_it_hashes() {
    // The hash `ssh-keygen -H` makes of `web.corp`.
    let text = format!(
        "web.corp {key}\ndb.corp {key}\n@revoked |1|BCGj42NTgv14xqQHmJXYVzCuooc=|TpFdR3Oe3vKiEzA7t0XPQT3r1sY= {key}\n",
        key = key_text()
    );
    assert_eq!(kept(&text), ["db.corp:22"]);
}

#[test]
fn a_revocation_of_a_port_leaves_out_that_port_only() {
    let text = format!(
        "[web.lab]:2222 {key}\nweb.lab {key}\n@revoked [web.lab]:2222 {key}\n",
        key = key_text()
    );
    assert_eq!(kept(&text), ["web.lab:22"]);
}

#[test]
fn a_revoked_certificate_revokes_the_key_it_certifies() {
    let subject = host_public_key(KEY);
    let mut builder =
        Builder::new([3; 16], subject.key_data().clone(), 0, 4_000_000_000).expect("builder");
    builder.cert_type(CertType::Host).expect("type");
    builder.key_id("host-1").expect("key id");
    builder.valid_principal("web.lab").expect("principal");
    let certificate = builder
        .sign(&host_private_key("host-ed25519-other"))
        .expect("signed");
    let certificate = certificate.to_openssh().expect("openssh");
    let certificate = certificate
        .split_whitespace()
        .take(2)
        .collect::<Vec<_>>()
        .join(" ");
    let text = format!(
        "web.lab {key}\ndb.lab {key}\n@revoked web.lab {certificate}\n",
        key = key_text()
    );
    assert_eq!(kept(&text), ["db.lab:22"]);
}

#[test]
fn a_source_with_crlf_lines_and_indented_markers_is_read() {
    let text = format!(
        "web.lab {key}\r\n  @revoked web.lab {key}\r\n",
        key = key_text()
    );
    assert!(kept(&text).is_empty());
}
