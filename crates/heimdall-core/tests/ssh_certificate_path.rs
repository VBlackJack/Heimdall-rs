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

//! The OpenSSH user certificate an SSH profile or gateway names: how it is stored, read from
//! the C# document and from an OpenSSH config, and what an import takes away.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use heimdall_core::import::csharp;
use heimdall_core::import::openssh::{self, Code, Level};
use heimdall_core::import::trust::{ClearedPath, PathField};
use heimdall_core::profile::{ProfileId, SshGateway, SshProfile};

const SERVER: &str = r#"{"id":"s","displayName":"srv","remoteServer":"s.lab","connectionType":"SSH","sshKeyPath":"C:\\k\\id","sshCertificatePath":"C:\\k\\id-cert.pub"}"#;

fn imported(server: &str, gateways: &str) -> csharp::ImportReport {
    let text = format!(r#"{{"servers":[{server}],"gateways":{gateways}}}"#);
    csharp::import(&text, None).expect("document")
}

fn profile() -> SshProfile {
    imported(SERVER, "[]").profiles.remove(0)
}

fn gateway() -> SshGateway {
    let gateways = r#"[{"id":"g","name":"gw","host":"gw.lab","keyPath":"C:\\k\\gw","sshCertificatePath":"C:\\k\\gw-cert.pub"}]"#;
    imported(SERVER, gateways).gateways.remove(0)
}

#[test]
fn the_certificate_path_is_stored_when_set_and_left_out_when_not() {
    let mut profile = profile();
    let text = toml::to_string(&profile).expect("toml");
    assert!(text.contains("certificate_path"), "{text}");
    let again: SshProfile = toml::from_str(&text).expect("read back");
    assert_eq!(again, profile);

    profile.certificate_path = None;
    let text = toml::to_string(&profile).expect("toml");
    assert!(!text.contains("certificate_path"), "{text}");
    // A file written before the field existed reads as none.
    let old: SshProfile = toml::from_str(&text).expect("read");
    assert_eq!(old.certificate_path, None);

    let mut gateway = gateway();
    let text = toml::to_string(&gateway).expect("toml");
    let again: SshGateway = toml::from_str(&text).expect("read back");
    assert_eq!(again, gateway);
    gateway.certificate_path = None;
    assert!(
        !toml::to_string(&gateway)
            .expect("toml")
            .contains("certificate_path")
    );
}

#[test]
fn a_gateway_is_the_hop_it_is_with_its_certificate() {
    let gateway = gateway();
    assert_eq!(
        gateway.as_hop().certificate_path.as_deref(),
        Some(Path::new(r"C:\k\gw-cert.pub"))
    );
}

#[test]
fn the_csharp_document_maps_both_paths_trimmed_and_a_blank_one_to_none() {
    let report = imported(SERVER, "[]");
    assert_eq!(
        report.profiles[0].certificate_path.as_deref(),
        Some(Path::new(r"C:\k\id-cert.pub"))
    );
    let gateway = gateway();
    assert_eq!(
        gateway.certificate_path.as_deref(),
        Some(Path::new(r"C:\k\gw-cert.pub"))
    );

    let padded = r#"{"id":"s","displayName":"srv","remoteServer":"s.lab","connectionType":"SSH","sshCertificatePath":" C:\\k\\id-cert.pub "}"#;
    assert_eq!(
        imported(padded, "[]").profiles[0]
            .certificate_path
            .as_deref(),
        Some(Path::new(r"C:\k\id-cert.pub")),
        "trimmed, as the C# trims it"
    );
    for blank in [r#""""#, r#""  ""#, "null"] {
        let server = format!(
            r#"{{"id":"s","displayName":"srv","remoteServer":"s.lab","connectionType":"SSH","sshCertificatePath":{blank}}}"#
        );
        let gateways =
            format!(r#"[{{"id":"g","name":"gw","host":"gw.lab","sshCertificatePath":{blank}}}]"#);
        let report = imported(&server, &gateways);
        assert_eq!(report.profiles[0].certificate_path, None, "{blank}");
        assert_eq!(report.gateways[0].certificate_path, None, "{blank}");
    }
}

#[test]
fn an_import_clears_a_certificate_on_a_share_and_keeps_a_local_one() {
    let share = r#"{"id":"share","displayName":"a","remoteServer":"a.lab","connectionType":"SSH","sshKeyPath":"C:\\k\\id","sshCertificatePath":"\\\\evil\\s\\c-cert.pub"}"#;
    let gateways = r#"[{"id":"g","name":"hop","host":"gw.lab","keyPath":"C:\\k\\gw","sshCertificatePath":"//evil/s/gw-cert.pub"}]"#;
    let text = format!(r#"{{"servers":[{share},{SERVER}],"gateways":{gateways}}}"#);
    let mut report = csharp::import(&text, None).expect("document");

    report.reset_trust();

    assert_eq!(report.profiles[0].certificate_path, None);
    assert_eq!(
        report.profiles[0].key_path.as_deref(),
        Some(Path::new(r"C:\k\id"))
    );
    assert_eq!(
        report.profiles[1].certificate_path.as_deref(),
        Some(Path::new(r"C:\k\id-cert.pub")),
        "a local one stays"
    );
    assert_eq!(report.gateways[0].certificate_path, None);
    let cleared: Vec<(PathField, String)> = report
        .trust_reset
        .iter()
        .flat_map(|reset| &reset.cleared)
        .map(|ClearedPath { field, value }| (*field, value.clone()))
        .collect();
    assert!(cleared.contains(&(PathField::SshCertificate, r"\\evil\s\c-cert.pub".to_owned())));
    assert!(cleared.contains(&(
        PathField::GatewayCertificate,
        "//evil/s/gw-cert.pub".to_owned()
    )));
}

fn only(text: &str, home: Option<&Path>) -> openssh::Candidate {
    let parsed = openssh::parse(text, home);
    assert_eq!(parsed.candidates.len(), 1, "{:?}", parsed.candidates);
    parsed.candidates.into_iter().next().expect("one")
}

#[test]
fn an_openssh_certificate_file_is_read_with_its_tilde_expanded_and_the_first_one_wins() {
    let home = Path::new("C:/home/alice");
    let candidate = only(
        "Host a\n  HostName a.lab\n  IdentityFile ~/.ssh/id\n  CertificateFile ~/.ssh/first-cert.pub\n  CertificateFile C:/etc/second-cert.pub\n",
        Some(home),
    );
    let expected = home.join(".ssh").join("first-cert.pub");
    assert_eq!(
        candidate.certificate_file.as_deref().map(Path::new),
        Some(expected.as_path())
    );
    let parsed = openssh::parse(
        "Host a\n  HostName a.lab\n  CertificateFile C:/c/x-cert.pub\n",
        None,
    );
    assert!(
        !parsed
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == Code::UnknownDirectiveIgnored),
        "CertificateFile is a directive that is read"
    );
}

#[test]
fn an_openssh_certificate_file_with_a_token_or_a_relative_path_is_dropped_and_said() {
    for value in [
        "%d/.ssh/id-cert.pub",
        "/keys/%r-cert.pub",
        "relative/id-cert.pub",
        r"\rooted\id-cert.pub",
    ] {
        let parsed = openssh::parse(
            &format!("Host a\n  HostName a.lab\n  CertificateFile {value}\n"),
            None,
        );
        assert_eq!(parsed.candidates[0].certificate_file, None, "{value}");
        let said: Vec<_> = parsed
            .diagnostics
            .iter()
            .filter(|diagnostic| diagnostic.code == Code::CertificateFileDropped)
            .collect();
        assert_eq!(said.len(), 1, "{value}");
        assert_eq!(said[0].level, Level::Warning);
        assert_eq!(said[0].line, 3);
    }
    let kept = only(
        "Host a\n  HostName a.lab\n  CertificateFile C:/k/100%%-cert.pub\n",
        None,
    );
    assert_eq!(kept.certificate_file.as_deref(), Some("C:/k/100%-cert.pub"));
    // The first value decides, even when it was dropped.
    let first = only(
        "Host a\n  HostName a.lab\n  CertificateFile %d/x\n  CertificateFile C:/k/second-cert.pub\n",
        None,
    );
    assert_eq!(first.certificate_file, None);
}

#[test]
fn an_openssh_import_gives_the_certificate_to_the_profile_and_not_to_its_gateways() {
    let text = "Host edge\n  HostName edge.lab\n  IdentityFile C:/k/edge\n  CertificateFile C:/k/edge-cert.pub\nHost app\n  HostName app.lab\n  ProxyJump edge\n  IdentityFile C:/k/app\n  CertificateFile C:/k/app-cert.pub\n";
    let parsed = openssh::parse(text, None);
    let app = parsed
        .candidates
        .iter()
        .find(|candidate| candidate.alias == "app")
        .expect("app")
        .clone();
    let mut counter = 0_u32;
    let mut new_id = || {
        counter += 1;
        ProfileId::new(format!("id{counter}"))
    };
    let plan = openssh::plan(&[app], &HashSet::<String>::new(), &[], &mut new_id);
    assert_eq!(
        plan.profiles[0].certificate_path,
        Some(PathBuf::from("C:/k/app-cert.pub"))
    );
    assert_eq!(plan.gateways.len(), 1);
    assert_eq!(
        plan.gateways[0].certificate_path, None,
        "a ProxyJump gateway gets no CertificateFile, as the C# importer"
    );
}
