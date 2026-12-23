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

//! What an import takes away from a file written elsewhere, as the C# Heimdall 2026.12: the
//! switches that give a remote host a reach into this computer turned off, a key or ICA path on
//! a share or a device cleared, `null` entries and unusable gateway hosts left out, the groups
//! of an `RDCMan` file inherited through, and a `MobaXterm` port out of range the default.

use heimdall_core::import::csharp::{self, SkipReason};
use heimdall_core::import::rdp_file::{self, Patch};
use heimdall_core::import::trust::{
    ClearedPath, PathField, ResetSubject, TrustReset, TrustSwitch, reset_rdp, reset_turned_on,
};
use heimdall_core::import::{mobaxterm, rdcman};
use heimdall_core::profile::{ProfileId, RdpDefaults};

const SSH_SERVER: &str = r#"{"id":"ssh","displayName":"jump","remoteServer":"j.lab","connectionType":"SSH","sshAgentForwarding":true,"sshX11Forwarding":true,"sshKeyPath":"\\\\evil\\share\\id_rsa"}"#;
const RDP_SERVER: &str = r#"{"id":"rdp","displayName":"desk","remoteServer":"d.lab","connectionType":"RDP","rdpUseGlobalDefaults":false,"rdpRedirectDrives":true,"rdpRedirectUsb":true,"rdpRedirectWebcam":true,"rdpRedirectComPorts":true,"rdpRedirectSmartCards":true,"rdpRedirectPrinters":true}"#;
const CITRIX_SERVER: &str = r#"{"id":"cx","displayName":"app","remoteServer":"c.lab","connectionType":"CITRIX","citrixIcaFilePath":"\\\\?\\UNC\\evil\\share\\app.ica"}"#;

fn document(servers: &[&str], gateways: &str) -> String {
    format!(
        r#"{{"servers":[{}],"gateways":{gateways}}}"#,
        servers.join(",")
    )
}

#[test]
fn a_null_server_entry_is_skipped_and_the_rest_of_the_file_is_read() {
    let text = format!(r#"{{"servers":[null,{SSH_SERVER},null],"gateways":[null]}}"#);
    let report = csharp::import(&text, None).expect("a null entry never fails the file");
    assert_eq!(report.profiles.len(), 1);
    assert!(report.skipped.is_empty(), "{:?}", report.skipped);
    assert!(report.gateways.is_empty());

    // The first export format, a bare array.
    let report = csharp::import(&format!("[null,{SSH_SERVER}]"), None).expect("array");
    assert_eq!(report.profiles.len(), 1);

    // A server left out says its place in the file, nulls counted.
    let bad = r#"{"id":"","displayName":"x","remoteServer":"h","connectionType":"SSH"}"#;
    let report = csharp::import(&format!("[null,{bad}]"), None).expect("array");
    assert_eq!(report.skipped.len(), 1);
    assert_eq!(report.skipped[0].position, Some(2));
}

#[test]
fn a_gateway_host_is_checked_like_any_host() {
    let gateways = r#"[
        {"id":"ok","name":"ok","host":"gw.lab"},
        {"id":"bad","name":"bad","host":"gw.lab -o ProxyCommand=x"},
        {"id":"v6","name":"v6","host":"fe80::1"}
    ]"#;
    let report = csharp::import(&document(&[], gateways), None).expect("document");
    let kept: Vec<&str> = report
        .gateways
        .iter()
        .map(|gateway| gateway.host.as_str())
        .collect();
    assert_eq!(kept, ["gw.lab", "fe80::1"]);
    assert_eq!(report.skipped.len(), 1);
    assert_eq!(
        report.skipped[0].reason,
        SkipReason::InvalidHost("gw.lab -o ProxyCommand=x".to_owned())
    );
}

#[test]
fn resetting_trust_turns_the_switches_off_clears_the_paths_and_lists_each_profile() {
    let gateways = r#"[{"id":"g","name":"bastion","host":"gw.lab","keyPath":"//srv/keys/gw"}]"#;
    let text = document(&[SSH_SERVER, RDP_SERVER, CITRIX_SERVER], gateways);
    let mut report = csharp::import(&text, None).expect("document");
    assert!(report.profiles[0].forward_agent && report.profiles[0].x11_forwarding);
    assert!(report.rdp[0].redirect_drives && report.rdp[0].extras.redirect_usb);

    report.reset_trust();

    let ssh = &report.profiles[0];
    assert!(!ssh.forward_agent && !ssh.x11_forwarding);
    assert_eq!(ssh.key_path, None, "a key on a share is cleared");
    let rdp = &report.rdp[0];
    assert!(!rdp.redirect_drives);
    assert!(
        !rdp.extras.redirect_usb && !rdp.extras.redirect_webcam && !rdp.extras.redirect_com_ports
    );
    assert!(
        rdp.extras.redirect_smart_cards && rdp.extras.redirect_printers,
        "smart cards and printers are kept"
    );
    assert_eq!(report.citrix[0].ica_file, None);
    assert_eq!(report.gateways[0].key_path, None);

    assert_eq!(
        report.trust_reset,
        [
            TrustReset {
                subject: ResetSubject::Profile(ProfileId::new("ssh")),
                name: "jump".to_owned(),
                switches: vec![TrustSwitch::AgentForwarding, TrustSwitch::X11Forwarding],
                cleared: vec![ClearedPath {
                    field: PathField::SshKey,
                    value: r"\\evil\share\id_rsa".to_owned()
                }],
            },
            TrustReset {
                subject: ResetSubject::Profile(ProfileId::new("rdp")),
                name: "desk".to_owned(),
                switches: vec![
                    TrustSwitch::Drives,
                    TrustSwitch::Usb,
                    TrustSwitch::Webcam,
                    TrustSwitch::ComPorts
                ],
                cleared: Vec::new(),
            },
            TrustReset {
                subject: ResetSubject::Profile(ProfileId::new("cx")),
                name: "app".to_owned(),
                switches: Vec::new(),
                cleared: vec![ClearedPath {
                    field: PathField::IcaFile,
                    value: r"\\?\UNC\evil\share\app.ica".to_owned()
                }],
            },
            TrustReset {
                subject: ResetSubject::Gateway,
                name: "bastion".to_owned(),
                switches: Vec::new(),
                cleared: vec![ClearedPath {
                    field: PathField::GatewayKey,
                    value: "//srv/keys/gw".to_owned()
                }],
            },
        ]
    );
}

#[test]
fn a_profile_s_own_session_logging_turned_on_goes_back_to_inherit() {
    let servers = [
        r#"{"id":"s","displayName":"shell","remoteServer":"s.lab","connectionType":"SSH","sessionLoggingOverride":true}"#,
        r#"{"id":"o","displayName":"off","remoteServer":"o.lab","connectionType":"SSH","sessionLoggingOverride":false}"#,
        r#"{"id":"f","displayName":"files","remoteServer":"f.lab","connectionType":"SFTP","sessionLoggingOverride":true}"#,
        r#"{"id":"t","displayName":"switch","remoteServer":"t.lab","connectionType":"Telnet","sessionLoggingOverride":true}"#,
        r#"{"id":"l","displayName":"prompt","connectionType":"LOCAL","localShellExecutable":"pwsh","sessionLoggingOverride":true}"#,
    ];
    let mut report = csharp::import(&document(&servers, "[]"), None).expect("document");
    report.reset_trust();

    let ssh: Vec<_> = report
        .profiles
        .iter()
        .map(|profile| (profile.id.as_str(), profile.sftp, profile.session_logging))
        .collect();
    assert_eq!(
        ssh,
        [
            ("s", false, None),
            ("o", false, Some(false)),
            ("f", true, None),
        ]
    );
    assert_eq!(report.telnet[0].session_logging, None);
    assert_eq!(report.local[0].session_logging, None);

    let listed = |id: &str, name: &str| TrustReset {
        subject: ResetSubject::Profile(ProfileId::new(id)),
        name: name.to_owned(),
        switches: vec![TrustSwitch::SessionLogging],
        cleared: Vec::new(),
    };
    assert_eq!(
        report.trust_reset,
        [
            listed("s", "shell"),
            listed("t", "switch"),
            listed("l", "prompt"),
        ],
        "an SFTP profile has no such choice to turn back on"
    );
}

#[test]
fn a_local_key_and_profiles_without_switches_are_left_alone() {
    let local = r#"{"id":"l","displayName":"l","remoteServer":"l.lab","connectionType":"SSH","sshKeyPath":"C:\\keys\\id"}"#;
    let mut report = csharp::import(&document(&[local], "[]"), None).expect("document");
    report.reset_trust();
    assert_eq!(
        report.profiles[0]
            .key_path
            .as_deref()
            .map(|p| p.to_string_lossy().into_owned()),
        Some(r"C:\keys\id".to_owned())
    );
    assert!(report.trust_reset.is_empty());
}

#[test]
fn a_rdp_file_asking_for_redirections_is_told_and_replacing_keeps_the_users_own() {
    let file = rdp_file::parse(
        "full address:s:h.lab\nredirectdrives:i:1\nredirectcomports:i:1\n\
         usbdevicestoredirect:s:*\ncamerastoredirect:s:*\nredirectsmartcards:i:1\n\
         enablecredsspsupport:i:0\n",
    );
    let patch = Patch::of(&file).expect("patch");
    assert!(patch.turns_nla_off());
    assert_eq!(
        patch.trust_switches(),
        [
            TrustSwitch::Drives,
            TrustSwitch::Usb,
            TrustSwitch::Webcam,
            TrustSwitch::ComPorts
        ]
    );
    assert!(
        !Patch::of(&rdp_file::parse(
            "full address:s:h\nenablecredsspsupport:i:1\n"
        ))
        .expect("patch")
        .turns_nla_off()
    );

    let mut fresh = patch.new_profile(ProfileId::new("n"), "n".to_owned());
    assert_eq!(reset_rdp(&mut fresh).len(), 4);
    assert!(fresh.extras.redirect_smart_cards, "smart cards stay");
    assert!(fresh.allow_tls_only, "NLA is never turned back on");

    // Replacing: the drive the user had turned on stays; the others the file adds go.
    let mut before = patch.new_profile(ProfileId::new("r"), "r".to_owned());
    before.redirect_drives = true;
    before.extras.redirect_usb = false;
    before.extras.redirect_webcam = false;
    before.extras.redirect_com_ports = false;
    let mut after = before.clone();
    patch.apply(&mut after);
    let off = reset_turned_on(&before, &mut after, &RdpDefaults::default());
    assert_eq!(
        off,
        [TrustSwitch::Usb, TrustSwitch::Webcam, TrustSwitch::ComPorts]
    );
    assert!(after.redirect_drives, "the user's own switch is kept");
}

#[test]
fn an_rdcman_server_takes_its_account_and_gateway_from_any_parent_group() {
    let text = r#"<?xml version="1.0"?>
<RDCMan><file>
  <properties><name>estate</name></properties>
  <logonCredentials inherit="None"><userName>root-admin</userName><domain>CORP</domain></logonCredentials>
  <gatewaySettings inherit="None"><enabled>True</enabled><hostName>gw.corp</hostName></gatewaySettings>
  <group>
    <properties><name>EU</name></properties>
    <logonCredentials inherit="FromParent"/>
    <group>
      <properties><name>Paris</name></properties>
      <logonCredentials inherit="FromParent"/>
      <group>
        <properties><name>DMZ</name></properties>
        <server><properties><name>web.lab</name></properties></server>
      </group>
    </group>
  </group>
  <group>
    <properties><name>Own</name></properties>
    <gatewaySettings inherit="None"><enabled>False</enabled><hostName>never.corp</hostName></gatewaySettings>
    <server><properties><name>own.lab</name></properties></server>
  </group>
</file></RDCMan>"#;
    let parsed = rdcman::parse(text);
    let mut next = 0;
    let report = parsed.report(&mut || {
        next += 1;
        format!("id-{next}")
    });
    let web = report
        .rdp
        .iter()
        .find(|profile| profile.host == "web.lab")
        .expect("web");
    assert_eq!(web.username.as_deref(), Some("root-admin"));
    assert_eq!(web.domain.as_deref(), Some("CORP"));
    assert_eq!(web.extras.rd_gateway.as_deref(), Some("gw.corp"));
    let own = report
        .rdp
        .iter()
        .find(|profile| profile.host == "own.lab")
        .expect("own");
    assert_eq!(
        own.extras.rd_gateway, None,
        "a gateway switched off is none"
    );
    assert_eq!(own.username.as_deref(), Some("root-admin"));
}

#[test]
fn a_mobaxterm_port_above_65535_is_the_protocol_default() {
    let text = "[Bookmarks]\nbig= #109#0%big.lab%70000%root\nok= #109#0%ok.lab%2222%root\n";
    let parsed = mobaxterm::parse_with(text, &|_: &str| None);
    let mut next = 0;
    let report = parsed.report(&mut || {
        next += 1;
        format!("id-{next}")
    });
    assert!(report.skipped.is_empty(), "{:?}", report.skipped);
    let port = |host: &str| {
        report
            .profiles
            .iter()
            .find(|profile| profile.host == host)
            .map(|profile| profile.port)
    };
    assert_eq!(port("big.lab"), Some(22));
    assert_eq!(port("ok.lab"), Some(2222));
}

#[test]
fn a_folder_default_key_on_a_share_is_cleared_and_listed() {
    let settings = r#"{"groupDefaults":{
        "Prod":{"sshKeyPath":"\\\\evil\\share\\folder.key"},
        "Lab":{"sshKeyPath":"C:\\keys\\lab"}}}"#;
    let mut report = csharp::import(&document(&[], "[]"), Some(settings)).expect("document");
    assert_eq!(report.folder_defaults.len(), 2);
    report.reset_trust();
    let key = |folder: &str| {
        report
            .folder_defaults
            .iter()
            .find(|(path, _)| path == folder)
            .and_then(|(_, defaults)| defaults.key_path.clone())
    };
    assert_eq!(key("Prod"), None);
    assert!(key("Lab").is_some());
    assert_eq!(
        report.trust_reset,
        [TrustReset {
            subject: ResetSubject::Folder,
            name: "Prod".to_owned(),
            switches: Vec::new(),
            cleared: vec![ClearedPath {
                field: PathField::FolderKey,
                value: r"\\evil\share\folder.key".to_owned()
            }],
        }]
    );
}

#[test]
fn a_replace_follows_the_defaults_the_profile_follows() {
    // The profile follows defaults that share drives: its drives are on, whatever it stores.
    let defaults = RdpDefaults {
        redirect_drives: true,
        ..RdpDefaults::default()
    };
    let patch =
        Patch::of(&rdp_file::parse("full address:s:h\nredirectdrives:i:1\n")).expect("patch");
    let mut before = patch.new_profile(ProfileId::new("r"), "r".to_owned());
    before.redirect_drives = false;
    before.follow_defaults = true;
    let mut after = before.clone();
    patch.apply(&mut after);
    assert!(!after.follow_defaults && after.redirect_drives);
    assert!(
        reset_turned_on(&before, &mut after, &defaults).is_empty(),
        "drives were on already, through the defaults"
    );
    assert!(after.redirect_drives);
    // Without those defaults the same file turns drives on, and that is reset.
    let mut after = before.clone();
    patch.apply(&mut after);
    assert_eq!(
        reset_turned_on(&before, &mut after, &RdpDefaults::default()),
        [TrustSwitch::Drives]
    );
}

#[test]
fn an_rdcman_server_section_that_says_from_parent_takes_the_parent_s_and_the_file_ends_it() {
    let text = r#"<RDCMan><file>
  <properties><name>f</name></properties>
  <logonCredentials inherit="None"><userName>file-user</userName></logonCredentials>
  <group>
    <properties><name>G</name></properties>
    <logonCredentials inherit="None"><userName>group-user</userName></logonCredentials>
    <server>
      <properties><name>a.lab</name></properties>
      <logonCredentials inherit="FromParent"><userName>ignored</userName></logonCredentials>
    </server>
    <server>
      <properties><name>b.lab</name></properties>
      <logonCredentials inherit="None"><userName>own</userName></logonCredentials>
      <gatewaySettings inherit="None"><enabled>maybe</enabled><hostName>gw.lab</hostName></gatewaySettings>
    </server>
  </group>
</file>
<file>
  <properties><name>g</name></properties>
  <server><properties><name>c.lab</name></properties></server>
</file></RDCMan>"#;
    let mut next = 0;
    let report = rdcman::parse(text).report(&mut || {
        next += 1;
        format!("id-{next}")
    });
    let user = |host: &str| {
        report
            .rdp
            .iter()
            .find(|profile| profile.host == host)
            .map(|profile| (profile.username.clone(), profile.extras.rd_gateway.clone()))
    };
    assert_eq!(user("a.lab"), Some((Some("group-user".to_owned()), None)));
    assert_eq!(
        user("b.lab"),
        Some((Some("own".to_owned()), None)),
        "an enabled value that is not true is off"
    );
    assert_eq!(
        user("c.lab"),
        Some((None, None)),
        "the first file's account does not reach the second file's server"
    );
}
