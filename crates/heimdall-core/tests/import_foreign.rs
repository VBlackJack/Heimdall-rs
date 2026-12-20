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

//! `MobaXterm`, `mRemoteNG` and `RDCMan` files read as the C# Heimdall reads them, then converted
//! by its document import.

use heimdall_core::import::csharp::{ImportReport, SkipReason};
use heimdall_core::import::foreign::{FileWarning, Parsed};
use heimdall_core::import::{mobaxterm, mremoteng, rdcman};
use heimdall_core::profile::ColorDepth;

/// The report, each kept session given `id-0`, `id-1`, ...
fn report(parsed: &Parsed) -> ImportReport {
    let mut next = 0;
    parsed.report(&mut || {
        next += 1;
        format!("id-{}", next - 1)
    })
}

const MOBA: &str = "\
; a comment
[Bookmarks]
SubRep=
ImgNum=42
web= #109#0%web.lab%2222%root%%C:\\keys\\web.ppk%%%%%%%1%0
bare= #109#0%bare.lab%%%
fwd= #109#0%fwd.lab%22%root%%%%%%%%%0%1
[bookmarks_1]
SubRep=Paris\\..\\Prod\\\\DMZ
ImgNum=41
dc= #91#4%dc.lab%0%admin
ftp= #130#6%ftp.lab%21%anon%0%1
tel= #98#1%tel.lab%2323%op
vnc= #128#5%vnc.lab%5901
files= #140#7%files.lab%22%me
unknown= #999#99%x.lab%1
nohost= #109#0%%22%root
Unsafe= #109#0%u.lab%22%root%%key;rm
Climb= #109#0%c.lab%22%root%%..\\..\\key
None= #109#0%n.lab%22%root%%-1
tel=#98#1%tel2.lab%23%op
[Passwords]
root@web.lab=encrypted
admin@dc.lab=encrypted
[credentials]
one=encrypted
";

/// An SSH profile in one line: name, address, user, key, then compression, agent and files.
fn ssh_line(profile: &heimdall_core::profile::SshProfile) -> String {
    format!(
        "{} {}:{} {} {} c={} a={} f={}",
        profile.name,
        profile.host,
        profile.port,
        profile.username.as_deref().unwrap_or("-"),
        profile
            .key_path
            .as_ref()
            .map_or_else(|| "-".to_owned(), |path| path.display().to_string()),
        profile.compression,
        profile.forward_agent,
        profile.sftp,
    )
}

#[test]
fn mobaxterm_ssh_sessions_are_read_with_their_folders_and_safe_key_paths() {
    let parsed = mobaxterm::parse(MOBA);
    assert_eq!(parsed.stored_credentials, 3, "both sections, any case");
    // The one session of a type that is not taken says so; nothing else is said.
    assert_eq!(
        parsed.warnings,
        [
            FileWarning::FtpNotSupported {
                session: "ftp".to_owned(),
                folder: "Paris/Prod/DMZ".to_owned(),
            },
            FileWarning::UnsupportedSessionType {
                session: "unknown".to_owned(),
                folder: "Paris/Prod/DMZ".to_owned(),
                type_code: "99".to_owned(),
            }
        ]
    );
    let report = report(&parsed);
    let ssh: Vec<String> = report.profiles.iter().map(ssh_line).collect();
    assert_eq!(
        ssh,
        [
            r"web web.lab:2222 root C:\keys\web.ppk c=true a=false f=false",
            "bare bare.lab:22 - - c=false a=false f=false",
            "fwd fwd.lab:22 root - c=false a=true f=false",
            "files files.lab:22 me - c=false a=false f=true",
            "Unsafe u.lab:22 root - c=false a=false f=false",
            "Climb c.lab:22 root - c=false a=false f=false",
            "None n.lab:22 root - c=false a=false f=false",
        ],
        "an unknown protocol and a session without host are not sessions; unsafe key paths go"
    );
    assert_eq!(report.profiles[0].group, None);
    let files = report
        .profiles
        .iter()
        .find(|p| p.name == "files")
        .expect("files");
    assert_eq!(
        files.group.as_deref(),
        Some("Paris/Prod/DMZ"),
        "a lower-case section too"
    );
    // A `MobaXterm` session is named by its folder and name, as the C# `BuildId`: the caller's
    // new identifiers go to the gateways and to the other formats' sessions only.
    assert_eq!(
        report.profiles[0].id.as_str(),
        "mobaxterm-cfc5481992cbdff0e24e116e35a2c397"
    );
}

#[test]
fn mobaxterm_rdp_telnet_and_vnc_sessions_are_read_by_type_and_ftp_is_refused() {
    let report = report(&mobaxterm::parse(MOBA));
    let dc = &report.rdp[0];
    assert_eq!(
        (dc.name.as_str(), dc.port, dc.username.as_deref()),
        ("dc", 3389, Some("admin"))
    );
    assert!(report.ftp.is_empty(), "FTP is refused, as the C#");
    let telnet: Vec<(&str, u16)> = report
        .telnet
        .iter()
        .map(|p| (p.host.as_str(), p.port))
        .collect();
    assert_eq!(
        telnet,
        [("tel2.lab", 23)],
        "a key given twice is its last value"
    );
    assert_eq!(report.vnc[0].port, 5901);
    assert!(report.skipped.is_empty());
}

#[test]
fn a_mobaxterm_ini_without_bookmarks_gives_nothing() {
    let parsed = mobaxterm::parse("[Misc]\nweb= #109#0%web.lab%22%root\n");
    assert!(parsed.servers.is_empty());
    assert_eq!(parsed.stored_credentials, 0);
}

const MREMOTENG: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<mrng:Connections xmlns:mrng="http://mremoteng.org" Name="Connections" ConfVersion="2.6">
  <Node Name="Paris" Type="Container">
    <Node Name="Prod" Type="Container">
      <Node Name="dc" Type="Connection" Protocol="RDP" Hostname="dc.lab" Port="3390"
            Username="admin" Domain="CORP" Colors="Colors256" Resolution="SmartSize"
            RedirectClipboard="False" RDGatewayUsageMethod="Never" RDGatewayHostname="gw.lab" />
      <Node Name="web" Type="Connection" Protocol="SSH2" Hostname="web.lab" Port="22"
            Username="root" Domain="CORP" />
    </Node>
  </Node>
  <Node Name="plain" Hostname="plain.lab" />
  <Node Name="clip" Hostname="clip.lab" RedirectClipboard="False" />
  <Node Name="router" Type="Connection" Protocol="Rlogin" Hostname="r.lab" Username="op" />
  <Node Name="site" Type="Connection" Protocol="HTTPS" Hostname="site.lab" />
  <Node Name="behind" Type="Connection" Protocol="RDP" Hostname="b.lab" RDGatewayUsageMethod="Always" RDGatewayHostname="gw.lab" />
  <Node Type="Connection" Protocol="VNC" Hostname="vnc.lab" Port="5905" />
  <Node Type="Connection" Protocol="SSH2" />
</mrng:Connections>
"#;

#[test]
fn mremoteng_nodes_are_read_with_their_containers_as_folders() {
    let parsed = mremoteng::parse(MREMOTENG);
    assert!(parsed.warnings.is_empty());
    let report = report(&parsed);

    let dc = &report.rdp[0];
    assert_eq!(
        (
            dc.name.as_str(),
            dc.host.as_str(),
            dc.port,
            dc.group.as_deref(),
            dc.username.as_deref(),
            dc.domain.as_deref()
        ),
        (
            "dc",
            "dc.lab",
            3390,
            Some("Paris/Prod"),
            Some("admin"),
            Some("CORP")
        )
    );
    assert_eq!(dc.options.color_depth, ColorDepth::nearest(16));
    assert!(dc.options.dynamic_resolution);
    assert!(!dc.redirect_clipboard, "its own setting, not the default");
    assert_eq!(
        (report.rdp[1].name.as_str(), report.rdp[1].port),
        ("plain", 3389),
        "no protocol and no type: an RDP connection, as mRemoteNG's default"
    );
    assert!(
        !report.rdp[2].redirect_clipboard,
        "a redirection alone is the profile's own setting, not the default"
    );

    let web = &report.profiles[0];
    assert_eq!(
        (web.group.as_deref(), web.username.as_deref()),
        (Some("Paris/Prod"), Some("root@CORP"))
    );
    assert_eq!(
        (report.telnet[0].host.as_str(), report.telnet[0].port),
        ("r.lab", 23),
        "Rlogin as Telnet, as the C#"
    );
    assert_eq!(
        (report.vnc[0].name.as_str(), report.vnc[0].port),
        ("vnc.lab", 5905),
        "no name: the host names it"
    );
    let skipped: Vec<(&str, &SkipReason)> = report
        .skipped
        .iter()
        .map(|s| (s.name.as_str(), &s.reason))
        .collect();
    assert_eq!(
        skipped,
        [("site", &SkipReason::NotSsh("HTTPS".to_owned()))],
        "a protocol Heimdall lacks is said, not made RDP; a node with neither name nor host is none"
    );
    let gateways: Vec<(&str, Option<&str>)> = report
        .rdp
        .iter()
        .map(|profile| (profile.name.as_str(), profile.extras.rd_gateway()))
        .filter(|(_, gateway)| gateway.is_some())
        .collect();
    assert_eq!(
        gateways,
        [("behind", Some("gw.lab"))],
        "a gateway always used is kept; one never used is none"
    );
}

#[test]
fn mremoteng_containers_are_kept_in_file_order_empty_ones_included() {
    let parsed = mremoteng::parse(
        r#"<Connections Name="C" ConfVersion="2.6">
  <Node Name="Zed" Type="Container">
    <Node Name="Empty" Type="Container" />
    <Node Name="host" Type="Connection" Hostname="h.lab" />
  </Node>
  <Node Name="Alpha" Type="Container" />
  <Node Name="zed" Type="Container" />
  <Node Type="Container" />
</Connections>"#,
    );
    // Parents before children, file order (not alphabetical), a repeat spelling once, and a
    // container without a name no folder.
    assert_eq!(parsed.containers, ["Zed", "Zed/Empty", "Alpha"]);
    assert_eq!(parsed.servers.len(), 1);
}

#[test]
fn a_file_of_fifty_thousand_folders_keeps_the_first_ten_thousand_and_says_so() {
    use std::fmt::Write as _;
    use std::time::{Duration, Instant};

    let mut file = String::from("<Connections Name=\"C\" ConfVersion=\"2.6\">");
    for index in 0..50_000 {
        let _ = write!(file, "<Node Name=\"f{index}\" Type=\"Container\"/>");
    }
    file.push_str("<Node Name=\"h\" Hostname=\"h.lab\"/></Connections>");
    let started = Instant::now();
    let parsed = mremoteng::parse(&file);
    assert!(started.elapsed() < Duration::from_secs(20), "not quadratic");
    assert_eq!(parsed.containers.len(), 10_000);
    assert_eq!(parsed.containers[0], "f0");
    assert_eq!(
        parsed.warnings,
        [FileWarning::TooManyFolders { limit: 10_000 }]
    );
    assert_eq!(parsed.servers.len(), 1, "the sessions are all kept");
}

#[test]
fn an_mremoteng_file_encrypted_whole_a_dtd_and_broken_xml_are_said() {
    let parsed = mremoteng::parse(
        r#"<Connections FullFileEncryption="true"><Node Name="a" Hostname="a" /></Connections>"#,
    );
    assert_eq!(parsed.warnings, [FileWarning::FullyEncrypted]);
    assert!(parsed.servers.is_empty());

    let dtd = r#"<?xml version="1.0"?><!DOCTYPE c [<!ENTITY x "boom">]><Connections><Node Name="&x;" Hostname="h" /></Connections>"#;
    let parsed = mremoteng::parse(dtd);
    assert!(matches!(
        parsed.warnings.as_slice(),
        [FileWarning::Unreadable(_)]
    ));
    assert!(parsed.servers.is_empty());

    let parsed = mremoteng::parse("<Connections><Node");
    assert!(matches!(
        parsed.warnings.as_slice(),
        [FileWarning::Unreadable(_)]
    ));
}

/// The C# `MRemoteNgImporterTests.InheritanceXml`, and a folder that sets an RD Gateway.
const MREMOTENG_INHERITANCE: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<Connections Name="Test" FullFileEncryption="false" ConfVersion="2.6">
  <Node Name="Prod" Type="Container" Protocol="SSH2" Port="2222" Username="admin" Domain="corp.local"
        InheritProtocol="False" InheritPort="False" InheritUsername="False" InheritDomain="False">
    <Node Name="Direct" Type="Connection" Hostname="direct.example.com" Protocol="RDP" Port="3390"
          Username="own" InheritProtocol="False" InheritPort="False" InheritUsername="False" InheritDomain="False" />
    <Node Name="Child" Type="Connection" Hostname="child.example.com" Protocol="RDP" Port="3389"
          Username="stale" Domain="stale.local"
          InheritProtocol="True" InheritPort="True" InheritUsername="True" InheritDomain="True" />
    <Node Name="Inner" Type="Container" Protocol="VNC" Port="5999" Username="stale-inner"
          InheritProtocol="True" InheritPort="True" InheritUsername="True" InheritDomain="True">
      <Node Name="Grandchild" Type="Connection" Hostname="grandchild.example.com" Protocol="RDP"
            Port="3389" Username="stale-leaf"
            InheritProtocol="True" InheritPort="True" InheritUsername="True" InheritDomain="True" />
    </Node>
  </Node>
  <Node Name="Orphan" Type="Connection" Hostname="orphan.example.com" Protocol="SSH2" Port="2200"
        Username="stale-root" InheritUsername="True" InheritPort="False" InheritProtocol="False" />
  <Node Name="Behind" Type="Container" RDGatewayUsageMethod="Always" RDGatewayHostname="gw.lab">
    <Node Name="Desk" Type="Connection" Hostname="desk.lab" Protocol="RDP"
          RDGatewayUsageMethod="Never" InheritRDGatewayUsageMethod="True"
          InheritRDGatewayHostname="True" />
  </Node>
</Connections>
"#;

#[test]
fn an_mremoteng_node_that_inherits_takes_the_value_of_the_first_container_that_sets_it() {
    let parsed = mremoteng::parse(MREMOTENG_INHERITANCE);
    assert!(parsed.warnings.is_empty());
    let report = report(&parsed);
    let ssh: Vec<String> = report.profiles.iter().map(ssh_line).collect();
    assert_eq!(
        ssh,
        [
            // Its own RDP, 3389 and "stale" ignored: the container says SSH on 2222.
            "Child child.example.com:2222 admin@corp.local - c=false a=false f=false",
            // "Inner" inherits too: the answer is "Prod", two levels up.
            "Grandchild grandchild.example.com:2222 admin@corp.local - c=false a=false f=false",
            // Nothing above it sets a user: the stale one is dropped, not kept.
            "Orphan orphan.example.com:2200 - - c=false a=false f=false",
        ]
    );
    let rdp: Vec<String> = report.rdp.iter().map(rdp_line).collect();
    assert_eq!(
        rdp,
        [
            "Direct direct.example.com:3390 Prod own -",
            "Desk desk.lab:3389 Behind - -"
        ],
        "a node that does not inherit keeps its own values"
    );
    assert_eq!(
        report.rdp[1].extras.rd_gateway(),
        Some("gw.lab"),
        "an RD Gateway its folder sets is kept, never gone around"
    );
    assert!(report.skipped.is_empty());
}

#[test]
fn an_mremoteng_protocol_inherited_and_unknown_skips_the_node_and_spares_the_others() {
    let parsed = mremoteng::parse(
        r#"<Connections Name="Test" FullFileEncryption="false" ConfVersion="2.6">
  <Node Name="Odd" Type="Container" Protocol="Gopher">
    <Node Name="Leaf" Type="Connection" Hostname="leaf.example.com" Protocol="SSH2"
          InheritProtocol="True" />
  </Node>
  <Node Name="Fine" Type="Connection" Hostname="fine.example.com" Protocol="SSH2" />
</Connections>"#,
    );
    let report = report(&parsed);
    let skipped: Vec<(&str, &SkipReason)> = report
        .skipped
        .iter()
        .map(|s| (s.name.as_str(), &s.reason))
        .collect();
    assert_eq!(
        skipped,
        [("Leaf", &SkipReason::NotSsh("Gopher".to_owned()))],
        "the protocol its container gives, said, not made RDP or SSH"
    );
    let kept: Vec<&str> = report.profiles.iter().map(|p| p.name.as_str()).collect();
    assert_eq!(kept, ["Fine"]);
    assert!(report.rdp.is_empty());
}

const RDCMAN_27: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<RDCMan programVersion="2.7" schemaVersion="3">
  <file>
    <properties><name>Estate</name></properties>
    <group>
      <properties><name>Paris</name></properties>
      <logonCredentials inherit="None">
        <profileName scope="Local">Custom</profileName>
        <userName>admin</userName>
        <password>encrypted</password>
        <domain>CORP</domain>
      </logonCredentials>
      <connectionSettings inherit="None"><port>3391</port></connectionSettings>
      <server>
        <properties><displayName>Domain controller</displayName><name>dc.lab</name></properties>
      </server>
      <server>
        <properties><name>files.lab</name></properties>
        <gatewaySettings inherit="None"><enabled>False</enabled><hostName>gw.lab</hostName></gatewaySettings>
      </server>
      <server>
        <properties><name>far.lab</name></properties>
        <gatewaySettings inherit="None"><enabled>True</enabled><hostName>gw.lab</hostName></gatewaySettings>
      </server>
    </group>
  </file>
</RDCMan>
"#;

/// An RDP profile in one line: name, address, folder, user, domain.
fn rdp_line(profile: &heimdall_core::profile::RdpProfile) -> String {
    format!(
        "{} {}:{} {} {} {}",
        profile.name,
        profile.host,
        profile.port,
        profile.group.as_deref().unwrap_or("-"),
        profile.username.as_deref().unwrap_or("-"),
        profile.domain.as_deref().unwrap_or("-"),
    )
}

#[test]
fn an_rdcman_27_file_is_read_under_its_properties_where_the_csharp_finds_nothing() {
    let parsed = rdcman::parse(RDCMAN_27);
    let report = report(&parsed);
    let rdp: Vec<String> = report.rdp.iter().map(rdp_line).collect();
    assert_eq!(
        rdp,
        [
            "Domain controller dc.lab:3391 Estate/Paris admin CORP",
            "files.lab files.lab:3391 Estate/Paris admin CORP",
            "far.lab far.lab:3391 Estate/Paris admin CORP",
        ],
        "the account and port are the group's"
    );
    let gateways: Vec<Option<&str>> = report
        .rdp
        .iter()
        .map(|profile| profile.extras.rd_gateway())
        .collect();
    assert_eq!(
        gateways,
        [None, None, Some("gw.lab")],
        "a gateway switched off is none; one switched on is kept"
    );
    assert!(report.skipped.is_empty());
}

#[test]
fn an_rdcman_22_file_names_its_groups_and_servers_directly() {
    let parsed = rdcman::parse(
        "<file><name>Old</name><group><name>Lab</name>\
         <server><name>a.lab</name></server>\
         <server><displayName>B</displayName><name>b.lab</name>\
         <logonCredentials><userName>me</userName></logonCredentials>\
         <connectionSettings><port>0</port></connectionSettings></server>\
         <server><displayName> </displayName></server>\
         </group></file>",
    );
    let report = report(&parsed);
    let rdp: Vec<String> = report.rdp.iter().map(rdp_line).collect();
    assert_eq!(
        rdp,
        ["a.lab a.lab:3389 Old/Lab - -", "B b.lab:3389 Old/Lab me -"],
        "a server without a name is none; port 0 is the default"
    );
    assert!(matches!(
        rdcman::parse("not xml").warnings.as_slice(),
        [FileWarning::Unreadable(_)]
    ));
}

#[test]
fn the_ids_given_are_the_callers_one_per_kept_session() {
    let parsed = mremoteng::parse(MREMOTENG);
    let ids: Vec<String> = {
        let report = report(&parsed);
        report
            .rdp
            .iter()
            .map(|p| p.id.as_str().to_owned())
            .chain(report.profiles.iter().map(|p| p.id.as_str().to_owned()))
            .collect()
    };
    assert_eq!(ids.len(), 5, "the one behind its RD Gateway too");
    let unique: std::collections::HashSet<&String> = ids.iter().collect();
    assert_eq!(unique.len(), 5);
    assert!(ids.iter().all(|id| id.starts_with("id-")));
}

/// A `MobaXterm` session line: `name= #icon#type%` then the `%` fields.
fn moba_line(name: &str, icon: u32, kind: u32, fields: &[&str]) -> String {
    format!("{name}= #{icon}#{kind}%{}\n", fields.join("%"))
}

/// An SSH line through the gateway `(host, port, user)`: the gateway sits at fields 7-9.
fn ssh_through(name: &str, host: &str, user: &str, gateway: (&str, &str, &str)) -> String {
    moba_line(
        name,
        109,
        0,
        &[
            host, "22", user, "", "", "", "", gateway.0, gateway.1, gateway.2,
        ],
    )
}

/// An RDP line through the gateway `(host, port, user)`: the gateway sits at fields 12-14.
fn rdp_through(name: &str, host: &str, gateway: (&str, &str, &str)) -> String {
    let mut fields = vec![host, "3389", "admin"];
    fields.extend(["", "", "", "", "", "", "", "", ""]);
    fields.extend([gateway.0, gateway.1, gateway.2]);
    moba_line(name, 91, 4, &fields)
}

#[test]
fn mobaxterm_sessions_through_a_gateway_share_it_and_are_linked_to_it() {
    let mut text = String::from("[Bookmarks]\n");
    text += &ssh_through("a", "a.lab", "root", ("jump.lab", "22", "ops"));
    // The same gateway, written in other case: one gateway for both.
    text += &ssh_through("b", "b.lab", "root", ("JUMP.LAB", "", "OPS"));
    // Another port and no login: another gateway, named after the port.
    text += &ssh_through("c", "c.lab", "root", ("jump.lab", "2200", ""));
    text += &rdp_through("d", "d.lab", ("jump.lab", "22", "ops"));
    text += &moba_line("direct", 109, 0, &["e.lab", "22", "root"]);
    let parsed = mobaxterm::parse(&text);
    assert!(parsed.warnings.is_empty());
    assert_eq!(parsed.gateways.len(), 2);
    let report = report(&parsed);
    let names: Vec<&str> = report.gateways.iter().map(|g| g.name.as_str()).collect();
    assert_eq!(names, ["ops@jump.lab", "jump.lab:2200"]);
    let first = &report.gateways[0];
    assert_eq!(
        (first.host.as_str(), first.port, first.username.as_deref()),
        ("jump.lab", 22, Some("ops"))
    );
    assert_eq!(report.gateways[1].username, None);
    let route = |name: &str| {
        report
            .profiles
            .iter()
            .find(|p| p.name == name)
            .map(|p| p.gateway.clone())
            .expect(name)
    };
    assert_eq!(route("a"), Some(first.id.clone()));
    assert_eq!(route("b"), Some(first.id.clone()));
    assert_eq!(route("c"), Some(report.gateways[1].id.clone()));
    assert_eq!(route("direct"), None);
    let desk = report.rdp.iter().find(|p| p.name == "d").expect("rdp");
    assert_eq!(desk.gateway, Some(first.id.clone()));
    // No placeholder identifier survives: they are the caller's.
    assert!(
        report
            .gateways
            .iter()
            .all(|g| g.id.as_str().starts_with("id-"))
    );
}

#[test]
fn only_ssh_and_rdp_sessions_read_a_gateway() {
    let text = "[Bookmarks]\n".to_owned()
        + &moba_line(
            "sftp",
            140,
            5,
            &["f.lab", "22", "me", "", "", "", "", "jump.lab", "22", "ops"],
        )
        + &moba_line(
            "telnet",
            98,
            1,
            &["t.lab", "23", "", "", "", "", "", "jump.lab", "22", "ops"],
        );
    let parsed = mobaxterm::parse(&text);
    assert!(parsed.gateways.is_empty());
    let report = report(&parsed);
    assert!(report.gateways.is_empty());
    assert!(report.profiles.iter().all(|p| p.gateway.is_none()));
}

#[test]
fn a_gateway_login_takes_the_variables_and_an_unknown_one_is_said_once_per_session() {
    let mut text = String::from("[Bookmarks]\n");
    text += &ssh_through("known", "a.lab", "[DAS]", ("jump.lab", "22", "[DAS]"));
    text += &ssh_through("lost", "b.lab", "[NOPE]", ("lost.lab", "22", "[NOPE]"));
    let resolve = |name: &str| (name == "DAS").then(|| "jb".to_owned());
    let parsed = mobaxterm::parse_with(&text, &resolve);
    assert_eq!(
        parsed.warnings,
        [FileWarning::UnresolvedVariable {
            session: "lost".to_owned(),
            name: "NOPE".to_owned()
        }],
        "the session's login and its gateway's name one variable: one line"
    );
    let report = report(&parsed);
    let by_host = |host: &str| {
        report
            .gateways
            .iter()
            .find(|g| g.host == host)
            .expect(host)
            .username
            .clone()
    };
    assert_eq!(by_host("jump.lab").as_deref(), Some("jb"));
    assert_eq!(by_host("lost.lab").as_deref(), Some("[NOPE]"));
    // Resolved, the same login and host are one gateway whatever the token spelling.
    let mut text = String::from("[Bookmarks]\n");
    text += &ssh_through("x", "x.lab", "r", ("jump.lab", "22", "[DAS]"));
    text += &ssh_through("y", "y.lab", "r", ("jump.lab", "22", "jb"));
    assert_eq!(mobaxterm::parse_with(&text, &resolve).gateways.len(), 1);
}

#[test]
fn a_session_whose_gateway_is_not_a_host_is_left_out_never_imported_direct() {
    let mut text = String::from("[Bookmarks]\n");
    text += &ssh_through("evil", "a.lab", "root", ("-oProxyCommand=x", "22", "ops"));
    text += &ssh_through("spaced", "b.lab", "root", ("bad host", "22", "ops"));
    text += &ssh_through("fine", "c.lab", "root", ("jump.lab", "99999", "ops"));
    let (parsed, skipped) =
        mobaxterm::parse_limited(&text, &|_| None, &mobaxterm::Limits::UNLIMITED);
    assert_eq!(parsed.servers.len(), 1, "{:?}", parsed.servers);
    assert_eq!(skipped.entries, 2);
    assert_eq!(
        parsed.warnings,
        [
            FileWarning::InvalidGatewayHost {
                session: "evil".to_owned(),
                folder: String::new(),
                host: "-oProxyCommand=x".to_owned()
            },
            FileWarning::InvalidGatewayHost {
                session: "spaced".to_owned(),
                folder: String::new(),
                host: "bad host".to_owned()
            },
        ]
    );
    // A port out of range is the SSH default.
    assert_eq!(report(&parsed).gateways[0].port, 22);
}

#[test]
fn the_login_command_of_an_ssh_session_is_one_unapproved_step_and_other_protocols_have_none() {
    let parsed = mobaxterm::parse(
        "[Bookmarks]\nweb= #109#0%web.lab%22%root%%%%  sudo -i  %%\nplain= #109#0%plain.lab%22%root\n\
         desk= #91#4%desk.lab%3389%admin%0%-1%-1%whoami\n",
    );
    let command = |name: &str| {
        parsed
            .servers
            .iter()
            .find(|server| server["displayName"] == name)
            .map(|server| server.get("postConnectSteps").cloned())
    };
    // Trimmed, and a step with nothing else set: the model's own defaults.
    assert_eq!(
        command("web"),
        Some(Some(serde_json::json!([{ "input": "sudo -i" }])))
    );
    assert_eq!(command("plain"), Some(None));
    assert_eq!(command("desk"), Some(None), "only SSH has the field");
}
