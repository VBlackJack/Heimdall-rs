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

//! A shell's post-connect steps in the application: asked about until approved, approved as
//! shown, counted on the tab while they run, stopped from it.

use std::path::Path;

use heimdall_app::{
    App, AppConfig, ConnectionEvent, Dialog, Effect, Message, PostConnectProgress, Purpose,
    StepStatus, TabId,
};
use heimdall_core::post_connect::{PostConnect, PostConnectStep};
use heimdall_core::profile::{ProfileId, SshProfile};
use heimdall_core::store::ProfileStore;
use heimdall_ssh::AgentSource;
use heimdall_term::GridSize;
use tokio_util::sync::CancellationToken;

const GRID: GridSize = GridSize { cols: 80, rows: 24 };

fn steps() -> Vec<PostConnectStep> {
    vec![
        PostConnectStep::new("sudo -i"),
        PostConnectStep::new("cd /srv"),
    ]
}

fn profile(id: &str, post_connect: PostConnect) -> SshProfile {
    SshProfile {
        certificate_path: None,
        id: ProfileId::new(id),
        name: format!("server {id}"),
        group: None,
        host: format!("{id}.lab"),
        port: 22,
        username: Some("admin".to_owned()),
        key_path: None,
        gateway: None,
        local_tunnel_port: None,
        vault_entry: None,
        local_forwards: Vec::new(),
        forwards: heimdall_core::profile::Forwards::default(),
        post_connect,
        forward_agent: false,
        compression: false,
        sftp: false,
        legacy_algorithms: false,
        session_logging: None,
        ssh_mode: heimdall_core::profile::SshMode::Embedded,
        x11_forwarding: false,
        remote_os: heimdall_core::profile::RemoteOs::Auto,
        proxy: heimdall_core::proxy::ProxySettings::default(),
    }
}

/// `imported` has steps nobody approved; `approved` has them approved; `plain` has none.
fn config(dir: &Path) -> AppConfig {
    let profiles_file = dir.join("profiles.toml");
    let mut store = ProfileStore::open(&profiles_file).expect("store");
    store.merge([
        profile(
            "imported",
            PostConnect {
                steps: steps()
                    .into_iter()
                    .map(PostConnectStep::from_outside)
                    .collect(),
                approved: None,
            },
        ),
        profile("approved", PostConnect::default()),
        profile("plain", PostConnect::default()),
    ]);
    // The store takes no approval from what it merges: given in its own right.
    store.merge([profile(
        "approved",
        PostConnect {
            steps: steps(),
            approved: None,
        },
    )]);
    assert!(store.approve_post_connect(&ProfileId::new("approved"), &steps()));
    store.save().expect("save");
    AppConfig {
        profiles_file,
        known_hosts: dir.join("known_hosts"),
        legacy_dir: None,
        agent: AgentSource::Disabled,
        initial_grid: GRID,
        files_start: dir.to_owned(),
        system_credentials: heimdall_app::SystemCredentials::memory(),
    }
}

fn connect_request(effects: &[Effect]) -> &heimdall_app::ConnectRequest {
    match effects {
        [Effect::Connect { request, .. }] => request,
        other => panic!("expected one Connect, got {other:?}"),
    }
}

#[test]
fn steps_not_approved_are_shown_and_asked_about_before_the_shell_opens() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = App::new(config(dir.path()));
    let effects = app.update(Message::OpenProfile(ProfileId::new("imported")));
    assert!(effects.is_empty(), "nothing opens yet: {effects:?}");
    let Some(Dialog::ConfirmPostConnect(confirmation)) = &app.dialog else {
        panic!("{:?}", app.dialog);
    };
    assert_eq!(confirmation.name, "server imported");
    assert_eq!(confirmation.commands, ["sudo -i", "cd /srv"]);
    assert!(app.tabs.is_empty());
}

#[test]
fn run_and_remember_approves_the_steps_shown_and_types_them() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = App::new(config(dir.path()));
    app.update(Message::OpenProfile(ProfileId::new("imported")));
    let effects = app.update(Message::ConfirmDialog);
    let request = connect_request(&effects);
    assert_eq!(request.profile.post_connect.to_run(), steps());
    // Remembered: saved, and the next shell opens without asking.
    let saved = ProfileStore::open(dir.path().join("profiles.toml")).expect("store");
    let imported = saved
        .ssh_profiles()
        .iter()
        .find(|profile| profile.id.as_str() == "imported")
        .expect("saved");
    assert!(imported.post_connect.is_approved());
    let effects = app.update(Message::OpenProfile(ProfileId::new("imported")));
    assert_eq!(
        connect_request(&effects).profile.post_connect.to_run(),
        steps()
    );
}

#[test]
fn connect_without_them_opens_the_shell_typing_nothing_and_asks_again_next_time() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = App::new(config(dir.path()));
    app.update(Message::OpenProfile(ProfileId::new("imported")));
    let effects = app.update(Message::SkipPostConnect);
    assert!(
        connect_request(&effects)
            .profile
            .post_connect
            .to_run()
            .is_empty()
    );
    assert!(app.dialog.is_none());
    app.update(Message::OpenProfile(ProfileId::new("imported")));
    assert!(matches!(app.dialog, Some(Dialog::ConfirmPostConnect(_))));
}

#[test]
fn approved_steps_and_a_files_tab_open_without_asking() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = App::new(config(dir.path()));
    let effects = app.update(Message::OpenProfile(ProfileId::new("approved")));
    assert_eq!(
        connect_request(&effects).profile.post_connect.to_run(),
        steps()
    );
    let effects = app.update(Message::OpenProfile(ProfileId::new("plain")));
    assert!(
        connect_request(&effects)
            .profile
            .post_connect
            .to_run()
            .is_empty()
    );
    // Files types nothing: no question.
    let effects = app.update(Message::OpenFiles(ProfileId::new("imported")));
    assert_eq!(connect_request(&effects).purpose, Purpose::Files);
    assert!(app.dialog.is_none());
}

#[test]
fn the_tab_counts_the_steps_and_a_click_stops_them() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = App::new(config(dir.path()));
    let effects = app.update(Message::OpenProfile(ProfileId::new("approved")));
    let [Effect::Connect { tab, attempt, .. }] = effects.as_slice() else {
        panic!("{effects:?}");
    };
    let (tab, attempt): (TabId, _) = (*tab, *attempt);
    let stop = CancellationToken::new();
    app.update(Message::Connection {
        tab,
        attempt,
        event: ConnectionEvent::PostConnect(PostConnectProgress {
            step: 1,
            total: 2,
            command: "sudo -i".to_owned(),
            status: StepStatus::Running,
            stop: stop.clone(),
        }),
    });
    let shown = app.tab(tab).and_then(|tab| tab.post_connect.clone());
    assert_eq!(
        shown.map(|progress| (progress.step, progress.total)),
        Some((1, 2))
    );
    app.update(Message::StopPostConnect(tab));
    assert!(stop.is_cancelled());
    app.update(Message::Connection {
        tab,
        attempt,
        event: ConnectionEvent::PostConnectDone,
    });
    assert!(app.tab(tab).expect("tab").post_connect.is_none());
}

#[test]
fn steps_written_in_the_form_are_saved_approved_and_a_command_with_a_control_character_is_refused()
{
    use heimdall_app::profile_draft::DraftError;
    use heimdall_app::steps_draft::StepEdit;

    let dir = tempfile::tempdir().expect("dir");
    let mut app = App::new(config(dir.path()));
    app.update(Message::EditProfile(ProfileId::new("plain")));
    for step in [
        StepEdit::Add,
        StepEdit::Input(0, "sudo -i".to_owned()),
        StepEdit::Delay(0, "500".to_owned()),
        StepEdit::Add,
        StepEdit::Input(1, "bad\u{1b}[2J".to_owned()),
    ] {
        app.update(Message::PostConnectEdit(step));
    }
    app.update(Message::SaveProfile {
        password: None,
        passphrase: None,
    });
    let Some(Dialog::EditProfile { error, .. }) = &app.dialog else {
        panic!("{:?}", app.dialog);
    };
    assert_eq!(*error, Some(DraftError::ControlCharacter));

    app.update(Message::PostConnectEdit(StepEdit::Remove));
    app.update(Message::SaveProfile {
        password: None,
        passphrase: None,
    });
    assert!(app.dialog.is_none(), "{:?}", app.dialog);
    let saved = ProfileStore::open(dir.path().join("profiles.toml")).expect("store");
    let plain = saved
        .ssh_profiles()
        .iter()
        .find(|profile| profile.id.as_str() == "plain")
        .expect("saved");
    assert_eq!(
        plain.post_connect.steps,
        [PostConnectStep {
            untrusted: false,
            delay_ms: 500,
            ..PostConnectStep::new("sudo -i")
        }]
    );
    assert!(plain.post_connect.is_approved(), "written here: approved");
    // The form reads them back, and the shell types them without asking.
    app.update(Message::EditProfile(ProfileId::new("plain")));
    let Some(Dialog::EditProfile { draft, .. }) = &app.dialog else {
        panic!("{:?}", app.dialog);
    };
    assert_eq!(draft.post_connect.steps, plain.post_connect.steps);
    app.update(Message::DismissDialog);
    let effects = app.update(Message::OpenProfile(ProfileId::new("plain")));
    assert_eq!(
        connect_request(&effects).profile.post_connect.to_run(),
        plain.post_connect.steps
    );
}

#[test]
fn an_imported_profile_saved_from_its_form_keeps_its_steps_waiting_for_a_run() {
    // Deliberately stricter than the C# dialog, which approved imported steps when the form
    // was saved: steps that arrive by an import are untrusted whatever the file says, and a
    // save that leaves their text alone does not trust them.
    let dir = tempfile::tempdir().expect("dir");
    let mut app = App::new(config(dir.path()));
    app.update(Message::EditProfile(ProfileId::new("imported")));
    app.update(Message::SaveProfile {
        password: None,
        passphrase: None,
    });
    let effects = app.update(Message::OpenProfile(ProfileId::new("imported")));
    assert!(effects.is_empty(), "nothing is typed unasked: {effects:?}");
    assert!(matches!(app.dialog, Some(Dialog::ConfirmPostConnect(_))));
}

#[test]
fn changing_one_imported_step_trusts_that_step_only_and_run_trusts_the_rest() {
    use heimdall_app::steps_draft::StepEdit;
    let dir = tempfile::tempdir().expect("dir");
    let mut app = App::new(config(dir.path()));
    app.update(Message::EditProfile(ProfileId::new("imported")));
    app.update(Message::PostConnectEdit(StepEdit::Input(
        0,
        "sudo -s".to_owned(),
    )));
    // The other step's delay changes too: that is not its text.
    app.update(Message::PostConnectEdit(StepEdit::Delay(
        1,
        "900".to_owned(),
    )));
    app.update(Message::SaveProfile {
        password: None,
        passphrase: None,
    });
    let effects = app.update(Message::OpenProfile(ProfileId::new("imported")));
    assert!(effects.is_empty(), "{effects:?}");
    let Some(Dialog::ConfirmPostConnect(asked)) = &app.dialog else {
        panic!("{:?}", app.dialog);
    };
    assert_eq!(asked.commands, ["sudo -s", "cd /srv"]);

    // Run clears the mark of the rest, and nothing is asked again.
    let effects = app.update(Message::ConfirmDialog);
    let typed = connect_request(&effects).profile.post_connect.to_run();
    assert_eq!(typed.len(), 2);
    assert!(typed.iter().all(|step| !step.untrusted));
    let effects = app.update(Message::OpenProfile(ProfileId::new("imported")));
    assert_eq!(
        connect_request(&effects)
            .profile
            .post_connect
            .to_run()
            .len(),
        2
    );
}

#[test]
fn a_shell_forwards_the_agent_only_when_its_profile_says_so() {
    let dir = tempfile::tempdir().expect("dir");
    let profiles_file = dir.path().join("profiles.toml");
    let mut store = ProfileStore::open(&profiles_file).expect("store");
    let mut forwarding = profile("forwarding", PostConnect::default());
    forwarding.forward_agent = true;
    forwarding.compression = true;
    store.merge([forwarding, profile("plain", PostConnect::default())]);
    store.save().expect("save");
    let mut app = App::new(AppConfig {
        profiles_file,
        ..config(dir.path())
    });
    let effects = app.update(Message::OpenProfile(ProfileId::new("forwarding")));
    assert!(connect_request(&effects).options.forward_agent);
    assert!(connect_request(&effects).options.compression);
    let effects = app.update(Message::OpenProfile(ProfileId::new("plain")));
    assert!(!connect_request(&effects).options.forward_agent);
    assert!(!connect_request(&effects).options.compression);
}

#[test]
fn a_shell_forwards_x11_only_when_its_profile_says_so_and_its_files_never() {
    use heimdall_app::x11_server::X11Settings;

    let dir = tempfile::tempdir().expect("dir");
    let profiles_file = dir.path().join("profiles.toml");
    let mut store = ProfileStore::open(&profiles_file).expect("store");
    let mut forwarding = profile("forwarding", PostConnect::default());
    forwarding.x11_forwarding = true;
    store.merge([forwarding, profile("plain", PostConnect::default())]);
    store.save().expect("save");
    let mut app = App::new(AppConfig {
        profiles_file,
        ..config(dir.path())
    });
    let effects = app.update(Message::OpenProfile(ProfileId::new("forwarding")));
    let request = connect_request(&effects);
    assert_eq!(request.x11, Some(X11Settings::of(app.settings())));
    assert_eq!(
        request.options.x11, None,
        "the display is found when the shell opens"
    );
    let effects = app.update(Message::OpenProfile(ProfileId::new("plain")));
    assert_eq!(connect_request(&effects).x11, None);
    let effects = app.update(Message::OpenFiles(ProfileId::new("forwarding")));
    let files = effects
        .iter()
        .find_map(|effect| match effect {
            Effect::Connect { request, .. } => Some(request),
            _ => None,
        })
        .expect("files connect");
    assert_eq!(files.purpose, Purpose::Files);
    assert_eq!(files.x11, None);
}

#[test]
fn without_an_x_server_the_shell_opens_and_the_csharp_notice_is_said() {
    use heimdall_app::Notice;

    let dir = tempfile::tempdir().expect("dir");
    let profiles_file = dir.path().join("profiles.toml");
    let mut store = ProfileStore::open(&profiles_file).expect("store");
    let mut forwarding = profile("forwarding", PostConnect::default());
    forwarding.x11_forwarding = true;
    store.merge([forwarding]);
    store.save().expect("save");
    let mut app = App::new(AppConfig {
        profiles_file,
        ..config(dir.path())
    });
    let effects = app.update(Message::OpenProfile(ProfileId::new("forwarding")));
    let [Effect::Connect { tab, attempt, .. }] = effects.as_slice() else {
        panic!("{effects:?}");
    };
    let (tab, attempt) = (*tab, *attempt);
    let effects = app.update(Message::Connection {
        tab,
        attempt,
        event: ConnectionEvent::X11ServerNotFound,
    });
    assert!(effects.is_empty(), "{effects:?}");
    assert_eq!(app.notice(), Some(&Notice::X11ServerNotFound));
    // The attempt goes on: the shell opens without X11.
    assert_eq!(app.tabs.len(), 1);
    assert_eq!(app.tabs[0].phase, heimdall_app::Phase::Connecting);
}

#[test]
fn an_sftp_profile_opens_its_files_is_shown_as_sftp_and_offers_a_shell_as_another_protocol() {
    use heimdall_app::{ConnectAs, ProfileKind};

    let dir = tempfile::tempdir().expect("dir");
    let profiles_file = dir.path().join("profiles.toml");
    let mut store = ProfileStore::open(&profiles_file).expect("store");
    let mut files = profile("files", PostConnect::default());
    files.sftp = true;
    store.merge([files]);
    store.save().expect("save");
    let mut app = App::new(AppConfig {
        profiles_file,
        ..config(dir.path())
    });
    let summary = app
        .profile_summaries()
        .into_iter()
        .find(|profile| profile.id.as_str() == "files")
        .expect("listed");
    assert_eq!(summary.kind, ProfileKind::Sftp);
    assert_eq!(summary.kind.label(), "SFTP");
    let choices = app.connect_as_choices(&ProfileId::new("files"));
    assert!(choices.contains(&ConnectAs::Ssh) && !choices.contains(&ConnectAs::Sftp));
    // A double click opens its files, as the C# SFTP profile.
    let effects = app.update(Message::ConnectProfile(ProfileId::new("files")));
    let request = connect_request(&effects);
    assert_eq!(request.purpose, Purpose::Files);
    let [Effect::Connect { tab, .. }] = effects.as_slice() else {
        panic!("{effects:?}");
    };
    let tab = *tab;
    assert_eq!(app.tab_kind(app.tab(tab).expect("tab")), ProfileKind::Sftp);
    // Deleted meanwhile, the tab still says what it runs.
    app.update(Message::RequestDeleteProfile(ProfileId::new("files")));
    app.update(Message::ConfirmDialog);
    assert!(
        app.profile_summaries()
            .iter()
            .all(|profile| profile.id.as_str() != "files"),
        "deleted"
    );
    assert_eq!(app.tab_kind(app.tab(tab).expect("tab")), ProfileKind::Sftp);
}

#[test]
fn an_ftp_profile_opens_a_files_tab_and_its_certificate_question_reconnects_it() {
    use heimdall_app::{Effect, ProfileKind};
    use heimdall_core::profile::FtpProfile;

    let dir = tempfile::tempdir().expect("dir");
    let profiles_file = dir.path().join("profiles.toml");
    let mut store = ProfileStore::open(&profiles_file).expect("store");
    store.merge_ftp([FtpProfile {
        remote_os: heimdall_core::profile::RemoteOs::default(),
        id: ProfileId::new("files"),
        name: "Files".to_owned(),
        group: None,
        host: "ftp.lab".to_owned(),
        port: 21,
        username: Some("ops".to_owned()),
        passive: true,
        tls: true,
        vault_entry: None,
    }]);
    store.save().expect("save");
    let mut app = App::new(AppConfig {
        profiles_file,
        ..config(dir.path())
    });
    let summary = app
        .profile_summaries()
        .into_iter()
        .find(|profile| profile.id.as_str() == "files")
        .expect("listed");
    assert_eq!(
        (summary.kind, summary.kind.label()),
        (ProfileKind::Ftp, "FTP")
    );

    // A double click opens its Files tab.
    let effects = app.update(Message::ConnectProfile(ProfileId::new("files")));
    let [
        Effect::ConnectFtp {
            tab,
            attempt,
            request,
        },
    ] = effects.as_slice()
    else {
        panic!("{effects:?}");
    };
    let (tab, attempt) = (*tab, *attempt);
    assert_eq!(request.accepted, None);
    assert!(request.known_hosts.ends_with("known_ftps_hosts"));
    assert!(app.tab(tab).expect("tab").files.is_some(), "a Files tab");

    // The certificate question, answered "trust": the next attempt carries the very
    // certificate asked about.
    let fingerprint: heimdall_rdp::Fingerprint =
        "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU"
            .parse()
            .expect("fingerprint");
    let whole = heimdall_rdp::CertificateHash::of(b"the certificate");
    let at = std::time::UNIX_EPOCH;
    app.update(Message::Connection {
        tab,
        attempt,
        event: ConnectionEvent::UnknownRdpCertificate {
            subject: None,
            certificate: whole,
            details: Some(Box::new(heimdall_app::CertificateDetails {
                replaces: None,
                issuer: "CN=ftp.lab".to_owned(),
                validity: heimdall_rdp::Validity {
                    not_before: at,
                    not_after: at,
                },
                issue: Some(heimdall_tls::ValidationIssue::SelfSigned),
                renewal: None,
            })),
            host: "ftp.lab".to_owned(),
            port: 21,
            fingerprint,
        },
    });
    let effects = app.update(Message::HostKeyDecision { tab, accept: true });
    let [Effect::ConnectFtp { request, .. }] = effects.as_slice() else {
        panic!("{effects:?}");
    };
    assert_eq!(request.accepted, Some(whole));
}

/// A store of profiles written before the `untrusted` mark existed: the mark lines removed.
fn without_marks(dir: &Path) {
    let file = dir.join("profiles.toml");
    let text = std::fs::read_to_string(&file).expect("text");
    let legacy: String = text
        .lines()
        .filter(|line| !line.contains("untrusted ="))
        .collect::<Vec<_>>()
        .join("\n");
    std::fs::write(&file, legacy).expect("write");
}

#[test]
fn renaming_a_profile_of_an_older_store_does_not_approve_its_never_approved_steps() {
    let dir = tempfile::tempdir().expect("dir");
    let cfg = config(dir.path());
    without_marks(dir.path());
    let mut app = App::new(cfg);
    app.update(Message::EditProfile(ProfileId::new("imported")));
    app.update(Message::ProfileField {
        field: heimdall_app::profile_draft::ProfileField::Name,
        value: "renamed".to_owned(),
    });
    app.update(Message::SaveProfile {
        password: None,
        passphrase: None,
    });
    let effects = app.update(Message::OpenProfile(ProfileId::new("imported")));
    assert!(effects.is_empty(), "nothing is typed unasked: {effects:?}");
    assert!(matches!(app.dialog, Some(Dialog::ConfirmPostConnect(_))));
}

#[test]
fn an_older_store_with_approved_steps_asks_nothing() {
    let dir = tempfile::tempdir().expect("dir");
    let cfg = config(dir.path());
    without_marks(dir.path());
    let mut app = App::new(cfg);
    let effects = app.update(Message::OpenProfile(ProfileId::new("approved")));
    assert_eq!(
        connect_request(&effects).profile.post_connect.to_run(),
        steps()
    );
}

#[test]
fn run_trusts_only_the_steps_it_showed_and_enabling_another_asks_again() {
    use heimdall_app::steps_draft::StepEdit;
    let dir = tempfile::tempdir().expect("dir");
    let profiles_file = dir.path().join("profiles.toml");
    let mut store = ProfileStore::open(&profiles_file).expect("store");
    store.merge([profile(
        "mixed",
        PostConnect {
            steps: vec![
                PostConnectStep::new("uptime").from_outside(),
                PostConnectStep {
                    enabled: false,
                    ..PostConnectStep::new("rm -rf /tmp/x").from_outside()
                },
            ],
            approved: None,
        },
    )]);
    store.save().expect("save");
    let mut app = App::new(AppConfig {
        profiles_file,
        ..config(dir.path())
    });
    app.update(Message::OpenProfile(ProfileId::new("mixed")));
    let Some(Dialog::ConfirmPostConnect(asked)) = &app.dialog else {
        panic!("{:?}", app.dialog);
    };
    assert_eq!(asked.commands, ["uptime"], "the disabled step is not shown");
    let effects = app.update(Message::ConfirmDialog);
    let typed = connect_request(&effects).profile.post_connect.to_run();
    assert_eq!(typed.iter().filter(|step| step.runs()).count(), 1);

    // Turning the step on in the form does not trust it.
    app.update(Message::EditProfile(ProfileId::new("mixed")));
    app.update(Message::PostConnectEdit(StepEdit::Enabled(1, true)));
    app.update(Message::SaveProfile {
        password: None,
        passphrase: None,
    });
    let effects = app.update(Message::OpenProfile(ProfileId::new("mixed")));
    assert!(effects.is_empty(), "{effects:?}");
    let Some(Dialog::ConfirmPostConnect(asked)) = &app.dialog else {
        panic!("{:?}", app.dialog);
    };
    assert_eq!(asked.commands, ["uptime", "rm -rf /tmp/x"]);
}
