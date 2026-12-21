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

//! The certificate chip of the profile form and of the gateway dialog: asked when the key,
//! the certificate or the account typed changes, an answer to an earlier question dropped,
//! and the notice a connection tells of its route's certificates.

use std::path::Path;

use heimdall_app::certificate_notice::{CertificateFinding, CertificateNote};
use heimdall_app::profile_draft::{DraftProtocol, ProfileField};
use heimdall_app::{App, AppConfig, ConnectionEvent, Effect, Message, Notice, SystemCredentials};
use heimdall_core::settings::AgentPreference;
use heimdall_ssh::{
    AgentSource, CertificateAssessment, CertificateFileProblem, CertificateInspection,
    CertificateStatus,
};
use heimdall_term::GridSize;

fn app(dir: &Path) -> App {
    App::new(AppConfig {
        profiles_file: dir.join("profiles.toml"),
        known_hosts: dir.join("known_hosts"),
        legacy_dir: None,
        agent: AgentSource::Auto(AgentPreference::default()),
        initial_grid: GridSize { cols: 80, rows: 24 },
        files_start: dir.to_owned(),
        system_credentials: SystemCredentials::memory(),
    })
}

fn found(status: CertificateStatus) -> CertificateInspection {
    CertificateInspection::Found {
        assessment: CertificateAssessment {
            status,
            principal_hint: false,
        },
        valid_after: 0,
        valid_before: 10,
    }
}

/// The generation, key, certificate and user an inspection asks for, if the effects hold one.
fn asked(effects: &[Effect]) -> Option<(u64, String, Option<String>, Option<String>)> {
    effects.iter().find_map(|effect| match effect {
        Effect::InspectCertificate {
            generation,
            key,
            certificate,
            user,
        } => Some((
            *generation,
            key.display().to_string(),
            certificate.as_ref().map(|path| path.display().to_string()),
            user.clone(),
        )),
        _ => None,
    })
}

fn field(app: &mut App, field: ProfileField, value: &str) -> Vec<Effect> {
    app.update(Message::ProfileField {
        field,
        value: value.to_owned(),
    })
}

fn ssh_form(app: &mut App) {
    app.update(Message::NewProfile);
    app.update(Message::ChooseProtocol(DraftProtocol::Ssh));
}

#[test]
fn a_key_typed_asks_and_an_answer_to_an_earlier_question_is_dropped() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    ssh_form(&mut app);
    assert!(
        asked(&field(&mut app, ProfileField::Username, " ops ")).is_none(),
        "no key, nothing to judge"
    );
    let first = asked(&field(&mut app, ProfileField::KeyPath, "/k/id")).expect("asked");
    assert_eq!(
        (first.1.as_str(), first.2.clone(), first.3.as_deref()),
        ("/k/id", None, Some("ops"))
    );
    let second = asked(&field(
        &mut app,
        ProfileField::CertificatePath,
        " /k/other.pub ",
    ))
    .expect("asked again");
    assert_eq!(second.2.as_deref(), Some("/k/other.pub"), "trimmed");
    assert!(second.0 > first.0);
    // The first answer comes late.
    app.update(Message::CertificateInspected {
        generation: first.0,
        inspection: Some(found(CertificateStatus::Expired)),
    });
    assert_eq!(app.certificate_chip().0.inspection, None, "stale: dropped");
    app.update(Message::CertificateInspected {
        generation: second.0,
        inspection: Some(found(CertificateStatus::Valid)),
    });
    let (chip, for_gateway) = app.certificate_chip();
    assert_eq!(chip.inspection, Some(found(CertificateStatus::Valid)));
    assert_eq!(chip.user.as_deref(), Some("ops"));
    assert!(!for_gateway);
    assert!(
        field(&mut app, ProfileField::CertificatePath, " /k/other.pub ").is_empty(),
        "the same question is not asked twice"
    );
    // Clearing the key clears the chip and drops what is on its way.
    let third = asked(&field(
        &mut app,
        ProfileField::CertificatePath,
        "/k/third.pub",
    ))
    .expect("asked");
    field(&mut app, ProfileField::KeyPath, "");
    app.update(Message::CertificateInspected {
        generation: third.0,
        inspection: Some(found(CertificateStatus::Valid)),
    });
    assert_eq!(app.certificate_chip().0.inspection, None);
}

#[test]
fn a_form_that_signs_in_without_a_key_file_never_asks_and_a_new_form_forgets() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    app.update(Message::NewProfile);
    let rdp = app.update(Message::ChooseProtocol(DraftProtocol::Rdp));
    assert!(asked(&rdp).is_none());
    assert!(
        asked(&field(&mut app, ProfileField::KeyPath, "/k/id")).is_none(),
        "RDP has no key"
    );
    ssh_form(&mut app);
    let asked_now = asked(&field(&mut app, ProfileField::KeyPath, "/k/id")).expect("asked");
    app.update(Message::CertificateInspected {
        generation: asked_now.0,
        inspection: Some(CertificateInspection::Unreadable(
            CertificateFileProblem::NotFound,
        )),
    });
    assert!(app.certificate_chip().0.inspection.is_some());
    app.update(Message::NewProfile);
    assert_eq!(
        app.certificate_chip().0.inspection,
        None,
        "a new form starts clean"
    );
}

#[test]
fn the_gateway_dialog_asks_for_its_own_form() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    app.update(Message::NewGateway);
    let effects = app.update(Message::GatewayField {
        field: ProfileField::KeyPath,
        value: "/k/gw".to_owned(),
    });
    let ask = asked(&effects).expect("asked");
    assert_eq!(ask.1, "/k/gw");
    app.update(Message::CertificateInspected {
        generation: ask.0,
        inspection: Some(found(CertificateStatus::KeyMismatch)),
    });
    assert!(app.certificate_chip().1, "about the gateway dialog");
    let effects = app.update(Message::GatewayField {
        field: ProfileField::CertificatePath,
        value: "/k/gw-cert.pub".to_owned(),
    });
    assert_eq!(
        asked(&effects).expect("again").2.as_deref(),
        Some("/k/gw-cert.pub")
    );
}

#[test]
fn a_connection_tells_its_certificates_as_a_notice_and_names_nothing_in_its_debug() {
    let dir = tempfile::tempdir().expect("dir");
    let notes = vec![CertificateNote {
        gateway: Some("secret-gateway".to_owned()),
        finding: CertificateFinding::PrincipalHint {
            user: "secret-user".to_owned(),
        },
    }];
    let event = ConnectionEvent::CertificateNotes(notes.clone());
    let shown = format!("{event:?}");
    assert!(!shown.contains("secret"), "{shown}");
    let effect = Effect::InspectCertificate {
        generation: 1,
        key: "/home/secret-user/id".into(),
        certificate: None,
        user: Some("secret-user".to_owned()),
    };
    assert!(!format!("{effect:?}").contains("secret"));
    // A tab to tell it for.
    let id = heimdall_core::profile::ProfileId::new("web");
    let mut store =
        heimdall_core::store::ProfileStore::open(dir.path().join("profiles.toml")).expect("store");
    store.merge([heimdall_app::profile_draft::ProfileDraft {
        name: "web".to_owned(),
        host: "web.lab".to_owned(),
        ..heimdall_app::profile_draft::ProfileDraft::default()
    }
    .to_profile(id.clone())
    .expect("valid")]);
    store.save().expect("save");
    let mut app = app(dir.path());
    let effects = app.update(Message::OpenProfile(id));
    let [Effect::Connect { tab, attempt, .. }] = effects.as_slice() else {
        panic!("{effects:?}");
    };
    let (tab, attempt) = (*tab, *attempt);
    app.update(Message::Connection {
        tab,
        attempt,
        event,
    });
    assert_eq!(app.notice(), Some(&Notice::CertificateNotes(notes)));
}

#[test]
fn closing_a_form_forgets_the_chip_and_going_back_to_the_profile_form_asks_again() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    ssh_form(&mut app);
    let first = asked(&field(&mut app, ProfileField::KeyPath, "/k/id")).expect("asked");
    app.update(Message::CertificateInspected {
        generation: first.0,
        inspection: Some(found(CertificateStatus::Valid)),
    });
    assert!(app.certificate_chip().0.inspection.is_some());
    // The gateway dialog opened from the form, then cancelled: the form is back.
    let gateway = app.update(Message::NewGateway);
    assert!(
        asked(&gateway).is_none(),
        "an empty gateway form has no key"
    );
    assert_eq!(app.certificate_chip().0.inspection, None);
    let back = app.update(Message::DismissDialog);
    let again = asked(&back).expect("the profile form asks again");
    assert_eq!(again.1, "/k/id");
    assert!(again.0 > first.0);
    assert_eq!(
        app.certificate_chip().0.inspection,
        None,
        "until it answers"
    );
    // Closed for good: nothing is kept, and a late answer is dropped.
    app.update(Message::DismissDialog);
    assert!(app.dialog.is_none());
    app.update(Message::CertificateInspected {
        generation: again.0,
        inspection: Some(found(CertificateStatus::Valid)),
    });
    assert_eq!(app.certificate_chip().0.inspection, None);
    // A form opened by another route asks for itself, not for what the last one held.
    let opened = app.update(Message::Folder(heimdall_app::FolderMessage::NewProfileIn(
        "Prod".to_owned(),
    )));
    assert!(asked(&opened).is_none(), "no key typed in the new form");
}
