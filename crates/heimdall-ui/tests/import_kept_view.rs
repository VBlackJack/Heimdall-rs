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

//! The lines saying what a replaced profile keeps as saved here, in every language.

use heimdall_app::{Dialog, RdpOutcome};
use heimdall_core::import::foreign::FileWarning;
use heimdall_core::import::trust::KeptSetting;
use heimdall_core::settings::Language;
use heimdall_ui::file_import_view::warning_lines;
use heimdall_ui::rdp_view::report_lines;

/// The line of a profile keeping every setting a replace may keep, in `language`, without the
/// isolation marks around the values put in it.
fn line(language: Language) -> String {
    heimdall_ui::i18n::apply(Some(language));
    let lines = warning_lines(&[FileWarning::KeptAsSaved {
        profile: "desk".to_owned(),
        settings: vec![
            KeptSetting::SessionLogging,
            KeptSetting::Nla,
            KeptSetting::StrictServerAuthentication,
            KeptSetting::VncEncryption,
            KeptSetting::VncPassword,
        ],
    }]);
    without_marks(&lines.concat())
}

fn without_marks(text: &str) -> String {
    text.chars()
        .filter(|c| !matches!(c, '\u{2068}' | '\u{2069}'))
        .collect()
}

/// The last line of the `.rdp` import's summary, a profile keeping both checks, in `language`.
fn rdp_line(language: Language) -> String {
    heimdall_ui::i18n::apply(Some(language));
    let lines = report_lines(&Dialog::RdpDone(RdpOutcome {
        replaced: 1,
        kept: vec![(
            "desk".to_owned(),
            vec![KeptSetting::Nla, KeptSetting::StrictServerAuthentication],
        )],
        ..RdpOutcome::default()
    }))
    .expect("a summary");
    assert_eq!(lines.len(), 2, "the counts, then the profile: {lines:?}");
    without_marks(&lines[1])
}

#[test]
fn what_is_left_as_saved_here_is_said_with_its_five_labels() {
    assert_eq!(
        line(Language::English),
        "desk: left as saved here: session logging off, Network Level Authentication required, strict server authentication, TLS required, a password required."
    );
    assert_eq!(
        line(Language::French),
        "desk : conservé comme enregistré ici : journalisation des sessions désactivée, authentification au niveau du réseau exigée, authentification stricte du serveur, TLS exigé, mot de passe exigé."
    );
    assert_eq!(
        line(Language::Spanish),
        "desk: se mantiene como está guardado aquí: registro de sesión desactivado, autenticación a nivel de red obligatoria, autenticación estricta del servidor, TLS obligatorio, contraseña obligatoria."
    );
    // In the same test: the language is one for the whole process.
    assert_eq!(
        rdp_line(Language::English),
        "desk: left as saved here: Network Level Authentication required, strict server authentication."
    );
    assert_eq!(
        rdp_line(Language::French),
        "desk : conservé comme enregistré ici : authentification au niveau du réseau exigée, authentification stricte du serveur."
    );
    assert_eq!(
        rdp_line(Language::Spanish),
        "desk: se mantiene como está guardado aquí: autenticación a nivel de red obligatoria, autenticación estricta del servidor."
    );
}
