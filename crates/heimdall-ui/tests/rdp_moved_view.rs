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

//! What the `.rdp` import says of a session it points at another server, in every language.

use std::path::PathBuf;

use heimdall_app::{AddressChange, Dialog, MovedProfile, RdpOutcome, RdpRow, SavedPasswordFate};
use heimdall_core::import::rdp_file::{Conflict, Patch, parse};
use heimdall_core::settings::Language;
use heimdall_ui::rdp_view::{report_lines, status};

fn without_marks(text: &str) -> String {
    text.chars()
        .filter(|c| !matches!(c, '\u{2068}' | '\u{2069}'))
        .collect()
}

fn change() -> AddressChange {
    AddressChange {
        from: "old.lab:3389".to_owned(),
        to: "new.lab:3390".to_owned(),
    }
}

/// The summary's lines after the counts.
fn summary(address: Option<AddressChange>, password: SavedPasswordFate) -> Vec<String> {
    report_lines(&Dialog::RdpDone(RdpOutcome {
        replaced: 1,
        moved: vec![MovedProfile {
            name: "desk".to_owned(),
            address,
            password,
        }],
        ..RdpOutcome::default()
    }))
    .expect("a summary")
    .iter()
    .skip(1)
    .map(|line| without_marks(line))
    .collect()
}

fn preview_status() -> String {
    without_marks(&status(&RdpRow {
        source: PathBuf::from("desk.rdp"),
        name: "desk".to_owned(),
        patch: Patch::of(&parse("full address:s:new.lab:3390\n")),
        chosen: true,
        conflict_with: None,
        conflict: Conflict::Replace,
        password: false,
        partial: false,
        reset: Vec::new(),
        kept: None,
        moved: Some(change()),
        saved_password: SavedPasswordFate::Cleared,
        unknown: 0,
    }))
}

#[test]
fn a_session_pointed_elsewhere_is_said_in_the_preview_and_the_summary() {
    // In one test: the language is one for the whole process.
    for (language, preview, moved, cleared, not_cleared) in [
        (
            Language::English,
            "Address changes: old.lab:3389 -> new.lab:3390, The password saved here will be cleared",
            "desk: address changed from old.lab:3389 to new.lab:3390.",
            "desk: the saved password was cleared, it was for another server, port or account. Enter it again in the session's settings.",
            "desk: the session now points to another server, port or account, and its saved password could not be checked or cleared. If one is saved, clear it in the session's settings.",
        ),
        (
            Language::French,
            "L'adresse change : old.lab:3389 -> new.lab:3390, Le mot de passe enregistré ici sera effacé",
            "desk : l'adresse est passée de old.lab:3389 à new.lab:3390.",
            "desk : le mot de passe enregistré a été effacé, il était pour un autre serveur, port ou compte. Ressaisissez-le dans les réglages de la session.",
            "desk : la session pointe maintenant vers un autre serveur, port ou compte, et son mot de passe enregistré n'a pas pu être vérifié ni effacé. S'il y en a un, effacez-le dans les réglages de la session.",
        ),
        (
            Language::Spanish,
            "La dirección cambia: old.lab:3389 -> new.lab:3390, Se borrará la contraseña guardada aquí",
            "desk: la dirección cambió de old.lab:3389 a new.lab:3390.",
            "desk: se borró la contraseña guardada, era para otro servidor, puerto o cuenta. Vuelva a introducirla en los ajustes de la sesión.",
            "desk: la sesión ahora apunta a otro servidor, puerto o cuenta, y no se pudo comprobar ni borrar su contraseña guardada. Si hay una, bórrela en los ajustes de la sesión.",
        ),
    ] {
        heimdall_ui::i18n::apply(Some(language));
        assert_eq!(preview_status(), preview);
        assert_eq!(
            summary(Some(change()), SavedPasswordFate::Cleared),
            [moved, cleared]
        );
        assert_eq!(
            summary(Some(change()), SavedPasswordFate::Untouched),
            [moved]
        );
        assert_eq!(summary(None, SavedPasswordFate::Cleared), [cleared]);
        assert_eq!(summary(None, SavedPasswordFate::NotCleared), [not_cleared]);
    }
}
