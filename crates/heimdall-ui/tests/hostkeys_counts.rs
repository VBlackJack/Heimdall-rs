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

//! The counts of the `known_hosts` import agree with their words in French and Spanish. The
//! language is the process's, hence one test in a file of its own.

use std::collections::HashMap;

use heimdall_core::settings::Language;
use heimdall_ui::i18n::LOADER;

/// The preview's summary of `count` keys of each kind.
fn summary(count: usize) -> String {
    LOADER.get_args(
        "ui-hostkeys-summary",
        HashMap::from([
            ("total", count),
            ("new", count),
            ("existing", count),
            ("conflicts", count),
        ]),
    )
}

/// What the import says of `count` keys of each kind.
fn done(count: usize) -> String {
    LOADER.get_args(
        "ui-hostkeys-done",
        HashMap::from([
            ("imported", count),
            ("existing", count),
            ("conflicts", count),
            ("warnings", count),
        ]),
    )
}

#[test]
fn every_count_of_the_import_agrees_in_french_and_spanish() {
    heimdall_ui::i18n::apply(Some(Language::French));
    assert_eq!(
        summary(0),
        "0 entrée : 0 nouvelle, 0 déjà approuvée, 0 en conflit"
    );
    assert_eq!(
        summary(1),
        "1 entrée : 1 nouvelle, 1 déjà approuvée, 1 en conflit"
    );
    assert_eq!(
        summary(2),
        "2 entrées : 2 nouvelles, 2 déjà approuvées, 2 en conflit"
    );
    assert_eq!(
        done(0),
        "0 importée, 0 ignorée (déjà approuvée), 0 ignorée (conflit), 0 avertissement"
    );
    assert_eq!(
        done(1),
        "1 importée, 1 ignorée (déjà approuvée), 1 ignorée (conflit), 1 avertissement"
    );
    assert_eq!(
        done(2),
        "2 importées, 2 ignorées (déjà approuvées), 2 ignorées (conflit), 2 avertissements"
    );

    heimdall_ui::i18n::apply(Some(Language::Spanish));
    assert_eq!(
        summary(0),
        "0 entradas: 0 nuevas, 0 ya de confianza, 0 en conflicto"
    );
    assert_eq!(
        summary(1),
        "1 entrada: 1 nueva, 1 ya de confianza, 1 en conflicto"
    );
    assert_eq!(
        summary(2),
        "2 entradas: 2 nuevas, 2 ya de confianza, 2 en conflicto"
    );
    assert_eq!(
        done(0),
        "0 importadas, 0 omitidas (ya de confianza), 0 omitidas (conflicto), 0 avisos"
    );
    assert_eq!(
        done(1),
        "1 importada, 1 omitida (ya de confianza), 1 omitida (conflicto), 1 aviso"
    );
    assert_eq!(
        done(2),
        "2 importadas, 2 omitidas (ya de confianza), 2 omitidas (conflicto), 2 avisos"
    );
}
