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

//! Fluent strings of the application, embedded in the binary.

use std::sync::LazyLock;

use heimdall_core::settings::Language;
use i18n_embed::fluent::{FluentLanguageLoader, fluent_language_loader};
use i18n_embed::unic_langid::LanguageIdentifier;
use i18n_embed::{DesktopLanguageRequester, LanguageLoader};
use rust_embed::RustEmbed;

#[derive(RustEmbed)]
#[folder = "i18n/"]
struct Localizations;

/// Loader holding the application strings, fallback language loaded.
pub static LOADER: LazyLock<FluentLanguageLoader> = LazyLock::new(|| {
    let loader: FluentLanguageLoader = fluent_language_loader!();
    loader
        .load_fallback_language(&Localizations)
        .expect("the fallback language is embedded at build time");
    // Values are plain text in a plain-text widget: bidi isolation marks would show as boxes.
    loader.set_use_isolating(false);
    loader
});

/// A loader of its own on `language`, so a test reads each language without changing the
/// one the shared [`LOADER`] shows under the other tests.
#[cfg(test)]
pub(crate) fn loader_in(language: &str) -> FluentLanguageLoader {
    let loader: FluentLanguageLoader = fluent_language_loader!();
    loader
        .load_fallback_language(&Localizations)
        .expect("the fallback language is embedded at build time");
    select(&loader, &[language.parse().expect("language tag")]);
    loader
}

/// Looks a key up in [`LOADER`]; an unknown key fails the build.
macro_rules! fl {
    ($id:literal) => {{ i18n_embed_fl::fl!($crate::i18n::LOADER, $id) }};
    ($id:literal, $($args:tt)*) => {{ i18n_embed_fl::fl!($crate::i18n::LOADER, $id, $($args)*) }};
}

pub(crate) use fl;

/// Switches to the best language the desktop asks for.
pub fn init() {
    select(&LOADER, &DesktopLanguageRequester::requested_languages());
}

/// Switches to `language`, or to the desktop's when none is chosen. Every language offered
/// is embedded at build time, so none can fail to load as a C# language file can; a test
/// switches to each.
pub fn apply(language: Option<Language>) {
    match language {
        Some(language) => select(&LOADER, &[language_id(language)]),
        None => init(),
    }
}

/// The identifier of `language`, as its folder of texts is named.
fn language_id(language: Language) -> LanguageIdentifier {
    LanguageIdentifier::from_bytes(language.code().as_bytes())
        .expect("a two-letter code is a language identifier")
}

/// The language shown now, among those the Settings page offers.
#[must_use]
pub fn current() -> Language {
    LOADER
        .current_languages()
        .first()
        .and_then(|shown| Language::from_code(shown.language.as_str()))
        .unwrap_or(Language::English)
}

/// `value` with `digits` decimals and the decimal sign of the language shown, as the C#
/// formats a number with the current culture: `1.5` in English, `1,5` in French and Spanish.
#[must_use]
pub fn decimal(value: f64, digits: usize) -> String {
    decimal_in(value, digits, current())
}

/// `value` as [`decimal`] writes it in `language`.
fn decimal_in(value: f64, digits: usize, language: Language) -> String {
    let text = format!("{value:.digits$}");
    match language {
        Language::English => text,
        Language::French | Language::Spanish => text.replace('.', ","),
    }
}

/// Switches `loader` to the best of `requested`. Selecting builds new bundles, which start
/// with isolation marks on whatever the loader was set to, so they are turned off again.
fn select(loader: &FluentLanguageLoader, requested: &[LanguageIdentifier]) {
    // On failure the fallback language, already loaded, stays active.
    let _ = i18n_embed::select(loader, &Localizations, requested);
    loader.set_use_isolating(false);
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    /// Files where French lacks a key English has: a translation still to do.
    #[derive(RustEmbed)]
    #[folder = "tests/fixtures/i18n-fallback/"]
    struct Incomplete;

    #[test]
    fn a_key_not_yet_translated_shows_in_english() {
        // New text is written in English first; other languages follow later. Until then
        // the user must read English, never the key.
        let loader: FluentLanguageLoader = fluent_language_loader!();
        loader
            .load_fallback_language(&Incomplete)
            .expect("fallback");
        let _ = i18n_embed::select(&loader, &Incomplete, &["fr".parse().expect("language tag")]);
        assert_eq!(
            loader.get("fixture-both"),
            "en français",
            "French is selected"
        );
        assert_eq!(loader.get("fixture-english-only"), "only in English");
    }

    #[test]
    fn a_selected_language_carries_no_isolation_marks() {
        // A loader of its own: the shared one would change language under other tests.
        let loader: FluentLanguageLoader = fluent_language_loader!();
        loader
            .load_fallback_language(&Localizations)
            .expect("fallback");
        select(&loader, &["fr".parse().expect("language tag")]);
        let text = loader.get_args("ui-files-size-kib", HashMap::from([("value", "1.0")]));
        assert_eq!(text, "1.0 Kio");
    }

    #[test]
    fn the_open_sessions_banner_says_one_or_several_in_each_language() {
        let loader: FluentLanguageLoader = fluent_language_loader!();
        loader
            .load_fallback_language(&Localizations)
            .expect("fallback");
        let said = |language: &str, open: usize| {
            select(&loader, &[language.parse().expect("language tag")]);
            loader.get_args(
                "ui-session-load-notice-text",
                HashMap::from([("open", open), ("threshold", 1)]),
            )
        };
        for (language, one, several) in [
            (
                "en",
                "1 embedded session is open, past",
                "2 embedded sessions are open, past",
            ),
            (
                "fr",
                "1 session intégrée est ouverte, au-delà",
                "2 sessions intégrées sont ouvertes, au-delà",
            ),
            (
                "es",
                "Hay 1 sesión integrada abierta, por encima",
                "Hay 2 sesiones integradas abiertas, por encima",
            ),
        ] {
            assert!(said(language, 1).starts_with(one), "{language}: one");
            assert!(said(language, 2).starts_with(several), "{language}: other");
        }
    }

    #[test]
    fn a_decimal_takes_the_language_s_sign() {
        assert_eq!(decimal_in(1.24, 1, Language::English), "1.2");
        assert_eq!(decimal_in(1.5, 1, Language::French), "1,5");
        assert_eq!(decimal_in(1.5, 1, Language::Spanish), "1,5");
        assert_eq!(decimal_in(12.0, 0, Language::French), "12");
    }
}
