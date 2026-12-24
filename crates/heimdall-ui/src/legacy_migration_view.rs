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

//! The migration from the legacy PowerShell Heimdall in the window, as the C# says it: the
//! offer at start, with the folder found and what it holds, then what the migration did, as
//! the C# `MigrationPresentationPolicy`.

use heimdall_app::rdpmanager::Offer;
use heimdall_app::{LegacyMigrationDone, server_text};
use heimdall_core::import::rdpmanager::{LeftOut, LeftOutBecause};

use crate::i18n::fl;
use crate::texts;

/// Profiles left out named at most, as the C# `MaxDisplayedWarnings`.
pub const MAX_LEFT_OUT_SHOWN: usize = 5;

/// Between the names of a list.
const NAMES_SEPARATOR: &str = ", ";

/// `names` on one line: at most [`MAX_LEFT_OUT_SHOWN`] of them, then how many more.
#[must_use]
pub(crate) fn names_line(names: &[String]) -> String {
    let mut line = names
        .iter()
        .take(MAX_LEFT_OUT_SHOWN)
        .map(|name| server_text(name))
        .collect::<Vec<_>>()
        .join(NAMES_SEPARATOR);
    let rest = names.len().saturating_sub(MAX_LEFT_OUT_SHOWN);
    if rest > 0 {
        line.push_str(NAMES_SEPARATOR);
        line.push_str(&fl!("ui-dialog-settings-import-more", count = rest));
    }
    line
}

/// The line naming the profiles recorded by their own setting; `None` when there is none.
#[must_use]
pub(crate) fn recording_line(names: &[String]) -> Option<String> {
    (!names.is_empty()).then(|| fl!("ui-dialog-import-recording", names = names_line(names)))
}

/// The title, question, decline and action of the offer `offer`.
#[must_use]
pub fn offer(offer: &Offer) -> (String, String, String, String) {
    (
        fl!("ui-legacy-migration-title"),
        fl!(
            "ui-legacy-migration-offer",
            path = offer.source.display().to_string(),
            profiles = offer.conversion.examined,
            gateways = offer.conversion.gateways
        ),
        fl!("ui-legacy-migration-decline"),
        fl!("ui-legacy-migration-import"),
    )
}

/// The title and lines of what the migration `done` did, and whether they warn: something
/// left out, the settings not saved, a setting not changed, or a profile to look at.
#[must_use]
pub fn done(done: &LegacyMigrationDone) -> (String, Vec<String>, bool) {
    let mut lines = Vec::new();
    if done.left_out.is_empty() {
        lines.push(fl!("ui-legacy-migration-success", count = done.imported));
    } else {
        lines.push(fl!(
            "ui-legacy-migration-partial",
            examined = done.examined,
            imported = done.imported,
            skipped = done.left_out.len()
        ));
        lines.extend(done.left_out.iter().take(MAX_LEFT_OUT_SHOWN).map(left_out));
        let omitted = done.left_out.len().saturating_sub(MAX_LEFT_OUT_SHOWN);
        if omitted > 0 {
            lines.push(fl!("ui-legacy-migration-omitted", count = omitted));
        }
    }
    let gateways = done.summary.gateways;
    if gateways.created + gateways.merged + gateways.orphans > 0 {
        lines.push(fl!(
            "ui-dialog-import-gateways",
            created = gateways.created,
            merged = gateways.merged,
            orphans = gateways.orphans
        ));
    }
    lines.extend(crate::file_import_view::unlimited_line(
        done.summary.unlimited,
    ));
    lines.extend(done.summary.skipped.iter().map(|(name, reason)| {
        fl!(
            "ui-dialog-import-skipped-item",
            name = server_text(name),
            reason = texts::skip_reason(reason)
        )
    }));
    if !done.summary.dropped.is_empty() {
        lines.push(fl!("ui-dialog-import-dropped"));
        lines.extend(done.summary.dropped.iter().map(|(name, settings)| {
            let settings: Vec<String> = settings
                .iter()
                .map(|setting| texts::dropped_setting(*setting))
                .collect();
            fl!(
                "ui-dialog-import-dropped-item",
                name = name.as_str(),
                settings = settings.join(&fl!("ui-dialog-import-dropped-separator"))
            )
        }));
    }
    // What the import took from the profiles of a copy made elsewhere (off Windows).
    lines.extend(crate::file_import_view::warning_lines(
        &done.summary.warnings,
    ));
    if done.projects > 0 {
        lines.push(fl!("ui-legacy-migration-projects", count = done.projects));
    }
    lines.push(fl!("ui-legacy-migration-secrets"));
    if done.key_paths_left_out > 0 {
        lines.push(fl!(
            "ui-legacy-migration-key-paths",
            count = done.key_paths_left_out
        ));
    }
    if !done.kept.is_empty() {
        lines.push(fl!(
            "ui-legacy-migration-kept",
            names = done.kept.join(NAMES_SEPARATOR)
        ));
    }
    if !done.settings_saved {
        lines.push(fl!("ui-legacy-migration-settings-not-saved"));
    }
    // First, what the user has to look at: the settings not changed, each with its value
    // here and the old file's as the review shows them, then the profiles that expose this
    // computer or their password.
    let mut first = Vec::new();
    if let Some(review) = &done.review {
        first.push(fl!("ui-legacy-migration-left-off"));
        first.extend(review.changes.iter().map(crate::settings_file::change_line));
    }
    if !done.exposed.is_empty() {
        first.push(fl!(
            "ui-legacy-migration-exposed",
            names = names_line(&done.exposed)
        ));
    }
    let warns = done.partial() || !first.is_empty();
    first.append(&mut lines);
    (fl!("ui-legacy-migration-title"), first, warns)
}

/// A profile left out, as the C# `MigrationPartialItem`: its place, its name, why.
fn left_out(left: &LeftOut) -> String {
    let name = left
        .name
        .as_deref()
        .map_or_else(|| fl!("ui-legacy-migration-unnamed"), server_text);
    let reason = match &left.reason {
        LeftOutBecause::InvalidLegacyField => fl!("ui-legacy-migration-invalid-field"),
        LeftOutBecause::Refused(reason) => texts::skip_reason(reason),
    };
    fl!(
        "ui-legacy-migration-partial-item",
        index = left.index,
        name = name,
        reason = reason
    )
}
