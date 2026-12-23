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

//! "Trusted SSH hosts...", as the C# Heimdall's: another `known_hosts` file picked, its trust
//! rules and keys previewed against what is already trusted, then what is chosen written, the
//! rules first. A key that contradicts one trusted is shown and never written; a certification
//! authority is never chosen unless a person ticks it.

use std::collections::HashSet;
use std::fmt;

use heimdall_ssh::known_hosts_import::{
    self, HostKeyCandidate, HostKeyDiagnostic, HostKeyNote, HostKeyStatus, HostKeysImported,
};
use heimdall_ssh::{
    FileRule, FileRules, HostPolicy, KnownHosts, KnownHostsError, RuleKind, RuleStatus,
    RulesImported,
};

use super::{App, Dialog, Effect};

/// A key of the preview.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostKeyRow {
    /// The key and its server.
    pub candidate: HostKeyCandidate,
    /// New, trusted already, or in conflict.
    pub status: HostKeyStatus,
    /// Chosen: every new key at first; only a new key can be.
    pub chosen: bool,
    /// Its SHA-256 fingerprint, `SHA256:...`.
    pub fingerprint: String,
}

/// A trust rule of the preview.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleRow {
    /// The rule and what importing it would do.
    pub rule: FileRule,
    /// Chosen: a new revocation at first, never an authority; only a new rule can be.
    pub chosen: bool,
}

/// What a `known_hosts` file gives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostKeysPreview {
    /// The keys, in the file's order.
    pub rows: Vec<HostKeyRow>,
    /// What was left out, by line.
    pub diagnostics: Vec<HostKeyDiagnostic>,
    /// The trust rules, in the file's order.
    pub rules: Vec<RuleRow>,
    /// `@revoked` lines that could not be read.
    pub unread_revocations: usize,
    /// `@cert-authority` lines that could not be read.
    pub unread_authorities: usize,
    /// The file has too many rules: none is offered.
    pub too_many_rules: bool,
    /// The import of rules was refused: the startup merge still reads the user's file.
    pub waits_for_startup: bool,
}

impl HostKeysPreview {
    /// Keys, new ones, ones trusted already, ones in conflict: the C# summary.
    #[must_use]
    pub fn counts(&self) -> (usize, usize, usize, usize) {
        let count = |status| self.rows.iter().filter(|row| row.status == status).count();
        (
            self.rows.len(),
            count(HostKeyStatus::New),
            count(HostKeyStatus::Existing),
            count(HostKeyStatus::Conflict),
        )
    }

    /// Whether every new key is chosen, as the C# "Import all": not when there is none.
    #[must_use]
    pub fn all_chosen(&self) -> bool {
        let mut new = self
            .rows
            .iter()
            .filter(|row| row.status == HostKeyStatus::New)
            .peekable();
        new.peek().is_some() && new.all(|row| row.chosen)
    }

    /// Whether the import has something to do.
    #[must_use]
    pub fn can_import(&self) -> bool {
        self.rows.iter().any(|row| row.chosen) || self.rules.iter().any(|row| row.chosen)
    }

    /// How many authorities are ticked: while one is, only a click on the button that names
    /// them imports.
    #[must_use]
    pub fn chosen_authorities(&self) -> usize {
        self.rules
            .iter()
            .filter(|row| row.chosen && row.rule.kind() == RuleKind::CertAuthority)
            .count()
    }
}

/// A change to the `known_hosts` import, a change to the trusted keys.
#[derive(Clone, PartialEq, Eq)]
pub enum HostKeysMessage {
    /// "Trusted SSH hosts...": pick the file.
    Start,
    /// The file picked, read; or why it could not be.
    Read(Result<String, String>),
    /// This key chosen, or no longer.
    Choose(usize),
    /// Every new key chosen, or none. The trust rules are not touched.
    ChooseAll(bool),
    /// This trust rule chosen, or no longer.
    ChooseRule(usize),
    /// The button that names the authorities it trusts, clicked.
    Import {
        /// How many it named: nothing is imported when more or fewer are ticked now.
        authorities: usize,
    },
}

impl fmt::Debug for HostKeysMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Start => f.write_str("Start"),
            // A file's text names servers: never shown.
            Self::Read(_) => f.write_str("Read(..)"),
            Self::Choose(index) => write!(f, "Choose({index})"),
            Self::ChooseAll(on) => write!(f, "ChooseAll({on})"),
            Self::ChooseRule(index) => write!(f, "ChooseRule({index})"),
            Self::Import { authorities } => write!(f, "Import({authorities})"),
        }
    }
}

impl App {
    pub(super) fn hostkeys_message(&mut self, message: HostKeysMessage) -> Vec<Effect> {
        match message {
            HostKeysMessage::Start => return vec![Effect::PickKnownHosts],
            HostKeysMessage::Read(Ok(text)) => self.dialog = Some(self.hostkeys_preview(&text)),
            HostKeysMessage::Read(Err(detail)) => {
                self.dialog = Some(Dialog::HostKeysUnreadable {
                    detail,
                    rules: RulesImported::default(),
                });
            }
            HostKeysMessage::Import { authorities } => match self.dialog.take() {
                Some(Dialog::HostKeysPreview(preview))
                    if preview.chosen_authorities() == authorities =>
                {
                    self.import_hostkeys(&preview);
                    self.ask_next_conflicts();
                }
                other => self.dialog = other,
            },
            HostKeysMessage::Choose(index) => {
                if let Some(Dialog::HostKeysPreview(preview)) = &mut self.dialog
                    && let Some(row) = preview
                        .rows
                        .get_mut(index)
                        .filter(|row| row.status == HostKeyStatus::New)
                {
                    row.chosen = !row.chosen;
                }
            }
            HostKeysMessage::ChooseRule(index) => {
                if let Some(Dialog::HostKeysPreview(preview)) = &mut self.dialog
                    && let Some(row) = preview
                        .rules
                        .get_mut(index)
                        .filter(|row| row.rule.status() == RuleStatus::New)
                {
                    row.chosen = !row.chosen;
                }
            }
            HostKeysMessage::ChooseAll(on) => {
                if let Some(Dialog::HostKeysPreview(preview)) = &mut self.dialog {
                    for row in preview
                        .rows
                        .iter_mut()
                        .filter(|row| row.status == HostKeyStatus::New)
                    {
                        row.chosen = on;
                    }
                }
            }
        }
        Vec::new()
    }

    fn known_hosts(&self) -> KnownHosts {
        KnownHosts::new(&self.config.known_hosts)
    }

    fn policy(&self) -> HostPolicy {
        HostPolicy::beside(&self.config.known_hosts)
    }

    fn hostkeys_preview(&self, text: &str) -> Dialog {
        let mut parsed = known_hosts_import::parse(text);
        let found = match self.policy().file_rules(text) {
            Ok(found) => found,
            Err(error) => return failed(&error, RulesImported::default()),
        };
        if parsed.candidates.is_empty()
            && parsed.diagnostics.is_empty()
            && found == FileRules::default()
        {
            return Dialog::HostKeysEmpty;
        }
        // The rules are offered in a list of their own, not left out.
        parsed.diagnostics.retain(|diagnostic| {
            !matches!(
                diagnostic.note,
                HostKeyNote::CertAuthority | HostKeyNote::Revoked
            )
        });
        let statuses = match known_hosts_import::assess(&parsed.candidates, &self.known_hosts()) {
            Ok(statuses) => statuses,
            Err(error) => return failed(&error, RulesImported::default()),
        };
        let rows = parsed
            .candidates
            .into_iter()
            .zip(statuses)
            .map(|(candidate, status)| HostKeyRow {
                fingerprint: heimdall_ssh::fingerprint(&candidate.key),
                chosen: status == HostKeyStatus::New,
                candidate,
                status,
            })
            .collect();
        let rules = found
            .rules
            .into_iter()
            .map(|rule| RuleRow {
                chosen: rule.kind() == RuleKind::Revoked && rule.status() == RuleStatus::New,
                rule,
            })
            .collect();
        Dialog::HostKeysPreview(Box::new(HostKeysPreview {
            rows,
            diagnostics: parsed.diagnostics,
            rules,
            unread_revocations: found.unread_revocations,
            unread_authorities: found.unread_authorities,
            too_many_rules: found.too_many,
            waits_for_startup: false,
        }))
    }

    /// Writes the chosen trust rules of `preview`, then trusts its chosen keys, each checked
    /// again as it is written. When the rules cannot be written, nothing is imported. While
    /// the startup merge runs, nothing is imported, keys alone included: the user's
    /// revocations are not all read yet. The preview stays and says why.
    pub(super) fn import_hostkeys(&mut self, preview: &HostKeysPreview) {
        let rules: Vec<FileRule> = preview
            .rules
            .iter()
            .filter(|row| row.chosen)
            .map(|row| row.rule.clone())
            .collect();
        if self.connections_wait_for_startup() {
            let mut kept = preview.clone();
            kept.waits_for_startup = true;
            self.dialog = Some(Dialog::HostKeysPreview(Box::new(kept)));
            return;
        }
        let added = if rules.is_empty() {
            RulesImported::default()
        } else {
            match self.policy().import_rules(&rules) {
                Ok(added) => added,
                Err(error) => {
                    self.dialog = Some(Dialog::HostKeysRulesFailed {
                        detail: error.to_string(),
                        rules: RulesImported::default(),
                    });
                    return;
                }
            }
        };
        let chosen: Vec<HostKeyCandidate> = preview
            .rows
            .iter()
            .filter(|row| row.chosen)
            .map(|row| row.candidate.clone())
            .collect();
        let (mut done, failure) = known_hosts_import::import_counting(&chosen, &self.known_hosts());
        // The trusted keys page shows what was just trusted.
        self.read_trusted_keys();
        if let Some(error) = failure {
            // The rules are written, and maybe keys: what is said must not deny it.
            self.dialog = Some(keys_failed(&error, done.imported, added));
            return;
        }
        let unwritten = unwritten(preview, added, done.imported);
        // What was not chosen is counted as the C# counts it.
        done.existing += preview
            .rows
            .iter()
            .filter(|row| row.status == HostKeyStatus::Existing)
            .count();
        done.conflicts += preview
            .rows
            .iter()
            .filter(|row| row.status == HostKeyStatus::Conflict)
            .count();
        self.dialog = Some(Dialog::HostKeysDone {
            done,
            rules: added,
            revoked: preview
                .rows
                .iter()
                .filter(|row| row.status == HostKeyStatus::Revoked)
                .count(),
            unwritten,
            warnings: preview
                .diagnostics
                .iter()
                .filter(|diagnostic| diagnostic.note.is_warning())
                .count(),
        });
    }
}

/// What to say when the keys failed, `recorded` of them written first: a failed read with
/// none written is said as [`failed`] says it, anything else as keys not recorded.
fn keys_failed(error: &KnownHostsError, recorded: usize, rules: RulesImported) -> Dialog {
    let read = matches!(
        error,
        KnownHostsError::Unreadable { .. }
            | KnownHostsError::PolicyUnreadable { .. }
            | KnownHostsError::PolicyCorrupt { .. }
    );
    if read && recorded == 0 {
        failed(error, rules)
    } else {
        Dialog::HostKeysNotRecorded {
            recorded,
            detail: error.to_string(),
            rules,
        }
    }
}

/// How many ticked rules and keys of `preview` were not written: revoked, recorded or
/// contradicted since it was shown. A line the file repeats is written once, and counted once.
fn unwritten(preview: &HostKeysPreview, rules: RulesImported, keys: usize) -> usize {
    let ticked_rules: HashSet<_> = preview
        .rules
        .iter()
        .filter(|row| row.chosen)
        .map(|row| {
            let rule = &row.rule;
            (rule.kind(), rule.patterns(), rule.fingerprint())
        })
        .collect();
    let ticked_keys: HashSet<_> = preview
        .rows
        .iter()
        .filter(|row| row.chosen)
        .map(|row| {
            let key = &row.candidate;
            (key.host.as_str(), key.port, row.fingerprint.as_str())
        })
        .collect();
    ticked_rules
        .len()
        .saturating_sub(rules.authorities + rules.revocations)
        + ticked_keys.len().saturating_sub(keys)
}

/// What to say when the preview or the import failed: the trust rules named when they are
/// what cannot be used, not the file picked. `rules` are those written before the failure.
fn failed(error: &KnownHostsError, rules: RulesImported) -> Dialog {
    let detail = error.to_string();
    match error {
        KnownHostsError::PolicyUnreadable { .. }
        | KnownHostsError::PolicyCorrupt { .. }
        | KnownHostsError::PolicyWriteFailed { .. } => {
            Dialog::HostKeysRulesFailed { detail, rules }
        }
        _ => Dialog::HostKeysUnreadable { detail, rules },
    }
}

/// Re-exported for the window: what an import did.
pub type HostKeysOutcome = HostKeysImported;
