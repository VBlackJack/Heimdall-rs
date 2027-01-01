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

//! The "Crypto policy" list of the profile form and of the gateway dialog.
//!
//! One list stands for the choice in the policy file and for the profile's own box for old
//! algorithms, so that the two cannot contradict each other: it shows what the connection
//! does, and writes nothing until the user chooses something else.

use heimdall_core::ssh_policy::{CryptoPolicy, PolicyChoice, SshPolicy, Unusable};

/// An entry of the list.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum CryptoChoice {
    /// The global level, whatever it is.
    #[default]
    Inherit,
    /// The default algorithms.
    Standard,
    /// Modern algorithms only.
    Strict,
    /// Old algorithms allowed too.
    Legacy,
    /// A value this version does not know: shown, never chosen.
    Unreadable,
}

/// The global level as it was when the form was filled.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum GlobalLevel {
    /// The default algorithms.
    #[default]
    Standard,
    /// Modern algorithms only.
    Strict,
    /// Old algorithms allowed too.
    Legacy,
    /// A value this version does not know.
    Unreadable,
}

/// What saving the form writes in the policy file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CryptoWrite {
    /// The choice of the session the form was filled from, as it is.
    Carried,
    /// This level; `None` to follow the global one.
    Own(Option<CryptoPolicy>),
}

/// The list as the form holds it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CryptoDraft {
    /// The entry shown.
    pub choice: CryptoChoice,
    /// The global level.
    pub global: GlobalLevel,
    /// The profile's or gateway's own value, when it is not one this version knows.
    pub own_value: String,
    /// The global value, likewise.
    pub global_value: String,
    /// Why the policy file cannot be used: no list is offered then.
    pub unusable: Option<Unusable>,
    /// The entry the form opened on.
    opened: CryptoChoice,
    /// Whether the box for old algorithms was ticked then.
    opened_box: bool,
    /// The choice comes from a session never saved: the new profile takes it.
    carried: bool,
    edited: bool,
}

/// A value nobody knows, as it is written.
fn written_value(choice: &PolicyChoice) -> String {
    match choice {
        PolicyChoice::Unreadable(value) => value
            .as_str()
            .map_or_else(|| value.to_string(), str::to_owned),
        PolicyChoice::Known(_) => String::new(),
    }
}

impl CryptoDraft {
    /// The list of a form whose own choice in `policy` is `own`, its box for old algorithms
    /// ticked or not.
    #[must_use]
    pub fn load(
        policy: Result<&SshPolicy, Unusable>,
        own: Option<&PolicyChoice>,
        legacy_box: bool,
    ) -> Self {
        let mut draft = Self {
            opened_box: legacy_box,
            ..Self::default()
        };
        let global = match policy {
            Ok(policy) => policy.global(),
            Err(reason) => {
                draft.unusable = Some(reason);
                None
            }
        };
        draft.global = match global {
            None | Some(PolicyChoice::Known(CryptoPolicy::Standard)) => GlobalLevel::Standard,
            Some(PolicyChoice::Known(CryptoPolicy::StrictModern)) => GlobalLevel::Strict,
            Some(PolicyChoice::Known(CryptoPolicy::Legacy)) => GlobalLevel::Legacy,
            Some(PolicyChoice::Unreadable(_)) => GlobalLevel::Unreadable,
        };
        draft.global_value = global.map(written_value).unwrap_or_default();
        draft.own_value = own.map(written_value).unwrap_or_default();
        let box_counts = matches!(draft.global, GlobalLevel::Standard | GlobalLevel::Legacy);
        draft.choice = match own {
            Some(PolicyChoice::Known(CryptoPolicy::StrictModern)) => CryptoChoice::Strict,
            Some(PolicyChoice::Known(CryptoPolicy::Legacy)) => CryptoChoice::Legacy,
            Some(PolicyChoice::Known(CryptoPolicy::Standard)) if legacy_box => CryptoChoice::Legacy,
            Some(PolicyChoice::Known(CryptoPolicy::Standard)) => CryptoChoice::Standard,
            Some(PolicyChoice::Unreadable(_)) => CryptoChoice::Unreadable,
            None if legacy_box && box_counts => CryptoChoice::Legacy,
            None => CryptoChoice::Inherit,
        };
        draft.opened = draft.choice;
        draft
    }

    /// Makes the choice shown, taken from a session never saved, one to write.
    pub fn carry(&mut self) {
        self.carried = true;
        self.edited = true;
    }

    /// Takes `choice` from the list, the box for old algorithms being `legacy_box`; what the
    /// box is to be.
    pub fn choose(&mut self, choice: CryptoChoice, legacy_box: bool) -> bool {
        // Following the global level must not leave a ticked box behind.
        let clears_the_box = choice == CryptoChoice::Inherit && legacy_box;
        if self.unusable.is_some() || (choice == self.choice && !clears_the_box) {
            return legacy_box;
        }
        self.choice = choice;
        if choice == self.opened && !(choice == CryptoChoice::Inherit && self.opened_box) {
            self.edited = self.carried;
            return self.opened_box;
        }
        self.edited = true;
        choice == CryptoChoice::Legacy
    }

    /// What saving writes; `None` when the choice was left as it was.
    #[must_use]
    pub fn written(&self) -> Option<CryptoWrite> {
        if !self.edited {
            return None;
        }
        if self.carried && self.choice == self.opened {
            return Some(CryptoWrite::Carried);
        }
        let level = match self.choice {
            CryptoChoice::Inherit => None,
            CryptoChoice::Standard => Some(CryptoPolicy::Standard),
            CryptoChoice::Strict => Some(CryptoPolicy::StrictModern),
            CryptoChoice::Legacy => Some(CryptoPolicy::Legacy),
            CryptoChoice::Unreadable => return None,
        };
        Some(CryptoWrite::Own(level))
    }

    /// The level the connection would have with the form as it is; `None` when it would be
    /// refused, or the file cannot be used.
    #[must_use]
    pub fn effective(&self, legacy_box: bool) -> Option<CryptoPolicy> {
        if self.unusable.is_some() {
            return None;
        }
        let level = match self.choice {
            CryptoChoice::Inherit => match self.global {
                GlobalLevel::Standard => CryptoPolicy::Standard,
                GlobalLevel::Strict => CryptoPolicy::StrictModern,
                GlobalLevel::Legacy => CryptoPolicy::Legacy,
                GlobalLevel::Unreadable => return None,
            },
            CryptoChoice::Standard => CryptoPolicy::Standard,
            CryptoChoice::Strict => CryptoPolicy::StrictModern,
            CryptoChoice::Legacy => CryptoPolicy::Legacy,
            CryptoChoice::Unreadable => return None,
        };
        Some(match level {
            CryptoPolicy::Standard if legacy_box => CryptoPolicy::Legacy,
            other => other,
        })
    }

    /// Whether the choice shown is weaker than the global Strict it replaces.
    #[must_use]
    pub fn weaker(&self) -> bool {
        self.global == GlobalLevel::Strict
            && matches!(self.choice, CryptoChoice::Standard | CryptoChoice::Legacy)
    }

    /// Whether a ticked box counts for nothing under the global Strict.
    #[must_use]
    pub fn box_ignored(&self, legacy_box: bool) -> bool {
        legacy_box && self.global == GlobalLevel::Strict && self.choice == CryptoChoice::Inherit
    }
}

#[cfg(test)]
mod tests {
    use heimdall_core::ssh_policy::{CryptoPolicy, PolicyChoice, SshPolicy, Unusable};

    use super::{CryptoChoice, CryptoDraft, CryptoWrite};

    const STANDARD: Option<CryptoPolicy> = Some(CryptoPolicy::Standard);
    const STRICT: Option<CryptoPolicy> = Some(CryptoPolicy::StrictModern);
    const LEGACY: Option<CryptoPolicy> = Some(CryptoPolicy::Legacy);

    fn load(
        global: Option<CryptoPolicy>,
        own: Option<CryptoPolicy>,
        legacy_box: bool,
    ) -> CryptoDraft {
        let mut policy = SshPolicy::default();
        policy.set_global(global.map(PolicyChoice::Known));
        let own = own.map(PolicyChoice::Known);
        CryptoDraft::load(Ok(&policy), own.as_ref(), legacy_box)
    }

    #[test]
    fn the_list_shows_what_the_connection_does() {
        use CryptoChoice::{Inherit, Legacy, Standard, Strict};

        for (global, own, ticked, shown, weaker, ignored, effective) in [
            (None, None, false, Inherit, false, false, STANDARD),
            (None, None, true, Legacy, false, false, LEGACY),
            (None, STANDARD, true, Legacy, false, false, LEGACY),
            (None, STANDARD, false, Standard, false, false, STANDARD),
            (None, STRICT, true, Strict, false, false, STRICT),
            (None, LEGACY, false, Legacy, false, false, LEGACY),
            (STRICT, None, false, Inherit, false, false, STRICT),
            (STRICT, None, true, Inherit, false, true, STRICT),
            (STRICT, STANDARD, true, Legacy, true, false, LEGACY),
            (STRICT, STANDARD, false, Standard, true, false, STANDARD),
            (STRICT, LEGACY, false, Legacy, true, false, LEGACY),
            (LEGACY, None, false, Inherit, false, false, LEGACY),
            (LEGACY, None, true, Legacy, false, false, LEGACY),
        ] {
            let draft = load(global, own, ticked);
            let case = format!("global {global:?}, own {own:?}, box {ticked}");
            assert_eq!(draft.choice, shown, "{case}");
            assert_eq!(draft.weaker(), weaker, "{case}");
            assert_eq!(draft.box_ignored(ticked), ignored, "{case}");
            assert_eq!(draft.effective(ticked), effective, "{case}");
            assert_eq!(draft.written(), None, "{case}");
        }
    }

    #[test]
    fn choosing_legacy_ticks_the_box_and_any_other_choice_clears_it() {
        let mut draft = load(None, None, false);
        assert!(draft.choose(CryptoChoice::Legacy, false));
        assert_eq!(draft.written(), Some(CryptoWrite::Own(LEGACY)));
        assert!(!draft.choose(CryptoChoice::Strict, true));
        assert_eq!(draft.written(), Some(CryptoWrite::Own(STRICT)));
    }

    /// An old box stays a box: written as an own Legacy it would beat a later global Strict.
    #[test]
    fn choosing_what_is_already_shown_writes_nothing() {
        let mut draft = load(None, None, true);
        assert!(draft.choose(CryptoChoice::Legacy, true));
        assert_eq!(draft.written(), None);
        assert!(!draft.choose(CryptoChoice::Strict, true));
        assert!(draft.choose(CryptoChoice::Legacy, false));
        assert_eq!(draft.written(), None);
    }

    #[test]
    fn following_the_global_level_over_a_ticked_box_clears_it() {
        let mut draft = load(STRICT, None, true);
        assert!(!draft.choose(CryptoChoice::Inherit, true));
        assert_eq!(draft.written(), Some(CryptoWrite::Own(None)));
    }

    #[test]
    fn a_choice_taken_from_an_unsaved_session_is_written_as_it_is() {
        let mut draft = load(None, STRICT, false);
        draft.carry();
        assert_eq!(draft.written(), Some(CryptoWrite::Carried));
        draft.choose(CryptoChoice::Standard, false);
        assert_eq!(draft.written(), Some(CryptoWrite::Own(STANDARD)));
        draft.choose(CryptoChoice::Strict, false);
        assert_eq!(draft.written(), Some(CryptoWrite::Carried));
    }

    #[test]
    fn a_file_that_cannot_be_used_offers_nothing_to_choose() {
        let mut draft = CryptoDraft::load(Err(Unusable::Damaged), None, true);
        assert!(draft.choose(CryptoChoice::Strict, true));
        assert_eq!(draft.written(), None);
        assert_eq!(draft.effective(true), None);
    }
}
