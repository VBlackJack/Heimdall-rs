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

//! Folding the tabs of a folder away behind their chip, as the C# folder groups
//! (`ConnectionViewModel.TabGroups.cs`): a view state of the running application, like pinning,
//! never saved. The group of a tab is derived from its profile's folder every time, so a fold
//! is only the set of group keys the user folded. With the folders on a row of their own the
//! folds are not the user's but derived from the tab shown, as the C# `ApplyOwnRowFoldState`.

use super::status::SessionState;
use super::tab_menu::{TabGroupAttention, TabGroupHeader, TabGroupKey};
use super::{App, Effect, Tab};
use crate::ids::TabId;

/// What the tab strip remembers while the folders are shown on a row of their own, as the C#
/// `ConnectionViewModel` does: view state of this run, never saved.
#[derive(Debug, Default)]
pub(super) struct OwnRowMemory {
    /// Whether the row was on at the last settling, to tell the moment it goes off.
    pub(super) was_active: bool,
    /// The tab last shown in each folder, by lowercase folder path.
    pub(super) last_tab: std::collections::HashMap<String, TabId>,
    /// The folder shown last, kept while the shown tab belongs to no folder.
    pub(super) last_shown: Option<String>,
}

impl OwnRowMemory {
    /// Forgets everything, as leaving the mode does.
    pub(super) fn clear(&mut self) {
        self.last_tab.clear();
        self.last_shown = None;
    }
}

impl App {
    /// The key a tab's group is folded under: its folder path without case, as the tree and
    /// the strip's gathering compare folders, or the tool tabs' key. `None` for a tab in no
    /// group.
    fn fold_key(&self, tab: &Tab) -> Option<String> {
        self.tab_group_key(tab)
    }

    /// Whether the folder group of `tab` is folded away behind its chip: its tabs leave the
    /// strip, the chip standing alone for them.
    #[must_use]
    pub fn folder_folded(&self, tab: &Tab) -> bool {
        self.fold_key(tab)
            .is_some_and(|key| self.folded_tab_folders.contains(&key))
    }

    /// Whether the tab shown is in the folder group `key`.
    fn shown_in_folder(&self, key: &str) -> bool {
        self.shown_tab()
            .is_some_and(|shown| self.fold_key(shown).as_deref() == Some(key))
    }

    /// Whether the strip holds a folder group other than the one of `tab_id`, as the C#
    /// `HasOtherTabGroup`.
    #[must_use]
    pub fn has_other_folder(&self, tab_id: TabId) -> bool {
        let Some(key) = self.tab(tab_id).and_then(|tab| self.fold_key(tab)) else {
            return false;
        };
        self.strip()
            .into_iter()
            .filter_map(|each| self.fold_key(each))
            .any(|other| other != key)
    }

    /// Whether a click on the chip of the folder group of `tab_id` does something: unfolding
    /// always does; folding does unless the group holds the tab shown and every reachable tab
    /// is in it, as the C# chip says ("only tabs open") when it stays open.
    #[must_use]
    pub fn can_fold_folder(&self, tab_id: TabId) -> bool {
        let Some(key) = self.tab(tab_id).and_then(|tab| self.fold_key(tab)) else {
            return false;
        };
        self.folded_tab_folders.contains(&key)
            || !self.shown_in_folder(&key)
            || self.nearest_tab_outside(&key).is_some()
    }

    /// The tabs Ctrl+Tab and the ordinals can reach: the strip's, the tabs of a folded folder
    /// skipped whole, as the C# `NextVisibleTab`, because landing on one would unfold the
    /// folder and undo the fold.
    #[must_use]
    pub fn reachable_tabs(&self) -> Vec<TabId> {
        self.strip()
            .into_iter()
            .filter(|tab| !self.folder_folded(tab))
            .map(|tab| tab.id)
            .collect()
    }

    /// The tab to show when the folder `key` folds away: the first reachable tab after its
    /// group, else the last one before it; `None` when every reachable tab is in the group.
    fn nearest_tab_outside(&self, key: &str) -> Option<TabId> {
        let strip = self.strip();
        let inside = |tab: &Tab| self.fold_key(tab).as_deref() == Some(key);
        let first = strip.iter().position(|tab| inside(tab))?;
        let last = strip.iter().rposition(|tab| inside(tab))?;
        let reachable = |tab: &&&Tab| !inside(tab) && !self.folder_folded(tab);
        strip[last + 1..]
            .iter()
            .find(reachable)
            .or_else(|| strip[..first].iter().rev().find(reachable))
            .map(|tab| tab.id)
    }

    /// Folds the folder group of `tab_id` behind its chip, or unfolds it, as the C#
    /// `ToggleTabGroupCollapsed`. Folding the group that holds the tab shown first shows the
    /// nearest tab outside it; with none, the group stays open, as a strip with nothing to
    /// show would leave the page on a tab the strip hides.
    pub(super) fn toggle_folder_fold(&mut self, tab_id: TabId) -> Vec<Effect> {
        // On the row of folders the tab shown decides what is folded: a hand toggle would be
        // undone at once.
        if self.tab_group_row_active() {
            return Vec::new();
        }
        let Some(key) = self.tab(tab_id).and_then(|tab| self.fold_key(tab)) else {
            return Vec::new();
        };
        if self.folded_tab_folders.remove(&key) {
            return Vec::new();
        }
        let mut effects = Vec::new();
        if self.shown_in_folder(&key) {
            let Some(fallback) = self.nearest_tab_outside(&key) else {
                return Vec::new();
            };
            effects = self.select_tab(fallback);
        }
        self.folded_tab_folders.insert(key);
        effects
    }

    /// Folds every folder group but the one of `tab_id`, which is opened, as the C#
    /// `CollapseOtherTabGroups`: the tab shown moves into the folder first when it was
    /// elsewhere, so no folded folder holds it. Tabs in no folder stay on the strip.
    pub(super) fn fold_other_folders(&mut self, tab_id: TabId) -> Vec<Effect> {
        if self.tab_group_row_active() {
            return Vec::new();
        }
        let Some(key) = self.tab(tab_id).and_then(|tab| self.fold_key(tab)) else {
            return Vec::new();
        };
        let mut effects = Vec::new();
        if !self.shown_in_folder(&key) {
            effects = self.select_tab(tab_id);
        }
        self.folded_tab_folders.remove(&key);
        let others: Vec<String> = self
            .strip()
            .into_iter()
            .filter_map(|tab| self.fold_key(tab))
            .filter(|other| *other != key)
            .collect();
        self.folded_tab_folders.extend(others);
        effects
    }

    /// Keeps the folds true to the strip after every change, as the C# does when the selection
    /// or the tabs change: a tab that is shown is never folded away, so showing one unfolds its
    /// folder; a folder with no tab left forgets it was folded, so its next tab opens afresh.
    /// On the row of folders the whole fold state follows the tab shown instead, worked out
    /// before anything else, even with no fold to keep.
    pub(super) fn settle_tab_folds(&mut self) {
        let row = self.leave_own_row_if_ended();
        if row {
            self.settle_own_row();
            return;
        }
        if self.folded_tab_folders.is_empty() {
            return;
        }
        let present: std::collections::HashSet<String> = self
            .strip()
            .into_iter()
            .filter_map(|tab| self.fold_key(tab))
            .collect();
        let shown = self.shown_tab().and_then(|tab| self.fold_key(tab));
        self.folded_tab_folders
            .retain(|key| present.contains(key) && shown.as_ref() != Some(key));
    }

    /// Whether the folders are on a row of their own now; when they were and no longer are,
    /// every folder unfolds and what the row remembered goes, as the C#
    /// `LeaveTabGroupRowModeIfEnded`. Called by both choices that can end the mode and by
    /// every settling, so no path misses it.
    pub(super) fn leave_own_row_if_ended(&mut self) -> bool {
        let row = self.tab_group_row_active();
        if self.own_row_memory.was_active && !row {
            self.folded_tab_folders.clear();
            self.own_row_memory.clear();
        }
        self.own_row_memory.was_active = row;
        row
    }

    /// The own-row invariant, recomputed on every change rather than driven by events, as the
    /// C# `ApplyOwnRowFoldState`: the folder shown is that of the tab shown when it is in a
    /// group, else the one shown last while it is still on the strip, else none; every other
    /// group present is folded. A tab remembered for a group it left, or that is gone, is
    /// forgotten.
    fn settle_own_row(&mut self) {
        let strip: Vec<(TabId, Option<String>)> = self
            .strip()
            .into_iter()
            .map(|tab| (tab.id, self.fold_key(tab)))
            .collect();
        self.own_row_memory.last_tab.retain(|key, id| {
            strip
                .iter()
                .any(|(tab, group)| tab == id && group.as_deref() == Some(key.as_str()))
        });
        let mut present: Vec<String> = Vec::new();
        for key in strip.iter().filter_map(|(_, group)| group.as_ref()) {
            if !present.contains(key) {
                present.push(key.clone());
            }
        }
        let active = self
            .shown_tab()
            .map(|tab| tab.id)
            .and_then(|id| strip.iter().find(|(tab, _)| *tab == id))
            .and_then(|(id, group)| group.clone().map(|group| (*id, group)));
        let shown = if let Some((id, group)) = active {
            self.own_row_memory.last_tab.insert(group.clone(), id);
            Some(group)
        } else {
            self.own_row_memory
                .last_shown
                .take()
                .filter(|last| present.contains(last))
        };
        self.own_row_memory.last_shown.clone_from(&shown);
        self.folded_tab_folders = present
            .into_iter()
            .filter(|key| shown.as_ref() != Some(key))
            .collect();
    }

    /// Shows the group `group` on the row of folders: the tab last shown in it, else its first
    /// tab, as the C# `ShowTabGroup`. The folds then follow the selection. Nothing while the
    /// folders are not on a row of their own.
    pub(super) fn show_group(&mut self, group: &TabGroupKey) -> Vec<Effect> {
        let key = group.key();
        let key = key.as_str();
        if !self.tab_group_row_active() || key.is_empty() {
            return Vec::new();
        }
        let strip = self.strip();
        let in_group = |tab: &Tab| self.fold_key(tab).as_deref() == Some(key);
        let remembered = self
            .own_row_memory
            .last_tab
            .get(key)
            .and_then(|id| strip.iter().find(|tab| tab.id == *id))
            .filter(|tab| in_group(tab))
            .map(|tab| tab.id);
        let target =
            remembered.or_else(|| strip.iter().find(|tab| in_group(tab)).map(|tab| tab.id));
        match target {
            Some(tab) => self.select_tab(tab),
            None => Vec::new(),
        }
    }

    /// The headers of the row of folders, one per group on the strip in its order, as the C#
    /// `TabGroupHeaders`; none while the folders are not on a row of their own. A hidden
    /// group says the worst state among its tabs, a shown one none, as the strip shows it.
    #[must_use]
    pub fn tab_group_headers(&self) -> Vec<TabGroupHeader> {
        if !self.tab_group_row_active() {
            return Vec::new();
        }
        let mut headers: Vec<(TabGroupHeader, TabGroupAttention)> = Vec::new();
        for tab in self.strip() {
            let Some(group) = self.tab_group_of(tab) else {
                continue;
            };
            let key = group.key();
            let state = Self::tab_attention(tab);
            if let Some((header, worst)) = headers.iter_mut().find(|(header, _)| header.key == key)
            {
                header.count += 1;
                *worst = (*worst).max(state);
            } else {
                headers.push((
                    TabGroupHeader {
                        shown: !self.folded_tab_folders.contains(&key),
                        key,
                        group,
                        count: 1,
                        attention: TabGroupAttention::None,
                    },
                    state,
                ));
            }
        }
        headers
            .into_iter()
            .map(|(mut header, worst)| {
                header.attention = if header.shown {
                    TabGroupAttention::None
                } else {
                    worst
                };
                header
            })
            .collect()
    }

    /// What a tab says to the header of its hidden group: a failure, a session left ended;
    /// nothing for the rest, nor for a tool's tab, which is no session.
    fn tab_attention(tab: &Tab) -> TabGroupAttention {
        if tab.tool().is_some() {
            return TabGroupAttention::None;
        }
        match SessionState::of(tab) {
            SessionState::Failed => TabGroupAttention::Failed,
            SessionState::Ended => TabGroupAttention::Disconnected,
            SessionState::Connected | SessionState::Connecting | SessionState::Reconnecting => {
                TabGroupAttention::None
            }
        }
    }
}
