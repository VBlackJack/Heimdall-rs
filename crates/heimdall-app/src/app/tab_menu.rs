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

//! A tab's menu, as the C# Heimdall's: a name of the user's, the session opened again in a
//! second tab, the other tabs or those to the right closed at once. Reconnect, Edit and the
//! copies send the messages the failure card and the tree already send.

use std::collections::HashMap;

use heimdall_core::folder;
use heimdall_core::settings::TabGroupNaming;

use super::reconnect::Reopen;
use super::tab_group_labels::{
    GroupLabel, GroupLabelInput, GroupNameInfo, clean_tab_name, compute_group_labels, group_key,
};
use super::tree::{ProfileKind, ProfileSummary};
use super::{App, Dialog, Effect, Tab, TabProfile};
use crate::driver::Purpose;
use crate::ids::TabId;
use crate::profile_draft::{DraftProtocol, ProfileDraft};
use crate::text::server_text;

/// Something from a tab's menu.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TabMenuMessage {
    /// Ask for a name for a tab, its present one written in.
    Rename(TabId),
    /// The tab name typed so far.
    NameEdited(String),
    /// Give a tab back the title its session sets.
    ResetTitle(TabId),
    /// Open the session of a tab again, in a new tab.
    Duplicate(TabId),
    /// Start keeping a transcript of a tab's session.
    StartTranscript(TabId),
    /// Stop keeping it.
    StopTranscript(TabId),
    /// Show or hide an SSH shell's server health panel.
    ToggleHealth(TabId),
    /// A choice of an RDP tab's "Resolution" menu.
    Resolution {
        /// The tab.
        tab: TabId,
        /// What was chosen.
        choice: super::ResolutionChoice,
    },
    /// The size typed so far in "Custom resolution".
    ResolutionEdited(String),
    /// Pin a tab, or no longer.
    Pin(TabId),
    /// Gather the tabs by the folder of their profile, or no longer, as the C# "Arrange tabs
    /// by folder" (`SessionTabContextMenuFactory.cs:286`).
    ToggleGroupByFolder,
    /// Show the folders of the strip on a row of their own, or no longer, as the C# "Show
    /// folders on their own row" (`SessionTabContextMenuFactory.cs:326`); with no effect, and
    /// not offered, while the tabs are not gathered by folder.
    ToggleGroupsOnOwnRow,
    /// Show the tabs of the group on the strip while the folders are on their own row,
    /// as a click on a header of that row (`ConnectionViewModel.ShowTabGroup`).
    ShowGroup(TabGroupKey),
    /// Choose what a folder without a name of its own shows on the strip, as the C# "Name
    /// shown for a folder" (`SessionTabContextMenuFactory.CreateTabGroupNamingMenu`).
    GroupNaming(TabGroupNaming),
    /// Fold the folder group of a tab behind its chip, or unfold it, as the C# "Collapse this
    /// folder's tabs" and a click on the chip (`ConnectionViewModel.ToggleTabGroupCollapsed`).
    ToggleFolderFold(TabId),
    /// Fold every folder group but the one of a tab, as the C# "Collapse the other folders"
    /// (`ConnectionViewModel.CollapseOtherTabGroups`).
    FoldOtherFolders(TabId),
    /// Resize a VNC tab's remote desktop to the tab, or no longer, as the C# "Remote
    /// resizing".
    VncRemoteResize(TabId),
    /// Open the form of a new profile filled from the session of a tab saved nowhere, as the
    /// C# "Save as profile...".
    SaveAsProfile(TabId),
    /// Select the profile a tab was opened from in the tree, its folders opened, as the C#
    /// "Reveal in tree".
    RevealInTree(TabId),
    /// Close the tabs of a group, asking first when a live session would end.
    Close {
        /// The tab the menu is for.
        tab: TabId,
        /// Which of the others.
        group: TabGroup,
    },
}

/// What the strip shows for a folder group, and what is said of it to someone who cannot see
/// the strip.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TabFolderLabel {
    /// The parents drawn before the folder name, then the name drawn on the chip.
    pub label: GroupLabel,
    /// The name the folder was given for the tabs, cleaned for display; `None` for a folder
    /// shown under its own name.
    pub own_name: Option<String>,
    /// The folder's path.
    pub path: String,
}

/// The group of tabs on the strip while the tabs are gathered by folder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TabGroupKey {
    /// The tabs of a folder, by its path.
    Folder(String),
    /// The tool tabs left in no folder, as the C# `/tools` group.
    Tools,
}

/// The key the tool tabs' group is folded and remembered under, as the tree's `NO_FOLDER` is
/// its own: a folder path never starts with it.
pub(super) const TOOLS_GROUP_KEY: &str = "::tools";

impl TabGroupKey {
    /// The key the group is folded, remembered and shown under: a folder's path without case,
    /// as the tree and the strip's gathering compare folders, else [`TOOLS_GROUP_KEY`].
    #[must_use]
    pub fn key(&self) -> String {
        match self {
            Self::Folder(path) => group_key(path),
            Self::Tools => TOOLS_GROUP_KEY.to_owned(),
        }
    }
}

/// How much a hidden group's header has to say of its tabs, the worst state among them, as
/// the C# `SessionTabGroupAttention`: a dropped session, then a failed one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub enum TabGroupAttention {
    /// Nothing to look at.
    #[default]
    None,
    /// A tab ended and was left open.
    Disconnected,
    /// A tab failed.
    Failed,
}

/// The header of a group on the strip's own row, as the C# `SessionTabGroupHeaderViewModel`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TabGroupHeader {
    /// The key the group is folded and remembered under, [`TabGroupKey::key`].
    pub key: String,
    /// The group, its folder's path as its first tab carries it.
    pub group: TabGroupKey,
    /// How many tabs the group holds.
    pub count: usize,
    /// Its tabs are on the strip.
    pub shown: bool,
    /// The worst state among its tabs while they are hidden; none while they are shown.
    pub attention: TabGroupAttention,
}

/// Tabs closed together from a tab's menu.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TabGroup {
    /// Every tab but this one.
    Others,
    /// The tabs after this one.
    Right,
    /// Every tab of the strip, this one and the pinned ones included, as the C# "Close all
    /// tabs" (`ConnectionViewModel.CloseAllSessions`).
    All,
    /// The tabs of the folder group of this tab, this one included, as the C# "Close this
    /// folder's tabs" (`SessionTabContextMenuFactory.SessionsInFolder`).
    Folder,
}

impl App {
    /// Applies a message from a tab's menu.
    pub(super) fn tab_menu(&mut self, message: TabMenuMessage) -> Vec<Effect> {
        match message {
            TabMenuMessage::Rename(tab) => {
                if let Some(found) = self.tab(tab) {
                    let value = found.display_title().to_owned();
                    self.dialog = Some(Dialog::RenameTab { tab, value });
                }
                Vec::new()
            }
            TabMenuMessage::NameEdited(value) => {
                if let Some(Dialog::RenameTab { value: typed, .. }) = self.dialog.as_mut() {
                    *typed = value;
                }
                Vec::new()
            }
            TabMenuMessage::ResetTitle(tab) => {
                if let Some(found) = self.tab_mut(tab) {
                    found.custom_title = None;
                }
                Vec::new()
            }
            TabMenuMessage::Duplicate(tab) => self.duplicate_tab(tab),
            TabMenuMessage::StartTranscript(tab) => {
                self.start_transcript(tab, true);
                Vec::new()
            }
            TabMenuMessage::StopTranscript(tab) => {
                self.end_transcript(tab, true);
                Vec::new()
            }
            TabMenuMessage::ToggleHealth(tab) => self.toggle_health(tab),
            TabMenuMessage::Pin(tab) => {
                self.toggle_pin(tab);
                Vec::new()
            }
            TabMenuMessage::ToggleGroupByFolder => {
                self.toggle_group_tabs_by_folder();
                Vec::new()
            }
            TabMenuMessage::ToggleGroupsOnOwnRow => {
                self.toggle_groups_on_own_row();
                Vec::new()
            }
            TabMenuMessage::ShowGroup(key) => self.show_group(&key),
            TabMenuMessage::GroupNaming(naming) => {
                self.choose_group_naming(naming);
                Vec::new()
            }
            TabMenuMessage::ToggleFolderFold(tab) => self.toggle_folder_fold(tab),
            TabMenuMessage::FoldOtherFolders(tab) => self.fold_other_folders(tab),
            TabMenuMessage::VncRemoteResize(tab) => {
                if let Some(pane) = self.tab_mut(tab).and_then(|tab| tab.desktop.as_mut())
                    && let Some(on) = pane.vnc_remote_resize()
                {
                    pane.set_vnc_remote_resize(!on);
                }
                Vec::new()
            }
            TabMenuMessage::SaveAsProfile(tab) => self.save_tab_as_profile(tab),
            TabMenuMessage::RevealInTree(tab) => {
                self.reveal_in_tree(tab);
                Vec::new()
            }
            TabMenuMessage::Close { tab, group } => {
                self.close_group(tab, group);
                Vec::new()
            }
            TabMenuMessage::Resolution { tab, choice } => {
                self.choose_resolution(tab, choice);
                Vec::new()
            }
            TabMenuMessage::ResolutionEdited(value) => {
                if let Some(Dialog::CustomResolution { value: typed, .. }) = self.dialog.as_mut() {
                    *typed = value;
                }
                Vec::new()
            }
        }
    }

    /// Names `tab_id` as typed, made safe as a server's title is; a name left empty gives the
    /// tab its own title back, as in the C# Heimdall.
    pub(super) fn rename_tab(&mut self, tab_id: TabId, typed: &str) {
        if let Some(tab) = self.tab_mut(tab_id) {
            let name = server_text(typed.trim());
            tab.custom_title = (!name.is_empty()).then_some(name);
        }
    }

    /// The tabs `group` of `tab_id` holds, in the strip's order: a pane docked in a split is
    /// none, and holds none.
    #[must_use]
    pub fn tab_group(&self, tab_id: TabId, group: TabGroup) -> Vec<TabId> {
        let strip = self.strip();
        let Some(index) = strip.iter().position(|tab| tab.id == tab_id) else {
            return Vec::new();
        };
        if group == TabGroup::Folder {
            let Some(group) = self.tab_group_key(strip[index]) else {
                return Vec::new();
            };
            return strip
                .iter()
                .filter(|tab| self.tab_group_key(tab).as_ref() == Some(&group))
                .map(|tab| tab.id)
                .collect();
        }
        // From the tab itself for the right, which the filter drops as it drops it from the
        // others.
        let from = match group {
            TabGroup::Others => 0,
            TabGroup::Right => index,
            TabGroup::All => return strip.iter().map(|tab| tab.id).collect(),
            TabGroup::Folder => return Vec::new(),
        };
        // A pinned tab is left, as the C# leaves it, and so is a tab folded behind a chip: out
        // of sight, it is not what a gesture aimed at the visible strip meant to close.
        strip[from..]
            .iter()
            .filter(|tab| tab.id != tab_id && !tab.pinned && !self.folder_folded(tab))
            .map(|tab| tab.id)
            .collect()
    }

    /// The tab of the strip `tab_id` changes place with when moved one step to the left, or
    /// to the `right`, as the C# `MoveActiveTab`: its neighbour there, when it is in the same
    /// block, pinned or not; `None` at the end of its block, where the move does nothing.
    #[must_use]
    pub fn tab_step_target(&self, tab_id: TabId, right: bool) -> Option<TabId> {
        let strip = self.strip();
        let index = strip.iter().position(|tab| tab.id == tab_id)?;
        let neighbour = if right {
            strip.get(index + 1)
        } else {
            index.checked_sub(1).and_then(|at| strip.get(at))
        }?;
        (neighbour.pinned == strip[index].pinned).then_some(neighbour.id)
    }

    /// Tab `tab_id` put where `onto` is, as the C# `MoveSession`: the place asked for, then
    /// the pinned tabs first again, so that a drag never mixes the two groups.
    pub(super) fn move_tab(&mut self, tab_id: TabId, onto: TabId) {
        // A pane docked in a split has no place on the strip.
        if self.is_docked(tab_id) || self.is_docked(onto) {
            return;
        }
        let at = |id: TabId| self.tabs.iter().position(|tab| tab.id == id);
        let (Some(from), Some(to)) = (at(tab_id), at(onto)) else {
            return;
        };
        if from == to {
            return;
        }
        let moved = self.tabs.remove(from);
        self.tabs.insert(to, moved);
        // A stable sort: each group keeps the order the move gave it.
        self.tabs.sort_by_key(|tab| !tab.pinned);
    }

    /// Pins `tab_id`, or no longer: the pinned tabs come first, each group in its order, as
    /// the C# `SetPinned` keeps them; the tab shown stays shown.
    fn toggle_pin(&mut self, tab_id: TabId) {
        // Off the strip, a docked pane is never pinned.
        if self.is_docked(tab_id) {
            return;
        }
        let Some(tab) = self.tab_mut(tab_id) else {
            return;
        };
        tab.pinned = !tab.pinned;
        // A stable sort: each group keeps its order.
        self.tabs.sort_by_key(|tab| !tab.pinned);
    }

    /// The form of a new profile, filled from `tab_id`'s session when it is saved nowhere: a
    /// session typed in Quick Connect, or opened with "Connect as".
    fn save_tab_as_profile(&mut self, tab_id: TabId) -> Vec<Effect> {
        let Some(tab) = self.tab(tab_id) else {
            return Vec::new();
        };
        let Reopen::Transient(profile, purpose, _) = &tab.reopen else {
            return Vec::new();
        };
        // The limit a "Connect as SSH" session was given goes into the profile saved from it.
        let kept = match profile.as_ref() {
            TabProfile::Ssh(profile) => self.kept_agent_keys.get(&profile.id).cloned(),
            _ => None,
        };
        let mut draft = match profile.as_ref() {
            TabProfile::Ssh(profile) => {
                let mut draft = ProfileDraft::from_profile(profile);
                if *purpose == Purpose::Files {
                    draft.protocol = DraftProtocol::Sftp;
                }
                draft
            }
            TabProfile::Rdp(profile) => ProfileDraft::from_rdp(profile),
            TabProfile::Telnet(profile) => ProfileDraft::from_telnet(profile),
            TabProfile::Vnc(profile) => ProfileDraft::from_vnc(profile),
            TabProfile::Ftp(profile) => ProfileDraft::from_ftp(profile),
            TabProfile::WinRm(profile) => ProfileDraft::from_winrm(profile),
            TabProfile::Citrix(profile) => ProfileDraft::from_citrix(profile),
            TabProfile::Local(_) | TabProfile::Tool(_) => return Vec::new(),
        };
        // A new profile: saved under an identifier of its own.
        draft.editing = None;
        draft.agent_key = kept;
        if let TabProfile::Ssh(profile) = profile.as_ref() {
            draft.policy_from = Some(profile.id.clone());
            draft.crypto = self.carried_crypto_draft(&profile.id, profile.legacy_algorithms);
        }
        self.dialog = Some(Dialog::EditProfile {
            draft: Box::new(draft),
            error: None,
        });
        self.agent_form_opened()
    }

    /// Selects the profile `tab_id` was opened from in the tree, every folder on the way to
    /// it opened.
    fn reveal_in_tree(&mut self, tab_id: TabId) {
        let Some(Reopen::Profile(id)) = self.tab(tab_id).map(|tab| tab.reopen.clone()) else {
            return;
        };
        let Some(profile) = self.profile_summary(&id) else {
            return;
        };
        if let Some(group) = profile.group.as_deref() {
            let parts = heimdall_core::folder::parts(group);
            for end in 1..=parts.len() {
                self.closed_folders.remove(&parts[..end].join("/"));
            }
        } else {
            self.closed_folders.remove(super::NO_FOLDER);
        }
        // A filter leaving the profile out would reveal nothing.
        if !self
            .tree_filter
            .accepts(&profile, self.profile_state(&profile.id))
        {
            self.filter_message(super::tree_filter::FilterMessage::Reset);
        }
        self.update(super::Message::SelectProfile(id));
    }

    /// Closes the tabs of `group`, once asked when some are live, as the C# Heimdall asks
    /// once for them all.
    fn close_group(&mut self, tab_id: TabId, group: TabGroup) {
        self.closing_pane = None;
        let tabs = self.tab_group(tab_id, group);
        // Every pane of a split tab closes with it, and counts.
        let panes: Vec<TabId> = tabs.iter().flat_map(|id| self.panes_of(*id)).collect();
        let live = panes
            .iter()
            .filter(|id| self.tab(**id).is_some_and(Tab::is_live))
            .count();
        let unsaved = self.unsaved_tabs(&panes);
        if live > 0 || unsaved > 0 {
            self.dialog = Some(Dialog::ConfirmCloseTabs {
                tabs,
                live,
                unsaved,
            });
            return;
        }
        self.close_tabs_by_user(&tabs);
    }

    /// Whether `tab`'s session is saved nowhere, to be saved as a profile: one typed in
    /// Quick Connect or opened with "Connect as"; a local shell is the sidebar's own.
    #[must_use]
    pub fn can_save_as_profile(&self, tab: &Tab) -> bool {
        matches!(&tab.reopen, Reopen::Transient(profile, _, _) if !matches!(**profile, TabProfile::Local(_)))
    }

    /// Whether the session of `tab` can open again, in its place or in a new tab: what it
    /// ran, its profile or its shell, is still there.
    #[must_use]
    pub fn can_reopen(&self, tab: &Tab) -> bool {
        match &tab.reopen {
            Reopen::Profile(id) => self.profile_summary(id).is_some(),
            Reopen::Shell(_) | Reopen::Script(_) | Reopen::Transient(..) => true,
            Reopen::LocalBrowser | Reopen::Tool => false,
        }
    }

    /// Opens the session of `tab_id` again in a new tab, the last; the tab stays as it is.
    fn duplicate_tab(&mut self, tab_id: TabId) -> Vec<Effect> {
        // A profile deleted since opens nothing, as Reconnect's.
        let Some(tab) = self.tab(tab_id) else {
            return Vec::new();
        };
        let (reopen, purpose) = (tab.reopen.clone(), tab.purpose);
        self.open_again(reopen, purpose)
    }

    /// Whether the tabs are gathered by the folder of their profile, as the settings keep it.
    #[must_use]
    pub fn groups_tabs_by_folder(&self) -> bool {
        self.settings.group_tabs_by_folder
    }

    /// The tabs gathered by folder or no longer, saved at once as the C# saves
    /// `GroupSessionTabsByFolder` (`MainViewModel.cs:749`); a choice that cannot be saved is
    /// said and not made.
    fn toggle_group_tabs_by_folder(&mut self) {
        self.settings.group_tabs_by_folder = !self.settings.group_tabs_by_folder;
        if let Err(error) = self.settings.save(&self.settings_file) {
            self.settings.group_tabs_by_folder = !self.settings.group_tabs_by_folder;
            self.dialog = Some(Dialog::save_failed(&error));
            return;
        }
        self.leave_own_row_if_ended();
    }

    /// Whether the folders of the strip are on a row of their own: the choice is made and the
    /// tabs are gathered by folder, as the C# `TabGroupsOnOwnRow`.
    #[must_use]
    pub fn tab_group_row_active(&self) -> bool {
        self.settings.group_tabs_by_folder && self.settings.session_tab_groups_on_own_row
    }

    /// Whether the folders were chosen to be on a row of their own, whether or not the tabs
    /// are gathered by folder: the state of the menu's checkbox.
    #[must_use]
    pub fn groups_on_own_row_chosen(&self) -> bool {
        self.settings.session_tab_groups_on_own_row
    }

    /// The folders on a row of their own or no longer, saved at once as the C# saves
    /// `SessionTabGroupsOnOwnRow`; refused while the tabs are not gathered by folder, and a
    /// choice that cannot be saved is said and not made. Leaving the mode forgets what the
    /// row remembered.
    fn toggle_groups_on_own_row(&mut self) {
        if !self.settings.group_tabs_by_folder {
            return;
        }
        self.settings.session_tab_groups_on_own_row = !self.settings.session_tab_groups_on_own_row;
        if let Err(error) = self.settings.save(&self.settings_file) {
            self.settings.session_tab_groups_on_own_row =
                !self.settings.session_tab_groups_on_own_row;
            self.dialog = Some(Dialog::save_failed(&error));
            return;
        }
        self.leave_own_row_if_ended();
    }

    /// What a folder without a name of its own shows on the strip.
    #[must_use]
    pub fn tab_group_naming(&self) -> TabGroupNaming {
        self.settings.session_tab_group_naming
    }

    /// Chooses what a folder without a name of its own shows, saved at once as the C# saves
    /// `SessionTabGroupNaming`; choosing the one in force again writes nothing, and a choice
    /// that cannot be saved is said and not made.
    fn choose_group_naming(&mut self, naming: TabGroupNaming) {
        let before = self.settings.session_tab_group_naming;
        if before == naming {
            return;
        }
        self.settings.session_tab_group_naming = naming;
        if let Err(error) = self.settings.save(&self.settings_file) {
            self.settings.session_tab_group_naming = before;
            self.dialog = Some(Dialog::save_failed(&error));
        }
    }

    /// What the strip shows for each folder group present, by [`group_key`]: the tabs of
    /// every folder, the folders told apart as the choice of the tab menu says, a folder given
    /// a name of its own showing it. Worked out for all the groups together, because a label
    /// depends on the other groups there. Empty while the tabs are not gathered by folder.
    #[must_use]
    pub fn tab_folder_labels(&self) -> HashMap<String, TabFolderLabel> {
        let mut seen = std::collections::HashSet::new();
        let mut inputs = Vec::new();
        let mut details = HashMap::new();
        for tab in self.strip() {
            // The tool tabs are named by the wording, not by the folder naming choice.
            let Some(TabGroupKey::Folder(path)) = self.tab_group_of(tab) else {
                continue;
            };
            let key = group_key(&path);
            if !seen.insert(key.clone()) {
                continue;
            }
            let own_name = clean_tab_name(self.store.folder_tab_name(&path));
            let segments: Vec<String> = folder::parts(&path)
                .into_iter()
                .map(str::to_owned)
                .collect();
            inputs.push(GroupLabelInput {
                key: path.clone(),
                default_label: folder_label(&path).to_owned(),
                info: Some(GroupNameInfo {
                    own_name: own_name.clone(),
                    segments,
                    path: path.clone(),
                }),
            });
            details.insert(key, (own_name, path));
        }
        compute_group_labels(&inputs, self.settings.session_tab_group_naming)
            .into_iter()
            .filter_map(|(key, label)| {
                let (own_name, path) = details.remove(&key)?;
                Some((
                    key,
                    TabFolderLabel {
                        label,
                        own_name,
                        path,
                    },
                ))
            })
            .collect()
    }

    /// The folder `tab` is grouped under while the tabs are gathered by folder: the path of
    /// its profile's folder, as the C# `SessionTabGroupInfo.Key`. `None` for a pinned tab, a
    /// session saved in no folder and a tab with no saved profile, as the C#
    /// `AssignTabGroup` (`ConnectionViewModel.TabGroups.cs:372`).
    #[must_use]
    pub fn tab_folder(&self, tab: &Tab) -> Option<String> {
        if !self.settings.group_tabs_by_folder || tab.pinned {
            return None;
        }
        let group = match &tab.tool_entry {
            // A tool entry saved in a folder stays in it, as the C# resolves the folder first.
            Some(entry) => self
                .store
                .tool_profiles()
                .iter()
                .find(|each| &each.id == entry)
                .and_then(|each| each.group.clone()),
            None => self.tab_profile(tab)?.group,
        };
        group
            .map(|folder| folder.trim().to_owned())
            .filter(|folder| !folder.is_empty())
    }

    /// The group `tab` belongs to while the tabs are gathered by folder: its folder, else the
    /// tool tabs together when it is a tool tab (`ConnectionViewModel.TabGroups.cs:547`).
    /// `None` for a pinned tab, a session saved in no folder and a tab with no saved profile.
    /// A tab opened for a tool entry saved in a folder stays in that folder, as the C# resolves
    /// the folder first; only a tool tab left in no folder is in the tool tabs.
    #[must_use]
    pub fn tab_group_of(&self, tab: &Tab) -> Option<TabGroupKey> {
        if !self.settings.group_tabs_by_folder || tab.pinned {
            return None;
        }
        if let Some(folder) = self.tab_folder(tab) {
            return Some(TabGroupKey::Folder(folder));
        }
        matches!(tab.reopen, Reopen::Tool).then_some(TabGroupKey::Tools)
    }

    /// The key of the group of `tab`, as [`TabGroupKey::key`] spells it.
    #[must_use]
    pub fn tab_group_key(&self, tab: &Tab) -> Option<String> {
        self.tab_group_of(tab).map(|group| group.key())
    }

    /// The protocol of `tab`: its saved profile's, else that of what it runs.
    #[must_use]
    pub fn tab_kind(&self, tab: &Tab) -> ProfileKind {
        self.tab_profile(tab)
            .map_or_else(|| tab.profile.kind(), |profile| profile.kind)
    }

    /// The saved profile `tab` was opened from, while it is still saved.
    #[must_use]
    pub fn tab_profile(&self, tab: &Tab) -> Option<ProfileSummary> {
        match &tab.reopen {
            Reopen::Profile(id) => self.profile_summary(id),
            Reopen::Shell(_)
            | Reopen::Script(_)
            | Reopen::Transient(..)
            | Reopen::LocalBrowser
            | Reopen::Tool => None,
        }
    }
}

/// The separator of a folder's path, as the tree spells it.
const FOLDER_SEPARATOR: char = '/';

/// The folder's own name, drawn on the group's chip: the last part of its `path`, as the C#
/// `SessionTabGroupInfo.Label`.
#[must_use]
pub fn folder_label(path: &str) -> &str {
    path.rsplit(FOLDER_SEPARATOR).next().unwrap_or(path)
}

/// `items` in the order of the strip with the tabs gathered by folder, as the C#
/// `OrderForStrip` (`ConnectionViewModel.TabGroups.cs:262`): pinned items first, then the
/// rest with the items of each folder gathered where the folder's first item stands. An item
/// in no folder keeps its place among the groups. Folders compare without case, like the
/// tree.
pub(super) fn gather_by_folder<T>(
    items: Vec<T>,
    pinned: impl Fn(&T) -> bool,
    folder: impl Fn(&T) -> Option<String>,
) -> Vec<T> {
    let mut first = Vec::new();
    let mut blocks: Vec<Vec<T>> = Vec::new();
    let mut index_of: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    for item in items {
        if pinned(&item) {
            first.push(item);
        } else if let Some(key) = folder(&item).map(|folder| folder.to_lowercase()) {
            let at = *index_of.entry(key).or_insert_with(|| {
                blocks.push(Vec::new());
                blocks.len() - 1
            });
            blocks[at].push(item);
        } else {
            blocks.push(vec![item]);
        }
    }
    first.extend(blocks.into_iter().flatten());
    first
}

#[cfg(test)]
mod tests {
    use super::{folder_label, gather_by_folder};

    /// (name, pinned, folder)
    type Item = (&'static str, bool, Option<&'static str>);

    fn order(items: Vec<Item>) -> Vec<&'static str> {
        gather_by_folder(items, |item| item.1, |item| item.2.map(str::to_owned))
            .into_iter()
            .map(|item| item.0)
            .collect()
    }

    #[test]
    fn the_tabs_of_a_folder_are_gathered_where_its_first_tab_stands() {
        assert_eq!(
            order(vec![
                ("a1", false, Some("A")),
                ("b1", false, Some("B")),
                ("a2", false, Some("A")),
                ("b2", false, Some("B")),
            ]),
            ["a1", "a2", "b1", "b2"]
        );
    }

    #[test]
    fn pinned_tabs_lead_and_tabs_without_a_folder_keep_their_place_among_the_groups() {
        assert_eq!(
            order(vec![
                ("x", false, None),
                ("a1", false, Some("A")),
                ("p", true, Some("A")),
                ("y", false, None),
                ("a2", false, Some("A")),
            ]),
            ["p", "x", "a1", "a2", "y"]
        );
    }

    #[test]
    fn folders_compare_without_case_and_with_no_folder_the_order_is_kept() {
        assert_eq!(
            order(vec![
                ("a1", false, Some("Lab/Web")),
                ("b", false, Some("Prod")),
                ("a2", false, Some("lab/web")),
            ]),
            ["a1", "a2", "b"]
        );
        assert_eq!(
            order(vec![("one", false, None), ("two", false, None)]),
            ["one", "two"]
        );
    }

    #[test]
    fn a_chip_names_the_last_part_of_the_folder_path() {
        assert_eq!(folder_label("Lab/Web"), "Web");
        assert_eq!(folder_label("Prod"), "Prod");
    }
}
