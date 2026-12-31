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

//! A folder's menu, as the C# Heimdall's: connect all it holds, add a session or a folder
//! in it, rename it, move it, delete it with its profiles going to no folder.

use heimdall_core::folder::{self, FolderColor, FolderError};
use heimdall_core::store::ProfileStore;

use super::folders::{NO_FOLDER, order_without, relabeled_order};
use super::tab_group_labels::{prefill_tab_name, validate_tab_name};
use super::tree::{ProfileKind, ProfileSummary};
use super::{App, Dialog, Effect};

/// Something from a folder's menu.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FolderMessage {
    /// Ask for the name of a new folder in `parent`, the top level for an empty one.
    New {
        /// Where.
        parent: String,
    },
    /// Ask for a new name for a folder.
    Rename(String),
    /// The folder name typed so far.
    NameEdited(String),
    /// Move a folder under another, the top level for an empty one.
    Move {
        /// The folder.
        path: String,
        /// Where to.
        to: String,
    },
    /// Delete a folder, once asked.
    RequestDelete(String),
    /// Connect every session a folder holds, once asked.
    RequestConnectAll(String),
    /// The session form, its folder written in.
    NewProfileIn(String),
    /// Put the sessions of a folder, or of [`NO_FOLDER`], back in alphabetical order, as the
    /// C# "Sort A to Z".
    SortAlphabetically(String),
    /// Put the folders at the top back in alphabetical order, as the C# "Sort top-level
    /// folders A to Z".
    SortTopLevel,
    /// Ask for the name a folder carries on the session tab strip, as the C# "Name on the
    /// tabs...".
    TabName(String),
    /// The tab name typed so far.
    TabNameEdited(String),
    /// Give a folder a colour, or take its own away for `None`, as the C# "Colour" menu.
    Color {
        /// The folder.
        path: String,
        /// Its colour.
        color: Option<FolderColor>,
    },
}

/// What a folder name is typed for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FolderNaming {
    /// A new folder in this one, the top level for an empty one.
    New(String),
    /// A new name for this folder.
    Rename(String),
}

/// The profiles `path` holds, its folders' included: those in no folder for [`NO_FOLDER`].
fn held(profiles: Vec<ProfileSummary>, path: &str) -> Vec<ProfileSummary> {
    profiles
        .into_iter()
        .filter(|profile| {
            let group = profile
                .group
                .as_deref()
                .map(folder::normal)
                .unwrap_or_default();
            if path == NO_FOLDER {
                group.is_empty()
            } else {
                folder::is_within(&group, path)
            }
        })
        .collect()
}

/// Whether "Connect all" opens `profile`: not a local program, which runs on this computer
/// and may ask to be approved first.
fn connectable(profile: &ProfileSummary) -> bool {
    profile.kind != ProfileKind::Local
}

impl App {
    /// Applies a message from a folder's menu.
    pub(super) fn folder_menu(&mut self, message: FolderMessage) -> Vec<Effect> {
        match message {
            FolderMessage::New { parent } => {
                self.dialog = Some(Dialog::FolderName {
                    naming: FolderNaming::New(parent),
                    value: String::new(),
                    error: None,
                });
            }
            FolderMessage::Rename(path) => {
                self.dialog = Some(Dialog::FolderName {
                    value: folder::name(&path),
                    naming: FolderNaming::Rename(path),
                    error: None,
                });
            }
            FolderMessage::NameEdited(value) => {
                if let Some(Dialog::FolderName {
                    value: typed,
                    error,
                    ..
                }) = self.dialog.as_mut()
                {
                    *typed = value;
                    *error = None;
                }
            }
            FolderMessage::Move { path, to } => {
                self.change_folders(&path, |store| store.move_folder(&path, &to));
            }
            FolderMessage::TabName(path) => {
                // The name only matters on the strip, and only while the tabs are gathered
                // by folder.
                if self.settings.group_tabs_by_folder && self.store.folder_paths().contains(&path) {
                    self.dialog = Some(Dialog::FolderTabName {
                        value: prefill_tab_name(self.store.folder_tab_name(&path)),
                        path,
                        error: None,
                    });
                }
            }
            FolderMessage::TabNameEdited(value) => {
                if let Some(Dialog::FolderTabName {
                    value: typed,
                    error,
                    ..
                }) = self.dialog.as_mut()
                {
                    *typed = value;
                    *error = None;
                }
            }
            FolderMessage::Color { path, color } => {
                // The menu offers only folders that are there.
                if let Err(error) = self
                    .store
                    .apply(|store| store.set_folder_color(&path, color))
                {
                    self.dialog = Some(Dialog::save_failed(&error));
                }
            }
            FolderMessage::SortAlphabetically(path) => self.sort_folder_alphabetically(&path),
            FolderMessage::SortTopLevel => self.sort_top_level_folders(),
            FolderMessage::RequestDelete(path) => {
                let count = held(self.profile_summaries(), &path).len();
                self.dialog = Some(Dialog::ConfirmDeleteFolder {
                    name: folder::name(&path),
                    path,
                    count,
                });
            }
            FolderMessage::RequestConnectAll(path) => {
                let count = self.folder_connectable(&path);
                if count > 0 {
                    self.dialog = Some(Dialog::ConfirmConnectFolder { path, count });
                }
            }
            FolderMessage::NewProfileIn(path) => {
                let mut draft = self.blank_draft();
                if path != NO_FOLDER {
                    draft.group = path;
                }
                self.dialog = Some(Dialog::EditProfile {
                    draft: Box::new(draft),
                    error: None,
                });
                return self.agent_form_opened();
            }
        }
        Vec::new()
    }

    /// Every folder the tree shows, empty ones included.
    #[must_use]
    pub fn folder_paths(&self) -> Vec<String> {
        self.store.folder_paths()
    }

    /// The colour folder `path` is shown in: its own, else that of the nearest folder it is
    /// in.
    #[must_use]
    pub fn folder_color(&self, path: &str) -> Option<FolderColor> {
        self.store.folder_color(path)
    }

    /// The colour folder `path` was given itself.
    #[must_use]
    pub fn own_folder_color(&self, path: &str) -> Option<FolderColor> {
        self.store.own_folder_color(path)
    }

    /// The name folder `path` carries on the session tab strip, made safe to show; `None` when
    /// it has none. Its own only: the folders inside it do not inherit it.
    #[must_use]
    pub fn folder_tab_name(&self, path: &str) -> Option<String> {
        super::tab_group_labels::clean_tab_name(self.store.folder_tab_name(path))
    }

    /// How many sessions "Connect all" of `path` opens.
    #[must_use]
    pub fn folder_connectable(&self, path: &str) -> usize {
        held(self.profile_summaries(), path)
            .iter()
            .filter(|profile| connectable(profile))
            .count()
    }

    /// The folders a folder can move to: the top level, as an empty path, then every folder
    /// but itself, those it holds and the one it is in.
    #[must_use]
    pub fn folder_targets(&self, path: &str) -> Vec<String> {
        let parent = folder::parent(path);
        let mut targets = Vec::new();
        if !parent.is_empty() {
            targets.push(String::new());
        }
        targets.extend(
            self.store
                .folder_paths()
                .into_iter()
                .filter(|target| !folder::is_within(target, path) && *target != parent),
        );
        targets
    }

    /// Names a folder as the open dialog asks; the dialog stays, saying why, when the name
    /// cannot be taken.
    pub(super) fn confirm_folder_name(&mut self, naming: FolderNaming, value: String) {
        let result = match &naming {
            FolderNaming::New(parent) => {
                let result = self.store.apply(|store| store.add_folder(parent, &value));
                if let Ok(Ok(path)) = &result {
                    self.tell(super::Notice::FolderCreated(path.clone()));
                }
                result.map(|added| added.map(|_| ()))
            }
            FolderNaming::Rename(path) => {
                let path = path.clone();
                return self.rename_folder(naming, &path, value);
            }
        };
        self.after_folder_change(result, naming, value);
    }

    /// Gives folder `path` the name `value` on the tab strip as the open dialog asks, or takes
    /// it away for an empty one; the dialog stays, saying why, when the name cannot be taken.
    /// Taking away a name the folder never had writes nothing, as the C#.
    pub(super) fn confirm_folder_tab_name(&mut self, path: String, value: &str) {
        let name = match validate_tab_name(value) {
            Ok(name) => name,
            Err(error) => {
                self.dialog = Some(Dialog::FolderTabName {
                    path,
                    value: value.to_owned(),
                    error: Some(error),
                });
                return;
            }
        };
        if name.is_none() && self.store.folder_tab_name(&path).is_none() {
            return;
        }
        // Whatever the settings change this makes moves the tabs: the chips read the store.
        match self
            .store
            .apply(|store| store.set_folder_tab_name(&path, name.as_deref()))
        {
            // The menu offers only folders that are there.
            Ok(_) => {}
            Err(error) => self.dialog = Some(Dialog::save_failed(&error)),
        }
    }

    /// Renames folder `path` to `value`, its folds following it.
    fn rename_folder(&mut self, naming: FolderNaming, path: &str, value: String) {
        let result = self
            .store
            .apply(|store| store.rename_folder(path, &value))
            .map(|renamed| {
                renamed.map(|renamed| {
                    self.follow_folds(path, &renamed);
                    // As the C#: offered to undo, the old name kept.
                    if renamed != folder::normal(path) {
                        self.last_move = Some((
                            super::tree_drag::UndoMove::FolderRename {
                                now: renamed,
                                was: folder::name(path),
                            },
                            std::time::Instant::now(),
                        ));
                    }
                })
            });
        self.after_folder_change(result, naming, value);
    }

    /// Shows what a folder change came to: the dialog again with its reason when refused.
    fn after_folder_change(
        &mut self,
        result: Result<Result<(), FolderError>, heimdall_core::store::StoreError>,
        naming: FolderNaming,
        value: String,
    ) {
        match result {
            Ok(Ok(())) => {}
            Ok(Err(error)) => {
                self.dialog = Some(Dialog::FolderName {
                    naming,
                    value,
                    error: Some(error),
                });
            }
            Err(error) => {
                self.dialog = Some(Dialog::save_failed(&error));
            }
        }
    }

    /// Applies `change` to the folders, which moves folder `path`; its folds follow it.
    fn change_folders(
        &mut self,
        path: &str,
        change: impl FnOnce(&mut ProfileStore) -> Result<String, FolderError>,
    ) {
        match self.store.apply(change) {
            Ok(Ok(moved)) => self.follow_folds(path, &moved),
            // The menu offers only the moves that can be made.
            Ok(Err(_)) => {}
            Err(error) => {
                self.dialog = Some(Dialog::save_failed(&error));
            }
        }
    }

    /// The folds of folder `path` and those it holds, carried to its new path `to`, and the
    /// place the folders were given by hand with them.
    pub(super) fn follow_folds(&mut self, path: &str, to: &str) {
        let order = relabeled_order(&self.settings.folder_order, path, to);
        // A settings file that cannot be written is said; the folder keeps its new name and
        // loses its place, as in the C#.
        self.keep_folder_order(order);
        self.forget_folder_reveal();
        let closed: Vec<String> = self.closed_folders.iter().cloned().collect();
        for key in closed {
            if key != NO_FOLDER && folder::is_within(&key, path) {
                self.closed_folders.remove(&key);
                self.closed_folders.insert(folder::relabel(&key, path, to));
            }
        }
        // The tree's cursor on a folder moved goes with it: left on the old path, the next
        // arrow would start again from the first row.
        if let Some(selected) = self.selected_folder.as_deref()
            && selected != NO_FOLDER
            && folder::is_within(selected, path)
        {
            // Not asked into view: the move is no command to scroll the tree.
            self.selected_folder = Some(folder::relabel(selected, path, to));
        }
    }

    /// Deletes folder `path` as asked; its profiles go to no folder.
    pub(super) fn confirm_delete_folder(&mut self, path: &str) {
        if let Err(error) = self.store.apply(|store| store.delete_folder(path)) {
            self.dialog = Some(Dialog::save_failed(&error));
            return;
        }
        let order = order_without(&self.settings.folder_order, path);
        self.keep_folder_order(order);
        self.forget_folder_reveal();
        // The Undo bar goes, see `undo_offer`.
        self.last_deletion = Some(std::time::Instant::now());
    }

    /// Opens every session folder `path` holds, as asked.
    pub(super) fn confirm_connect_folder(&mut self, path: &str) -> Vec<Effect> {
        let targets: Vec<_> = held(self.profile_summaries(), path)
            .into_iter()
            .filter(connectable)
            .map(|profile| profile.id)
            .collect();
        targets
            .iter()
            .flat_map(|id| self.connect_profile(id))
            .collect()
    }
}
