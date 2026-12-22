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

//! The profile tree as the C# Heimdall draws it: folders nested by their `/`-separated path,
//! each opened or closed, its sub-folders first then its profiles, by name; the profiles in
//! no folder under "(No Folder)", last. A search shows the matching profiles, every folder
//! on the way open.

use std::collections::{BTreeMap, HashMap, HashSet};

use heimdall_core::folder;

use super::App;
use super::tree::ProfileSummary;

/// The key of the "(No Folder)" node among the closed folders, as the C# `::nogroup`: never
/// a folder path, which has no `:` at its start.
pub const NO_FOLDER: &str = "::nogroup";

/// A row of the profile tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TreeRow {
    /// A folder: [`NO_FOLDER`] for the profiles in none.
    Folder {
        /// Its full path, or [`NO_FOLDER`].
        path: String,
        /// Its own name, the last part of its path.
        name: String,
        /// How deep: 0 at the top.
        depth: usize,
        /// Its content is shown.
        open: bool,
        /// The profiles it holds, in its sub-folders too, as the C# tree counts them; only
        /// those found while searching.
        count: usize,
        /// While searching or filtering, how many it holds in all, for "found/all" as the C#
        /// `FolderViewModel.CountBadgeText`: a folder of forty showing "2" looked nearly empty
        /// rather than filtered. `None` otherwise.
        total: Option<usize>,
    },
    /// A profile.
    Profile {
        /// The profile.
        profile: ProfileSummary,
        /// How deep: its folder's depth plus one.
        depth: usize,
    },
}

/// A folder and what it holds.
#[derive(Debug, Default)]
struct Node {
    folders: BTreeMap<(String, String), Node>,
    profiles: Vec<ProfileSummary>,
}

impl Node {
    /// The profiles in this folder and under it.
    fn count(&self) -> usize {
        self.profiles.len() + self.folders.values().map(Node::count).sum::<usize>()
    }

    /// The node of `parts` under this one, made on the way.
    fn at(&mut self, parts: &[&str]) -> &mut Node {
        parts.iter().fold(self, |node, part| {
            node.folders
                .entry((part.to_lowercase(), (*part).to_owned()))
                .or_default()
        })
    }
}

impl App {
    /// The rows of the tree, searched for `search` and passed through its filters: all of
    /// them when neither leaves any out. While either does, as in the C# tree, every folder
    /// shown is open and only the folders holding a profile found are shown.
    #[must_use]
    pub fn tree_rows(&self, search: &str) -> Vec<TreeRow> {
        let searching = !search.trim().is_empty() || self.tree_filter().is_active();
        let mut root = Node::default();
        let mut loose = Vec::new();
        // Every profile, found or not, for what each folder holds in all while searching.
        let mut all = Tally::default();
        for profile in self.profile_summaries() {
            if searching {
                let parts = profile
                    .group
                    .as_deref()
                    .map(folder::parts)
                    .unwrap_or_default();
                all.add(&parts);
            }
            if !self.lists(&profile, search) {
                continue;
            }
            let parts = profile
                .group
                .as_deref()
                .map(folder::parts)
                .unwrap_or_default();
            if parts.is_empty() {
                loose.push(profile);
            } else {
                root.at(&parts).profiles.push(profile);
            }
        }
        // The folders kept for themselves, empty ones included; a search shows only what it
        // found.
        if !searching {
            for path in self.store.folder_paths() {
                root.at(&folder::parts(&path));
            }
        }
        let mut rows = Vec::new();
        walk(
            &root,
            searching.then_some(&all),
            "",
            0,
            (
                &self.closed_folders,
                &Ranks::of(&self.settings.folder_order),
            ),
            &mut rows,
        );
        if !loose.is_empty() {
            let open = searching || !self.closed_folders.contains(NO_FOLDER);
            rows.push(TreeRow::Folder {
                path: NO_FOLDER.to_owned(),
                name: String::new(),
                depth: 0,
                open,
                count: loose.len(),
                total: searching.then_some(all.here),
            });
            if open {
                sort_in_order(&mut loose);
                rows.extend(
                    loose
                        .into_iter()
                        .map(|profile| TreeRow::Profile { profile, depth: 1 }),
                );
            }
        }
        rows
    }

    /// Whether the tree lists `profile` while `search` is typed: found by the search and
    /// passed by every filter chosen.
    fn lists(&self, profile: &ProfileSummary, search: &str) -> bool {
        profile.matches(search)
            && self
                .tree_filter()
                .accepts(profile, self.profile_state(&profile.id))
    }

    /// The profiles folder `path` holds, its sub-folders' too, those the tree lists while
    /// `search` is typed, folded or not: what the properties panel summarizes of a folder,
    /// as the C# `EnumerateFolderSessions` walks the folder on screen. [`NO_FOLDER`] holds
    /// the profiles in none. "Prod" and "prod" are two folders, as the tree draws two rows.
    #[must_use]
    pub fn folder_profiles(&self, path: &str, search: &str) -> Vec<ProfileSummary> {
        self.profile_summaries()
            .into_iter()
            .filter(|profile| {
                let group = profile.group.as_deref().unwrap_or_default();
                if path == NO_FOLDER {
                    folder::parts(group).is_empty()
                } else {
                    folder::is_within(group, path)
                }
            })
            .filter(|profile| self.lists(profile, search))
            .collect()
    }

    /// The tree's folders folded, by path, to keep how it was left.
    #[must_use]
    pub fn folded_folders(&self) -> Vec<String> {
        let mut folded: Vec<String> = self.closed_folders.iter().cloned().collect();
        folded.sort();
        folded
    }

    /// The tree as it was left: `folded` folded, and `selected` selected when it is still
    /// there.
    pub fn restore_tree(
        &mut self,
        folded: &[String],
        selected: Option<heimdall_core::profile::ProfileId>,
    ) {
        self.closed_folders = folded.iter().cloned().collect();
        if let Some(id) = selected.filter(|id| self.profile_summary(id).is_some()) {
            self.select_only(Some(id));
        }
    }

    /// Opens folder `path` if closed, closes it if open.
    pub(super) fn toggle_folder(&mut self, path: &str) {
        let key = if path == NO_FOLDER {
            NO_FOLDER.to_owned()
        } else {
            folder::normal(path)
        };
        if !self.closed_folders.remove(&key) {
            self.closed_folders.insert(key);
        }
    }
}

/// How many profiles a folder holds in all, found or not, and each of its folders.
#[derive(Debug, Default)]
struct Tally {
    folders: BTreeMap<(String, String), Tally>,
    /// Those in this folder itself.
    here: usize,
    /// Those in it and under it.
    under: usize,
}

impl Tally {
    /// One more profile in the folder of `parts`, counted on the way down.
    fn add(&mut self, parts: &[&str]) {
        let mut tally = self;
        tally.under += 1;
        for part in parts {
            tally = tally
                .folders
                .entry((part.to_lowercase(), (*part).to_owned()))
                .or_default();
            tally.under += 1;
        }
        tally.here += 1;
    }
}

/// The rows under `node`, at `depth`, its path `path`; `all`, while searching, how many the
/// same folder holds, found or not.
///
/// `closed` are the folders folded and `order` the order given to the folders by hand: the
/// folders listed come first, in the list's order, the others follow alphabetically.
fn walk(
    node: &Node,
    all: Option<&Tally>,
    path: &str,
    depth: usize,
    (closed, ranks): (&HashSet<String>, &Ranks),
    rows: &mut Vec<TreeRow>,
) {
    let searching = all.is_some();
    let mut children: Vec<(&(String, String), &Node, String)> = node
        .folders
        .iter()
        .map(|(key, child)| {
            let child_path = if path.is_empty() {
                key.1.clone()
            } else {
                format!("{path}/{}", key.1)
            };
            (key, child, child_path)
        })
        .collect();
    // A stable sort: the folders not listed keep the alphabetical order the map gives.
    children.sort_by_key(|(_, _, child_path)| ranks.of_path(child_path));
    for (key, child, child_path) in children {
        let name = &key.1;
        let all_child = all.and_then(|all| all.folders.get(key));
        let open = searching || !closed.contains(&child_path);
        rows.push(TreeRow::Folder {
            path: child_path.clone(),
            name: name.clone(),
            depth,
            open,
            count: child.count(),
            total: all_child.map(|tally| tally.under),
        });
        if open {
            walk(
                child,
                all_child,
                &child_path,
                depth + 1,
                (closed, ranks),
                rows,
            );
        }
    }
    let mut profiles = node.profiles.clone();
    sort_in_order(&mut profiles);
    rows.extend(
        profiles
            .into_iter()
            .map(|profile| TreeRow::Profile { profile, depth }),
    );
}

/// In the order given by hand first, as the C# `SessionOrdering`: a session never placed
/// after every placed one; then by name, whatever the case, as the C# tree sorts.
pub(super) fn sort_in_order(profiles: &mut [ProfileSummary]) {
    let rank = |profile: &ProfileSummary| {
        profile
            .metadata
            .sort_order
            .filter(|order| *order != 0)
            .map_or(i64::MAX, i64::from)
    };
    profiles.sort_by(|a, b| {
        rank(a)
            .cmp(&rank(b))
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
            .then_with(|| a.name.cmp(&b.name))
    });
}

/// Where each folder stands in the order given to the folders by hand: its place in the
/// list, [`usize::MAX`] for a folder the list does not hold, which follows every listed one.
/// Paths are compared as written, so "Prod" and "prod" are two folders, as the tree draws
/// two rows. Built once for a whole sort, not once per comparison.
#[derive(Debug, Default)]
pub(super) struct Ranks(HashMap<String, usize>);

impl Ranks {
    /// The ranks `order` gives; a path listed twice keeps its first place.
    pub(super) fn of(order: &[String]) -> Self {
        let mut ranks = HashMap::new();
        for (at, entry) in order.iter().enumerate() {
            ranks.entry(folder::normal(entry)).or_insert(at);
        }
        Self(ranks)
    }

    /// The rank of folder `path`.
    pub(super) fn of_path(&self, path: &str) -> usize {
        self.0.get(path).copied().unwrap_or(usize::MAX)
    }
}

/// How two sibling folders compare in the tree: by their rank, then by name whatever the
/// case.
fn sibling_cmp(ranks: &Ranks, a: &str, b: &str) -> std::cmp::Ordering {
    let key = |path: &str| {
        let name = folder::name(path);
        (name.to_lowercase(), name)
    };
    ranks
        .of_path(a)
        .cmp(&ranks.of_path(b))
        .then_with(|| key(a).cmp(&key(b)))
}

/// The order given to the folders once `path` moves one place among `siblings`, which are
/// every sibling of it, itself included, in the order the tree shows them: the first move
/// in a group lists all of them, so the step is relative to what is on screen whatever the
/// list held. Entries naming no folder in `existing` leave the list. `None` at either edge.
#[must_use]
pub(super) fn nudged_order(
    stored: &[String],
    (siblings, existing): (&[String], &[String]),
    path: &str,
    down: bool,
) -> Option<Vec<String>> {
    let at = siblings.iter().position(|sibling| sibling == path)?;
    let to = if down { at + 1 } else { at.checked_sub(1)? };
    if to >= siblings.len() {
        return None;
    }
    let mut reordered = siblings.to_vec();
    reordered.swap(at, to);
    let mut result: Vec<String> = Vec::new();
    for entry in stored.iter().map(|entry| folder::normal(entry)) {
        if !entry.is_empty()
            && !siblings.contains(&entry)
            && existing.contains(&entry)
            && !result.contains(&entry)
        {
            result.push(entry);
        }
    }
    result.extend(reordered);
    Some(result)
}

/// The order given to the folders once folder `path` is at `to`, as a rename or a move
/// leaves it: the entries of the folder and of those it holds follow it; a folder that
/// changes parent loses its own place, as it is no longer among the same siblings.
#[must_use]
pub(super) fn relabeled_order(stored: &[String], path: &str, to: &str) -> Vec<String> {
    let path = folder::normal(path);
    let same_parent = folder::parent(&path) == folder::parent(to);
    stored
        .iter()
        .filter(|entry| same_parent || folder::normal(entry) != path)
        .map(|entry| {
            if folder::is_within(entry, &path) {
                folder::relabel(entry, &path, to)
            } else {
                entry.clone()
            }
        })
        .collect()
}

/// The order given to the folders without folder `path` and those it held.
#[must_use]
pub(super) fn order_without(stored: &[String], path: &str) -> Vec<String> {
    stored
        .iter()
        .filter(|entry| !folder::is_within(entry, path))
        .cloned()
        .collect()
}

/// Whether the order names a folder that exists directly under `parent`, empty for the top
/// level: an entry left behind by a folder gone names nothing to clear.
#[must_use]
pub(super) fn has_child_entry(stored: &[String], parent: &str, existing: &[String]) -> bool {
    stored.iter().any(|entry| {
        let entry = folder::normal(entry);
        folder::parent(&entry) == folder::normal(parent) && existing.contains(&entry)
    })
}

/// The entries directly under `parent`, in list order.
#[must_use]
pub(super) fn child_entries(stored: &[String], parent: &str) -> Vec<String> {
    stored
        .iter()
        .filter(|entry| folder::parent(entry) == folder::normal(parent))
        .cloned()
        .collect()
}

/// The order with `entries` appended, those already listed skipped.
#[must_use]
pub(super) fn entries_appended(stored: &[String], entries: &[String]) -> Vec<String> {
    let mut result = stored.to_vec();
    for entry in entries {
        if !result
            .iter()
            .any(|listed| folder::normal(listed) == folder::normal(entry))
        {
            result.push(entry.clone());
        }
    }
    result
}

/// The entry that follows `path` among the entries of its parent, in list order; `None` when
/// `path` is not listed, or is the last: the place to put it back before.
#[must_use]
pub(super) fn next_entry(stored: &[String], path: &str) -> Option<String> {
    let siblings = child_entries(stored, &folder::parent(path));
    let at = siblings
        .iter()
        .position(|entry| folder::normal(entry) == path)?;
    siblings.get(at + 1).cloned()
}

/// The order with the entry of `path`, which a move dropped, put back just before `next`, the
/// entry that followed it, or after the last entry of its parent when that one is gone. A
/// level with no entry left stays unranked when a `next` was recorded: a lone entry would
/// rank the folder above siblings that are alphabetical now. An entry already listed stays.
#[must_use]
pub(super) fn entry_restored(stored: &[String], path: &str, next: Option<&str>) -> Vec<String> {
    let mut result = stored.to_vec();
    if result.iter().any(|entry| folder::normal(entry) == path) {
        return result;
    }
    if let Some(at) = next.and_then(|next| {
        result
            .iter()
            .position(|entry| folder::normal(entry) == next)
    }) {
        result.insert(at, path.to_owned());
        return result;
    }
    let parent = folder::parent(path);
    match result
        .iter()
        .rposition(|entry| folder::parent(entry) == parent)
    {
        Some(last) => result.insert(last + 1, path.to_owned()),
        None if next.is_none() => result.push(path.to_owned()),
        None => {}
    }
    result
}

/// The order given to the folders without the entries directly under `parent`.
#[must_use]
pub(super) fn order_without_children(stored: &[String], parent: &str) -> Vec<String> {
    stored
        .iter()
        .filter(|entry| folder::parent(entry) != folder::normal(parent))
        .cloned()
        .collect()
}

impl App {
    /// The folders beside `path`, itself included, in the order the tree shows them: those
    /// of the store, searched or filtered for nothing.
    #[must_use]
    pub(super) fn sibling_folders(&self, path: &str) -> Vec<String> {
        let parent = folder::parent(path);
        let ranks = Ranks::of(&self.settings.folder_order);
        let mut siblings: Vec<String> = self
            .store
            .folder_paths()
            .into_iter()
            .filter(|other| folder::parent(other) == parent)
            .collect();
        siblings.sort_by(|a, b| sibling_cmp(&ranks, a, b));
        siblings
    }

    /// Whether folder `path` can move one place up, or `down`, among its siblings, as the C#
    /// `CanNudgeFolder`: not at that edge, and not "(No Folder)", which is no folder.
    #[must_use]
    pub fn can_nudge_folder(&self, path: &str, down: bool) -> bool {
        if path == NO_FOLDER {
            return false;
        }
        let path = folder::normal(path);
        let siblings = self.sibling_folders(&path);
        siblings
            .iter()
            .position(|sibling| *sibling == path)
            .is_some_and(|at| {
                if down {
                    at + 1 < siblings.len()
                } else {
                    at > 0
                }
            })
    }

    /// Keeps `order` as the order given to the folders, saved at once; a settings file that
    /// cannot be written is said and the order stays as it was.
    pub(super) fn keep_folder_order(&mut self, order: Vec<String>) -> bool {
        if order == self.settings.folder_order {
            return true;
        }
        let before = std::mem::replace(&mut self.settings.folder_order, order);
        if let Err(error) = self.settings.save(&self.settings_file) {
            self.settings.folder_order = before;
            self.dialog = Some(super::Dialog::save_failed(&error));
            return false;
        }
        true
    }
}
