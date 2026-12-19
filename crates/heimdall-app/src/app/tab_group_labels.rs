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

//! What each folder group on the tab strip shows, so that two folders of the same name can be
//! told apart: the C# `SessionTabGroupLabels` and `FolderTabGroupName` (commit fc6d565c).
//!
//! Pure: no tab, no tree, no UI. [`compute_group_labels`] names every group present at once,
//! because a group's label depends on the other groups there; [`validate_tab_name`] holds the
//! rules for the name a folder is given for the tabs.

use std::collections::HashMap;

use heimdall_core::settings::TabGroupNaming;

use crate::text::visible_chars;

/// What separates the parents from each other and from the folder name, as the C#
/// `SessionTabGroupLabels.PathSeparator`.
pub const PATH_SEPARATOR: &str = " / ";

/// The longest name a folder may be given for the tabs, as the C# `FolderTabGroupName.MaxLength`,
/// counted in UTF-16 code units as the C# counts.
pub const MAX_TAB_NAME_UNITS: usize = 60;

/// Appended to a stored name cut for display, as the C# `UntrustedText.TruncationMarker`.
const TRUNCATION_MARKER: &str = "...";

/// What starts an escape written by [`visible_chars`], before the hexadecimal value.
const ESCAPE_PREFIX: &str = "\\u{";

/// What ends an escape.
const ESCAPE_SUFFIX: char = '}';

/// Why a name typed for a folder on the tabs was refused, as the C# `FolderTabGroupNameStatus`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TabNameError {
    /// The name holds a control or invisible character that could not be shown as typed.
    Invalid,
    /// The name is longer than [`MAX_TAB_NAME_UNITS`].
    TooLong,
}

/// Checks a name typed by the user, as the C# `FolderTabGroupName.Validate`. An empty or blank
/// name is valid and means "no name of its own": `Ok(None)`.
///
/// # Errors
///
/// [`TabNameError::Invalid`] for a control character or one that would not show as typed,
/// [`TabNameError::TooLong`] past [`MAX_TAB_NAME_UNITS`].
pub fn validate_tab_name(requested: &str) -> Result<Option<String>, TabNameError> {
    let trimmed = requested.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.chars().any(char::is_control) {
        return Err(TabNameError::Invalid);
    }
    if trimmed.encode_utf16().count() > MAX_TAB_NAME_UNITS {
        return Err(TabNameError::TooLong);
    }
    // Whatever making it visible would change (a zero-width joiner, a bidi override...) is
    // refused here, so a stored name always reads back exactly as it was typed.
    if visible_chars(trimmed) != trimmed {
        return Err(TabNameError::Invalid);
    }
    Ok(Some(trimmed.to_owned()))
}

/// The text to offer when a stored name is edited: the stored name when it would be accepted as
/// typed, otherwise nothing. Never an escaped or cut text, which pressing OK would store.
#[must_use]
pub fn prefill_tab_name(stored: Option<&str>) -> String {
    stored
        .and_then(|stored| validate_tab_name(stored).ok().flatten())
        .unwrap_or_default()
}

/// Makes a stored name safe to draw, as the C# `FolderTabGroupName.Clean`: the settings file
/// can be edited by hand, so a value may hold control or invisible characters or be far too
/// long; it is shown escaped and cut rather than refused. `None` when nothing readable is left.
#[must_use]
pub fn clean_tab_name(stored: Option<&str>) -> Option<String> {
    let trimmed = stored?.trim();
    if trimmed.is_empty() {
        return None;
    }
    let visible = visible_chars(trimmed);
    if visible.is_empty() {
        return None;
    }
    if visible.encode_utf16().count() <= MAX_TAB_NAME_UNITS {
        return Some(visible);
    }
    let mut cut = String::new();
    let mut units = 0;
    let mut rest = visible.as_str();
    while let Some(next) = rest.chars().next() {
        // An escape is written whole or not at all, as the C# never cuts one.
        let piece = if rest.starts_with(ESCAPE_PREFIX) {
            rest.find(ESCAPE_SUFFIX)
                .map_or(next.len_utf8(), |end| end + 1)
        } else {
            next.len_utf8()
        };
        let width = rest[..piece].encode_utf16().count();
        if units + width > MAX_TAB_NAME_UNITS {
            break;
        }
        cut.push_str(&rest[..piece]);
        units += width;
        rest = &rest[piece..];
    }
    cut.push_str(TRUNCATION_MARKER);
    Some(cut)
}

/// What the tree knows about a folder that names it on the strip, as the C#
/// `SessionTabGroupNameInfo`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupNameInfo {
    /// The name given to the folder for the tabs, cleaned for display; `None` when it has none.
    pub own_name: Option<String>,
    /// The names of the folders from the top of the tree down to this one.
    pub segments: Vec<String>,
    /// The folder's path, as shown to someone who cannot see the strip.
    pub path: String,
}

/// One folder group present on the strip, with what its label is computed from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupLabelInput {
    /// The group key: the folder path.
    pub key: String,
    /// The label the group carries when nothing more is known about it.
    pub default_label: String,
    /// What the tree knows of the folder, or `None` for one it no longer holds.
    pub info: Option<GroupNameInfo>,
}

/// The label of a group: the parents drawn before it, then its own name.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GroupLabel {
    /// The parents, joined by [`PATH_SEPARATOR`]; empty when the label stands alone.
    pub prefix: String,
    /// The folder's name, or the name it was given for the tabs.
    pub label: String,
}

impl GroupLabel {
    /// The prefix and the label as one text, as the C# `SessionTabGroupLabels.Join`.
    #[must_use]
    pub fn text(&self) -> String {
        if self.prefix.is_empty() {
            self.label.clone()
        } else {
            format!("{}{PATH_SEPARATOR}{}", self.prefix, self.label)
        }
    }
}

/// The key a group is looked up under: without case, as the tree compares folders.
#[must_use]
pub fn group_key(key: &str) -> String {
    key.to_lowercase()
}

/// The label of every group in `groups`, by [`group_key`], as the C# `SessionTabGroupLabels.Compute`.
///
/// A folder with a name of its own shows it, whatever `naming`. Any other folder the tree
/// describes shows its name ([`TabGroupNaming::FolderName`]), its name with as many parents as
/// it takes to tell it apart from the other groups ([`TabGroupNaming::ParentsWhenAmbiguous`]),
/// or its whole path ([`TabGroupNaming::FullPath`]).
#[must_use]
pub fn compute_group_labels(
    groups: &[GroupLabelInput],
    naming: TabGroupNaming,
) -> HashMap<String, GroupLabel> {
    let mut depths: Vec<usize> = groups
        .iter()
        .map(|group| {
            if !is_automatic(group) {
                0
            } else if naming == TabGroupNaming::FullPath {
                group.info.as_ref().map_or(0, |info| info.segments.len())
            } else {
                1
            }
        })
        .collect();
    if naming == TabGroupNaming::ParentsWhenAmbiguous {
        extend_clashing_groups(groups, &mut depths);
    }
    groups
        .iter()
        .zip(&depths)
        .map(|(group, depth)| (group_key(&group.key), label_of(group, *depth)))
        .collect()
}

/// A group the user named, and a folder the tree no longer holds, keep their text whatever the
/// mode: only a folder the tree describes is named from its path.
fn is_automatic(group: &GroupLabelInput) -> bool {
    group
        .info
        .as_ref()
        .is_some_and(|info| info.own_name.is_none() && !info.segments.is_empty())
}

fn label_of(group: &GroupLabelInput, depth: usize) -> GroupLabel {
    let Some(info) = &group.info else {
        return GroupLabel {
            prefix: String::new(),
            label: group.default_label.clone(),
        };
    };
    if let Some(own) = &info.own_name {
        return GroupLabel {
            prefix: String::new(),
            label: own.clone(),
        };
    }
    let Some(last) = info.segments.last() else {
        return GroupLabel {
            prefix: String::new(),
            label: group.default_label.clone(),
        };
    };
    let first = info.segments.len().saturating_sub(depth);
    let parents = &info.segments[first..info.segments.len() - 1];
    GroupLabel {
        prefix: parents.join(PATH_SEPARATOR),
        label: last.clone(),
    }
}

/// Each round, the automatic groups whose whole displayed text equals another group's take one
/// more parent. A round that extends nothing ends it: two equal custom names, or two folders
/// that differ only in case at the top of the tree, would otherwise never settle.
fn extend_clashing_groups(groups: &[GroupLabelInput], depths: &mut [usize]) {
    let mut extended = true;
    while extended {
        extended = false;
        let mut by_text: HashMap<String, Vec<usize>> = HashMap::new();
        for (index, group) in groups.iter().enumerate() {
            let text = label_of(group, depths[index]).text().to_lowercase();
            by_text.entry(text).or_default().push(index);
        }
        for members in by_text.values().filter(|members| members.len() > 1) {
            for &index in members {
                let room = groups[index]
                    .info
                    .as_ref()
                    .is_some_and(|info| depths[index] < info.segments.len());
                if is_automatic(&groups[index]) && room {
                    depths[index] += 1;
                    extended = true;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn input(path: &str, own_name: Option<&str>) -> GroupLabelInput {
        let segments: Vec<String> = path.split('/').map(str::to_owned).collect();
        GroupLabelInput {
            key: path.to_owned(),
            default_label: segments.last().cloned().unwrap_or_default(),
            info: Some(GroupNameInfo {
                own_name: own_name.map(str::to_owned),
                segments,
                path: path.to_owned(),
            }),
        }
    }

    fn texts(groups: &[GroupLabelInput], naming: TabGroupNaming) -> Vec<String> {
        let labels = compute_group_labels(groups, naming);
        groups
            .iter()
            .map(|group| labels[&group_key(&group.key)].text())
            .collect()
    }

    fn vdm() -> Vec<GroupLabelInput> {
        vec![input("Acme/VDM", None), input("Globo/VDM", None)]
    }

    #[test]
    fn the_folder_name_mode_shows_the_last_name_as_before() {
        assert_eq!(texts(&vdm(), TabGroupNaming::FolderName), ["VDM", "VDM"]);
    }

    #[test]
    fn the_full_path_mode_shows_every_parent() {
        assert_eq!(
            texts(
                &[input("Acme/VDM", None), input("Prod", None)],
                TabGroupNaming::FullPath
            ),
            ["Acme / VDM", "Prod"]
        );
    }

    #[test]
    fn parents_are_added_only_where_two_names_would_read_the_same() {
        let groups = vec![
            input("Acme/VDM", None),
            input("Globo/VDM", None),
            input("Prod/Web", None),
        ];
        assert_eq!(
            texts(&groups, TabGroupNaming::ParentsWhenAmbiguous),
            ["Acme / VDM", "Globo / VDM", "Web"]
        );
    }

    #[test]
    fn parents_are_added_one_at_a_time_until_the_names_differ() {
        let groups = vec![
            input("Acme/EU/VDM", None),
            input("Acme/US/VDM", None),
            input("Globo/EU/VDM", None),
        ];
        // "VDM" x3 -> "EU / VDM" x2 and "US / VDM" -> the two "EU / VDM" take one more.
        assert_eq!(
            texts(&groups, TabGroupNaming::ParentsWhenAmbiguous),
            ["Acme / EU / VDM", "US / VDM", "Globo / EU / VDM"]
        );
    }

    #[test]
    fn a_name_of_its_own_wins_in_every_mode_and_is_shown_without_parents() {
        let groups = vec![
            input("Acme/VDM", Some("Acme desks")),
            input("Globo/VDM", None),
        ];
        for naming in TabGroupNaming::ALL {
            let shown = texts(&groups, naming);
            assert_eq!(shown[0], "Acme desks", "{naming:?}");
        }
        assert_eq!(texts(&groups, TabGroupNaming::FolderName)[1], "VDM");
        assert_eq!(
            texts(&groups, TabGroupNaming::ParentsWhenAmbiguous)[1],
            "VDM",
            "the name of the other no longer clashes"
        );
        assert_eq!(texts(&groups, TabGroupNaming::FullPath)[1], "Globo / VDM");
    }

    #[test]
    fn a_folder_named_like_another_folder_is_still_told_apart() {
        // The own name reads "VDM", as the folder of the other group does: only the folder
        // without a name of its own can take parents.
        let groups = vec![input("Acme/Desks", Some("VDM")), input("Globo/VDM", None)];
        assert_eq!(
            texts(&groups, TabGroupNaming::ParentsWhenAmbiguous),
            ["VDM", "Globo / VDM"]
        );
    }

    #[test]
    fn two_equal_own_names_settle_instead_of_looping() {
        let groups = vec![input("A/X", Some("Same")), input("B/Y", Some("Same"))];
        assert_eq!(
            texts(&groups, TabGroupNaming::ParentsWhenAmbiguous),
            ["Same", "Same"]
        );
    }

    #[test]
    fn two_folders_differing_only_in_case_settle_instead_of_looping() {
        let groups = vec![input("Lab", None), input("lab", None)];
        assert_eq!(
            texts(&groups, TabGroupNaming::ParentsWhenAmbiguous).len(),
            2
        );
    }

    #[test]
    fn a_folder_the_tree_does_not_hold_keeps_its_default_label() {
        let groups = vec![GroupLabelInput {
            key: "Gone/Folder".to_owned(),
            default_label: "Folder".to_owned(),
            info: None,
        }];
        for naming in TabGroupNaming::ALL {
            assert_eq!(texts(&groups, naming), ["Folder"], "{naming:?}");
        }
    }

    #[test]
    fn the_prefix_and_the_label_are_kept_apart_for_drawing() {
        let labels = compute_group_labels(&vdm(), TabGroupNaming::FullPath);
        assert_eq!(
            labels["acme/vdm"],
            GroupLabel {
                prefix: "Acme".to_owned(),
                label: "VDM".to_owned()
            }
        );
    }

    #[test]
    fn a_name_is_trimmed_and_an_empty_one_means_none() {
        assert_eq!(
            validate_tab_name("  Acme desks "),
            Ok(Some("Acme desks".to_owned()))
        );
        assert_eq!(validate_tab_name(""), Ok(None));
        assert_eq!(validate_tab_name("   "), Ok(None));
    }

    #[test]
    fn a_name_of_sixty_units_is_kept_and_one_more_is_refused() {
        let sixty = "a".repeat(MAX_TAB_NAME_UNITS);
        assert_eq!(validate_tab_name(&sixty), Ok(Some(sixty.clone())));
        assert_eq!(
            validate_tab_name(&format!("{sixty}a")),
            Err(TabNameError::TooLong)
        );
    }

    #[test]
    fn control_and_invisible_characters_are_refused() {
        for bad in [
            "a\tb",
            "a\nb",
            "a\u{0}b",
            "a\u{200B}b",
            "a\u{202E}b",
            "a\u{200D}b",
            "a\u{FEFF}b",
            "a\u{00A0}b",
        ] {
            assert_eq!(
                validate_tab_name(bad),
                Err(TabNameError::Invalid),
                "{bad:?}"
            );
        }
        assert_eq!(
            validate_tab_name("Bureau \u{e9}t\u{e9}"),
            Ok(Some("Bureau \u{e9}t\u{e9}".to_owned()))
        );
    }

    #[test]
    fn the_prefill_offers_only_what_would_be_accepted() {
        assert_eq!(prefill_tab_name(Some(" Acme ")), "Acme");
        assert_eq!(prefill_tab_name(Some("a\u{200B}b")), "");
        assert_eq!(prefill_tab_name(Some(&"a".repeat(61))), "");
        assert_eq!(prefill_tab_name(None), "");
    }

    #[test]
    fn a_stored_name_is_made_safe_to_draw_rather_than_refused() {
        assert_eq!(clean_tab_name(Some("  Acme ")), Some("Acme".to_owned()));
        assert_eq!(clean_tab_name(Some("  ")), None);
        assert_eq!(clean_tab_name(None), None);
        assert_eq!(
            clean_tab_name(Some("a\u{200B}b")),
            Some("a\\u{200B}b".to_owned()),
            "written out, never drawn invisible"
        );
        let long = clean_tab_name(Some(&"a".repeat(200))).expect("cut");
        assert_eq!(long, format!("{}...", "a".repeat(MAX_TAB_NAME_UNITS)));
        // An escape is never cut in two.
        let cut = clean_tab_name(Some(&format!("{}\u{200B}tail", "a".repeat(58)))).expect("cut");
        assert_eq!(cut, format!("{}...", "a".repeat(58)));
    }
}
