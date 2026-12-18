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

//! Tool packs against the C# tests' cases (`ToolPackPolicyTests`, the pack rules of
//! `ToolAvailabilityTests`): which values of the machine policy forbid a pack, which packs a
//! list leaves on, how the list is edited and kept, and a settings file that lies about it.

use std::cell::RefCell;
use std::collections::BTreeMap;

use heimdall_core::settings::Settings;
use heimdall_core::tool_packs::{
    DEFAULT_DISABLED_PACKS, MAX_DISABLED_PACK_ENTRIES, MAX_PACK_NAME_LEN, POLICY_FORBIDDEN_VALUE,
    POLICY_KEY_PATH, PackPolicy, PackState, ToolPack, default_disabled, enabled_packs, lists_pack,
    pack_state, read_disabled, with_pack_state,
};

fn names(list: &[&str]) -> Vec<String> {
    list.iter().map(|name| (*name).to_owned()).collect()
}

/// A fake registry: the values it holds, by name.
fn registry(values: &[(&str, u32)]) -> impl Fn(&str) -> Option<u32> {
    let held: BTreeMap<String, u32> = values
        .iter()
        .map(|(name, value)| ((*name).to_owned(), *value))
        .collect();
    move |name| held.get(name).copied()
}

#[test]
fn the_persisted_names_and_the_policy_value_names_are_the_csharp_ones() {
    assert_eq!(POLICY_KEY_PATH, r"Software\Policies\Heimdall");
    let named: Vec<_> = ToolPack::ALL
        .iter()
        .map(|pack| (pack.name(), pack.policy_value_name()))
        .collect();
    assert_eq!(
        named,
        [
            ("Core", None),
            ("Essentials", Some("ToolPackEssentials")),
            ("NetworkDiagnostics", Some("ToolPackNetworkDiagnostics")),
            ("Administration", Some("ToolPackAdministration")),
            ("Audit", Some("ToolPackAudit")),
        ]
    );
    // The value name is the prefix and the member name, as the C# composes it.
    for pack in ToolPack::OPTIONAL {
        assert_eq!(
            pack.policy_value_name(),
            Some(format!("ToolPack{}", pack.name()).as_str())
        );
    }
}

#[test]
fn a_settings_entry_names_an_optional_pack_whatever_its_case_and_padding() {
    assert_eq!(ToolPack::parse_optional("Audit"), Some(ToolPack::Audit));
    assert_eq!(ToolPack::parse_optional("  aUdIt\t"), Some(ToolPack::Audit));
    assert_eq!(
        ToolPack::parse_optional("networkdiagnostics"),
        Some(ToolPack::NetworkDiagnostics)
    );
}

#[test]
fn core_numbers_unknown_names_and_hostile_text_are_no_pack() {
    for entry in [
        "Core",
        "core",
        "",
        "   ",
        "0",
        "1",
        "Recipes",
        "Audit,Essentials",
        "Au dit",
        "Audit\0",
        "\u{202E}tidua",
        "Aud\u{200B}it",
        "Audit\u{FF0E}",
    ] {
        assert_eq!(ToolPack::parse_optional(entry), None, "{entry:?}");
    }
    // Far over any name: dropped without being scanned or compared at length.
    let huge = "A".repeat(10 * 1024 * 1024);
    assert_eq!(ToolPack::parse_optional(&huge), None);
    let just_over = format!("Audit{}", " ".repeat(MAX_PACK_NAME_LEN));
    assert_eq!(
        ToolPack::parse_optional(&just_over),
        None,
        "padding past the cap is no name"
    );
}

#[test]
fn only_a_zero_forbids_a_pack_and_core_is_never_asked() {
    assert_eq!(POLICY_FORBIDDEN_VALUE, 0);
    let policy = PackPolicy::from_reader(registry(&[
        ("ToolPackAudit", 0),
        ("ToolPackAdministration", 1),
        ("ToolPackEssentials", 2),
        ("ToolPackNetworkDiagnostics", u32::MAX),
        ("ToolPackCore", 0),
    ]));
    assert!(policy.forbids(ToolPack::Audit));
    assert!(
        !policy.forbids(ToolPack::Administration),
        "1 leaves it free"
    );
    assert!(
        !policy.forbids(ToolPack::Essentials),
        "2 is reserved, no policy today"
    );
    assert!(
        !policy.forbids(ToolPack::NetworkDiagnostics),
        "a typo never removes tools"
    );
    assert!(
        !policy.forbids(ToolPack::Core),
        "whatever the registry holds"
    );
}

#[test]
fn an_absent_or_unreadable_value_is_no_policy() {
    assert_eq!(PackPolicy::from_reader(|_| None), PackPolicy::none());
    assert_eq!(PackPolicy::from_reader(registry(&[])), PackPolicy::none());
}

#[test]
fn the_reader_is_asked_for_each_optional_pack_by_its_value_name_and_for_nothing_else() {
    let asked = RefCell::new(Vec::new());
    let _ = PackPolicy::from_reader(|name| {
        asked.borrow_mut().push(name.to_owned());
        None
    });
    assert_eq!(
        asked.into_inner(),
        [
            "ToolPackEssentials",
            "ToolPackNetworkDiagnostics",
            "ToolPackAdministration",
            "ToolPackAudit"
        ]
    );
}

#[test]
fn a_policy_built_by_hand_never_forbids_core() {
    let policy = PackPolicy::forbidding([ToolPack::Core, ToolPack::Audit]);
    assert!(policy.forbids(ToolPack::Audit));
    assert!(!policy.forbids(ToolPack::Core));
}

#[test]
fn the_packs_a_list_leaves_on_have_the_policy_over_the_users_choice() {
    let none = PackPolicy::none();
    let on = enabled_packs(&names(&["Audit"]), &none);
    assert!(on.contains(&ToolPack::Core));
    assert!(on.contains(&ToolPack::Essentials));
    assert!(!on.contains(&ToolPack::Audit));

    let policy = PackPolicy::forbidding([ToolPack::Essentials]);
    let on = enabled_packs(&[], &policy);
    assert!(
        !on.contains(&ToolPack::Essentials),
        "forbidden, listed or not"
    );
    assert!(on.contains(&ToolPack::Audit));
    assert!(on.contains(&ToolPack::Core), "no policy removes the core");
}

#[test]
fn a_hand_edited_list_cannot_remove_core_or_name_a_number() {
    let on = enabled_packs(
        &names(&["Core", "0", "4", "Recipes", "garbage"]),
        &PackPolicy::none(),
    );
    assert_eq!(on.len(), ToolPack::ALL.len(), "every pack stays on");
}

#[test]
fn the_state_of_a_pack_says_who_turned_it_off() {
    let list = names(&["audit"]);
    let policy = PackPolicy::forbidding([ToolPack::Administration]);
    assert_eq!(
        pack_state(ToolPack::Audit, &list, &policy),
        PackState::DisabledByUser
    );
    assert_eq!(
        pack_state(ToolPack::Administration, &list, &policy),
        PackState::ForbiddenByPolicy
    );
    // Both: the policy is what the user sees, as the C#.
    let both = names(&["Administration"]);
    assert_eq!(
        pack_state(ToolPack::Administration, &both, &policy),
        PackState::ForbiddenByPolicy
    );
    assert_eq!(
        pack_state(ToolPack::Essentials, &list, &policy),
        PackState::Available
    );
    assert_eq!(
        pack_state(ToolPack::Core, &names(&["Core"]), &policy),
        PackState::Available
    );
}

#[test]
fn a_list_longer_than_the_cap_is_read_up_to_the_cap_only() {
    let mut list = vec!["junk".to_owned(); MAX_DISABLED_PACK_ENTRIES];
    list.push("Audit".to_owned());
    assert!(
        !lists_pack(&list, ToolPack::Audit),
        "past the cap, not read"
    );
    assert!(
        enabled_packs(&list, &PackPolicy::none()).contains(&ToolPack::Audit),
        "so it is on"
    );
}

#[test]
fn switching_a_pack_edits_only_its_own_entry() {
    let list = names(&["Future", "Audit", "AUDIT", "Other"]);
    assert_eq!(
        with_pack_state(&list, ToolPack::Audit, true),
        names(&["Future", "Other"]),
        "every spelling goes, unknown entries stay in place"
    );
    assert_eq!(
        with_pack_state(&list, ToolPack::Audit, false),
        list,
        "already off: nothing added"
    );
    assert_eq!(
        with_pack_state(&names(&["Future"]), ToolPack::Essentials, false),
        names(&["Future", "Essentials"])
    );
    assert_eq!(
        with_pack_state(&list, ToolPack::Core, false),
        list,
        "the core has no switch"
    );
    assert_eq!(
        with_pack_state(&names(&["Core"]), ToolPack::Core, true),
        names(&["Core"])
    );
}

#[test]
fn reading_a_list_drops_blank_and_oversize_entries_and_caps_the_rest() {
    let mut raw = vec![
        "  Audit  ".to_owned(),
        String::new(),
        "   ".to_owned(),
        "x".repeat(MAX_PACK_NAME_LEN + 1),
    ];
    raw.extend((0..10 * MAX_DISABLED_PACK_ENTRIES).map(|n| format!("n{n}")));
    let read = read_disabled(raw);
    assert_eq!(read.first().map(String::as_str), Some("Audit"));
    assert_eq!(read.len(), MAX_DISABLED_PACK_ENTRIES);
    assert!(read.iter().all(|entry| entry.len() <= MAX_PACK_NAME_LEN));
}

#[test]
fn a_fresh_install_starts_with_the_audit_pack_off_and_nothing_else() {
    assert_eq!(DEFAULT_DISABLED_PACKS, ["Audit"]);
    assert_eq!(default_disabled(), names(&["Audit"]));
    assert_eq!(Settings::default().disabled_tool_packs, names(&["Audit"]));
}

fn settings_path(dir: &tempfile::TempDir) -> std::path::PathBuf {
    dir.path().join("settings.toml")
}

#[test]
fn the_list_is_kept_across_runs_and_an_empty_list_stays_empty() {
    let dir = tempfile::tempdir().expect("dir");
    let path = settings_path(&dir);
    let mut settings = Settings {
        disabled_tool_packs: names(&["Essentials", "Future"]),
        ..Settings::default()
    };
    settings.save(&path).expect("saved");
    assert_eq!(
        Settings::load(&path).expect("read").disabled_tool_packs,
        names(&["Essentials", "Future"])
    );
    settings.disabled_tool_packs = Vec::new();
    settings.save(&path).expect("saved");
    assert!(
        Settings::load(&path)
            .expect("read")
            .disabled_tool_packs
            .is_empty(),
        "the user turned the audit pack on: it is not turned off again"
    );
}

#[test]
fn a_settings_file_from_before_packs_keeps_every_pack_on() {
    let dir = tempfile::tempdir().expect("dir");
    let path = settings_path(&dir);
    std::fs::write(&path, "version = 1\n").expect("written");
    let read = Settings::load(&path).expect("read");
    assert!(
        read.disabled_tool_packs.is_empty(),
        "an install that predates packs keeps its tools, as the C#"
    );
}

#[test]
fn a_hostile_settings_file_is_read_capped_and_never_panics() {
    let dir = tempfile::tempdir().expect("dir");
    let path = settings_path(&dir);
    let entries: Vec<String> = (0..5000).map(|n| format!("\"junk{n}\"")).collect();
    let long = "z".repeat(1_000_000);
    std::fs::write(
        &path,
        format!(
            "version = 1\n[tool_packs]\ndisabled = [{}, \"{long}\", \"\", \"Audit\"]\n",
            entries.join(", ")
        ),
    )
    .expect("written");
    let read = Settings::load(&path).expect("read");
    assert_eq!(read.disabled_tool_packs.len(), MAX_DISABLED_PACK_ENTRIES);
    assert!(
        read.disabled_tool_packs
            .iter()
            .all(|entry| entry.len() <= MAX_PACK_NAME_LEN)
    );

    // Not a list at all: the file is refused, not half read.
    std::fs::write(&path, "version = 1\n[tool_packs]\ndisabled = 7\n").expect("written");
    assert!(Settings::load(&path).is_err());
}

#[test]
fn the_list_is_never_exported_and_a_reset_puts_the_default_back() {
    let mut settings = Settings {
        disabled_tool_packs: names(&["Essentials"]),
        ..Settings::default()
    };
    let (exported, _) = settings.export(None, true);
    assert!(!exported.contains("tool_packs"), "{exported}");
    assert!(!exported.contains("Essentials"), "{exported}");
    settings.reset_all();
    assert_eq!(settings.disabled_tool_packs, default_disabled());
}
