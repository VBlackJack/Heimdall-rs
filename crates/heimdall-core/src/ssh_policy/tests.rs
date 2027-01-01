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

use super::*;
use crate::profile::{SshGateway, SshProfile};

const STRICT: PolicyChoice = PolicyChoice::Known(CryptoPolicy::StrictModern);
const OLD: PolicyChoice = PolicyChoice::Known(CryptoPolicy::Legacy);

fn id(name: &str) -> ProfileId {
    ProfileId::new(name)
}

/// A folder with a saved profile file holding the gateway `g`.
fn setup() -> (tempfile::TempDir, ProfileStore) {
    let dir = tempfile::tempdir().expect("dir");
    let mut profiles = ProfileStore::open(dir.path().join("profiles.toml")).expect("open");
    profiles
        .apply(|store| {
            let gateway: SshGateway =
                toml::from_str("id = \"g\"\nname = \"g\"\nhost = \"g\"\nport = 22\n")
                    .expect("gateway");
            store.merge_gateways([gateway]);
        })
        .expect("save");
    (dir, profiles)
}

fn strict() -> SshPolicy {
    let mut policy = SshPolicy::default();
    policy.set_global(Some(STRICT));
    policy
}

fn profile_text(profiles: &ProfileStore) -> String {
    fs::read_to_string(profiles.path()).expect("profiles")
}

fn marked_on_disk(profiles: &ProfileStore) -> bool {
    profile_text(profiles).contains("ssh_policy_file = true")
}

fn reopen(profiles: &ProfileStore) -> (ProfileStore, SshPolicyStore) {
    let mut profiles = ProfileStore::open(profiles.path()).expect("profiles");
    let policy = SshPolicyStore::open(&mut profiles);
    (profiles, policy)
}

/// A policy file with `text`, the marker set or not.
fn with_file(text: &str, marker: bool) -> (tempfile::TempDir, ProfileStore, SshPolicyStore) {
    let (dir, mut profiles) = setup();
    mark(&mut profiles, marker).expect("mark");
    fs::write(dir.path().join(SSH_POLICY_FILE_NAME), text).expect("policy");
    let policy = SshPolicyStore::open(&mut profiles);
    (dir, profiles, policy)
}

fn crash() -> io::Result<()> {
    Err(io::Error::other("injected"))
}

#[test]
fn nothing_is_the_default_and_leaves_the_profile_file_as_it_was() {
    let (_dir, mut profiles) = setup();
    let before = profile_text(&profiles);
    let mut store = SshPolicyStore::open(&mut profiles);
    assert_eq!(store.state(), PolicyState::Default);
    assert_eq!(store.resolve(&id("g")), Ok(CryptoPolicy::Standard));
    let mut policy = SshPolicy::default();
    policy.set_global(Some(PolicyChoice::Known(CryptoPolicy::Standard)));
    policy.set_confirm_agent_signing(false);
    store.save(policy, &mut profiles).expect("save");
    assert!(!store.path().exists());
    assert_eq!(profile_text(&profiles), before);
}

#[test]
fn a_saved_policy_is_read_back_and_going_back_removes_marker_then_file() {
    let (_dir, mut profiles) = setup();
    let before = profile_text(&profiles);
    let mut store = SshPolicyStore::open(&mut profiles);
    let mut policy = strict();
    policy.set_own(&id("g"), Some(OLD));
    policy.set_variables(&id("g"), vec!["A=1".to_owned()]);
    policy.set_confirm_agent_signing(true);
    let path = store.path().to_owned();
    let marker = profiles.path().to_owned();
    store
        .save_between(policy.clone(), &mut profiles, || {
            assert!(path.exists(), "the policy is written first");
            assert!(!fs::read_to_string(&marker)?.contains("ssh_policy_file"));
            Ok(())
        })
        .expect("save");
    assert!(marked_on_disk(&profiles));
    let (mut profiles, mut store) = reopen(&profiles);
    assert_eq!(store.state(), PolicyState::Loaded(&policy));
    assert_eq!(store.resolve(&id("g")), Ok(CryptoPolicy::Legacy));
    assert_eq!(store.resolve(&id("x")), Ok(CryptoPolicy::StrictModern));
    store
        .save_between(SshPolicy::default(), &mut profiles, || {
            assert!(path.exists(), "the marker is removed first");
            assert!(!fs::read_to_string(&marker)?.contains("ssh_policy_file"));
            Ok(())
        })
        .expect("back");
    assert!(!path.exists());
    assert_eq!(profile_text(&profiles), before);
}

#[test]
fn a_marker_without_file_refuses_until_a_reset() {
    let (_dir, mut profiles) = setup();
    mark(&mut profiles, true).expect("mark");
    let mut store = SshPolicyStore::open(&mut profiles);
    assert_eq!(store.state(), PolicyState::Unusable(Unusable::Missing));
    assert_eq!(
        store.resolve(&id("g")),
        Err(Refusal::File(Unusable::Missing))
    );
    assert!(matches!(
        store.save(strict(), &mut profiles),
        Err(SshPolicyError::Unusable(Unusable::Missing))
    ));
    store.reset(&mut profiles).expect("reset");
    assert_eq!(store.state(), PolicyState::Default);
    assert!(!marked_on_disk(&profiles));
}

#[test]
fn a_file_without_marker_is_honoured_and_the_next_save_marks() {
    let (_dir, mut profiles, store) = with_file("version = 1\nglobal = \"strict-modern\"\n", false);
    assert_eq!(store.resolve(&id("g")), Ok(CryptoPolicy::StrictModern));
    assert!(store.unmarked());
    assert!(!marked_on_disk(&profiles), "nothing is written at open");
    profiles.apply(|_| ()).expect("any save of the profiles");
    assert!(marked_on_disk(&profiles));
    assert!(store.unmarked(), "kept for the start message");
    assert!(!reopen(&profiles).1.unmarked());
}

#[test]
fn a_file_that_cannot_be_used_refuses_and_is_left_as_it_is() {
    let cases = [
        ("", Unusable::Damaged),
        ("version = ", Unusable::Damaged),
        ("global = \"legacy\"\n", Unusable::Damaged),
        ("version = 0\n", Unusable::Damaged),
        ("version = 1\nother = true\n", Unusable::Damaged),
        ("version = 1\npolicy = 3\n", Unusable::Damaged),
        ("version = 1\nvariables = 3\n", Unusable::Damaged),
        ("version = 2\nother = true\n", Unusable::NewerVersion(2)),
    ];
    for (text, reason) in cases {
        for marker in [true, false] {
            let (_dir, mut profiles, mut store) = with_file(text, marker);
            assert_eq!(store.state(), PolicyState::Unusable(reason), "{text:?}");
            assert_eq!(store.resolve(&id("g")), Err(Refusal::File(reason)));
            assert!(store.save(strict(), &mut profiles).is_err());
            assert!(store.save(SshPolicy::default(), &mut profiles).is_err());
            assert_eq!(fs::read_to_string(store.path()).expect("kept"), text);
        }
    }
}

#[test]
fn a_file_that_cannot_be_read_refuses_and_cannot_be_reset() {
    let (dir, mut profiles) = setup();
    fs::create_dir(dir.path().join(SSH_POLICY_FILE_NAME)).expect("a folder in its place");
    let mut store = SshPolicyStore::open(&mut profiles);
    assert!(matches!(
        store.state(),
        PolicyState::Unusable(Unusable::Unreadable(_))
    ));
    assert!(store.reset(&mut profiles).is_err());
    assert!(store.path().exists());
}

#[test]
fn an_unreadable_value_refuses_its_owner_only_and_is_written_back() {
    let (_dir, mut profiles, mut store) = with_file(
        "version = 1\n[policy]\ng = \"future\"\nh = 7\ni = \"legacy\"\n",
        true,
    );
    assert_eq!(store.resolve(&id("g")), Err(Refusal::Own));
    assert_eq!(store.resolve(&id("h")), Err(Refusal::Own));
    assert_eq!(store.resolve(&id("i")), Ok(CryptoPolicy::Legacy));
    assert_eq!(store.resolve(&id("x")), Ok(CryptoPolicy::Standard));
    let policy = store.policy().expect("usable").clone();
    store.save(policy.clone(), &mut profiles).expect("save");
    assert_eq!(reopen(&profiles).1.state(), PolicyState::Loaded(&policy));
}

#[test]
fn an_unreadable_global_value_refuses_every_owner_without_its_own() {
    for global in ["\"future\"", "4", "{ level = 1 }"] {
        let text = format!("version = 1\nglobal = {global}\n[policy]\ng = \"legacy\"\n");
        let (_dir, mut profiles, mut store) = with_file(&text, true);
        assert_eq!(store.resolve(&id("g")), Ok(CryptoPolicy::Legacy));
        assert_eq!(store.resolve(&id("x")), Err(Refusal::Global));
        let policy = store.policy().expect("usable").clone();
        store.save(policy.clone(), &mut profiles).expect("save");
        assert_eq!(reopen(&profiles).1.state(), PolicyState::Loaded(&policy));
    }
}

#[test]
fn a_confirmation_that_is_not_a_boolean_is_on_and_reported() {
    let (_dir, _profiles, store) = with_file("version = 1\nconfirm_agent_signing = \"no\"\n", true);
    let policy = store.policy().expect("usable");
    assert!(policy.confirm_agent_signing());
    assert!(policy.confirm_agent_signing_unreadable());
}

#[test]
fn a_crash_after_the_policy_leaves_it_in_force_without_marker() {
    let (_dir, mut profiles) = setup();
    let mut store = SshPolicyStore::open(&mut profiles);
    assert!(store.save_between(strict(), &mut profiles, crash).is_err());
    assert!(!marked_on_disk(&profiles));
    let (_, store) = reopen(&profiles);
    assert_eq!(store.resolve(&id("g")), Ok(CryptoPolicy::StrictModern));
}

#[test]
fn a_crash_after_the_marker_is_removed_keeps_the_policy() {
    let (_dir, mut profiles) = setup();
    let mut store = SshPolicyStore::open(&mut profiles);
    store.save(strict(), &mut profiles).expect("save");
    assert!(
        store
            .save_between(SshPolicy::default(), &mut profiles, crash)
            .is_err()
    );
    assert!(!marked_on_disk(&profiles));
    let (_, store) = reopen(&profiles);
    assert_eq!(store.resolve(&id("g")), Ok(CryptoPolicy::StrictModern));
}

#[test]
fn a_reset_copies_first_and_a_crash_in_it_still_refuses() {
    let (dir, mut profiles, mut store) = with_file("version = 9\n", true);
    let earlier = dir.path().join("ssh-policy.unreadable.toml");
    fs::write(&earlier, "earlier").expect("an earlier copy");
    let copy = dir.path().join("ssh-policy.unreadable-2.toml");
    assert!(store.reset_between(&mut profiles, crash).is_err());
    assert_eq!(fs::read_to_string(&earlier).expect("kept"), "earlier");
    assert_eq!(fs::read_to_string(&copy).expect("copy"), "version = 9\n");
    assert!(!marked_on_disk(&profiles));
    let (mut profiles, mut store) = reopen(&profiles);
    assert_eq!(
        store.state(),
        PolicyState::Unusable(Unusable::NewerVersion(9))
    );
    store.reset(&mut profiles).expect("reset");
    assert_eq!(store.state(), PolicyState::Default);
    assert!(!store.path().exists());
    assert!(!store.path().with_extension("toml.bak").exists());
}

#[test]
fn a_reset_that_cannot_copy_changes_nothing() {
    let (dir, mut profiles, mut store) = with_file("version = 9\n", true);
    for number in 1..=crate::set_aside::COPIES_MAX {
        let suffix = if number == 1 {
            String::new()
        } else {
            format!("-{number}")
        };
        let taken = format!("ssh-policy.unreadable{suffix}.toml");
        fs::write(dir.path().join(taken), "taken").expect("taken");
    }
    assert!(store.reset(&mut profiles).is_err());
    assert!(store.path().exists());
    assert!(marked_on_disk(&profiles));
}

#[test]
fn a_read_only_file_is_neither_written_nor_removed() {
    let text = "version = 1\nglobal = \"legacy\"\n";
    let (_dir, mut profiles, mut store) = with_file(text, true);
    let original = fs::metadata(store.path()).expect("metadata").permissions();
    let mut read_only = original.clone();
    read_only.set_readonly(true);
    fs::set_permissions(store.path(), read_only).expect("read only");
    for policy in [strict(), SshPolicy::default()] {
        assert!(matches!(
            store.save(policy, &mut profiles),
            Err(SshPolicyError::ReadOnly)
        ));
    }
    assert!(matches!(
        store.reset(&mut profiles),
        Err(SshPolicyError::ReadOnly)
    ));
    assert!(marked_on_disk(&profiles));
    assert_eq!(fs::read_to_string(store.path()).expect("kept"), text);
    fs::set_permissions(store.path(), original).expect("writable again");
}

#[test]
fn a_file_changed_or_created_outside_is_left_as_it_is() {
    let (_dir, mut profiles) = setup();
    let mut store = SshPolicyStore::open(&mut profiles);
    let outside = "version = 1\nglobal = \"legacy\"\n";
    fs::write(store.path(), outside).expect("created outside");
    for policy in [strict(), SshPolicy::default()] {
        assert!(matches!(
            store.save(policy, &mut profiles),
            Err(SshPolicyError::ChangedOutside)
        ));
    }
    assert_eq!(fs::read_to_string(store.path()).expect("kept"), outside);
}

/// A policy holding something for the gateway `g`, saved.
fn saved_for_gateway(profiles: &mut ProfileStore) -> (SshPolicyStore, SshPolicy) {
    let mut store = SshPolicyStore::open(profiles);
    let mut policy = strict();
    policy.set_own(&id("g"), Some(OLD));
    policy.set_variables(&id("g"), vec!["A=1".to_owned()]);
    store.save(policy.clone(), profiles).expect("save");
    (store, policy)
}

fn delete_gateway(profiles: &mut ProfileStore, store: &mut SshPolicyStore) {
    let gone = [id("g")];
    store
        .change_profiles(profiles, ProfileChange::Delete(&gone), |profiles| {
            profiles.remove_gateway(&gone[0])
        })
        .expect("deleted")
        .value
        .expect("was there");
}

#[test]
fn a_deletion_saves_the_profiles_before_it_removes_the_entries() {
    let (_dir, mut profiles) = setup();
    let (mut store, before) = saved_for_gateway(&mut profiles);
    let gone = [id("g")];
    let failed = store.change_between(
        &mut profiles,
        ProfileChange::Delete(&gone),
        |profiles| profiles.remove_gateway(&gone[0]),
        crash,
    );
    let followed = failed.expect("the profiles are saved");
    assert!(
        followed.value.is_some(),
        "the caller keeps what was removed"
    );
    assert!(matches!(
        followed.warning,
        Some(SshPolicyError::ProfilesSaved(_))
    ));
    let (mut profiles, mut store) = reopen(&profiles);
    assert!(profiles.gateways().is_empty());
    assert_eq!(store.state(), PolicyState::Loaded(&before));
    assert_eq!(before.orphans(&profiles), vec![id("g")]);
    store
        .change_profiles(&mut profiles, ProfileChange::Delete(&gone), |_| ())
        .expect("again");
    assert_eq!(reopen(&profiles).1.state(), PolicyState::Loaded(&strict()));
}

#[test]
fn a_created_imported_copied_or_renamed_identifier_is_followed() {
    let (_dir, mut profiles) = setup();
    let (mut store, before) = saved_for_gateway(&mut profiles);
    let (g, h, i) = (id("g"), id("h"), id("i"));
    let copy = ProfileChange::Duplicate { from: &g, to: &h };
    store
        .change_profiles(&mut profiles, copy, |_| ())
        .expect("copy");
    let rename = ProfileChange::Rename { from: &h, to: &i };
    store
        .change_profiles(&mut profiles, rename, |_| ())
        .expect("rename");
    let policy = store.policy().expect("usable");
    assert_eq!(policy.own(&i), before.own(&g));
    assert_eq!(policy.variables(&i), before.variables(&g));
    assert_eq!(policy.own(&h), None);
    for change in [
        ProfileChange::Import(std::slice::from_ref(&i)),
        ProfileChange::Create(std::slice::from_ref(&g)),
    ] {
        store
            .change_profiles(&mut profiles, change, |_| ())
            .expect("admitted");
    }
    assert_eq!(reopen(&profiles).1.state(), PolicyState::Loaded(&strict()));
}

#[test]
fn a_recovered_store_prunes_nothing_and_still_deletes() {
    let (_dir, mut profiles) = setup();
    let (_, before) = saved_for_gateway(&mut profiles);
    // A second save, so the copy holds the marker and the gateway.
    profiles.apply(|_| ()).expect("save");
    fs::write(profiles.path(), "\0\0").expect("damaged");
    let (mut profiles, mut store) = reopen(&profiles);
    assert!(profiles.recovered_from_backup());
    assert_eq!(store.state(), PolicyState::Loaded(&before));
    delete_gateway(&mut profiles, &mut store);
    assert_eq!(reopen(&profiles).1.state(), PolicyState::Loaded(&strict()));
}

#[test]
fn a_new_identifier_keeps_only_what_is_strict_or_unreadable() {
    let unreadable = PolicyChoice::Unreadable(Value::Integer(1));
    for (choice, kept) in [
        (STRICT, true),
        (unreadable, true),
        (OLD, false),
        (PolicyChoice::Known(CryptoPolicy::Standard), false),
    ] {
        let mut policy = SshPolicy::default();
        policy.set_own(&id("g"), Some(choice.clone()));
        policy.set_variables(&id("g"), vec!["A=1".to_owned()]);
        policy.admit(&id("g"));
        assert_eq!(policy.own(&id("g")), kept.then_some(&choice));
        assert_eq!(policy.variables(&id("g")), Ok(&[][..]));
    }
}

#[test]
fn a_bad_variable_list_refuses_its_profile_only_and_is_written_back() {
    let text = "version = 1\n[variables]\ng = \"A=1\"\nh = [\"B=2\"]\n";
    let (_dir, mut profiles, mut store) = with_file(text, true);
    assert_eq!(store.resolve(&id("g")), Err(Refusal::Variables));
    assert_eq!(store.resolve(&id("h")), Ok(CryptoPolicy::Standard));
    let policy = store.policy().expect("usable").clone();
    store.save(policy.clone(), &mut profiles).expect("save");
    assert_eq!(reopen(&profiles).1.state(), PolicyState::Loaded(&policy));
}

#[test]
fn a_file_over_the_limit_is_neither_read_nor_written() {
    let text = format!("version = 1\n#{}\n", "x".repeat(MAX_FILE_BYTES));
    let (_dir, _profiles, store) = with_file(&text, true);
    assert_eq!(store.state(), PolicyState::Unusable(Unusable::TooLarge));
    let (_dir, mut profiles) = setup();
    let mut store = SshPolicyStore::open(&mut profiles);
    let mut policy = SshPolicy::default();
    policy.set_variables(&id("g"), vec!["x".repeat(MAX_FILE_BYTES)]);
    assert!(store.save(policy, &mut profiles).is_err());
    assert!(!store.path().exists());
}

#[test]
fn a_refresh_sees_what_another_instance_did() {
    let (_dir, mut profiles) = setup();
    let (mut other_profiles, mut other) = reopen(&profiles);
    let mut store = SshPolicyStore::open(&mut profiles);
    store.save(strict(), &mut profiles).expect("save");
    assert_eq!(other.resolve(&id("g")), Ok(CryptoPolicy::Standard));
    other.refresh(&mut other_profiles);
    assert_eq!(other.resolve(&id("g")), Ok(CryptoPolicy::StrictModern));
    store.reset(&mut profiles).expect("reset");
    other.refresh(&mut other_profiles);
    assert_eq!(other.state(), PolicyState::Default);
    store.save(strict(), &mut profiles).expect("save");
    fs::remove_file(store.path()).expect("removed outside");
    other.refresh(&mut other_profiles);
    assert_eq!(other.state(), PolicyState::Unusable(Unusable::Missing));
}

#[test]
fn a_stale_instance_neither_overwrites_nor_resets() {
    let (_dir, mut profiles) = setup();
    let (mut stale_profiles, mut stale) = reopen(&profiles);
    let mut store = SshPolicyStore::open(&mut profiles);
    store.save(strict(), &mut profiles).expect("save");
    assert!(matches!(
        stale.save(SshPolicy::default(), &mut stale_profiles),
        Err(SshPolicyError::ChangedOutside)
    ));
    assert!(matches!(
        stale.reset(&mut stale_profiles),
        Err(SshPolicyError::ChangedOutside)
    ));
    assert_eq!(stale.state(), PolicyState::Loaded(&strict()));
    assert!(store.path().exists());
    // Asked again, its profile file is still the old one: read again, nothing reset.
    stale_profiles.set_ssh_policy_file(false);
    assert!(matches!(
        stale.reset(&mut stale_profiles),
        Err(SshPolicyError::NotReset(StoreError::ChangedOutside { .. }))
    ));
    assert!(store.path().exists());
    assert!(marked_on_disk(&profiles));
    stale.reset(&mut stale_profiles).expect("then it resets");
    assert!(!store.path().exists());
    assert!(!marked_on_disk(&stale_profiles));
}

#[test]
fn a_file_changed_before_a_reset_is_read_again_and_kept() {
    let (_dir, mut profiles, mut store) = with_file("version = 9\n", true);
    let healthy = "version = 1\nglobal = \"strict-modern\"\n";
    fs::write(store.path(), healthy).expect("repaired outside");
    assert!(matches!(
        store.reset(&mut profiles),
        Err(SshPolicyError::ChangedOutside)
    ));
    assert_eq!(fs::read_to_string(store.path()).expect("kept"), healthy);
    assert_eq!(store.resolve(&id("g")), Ok(CryptoPolicy::StrictModern));
    assert!(marked_on_disk(&profiles));
}

#[test]
fn a_marker_that_cannot_be_written_is_said() {
    let (_dir, mut profiles) = setup();
    let mut store = SshPolicyStore::open(&mut profiles);
    let original = fs::metadata(profiles.path())
        .expect("metadata")
        .permissions();
    let mut read_only = original.clone();
    read_only.set_readonly(true);
    fs::set_permissions(profiles.path(), read_only.clone()).expect("read only");
    assert!(matches!(
        store.save(strict(), &mut profiles),
        Err(SshPolicyError::NotMarked(_))
    ));
    assert_eq!(store.resolve(&id("g")), Ok(CryptoPolicy::StrictModern));
    fs::set_permissions(profiles.path(), original.clone()).expect("writable");
    store.save(strict(), &mut profiles).expect("marked");
    fs::set_permissions(profiles.path(), read_only).expect("read only");
    assert!(matches!(
        store.reset(&mut profiles),
        Err(SshPolicyError::NotReset(_))
    ));
    assert!(store.path().exists());
    fs::set_permissions(profiles.path(), original).expect("writable");
}

#[test]
fn debug_holds_counts_only() {
    let (_dir, mut profiles) = setup();
    let mut store = SshPolicyStore::open(&mut profiles);
    let mut policy = SshPolicy::default();
    policy.set_global(Some(PolicyChoice::Unreadable(Value::from("secret-global"))));
    policy.set_own(&id("secret-owner"), Some(STRICT));
    policy.set_variables(&id("secret-owner"), vec!["SECRET_NAME=secret".to_owned()]);
    store.save(policy, &mut profiles).expect("save");
    let shown = format!("{store:?} {:?}", store.state()).to_lowercase();
    assert!(!shown.contains("secret"), "{shown}");
}

#[test]
fn a_save_never_brings_back_a_file_removed_since() {
    let (_dir, mut profiles) = setup();
    let mut store = SshPolicyStore::open(&mut profiles);
    let mut policy = strict();
    policy.set_own(&id("g"), Some(OLD));
    store.save(policy.clone(), &mut profiles).expect("save");
    let (mut other_profiles, mut other) = reopen(&profiles);
    other.reset(&mut other_profiles).expect("reset elsewhere");
    for again in [policy, SshPolicy::default()] {
        assert!(matches!(
            store.save(again, &mut profiles),
            Err(SshPolicyError::ChangedOutside)
        ));
    }
    assert!(!store.path().exists());
}

#[test]
fn a_failed_reset_reads_the_profiles_again_only_when_they_changed_and_can_be_read() {
    let (_dir, mut profiles) = setup();
    let (mut store, _) = saved_for_gateway(&mut profiles);
    profiles.apply(|_| ()).expect("a second save, for the copy");
    fs::write(profiles.path(), "\0\0").expect("damaged");
    assert!(matches!(
        store.reset(&mut profiles),
        Err(SshPolicyError::NotReset(StoreError::ChangedOutside { .. }))
    ));
    assert!(!profiles.recovered_from_backup(), "not read from the copy");
    fs::remove_file(profiles.path()).expect("removed");
    profiles.reload().expect("left as it is");
    assert_eq!(profiles.gateways().len(), 1);
}

#[test]
fn a_change_under_an_unusable_policy_saves_the_profiles_and_says_so() {
    let (_dir, mut profiles, mut store) = with_file("version = 9\n", true);
    let (g, h) = (id("g"), id("h"));
    let outcome = store.change_profiles(
        &mut profiles,
        ProfileChange::Duplicate { from: &g, to: &h },
        |profiles| profiles.remove_gateway(&g),
    );
    let followed = outcome.expect("the profiles are saved");
    assert!(matches!(
        followed.warning,
        Some(SshPolicyError::ProfilesSavedPolicyUnusable(
            Unusable::NewerVersion(9)
        ))
    ));
    assert!(reopen(&profiles).0.gateways().is_empty());
    assert_eq!(
        fs::read_to_string(store.path()).expect("kept"),
        "version = 9\n"
    );
}

#[test]
fn a_rename_to_the_same_identifier_changes_nothing() {
    let (_dir, mut profiles) = setup();
    let (mut store, before) = saved_for_gateway(&mut profiles);
    let g = id("g");
    let rename = ProfileChange::Rename { from: &g, to: &g };
    store
        .change_profiles(&mut profiles, rename, |_| ())
        .expect("renamed");
    assert_eq!(reopen(&profiles).1.state(), PolicyState::Loaded(&before));
}

#[test]
fn a_profile_file_that_cannot_tell_leaves_the_policy_unmarked() {
    for damaged in [false, true] {
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("profiles.toml");
        fs::write(
            dir.path().join(SSH_POLICY_FILE_NAME),
            "version = 1\nglobal = \"strict-modern\"\n",
        )
        .expect("policy");
        let mut profiles = ProfileStore::open(&path).expect("open");
        if damaged {
            fs::write(&path, "version = ").expect("damaged");
        }
        let store = SshPolicyStore::open(&mut profiles);
        assert!(store.unmarked(), "damaged: {damaged}");
        assert_eq!(store.resolve(&id("g")), Ok(CryptoPolicy::StrictModern));
    }
}

#[test]
fn profiles_that_cannot_be_saved_leave_the_policy_as_it_was() {
    let (_dir, mut profiles) = setup();
    let mut store = SshPolicyStore::open(&mut profiles);
    let g = id("g");
    let mut policy = SshPolicy::default();
    policy.set_global(Some(STRICT));
    policy.set_own(&g, Some(OLD));
    policy.set_variables(&g, vec!["LANG".to_owned()]);
    store.save(policy.clone(), &mut profiles).expect("save");
    // Changed outside: the profiles are refused.
    let changed = format!("{}\n# outside\n", profile_text(&profiles));
    fs::write(profiles.path(), changed).expect("outside");
    let failed = store.change_profiles(
        &mut profiles,
        ProfileChange::Import(std::slice::from_ref(&g)),
        |_| (),
    );
    assert!(failed.is_err(), "{failed:?}");
    assert_eq!(store.policy().expect("usable"), &policy);
    assert_eq!(reopen(&profiles).1.state(), PolicyState::Loaded(&policy));
}

#[test]
fn a_new_owner_of_an_identifier_keeps_a_standard_stricter_than_the_global_level() {
    let (_dir, mut profiles) = setup();
    let mut store = SshPolicyStore::open(&mut profiles);
    let g = id("g");
    let standard = PolicyChoice::Known(CryptoPolicy::Standard);
    let mut policy = SshPolicy::default();
    policy.set_global(Some(OLD));
    policy.set_own(&g, Some(standard.clone()));
    store.save(policy, &mut profiles).expect("save");
    store
        .change_profiles(
            &mut profiles,
            ProfileChange::Import(std::slice::from_ref(&g)),
            |_| (),
        )
        .expect("imported");
    assert_eq!(store.policy().expect("usable").own(&g), Some(&standard));
}

/// A profile `p` in the file, allowing old algorithms or not.
fn with_profile(profiles: &mut ProfileStore, legacy_algorithms: bool) {
    let mut profile: SshProfile =
        toml::from_str("id = \"p\"\nname = \"p\"\nhost = \"p\"\nport = 22\nusername = \"me\"\n")
            .expect("profile");
    profile.legacy_algorithms = legacy_algorithms;
    profiles
        .apply(|store| {
            store.merge([profile]);
        })
        .expect("save");
}

fn save<'a>(id: &'a ProfileId, choice: Option<&'a PolicyChoice>, old: bool) -> ProfileChange<'a> {
    ProfileChange::Save {
        id,
        created: false,
        choice: Some(choice),
        legacy_algorithms: old,
    }
}

/// The own choice of `p` in the policy file as it is now.
fn own_on_disk(profiles: &ProfileStore) -> Option<PolicyChoice> {
    let (_, store) = reopen(profiles);
    store.policy().expect("usable").own(&id("p")).cloned()
}

#[test]
fn a_saved_choice_that_tightens_is_written_before_the_profiles() {
    let (_dir, mut profiles) = setup();
    with_profile(&mut profiles, true);
    let mut store = SshPolicyStore::open(&mut profiles);
    let p = id("p");
    let at_the_profiles = store
        .change_profiles(&mut profiles, save(&p, Some(&STRICT), false), |saved| {
            own_on_disk(saved)
        })
        .expect("saved")
        .value;
    assert_eq!(at_the_profiles, Some(STRICT));
    assert_eq!(own_on_disk(&profiles), Some(STRICT));
}

#[test]
fn a_saved_choice_that_loosens_is_written_after_the_profiles() {
    let (_dir, mut profiles) = setup();
    with_profile(&mut profiles, false);
    let mut store = SshPolicyStore::open(&mut profiles);
    let p = id("p");
    let mut policy = SshPolicy::default();
    policy.set_own(&p, Some(STRICT));
    store.save(policy, &mut profiles).expect("save");
    // A crash between the two writes leaves the strict choice.
    store
        .change_between(&mut profiles, save(&p, Some(&OLD), true), |_| (), crash)
        .expect("profiles saved");
    assert_eq!(own_on_disk(&profiles), Some(STRICT));
    let at_the_profiles = store
        .change_profiles(&mut profiles, save(&p, Some(&OLD), true), |saved| {
            own_on_disk(saved)
        })
        .expect("saved")
        .value;
    assert_eq!(at_the_profiles, Some(STRICT));
    assert_eq!(own_on_disk(&profiles), Some(OLD));
}

/// Following the global level again clears the box: removing the choice first would leave the
/// box, still ticked, to allow old algorithms.
#[test]
fn a_choice_removed_over_a_ticked_box_waits_for_the_box_to_be_cleared() {
    let (_dir, mut profiles) = setup();
    with_profile(&mut profiles, true);
    let mut store = SshPolicyStore::open(&mut profiles);
    let p = id("p");
    let mut policy = SshPolicy::default();
    policy.set_own(&p, Some(STRICT));
    store.save(policy, &mut profiles).expect("save");
    let at_the_profiles = store
        .change_profiles(&mut profiles, save(&p, None, false), |saved| {
            own_on_disk(saved)
        })
        .expect("saved")
        .value;
    assert_eq!(at_the_profiles, Some(STRICT));
    assert_eq!(own_on_disk(&profiles), None);
}

#[test]
fn a_new_profile_has_its_choice_before_it_is_saved() {
    let (_dir, mut profiles) = setup();
    let mut store = SshPolicyStore::open(&mut profiles);
    let p = id("p");
    let change = ProfileChange::Save {
        id: &p,
        created: true,
        choice: Some(Some(&OLD)),
        legacy_algorithms: true,
    };
    let at_the_profiles = store
        .change_profiles(&mut profiles, change, |saved| own_on_disk(saved))
        .expect("saved")
        .value;
    assert_eq!(at_the_profiles, Some(OLD));
}

#[test]
fn a_choice_the_file_cannot_take_saves_nothing() {
    let (_dir, mut profiles, mut store) = with_file("version = 9\n", true);
    let p = id("p");
    let mut ran = false;
    let refused = store.change_profiles(&mut profiles, save(&p, Some(&STRICT), false), |_| {
        ran = true;
    });
    assert!(
        matches!(
            refused,
            Err(SshPolicyError::Unusable(Unusable::NewerVersion(9)))
        ),
        "{refused:?}"
    );
    assert!(!ran);
    // Without a choice the other fields are still saved.
    let change = ProfileChange::Save {
        id: &p,
        created: false,
        choice: None,
        legacy_algorithms: false,
    };
    let followed = store.change_profiles(&mut profiles, change, |_| ());
    assert!(followed.is_ok(), "{followed:?}");
}

#[test]
fn an_import_sets_its_strict_ones_and_takes_no_strict_one_away() {
    let (_dir, mut profiles) = setup();
    let (mut store, _) = saved_for_gateway(&mut profiles);
    let (g, i) = (id("g"), id("i"));
    let brought = [g.clone(), i.clone()];
    let change = ProfileChange::ImportWith {
        brought: &brought,
        strict: std::slice::from_ref(&i),
    };
    store
        .change_profiles(&mut profiles, change, |_| ())
        .expect("imported");
    let after = reopen(&profiles).1;
    let policy = after.policy().expect("usable");
    assert_eq!(
        policy.own(&i),
        Some(&PolicyChoice::Known(CryptoPolicy::StrictModern))
    );
    assert_eq!(policy.own(&g), None, "a choice that loosens is not kept");
    let again = ProfileChange::ImportWith {
        brought: &brought,
        strict: &[],
    };
    store
        .change_profiles(&mut profiles, again, |_| ())
        .expect("imported again");
    assert_eq!(
        reopen(&profiles).1.policy().expect("usable").own(&i),
        Some(&PolicyChoice::Known(CryptoPolicy::StrictModern)),
        "one already strict stays"
    );
}
