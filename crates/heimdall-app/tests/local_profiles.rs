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

//! Saved local profiles: nothing runs that the user has not seen and agreed to, and what
//! runs is what was agreed to.

use std::path::{Path, PathBuf};

use heimdall_app::local_driver::LocalShell;
use heimdall_app::{App, AppConfig, Dialog, Effect, Message};
use heimdall_core::profile::{
    LocalApproval, LocalArguments, LocalCommand, LocalProfile, ProfileId,
};
use heimdall_core::store::ProfileStore;
use heimdall_ssh::AgentSource;
use heimdall_term::GridSize;

/// A program found on every machine the tests run on, by its full path.
#[cfg(unix)]
const PROGRAM: &str = "/bin/sh";
#[cfg(windows)]
const PROGRAM: &str = r"C:\Windows\System32\cmd.exe";

fn profiles_file(dir: &Path) -> PathBuf {
    dir.join("profiles.toml")
}

fn app(dir: &Path, profiles: &[LocalProfile]) -> App {
    let mut store = ProfileStore::open(profiles_file(dir)).expect("store");
    store.merge_local(profiles.iter().cloned());
    for profile in profiles {
        if let Some(approval) = &profile.approved {
            store.approve_local(&profile.id, approval.clone());
        }
    }
    store.save().expect("save");
    App::new(AppConfig {
        profiles_file: profiles_file(dir),
        known_hosts: dir.join("known_hosts"),
        legacy_dir: None,
        agent: AgentSource::Disabled,
        initial_grid: GridSize { cols: 80, rows: 24 },
        files_start: dir.to_owned(),
        system_credentials: heimdall_app::SystemCredentials::memory(),
    })
}

fn command(argument: &str) -> LocalCommand {
    LocalCommand {
        program: Some(PROGRAM.to_owned()),
        arguments: LocalArguments::List(vec![argument.to_owned()]),
        working_directory: None,
        run_as_administrator: false,
    }
}

fn profile(command: LocalCommand, approved: Option<LocalApproval>) -> LocalProfile {
    LocalProfile {
        remote_os: heimdall_core::profile::RemoteOs::default(),
        id: ProfileId::new("tool"),
        name: "Tool".to_owned(),
        group: None,
        command,
        approved,
        session_logging: None,
    }
}

fn approval(command: LocalCommand) -> LocalApproval {
    LocalApproval {
        command,
        program_path: PathBuf::from(PROGRAM),
    }
}

fn open(app: &mut App) -> Vec<Effect> {
    app.update(Message::OpenLocalProfile(ProfileId::new("tool")))
}

/// The shell a tab was started with, when opening started one.
fn started(effects: &[Effect]) -> Option<LocalShell> {
    effects.iter().find_map(|effect| match effect {
        Effect::ConnectLocal { request, .. } => Some(request.shell.clone()),
        _ => None,
    })
}

/// The program a tab was started with; `None` when none was started.
fn program(effects: &[Effect]) -> Option<String> {
    started(effects).and_then(|shell| shell.program)
}

#[test]
fn an_unapproved_command_waits_for_agreement_and_then_runs_as_approved() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path(), &[profile(command("-x"), None)]);
    let effects = open(&mut app);
    assert!(started(&effects).is_none(), "nothing runs before agreeing");
    assert!(app.tabs.is_empty());
    let Some(Dialog::ConfirmLocalCommand(confirmation)) = &app.dialog else {
        panic!("{:?}", app.dialog);
    };
    assert_eq!(confirmation.approval, approval(command("-x")));
    assert!(
        confirmation.command.contains("-x"),
        "{}",
        confirmation.command
    );

    let effects = app.update(Message::ConfirmDialog);
    assert_eq!(program(&effects), Some(PROGRAM.to_owned()));
    // Recorded in the file, so the next opening does not ask.
    let stored = ProfileStore::open(profiles_file(dir.path())).expect("reopen");
    assert_eq!(
        stored.local_profiles()[0].approved,
        Some(approval(command("-x")))
    );
    assert!(app.dialog.is_none());
    let effects = open(&mut app);
    assert!(app.dialog.is_none(), "approved: no question");
    assert_eq!(program(&effects), Some(PROGRAM.to_owned()));
}

#[test]
fn an_approved_command_runs_at_once_and_a_changed_one_asks_again() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(
        dir.path(),
        &[profile(command("-x"), Some(approval(command("-x"))))],
    );
    assert!(started(&open(&mut app)).is_some());
    assert!(app.dialog.is_none());

    let changed = tempfile::tempdir().expect("dir");
    let mut app = app_with_changed_command(changed.path());
    assert!(started(&open(&mut app)).is_none());
    assert!(matches!(app.dialog, Some(Dialog::ConfirmLocalCommand(_))));
}

/// A profile approved for `-x` that now runs `-y`.
fn app_with_changed_command(dir: &Path) -> App {
    app(
        dir,
        &[profile(command("-y"), Some(approval(command("-x"))))],
    )
}

/// A program by its bare name, found in `PATH` on every machine the tests run on.
#[cfg(unix)]
const BARE: &str = "sh";
#[cfg(windows)]
const BARE: &str = "cmd.exe";

#[test]
fn what_runs_is_the_file_approved_not_whatever_the_name_finds_later() {
    let dir = tempfile::tempdir().expect("dir");
    let mut bare = command("-x");
    bare.program = Some(BARE.to_owned());
    let mut app = app(dir.path(), &[profile(bare, None)]);
    let _ = open(&mut app);
    let Some(Dialog::ConfirmLocalCommand(confirmation)) = &app.dialog else {
        panic!("{:?}", app.dialog);
    };
    let found = confirmation.approval.program_path.clone();
    assert!(found.is_absolute(), "{found:?}");
    let effects = app.update(Message::ConfirmDialog);
    assert_eq!(
        program(&effects),
        Some(found.to_string_lossy().into_owned()),
        "the full path agreed to, not the name"
    );
}

#[test]
fn a_local_tab_carries_the_far_end_os_of_its_profile_into_the_tools_platform() {
    use heimdall_core::profile::RemoteOs;
    let dir = tempfile::tempdir().expect("dir");
    let mut wsl = profile(LocalCommand::default(), None);
    wsl.remote_os = RemoteOs::Linux;
    let mut app = app(dir.path(), &[wsl]);
    let effects = open(&mut app);
    assert_eq!(
        started(&effects).expect("a shell").remote_os,
        RemoteOs::Linux
    );
    let tab = app.active_tab().expect("the tab");
    assert_eq!(tab.profile.platform(), RemoteOs::Linux);
}

#[test]
fn dismissing_runs_nothing_and_records_nothing() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path(), &[profile(command("-x"), None)]);
    let _ = open(&mut app);
    let effects = app.update(Message::DismissDialog);
    assert!(started(&effects).is_none());
    assert!(app.tabs.is_empty());
    let stored = ProfileStore::open(profiles_file(dir.path())).expect("reopen");
    assert_eq!(stored.local_profiles()[0].approved, None);
}

#[test]
fn the_default_shell_runs_without_asking() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path(), &[profile(LocalCommand::default(), None)]);
    let effects = open(&mut app);
    assert!(app.dialog.is_none(), "{:?}", app.dialog);
    let program = program(&effects).expect("a program");
    assert!(
        Path::new(&program).is_absolute(),
        "run by its full path: {program}"
    );
}

#[test]
fn a_program_found_nowhere_opens_a_tab_that_fails_rather_than_asking() {
    let dir = tempfile::tempdir().expect("dir");
    let mut missing = command("-x");
    missing.program = Some("heimdall-no-such-program".to_owned());
    let mut app = app(dir.path(), &[profile(missing, None)]);
    let effects = open(&mut app);
    assert!(app.dialog.is_none(), "nothing to agree to: nothing can run");
    assert_eq!(
        program(&effects),
        Some("heimdall-no-such-program".to_owned())
    );
}

/// Fills a new local shell form and saves it.
fn save_new(app: &mut App, program: &str, arguments: &str) {
    use heimdall_app::profile_draft::{DraftProtocol, ProfileField};

    app.update(Message::NewProfile);
    app.update(Message::ChooseProtocol(DraftProtocol::Local));
    for (field, value) in [
        (ProfileField::Name, "Written"),
        (ProfileField::LocalProgram, program),
        (ProfileField::LocalArguments, arguments),
    ] {
        app.update(Message::ProfileField {
            field,
            value: value.to_owned(),
        });
    }
    app.update(Message::SaveProfile {
        password: None,
        passphrase: None,
    });
}

/// The saved local profile named "Written".
fn written(dir: &Path) -> LocalProfile {
    ProfileStore::open(profiles_file(dir))
        .expect("store")
        .local_profiles()
        .iter()
        .find(|profile| profile.name == "Written")
        .cloned()
        .expect("saved")
}

#[test]
fn a_command_written_in_the_form_is_saved_approved_and_runs_without_asking() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path(), &[]);
    save_new(&mut app, PROGRAM, "");
    assert!(app.dialog.is_none(), "{:?}", app.dialog);
    let saved = written(dir.path());
    assert_eq!(saved.command.program.as_deref(), Some(PROGRAM));
    assert!(
        saved.may_run(Path::new(PROGRAM)),
        "approved as written, where the program is"
    );
    let effects = app.update(Message::OpenLocalProfile(saved.id.clone()));
    assert_eq!(program(&effects).as_deref(), Some(PROGRAM));
    // The form reads it back.
    app.update(Message::EditProfile(saved.id));
    let Some(Dialog::EditProfile { draft, .. }) = &app.dialog else {
        panic!("{:?}", app.dialog);
    };
    assert_eq!(draft.local_program, PROGRAM);
}

#[test]
fn a_program_found_nowhere_is_saved_but_not_approved() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path(), &[]);
    save_new(&mut app, "heimdall-no-such-program", "");
    assert!(app.dialog.is_none(), "{:?}", app.dialog);
    assert!(written(dir.path()).approved.is_none());
}

/// Opens profile "tool" in its form, sets `field`, and saves.
fn edit_and_save(app: &mut App, field: Option<(heimdall_app::profile_draft::ProfileField, &str)>) {
    app.update(Message::EditProfile(ProfileId::new("tool")));
    if let Some((field, value)) = field {
        app.update(Message::ProfileField {
            field,
            value: value.to_owned(),
        });
    }
    app.update(Message::SaveProfile {
        password: None,
        passphrase: None,
    });
}

#[test]
fn an_imported_command_saved_from_its_form_unchanged_stays_unapproved() {
    // C# v2026.111501: saving an existing session no longer approves what it runs.
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path(), &[profile(command("-x"), None)]);
    edit_and_save(&mut app, None);
    assert!(app.dialog.is_none(), "{:?}", app.dialog);
    let stored = ProfileStore::open(profiles_file(dir.path())).expect("reopen");
    assert_eq!(stored.local_profiles()[0].approved, None);
    let effects = open(&mut app);
    assert!(started(&effects).is_none(), "nothing runs before agreeing");
    assert!(matches!(app.dialog, Some(Dialog::ConfirmLocalCommand(_))));
}

#[test]
fn renaming_an_imported_command_does_not_approve_it() {
    use heimdall_app::profile_draft::ProfileField;

    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path(), &[profile(command("-x"), None)]);
    edit_and_save(&mut app, Some((ProfileField::Name, "Renamed")));
    let stored = ProfileStore::open(profiles_file(dir.path())).expect("reopen");
    assert_eq!(stored.local_profiles()[0].name, "Renamed");
    assert_eq!(stored.local_profiles()[0].approved, None);
    open(&mut app);
    assert!(matches!(app.dialog, Some(Dialog::ConfirmLocalCommand(_))));
}

#[test]
fn a_rename_never_approves_whatever_form_the_stored_command_takes() {
    use heimdall_app::profile_draft::ProfileField;

    // A Windows line with a trailing space, a program and a folder with spaces around them:
    // the form trims them when it saves, which must not read as a command written.
    let mut spaced = command("-x");
    spaced.arguments = LocalArguments::WindowsLine("-x ".to_owned());
    spaced.program = Some(format!(" {PROGRAM} "));
    spaced.working_directory = Some(PathBuf::from(" /tmp "));
    let dir = tempfile::tempdir().expect("dir");
    let mut shell = app(dir.path(), &[profile(spaced.clone(), None)]);
    edit_and_save(&mut shell, Some((ProfileField::Name, "Renamed")));
    let stored = ProfileStore::open(profiles_file(dir.path())).expect("reopen");
    assert_eq!(stored.local_profiles()[0].name, "Renamed");
    assert_eq!(stored.local_profiles()[0].approved, None);
    assert_eq!(stored.local_profiles()[0].command, spaced, "kept as stored");

    // Approved as it was, renamed: still approved, whatever the platform makes of the line.
    let dir = tempfile::tempdir().expect("dir");
    let mut shell = app(
        dir.path(),
        &[profile(spaced.clone(), Some(approval(spaced.clone())))],
    );
    edit_and_save(&mut shell, Some((ProfileField::Name, "Renamed")));
    let stored = ProfileStore::open(profiles_file(dir.path())).expect("reopen");
    assert_eq!(stored.local_profiles()[0].approved, Some(approval(spaced)));
}

#[test]
fn changing_the_command_of_an_imported_profile_in_its_form_approves_what_was_written() {
    use heimdall_app::profile_draft::ProfileField;

    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path(), &[profile(command("-x"), None)]);
    edit_and_save(&mut app, Some((ProfileField::LocalArguments, "-y")));
    let stored = ProfileStore::open(profiles_file(dir.path())).expect("reopen");
    let saved = &stored.local_profiles()[0];
    assert!(saved.approved.is_some(), "the one who wrote it approved it");
    assert!(saved.may_run(Path::new(PROGRAM)));
    let effects = open(&mut app);
    assert!(app.dialog.is_none(), "no question once written in the form");
    assert_eq!(program(&effects).as_deref(), Some(PROGRAM));
}

#[test]
fn renaming_an_approved_profile_keeps_its_approval() {
    use heimdall_app::profile_draft::ProfileField;

    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(
        dir.path(),
        &[profile(command("-x"), Some(approval(command("-x"))))],
    );
    edit_and_save(&mut app, Some((ProfileField::Name, "Renamed")));
    let effects = open(&mut app);
    assert!(app.dialog.is_none(), "{:?}", app.dialog);
    assert_eq!(program(&effects).as_deref(), Some(PROGRAM));
}

#[test]
fn a_saved_shell_is_told_what_it_was_opened_for_as_the_csharp_heimdall_variables() {
    let dir = tempfile::tempdir().expect("dir");
    let filed = LocalProfile {
        remote_os: heimdall_core::profile::RemoteOs::default(),
        group: Some("Lab/Linux".to_owned()),
        ..profile(command("-x"), None)
    };
    let mut app = app(dir.path(), &[filed]);
    open(&mut app);
    // Agreed to first: the variables come with what was approved.
    let effects = app.update(Message::ConfirmDialog);
    let shell = started(&effects).expect("started");
    assert_eq!(
        shell.environment,
        [
            ("HEIMDALL_NAME".to_owned(), "Tool".to_owned()),
            ("HEIMDALL_TYPE".to_owned(), "Local".to_owned()),
            ("HEIMDALL_GROUP".to_owned(), "Lab/Linux".to_owned()),
        ]
    );

    // Approved, at once; without a folder, no HEIMDALL_GROUP.
    let dir = tempfile::tempdir().expect("dir");
    let approved = profile(command("-x"), Some(approval(command("-x"))));
    let mut app = self::app(dir.path(), &[approved]);
    let shell = started(&open(&mut app)).expect("started");
    assert_eq!(
        shell
            .environment
            .iter()
            .map(|(name, _)| name.as_str())
            .collect::<Vec<_>>(),
        ["HEIMDALL_NAME", "HEIMDALL_TYPE"]
    );
}

#[test]
fn a_saved_shell_is_told_its_environment_as_the_csharp_heimdall_env() {
    use heimdall_core::metadata::{Environment, ProfileMetadata};

    let dir = tempfile::tempdir().expect("dir");
    let approved = profile(command("-x"), Some(approval(command("-x"))));
    drop(app(dir.path(), &[approved]));
    let mut store = ProfileStore::open(profiles_file(dir.path())).expect("store");
    store.set_metadata(
        &ProfileId::new("tool"),
        ProfileMetadata {
            environment: Some(Environment::Staging),
            ..ProfileMetadata::default()
        },
    );
    store.save().expect("save");
    let mut app = self::app(dir.path(), &[]);
    let shell = started(&open(&mut app)).expect("started");
    assert!(
        shell
            .environment
            .contains(&("HEIMDALL_ENV".to_owned(), "Staging".to_owned())),
        "{:?}",
        shell.environment
    );
}
