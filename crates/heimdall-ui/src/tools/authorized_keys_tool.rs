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

//! The remote `authorized_keys` manager tool, as the C# "Manage Remote authorized_keys" dialog
//! of one server: the keys of the files the server's sshd reads for the connected account, a
//! key added, a key removed. It works on an SSH session already open (the C# dialog connects to
//! its server itself), so no sign-in is asked here.
//!
//! Everything the server says (a key's comment and options, a file's name) is written out
//! with [`visible_text`] before it is shown: a hostile comment cannot hide, reorder or fake
//! text. No error repeats the server's own words, only fixed sentences.

use heimdall_app::tools::SshShell;
use heimdall_app::{TabId, visible_text};
use heimdall_core::tools::authorized_keys::{
    self as keys, AuthorizedKeyEntry, FilesSource, KeyList, KeysError, Mutation, MutationKind,
};
use iced::widget::{button, column, container, pick_list, row, scrollable, text, text_input};
use iced::{Alignment, Element, Length, Task};

use super::LocalizedText;
use super::ToolMessage;
use crate::i18n::fl;
use crate::shell::Message;
use crate::styles;
use crate::tokens::{font_size, spacing};

/// Width of the key type column: fixed, wide enough for the usual key types.
const TYPE_WIDTH: f32 = 110.0;

/// Width of the remove column: fixed, wide enough for the button in every language.
const ACTION_WIDTH: f32 = 90.0;

/// Share of the free width taken by the fingerprint column (the longest text).
const FINGERPRINT_PORTION: u16 = 4;

/// Share of the free width taken by the options column.
const OPTIONS_PORTION: u16 = 2;

/// Share of the free width taken by the comment column.
const COMMENT_PORTION: u16 = 2;

/// Share of the free width taken by the file column.
const FILE_PORTION: u16 = 2;

/// The column widths of the key table, shared by the header and the rows so they line up.
/// Only the type and the action columns are fixed: the others share what is left, so the
/// remove button stays visible however narrow the room is (long text wraps).
struct Columns {
    key_type: Length,
    fingerprint: Length,
    options: Length,
    comment: Length,
    file: Length,
    action: Length,
}

const COLUMNS: Columns = Columns {
    key_type: Length::Fixed(TYPE_WIDTH),
    fingerprint: Length::FillPortion(FINGERPRINT_PORTION),
    options: Length::FillPortion(OPTIONS_PORTION),
    comment: Length::FillPortion(COMMENT_PORTION),
    file: Length::FillPortion(FILE_PORTION),
    action: Length::Fixed(ACTION_WIDTH),
};

/// Most keys drawn: a longer list is cut and says so, to keep the window responsive.
const MAX_DISPLAY_KEYS: usize = 300;

/// A session offered in the pick list.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ShellChoice {
    tab: TabId,
    name: String,
}

impl std::fmt::Display for ShellChoice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.name)
    }
}

/// What the manager is asked.
#[derive(Debug, Clone)]
pub enum AuthorizedKeysMessage {
    /// A session was chosen.
    SessionChosen(TabId),
    /// Read the keys again.
    Refresh,
    /// A listing ended: the run's number and what it found.
    Listed(u64, Result<KeyList, KeysError>),
    /// The public key box changed.
    KeyEdited(String),
    /// The options box changed.
    OptionsEdited(String),
    /// Add the key typed.
    Add,
    /// An add or a removal ended: the run's number and what it did.
    Mutated(u64, Box<Mutation>),
    /// Ask whether to remove the key of this row.
    AskRemove(usize),
    /// The removal asked about is agreed to.
    ConfirmRemove,
    /// The removal asked about is dropped.
    CancelRemove,
}

/// A removal waiting for the user's word.
#[derive(Debug, Clone)]
struct PendingRemoval {
    /// The row.
    index: usize,
    /// It is the last key in scope: removing it may lock the user out.
    last: bool,
}

/// The authorized keys tool's state.
#[derive(Debug, Default)]
pub struct AuthorizedKeysPane {
    /// The sessions the tool can work on now.
    shells: Vec<SshShell>,
    /// The session chosen.
    selected: Option<TabId>,
    /// Whether a session was ever chosen here: a session that goes away is never replaced by
    /// another unasked, so a key is never added to a host the user did not pick.
    chosen_once: bool,
    /// The keys as last read.
    list: Option<KeyList>,
    /// The public key box.
    key_input: String,
    /// The options box.
    options_input: String,
    /// A command is running.
    busy: bool,
    /// The number of the run going: the end of another is let go.
    generation: u64,
    /// What was last said, and whether it is an error.
    status: Option<(LocalizedText, bool)>,
    /// A removal asked about.
    pending: Option<PendingRemoval>,
    /// The listing under way follows a failure whose words must stay on screen: the outcome of
    /// the operation is unknown, so the list is read again, and the failure is not overwritten.
    keep_status: bool,
}

impl AuthorizedKeysPane {
    /// Tells the pane the sessions open now. The first time, the session the tool was opened
    /// from (or the only one) is chosen and read at once, as the C# dialog loads on open.
    pub fn set_shells(
        &mut self,
        tab: TabId,
        shells: Vec<SshShell>,
        preferred: Option<TabId>,
    ) -> Option<Task<Message>> {
        self.shells = shells;
        if let Some(selected) = self.selected
            && !self.shells.iter().any(|shell| shell.tab == selected)
        {
            // Its session ended: what was read of it is not shown for another.
            self.selected = None;
            self.list = None;
            self.pending = None;
            self.busy = false;
            self.generation += 1;
        }
        if self.selected.is_none() && !self.chosen_once {
            let pick = preferred
                .filter(|tab| self.shells.iter().any(|shell| shell.tab == *tab))
                .or_else(|| match self.shells.as_slice() {
                    [only] => Some(only.tab),
                    _ => None,
                });
            if let Some(pick) = pick {
                self.chosen_once = true;
                self.selected = Some(pick);
                return Some(self.refresh(tab));
            }
        }
        None
    }

    fn shell(&self) -> Option<SshShell> {
        let selected = self.selected?;
        self.shells
            .iter()
            .find(|shell| shell.tab == selected)
            .cloned()
    }

    fn send(tab: TabId, message: AuthorizedKeysMessage) -> Message {
        Message::Tool(tab, ToolMessage::AuthorizedKeys(message))
    }

    /// Reads the keys of the chosen session.
    fn refresh(&mut self, tab: TabId) -> Task<Message> {
        let Some(shell) = self.shell() else {
            // Nothing will be read, so no failure's words are waiting to be kept.
            self.keep_status = false;
            return Task::none();
        };
        if self.busy {
            return Task::none();
        }
        self.busy = true;
        if !self.keep_status {
            self.status = None;
        }
        self.generation += 1;
        let generation = self.generation;
        Task::perform(
            async move { keys::list_keys(&shell).await },
            move |result| Self::send(tab, AuthorizedKeysMessage::Listed(generation, result)),
        )
    }

    /// Handles the manager's messages.
    pub fn update(&mut self, tab: TabId, message: AuthorizedKeysMessage) -> Task<Message> {
        match message {
            AuthorizedKeysMessage::SessionChosen(chosen) => {
                // Never while a command runs: it would end on the session just left.
                if self.busy || !self.shells.iter().any(|shell| shell.tab == chosen) {
                    return Task::none();
                }
                self.keep_status = false;
                self.chosen_once = true;
                self.selected = Some(chosen);
                self.list = None;
                self.pending = None;
                self.busy = false;
                self.generation += 1;
                self.refresh(tab)
            }
            AuthorizedKeysMessage::Refresh => self.refresh(tab),
            AuthorizedKeysMessage::Listed(generation, result) => {
                if generation != self.generation {
                    return Task::none();
                }
                self.busy = false;
                let keep = std::mem::take(&mut self.keep_status);
                match result {
                    Ok(list) => {
                        let count = list.entries.len();
                        self.list = Some(list);
                        self.pending = None;
                        if !keep {
                            let said = LocalizedText::new(move || {
                                fl!("ui-tool-authkeys-status-loaded", count = count)
                            });
                            self.status = Some((said, false));
                        }
                    }
                    Err(error) => {
                        self.list = None;
                        self.status = Some((LocalizedText::new(move || error_text(error)), true));
                    }
                }
                Task::none()
            }
            AuthorizedKeysMessage::KeyEdited(value) => {
                self.key_input = value;
                Task::none()
            }
            AuthorizedKeysMessage::OptionsEdited(value) => {
                self.options_input = value;
                Task::none()
            }
            AuthorizedKeysMessage::Add => self.add(tab),
            AuthorizedKeysMessage::Mutated(generation, mutation) => {
                if generation != self.generation {
                    return Task::none();
                }
                self.busy = false;
                let unknown = Self::outcome_unknown(&mutation);
                self.mutated(*mutation);
                if unknown {
                    // The connection broke mid-way: what the host holds now is not known.
                    self.keep_status = true;
                    return self.refresh(tab);
                }
                Task::none()
            }
            AuthorizedKeysMessage::AskRemove(index) => {
                if self.busy {
                    return Task::none();
                }
                if let Some(list) = &self.list
                    && let Some(entry) = list.entries.get(index)
                {
                    let last = keys::is_last_key(&list.entries, entry, list.files_source);
                    self.pending = Some(PendingRemoval { index, last });
                }
                Task::none()
            }
            AuthorizedKeysMessage::CancelRemove => {
                self.pending = None;
                Task::none()
            }
            AuthorizedKeysMessage::ConfirmRemove => self.remove(tab),
        }
    }

    fn add(&mut self, tab: TabId) -> Task<Message> {
        if self.busy {
            return Task::none();
        }
        let Some(shell) = self.shell() else {
            return Task::none();
        };
        // Checked here too, so a refusal costs no round trip and is said at once.
        if keys::validate_public_key_line(&self.key_input).is_none() {
            let said = LocalizedText::new(|| error_text(KeysError::InvalidPublicKey));
            self.status = Some((said, true));
            return Task::none();
        }
        if keys::validate_options(&self.options_input).is_none() {
            let said = LocalizedText::new(|| error_text(KeysError::InvalidOptions));
            self.status = Some((said, true));
            return Task::none();
        }
        self.busy = true;
        self.keep_status = false;
        self.status = None;
        self.pending = None;
        self.generation += 1;
        let generation = self.generation;
        let (key, options) = (self.key_input.clone(), self.options_input.clone());
        Task::perform(
            async move { keys::add_key(&shell, &key, &options).await },
            move |mutation| {
                Self::send(
                    tab,
                    AuthorizedKeysMessage::Mutated(generation, Box::new(mutation)),
                )
            },
        )
    }

    fn remove(&mut self, tab: TabId) -> Task<Message> {
        if self.busy {
            return Task::none();
        }
        let (Some(shell), Some(pending)) = (self.shell(), self.pending.take()) else {
            return Task::none();
        };
        let Some(entry) = self
            .list
            .as_ref()
            .and_then(|list| list.entries.get(pending.index))
            .cloned()
        else {
            return Task::none();
        };
        self.busy = true;
        self.keep_status = false;
        self.status = None;
        self.generation += 1;
        let generation = self.generation;
        // The user's yes to the warning is what lets the last key go.
        let allow_last = pending.last;
        Task::perform(
            async move { keys::remove_key(&shell, &entry, allow_last).await },
            move |mutation| {
                Self::send(
                    tab,
                    AuthorizedKeysMessage::Mutated(generation, Box::new(mutation)),
                )
            },
        )
    }

    /// Whether a mutation ended without telling what the host holds now: the connection broke
    /// while it ran, so it may or may not have been done.
    fn outcome_unknown(mutation: &Mutation) -> bool {
        mutation.result == Err(KeysError::ConnectionFailed)
    }

    /// The name of the file an operation was about, as shown.
    fn file_text(file: Option<&str>) -> String {
        file.map_or_else(
            || fl!("ui-tool-authkeys-file-unknown"),
            |file| visible_text(&keys::format_display_path(file)),
        )
    }

    /// Says how an add or a removal ended, and shows the list read again. The file is named, and
    /// when the server's own list of files could not be used, that is said too.
    fn mutated(&mut self, mutation: Mutation) {
        let default_files = matches!(
            mutation
                .files_source
                .or(mutation.list.as_ref().map(|l| l.files_source)),
            Some(FilesSource::Default | FilesSource::EffectiveUnsupported)
        );
        if let Some(list) = mutation.list {
            self.list = Some(list);
        }
        let result = mutation.result;
        if matches!(
            result,
            Ok(MutationKind::Added | MutationKind::AlreadyPresent)
        ) {
            self.key_input.clear();
            self.options_input.clear();
        }
        let error = matches!(result, Ok(MutationKind::PresentWithOtherOptions) | Err(_));
        let file = mutation.file;
        let said = LocalizedText::new(move || {
            let file = Self::file_text(file.as_deref());
            let mut said = match result {
                Ok(MutationKind::Added) => fl!("ui-tool-authkeys-status-added", file = file),
                Ok(MutationKind::AlreadyPresent) => {
                    fl!("ui-tool-authkeys-status-already", file = file)
                }
                Ok(MutationKind::PresentWithOtherOptions) => {
                    fl!("ui-tool-authkeys-status-other-options", file = file)
                }
                Ok(MutationKind::Removed) => fl!("ui-tool-authkeys-status-removed", file = file),
                Err(failure) => error_text(failure),
            };
            if default_files && !error {
                said.push('\n');
                said.push_str(&fl!("ui-tool-authkeys-status-default-files"));
            }
            said
        });
        self.status = Some((said, error));
    }

    /// The words about the files read.
    fn files_text(list: &KeyList) -> String {
        let files = list
            .inspected_files
            .iter()
            .map(|file| visible_text(&keys::format_display_path(file)))
            .collect::<Vec<_>>()
            .join(", ");
        let mut said = match list.files_source {
            FilesSource::Disabled => fl!("ui-tool-authkeys-files-disabled"),
            FilesSource::Effective => fl!("ui-tool-authkeys-files-inspected", files = files),
            FilesSource::EffectiveUnsupported => {
                fl!("ui-tool-authkeys-files-unsupported", files = files)
            }
            FilesSource::Default => fl!("ui-tool-authkeys-files-default", files = files),
        };
        if !list.not_inspected.is_empty() {
            let skipped = list
                .not_inspected
                .iter()
                .map(|file| visible_text(&keys::format_display_path(file)))
                .collect::<Vec<_>>()
                .join(", ");
            said.push('\n');
            said.push_str(&fl!(
                "ui-tool-authkeys-files-not-inspected",
                files = skipped
            ));
        }
        said
    }

    /// The question before a removal.
    fn confirm_text(&self, pending: &PendingRemoval) -> Option<String> {
        let list = self.list.as_ref()?;
        let entry = list.entries.get(pending.index)?;
        let fingerprint = visible_text(&entry.fingerprint);
        Some(if !pending.last {
            fl!("ui-tool-authkeys-confirm-remove", fingerprint = fingerprint)
        } else if list.files_source == FilesSource::Effective {
            fl!(
                "ui-tool-authkeys-confirm-remove-last",
                fingerprint = fingerprint
            )
        } else {
            fl!(
                "ui-tool-authkeys-confirm-remove-last-in-file",
                fingerprint = fingerprint,
                file = visible_text(&entry.display_file_path())
            )
        })
    }

    /// Renders the manager.
    pub fn view<'a>(&'a self, tab: TabId) -> Element<'a, Message> {
        let send = move |message| Self::send(tab, message);

        let choices: Vec<ShellChoice> = self
            .shells
            .iter()
            .map(|shell| ShellChoice {
                tab: shell.tab,
                name: shell.name.clone(),
            })
            .collect();
        let selected = choices
            .iter()
            .find(|choice| Some(choice.tab) == self.selected)
            .cloned();
        // While a command runs the session is shown, not offered: choosing another one would
        // let the end of the command land on a host it did not run on.
        let sessions: Element<'_, Message> = if self.busy {
            text(
                selected
                    .as_ref()
                    .map(|choice| visible_text(&choice.name))
                    .unwrap_or_default(),
            )
            .width(Length::Fill)
            .into()
        } else {
            pick_list(choices, selected, move |choice: ShellChoice| {
                send(AuthorizedKeysMessage::SessionChosen(choice.tab))
            })
            .placeholder(fl!("ui-tool-authkeys-session-placeholder"))
            .style(styles::pick_list)
            .width(Length::Fill)
            .into()
        };
        let refresh = if self.busy {
            super::action_button(fl!("ui-tool-authkeys-refreshing"), false, None)
        } else {
            super::action_button(
                fl!("ui-tool-authkeys-refresh"),
                true,
                self.selected.map(|_| send(AuthorizedKeysMessage::Refresh)),
            )
        };
        let header = container(
            row![
                text(fl!("ui-tool-authkeys-session"))
                    .size(font_size::BODY)
                    .style(text::secondary),
                sessions,
                refresh,
            ]
            .spacing(spacing::SM)
            .align_y(Alignment::Center),
        )
        .padding(spacing::MD)
        .style(styles::card);

        let mut body = column![header].spacing(spacing::MD);

        if self.shells.is_empty() {
            return super::table_column(
                body.push(super::empty_state(fl!("ui-tool-authkeys-no-session"))),
            );
        }
        if let Some(list) = &self.list {
            body = body.push(
                text(Self::files_text(list))
                    .size(font_size::CAPTION)
                    .style(text::secondary),
            );
        }
        body = body.push(super::status_line(
            self.status
                .as_ref()
                .map(|(said, error)| (said.text(), *error)),
        ));
        if let Some(pending) = &self.pending
            && let Some(question) = self.confirm_text(pending)
        {
            body = body.push(
                container(
                    column![
                        text(question).size(font_size::BODY).style(if pending.last {
                            styles::error_text
                        } else {
                            text::base
                        }),
                        row![
                            button(text(fl!("ui-tool-authkeys-remove")).size(font_size::BODY))
                                .padding(super::PRIMARY_PADDING)
                                .style(styles::danger)
                                .on_press(send(AuthorizedKeysMessage::ConfirmRemove)),
                            button(text(fl!("ui-tool-authkeys-cancel")).size(font_size::BODY))
                                .padding(super::PRIMARY_PADDING)
                                .style(styles::secondary)
                                .on_press(send(AuthorizedKeysMessage::CancelRemove)),
                        ]
                        .spacing(spacing::SM),
                    ]
                    .spacing(spacing::SM),
                )
                .padding(spacing::MD)
                .style(styles::card),
            );
        }
        if let Some(list) = &self.list {
            body = body.push(self.table(list, tab));
        }
        if self.selected.is_some() {
            body = body.push(self.add_card(tab));
        }
        super::table_column(body)
    }

    fn table<'a>(&'a self, list: &'a KeyList, tab: TabId) -> Element<'a, Message> {
        if list.entries.is_empty() {
            return super::empty_state(fl!("ui-tool-authkeys-empty"));
        }
        let heading = |label: String, width: Length| {
            text(label)
                .size(font_size::CAPTION)
                .style(text::secondary)
                .width(width)
        };
        let mut rows = column![
            row![
                heading(fl!("ui-tool-authkeys-col-type"), COLUMNS.key_type),
                heading(fl!("ui-tool-authkeys-col-fingerprint"), COLUMNS.fingerprint),
                heading(fl!("ui-tool-authkeys-col-options"), COLUMNS.options),
                heading(fl!("ui-tool-authkeys-col-comment"), COLUMNS.comment),
                heading(fl!("ui-tool-authkeys-col-file"), COLUMNS.file),
                heading(String::new(), COLUMNS.action),
            ]
            .spacing(spacing::SM)
        ]
        .spacing(spacing::XS);
        let ignored_note = (list.files_source != FilesSource::Effective)
            .then(|| fl!("ui-tool-authkeys-file-may-be-ignored"));
        for (index, entry) in list.entries.iter().take(MAX_DISPLAY_KEYS).enumerate() {
            rows = rows.push(self.entry_row(index, entry, ignored_note.as_deref(), tab));
        }
        if list.entries.len() > MAX_DISPLAY_KEYS {
            rows = rows.push(
                text(fl!(
                    "ui-tool-authkeys-list-cut",
                    shown = MAX_DISPLAY_KEYS,
                    count = list.entries.len()
                ))
                .size(font_size::CAPTION)
                .style(text::secondary),
            );
        }
        container(scrollable(rows))
            .padding(spacing::MD)
            .style(styles::card)
            .into()
    }

    fn entry_row<'a>(
        &'a self,
        index: usize,
        entry: &'a AuthorizedKeyEntry,
        ignored_note: Option<&str>,
        tab: TabId,
    ) -> Element<'a, Message> {
        let mut file = visible_text(&entry.display_file_path());
        if entry.source_file == keys::DEFAULT_SECONDARY_PATH
            && let Some(note) = ignored_note
        {
            file = format!("{file} ({note})");
        }
        let options = if entry.options.is_empty() {
            String::new()
        } else {
            visible_text(&entry.options)
        };
        let remove = button(text(fl!("ui-tool-authkeys-remove")).size(font_size::CAPTION))
            .style(styles::subtle)
            .on_press_maybe(
                (!self.busy).then(|| Self::send(tab, AuthorizedKeysMessage::AskRemove(index))),
            );
        row![
            text(visible_text(&entry.key_type))
                .size(font_size::BODY)
                .font(super::BOX_FONT)
                .width(COLUMNS.key_type),
            text(visible_text(&entry.fingerprint))
                .size(font_size::BODY)
                .font(super::BOX_FONT)
                .width(COLUMNS.fingerprint),
            text(options)
                .size(font_size::BODY)
                .font(super::BOX_FONT)
                .width(COLUMNS.options),
            text(visible_text(&entry.comment))
                .size(font_size::BODY)
                .width(COLUMNS.comment),
            text(file)
                .size(font_size::BODY)
                .style(text::secondary)
                .width(COLUMNS.file),
            container(remove).width(COLUMNS.action),
        ]
        .spacing(spacing::SM)
        .align_y(Alignment::Center)
        .into()
    }

    fn add_card<'a>(&'a self, tab: TabId) -> Element<'a, Message> {
        let send = move |message| Self::send(tab, message);
        let key = text_input(
            fl!("ui-tool-authkeys-key-placeholder").as_str(),
            &self.key_input,
        )
        .on_input(move |value| send(AuthorizedKeysMessage::KeyEdited(value)))
        .on_submit(send(AuthorizedKeysMessage::Add))
        .padding(super::INPUT_PADDING)
        .size(font_size::BODY)
        .font(super::BOX_FONT);
        let options = text_input(
            fl!("ui-tool-authkeys-options-placeholder").as_str(),
            &self.options_input,
        )
        .on_input(move |value| send(AuthorizedKeysMessage::OptionsEdited(value)))
        .on_submit(send(AuthorizedKeysMessage::Add))
        .padding(super::INPUT_PADDING)
        .size(font_size::BODY)
        .font(super::BOX_FONT);
        let add = super::action_button(
            fl!("ui-tool-authkeys-add"),
            true,
            (!self.busy && !self.key_input.trim().is_empty())
                .then(|| send(AuthorizedKeysMessage::Add)),
        );
        container(
            column![
                super::field_label(fl!("ui-tool-authkeys-key-label")),
                key,
                super::field_label(fl!("ui-tool-authkeys-options-label")),
                options,
                add,
            ]
            .spacing(spacing::SM),
        )
        .padding(spacing::MD)
        .style(styles::card)
        .into()
    }
}

/// What an error says: a fixed sentence, never the server's words.
fn error_text(error: KeysError) -> String {
    match error {
        KeysError::InvalidPublicKey => fl!("ui-tool-authkeys-error-invalid-key"),
        KeysError::InvalidOptions => fl!("ui-tool-authkeys-error-invalid-options"),
        KeysError::SymlinkRefused => fl!("ui-tool-authkeys-error-symlink"),
        KeysError::UnsafeFile => fl!("ui-tool-authkeys-error-unsafe-file"),
        KeysError::LastKeyProtected => fl!("ui-tool-authkeys-error-last-key"),
        KeysError::KeyNotFound => fl!("ui-tool-authkeys-error-not-found"),
        KeysError::NoAwk => fl!("ui-tool-authkeys-error-no-awk"),
        KeysError::NoRemoteResult => fl!("ui-tool-authkeys-error-no-result"),
        KeysError::InvalidTarget => fl!("ui-tool-authkeys-error-invalid-target"),
        KeysError::InvalidTargetControlCharacter => fl!("ui-tool-authkeys-error-control-char"),
        KeysError::FilesDisabled => fl!("ui-tool-authkeys-error-files-disabled"),
        KeysError::RemoteCommandFailed {
            exit_status: Some(code),
        } => fl!("ui-tool-authkeys-error-remote-exit", code = code),
        KeysError::RemoteCommandFailed { exit_status: None } => {
            fl!("ui-tool-authkeys-error-remote-refused")
        }
        KeysError::ConnectionFailed => fl!("ui-tool-authkeys-error-connection"),
        KeysError::MalformedListing | KeysError::Unavailable => {
            fl!("ui-tool-authkeys-error-unexpected")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use heimdall_app::tools::{ToolContext, ToolId};
    use heimdall_app::{App, AppConfig, Message as AppMessage, ToolsMessage};
    use heimdall_ssh::AgentSource;
    use heimdall_term::GridSize;

    /// A real tab identifier: only the application hands them out.
    fn a_tab() -> TabId {
        let dir = tempfile::tempdir().expect("dir");
        let mut app = App::new(AppConfig {
            profiles_file: dir.path().join("profiles.toml"),
            known_hosts: dir.path().join("known_hosts"),
            legacy_dir: None,
            agent: AgentSource::Disabled,
            initial_grid: GridSize { cols: 80, rows: 24 },
            files_start: dir.path().to_owned(),
            system_credentials: heimdall_app::SystemCredentials::memory(),
        });
        let _ = app.update(AppMessage::Tools(ToolsMessage::Open {
            tool: ToolId::AuthorizedKeys,
            title: String::new(),
            context: ToolContext::default(),
        }));
        app.reachable_tabs().first().copied().expect("a tab")
    }

    #[test]
    fn every_error_has_a_sentence_without_the_servers_words() {
        for error in [
            KeysError::InvalidPublicKey,
            KeysError::InvalidOptions,
            KeysError::SymlinkRefused,
            KeysError::UnsafeFile,
            KeysError::LastKeyProtected,
            KeysError::RemoteCommandFailed {
                exit_status: Some(3),
            },
            KeysError::RemoteCommandFailed { exit_status: None },
            KeysError::ConnectionFailed,
            KeysError::KeyNotFound,
            KeysError::NoAwk,
            KeysError::InvalidTarget,
            KeysError::NoRemoteResult,
            KeysError::FilesDisabled,
            KeysError::InvalidTargetControlCharacter,
            KeysError::MalformedListing,
            KeysError::Unavailable,
        ] {
            let said = error_text(error);
            assert!(!said.is_empty(), "{error:?}");
            assert!(!said.contains("ui-tool-authkeys"), "{error:?}: {said}");
        }
    }

    #[test]
    fn only_the_type_and_the_remove_column_have_a_fixed_width() {
        // The remove button must stay visible in a narrow room: every text column shares
        // what is left instead of claiming a width of its own.
        assert_eq!(COLUMNS.key_type, Length::Fixed(TYPE_WIDTH));
        assert_eq!(COLUMNS.action, Length::Fixed(ACTION_WIDTH));
        for shared in [
            COLUMNS.fingerprint,
            COLUMNS.options,
            COLUMNS.comment,
            COLUMNS.file,
        ] {
            assert!(
                matches!(shared, Length::FillPortion(portion) if portion > 0),
                "{shared:?}"
            );
        }
        assert!(TYPE_WIDTH + ACTION_WIDTH < 250.0);
    }

    #[test]
    fn a_hostile_comment_is_written_out_before_it_is_shown() {
        let said = visible_text("alice\u{202E}gnp.exe\u{1B}[2J\r\nnext");
        assert!(!said.chars().any(|c| c.is_control() || c == '\u{202E}'));
        assert!(said.contains("\\u{202E}") && said.contains("\\u{001B}"));
    }

    #[test]
    fn no_session_means_nothing_is_chosen_and_nothing_runs() {
        let mut pane = AuthorizedKeysPane::default();
        let tab = a_tab();
        assert!(pane.set_shells(tab, Vec::new(), None).is_none());
        assert!(pane.selected.is_none());
        // A removal, an add or a refresh with no session do nothing and say nothing.
        let _ = pane.update(tab, AuthorizedKeysMessage::Refresh);
        let _ = pane.update(tab, AuthorizedKeysMessage::KeyEdited("x".to_owned()));
        let _ = pane.update(tab, AuthorizedKeysMessage::Add);
        assert!(!pane.busy);
        assert!(pane.status.is_none());
    }

    #[test]
    fn a_removal_is_asked_before_it_runs_and_the_last_key_is_said() {
        use heimdall_core::tools::authorized_keys::{KeyList, parse_lines};
        let blob = "A".repeat(68);
        let line = format!("ssh-ed25519 {blob} only");
        let list = KeyList {
            entries: parse_lines(&line),
            inspected_files: vec![".ssh/authorized_keys".to_owned()],
            files_source: FilesSource::Default,
            not_inspected: Vec::new(),
        };
        assert_eq!(list.entries.len(), 1);
        let mut pane = AuthorizedKeysPane {
            list: Some(list),
            ..AuthorizedKeysPane::default()
        };
        let tab = a_tab();
        let _ = pane.update(tab, AuthorizedKeysMessage::AskRemove(0));
        let pending = pane.pending.clone().expect("asked");
        assert!(pending.last);
        assert!(pane.confirm_text(&pending).is_some());
        // Dropped, it never runs.
        let _ = pane.update(tab, AuthorizedKeysMessage::CancelRemove);
        assert!(pane.pending.is_none());
        assert!(!pane.busy);
    }

    #[test]
    fn a_key_that_is_not_the_last_is_not_flagged_as_the_last() {
        use heimdall_core::tools::authorized_keys::{KeyList, parse_lines};
        let text = format!(
            "ssh-ed25519 {} one\nssh-ed25519 {} two\n",
            "A".repeat(68),
            "B".repeat(68)
        );
        let list = KeyList {
            entries: parse_lines(&text),
            inspected_files: vec![".ssh/authorized_keys".to_owned()],
            files_source: FilesSource::Default,
            not_inspected: Vec::new(),
        };
        assert_eq!(list.entries.len(), 2);
        let mut pane = AuthorizedKeysPane {
            list: Some(list),
            ..AuthorizedKeysPane::default()
        };
        let tab = a_tab();
        // Only a yes to the last-key warning lifts the server-side guard; here there is none.
        let _ = pane.update(tab, AuthorizedKeysMessage::AskRemove(1));
        assert!(!pane.pending.clone().expect("asked").last);
    }

    fn done(result: Result<MutationKind, KeysError>, file: &str, source: FilesSource) -> Mutation {
        Mutation {
            result,
            list: None,
            file: Some(file.to_owned()),
            files_source: Some(source),
        }
    }

    #[test]
    fn a_success_names_the_file_and_says_when_the_default_files_were_used() {
        let mut pane = AuthorizedKeysPane::default();
        pane.mutated(done(
            Ok(MutationKind::Removed),
            ".ssh/extra",
            FilesSource::Effective,
        ));
        let (said, error) = pane.status.clone().expect("status");
        let said = said.text();
        assert!(!error);
        assert!(said.contains(".ssh/extra"), "{said}");
        assert!(
            !said.contains('\n'),
            "no extra line when the server's files were read"
        );

        pane.mutated(done(
            Ok(MutationKind::Added),
            ".ssh/authorized_keys",
            FilesSource::Default,
        ));
        let (said, error) = pane.status.clone().expect("status");
        let said = said.text();
        assert!(!error);
        assert!(said.contains(".ssh/authorized_keys"), "{said}");
        assert_eq!(said.lines().count(), 2, "{said}");
        assert!(said.ends_with(&fl!("ui-tool-authkeys-status-default-files")));

        // A server-supplied name is shown written out, never raw.
        pane.mutated(done(
            Ok(MutationKind::Removed),
            ".ssh/a\u{202E}b",
            FilesSource::Effective,
        ));
        let (said, _) = pane.status.clone().expect("status");
        let said = said.text();
        assert!(!said.contains('\u{202E}'), "{said}");
    }

    #[test]
    fn a_reread_with_no_session_does_not_keep_the_failure_for_later() {
        let mut pane = AuthorizedKeysPane::default();
        let failed = done(
            Err(KeysError::ConnectionFailed),
            ".ssh/authorized_keys",
            FilesSource::Default,
        );
        let _ = pane.update(a_tab(), AuthorizedKeysMessage::Mutated(0, Box::new(failed)));
        assert!(!pane.keep_status, "no shell: nothing was read again");
        assert!(!pane.busy);
        assert!(pane.status.as_ref().is_some_and(|(_, error)| *error));
    }

    #[test]
    fn a_broken_connection_leaves_the_outcome_unknown_so_the_list_is_read_again() {
        assert!(AuthorizedKeysPane::outcome_unknown(&done(
            Err(KeysError::ConnectionFailed),
            ".ssh/authorized_keys",
            FilesSource::Default,
        )));
        for result in [
            Ok(MutationKind::Added),
            Err(KeysError::LastKeyProtected),
            Err(KeysError::UnsafeFile),
        ] {
            assert!(!AuthorizedKeysPane::outcome_unknown(&done(
                result,
                ".ssh/authorized_keys",
                FilesSource::Default,
            )));
        }
        // The listing that follows does not overwrite the failure's words.
        let mut pane = AuthorizedKeysPane::default();
        pane.mutated(done(
            Err(KeysError::ConnectionFailed),
            ".ssh/authorized_keys",
            FilesSource::Default,
        ));
        let failure = pane
            .status
            .as_ref()
            .map(|(said, error)| (said.text(), *error))
            .expect("status");
        pane.keep_status = true;
        pane.busy = true;
        let list = KeyList {
            entries: Vec::new(),
            inspected_files: Vec::new(),
            files_source: FilesSource::Default,
            not_inspected: Vec::new(),
        };
        let _ = pane.update(a_tab(), AuthorizedKeysMessage::Listed(0, Ok(list)));
        assert_eq!(
            pane.status
                .as_ref()
                .map(|(said, error)| (said.text(), *error)),
            Some(failure)
        );
        assert!(pane.list.is_some() && !pane.keep_status && !pane.busy);
    }

    #[test]
    fn what_is_said_is_written_when_shown() {
        use super::super::localized_text::support::deferred;

        let mut pane = AuthorizedKeysPane::default();
        pane.mutated(done(
            Err(KeysError::UnsafeFile),
            ".ssh/authorized_keys",
            FilesSource::Default,
        ));
        assert!(deferred(pane.status.as_ref().map(|(said, _)| said)));
    }
}
