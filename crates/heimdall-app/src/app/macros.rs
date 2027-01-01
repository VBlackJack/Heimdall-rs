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

//! Terminal macros, as the C# ones: what is typed into a session recorded with its pauses,
//! named and kept beside the profiles, then typed again into any session from its tab's
//! menu, as long as wanted, until it ends or is stopped.

use std::time::{Duration, Instant};

use heimdall_core::macros::{Kept, MacroEntry, Macros, TerminalMacro, Unusable, macros_path};
use heimdall_core::redaction::is_hidden_input_prompt;
use heimdall_core::store::StoreError;
use heimdall_term::Terminal;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use super::{App, Dialog, Effect, Notice, Phase, Tab, TabId};
use crate::macro_player::MacroOutcome;

/// Inputs closer than this after one not ending a line are recorded as one: the letters of
/// a word, not each a step.
const MERGE_WITHIN: Duration = Duration::from_millis(400);

/// How much of the cursor's line is read for a prompt, in characters, as the C#
/// `MacroRecordingBuffer.MaxLineTailChars`.
const PROMPT_LINE_TAIL_CHARS: usize = 512;

/// The keys that end what is typed at a prompt without an Enter: end of text (Ctrl+C) and end of
/// transmission (Ctrl+D).
const END_OF_TEXT: u8 = 0x03;
const END_OF_TRANSMISSION: u8 = 0x04;

/// A macro being recorded from what is typed into a tab.
#[derive(Debug)]
pub struct MacroRecording {
    entries: Vec<MacroEntry>,
    last: Instant,
    /// Input typed at a password prompt is being left out, until the line is ended.
    at_password_prompt: bool,
}

impl MacroRecording {
    fn new() -> Self {
        Self {
            entries: Vec::new(),
            last: Instant::now(),
            at_password_prompt: false,
        }
    }

    /// The inputs recorded so far.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether nothing was recorded yet.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// `bytes` typed now into `terminal`, left out when the cursor stands on a password prompt
    /// (the C# macro recording does the same): the secret must not end up in a macro file. What
    /// is left out includes the Enter (or Ctrl+C, Ctrl+D) that ends the line, and recording resumes
    /// after it.
    pub(super) fn note_typed(&mut self, bytes: &[u8], terminal: &Terminal) {
        if !self.at_password_prompt && cursor_row_is_password_prompt(terminal) {
            self.at_password_prompt = true;
        }
        if self.at_password_prompt {
            if bytes
                .iter()
                .any(|byte| matches!(*byte, b'\r' | b'\n' | END_OF_TEXT | END_OF_TRANSMISSION))
            {
                self.at_password_prompt = false;
            }
            return;
        }
        self.note(bytes);
    }

    /// `bytes` typed now.
    pub(super) fn note(&mut self, bytes: &[u8]) {
        let now = Instant::now();
        let since = now.duration_since(self.last);
        self.last = now;
        let input = String::from_utf8_lossy(bytes);
        if let Some(previous) = self.entries.last_mut()
            && since < MERGE_WITHIN
            && !previous.input.ends_with('\r')
        {
            previous.input.push_str(&input);
            return;
        }
        let delay_ms = if self.entries.is_empty() {
            0
        } else {
            u32::try_from(since.as_millis()).unwrap_or(u32::MAX)
        };
        self.entries.push(MacroEntry {
            input: input.into_owned(),
            delay_ms,
            expect: None,
        });
    }
}

/// Whether the cursor's line, wrapped rows joined, up to the cursor, ends in a prompt for
/// hidden input.
fn cursor_row_is_password_prompt(terminal: &Terminal) -> bool {
    is_hidden_input_prompt(&terminal.cursor_line_tail(PROMPT_LINE_TAIL_CHARS))
}

/// A macro being typed into a tab.
#[derive(Debug)]
pub struct MacroPlaying {
    /// Its name.
    pub name: String,
    stop: CancellationToken,
    output: mpsc::UnboundedSender<Vec<u8>>,
}

impl MacroPlaying {
    /// What the session showed, for what the macro waits for.
    pub(super) fn saw(&self, bytes: &[u8]) {
        let _ = self.output.send(bytes.to_vec());
    }

    /// Stops it where it is.
    pub(super) fn stop(&self) {
        self.stop.cancel();
    }
}

/// A step of the macros.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MacroMessage {
    /// Record what is typed into this tab.
    Record(TabId),
    /// Stop recording it, and ask the macro's name.
    StopRecording(TabId),
    /// The name typed so far.
    NameEdited(String),
    /// Type the macro of this name into this tab.
    Play {
        /// The tab.
        tab: TabId,
        /// The macro.
        name: String,
    },
    /// Stop the macro typed into this tab.
    Stop(TabId),
    /// The macro typed into this tab ended.
    Finished {
        /// The tab.
        tab: TabId,
        /// How.
        outcome: MacroOutcome,
    },
    /// Forget the macro of this name, asked first as the C# asks.
    AskDelete(String),
    /// Open the editor of the macro of this name.
    Edit(String),
    /// A change in the macro editor.
    Draft(super::macro_editor::MacroEdit),
}

/// What a tab's Macros menu offers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MacroMenu {
    /// Inputs recorded so far, while recording.
    pub recording: Option<usize>,
    /// The macro being typed, while one is.
    pub playing: Option<String>,
    /// The macros kept, by name.
    pub macros: Vec<String>,
    /// Their file is not in use.
    pub unusable: bool,
}

/// Whether macros can be recorded and typed in `tab`: a terminal connected.
fn takes_macros(tab: &Tab) -> bool {
    tab.phase == Phase::Connected
        && tab.sink.is_some()
        && tab.files.is_none()
        && tab.desktop.is_none()
}

impl App {
    /// The macros kept.
    #[must_use]
    pub fn macros(&self) -> &[TerminalMacro] {
        self.macros.all()
    }

    /// Why the macros' file is not in use, when it is not.
    #[must_use]
    pub fn macros_unusable(&self) -> Option<Unusable> {
        self.macros.unusable()
    }

    /// What `tab`'s Macros menu offers; `None` for a tab that takes no macro.
    #[must_use]
    pub fn macro_menu(&self, tab: &Tab) -> Option<MacroMenu> {
        takes_macros(tab).then(|| MacroMenu {
            recording: tab.macro_recording.as_ref().map(MacroRecording::len),
            playing: tab
                .macro_playing
                .as_ref()
                .map(|playing| playing.name.clone()),
            macros: self
                .macros
                .all()
                .iter()
                .map(|kept| kept.name.clone())
                .collect(),
            unusable: self.macros.unusable().is_some(),
        })
    }

    /// A step of the macros.
    pub(super) fn macro_message(&mut self, message: MacroMessage) -> Vec<Effect> {
        match message {
            MacroMessage::Record(tab) => {
                if let Some(tab) = self.tab_mut(tab).filter(|tab| takes_macros(tab)) {
                    tab.macro_recording = Some(MacroRecording::new());
                }
                Vec::new()
            }
            MacroMessage::StopRecording(tab) => {
                let recorded = self.tab_mut(tab).and_then(|tab| tab.macro_recording.take());
                match recorded {
                    Some(recorded) if !recorded.is_empty() => {
                        self.dialog = Some(Dialog::SaveMacro {
                            name: String::new(),
                            entries: recorded.entries,
                            problem: None,
                        });
                    }
                    Some(_) => self.tell(Notice::MacroNothingRecorded),
                    None => {}
                }
                Vec::new()
            }
            MacroMessage::NameEdited(typed) => {
                if let Some(Dialog::SaveMacro { name, problem, .. }) = self.dialog.as_mut() {
                    *name = typed;
                    *problem = None;
                }
                Vec::new()
            }
            MacroMessage::Play { tab, name } => self.play_macro(tab, &name),
            MacroMessage::Stop(tab) => {
                if let Some(playing) = self.tab(tab).and_then(|tab| tab.macro_playing.as_ref()) {
                    playing.stop();
                }
                Vec::new()
            }
            MacroMessage::Finished { tab, outcome } => {
                let ended = self.tab_mut(tab).and_then(|tab| tab.macro_playing.take());
                if let Some(ended) = ended {
                    self.tell(Notice::MacroEnded {
                        name: ended.name,
                        outcome,
                    });
                }
                Vec::new()
            }
            MacroMessage::AskDelete(name) => {
                if self.macros.get(&name).is_some() {
                    self.dialog = Some(Dialog::ConfirmDeleteMacro(name));
                }
                Vec::new()
            }
            MacroMessage::Edit(name) => {
                self.edit_macro(&name);
                Vec::new()
            }
            MacroMessage::Draft(edit) => {
                self.macro_edit(edit);
                Vec::new()
            }
        }
    }

    /// The macro `name` forgotten, as the user agreed to.
    pub(super) fn delete_macro(&mut self, name: &str) {
        if self.macros.get(name).is_none() {
            return;
        }
        let deleted = self.keep_macros(
            |macros| {
                macros.remove(name);
            },
            Notice::MacroDeleted(name.to_owned()),
        );
        if let Err(error) = deleted {
            self.dialog = Some(Dialog::save_failed(&error));
        }
    }

    /// The macro recorded, named as the user typed: kept, in place of one of that name.
    pub(super) fn save_macro(&mut self, typed: &str, entries: Vec<MacroEntry>) {
        let name = typed.trim();
        if name.is_empty() {
            // Asked again, nothing lost.
            self.dialog = Some(Dialog::SaveMacro {
                name: String::new(),
                entries,
                problem: None,
            });
            return;
        }
        let recorded = TerminalMacro {
            name: name.to_owned(),
            entries: entries.clone(),
        };
        let saved = self.keep_macros(
            |macros| macros.put(recorded),
            Notice::MacroSaved(name.to_owned()),
        );
        if let Err(error) = saved {
            // What was recorded is in no file yet: asked again, to try once more.
            self.dialog = Some(Dialog::SaveMacro {
                name: typed.to_owned(),
                entries,
                problem: Some(error.to_string()),
            });
        }
    }

    /// `change` made to the macros kept beside the profiles, then `done` said; a dialog
    /// tells of a copy made first, or that the change is in no file, `done` then unsaid.
    ///
    /// # Errors
    ///
    /// The file could not be read, copied or written: nothing changed.
    pub(super) fn keep_macros(
        &mut self,
        change: impl FnOnce(&mut Macros),
        done: Notice,
    ) -> Result<(), StoreError> {
        match self
            .macros
            .change(&macros_path(&self.config.profiles_file), change)?
        {
            Kept::InFile => self.tell(done),
            Kept::InFileAfterCopy(copy) => {
                self.tell(done);
                self.dialog = Some(Dialog::MacrosCopied { copy });
            }
            Kept::ForTheRun => self.dialog = Some(Dialog::MacrosForTheRun),
        }
        Ok(())
    }

    /// The macro `name` typed into `tab`, one at a time.
    fn play_macro(&mut self, tab_id: TabId, name: &str) -> Vec<Effect> {
        let Some(found) = self.macros.get(name).cloned() else {
            return Vec::new();
        };
        let Some(tab) = self
            .tab_mut(tab_id)
            .filter(|tab| takes_macros(tab) && tab.macro_playing.is_none())
        else {
            return Vec::new();
        };
        let Some(sink) = tab.sink.clone() else {
            return Vec::new();
        };
        let (output, shown) = mpsc::unbounded_channel();
        let stop = CancellationToken::new();
        tab.typed = true;
        tab.macro_playing = Some(MacroPlaying {
            name: found.name.clone(),
            stop: stop.clone(),
            output,
        });
        vec![Effect::PlayMacro {
            tab: tab_id,
            run: Box::pin(crate::macro_player::play(found.entries, sink, shown, stop)),
        }]
    }
}

#[cfg(test)]
mod tests {
    use heimdall_term::{GridSize, Terminal, TerminalConfig};

    use super::MacroRecording;

    fn terminal() -> Terminal {
        Terminal::new(GridSize { cols: 40, rows: 4 }, TerminalConfig::default())
    }

    fn recorded(recording: &MacroRecording) -> String {
        recording
            .entries
            .iter()
            .map(|entry| entry.input.as_str())
            .collect()
    }

    #[test]
    fn a_password_typed_at_a_prompt_is_not_recorded_but_a_command_is() {
        let mut term = terminal();
        let mut recording = MacroRecording::new();
        term.feed(b"user@host:~$ ");
        recording.note_typed(b"ls\r", &term);
        term.feed(b"ls\r\n[sudo] password for user: ");
        recording.note_typed(b"hunter2", &term);
        recording.note_typed(b"\r", &term);
        term.feed(b"\r\nuser@host:~$ ");
        recording.note_typed(b"whoami\r", &term);
        assert_eq!(recorded(&recording), "ls\rwhoami\r");
    }

    #[test]
    fn every_hidden_input_prompt_is_left_out_even_wrapped_or_pasted_while_scrolled_up() {
        for prompt in [
            "Enter passphrase (empty for no passphrase): ",
            "Enter same passphrase again: ",
            "Enter PEM pass phrase:",
            "Password (again):",
            "Kennwort:",
        ] {
            let mut term = terminal();
            let mut recording = MacroRecording::new();
            term.feed(prompt.as_bytes());
            recording.note_typed(b"secret\r", &term);
            assert_eq!(recorded(&recording), "", "{prompt}");
        }
        // A prompt wrapped over two rows of a narrow pane.
        let mut term = Terminal::new(GridSize { cols: 12, rows: 6 }, TerminalConfig::default());
        let mut recording = MacroRecording::new();
        term.feed(b"Enter passphrase (empty for no passphrase): ");
        recording.note_typed(b"secret\r", &term);
        assert_eq!(recorded(&recording), "");
        // A paste never scrolls to the bottom: the cursor line is read where the cursor is.
        let mut term = Terminal::new(GridSize { cols: 40, rows: 3 }, TerminalConfig::default());
        for line in 0..10 {
            term.feed(format!("line {line}\r\n").as_bytes());
        }
        term.feed(b"Password: ");
        term.scroll(5);
        assert!(term.display_offset() > 0);
        let mut recording = MacroRecording::new();
        recording.note_typed(b"secret", &term);
        assert_eq!(recorded(&recording), "");
    }

    #[test]
    fn a_prompt_ending_at_the_last_column_is_still_a_prompt() {
        let mut term = Terminal::new(GridSize { cols: 9, rows: 4 }, TerminalConfig::default());
        let mut recording = MacroRecording::new();
        term.feed(b"Kennwort:");
        recording.note_typed(b"secret\r", &term);
        assert_eq!(recorded(&recording), "");
    }

    #[test]
    fn ctrl_c_and_ctrl_d_end_the_skipped_input() {
        for key in [b"\x03", b"\x04"] {
            let mut term = terminal();
            let mut recording = MacroRecording::new();
            term.feed(b"Password: ");
            recording.note_typed(b"sec", &term);
            recording.note_typed(key, &term);
            term.feed(b"\r\n$ ");
            recording.note_typed(b"ls\r", &term);
            assert_eq!(recorded(&recording), "ls\r");
        }
    }

    #[test]
    fn the_enter_ends_the_skipped_line_and_a_prompt_still_on_screen_skips_the_next() {
        let mut term = terminal();
        let mut recording = MacroRecording::new();
        term.feed(b"Password: ");
        recording.note_typed(b"secret\r", &term);
        recording.note_typed(b"date\r", &term);
        assert_eq!(
            recorded(&recording),
            "",
            "the cursor still stands on the prompt"
        );
        term.feed(b"\r\n$ ");
        recording.note_typed(b"date\r", &term);
        assert_eq!(recorded(&recording), "date\r");
    }
}
