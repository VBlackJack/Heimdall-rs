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

//! Recording a session as an asciinema `.cast` file and exporting it, as the C#
//! `AsciinemaCastRecorder`, `CastRecordingExporter` and `LastCastRecordingStore`: from a tab's
//! menu, "Record session (.cast)" starts a recording that lives in memory only, and stopping
//! it asks whether to mask the secrets (masked by default), then where to save the file. A
//! recording whose session ends, or whose tab closes, is kept as the last recording, one for
//! the whole window, and "Export the last recording" in a tab's menu exports it later.
//!
//! The recorder is [`heimdall_core::cast::CastRecorder`]: output and resizes, never input.
//! The recording can hold what the server echoed, so it is never written until it is
//! exported, never logged, and wiped when dropped.
//!
//! Deliberate differences from the C#: a recording that was serialized stays kept until the
//! file is saved, so a refused masking, a failed write or a cancelled save dialog does not
//! lose it; and a recording too long for the masking rules to read whole is refused masked
//! (the C# masks the part it reads).

use std::sync::Arc;

use zeroize::Zeroizing;

use heimdall_core::cast::{CastError, CastRecorder};

use super::{App, Dialog, Effect, Notice, Phase, Tab};
use crate::driver::Purpose;
use crate::ids::TabId;

/// How the file is to be exported.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CastChoice {
    /// Detected secrets are replaced; the default.
    Mask,
    /// The recording as captured. Only an explicit pick lands here.
    Unmasked,
}

/// What the user does, and what the export reports.
#[derive(Clone)]
pub enum CastMessage {
    /// Start recording a tab's session.
    Start(TabId),
    /// Stop recording a tab's session and export it.
    Stop(TabId),
    /// Export the last recording kept.
    ExportLast,
    /// Mask or not, as asked by the dialog.
    Choose(CastChoice),
    /// A recording was serialized, as [`CastEffect::Serialize`] numbered it.
    Serialized {
        /// The serialization's number.
        run: u64,
        /// The file's text, or why there is none.
        outcome: Result<Arc<Zeroizing<String>>, CastError>,
    },
    /// A serialization could not run at all (its thread failed).
    SerializeFailed {
        /// The serialization's number.
        run: u64,
    },
    /// The save dialog and the write are over.
    Saved {
        /// The recording saved, as [`CastEffect::Save`] numbered it.
        serial: u64,
        /// How it ended.
        outcome: CastSaved,
    },
}

/// The text of a file is never in a `Debug` output.
impl std::fmt::Debug for CastMessage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Start(tab) => write!(f, "Start({})", tab.value()),
            Self::Stop(tab) => write!(f, "Stop({})", tab.value()),
            Self::ExportLast => f.write_str("ExportLast"),
            Self::Choose(choice) => write!(f, "Choose({choice:?})"),
            Self::Serialized { run, outcome } => {
                write!(f, "Serialized({run}, ok: {})", outcome.is_ok())
            }
            Self::SerializeFailed { run } => write!(f, "SerializeFailed({run})"),
            Self::Saved { serial, outcome } => write!(f, "Saved({serial}, {outcome:?})"),
        }
    }
}

/// How saving the file ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CastSaved {
    /// The file was written.
    Written {
        /// Where.
        path: String,
        /// The events it holds.
        events: usize,
    },
    /// The save dialog was closed without a file.
    Cancelled,
    /// The file could not be written, for this reason.
    Failed(String),
}

/// Work for the window, off the UI thread or in a dialog of the system.
#[derive(Clone)]
pub enum CastEffect {
    /// Serialize a recording, masked or not, and answer [`CastMessage::Serialized`].
    Serialize {
        /// The serialization's number.
        run: u64,
        /// The recording.
        recorder: Arc<CastRecorder>,
        /// Whether to mask its secrets.
        mask: bool,
    },
    /// Ask where to save `document`, write it there readable by its owner alone, and answer
    /// [`CastMessage::Saved`].
    Save {
        /// The recording saved.
        serial: u64,
        /// The name to offer.
        file_name: String,
        /// The file's text.
        document: Arc<Zeroizing<String>>,
        /// The events it holds.
        events: usize,
    },
}

/// The text of a file is never in a `Debug` output.
impl std::fmt::Debug for CastEffect {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Serialize { run, mask, .. } => write!(f, "CastSerialize({run}, mask: {mask})"),
            Self::Save { serial, events, .. } => write!(f, "CastSave({serial}, {events} events)"),
        }
    }
}

/// What the status bar says about a recording.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CastNotice {
    /// A recording started.
    Started,
    /// A recording without an event was not kept.
    EmptyNotKept,
    /// A recording was kept to be exported later.
    Kept,
    /// A recording was saved here, with this many events.
    Saved {
        /// Where.
        path: String,
        /// How many events.
        events: usize,
    },
    /// The save dialog was closed; the recording is kept.
    SaveCancelled,
    /// A masking rule ran out of time: nothing was written, the recording is kept.
    Refused(&'static str),
    /// The recording is too long to be masked: nothing was written, the recording is kept.
    TooLarge,
    /// The file could not be made or written, for this reason; the recording is kept.
    Failed(String),
    /// The text of the file could not be prepared at all; the recording is kept.
    NotPrepared,
}

/// What the dialog is doing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CastStage {
    /// Waiting for the choice.
    Asking,
    /// The recording is being serialized.
    Working,
}

/// The dialog "Mask secrets in .cast recording?".
#[derive(Debug, Clone)]
pub struct CastExport {
    /// The session's name.
    pub name: String,
    /// The recording is the last one kept, not one just stopped: closing the dialog keeps it.
    pub from_kept: bool,
    /// Events the recording holds.
    pub events: usize,
    /// A limit stopped the recording before its end.
    pub truncated: bool,
    /// What it is doing.
    pub stage: CastStage,
    serial: u64,
    run: u64,
    recorder: Arc<CastRecorder>,
}

impl PartialEq for CastExport {
    fn eq(&self, other: &Self) -> bool {
        self.serial == other.serial && self.run == other.run && self.stage == other.stage
    }
}

impl Eq for CastExport {}

/// The last recording, kept for an export.
#[derive(Debug, Clone)]
pub(super) struct KeptCast {
    serial: u64,
    name: String,
    recorder: Arc<CastRecorder>,
}

impl App {
    /// Whether `tab` can start a recording: a session of text, connected, recording none yet.
    #[must_use]
    pub fn can_record_cast(&self, tab: &Tab) -> bool {
        tab.cast.is_none()
            && tab.phase == Phase::Connected
            && tab.purpose == Purpose::Shell
            && tab.desktop.is_none()
            && tab.files.is_none()
    }

    /// Whether a recording is kept for "Export the last recording".
    #[must_use]
    pub fn has_kept_cast(&self) -> bool {
        self.kept_cast.is_some()
    }

    /// Applies a message about recordings.
    pub(super) fn cast_message(&mut self, message: CastMessage) -> Vec<Effect> {
        match message {
            CastMessage::Start(tab) => {
                self.start_cast(tab);
                Vec::new()
            }
            CastMessage::Stop(tab) => {
                self.stop_cast(tab);
                Vec::new()
            }
            CastMessage::ExportLast => {
                self.export_last_cast();
                Vec::new()
            }
            CastMessage::Choose(choice) => self.choose_cast_export(choice),
            CastMessage::Serialized { run, outcome } => self.cast_serialized(run, Some(outcome)),
            CastMessage::SerializeFailed { run } => self.cast_serialized(run, None),
            CastMessage::Saved { serial, outcome } => {
                self.cast_saved(serial, outcome);
                Vec::new()
            }
        }
    }

    /// Records `tab_id`'s session from now, at the size its terminal has.
    fn start_cast(&mut self, tab_id: TabId) {
        let Some(tab) = self.tab(tab_id).filter(|tab| self.can_record_cast(tab)) else {
            return;
        };
        let grid = tab.terminal.size();
        let recorder = CastRecorder::new(grid.cols, grid.rows, tab.display_title());
        if let Some(tab) = self.tab_mut(tab_id) {
            tab.cast = Some(recorder);
        }
        self.tell(Notice::Cast(CastNotice::Started));
    }

    /// Stops `tab_id`'s recording and asks how to export it.
    fn stop_cast(&mut self, tab_id: TabId) {
        let Some(tab) = self.tab_mut(tab_id) else {
            return;
        };
        let name = tab.display_title().to_owned();
        let Some(recorder) = tab.cast.take() else {
            return;
        };
        self.finish_cast(recorder, name);
    }

    /// A recording that is over: asked about when nothing else is, else kept.
    fn finish_cast(&mut self, mut recorder: CastRecorder, name: String) {
        recorder.stop();
        if !recorder.has_events() {
            self.tell(Notice::Cast(CastNotice::EmptyNotKept));
            return;
        }
        let kept = self.keep_cast_quietly(recorder, name);
        if self.dialog.is_some() {
            self.tell(Notice::Cast(CastNotice::Kept));
            return;
        }
        self.ask_cast_export(&kept, false);
    }

    /// Keeps a recording whose session ended or whose tab closed, as the C#
    /// `LastCastRecordingStore.Keep`; one without an event is said to be dropped.
    pub(super) fn keep_cast(&mut self, mut recorder: CastRecorder, name: String) {
        recorder.stop();
        if !recorder.has_events() {
            self.tell(Notice::Cast(CastNotice::EmptyNotKept));
            return;
        }
        self.keep_cast_quietly(recorder, name);
        self.tell(Notice::Cast(CastNotice::Kept));
    }

    /// Puts a stopped recording in the slot of the last one.
    fn keep_cast_quietly(&mut self, recorder: CastRecorder, name: String) -> KeptCast {
        self.cast_serial += 1;
        let kept = KeptCast {
            serial: self.cast_serial,
            name,
            recorder: Arc::new(recorder),
        };
        self.kept_cast = Some(kept.clone());
        kept
    }

    /// After `tab_id`'s connection moved on: a recording of a session no longer connected is
    /// kept.
    pub(super) fn follow_cast(&mut self, tab_id: TabId) {
        let Some(tab) = self
            .tab_mut(tab_id)
            .filter(|tab| tab.cast.is_some() && tab.phase != Phase::Connected)
        else {
            return;
        };
        let name = tab.display_title().to_owned();
        if let Some(recorder) = tab.cast.take() {
            self.keep_cast(recorder, name);
        }
    }

    /// Adds `bytes`, output of `tab_id`, to its recording.
    pub(super) fn record_cast(&mut self, tab_id: TabId, bytes: &[u8]) {
        if let Some(cast) = self.tab_mut(tab_id).and_then(|tab| tab.cast.as_mut()) {
            cast.write_output(bytes);
        }
    }

    /// Opens the export of the last recording kept, when no other dialog is open.
    fn export_last_cast(&mut self) {
        if self.dialog.is_some() {
            return;
        }
        if let Some(kept) = self.kept_cast.clone() {
            self.ask_cast_export(&kept, true);
        }
    }

    fn ask_cast_export(&mut self, kept: &KeptCast, from_kept: bool) {
        self.dialog = Some(Dialog::CastExport(Box::new(CastExport {
            name: kept.name.clone(),
            from_kept,
            events: kept.recorder.event_count(),
            truncated: kept.recorder.was_truncated(),
            stage: CastStage::Asking,
            serial: kept.serial,
            run: 0,
            recorder: Arc::clone(&kept.recorder),
        })));
    }

    /// The dialog closed without an answer: a recording just stopped is discarded, as the C#
    /// words it; the last one kept stays.
    pub(super) fn cast_export_dismissed(&mut self, export: &CastExport) {
        if !export.from_kept
            && export.stage == CastStage::Asking
            && self
                .kept_cast
                .as_ref()
                .is_some_and(|kept| kept.serial == export.serial)
        {
            self.kept_cast = None;
        }
    }

    /// Enter in the dialog: the default answer, which masks.
    pub(super) fn confirm_cast_export(&mut self) -> Vec<Effect> {
        self.choose_cast_export(CastChoice::Mask)
    }

    /// Serializes the recording as asked; nothing is asked twice.
    fn choose_cast_export(&mut self, choice: CastChoice) -> Vec<Effect> {
        self.cast_run += 1;
        let run = self.cast_run;
        let Some(Dialog::CastExport(export)) = &mut self.dialog else {
            return Vec::new();
        };
        if export.stage != CastStage::Asking {
            return Vec::new();
        }
        export.stage = CastStage::Working;
        export.run = run;
        vec![Effect::Cast(CastEffect::Serialize {
            run,
            recorder: Arc::clone(&export.recorder),
            mask: choice == CastChoice::Mask,
        })]
    }

    /// The file's text is ready: where to save it is asked. A refusal or a failure is said and
    /// the recording stays kept.
    fn cast_serialized(
        &mut self,
        run: u64,
        outcome: Option<Result<Arc<Zeroizing<String>>, CastError>>,
    ) -> Vec<Effect> {
        let Some(Dialog::CastExport(export)) = &self.dialog else {
            return Vec::new();
        };
        if export.run != run {
            return Vec::new();
        }
        let (serial, events, name) = (export.serial, export.events, export.name.clone());
        self.dialog = None;
        match outcome {
            Some(Ok(document)) => vec![Effect::Cast(CastEffect::Save {
                serial,
                file_name: heimdall_core::cast::export_file_name(
                    &name,
                    std::time::SystemTime::now(),
                ),
                document,
                events,
            })],
            Some(Err(CastError::Refused { rule })) => {
                self.tell(Notice::Cast(CastNotice::Refused(rule)));
                Vec::new()
            }
            Some(Err(CastError::TooLarge)) => {
                self.tell(Notice::Cast(CastNotice::TooLarge));
                Vec::new()
            }
            None => {
                self.tell(Notice::Cast(CastNotice::NotPrepared));
                Vec::new()
            }
        }
    }

    /// The save is over: a file written clears the recording kept; anything else leaves it.
    fn cast_saved(&mut self, serial: u64, outcome: CastSaved) {
        match outcome {
            CastSaved::Written { path, events } => {
                if self
                    .kept_cast
                    .as_ref()
                    .is_some_and(|kept| kept.serial == serial)
                {
                    self.kept_cast = None;
                }
                self.tell(Notice::Cast(CastNotice::Saved { path, events }));
            }
            CastSaved::Cancelled => self.tell(Notice::Cast(CastNotice::SaveCancelled)),
            CastSaved::Failed(reason) => self.tell(Notice::Cast(CastNotice::Failed(reason))),
        }
    }
}
