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

//! A terminal session recorded as an asciinema v2 file (`.cast`, one JSON header line and
//! one `[time, "o", data]` line per event), as the C# `AsciinemaCastRecorder`.
//!
//! What it records, as the C# does: the output the server sent (`"o"`) and the size of the
//! terminal when it changes (`"r"`, `"COLSxROWS"`). It never records input: what is typed
//! (a password at a prompt included) is not an event, so a recording holds a secret only if
//! the server echoed it. The header holds the version, the size, the start as a Unix time, an
//! environment of `TERM` alone and the title the session had (its display name, which can be
//! a host name); never the user's name or the machine's.
//!
//! The recording lives in memory until it is exported: nothing is written while it runs. It is
//! bounded: past [`MAX_RECORDED_BYTES`] of text or [`MAX_EVENTS`] events it stops taking more
//! and says it was truncated. Output is decoded as UTF-8 across chunks, so a character split
//! between two reads is whole in the recording, and an invalid byte becomes U+FFFD.
//!
//! The export can mask secrets ([`CastRecorder::serialize`]) with the rules of
//! [`crate::redaction`], failing closed: when a rule runs out of time, or the text is too long
//! for the rules to read whole, nothing is returned rather than a partly masked file.
//!
//! Best effort, as every masking of the engine: a secret of a shape no rule knows stays.

use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use zeroize::Zeroize;

use crate::utc::UtcTime;

/// Most text a recording keeps, in bytes; the C# keeps 16 Mi characters.
pub const MAX_RECORDED_BYTES: usize = 16 * 1024 * 1024;

/// Most events a recording keeps: a server that sends a byte at a time would otherwise cost
/// far more than its text.
pub const MAX_EVENTS: usize = 500_000;

/// The `TERM` the header says, as the C#.
pub const TERM_VALUE: &str = "xterm-256color";

/// The version of the format.
const CAST_VERSION: u8 = 2;

/// The type of an output event.
const OUTPUT_KIND: &str = "o";

/// The type of a resize event.
const RESIZE_KIND: &str = "r";

/// The extension of the file.
pub const CAST_EXTENSION: &str = "cast";

/// The name a file takes when the session has none.
pub const DEFAULT_FILE_BASE: &str = "session";

/// Microseconds in a second: the precision of an event's time.
const MICROS_PER_SECOND: u64 = 1_000_000;

/// Nanoseconds in a microsecond.
const NANOS_PER_MICRO: u32 = 1_000;

/// What kind of event a line is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EventKind {
    /// Text the server sent.
    Output,
    /// The terminal changed size.
    Resize,
}

impl EventKind {
    fn code(self) -> &'static str {
        match self {
            Self::Output => OUTPUT_KIND,
            Self::Resize => RESIZE_KIND,
        }
    }
}

/// One line of the recording.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct CastEvent {
    /// Time since the start, to the microsecond.
    pub(crate) at: Duration,
    pub(crate) kind: EventKind,
    pub(crate) data: String,
}

/// What the server echoed is wiped from memory when the event goes.
impl Drop for CastEvent {
    fn drop(&mut self) {
        self.data.zeroize();
    }
}

/// A recording ready to be saved.
pub struct CastFile {
    /// The text of the file.
    pub document: String,
    /// The title the header holds, masked when the export was; the file name is made of it.
    pub title: String,
}

/// The text of a file is never in a `Debug` output.
impl std::fmt::Debug for CastFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CastFile")
            .field("document_bytes", &self.document.len())
            .finish_non_exhaustive()
    }
}

/// Why a masked export gave nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CastError {
    /// A masking rule ran out of its time: nothing is exported (fail closed).
    #[error("redaction rule {rule} ran out of time")]
    Refused {
        /// The id of the rule that gave up.
        rule: &'static str,
    },
    /// The text is longer than the rules read at once: masking part of it would leave the rest
    /// unread, so nothing is exported masked.
    #[error("the recording is too long to be masked")]
    TooLarge,
}

/// A session being recorded, or recorded.
pub struct CastRecorder {
    started: Instant,
    started_at: SystemTime,
    cols: usize,
    rows: usize,
    title: String,
    events: Vec<CastEvent>,
    /// The start of a UTF-8 sequence cut by the end of a chunk, up to three bytes.
    pending: Vec<u8>,
    recorded_bytes: usize,
    max_bytes: usize,
    max_events: usize,
    last: Duration,
    stopped: bool,
    truncated: bool,
}

/// The text of the recording is never in a `Debug` output: it can hold what the server echoed.
impl std::fmt::Debug for CastRecorder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CastRecorder")
            .field("events", &self.events.len())
            .field("recorded_bytes", &self.recorded_bytes)
            .field("stopped", &self.stopped)
            .field("truncated", &self.truncated)
            .finish_non_exhaustive()
    }
}

/// What the server echoed is wiped from memory when the recording goes.
impl Drop for CastRecorder {
    fn drop(&mut self) {
        // The events wipe themselves.
        self.pending.zeroize();
    }
}

impl CastRecorder {
    /// A recording of a terminal of `cols` by `rows` that starts now, titled `title`.
    #[must_use]
    pub fn new(cols: usize, rows: usize, title: &str) -> Self {
        Self::with_limits(cols, rows, title, MAX_RECORDED_BYTES, MAX_EVENTS)
    }

    /// [`Self::new`] with other limits, for a test.
    #[must_use]
    pub(crate) fn with_limits(
        cols: usize,
        rows: usize,
        title: &str,
        max_bytes: usize,
        max_events: usize,
    ) -> Self {
        Self {
            started: Instant::now(),
            started_at: SystemTime::now(),
            cols: cols.max(1),
            rows: rows.max(1),
            title: title.trim().to_owned(),
            events: Vec::new(),
            pending: Vec::new(),
            recorded_bytes: 0,
            max_bytes,
            max_events,
            last: Duration::ZERO,
            stopped: false,
            truncated: false,
        }
    }

    /// Whether it still takes events.
    #[must_use]
    pub fn is_recording(&self) -> bool {
        !self.stopped
    }

    /// Whether a limit stopped it taking more.
    #[must_use]
    pub fn was_truncated(&self) -> bool {
        self.truncated
    }

    /// Events recorded so far.
    #[must_use]
    pub fn event_count(&self) -> usize {
        self.events.len()
    }

    /// Whether it holds anything to export.
    #[must_use]
    pub fn has_events(&self) -> bool {
        !self.events.is_empty()
    }

    /// Stops it: what follows is ignored.
    pub fn stop(&mut self) {
        self.stopped = true;
    }

    /// Adds a chunk of the server's output. True when this chunk is the one that reached a
    /// limit: the recording takes nothing more, and the caller says so once.
    pub fn write_output(&mut self, bytes: &[u8]) -> bool {
        let elapsed = self.started.elapsed();
        self.write_output_at(elapsed, bytes)
    }

    /// Adds the terminal's new size. True when it reached a limit, as [`Self::write_output`].
    pub fn write_resize(&mut self, cols: usize, rows: usize) -> bool {
        let elapsed = self.started.elapsed();
        self.write_resize_at(elapsed, cols, rows)
    }

    /// Marks the recording as cut short; true the first time.
    fn cap(&mut self) -> bool {
        !std::mem::replace(&mut self.truncated, true)
    }

    /// [`Self::write_output`] at `elapsed` since the start.
    pub(crate) fn write_output_at(&mut self, elapsed: Duration, bytes: &[u8]) -> bool {
        if bytes.is_empty() || self.stopped || self.truncated {
            return false;
        }
        let Some(mut text) = self.decode(bytes) else {
            return false;
        };
        if self.events.len() >= self.max_events {
            return self.cap();
        }
        let mut reached = false;
        let room = self.max_bytes.saturating_sub(self.recorded_bytes);
        if text.len() > room {
            let mut cut = room;
            while !text.is_char_boundary(cut) {
                cut -= 1;
            }
            text.truncate(cut);
            reached = self.cap();
        }
        if text.is_empty() {
            return reached;
        }
        self.recorded_bytes += text.len();
        self.push(elapsed, EventKind::Output, text);
        reached
    }

    /// [`Self::write_resize`] at `elapsed` since the start.
    pub(crate) fn write_resize_at(&mut self, elapsed: Duration, cols: usize, rows: usize) -> bool {
        if cols == 0 || rows == 0 || self.stopped || self.truncated {
            return false;
        }
        if self.events.len() >= self.max_events {
            return self.cap();
        }
        self.push(elapsed, EventKind::Resize, format!("{cols}x{rows}"));
        false
    }

    /// Adds an event, its time never before the last one's.
    fn push(&mut self, elapsed: Duration, kind: EventKind, data: String) {
        let at = elapsed.max(self.last);
        self.last = at;
        self.events.push(CastEvent { at, kind, data });
    }

    /// The text of `bytes` after what an earlier chunk left unfinished; an incomplete
    /// sequence at the end waits for the next chunk, an invalid byte is U+FFFD. `None` when
    /// no whole character came out of it yet.
    fn decode(&mut self, bytes: &[u8]) -> Option<String> {
        let mut input = std::mem::take(&mut self.pending);
        input.extend_from_slice(bytes);
        let mut text = String::with_capacity(input.len());
        let mut chunks = input.utf8_chunks().peekable();
        while let Some(chunk) = chunks.next() {
            text.push_str(chunk.valid());
            let invalid = chunk.invalid();
            if invalid.is_empty() {
                continue;
            }
            // Only the very end can be a sequence still being sent.
            let unfinished = chunks.peek().is_none()
                && std::str::from_utf8(invalid).is_err_and(|error| error.error_len().is_none());
            if unfinished {
                self.pending = invalid.to_vec();
            } else {
                text.push(char::REPLACEMENT_CHARACTER);
            }
        }
        input.zeroize();
        (!text.is_empty()).then_some(text)
    }

    /// The recording as an asciinema v2 file. With `mask`, the secrets the rules of
    /// [`crate::redaction`] recognise are replaced, in the output and in the title.
    ///
    /// # Errors
    ///
    /// [`CastError`] when masking was asked and could not be done whole; nothing is returned
    /// then, never a partly masked file.
    pub fn serialize(&self, mask: bool) -> Result<String, CastError> {
        self.to_file(mask).map(|file| file.document)
    }

    /// [`Self::serialize`] with the title the file holds.
    ///
    /// # Errors
    ///
    /// As [`Self::serialize`].
    pub fn to_file(&self, mask: bool) -> Result<CastFile, CastError> {
        let masked;
        let (events, title): (&[CastEvent], &str) = if mask {
            masked = crate::cast_redact::mask(&self.events, &self.title)?;
            (&masked.0, &masked.1)
        } else {
            (&self.events, &self.title)
        };
        let capacity = events
            .iter()
            .map(|event| event.data.len() + EVENT_OVERHEAD_BYTES)
            .sum::<usize>()
            + HEADER_OVERHEAD_BYTES
            + title.len();
        let timestamp = self
            .started_at
            .duration_since(UNIX_EPOCH)
            .map_or(0, |since| since.as_secs());
        let mut out = String::with_capacity(capacity);
        out.push_str(
            &[
                "{\"version\":",
                &CAST_VERSION.to_string(),
                ",\"width\":",
                &self.cols.to_string(),
                ",\"height\":",
                &self.rows.to_string(),
                ",\"timestamp\":",
                &timestamp.to_string(),
                ",\"env\":{\"TERM\":",
            ]
            .concat(),
        );
        push_json_string(&mut out, TERM_VALUE);
        out.push('}');
        if !title.trim().is_empty() {
            out.push_str(",\"title\":");
            push_json_string(&mut out, title);
        }
        out.push_str("}\n");
        for event in events {
            out.push('[');
            out.push_str(&seconds(event.at));
            out.push(',');
            push_json_string(&mut out, event.kind.code());
            out.push(',');
            push_json_string(&mut out, &event.data);
            out.push_str("]\n");
        }
        Ok(CastFile {
            document: out,
            title: title.to_owned(),
        })
    }
}

/// Bytes a line takes besides its text: the brackets, the time, the type, the commas.
const EVENT_OVERHEAD_BYTES: usize = 32;

/// Bytes the header takes besides the title.
const HEADER_OVERHEAD_BYTES: usize = 160;

/// Appends `text` to `out` as a JSON string, its quotes included, written in place so no copy of
/// it is left behind: control characters are escaped, so a line of the file is always one event.
fn push_json_string(out: &mut String, text: &str) {
    out.push('"');
    for character in text.chars() {
        match character {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            control if u32::from(control) < 0x20 => {
                out.push_str("\\u00");
                for digit in [u32::from(control) >> 4, u32::from(control) & 0xF] {
                    out.push(char::from_digit(digit, 16).unwrap_or('0'));
                }
            }
            other => out.push(other),
        }
    }
    out.push('"');
}

/// `at` in seconds to the microsecond, without trailing zeros, as the C# `0.######`.
fn seconds(at: Duration) -> String {
    let micros = at.as_secs() * MICROS_PER_SECOND
        + u64::from((at.subsec_nanos() + NANOS_PER_MICRO / 2) / NANOS_PER_MICRO);
    let (whole, fraction) = (micros / MICROS_PER_SECOND, micros % MICROS_PER_SECOND);
    if fraction == 0 {
        return whole.to_string();
    }
    let digits = format!("{fraction:06}");
    format!("{whole}.{}", digits.trim_end_matches('0'))
}

/// The name of the file to offer for a recording of the session called `display_name` made at
/// `now`: its letters, digits, `-` and `_`, the rest `_`, then the date and time (UTC), as the
/// C# `CastRecordingExporter`.
#[must_use]
pub fn export_file_name(display_name: &str, now: SystemTime) -> String {
    let base: String = display_name
        .chars()
        .map(|c| {
            if c.is_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let base = if display_name.trim().is_empty() {
        DEFAULT_FILE_BASE.to_owned()
    } else {
        base
    };
    let time = UtcTime::of(now);
    format!(
        "{base}-{:04}{:02}{:02}-{:02}{:02}{:02}.{CAST_EXTENSION}",
        time.year, time.month, time.day, time.hour, time.minute, time.second
    )
}

#[cfg(test)]
mod tests;
