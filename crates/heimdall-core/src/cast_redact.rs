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

//! The masked export of a recording, as the C# `AsciinemaCastRecorder.TryRedactOutputEvents`:
//! the output of all the events is read as one text by [`crate::redaction`], so a secret the
//! server sent in two reads is found, and the events keep their times where they can.
//!
//! The text of the events put together is masked first: that is the text that must be in the
//! file, and the only one that is trusted. Then the events are masked one by one, each
//! separated from the next by a character none of them holds: if that gives, once the
//! separators are gone, the same text, each event keeps its time and holds its own masked
//! part. If not, a secret crossed a read, and the events from the first one the masking
//! changed to the last are replaced by one holding what the masking gave there, at the time
//! of the first. Either way the output of the file, put together, is exactly the text the
//! masking gave: no secret, nor part of one, is left by the way the file is cut into events.
//!
//! Fail closed: a rule that runs out of time, or a text longer than the rules read whole,
//! gives an error and no file.

use crate::cast::{CastError, CastEvent, EventKind};
use crate::redaction::{self, MAX_INPUT_BYTES, RedactionError, RedactionOptions};

/// The first and last of the private use characters tried as the separator of two events: one
/// that no event holds is taken.
const SEPARATOR_FIRST: u32 = 0xE000;
const SEPARATOR_LAST: u32 = 0xF8FF;

/// `events` and `title` with their secrets masked.
pub(crate) fn mask(
    events: &[CastEvent],
    title: &str,
) -> Result<(Vec<CastEvent>, String), CastError> {
    let title = if title.is_empty() {
        String::new()
    } else {
        masked_text(title)?
    };
    let outputs: Vec<usize> = events
        .iter()
        .enumerate()
        .filter(|(_, event)| event.kind == EventKind::Output)
        .map(|(index, _)| index)
        .collect();
    if outputs.is_empty() {
        return Ok((events.to_vec(), title));
    }
    let pieces: Vec<&str> = outputs
        .iter()
        .map(|index| events[*index].data.as_str())
        .collect();
    let whole: String = pieces.concat();
    if whole.len() > MAX_INPUT_BYTES {
        return Err(CastError::TooLarge);
    }
    let target = masked_text(&whole)?;
    let masked_pieces = match per_event(&pieces, &target)? {
        Some(parts) => parts,
        None => collapsed(&pieces, &target),
    };
    // Put back at the events' places; a piece left empty is no event.
    let mut result = Vec::with_capacity(events.len());
    let mut next = 0;
    for (index, event) in events.iter().enumerate() {
        if outputs.get(next) == Some(&index) {
            let data = masked_pieces[next].clone();
            next += 1;
            if !data.is_empty() {
                result.push(CastEvent {
                    data,
                    ..event.clone()
                });
            }
        } else {
            result.push(event.clone());
        }
    }
    // Nothing is trusted that is not the text of the masking.
    let emitted: String = result
        .iter()
        .filter(|event| event.kind == EventKind::Output)
        .map(|event| event.data.as_str())
        .collect();
    if emitted != target {
        return Ok((single(events, &target), title));
    }
    Ok((result, title))
}

/// The text masked, whole.
fn masked_text(text: &str) -> Result<String, CastError> {
    match redaction::redact(text, RedactionOptions::default()) {
        Ok(redacted) if redacted.truncated => Err(CastError::TooLarge),
        Ok(redacted) => Ok(redacted.text),
        Err(RedactionError::Timeout { rule }) => Err(CastError::Refused { rule }),
    }
}

/// Each piece masked on its own, when that gives `target` put together.
fn per_event(pieces: &[&str], target: &str) -> Result<Option<Vec<String>>, CastError> {
    let Some(separator) = free_separator(pieces) else {
        return Ok(None);
    };
    let joined = pieces.join(&separator.to_string());
    let masked = match redaction::redact(&joined, RedactionOptions::default()) {
        Ok(redacted) if redacted.truncated => return Ok(None),
        Ok(redacted) => redacted.text,
        Err(RedactionError::Timeout { rule }) => return Err(CastError::Refused { rule }),
    };
    let parts: Vec<String> = masked.split(separator).map(str::to_owned).collect();
    if parts.len() == pieces.len() && parts.concat() == target {
        Ok(Some(parts))
    } else {
        Ok(None)
    }
}

/// A character none of the pieces holds.
fn free_separator(pieces: &[&str]) -> Option<char> {
    (SEPARATOR_FIRST..=SEPARATOR_LAST)
        .filter_map(char::from_u32)
        .find(|candidate| !pieces.iter().any(|piece| piece.contains(*candidate)))
}

/// The pieces with the ones the masking changed replaced by one: what the masking gave from
/// the first to the last of them, in the first's place.
fn collapsed(pieces: &[&str], target: &str) -> Vec<String> {
    let whole: String = pieces.concat();
    let prefix = common_prefix(&whole, target);
    let suffix = common_suffix(&whole, target).min(target.len().saturating_sub(prefix));
    // Whole pieces that stay as they were: those inside the prefix, those inside the suffix.
    let mut kept_head = 0;
    let mut head_bytes = 0;
    while kept_head < pieces.len() && head_bytes + pieces[kept_head].len() <= prefix {
        head_bytes += pieces[kept_head].len();
        kept_head += 1;
    }
    let mut kept_tail = 0;
    let mut tail_bytes = 0;
    while kept_head + kept_tail < pieces.len() {
        let piece = pieces[pieces.len() - 1 - kept_tail];
        if tail_bytes + piece.len() > suffix || head_bytes + tail_bytes + piece.len() > target.len()
        {
            break;
        }
        tail_bytes += piece.len();
        kept_tail += 1;
    }
    let middle = &target[head_bytes..target.len() - tail_bytes];
    let mut result = Vec::with_capacity(pieces.len());
    for (index, piece) in pieces.iter().enumerate() {
        if index < kept_head || index >= pieces.len() - kept_tail {
            result.push((*piece).to_owned());
        } else if index == kept_head {
            result.push(middle.to_owned());
        } else {
            result.push(String::new());
        }
    }
    result
}

/// Bytes the two texts share at the start, on a character boundary of both.
fn common_prefix(a: &str, b: &str) -> usize {
    let mut length = 0;
    for ((index, x), y) in a.char_indices().zip(b.chars()) {
        if x != y {
            return index;
        }
        length = index + x.len_utf8();
    }
    length
}

/// Bytes the two texts share at the end, on a character boundary of both.
fn common_suffix(a: &str, b: &str) -> usize {
    let mut length = 0;
    for (x, y) in a.chars().rev().zip(b.chars().rev()) {
        if x != y {
            break;
        }
        length += x.len_utf8();
    }
    length
}

/// `target` as one output event at the time of the first, the other outputs gone.
fn single(events: &[CastEvent], target: &str) -> Vec<CastEvent> {
    let mut placed = false;
    let mut result = Vec::with_capacity(events.len());
    for event in events {
        if event.kind != EventKind::Output {
            result.push(event.clone());
        } else if !placed {
            placed = true;
            result.push(CastEvent {
                at: event.at,
                kind: EventKind::Output,
                data: target.to_owned(),
            });
        }
    }
    result
}
