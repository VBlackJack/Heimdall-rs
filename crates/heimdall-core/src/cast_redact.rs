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

use std::time::Duration;

use zeroize::Zeroizing;

use crate::cast::{CastError, CastEvent, EventKind};
use crate::redaction::{self, MAX_INPUT_BYTES, RULE_TIME_BUDGET, RedactionError, RedactionOptions};

/// The first and last of the private use characters tried as the separator of two events: one
/// that no event holds is taken.
const SEPARATOR_FIRST: u32 = 0xE000;
const SEPARATOR_LAST: u32 = 0xF8FF;

/// How many private use characters there are to take a separator from.
const SEPARATOR_COUNT: usize = (SEPARATOR_LAST - SEPARATOR_FIRST + 1) as usize;

/// What the rules are given: the text they read at most, and the time of each rule. A seam
/// for the tests; the export uses [`Limits::SHIPPED`].
#[derive(Debug, Clone, Copy)]
pub(crate) struct Limits {
    pub(crate) max_bytes: usize,
    pub(crate) budget: Duration,
}

impl Limits {
    pub(crate) const SHIPPED: Self = Self {
        max_bytes: MAX_INPUT_BYTES,
        budget: RULE_TIME_BUDGET,
    };
}

/// `events` and `title` with their secrets masked.
pub(crate) fn mask(
    events: &[CastEvent],
    title: &str,
) -> Result<(Vec<CastEvent>, String), CastError> {
    mask_with(events, title, Limits::SHIPPED)
}

/// [`mask`] with the limits given.
pub(crate) fn mask_with(
    events: &[CastEvent],
    title: &str,
    limits: Limits,
) -> Result<(Vec<CastEvent>, String), CastError> {
    let title = if title.is_empty() {
        String::new()
    } else {
        masked_text(title, limits)?.to_string()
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
    let whole: Zeroizing<String> = Zeroizing::new(pieces.concat());
    if whole.len() > limits.max_bytes {
        return Err(CastError::TooLarge);
    }
    let target = masked_text(&whole, limits)?;
    let mut masked_pieces = match per_event(&pieces, &target, limits)? {
        Some(parts) => parts,
        None => collapsed(&pieces, &whole, &target),
    };
    // Put back at the events' places; a piece left empty is no event.
    let mut result = Vec::with_capacity(events.len());
    let mut next = 0;
    for (index, event) in events.iter().enumerate() {
        if outputs.get(next) == Some(&index) {
            let data = std::mem::take(&mut *masked_pieces[next]);
            next += 1;
            if !data.is_empty() {
                result.push(CastEvent {
                    at: event.at,
                    kind: event.kind,
                    data,
                });
            }
        } else {
            result.push(event.clone());
        }
    }
    // Nothing is trusted that is not the text of the masking.
    let emitted_parts: Vec<&str> = result
        .iter()
        .filter(|event| event.kind == EventKind::Output)
        .map(|event| event.data.as_str())
        .collect();
    if !joins_to(&emitted_parts, &target) {
        return Ok((single(events, &target), title));
    }
    Ok((result, title))
}

/// Whether `parts` put together are `target`, without putting them together.
fn joins_to<S: AsRef<str>>(parts: &[S], target: &str) -> bool {
    let mut rest = target;
    for part in parts {
        match rest.strip_prefix(part.as_ref()) {
            Some(after) => rest = after,
            None => return false,
        }
    }
    rest.is_empty()
}

/// The text masked, and whether the engine had to cut it.
fn redact_text(text: &str, limits: Limits) -> Result<(Zeroizing<String>, bool), CastError> {
    match redaction::redact_with_limits(
        text,
        RedactionOptions::default(),
        limits.max_bytes,
        limits.budget,
    ) {
        Ok(mut redacted) => {
            let masked = Zeroizing::new(std::mem::take(&mut redacted.text));
            Ok((masked, redacted.truncated))
        }
        Err(RedactionError::Timeout { rule }) => Err(CastError::Refused { rule }),
    }
}

/// The text masked, whole.
fn masked_text(text: &str, limits: Limits) -> Result<Zeroizing<String>, CastError> {
    match redact_text(text, limits)? {
        (_, true) => Err(CastError::TooLarge),
        (masked, false) => Ok(masked),
    }
}

/// Each piece masked on its own, when that gives `target` put together.
fn per_event(
    pieces: &[&str],
    target: &str,
    limits: Limits,
) -> Result<Option<Vec<Zeroizing<String>>>, CastError> {
    let Some(separator) = free_separator(pieces) else {
        return Ok(None);
    };
    let joined = Zeroizing::new(pieces.join(&separator.to_string()));
    let (masked, truncated) = redact_text(&joined, limits)?;
    if truncated {
        return Ok(None);
    }
    let parts: Vec<Zeroizing<String>> = masked
        .split(separator)
        .map(|part| Zeroizing::new(part.to_owned()))
        .collect();
    if parts.len() == pieces.len() && joins_to(&parts, target) {
        Ok(Some(parts))
    } else {
        Ok(None)
    }
}

/// A character none of the pieces holds, found in one pass over the pieces.
fn free_separator(pieces: &[&str]) -> Option<char> {
    let mut present = vec![false; SEPARATOR_COUNT];
    for character in pieces.iter().flat_map(|piece| piece.chars()) {
        let code = u32::from(character);
        if (SEPARATOR_FIRST..=SEPARATOR_LAST).contains(&code) {
            present[(code - SEPARATOR_FIRST) as usize] = true;
        }
    }
    let free = present.iter().position(|taken| !taken)?;
    char::from_u32(SEPARATOR_FIRST + u32::try_from(free).ok()?)
}

/// The pieces with the ones the masking changed replaced by one: what the masking gave from
/// the first to the last of them, in the first's place.
fn collapsed(pieces: &[&str], whole: &str, target: &str) -> Vec<Zeroizing<String>> {
    let prefix = common_prefix(whole, target);
    let suffix = common_suffix(whole, target).min(target.len().saturating_sub(prefix));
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
            result.push(Zeroizing::new((*piece).to_owned()));
        } else if index == kept_head {
            result.push(Zeroizing::new(middle.to_owned()));
        } else {
            result.push(Zeroizing::new(String::new()));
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
