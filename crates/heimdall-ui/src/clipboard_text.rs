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

//! Plain text put on the clipboard with an answer: another program may hold the clipboard,
//! and iced's write reports nothing. On Windows the write goes through `clipboard-win`;
//! elsewhere it stays iced's, which is not answered.
//!
//! A write tried again later must not replace what was copied meanwhile. The writes made on
//! threads of their own (these, the secrets and their clears) are made one at a time on one
//! [`Board`]. The copies are numbered in the order they are asked for: a text is given up
//! once a later copy was asked for, and is not written once the clipboard changed, by another
//! hand than ours, since it was asked for. A clear is no copy and takes no number.

#[cfg(any(windows, test))]
use std::num::NonZeroU32;
#[cfg(any(windows, test))]
use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(any(windows, test))]
use std::sync::{Mutex, MutexGuard, PoisonError};

use iced::Task;

use crate::shell::Message;

/// How many times a text asks for the clipboard, another program holding it.
#[cfg(windows)]
const CLIPBOARD_ATTEMPTS: usize = 10;

/// How long before a text asks for the clipboard again.
#[cfg(windows)]
const CLIPBOARD_RETRY: std::time::Duration = std::time::Duration::from_millis(10);

/// The clipboard's writes, this process's own.
#[cfg(windows)]
pub(crate) static BOARD: Board = Board::new();

/// A text's write, as asked for.
#[cfg(any(windows, test))]
#[derive(Clone, Copy)]
pub(crate) struct Asked {
    /// Its number.
    number: u64,
    /// The clipboard's sequence number then, when known.
    sequence: Option<NonZeroU32>,
}

/// A write that did not go through.
#[cfg(any(windows, test))]
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Failed<E> {
    /// Why.
    pub(crate) error: E,
    /// The clipboard was changed all the same: emptied before the failure.
    pub(crate) changed: bool,
}

/// Whether the clipboard changed by another hand than ours since its sequence number was
/// `then`, ours having left it at `ours`. An unknown number says nothing.
#[cfg(any(windows, test))]
fn changed_by_another(
    then: Option<NonZeroU32>,
    now: Option<NonZeroU32>,
    ours: Option<NonZeroU32>,
) -> bool {
    matches!((then, now), (Some(then), Some(now)) if then != now && ours != Some(now))
}

/// The order of the copies asked for, and the lock the writes are made under.
#[cfg(any(windows, test))]
pub(crate) struct Board {
    /// The number of the latest copy asked for.
    latest: AtomicU64,
    /// Held while a write is under way: the clipboard's sequence number as our last one
    /// left it.
    ours: Mutex<Option<NonZeroU32>>,
}

#[cfg(any(windows, test))]
impl Board {
    const fn new() -> Self {
        Self {
            latest: AtomicU64::new(0),
            ours: Mutex::new(None),
        }
    }

    /// The number of a new copy, later than all those before it: a text still waiting for
    /// the clipboard is not written any more.
    pub(crate) fn ticket(&self) -> u64 {
        self.latest.fetch_add(1, Ordering::SeqCst) + 1
    }

    /// A write that is no copy of the user's, a terminal program's: it takes no number, so a
    /// text still waiting stays waiting, and a later copy replaces it. `sequence` is the
    /// clipboard's sequence number now.
    pub(crate) fn unnumbered(&self, sequence: Option<NonZeroU32>) -> Asked {
        Asked {
            number: self.latest.load(Ordering::SeqCst),
            sequence,
        }
    }

    fn lock(&self) -> MutexGuard<'_, Option<NonZeroU32>> {
        // What it guards is written whole: a writer that panicked left nothing half done.
        self.ours.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Runs `write`, a secret's: never given up, but no other write runs meanwhile.
    /// `sequence` reads the clipboard's sequence number.
    pub(crate) fn make<E>(
        &self,
        sequence: impl Fn() -> Option<NonZeroU32>,
        write: impl FnOnce() -> Result<(), Failed<E>>,
    ) -> Result<(), E> {
        let mut ours = self.lock();
        let made = write();
        if made.as_ref().err().is_none_or(|failed| failed.changed) {
            *ours = sequence();
        }
        made.map_err(|failed| failed.error)
    }

    /// Empties the clipboard of a secret, under one hold from the read to the clear: `open`
    /// takes the clipboard, `None` when it cannot be had, `holds` reads whether the secret
    /// is still on it, and `empty` clears it. The hold keeps every other program out, so the
    /// comparison is enough: the same secret written again by one is still cleared. It is no
    /// copy: a text still waiting stays waiting.
    pub(crate) fn clear<H, E>(
        &self,
        sequence: impl Fn() -> Option<NonZeroU32>,
        open: impl FnOnce() -> Option<H>,
        holds: impl FnOnce(&H) -> bool,
        empty: impl FnOnce(H) -> Result<(), E>,
    ) -> Result<(), E> {
        let mut ours = self.lock();
        // Declared after the lock: given back before it.
        let Some(held) = open() else {
            return Ok(());
        };
        if !holds(&held) {
            return Ok(());
        }
        let emptied = empty(held);
        *ours = sequence();
        emptied
    }

    /// Writes the text `asked` for: `open` takes the clipboard, `None` while it is held, and
    /// `set` writes on it. Asked again after `pause`, `attempts` times in all. Before every
    /// attempt, the write is given up without a word (`None`) once a later copy was asked
    /// for; else whether it was written, a clipboard something else changed meanwhile being
    /// left as it is and said not written.
    fn write_text<H, E>(
        &self,
        asked: Asked,
        attempts: usize,
        sequence: impl Fn() -> Option<NonZeroU32>,
        mut open: impl FnMut() -> Option<H>,
        set: impl FnOnce(H) -> Result<(), E>,
        mut pause: impl FnMut(),
    ) -> Option<bool> {
        for attempt in 0..attempts {
            if attempt > 0 {
                pause();
            }
            let mut ours = self.lock();
            // Held from here: nothing changes the clipboard between the look and the write.
            let held = open();
            if self.latest.load(Ordering::SeqCst) != asked.number {
                return None;
            }
            // A change our own last write made is not another's: it was asked for first.
            if changed_by_another(asked.sequence, sequence(), *ours) {
                return Some(false);
            }
            if let Some(held) = held {
                let done = set(held).is_ok();
                // Held until here: a change, even of a write that failed, is this one's.
                *ours = sequence();
                return Some(done);
            }
        }
        Some(false)
    }
}

/// Writes the text `asked` for on the system's clipboard, asked again while another program
/// holds it. The text is never logged.
#[cfg(windows)]
fn write_asked(asked: Asked, text: &str) -> Option<bool> {
    use clipboard_win::{Clipboard, raw};

    BOARD.write_text(
        asked,
        CLIPBOARD_ATTEMPTS,
        raw::seq_num,
        || Clipboard::new().ok(),
        |_held| {
            raw::set_string(text)
                .inspect_err(|error| log::warn!("the text was not copied: {error}"))
        },
        || std::thread::sleep(CLIPBOARD_RETRY),
    )
}

/// `text` a terminal's program asked to put on the clipboard (OSC 52). Nothing is said of it
/// on screen; on Windows a write that failed is logged.
pub fn write_remote(text: String) -> Task<Message> {
    #[cfg(windows)]
    {
        let asked = BOARD.unnumbered(clipboard_win::raw::seq_num());
        Task::future(async move {
            match tokio::task::spawn_blocking(move || write_asked(asked, &text)).await {
                Ok(Some(false)) => log::warn!("a terminal's text was not copied"),
                Ok(_) => {}
                Err(error) => log::warn!("a terminal's text was not copied: {error}"),
            }
        })
        .discard()
    }
    #[cfg(not(windows))]
    {
        iced::clipboard::write(text)
    }
}

/// `text` written to the clipboard. On Windows `done` is told whether it was written, unless
/// a later copy of ours replaced it; elsewhere nothing is told. The text is never
/// logged.
pub fn write(text: String, done: impl Fn(bool) -> Message + Send + 'static) -> Task<Message> {
    #[cfg(windows)]
    {
        // Both taken now, in the order asked; written only once the task runs.
        let asked = Asked {
            number: BOARD.ticket(),
            sequence: clipboard_win::raw::seq_num(),
        };
        Task::future(async move {
            tokio::task::spawn_blocking(move || write_asked(asked, &text))
                .await
                .unwrap_or_else(|error| {
                    log::warn!("the text was not copied: {error}");
                    Some(false)
                })
        })
        .then(move |written| written.map_or_else(Task::none, |written| Task::done(done(written))))
    }
    #[cfg(not(windows))]
    {
        let _ = done;
        iced::clipboard::write(text)
    }
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};

    use super::*;

    /// Write `number`, asked for when the clipboard's sequence number was `sequence`.
    fn asked(number: u64, sequence: Option<NonZeroU32>) -> Asked {
        Asked { number, sequence }
    }

    /// The clipboard's sequence number, as a test sets it.
    fn numbered(number: u32) -> Option<NonZeroU32> {
        NonZeroU32::new(number)
    }

    /// A clipboard held for its first `held` attempts.
    fn held_for(held: usize) -> impl FnMut() -> Option<()> {
        let mut left = held;
        move || {
            if left == 0 {
                Some(())
            } else {
                left -= 1;
                None
            }
        }
    }

    #[test]
    fn a_held_clipboard_is_asked_again_and_the_answer_is_the_writers() {
        let board = Board::new();
        let write = |held, done: Result<(), ()>| {
            let number = board.ticket();
            board.write_text(
                asked(number, numbered(1)),
                3,
                || numbered(1),
                held_for(held),
                |()| done,
                || {},
            )
        };
        assert_eq!(write(2, Ok(())), Some(true));
        assert_eq!(write(0, Err(())), Some(false));
        assert_eq!(write(3, Ok(())), Some(false), "held all along");
    }

    #[test]
    fn a_terminals_write_replaces_no_waiting_copy_and_yields_to_a_later_one() {
        let board = Board::new();
        let copy = board.ticket();
        let remote = board.unnumbered(numbered(1));
        assert_eq!(text_at(&board, copy, 1), Some(true), "still waiting");
        board.ticket();
        let written = board.write_text(
            remote,
            1,
            || numbered(1),
            held_for(0),
            |()| Ok::<(), ()>(()),
            || {},
        );
        assert_eq!(written, None);
    }

    #[test]
    fn a_superseded_write_never_reaches_the_clipboard() {
        let board = Board::new();
        let first = board.ticket();
        let _second = board.ticket();
        let set = Cell::new(false);
        let written = board.write_text(
            asked(first, numbered(1)),
            3,
            || numbered(1),
            held_for(0),
            |()| {
                set.set(true);
                Ok::<(), ()>(())
            },
            || {},
        );
        assert_eq!((written, set.get()), (None, false));
    }

    #[test]
    fn a_clipboard_another_changed_is_left_as_it_is_and_said_not_written() {
        let board = Board::new();
        let number = board.ticket();
        let sequence = Cell::new(7);
        let set = Cell::new(false);
        let written = board.write_text(
            asked(number, numbered(7)),
            3,
            || numbered(sequence.get()),
            held_for(1),
            |()| {
                set.set(true);
                Ok::<(), ()>(())
            },
            || sequence.set(8),
        );
        assert_eq!((written, set.get()), (Some(false), false));
    }

    #[test]
    fn an_unknown_sequence_number_gives_nothing_up() {
        for (then, now) in [(None, numbered(2)), (numbered(1), None)] {
            let board = Board::new();
            let number = board.ticket();
            let written = board.write_text(
                asked(number, then),
                1,
                || now,
                held_for(0),
                |()| Ok::<(), ()>(()),
                || {},
            );
            assert_eq!(written, Some(true));
        }
    }

    #[test]
    fn a_secret_asked_for_after_a_waiting_text_is_never_replaced_by_it() {
        let board = Board::new();
        let number = board.ticket();
        let written = RefCell::new(Vec::new());
        let answer = board.write_text(
            asked(number, numbered(1)),
            3,
            || numbered(1),
            held_for(1),
            |()| {
                written.borrow_mut().push("text");
                Ok::<(), ()>(())
            },
            || {
                board.ticket();
                let made = board.make(
                    || numbered(1),
                    || {
                        written.borrow_mut().push("secret");
                        Ok::<(), Failed<()>>(())
                    },
                );
                assert_eq!(made, Ok(()));
            },
        );
        assert_eq!(answer, None);
        assert_eq!(*written.borrow(), ["secret"]);
    }

    /// The text asked for when the number was 1, written at once, the number now `now`.
    fn text_at(board: &Board, number: u64, now: u32) -> Option<bool> {
        board.write_text(
            asked(number, numbered(1)),
            1,
            || numbered(now),
            held_for(0),
            |()| Ok::<(), ()>(()),
            || {},
        )
    }

    #[test]
    fn a_change_made_by_our_own_earlier_write_is_not_anothers() {
        // The text is asked for before the secret lands, which moves the number: written,
        // or emptied again because its markers could not be set.
        for (secret, said) in [
            (Ok(()), Ok(())),
            (
                Err(Failed {
                    error: (),
                    changed: true,
                }),
                Err(()),
            ),
        ] {
            let board = Board::new();
            board.ticket();
            let text = board.ticket();
            assert_eq!(board.make(|| numbered(2), || secret), said);
            assert_eq!(text_at(&board, text, 2), Some(true));
        }
        // A write that failed before it touched anything claims no change.
        let board = Board::new();
        let text = board.ticket();
        let untouched = Failed {
            error: (),
            changed: false,
        };
        assert_eq!(board.make(|| numbered(2), || Err(untouched)), Err(()));
        assert_eq!(text_at(&board, text, 2), Some(false));
    }

    /// Clears a clipboard holding the secret when `holds`, its number read from `sequence`,
    /// moved by `meanwhile` while it is read; whether it was emptied.
    fn cleared(board: &Board, holds: bool, sequence: &Cell<u32>, meanwhile: u32) -> bool {
        let emptied = Cell::new(false);
        let made = board.clear(
            || numbered(sequence.get()),
            || Some(()),
            |()| {
                sequence.set(sequence.get() + meanwhile);
                holds
            },
            |()| {
                emptied.set(true);
                sequence.set(sequence.get() + 1);
                Ok::<(), ()>(())
            },
        );
        assert_eq!(made, Ok(()));
        emptied.get()
    }

    #[test]
    fn a_secret_still_held_is_cleared_and_anything_else_is_left() {
        let board = Board::new();
        assert!(cleared(&board, true, &Cell::new(1), 0));
        assert!(!cleared(&board, false, &Cell::new(1), 0), "copied over");
    }

    #[test]
    fn the_same_secret_written_again_meanwhile_is_still_cleared() {
        assert!(cleared(&Board::new(), true, &Cell::new(1), 1));
    }

    #[test]
    fn a_clear_leaves_a_newer_text_waiting_and_is_not_anothers_change() {
        let board = Board::new();
        // A text asked for while the secret is on the clipboard, then the secret's clear.
        let text = board.ticket();
        let sequence = Cell::new(1);
        assert!(cleared(&board, true, &sequence, 0));
        assert_eq!(text_at(&board, text, sequence.get()), Some(true));
    }
}
