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
//! threads of their own (these, the secrets and their clears) are numbered in the order they
//! are asked for and made one at a time on one [`Board`], and a text is not written once the
//! clipboard changed, by another hand than ours, since it was asked for.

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

/// What the last write that succeeded left.
#[cfg(any(windows, test))]
struct Written {
    /// Its number.
    number: u64,
    /// The clipboard's sequence number after it.
    sequence: Option<NonZeroU32>,
}

/// A text's write, as asked for.
#[cfg(any(windows, test))]
#[derive(Clone, Copy)]
pub(crate) struct Asked {
    /// Its number.
    number: u64,
    /// The clipboard's sequence number then, when known.
    sequence: Option<NonZeroU32>,
}

/// The order of the writes asked for, and the lock they are made under.
#[cfg(any(windows, test))]
pub(crate) struct Board {
    /// The number of the latest write asked for.
    latest: AtomicU64,
    /// Held while a write is under way.
    written: Mutex<Written>,
}

#[cfg(any(windows, test))]
impl Board {
    const fn new() -> Self {
        Self {
            latest: AtomicU64::new(0),
            written: Mutex::new(Written {
                number: 0,
                sequence: None,
            }),
        }
    }

    /// The number of a new write, later than all those before it: a text still waiting for
    /// the clipboard is not written any more.
    pub(crate) fn ticket(&self) -> u64 {
        self.latest.fetch_add(1, Ordering::SeqCst) + 1
    }

    fn lock(&self) -> MutexGuard<'_, Written> {
        // What it guards is written whole: a writer that panicked left nothing half done.
        self.written.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Runs `write`, a secret's or its clear's, as write number `number`: never given up,
    /// but no other write runs meanwhile. `sequence` reads the clipboard's sequence number.
    pub(crate) fn make<E>(
        &self,
        number: u64,
        sequence: impl Fn() -> Option<NonZeroU32>,
        write: impl FnOnce() -> Result<(), E>,
    ) -> Result<(), E> {
        let mut written = self.lock();
        write()?;
        *written = Written {
            number,
            sequence: sequence(),
        };
        Ok(())
    }

    /// Runs the clear number `number`, unless a later write already replaced what it was to
    /// empty.
    pub(crate) fn clear<E>(
        &self,
        number: u64,
        sequence: impl Fn() -> Option<NonZeroU32>,
        write: impl FnOnce() -> Result<(), E>,
    ) -> Result<(), E> {
        if self.lock().number > number {
            return Ok(());
        }
        self.make(number, sequence, write)
    }

    /// Writes the text `asked` for: `open` takes the clipboard, `None` while it is held, and
    /// `set` writes on it. Asked again after `pause`, `attempts` times in all. Before every
    /// attempt, the write is given up (`None`) once a later one was asked for, or once
    /// something else changed the clipboard; else whether it was written.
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
            let mut written = self.lock();
            // Held from here: nothing changes the clipboard between the look and the write.
            let held = open();
            if self.latest.load(Ordering::SeqCst) != asked.number {
                return None;
            }
            // A change our own last write made is not another's: it was asked for first.
            if let (Some(then), Some(now)) = (asked.sequence, sequence())
                && then != now
                && written.sequence != Some(now)
            {
                return None;
            }
            if let Some(held) = held {
                let done = set(held).is_ok();
                if done {
                    *written = Written {
                        number: asked.number,
                        sequence: sequence(),
                    };
                }
                return Some(done);
            }
        }
        Some(false)
    }
}

/// `text` written to the clipboard. On Windows `done` is told whether it was written, unless
/// it was given up for something copied since; elsewhere nothing is told. The text is never
/// logged.
pub fn write(text: String, done: impl Fn(bool) -> Message + Send + 'static) -> Task<Message> {
    #[cfg(windows)]
    {
        use clipboard_win::{Clipboard, raw};

        // Both taken now, in the order asked; written only once the task runs.
        let asked = Asked {
            number: BOARD.ticket(),
            sequence: raw::seq_num(),
        };
        Task::future(async move {
            tokio::task::spawn_blocking(move || {
                BOARD.write_text(
                    asked,
                    CLIPBOARD_ATTEMPTS,
                    raw::seq_num,
                    || Clipboard::new().ok(),
                    |_held| {
                        raw::set_string(&text)
                            .inspect_err(|error| log::warn!("the text was not copied: {error}"))
                    },
                    || std::thread::sleep(CLIPBOARD_RETRY),
                )
            })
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
    fn a_clipboard_changed_between_two_attempts_is_left_as_it_is() {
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
        assert_eq!((written, set.get()), (None, false));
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
                let secret = board.ticket();
                let made = board.make(
                    secret,
                    || numbered(1),
                    || {
                        written.borrow_mut().push("secret");
                        Ok::<(), ()>(())
                    },
                );
                assert_eq!(made, Ok(()));
            },
        );
        assert_eq!(answer, None);
        assert_eq!(*written.borrow(), ["secret"]);
    }

    #[test]
    fn a_change_made_by_our_own_earlier_write_is_not_anothers() {
        let board = Board::new();
        let secret = board.ticket();
        let text = board.ticket();
        // The text is asked for before the secret lands, which moves the number.
        let made = board.make(secret, || numbered(2), || Ok::<(), ()>(()));
        assert_eq!(made, Ok(()));
        let written = board.write_text(
            asked(text, numbered(1)),
            1,
            || numbered(2),
            held_for(0),
            |()| Ok::<(), ()>(()),
            || {},
        );
        assert_eq!(written, Some(true));
    }

    #[test]
    fn a_clear_is_made_unless_a_later_write_already_replaced_the_secret() {
        let board = Board::new();
        let cleared = Cell::new(0);
        let clear = |number| {
            let made = board.clear(
                number,
                || None,
                || {
                    cleared.set(cleared.get() + 1);
                    Ok::<(), ()>(())
                },
            );
            assert_eq!(made, Ok(()));
        };
        let first = board.ticket();
        // A copy asked for meanwhile that has not been written leaves the clear to be made.
        let _waiting = board.ticket();
        clear(first);
        assert_eq!(cleared.get(), 1);

        let second = board.ticket();
        let later = board.ticket();
        assert_eq!(
            board.make(later, || None, || Ok::<(), ()>(())),
            Ok::<(), ()>(())
        );
        clear(second);
        assert_eq!(cleared.get(), 1);
    }
}
