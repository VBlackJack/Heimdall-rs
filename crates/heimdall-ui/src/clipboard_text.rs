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

#[cfg(any(windows, test))]
use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(any(windows, test))]
use std::sync::{Mutex, PoisonError};

use iced::Task;

use crate::shell::Message;

/// How many times the clipboard is asked for, another program holding it.
#[cfg(windows)]
const CLIPBOARD_ATTEMPTS: usize = 5;

/// How long before the clipboard is asked for again.
#[cfg(windows)]
const CLIPBOARD_RETRY: std::time::Duration = std::time::Duration::from_millis(20);

/// The number of the latest write asked for.
#[cfg(windows)]
static LATEST: AtomicU64 = AtomicU64::new(0);

/// Held while a write is under way.
#[cfg(windows)]
static WRITING: Mutex<()> = Mutex::new(());

/// The number of a new write, later than all those before it.
#[cfg(any(windows, test))]
fn ticket(latest: &AtomicU64) -> u64 {
    latest.fetch_add(1, Ordering::SeqCst) + 1
}

/// Runs `write` for write number `number`, one write at a time, unless a later one was asked
/// for meanwhile: the threads the writes run on do not keep their order. Whether it
/// succeeded, or `None` when it was superseded and nothing was done.
#[cfg(any(windows, test))]
fn write_latest<E>(
    number: u64,
    latest: &AtomicU64,
    writing: &Mutex<()>,
    write: impl FnOnce() -> Result<(), E>,
) -> Option<bool> {
    // The lock guards no data: a writer that panicked left nothing half done.
    let _held = writing.lock().unwrap_or_else(PoisonError::into_inner);
    (latest.load(Ordering::SeqCst) == number).then(|| write().is_ok())
}

/// `text` put on the clipboard, asked for again a little later while another program holds
/// it. The text is never logged.
#[cfg(windows)]
fn set_text(text: &str) -> Result<(), clipboard_win::ErrorCode> {
    let mut written = clipboard_win::set_clipboard_string(text);
    for _ in 1..CLIPBOARD_ATTEMPTS {
        if written.is_ok() {
            break;
        }
        std::thread::sleep(CLIPBOARD_RETRY);
        written = clipboard_win::set_clipboard_string(text);
    }
    if let Err(error) = &written {
        log::warn!("the text was not copied: {error}");
    }
    written
}

/// `text` written to the clipboard. On Windows `done` is told whether it was written, unless
/// a later write replaced this one before it started; elsewhere nothing is told.
pub fn write(text: String, done: impl Fn(bool) -> Message + Send + 'static) -> Task<Message> {
    #[cfg(windows)]
    {
        // Numbered now, in the order asked; written only once the task runs.
        let number = ticket(&LATEST);
        Task::future(async move {
            tokio::task::spawn_blocking(move || {
                write_latest(number, &LATEST, &WRITING, || set_text(&text))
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
    use super::*;

    #[test]
    fn the_latest_write_is_done_and_its_answer_is_the_writers() {
        let (latest, writing) = (AtomicU64::new(0), Mutex::new(()));
        let number = ticket(&latest);
        assert_eq!(
            write_latest(number, &latest, &writing, || Ok::<(), ()>(())),
            Some(true)
        );
        assert_eq!(
            write_latest(number, &latest, &writing, || Err(())),
            Some(false)
        );
    }

    #[test]
    fn a_superseded_write_never_reaches_the_clipboard() {
        let (latest, writing) = (AtomicU64::new(0), Mutex::new(()));
        let first = ticket(&latest);
        let second = ticket(&latest);
        let written = std::cell::RefCell::new(Vec::new());
        let writer = |text: &'static str| {
            written.borrow_mut().push(text);
            Ok::<(), ()>(())
        };
        assert_eq!(
            write_latest(second, &latest, &writing, || writer("second")),
            Some(true)
        );
        assert_eq!(
            write_latest(first, &latest, &writing, || writer("first")),
            None
        );
        assert_eq!(*written.borrow(), ["second"]);
    }
}
