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

//! Where one external launch stands, of `PuTTY`, direct or through a gateway, or of Remote
//! Desktop Connection through a gateway (a direct one has none): the application may give it
//! up, and whatever starts its program claims the start just before it does.
//! One of the two wins, so that a launch given up starts nothing, and a program already
//! started keeps what it was given.

use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};

use crate::putty::PuttyRefusal;

/// Its program is not started, and may be.
const WAITING: u8 = 0;
/// Its program starts or runs.
const STARTED: u8 = 1;
/// Given up: its program never starts.
const GIVEN_UP: u8 = 2;

/// What refuses a launch just before its program starts.
type Check = Arc<dyn Fn() -> Option<PuttyRefusal> + Send + Sync>;

/// The state of one launch, shared by the application and whatever starts its program.
#[derive(Clone, Default)]
pub struct LaunchState {
    state: Arc<AtomicU8>,
    check: Option<Check>,
}

impl std::fmt::Debug for LaunchState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("LaunchState").field(&self.state).finish()
    }
}

impl LaunchState {
    /// A launch that `check` may still refuse when its program is about to start.
    pub(crate) fn checked(
        check: impl Fn() -> Option<PuttyRefusal> + Send + Sync + 'static,
    ) -> Self {
        Self {
            state: Arc::default(),
            check: Some(Arc::new(check)),
        }
    }

    /// Why the program must not start after all.
    pub(crate) fn refusal(&self) -> Option<PuttyRefusal> {
        self.check.as_ref().and_then(|check| check())
    }

    /// Claims the start, just before the program starts: `false` when the launch was given
    /// up, and nothing is to start.
    #[must_use]
    pub fn start(&self) -> bool {
        self.leave_waiting(STARTED)
    }

    /// Gives the launch up: `false` when its program already starts or runs, which is then
    /// left alone.
    #[must_use]
    pub fn give_up(&self) -> bool {
        self.leave_waiting(GIVEN_UP)
    }

    /// Whether its program starts or runs.
    #[must_use]
    pub(crate) fn started(&self) -> bool {
        self.state.load(Ordering::SeqCst) == STARTED
    }

    fn leave_waiting(&self, to: u8) -> bool {
        self.state
            .compare_exchange(WAITING, to, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn whichever_comes_first_of_the_start_and_the_giving_up_wins() {
        let started = LaunchState::default();
        assert!(started.start());
        assert!(!started.clone().give_up(), "left alone once started");
        let given_up = LaunchState::default();
        assert!(given_up.clone().give_up());
        assert!(!given_up.start(), "never starts");
    }
}
