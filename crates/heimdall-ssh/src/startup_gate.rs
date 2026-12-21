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

//! The one-shot signal "the startup merge of the user's revocations has finished".
//!
//! At startup the application copies the `@revoked` lines of the user's OpenSSH `known_hosts`
//! into the trust rules ([`crate::HostPolicy::merge_revoked`]). A connection that read the
//! rules before that copy ended would not see those revocations, so every dial waits on this
//! gate first: the destination and each gateway hop, the key probe of PuTTY and mstsc, and the
//! route test.
//!
//! The gate is open unless someone closed it: [`StartupGate::closed`] gives a closed gate and
//! the only key that opens it, a [`GateRelease`]. The key opens the gate when it is used or
//! dropped, so that the gate opens whatever the merge came to: success, failure, a panic that
//! unwinds, a task that is dropped before it ran. A gate nobody closed never makes anyone
//! wait.

use std::sync::Arc;

use tokio::sync::watch;

/// Whether the startup merge has finished. Cloned into every [`crate::ConnectOptions`]: the
/// clones share one state.
#[derive(Debug, Clone)]
pub struct StartupGate {
    /// `true` once open.
    state: Arc<watch::Sender<bool>>,
}

impl Default for StartupGate {
    /// A gate that is open: nothing to wait for.
    fn default() -> Self {
        Self {
            state: Arc::new(watch::channel(true).0),
        }
    }
}

/// What opens a closed gate, once: by [`GateRelease::release`] or by being dropped.
#[derive(Debug)]
#[must_use = "dropping the release opens the gate at once"]
pub struct GateRelease {
    gate: StartupGate,
}

impl StartupGate {
    /// A closed gate and the key that opens it.
    #[must_use]
    pub fn closed() -> (Self, GateRelease) {
        let gate = Self {
            state: Arc::new(watch::channel(false).0),
        };
        let release = GateRelease { gate: gate.clone() };
        (gate, release)
    }

    /// Whether the gate is open.
    #[must_use]
    pub fn is_open(&self) -> bool {
        *self.state.borrow()
    }

    /// Returns once the gate is open; at once when it is.
    pub async fn wait(&self) {
        if self.is_open() {
            return;
        }
        let mut open = self.state.subscribe();
        // The sender lives in this very gate: the wait ends by the gate opening, never by
        // the sender going away.
        let _ = open.wait_for(|open| *open).await;
    }
}

impl GateRelease {
    /// Opens the gate.
    pub fn release(self) {
        drop(self);
    }
}

impl Drop for GateRelease {
    fn drop(&mut self) {
        self.gate.state.send_replace(true);
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    /// Longer than any scheduling delay of a test, short enough not to be felt.
    const PATIENCE: Duration = Duration::from_millis(150);

    #[tokio::test]
    async fn a_gate_nobody_closed_never_waits() {
        let gate = StartupGate::default();
        assert!(gate.is_open());
        tokio::time::timeout(PATIENCE, gate.wait())
            .await
            .expect("open at once");
    }

    #[tokio::test]
    async fn a_waiter_waits_until_the_release_and_then_goes_on() {
        let (gate, release) = StartupGate::closed();
        assert!(!gate.is_open());
        let waiter = tokio::spawn({
            let gate = gate.clone();
            async move { gate.wait().await }
        });
        assert!(
            tokio::time::timeout(PATIENCE, gate.wait()).await.is_err(),
            "closed: it waits"
        );
        assert!(!waiter.is_finished());
        release.release();
        tokio::time::timeout(PATIENCE * 20, waiter)
            .await
            .expect("opened")
            .expect("joined");
        assert!(gate.is_open());
    }

    #[tokio::test]
    async fn dropping_the_release_opens_the_gate() {
        let (gate, release) = StartupGate::closed();
        drop(release);
        tokio::time::timeout(PATIENCE, gate.wait())
            .await
            .expect("opened by the drop");
    }

    #[tokio::test]
    async fn a_panic_of_the_merge_opens_the_gate() {
        let (gate, release) = StartupGate::closed();
        let merge = tokio::task::spawn_blocking(move || {
            let _release = release;
            panic!("the merge failed");
        });
        assert!(merge.await.is_err(), "the task panicked");
        tokio::time::timeout(PATIENCE * 20, gate.wait())
            .await
            .expect("opened by the unwinding");
    }
}
