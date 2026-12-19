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

//! A shell tab's port forwards, as the C# "Add session port forward": the panel shown on the
//! user's word, a forward added over the session's own connection, each removed on its own,
//! all closed with the session.

use super::{App, Effect};
use crate::ids::TabId;
use crate::session_forward::{
    ForwardEvent, ForwardFailure, ForwardField, ForwardId, ForwardMode, ForwardProblem,
};

/// What the user does with the forwards of a tab, and what a forward reports.
#[derive(Debug, Clone)]
pub enum ForwardMessage {
    /// Shows or hides the tab's forwards panel.
    Toggle(TabId),
    /// The kind of forward to add was chosen.
    Mode {
        /// Tab.
        tab: TabId,
        /// The kind.
        mode: ForwardMode,
    },
    /// A field of the form was typed in.
    Field {
        /// Tab.
        tab: TabId,
        /// Which.
        field: ForwardField,
        /// Its text.
        value: String,
    },
    /// Adds the forward the form asks for.
    Add(TabId),
    /// Closes one forward.
    Remove {
        /// Tab.
        tab: TabId,
        /// Forward.
        id: ForwardId,
    },
    /// What a forward reports.
    Event {
        /// Tab.
        tab: TabId,
        /// Forward.
        id: ForwardId,
        /// What happened.
        event: ForwardEvent,
    },
}

impl App {
    /// A message about the forwards of a tab.
    pub(super) fn forward_message(&mut self, message: ForwardMessage) -> Vec<Effect> {
        match message {
            ForwardMessage::Toggle(tab) => {
                if let Some(found) = self.tab_mut(tab) {
                    // Opened on a session that is open; closed whatever the session.
                    found.forwards.shown = !found.forwards.shown && found.forwards.available();
                }
                Vec::new()
            }
            ForwardMessage::Mode { tab, mode } => {
                if let Some(found) = self.tab_mut(tab) {
                    found.forwards.form.mode = mode;
                    found.forwards.problem = None;
                }
                Vec::new()
            }
            ForwardMessage::Field { tab, field, value } => {
                if let Some(found) = self.tab_mut(tab) {
                    found.forwards.form.set(field, value);
                    found.forwards.problem = None;
                }
                Vec::new()
            }
            ForwardMessage::Add(tab) => self.add_forward(tab),
            ForwardMessage::Remove { tab, id } => {
                if let Some(found) = self.tab_mut(tab) {
                    found.forwards.remove(id);
                }
                Vec::new()
            }
            ForwardMessage::Event { tab, id, event } => {
                if let Some(found) = self.tab_mut(tab) {
                    found.forwards.apply(id, event);
                }
                Vec::new()
            }
        }
    }

    /// Adds the forward the form of `tab` asks for, or says what refuses it.
    fn add_forward(&mut self, tab: TabId) -> Vec<Effect> {
        let Some(found) = self.tab_mut(tab) else {
            return Vec::new();
        };
        match found.forwards.add() {
            Ok((id, start)) => vec![Effect::OpenSessionForward {
                tab,
                id,
                start: Box::new(start),
            }],
            Err(problem) => {
                if problem == ForwardProblem::NotConnected {
                    // Nothing to add to: the entries of a session gone go with it.
                    found.forwards.clear();
                }
                found.forwards.problem = Some(ForwardFailure::Form(problem));
                Vec::new()
            }
        }
    }

    /// An SSH shell's connection: the forwards the session before had are closed with it, and
    /// new ones go over this one.
    pub(super) fn forwards_connection(
        &mut self,
        tab: TabId,
        connection: heimdall_ssh::WeakConnection,
    ) {
        if let Some(found) = self.tab_mut(tab) {
            found.forwards.clear();
            found.forwards.connection = Some(connection);
        }
    }
}
