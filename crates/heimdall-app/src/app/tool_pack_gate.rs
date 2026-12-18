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

//! Whether a tool may be used, from its pack, the user's list of packs switched off and the
//! organisation's policy, as the C# `ToolAvailability.GetState`: the one decision every way
//! of listing or opening a tool asks. The policy beats the user's choice, and the user's list
//! is never rewritten by it: lifting the policy gives the choice back.

use heimdall_core::tool_packs::{PackPolicy, PackState, ToolPack, pack_state};

use super::{App, Notice};
use crate::tools::ToolId;

impl App {
    /// The machine policy on the packs, as read when the application started.
    #[must_use]
    pub fn pack_policy(&self) -> &PackPolicy {
        &self.pack_policy
    }

    /// Replaces the policy; for tests, and for a host that reads it from elsewhere.
    pub fn set_pack_policy(&mut self, policy: PackPolicy) {
        self.pack_policy = policy;
    }

    /// The state of `pack`: available, switched off by the user, or forbidden by policy.
    #[must_use]
    pub fn pack_state(&self, pack: ToolPack) -> PackState {
        pack_state(pack, &self.settings.disabled_tool_packs, &self.pack_policy)
    }

    /// The state of the pack `tool` belongs to.
    #[must_use]
    pub fn tool_state(&self, tool: ToolId) -> PackState {
        self.pack_state(tool.pack())
    }

    /// Whether `tool` may be listed and opened.
    #[must_use]
    pub fn tool_available(&self, tool: ToolId) -> bool {
        self.tool_state(tool) == PackState::Available
    }

    /// The tools that may be listed and opened, in the registry's order.
    #[must_use]
    pub fn available_tools(&self) -> Vec<ToolId> {
        ToolId::ALL
            .into_iter()
            .filter(|tool| self.tool_available(*tool))
            .collect()
    }

    /// What the status bar says when `tool` is asked for and cannot be used; none when it
    /// can.
    pub(super) fn tool_refusal(&self, tool: ToolId) -> Option<Notice> {
        match self.tool_state(tool) {
            PackState::Available => None,
            state => Some(Notice::ToolPackRefused {
                pack: tool.pack(),
                by_policy: state == PackState::ForbiddenByPolicy,
            }),
        }
    }
}
