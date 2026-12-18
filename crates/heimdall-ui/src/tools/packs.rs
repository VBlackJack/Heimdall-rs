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

//! What the window says of tool packs: the name of a pack, how many tools it holds, what the
//! status bar says when a tool of a pack that is off or forbidden is asked for, and how many
//! tools a search finds in packs hidden from the lists. The rules are the core's
//! (`heimdall_core::tool_packs`); the pack of each tool is `ToolId::pack`.

use heimdall_app::App;
use heimdall_app::tools::ToolId;
use heimdall_core::tool_packs::{PackState, ToolPack};

use crate::i18n::fl;

/// The name of `pack`, as the Settings switch and the status bar word it.
#[must_use]
pub fn pack_label(pack: ToolPack) -> String {
    match pack {
        ToolPack::Core => fl!("ui-settings-tool-pack-core"),
        ToolPack::Essentials => fl!("ui-settings-tool-pack-essentials"),
        ToolPack::NetworkDiagnostics => fl!("ui-settings-tool-pack-network-diagnostics"),
        ToolPack::Administration => fl!("ui-settings-tool-pack-administration"),
        ToolPack::Audit => fl!("ui-settings-tool-pack-audit"),
    }
}

/// How many tools of this version `pack` holds.
#[must_use]
pub fn pack_tool_count(pack: ToolPack) -> usize {
    ToolId::ALL
        .iter()
        .filter(|tool| tool.pack() == pack)
        .count()
}

/// What the status bar says when a tool of `pack` is asked for and refused: that the pack is
/// forbidden by the organisation (`by_policy`), or switched off and where to turn it on.
#[must_use]
pub fn refusal_text(pack: ToolPack, by_policy: bool) -> String {
    let name = pack_label(pack);
    if by_policy {
        fl!("ui-status-tool-pack-policy", pack = name.as_str())
    } else {
        fl!("ui-status-tool-pack-off", pack = name.as_str())
    }
}

/// How many tools `search` finds among those whose pack the user switched off, so that the
/// page can say that something matched without naming it, as the C# `CountTurnedOffMatches`.
/// A tool forbidden by the organisation is not counted: it stays invisible. None for an empty
/// search.
#[must_use]
pub fn hidden_matches(app: &App, search: &str) -> usize {
    if search.trim().is_empty() {
        return 0;
    }
    ToolId::ALL
        .into_iter()
        .filter(|tool| {
            app.tool_state(*tool) == PackState::DisabledByUser && super::page_matches(*tool, search)
        })
        .count()
}
