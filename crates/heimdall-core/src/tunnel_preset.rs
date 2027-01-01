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

//! A tunnel kept to be opened again in one click, as the C# `SavedTunnelPresetDto`. It holds
//! no secret.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::profile::ProfileId;

/// Which kind of tunnel a preset opens.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PresetMode {
    /// `-L`.
    #[default]
    Local,
    /// `-D`.
    Socks,
    /// `-R`.
    Remote,
}

/// A saved tunnel.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunnelPreset {
    /// Its identifier.
    pub id: ProfileId,
    /// What the user called it; empty for none.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
    /// The gateway it goes through.
    pub gateway: ProfileId,
    /// Its kind.
    #[serde(default)]
    pub mode: PresetMode,
    /// The port of this computer: listened on, or for `-R` where connections come to.
    pub local_port: u16,
    /// Where `-L` connections go; empty otherwise.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub remote_host: String,
    /// The port there, or the one the gateway listens on for `-R`; 0 for `-D`.
    #[serde(default)]
    pub remote_port: u16,
    /// Whether the tunnel opens again by itself when it drops.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub auto_reconnect: bool,
}

// The name and the host are not written to a log.
impl fmt::Debug for TunnelPreset {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TunnelPreset")
            .field("id", &self.id)
            .field("mode", &self.mode)
            .field("local_port", &self.local_port)
            .field("remote_port", &self.remote_port)
            .finish_non_exhaustive()
    }
}
