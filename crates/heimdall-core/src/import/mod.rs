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

//! Importers from other tools.

pub mod citrix_cache;
pub mod csharp;
pub mod csharp_settings;
pub mod foreign;
pub mod gateways;
pub mod mobaxterm;
pub mod mremoteng;
pub mod openssh;
pub mod putty;
pub mod rdcman;
pub mod rdp_file;
pub mod rdpmanager;
pub mod trust;

/// The longest startup command the C# takes, in UTF-16 units as it counts them.
const MAX_STARTUP_COMMAND_UNITS: usize = 1024;

/// `raw` as a startup command that can be a post-connect step: trimmed, one line and not too
/// long, as the C# `TryNormalizeStartupCommand` takes it, and with no control character. The C#
/// takes a tab, which the profile form here refuses to save. `None` for one refused or blank.
pub(crate) fn startup_command(raw: &str) -> Option<&str> {
    let command = raw.trim();
    let taken = !command.is_empty()
        && command.encode_utf16().count() <= MAX_STARTUP_COMMAND_UNITS
        && !command.chars().any(char::is_control);
    taken.then_some(command)
}
