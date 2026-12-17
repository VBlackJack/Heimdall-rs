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

//! Tool packs, as the C# `ToolPack` (`Models/ToolPack.cs`), `ToolPackPolicy`
//! (`Security/ToolPackPolicy.cs`) and the pack rules of `ToolAvailability`
//! (`Services/ToolAvailability.cs`): the group a built-in tool belongs to, the unit a user
//! switches on or off in Settings and an organisation forbids on a machine.
//!
//! A pack is not a file and holds no code: it is a name over the tools built into the
//! application, as in the C#. Nothing here reads, runs or loads anything; what a pack
//! governs is only whether its tools are listed and opened. The policy is a convenience for
//! administrators, not a security boundary: the tools stay in the binary.
//!
//! Everything here is pure: the machine policy is read by the caller (the registry, on
//! Windows) and handed in as a function from a value name to a number, so that the rules
//! run, and are tested, on every platform.

use std::collections::BTreeSet;

/// The key under `HKEY_LOCAL_MACHINE` that holds the Heimdall policy values, shared with the
/// other policies, as the C# `SftpSudoFallbackPolicy.PolicyKeyPath`.
pub const POLICY_KEY_PATH: &str = r"Software\Policies\Heimdall";

/// The prefix of every pack's policy value name; the pack's name follows it, as the C#
/// `ToolPackPolicy.PolicyValueNamePrefix`.
pub const POLICY_VALUE_NAME_PREFIX: &str = "ToolPack";

/// The only policy value that forbids a pack, as the C# `ForbiddenValue`: any other number,
/// and an absent value, mean no policy, so a typo never silently removes tools.
pub const POLICY_FORBIDDEN_VALUE: u32 = 0;

/// The packs a fresh install starts with switched off, as the C# `settings.default.json`
/// (`disabledToolPacks`): the tools that probe or enumerate machines on a network are turned
/// on knowingly, not found already there. The C# also lists Recipes, which this version does
/// not have.
pub const DEFAULT_DISABLED_PACKS: [&str; 1] = ["Audit"];

/// The most entries of the list of switched-off packs that are read. A hand-edited or
/// hostile settings file cannot make the list, or the work done on it, grow without end;
/// the entries past it are dropped when the list is read.
pub const MAX_DISABLED_PACK_ENTRIES: usize = 64;

/// The longest entry of that list that is kept; a longer one is no pack name, and is dropped.
pub const MAX_PACK_NAME_LEN: usize = 64;

/// The group a built-in tool belongs to, as the C# `ToolPack`. The names are persisted (the
/// settings list them as text and the policy names one registry value after each), so
/// renaming a member is a breaking change to both.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ToolPack {
    /// The permanent set: it can never be switched off, by the user or by policy.
    Core,
    /// Pure computation and formatting tools that touch no network and no system state.
    Essentials,
    /// Ordinary network diagnostics: probes, lookups and local network state.
    NetworkDiagnostics,
    /// Tools that read or edit the local system: logs, hosts file, services, diagrams.
    Administration,
    /// Scanning, enumeration and credential-testing tools, sensitive by nature.
    Audit,
}

impl ToolPack {
    /// Every pack, in the C# order.
    pub const ALL: [Self; 5] = [
        Self::Core,
        Self::Essentials,
        Self::NetworkDiagnostics,
        Self::Administration,
        Self::Audit,
    ];

    /// The packs that have a switch and a policy value: every one but [`Self::Core`].
    pub const OPTIONAL: [Self; 4] = [
        Self::Essentials,
        Self::NetworkDiagnostics,
        Self::Administration,
        Self::Audit,
    ];

    /// The name it is persisted under, which is the C# member name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Core => "Core",
            Self::Essentials => "Essentials",
            Self::NetworkDiagnostics => "NetworkDiagnostics",
            Self::Administration => "Administration",
            Self::Audit => "Audit",
        }
    }

    /// The name of the policy value that governs it, as the C# `ToolPackPolicy.ValueNameFor`;
    /// none for [`Self::Core`], which no policy can forbid.
    #[must_use]
    pub const fn policy_value_name(self) -> Option<&'static str> {
        match self {
            Self::Core => None,
            Self::Essentials => Some("ToolPackEssentials"),
            Self::NetworkDiagnostics => Some("ToolPackNetworkDiagnostics"),
            Self::Administration => Some("ToolPackAdministration"),
            Self::Audit => Some("ToolPackAudit"),
        }
    }

    /// The optional pack a settings entry names: padding and case are ignored, as the C#
    /// `ToolAvailability.TryParseOptionalPack`. [`Self::Core`], numbers and names this build
    /// does not know are not packs.
    #[must_use]
    pub fn parse_optional(entry: &str) -> Option<Self> {
        // The raw length first: a hostile entry of any size is dropped without being scanned.
        if entry.len() > MAX_PACK_NAME_LEN {
            return None;
        }
        let entry = entry.trim();
        Self::OPTIONAL
            .into_iter()
            .find(|pack| pack.name().eq_ignore_ascii_case(entry))
    }
}

/// What the organisation forbids, read from the machine policy: the packs, never
/// [`ToolPack::Core`], whose value is `0`.
///
/// It is a value, read once by the caller and kept, as the C# reads it once and keeps it: a
/// change in the registry needs a restart.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PackPolicy {
    forbidden: BTreeSet<ToolPack>,
}

impl PackPolicy {
    /// No policy: nothing is forbidden. What every other platform than Windows has.
    #[must_use]
    pub fn none() -> Self {
        Self::default()
    }

    /// The policy `read` describes: for each optional pack, `read` is asked for the value
    /// named after it, and yields its number, or `None` when the value is absent, not a
    /// number or cannot be read. Only [`POLICY_FORBIDDEN_VALUE`] forbids.
    #[must_use]
    pub fn from_reader(read: impl Fn(&str) -> Option<u32>) -> Self {
        let forbidden = ToolPack::OPTIONAL
            .into_iter()
            .filter(|pack| {
                pack.policy_value_name()
                    .and_then(&read)
                    .is_some_and(|value| value == POLICY_FORBIDDEN_VALUE)
            })
            .collect();
        Self { forbidden }
    }

    /// The policy that forbids `packs`, for tests and embedders; [`ToolPack::Core`] is left
    /// out, as it can never be forbidden.
    #[must_use]
    pub fn forbidding(packs: impl IntoIterator<Item = ToolPack>) -> Self {
        Self {
            forbidden: packs
                .into_iter()
                .filter(|pack| *pack != ToolPack::Core)
                .collect(),
        }
    }

    /// Whether the organisation forbids `pack`; always false for [`ToolPack::Core`].
    #[must_use]
    pub fn forbids(&self, pack: ToolPack) -> bool {
        self.forbidden.contains(&pack)
    }
}

/// Why a pack's tools cannot be used now, as the C# `ToolAvailabilityState`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PackState {
    /// The pack's tools may be listed and opened.
    Available,
    /// The user switched the pack off in Settings.
    DisabledByUser,
    /// The organisation forbids the pack; this beats the user's choice.
    ForbiddenByPolicy,
}

/// The packs `disabled` (the settings' list of switched-off packs) leaves on once `policy` is
/// applied, [`ToolPack::Core`] always included, as the C# `ToolAvailability.ComputeEnabled`.
/// Entries that are no optional pack of this build are ignored, whatever they hold.
#[must_use]
pub fn enabled_packs(disabled: &[String], policy: &PackPolicy) -> BTreeSet<ToolPack> {
    let off: BTreeSet<ToolPack> = disabled
        .iter()
        .take(MAX_DISABLED_PACK_ENTRIES)
        .filter_map(|entry| ToolPack::parse_optional(entry))
        .collect();
    ToolPack::ALL
        .into_iter()
        .filter(|pack| *pack == ToolPack::Core || (!off.contains(pack) && !policy.forbids(*pack)))
        .collect()
}

/// The state of `pack` given the user's list and the policy; the policy wins, as in the C#.
#[must_use]
pub fn pack_state(pack: ToolPack, disabled: &[String], policy: &PackPolicy) -> PackState {
    if pack == ToolPack::Core {
        PackState::Available
    } else if policy.forbids(pack) {
        PackState::ForbiddenByPolicy
    } else if lists_pack(disabled, pack) {
        PackState::DisabledByUser
    } else {
        PackState::Available
    }
}

/// Whether `disabled` names `pack`; case and padding are ignored.
#[must_use]
pub fn lists_pack(disabled: &[String], pack: ToolPack) -> bool {
    disabled
        .iter()
        .take(MAX_DISABLED_PACK_ENTRIES)
        .any(|entry| ToolPack::parse_optional(entry) == Some(pack))
}

/// `disabled` with `pack` switched on or off, as the C# `WithPackState`: the other entries,
/// the ones this build does not know included, stay where they are, and a pack already in
/// the wanted state changes nothing. [`ToolPack::Core`] has no switch and is never listed.
#[must_use]
pub fn with_pack_state(disabled: &[String], pack: ToolPack, enabled: bool) -> Vec<String> {
    if pack == ToolPack::Core {
        return disabled.to_vec();
    }
    if enabled {
        disabled
            .iter()
            .filter(|entry| ToolPack::parse_optional(entry) != Some(pack))
            .cloned()
            .collect()
    } else if lists_pack(disabled, pack) {
        disabled.to_vec()
    } else {
        let mut next = disabled.to_vec();
        next.push(pack.name().to_owned());
        next
    }
}

/// The list of switched-off packs a fresh install starts with.
#[must_use]
pub fn default_disabled() -> Vec<String> {
    DEFAULT_DISABLED_PACKS
        .iter()
        .map(|name| (*name).to_owned())
        .collect()
}

/// The list as it is read from a settings file: entries blank or too long are dropped, and
/// no more than [`MAX_DISABLED_PACK_ENTRIES`] are kept.
#[must_use]
pub fn read_disabled(entries: Vec<String>) -> Vec<String> {
    entries
        .into_iter()
        .map(|entry| entry.trim().to_owned())
        .filter(|entry| !entry.is_empty() && entry.len() <= MAX_PACK_NAME_LEN)
        .take(MAX_DISABLED_PACK_ENTRIES)
        .collect()
}

/// The list after a reset to defaults: the `reset` list, but for the packs the policy forbids,
/// whose entries stay as `old` held them, as the C# `WithPolicyPacksKept`. The policy forbids a
/// pack by itself, so a reset does not change what the user chose for it.
#[must_use]
pub fn reset_keeping_forbidden(
    old: &[String],
    reset: &[String],
    policy: &PackPolicy,
) -> Vec<String> {
    let forbidden =
        |entry: &String| ToolPack::parse_optional(entry).is_some_and(|pack| policy.forbids(pack));
    old.iter()
        .filter(|entry| forbidden(entry))
        .chain(reset.iter().filter(|entry| !forbidden(entry)))
        .cloned()
        .collect()
}
