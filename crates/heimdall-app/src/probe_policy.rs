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

//! The organisation's say on the background check of the servers, the C#
//! `SessionHealthMonitorPolicy`: the `REG_DWORD` value `SessionHealthMonitor` of the machine
//! policy key, 0 forbidding, 1 or no value restricting nothing. Stricter than the C#, a
//! value that cannot be read or means neither keeps the probes off: a veto written wrong
//! must not be taken for none.

use std::sync::OnceLock;

/// The value of the policy key that governs the background check.
pub const POLICY_VALUE_NAME: &str = "SessionHealthMonitor";

/// What the registry answered when the value was asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyRead {
    /// No key, or no value in it.
    Absent,
    /// A `REG_DWORD`.
    Number(u32),
    /// An error, or a value of another type: what it was, without its content.
    Unusable(String),
}

/// What the policy says of the background check.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ProbePolicy {
    /// No restriction: the user's setting decides.
    #[default]
    Unrestricted,
    /// The organisation turned the probes off.
    Forbidden,
    /// The policy could not be read: the probes stay off.
    Unreadable,
}

impl ProbePolicy {
    /// The policy `read` means.
    #[must_use]
    pub fn from_read(read: &PolicyRead) -> Self {
        match read {
            PolicyRead::Absent | PolicyRead::Number(1) => Self::Unrestricted,
            PolicyRead::Number(0) => Self::Forbidden,
            PolicyRead::Number(_) | PolicyRead::Unusable(_) => Self::Unreadable,
        }
    }

    /// Whether the probes may run when the user asks for them.
    #[must_use]
    pub fn allows(self) -> bool {
        self == Self::Unrestricted
    }
}

/// The machine policy, read the first time it is asked for and kept for the run: a change in
/// the registry needs a restart.
#[must_use]
pub fn machine_policy() -> ProbePolicy {
    static POLICY: OnceLock<ProbePolicy> = OnceLock::new();
    *POLICY.get_or_init(read_machine_policy)
}

/// The policy as the machine holds it now. Under a test data folder the registry is never
/// read, as for the tool packs.
fn read_machine_policy() -> ProbePolicy {
    #[cfg(all(windows, feature = "test-data-dir"))]
    if heimdall_core::paths::test_data_dir().is_some() {
        return ProbePolicy::Unrestricted;
    }
    #[cfg(windows)]
    {
        let read = read_value();
        let policy = ProbePolicy::from_read(&read);
        if policy == ProbePolicy::Unreadable {
            log::warn!("the policy {POLICY_VALUE_NAME} is unusable, probes off: {read:?}");
        }
        policy
    }
    #[cfg(not(windows))]
    {
        ProbePolicy::Unrestricted
    }
}

/// The value under `HKEY_LOCAL_MACHINE`, its key opened for reading only.
#[cfg(windows)]
fn read_value() -> PolicyRead {
    use windows_registry::{LOCAL_MACHINE, Type};

    let key = match LOCAL_MACHINE.open(heimdall_core::tool_packs::POLICY_KEY_PATH) {
        Ok(key) => key,
        Err(error) => return failed(error.code().0, &error.to_string()),
    };
    match key.get_value(POLICY_VALUE_NAME) {
        Ok(value) if value.ty() == Type::U32 => u32::try_from(value).map_or_else(
            |error| PolicyRead::Unusable(error.to_string()),
            PolicyRead::Number,
        ),
        Ok(value) => PolicyRead::Unusable(format!("a value of type {:?}", value.ty())),
        Err(error) => failed(error.code().0, &error.to_string()),
    }
}

/// Only "not found" is no policy: any other error leaves it unknown.
#[cfg(windows)]
fn failed(code: i32, said: &str) -> PolicyRead {
    /// `HRESULT` of `ERROR_FILE_NOT_FOUND` and of `ERROR_PATH_NOT_FOUND`.
    const NOT_FOUND: [u32; 2] = [0x8007_0002, 0x8007_0003];
    if NOT_FOUND.contains(&code.cast_unsigned()) {
        PolicyRead::Absent
    } else {
        PolicyRead::Unusable(said.to_owned())
    }
}
