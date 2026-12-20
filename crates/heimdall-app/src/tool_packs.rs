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

//! The pack of each built-in tool, as the C# registry gives it (`ToolRegistry.cs:55-124`, the
//! last argument of each `Entry`), and the machine policy read from the registry, as the C#
//! `ToolPackPolicy.ReadMachinePolicyValue`: `HKEY_LOCAL_MACHINE` only, opened read-only,
//! never written; on every other platform than Windows there is no policy.
//!
//! The rules themselves (what a value means, which packs a list leaves on) are
//! `heimdall_core::tool_packs`, pure and tested on every platform.

use std::sync::OnceLock;

use heimdall_core::tool_packs::{PackPolicy, ToolPack};

use crate::tools::ToolId;

impl ToolId {
    /// The pack the tool belongs to, as the C# registry's. Every tool has one: a new tool
    /// must be given its pack here, and the match says so by not compiling without it.
    #[must_use]
    pub const fn pack(self) -> ToolPack {
        match self {
            Self::SubnetCalculator
            | Self::IpConverter
            | Self::HttpStatus
            | Self::NetworkCalculator
            | Self::Hash
            | Self::Hmac
            | Self::Password
            | Self::SshKey
            | Self::CertGen
            | Self::Jwt
            | Self::Totp
            | Self::PwdAudit
            | Self::SshAudit
            | Self::CveLookup
            | Self::Base64
            | Self::UrlEncoder
            | Self::JsonFormatter
            | Self::RegexTester
            | Self::TextDiff
            | Self::TextCase
            | Self::Chmod
            | Self::DateTime
            | Self::Uuid
            | Self::Ulid
            | Self::Crontab
            | Self::SshConfig => ToolPack::Essentials,
            Self::Ping
            | Self::Dns
            | Self::Cert
            | Self::Whois
            | Self::HttpHeaders
            | Self::TcpTrace
            | Self::ArpMon
            | Self::TcpPing
            | Self::DnsSec
            | Self::WakeOnLan
            | Self::OpenPorts
            | Self::NetIf
            | Self::Routes
            | Self::DnsBatch
            | Self::Wifi => ToolPack::NetworkDiagnostics,
            Self::LogView
            | Self::Hosts
            | Self::CronJob
            | Self::Services
            | Self::Diagram
            | Self::AuthorizedKeys => ToolPack::Administration,
            Self::PortScan
            | Self::BannerGrabber
            | Self::SnmpWalk
            | Self::FwTest
            | Self::NetMap
            | Self::TlsAudit
            | Self::Smb
            | Self::DefaultCreds
            | Self::SecNumCloud
            | Self::SshServerAudit => ToolPack::Audit,
            Self::Notes | Self::CmdLib => ToolPack::Core,
        }
    }
}

/// The machine policy, read the first time it is asked for and kept for the run, as the C#
/// `ToolPackPolicy` reads its values once: a change in the registry needs a restart.
#[must_use]
pub fn machine_policy() -> &'static PackPolicy {
    static POLICY: OnceLock<PackPolicy> = OnceLock::new();
    POLICY.get_or_init(read_machine_policy)
}

/// The policy as the machine holds it now. Under a test data folder the registry is never
/// read: the policy of the computer the tests run on must not change what they find.
fn read_machine_policy() -> PackPolicy {
    #[cfg(all(windows, feature = "test-data-dir"))]
    if heimdall_core::paths::test_data_dir().is_some() {
        return PackPolicy::none();
    }
    #[cfg(windows)]
    {
        PackPolicy::from_reader(|name| {
            read_policy_dword(heimdall_core::tool_packs::POLICY_KEY_PATH, name)
        })
    }
    #[cfg(not(windows))]
    {
        PackPolicy::none()
    }
}

/// The `REG_DWORD` value `name` of `HKEY_LOCAL_MACHINE\<key_path>`, opened for reading
/// only. `None` when the key or the value is absent, the value is of another type (a
/// `REG_QWORD` or a string is no policy, as the C# reads only an `int`) or the key cannot be
/// read: nothing is ever created or written.
#[cfg(windows)]
#[must_use]
pub fn read_policy_dword(key_path: &str, name: &str) -> Option<u32> {
    use windows_registry::{LOCAL_MACHINE, Type};

    let key = match LOCAL_MACHINE.open(key_path) {
        Ok(key) => key,
        Err(error) => {
            log::debug!("tool pack policy key not read: {error}");
            return None;
        }
    };
    let value = key.get_value(name).ok()?;
    (value.ty() == Type::U32)
        .then(|| u32::try_from(value).ok())
        .flatten()
}
