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

//! What the `MobaXterm`, `mRemoteNG` and `RDCMan` files give, as the C# Heimdall reads them: each
//! session written as the C# `ServerProfileDto`, then converted by the C# document import, so
//! that ports, hosts and what is not supported are checked in one place.
//!
//! The C# gives each imported `mRemoteNG` or `RDCMan` session a new identifier; so does the
//! caller, through [`Parsed::report`]: the identifiers written here only tell the sessions apart
//! until then. A `MobaXterm` session is the exception, as in the C#: its identifier comes from
//! its folder and name ([`super::mobaxterm::stable_id`]), kept by [`Parsed::report`], so that
//! reading the same file again names the same sessions and the import can merge into them.

use std::collections::HashMap;

use serde_json::{Map, Value, json};

use super::csharp::{self, ImportReport};
use super::trust::{PathField, TrustSwitch};
use crate::profile::ProfileId;

/// Prefix of the identifier a session carries until it is given its own.
const PLACEHOLDER_ID: &str = "foreign-";

/// The key of a session's SSH gateway in its C# fields.
pub const GATEWAY_ID_KEY: &str = "sshGatewayId";

/// How many folders one file may create: a hostile file cannot fill the store with them.
pub const MAX_FOLDERS_PER_FILE: usize = 10_000;

/// Something a whole file says, beyond its sessions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileWarning {
    /// The file cannot be read as its format; carries the reader's reason.
    Unreadable(String),
    /// An `mRemoteNG` file encrypted whole: it must be saved without encryption first.
    FullyEncrypted,
    /// A `MobaXterm` login names a `[NAME]` variable that has no value: the session is
    /// imported with the token left as written, and the user told which value to define.
    UnresolvedVariable {
        /// The session that carries the token, as named in the file.
        session: String,
        /// The variable name, without brackets.
        name: String,
    },
    /// A `MobaXterm` session names an SSH gateway whose host is not usable: the session is not
    /// imported, since it would otherwise reach its host around the bastion the file asked for.
    InvalidGatewayHost {
        /// The session, as named in the file.
        session: String,
        /// The folder it is filed in.
        folder: String,
        /// The gateway host, as written.
        host: String,
    },
    /// A `MobaXterm` RDP session names an RD Gateway whose host is not usable: not imported,
    /// since it would otherwise reach its host around the gateway the file asked for.
    InvalidRdGatewayHost {
        /// The session, as named in the file.
        session: String,
        /// The folder it is filed in.
        folder: String,
        /// The RD Gateway host, as written.
        host: String,
    },
    /// A `MobaXterm` RDP session signs in to its RD Gateway in a way Heimdall does not
    /// reproduce (a smart card, or a setting not recognised): not imported, since a direct
    /// connection would go around the gateway.
    RdGatewayNotSupported {
        /// The session, as named in the file.
        session: String,
        /// The folder it is filed in.
        folder: String,
        /// The RD Gateway host, as written.
        host: String,
    },
    /// A `MobaXterm` session of a type Heimdall does not take: not imported
    /// (`MobaXtermImporter.cs`, `UnsupportedSessionType`).
    UnsupportedSessionType {
        /// The session, as named in the file.
        session: String,
        /// The folder it is filed in.
        folder: String,
        /// The type code, as written in the file.
        type_code: String,
    },
    /// A `MobaXterm` FTP session: not imported, as the C#; FTP sends its password in clear and
    /// where its proxy settings sit is not known.
    FtpNotSupported {
        /// The session, as named in the file.
        session: String,
        /// The folder it is filed in.
        folder: String,
    },
    /// A `MobaXterm` WSL session: a Linux system on the computer that runs `MobaXterm`, so
    /// there is nothing to connect to from another one.
    WslNotSupported {
        /// The session, as named in the file.
        session: String,
        /// The folder it is filed in.
        folder: String,
    },
    /// A `MobaXterm` Telnet or VNC session names an SSH jump host: not imported, since a direct
    /// connection would go around the bastion the file asked for
    /// (`MobaXtermImporter.cs:308-316`).
    JumpHostNotSupported {
        /// The session, as named in the file.
        session: String,
        /// The folder it is filed in.
        folder: String,
        /// The jump host, as written.
        host: String,
    },
    /// A `MobaXterm` file holds a second session with the same folder and name as an earlier one:
    /// not imported, the first is kept, since both would be the same session once imported.
    DuplicateSession {
        /// The session, as named in the file.
        session: String,
        /// The folder it is filed in.
        folder: String,
    },
    /// A saved password could not be cleared when a re-import moved a session to another host,
    /// account or route: it was typed for the old destination and would be offered to the new
    /// one. Said so the user clears it themselves.
    PasswordNotCleared {
        /// The session's name.
        profile: String,
    },
    /// A replaced profile keeps settings as saved here, stricter than the file's.
    KeptAsSaved {
        /// The profile's name.
        profile: String,
        /// What it keeps.
        settings: Vec<crate::import::trust::KeptSetting>,
    },
    /// An `mRemoteNG` file holds more folders than are kept: only the first `limit`, in the
    /// file's order, are created; the sessions are all imported.
    TooManyFolders {
        /// How many folders are kept.
        limit: usize,
    },
    /// Saved tunnel presets the import brought: said in the summary.
    TunnelPresetsImported {
        /// How many.
        count: usize,
    },
    /// Saved tunnel presets the file holds that are not imported.
    TunnelPresetsLeftOut {
        /// How many.
        count: usize,
    },
    /// Saved tunnel presets not imported by an import that writes no session: their
    /// gateway is neither saved nor in the file.
    TunnelPresetsWithoutGateway {
        /// How many.
        count: usize,
    },
    /// Empty folders the import created: said in the summary, as the C#
    /// `ImportEmptyFoldersCreated`.
    EmptyFoldersCreated {
        /// How many.
        count: usize,
    },
    /// A `MobaXterm` session goes through a proxy Heimdall does not use: not imported, since a
    /// direct connection would go around it (`MobaXtermImporter.cs:318-326`).
    ProxyNotSupported {
        /// The session, as named in the file.
        session: String,
        /// The folder it is filed in.
        folder: String,
        /// The proxy host, as written; empty when the file gives none.
        host: String,
    },
    /// A profile written elsewhere came with switches turned on that give a remote host a
    /// reach into this computer, or with its own session logging on; the import turned them
    /// off ([`super::trust::TrustSwitch`]).
    TrustSwitchesTurnedOff {
        /// The profile's name.
        profile: String,
        /// The switches that were on.
        switches: Vec<TrustSwitch>,
    },
    /// A profile or gateway pointed a key or an ICA file at a network share or a device; the
    /// import cleared it, with the value so a user who trusts it can enter it again.
    PathCleared {
        /// The profile's or gateway's name.
        profile: String,
        /// Which path it was.
        field: PathField,
        /// The value as the file wrote it.
        value: String,
    },
}

/// What a file gives.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Parsed {
    /// The sessions, as the C# `ServerProfileDto`, in the file's order.
    pub servers: Vec<Value>,
    /// The SSH gateways the sessions go through, as the C# `SshGatewayDto`, each once.
    pub gateways: Vec<Value>,
    /// What the file says as a whole.
    pub warnings: Vec<FileWarning>,
    /// Passwords the file stores, never read: counted to say they must be entered again.
    pub stored_credentials: usize,
    /// Every `[NAME]` variable the logins of the sessions taken name, resolved or not, each
    /// once (compared without case, the first spelling kept): the C#
    /// `ReferencedVariables`. Empty for formats without variables.
    pub referenced_variables: Vec<String>,
    /// The folders the file holds, each path once, parents before their children, in the
    /// file's order, those without a session included: the C# `ImportResult.Containers`.
    pub containers: Vec<String>,
    /// The sessions carry identifiers of their own, to be kept by [`Parsed::report`] instead of
    /// being replaced: set by the `MobaXterm` reader only, never by a caller.
    pub(super) keeps_ids: bool,
}

impl Parsed {
    /// Adds a session: its C# fields, a placeholder identifier, and a direct connection unless
    /// it names a gateway, as every C# importer of these files sets it.
    pub(super) fn push(&mut self, fields: Map<String, Value>) {
        let id = format!("{PLACEHOLDER_ID}{}", self.servers.len());
        self.add(id, fields);
    }

    /// Adds a session as [`Self::push`] does, under the identifier `id` it keeps: it must not
    /// be a placeholder, which another file's sessions would share.
    pub(super) fn push_with_id(&mut self, id: String, fields: Map<String, Value>) {
        debug_assert!(
            !id.starts_with(PLACEHOLDER_ID),
            "a kept id is never a placeholder"
        );
        self.add(id, fields);
    }

    fn add(&mut self, id: String, mut fields: Map<String, Value>) {
        fields.insert("id".to_owned(), Value::String(id));
        let direct = !fields.contains_key(GATEWAY_ID_KEY);
        fields.insert("useDirectConnection".to_owned(), Value::Bool(direct));
        self.servers.push(Value::Object(fields));
    }

    /// The sessions converted as the C# document import converts them; `new_id` gives each
    /// one that is kept its own identifier, as the C# `Guid.NewGuid()`.
    #[must_use]
    pub fn report(&self, new_id: &mut dyn FnMut() -> String) -> ImportReport {
        let document = json!({ "servers": self.servers, "gateways": self.gateways }).to_string();
        // The document is written here, of the shape the import reads: it cannot be refused.
        let mut report = csharp::import(&document, None).unwrap_or_default();
        let mut renamed: HashMap<ProfileId, ProfileId> = HashMap::new();
        // The gateways get their own identifiers, and the sessions through them follow: none
        // keeps a placeholder, which another file's would share.
        let mut gateways: HashMap<ProfileId, ProfileId> = HashMap::new();
        for gateway in &mut report.gateways {
            let new = ProfileId::new(new_id());
            gateways.insert(std::mem::replace(&mut gateway.id, new.clone()), new);
        }
        let rewire = |route: &mut Option<ProfileId>| {
            if let Some(new) = route.as_ref().and_then(|old| gateways.get(old)) {
                *route = Some(new.clone());
            }
        };
        report
            .profiles
            .iter_mut()
            .for_each(|p| rewire(&mut p.gateway));
        report.rdp.iter_mut().for_each(|p| rewire(&mut p.gateway));
        // A reader that gives its sessions identifiers of their own keeps them.
        let keeps_ids = self.keeps_ids;
        let mut fresh = |id: &mut ProfileId| {
            if keeps_ids {
                debug_assert!(
                    !id.as_str().starts_with(PLACEHOLDER_ID),
                    "a kept id is never a placeholder"
                );
                return;
            }
            let new = ProfileId::new(new_id());
            renamed.insert(std::mem::replace(id, new.clone()), new);
        };
        report.profiles.iter_mut().for_each(|p| fresh(&mut p.id));
        report.rdp.iter_mut().for_each(|p| fresh(&mut p.id));
        report.telnet.iter_mut().for_each(|p| fresh(&mut p.id));
        report.vnc.iter_mut().for_each(|p| fresh(&mut p.id));
        report.ftp.iter_mut().for_each(|p| fresh(&mut p.id));
        report.citrix.iter_mut().for_each(|p| fresh(&mut p.id));
        report.local.iter_mut().for_each(|p| fresh(&mut p.id));
        report.winrm.iter_mut().for_each(|p| fresh(&mut p.id));
        report.web.iter_mut().for_each(|p| fresh(&mut p.id));
        report.tools.iter_mut().for_each(|p| fresh(&mut p.id));
        // What the sessions say of their servers follows them to their new identifiers.
        for (id, _) in &mut report.metadata {
            if let Some(new) = renamed.get(id) {
                id.clone_from(new);
            }
        }
        for id in &mut report.favorites {
            if let Some(new) = renamed.get(id) {
                id.clone_from(new);
            }
        }
        report
    }
}

/// A field of `fields` set to `value` when it says something.
pub(super) fn set_text(fields: &mut Map<String, Value>, key: &str, value: &str) {
    let value = value.trim();
    if !value.is_empty() {
        fields.insert(key.to_owned(), Value::String(value.to_owned()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::metadata::{Environment, ProfileOrigin};

    #[test]
    fn what_a_session_says_and_its_origin_follow_it_to_its_new_identifier() {
        let mut parsed = Parsed::default();
        for (name, tags) in [("a", "web"), ("b", "")] {
            let mut fields = Map::new();
            fields.insert("displayName".to_owned(), Value::from(name));
            fields.insert(
                "remoteServer".to_owned(),
                Value::from(format!("{name}.lab")),
            );
            fields.insert("connectionType".to_owned(), Value::from("SSH"));
            fields.insert("tags".to_owned(), Value::from(tags));
            fields.insert("environment".to_owned(), Value::from("Lab"));
            fields.insert("isFavorite".to_owned(), Value::from(name == "a"));
            parsed.push(fields);
        }
        let mut next = 0;
        let mut report = parsed.report(&mut || {
            next += 1;
            format!("new-{next}")
        });
        report.stamp_origin(ProfileOrigin::MobaXterm);
        let ids: Vec<&str> = report.profiles.iter().map(|p| p.id.as_str()).collect();
        assert_eq!(ids, ["new-1", "new-2"]);
        assert_eq!(report.favorites, [ProfileId::new("new-1")]);
        let said: Vec<(&str, &str, Option<Environment>, Option<ProfileOrigin>)> = report
            .metadata
            .iter()
            .map(|(id, m)| (id.as_str(), m.tags.as_str(), m.environment, m.origin))
            .collect();
        assert_eq!(
            said,
            [
                (
                    "new-1",
                    "web",
                    Some(Environment::Lab),
                    Some(ProfileOrigin::MobaXterm)
                ),
                (
                    "new-2",
                    "",
                    Some(Environment::Lab),
                    Some(ProfileOrigin::MobaXterm)
                ),
            ]
        );
    }
}
