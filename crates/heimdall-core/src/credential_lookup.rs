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

//! What a password manager lookup of an imported session sends, and where its answer goes.
//! An import cannot approve itself: such a session waits for the user to allow it.

use std::fmt;

use crate::profile::ProfileId;

/// The values of a session's lookup, as the user allows them.
#[derive(Clone, PartialEq, Eq)]
pub struct LookupTarget {
    /// The entry asked for.
    pub title: String,
    /// The host the password is sent to.
    pub host: String,
    /// Its port.
    pub port: u16,
    /// The account, with its domain when there is one.
    pub user: Option<String>,
    /// The gateway on the way.
    pub gateway: Option<ProfileId>,
}

// No host, user or name in a log.
impl fmt::Debug for LookupTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LookupTarget")
            .field("port", &self.port)
            .finish_non_exhaustive()
    }
}

/// Sessions about to be written by an import, each as it was before: its lookup and whether
/// it waited.
#[derive(Debug)]
pub struct LookupsBefore(pub(crate) Vec<(ProfileId, Option<(LookupTarget, bool)>)>);
