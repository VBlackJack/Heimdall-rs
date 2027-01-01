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

//! Domain model shared by every Heimdall crate: server profiles, settings, paths and the
//! credential vault.

// The test data folder is for the tests of a debug build: a release build cannot have it.
#[cfg(all(feature = "test-data-dir", not(debug_assertions)))]
compile_error!("the test-data-dir feature is for test builds only, never a release build");

pub mod agent_key;
pub mod cast;
mod cast_redact;
pub mod code_page;
pub mod connection_history;
pub mod credential_lookup;
pub mod credential_provider;
pub mod credentials;
pub mod export;
pub mod external_tools;
pub mod files_state;
pub mod folder;
pub mod folder_acl;
pub mod folder_defaults;
pub mod gateway_parents;
pub mod import;
pub mod instance;
pub mod invisible;
pub mod last_good_copy;
pub mod local_forward;
pub mod lockout;
pub mod log_scrub;
pub mod macros;
pub mod metadata;
pub mod paths;
pub mod pin;
pub mod post_connect;
pub mod powershell;
pub mod profile;
pub mod proxy;
pub mod recovery_file;
pub mod redaction;
pub mod scheduled;
pub mod session_snapshot;
mod set_aside;
pub mod settings;
pub mod shared_passwords;
pub mod shared_sessions;
pub mod split_layouts;
pub mod ssh_policy;
pub mod store;
pub mod terminal_highlight;
pub mod tool_packs;
pub mod tools;
pub mod tunnel_preset;
pub mod utc;
pub mod web;
pub mod window_state;
pub mod winrm;
pub mod winrm_diagnostic;
