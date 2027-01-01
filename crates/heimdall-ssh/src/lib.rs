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

//! SSH sessions, tunnels and jump hosts.
//!
//! [`connect`] opens an interactive shell to an [`SshProfile`](heimdall_core::profile::SshProfile).
//! It never asks a human anything during the key exchange: an unknown host key ends the
//! attempt with [`ConnectError::UnknownHostKey`], the caller asks the user, records the key
//! with [`KnownHosts::learn`], and connects again. Questions asked during authentication go
//! through a [`Prompter`], raced against cancellation and a deadline.

mod agent;
mod agent_keys;
mod auth;
mod certificate;
mod client;
mod connection;
mod diagnose;
mod error;
mod forward;
mod host_certificate;
mod host_key_details;
mod host_pattern;
mod host_policy;
pub mod kex_probe;
mod key_file;
mod key_proof;
mod known_hosts;
mod known_hosts_export;
pub mod known_hosts_import;
pub mod local_forward;
mod negotiated;
mod options;
mod password_prompt;
mod pins;
mod prompter;
pub mod rsa_probe;
mod run_trust;
mod secret;
mod session;
pub mod socks;
mod startup_gate;
pub mod tool_route;
mod trust_files;
mod x11;
mod xauthority;

pub use agent::{AgentKey, AgentSurvey, probe as probe_agents, survey as survey_agents};
pub use agent_keys::{
    AgentOpError, LoadedAgent, LoadedKey, clear as clear_agent, list_loaded, remove_key,
};
pub use certificate::{
    Assessment as CertificateAssessment, EXPIRING_SOON_DAYS as CERTIFICATE_EXPIRING_SOON_DAYS,
    FileProblem as CertificateFileProblem, Inspection as CertificateInspection,
    SECONDS_PER_DAY as CERTIFICATE_SECONDS_PER_DAY, Status as CertificateStatus,
    assess as assess_certificate, expiry as certificate_expiry, inspect as inspect_certificate,
};
pub use client::{
    Routed, at_gateway, connect, establish, establish_via, establish_via_keeping_gateway,
    trusted_host_key, trusted_host_key_via,
};
pub use connection::{
    ChannelBytes, ChosenKeyFailure, ChosenKeyUnused, CommandEnd, Connection, OUTPUT_LIMIT,
    SubsystemStream, Tunnel, WeakConnection,
};
pub use diagnose::{HopSecrets, Outcome, Step, StepOf, diagnose_route, has_trusted_key};
pub use error::{
    AuthMethod, ConnectError, PolicyAlgorithm, ProxyFailure, is_too_many_auth_message,
};
pub use forward::RemoteForward;
pub use host_certificate::CertificateProblem as HostCertificateProblem;
pub use host_key_details::{HostKeyDetails, HostKeySource, LAST_SEEN_RESOLUTION};
pub use host_policy::{
    FileRule, FileRules, HostPolicy, HostRules, MAX_FILE_RULES, PolicyEntry, PolicySnapshot,
    RevocationMerge, RuleKind, RuleStatus, RulesImported, UNREAD_LINES_KEPT, UnreadRevocations,
    is_broad,
};
pub use key_file::{KeyFile, KeyFileError, KeyFormat};
pub use key_proof::{
    OldKeyAnswer, Proof, ProofError, StayingKey, prove_again, prove_key, public_key,
};
pub use known_hosts::{
    KnownHostEntry, KnownHosts, KnownHostsError, Verdict, fingerprint, validate_host, verdict,
};
pub use known_hosts_export::KnownHostsExport;
pub use negotiated::Negotiated;
pub use options::{AgentSource, ConnectOptions, TerminalSize};
pub use password_prompt::asks_for_the_account_password;
pub use pins::{Carried, PinVerdict, Pins, carry_over, is_fingerprint, pin_verdict};
pub use prompter::{
    KeyboardInteractivePrompt, KeyboardInteractiveQuestion, PassphraseQuestion, PasswordQuestion,
    Prompter, SecurityKeyTouch, UsernameQuestion,
};
pub use run_trust::RunTrust;
pub use russh::keys::{Algorithm, PublicKey};
pub use secret::Secret;
pub use session::{SessionClosed, SessionEvent, SessionInput, ShellSession};
pub use startup_gate::{GateRelease, StartupGate};
pub use x11::X11Display;
