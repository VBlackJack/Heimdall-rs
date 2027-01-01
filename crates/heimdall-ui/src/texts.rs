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

//! Localised sentences for the values the application core reports.
//!
//! Every user-facing sentence comes from a Fluent key; the `Display` text of an error is
//! never shown on its own, only as the technical detail inside a localised sentence.

use heimdall_app::citrix::CitrixRefusal;
use heimdall_app::files::FilesError;
use heimdall_app::profile_draft::DraftError;
use heimdall_app::{
    CertificateProblem, KeyProblem, NetworkFailure, ProxyReason, StepStatus, UiError, server_text,
};
use heimdall_core::import::csharp::{Dropped, LegacyElevation, SkipReason};
use heimdall_core::import::trust::{KeptSetting, PathField, TrustSwitch};
use heimdall_core::profile::{FIXED_HEIGHT_MAX, FIXED_SIDE_MIN, FIXED_WIDTH_MAX, display_address};
use heimdall_core::scheduled::{FailureKind, RefusalKind};
use heimdall_core::settings::{RDP_RESIZE_ENABLE_DELAY_MAX_MS, RDP_RESIZE_ENABLE_DELAY_MIN_MS};
use heimdall_core::ssh_policy::{Refusal as PolicyRefusal, Unusable};
use heimdall_core::store::RouteError;
use heimdall_files::{LocalNameError, Refusal};
use heimdall_rdp::{Ending, Refusal as RdpRefusal};
use heimdall_ssh::PolicyAlgorithm;
use heimdall_ssh::{AuthMethod, HostCertificateProblem};
use heimdall_tls::ValidationIssue;

use i18n_embed::fluent::FluentLanguageLoader;

use crate::i18n::{LOADER, fl};

/// Bytes in a kibibyte.
const KIB: f64 = 1024.0;

/// Separator between the items of an inline list.
const LIST_SEPARATOR: &str = ", ";

/// Why no host certificate of the server was trusted, as one sentence of the host key
/// question or error: said every time a certification authority is named for the server and
/// no valid certificate came.
#[must_use]
pub fn host_certificate_note(problem: HostCertificateProblem) -> String {
    let reason = match problem {
        HostCertificateProblem::NotPresented => fl!("ui-hostcert-reason-not-presented"),
        HostCertificateProblem::UnknownAuthority => fl!("ui-hostcert-reason-unknown-authority"),
        HostCertificateProblem::NotAHostCertificate => fl!("ui-hostcert-reason-not-host"),
        HostCertificateProblem::CriticalOptions => fl!("ui-hostcert-reason-critical-options"),
        HostCertificateProblem::WeakSignature => fl!("ui-hostcert-reason-weak-signature"),
        HostCertificateProblem::BadSignature => fl!("ui-hostcert-reason-bad-signature"),
        HostCertificateProblem::NotYetValid => fl!("ui-hostcert-reason-not-yet-valid"),
        HostCertificateProblem::Expired => fl!("ui-hostcert-reason-expired"),
        HostCertificateProblem::NoPrincipals => fl!("ui-hostcert-reason-no-principals"),
        HostCertificateProblem::PrincipalMismatch => {
            fl!("ui-hostcert-reason-principal-mismatch")
        }
        HostCertificateProblem::KeyNotOffered => fl!("ui-hostcert-reason-key-not-offered"),
    };
    fl!("ui-hostcert-reason", reason = reason)
}

/// `text`, followed by the reason no host certificate was trusted when there is one.
fn with_host_certificate(text: String, certificate: Option<HostCertificateProblem>) -> String {
    match certificate {
        Some(problem) => format!("{text} {}", host_certificate_note(problem)),
        None => text,
    }
}

/// Why an RDP server refused a logon, as the C# says it: a warning when the account is the
/// user's to fix, an error otherwise.
#[must_use]
pub fn rdp_refusal(refusal: RdpRefusal) -> String {
    let reason = match refusal {
        RdpRefusal::BadCredentials => fl!("ui-rdp-reason-bad-credentials"),
        RdpRefusal::PasswordExpired => fl!("ui-rdp-reason-password-expired"),
        RdpRefusal::AccountLockedOut => fl!("ui-rdp-reason-account-locked-out"),
        RdpRefusal::AccountDisabled => fl!("ui-rdp-reason-account-disabled"),
        RdpRefusal::AccountExpired => fl!("ui-rdp-reason-account-expired"),
        RdpRefusal::TimeOfDayRestriction => fl!("ui-rdp-reason-time-of-day"),
        RdpRefusal::NoAuthenticationAuthority => fl!("ui-rdp-reason-no-authority"),
        RdpRefusal::ClockSkew => fl!("ui-rdp-reason-clock-skew"),
        RdpRefusal::SecurityError => fl!("ui-rdp-reason-security-error"),
    };
    with_severity(Severity::of_account(refusal.is_account_issue()), &reason)
}

/// Why an RDP server ended a session, as the C# says it. Nothing for a logoff: the C# says
/// nothing of the session the user ended.
#[must_use]
pub fn rdp_ending(ending: &Ending) -> Option<String> {
    let reason = match ending {
        Ending::Logoff => return None,
        Ending::AdminDisconnect => fl!("ui-rdp-reason-admin-disconnect"),
        Ending::BadCredentials => fl!("ui-rdp-reason-bad-credentials"),
        Ending::License => fl!("ui-rdp-reason-license"),
        Ending::Other(words) => {
            return Some(fl!("ui-session-closed-reason", reason = words.as_str()));
        }
    };
    Some(with_severity(
        Severity::of_account(ending.is_account_issue()),
        &reason,
    ))
}

/// The failure code an RDP server sends when it requires Network Level Authentication with
/// `CredSSP` (MS-RDPBCGR `HYBRID_REQUIRED_BY_SERVER`).
const HYBRID_REQUIRED_BY_SERVER: u32 = 5;

/// What a failure of an RDP connection is, as the C# `RdpDisconnect*` text of its cause says
/// it, after its severity word; `None` when the C# has no text of its own for the cause, and
/// [`error`] says it.
///
/// Each cause is the one of the C# code named: a refused connection is `SocketConnectFailed`
/// (516), a name not resolved `DnsLookupFailed` (260), a connection that timed out
/// `ConnectionTimeout` (264), one reset or lost `SocketClosed` (2308), a phase over its limit
/// the C# connect watchdog's `ConnectTimeout`, a server requiring `CredSSP`
/// `NlaNotSupported` (2825), a gateway that could not reach the server
/// `GatewayTargetUnreachable`.
/// The fixed sentence of a refused outbound proxy: never a word of the proxy's own.
fn proxy_reason_text(reason: ProxyReason) -> String {
    match reason {
        ProxyReason::Incomplete => fl!("ui-error-proxy-incomplete"),
        ProxyReason::Unreachable => fl!("ui-error-proxy-unreachable"),
        ProxyReason::Timeout => fl!("ui-error-proxy-timeout"),
        ProxyReason::Closed => fl!("ui-error-proxy-closed"),
        ProxyReason::BadAnswer => fl!("ui-error-proxy-bad-answer"),
        ProxyReason::AuthRequired => fl!("ui-error-proxy-auth-required"),
        ProxyReason::AuthRefused => fl!("ui-error-proxy-auth-refused"),
        ProxyReason::NoMethod => fl!("ui-error-proxy-no-method"),
        ProxyReason::Refused => fl!("ui-error-proxy-refused"),
        ProxyReason::NotAllowed => fl!("ui-error-proxy-not-allowed"),
        ProxyReason::TargetUnreachable => fl!("ui-error-proxy-target-unreachable"),
        ProxyReason::TargetRefused => fl!("ui-error-proxy-target-refused"),
        ProxyReason::HttpStatus(code) => fl!("ui-error-proxy-http-status", code = code.to_string()),
        ProxyReason::Unsendable => fl!("ui-error-proxy-unsendable"),
        ProxyReason::TargetLookup => fl!("ui-error-proxy-target-lookup"),
    }
}

#[must_use]
pub fn rdp_error(error: &UiError) -> Option<String> {
    let (severity, reason) = match error {
        UiError::Network { failure, .. } => (
            Severity::Notice,
            match failure {
                NetworkFailure::Refused => fl!("ui-rdp-reason-socket-connect-failed"),
                NetworkFailure::NotResolved => fl!("ui-rdp-reason-dns-lookup-failed"),
                NetworkFailure::TimedOut => fl!("ui-rdp-reason-connection-timeout"),
                NetworkFailure::Reset => fl!("ui-rdp-reason-socket-closed"),
                NetworkFailure::Unreachable | NetworkFailure::Other => return None,
            },
        ),
        UiError::ConnectionLost => (Severity::Notice, fl!("ui-rdp-reason-socket-closed")),
        UiError::Timeout => (Severity::Notice, fl!("ui-rdp-reason-connect-timeout")),
        UiError::SecurityRefused {
            code: Some(HYBRID_REQUIRED_BY_SERVER),
            ..
        } => (Severity::Error, fl!("ui-rdp-reason-nla-not-supported")),
        UiError::JumpRefused { host, port } => (
            Severity::Notice,
            fl!(
                "ui-rdp-reason-gateway-target-unreachable",
                target = display_address(&server_text(host), *port)
            ),
        ),
        _ => return None,
    };
    Some(with_severity(severity, &reason))
}

/// The C# severity word of an RDP failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Severity {
    /// A cause that may pass by itself: the network.
    Notice,
    /// The account, the user's to fix.
    Warning,
    /// Anything else.
    Error,
}

impl Severity {
    /// A warning for the account, an error otherwise.
    fn of_account(account: bool) -> Self {
        if account { Self::Warning } else { Self::Error }
    }
}

/// `reason` after the C# severity word.
fn with_severity(severity: Severity, reason: &str) -> String {
    let severity = match severity {
        Severity::Notice => fl!("ui-rdp-severity-notice"),
        Severity::Warning => fl!("ui-rdp-severity-warning"),
        Severity::Error => fl!("ui-rdp-severity-error"),
    };
    fl!(
        "ui-rdp-reason-with-severity",
        severity = severity,
        reason = reason
    )
}

/// The name of the keys of the session bar's "Send keys" menu.
#[must_use]
pub fn special_keys(keys: heimdall_app::SpecialKeys) -> String {
    use heimdall_app::SpecialKeys;
    match keys {
        SpecialKeys::CtrlAltDel => fl!("ui-desktop-keys-ctrl-alt-del"),
        SpecialKeys::Windows => fl!("ui-desktop-keys-windows"),
        SpecialKeys::AltTab => fl!("ui-desktop-keys-alt-tab"),
        SpecialKeys::CtrlEsc => fl!("ui-desktop-keys-ctrl-esc"),
        SpecialKeys::Escape => fl!("ui-desktop-keys-escape"),
        SpecialKeys::PrintScreen => fl!("ui-desktop-keys-print-screen"),
        SpecialKeys::F11 => fl!("ui-desktop-keys-f11"),
        SpecialKeys::WinL => fl!("ui-desktop-keys-win-l"),
        SpecialKeys::WinD => fl!("ui-desktop-keys-win-d"),
        SpecialKeys::WinE => fl!("ui-desktop-keys-win-e"),
    }
}

/// The name of a VNC quality, as the C# toolbar's menu names it.
#[must_use]
pub fn vnc_quality(quality: heimdall_app::VncQuality) -> String {
    use heimdall_app::VncQuality;
    match quality {
        VncQuality::Best => fl!("ui-session-vnc-quality-best"),
        VncQuality::Balanced => fl!("ui-session-vnc-quality-balanced"),
        VncQuality::Performance => fl!("ui-session-vnc-quality-performance"),
        VncQuality::LowBandwidth => fl!("ui-session-vnc-quality-low-bandwidth"),
    }
}

/// What a `WinRM` session's first output said went wrong, as the C# says it.
#[must_use]
pub fn winrm_diagnostic(found: heimdall_core::winrm_diagnostic::Diagnostic) -> String {
    use heimdall_core::winrm_diagnostic::Diagnostic;
    match found {
        Diagnostic::NtlmLoopback => fl!("ui-winrm-diagnostic-ntlm-loopback"),
        Diagnostic::WsmanInvalidResponse => fl!("ui-winrm-diagnostic-wsman-invalid"),
        Diagnostic::LogonFailed => fl!("ui-winrm-diagnostic-logon-failed"),
        Diagnostic::AccessDenied => fl!("ui-winrm-diagnostic-access-denied"),
        Diagnostic::TrustedHosts => fl!("ui-winrm-diagnostic-trusted-hosts"),
        Diagnostic::KerberosPrincipal => fl!("ui-winrm-diagnostic-kerberos-principal"),
        Diagnostic::SessionNotEntered => fl!("ui-winrm-diagnostic-session-not-entered"),
    }
}

/// Agent identities said offered when a disconnect names none.
const NO_AGENT_KEYS: usize = 0;

/// The sentence for a server that closed the connection for too many failures after
/// `agent_keys` agent keys were offered.
fn too_many_auth(agent_keys: usize) -> String {
    if agent_keys == NO_AGENT_KEYS {
        fl!("ui-error-too-many-auth")
    } else {
        fl!("ui-error-too-many-auth-agent", count = agent_keys)
    }
}

/// What the SSH agents offered a gateway that refused, as the C# says it after the refusal.
fn agent_context(count: usize) -> String {
    match count {
        0 => fl!("ui-error-auth-agent-none"),
        1 => fl!("ui-error-auth-agent-one"),
        _ => fl!("ui-error-auth-agent-many", count = count),
    }
}

/// The sentence explaining `error`.
#[must_use]
#[expect(clippy::too_many_lines, reason = "one arm per error the user can meet")]
pub fn error(error: &UiError) -> String {
    match error {
        UiError::InvalidHost => fl!("ui-error-invalid-host"),
        UiError::InvalidUsername => fl!("ui-error-invalid-username"),
        UiError::WinRmHttpsThroughGateway => fl!("ui-error-winrm-https-gateway"),
        UiError::RdpServerNotAuthenticated => fl!("ui-error-rdp-server-not-authenticated"),
        UiError::NeedsRdGateway(gateway) => {
            fl!("ui-error-rd-gateway", gateway = server_text(gateway))
        }
        UiError::CredentialGuardRequired => fl!("ui-error-credential-guard-required"),
        UiError::WinRmHostUnresolved { host } => {
            fl!("ui-error-winrm-unresolved", host = host.as_str())
        }
        UiError::WinRmUnreachable { host, port } => {
            fl!(
                "ui-error-winrm-unreachable",
                host = host.as_str(),
                port = (*port)
            )
        }
        UiError::WinRmTlsFailed {
            host,
            port,
            check_skipped: false,
        } => fl!(
            "ui-error-winrm-tls-failed",
            host = host.as_str(),
            port = (*port)
        ),
        // Nothing was checked: the port most likely speaks no TLS, as the C# says it.
        UiError::WinRmTlsFailed {
            host,
            port,
            check_skipped: true,
        } => fl!(
            "ui-error-winrm-tls-no-verify",
            host = host.as_str(),
            port = (*port)
        ),
        UiError::Network { failure, detail } => match failure {
            NetworkFailure::Refused => fl!("ui-error-network-refused"),
            NetworkFailure::Reset => fl!("ui-error-network-reset"),
            NetworkFailure::TimedOut => fl!("ui-error-network-timed-out"),
            NetworkFailure::Unreachable | NetworkFailure::NotResolved => {
                fl!("ui-error-network-unreachable")
            }
            NetworkFailure::Other => fl!("ui-error-network", detail = server_text(detail)),
        },
        UiError::Timeout => fl!("ui-error-timeout"),
        UiError::LocalPortUnavailable { port } => {
            fl!("ui-error-local-port-unavailable", port = (*port))
        }
        UiError::RdpRefused { refusal, .. } => rdp_refusal(*refusal),
        UiError::RdpEnded { ending, .. } => {
            rdp_ending(ending).unwrap_or_else(|| fl!("ui-rdp-session-closed"))
        }
        UiError::RdpProtocol { detail } => {
            fl!("ui-error-rdp-protocol", detail = server_text(detail))
        }
        UiError::VncProtocol { detail } => {
            fl!("ui-error-vnc-protocol", detail = server_text(detail))
        }
        UiError::VncSecurityRefused { offered } => {
            fl!(
                "ui-error-vnc-security-refused",
                offered = server_text(offered)
            )
        }
        UiError::VncTlsRequired { offered } => {
            fl!("ui-error-vnc-tls-required", offered = server_text(offered))
        }
        UiError::VncTlsRequiredByProfile { offered } => {
            fl!(
                "ui-error-vnc-tls-required-by-profile",
                offered = server_text(offered)
            )
        }
        UiError::SecurityRefused { detail, .. } => {
            fl!("ui-error-security-refused", detail = server_text(detail))
        }
        UiError::LocalShell { detail } => {
            fl!("ui-error-local-shell", detail = server_text(detail))
        }
        UiError::HostKeyChanged {
            target: None,
            recorded,
            offered,
            certificate,
        } => with_host_certificate(
            fl!(
                "ui-error-hostkey-changed",
                recorded = recorded.as_str(),
                offered = offered.as_str()
            ),
            *certificate,
        ),
        UiError::HostKeyChanged {
            target: Some(target),
            recorded,
            offered,
            certificate,
        } => with_host_certificate(
            fl!(
                "ui-error-hostkey-changed-at",
                target = server_text(&target.to_string()),
                recorded = recorded.as_str(),
                offered = offered.as_str()
            ),
            *certificate,
        ),
        UiError::Route(RouteError::MissingGateway(id)) => {
            fl!("ui-error-gateway-missing", id = server_text(id.as_str()))
        }
        UiError::Route(RouteError::Loop(id)) => {
            fl!("ui-error-gateway-loop", id = server_text(id.as_str()))
        }
        // The C# `ErrorSshChainDepthExceeded`, which names no gateway.
        UiError::Route(RouteError::TooDeep(_)) => fl!("ui-error-gateway-too-deep"),
        UiError::PinnedCertificateInvalid {
            target,
            fingerprint,
            issue,
            not_after,
        } => fl!(
            "ui-error-pinned-certificate-invalid",
            target = server_text(target),
            issue = validation_issue(*issue),
            until = crate::files_view::modified_text(*not_after),
            fingerprint = fingerprint.as_str()
        ),
        UiError::HostKeyAlgorithmMismatch {
            recorded,
            certificate,
        } => with_host_certificate(
            fl!(
                "ui-error-hostkey-algorithm",
                recorded = recorded.join(LIST_SEPARATOR)
            ),
            *certificate,
        ),
        UiError::HostKeyRevoked {
            target,
            fingerprint,
        } => fl!(
            "ui-error-hostkey-revoked",
            target = server_text(&target.to_string()),
            fingerprint = fingerprint.as_str()
        ),
        UiError::KnownHosts { detail } => fl!("ui-error-known-hosts", detail = server_text(detail)),
        // Not cut: the path of this computer may be long, and the line comes after it.
        UiError::TrustRules { detail } => {
            fl!("ui-error-trust-rules", detail = detail.as_str())
        }
        UiError::KeyFile { problem, path } => key_problem(problem, path),
        UiError::CertificateFile { problem, path } => certificate_problem(problem, path),
        UiError::AuthenticationFailed {
            tried,
            agent_keys,
            certificates,
        } => {
            let refused = if tried.is_empty() {
                fl!("ui-error-auth-failed-none")
            } else {
                fl!(
                    "ui-error-auth-failed",
                    methods = tried
                        .iter()
                        .copied()
                        .map(auth_method)
                        .collect::<Vec<_>>()
                        .join(LIST_SEPARATOR)
                )
            };
            let refused = match agent_keys {
                None => refused,
                Some(count) => fl!(
                    "ui-error-auth-with-agent",
                    refused = refused,
                    agent = agent_context(*count)
                ),
            };
            if certificates.is_empty() {
                refused
            } else {
                fl!(
                    "ui-error-auth-with-certificates",
                    refused = refused,
                    certificates = crate::certificate_view::notes_text(certificates)
                )
            }
        }
        UiError::Disconnected {
            server_message: Some(message),
        }
        | UiError::AuthDisconnected {
            server_message: Some(message),
        } if !server_text(message).is_empty() => fl!(
            "ui-error-disconnected-message",
            message = server_text(message)
        ),
        UiError::Disconnected { .. } | UiError::AuthDisconnected { .. } => {
            fl!("ui-error-disconnected")
        }
        UiError::TooManyAuthFailures {
            agent_keys,
            gateway,
        } => {
            let said = too_many_auth(*agent_keys);
            if *gateway {
                fl!("ui-error-too-many-auth-at-gateway", reason = said)
            } else {
                said
            }
        }
        UiError::AgentKeyNotLoaded {
            fingerprint,
            gateway,
        } => {
            let said = fl!(
                "ui-error-agent-key-not-loaded",
                fingerprint = server_text(fingerprint)
            );
            if *gateway {
                fl!("ui-error-agent-key-not-loaded-at-gateway", reason = said)
            } else {
                said
            }
        }
        UiError::ConnectionLost => fl!("ui-error-connection-lost"),
        UiError::Cancelled => fl!("ui-error-cancelled"),
        UiError::CertificateRefused => fl!("ui-rdp-certificate-refused"),
        UiError::PromptTimedOut => fl!("ui-error-prompt-timeout"),
        UiError::AgentSignTimedOut { security_key: true } => {
            fl!("ui-error-security-key-timeout")
        }
        UiError::AgentSignTimedOut {
            security_key: false,
        } => fl!("ui-error-agent-sign-timeout"),
        UiError::PtyRefused => fl!("ui-error-pty-refused"),
        UiError::CryptoPolicyRefused {
            host,
            port,
            kind,
            offered,
        } => fl!(
            "ui-error-ssh-policy-refused",
            target = display_address(&server_text(host), *port),
            kind = policy_algorithm(*kind),
            offered = server_text(&offered.join(", "))
        ),
        UiError::CryptoPolicyUnusable { reason } => policy_refusal(*reason),
        UiError::CryptoPolicyHopUnusable { host, port, reason } => fl!(
            "ui-error-ssh-policy-hop",
            target = display_address(&server_text(host), *port),
            reason = policy_refusal(*reason)
        ),
        UiError::ShellRefused => fl!("ui-error-shell-refused"),
        UiError::JumpRefused { host, port } => fl!(
            "ui-error-jump-refused",
            target = display_address(&server_text(host), *port)
        ),
        UiError::OutboundProxy(reason) => proxy_reason_text(*reason),
        UiError::ProxyPort { port, detail } => {
            fl!(
                "ui-error-proxy-port",
                port = port.to_string(),
                detail = detail.as_str()
            )
        }
        UiError::RemoteForwardRefused { port } => {
            fl!("ui-error-remote-forward", port = port.to_string())
        }
        UiError::SubsystemRefused { name } => {
            fl!("ui-error-subsystem-refused", name = server_text(name))
        }
        UiError::Protocol { detail } => fl!("ui-error-protocol", detail = server_text(detail)),
    }
}

fn certificate_problem(problem: &CertificateProblem, path: &str) -> String {
    match problem {
        CertificateProblem::NotAbsolute => fl!("ui-error-certificate-not-absolute", path = path),
        CertificateProblem::NotFound => fl!("ui-error-certificate-not-found", path = path),
        CertificateProblem::NotRegularFile => {
            fl!("ui-error-certificate-not-regular-file", path = path)
        }
        CertificateProblem::Unreadable => fl!("ui-error-certificate-unreadable", path = path),
        CertificateProblem::TooLarge => fl!("ui-error-certificate-too-large", path = path),
        CertificateProblem::NotACertificate => {
            fl!("ui-error-certificate-not-a-certificate", path = path)
        }
        CertificateProblem::KeyMismatch => fl!("ui-error-certificate-key-mismatch", path = path),
    }
}

fn key_problem(problem: &KeyProblem, path: &str) -> String {
    match problem {
        KeyProblem::NotFound => fl!("ui-error-key-not-found", path = path),
        KeyProblem::NotAbsolute => fl!("ui-error-key-not-absolute", path = path),
        KeyProblem::Unreadable => fl!("ui-error-key-unreadable", path = path),
        KeyProblem::UnknownFormat => fl!("ui-error-key-unknown-format", path = path),
        KeyProblem::NeedsPassphrase => fl!("ui-error-key-needs-passphrase", path = path),
        KeyProblem::WrongPassphrase => fl!("ui-error-key-wrong-passphrase", path = path),
        KeyProblem::Invalid => fl!("ui-error-key-invalid", path = path),
        KeyProblem::SecurityKey => fl!("ui-error-key-security-key", path = path),
    }
}

/// What the connecting card says while a security key waits for a touch, to sign in to
/// `host` on `port`.
#[must_use]
pub fn security_key_touch(host: &str, port: u16) -> String {
    fl!(
        "ui-connect-security-key-touch",
        target = display_address(&server_text(host), port)
    )
}

/// The name of an authentication method.
#[must_use]
pub fn auth_method(method: AuthMethod) -> String {
    match method {
        AuthMethod::Agent => fl!("ui-auth-method-agent"),
        AuthMethod::KeyFile => fl!("ui-auth-method-key-file"),
        AuthMethod::KeyboardInteractive => fl!("ui-auth-method-keyboard-interactive"),
        AuthMethod::Password => fl!("ui-auth-method-password"),
    }
}

/// What became of a scheduled connection's last run, for its row.
#[must_use]
pub fn scheduled_outcome(task: &heimdall_core::scheduled::ScheduledTask) -> String {
    use heimdall_core::scheduled::Outcome;
    let Some(outcome) = task.last_outcome else {
        return String::new();
    };
    let said = match outcome {
        Outcome::Ran => fl!("ui-scheduled-outcome-ran"),
        Outcome::Missed => fl!("ui-scheduled-outcome-missed"),
        Outcome::Deferred => fl!("ui-scheduled-outcome-deferred"),
        Outcome::Failed(failure) => scheduled_failure(failure, &task.server_name),
        Outcome::Refused(refusal) => scheduled_refusal(refusal),
    };
    if task.suspended() {
        fl!(
            "ui-scheduled-outcome-suspended",
            count = task.failures,
            reason = said
        )
    } else {
        said
    }
}

/// Why a schedule never opens a profile.
#[must_use]
pub fn scheduled_refusal(refusal: RefusalKind) -> String {
    match refusal {
        RefusalKind::LocalProgram => fl!("ui-scheduled-refusal-local-program"),
        RefusalKind::ExternalClient => fl!("ui-scheduled-refusal-external-client"),
        RefusalKind::RdGateway => fl!("ui-scheduled-refusal-rd-gateway"),
        RefusalKind::Citrix => fl!("ui-scheduled-refusal-citrix"),
        RefusalKind::WebConsole => fl!("ui-scheduled-refusal-web"),
        RefusalKind::ToolEntry => fl!("ui-scheduled-refusal-tool"),
        RefusalKind::WinRmNoAccount => fl!("ui-scheduled-refusal-winrm-no-account"),
        RefusalKind::WinRmPasswordNotStored => fl!("ui-scheduled-refusal-winrm-password"),
        RefusalKind::X11Forwarding => fl!("ui-scheduled-refusal-x11"),
        RefusalKind::StepsNotApproved => fl!("ui-scheduled-refusal-steps"),
        RefusalKind::RemoteForwardNotApproved => fl!("ui-scheduled-refusal-remote-forward"),
        RefusalKind::FilesBrowserOff => fl!("ui-scheduled-refusal-files-browser"),
    }
}

/// Why a scheduled connection did not open the profile named `name`.
#[must_use]
pub fn scheduled_failure(failure: FailureKind, name: &str) -> String {
    let name = server_text(name);
    match failure {
        FailureKind::ProfileNotFound | FailureKind::NameNotFound => {
            fl!("ui-scheduled-failure-not-found", name = name)
        }
        FailureKind::NameAmbiguous => fl!("ui-scheduled-failure-name-ambiguous", name = name),
        FailureKind::CredentialUnavailable => {
            fl!("ui-scheduled-failure-credential-unavailable", name = name)
        }
        FailureKind::VerificationRequired => {
            fl!("ui-scheduled-failure-verification-required", name = name)
        }
        FailureKind::ConfirmationRequired => {
            fl!("ui-scheduled-failure-confirmation-required", name = name)
        }
        FailureKind::SessionLimit => fl!("ui-scheduled-failure-session-limit"),
        FailureKind::ConnectionFailed => fl!("ui-scheduled-failure-connection-failed", name = name),
    }
}

/// A switch an import turned off on a profile, named.
#[must_use]
pub fn trust_switch(switch: TrustSwitch) -> String {
    match switch {
        TrustSwitch::AgentForwarding => fl!("ui-import-trust-agent"),
        TrustSwitch::X11Forwarding => fl!("ui-import-trust-x11"),
        TrustSwitch::SessionLogging => fl!("ui-import-trust-session-logging"),
        TrustSwitch::Drives => fl!("ui-import-trust-drives"),
        TrustSwitch::Usb => fl!("ui-import-trust-usb"),
        TrustSwitch::Webcam => fl!("ui-import-trust-webcam"),
        TrustSwitch::ComPorts => fl!("ui-import-trust-com-ports"),
    }
}

/// The switches an import turned off, named and joined: one line's worth.
#[must_use]
pub fn trust_switches(switches: &[TrustSwitch]) -> String {
    switches
        .iter()
        .map(|switch| trust_switch(*switch))
        .collect::<Vec<_>>()
        .join(&fl!("ui-dialog-import-dropped-separator"))
}

/// The settings a replaced profile keeps as saved here, named and joined.
#[must_use]
pub fn kept_settings(settings: &[KeptSetting]) -> String {
    settings
        .iter()
        .map(|setting| match setting {
            KeptSetting::SessionLogging => fl!("ui-import-kept-session-logging"),
            KeptSetting::Nla => fl!("ui-import-kept-nla"),
            KeptSetting::StrictServerAuthentication => fl!("ui-import-kept-strict-server-auth"),
            KeptSetting::VncEncryption => fl!("ui-import-kept-vnc-tls"),
            KeptSetting::VncPassword => fl!("ui-import-kept-vnc-password"),
        })
        .collect::<Vec<_>>()
        .join(&fl!("ui-dialog-import-dropped-separator"))
}

/// The path of an imported profile an import cleared, named.
#[must_use]
pub fn path_field(field: PathField) -> String {
    match field {
        PathField::SshKey => fl!("ui-import-path-ssh-key"),
        PathField::SshCertificate => fl!("ui-import-path-ssh-certificate"),
        PathField::GatewayKey => fl!("ui-import-path-gateway-key"),
        PathField::GatewayCertificate => fl!("ui-import-path-gateway-certificate"),
        PathField::IcaFile => fl!("ui-import-path-ica-file"),
        PathField::FolderKey => fl!("ui-import-path-folder-key"),
    }
}

/// A setting an imported profile or gateway came without.
#[must_use]
pub fn dropped_setting(dropped: Dropped) -> String {
    match dropped {
        Dropped::ExternalClient => fl!("ui-import-dropped-external-client"),
        Dropped::RdGateway => fl!("ui-import-dropped-rd-gateway"),
        Dropped::X11Forwarding => fl!("ui-import-dropped-x11"),
        Dropped::RdpPrinters => fl!("ui-import-dropped-rdp-printers"),
        Dropped::RdpComPorts => fl!("ui-import-dropped-rdp-com-ports"),
        Dropped::RdpSmartCards => fl!("ui-import-dropped-rdp-smart-cards"),
        Dropped::RdpWebcam => fl!("ui-import-dropped-rdp-webcam"),
        Dropped::RdpUsb => fl!("ui-import-dropped-rdp-usb"),
        Dropped::RdpMicrophone => fl!("ui-import-dropped-rdp-microphone"),
        Dropped::RdpMultiMonitor => fl!("ui-import-dropped-rdp-multi-monitor"),
        Dropped::RdpResizeDelayOutOfRange(ms) => {
            fl!("ui-import-dropped-rdp-resize-delay", ms = ms.to_string())
        }
        Dropped::CitrixCacheLaunch => fl!("ui-import-dropped-citrix-cache-launch"),
        Dropped::LocalPostConnect(count) => {
            fl!("ui-import-dropped-local-post-connect", count = count)
        }
        Dropped::CommandLibraryLinks(count) => {
            fl!("ui-import-dropped-command-library-links", count = count)
        }
        Dropped::Elevation(mode) => fl!(
            "ui-import-dropped-elevation",
            mode = match mode {
                LegacyElevation::Auto => fl!("ui-import-elevation-auto"),
                LegacyElevation::Gsudo => fl!("ui-import-elevation-gsudo"),
                LegacyElevation::Runas => fl!("ui-import-elevation-runas"),
                LegacyElevation::Unknown => fl!("ui-import-elevation-unknown"),
            }
        ),
        Dropped::ScheduledTime => fl!(
            "ui-import-dropped-scheduled-time",
            time = heimdall_core::scheduled::DEFAULT_TIME_OF_DAY
        ),
        Dropped::WebExternalProgram => fl!("ui-import-dropped-web-external-program"),
        Dropped::StrictCrypto => fl!("ui-import-dropped-strict-crypto"),
        Dropped::LegacyCrypto => fl!("ui-import-dropped-legacy-crypto"),
        Dropped::StartupCommand => fl!("ui-import-dropped-startup-command"),
        Dropped::SetEnv(count) => fl!("ui-import-dropped-set-env", count = count),
    }
}

/// Why a web console was not opened.
#[must_use]
pub fn web_refusal(refusal: &heimdall_app::web_console::WebRefusal) -> String {
    use heimdall_app::web_console::WebRefusal;
    match refusal {
        WebRefusal::InvalidAddress => fl!("ui-status-web-invalid-address"),
        WebRefusal::NotLoopback => fl!("ui-status-web-not-loopback"),
        WebRefusal::NotStarted(reason) => {
            fl!("ui-status-web-not-started", reason = server_text(reason))
        }
    }
}

/// Why a Citrix application was not launched, as the C# error says it.
#[must_use]
pub fn citrix_refusal(refusal: &CitrixRefusal) -> String {
    match refusal {
        CitrixRefusal::InvalidStoreFront => fl!("ui-status-citrix-invalid-storefront"),
        CitrixRefusal::StoreFrontCredentials => fl!("ui-status-citrix-storefront-credentials"),
        CitrixRefusal::InvalidIcaFile => fl!("ui-status-citrix-invalid-ica-file"),
        CitrixRefusal::NotConfigured => fl!("ui-status-citrix-not-configured"),
        CitrixRefusal::WorkspaceNotFound => fl!("ui-status-citrix-workspace-not-found"),
        CitrixRefusal::Failed => fl!("ui-status-citrix-launch-failed"),
        CitrixRefusal::NotStarted(reason) => {
            fl!("ui-status-citrix-not-started", reason = server_text(reason))
        }
        CitrixRefusal::CommandRejected => fl!("ui-status-citrix-command-rejected"),
        CitrixRefusal::VaultLocked => fl!("ui-status-citrix-vault-locked"),
    }
}

/// Why the system did not vouch for an FTPS server's certificate, as the C# prompt's
/// "Validation issue".
#[must_use]
pub fn validation_issue(issue: ValidationIssue) -> String {
    match issue {
        ValidationIssue::SelfSigned => fl!("ui-certificate-issue-self-signed"),
        ValidationIssue::UnknownIssuer => fl!("ui-certificate-issue-unknown-issuer"),
        ValidationIssue::Expired => fl!("ui-certificate-issue-expired"),
        ValidationIssue::NotYetValid => fl!("ui-certificate-issue-not-yet-valid"),
        ValidationIssue::NameMismatch => fl!("ui-certificate-issue-name-mismatch"),
        ValidationIssue::WrongPurpose => fl!("ui-certificate-issue-wrong-purpose"),
        ValidationIssue::Revoked => fl!("ui-certificate-issue-revoked"),
        ValidationIssue::NoSystemStore => fl!("ui-certificate-issue-no-system-store"),
        ValidationIssue::Other => fl!("ui-certificate-issue-other"),
    }
}

/// Why an imported profile was left out.
#[must_use]
pub fn skip_reason(reason: &SkipReason) -> String {
    match reason {
        // Heimdall opens web consoles itself: the way to have this one is said.
        SkipReason::NotSsh(kind)
            if kind.eq_ignore_ascii_case("http") || kind.eq_ignore_ascii_case("https") =>
        {
            fl!("ui-import-skip-web-console", kind = server_text(kind))
        }
        SkipReason::NotSsh(kind) => fl!("ui-import-skip-not-ssh", kind = server_text(kind)),
        SkipReason::MissingHost => fl!("ui-import-skip-missing-host"),
        SkipReason::InvalidHost(host) => {
            fl!("ui-import-skip-invalid-host", host = server_text(host))
        }
        SkipReason::MissingId => fl!("ui-import-skip-missing-id"),
        SkipReason::InvalidPort(port) => {
            fl!("ui-import-skip-invalid-port", port = port.to_string())
        }
        SkipReason::InvalidLocalTunnelPort(port) => {
            fl!("ui-import-skip-invalid-local-port", port = port.to_string())
        }
        SkipReason::UnsafeLocalCommand => fl!("ui-import-skip-unsafe-local"),
        SkipReason::MissingUsername => fl!("ui-import-skip-missing-username"),
        SkipReason::UnknownIdentityMode => fl!("ui-import-skip-unknown-identity"),
        SkipReason::UnknownProxyType => fl!("ui-import-skip-unknown-proxy"),
    }
}

/// The name of an environment, as the C# list says it; "(None)" for none.
#[must_use]
pub fn environment_name(environment: Option<heimdall_core::metadata::Environment>) -> String {
    use heimdall_core::metadata::Environment;
    match environment {
        None => fl!("ui-profile-environment-none"),
        Some(Environment::Production) => fl!("ui-profile-environment-production"),
        Some(Environment::Staging) => fl!("ui-profile-environment-staging"),
        Some(Environment::Lab) => fl!("ui-profile-environment-lab"),
        Some(Environment::Personal) => fl!("ui-profile-environment-personal"),
    }
}

/// Where an imported profile came from, as the C# `ProfileOriginDisplay.GetDisplayName`.
#[must_use]
pub fn origin_name(origin: heimdall_core::metadata::ProfileOrigin) -> String {
    use heimdall_core::metadata::ProfileOrigin;
    match origin {
        ProfileOrigin::RdpFile => fl!("ui-origin-rdp-file"),
        ProfileOrigin::OpenSsh => fl!("ui-origin-openssh"),
        ProfileOrigin::Putty => fl!("ui-origin-putty"),
        ProfileOrigin::MRemoteNg => fl!("ui-origin-mremoteng"),
        ProfileOrigin::MobaXterm => fl!("ui-origin-mobaxterm"),
        ProfileOrigin::RdcMan => fl!("ui-origin-rdcman"),
    }
}

/// The sentence explaining why the profile form does not save.
#[must_use]
pub fn draft_error(error: DraftError) -> String {
    match error {
        DraftError::MacAddressInvalid => fl!("ui-profile-error-mac-address"),
        DraftError::LookupNotSaved => fl!("ui-profile-error-lookup-not-saved"),
        DraftError::RdGatewayInvalid => fl!("ui-profile-error-rd-gateway"),
        DraftError::NameMissing => fl!("ui-profile-error-name-missing"),
        DraftError::HostMissing => fl!("ui-profile-error-host-missing"),
        DraftError::HostInvalid => fl!("ui-profile-error-host-invalid"),
        DraftError::HostHasUser => fl!("ui-profile-error-host-has-user"),
        DraftError::HostHasPort => fl!("ui-profile-error-host-has-port"),
        DraftError::PortInvalid => fl!("ui-profile-error-port-invalid"),
        DraftError::UsernameInvalid => fl!("ui-profile-error-username-invalid"),
        DraftError::ControlCharacter => fl!("ui-profile-error-control"),
        DraftError::UsernameForPassword => fl!("ui-profile-error-username-for-password"),
        DraftError::UsernameMissing => fl!("ui-profile-error-username-missing"),
        DraftError::CryptoPolicyFile(reason) => policy_refusal(PolicyRefusal::File(reason)),
        DraftError::DomainInvalid => fl!("ui-profile-error-domain-invalid"),
        DraftError::FixedWidthInvalid => fl!(
            "ui-profile-error-fixed-width",
            min = FIXED_SIDE_MIN,
            max = FIXED_WIDTH_MAX
        ),
        DraftError::FixedHeightInvalid => fl!(
            "ui-profile-error-fixed-height",
            min = FIXED_SIDE_MIN,
            max = FIXED_HEIGHT_MAX
        ),
        DraftError::ResizeDelayInvalid => fl!(
            "ui-profile-error-resize-delay",
            min = RDP_RESIZE_ENABLE_DELAY_MIN_MS,
            max = RDP_RESIZE_ENABLE_DELAY_MAX_MS
        ),
        DraftError::GatewayLoop => fl!("ui-gateway-error-loop"),
        DraftError::ProxyHostInvalid => fl!("ui-profile-error-proxy-host"),
        DraftError::ProxyPortInvalid => fl!("ui-profile-error-proxy-port"),
        DraftError::ProxyTargetNotAscii => fl!("ui-profile-error-proxy-host-ascii"),
        DraftError::ProxyUsernameInvalid => fl!("ui-profile-error-proxy-username"),
        DraftError::SocksPortInvalid => fl!("ui-profile-error-socks-port"),
        DraftError::ArgumentsInvalid => fl!("ui-profile-error-local-arguments"),
        DraftError::RemoteBindPortInvalid => fl!("ui-profile-error-remote-bind-port"),
        DraftError::RemoteLocalPortInvalid => fl!("ui-profile-error-remote-local-port"),
        DraftError::LocalForwardInvalid => fl!("ui-profile-error-local-forward"),
        DraftError::TunnelPortMissing => fl!("ui-profile-error-tunnel-port-missing"),
        DraftError::TunnelPortInvalid => fl!("ui-profile-error-tunnel-port"),
    }
}

/// What became of a post-connect step, as the C# statuses name it.
pub fn step_status(status: StepStatus) -> String {
    match status {
        StepStatus::Running => fl!("ui-post-connect-running"),
        StepStatus::Completed => fl!("ui-post-connect-completed"),
        StepStatus::Failed => fl!("ui-post-connect-failed"),
        StepStatus::Skipped => fl!("ui-post-connect-skipped"),
        StepStatus::Cancelled => fl!("ui-post-connect-cancelled"),
    }
}

/// What a replace loses, named one after the other.
pub fn losses(found: heimdall_files::loss_probe::Losses) -> String {
    [
        (found.owner, fl!("ui-files-loss-owner")),
        (found.acl, fl!("ui-files-loss-acl")),
        (found.capabilities, fl!("ui-files-loss-capabilities")),
        (found.attributes, fl!("ui-files-loss-attributes")),
        (found.label, fl!("ui-files-loss-label")),
    ]
    .into_iter()
    .filter_map(|(lost, name)| lost.then_some(name))
    .collect::<Vec<_>>()
    .join(", ")
}

/// Why a Files operation failed, in the user's language.
pub fn files_error(error: &FilesError) -> String {
    match error {
        FilesError::Server { refusal, message } => {
            let message = if message.is_empty() {
                refusal_text(*refusal)
            } else {
                message.clone()
            };
            fl!("ui-files-error-server", message = message)
        }
        FilesError::SessionClosed => fl!("ui-files-error-session"),
        FilesError::NameNotSendable { started: false } => fl!("ui-files-error-name-unreadable"),
        FilesError::NameNotSendable { started: true } => {
            fl!("ui-files-error-name-unreadable-started")
        }
        FilesError::SessionRefused => fl!("ui-files-error-session-refused"),
        FilesError::LeftAside { name, .. } => {
            fl!("ui-files-error-left-aside", name = name.as_str())
        }
        FilesError::Interrupted => fl!("ui-files-error-interrupted"),
        FilesError::Local { detail } => fl!("ui-files-error-local", detail = detail.as_str()),
        FilesError::LocalDiskFull => fl!("ui-files-error-local-disk-full"),
        FilesError::UnsafeName { name, reason } => fl!(
            "ui-files-error-unsafe-name",
            name = name.as_str(),
            reason = name_reason(reason)
        ),
        FilesError::NotAFile => fl!("ui-files-error-not-a-file"),
        FilesError::IsLink => fl!("ui-files-error-is-link"),
        FilesError::DestinationNotAFile => fl!("ui-files-error-destination-not-a-file"),
        FilesError::ReplaceNotSafe => fl!("ui-files-error-replace-not-safe"),
        FilesError::TooLarge => fl!("ui-files-error-too-large"),
        FilesError::InvalidName => fl!("ui-files-error-invalid-name"),
        FilesError::Exists => fl!("ui-files-error-exists"),
        FilesError::InvalidPermissions => fl!("ui-files-error-invalid-permissions"),
        FilesError::CopyRefused => fl!("ui-files-error-copy-refused"),
        FilesError::ChangedOnServer => fl!("ui-files-error-changed-on-server"),
        FilesError::LooksBinary => fl!("ui-files-error-looks-binary"),
        FilesError::TooLargeForEditor => fl!(
            "ui-files-error-too-large-for-editor",
            size = size(heimdall_app::integrated_edit::INTEGRATED_EDIT_LIMIT)
        ),
        FilesError::NotText => fl!("ui-files-error-not-text"),
        FilesError::FileTooLarge => fl!("ui-files-error-file-too-large"),
        FilesError::WorkingFolderUnprotected => fl!("ui-files-error-working-folder-unprotected"),
        FilesError::EditorFailed { detail } => {
            fl!("ui-files-error-editor-failed", detail = detail.as_str())
        }
        FilesError::EditorRunsFiles => fl!("ui-files-error-editor-runs-files"),
        FilesError::OpenFailed { detail } => {
            fl!("ui-files-error-open-failed", detail = detail.as_str())
        }
        FilesError::ScriptPathCharacter { character } => fl!(
            "ui-files-error-script-character",
            character = character.as_str()
        ),
        FilesError::ScriptPathNotText => fl!("ui-files-error-script-not-text"),
        FilesError::SudoPasswordNeeded => fl!("ui-files-error-sudo-password-needed"),
        FilesError::SudoPasswordRejected => fl!("ui-files-error-sudo-password-rejected"),
        FilesError::SudoNeedsTerminal => fl!("ui-files-error-sudo-needs-terminal"),
        FilesError::SudoUntrusted => fl!("ui-files-error-sudo-untrusted"),
        FilesError::SudoToolingMissing => fl!("ui-files-error-sudo-tooling"),
        FilesError::SudoFailed => fl!("ui-files-error-sudo-failed"),
        FilesError::SudoNotPermitted => fl!("ui-files-error-sudo-not-permitted"),
        FilesError::SudoMissing => fl!("ui-files-error-sudo-missing"),
        FilesError::SudoLockedOut => fl!("ui-files-error-sudo-locked-out"),
        FilesError::SudoProtected => fl!("ui-files-error-sudo-protected"),
        FilesError::ChangedSinceConfirmed => fl!("ui-files-error-changed-since-confirmed"),
        FilesError::SudoPathLink => fl!("ui-files-error-sudo-path-link"),
        FilesError::SudoHardLink => fl!("ui-files-error-sudo-hard-link"),
        FilesError::SudoSpecialFile => fl!("ui-files-error-sudo-special-file"),
        FilesError::SudoMountPoint => fl!("ui-files-error-sudo-mount-point"),
        FilesError::SudoChangedDuring => fl!("ui-files-error-sudo-changed-during"),
        FilesError::SudoIncompleteContent => fl!("ui-files-error-sudo-incomplete"),
        FilesError::SudoPinFailed => fl!("ui-files-error-sudo-pin-failed"),
        FilesError::PasteIntoItself { name } => {
            fl!("ui-files-error-paste-into-itself", name = name.as_str())
        }
        FilesError::PasteLink { name } => {
            fl!("ui-files-error-paste-link", name = name.as_str())
        }
    }
}

fn refusal_text(refusal: Refusal) -> String {
    match refusal {
        Refusal::NoSuchFile => fl!("ui-files-error-no-such-file"),
        Refusal::PermissionDenied => fl!("ui-files-error-permission-denied"),
        Refusal::Unsupported => fl!("ui-files-error-unsupported"),
        Refusal::Failure => fl!("ui-files-error-failure"),
    }
}

/// Why a server name cannot be a local file name.
#[must_use]
pub fn name_reason(reason: &LocalNameError) -> String {
    match reason {
        LocalNameError::NotAName => fl!("ui-files-name-not-a-name"),
        LocalNameError::Separator => fl!("ui-files-name-separator"),
        LocalNameError::Control => fl!("ui-files-name-control"),
        LocalNameError::Forbidden(character) => {
            fl!("ui-files-name-forbidden", character = character.to_string())
        }
        LocalNameError::Reserved => fl!("ui-files-name-reserved"),
        LocalNameError::TrailingDotOrSpace => fl!("ui-files-name-trailing"),
        LocalNameError::TooLong => fl!("ui-files-name-too-long"),
    }
}

/// A size in the largest binary unit that keeps it at or above 1, one decimal past bytes.
#[must_use]
#[allow(
    clippy::cast_precision_loss,
    reason = "a displayed size needs three significant digits, not all of them"
)]
pub fn size(bytes: u64) -> String {
    let value = bytes as f64;
    if value < KIB {
        return fl!("ui-files-size-bytes", value = bytes.to_string());
    }
    let (value, unit) = if value < KIB * KIB {
        (value / KIB, 1)
    } else if value < KIB * KIB * KIB {
        (value / (KIB * KIB), 2)
    } else {
        (value / (KIB * KIB * KIB), 3)
    };
    let shown = crate::i18n::decimal(value, 1);
    match unit {
        1 => fl!("ui-files-size-kib", value = shown),
        2 => fl!("ui-files-size-mib", value = shown),
        _ => fl!("ui-files-size-gib", value = shown),
    }
}

/// The family of a file or folder failure, as far as the user can act on it
/// (`FileFailureKind`, `FileFailureText.cs`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileFailure {
    DiskFull,
    AccessDenied,
    InUse,
    NotFound,
    InvalidName,
    AlreadyExists,
    NetworkUnavailable,
    Other,
}

/// Win32 error codes of `FileFailureText.cs`, read only on Windows.
#[cfg(windows)]
mod win32 {
    pub const NOT_FOUND: [i32; 2] = [2, 3];
    pub const INVALID_NAME: [i32; 3] = [123, 161, 206];
    pub const ACCESS_DENIED: [i32; 2] = [5, 19];
    pub const DISK_FULL: [i32; 2] = [112, 39];
    pub const IN_USE: [i32; 2] = [32, 33];
    pub const ALREADY_EXISTS: [i32; 2] = [80, 183];
    pub const NETWORK_UNAVAILABLE: [i32; 6] = [51, 53, 59, 64, 67, 1231];
}

impl FileFailure {
    /// The family of `error`, told by its system code on Windows, else by its kind, never by
    /// its text. The code comes first: the kind of a network path error such as 53 or 67 is
    /// only "not found" or "other".
    #[must_use]
    pub fn of(error: &std::io::Error) -> Self {
        use std::io::ErrorKind;
        #[cfg(windows)]
        if let Some(code) = error.raw_os_error() {
            let among = |codes: &[i32]| codes.contains(&code);
            if among(&win32::NETWORK_UNAVAILABLE) {
                return Self::NetworkUnavailable;
            } else if among(&win32::NOT_FOUND) {
                return Self::NotFound;
            } else if among(&win32::INVALID_NAME) {
                return Self::InvalidName;
            } else if among(&win32::ACCESS_DENIED) {
                return Self::AccessDenied;
            } else if among(&win32::DISK_FULL) {
                return Self::DiskFull;
            } else if among(&win32::IN_USE) {
                return Self::InUse;
            } else if among(&win32::ALREADY_EXISTS) {
                return Self::AlreadyExists;
            }
        }
        match error.kind() {
            ErrorKind::StorageFull | ErrorKind::QuotaExceeded => Self::DiskFull,
            ErrorKind::PermissionDenied | ErrorKind::ReadOnlyFilesystem => Self::AccessDenied,
            ErrorKind::ResourceBusy | ErrorKind::ExecutableFileBusy => Self::InUse,
            ErrorKind::NotFound => Self::NotFound,
            ErrorKind::InvalidFilename => Self::InvalidName,
            ErrorKind::AlreadyExists => Self::AlreadyExists,
            ErrorKind::HostUnreachable | ErrorKind::NetworkUnreachable | ErrorKind::NetworkDown => {
                Self::NetworkUnavailable
            }
            _ => Self::Other,
        }
    }

    /// As [`Self::of`] where the storage refuses a name with an invalid-input error, as the
    /// C# `argumentMeansInvalidName` says for the notes.
    #[must_use]
    pub fn of_named(error: &std::io::Error) -> Self {
        match Self::of(error) {
            Self::Other if error.kind() == std::io::ErrorKind::InvalidInput => Self::InvalidName,
            family => family,
        }
    }
}

/// The sentence a toolbox status line shows when a file operation fails: the family of the
/// failure in the user's language, never the system's own text, which can name a folder
/// under the user profile (`FileFailureText.Describe`). A failure of no known family says
/// its system error number, as the C# says its type and `HResult`.
#[must_use]
pub fn file_failure(error: &std::io::Error) -> String {
    describe_failure(FileFailure::of(error), error)
}

/// As [`file_failure`] for a failure that can come from a name the storage refuses.
#[must_use]
pub fn file_failure_named(error: &std::io::Error) -> String {
    describe_failure(FileFailure::of_named(error), error)
}

fn describe_failure(family: FileFailure, error: &std::io::Error) -> String {
    match family {
        FileFailure::DiskFull => fl!("ui-tool-file-failure-disk-full"),
        FileFailure::AccessDenied => fl!("ui-tool-file-failure-access-denied"),
        FileFailure::InUse => fl!("ui-tool-file-failure-in-use"),
        FileFailure::NotFound => fl!("ui-tool-file-failure-not-found"),
        FileFailure::InvalidName => fl!("ui-tool-file-failure-invalid-name"),
        FileFailure::AlreadyExists => fl!("ui-tool-file-failure-already-exists"),
        FileFailure::NetworkUnavailable => fl!("ui-tool-file-failure-network"),
        FileFailure::Other => match error.raw_os_error() {
            Some(code) => fl!("ui-tool-file-failure-other-code", code = code),
            None => fl!("ui-tool-file-failure-other"),
        },
    }
}

/// What the header of a group on the strip's own row says of its tabs: whether they are
/// shown, and when hidden, the worst state among them, as the C# `SessionTabGroupHeader*A11y`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TabHeaderMark {
    /// The group's tabs are on the strip.
    Shown,
    /// The group's tabs are hidden, none the worse for it.
    Hidden,
    /// Hidden, and a tab failed.
    HiddenFailed,
    /// Hidden, and a tab is disconnected.
    HiddenDisconnected,
}

/// A group of tabs the header of the strip's own row stands for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TabHeaderGroup<'a> {
    /// The tabs of the folder named so.
    Folder(&'a str),
    /// The tool tabs left in no folder.
    Tools,
}

/// How the chip of a group on the strip stands: its tabs on the strip, folded away, or the
/// only tabs open and so never folded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TabChipState {
    /// Its tabs are on the strip.
    Open,
    /// Its tabs are folded behind the chip.
    Folded,
    /// Its tabs are the only ones open.
    Lone,
}

/// The tooltip, and name for a screen reader, of the header of `group` on the strip's own
/// row, which holds `count` tabs.
#[must_use]
pub fn tab_group_header_tooltip(
    group: TabHeaderGroup<'_>,
    mark: TabHeaderMark,
    count: usize,
) -> String {
    tab_group_header_tooltip_in(&LOADER, group, mark, count)
}

/// [`tab_group_header_tooltip`], read from `loader`.
fn tab_group_header_tooltip_in(
    loader: &FluentLanguageLoader,
    group: TabHeaderGroup<'_>,
    mark: TabHeaderMark,
    count: usize,
) -> String {
    match (group, mark) {
        (TabHeaderGroup::Folder(folder), TabHeaderMark::Shown) => {
            i18n_embed_fl::fl!(
                loader,
                "ui-tab-group-header-shown",
                folder = folder,
                count = count
            )
        }
        (TabHeaderGroup::Folder(folder), TabHeaderMark::Hidden) => {
            i18n_embed_fl::fl!(
                loader,
                "ui-tab-group-header-hidden",
                folder = folder,
                count = count
            )
        }
        (TabHeaderGroup::Folder(folder), TabHeaderMark::HiddenFailed) => i18n_embed_fl::fl!(
            loader,
            "ui-tab-group-header-hidden-failed",
            folder = folder,
            count = count
        ),
        (TabHeaderGroup::Folder(folder), TabHeaderMark::HiddenDisconnected) => i18n_embed_fl::fl!(
            loader,
            "ui-tab-group-header-hidden-disconnected",
            folder = folder,
            count = count
        ),
        (TabHeaderGroup::Tools, TabHeaderMark::Shown) => {
            i18n_embed_fl::fl!(loader, "ui-tab-tools-header-shown", count = count)
        }
        (TabHeaderGroup::Tools, TabHeaderMark::Hidden) => {
            i18n_embed_fl::fl!(loader, "ui-tab-tools-header-hidden", count = count)
        }
        (TabHeaderGroup::Tools, TabHeaderMark::HiddenFailed) => {
            i18n_embed_fl::fl!(loader, "ui-tab-tools-header-hidden-failed", count = count)
        }
        (TabHeaderGroup::Tools, TabHeaderMark::HiddenDisconnected) => {
            i18n_embed_fl::fl!(
                loader,
                "ui-tab-tools-header-hidden-disconnected",
                count = count
            )
        }
    }
}

/// What the chip of the tool tabs says to a screen reader.
#[must_use]
pub fn tab_tools_chip_text(state: TabChipState) -> String {
    tab_tools_chip_text_in(&LOADER, state)
}

/// [`tab_tools_chip_text`], read from `loader`.
fn tab_tools_chip_text_in(loader: &FluentLanguageLoader, state: TabChipState) -> String {
    match state {
        TabChipState::Open => i18n_embed_fl::fl!(loader, "ui-tab-tools-chip-open"),
        TabChipState::Folded => i18n_embed_fl::fl!(loader, "ui-tab-tools-chip-folded"),
        TabChipState::Lone => i18n_embed_fl::fl!(loader, "ui-tab-tools-chip-lone"),
    }
}

/// The name the tool tabs go by on the strip.
#[must_use]
pub fn tab_group_tools_name() -> String {
    fl!("ui-tab-group-tools")
}

/// The tab menu's entry that folds a group of tabs away or brings it back: the tool tabs'
/// when `tools`, else the folder's.
#[must_use]
pub fn tab_group_fold_entry(tools: bool, folded: bool) -> String {
    tab_group_fold_entry_in(&LOADER, tools, folded)
}

/// [`tab_group_fold_entry`], read from `loader`.
fn tab_group_fold_entry_in(loader: &FluentLanguageLoader, tools: bool, folded: bool) -> String {
    match (tools, folded) {
        (false, false) => i18n_embed_fl::fl!(loader, "ui-tab-menu-collapse-folder"),
        (false, true) => i18n_embed_fl::fl!(loader, "ui-tab-menu-expand-folder"),
        (true, false) => i18n_embed_fl::fl!(loader, "ui-tab-menu-collapse-tools"),
        (true, true) => i18n_embed_fl::fl!(loader, "ui-tab-menu-expand-tools"),
    }
}

/// The tab menu's entry that closes a group of tabs: the tool tabs' when `tools`, else the
/// folder's.
#[must_use]
pub fn tab_group_close_entry(tools: bool) -> String {
    tab_group_close_entry_in(&LOADER, tools)
}

/// [`tab_group_close_entry`], read from `loader`.
fn tab_group_close_entry_in(loader: &FluentLanguageLoader, tools: bool) -> String {
    if tools {
        i18n_embed_fl::fl!(loader, "ui-tab-menu-close-tools")
    } else {
        i18n_embed_fl::fl!(loader, "ui-tab-menu-close-folder")
    }
}

/// The tree menus' entry that moves a session or a folder up or, when `down`, down, and the
/// keys shown beside it.
#[must_use]
pub fn tree_move_entry(down: bool) -> (String, String) {
    tree_move_entry_in(&LOADER, down)
}

/// [`tree_move_entry`], read from `loader`.
fn tree_move_entry_in(loader: &FluentLanguageLoader, down: bool) -> (String, String) {
    if down {
        (
            i18n_embed_fl::fl!(loader, "ui-tree-menu-move-down"),
            i18n_embed_fl::fl!(loader, "ui-menu-keys-move-down"),
        )
    } else {
        (
            i18n_embed_fl::fl!(loader, "ui-tree-menu-move-up"),
            i18n_embed_fl::fl!(loader, "ui-menu-keys-move-up"),
        )
    }
}

/// What a crypto policy found nothing acceptable for.
fn policy_algorithm(kind: PolicyAlgorithm) -> String {
    match kind {
        PolicyAlgorithm::KeyExchange => fl!("ui-ssh-policy-kind-key-exchange"),
        PolicyAlgorithm::HostKey => fl!("ui-ssh-policy-kind-host-key"),
        PolicyAlgorithm::Cipher => fl!("ui-ssh-policy-kind-cipher"),
        PolicyAlgorithm::Mac => fl!("ui-ssh-policy-kind-mac"),
    }
}

/// Why the SSH policy refuses a connection.
pub(crate) fn policy_refusal(reason: PolicyRefusal) -> String {
    let file = match reason {
        PolicyRefusal::Own => return fl!("ui-error-ssh-policy-own"),
        PolicyRefusal::Global => return fl!("ui-error-ssh-policy-global"),
        PolicyRefusal::Variables => return fl!("ui-error-ssh-policy-variables"),
        PolicyRefusal::File(file) => file,
    };
    let reason = match file {
        Unusable::Missing => fl!("ui-ssh-policy-file-missing"),
        Unusable::Unreadable(_) => fl!("ui-ssh-policy-file-unreadable"),
        Unusable::Damaged => fl!("ui-ssh-policy-file-damaged"),
        Unusable::NewerVersion(_) => fl!("ui-ssh-policy-file-newer"),
        Unusable::TooLarge => fl!("ui-ssh-policy-file-too-large"),
    };
    fl!("ui-error-ssh-policy-file", reason = reason)
}

#[cfg(test)]
mod tests {
    use heimdall_app::{CertificateProblem, KeyProblem, UiError};
    use heimdall_core::import::csharp::SkipReason;
    use heimdall_ssh::AuthMethod;

    use crate::i18n::loader_in;
    use heimdall_core::import::trust::{PathField, TrustSwitch};

    use super::{
        FileFailure, TabHeaderGroup, TabHeaderMark, error, file_failure, file_failure_named,
        host_certificate_note, path_field, skip_reason, tab_group_header_tooltip_in, trust_switch,
        trust_switches,
    };

    #[test]
    fn a_trust_rules_error_keeps_its_line_however_long_the_path() {
        let error_of = heimdall_ssh::KnownHostsError::PolicyCorrupt {
            path: std::path::PathBuf::from("folder/".repeat(100)),
            line: 7,
        };
        let said = error(&UiError::from(&error_of));
        assert!(
            said.starts_with("The trust rules file could not be used"),
            "{said}"
        );
        assert!(said.contains("line 7 of the trust rules"), "{said}");
        assert!(
            said.contains("every authority and every revoked key"),
            "{said}"
        );
        assert!(!said.contains("remove the file"), "{said}");
    }

    #[test]
    fn a_gateway_s_refusal_says_what_the_agents_offered_as_the_csharp() {
        let refused = |agent_keys| {
            error(&UiError::AuthenticationFailed {
                tried: vec![AuthMethod::Agent],
                agent_keys,
                certificates: Vec::new(),
            })
        };
        let plain = refused(None);
        assert!(!plain.contains("SSH agent key"), "{plain}");
        let none = refused(Some(0));
        assert!(none.starts_with(&plain), "the refusal first: {none}");
        assert!(
            none.contains("No SSH agent key was offered to this gateway."),
            "{none}"
        );
        assert!(
            refused(Some(1)).contains("One SSH agent key was offered to this gateway and refused.")
        );
        assert!(
            refused(Some(3))
                .contains("3 SSH agent keys were offered to this gateway; none was accepted.")
        );
    }

    #[test]
    fn too_many_failures_names_how_many_agent_keys_were_offered_and_where() {
        let said = |agent_keys, gateway| {
            error(&UiError::TooManyAuthFailures {
                agent_keys,
                gateway,
            })
        };
        let none = said(0, false);
        assert!(
            none.starts_with("Too many authentication failures"),
            "{none}"
        );
        assert!(!none.contains("SSH agent"), "{none}");
        let one = said(1, false);
        assert!(one.contains("1 SSH agent key was offered"), "{one}");
        let many = said(3, false);
        assert!(many.contains("3 SSH agent keys were offered"), "{many}");
        let gateway = said(2, true);
        assert!(
            gateway.starts_with("At a gateway on the way: Too many authentication failures"),
            "{gateway}"
        );
        assert!(gateway.contains("2 SSH agent keys"), "{gateway}");
        assert!(said(0, true).starts_with("At a gateway on the way: "));
    }

    #[test]
    fn a_strict_policy_refusal_says_what_to_do() {
        let said = error(&UiError::CryptoPolicyRefused {
            host: "old.lab".to_owned(),
            port: 22,
            kind: heimdall_ssh::PolicyAlgorithm::Cipher,
            offered: vec!["aes128-cbc".to_owned()],
        });
        assert!(
            said.contains("choose another crypto policy for it"),
            "{said}"
        );
        let hop = error(&UiError::CryptoPolicyHopUnusable {
            host: "gw.lab".to_owned(),
            port: 2200,
            reason: heimdall_core::ssh_policy::Refusal::Own,
        });
        assert!(hop.contains("gw.lab:2200"), "{hop}");
    }

    #[test]
    fn a_key_trusted_for_this_run_only_is_said_to_need_a_restart() {
        let said = error(&UiError::HostKeyAlgorithmMismatch {
            recorded: vec!["ssh-ed25519".to_owned()],
            certificate: None,
        });
        assert!(said.contains("trusted for this run only"), "{said}");
    }

    #[test]
    fn a_chosen_agent_key_that_is_not_loaded_is_named_by_its_fingerprint_and_where() {
        let fingerprint = "SHA256:uNiVztksCsDhcc0u9e8BujQXVUpKZIDTMczCvj3tD2s";
        let said = |gateway| {
            error(&UiError::AgentKeyNotLoaded {
                fingerprint: fingerprint.to_owned(),
                gateway,
            })
        };
        let own = said(false);
        assert!(own.contains(fingerprint), "{own}");
        assert!(own.contains("only that key"), "{own}");
        assert!(!own.starts_with("At a gateway"), "{own}");
        let gateway = said(true);
        assert!(
            gateway.starts_with("At a gateway on the way: The SSH agent key"),
            "{gateway}"
        );
        assert!(gateway.contains(fingerprint), "{gateway}");
    }

    #[test]
    fn a_disconnect_that_says_something_else_keeps_the_generic_text() {
        let disconnected = error(&UiError::AuthDisconnected {
            server_message: Some("Connection closed by the administrator".to_owned()),
        });
        assert!(disconnected.contains("Connection closed by the administrator"));
        assert!(!disconnected.contains("Too many"), "{disconnected}");
    }

    #[test]
    fn a_refused_sign_in_appends_what_is_found_of_the_certificates() {
        use heimdall_app::certificate_notice::{CertificateFinding, CertificateNote};
        let refused = |certificates| {
            error(&UiError::AuthenticationFailed {
                tried: vec![AuthMethod::KeyFile],
                agent_keys: None,
                certificates,
            })
        };
        let plain = refused(Vec::new());
        let noted = refused(vec![
            CertificateNote {
                gateway: Some("bastion".to_owned()),
                finding: CertificateFinding::KeyMismatch,
            },
            CertificateNote {
                gateway: None,
                finding: CertificateFinding::PrincipalHint {
                    user: "ops".to_owned(),
                },
            },
        ]);
        assert!(noted.starts_with(&plain), "the refusal first: {noted}");
        assert!(
            noted.ends_with(
                "Gateway bastion: SSH user certificate is for another key: it is not offered. \
                 SSH user certificate does not name the account ops: the server may refuse it."
            ),
            "{noted}"
        );
        assert!(!plain.contains("certificate"), "{plain}");
    }

    #[test]
    fn an_rdp_refusal_warns_of_the_account_and_errs_on_the_rest_as_the_csharp() {
        use heimdall_rdp::Refusal;

        assert_eq!(
            error(&UiError::RdpRefused {
                refusal: Refusal::PasswordExpired,
                status: None,
            }),
            "Warning: The password has expired and must be changed before connecting."
        );
        assert_eq!(
            error(&UiError::RdpRefused {
                refusal: Refusal::AccountDisabled,
                status: None,
            }),
            "Error: The account is disabled on the remote computer. Ask your administrator to \
             enable it, then try connecting again."
        );
        assert!(
            error(&UiError::RdpRefused {
                refusal: Refusal::BadCredentials,
                status: None,
            })
            .starts_with("Warning: The credentials were not accepted.")
        );
    }

    #[test]
    fn an_rdp_connection_ended_by_a_logoff_says_only_that_it_ended() {
        use heimdall_rdp::Ending;

        assert_eq!(
            error(&UiError::RdpEnded {
                ending: Ending::Logoff,
                code: None,
            }),
            "The Remote Desktop session has ended."
        );
        assert!(
            error(&UiError::RdpEnded {
                ending: Ending::License,
                code: None,
            })
            .starts_with("Error: A Remote Desktop licensing error blocked the session.")
        );
    }

    #[test]
    fn each_rdp_cause_the_csharp_words_is_said_as_its_rdp_disconnect_text() {
        use heimdall_app::NetworkFailure;

        use super::rdp_error;

        let network = |failure| {
            rdp_error(&UiError::Network {
                failure,
                detail: "os detail".to_owned(),
            })
        };
        // 516, 260, 264 and 2308, as notices: the C# transient severity.
        assert_eq!(
            network(NetworkFailure::Refused).as_deref(),
            Some(
                "Notice: Could not connect to the remote computer. It may be turned off, not on \
                 the network, or Remote Desktop may be disabled."
            )
        );
        assert_eq!(
            network(NetworkFailure::NotResolved).as_deref(),
            Some(
                "Notice: Could not resolve the remote computer name. Check the hostname for \
                 typos and verify your DNS settings or VPN connection."
            )
        );
        assert_eq!(
            network(NetworkFailure::TimedOut).as_deref(),
            Some(
                "Notice: The connection timed out. Verify that the remote host is reachable and \
                 that no firewall is blocking the Remote Desktop port (default 3389)."
            )
        );
        let lost = Some(
            "Notice: The network connection was lost. Check your network connection or VPN and \
             try reconnecting."
                .to_owned(),
        );
        assert_eq!(network(NetworkFailure::Reset), lost);
        assert_eq!(rdp_error(&UiError::ConnectionLost), lost);
        // The C# connect watchdog's.
        assert!(rdp_error(&UiError::Timeout).is_some_and(|said| {
            said.starts_with("Notice: The connection timed out while starting the session.")
        }));
        // 2825: the server requires CredSSP.
        assert!(
            rdp_error(&UiError::SecurityRefused {
                detail: "server requires Enhanced RDP Security with CredSSP".to_owned(),
                code: Some(5),
            })
            .is_some_and(|said| said.starts_with(
                "Error: The remote computer requires Network Level Authentication, which this \
                 connection is not using."
            ))
        );
        assert_eq!(
            rdp_error(&UiError::JumpRefused {
                host: "dc.lab".to_owned(),
                port: 3389,
            })
            .as_deref(),
            Some(
                "Notice: The gateway could not reach dc.lab:3389. The target host or its RDP \
                 port is unreachable from the SSH gateway."
            )
        );
        // No C# text of its own: said as any session's.
        assert_eq!(network(NetworkFailure::Unreachable), None);
        assert_eq!(network(NetworkFailure::Other), None);
        assert_eq!(
            rdp_error(&UiError::SecurityRefused {
                detail: "server only supports Standard RDP Security".to_owned(),
                code: Some(2),
            }),
            None
        );
    }

    #[test]
    fn a_network_failure_says_what_the_csharp_one_says() {
        use heimdall_app::NetworkFailure;

        let network = |failure| {
            error(&UiError::Network {
                failure,
                detail: "os detail".to_owned(),
            })
        };
        assert_eq!(network(NetworkFailure::Refused), "Connection refused.");
        assert_eq!(network(NetworkFailure::Reset), "Connection reset.");
        assert_eq!(
            network(NetworkFailure::TimedOut),
            "Connection timed out. Check that the host is reachable."
        );
        assert_eq!(
            network(NetworkFailure::Unreachable),
            "Host or network is unreachable. Check DNS and routing."
        );
        assert!(network(NetworkFailure::Other).contains("os detail"));
    }

    #[test]
    fn each_certificate_problem_has_its_own_words_and_names_the_file() {
        let problems = [
            CertificateProblem::NotAbsolute,
            CertificateProblem::NotFound,
            CertificateProblem::NotRegularFile,
            CertificateProblem::Unreadable,
            CertificateProblem::TooLarge,
            CertificateProblem::NotACertificate,
            CertificateProblem::KeyMismatch,
        ];
        let texts: std::collections::HashSet<String> = problems
            .iter()
            .map(|problem| {
                error(&UiError::CertificateFile {
                    problem: problem.clone(),
                    path: "/k/id-cert.pub".to_owned(),
                })
            })
            .collect();
        assert_eq!(texts.len(), problems.len());
        assert!(texts.iter().all(|text| text.contains("/k/id-cert.pub")));
    }

    #[test]
    fn values_are_placed_in_the_sentence() {
        let text = error(&UiError::KeyFile {
            problem: KeyProblem::WrongPassphrase,
            path: "/home/u/.ssh/id_ed25519".to_owned(),
        });
        assert!(text.contains("/home/u/.ssh/id_ed25519"), "{text}");
        assert!(text.contains("passphrase"), "{text}");
        assert!(
            !text.contains('\u{2068}'),
            "no bidi isolation marks: {text:?}"
        );
    }

    #[test]
    fn a_security_key_that_was_not_touched_and_an_agent_that_did_not_answer_are_told_apart() {
        let touched = error(&UiError::AgentSignTimedOut { security_key: true });
        let answered = error(&UiError::AgentSignTimedOut {
            security_key: false,
        });
        assert!(touched.contains("security key"), "{touched}");
        assert!(answered.contains("SSH agent"), "{answered}");
        assert_ne!(touched, answered);
        let held = error(&UiError::KeyFile {
            problem: KeyProblem::SecurityKey,
            path: "/home/u/.ssh/id_ed25519_sk".to_owned(),
        });
        assert!(held.contains("/home/u/.ssh/id_ed25519_sk"), "{held}");
        assert!(held.contains("SSH agent"), "{held}");
    }

    #[test]
    fn the_touch_notice_names_the_server_and_its_port() {
        let text = super::security_key_touch("srv.example", 2222);
        assert!(text.contains("srv.example:2222"), "{text}");
        assert!(text.contains("security key"), "{text}");
        assert!(
            !text.contains('\u{2068}'),
            "no bidi isolation marks: {text:?}"
        );
    }

    #[test]
    fn tried_methods_are_named_in_the_language() {
        let text = error(&UiError::AuthenticationFailed {
            tried: vec![AuthMethod::Agent, AuthMethod::Password],
            agent_keys: None,
            certificates: Vec::new(),
        });
        assert!(text.contains("SSH agent, password"), "{text}");
        let none = error(&UiError::AuthenticationFailed {
            tried: Vec::new(),
            agent_keys: None,
            certificates: Vec::new(),
        });
        assert_ne!(none, text);
    }

    #[test]
    fn a_lost_connection_is_said_in_the_csharp_words_not_as_a_server_close() {
        let lost = error(&UiError::ConnectionLost);
        assert_eq!(lost, "Session disconnected unexpectedly.");
        assert_ne!(
            lost,
            error(&UiError::Disconnected {
                server_message: None
            })
        );
    }

    #[test]
    fn a_server_message_is_made_safe_before_it_is_shown() {
        let text = error(&UiError::Disconnected {
            server_message: Some("bye\u{1b}[2J\u{202e}now".to_owned()),
        });
        assert!(
            !text.contains('\u{1b}') && !text.contains('\u{202e}'),
            "{text:?}"
        );
        let blank = error(&UiError::Disconnected {
            server_message: Some("\u{1b}".to_owned()),
        });
        assert_eq!(
            blank,
            error(&UiError::Disconnected {
                server_message: None
            })
        );
    }

    #[test]
    fn skip_reasons_carry_their_value() {
        assert!(skip_reason(&SkipReason::InvalidPort(70000)).contains("70000"));
        assert!(skip_reason(&SkipReason::InvalidLocalTunnelPort(70000)).contains("70000"));
        assert!(skip_reason(&SkipReason::NotSsh("RDP".to_owned())).contains("RDP"));
        assert!(skip_reason(&SkipReason::InvalidHost("bad host".to_owned())).contains("bad host"));
    }

    #[test]
    fn a_web_console_left_out_says_to_create_a_web_session() {
        let said = skip_reason(&SkipReason::NotSsh("https".to_owned()));
        assert!(said.contains("Web session"), "{said}");
        assert!(skip_reason(&SkipReason::NotSsh("HTTP".to_owned())).contains("Web session"));
        assert!(!skip_reason(&SkipReason::NotSsh("Gopher".to_owned())).contains("Web"));
        for language in ["en", "es", "fr"] {
            let loader = loader_in(language);
            let said = i18n_embed_fl::fl!(loader, "ui-import-skip-web-console", kind = "HTTPS");
            assert!(said.contains("Web"), "{language}: {said}");
        }
    }

    #[test]
    fn what_an_import_turned_off_is_named_switch_by_switch() {
        let all = [
            TrustSwitch::AgentForwarding,
            TrustSwitch::X11Forwarding,
            TrustSwitch::SessionLogging,
            TrustSwitch::Drives,
            TrustSwitch::Usb,
            TrustSwitch::Webcam,
            TrustSwitch::ComPorts,
        ];
        let names: std::collections::HashSet<String> =
            all.iter().map(|switch| trust_switch(*switch)).collect();
        assert_eq!(names.len(), all.len(), "each switch has its own words");
        assert!(names.iter().all(|name| !name.is_empty()));
        let joined = trust_switches(&[TrustSwitch::Webcam, TrustSwitch::ComPorts]);
        assert!(
            joined.contains(&trust_switch(TrustSwitch::Webcam)),
            "{joined}"
        );
        assert!(
            joined.contains(&trust_switch(TrustSwitch::ComPorts)),
            "{joined}"
        );
        for field in [
            PathField::SshKey,
            PathField::SshCertificate,
            PathField::GatewayKey,
            PathField::GatewayCertificate,
            PathField::IcaFile,
            PathField::FolderKey,
        ] {
            assert!(!path_field(field).is_empty());
        }
    }

    #[test]
    fn technical_details_are_made_safe_too() {
        let text = error(&UiError::Protocol {
            detail: "bad\u{1b}]52;c;AAAA\u{7}name".to_owned(),
        });
        assert!(
            !text.contains('\u{1b}') && !text.contains('\u{7}'),
            "{text:?}"
        );
    }

    #[test]
    fn a_refused_subsystem_is_named() {
        let text = error(&UiError::SubsystemRefused {
            name: "sftp".to_owned(),
        });
        assert!(text.contains("sftp"), "{text}");
    }

    #[test]
    fn sizes_use_binary_units() {
        assert_eq!(super::size(999), "999 B");
        assert_eq!(super::size(1536), "1.5 KiB");
        assert_eq!(super::size(5 * 1024 * 1024 + 99), "5.0 MiB");
        assert_eq!(super::size(3 * 1024 * 1024 * 1024), "3.0 GiB");
    }

    #[test]
    fn a_refused_name_is_explained() {
        let text = super::files_error(&heimdall_app::files::FilesError::UnsafeName {
            name: "C:x".to_owned(),
            reason: heimdall_files::LocalNameError::Forbidden(':'),
        });
        assert!(text.contains("C:x") && text.contains("\":\""), "{text}");
    }

    #[test]
    fn a_file_failure_is_told_by_its_kind_and_never_shows_the_system_text() {
        use std::io::{Error, ErrorKind};
        for (kind, family) in [
            (ErrorKind::StorageFull, FileFailure::DiskFull),
            (ErrorKind::PermissionDenied, FileFailure::AccessDenied),
            (ErrorKind::ResourceBusy, FileFailure::InUse),
            (ErrorKind::NotFound, FileFailure::NotFound),
            (ErrorKind::InvalidFilename, FileFailure::InvalidName),
            (ErrorKind::AlreadyExists, FileFailure::AlreadyExists),
            (
                ErrorKind::NetworkUnreachable,
                FileFailure::NetworkUnavailable,
            ),
            (ErrorKind::BrokenPipe, FileFailure::Other),
        ] {
            assert_eq!(FileFailure::of(&Error::from(kind)), family, "{kind:?}");
        }
        let secret = r"C:\Users\jdoe\AppData\notes\a.md";
        let shown = file_failure(&Error::other(format!("cannot open {secret}")));
        assert!(
            !shown.contains("jdoe") && !shown.contains("cannot open"),
            "{shown}"
        );
        assert!(!shown.is_empty());
    }
    #[test]
    fn an_unknown_failure_says_its_system_number_and_never_its_text() {
        let shown = file_failure(&std::io::Error::from_raw_os_error(9_999_999));
        assert!(shown.contains("9999999"), "{shown}");
        let shown = file_failure(&std::io::Error::other("cannot open /home/jdoe/a"));
        assert!(!shown.contains("jdoe"), "{shown}");
    }

    #[test]
    fn a_name_the_storage_refuses_is_an_invalid_name_where_the_caller_says_so() {
        use std::io::{Error, ErrorKind};
        let refused = Error::from(ErrorKind::InvalidInput);
        assert_eq!(FileFailure::of(&refused), FileFailure::Other);
        assert_eq!(FileFailure::of_named(&refused), FileFailure::InvalidName);
        assert_ne!(file_failure_named(&refused), file_failure(&refused));
    }

    #[cfg(windows)]
    #[test]
    fn a_windows_network_path_error_is_told_by_its_code_before_its_kind() {
        use std::io::Error;
        for code in [53, 67, 1231] {
            assert_eq!(
                FileFailure::of(&Error::from_raw_os_error(code)),
                FileFailure::NetworkUnavailable,
                "{code}"
            );
        }
        assert_eq!(
            FileFailure::of(&Error::from_raw_os_error(32)),
            FileFailure::InUse
        );
    }

    /// What `language` says of the header of the folder "Web" and of the tool tabs, for each
    /// mark and count in `cases`.
    fn check_headers(language: &str, cases: &[(TabHeaderMark, usize, &str, &str)]) {
        let loader = loader_in(language);
        for (mark, count, folder, tools) in cases {
            assert_eq!(
                tab_group_header_tooltip_in(&loader, TabHeaderGroup::Folder("Web"), *mark, *count),
                *folder,
                "{language}: folder {mark:?} {count}"
            );
            assert_eq!(
                tab_group_header_tooltip_in(&loader, TabHeaderGroup::Tools, *mark, *count),
                *tools,
                "{language}: tools {mark:?} {count}"
            );
        }
    }

    #[test]
    fn a_header_tooltip_picks_its_key_and_counts_in_english() {
        use TabHeaderMark::{Hidden, HiddenDisconnected, HiddenFailed, Shown};
        check_headers(
            "en",
            &[
                (
                    Shown,
                    1,
                    "Folder Web, 1 tab, shown",
                    "Tool tabs, 1 tab, shown",
                ),
                (
                    Shown,
                    3,
                    "Folder Web, 3 tabs, shown",
                    "Tool tabs, 3 tabs, shown",
                ),
                (
                    Hidden,
                    1,
                    "Folder Web, 1 tab, hidden; select to show it",
                    "Tool tabs, 1 tab, hidden; select to show it",
                ),
                (
                    Hidden,
                    2,
                    "Folder Web, 2 tabs, hidden; select to show them",
                    "Tool tabs, 2 tabs, hidden; select to show them",
                ),
                (
                    HiddenFailed,
                    1,
                    "Folder Web, 1 tab, hidden; it failed, select to show it",
                    "Tool tabs, 1 tab, hidden; it failed, select to show it",
                ),
                (
                    HiddenFailed,
                    4,
                    "Folder Web, 4 tabs, hidden; at least one tab failed, select to show them",
                    "Tool tabs, 4 tabs, hidden; at least one tab failed, select to show them",
                ),
                (
                    HiddenDisconnected,
                    1,
                    "Folder Web, 1 tab, hidden; it is disconnected, select to show it",
                    "Tool tabs, 1 tab, hidden; it is disconnected, select to show it",
                ),
                (
                    HiddenDisconnected,
                    5,
                    "Folder Web, 5 tabs, hidden; at least one tab is disconnected, select to show them",
                    "Tool tabs, 5 tabs, hidden; at least one tab is disconnected, select to show them",
                ),
            ],
        );
    }

    #[test]
    fn a_header_tooltip_picks_its_key_and_counts_in_french() {
        use TabHeaderMark::{Hidden, HiddenDisconnected, HiddenFailed, Shown};
        check_headers(
            "fr",
            &[
                (
                    Shown,
                    1,
                    "Dossier Web, 1 onglet, affiché",
                    "Onglets d'outils, 1 onglet, affiché",
                ),
                (
                    Shown,
                    3,
                    "Dossier Web, 3 onglets, affichés",
                    "Onglets d'outils, 3 onglets, affichés",
                ),
                (
                    Hidden,
                    1,
                    "Dossier Web, 1 onglet, masqué ; sélectionner pour l'afficher",
                    "Onglets d'outils, 1 onglet, masqué ; sélectionner pour l'afficher",
                ),
                (
                    Hidden,
                    2,
                    "Dossier Web, 2 onglets, masqués ; sélectionner pour les afficher",
                    "Onglets d'outils, 2 onglets, masqués ; sélectionner pour les afficher",
                ),
                (
                    HiddenFailed,
                    1,
                    "Dossier Web, 1 onglet, masqué ; il a échoué, sélectionner pour l'afficher",
                    "Onglets d'outils, 1 onglet, masqué ; il a échoué, sélectionner pour l'afficher",
                ),
                (
                    HiddenFailed,
                    4,
                    "Dossier Web, 4 onglets, masqués ; au moins un onglet a échoué, sélectionner pour les afficher",
                    "Onglets d'outils, 4 onglets, masqués ; au moins un onglet a échoué, sélectionner pour les afficher",
                ),
                (
                    HiddenDisconnected,
                    1,
                    "Dossier Web, 1 onglet, masqué ; il est déconnecté, sélectionner pour l'afficher",
                    "Onglets d'outils, 1 onglet, masqué ; il est déconnecté, sélectionner pour l'afficher",
                ),
                (
                    HiddenDisconnected,
                    5,
                    "Dossier Web, 5 onglets, masqués ; au moins un onglet est déconnecté, sélectionner pour les afficher",
                    "Onglets d'outils, 5 onglets, masqués ; au moins un onglet est déconnecté, sélectionner pour les afficher",
                ),
            ],
        );
    }

    #[test]
    fn a_header_tooltip_picks_its_key_and_counts_in_spanish() {
        use TabHeaderMark::{Hidden, HiddenDisconnected, HiddenFailed, Shown};
        check_headers(
            "es",
            &[
                (
                    Shown,
                    1,
                    "Carpeta Web, 1 pestaña, visible",
                    "Pestañas de herramientas, 1 pestaña, visible",
                ),
                (
                    Shown,
                    3,
                    "Carpeta Web, 3 pestañas, visibles",
                    "Pestañas de herramientas, 3 pestañas, visibles",
                ),
                (
                    Hidden,
                    1,
                    "Carpeta Web, 1 pestaña, oculta; seleccionar para mostrarla",
                    "Pestañas de herramientas, 1 pestaña, oculta; seleccionar para mostrarla",
                ),
                (
                    Hidden,
                    2,
                    "Carpeta Web, 2 pestañas, ocultas; seleccionar para mostrarlas",
                    "Pestañas de herramientas, 2 pestañas, ocultas; seleccionar para mostrarlas",
                ),
                (
                    HiddenFailed,
                    1,
                    "Carpeta Web, 1 pestaña, oculta; ha fallado, seleccionar para mostrarla",
                    "Pestañas de herramientas, 1 pestaña, oculta; ha fallado, seleccionar para mostrarla",
                ),
                (
                    HiddenFailed,
                    4,
                    "Carpeta Web, 4 pestañas, ocultas; al menos una pestaña ha fallado, seleccionar para mostrarlas",
                    "Pestañas de herramientas, 4 pestañas, ocultas; al menos una pestaña ha fallado, seleccionar para mostrarlas",
                ),
                (
                    HiddenDisconnected,
                    1,
                    "Carpeta Web, 1 pestaña, oculta; está desconectada, seleccionar para mostrarla",
                    "Pestañas de herramientas, 1 pestaña, oculta; está desconectada, seleccionar para mostrarla",
                ),
                (
                    HiddenDisconnected,
                    5,
                    "Carpeta Web, 5 pestañas, ocultas; al menos una pestaña está desconectada, seleccionar para mostrarlas",
                    "Pestañas de herramientas, 5 pestañas, ocultas; al menos una pestaña está desconectada, seleccionar para mostrarlas",
                ),
            ],
        );
    }

    #[test]
    fn the_tools_chip_the_group_entries_and_the_move_entries_pick_their_own_keys() {
        use super::{
            TabChipState, tab_group_close_entry_in, tab_group_fold_entry_in,
            tab_tools_chip_text_in, tree_move_entry_in,
        };
        let en = loader_in("en");
        assert_eq!(
            tab_tools_chip_text_in(&en, TabChipState::Open),
            "Tool tabs, expanded"
        );
        assert_eq!(
            tab_tools_chip_text_in(&en, TabChipState::Folded),
            "Tool tabs, collapsed"
        );
        assert_eq!(
            tab_tools_chip_text_in(&en, TabChipState::Lone),
            "Tool tabs, expanded; they are the only tabs open, so they cannot be folded away"
        );
        assert_eq!(
            tab_group_fold_entry_in(&en, false, false),
            "Collapse this folder's tabs"
        );
        assert_eq!(
            tab_group_fold_entry_in(&en, false, true),
            "Expand this folder's tabs"
        );
        assert_eq!(
            tab_group_fold_entry_in(&en, true, false),
            "Collapse the tool tabs"
        );
        assert_eq!(
            tab_group_fold_entry_in(&en, true, true),
            "Expand the tool tabs"
        );
        assert_eq!(
            tab_group_close_entry_in(&en, false),
            "Close this folder's tabs"
        );
        assert_eq!(tab_group_close_entry_in(&en, true), "Close the tool tabs");
        assert_eq!(
            tree_move_entry_in(&en, false),
            ("Move up".to_owned(), "Alt+Up".to_owned())
        );
        assert_eq!(
            tree_move_entry_in(&en, true),
            ("Move down".to_owned(), "Alt+Down".to_owned())
        );

        let fr = loader_in("fr");
        assert_eq!(
            tab_tools_chip_text_in(&fr, TabChipState::Folded),
            "Onglets d'outils, repliés"
        );
        assert_eq!(
            tab_group_fold_entry_in(&fr, true, true),
            "Déplier les onglets d'outils"
        );
        assert_eq!(
            tab_group_close_entry_in(&fr, true),
            "Fermer les onglets d'outils"
        );
        assert_eq!(
            tree_move_entry_in(&fr, true),
            ("Descendre".to_owned(), "Alt+Bas".to_owned())
        );

        let es = loader_in("es");
        assert_eq!(
            tab_tools_chip_text_in(&es, TabChipState::Open),
            "Pestañas de herramientas, expandidas"
        );
        assert_eq!(
            tab_group_fold_entry_in(&es, true, false),
            "Contraer las pestañas de herramientas"
        );
        assert_eq!(
            tree_move_entry_in(&es, false),
            ("Subir".to_owned(), "Alt+Flecha arriba".to_owned())
        );
    }

    const ALL_PROBLEMS: [heimdall_ssh::HostCertificateProblem; 11] = {
        use heimdall_ssh::HostCertificateProblem as P;
        [
            P::NotPresented,
            P::UnknownAuthority,
            P::NotAHostCertificate,
            P::CriticalOptions,
            P::WeakSignature,
            P::BadSignature,
            P::NotYetValid,
            P::Expired,
            P::NoPrincipals,
            P::PrincipalMismatch,
            P::KeyNotOffered,
        ]
    };

    #[test]
    fn every_certificate_problem_has_its_own_sentence() {
        let notes: Vec<String> = ALL_PROBLEMS
            .into_iter()
            .map(host_certificate_note)
            .collect();
        for note in &notes {
            assert!(note.starts_with("Host certificate not trusted: "), "{note}");
            assert!(note.ends_with('.'), "{note}");
        }
        let mut distinct = notes.clone();
        distinct.sort();
        distinct.dedup();
        assert_eq!(distinct.len(), notes.len(), "{notes:?}");
    }

    #[test]
    fn the_host_key_errors_say_why_no_certificate_was_trusted_only_when_one_is_named() {
        let changed = |certificate| UiError::HostKeyChanged {
            target: None,
            recorded: "SHA256:old".to_owned(),
            offered: "SHA256:new".to_owned(),
            certificate,
        };
        let changed_at = |certificate| UiError::HostKeyChanged {
            target: Some(heimdall_app::ServerAddress {
                host: "a.lab".to_owned(),
                port: 22,
            }),
            recorded: "SHA256:old".to_owned(),
            offered: "SHA256:new".to_owned(),
            certificate,
        };
        let algorithm = |certificate| UiError::HostKeyAlgorithmMismatch {
            recorded: vec!["ssh-ed25519".to_owned()],
            certificate,
        };
        let problem = heimdall_ssh::HostCertificateProblem::Expired;
        let note = host_certificate_note(problem);
        for (plain, with) in [
            (error(&changed(None)), error(&changed(Some(problem)))),
            (error(&changed_at(None)), error(&changed_at(Some(problem)))),
            (error(&algorithm(None)), error(&algorithm(Some(problem)))),
        ] {
            assert!(!plain.contains("Host certificate not trusted"), "{plain}");
            assert_eq!(with, format!("{plain} {note}"));
        }
    }

    #[test]
    fn a_missing_host_key_type_says_where_the_old_keys_are_removed() {
        for language in ["en", "es", "fr"] {
            let loader = loader_in(language);
            let page = i18n_embed_fl::fl!(loader, "ui-trusted-host-keys-title");
            let said = i18n_embed_fl::fl!(
                loader,
                "ui-error-hostkey-algorithm",
                recorded = "ssh-ed25519"
            );
            assert!(said.contains(&page), "{language}: {said}");
        }
    }
}
