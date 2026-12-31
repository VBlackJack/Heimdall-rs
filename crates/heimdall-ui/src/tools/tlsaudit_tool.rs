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

//! The SSL/TLS Auditor tool, as the C# `TlsAuditView` and `TlsAuditViewModel`:
//! probes a target host and port for TLS protocol support (SSL 3.0 through TLS 1.3),
//! enumerates TLS 1.2 cipher suites, inspects the server certificate, calculates
//! a security grade (A+ through F), and generates granular findings and recommendations.

#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_precision_loss,
    clippy::doc_markdown,
    clippy::fn_params_excessive_bools,
    clippy::module_name_repetitions,
    clippy::redundant_closure_for_method_calls,
    clippy::too_many_lines
)]

use std::time::Duration;

use heimdall_app::TabId;
use heimdall_app::tool_route::ToolRoute;
use heimdall_core::tools::tls_audit::{
    self, CipherStrength, KNOWN_TLS12_CIPHER_SUITES, PROTOCOL_DEFINITIONS, SuiteVerdict,
    Tls12SuiteLoop, TlsAuditResult, TlsCertificateSummary, TlsCipherInfo, TlsFinding,
    TlsFindingKind, TlsFindingSeverity, TlsGrade, TlsProbeStatus, TlsProtocol, TlsProtocolRating,
    TlsProtocolTestResult,
};
use iced::futures::SinkExt as _;
use iced::widget::{column, container, progress_bar, row, text, text_input};
use iced::{Alignment, Background, Border, Element, Length, Task, Theme};

use super::LocalizedText;
use super::tls_probe::{
    self, chosen_suite, probe_handshake_flight, probe_hello, probe_weak_suites,
};
use super::{CopySlot, ToolMessage, ToolPane, key_parts};
use crate::i18n::fl;
use crate::shell::Message;
use crate::styles;
use crate::tokens::{font_size, radius, spacing};

/// Probe connection timeout.
const PROBE_TIMEOUT: Duration = Duration::from_secs(5);

/// Height of the progress bar in the auditing banner.
const PROGRESS_HEIGHT: f32 = 4.0;

/// Messages dispatched by the TLS Auditor.
#[derive(Debug, Clone)]
pub enum TlsAuditMessage {
    /// Target host name or IP address edited.
    HostChanged(String),
    /// Target port edited.
    PortChanged(String),
    /// Start auditing the target.
    Audit,
    /// Cancel the ongoing audit.
    Cancel,
    /// Progress update during audit: (audit_id, percent 0.0..=1.0, step description).
    Progress(u64, f32, LocalizedText),
    /// The audit finished with success or failure: (audit_id, result).
    Finished(u64, Result<TlsAuditResult, LocalizedText>),
    /// Copy the full text report to clipboard.
    CopyReport,
}

/// The TLS Auditor view state.
pub struct TlsAuditPane {
    host: String,
    port: String,
    is_auditing: bool,
    progress: Option<(f32, LocalizedText)>,
    error: Option<LocalizedText>,
    result: Option<TlsAuditResult>,
    report_text: String,
    audit_id: u64,
}

impl Default for TlsAuditPane {
    fn default() -> Self {
        Self {
            host: String::new(),
            port: "443".to_owned(),
            is_auditing: false,
            progress: None,
            error: None,
            result: None,
            report_text: String::new(),
            audit_id: 0,
        }
    }
}

impl std::fmt::Debug for TlsAuditPane {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TlsAuditPane")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("is_auditing", &self.is_auditing)
            .field("has_result", &self.result.is_some())
            .field("error", &self.error)
            .finish_non_exhaustive()
    }
}

/// The outcome of updating the TLS Auditor.
#[derive(Debug)]
pub enum Outcome {
    None,
    Copy(CopySlot, String),
    Task(Task<Message>),
}

impl TlsAuditPane {
    /// Applies `message` and returns the outcome.
    pub fn update(
        &mut self,
        message: TlsAuditMessage,
        tab: TabId,
        via: Option<ToolRoute>,
    ) -> Outcome {
        match message {
            TlsAuditMessage::HostChanged(host) => {
                self.host = host;
                Outcome::None
            }
            TlsAuditMessage::PortChanged(port) => {
                self.port = port;
                Outcome::None
            }
            TlsAuditMessage::Cancel => {
                self.audit_id = self.audit_id.wrapping_add(1);
                self.is_auditing = false;
                self.progress = None;
                Outcome::None
            }
            TlsAuditMessage::Audit => {
                if self.is_auditing {
                    return Outcome::None;
                }

                let trimmed_host = self.host.trim();
                if trimmed_host.is_empty() {
                    self.error = Some(LocalizedText::new(|| {
                        fl!("ui-tool-tlsaudit-error-host-required")
                    }));
                    self.result = None;
                    self.report_text.clear();
                    return Outcome::None;
                }

                let parsed_port = match self.port.trim().parse::<u16>() {
                    Ok(p) if p > 0 => p,
                    _ => {
                        self.error = Some(LocalizedText::new(|| {
                            fl!("ui-tool-tlsaudit-error-invalid-port")
                        }));
                        self.result = None;
                        self.report_text.clear();
                        return Outcome::None;
                    }
                };

                self.error = None;
                self.result = None;
                self.report_text.clear();
                self.is_auditing = true;
                self.audit_id = self.audit_id.wrapping_add(1);
                let current_id = self.audit_id;

                self.progress = Some((
                    0.0,
                    LocalizedText::new(|| {
                        fl!(
                            "ui-tool-tlsaudit-progress",
                            step = PROTOCOL_DEFINITIONS[0].name()
                        )
                    }),
                ));

                let host_str = trimmed_host.to_owned();
                let task = Task::run(
                    audit_stream(host_str, parsed_port, current_id, via),
                    move |msg| Message::Tool(tab, ToolMessage::TlsAudit(msg)),
                );
                Outcome::Task(task)
            }
            TlsAuditMessage::Progress(id, fraction, description) => {
                if id == self.audit_id && self.is_auditing {
                    self.progress = Some((fraction, description));
                }
                Outcome::None
            }
            TlsAuditMessage::Finished(id, outcome) => {
                if id == self.audit_id && self.is_auditing {
                    self.is_auditing = false;
                    self.progress = None;
                    match outcome {
                        Ok(res) => {
                            let parsed_port = self.port.trim().parse::<u16>().unwrap_or(443);
                            self.report_text =
                                format_report_text(self.host.trim(), parsed_port, &res);
                            self.result = Some(res);
                            self.error = None;
                        }
                        Err(err) => {
                            self.error = Some(err);
                            self.result = None;
                            self.report_text.clear();
                        }
                    }
                }
                Outcome::None
            }
            TlsAuditMessage::CopyReport => {
                if !self.report_text.is_empty() {
                    return Outcome::Copy(CopySlot::TlsAuditReport, self.report_text.clone());
                }
                Outcome::None
            }
        }
    }

    /// Renders the TLS Auditor tool page.
    pub fn view<'a>(&'a self, tab: TabId, state: &ToolPane, theme: &Theme) -> Element<'a, Message> {
        let send = move |msg| Message::Tool(tab, ToolMessage::TlsAudit(msg));

        let host_input = text_input(&fl!("ui-tool-tlsaudit-host"), &self.host)
            .font(super::BOX_FONT)
            .size(font_size::BODY_LARGE)
            .padding(super::INPUT_PADDING)
            .style(styles::text_input)
            .on_input(move |h| send(TlsAuditMessage::HostChanged(h)))
            .on_submit(send(TlsAuditMessage::Audit));

        let port_input = text_input(&fl!("ui-tool-tlsaudit-port"), &self.port)
            .font(super::BOX_FONT)
            .size(font_size::BODY_LARGE)
            .padding(super::INPUT_PADDING)
            .width(Length::Fixed(90.0))
            .style(styles::text_input)
            .on_input(move |p| send(TlsAuditMessage::PortChanged(p)))
            .on_submit(send(TlsAuditMessage::Audit));

        let audit_button = if self.is_auditing {
            super::action_button(
                fl!("ui-tool-tlsaudit-cancel"),
                false,
                Some(send(TlsAuditMessage::Cancel)),
            )
        } else {
            super::action_button(
                fl!("ui-tool-tlsaudit-audit"),
                true,
                Some(send(TlsAuditMessage::Audit)),
            )
        };

        let controls_row = row![
            column![super::field_label(fl!("ui-tool-tlsaudit-host")), host_input]
                .spacing(spacing::XS)
                .width(Length::Fill),
            column![super::field_label(fl!("ui-tool-tlsaudit-port")), port_input]
                .spacing(spacing::XS)
                .width(Length::Fixed(90.0)),
            container(audit_button).align_y(Alignment::End),
        ]
        .spacing(spacing::SM)
        .align_y(Alignment::End);

        let input_card = key_parts::card(column![controls_row]);

        let mut body_col = column![input_card].spacing(spacing::MD);

        if let Some(err) = &self.error {
            body_col = body_col.push(
                container(
                    text(err.text())
                        .size(font_size::BODY)
                        .style(styles::error_text),
                )
                .padding(spacing::MD)
                .style(styles::card),
            );
        }

        if self.is_auditing {
            if let Some((fraction, desc)) = &self.progress {
                let progress_col = column![
                    row![
                        text(desc.text())
                            .size(font_size::BODY)
                            .style(text::secondary)
                            .width(Length::Fill),
                        text(format!("{:.0}%", fraction * 100.0))
                            .size(font_size::BODY)
                            .style(text::secondary),
                    ]
                    .align_y(Alignment::Center),
                    progress_bar(0.0..=1.0, *fraction)
                        .length(Length::Fill)
                        .girth(PROGRESS_HEIGHT)
                        .style(styles::progress),
                ]
                .spacing(spacing::SM);

                body_col = body_col.push(
                    container(progress_col)
                        .padding(spacing::MD)
                        .style(styles::card),
                );
            }
        } else if self.result.is_none() && self.error.is_none() {
            body_col = body_col.push(super::empty_state(fl!("ui-tool-tlsaudit-empty-state")));
        }

        if let Some(res) = &self.result {
            let grade_row = self.grade_badge_row(res.grade);
            let protocols_card = self.protocols_card(&res.protocols, theme);
            let ciphers_card = self.ciphers_card(&res.ciphers, theme);
            let cert_card = res
                .certificate
                .as_ref()
                .map(|cert| self.certificate_card(cert));
            let findings_card = self.findings_card(&res.findings, theme);

            let copy_btn = super::copy_button(
                fl!("ui-tool-tlsaudit-copy-report"),
                state.copied(CopySlot::TlsAuditReport),
                send(TlsAuditMessage::CopyReport),
                super::COPY_PADDING,
            );

            body_col = body_col.push(grade_row);
            body_col = body_col.push(protocols_card);
            if !res.ciphers.is_empty() {
                body_col = body_col.push(ciphers_card);
            }
            if let Some(card) = cert_card {
                body_col = body_col.push(card);
            }
            body_col = body_col.push(findings_card);
            body_col = body_col.push(container(copy_btn).align_x(Alignment::Start));
        }

        super::content_column(body_col)
    }

    fn grade_badge_row<'a>(&'a self, grade: TlsGrade) -> Element<'a, Message> {
        let grade_str = tls_audit::grade_to_str(grade);

        let badge = container(
            text(format!("{}: {}", fl!("ui-tool-tlsaudit-grade"), grade_str))
                .size(font_size::SUBTITLE)
                .font(styles::SEMIBOLD)
                .style(move |t: &Theme| match grade {
                    TlsGrade::APlus | TlsGrade::A => text::Style {
                        color: Some(styles::success_text_color(t)),
                    },
                    TlsGrade::B | TlsGrade::C => text::Style {
                        color: Some(styles::warning_text_color(t)),
                    },
                    TlsGrade::D | TlsGrade::F => text::Style {
                        color: Some(styles::error_text_color(t)),
                    },
                    TlsGrade::T => text::Style {
                        color: Some(styles::neutral_badge(t).text),
                    },
                }),
        )
        .padding([8.0, 16.0])
        .style(move |t: &Theme| {
            let palette = t.extended_palette();
            let (bg, border_color) = match grade {
                TlsGrade::APlus | TlsGrade::A => {
                    (palette.success.weak.color, palette.success.base.color)
                }
                TlsGrade::B | TlsGrade::C => {
                    (palette.warning.weak.color, palette.warning.base.color)
                }
                TlsGrade::D | TlsGrade::F => (palette.danger.weak.color, palette.danger.base.color),
                TlsGrade::T => {
                    let neutral = styles::neutral_badge(t);
                    (neutral.fill, neutral.border)
                }
            };
            container::Style {
                background: Some(Background::Color(bg)),
                border: Border {
                    radius: radius::SM.into(),
                    width: 1.0,
                    color: border_color,
                },
                ..container::Style::default()
            }
        });

        row![badge].into()
    }

    fn protocols_card<'a>(
        &'a self,
        protocols: &'a [TlsProtocolTestResult],
        _theme: &Theme,
    ) -> Element<'a, Message> {
        let mut card_col = column![key_parts::section_title(fl!("ui-tool-tlsaudit-protocols"))]
            .spacing(spacing::SM);

        for p in protocols {
            let status_text = status_label(p.status);

            // Not tested is neither good nor bad: nothing is said of the version.
            let verdict = match (p.status, p.rating) {
                (TlsProbeStatus::NotTested, _) => None,
                (status, TlsProtocolRating::Strong) => Some(status == TlsProbeStatus::Supported),
                (status, TlsProtocolRating::Weak | TlsProtocolRating::Critical) => {
                    Some(status != TlsProbeStatus::Supported)
                }
            };

            let badge = container(
                text(status_text)
                    .size(font_size::CAPTION)
                    .font(styles::SEMIBOLD)
                    .style(move |t: &Theme| text::Style {
                        color: Some(match verdict {
                            Some(true) => styles::success_text_color(t),
                            Some(false) => styles::error_text_color(t),
                            None => styles::neutral_badge(t).text,
                        }),
                    }),
            )
            .padding([2.0, 8.0])
            .style(move |t: &Theme| {
                let palette = t.extended_palette();
                let (bg, border_color) = match verdict {
                    Some(true) => (palette.success.weak.color, palette.success.base.color),
                    Some(false) => (palette.danger.weak.color, palette.danger.base.color),
                    None => {
                        let neutral = styles::neutral_badge(t);
                        (neutral.fill, neutral.border)
                    }
                };
                container::Style {
                    background: Some(Background::Color(bg)),
                    border: Border {
                        radius: radius::SM.into(),
                        width: 1.0,
                        color: border_color,
                    },
                    ..container::Style::default()
                }
            });

            let item = row![
                text(&p.name)
                    .font(super::BOX_FONT)
                    .size(font_size::BODY)
                    .width(Length::Fill),
                badge,
            ]
            .align_y(Alignment::Center);

            card_col = card_col.push(item);
        }

        key_parts::card(card_col)
    }

    fn ciphers_card<'a>(
        &'a self,
        ciphers: &'a [TlsCipherInfo],
        _theme: &Theme,
    ) -> Element<'a, Message> {
        let mut card_col =
            column![key_parts::section_title(fl!("ui-tool-tlsaudit-ciphers"))].spacing(spacing::SM);

        for c in ciphers {
            let strength_text = match c.strength {
                CipherStrength::Strong => fl!("ui-tool-tlsaudit-strong"),
                CipherStrength::Acceptable => fl!("ui-tool-tlsaudit-acceptable"),
                CipherStrength::Weak => fl!("ui-tool-tlsaudit-weak"),
            };

            let strength = c.strength;
            let badge = container(
                text(strength_text)
                    .size(font_size::CAPTION)
                    .font(styles::SEMIBOLD)
                    .style(move |t: &Theme| match strength {
                        CipherStrength::Strong => text::Style {
                            color: Some(styles::success_text_color(t)),
                        },
                        CipherStrength::Acceptable => text::Style {
                            color: Some(styles::warning_text_color(t)),
                        },
                        CipherStrength::Weak => text::Style {
                            color: Some(styles::error_text_color(t)),
                        },
                    }),
            )
            .padding([2.0, 8.0])
            .style(move |t: &Theme| {
                let palette = t.extended_palette();
                let (bg, border_color) = match strength {
                    CipherStrength::Strong => {
                        (palette.success.weak.color, palette.success.base.color)
                    }
                    CipherStrength::Acceptable => {
                        (palette.warning.weak.color, palette.warning.base.color)
                    }
                    CipherStrength::Weak => (palette.danger.weak.color, palette.danger.base.color),
                };
                container::Style {
                    background: Some(Background::Color(bg)),
                    border: Border {
                        radius: radius::SM.into(),
                        width: 1.0,
                        color: border_color,
                    },
                    ..container::Style::default()
                }
            });

            let details = format!("{}/{}/{}", c.key_exchange, c.authentication, c.encryption);

            let item = row![
                text(&c.suite_name)
                    .font(super::BOX_FONT)
                    .size(font_size::BODY)
                    .width(Length::Fill),
                text(details)
                    .size(font_size::CAPTION)
                    .style(text::secondary),
                badge,
            ]
            .spacing(spacing::SM)
            .align_y(Alignment::Center);

            card_col = card_col.push(item);
        }

        key_parts::card(card_col)
    }

    fn certificate_card<'a>(&'a self, cert: &'a TlsCertificateSummary) -> Element<'a, Message> {
        let mut card_col = column![key_parts::section_title(fl!(
            "ui-tool-tlsaudit-cert-section"
        ))]
        .spacing(spacing::SM);

        let bits_str = if cert.key_size_bits > 0 {
            fl!("ui-tool-tlsaudit-bits", bits = cert.key_size_bits)
        } else {
            String::new()
        };

        let rows = [
            (fl!("ui-tool-tlsaudit-cert-subject"), cert.subject.clone()),
            (fl!("ui-tool-tlsaudit-cert-issuer"), cert.issuer.clone()),
            (fl!("ui-tool-tlsaudit-cert-expires"), cert.not_after.clone()),
            (fl!("ui-tool-tlsaudit-cert-key-size"), bits_str),
        ];

        for (label, value) in rows {
            if !value.is_empty() {
                let item = row![
                    text(label)
                        .size(font_size::BODY)
                        .style(text::secondary)
                        .width(super::RESULT_LABEL_WIDTH),
                    iced::widget::space().width(super::RESULT_LABEL_GAP),
                    text(value)
                        .font(super::BOX_FONT)
                        .size(font_size::BODY)
                        .width(Length::Fill),
                ]
                .align_y(Alignment::Center);

                card_col = card_col.push(item);
            }
        }

        key_parts::card(card_col)
    }

    fn findings_card<'a>(
        &'a self,
        findings: &'a [TlsFinding],
        _theme: &Theme,
    ) -> Element<'a, Message> {
        let mut card_col = column![key_parts::section_title(fl!("ui-tool-tlsaudit-findings"))]
            .spacing(spacing::SM);

        for f in findings {
            let (icon, is_error, is_warn) = match f.severity {
                TlsFindingSeverity::Pass => ("\u{2714}", false, false),
                TlsFindingSeverity::Info => ("\u{2139}", false, false),
                TlsFindingSeverity::Warning => ("\u{26A0}", false, true),
                TlsFindingSeverity::Critical => ("\u{26A0}", true, false),
            };

            let msg = finding_message(&f.kind);

            let icon_text = text(icon)
                .font(styles::SEMIBOLD)
                .size(font_size::BODY)
                .style(move |t: &Theme| text::Style {
                    color: Some(if is_error {
                        styles::error_text_color(t)
                    } else if is_warn {
                        styles::warning_text_color(t)
                    } else {
                        styles::success_text_color(t)
                    }),
                });

            let item = row![
                container(icon_text).width(Length::Fixed(24.0)),
                text(msg)
                    .size(font_size::BODY)
                    .style(styles::accent_text)
                    .width(Length::Fill),
            ]
            .align_y(Alignment::Center);

            card_col = card_col.push(item);
        }

        key_parts::card(card_col)
    }
}

/// Translates a [`TlsFindingKind`] to its localized user-facing message.
fn finding_message(kind: &TlsFindingKind) -> String {
    match kind {
        TlsFindingKind::Ssl3Supported => fl!("ui-tool-tlsaudit-finding-ssl3"),
        TlsFindingKind::Tls10Supported => fl!("ui-tool-tlsaudit-finding-tls10"),
        TlsFindingKind::Tls11Supported => fl!("ui-tool-tlsaudit-finding-tls11"),
        TlsFindingKind::NoTls13 => fl!("ui-tool-tlsaudit-finding-no-tls13"),
        TlsFindingKind::Tls13NotTested => fl!("ui-tool-tlsaudit-finding-tls13-not-tested"),
        TlsFindingKind::CiphersNotTested => fl!("ui-tool-tlsaudit-finding-ciphers-not-tested"),
        TlsFindingKind::WeakCipher(suite) => {
            fl!(
                "ui-tool-tlsaudit-finding-weak-cipher",
                suite = suite.as_str()
            )
        }
        TlsFindingKind::NoPfs => fl!("ui-tool-tlsaudit-finding-no-pfs"),
        TlsFindingKind::AllGood => fl!("ui-tool-tlsaudit-finding-all-good"),
    }
}

/// The localized word for a probe status.
fn status_label(status: TlsProbeStatus) -> String {
    match status {
        TlsProbeStatus::Supported => fl!("ui-tool-tlsaudit-supported"),
        TlsProbeStatus::NotSupported => fl!("ui-tool-tlsaudit-not-supported"),
        TlsProbeStatus::NotTested => fl!("ui-tool-tlsaudit-not-tested"),
    }
}

/// Formats the complete audit report suitable for clipboard copying.
fn format_report_text(host: &str, port: u16, res: &TlsAuditResult) -> String {
    let mut sb = String::new();
    sb.push_str(&fl!(
        "ui-tool-tlsaudit-report-title",
        host = host,
        port = port
    ));
    sb.push('\n');
    sb.push_str(&fl!(
        "ui-tool-tlsaudit-report-grade",
        grade = tls_audit::grade_to_str(res.grade)
    ));
    sb.push_str("\n\n");

    sb.push_str(&fl!("ui-tool-tlsaudit-report-protocols"));
    sb.push('\n');
    for proto in &res.protocols {
        let status = status_label(proto.status);
        sb.push_str(&format!("  {}: {}\n", proto.name, status));
    }
    sb.push('\n');

    if !res.ciphers.is_empty() {
        sb.push_str(&fl!("ui-tool-tlsaudit-report-ciphers"));
        sb.push('\n');
        for cipher in &res.ciphers {
            sb.push_str(&format!(
                "  {}  [{}/{}/{}]\n",
                cipher.suite_name, cipher.key_exchange, cipher.authentication, cipher.encryption
            ));
        }
        sb.push('\n');
    }

    if let Some(cert) = &res.certificate {
        sb.push_str(&fl!("ui-tool-tlsaudit-report-cert"));
        sb.push('\n');
        sb.push_str(&format!(
            "  {}: {}\n",
            fl!("ui-tool-tlsaudit-cert-subject"),
            cert.subject
        ));
        sb.push_str(&format!(
            "  {}: {}\n",
            fl!("ui-tool-tlsaudit-cert-issuer"),
            cert.issuer
        ));
        sb.push_str(&format!(
            "  {}: {}\n",
            fl!("ui-tool-tlsaudit-cert-expires"),
            cert.not_after
        ));
        if cert.key_size_bits > 0 {
            sb.push_str(&format!(
                "  {}: {}\n",
                fl!("ui-tool-tlsaudit-cert-key-size"),
                fl!("ui-tool-tlsaudit-bits", bits = cert.key_size_bits)
            ));
        }
        sb.push('\n');
    }

    if !res.findings.is_empty() {
        sb.push_str(&fl!("ui-tool-tlsaudit-report-findings"));
        sb.push('\n');
        for finding in &res.findings {
            let icon = match finding.severity {
                TlsFindingSeverity::Pass => "\u{2714}",
                TlsFindingSeverity::Info => "\u{2139}",
                TlsFindingSeverity::Warning | TlsFindingSeverity::Critical => "\u{26A0}",
            };
            let msg = finding_message(&finding.kind);
            sb.push_str(&format!("  {} {}\n", icon, msg));
        }
    }

    sb
}

/// Asynchronous streaming probe execution.
///
/// Through `via` the gateway is opened first and every probe is a channel it opens onward,
/// the host sent as typed for it to resolve; a gateway that cannot be opened ends the audit
/// with why, said, and nothing is then connected from here.
fn audit_stream(
    host: String,
    port: u16,
    audit_id: u64,
    via: Option<ToolRoute>,
) -> impl iced::futures::Stream<Item = TlsAuditMessage> {
    iced::stream::channel(16, async move |mut out| {
        let gateway = match via {
            Some(route) => match route.open().await {
                Ok(gateway) => Some(gateway),
                Err(error) => {
                    let said = super::route_bar::localized_failure(error);
                    let _ = out
                        .send(TlsAuditMessage::Finished(audit_id, Err(said)))
                        .await;
                    return;
                }
            },
            None => None,
        };
        let gateway = gateway.as_ref();
        // The protocols, the 19 suites, the weak suites and the certificate.
        let total_steps = (PROTOCOL_DEFINITIONS.len() + KNOWN_TLS12_CIPHER_SUITES.len() + 2) as f32;
        let mut current_step = 0.0f32;

        let mut outcomes = Vec::with_capacity(PROTOCOL_DEFINITIONS.len());
        let mut any_connected = false;
        let mut last_error = String::new();

        // 1. Probe protocols. The verdicts are read once all are made: a reset is a refusal
        // only when the same host has answered another probe.
        for proto in PROTOCOL_DEFINITIONS {
            current_step += 1.0;
            let percent = current_step / total_steps;
            let step = proto.name();
            let desc = LocalizedText::new(move || fl!("ui-tool-tlsaudit-progress", step = step));
            let _ = out
                .send(TlsAuditMessage::Progress(audit_id, percent, desc))
                .await;

            let probe = probe_hello(
                gateway,
                &host,
                port,
                proto,
                tls_probe::version_probe_suites(proto),
                PROBE_TIMEOUT,
            )
            .await;
            if probe.reached() {
                any_connected = true;
            } else if let Some(error) = &probe.error {
                last_error.clone_from(error);
            }
            outcomes.push(probe.outcome);
        }

        if !any_connected {
            let err_msg = LocalizedText::new(move || {
                fl!(
                    "ui-tool-tlsaudit-error-connection",
                    error = last_error.as_str()
                )
            });
            let _ = out
                .send(TlsAuditMessage::Finished(audit_id, Err(err_msg)))
                .await;
            return;
        }

        let protocol_results: Vec<TlsProtocolTestResult> = PROTOCOL_DEFINITIONS
            .iter()
            .zip(tls_audit::classify_outcomes(&outcomes))
            .map(|(proto, status)| TlsProtocolTestResult {
                name: proto.name().to_owned(),
                status,
                rating: proto.rating(),
            })
            .collect();

        // 2. Probe cipher suites (if TLS 1.2 is supported). Every suite is offered alone: the
        // host has answered TLS 1.2, so a closed connection is a refusal of that suite.
        let mut cipher_results = Vec::new();
        let mut cert_der: Option<Vec<u8>> = None;
        let mut tls12_loop = None;

        if protocol_results
            .iter()
            .any(|p| p.name == TlsProtocol::Tls12.name() && p.supported())
        {
            let mut any_not_tested = false;
            let mut accepted = 0;
            for suite in KNOWN_TLS12_CIPHER_SUITES {
                current_step += 1.0;
                let percent = current_step / total_steps;
                let desc = LocalizedText::new(|| fl!("ui-tool-tlsaudit-progress-ciphers"));
                let _ = out
                    .send(TlsAuditMessage::Progress(audit_id, percent, desc))
                    .await;

                let probe = probe_hello(
                    gateway,
                    &host,
                    port,
                    TlsProtocol::Tls12,
                    &[suite.id],
                    PROBE_TIMEOUT,
                )
                .await;
                // A suite counts only when the server chose the very suite offered.
                let chosen = probe.answer.as_deref().and_then(chosen_suite);
                match tls_audit::suite_verdict(probe.outcome, chosen, suite.id) {
                    SuiteVerdict::Accepted => {
                        accepted += 1;
                        cipher_results.push(tls_audit::build_cipher_info(suite.name));
                        if cert_der.is_none() {
                            cert_der = probe
                                .answer
                                .and_then(|r| tls_audit::extract_certificate_from_handshake(&r));
                        }
                    }
                    SuiteVerdict::NotTested => any_not_tested = true,
                    SuiteVerdict::Rejected => {}
                }
            }
            tls12_loop = Some(Tls12SuiteLoop {
                any_not_tested,
                accepted,
            });
        }

        // 3. Probe the weak suites at the highest version spoken up to TLS 1.2, with repeated
        // multi-suite offers (export, DES, 3DES, RC4, NULL, anonymous).
        current_step += 1.0;
        let mut weak_completed = None;
        if let Some(weak_protocol) = tls_audit::highest_weak_probe_protocol(&protocol_results) {
            let desc = LocalizedText::new(|| fl!("ui-tool-tlsaudit-progress-ciphers"));
            let _ = out
                .send(TlsAuditMessage::Progress(
                    audit_id,
                    current_step / total_steps,
                    desc,
                ))
                .await;
            let weak = probe_weak_suites(gateway, &host, port, weak_protocol, PROBE_TIMEOUT).await;
            for suite in weak.accepted {
                if let Some(name) = tls_audit::weak_suite_name(suite)
                    && cipher_results.iter().all(|c| c.suite_name != name)
                {
                    cipher_results.push(tls_audit::build_cipher_info(name));
                }
            }
            weak_completed = Some(weak.completed);
        }

        let ciphers_tested =
            tls_audit::ciphers_tested(&protocol_results, tls12_loop, weak_completed);

        // 4. Extract certificate if not already done
        if cert_der.is_none() {
            let full_hello = tls_audit::build_client_hello(
                TlsProtocol::Tls12,
                &host,
                &tls_probe::TLS12_VERSION_SUITES,
            );
            if let Ok(Some(flight)) =
                probe_handshake_flight(gateway, &host, port, &full_hello, PROBE_TIMEOUT).await
            {
                cert_der = tls_audit::extract_certificate_from_handshake(&flight);
            }
        }

        let cert_summary = cert_der.and_then(|der| {
            sealvault::cert::inspect(&der).map(|c| TlsCertificateSummary {
                subject: c.subject,
                issuer: c.issuer,
                not_after: c.not_after,
                key_size_bits: c.key_size_bits,
            })
        });

        let grade = tls_audit::calculate_grade(&protocol_results, &cipher_results, ciphers_tested);
        let findings =
            tls_audit::build_findings(&protocol_results, &cipher_results, ciphers_tested);

        let final_result = TlsAuditResult {
            grade,
            protocols: protocol_results,
            ciphers: cipher_results,
            certificate: cert_summary,
            findings,
        };

        let _ = out
            .send(TlsAuditMessage::Finished(audit_id, Ok(final_result)))
            .await;
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_is_said_is_written_when_shown() {
        use super::super::localized_text::support::{deferred, tool_tab};

        let tab = tool_tab();
        let mut pane = TlsAuditPane::default();
        let _ = pane.update(TlsAuditMessage::Audit, tab, None);
        assert!(deferred(pane.error.as_ref()), "no host");
        pane.host = "tls.lab".to_owned();
        pane.port = "0".to_owned();
        let _ = pane.update(TlsAuditMessage::Audit, tab, None);
        assert!(deferred(pane.error.as_ref()), "a refused port");
    }
}
