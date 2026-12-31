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

//! The SSH Server Audit tool, as the C# `SshServerAuditView` and `SshServerAuditViewModel`
//! (`SSHSERVERAUDIT`): reads the identification banner and the `SSH_MSG_KEXINIT` algorithm
//! lists of one host and port without authenticating, grades them (A+ to F, ANSSI /
//! `SecNumCloud`, post-quantum, strict KEX), and offers the report as text, HTML and CSV and an
//! `sshd_config` hardening drop-in.
//!
//! The probe connects from this computer, or through the gateway picked in "Route via".
//!
//! The server is hostile: its banner and every algorithm name go through `visible_text` before
//! they are graded, shown or exported.

#![allow(
    clippy::doc_markdown,
    clippy::module_name_repetitions,
    clippy::too_many_lines
)]

use heimdall_app::tool_route::ToolRoute;
use heimdall_app::{App, TabId, visible_text};
use heimdall_core::profile::ProfileId;
use heimdall_core::tools::net_host::checked_host;
use heimdall_core::tools::net_input::parse_port;
use heimdall_core::tools::ssh_server_audit::{
    self as audit, AlgorithmNote, Category, Finding, FindingKind, Grade, KexInitSnapshot, Rating,
    Report, ReportLabels, Sentences, Severity,
};
use heimdall_ssh::kex_probe::{self, ProbeError};
use iced::widget::{column, container, row, text, text_input};
use iced::{Alignment, Background, Border, Element, Length, Task, Theme};

mod batch;

pub use batch::BatchMessage;

use super::LocalizedText;
use super::file_export::FileExport;
use super::route_bar::localized_failure;
use super::{CopySlot, ToolMessage, ToolPane, key_parts};
use crate::i18n::fl;
use crate::shell::Message;
use crate::styles;
use crate::tokens::{font_size, radius, spacing};

/// The port the field starts with, as the C# `SshServerAuditViewModel`.
const DEFAULT_PORT: &str = "22";

/// The width of the port field.
const PORT_WIDTH: f32 = 90.0;

/// The width of the marks of the findings.
const MARK_WIDTH: f32 = 24.0;

/// The width of the category and rating columns of the algorithm list.
const COLUMN_WIDTH: f32 = 110.0;

/// What the dialog's suggested names start with, as the C# `ssh-audit-{host}`.
const EXPORT_PREFIX: &str = "ssh-audit";

/// The marks of the findings, as the C# view.
const PASS_MARK: &str = "\u{2714}";
const INFO_MARK: &str = "\u{2139}";
const WARN_MARK: &str = "\u{26A0}";

/// Messages dispatched by the SSH Server Audit.
#[derive(Debug, Clone)]
pub enum SshServerAuditMessage {
    /// Target host edited.
    HostChanged(String),
    /// Target port edited.
    PortChanged(String),
    /// Start the audit.
    Audit,
    /// Give up on the audit running.
    Cancel,
    /// The audit of run `id` ended.
    Finished(u64, Result<Box<Report>, ProbeFailure>),
    /// The gateway of run `id` could not be opened.
    RouteFailed(u64, LocalizedText),
    /// Copy the text report.
    CopyReport,
    /// Copy the `sshd_config` drop-in.
    CopyDropIn,
    /// Save the HTML report to a file.
    ExportHtml,
    /// Save the CSV report to a file.
    ExportCsv,
    /// The audit of several servers.
    Batch(BatchMessage),
}

/// Why a probe failed, by kind: the error text of a connection can carry a host name or an
/// address, so it is never shown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeFailure {
    /// The deadline passed.
    Timeout,
    /// The connection could not be opened.
    Connect,
    /// Anything else: a closed connection, or an answer that is not an SSH server's.
    Failed,
}

impl From<ProbeError> for ProbeFailure {
    fn from(error: ProbeError) -> Self {
        match error {
            ProbeError::TimedOut => Self::Timeout,
            ProbeError::Connect => Self::Connect,
            _ => Self::Failed,
        }
    }
}

impl ProbeFailure {
    /// The sentence that says it, as the C# `ToolSshServerAuditErrProbe*` ones.
    fn text(self) -> String {
        match self {
            Self::Timeout => fl!("ui-tool-sshserveraudit-error-timeout"),
            Self::Connect => fl!("ui-tool-sshserveraudit-error-connect"),
            Self::Failed => fl!("ui-tool-sshserveraudit-error-failed"),
        }
    }
}

/// What a message asks of the shell.
#[derive(Debug)]
pub enum Outcome {
    /// Nothing.
    None,
    /// Put this text on the clipboard.
    Copy(CopySlot, String),
    /// Run this.
    Task(Task<Message>),
    /// Save this export to the file the user picks.
    Save(FileExport),
}

/// The SSH Server Audit state.
pub struct SshServerAuditPane {
    host: String,
    port: String,
    auditing: bool,
    error: Option<LocalizedText>,
    report: Option<Report>,
    run: u64,
    /// The audit's task: dropped, it is aborted.
    handle: Option<iced::task::Handle>,
    /// The audit of several servers.
    batch: batch::Batch,
}

impl Default for SshServerAuditPane {
    fn default() -> Self {
        Self {
            host: String::new(),
            port: DEFAULT_PORT.to_owned(),
            auditing: false,
            error: None,
            report: None,
            run: 0,
            handle: None,
            batch: batch::Batch::default(),
        }
    }
}

impl std::fmt::Debug for SshServerAuditPane {
    /// The report holds what a server said: it is left out.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SshServerAuditPane")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("auditing", &self.auditing)
            .field("has_report", &self.report.is_some())
            .finish_non_exhaustive()
    }
}

/// What a message asks, before the shell's tab is known.
#[derive(Debug)]
enum Applied {
    None,
    Copy(CopySlot, String),
    Save(FileExport),
    /// Read this target; the answer is of run `run`.
    Probe {
        host: String,
        port: u16,
        run: u64,
    },
}

impl SshServerAuditPane {
    /// Whether something typed in it would be lost with its tab.
    pub(super) fn typed(&self) -> bool {
        self.batch.typed()
    }

    /// Applies `message` and returns what the shell is to do.
    pub fn update(
        &mut self,
        message: SshServerAuditMessage,
        tab: TabId,
        via: Option<ToolRoute>,
    ) -> Outcome {
        match self.apply(message) {
            Applied::None => Outcome::None,
            Applied::Copy(slot, content) => Outcome::Copy(slot, content),
            Applied::Save(export) => Outcome::Save(export),
            Applied::Probe { host, port, run } => {
                let task = Task::perform(probe_and_grade(host, port, via), move |result| {
                    let message = match result {
                        Ok(report) => SshServerAuditMessage::Finished(run, Ok(report)),
                        Err(Unread::Probe(failure)) => {
                            SshServerAuditMessage::Finished(run, Err(failure))
                        }
                        Err(Unread::Route(said)) => SshServerAuditMessage::RouteFailed(run, said),
                    };
                    Message::Tool(tab, ToolMessage::SshServerAudit(message))
                });
                let (task, handle) = task.abortable();
                self.handle = Some(handle.abort_on_drop());
                Outcome::Task(task)
            }
        }
    }

    /// Applies a message of the audit of several servers. `chosen` is the gateway picked in
    /// "Route via".
    pub fn update_batch(
        &mut self,
        message: BatchMessage,
        tab: TabId,
        app: &App,
        chosen: Option<&ProfileId>,
    ) -> Outcome {
        self.batch.update(message, tab, app, chosen)
    }

    /// The workspace locked: the audits stop, so that nothing goes on signing in to a
    /// gateway.
    pub fn gate(&mut self) {
        self.batch.gate();
        if self.auditing {
            self.run = self.run.wrapping_add(1);
            self.auditing = false;
            self.handle = None;
            self.report = None;
            self.error = Some(LocalizedText::new(|| {
                fl!("ui-tool-sshserveraudit-batch-locked")
            }));
        }
    }

    fn apply(&mut self, message: SshServerAuditMessage) -> Applied {
        match message {
            // Applied by `update_batch`, which reads the sessions.
            SshServerAuditMessage::Batch(_) => Applied::None,
            SshServerAuditMessage::HostChanged(host) => {
                self.host = host;
                Applied::None
            }
            SshServerAuditMessage::PortChanged(port) => {
                self.port = port;
                Applied::None
            }
            SshServerAuditMessage::Cancel => {
                self.run = self.run.wrapping_add(1);
                self.auditing = false;
                self.handle = None;
                Applied::None
            }
            SshServerAuditMessage::Audit => self.start(),
            SshServerAuditMessage::Finished(run, result) => {
                if run == self.run && self.auditing {
                    self.auditing = false;
                    match result {
                        Ok(report) => {
                            self.report = Some(*report);
                            self.error = None;
                        }
                        Err(failure) => {
                            self.report = None;
                            self.error = Some(LocalizedText::new(move || failure.text()));
                        }
                    }
                }
                Applied::None
            }
            SshServerAuditMessage::RouteFailed(run, said) => {
                if run == self.run && self.auditing {
                    self.auditing = false;
                    self.report = None;
                    self.error = Some(said);
                }
                Applied::None
            }
            SshServerAuditMessage::CopyReport => self.report.as_ref().map_or(Applied::None, |r| {
                Applied::Copy(CopySlot::SshServerAuditReport, text_report(r))
            }),
            SshServerAuditMessage::CopyDropIn => self.report.as_ref().map_or(Applied::None, |r| {
                Applied::Copy(
                    CopySlot::SshServerAuditDropIn,
                    audit::generate_hardening_drop_in(r),
                )
            }),
            SshServerAuditMessage::ExportHtml => self.report.as_ref().map_or(Applied::None, |r| {
                Applied::Save(FileExport::html(
                    CopySlot::SshServerAuditHtml,
                    fl!("ui-tool-sshserveraudit-export-html"),
                    EXPORT_PREFIX,
                    Some(&r.snapshot.host),
                    html_report(r),
                ))
            }),
            SshServerAuditMessage::ExportCsv => self.report.as_ref().map_or(Applied::None, |r| {
                Applied::Save(FileExport::csv(
                    CopySlot::SshServerAuditCsv,
                    fl!("ui-tool-sshserveraudit-export-csv"),
                    EXPORT_PREFIX,
                    Some(&r.snapshot.host),
                    audit::format_csv_report(r, &note_text, super::NEW_LINE),
                ))
            }),
        }
    }

    /// Checks the target as typed, as the C# `InputValidator`, and starts the probe.
    fn start(&mut self) -> Applied {
        if self.auditing {
            return Applied::None;
        }
        let Some(host) = checked_host(&self.host) else {
            return self.refuse(LocalizedText::new(|| {
                fl!("ui-tool-sshserveraudit-error-host")
            }));
        };
        let Some(port) = parse_port(&self.port) else {
            return self.refuse(LocalizedText::new(|| {
                fl!("ui-tool-sshserveraudit-error-port")
            }));
        };
        self.error = None;
        self.report = None;
        self.auditing = true;
        self.run = self.run.wrapping_add(1);
        let run = self.run;
        Applied::Probe { host, port, run }
    }

    fn refuse(&mut self, said: LocalizedText) -> Applied {
        self.error = Some(said);
        self.report = None;
        Applied::None
    }

    /// Renders the tool.
    pub fn view<'a>(&'a self, tab: TabId, state: &ToolPane, theme: &Theme) -> Element<'a, Message> {
        let send = move |message| Message::Tool(tab, ToolMessage::SshServerAudit(message));

        let host_input = text_input(&fl!("ui-tool-sshserveraudit-host-watermark"), &self.host)
            .font(super::BOX_FONT)
            .size(font_size::BODY_LARGE)
            .padding(super::INPUT_PADDING)
            .style(styles::text_input)
            .on_input(move |h| send(SshServerAuditMessage::HostChanged(h)))
            .on_submit(send(SshServerAuditMessage::Audit));
        let port_input = text_input(&fl!("ui-tool-sshserveraudit-port"), &self.port)
            .font(super::BOX_FONT)
            .size(font_size::BODY_LARGE)
            .padding(super::INPUT_PADDING)
            .width(Length::Fixed(PORT_WIDTH))
            .style(styles::text_input)
            .on_input(move |p| send(SshServerAuditMessage::PortChanged(p)))
            .on_submit(send(SshServerAuditMessage::Audit));
        let audit_button = if self.auditing {
            super::action_button(
                fl!("ui-tool-sshserveraudit-cancel"),
                false,
                Some(send(SshServerAuditMessage::Cancel)),
            )
        } else {
            super::action_button(
                fl!("ui-tool-sshserveraudit-audit"),
                true,
                Some(send(SshServerAuditMessage::Audit)),
            )
        };
        let controls = row![
            column![
                super::field_label(fl!("ui-tool-sshserveraudit-host")),
                host_input
            ]
            .spacing(spacing::XS)
            .width(Length::Fill),
            column![
                super::field_label(fl!("ui-tool-sshserveraudit-port")),
                port_input
            ]
            .spacing(spacing::XS)
            .width(Length::Fixed(PORT_WIDTH)),
            container(audit_button).align_y(Alignment::End),
        ]
        .spacing(spacing::SM)
        .align_y(Alignment::End);

        let mut body = column![key_parts::card(column![controls])].spacing(spacing::MD);
        if let Some(error) = &self.error {
            body = body.push(
                container(
                    text(error.text())
                        .size(font_size::BODY)
                        .style(styles::error_text),
                )
                .padding(spacing::MD)
                .style(styles::card),
            );
        }
        if self.auditing {
            body = body.push(
                container(
                    text(fl!("ui-tool-sshserveraudit-progress"))
                        .size(font_size::BODY)
                        .style(text::secondary),
                )
                .padding(spacing::MD)
                .style(styles::card),
            );
        } else if self.report.is_none() && self.error.is_none() {
            body = body.push(super::empty_state(fl!(
                "ui-tool-sshserveraudit-empty-state"
            )));
        }

        if let Some(report) = &self.report {
            body = body.push(summary_card(report, theme));
            body = body.push(findings_card(&report.findings));
            body = body.push(algorithms_card(report));
            body = body.push(key_parts::card(
                column![
                    key_parts::section_title(fl!("ui-tool-sshserveraudit-recommendation")),
                    text(audit::RECOMMENDED_SSHD_CONFIG)
                        .font(super::BOX_FONT)
                        .size(font_size::CAPTION),
                ]
                .spacing(spacing::SM),
            ));
            body = body.push(
                row![
                    super::copy_button(
                        fl!("ui-tool-sshserveraudit-copy-report"),
                        state.copied(CopySlot::SshServerAuditReport),
                        send(SshServerAuditMessage::CopyReport),
                        super::COPY_PADDING,
                    ),
                    super::export_button(
                        fl!("ui-tool-sshserveraudit-export-html"),
                        state.copied(CopySlot::SshServerAuditHtml),
                        send(SshServerAuditMessage::ExportHtml),
                    ),
                    super::export_button(
                        fl!("ui-tool-sshserveraudit-export-csv"),
                        state.copied(CopySlot::SshServerAuditCsv),
                        send(SshServerAuditMessage::ExportCsv),
                    ),
                    super::copy_button(
                        fl!("ui-tool-sshserveraudit-copy-drop-in"),
                        state.copied(CopySlot::SshServerAuditDropIn),
                        send(SshServerAuditMessage::CopyDropIn),
                        super::COPY_PADDING,
                    ),
                ]
                .spacing(spacing::SM),
            );
        }
        body = body.push(self.batch.view(tab, state, theme));
        super::content_column(body)
    }
}

/// Why the single audit has no report.
#[derive(Debug)]
enum Unread {
    /// The probe failed.
    Probe(ProbeFailure),
    /// The gateway could not be opened.
    Route(LocalizedText),
}

/// Reads the server, directly or through `via`, and grades what it said. The probe's own
/// deadline bounds it.
async fn probe_and_grade(
    host: String,
    port: u16,
    via: Option<ToolRoute>,
) -> Result<Box<Report>, Unread> {
    let read = match via {
        None => kex_probe::probe(&host, port, None, None, None).await,
        Some(route) => {
            let gateway = route
                .open()
                .await
                .map_err(|e| Unread::Route(localized_failure(e)))?;
            kex_probe::probe_through(&gateway, &host, port, kex_probe::DEFAULT_TIMEOUT).await
        }
    };
    let snapshot = read.map_err(|e| Unread::Probe(e.into()))?;
    Ok(Box::new(audit::evaluate(&to_audit_snapshot(snapshot))))
}

/// The probe's snapshot as the engine takes it, every server-provided string made visible:
/// nothing a server sent reaches the screen, the clipboard or a file with a control character
/// or an escape sequence in it.
#[must_use]
pub fn to_audit_snapshot(snapshot: kex_probe::KexInitSnapshot) -> KexInitSnapshot {
    let visible = |names: Vec<String>| names.iter().map(|n| visible_text(n)).collect::<Vec<_>>();
    KexInitSnapshot {
        host: snapshot.host,
        port: snapshot.port,
        server_banner: visible_text(&snapshot.server_banner),
        key_exchange: visible(snapshot.key_exchange),
        host_keys: visible(snapshot.host_keys),
        encryption_c2s: visible(snapshot.encryption_c2s),
        encryption_s2c: visible(snapshot.encryption_s2c),
        mac_c2s: visible(snapshot.mac_c2s),
        mac_s2c: visible(snapshot.mac_s2c),
        compression_c2s: visible(snapshot.compression_c2s),
        compression_s2c: visible(snapshot.compression_s2c),
    }
}

/// How a badge is toned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tone {
    Good,
    Info,
    Warn,
    Bad,
}

const fn grade_tone(grade: Grade) -> Tone {
    match grade {
        Grade::APlus | Grade::A => Tone::Good,
        Grade::B => Tone::Info,
        Grade::C => Tone::Warn,
        Grade::D | Grade::F => Tone::Bad,
    }
}

const fn rating_tone(rating: Rating) -> Tone {
    match rating {
        Rating::PostQuantum | Rating::Strong => Tone::Good,
        Rating::Acceptable => Tone::Info,
        Rating::Weak => Tone::Warn,
        Rating::Insecure => Tone::Bad,
    }
}

fn tone_text(theme: &Theme, tone: Tone) -> iced::Color {
    match tone {
        Tone::Good => styles::success_text_color(theme),
        Tone::Info => styles::accent_text_color(theme),
        Tone::Warn => styles::warning_text_color(theme),
        Tone::Bad => styles::error_text_color(theme),
    }
}

/// A small bordered label of a result.
fn badge<'a>(label: String, tone: Tone, size: f32) -> Element<'a, Message> {
    container(
        text(label)
            .size(size)
            .font(styles::SEMIBOLD)
            .style(move |t: &Theme| text::Style {
                color: Some(tone_text(t, tone)),
            }),
    )
    .padding([4.0, 10.0])
    .style(move |t: &Theme| {
        let palette = t.extended_palette();
        let (background, border) = match tone {
            Tone::Good => (palette.success.weak.color, palette.success.base.color),
            Tone::Info => (palette.primary.weak.color, palette.primary.base.color),
            Tone::Warn => (palette.warning.weak.color, palette.warning.base.color),
            Tone::Bad => (palette.danger.weak.color, palette.danger.base.color),
        };
        container::Style {
            background: Some(Background::Color(background)),
            border: Border {
                radius: radius::SM.into(),
                width: 1.0,
                color: border,
            },
            ..container::Style::default()
        }
    })
    .into()
}

/// The grade, the three badges and the target with its banner.
fn summary_card<'a>(report: &'a Report, theme: &Theme) -> Element<'a, Message> {
    let yes_no = |on: bool, yes: String, no: String, off: Tone| {
        if on { (yes, Tone::Good) } else { (no, off) }
    };
    let (anssi, anssi_tone) = yes_no(
        report.is_anssi_compliant,
        fl!("ui-tool-sshserveraudit-badge-anssi-pass"),
        fl!("ui-tool-sshserveraudit-badge-anssi-fail"),
        Tone::Bad,
    );
    let (pq, pq_tone) = yes_no(
        report.has_post_quantum_kex,
        fl!("ui-tool-sshserveraudit-badge-pq-yes"),
        fl!("ui-tool-sshserveraudit-badge-pq-no"),
        Tone::Info,
    );
    let (strict, strict_tone) = yes_no(
        report.has_strict_kex,
        fl!("ui-tool-sshserveraudit-badge-strict-yes"),
        fl!("ui-tool-sshserveraudit-badge-strict-no"),
        Tone::Warn,
    );
    let snapshot = &report.snapshot;
    let target = format!(
        "{}:{} - {}",
        snapshot.host, snapshot.port, snapshot.server_banner
    );
    key_parts::card(
        column![
            row![
                badge(
                    format!(
                        "{}: {}",
                        fl!("ui-tool-sshserveraudit-grade"),
                        report.grade.letter()
                    ),
                    grade_tone(report.grade),
                    font_size::SUBTITLE,
                ),
                badge(anssi, anssi_tone, font_size::BODY),
                badge(pq, pq_tone, font_size::BODY),
                badge(strict, strict_tone, font_size::BODY),
            ]
            .spacing(spacing::SM)
            .align_y(Alignment::Center),
            text(target)
                .font(super::BOX_FONT)
                .size(font_size::BODY)
                .color(styles::accent_text_color(theme)),
        ]
        .spacing(spacing::SM),
    )
}

fn findings_card(findings: &[Finding]) -> Element<'_, Message> {
    let mut card = column![key_parts::section_title(fl!(
        "ui-tool-sshserveraudit-findings"
    ))]
    .spacing(spacing::SM);
    for finding in findings {
        let (mark, tone) = match finding.severity {
            Severity::Pass => (PASS_MARK, Tone::Good),
            Severity::Info => (INFO_MARK, Tone::Info),
            Severity::Warning => (WARN_MARK, Tone::Warn),
            Severity::Critical => (WARN_MARK, Tone::Bad),
        };
        card = card.push(
            row![
                container(
                    text(mark)
                        .font(styles::SEMIBOLD)
                        .size(font_size::BODY)
                        .style(move |t: &Theme| text::Style {
                            color: Some(tone_text(t, tone)),
                        })
                )
                .width(Length::Fixed(MARK_WIDTH)),
                text(finding_text(finding))
                    .size(font_size::BODY)
                    .width(Length::Fill),
            ]
            .align_y(Alignment::Center),
        );
    }
    key_parts::card(card)
}

fn algorithms_card(report: &Report) -> Element<'_, Message> {
    let mut card = column![key_parts::section_title(fl!(
        "ui-tool-sshserveraudit-algorithms"
    ))]
    .spacing(spacing::XS);
    for algorithm in &report.algorithms {
        let tone = rating_tone(algorithm.rating);
        let note = algorithm.note.map(note_text).unwrap_or_default();
        card = card.push(
            row![
                text(category_text(algorithm.category))
                    .size(font_size::CAPTION)
                    .style(text::secondary)
                    .width(Length::Fixed(COLUMN_WIDTH)),
                column![
                    text(algorithm.name.as_str())
                        .font(super::BOX_FONT)
                        .size(font_size::BODY),
                    text(note).size(font_size::CAPTION).style(text::secondary),
                ]
                .width(Length::Fill),
                text(rating_text(algorithm.rating))
                    .size(font_size::CAPTION)
                    .font(styles::SEMIBOLD)
                    .style(move |t: &Theme| text::Style {
                        color: Some(tone_text(t, tone)),
                    })
                    .width(Length::Fixed(COLUMN_WIDTH)),
            ]
            .spacing(spacing::SM)
            .align_y(Alignment::Center),
        );
    }
    key_parts::card(card)
}

/// The sentence of a finding.
fn finding_text(finding: &Finding) -> String {
    match finding.kind {
        FindingKind::Ssh1Protocol => fl!("ui-tool-sshserveraudit-finding-ssh1"),
        FindingKind::PostQuantumSupported => fl!("ui-tool-sshserveraudit-finding-pq-supported"),
        FindingKind::PostQuantumMissing => fl!("ui-tool-sshserveraudit-finding-pq-missing"),
        FindingKind::StrictKexSupported => fl!("ui-tool-sshserveraudit-finding-strict-kex"),
        FindingKind::TerrapinExposed => fl!("ui-tool-sshserveraudit-finding-terrapin"),
        FindingKind::UnknownAlgorithms(count) => {
            fl!("ui-tool-sshserveraudit-finding-unknown", count = count)
        }
        FindingKind::Ed25519HostKey => fl!("ui-tool-sshserveraudit-finding-ed25519"),
        FindingKind::Ed25519Missing => fl!("ui-tool-sshserveraudit-finding-ed25519-missing"),
        FindingKind::InsecureAlgorithms(count) => {
            fl!("ui-tool-sshserveraudit-finding-insecure", count = count)
        }
        FindingKind::WeakAlgorithms(count) => {
            fl!("ui-tool-sshserveraudit-finding-weak", count = count)
        }
        FindingKind::AnssiCompliant => fl!("ui-tool-sshserveraudit-finding-anssi"),
    }
}

/// The note under an algorithm.
fn note_text(note: AlgorithmNote) -> String {
    match note {
        AlgorithmNote::PostQuantumHybrid => fl!("ui-tool-sshserveraudit-note-pq-hybrid"),
        AlgorithmNote::Sha1OrSmallDh => fl!("ui-tool-sshserveraudit-note-sha1-dh"),
        AlgorithmNote::Dh2048 => fl!("ui-tool-sshserveraudit-note-dh2048"),
        AlgorithmNote::LegacyHostKey => fl!("ui-tool-sshserveraudit-note-legacy-host-key"),
        AlgorithmNote::BrokenCipher => fl!("ui-tool-sshserveraudit-note-broken-cipher"),
        AlgorithmNote::CbcDeprecated => fl!("ui-tool-sshserveraudit-note-cbc"),
        AlgorithmNote::NonEtmMac => fl!("ui-tool-sshserveraudit-note-non-etm"),
        AlgorithmNote::WeakMac => fl!("ui-tool-sshserveraudit-note-weak-mac"),
        AlgorithmNote::PreAuthZlib => fl!("ui-tool-sshserveraudit-note-zlib"),
        AlgorithmNote::Unknown => fl!("ui-tool-sshserveraudit-note-unknown"),
    }
}

fn category_text(category: Category) -> String {
    match category {
        Category::KeyExchange => fl!("ui-tool-sshserveraudit-category-kex"),
        Category::HostKey => fl!("ui-tool-sshserveraudit-category-host-key"),
        Category::Encryption => fl!("ui-tool-sshserveraudit-category-encryption"),
        Category::Mac => fl!("ui-tool-sshserveraudit-category-mac"),
        Category::Compression => fl!("ui-tool-sshserveraudit-category-compression"),
    }
}

fn rating_text(rating: Rating) -> String {
    match rating {
        Rating::PostQuantum => fl!("ui-tool-sshserveraudit-rating-post-quantum"),
        Rating::Strong => fl!("ui-tool-sshserveraudit-rating-strong"),
        Rating::Acceptable => fl!("ui-tool-sshserveraudit-rating-acceptable"),
        Rating::Weak => fl!("ui-tool-sshserveraudit-rating-weak"),
        Rating::Insecure => fl!("ui-tool-sshserveraudit-rating-insecure"),
    }
}

/// The labels of the text and HTML reports, in the user's language.
fn report_labels(report: &Report) -> ReportLabels {
    ReportLabels {
        lang: crate::i18n::current().code().to_string(),
        title: fl!(
            "ui-tool-sshserveraudit-report-title",
            host = report.snapshot.host.as_str(),
            port = report.snapshot.port
        ),
        banner: fl!("ui-tool-sshserveraudit-report-banner"),
        grade: fl!("ui-tool-sshserveraudit-grade"),
        anssi: fl!("ui-tool-sshserveraudit-report-anssi"),
        post_quantum: fl!("ui-tool-sshserveraudit-report-pq"),
        strict_kex: fl!("ui-tool-sshserveraudit-report-strict"),
        pass: fl!("ui-tool-sshserveraudit-report-pass"),
        fail: fl!("ui-tool-sshserveraudit-report-fail"),
        yes: fl!("ui-tool-sshserveraudit-report-yes"),
        no: fl!("ui-tool-sshserveraudit-report-no"),
        findings: fl!("ui-tool-sshserveraudit-findings"),
        algorithms: fl!("ui-tool-sshserveraudit-algorithms"),
        recommended: fl!("ui-tool-sshserveraudit-recommendation"),
        column_category: fl!("ui-tool-sshserveraudit-column-category"),
        column_algorithm: fl!("ui-tool-sshserveraudit-column-algorithm"),
        column_rating: fl!("ui-tool-sshserveraudit-column-rating"),
        column_notes: fl!("ui-tool-sshserveraudit-column-notes"),
    }
}

fn text_report(report: &Report) -> String {
    audit::format_text_report(
        report,
        &report_labels(report),
        &Sentences {
            finding: &finding_text,
            note: &note_text,
        },
        super::NEW_LINE,
    )
}

fn html_report(report: &Report) -> String {
    audit::format_html_report(
        report,
        &report_labels(report),
        &Sentences {
            finding: &finding_text,
            note: &note_text,
        },
        super::NEW_LINE,
    )
}

#[cfg(test)]
mod tests;
