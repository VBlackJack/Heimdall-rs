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

//! The SecNumCloud v3.2 Compliance Audit tool, mirroring the C#
//! `SecNumCloudAuditView` and `SecNumCloudAuditEngine`:
//! automated compliance audit across four chapters (Network Security,
//! Cryptography, Access Control, Operations) and 15 verifiable controls.
//! Features live progress tracking, chapter expanders, compliance scoring,
//! CSV evidence export, and standalone HTML report generation.
//!
//! The report and the evidence are saved to files, as the C# `OnExportHtmlClick` and
//! `OnExportCsvClick`, never put on the clipboard: audit evidence there would outlive the
//! export in the clipboard's history and its cloud sync.

#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_precision_loss,
    clippy::doc_markdown,
    clippy::fn_params_excessive_bools,
    clippy::module_name_repetitions,
    clippy::redundant_closure_for_method_calls,
    clippy::too_many_lines
)]

use std::collections::HashSet;
use std::time::Duration;

use heimdall_app::TabId;
use heimdall_app::net_tools::{connect_routed, http};
use heimdall_app::tool_route::ToolRoute;
use heimdall_app::visible_text;
use heimdall_core::tools::http_headers::HttpTarget;
use heimdall_core::tools::port_scanner::service_name_for_port;
use heimdall_core::tools::secnumcloud::{
    AuditChapter, AuditDepth, AuditEvidence, AuditOptions, AuditReport, AuditScope, AuditStatus,
    DiscoveredHost, DiscoveredService, HTTP_PORTS, HtmlLabels, MIN_RSA_HOST_KEY_BITS, ParsedScope,
    STANDARD_PORTS, ScopeProblem, SshHostKeyVerdict, TLS_PORTS, build_access_chapter,
    build_crypto_chapter, build_csv_export, build_html_export, build_network_chapter,
    build_operations_chapter, endpoint_status, expand_audit_subnet, find_cves_for_software,
    insecure_ssh_host_keys, is_rsa_host_key_algorithm, is_ssh_service, is_weak_signature_algorithm,
    missing_required_headers, mostly_alive, parse_banner, parse_scope, ssh_host_key_verdict,
};
use heimdall_core::tools::tls_audit::{
    self, PROTOCOL_DEFINITIONS, TlsProbeStatus, TlsProtocol, TlsProtocolTestResult, WeakProbeResult,
};
use heimdall_ssh::kex_probe::{self, KexInitSnapshot};
use heimdall_ssh::rsa_probe::rsa_host_key_bits;
use heimdall_ssh::socks::Opener;
use heimdall_ssh::tool_route::ToolGateway;
use iced::futures::SinkExt as _;
use iced::task::Handle;
use iced::widget::{
    checkbox, column, container, pick_list, progress_bar, row, scrollable, text, text_input,
};
use iced::{Alignment, Background, Border, Element, Length, Task, Theme};
use tokio::io::AsyncReadExt;
use tokio::time::timeout;

use super::LocalizedText;
use super::file_export::FileExport;
use super::tls_probe::{
    probe_handshake_flight, probe_hello, probe_weak_suites, version_probe_suites,
};
use super::{CopySlot, ToolMessage, ToolPane, key_parts};
use crate::i18n::fl;
use crate::shell::Message;
use crate::styles;
use crate::tokens::{font_size, radius, spacing};

/// Connection timeout for individual port probes in milliseconds.
const PROBE_TIMEOUT: Duration = Duration::from_millis(1500);
/// How long a port of the host inventory is given to accept or refuse a connection. Windows
/// retries a connect to a closed port for about two seconds before it reports the refusal, so
/// a shorter wait would take the refusal of a host that closes every port for silence and call
/// the host unreachable.
const PORT_CONNECT_TIMEOUT: Duration = Duration::from_secs(3);

/// How long an SSH server is given for its key exchange offer, and for the exchange that
/// reads the size of its RSA host key (the C# `SshTimeoutMs`).
const SSH_PROBE_TIMEOUT: Duration = Duration::from_secs(8);

/// The ports a host of a subnet is asked on to learn whether it is there: a connection made,
/// or refused, shows a host. The full inventory is then taken of the hosts that answered
/// only, as the C# audit reads the hosts its discovery found alive.
const SUBNET_SWEEP_PORTS: [u16; 5] = [22, 80, 443, 445, 3389];

/// How many hosts of a subnet are swept, and then inventoried, at once (the C# engine's
/// `MaxConcurrency` is 20; a sweep is one short connection a port, so more run together).
const SUBNET_CONCURRENCY: usize = 64;

/// A progress message is sent every this many addresses swept.
const SWEEP_PROGRESS_EVERY: usize = 256;

/// Where the sweep's share of the progress bar starts, and how long it is: the discovery phase
/// ends where the network phase starts.
const SWEEP_PROGRESS_START: f32 = 0.10;
const SWEEP_PROGRESS_SPAN: f32 = 0.18;

/// A certificate expiring within this many days is a warning (the C# `cert_expires_soon`).
const CERT_EXPIRES_SOON_DAYS: u64 = 30;

/// Seconds in a day.
const SECONDS_PER_DAY: u64 = 86_400;

/// Height of the progress bar during scans.
const PROGRESS_HEIGHT: f32 = 4.0;

/// What the HTML report's suggested name starts with, as the C#
/// `SecNumCloud_Audit_{now}.html`.
const REPORT_PREFIX: &str = "SecNumCloud_Audit";

/// What the CSV evidence's suggested name starts with, as the C#
/// `SecNumCloud_Evidence_{now}.csv`.
const EVIDENCE_PREFIX: &str = "SecNumCloud_Evidence";

/// How many ports of one host are probed at once: under the ten channels of a gateway.
const PORT_CONCURRENCY: usize = 5;

/// Pick-list wrapper for `AuditDepth`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DepthChoice(pub AuditDepth);

impl std::fmt::Display for DepthChoice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let label = match self.0 {
            AuditDepth::Quick => fl!("ui-tool-secnumcloud-depth-quick"),
            AuditDepth::Standard => fl!("ui-tool-secnumcloud-depth-standard"),
            AuditDepth::Deep => fl!("ui-tool-secnumcloud-depth-deep"),
        };
        f.write_str(&label)
    }
}

/// Messages dispatched by the SecNumCloud audit pane.
#[derive(Debug, Clone)]
pub enum SecNumCloudMessage {
    /// Scope text changed: host lines, or one IPv4 subnet.
    ScopeChanged(String),
    /// Depth selected.
    DepthSelected(DepthChoice),
    /// Chapter 9 toggled.
    NetworkToggled(bool),
    /// Chapter 10 toggled.
    CryptoToggled(bool),
    /// Chapter 11 toggled.
    AccessToggled(bool),
    /// Chapter 12 toggled.
    OperationsToggled(bool),
    /// Start the audit.
    StartAudit,
    /// Cancel the ongoing audit.
    Cancel,
    /// Progress notification from background task: (scan_id, fraction, description).
    Progress(u64, f32, LocalizedText),
    /// The audit finished: (scan_id, outcome).
    Finished(u64, Result<AuditReport, LocalizedText>),
    /// Save the CSV evidence to a file.
    ExportCsv,
    /// Save the HTML report to a file.
    ExportHtml,
}

/// Action outcome from updating the tool pane.
pub enum Outcome {
    /// No action.
    None,
    /// Asynchronous task to execute.
    Task(Task<Message>),
    /// Save this export to the file the user picks.
    Save(FileExport),
}

/// The SecNumCloud Audit view state.
#[derive(Debug)]
pub struct SecNumCloudPane {
    scope: String,
    depth: AuditDepth,
    check_network: bool,
    check_crypto: bool,
    check_access: bool,
    check_operations: bool,
    is_auditing: bool,
    progress: Option<(f32, LocalizedText)>,
    error: Option<LocalizedText>,
    /// Said when Stop ended an audit (as the sibling tools' "stopped" line).
    notice: Option<LocalizedText>,
    last_report: Option<AuditReport>,
    csv_text: String,
    html_text: String,
    scan_id_counter: u64,
    /// Aborts the running audit when dropped (a new audit, Stop, the tab closing).
    stop: Option<Handle>,
}

impl Default for SecNumCloudPane {
    fn default() -> Self {
        Self {
            scope: String::new(),
            depth: AuditDepth::Standard,
            check_network: true,
            check_crypto: true,
            check_access: true,
            check_operations: true,
            is_auditing: false,
            progress: None,
            error: None,
            notice: None,
            last_report: None,
            csv_text: String::new(),
            html_text: String::new(),
            scan_id_counter: 0,
            stop: None,
        }
    }
}

impl SecNumCloudPane {
    /// Updates the view state in response to a message.
    pub fn update(
        &mut self,
        message: SecNumCloudMessage,
        tab: TabId,
        via: Option<ToolRoute>,
    ) -> Outcome {
        match message {
            SecNumCloudMessage::ScopeChanged(val) => {
                self.scope = val;
                self.error = None;
                Outcome::None
            }
            SecNumCloudMessage::DepthSelected(choice) => {
                self.depth = choice.0;
                Outcome::None
            }
            SecNumCloudMessage::NetworkToggled(val) => {
                self.check_network = val;
                Outcome::None
            }
            SecNumCloudMessage::CryptoToggled(val) => {
                self.check_crypto = val;
                Outcome::None
            }
            SecNumCloudMessage::AccessToggled(val) => {
                self.check_access = val;
                Outcome::None
            }
            SecNumCloudMessage::OperationsToggled(val) => {
                self.check_operations = val;
                Outcome::None
            }
            SecNumCloudMessage::StartAudit => {
                let trimmed = self.scope.trim();
                if trimmed.is_empty() {
                    self.error = Some(LocalizedText::new(|| {
                        fl!("ui-tool-secnumcloud-error-scope")
                    }));
                    return Outcome::None;
                }

                // The scope is host lines or exactly one subnet: a URL, an address with a
                // zone id, a host with a port, a subnet that cannot be read and a mix are
                // each refused with their own message instead of being probed as if they
                // were a host name.
                let scope = match parse_scope(&self.scope) {
                    Ok(scope) if scope.targets.is_empty() && scope.subnet.is_none() => {
                        self.error = Some(LocalizedText::new(|| {
                            fl!("ui-tool-secnumcloud-error-scope")
                        }));
                        return Outcome::None;
                    }
                    Ok(scope) => scope,
                    Err(problem) => {
                        self.error = Some(LocalizedText::new(move || problem_message(problem)));
                        return Outcome::None;
                    }
                };

                self.is_auditing = true;
                self.error = None;
                self.notice = None;
                self.last_report = None;
                self.csv_text.clear();
                self.html_text.clear();
                self.scan_id_counter += 1;
                let scan_id = self.scan_id_counter;

                let options = AuditOptions {
                    depth: self.depth,
                    check_network: self.check_network,
                    check_crypto: self.check_crypto,
                    check_access: self.check_access,
                    check_operations: self.check_operations,
                };

                // A new audit replaces the one running: dropping its handle aborts it.
                let stream = audit_stream(scope, options, scan_id, via);
                let (task, handle) = Task::run(stream, move |msg| {
                    Message::Tool(tab, ToolMessage::SecNumCloud(msg))
                })
                .abortable();
                self.stop = Some(handle.abort_on_drop());
                Outcome::Task(task)
            }
            SecNumCloudMessage::Cancel => {
                self.cancel();
                Outcome::None
            }
            SecNumCloudMessage::Progress(scan_id, fraction, desc) => {
                if self.is_auditing && self.scan_id_counter == scan_id {
                    self.progress = Some((fraction, desc));
                }
                Outcome::None
            }
            SecNumCloudMessage::Finished(scan_id, res) => {
                self.finished(scan_id, res);
                Outcome::None
            }
            SecNumCloudMessage::ExportCsv => self.export_csv().map_or(Outcome::None, Outcome::Save),
            SecNumCloudMessage::ExportHtml => {
                self.export_html().map_or(Outcome::None, Outcome::Save)
            }
        }
    }

    /// Stop: the running audit's task is aborted, and what it still sends is let go.
    fn cancel(&mut self) {
        if let Some(stop) = self.stop.take() {
            stop.abort();
        }
        if self.is_auditing {
            self.notice = Some(LocalizedText::new(|| fl!("ui-tool-secnumcloud-stopped")));
        }
        self.is_auditing = false;
        self.progress = None;
        self.scan_id_counter += 1;
    }

    /// Audit `scan_id` ended with `res`: its report and its exports kept, or why it failed;
    /// the end of an audit cancelled or replaced is let go.
    fn finished(&mut self, scan_id: u64, res: Result<AuditReport, LocalizedText>) {
        if self.scan_id_counter != scan_id {
            return;
        }
        self.is_auditing = false;
        self.progress = None;
        self.stop = None;
        match res {
            Ok(report) => {
                self.csv_text = build_csv_export(&report);
                self.html_text = build_html_export(&report, &html_labels());
                self.last_report = Some(report);
                self.error = None;
            }
            Err(err) => {
                self.error = Some(err);
            }
        }
    }

    /// The CSV evidence of the last audit, to save; `None` before one ends.
    fn export_csv(&self) -> Option<FileExport> {
        (!self.csv_text.is_empty()).then(|| {
            FileExport::csv(
                CopySlot::SecNumCloudCsv,
                fl!("ui-tool-secnumcloud-btn-export-csv"),
                EVIDENCE_PREFIX,
                None,
                self.csv_text.clone(),
            )
        })
    }

    /// The HTML report of the last audit, to save; `None` before one ends.
    fn export_html(&self) -> Option<FileExport> {
        (!self.html_text.is_empty()).then(|| {
            FileExport::html(
                CopySlot::SecNumCloudHtml,
                fl!("ui-tool-secnumcloud-btn-export-html"),
                REPORT_PREFIX,
                None,
                self.html_text.clone(),
            )
        })
    }

    /// Renders the SecNumCloud audit tool view.
    pub fn view<'a>(
        &'a self,
        tab: TabId,
        state: &'a ToolPane,
        theme: &Theme,
    ) -> Element<'a, Message> {
        let send = move |msg| Message::Tool(tab, ToolMessage::SecNumCloud(msg));

        // 1. Scope input & configuration card
        let scope_input = text_input(&fl!("ui-tool-secnumcloud-scope-placeholder"), &self.scope)
            .on_input(move |val| send(SecNumCloudMessage::ScopeChanged(val)))
            .size(font_size::BODY)
            .padding(spacing::SM);

        let depth_selector = pick_list(
            AuditDepth::ALL.map(DepthChoice),
            Some(DepthChoice(self.depth)),
            move |choice| send(SecNumCloudMessage::DepthSelected(choice)),
        )
        .width(Length::Fixed(140.0))
        .style(styles::pick_list)
        .menu_style(styles::menu)
        .text_size(font_size::BODY);

        let chk_net = checkbox(self.check_network)
            .label(fl!("ui-tool-secnumcloud-chk-network"))
            .on_toggle(move |val| send(SecNumCloudMessage::NetworkToggled(val)))
            .size(font_size::BODY);

        let chk_cry = checkbox(self.check_crypto)
            .label(fl!("ui-tool-secnumcloud-chk-crypto"))
            .on_toggle(move |val| send(SecNumCloudMessage::CryptoToggled(val)))
            .size(font_size::BODY);

        let chk_acc = checkbox(self.check_access)
            .label(fl!("ui-tool-secnumcloud-chk-access"))
            .on_toggle(move |val| send(SecNumCloudMessage::AccessToggled(val)))
            .size(font_size::BODY);

        let chk_ops = checkbox(self.check_operations)
            .label(fl!("ui-tool-secnumcloud-chk-operations"))
            .on_toggle(move |val| send(SecNumCloudMessage::OperationsToggled(val)))
            .size(font_size::BODY);

        let start_button: Element<'a, Message> = if self.is_auditing {
            super::action_button(
                fl!("ui-tool-secnumcloud-btn-stop"),
                false,
                Some(send(SecNumCloudMessage::Cancel)),
            )
        } else {
            super::action_button(
                fl!("ui-tool-secnumcloud-btn-start"),
                true,
                Some(send(SecNumCloudMessage::StartAudit)),
            )
        };

        let scope_row = row![
            column![
                super::field_label(fl!("ui-tool-secnumcloud-scope-label")),
                scope_input
            ]
            .spacing(spacing::XS)
            .width(Length::Fill),
            column![
                super::field_label(fl!("ui-tool-secnumcloud-depth-label")),
                depth_selector
            ]
            .spacing(spacing::XS)
            .width(Length::Shrink),
            container(start_button).align_y(Alignment::End),
        ]
        .spacing(spacing::SM)
        .align_y(Alignment::End);

        let options_row = row![chk_net, chk_cry, chk_acc, chk_ops]
            .spacing(spacing::MD)
            .align_y(Alignment::Center);

        let input_card = key_parts::card(column![scope_row, options_row].spacing(spacing::MD));

        let mut body_col = column![input_card].spacing(spacing::MD);

        // 2. Error banner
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

        if let Some(notice) = &self.notice {
            body_col = body_col.push(
                text(notice.text())
                    .size(font_size::BODY)
                    .style(text::secondary),
            );
        }

        // 3. Progress bar during active audit
        if self.is_auditing {
            if let Some((fraction, desc)) = &self.progress {
                let progress_col = column![
                    row![
                        text(desc.text())
                            .size(font_size::BODY)
                            .style(text::secondary)
                            .width(Length::Fill),
                        text(fl!(
                            "ui-tool-secnumcloud-percent",
                            percent = format!("{:.0}", fraction * 100.0)
                        ))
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
        } else if self.last_report.is_none() && self.error.is_none() {
            body_col = body_col.push(super::empty_state(fl!("ui-tool-secnumcloud-empty-state")));
        }

        // 4. Results view
        if let Some(report) = &self.last_report {
            body_col = body_col.push(self.render_compliance_badge(report, theme));
            body_col = body_col.push(self.render_chapters_view(report, theme));

            // Summary footer & exports
            // The C# order: the report, then the evidence.
            let export_html_btn = super::export_button(
                fl!("ui-tool-secnumcloud-btn-export-html"),
                state.copied(CopySlot::SecNumCloudHtml),
                send(SecNumCloudMessage::ExportHtml),
            );

            let export_csv_btn = super::export_button(
                fl!("ui-tool-secnumcloud-btn-export-csv"),
                state.copied(CopySlot::SecNumCloudCsv),
                send(SecNumCloudMessage::ExportCsv),
            );

            let compliance_str = compliance_text(report);
            let summary_str = fl!(
                "ui-tool-secnumcloud-summary",
                compliance = compliance_str.as_str(),
                pass = report.total_pass(),
                warn = report.total_warn(),
                fail = report.total_fail(),
                error = report.total_error()
            );

            let footer_row = row![
                text(summary_str)
                    .font(super::BOX_FONT)
                    .size(font_size::BODY)
                    .style(text::secondary)
                    .width(Length::Fill),
                export_html_btn,
                export_csv_btn,
            ]
            .spacing(spacing::SM)
            .align_y(Alignment::Center);

            body_col = body_col.push(key_parts::card(column![footer_row]));
        }

        super::content_column(body_col)
    }

    fn render_compliance_badge<'a>(
        &'a self,
        report: &'a AuditReport,
        theme: &Theme,
    ) -> Element<'a, Message> {
        let compliance = report.compliance_percent();

        // No scored check was tested: no score, in the neutral colour, never a red 0 %.
        let badge_color = match compliance {
            Some(percent) if percent >= 80 => styles::success_text_color(theme),
            Some(percent) if percent >= 50 => styles::warning_text_color(theme),
            Some(_) => styles::error_text_color(theme),
            None => theme.extended_palette().secondary.base.color,
        };

        let badge_row = row![
            text(compliance_text(report))
                .size(font_size::HEADLINE)
                .font(styles::SEMIBOLD)
                .color(badge_color),
            column![
                text(fl!("ui-tool-secnumcloud-compliance"))
                    .size(font_size::SUBTITLE)
                    .font(styles::SEMIBOLD),
                row![
                    text(format!(
                        "{}: {}",
                        fl!("ui-tool-secnumcloud-status-pass"),
                        report.total_pass()
                    ))
                    .size(font_size::BODY)
                    .color(styles::success_text_color(theme)),
                    text(" | ").size(font_size::BODY).style(text::secondary),
                    text(format!(
                        "{}: {}",
                        fl!("ui-tool-secnumcloud-status-warn"),
                        report.total_warn()
                    ))
                    .size(font_size::BODY)
                    .color(styles::warning_text_color(theme)),
                    text(" | ").size(font_size::BODY).style(text::secondary),
                    text(format!(
                        "{}: {}",
                        fl!("ui-tool-secnumcloud-status-fail"),
                        report.total_fail()
                    ))
                    .size(font_size::BODY)
                    .color(styles::error_text_color(theme)),
                    text(" | ").size(font_size::BODY).style(text::secondary),
                    text(format!(
                        "{}: {}",
                        fl!("ui-tool-secnumcloud-status-error"),
                        report.total_error()
                    ))
                    .size(font_size::BODY)
                    .color(styles::error_text_color(theme)),
                ]
                .spacing(spacing::XS)
                .align_y(Alignment::Center),
            ]
            .spacing(spacing::XS),
        ]
        .spacing(spacing::LG)
        .align_y(Alignment::Center);

        key_parts::card(column![badge_row])
    }

    fn render_chapters_view<'a>(
        &'a self,
        report: &'a AuditReport,
        theme: &Theme,
    ) -> Element<'a, Message> {
        let palette = theme.extended_palette();
        let mut chapters_col = column![].spacing(spacing::MD);

        for ch in &report.chapters {
            let header = row![
                text(format!("{} ({})", ch.name, ch.secnumcloud_ref))
                    .size(font_size::SUBTITLE)
                    .font(styles::SEMIBOLD)
                    .width(Length::Fill),
                text(format!(
                    "{}: {}",
                    fl!("ui-tool-secnumcloud-status-pass"),
                    ch.pass_count()
                ))
                .size(font_size::CAPTION)
                .color(styles::success_text_color(theme)),
                text(format!(
                    "{}: {}",
                    fl!("ui-tool-secnumcloud-status-warn"),
                    ch.warn_count()
                ))
                .size(font_size::CAPTION)
                .color(styles::warning_text_color(theme)),
                text(format!(
                    "{}: {}",
                    fl!("ui-tool-secnumcloud-status-fail"),
                    ch.fail_count()
                ))
                .size(font_size::CAPTION)
                .color(styles::error_text_color(theme)),
                text(format!(
                    "{}: {}",
                    fl!("ui-tool-secnumcloud-status-error"),
                    ch.error_count()
                ))
                .size(font_size::CAPTION)
                .color(styles::error_text_color(theme)),
            ]
            .spacing(spacing::SM)
            .align_y(Alignment::Center);

            let mut checks_col = column![header].spacing(spacing::SM);

            for check in &ch.checks {
                let (status_text, status_color) = match check.status {
                    AuditStatus::Pass => (
                        fl!("ui-tool-secnumcloud-status-pass"),
                        palette.success.base.color,
                    ),
                    AuditStatus::Warning => (
                        fl!("ui-tool-secnumcloud-status-warn"),
                        palette.warning.base.color,
                    ),
                    AuditStatus::Fail => (
                        fl!("ui-tool-secnumcloud-status-fail"),
                        palette.danger.base.color,
                    ),
                    AuditStatus::Error => (
                        fl!("ui-tool-secnumcloud-status-error"),
                        palette.danger.base.color,
                    ),
                    AuditStatus::Skipped => (
                        fl!("ui-tool-secnumcloud-status-skipped"),
                        palette.secondary.base.color,
                    ),
                };

                let badge = container(
                    text(status_text)
                        .size(font_size::CAPTION)
                        .font(styles::SEMIBOLD)
                        .color(crate::themes::text_on(status_color)),
                )
                .padding([2, 8])
                .style(move |_| container::Style {
                    background: Some(Background::Color(status_color)),
                    border: Border {
                        radius: radius::SM.into(),
                        ..Border::default()
                    },
                    ..container::Style::default()
                });

                let check_title = row![
                    badge,
                    text(format!("[{}] {}", check.id, check.name))
                        .size(font_size::BODY)
                        .font(styles::SEMIBOLD)
                        .width(Length::Fill),
                    text(clause_text(check))
                        .size(font_size::CAPTION)
                        .style(text::secondary),
                ]
                .spacing(spacing::SM)
                .align_y(Alignment::Center);

                let mut item_col = column![check_title].spacing(spacing::XS);

                if !check.summary.is_empty() {
                    item_col = item_col.push(
                        text(&check.summary)
                            .size(font_size::BODY)
                            .style(text::secondary),
                    );
                }

                for ev in &check.evidence {
                    let ev_row = row![
                        text(&ev.host)
                            .font(super::BOX_FONT)
                            .size(font_size::CAPTION)
                            .font(styles::SEMIBOLD)
                            .width(Length::Fixed(120.0)),
                        text(&ev.detail)
                            .size(font_size::CAPTION)
                            .style(text::secondary)
                            .width(Length::Fill),
                    ]
                    .spacing(spacing::SM)
                    .align_y(Alignment::Center);

                    item_col = item_col.push(ev_row);
                }

                let check_card = container(item_col)
                    .padding(spacing::SM)
                    .style(styles::card)
                    .width(Length::Fill);

                checks_col = checks_col.push(check_card);
            }

            chapters_col = chapters_col.push(key_parts::card(checks_col));
        }

        let scroll = scrollable(chapters_col)
            .width(Length::Fill)
            .height(Length::Shrink);
        key_parts::card(column![scroll])
    }
}

/// The headline of the report: the percentage, or that there is no score.
fn compliance_text(report: &AuditReport) -> String {
    report.compliance_percent().map_or_else(
        || fl!("ui-tool-secnumcloud-no-score"),
        |percent| fl!("ui-tool-secnumcloud-percent", percent = percent),
    )
}

/// A check's clause, with that it is not scored when it is informational.
fn clause_text(check: &heimdall_core::tools::secnumcloud::AuditCheck) -> String {
    let clause = fl!(
        "ui-tool-secnumcloud-clause",
        clause = check.secnumcloud_clause.as_str()
    );
    if check.is_informational {
        format!("{clause} - {}", fl!("ui-tool-secnumcloud-informational"))
    } else {
        clause
    }
}

// ── Asynchronous Audit Stream ────────────────────────────────────────

/// The audit of the hosts of `scope`. Through `via` the gateway is opened first and every
/// probe is a channel it opens onward, the host sent as typed for it to resolve; a gateway
/// that cannot be opened ends the audit with why, said, and nothing is then connected from
/// here. The checks are the TCP connections of the audit: it sends no UDP or ICMP.
fn audit_stream(
    scope: ParsedScope,
    options: AuditOptions,
    scan_id: u64,
    via: Option<ToolRoute>,
) -> impl iced::futures::Stream<Item = SecNumCloudMessage> {
    iced::stream::channel(16, async move |mut out| {
        let gateway_id = via
            .as_ref()
            .and_then(|route| route.hops().last())
            .map(|hop| hop.id.as_str().to_owned());
        let gateway = match via {
            Some(route) => match route.open().await {
                Ok(gateway) => Some(gateway),
                Err(error) => {
                    let said = super::route_bar::localized_failure(error);
                    let _ = out
                        .send(SecNumCloudMessage::Finished(scan_id, Err(said)))
                        .await;
                    return;
                }
            },
            None => None,
        };
        let gateway = gateway.as_ref();
        let start_time = now_timestamp();
        let ParsedScope { targets, subnet } = scope;
        if targets.is_empty() && subnet.is_none() {
            let _ = out
                .send(SecNumCloudMessage::Finished(
                    scan_id,
                    Err(LocalizedText::new(|| {
                        fl!("ui-tool-secnumcloud-error-scope")
                    })),
                ))
                .await;
            return;
        }

        // Phase 1: Discovery
        let _ = out
            .send(SecNumCloudMessage::Progress(
                scan_id,
                0.10,
                LocalizedText::new(|| fl!("ui-tool-secnumcloud-phase-discovery")),
            ))
            .await;

        // A subnet is swept for the hosts that answer, which are then inventoried; host
        // lines are inventoried as typed, an unreachable one kept to say nothing was tested.
        let mut discovered_hosts = Vec::new();
        let mut sweep_answers = None;
        let ports = options.depth.ports();
        if let Some(cidr) = &subnet {
            let sweep = discover_subnet_on(gateway, cidr, &mut out, scan_id, &ports).await;
            sweep_answers = Some((sweep.hosts.len(), sweep.swept));
            discovered_hosts = sweep.hosts;
        } else {
            for target in &targets {
                let host = probe_host_on(gateway, target, &ports).await;
                discovered_hosts.push(host);
            }
        }

        let mut chapters = Vec::new();

        // Phase 2: Network Security
        if options.check_network {
            let _ = out
                .send(SecNumCloudMessage::Progress(
                    scan_id,
                    0.30,
                    LocalizedText::new(|| fl!("ui-tool-secnumcloud-phase-network")),
                ))
                .await;

            let chapter_name = fl!("ui-tool-secnumcloud-ch-network");
            let check_names = [
                fl!("ui-tool-secnumcloud-net01-name"),
                fl!("ui-tool-secnumcloud-net02-name"),
                fl!("ui-tool-secnumcloud-net03-name"),
                fl!("ui-tool-secnumcloud-net04-name"),
            ];
            let mut ch = build_network_chapter(chapter_name, check_names);
            run_network_checks(&mut ch, &discovered_hosts, gateway).await;
            chapters.push(ch);
        }

        // Phase 3: Cryptography
        if options.check_crypto {
            let _ = out
                .send(SecNumCloudMessage::Progress(
                    scan_id,
                    0.50,
                    LocalizedText::new(|| fl!("ui-tool-secnumcloud-phase-crypto")),
                ))
                .await;

            let chapter_name = fl!("ui-tool-secnumcloud-ch-crypto");
            let check_names = [
                fl!("ui-tool-secnumcloud-cry01-name"),
                fl!("ui-tool-secnumcloud-cry02-name"),
                fl!("ui-tool-secnumcloud-cry03-name"),
                fl!("ui-tool-secnumcloud-cry04-name"),
            ];
            let mut ch = build_crypto_chapter(chapter_name, check_names);
            let tls_services = inspect_tls_services(gateway, &discovered_hosts).await;
            let ssh_services = inspect_ssh_services(gateway, &discovered_hosts).await;
            run_crypto_checks(&mut ch, &tls_services, &ssh_services);
            chapters.push(ch);
        }

        // Phase 4: Access Control
        if options.check_access {
            let _ = out
                .send(SecNumCloudMessage::Progress(
                    scan_id,
                    0.70,
                    LocalizedText::new(|| fl!("ui-tool-secnumcloud-phase-access")),
                ))
                .await;

            let chapter_name = fl!("ui-tool-secnumcloud-ch-access");
            let check_names = [
                fl!("ui-tool-secnumcloud-acc01-name"),
                fl!("ui-tool-secnumcloud-acc02-name"),
                fl!("ui-tool-secnumcloud-acc03-name"),
            ];
            let mut ch = build_access_chapter(chapter_name, check_names);
            run_access_checks(&mut ch, &discovered_hosts);
            chapters.push(ch);
        }

        // Phase 5: Operations Security
        if options.check_operations {
            let _ = out
                .send(SecNumCloudMessage::Progress(
                    scan_id,
                    0.90,
                    LocalizedText::new(|| fl!("ui-tool-secnumcloud-phase-operations")),
                ))
                .await;

            let chapter_name = fl!("ui-tool-secnumcloud-ch-operations");
            let check_names = [
                fl!("ui-tool-secnumcloud-ops01-name"),
                fl!("ui-tool-secnumcloud-ops02-name"),
                fl!("ui-tool-secnumcloud-ops03-name"),
                fl!("ui-tool-secnumcloud-ops04-name"),
            ];
            let mut ch = build_operations_chapter(chapter_name, check_names);
            run_operations_checks(&mut ch, &discovered_hosts);
            chapters.push(ch);
        }

        // A range where nearly every address answers is more likely a firewall answering for
        // hosts that do not exist than that many hosts: said on the report.
        if let Some((alive, swept)) = sweep_answers
            && mostly_alive(alive, swept)
            && let Some(check) = chapters.first_mut().and_then(|c| c.checks.first_mut())
        {
            check.evidence.push(AuditEvidence {
                host: subnet.clone().unwrap_or_default(),
                detail: fl!(
                    "ui-tool-secnumcloud-subnet-mostly-alive",
                    alive = alive,
                    total = swept
                ),
                raw_data: String::new(),
            });
        }

        let report = AuditReport {
            start_time,
            end_time: now_timestamp(),
            scope: AuditScope {
                targets,
                subnet,
                gateway_id,
            },
            chapters,
        };

        let _ = out
            .send(SecNumCloudMessage::Progress(
                scan_id,
                1.0,
                LocalizedText::new(|| fl!("ui-tool-secnumcloud-phase-complete")),
            ))
            .await;

        let _ = out
            .send(SecNumCloudMessage::Finished(scan_id, Ok(report)))
            .await;
    })
}

/// The message shown for a problem of the scope.
fn problem_message(problem: ScopeProblem) -> String {
    match problem {
        ScopeProblem::Url => fl!("ui-tool-secnumcloud-error-url"),
        ScopeProblem::ZoneId => fl!("ui-tool-secnumcloud-error-zone"),
        ScopeProblem::HostPort => fl!("ui-tool-secnumcloud-error-port"),
        ScopeProblem::Subnet => fl!("ui-tool-secnumcloud-error-cidr"),
        ScopeProblem::SubnetPrefix => fl!("ui-tool-secnumcloud-error-cidr-prefix"),
        ScopeProblem::SubnetReserved => fl!("ui-tool-secnumcloud-error-cidr-reserved"),
        ScopeProblem::Mixed => fl!("ui-tool-secnumcloud-error-mixed"),
    }
}

/// What a sweep of a subnet found.
struct Sweep {
    /// The hosts that answered, each inventoried, in address order.
    hosts: Vec<DiscoveredHost>,
    /// How many addresses were asked.
    swept: usize,
}

/// [`discover_subnet_on`] the ports of the depth a new pane has.
#[cfg(test)]
async fn discover_subnet<O: Opener>(
    gateway: Option<&ToolGateway<O>>,
    cidr: &str,
    out: &mut iced::futures::channel::mpsc::Sender<SecNumCloudMessage>,
    scan_id: u64,
) -> Sweep {
    let ports = AuditDepth::default().ports();
    discover_subnet_on(gateway, cidr, out, scan_id, &ports).await
}

/// The hosts of `cidr` that answer, each inventoried on `ports`, in address order. Every address of the
/// subnet is asked on [`SUBNET_SWEEP_PORTS`] (no ICMP is sent); the hosts that never answer
/// are left out, as the C# audit keeps the hosts its discovery found alive. Progress is sent
/// on `out` every [`SWEEP_PROGRESS_EVERY`] addresses. The work stops when the future is
/// dropped, which is how Stop ends it.
async fn discover_subnet_on<O: Opener>(
    gateway: Option<&ToolGateway<O>>,
    cidr: &str,
    out: &mut iced::futures::channel::mpsc::Sender<SecNumCloudMessage>,
    scan_id: u64,
    ports: &[u16],
) -> Sweep {
    use iced::futures::StreamExt as _;

    let addresses = expand_audit_subnet(cidr).unwrap_or_default();
    let swept = addresses.len();
    let mut alive = Vec::new();
    let mut done = 0_usize;
    let mut answers = iced::futures::stream::iter(addresses)
        .map(|address| async move {
            host_answers(gateway, &address.to_string())
                .await
                .then_some(address)
        })
        .buffer_unordered(SUBNET_CONCURRENCY);
    while let Some(answered) = answers.next().await {
        done += 1;
        alive.extend(answered);
        if done % SWEEP_PROGRESS_EVERY == 0 {
            let fraction =
                SWEEP_PROGRESS_START + SWEEP_PROGRESS_SPAN * (done as f32 / swept as f32);
            let _ = out
                .send(SecNumCloudMessage::Progress(
                    scan_id,
                    fraction,
                    LocalizedText::new(move || {
                        fl!(
                            "ui-tool-secnumcloud-phase-sweep",
                            done = done,
                            total = swept
                        )
                    }),
                ))
                .await;
        }
    }
    alive.sort_unstable();
    let hosts = iced::futures::stream::iter(alive)
        .map(|address| async move { probe_host_on(gateway, &address.to_string(), ports).await })
        .buffered(SUBNET_CONCURRENCY)
        .collect()
        .await;
    Sweep { hosts, swept }
}

/// Whether `host` answers on any of [`SUBNET_SWEEP_PORTS`]: a connection made or, from here,
/// refused. Through a gateway a refusal is ambiguous, so only a connection made counts.
async fn host_answers<O: Opener>(gateway: Option<&ToolGateway<O>>, host: &str) -> bool {
    let attempts = SUBNET_SWEEP_PORTS.iter().map(|&port| async move {
        match connect_routed(gateway, host, port, PORT_CONNECT_TIMEOUT).await {
            Ok(_) => true,
            Err(error) => {
                gateway.is_none() && error.kind() == std::io::ErrorKind::ConnectionRefused
            }
        }
    });
    iced::futures::future::join_all(attempts)
        .await
        .into_iter()
        .any(|answered| answered)
}

/// A local timestamp for the audit's start and end, formatted like the C# `DateTime.Now`.
fn now_timestamp() -> String {
    heimdall_app::time_zone::local_now()
        .strftime("%Y-%m-%d %H:%M:%S")
        .to_string()
}

/// The localized labels and language code for the standalone HTML report, taken from the
/// language the UI currently shows.
fn html_labels() -> HtmlLabels {
    HtmlLabels {
        lang: crate::i18n::current().code().to_string(),
        document_title: fl!("ui-tool-secnumcloud-html-doc-title"),
        heading: fl!("ui-tool-secnumcloud-html-heading"),
        compliance_label: fl!("ui-tool-secnumcloud-compliance"),
        pass_label: fl!("ui-tool-secnumcloud-status-pass"),
        warn_label: fl!("ui-tool-secnumcloud-status-warn"),
        fail_label: fl!("ui-tool-secnumcloud-status-fail"),
        error_label: fl!("ui-tool-secnumcloud-status-error"),
        no_score_label: fl!("ui-tool-secnumcloud-no-score"),
        percent_label: fl!(
            "ui-tool-secnumcloud-percent",
            percent = heimdall_core::tools::secnumcloud::PERCENT_PLACEHOLDER
        ),
        informational_label: fl!("ui-tool-secnumcloud-informational"),
        clause_label: fl!("ui-tool-secnumcloud-html-clause"),
        generated_by: fl!("ui-tool-secnumcloud-html-generated-by"),
        badge_pass: fl!("ui-tool-secnumcloud-badge-pass"),
        badge_warn: fl!("ui-tool-secnumcloud-badge-warn"),
        badge_fail: fl!("ui-tool-secnumcloud-badge-fail"),
        badge_error: fl!("ui-tool-secnumcloud-badge-error"),
        badge_skip: fl!("ui-tool-secnumcloud-badge-skip"),
    }
}

/// [`probe_host_on`] the ports of the depth a new pane has.
#[cfg(test)]
async fn probe_host<O: Opener>(gateway: Option<&ToolGateway<O>>, host: &str) -> DiscoveredHost {
    probe_host_on(gateway, host, &AuditDepth::default().ports()).await
}

/// `host` inventoried on `ports`, its services in their order.
async fn probe_host_on<O: Opener>(
    gateway: Option<&ToolGateway<O>>,
    host: &str,
    ports: &[u16],
) -> DiscoveredHost {
    use iced::futures::StreamExt as _;

    let mut services = Vec::new();
    // A direct refusal comes from the host, so a host that refuses every port is there. Through
    // a gateway a refusal is ambiguous (the gateway refuses onward connections the same way),
    // so only an accepted connection proves the host answered. A host that answers nothing at
    // all is unreachable and tested nothing.
    let mut reachable = false;

    // A few at once: under the channels a gateway allows, and a silent host is not waited
    // on port by port.
    let mut answers = iced::futures::stream::iter(ports.iter().copied())
        .map(|port| async move {
            let connected = connect_routed(gateway, host, port, PORT_CONNECT_TIMEOUT).await;
            let refused = gateway.is_none()
                && matches!(&connected, Err(error)
                    if error.kind() == std::io::ErrorKind::ConnectionRefused);
            let Ok(mut stream) = connected else {
                return (refused, None);
            };
            let mut banner = None;
            let mut buf = [0u8; 256];
            if let Ok(Ok(n)) = timeout(Duration::from_millis(500), stream.read(&mut buf)).await {
                if n > 0 {
                    banner = Some(String::from_utf8_lossy(&buf[..n]).trim().to_string());
                }
            }

            let service = DiscoveredService {
                port,
                is_open: true,
                service_name: guess_service_name(port),
                banner,
                cert_subject: None,
                cert_expiry: None,
                cert_expired: false,
                cert_expires_soon: false,
                cert_sig_algo: None,
                cert_sans: Vec::new(),
            };
            (true, Some(service))
        })
        .buffered(PORT_CONCURRENCY);
    while let Some((answered, service)) = answers.next().await {
        reachable |= answered;
        services.extend(service);
    }

    DiscoveredHost {
        ip_address: host.to_string(),
        services,
        reachable,
    }
}

fn guess_service_name(port: u16) -> Option<String> {
    let name = match port {
        21 => "ftp",
        22 => "ssh",
        23 => "telnet",
        25 => "smtp",
        53 => "dns",
        80 => "http",
        161 => "snmp",
        443 => "https",
        445 => "smb",
        1433 => "mssql",
        3306 => "mysql",
        3389 => "rdp",
        5432 => "postgresql",
        6379 => "redis",
        8080 => "http-proxy",
        465 => "smtps",
        636 => "ldaps",
        990 => "ftps",
        993 => "imaps",
        995 => "pop3s",
        3269 => "ldaps-gc",
        8443 | 9443 => "https-alt",
        _ => {
            let known = service_name_for_port(port);
            return (known != "Unknown").then(|| known.to_ascii_lowercase());
        }
    };
    Some(name.to_string())
}

// ── Check Runners ────────────────────────────────────────────────────

async fn run_network_checks<O: Opener>(
    chapter: &mut AuditChapter,
    hosts: &[DiscoveredHost],
    gateway: Option<&ToolGateway<O>>,
) {
    let unknown = fl!("ui-tool-secnumcloud-unknown");
    let reached = hosts.iter().filter(|h| h.reachable).count();
    let unreachable = hosts.len() - reached;

    // NET-01: Open ports inventory. A target that answered nothing tested nothing: a warning
    // when some did not answer, skipped when none did, never a pass.
    if let Some(c) = chapter.checks.get_mut(0) {
        let mut total_open = 0;
        for host in hosts {
            let open: Vec<_> = host.services.iter().filter(|s| s.is_open).collect();
            total_open += open.len();
            if !open.is_empty() {
                let port_list = format_port_list(&open, &unknown);
                c.evidence.push(AuditEvidence {
                    host: host.ip_address.clone(),
                    detail: fl!(
                        "ui-tool-secnumcloud-net01-evidence",
                        count = open.len(),
                        ports = port_list.as_str()
                    ),
                    raw_data: String::new(),
                });
            }
            if !host.reachable {
                c.evidence.push(AuditEvidence {
                    host: host.ip_address.clone(),
                    detail: fl!("ui-tool-secnumcloud-net01-unreachable"),
                    raw_data: String::new(),
                });
            }
        }
        if reached == 0 {
            c.status = AuditStatus::Skipped;
            c.summary = fl!("ui-tool-secnumcloud-no-answer");
        } else if unreachable > 0 {
            c.status = AuditStatus::Warning;
            c.summary = fl!(
                "ui-tool-secnumcloud-net01-partial",
                reached = reached,
                hosts = hosts.len(),
                open = total_open
            );
        } else {
            c.status = AuditStatus::Pass;
            c.summary = fl!(
                "ui-tool-secnumcloud-net01-summary",
                open = total_open,
                hosts = hosts.len()
            );
        }
    }

    // NET-02: Unnecessary services
    if let Some(c) = chapter.checks.get_mut(1) {
        let mut non_standard_count = 0;
        for host in hosts {
            let non_std: Vec<_> = host
                .services
                .iter()
                .filter(|s| s.is_open && !STANDARD_PORTS.contains(&s.port))
                .collect();
            non_standard_count += non_std.len();
            if !non_std.is_empty() {
                let port_list = format_port_list(&non_std, &unknown);
                c.evidence.push(AuditEvidence {
                    host: host.ip_address.clone(),
                    detail: fl!(
                        "ui-tool-secnumcloud-net02-evidence",
                        ports = port_list.as_str()
                    ),
                    raw_data: String::new(),
                });
            }
        }
        if reached == 0 {
            c.status = AuditStatus::Skipped;
            c.summary = fl!("ui-tool-secnumcloud-no-answer");
        } else if non_standard_count == 0 {
            c.status = AuditStatus::Pass;
            c.summary = fl!("ui-tool-secnumcloud-net02-pass");
        } else {
            c.status = AuditStatus::Warning;
            c.summary = fl!("ui-tool-secnumcloud-net02-warn", count = non_standard_count);
        }
    }

    // NET-03: HTTP security headers. An answer that is no HTTP is not read, and an endpoint
    // not read is never a pass.
    if let Some(c) = chapter.checks.get_mut(2) {
        let mut missing_count = 0;
        let mut read_count = 0;
        let mut total_count = 0;

        for host in hosts {
            for svc in host
                .services
                .iter()
                .filter(|s| s.is_open && HTTP_PORTS.contains(&s.port))
            {
                total_count += 1;
                match read_web_headers(gateway, &host.ip_address, svc.port).await {
                    WebRead::Headers(missing) => {
                        read_count += 1;
                        if !missing.is_empty() {
                            missing_count += 1;
                            let headers = missing.join(", ");
                            c.evidence.push(AuditEvidence {
                                host: host.ip_address.clone(),
                                detail: fl!(
                                    "ui-tool-secnumcloud-net03-evidence",
                                    port = svc.port,
                                    headers = headers.as_str()
                                ),
                                raw_data: String::new(),
                            });
                        }
                    }
                    WebRead::NotRead => c.evidence.push(AuditEvidence {
                        host: host.ip_address.clone(),
                        detail: fl!("ui-tool-secnumcloud-net03-unread", port = svc.port),
                        raw_data: String::new(),
                    }),
                }
            }
        }

        c.status = endpoint_status(missing_count, read_count, total_count);
        c.summary = match c.status {
            _ if total_count == 0 => fl!("ui-tool-secnumcloud-net03-skipped"),
            AuditStatus::Skipped => fl!("ui-tool-secnumcloud-not-read", total = total_count),
            AuditStatus::Fail => fl!(
                "ui-tool-secnumcloud-net03-fail",
                missing = missing_count,
                checked = read_count
            ),
            AuditStatus::Warning => fl!(
                "ui-tool-secnumcloud-partial",
                tested = read_count,
                unread = total_count.saturating_sub(read_count),
                total = total_count
            ),
            _ => fl!("ui-tool-secnumcloud-net03-pass", count = read_count),
        };
    }

    // NET-04: Network segmentation
    if let Some(c) = chapter.checks.get_mut(3) {
        let mut subnets = HashSet::new();
        for host in hosts.iter().filter(|h| h.reachable) {
            let parts: Vec<&str> = host.ip_address.split('.').collect();
            if parts.len() == 4 {
                subnets.insert(format!("{}.{}.{}.0/24", parts[0], parts[1], parts[2]));
            }
        }
        if reached == 0 {
            c.status = AuditStatus::Skipped;
            c.summary = fl!("ui-tool-secnumcloud-no-answer");
        } else {
            c.status = if subnets.len() > 1 {
                AuditStatus::Pass
            } else {
                AuditStatus::Warning
            };
            c.summary = fl!("ui-tool-secnumcloud-net04-summary", count = subnets.len());
        }
    }
}

/// Formats a list of open services as `port/name`, with a localized fallback for a
/// service whose name could not be guessed.
fn format_port_list(services: &[&DiscoveredService], unknown: &str) -> String {
    services
        .iter()
        .map(|s| {
            format!(
                "{}/{}",
                s.port,
                s.service_name.as_deref().unwrap_or(unknown)
            )
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// What a web port said to a request for its security headers.
#[derive(Debug, Clone, PartialEq, Eq)]
enum WebRead {
    /// An HTTP answer was read: the required headers it lacks.
    Headers(Vec<String>),
    /// No HTTP answer was read: silent, not HTTP, or the connection failed.
    NotRead,
}

/// The security headers `host:port` lacks. A TLS port is asked over TLS, as the HTTP headers
/// tool does, never with a plain request a TLS server cannot read; an answer counts only when
/// it starts with `HTTP/`, so a banner or a TLS alert is "not read", never "every header
/// missing". With a `gateway` the connection is a channel it opens, never one from here.
async fn read_web_headers<O: Opener>(
    gateway: Option<&ToolGateway<O>>,
    host: &str,
    port: u16,
) -> WebRead {
    let target = HttpTarget {
        https: TLS_PORTS.contains(&port),
        host: host.to_owned(),
        port,
        path: "/".to_owned(),
    };
    let fetched = match gateway {
        Some(gateway) => http::fetch_via(&target, gateway).await,
        None => http::fetch(&target).await,
    };
    match fetched {
        Ok(fetch)
            if fetch
                .info
                .header_section
                .starts_with(HTTP_STATUS_LINE_PREFIX) =>
        {
            WebRead::Headers(missing_required_headers(&fetch.info.headers))
        }
        _ => WebRead::NotRead,
    }
}

/// What the first line of an HTTP response starts with.
const HTTP_STATUS_LINE_PREFIX: &str = "HTTP/";

/// What the TLS probes found on one TLS endpoint: the protocols spoken, the weak suites
/// accepted, and the certificate. Read once and shared by CRY-01, CRY-02 and CRY-03.
#[derive(Debug, Clone)]
struct TlsService {
    host: String,
    port: u16,
    /// The five versions, SSL 3.0 to TLS 1.3, each supported, not supported or not tested.
    protocols: Vec<TlsProtocolTestResult>,
    /// The weak suites offered at `weak_protocol`; `None` when no version up to TLS 1.2 is
    /// spoken, so there was nothing to offer them to.
    weak: Option<WeakProbeResult>,
    /// The certificate, when the server's flight could be read.
    certificate: Option<sealvault::cert::CertificateSummary>,
}

impl TlsService {
    /// The versions SSL 3.0, TLS 1.0 and TLS 1.1 the server speaks.
    fn weak_versions(&self) -> Vec<&str> {
        self.protocols
            .iter()
            .filter(|p| p.rating != tls_audit::TlsProtocolRating::Strong && p.supported())
            .map(|p| p.name.as_str())
            .collect()
    }

    /// Whether CRY-01 could say something: a weak version was seen, or none of the weak
    /// versions is left untested.
    fn protocols_tested(&self) -> bool {
        !self.weak_versions().is_empty()
            || self
                .protocols
                .iter()
                .filter(|p| p.rating != tls_audit::TlsProtocolRating::Strong)
                .all(|p| p.status != TlsProbeStatus::NotTested)
                && self.protocols.iter().any(TlsProtocolTestResult::supported)
    }

    /// The weak suites accepted, by name.
    fn weak_suites(&self) -> Vec<&'static str> {
        self.weak
            .as_ref()
            .map(|weak| {
                weak.accepted
                    .iter()
                    .filter_map(|id| tls_audit::weak_suite_name(*id))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Whether TLS 1.3 is supported and SSL 3.0 to TLS 1.2 are all refused, for certain.
    fn only_tls13(&self) -> bool {
        let status_of = |protocol: TlsProtocol| {
            self.protocols
                .iter()
                .find(|result| result.name == protocol.name())
                .map(|result| result.status)
        };
        status_of(TlsProtocol::Tls13) == Some(TlsProbeStatus::Supported)
            && [
                TlsProtocol::Ssl3,
                TlsProtocol::Tls10,
                TlsProtocol::Tls11,
                TlsProtocol::Tls12,
            ]
            .into_iter()
            .all(|protocol| status_of(protocol) == Some(TlsProbeStatus::NotSupported))
    }

    /// Whether CRY-02 could say something: a weak suite was seen, the offer ran to its end,
    /// or the server speaks only TLS 1.3 (no weak suite exists there).
    fn suites_tested(&self) -> bool {
        if !self.weak_suites().is_empty() {
            return true;
        }
        match &self.weak {
            Some(weak) => weak.completed,
            // No weak probe ran: no version up to TLS 1.2 was seen speaking. Only a server
            // seen speaking TLS 1.3 and refusing every older version has no weak suite.
            None => self.only_tls13(),
        }
    }
}

/// Probes every open TLS endpoint of the reachable hosts once: its versions, its weak
/// suites at the highest version up to TLS 1.2, and its certificate.
async fn inspect_tls_services<O: Opener>(
    gateway: Option<&ToolGateway<O>>,
    hosts: &[DiscoveredHost],
) -> Vec<TlsService> {
    let mut services = Vec::new();
    for host in hosts {
        for svc in host
            .services
            .iter()
            .filter(|s| s.is_open && TLS_PORTS.contains(&s.port))
        {
            services.push(inspect_tls_service(gateway, &host.ip_address, svc.port).await);
        }
    }
    services
}

/// The TLS facts of `host:port`, from hand-built hellos sent through `gateway` when there is
/// one.
async fn inspect_tls_service<O: Opener>(
    gateway: Option<&ToolGateway<O>>,
    host: &str,
    port: u16,
) -> TlsService {
    let mut outcomes = Vec::with_capacity(PROTOCOL_DEFINITIONS.len());
    for protocol in PROTOCOL_DEFINITIONS {
        let probe = probe_hello(
            gateway,
            host,
            port,
            protocol,
            version_probe_suites(protocol),
            PROBE_TIMEOUT,
        )
        .await;
        outcomes.push(probe.outcome);
    }
    // The verdicts are read once all are made: a reset is a refusal only when the host has
    // answered another probe.
    let protocols: Vec<TlsProtocolTestResult> = PROTOCOL_DEFINITIONS
        .iter()
        .zip(tls_audit::classify_outcomes(&outcomes))
        .map(|(protocol, status)| TlsProtocolTestResult {
            name: protocol.name().to_owned(),
            status,
            rating: protocol.rating(),
        })
        .collect();

    let weak = match tls_audit::highest_weak_probe_protocol(&protocols) {
        Some(protocol) => {
            Some(probe_weak_suites(gateway, host, port, protocol, PROBE_TIMEOUT).await)
        }
        None => None,
    };

    let hello = tls_audit::build_client_hello(
        TlsProtocol::Tls12,
        host,
        &super::tls_probe::TLS12_VERSION_SUITES,
    );
    let certificate = match probe_handshake_flight(gateway, host, port, &hello, PROBE_TIMEOUT).await
    {
        Ok(Some(flight)) => tls_audit::extract_certificate_from_handshake(&flight)
            .and_then(|der| sealvault::cert::inspect(&der)),
        _ => None,
    };

    TlsService {
        host: host.to_owned(),
        port,
        protocols,
        weak,
        certificate,
    }
}

/// What the SSH probes found on one SSH endpoint: its key exchange offer and, when it
/// offers an RSA host key, the size of that key. Read for CRY-04.
#[derive(Debug, Clone)]
struct SshService {
    host: String,
    port: u16,
    /// The banner and key exchange offer; `None` when the server did not give one.
    snapshot: Option<KexInitSnapshot>,
    /// The size in bits of the RSA host key; `None` when none was offered or it was not read.
    rsa_bits: Option<u32>,
}

/// Probes every open SSH port of the reachable hosts: its key exchange offer, then the size
/// of its RSA host key when it offers one. No credential is sent.
async fn inspect_ssh_services<O: Opener>(
    gateway: Option<&ToolGateway<O>>,
    hosts: &[DiscoveredHost],
) -> Vec<SshService> {
    let mut services = Vec::new();
    for host in hosts.iter().filter(|host| host.reachable) {
        for svc in host.services.iter().filter(|svc| is_ssh_service(svc)) {
            services.push(inspect_ssh_service(gateway, &host.ip_address, svc.port).await);
        }
    }
    services
}

/// The SSH facts of `host:port`, read through `gateway` when there is one.
async fn inspect_ssh_service<O: Opener>(
    gateway: Option<&ToolGateway<O>>,
    host: &str,
    port: u16,
) -> SshService {
    let snapshot = async {
        let mut stream = connect_routed(gateway, host, port, SSH_PROBE_TIMEOUT)
            .await
            .ok()?;
        timeout(
            SSH_PROBE_TIMEOUT,
            kex_probe::probe_stream(&mut stream, host.to_owned(), port),
        )
        .await
        .ok()?
        .ok()
    }
    .await;
    let offers_rsa = snapshot.as_ref().is_some_and(|s| {
        s.host_keys
            .iter()
            .any(|name| is_rsa_host_key_algorithm(name))
    });
    let rsa_bits = if offers_rsa {
        match connect_routed(gateway, host, port, SSH_PROBE_TIMEOUT).await {
            Ok(stream) => rsa_host_key_bits(stream, SSH_PROBE_TIMEOUT).await,
            Err(_) => None,
        }
    } else {
        None
    };
    SshService {
        host: host.to_owned(),
        port,
        snapshot,
        rsa_bits,
    }
}

/// CRY-04, as the C#: an SSH server advertising DSA or a SHA-1 RSA host key, or whose RSA host
/// key is under [`MIN_RSA_HOST_KEY_BITS`] bits, fails; a server whose offer or RSA key size
/// could not be read is not tested, so nothing unread is ever passed.
fn run_ssh_check(check: &mut heimdall_core::tools::secnumcloud::AuditCheck, ssh: &[SshService]) {
    let total = ssh.len();
    let mut tested = 0;
    let mut findings = 0;
    for svc in ssh {
        let plain = |detail: String| AuditEvidence {
            host: svc.host.clone(),
            detail,
            raw_data: String::new(),
        };
        let Some(snapshot) = svc.snapshot.as_ref().filter(|s| {
            !s.host_keys.is_empty() || kex_probe::is_ssh1_only_banner(&s.server_banner)
        }) else {
            check.evidence.push(plain(fl!(
                "ui-tool-secnumcloud-cry04-evidence-unread",
                port = svc.port
            )));
            continue;
        };
        let banner = fl!(
            "ui-tool-secnumcloud-cry04-raw-banner",
            banner = visible_text(&snapshot.server_banner)
        );
        if kex_probe::is_ssh1_only_banner(&snapshot.server_banner) {
            tested += 1;
            findings += 1;
            check.evidence.push(AuditEvidence {
                host: svc.host.clone(),
                detail: fl!("ui-tool-secnumcloud-cry04-evidence-ssh1", port = svc.port),
                raw_data: banner,
            });
            continue;
        }
        let weak = insecure_ssh_host_keys(&snapshot.host_keys);
        if !weak.is_empty() {
            let algorithms: Vec<String> = weak.iter().map(|name| visible_text(name)).collect();
            check.evidence.push(AuditEvidence {
                host: svc.host.clone(),
                detail: fl!(
                    "ui-tool-secnumcloud-cry04-evidence-weak",
                    port = svc.port,
                    algorithms = algorithms.join(", ")
                ),
                raw_data: banner.clone(),
            });
        }
        if let Some(bits) = svc.rsa_bits.filter(|bits| *bits < MIN_RSA_HOST_KEY_BITS) {
            check.evidence.push(plain(fl!(
                "ui-tool-secnumcloud-cry04-evidence-short-rsa",
                port = svc.port,
                bits = bits,
                min = MIN_RSA_HOST_KEY_BITS
            )));
        }
        match ssh_host_key_verdict(&snapshot.host_keys, svc.rsa_bits) {
            SshHostKeyVerdict::Weak => {
                tested += 1;
                findings += 1;
            }
            SshHostKeyVerdict::SizeUnread => check.evidence.push(plain(fl!(
                "ui-tool-secnumcloud-cry04-evidence-rsa-unread",
                port = svc.port
            ))),
            SshHostKeyVerdict::Strong => {
                tested += 1;
                let algorithms: Vec<String> = snapshot
                    .host_keys
                    .iter()
                    .map(|name| visible_text(name))
                    .collect();
                check.evidence.push(AuditEvidence {
                    host: svc.host.clone(),
                    detail: fl!(
                        "ui-tool-secnumcloud-cry04-evidence-algorithms",
                        port = svc.port,
                        algorithms = algorithms.join(", ")
                    ),
                    raw_data: banner,
                });
            }
        }
    }
    check.status = endpoint_status(findings, tested, total);
    check.summary = match check.status {
        _ if total == 0 => fl!("ui-tool-secnumcloud-cry04-skipped"),
        AuditStatus::Skipped => fl!("ui-tool-secnumcloud-not-read", total = total),
        AuditStatus::Fail => fl!(
            "ui-tool-secnumcloud-cry04-fail",
            count = findings,
            min = MIN_RSA_HOST_KEY_BITS
        ),
        AuditStatus::Warning => fl!(
            "ui-tool-secnumcloud-partial",
            tested = tested,
            unread = total.saturating_sub(tested),
            total = total
        ),
        _ => fl!("ui-tool-secnumcloud-cry04-pass", count = tested),
    };
}

/// Seconds since the Unix epoch.
fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

fn run_crypto_checks(
    chapter: &mut AuditChapter,
    tls_services: &[TlsService],
    ssh_services: &[SshService],
) {
    let total = tls_services.len();

    // CRY-01: TLS protocol versions, really offered: SSL 3.0, TLS 1.0 and TLS 1.1 are asked for
    // with our own hello, so this computer's TLS stack cannot hide them.
    if let Some(c) = chapter.checks.get_mut(0) {
        let mut tested = 0;
        let mut findings = 0;
        for svc in tls_services {
            let weak = svc.weak_versions();
            if !weak.is_empty() {
                findings += 1;
                let joined = weak.join(", ");
                c.evidence.push(AuditEvidence {
                    host: svc.host.clone(),
                    detail: fl!(
                        "ui-tool-secnumcloud-cry01-evidence",
                        port = svc.port,
                        versions = joined.as_str()
                    ),
                    raw_data: String::new(),
                });
            }
            if svc.protocols_tested() {
                tested += 1;
            } else {
                c.evidence.push(unread_evidence(svc));
            }
        }
        c.status = endpoint_status(findings, tested, total);
        c.summary = match c.status {
            _ if total == 0 => fl!("ui-tool-secnumcloud-cry01-skipped"),
            AuditStatus::Skipped => fl!("ui-tool-secnumcloud-not-read", total = total),
            AuditStatus::Fail => fl!("ui-tool-secnumcloud-cry01-fail", count = findings),
            AuditStatus::Warning => fl!(
                "ui-tool-secnumcloud-partial",
                tested = tested,
                unread = total.saturating_sub(tested),
                total = total
            ),
            _ => fl!("ui-tool-secnumcloud-cry01-pass", count = tested),
        };
    }

    // CRY-02: Weak cipher suites, offered in repeated multi-suite hellos.
    if let Some(c) = chapter.checks.get_mut(1) {
        let mut tested = 0;
        let mut findings = 0;
        for svc in tls_services {
            let weak = svc.weak_suites();
            if !weak.is_empty() {
                findings += 1;
                let joined = weak.join(", ");
                c.evidence.push(AuditEvidence {
                    host: svc.host.clone(),
                    detail: fl!(
                        "ui-tool-secnumcloud-cry02-evidence",
                        port = svc.port,
                        suites = joined.as_str()
                    ),
                    raw_data: String::new(),
                });
            }
            if svc.suites_tested() {
                tested += 1;
            } else {
                c.evidence.push(unread_evidence(svc));
            }
        }
        c.status = endpoint_status(findings, tested, total);
        c.summary = match c.status {
            _ if total == 0 => fl!("ui-tool-secnumcloud-cry02-skipped"),
            AuditStatus::Skipped => fl!("ui-tool-secnumcloud-not-read", total = total),
            AuditStatus::Fail => fl!("ui-tool-secnumcloud-cry02-fail", count = findings),
            AuditStatus::Warning => fl!(
                "ui-tool-secnumcloud-partial",
                tested = tested,
                unread = total.saturating_sub(tested),
                total = total
            ),
            _ => fl!("ui-tool-secnumcloud-cry02-ok", count = tested),
        };
    }

    // CRY-03: Certificate, from the certificate itself: expired, or signed with MD2, MD5 or
    // SHA-1, fails; expiring within `CERT_EXPIRES_SOON_DAYS` days warns. A certificate that could not be read is not tested.
    if let Some(c) = chapter.checks.get_mut(2) {
        let now = now_unix();
        let soon_limit = now + CERT_EXPIRES_SOON_DAYS * SECONDS_PER_DAY;
        let mut tested = 0;
        let mut findings = 0;
        let mut expiring = 0;
        for svc in tls_services {
            let Some(cert) = &svc.certificate else {
                c.evidence.push(unread_evidence(svc));
                continue;
            };
            tested += 1;
            if is_weak_signature_algorithm(&cert.signature_algorithm) {
                findings += 1;
                c.evidence.push(AuditEvidence {
                    host: svc.host.clone(),
                    detail: fl!(
                        "ui-tool-secnumcloud-cry03-evidence-signature",
                        port = svc.port,
                        algorithm = cert.signature_algorithm.as_str()
                    ),
                    raw_data: cert.subject.clone(),
                });
            }
            if cert.not_after_unix < now {
                findings += 1;
                c.evidence.push(AuditEvidence {
                    host: svc.host.clone(),
                    detail: fl!(
                        "ui-tool-secnumcloud-cry03-evidence-expired",
                        port = svc.port,
                        date = cert.not_after.as_str()
                    ),
                    raw_data: cert.subject.clone(),
                });
            } else if cert.not_after_unix < soon_limit {
                expiring += 1;
                c.evidence.push(AuditEvidence {
                    host: svc.host.clone(),
                    detail: fl!(
                        "ui-tool-secnumcloud-cry03-evidence-soon",
                        port = svc.port,
                        date = cert.not_after.as_str()
                    ),
                    raw_data: cert.subject.clone(),
                });
            }
        }
        c.status = endpoint_status(findings, tested, total);
        if c.status == AuditStatus::Pass && expiring > 0 {
            c.status = AuditStatus::Warning;
        }
        c.summary = match c.status {
            _ if total == 0 => fl!("ui-tool-secnumcloud-cry01-skipped"),
            AuditStatus::Skipped => fl!("ui-tool-secnumcloud-not-read", total = total),
            AuditStatus::Fail => fl!("ui-tool-secnumcloud-cry03-fail", count = findings),
            AuditStatus::Warning if expiring > 0 => {
                fl!(
                    "ui-tool-secnumcloud-cry03-warn-soon",
                    count = expiring,
                    days = CERT_EXPIRES_SOON_DAYS
                )
            }
            AuditStatus::Warning => fl!(
                "ui-tool-secnumcloud-partial",
                tested = tested,
                unread = total.saturating_sub(tested),
                total = total
            ),
            _ => fl!("ui-tool-secnumcloud-cry03-pass", count = tested),
        };
    }

    // CRY-04: SSH key strength, from the key exchange offer and the RSA host key size.
    if let Some(c) = chapter.checks.get_mut(3) {
        run_ssh_check(c, ssh_services);
    }
}

/// The evidence line of an endpoint a check could not read.
fn unread_evidence(svc: &TlsService) -> AuditEvidence {
    AuditEvidence {
        host: svc.host.clone(),
        detail: fl!("ui-tool-secnumcloud-tls-unread", port = svc.port),
        raw_data: String::new(),
    }
}

fn run_access_checks(chapter: &mut AuditChapter, hosts: &[DiscoveredHost]) {
    // ACC-01: Default credentials. Never tried by design, as no tool here logs in with
    // them: skipped, never a pass nothing tested.
    if let Some(c) = chapter.checks.get_mut(0) {
        c.status = AuditStatus::Skipped;
        c.summary = fl!("ui-tool-secnumcloud-acc01-skipped");
    }

    // ACC-02: SMB signing. No SMB negotiation is made here: what is found is listed, not
    // judged.
    if let Some(c) = chapter.checks.get_mut(1) {
        let found = hosts
            .iter()
            .flat_map(|h| h.services.iter().filter(|s| s.is_open && s.port == 445))
            .count();
        c.status = AuditStatus::Skipped;
        c.summary = if found == 0 {
            fl!("ui-tool-secnumcloud-acc02-skipped")
        } else {
            fl!("ui-tool-secnumcloud-acc02-not-tested", count = found)
        };
    }

    // ACC-03: SNMP community strings. No SNMP request is sent over UDP here.
    if let Some(c) = chapter.checks.get_mut(2) {
        let found = hosts
            .iter()
            .flat_map(|h| h.services.iter().filter(|s| s.is_open && s.port == 161))
            .count();
        c.status = AuditStatus::Skipped;
        c.summary = if found == 0 {
            fl!("ui-tool-secnumcloud-acc03-skipped")
        } else {
            fl!("ui-tool-secnumcloud-acc03-not-tested", count = found)
        };
    }
}

fn run_operations_checks(chapter: &mut AuditChapter, hosts: &[DiscoveredHost]) {
    let unknown = fl!("ui-tool-secnumcloud-unknown");

    // OPS-01: SPF/DKIM/DMARC records
    if let Some(c) = chapter.checks.get_mut(0) {
        c.status = AuditStatus::Skipped;
        c.summary = fl!("ui-tool-secnumcloud-ops01-skipped");
    }

    // OPS-02: CAA records
    if let Some(c) = chapter.checks.get_mut(1) {
        c.status = AuditStatus::Skipped;
        c.summary = fl!("ui-tool-secnumcloud-ops02-skipped");
    }

    // OPS-03: Known CVE detection
    if let Some(c) = chapter.checks.get_mut(2) {
        let mut matched_cves = 0;
        let mut checked_banners = 0;
        for host in hosts {
            for svc in host.services.iter().filter(|s| s.is_open) {
                if let Some(banner) = &svc.banner {
                    checked_banners += 1;
                    if let Some((software, version)) = parse_banner(banner) {
                        let cves = find_cves_for_software(software, &version);
                        for cve in cves {
                            matched_cves += 1;
                            c.evidence.push(AuditEvidence {
                                host: host.ip_address.clone(),
                                detail: fl!(
                                    "ui-tool-secnumcloud-ops03-evidence",
                                    port = svc.port,
                                    software = software,
                                    version = version.as_str(),
                                    cve = cve.id,
                                    severity = cve.severity
                                ),
                                raw_data: cve.summary.to_string(),
                            });
                        }
                    }
                }
            }
        }
        // A match is a warning to verify (a banner can lie or be out of date), and no banner
        // read means nothing was matched.
        if checked_banners == 0 {
            c.status = AuditStatus::Skipped;
            c.summary = fl!("ui-tool-secnumcloud-ops03-not-tested");
        } else if matched_cves == 0 {
            c.status = AuditStatus::Pass;
            c.summary = fl!("ui-tool-secnumcloud-ops03-pass");
        } else {
            c.status = AuditStatus::Warning;
            c.summary = fl!("ui-tool-secnumcloud-ops03-warn", count = matched_cves);
        }
    }

    // OPS-04: Service inventory. Nothing was inventoried on a host that never answered.
    if let Some(c) = chapter.checks.get_mut(3) {
        let mut count = 0;
        for host in hosts {
            for svc in host.services.iter().filter(|s| s.is_open) {
                count += 1;
                c.evidence.push(AuditEvidence {
                    host: host.ip_address.clone(),
                    detail: fl!(
                        "ui-tool-secnumcloud-ops04-evidence",
                        port = svc.port,
                        service = svc.service_name.as_deref().unwrap_or(&unknown)
                    ),
                    raw_data: svc.banner.clone().unwrap_or_default(),
                });
            }
        }
        if hosts.iter().any(|h| h.reachable) {
            c.status = AuditStatus::Pass;
            c.summary = fl!(
                "ui-tool-secnumcloud-ops04-summary",
                count = count,
                hosts = hosts.len()
            );
        } else {
            c.status = AuditStatus::Skipped;
            c.summary = fl!("ui-tool-secnumcloud-no-answer");
        }
    }
}

#[cfg(test)]
mod tests {
    use heimdall_core::tools::secnumcloud::AuditCheck;

    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpListener;

    use super::super::file_export::Format;
    use super::super::route_bar::doubles::{Loopback, Refusing};
    use super::*;

    /// A report whose evidence holds what a hostile server could send back.
    fn hostile_report() -> AuditReport {
        AuditReport {
            start_time: "2026-10-17T10:00:00Z".to_owned(),
            end_time: "2026-10-17T10:01:00Z".to_owned(),
            scope: AuditScope::default(),
            chapters: vec![AuditChapter {
                id: "NET".to_owned(),
                name: "Network Security".to_owned(),
                secnumcloud_ref: "9".to_owned(),
                checks: vec![AuditCheck {
                    id: "NET-02".to_owned(),
                    name: "HTTP security headers".to_owned(),
                    secnumcloud_clause: "9.4.1".to_owned(),
                    status: AuditStatus::Fail,
                    summary: "<b>missing</b>".to_owned(),
                    evidence: vec![AuditEvidence {
                        host: "10.0.0.1".to_owned(),
                        detail: "Server: <script>alert(1)</script>".to_owned(),
                        raw_data: "=HYPERLINK(\"http://x\")".to_owned(),
                    }],
                    is_informational: false,
                }],
            }],
        }
    }

    #[test]
    fn nothing_is_saved_before_an_audit_ends() {
        let pane = SecNumCloudPane::default();
        assert!(pane.export_csv().is_none());
        assert!(pane.export_html().is_none());
    }

    #[test]
    fn the_report_and_the_evidence_are_saved_to_files_named_as_the_csharp() {
        let mut pane = SecNumCloudPane::default();
        pane.scan_id_counter = 1;
        pane.is_auditing = true;
        pane.finished(1, Ok(hostile_report()));

        let html = pane.export_html().expect("a report to save");
        assert_eq!(html.slot(), CopySlot::SecNumCloudHtml);
        assert_eq!(html.format(), Format::Html);
        assert!(html.suggested_name().starts_with("SecNumCloud_Audit_"));
        assert!(html.suggested_name().ends_with(".html"));
        assert!(
            html.content()
                .contains("Server: &lt;script&gt;alert(1)&lt;/script&gt;"),
            "the server's words are escaped"
        );
        assert!(!html.content().contains("<script>"));
        assert!(html.content().contains("&lt;b&gt;missing&lt;/b&gt;"));

        let csv = pane.export_csv().expect("evidence to save");
        assert_eq!(csv.slot(), CopySlot::SecNumCloudCsv);
        assert_eq!(csv.format(), Format::Csv);
        assert!(csv.suggested_name().starts_with("SecNumCloud_Evidence_"));
        assert!(csv.suggested_name().ends_with(".csv"));
        let lines: Vec<&str> = csv.content().lines().collect();
        assert_eq!(
            lines[0],
            "Chapter,CheckID,CheckName,Clause,Status,Host,Detail,RawData"
        );
        assert!(
            lines[1].ends_with(",\"'=HYPERLINK(\"\"http://x\"\")\""),
            "the raw data's formula defused: {}",
            lines[1]
        );
    }

    #[tokio::test]
    async fn a_service_is_discovered_over_the_channel_with_its_banner() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let address = listener.local_addr().expect("address");
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let _ = socket.write_all(b"SSH-2.0-OpenSSH_9.6\r\n").await;
            }
        });
        let gateway = ToolGateway::over(Loopback(address), 4);
        let host = probe_host(Some(&gateway), "app.internal").await;
        assert_eq!(host.ip_address, "app.internal");
        assert!(host.services.iter().any(|service| {
            service.port == 22
                && service
                    .banner
                    .as_deref()
                    .is_some_and(|banner| banner.starts_with("SSH-2.0-OpenSSH"))
        }));
    }

    #[tokio::test]
    async fn the_standard_depth_probes_every_tls_port_and_quick_stops_short() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let address = listener.local_addr().expect("address");
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let _ = socket.write_all(b"hello\r\n").await;
            }
        });
        let gateway = ToolGateway::over(Loopback(address), 4);
        let found = |host: DiscoveredHost| -> Vec<u16> {
            host.services.iter().map(|service| service.port).collect()
        };
        let standard = found(probe_host(Some(&gateway), "app.internal").await);
        for port in TLS_PORTS {
            assert!(standard.contains(port), "{port}");
        }
        let quick = AuditDepth::Quick.ports();
        let quick = found(probe_host_on(Some(&gateway), "app.internal", &quick).await);
        assert!(!quick.contains(&636), "{quick:?}");
        assert_eq!(standard[..quick.len()], quick[..], "in list order");
        let deep = AuditDepth::Deep.ports();
        assert_eq!(standard[..], deep[..standard.len()]);
        let unique: std::collections::HashSet<_> = deep.iter().collect();
        assert_eq!(unique.len(), deep.len(), "no port twice");
    }

    #[tokio::test]
    async fn a_refused_channel_finds_nothing_and_connects_nothing_directly() {
        // The ports probed are fixed, so no bait can stand on them: a direct connection to
        // the loopback would find a service wherever the machine serves one.
        let gateway = ToolGateway::over(Refusing, 4);
        let host = probe_host(Some(&gateway), "127.0.0.1").await;
        assert!(host.services.is_empty());
        assert!(
            !host.reachable,
            "a refused channel is no answer from the host"
        );
        // A web port is read through the channel too: a listener nobody may reach from here
        // is never connected to.
        let (port, watch) = super::super::route_bar::doubles::bait().await;
        let read = read_web_headers(Some(&gateway), "127.0.0.1", port).await;
        assert_eq!(read, WebRead::NotRead);
        assert!(!watch.await.expect("watch"), "nothing connected from here");
    }

    #[test]
    fn ssh_key_strength_is_skipped_when_no_ssh_service_was_found() {
        let mut chapter = chapter_of("CRY", 4);
        run_crypto_checks(&mut chapter, &[], &[]);
        assert_eq!(chapter.checks[3].status, AuditStatus::Skipped);
        assert_eq!(
            chapter.checks[3].summary,
            fl!("ui-tool-secnumcloud-cry04-skipped")
        );
    }

    fn ssh_service(banner: &str, host_keys: &[&str], rsa_bits: Option<u32>) -> SshService {
        let names = |list: &[&str]| list.iter().map(|n| (*n).to_owned()).collect::<Vec<_>>();
        SshService {
            host: "10.0.0.5".to_owned(),
            port: 22,
            snapshot: Some(KexInitSnapshot {
                host: "10.0.0.5".to_owned(),
                port: 22,
                server_banner: banner.to_owned(),
                key_exchange: names(&["curve25519-sha256"]),
                host_keys: names(host_keys),
                encryption_c2s: Vec::new(),
                encryption_s2c: Vec::new(),
                mac_c2s: Vec::new(),
                mac_s2c: Vec::new(),
                compression_c2s: Vec::new(),
                compression_s2c: Vec::new(),
            }),
            rsa_bits,
        }
    }

    fn cry04(services: &[SshService]) -> heimdall_core::tools::secnumcloud::AuditCheck {
        let mut chapter = chapter_of("CRY", 4);
        run_crypto_checks(&mut chapter, &[], services);
        chapter.checks.remove(3)
    }

    #[test]
    fn cry04_fails_dsa_and_sha1_rsa_host_keys() {
        let check = cry04(&[ssh_service(
            "SSH-2.0-OpenSSH_9.6",
            &["ssh-ed25519", "ssh-dss"],
            None,
        )]);
        assert_eq!(check.status, AuditStatus::Fail);
        assert_eq!(check.evidence.len(), 1);
        assert_eq!(
            check.evidence[0].detail,
            fl!(
                "ui-tool-secnumcloud-cry04-evidence-weak",
                port = 22,
                algorithms = "ssh-dss"
            )
        );
        let sha1 = cry04(&[ssh_service("SSH-2.0-x", &["ssh-rsa"], Some(4096))]);
        assert_eq!(sha1.status, AuditStatus::Fail);
    }

    #[test]
    fn cry04_fails_a_short_rsa_key_and_passes_a_measured_strong_one() {
        let short = cry04(&[ssh_service(
            "SSH-2.0-x",
            &["rsa-sha2-512", "rsa-sha2-256"],
            Some(1024),
        )]);
        assert_eq!(short.status, AuditStatus::Fail);
        assert_eq!(
            short.evidence[0].detail,
            fl!(
                "ui-tool-secnumcloud-cry04-evidence-short-rsa",
                port = 22,
                bits = 1024,
                min = MIN_RSA_HOST_KEY_BITS
            )
        );
        let strong = cry04(&[ssh_service(
            "SSH-2.0-x",
            &["rsa-sha2-512", "rsa-sha2-256", "ssh-ed25519"],
            Some(3072),
        )]);
        assert_eq!(strong.status, AuditStatus::Pass);
        let ed25519 = cry04(&[ssh_service("SSH-2.0-x", &["ssh-ed25519"], None)]);
        assert_eq!(ed25519.status, AuditStatus::Pass);
    }

    #[test]
    fn cry04_never_passes_what_it_did_not_measure() {
        // An RSA key whose size was not read: not tested, not a pass.
        let unread_rsa = cry04(&[ssh_service("SSH-2.0-x", &["rsa-sha2-512"], None)]);
        assert_eq!(unread_rsa.status, AuditStatus::Skipped);
        assert_eq!(
            unread_rsa.evidence[0].detail,
            fl!("ui-tool-secnumcloud-cry04-evidence-rsa-unread", port = 22)
        );
        // No offer read at all (the port closed, or the probe failed).
        let none = cry04(&[SshService {
            snapshot: None,
            ..ssh_service("", &[], None)
        }]);
        assert_eq!(none.status, AuditStatus::Skipped);
        assert_eq!(none.summary, fl!("ui-tool-secnumcloud-not-read", total = 1));
        // A clean endpoint beside an unread one is a warning, and a finding beside it a fail.
        let clean = ssh_service("SSH-2.0-x", &["ssh-ed25519"], None);
        let unread = SshService {
            snapshot: None,
            ..ssh_service("", &[], None)
        };
        assert_eq!(
            cry04(&[clean.clone(), unread.clone()]).status,
            AuditStatus::Warning
        );
        let weak = ssh_service("SSH-2.0-x", &["ssh-dss"], None);
        assert_eq!(cry04(&[weak, unread]).status, AuditStatus::Fail);
    }

    #[test]
    fn cry04_fails_an_ssh_1_only_server_and_shows_the_banner_safely() {
        let mut old = ssh_service("SSH-1.5-old", &[], None);
        old.snapshot = Some(heimdall_ssh::kex_probe::ssh1_only_snapshot(
            "10.0.0.5".to_owned(),
            22,
            "SSH-1.5-old".to_owned(),
        ));
        assert_eq!(cry04(&[old]).status, AuditStatus::Fail);
        let hostile = cry04(&[ssh_service("SSH-2.0-a\u{1b}[31mb", &["ssh-ed25519"], None)]);
        assert!(!hostile.evidence[0].raw_data.contains('\u{1b}'));
    }

    #[tokio::test]
    async fn a_subnet_sweep_keeps_only_the_hosts_that_answered() {
        let (mut out, _progress) = iced::futures::channel::mpsc::channel(8);
        // Through a gateway that refuses every channel nothing answers, and nothing is
        // connected from here.
        let gateway = ToolGateway::over(Refusing, 4);
        assert!(
            discover_subnet(Some(&gateway), "10.0.0.0/30", &mut out, 1)
                .await
                .hosts
                .is_empty()
        );
        // A subnet past the caps is no scope: nothing is swept.
        let none: Option<&ToolGateway<Loopback>> = None;
        let past = discover_subnet(none, "10.0.0.0/15", &mut out, 1).await;
        assert!(past.hosts.is_empty() && past.swept == 0);
        // This computer's own range is no scope.
        let own = discover_subnet(none, "127.0.0.1/32", &mut out, 1).await;
        assert!(own.hosts.is_empty() && own.swept == 0);
    }

    #[tokio::test]
    async fn a_sweep_reports_its_progress() {
        let (mut out, mut progress) = iced::futures::channel::mpsc::channel(16);
        let gateway = ToolGateway::over(Refusing, 4);
        let sweep = discover_subnet(Some(&gateway), "10.0.0.0/23", &mut out, 7).await;
        assert_eq!(sweep.swept, 510);
        drop(out);
        let mut seen = 0;
        while let Some(message) = iced::futures::StreamExt::next(&mut progress).await {
            assert!(matches!(message, SecNumCloudMessage::Progress(7, _, _)));
            seen += 1;
        }
        assert_eq!(seen, 510 / SWEEP_PROGRESS_EVERY);
    }

    /// A gateway that counts the channels it is asked for, and refuses each after a pause.
    struct Counting(std::sync::Arc<std::sync::atomic::AtomicUsize>);

    impl Opener for Counting {
        type Stream = tokio::net::TcpStream;

        async fn open(
            &self,
            host: String,
            port: u16,
        ) -> Result<tokio::net::TcpStream, heimdall_ssh::ConnectError> {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            tokio::time::sleep(Duration::from_millis(5)).await;
            Err(heimdall_ssh::ConnectError::JumpRefused { host, port })
        }
    }

    #[tokio::test]
    async fn a_cancelled_sweep_stops_connecting() {
        let asked = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let gateway = ToolGateway::over(Counting(asked.clone()), 64);
        let (mut out, _progress) = iced::futures::channel::mpsc::channel(1);
        let sweep = discover_subnet(Some(&gateway), "10.0.0.0/16", &mut out, 1);
        // The sweep is far from done when it is dropped, as Stop drops it.
        assert!(
            tokio::time::timeout(Duration::from_millis(100), sweep)
                .await
                .is_err()
        );
        let at_drop = asked.load(std::sync::atomic::Ordering::SeqCst);
        assert!(at_drop > 0 && at_drop < 65_534);
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(asked.load(std::sync::atomic::Ordering::SeqCst), at_drop);
    }

    #[test]
    fn stop_and_the_tab_closing_abort_the_running_audit() {
        let (_, handle) = Task::<()>::none().abortable();
        let watcher = handle.clone();
        let mut pane = SecNumCloudPane::default();
        pane.stop = Some(handle.abort_on_drop());
        pane.is_auditing = true;
        pane.cancel();
        assert!(watcher.is_aborted());
        assert!(pane.stop.is_none() && !pane.is_auditing);
        assert!(pane.notice.is_some(), "Stop says the audit was stopped");
        let (_, handle) = Task::<()>::none().abortable();
        let watcher = handle.clone();
        pane.stop = Some(handle.abort_on_drop());
        drop(pane);
        assert!(watcher.is_aborted());
    }

    #[tokio::test]
    async fn segmentation_counts_the_hosts_that_answered_only() {
        let none: Option<&ToolGateway<Loopback>> = None;
        let mut silent = chapter_of("NET", 4);
        run_network_checks(
            &mut silent,
            &[host("10.0.0.1", false), host("10.0.1.1", false)],
            none,
        )
        .await;
        assert_eq!(silent.checks[3].status, AuditStatus::Skipped);
        let mut one = chapter_of("NET", 4);
        run_network_checks(
            &mut one,
            &[host("10.0.0.1", true), host("10.0.1.1", false)],
            none,
        )
        .await;
        assert_eq!(one.checks[3].status, AuditStatus::Warning);
        let mut two = chapter_of("NET", 4);
        run_network_checks(
            &mut two,
            &[host("10.0.0.1", true), host("10.0.1.1", true)],
            none,
        )
        .await;
        assert_eq!(two.checks[3].status, AuditStatus::Pass);
    }

    #[test]
    fn a_cve_match_is_a_warning_and_no_banner_is_not_tested() {
        let mut bare = host("10.0.0.1", true);
        bare.services = vec![open(80)];
        let mut chapter = chapter_of("OPS", 4);
        run_operations_checks(&mut chapter, &[bare]);
        assert_eq!(chapter.checks[2].status, AuditStatus::Skipped);

        let mut old = host("10.0.0.1", true);
        let mut ssh = open(22);
        ssh.banner = Some("SSH-2.0-OpenSSH_7.2p2".to_owned());
        old.services = vec![ssh];
        let mut chapter = chapter_of("OPS", 4);
        run_operations_checks(&mut chapter, &[old]);
        assert_eq!(chapter.checks[2].status, AuditStatus::Warning);
    }

    #[test]
    fn weak_suites_are_untested_unless_the_server_speaks_only_tls_13() {
        // TLS 1.3 refused and every older version not tested: nothing is known.
        let unknown = tls_service([NT, NT, NT, NT, NS], None, None);
        assert!(!unknown.suites_tested());
        // TLS 1.3 supported but TLS 1.2 not tested: an older version may hide weak suites.
        let doubtful = tls_service([NS, NS, NS, NT, SU], None, None);
        assert!(!doubtful.suites_tested());
        let only13 = tls_service([NS, NS, NS, NS, SU], None, None);
        assert!(only13.suites_tested());
    }

    /// A server that answers every connection with `answer`, then closes.
    async fn answering(answer: &'static [u8]) -> std::net::SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let address = listener.local_addr().expect("address");
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let mut request = [0_u8; 1024];
                let _ = socket.read(&mut request).await;
                let _ = socket.write_all(answer).await;
            }
        });
        address
    }

    #[tokio::test]
    async fn an_answer_that_is_not_http_is_not_read_and_never_a_pass() {
        let address = answering(b"SSH-2.0-OpenSSH_9.6\r\n\r\n").await;
        let gateway = ToolGateway::over(Loopback(address), 4);
        assert_eq!(
            read_web_headers(Some(&gateway), "app.internal", 80).await,
            WebRead::NotRead
        );
    }

    #[tokio::test]
    async fn an_http_answer_lists_the_headers_it_lacks() {
        let address =
            answering(b"HTTP/1.1 200 OK\r\nstrict-transport-security: max-age=1\r\n\r\n").await;
        let gateway = ToolGateway::over(Loopback(address), 4);
        match read_web_headers(Some(&gateway), "app.internal", 80).await {
            WebRead::Headers(missing) => {
                assert_eq!(missing.len(), 3);
                assert!(!missing.iter().any(|h| h == "Strict-Transport-Security"));
            }
            WebRead::NotRead => panic!("an HTTP answer is read"),
        }
    }

    #[tokio::test]
    async fn a_refused_connection_means_the_host_answered() {
        // A bound-then-dropped port refuses: the host is there.
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("address").port();
        drop(listener);
        let refused = connect_routed::<heimdall_ssh::Connection>(
            None,
            "127.0.0.1",
            port,
            PORT_CONNECT_TIMEOUT,
        )
        .await;
        assert_eq!(
            refused.err().map(|e| e.kind()),
            Some(std::io::ErrorKind::ConnectionRefused)
        );
        let host = probe_host::<heimdall_ssh::Connection>(None, "127.0.0.1").await;
        assert!(host.reachable, "refusals and open ports are answers");
    }

    fn host(name: &str, reachable: bool) -> DiscoveredHost {
        DiscoveredHost {
            ip_address: name.to_owned(),
            services: Vec::new(),
            reachable,
        }
    }

    fn open(port: u16) -> DiscoveredService {
        DiscoveredService {
            port,
            is_open: true,
            service_name: None,
            banner: None,
            cert_subject: None,
            cert_expiry: None,
            cert_expired: false,
            cert_expires_soon: false,
            cert_sig_algo: None,
            cert_sans: Vec::new(),
        }
    }

    fn chapter_of(id: &str, count: usize) -> AuditChapter {
        use heimdall_core::tools::secnumcloud::AuditCheck;
        AuditChapter {
            id: id.to_owned(),
            name: id.to_owned(),
            secnumcloud_ref: String::new(),
            checks: (0..count)
                .map(|i| AuditCheck {
                    id: format!("{id}-{i}"),
                    name: String::new(),
                    secnumcloud_clause: String::new(),
                    status: AuditStatus::Skipped,
                    summary: String::new(),
                    evidence: Vec::new(),
                    is_informational: false,
                })
                .collect(),
        }
    }

    #[tokio::test]
    async fn the_inventory_passes_only_what_answered() {
        let none: Option<&ToolGateway<Loopback>> = None;
        let mut silent = chapter_of("NET", 4);
        run_network_checks(&mut silent, &[host("10.0.0.1", false)], none).await;
        assert_eq!(silent.checks[0].status, AuditStatus::Skipped);
        assert_eq!(silent.checks[1].status, AuditStatus::Skipped);

        let mut half = chapter_of("NET", 4);
        run_network_checks(
            &mut half,
            &[host("10.0.0.1", true), host("10.0.0.2", false)],
            none,
        )
        .await;
        assert_eq!(half.checks[0].status, AuditStatus::Warning);

        let mut all = chapter_of("NET", 4);
        run_network_checks(&mut all, &[host("10.0.0.1", true)], none).await;
        assert_eq!(all.checks[0].status, AuditStatus::Pass);
    }

    #[test]
    fn the_service_inventory_passes_only_a_host_that_answered() {
        let mut silent = chapter_of("OPS", 4);
        run_operations_checks(&mut silent, &[host("10.0.0.1", false)]);
        assert_eq!(silent.checks[3].status, AuditStatus::Skipped);
        let mut answered = chapter_of("OPS", 4);
        run_operations_checks(&mut answered, &[host("10.0.0.1", true)]);
        assert_eq!(answered.checks[3].status, AuditStatus::Pass);
    }

    #[test]
    fn no_access_check_passes_what_it_did_not_test() {
        let mut found = host("10.0.0.1", true);
        found.services = vec![open(445), open(161)];
        let mut chapter = chapter_of("ACC", 3);
        run_access_checks(&mut chapter, &[found]);
        for check in &chapter.checks {
            assert_eq!(check.status, AuditStatus::Skipped, "{}", check.id);
        }
        assert_eq!(
            chapter.checks[0].summary,
            fl!("ui-tool-secnumcloud-acc01-skipped")
        );
    }

    fn tls_service(
        protocols: [TlsProbeStatus; 5],
        weak: Option<WeakProbeResult>,
        certificate: Option<sealvault::cert::CertificateSummary>,
    ) -> TlsService {
        TlsService {
            host: "10.0.0.1".to_owned(),
            port: 443,
            protocols: PROTOCOL_DEFINITIONS
                .iter()
                .zip(protocols)
                .map(|(p, status)| TlsProtocolTestResult {
                    name: p.name().to_owned(),
                    status,
                    rating: p.rating(),
                })
                .collect(),
            weak,
            certificate,
        }
    }

    const NS: TlsProbeStatus = TlsProbeStatus::NotSupported;
    const SU: TlsProbeStatus = TlsProbeStatus::Supported;
    const NT: TlsProbeStatus = TlsProbeStatus::NotTested;

    fn crypto(services: &[TlsService]) -> AuditChapter {
        let mut chapter = chapter_of("CRY", 4);
        run_crypto_checks(&mut chapter, services, &[]);
        chapter
    }

    #[test]
    fn a_tls_port_is_never_passed_without_a_probe() {
        // No TLS endpoint, or one that said nothing readable: skipped, never passed.
        let none = crypto(&[]);
        assert!(
            none.checks[..3]
                .iter()
                .all(|c| c.status == AuditStatus::Skipped)
        );
        let silent = crypto(&[tls_service([NT; 5], None, None)]);
        assert!(
            silent.checks[..3]
                .iter()
                .all(|c| c.status == AuditStatus::Skipped)
        );
    }

    #[test]
    fn a_weak_protocol_or_suite_fails_the_check() {
        let weak = WeakProbeResult {
            accepted: vec![0x0009],
            completed: true,
        };
        let chapter = crypto(&[tls_service([NS, SU, NS, SU, NS], Some(weak), None)]);
        assert_eq!(chapter.checks[0].status, AuditStatus::Fail);
        assert_eq!(chapter.checks[1].status, AuditStatus::Fail);
        assert!(
            chapter.checks[1].evidence[0]
                .detail
                .contains("TLS_RSA_WITH_DES_CBC_SHA")
        );
        // The certificate could not be read: not tested.
        assert_eq!(chapter.checks[2].status, AuditStatus::Skipped);
    }

    #[test]
    fn a_clean_endpoint_passes_and_a_half_read_one_only_warns() {
        let clean_weak = WeakProbeResult {
            accepted: Vec::new(),
            completed: true,
        };
        let clean = tls_service([NS, NS, NS, SU, SU], Some(clean_weak.clone()), None);
        let chapter = crypto(std::slice::from_ref(&clean));
        assert_eq!(chapter.checks[0].status, AuditStatus::Pass);
        assert_eq!(chapter.checks[1].status, AuditStatus::Pass);

        let unread = tls_service([NT; 5], None, None);
        let chapter = crypto(&[clean, unread]);
        assert_eq!(chapter.checks[0].status, AuditStatus::Warning);
        assert_eq!(chapter.checks[1].status, AuditStatus::Warning);
    }

    fn certificate(algorithm: &str, not_after_unix: u64) -> sealvault::cert::CertificateSummary {
        sealvault::cert::CertificateSummary {
            subject: "CN=lab".to_owned(),
            issuer: "CN=lab".to_owned(),
            not_before: String::new(),
            not_after: "2030-01-01T00:00:00Z".to_owned(),
            not_before_unix: 0,
            not_after_unix,
            serial: String::new(),
            signature_algorithm: algorithm.to_owned(),
            alt_names: Vec::new(),
            key_size_bits: 2048,
        }
    }

    #[test]
    fn the_certificate_decides_cry_03() {
        let far = now_unix() + 365 * SECONDS_PER_DAY;
        let status = |cert| {
            let service = tls_service([NS, NS, NS, SU, SU], None, Some(cert));
            crypto(&[service]).checks[2].status
        };
        assert_eq!(status(certificate("sha256RSA", far)), AuditStatus::Pass);
        assert_eq!(status(certificate("sha1RSA", far)), AuditStatus::Fail);
        assert_eq!(status(certificate("md5RSA", far)), AuditStatus::Fail);
        assert_eq!(status(certificate("sha256RSA", 1)), AuditStatus::Fail);
        let soon = now_unix() + 5 * SECONDS_PER_DAY;
        assert_eq!(status(certificate("sha256RSA", soon)), AuditStatus::Warning);
    }

    #[test]
    fn each_kind_of_bad_scope_entry_has_its_own_message() {
        assert_eq!(parse_scope("https://host/path"), Err(ScopeProblem::Url));
        assert_eq!(parse_scope("fe80::1%eth0"), Err(ScopeProblem::ZoneId));
        assert_eq!(parse_scope("host.lab:443"), Err(ScopeProblem::HostPort));
        assert_eq!(parse_scope("[::1]:443"), Err(ScopeProblem::HostPort));
        assert_eq!(parse_scope("10.0.0.0/8"), Err(ScopeProblem::SubnetPrefix));
        assert_eq!(
            parse_scope("127.0.0.0/24"),
            Err(ScopeProblem::SubnetReserved)
        );
        assert_eq!(
            parse_scope("10.0.0.0/24\nhost.lab"),
            Err(ScopeProblem::Mixed)
        );
        assert!(parse_scope("# note\n\n10.0.0.1\n::1\nhost.lab").is_ok());
        let messages = [
            problem_message(ScopeProblem::Url),
            problem_message(ScopeProblem::ZoneId),
            problem_message(ScopeProblem::HostPort),
            problem_message(ScopeProblem::Subnet),
            problem_message(ScopeProblem::Mixed),
        ];
        for (i, a) in messages.iter().enumerate() {
            for b in &messages[i + 1..] {
                assert_ne!(a, b);
            }
        }
    }

    #[test]
    fn a_report_with_nothing_tested_shows_no_score() {
        let mut report = hostile_report();
        report.chapters[0].checks[0].status = AuditStatus::Skipped;
        assert_eq!(
            compliance_text(&report),
            fl!("ui-tool-secnumcloud-no-score")
        );
        let mut pane = SecNumCloudPane::default();
        pane.scan_id_counter = 1;
        pane.is_auditing = true;
        pane.finished(1, Ok(report));
        let html = pane.export_html().expect("a report");
        assert!(!html.content().contains("0%"));
    }

    #[test]
    fn what_is_said_is_written_when_shown() {
        use super::super::localized_text::support::{deferred, tool_tab};

        let tab = tool_tab();
        let mut pane = SecNumCloudPane::default();
        let _ = pane.update(SecNumCloudMessage::StartAudit, tab, None);
        assert!(deferred(pane.error.as_ref()), "no scope");
        pane.scope = "https://host/path".to_owned();
        let _ = pane.update(SecNumCloudMessage::StartAudit, tab, None);
        assert!(deferred(pane.error.as_ref()), "a refused scope");
        pane.is_auditing = true;
        pane.cancel();
        assert!(deferred(pane.notice.as_ref()), "stopped");
    }
}
