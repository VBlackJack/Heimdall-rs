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

//! The SSH Key Auditor tool, as the C# `SshKeyAuditView` and `SshKeyAuditViewModel`:
//! parses and inspects SSH keys (OpenSSH public/private, PEM PKCS#1, PKCS#8, legacy DSA/EC, SPKI),
//! evaluates algorithm security and key size, checks passphrase encryption, computes SHA-256
//! fingerprints, and displays security ratings and granular findings.

#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_precision_loss,
    clippy::doc_markdown,
    clippy::fn_params_excessive_bools,
    clippy::module_name_repetitions,
    clippy::redundant_closure_for_method_calls,
    clippy::too_many_lines
)]

use std::path::PathBuf;

use heimdall_app::TabId;
use heimdall_app::ssh_fleet_audit::{
    self as fleet, Finding, FleetInput, Issue, Report, ScanError, Severity, TargetKind,
};
use heimdall_core::tools::ssh_key_audit::{
    self, FindingKind, FindingSeverity, SecurityRating, SshKeyAuditResult,
};
use iced::widget::text_editor::{Action, Content};
use iced::widget::{column, container, row, text};
use iced::{Alignment, Background, Border, Element, Length, Task, Theme, window};
use zeroize::Zeroizing;

use super::LocalizedText;
use super::agent_card::{AgentCard, AgentCardMessage};
use super::file_export::FileExport;
use super::{CopySlot, ToolMessage, ToolPane, key_parts};
use crate::file_dialog::{FileDialog, Pick};
use crate::i18n::fl;
use crate::shell::Message;
use crate::styles;
use crate::tokens::{font_size, radius, spacing};

/// The marks for findings severity.
const PASS_MARK: &str = "\u{2713}";
const WARN_MARK: &str = "!";
const FAIL_MARK: &str = "\u{2717}";

/// What the fleet report's file name starts with, as the C#.
const FLEET_REPORT_PREFIX: &str = "ssh-fleet-compliance";

/// The most findings the card draws; the CSV export holds them all.
const MAX_FINDINGS_SHOWN: usize = 100;

/// Messages dispatched by the SSH Key Auditor.
#[derive(Debug, Clone)]
pub enum SshAuditMessage {
    /// Text editor action performed.
    Input(Action),
    /// Browse button clicked to open file picker.
    Browse,
    /// A file was loaded or failed to load.
    Loaded(Option<LoadedFile>),
    /// Copy the key fingerprint to the clipboard.
    CopyFingerprint,
    /// The card of the agents' keys.
    Agent(AgentCardMessage),
    /// Scan the saved profiles and gateways and the trusted host keys.
    ScanFleet,
    /// The scan ended.
    FleetScanned(Result<Report, ScanError>),
    /// Save the findings as CSV.
    ExportFleet,
}

/// The result of reading a key file chosen from the dialog.
#[derive(Debug, Clone)]
pub enum LoadedFile {
    Text(String),
    TooLarge(usize),
    ReadError(LocalizedText),
}

/// The SSH Key Auditor view state.
#[derive(Default)]
pub struct SshAuditPane {
    input: Content,
    file_error: Option<LocalizedText>,
    result: Option<SshKeyAuditResult>,
    has_input: bool,
    /// Whether a fleet scan is under way.
    scanning: bool,
    /// What the latest fleet scan found.
    fleet: Option<Report>,
    /// Why the latest fleet scan failed.
    fleet_error: Option<LocalizedText>,
    /// The keys the running agents hold.
    pub(super) agent: AgentCard,
}

impl std::fmt::Debug for SshAuditPane {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SshAuditPane")
            .field("has_input", &self.has_input)
            .field("has_result", &self.result.is_some())
            .field("file_error", &self.file_error)
            .finish_non_exhaustive()
    }
}

/// The outcome of updating the SSH Key Auditor.
#[derive(Debug)]
pub enum Outcome {
    None,
    Copy(CopySlot, String),
    Task(Task<Message>),
    Save(FileExport),
}

impl SshAuditPane {
    /// Applies `message` and returns the outcome.
    pub fn update(
        &mut self,
        message: SshAuditMessage,
        tab: TabId,
        main: Option<window::Id>,
    ) -> Outcome {
        match message {
            SshAuditMessage::Input(action) => {
                let is_edit = action.is_edit();
                self.input.perform(action);
                if is_edit {
                    self.file_error = None;
                    // The pasted/typed key may be a private key: hold the working copy in a
                    // zeroizing buffer so it is wiped from memory when this scope ends.
                    let text = Zeroizing::new(super::box_text(&self.input));
                    self.has_input = !text.trim().is_empty();
                    self.result = if self.has_input {
                        ssh_key_audit::audit(&text)
                    } else {
                        None
                    };
                }
                Outcome::None
            }
            SshAuditMessage::Browse => Outcome::Task(pick_file(tab, main)),
            SshAuditMessage::Loaded(Some(LoadedFile::Text(content))) => {
                self.file_error = None;
                // Loaded file contents may be a private key: wipe the working copy on drop.
                let content = Zeroizing::new(content);
                self.has_input = !content.trim().is_empty();
                self.result = ssh_key_audit::audit(&content);
                self.input = Content::with_text(&content);
                Outcome::None
            }
            SshAuditMessage::Loaded(Some(LoadedFile::TooLarge(limit))) => {
                self.file_error = Some(LocalizedText::new(move || {
                    fl!("ui-tool-sshaudit-file-too-large", limit = limit)
                }));
                Outcome::None
            }
            SshAuditMessage::Loaded(Some(LoadedFile::ReadError(error))) => {
                self.file_error = Some(LocalizedText::new(move || {
                    fl!("ui-tool-sshaudit-file-read-error", error = error.text())
                }));
                Outcome::None
            }
            SshAuditMessage::Loaded(None) => Outcome::None,
            SshAuditMessage::Agent(message) => Outcome::Task(self.agent.update(message, tab)),
            // Started by [`Self::scan_fleet`], which is given what to scan.
            SshAuditMessage::ScanFleet => Outcome::None,
            SshAuditMessage::FleetScanned(scanned) => {
                self.fleet_scanned(scanned);
                Outcome::None
            }
            SshAuditMessage::ExportFleet => self.fleet.as_ref().map_or(Outcome::None, |report| {
                Outcome::Save(FileExport::csv(
                    CopySlot::SshAuditFleetCsv,
                    fl!("ui-tool-sshaudit-fleet-title"),
                    FLEET_REPORT_PREFIX,
                    None,
                    fleet::csv(report),
                ))
            }),
            SshAuditMessage::CopyFingerprint => {
                if let Some(res) = &self.result {
                    if !res.fingerprint.is_empty() {
                        return Outcome::Copy(
                            CopySlot::SshAuditFingerprint,
                            res.fingerprint.clone(),
                        );
                    }
                }
                Outcome::None
            }
        }
    }

    /// Scans `input` off the UI thread, unless a scan is under way.
    pub fn scan_fleet(&mut self, tab: TabId, input: FleetInput) -> Task<Message> {
        if self.scanning {
            return Task::none();
        }
        self.scanning = true;
        self.fleet_error = None;
        Task::perform(
            async move {
                tokio::task::spawn_blocking(move || fleet::analyze(&input, fleet::now()))
                    .await
                    .unwrap_or_else(|error| Err(ScanError::new(error.to_string())))
            },
            move |scanned| {
                Message::Tool(
                    tab,
                    ToolMessage::SshAudit(SshAuditMessage::FleetScanned(scanned)),
                )
            },
        )
    }

    /// Keeps what the scan found; a failed one leaves no earlier report to be read as its own.
    fn fleet_scanned(&mut self, scanned: Result<Report, ScanError>) {
        self.scanning = false;
        match scanned {
            Ok(report) => {
                log::info!(
                    "ssh fleet audit: {} findings, {} not checked",
                    report.findings.len(),
                    report.not_checked
                );
                self.fleet = Some(report);
                self.fleet_error = None;
            }
            Err(error) => {
                log::warn!("ssh fleet audit: the trusted host keys could not be read");
                self.fleet = None;
                self.fleet_error = Some(LocalizedText::new(move || {
                    fl!("ui-tool-sshaudit-fleet-error", error = error.detail())
                }));
            }
        }
    }

    /// The card of the offline compliance scan, shown with or without a key pasted.
    fn fleet_card<'a>(
        &'a self,
        tab: TabId,
        state: &ToolPane,
        theme: &Theme,
    ) -> Element<'a, Message> {
        let send = move |message| Message::Tool(tab, ToolMessage::SshAudit(message));
        let mut header = row![
            container(key_parts::section_title(fl!(
                "ui-tool-sshaudit-fleet-title"
            )))
            .width(Length::Fill),
            super::action_button(
                fl!("ui-tool-sshaudit-fleet-scan"),
                false,
                (!self.scanning).then(|| send(SshAuditMessage::ScanFleet)),
            ),
        ]
        .spacing(spacing::SM)
        .align_y(Alignment::Center);
        if self.fleet.is_some() {
            header = header.push(super::copy_button(
                fl!("ui-tool-sshaudit-fleet-export"),
                state.copied(CopySlot::SshAuditFleetCsv),
                send(SshAuditMessage::ExportFleet),
                super::COPY_PADDING,
            ));
        }
        let mut content = column![header].spacing(spacing::SM);
        if let Some(error) = &self.fleet_error {
            content = content.push(
                text(error.text())
                    .size(font_size::CAPTION)
                    .style(styles::error_text),
            );
        } else if let Some(report) = &self.fleet {
            content = content.push(text(fleet_summary(report)).size(font_size::CAPTION));
            if report.findings.is_empty() {
                let said = if report.not_checked == 0 {
                    fl!("ui-tool-sshaudit-fleet-clean")
                } else {
                    fl!("ui-tool-sshaudit-fleet-incomplete")
                };
                content = content.push(text(said).size(font_size::BODY));
            }
            for finding in shown_findings(report) {
                let (mark, color) = match finding.issue.severity() {
                    Severity::Critical => (FAIL_MARK, styles::error_text_color(theme)),
                    Severity::Warning => (WARN_MARK, styles::warning_text_color(theme)),
                };
                content = content.push(
                    row![
                        container(
                            text(mark)
                                .size(font_size::BODY_LARGE)
                                .font(styles::SEMIBOLD)
                                .style(move |_| text::Style { color: Some(color) })
                        )
                        .width(Length::Fixed(24.0)),
                        text(finding_line(finding))
                            .size(font_size::BODY)
                            .width(Length::Fill),
                    ]
                    .spacing(spacing::SM)
                    .align_y(Alignment::Center),
                );
            }
            let left = report.findings.len().saturating_sub(MAX_FINDINGS_SHOWN);
            if left > 0 {
                content = content.push(
                    text(fl!("ui-tool-sshaudit-fleet-more", count = left)).size(font_size::CAPTION),
                );
            }
        } else {
            content =
                content.push(text(fl!("ui-tool-sshaudit-fleet-empty")).size(font_size::CAPTION));
        }
        key_parts::card(content)
    }

    /// Renders the SSH Key Auditor tool page.
    pub fn view<'a>(&'a self, tab: TabId, state: &ToolPane, theme: &Theme) -> Element<'a, Message> {
        let send = move |msg| Message::Tool(tab, ToolMessage::SshAudit(msg));

        let browse_button = super::action_button(
            fl!("ui-tool-sshaudit-browse"),
            false,
            Some(send(SshAuditMessage::Browse)),
        );

        let input_header = row![
            super::field_label(fl!("ui-tool-sshaudit-input")),
            container(browse_button)
                .align_x(Alignment::End)
                .width(Length::Fill),
        ]
        .align_y(Alignment::Center)
        .width(Length::Fill);

        let editor = super::text_box(&self.input, Some(fl!("ui-tool-sshaudit-input")))
            .height(Length::Fixed(140.0))
            .on_action(move |action| send(SshAuditMessage::Input(action)));

        let mut input_col = column![input_header, editor].spacing(spacing::SM);

        if let Some(err) = &self.file_error {
            input_col = input_col.push(
                text(err.text())
                    .size(font_size::CAPTION)
                    .style(styles::error_text),
            );
        }

        let input_card = key_parts::card(input_col);

        let body: Element<'_, Message> = if !self.has_input {
            super::empty_state(fl!("ui-tool-sshaudit-empty-state"))
        } else if let Some(res) = &self.result {
            let badges = self.badges_row(res);
            let details = self.details_card(res, send, state);
            let findings = self.findings_card(res, theme);
            column![badges, details, findings]
                .spacing(spacing::MD)
                .into()
        } else {
            container(
                text(fl!("ui-tool-sshaudit-parse-error"))
                    .size(font_size::BODY)
                    .style(styles::error_text),
            )
            .padding(spacing::MD)
            .into()
        };

        let compliance = self.fleet_card(tab, state, theme);
        super::content_column(
            column![input_card, body, self.agent.view(tab), compliance].spacing(spacing::MD),
        )
    }

    fn badges_row<'a>(&'a self, res: &'a SshKeyAuditResult) -> Element<'a, Message> {
        let algo_badge = container(
            text(&res.algorithm)
                .size(font_size::BODY)
                .font(styles::SEMIBOLD)
                .style(styles::accent_text),
        )
        .padding([4.0, 12.0])
        .style(move |t: &Theme| {
            let palette = t.extended_palette();
            container::Style {
                background: Some(Background::Color(palette.primary.weak.color)),
                border: Border {
                    radius: radius::SM.into(),
                    width: 1.0,
                    color: palette.primary.base.color,
                },
                ..container::Style::default()
            }
        });

        let rating_text = match res.rating {
            SecurityRating::Strong => fl!("ui-tool-sshaudit-strong"),
            SecurityRating::Acceptable => fl!("ui-tool-sshaudit-acceptable"),
            SecurityRating::Weak => fl!("ui-tool-sshaudit-weak"),
            SecurityRating::Deprecated => fl!("ui-tool-sshaudit-deprecated"),
            SecurityRating::NotEvaluated => fl!("ui-tool-sshaudit-not-evaluated"),
        };

        let rating = res.rating;
        let rating_badge = container(
            text(rating_text)
                .size(font_size::BODY)
                .font(styles::SEMIBOLD)
                .style(move |t: &Theme| match rating {
                    SecurityRating::Strong => text::Style {
                        color: Some(styles::success_text_color(t)),
                    },
                    SecurityRating::Acceptable => text::Style {
                        color: Some(styles::warning_text_color(t)),
                    },
                    SecurityRating::Weak | SecurityRating::Deprecated => text::Style {
                        color: Some(styles::error_text_color(t)),
                    },
                    SecurityRating::NotEvaluated => text::Style {
                        color: Some(styles::neutral_badge(t).text),
                    },
                }),
        )
        .padding([4.0, 12.0])
        .style(move |t: &Theme| {
            let palette = t.extended_palette();
            let (bg, border_color) = match rating {
                SecurityRating::Strong => (palette.success.weak.color, palette.success.base.color),
                SecurityRating::Acceptable => {
                    (palette.warning.weak.color, palette.warning.base.color)
                }
                SecurityRating::Weak | SecurityRating::Deprecated => {
                    (palette.danger.weak.color, palette.danger.base.color)
                }
                SecurityRating::NotEvaluated => {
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

        row![algo_badge, rating_badge].spacing(spacing::SM).into()
    }

    fn details_card<'a>(
        &'a self,
        res: &'a SshKeyAuditResult,
        send: impl Fn(SshAuditMessage) -> Message + Copy + 'a,
        state: &ToolPane,
    ) -> Element<'a, Message> {
        let bits_label = if res.key_size > 0 {
            fl!("ui-tool-sshaudit-bits", bits = res.key_size)
        } else {
            String::new()
        };

        let key_type = if res.is_private_key {
            fl!("ui-tool-sshaudit-private")
        } else {
            fl!("ui-tool-sshaudit-public")
        };

        let encrypted = if res.is_encrypted {
            fl!("ui-tool-sshaudit-yes")
        } else {
            fl!("ui-tool-sshaudit-no")
        };

        let copy_btn = super::copy_button(
            fl!("ui-tool-sshaudit-copy-fingerprint"),
            state.copied(CopySlot::SshAuditFingerprint),
            send(SshAuditMessage::CopyFingerprint),
            super::COPY_PADDING,
        );

        let fp_row = row![text(&res.fingerprint).size(font_size::BODY), copy_btn,]
            .spacing(spacing::SM)
            .align_y(Alignment::Center);

        let content = column![
            key_parts::section_title(fl!("ui-tool-sshaudit-details")),
            key_parts::labeled(
                fl!("ui-tool-sshaudit-algorithm"),
                text(&res.algorithm).size(font_size::BODY)
            ),
            key_parts::labeled(
                fl!("ui-tool-sshaudit-key-size"),
                text(bits_label).size(font_size::BODY)
            ),
            key_parts::labeled(fl!("ui-tool-sshaudit-fingerprint"), fp_row),
            key_parts::labeled(
                fl!("ui-tool-sshaudit-format"),
                text(&res.format).size(font_size::BODY)
            ),
            key_parts::labeled(
                fl!("ui-tool-sshaudit-type"),
                text(key_type).size(font_size::BODY)
            ),
            key_parts::labeled(
                fl!("ui-tool-sshaudit-encrypted"),
                text(encrypted).size(font_size::BODY)
            ),
        ]
        .spacing(spacing::SM);

        key_parts::card(content)
    }

    fn findings_card<'a>(
        &'a self,
        res: &'a SshKeyAuditResult,
        theme: &Theme,
    ) -> Element<'a, Message> {
        let mut list = column![key_parts::section_title(fl!("ui-tool-sshaudit-findings"))]
            .spacing(spacing::SM);

        for finding in &res.findings {
            let (mark, mark_color) = match finding.severity {
                FindingSeverity::Pass => (PASS_MARK, styles::success_text_color(theme)),
                FindingSeverity::Warning => (WARN_MARK, styles::warning_text_color(theme)),
                FindingSeverity::Fail => (FAIL_MARK, styles::error_text_color(theme)),
            };

            let finding_text = match finding.kind {
                FindingKind::Ed25519Strong => fl!("ui-tool-sshaudit-finding-ed25519"),
                FindingKind::RsaStrong(bits) => {
                    fl!("ui-tool-sshaudit-finding-rsa-strong", bits = bits)
                }
                FindingKind::RsaOk => fl!("ui-tool-sshaudit-finding-rsa-ok"),
                FindingKind::RsaWeak(bits) => fl!("ui-tool-sshaudit-finding-rsa-weak", bits = bits),
                FindingKind::DsaDeprecated => fl!("ui-tool-sshaudit-finding-dsa"),
                FindingKind::EcdsaStrong(bits) => {
                    fl!("ui-tool-sshaudit-finding-ecdsa-strong", bits = bits)
                }
                FindingKind::EcdsaOk => fl!("ui-tool-sshaudit-finding-ecdsa-ok"),
                FindingKind::UnencryptedPrivateKey => fl!("ui-tool-sshaudit-finding-unencrypted"),
                FindingKind::EncryptedPrivateKey => fl!("ui-tool-sshaudit-finding-encrypted"),
                FindingKind::OldPemFormat => fl!("ui-tool-sshaudit-finding-old-format"),
            };

            let item = row![
                container(
                    text(mark)
                        .size(font_size::BODY_LARGE)
                        .font(styles::SEMIBOLD)
                        .style(move |_| text::Style {
                            color: Some(mark_color)
                        })
                )
                .width(Length::Fixed(24.0)),
                text(finding_text).size(font_size::BODY).width(Length::Fill),
            ]
            .spacing(spacing::SM)
            .align_y(Alignment::Center);

            list = list.push(item);
        }

        key_parts::card(list)
    }
}

/// The findings the card draws: the most severe first, at most [`MAX_FINDINGS_SHOWN`].
fn shown_findings(report: &Report) -> impl Iterator<Item = &Finding> {
    [Severity::Critical, Severity::Warning]
        .into_iter()
        .flat_map(move |severity| {
            report
                .findings
                .iter()
                .filter(move |finding| finding.issue.severity() == severity)
        })
        .take(MAX_FINDINGS_SHOWN)
}

/// How many were looked at, then how many findings of each severity.
fn fleet_summary(report: &Report) -> String {
    let mut parts = vec![
        fl!("ui-tool-sshaudit-fleet-profiles", count = report.profiles),
        fl!("ui-tool-sshaudit-fleet-gateways", count = report.gateways),
        fl!("ui-tool-sshaudit-fleet-host-keys", count = report.host_keys),
        fl!(
            "ui-tool-sshaudit-fleet-critical",
            count = report.count(Severity::Critical)
        ),
        fl!(
            "ui-tool-sshaudit-fleet-warnings",
            count = report.count(Severity::Warning)
        ),
    ];
    if report.not_checked > 0 {
        parts.push(fl!(
            "ui-tool-sshaudit-fleet-not-checked",
            count = report.not_checked
        ));
    }
    parts.join(", ")
}

/// A finding as the C# writes its line: what it is about, its name, then what is wrong.
fn finding_line(finding: &Finding) -> String {
    let kind = match finding.kind {
        TargetKind::Profile => fl!("ui-tool-sshaudit-fleet-target-profile"),
        TargetKind::Gateway => fl!("ui-tool-sshaudit-fleet-target-gateway"),
        TargetKind::HostKey => fl!("ui-tool-sshaudit-fleet-target-host-key"),
    };
    let what = match &finding.issue {
        Issue::LegacyCrypto => fl!("ui-tool-sshaudit-fleet-finding-legacy"),
        Issue::KeyMissing => fl!("ui-tool-sshaudit-fleet-finding-key-missing"),
        Issue::KeyUnparseable => fl!("ui-tool-sshaudit-fleet-finding-key-unparseable"),
        Issue::UnencryptedKey => fl!("ui-tool-sshaudit-fleet-finding-unencrypted"),
        Issue::WeakKey { algorithm, bits: 0 } => fl!(
            "ui-tool-sshaudit-fleet-finding-weak-key-unsized",
            algorithm = algorithm.as_str()
        ),
        Issue::WeakKey { algorithm, bits } => fl!(
            "ui-tool-sshaudit-fleet-finding-weak-key",
            algorithm = algorithm.as_str(),
            bits = (*bits)
        ),
        Issue::CertificateMissing => fl!("ui-tool-sshaudit-fleet-finding-cert-missing"),
        Issue::CertificateInvalid => fl!("ui-tool-sshaudit-fleet-finding-cert-invalid"),
        Issue::CertificateExpired { date, .. } => fl!(
            "ui-tool-sshaudit-fleet-finding-cert-expired",
            date = date.as_str()
        ),
        Issue::CertificateExpiring { days, date } => fl!(
            "ui-tool-sshaudit-fleet-finding-cert-expiring",
            days = (*days),
            date = date.as_str()
        ),
        Issue::HostKeyRevoked => fl!("ui-tool-sshaudit-fleet-finding-revoked"),
        Issue::HostKeyWeakAlgorithm(algorithm) => fl!(
            "ui-tool-sshaudit-fleet-finding-hostkey-algorithm",
            algorithm = algorithm.as_str()
        ),
        Issue::HostKeyShortRsa { bits } => fl!(
            "ui-tool-sshaudit-fleet-finding-hostkey-short",
            bits = (*bits),
            minimum = fleet::MIN_RSA_HOST_KEY_BITS
        ),
    };
    fl!(
        "ui-tool-sshaudit-fleet-line",
        kind = kind.as_str(),
        name = finding.target.as_str(),
        what = what.as_str()
    )
}

fn pick_file(tab: TabId, main: Option<window::Id>) -> Task<Message> {
    let title = fl!("ui-tool-sshaudit-title");
    let done =
        move |loaded| Message::Tool(tab, ToolMessage::SshAudit(SshAuditMessage::Loaded(loaded)));
    crate::shell::main_window_task(main).then(move |id| {
        let title = title.clone();
        let pick = match id {
            Some(id) => window::run(id, move |window| {
                FileDialog::new()
                    .set_title(title.clone())
                    .set_parent(window)
                    .add_filter(fl!("ui-tool-sshaudit-title"), &["pem", "pub", "key", "crt"])
                    .pick_file()
            }),
            None => Task::done(
                FileDialog::new()
                    .set_title(title)
                    .add_filter(fl!("ui-tool-sshaudit-title"), &["pem", "pub", "key", "crt"])
                    .pick_file(),
            ),
        };
        pick.then(move |pick| Task::perform(read_picked(pick), done))
    })
}

async fn read_picked(pick: Pick<PathBuf>) -> Option<LoadedFile> {
    match pick.await {
        Ok(Some(path)) => Some(read_file(path).await),
        Ok(None) => None,
        Err(unavailable) => Some(LoadedFile::ReadError(LocalizedText::new(move || {
            unavailable.message()
        }))),
    }
}

async fn read_file(path: PathBuf) -> LoadedFile {
    match tokio::fs::metadata(&path).await {
        // Compare in u64: casting a 64-bit file length to usize would truncate on a 32-bit
        // target and could let an oversized file through.
        Ok(meta) if meta.len() > ssh_key_audit::MAX_KEY_FILE_SIZE as u64 => {
            LoadedFile::TooLarge(ssh_key_audit::MAX_KEY_FILE_SIZE)
        }
        Ok(_) => match tokio::fs::read_to_string(&path).await {
            Ok(content) => LoadedFile::Text(content),
            Err(error) => LoadedFile::ReadError(LocalizedText::fixed(error.to_string())),
        },
        Err(error) => LoadedFile::ReadError(LocalizedText::fixed(error.to_string())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_is_said_is_written_when_shown() {
        use super::super::localized_text::support::{deferred, tool_tab};

        let tab = tool_tab();
        let mut pane = SshAuditPane::default();
        let too_large = SshAuditMessage::Loaded(Some(LoadedFile::TooLarge(1)));
        let _ = pane.update(too_large, tab, None);
        assert!(deferred(pane.file_error.as_ref()), "too large");
        let unread = LoadedFile::ReadError(LocalizedText::fixed("denied"));
        let _ = pane.update(SshAuditMessage::Loaded(Some(unread)), tab, None);
        assert!(deferred(pane.file_error.as_ref()), "unread");
    }

    #[test]
    fn a_fleet_scan_is_reported_and_a_failed_one_leaves_no_report() {
        use super::super::localized_text::support::{deferred, tool_tab};

        let tab = tool_tab();
        let mut pane = SshAuditPane::default();
        let report = Report {
            profiles: 1,
            findings: vec![Finding {
                kind: TargetKind::Profile,
                target: "server".to_owned(),
                issue: Issue::UnencryptedKey,
            }],
            ..Report::default()
        };
        pane.scanning = true;
        let _ = pane.update(SshAuditMessage::FleetScanned(Ok(report)), tab, None);
        assert!(!pane.scanning);
        let report = pane.fleet.as_ref().expect("a report");
        assert!(finding_line(&report.findings[0]).contains("server"));
        assert!(matches!(
            pane.update(SshAuditMessage::ExportFleet, tab, None),
            Outcome::Save(_)
        ));

        let failed = Err(ScanError::new("denied"));
        let _ = pane.update(SshAuditMessage::FleetScanned(failed), tab, None);
        assert!(pane.fleet.is_none());
        assert!(deferred(pane.fleet_error.as_ref()));
        assert!(matches!(
            pane.update(SshAuditMessage::ExportFleet, tab, None),
            Outcome::None
        ));
    }

    #[test]
    fn the_card_draws_the_most_severe_findings_first_and_no_more_than_its_limit() {
        let finding = |issue| Finding {
            kind: TargetKind::Profile,
            target: "server".to_owned(),
            issue,
        };
        let mut findings = vec![finding(Issue::UnencryptedKey); MAX_FINDINGS_SHOWN];
        findings.push(finding(Issue::HostKeyRevoked));
        let report = Report {
            findings,
            ..Report::default()
        };
        let shown: Vec<_> = shown_findings(&report).collect();
        assert_eq!(shown.len(), MAX_FINDINGS_SHOWN);
        assert_eq!(shown[0].issue, Issue::HostKeyRevoked);
    }
}
