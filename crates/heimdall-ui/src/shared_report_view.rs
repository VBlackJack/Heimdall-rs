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

//! The import report of a shared source, as the C# `SharedSessionImportReportDialog`
//! (`SharedSessionImportReportBuilder`): over the window, what the last read of the source's
//! file took and what it did not, so that whoever keeps the file can fix it. The sessions
//! taken, the entries skipped and why, a file read only in part, the logins that name a
//! variable with no value, the names that are not their host's, the hosts filed twice.
//! Read-only: there is a way out and nothing else to press.

use heimdall_app::shared_report::{
    Finding, ImportReport, ReportCheck, ReportEntry, Severity, SkipReason, count_by_severity,
};
use heimdall_app::shared_sessions::SourceState;
use iced::widget::{Column, button, column, container, row, scrollable, text};
use iced::{Element, Length, Theme};

use crate::i18n::fl;
use crate::shared_view::{source_label, source_notes};
use crate::shell::Message;
use crate::styles;
use crate::tokens::{font_size, spacing};

/// Widest the report grows.
const REPORT_WIDTH: f32 = 640.0;

/// Tallest the list of findings grows before it scrolls.
const LIST_HEIGHT: f32 = 360.0;

/// The checks in the order a report lists them: the C# `SharedSessionReportCheck` order, the
/// warnings first, then the information.
const CHECKS: [ReportCheck; 6] = [
    ReportCheck::SkippedSession,
    ReportCheck::UnresolvedVariable,
    ReportCheck::LikelyCopyError,
    ReportCheck::NameHostMismatch,
    ReportCheck::DuplicateHost,
    ReportCheck::GatewayOutlier,
];

/// U+2060 WORD JOINER: no line break on either side, and nothing drawn. Put between the
/// characters of a value the report shows, it keeps `[DAS]@bastion-01.example` on one line while
/// the sentence around it wraps (the C# `KeepOnOneLine`). Display only: Copy, the CSV and the
/// accessible text keep the plain value.
const WORD_JOINER: char = '\u{2060}';

/// The name of a check, without a count: the C# `CheckLabel`, used by the plain text and the
/// CSV of a report.
#[must_use]
pub fn check_label(check: ReportCheck) -> String {
    match check {
        ReportCheck::SkippedSession => fl!("ui-shared-report-check-skipped"),
        ReportCheck::UnresolvedVariable => fl!("ui-shared-report-check-unresolved"),
        ReportCheck::LikelyCopyError => fl!("ui-shared-report-check-copy-error"),
        ReportCheck::NameHostMismatch => fl!("ui-shared-report-check-mismatch"),
        ReportCheck::GatewayOutlier => fl!("ui-shared-report-check-gateway-outlier"),
        ReportCheck::DuplicateHost => fl!("ui-shared-report-check-duplicate-host"),
    }
}

/// The checks in the order a report lists them.
#[must_use]
pub fn checks() -> [ReportCheck; 6] {
    CHECKS
}

/// The name of a severity: the C# `SeverityLabel`.
#[must_use]
pub fn severity_label(severity: Severity) -> String {
    match severity {
        Severity::Warning => fl!("ui-shared-report-severity-warning"),
        Severity::Info => fl!("ui-shared-report-severity-info"),
    }
}

/// The heading of the findings of `check`, with their severity and number: the C#
/// `GroupHeader`.
#[must_use]
pub fn group_header(check: ReportCheck, count: usize) -> String {
    fl!(
        "ui-shared-report-group-header",
        check = check_label(check),
        severity = severity_label(check.severity()),
        count = count
    )
}

/// "2 warnings, 7 info": the total of a report by severity, each worded by its number. It
/// counts findings as shown, so a variable used by 79 sessions is one.
#[must_use]
pub fn total_text(findings: &[Finding]) -> String {
    fl!(
        "ui-shared-report-total",
        warnings = fl!(
            "ui-shared-report-warning-count",
            count = count_by_severity(findings, Severity::Warning)
        ),
        info = fl!(
            "ui-shared-report-info-count",
            count = count_by_severity(findings, Severity::Info)
        )
    )
}

/// `value` with a word joiner between its characters, so a line never breaks inside it; a
/// value with a space is left as it is, since it is not one token.
#[must_use]
pub fn keep_on_one_line(value: &str) -> String {
    if value.chars().count() < 2 || value.chars().any(char::is_whitespace) {
        return value.to_owned();
    }
    let mut joined = String::with_capacity(value.len() * 2);
    for (at, c) in value.chars().enumerate() {
        if at > 0 {
            joined.push(WORD_JOINER);
        }
        joined.push(c);
    }
    joined
}

/// What an entry says, after the session it is about.
#[must_use]
pub fn entry_text(entry: &ReportEntry) -> String {
    say(entry, 1, &str::to_owned)
}

/// What a finding says: [`entry_text`], with the number of sessions a folded finding covers.
#[must_use]
pub fn finding_text(finding: &Finding) -> String {
    say(&finding.entry, finding.sessions.len(), &str::to_owned)
}

/// [`finding_text`] for the screen: each host, gateway and variable kept on one line.
#[must_use]
pub fn finding_display_text(finding: &Finding) -> String {
    say(&finding.entry, finding.sessions.len(), &keep_on_one_line)
}

/// What `entry` says about `count` sessions, `token` applied to each value the file gives.
fn say(entry: &ReportEntry, count: usize, token: &dyn Fn(&str) -> String) -> String {
    match entry.check {
        ReportCheck::SkippedSession => match entry.reason {
            Some(SkipReason::OtherProtocol) => {
                fl!(
                    "ui-shared-report-reason-other-protocol",
                    kind = entry.detail.as_str()
                )
            }
            Some(SkipReason::FtpNotSupported) => fl!("ui-shared-report-reason-ftp"),
            Some(SkipReason::WslNotSupported) => fl!("ui-shared-report-reason-wsl"),
            Some(SkipReason::InvalidHost) => {
                fl!(
                    "ui-shared-report-reason-invalid-host",
                    host = token(&entry.detail)
                )
            }
            Some(SkipReason::DuplicateSession) => fl!("ui-shared-report-reason-duplicate-session"),
            Some(SkipReason::OverLimit) => fl!("ui-shared-report-reason-over-limit"),
            Some(SkipReason::InvalidGateway) => {
                fl!(
                    "ui-shared-report-reason-invalid-gateway",
                    host = token(&entry.detail)
                )
            }
            Some(SkipReason::JumpHostNotSupported) => {
                fl!(
                    "ui-shared-report-reason-jump-host",
                    host = token(&entry.detail)
                )
            }
            Some(SkipReason::ProxyNotSupported) if entry.detail.is_empty() => {
                fl!("ui-shared-report-reason-proxy-no-host")
            }
            Some(SkipReason::ProxyNotSupported) => {
                fl!("ui-shared-report-reason-proxy", host = token(&entry.detail))
            }
            Some(SkipReason::RdGatewayNotSupported) => {
                fl!(
                    "ui-shared-report-reason-rd-gateway",
                    host = token(&entry.detail)
                )
            }
            Some(SkipReason::InvalidRdGateway) => {
                fl!(
                    "ui-shared-report-reason-invalid-rd-gateway",
                    host = token(&entry.detail)
                )
            }
            None => String::new(),
        },
        ReportCheck::UnresolvedVariable => {
            fl!(
                "ui-shared-report-detail-unresolved",
                name = token(&entry.detail),
                count = count
            )
        }
        ReportCheck::LikelyCopyError => fl!(
            "ui-shared-report-detail-copy-error",
            name = token(&entry.session),
            host = token(&entry.detail),
            other = token(&entry.context)
        ),
        ReportCheck::NameHostMismatch => {
            fl!(
                "ui-shared-report-detail-mismatch",
                host = token(&entry.detail)
            )
        }
        ReportCheck::GatewayOutlier => fl!(
            "ui-shared-report-detail-gateway-outlier",
            route = route_label(&entry.detail, token),
            usual = route_label(&entry.context, token)
        ),
        ReportCheck::DuplicateHost => fl!(
            "ui-shared-report-detail-duplicate-host",
            host = token(&entry.detail),
            others = token(&entry.context)
        ),
    }
}

/// A route as the report says it: the gateway's name, or that there is none.
fn route_label(route: &str, token: &dyn Fn(&str) -> String) -> String {
    if route.is_empty() {
        fl!("ui-shared-report-route-direct")
    } else {
        token(route)
    }
}

/// The folder column of a finding: its folder, or a word for several when the sessions it
/// covers sit in different folders; empty at the top of the file (callers name it).
pub(crate) fn finding_folder(finding: &Finding) -> String {
    let several = finding.sessions.iter().any(|session| {
        !session
            .folder
            .eq_ignore_ascii_case(&finding.sessions[0].folder)
    });
    if several {
        fl!("ui-shared-report-several-folders")
    } else {
        finding.entry.folder.clone()
    }
}

/// The session column of a finding: the session's name, or how many sessions it covers when
/// there are several.
pub(crate) fn finding_session(finding: &Finding) -> String {
    if finding.sessions.len() > 1 {
        fl!(
            "ui-shared-report-session-count",
            count = finding.sessions.len()
        )
    } else {
        finding.entry.session.clone()
    }
}

/// The session a finding is about, with its folder.
fn finding_label(finding: &Finding) -> String {
    let (folder, session) = (finding_folder(finding), finding_session(finding));
    if folder.is_empty() {
        session
    } else {
        format!("{folder} / {session}")
    }
}

/// The report of `state`'s source over the window, veiled as under a dialog: what is under it
/// is neither hovered nor clicked.
pub fn layer<'a>(
    state: &SourceState,
    report: &ImportReport,
    status: Option<&str>,
) -> Element<'a, Message> {
    let mut summary = Column::new()
        .spacing(spacing::XS)
        .push(text(fl!("ui-shared-report-taken", count = state.sessions)).size(font_size::CAPTION));
    for (note, warning) in source_notes(state) {
        summary = summary.push(text(note).size(font_size::CAPTION).style(if warning {
            styles::warning_text
        } else {
            text::secondary
        }));
    }
    let grouped = report.grouped();
    summary = summary.push(text(total_text(&grouped)).size(font_size::CAPTION));
    let mut list = Column::new().spacing(spacing::SM);
    for check in CHECKS {
        let findings: Vec<&Finding> = grouped
            .iter()
            .filter(|finding| finding.entry.check == check)
            .collect();
        if findings.is_empty() {
            continue;
        }
        list = list.push(text(group_header(check, findings.len())).size(font_size::BODY));
        for finding in findings {
            list = list.push(
                column![
                    text(finding_label(finding)).size(font_size::CAPTION),
                    text(finding_display_text(finding))
                        .size(font_size::CAPTION)
                        .style(text::secondary),
                ]
                .spacing(spacing::XS),
            );
        }
    }
    if report.is_empty() {
        list = list.push(text(fl!("ui-shared-report-empty")).style(text::secondary));
    }
    let copy = button(text(fl!("ui-shared-report-copy")))
        .padding(crate::tokens::BUTTON_PADDING)
        .style(styles::secondary)
        .on_press(Message::SharedReportCopy);
    let export = button(text(fl!("ui-shared-report-export-csv")))
        .padding(crate::tokens::BUTTON_PADDING)
        .style(styles::secondary)
        .on_press(Message::SharedReportExport);
    let mut buttons = row![
        copy,
        export,
        iced::widget::space::horizontal(),
        button(text(fl!("ui-shared-report-close")))
            .padding(crate::tokens::BUTTON_PADDING)
            .style(styles::primary)
            .on_press(Message::SharedReportClose),
    ]
    .spacing(spacing::SM);
    buttons = buttons.align_y(iced::Alignment::Center);
    let mut body = column![
        text(fl!("ui-shared-report-title", name = source_label(state))).size(font_size::TITLE),
        summary,
        scrollable(list).height(Length::Shrink).width(Length::Fill),
    ]
    .spacing(spacing::MD);
    if let Some(status) = status {
        body = body.push(
            text(status.to_owned())
                .size(font_size::CAPTION)
                .style(text::secondary),
        );
    }
    let card = container(body.push(buttons))
        .padding(spacing::LG)
        .max_width(REPORT_WIDTH)
        .max_height(LIST_HEIGHT + REPORT_HEADROOM)
        .style(styles::panel);
    iced::widget::opaque(
        container(card)
            .center(Length::Fill)
            .padding(spacing::LG)
            .style(|theme: &Theme| container::Style {
                background: Some(styles::scrim(theme).into()),
                ..container::Style::default()
            }),
    )
}

/// Room for the title, the summary and the button above and below the list.
const REPORT_HEADROOM: f32 = 200.0;

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(check: ReportCheck, reason: Option<SkipReason>, detail: &str) -> ReportEntry {
        ReportEntry {
            check,
            folder: "Prod".to_owned(),
            session: "web01".to_owned(),
            detail: detail.to_owned(),
            context: "db".to_owned(),
            reason,
        }
    }

    fn finding(entries: Vec<ReportEntry>) -> Finding {
        ImportReport { entries }.grouped().remove(0)
    }

    #[test]
    fn a_finding_names_its_session_with_its_folder() {
        assert_eq!(
            finding_label(&finding(vec![entry(
                ReportCheck::NameHostMismatch,
                None,
                "h"
            )])),
            "Prod / web01"
        );
        let mut at_root = entry(ReportCheck::NameHostMismatch, None, "h");
        at_root.folder.clear();
        assert_eq!(finding_label(&finding(vec![at_root])), "web01");
    }

    #[test]
    fn a_finding_about_several_sessions_says_how_many_and_where() {
        let mut other = entry(ReportCheck::UnresolvedVariable, None, "DAS");
        other.session = "web02".to_owned();
        let same_folder = finding(vec![
            entry(ReportCheck::UnresolvedVariable, None, "DAS"),
            other.clone(),
        ]);
        assert_eq!(finding_label(&same_folder), "Prod / 2 sessions");
        other.folder = "Lab".to_owned();
        let several = finding(vec![
            entry(ReportCheck::UnresolvedVariable, None, "DAS"),
            other,
        ]);
        assert_eq!(finding_label(&several), "(several folders) / 2 sessions");
        let said = finding_text(&several);
        assert!(
            said.contains("[DAS]") && said.contains("2 sessions"),
            "{said}"
        );
    }

    #[test]
    fn a_copy_error_names_the_session_the_host_and_the_other_session() {
        let mut copy = entry(ReportCheck::LikelyCopyError, None, "db01.example.com");
        copy.session = "db01-bis".to_owned();
        copy.context = "db01".to_owned();
        let said = entry_text(&copy);
        assert_eq!(
            said,
            "Named db01-bis but reaches db01.example.com, which is session db01 in this folder: likely copy error."
        );
        let said = entry_text(&entry(ReportCheck::DuplicateHost, None, "app02"));
        assert_eq!(said, "Reaches app02, same host as session db.");
    }

    #[test]
    fn a_host_and_a_gateway_stay_on_one_line_on_screen_only() {
        let joined = keep_on_one_line("[DAS]@bastion");
        assert_eq!(joined.chars().filter(|c| *c == WORD_JOINER).count(), 12);
        assert_eq!(joined.replace(WORD_JOINER, ""), "[DAS]@bastion");
        assert_eq!(keep_on_one_line("a b"), "a b", "not one token");
        assert_eq!(keep_on_one_line("x"), "x");
        let gateway = finding(vec![entry(
            ReportCheck::GatewayOutlier,
            None,
            "[DAS]@bastion",
        )]);
        assert!(finding_display_text(&gateway).contains(WORD_JOINER));
        assert!(!finding_text(&gateway).contains(WORD_JOINER));
        assert!(finding_text(&gateway).contains("[DAS]@bastion"));
    }

    #[test]
    fn the_total_counts_warnings_and_info_apart() {
        let info_only = ImportReport {
            entries: vec![entry(ReportCheck::GatewayOutlier, None, "g")],
        };
        assert_eq!(total_text(&info_only.grouped()), "0 warnings, 1 info");
        let mixed = ImportReport {
            entries: vec![
                entry(ReportCheck::NameHostMismatch, None, "h"),
                entry(ReportCheck::GatewayOutlier, None, "g"),
                entry(ReportCheck::GatewayOutlier, None, "g"),
            ],
        };
        assert_eq!(total_text(&mixed.grouped()), "1 warning, 2 info");
        assert_eq!(
            group_header(ReportCheck::GatewayOutlier, 2),
            "Gateway outliers (Info): 2"
        );
        assert_eq!(
            group_header(ReportCheck::LikelyCopyError, 1),
            "Likely copy errors (Warning): 1"
        );
        assert_eq!(checks().len(), 6);
    }

    #[test]
    fn every_finding_says_what_it_found() {
        let said = entry_text(&entry(
            ReportCheck::SkippedSession,
            Some(SkipReason::OtherProtocol),
            "12",
        ));
        assert!(said.contains("12"), "{said}");
        let said = entry_text(&entry(
            ReportCheck::SkippedSession,
            Some(SkipReason::FtpNotSupported),
            "",
        ));
        assert!(said.contains("FTP") && said.contains("clear"), "{said}");
        let said = entry_text(&entry(
            ReportCheck::SkippedSession,
            Some(SkipReason::WslNotSupported),
            "",
        ));
        assert!(said.contains("Linux") && said.contains("nothing"), "{said}");
        let said = entry_text(&entry(ReportCheck::UnresolvedVariable, None, "GHOST"));
        assert!(said.contains("GHOST"), "{said}");
        let said = entry_text(&entry(ReportCheck::DuplicateHost, None, "db01"));
        assert!(said.contains("db01") && said.contains("db"), "{said}");
        // The route the session takes, and the one its folder takes: empty is no gateway.
        let said = entry_text(&entry(ReportCheck::GatewayOutlier, None, "bastion-b"));
        assert!(said.contains("bastion-b") && said.contains("db"), "{said}");
        let said = entry_text(&entry(ReportCheck::GatewayOutlier, None, ""));
        assert!(said.contains("direct"), "{said}");
        // A route Heimdall cannot take names the host it goes through, when the file gives one.
        let said = entry_text(&entry(
            ReportCheck::SkippedSession,
            Some(SkipReason::JumpHostNotSupported),
            "jump.example.com",
        ));
        assert!(
            said.contains("jump.example.com") && said.contains("jump host"),
            "{said}"
        );
        let said = entry_text(&entry(
            ReportCheck::SkippedSession,
            Some(SkipReason::ProxyNotSupported),
            "proxy.example.com",
        ));
        assert!(said.contains("proxy.example.com"), "{said}");
        let said = entry_text(&entry(
            ReportCheck::SkippedSession,
            Some(SkipReason::ProxyNotSupported),
            "",
        ));
        assert!(said.contains("a proxy"), "{said}");
        for reason in [
            SkipReason::InvalidHost,
            SkipReason::DuplicateSession,
            SkipReason::OverLimit,
            SkipReason::RdGatewayNotSupported,
            SkipReason::InvalidRdGateway,
            SkipReason::FtpNotSupported,
            SkipReason::WslNotSupported,
        ] {
            assert!(!entry_text(&entry(ReportCheck::SkippedSession, Some(reason), "x")).is_empty());
        }
        for check in CHECKS {
            assert!(group_header(check, 2).contains('2'));
        }
    }
}
