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

//! The audit of several SSH servers, the C# fleet audit of `SshServerAuditView` with its
//! faults left out: nothing is probed until the servers and their routes were listed and
//! Start pressed, each row arrives as its server answers, a cancel keeps the rows read, and
//! no baseline is written: what changed is told against the first result of each server in
//! this tab.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use heimdall_app::ssh_audit_targets::{
    AuditPath, AuditSession, AuditTarget, MAX_AUDIT_TARGETS, TargetError, audit_endpoint,
};
use heimdall_app::tool_route::ToolRoute;
use heimdall_app::{App, TabId};
use heimdall_core::profile::ProfileId;
use heimdall_core::tools::ssh_server_audit::{self as audit, Report};
use heimdall_core::tools::ssh_server_batch::{
    BatchRow, Drift, ReferenceKey, References, format_batch_csv,
};
use heimdall_ssh::Connection;
use heimdall_ssh::kex_probe;
use heimdall_ssh::socks::Opener;
use heimdall_ssh::tool_route::ToolGateway;
use iced::futures::{SinkExt as _, Stream};
use iced::widget::{button, checkbox, column, row, text, text_editor};
use iced::{Element, Length, Task, Theme};
use tokio::sync::Semaphore;
use tokio::sync::mpsc::UnboundedSender;
use tokio::task::JoinSet;

use super::super::file_export::FileExport;
use super::super::network_run::RunSlot;
use super::super::route_bar::localized_failure;
use super::super::{CopySlot, LocalizedText, ToolMessage, ToolPane, key_parts};
use super::{
    Outcome, ProbeFailure, SshServerAuditMessage, Tone, algorithms_card, findings_card,
    summary_card, to_audit_snapshot, tone_text,
};
use crate::i18n::fl;
use crate::shell::Message;
use crate::styles;
use crate::tokens::{font_size, spacing};

/// The servers read at once on each route: directly, and through each gateway.
const PROBES_AT_ONCE: usize = 4;

/// Events a run's stream holds before its sender waits for the window.
const STREAM_BUFFER: usize = 64;

/// The height of the box of the typed servers.
const TYPED_HEIGHT: f32 = 90.0;

/// What the dialog's suggested name starts with.
const EXPORT_PREFIX: &str = "ssh-audit-batch";

/// Messages of the audit of several servers.
#[derive(Debug, Clone)]
pub enum BatchMessage {
    /// Show the sessions to choose from, or hide them.
    Toggle,
    /// Tick or untick a session.
    Tick(ProfileId, bool),
    /// The box of typed servers edited.
    Typed(text_editor::Action),
    /// List the servers and their routes.
    Review,
    /// Read the servers listed.
    Start,
    /// Give up on the servers not read yet.
    Cancel,
    /// Something of run `.0` happened.
    Event(u64, BatchEvent),
    /// Show the detail of a row.
    Select(usize),
    /// Make a row's result the reference of its server.
    UseAsReference(usize),
    /// Save the rows as CSV.
    ExportCsv,
}

/// What a run tells.
#[derive(Debug, Clone)]
pub enum BatchEvent {
    /// The rows of one server were read, or could not be.
    Read(Vec<usize>, Result<Box<Report>, RowFailure>),
    /// The run is over.
    Finished,
}

/// Why a row has no report.
#[derive(Debug, Clone)]
pub enum RowFailure {
    /// The probe failed.
    Probe(ProbeFailure),
    /// The gateway could not be opened.
    Gateway(LocalizedText),
    /// The server is behind a proxy.
    Proxy,
    /// The gateway cannot be found.
    Missing,
    /// The run was cancelled.
    Cancelled,
    /// The workspace locked.
    Locked,
}

impl RowFailure {
    /// The sentence that says it.
    fn text(&self) -> String {
        match self {
            Self::Probe(failure) => failure.text(),
            Self::Gateway(said) => said.text(),
            Self::Proxy => fl!("ui-tool-sshserveraudit-batch-proxy"),
            Self::Missing => fl!("ui-tool-sshserveraudit-batch-missing"),
            Self::Cancelled => fl!("ui-tool-sshserveraudit-batch-cancelled"),
            Self::Locked => fl!("ui-tool-sshserveraudit-batch-locked"),
        }
    }

    /// The fixed English value of the CSV.
    const fn code(&self) -> &'static str {
        match self {
            Self::Probe(ProbeFailure::Timeout) => "timeout",
            Self::Probe(ProbeFailure::Connect) => "connect failed",
            Self::Probe(ProbeFailure::Failed) => "not an SSH answer",
            Self::Gateway(_) => "gateway not opened",
            Self::Proxy => "proxy not supported",
            Self::Missing => "gateway missing",
            Self::Cancelled => "cancelled",
            Self::Locked => "stopped by the lock",
        }
    }
}

/// A server of the results.
struct Row {
    target: AuditTarget,
    /// `None` while it waits to be read.
    outcome: Option<Result<Box<Report>, RowFailure>>,
    drift: Drift,
}

impl Row {
    fn report(&self) -> Option<&Report> {
        self.outcome.as_ref()?.as_ref().ok().map(AsRef::as_ref)
    }

    fn key(&self) -> ReferenceKey {
        ReferenceKey::new(
            self.target.path.gateway(),
            &self.target.host,
            self.target.port,
        )
    }
}

/// One server to read, for every row that names it by the same route.
struct Probe {
    rows: Vec<usize>,
    host: String,
    port: u16,
}

/// What a run has to do.
#[derive(Default)]
struct Job {
    direct: Vec<Probe>,
    /// Each gateway with the servers behind it.
    routed: Vec<(ToolRoute, Vec<Probe>)>,
}

/// The state of the audit of several servers.
#[derive(Default)]
pub(super) struct Batch {
    open: bool,
    sessions: Vec<AuditSession>,
    ticked: BTreeSet<ProfileId>,
    typed: text_editor::Content,
    /// The servers as listed, which Start is for; gone when the choice is edited.
    listed: Option<Vec<AuditTarget>>,
    problem: Option<LocalizedText>,
    rows: Vec<Row>,
    selected: Option<usize>,
    run: RunSlot,
    references: References,
}

impl Batch {
    /// Whether a list of servers typed in it would be lost with its tab.
    pub(super) fn typed(&self) -> bool {
        super::super::has_text(&self.typed)
    }

    pub(super) fn update(
        &mut self,
        message: BatchMessage,
        tab: TabId,
        app: &App,
        chosen: Option<&ProfileId>,
    ) -> Outcome {
        // Behind the lock, the sessions are not read and nothing is started.
        let gated = app.is_locked() || app.pin_asked();
        match message {
            BatchMessage::Toggle if !gated => {
                self.open = !self.open;
                if self.open {
                    self.sessions = app.ssh_audit_sessions();
                    self.listed = None;
                }
            }
            BatchMessage::Tick(id, ticked) => {
                if ticked {
                    self.ticked.insert(id);
                } else {
                    self.ticked.remove(&id);
                }
                self.listed = None;
            }
            BatchMessage::Typed(action) => {
                if action.is_edit() {
                    self.listed = None;
                }
                self.typed.perform(action);
            }
            BatchMessage::Review if !gated => {
                self.listed = self.list(app, chosen);
            }
            BatchMessage::Start if !gated => return self.start(tab, app, chosen),
            BatchMessage::Cancel => self.halt(&RowFailure::Cancelled),
            BatchMessage::Event(run, event) => self.event(run, event),
            BatchMessage::Select(index) => self.selected = Some(index),
            BatchMessage::UseAsReference(index) => self.use_as_reference(index),
            BatchMessage::ExportCsv => {
                if !self.run.running() && !self.rows.is_empty() {
                    return Outcome::Save(FileExport::csv(
                        CopySlot::SshServerAuditBatchCsv,
                        fl!("ui-tool-sshserveraudit-export-csv"),
                        EXPORT_PREFIX,
                        None,
                        self.csv(),
                    ));
                }
            }
            BatchMessage::Toggle | BatchMessage::Review | BatchMessage::Start => {}
        }
        Outcome::None
    }

    /// The workspace locked: the run stops and the routes waiting, which hold secrets, are
    /// dropped with its task.
    pub(super) fn gate(&mut self) {
        self.halt(&RowFailure::Locked);
    }

    /// Stops the run going, if any: the rows read are kept, the others say `why`.
    fn halt(&mut self, why: &RowFailure) {
        if !self.run.running() {
            return;
        }
        self.run.stop();
        self.settle(why);
    }

    fn settle(&mut self, why: &RowFailure) {
        for row in &mut self.rows {
            if row.outcome.is_none() {
                row.outcome = Some(Err(why.clone()));
            }
        }
    }

    /// The servers of the choice as it is, or nothing and why.
    fn list(&mut self, app: &App, chosen: Option<&ProfileId>) -> Option<Vec<AuditTarget>> {
        let ticked: Vec<ProfileId> = self.ticked.iter().cloned().collect();
        match app.ssh_audit_targets(&ticked, &self.typed.text(), chosen) {
            Ok(targets) => {
                self.problem = None;
                Some(targets)
            }
            Err(error) => {
                self.problem = Some(LocalizedText::new(move || match error {
                    TargetError::Nothing => fl!("ui-tool-sshserveraudit-batch-error-none"),
                    TargetError::TooMany(count) => fl!(
                        "ui-tool-sshserveraudit-batch-error-too-many",
                        count = count,
                        max = MAX_AUDIT_TARGETS
                    ),
                    TargetError::Line(line) => {
                        fl!("ui-tool-sshserveraudit-batch-error-line", line = line)
                    }
                }));
                None
            }
        }
    }

    fn start(&mut self, tab: TabId, app: &App, chosen: Option<&ProfileId>) -> Outcome {
        if self.run.running() || self.listed.is_none() {
            return Outcome::None;
        }
        let shown = self.listed.take();
        let Some(targets) = self.list(app, chosen) else {
            return Outcome::None;
        };
        // What is read is what was shown: anything else is listed again first.
        if shown.as_ref() != Some(&targets) {
            self.listed = Some(targets);
            self.problem = Some(LocalizedText::new(|| {
                fl!("ui-tool-sshserveraudit-batch-error-changed")
            }));
            return Outcome::None;
        }
        // The list is gone once started: the results say what is read.
        let job = self.prepare(targets, |id| app.tool_route(id));
        log::info!("ssh audit of several servers: {} rows", self.rows.len());
        let (run, _stop) = self.run.begin();
        let task = Task::run(events(job), move |event| {
            Message::Tool(
                tab,
                ToolMessage::SshServerAudit(SshServerAuditMessage::Batch(BatchMessage::Event(
                    run, event,
                ))),
            )
        });
        Outcome::Task(self.run.attach(task))
    }

    /// Makes the rows of `targets` and what is to be read for them: each server once per
    /// route. A server that cannot be reached is said at once.
    fn prepare(
        &mut self,
        targets: Vec<AuditTarget>,
        route: impl Fn(&ProfileId) -> Option<ToolRoute>,
    ) -> Job {
        type Servers = BTreeMap<(String, u16), Probe>;
        let mut groups: BTreeMap<Option<ProfileId>, Servers> = BTreeMap::new();
        self.selected = None;
        self.rows = targets
            .into_iter()
            .enumerate()
            .map(|(index, target)| {
                let failed = match target.path {
                    AuditPath::Proxy => Some(RowFailure::Proxy),
                    AuditPath::Missing(_) => Some(RowFailure::Missing),
                    AuditPath::Direct | AuditPath::Via { .. } => None,
                };
                if failed.is_none() {
                    groups
                        .entry(target.path.gateway().cloned())
                        .or_default()
                        .entry((target.host.to_ascii_lowercase(), target.port))
                        .or_insert_with(|| Probe {
                            rows: Vec::new(),
                            host: target.host.clone(),
                            port: target.port,
                        })
                        .rows
                        .push(index);
                }
                Row {
                    target,
                    outcome: failed.map(Err),
                    drift: Drift::NotCompared,
                }
            })
            .collect();
        let mut job = Job::default();
        for (gateway, servers) in groups {
            let probes: Vec<Probe> = servers.into_values().collect();
            match gateway {
                None => job.direct = probes,
                Some(id) => match route(&id) {
                    Some(found) => job.routed.push((found, probes)),
                    None => {
                        for index in probes.iter().flat_map(|probe| &probe.rows) {
                            self.rows[*index].outcome = Some(Err(RowFailure::Missing));
                        }
                    }
                },
            }
        }
        job
    }

    fn event(&mut self, run: u64, event: BatchEvent) {
        match event {
            BatchEvent::Read(rows, result) => {
                if !self.run.is_current(run) {
                    return;
                }
                // Judged once per server, so that rows naming it twice say the same.
                let drift = match (&result, rows.first().and_then(|i| self.rows.get(*i))) {
                    (Ok(report), Some(row)) => self.references.judge(row.key(), report),
                    _ => Drift::NotCompared,
                };
                for index in rows {
                    if let Some(row) = self.rows.get_mut(index) {
                        row.outcome = Some(result.clone());
                        row.drift = drift;
                    }
                }
            }
            BatchEvent::Finished => {
                if self.run.finish(run) {
                    // A row left waiting is one whose task failed.
                    self.settle(&RowFailure::Probe(ProbeFailure::Failed));
                }
            }
        }
    }

    fn use_as_reference(&mut self, index: usize) {
        let Some((key, report)) = self
            .rows
            .get(index)
            .and_then(|row| Some((row.key(), row.report()?.clone())))
        else {
            return;
        };
        self.references.replace(key.clone(), &report);
        for row in &mut self.rows {
            if row.key() == key && row.report().is_some() {
                row.drift = Drift::Same;
            }
        }
    }

    fn csv(&self) -> String {
        let routes: Vec<(&str, String)> = self
            .rows
            .iter()
            .map(|row| match &row.target.path {
                AuditPath::Direct => ("", "direct".to_owned()),
                AuditPath::Via { name, .. } => (name.as_str(), format!("via {name}")),
                AuditPath::Missing(_) => ("", "gateway missing".to_owned()),
                AuditPath::Proxy => ("", "proxy".to_owned()),
            })
            .collect();
        let rows: Vec<BatchRow<'_>> = self
            .rows
            .iter()
            .zip(&routes)
            .map(|(row, (gateway, route))| BatchRow {
                name: &row.target.name,
                host: &row.target.host,
                port: row.target.port,
                gateway,
                route,
                report: row.report(),
                drift: row.drift,
                error: row
                    .outcome
                    .as_ref()
                    .and_then(|outcome| outcome.as_ref().err())
                    .map_or("", RowFailure::code),
            })
            .collect();
        format_batch_csv(&rows, super::super::NEW_LINE)
    }

    pub(super) fn view<'a>(
        &'a self,
        tab: TabId,
        state: &ToolPane,
        theme: &Theme,
    ) -> Element<'a, Message> {
        let send = move |message| {
            Message::Tool(
                tab,
                ToolMessage::SshServerAudit(SshServerAuditMessage::Batch(message)),
            )
        };
        let toggle = if self.open {
            fl!("ui-tool-sshserveraudit-batch-close")
        } else {
            fl!("ui-tool-sshserveraudit-batch-choose")
        };
        let header = row![
            column![key_parts::section_title(fl!(
                "ui-tool-sshserveraudit-batch-title"
            ))]
            .width(Length::Fill),
            super::super::action_button(toggle, false, Some(send(BatchMessage::Toggle))),
        ]
        .spacing(spacing::SM);
        let mut body = column![key_parts::card(column![header])].spacing(spacing::MD);
        if self.open {
            body = body.push(self.choice_card(tab));
        }
        if let Some(listed) = self.listed.as_ref().filter(|_| self.open) {
            body = body.push(self.listed_card(tab, listed));
        }
        if !self.rows.is_empty() {
            body = body.push(self.results_card(tab, state, theme));
        }
        if let Some(report) = self
            .selected
            .and_then(|index| self.rows.get(index))
            .and_then(Row::report)
        {
            body = body.push(summary_card(report, theme));
            body = body.push(findings_card(&report.findings));
            body = body.push(algorithms_card(report));
        }
        body.into()
    }

    fn choice_card(&self, tab: TabId) -> Element<'_, Message> {
        let send = move |message| {
            Message::Tool(
                tab,
                ToolMessage::SshServerAudit(SshServerAuditMessage::Batch(message)),
            )
        };
        let mut card = column![super::super::field_label(fl!(
            "ui-tool-sshserveraudit-batch-sessions"
        ))]
        .spacing(spacing::XS);
        if self.sessions.is_empty() {
            card = card.push(
                text(fl!("ui-tool-sshserveraudit-batch-no-sessions"))
                    .size(font_size::BODY)
                    .style(text::secondary),
            );
        }
        for session in &self.sessions {
            let id = session.id.clone();
            card = card.push(
                checkbox(self.ticked.contains(&session.id))
                    .style(styles::checkbox)
                    .label(format!("{} - {}", session.name, session.endpoint))
                    .text_size(font_size::BODY)
                    .on_toggle(move |on| send(BatchMessage::Tick(id.clone(), on))),
            );
        }
        card = card
            .push(super::super::field_label(fl!(
                "ui-tool-sshserveraudit-batch-typed"
            )))
            .push(
                text_editor(&self.typed)
                    .font(super::super::BOX_FONT)
                    .size(font_size::BODY)
                    .padding(super::super::INPUT_PADDING)
                    .style(styles::text_box)
                    .on_action(move |a| send(BatchMessage::Typed(a)))
                    .height(Length::Fixed(TYPED_HEIGHT)),
            )
            .push(super::super::action_button(
                fl!("ui-tool-sshserveraudit-batch-review"),
                false,
                (!self.run.running()).then(|| send(BatchMessage::Review)),
            ));
        if let Some(problem) = &self.problem {
            card = card.push(super::super::error_line(problem.text()));
        }
        key_parts::card(card)
    }

    /// The servers Start is for, each with its route.
    fn listed_card<'a>(&'a self, tab: TabId, listed: &'a [AuditTarget]) -> Element<'a, Message> {
        let send = move |message| {
            Message::Tool(
                tab,
                ToolMessage::SshServerAudit(SshServerAuditMessage::Batch(message)),
            )
        };
        let mut card = column![key_parts::section_title(fl!(
            "ui-tool-sshserveraudit-batch-targets",
            count = listed.len()
        ))]
        .spacing(spacing::XS);
        // Every gateway signed in to, those on the way included, each once.
        let mut seen: BTreeSet<&ProfileId> = BTreeSet::new();
        let mut gateways: Vec<String> = Vec::new();
        for target in listed {
            if let AuditPath::Via { chain, .. } = &target.path {
                for hop in chain {
                    if seen.insert(&hop.id) {
                        let endpoint = audit_endpoint(&hop.host, hop.port);
                        let signed_in = match &hop.username {
                            Some(user) => format!("{user}@{endpoint}"),
                            None => endpoint,
                        };
                        gateways.push(format!("{} ({signed_in})", hop.name));
                    }
                }
            }
            card = card.push(text(target_line(target)).size(font_size::BODY));
        }
        if !gateways.is_empty() {
            let names = gateways.join(", ");
            card = card.push(
                text(fl!(
                    "ui-tool-sshserveraudit-batch-sign-in",
                    names = names.as_str()
                ))
                .size(font_size::CAPTION)
                .style(text::secondary),
            );
        }
        card = card.push(super::super::action_button(
            fl!("ui-tool-sshserveraudit-batch-start"),
            true,
            Some(send(BatchMessage::Start)),
        ));
        key_parts::card(card)
    }

    fn results_card<'a>(
        &'a self,
        tab: TabId,
        state: &ToolPane,
        theme: &Theme,
    ) -> Element<'a, Message> {
        let send = move |message| {
            Message::Tool(
                tab,
                ToolMessage::SshServerAudit(SshServerAuditMessage::Batch(message)),
            )
        };
        let done = self.rows.iter().filter(|r| r.outcome.is_some()).count();
        let mut card = column![key_parts::section_title(fl!(
            "ui-tool-sshserveraudit-batch-progress",
            done = done,
            total = self.rows.len()
        ))]
        .spacing(spacing::XS);
        if self.run.running() {
            card = card.push(super::super::action_button(
                fl!("ui-tool-sshserveraudit-cancel"),
                false,
                Some(send(BatchMessage::Cancel)),
            ));
        }
        for (index, row_) in self.rows.iter().enumerate() {
            let (said, tone) = match &row_.outcome {
                None => (fl!("ui-tool-sshserveraudit-batch-waiting"), Tone::Info),
                Some(Err(failure)) => (failure.text(), Tone::Bad),
                Some(Ok(report)) => (
                    format!("{} - {}", verdict_line(report), drift_text(row_.drift)),
                    drift_tone(row_.drift),
                ),
            };
            let colour = tone_text(theme, tone);
            card = card.push(
                button(
                    column![
                        text(target_line(&row_.target))
                            .size(font_size::BODY)
                            .font(styles::SEMIBOLD),
                        text(said).size(font_size::CAPTION).color(colour),
                    ]
                    .width(Length::Fill),
                )
                .style(styles::secondary)
                .width(Length::Fill)
                .on_press(send(BatchMessage::Select(index))),
            );
            if self.selected == Some(index) && row_.report().is_some() {
                card = card.push(super::super::action_button(
                    fl!("ui-tool-sshserveraudit-batch-use-reference"),
                    false,
                    Some(send(BatchMessage::UseAsReference(index))),
                ));
            }
        }
        card = card.push(
            text(fl!("ui-tool-sshserveraudit-batch-reference-note"))
                .size(font_size::CAPTION)
                .style(text::secondary),
        );
        if !self.run.running() {
            card = card.push(super::super::export_button(
                fl!("ui-tool-sshserveraudit-export-csv"),
                state.copied(CopySlot::SshServerAuditBatchCsv),
                send(BatchMessage::ExportCsv),
            ));
        }
        key_parts::card(card)
    }
}

/// A server's name, address and route.
fn target_line(target: &AuditTarget) -> String {
    let route = match &target.path {
        AuditPath::Direct => fl!("ui-tool-route-direct"),
        AuditPath::Via { name, .. } => {
            fl!("ui-tool-sshserveraudit-batch-via", gateway = name.as_str())
        }
        AuditPath::Missing(_) => fl!("ui-tool-sshserveraudit-batch-missing"),
        AuditPath::Proxy => fl!("ui-tool-sshserveraudit-batch-proxy"),
    };
    let endpoint = audit_endpoint(&target.host, target.port);
    // A typed server, or a session named as its host, is written once.
    if target.name == endpoint || target.name == target.host {
        format!("{endpoint} - {route}")
    } else {
        format!("{} - {endpoint} - {route}", target.name)
    }
}

/// The grade and the three verdicts of a report.
fn verdict_line(report: &Report) -> String {
    let yes_no = |on: bool| {
        if on {
            fl!("ui-tool-sshserveraudit-report-yes")
        } else {
            fl!("ui-tool-sshserveraudit-report-no")
        }
    };
    let anssi = if report.is_anssi_compliant {
        fl!("ui-tool-sshserveraudit-report-pass")
    } else {
        fl!("ui-tool-sshserveraudit-report-fail")
    };
    let pq = yes_no(report.has_post_quantum_kex);
    let strict = yes_no(report.has_strict_kex);
    fl!(
        "ui-tool-sshserveraudit-batch-verdict",
        grade = audit::Grade::letter(report.grade),
        anssi = anssi.as_str(),
        pq = pq.as_str(),
        strict = strict.as_str()
    )
}

fn drift_text(drift: Drift) -> String {
    match drift {
        Drift::Regressed => fl!("ui-tool-sshserveraudit-batch-drift-regressed"),
        Drift::Improved => fl!("ui-tool-sshserveraudit-batch-drift-improved"),
        Drift::Changed => fl!("ui-tool-sshserveraudit-batch-drift-changed"),
        Drift::Same => fl!("ui-tool-sshserveraudit-batch-drift-same"),
        Drift::New => fl!("ui-tool-sshserveraudit-batch-drift-new"),
        Drift::NotCompared => fl!("ui-tool-sshserveraudit-batch-drift-not-compared"),
    }
}

const fn drift_tone(drift: Drift) -> Tone {
    match drift {
        Drift::Regressed => Tone::Bad,
        Drift::Changed => Tone::Warn,
        Drift::Improved => Tone::Good,
        Drift::Same | Drift::New | Drift::NotCompared => Tone::Info,
    }
}

/// Reads one server once a slot is free, and tells what its rows get.
async fn read<O: Opener>(
    slots: Arc<Semaphore>,
    gateway: Option<Arc<ToolGateway<O>>>,
    probe: Probe,
    events: UnboundedSender<BatchEvent>,
) {
    let Ok(_slot) = slots.acquire_owned().await else {
        return;
    };
    let answer = match &gateway {
        None => kex_probe::probe(&probe.host, probe.port, None, None, None).await,
        Some(gateway) => {
            kex_probe::probe_through(gateway, &probe.host, probe.port, kex_probe::DEFAULT_TIMEOUT)
                .await
        }
    };
    let result = answer
        .map(|snapshot| Box::new(audit::evaluate(&to_audit_snapshot(snapshot))))
        .map_err(|e| RowFailure::Probe(e.into()));
    let _ = events.send(BatchEvent::Read(probe.rows, result));
}

/// Reads `servers` through `gateway`, with slots of its own.
fn read_behind<O: Opener>(
    probes: &mut JoinSet<()>,
    gateway: ToolGateway<O>,
    servers: Vec<Probe>,
    events: &UnboundedSender<BatchEvent>,
) {
    let gateway = Arc::new(gateway);
    let slots = Arc::new(Semaphore::new(PROBES_AT_ONCE));
    for probe in servers {
        probes.spawn(read(
            Arc::clone(&slots),
            Some(Arc::clone(&gateway)),
            probe,
            events.clone(),
        ));
    }
}

/// Opens the gateways one at a time and reads what is behind each. Each gateway has slots of
/// its own: a probe waiting for one of its channels holds none of another's. The sign-ins
/// take no slot, so that a key that asks for a touch holds none.
async fn read_routed(routed: Vec<(ToolRoute, Vec<Probe>)>, events: UnboundedSender<BatchEvent>) {
    let mut probes = JoinSet::new();
    for (route, servers) in routed {
        match route.open().await {
            Ok(gateway) => read_behind(&mut probes, gateway, servers, &events),
            Err(error) => {
                let said = localized_failure(error);
                let rows = servers.into_iter().flat_map(|probe| probe.rows).collect();
                let _ = events.send(BatchEvent::Read(rows, Err(RowFailure::Gateway(said))));
            }
        }
    }
    while probes.join_next().await.is_some() {}
}

/// The events of `job`, each server as it answers. Dropped, it stops everything it started.
fn events(job: Job) -> impl Stream<Item = BatchEvent> {
    iced::stream::channel(STREAM_BUFFER, async move |mut out| {
        let (sender, mut received) = tokio::sync::mpsc::unbounded_channel();
        let slots = Arc::new(Semaphore::new(PROBES_AT_ONCE));
        // Aborted with the stream, and each set inside with its task.
        let mut tasks = JoinSet::new();
        for probe in job.direct {
            tasks.spawn(read::<Connection>(
                Arc::clone(&slots),
                None,
                probe,
                sender.clone(),
            ));
        }
        tasks.spawn(read_routed(job.routed, sender));
        while let Some(event) = received.recv().await {
            if out.send(event).await.is_err() {
                return;
            }
        }
        let _ = out.send(BatchEvent::Finished).await;
    })
}

#[cfg(test)]
mod tests;
