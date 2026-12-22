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

//! "Share folder", as the C# toolbar toggle (`FileShareService`): the start dialog, the share
//! running until it is stopped, its time is over or the application ends, and the copy of
//! its URL and `curl` command.
//!
//! One share at a time. The toggle opens the start dialog when nothing is shared and stops
//! the share when one is; the bar shows the time left meanwhile.

use std::path::PathBuf;
use std::time::{Duration, Instant};

use tokio_util::sync::CancellationToken;

use super::{App, Dialog, Effect, Notice};
use crate::share::{
    BindChoice, ShareAddress, ShareEvent, ShareField, ShareForm, ShareInfo, ShareNotice,
    ShareRequest, ShareUpdate, StopReason,
};

/// What the user does with the share, and what it reports.
#[derive(Debug, Clone)]
pub enum ShareMessage {
    /// The toggle: the start dialog, or the end of the share running.
    Toggle,
    /// A field of the dialog was typed in.
    Field {
        /// Which.
        field: ShareField,
        /// Its text.
        value: String,
    },
    /// An address to listen on was chosen.
    Bind(BindChoice),
    /// The user asked to choose the folder.
    ChooseFolder,
    /// The folder was chosen.
    FolderChosen(PathBuf),
    /// The addresses of this computer were listed.
    Addresses(Vec<ShareAddress>),
    /// What a share started reports; `None` is the end of its stream.
    Update {
        /// The share.
        run: u64,
        /// What it reports.
        update: Option<ShareUpdate>,
    },
    /// Copies the URL, with the token.
    CopyUrl,
    /// Copies the `curl` command, the token in its header.
    CopyCommand,
    /// The bar redraws the time left.
    Tick,
}

/// A share being started or running.
#[derive(Debug)]
pub(super) struct ShareRun {
    run: u64,
    cancel: CancellationToken,
    lifetime: Duration,
    /// Set once the server listens.
    started: Option<(ShareInfo, Instant)>,
    /// Requests answered so far.
    requests: u64,
    /// Requests refused because their path goes through a link (symbolic link, junction,
    /// cloud placeholder), so that the bar can say so.
    link_refusals: u64,
    /// The path of the last such request up to the link, as logged: no query, nothing below
    /// the link. The count is a lower bound: reports dropped from a full queue are not seen.
    last_link_refusal: Option<String>,
}

/// What the bar says of the share.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShareStatus {
    /// It is starting.
    Starting,
    /// It runs, for this long still.
    Running {
        /// The time left.
        remaining: Duration,
    },
}

impl App {
    /// Applies a message about "Share folder".
    pub(super) fn share_message(&mut self, message: ShareMessage) -> Vec<Effect> {
        match message {
            ShareMessage::Toggle => {
                if self.share.is_some() {
                    self.stop_share();
                    self.tell(Notice::Share(ShareNotice::Stopped));
                    return Vec::new();
                }
                self.dialog = Some(Dialog::ShareFolder(Box::new(ShareForm::new(
                    &self.settings,
                ))));
                vec![Effect::ListShareAddresses]
            }
            ShareMessage::Field { field, value } => {
                if let Some(Dialog::ShareFolder(form)) = &mut self.dialog {
                    form.set(field, value);
                }
                Vec::new()
            }
            ShareMessage::Bind(choice) => {
                if let Some(Dialog::ShareFolder(form)) = &mut self.dialog {
                    form.bind = choice;
                }
                Vec::new()
            }
            ShareMessage::ChooseFolder => {
                let start = match &self.dialog {
                    Some(Dialog::ShareFolder(form)) => form.folder.clone(),
                    _ => return Vec::new(),
                };
                vec![Effect::PickShareFolder { start }]
            }
            ShareMessage::FolderChosen(folder) => {
                if let Some(Dialog::ShareFolder(form)) = &mut self.dialog {
                    form.folder = Some(folder);
                }
                Vec::new()
            }
            ShareMessage::Addresses(addresses) => {
                if let Some(Dialog::ShareFolder(form)) = &mut self.dialog {
                    form.addresses = addresses;
                    form.listing = false;
                }
                Vec::new()
            }
            ShareMessage::Update { run, update } => self.share_update(run, update),
            ShareMessage::CopyUrl => match self.share_info() {
                Some(info) => {
                    let url = info.url();
                    // Said once the write reports back: a copy that failed is not announced.
                    vec![Effect::WriteSensitiveClipboard {
                        content: url,
                        copied: Notice::Share(ShareNotice::UrlCopied),
                    }]
                }
                None => Vec::new(),
            },
            ShareMessage::CopyCommand => match self.share_info() {
                Some(info) => {
                    let command = info.curl_command();
                    vec![Effect::WriteSensitiveClipboard {
                        content: command,
                        copied: Notice::Share(ShareNotice::CommandCopied),
                    }]
                }
                None => Vec::new(),
            },
            ShareMessage::Tick => Vec::new(),
        }
    }

    /// Starts the share the dialog asks for, once nothing stops it.
    pub(super) fn confirm_share_dialog(&mut self) -> Vec<Effect> {
        let Some(Dialog::ShareFolder(form)) = &self.dialog else {
            return Vec::new();
        };
        if self.share.is_some() || form.problem().is_some() {
            return Vec::new();
        }
        let (Some(folder), Some(port), Some(lifetime)) =
            (form.folder.clone(), form.port_value(), form.lifetime())
        else {
            return Vec::new();
        };
        let bind = form.bind;
        self.dialog = None;
        self.next_share += 1;
        let run = self.next_share;
        let cancel = CancellationToken::new();
        self.share = Some(ShareRun {
            run,
            cancel: cancel.clone(),
            lifetime,
            started: None,
            requests: 0,
            link_refusals: 0,
            last_link_refusal: None,
        });
        vec![Effect::StartShare {
            run,
            request: Box::new(ShareRequest {
                folder,
                bind,
                port,
                lifetime,
                cancel,
            }),
        }]
    }

    /// What a share reports. A share that was stopped meanwhile is not heard again.
    fn share_update(&mut self, run: u64, update: Option<ShareUpdate>) -> Vec<Effect> {
        let Some(current) = self.share.as_mut().filter(|share| share.run == run) else {
            return Vec::new();
        };
        match update {
            Some(ShareUpdate::Started(info)) => {
                let address = info.address_text();
                current.lifetime = info.lifetime;
                current.started = Some((info, Instant::now()));
                self.tell(Notice::Share(ShareNotice::Started(address)));
                // The URL and the command are offered at once, with the warning.
                self.dialog = Some(Dialog::ShareStarted);
            }
            Some(ShareUpdate::Failed(failure)) => {
                self.share = None;
                self.tell(Notice::Share(ShareNotice::Failed(failure)));
            }
            Some(ShareUpdate::Event(ShareEvent::Request(record))) => {
                current.requests += 1;
                if let Some(link) = record.link_refused {
                    current.link_refusals += 1;
                    current.last_link_refusal = Some(link);
                }
            }
            Some(ShareUpdate::Event(ShareEvent::Dropped(lost))) => current.requests += lost,
            Some(ShareUpdate::Event(ShareEvent::Stopped(reason))) => {
                self.share = None;
                let notice = match reason {
                    StopReason::Expired => ShareNotice::Expired,
                    StopReason::Stopped => ShareNotice::Stopped,
                };
                self.tell(Notice::Share(notice));
            }
            // The stream ended without saying why: the share is gone all the same.
            None => self.share = None,
        }
        if self.share.is_none() {
            self.close_share_card();
        }
        Vec::new()
    }

    /// Ends the share, if there is one: its server stops and its connections drop. Also
    /// done when the application ends.
    pub(super) fn stop_share(&mut self) {
        if let Some(share) = self.share.take() {
            share.cancel.cancel();
        }
        self.close_share_card();
    }

    /// Takes down the card of the share that ended, shown or kept behind the lock screen.
    fn close_share_card(&mut self) {
        if matches!(self.dialog, Some(Dialog::ShareStarted)) {
            self.dialog = None;
        }
        self.drop_held_share_card();
    }

    /// The share that listens, for the dialog and the copy buttons.
    #[must_use]
    pub fn share_info(&self) -> Option<&ShareInfo> {
        self.share
            .as_ref()
            .and_then(|share| share.started.as_ref().map(|(info, _)| info))
    }

    /// What the bar says of the share, `None` when nothing is shared.
    #[must_use]
    pub fn share_status(&self) -> Option<ShareStatus> {
        let share = self.share.as_ref()?;
        Some(match &share.started {
            None => ShareStatus::Starting,
            Some((_, since)) => ShareStatus::Running {
                remaining: share.lifetime.saturating_sub(since.elapsed()),
            },
        })
    }

    /// Requests the running share has answered.
    #[must_use]
    pub fn share_requests(&self) -> u64 {
        self.share.as_ref().map_or(0, |share| share.requests)
    }

    /// How many requests the running share refused because their path goes through a link,
    /// and the path of the last one up to the link (never a query, content or what lies below
    /// the link). The count is a lower bound when request reports were dropped.
    #[must_use]
    pub fn share_link_refusals(&self) -> Option<(u64, &str)> {
        let share = self.share.as_ref()?;
        let path = share.last_link_refusal.as_deref()?;
        Some((share.link_refusals, path))
    }
}
