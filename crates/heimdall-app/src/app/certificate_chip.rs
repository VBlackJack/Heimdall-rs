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

//! The certificate chip under the key of the profile form and of the gateway dialog: what
//! the SSH user certificate the form would offer is worth, asked off the UI thread each time
//! the key, the certificate or the account typed changes.
//!
//! Each question carries a generation: an answer to an earlier one, the form having changed
//! since, is dropped.

use std::path::PathBuf;

use heimdall_ssh::CertificateInspection;

use super::{App, Dialog, Effect, Message};
use crate::certificate_notice::CertificateChip;
use crate::profile_draft::DraftProtocol;

/// What the chip was asked about.
#[derive(Clone, PartialEq, Eq)]
pub(super) struct ChipRequest {
    /// Asked for a gateway's form rather than a profile's.
    gateway: bool,
    /// The key file.
    key: PathBuf,
    /// The certificate file typed; none looks beside the key.
    certificate: Option<PathBuf>,
    /// The account typed; none gives no principal hint.
    user: Option<String>,
}

impl std::fmt::Debug for ChipRequest {
    /// Names no path and no account.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChipRequest")
            .field("gateway", &self.gateway)
            .finish_non_exhaustive()
    }
}

/// The chip, and the question it is waiting an answer to.
#[derive(Debug, Default)]
pub(super) struct CertificateWatch {
    /// Which question is the current one.
    generation: u64,
    /// What the current question asks, none when there is nothing to ask.
    asked: Option<ChipRequest>,
    /// What the chip says.
    shown: CertificateChip,
}

impl CertificateWatch {
    /// Drops what the chip knew and any answer on its way: a form opens.
    fn forget(&mut self) {
        self.generation += 1;
        self.asked = None;
        self.shown = CertificateChip::default();
    }
}

/// `text` trimmed, or none when it is empty.
fn typed(text: &str) -> Option<&str> {
    Some(text.trim()).filter(|text| !text.is_empty())
}

impl App {
    /// Forgets the chip when a form opens.
    pub(super) fn certificate_chip_form_opened(&mut self, message: &Message) {
        if matches!(
            message,
            Message::NewProfile
                | Message::EditProfile(_)
                | Message::NewGateway
                | Message::EditGateway(_)
        ) {
            self.certificate_chip.forget();
        }
    }

    /// Asks again what the certificate is worth when the form shown now asks another
    /// question than the last one.
    pub(super) fn watch_certificate(&mut self) -> Vec<Effect> {
        let wanted = self.certificate_request();
        if wanted == self.certificate_chip.asked {
            return Vec::new();
        }
        self.certificate_chip.generation += 1;
        self.certificate_chip.shown = CertificateChip::default();
        self.certificate_chip.asked.clone_from(&wanted);
        wanted
            .map(|request| Effect::InspectCertificate {
                generation: self.certificate_chip.generation,
                key: request.key,
                certificate: request.certificate,
                user: request.user,
            })
            .into_iter()
            .collect()
    }

    /// Applies what the certificate was found to be, unless the form has asked again since.
    pub(super) fn certificate_inspected(
        &mut self,
        generation: u64,
        inspection: Option<CertificateInspection>,
    ) {
        if generation != self.certificate_chip.generation {
            return;
        }
        let Some(asked) = &self.certificate_chip.asked else {
            return;
        };
        self.certificate_chip.shown = CertificateChip {
            inspection,
            user: asked.user.clone(),
        };
    }

    /// What the certificate chip says, and whether it is about the gateway dialog's form.
    #[must_use]
    pub fn certificate_chip(&self) -> (&CertificateChip, bool) {
        (
            &self.certificate_chip.shown,
            self.certificate_chip
                .asked
                .as_ref()
                .is_some_and(|asked| asked.gateway),
        )
    }

    /// The number of the question the certificate chip waits an answer to.
    #[must_use]
    pub fn certificate_generation(&self) -> u64 {
        self.certificate_chip.generation
    }

    /// What the form shown asks of the certificate: nothing unless it names a key.
    fn certificate_request(&self) -> Option<ChipRequest> {
        let (gateway, key, certificate, user) = match &self.dialog {
            Some(Dialog::EditProfile { draft, .. })
                if draft.protocol_chosen
                    && matches!(draft.protocol, DraftProtocol::Ssh | DraftProtocol::Sftp) =>
            {
                (
                    false,
                    &draft.key_path,
                    &draft.certificate_path,
                    &draft.username,
                )
            }
            Some(Dialog::EditGateway { draft, .. }) => (
                true,
                &draft.key_path,
                &draft.certificate_path,
                &draft.username,
            ),
            _ => return None,
        };
        Some(ChipRequest {
            gateway,
            key: PathBuf::from(typed(key)?),
            certificate: typed(certificate).map(PathBuf::from),
            user: typed(user).map(str::to_owned),
        })
    }
}
