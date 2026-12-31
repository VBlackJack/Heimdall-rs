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

//! The SMB protocol enumerator tool, mirroring the C# `SmbEnumeratorView` and `SmbEnumeratorViewModel`:
//! extracts host identity (NetBIOS/DNS names, domain, forest, OS build, MAC) and SMB protocol metadata
//! (dialect revision, signing enforcement, server GUID, uptime) without authentication.

#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_precision_loss,
    clippy::doc_markdown,
    clippy::fn_params_excessive_bools,
    clippy::module_name_repetitions,
    clippy::redundant_closure_for_method_calls,
    clippy::too_many_lines
)]

use std::sync::Mutex;
use std::time::{Duration, Instant};

use heimdall_app::TabId;
use heimdall_app::net_tools::connect_routed;
use heimdall_app::tool_route::ToolRoute;
use heimdall_core::tools::network_fingerprint::security_buffer;
use heimdall_core::tools::smb::{
    NtlmInfo, SmbEnumerationResult, SmbFindingSeverity, SmbNegotiateInfo, build_netbios_header,
    build_netbios_nbstat_query, build_ntlmssp_type1, build_report, build_result,
    build_smb2_negotiate, build_smb2_session_setup, find_ntlmssp_message, parse_negotiate_response,
    parse_netbios_response, parse_ntlm_type2, read_netbios_length, wrap_in_spnego,
};
use heimdall_ssh::socks::Opener;
use heimdall_ssh::tool_route::ToolGateway;
use iced::widget::{column, container, progress_bar, row, text, text_input};
use iced::{Alignment, Element, Length, Task, Theme};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::timeout;

use super::LocalizedText;
use super::{CopySlot, ToolMessage, ToolPane, key_parts};
use crate::i18n::fl;
use crate::shell::Message;
use crate::styles;
use crate::tokens::{font_size, spacing};

/// Probe timeouts.
const SMB_TIMEOUT: Duration = Duration::from_millis(3000);
const NETBIOS_TIMEOUT: Duration = Duration::from_millis(1500);

/// TCP port of SMB over the NetBIOS-less transport.
const SMB_PORT: u16 = 445;

/// UDP port of the NetBIOS name service.
const NETBIOS_NS_PORT: u16 = 137;

/// Messages dispatched by the SMB enumerator view.
#[derive(Debug, Clone)]
pub enum SmbMessage {
    /// Target host changed.
    HostChanged(String),
    /// Start enumeration.
    Enumerate,
    /// Cancel ongoing enumeration.
    Cancel,
    /// Enumeration completed: (id, result, elapsed_ms).
    Finished(u64, Result<SmbEnumerationResult, LocalizedText>, u128),
    /// Copy formatted report to clipboard.
    CopyReport,
}

/// Action outcome from updating the tool pane.
pub enum Outcome {
    /// No action.
    None,
    /// Asynchronous task to execute.
    Task(Task<Message>),
    /// Copy text into a copy slot.
    Copy(CopySlot, String),
}

/// SMB Enumerator view state.
#[derive(Debug, Default)]
pub struct SmbPane {
    host: String,
    is_enumerating: bool,
    status_message: Option<String>,
    /// The last run went through a gateway, which carries no UDP: its NetBIOS name query was
    /// not sent.
    netbios_skipped: bool,
    error: Option<LocalizedText>,
    result: Option<SmbEnumerationResult>,
    report_text: String,
    enum_id: u64,
}

impl SmbPane {
    /// Updates the view state in response to a message.
    pub fn update(&mut self, message: SmbMessage, tab: TabId, via: Option<ToolRoute>) -> Outcome {
        match message {
            SmbMessage::HostChanged(val) => {
                self.host = val;
                self.error = None;
                Outcome::None
            }
            SmbMessage::Enumerate => {
                let trimmed = self.host.trim();
                if trimmed.is_empty() {
                    self.error = Some(LocalizedText::new(|| {
                        fl!("ui-tool-smb-error-host-required")
                    }));
                    return Outcome::None;
                }

                self.is_enumerating = true;
                self.netbios_skipped = via.is_some();
                self.error = None;
                self.status_message = None;
                self.result = None;
                self.report_text.clear();
                self.enum_id = self.enum_id.wrapping_add(1);
                let current_id = self.enum_id;

                let target = trimmed.to_owned();
                let task = Task::perform(
                    async move {
                        let start = Instant::now();
                        let outcome = enumerate_by(&target, via).await;
                        let elapsed = start.elapsed().as_millis();
                        (current_id, outcome, elapsed)
                    },
                    move |(id, outcome, elapsed)| {
                        Message::Tool(
                            tab,
                            ToolMessage::Smb(SmbMessage::Finished(id, outcome, elapsed)),
                        )
                    },
                );
                Outcome::Task(task)
            }
            SmbMessage::Cancel => {
                self.is_enumerating = false;
                self.enum_id = self.enum_id.wrapping_add(1);
                Outcome::None
            }
            SmbMessage::Finished(id, outcome, elapsed) => {
                if id != self.enum_id || !self.is_enumerating {
                    return Outcome::None;
                }
                self.is_enumerating = false;
                self.status_message = Some(format!("{elapsed} ms"));

                match outcome {
                    Ok(res) => {
                        self.report_text = build_report(&res, localize_key);
                        self.result = Some(res);
                        self.error = None;
                    }
                    Err(err) => {
                        self.error = Some(err);
                        self.result = None;
                    }
                }
                Outcome::None
            }
            SmbMessage::CopyReport => {
                if !self.report_text.is_empty() {
                    Outcome::Copy(CopySlot::SmbReport, self.report_text.clone())
                } else {
                    Outcome::None
                }
            }
        }
    }

    /// Renders the SMB Enumerator tool view.
    pub fn view<'a>(
        &'a self,
        tab: TabId,
        state: &'a ToolPane,
        theme: &Theme,
    ) -> Element<'a, Message> {
        let send = move |msg| Message::Tool(tab, ToolMessage::Smb(msg));

        // 1. Host input & Action button
        let host_input = text_input(&fl!("ui-tool-smb-host-placeholder"), &self.host)
            .on_input(move |val| send(SmbMessage::HostChanged(val)))
            .on_submit(send(SmbMessage::Enumerate))
            .font(super::BOX_FONT)
            .size(font_size::BODY_LARGE)
            .padding(super::INPUT_PADDING);

        let action_btn = if self.is_enumerating {
            super::action_button(
                fl!("ui-tool-smb-btn-stop"),
                false,
                Some(send(SmbMessage::Cancel)),
            )
        } else {
            super::action_button(
                fl!("ui-tool-smb-btn-enum"),
                true,
                Some(send(SmbMessage::Enumerate)),
            )
        };

        let input_row = row![
            column![
                super::field_label(fl!("ui-tool-smb-host-label")),
                host_input,
            ]
            .spacing(spacing::XS)
            .width(Length::Fill),
            container(action_btn).align_y(Alignment::End),
        ]
        .spacing(spacing::SM)
        .align_y(Alignment::End);

        let input_card = key_parts::card(column![input_row]);

        let mut body_col = column![input_card].spacing(spacing::MD);

        // 2. Loading indicator
        if self.is_enumerating {
            body_col = body_col.push(
                progress_bar(0.0..=1.0, 0.5)
                    .length(Length::Fill)
                    .girth(4.0)
                    .style(styles::progress),
            );
        }

        // 3. Error line
        if let Some(err) = &self.error {
            body_col = body_col.push(super::error_line(err.text()));
        }
        if self.netbios_skipped {
            body_col = body_col.push(super::status_line(Some((
                fl!("ui-tool-route-udp-skipped"),
                false,
            ))));
        }

        // 4. Empty state or Results
        if self.result.is_none() && !self.is_enumerating && self.error.is_none() {
            body_col = body_col.push(super::empty_state(fl!("ui-tool-smb-empty-state")));
        } else if let Some(res) = &self.result {
            // Identity Card
            body_col = body_col.push(self.render_identity_card(res));

            // Protocol Card (if SMB negotiate info was present)
            if res.dialect_raw.is_some() {
                body_col = body_col.push(self.render_protocol_card(res));
            }

            // Findings Card (if any findings)
            if !res.findings.is_empty() {
                body_col = body_col.push(self.render_findings_card(res, theme));
            }

            // Footer / Copy Card
            let copy_btn = super::copy_button(
                fl!("ui-tool-smb-btn-copy"),
                state.copied(CopySlot::SmbReport),
                send(SmbMessage::CopyReport),
                super::COPY_PADDING,
            );

            let status_text = self.status_message.as_deref().unwrap_or("");
            let footer_row = row![
                text(status_text)
                    .font(super::BOX_FONT)
                    .size(font_size::BODY)
                    .style(text::secondary)
                    .width(Length::Fill),
                copy_btn,
            ]
            .spacing(spacing::SM)
            .align_y(Alignment::Center);

            body_col = body_col.push(key_parts::card(column![footer_row]));
        }

        super::content_column(body_col)
    }

    fn render_identity_card<'a>(&'a self, res: &'a SmbEnumerationResult) -> Element<'a, Message> {
        let mut card_col = column![key_parts::section_title(fl!("ui-tool-smb-card-identity"))]
            .spacing(spacing::SM);

        card_col = card_col.push(key_parts::labeled(
            fl!("ui-tool-smb-computer-name"),
            text(field_str(&res.computer_name))
                .font(super::BOX_FONT)
                .size(font_size::BODY),
        ));
        card_col = card_col.push(key_parts::labeled(
            fl!("ui-tool-smb-domain"),
            text(field_str(&res.domain))
                .font(super::BOX_FONT)
                .size(font_size::BODY),
        ));
        card_col = card_col.push(key_parts::labeled(
            fl!("ui-tool-smb-dns-name"),
            text(field_str(&res.dns_name))
                .font(super::BOX_FONT)
                .size(font_size::BODY),
        ));
        card_col = card_col.push(key_parts::labeled(
            fl!("ui-tool-smb-dns-domain"),
            text(field_str(&res.dns_domain))
                .font(super::BOX_FONT)
                .size(font_size::BODY),
        ));
        card_col = card_col.push(key_parts::labeled(
            fl!("ui-tool-smb-forest"),
            text(field_str(&res.forest))
                .font(super::BOX_FONT)
                .size(font_size::BODY),
        ));
        card_col = card_col.push(key_parts::labeled(
            fl!("ui-tool-smb-os-build"),
            text(field_str(&res.os_build))
                .font(super::BOX_FONT)
                .size(font_size::BODY),
        ));
        card_col = card_col.push(key_parts::labeled(
            fl!("ui-tool-smb-mac"),
            text(field_str(&res.mac_address))
                .font(super::BOX_FONT)
                .size(font_size::BODY),
        ));

        key_parts::card(card_col)
    }

    fn render_protocol_card<'a>(&'a self, res: &'a SmbEnumerationResult) -> Element<'a, Message> {
        let mut card_col = column![key_parts::section_title(fl!("ui-tool-smb-card-protocol"))]
            .spacing(spacing::SM);

        card_col = card_col.push(key_parts::labeled(
            fl!("ui-tool-smb-dialect"),
            text(field_str(&res.dialect))
                .font(super::BOX_FONT)
                .size(font_size::BODY),
        ));

        let signing_str = match res.signing_required {
            Some(true) => fl!("ui-tool-smb-yes"),
            Some(false) => fl!("ui-tool-smb-no"),
            None => fl!("ui-tool-smb-not-available"),
        };
        card_col = card_col.push(key_parts::labeled(
            fl!("ui-tool-smb-signing"),
            text(signing_str)
                .font(super::BOX_FONT)
                .size(font_size::BODY),
        ));
        card_col = card_col.push(key_parts::labeled(
            fl!("ui-tool-smb-server-guid"),
            text(field_str(&res.server_guid))
                .font(super::BOX_FONT)
                .size(font_size::BODY),
        ));
        card_col = card_col.push(key_parts::labeled(
            fl!("ui-tool-smb-system-time"),
            text(field_str(&res.system_time))
                .font(super::BOX_FONT)
                .size(font_size::BODY),
        ));
        card_col = card_col.push(key_parts::labeled(
            fl!("ui-tool-smb-boot-time"),
            text(field_str(&res.boot_time))
                .font(super::BOX_FONT)
                .size(font_size::BODY),
        ));

        key_parts::card(card_col)
    }

    fn render_findings_card<'a>(
        &'a self,
        res: &'a SmbEnumerationResult,
        theme: &Theme,
    ) -> Element<'a, Message> {
        let palette = theme.extended_palette();

        let mut card_col = column![key_parts::section_title(fl!("ui-tool-smb-card-findings"))]
            .spacing(spacing::SM);

        for finding in &res.findings {
            let (icon, color) = match finding.severity {
                SmbFindingSeverity::Success => ("[OK]", styles::success_text_color(theme)),
                SmbFindingSeverity::Warning => ("[WARN]", styles::warning_text_color(theme)),
                SmbFindingSeverity::Critical => ("[CRIT]", styles::error_text_color(theme)),
                SmbFindingSeverity::Info => ("[INFO]", palette.secondary.base.color),
            };

            let localized = localize_finding(finding);

            let row = row![
                text(icon)
                    .font(super::BOX_FONT)
                    .size(font_size::CAPTION)
                    .font(styles::SEMIBOLD)
                    .color(color)
                    .width(Length::Fixed(50.0)),
                text(localized)
                    .size(font_size::BODY)
                    .color(color)
                    .width(Length::Fill),
            ]
            .spacing(spacing::SM)
            .align_y(Alignment::Center);

            card_col = card_col.push(row);
        }

        key_parts::card(card_col)
    }
}

// ── Networking Engine ───────────────────────────────────────────────────────

/// The enumeration of `host`: through `via`, the gateway is opened first and the SMB exchange
/// is the channel it opens onward; a gateway that cannot be opened is an `Err` with why, said,
/// and nothing is then connected from here.
async fn enumerate_by(
    host: &str,
    via: Option<ToolRoute>,
) -> Result<SmbEnumerationResult, LocalizedText> {
    let Some(route) = via else {
        return execute_enumeration::<heimdall_ssh::Connection>(host, None).await;
    };
    let gateway = route
        .open()
        .await
        .map_err(super::route_bar::localized_failure)?;
    execute_enumeration(host, Some(&gateway)).await
}

/// The enumeration of `host`. Through a `gateway` only the SMB exchange on TCP 445 is made:
/// the NetBIOS name query is UDP, which a gateway's channels cannot carry, so it is not sent
/// and is not counted as failed.
async fn execute_enumeration<O: Opener>(
    host: &str,
    gateway: Option<&ToolGateway<O>>,
) -> Result<SmbEnumerationResult, LocalizedText> {
    let netbios = async {
        if gateway.is_some() {
            (None, None, None, false)
        } else {
            probe_netbios(host, NETBIOS_TIMEOUT).await
        }
    };
    let (netbios_res, smb_res) =
        tokio::join!(netbios, probe_smb_and_ntlm(gateway, host, SMB_TIMEOUT),);

    let (nb_name, nb_domain, nb_mac, nb_failed) = netbios_res;
    let (ntlm, smb) = smb_res?;

    if ntlm.is_none()
        && smb.is_none()
        && nb_name.is_none()
        && nb_domain.is_none()
        && nb_mac.is_none()
    {
        return Err(LocalizedText::new(|| {
            fl!(
                "ui-tool-smb-error-connection",
                error = "port 445 closed or filtered"
            )
        }));
    }

    Ok(build_result(
        ntlm, smb, nb_name, nb_domain, nb_mac, nb_failed,
    ))
}

async fn probe_netbios(
    host: &str,
    dur: Duration,
) -> (Option<String>, Option<String>, Option<String>, bool) {
    let query_task = async {
        // Resolve the target first so the UDP socket is bound to the matching address
        // family: an IPv4 wildcard socket cannot reach an IPv6 target and vice versa.
        let target = tokio::net::lookup_host((host, NETBIOS_NS_PORT))
            .await
            .ok()?
            .next()?;
        let bind_addr = if target.is_ipv6() {
            "[::]:0"
        } else {
            "0.0.0.0:0"
        };
        let socket = UdpSocket::bind(bind_addr).await.ok()?;
        socket.connect(target).await.ok()?;

        let query = build_netbios_nbstat_query(nbstat_transaction_id());
        socket.send(&query).await.ok()?;

        let mut buf = vec![0u8; 1024];
        let n = socket.recv(&mut buf).await.ok()?;
        buf.truncate(n);
        Some(parse_netbios_response(&buf))
    };

    match timeout(dur, query_task).await {
        Ok(Some((name, domain, mac))) => {
            let failed = name.is_none() && domain.is_none() && mac.is_none();
            (name, domain, mac, failed)
        }
        _ => (None, None, None, true),
    }
}

async fn probe_smb_and_ntlm<O: Opener>(
    gateway: Option<&ToolGateway<O>>,
    host: &str,
    dur: Duration,
) -> Result<(Option<NtlmInfo>, Option<SmbNegotiateInfo>), LocalizedText> {
    // What the Negotiate reply told stays here, outside the future: a Session Setup that
    // fails, is cut off or runs past the deadline must not discard it (C# `NtlmProbe`).
    let learned: Mutex<Option<SmbNegotiateInfo>> = Mutex::new(None);
    let probe_task = async {
        // `(host, port)` resolves IPv4, IPv6 literals and hostnames correctly, where
        // `format!("{host}:445")` would mangle an IPv6 literal such as `::1`.
        let mut stream = connect_routed(gateway, host, SMB_PORT, dur)
            .await
            .map_err(|e| e.to_string())?;

        // 1. SMB2 Negotiate
        let negotiate_body = build_smb2_negotiate();
        let nb_hdr = build_netbios_header(negotiate_body.len());
        stream.write_all(&nb_hdr).await.map_err(|e| e.to_string())?;
        stream
            .write_all(&negotiate_body)
            .await
            .map_err(|e| e.to_string())?;
        stream.flush().await.map_err(|e| e.to_string())?;

        let neg_resp = read_netbios_message(&mut stream)
            .await
            .map_err(|e| e.to_string())?;
        if neg_resp.len() < 68 || neg_resp[0] != 0xFE || neg_resp[1] != b'S' {
            return Err("Invalid SMB2 negotiate response".to_string());
        }

        if let Ok(mut slot) = learned.lock() {
            *slot = parse_negotiate_response(&neg_resp);
        }

        // 2. SMB2 Session Setup with NTLMSSP Type 1
        let type1 = build_ntlmssp_type1();
        let spnego = wrap_in_spnego(&type1);
        let setup_body = build_smb2_session_setup(&spnego);
        let setup_hdr = build_netbios_header(setup_body.len());
        stream
            .write_all(&setup_hdr)
            .await
            .map_err(|e| e.to_string())?;
        stream
            .write_all(&setup_body)
            .await
            .map_err(|e| e.to_string())?;
        stream.flush().await.map_err(|e| e.to_string())?;

        let setup_resp = read_netbios_message(&mut stream)
            .await
            .map_err(|e| e.to_string())?;
        Ok(security_buffer(&setup_resp)
            .and_then(find_ntlmssp_message)
            .and_then(parse_ntlm_type2))
    };

    let outcome = timeout(dur, probe_task).await;
    let smb_info = learned
        .into_inner()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    match outcome {
        Ok(Ok(ntlm)) => Ok((ntlm, smb_info)),
        // Past the Negotiate, a failure costs only the NTLM part.
        Ok(Err(_)) | Err(_) if smb_info.is_some() => Ok((None, smb_info)),
        Ok(Err(e)) => Err(LocalizedText::new(move || {
            fl!("ui-tool-smb-error-ntlm", error = e.as_str())
        })),
        Err(_) => Err(LocalizedText::new(|| {
            fl!("ui-tool-smb-error-connection", error = "timed out")
        })),
    }
}

async fn read_netbios_message(stream: &mut TcpStream) -> Result<Vec<u8>, std::io::Error> {
    let mut header = [0u8; 4];
    stream.read_exact(&mut header).await?;
    let len = read_netbios_length(&header).ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid NetBIOS header")
    })?;

    let mut data = vec![0u8; len];
    stream.read_exact(&mut data).await?;
    Ok(data)
}

/// A random 16-bit NetBIOS transaction id so a reply can be matched to its query and a
/// fixed id cannot be spoofed. Uses the workspace generator (sealvault); a time-based
/// fallback keeps the probe working if the system generator is briefly unavailable.
fn nbstat_transaction_id() -> u16 {
    sealvault::random::array::<2>().map_or_else(
        |_| {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.subsec_nanos());
            (nanos & 0xFFFF) as u16
        },
        |bytes| u16::from_be_bytes(bytes),
    )
}

fn localize_key(key: &str) -> String {
    match key {
        "ToolSmbReportIdentity" => fl!("ui-tool-smb-report-identity"),
        "ToolSmbComputerName" => fl!("ui-tool-smb-computer-name"),
        "ToolSmbDomain" => fl!("ui-tool-smb-domain"),
        "ToolSmbDnsName" => fl!("ui-tool-smb-dns-name"),
        "ToolSmbDnsDomain" => fl!("ui-tool-smb-dns-domain"),
        "ToolSmbForest" => fl!("ui-tool-smb-forest"),
        "ToolSmbOsBuild" => fl!("ui-tool-smb-os-build"),
        "ToolSmbMac" => fl!("ui-tool-smb-mac"),
        "ToolSmbReportProtocol" => fl!("ui-tool-smb-report-protocol"),
        "ToolSmbDialect" => fl!("ui-tool-smb-dialect"),
        "ToolSmbSigning" => fl!("ui-tool-smb-signing"),
        "ToolSmbServerGuid" => fl!("ui-tool-smb-server-guid"),
        "ToolSmbSystemTime" => fl!("ui-tool-smb-system-time"),
        "ToolSmbBootTime" => fl!("ui-tool-smb-boot-time"),
        "ToolSmbYes" => fl!("ui-tool-smb-yes"),
        "ToolSmbNo" => fl!("ui-tool-smb-no"),
        "ToolSmbNotAvailable" => fl!("ui-tool-smb-not-available"),
        "ToolSmbReportFindings" => fl!("ui-tool-smb-report-findings"),
        "ToolSmbSigningDisabled" => fl!("ui-tool-smb-signing-disabled"),
        "ToolSmbSigningEnabled" => fl!("ui-tool-smb-signing-enabled"),
        "ToolSmbV1Detected" => fl!("ui-tool-smb-v1-detected"),
        // The report formatter substitutes the dialect for the "{0}" placeholder, so the
        // template must carry one; `build_report` replaces it with the finding argument.
        "ToolSmbModernDialect" => fl!("ui-tool-smb-modern-dialect", dialect = "{0}"),
        "ToolSmbNetBiosFailed" => fl!("ui-tool-smb-netbios-failed"),
        other => other.to_string(),
    }
}

fn localize_finding(finding: &heimdall_core::tools::smb::SmbFinding) -> String {
    match finding.message_key.as_str() {
        "ToolSmbSigningDisabled" => fl!("ui-tool-smb-signing-disabled"),
        "ToolSmbSigningEnabled" => fl!("ui-tool-smb-signing-enabled"),
        "ToolSmbV1Detected" => fl!("ui-tool-smb-v1-detected"),
        "ToolSmbModernDialect" => {
            let dialect = finding.message_args.first().cloned().unwrap_or_default();
            fl!("ui-tool-smb-modern-dialect", dialect = dialect)
        }
        "ToolSmbNetBiosFailed" => fl!("ui-tool-smb-netbios-failed"),
        _ => finding.message_key.clone(),
    }
}

fn field_str(opt: &Option<String>) -> String {
    opt.clone()
        .unwrap_or_else(|| fl!("ui-tool-smb-not-available"))
}

#[cfg(test)]
mod tests {
    use heimdall_core::tools::smb::{
        DIALECT_SMB311, SmbEnumerationResult, SmbFinding, SmbFindingSeverity, SmbNegotiateInfo,
        build_report, build_security_findings,
    };

    use heimdall_ssh::tool_route::ToolGateway;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::TcpListener;

    use super::super::route_bar::doubles::{Loopback, Refusing};
    use super::{execute_enumeration, localize_key};

    /// Every message key the report formatter and the findings builder can emit, so the
    /// test fails if a new key is added without a `localize_key` arm (as `ToolSmbModernDialect`
    /// once lacked one and leaked its raw key into the report).
    const EMITTABLE_KEYS: &[&str] = &[
        "ToolSmbReportIdentity",
        "ToolSmbComputerName",
        "ToolSmbDomain",
        "ToolSmbDnsName",
        "ToolSmbDnsDomain",
        "ToolSmbForest",
        "ToolSmbOsBuild",
        "ToolSmbMac",
        "ToolSmbReportProtocol",
        "ToolSmbDialect",
        "ToolSmbSigning",
        "ToolSmbServerGuid",
        "ToolSmbSystemTime",
        "ToolSmbBootTime",
        "ToolSmbYes",
        "ToolSmbNo",
        "ToolSmbNotAvailable",
        "ToolSmbReportFindings",
        "ToolSmbSigningEnabled",
        "ToolSmbSigningDisabled",
        "ToolSmbModernDialect",
        "ToolSmbNetBiosFailed",
    ];

    #[test]
    fn every_emittable_key_is_localized() {
        for key in EMITTABLE_KEYS {
            let localized = localize_key(key);
            assert_ne!(&localized, key, "key `{key}` has no localize_key arm");
            assert!(!localized.is_empty(), "key `{key}` localizes to empty");
        }
    }

    #[test]
    fn report_never_shows_a_raw_key() {
        // A modern dialect finding is the one that previously leaked "ToolSmbModernDialect".
        let smb = SmbNegotiateInfo {
            server_guid: Some("guid".to_owned()),
            dialect_revision: DIALECT_SMB311,
            signing_required: true,
            signing_enabled: true,
            system_time: None,
            server_start_time: None,
            capabilities: 0,
        };
        let findings: Vec<SmbFinding> = build_security_findings(None, Some(&smb), false);
        assert!(
            findings
                .iter()
                .any(|f| f.message_key == "ToolSmbModernDialect"
                    && f.severity == SmbFindingSeverity::Success)
        );

        let result = SmbEnumerationResult {
            dialect_raw: Some(DIALECT_SMB311),
            dialect: Some("SMB 3.1.1".to_owned()),
            signing_required: Some(true),
            findings,
            ..SmbEnumerationResult::default()
        };
        let report = build_report(&result, localize_key);
        assert!(
            !report.contains("ToolSmb"),
            "report leaked a raw message key"
        );
    }

    #[tokio::test]
    async fn the_negotiation_goes_over_the_channel_and_no_name_query_is_sent() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let address = listener.local_addr().expect("address");
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept");
            // Read the whole negotiate request first: closing a socket that still holds
            // unread bytes sends an RST on Windows, which can discard the reply before the
            // probe reads it ("early eof" on a loaded CI runner).
            let mut header = [0u8; 4];
            socket
                .read_exact(&mut header)
                .await
                .expect("request header");
            let length = u32::from_be_bytes(header) as usize;
            let mut request = vec![0u8; length];
            socket.read_exact(&mut request).await.expect("request body");
            // A NetBIOS header announcing four bytes that are not an SMB2 response.
            socket
                .write_all(&[0, 0, 0, 4, 1, 2, 3, 4])
                .await
                .expect("write");
            // Hold the connection until the probe has read the reply and hung up.
            let mut rest = Vec::new();
            let _ = socket.read_to_end(&mut rest).await;
        });
        let gateway = ToolGateway::over(Loopback(address), 4);
        let answered = execute_enumeration("nas.internal", Some(&gateway)).await;
        let said = answered.expect_err("not an SMB2 response");
        assert!(said.contains("Invalid SMB2 negotiate response"), "{said}");
    }

    #[tokio::test]
    async fn a_refused_channel_is_a_failure_and_never_a_direct_connection() {
        // The port is fixed, so no bait can stand on it: a connection from here to the
        // loopback's 445 would be answered by a host that serves SMB, and not fail.
        let gateway = ToolGateway::over(Refusing, 4);
        let answered = execute_enumeration("127.0.0.1", Some(&gateway)).await;
        assert!(answered.is_err());
    }

    /// A server that answers the negotiate with a valid SMB2 response, then answers the
    /// session setup with a NetBIOS header announcing no message at all.
    async fn serve_negotiate_then_a_broken_reply() -> std::net::SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let address = listener.local_addr().expect("address");
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept");
            for step in 0..2 {
                let mut header = [0u8; 4];
                socket.read_exact(&mut header).await.expect("header");
                let mut request = vec![0u8; u32::from_be_bytes(header) as usize];
                socket.read_exact(&mut request).await.expect("body");
                if step == 0 {
                    let mut reply = vec![0u8; 128];
                    reply[0..4].copy_from_slice(&[0xFE, b'S', b'M', b'B']);
                    reply[64..66].copy_from_slice(&65u16.to_le_bytes());
                    reply[68..70].copy_from_slice(&0x0311u16.to_le_bytes());
                    socket
                        .write_all(&[0, 0, 0, 128])
                        .await
                        .expect("reply header");
                    socket.write_all(&reply).await.expect("reply");
                } else {
                    socket.write_all(&[0, 0, 0, 0]).await.expect("broken reply");
                }
            }
            // Hold the connection until the probe has hung up.
            let mut rest = Vec::new();
            let _ = socket.read_to_end(&mut rest).await;
        });
        address
    }

    #[tokio::test]
    async fn a_session_setup_that_fails_keeps_what_the_negotiate_told() {
        // The session setup is answered by an invalid header, and the dialect learned
        // before must survive.
        let address = serve_negotiate_then_a_broken_reply().await;
        let gateway = ToolGateway::over(Loopback(address), 4);
        let result = execute_enumeration("nas.internal", Some(&gateway))
            .await
            .expect("the negotiate information is kept");
        assert_eq!(result.dialect_raw, Some(0x0311));
        assert_eq!(result.os_build, None);
    }

    #[test]
    fn what_is_said_is_written_when_shown() {
        use super::super::localized_text::support::{deferred, tool_tab};
        use super::{SmbMessage, SmbPane};

        let tab = tool_tab();
        let mut pane = SmbPane::default();
        let _ = pane.update(SmbMessage::Enumerate, tab, None);
        assert!(deferred(pane.error.as_ref()), "no host");
    }
}
