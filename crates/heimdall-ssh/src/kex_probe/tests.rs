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

use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
use tokio::net::TcpListener;

use super::*;

const SERVER_BANNER: &str = "SSH-2.0-OpenSSH_9.9";

fn name_list(csv: &str) -> Vec<u8> {
    let mut out = u32::try_from(csv.len()).unwrap().to_be_bytes().to_vec();
    out.extend_from_slice(csv.as_bytes());
    out
}

/// A KEXINIT payload (message number, cookie, eight lists, then the trailing fields).
fn kexinit_payload() -> Vec<u8> {
    let mut p = vec![SSH_MSG_KEXINIT];
    p.extend_from_slice(&[7u8; KEXINIT_COOKIE_LENGTH]);
    for csv in [
        "mlkem768x25519-sha256,curve25519-sha256,kex-strict-s-v00@openssh.com",
        "ssh-ed25519,rsa-sha2-512",
        "chacha20-poly1305@openssh.com,aes256-gcm@openssh.com",
        "chacha20-poly1305@openssh.com,aes256-gcm@openssh.com",
        "hmac-sha2-512-etm@openssh.com",
        "hmac-sha2-512-etm@openssh.com",
        "none,zlib@openssh.com",
        "none,zlib@openssh.com",
    ] {
        p.extend(name_list(csv));
    }
    p.extend(name_list("")); // languages c2s
    p.extend(name_list("")); // languages s2c
    p.push(0); // first_kex_packet_follows
    p.extend_from_slice(&[0, 0, 0, 0]);
    p
}

/// Wraps a payload in an unencrypted packet with 8 bytes of padding.
fn packet(payload: &[u8]) -> Vec<u8> {
    let padding = 8u8;
    let length = u32::try_from(1 + payload.len() + usize::from(padding)).unwrap();
    let mut out = length.to_be_bytes().to_vec();
    out.push(padding);
    out.extend_from_slice(payload);
    out.extend(std::iter::repeat_n(0u8, usize::from(padding)));
    out
}

/// Runs the probe against `server_bytes` served over an in-memory stream.
async fn run(server_bytes: Vec<u8>) -> Result<KexInitSnapshot, ProbeError> {
    let (mut client, mut server) = duplex(1 << 20);
    tokio::spawn(async move {
        let _ = server.write_all(&server_bytes).await;
        let _ = server.shutdown().await;
        // Keep draining so the client's identification write never fails.
        let mut sink = Vec::new();
        let _ = server.read_to_end(&mut sink).await;
    });
    probe_stream(&mut client, "srv.local".to_owned(), 22).await
}

fn banner_line(banner: &str) -> Vec<u8> {
    format!("{banner}\r\n").into_bytes()
}

#[tokio::test]
async fn real_kexinit_yields_all_eight_lists() {
    let mut bytes = banner_line(SERVER_BANNER);
    bytes.extend(packet(&kexinit_payload()));
    let snap = run(bytes).await.expect("probe");
    assert_eq!(snap.host, "srv.local");
    assert_eq!(snap.port, 22);
    assert_eq!(snap.server_banner, SERVER_BANNER);
    assert_eq!(
        snap.key_exchange,
        [
            "mlkem768x25519-sha256",
            "curve25519-sha256",
            "kex-strict-s-v00@openssh.com"
        ]
    );
    assert_eq!(snap.host_keys, ["ssh-ed25519", "rsa-sha2-512"]);
    assert_eq!(snap.encryption_s2c.len(), 2);
    assert_eq!(snap.mac_c2s, ["hmac-sha2-512-etm@openssh.com"]);
    assert_eq!(snap.compression_s2c, ["none", "zlib@openssh.com"]);
}

#[tokio::test]
async fn client_sends_its_identification_string() {
    let (mut client, mut server) = duplex(1 << 16);
    let server_task = tokio::spawn(async move {
        server.write_all(&banner_line(SERVER_BANNER)).await.unwrap();
        let mut got = vec![0u8; CLIENT_IDENTIFICATION.len()];
        server.read_exact(&mut got).await.unwrap();
        server.write_all(&packet(&kexinit_payload())).await.unwrap();
        got
    });
    probe_stream(&mut client, "h".to_owned(), 22)
        .await
        .expect("probe");
    assert_eq!(server_task.await.unwrap(), CLIENT_IDENTIFICATION);
}

#[tokio::test]
async fn pre_banner_lines_are_skipped() {
    let mut bytes = b"welcome to the box\r\nnotice\n".to_vec();
    bytes.extend(banner_line(SERVER_BANNER));
    bytes.extend(packet(&kexinit_payload()));
    let snap = run(bytes).await.expect("probe");
    assert_eq!(snap.server_banner, SERVER_BANNER);
}

#[tokio::test]
async fn overlong_banner_line_is_truncated_not_rejected() {
    let long = format!("SSH-2.0-{}", "x".repeat(1000));
    let mut bytes = banner_line(&long);
    bytes.extend(packet(&kexinit_payload()));
    let snap = run(bytes).await.expect("probe");
    assert_eq!(snap.server_banner.len(), MAX_BANNER_LINE_LENGTH);
}

#[tokio::test]
async fn non_ascii_banner_bytes_become_question_marks() {
    let mut bytes = b"SSH-2.0-caf\xC3\xA9\r\n".to_vec();
    bytes.extend(packet(&kexinit_payload()));
    let snap = run(bytes).await.expect("probe");
    assert_eq!(snap.server_banner, "SSH-2.0-caf??");
}

#[tokio::test]
async fn banner_flood_of_lines_is_refused() {
    let bytes = "noise\n".repeat(MAX_PRE_BANNER_LINES + 5).into_bytes();
    assert_eq!(run(bytes).await.unwrap_err(), ProbeError::NoBanner);
}

#[tokio::test]
async fn banner_flood_of_bytes_is_refused() {
    // One endless line: the byte cap fires, nothing is buffered beyond the line cap.
    let bytes = vec![b'a'; MAX_BANNER_BYTES_TOTAL + 100];
    assert_eq!(run(bytes).await.unwrap_err(), ProbeError::BannerTooLarge);
}

#[tokio::test]
async fn close_before_banner_is_reported() {
    assert_eq!(
        run(b"partial".to_vec()).await.unwrap_err(),
        ProbeError::ClosedBeforeBanner
    );
}

#[tokio::test]
async fn ssh1_only_server_gets_an_empty_snapshot() {
    let snap = run(banner_line("SSH-1.5-OldServer")).await.expect("probe");
    assert_eq!(snap.server_banner, "SSH-1.5-OldServer");
    assert!(snap.key_exchange.is_empty() && snap.encryption_c2s.is_empty());
}

#[test]
fn ssh1_banner_classification() {
    assert!(is_ssh1_only_banner("SSH-1.5-OldServer"));
    assert!(is_ssh1_only_banner("SSH-1.3-OldServer"));
    assert!(!is_ssh1_only_banner("SSH-1.99-OpenSSH_3.9"));
    assert!(!is_ssh1_only_banner("SSH-2.0-OpenSSH_9.9"));
}

#[tokio::test]
async fn packet_length_bounds_are_enforced() {
    for length in [
        0u32,
        1,
        u32::try_from(MAX_KEXINIT_PACKET_LENGTH).unwrap() + 1,
        u32::MAX,
    ] {
        let mut bytes = banner_line(SERVER_BANNER);
        bytes.extend_from_slice(&length.to_be_bytes());
        bytes.extend(vec![0u8; 64]);
        assert_eq!(
            run(bytes).await.unwrap_err(),
            ProbeError::InvalidPacketLength,
            "{length}"
        );
    }
}

#[tokio::test]
async fn padding_that_eats_the_payload_is_refused() {
    let mut bytes = banner_line(SERVER_BANNER);
    // Length 6, padding 255: nothing left (and an underflow if unchecked).
    bytes.extend_from_slice(&6u32.to_be_bytes());
    bytes.extend_from_slice(&[255, 20, 0, 0, 0, 0]);
    assert_eq!(run(bytes).await.unwrap_err(), ProbeError::InvalidPadding);
    let mut bytes = banner_line(SERVER_BANNER);
    bytes.extend_from_slice(&2u32.to_be_bytes());
    bytes.extend_from_slice(&[1, 20]);
    assert_eq!(run(bytes).await.unwrap_err(), ProbeError::InvalidPadding);
}

#[tokio::test]
async fn truncated_packet_is_reported() {
    let full = packet(&kexinit_payload());
    for cut in [0, 2, 4, 10, full.len() - 1] {
        let mut bytes = banner_line(SERVER_BANNER);
        bytes.extend_from_slice(&full[..cut]);
        assert_eq!(
            run(bytes).await.unwrap_err(),
            ProbeError::ClosedDuringKexInit,
            "{cut}"
        );
    }
}

#[tokio::test]
async fn oversized_name_list_inside_a_valid_packet_is_refused() {
    let mut payload = vec![SSH_MSG_KEXINIT];
    payload.extend_from_slice(&[0u8; KEXINIT_COOKIE_LENGTH]);
    payload.extend_from_slice(&u32::MAX.to_be_bytes());
    payload.extend_from_slice(b"abc");
    let mut bytes = banner_line(SERVER_BANNER);
    bytes.extend(packet(&payload));
    assert_eq!(run(bytes).await.unwrap_err(), ProbeError::TruncatedNameList);
}

#[test]
fn parse_rejects_wrong_type_truncation_and_short_lists() {
    let host = || "h".to_owned();
    let banner = || "SSH-2.0-T".to_owned();
    let mut wrong = vec![0u8; 20];
    wrong[0] = 21;
    assert_eq!(
        parse_kexinit_payload(host(), 22, banner(), &wrong).unwrap_err(),
        ProbeError::UnexpectedMessage
    );
    assert_eq!(
        parse_kexinit_payload(host(), 22, banner(), &[20, 1, 2, 3]).unwrap_err(),
        ProbeError::Truncated
    );
    // Every prefix of a valid payload that cuts a list must fail, never panic.
    let full = kexinit_payload();
    for cut in 17..full.len() - 14 {
        assert!(
            parse_kexinit_payload(host(), 22, banner(), &full[..cut]).is_err(),
            "{cut}"
        );
    }
}

#[test]
fn name_lists_are_trimmed_and_empty_entries_dropped() {
    let mut p = vec![SSH_MSG_KEXINIT];
    p.extend_from_slice(&[0u8; KEXINIT_COOKIE_LENGTH]);
    p.extend(name_list(" a , ,b,,"));
    for _ in 0..7 {
        p.extend(name_list(""));
    }
    let snap = parse_kexinit_payload("h".into(), 22, "SSH-2.0-T".into(), &p).unwrap();
    assert_eq!(snap.key_exchange, ["a", "b"]);
    assert!(snap.host_keys.is_empty());
}

#[tokio::test]
async fn probe_rejects_bad_targets() {
    assert_eq!(
        probe(" ", 22, None, None, None).await.unwrap_err(),
        ProbeError::InvalidHost
    );
    assert_eq!(
        probe("h", 0, None, None, None).await.unwrap_err(),
        ProbeError::InvalidPort
    );
}

#[tokio::test]
async fn probe_over_tcp_reports_the_display_target() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (mut s, _) = listener.accept().await.unwrap();
        s.write_all(&banner_line(SERVER_BANNER)).await.unwrap();
        let mut ident = vec![0u8; CLIENT_IDENTIFICATION.len()];
        s.read_exact(&mut ident).await.unwrap();
        s.write_all(&packet(&kexinit_payload())).await.unwrap();
    });
    let snap = probe(
        "127.0.0.1",
        port,
        Some("real.target"),
        Some(2222),
        Some(Duration::from_secs(5)),
    )
    .await
    .expect("probe");
    assert_eq!(snap.host, "real.target");
    assert_eq!(snap.port, 2222);
    assert_eq!(snap.host_keys, ["ssh-ed25519", "rsa-sha2-512"]);
}

#[tokio::test]
async fn silent_server_hits_the_timeout() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let hold = tokio::spawn(async move {
        let (_s, _) = listener.accept().await.unwrap();
        tokio::time::sleep(Duration::from_secs(30)).await;
    });
    let started = std::time::Instant::now();
    let err = probe(
        "127.0.0.1",
        port,
        None,
        None,
        Some(Duration::from_millis(300)),
    )
    .await
    .unwrap_err();
    assert_eq!(err, ProbeError::TimedOut);
    assert!(started.elapsed() < Duration::from_secs(5));
    hold.abort();
}

#[tokio::test]
async fn refused_connection_is_a_connect_error() {
    let port = {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        l.local_addr().unwrap().port()
    };
    let err = probe("127.0.0.1", port, None, None, Some(Duration::from_secs(5)))
        .await
        .unwrap_err();
    assert_eq!(err, ProbeError::Connect);
}

#[test]
fn error_text_carries_no_target_data() {
    for e in [
        ProbeError::Connect,
        ProbeError::Io,
        ProbeError::TimedOut,
        ProbeError::NoBanner,
    ] {
        let text = e.to_string();
        assert!(!text.contains("127.0.0.1") && !text.contains(':'), "{text}");
    }
}
