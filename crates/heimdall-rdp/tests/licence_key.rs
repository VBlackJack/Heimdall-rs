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

//! The licence exchange encrypts the premaster secret with the key of the server's licence
//! request. xrdp 0.9.21 sends a proprietary key declared as 512 bits whose modulus has 511
//! significant bits: the vendored `ironrdp-pdu` (see `vendor/PATCHES.md`) accepts any
//! modulus larger than the message, and still refuses a zero or a too small one.

use ironrdp::pdu::rdp::headers::{BasicSecurityHeader, BasicSecurityHeaderFlags};
use ironrdp::pdu::rdp::server_license::cert::{
    CertificateType, ProprietaryCertificate, RsaPublicKey,
};
use ironrdp::pdu::rdp::server_license::{
    ClientNewLicenseRequest, LicenseHeader, PreambleFlags, PreambleType, PreambleVersion,
    ProductInfo, ServerCertificate, ServerLicenseRequest,
};

/// The padding RDP appends to a proprietary key's little-endian modulus.
const PADDING: usize = 8;
/// A premaster secret's size.
const PREMASTER_BYTES: usize = 48;
/// The size of the modulus xrdp declares (512 bits).
const DECLARED_MODULUS_BYTES: usize = 64;
/// The top byte of xrdp's modulus: 7 significant bits, so 511 in all.
const XRDP_TOP_BYTE: u8 = 0x70;
const PUBLIC_EXPONENT: u32 = 65_537;
const PATTERN_MULTIPLIER: usize = 37;
const PATTERN_OFFSET: usize = 11;

/// A little-endian modulus of `length` bytes whose last (most significant) byte is `top`,
/// odd, with a fixed pattern in between: synthetic, not any server's key.
fn modulus(length: usize, top: u8) -> Vec<u8> {
    let mut bytes: Vec<u8> = (0..length)
        .map(|index| {
            u8::try_from((index * PATTERN_MULTIPLIER + PATTERN_OFFSET) % 256).expect("byte")
        })
        .collect();
    bytes[0] |= 1;
    if let Some(last) = bytes.last_mut() {
        *last = top;
    }
    bytes
}

fn request(modulus: &[u8]) -> ServerLicenseRequest {
    // Version 0, then a company name and a product id of one UTF-16 null each.
    let product_info = [0_u8, 0, 0, 0, 2, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0];
    let mut padded = modulus.to_vec();
    padded.extend_from_slice(&[0; PADDING]);
    ServerLicenseRequest {
        license_header: LicenseHeader {
            security_header: BasicSecurityHeader {
                flags: BasicSecurityHeaderFlags::LICENSE_PKT,
            },
            preamble_message_type: PreambleType::LicenseRequest,
            preamble_flags: PreambleFlags::empty(),
            preamble_version: PreambleVersion::V3,
            preamble_message_size: 0,
        },
        server_random: vec![7; 32],
        product_info: ironrdp_core::decode::<ProductInfo>(&product_info).expect("product info"),
        server_certificate: Some(ServerCertificate {
            issued_permanently: false,
            certificate: CertificateType::Proprietary(ProprietaryCertificate {
                public_key: RsaPublicKey {
                    public_exponent: PUBLIC_EXPONENT,
                    modulus: padded,
                },
                signature: vec![0; 8],
            }),
        }),
        scope_list: Vec::new(),
    }
}

/// The error text of answering `request` with a premaster secret, or `None` if it answers.
fn answer(request: &ServerLicenseRequest) -> Option<String> {
    ClientNewLicenseRequest::from_server_license_request(
        request,
        &[1; 32],
        &[2; PREMASTER_BYTES],
        "user",
        "machine",
    )
    .err()
    .map(|error| error.to_string())
}

#[test]
fn a_512_bit_declared_key_with_511_significant_bits_is_accepted() {
    let key = modulus(DECLARED_MODULUS_BYTES, XRDP_TOP_BYTE);
    assert_eq!(answer(&request(&key)), None);
}

#[test]
fn a_full_512_bit_key_is_accepted() {
    let key = modulus(DECLARED_MODULUS_BYTES, 0xc3);
    assert_eq!(answer(&request(&key)), None);
}

#[test]
fn a_key_one_bit_larger_than_the_premaster_secret_is_accepted() {
    // 48 bytes of message are 384 bits: 49 bytes ending in 0x01 are 385.
    let key = modulus(PREMASTER_BYTES + 1, 0x01);
    assert_eq!(answer(&request(&key)), None);
}

#[test]
fn a_key_as_large_as_the_premaster_secret_is_refused() {
    let key = modulus(PREMASTER_BYTES, 0x80);
    let refusal = answer(&request(&key)).expect("refused");
    assert!(refusal.contains("not larger than the message"), "{refusal}");
}

#[test]
fn a_key_smaller_than_the_premaster_secret_is_refused() {
    let key = modulus(DECLARED_MODULUS_BYTES / 2, 0xff);
    let refusal = answer(&request(&key)).expect("refused");
    assert!(refusal.contains("not larger than the message"), "{refusal}");
}

#[test]
fn a_zero_key_is_refused_without_panicking() {
    let key = vec![0; DECLARED_MODULUS_BYTES];
    assert!(answer(&request(&key)).is_some());
}
