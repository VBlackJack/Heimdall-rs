# Vendored crates

Crates copied from crates.io and patched, used through `[patch.crates-io]` in the
workspace `Cargo.toml`. Each entry says what changed, why, and when to remove it. The
crates are kept out of the workspace (`exclude`), so their own tests do not run
(`[lib] test = false`): the behaviour is checked from `crates/heimdall-rdp/tests`.

The IronRDP family was moved as one unit (ironrdp 0.19, connector 0.14, session 0.15, pdu
0.12, tokio 0.14, sspi 0.24, picky rc.31), because its cryptographic dependencies move in
lock-step with russh 0.65 and rsa 0.10. Most patches of the 0.10 and 0.11 generation became
unnecessary: the published crates now hold them (audio playback mode, administrative
session, `PaintStats` replacement through `take_damage_regions`, row cropping, the Set
Error Info and drive-request handling). What is left below is what they still do not do.

## ironrdp-connector 0.14.0

Source: `https://static.crates.io/crates/ironrdp-connector/ironrdp-connector-0.14.0.crate`,
MIT or Apache-2.0 (its `LICENSE-MIT` and `LICENSE-APACHE` are kept here). `Cargo.lock` of
the package removed; nothing else added.

`git diff --no-index --stat` against the extracted package: 4 files changed besides the
removed `Cargo.lock`, 47 insertions, 5 deletions (`Cargo.toml` 3, `src/connection_finalization.rs`
22, `src/credssp.rs` 19, `src/lib.rs` 8).

Changed, for smart-card logon left out of the build (C4) and no C cryptographic library (C6):

- `Cargo.toml`: `sspi` is taken with `default-features = false` and without its `scard`
  feature; the crate gains its own `scard` feature, off by default, that turns it on.
- `src/credssp.rs`, `src/lib.rs`: the `Credentials::SmartCard` arm, `SmartCardKey::Device`,
  their imports and the two certificate helpers are built only with `scard`; without it a
  smart-card logon fails with "smart card logon is not built in". Heimdall-rs never asks
  for one.

Why: `scard` pulls `winscard`, `cryptoki`, `cryptoki-sys` (a PKCS#11 module loader),
`libz-sys` (C zlib) and `heapless` 0.7 through `iso7816` into the build for a logon that
Heimdall-rs does not offer. sspi's default `aws-lc-rs` feature is a weak dependency that
Cargo still resolves when it writes `Cargo.lock` (`aws-lc-rs`, `aws-lc-sys`, `cmake`);
`deny.toml` bans both crates so that a later bump that would build them fails.

Changed, for Kerberos logon (C5):

- `src/credssp.rs`: the `NegotiateConfig` names the client by `KerberosConfig::hostname`,
  where the package names it by the server it connects to. sspi gives that name to NTLM as
  the workstation and to Kerberos as the client computer, so a server logged the logon as
  coming from itself.

Changed, for bulk compression (C7):

- `src/connection_finalization.rs`: a `ShareDataPdu::Compressed` arm refuses the PDU with
  an error whose source is `CompressedFinalizationPdu`, a public type exported from
  `src/lib.rs`, so that the caller tells this refusal from any other failure by its type.

Why: compression is offered in the Client Info PDU, so the server may compress the PDUs
that finalize the connection. The decompressor of the session does not exist yet at that
point; reading their compressed bytes as plain data would be wrong. `heimdall-rdp` connects
again once without compression (`connect_through`) with the credentials already given, and
a server that compresses even then fails the connection, never a loop. Tests:
`a_compressed_pdu_while_the_connection_finalizes_is_refused` in
`crates/heimdall-rdp/tests/bulk_compression.rs`, and
`crates/heimdall-rdp/tests/compression_fallback.rs`.

Remove when: a published `ironrdp-connector` leaves `scard` to the user (or Heimdall-rs
offers smart-card logon), takes sspi without its `aws-lc-rs` default, names the client in
`NegotiateConfig` by `KerberosConfig::hostname`, and refuses or decompresses compressed
finalization PDUs. Then delete this directory and the `[patch.crates-io]` entry.

## ironrdp-pdu 0.12.0

Source: `https://static.crates.io/crates/ironrdp-pdu/ironrdp-pdu-0.12.0.crate`, MIT or
Apache-2.0 (its `LICENSE-MIT` and `LICENSE-APACHE` are kept here). `Cargo.lock` and
`.cargo-ok` of the package removed.

`git diff --no-index --stat` against the extracted package: 2 files changed besides the
removed files (`Cargo.toml` 1 insertion, `src/crypto/rsa.rs` 19 lines changed).

Changed (P1), the guard on the server's licensing key (`src/crypto/rsa.rs`, `encrypt_le`):
the published crate refuses a modulus of fewer than 512 bits (`MIN_MODULUS_BITS`, new in
0.12, absent from 0.9). The guard is replaced by what it is for: the modulus must be larger
than the message (`n.bits() > message.len() * 8`, 384 bits for the 48-byte premaster
secret), which also refuses a zero modulus, the `modpow` panic the guard exists to avoid.
The error says the modulus is not larger than the message. `Cargo.toml` only gains
`test = false` on the library, as for the other vendored crates.

Why: xrdp 0.9.21.1 (the lab container, measured on 2026-12-21, TLS, `security_layer=negotiate`)
sends a licence request whose proprietary certificate key is declared as 512 bits (key
length 72, bit length 512, exponent 65537) but whose modulus has 511 significant bits (its
most significant byte is 0x70). The same key came on two connections, so it is fixed, not
the 2048-bit `rsakeys.ini` key. With the published guard every connection to xrdp ended
at the licensing stage with "RSA public key modulus is shorter than 512 bits". The guard's
own comment states the real requirement (a modulus larger than the 48-byte premaster
secret it encrypts); 512 was a stand-in for it. Under TLS and CredSSP the licensing
premaster secret does not protect the session.

Tests that guard it: `crates/heimdall-rdp/tests/licence_key.rs` (a synthetic modulus of
the xrdp shape, 64 bytes ending in 0x70, is accepted; a 385-bit one is accepted; one as
large as the message, a smaller one and a zero one are refused). Restoring the 512-bit
guard makes the xrdp-shape and the 385-bit tests fail.

Remove when: a published `ironrdp-pdu` accepts a modulus larger than the message (an
upstream change was prepared, not filed here).

## ironrdp-session 0.15.0

Source: `https://static.crates.io/crates/ironrdp-session/ironrdp-session-0.15.0.crate`,
MIT or Apache-2.0 (its `LICENSE-MIT` and `LICENSE-APACHE` are kept here). `Cargo.lock` of
the package removed; nothing else added.

`git diff --no-index --stat` against the extracted package: 4 files changed besides the
removed `Cargo.lock`, 350 insertions, 17 deletions (`src/active_stage.rs` 30,
`src/fast_path.rs` 64, `src/lib.rs` 146, `src/x224/mod.rs` 127).

The published crate now holds a shared bulk decompressor in `ActiveStage`, with its history
kept across `reactivate`, and decompresses fast-path updates and slow-path Data PDUs with
it. The patches below only add what `heimdall-rdp` still needs from it.

S3, typed refusal (`src/lib.rs`, `src/fast_path.rs`, `src/x224/mod.rs`): `BulkDataRefused`,
the source of the errors the crate raises for compressed data it cannot read (no
decompressor negotiated, data that does not decompress), and `is_bulk_data_refused`, which
also answers for a `SessionErrorKind::FastPathBulkDecompression` error. `heimdall-rdp` ends
the session with `CloseReason::CompressionRefused` on it, and the application connects
again without compression when that happens within its first seconds
(`COMPRESSION_FALLBACK_WINDOW` in `crates/heimdall-app/src/rdp_driver.rs`), once. The
published errors are untyped, so the caller could tell them from other failures only by
their text.

S4, which compression the server uses (issue #442; `src/lib.rs`, `src/fast_path.rs`,
`src/x224/mod.rs`, `src/active_stage.rs`): `BulkType` (RDP 4 MPPC 8K, RDP 5 MPPC 64K, RDP 6
NCRUSH, RDP 6.1 XCRUSH, read from the low nibble of `compressedType`) and `BulkTally` (PDUs
read compressed per type, PDUs read uncompressed, the types seen for the first time),
counted where each PDU is decompressed or found not to need it. Each processor keeps its
tally and `ActiveStage::process` drains it into its own before it returns, also on an
error. `ActiveStage::bulk_tally` and `take_first_seen_bulk_types` read it, and
`reactivate` keeps it. Counts and types only, never a PDU's contents. Static virtual channel
chunks are decompressed with the shared history, but deliberately not counted: the tally
describes the I/O channel PDUs and fast-path updates only.

S7, a bitmap rectangle beyond the image (`src/fast_path.rs`, `process_bitmap_update`): a
well-formed destination (left at most right, top at most bottom) that the image cannot take
is still added to the update's region, with the rectangle as the server declared it, before
the recovery request the crate already makes; the same goes for an NSCodec destination
that does not fit. A malformed rectangle is not reported. Why: a server that resizes the
desktop without a reactivation (xrdp) draws beyond the image it was told of, and the
client learns the new size from the rectangle; 0.11 reported it, 0.15 drops it. Tests:
`crates/heimdall-rdp/tests/bitmap_region.rs`.

S8, `compressedLength` (`src/x224/mod.rs`, `bound_compressed_length`): for a Data PDU on
the I/O channel whose compression flags are set, `compressedLength` must lie between the
headers and the bytes present, else the session ends with a `BulkDataRefused` error, as
FreeRDP does; otherwise the PDU is cut at `compressedLength` before the crate decodes it,
as the pdu crate's `ShareDataHeader::decode` ignores that field and takes every remaining
byte; the cut PDU has its `totalLength` set to the bytes left, as the decoder checks that field
against them. The existing test `a_compressed_length_out_of_the_pdu_ends_the_session`
(`crates/heimdall-rdp/tests/bulk_compression.rs`) passes unchanged. The VRDP pointer
shortcut branch of `process_io_channel_data_indication` needs no bound: a compressed PDU
cannot reach it, as pdu 0.12 decodes those as `ShareDataPdu::Compressed`.

Dropped, no longer needed: the cropping of decoded rows to the rectangle (the published
code does it), `PaintStats` and `take_paint_stats`, `touched_cells` and `data_mut` (the
session now composites through `ActiveStage::composite_rgba32` and reads
`take_damage_regions`), and the bulk decompressor patches of 0.11.

Remove when: a published `ironrdp-session` types its bulk refusals, exposes the bulk type
counts, reports a well-formed out-of-image bitmap rectangle as damage, and bounds the
compressed length against the bytes present. Then delete this directory and its
`[patch.crates-io]` entry, and run the live test against the xrdp container and the bulk
compression tests.

## ironrdp-rdpdr (no longer vendored)

The 0.7.0 patches (a drive request the crate cannot decode answered instead of ending the
session; the drive's name in `PreferredDosName` for xrdp) are in the published 0.10.0:
unknown major functions are completed `STATUS_UNSUCCESSFUL`, and flush, query-security and
set-security requests are decoded, which `DriveBackend::answer` answers. A known major
function whose body cannot be decoded (a truncated Read, say) is now fail-closed: the
channel returns an error and the session ends, where the 0.7.0 patch answered it. The test
pins it. The directory, its
`[patch.crates-io]` line and its `exclude` entry are removed.

Tests that guard it, in `crates/heimdall-rdp/src/drives/mod.rs`:
`a_request_not_understood_is_answered_not_fatal` (through `Rdpdr::process`, with an
announced drive) and `a_drive_is_announced_by_its_name`.
