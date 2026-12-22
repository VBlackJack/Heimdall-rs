# Vendored crates

Crates copied from crates.io and patched, used through `[patch.crates-io]` in the
workspace `Cargo.toml`. Each entry says what changed, why, and when to remove it.

## ironrdp-connector 0.10.0

Source: `https://static.crates.io/crates/ironrdp-connector/ironrdp-connector-0.10.0.crate`,
MIT or Apache-2.0 (its `LICENSE-MIT` and `LICENSE-APACHE` are kept here). `Cargo.lock` of
the package removed; nothing else added.

Changed, three lines against the published package:

- `Cargo.toml`: `picky` `=7.0.0-rc.25` to `=7.0.0-rc.26`, `sspi` `0.21` to `0.22`.
- `src/credssp.rs`, `write_credssp_request`: `TsRequest::buffer_len` returns a `Result`
  in sspi 0.22; the error is mapped as the next line already maps the encoding error.

Why: sspi 0.21 and picky rc.25 pin `curve25519-dalek =5.0.0-rc.1` and
`ed25519-dalek =3.0.0-rc.1`, while russh 0.63 (the SSH client) needs the final 5.x and
3.x releases. One build cannot hold both. Going back to russh 0.62.2, the last release on
the release candidates, would drop the client-side fixes of GHSA-47hw-gvq5-r2gm,
GHSA-p8qx-h547-fjw9, GHSA-w3jg-pjxf-73p4 and GHSA-g9hv-x236-4qp3. sspi 0.22 and picky
rc.26 use the final releases; ironrdp-connector 0.10.0, the latest published, and the
IronRDP `master` branch of 2026-09-22 still ask for sspi 0.21.

Also changed, for an RDP profile's session options:

- `src/lib.rs`, `Config`: two fields, `remote_console_audio` and `console_session`.
- `src/connection.rs`, the Client Info PDU: `remote_console_audio` sets
  `INFO_REMOTECONSOLEAUDIO`, the server then plays its sound itself (the C# "Remote
  playback"), as FreeRDP's play-on-server audio mode sets `RemoteConsoleAudio`.
  `NO_AUDIO_PLAYBACK` is left as `enable_audio_playback` decides: off here, as no sound is
  played on this side.
- `src/connection.rs`, the GCC blocks: `console_session` sends the Client Cluster Data the
  crate left as a `TODO(#139)`: redirection supported, version 5, session 0 named as valid,
  as FreeRDP's `gcc_write_client_cluster_data` writes it for `/admin` without
  multitransport (the C# "Run as administrator session").

Why: the published `Config` cannot ask for either, and both are read by the server before
any channel opens, so they cannot be added from outside.

Also changed, for smart-card logon left out of the build:

- `Cargo.toml`: `sspi` no longer asks for its `scard` feature; the crate gains its own
  `scard` feature, off by default, that turns it on.
- `src/credssp.rs`: the `Credentials::SmartCard` arm, its imports and the two certificate
  helpers it uses are built only with `scard`; without it, a smart-card logon fails with
  "smart card logon is not built in". Heimdall-rs never asks for one.

Why: `scard` pulled thirteen crates into the build for a logon Heimdall-rs does not offer:
`winscard`, `cryptoki` and `cryptoki-sys` (a PKCS#11 module loader), `libz-sys` (C zlib, which
the build compiled), and `heapless` 0.7 through `iso7816`, whose `atomic-polyfill` is
unmaintained (RUSTSEC-2023-0089, ignored in `deny.toml` until then).

Also changed, for Kerberos logon:

- `src/credssp.rs`, `CredsspSequence::init`: the `NegotiateConfig` names the client by
  `KerberosConfig::hostname`, where the package named it by the server it connects to. sspi
  gives that name to NTLM as the workstation and to Kerberos as the client computer, so a
  server logged the logon as coming from itself.

Why: Negotiate is used only with a `KerberosConfig`, which already carries the client's
name; the package passed the wrong one of the two names it holds.

Also changed, for no C cryptographic library in the build:

- `Cargo.toml`: `sspi` is taken with `default-features = false`. Its only default feature,
  `aws-lc-rs`, asks for `rustls?/aws-lc-rs` and `__install-crypto-provider`; nothing else
  is turned off.

Why: the connector builds no part of sspi that uses rustls (that needs sspi's `tsssp` or
`network_client`, both off), so `aws-lc-rs` was never compiled, but Cargo still resolves a
weak dependency feature when it writes `Cargo.lock`: the lock carried `aws-lc-rs`,
`aws-lc-sys` (the AWS-LC C library), `cmake`, `dunce` and `fs_extra`, and `cargo fetch`
downloaded them. Without the default feature they leave the lock; the compiled code is the
same. `deny.toml` bans both crates, so that a later bump that would build them fails
(cargo-deny reads the built graph: it never saw these lock-only entries). TLS stays on
rustls with ring, chosen explicitly where each configuration is built.

Also changed, for bulk compression:

- `src/connection_finalization.rs`, `WaitForResponse`: `ensure_uncompressed` refuses, with
  an error, a Data PDU whose `compressedType` carries `PACKET_COMPRESSED`,
  `PACKET_AT_FRONT` or `PACKET_FLUSHED`, before the crate decodes it. The error's source is
  `CompressedFinalizationPdu`, a new public type exported from `src/lib.rs`, so that the
  caller tells this refusal from any other failure by its type, not by its text.

Why: compression is offered in the Client Info PDU, so the server may compress the
Synchronize, Control, Font Map and Set Error Info PDUs that finalize the connection (and a
reactivation); FreeRDP reads them through `rdp_recv_data_pdu`, which decompresses. The
package decoded their compressed bytes as plain data, and the history the session's
decompressor starts with would miss them. Decompressing them would mean building the
decompressor here and handing it, with its history, to the session through
`ConnectionResult` and the reactivation sequence; until a server is seen compressing them,
the connection is refused instead, and `heimdall-rdp` connects again once without
compression (`connect_through`), with the credentials already given: the diagnostics log
and the status bar say so, and a server that compresses even then fails the connection,
never a loop. A reactivation refused so ends the session as
`CloseReason::CompressionRefused` (see `ironrdp-session` below). The tests
`a_compressed_pdu_while_the_connection_finalizes_is_refused` in
`crates/heimdall-rdp/tests/bulk_compression.rs` and those of
`crates/heimdall-rdp/tests/compression_fallback.rs` (a fake server through licensing,
capabilities and finalization, compressing when compression is offered, or always) check it.

Remove when: a published `ironrdp-connector` depends on sspi 0.22 or later, can ask for the
administrative session and for sound kept on the server, leaves `scard` to the user (or
Heimdall-rs offers smart-card logon), takes sspi without its `aws-lc-rs` default,
names the client in `NegotiateConfig` by `KerberosConfig::hostname`, and decompresses (or
refuses) compressed finalization PDUs. Then delete this directory and the
`[patch.crates-io]` entry, map the two options to its fields, and run the gates,
`crates/heimdall-rdp/tests/session_options.rs` included: it reads both off the wire.

Checked: `git diff --no-index` against the published package shows only the lines above;
builds for `x86_64-unknown-linux-gnu` and `x86_64-pc-windows-gnu`.

## ironrdp-session 0.11.0

Source: `https://static.crates.io/crates/ironrdp-session/ironrdp-session-0.11.0.crate`,
MIT or Apache-2.0 (its `LICENSE-MIT` and `LICENSE-APACHE` are kept here). `Cargo.lock` of
the package removed; nothing else added.

Changed, in `src/fast_path.rs`, `process_bitmap_update` only:

- A new function at the end of the file, `visible_rows`, crops the rows of a decoded bitmap
  to the width of the rectangle it paints.
- The RDP 6.0 (32 bpp) and RLE branches pass their decoded rows through it.
- The uncompressed branch, which already stripped row padding, now also strips the columns
  beyond the rectangle.

Why: a bitmap update is sent wider than the rectangle it paints (its width is padded), and
the decoders produce rows of that width, while the `DecodedImage::apply_*` functions cut
rows at the rectangle's width. Every row then starts a few pixels further than it should,
and the picture shears. Measured on 2026-09-26 against the xrdp login screen: sheared with
the published code, exact with the patch. The live test
`crates/heimdall-rdp/tests/live_xrdp.rs` checks it: on every middle row of the login
window, the first white pixel must sit in the same column (11 different columns with the
published code, 1 with the patch).

Also changed, for bulk compression (the profile's "Enable RDP compression"):

- `src/x224/mod.rs`: `Processor::process_with_bulk`, which `process` calls without a
  decompressor. A Data PDU on the I/O channel whose `compressedType` carries
  `PACKET_COMPRESSED`, `PACKET_AT_FRONT` or `PACKET_FLUSHED` has its data decompressed
  (the `compressedLength` bytes past the two headers, as FreeRDP's `rdp_recv_data_pdu`
  reads them) and its headers rewritten uncompressed before the crate decodes it. The
  package left a `TODO` there and decoded the compressed bytes as they came.
- `src/active_stage.rs`: `process` hands the X.224 frames the fast-path processor's
  decompressor; `take_bulk_decompressor` takes it out for the processor built after a
  reactivation.
- `src/fast_path.rs`: `Processor::bulk_decompressor_mut` and `take_bulk_decompressor`.
- Fail closed: a compressed fast-path update or slow-path PDU with no decompressor
  (compression not negotiated) is an error, where the package logged a warning and decoded
  the compressed bytes as plain data; `ActiveStageBuilder::build` returns a `SessionResult`
  and fails when the decompressor of a negotiated compression cannot be built, where the
  package logged the error and went on without one. Bytes past `compressedLength` are
  dropped, as FreeRDP drops them.
- `src/lib.rs`: `BulkDataRefused`, the source of each of these errors, and
  `is_bulk_data_refused`, so that `heimdall-rdp` ends the session with
  `CloseReason::CompressionRefused` and the application connects again without compression
  when that happens within its first seconds (`COMPRESSION_FALLBACK_WINDOW` in
  `crates/heimdall-app/src/rdp_driver.rs`), once.

Why: the server compresses the fast-path updates and the slow-path PDUs with one history.
The package decompressed the fast-path updates only, so a compressed slow-path PDU (a Save
Session Info, a Set Error Info, a slow-path update) was misread, and the history the next
fast-path update refers to missed it. A reactivation also rebuilt the fast-path processor
without its decompressor. The tests `crates/heimdall-rdp/tests/bulk_compression.rs` read a
slow-path PDU, a fast-path update through its history, then a slow-path PDU through the
update's, at each of the four levels and across a reactivation; refuse a `compressedLength`
out of the PDU, an unknown level, data that does not decompress and compressed data without
compression negotiated; and feed 300,000 seeded malformed inputs (5,000,000 with
`--ignored`) to long-lived sessions without a panic.

The release build is what runs, with `panic = "abort"` (one panic ends every session) and
no overflow checks: there integer overflow wraps where the test profile panics, so the
seeded inputs were also fed to a `--release` build (`cargo test -p heimdall-rdp --release
--test bulk_compression -- --include-ignored`): the 300,000 and the 5,000,000 inputs
passed without a panic on Linux (6 s) and on Windows (21 s), 2026-10-17. The
decompressors' arithmetic was read for an overflow the release build would let wrap (`ironrdp-bulk`
0.1.1, crates.io, not vendored, `#![forbid(unsafe_code)]` at `src/lib.rs:52`): every sum
and product on server data is bounded before it is used, so none can overflow on 32 or 64
bits, and each index is checked against the buffer it reads or writes (MPPC
`src/mppc/mod.rs:109-304`: `history_ptr` below 64 KiB, `length_of_match` at most 65,535;
NCRUSH `src/ncrush/mod.rs:306-695`: `copy_offset` at most 65,535 from its tables, the
bit count never negative while two bytes are left, every copy bounded by `history_end`;
XCRUSH `src/xcrush/mod.rs:197-385`: offsets and lengths read as `u16`/`u32` and checked
against the 2,000,000-byte history before any addition). The `wrapping_*` calls there are
deliberate (a byte or bit accumulator). The vendored code here uses checked conversions
(`u16::try_from`) and range checks on `compressedLength`. Nothing needed changing.

Also changed, so that the session log says which compression the server uses (issue #442):

- `src/lib.rs`: `BulkType` (RDP 4 MPPC 8K, RDP 5 MPPC 64K, RDP 6 NCRUSH, RDP 6.1 XCRUSH, read
  from the low nibble of `compressedType`) and `BulkTally`: PDUs read compressed per type,
  PDUs read uncompressed, and the types seen for the first time since the last
  `take_first_seen`. Counts and types only, never a PDU's contents.
- `src/fast_path.rs`, `src/x224/mod.rs`: each fast-path update and each slow-path Data PDU
  is counted where it is decompressed (or found not to need it); `process_with_bulk` takes
  the tally as a third argument, `Processor::bulk_parts_mut` hands out the decompressor and
  the tally together.
- `src/active_stage.rs`: `bulk_tally` and `take_first_seen_bulk_types`;
  `set_fastpath_processor` carries the tally over to the processor built after a
  reactivation.

Why: the decompressor knows the type of each PDU and the package kept it to itself.
`heimdall-rdp` logs, at INFO, the first PDU of each type ("RDP bulk compression in use: RDP
6.1 (XCRUSH)") and, when the session ends, one line of counts. Tests:
`crates/heimdall-rdp/tests/bulk_compression.rs` (first seen once across fast and slow path,
counts, nothing when compression is off, across a reactivation).

Validated against: xrdp MPPC (lab): pending its manual check; Windows: pending owner.

Also changed, for diagnostics only, in `src/image.rs`: `DecodedImage` counts the tiles
`apply_tile` applied or skipped, the pixels they painted and the 64x64 cells they touched
(`PaintStats`, `take_paint_stats`). Nothing there changes how an image is decoded. Heimdall-rs
logs it at debug under `HEIMDALL_LOG_FULLSCREEN=1` to tell a full redraw from one that
leaves out the tiles the server believes unchanged. Remove it with the investigation.

Also changed, in `src/image.rs`: `DecodedImage::touched_cells`, which 64x64 cells a tile
touched, to say which of the new area the server never painted. `DecodedImage::data_mut`, the pixels to write. Heimdall-rs
copies the old image into the one it makes when the server resizes the desktop without a
reactivation (xrdp), because that server sends only the tiles it believes the client lacks.

Remove when: a published `ironrdp-session` crops the decoded rows to the rectangle (or
decodes to the rectangle's width) and decompresses the slow-path PDUs with the fast-path
history, kept across a reactivation. Then delete this directory and its
`[patch.crates-io]` entry, and run the live test against the xrdp container and the bulk
compression tests.

## ironrdp-rdpdr 0.7.0

Source: `https://static.crates.io/crates/ironrdp-rdpdr/ironrdp-rdpdr-0.7.0.crate`,
MIT or Apache-2.0 (its `LICENSE-MIT` and `LICENSE-APACHE` are kept here). `Cargo.lock` of
the package removed; nothing else added.

Changed, in `src/pdu/efs.rs` only:

- `MajorFunction` gains `FlushBuffers`, `Shutdown`, `QuerySecurity`, `SetSecurity` and
  `Unknown`; any value it did not know now reads as `Unknown` instead of an error.
- `ServerDriveIoRequest` gains `Unsupported(DeviceIoRequest)`.
- `ServerDriveIoRequest::decode` tries the original decoding, renamed `decode_known`, and
  returns `Unsupported` with the request's header when it fails: an unhandled major
  function, an information class the crate does not decode.
- `DeviceAnnounceHeader::new_drive` puts the drive's name, its ASCII characters, in
  `PreferredDosName`, where the crate wrote `ignored`.

Why: the crate decodes a drive request inside the channel's `process`, and a decode error
there ends the RDP session. A Windows server sends requests the crate does not decode
(Explorer asks for a file's security descriptor when it shows its properties, an
application flushes a file), so sharing a drive would close the session at the first one.
With the patch the drive backend (`crates/heimdall-rdp/src/drives`) answers them
"not supported" and the session goes on. The test
`drives::tests::a_request_not_understood_is_answered_not_fatal` checks it.

The name: xrdp names a shared drive by its `PreferredDosName` alone, and showed every one
as `ignored` (its chansrv log, 2026-09-27); Windows reads the full name from `DeviceData`,
which the crate already fills. The test `drives::tests::a_drive_is_announced_by_its_name`
checks the encoded bytes.

Remove when: a published `ironrdp-rdpdr` answers the requests it cannot decode rather
than failing, and names a drive in `PreferredDosName`. Then delete this directory and its `[patch.crates-io]` entry, map its
answer in `DriveBackend::answer`, and run the gates.

Checked: `git diff --no-index` against the published package shows only `src/pdu/efs.rs`
(39 lines added, 2 removed); builds for `x86_64-unknown-linux-gnu` and
`x86_64-pc-windows-gnu`.

## two-face 0.4.5 and 0.5.2: acknowledgements

Not a crate and not a patch: the texts of the licences of the syntax definitions and themes
that `two-face` embeds in the executable, kept here so that the release archives carry them.
Both versions are linked, 0.4.5 through iced's highlighter and 0.5.2 by the application.

- `two-face/acknowledgements-0.4.5.md`: two-face 0.4.5,
  `https://github.com/CosmicHorrorDev/two-face`, tag `v0.4.5`.
- `two-face/acknowledgements-0.5.2.md`: two-face 0.5.2+bat-0.26.1,
  `https://codeberg.org/CosmicHarper/two-face`, tag `v0.5.2+bat-0.26.1`.

Both are rebuilt from the crate's own data: `generated/acknowledgements_full.bin` of the
published crate, written as Markdown the way its `Acknowledgements::to_md` does. They are
not byte copies of `generated/acknowledgements_full.md` in the repositories above: the
data holds no entry of a licence the crate marks as asking no acknowledgement (Sublime,
Unlicense, WTFPL). Line ends are LF, as everywhere in this repository.

Update both, and the version in their names, when `two-face` changes in `Cargo.lock`.
