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

//! A bitmap update whose rectangle lies beyond the image: a server that resizes the desktop
//! without a reactivation (xrdp) draws there, and the session learns the new size from the
//! rectangle. The patched `ironrdp-session` (`vendor/PATCHES.md`) reports the declared
//! rectangle as a graphics update, as the published 0.11 did.

use ironrdp::graphics::image_processing::PixelFormat;
use ironrdp::pdu::Action;
use ironrdp::pdu::bitmap::{BitmapData, BitmapUpdateData, Compression};
use ironrdp::pdu::geometry::InclusiveRectangle;
use ironrdp::session::image::DecodedImage;
use ironrdp::session::{ActiveStage, ActiveStageBuilder, ActiveStageOutput};
use ironrdp::svc::StaticChannelSet;

const USER_CHANNEL: u16 = 1007;
const IO_CHANNEL: u16 = 1003;
const SHARE_ID: u32 = 0x0001_03ea;
/// The size of the picture the session was told of.
const IMAGE_SIDE: u16 = 64;
/// `updateHeader` of a fast-path bitmap update: `FASTPATH_UPDATETYPE_BITMAP`, not
/// fragmented, not compressed.
const BITMAP_UPDATE: u8 = 0x01;
/// Bytes of a fast-path frame before its data: the header, its length and the update's
/// `updateHeader` and `size`.
const FRAME_PREFIX: usize = 5;
/// Bits per pixel of the rectangle sent, and the side of it.
const BITS_PER_PIXEL: u16 = 16;
const SIDE: u16 = 2;

fn stage() -> ActiveStage {
    ActiveStageBuilder {
        static_channels: StaticChannelSet::new(),
        user_channel_id: USER_CHANNEL,
        io_channel_id: IO_CHANNEL,
        message_channel_id: None,
        share_id: SHARE_ID,
        compression_type: None,
        enable_server_pointer: true,
        pointer_software_rendering: true,
    }
    .build()
}

/// A fast-path bitmap update drawing one `SIDE` x `SIDE` rectangle at `rectangle`.
fn bitmap_update(rectangle: InclusiveRectangle) -> Vec<u8> {
    let pixels = vec![0_u8; usize::from(SIDE) * usize::from(SIDE) * 2];
    let data = ironrdp_core::encode_vec(&BitmapUpdateData {
        rectangles: vec![BitmapData {
            rectangle,
            width: SIDE,
            height: SIDE,
            bits_per_pixel: BITS_PER_PIXEL,
            compression_flags: Compression::empty(),
            compressed_data_header: None,
            bitmap_data: &pixels,
        }],
    })
    .expect("encoded");
    let size = u16::try_from(data.len()).expect("small");
    let length = u8::try_from(FRAME_PREFIX + data.len()).expect("under 128: one length byte");
    let mut frame = vec![0, length, BITMAP_UPDATE];
    frame.extend_from_slice(&size.to_le_bytes());
    frame.extend_from_slice(&data);
    frame
}

fn regions(outputs: &[ActiveStageOutput]) -> Vec<InclusiveRectangle> {
    outputs
        .iter()
        .filter_map(|output| match output {
            ActiveStageOutput::GraphicsUpdate(region) => Some(region.clone()),
            _ => None,
        })
        .collect()
}

#[test]
fn a_bitmap_rectangle_beyond_the_image_is_still_reported_as_the_region_it_declares() {
    let mut stage = stage();
    let mut image = DecodedImage::new(PixelFormat::RgbA32, IMAGE_SIDE, IMAGE_SIDE);
    let beyond = InclusiveRectangle {
        left: IMAGE_SIDE + 10,
        top: IMAGE_SIDE + 20,
        right: IMAGE_SIDE + 10 + SIDE - 1,
        bottom: IMAGE_SIDE + 20 + SIDE - 1,
    };
    let outputs = stage
        .process(
            &mut image,
            Action::FastPath,
            &bitmap_update(beyond.clone()),
            None,
        )
        .expect("not fatal");
    assert_eq!(regions(&outputs), vec![beyond]);
}

#[test]
fn a_malformed_bitmap_rectangle_is_not_reported() {
    let mut stage = stage();
    let mut image = DecodedImage::new(PixelFormat::RgbA32, IMAGE_SIDE, IMAGE_SIDE);
    // Right of the left edge: no region at all.
    let reversed = InclusiveRectangle {
        left: IMAGE_SIDE + 10,
        top: 0,
        right: 3,
        bottom: 3,
    };
    let outputs = stage
        .process(&mut image, Action::FastPath, &bitmap_update(reversed), None)
        .expect("not fatal");
    assert!(regions(&outputs).is_empty(), "{outputs:?}");
}
