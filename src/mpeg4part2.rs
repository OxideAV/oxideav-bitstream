//! MPEG-4 Part 2 (ISO/IEC 14496-2) start-code level helpers and the
//! head of the Video Object Layer header.
//!
//! What a hardware bridge needs: split an elementary stream into one
//! unit per VOP ([`split_vops`]), split a unit into its configuration
//! headers and its VOP ([`headers_before_first_vop`],
//! [`configuration_headers`]), tell the kind of the VOP
//! ([`vop_coding_type`]), and read what the stream says about itself —
//! profile and level ([`profile_and_level_indication`]) and the Video
//! Object Layer's size, time base, `low_delay` and `interlaced`
//! ([`find_video_object_layer`]). Start code values are those of Table
//! 6-3; the VOL header is §6.2.3, the VOP header §6.2.5.

use crate::BitstreamError;
use crate::bit_reader::BitReader;

/// `video_object_start_code` values: `00` through `1F` (Table 6-3).
pub const START_CODE_VIDEO_OBJECT_LAST: u8 = 0x1F;
/// First `video_object_layer_start_code` value (`20` through `2F`).
pub const START_CODE_VIDEO_OBJECT_LAYER_FIRST: u8 = 0x20;
/// Last `video_object_layer_start_code` value.
pub const START_CODE_VIDEO_OBJECT_LAYER_LAST: u8 = 0x2F;
/// `visual_object_sequence_start_code`.
pub const START_CODE_VISUAL_OBJECT_SEQUENCE: u8 = 0xB0;
/// `visual_object_sequence_end_code`.
pub const START_CODE_VISUAL_OBJECT_SEQUENCE_END: u8 = 0xB1;
/// `user_data_start_code`.
pub const START_CODE_USER_DATA: u8 = 0xB2;
/// `group_of_vop_start_code`.
pub const START_CODE_GROUP_OF_VOP: u8 = 0xB3;
/// `visual_object_start_code`.
pub const START_CODE_VISUAL_OBJECT: u8 = 0xB5;
/// `vop_start_code`.
pub const START_CODE_VOP: u8 = 0xB6;

/// `vop_coding_type` of an intra-coded VOP (§6.3.5, Table 6-24).
pub const VOP_CODING_TYPE_I: u8 = 0;
/// `vop_coding_type` of a predictive-coded VOP.
pub const VOP_CODING_TYPE_P: u8 = 1;
/// `vop_coding_type` of a bidirectionally-predictive-coded VOP.
pub const VOP_CODING_TYPE_B: u8 = 2;
/// `vop_coding_type` of a sprite VOP.
pub const VOP_CODING_TYPE_S: u8 = 3;

/// Iterator over the start codes of a buffer: `(start_code_value,
/// payload_start_index)`. The `00 00 01` prefix is the one MPEG-2 uses,
/// so this is [`crate::mpeg2::start_codes`].
pub use crate::mpeg2::start_codes;

/// `vop_coding_type` of the first VOP in `unit`: the two bits that
/// follow `vop_start_code` (§6.2.5). `None` when the unit holds no VOP
/// or ends at its start code.
pub fn vop_coding_type(unit: &[u8]) -> Option<u8> {
    let (_, at) = start_codes(unit).find(|&(code, _)| code == START_CODE_VOP)?;
    unit.get(at).map(|b| b >> 6)
}

/// `true` when `bytes` holds a `video_object_layer_start_code`: the
/// headers then describe the stream (a prefix made only of a Group of
/// VOP header and user data does not).
pub fn has_video_object_layer(bytes: &[u8]) -> bool {
    start_codes(bytes).any(|(code, _)| {
        (START_CODE_VIDEO_OBJECT_LAYER_FIRST..=START_CODE_VIDEO_OBJECT_LAYER_LAST).contains(&code)
    })
}

/// The part of `unit` that configures the stream: everything before the
/// first `group_of_vop_start_code` or `vop_start_code` (§6.2.1: the
/// Visual Object Sequence, Visual Object and Video Object Layer headers
/// come first). The Group of VOP header carries a time code that
/// differs at every one and is not configuration. Empty when the unit
/// starts with a Group of VOP or a VOP.
pub fn configuration_headers(unit: &[u8]) -> &[u8] {
    match start_codes(unit)
        .find(|&(code, _)| matches!(code, START_CODE_GROUP_OF_VOP | START_CODE_VOP))
    {
        Some((_, at)) => &unit[..at - 4],
        None => unit,
    }
}

/// Split an elementary stream buffer into one unit per VOP
/// (`vop_start_code`, §6.2.5).
///
/// The units cover the buffer without gaps or overlap. Each VOP takes
/// the headers that precede it: after a VOP, the first Visual Object
/// Sequence, Visual Object, Video Object, Video Object Layer or Group
/// of VOP start code opens the unit of the *next* VOP (§6.2.1: they
/// come before the VOPs they apply to), and user data rides with the
/// header it follows. Everything before the first VOP belongs to the
/// first unit; a `visual_object_sequence_end_code` stays with the VOP
/// it follows. A buffer without a VOP start code is one unit; an empty
/// buffer is none.
///
/// One pass over the buffer, no copy.
pub fn split_vops(buf: &[u8]) -> Vec<&[u8]> {
    crate::mpeg2::split_units(
        buf,
        |code| code == START_CODE_VOP,
        |code| {
            matches!(
                code,
                START_CODE_VISUAL_OBJECT_SEQUENCE
                    | START_CODE_VISUAL_OBJECT
                    | START_CODE_GROUP_OF_VOP
                    | 0..=START_CODE_VIDEO_OBJECT_LAYER_LAST
            )
        },
    )
}

/// Everything in `buf` before its first `vop_start_code`: the Visual
/// Object Sequence / Visual Object / Video Object / Video Object Layer
/// headers of a stream's first unit, with any Group of VOP header and
/// user data that follow them (see [`configuration_headers`] to stop
/// at the Group of VOP). `None` when the buffer holds no VOP or starts
/// with one — there are then no headers to take.
pub fn headers_before_first_vop(buf: &[u8]) -> Option<&[u8]> {
    let (_, at) = start_codes(buf).find(|&(code, _)| code == START_CODE_VOP)?;
    (at > 4).then(|| &buf[..at - 4])
}

/// `profile_and_level_indication` (§6.2.2, Table G.1): the byte after
/// the first `visual_object_sequence_start_code` in `bytes`. `None`
/// when there is no Visual Object Sequence header or it ends at its
/// start code.
pub fn profile_and_level_indication(bytes: &[u8]) -> Option<u8> {
    let (_, at) =
        start_codes(bytes).find(|&(code, _)| code == START_CODE_VISUAL_OBJECT_SEQUENCE)?;
    bytes.get(at).copied()
}

/// `video_object_layer_shape` of a rectangular layer (Table 6-16).
pub const VOL_SHAPE_RECTANGULAR: u8 = 0;
/// `video_object_layer_shape`: binary.
pub const VOL_SHAPE_BINARY: u8 = 1;
/// `video_object_layer_shape`: binary only.
pub const VOL_SHAPE_BINARY_ONLY: u8 = 2;
/// `video_object_layer_shape`: grayscale.
pub const VOL_SHAPE_GRAYSCALE: u8 = 3;
/// `aspect_ratio_info` of an explicit `par_width` : `par_height`
/// (Table 6-14).
pub const ASPECT_RATIO_EXTENDED_PAR: u8 = 15;
/// `video_object_type_indication` of the Fine Granularity Scalable
/// object type (Table 6-11), whose layer header has another syntax.
pub const VIDEO_OBJECT_TYPE_FINE_GRANULARITY_SCALABLE: u8 = 0x12;

/// The head of `VideoObjectLayer()` (§6.2.3): from
/// `random_accessible_vol` through `obmc_disable`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct Mpeg4VideoObjectLayer {
    /// The start code value, `0x20..=0x2F`: its low four bits are the
    /// `video_object_layer_id`.
    pub start_code: u8,
    pub random_accessible_vol: bool,
    /// Table 6-11.
    pub video_object_type_indication: u8,
    /// `video_object_layer_verid`; `None` when
    /// `is_object_layer_identifier` is 0.
    pub video_object_layer_verid: Option<u8>,
    /// `video_object_layer_priority` (with the verid).
    pub video_object_layer_priority: Option<u8>,
    /// Table 6-14.
    pub aspect_ratio_info: u8,
    /// `(par_width, par_height)` when `aspect_ratio_info` is
    /// [`ASPECT_RATIO_EXTENDED_PAR`].
    pub par: Option<(u8, u8)>,
    /// `chroma_format` (Table 6-15: `01` is 4:2:0); `None` without
    /// `vol_control_parameters`.
    pub chroma_format: Option<u8>,
    /// `low_delay` — 1: the layer holds no B-VOPs; `None` without
    /// `vol_control_parameters`.
    pub low_delay: Option<bool>,
    /// `vbv_parameters`: the bit rate, buffer size and occupancy
    /// follow (passed over).
    pub vbv_parameters: bool,
    /// Table 6-16.
    pub video_object_layer_shape: u8,
    /// Ticks per second; never 0.
    pub vop_time_increment_resolution: u16,
    /// `fixed_vop_time_increment`: ticks between VOPs; `None` when
    /// `fixed_vop_rate` is 0.
    pub fixed_vop_time_increment: Option<u16>,
    /// `video_object_layer_width` in luminance samples; 0 for a layer
    /// that is not rectangular (the VOPs carry their own size).
    pub width: u16,
    /// `video_object_layer_height`; 0 like the width.
    pub height: u16,
    /// `interlaced`; false for a binary-only layer, which has none.
    pub interlaced: bool,
    /// `obmc_disable`; false for a binary-only layer.
    pub obmc_disable: bool,
}

impl Mpeg4VideoObjectLayer {
    /// A rectangular layer of `width` x `height` with a time base of
    /// `vop_time_increment_resolution` ticks per second; every other
    /// field at its default.
    pub fn new(width: u16, height: u16, vop_time_increment_resolution: u16) -> Self {
        Mpeg4VideoObjectLayer {
            start_code: START_CODE_VIDEO_OBJECT_LAYER_FIRST,
            width,
            height,
            vop_time_increment_resolution,
            ..Self::default()
        }
    }

    /// Bits of `vop_time_increment` in every VOP header of the layer,
    /// and of `fixed_vop_time_increment`: the fewest that hold
    /// `0..vop_time_increment_resolution` (§6.3.3), at least one.
    pub fn vop_time_increment_bits(&self) -> u32 {
        let largest = u32::from(self.vop_time_increment_resolution).saturating_sub(1);
        (32 - largest.leading_zeros()).max(1)
    }

    /// The layer may hold B-VOPs, whose display order differs from
    /// their decoding order: `low_delay` is 0 or absent. (§6.3.3: when
    /// absent it defaults to 0 for the object types that have B-VOPs.)
    pub fn may_have_b_vops(&self) -> bool {
        self.low_delay != Some(true)
    }
}

/// Parse the head of a Video Object Layer header. `start_code` is the
/// start code value (`0x20..=0x2F`) and `payload` what follows it, as
/// [`start_codes`] hands them out.
///
/// Reads through `obmc_disable` and no further (sprites, quantization
/// matrices and the tool flags follow). Marker bits are checked. A
/// Fine Granularity Scalable layer, whose header has another syntax,
/// is [`BitstreamError::Unsupported`]; so the Studio profile's
/// `StudioVideoObjectLayer()` cannot be told apart here — look at
/// [`profile_and_level_indication`] (`0xE1..=0xE8`) first.
pub fn parse_video_object_layer(
    start_code: u8,
    payload: &[u8],
) -> Result<Mpeg4VideoObjectLayer, BitstreamError> {
    if !(START_CODE_VIDEO_OBJECT_LAYER_FIRST..=START_CODE_VIDEO_OBJECT_LAYER_LAST)
        .contains(&start_code)
    {
        return Err(BitstreamError::invalid(format!(
            "start code {start_code:#04x} is not a video_object_layer_start_code"
        )));
    }
    // The head is at most 22 bytes; a start code ends it sooner.
    let payload = &payload[..payload.len().min(32)];
    let mut r = BitReader::new(payload);
    match vol_head(&mut r, start_code) {
        Err(BitstreamError::InvalidData(_)) | Ok(_) if r.bit_pos() > r.total_bits() => Err(
            BitstreamError::unexpected_end("video object layer header cut short"),
        ),
        result => result,
    }
}

fn vol_head(
    r: &mut BitReader<'_>,
    start_code: u8,
) -> Result<Mpeg4VideoObjectLayer, BitstreamError> {
    let marker = |r: &mut BitReader<'_>| {
        if r.u(1) == 1 {
            Ok(())
        } else {
            Err(BitstreamError::invalid(
                "video object layer header: marker_bit is 0",
            ))
        }
    };
    let mut vol = Mpeg4VideoObjectLayer {
        start_code,
        random_accessible_vol: r.u(1) != 0,
        video_object_type_indication: r.u(8) as u8,
        ..Mpeg4VideoObjectLayer::default()
    };
    if vol.video_object_type_indication == VIDEO_OBJECT_TYPE_FINE_GRANULARITY_SCALABLE {
        return Err(BitstreamError::unsupported(
            "Fine Granularity Scalable video object layer",
        ));
    }
    if r.u(1) != 0 {
        vol.video_object_layer_verid = Some(r.u(4) as u8);
        vol.video_object_layer_priority = Some(r.u(3) as u8);
    }
    vol.aspect_ratio_info = r.u(4) as u8;
    if vol.aspect_ratio_info == ASPECT_RATIO_EXTENDED_PAR {
        vol.par = Some((r.u(8) as u8, r.u(8) as u8));
    }
    if r.u(1) != 0 {
        vol.chroma_format = Some(r.u(2) as u8);
        vol.low_delay = Some(r.u(1) != 0);
        vol.vbv_parameters = r.u(1) != 0;
        if vol.vbv_parameters {
            // first_half_bit_rate, latter_half_bit_rate,
            // first_half_vbv_buffer_size, then latter_half_vbv_buffer_size
            // with first_half_vbv_occupancy, latter_half_vbv_occupancy:
            // each run ends in a marker bit.
            for bits in [15, 15, 15, 3 + 11, 15] {
                r.skip(bits);
                marker(r)?;
            }
        }
    }
    vol.video_object_layer_shape = r.u(2) as u8;
    if vol.video_object_layer_shape == VOL_SHAPE_GRAYSCALE
        && vol.video_object_layer_verid.is_some_and(|v| v != 1)
    {
        r.skip(4); // video_object_layer_shape_extension
    }
    marker(r)?;
    vol.vop_time_increment_resolution = r.u(16) as u16;
    if vol.vop_time_increment_resolution == 0 {
        return Err(BitstreamError::invalid(
            "vop_time_increment_resolution is 0",
        ));
    }
    marker(r)?;
    if r.u(1) != 0 {
        vol.fixed_vop_time_increment = Some(r.u(vol.vop_time_increment_bits()) as u16);
    }
    if vol.video_object_layer_shape != VOL_SHAPE_BINARY_ONLY {
        if vol.video_object_layer_shape == VOL_SHAPE_RECTANGULAR {
            marker(r)?;
            vol.width = r.u(13) as u16;
            marker(r)?;
            vol.height = r.u(13) as u16;
            marker(r)?;
        }
        vol.interlaced = r.u(1) != 0;
        vol.obmc_disable = r.u(1) != 0;
    }
    Ok(vol)
}

/// The first Video Object Layer header in `bytes` (an elementary
/// stream unit, or the configuration of an `esds` box): `Ok(None)`
/// when there is no `video_object_layer_start_code` before the first
/// VOP, an error when the header is malformed or cut short.
pub fn find_video_object_layer(
    bytes: &[u8],
) -> Result<Option<Mpeg4VideoObjectLayer>, BitstreamError> {
    for (code, at) in start_codes(bytes) {
        match code {
            START_CODE_VIDEO_OBJECT_LAYER_FIRST..=START_CODE_VIDEO_OBJECT_LAYER_LAST => {
                // Up to the next start code: the header's own bytes.
                let end = start_codes(&bytes[at..])
                    .next()
                    .map_or(bytes.len(), |(_, next)| at + next - 4);
                return parse_video_object_layer(code, &bytes[at..end]).map(Some);
            }
            START_CODE_VOP => break,
            _ => {}
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEADERS: &[u8] = &[
        0, 0, 1, 0xB0, 1, 0, 0, 1, 0xB5, 9, 0, 0, 1, 0, 0, 0, 1, 0x20, 0xC4,
    ];
    const GOV: &[u8] = &[0, 0, 1, 0xB3, 0x00, 0x10, 0x07];

    fn vop(coding_type: u8) -> Vec<u8> {
        vec![0, 0, 1, 0xB6, coding_type << 6 | 0x15, 0xAA]
    }

    #[test]
    fn vop_kinds() {
        for t in 0..4 {
            let unit = [HEADERS, GOV, &vop(t)].concat();
            assert_eq!(vop_coding_type(&unit), Some(t));
        }
        assert_eq!(vop_coding_type(HEADERS), None);
        assert_eq!(vop_coding_type(&[0, 0, 1, 0xB6]), None);
        assert_eq!(vop_coding_type(&[]), None);
    }

    #[test]
    fn configuration_ends_at_the_group_of_vop() {
        let unit = [HEADERS, GOV, &vop(0)].concat();
        assert_eq!(configuration_headers(&unit), HEADERS);
        let unit = [HEADERS, &vop(1)].concat();
        assert_eq!(configuration_headers(&unit), HEADERS);
        assert_eq!(configuration_headers(HEADERS), HEADERS);
        assert!(configuration_headers(&[GOV, &vop(0)].concat()).is_empty());
        assert!(has_video_object_layer(HEADERS));
        assert!(!has_video_object_layer(GOV));
        assert!(!has_video_object_layer(&vop(0)));
    }

    #[test]
    fn vops_split_with_their_headers() {
        let user: &[u8] = &[0, 0, 1, 0xB2, b'x'];
        let end: &[u8] = &[0, 0, 1, 0xB1];
        let first = [HEADERS, user, GOV, &vop(0)].concat();
        let second = vop(1);
        let third = [GOV, user, &vop(2), end].concat();
        let fourth = [HEADERS, &vop(0)].concat();
        let stream = [&first[..], &second, &third, &fourth].concat();
        assert_eq!(split_vops(&stream), [&first[..], &second, &third, &fourth]);
        assert!(split_vops(&[]).is_empty());
        assert_eq!(split_vops(HEADERS), [HEADERS]);
        // A slice-like or reserved start code is neither VOP nor header.
        let other = [
            &vop(1)[..],
            &[0, 0, 1, 0xB7, 1],
            &[0, 0, 1, 0xC3, 2],
            &vop(1),
        ]
        .concat();
        assert_eq!(split_vops(&other).len(), 2);
        assert_eq!(split_vops(&other).concat(), other);

        assert_eq!(
            headers_before_first_vop(&first),
            Some(&first[..first.len() - 6])
        );
        assert_eq!(headers_before_first_vop(&second), None);
        assert_eq!(headers_before_first_vop(HEADERS), None);
        assert_eq!(headers_before_first_vop(&[]), None);
        let junk = [&[9u8][..], &vop(0)].concat();
        assert_eq!(headers_before_first_vop(&junk), Some(&[9u8][..]));

        assert_eq!(profile_and_level_indication(&first), Some(1));
        assert_eq!(profile_and_level_indication(GOV), None);
        assert_eq!(profile_and_level_indication(&[0, 0, 1, 0xB0]), None);
    }

    /// The fields of a layer header, written as §6.2.3 lays them out.
    fn vol_bytes(v: &Mpeg4VideoObjectLayer) -> Vec<u8> {
        use crate::bit_writer::BitWriter;
        let mut w = BitWriter::new();
        w.write_bits(v.random_accessible_vol.into(), 1);
        w.write_bits(v.video_object_type_indication.into(), 8);
        w.write_bits(v.video_object_layer_verid.is_some().into(), 1);
        if let Some(verid) = v.video_object_layer_verid {
            w.write_bits(verid.into(), 4);
            w.write_bits(v.video_object_layer_priority.unwrap_or(1).into(), 3);
        }
        w.write_bits(v.aspect_ratio_info.into(), 4);
        if let Some((pw, ph)) = v.par {
            w.write_bits(pw.into(), 8);
            w.write_bits(ph.into(), 8);
        }
        w.write_bits(v.chroma_format.is_some().into(), 1);
        if let Some(chroma) = v.chroma_format {
            w.write_bits(chroma.into(), 2);
            w.write_bits(v.low_delay.unwrap_or(false).into(), 1);
            w.write_bits(v.vbv_parameters.into(), 1);
            if v.vbv_parameters {
                for bits in [15, 15, 15, 14, 15] {
                    w.write_bits(0x2AAA & ((1 << bits) - 1), bits);
                    w.write_bits(1, 1);
                }
            }
        }
        w.write_bits(v.video_object_layer_shape.into(), 2);
        if v.video_object_layer_shape == VOL_SHAPE_GRAYSCALE
            && v.video_object_layer_verid.is_some_and(|x| x != 1)
        {
            w.write_bits(0b1010, 4);
        }
        w.write_bits(1, 1);
        w.write_bits(v.vop_time_increment_resolution.into(), 16);
        w.write_bits(1, 1);
        w.write_bits(v.fixed_vop_time_increment.is_some().into(), 1);
        if let Some(inc) = v.fixed_vop_time_increment {
            w.write_bits(inc.into(), v.vop_time_increment_bits());
        }
        if v.video_object_layer_shape != VOL_SHAPE_BINARY_ONLY {
            if v.video_object_layer_shape == VOL_SHAPE_RECTANGULAR {
                w.write_bits(1, 1);
                w.write_bits(v.width.into(), 13);
                w.write_bits(1, 1);
                w.write_bits(v.height.into(), 13);
                w.write_bits(1, 1);
            }
            w.write_bits(v.interlaced.into(), 1);
            w.write_bits(v.obmc_disable.into(), 1);
        }
        w.finish()
    }

    fn layers() -> Vec<Mpeg4VideoObjectLayer> {
        let plain = Mpeg4VideoObjectLayer::new(720, 576, 25);
        let full = Mpeg4VideoObjectLayer {
            start_code: 0x2F,
            random_accessible_vol: true,
            video_object_type_indication: 17,
            video_object_layer_verid: Some(5),
            video_object_layer_priority: Some(1),
            aspect_ratio_info: ASPECT_RATIO_EXTENDED_PAR,
            par: Some((16, 11)),
            chroma_format: Some(1),
            low_delay: Some(true),
            vbv_parameters: true,
            fixed_vop_time_increment: Some(1001),
            interlaced: true,
            obmc_disable: true,
            ..Mpeg4VideoObjectLayer::new(8191, 8191, 30000)
        };
        let grayscale = Mpeg4VideoObjectLayer {
            video_object_layer_verid: Some(2),
            video_object_layer_priority: Some(1),
            aspect_ratio_info: 1,
            video_object_layer_shape: VOL_SHAPE_GRAYSCALE,
            chroma_format: Some(1),
            low_delay: Some(false),
            ..Mpeg4VideoObjectLayer::new(0, 0, 1)
        };
        let binary_only = Mpeg4VideoObjectLayer {
            aspect_ratio_info: 2,
            video_object_layer_shape: VOL_SHAPE_BINARY_ONLY,
            fixed_vop_time_increment: Some(0),
            ..Mpeg4VideoObjectLayer::new(0, 0, 65535)
        };
        vec![plain, full, grayscale, binary_only]
    }

    #[test]
    fn video_object_layer_head_round_trips() {
        for want in layers() {
            let bytes = vol_bytes(&want);
            let got = parse_video_object_layer(want.start_code, &bytes).unwrap();
            assert_eq!(got, want);
            // The same header inside a unit, tool flags and a VOP after it.
            let unit = [
                HEADERS[..14].to_vec(),
                vec![0, 0, 1, want.start_code],
                bytes.clone(),
                vec![0xFF, 0xEE],
                vop(0),
            ]
            .concat();
            assert_eq!(find_video_object_layer(&unit), Ok(Some(want)));
            // Every truncation is an unexpected end, never a panic or
            // a header made of the zeros past the end.
            for cut in 0..bytes.len().saturating_sub(1) {
                assert!(
                    matches!(
                        parse_video_object_layer(want.start_code, &bytes[..cut]),
                        Err(BitstreamError::UnexpectedEnd(_))
                    ),
                    "cut {cut} of {want:?}"
                );
            }
        }
        assert_eq!(layers()[0].vop_time_increment_bits(), 5);
        assert_eq!(layers()[1].vop_time_increment_bits(), 15);
        assert_eq!(layers()[2].vop_time_increment_bits(), 1);
        assert_eq!(layers()[3].vop_time_increment_bits(), 16);
        assert!(layers()[0].may_have_b_vops() && layers()[2].may_have_b_vops());
        assert!(!layers()[1].may_have_b_vops());
    }

    #[test]
    fn video_object_layer_refusals() {
        let good = vol_bytes(&layers()[0]);
        assert!(parse_video_object_layer(0x1F, &good).is_err());
        assert!(parse_video_object_layer(0x30, &good).is_err());
        // Each marker bit cleared in turn (plain layer: bits 16, 33,
        // 35, 49, 63 after the 16 leading bits of flags).
        let mut seen = 0;
        for bit in 0..good.len() * 8 {
            let mut bad = good.clone();
            bad[bit / 8] ^= 0x80 >> (bit % 8);
            if matches!(
                parse_video_object_layer(0x20, &bad),
                Err(BitstreamError::InvalidData(_))
            ) {
                seen += 1;
            }
        }
        assert!(seen >= 5, "{seen} single-bit errors refused");
        // A resolution of 0 is forbidden.
        let zero = vol_bytes(&Mpeg4VideoObjectLayer::new(16, 16, 0));
        assert!(matches!(
            parse_video_object_layer(0x20, &zero),
            Err(BitstreamError::InvalidData(_))
        ));
        let fgs = vol_bytes(&Mpeg4VideoObjectLayer {
            video_object_type_indication: VIDEO_OBJECT_TYPE_FINE_GRANULARITY_SCALABLE,
            ..Mpeg4VideoObjectLayer::new(16, 16, 25)
        });
        assert!(matches!(
            parse_video_object_layer(0x20, &fgs),
            Err(BitstreamError::Unsupported(_))
        ));
        // No layer before the VOP, or none at all.
        assert_eq!(
            find_video_object_layer(&[GOV, &vop(0), HEADERS].concat()),
            Ok(None)
        );
        assert_eq!(find_video_object_layer(&[]), Ok(None));
        // HEADERS ends one byte into its layer header.
        assert!(matches!(
            find_video_object_layer(HEADERS),
            Err(BitstreamError::UnexpectedEnd(_))
        ));
        // Arbitrary bytes after a layer start code.
        let mut seed = 0xC0FF_EE11u32;
        for _ in 0..5000 {
            let mut unit = vec![0, 0, 1, 0x20];
            for _ in 0..(seed % 30) {
                seed ^= seed << 13;
                seed ^= seed >> 17;
                seed ^= seed << 5;
                unit.push(seed as u8);
            }
            seed = seed.wrapping_mul(0x9E37_79B9).wrapping_add(1);
            if let Ok(Some(vol)) = find_video_object_layer(&unit) {
                assert!(vol.vop_time_increment_resolution != 0);
                assert!(vol.width < 8192 && vol.height < 8192);
            }
        }
    }
}
