//! The helpers a hardware bridge calls around its decode session —
//! colour signal, reorder depth, recovery points, parameter-set
//! bookkeeping, configuration records, MPEG-2 picture kinds — on small
//! streams from reference encoders run as black-box CLI tools
//! (`tests/fixtures/bridge/`). The expected values are what `ffprobe
//! -show_streams -show_frames` reports for the same files.

use oxideav_bitstream::h264::avcc::AvcDecoderConfigurationRecord;
use oxideav_bitstream::hevc::hvcc::HevcDecoderConfigurationRecord;
use oxideav_bitstream::mpeg2::{
    self, EXTENSION_ID_SEQUENCE, Mpeg2Picture, PICTURE_STRUCTURE_BOTTOM_FIELD,
    PICTURE_STRUCTURE_FRAME, PICTURE_STRUCTURE_TOP_FIELD, START_CODE_EXTENSION, START_CODE_PICTURE,
};
use oxideav_bitstream::nal::{Filed, NalCodec, ParameterSetKind, ParameterSetStore};
use oxideav_bitstream::{h264, hevc};

/// x264, 64x64, 10 frames, open GOP of 4 with two B-frames, BT.2020 /
/// PQ / BT.2020 NCL full range.
const H264: &[u8] = include_bytes!("fixtures/bridge/h264_bt2020_pq_open_gop.h264");
/// x265, 64x64 10-bit, 3 frames, BT.2020 / HLG / BT.2020 NCL limited.
const HEVC: &[u8] = include_bytes!("fixtures/bridge/hevc_bt2020_hlg.h265");
/// MPEG-2, 64x64, 8 interlaced top-field-first frames, two B-frames.
const MPEG2: &[u8] = include_bytes!("fixtures/bridge/mpeg2_interlaced_tff.m2v");

#[test]
fn h264_colour_reorder_depth_and_recovery_points() {
    let nals = h264::split_annex_b(H264);
    let sps_nal = nals.iter().find(|n| n[0] & 0x1F == 7).unwrap();
    let sps = h264::parse_sps_nal(sps_nal).unwrap();
    // ffprobe: color_primaries=bt2020 color_transfer=smpte2084
    // color_space=bt2020nc color_range=pc.
    let vui = sps.vui.as_ref().unwrap();
    assert_eq!(vui.colour_description(), Some((9, 16, 9, true)));
    // ffprobe: has_b_frames=2, level=10.
    assert_eq!(sps.max_num_reorder_frames(), (2, true));
    assert_eq!(sps.level_idc, 10);
    // Level 1: 396 macroblocks of DPB over a 4x4 macroblock frame.
    assert_eq!(sps.max_dpb_frames(), Some(16));
    assert!(sps.frame_mbs_only_flag);

    // ffprobe -show_frames: key frames at pictures 0, 4 and 8. The
    // first is an IDR picture; the open-GOP ones are I pictures behind
    // a recovery point SEI message.
    let mut starts = Vec::new();
    let (mut picture, mut recovery) = (0, false);
    for nal in &nals {
        match nal[0] & 0x1F {
            6 => recovery |= h264::sei::has_recovery_point(nal),
            t @ (1 | 5) => {
                if t == 5 || recovery {
                    starts.push((picture, t));
                }
                picture += 1;
                recovery = false;
            }
            _ => {}
        }
    }
    assert_eq!(picture, 10);
    assert_eq!(starts, [(0, 5), (4, 1), (8, 1)]);
    // The typed decoder agrees on every SEI unit.
    for nal in nals.iter().filter(|n| n[0] & 0x1F == 6) {
        let typed = h264::sei::parse_sei_nal(nal)
            .unwrap()
            .iter()
            .any(|m| m.payload_type == h264::sei::SEI_TYPE_RECOVERY_POINT);
        assert_eq!(h264::sei::has_recovery_point(nal), typed);
    }
    // Not SEI units.
    assert!(!h264::sei::has_recovery_point(sps_nal));
    assert!(!h264::sei::has_recovery_point(&[]));
}

#[test]
fn h264_level_table_and_inferred_reorder_depth() {
    let nals = h264::split_annex_b(H264);
    let mut sps = h264::parse_sps_nal(nals.iter().find(|n| n[0] & 0x1F == 7).unwrap()).unwrap();
    sps.vui = None;
    // 1920x1088 at level 4: 32 768 / 8 160 = 4 frames.
    sps.pic_width_in_mbs_minus1 = 119;
    sps.pic_height_in_map_units_minus1 = 67;
    sps.level_idc = 40;
    assert_eq!(sps.max_dpb_frames(), Some(4));
    assert_eq!(sps.max_num_reorder_frames(), (4, false));
    // Level 1b: level_idc 11 with constraint_set3_flag, or 9.
    sps.level_idc = 11;
    sps.profile_idc = 66;
    sps.constraint_set_flags = 0x10;
    sps.pic_width_in_mbs_minus1 = 10;
    sps.pic_height_in_map_units_minus1 = 8;
    assert_eq!(sps.max_dpb_frames(), Some(4)); // 396 / 99
    sps.constraint_set_flags = 0;
    assert_eq!(sps.max_dpb_frames(), Some(9)); // 900 / 99
    // An intra profile: nothing to reorder.
    sps.profile_idc = 100;
    sps.constraint_set_flags = 0x10;
    assert_eq!(sps.max_num_reorder_frames(), (0, true));
    // A level the table does not list.
    sps.constraint_set_flags = 0;
    sps.level_idc = 99;
    assert_eq!(sps.max_dpb_frames(), None);
    assert_eq!(sps.max_num_reorder_frames(), (16, false));
}

#[test]
fn hevc_colour_and_parameter_set_store() {
    let nals = hevc::split_annex_b(HEVC);
    let mut store = ParameterSetStore::new(NalCodec::Hevc);
    for nal in &nals {
        let filed = store.file(nal).unwrap();
        let is_set = NalCodec::Hevc
            .nal_unit_type(nal)
            .is_some_and(|t| NalCodec::Hevc.parameter_set_kind(t).is_some());
        assert_eq!(matches!(filed, Filed::Added(_)), is_set);
    }
    assert!(store.is_complete());
    assert_eq!(ParameterSetKind::ALL.map(|k| store.len(k)), [1, 1, 1]);
    // Sending them again changes nothing.
    for nal in &nals {
        assert!(!store.file(nal).unwrap().changed());
    }
    // The ids the store filed under are the ones the full parsers read.
    let sps = hevc::parse_sps_nal(store.get(ParameterSetKind::Sps, 0).unwrap()).unwrap();
    let pps = hevc::parse_pps_nal(store.get(ParameterSetKind::Pps, 0).unwrap()).unwrap();
    assert_eq!(
        (sps.sps_seq_parameter_set_id, pps.pps_pic_parameter_set_id),
        (0, 0)
    );
    // ffprobe: bt2020 / arib-std-b67 / bt2020nc, color_range=tv.
    assert_eq!(
        sps.vui.as_ref().unwrap().colour_description(),
        Some((9, 18, 9, false))
    );
    // ffprobe: has_b_frames=2.
    assert_eq!(sps.sps_max_num_reorder_pics, 2);
    assert!(!nals.iter().any(|n| hevc::sei::has_recovery_point(n)));
    // A hand-made prefix SEI unit with one.
    assert!(hevc::sei::has_recovery_point(&[
        39 << 1,
        1,
        6,
        1,
        0xC0,
        0x80
    ]));
    assert!(!hevc::sei::has_recovery_point(&[
        40 << 1,
        1,
        6,
        1,
        0xC0,
        0x80
    ]));
}

/// The records a muxer would write for the two streams, parsed back.
#[test]
fn configuration_records_hold_the_streams_parameter_sets() {
    let nals = h264::split_annex_b(H264);
    let sps = nals.iter().find(|n| n[0] & 0x1F == 7).unwrap();
    let pps = nals.iter().find(|n| n[0] & 0x1F == 8).unwrap();
    let mut avcc = vec![1, sps[1], sps[2], sps[3], 0xFF, 0xE1];
    avcc.extend((sps.len() as u16).to_be_bytes());
    avcc.extend_from_slice(sps);
    avcc.push(1);
    avcc.extend((pps.len() as u16).to_be_bytes());
    avcc.extend_from_slice(pps);
    let rec = AvcDecoderConfigurationRecord::parse(&avcc).unwrap();
    assert_eq!(rec.length_size(), 4);
    let mut store = ParameterSetStore::new(NalCodec::H264);
    for nal in rec
        .sequence_parameter_sets()
        .chain(rec.picture_parameter_sets())
    {
        assert!(store.file(nal).unwrap().changed());
    }
    assert!(store.is_complete());
    assert_eq!(store.get(ParameterSetKind::Sps, 0), Some(&sps[..]));

    let nals = hevc::split_annex_b(HEVC);
    let mut hvcc = vec![1; 22];
    hvcc[21] = 0xFC | 3;
    hvcc.push(3);
    for t in [32u8, 33, 34] {
        let nal = nals.iter().find(|n| (n[0] >> 1) & 0x3F == t).unwrap();
        hvcc.extend([0x80 | t, 0, 1]);
        hvcc.extend((nal.len() as u16).to_be_bytes());
        hvcc.extend_from_slice(nal);
    }
    let rec = HevcDecoderConfigurationRecord::parse(&hvcc).unwrap();
    assert_eq!((rec.length_size(), rec.num_of_arrays), (4, 3));
    let mut store = ParameterSetStore::new(NalCodec::Hevc);
    for unit in rec.nal_units() {
        assert!(unit.array_completeness);
        assert!(store.file(unit.nal).unwrap().changed());
    }
    assert_eq!(ParameterSetKind::ALL.map(|k| store.len(k)), [1, 1, 1]);
}

/// Split an MPEG-2 elementary stream into picture units: each starts
/// at the headers that precede a `picture_start_code`.
fn mpeg2_units(es: &[u8]) -> Vec<&[u8]> {
    let codes = mpeg2::find_start_codes(es);
    let mut starts = Vec::new();
    let mut unit_start = None;
    for &(code, at) in &codes {
        match code {
            0x01..=0xAF => unit_start = None,
            0xB7 => {}
            _ => {
                let start = *unit_start.get_or_insert(at - 4);
                if code == START_CODE_PICTURE {
                    starts.push(start);
                }
            }
        }
    }
    starts
        .iter()
        .enumerate()
        .map(|(i, &s)| &es[s..starts.get(i + 1).copied().unwrap_or(es.len())])
        .collect()
}

#[test]
fn mpeg2_picture_kinds_and_field_flags() {
    let units = mpeg2_units(MPEG2);
    let pictures: Vec<Mpeg2Picture> = units
        .iter()
        .map(|u| mpeg2::parse_picture(u).unwrap().unwrap())
        .collect();
    // The stream holds the pictures in decoding order, references
    // first; ffprobe -show_frames lists I B B P B B I P in display
    // order.
    let kinds: String = pictures
        .iter()
        .map(|p| b" IPB"[usize::from(p.header.picture_coding_type)] as char)
        .collect();
    assert_eq!(kinds, "IPBBIBBP");
    // Display order is by temporal_reference within each group of
    // pictures (§6.3.9); a group starts at a unit with a GOP header.
    let refs: Vec<u32> = pictures
        .iter()
        .map(|p| p.header.temporal_reference)
        .collect();
    assert_eq!(refs, [0, 3, 1, 2, 2, 0, 1, 3]);
    let mut display = String::new();
    let mut group: Vec<(u32, char)> = Vec::new();
    for ((unit, p), kind) in units.iter().zip(&pictures).zip(kinds.chars()) {
        if mpeg2::start_codes(unit).any(|(code, _)| code == mpeg2::START_CODE_GROUP_OF_PICTURES) {
            group.sort();
            display.extend(group.drain(..).map(|(_, k)| k));
        }
        group.push((p.header.temporal_reference, kind));
    }
    group.sort();
    display.extend(group.iter().map(|&(_, k)| k));
    assert_eq!(display, "IBBPBBIP");
    // ffprobe: interlaced_frame=1, top_field_first=1, repeat_pict=0
    // on every frame.
    let progressive_sequence = mpeg2::find_start_codes(MPEG2)
        .iter()
        .find(|&&(c, at)| c == START_CODE_EXTENSION && MPEG2[at] >> 4 == EXTENSION_ID_SEQUENCE)
        .map(|&(_, at)| mpeg2::parse_sequence_extension(&MPEG2[at..]).unwrap())
        .unwrap()
        .progressive_sequence;
    assert!(!progressive_sequence);
    for p in &pictures {
        let ext = p.coding_extension.as_ref().unwrap();
        assert_eq!(p.picture_structure(), PICTURE_STRUCTURE_FRAME);
        assert_eq!((ext.progressive_frame, ext.repeat_first_field), (0, 0));
        assert!(p.top_field_first() && !p.is_field_picture());
        assert_eq!(p.display_periods(progressive_sequence), 2);
        assert_eq!(p.is_b_picture(), p.header.picture_coding_type == 3);
    }
    assert!(!pictures[0].is_completed_by(&pictures[1]));
}

/// ISO/IEC 13818-2 §6.2.3 / §6.2.3.1 by hand: field pictures, the
/// repeat flags, MPEG-1 units and truncations.
#[test]
fn mpeg2_field_pictures_and_repeat_flags() {
    // temporal_reference(10) picture_coding_type(3) vbv_delay(16) + pad.
    let header = |temporal_reference: u16, kind: u8| {
        let v = u32::from(temporal_reference) << 22 | u32::from(kind) << 19 | 0xFFFF << 3;
        let mut u = vec![0, 0, 1, 0x00];
        u.extend(v.to_be_bytes());
        u
    };
    // id 8, f_codes 15, intra_dc_precision 0, picture_structure, then
    // top_field_first, frame_pred_frame_dct, 5 flags, repeat_first_field,
    // chroma_420_type, progressive_frame.
    let extension = |structure: u8, tff: u8, rff: u8, progressive: u8| {
        vec![
            0,
            0,
            1,
            0xB5,
            0x8F,
            0xFF,
            0xF0 | structure,
            tff << 7 | rff << 1,
            progressive << 7,
        ]
    };
    let slice: &[u8] = &[0, 0, 1, 0x01, 0x12, 0x34];
    let unit = |tr, kind, ext: Vec<u8>| [&header(tr, kind)[..], &ext, slice].concat();
    let parse = |u: &[u8]| mpeg2::parse_picture(u).unwrap().unwrap();

    let top = parse(&unit(7, 1, extension(PICTURE_STRUCTURE_TOP_FIELD, 0, 0, 0)));
    let bottom = parse(&unit(
        7,
        2,
        extension(PICTURE_STRUCTURE_BOTTOM_FIELD, 0, 0, 0),
    ));
    let other = parse(&unit(
        8,
        2,
        extension(PICTURE_STRUCTURE_BOTTOM_FIELD, 0, 0, 0),
    ));
    let frame = parse(&unit(7, 2, extension(PICTURE_STRUCTURE_FRAME, 1, 0, 0)));
    assert_eq!(top.header.temporal_reference, 7);
    assert!(top.is_field_picture() && top.top_field_first());
    assert!(bottom.is_field_picture() && !bottom.top_field_first());
    assert!(top.is_completed_by(&bottom) && bottom.is_completed_by(&top));
    // Another frame's field, the same parity, a frame picture.
    assert!(!top.is_completed_by(&other));
    assert!(!top.is_completed_by(&top));
    assert!(!top.is_completed_by(&frame) && !frame.is_completed_by(&bottom));
    assert_eq!(top.display_periods(false), 1);

    // §6.3.10 repeat_first_field.
    let periods = |tff, rff, progressive_sequence| {
        parse(&unit(0, 1, extension(PICTURE_STRUCTURE_FRAME, tff, rff, 1)))
            .display_periods(progressive_sequence)
    };
    assert_eq!([periods(1, 0, false), periods(1, 1, false)], [2, 3]);
    assert_eq!(
        [
            periods(0, 0, true),
            periods(0, 1, true),
            periods(1, 1, true)
        ],
        [1, 2, 3]
    );
    assert!(!parse(&unit(0, 1, extension(PICTURE_STRUCTURE_FRAME, 0, 0, 0))).top_field_first());

    // Headers before the picture are passed over; another extension
    // before the coding extension too.
    let mut led = vec![0, 0, 1, 0xB3, 1, 2, 3, 4, 0, 0, 1, 0xB8, 0, 0, 0, 0];
    led.extend(header(3, 3));
    led.extend([0, 0, 1, 0xB5, 0x30, 0]); // quant matrix extension id 3
    led.extend(extension(PICTURE_STRUCTURE_FRAME, 1, 0, 1));
    led.extend(slice);
    let p = parse(&led);
    assert!(p.is_b_picture() && p.coding_extension.is_some());

    // MPEG-1: no extension, and none taken from after the slices.
    let mut mpeg1 = [&header(1, 2)[..], slice].concat();
    mpeg1.extend(extension(PICTURE_STRUCTURE_TOP_FIELD, 0, 0, 0));
    let p = parse(&mpeg1);
    assert_eq!(p.coding_extension, None);
    assert_eq!(p.picture_structure(), PICTURE_STRUCTURE_FRAME);
    assert_eq!(p.display_periods(true), 1);

    // No picture; truncated header; truncated extension.
    assert_eq!(mpeg2::parse_picture(slice), Ok(None));
    assert_eq!(mpeg2::parse_picture(&[]), Ok(None));
    assert!(mpeg2::parse_picture(&[0, 0, 1, 0, 0xFF]).is_err());
    let cut = [&header(1, 1)[..], &[0, 0, 1, 0xB5, 0x8F, 0xFF]].concat();
    assert!(mpeg2::parse_picture(&cut).is_err());
    // The lazy iterator agrees with the allocating scan.
    assert_eq!(
        mpeg2::start_codes(MPEG2).collect::<Vec<_>>(),
        mpeg2::find_start_codes(MPEG2)
    );
}
