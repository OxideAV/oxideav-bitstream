//! H.266 stream front-end on hand-built NAL units: picture headers in
//! `PH_NUT` units and in slice headers (ITU-T H.266 §7.3.2.8, §7.3.7),
//! the `ph_extra_bit` run and `ph_poc_msb_cycle_val`, the bounded
//! parameter-set tables, and the §8.3.1 order count on top.

use oxideav_bitstream::BitstreamError;
use oxideav_bitstream::bit_writer::BitWriter;
use oxideav_bitstream::h266::poc::VvcPocState;
use oxideav_bitstream::h266::stream::{VvcEvent, VvcParser};
use oxideav_bitstream::h266::vui::parse_vui_payload;
use oxideav_bitstream::h266::{
    NAL_TYPE_CRA, NAL_TYPE_EOS, NAL_TYPE_IDR_N_LP, NAL_TYPE_PH, NAL_TYPE_PPS, NAL_TYPE_TRAIL,
    VvcChromaQpTable, VvcSps, parse_picture_header_with_sps, parse_slice_picture_header, parse_sps,
    peek_picture_header_pps_id, write_sps_nal,
};
use oxideav_bitstream::nal::rbsp_to_ebsp;

/// A 4:2:0 10-bit 1920x1088 SPS with id 3: 4-bit order count LSBs, a
/// 2-bit `ph_poc_msb_cycle_val`, three extra picture-header bits spread
/// over two bytes, an 8-row bottom crop and a VUI stating BT.2020 PQ.
fn sps() -> VvcSps {
    let mut s = VvcSps::default();
    s.sps_seq_parameter_set_id = 3;
    s.sps_chroma_format_idc = 1;
    s.sps_log2_ctu_size_minus5 = 2;
    s.sps_pic_width_max_in_luma_samples = 1920;
    s.sps_pic_height_max_in_luma_samples = 1088;
    s.sps_conf_win_offsets = Some((0, 0, 0, 4));
    s.sps_bitdepth_minus8 = 2;
    s.sps_log2_max_pic_order_cnt_lsb_minus4 = 0;
    s.sps_poc_msb_cycle_len_minus1 = Some(1);
    s.sps_extra_ph_bit_present_flags = vec![1, 0, 0, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    s.sps_same_qp_table_for_chroma_flag = 1;
    s.chroma_qp_tables = vec![{
        let mut t = VvcChromaQpTable::default();
        t.points = vec![(0, 0)];
        t
    }];
    s.sps_chroma_horizontal_collocated_flag = 1;
    s.sps_chroma_vertical_collocated_flag = 1;
    // vui_parameters(): progressive, colour description 9 / 16 / 9
    // limited range, then the payload stop bit.
    let mut vui = BitWriter::new();
    for (value, bits) in [
        (0b1000, 4),
        (0, 2),
        (1, 1),
        (9, 8),
        (16, 8),
        (9, 8),
        (0, 2),
        (1, 1),
    ] {
        vui.write_bits(value, bits);
    }
    vui.align_to_byte();
    s.vui_payload = Some(vui.finish());
    s
}

fn nal(t: u8, tid: u8, layer: u8, bits: &str) -> Vec<u8> {
    let mut w = BitWriter::new();
    for c in bits.chars().filter(|c| matches!(c, '0' | '1')) {
        w.write_bit(u32::from(c == '1'));
    }
    w.write_rbsp_trailing_bits();
    let mut out = vec![layer, t << 3 | (tid + 1)];
    out.extend(rbsp_to_ebsp(&w.finish()));
    out
}

fn ue(v: u32) -> String {
    let mut w = BitWriter::new();
    w.write_ue(v).unwrap();
    let n = w.bit_pos();
    w.finish()
        .iter()
        .flat_map(|b| (0..8).rev().map(move |i| (b >> i) & 1))
        .take(n)
        .map(|b| char::from(b'0' + b))
        .collect()
}

/// PPS 5 → SPS 3: `pps_pic_parameter_set_id` u(6),
/// `pps_seq_parameter_set_id` u(4).
fn pps() -> Vec<u8> {
    nal(NAL_TYPE_PPS, 0, 0, "000101 0011 0")
}

/// `picture_header_structure()` up to the cycle value for a non-IRAP
/// picture: flags, PPS 5, the LSBs, three extra bits, the cycle.
fn ph_bits(non_ref: u8, lsb: u32, cycle: Option<u32>) -> String {
    let cycle = cycle.map_or("0".to_owned(), |c| format!("1{c:02b}"));
    format!("0 {non_ref} 1 1 {} {lsb:04b} 101 {cycle}", ue(5))
}

#[test]
fn sps_helpers_and_vui() {
    let nal = write_sps_nal(&sps()).unwrap();
    let s = parse_sps(&nal).unwrap();
    assert_eq!(s.num_extra_ph_bits(), 3);
    assert_eq!(
        (s.cropped_width(), s.cropped_height()),
        (Some(1920), Some(1080))
    );
    assert_eq!(s.chroma_subsampling(), (2, 2));
    assert_eq!(s.max_num_reorder_pics(), None);
    let vui = s.vui().unwrap().unwrap();
    assert!(vui.vui_progressive_source_flag && !vui.vui_interlaced_source_flag);
    assert_eq!(vui.colour_description(), Some((9, 16, 9, false)));
    assert_eq!(
        parse_vui_payload(s.vui_payload.as_deref().unwrap()),
        Ok(vui)
    );
    // A window larger than the picture is not a size.
    let mut bad = sps();
    bad.sps_conf_win_offsets = Some((500, 500, 0, 0));
    assert_eq!(bad.cropped_width(), None);
    bad.sps_conf_win_offsets = Some((u32::MAX, 1, 0, 0));
    assert_eq!(bad.cropped_width(), None);
}

#[test]
fn picture_header_through_the_cycle_value() {
    let sps = sps();
    let ph = nal(NAL_TYPE_PH, 0, 0, &ph_bits(1, 9, Some(2)));
    let h = parse_picture_header_with_sps(&ph, &sps).unwrap();
    assert_eq!(h.ph_pic_parameter_set_id, 5);
    assert_eq!(h.ph_non_ref_pic_flag, 1);
    assert_eq!(h.ph_pic_order_cnt_lsb, Some(9));
    assert_eq!(h.ph_poc_msb_cycle_val, Some(2));
    assert_eq!(peek_picture_header_pps_id(&ph), Ok(Some(5)));
    let h = parse_picture_header_with_sps(&nal(NAL_TYPE_PH, 0, 0, &ph_bits(0, 4, None)), &sps);
    assert_eq!(h.unwrap().ph_poc_msb_cycle_val, None);

    // The same structure behind sh_picture_header_in_slice_header_flag.
    let slice = nal(
        NAL_TYPE_TRAIL,
        0,
        0,
        &format!("1 {}", ph_bits(0, 9, Some(1))),
    );
    let h = parse_slice_picture_header(&slice, |id| (id == 5).then_some(&sps))
        .unwrap()
        .unwrap();
    assert_eq!(
        (h.ph_pic_order_cnt_lsb, h.ph_poc_msb_cycle_val),
        (Some(9), Some(1))
    );
    assert_eq!(peek_picture_header_pps_id(&slice), Ok(Some(5)));
    // Megabytes of slice data cost nothing more.
    let mut long = slice.clone();
    long.resize(4 << 20, 0x55);
    assert_eq!(
        parse_slice_picture_header(&long, |_| Some(&sps)).unwrap(),
        Some(h)
    );
    // A slice without the flag has no header of its own.
    let bare = nal(NAL_TYPE_TRAIL, 0, 0, "0 1010");
    assert_eq!(parse_slice_picture_header(&bare, |_| Some(&sps)), Ok(None));
    assert_eq!(peek_picture_header_pps_id(&bare), Ok(None));
}

#[test]
fn malformed_picture_headers_are_refused() {
    let sps = sps();
    let full = nal(NAL_TYPE_PH, 0, 0, &ph_bits(0, 9, Some(2)));
    // Cut anywhere before the cycle value: an error, never a header
    // made of invented zero bits.
    for cut in 2..4 {
        assert!(
            matches!(
                parse_picture_header_with_sps(&full[..cut], &sps),
                Err(BitstreamError::UnexpectedEnd(_))
            ),
            "cut at {cut}"
        );
    }
    // ph_pic_parameter_set_id 64.
    let bad = nal(NAL_TYPE_PH, 0, 0, &format!("0 0 1 1 {} 0000 000 0", ue(64)));
    assert!(parse_picture_header_with_sps(&bad, &sps).is_err());
    assert!(peek_picture_header_pps_id(&bad).is_err());
    // An Exp-Golomb prefix that never ends.
    let zeros = [0, NAL_TYPE_PH << 3 | 1, 0, 0, 0, 0, 0, 0, 0, 0];
    assert!(parse_picture_header_with_sps(&zeros, &sps).is_err());
    // An unknown PPS, a non-slice unit, an empty slice.
    let slice = nal(NAL_TYPE_TRAIL, 0, 0, &format!("1 {}", ph_bits(0, 9, None)));
    assert!(parse_slice_picture_header(&slice, |_| None).is_err());
    assert!(parse_slice_picture_header(&full, |_| Some(&sps)).is_err());
    assert!(parse_slice_picture_header(&[0, 1], |_| Some(&sps)).is_err());
    assert!(parse_slice_picture_header(&[0], |_| Some(&sps)).is_err());
}

/// Pictures with their header in a PH unit and in the slice, an end of
/// sequence, and a second layer that is left alone.
#[test]
fn parser_and_order_count() {
    let mut parser = VvcParser::new();
    let mut poc = VvcPocState::new();
    assert_eq!(
        parser.process_nal(&write_sps_nal(&sps()).unwrap()),
        Ok(VvcEvent::Sps(3))
    );
    assert_eq!(parser.process_nal(&pps()), Ok(VvcEvent::Pps(5)));
    assert_eq!(parser.sps_id_of_pps(5), Some(3));
    assert!(parser.sps_of_pps(5).is_some() && parser.sps_of_pps(6).is_none());

    let mut counts = Vec::new();
    let mut feed = |parser: &mut VvcParser, poc: &mut VvcPocState, nal: &[u8]| match parser
        .process_nal(nal)
        .unwrap()
    {
        VvcEvent::Slice(s) if s.first_of_picture => {
            let sps = parser.sps(s.sps_id).unwrap();
            let p = poc
                .next(sps, s.nal_unit_type, s.temporal_id, &s.picture_header)
                .unwrap();
            counts.push((p.pic_order_cnt_val, p.starts_sequence));
        }
        VvcEvent::EndOfSequence => poc.end_of_sequence(),
        _ => {}
    };
    let idr_ph = format!("1 0 0 0 {} 0000 000 0", ue(5));
    // IDR with its header in the slice.
    feed(
        &mut parser,
        &mut poc,
        &nal(NAL_TYPE_IDR_N_LP, 0, 0, &format!("1 {idr_ph}")),
    );
    // Two pictures behind PH units, the second in two slices.
    feed(
        &mut parser,
        &mut poc,
        &nal(NAL_TYPE_PH, 0, 0, &ph_bits(0, 7, None)),
    );
    feed(&mut parser, &mut poc, &nal(NAL_TYPE_TRAIL, 0, 0, "0 1"));
    feed(
        &mut parser,
        &mut poc,
        &nal(NAL_TYPE_PH, 0, 0, &ph_bits(0, 15, None)),
    );
    feed(&mut parser, &mut poc, &nal(NAL_TYPE_TRAIL, 0, 0, "0 1"));
    feed(&mut parser, &mut poc, &nal(NAL_TYPE_TRAIL, 0, 0, "0 0"));
    // 15 → 3 wraps into the next cycle.
    feed(
        &mut parser,
        &mut poc,
        &nal(NAL_TYPE_TRAIL, 0, 0, &format!("1 {}", ph_bits(0, 3, None))),
    );
    // A picture of layer 1 changes nothing.
    assert_eq!(
        parser.process_nal(&nal(
            NAL_TYPE_TRAIL,
            0,
            1,
            &format!("1 {}", ph_bits(0, 9, None))
        )),
        Ok(VvcEvent::Other(NAL_TYPE_TRAIL))
    );
    // A stated cycle, then a CRA in the middle of play and one after
    // an end of sequence.
    feed(
        &mut parser,
        &mut poc,
        &nal(
            NAL_TYPE_TRAIL,
            0,
            0,
            &format!("1 {}", ph_bits(0, 5, Some(3))),
        ),
    );
    let cra_ph = format!("1 0 0 0 {} 0111 000 0", ue(5));
    feed(
        &mut parser,
        &mut poc,
        &nal(NAL_TYPE_CRA, 0, 0, &format!("1 {cra_ph}")),
    );
    feed(&mut parser, &mut poc, &[0, NAL_TYPE_EOS << 3 | 1]);
    feed(
        &mut parser,
        &mut poc,
        &nal(NAL_TYPE_CRA, 0, 0, &format!("1 {cra_ph}")),
    );
    // A PPS re-filed between a PH unit and its slice, now naming an
    // SPS that was never sent: the slice keeps the SPS its picture
    // header was read against.
    feed(
        &mut parser,
        &mut poc,
        &nal(NAL_TYPE_PH, 0, 0, &ph_bits(0, 9, None)),
    );
    assert_eq!(
        parser.process_nal(&nal(NAL_TYPE_PPS, 0, 0, "000101 1100 0")),
        Ok(VvcEvent::Pps(5))
    );
    match parser
        .process_nal(&nal(NAL_TYPE_TRAIL, 0, 0, "0 1"))
        .unwrap()
    {
        VvcEvent::Slice(s) => assert!(s.sps_id == 3 && parser.sps(s.sps_id).is_some()),
        other => panic!("{other:?}"),
    }
    assert_eq!(parser.process_nal(&pps()), Ok(VvcEvent::Pps(5)));
    feed(&mut parser, &mut poc, &[0, NAL_TYPE_EOS << 3 | 1]);

    assert_eq!(
        counts,
        [
            (0, true),
            (7, false),
            (15, false),
            (19, false),
            (53, false),
            (55, false),
            (7, true)
        ]
    );

    // A slice with neither its own header nor a PH unit before it.
    assert!(
        parser
            .process_nal(&nal(NAL_TYPE_TRAIL, 0, 0, "0 1"))
            .is_err()
    );
    // A picture header for a PPS that was never sent.
    let stray = format!("0 0 1 1 {} 0000 000 0", ue(9));
    assert!(parser.process_nal(&nal(NAL_TYPE_PH, 0, 0, &stray)).is_err());
    // Bad NAL unit headers.
    assert!(
        parser
            .process_nal(&[0x80, NAL_TYPE_PH << 3 | 1, 0])
            .is_err()
    );
    assert!(parser.process_nal(&[0, NAL_TYPE_PH << 3, 0]).is_err());
    assert!(parser.process_nal(&[0]).is_err());
}

/// Parameter-set ids come from fixed-width fields: whatever a stream
/// sends, the tables stay 16 and 64 entries, and a repeated SPS is not
/// parsed twice.
#[test]
fn parameter_set_tables_are_bounded() {
    let mut parser = VvcParser::new();
    for id in 0..=255u8 {
        // Every 6-bit PPS id with every 4-bit SPS id.
        let pps = [0, NAL_TYPE_PPS << 3 | 1, id, id.rotate_left(3)];
        assert_eq!(parser.process_nal(&pps), Ok(VvcEvent::Pps(id >> 2)));
    }
    for pps_id in 0..64 {
        assert!(parser.sps_id_of_pps(pps_id).is_some_and(|s| s < 16));
    }
    assert_eq!(parser.sps_id_of_pps(64), None);
    assert!(parser.sps(16).is_none() && parser.sps(255).is_none());
    // Truncated parameter sets are errors and store nothing.
    assert!(parser.process_nal(&[0, NAL_TYPE_PPS << 3 | 1, 0]).is_err());
    assert!(parser.process_nal(&[0, 15 << 3 | 1]).is_err());
    assert!(parser.process_nal(&[0, 15 << 3 | 1, 0x30]).is_err());
    assert!(parser.sps(3).is_none());
    let nal = write_sps_nal(&sps()).unwrap();
    for _ in 0..3 {
        assert_eq!(parser.process_nal(&nal), Ok(VvcEvent::Sps(3)));
    }
    assert_eq!(parser.sps(3), Some(&sps()));
}

#[test]
fn layer_selection_and_picture_size_follow_the_picture_header() {
    assert!(VvcParser::for_layer(56).is_err());
    let mut parser = VvcParser::for_layer(50).unwrap();
    let mut sequence = write_sps_nal(&sps()).unwrap();
    assert!(matches!(
        parser.process_nal(&sequence),
        Ok(VvcEvent::Other(_))
    ));
    sequence[0] = 50;
    assert_eq!(parser.process_nal(&sequence), Ok(VvcEvent::Sps(3)));
    let picture = |w, h, crop: &str| {
        nal(
            NAL_TYPE_PPS,
            0,
            50,
            &format!("000101 0011 0 {} {} {crop}", ue(w), ue(h)),
        )
    };
    parser.process_nal(&picture(1920, 1088, "0")).unwrap();
    assert_eq!(parser.cropped_size(5), Some((1920, 1080)));
    parser
        .process_nal(&nal(NAL_TYPE_PH, 0, 50, &ph_bits(0, 4, None)))
        .unwrap();

    // A new PPS under the same id applies to the next picture. A
    // smaller picture does not inherit the sequence's bottom crop.
    parser.process_nal(&picture(960, 1088, "0")).unwrap();
    assert_eq!(parser.cropped_size(5), Some((960, 1088)));
    for first in [true, false] {
        let VvcEvent::Slice(s) = parser
            .process_nal(&nal(NAL_TYPE_TRAIL, 0, 50, "0 1"))
            .unwrap()
        else {
            panic!()
        };
        assert_eq!(s.first_of_picture, first);
        assert_eq!(s.cropped_size, Some((1920, 1080)));
    }
    parser
        .process_nal(&picture(960, 544, "1 1 010 1 011"))
        .unwrap();
    let next = nal(NAL_TYPE_TRAIL, 0, 50, &format!("1 {}", ph_bits(0, 5, None)));
    let VvcEvent::Slice(slice) = parser.process_nal(&next).unwrap() else {
        panic!()
    };
    assert_eq!(slice.cropped_size, Some((958, 540)));

    let mut partial = pps();
    partial[0] = 50;
    parser.process_nal(&partial).unwrap();
    assert_eq!(parser.sps_id_of_pps(5), Some(3));
    assert_eq!(parser.cropped_size(5), None);
    assert_eq!(parser.cropped_size(64), None);
}

#[test]
fn out_of_band_geometry_handles_subsampling_and_bad_windows() {
    use oxideav_bitstream::h266::VvcPps;
    let mut p = VvcPps::default();
    p.pps_pic_parameter_set_id = 5;
    p.pps_seq_parameter_set_id = 3;
    p.pps_pic_width_in_luma_samples = 960;
    p.pps_pic_height_in_luma_samples = 544;
    p.pps_conf_win_offsets = Some((1, 2, 3, 4));
    let mut s = sps();
    for (chroma, size) in [
        (0, (957, 537)),
        (1, (954, 530)),
        (2, (954, 537)),
        (3, (957, 537)),
    ] {
        s.sps_chroma_format_idc = chroma;
        let mut parser = VvcParser::default();
        parser.insert_pps(&p);
        assert_eq!(parser.cropped_size(5), None);
        parser.insert_sps(s.clone());
        assert_eq!(parser.cropped_size(5), Some(size));
        assert_eq!(p.cropped_size(&s), Some(size));
    }
    p.pps_conf_win_offsets = Some((u32::MAX, 1, 0, 0));
    assert_eq!(p.cropped_size(&s), None);
    p.pps_conf_win_offsets = Some((0, 0, 544, 0));
    assert_eq!(p.cropped_size(&s), None);
    p.pps_conf_win_offsets = None;
    p.pps_pic_width_in_luma_samples = 1921;
    assert_eq!(p.cropped_size(&s), None);
    p.pps_pic_width_in_luma_samples = 960;
    p.pps_seq_parameter_set_id = 4;
    assert_eq!(p.cropped_size(&s), None);
}
