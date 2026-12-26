#![no_main]

//! Fuzz harness for the bridge-facing helpers: parameter-set
//! identification and the bounded parameter-set store, the
//! allocation-free RBSP / SEI walkers, the AVC / HEVC / VVC decoder
//! configuration records, the H.266 VUI, picture-header and stream
//! front-end with its order count, and the MPEG-2 / MPEG-4 Part 2
//! picture-unit scanners.
//!
//! None of them may panic, loop without bound or grow past its stated
//! limit on any input. On top of that the harness checks:
//!
//! * `rbsp_head` / `RbspBytes` agree with `ebsp_to_rbsp`;
//! * `sei_payload_types` lists the same types as the allocating SEI
//!   parser whenever that one accepts the unit;
//! * a `ParameterSetStore` never holds more sets than it has slots, nor
//!   a unit above its size limit, and files under the id the full
//!   parser reads;
//! * a parsed configuration record yields NAL units that lie inside
//!   the input, and a re-written `vvcC` parses back to the same units;
//! * the lazy MPEG-2 start-code scan equals the allocating one.

use libfuzzer_sys::fuzz_target;

use oxideav_bitstream::h264::avcc::AvcDecoderConfigurationRecord;
use oxideav_bitstream::h266::poc::VvcPocState;
use oxideav_bitstream::h266::stream::{VvcEvent, VvcParser};
use oxideav_bitstream::h266::vvcc::{VvcDecoderConfigurationRecord, write_vvcc};
use oxideav_bitstream::hevc::hvcc::HevcDecoderConfigurationRecord;
use oxideav_bitstream::nal::{
    Filed, NalCodec, ParameterSetKind, ParameterSetStore, RbspBytes, ebsp_to_rbsp, rbsp_head,
    sei_payload_types,
};
use oxideav_bitstream::{h264, h266, hevc, mpeg2, mpeg4part2};

const CODECS: [NalCodec; 3] = [NalCodec::H264, NalCodec::Hevc, NalCodec::Vvc];

fuzz_target!(|data: &[u8]| {
    rbsp_walkers(data);
    sei_walk(data);
    configuration_records(data);
    parameter_sets(data);
    vvc_front_end(data);
    picture_units(data);
});

fn rbsp_walkers(data: &[u8]) {
    let full = ebsp_to_rbsp(data);
    let (head, len) = rbsp_head::<24>(data);
    assert_eq!(&head[..len], &full[..full.len().min(24)]);
    assert!(RbspBytes::new(data).eq(full.iter().copied()));
}

fn sei_walk(data: &[u8]) {
    let types: Vec<u32> = sei_payload_types(data).collect();
    assert!(types.len() <= data.len() / 2 + 1);
    if let Ok(msgs) = h264::sei::parse_sei_rbsp(&ebsp_to_rbsp(data)) {
        let typed: Vec<u32> = msgs.iter().map(|m| m.payload_type).collect();
        assert_eq!(types, typed, "SEI walk disagrees with the SEI parser");
    }
    let _ = h264::sei::has_recovery_point(data);
    let _ = hevc::sei::has_recovery_point(data);
}

/// `inner` lies within `outer`.
fn within(outer: &[u8], inner: &[u8]) -> bool {
    let (o, i) = (outer.as_ptr_range(), inner.as_ptr_range());
    inner.is_empty() || (o.start <= i.start && i.end <= o.end)
}

fn configuration_records(data: &[u8]) {
    if let Ok(rec) = AvcDecoderConfigurationRecord::parse(data) {
        let sets = rec
            .sequence_parameter_sets()
            .chain(rec.picture_parameter_sets())
            .chain(rec.sequence_parameter_set_extensions());
        let mut n = 0usize;
        for nal in sets {
            assert!(within(data, nal));
            n += 1;
        }
        assert_eq!(
            n,
            usize::from(rec.num_sps) + usize::from(rec.num_pps) + usize::from(rec.num_sps_ext)
        );
    }
    if let Ok(rec) = HevcDecoderConfigurationRecord::parse(data) {
        for unit in rec.nal_units() {
            assert!(within(data, unit.nal));
        }
    }
    for parsed in [
        VvcDecoderConfigurationRecord::parse(data),
        VvcDecoderConfigurationRecord::parse_box_payload(data),
        VvcDecoderConfigurationRecord::parse_record_or_box(data),
    ] {
        let Ok(rec) = parsed else { continue };
        assert!(within(data, rec.record));
        let nals: Vec<&[u8]> = rec.nal_units().map(|u| u.nal).collect();
        assert!(nals.iter().all(|n| within(rec.record, n)));
        if let Some(ptl) = &rec.ptl {
            assert_eq!(ptl.sub_profiles().count() * 4, ptl.sub_profile_bytes.len());
        }
        // Whatever the writer accepts parses back to the same units,
        // grouped by type.
        if let Ok(written) = write_vvcc(rec.length_size(), true, &nals) {
            let re = VvcDecoderConfigurationRecord::parse(&written).expect("written vvcC parses");
            let mut a: Vec<&[u8]> = re.nal_units().map(|u| u.nal).collect();
            let mut b = nals.clone();
            a.sort();
            b.sort();
            assert_eq!(a, b);
        }
    }
}

/// Cut `data` into NAL-like chunks: a length byte, then that many
/// bytes.
fn chunks(data: &[u8]) -> impl Iterator<Item = &[u8]> {
    let mut rest = data;
    std::iter::from_fn(move || {
        let (&len, tail) = rest.split_first()?;
        let take = usize::from(len).min(tail.len());
        let (chunk, tail) = tail.split_at(take);
        rest = tail;
        Some(chunk)
    })
}

fn parameter_sets(data: &[u8]) {
    for codec in CODECS {
        let mut store = ParameterSetStore::new(codec).with_max_len(96);
        for nal in chunks(data) {
            match store.file(nal) {
                Ok(Filed::Added(set) | Filed::Replaced(set) | Filed::Unchanged(set)) => {
                    assert_eq!(set.layer_id, 0);
                    assert!(usize::from(set.id) < codec.id_count(set.kind));
                    assert_eq!(store.get(set.kind, set.id), Some(nal));
                    assert!(nal.len() <= 96);
                    check_id_against_full_parser(codec, nal, set.kind, set.id);
                }
                Ok(_) | Err(_) => {}
            }
        }
        let held: usize = ParameterSetKind::ALL.iter().map(|&k| store.len(k)).sum();
        assert!(held <= store.capacity());
        for kind in ParameterSetKind::ALL {
            assert_eq!(store.iter_with_first(kind, 3).count(), store.len(kind));
        }
    }
}

/// When the full parser accepts a parameter set, it reads the same id.
fn check_id_against_full_parser(codec: NalCodec, nal: &[u8], kind: ParameterSetKind, id: u8) {
    let full = match (codec, kind) {
        (NalCodec::H264, ParameterSetKind::Sps) => h264::parse_sps_nal(nal)
            .ok()
            .map(|s| s.seq_parameter_set_id),
        (NalCodec::H264, ParameterSetKind::Pps) => h264::parse_pps_nal(nal)
            .ok()
            .map(|p| p.pic_parameter_set_id),
        (NalCodec::Hevc, ParameterSetKind::Vps) => hevc::parse_vps_nal(nal)
            .ok()
            .map(|v| v.vps_video_parameter_set_id),
        (NalCodec::Hevc, ParameterSetKind::Sps) => hevc::parse_sps_nal(nal)
            .ok()
            .map(|s| s.sps_seq_parameter_set_id),
        (NalCodec::Hevc, ParameterSetKind::Pps) => hevc::parse_pps_nal(nal)
            .ok()
            .map(|p| p.pps_pic_parameter_set_id),
        (NalCodec::Vvc, ParameterSetKind::Sps) => h266::parse_sps(nal)
            .ok()
            .map(|s| s.sps_seq_parameter_set_id),
        (NalCodec::Vvc, ParameterSetKind::Pps) => h266::parse_pps(nal)
            .ok()
            .map(|p| p.pps_pic_parameter_set_id),
        _ => None,
    };
    if let Some(full) = full {
        assert_eq!(full, id, "{codec:?} {kind:?} id");
    }
}

/// A valid SPS (id taken from the input) and a PPS for it, so the
/// fuzzed units reach the picture-header and order-count code.
fn seed_parser(parser: &mut VvcParser, data: &[u8]) {
    let b = data.first().copied().unwrap_or(0);
    let mut sps = h266::VvcSps::default();
    sps.sps_seq_parameter_set_id = b & 0x0F;
    sps.sps_chroma_format_idc = 1;
    sps.sps_log2_ctu_size_minus5 = 2;
    sps.sps_pic_width_max_in_luma_samples = 64;
    sps.sps_pic_height_max_in_luma_samples = 64;
    sps.sps_log2_max_pic_order_cnt_lsb_minus4 = (b >> 4) % 13;
    if b & 0x80 != 0 {
        sps.sps_poc_msb_cycle_len_minus1 = Some(u32::from(b & 7));
        sps.sps_extra_ph_bit_present_flags = vec![1, 0, 1, 0, 0, 0, 0, 1];
    }
    sps.sps_same_qp_table_for_chroma_flag = 1;
    let mut table = h266::VvcChromaQpTable::default();
    table.points = vec![(0, 0)];
    sps.chroma_qp_tables = vec![table];
    sps.sps_chroma_horizontal_collocated_flag = 1;
    sps.sps_chroma_vertical_collocated_flag = 1;
    let id = sps.sps_seq_parameter_set_id;
    if let Ok(nal) = h266::write_sps_nal(&sps) {
        let _ = parser.process_nal(&nal);
    }
    for pps_id in [0u8, 1, 5, 63] {
        let _ = parser.process_nal(&[
            0,
            h266::NAL_TYPE_PPS << 3 | 1,
            pps_id << 2 | id >> 2,
            id << 6,
        ]);
    }
}

fn vvc_front_end(data: &[u8]) {
    let _ = h266::vui::parse_vui_payload(data);
    let _ = h266::peek_picture_header_pps_id(data);
    let mut parser = VvcParser::new();
    seed_parser(&mut parser, data);
    let mut poc = VvcPocState::new();
    for nal in chunks(data) {
        match parser.process_nal(nal) {
            Ok(VvcEvent::Slice(s)) => {
                let sps = parser.sps(s.sps_id).expect("a slice event has its SPS");
                assert!(s.picture_header.ph_pic_parameter_set_id < 64);
                if let Ok(p) = poc.next(sps, s.nal_unit_type, s.temporal_id, &s.picture_header) {
                    // MaxPicOrderCntLsb <= 2^16 and a 32-bit cycle at most.
                    assert!(p.pic_order_cnt_val.unsigned_abs() < 1 << 49);
                }
                let _ = (sps.cropped_width(), sps.cropped_height(), sps.vui());
            }
            Ok(VvcEvent::EndOfSequence) => poc.end_of_sequence(),
            Ok(VvcEvent::Sps(id)) => assert!(parser.sps(id).is_some()),
            Ok(VvcEvent::Pps(id)) => assert!(parser.sps_id_of_pps(id).is_some_and(|s| s < 16)),
            Ok(_) | Err(_) => {}
        }
    }
}

fn picture_units(data: &[u8]) {
    assert!(mpeg2::start_codes(data).eq(mpeg2::find_start_codes(data)));
    if let Ok(Some(picture)) = mpeg2::parse_picture(data) {
        let _ = picture.is_completed_by(&picture);
        for progressive_sequence in [false, true] {
            assert!((1..=3).contains(&picture.display_periods(progressive_sequence)));
        }
        let _ = (picture.top_field_first(), picture.is_b_picture());
    }
    assert!(mpeg4part2::vop_coding_type(data).is_none_or(|t| t < 4));
    assert!(mpeg4part2::configuration_headers(data).len() <= data.len());
    let _ = mpeg4part2::has_video_object_layer(data);
    for nal in chunks(data) {
        if let Ok(sps) = h264::parse_sps_nal(nal) {
            assert!(sps.max_dpb_frames().is_none_or(|n| n <= 16));
            let _ = sps.max_num_reorder_frames();
            let _ = sps.vui.as_ref().and_then(|v| v.colour_description());
        }
        if let Ok(sps) = hevc::parse_sps_nal(nal) {
            let _ = sps.vui.as_ref().and_then(|v| v.colour_description());
        }
    }
}
