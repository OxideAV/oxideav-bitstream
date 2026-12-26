//! Display order of H.265 sequences whose parameter sets carry a
//! screen content coding, multilayer or 3D extension.
//!
//! The complete parsers refuse those sequences. The general-syntax
//! parameter set readers, the slice header head and
//! `HevcParser::with_extension_sequences` read them as far as picture
//! order count derivation needs.
//!
//! Two sources:
//!
//! * the crate's own fixtures with an SCC extension spliced into their
//!   SPS and PPS (every tool flag of the extension off, so the slice
//!   data stays valid): the order counts must be the ones of the
//!   untouched stream;
//! * the JCT-VC SCC conformance bitstreams staged in the workspace
//!   `docs/video/h265/conformance/SCC/`, which are not redistributable
//!   and live outside this crate — when the directory is absent the
//!   test has nothing to compare and says so. The expected
//!   `slice_pic_order_cnt_lsb` values are what `ffmpeg -bsf:v
//!   trace_headers` prints for the first slice segment of each picture.

use std::path::Path;

use oxideav_bitstream::BitstreamError;
use oxideav_bitstream::bit_reader::BitReader;
use oxideav_bitstream::bit_writer::BitWriter;
use oxideav_bitstream::hevc::dpb::HevcDpb;
use oxideav_bitstream::hevc::slice::{
    parse_slice_segment_header, parse_slice_segment_header_head, peek_slice_pic_order_cnt_lsb,
};
use oxideav_bitstream::hevc::stream::{HevcEvent, HevcParser, nal_units};
use oxideav_bitstream::hevc::{
    NAL_TYPE_PPS, NAL_TYPE_SPS, parse_pps_nal, parse_pps_nal_general, parse_sps_nal,
    parse_sps_nal_general,
};
use oxideav_bitstream::nal::{ebsp_to_rbsp, rbsp_to_ebsp};

fn fixture(name: &str) -> Vec<u8> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/hevc")
        .join(name);
    std::fs::read(path).unwrap()
}

fn nal_type(nal: &[u8]) -> u8 {
    (nal[0] >> 1) & 0x3F
}

/// `nal` (an SPS or PPS without extensions) with its extension flags
/// rewritten to announce an SCC extension of `payload_bits` zero bits:
/// `sps_scc_extension()` with every tool off is five bits, the
/// `pps_scc_extension()` three (§7.3.2.2.3, §7.3.2.3.3).
fn with_scc_extension(nal: &[u8], payload_bits: u32) -> Vec<u8> {
    let rbsp = ebsp_to_rbsp(&nal[2..]);
    let last = rbsp.iter().rposition(|&b| b != 0).unwrap();
    let stop = last * 8 + 7 - rbsp[last].trailing_zeros() as usize;
    let mut r = BitReader::new(&rbsp);
    let mut w = BitWriter::new();
    for _ in 0..stop - 1 {
        w.write_bit(r.read_bit());
    }
    assert_eq!(r.read_bit(), 0, "the fixture has no extension yet");
    w.write_bit(1); // *_extension_present_flag
    w.write_bits(0b0001, 4); // range, multilayer, 3D, SCC
    w.write_bits(0, 4); // *_extension_4bits
    w.write_bits(0, payload_bits);
    w.write_rbsp_trailing_bits();
    [&nal[..2], &rbsp_to_ebsp(&w.finish())[..]].concat()
}

/// The NAL units of a fixture, its parameter sets given an SCC
/// extension when `extended`.
fn units(name: &str, extended: bool) -> Vec<Vec<u8>> {
    let stream = fixture(name);
    nal_units(&stream)
        .into_iter()
        .map(|nal| match nal_type(nal) {
            NAL_TYPE_SPS if extended => with_scc_extension(nal, 5),
            NAL_TYPE_PPS if extended => with_scc_extension(nal, 3),
            _ => nal.to_vec(),
        })
        .collect()
}

/// One picture: `(slice_pic_order_cnt_lsb, PicOrderCntVal, skipped,
/// head-only header)`.
type Picture = (u32, i32, bool, bool);

/// Every picture of a stream through the stream parser and the order
/// count derivation, or the first error.
fn pictures(nals: &[Vec<u8>], accept: bool) -> Result<Vec<Picture>, BitstreamError> {
    let mut parser = HevcParser::new().with_extension_sequences(accept);
    let mut dpb = HevcDpb::new();
    let mut out = Vec::new();
    for nal in nals {
        match parser.process_nal(nal)? {
            HevcEvent::EndOfSequence => dpb.end_of_sequence(),
            HevcEvent::Slice(slice) if slice.first_of_picture => {
                let (sps, pps) = parser.active(&slice).expect("active sets");
                assert_eq!(
                    peek_slice_pic_order_cnt_lsb(nal, sps, pps)?,
                    slice.header.slice_pic_order_cnt_lsb
                );
                let picture = dpb.begin_picture(sps, &slice.header)?;
                if !picture.skip {
                    dpb.finish_picture()?;
                }
                out.push((
                    slice.header.slice_pic_order_cnt_lsb,
                    picture.poc,
                    picture.skip,
                    slice.header.head_only,
                ));
            }
            _ => {}
        }
    }
    Ok(out)
}

const FIXTURES: [&str; 7] = [
    "bipred_b_frames_main.h265",
    "fade.h265",
    "main10.h265",
    "multi_slice_per_frame.h265",
    "pyramid.h265",
    "true_tiles_2x2.h265",
    "wpp_on.h265",
];

#[test]
fn spliced_scc_extension_keeps_the_order_counts() {
    for name in FIXTURES {
        let plain = pictures(&units(name, false), false).unwrap();
        assert!(!plain.is_empty(), "{name}");
        assert!(plain.iter().all(|p| !p.3), "{name}: complete headers");
        // Accepting extension sequences changes nothing for a stream
        // without them.
        assert_eq!(pictures(&units(name, false), true).unwrap(), plain);

        let extended = units(name, true);
        // The complete parsers refuse the sequence at its SPS.
        assert!(
            matches!(
                pictures(&extended, false),
                Err(BitstreamError::Unsupported(_))
            ),
            "{name}"
        );
        let head = pictures(&extended, true).unwrap();
        assert!(head.iter().all(|p| p.3), "{name}: head-only headers");
        let strip = |v: &[Picture]| v.iter().map(|p| (p.0, p.1, p.2)).collect::<Vec<_>>();
        assert_eq!(strip(&head), strip(&plain), "{name}");
    }
}

#[test]
fn general_parameter_sets_match_the_complete_ones() {
    for name in FIXTURES {
        for nal in nal_units(&fixture(name)) {
            match nal_type(nal) {
                NAL_TYPE_SPS => {
                    let full = parse_sps_nal(nal).unwrap();
                    assert_eq!(parse_sps_nal_general(nal).unwrap(), full);
                    let extended = with_scc_extension(nal, 5);
                    assert!(matches!(
                        parse_sps_nal(&extended),
                        Err(BitstreamError::Unsupported(_))
                    ));
                    let mut general = parse_sps_nal_general(&extended).unwrap();
                    assert!(general.sps_extension_present_flag && general.sps_scc_extension_flag);
                    general.sps_extension_present_flag = false;
                    general.sps_scc_extension_flag = false;
                    assert_eq!(general, full, "{name}");
                }
                NAL_TYPE_PPS => {
                    let full = parse_pps_nal(nal).unwrap();
                    assert_eq!(parse_pps_nal_general(nal).unwrap(), full);
                    let extended = with_scc_extension(nal, 3);
                    assert!(matches!(
                        parse_pps_nal(&extended),
                        Err(BitstreamError::Unsupported(_))
                    ));
                    let mut general = parse_pps_nal_general(&extended).unwrap();
                    assert!(general.pps_extension_present_flag && general.pps_scc_extension_flag);
                    general.pps_extension_present_flag = false;
                    general.pps_scc_extension_flag = false;
                    assert_eq!(general, full, "{name}");
                }
                _ => {}
            }
        }
    }
}

/// The head of every slice segment of the fixtures equals the start of
/// the complete header, dependent segments included, and survives any
/// truncation and any single corrupted byte without panicking.
#[test]
fn head_equals_the_start_of_the_complete_header() {
    let mut slices = 0;
    let mut dependent = 0;
    for name in FIXTURES {
        let mut parser = HevcParser::new();
        let (mut prev_full, mut prev_head) = (None, None);
        for nal in nal_units(&fixture(name)) {
            let Ok(HevcEvent::Slice(slice)) = parser.process_nal(nal) else {
                continue;
            };
            let (sps, pps) = parser.active(&slice).unwrap();
            let full = parse_slice_segment_header(nal, sps, pps, prev_full.as_ref()).unwrap();
            assert_eq!(full, slice.header);
            let head = parse_slice_segment_header_head(nal, sps, pps, prev_head.as_ref()).unwrap();
            // A complete `prev` gives the same head.
            assert_eq!(
                parse_slice_segment_header_head(nal, sps, pps, prev_full.as_ref()).unwrap(),
                head
            );
            assert!(head.head_only && !full.head_only);
            assert_eq!(head.nal_unit_type, full.nal_unit_type);
            assert_eq!(head.temporal_id, full.temporal_id);
            assert_eq!(
                head.first_slice_segment_in_pic_flag,
                full.first_slice_segment_in_pic_flag
            );
            assert_eq!(
                head.dependent_slice_segment_flag,
                full.dependent_slice_segment_flag
            );
            assert_eq!(head.slice_segment_address, full.slice_segment_address);
            assert_eq!(head.slice_type, full.slice_type);
            assert_eq!(head.pic_output_flag, full.pic_output_flag);
            assert_eq!(head.slice_pic_order_cnt_lsb, full.slice_pic_order_cnt_lsb);
            assert_eq!(head.short_term_rps, full.short_term_rps);
            assert_eq!(head.st_rps_bits, full.st_rps_bits);
            assert_eq!(head.long_term_refs, full.long_term_refs);
            assert_eq!(
                head.slice_temporal_mvp_enabled_flag,
                full.slice_temporal_mvp_enabled_flag
            );
            // Nothing past the head.
            assert_eq!(head.header_bytes, 0);
            assert_eq!(head.slice_qp_delta, 0);
            assert!(head.entry_point_offset_minus1.is_empty());

            if full.dependent_slice_segment_flag {
                dependent += 1;
                assert!(peek_slice_pic_order_cnt_lsb(nal, sps, pps).is_err());
                // A dependent segment cannot be completed from a head.
                assert!(
                    parse_slice_segment_header(nal, sps, pps, prev_head.as_ref()).is_err(),
                    "{name}"
                );
            } else {
                assert_eq!(
                    peek_slice_pic_order_cnt_lsb(nal, sps, pps).unwrap(),
                    full.slice_pic_order_cnt_lsb
                );
                prev_full = Some(full);
                prev_head = Some(head);
            }
            slices += 1;

            // Hostile input: every truncation, and a walk of corrupted
            // bytes over the first 48.
            for cut in 0..nal.len().min(64) {
                let _ = parse_slice_segment_header_head(&nal[..cut], sps, pps, prev_head.as_ref());
                let _ = peek_slice_pic_order_cnt_lsb(&nal[..cut], sps, pps);
            }
            let mut bad = nal[..nal.len().min(96)].to_vec();
            for at in 0..bad.len().min(48) {
                for flip in [0x01u8, 0x80, 0xFF] {
                    bad[at] ^= flip;
                    let _ = parse_slice_segment_header_head(&bad, sps, pps, prev_head.as_ref());
                    let _ = peek_slice_pic_order_cnt_lsb(&bad, sps, pps);
                    bad[at] ^= flip;
                }
            }
        }
    }
    assert!(slices > 100, "{slices} slice segments");
    let _ = dependent;
}

#[test]
fn a_truncated_head_is_an_unexpected_end() {
    let stream = fixture("pyramid.h265");
    let mut parser = HevcParser::new();
    let mut checked = 0;
    for nal in nal_units(&stream) {
        let Ok(HevcEvent::Slice(slice)) = parser.process_nal(nal) else {
            continue;
        };
        if slice.header.is_idr() || slice.header.dependent_slice_segment_flag {
            continue;
        }
        let (sps, pps) = parser.active(&slice).unwrap();
        // Three bytes: the NAL unit header and one byte of the slice
        // header, which ends before the order count.
        assert!(matches!(
            peek_slice_pic_order_cnt_lsb(&nal[..3], sps, pps),
            Err(BitstreamError::UnexpectedEnd(_))
        ));
        assert!(matches!(
            parse_slice_segment_header_head(&nal[..3], sps, pps, None),
            Err(BitstreamError::UnexpectedEnd(_))
        ));
        checked += 1;
    }
    assert!(checked > 0);
    // Not a slice at all.
    let sps_nal = nal_units(&stream)
        .into_iter()
        .find(|n| nal_type(n) == NAL_TYPE_SPS)
        .unwrap();
    let sps = parse_sps_nal(sps_nal).unwrap();
    let pps_nal = nal_units(&stream)
        .into_iter()
        .find(|n| nal_type(n) == NAL_TYPE_PPS)
        .unwrap();
    let pps = parse_pps_nal(pps_nal).unwrap();
    assert!(peek_slice_pic_order_cnt_lsb(sps_nal, &sps, &pps).is_err());
    assert!(parse_slice_segment_header_head(sps_nal, &sps, &pps, None).is_err());
    assert!(peek_slice_pic_order_cnt_lsb(&[], &sps, &pps).is_err());
}

/// `slice_pic_order_cnt_lsb` of the first slice segment of each
/// picture, in decoding order (0 for the IDR picture), as `ffmpeg
/// -bsf:v trace_headers` prints them.
const SCC_STREAMS: [(&str, &[u32]); 15] = [
    ("Bipred_8by8_A_Qualcomm_2", &[0, 1, 2]),
    (
        "DPB_Loop_Filters_A_MediaTek_2",
        &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    ),
    ("Delta_QP_Chroma_QP_Offsets_A_Qualcomm_2", &[0, 1]),
    ("HT_A_SCC_Apple_2", &[0, 2, 1]),
    ("HT_B_SCC_Apple_3", &[0, 1, 2]),
    ("HT_C_SCC_Apple_3", &[0, 1, 2]),
    ("IBF_Disabled_A_MediaTek_2", RANDOM_ACCESS_33),
    ("IBF_Disabled_B_MediaTek_2", RANDOM_ACCESS_33),
    ("MVRESIDC_A_MS_2", &[0, 1, 2, 3, 4, 5, 6, 7, 8]),
    ("MVRESIDC_B_MS_2", &[0, 1, 2, 3, 4, 5, 6, 7, 8]),
    ("MVRESIDC_C_MS_3", &[0, 1, 2, 3, 4, 5, 6, 7, 8]),
    ("PPI_A_InterDigital_2", RANDOM_ACCESS_33),
    ("PPI_B_InterDigital_2", RANDOM_ACCESS_33),
    ("Slice_ACT_QP_Offsets_A_Qualcomm_2", &[0, 1]),
    ("Zero_and_One_Palette_Size_A_Canon_2", &[0]),
];

const RANDOM_ACCESS_33: &[u32] = &[
    0, 16, 8, 4, 2, 1, 3, 6, 5, 7, 12, 10, 9, 11, 14, 13, 15, 32, 24, 20, 18, 17, 19, 22, 21, 23,
    28, 26, 25, 27, 30, 29, 31,
];

#[test]
fn scc_conformance_streams_have_their_order_counts() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/video/h265/conformance/SCC");
    if !dir.is_dir() {
        eprintln!("SCC conformance streams not staged: nothing to compare");
        return;
    }
    let mut extended_streams = 0;
    for (name, expected) in SCC_STREAMS {
        let data = std::fs::read(dir.join(format!("{name}.bit"))).unwrap();
        let nals: Vec<Vec<u8>> = nal_units(&data).into_iter().map(<[u8]>::to_vec).collect();
        let got = pictures(&nals, true).unwrap_or_else(|e| panic!("{name}: {e}"));
        let lsb: Vec<u32> = got.iter().map(|p| p.0).collect();
        assert_eq!(lsb, expected, "{name}");
        // The streams are shorter than the order count period, so the
        // count is its low bits, and no picture is passed over.
        assert!(
            got.iter().all(|p| p.1 == p.0 as i32 && !p.2),
            "{name}: {got:?}"
        );
        if got.iter().any(|p| p.3) {
            extended_streams += 1;
            // What the complete parsers make of the same stream.
            assert!(pictures(&nals, false).is_err(), "{name}");
        }
    }
    // The set is there for its SCC extensions.
    assert!(extended_streams >= 10, "{extended_streams} of 15");
}

/// The base layer of the MV-HEVC and SHVC conformance bitstreams
/// (`docs/video/h265/conformance/{mv-hevc,shvc}/`, staged outside this
/// crate like the SCC set): every picture gets an order count, and the
/// counts of a coded video sequence are distinct.
#[test]
fn multilayer_conformance_streams_count_their_base_layer() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/video/h265/conformance");
    let mut streams = 0;
    for set in ["mv-hevc", "shvc"] {
        let Ok(dir) = std::fs::read_dir(root.join(set)) else {
            eprintln!("{set} conformance streams not staged: nothing to compare");
            continue;
        };
        let mut paths: Vec<_> = dir
            .filter_map(|e| Some(e.ok()?.path()))
            .filter(|p| p.extension().is_some_and(|e| e == "bit"))
            .collect();
        paths.sort();
        for path in paths {
            let data = std::fs::read(&path).unwrap();
            let nals: Vec<Vec<u8>> = nal_units(&data).into_iter().map(<[u8]>::to_vec).collect();
            let got = pictures(&nals, true).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
            // Some streams have no base layer of their own (hybrid
            // scalability, an independent non-base layer).
            let base_layer = nals
                .iter()
                .any(|n| nal_type(n) <= 21 && n[0] & 1 == 0 && n[1] >> 3 == 0);
            assert_eq!(got.is_empty(), !base_layer, "{}", path.display());
            let mut sequence: Vec<i32> = Vec::new();
            for (i, p) in got.iter().enumerate() {
                if i > 0 && p.1 == 0 && p.0 == 0 && sequence.contains(&0) {
                    sequence.clear();
                }
                assert!(
                    !sequence.contains(&p.1),
                    "{}: order count {} twice",
                    path.display(),
                    p.1
                );
                sequence.push(p.1);
            }
            streams += 1;
        }
    }
    eprintln!("{streams} multilayer streams walked");
}
