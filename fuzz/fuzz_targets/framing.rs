#![no_main]

//! Fuzz harness for the framing helpers a hardware bridge calls
//! around its session: the stateless picture / access unit tests, the
//! tolerant length-prefixed walk, the MPEG-2 / MPEG-4 Part 2
//! elementary stream splitters and the Video Object Layer head, the
//! JPEG segment walk and frame header, the AV1 OBU units and `av1C`
//! record, and the H.265 readers for sequences with SCC / multilayer /
//! 3D extensions.
//!
//! None of them may panic, loop without bound or read outside the
//! input. On top of that the harness checks:
//!
//! * the tolerant length-prefixed walk returns units inside the input
//!   that account for every byte it says it consumed, and is complete
//!   exactly when the strict split succeeds;
//! * access unit ranges and the elementary stream units tile their
//!   input, one picture start code per unit after the first;
//! * a JPEG frame header has 1..=255 components with sampling factors
//!   1..=4, and the segment walk visits each byte at most once;
//! * an `av1C` record written from a sequence header OBU parses back
//!   to the same fields and carries the OBU;
//! * the general-syntax H.265 parameter sets equal the complete ones
//!   whenever those are accepted, the slice header head equals the
//!   start of the complete header, and the order count peek equals
//!   both.

use libfuzzer_sys::fuzz_target;

use oxideav_bitstream::av1::av1c::{Av1CodecConfigurationRecord, write_av1c};
use oxideav_bitstream::hevc::dpb::HevcDpb;
use oxideav_bitstream::hevc::slice::{
    parse_slice_segment_header, parse_slice_segment_header_head, peek_slice_pic_order_cnt_lsb,
};
use oxideav_bitstream::hevc::stream::{HevcEvent, HevcParser};
use oxideav_bitstream::nal::{
    AccessUnitTracker, NalCodec, access_unit_ranges, length_prefixed, split_length_prefixed,
    walk_length_prefixed,
};
use oxideav_bitstream::{BitstreamError, av1, hevc, jpeg, mpeg2, mpeg4part2};

const CODECS: [NalCodec; 3] = [NalCodec::H264, NalCodec::Hevc, NalCodec::Vvc];

fuzz_target!(|data: &[u8]| {
    length_prefixes(data);
    access_units(data);
    elementary_streams(data);
    jpeg_headers(data);
    av1_units(data);
    hevc_extension_sequences(data);
});

/// `inner` lies within `outer`.
fn within(outer: &[u8], inner: &[u8]) -> bool {
    let (o, i) = (outer.as_ptr_range(), inner.as_ptr_range());
    inner.is_empty() || (o.start <= i.start && i.end <= o.end)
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

fn length_prefixes(data: &[u8]) {
    for size in 0..=5usize {
        let walk = walk_length_prefixed(data, size);
        assert!(walk.consumed <= data.len());
        assert!(walk.nals.iter().all(|nal| within(data, nal)));
        let taken: usize = walk.nals.iter().map(|nal| nal.len() + size).sum();
        assert_eq!(taken, walk.consumed);
        let strict = split_length_prefixed(data, size);
        // An empty buffer has no prefix to refuse a width over.
        if !data.is_empty() || (1..=4).contains(&size) {
            assert_eq!(strict.is_ok(), walk.is_complete());
        }
        if let Ok(nals) = strict {
            assert_eq!(nals, walk.nals);
            assert_eq!(walk.consumed, data.len());
        }
        let mut lazy = length_prefixed(data, size);
        assert_eq!(lazy.by_ref().filter(Result::is_ok).count(), walk.nals.len());
        assert_eq!(lazy.offset(), walk.consumed);
        assert_eq!(lazy.remainder().len(), data.len() - walk.consumed);
        assert!(lazy.next().is_none());
    }
}

fn access_units(data: &[u8]) {
    let nals: Vec<&[u8]> = chunks(data).collect();
    for codec in CODECS {
        let ranges = access_unit_ranges(codec, &nals);
        assert_eq!(ranges.is_empty(), nals.is_empty());
        let mut at = 0;
        for range in &ranges {
            assert_eq!(range.start, at);
            assert!(range.end > range.start);
            at = range.end;
        }
        assert_eq!(at, nals.len());
        // A boundary needs a coded slice before it and an opener at it.
        let mut tracker = AccessUnitTracker::new(codec);
        for (i, nal) in nals.iter().enumerate() {
            let had_picture = tracker.has_picture();
            if tracker.push(nal) && i > 0 {
                assert!(had_picture);
                assert!(codec.starts_picture(nal) || codec.starts_access_unit(nal));
            }
        }
        for nal in &nals {
            if codec.starts_picture(nal) {
                let t = codec.nal_unit_type(nal).expect("a header");
                assert!(codec.is_vcl(t) || codec == NalCodec::Vvc);
            }
            if codec.starts_access_unit(nal) {
                let t = codec.nal_unit_type(nal).expect("a header");
                assert!(!codec.is_vcl(t));
            }
        }
    }
}

fn elementary_streams(data: &[u8]) {
    let tiles = |units: &[&[u8]], picture: u8| {
        let mut at = data.as_ptr();
        for unit in units {
            assert!(!unit.is_empty());
            assert_eq!(unit.as_ptr(), at);
            at = unit.as_ptr_range().end;
        }
        assert_eq!(
            units.iter().map(|u| u.len()).sum::<usize>(),
            data.len(),
            "units do not cover the input"
        );
        let pictures = mpeg2::start_codes(data)
            .filter(|&(c, _)| c == picture)
            .count();
        assert_eq!(units.len(), pictures.max(usize::from(!data.is_empty())));
        for unit in units.iter().skip(1) {
            let n = mpeg2::start_codes(unit)
                .filter(|&(c, _)| c == picture)
                .count();
            assert_eq!(n, 1);
        }
    };
    tiles(&mpeg2::split_pictures(data), mpeg2::START_CODE_PICTURE);
    tiles(&mpeg4part2::split_vops(data), mpeg4part2::START_CODE_VOP);

    if let Some(headers) = mpeg4part2::headers_before_first_vop(data) {
        assert!(!headers.is_empty() && headers.len() < data.len());
        assert!(data.starts_with(headers));
        assert!(mpeg4part2::vop_coding_type(headers).is_none());
    }
    let _ = mpeg4part2::profile_and_level_indication(data);
    if let Ok(Some(vol)) = mpeg4part2::find_video_object_layer(data) {
        assert!((0x20..=0x2F).contains(&vol.start_code));
        assert!(vol.vop_time_increment_resolution != 0);
        assert!((1..=16).contains(&vol.vop_time_increment_bits()));
        assert!(vol.width < 1 << 13 && vol.height < 1 << 13);
        assert!(vol.video_object_layer_shape < 4);
        let _ = vol.may_have_b_vops();
    }
    for code in [0x1F, 0x20, 0x2F, 0x30] {
        let _ = mpeg4part2::parse_video_object_layer(code, data);
    }
}

fn jpeg_headers(data: &[u8]) {
    let mut walk = jpeg::segments(data);
    let mut end = 0;
    let mut count = 0usize;
    for segment in walk.by_ref() {
        count += 1;
        let Ok(segment) = segment else { break };
        assert!(segment.offset >= end, "segments overlap");
        assert_eq!(data[segment.offset], 0xFF);
        assert_eq!(data[segment.offset + 1], segment.marker);
        assert!(within(data, segment.payload));
        end = segment.offset + 2;
    }
    assert!(count <= data.len() / 2 + 1);
    assert!(walk.offset() <= data.len());
    assert!(walk.next().is_none());

    match jpeg::find_frame_header(data) {
        Ok(Some(header)) => check_frame_header(&header),
        Ok(None) | Err(_) => {}
    }
    // The same bytes as the parameters of each kind of segment.
    for marker in [0xC0u8, 0xC2, 0xC3, 0xC4, 0xCF, 0xDA] {
        if let Ok(header) = jpeg::parse_frame_header(marker, data) {
            assert!(jpeg::is_frame_header_marker(marker));
            assert_eq!(data.len(), 6 + 3 * header.components.len());
            check_frame_header(&header);
        }
    }
}

fn check_frame_header(header: &jpeg::JpegFrameHeader) {
    assert!(jpeg::is_frame_header_marker(header.marker));
    assert!((1..=255).contains(&header.components.len()));
    assert!(header.width != 0);
    for (i, c) in header.components.iter().enumerate() {
        assert!((1..=4).contains(&c.h) && (1..=4).contains(&c.v) && c.tq <= 3);
        let (w, h) = header.component_size(i).expect("a component");
        assert!(w >= 1 && w <= u32::from(header.width));
        assert!(h <= u32::from(header.height));
    }
    assert!((1..=4).contains(&header.max_h()) && (1..=4).contains(&header.max_v()));
    if let Some((h, v)) = header.chroma_subsampling() {
        assert!((1..=4).contains(&h) && (1..=4).contains(&v));
    }
    let kinds = [
        header.is_sequential_dct(),
        header.is_progressive(),
        header.is_lossless(),
    ];
    assert_eq!(kinds.iter().filter(|&&k| k).count(), 1);
}

fn av1_units(data: &[u8]) {
    let mut end = 0;
    for unit in av1::obu_units(data) {
        let Ok(unit) = unit else { break };
        assert_eq!(unit.offset, end);
        assert!(within(data, unit.obu) && within(unit.obu, unit.payload));
        assert!(unit.obu.ends_with(unit.payload));
        assert!(unit.obu.len() > unit.payload.len());
        end = unit.offset + unit.obu.len();
    }
    assert!(end <= data.len());
    for obu_type in [av1::OBU_SEQUENCE_HEADER, av1::OBU_FRAME, av1::OBU_PADDING] {
        if let Ok(Some(unit)) = av1::find_obu(data, obu_type) {
            assert_eq!(unit.header.obu_type, obu_type);
        }
    }
    if let Ok(Some(seq)) = av1::find_sequence_header_obu(data) {
        match write_av1c(seq.obu) {
            Ok(record) => {
                assert_eq!(record[0], 0x81);
                assert_eq!(&record[4..], seq.obu);
                let parsed = Av1CodecConfigurationRecord::parse(&record).expect("our own record");
                let header = av1::sequence::parse_sequence_header_obu(seq.payload)
                    .expect("write_av1c parsed it");
                assert_eq!(parsed.seq_profile, header.seq_profile);
                assert_eq!(parsed.bit_depth(), header.color_config.bit_depth);
                assert_eq!(parsed.write().expect("fields in range"), record);
            }
            Err(_) => assert!(av1::sequence::parse_sequence_header_obu(seq.payload).is_err()),
        }
    }
    if let Ok(record) = Av1CodecConfigurationRecord::parse(data) {
        assert_eq!(record.config_obus, data[4..]);
        assert_eq!(record.write().expect("parsed fields fit"), {
            // Reserved bits are not kept.
            let mut canonical = data.to_vec();
            canonical[3] &= if canonical[3] & 0x10 != 0 { 0x1F } else { 0x00 };
            canonical
        });
        for unit in record.config_obu_units() {
            if unit.is_err() {
                break;
            }
        }
    }
}

fn hevc_extension_sequences(data: &[u8]) {
    let mut strict = HevcParser::new();
    let mut lenient = HevcParser::new().with_extension_sequences(true);
    let mut dpb = HevcDpb::new();
    // Until the lenient parser stores a parameter set the complete one
    // refused, the two hold the same tables.
    let mut same_tables = true;
    for nal in chunks(data) {
        if let Ok(sps) = hevc::parse_sps_nal(nal) {
            assert_eq!(hevc::parse_sps_nal_general(nal), Ok(sps));
        }
        if let Ok(pps) = hevc::parse_pps_nal(nal) {
            assert_eq!(hevc::parse_pps_nal_general(nal), Ok(pps));
        }
        let full = strict.process_nal(nal);
        let head = lenient.process_nal(nal);
        match (&full, &head) {
            // What the complete parser accepts, the lenient one
            // accepts alike.
            (Ok(a), Ok(b)) if same_tables => assert_eq!(a, b),
            (Ok(a), Err(e)) if same_tables => panic!("{a:?} refused when lenient: {e}"),
            (Err(_), Ok(HevcEvent::Sps(_) | HevcEvent::Pps(_))) => same_tables = false,
            (Err(e), Ok(HevcEvent::Slice(s))) if same_tables => {
                panic!("head-only {} without an extension: {e}", s.header.head_only)
            }
            _ => {}
        }
        let Ok(HevcEvent::Slice(slice)) = head else {
            continue;
        };
        let (sps, pps) = lenient.active(&slice).expect("a slice event has its sets");
        let h = &slice.header;
        if !h.dependent_slice_segment_flag {
            let again = parse_slice_segment_header_head(nal, sps, pps, None)
                .expect("the parser just read this head");
            assert_eq!(again.slice_pic_order_cnt_lsb, h.slice_pic_order_cnt_lsb);
            assert_eq!(again.short_term_rps, h.short_term_rps);
            assert_eq!(again.long_term_refs, h.long_term_refs);
            assert_eq!(again.slice_type, h.slice_type);
            assert!(again.head_only);
            assert_eq!(
                peek_slice_pic_order_cnt_lsb(nal, sps, pps),
                Ok(h.slice_pic_order_cnt_lsb)
            );
            if !h.head_only {
                assert_eq!(
                    parse_slice_segment_header(nal, sps, pps, None).as_ref(),
                    Ok(h)
                );
            }
        } else {
            assert!(peek_slice_pic_order_cnt_lsb(nal, sps, pps).is_err());
        }
        assert!(h.slice_pic_order_cnt_lsb < 1 << 16);
        assert!(h.long_term_refs.len() <= 32);
        if slice.first_of_picture
            && !h.dependent_slice_segment_flag
            && let Ok(picture) = dpb.begin_picture(sps, h)
            && !picture.skip
        {
            let _ = dpb.finish_picture();
            assert!(dpb.references().count() <= 17);
        }
        // A head cut anywhere is an error or the same head, never a
        // header made of the zeros past the end.
        for cut in [3, nal.len() / 2, nal.len().saturating_sub(1)] {
            match parse_slice_segment_header_head(&nal[..cut.min(nal.len())], sps, pps, None) {
                Ok(_) | Err(BitstreamError::UnexpectedEnd(_) | BitstreamError::InvalidData(_)) => {}
                Err(e) => panic!("cut head: {e}"),
            }
        }
    }
}
