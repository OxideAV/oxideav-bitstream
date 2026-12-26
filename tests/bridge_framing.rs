//! Framing a hardware bridge does around its decode session, on real
//! streams: access unit boundaries without parameter sets, tolerant
//! length-prefixed samples, MPEG-2 and MPEG-4 Part 2 elementary
//! streams cut into pictures, the MPEG-4 Video Object Layer, JPEG
//! frame headers, and the AV1 sequence header OBU with its `av1C`
//! record.
//!
//! The fixtures come from reference encoders run as black-box CLI
//! tools; expected values are what `ffprobe -show_streams
//! -show_frames` reports for the same files, and for `av1C` the box
//! `ffmpeg -c copy` writes into an MP4 file.

use std::path::Path;

use oxideav_bitstream::av1::av1c::{Av1CodecConfigurationRecord, write_av1c};
use oxideav_bitstream::av1::sequence::parse_sequence_header_obu;
use oxideav_bitstream::av1::{self, OBU_SEQUENCE_HEADER, OBU_TEMPORAL_DELIMITER};
use oxideav_bitstream::h264::stream::{H264Event, H264Parser};
use oxideav_bitstream::hevc::stream::{HevcEvent, HevcParser};
use oxideav_bitstream::nal::{
    AccessUnitTracker, LengthPrefixError, NalCodec, access_unit_ranges, annex_b_to_length_prefixed,
    split_length_prefixed, walk_length_prefixed,
};
use oxideav_bitstream::{BitstreamError, h264, hevc, ivf, jpeg, mpeg2, mpeg4part2};

fn fixture(name: &str) -> Vec<u8> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name);
    std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn fixtures_in(dir: &str, extension: &str) -> Vec<String> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let mut names: Vec<String> = std::fs::read_dir(root.join(dir))
        .unwrap()
        .filter_map(|e| Some(e.ok()?.file_name().to_string_lossy().into_owned()))
        .filter(|n| n.ends_with(extension))
        .map(|n| format!("{dir}/{n}"))
        .collect();
    names.sort();
    names
}

// ─────────────────────────── Access units ────────────────────────────────────

/// Each access unit the stateless tracker cuts holds exactly one first
/// slice of a picture, as the stream parser — which reads complete
/// slice headers against the parameter sets — tells them.
#[test]
fn h264_access_units_match_the_stream_parser() {
    let mut names = fixtures_in("h264", ".h264");
    names.push("bridge/h264_bt2020_pq_open_gop.h264".into());
    names.push("h264_baseline_320x240_1frame.h264".into());
    names.push("h264_high_320x240_1frame.h264".into());
    let mut pictures = 0;
    for name in names {
        let stream = fixture(&name);
        let nals = h264::stream::nal_units(&stream);
        if nals.is_empty() {
            continue;
        }
        let mut parser = H264Parser::new();
        let first: Vec<bool> = nals
            .iter()
            .map(|nal| {
                matches!(parser.process_nal(nal), Ok(H264Event::Slice(s)) if s.first_of_picture)
            })
            .collect();
        let ranges = access_unit_ranges(NalCodec::H264, &nals);
        assert_eq!(ranges.first().map(|r| r.start), Some(0), "{name}");
        assert_eq!(ranges.last().map(|r| r.end), Some(nals.len()), "{name}");
        for (i, range) in ranges.iter().enumerate() {
            assert_eq!(
                first[range.clone()].iter().filter(|&&f| f).count(),
                1,
                "{name}: access unit {i} ({range:?})"
            );
            if let Some(next) = ranges.get(i + 1) {
                assert_eq!(range.end, next.start, "{name}");
            }
        }
        // The first-slice test alone agrees with the parser on every
        // slice of these streams.
        for (nal, &f) in nals.iter().zip(&first) {
            if NalCodec::H264.is_vcl(nal[0] & 0x1F) {
                assert_eq!(NalCodec::H264.starts_picture(nal), f, "{name}");
            }
        }
        pictures += ranges.len();
    }
    assert!(pictures > 150, "{pictures} pictures");
}

#[test]
fn hevc_access_units_match_the_stream_parser() {
    let mut names = fixtures_in("hevc", ".h265");
    names.push("bridge/hevc_bt2020_hlg.h265".into());
    names.push("hevc_main_320x240_1frame.h265".into());
    let mut pictures = 0;
    for name in names {
        let stream = fixture(&name);
        let nals = hevc::stream::nal_units(&stream);
        let mut parser = HevcParser::new();
        let first: Vec<bool> = nals
            .iter()
            .map(|nal| {
                matches!(parser.process_nal(nal), Ok(HevcEvent::Slice(s)) if s.first_of_picture)
            })
            .collect();
        let ranges = access_unit_ranges(NalCodec::Hevc, &nals);
        for (i, range) in ranges.iter().enumerate() {
            assert_eq!(
                first[range.clone()].iter().filter(|&&f| f).count(),
                1,
                "{name}: access unit {i} ({range:?})"
            );
        }
        // Fed one at a time, with the parameter sets withheld: the
        // boundaries do not depend on them.
        let mut tracker = AccessUnitTracker::new(NalCodec::Hevc);
        let mut units = 0;
        for nal in &nals {
            let t = (nal[0] >> 1) & 0x3F;
            if !(32..=34).contains(&t) && tracker.push(nal) {
                units += 1;
            }
        }
        assert_eq!(units, ranges.len(), "{name}");
        pictures += ranges.len();
    }
    assert!(pictures > 80, "{pictures} pictures");
}

/// H.266: the conformance bitstreams staged in the workspace docs (not
/// redistributable, absent from a checkout of the crate alone). On the
/// single-layer streams every access unit holds one picture, as the
/// stream parser tells them.
#[test]
fn vvc_access_units_match_the_stream_parser() {
    use oxideav_bitstream::h266::stream::{VvcEvent, VvcParser};
    let dir =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/video/h266/conformance/streams");
    let Ok(entries) = std::fs::read_dir(&dir) else {
        eprintln!("docs/video/h266/conformance/streams not present: nothing compared");
        return;
    };
    let mut paths: Vec<_> = entries
        .filter_map(|e| Some(e.ok()?.path()))
        .filter(|p| p.extension().is_some_and(|x| x == "bit"))
        .collect();
    paths.sort();
    let (mut streams, mut pictures) = (0, 0);
    for path in paths {
        let data = std::fs::read(&path).unwrap();
        let nals: Vec<&[u8]> = oxideav_bitstream::h266::split_annex_b(&data)
            .into_iter()
            .filter(|n| n.len() >= 2)
            .collect();
        if nals.iter().any(|n| NalCodec::Vvc.layer_id(n) != Some(0)) {
            continue;
        }
        let mut parser = VvcParser::new();
        let mut readable = true;
        let first: Vec<bool> = nals
            .iter()
            .map(|nal| match parser.process_nal(nal) {
                Ok(VvcEvent::Slice(s)) => s.first_of_picture,
                Ok(_) => false,
                Err(_) => {
                    readable &= !NalCodec::Vvc.is_vcl(nal[1] >> 3);
                    false
                }
            })
            .collect();
        if !readable {
            continue;
        }
        let ranges = access_unit_ranges(NalCodec::Vvc, &nals);
        for (i, range) in ranges.iter().enumerate() {
            assert_eq!(
                first[range.clone()].iter().filter(|&&f| f).count(),
                1,
                "{}: access unit {i} ({range:?})",
                path.display()
            );
        }
        streams += 1;
        pictures += ranges.len();
    }
    eprintln!("{streams} single-layer streams, {pictures} access units");
    assert!(streams > 0);
}

// ─────────────────────────── Length-prefixed samples ─────────────────────────

#[test]
fn a_cut_sample_keeps_its_whole_units() {
    let stream = fixture("bridge/h264_bt2020_pq_open_gop.h264");
    let nals = h264::stream::nal_units(&stream);
    for size in [2usize, 3, 4] {
        let sample = annex_b_to_length_prefixed(&stream, size).unwrap();
        let whole = split_length_prefixed(&sample, size).unwrap();
        assert_eq!(whole.len(), h264::split_annex_b(&stream).len());
        let mut cuts = 0;
        for cut in (0..sample.len()).step_by(7).chain([sample.len()]) {
            let walk = walk_length_prefixed(&sample[..cut], size);
            // The units are the leading ones of the whole sample.
            assert_eq!(walk.nals, whole[..walk.nals.len()], "cut {cut}");
            match walk.error {
                None => assert_eq!(walk.consumed, cut),
                Some(LengthPrefixError::Overrun {
                    offset,
                    declared,
                    available,
                }) => {
                    assert_eq!(offset, walk.consumed);
                    assert_eq!(declared, whole[walk.nals.len()].len());
                    assert_eq!(available, cut - offset - size);
                    assert!(available < declared);
                    cuts += 1;
                }
                Some(LengthPrefixError::TruncatedPrefix { offset, available }) => {
                    assert_eq!(offset, walk.consumed);
                    assert_eq!(available, cut - offset);
                    cuts += 1;
                }
                Some(e) => panic!("cut {cut}: {e}"),
            }
            assert_eq!(
                split_length_prefixed(&sample[..cut], size).is_ok(),
                walk.is_complete()
            );
        }
        assert!(cuts > 10);
    }
    assert!(nals.len() > 10);
}

// ─────────────────────────── MPEG-2 ──────────────────────────────────────────

#[test]
fn mpeg2_stream_splits_into_its_pictures() {
    let stream = fixture("bridge/mpeg2_interlaced_tff.m2v");
    let units = mpeg2::split_pictures(&stream);
    assert_eq!(units.concat(), stream);
    // ffprobe -show_frames, in display order: I B B P B B I P — coded
    // as I P B B I B B P.
    let kinds: Vec<u8> = units
        .iter()
        .map(|u| {
            let p = mpeg2::parse_picture(u).unwrap().expect("a picture");
            p.header.picture_coding_type
        })
        .collect();
    assert_eq!(kinds, [1, 2, 3, 3, 1, 3, 3, 2]);
    for (i, unit) in units.iter().enumerate() {
        let codes: Vec<u8> = mpeg2::start_codes(unit).map(|(c, _)| c).collect();
        assert_eq!(codes.iter().filter(|&&c| c == 0).count(), 1, "unit {i}");
        // A unit opens with its picture or with the headers before it.
        assert!(matches!(codes[0], 0x00 | 0xB3 | 0xB8), "unit {i}");
        // The sequence header travels with the I pictures.
        assert_eq!(codes.contains(&0xB3), kinds[i] == 1, "unit {i}");
    }
    let single = fixture("mpeg2_main_320x240_1frame.m2v");
    assert_eq!(mpeg2::split_pictures(&single), [&single[..]]);
    // Any cut of the stream: the units still tile it.
    for cut in (0..stream.len()).step_by(11) {
        assert_eq!(
            mpeg2::split_pictures(&stream[..cut]).concat(),
            stream[..cut]
        );
    }
}

// ─────────────────────────── MPEG-4 Part 2 ───────────────────────────────────

struct Mpeg4Facts {
    name: &'static str,
    profile_and_level: u8,
    size: (u16, u16),
    /// `vop_coding_type` of each VOP in stream order.
    kinds: &'static [u8],
    low_delay: bool,
    interlaced: bool,
    par: Option<(u8, u8)>,
}

/// ffprobe: Simple Profile L1 34x18, 6 frames I P P P I P; Advanced
/// Simple Profile L1 48x32 at 30000/1001, has_b_frames=1, display
/// order I B B P B B I; Simple Profile 64x48, sample aspect ratio
/// 4:3, interlaced_frame=1 on all three frames.
const MPEG4: [Mpeg4Facts; 3] = [
    Mpeg4Facts {
        name: "mpeg4part2/simple_34x18.m4v",
        profile_and_level: 0x01,
        size: (34, 18),
        kinds: &[0, 1, 1, 1, 0, 1],
        low_delay: true,
        interlaced: false,
        par: None,
    },
    Mpeg4Facts {
        name: "mpeg4part2/asp_bframes_48x32.m4v",
        profile_and_level: 0xF1,
        size: (48, 32),
        kinds: &[0, 1, 2, 2, 0, 2, 2],
        low_delay: false,
        interlaced: false,
        par: None,
    },
    Mpeg4Facts {
        name: "mpeg4part2/interlaced_64x48_par.m4v",
        profile_and_level: 0x01,
        size: (64, 48),
        kinds: &[0, 1, 1],
        low_delay: true,
        interlaced: true,
        par: Some((4, 3)),
    },
];

#[test]
fn mpeg4_stream_splits_into_its_vops() {
    for facts in &MPEG4 {
        let name = facts.name;
        let stream = fixture(name);
        let units = mpeg4part2::split_vops(&stream);
        assert_eq!(units.concat(), stream, "{name}");
        let kinds: Vec<u8> = units
            .iter()
            .map(|u| mpeg4part2::vop_coding_type(u).expect("a VOP"))
            .collect();
        assert_eq!(kinds, facts.kinds, "{name}");
        for (i, unit) in units.iter().enumerate() {
            let vops = mpeg4part2::start_codes(unit)
                .filter(|&(c, _)| c == mpeg4part2::START_CODE_VOP)
                .count();
            assert_eq!(vops, 1, "{name}: unit {i}");
        }

        // The first unit carries the stream's configuration.
        let headers = mpeg4part2::headers_before_first_vop(units[0]).expect("headers");
        assert!(mpeg4part2::has_video_object_layer(headers));
        assert!(headers.len() < units[0].len());
        assert_eq!(
            mpeg4part2::profile_and_level_indication(headers),
            Some(facts.profile_and_level),
            "{name}"
        );
        let vol = mpeg4part2::find_video_object_layer(headers)
            .unwrap()
            .expect("a video object layer");
        assert_eq!(
            vol,
            mpeg4part2::find_video_object_layer(&stream)
                .unwrap()
                .unwrap()
        );
        assert_eq!((vol.width, vol.height), facts.size, "{name}");
        assert_eq!(
            vol.video_object_layer_shape,
            mpeg4part2::VOL_SHAPE_RECTANGULAR
        );
        assert_eq!(vol.chroma_format, Some(1), "{name}: 4:2:0");
        assert_eq!(vol.low_delay, Some(facts.low_delay), "{name}");
        assert_eq!(vol.may_have_b_vops(), facts.kinds.contains(&2), "{name}");
        assert_eq!(vol.interlaced, facts.interlaced, "{name}");
        assert_eq!(vol.par, facts.par, "{name}");
        assert!(vol.vop_time_increment_resolution > 0);
        // The encoder repeats the configuration before each I-VOP:
        // such a unit states the same layer; the others have none.
        for (unit, &kind) in units.iter().zip(facts.kinds) {
            let config = mpeg4part2::configuration_headers(unit);
            if kind == mpeg4part2::VOP_CODING_TYPE_I {
                assert_eq!(
                    mpeg4part2::find_video_object_layer(config),
                    Ok(Some(vol)),
                    "{name}"
                );
            } else {
                assert!(config.is_empty(), "{name}");
                assert_eq!(mpeg4part2::headers_before_first_vop(unit), None);
            }
        }
        // Any cut of the stream: no panic, the units tile it, and the
        // layer header is whole, absent or cut short.
        for cut in 0..stream.len().min(96) {
            assert_eq!(
                mpeg4part2::split_vops(&stream[..cut]).concat(),
                stream[..cut]
            );
            match mpeg4part2::find_video_object_layer(&stream[..cut]) {
                Ok(Some(v)) => assert_eq!(v, vol, "{name}: cut {cut}"),
                Ok(None) | Err(BitstreamError::UnexpectedEnd(_)) => {}
                Err(e) => panic!("{name}: cut {cut}: {e}"),
            }
        }
    }
}

// ─────────────────────────── JPEG ────────────────────────────────────────────

#[test]
fn jpeg_frame_headers_of_encoder_output() {
    // ffprobe: mjpeg (Baseline) 34x18, pix_fmt yuvj420p / yuvj422p /
    // yuvj444p. The encoder writes luma factors 2x2, 2x2 and 1x2.
    let rows = [
        ("jpeg/yuvj420p_34x18.jpg", (2, 2), (2, 2), (17, 9)),
        ("jpeg/yuvj422p_34x18.jpg", (2, 2), (2, 1), (17, 18)),
        ("jpeg/yuvj444p_34x18.jpg", (1, 2), (1, 1), (34, 18)),
    ];
    for (name, luma, ratio, chroma_size) in rows {
        let data = fixture(name);
        let h = jpeg::find_frame_header(&data)
            .unwrap()
            .expect("a frame header");
        assert!(
            h.is_baseline() && !h.is_progressive() && !h.is_arithmetic(),
            "{name}"
        );
        assert_eq!((h.precision, h.width, h.height), (8, 34, 18), "{name}");
        assert_eq!(h.components.len(), 3, "{name}");
        assert_eq!((h.components[0].h, h.components[0].v), luma, "{name}");
        assert_eq!(h.chroma_subsampling(), Some(ratio), "{name}");
        assert_eq!(h.component_size(0), Some((34, 18)), "{name}");
        assert_eq!(h.component_size(1), Some(chroma_size), "{name}");
        assert_eq!(h.component_size(2), Some(chroma_size), "{name}");

        // The walk stops at the scan and saw the tables on the way.
        let mut walk = jpeg::segments(&data);
        let markers: Vec<u8> = walk.by_ref().map(|s| s.unwrap().marker).collect();
        assert_eq!(markers.first(), Some(&jpeg::MARKER_SOI));
        assert_eq!(markers.last(), Some(&jpeg::MARKER_SOS));
        assert!(markers.contains(&jpeg::MARKER_DQT) && markers.contains(&jpeg::MARKER_DHT));
        assert!(walk.offset() < data.len());
        assert!(data.ends_with(&[0xFF, jpeg::MARKER_EOI]));
        // Any cut: the header, nothing yet, or a segment cut short.
        for cut in 0..data.len() {
            match jpeg::find_frame_header(&data[..cut]) {
                Ok(Some(got)) => assert_eq!(got, h),
                Ok(None) | Err(BitstreamError::UnexpectedEnd(_)) => {}
                Err(e) => panic!("{name}: cut {cut}: {e}"),
            }
        }
    }
}

// ─────────────────────────── AV1 ─────────────────────────────────────────────

/// The four header bytes of the `av1C` box `ffmpeg -c copy` writes for
/// the fixtures that are not 8-bit 4:2:0 at level 2.0 (`81 00 0C 00`).
const AV1C_HEADERS: [(&str, [u8; 4]); 3] = [
    ("self_gop_64x64_q60_10bit_mono", [0x81, 0x00, 0x5C, 0x00]),
    ("self_gop_64x64_q60_12bit_420", [0x81, 0x40, 0x6C, 0x00]),
    ("self_gop_64x64_q60_8bit_444", [0x81, 0x20, 0x00, 0x00]),
];

#[test]
fn av1_sequence_header_obu_and_its_record() {
    let names = fixtures_in("av1", ".ivf");
    assert_eq!(names.len(), 40);
    let mut several_points = 0;
    for name in names {
        let data = fixture(&name);
        let (_, frames) = ivf::parse_all(&data).unwrap();
        let unit = frames[0].payload;
        // A temporal unit opens with a temporal delimiter; the
        // sequence header comes next.
        let units: Vec<_> = av1::obu_units(unit).collect::<Result<_, _>>().unwrap();
        assert_eq!(units[0].header.obu_type, OBU_TEMPORAL_DELIMITER, "{name}");
        assert_eq!(units.iter().map(|u| u.obu.len()).sum::<usize>(), unit.len());
        for u in &units {
            assert_eq!(&unit[u.offset..u.offset + u.obu.len()], u.obu);
            assert!(u.obu.ends_with(u.payload));
        }
        let seq = av1::find_sequence_header_obu(unit)
            .unwrap()
            .expect("a sequence header");
        assert_eq!(seq.header.obu_type, OBU_SEQUENCE_HEADER);
        assert_eq!(seq, units[1], "{name}");
        assert_eq!(av1::find_obu(unit, av1::OBU_TILE_LIST), Ok(None));

        let header = parse_sequence_header_obu(seq.payload).unwrap();
        several_points += usize::from(header.operating_points.len() > 1);
        let record = write_av1c(seq.obu).unwrap();
        let stem = name.trim_start_matches("av1/").trim_end_matches(".ivf");
        let expected = AV1C_HEADERS
            .iter()
            .find(|(n, _)| *n == stem)
            .map_or([0x81, 0x00, 0x0C, 0x00], |(_, h)| *h);
        assert_eq!(record[..4], expected, "{name}");
        assert_eq!(&record[4..], seq.obu, "{name}");

        let parsed = Av1CodecConfigurationRecord::parse(&record).unwrap();
        assert_eq!(parsed.seq_profile, header.seq_profile);
        assert_eq!(parsed.bit_depth(), header.color_config.bit_depth);
        assert_eq!(parsed.monochrome, header.color_config.monochrome);
        assert_eq!(parsed.config_obus, seq.obu);
        let config: Vec<_> = parsed.config_obu_units().collect::<Result<_, _>>().unwrap();
        assert_eq!(config.len(), 1);
        assert_eq!(config[0].payload, seq.payload);
        assert_eq!(parsed.write().unwrap(), record);

        // Hostile: every cut of the temporal unit and of the OBU.
        for cut in 0..unit.len().min(64) {
            let _ = av1::find_sequence_header_obu(&unit[..cut]);
            let _ = write_av1c(&unit[..cut]);
        }
        for cut in 0..seq.obu.len() {
            assert!(write_av1c(&seq.obu[..cut]).is_err(), "{name}: cut {cut}");
        }
        // The whole temporal unit is more than one OBU.
        assert!(write_av1c(unit).is_err());
    }
    // The layered fixtures, which the single-operating-point parser of
    // `av1::parse_sequence_header` refuses.
    assert!(several_points >= 2, "{several_points}");
}
