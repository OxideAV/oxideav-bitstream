//! H.266 stream front-end against the JVET conformance bitstreams
//! staged in the workspace `docs/video/h266/conformance/streams/`.
//!
//! Every stream ships an `.opl` sidecar: one line per output picture, in
//! output order, with its layer, picture order count and cropped size.
//! The test walks each `.bit` with [`VvcParser`] and [`VvcPocState`]
//! only — no decoding — and checks that the order counts and picture
//! sizes it derives match the sidecar for every listed output layer.
//!
//! The streams are not redistributable and live outside this crate;
//! when the directory is absent (a checkout of the crate alone, CI) the
//! test has nothing to compare and says so.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use oxideav_bitstream::h266::poc::VvcPocState;
use oxideav_bitstream::h266::stream::{VvcEvent, VvcParser};
use oxideav_bitstream::h266::{NAL_TYPE_RASL, split_annex_b};

fn streams_dir() -> Option<PathBuf> {
    let dir =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/video/h266/conformance/streams");
    dir.is_dir().then_some(dir)
}

type Picture = (i64, u32, u32);

/// Parse the output list strictly. Some streams output only an enhancement
/// layer, and some list several output layers interleaved.
fn expected_pictures(opl: &Path) -> BTreeMap<u8, Vec<Picture>> {
    let mut layers: BTreeMap<u8, Vec<Picture>> = BTreeMap::new();
    for line in std::fs::read_to_string(opl)
        .unwrap()
        .lines()
        .filter(|l| !l.trim().is_empty())
    {
        let mut f = line.split(',').map(str::trim);
        let layer = f.next().unwrap().parse().unwrap();
        let poc = f.next().unwrap().parse().unwrap();
        let w = f.next().unwrap().parse().unwrap();
        let h = f.next().unwrap().parse().unwrap();
        layers.entry(layer).or_default().push((poc, w, h));
    }
    assert!(!layers.is_empty(), "empty output list: {opl:?}");
    layers
}

/// Output order within each coded layer video sequence.
fn parsed_pictures(data: &[u8], layer: u8) -> Result<Vec<Picture>, String> {
    let mut parser = VvcParser::for_layer(layer).map_err(|e| e.to_string())?;
    let mut poc = VvcPocState::new();
    let mut out = Vec::new();
    let mut sequence: Vec<(i64, u32, u32)> = Vec::new();
    for nal in split_annex_b(data) {
        match parser.process_nal(nal).map_err(|e| e.to_string())? {
            VvcEvent::EndOfSequence => poc.end_of_sequence(),
            VvcEvent::Slice(s) if s.first_of_picture => {
                let sps = parser.sps(s.sps_id).ok_or("slice without SPS")?;
                let p = poc
                    .next(sps, s.nal_unit_type, s.temporal_id, &s.picture_header)
                    .map_err(|e| e.to_string())?;
                if p.starts_sequence {
                    sequence.sort();
                    out.append(&mut sequence);
                }
                assert!(!p.skipped_rasl || s.nal_unit_type == NAL_TYPE_RASL);
                if !p.skipped_rasl {
                    let (w, h) = s.cropped_size.ok_or("missing picture dimensions")?;
                    sequence.push((p.pic_order_cnt_val, w, h));
                }
            }
            _ => {}
        }
    }
    sequence.sort();
    out.append(&mut sequence);
    Ok(out)
}

#[test]
fn order_counts_match_the_conformance_sidecars() {
    let Some(dir) = streams_dir() else {
        eprintln!("docs/video/h266/conformance/streams not present: nothing compared");
        return;
    };
    let mut names: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|x| x == "bit"))
        .collect();
    names.sort();
    let mut compared = 0;
    let mut layers = 0;
    for bit in &names {
        let data = std::fs::read(bit).unwrap();
        for (layer, want) in expected_pictures(&bit.with_extension("opl")) {
            let got = parsed_pictures(&data, layer)
                .unwrap_or_else(|e| panic!("{bit:?} layer {layer}: {e}"));
            assert_eq!(got, want, "{bit:?} layer {layer}");
            compared += got.len();
            layers += 1;
        }
    }
    eprintln!(
        "{compared} pictures across {layers} output layers and {} streams exact",
        names.len()
    );
}
