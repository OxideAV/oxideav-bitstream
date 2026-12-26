//! H.266 stream front-end against the JVET conformance bitstreams
//! staged in the workspace `docs/video/h266/conformance/streams/`.
//!
//! Every stream ships an `.opl` sidecar: one line per output picture, in
//! output order, with its layer, picture order count and cropped size.
//! The test walks each `.bit` with [`VvcParser`] and [`VvcPocState`]
//! only — no decoding — and checks that the order counts and picture
//! sizes it derives are exactly the ones the sidecar lists.
//!
//! The streams are not redistributable and live outside this crate;
//! when the directory is absent (a checkout of the crate alone, CI) the
//! test has nothing to compare and says so.

use std::path::{Path, PathBuf};

use oxideav_bitstream::h266::poc::VvcPocState;
use oxideav_bitstream::h266::stream::{VvcEvent, VvcParser};
use oxideav_bitstream::h266::{NAL_TYPE_RASL, split_annex_b};

fn streams_dir() -> Option<PathBuf> {
    let dir =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/video/h266/conformance/streams");
    dir.is_dir().then_some(dir)
}

/// `(poc, width, height)` of the base-layer lines of an `.opl` file.
fn expected_pictures(opl: &Path) -> Vec<(i64, u32, u32)> {
    let text = std::fs::read_to_string(opl).unwrap();
    text.lines()
        .filter_map(|line| {
            let mut f = line.split(',').map(str::trim);
            let layer: u32 = f.next()?.parse().ok()?;
            let poc = f.next()?.parse().ok()?;
            let w = f.next()?.parse().ok()?;
            let h = f.next()?.parse().ok()?;
            (layer == 0).then_some((poc, w, h))
        })
        .collect()
}

/// Pictures of the base layer in output order: by order count within
/// each coded layer video sequence.
fn parsed_pictures(bit: &Path) -> Result<Vec<(i64, u32, u32)>, String> {
    let data = std::fs::read(bit).unwrap();
    let mut parser = VvcParser::new();
    let mut poc = VvcPocState::new();
    let mut out = Vec::new();
    let mut sequence: Vec<(i64, u32, u32)> = Vec::new();
    for nal in split_annex_b(&data) {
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
                    let (w, h) = (sps.cropped_width(), sps.cropped_height());
                    sequence.push((p.pic_order_cnt_val, w.unwrap_or(0), h.unwrap_or(0)));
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
    let (mut exact, mut counts, mut failed) = (0, 0, Vec::new());
    for bit in &names {
        let name = bit.file_stem().unwrap().to_string_lossy().into_owned();
        let want = expected_pictures(&bit.with_extension("opl"));
        match parsed_pictures(bit) {
            Ok(got) if got == want => exact += 1,
            Ok(got) => {
                if got.len() == want.len() {
                    counts += 1;
                }
                let at = got.iter().zip(&want).position(|(a, b)| a != b);
                failed.push(format!(
                    "{name}: {} pictures, sidecar {}; first difference at {at:?}: {:?} vs {:?}",
                    got.len(),
                    want.len(),
                    at.map(|i| got[i]),
                    at.map(|i| want[i]),
                ));
            }
            Err(e) => failed.push(format!("{name}: {e}")),
        }
    }
    eprintln!(
        "{exact} of {} streams exact, {counts} more with the same picture count",
        names.len()
    );
    for f in &failed {
        eprintln!("  {f}");
    }
    assert!(failed.is_empty(), "{} streams differ", failed.len());
}
