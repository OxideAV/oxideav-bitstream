//! Where pictures and access units begin, told from one NAL unit at a
//! time.
//!
//! The stream parsers ([`crate::h264::stream`], [`crate::hevc::stream`],
//! [`crate::h266::stream`]) find picture boundaries from complete slice
//! headers, which takes the parameter sets. The tests here need
//! neither: they read the NAL unit header and at most the first bit of
//! the slice header, so they keep working on a stream whose parameter
//! sets are missing, refused or not yet seen.
//!
//! * [`NalCodec::starts_picture`] — the unit opens a coded picture;
//! * [`NalCodec::starts_access_unit`] — the unit can only come before
//!   the first VCL unit of an access unit, so after a VCL unit it opens
//!   the next one;
//! * [`AccessUnitTracker`] / [`access_unit_ranges`] — the two combined
//!   over a run of NAL units.

use core::ops::Range;

use super::NalCodec;

impl NalCodec {
    /// `true` for an access unit delimiter (H.264 type 9, H.265
    /// `AUD_NUT` 35, H.266 `AUD_NUT` 20): when present it is the first
    /// NAL unit of its access unit.
    pub fn is_access_unit_delimiter(self, nal_unit_type: u8) -> bool {
        matches!(
            (self, nal_unit_type),
            (NalCodec::H264, 9) | (NalCodec::Hevc, 35) | (NalCodec::Vvc, 20)
        )
    }

    /// Whether `nal` (header included) opens a coded picture, by its
    /// own first syntax element:
    ///
    /// * H.264 — a coded slice or slice data partition A (types 1, 2,
    ///   5) with `first_mb_in_slice` equal to 0 (§7.3.3: the first
    ///   ue(v) of the slice header, so its first bit is set). This is
    ///   the test for streams with one slice group in raster order and
    ///   no redundant pictures; arbitrary slice order and redundant
    ///   coded pictures (Baseline and Extended profiles) need the
    ///   field comparison of §7.4.1.2.4, which
    ///   [`H264Parser`](crate::h264::stream::H264Parser) does. Each
    ///   field of a frame coded as two fields is a picture.
    /// * H.265 — a slice segment (types 0..=9 and 16..=21) with
    ///   `first_slice_segment_in_pic_flag` set (§7.3.6.1, its first
    ///   bit), in any layer.
    /// * H.266 — a picture header NAL unit (`PH_NUT`), or a coded slice
    ///   (types 0..=11) with `sh_picture_header_in_slice_header_flag`
    ///   set (§7.3.7, its first bit; §7.4.2.4.4: such a slice, or the
    ///   first one after a PH NAL unit, is the first of its picture).
    ///
    /// `false` for every other unit, and for one that ends before the
    /// byte the flag is in.
    pub fn starts_picture(self, nal: &[u8]) -> bool {
        let Some(t) = self.nal_unit_type(nal) else {
            return false;
        };
        let first_bit = || nal.get(self.header_len()).is_some_and(|b| b & 0x80 != 0);
        match self {
            NalCodec::H264 => matches!(t, 1 | 2 | 5) && first_bit(),
            NalCodec::Hevc => matches!(t, 0..=9 | 16..=21) && first_bit(),
            NalCodec::Vvc => t == 19 || (t <= 11 && first_bit()),
        }
    }

    /// Whether `nal` (header included) is one of the non-VCL units that
    /// start a new access unit when they follow the last VCL unit of
    /// the previous one:
    ///
    /// * H.264 §7.4.1.2.3 — access unit delimiter (9), SPS (7), PPS
    ///   (8), SEI (6), types 14..=18;
    /// * H.265 §7.4.2.4.4 — with `nuh_layer_id` 0: access unit
    ///   delimiter (35), VPS (32), SPS (33), PPS (34), prefix SEI (39),
    ///   `RSV_NVCL41..44`, `UNSPEC48..55`;
    /// * H.266 §7.4.2.4.3 — AUD (20), OPI (12), DCI (13), VPS (14), SPS
    ///   (15), PPS (16), prefix APS (17), PH (19), prefix SEI (23),
    ///   `RSV_NVCL_26`, `UNSPEC28..29`.
    ///
    /// The first VCL unit of a picture starts one too when none of
    /// these came before it: see [`starts_picture`](Self::starts_picture)
    /// and [`AccessUnitTracker`].
    pub fn starts_access_unit(self, nal: &[u8]) -> bool {
        let Some(t) = self.nal_unit_type(nal) else {
            return false;
        };
        match self {
            NalCodec::H264 => matches!(t, 6..=9 | 14..=18),
            NalCodec::Hevc => {
                self.layer_id(nal) == Some(0) && matches!(t, 32..=35 | 39 | 41..=44 | 48..=55)
            }
            NalCodec::Vvc => matches!(t, 12..=17 | 19 | 20 | 23 | 26 | 28 | 29),
        }
    }
}

/// Access unit boundaries over NAL units fed in decoding order, from
/// [`NalCodec::starts_picture`] and [`NalCodec::starts_access_unit`]
/// alone: no parameter set is read and no state is kept beyond "a
/// coded slice has been seen in this access unit".
///
/// An access unit is one coded picture of the base layer with the
/// non-VCL units around it. NAL units of a layer above the base layer
/// (H.265 / H.266 `nuh_layer_id` > 0) and units too short for their
/// header stay in the access unit they arrive in.
#[derive(Debug, Clone)]
pub struct AccessUnitTracker {
    codec: NalCodec,
    started: bool,
    picture: bool,
}

impl AccessUnitTracker {
    pub fn new(codec: NalCodec) -> Self {
        AccessUnitTracker {
            codec,
            started: false,
            picture: false,
        }
    }

    /// Start over: the next NAL unit opens an access unit.
    pub fn reset(&mut self) {
        self.started = false;
        self.picture = false;
    }

    /// Whether the access unit in progress holds a coded slice yet.
    pub fn has_picture(&self) -> bool {
        self.picture
    }

    /// Take the next NAL unit (header included); `true` when it is the
    /// first of a new access unit. The first unit ever fed is.
    pub fn push(&mut self, nal: &[u8]) -> bool {
        let codec = self.codec;
        let base = match (codec.nal_unit_type(nal), codec.layer_id(nal)) {
            (Some(t), Some(0)) => Some(t),
            _ => None,
        };
        let opens = base.is_some()
            && self.picture
            && (codec.starts_access_unit(nal) || codec.starts_picture(nal));
        let boundary = !self.started || opens;
        if boundary {
            self.started = true;
            self.picture = false;
        }
        if base.is_some_and(|t| codec.is_vcl(t)) {
            self.picture = true;
        }
        boundary
    }
}

/// Group `nals` (decoding order, headers included) into access units
/// with an [`AccessUnitTracker`]: index ranges into `nals`, covering it
/// without gaps. Empty for no units.
pub fn access_unit_ranges(codec: NalCodec, nals: &[&[u8]]) -> Vec<Range<usize>> {
    let mut tracker = AccessUnitTracker::new(codec);
    let mut out = Vec::new();
    let mut start = 0;
    for (i, nal) in nals.iter().enumerate() {
        if tracker.push(nal) && i > start {
            out.push(start..i);
            start = i;
        }
    }
    if !nals.is_empty() {
        out.push(start..nals.len());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn picture_starts_by_first_bit() {
        // H.264: slice (1), partition A (2), IDR (5) with ue(0) first.
        for t in [1u8, 2, 5] {
            assert!(NalCodec::H264.starts_picture(&[0x60 | t, 0x80]));
            assert!(!NalCodec::H264.starts_picture(&[0x60 | t, 0x40]));
            assert!(!NalCodec::H264.starts_picture(&[0x60 | t]));
        }
        // Partitions B / C, SEI, MVC slice extension: never.
        for t in [3u8, 4, 6, 7, 20] {
            assert!(!NalCodec::H264.starts_picture(&[t, 0x80]));
        }
        // H.265: TRAIL_R (1), IDR_W_RADL (19), reserved VCL (22), SPS.
        let hevc = |t: u8, b: u8| [t << 1, 1, b];
        assert!(NalCodec::Hevc.starts_picture(&hevc(1, 0x80)));
        assert!(!NalCodec::Hevc.starts_picture(&hevc(1, 0x7F)));
        assert!(NalCodec::Hevc.starts_picture(&hevc(19, 0xFF)));
        assert!(!NalCodec::Hevc.starts_picture(&hevc(22, 0x80)));
        assert!(!NalCodec::Hevc.starts_picture(&hevc(33, 0x80)));
        assert!(!NalCodec::Hevc.starts_picture(&hevc(1, 0x80)[..2]));
        // H.266: PH, slice with / without the picture header in it.
        let vvc = |t: u8, b: u8| [0, t << 3 | 1, b];
        assert!(NalCodec::Vvc.starts_picture(&vvc(19, 0)));
        assert!(NalCodec::Vvc.starts_picture(&vvc(0, 0x80)));
        assert!(!NalCodec::Vvc.starts_picture(&vvc(0, 0x00)));
        assert!(!NalCodec::Vvc.starts_picture(&vvc(15, 0x80)));
        for codec in [NalCodec::H264, NalCodec::Hevc, NalCodec::Vvc] {
            assert!(!codec.starts_picture(&[]));
            assert!(!codec.starts_access_unit(&[]));
        }
    }

    #[test]
    fn access_unit_openers() {
        let h264: Vec<u8> = (0..32)
            .filter(|&t| NalCodec::H264.starts_access_unit(&[t]))
            .collect();
        assert_eq!(h264, [6, 7, 8, 9, 14, 15, 16, 17, 18]);
        let hevc: Vec<u8> = (0..64)
            .filter(|&t| NalCodec::Hevc.starts_access_unit(&[t << 1, 1]))
            .collect();
        assert_eq!(
            hevc,
            [
                32, 33, 34, 35, 39, 41, 42, 43, 44, 48, 49, 50, 51, 52, 53, 54, 55
            ]
        );
        // The same types in layer 1 belong to the access unit they are in.
        assert!(!NalCodec::Hevc.starts_access_unit(&[35 << 1, 1 << 3 | 1]));
        let vvc: Vec<u8> = (0..32)
            .filter(|&t| NalCodec::Vvc.starts_access_unit(&[0, t << 3 | 1]))
            .collect();
        assert_eq!(vvc, [12, 13, 14, 15, 16, 17, 19, 20, 23, 26, 28, 29]);
        assert!(NalCodec::H264.is_access_unit_delimiter(9));
        assert!(NalCodec::Hevc.is_access_unit_delimiter(35));
        assert!(NalCodec::Vvc.is_access_unit_delimiter(20));
        assert!(!NalCodec::Vvc.is_access_unit_delimiter(9));
    }

    fn ranges(codec: NalCodec, nals: &[&[u8]]) -> Vec<(usize, usize)> {
        access_unit_ranges(codec, nals)
            .into_iter()
            .map(|r| (r.start, r.end))
            .collect()
    }

    #[test]
    fn h264_units() {
        let sps: &[u8] = &[0x67, 0x42];
        let pps: &[u8] = &[0x68, 0xCE];
        let sei: &[u8] = &[0x06, 0x05];
        let idr: &[u8] = &[0x65, 0x88];
        let first: &[u8] = &[0x41, 0x9A];
        let more: &[u8] = &[0x41, 0x1A]; // first_mb_in_slice > 0
        let end: &[u8] = &[0x0A];
        let nals = [sps, pps, idr, more, first, more, sei, first, end, first];
        assert_eq!(
            ranges(NalCodec::H264, &nals),
            [(0, 4), (4, 6), (6, 9), (9, 10)]
        );
        assert!(ranges(NalCodec::H264, &[]).is_empty());
        // Parameter sets and SEI before any slice do not split.
        assert_eq!(ranges(NalCodec::H264, &[sps, pps, sei, sps]), [(0, 4)]);
    }

    #[test]
    fn hevc_units_keep_other_layers() {
        let vps: &[u8] = &[32 << 1, 1, 0];
        let first: &[u8] = &[1 << 1, 1, 0x80];
        let more: &[u8] = &[1 << 1, 1, 0x00];
        let layer1: &[u8] = &[1 << 1, 1 << 3 | 1, 0x80];
        let layer1_pps: &[u8] = &[34 << 1, 1 << 3 | 1, 0x80];
        let suffix_sei: &[u8] = &[40 << 1, 1, 0];
        let aud: &[u8] = &[35 << 1, 1, 0];
        let short: &[u8] = &[1 << 1];
        let nals = [
            vps, first, more, layer1_pps, layer1, suffix_sei, short, aud, first, first,
        ];
        assert_eq!(ranges(NalCodec::Hevc, &nals), [(0, 7), (7, 9), (9, 10)]);
    }

    #[test]
    fn vvc_units() {
        let n = |t: u8, b: u8| [0u8, t << 3 | 1, b];
        let (sps, ph, aud) = (n(15, 0), n(19, 0), n(20, 0));
        let (slice, whole, suffix) = (n(0, 0x00), n(0, 0x80), n(24, 0));
        let nals: [&[u8]; 11] = [
            &sps, &ph, &slice, &slice, &suffix, &ph, &slice, &whole, &whole, &aud, &whole,
        ];
        assert_eq!(
            ranges(NalCodec::Vvc, &nals),
            [(0, 5), (5, 7), (7, 8), (8, 9), (9, 11)]
        );
    }

    #[test]
    fn tracker_restarts() {
        let mut t = AccessUnitTracker::new(NalCodec::H264);
        assert!(t.push(&[0x65, 0x88]));
        assert!(t.has_picture());
        assert!(!t.push(&[0x41, 0x1A]));
        t.reset();
        assert!(!t.has_picture());
        assert!(t.push(&[0x41, 0x1A]));
        assert!(!t.push(&[]));
    }
}
