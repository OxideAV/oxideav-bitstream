//! Parameter-set identification and a bounded store of raw
//! parameter-set NAL units, shared by H.264, H.265 and H.266.
//!
//! A decoder front-end has to keep every parameter set a stream has
//! sent — pictures may switch between them at any time — replacing a
//! set when one with the same id arrives. The ids are small by
//! specification:
//!
//! | codec | VPS | SPS | PPS | clause |
//! |-------|-----|-----|-----|--------|
//! | H.264 | —   | 0..=31 | 0..=255 | ITU-T H.264 §7.4.2.1.1, §7.4.2.2 |
//! | H.265 | 0..=15 | 0..=15 | 0..=63 | ITU-T H.265 §7.4.3.1, §7.4.3.2.1, §7.4.3.3.1 |
//! | H.266 | 0..=15 | 0..=15 | 0..=63 | ITU-T H.266 §7.4.3.3, §7.4.3.4, §7.4.3.5 |
//!
//! so [`ParameterSetStore`] is a fixed table per kind, indexed by id:
//! a stream cannot make it grow, whatever it sends, and filing a set is
//! one bounded id read plus one slot write. An id above its limit is an
//! error, never a new slot.

use super::scan::rbsp_head;
use crate::BitstreamError;
use crate::bit_reader::BitReader;

/// The NAL-unit codecs of this crate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum NalCodec {
    /// ITU-T H.264 | ISO/IEC 14496-10 (one-byte NAL unit header).
    H264,
    /// ITU-T H.265 | ISO/IEC 23008-2 (two-byte NAL unit header).
    Hevc,
    /// ITU-T H.266 | ISO/IEC 23090-3 (two-byte NAL unit header).
    Vvc,
}

/// Which parameter set a NAL unit is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ParameterSetKind {
    /// Video parameter set (H.265, H.266).
    Vps,
    /// Sequence parameter set.
    Sps,
    /// Picture parameter set.
    Pps,
}

impl ParameterSetKind {
    /// The three kinds, in the order a decoder needs them.
    pub const ALL: [ParameterSetKind; 3] = [
        ParameterSetKind::Vps,
        ParameterSetKind::Sps,
        ParameterSetKind::Pps,
    ];

    fn index(self) -> usize {
        match self {
            ParameterSetKind::Vps => 0,
            ParameterSetKind::Sps => 1,
            ParameterSetKind::Pps => 2,
        }
    }
}

/// Identity of a parameter-set NAL unit: what it is, its id, the layer
/// it belongs to and — for a PPS — the SPS it refers to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct ParameterSetRef {
    pub kind: ParameterSetKind,
    /// `seq_parameter_set_id`, `pic_parameter_set_id`,
    /// `vps_video_parameter_set_id` and their H.265 / H.266 namesakes;
    /// always below [`NalCodec::id_count`].
    pub id: u8,
    /// `nuh_layer_id` (0 for H.264).
    pub layer_id: u8,
    /// For a PPS: the id of the SPS it refers to (range-checked like
    /// an SPS id). `None` for the other kinds.
    pub sps_id: Option<u8>,
}

impl NalCodec {
    /// Bytes of NAL unit header (H.264 §7.3.1: 1; H.265 §7.3.1.2 and
    /// H.266 §7.3.1.2: 2).
    pub fn header_len(self) -> usize {
        match self {
            NalCodec::H264 => 1,
            NalCodec::Hevc | NalCodec::Vvc => 2,
        }
    }

    /// `nal_unit_type` of a NAL unit (header included); `None` when
    /// the unit is shorter than its header.
    pub fn nal_unit_type(self, nal: &[u8]) -> Option<u8> {
        let header = nal.get(..self.header_len())?;
        Some(match self {
            NalCodec::H264 => header[0] & 0x1F,
            NalCodec::Hevc => (header[0] >> 1) & 0x3F,
            NalCodec::Vvc => header[1] >> 3,
        })
    }

    /// `nuh_layer_id` of a NAL unit (H.265 §7.3.1.2: six bits across
    /// the two header bytes; H.266 §7.3.1.2: the low six bits of the
    /// first). 0 for H.264. `None` when the unit is shorter than its
    /// header.
    pub fn layer_id(self, nal: &[u8]) -> Option<u8> {
        let header = nal.get(..self.header_len())?;
        Some(match self {
            NalCodec::H264 => 0,
            NalCodec::Hevc => (header[0] & 1) << 5 | header[1] >> 3,
            NalCodec::Vvc => header[0] & 0x3F,
        })
    }

    /// `true` for the NAL unit types that carry slice data (H.264
    /// Table 7-1: 1..=5; H.265 Table 7-1: 0..=31; H.266 Table 5:
    /// 0..=11).
    pub fn is_vcl(self, nal_unit_type: u8) -> bool {
        match self {
            NalCodec::H264 => (1..=5).contains(&nal_unit_type),
            NalCodec::Hevc => nal_unit_type <= 31,
            NalCodec::Vvc => nal_unit_type <= 11,
        }
    }

    /// The parameter-set kind a `nal_unit_type` denotes, if any (H.264:
    /// 7 SPS, 8 PPS; H.265: 32 VPS, 33 SPS, 34 PPS; H.266: 14 VPS,
    /// 15 SPS, 16 PPS).
    pub fn parameter_set_kind(self, nal_unit_type: u8) -> Option<ParameterSetKind> {
        use ParameterSetKind::{Pps, Sps, Vps};
        match (self, nal_unit_type) {
            (NalCodec::H264, 7) | (NalCodec::Hevc, 33) | (NalCodec::Vvc, 15) => Some(Sps),
            (NalCodec::H264, 8) | (NalCodec::Hevc, 34) | (NalCodec::Vvc, 16) => Some(Pps),
            (NalCodec::Hevc, 32) | (NalCodec::Vvc, 14) => Some(Vps),
            _ => None,
        }
    }

    /// How many ids a kind has: one more than the largest value the
    /// specification allows (see the [module table](self)). 0 for an
    /// H.264 VPS, which does not exist.
    pub fn id_count(self, kind: ParameterSetKind) -> usize {
        use ParameterSetKind::{Pps, Sps, Vps};
        match (self, kind) {
            (NalCodec::H264, Vps) => 0,
            (NalCodec::H264, Sps) => 32,
            (NalCodec::H264, Pps) => 256,
            (_, Vps | Sps) => 16,
            (_, Pps) => 64,
        }
    }

    /// Identify a parameter-set NAL unit (header included, emulation
    /// prevention in place) by reading no further than its id:
    ///
    /// * H.264 SPS §7.3.2.1.1 — `profile_idc`, the constraint byte and
    ///   `level_idc`, then `seq_parameter_set_id` ue(v); PPS §7.3.2.2 —
    ///   `pic_parameter_set_id` ue(v), `seq_parameter_set_id` ue(v).
    /// * H.265 VPS §7.3.2.1 — `vps_video_parameter_set_id` u(4); SPS
    ///   §7.3.2.2.1 — the id follows `profile_tier_level()` (§7.3.3),
    ///   whose length depends on `sps_max_sub_layers_minus1` and the
    ///   sub-layer presence flags; PPS §7.3.2.3.1 —
    ///   `pps_pic_parameter_set_id` ue(v), `pps_seq_parameter_set_id`
    ///   ue(v). In a layer above the base layer the SPS may be the
    ///   short multilayer form (§F.7.3.2.2.1, `MultiLayerExtSpsFlag`),
    ///   whose id follows its first seven bits.
    /// * H.266 VPS §7.3.2.3 / SPS §7.3.2.4 — the id is the first u(4);
    ///   PPS §7.3.2.5 — `pps_pic_parameter_set_id` u(6),
    ///   `pps_seq_parameter_set_id` u(4).
    ///
    /// `Ok(None)` for any other NAL unit type. An id above its
    /// specified range, or a unit that ends before its id, is an error.
    /// No allocation; at most 128 bytes are examined.
    pub fn parameter_set(self, nal: &[u8]) -> Result<Option<ParameterSetRef>, BitstreamError> {
        let (Some(t), Some(layer_id)) = (self.nal_unit_type(nal), self.layer_id(nal)) else {
            return Err(BitstreamError::unexpected_end(
                "NAL unit shorter than its header",
            ));
        };
        let Some(kind) = self.parameter_set_kind(t) else {
            return Ok(None);
        };
        // The H.265 SPS id sits behind profile_tier_level(): up to
        // 792 bits. Every other id is within the first 12 bytes.
        let payload = &nal[self.header_len()..];
        let (long, short);
        let rbsp: &[u8] = if (self, kind) == (NalCodec::Hevc, ParameterSetKind::Sps) {
            long = rbsp_head::<128>(payload);
            &long.0[..long.1]
        } else {
            short = rbsp_head::<16>(payload);
            &short.0[..short.1]
        };
        let mut r = BitReader::new(rbsp);
        let limit = |kind| self.id_count(kind) as u32 - 1;
        let mut sps_id = None;
        let id = match (self, kind) {
            (NalCodec::H264, ParameterSetKind::Sps) => {
                r.skip(24);
                r.ue_strict()?
            }
            (NalCodec::H264 | NalCodec::Hevc, ParameterSetKind::Pps) => {
                let id = r.ue_strict()?;
                sps_id = Some(r.ue_strict()?);
                id
            }
            (NalCodec::Hevc, ParameterSetKind::Sps) => {
                r.skip(4); // sps_video_parameter_set_id
                let max_sub_layers_minus1 = r.u(3);
                // §F.7.3.2.2.1: in a layer above the base layer the
                // three bits are sps_ext_or_max_sub_layers_minus1, and
                // 7 (MultiLayerExtSpsFlag) means the id comes next.
                if layer_id == 0 || max_sub_layers_minus1 != 7 {
                    r.skip(1); // sps_temporal_id_nesting_flag
                    // profile_tier_level( 1, sps_max_sub_layers_minus1 ):
                    // 88 bits of general profile, general_level_idc.
                    r.skip(96);
                    let mut sub_layer_bits = 0;
                    for _ in 0..max_sub_layers_minus1 {
                        // sub_layer_profile_present_flag: 88 bits
                        // follow; sub_layer_level_present_flag: 8.
                        sub_layer_bits += 88 * r.u(1) as usize;
                        sub_layer_bits += 8 * r.u(1) as usize;
                    }
                    if max_sub_layers_minus1 > 0 {
                        // reserved_zero_2bits up to eight sub-layers.
                        r.skip(2 * (8 - max_sub_layers_minus1 as usize));
                    }
                    r.skip(sub_layer_bits);
                }
                r.ue_strict()?
            }
            (NalCodec::Vvc, ParameterSetKind::Pps) => {
                let id = r.u(6);
                sps_id = Some(r.u(4));
                id
            }
            (_, ParameterSetKind::Vps | ParameterSetKind::Sps) => r.u(4),
        };
        if r.bit_pos() > r.total_bits() {
            return Err(BitstreamError::unexpected_end(
                "parameter set ends before its id",
            ));
        }
        if id > limit(kind) || sps_id.is_some_and(|s| s > limit(ParameterSetKind::Sps)) {
            return Err(BitstreamError::invalid(format!(
                "parameter set id {id} (SPS {sps_id:?}) outside its specified range"
            )));
        }
        Ok(Some(ParameterSetRef {
            kind,
            id: id as u8,
            layer_id,
            sps_id: sps_id.map(|s| s as u8),
        }))
    }
}

/// Largest parameter-set NAL unit [`ParameterSetStore`] keeps unless
/// told otherwise: what the 16-bit length of a decoder configuration
/// record can carry (ISO/IEC 14496-15 §5.3.2.1.2, §8.3.2.1.2,
/// §11.2.4.2.2).
pub const DEFAULT_MAX_PARAMETER_SET_LEN: usize = 65_535;

/// What [`ParameterSetStore::file`] did with a NAL unit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Filed {
    /// Not a parameter set; nothing stored.
    NotParameterSet,
    /// A parameter set of a layer above the base layer; nothing stored
    /// (the store holds the base layer, `nuh_layer_id` 0).
    OtherLayer(ParameterSetRef),
    /// Byte-identical to the set already held under that id.
    Unchanged(ParameterSetRef),
    /// Stored under an id that was free.
    Added(ParameterSetRef),
    /// Replaced a different set with the same id.
    Replaced(ParameterSetRef),
}

impl Filed {
    /// `true` when the stored sets differ from before the call.
    pub fn changed(&self) -> bool {
        matches!(self, Filed::Added(_) | Filed::Replaced(_))
    }
}

/// One slot per id of a kind.
type Slots = Box<[Option<Box<[u8]>>]>;

/// The raw parameter-set NAL units of one stream's base layer, by kind
/// and id.
///
/// Bounded by construction: one slot per id the specification allows
/// (see the [module table](self)) and a size limit per NAL unit, so the
/// store never holds more than [`ParameterSetStore::capacity`] sets nor
/// more than `capacity × max_len` bytes, however many parameter sets a
/// stream sends and whatever ids it claims.
#[derive(Debug, Clone)]
pub struct ParameterSetStore {
    codec: NalCodec,
    /// Slots by kind, then id.
    sets: [Slots; 3],
    max_len: usize,
}

impl ParameterSetStore {
    /// An empty store for `codec`, keeping NAL units of up to
    /// [`DEFAULT_MAX_PARAMETER_SET_LEN`] bytes.
    pub fn new(codec: NalCodec) -> Self {
        ParameterSetStore {
            codec,
            sets: ParameterSetKind::ALL.map(|kind| vec![None; codec.id_count(kind)].into()),
            max_len: DEFAULT_MAX_PARAMETER_SET_LEN,
        }
    }

    /// Change the largest NAL unit the store accepts.
    pub fn with_max_len(mut self, max_len: usize) -> Self {
        self.max_len = max_len;
        self
    }

    /// The codec the store was made for.
    pub fn codec(&self) -> NalCodec {
        self.codec
    }

    /// Number of slots: the most sets the store can ever hold.
    pub fn capacity(&self) -> usize {
        self.sets.iter().map(|s| s.len()).sum()
    }

    /// File a NAL unit (header included). A parameter set of the base
    /// layer takes the slot of its id, replacing what was there; other
    /// NAL units and other layers are reported and left out. Errors —
    /// an unreadable or out-of-range id, a unit above the size limit —
    /// leave the store as it was.
    pub fn file(&mut self, nal: &[u8]) -> Result<Filed, BitstreamError> {
        let Some(set) = self.codec.parameter_set(nal)? else {
            return Ok(Filed::NotParameterSet);
        };
        if set.layer_id != 0 {
            return Ok(Filed::OtherLayer(set));
        }
        if nal.len() > self.max_len {
            return Err(BitstreamError::invalid(format!(
                "parameter set of {} bytes exceeds the {}-byte limit",
                nal.len(),
                self.max_len
            )));
        }
        let slot = &mut self.sets[set.kind.index()][usize::from(set.id)];
        Ok(match slot {
            Some(old) if **old == *nal => Filed::Unchanged(set),
            Some(old) => {
                *old = nal.into();
                Filed::Replaced(set)
            }
            None => {
                *slot = Some(nal.into());
                Filed::Added(set)
            }
        })
    }

    /// The stored NAL unit of `kind` with `id`.
    pub fn get(&self, kind: ParameterSetKind, id: u8) -> Option<&[u8]> {
        self.sets[kind.index()]
            .get(usize::from(id))
            .and_then(|s| s.as_deref())
    }

    /// The stored NAL units of `kind`, by ascending id.
    pub fn iter(&self, kind: ParameterSetKind) -> impl Iterator<Item = &[u8]> + '_ {
        self.sets[kind.index()].iter().filter_map(|s| s.as_deref())
    }

    /// The stored NAL units of `kind` with the one under `first` ahead
    /// of the others (which keep ascending id order) — for interfaces
    /// that take the active set from the head of a list.
    pub fn iter_with_first(
        &self,
        kind: ParameterSetKind,
        first: u8,
    ) -> impl Iterator<Item = &[u8]> + '_ {
        let slots = &self.sets[kind.index()];
        let head = usize::from(first);
        slots
            .get(head)
            .and_then(|s| s.as_deref())
            .into_iter()
            .chain(
                slots
                    .iter()
                    .enumerate()
                    .filter(move |&(id, _)| id != head)
                    .filter_map(|(_, s)| s.as_deref()),
            )
    }

    /// Number of stored sets of `kind`.
    pub fn len(&self, kind: ParameterSetKind) -> usize {
        self.iter(kind).count()
    }

    /// `true` when nothing is stored.
    pub fn is_empty(&self) -> bool {
        ParameterSetKind::ALL.iter().all(|&k| self.len(k) == 0)
    }

    /// `true` once at least one SPS and one PPS are held: the least a
    /// decoder needs to start.
    pub fn is_complete(&self) -> bool {
        self.len(ParameterSetKind::Sps) > 0 && self.len(ParameterSetKind::Pps) > 0
    }

    /// Drop every stored set.
    pub fn clear(&mut self) {
        for slots in &mut self.sets {
            slots.fill(None);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bit_writer::BitWriter;

    fn ue(w: &mut BitWriter, v: u32) {
        w.write_ue(v).unwrap();
    }

    fn nal(header: &[u8], body: BitWriter) -> Vec<u8> {
        let mut body = body;
        body.write_rbsp_trailing_bits();
        let mut out = header.to_vec();
        out.extend(crate::nal::rbsp_to_ebsp(&body.finish()));
        out
    }

    fn h264_sps(id: u32) -> Vec<u8> {
        let mut w = BitWriter::new();
        w.write_bits(66, 8);
        w.write_bits(0, 8);
        w.write_bits(30, 8);
        ue(&mut w, id);
        nal(&[0x67], w)
    }

    fn h264_pps(id: u32, sps: u32) -> Vec<u8> {
        let mut w = BitWriter::new();
        ue(&mut w, id);
        ue(&mut w, sps);
        nal(&[0x68], w)
    }

    /// H.265 SPS head: `sub_layers` sub-layers, each with the given
    /// (profile, level) presence, then the id.
    fn hevc_sps(layer: u8, sub_layers: &[(bool, bool)], id: u32) -> Vec<u8> {
        let mut w = BitWriter::new();
        w.write_bits(0, 4);
        w.write_bits(sub_layers.len() as u32, 3);
        w.write_bit(1);
        w.write_bits_u64(0x1234_5678_9ABC_DEF0, 64);
        w.write_bits(0xFFFF_FFFF, 32);
        for &(p, l) in sub_layers {
            w.write_bit(p.into());
            w.write_bit(l.into());
        }
        if !sub_layers.is_empty() {
            for _ in sub_layers.len()..8 {
                w.write_bits(0, 2);
            }
        }
        for &(p, l) in sub_layers {
            if p {
                w.write_bits_u64(u64::MAX, 64);
                w.write_bits(0xFF_FFFF, 24);
            }
            if l {
                w.write_bits(0xFF, 8);
            }
        }
        ue(&mut w, id);
        nal(&[33 << 1 | layer >> 5, (layer & 0x1F) << 3 | 1], w)
    }

    #[test]
    fn ids_of_every_kind() {
        use ParameterSetKind::{Pps, Sps, Vps};
        let get = |codec: NalCodec, nal: &[u8]| {
            let s = codec.parameter_set(nal).unwrap().unwrap();
            (s.kind, s.id, s.sps_id, s.layer_id)
        };
        assert_eq!(get(NalCodec::H264, &h264_sps(31)), (Sps, 31, None, 0));
        assert_eq!(
            get(NalCodec::H264, &h264_pps(255, 31)),
            (Pps, 255, Some(31), 0)
        );
        assert_eq!(get(NalCodec::Hevc, &[0x40, 1, 0xC0]), (Vps, 12, None, 0));
        assert_eq!(
            get(NalCodec::Hevc, &hevc_sps(0, &[], 15)),
            (Sps, 15, None, 0)
        );
        // Sub-layer profile and level blocks move the id.
        let sub = [(true, true), (false, true), (true, false), (false, false)];
        assert_eq!(
            get(NalCodec::Hevc, &hevc_sps(0, &sub, 9)),
            (Sps, 9, None, 0)
        );
        assert_eq!(get(NalCodec::Hevc, &hevc_sps(37, &[], 2)).3, 37);
        let mut w = BitWriter::new();
        ue(&mut w, 63);
        ue(&mut w, 15);
        assert_eq!(
            get(NalCodec::Hevc, &nal(&[0x44, 1], w)),
            (Pps, 63, Some(15), 0)
        );
        // H.266: VPS 14, SPS 15, PPS 16 behind layer 5.
        assert_eq!(
            get(NalCodec::Vvc, &[5, 14 << 3 | 1, 0xA0]),
            (Vps, 10, None, 5)
        );
        assert_eq!(
            get(NalCodec::Vvc, &[0, 15 << 3 | 1, 0x70]),
            (Sps, 7, None, 0)
        );
        assert_eq!(
            get(NalCodec::Vvc, &[0, 16 << 3 | 1, 0b1111_1111, 0b1100_0000]),
            (Pps, 63, Some(15), 0)
        );
        // Not parameter sets.
        assert_eq!(NalCodec::H264.parameter_set(&[0x65, 0x88]), Ok(None));
        assert_eq!(NalCodec::Hevc.parameter_set(&[0x26, 1, 0xAF]), Ok(None));
        assert_eq!(NalCodec::Vvc.parameter_set(&[0, 19 << 3 | 1, 0]), Ok(None));
    }

    #[test]
    fn out_of_range_and_truncated_ids_are_refused() {
        assert!(NalCodec::H264.parameter_set(&h264_sps(32)).is_err());
        assert!(NalCodec::H264.parameter_set(&h264_pps(256, 0)).is_err());
        assert!(NalCodec::H264.parameter_set(&h264_pps(0, 32)).is_err());
        assert!(NalCodec::Hevc.parameter_set(&hevc_sps(0, &[], 16)).is_err());
        let mut w = BitWriter::new();
        ue(&mut w, 64);
        ue(&mut w, 0);
        assert!(NalCodec::Hevc.parameter_set(&nal(&[0x44, 1], w)).is_err());
        // Truncated before the id.
        for cut in [&[0x67][..], &[0x67, 66, 0, 30], &[0x42, 1, 0, 0, 0]] {
            let codec = if cut[0] == 0x67 {
                NalCodec::H264
            } else {
                NalCodec::Hevc
            };
            assert!(codec.parameter_set(cut).is_err(), "{cut:?}");
        }
        assert!(
            NalCodec::Vvc
                .parameter_set(&[0, 16 << 3 | 1, 0xFF])
                .is_err()
        );
        assert!(NalCodec::Vvc.parameter_set(&[0]).is_err());
        assert!(NalCodec::H264.parameter_set(&[]).is_err());
        // An Exp-Golomb prefix with no end.
        assert!(
            NalCodec::H264
                .parameter_set(&[0x68, 0, 0, 0, 0, 0, 0])
                .is_err()
        );
    }

    #[test]
    fn sets_are_kept_by_id_and_replaced() {
        use ParameterSetKind::{Pps, Sps};
        let mut store = ParameterSetStore::new(NalCodec::H264);
        assert_eq!(store.capacity(), 288);
        assert!(store.is_empty() && !store.is_complete());
        assert!(matches!(store.file(&h264_sps(0)), Ok(Filed::Added(_))));
        assert!(matches!(store.file(&h264_sps(3)), Ok(Filed::Added(_))));
        assert!(matches!(store.file(&h264_pps(1, 3)), Ok(Filed::Added(_))));
        assert!(matches!(store.file(&h264_sps(3)), Ok(Filed::Unchanged(_))));
        assert_eq!(store.file(&[0x65, 0x88]), Ok(Filed::NotParameterSet));
        assert!(store.is_complete());
        // The same id with other content takes the slot.
        let mut other = h264_sps(3);
        other[1] = 100;
        let filed = store.file(&other).unwrap();
        assert!(matches!(filed, Filed::Replaced(s) if s.id == 3) && filed.changed());
        assert_eq!(store.get(Sps, 3), Some(&other[..]));
        assert_eq!((store.len(Sps), store.len(Pps)), (2, 1));
        let order: Vec<u8> = store.iter_with_first(Sps, 3).map(|n| n[1]).collect();
        assert_eq!(order, [100, 66]);
        // An absent id leaves the order alone.
        assert_eq!(store.iter_with_first(Sps, 9).count(), 2);
        store.clear();
        assert!(store.is_empty());
    }

    /// A stream cannot grow the store: every id it may claim has a
    /// slot, every other id is refused.
    #[test]
    fn hostile_streams_cannot_grow_the_store() {
        let mut store = ParameterSetStore::new(NalCodec::H264).with_max_len(64);
        for round in 0..3u8 {
            for id in 0..400 {
                let mut sps = h264_sps(id);
                sps.push(round);
                let _ = store.file(&sps);
                let mut pps = h264_pps(id, id % 32);
                pps.push(round);
                let _ = store.file(&pps);
            }
        }
        assert_eq!(store.len(ParameterSetKind::Sps), 32);
        assert_eq!(store.len(ParameterSetKind::Pps), 256);
        assert!(
            store.len(ParameterSetKind::Sps) + store.len(ParameterSetKind::Pps) <= store.capacity()
        );
        // Oversized units are refused and leave the slot as it was.
        let mut big = h264_sps(1);
        big.resize(65, 0xAA);
        let before = store.get(ParameterSetKind::Sps, 1).map(<[u8]>::to_vec);
        assert!(store.file(&big).is_err());
        assert_eq!(
            store.get(ParameterSetKind::Sps, 1).map(<[u8]>::to_vec),
            before
        );
    }

    #[test]
    fn higher_layers_are_left_out() {
        let mut store = ParameterSetStore::new(NalCodec::Hevc);
        assert!(matches!(
            store.file(&hevc_sps(1, &[], 0)),
            Ok(Filed::OtherLayer(s)) if s.layer_id == 1
        ));
        assert!(store.is_empty());
        assert!(matches!(
            store.file(&hevc_sps(0, &[], 0)),
            Ok(Filed::Added(_))
        ));
        // The short multilayer SPS (§F.7.3.2.2.1): VPS id, 7, then the
        // id — ue(5) here — with no profile_tier_level().
        let short = [33 << 1, 2 << 3 | 1, 0b0000_1110, 0b0110_1000];
        assert!(matches!(
            store.file(&short),
            Ok(Filed::OtherLayer(s)) if s.id == 5 && s.layer_id == 2
        ));
        assert_eq!(store.len(ParameterSetKind::Sps), 1);
        let mut vvc = ParameterSetStore::new(NalCodec::Vvc);
        assert!(matches!(
            vvc.file(&[3, 15 << 3 | 1, 0x10]),
            Ok(Filed::OtherLayer(_))
        ));
        assert!(matches!(
            vvc.file(&[0, 15 << 3 | 1, 0x10]),
            Ok(Filed::Added(_))
        ));
        assert_eq!(vvc.capacity(), 96);
    }
}
