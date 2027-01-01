//! H.266 stream front-end: bounded parameter-set tables, picture
//! headers and picture boundaries for a selected layer.
//!
//! [`VvcParser::process_nal`] takes the NAL units of a stream one by
//! one (two-byte header first, emulation prevention in place) and
//! reports what each is. For the first VCL NAL unit of every picture it
//! resolves the picture header — carried by a `PH_NUT` unit ahead of
//! the slices, or inside the slice header (ITU-T H.266 §7.3.7,
//! §7.4.2.4.4) — against the SPS its PPS refers to, which is what the
//! order-count derivation of [`super::poc`] needs.
//!
//! Hostile input: SPS ids are u(4) and PPS ids u(6) (§7.3.2.4,
//! §7.3.2.5), so the tables hold 16 and 64 entries and cannot grow. A
//! PPS is read through the conformance window. An SPS is parsed
//! once, when it arrives (a byte-identical repeat is not parsed again).
//! Slices are read no further than the picture header fields, so the
//! cost per slice does not depend on its size.

use super::pps::{PictureSize, parse_prefix};
use super::{
    NAL_TYPE_AUD, NAL_TYPE_DCI, NAL_TYPE_EOB, NAL_TYPE_EOS, NAL_TYPE_OPI, NAL_TYPE_PH,
    NAL_TYPE_PPS, NAL_TYPE_PREFIX_APS, NAL_TYPE_PREFIX_SEI, NAL_TYPE_RSV_NVCL_26, NAL_TYPE_SPS,
    NAL_TYPE_VPS, VvcPictureHeader, VvcSps, is_vcl, parse_nal_header,
    parse_picture_header_with_sps, parse_slice_picture_header, parse_sps,
    peek_picture_header_pps_id,
};
use crate::BitstreamError;
use crate::bit_reader::BitReader;

/// Number of `sps_seq_parameter_set_id` values (u(4), §7.3.2.4).
pub const VVC_SPS_ID_COUNT: usize = 16;
/// Number of `pps_pic_parameter_set_id` values (u(6), §7.3.2.5).
pub const VVC_PPS_ID_COUNT: usize = 64;

/// A VCL NAL unit, as [`VvcParser::process_nal`] reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct VvcSlice {
    /// `nal_unit_type` (0..=11).
    pub nal_unit_type: u8,
    /// `TemporalId`.
    pub temporal_id: u8,
    /// The slice is the first VCL NAL unit of its picture: it carries
    /// the picture header, or is the first after a `PH_NUT` unit
    /// (§7.4.2.4.4).
    pub first_of_picture: bool,
    /// The picture header of the slice's picture, read through
    /// `ph_poc_msb_cycle_val`.
    pub picture_header: VvcPictureHeader,
    /// `pps_seq_parameter_set_id` of the PPS the picture refers to.
    pub sps_id: u8,
    /// Output picture size in luma samples at picture-header time,
    /// including any conformance crop. Absent for a partial PPS or an
    /// invalid crop.
    pub cropped_size: Option<(u32, u32)>,
}

/// What one NAL unit was.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum VvcEvent {
    /// A VPS with this id (not parsed, not stored).
    Vps(u8),
    /// An SPS, now stored under this id.
    Sps(u8),
    /// A PPS, filed under this id.
    Pps(u8),
    /// A `PH_NUT` picture header; the slices that follow use it.
    PictureHeader(VvcPictureHeader),
    /// A slice of the selected layer.
    Slice(Box<VvcSlice>),
    /// A non-VCL unit that can only precede the first VCL NAL unit of
    /// a picture unit (§7.4.2.4.4): AUD, OPI, DCI, prefix APS, prefix
    /// SEI, reserved 26, unspecified 28..=29. Carries the type.
    AccessUnitStart(u8),
    /// `EOS_NUT`: the next IRAP or GDR picture starts a sequence.
    EndOfSequence,
    /// `EOB_NUT`.
    EndOfBitstream,
    /// Anything else, and every unit of a different layer.
    Other(u8),
}

/// Parameter-set tables and the current picture header.
#[derive(Debug, Clone)]
pub struct VvcParser {
    layer_id: u8,
    sizes: [Option<PictureSize>; VVC_PPS_ID_COUNT],
    sps: [Option<Box<StoredSps>>; VVC_SPS_ID_COUNT],
    /// `pps_seq_parameter_set_id` by `pps_pic_parameter_set_id`.
    sps_of_pps: [Option<u8>; VVC_PPS_ID_COUNT],
    /// Picture header of the picture unit being read, the id of the
    /// SPS it was read against, and whether a slice has used it yet.
    current: Option<CurrentPicture>,
}

#[derive(Debug, Clone)]
struct CurrentPicture {
    header: VvcPictureHeader,
    sps_id: u8,
    cropped_size: Option<(u32, u32)>,
    used: bool,
}

#[derive(Debug, Clone)]
struct StoredSps {
    sps: VvcSps,
    /// The NAL unit it was parsed from, to skip repeats.
    nal: Box<[u8]>,
}

/// Largest SPS NAL unit kept for the repeat check; longer ones are
/// parsed every time they arrive.
const MAX_KEPT_SPS_LEN: usize = 4096;

impl Default for VvcParser {
    fn default() -> Self {
        Self::new()
    }
}

impl VvcParser {
    /// Follow layer zero.
    pub fn new() -> Self {
        VvcParser {
            layer_id: 0,
            sizes: [None; VVC_PPS_ID_COUNT],
            sps: Default::default(),
            sps_of_pps: [None; VVC_PPS_ID_COUNT],
            current: None,
        }
    }

    /// Follow a single `nuh_layer_id` (0 through 55, §7.4.2.2).
    /// Use an independent parser and POC state for each output layer.
    /// Only units in this layer are processed. Shared parameter sets
    /// can be supplied with [`Self::insert_sps`] and [`Self::insert_pps`].
    pub fn for_layer(layer_id: u8) -> Result<Self, BitstreamError> {
        if layer_id > 55 {
            return Err(BitstreamError::invalid("H.266 layer id exceeds 55"));
        }
        Ok(Self {
            layer_id,
            ..Self::new()
        })
    }

    /// File an out-of-band PPS. Out-of-range ids are ignored.
    pub fn insert_pps(&mut self, pps: &super::VvcPps) {
        let i = usize::from(pps.pps_pic_parameter_set_id);
        if i < VVC_PPS_ID_COUNT && usize::from(pps.pps_seq_parameter_set_id) < VVC_SPS_ID_COUNT {
            self.sps_of_pps[i] = Some(pps.pps_seq_parameter_set_id);
            self.sizes[i] = Some(pps.picture_size());
        }
    }

    /// Cropped picture size for the currently filed PPS and SPS.
    pub fn cropped_size(&self, pps_id: u8) -> Option<(u32, u32)> {
        let size = (*self.sizes.get(usize::from(pps_id))?)?;
        size.cropped(self.sps_of_pps(pps_id)?)
    }

    /// The stored SPS with `sps_seq_parameter_set_id == id`.
    pub fn sps(&self, id: u8) -> Option<&VvcSps> {
        self.sps.get(usize::from(id))?.as_deref().map(|s| &s.sps)
    }

    /// `pps_seq_parameter_set_id` of the PPS filed under `pps_id`.
    pub fn sps_id_of_pps(&self, pps_id: u8) -> Option<u8> {
        *self.sps_of_pps.get(usize::from(pps_id))?
    }

    /// The SPS that the PPS filed under `pps_id` refers to.
    pub fn sps_of_pps(&self, pps_id: u8) -> Option<&VvcSps> {
        self.sps(self.sps_id_of_pps(pps_id)?)
    }

    /// Store an SPS from out-of-band configuration (e.g. `vvcC`). Ids
    /// above 15 are ignored.
    pub fn insert_sps(&mut self, sps: VvcSps) {
        if let Some(slot) = self.sps.get_mut(usize::from(sps.sps_seq_parameter_set_id)) {
            *slot = Some(Box::new(StoredSps {
                sps,
                nal: Box::default(),
            }));
        }
    }

    /// Process one NAL unit.
    pub fn process_nal(&mut self, nal: &[u8]) -> Result<VvcEvent, BitstreamError> {
        let header = parse_nal_header(nal)?;
        if header.forbidden_zero_bit != 0 || header.nuh_temporal_id_plus1 == 0 {
            return Err(BitstreamError::invalid("H.266 NAL unit header"));
        }
        let t = header.nal_unit_type;
        if header.nuh_layer_id != self.layer_id {
            return Ok(VvcEvent::Other(t));
        }
        match t {
            _ if is_vcl(t) => self.slice(nal, t, header.temporal_id()),
            NAL_TYPE_VPS => {
                // vps_video_parameter_set_id u(4) (§7.3.2.3).
                let b = nal.get(2).ok_or_else(|| {
                    BitstreamError::unexpected_end("H.266 VPS ends before its id")
                })?;
                Ok(VvcEvent::Vps(b >> 4))
            }
            NAL_TYPE_SPS => {
                // sps_seq_parameter_set_id u(4) (§7.3.2.4).
                let id = nal.get(2).ok_or_else(|| {
                    BitstreamError::unexpected_end("H.266 SPS ends before its id")
                })? >> 4;
                let slot = &mut self.sps[usize::from(id)];
                if !slot
                    .as_ref()
                    .is_some_and(|s| !s.nal.is_empty() && *s.nal == *nal)
                {
                    let sps = parse_sps(nal)?;
                    let kept = if nal.len() <= MAX_KEPT_SPS_LEN {
                        nal
                    } else {
                        &[]
                    };
                    *slot = Some(Box::new(StoredSps {
                        sps,
                        nal: kept.into(),
                    }));
                }
                Ok(VvcEvent::Sps(id))
            }
            NAL_TYPE_PPS => {
                // pps_pic_parameter_set_id u(6), pps_seq_parameter_set_id
                // u(4) (§7.3.2.5). No emulation prevention can sit in
                // the first two payload bytes.
                let (Some(&b0), Some(&b1)) = (nal.get(2), nal.get(3)) else {
                    return Err(BitstreamError::unexpected_end(
                        "H.266 PPS ends before its ids",
                    ));
                };
                let id = b0 >> 2;
                self.sps_of_pps[usize::from(id)] = Some((b0 & 3) << 2 | b1 >> 6);
                // Six ue(v) fields (at most 63 bits each) and 12 fixed
                // bits fit in 49 bytes, or at most 73 after escaping.
                // Preserve the id mapping even for an ids-only prefix.
                let rbsp = super::ebsp_to_rbsp(&nal[2..nal.len().min(2 + 73)]);
                self.sizes[usize::from(id)] = parse_prefix(&mut BitReader::new(&rbsp))
                    .ok()
                    .map(|p| p.picture_size());
                Ok(VvcEvent::Pps(id))
            }
            NAL_TYPE_PH => {
                let pps_id = peek_picture_header_pps_id(nal)?.ok_or_else(|| {
                    BitstreamError::invalid("PH NAL unit without a picture header")
                })?;
                let sps_id = self.sps_id_of_pps(pps_id).ok_or_else(|| missing(pps_id))?;
                let sps = self.sps(sps_id).ok_or_else(|| missing(pps_id))?;
                let ph = parse_picture_header_with_sps(nal, sps)?;
                self.current = Some(CurrentPicture {
                    header: ph.clone(),
                    sps_id,
                    cropped_size: self.cropped_size(pps_id),
                    used: false,
                });
                Ok(VvcEvent::PictureHeader(ph))
            }
            NAL_TYPE_EOS => {
                self.current = None;
                Ok(VvcEvent::EndOfSequence)
            }
            NAL_TYPE_EOB => Ok(VvcEvent::EndOfBitstream),
            NAL_TYPE_AUD | NAL_TYPE_OPI | NAL_TYPE_DCI | NAL_TYPE_PREFIX_APS
            | NAL_TYPE_PREFIX_SEI | NAL_TYPE_RSV_NVCL_26 | 28 | 29 => {
                Ok(VvcEvent::AccessUnitStart(t))
            }
            _ => Ok(VvcEvent::Other(t)),
        }
    }

    fn slice(&mut self, nal: &[u8], t: u8, temporal_id: u8) -> Result<VvcEvent, BitstreamError> {
        let in_slice = parse_slice_picture_header(nal, |pps_id| self.sps_of_pps(pps_id))?;
        let (picture_header, sps_id, first_of_picture, cropped_size) = match in_slice {
            Some(ph) => {
                // Such a slice is a whole picture (§7.4.2.4.4).
                self.current = None;
                let pps_id = ph.ph_pic_parameter_set_id;
                let sps_id = self.sps_id_of_pps(pps_id).ok_or_else(|| missing(pps_id))?;
                (ph, sps_id, true, self.cropped_size(pps_id))
            }
            None => {
                // The parameter sets the PH unit was read against stay
                // the picture's, whatever was filed since.
                let picture = self.current.as_mut().ok_or_else(|| {
                    BitstreamError::invalid("slice without a picture header before it")
                })?;
                let first = !picture.used;
                picture.used = true;
                (
                    picture.header.clone(),
                    picture.sps_id,
                    first,
                    picture.cropped_size,
                )
            }
        };
        Ok(VvcEvent::Slice(Box::new(VvcSlice {
            nal_unit_type: t,
            temporal_id,
            first_of_picture,
            picture_header,
            sps_id,
            cropped_size,
        })))
    }
}

fn missing(pps_id: u8) -> BitstreamError {
    BitstreamError::invalid(format!(
        "picture refers to PPS {pps_id}, whose parameter sets are missing"
    ))
}
