//! `VvcDecoderConfigurationRecord` — the `vvcC` configuration of
//! ISO/IEC 14496-15 §11.2.4.2, with the `VvcPTLRecord` of §11.2.4.1.
//!
//! The record states the NAL unit length size of the samples, optionally
//! a profile / tier / level block with the stream's chroma format, bit
//! depth and largest picture size, and arrays of parameter-set (and
//! DCI, OPI, prefix APS, prefix SEI) NAL units.
//!
//! [`VvcDecoderConfigurationRecord::parse`] validates the whole record
//! against the bytes actually present and borrows from the input:
//! nothing is allocated, and iterating the NAL units afterwards cannot
//! fail. Work is bounded by the record length — every NAL unit entry
//! consumes at least its two length bytes.

use super::{NAL_TYPE_DCI, NAL_TYPE_OPI};
use crate::BitstreamError;

/// `VvcPTLRecord` plus the fields that surround it in the configuration
/// record when `ptl_present_flag` is 1 (§11.2.4.1.2, §11.2.4.2.2).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct VvcConfigPtl<'a> {
    /// `ols_idx` (9 bits): the output layer set the record describes.
    pub ols_idx: u16,
    /// `num_sublayers` (3 bits).
    pub num_sublayers: u8,
    /// `constant_frame_rate` (2 bits).
    pub constant_frame_rate: u8,
    /// `chroma_format_idc` (2 bits).
    pub chroma_format_idc: u8,
    /// `bit_depth_minus8` (3 bits).
    pub bit_depth_minus8: u8,
    /// `general_profile_idc` (7 bits).
    pub general_profile_idc: u8,
    /// `general_tier_flag`.
    pub general_tier_flag: bool,
    /// `general_level_idc`.
    pub general_level_idc: u8,
    /// `ptl_frame_only_constraint_flag`.
    pub ptl_frame_only_constraint_flag: bool,
    /// `ptl_multilayer_enabled_flag`.
    pub ptl_multilayer_enabled_flag: bool,
    /// The `num_bytes_constraint_info` bytes that hold the two flags
    /// above (top two bits of the first byte) followed by
    /// `general_constraint_info`.
    pub constraint_info: &'a [u8],
    /// `sublayer_level_idc[i]` for the sublayers whose
    /// `ptl_sublayer_level_present_flag[i]` is set, indexed by `i`
    /// (0..=`num_sublayers - 2`).
    pub sublayer_level_idc: [Option<u8>; 6],
    /// `general_sub_profile_idc[j]`, four bytes each, big-endian
    /// (`ptl_num_sub_profiles` of them); see
    /// [`VvcConfigPtl::sub_profiles`].
    pub sub_profile_bytes: &'a [u8],
    /// `max_picture_width`, in luma samples.
    pub max_picture_width: u16,
    /// `max_picture_height`, in luma samples.
    pub max_picture_height: u16,
    /// `avg_frame_rate`, in frames per 256 seconds; 0 = unspecified.
    pub avg_frame_rate: u16,
}

impl VvcConfigPtl<'_> {
    /// `general_sub_profile_idc[j]` values.
    pub fn sub_profiles(&self) -> impl Iterator<Item = u32> + '_ {
        self.sub_profile_bytes
            .as_chunks::<4>()
            .0
            .iter()
            .map(|c| u32::from_be_bytes(*c))
    }

    /// Sample bit depth (`bit_depth_minus8 + 8`).
    pub fn bit_depth(&self) -> u8 {
        self.bit_depth_minus8 + 8
    }
}

/// One NAL unit of a configuration record's arrays.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct VvcConfigNalUnit<'a> {
    /// `array_completeness` of the array the unit is in: 1 says every
    /// NAL unit of this type is in the array and none in the samples.
    pub array_completeness: bool,
    /// `NAL_unit_type` the array announces (5 bits).
    pub nal_unit_type: u8,
    /// The NAL unit, two-byte header first.
    pub nal: &'a [u8],
}

/// A parsed `VvcDecoderConfigurationRecord` (§11.2.4.2.2).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct VvcDecoderConfigurationRecord<'a> {
    /// `LengthSizeMinusOne` (2 bits): the samples' NAL unit length
    /// field is this plus one bytes. The standard allows 0, 1 and 3;
    /// the value is surfaced as coded.
    pub length_size_minus_one: u8,
    /// The profile / tier / level block, when `ptl_present_flag` is 1.
    pub ptl: Option<VvcConfigPtl<'a>>,
    /// `num_of_arrays`.
    pub num_of_arrays: u8,
    /// The record itself, without what followed it in the input.
    pub record: &'a [u8],
    /// The arrays, validated by the parser.
    arrays: &'a [u8],
}

impl<'a> VvcDecoderConfigurationRecord<'a> {
    /// Parse a bare record (the first byte holds the `11111` marker).
    pub fn parse(buf: &'a [u8]) -> Result<Self, BitstreamError> {
        let mut c = Cursor { buf, pos: 0 };
        let first = c.u8()?;
        if first >> 3 != 0b1_1111 {
            return Err(BitstreamError::invalid(
                "vvcC record does not start with the reserved '11111' bits",
            ));
        }
        let length_size_minus_one = (first >> 1) & 3;
        let ptl = if first & 1 != 0 {
            Some(parse_ptl(&mut c)?)
        } else {
            None
        };
        let num_of_arrays = c.u8()?;
        let arrays_start = c.pos;
        for _ in 0..num_of_arrays {
            let nal_unit_type = c.u8()? & 0x1F;
            // DCI and OPI arrays hold exactly one unit and no count.
            let num_nalus = if matches!(nal_unit_type, NAL_TYPE_DCI | NAL_TYPE_OPI) {
                1
            } else {
                c.u16()?
            };
            for _ in 0..num_nalus {
                let len = usize::from(c.u16()?);
                c.bytes(len)?;
            }
        }
        Ok(VvcDecoderConfigurationRecord {
            length_size_minus_one,
            ptl,
            num_of_arrays,
            record: &buf[..c.pos],
            arrays: &buf[arrays_start..c.pos],
        })
    }

    /// Parse the payload of a `vvcC` box: a FullBox version / flags
    /// word (ISO/IEC 14496-15 §11.3.3.1.2, `VvcConfigurationBox`), then
    /// the record.
    pub fn parse_box_payload(payload: &'a [u8]) -> Result<Self, BitstreamError> {
        let record = payload.get(4..).ok_or_else(|| {
            BitstreamError::unexpected_end("vvcC box shorter than its version and flags")
        })?;
        Self::parse(record)
    }

    /// Parse either form: a bare record, or one behind the four
    /// version / flags bytes of its box. A record always starts with
    /// five 1 bits and the box word starts with version 0, so the two
    /// cannot be confused.
    pub fn parse_record_or_box(buf: &'a [u8]) -> Result<Self, BitstreamError> {
        match buf.first() {
            Some(b) if b >> 3 == 0b1_1111 => Self::parse(buf),
            _ => Self::parse_box_payload(buf),
        }
    }

    /// NAL unit length size of the samples in bytes
    /// (`LengthSizeMinusOne + 1`).
    pub fn length_size(&self) -> usize {
        usize::from(self.length_size_minus_one) + 1
    }

    /// The NAL units of every array, in record order.
    pub fn nal_units(&self) -> VvcConfigNalUnits<'a> {
        VvcConfigNalUnits {
            c: Cursor {
                buf: self.arrays,
                pos: 0,
            },
            left_in_array: 0,
            array_completeness: false,
            nal_unit_type: 0,
        }
    }
}

/// Iterator returned by [`VvcDecoderConfigurationRecord::nal_units`].
#[derive(Debug, Clone)]
pub struct VvcConfigNalUnits<'a> {
    c: Cursor<'a>,
    left_in_array: u16,
    array_completeness: bool,
    nal_unit_type: u8,
}

impl<'a> Iterator for VvcConfigNalUnits<'a> {
    type Item = VvcConfigNalUnit<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        // The parser walked these bytes already; `?` only ends the
        // iteration at the end of the arrays.
        while self.left_in_array == 0 {
            let head = self.c.u8().ok()?;
            self.array_completeness = head & 0x80 != 0;
            self.nal_unit_type = head & 0x1F;
            self.left_in_array = if matches!(self.nal_unit_type, NAL_TYPE_DCI | NAL_TYPE_OPI) {
                1
            } else {
                self.c.u16().ok()?
            };
        }
        self.left_in_array -= 1;
        let len = usize::from(self.c.u16().ok()?);
        Some(VvcConfigNalUnit {
            array_completeness: self.array_completeness,
            nal_unit_type: self.nal_unit_type,
            nal: self.c.bytes(len).ok()?,
        })
    }
}

/// The `ptl_present_flag` block of §11.2.4.2.2.
fn parse_ptl<'a>(c: &mut Cursor<'a>) -> Result<VvcConfigPtl<'a>, BitstreamError> {
    // ols_idx (9), num_sublayers (3), constant_frame_rate (2),
    // chroma_format_idc (2); bit_depth_minus8 (3), reserved (5).
    let w = c.u16()?;
    let num_sublayers = ((w >> 4) & 7) as u8;
    let bit_depth_minus8 = c.u8()? >> 5;
    // VvcPTLRecord( num_sublayers ), §11.2.4.1.2.
    let num_bytes_constraint_info = usize::from(c.u8()? & 0x3F);
    if num_bytes_constraint_info == 0 {
        return Err(BitstreamError::invalid(
            "vvcC num_bytes_constraint_info shall be greater than 0 (14496-15 11.2.4.1.3)",
        ));
    }
    let profile_tier = c.u8()?;
    let general_level_idc = c.u8()?;
    let constraint_info = c.bytes(num_bytes_constraint_info)?;
    let mut sublayer_level_idc = [None; 6];
    if num_sublayers > 1 {
        // ptl_sublayer_level_present_flag[ i ] for i = num_sublayers - 2
        // down to 0, most significant bit first, then zero bits.
        let flags = c.u8()?;
        for (bit, i) in (0..usize::from(num_sublayers) - 1).rev().enumerate() {
            if flags & (0x80 >> bit) != 0 {
                sublayer_level_idc[i] = Some(c.u8()?);
            }
        }
    }
    let ptl_num_sub_profiles = usize::from(c.u8()?);
    let sub_profile_bytes = c.bytes(4 * ptl_num_sub_profiles)?;
    Ok(VvcConfigPtl {
        ols_idx: w >> 7,
        num_sublayers,
        constant_frame_rate: ((w >> 2) & 3) as u8,
        chroma_format_idc: (w & 3) as u8,
        bit_depth_minus8,
        general_profile_idc: profile_tier >> 1,
        general_tier_flag: profile_tier & 1 != 0,
        general_level_idc,
        ptl_frame_only_constraint_flag: constraint_info[0] & 0x80 != 0,
        ptl_multilayer_enabled_flag: constraint_info[0] & 0x40 != 0,
        constraint_info,
        sublayer_level_idc,
        sub_profile_bytes,
        max_picture_width: c.u16()?,
        max_picture_height: c.u16()?,
        avg_frame_rate: c.u16()?,
    })
}

/// Build a record without a profile / tier / level block
/// (`ptl_present_flag` 0) from NAL units, two-byte header first.
///
/// The units are grouped into one array per `nal_unit_type`, in the
/// order §11.2.4.2.1 recommends (DCI, OPI, VPS, SPS, PPS, prefix APS,
/// prefix SEI); units of any other type are refused, as are more than
/// one DCI or OPI unit (their arrays have no count), a unit longer than
/// 65 535 bytes and a `length_size` other than 1, 2 or 4.
/// `array_completeness` is set on every array when `complete`.
pub fn write_vvcc(
    length_size: usize,
    complete: bool,
    nal_units: &[&[u8]],
) -> Result<Vec<u8>, BitstreamError> {
    use super::{
        NAL_TYPE_PPS, NAL_TYPE_PREFIX_APS, NAL_TYPE_PREFIX_SEI, NAL_TYPE_SPS, NAL_TYPE_VPS,
    };
    const ORDER: [u8; 7] = [
        NAL_TYPE_DCI,
        NAL_TYPE_OPI,
        NAL_TYPE_VPS,
        NAL_TYPE_SPS,
        NAL_TYPE_PPS,
        NAL_TYPE_PREFIX_APS,
        NAL_TYPE_PREFIX_SEI,
    ];
    if !matches!(length_size, 1 | 2 | 4) {
        return Err(BitstreamError::invalid(
            "vvcC NAL unit length size must be 1, 2 or 4 bytes",
        ));
    }
    let type_of = |nal: &[u8]| nal.get(1).map(|b| b >> 3);
    if let Some(bad) = nal_units
        .iter()
        .find(|n| !type_of(n).is_some_and(|t| ORDER.contains(&t)))
    {
        return Err(BitstreamError::invalid(format!(
            "NAL unit type {:?} has no place in a vvcC record",
            type_of(bad)
        )));
    }
    let mut out = vec![0xF8 | ((length_size as u8 - 1) << 1), 0];
    let mut num_of_arrays = 0u8;
    for t in ORDER {
        let of_type = || nal_units.iter().filter(move |n| type_of(n) == Some(t));
        let count = of_type().count();
        if count == 0 {
            continue;
        }
        num_of_arrays += 1;
        out.push(u8::from(complete) << 7 | t);
        if matches!(t, NAL_TYPE_DCI | NAL_TYPE_OPI) {
            if count != 1 {
                return Err(BitstreamError::invalid(
                    "a vvcC record holds at most one DCI and one OPI NAL unit",
                ));
            }
        } else {
            let count = u16::try_from(count)
                .map_err(|_| BitstreamError::invalid("too many NAL units for a vvcC array"))?;
            out.extend_from_slice(&count.to_be_bytes());
        }
        for nal in of_type() {
            let len = u16::try_from(nal.len()).map_err(|_| {
                BitstreamError::invalid("NAL unit longer than a vvcC record can carry")
            })?;
            out.extend_from_slice(&len.to_be_bytes());
            out.extend_from_slice(nal);
        }
    }
    out[1] = num_of_arrays;
    Ok(out)
}

/// Bounds-checked big-endian byte reader.
#[derive(Debug, Clone)]
struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn bytes(&mut self, n: usize) -> Result<&'a [u8], BitstreamError> {
        let end = self
            .pos
            .checked_add(n)
            .filter(|&e| e <= self.buf.len())
            .ok_or_else(|| BitstreamError::unexpected_end("vvcC record truncated"))?;
        let out = &self.buf[self.pos..end];
        self.pos = end;
        Ok(out)
    }

    fn u8(&mut self) -> Result<u8, BitstreamError> {
        Ok(self.bytes(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, BitstreamError> {
        let b = self.bytes(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A record built field by field from §11.2.4.2.2: 4-byte lengths,
    /// a PTL block for three sublayers (level present for sublayer 1
    /// only), one sub-profile, 1920x1080, then OPI (no count), SPS x2
    /// and PPS arrays.
    fn sample() -> Vec<u8> {
        let mut r = vec![0b1111_1111];
        // ols_idx 5, num_sublayers 3, constant_frame_rate 1, chroma 1.
        let w: u16 = 5 << 7 | 3 << 4 | 1 << 2 | 1;
        r.extend(w.to_be_bytes());
        r.push(2 << 5 | 0x1F); // bit_depth_minus8 2
        r.push(2); // num_bytes_constraint_info
        r.push(1 << 1 | 1); // profile 1, high tier
        r.push(51); // level
        r.extend([0x80, 0x00]); // frame-only, then constraint info
        r.push(0b1000_0000); // sublayer 1 level present, sublayer 0 not
        r.push(35);
        r.push(1);
        r.extend(0xDEAD_BEEFu32.to_be_bytes());
        r.extend(1920u16.to_be_bytes());
        r.extend(1080u16.to_be_bytes());
        r.extend((30u16 * 256).to_be_bytes());
        r.push(3);
        r.extend([0x80 | 12, 0, 3, 0, 12 << 3 | 1, 0xAA]);
        r.extend([
            0x80 | 15,
            0,
            2,
            0,
            3,
            0,
            15 << 3 | 1,
            0x10,
            0,
            2,
            0,
            15 << 3 | 1,
        ]);
        r.extend([16, 0, 1, 0, 4, 0, 16 << 3 | 1, 0x04, 0x40]);
        r
    }

    #[test]
    fn every_field() {
        let buf = sample();
        let rec = VvcDecoderConfigurationRecord::parse(&buf).unwrap();
        assert_eq!(rec.length_size(), 4);
        assert_eq!(rec.record, &buf[..]);
        let ptl = rec.ptl.as_ref().unwrap();
        assert_eq!((ptl.ols_idx, ptl.num_sublayers), (5, 3));
        assert_eq!((ptl.constant_frame_rate, ptl.chroma_format_idc), (1, 1));
        assert_eq!(ptl.bit_depth(), 10);
        assert_eq!(
            (
                ptl.general_profile_idc,
                ptl.general_tier_flag,
                ptl.general_level_idc
            ),
            (1, true, 51)
        );
        assert!(ptl.ptl_frame_only_constraint_flag && !ptl.ptl_multilayer_enabled_flag);
        assert_eq!(ptl.constraint_info, [0x80, 0x00]);
        assert_eq!(
            ptl.sublayer_level_idc,
            [None, Some(35), None, None, None, None]
        );
        assert_eq!(ptl.sub_profiles().collect::<Vec<_>>(), [0xDEAD_BEEF]);
        assert_eq!(
            (ptl.max_picture_width, ptl.max_picture_height),
            (1920, 1080)
        );
        assert_eq!(ptl.avg_frame_rate, 30 * 256);
        let nals: Vec<_> = rec.nal_units().collect();
        assert_eq!(nals.len(), 4);
        assert_eq!(
            nals.iter()
                .map(|n| (n.nal_unit_type, n.array_completeness, n.nal.len()))
                .collect::<Vec<_>>(),
            [(12, true, 3), (15, true, 3), (15, true, 2), (16, false, 4)]
        );
        assert_eq!(nals[3].nal, [0, 16 << 3 | 1, 0x04, 0x40]);
    }

    #[test]
    fn box_payload_and_trailing_bytes() {
        let rec = sample();
        let mut boxed = vec![0, 0, 0, 0];
        boxed.extend(&rec);
        boxed.extend([0xEE; 3]); // not part of the record
        for parsed in [
            VvcDecoderConfigurationRecord::parse_box_payload(&boxed).unwrap(),
            VvcDecoderConfigurationRecord::parse_record_or_box(&boxed).unwrap(),
        ] {
            assert_eq!(parsed.record, &rec[..]);
            assert_eq!(parsed.nal_units().count(), 4);
        }
        assert!(VvcDecoderConfigurationRecord::parse_record_or_box(&rec).is_ok());
    }

    /// Every truncation is an error, never a panic or a partial record.
    #[test]
    fn truncations_and_bad_markers() {
        let rec = sample();
        for cut in 0..rec.len() {
            assert!(
                VvcDecoderConfigurationRecord::parse(&rec[..cut]).is_err(),
                "cut at {cut}"
            );
        }
        assert!(VvcDecoderConfigurationRecord::parse(&[0x07, 0]).is_err());
        // num_bytes_constraint_info 0.
        let mut bad = rec.clone();
        bad[4] = 0;
        assert!(VvcDecoderConfigurationRecord::parse(&bad).is_err());
        // 255 arrays of 65 535 units announced, nothing there.
        assert!(VvcDecoderConfigurationRecord::parse(&[0xFE, 255, 15, 0xFF, 0xFF]).is_err());
        assert!(VvcDecoderConfigurationRecord::parse_box_payload(&[0, 0]).is_err());
    }

    #[test]
    fn written_records_parse_back() {
        let sps: &[u8] = &[0, 15 << 3 | 1, 0x10];
        let pps: &[u8] = &[0, 16 << 3 | 1, 0x04, 0x40];
        let vps: &[u8] = &[0, 14 << 3 | 1, 0x10];
        let dci: &[u8] = &[0, 13 << 3 | 1, 0x00];
        let rec = write_vvcc(4, true, &[pps, sps, dci, vps, sps]).unwrap();
        assert_eq!(rec[0], 0xFE);
        let parsed = VvcDecoderConfigurationRecord::parse(&rec).unwrap();
        assert_eq!((parsed.length_size(), parsed.num_of_arrays), (4, 4));
        assert!(parsed.ptl.is_none());
        let nals: Vec<_> = parsed.nal_units().map(|n| n.nal).collect();
        assert_eq!(nals, [dci, vps, sps, sps, pps]);
        assert!(parsed.nal_units().all(|n| n.array_completeness));
        assert_eq!(write_vvcc(1, false, &[]).unwrap(), [0xF8, 0]);
        assert!(write_vvcc(3, true, &[sps]).is_err());
        assert!(write_vvcc(4, true, &[dci, dci]).is_err());
        assert!(write_vvcc(4, true, &[&[0, 19 << 3 | 1]]).is_err());
        assert!(write_vvcc(4, true, &[&[0]]).is_err());
    }
}
