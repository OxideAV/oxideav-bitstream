//! H.266 video usability information: `vui_parameters()` as specified
//! by ITU-T H.274 §7.2 (syntax) and §7.3 (semantics), carried in the SPS
//! `vui_payload()` (ITU-T H.266 §7.3.2.4, §7.3.10).
//!
//! The SPS parser keeps the payload bytes as they are
//! ([`VvcSps::vui_payload`](super::VvcSps::vui_payload)); this module
//! reads the fields out of them. Everything `vui_parameters()` holds is
//! surfaced: source scan flags (frame / field information), sample
//! aspect ratio, overscan, the colour description and the chroma sample
//! location.

use crate::BitstreamError;
use crate::bit_reader::BitReader;

/// `vui_aspect_ratio_idc` value that announces explicit
/// `vui_sar_width` / `vui_sar_height` (H.274 §7.3).
pub const VVC_EXTENDED_SAR: u8 = 255;

/// Largest `vui_chroma_sample_loc_type_*` value (H.274 §7.3: 0..=6).
pub const VVC_CHROMA_SAMPLE_LOC_TYPE_MAX: u32 = 6;

/// `vui_parameters()` — ITU-T H.274 §7.2. Fields that are absent hold
/// the value §7.3 infers for them.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct VvcVui {
    /// `vui_progressive_source_flag` u(1).
    pub vui_progressive_source_flag: bool,
    /// `vui_interlaced_source_flag` u(1). With the flag above: 1/0
    /// progressive, 0/1 interlaced, 0/0 unknown, 1/1 indicated per
    /// picture by the frame-field information SEI message.
    pub vui_interlaced_source_flag: bool,
    /// `vui_non_packed_constraint_flag` u(1).
    pub vui_non_packed_constraint_flag: bool,
    /// `vui_non_projected_constraint_flag` u(1).
    pub vui_non_projected_constraint_flag: bool,
    /// `vui_aspect_ratio_info_present_flag` u(1).
    pub vui_aspect_ratio_info_present_flag: bool,
    /// `vui_aspect_ratio_constant_flag` u(1); inferred 0.
    pub vui_aspect_ratio_constant_flag: bool,
    /// `vui_aspect_ratio_idc` u(8); inferred 0 (unspecified).
    /// 255 = [`VVC_EXTENDED_SAR`].
    pub vui_aspect_ratio_idc: u8,
    /// `vui_sar_width` u(16), when `vui_aspect_ratio_idc` is 255.
    pub vui_sar_width: u16,
    /// `vui_sar_height` u(16), when `vui_aspect_ratio_idc` is 255.
    pub vui_sar_height: u16,
    /// `vui_overscan_info_present_flag` u(1).
    pub vui_overscan_info_present_flag: bool,
    /// `vui_overscan_appropriate_flag` u(1).
    pub vui_overscan_appropriate_flag: bool,
    /// `vui_colour_description_present_flag` u(1).
    pub vui_colour_description_present_flag: bool,
    /// `vui_colour_primaries` u(8), ITU-T H.273 ColourPrimaries;
    /// inferred 2 (unspecified).
    pub vui_colour_primaries: u8,
    /// `vui_transfer_characteristics` u(8), ITU-T H.273
    /// TransferCharacteristics; inferred 2.
    pub vui_transfer_characteristics: u8,
    /// `vui_matrix_coeffs` u(8), ITU-T H.273 MatrixCoefficients;
    /// inferred 2.
    pub vui_matrix_coeffs: u8,
    /// `vui_full_range_flag` u(1); inferred 0.
    pub vui_full_range_flag: bool,
    /// `vui_chroma_loc_info_present_flag` u(1).
    pub vui_chroma_loc_info_present_flag: bool,
    /// `vui_chroma_sample_loc_type_frame` ue(v), present for a
    /// progressive source (flags 1/0). `None` otherwise.
    pub vui_chroma_sample_loc_type_frame: Option<u32>,
    /// `vui_chroma_sample_loc_type_top_field` /
    /// `vui_chroma_sample_loc_type_bottom_field` ue(v), present when
    /// the source is not signalled progressive. `None` otherwise.
    pub vui_chroma_sample_loc_type_fields: Option<(u32, u32)>,
}

impl Default for VvcVui {
    /// The values H.274 §7.3 infers when nothing is present.
    fn default() -> Self {
        VvcVui {
            vui_progressive_source_flag: false,
            vui_interlaced_source_flag: false,
            vui_non_packed_constraint_flag: false,
            vui_non_projected_constraint_flag: false,
            vui_aspect_ratio_info_present_flag: false,
            vui_aspect_ratio_constant_flag: false,
            vui_aspect_ratio_idc: 0,
            vui_sar_width: 0,
            vui_sar_height: 0,
            vui_overscan_info_present_flag: false,
            vui_overscan_appropriate_flag: false,
            vui_colour_description_present_flag: false,
            vui_colour_primaries: 2,
            vui_transfer_characteristics: 2,
            vui_matrix_coeffs: 2,
            vui_full_range_flag: false,
            vui_chroma_loc_info_present_flag: false,
            vui_chroma_sample_loc_type_frame: None,
            vui_chroma_sample_loc_type_fields: None,
        }
    }
}

impl VvcVui {
    /// `(colour_primaries, transfer_characteristics, matrix_coeffs,
    /// full_range)` when the VUI states a colour description, `None`
    /// when it leaves the colour signal unspecified.
    pub fn colour_description(&self) -> Option<(u8, u8, u8, bool)> {
        self.vui_colour_description_present_flag.then_some((
            self.vui_colour_primaries,
            self.vui_transfer_characteristics,
            self.vui_matrix_coeffs,
            self.vui_full_range_flag,
        ))
    }

    /// Explicit sample aspect ratio `(width, height)`, when
    /// `vui_aspect_ratio_idc` is [`VVC_EXTENDED_SAR`] and neither term
    /// is 0. The code points below 255 are those of ITU-T H.273
    /// SampleAspectRatio and are left to the caller.
    pub fn extended_sample_aspect_ratio(&self) -> Option<(u16, u16)> {
        (self.vui_aspect_ratio_idc == VVC_EXTENDED_SAR
            && self.vui_sar_width != 0
            && self.vui_sar_height != 0)
            .then_some((self.vui_sar_width, self.vui_sar_height))
    }
}

/// Parse `vui_parameters()` (ITU-T H.274 §7.2) from the bytes of an SPS
/// `vui_payload()` — emulation prevention already removed, as
/// [`VvcSps::vui_payload`](super::VvcSps::vui_payload) holds them.
///
/// What follows `vui_parameters()` in the payload (the
/// `vui_payload_bit_equal_to_one` terminator and any extension bits,
/// H.266 §7.3.10) is not interpreted. A payload that ends inside a
/// field is [`BitstreamError::UnexpectedEnd`]; a chroma sample location
/// type above 6 is [`BitstreamError::InvalidData`].
pub fn parse_vui_payload(payload: &[u8]) -> Result<VvcVui, BitstreamError> {
    let mut r = BitReader::new(payload);
    let mut v = VvcVui {
        vui_progressive_source_flag: r.u(1) != 0,
        vui_interlaced_source_flag: r.u(1) != 0,
        vui_non_packed_constraint_flag: r.u(1) != 0,
        vui_non_projected_constraint_flag: r.u(1) != 0,
        vui_aspect_ratio_info_present_flag: r.u(1) != 0,
        ..VvcVui::default()
    };
    if v.vui_aspect_ratio_info_present_flag {
        v.vui_aspect_ratio_constant_flag = r.u(1) != 0;
        v.vui_aspect_ratio_idc = r.u(8) as u8;
        if v.vui_aspect_ratio_idc == VVC_EXTENDED_SAR {
            v.vui_sar_width = r.u(16) as u16;
            v.vui_sar_height = r.u(16) as u16;
        }
    }
    v.vui_overscan_info_present_flag = r.u(1) != 0;
    if v.vui_overscan_info_present_flag {
        v.vui_overscan_appropriate_flag = r.u(1) != 0;
    }
    v.vui_colour_description_present_flag = r.u(1) != 0;
    if v.vui_colour_description_present_flag {
        v.vui_colour_primaries = r.u(8) as u8;
        v.vui_transfer_characteristics = r.u(8) as u8;
        v.vui_matrix_coeffs = r.u(8) as u8;
        v.vui_full_range_flag = r.u(1) != 0;
    }
    v.vui_chroma_loc_info_present_flag = r.u(1) != 0;
    if v.vui_chroma_loc_info_present_flag {
        let loc = |r: &mut BitReader<'_>| -> Result<u32, BitstreamError> {
            let t = r.ue_strict()?;
            if t > VVC_CHROMA_SAMPLE_LOC_TYPE_MAX {
                return Err(BitstreamError::invalid(format!(
                    "vui_chroma_sample_loc_type = {t} > {VVC_CHROMA_SAMPLE_LOC_TYPE_MAX} (H.274 7.3)"
                )));
            }
            Ok(t)
        };
        if v.vui_progressive_source_flag && !v.vui_interlaced_source_flag {
            v.vui_chroma_sample_loc_type_frame = Some(loc(&mut r)?);
        } else {
            v.vui_chroma_sample_loc_type_fields = Some((loc(&mut r)?, loc(&mut r)?));
        }
    }
    if r.bit_pos() > r.total_bits() {
        return Err(BitstreamError::unexpected_end(
            "vui_parameters() runs past the end of the VUI payload",
        ));
    }
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bit_writer::BitWriter;

    fn bits(spec: &str) -> Vec<u8> {
        let mut w = BitWriter::new();
        for c in spec.chars() {
            match c {
                '0' => w.write_bit(0),
                '1' => w.write_bit(1),
                _ => {}
            }
        }
        while !w.byte_aligned() {
            w.write_bit(0);
        }
        w.finish()
    }

    /// H.274 §7.2 walked by hand: progressive source, extended SAR
    /// 4:3, overscan, BT.2020 / PQ / BT.2020 NCL full range, chroma
    /// location type 2 for frames.
    #[test]
    fn every_field_present() {
        let payload = bits(concat!(
            "1 0 1 1", // progressive, not interlaced, non-packed, non-projected
            "1 1 11111111 0000000000000100 0000000000000011", // SAR 4:3, constant
            "1 1",     // overscan appropriate
            "1 00001001 00010000 00001001 1", // 9 / 16 / 9, full range
            "1 011",   // chroma loc frame ue(2)
            "1",       // vui_payload_bit_equal_to_one
        ));
        let v = parse_vui_payload(&payload).unwrap();
        assert!(v.vui_progressive_source_flag && !v.vui_interlaced_source_flag);
        assert!(v.vui_non_packed_constraint_flag && v.vui_non_projected_constraint_flag);
        assert!(v.vui_aspect_ratio_constant_flag);
        assert_eq!(v.extended_sample_aspect_ratio(), Some((4, 3)));
        assert!(v.vui_overscan_info_present_flag && v.vui_overscan_appropriate_flag);
        assert_eq!(v.colour_description(), Some((9, 16, 9, true)));
        assert_eq!(v.vui_chroma_sample_loc_type_frame, Some(2));
        assert_eq!(v.vui_chroma_sample_loc_type_fields, None);
    }

    #[test]
    fn absent_fields_take_inferred_values() {
        let v = parse_vui_payload(&bits("0 0 0 0 0 0 0 0 1")).unwrap();
        assert_eq!(v, VvcVui::default());
        assert_eq!(v.colour_description(), None);
        assert_eq!(
            (
                v.vui_colour_primaries,
                v.vui_transfer_characteristics,
                v.vui_matrix_coeffs
            ),
            (2, 2, 2)
        );
    }

    /// An interlaced source codes one location per field.
    #[test]
    fn field_chroma_locations() {
        let v = parse_vui_payload(&bits("0 1 0 0 0 0 0 1 010 00111 1")).unwrap();
        assert_eq!(v.vui_chroma_sample_loc_type_fields, Some((1, 6)));
        assert_eq!(v.vui_chroma_sample_loc_type_frame, None);
        // 7 is out of range.
        assert!(matches!(
            parse_vui_payload(&bits("0 1 0 0 0 0 0 1 010 0001000 1")),
            Err(BitstreamError::InvalidData(_))
        ));
    }

    #[test]
    fn truncated_payloads_are_refused() {
        assert!(matches!(
            parse_vui_payload(&[]),
            Err(BitstreamError::UnexpectedEnd(_))
        ));
        // Colour description announced, three bytes short.
        assert!(matches!(
            parse_vui_payload(&bits("0 0 0 0 0 0 1 0")),
            Err(BitstreamError::UnexpectedEnd(_))
        ));
        // Extended SAR announced, width cut.
        assert!(matches!(
            parse_vui_payload(&bits("0 0 0 0 1 0 11111111 0000")),
            Err(BitstreamError::UnexpectedEnd(_))
        ));
    }
}
