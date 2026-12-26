//! `HEVCDecoderConfigurationRecord` — the `hvcC` configuration of
//! ISO/IEC 14496-15 §8.3.2.1.2.
//!
//! [`HevcDecoderConfigurationRecord::parse`] validates the record
//! against the bytes present and borrows from the input; nothing is
//! allocated, the work is bounded by the record length, and iterating
//! the NAL units afterwards cannot fail.

use crate::BitstreamError;

/// A parsed `HEVCDecoderConfigurationRecord`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct HevcDecoderConfigurationRecord<'a> {
    /// `configurationVersion` (1).
    pub configuration_version: u8,
    /// `general_profile_space` (2 bits).
    pub general_profile_space: u8,
    /// `general_tier_flag`.
    pub general_tier_flag: bool,
    /// `general_profile_idc` (5 bits).
    pub general_profile_idc: u8,
    /// `general_profile_compatibility_flags`.
    pub general_profile_compatibility_flags: u32,
    /// `general_constraint_indicator_flags` (48 bits).
    pub general_constraint_indicator_flags: u64,
    /// `general_level_idc`.
    pub general_level_idc: u8,
    /// `min_spatial_segmentation_idc` (12 bits).
    pub min_spatial_segmentation_idc: u16,
    /// `parallelismType` (2 bits).
    pub parallelism_type: u8,
    /// `chroma_format_idc` (2 bits).
    pub chroma_format_idc: u8,
    /// `bit_depth_luma_minus8` (3 bits).
    pub bit_depth_luma_minus8: u8,
    /// `bit_depth_chroma_minus8` (3 bits).
    pub bit_depth_chroma_minus8: u8,
    /// `avgFrameRate`, frames per 256 seconds; 0 = unspecified.
    pub avg_frame_rate: u16,
    /// `constantFrameRate` (2 bits).
    pub constant_frame_rate: u8,
    /// `numTemporalLayers` (3 bits).
    pub num_temporal_layers: u8,
    /// `temporalIdNested`.
    pub temporal_id_nested: bool,
    /// `lengthSizeMinusOne` (2 bits).
    pub length_size_minus_one: u8,
    /// `numOfArrays`.
    pub num_of_arrays: u8,
    arrays: &'a [u8],
}

/// One NAL unit of a configuration record's arrays.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct HevcConfigNalUnit<'a> {
    /// `array_completeness` of the array the unit is in.
    pub array_completeness: bool,
    /// `NAL_unit_type` the array announces (6 bits).
    pub nal_unit_type: u8,
    /// The NAL unit, two-byte header first.
    pub nal: &'a [u8],
}

impl<'a> HevcDecoderConfigurationRecord<'a> {
    /// Parse a record. Every declared count and length is checked
    /// against the bytes present.
    pub fn parse(buf: &'a [u8]) -> Result<Self, BitstreamError> {
        let head: &[u8; 23] = buf
            .first_chunk()
            .ok_or_else(|| BitstreamError::unexpected_end("hvcC record shorter than 23 bytes"))?;
        if head[0] != 1 {
            return Err(BitstreamError::invalid(format!(
                "hvcC configurationVersion = {} (expected 1)",
                head[0]
            )));
        }
        let num_of_arrays = head[22];
        let mut pos = 23;
        let truncated = || BitstreamError::unexpected_end("hvcC array truncated");
        let u16_at = |pos: usize| {
            buf.get(pos..pos + 2)
                .map(|b| usize::from(u16::from_be_bytes([b[0], b[1]])))
                .ok_or_else(truncated)
        };
        for _ in 0..num_of_arrays {
            let num_nalus = u16_at(pos + 1)?;
            pos += 3;
            for _ in 0..num_nalus {
                pos += 2 + u16_at(pos)?;
                if pos > buf.len() {
                    return Err(truncated());
                }
            }
        }
        Ok(HevcDecoderConfigurationRecord {
            configuration_version: head[0],
            general_profile_space: head[1] >> 6,
            general_tier_flag: head[1] & 0x20 != 0,
            general_profile_idc: head[1] & 0x1F,
            general_profile_compatibility_flags: u32::from_be_bytes([
                head[2], head[3], head[4], head[5],
            ]),
            general_constraint_indicator_flags: head[6..12]
                .iter()
                .fold(0, |v, &b| v << 8 | u64::from(b)),
            general_level_idc: head[12],
            min_spatial_segmentation_idc: u16::from_be_bytes([head[13], head[14]]) & 0x0FFF,
            parallelism_type: head[15] & 3,
            chroma_format_idc: head[16] & 3,
            bit_depth_luma_minus8: head[17] & 7,
            bit_depth_chroma_minus8: head[18] & 7,
            avg_frame_rate: u16::from_be_bytes([head[19], head[20]]),
            constant_frame_rate: head[21] >> 6,
            num_temporal_layers: (head[21] >> 3) & 7,
            temporal_id_nested: head[21] & 4 != 0,
            length_size_minus_one: head[21] & 3,
            num_of_arrays,
            arrays: &buf[23..pos],
        })
    }

    /// NAL unit length size of the samples in bytes
    /// (`lengthSizeMinusOne + 1`).
    pub fn length_size(&self) -> usize {
        usize::from(self.length_size_minus_one) + 1
    }

    /// The NAL units of every array, in record order.
    pub fn nal_units(&self) -> HevcConfigNalUnits<'a> {
        HevcConfigNalUnits {
            rest: self.arrays,
            left_in_array: 0,
            array_completeness: false,
            nal_unit_type: 0,
        }
    }
}

/// Iterator returned by [`HevcDecoderConfigurationRecord::nal_units`].
#[derive(Debug, Clone)]
pub struct HevcConfigNalUnits<'a> {
    rest: &'a [u8],
    left_in_array: u16,
    array_completeness: bool,
    nal_unit_type: u8,
}

impl<'a> Iterator for HevcConfigNalUnits<'a> {
    type Item = HevcConfigNalUnit<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        // The parser walked these bytes already; `?` only ends the
        // iteration at the end of the arrays.
        while self.left_in_array == 0 {
            let (head, rest) = self.rest.split_first_chunk::<3>()?;
            self.array_completeness = head[0] & 0x80 != 0;
            self.nal_unit_type = head[0] & 0x3F;
            self.left_in_array = u16::from_be_bytes([head[1], head[2]]);
            self.rest = rest;
        }
        self.left_in_array -= 1;
        let (len, rest) = self.rest.split_first_chunk::<2>()?;
        let (nal, rest) = rest.split_at_checked(usize::from(u16::from_be_bytes(*len)))?;
        self.rest = rest;
        Some(HevcConfigNalUnit {
            array_completeness: self.array_completeness,
            nal_unit_type: self.nal_unit_type,
            nal,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Main 10, level 4, 4:2:0 10-bit, two temporal layers, 4-byte
    /// lengths; VPS, two SPS (one of layer 1), PPS and an empty array.
    fn record() -> Vec<u8> {
        let mut r = vec![1, 0x22, 0x20, 0, 0, 0, 0x90, 0, 0, 0, 0, 0, 120];
        r.extend([0xF0, 0x00, 0xFC, 0xFC | 1, 0xF8 | 2, 0xF8 | 2]);
        r.extend((25u16 * 256).to_be_bytes());
        r.push(1 << 6 | 2 << 3 | 1 << 2 | 3);
        r.push(4);
        r.extend([0x80 | 32, 0, 1, 0, 3, 0x40, 1, 0x0C]);
        r.extend([0x80 | 33, 0, 2, 0, 3, 0x42, 1, 0x01, 0, 2, 0x42, 9]);
        r.extend([34, 0, 1, 0, 3, 0x44, 1, 0xC0]);
        r.extend([39, 0, 0]);
        r
    }

    #[test]
    fn every_field() {
        let buf = record();
        let rec = HevcDecoderConfigurationRecord::parse(&buf).unwrap();
        assert_eq!(
            (
                rec.general_profile_space,
                rec.general_tier_flag,
                rec.general_profile_idc
            ),
            (0, true, 2)
        );
        assert_eq!(rec.general_profile_compatibility_flags, 0x2000_0000);
        assert_eq!(rec.general_constraint_indicator_flags, 0x9000_0000_0000);
        assert_eq!(rec.general_level_idc, 120);
        assert_eq!((rec.chroma_format_idc, rec.bit_depth_luma_minus8), (1, 2));
        assert_eq!(rec.avg_frame_rate, 25 * 256);
        assert_eq!(
            (
                rec.constant_frame_rate,
                rec.num_temporal_layers,
                rec.temporal_id_nested
            ),
            (1, 2, true)
        );
        assert_eq!((rec.length_size(), rec.num_of_arrays), (4, 4));
        let nals: Vec<_> = rec.nal_units().collect();
        assert_eq!(
            nals.iter()
                .map(|n| (n.nal_unit_type, n.array_completeness, n.nal))
                .collect::<Vec<_>>(),
            [
                (32, true, &[0x40, 1, 0x0C][..]),
                (33, true, &[0x42, 1, 0x01]),
                (33, true, &[0x42, 9]),
                (34, false, &[0x44, 1, 0xC0]),
            ]
        );
    }

    #[test]
    fn truncations_are_errors() {
        let buf = record();
        for cut in 0..buf.len() {
            assert!(
                HevcDecoderConfigurationRecord::parse(&buf[..cut]).is_err(),
                "cut at {cut}"
            );
        }
        let mut bad = buf.clone();
        bad[0] = 2;
        assert!(HevcDecoderConfigurationRecord::parse(&bad).is_err());
        // 255 arrays of 65 535 units announced, nothing there.
        let mut huge = buf[..22].to_vec();
        huge.extend([255, 33, 0xFF, 0xFF]);
        assert!(HevcDecoderConfigurationRecord::parse(&huge).is_err());
    }
}
