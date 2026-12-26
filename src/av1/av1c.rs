//! `AV1CodecConfigurationRecord`, the body of the `av1C` box (AV1
//! Codec ISO Media File Format Binding §2.3).
//!
//! ```text
//! marker(1) = 1            version(7) = 1
//! seq_profile(3)           seq_level_idx_0(5)
//! seq_tier_0(1)  high_bitdepth(1)  twelve_bit(1)  monochrome(1)
//! chroma_subsampling_x(1)  chroma_subsampling_y(1)  chroma_sample_position(2)
//! reserved(3) = 0          initial_presentation_delay_present(1)
//! initial_presentation_delay_minus_one(4) | reserved(4) = 0
//! configOBUs[]
//! ```
//!
//! The four header bytes repeat what the sequence header OBU says
//! (§2.3.4: the fields "SHALL be equal" to it), so the record is built
//! from one: [`Av1CodecConfigurationRecord::from_sequence_header_obu`]
//! reads every operating point, timing and decoder model through
//! [`parse_sequence_header_obu`] and keeps the OBU as `configOBUs`.
//! [`write_av1c`] is that plus [`Av1CodecConfigurationRecord::write`].

use super::sequence::{SequenceHeader, parse_sequence_header_obu};
use super::{Av1Obu, OBU_SEQUENCE_HEADER, obu_units};
use crate::BitstreamError;

/// An `AV1CodecConfigurationRecord`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct Av1CodecConfigurationRecord {
    pub seq_profile: u8,
    /// `seq_level_idx[ 0 ]`.
    pub seq_level_idx_0: u8,
    /// `seq_tier[ 0 ]`.
    pub seq_tier_0: bool,
    pub high_bitdepth: bool,
    pub twelve_bit: bool,
    /// `mono_chrome`.
    pub monochrome: bool,
    pub chroma_subsampling_x: bool,
    pub chroma_subsampling_y: bool,
    pub chroma_sample_position: u8,
    /// `Some` iff `initial_presentation_delay_present`.
    pub initial_presentation_delay_minus_one: Option<u8>,
    /// `configOBUs`: zero or more whole OBUs — when there is a sequence
    /// header OBU it is the first (§2.3.4).
    pub config_obus: Vec<u8>,
}

impl Av1CodecConfigurationRecord {
    /// The header fields a parsed sequence header calls for, with no
    /// `configOBUs` and no presentation delay.
    pub fn from_sequence_header(s: &SequenceHeader) -> Self {
        let c = &s.color_config;
        let point = s.operating_points.first();
        Av1CodecConfigurationRecord {
            seq_profile: s.seq_profile,
            seq_level_idx_0: point.map_or(0, |p| p.seq_level_idx),
            seq_tier_0: point.is_some_and(|p| p.seq_tier),
            // §5.5.2: BitDepth is 12 or 10 by twelve_bit under
            // high_bitdepth in profile 2, else 10 or 8 by high_bitdepth.
            high_bitdepth: c.bit_depth > 8,
            twelve_bit: c.bit_depth == 12,
            monochrome: c.monochrome,
            chroma_subsampling_x: c.subsampling_x,
            chroma_subsampling_y: c.subsampling_y,
            chroma_sample_position: c.chroma_sample_position,
            initial_presentation_delay_minus_one: None,
            config_obus: Vec::new(),
        }
    }

    /// The record of a stream whose sequence header OBU is
    /// `sequence_header_obu`: exactly one OBU of that type, header and
    /// `obu_size` field included (what
    /// [`find_sequence_header_obu`](super::find_sequence_header_obu)
    /// returns as [`Av1Obu::obu`]). The OBU becomes `configOBUs`
    /// verbatim. An error when the bytes are not one sequence header
    /// OBU or the header does not parse.
    pub fn from_sequence_header_obu(sequence_header_obu: &[u8]) -> Result<Self, BitstreamError> {
        let mut units = obu_units(sequence_header_obu);
        let obu: Av1Obu<'_> = units
            .next()
            .ok_or_else(|| BitstreamError::unexpected_end("empty sequence header OBU"))??;
        if obu.header.obu_type != OBU_SEQUENCE_HEADER {
            return Err(BitstreamError::invalid(format!(
                "OBU of type {} is not a sequence header",
                obu.header.obu_type
            )));
        }
        if obu.obu.len() != sequence_header_obu.len() {
            return Err(BitstreamError::invalid(
                "bytes after the sequence header OBU",
            ));
        }
        let header = parse_sequence_header_obu(obu.payload)?;
        Ok(Self::from_sequence_header(&header).with_config_obus(sequence_header_obu.to_vec()))
    }

    /// Set `configOBUs`.
    #[must_use]
    pub fn with_config_obus(mut self, config_obus: Vec<u8>) -> Self {
        self.config_obus = config_obus;
        self
    }

    /// Set (or clear) `initial_presentation_delay_minus_one`, 0..=15.
    #[must_use]
    pub fn with_initial_presentation_delay_minus_one(mut self, delay: Option<u8>) -> Self {
        self.initial_presentation_delay_minus_one = delay;
        self
    }

    /// `BitDepth` the flags stand for: 8, 10 or 12.
    pub fn bit_depth(&self) -> u8 {
        match (self.high_bitdepth, self.twelve_bit) {
            (false, _) => 8,
            (true, false) => 10,
            (true, true) => 12,
        }
    }

    /// The OBUs of `configOBUs`.
    pub fn config_obu_units(&self) -> impl Iterator<Item = Result<Av1Obu<'_>, BitstreamError>> {
        obu_units(&self.config_obus)
    }

    /// Parse a record (the `av1C` box body). The marker bit and the
    /// version are checked; reserved bits are not. `configOBUs` is kept
    /// as it comes — [`config_obu_units`](Self::config_obu_units) walks
    /// it.
    pub fn parse(record: &[u8]) -> Result<Self, BitstreamError> {
        let Some((&[b0, b1, b2, b3], config_obus)) = record.split_first_chunk::<4>() else {
            return Err(BitstreamError::unexpected_end(
                "AV1CodecConfigurationRecord shorter than 4 bytes",
            ));
        };
        if b0 != 0x81 {
            return Err(BitstreamError::invalid(format!(
                "AV1CodecConfigurationRecord marker / version byte {b0:#04x} (expected 0x81)"
            )));
        }
        Ok(Av1CodecConfigurationRecord {
            seq_profile: b1 >> 5,
            seq_level_idx_0: b1 & 0x1F,
            seq_tier_0: b2 & 0x80 != 0,
            high_bitdepth: b2 & 0x40 != 0,
            twelve_bit: b2 & 0x20 != 0,
            monochrome: b2 & 0x10 != 0,
            chroma_subsampling_x: b2 & 0x08 != 0,
            chroma_subsampling_y: b2 & 0x04 != 0,
            chroma_sample_position: b2 & 0x03,
            initial_presentation_delay_minus_one: (b3 & 0x10 != 0).then_some(b3 & 0x0F),
            config_obus: config_obus.to_vec(),
        })
    }

    /// Serialise the record. A field that does not fit its bits is an
    /// error.
    pub fn write(&self) -> Result<Vec<u8>, BitstreamError> {
        let delay = self.initial_presentation_delay_minus_one;
        if self.seq_profile > 7
            || self.seq_level_idx_0 > 31
            || self.chroma_sample_position > 3
            || delay.is_some_and(|d| d > 15)
        {
            return Err(BitstreamError::invalid(
                "AV1CodecConfigurationRecord field out of range",
            ));
        }
        let mut out = Vec::with_capacity(4 + self.config_obus.len());
        out.push(0x81);
        out.push(self.seq_profile << 5 | self.seq_level_idx_0);
        out.push(
            u8::from(self.seq_tier_0) << 7
                | u8::from(self.high_bitdepth) << 6
                | u8::from(self.twelve_bit) << 5
                | u8::from(self.monochrome) << 4
                | u8::from(self.chroma_subsampling_x) << 3
                | u8::from(self.chroma_subsampling_y) << 2
                | self.chroma_sample_position,
        );
        out.push(delay.map_or(0, |d| 0x10 | d));
        out.extend_from_slice(&self.config_obus);
        Ok(out)
    }
}

/// The `av1C` box body for a stream whose sequence header OBU is
/// `sequence_header_obu` (header and `obu_size` included): the four
/// bytes of fields read from it, then the OBU itself as `configOBUs`.
pub fn write_av1c(sequence_header_obu: &[u8]) -> Result<Vec<u8>, BitstreamError> {
    Av1CodecConfigurationRecord::from_sequence_header_obu(sequence_header_obu)?.write()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn record_round_trips() {
        let record = Av1CodecConfigurationRecord {
            seq_profile: 2,
            seq_level_idx_0: 13,
            seq_tier_0: true,
            high_bitdepth: true,
            twelve_bit: true,
            monochrome: false,
            chroma_subsampling_x: true,
            chroma_subsampling_y: false,
            chroma_sample_position: 2,
            initial_presentation_delay_minus_one: Some(9),
            config_obus: vec![0x0A, 0x01, 0x00],
        };
        let bytes = record.write().unwrap();
        assert_eq!(bytes, [0x81, 0x4D, 0xEA, 0x19, 0x0A, 0x01, 0x00]);
        assert_eq!(Av1CodecConfigurationRecord::parse(&bytes).unwrap(), record);
        assert_eq!(record.bit_depth(), 12);
        let units: Vec<_> = record.config_obu_units().collect();
        assert_eq!(units.len(), 1);
        assert_eq!(units[0].as_ref().unwrap().payload, [0x00]);

        let plain = Av1CodecConfigurationRecord::default();
        assert_eq!(plain.write().unwrap(), [0x81, 0, 0, 0]);
        assert_eq!(plain.bit_depth(), 8);
        assert_eq!(
            Av1CodecConfigurationRecord::parse(&[0x81, 0, 0, 0]).unwrap(),
            plain
        );
        let ten = Av1CodecConfigurationRecord::parse(&[0x81, 0x08, 0x4C, 0x00]).unwrap();
        assert_eq!((ten.bit_depth(), ten.seq_level_idx_0), (10, 8));
    }

    #[test]
    fn refusals() {
        for cut in 0..4 {
            assert!(matches!(
                Av1CodecConfigurationRecord::parse(&[0x81, 0, 0, 0][..cut]),
                Err(BitstreamError::UnexpectedEnd(_))
            ));
        }
        // No marker bit (an OBU header byte), or another version.
        for b0 in [0x0A, 0x01, 0x82, 0xFF] {
            assert!(matches!(
                Av1CodecConfigurationRecord::parse(&[b0, 0, 0, 0]),
                Err(BitstreamError::InvalidData(_))
            ));
        }
        let base = Av1CodecConfigurationRecord::default();
        let mut bad = base.clone();
        bad.seq_profile = 8;
        assert!(bad.write().is_err());
        let mut bad = base.clone();
        bad.seq_level_idx_0 = 32;
        assert!(bad.write().is_err());
        let mut bad = base.clone();
        bad.chroma_sample_position = 4;
        assert!(bad.write().is_err());
        assert!(
            base.clone()
                .with_initial_presentation_delay_minus_one(Some(16))
                .write()
                .is_err()
        );
        assert_eq!(
            base.with_initial_presentation_delay_minus_one(Some(15))
                .write()
                .unwrap(),
            [0x81, 0, 0, 0x1F]
        );
        // Not a sequence header OBU.
        assert!(write_av1c(&[]).is_err());
        assert!(write_av1c(&[0x12, 0x00]).is_err()); // temporal delimiter
        assert!(write_av1c(&[0x0A, 0x05, 0x00]).is_err()); // size past the end
        assert!(write_av1c(&[0x08, 0x00]).is_err()); // no obu_size field
        assert!(write_av1c(&[0x8A, 0x00]).is_err()); // forbidden bit
    }
}
