//! `AVCDecoderConfigurationRecord` — the `avcC` configuration of
//! ISO/IEC 14496-15 §5.3.2.1.2.
//!
//! [`AvcDecoderConfigurationRecord::parse`] validates the record
//! against the bytes present and borrows from the input; nothing is
//! allocated and iterating the parameter sets afterwards cannot fail.

use crate::BitstreamError;

/// A parsed `AVCDecoderConfigurationRecord`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct AvcDecoderConfigurationRecord<'a> {
    /// `configurationVersion` (1).
    pub configuration_version: u8,
    /// `AVCProfileIndication`.
    pub profile_indication: u8,
    /// `profile_compatibility`: the constraint-flags byte of the SPS.
    pub profile_compatibility: u8,
    /// `AVCLevelIndication`.
    pub level_indication: u8,
    /// `lengthSizeMinusOne` (2 bits).
    pub length_size_minus_one: u8,
    /// `numOfSequenceParameterSets` (5 bits).
    pub num_sps: u8,
    /// `numOfPictureParameterSets`.
    pub num_pps: u8,
    /// `(chroma_format, bit_depth_luma_minus8, bit_depth_chroma_minus8)`
    /// of the trailer that profiles other than 66, 77 and 88 carry.
    /// `None` when the record ends before it, which files written to
    /// the first edition do.
    pub format: Option<(u8, u8, u8)>,
    /// `numOfSequenceParameterSetExt`.
    pub num_sps_ext: u8,
    sps: &'a [u8],
    pps: &'a [u8],
    sps_ext: &'a [u8],
}

impl<'a> AvcDecoderConfigurationRecord<'a> {
    /// Parse a record. Every declared count and length is checked
    /// against the bytes present.
    pub fn parse(buf: &'a [u8]) -> Result<Self, BitstreamError> {
        let head: &[u8; 6] = buf
            .first_chunk()
            .ok_or_else(|| BitstreamError::unexpected_end("avcC record shorter than 6 bytes"))?;
        if head[0] != 1 {
            return Err(BitstreamError::invalid(format!(
                "avcC configurationVersion = {} (expected 1)",
                head[0]
            )));
        }
        let num_sps = head[5] & 0x1F;
        let mut pos = 6;
        let sps = sets(buf, &mut pos, num_sps)?;
        let num_pps = *buf
            .get(pos)
            .ok_or_else(|| BitstreamError::unexpected_end("avcC ends before its PPS count"))?;
        pos += 1;
        let pps = sets(buf, &mut pos, num_pps)?;
        let mut rec = AvcDecoderConfigurationRecord {
            configuration_version: head[0],
            profile_indication: head[1],
            profile_compatibility: head[2],
            level_indication: head[3],
            length_size_minus_one: head[4] & 3,
            num_sps,
            num_pps,
            format: None,
            num_sps_ext: 0,
            sps,
            pps,
            sps_ext: &[],
        };
        if !matches!(rec.profile_indication, 66 | 77 | 88)
            && let Some(trailer) = buf.get(pos..pos + 4)
        {
            pos += 4;
            // A trailer whose extension sets do not fit is taken as
            // absent rather than failing the record.
            if let Ok(ext) = sets(buf, &mut pos, trailer[3]) {
                rec.format = Some((trailer[0] & 3, trailer[1] & 7, trailer[2] & 7));
                rec.num_sps_ext = trailer[3];
                rec.sps_ext = ext;
            }
        }
        Ok(rec)
    }

    /// NAL unit length size of the samples in bytes
    /// (`lengthSizeMinusOne + 1`).
    pub fn length_size(&self) -> usize {
        usize::from(self.length_size_minus_one) + 1
    }

    /// `sequenceParameterSetNALUnit`s, header byte first.
    pub fn sequence_parameter_sets(&self) -> LengthPrefixed16<'a> {
        LengthPrefixed16(self.sps)
    }

    /// `pictureParameterSetNALUnit`s.
    pub fn picture_parameter_sets(&self) -> LengthPrefixed16<'a> {
        LengthPrefixed16(self.pps)
    }

    /// `sequenceParameterSetExtNALUnit`s.
    pub fn sequence_parameter_set_extensions(&self) -> LengthPrefixed16<'a> {
        LengthPrefixed16(self.sps_ext)
    }
}

/// Walk `count` (16-bit length, bytes) entries from `*pos`; returns the
/// bytes they span.
fn sets<'a>(buf: &'a [u8], pos: &mut usize, count: u8) -> Result<&'a [u8], BitstreamError> {
    let start = *pos;
    for _ in 0..count {
        let len = buf
            .get(*pos..*pos + 2)
            .map(|b| usize::from(u16::from_be_bytes([b[0], b[1]])))
            .filter(|len| *pos + 2 + len <= buf.len())
            .ok_or_else(|| BitstreamError::unexpected_end("avcC parameter set truncated"))?;
        *pos += 2 + len;
    }
    Ok(&buf[start..*pos])
}

/// Iterator over NAL units behind 16-bit big-endian lengths, as the
/// decoder configuration records store them. Built over bytes a parser
/// has validated.
#[derive(Debug, Clone)]
pub struct LengthPrefixed16<'a>(&'a [u8]);

impl<'a> Iterator for LengthPrefixed16<'a> {
    type Item = &'a [u8];

    fn next(&mut self) -> Option<&'a [u8]> {
        let (len, rest) = self.0.split_first_chunk::<2>()?;
        let (nal, rest) = rest.split_at_checked(usize::from(u16::from_be_bytes(*len)))?;
        self.0 = rest;
        Some(nal)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SPS: &[u8] = &[0x67, 100, 0, 31, 0xAC];
    const PPS: &[u8] = &[0x68, 0xEE, 0x3C, 0x80];

    fn record(profile: u8, trailer: bool) -> Vec<u8> {
        let mut r = vec![1, profile, 0, 31, 0xFC | 3, 0xE0 | 2];
        for _ in 0..2 {
            r.extend((SPS.len() as u16).to_be_bytes());
            r.extend(SPS);
        }
        r.push(1);
        r.extend((PPS.len() as u16).to_be_bytes());
        r.extend(PPS);
        if trailer {
            r.extend([0xFC | 1, 0xF8 | 2, 0xF8 | 2, 1, 0, 2, 0x6D, 0x80]);
        }
        r
    }

    #[test]
    fn high_profile_record_with_trailer() {
        let buf = record(100, true);
        let rec = AvcDecoderConfigurationRecord::parse(&buf).unwrap();
        assert_eq!(rec.length_size(), 4);
        assert_eq!((rec.profile_indication, rec.level_indication), (100, 31));
        assert_eq!((rec.num_sps, rec.num_pps, rec.num_sps_ext), (2, 1, 1));
        assert_eq!(
            rec.sequence_parameter_sets().collect::<Vec<_>>(),
            [SPS, SPS]
        );
        assert_eq!(rec.picture_parameter_sets().collect::<Vec<_>>(), [PPS]);
        assert_eq!(rec.format, Some((1, 2, 2)));
        assert_eq!(
            rec.sequence_parameter_set_extensions().collect::<Vec<_>>(),
            [&[0x6D, 0x80][..]]
        );
    }

    #[test]
    fn trailer_is_optional_and_profile_gated() {
        // High profile written without the trailer.
        let rec_bytes = record(100, false);
        let rec = AvcDecoderConfigurationRecord::parse(&rec_bytes).unwrap();
        assert_eq!((rec.format, rec.num_sps_ext), (None, 0));
        // Baseline: bytes after the PPS are not a trailer.
        let rec_bytes = record(66, true);
        let rec = AvcDecoderConfigurationRecord::parse(&rec_bytes).unwrap();
        assert_eq!(rec.format, None);
    }

    #[test]
    fn truncations_are_errors() {
        let buf = record(100, false);
        for cut in 0..buf.len() {
            assert!(
                AvcDecoderConfigurationRecord::parse(&buf[..cut]).is_err(),
                "cut at {cut}"
            );
        }
        let mut bad = buf.clone();
        bad[0] = 0;
        assert!(AvcDecoderConfigurationRecord::parse(&bad).is_err());
        // 31 SPS of 65 535 bytes announced, none present.
        assert!(
            AvcDecoderConfigurationRecord::parse(&[1, 100, 0, 31, 0xFF, 0xFF, 0xFF, 0xFF]).is_err()
        );
    }
}
