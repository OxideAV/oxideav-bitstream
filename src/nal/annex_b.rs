//! Start-code-delimited video units.

/// A borrowed Annex B unit. Both offsets count bytes from the beginning
/// of the buffer passed to [`annex_b`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct AnnexBUnit<'a> {
    /// First byte of the three- or four-byte start code.
    pub start_code_offset: usize,
    /// First byte after the start code.
    pub offset: usize,
    /// Header and escaped payload, without the start code.
    pub data: &'a [u8],
}

/// Walk a buffer of AVC, HEVC or VVC NAL units without allocating.
///
/// Matches the codec-specific `split_annex_b` functions. Bytes before
/// the first prefix are skipped. A run of three or more zeros followed
/// by one uses its last three zeros for the prefix. Extra zeros stay
/// with the preceding unit. Adjacent and final prefixes yield empty
/// units so callers can detect a missing header.
///
/// ```
/// use oxideav_bitstream::nal::annex_b;
/// let bytes = [0, 0, 1, 0x09, 0xf0, 0, 0, 0, 1, 0x65, 0x80];
/// let second = annex_b(&bytes).nth(1).unwrap();
/// assert_eq!((second.start_code_offset, second.offset), (5, 9));
/// assert_eq!(second.data, &[0x65, 0x80]);
/// ```
pub fn annex_b(buf: &[u8]) -> AnnexB<'_> {
    AnnexB {
        buf,
        next: prefix(buf, 0),
    }
}

/// Iterator returned by [`annex_b`].
#[derive(Clone, Debug)]
pub struct AnnexB<'a> {
    buf: &'a [u8],
    next: Option<(usize, usize)>,
}

impl<'a> Iterator for AnnexB<'a> {
    type Item = AnnexBUnit<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        let (start_code_offset, offset) = self.next?;
        self.next = prefix(self.buf, offset);
        let end = self.next.map_or(self.buf.len(), |(start, _)| start);
        Some(AnnexBUnit {
            start_code_offset,
            offset,
            data: &self.buf[offset..end],
        })
    }
}

impl std::iter::FusedIterator for AnnexB<'_> {}

/// Find the next prefix as (start, body). Search for the final 01
/// first. Looking back at the zeros handles prefixes across word
/// boundaries and avoids rescanning long runs of zero padding.
fn prefix(buf: &[u8], from: usize) -> Option<(usize, usize)> {
    let bytes = &buf[from..];
    let mut i = 2;
    while i < bytes.len() {
        if let Some(word) = bytes[i..].first_chunk::<8>() {
            // XOR maps 01 to zero. Subtracting one from each lane sets
            // a previously clear high bit on a zero byte. Only use this
            // to skip words with no matches, since borrows cross lanes.
            const ONES: u64 = 0x0101_0101_0101_0101;
            let x = u64::from_ne_bytes(*word) ^ ONES;
            if x.wrapping_sub(ONES) & !x & (ONES << 7) == 0 {
                i += 8;
                continue;
            }
        }
        let end = (i + 8).min(bytes.len());
        while i < end {
            if bytes[i] == 1 && bytes[i - 1] == 0 && bytes[i - 2] == 0 {
                let four = i >= 3 && bytes[i - 3] == 0;
                return Some((from + i - 2 - usize::from(four), from + i + 1));
            }
            i += 1;
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn offsets_across_words_empty_units_and_escapes() {
        for pad in 0..32 {
            let mut buf = vec![0x15; pad];
            buf.extend_from_slice(&[0, 0, 1, 0x06, 0, 0, 3, 1, 0x80, 0, 0, 0, 1, 0, 0, 1]);
            let mut it = annex_b(&buf);
            let first = it.next().unwrap();
            assert_eq!(first.start_code_offset, pad);
            assert_eq!(first.offset, pad + 3);
            assert_eq!(first.data, &buf[pad + 3..pad + 9]);
            let mut copy = it.clone();
            assert_eq!(it.next().unwrap().data, &[] as &[u8]);
            assert_eq!(it.next().unwrap().offset, pad + 16);
            assert_eq!(copy.next().unwrap().offset, pad + 13);
            assert_eq!(copy.next().unwrap().data.len(), 0);
            assert_eq!(it.next(), None);
            assert_eq!(it.next(), None);
        }
    }

    #[test]
    fn every_short_prefix_pattern_matches_a_scalar_walk() {
        for len in 0..=16 {
            for mask in 0..1u32 << len {
                let buf: Vec<_> = (0..len).map(|b| ((mask >> b) & 1) as u8).collect();
                let mut it = annex_b(&buf);
                let mut current = None;
                let mut pos = 0;
                while pos < buf.len() {
                    let tail = &buf[pos..];
                    let size = if tail.starts_with(&[0, 0, 0, 1]) {
                        4
                    } else if tail.starts_with(&[0, 0, 1]) {
                        3
                    } else {
                        pos += 1;
                        continue;
                    };
                    if let Some((code, start)) = current {
                        let unit = it.next().unwrap();
                        assert_eq!(
                            (unit.start_code_offset, unit.offset, unit.data),
                            (code, start, &buf[start..pos])
                        );
                    }
                    current = Some((pos, pos + size));
                    pos += size;
                }
                if let Some((code, start)) = current {
                    let unit = it.next().unwrap();
                    assert_eq!(
                        (unit.start_code_offset, unit.offset, unit.data),
                        (code, start, &buf[start..])
                    );
                }
                assert!(it.next().is_none());
            }
        }
    }
}
