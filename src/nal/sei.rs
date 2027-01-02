//! Byte-aligned SEI framing shared by H.264, H.265 and H.266.

use crate::BitstreamError;

/// One SEI message borrowed from an unescaped RBSP.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct SeiMessageRef<'a> {
    /// Byte offset of the first payload type byte within the RBSP.
    pub offset: usize,
    /// Byte offset of the payload, after both variable-length fields.
    pub payload_offset: usize,
    /// Codec-specific payload type.
    pub payload_type: u32,
    /// Raw payload, excluding the SEI header and trailing bits.
    pub payload: &'a [u8],
}

/// Iterate over complete messages in an SEI RBSP without copying payloads.
///
/// Pass the bytes after the NAL header, with emulation prevention removed
/// by [`super::ebsp_to_rbsp_cow`]. For just the types in escaped data,
/// use [`super::sei_payload_types`]. At least one message is required.
/// Truncation or overflow produces one error and ends iteration. As in
/// the codec-specific parsers, trailing zero padding is accepted.
///
/// ```
/// use oxideav_bitstream::nal::sei_messages;
/// let mut messages = sei_messages(&[5, 2, 17, 18, 0x80]);
/// let message = messages.next().unwrap().unwrap();
/// assert_eq!((message.payload_type, message.payload_offset), (5, 2));
/// assert_eq!(message.payload, &[17, 18]);
/// assert!(messages.next().is_none());
/// ```
pub fn sei_messages(rbsp: &[u8]) -> SeiMessages<'_> {
    // Compute the boundary once. Check declared lengths against the full
    // input because a message may end in zero bytes.
    let significant = rbsp.iter().rposition(|&b| b != 0).map_or(0, |i| i + 1);
    SeiMessages {
        rbsp,
        significant,
        offset: 0,
        done: false,
    }
}

/// Borrowed SEI iterator returned by [`sei_messages`].
#[derive(Debug, Clone)]
pub struct SeiMessages<'a> {
    rbsp: &'a [u8],
    significant: usize,
    offset: usize,
    done: bool,
}

impl<'a> Iterator for SeiMessages<'a> {
    type Item = Result<SeiMessageRef<'a>, BitstreamError>;
    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        let message = read_message(self.rbsp, &mut self.offset);
        self.done = message.is_err()
            || self.offset >= self.significant
            || (self.significant - self.offset == 1 && self.rbsp[self.offset] == 0x80);
        Some(message)
    }
}
impl std::iter::FusedIterator for SeiMessages<'_> {}

fn field(rbsp: &[u8], offset: &mut usize, name: &str) -> Result<u64, BitstreamError> {
    let mut value = 0u64;
    loop {
        let byte = *rbsp.get(*offset).ok_or_else(|| {
            BitstreamError::unexpected_end(format!("SEI message truncated in {name}"))
        })?;
        *offset += 1;
        value = value
            .checked_add(u64::from(byte))
            .ok_or_else(|| BitstreamError::invalid(format!("SEI {name} overflow")))?;
        if byte != 0xff {
            return Ok(value);
        }
    }
}

// Also used by VVC scalable nesting, which declares its message count
// explicitly and does not use RBSP trailing bits between messages.
pub(crate) fn read_message<'a>(
    rbsp: &'a [u8],
    cursor: &mut usize,
) -> Result<SeiMessageRef<'a>, BitstreamError> {
    let offset = *cursor;
    let payload_type = field(rbsp, cursor, "payloadType")?;
    let size = field(rbsp, cursor, "payloadSize")?;
    let payload_offset = *cursor;
    let end = usize::try_from(size)
        .ok()
        .and_then(|n| payload_offset.checked_add(n))
        .ok_or_else(|| BitstreamError::invalid("SEI payloadSize overflow"))?;
    let payload = rbsp.get(payload_offset..end).ok_or_else(|| {
        BitstreamError::unexpected_end(format!(
            "SEI payloadSize={size} overruns RBSP ({} bytes left)",
            rbsp.len() - payload_offset
        ))
    })?;
    let payload_type = u32::try_from(payload_type)
        .map_err(|_| BitstreamError::invalid("SEI payloadType exceeds u32"))?;
    *cursor = end;
    Ok(SeiMessageRef {
        offset,
        payload_offset,
        payload_type,
        payload,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{h264, h266, hevc, nal};
    use std::borrow::Cow;

    #[test]
    fn payloads_borrow_input_and_record_both_offsets() {
        let mut data = vec![0xff, 0xff, 1, 0xff, 0];
        data.extend([0x2a; 255]);
        data.extend([128, 1, 0, 6, 0, 0x80, 0, 0]);
        let messages = sei_messages(&data).collect::<Result<Vec<_>, _>>().unwrap();
        assert_eq!(messages.len(), 3);
        assert_eq!(messages[0].payload_type, 511);
        assert_eq!((messages[0].offset, messages[0].payload_offset), (0, 5));
        assert!(std::ptr::eq(messages[0].payload, &data[5..260]));
        assert_eq!(messages[1].payload_type, 128);
        assert_eq!(messages[1].payload, &[0]);
        assert_eq!((messages[2].offset, messages[2].payload_offset), (263, 265));
        assert!(messages[2].payload.is_empty());
    }

    #[test]
    fn iterator_fails_once_and_preserves_the_valid_prefix() {
        for bad in [b"".as_slice(), &[255], &[1, 255], &[1, 5, 7], &[0x80]] {
            let mut messages = sei_messages(bad);
            assert!(matches!(
                messages.next(),
                Some(Err(BitstreamError::UnexpectedEnd(_)))
            ));
            assert!(messages.next().is_none());
        }
        let mut messages = sei_messages(&[5, 1, 0, 0xff, 0xff]);
        assert_eq!(messages.next().unwrap().unwrap().payload, [0]);
        assert!(messages.next().unwrap().is_err());
        assert!(messages.next().is_none());
        assert_eq!(
            sei_messages(&[0, 2, 0, 0]).next().unwrap().unwrap().payload,
            [0, 0]
        );
    }

    #[test]
    fn escaped_payloads_match_owned_parsers_and_byte_iterator() {
        for input in [b"".as_slice(), &[3, 0, 3, 0, 3], &[5, 2, 17, 17, 128]] {
            assert!(matches!(nal::ebsp_to_rbsp_cow(input), Cow::Borrowed(_)));
        }
        let rbsp = [5, 10, 0, 0, 0, 0, 1, 0, 0, 3, 0, 0, 6, 1, 0, 128];
        let ebsp = nal::rbsp_to_ebsp(&rbsp);
        let data = nal::ebsp_to_rbsp_cow(&ebsp);
        assert!(matches!(data, Cow::Owned(_)));
        assert_eq!(data.as_ref(), rbsp);
        let check = |got: Vec<(u32, Vec<u8>)>| {
            assert_eq!(got, vec![(5, rbsp[2..12].to_vec()), (6, vec![0])]);
        };
        let avc = [&[6][..], &ebsp].concat();
        let hevc = [&[78, 1][..], &ebsp].concat();
        let vvc = [&[0, 23 << 3 | 1][..], &ebsp].concat();
        check(
            h264::sei::parse_sei_nal(&avc)
                .unwrap()
                .into_iter()
                .map(|m| (m.payload_type, m.payload))
                .collect(),
        );
        check(
            hevc::sei::parse_sei_nal(&hevc)
                .unwrap()
                .into_iter()
                .map(|m| (m.payload_type, m.payload))
                .collect(),
        );
        check(
            h266::sei::parse_sei_nal(&vvc)
                .unwrap()
                .into_iter()
                .map(|m| (m.payload_type, m.payload))
                .collect(),
        );
        // Exhaust the short combinations around the removal boundary,
        // including incomplete prefixes and adjacent escapes.
        for code in 0..4u32.pow(7) {
            let raw: [u8; 7] = std::array::from_fn(|i| ((code >> (2 * i)) & 3) as u8);
            assert!(nal::RbspBytes::new(&raw).eq(nal::ebsp_to_rbsp_cow(&raw).iter().copied()));
        }
    }
}
