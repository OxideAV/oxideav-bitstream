//! Allocation-free readers over the start of a NAL unit payload.
//!
//! The parsers that only need a handful of leading fields (a parameter
//! set id, the picture-order fields of a slice, the list of SEI payload
//! types) should not pay for a full
//! [`ebsp_to_rbsp`](super::ebsp_to_rbsp) copy of a NAL unit that can run
//! to megabytes. [`rbsp_head`] undoes emulation prevention for a fixed
//! number of leading bytes on the stack, and [`sei_payload_types`] walks
//! the `sei_message()` framing in place.

/// The first `N` bytes of the RBSP of `ebsp`, with
/// `emulation_prevention_three_byte`s removed (ITU-T H.264 §7.4.1.1,
/// H.265 §7.4.2, H.266 §7.4.2.1), and how many of them are valid.
///
/// Same rule as [`ebsp_to_rbsp`](super::ebsp_to_rbsp): a `0x03` that
/// follows two zero bytes is dropped. No allocation; at most `N` bytes
/// are produced however long the input is.
pub fn rbsp_head<const N: usize>(ebsp: &[u8]) -> ([u8; N], usize) {
    let mut out = [0u8; N];
    let mut len = 0;
    let mut bytes = RbspBytes::new(ebsp);
    while len < N {
        let Some(b) = bytes.next() else { break };
        out[len] = b;
        len += 1;
    }
    (out, len)
}

/// Iterator over the RBSP bytes of an EBSP, dropping emulation
/// prevention bytes as it goes.
#[derive(Debug, Clone)]
pub struct RbspBytes<'a> {
    ebsp: &'a [u8],
    pos: usize,
    zeros: u8,
}

impl<'a> RbspBytes<'a> {
    /// Iterate over the payload that follows a NAL unit header.
    pub fn new(ebsp: &'a [u8]) -> Self {
        RbspBytes {
            ebsp,
            pos: 0,
            zeros: 0,
        }
    }

    /// Bytes of the EBSP consumed so far.
    pub fn position(&self) -> usize {
        self.pos
    }

    /// `true` when what is left is nothing, or `rbsp_trailing_bits()`
    /// (a `0x80` byte) with at most zero bytes after it — i.e.
    /// `more_rbsp_data()` is false at a byte boundary.
    fn only_trailing_bits_left(&self) -> bool {
        let rest = &self.ebsp[self.pos.min(self.ebsp.len())..];
        let significant = rest.iter().rev().skip_while(|&&b| b == 0 || b == 3).count();
        significant == 0 || (significant == 1 && rest[0] == 0x80)
    }

    /// Skip `n` RBSP bytes; `false` when the payload ends first.
    fn skip_bytes(&mut self, n: u64) -> bool {
        for _ in 0..n {
            if self.next().is_none() {
                return false;
            }
        }
        true
    }
}

impl Iterator for RbspBytes<'_> {
    type Item = u8;

    fn next(&mut self) -> Option<u8> {
        let mut b = *self.ebsp.get(self.pos)?;
        if self.zeros >= 2 && b == 3 {
            self.pos += 1;
            self.zeros = 0;
            b = *self.ebsp.get(self.pos)?;
        }
        self.pos += 1;
        self.zeros = if b == 0 {
            self.zeros.saturating_add(1)
        } else {
            0
        };
        Some(b)
    }
}

/// Iterator over the `payloadType` of every `sei_message()` in an SEI
/// RBSP (ITU-T H.264 §7.3.2.3 / §7.3.2.3.1; the framing is the same in
/// H.265 §7.3.5 and H.266 §7.3.6): `ff_byte` runs plus a last byte for
/// the type, the same for the size, then the payload, which is skipped.
///
/// `ebsp` is the SEI NAL unit *without* its header byte(s), emulation
/// prevention in place. Nothing is allocated. The walk ends at the
/// first message whose declared size overruns the NAL unit; the work is
/// bounded by the length of the input.
pub fn sei_payload_types(ebsp: &[u8]) -> SeiPayloadTypes<'_> {
    SeiPayloadTypes {
        bytes: RbspBytes::new(ebsp),
        done: false,
    }
}

/// See [`sei_payload_types`].
#[derive(Debug, Clone)]
pub struct SeiPayloadTypes<'a> {
    bytes: RbspBytes<'a>,
    done: bool,
}

impl SeiPayloadTypes<'_> {
    /// `ff_byte`s then a last byte, summed (§7.3.2.3.1). Saturates
    /// instead of overflowing: a saturated size overruns any payload.
    fn number(&mut self) -> Option<u64> {
        let mut n = 0u64;
        loop {
            let b = self.bytes.next()?;
            n = n.saturating_add(u64::from(b));
            if b != 0xFF {
                return Some(n);
            }
        }
    }
}

impl Iterator for SeiPayloadTypes<'_> {
    type Item = u32;

    fn next(&mut self) -> Option<u32> {
        if self.done || self.bytes.only_trailing_bits_left() {
            self.done = true;
            return None;
        }
        let message = (|| {
            let payload_type = self.number()?;
            let payload_size = self.number()?;
            self.bytes
                .skip_bytes(payload_size)
                .then_some(u32::try_from(payload_type).ok()?)
        })();
        if message.is_none() {
            self.done = true;
        }
        message
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nal::ebsp_to_rbsp;

    #[test]
    fn head_matches_the_full_conversion() {
        let cases: [&[u8]; 6] = [
            &[],
            &[0, 0, 3],
            &[0, 0, 3, 1, 0, 0, 3, 0, 0, 3],
            &[0, 0, 0, 3, 3, 0, 0, 3],
            &[1, 2, 3, 0, 0, 1, 0, 0, 2],
            &[0xFF; 40],
        ];
        for ebsp in cases {
            let full = ebsp_to_rbsp(ebsp);
            let (head, len) = rbsp_head::<16>(ebsp);
            assert_eq!(&head[..len], &full[..full.len().min(16)], "{ebsp:?}");
            assert_eq!(RbspBytes::new(ebsp).collect::<Vec<_>>(), full, "{ebsp:?}");
        }
    }

    #[test]
    fn sei_types_and_sizes() {
        // user_data_unregistered (5, two bytes), recovery_point (6, one
        // byte), a type of 255 + 3 with no payload, trailing bits.
        let sei = [5, 2, 0xAA, 0xBB, 6, 1, 0xC4, 0xFF, 3, 0, 0x80];
        assert_eq!(sei_payload_types(&sei).collect::<Vec<_>>(), [5, 6, 258]);
        // A payload with emulation prevention inside: 4 RBSP bytes.
        let sei = [5, 4, 0, 0, 3, 1, 9, 6, 1, 0x80, 0x80];
        assert_eq!(sei_payload_types(&sei).collect::<Vec<_>>(), [5, 6]);
    }

    #[test]
    fn overrunning_sizes_end_the_walk() {
        // Declared 255 + 255 + 16 bytes, two present.
        assert_eq!(sei_payload_types(&[6, 0xFF, 0xFF, 16, 1, 2]).count(), 0);
        // First message fine, second truncated in its size.
        assert_eq!(sei_payload_types(&[1, 0, 6, 0xFF]).collect::<Vec<_>>(), [1]);
        assert_eq!(sei_payload_types(&[]).count(), 0);
        assert_eq!(sei_payload_types(&[0x80]).count(), 0);
        // Megabytes of ff_byte: one pass, no message.
        assert_eq!(sei_payload_types(&vec![0xFF; 1 << 20]).count(), 0);
    }
}
