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

    /// Skip `n` RBSP bytes; `false` when the payload ends first.
    ///
    /// Emulation prevention only happens behind zero bytes, so runs
    /// without any are stepped over whole.
    fn skip_bytes(&mut self, mut n: u64) -> bool {
        while n > 0 {
            if self.zeros == 0 {
                let rest = &self.ebsp[self.pos.min(self.ebsp.len())..];
                let take = rest.len().min(usize::try_from(n).unwrap_or(usize::MAX));
                let run = rest[..take].iter().position(|&b| b == 0).unwrap_or(take);
                self.pos += run;
                n -= run as u64;
                if n == 0 {
                    break;
                }
            }
            if self.next().is_none() {
                return false;
            }
            n -= 1;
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
    // Where the data ends: before the trailing zero bytes and the
    // emulation prevention bytes among them (a 0x03 behind two zero
    // bytes is always one).
    let mut end = ebsp.len();
    while end > 0
        && (ebsp[end - 1] == 0
            || (ebsp[end - 1] == 3 && end >= 3 && ebsp[end - 3..end - 1] == [0, 0]))
    {
        end -= 1;
    }
    SeiPayloadTypes {
        bytes: RbspBytes::new(ebsp),
        end,
        started: false,
        done: false,
    }
}

/// See [`sei_payload_types`].
#[derive(Debug, Clone)]
pub struct SeiPayloadTypes<'a> {
    bytes: RbspBytes<'a>,
    /// Offset past the last byte that is neither a trailing zero nor
    /// an emulation prevention byte among the trailing zeros.
    end: usize,
    started: bool,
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
        // §7.3.2.3: sei_message() is read once, then again while
        // more_rbsp_data(): at a byte boundary that is false when only
        // rbsp_trailing_bits() (a 0x80 byte, then zero bytes) is left.
        let ebsp = self.bytes.ebsp;
        let mut pos = self.bytes.position();
        if self.bytes.zeros >= 2 && ebsp.get(pos) == Some(&3) {
            pos += 1; // an emulation prevention byte comes first
        }
        let only_trailing_bits = pos >= self.end || (pos + 1 == self.end && ebsp[pos] == 0x80);
        if self.done || (self.started && only_trailing_bits) {
            self.done = true;
            return None;
        }
        self.started = true;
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

    /// Skipping lands where reading byte by byte does, whatever the
    /// mix of zero runs and emulation prevention.
    #[test]
    fn skipping_matches_reading() {
        let mut ebsp = Vec::new();
        let mut x = 0x2545_F491u32;
        for _ in 0..600 {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            ebsp.push([0, 0, 0, 3, 3, 1, 0xFF, 0x80][(x >> 7) as usize % 8]);
        }
        let total = RbspBytes::new(&ebsp).count() as u64;
        for start in [0u64, 1, 7, 100] {
            for n in [0u64, 1, 2, 3, 5, 64, 300, total, total + 1, u64::MAX] {
                let mut read = RbspBytes::new(&ebsp);
                let mut skip = RbspBytes::new(&ebsp);
                assert!(skip.skip_bytes(start));
                for _ in 0..start {
                    read.next();
                }
                let reached = (0..n.min(total + 2)).all(|_| read.next().is_some());
                assert_eq!(skip.skip_bytes(n), reached, "start {start}, n {n}");
                assert_eq!(skip.next(), read.next(), "start {start}, n {n}");
            }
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
        // The first message is read whatever follows (§7.3.2.3), as
        // the allocating parser does: type 0x80, no size.
        assert_eq!(sei_payload_types(&[0x80]).count(), 0);
        assert_eq!(sei_payload_types(&[0, 0, 0, 0]).collect::<Vec<_>>(), [0]);
        // Trailing bits behind an emulation prevention byte.
        assert_eq!(
            sei_payload_types(&[5, 2, 0, 0, 3, 0x80]).collect::<Vec<_>>(),
            [5]
        );
        // Trailing bits behind cabac_zero_words with emulation
        // prevention end the walk.
        assert_eq!(
            sei_payload_types(&[6, 1, 0xC4, 0x80, 0, 0, 3, 0, 0, 3]).collect::<Vec<_>>(),
            [6]
        );
        // Megabytes of ff_byte: one pass, no message.
        assert_eq!(sei_payload_types(&vec![0xFF; 1 << 20]).count(), 0);
    }
}
