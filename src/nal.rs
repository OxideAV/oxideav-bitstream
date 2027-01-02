//! Shared NAL-unit byte-level helpers.
//!
//! H.264, H.265 (HEVC) and H.266 (VVC) all use the same Annex-B byte
//! stuffing rule to prevent payload bytes from accidentally forming a
//! start-code prefix: any `0x00 0x00 0x0X` triplet with `X ∈ {0,1,2,3}`
//! inside the NAL payload is escaped by inserting an `emulation_prevention_three_byte`
//! (`0x03`) between the two zeros and the third byte. Stripping that
//! byte recovers the raw byte stream payload (RBSP) from the encapsulated
//! byte stream payload (EBSP).
//!
//! The rule is described identically in:
//!
//! - ITU-T H.264 §7.4.1.1 (`Encapsulated byte sequence payload` /
//!   `NAL unit and byte stream formats` annex).
//! - ITU-T H.265 (HEVC) §7.4.1.1.
//! - ITU-T H.266 (VVC) §7.3.1.1 (general NAL unit syntax) +
//!   §7.4.2.1 (process of inserting `emulation_prevention_three_byte`).
//!
//! Before this module existed, each codec sub-module
//! ([`crate::h264`], [`crate::hevc`], [`crate::h266`]) carried its own
//! byte-identical copy of the stripper. Hosting one definition here
//! removes that drift hazard and adds the inverse direction (an
//! emulation-prevention *inserter*) that the per-codec modules did not
//! previously expose, so encoders that build an RBSP through
//! [`crate::bit_writer::BitWriter`] can frame it for the wire with the
//! same crate.
//!
//! # Clean-room
//!
//! Both functions are derived from the spec rule above. No external
//! decoder source was consulted; the algorithm is a two-line state
//! machine matched literally against the spec sentence.

/// Strip `emulation_prevention_three_byte` (`0x03`) bytes from an EBSP
/// to produce an RBSP.
///
/// The encoder inserts `0x03` after every `0x00 0x00` sequence in the
/// NAL payload whose third byte would otherwise be `0x00`, `0x01`,
/// `0x02` or `0x03`, ensuring no internal start-code prefix can be
/// constructed. Reversing the rule means: whenever a `0x00 0x00 0x03`
/// triple is seen and at least one more byte follows (so the triple is
/// not the trailing two zeros of the buffer plus a stray `0x03`),
/// drop the `0x03`.
///
/// Past-the-end safety: the function returns a new owned `Vec<u8>`;
/// the input is never mutated and shorter buffers are handled by the
/// natural loop termination.
pub fn ebsp_to_rbsp(ebsp: &[u8]) -> Vec<u8> {
    ebsp_to_rbsp_cow(ebsp).into_owned()
}

/// Remove emulation prevention, borrowing unchanged input when possible.
/// Pass the bytes after the NAL header. The output is identical to
/// [`ebsp_to_rbsp`].
pub fn ebsp_to_rbsp_cow(ebsp: &[u8]) -> std::borrow::Cow<'_, [u8]> {
    use std::borrow::Cow;
    if !ebsp.contains(&3) {
        return Cow::Borrowed(ebsp);
    }
    let mut out = Vec::new();
    let mut start = 0;
    for (i, &b) in ebsp.iter().enumerate().skip(2) {
        if b == 3 && ebsp[i - 2..i] == [0, 0] {
            if start == 0 {
                out.reserve(ebsp.len() - 1);
            }
            out.extend_from_slice(&ebsp[start..i]);
            start = i + 1;
        }
    }
    if start == 0 {
        return Cow::Borrowed(ebsp);
    }
    out.extend_from_slice(&ebsp[start..]);
    Cow::Owned(out)
}

/// Insert `emulation_prevention_three_byte` (`0x03`) bytes into an RBSP
/// to produce an EBSP — the inverse of [`ebsp_to_rbsp`].
///
/// Whenever the writer is about to emit a byte that is `0x00`, `0x01`,
/// `0x02` or `0x03` **immediately after** an existing `0x00 0x00`
/// suffix in the output, an `0x03` is inserted first. This guarantees
/// no start-code prefix (`0x00 0x00 0x01` or its 4-byte variant) can
/// appear inside the resulting EBSP payload.
///
/// The transformation also handles the trailing case described in
/// ITU-T H.264 §7.4.1.1 / H.265 §7.4.1.1 / H.266 §7.4.2.1: if the RBSP
/// ends with `0x00 0x00`, a trailing `0x03` is appended so the next
/// NAL's start-code can be distinguished from a payload-internal pair
/// of zeros. Without this an Annex-B parser scanning the concatenated
/// stream could fold the leading byte of the next start code into the
/// trailing zeros of this NAL.
///
/// Round-trip contract: `ebsp_to_rbsp(&rbsp_to_ebsp(x)) == x` for any
/// byte slice `x`. The reverse direction holds when the input is
/// already a conformant EBSP (any RBSP byte stream that did not need
/// escaping decodes back to itself); inputs that contain a non-spec
/// `0x00 0x00 0x03 X` with `X >= 4` are *not* conformant EBSPs and
/// the property does not apply.
pub fn rbsp_to_ebsp(rbsp: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(rbsp.len() + rbsp.len() / 32);
    // Number of trailing `0x00` bytes already emitted to `out`. The
    // emulation rule only fires when this count is at least 2.
    let mut zero_run = 0usize;
    for &b in rbsp {
        if zero_run >= 2 && b <= 0x03 {
            out.push(0x03);
            zero_run = 0;
        }
        out.push(b);
        if b == 0 {
            zero_run += 1;
        } else {
            zero_run = 0;
        }
    }
    // Trailing-zero guard: an RBSP that ends in `0x00 0x00` would let
    // the next access unit's start-code prefix slide one byte into the
    // current NAL, so the spec requires an escape byte at the tail.
    if zero_run >= 2 {
        out.push(0x03);
    }
    out
}

/// Number of `emulation_prevention_three_byte`s among the escaped
/// bytes that carry the first `rbsp_len` RBSP bytes of a payload.
///
/// Hardware decode APIs address the slice data inside the *escaped*
/// NAL unit while header parsers work on the RBSP: the escaped offset
/// of RBSP byte `n` is `n + emulation_prevention_bytes_before(ebsp, n)`.
/// The rule is the one [`ebsp_to_rbsp`] undoes (H.264 / H.265 §7.4.1.1,
/// H.266 §7.4.2.1).
pub fn emulation_prevention_bytes_before(ebsp: &[u8], rbsp_len: usize) -> usize {
    let (mut i, mut produced, mut removed) = (0usize, 0usize, 0usize);
    let n = ebsp.len();
    while i < n && produced < rbsp_len {
        if i + 2 < n && ebsp[i] == 0 && ebsp[i + 1] == 0 && ebsp[i + 2] == 3 {
            // The two zeros are payload; the 0x03 is not.
            let take = (rbsp_len - produced).min(2);
            produced += take;
            // The 0x03 lies before RBSP byte `rbsp_len` only when both
            // zeros were inside the range.
            if take == 2 {
                removed += 1;
            }
            i += 3;
        } else {
            produced += 1;
            i += 1;
        }
    }
    removed
}

/// Escaped (EBSP) byte offset of RBSP byte `rbsp_offset` — the inverse
/// mapping of [`ebsp_to_rbsp`] for one position.
pub fn rbsp_offset_to_ebsp(ebsp: &[u8], rbsp_offset: usize) -> usize {
    rbsp_offset + emulation_prevention_bytes_before(ebsp, rbsp_offset)
}

// ─────────────────────────── Framing conversion ─────────────────────────────
//
// The same elementary stream travels in two framings:
//
// * **Annex-B byte stream** (ITU-T H.264 / H.265 / H.266 Annex B) —
//   each NAL unit is preceded by a 3-byte (`00 00 01`) or 4-byte
//   (`00 00 00 01`) start-code prefix.
// * **Length-prefixed** (ISO base-media sample framing) — each NAL
//   unit is preceded by a 1..4-byte big-endian length field
//   (`nal_length_size`, most commonly 4).
//
// The converters below re-frame between the two without touching NAL
// payload bytes (emulation-prevention stays as-is: it is a property
// of the NAL body, not of the framing).

use crate::BitstreamError;

mod annex_b;
pub use annex_b::{AnnexB, AnnexBUnit, annex_b};
pub mod boundary;
pub mod param_sets;
pub mod scan;
mod sei;
pub(crate) use sei::read_message as read_sei_message;
pub use sei::{SeiMessageRef, SeiMessages, sei_messages};

pub use boundary::{AccessUnitTracker, access_unit_ranges};

pub use param_sets::{
    DEFAULT_MAX_PARAMETER_SET_LEN, Filed, NalCodec, ParameterSetKind, ParameterSetRef,
    ParameterSetStore,
};
pub use scan::{RbspBytes, SeiPayloadTypes, rbsp_head, sei_payload_types};

/// Why a length-prefixed walk stopped before the end of its buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum LengthPrefixError {
    /// The prefix width is not 1..=4 bytes.
    LengthSize {
        /// The width asked for.
        length_size: usize,
    },
    /// The buffer ends inside a length prefix.
    TruncatedPrefix {
        /// Where the prefix starts.
        offset: usize,
        /// Bytes left from there (fewer than the prefix width).
        available: usize,
    },
    /// A prefix declares more bytes than the buffer holds.
    Overrun {
        /// Where the prefix starts.
        offset: usize,
        /// The length it declares.
        declared: usize,
        /// Bytes left after the prefix.
        available: usize,
    },
}

impl core::fmt::Display for LengthPrefixError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match *self {
            LengthPrefixError::LengthSize { length_size } => {
                write!(f, "nal_length_size must be 1..=4 bytes, not {length_size}")
            }
            LengthPrefixError::TruncatedPrefix { offset, available } => write!(
                f,
                "length prefix at offset {offset} truncated ({available} bytes left)"
            ),
            LengthPrefixError::Overrun {
                offset,
                declared,
                available,
            } => write!(
                f,
                "NAL length {declared} declared at offset {offset} overruns the buffer \
                 ({available} bytes left)"
            ),
        }
    }
}

impl std::error::Error for LengthPrefixError {}

impl From<LengthPrefixError> for BitstreamError {
    fn from(e: LengthPrefixError) -> Self {
        match e {
            LengthPrefixError::LengthSize { .. } => BitstreamError::invalid(e.to_string()),
            _ => BitstreamError::unexpected_end(e.to_string()),
        }
    }
}

/// The NAL units of a length-prefixed buffer one at a time: see
/// [`length_prefixed`].
#[derive(Debug, Clone)]
pub struct LengthPrefixed<'a> {
    buf: &'a [u8],
    length_size: usize,
    pos: usize,
    failed: bool,
}

impl<'a> LengthPrefixed<'a> {
    /// Offset of the next length prefix — after an error, of the one
    /// that could not be honoured. Everything before it was returned
    /// as whole NAL units.
    pub fn offset(&self) -> usize {
        self.pos
    }

    /// The bytes not walked: empty after a clean end, else from the
    /// prefix the walk stopped at.
    pub fn remainder(&self) -> &'a [u8] {
        &self.buf[self.pos..]
    }
}

impl<'a> Iterator for LengthPrefixed<'a> {
    type Item = Result<&'a [u8], LengthPrefixError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.failed || self.pos >= self.buf.len() {
            return None;
        }
        let fail = |this: &mut Self, e| {
            this.failed = true;
            Some(Err(e))
        };
        if !(1..=4).contains(&self.length_size) {
            let length_size = self.length_size;
            return fail(self, LengthPrefixError::LengthSize { length_size });
        }
        let offset = self.pos;
        let rest = &self.buf[offset..];
        let Some((prefix, body)) = rest.split_at_checked(self.length_size) else {
            let available = rest.len();
            return fail(
                self,
                LengthPrefixError::TruncatedPrefix { offset, available },
            );
        };
        // At most four bytes: fits a u32, and usize wherever a slice does.
        let declared = prefix.iter().fold(0u32, |n, &b| n << 8 | u32::from(b));
        let declared = usize::try_from(declared).unwrap_or(usize::MAX);
        let Some(nal) = body.get(..declared) else {
            let available = body.len();
            return fail(
                self,
                LengthPrefixError::Overrun {
                    offset,
                    declared,
                    available,
                },
            );
        };
        self.pos = offset + self.length_size + declared;
        Some(Ok(nal))
    }
}

impl core::iter::FusedIterator for LengthPrefixed<'_> {}

/// Walk a length-prefixed buffer (ISO/IEC 14496-15 samples:
/// `length_size` bytes of big-endian length before each NAL unit)
/// lazily. Each item is one NAL unit; the first prefix that cannot be
/// honoured yields one [`LengthPrefixError`] and ends the walk, with
/// [`LengthPrefixed::offset`] left at that prefix. Nothing is
/// allocated and no length is trusted beyond the buffer.
pub fn length_prefixed(buf: &[u8], length_size: usize) -> LengthPrefixed<'_> {
    LengthPrefixed {
        buf,
        length_size,
        pos: 0,
        failed: false,
    }
}

/// What [`walk_length_prefixed`] found in a buffer.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct LengthPrefixedUnits<'a> {
    /// The NAL units that lie whole inside the buffer, in order.
    pub nals: Vec<&'a [u8]>,
    /// Bytes those units and their prefixes take: the buffer length
    /// when there is no error, else the offset of the failing prefix.
    pub consumed: usize,
    /// Why the walk stopped early, if it did.
    pub error: Option<LengthPrefixError>,
}

impl<'a> LengthPrefixedUnits<'a> {
    /// The whole buffer was NAL units.
    pub fn is_complete(&self) -> bool {
        self.error.is_none()
    }

    /// The units when the whole buffer was walked, else the error —
    /// what [`split_length_prefixed`] returns.
    pub fn into_result(self) -> Result<Vec<&'a [u8]>, BitstreamError> {
        match self.error {
            None => Ok(self.nals),
            Some(e) => Err(e.into()),
        }
    }
}

/// Split a length-prefixed buffer into NAL units, keeping the good
/// ones when a later prefix is truncated or overruns the buffer
/// instead of failing the whole buffer like [`split_length_prefixed`]:
/// a sample cut short by a lossy transport still yields the units
/// that arrived whole.
pub fn walk_length_prefixed(buf: &[u8], length_size: usize) -> LengthPrefixedUnits<'_> {
    let mut walk = length_prefixed(buf, length_size);
    let mut out = LengthPrefixedUnits::default();
    for item in walk.by_ref() {
        match item {
            Ok(nal) => out.nals.push(nal),
            Err(e) => out.error = Some(e),
        }
    }
    out.consumed = walk.offset();
    out
}

/// Split a length-prefixed stream into NAL-unit body slices.
///
/// `length_size` is the prefix width in bytes (1..=4). Every declared
/// length is validated against the remaining bytes before slicing —
/// a truncated final unit yields [`BitstreamError::UnexpectedEnd`].
/// [`walk_length_prefixed`] is the tolerant form.
pub fn split_length_prefixed(buf: &[u8], length_size: usize) -> Result<Vec<&[u8]>, BitstreamError> {
    // An empty buffer still answers for its prefix width.
    if !(1..=4).contains(&length_size) {
        return Err(LengthPrefixError::LengthSize { length_size }.into());
    }
    walk_length_prefixed(buf, length_size).into_result()
}

/// Convert a length-prefixed stream to an Annex-B byte stream. Every
/// NAL unit is emitted behind a 4-byte `00 00 00 01` start code.
pub fn length_prefixed_to_annex_b(
    buf: &[u8],
    length_size: usize,
) -> Result<Vec<u8>, BitstreamError> {
    if !(1..=4).contains(&length_size) {
        return Err(LengthPrefixError::LengthSize { length_size }.into());
    }
    // Four-byte prefixes are size preserving. With smaller prefixes,
    // count the extra start-code bytes without collecting the units.
    let units = length_prefixed(buf, length_size);
    let mut capacity = buf.len();
    if length_size < 4 {
        for unit in units.clone() {
            unit?;
            capacity = capacity
                .checked_add(4 - length_size)
                .filter(|&size| size <= isize::MAX as usize)
                .ok_or_else(|| BitstreamError::invalid("Annex-B output too large"))?;
        }
    }
    let mut out = Vec::with_capacity(capacity);
    for unit in units {
        let nal = unit?;
        out.extend_from_slice(&[0, 0, 0, 1]);
        out.extend_from_slice(nal);
    }
    Ok(out)
}

/// Convert an Annex-B byte stream to length-prefixed framing.
///
/// Accepts both 3- and 4-byte start codes and any leading garbage
/// before the first start code (skipped, matching the Annex-B
/// byte-stream decoding process which scans for the first prefix).
/// Fails with [`BitstreamError::InvalidData`] when a NAL unit's
/// length does not fit `length_size` bytes, or when no start code is
/// found at all.
pub fn annex_b_to_length_prefixed(
    buf: &[u8],
    length_size: usize,
) -> Result<Vec<u8>, BitstreamError> {
    if !(1..=4).contains(&length_size) {
        return Err(BitstreamError::invalid(
            "nal_length_size must be 1..=4 bytes",
        ));
    }
    let max_len: u64 = if length_size == 4 {
        u32::MAX as u64
    } else {
        (1u64 << (8 * length_size)) - 1
    };
    let mut out = Vec::with_capacity(buf.len());
    let mut found_any = false;
    for unit in annex_b(buf) {
        found_any = true;
        let len = unit.data.len();
        if len as u64 > max_len {
            return Err(BitstreamError::invalid(format!(
                "NAL unit of {len} bytes does not fit a {length_size}-byte length prefix"
            )));
        }
        out.extend_from_slice(&(len as u32).to_be_bytes()[4 - length_size..]);
        out.extend_from_slice(unit.data);
    }
    if !found_any {
        return Err(BitstreamError::invalid(
            "no Annex-B start code found in input",
        ));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ebsp_strips_canonical_triple() {
        // `0x00 0x00 0x03 0x01` → `0x00 0x00 0x01`.
        let ebsp = [0x00, 0x00, 0x03, 0x01];
        assert_eq!(ebsp_to_rbsp(&ebsp), vec![0x00, 0x00, 0x01]);
    }

    #[test]
    fn ebsp_strips_every_escaped_third_byte() {
        // The escape fires for third bytes 0x00..=0x03.
        for x in 0u8..=3 {
            let ebsp = [0x00, 0x00, 0x03, x];
            assert_eq!(ebsp_to_rbsp(&ebsp), vec![0x00, 0x00, x]);
        }
    }

    #[test]
    fn ebsp_leaves_three_byte_alone_without_zero_prefix() {
        // A bare `0x03` not preceded by `00 00` is a payload byte.
        let ebsp = [0x10, 0x00, 0x03, 0x05];
        assert_eq!(ebsp_to_rbsp(&ebsp), vec![0x10, 0x00, 0x03, 0x05]);
    }

    #[test]
    fn ebsp_strips_trailing_escape_guard() {
        // ITU-T H.264 §7.4.1.1 / H.265 §7.4.1.1 / H.266 §7.4.2.1 add a
        // trailing `0x03` after an RBSP that ends in `0x00 0x00` so the
        // next NAL's start-code cannot be folded in. The stripper
        // recovers the original `0x00 0x00`-terminated RBSP by dropping
        // that escape byte, matching the inverse on the writer side.
        let ebsp = [0x00, 0x00, 0x03];
        assert_eq!(ebsp_to_rbsp(&ebsp), vec![0x00, 0x00]);
    }

    #[test]
    fn ebsp_empty_in_empty_out() {
        assert_eq!(ebsp_to_rbsp(&[]), Vec::<u8>::new());
    }

    #[test]
    fn rbsp_inserts_emulation_byte_before_each_escaped_value() {
        // `0x00 0x00 X` for X in 0..=3 must become `0x00 0x00 0x03 X`.
        for x in 0u8..=3 {
            let rbsp = [0x00, 0x00, x];
            assert_eq!(rbsp_to_ebsp(&rbsp), vec![0x00, 0x00, 0x03, x]);
        }
    }

    #[test]
    fn rbsp_leaves_unaffected_bytes_alone() {
        // The third byte 0x04 is not escaped: no emulation byte added.
        let rbsp = [0x00, 0x00, 0x04];
        assert_eq!(rbsp_to_ebsp(&rbsp), vec![0x00, 0x00, 0x04]);
    }

    #[test]
    fn rbsp_handles_longer_zero_run_correctly() {
        // Four leading zeros then `0x01`: the second `00 00 01` triple
        // (positions 2..5) must be escaped, but the first pair of
        // zeros stays unescaped because the third byte is itself `0`,
        // already part of the second escape window.
        //
        // Walkthrough with the two-zero rolling window:
        //   pos 0 byte 0x00 → emit;     run=1
        //   pos 1 byte 0x00 → emit;     run=2
        //   pos 2 byte 0x00 → escape; emit 0x03 then 0x00; run=1
        //   pos 3 byte 0x00 → emit;     run=2
        //   pos 4 byte 0x01 → escape; emit 0x03 then 0x01; run=0
        let rbsp = [0x00, 0x00, 0x00, 0x00, 0x01];
        let ebsp = rbsp_to_ebsp(&rbsp);
        // After escape: 00 00 03 00 00 03 01
        assert_eq!(ebsp, vec![0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x01]);
        // And it must round-trip cleanly.
        assert_eq!(ebsp_to_rbsp(&ebsp), rbsp);
    }

    #[test]
    fn rbsp_appends_trailing_escape_when_ending_in_two_zeros() {
        // An RBSP that finishes on `0x00 0x00` gets a trailing `0x03`
        // appended so the next NAL's start-code cannot be folded in.
        let rbsp = [0xAB, 0x00, 0x00];
        assert_eq!(rbsp_to_ebsp(&rbsp), vec![0xAB, 0x00, 0x00, 0x03]);
    }

    #[test]
    fn rbsp_does_not_append_trailing_escape_for_single_trailing_zero() {
        let rbsp = [0xAB, 0xCD, 0x00];
        assert_eq!(rbsp_to_ebsp(&rbsp), vec![0xAB, 0xCD, 0x00]);
    }

    #[test]
    fn rbsp_empty_in_empty_out() {
        assert_eq!(rbsp_to_ebsp(&[]), Vec::<u8>::new());
    }

    #[test]
    fn reframing_handles_empty_invalid_and_truncated_prefixes() {
        for width in 1..=4 {
            assert!(length_prefixed_to_annex_b(&[], width).unwrap().is_empty());
            assert_eq!(
                length_prefixed_to_annex_b(&vec![0; width], width).unwrap(),
                [0, 0, 0, 1]
            );
            let mut truncated = vec![0; 2 * width];
            truncated[2 * width - 1] = 5;
            assert!(matches!(
                length_prefixed_to_annex_b(&truncated, width),
                Err(BitstreamError::UnexpectedEnd(_))
            ));
        }
        assert!(length_prefixed_to_annex_b(&[], 0).is_err());
        assert!(length_prefixed_to_annex_b(&[], 5).is_err());
    }

    #[test]
    fn length_prefixed_split_and_roundtrip() {
        // Two units behind 4-byte lengths.
        let stream = [
            0, 0, 0, 3, 0x67, 0xAA, 0xBB, // NAL 1 (3 bytes)
            0, 0, 0, 2, 0x68, 0xCC, // NAL 2 (2 bytes)
        ];
        let nals = split_length_prefixed(&stream, 4).unwrap();
        assert_eq!(nals, vec![&[0x67, 0xAA, 0xBB][..], &[0x68, 0xCC][..]]);

        let annex_b = length_prefixed_to_annex_b(&stream, 4).unwrap();
        assert_eq!(
            annex_b,
            vec![0, 0, 0, 1, 0x67, 0xAA, 0xBB, 0, 0, 0, 1, 0x68, 0xCC]
        );
        // And back.
        assert_eq!(
            annex_b_to_length_prefixed(&annex_b, 4).unwrap(),
            stream.to_vec()
        );
    }

    #[test]
    fn length_prefixed_supports_all_prefix_widths() {
        for size in 1usize..=4 {
            let mut stream = Vec::new();
            let body = [0x41u8, 0x9A, 0x00, 0x7F];
            for shift in (0..size).rev() {
                stream.push(((body.len() >> (8 * shift)) & 0xFF) as u8);
            }
            stream.extend_from_slice(&body);
            let nals = split_length_prefixed(&stream, size).unwrap();
            assert_eq!(nals, vec![&body[..]], "prefix width {size}");
            let ab = length_prefixed_to_annex_b(&stream, size).unwrap();
            assert_eq!(annex_b_to_length_prefixed(&ab, size).unwrap(), stream);
        }
    }

    #[test]
    fn length_prefixed_rejects_overrun_and_bad_width() {
        // Declares 5 bytes, provides 2.
        let stream = [0, 0, 0, 5, 0xAA, 0xBB];
        assert!(matches!(
            split_length_prefixed(&stream, 4).unwrap_err(),
            BitstreamError::UnexpectedEnd(_)
        ));
        // Truncated prefix.
        assert!(matches!(
            split_length_prefixed(&[0, 0], 4).unwrap_err(),
            BitstreamError::UnexpectedEnd(_)
        ));
        // Invalid width.
        assert!(matches!(
            split_length_prefixed(&[0], 0).unwrap_err(),
            BitstreamError::InvalidData(_)
        ));
        assert!(matches!(
            split_length_prefixed(&[0], 5).unwrap_err(),
            BitstreamError::InvalidData(_)
        ));
    }

    #[test]
    fn tolerant_walk_keeps_the_good_units() {
        // Two whole units, then one that declares 9 bytes and has 2.
        let buf = [0, 2, 0x67, 0xAA, 0, 1, 0x68, 0, 9, 0x65, 0x88];
        let walk = walk_length_prefixed(&buf, 2);
        assert_eq!(walk.nals, vec![&[0x67, 0xAA][..], &[0x68][..]]);
        assert_eq!(walk.consumed, 7);
        assert_eq!(
            walk.error,
            Some(LengthPrefixError::Overrun {
                offset: 7,
                declared: 9,
                available: 2
            })
        );
        assert!(!walk.is_complete());
        assert!(matches!(
            walk.into_result(),
            Err(BitstreamError::UnexpectedEnd(_))
        ));
        // The lazy form stops at the same place, once.
        let mut it = length_prefixed(&buf, 2);
        assert_eq!(it.next(), Some(Ok(&[0x67, 0xAA][..])));
        assert_eq!(it.next(), Some(Ok(&[0x68][..])));
        assert!(matches!(
            it.next(),
            Some(Err(LengthPrefixError::Overrun { .. }))
        ));
        assert_eq!(it.next(), None);
        assert_eq!(it.offset(), 7);
        assert_eq!(it.remainder(), &buf[7..]);

        // A prefix cut short.
        let walk = walk_length_prefixed(&buf[..8], 2);
        assert_eq!(walk.nals.len(), 2);
        assert_eq!(
            walk.error,
            Some(LengthPrefixError::TruncatedPrefix {
                offset: 7,
                available: 1
            })
        );
        // A clean buffer, zero-length units included.
        let walk = walk_length_prefixed(&[0, 0, 0, 1, 0x09], 2);
        assert_eq!(walk.nals, vec![&[][..], &[0x09][..]]);
        assert_eq!((walk.consumed, walk.error), (5, None));
        let walk = walk_length_prefixed(&[], 4);
        assert!(walk.nals.is_empty() && walk.is_complete());
        // A width that is none.
        for size in [0, 5, usize::MAX] {
            let walk = walk_length_prefixed(&[1, 2, 3], size);
            assert!(walk.nals.is_empty());
            assert_eq!(walk.consumed, 0);
            assert_eq!(
                walk.error,
                Some(LengthPrefixError::LengthSize { length_size: size })
            );
        }
        // The largest length a prefix can declare.
        let walk = walk_length_prefixed(&[0xFF, 0xFF, 0xFF, 0xFF, 1], 4);
        assert_eq!(
            walk.error,
            Some(LengthPrefixError::Overrun {
                offset: 0,
                declared: u32::MAX as usize,
                available: 1
            })
        );
    }

    #[test]
    fn tolerant_walk_agrees_with_the_strict_split() {
        // Every prefix of a 3-unit buffer, every width: the units are a
        // prefix of the whole split, lie in order, and the strict
        // split succeeds exactly when the walk is complete.
        let mut seed = 0x2545_F491u32;
        let mut next = || {
            seed ^= seed << 13;
            seed ^= seed >> 17;
            seed ^= seed << 5;
            seed
        };
        for size in 1usize..=4 {
            for _ in 0..200 {
                let mut buf = Vec::new();
                for _ in 0..3 {
                    let len = (next() % 6) as usize;
                    buf.extend_from_slice(&(len as u32).to_be_bytes()[4 - size..]);
                    buf.extend((0..len).map(|_| next() as u8));
                }
                for cut in 0..=buf.len() {
                    let walk = walk_length_prefixed(&buf[..cut], size);
                    let strict = split_length_prefixed(&buf[..cut], size);
                    assert_eq!(strict.is_ok(), walk.is_complete());
                    assert!(walk.consumed <= cut);
                    let total: usize = walk.nals.iter().map(|n| n.len() + size).sum();
                    assert_eq!(total, walk.consumed);
                    if let Ok(nals) = strict {
                        assert_eq!(nals, walk.nals);
                        assert_eq!(walk.consumed, cut);
                    }
                }
                // Arbitrary bytes never panic.
                let noise: Vec<u8> = (0..next() % 40).map(|_| next() as u8).collect();
                let walk = walk_length_prefixed(&noise, size);
                assert!(walk.consumed <= noise.len());
            }
        }
    }

    #[test]
    fn annex_b_conversion_accepts_mixed_start_codes_and_rejects_oversize() {
        // 3-byte start code for the second NAL.
        let annex_b = [0u8, 0, 0, 1, 0x67, 0xAA, 0, 0, 1, 0x68];
        let lp = annex_b_to_length_prefixed(&annex_b, 4).unwrap();
        assert_eq!(lp, vec![0, 0, 0, 2, 0x67, 0xAA, 0, 0, 0, 1, 0x68]);

        // A 300-byte NAL cannot fit a 1-byte prefix.
        let mut big = vec![0u8, 0, 0, 1];
        big.extend(std::iter::repeat_n(0x42u8, 300));
        assert!(matches!(
            annex_b_to_length_prefixed(&big, 1).unwrap_err(),
            BitstreamError::InvalidData(_)
        ));

        // No start code at all.
        assert!(matches!(
            annex_b_to_length_prefixed(&[0x12, 0x34], 4).unwrap_err(),
            BitstreamError::InvalidData(_)
        ));
    }

    #[test]
    fn ebsp_to_rbsp_to_ebsp_roundtrips_canonical_inputs() {
        // Deterministic spot-check: a few hand-constructed conformant
        // EBSPs round-trip exactly through the rbsp↔ebsp pair.
        let cases: &[&[u8]] = &[
            &[0x10, 0x20, 0x30],
            &[0x00, 0x00, 0x03, 0x01, 0x02],
            &[0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x01],
            &[0xff, 0x00, 0x00, 0x03, 0x02, 0xfe],
        ];
        for &ebsp in cases {
            let rbsp = ebsp_to_rbsp(ebsp);
            let reframed = rbsp_to_ebsp(&rbsp);
            // For inputs that already encode trailing-zero guards
            // conformantly, the inverse pair returns identical bytes.
            let trail = ebsp.len() >= 2 && ebsp[ebsp.len() - 2] == 0 && ebsp[ebsp.len() - 1] == 0;
            if !trail {
                assert_eq!(reframed, ebsp);
            }
        }
    }
}

#[cfg(test)]
mod offset_tests {
    use super::*;

    #[test]
    fn emulation_bytes_before_an_rbsp_offset() {
        // RBSP 00 00 01 00 00 02 → EBSP 00 00 03 01 00 00 03 02.
        let ebsp = [0, 0, 3, 1, 0, 0, 3, 2];
        assert_eq!(ebsp_to_rbsp(&ebsp), [0, 0, 1, 0, 0, 2]);
        assert_eq!(emulation_prevention_bytes_before(&ebsp, 1), 0);
        assert_eq!(emulation_prevention_bytes_before(&ebsp, 2), 1);
        assert_eq!(rbsp_offset_to_ebsp(&ebsp, 2), 3);
        assert_eq!(rbsp_offset_to_ebsp(&ebsp, 5), 7);
        assert_eq!(emulation_prevention_bytes_before(&ebsp, 6), 2);
    }
}
