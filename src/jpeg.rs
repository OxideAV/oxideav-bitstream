//! JPEG (ITU-T T.81 | ISO/IEC 10918-1) marker segments and the frame
//! header.
//!
//! Not a decoder: [`segments`] walks the marker segments of an image up
//! to its first scan (§B.1.1), and [`parse_frame_header`] reads the
//! `SOFn` segment (§B.2.2) — sample precision, picture size, and each
//! component's identifier, sampling factors and quantization table —
//! which is what a hardware bridge needs to size a session and name the
//! pixel layout it will get back. [`find_frame_header`] does both.
//!
//! Every length is checked against the buffer; no input makes the walk
//! read out of bounds, loop without advancing or allocate more than
//! the 255 components a frame header can declare.

use crate::BitstreamError;

/// `TEM`: temporary private use in arithmetic coding (stand-alone).
pub const MARKER_TEM: u8 = 0x01;
/// `SOF0`: baseline DCT. The frame headers are `0xC0..=0xCF` without
/// [`MARKER_DHT`], [`MARKER_JPG`] and [`MARKER_DAC`] (Table B.1).
pub const MARKER_SOF0: u8 = 0xC0;
/// `SOF15`: differential lossless, arithmetic coding.
pub const MARKER_SOF15: u8 = 0xCF;
/// `DHT`: define Huffman table(s).
pub const MARKER_DHT: u8 = 0xC4;
/// `JPG`: reserved for JPEG extensions.
pub const MARKER_JPG: u8 = 0xC8;
/// `DAC`: define arithmetic coding conditioning(s).
pub const MARKER_DAC: u8 = 0xCC;
/// `RST0`, the first of the eight restart markers (stand-alone).
pub const MARKER_RST0: u8 = 0xD0;
/// `RST7`.
pub const MARKER_RST7: u8 = 0xD7;
/// `SOI`: start of image (stand-alone).
pub const MARKER_SOI: u8 = 0xD8;
/// `EOI`: end of image (stand-alone).
pub const MARKER_EOI: u8 = 0xD9;
/// `SOS`: start of scan.
pub const MARKER_SOS: u8 = 0xDA;
/// `DQT`: define quantization table(s).
pub const MARKER_DQT: u8 = 0xDB;
/// `DNL`: define number of lines.
pub const MARKER_DNL: u8 = 0xDC;
/// `DRI`: define restart interval.
pub const MARKER_DRI: u8 = 0xDD;
/// `DHP`: define hierarchical progression.
pub const MARKER_DHP: u8 = 0xDE;
/// `APP0`, the first of the sixteen application segments.
pub const MARKER_APP0: u8 = 0xE0;
/// `COM`: comment.
pub const MARKER_COM: u8 = 0xFE;

/// `true` for the `SOFn` marker codes (Table B.1).
pub fn is_frame_header_marker(marker: u8) -> bool {
    (MARKER_SOF0..=MARKER_SOF15).contains(&marker)
        && !matches!(marker, MARKER_DHT | MARKER_JPG | MARKER_DAC)
}

/// `true` for the markers that stand alone, without a length and
/// parameters: `SOI`, `EOI`, `RSTm` and `TEM` (§B.1.1.3).
pub fn is_stand_alone_marker(marker: u8) -> bool {
    matches!(marker, MARKER_TEM | MARKER_RST0..=MARKER_EOI)
}

/// One marker segment of [`segments`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct JpegSegment<'a> {
    /// The marker code: the byte after `0xFF`.
    pub marker: u8,
    /// Offset of the marker's `0xFF` in the buffer.
    pub offset: usize,
    /// The segment parameters, without the two length bytes; empty for
    /// a stand-alone marker.
    pub payload: &'a [u8],
}

/// See [`segments`].
#[derive(Debug, Clone)]
pub struct JpegSegments<'a> {
    data: &'a [u8],
    pos: usize,
    started: bool,
    done: bool,
}

impl JpegSegments<'_> {
    /// Offset the walk has reached: after an `SOS` segment, the first
    /// byte of the entropy-coded data.
    pub fn offset(&self) -> usize {
        self.pos
    }
}

impl<'a> Iterator for JpegSegments<'a> {
    type Item = Result<JpegSegment<'a>, BitstreamError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        let data = self.data;
        let fail = |this: &mut Self, e| {
            this.done = true;
            Some(Err(e))
        };
        if !self.started {
            self.started = true;
            if !data.starts_with(&[0xFF, MARKER_SOI]) {
                return fail(
                    self,
                    if data.len() < 2 {
                        BitstreamError::unexpected_end("JPEG image shorter than its SOI marker")
                    } else {
                        BitstreamError::invalid("JPEG image does not start with SOI")
                    },
                );
            }
            self.pos = 2;
            return Some(Ok(JpegSegment {
                marker: MARKER_SOI,
                offset: 0,
                payload: &[],
            }));
        }
        // The next marker: 0xFF then a code that is neither 0x00 (a
        // stuffed byte) nor 0xFF (a fill byte, §B.1.1.2).
        let mut at = self.pos;
        let marker = loop {
            match data.get(at..at + 2) {
                Some(&[0xFF, code]) if code != 0x00 && code != 0xFF => break code,
                Some(_) => at += 1,
                None => {
                    self.done = true;
                    self.pos = data.len();
                    return None;
                }
            }
        };
        if is_stand_alone_marker(marker) {
            self.pos = at + 2;
            self.done = marker == MARKER_EOI;
            return Some(Ok(JpegSegment {
                marker,
                offset: at,
                payload: &[],
            }));
        }
        let Some(&[hi, lo]) = data.get(at + 2..at + 4) else {
            return fail(
                self,
                BitstreamError::unexpected_end(format!(
                    "JPEG segment {marker:#04x} ends before its length"
                )),
            );
        };
        let length = usize::from(u16::from_be_bytes([hi, lo]));
        if length < 2 {
            return fail(
                self,
                BitstreamError::invalid(format!("JPEG segment {marker:#04x} of length {length}")),
            );
        }
        let Some(payload) = data.get(at + 4..at + 2 + length) else {
            return fail(
                self,
                BitstreamError::unexpected_end(format!(
                    "JPEG segment {marker:#04x} of length {length} overruns the image"
                )),
            );
        };
        self.pos = at + 2 + length;
        // Entropy-coded data follows a scan header: it is not walked.
        self.done = marker == MARKER_SOS;
        Some(Ok(JpegSegment {
            marker,
            offset: at,
            payload,
        }))
    }
}

impl core::iter::FusedIterator for JpegSegments<'_> {}

/// Walk the marker segments of a JPEG image from its `SOI` marker
/// (§B.1.1.4) up to and including the first `SOS` segment, or `EOI`.
///
/// The image has to start with `SOI`. Between segments, `0xFF` fill
/// bytes are passed over as §B.1.1.2 has it, and so is any other byte
/// that is not a marker: a reader after the frame header has no call
/// to refuse an image over padding. A segment whose length field is
/// below 2 or runs past the buffer yields one error and ends the walk;
/// a buffer that ends between segments just ends it.
pub fn segments(data: &[u8]) -> JpegSegments<'_> {
    JpegSegments {
        data,
        pos: 0,
        started: false,
        done: false,
    }
}

/// One component of a frame header (§B.2.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct JpegComponent {
    /// `Ci`: component identifier.
    pub id: u8,
    /// `Hi`: horizontal sampling factor, 1..=4.
    pub h: u8,
    /// `Vi`: vertical sampling factor, 1..=4.
    pub v: u8,
    /// `Tqi`: quantization table destination selector, 0..=3.
    pub tq: u8,
}

impl JpegComponent {
    /// Build a component from its four fields.
    pub fn new(id: u8, h: u8, v: u8, tq: u8) -> Self {
        JpegComponent { id, h, v, tq }
    }
}

/// A frame header: the `SOFn` segment (§B.2.2).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct JpegFrameHeader {
    /// The marker code, `0xC0..=0xCF`: it names the coding process.
    pub marker: u8,
    /// `P`: sample precision in bits.
    pub precision: u8,
    /// `Y`: number of lines; 0 when a `DNL` segment after the first
    /// scan defines it (§B.2.5).
    pub height: u16,
    /// `X`: number of samples per line.
    pub width: u16,
    /// The `Nf` components, in frame header order.
    pub components: Vec<JpegComponent>,
}

impl JpegFrameHeader {
    /// Build a frame header from its fields.
    pub fn new(
        marker: u8,
        precision: u8,
        width: u16,
        height: u16,
        components: Vec<JpegComponent>,
    ) -> Self {
        JpegFrameHeader {
            marker,
            precision,
            height,
            width,
            components,
        }
    }

    /// `n` of `SOFn`.
    pub fn process(&self) -> u8 {
        self.marker & 0x0F
    }

    /// `SOF0`: baseline sequential DCT.
    pub fn is_baseline(&self) -> bool {
        self.process() == 0
    }

    /// Sequential DCT, baseline or extended (`SOF0`, `SOF1`, `SOF5`,
    /// `SOF9`, `SOF13`).
    pub fn is_sequential_dct(&self) -> bool {
        matches!(self.process(), 0 | 1 | 5 | 9 | 13)
    }

    /// Progressive DCT (`SOF2`, `SOF6`, `SOF10`, `SOF14`).
    pub fn is_progressive(&self) -> bool {
        matches!(self.process(), 2 | 6 | 10 | 14)
    }

    /// Lossless (`SOF3`, `SOF7`, `SOF11`, `SOF15`).
    pub fn is_lossless(&self) -> bool {
        matches!(self.process(), 3 | 7 | 11 | 15)
    }

    /// A differential frame of a hierarchical image (`SOF5..=7`,
    /// `SOF13..=15`).
    pub fn is_differential(&self) -> bool {
        matches!(self.process(), 5..=7 | 13..=15)
    }

    /// Arithmetic rather than Huffman entropy coding (`SOF9..=15`).
    pub fn is_arithmetic(&self) -> bool {
        self.process() >= 9
    }

    /// `Hmax`: the largest horizontal sampling factor (§A.1.1).
    pub fn max_h(&self) -> u8 {
        self.components.iter().map(|c| c.h).max().unwrap_or(1)
    }

    /// `Vmax`: the largest vertical sampling factor.
    pub fn max_v(&self) -> u8 {
        self.components.iter().map(|c| c.v).max().unwrap_or(1)
    }

    /// How much coarser than the first component the others are
    /// sampled, `(horizontal, vertical)`: `(2, 2)` for 4:2:0, `(2, 1)`
    /// for 4:2:2, `(1, 1)` for 4:4:4 and for a single component,
    /// `(4, 1)` for 4:1:1, `(1, 2)` for 4:4:0. It is the ratio of the
    /// sampling factors that counts, not their values (§A.1.1): `2x2,
    /// 1x2, 1x2` is 4:2:2 like `2x1, 1x1, 1x1`.
    ///
    /// `None` when the first component is not the most finely sampled,
    /// the other components differ from one another, or the ratio is
    /// not whole — layouts no planar pixel format names.
    pub fn chroma_subsampling(&self) -> Option<(u8, u8)> {
        let (first, others) = self.components.split_first()?;
        let Some(c) = others.first() else {
            return Some((1, 1));
        };
        let uniform = others.iter().all(|o| (o.h, o.v) == (c.h, c.v));
        let whole =
            c.h != 0 && c.v != 0 && first.h.is_multiple_of(c.h) && first.v.is_multiple_of(c.v);
        (uniform && whole).then(|| (first.h / c.h, first.v / c.v))
    }

    /// Size in samples of component `index` (§A.1.1: `ceil(X * Hi /
    /// Hmax)` by `ceil(Y * Vi / Vmax)`); `None` for an index past the
    /// components.
    pub fn component_size(&self, index: usize) -> Option<(u32, u32)> {
        let c = self.components.get(index)?;
        let scale = |full: u16, factor: u8, max: u8| {
            (u32::from(full) * u32::from(factor)).div_ceil(u32::from(max.max(1)))
        };
        Some((
            scale(self.width, c.h, self.max_h()),
            scale(self.height, c.v, self.max_v()),
        ))
    }
}

/// Parse the parameters of an `SOFn` segment: `payload` is the segment
/// without its marker and length (what [`JpegSegment::payload`] holds).
///
/// Checked against §B.2.2 and Table B.2: the segment holds eight bytes
/// and three per component, there is at least one component, `X` is
/// not 0, the sampling factors are 1..=4 and `Tq` is 0..=3. Precision
/// is reported as coded (which values a process allows is the
/// decoder's concern).
pub fn parse_frame_header(marker: u8, payload: &[u8]) -> Result<JpegFrameHeader, BitstreamError> {
    if !is_frame_header_marker(marker) {
        return Err(BitstreamError::invalid(format!(
            "marker {marker:#04x} is not a frame header"
        )));
    }
    let Some((&[precision, y0, y1, x0, x1, nf], rest)) = payload.split_first_chunk::<6>() else {
        return Err(BitstreamError::unexpected_end(
            "JPEG frame header shorter than 6 bytes",
        ));
    };
    let count = usize::from(nf);
    if rest.len() < 3 * count {
        return Err(BitstreamError::unexpected_end(format!(
            "JPEG frame header ends before its {count} components"
        )));
    }
    if rest.len() != 3 * count {
        return Err(BitstreamError::invalid(format!(
            "JPEG frame header of {} bytes for {count} components",
            payload.len() + 2
        )));
    }
    if count == 0 {
        return Err(BitstreamError::invalid(
            "JPEG frame header without components",
        ));
    }
    let width = u16::from_be_bytes([x0, x1]);
    if width == 0 {
        return Err(BitstreamError::invalid("JPEG frame header with X = 0"));
    }
    let mut components = Vec::with_capacity(count);
    for c in rest.as_chunks::<3>().0 {
        let component = JpegComponent {
            id: c[0],
            h: c[1] >> 4,
            v: c[1] & 0x0F,
            tq: c[2],
        };
        if !(1..=4).contains(&component.h) || !(1..=4).contains(&component.v) {
            return Err(BitstreamError::invalid(format!(
                "JPEG sampling factors {}x{} (must be 1..=4)",
                component.h, component.v
            )));
        }
        if component.tq > 3 {
            return Err(BitstreamError::invalid(format!(
                "JPEG quantization table selector {}",
                component.tq
            )));
        }
        components.push(component);
    }
    Ok(JpegFrameHeader {
        marker,
        precision,
        height: u16::from_be_bytes([y0, y1]),
        width,
        components,
    })
}

/// The frame header of a JPEG image: the first `SOFn` segment met
/// before the first scan. `Ok(None)` when the image reaches a scan,
/// its `EOI` or its end without one (abbreviated table-specification
/// data, a cut-off header); an error when the image does not start
/// with `SOI`, a segment is malformed or the frame header itself is.
///
/// In a hierarchical image (`DHP`, §B.3) this is the first frame's
/// header.
pub fn find_frame_header(data: &[u8]) -> Result<Option<JpegFrameHeader>, BitstreamError> {
    for segment in segments(data) {
        let segment = segment?;
        if is_frame_header_marker(segment.marker) {
            return parse_frame_header(segment.marker, segment.payload).map(Some);
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn segment(marker: u8, payload: &[u8]) -> Vec<u8> {
        let mut out = vec![0xFF, marker];
        out.extend_from_slice(&(payload.len() as u16 + 2).to_be_bytes());
        out.extend_from_slice(payload);
        out
    }

    fn sof(precision: u8, width: u16, height: u16, comps: &[(u8, u8, u8)]) -> Vec<u8> {
        let mut p = vec![precision];
        p.extend_from_slice(&height.to_be_bytes());
        p.extend_from_slice(&width.to_be_bytes());
        p.push(comps.len() as u8);
        for &(id, hv, tq) in comps {
            p.extend_from_slice(&[id, hv, tq]);
        }
        p
    }

    const YUV420: [(u8, u8, u8); 3] = [(1, 0x22, 0), (2, 0x11, 1), (3, 0x11, 1)];

    fn image(sof_marker: u8, sof_payload: &[u8]) -> Vec<u8> {
        [
            vec![0xFF, MARKER_SOI],
            segment(MARKER_APP0, b"JFIF\0\x01\x02\0\0\x01\0\x01\0\0"),
            segment(MARKER_DQT, &[0; 65]),
            segment(sof_marker, sof_payload),
            segment(MARKER_DHT, &[0; 20]),
            segment(MARKER_SOS, &[3, 1, 0, 2, 0x11, 3, 0x11, 0, 63, 0]),
            // Entropy-coded data with a stuffed byte, a restart marker
            // and what would read as an SOF segment.
            vec![0x12, 0xFF, 0x00, 0x34, 0xFF, 0xD0, 0xFF, 0xC0, 0x00, 0x02],
            vec![0xFF, MARKER_EOI],
        ]
        .concat()
    }

    #[test]
    fn frame_header_fields() {
        let data = image(MARKER_SOF0, &sof(8, 640, 480, &YUV420));
        let h = find_frame_header(&data).unwrap().unwrap();
        assert_eq!(
            (h.marker, h.precision, h.width, h.height),
            (0xC0, 8, 640, 480)
        );
        assert_eq!(
            h.components,
            [
                JpegComponent::new(1, 2, 2, 0),
                JpegComponent::new(2, 1, 1, 1),
                JpegComponent::new(3, 1, 1, 1)
            ]
        );
        assert!(h.is_baseline() && h.is_sequential_dct());
        assert!(!h.is_progressive() && !h.is_lossless() && !h.is_arithmetic());
        assert_eq!((h.max_h(), h.max_v()), (2, 2));
        assert_eq!(h.component_size(0), Some((640, 480)));
        assert_eq!(h.component_size(1), Some((320, 240)));
        assert_eq!(h.component_size(3), None);
        // Odd sizes round up.
        let h = find_frame_header(&image(MARKER_SOF0, &sof(8, 17, 9, &YUV420)))
            .unwrap()
            .unwrap();
        assert_eq!(h.component_size(2), Some((9, 5)));
        assert_eq!(
            h,
            JpegFrameHeader::new(0xC0, 8, 17, 9, h.components.clone())
        );
    }

    #[test]
    fn chroma_subsampling_is_a_ratio() {
        let ratio = |comps: &[(u8, u8, u8)]| {
            parse_frame_header(MARKER_SOF0, &sof(8, 16, 16, comps))
                .unwrap()
                .chroma_subsampling()
        };
        assert_eq!(ratio(&YUV420), Some((2, 2)));
        assert_eq!(
            ratio(&[(1, 0x21, 0), (2, 0x11, 1), (3, 0x11, 1)]),
            Some((2, 1))
        );
        assert_eq!(
            ratio(&[(1, 0x22, 0), (2, 0x12, 1), (3, 0x12, 1)]),
            Some((2, 1))
        );
        assert_eq!(
            ratio(&[(1, 0x12, 0), (2, 0x12, 1), (3, 0x12, 1)]),
            Some((1, 1))
        );
        assert_eq!(
            ratio(&[(1, 0x41, 0), (2, 0x11, 1), (3, 0x11, 1)]),
            Some((4, 1))
        );
        assert_eq!(
            ratio(&[(1, 0x12, 0), (2, 0x11, 1), (3, 0x11, 1)]),
            Some((1, 2))
        );
        assert_eq!(ratio(&[(1, 0x33, 0)]), Some((1, 1)));
        // Four components sampled alike (CMYK), and with subsampled
        // middle ones only.
        assert_eq!(ratio(&[(1, 0x11, 0); 4]), Some((1, 1)));
        assert_eq!(
            ratio(&[(1, 0x22, 0), (2, 0x11, 1), (3, 0x11, 1), (4, 0x22, 0)]),
            None
        );
        // Chroma finer than luma, unequal chroma, a ratio of 3:2.
        assert_eq!(ratio(&[(1, 0x11, 0), (2, 0x22, 1), (3, 0x22, 1)]), None);
        assert_eq!(ratio(&[(1, 0x22, 0), (2, 0x11, 1), (3, 0x21, 1)]), None);
        assert_eq!(ratio(&[(1, 0x31, 0), (2, 0x21, 1), (3, 0x21, 1)]), None);
        assert_eq!(JpegFrameHeader::default().chroma_subsampling(), None);
    }

    #[test]
    fn processes() {
        // (marker, progressive, lossless, differential, arithmetic).
        let rows = [
            (0xC0u8, false, false, false, false),
            (0xC1, false, false, false, false),
            (0xC2, true, false, false, false),
            (0xC3, false, true, false, false),
            (0xC5, false, false, true, false),
            (0xC6, true, false, true, false),
            (0xC7, false, true, true, false),
            (0xC9, false, false, false, true),
            (0xCA, true, false, false, true),
            (0xCB, false, true, false, true),
            (0xCD, false, false, true, true),
            (0xCE, true, false, true, true),
            (0xCF, false, true, true, true),
        ];
        for (marker, progressive, lossless, differential, arithmetic) in rows {
            assert!(is_frame_header_marker(marker));
            let h = find_frame_header(&image(marker, &sof(12, 4, 0, &[(7, 0x41, 3)])))
                .unwrap()
                .unwrap();
            assert_eq!(h.marker, marker);
            assert_eq!((h.precision, h.width, h.height), (12, 4, 0));
            assert_eq!(h.components, [JpegComponent::new(7, 4, 1, 3)]);
            assert_eq!(h.is_progressive(), progressive, "{marker:#x}");
            assert_eq!(h.is_lossless(), lossless, "{marker:#x}");
            assert_eq!(h.is_differential(), differential, "{marker:#x}");
            assert_eq!(h.is_arithmetic(), arithmetic, "{marker:#x}");
            assert_eq!(h.is_baseline(), marker == 0xC0);
        }
        for marker in [MARKER_DHT, MARKER_JPG, MARKER_DAC, 0xBF, 0xD0, MARKER_SOS] {
            assert!(!is_frame_header_marker(marker));
            assert!(parse_frame_header(marker, &sof(8, 1, 1, &[(1, 0x11, 0)])).is_err());
        }
    }

    #[test]
    fn segment_walk() {
        let data = image(MARKER_SOF0 + 2, &sof(8, 16, 16, &YUV420));
        let mut walk = segments(&data);
        let markers: Vec<u8> = walk.by_ref().map(|s| s.unwrap().marker).collect();
        // The walk ends at the scan header: nothing after it is read.
        assert_eq!(
            markers,
            [
                MARKER_SOI,
                MARKER_APP0,
                MARKER_DQT,
                0xC2,
                MARKER_DHT,
                MARKER_SOS
            ]
        );
        assert_eq!(data[walk.offset()], 0x12);
        assert_eq!(walk.next(), None);
        for s in segments(&data) {
            let s = s.unwrap();
            assert_eq!(data[s.offset..s.offset + 2], [0xFF, s.marker]);
        }
        // Fill bytes and padding between segments; DNL-style height 0.
        let padded = [
            vec![0xFF, MARKER_SOI, 0xFF, 0xFF, 0xFF],
            segment(MARKER_COM, b"hello"),
            vec![0x00, 0x00, 0x41],
            segment(MARKER_SOF0, &sof(8, 3, 0, &[(1, 0x11, 0)])),
        ]
        .concat();
        let h = find_frame_header(&padded).unwrap().unwrap();
        assert_eq!((h.width, h.height, h.components.len()), (3, 0, 1));
        // A stand-alone marker has no length to trip over.
        let with_tem = [
            vec![0xFF, MARKER_SOI, 0xFF, MARKER_TEM, 0xFF, MARKER_RST7],
            segment(MARKER_SOF0, &sof(8, 3, 2, &[(1, 0x11, 0)])),
        ]
        .concat();
        assert!(find_frame_header(&with_tem).unwrap().is_some());
    }

    #[test]
    fn no_frame_header() {
        // Scan, end of image or end of data first.
        let scan_first = [
            vec![0xFF, MARKER_SOI],
            segment(MARKER_SOS, &[1, 1, 0, 0, 63, 0]),
            segment(MARKER_SOF0, &sof(8, 3, 2, &[(1, 0x11, 0)])),
        ]
        .concat();
        assert_eq!(find_frame_header(&scan_first), Ok(None));
        let eoi_first = [
            vec![0xFF, MARKER_SOI, 0xFF, MARKER_EOI],
            segment(MARKER_SOF0, &sof(8, 3, 2, &[(1, 0x11, 0)])),
        ]
        .concat();
        assert_eq!(find_frame_header(&eoi_first), Ok(None));
        assert_eq!(find_frame_header(&[0xFF, MARKER_SOI]), Ok(None));
        assert_eq!(find_frame_header(&[0xFF, MARKER_SOI, 0xFF]), Ok(None));
        assert_eq!(find_frame_header(&[0xFF, MARKER_SOI, 0x00, 0x11]), Ok(None));
        // No SOI.
        assert!(matches!(
            find_frame_header(&[]),
            Err(BitstreamError::UnexpectedEnd(_))
        ));
        assert!(matches!(
            find_frame_header(&[0xFF]),
            Err(BitstreamError::UnexpectedEnd(_))
        ));
        assert!(matches!(
            find_frame_header(&segment(MARKER_SOF0, &sof(8, 3, 2, &[(1, 0x11, 0)]))),
            Err(BitstreamError::InvalidData(_))
        ));
    }

    #[test]
    fn malformed_frame_headers() {
        let bad = |payload: Vec<u8>| parse_frame_header(MARKER_SOF0, &payload).unwrap_err();
        let good = sof(8, 16, 16, &YUV420);
        assert!(parse_frame_header(MARKER_SOF0, &good).is_ok());
        // Every truncation of the parameters.
        for cut in 0..good.len() {
            assert!(matches!(
                bad(good[..cut].to_vec()),
                BitstreamError::UnexpectedEnd(_)
            ));
        }
        // Trailing bytes: the length does not match Nf.
        let mut long = good.clone();
        long.push(0);
        assert!(matches!(bad(long), BitstreamError::InvalidData(_)));
        assert!(matches!(
            bad(sof(8, 16, 16, &[])),
            BitstreamError::InvalidData(_)
        ));
        assert!(matches!(
            bad(sof(8, 0, 16, &YUV420)),
            BitstreamError::InvalidData(_)
        ));
        for hv in [0x01u8, 0x10, 0x51, 0x15, 0xFF, 0x00] {
            assert!(matches!(
                bad(sof(8, 16, 16, &[(1, hv, 0)])),
                BitstreamError::InvalidData(_)
            ));
        }
        assert!(matches!(
            bad(sof(8, 16, 16, &[(1, 0x11, 4)])),
            BitstreamError::InvalidData(_)
        ));
        // The most a header can hold.
        let many: Vec<(u8, u8, u8)> = (0..255).map(|i| (i, 0x44, 3)).collect();
        let h = parse_frame_header(MARKER_SOF0 + 1, &sof(16, 65535, 65535, &many)).unwrap();
        assert_eq!(h.components.len(), 255);
        assert_eq!(h.component_size(254), Some((65535, 65535)));
    }

    #[test]
    fn hostile_images_end_in_an_answer() {
        let data = image(MARKER_SOF0, &sof(8, 640, 480, &YUV420));
        // Every truncation: the header, nothing, or a typed error.
        let sof_end = data
            .windows(2)
            .position(|w| w == [0xFF, MARKER_SOF0])
            .unwrap()
            + 4
            + 15;
        for cut in 0..=data.len() {
            match find_frame_header(&data[..cut]) {
                Ok(Some(h)) => assert!(cut >= sof_end && h.width == 640),
                Ok(None) => assert!((2..sof_end).contains(&cut)),
                Err(BitstreamError::UnexpectedEnd(_)) => assert!(cut < sof_end),
                Err(e) => panic!("cut {cut}: {e}"),
            }
        }
        // A length below 2, a length past the end.
        let short = [
            vec![0xFF, MARKER_SOI, 0xFF, MARKER_DQT, 0x00, 0x01],
            data.clone(),
        ]
        .concat();
        assert!(matches!(
            find_frame_header(&short),
            Err(BitstreamError::InvalidData(_))
        ));
        let long = [0xFF, MARKER_SOI, 0xFF, MARKER_APP0, 0xFF, 0xFF, 0x00];
        assert!(matches!(
            find_frame_header(&long),
            Err(BitstreamError::UnexpectedEnd(_))
        ));
        let mut walk = segments(&long);
        assert!(walk.next().unwrap().is_ok());
        assert!(walk.next().unwrap().is_err());
        assert_eq!(walk.next(), None);
        // Every single-byte corruption and a pseudo-random soup: the
        // walk visits each byte at most once.
        let mut bad = data.clone();
        for at in 0..bad.len() {
            for flip in [0x01u8, 0x80, 0xFF] {
                bad[at] ^= flip;
                let _ = find_frame_header(&bad);
                assert!(segments(&bad).count() <= bad.len());
                bad[at] ^= flip;
            }
        }
        let mut seed = 0x9E37_79B9u32;
        for _ in 0..2000 {
            let mut soup = vec![0xFF, MARKER_SOI];
            for _ in 0..64 {
                seed ^= seed << 13;
                seed ^= seed >> 17;
                seed ^= seed << 5;
                soup.push(if seed & 3 == 0 {
                    0xFF
                } else {
                    (seed >> 8) as u8
                });
            }
            let _ = find_frame_header(&soup);
            assert!(segments(&soup).count() <= soup.len());
        }
    }
}
