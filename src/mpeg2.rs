//! MPEG-2 / H.262 sequence-header, picture-header and extension
//! parser.
//!
//! Lifted from `oxideav-vdpau::mpeg2` (Round 4) under the workspace
//! clean-room policy: same author, same workspace, moving the
//! canonical home from the VDPAU glue crate into the shared
//! bitstream crate so the other backends can share it.
//!
//! # Scope
//!
//! Like the H.264 / HEVC / VP9 / VP8 siblings this is **not** a full
//! MPEG-2 decoder — only the parameter-buffer-shaped header bits the
//! HW backends need (`VAPictureParameterBufferMPEG2`,
//! `VdpPictureInfoMPEG1Or2`).
//!
//! MPEG-2 uses byte-aligned start codes `00 00 01 XX` (no Annex-B
//! emulation-prevention bytes — those are H.264/HEVC only). The
//! parser walks the bitstream looking for:
//!
//! - sequence_header (start_code 0xb3)
//! - sequence_extension (extension_start_code 0xb5 + extension_id 0x1)
//! - picture_header (start_code 0x00)
//! - picture_coding_extension (start_code 0xb5 + extension_id 0x8)
//!
//! # References
//!
//! ITU-T H.262 / ISO/IEC 13818-2, sections 6.2.2 (sequence header),
//! 6.2.2.3 (sequence extension), 6.2.3 (picture header), 6.2.3.1
//! (picture coding extension).

use crate::BitstreamError;
use crate::bit_reader::BitReader;

// ─────────────────────────── Start codes ────────────────────────────────────

/// `picture_start_code` — see ITU-T H.262 §6.2.3.
pub const START_CODE_PICTURE: u8 = 0x00;
/// First slice start code (slice codes occupy 0x01..=0xAF).
pub const START_CODE_SLICE_FIRST: u8 = 0x01;
/// Last slice start code (slice codes occupy 0x01..=0xAF).
pub const START_CODE_SLICE_LAST: u8 = 0xAF;
/// `sequence_header_code` — §6.2.2.
pub const START_CODE_SEQUENCE_HEADER: u8 = 0xB3;
/// `extension_start_code` — §6.2.2.3 / §6.2.3.1.
pub const START_CODE_EXTENSION: u8 = 0xB5;
/// `sequence_end_code`.
pub const START_CODE_SEQUENCE_END: u8 = 0xB7;
/// `group_start_code` — §6.2.2.6.
pub const START_CODE_GROUP_OF_PICTURES: u8 = 0xB8;

/// `extension_start_code_identifier` for sequence extension (§6.2.2.3).
pub const EXTENSION_ID_SEQUENCE: u8 = 0x1;
/// `extension_start_code_identifier` for picture coding extension
/// (§6.2.3.1).
pub const EXTENSION_ID_PICTURE_CODING: u8 = 0x8;

// ─────────────────────────── Default quantizer matrices ─────────────────────

/// Default intra-quantizer matrix (zig-zag scan order, ISO 13818-2
/// table 7-3).
pub const DEFAULT_INTRA_QUANT: [u8; 64] = [
    8, 16, 19, 22, 26, 27, 29, 34, 16, 16, 22, 24, 27, 29, 34, 37, 19, 22, 26, 27, 29, 34, 34, 38,
    22, 22, 26, 27, 29, 34, 37, 40, 22, 26, 27, 29, 32, 35, 40, 48, 26, 27, 29, 32, 35, 40, 48, 58,
    26, 27, 29, 34, 38, 46, 56, 69, 27, 29, 35, 38, 46, 56, 69, 83,
];

/// Default non-intra-quantizer matrix (uniform 16/16, ISO 13818-2
/// table 7-4).
pub const DEFAULT_NON_INTRA_QUANT: [u8; 64] = [16; 64];

/// Convert MPEG-2 zig-zag scan order to raster scan order (ISO 13818-2
/// figure 7-3).
const ZIGZAG_TO_RASTER: [u8; 64] = [
    0, 1, 8, 16, 9, 2, 3, 10, 17, 24, 32, 25, 18, 11, 4, 5, 12, 19, 26, 33, 40, 48, 41, 34, 27, 20,
    13, 6, 7, 14, 21, 28, 35, 42, 49, 56, 57, 50, 43, 36, 29, 22, 15, 23, 30, 37, 44, 51, 58, 59,
    52, 45, 38, 31, 39, 46, 53, 60, 61, 54, 47, 55, 62, 63,
];

/// Convert a quantizer matrix from zig-zag to raster scan order. The
/// HW backends expect raster order in their parameter buffers.
pub fn zigzag_to_raster_quant(zz: &[u8; 64]) -> [u8; 64] {
    let mut out = [0u8; 64];
    for (zz_idx, &raster_idx) in ZIGZAG_TO_RASTER.iter().enumerate() {
        out[raster_idx as usize] = zz[zz_idx];
    }
    out
}

// ─────────────────────────── Start-code framing ─────────────────────────────

/// Locate every MPEG-2 start code in `buf`. Returns a vec of
/// `(start_code_byte, payload_start_index)` — `start_code_byte` is
/// the byte immediately after `00 00 01`, and `payload_start_index`
/// points at the byte after that.
pub fn find_start_codes(buf: &[u8]) -> Vec<(u8, usize)> {
    let mut out = Vec::new();
    let mut i = 0;
    let n = buf.len();
    while i + 3 < n {
        if buf[i] == 0 && buf[i + 1] == 0 && buf[i + 2] == 1 {
            out.push((buf[i + 3], i + 4));
            i += 4;
        } else {
            i += 1;
        }
    }
    out
}

/// Find the byte offset of the first MPEG-2 slice start code
/// (0x00000101 .. 0x000001AF). Returns the offset of the leading
/// `00 00 01` byte triplet so callers can pass `&buf[off..]` to the
/// HW backend's bitstream submit.
pub fn find_first_slice(buf: &[u8]) -> Option<usize> {
    let n = buf.len();
    let mut i = 0;
    while i + 3 < n {
        if buf[i] == 0 && buf[i + 1] == 0 && buf[i + 2] == 1 {
            let code = buf[i + 3];
            if (START_CODE_SLICE_FIRST..=START_CODE_SLICE_LAST).contains(&code) {
                return Some(i);
            }
            i += 4;
        } else {
            i += 1;
        }
    }
    None
}

// ─────────────────────────── Output structs ─────────────────────────────────

/// Sequence header (§6.2.2).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Mpeg2SequenceHeader {
    pub horizontal_size: u32,
    pub vertical_size: u32,
    pub aspect_ratio_information: u8,
    pub frame_rate_code: u8,
    pub bit_rate: u32,
    pub vbv_buffer_size: u32,
    pub constrained_parameters_flag: bool,
    /// Present only if `load_intra_quantizer_matrix=1`. The matrix is
    /// given in zig-zag scan order — use [`zigzag_to_raster_quant`]
    /// before submitting to the HW backend.
    pub intra_quantiser_matrix: Option<[u8; 64]>,
    /// Same shape as `intra_quantiser_matrix`.
    pub non_intra_quantiser_matrix: Option<[u8; 64]>,
}

impl Mpeg2SequenceHeader {
    /// Effective intra-quantizer matrix in raster scan order (the
    /// custom matrix if present, otherwise the spec default).
    pub fn intra_quantizer_matrix_raster(&self) -> [u8; 64] {
        zigzag_to_raster_quant(
            self.intra_quantiser_matrix
                .as_ref()
                .unwrap_or(&DEFAULT_INTRA_QUANT),
        )
    }

    /// Effective non-intra-quantizer matrix in raster scan order.
    pub fn non_intra_quantizer_matrix_raster(&self) -> [u8; 64] {
        zigzag_to_raster_quant(
            self.non_intra_quantiser_matrix
                .as_ref()
                .unwrap_or(&DEFAULT_NON_INTRA_QUANT),
        )
    }
}

/// Picture header (§6.2.3).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Mpeg2PictureHeader {
    pub temporal_reference: u32,
    /// 1=I, 2=P, 3=B (4=D for MPEG-1 only).
    pub picture_coding_type: u8,
    pub vbv_delay: u32,
    /// MPEG-1 only — kept for completeness.
    pub full_pel_forward_vector: u8,
    pub full_pel_backward_vector: u8,
    pub f_code: [[u8; 2]; 2],
}

/// Picture coding extension (§6.2.3.1).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Mpeg2PictureCodingExtension {
    pub f_code: [[u8; 2]; 2],
    pub intra_dc_precision: u8,
    pub picture_structure: u8,
    pub top_field_first: u8,
    pub frame_pred_frame_dct: u8,
    pub concealment_motion_vectors: u8,
    pub q_scale_type: u8,
    pub intra_vlc_format: u8,
    pub alternate_scan: u8,
    pub repeat_first_field: u8,
    pub chroma_420_type: u8,
    pub progressive_frame: u8,
}

/// Sequence extension (§6.2.2.3). Carries the high-level profile /
/// chroma-format / progressive / colour-primaries flags that
/// MPEG-2 layered on top of MPEG-1's sequence header.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Mpeg2SequenceExtension {
    pub profile_and_level_indication: u8,
    pub progressive_sequence: bool,
    /// 1 = 4:2:0, 2 = 4:2:2, 3 = 4:4:4.
    pub chroma_format: u8,
    pub horizontal_size_extension: u8,
    pub vertical_size_extension: u8,
    pub bit_rate_extension: u32,
    pub vbv_buffer_size_extension: u8,
    pub low_delay: bool,
    pub frame_rate_extension_n: u8,
    pub frame_rate_extension_d: u8,
}

// ─────────────────────────── Parsers ────────────────────────────────────────

/// Parse a sequence header. `bytes` is the buffer starting **after**
/// the `00 00 01 B3` start code (i.e. at the first payload byte).
pub fn parse_sequence_header(bytes: &[u8]) -> Result<Mpeg2SequenceHeader, BitstreamError> {
    if bytes.len() < 8 {
        return Err(BitstreamError::unexpected_end(
            "MPEG-2 sequence_header shorter than 8 bytes",
        ));
    }
    let mut r = BitReader::new(bytes);
    let mut s = Mpeg2SequenceHeader {
        horizontal_size: r.u(12),
        vertical_size: r.u(12),
        aspect_ratio_information: r.u(4) as u8,
        frame_rate_code: r.u(4) as u8,
        bit_rate: r.u(18),
        ..Mpeg2SequenceHeader::default()
    };
    let _marker_bit = r.u(1);
    s.vbv_buffer_size = r.u(10);
    s.constrained_parameters_flag = r.u(1) != 0;
    let load_intra = r.u(1) != 0;
    if load_intra {
        let mut m = [0u8; 64];
        for q in m.iter_mut() {
            *q = r.u(8) as u8;
        }
        s.intra_quantiser_matrix = Some(m);
    }
    let load_non_intra = r.u(1) != 0;
    if load_non_intra {
        let mut m = [0u8; 64];
        for q in m.iter_mut() {
            *q = r.u(8) as u8;
        }
        s.non_intra_quantiser_matrix = Some(m);
    }
    Ok(s)
}

/// Parse a picture header. `bytes` is the buffer starting **after**
/// the `00 00 01 00` start code.
pub fn parse_picture_header(bytes: &[u8]) -> Result<Mpeg2PictureHeader, BitstreamError> {
    if bytes.len() < 4 {
        return Err(BitstreamError::unexpected_end(
            "MPEG-2 picture_header shorter than 4 bytes",
        ));
    }
    let mut r = BitReader::new(bytes);
    let mut p = Mpeg2PictureHeader {
        temporal_reference: r.u(10),
        picture_coding_type: r.u(3) as u8,
        vbv_delay: r.u(16),
        ..Mpeg2PictureHeader::default()
    };
    if p.picture_coding_type == 2 || p.picture_coding_type == 3 {
        // P or B: full_pel_forward_vector + forward_f_code.
        p.full_pel_forward_vector = r.u(1) as u8;
        let forward_f_code = r.u(3) as u8;
        p.f_code[0][0] = forward_f_code;
        p.f_code[0][1] = forward_f_code;
    }
    if p.picture_coding_type == 3 {
        // B: full_pel_backward_vector + backward_f_code.
        p.full_pel_backward_vector = r.u(1) as u8;
        let backward_f_code = r.u(3) as u8;
        p.f_code[1][0] = backward_f_code;
        p.f_code[1][1] = backward_f_code;
    }
    Ok(p)
}

/// Parse a picture coding extension (§6.2.3.1). `bytes` starts at the
/// first byte of the extension payload — the high 4 bits of which
/// must equal [`EXTENSION_ID_PICTURE_CODING`] (8).
pub fn parse_picture_coding_extension(
    bytes: &[u8],
) -> Result<Mpeg2PictureCodingExtension, BitstreamError> {
    if bytes.len() < 4 {
        return Err(BitstreamError::unexpected_end(
            "MPEG-2 picture_coding_extension shorter than 4 bytes",
        ));
    }
    let mut r = BitReader::new(bytes);
    let ext_id = r.u(4) as u8;
    if ext_id != EXTENSION_ID_PICTURE_CODING {
        return Err(BitstreamError::invalid(format!(
            "MPEG-2 picture_coding_extension: ext_id={ext_id} != 8"
        )));
    }
    let mut e = Mpeg2PictureCodingExtension::default();
    e.f_code[0][0] = r.u(4) as u8;
    e.f_code[0][1] = r.u(4) as u8;
    e.f_code[1][0] = r.u(4) as u8;
    e.f_code[1][1] = r.u(4) as u8;
    e.intra_dc_precision = r.u(2) as u8;
    e.picture_structure = r.u(2) as u8;
    e.top_field_first = r.u(1) as u8;
    e.frame_pred_frame_dct = r.u(1) as u8;
    e.concealment_motion_vectors = r.u(1) as u8;
    e.q_scale_type = r.u(1) as u8;
    e.intra_vlc_format = r.u(1) as u8;
    e.alternate_scan = r.u(1) as u8;
    e.repeat_first_field = r.u(1) as u8;
    e.chroma_420_type = r.u(1) as u8;
    e.progressive_frame = r.u(1) as u8;
    Ok(e)
}

/// Parse a sequence extension (§6.2.2.3). `bytes` starts at the first
/// byte of the extension payload — the high 4 bits of which must equal
/// [`EXTENSION_ID_SEQUENCE`] (1).
pub fn parse_sequence_extension(bytes: &[u8]) -> Result<Mpeg2SequenceExtension, BitstreamError> {
    if bytes.len() < 6 {
        return Err(BitstreamError::unexpected_end(
            "MPEG-2 sequence_extension shorter than 6 bytes",
        ));
    }
    let mut r = BitReader::new(bytes);
    let ext_id = r.u(4) as u8;
    if ext_id != EXTENSION_ID_SEQUENCE {
        return Err(BitstreamError::invalid(format!(
            "MPEG-2 sequence_extension: ext_id={ext_id} != 1"
        )));
    }
    let mut e = Mpeg2SequenceExtension {
        profile_and_level_indication: r.u(8) as u8,
        progressive_sequence: r.u(1) != 0,
        chroma_format: r.u(2) as u8,
        horizontal_size_extension: r.u(2) as u8,
        vertical_size_extension: r.u(2) as u8,
        bit_rate_extension: r.u(12),
        ..Mpeg2SequenceExtension::default()
    };
    let _marker_bit = r.u(1);
    e.vbv_buffer_size_extension = r.u(8) as u8;
    e.low_delay = r.u(1) != 0;
    e.frame_rate_extension_n = r.u(2) as u8;
    e.frame_rate_extension_d = r.u(5) as u8;
    Ok(e)
}

// ─────────────────────────── Picture units ──────────────────────────────────

/// `picture_coding_type` of an I-picture (§6.3.9, Table 6-12).
pub const PICTURE_CODING_TYPE_I: u8 = 1;
/// `picture_coding_type` of a P-picture.
pub const PICTURE_CODING_TYPE_P: u8 = 2;
/// `picture_coding_type` of a B-picture.
pub const PICTURE_CODING_TYPE_B: u8 = 3;

/// `picture_structure` of a top field picture (§6.3.10, Table 6-14).
pub const PICTURE_STRUCTURE_TOP_FIELD: u8 = 1;
/// `picture_structure` of a bottom field picture.
pub const PICTURE_STRUCTURE_BOTTOM_FIELD: u8 = 2;
/// `picture_structure` of a frame picture.
pub const PICTURE_STRUCTURE_FRAME: u8 = 3;

/// Iterator over the start codes of a buffer: `(start_code_byte,
/// payload_start_index)` like [`find_start_codes`], without the
/// allocation, and lazy — a caller that stops at the first slice does
/// not scan the slice data.
pub fn start_codes(buf: &[u8]) -> StartCodes<'_> {
    StartCodes { buf, pos: 0 }
}

/// See [`start_codes`].
#[derive(Debug, Clone)]
pub struct StartCodes<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl Iterator for StartCodes<'_> {
    type Item = (u8, usize);

    fn next(&mut self) -> Option<(u8, usize)> {
        while self.pos + 3 < self.buf.len() {
            let i = self.pos;
            if self.buf[i] == 0 && self.buf[i + 1] == 0 && self.buf[i + 2] == 1 {
                self.pos = i + 4;
                return Some((self.buf[i + 3], i + 4));
            }
            self.pos += 1;
        }
        None
    }
}

/// The headers of one coded picture: `picture_header()` (§6.2.3) and,
/// in an MPEG-2 stream, its `picture_coding_extension()` (§6.2.3.1).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Mpeg2Picture {
    pub header: Mpeg2PictureHeader,
    /// `None` in an MPEG-1 stream (ISO/IEC 11172-2), which has no
    /// extensions: every picture is then a progressive frame.
    pub coding_extension: Option<Mpeg2PictureCodingExtension>,
}

impl Mpeg2Picture {
    /// `picture_coding_type` is B: the picture is displayed before
    /// the reference picture decoded ahead of it.
    pub fn is_b_picture(&self) -> bool {
        self.header.picture_coding_type == PICTURE_CODING_TYPE_B
    }

    /// `picture_structure` (§6.3.10); [`PICTURE_STRUCTURE_FRAME`]
    /// without a coding extension.
    pub fn picture_structure(&self) -> u8 {
        self.coding_extension
            .as_ref()
            .map_or(PICTURE_STRUCTURE_FRAME, |e| e.picture_structure)
    }

    /// The picture is one field of a frame coded as two field
    /// pictures.
    pub fn is_field_picture(&self) -> bool {
        matches!(
            self.picture_structure(),
            PICTURE_STRUCTURE_TOP_FIELD | PICTURE_STRUCTURE_BOTTOM_FIELD
        )
    }

    /// Whether `next`, the picture that follows in the stream, is the
    /// second field of the frame this picture is the first field of:
    /// both are field pictures of opposite parity and carry the same
    /// `temporal_reference` (§6.3.9: the two field pictures of a coded
    /// frame share it; the rule is stated for `low_delay` 0).
    pub fn is_completed_by(&self, next: &Mpeg2Picture) -> bool {
        self.is_field_picture()
            && next.is_field_picture()
            && self.picture_structure() != next.picture_structure()
            && self.header.temporal_reference == next.header.temporal_reference
    }

    /// The top field of the frame is output first: `top_field_first`
    /// for a frame picture (§6.3.10); for a field picture, whether it
    /// is a top field (the caller asks the first field of the pair).
    /// `true` without a coding extension.
    pub fn top_field_first(&self) -> bool {
        match &self.coding_extension {
            None => true,
            Some(e) if e.picture_structure == PICTURE_STRUCTURE_FRAME => e.top_field_first != 0,
            Some(e) => e.picture_structure == PICTURE_STRUCTURE_TOP_FIELD,
        }
    }

    /// How long a frame picture is shown, per `repeat_first_field`
    /// (§6.3.10): in an interlaced sequence (`progressive_sequence`
    /// 0) the number of field periods, 2 or 3; in a progressive
    /// sequence the number of frame periods, 1, 2 (`top_field_first`
    /// 0) or 3. A field picture lasts one field period.
    pub fn display_periods(&self, progressive_sequence: bool) -> u8 {
        let Some(e) = &self.coding_extension else {
            return 1;
        };
        if self.is_field_picture() {
            return 1;
        }
        match (progressive_sequence, e.repeat_first_field != 0) {
            (false, false) => 2,
            (false, true) => 3,
            (true, false) => 1,
            (true, true) => 2 + u8::from(e.top_field_first != 0),
        }
    }
}

/// Find and parse the picture headers of a unit that holds one coded
/// picture (any sequence / GOP headers before it are passed over).
///
/// The scan runs from the first `picture_start_code` to the first
/// slice start code — or the next picture — and takes the
/// `picture_coding_extension()` met on the way (§6.2.3:
/// `extension_start_code` units follow the picture header). Slice data
/// is not scanned. `Ok(None)` when the unit holds no picture start
/// code; a picture header or coding extension cut short is an error.
pub fn parse_picture(unit: &[u8]) -> Result<Option<Mpeg2Picture>, BitstreamError> {
    let mut codes = start_codes(unit);
    let Some((_, at)) = codes.find(|&(code, _)| code == START_CODE_PICTURE) else {
        return Ok(None);
    };
    let mut picture = Mpeg2Picture {
        header: parse_picture_header(&unit[at..])?,
        coding_extension: None,
    };
    for (code, at) in codes {
        match code {
            START_CODE_EXTENSION
                if unit
                    .get(at)
                    .is_some_and(|b| b >> 4 == EXTENSION_ID_PICTURE_CODING) =>
            {
                picture.coding_extension = Some(parse_picture_coding_extension(&unit[at..])?);
                break;
            }
            START_CODE_PICTURE | START_CODE_SLICE_FIRST..=START_CODE_SLICE_LAST => break,
            _ => {}
        }
    }
    Ok(Some(picture))
}

/// Cut a start-code elementary stream into one unit per picture. A
/// unit starts at a picture start code (`is_picture`), or earlier at
/// the first header (`is_header`) met since the previous picture; the
/// first unit starts at offset 0. Shared with
/// [`crate::mpeg4part2::split_vops`].
pub(crate) fn split_units(
    buf: &[u8],
    is_picture: impl Fn(u8) -> bool,
    is_header: impl Fn(u8) -> bool,
) -> Vec<&[u8]> {
    let mut out = Vec::new();
    // Start of the unit in progress, once it holds a picture.
    let mut unit: Option<usize> = None;
    let mut header: Option<usize> = None;
    for (code, at) in start_codes(buf) {
        let code_start = at - 4;
        if is_picture(code) {
            if let Some(start) = unit {
                let next = header.take().unwrap_or(code_start);
                out.push(&buf[start..next]);
                unit = Some(next);
            } else {
                unit = Some(0);
            }
        } else if unit.is_some() && header.is_none() && is_header(code) {
            header = Some(code_start);
        }
    }
    match unit {
        Some(start) => out.push(&buf[start..]),
        None if !buf.is_empty() => out.push(buf),
        None => {}
    }
    out
}

/// Split an elementary stream buffer into one unit per coded picture
/// (§6.2: `picture_start_code` opens `picture_header()`; a field
/// picture is a picture, so a frame coded as two fields is two units —
/// see [`Mpeg2Picture::is_completed_by`]).
///
/// The units cover the buffer without gaps or overlap. Each picture
/// takes the headers that precede it: a `sequence_header_code` or
/// `group_start_code` met after a picture opens the unit of the *next*
/// one, with the extensions and user data that follow it (§6.2.2:
/// `sequence_header()` and `group_of_pictures_header()` come before
/// the picture they apply to), and everything before the first picture
/// belongs to the first unit. A `sequence_end_code` stays with the
/// picture it follows. A buffer without a picture start code is one
/// unit; an empty buffer is none.
///
/// One pass over the buffer, no copy. Feed whole pictures: a buffer
/// that ends mid-picture yields that partial picture as its last unit.
pub fn split_pictures(buf: &[u8]) -> Vec<&[u8]> {
    split_units(
        buf,
        |code| code == START_CODE_PICTURE,
        |code| {
            matches!(
                code,
                START_CODE_SEQUENCE_HEADER | START_CODE_GROUP_OF_PICTURES
            )
        },
    )
}

#[cfg(test)]
mod split_tests {
    use super::*;

    const SEQ: &[u8] = &[0, 0, 1, 0xB3, 0x12, 0x34, 0x56];
    const EXT: &[u8] = &[0, 0, 1, 0xB5, 0x14, 0x8A];
    const GOP: &[u8] = &[0, 0, 1, 0xB8, 0x00, 0x08];
    const PIC: &[u8] = &[0, 0, 1, 0x00, 0x00, 0x0F, 0xFF, 0xF8];
    const SLICE: &[u8] = &[0, 0, 1, 0x01, 0xAA, 0xBB];
    const USER: &[u8] = &[0, 0, 1, 0xB2, b'h', b'i'];
    const END: &[u8] = &[0, 0, 1, 0xB7];

    #[test]
    fn one_unit_per_picture_with_its_headers() {
        let first = [SEQ, EXT, GOP, PIC, EXT, SLICE, SLICE].concat();
        let second = [PIC, EXT, SLICE].concat();
        let third = [SEQ, EXT, USER, GOP, USER, PIC, SLICE, END].concat();
        let fourth = [GOP, PIC, SLICE].concat();
        let stream = [&first[..], &second, &third, &fourth].concat();
        assert_eq!(
            split_pictures(&stream),
            [&first[..], &second, &third, &fourth]
        );
        for unit in split_pictures(&stream) {
            assert!(parse_picture(unit).unwrap().is_some());
        }
    }

    #[test]
    fn edges() {
        assert!(split_pictures(&[]).is_empty());
        // No picture: one unit, whatever it is.
        let headers = [SEQ, EXT, GOP].concat();
        assert_eq!(split_pictures(&headers), [&headers[..]]);
        assert_eq!(split_pictures(&[0, 0]), [&[0u8, 0][..]]);
        assert_eq!(split_pictures(&[0xFF; 9]), [&[0xFF; 9][..]]);
        // Leading bytes ride on the first unit; a lone picture is whole.
        let junk = [&[0xDE, 0xAD][..], PIC, SLICE].concat();
        assert_eq!(split_pictures(&junk), [&junk[..]]);
        // A start code cut off at the end is not one.
        let cut = [PIC, SLICE, &[0, 0, 1][..]].concat();
        assert_eq!(split_pictures(&cut), [&cut[..]]);
        // Back-to-back picture start codes.
        let bare = [&PIC[..4], &PIC[..4], &PIC[..4]].concat();
        assert_eq!(split_pictures(&bare).len(), 3);
    }

    #[test]
    fn units_tile_any_buffer() {
        let mut seed = 0x1234_5678u32;
        for _ in 0..3000 {
            let mut buf = Vec::new();
            for _ in 0..40 {
                seed ^= seed << 13;
                seed ^= seed >> 17;
                seed ^= seed << 5;
                match seed % 7 {
                    0 => buf.extend_from_slice(&[0, 0, 1]),
                    1 => buf.push(0),
                    2 => buf.push(0xB3),
                    3 => buf.push(0xB8),
                    4 => buf.push(1),
                    _ => buf.push((seed >> 8) as u8),
                }
            }
            let units = split_pictures(&buf);
            assert_eq!(units.concat(), buf);
            assert!(units.iter().all(|u| !u.is_empty()));
            let pictures = start_codes(&buf).filter(|&(c, _)| c == 0).count();
            assert_eq!(units.len(), pictures.max(1));
            // Every unit but the first holds exactly one picture.
            for unit in &units[1..] {
                assert_eq!(start_codes(unit).filter(|&(c, _)| c == 0).count(), 1);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn find_start_codes_locates_known_codes() {
        let buf = [
            0, 0, 1, 0xb3, 0xaa, 0xbb, // sequence header
            0, 0, 1, 0xb5, 0xcc, // extension
            0, 0, 1, 0x00, 0xdd, 0xee, // picture header
            0, 0, 1, 0x01, 0xff, // slice 1
        ];
        let codes = find_start_codes(&buf);
        assert_eq!(codes.len(), 4);
        assert_eq!(codes[0].0, 0xb3);
        assert_eq!(codes[1].0, 0xb5);
        assert_eq!(codes[2].0, 0x00);
        assert_eq!(codes[3].0, 0x01);
    }

    #[test]
    fn find_first_slice_returns_offset_of_leading_zeros() {
        let buf = [
            0, 0, 1, 0xb3, 0xaa, // sequence header
            0, 0, 1, 0x00, 0xbb, // picture header
            0, 0, 1, 0x01, 0xcc, // slice 1
        ];
        let off = find_first_slice(&buf).expect("slice present");
        assert_eq!(off, 10);
    }

    #[test]
    fn zigzag_inverse_roundtrip() {
        let zz: [u8; 64] = std::array::from_fn(|i| (i + 1) as u8);
        let raster = zigzag_to_raster_quant(&zz);
        assert_eq!(raster[0], 1); // DC
        assert_eq!(raster[1], 2);
        assert_eq!(raster[8], 3);
    }

    #[test]
    fn parse_sequence_header_too_short() {
        assert!(matches!(
            parse_sequence_header(&[0u8; 4]),
            Err(BitstreamError::UnexpectedEnd(_))
        ));
    }

    #[test]
    fn parse_picture_coding_extension_rejects_wrong_ext_id() {
        // extension id = 1 in the high 4 bits → not picture coding.
        let bytes = [0x10, 0x00, 0x00, 0x00];
        assert!(matches!(
            parse_picture_coding_extension(&bytes),
            Err(BitstreamError::InvalidData(_))
        ));
    }
}
