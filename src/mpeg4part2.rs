//! MPEG-4 Part 2 (ISO/IEC 14496-2) start-code level helpers.
//!
//! Not a header parser: just what a hardware bridge needs to split a
//! unit into its configuration headers and its VOP, and to tell the
//! kind of the VOP. Start code values are those of Table 6-3; the VOP
//! header is §6.2.5.

/// `video_object_start_code` values: `00` through `1F` (Table 6-3).
pub const START_CODE_VIDEO_OBJECT_LAST: u8 = 0x1F;
/// First `video_object_layer_start_code` value (`20` through `2F`).
pub const START_CODE_VIDEO_OBJECT_LAYER_FIRST: u8 = 0x20;
/// Last `video_object_layer_start_code` value.
pub const START_CODE_VIDEO_OBJECT_LAYER_LAST: u8 = 0x2F;
/// `visual_object_sequence_start_code`.
pub const START_CODE_VISUAL_OBJECT_SEQUENCE: u8 = 0xB0;
/// `visual_object_sequence_end_code`.
pub const START_CODE_VISUAL_OBJECT_SEQUENCE_END: u8 = 0xB1;
/// `user_data_start_code`.
pub const START_CODE_USER_DATA: u8 = 0xB2;
/// `group_of_vop_start_code`.
pub const START_CODE_GROUP_OF_VOP: u8 = 0xB3;
/// `visual_object_start_code`.
pub const START_CODE_VISUAL_OBJECT: u8 = 0xB5;
/// `vop_start_code`.
pub const START_CODE_VOP: u8 = 0xB6;

/// `vop_coding_type` of an intra-coded VOP (§6.3.5, Table 6-24).
pub const VOP_CODING_TYPE_I: u8 = 0;
/// `vop_coding_type` of a predictive-coded VOP.
pub const VOP_CODING_TYPE_P: u8 = 1;
/// `vop_coding_type` of a bidirectionally-predictive-coded VOP.
pub const VOP_CODING_TYPE_B: u8 = 2;
/// `vop_coding_type` of a sprite VOP.
pub const VOP_CODING_TYPE_S: u8 = 3;

/// Iterator over the start codes of a buffer: `(start_code_value,
/// payload_start_index)`. The `00 00 01` prefix is the one MPEG-2 uses,
/// so this is [`crate::mpeg2::start_codes`].
pub use crate::mpeg2::start_codes;

/// `vop_coding_type` of the first VOP in `unit`: the two bits that
/// follow `vop_start_code` (§6.2.5). `None` when the unit holds no VOP
/// or ends at its start code.
pub fn vop_coding_type(unit: &[u8]) -> Option<u8> {
    let (_, at) = start_codes(unit).find(|&(code, _)| code == START_CODE_VOP)?;
    unit.get(at).map(|b| b >> 6)
}

/// `true` when `bytes` holds a `video_object_layer_start_code`: the
/// headers then describe the stream (a prefix made only of a Group of
/// VOP header and user data does not).
pub fn has_video_object_layer(bytes: &[u8]) -> bool {
    start_codes(bytes).any(|(code, _)| {
        (START_CODE_VIDEO_OBJECT_LAYER_FIRST..=START_CODE_VIDEO_OBJECT_LAYER_LAST).contains(&code)
    })
}

/// The part of `unit` that configures the stream: everything before the
/// first `group_of_vop_start_code` or `vop_start_code` (§6.2.1: the
/// Visual Object Sequence, Visual Object and Video Object Layer headers
/// come first). The Group of VOP header carries a time code that
/// differs at every one and is not configuration. Empty when the unit
/// starts with a Group of VOP or a VOP.
pub fn configuration_headers(unit: &[u8]) -> &[u8] {
    match start_codes(unit)
        .find(|&(code, _)| matches!(code, START_CODE_GROUP_OF_VOP | START_CODE_VOP))
    {
        Some((_, at)) => &unit[..at - 4],
        None => unit,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEADERS: &[u8] = &[
        0, 0, 1, 0xB0, 1, 0, 0, 1, 0xB5, 9, 0, 0, 1, 0, 0, 0, 1, 0x20, 0xC4,
    ];
    const GOV: &[u8] = &[0, 0, 1, 0xB3, 0x00, 0x10, 0x07];

    fn vop(coding_type: u8) -> Vec<u8> {
        vec![0, 0, 1, 0xB6, coding_type << 6 | 0x15, 0xAA]
    }

    #[test]
    fn vop_kinds() {
        for t in 0..4 {
            let unit = [HEADERS, GOV, &vop(t)].concat();
            assert_eq!(vop_coding_type(&unit), Some(t));
        }
        assert_eq!(vop_coding_type(HEADERS), None);
        assert_eq!(vop_coding_type(&[0, 0, 1, 0xB6]), None);
        assert_eq!(vop_coding_type(&[]), None);
    }

    #[test]
    fn configuration_ends_at_the_group_of_vop() {
        let unit = [HEADERS, GOV, &vop(0)].concat();
        assert_eq!(configuration_headers(&unit), HEADERS);
        let unit = [HEADERS, &vop(1)].concat();
        assert_eq!(configuration_headers(&unit), HEADERS);
        assert_eq!(configuration_headers(HEADERS), HEADERS);
        assert!(configuration_headers(&[GOV, &vop(0)].concat()).is_empty());
        assert!(has_video_object_layer(HEADERS));
        assert!(!has_video_object_layer(GOV));
        assert!(!has_video_object_layer(&vop(0)));
    }
}
