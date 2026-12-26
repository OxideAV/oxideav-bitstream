//! H.266 picture order count (ITU-T H.266 §8.3.1) for a single layer,
//! with the `NoOutputBeforeRecoveryFlag` bookkeeping of §8.1.2 it
//! depends on.
//!
//! Feed [`VvcPocState::next`] every coded picture of the layer in
//! decoding order and [`VvcPocState::end_of_sequence`] every `EOS_NUT`
//! unit. Each picture gets its `PicOrderCntVal`, whether it starts a
//! coded layer video sequence (a CLVSS picture, §3.30), and whether it
//! is a RASL picture whose CRA picture started one — such pictures refer
//! to pictures that are not there and are not output (§3.118).

use super::{
    NAL_TYPE_CRA, NAL_TYPE_GDR, NAL_TYPE_IDR_N_LP, NAL_TYPE_IDR_W_RADL, NAL_TYPE_RADL,
    NAL_TYPE_RASL, NAL_TYPE_RSV_IRAP_11, VvcPictureHeader, VvcSps,
};
use crate::BitstreamError;

/// Order count of one picture; see [`VvcPocState::next`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct VvcPoc {
    /// `PicOrderCntVal` (equation 206).
    pub pic_order_cnt_val: i64,
    /// `PicOrderCntMsb`.
    pub pic_order_cnt_msb: i64,
    /// The picture is a CLVSS picture: an IRAP or GDR picture with
    /// `NoOutputBeforeRecoveryFlag` equal to 1. Order counts before
    /// and after it are unrelated.
    pub starts_sequence: bool,
    /// The picture is a RASL picture associated with a CRA picture
    /// that has `NoOutputBeforeRecoveryFlag` equal to 1: it is not
    /// output and may not be decodable.
    pub skipped_rasl: bool,
}

/// §8.3.1 state of one layer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VvcPocState {
    /// `ph_pic_order_cnt_lsb` and `PicOrderCntMsb` of prevTid0Pic.
    prev_tid0_lsb: i64,
    prev_tid0_msb: i64,
    /// The next IRAP or GDR picture has `NoOutputBeforeRecoveryFlag`
    /// equal to 1: it is the first picture of the layer, or the first
    /// after an end of sequence.
    sequence_start_pending: bool,
    /// `NoOutputBeforeRecoveryFlag` of the last IRAP picture.
    irap_no_output_before_recovery: bool,
}

impl Default for VvcPocState {
    fn default() -> Self {
        Self::new()
    }
}

impl VvcPocState {
    /// State before the first picture of the layer.
    pub fn new() -> Self {
        VvcPocState {
            prev_tid0_lsb: 0,
            prev_tid0_msb: 0,
            sequence_start_pending: true,
            irap_no_output_before_recovery: false,
        }
    }

    /// An `EOS_NUT` unit of the layer arrived: the next IRAP or GDR
    /// picture starts a coded layer video sequence (§8.1.2). Also the
    /// call for the external means of §8.1.2
    /// (`HandleCraAsClvsStartFlag` / `HandleGdrAsClvsStartFlag`), e.g.
    /// after a seek.
    pub fn end_of_sequence(&mut self) {
        self.sequence_start_pending = true;
    }

    /// Derive the order count of the next picture in decoding order.
    ///
    /// `nal_unit_type` and `temporal_id` are those of the picture's
    /// VCL NAL units, `header` its picture header, read with the SPS
    /// context (`ph_pic_order_cnt_lsb` present), and `sps` the SPS it
    /// refers to. Fails only when the header was read without that
    /// context.
    pub fn next(
        &mut self,
        sps: &VvcSps,
        nal_unit_type: u8,
        temporal_id: u8,
        header: &VvcPictureHeader,
    ) -> Result<VvcPoc, BitstreamError> {
        let lsb = i64::from(header.ph_pic_order_cnt_lsb.ok_or_else(|| {
            BitstreamError::invalid("picture header was read without ph_pic_order_cnt_lsb")
        })?);
        let max_lsb = i64::from(sps.max_pic_order_cnt_lsb());
        let idr = matches!(nal_unit_type, NAL_TYPE_IDR_W_RADL | NAL_TYPE_IDR_N_LP);
        let irap = idr || matches!(nal_unit_type, NAL_TYPE_CRA | NAL_TYPE_RSV_IRAP_11);
        let gdr = nal_unit_type == NAL_TYPE_GDR;
        // §8.1.2: NoOutputBeforeRecoveryFlag.
        let starts_sequence = idr || ((irap || gdr) && self.sequence_start_pending);
        if irap {
            self.irap_no_output_before_recovery = starts_sequence;
        }
        let msb = if let Some(cycle) = header.ph_poc_msb_cycle_val {
            i64::from(cycle) * max_lsb
        } else if starts_sequence {
            0
        } else if lsb < self.prev_tid0_lsb && self.prev_tid0_lsb - lsb >= max_lsb / 2 {
            // Equation 205.
            self.prev_tid0_msb + max_lsb
        } else if lsb > self.prev_tid0_lsb && lsb - self.prev_tid0_lsb > max_lsb / 2 {
            self.prev_tid0_msb - max_lsb
        } else {
            self.prev_tid0_msb
        };
        // prevTid0Pic: TemporalId 0, a reference picture, neither RASL
        // nor RADL.
        if temporal_id == 0
            && header.ph_non_ref_pic_flag == 0
            && !matches!(nal_unit_type, NAL_TYPE_RASL | NAL_TYPE_RADL)
        {
            self.prev_tid0_lsb = lsb;
            self.prev_tid0_msb = msb;
        }
        self.sequence_start_pending = false;
        Ok(VvcPoc {
            pic_order_cnt_val: msb + lsb,
            pic_order_cnt_msb: msb,
            starts_sequence,
            skipped_rasl: nal_unit_type == NAL_TYPE_RASL && self.irap_no_output_before_recovery,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::h266::NAL_TYPE_TRAIL;

    fn sps(log2_max_lsb: u8) -> VvcSps {
        VvcSps {
            sps_log2_max_pic_order_cnt_lsb_minus4: log2_max_lsb - 4,
            ..VvcSps::default()
        }
    }

    fn ph(lsb: u32, non_ref: u8, cycle: Option<u32>) -> VvcPictureHeader {
        VvcPictureHeader {
            ph_pic_order_cnt_lsb: Some(lsb),
            ph_non_ref_pic_flag: non_ref,
            ph_poc_msb_cycle_val: cycle,
            ..VvcPictureHeader::default()
        }
    }

    /// Equations 205 / 206 with MaxPicOrderCntLsb = 16.
    #[test]
    fn wraps_and_anchors() {
        let sps = sps(4);
        let mut st = VvcPocState::new();
        let mut run = |t, tid, h: VvcPictureHeader| {
            let p = st.next(&sps, t, tid, &h).unwrap();
            (p.pic_order_cnt_val, p.starts_sequence)
        };
        assert_eq!(run(NAL_TYPE_IDR_N_LP, 0, ph(0, 0, None)), (0, true));
        assert_eq!(run(NAL_TYPE_TRAIL, 0, ph(7, 0, None)), (7, false));
        // Neither a non-reference picture nor a higher sublayer moves
        // the anchor: both count from lsb 7.
        assert_eq!(run(NAL_TYPE_TRAIL, 0, ph(15, 1, None)), (15, false));
        assert_eq!(run(NAL_TYPE_TRAIL, 1, ph(15, 0, None)), (15, false));
        assert_eq!(run(NAL_TYPE_TRAIL, 0, ph(14, 0, None)), (14, false));
        // 14 → 2: a drop of 12 >= 8 wraps upwards.
        assert_eq!(run(NAL_TYPE_TRAIL, 0, ph(2, 0, None)), (18, false));
        // 2 → 13 in the next cycle is a jump of 11 > 8: one cycle back.
        assert_eq!(run(NAL_TYPE_TRAIL, 1, ph(13, 0, None)), (13, false));
        // A stated cycle overrides the derivation.
        assert_eq!(run(NAL_TYPE_TRAIL, 0, ph(2, 0, Some(3))), (50, false));
        assert_eq!(run(NAL_TYPE_TRAIL, 0, ph(3, 0, None)), (51, false));
    }

    /// §8.1.2: a CRA or GDR picture starts a sequence only at the head
    /// of the layer or after an end of sequence; RASL pictures are
    /// skipped exactly then.
    #[test]
    fn sequence_starts_and_rasl() {
        let sps = sps(8);
        let mut st = VvcPocState::new();
        let p = st.next(&sps, NAL_TYPE_CRA, 0, &ph(8, 0, None)).unwrap();
        assert!(p.starts_sequence);
        assert_eq!(p.pic_order_cnt_val, 8);
        let p = st.next(&sps, NAL_TYPE_RASL, 0, &ph(6, 0, None)).unwrap();
        assert!(p.skipped_rasl);
        assert_eq!(p.pic_order_cnt_val, 6);
        st.next(&sps, NAL_TYPE_TRAIL, 0, &ph(100, 0, None)).unwrap();
        st.next(&sps, NAL_TYPE_TRAIL, 0, &ph(200, 0, None)).unwrap();
        // In the middle of play: the count carries on, RASL decodes.
        let p = st.next(&sps, NAL_TYPE_CRA, 0, &ph(4, 0, None)).unwrap();
        assert_eq!((p.pic_order_cnt_val, p.starts_sequence), (260, false));
        let p = st.next(&sps, NAL_TYPE_RASL, 0, &ph(2, 0, None)).unwrap();
        assert_eq!((p.pic_order_cnt_val, p.skipped_rasl), (258, false));
        // A GDR picture in the middle does not start one either.
        let p = st.next(&sps, NAL_TYPE_GDR, 0, &ph(9, 0, None)).unwrap();
        assert_eq!((p.pic_order_cnt_val, p.starts_sequence), (265, false));
        st.end_of_sequence();
        let p = st.next(&sps, NAL_TYPE_GDR, 0, &ph(9, 0, None)).unwrap();
        assert_eq!((p.pic_order_cnt_val, p.starts_sequence), (9, true));
        // The RASL association is with the last IRAP picture, which
        // was the mid-stream CRA.
        let p = st.next(&sps, NAL_TYPE_RASL, 0, &ph(8, 0, None)).unwrap();
        assert!(!p.skipped_rasl);
        st.end_of_sequence();
        let p = st.next(&sps, NAL_TYPE_CRA, 0, &ph(1, 0, None)).unwrap();
        assert!(p.starts_sequence);
        // An IDR picture always starts one.
        let p = st
            .next(&sps, NAL_TYPE_IDR_W_RADL, 0, &ph(0, 0, None))
            .unwrap();
        assert!(p.starts_sequence);
    }

    #[test]
    fn headers_without_the_count_are_refused() {
        let mut st = VvcPocState::new();
        assert!(
            st.next(&sps(4), NAL_TYPE_TRAIL, 0, &VvcPictureHeader::default())
                .is_err()
        );
    }
}
