# oxideav-bitstream

[![CI](https://github.com/OxideAV/oxideav-bitstream/actions/workflows/ci.yml/badge.svg)](https://github.com/OxideAV/oxideav-bitstream/actions/workflows/ci.yml) [![crates.io](https://img.shields.io/crates/v/oxideav-bitstream.svg)](https://crates.io/crates/oxideav-bitstream) [![docs.rs](https://docs.rs/oxideav-bitstream/badge.svg)](https://docs.rs/oxideav-bitstream) [![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Minimal IDR / keyframe header parsing for H.264, HEVC and AV1, used by the
[oxideav](https://github.com/OxideAV/oxideav) framework's hardware-accel
bridge crates ([`oxideav-vaapi`](https://github.com/OxideAV/oxideav-vaapi),
[`oxideav-vdpau`](https://github.com/OxideAV/oxideav-vdpau),
[`oxideav-vulkan-video`](https://github.com/OxideAV/oxideav-vulkan-video))
to populate slice-data API parameter buffers.

## Why a parser-only crate?

VA-API, VDPAU and Vulkan Video all expect the host application to do
the **header parsing** itself and submit a fully-populated parameter
buffer (`VAPictureParameterBufferH264`, `VdpPictureInfoH264`,
`VkVideoDecodeH264PictureInfoKHR`, and the analogous structs for HEVC
and AV1). The GPU only handles the slice data once the parameters are
in hand.

That parser layer is universal across the three back-ends — the
underlying bitstream syntax is the same — but the *full* SW codec
crates (`oxideav-h264`, `oxideav-h265`, `oxideav-av1`) drag in DCT,
entropy decode, motion compensation and filtering. Linking those just
to recover a few dozen integer fields is wasteful.

So this crate exists to host the **minimal** parsing logic that all
three HW bridges share, without the SW-codec baggage.

## Scope

| | H.264 | HEVC | H.266 | AV1 |
| - | - | - | - | - |
| Annex-B / OBU framing | yes | yes | yes | yes (leb128 sizes, OBU walker + emitter) |
| NAL header decode | yes | yes | yes | n/a |
| Sequence header (SPS / VPS+SPS / Sequence-Header OBU) | **complete** — scaling lists (§7.3.2.1.1.1) + full VUI/HRD (Annex E) | **complete** — scaling lists (§7.3.4), PCM, ST-RPS w/ §7.4.8 inter-set derivation, LT-RPS, VUI/HRD (§E.2.1–E.2.3), range extension | **complete VPS** (7.3.2.3 — multi-layer OLS/DPB/HRD, §7.4.3.3 derivations) + **complete SPS** (7.3.2.4 — subpics, DPB, timing/HRD, RPL templates, chroma-QP tables, range extension) + VUI (`h266::vui`, H.274 §7.2) | yes (+ single-op sequence-header writer) |
| Picture parameter set (PPS / Frame-Header OBU) | **complete** incl. scaling lists via `parse_pps_with_sps` | **complete** — tiles, WPP, scaling lists, range extension | **complete PPS** (7.3.2.5 — tile grid + rectangular-slice layout via the §6.5.1 derivations) + picture header (7.3.2.8) through `ph_poc_msb_cycle_val`, from a PH unit or a slice header | yes |
| SPS/PPS **writers** (byte-exact parse→write inverses) | yes — pinned byte-exact on both fixtures | yes — VPS+SPS+PPS, pinned byte-exact on the fixture (lossless PTL / ST-RPS-coding / ordering-info retention) | **VPS + SPS + PPS byte-exact** on their complete walks, plus OPI / DCI / APS / AUD / SEI (incl. a lossless `profile_tier_level`/GCI walk) | sequence-header OBU writer, byte-exact on the fixture |
| SEI / metadata | framing (§7.3.2.3) + buffering_period / pic_timing / itu_t_t35 / user_data_unregistered / recovery_point (§D.1), writer included | framing (§7.3.5) + typed decode **and encode**: HDR payloads (MDCV/CLL), t35, unregistered, recovery point, plus HRD-coupled buffering_period / pic_timing (§D.2.2/§D.2.3) against an `SeiHrdContext` | framing (§7.3.6) + **all** Annex-D payloads (BP / PT / DUI / nesting / SLI / manifest / prefix indication / CREI), decode + byte-exact encode; APS families (ALF / LMCS / scaling lists) parse + byte-exact write | metadata OBU §5.8 — HDR CLL/MDCV, scalability structure, ITU-T T.35, timecode; parse + write |
| Minimal slice header (IDR / I-slice / KEY_FRAME) | yes | yes | deferred | yes |
| Complete slice / frame header, every picture type | **yes** — `h264::slice` (I/P/B/SP/SI: list modification, pred weights, MMCO, field/MBAFF, slice-data offset) | **yes** — `hevc::slice` (inline / SPS ST-RPS incl. inter-set prediction, LT pictures, list modification, pred weights, collocated / TMVP, entry points, dependent segments, slice-data byte offset + emulation count, inline-RPS bit size) | deferred | **yes** — `av1::frame` (key / inter / intra-only / switch / show_existing; frame ids, ref_order_hint, short ref signaling, superres, tiles, quant + QM, segmentation, delta q/lf, LF, CDEF, LR, TX mode, skip mode, global motion, film grain) + `av1::sequence` (all operating points, decoder model) + tile groups |
| Stream front end (parameter-set tables, per-NAL events, picture boundaries) | **yes** — `h264::stream` (§7.4.1.2.4) | **yes** — `hevc::stream` | **yes** — `h266::stream` (base layer; picture header per picture, §7.4.2.4.4) | `av1::iter_obus` |
| Picture order count + reference state (DPB marking, list construction) | **yes** — `h264::poc` (types 0/1/2) + `h264::dpb` (frame stores, §8.2.4 frames/fields, §8.2.5 sliding window / MMCO 1–6, frame_num gaps) | **yes** — `hevc::dpb` (NoRaslOutputFlag + RASL skip, §8.3.1 POC, §8.3.2 RPS marking, §8.3.4 lists) | order count only — `h266::poc` (§8.3.1, CLVSS + RASL skip per §8.1.2) | **yes** — `av1::frame::Av1RefState` (§7.20 update / §7.21 load, `load_previous()` / `setup_past_independence()`, §7.8 set_frame_refs, setup_shear) |
| Scaling lists in effect (fall-back rules, defaults, scans) | **yes** — `h264::scaling` | **yes** — `hevc::scaling` (Tables 7-5/7-6, list prediction, DC, diagonal scan) | — | — |
| Access unit delimiter (AUD) parse + write | yes (`primary_pic_type` u(3)) | yes (`pic_type` u(3), incl. reserved-value pass-through) | yes (`aud_irap_or_gdr_flag` u(1) + `aud_pic_type` u(3), incl. reserved-value pass-through) | n/a (OBU framing handles AU boundaries) |
| Decoder configuration record (ISO/IEC 14496-15) | `h264::avcc` (parse) | `hevc::hvcc` (parse) | `h266::vvcc` (parse + write) | — |
| DCT, entropy decode, motion compensation, in-loop filtering | no | no | no | no |
| FMO / ASO / multiple slice groups | rejected | n/a | n/a | n/a |
| SCC / multilayer / 3D extension payloads | n/a | rejected (presence flags parse) | n/a | n/a |
| AV1 decoder model / operating points beyond [0] / film grain | n/a | n/a | n/a | rejected by the key-frame `parse_sequence_header`; parsed by `av1::sequence` / `av1::frame` |

The crate refuses inputs that fall outside the supported envelope with
`BitstreamError::Unsupported(reason)` rather than silently producing
garbage parameter buffers, and enforces the specs' declared value
ranges (`delta_scale`, `cpb_cnt_minus1`, DPB sizes, RPS counts, …) so
hostile counts can never drive unbounded loops or oversized reads.

H.266 (VVC), VP9, VP8, MPEG-2 and VC-1 have landed as additional
modules; their scope is incremental — see each module's rustdoc for
what's parsed today versus deferred. The VP9 module carries a
keyframe uncompressed-header **writer** (byte-exact on the crate's
IVF fixture) alongside the parser, and `vp9::frame` parses the
uncompressed header of **every** frame type — key, inter
(`frame_size_with_refs()` against the reference slot sizes),
intra-only, `show_existing_frame` — through `Vp9State`, which reports
the colour configuration, loop filter deltas and segmentation features
in force and records what each frame leaves behind; it also provides
the §8.6.1 `dc_q` / `ac_q` lookups with `get_qindex()`, the §8.8.1
`LvlLookup` table and Annex B superframe splitting.

## Module layout

```
src/
├── lib.rs           # re-exports each codec module + BitstreamError
├── bit_reader.rs    # shared u(n) / u64(n) / ue(v) / se(v) / i(n) /
│                    # te(v) / ns(n) / su(n) / uvlc() / le(n) /
│                    # signed_magnitude(n) / read_bytes
│                    # reader, peek_bits / peek_bits_u64,
│                    # more_rbsp_data, read_rbsp_trailing_bits
├── bit_writer.rs    # MSB-first writer — inverse of bit_reader
│                    # (write_bits / write_ue / write_se / write_i /
│                    # write_te / write_ns / write_su / write_uvlc /
│                    # write_le / write_signed_magnitude / write_bytes)
├── nal.rs           # shared ebsp_to_rbsp + rbsp_to_ebsp (H.264 7.4.1.1 /
│                    # H.265 7.4.1.1 / H.266 7.3.1.1 +7.4.2.1), Annex B ↔
│                    # length-prefixed framing, tolerant length-prefixed walk
├── nal/boundary.rs  # picture / access unit starts from one NAL unit
│                    # (NalCodec::starts_picture / starts_access_unit),
│                    # AccessUnitTracker
├── h264.rs          # H.264 SPS / PPS / minimal slice header
│                    # (re-exports ebsp_to_rbsp from nal)
├── h264/slice.rs    # H.264 complete slice header (§7.3.3)
├── h264/stream.rs   # H.264 parameter-set tables + per-NAL events +
│                    # first-slice-of-picture detection (§7.4.1.2.4)
├── h264/poc.rs      # H.264 picture order count types 0/1/2 (§8.2.1)
├── h264/dpb.rs      # H.264 frame-store DPB: §8.2.4 lists, §8.2.5 marking
├── h264/scaling.rs  # H.264 scaling lists in effect (Table 7-2 rules)
├── hevc.rs          # HEVC VPS / SPS / PPS / minimal slice header
│                    # (re-exports ebsp_to_rbsp from nal)
├── hevc/slice.rs    # HEVC complete slice segment header (§7.3.6), its
│                    # head for SCC / multilayer / 3D sequences, order
│                    # count peek
├── hevc/stream.rs   # HEVC parameter-set tables + per-NAL events
├── hevc/dpb.rs      # HEVC POC, RPS marking, reference lists (§8.3)
├── hevc/scaling.rs  # HEVC scaling lists in effect (§7.4.5)
├── h266.rs          # H.266 Annex-B walker + NAL header +
│                    # picture-header structural prefix (7.3.2.8) +
│                    # OPI / DCI parse + byte-exact write (lossless PTL/GCI)
│                    # (re-exports ebsp_to_rbsp from nal)
├── h266/params.rs   # H.266 shared sub-structures: dpb_parameters (7.3.4),
│                    # general/OLS timing HRD (7.3.5), ref_pic_list_struct
│                    # (7.3.10) — parse + byte-exact write
├── h266/vps.rs      # H.266 complete VPS walk (7.3.2.3, §7.4.3.3 OLS
│                    # derivations) + byte-exact writer
├── h266/sps.rs      # H.266 complete SPS walk (7.3.2.4) + byte-exact writer
├── h266/pps.rs      # H.266 complete PPS walk (7.3.2.5, §6.5.1 tile/slice
│                    # derivations) + byte-exact writer
├── h266/aps.rs      # H.266 adaptation parameter set (7.3.2.6) — ALF /
│                    # LMCS / scaling-list payloads, parse + byte-exact write
├── h266/sei.rs      # H.266 SEI framing (7.3.6) + Annex-D payloads (BP /
│                    # PT / DUI / nesting / SLI / manifest / prefix / CREI),
│                    # decode + byte-exact encode
├── mpeg2.rs         # MPEG-2 sequence + picture + extension headers,
│                    # elementary stream → one unit per picture
├── mpeg4part2.rs    # MPEG-4 Part 2 start codes, elementary stream → one
│                    # unit per VOP, Video Object Layer head (§6.2.3)
├── jpeg.rs          # JPEG marker segments + frame header (T.81 §B.2.2)
├── vc1.rs           # VC-1 sequence + entry-point + picture header
├── vp8.rs           # VP8 keyframe header + IVF demuxer
├── vp9.rs           # VP9 uncompressed header — parse + keyframe writer
├── vp9/frame.rs     # VP9 every-frame-type header + cross-frame state,
│                    # §8.6.1 quantizers, §8.8.1 filter levels, superframes
├── ivf.rs           # IVF demuxer + muxer (VP8 / VP9 / AV1 fixtures)
├── av1.rs           # AV1 leb128 reader+writer, OBU walker+emitter, key-frame
│                    # headers, sequence-header writer
├── av1/sequence.rs  # AV1 complete sequence header (all operating points)
├── av1/av1c.rs      # AV1CodecConfigurationRecord (av1C) parse + write
└── av1/frame.rs     # AV1 every-frame-type header + reference state (§7.20/
                     # §7.21), set_frame_refs, setup_shear, tile groups
```

## Full-stream decode front ends

Each codec has a parser → header → reference-state chain a hardware
bridge drives picture by picture; the GPU never needs a software codec
crate:

| Codec | Per unit | Reference state | Parameter-buffer extras |
| - | - | - | - |
| H.264 | `h264::stream::H264Parser::process_nal` → `H264Event::Slice` (full `SliceHeader`, `first_of_picture`, `slice_data_bit_offset`) | `h264::dpb::Dpb`: `begin_picture` (POC, frame_num gaps, field pairing) → `ref_pic_lists` per slice → `finish_picture` (marking, released keys); `references()` for ReferenceFrames | `h264::scaling::picture_scaling_matrix`, `H264Sps::crop_rect` |
| HEVC | `hevc::stream::HevcParser::process_nal` → `HevcEvent::Slice` (full `SliceSegmentHeader` incl. `slice_data_byte_offset`, `header_emulation_bytes`, `st_rps_bits`) | `hevc::dpb::HevcDpb`: `begin_picture` (POC, RPS lists, RASL `skip`) → `ref_pic_lists` → `finish_picture`; `end_of_sequence()` | `hevc::scaling::HevcScalingLists::in_effect`, `hevc::slice::tile_sizes_in_ctbs` |
| H.266 | `h266::stream::VvcParser::process_nal` → `VvcEvent::Slice` (`first_of_picture`, the picture's header through `ph_poc_msb_cycle_val`, its SPS id and `cropped_size`) | `h266::poc::VvcPocState`: `next` (order count, sequence start, RASL to skip), `end_of_sequence()` | `VvcSps::{cropped_width, cropped_height, max_num_reorder_pics, vui}` |
| VP9 | `vp9::frame::split_superframe` → `Vp9State::decode_frame_header` | `Vp9State` (slot sizes / colour, persistent LF deltas + segmentation) | `Vp9FrameHeader::{dc_quant, ac_quant, loop_filter_levels}` |
| AV1 | `av1::iter_obus` → `av1::sequence::parse_sequence_header_obu` / `Av1RefState::parse_frame_header` → `av1::frame::parse_tile_group` | `Av1RefState::update` after the last tile group (or a show_existing header) | `av1::frame::setup_shear` (global-motion validity), film grain in force |

## NAL byte-framing helpers

`nal::ebsp_to_rbsp` strips `emulation_prevention_three_byte` (`0x03`)
bytes from an encapsulated byte sequence payload to recover the raw
byte sequence payload before bit-level parsing. `nal::rbsp_to_ebsp` is
its inverse — for encoders that build an RBSP through `BitWriter` and
need to frame it for the wire. The rule is identical for H.264, HEVC
and H.266, so the three codec modules re-export the shared
implementation rather than carrying private copies.

Round-trip contract: `ebsp_to_rbsp(&rbsp_to_ebsp(x)) == x` for any
byte slice `x`, including the trailing-zero guard case
(`x = [.., 0x00, 0x00]` → `[.., 0x00, 0x00, 0x03]` → `[.., 0x00, 0x00]`).

`nal` also converts between the two elementary-stream framings:
`annex_b_to_length_prefixed` / `length_prefixed_to_annex_b` /
`split_length_prefixed` re-frame Annex-B start-code streams to and
from the 1–4-byte big-endian length-prefixed form used by ISO
base-media sample framing, validating every declared length against
the actual bytes. `walk_length_prefixed` (and the lazy
`length_prefixed`) is the tolerant form: a sample cut short yields the
NAL units that arrived whole, the bytes they take, and a typed
`LengthPrefixError` — `TruncatedPrefix` or `Overrun`, with the offset,
the declared length and what was left — instead of failing the buffer.

For H.266, `VvcParser::new()` follows layer zero. Use
`VvcParser::for_layer(id)` and a separate `VvcPocState` for each
additional output layer. `VvcSlice::cropped_size` follows resolution
changes and the picture's conformance window. The sidecar test checks
picture order and dimensions for all 2,731 pictures across 96 output
layers of the 86 staged streams. It does not decode pixels.

`nal::boundary` tells where pictures and access units begin from one
NAL unit at a time, without a parameter set: `NalCodec::starts_picture`
reads the first bit of the slice header (`first_mb_in_slice` equal to
0, `first_slice_segment_in_pic_flag`,
`sh_picture_header_in_slice_header_flag`, or a `PH_NUT` unit), and
`NalCodec::starts_access_unit` is the list of non-VCL units that open
an access unit when they follow a VCL unit (H.264 §7.4.1.2.3, H.265
§7.4.2.4.4, H.266 §7.4.2.4.3). `AccessUnitTracker` and
`access_unit_ranges` combine the two. On every H.264 and H.265 fixture
of this crate and on the 56 single-layer H.266 conformance streams
(1807 access units) they cut exactly where the stream parsers do; the
H.264 test is the one for streams without arbitrary slice order or
redundant pictures, which need the field comparison of §7.4.1.2.4
(`H264Parser`).

## Bit-IO descriptors

The shared `BitReader` / `BitWriter` cover every syntax descriptor the
VCL specs use. Each pair is an exact round-trip inverse:

| Descriptor          | Reader                          | Writer                            | Spec                           |
| ------------------- | ------------------------------- | --------------------------------- | ------------------------------ |
| `u(n)`              | `u(n)` / `u64(n)`               | `write_bits` / `write_bits_u64`   | H.264 §7.2                     |
| Look-ahead peek     | `peek_bits(n)` / `peek_bits_u64(n)` | (n/a — peek does not advance) | (helper)                       |
| `i(n)` 2's-complement signed | `i(n)`                  | `write_i`                         | H.264 §7.2 / H.265 §7.2        |
| `ue(v)` unsigned Exp-Golomb | `ue`                     | `write_ue`                        | H.264 §9.1                     |
| `se(v)` signed Exp-Golomb | `se`                       | `write_se`                        | H.264 §9.1.1                   |
| `te(v)` truncated Exp-Golomb | `te(x_max)`             | `write_te(value, x_max)`          | H.264 §9.1.2                   |
| `ns(n)` non-symmetric unsigned (AV1 tile sizes / film-grain) | `ns(n)` | `write_ns(value, n)` | AV1 §4.10.7 |
| `su(n)` signed integer from n bits (AV1 delta_q / global-motion) | `su(n)` | `write_su(value, n)` | AV1 §4.10.6 |
| `uvlc()` unsigned variable-length code, total over `u32` — saturates to `u32::MAX` at 32+ leading zeros instead of erroring like `ue(v)` (AV1 timing_info) | `uvlc()` | `write_uvlc(value)` | AV1 §4.10.3 |
| `le(n)` little-endian n-**byte** unsigned (AV1 tile sizes) | `le(n)` | `write_le(value, n)` | AV1 §4.10.4 |
| Signed magnitude (`n` bits + 1 sign) | `signed_magnitude(n)` | `write_signed_magnitude` | VP9 §6.2.7 + legacy headers    |
| Aligned byte slice  | `read_bytes(n)`                 | `write_bytes(&[u8])`              | (helper)                       |
| `rbsp_trailing_bits()` marker | `read_rbsp_trailing_bits` | `write_rbsp_trailing_bits`        | H.264 §7.3.2.11 / H.265 §7.3.2.11 / H.266 §7.3.10 |
| LEB128 (AV1)        | `av1::read_leb128`              | `av1::write_leb128`               | AV1 §4.10                      |
| EBSP ↔ RBSP byte stuffing | `nal::ebsp_to_rbsp`        | `nal::rbsp_to_ebsp`               | H.264 / H.265 §7.4.1.1, H.266 §7.3.1.1 + §7.4.2.1 |
| Annex-B / OBU framing | per-module                   | per-module                        | per-codec                      |

There is **no** cross-codec abstraction in v0. Each codec sub-module
exposes its own `parse_*` entry points and result structs, and a
convenience `parse_idr_only` (`parse_keyframe_only` for AV1) that
walks a complete Annex-B / OBU stream, finds the first
IDR / keyframe access unit, and returns the parsed parameters
plus a slice (or set of slices) of bytes the HW decoder consumes.

## What a decode session needs around the pictures

Hardware decoders that take whole access units (VideoToolbox, and the
session-setup side of the others) do their own slice parsing, but the
bridge still has to keep the parameter sets, find where decoding can
start, put pictures back in display order and describe the stream.
These are the calls for that; none of them allocates per picture
except where a parsed record is returned.

| Need | Call |
| - | - |
| Which parameter set is this NAL unit, and which id | `nal::NalCodec::parameter_set` — reads no further than the id, range-checked |
| Keep every parameter set a stream has sent, by id | `nal::ParameterSetStore` — one slot per id the standard allows (H.264 32 + 256; H.265 / H.266 16 + 16 + 64), base layer only, size limit per unit: it cannot grow |
| Parameter sets and length size from the container | `h264::avcc`, `hevc::hvcc`, `h266::vvcc` — borrowing parsers; `h266::vvcc::write_vvcc` |
| Colour signal | `H264Vui::colour_description`, `HevcVui::colour_description`, `VvcSps::vui()` → `VvcVui::colour_description` |
| Output size | `H264Sps::display_width` / `display_height`, `HevcSps::display_width` / `display_height`, `VvcSps::cropped_width` / `cropped_height` |
| Reorder depth | `H264Sps::max_num_reorder_frames` (stated, or `MaxDpbFrames` of the level), `HevcSps::sps_max_num_reorder_pics`, `VvcSps::max_num_reorder_pics` |
| Can decoding start here | H.264: IDR, or `h264::sei::has_recovery_point`; HEVC: `hevc::is_irap` (+ `hevc::sei::has_recovery_point`); H.266: IRAP / GDR types, `VvcPoc::starts_sequence` |
| Display order | `h264::poc` (incl. MMCO 5 via `SliceHeader::has_mmco5`), `hevc::dpb`, `h266::poc` |
| First bytes of a payload without a copy | `nal::rbsp_head`, `nal::RbspBytes`, `nal::sei_payload_types` |
| Inspect Annex B units with start-code and header offsets | `nal::annex_b` |
| Borrow an unescaped payload and inspect SEI messages with their byte offsets | `nal::ebsp_to_rbsp_cow`, `nal::sei_messages` |
| MPEG-2 picture kind, field pictures, repeat flags | `mpeg2::parse_picture` → `Mpeg2Picture` (`is_b_picture`, `is_completed_by`, `top_field_first`, `display_periods`) |
| MPEG-4 Part 2 VOP kind and configuration prefix | `mpeg4part2::{vop_coding_type, configuration_headers, headers_before_first_vop, has_video_object_layer}` |
| MPEG-4 Part 2 size, time base, pixel aspect, B-VOPs, interlace | `mpeg4part2::find_video_object_layer` → `Mpeg4VideoObjectLayer` (through `obmc_disable`); `profile_and_level_indication` |
| An elementary stream cut into pictures, headers with the picture they precede | `mpeg2::split_pictures`, `mpeg4part2::split_vops` |
| Picture / access unit boundaries when the slice header cannot be read | `nal::NalCodec::{starts_picture, starts_access_unit}`, `nal::AccessUnitTracker`, `nal::access_unit_ranges` |
| The whole NAL units of a damaged length-prefixed sample | `nal::walk_length_prefixed`, `nal::length_prefixed` |
| Display order of an H.265 stream with SCC / multilayer / 3D extensions | `HevcParser::with_extension_sequences` (head-only slice headers into `hevc::dpb`), or by hand: `hevc::parse_sps_nal_general` / `parse_pps_nal_general`, `hevc::slice::parse_slice_segment_header_head`, `hevc::slice::peek_slice_pic_order_cnt_lsb` |
| JPEG size, precision, components and sampling | `jpeg::find_frame_header` → `JpegFrameHeader` (`chroma_subsampling`, `component_size`, `is_progressive` …); `jpeg::segments` |
| AV1 sequence header OBU of a temporal unit, as bytes | `av1::find_sequence_header_obu` → `Av1Obu` (`obu`, `payload`); `av1::obu_units`, `av1::find_obu` |
| `av1C` record | `av1::av1c::write_av1c`, `Av1CodecConfigurationRecord` (every operating point, decoder model and timing accepted) |

H.265 sequences with extensions: the complete parsers refuse an SPS or
PPS that carries an SCC, multilayer or 3D extension, since a record
without those payloads cannot fill a hardware parameter buffer. The
payloads are the last thing in the RBSP, and the slice header needs
nothing from them up to `slice_temporal_mvp_enabled_flag`, which is as
far as picture order count and reference picture set derivation read.
The general-syntax entry points stop there. Checked on the 15 JCT-VC
SCC conformance streams (order counts as `ffmpeg -bsf:v trace_headers`
prints them) and on the base layer of 77 MV-HEVC / SHVC streams.

Measured cost (Apple M5 Max, release build, best of five runs): reading a
parameter-set id 9–29 ns (the H.265 SPS id, behind
`profile_tier_level()`, is the slow one; the full SPS parsers take
110 ns to 1.5 µs); filing a repeated parameter set 16 ns, 29 ns when it
replaces one; the H.266 picture header of a slice 22 ns, the same for
a 4 MiB slice; `VvcParser::process_nal` on such a slice 38 ns, and
78 ns per picture for parser plus order count over a whole conformance
stream, SPS parse included; H.266 VUI 9 ns; `vvcC` parse and walk of
four units 14 ns; the recovery-point walk of a 682-byte SEI unit 166 ns
(the allocating SEI parser: 394 ns); `mpeg2::parse_picture` 8 ns for a
1 kB unit (the allocating start-code scan of it: 400 ns).
`mpeg2::split_pictures` / `mpeg4part2::split_vops` scan 3.7 GiB/s
(1.7 GiB/s over all-zero bytes); `peek_slice_pic_order_cnt_lsb` 20 ns
and the H.265 slice header head 124 ns on 47-byte slices (the complete
header: 164 ns), 18 ns and 570 ns on a 4 MiB slice (the complete
header, which unescapes the whole unit: 2 ms); `starts_picture` plus
`starts_access_unit` 1.3 ns, `AccessUnitTracker::push` 2.2 ns;
`walk_length_prefixed` 5 ns per unit (0.7 ns lazy);
`jpeg::find_frame_header` 24 ns; `mpeg4part2::find_video_object_layer`
30 ns; `av1::find_sequence_header_obu` 7 ns, `write_av1c` 62 ns.

## Fuzzing

`fuzz/` holds five `cargo fuzz` panic-hardening targets. Because this
crate parses attacker-controlled bitstream bytes to populate GPU
parameter buffers, every entry point must return `Ok` / `Err` — never
panic, overflow, slice out of bounds, or loop unboundedly — on *any*
input.

- `reader` — hammers the foundational `BitReader` / `BitWriter`
  primitives (`u(n)` / `u64(n)` / `ue` / `se` / `ns` / `su` / `uvlc` /
  `le` / skips / peeks) plus the AV1 LEB128 / OBU walkers and the IVF
  demuxer, and fuzzes the writer→reader round-trip invariant.
- `streams` — feeds the input as an elementary stream through the
  stateful front ends a hardware bridge drives picture by picture
  (H.264 parser → POC → DPB marking → reference lists; HEVC parser →
  POC / RPS → reference lists; VP9 superframes → frame headers →
  quantizers / filter levels; AV1 OBUs → sequence / frame headers →
  reference state → tile groups), asserting the
  list sizes and a bounded DPB.
- `bridge` — the helpers of the previous section: parameter-set ids
  and the bounded store (never more sets than slots, never a unit
  above the size limit, the id the full parser reads), the in-place
  RBSP / SEI walkers against their allocating counterparts, the three
  decoder configuration records (units inside the input, `vvcC`
  write → parse), the H.266 VUI / picture header / stream front end /
  order count behind a seeded SPS, and the MPEG-2 / MPEG-4 Part 2
  picture-unit scanners. Findings fixed in-tree: an addition overflow
  on `sps_log2_min_luma_coding_block_size_minus2` in the H.266 SPS
  parser, and a slice whose PPS was re-sent between its PH unit and
  itself resolving to an SPS that was never sent.
- `framing` — the framing helpers: the tolerant length-prefixed walk
  against the strict split (units inside the input, every consumed
  byte accounted for), access unit ranges and MPEG-2 / MPEG-4 Part 2
  picture units tiling their input, the Video Object Layer head, the
  JPEG segment walk and frame header ranges, AV1 OBU units and the
  `av1C` write → parse round trip, and the H.265 general-syntax
  parameter sets, slice header head and order count peek against the
  complete parsers. 1.7 million runs from the crate's fixtures without
  a finding.
- `parsers` — drives the per-codec header parsers (H.264 incl. SEI,
  HEVC, H.266 incl. APS + SEI, MPEG-2, VC-1, VP8, VP9, AV1 metadata,
  framing converters) at multiple input-derived byte offsets, feeds
  the context-dependent slice / picture / SEI / entry-point parsers an
  SPS / PPS / sequence-header / buffering-period / HRD context
  recovered from a prefix of the same input, and asserts the
  parse→write→parse fixed points (H.264 SPS/PPS/SEI, HEVC VPS/SPS/PPS
  + typed SEI incl. the HRD-coupled BP/PT pair, the H.266 full-walk
  SPS/PPS, APS + every typed Annex-D SEI payload as a decode→encode
  *byte* fixed point, AV1 metadata + sequence header, the VP9
  keyframe header, length-prefixed framing) on every successful
  parse. Findings fixed in-tree: an out-of-range
  `log2_max_frame_num_minus4` / `log2_max_pic_order_cnt_lsb_minus4`
  driving a `>32`-bit `BitReader::u` read in the H.264/HEVC
  slice-header parsers (rejected per H.264 §7.4.2.1.1 / H.265
  §7.4.3.2.1), two truncation soundness holes in the H.266 typed
  SEI decoders (zero-fill past-the-end and `ue(v)`-at-end phantom
  reads) caught by the byte fixed points, and a VP9 keyframe walk
  that skipped the §6.2 entropy-refresh / `frame_context_idx` bits,
  shifting every later field by four bits (caught while building the
  writer inverse).

## No `unsafe`

This crate contains zero `unsafe` blocks. Bit reading is software,
no FFI involved.

## Workspace clean-room policy

The bitstream-syntax tables in this crate are written from the
relevant spec PDFs:

- ITU-T H.264 (a.k.a. ISO/IEC 14496-10 — AVC),
- ITU-T H.265 (a.k.a. ISO/IEC 23008-2 — HEVC),
- ITU-T H.266 (a.k.a. ISO/IEC 23090-3 — VVC),
- ITU-T H.262 (a.k.a. ISO/IEC 13818-2 — MPEG-2),
- SMPTE ST 421 (VC-1),
- AV1 Bitstream & Decoding Process Specification (av1.org),
- RFC 6386 (VP8 Data Format and Decoding Guide).

Following a public spec PDF is the canonical clean-room move and is
allowed under the workspace policy. No third-party codec source is
consulted; external encoders are used only as black-box CLI tools to
generate test fixtures.

## License

MIT.
