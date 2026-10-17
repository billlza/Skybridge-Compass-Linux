//! Real VA-API H.264 encode session via `ffmpeg-next` + libavutil hwcontext.
//!
//! Only compiled for `cfg(all(target_os = "linux", feature = "vaapi-real"))`.
//!
//! Pipeline (per the FFmpeg hardware-encode model):
//!
//! 1. `av_hwdevice_ctx_create(AV_HWDEVICE_TYPE_VAAPI, "/dev/dri/renderD128")`
//!    — opens VADisplay + `vaInitialize` under the hood.
//! 2. `avcodec_find_encoder_by_name("h264_vaapi")` + `avcodec_alloc_context3`.
//! 3. Allocate a VAAPI hw-frames pool (`av_hwframe_ctx_alloc` /
//!    `av_hwframe_ctx_init`) with `sw_format = NV12`, `format = VAAPI`, and
//!    attach it to the codec context's `hw_frames_ctx`.
//! 4. `avcodec_open2` opens the encoder.
//! 5. Per frame: RGBA -> NV12 (libswscale), wrap NV12 in a software
//!    `AVFrame`, allocate a hw surface (`av_hwframe_get_buffer`), upload with
//!    `av_hwframe_transfer_data`, then `avcodec_send_frame` /
//!    `avcodec_receive_packet` to pull the encoded Annex-B bytes.
//!
//! We lean on `ffmpeg-next`'s safe wrappers for the scaler (`software::scaling`)
//! and packet/frame value types, and drop to the re-exported raw FFI
//! (`ffmpeg_next::ffi`, i.e. `ffmpeg-sys-next`) for the hwcontext + codec-context
//! plumbing that the high-level crate does not surface in 8.0.0.

use std::ffi::CString;
use std::path::Path;
use std::ptr;

use ffmpeg::ffi;
use ffmpeg::software::scaling;
use ffmpeg::util::format::pixel::Pixel;
use ffmpeg_next as ffmpeg;
use libc::{EAGAIN, EWOULDBLOCK};

use crate::remote::capture::CapturedFrame;
use crate::remote::encoder::{EncoderConfig, EncoderError, RateControl};

fn codec_err(ctx: &str, code: i32) -> EncoderError {
    EncoderError::Codec(format!("{ctx}: ffmpeg error {code}"))
}

/// A live VA-API encode session. Owns the raw `AVCodecContext` and the two
/// libavutil hardware buffer refs; everything is released in `Drop`.
pub struct VaapiSession {
    enc_ctx: *mut ffi::AVCodecContext,
    /// `AVBufferRef*` for the VAAPI device context.
    hw_device_ref: *mut ffi::AVBufferRef,
    /// `AVBufferRef*` for the VAAPI hw-frames pool.
    hw_frames_ref: *mut ffi::AVBufferRef,
    /// RGBA(software) -> NV12(software) converter.
    scaler: scaling::Context,
    width: u32,
    height: u32,
}

// The raw pointers are owned exclusively by this struct and only touched while
// `&mut self`; the session is driven from a single encode loop. ffmpeg's
// per-context state is not shared across threads here.
unsafe impl Send for VaapiSession {}

impl VaapiSession {
    /// Open the `h264_vaapi` encoder bound to `device_path`.
    pub fn open(
        device_path: &Path,
        width: u32,
        height: u32,
        config: &EncoderConfig,
    ) -> Result<Self, EncoderError> {
        ffmpeg::init().map_err(|e| EncoderError::Codec(format!("ffmpeg init: {e}")))?;

        if width == 0 || height == 0 {
            return Err(EncoderError::InvalidFrame("zero dimensions".to_string()));
        }
        // VAAPI/H.264 require even dimensions (4:2:0 chroma).
        if !width.is_multiple_of(2) || !height.is_multiple_of(2) {
            return Err(EncoderError::InvalidFrame(format!(
                "VAAPI H.264 requires even dimensions, got {width}x{height}"
            )));
        }

        // RGBA source -> NV12 (the sw_format the VAAPI surface expects). We
        // feed the encoder NV12 software frames and upload them to the GPU.
        let scaler = scaling::Context::get(
            Pixel::RGBA,
            width,
            height,
            Pixel::NV12,
            width,
            height,
            scaling::Flags::FAST_BILINEAR,
        )
        .map_err(|e| EncoderError::Codec(format!("sws RGBA->NV12: {e}")))?;

        // SAFETY: all FFI below follows the documented FFmpeg hwaccel encode
        // sequence; every allocation is matched with an unref/free either on
        // the error path here or in `Drop`.
        unsafe {
            // 1. VAAPI hardware device context (opens VADisplay + vaInitialize).
            let dev_cstr = CString::new(device_path.as_os_str().as_encoded_bytes())
                .map_err(|_| EncoderError::Codec("device path has NUL".to_string()))?;
            let mut hw_device_ref: *mut ffi::AVBufferRef = ptr::null_mut();
            let rc = ffi::av_hwdevice_ctx_create(
                &mut hw_device_ref,
                ffi::AVHWDeviceType::AV_HWDEVICE_TYPE_VAAPI,
                dev_cstr.as_ptr(),
                ptr::null_mut(),
                0,
            );
            if rc < 0 || hw_device_ref.is_null() {
                return Err(EncoderError::HardwareNotAvailable(format!(
                    "av_hwdevice_ctx_create(VAAPI, {device_path:?}) failed: {rc}"
                )));
            }

            // 2. Find h264_vaapi encoder + allocate codec context.
            let codec = ffi::avcodec_find_encoder_by_name(c"h264_vaapi".as_ptr());
            if codec.is_null() {
                ffi::av_buffer_unref(&mut hw_device_ref);
                return Err(EncoderError::HardwareNotAvailable(
                    "h264_vaapi encoder not found (ffmpeg built without VAAPI?)".to_string(),
                ));
            }
            let enc_ctx = ffi::avcodec_alloc_context3(codec);
            if enc_ctx.is_null() {
                ffi::av_buffer_unref(&mut hw_device_ref);
                return Err(EncoderError::Codec(
                    "avcodec_alloc_context3 failed".to_string(),
                ));
            }

            // Helper to tear everything down on any subsequent error.
            let fail = |enc_ctx: *mut ffi::AVCodecContext,
                        hw_device_ref: *mut ffi::AVBufferRef,
                        hw_frames_ref: *mut ffi::AVBufferRef,
                        err: EncoderError|
             -> EncoderError {
                let mut e = enc_ctx;
                let mut d = hw_device_ref;
                let mut f = hw_frames_ref;
                if !f.is_null() {
                    ffi::av_buffer_unref(&mut f);
                }
                if !e.is_null() {
                    ffi::avcodec_free_context(&mut e);
                }
                if !d.is_null() {
                    ffi::av_buffer_unref(&mut d);
                }
                err
            };

            // 3. Codec context parameters.
            (*enc_ctx).width = width as i32;
            (*enc_ctx).height = height as i32;
            // The encoder consumes hardware (VAAPI) surfaces.
            (*enc_ctx).pix_fmt = ffi::AVPixelFormat::AV_PIX_FMT_VAAPI;
            // time_base = 1/framerate; framerate mirrors it.
            let fps = config.framerate.max(1) as i32;
            (*enc_ctx).time_base = ffi::AVRational { num: 1, den: fps };
            (*enc_ctx).framerate = ffi::AVRational { num: fps, den: 1 };
            // GOP / keyframe cadence.
            (*enc_ctx).gop_size = config.keyframe_interval.max(1) as i32;
            // No B-frames for low-latency screen streaming.
            (*enc_ctx).max_b_frames = if config.b_frames { 2 } else { 0 };
            // Rate control.
            match config.rate_control {
                RateControl::Cbr | RateControl::Vbr => {
                    (*enc_ctx).bit_rate = config.bitrate as i64;
                    (*enc_ctx).rc_max_rate = config.max_bitrate.max(config.bitrate) as i64;
                    // 1s VBV buffer is a reasonable low-latency default.
                    (*enc_ctx).rc_buffer_size = config.max_bitrate.max(config.bitrate) as i32;
                }
                RateControl::ConstantQuality => {
                    // Constant QP via private option below; leave bit_rate 0.
                }
            }
            // Low-latency: minimize reordering/delay.
            if config.low_latency {
                (*enc_ctx).flags |= ffi::AV_CODEC_FLAG_LOW_DELAY as i32;
            }
            // Deliberately do NOT set AV_CODEC_FLAG_GLOBAL_HEADER: we want
            // in-band (Annex-B) SPS/PPS emitted with each IDR so a receiver can
            // join mid-stream without an out-of-band extradata blob.

            // 4. Allocate + init the VAAPI hw-frames pool (sw_format NV12).
            let hw_frames_ref = ffi::av_hwframe_ctx_alloc(hw_device_ref);
            if hw_frames_ref.is_null() {
                return Err(fail(
                    enc_ctx,
                    hw_device_ref,
                    ptr::null_mut(),
                    EncoderError::Codec("av_hwframe_ctx_alloc failed".to_string()),
                ));
            }
            {
                let frames_ctx = (*hw_frames_ref).data as *mut ffi::AVHWFramesContext;
                (*frames_ctx).format = ffi::AVPixelFormat::AV_PIX_FMT_VAAPI;
                (*frames_ctx).sw_format = ffi::AVPixelFormat::AV_PIX_FMT_NV12;
                (*frames_ctx).width = width as i32;
                (*frames_ctx).height = height as i32;
                // Small pool — we upload+encode one surface at a time.
                (*frames_ctx).initial_pool_size = 4;
            }
            let rc = ffi::av_hwframe_ctx_init(hw_frames_ref);
            if rc < 0 {
                return Err(fail(
                    enc_ctx,
                    hw_device_ref,
                    hw_frames_ref,
                    EncoderError::Codec(format!("av_hwframe_ctx_init failed: {rc}")),
                ));
            }

            // Attach a fresh ref of the frames ctx to the codec context.
            (*enc_ctx).hw_frames_ctx = ffi::av_buffer_ref(hw_frames_ref);
            if (*enc_ctx).hw_frames_ctx.is_null() {
                return Err(fail(
                    enc_ctx,
                    hw_device_ref,
                    hw_frames_ref,
                    EncoderError::Codec("av_buffer_ref(hw_frames) failed".to_string()),
                ));
            }

            // 5. Private options: preset/quality. For ConstantQuality set the
            //    VAAPI CQP `qp`; otherwise nudge low-latency.
            if matches!(config.rate_control, RateControl::ConstantQuality) {
                // Map our 0..51 quality straight to QP (h264_vaapi accepts 0..52).
                let val = CString::new(config.quality.min(51).to_string()).map_err(|_| {
                    fail(
                        enc_ctx,
                        hw_device_ref,
                        hw_frames_ref,
                        EncoderError::Codec("VAAPI QP contains an interior NUL".to_string()),
                    )
                })?;
                let rc = ffi::av_opt_set((*enc_ctx).priv_data, c"qp".as_ptr(), val.as_ptr(), 0);
                if rc < 0 {
                    return Err(fail(
                        enc_ctx,
                        hw_device_ref,
                        hw_frames_ref,
                        EncoderError::Codec(format!("av_opt_set(qp) failed: {rc}")),
                    ));
                }
            }

            // 6. Open the encoder.
            let rc = ffi::avcodec_open2(enc_ctx, codec, ptr::null_mut());
            if rc < 0 {
                return Err(fail(
                    enc_ctx,
                    hw_device_ref,
                    hw_frames_ref,
                    EncoderError::HardwareNotAvailable(format!("avcodec_open2(h264_vaapi): {rc}")),
                ));
            }

            Ok(Self {
                enc_ctx,
                hw_device_ref,
                hw_frames_ref,
                scaler,
                width,
                height,
            })
        }
    }

    /// Encode one captured frame and return the Annex-B H.264 bytes produced
    /// for it (may be empty if the encoder is buffering — caller still advances
    /// pts and the bytes will arrive on a later frame or in `flush`).
    pub fn encode_frame(
        &mut self,
        frame: &CapturedFrame,
        force_keyframe: bool,
        pts: u64,
    ) -> Result<Vec<u8>, EncoderError> {
        // RGBA (already normalized by CapturedFrame::to_rgba) -> NV12 software.
        let rgba = frame.to_rgba();
        let mut src = ffmpeg::frame::Video::new(Pixel::RGBA, self.width, self.height);
        copy_rgba_into(&mut src, &rgba, self.width, self.height)?;

        let mut nv12 = ffmpeg::frame::Video::new(Pixel::NV12, self.width, self.height);
        self.scaler
            .run(&src, &mut nv12)
            .map_err(|e| EncoderError::Encoding(format!("sws run: {e}")))?;

        // SAFETY: documented hwframe upload + send/receive sequence.
        unsafe {
            // Allocate a hardware surface from the pool. `hw_frame` is a proper
            // mutable local so `av_frame_free` (which takes `**AVFrame` and
            // nulls it) operates on the binding we actually hold.
            let mut hw_frame = ffi::av_frame_alloc();
            if hw_frame.is_null() {
                return Err(EncoderError::Encoding("av_frame_alloc failed".to_string()));
            }
            let rc = ffi::av_hwframe_get_buffer((*self.enc_ctx).hw_frames_ctx, hw_frame, 0);
            if rc < 0 {
                ffi::av_frame_free(&mut hw_frame);
                return Err(codec_err("av_hwframe_get_buffer", rc));
            }

            // Upload the NV12 software frame into the VAAPI surface.
            let rc = ffi::av_hwframe_transfer_data(hw_frame, nv12.as_ptr() as *const _, 0);
            if rc < 0 {
                ffi::av_frame_free(&mut hw_frame);
                return Err(codec_err("av_hwframe_transfer_data", rc));
            }

            (*hw_frame).pts = pts as i64;
            if force_keyframe {
                // Canonical cross-encoder keyframe request: setting pict_type to
                // I makes the encoder emit an IDR (with in-band SPS/PPS) for this
                // frame. (We avoid the newer AV_FRAME_FLAG_KEY for header-version
                // portability; pict_type is honored by h264_vaapi.)
                (*hw_frame).pict_type = ffi::AVPictureType::AV_PICTURE_TYPE_I;
            }

            let rc = ffi::avcodec_send_frame(self.enc_ctx, hw_frame);
            // hw_frame is ref-counted by the encoder; free our reference now.
            ffi::av_frame_free(&mut hw_frame);
            if rc < 0 && !is_again(rc) {
                return Err(codec_err("avcodec_send_frame", rc));
            }

            self.drain_packets()
        }
    }

    /// Flush the encoder (send EOF, drain remaining packets).
    /// Returns `(data, pts, is_keyframe)` tuples.
    pub fn flush(&mut self, _next_pts: u64) -> Result<Vec<(Vec<u8>, u64, bool)>, EncoderError> {
        // SAFETY: standard EOF drain.
        unsafe {
            let rc = ffi::avcodec_send_frame(self.enc_ctx, ptr::null());
            if rc < 0 && !is_again(rc) && rc != ffi::AVERROR_EOF {
                return Err(codec_err("avcodec_send_frame(flush)", rc));
            }
        }
        let mut out = Vec::new();
        // SAFETY: drain one packet at a time (exclusive &mut self).
        while let Some((data, pts, key)) = unsafe { self.receive_one() }? {
            out.push((data, pts, key));
        }
        Ok(out)
    }

    /// Drain all currently-available packets into a single concatenated buffer.
    ///
    /// SAFETY: caller must hold the only mutable reference to the context.
    unsafe fn drain_packets(&mut self) -> Result<Vec<u8>, EncoderError> {
        let mut data = Vec::new();
        // SAFETY: same invariant as this fn (exclusive &mut self).
        while let Some((bytes, _pts, _key)) = unsafe { self.receive_one() }? {
            data.extend_from_slice(&bytes);
        }
        Ok(data)
    }

    /// Receive a single packet. `Ok(None)` means EAGAIN/EOF (no more for now).
    ///
    /// SAFETY: caller must hold the only mutable reference to the context.
    unsafe fn receive_one(&mut self) -> Result<Option<(Vec<u8>, u64, bool)>, EncoderError> {
        // Edition 2024: an `unsafe fn` body is not implicitly unsafe, so the
        // raw-pointer FFI below is wrapped explicitly. SAFETY: see fn doc.
        unsafe {
            let mut pkt = ffi::av_packet_alloc();
            if pkt.is_null() {
                return Err(EncoderError::Encoding("av_packet_alloc failed".to_string()));
            }
            let rc = ffi::avcodec_receive_packet(self.enc_ctx, pkt);
            if is_again(rc) || rc == ffi::AVERROR_EOF {
                ffi::av_packet_free(&mut pkt);
                return Ok(None);
            }
            if rc < 0 {
                ffi::av_packet_free(&mut pkt);
                return Err(codec_err("avcodec_receive_packet", rc));
            }

            let size = (*pkt).size.max(0) as usize;
            let mut bytes = vec![0u8; size];
            if size > 0 && !(*pkt).data.is_null() {
                ptr::copy_nonoverlapping((*pkt).data, bytes.as_mut_ptr(), size);
            }
            let pts = if (*pkt).pts == ffi::AV_NOPTS_VALUE {
                0
            } else {
                (*pkt).pts.max(0) as u64
            };
            let is_keyframe = ((*pkt).flags & ffi::AV_PKT_FLAG_KEY) != 0;
            ffi::av_packet_free(&mut pkt);
            Ok(Some((bytes, pts, is_keyframe)))
        }
    }
}

impl Drop for VaapiSession {
    fn drop(&mut self) {
        // SAFETY: release in reverse allocation order; pointers were created by
        // ffmpeg and are non-null after a successful `open`.
        unsafe {
            if !self.enc_ctx.is_null() {
                ffi::avcodec_free_context(&mut self.enc_ctx);
            }
            if !self.hw_frames_ref.is_null() {
                ffi::av_buffer_unref(&mut self.hw_frames_ref);
            }
            if !self.hw_device_ref.is_null() {
                ffi::av_buffer_unref(&mut self.hw_device_ref);
            }
        }
    }
}

/// Whether an ffmpeg return code is the "try again" signal. On Linux EAGAIN and
/// EWOULDBLOCK are the same value, but check both for portability/clarity.
#[inline]
fn is_again(rc: i32) -> bool {
    rc == -EAGAIN || rc == -EWOULDBLOCK
}

/// Copy a tightly-packed RGBA buffer into an `AVFrame`'s (possibly padded)
/// linesize-0 plane, row by row.
fn copy_rgba_into(
    frame: &mut ffmpeg::frame::Video,
    rgba: &[u8],
    width: u32,
    height: u32,
) -> Result<(), EncoderError> {
    let row_bytes = width as usize * 4;
    let expected = row_bytes * height as usize;
    if rgba.len() < expected {
        return Err(EncoderError::InvalidFrame(format!(
            "RGBA buffer too small: {} < {}",
            rgba.len(),
            expected
        )));
    }
    let stride = frame.stride(0);
    if stride < row_bytes {
        return Err(EncoderError::InvalidFrame(
            "RGBA stride underflow".to_string(),
        ));
    }
    let dst = frame.data_mut(0);
    for y in 0..height as usize {
        let src = &rgba[y * row_bytes..y * row_bytes + row_bytes];
        let d = &mut dst[y * stride..y * stride + row_bytes];
        d.copy_from_slice(src);
    }
    Ok(())
}
