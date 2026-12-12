//! Windows C ABI. The managed SafeHandle keeps the allocation alive across
//! every read, stop and send. Only the single display reader may block.
use super::{Control, Display, Event, Session};
use std::{
    io,
    panic::{AssertUnwindSafe, catch_unwind},
    ptr, slice,
    sync::Mutex,
    time::Duration,
};
use tokio::runtime::Runtime;

struct Reader {
    session: Session,
    pending: Option<Packet>,
}
enum Packet {
    Json(u8, Vec<u8>),
    Frame(std::sync::Arc<Display>),
}
pub struct Handle {
    reader: Mutex<Reader>,
    control: Control,
    runtime: Runtime,
}
fn protect<T>(err: *mut u8, capacity: usize, failure: T, f: impl FnOnce() -> io::Result<T>) -> T {
    let message = match catch_unwind(AssertUnwindSafe(f)) {
        Ok(Ok(value)) => return value,
        Ok(Err(e)) => e.to_string(),
        Err(_) => "Native remote worker failed".to_owned(),
    };
    if !err.is_null() && capacity > 0 {
        let len = message.len().min(capacity - 1);
        // SAFETY: every exported call requires a caller-owned error buffer of capacity bytes.
        unsafe {
            ptr::copy_nonoverlapping(message.as_ptr(), err, len);
            *err.add(len) = 0;
        }
    }
    failure
}
// SAFETY: inputs are borrowed only during this call and the caller pins the
// byte array for at least len bytes. No pointers into managed memory are retained.
unsafe fn decode<T: serde::de::DeserializeOwned>(bytes: *const u8, len: usize) -> io::Result<T> {
    if bytes.is_null() || len == 0 || len > 128 * 1024 {
        return Err(super::invalid("Invalid desktop request length"));
    }
    let bytes = unsafe { slice::from_raw_parts(bytes, len) };
    serde_json::from_slice(bytes).map_err(|_| super::invalid("Malformed desktop request"))
}
/// # Safety
/// Input and error buffers must be valid for the stated lengths. The returned
/// pointer has one owner and must be released exactly once with sb_remote_free.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sb_remote_open(
    input: *const u8,
    len: usize,
    error: *mut u8,
    capacity: usize,
) -> *mut Handle {
    protect(error, capacity, ptr::null_mut(), || {
        let request = unsafe { decode(input, len)? };
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()?;
        let session = {
            let _enter = runtime.enter();
            Session::start(request)?
        };
        let control = session.control();
        Ok(Box::into_raw(Box::new(Handle {
            reader: Mutex::new(Reader {
                session,
                pending: None,
            }),
            control,
            runtime,
        })))
    })
}
/// # Safety
/// The SafeHandle is live. Input and error buffers must not alias.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sb_remote_send(
    handle: *const Handle,
    input: *const u8,
    len: usize,
    error: *mut u8,
    capacity: usize,
) -> i32 {
    protect(error, capacity, 0, || {
        let h = unsafe { handle.as_ref() }.ok_or_else(super::closed)?;
        h.control.send(unsafe { decode(input, len)? })?;
        Ok(1)
    })
}
/// # Safety
/// The output and error buffers must be writable, disjoint and pinned for this
/// operation. A negative length below -1 requests an exact-size buffer retry.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sb_remote_read(
    handle: *const Handle,
    output: *mut u8,
    len: usize,
    error: *mut u8,
    capacity: usize,
) -> i32 {
    // SAFETY: this entry point preserves the original 9-byte picture header.
    unsafe { sb_remote_read_measured(handle, output, len, error, capacity, ptr::null_mut()) }
}

/// Read a picture and its own measurement in one operation, even after a
/// buffer resize. The output words are payload bytes, elapsed microseconds,
/// update count and decode microseconds. Zero words mean no sample.
/// # Safety
/// The requirements of sb_remote_read apply. If non-null, stats must point to
/// four writable, aligned u64 words, disjoint from the event and error buffers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sb_remote_read_measured(
    handle: *const Handle,
    output: *mut u8,
    len: usize,
    error: *mut u8,
    capacity: usize,
    stats: *mut [u64; 4],
) -> i32 {
    // SAFETY: the caller supplies an exclusive buffer or a null pointer.
    let mut stats = unsafe { stats.as_mut() };
    if let Some(out) = stats.as_deref_mut() {
        *out = [0; 4];
    }
    protect(error, capacity, -1, || {
        let h = unsafe { handle.as_ref() }.ok_or_else(super::closed)?;
        if output.is_null() || len == 0 || len > 40 * 1024 * 1024 {
            return Err(super::invalid("Invalid display buffer"));
        }
        let mut reader = h
            .reader
            .try_lock()
            .map_err(|_| super::invalid("Concurrent display reader"))?;
        let packet = if let Some(pending) = reader.pending.take() {
            pending
        } else {
            match h.runtime.block_on(reader.session.next_event()) {
                Some(Event::State(state)) => Packet::Json(1, serde_json::to_vec(&state)?),
                Some(Event::Display(view)) => match view.as_ref() {
                    Display::Text(data) => Packet::Json(2, serde_json::to_vec(data)?),
                    Display::Picture(_) => Packet::Frame(view),
                },
                None => return Ok(0),
            }
        };
        let dst = unsafe { slice::from_raw_parts_mut(output, len) };
        let size = match &packet {
            Packet::Json(tag, data) => {
                let n = data.len() + 1;
                if n <= len {
                    dst[0] = *tag;
                    dst[1..n].copy_from_slice(data);
                }
                n
            }
            Packet::Frame(view) => {
                let Display::Picture(frame) = view.as_ref() else {
                    return Err(super::invalid("Invalid display frame type"));
                };
                let n = frame.bgra.len() + 9;
                if n <= len {
                    dst[0] = 3;
                    dst[1..5].copy_from_slice(&frame.width.to_le_bytes());
                    dst[5..9].copy_from_slice(&frame.height.to_le_bytes());
                    dst[9..n].copy_from_slice(&frame.bgra);
                    if let (Some(out), Some(sample)) = (stats, frame.stats) {
                        *out = [
                            sample.payload_bytes,
                            sample.interval_us,
                            sample.updates,
                            sample.decode_us,
                        ];
                    }
                }
                n
            }
        };
        if size > 40 * 1024 * 1024 {
            return Err(super::invalid("Oversized display event"));
        }
        if size > len {
            reader.pending = Some(packet);
            return Ok(-(size as i32));
        }
        Ok(size as i32)
    })
}
/// # Safety
/// The SafeHandle must be retained until this call returns.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sb_remote_stop(handle: *const Handle) {
    if let Some(handle) = unsafe { handle.as_ref() } {
        handle.control.stop();
    }
}
/// # Safety
/// Takes exclusive ownership after all reads and writes have returned.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sb_remote_free(handle: *mut Handle) {
    if !handle.is_null() {
        let owner = unsafe { Box::from_raw(handle) };
        owner.control.stop();
        owner.runtime.shutdown_timeout(Duration::from_secs(3));
    }
}
