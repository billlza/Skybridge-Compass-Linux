//! Private C decoder ABI. A verified handle owns its mapping. Decoder
//! pointers never cross threads or escape the lifetime of that handle.
use super::super::wire::Stop;
use super::{Input, Invalid, Result, alac, flac};
use libloading::Library;
use parking_lot::Mutex;
use std::{
    collections::BTreeMap,
    ffi::{CStr, c_char, c_int, c_void},
    fs::{File, Metadata, OpenOptions},
    io::ErrorKind,
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
    panic::{AssertUnwindSafe, catch_unwind},
    path::Path,
    ptr::{NonNull, null_mut},
    sync::{Arc, Weak},
};
use zeroize::Zeroizing;

type Ptr = *mut c_void;
type Cancel = unsafe extern "C" fn(Ptr) -> c_int;
type Destroy = unsafe extern "C" fn(Ptr);
type Status = unsafe extern "C" fn() -> u32;
type Size = unsafe extern "C" fn() -> usize;
type Version = unsafe extern "C" fn() -> *const c_char;
type FlacRead = unsafe extern "C" fn(Ptr, u64, *mut u8, usize, *mut usize) -> c_int;
type NewFlac = unsafe extern "C" fn(*const flac::Description, u64, u64, *mut Ptr) -> c_int;
type NextFlac = unsafe extern "C" fn(Ptr, *const Access, *mut u8, usize, *mut FlacResult) -> c_int;
type NewAlac = unsafe extern "C" fn(*const alac::Description, *mut Ptr, *mut AlacResult) -> c_int;
type DecodeAlac = unsafe extern "C" fn(
    Ptr,
    *const Control,
    u64,
    u64,
    *const u8,
    usize,
    u32,
    *mut u8,
    usize,
    *mut AlacResult,
) -> c_int;
type EndAlac = unsafe extern "C" fn(Ptr, *const Control, *mut AlacResult) -> c_int;

#[repr(C)]
struct Control {
    context: Ptr,
    cancel: Cancel,
}
#[repr(C)]
struct Access {
    context: Ptr,
    read: FlacRead,
    cancel: Cancel,
}
#[derive(Default)]
#[repr(C)]
struct AlacResult {
    status: c_int,
    error: i32,
    packet: u64,
    first: u64,
    count: u32,
    bytes: usize,
    frames: u64,
    packets: u64,
}
#[derive(Default)]
#[repr(C)]
struct FlacResult {
    status: c_int,
    first: u64,
    count: u32,
    bytes: usize,
    frames: u64,
    encoded: u64,
    has_md5: c_int,
    md5_checked: c_int,
    error: c_int,
}

// The process loader remembers *every* /proc/self/fd/N alias for an inode
// until the last dlclose. Two independent opens of the same decoder must use
// one descriptor name, even if the second playback session closes first.
// Weak entries never extend a session or cache an absent / invalid component.
fn decoder_descriptor(file: File, info: &Metadata) -> Arc<File> {
    static DESCRIPTORS: Mutex<BTreeMap<(u64, u64), Weak<File>>> = Mutex::new(BTreeMap::new());
    let mut entries = DESCRIPTORS.lock();
    entries.retain(|_, value| value.strong_count() > 0);
    let key = (info.dev(), info.ino());
    if let Some(live) = entries.get(&key).and_then(Weak::upgrade) {
        return live;
    }
    let file = Arc::new(file);
    entries.insert(key, Arc::downgrade(&file));
    file
}

struct Image {
    // Field drop order is significant. Close the library before releasing
    // this handle's last reference to its loader name.
    lib: Library,
    _file: Arc<File>,
}
impl Image {
    fn open(root: &Path, name: &str) -> Result<Option<Self>> {
        let path = root.join(name);
        let file = match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
            .open(&path)
        {
            Ok(file) => file,
            Err(e) if e.kind() == ErrorKind::NotFound && !path.is_symlink() => return Ok(None),
            Err(_) => return Err(Invalid),
        };
        let info = file.metadata().map_err(|_| Invalid)?;
        if !info.is_file()
            || info.len() == 0
            || info.len() > 16 * 1024 * 1024
            || path.canonicalize().map_err(|_| Invalid)? != path
        {
            return Err(Invalid);
        }
        let file = decoder_descriptor(file, &info);
        let descriptor = format!("/proc/self/fd/{}", file.as_raw_fd());
        // SAFETY: the application-owned installation supplies these native
        // images. Neither a peer, media path nor a search-path entry selects one.
        let lib = unsafe { Library::new(&descriptor) }.map_err(|_| Invalid)?;
        Ok(Some(Self { lib, _file: file }))
    }
    // SAFETY: callers match each export and its signature to the versioned C header.
    unsafe fn symbol<T: Copy>(&self, name: &[u8]) -> Result<T> {
        unsafe { self.lib.get::<T>(name) }
            .map(|s| *s)
            .map_err(|_| Invalid)
    }
}

pub(super) struct Flac {
    create: NewFlac,
    next: NextFlac,
    destroy: Destroy,
    _image: Image,
}
pub(super) struct Alac {
    create: NewAlac,
    decode: DecodeAlac,
    finish: EndAlac,
    destroy: Destroy,
    _image: Image,
}
#[derive(Default)]
pub(in super::super) struct Codecs {
    pub(super) flac: Option<Flac>,
    pub(super) alac: Option<Alac>,
}

fn version(current: Version, expected: &[u8]) -> Result<()> {
    // SAFETY: the pinned bridge returns a constant NUL-terminated string
    // owned by the library, which stays loaded throughout the check.
    let ptr = unsafe { current() };
    if ptr.is_null() || unsafe { CStr::from_ptr(ptr) }.to_bytes() != expected {
        return Err(Invalid);
    }
    Ok(())
}
impl Codecs {
    pub(in super::super) fn installed() -> Result<Self> {
        // Both bin/skybridge-compass and the compatibility runtime/loader
        // live one directory below the same private application prefix.
        let exe = std::env::current_exe().map_err(|_| Invalid)?;
        let prefix = exe.parent().and_then(Path::parent).ok_or(Invalid)?;
        Self::load(&prefix.join("lib/skybridge-compass/audio"))
    }
    pub(super) fn load(root: &Path) -> Result<Self> {
        let mut available = Self::default();
        if let Some(image) = Image::open(root, "libskybridge_flac.so")? {
            // SAFETY: use only the shared SkyBridgeFLAC exports. Reject
            // incompatible C layouts before passing pointers to Rust objects.
            unsafe {
                if image.symbol::<Status>(b"sbflac_bridge_abi_version\0")?() != 1
                    || image.symbol::<Size>(b"sbflac_source_description_size\0")?()
                        != size_of::<flac::Description>()
                    || image.symbol::<Size>(b"sbflac_read_access_size\0")?() != size_of::<Access>()
                    || image.symbol::<Size>(b"sbflac_result_size\0")?() != size_of::<FlacResult>()
                {
                    return Err(Invalid);
                }
                version(image.symbol(b"sbflac_linked_version\0")?, b"1.5.0")?;
                available.flac = Some(Flac {
                    create: image.symbol(b"sbflac_decoder_create\0")?,
                    next: image.symbol(b"sbflac_decoder_next\0")?,
                    destroy: image.symbol(b"sbflac_decoder_destroy\0")?,
                    _image: image,
                });
            }
        }
        if let Some(image) = Image::open(root, "libskybridge_alac.so")? {
            // SAFETY: the ALAC bridge additionally requires the patched
            // provider contract. A generic libavcodec cannot satisfy it.
            unsafe {
                if image.symbol::<Status>(b"sbalac_bridge_abi_version\0")?() != 1
                    || image.symbol::<Status>(b"sbalac_provider_contract_version\0")?() != 1
                    || image.symbol::<Size>(b"sbalac_source_description_size\0")?()
                        != size_of::<alac::Description>()
                    || image.symbol::<Size>(b"sbalac_control_size\0")?() != size_of::<Control>()
                    || image.symbol::<Size>(b"sbalac_result_size\0")?() != size_of::<AlacResult>()
                {
                    return Err(Invalid);
                }
                version(image.symbol(b"sbalac_linked_version\0")?, b"9.0.2")?;
                available.alac = Some(Alac {
                    create: image.symbol(b"sbalac_decoder_create\0")?,
                    decode: image.symbol(b"sbalac_decoder_decode\0")?,
                    finish: image.symbol(b"sbalac_decoder_finish\0")?,
                    destroy: image.symbol(b"sbalac_decoder_destroy\0")?,
                    _image: image,
                });
            }
        }
        Ok(available)
    }
    pub(in super::super) fn capabilities(&self) -> (bool, bool) {
        (self.flac.is_some(), self.alac.is_some())
    }
}

struct Call<'a, 'b> {
    input: &'a mut Input<'b>,
    failure: Option<Stop>,
}
impl Call<'_, '_> {
    fn ptr(&mut self) -> Ptr {
        std::ptr::from_mut(self).cast()
    }
    fn finish(self) -> Result<()> {
        if let Some(reason) = self.failure {
            return Err(reason);
        }
        self.input.check()
    }
}
// Each pointer is borrowed only during a single synchronous native call.
// Catch a panic at the ABI boundary and preserve the first actual read or
// authorization failure so cancellation cannot masquerade as damaged media.
unsafe fn callback(context: Ptr, operation: impl FnOnce(&mut Input<'_>) -> Result<()>) -> c_int {
    // SAFETY: created by Call::ptr, no concurrent or nested decoder calls.
    let call = unsafe { &mut *context.cast::<Call<'_, '_>>() };
    if call.failure.is_some() {
        return 1;
    }
    let result = catch_unwind(AssertUnwindSafe(|| operation(call.input)));
    match result {
        Ok(Ok(())) => 0,
        Ok(Err(reason)) => {
            call.failure = Some(reason);
            1
        }
        Err(_) => {
            call.failure = Some(Stop::Source);
            1
        }
    }
}
unsafe extern "C" fn cancelled(context: Ptr) -> c_int {
    unsafe { callback(context, |input| input.check()) }
}
unsafe extern "C" fn read_at(
    context: Ptr,
    offset: u64,
    buffer: *mut u8,
    capacity: usize,
    actual: *mut usize,
) -> c_int {
    // SAFETY: the synchronous bridge lends exactly capacity bytes and one
    // size_t output for this call. No reference is retained by either side.
    unsafe {
        callback(context, |input| {
            if capacity == 0 || capacity > super::PAGE || buffer.is_null() || actual.is_null() {
                return Err(Stop::Source);
            }
            // Native storage can be uninitialised on arrival.
            buffer.write_bytes(0, capacity);
            input.read(offset, std::slice::from_raw_parts_mut(buffer, capacity))?;
            actual.write(capacity);
            Ok(())
        })
    }
}

struct Handle {
    ptr: NonNull<c_void>,
    destroy: Destroy,
}
impl Handle {
    fn new(ptr: Ptr, status: c_int, destroy: Destroy) -> Result<Self> {
        let Some(ptr) = NonNull::new(ptr) else {
            return Err(Invalid);
        };
        let handle = Self { ptr, destroy };
        if status != 0 {
            return Err(Invalid);
        }
        Ok(handle)
    }
}
impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: unique successful create, released once after all borrowed
        // calls return. Decoder retains the corresponding library borrow.
        unsafe { (self.destroy)(self.ptr.as_ptr()) }
    }
}

pub(super) struct FlacDecoder<'a> {
    api: &'a Flac,
    handle: Handle,
    metadata: &'a flac::Metadata,
    frames: u64,
    encoded: u64,
}
impl<'a> FlacDecoder<'a> {
    pub fn new(api: &'a Flac, metadata: &'a flac::Metadata, size: u64) -> Result<Self> {
        let mut ptr = null_mut();
        let max = u64::from(metadata.format.rate) * super::SECONDS;
        // SAFETY: the bridge copies the validated declaration and initializes
        // only its own native handle. The input callback is supplied per read.
        let status = unsafe { (api.create)(&metadata.description, size, max, &mut ptr) };
        Ok(Self {
            api,
            handle: Handle::new(ptr, status, api.destroy)?,
            metadata,
            frames: 0,
            encoded: 0,
        })
    }
    pub fn next(&mut self, input: &mut Input<'_>, out: &mut [u8]) -> Result<usize> {
        input.check()?;
        let mut call = Call {
            input,
            failure: None,
        };
        let access = Access {
            context: call.ptr(),
            read: read_at,
            cancel: cancelled,
        };
        let mut result = FlacResult::default();
        // SAFETY: exclusive decoder, initialized output buffer, and synchronous
        // borrowed callbacks which cannot outlive this scope.
        let status = unsafe {
            (self.api.next)(
                self.handle.ptr.as_ptr(),
                &access,
                out.as_mut_ptr(),
                out.len(),
                &mut result,
            )
        };
        call.finish()?;
        let d = &self.metadata.description;
        if result.status != status || result.error != -1 || result.encoded > input.len {
            return Err(Stop::Mismatch);
        }
        match status {
            1 if result.first == self.frames
                && result.count > 0
                && result.count <= d.max_block
                && result.frames == self.frames + u64::from(result.count)
                && result.frames <= d.frames
                && result.encoded > self.encoded
                && result.bytes <= out.len()
                && result.bytes == result.count as usize * self.metadata.format.frame_bytes() =>
            {
                self.frames = result.frames;
                self.encoded = result.encoded;
                Ok(result.bytes)
            }
            2 if result.frames == d.frames
                && self.frames == d.frames
                && result.encoded == input.len
                && self.encoded == input.len
                && result.bytes == 0
                && result.count == 0
                && result.has_md5 == i32::from(d.md5 != [0; 16])
                && result.md5_checked == result.has_md5 =>
            {
                Ok(0)
            }
            _ => Err(Stop::Mismatch),
        }
    }
}

pub(super) struct AlacDecoder<'a> {
    api: &'a Alac,
    handle: Handle,
    metadata: &'a alac::Metadata,
    cursor: alac::Cursor<'a>,
    packet: Zeroizing<Vec<u8>>,
    encoded: u64,
}
impl<'a> AlacDecoder<'a> {
    pub fn new(api: &'a Alac, metadata: &'a alac::Metadata) -> Result<Self> {
        let mut ptr = null_mut();
        let mut result = AlacResult::default();
        // SAFETY: C copies configuration and counts before returning.
        let status = unsafe { (api.create)(&metadata.description, &mut ptr, &mut result) };
        let handle = Handle::new(ptr, status, api.destroy)?;
        if result.status != 0 || result.error != 0 {
            return Err(Invalid);
        }
        Ok(Self {
            api,
            handle,
            metadata,
            cursor: alac::Cursor::new(metadata),
            packet: Zeroizing::new(Vec::new()),
            encoded: 0,
        })
    }
    pub fn next(&mut self, input: &mut Input<'_>, out: &mut [u8]) -> Result<usize> {
        let packet = self.cursor.next(input)?;
        if let Some(item) = &packet {
            self.packet.resize(item.bytes as usize, 0);
            input.read(item.offset, &mut self.packet)?;
        }
        let mut call = Call {
            input,
            failure: None,
        };
        let control = Control {
            context: call.ptr(),
            cancel: cancelled,
        };
        let mut result = AlacResult::default();
        let ptr = self.handle.ptr.as_ptr();
        // SAFETY: C borrows in/out slices of the stated lengths only for this
        // serialized call. A failed frame never enters the output pipeline.
        let status = unsafe {
            if let Some(p) = &packet {
                (self.api.decode)(
                    ptr,
                    &control,
                    p.index,
                    p.first,
                    self.packet.as_ptr(),
                    self.packet.len(),
                    p.frames,
                    out.as_mut_ptr(),
                    out.len(),
                    &mut result,
                )
            } else {
                (self.api.finish)(ptr, &control, &mut result)
            }
        };
        call.finish()?;
        if result.status != status || result.error != 0 {
            return Err(Stop::Mismatch);
        }
        let meta = self.metadata;
        match packet {
            Some(p)
                if status == 1
                    && result.packet == p.index
                    && result.first == p.first
                    && result.count == p.frames
                    && result.frames == p.first + u64::from(p.frames)
                    && result.packets == p.index + 1
                    && result.bytes <= out.len()
                    && result.bytes == p.frames as usize * meta.format.frame_bytes() =>
            {
                self.encoded += u64::from(p.bytes);
                Ok(result.bytes)
            }
            None if status == 2
                && result.frames == meta.description.frames
                && result.packets == meta.description.packets
                && result.bytes == 0
                && result.count == 0
                && self.encoded == meta.encoded =>
            {
                Ok(0)
            }
            _ => Err(Stop::Mismatch),
        }
    }
}
