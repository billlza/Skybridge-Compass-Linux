//! Blocking ABI for the managed client. Calls run on workers. The owner is
//! a .NET SafeHandle and stream numbers are scoped to that owner, never pointers.
use crate::{UsbLink, UsbStream, invalid};
use serde::Deserialize;
use std::{
    collections::HashMap,
    io,
    panic::{AssertUnwindSafe, catch_unwind},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf},
    runtime::{Builder, Runtime},
    sync::{Mutex as AsyncMutex, OnceCell, watch},
};

const CAPACITY: usize = 1_048_576;

struct Channel {
    reader: AsyncMutex<ReadHalf<UsbStream>>,
    writer: AsyncMutex<WriteHalf<UsbStream>>,
    closed: watch::Sender<bool>,
}

struct Host {
    stopped: watch::Sender<bool>,
    link: OnceCell<UsbLink>,
    streams: Mutex<HashMap<u64, Arc<Channel>>>,
    next: AtomicU64,
    runtime: Runtime,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Selection {
    location: String,
    vendor: u16,
    product: u16,
    android: bool,
}

impl Host {
    fn start() -> io::Result<Self> {
        Ok(Self {
            runtime: Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()?,
            stopped: watch::channel(false).0,
            link: OnceCell::new(),
            streams: Mutex::default(),
            next: AtomicU64::new(1),
        })
    }
    fn table(&self) -> io::Result<std::sync::MutexGuard<'_, HashMap<u64, Arc<Channel>>>> {
        self.streams
            .lock()
            .map_err(|_| io::Error::other("USB stream table unavailable"))
    }

    async fn execute(
        &self,
        op: u32,
        id: u64,
        input: &[u8],
        output: &mut [u8],
    ) -> io::Result<usize> {
        if op == 1 {
            let s: Selection =
                serde_json::from_slice(input).map_err(|_| invalid("malformed USB selection"))?;
            let link = UsbLink::attach(&s.location, s.vendor, s.product, s.android).await?;
            let result = if s.android {
                b"null".to_vec()
            } else {
                serde_json::to_vec(&link.inspect_apple().await?).map_err(io::Error::other)?
            };
            self.link
                .set(link)
                .map_err(|_| invalid("USB attachment was already selected"))?;
            return copy(&result, output);
        }
        let link = self
            .link
            .get()
            .ok_or_else(|| invalid("missing USB attachment"))?;
        match op {
            2 => copy(
                &link.exchange(input, Duration::from_secs(id)).await?,
                output,
            ),
            3 => copy(
                link.endpoint_digest(
                    std::str::from_utf8(input).map_err(|_| invalid("USB identity is not UTF-8"))?,
                )
                .as_bytes(),
                output,
            ),
            4 | 5 => {
                if output.len() < 8 {
                    return Err(invalid("stream ID buffer too small"));
                }
                let stream = if op == 4 {
                    link.control().await?
                } else {
                    link.file(u16::try_from(id).map_err(|_| invalid("invalid USB port"))?)
                        .await?
                };
                let (reader, writer) = tokio::io::split(stream);
                let mut streams = self.table()?;
                if streams.len() >= 8 {
                    return Err(io::Error::other("USB stream capacity reached"));
                }
                let number = self
                    .next
                    .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1))
                    .map_err(|_| invalid("USB stream IDs exhausted"))?;
                streams.insert(
                    number,
                    Arc::new(Channel {
                        reader: AsyncMutex::new(reader),
                        writer: AsyncMutex::new(writer),
                        closed: watch::channel(false).0,
                    }),
                );
                copy(&number.to_le_bytes(), output)
            }
            6 | 7 => {
                let channel = self
                    .table()?
                    .get(&id)
                    .cloned()
                    .ok_or_else(|| io::Error::from(io::ErrorKind::NotConnected))?;
                let mut closed = channel.closed.subscribe();
                if *closed.borrow() {
                    return Err(io::ErrorKind::Interrupted.into());
                }
                tokio::select! {
                    biased;
                    _=closed.changed()=>Err(io::ErrorKind::Interrupted.into()),
                    result=async{
                        if op==6 {
                            let mut reader=channel.reader.lock().await;
                            reader.read(output).await
                        }else{
                            let mut writer=channel.writer.lock().await;
                            writer.write_all(input).await?;
                            writer.flush().await?;
                            Ok(input.len())
                        }
                    }=>result
                }
            }
            _ => Err(invalid("unknown USB operation")),
        }
    }
}

fn copy(input: &[u8], output: &mut [u8]) -> io::Result<usize> {
    let buffer = output
        .get_mut(..input.len())
        .ok_or_else(|| invalid("short USB output buffer"))?;
    buffer.copy_from_slice(input);
    Ok(input.len())
}

#[unsafe(no_mangle)]
extern "C" fn sb_usb_start() -> *mut Host {
    match catch_unwind(Host::start) {
        Ok(Ok(host)) => Box::into_raw(Box::new(host)),
        _ => std::ptr::null_mut(),
    }
}

// SAFETY contract: SafeHandle retains a live Host for the call. The marshaler
// supplies nonoverlapping pinned slices with the specified lengths and an
// independent 1024-byte error buffer. No borrowed memory survives this call.
#[unsafe(no_mangle)]
unsafe extern "C" fn sb_usb_call(
    host: *const Host,
    op: u32,
    id: u64,
    input: *const u8,
    input_len: u32,
    output: *mut u8,
    output_len: u32,
    error: *mut u8,
) -> i32 {
    let (n, m) = (input_len as usize, output_len as usize);
    if host.is_null()
        || input.is_null()
        || output.is_null()
        || error.is_null()
        || n > CAPACITY
        || m > CAPACITY
    {
        return -1;
    }
    // SAFETY: validated lengths and the SafeHandle / pinned buffer contract above.
    let (host, request, response, detail) = unsafe {
        (
            &*host,
            std::slice::from_raw_parts(input, n),
            std::slice::from_raw_parts_mut(output, m),
            std::slice::from_raw_parts_mut(error, 1024),
        )
    };
    let result = catch_unwind(AssertUnwindSafe(|| {
        host.runtime.block_on(async {
            let mut cancelled = host.stopped.subscribe();
            if *cancelled.borrow() {
                return Err(io::ErrorKind::Interrupted.into());
            }
            tokio::select! {
                biased;
                _=cancelled.changed()=>Err(io::ErrorKind::Interrupted.into()),
                result=host.execute(op,id,request,response)=>result,
            }
        })
    }));
    let message = match result {
        Ok(Ok(count)) => return count as i32,
        Ok(Err(failure)) => failure.to_string(),
        Err(_) => "USB worker terminated unexpectedly".into(),
    };
    let length = message.len().min(1023);
    detail[..length].copy_from_slice(&message.as_bytes()[..length]);
    detail[length] = 0;
    -1
}

#[unsafe(no_mangle)]
unsafe extern "C" fn sb_usb_close(host: *const Host, id: u64) -> i32 {
    if host.is_null() {
        return -1;
    }
    // SAFETY: the caller holds its SafeHandle reference until this function returns.
    let host = unsafe { &*host };
    match catch_unwind(AssertUnwindSafe(|| {
        if id == 0 {
            host.stopped.send_replace(true);
        } else if let Some(stream) = host.table()?.remove(&id) {
            stream.closed.send_replace(true);
        }
        Ok::<(), io::Error>(())
    })) {
        Ok(Ok(())) => 0,
        _ => -1,
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn sb_usb_release(host: *mut Host) -> i32 {
    if host.is_null() {
        return -1;
    }
    // SAFETY: called once by SafeHandle.ReleaseHandle after the final active call.
    match catch_unwind(AssertUnwindSafe(|| drop(unsafe { Box::from_raw(host) }))) {
        Ok(()) => 0,
        Err(_) => -1,
    }
}
