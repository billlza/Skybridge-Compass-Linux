//! RFB 3.3/3.7/3.8. Request only encodings handled below. Clipboard and file
//! extensions are deliberately unavailable; interaction is keyboard and pointer.
use super::{Display, Frame, Input, Request, Worker, denied, dimensions, invalid};
use crate::metrics::Meter;
use des::{
    Des,
    cipher::{BlockCipherEncrypt, KeyInit},
};
use std::{
    io,
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpStream,
    time::timeout,
};
use zeroize::Zeroize;

const RAW: i32 = 0;
const COPY_RECT: i32 = 1;
const DESKTOP_SIZE: i32 = -223;
const LAST_RECT: i32 = -224;
const COMMAND_TIMEOUT: Duration = Duration::from_secs(5);
struct Buffer {
    width: usize,
    height: usize,
    pixels: Vec<u8>,
    valid: bool,
    update_bytes: usize,
    meter: Meter,
}
impl Buffer {
    fn new(w: u16, h: u16) -> io::Result<Self> {
        let (width, height) = (usize::from(w), usize::from(h));
        let mut pixels = vec![0; dimensions(width, height)?];
        for alpha in pixels.iter_mut().skip(3).step_by(4) {
            *alpha = 255;
        }
        Ok(Self {
            width,
            height,
            pixels,
            valid: false,
            update_bytes: 0,
            meter: Meter::default(),
        })
    }
    fn bounds(&self, x: usize, y: usize, w: usize, h: usize) -> io::Result<()> {
        if w == 0 || h == 0 || x + w > self.width || y + h > self.height {
            return Err(invalid("VNC rectangle lies outside the frame"));
        }
        Ok(())
    }
    fn frame(&mut self) -> Frame {
        Frame {
            width: self.width as u32,
            height: self.height as u32,
            stats: self
                .meter
                .picture(Instant::now(), self.update_bytes, Duration::ZERO),
            bgra: self.pixels.clone(),
        }
    }
}
async fn discard(reader: &mut (impl AsyncRead + Unpin), size: u32) -> io::Result<()> {
    if size > 1024 * 1024 {
        return Err(invalid("VNC text exceeds the size limit"));
    }
    let copied = tokio::io::copy(&mut reader.take(size.into()), &mut tokio::io::sink()).await?;
    if copied != u64::from(size) {
        return Err(invalid("Truncated VNC text"));
    }
    Ok(())
}
async fn authenticate(stream: &mut TcpStream, password: &mut String) -> io::Result<()> {
    let mut version = [0; 12];
    stream.read_exact(&mut version).await?;
    let minor = match &version {
        b"RFB 003.003\n" => 3,
        b"RFB 003.007\n" => 7,
        b"RFB 003.008\n" => 8,
        _ => return Err(invalid("Unsupported VNC protocol version")),
    };
    stream.write_all(&version).await?;
    let required = if password.is_empty() { 1u8 } else { 2 };
    if minor == 3 {
        if stream.read_u32().await? != u32::from(required) {
            return Err(denied(
                "VNC authentication type does not match the selection",
            ));
        }
    } else {
        let size = stream.read_u8().await?;
        let mut offered = vec![0; usize::from(size)];
        stream.read_exact(&mut offered).await?;
        if !offered.contains(&required) {
            return Err(denied(
                "The VNC server did not offer the selected authentication type",
            ));
        }
        stream.write_u8(required).await?;
    }
    if required == 2 {
        let mut challenge = [0u8; 16];
        stream.read_exact(&mut challenge).await?;
        let mut key = [0u8; 8];
        for (target, source) in key.iter_mut().zip(password.bytes()) {
            *target = source.reverse_bits();
        }
        password.zeroize();
        let cipher = Des::new((&key).into());
        key.zeroize();
        for part in challenge.as_chunks_mut::<8>().0 {
            cipher.encrypt_block(part.into());
        }
        stream.write_all(&challenge).await?;
        challenge.zeroize();
    }
    if (minor == 8 || required == 2) && stream.read_u32().await? != 0 {
        return Err(denied("VNC authentication failed"));
    }
    Ok(())
}

async fn initialize(request: &mut Request) -> io::Result<(TcpStream, Buffer)> {
    let mut stream = request.dial().await?;
    authenticate(&mut stream, &mut request.password).await?;
    stream.write_u8(1).await?; // shared desktop
    let mut frame = Buffer::new(stream.read_u16().await?, stream.read_u16().await?)?;
    let mut format = [0; 16];
    stream.read_exact(&mut format).await?;
    let size = stream.read_u32().await?;
    discard(&mut stream, size).await?;
    // 32-bit little-endian BGRX, 24-bit true color.
    stream
        .write_all(&[
            0, 0, 0, 0, 32, 24, 0, 1, 0, 255, 0, 255, 0, 255, 16, 8, 0, 0, 0, 0,
        ])
        .await?;
    stream.write_all(&[2, 0, 0, 4]).await?;
    for encoding in [COPY_RECT, RAW, DESKTOP_SIZE, LAST_RECT] {
        stream.write_i32(encoding).await?;
    }
    request_update(&mut stream, &frame, false).await?;
    timeout(Duration::from_secs(15), async {
        loop {
            if receive(&mut stream, &mut frame).await? {
                if frame.valid && frame.update_bytes != 0 {
                    return Ok::<_, io::Error>(());
                }
                request_update(&mut stream, &frame, false).await?;
            }
        }
    })
    .await??;
    Ok((stream, frame))
}

async fn request_update(
    out: &mut (impl AsyncWrite + Unpin),
    frame: &Buffer,
    incremental: bool,
) -> io::Result<()> {
    let [wh, wl] = (frame.width as u16).to_be_bytes();
    let [hh, hl] = (frame.height as u16).to_be_bytes();
    out.write_all(&[3, u8::from(incremental), 0, 0, 0, 0, wh, wl, hh, hl])
        .await
}

/// A server message is consumed atomically with respect to the input loop.
async fn receive(reader: &mut (impl AsyncRead + Unpin), frame: &mut Buffer) -> io::Result<bool> {
    match reader.read_u8().await? {
        0 => {}
        2 => return Ok(false), // bell
        3 => {
            let mut padding = [0; 3];
            reader.read_exact(&mut padding).await?;
            let size = reader.read_u32().await?;
            discard(reader, size).await?;
            return Ok(false);
        }
        _ => return Err(invalid("Unsupported VNC server message")),
    }
    reader.read_u8().await?;
    let count = reader.read_u16().await?;
    let mut budget = 64 * 1024 * 1024usize;
    frame.update_bytes = 0;
    for index in 0..count {
        if index >= 4096 {
            return Err(invalid("Too many VNC rectangles"));
        }
        let x = usize::from(reader.read_u16().await?);
        let y = usize::from(reader.read_u16().await?);
        let w = reader.read_u16().await?;
        let h = reader.read_u16().await?;
        let encoding = reader.read_i32().await?;
        if encoding == LAST_RECT {
            break;
        }
        if encoding == DESKTOP_SIZE {
            if x != 0 || y != 0 || index + 1 != count {
                return Err(invalid("Invalid VNC desktop resize"));
            }
            *frame = Buffer::new(w, h)?;
            return Ok(true);
        }
        let (w, h) = (usize::from(w), usize::from(h));
        frame.bounds(x, y, w, h)?;
        budget = budget
            .checked_sub(w * h * 4)
            .ok_or_else(|| invalid("Oversized VNC update"))?;
        match encoding {
            RAW => {
                for row in y..y + h {
                    let pos = (row * frame.width + x) * 4;
                    let dest = &mut frame.pixels[pos..pos + w * 4];
                    reader.read_exact(dest).await?;
                    for value in dest.iter_mut().skip(3).step_by(4) {
                        *value = 255;
                    }
                }
                frame.update_bytes += w * h * 4;
                frame.valid = true;
            }
            COPY_RECT if frame.valid => {
                let sx = usize::from(reader.read_u16().await?);
                let sy = usize::from(reader.read_u16().await?);
                frame.bounds(sx, sy, w, h)?;
                // Only the two source coordinates were sent, not an entire bitmap.
                frame.update_bytes += 4;
                for i in 0..h {
                    let row = if sy < y { h - 1 - i } else { i };
                    let start = ((sy + row) * frame.width + sx) * 4;
                    let dst = ((y + row) * frame.width + x) * 4;
                    frame.pixels.copy_within(start..start + w * 4, dst);
                }
            }
            _ => return Err(invalid("The VNC server sent an unrequested encoding")),
        }
    }
    Ok(true)
}

async fn send(
    out: &mut (impl AsyncWrite + Unpin),
    input: Input,
    width: usize,
    height: usize,
) -> io::Result<()> {
    match input {
        Input::Key { down, keysym } => {
            let [a, b, c, d] = keysym.to_be_bytes();
            out.write_all(&[4, u8::from(down), 0, 0, a, b, c, d]).await
        }
        Input::Pointer { x, y, mask } if usize::from(x) < width && usize::from(y) < height => {
            let [xh, xl] = x.to_be_bytes();
            let [yh, yl] = y.to_be_bytes();
            out.write_all(&[5, mask, xh, xl, yh, yl]).await
        }
        _ => Err(invalid("Unsupported input or stale VNC frame size")),
    }
}
pub(super) async fn run(mut request: Request, mut worker: Worker) -> io::Result<()> {
    let (stream, mut frame) = tokio::select! {
        biased;
        _=worker.cancel.changed()=>return Ok(()),
        result=timeout(Duration::from_secs(30),initialize(&mut request))=>result??,
    };
    let (mut reader, mut writer) = stream.into_split();
    worker.active();
    worker.show(Display::Picture(frame.frame()))?;
    timeout(COMMAND_TIMEOUT, request_update(&mut writer, &frame, true)).await??;
    loop {
        let (width, height) = (frame.width, frame.height);
        let updated = {
            let message = receive(&mut reader, &mut frame);
            tokio::pin!(message);
            loop {
                tokio::select! {
                    _=worker.cancel.changed()=>return Ok(()),
                    event=worker.input.recv()=>{
                        let Some(event)=event else{return Ok(())};
                        timeout(COMMAND_TIMEOUT,send(&mut writer,event,width,height)).await??;
                    }
                    received=&mut message=>break received?,
                }
            }
        };
        if updated {
            if frame.valid && frame.update_bytes != 0 {
                worker.show(Display::Picture(frame.frame()))?;
            }
            timeout(
                COMMAND_TIMEOUT,
                request_update(&mut writer, &frame, frame.valid),
            )
            .await??;
        }
    }
}
