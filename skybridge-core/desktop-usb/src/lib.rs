//! Cable-only byte streams shared by the Windows and Linux desktop clients.
//! Selecting a USB device never grants trust. The application must verify an
//! existing protocol pin, signed KEM refresh and MAIN Finished on this link.
mod android;
mod apple;
mod epoch;
#[cfg(feature = "ffi")]
mod ffi;
mod inspection;

pub use inspection::UsbPeer;
use sha2::{Digest, Sha256};
use std::{io, time::Duration};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::timeout;

/// An owned, duplex physical or logical cable stream.
pub trait CableIo: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> CableIo for T {}
/// A stream carries the normal four-byte bootstrap/MAIN or eight-byte file framing.
pub type UsbStream = Box<dyn CableIo>;

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

enum Transport {
    Apple(apple::Apple),
    Android(android::Android),
}

/// Lifetime owner for one physical attachment.
pub struct UsbLink {
    transport: Transport,
}

fn matches_location(info: &nusb::DeviceInfo, location: &str) -> bool {
    #[cfg(target_os = "linux")]
    {
        info.sysfs_path().file_name().and_then(|v| v.to_str()) == Some(location)
    }
    #[cfg(windows)]
    {
        info.instance_id()
            .to_str()
            .is_some_and(|value| value.eq_ignore_ascii_case(location))
    }
    #[cfg(target_os = "macos")]
    {
        info.registry_entry_id().to_string() == location
    }
}

impl UsbLink {
    /// Resolve the exact current inventory row. An Android mode switch is allowed
    /// only after the user explicitly selected the phone and its paired peer.
    pub async fn attach(
        location: &str,
        vendor: u16,
        product: u16,
        android_authorized: bool,
    ) -> io::Result<Self> {
        if location.is_empty()
            || location.len() > 1024
            || location.chars().any(char::is_control)
            || vendor == 0
        {
            return Err(invalid("missing USB device location"));
        }
        let selected = timeout(Duration::from_secs(5), async {
            let mut devices = nusb::list_devices()
                .await
                .map_err(io::Error::other)?
                .filter(|dev| {
                    dev.vendor_id() == vendor
                        && dev.product_id() == product
                        && matches_location(dev, location)
                });
            let selected = devices.next().ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    "USB device changed; refresh the inventory",
                )
            })?;
            if devices.next().is_some() {
                return Err(invalid("ambiguous USB location"));
            }
            Ok(selected)
        })
        .await??;
        let transport = if vendor == 0x05ac && !android_authorized {
            let apple = timeout(Duration::from_secs(6), async {
                let serial = selected
                    .get_serial_number_string()
                    .await
                    .map_err(io::Error::other)?
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| invalid("Apple USB serial unavailable"))?;
                apple::Apple::select(product, &serial).await
            })
            .await??;
            Transport::Apple(apple)
        } else if vendor != 0x05ac && android_authorized {
            Transport::Android(
                timeout(Duration::from_secs(48), android::Android::select(selected)).await??,
            )
        } else {
            return Err(invalid("USB selection and device kind differ"));
        };
        Ok(Self { transport })
    }

    /// Authenticated Apple advertisement. No pairing, mirroring or permission
    /// changes are made by this operation. Android is identified by the selected
    /// stored authority and signed MAIN bootstrap on the physical generation.
    pub async fn inspect_apple(&self) -> io::Result<UsbPeer> {
        if !matches!(self.transport, Transport::Apple(_)) {
            return Err(invalid("not an Apple attachment"));
        }
        let request = inspection::Request::new()?;
        let response = self
            .exchange(&request.encode()?, Duration::from_secs(6))
            .await?;
        request.verify(&response)
    }

    /// Mac's existing endpoint binding inside the signed local-area bootstrap.
    pub fn endpoint_digest(&self, peer: &str) -> String {
        let material = match &self.transport {
            Transport::Apple(apple) => format!("SkyBridge-USB|{}|9527|{peer}", apple.udid()),
            Transport::Android(android) => {
                format!("SkyBridge-Android-USB|{}|MAIN|{peer}", android.nonce)
            }
        };
        hex::encode(Sha256::digest(material.as_bytes()))
    }

    /// Opens one fresh, cable-only carrier to the application control service.
    pub async fn control(&self) -> io::Result<UsbStream> {
        self.open(9527, true).await
    }

    /// Only a usbmux device can receive the ordinary advertised file port.
    /// Android AOA currently accepts inbound MAIN streams only. Its outbound
    /// audio-file capability is a separate protocol direction and purpose.
    pub fn has_file_ports(&self) -> bool {
        matches!(self.transport, Transport::Apple(_))
    }

    /// Opens a separate file channel. The caller obtains this port from the
    /// encrypted identity exchange, never a hardware descriptor or IP route.
    pub async fn file(&self, port: u16) -> io::Result<UsbStream> {
        if !self.has_file_ports() {
            return Err(invalid(
                "This USB endpoint does not accept ordinary file streams",
            ));
        }
        if port == 0 {
            return Err(invalid("file port cannot be zero"));
        }
        self.open(port, false).await
    }

    async fn open(&self, port: u16, control: bool) -> io::Result<UsbStream> {
        timeout(Duration::from_secs(5), async {
            match &self.transport {
                Transport::Apple(apple) => apple.open(port, control).await,
                Transport::Android(android) => android.stream().await,
            }
        })
        .await?
    }

    /// Bootstrap operations have one finite budget spanning open, write, response
    /// and Android's mandatory logical FIN. No local relay or network fallback.
    pub async fn exchange(&self, request: &[u8], deadline: Duration) -> io::Result<Vec<u8>> {
        if request.is_empty()
            || request.len() > 65536
            || deadline.is_zero()
            || deadline > Duration::from_secs(180)
        {
            return Err(invalid("invalid USB bootstrap request or deadline"));
        }
        timeout(deadline, async {
            let mut channel = self.control().await?;
            timeout(Duration::from_secs(5), async {
                channel.write_u32(request.len() as u32).await?;
                channel.write_all(request).await?;
                channel.flush().await
            })
            .await??;
            let size = channel.read_u32().await? as usize;
            if !(1..=65536).contains(&size) {
                return Err(invalid("invalid USB bootstrap response length"));
            }
            let mut response = vec![0; size];
            channel.read_exact(&mut response).await?;
            if matches!(self.transport, Transport::Android(_)) {
                timeout(Duration::from_secs(5), async {
                    channel.shutdown().await?;
                    if channel.read(&mut [0]).await? != 0 {
                        return Err(invalid("trailing USB bootstrap bytes"));
                    }
                    Ok::<(), io::Error>(())
                })
                .await??;
            }
            Ok(response)
        })
        .await?
    }
}
