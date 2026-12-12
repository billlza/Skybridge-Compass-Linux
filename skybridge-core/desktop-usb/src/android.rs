use crate::{UsbStream, epoch, invalid};
use nusb::descriptors::TransferType;
use nusb::{
    DeviceInfo,
    transfer::{Bulk, ControlIn, ControlOut, ControlType, In, Out, Recipient},
};
use std::{future::poll_fn, io, task::Poll, time::Duration};
use tokio::{
    io::DuplexStream,
    sync::{mpsc, oneshot, watch},
    task::JoinSet,
    time::{sleep, timeout},
};
use tokio_util::compat::{FuturesAsyncReadCompatExt, TokioAsyncReadCompatExt};

fn accessory(info: &DeviceInfo) -> bool {
    info.vendor_id() == 0x18d1 && matches!(info.product_id(), 0x2d00 | 0x2d01)
}

// Query and switch only the phone explicitly chosen in the foreground.
// Do not detach an OS driver, change permissions or enable Android debugging.
async fn prepare(info: &DeviceInfo, nonce: &str) -> io::Result<()> {
    let device = info.open().await.map_err(io::Error::other)?;
    // WinUSB requires an opened interface, including for device-recipient requests.
    #[cfg(windows)]
    let device = {
        let interface = info
            .interfaces()
            .find(|i| i.class() == 0xff)
            .or_else(|| info.interfaces().next())
            .ok_or_else(|| invalid("Android USB device has no accessible interface"))?;
        device
            .claim_interface(interface.interface_number())
            .await
            .map_err(io::Error::other)?
    };
    let deadline = Duration::from_secs(2);
    let response = device
        .control_in(
            ControlIn {
                control_type: ControlType::Vendor,
                recipient: Recipient::Device,
                request: 51,
                value: 0,
                index: 0,
                length: 2,
            },
            deadline,
        )
        .await
        .map_err(io::Error::other)?;
    if !matches!(&response[..], [1 | 2, 0]) {
        return Err(invalid("Android accessory mode unavailable"));
    }
    let uri = format!("skybridge-usb://attachment/{nonce}");
    for (n, name) in [
        "SkyBridge",
        "SkyBridge USB Link",
        "SkyBridge USB connection",
        "2",
        &uri,
        nonce,
    ]
    .iter()
    .enumerate()
    {
        let mut value = name.as_bytes().to_vec();
        value.push(0);
        device
            .control_out(
                ControlOut {
                    control_type: ControlType::Vendor,
                    recipient: Recipient::Device,
                    request: 52,
                    value: 0,
                    index: n as u16,
                    data: &value,
                },
                deadline,
            )
            .await
            .map_err(io::Error::other)?;
    }
    device
        .control_out(
            ControlOut {
                control_type: ControlType::Vendor,
                recipient: Recipient::Device,
                request: 53,
                value: 0,
                index: 0,
                data: &[],
            },
            deadline,
        )
        .await
        .map_err(io::Error::other)
}

async fn reenumerate(original: &DeviceInfo, nonce: &str) -> io::Result<DeviceInfo> {
    loop {
        sleep(Duration::from_millis(150)).await;
        let mut devices = nusb::list_devices()
            .await
            .map_err(io::Error::other)?
            .filter(|info| {
                accessory(info)
                    && original.bus_id() == info.bus_id()
                    && original.port_chain() == info.port_chain()
            });
        if let Some(info) = devices.next() {
            if devices.next().is_some()
                || (original.id() == info.id()
                    && original.device_address() == info.device_address())
            {
                return Err(invalid("ambiguous Android reattachment"));
            }
            if let Some(serial) = info.serial_number()
                && !serial.eq_ignore_ascii_case(nonce)
            {
                return Err(invalid("Android accessory attachment changed"));
            }
            return Ok(info);
        }
    }
}

pub(super) struct Android {
    pub nonce: String,
    open: mpsc::Sender<oneshot::Sender<UsbStream>>,
    failure: watch::Receiver<Option<String>>,
    _owners: JoinSet<()>,
}

impl Android {
    pub(super) async fn select(info: DeviceInfo) -> io::Result<Self> {
        if info.port_chain().is_empty() {
            return Err(invalid("unknown Android USB port"));
        }
        let nonce = uuid::Uuid::new_v4().to_string();
        let info = if accessory(&info) {
            info
        } else {
            timeout(Duration::from_secs(18), prepare(&info, &nonce)).await??;
            timeout(Duration::from_secs(10), reenumerate(&info, &nonce)).await??
        };
        let device = info.open().await.map_err(io::Error::other)?;
        let config = device.active_configuration().map_err(io::Error::other)?;
        let mut interfaces = config.interface_alt_settings().filter(|a| {
            a.alternate_setting() == 0
                && a.class() == 0xff
                && a.subclass() == 0xff
                && a.protocol() == 0
        });
        let interface = interfaces
            .next()
            .ok_or_else(|| invalid("missing Android accessory data interface"))?;
        if interfaces.next().is_some() {
            return Err(invalid("ambiguous Android accessory interface"));
        }
        let mut input = None;
        let mut output = None;
        for ep in interface.endpoints() {
            if ep.transfer_type() != TransferType::Bulk {
                continue;
            }
            let slot = if ep.address() & 0x80 != 0 {
                &mut input
            } else {
                &mut output
            };
            if slot.replace(ep.address()).is_some() {
                return Err(invalid("ambiguous Android bulk endpoints"));
            }
        }
        let interface = device
            .claim_interface(interface.interface_number())
            .await
            .map_err(io::Error::other)?;
        let reader = interface
            .endpoint::<Bulk, In>(input.ok_or_else(|| invalid("missing accessory input"))?)
            .map_err(io::Error::other)?
            .reader(16384)
            .with_num_transfers(2);
        let writer = interface
            .endpoint::<Bulk, Out>(output.ok_or_else(|| invalid("missing accessory output"))?)
            .map_err(io::Error::other)?
            .writer(16384)
            .with_num_transfers(1)
            .with_write_timeout(Duration::from_secs(5));
        Self::start(nonce, reader, writer).await
    }

    pub(super) async fn start<R, W>(nonce: String, reader: R, writer: W) -> io::Result<Self>
    where
        R: tokio::io::AsyncRead + Unpin + Send + 'static,
        W: tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        let (host, bytes) = tokio::io::duplex(32768);
        let (notify, ready) = oneshot::channel();
        let (open, requests) = mpsc::channel(8);
        let (fail, failure) = watch::channel(None);
        let mut workers = JoinSet::new();
        workers.spawn(async move {
            let result = tokio::select! {
                result=epoch::run(reader,writer,bytes,notify)=>result,
                result=multiplex(host,requests)=>result,
            };
            fail.send_replace(Some(match result {
                Ok(()) => "Android USB transport closed".into(),
                Err(error) => error.to_string(),
            }));
        });
        timeout(Duration::from_secs(16), ready)
            .await?
            .map_err(|_| {
                io::Error::other(
                    failure
                        .borrow()
                        .clone()
                        .unwrap_or_else(|| "Android USB epoch negotiation ended".into()),
                )
            })?;
        Ok(Self {
            nonce,
            open,
            failure,
            _owners: workers,
        })
    }

    pub(super) async fn stream(&self) -> io::Result<UsbStream> {
        let (tx, rx) = oneshot::channel();
        self.open
            .try_send(tx)
            .map_err(|_| io::Error::other("Android USB stream capacity or owner unavailable"))?;
        rx.await.map_err(|_| {
            io::Error::other(
                self.failure
                    .borrow()
                    .clone()
                    .unwrap_or_else(|| "USB stream was not opened".into()),
            )
        })
    }
}

async fn multiplex(
    bytes: DuplexStream,
    mut requests: mpsc::Receiver<oneshot::Sender<UsbStream>>,
) -> io::Result<()> {
    let mut config = yamux::Config::default();
    config
        .set_max_num_streams(8)
        .set_max_connection_receive_window(Some(8 * yamux::DEFAULT_CREDIT as usize))
        .set_split_send_size(16384 - 12)
        .set_read_after_close(false);
    let mut mux = yamux::Connection::new(bytes.compat(), config, yamux::Mode::Client);
    let mut pending = None;
    poll_fn(move |cx| {
        // Poll the connection whenever a logical stream wants I/O. The host is
        // the only opener on this route. An inbound SYN has no granted purpose.
        match mux.poll_next_inbound(cx) {
            Poll::Ready(None) => return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into())),
            Poll::Ready(Some(Err(err))) => {
                return Poll::Ready(Err(io::Error::other(err.to_string())));
            }
            Poll::Ready(Some(Ok(_))) => {
                return Poll::Ready(Err(invalid("unsolicited USB logical stream")));
            }
            Poll::Pending => {}
        }
        if pending.is_none() {
            match requests.poll_recv(cx) {
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Ready(Some(sender)) => pending = Some(sender),
                Poll::Pending => return Poll::Pending,
            }
        }
        if let Some(sender) = pending.take()
            && !sender.is_closed()
        {
            match mux.poll_new_outbound(cx) {
                Poll::Pending => {
                    pending = Some(sender);
                    return Poll::Pending;
                }
                Poll::Ready(Err(err)) => {
                    return Poll::Ready(Err(io::Error::other(err.to_string())));
                }
                Poll::Ready(Ok(stream)) => {
                    if let Err(abandoned) = sender.send(Box::new(stream.compat())) {
                        drop(abandoned);
                    }
                }
            }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    })
    .await
}
