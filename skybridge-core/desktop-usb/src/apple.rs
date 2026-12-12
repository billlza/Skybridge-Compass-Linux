//! usbmuxd's plist protocol. Only a USB attachment can resolve an Apple cable.
//! Network twins and local TCP forwarding are deliberately not candidates.
use crate::{UsbStream, invalid};
use plist::{Dictionary, Value};
use std::{collections::HashSet, io, time::Duration};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

const MAX_BYTES: usize = 1_048_576;

#[derive(Clone, PartialEq, Eq)]
struct Device {
    id: u32,
    product: u32,
    udid: String,
}

fn number(value: Option<&Value>) -> io::Result<u32> {
    value
        .and_then(Value::as_unsigned_integer)
        .and_then(|v| u32::try_from(v).ok())
        .ok_or_else(|| invalid("invalid multiplexer number"))
}

fn devices(response: &Dictionary) -> io::Result<Vec<Device>> {
    let rows = response
        .get("DeviceList")
        .and_then(Value::as_array)
        .filter(|rows| rows.len() <= 256)
        .ok_or_else(|| invalid("invalid USB device list"))?;
    let mut ids = HashSet::new();
    let mut serials = HashSet::new();
    let mut found = Vec::new();
    for row in rows {
        let row = row
            .as_dictionary()
            .ok_or_else(|| invalid("invalid device entry"))?;
        let props = row
            .get("Properties")
            .and_then(Value::as_dictionary)
            .ok_or_else(|| invalid("missing USB device properties"))?;
        match props.get("ConnectionType").and_then(Value::as_string) {
            Some("Network") => continue,
            Some("USB") => {}
            _ => return Err(invalid("unknown USB connection type")),
        }
        let id = number(props.get("DeviceID"))?;
        let product = number(props.get("ProductID"))?;
        let udid = props
            .get("SerialNumber")
            .and_then(Value::as_string)
            .filter(|v| {
                (24..=64).contains(&v.len())
                    && v.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-')
            })
            .ok_or_else(|| invalid("invalid Apple serial format"))?;
        if id == 0
            || number(row.get("DeviceID"))? != id
            || !ids.insert(id)
            || !serials.insert(normalize(udid))
        {
            return Err(invalid("ambiguous or inconsistent USB device entry"));
        }
        found.push(Device {
            id,
            product,
            udid: udid.into(),
        });
    }
    Ok(found)
}

fn normalize(serial: &str) -> String {
    serial.replace('-', "").to_ascii_lowercase()
}

async fn daemon() -> io::Result<UsbStream> {
    #[cfg(unix)]
    let stream = tokio::net::UnixStream::connect("/var/run/usbmuxd").await?;
    #[cfg(windows)]
    let stream = tokio::net::TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, 27015)).await?;
    Ok(Box::new(stream))
}

fn request(name: &str) -> Dictionary {
    let mut message = Dictionary::new();
    message.insert("MessageType".into(), name.into());
    message.insert("ClientVersionString".into(), "SkyBridge".into());
    message.insert("ProgName".into(), "SkyBridge".into());
    message.insert("kLibUSBMuxVersion".into(), 3u32.into());
    message
}

async fn exchange<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    request: Dictionary,
    tag: u32,
) -> io::Result<Dictionary> {
    let mut payload = Vec::new();
    Value::Dictionary(request)
        .to_writer_xml(&mut payload)
        .map_err(|_| invalid("USB request encoding"))?;
    if payload.is_empty() || payload.len() > MAX_BYTES - 16 {
        return Err(invalid("USB request length"));
    }
    let mut frame = Vec::with_capacity(16 + payload.len());
    for word in [(payload.len() + 16) as u32, 1, 8, tag] {
        frame.extend_from_slice(&word.to_le_bytes());
    }
    frame.extend_from_slice(&payload);
    stream.write_all(&frame).await?;
    stream.flush().await?;
    let size = stream.read_u32_le().await? as usize;
    if !(17..=MAX_BYTES).contains(&size)
        || stream.read_u32_le().await? != 1
        || stream.read_u32_le().await? != 8
        || stream.read_u32_le().await? != tag
    {
        return Err(invalid("invalid USB multiplexer header"));
    }
    let mut response = vec![0; size - 16];
    stream.read_exact(&mut response).await?;
    Value::from_reader(io::Cursor::new(response))
        .map_err(|_| invalid("invalid USB response plist"))?
        .into_dictionary()
        .ok_or_else(|| invalid("invalid USB response envelope"))
}

pub(super) struct Apple {
    selected: Device,
}

impl Apple {
    async fn list() -> io::Result<Vec<Device>> {
        let mut socket = daemon().await?;
        devices(&exchange(&mut socket, request("ListDevices"), 1).await?)
    }
    pub(super) async fn select(product: u16, serial: &str) -> io::Result<Self> {
        let serial = normalize(serial);
        if serial.is_empty() {
            return Err(invalid("Apple USB attachment has no serial number"));
        }
        let selected = Self::list()
            .await?
            .into_iter()
            .find(|d| d.product == u32::from(product) && normalize(&d.udid) == serial)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    "no matching Apple USB device in the system multiplexer",
                )
            })?;
        Ok(Self { selected })
    }
    pub(super) fn udid(&self) -> &str {
        &self.selected.udid
    }
    async fn connect(&self, port: u16) -> io::Result<Option<UsbStream>> {
        if !Self::list().await?.contains(&self.selected) {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "selected USB attachment changed",
            ));
        }
        let mut stream = daemon().await?;
        let mut message = request("Connect");
        message.insert("DeviceID".into(), self.selected.id.into());
        message.insert("PortNumber".into(), u32::from(port.to_be()).into());
        let answer = exchange(&mut stream, message, 2).await?;
        if answer.get("MessageType").and_then(Value::as_string) != Some("Result") {
            return Err(invalid("missing multiplexer result"));
        }
        match number(answer.get("Number"))? {
            0 => Ok(Some(stream)),
            3 => Ok(None),
            2 => Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "Apple USB device detached",
            )),
            _ => Err(io::Error::other("Apple USB service refused the request")),
        }
    }
    pub(super) async fn open(&self, port: u16, control: bool) -> io::Result<UsbStream> {
        let attempts = if control { 16 } else { 1 };
        for index in 0..attempts {
            if index != 0 {
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
            if let Some(connection) = self.connect(port).await? {
                return Ok(connection);
            }
        }
        Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            "open SkyBridge on the attached Apple device",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn same_serial_network_twin_never_becomes_a_cable() {
        let mut props = Dictionary::new();
        props.insert("DeviceID".into(), 1u32.into());
        props.insert("ProductID".into(), 0x1234u32.into());
        props.insert("SerialNumber".into(), "00001111-AA22222222223333".into());
        let row = |connection: &str| {
            let mut p = props.clone();
            p.insert("ConnectionType".into(), connection.into());
            let mut row = Dictionary::new();
            row.insert("DeviceID".into(), 1u32.into());
            row.insert("Properties".into(), Value::Dictionary(p));
            Value::Dictionary(row)
        };
        let mut list = Dictionary::new();
        list.insert(
            "DeviceList".into(),
            Value::Array(vec![row("Network"), row("USB")]),
        );
        assert_eq!(devices(&list).unwrap().len(), 1);
        list.insert(
            "DeviceList".into(),
            Value::Array(vec![row("USB"), row("USB")]),
        );
        assert!(devices(&list).is_err());
        list.insert("DeviceList".into(), Value::Array(vec![row("Network")]));
        assert!(devices(&list).unwrap().is_empty());
    }
    #[tokio::test]
    async fn mux_rejects_wrong_tag_and_leaves_next_frame_intact() {
        for tag in [2, 3] {
            let (mut host, mut other) = tokio::io::duplex(4096);
            let mut result = request("Result");
            result.insert("Number".into(), 0u32.into());
            let mut xml = vec![];
            Value::Dictionary(result).to_writer_xml(&mut xml).unwrap();
            for word in [16 + xml.len() as u32, 1, 8, tag] {
                other.write_u32_le(word).await.unwrap();
            }
            other.write_all(&xml).await.unwrap();
            other.write_u32(0xabc).await.unwrap();
            let decision = exchange(&mut host, request("Connect"), 2).await;
            assert_eq!(decision.is_ok(), tag == 2);
            if decision.is_ok() {
                assert_eq!(host.read_u32().await.unwrap(), 0xabc);
            }
        }
    }
}
