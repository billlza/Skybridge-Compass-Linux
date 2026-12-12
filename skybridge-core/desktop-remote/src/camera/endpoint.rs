use crate::{Request, denied, invalid};
use std::{
    io,
    net::{IpAddr, Ipv6Addr, SocketAddr},
};
use url::Url;

#[derive(Clone)]
pub(crate) struct Endpoint {
    pub uri: Url,
    pub address: SocketAddr,
    pub secure: bool,
}

fn valid_text(value: &str) -> bool {
    let bytes = value.as_bytes();
    bytes.len() <= 2048
        && bytes
            .iter()
            .all(|&b| (33..=126).contains(&b) && b != b'\\' && b != b'#')
        && bytes.iter().enumerate().all(|(i, &b)| {
            b != b'%'
                || bytes
                    .get(i + 1..i + 3)
                    .and_then(|s| std::str::from_utf8(s).ok())
                    .and_then(|hex| u8::from_str_radix(hex, 16).ok())
                    .is_some_and(|v| v >= 32 && v != 127)
        })
}
fn port(value: &str) -> io::Result<u16> {
    if !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(invalid("Invalid camera port"));
    }
    value
        .parse()
        .ok()
        .filter(|&v| v != 0)
        .ok_or_else(|| invalid("Invalid camera port"))
}
impl Endpoint {
    pub(crate) fn parse(input: &Request) -> io::Result<Self> {
        let endpoint = Self::from_uri(&input.address)?;
        if !endpoint.secure && !input.allow_plaintext {
            return Err(denied("Confirm unencrypted RTSP before connecting"));
        }
        if input.port != 0
            || input.username.is_empty() != input.password.is_empty()
            || !input
                .username
                .bytes()
                .all(|b| (32..=126).contains(&b) && b != b':')
            || input.password.len() > 1024
            || input.password.contains(['\r', '\n'])
        {
            return Err(invalid(
                "Enter camera credentials together and put the port in the URI",
            ));
        }
        Ok(endpoint)
    }
    fn from_uri(value: &str) -> io::Result<Self> {
        if !valid_text(value) {
            return Err(invalid("Invalid camera URI or control character"));
        }
        let (scheme, rest) = value
            .split_once("://")
            .ok_or_else(|| invalid("Expected rtsp:// or rtsps://"))?;
        let secure = match scheme.to_ascii_lowercase().as_str() {
            "rtsp" => false,
            "rtsps" => true,
            _ => return Err(invalid("Unsupported camera scheme")),
        };
        let authority = rest
            .split(['/', '?'])
            .next()
            .ok_or_else(|| invalid("Camera host required"))?;
        if authority.contains(['@', '%']) {
            return Err(invalid(
                "Credentials, hostnames and zone IDs are not permitted in camera URIs",
            ));
        }
        let default = if secure { 322 } else { 554 };
        let (ip, p) = if let Some(inner) = authority.strip_prefix('[') {
            let (ip, suffix) = inner
                .split_once(']')
                .ok_or_else(|| invalid("Invalid camera IPv6 address"))?;
            let ip = ip
                .parse::<Ipv6Addr>()
                .map_err(|_| invalid("Invalid camera IPv6 address"))?;
            if !ip.is_unique_local() {
                return Err(invalid("Use a private camera IP address"));
            }
            let p = if suffix.is_empty() {
                default
            } else {
                port(
                    suffix
                        .strip_prefix(':')
                        .ok_or_else(|| invalid("Invalid camera port"))?,
                )?
            };
            (IpAddr::V6(ip), p)
        } else {
            let (ip, p) = match authority.split_once(':') {
                Some((ip, p)) => (ip, port(p)?),
                None => (authority, default),
            };
            let ip = ip
                .parse::<std::net::Ipv4Addr>()
                .map_err(|_| invalid("Use a private camera IP literal"))?;
            if !ip.is_private() {
                return Err(invalid("Use a private camera IP address"));
            }
            (IpAddr::V4(ip), p)
        };
        let uri = Url::parse(value).map_err(|_| invalid("Invalid camera URI"))?;
        if uri.port().unwrap_or(default) != p
            || !uri.username().is_empty()
            || uri.password().is_some()
            || uri
                .host_str()
                .map(|h| h.trim_matches(['[', ']']).parse::<IpAddr>().ok())
                != Some(Some(ip))
        {
            return Err(invalid("Ambiguous camera URI"));
        }
        Ok(Self {
            uri,
            address: SocketAddr::new(ip, p),
            secure,
        })
    }
    pub(super) fn resolve(&self, value: &str) -> io::Result<Self> {
        if !valid_text(value) || value.is_empty() || value.starts_with("//") {
            return Err(invalid("Invalid camera control reference"));
        }
        let url = self
            .uri
            .join(value)
            .map_err(|_| invalid("Invalid camera control reference"))?;
        let resolved = Self::from_uri(url.as_str())?;
        if self.address != resolved.address || self.secure != resolved.secure {
            return Err(denied("Camera controls must stay on the selected origin"));
        }
        Ok(resolved)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn camera_addresses_are_private_literals_without_redirects() {
        let base = Endpoint::from_uri("rtsps://[fd00::123]/stream/").unwrap();
        assert_eq!(base.address.port(), 322);
        assert_eq!(
            base.resolve("trackID=1").unwrap().uri.as_str(),
            "rtsps://[fd00::123]/stream/trackID=1"
        );
        for value in [
            "rtsp://[fd00::123]:322/live",
            "//[fd00::124]/x",
            "rtsps://[fd00::123]:554/x",
            "rtsps://[fd00::124]/track",
            "track%0d%0aX",
        ] {
            assert!(base.resolve(value).is_err());
        }
        for value in [
            "rtsp://127.0.0.1/",
            "rtsp://169.254.169.254/x",
            "rtsps://host.local/",
            "http://10.2.3.4/x",
            "rtsp://172.32.0.1/",
            "rtsp://[::1]/",
            "rtsps://192.168.02.3/",
            "rtsp://10.1.2.3:/x",
            "rtsp://10.1.2.3:0/",
            "rtsp://10.1.2.3/secret#x",
            "rtsp://a:b@10.1.2.3/x",
            "rtsp://10.1.2.3/x%00",
            "rtsp://10.1.2.3/x\r\n",
            "rtsp://10.1.2.3/ab%AF%",
        ] {
            assert!(Endpoint::from_uri(value).is_err(), "{value:?}");
        }
        assert_eq!(
            Endpoint::from_uri("rtsp://172.31.255.1/x")
                .unwrap()
                .address
                .port(),
            554
        );
    }
}
