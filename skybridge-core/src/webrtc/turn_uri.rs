//! TURN URI selection shared by the app, the standalone receivers and the ICE adapter.
use std::net::IpAddr;
use url::Url;

pub(super) const MAX_TURN_URLS: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Transport {
    Tls,
    Udp,
    Tcp,
}

#[derive(Clone, PartialEq, Eq)]
pub(super) struct Endpoint {
    pub host: String,
    pub port: u16,
    pub transport: Transport,
}

impl std::fmt::Debug for Endpoint {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Endpoint")
            .field("transport", &self.transport)
            .finish_non_exhaustive()
    }
}

impl Endpoint {
    pub fn parse(uri: &str) -> Option<Self> {
        if uri.len() > 2048
            || !uri.is_ascii()
            || uri
                .bytes()
                .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
            || uri.contains(['@', '/', '\\', '#', '%', ';', ',', '|'])
        {
            return None;
        }
        let (scheme, tail) = uri.split_once(':')?;
        let (host_port, query) = match tail.split_once('?') {
            Some((host, value)) => (host, Some(value)),
            None => (tail, None),
        };
        let transport = match (scheme.to_ascii_lowercase().as_str(), query) {
            ("turns", None | Some("transport=tcp")) => Transport::Tls,
            ("turn", None | Some("transport=udp")) => Transport::Udp,
            ("turn", Some("transport=tcp")) => Transport::Tcp,
            _ => return None,
        };
        if host_port.is_empty() || host_port.ends_with(':') {
            return None;
        }
        // RFC 7065 has no path, userinfo or fragment. Keep the host for TLS name checks.
        let value = Url::parse(&format!("turn://{host_port}")).ok()?;
        let host = value
            .host_str()?
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_ascii_lowercase();
        let port = value.port().unwrap_or(if transport == Transport::Tls {
            5349
        } else {
            3478
        });
        if port == 0
            || host.is_empty()
            || host == super::turn_stream::VIRTUAL_HOST
            || host
                .parse::<IpAddr>()
                .is_ok_and(|ip| ip.is_unspecified() || ip.is_multicast())
            || rustls::pki_types::ServerName::try_from(host.as_str()).is_err()
        {
            return None;
        }
        Some(Self {
            host,
            port,
            transport,
        })
    }
}

/// Preserve the approved choices for one credential grant. A local override is exclusive.
/// The adapter never infers a plaintext alternative from a secure URI.
pub fn turn_urls_with_override(
    server_uris: &[String],
    override_url: &str,
) -> Result<Vec<String>, TurnUriSelectionError> {
    let explicit = override_url.trim();
    if !explicit.is_empty() {
        Endpoint::parse(explicit).ok_or(TurnUriSelectionError::UnsupportedOverride)?;
        return Ok(vec![explicit.to_owned()]);
    }
    if server_uris.len() > MAX_TURN_URLS {
        return Err(TurnUriSelectionError::TooMany);
    }
    let mut accepted: Vec<(Endpoint, String)> = Vec::new();
    for raw in server_uris {
        let uri = raw.trim();
        if let Some(endpoint) = Endpoint::parse(uri)
            && !accepted.iter().any(|(previous, _)| *previous == endpoint)
        {
            accepted.push((endpoint, uri.to_owned()));
        }
    }
    if accepted.is_empty() && !server_uris.is_empty() {
        return Err(TurnUriSelectionError::UnsupportedService);
    }
    accepted.sort_by_key(|(endpoint, _)| endpoint.transport);
    Ok(accepted.into_iter().map(|(_, uri)| uri).collect())
}

/// Pick a single URI for callers that can use only one relay.
pub fn preferred_turn_uri_for_webrtc_rs(server_uris: &[String]) -> Option<String> {
    turn_urls_with_override(server_uris, "")
        .ok()?
        .into_iter()
        .next()
}

/// Select an exclusive override or the first supported advertised route.
pub fn preferred_turn_uri_with_override(
    server_uris: &[String],
    override_url: &str,
) -> Result<Option<String>, TurnUriSelectionError> {
    Ok(turn_urls_with_override(server_uris, override_url)?
        .into_iter()
        .next())
}

/// TURN URI selection failures that require configuration correction.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum TurnUriSelectionError {
    /// The explicit override has an invalid authority or unsupported transport.
    #[error("TURN override must use UDP, TCP, or TLS over TCP")]
    UnsupportedOverride,
    /// None of the advertised URIs can be used with this client.
    #[error("the TURN service did not provide a supported endpoint")]
    UnsupportedService,
    /// The desktop accepts the same bounded list as the Windows client.
    #[error("too many TURN endpoints in a single grant")]
    TooMany,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn desktop_accepts_an_opaque_secure_override_without_inventing_a_udp_route() {
        let uri = "turns:relay.example.test:5349?transport=tcp";
        assert_eq!(
            preferred_turn_uri_with_override(&["turn:other.example.test:3478".into()], uri),
            Ok(Some(uri.into()))
        );
    }

    #[test]
    fn desktop_accepts_a_tcp_only_credential_response() {
        let uri = "turn:relay.example.test:3478?transport=tcp".to_string();
        assert_eq!(
            preferred_turn_uri_for_webrtc_rs(std::slice::from_ref(&uri)),
            Some(uri)
        );
    }

    #[test]
    fn prioritizes_tls_and_keeps_the_explicit_udp_and_tcp_routes() {
        let uris = [
            "turn:relay.example.test:3478?transport=tcp",
            "turn:relay.example.test:3478?transport=udp",
            "turns:relay.example.test:5349?transport=tcp",
            "turn:RELAY.example.test",
            "turns:relay.example.test",
        ]
        .map(str::to_string);
        assert_eq!(
            turn_urls_with_override(&uris, "").unwrap(),
            [&uris[2], &uris[1], &uris[0]].map(Clone::clone)
        );
        assert_eq!(
            preferred_turn_uri_for_webrtc_rs(&uris).as_ref(),
            Some(&uris[2])
        );
        assert_eq!(
            turn_urls_with_override(&uris, &uris[0]).unwrap(),
            vec![uris[0].clone()]
        );
        assert_eq!(
            preferred_turn_uri_with_override(&uris, "turn:override.example.com:3478?transport=udp")
                .unwrap()
                .as_deref(),
            Some("turn:override.example.com:3478?transport=udp")
        );
    }

    #[test]
    fn accepts_plain_turn_without_explicit_transport() {
        let uris = ["turn:54.92.79.99:3478".to_owned()];
        assert_eq!(
            preferred_turn_uri_for_webrtc_rs(&uris),
            Some(uris[0].clone())
        );
        let plain = Endpoint::parse("turn:relay.example.test").unwrap();
        assert_eq!((plain.port, plain.transport), (3478, Transport::Udp));
        let secure = Endpoint::parse("turns:relay.example.test").unwrap();
        assert_eq!((secure.port, secure.transport), (5349, Transport::Tls));
        assert_eq!(Endpoint::parse("turns:127.0.0.1:443").unwrap().port, 443);
        assert!(!format!("{secure:?}").contains("relay.example.test"));
    }

    #[test]
    fn invalid_routes_and_incomplete_overrides_never_fall_back() {
        let valid = vec!["turn:relay.example.test".to_owned()];
        for v in [
            "turn:relay.example.test:3478?transport=tls",
            "turn:relay.example.test:3478?transport=unknown",
            "turns:relay.example.test:5349?transport=udp",
            "turn:",
            "turn://54.92.79.99:3478",
            "turns:user@example.org",
            "turn:other.com/",
            "turn:host:",
            "turn:host:0",
            "turn:host:65536",
            "turns:host?transport=tcp&transport=tcp",
            "turns:host?",
            "turns: bad.host",
            "turns:bad.host#part",
            "turns:host#",
            "turn:0.0.0.0:1",
            "turn:stream-turn.invalid:1",
            "turns:[::]",
            "turn:host%20value",
            "stun:example.com",
        ] {
            assert_eq!(
                preferred_turn_uri_with_override(&valid, v),
                Err(TurnUriSelectionError::UnsupportedOverride),
                "{v}"
            );
            assert_eq!(
                turn_urls_with_override(&[v.into()], ""),
                Err(TurnUriSelectionError::UnsupportedService)
            );
            assert!(preferred_turn_uri_for_webrtc_rs(&[v.into()]).is_none());
        }
        assert_eq!(
            turn_urls_with_override(&vec![valid[0].clone(); 17], ""),
            Err(TurnUriSelectionError::TooMany)
        );
        assert!(turn_urls_with_override(&[], "").unwrap().is_empty());
    }
}
