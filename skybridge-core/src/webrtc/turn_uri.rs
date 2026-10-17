/// Returns the best TURN URI supported by the current Rust WebRTC runtime.
///
/// `webrtc` 0.20 only gathers relay candidates for `turn:` URLs over UDP.
/// Secure `turns:` and `turn:...?transport=tcp` endpoints are currently parsed
/// but not wired into relay gathering, so selecting them causes live ICE
/// failures instead of a usable fallback.
pub fn preferred_turn_uri_for_webrtc_rs(server_uris: &[String]) -> Option<String> {
    server_uris
        .iter()
        .map(|uri| uri.trim())
        .find(|uri| is_supported_turn_udp_uri(uri))
        .map(ToOwned::to_owned)
}

/// Selects a validated operator override when present, otherwise the first
/// server-advertised TURN URI supported by the Rust WebRTC runtime.
pub fn preferred_turn_uri_with_override(
    server_uris: &[String],
    override_url: &str,
) -> Result<Option<String>, TurnUriSelectionError> {
    let override_url = override_url.trim();
    if !override_url.is_empty() {
        if !is_supported_turn_udp_uri(override_url) {
            return Err(TurnUriSelectionError::UnsupportedOverride);
        }
        return Ok(Some(override_url.to_string()));
    }
    Ok(preferred_turn_uri_for_webrtc_rs(server_uris))
}

/// TURN URI selection failures that require configuration correction.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum TurnUriSelectionError {
    /// The explicit override uses a scheme or transport unsupported by the runtime.
    #[error("TURN override must use a turn: URI with UDP transport")]
    UnsupportedOverride,
}

pub(crate) fn is_supported_turn_udp_uri(raw: &str) -> bool {
    let Some((scheme, endpoint)) = raw.split_once(':') else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("turn") || endpoint.is_empty() || endpoint.contains("//") {
        return false;
    }

    let Ok(parsed) = url::Url::parse(&format!("turn://{endpoint}")) else {
        return false;
    };
    if parsed.host_str().is_none()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || !matches!(parsed.path(), "" | "/")
        || parsed.fragment().is_some()
    {
        return false;
    }

    let query: Vec<_> = parsed.query_pairs().collect();
    query.is_empty() || (query.len() == 1 && query[0].0 == "transport" && query[0].1 == "udp")
}

#[cfg(test)]
mod tests {
    use super::{
        TurnUriSelectionError, preferred_turn_uri_for_webrtc_rs, preferred_turn_uri_with_override,
    };

    #[test]
    fn prefers_udp_turn_over_turns_and_tcp() {
        let uris = vec![
            "turns:54.92.79.99:5349?transport=tcp".to_string(),
            "turn:54.92.79.99:3478?transport=tcp".to_string(),
            "turn:54.92.79.99:3478?transport=udp".to_string(),
        ];

        let selected = preferred_turn_uri_for_webrtc_rs(&uris);

        assert_eq!(
            selected.as_deref(),
            Some("turn:54.92.79.99:3478?transport=udp")
        );
    }

    #[test]
    fn accepts_plain_turn_without_explicit_transport() {
        let uris = vec!["turn:54.92.79.99:3478".to_string()];

        let selected = preferred_turn_uri_for_webrtc_rs(&uris);

        assert_eq!(selected.as_deref(), Some("turn:54.92.79.99:3478"));
    }

    #[test]
    fn rejects_only_unsupported_turn_variants() {
        let uris = vec![
            "turns:54.92.79.99:5349?transport=tcp".to_string(),
            "turn:54.92.79.99:3478?transport=tcp".to_string(),
            "turn:54.92.79.99:3478?transport=tls".to_string(),
            "turn:54.92.79.99:3478?transport=unknown".to_string(),
            "turn:".to_string(),
            "turn://54.92.79.99:3478".to_string(),
        ];

        let selected = preferred_turn_uri_for_webrtc_rs(&uris);

        assert!(selected.is_none());
    }

    #[test]
    fn supported_explicit_override_wins() {
        let uris = vec!["turn:54.92.79.99:3478?transport=udp".to_string()];

        let selected =
            preferred_turn_uri_with_override(&uris, "turn:override.example.com:3478?transport=udp")
                .expect("UDP override must be accepted");

        assert_eq!(
            selected.as_deref(),
            Some("turn:override.example.com:3478?transport=udp")
        );
    }

    #[test]
    fn unsupported_explicit_override_is_rejected() {
        let uris = vec!["turn:54.92.79.99:3478?transport=udp".to_string()];

        assert_eq!(
            preferred_turn_uri_with_override(
                &uris,
                "turns:override.example.com:5349?transport=tcp"
            ),
            Err(TurnUriSelectionError::UnsupportedOverride)
        );
    }
}
