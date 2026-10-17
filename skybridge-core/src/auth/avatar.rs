//! Bounded public profile-image loading. Account credentials never accompany an avatar request.

use std::time::Duration;

const MAX_AVATAR_BYTES: usize = 2 * 1024 * 1024;

/// A profile image could not be loaded; diagnostics contain no URL or account secrets.
#[derive(Debug, thiserror::Error)]
pub enum AvatarError {
    /// The profile did not contain a permitted image URL.
    #[error("invalid_avatar_url")]
    InvalidUrl,
    /// The HTTP client could not be initialized.
    #[error("avatar_client_unavailable")]
    Client,
    /// The bounded image request failed.
    #[error("avatar_transport_failed")]
    Transport,
    /// The provider rejected the request.
    #[error("avatar_http_{0}")]
    Http(u16),
    /// The response was not an image or exceeded its byte budget.
    #[error("invalid_avatar_content")]
    InvalidContent,
}

fn permitted_url(url: &reqwest::Url) -> bool {
    url.username().is_empty()
        && url.password().is_none()
        && (url.scheme() == "https"
            || (url.scheme() == "http"
                && url.host_str().is_some_and(|host| {
                    host == "localhost"
                        || host
                            .parse::<std::net::IpAddr>()
                            .is_ok_and(|ip| ip.is_loopback())
                })))
}

/// Fetch an image using bounded redirects, time and bytes, without bearer headers.
pub async fn fetch_avatar_bytes(url: &str) -> Result<Vec<u8>, AvatarError> {
    let url = reqwest::Url::parse(url).map_err(|_| AvatarError::InvalidUrl)?;
    if !permitted_url(&url) {
        return Err(AvatarError::InvalidUrl);
    }
    let client = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(15))
        .redirect(reqwest::redirect::Policy::custom(|attempt| {
            if attempt.previous().len() > 3 || !permitted_url(attempt.url()) {
                attempt.error("avatar_redirect_rejected")
            } else {
                attempt.follow()
            }
        }))
        .build()
        .map_err(|_| AvatarError::Client)?;
    let mut response = client
        .get(url)
        .send()
        .await
        .map_err(|_| AvatarError::Transport)?;
    if !response.status().is_success() {
        return Err(AvatarError::Http(response.status().as_u16()));
    }
    if !response
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.starts_with("image/"))
        || response
            .content_length()
            .is_some_and(|length| length > MAX_AVATAR_BYTES as u64)
    {
        return Err(AvatarError::InvalidContent);
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| AvatarError::Transport)? {
        if chunk.len() > MAX_AVATAR_BYTES.saturating_sub(bytes.len()) {
            return Err(AvatarError::InvalidContent);
        }
        bytes.extend_from_slice(&chunk);
    }
    if bytes.is_empty() {
        return Err(AvatarError::InvalidContent);
    }
    Ok(bytes)
}
