//! Canonical device-identifier contract shared by local identity and discovery boundaries.

use thiserror::Error;

/// Minimum byte length for a canonical locally owned device identifier.
pub(crate) const LOCAL_DEVICE_ID_MINIMUM_BYTES: usize = 16;
/// Maximum byte length for a canonical device identifier on current SkyBridge paths.
pub(crate) const DEVICE_ID_MAXIMUM_BYTES: usize = 128;

/// A locally owned device identifier violated the canonical wire-safe contract.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub(crate) enum LocalDeviceIdError {
    /// The identifier is shorter or longer than the canonical byte bounds.
    #[error("device ID length {actual} is outside {minimum}..={maximum} ASCII bytes")]
    InvalidLength {
        /// Observed UTF-8 byte length.
        actual: usize,
        /// Minimum permitted byte length.
        minimum: usize,
        /// Maximum permitted byte length.
        maximum: usize,
    },
    /// The identifier contains whitespace, control data, non-ASCII data, or punctuation outside
    /// the protocol-safe set.
    #[error("device ID contains a byte outside ASCII alphanumeric and ._:-")]
    InvalidCharacter,
}

fn has_canonical_device_id_characters(value: &str) -> bool {
    value
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b':' | b'-'))
}

/// Validate a device identifier created, persisted, or advertised by this local runtime.
pub(crate) fn validate_local_device_id(value: &str) -> Result<(), LocalDeviceIdError> {
    if !(LOCAL_DEVICE_ID_MINIMUM_BYTES..=DEVICE_ID_MAXIMUM_BYTES).contains(&value.len()) {
        return Err(LocalDeviceIdError::InvalidLength {
            actual: value.len(),
            minimum: LOCAL_DEVICE_ID_MINIMUM_BYTES,
            maximum: DEVICE_ID_MAXIMUM_BYTES,
        });
    }
    if !has_canonical_device_id_characters(value) {
        return Err(LocalDeviceIdError::InvalidCharacter);
    }
    Ok(())
}

/// Validate a remote identifier parsed from the explicitly legacy Bonjour compatibility path.
///
/// Legacy peers historically emitted identifiers shorter than the current local minimum. This
/// parser deliberately retains only that length exception; it does not relax the maximum or the
/// wire-safe character set and must never be used for locally generated or persisted identity.
pub(crate) fn is_valid_legacy_remote_device_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= DEVICE_ID_MAXIMUM_BYTES
        && has_canonical_device_id_characters(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_local_device_id_accepts_exact_boundaries_and_punctuation() {
        assert!(validate_local_device_id("0123456789._:-ab").is_ok());
        assert!(validate_local_device_id(&"a".repeat(DEVICE_ID_MAXIMUM_BYTES)).is_ok());
    }

    #[test]
    fn canonical_local_device_id_rejects_oversize_control_and_whitespace() {
        for invalid in [
            "a".repeat(LOCAL_DEVICE_ID_MINIMUM_BYTES - 1),
            "a".repeat(DEVICE_ID_MAXIMUM_BYTES + 1),
            "0123456789abcde\n".to_string(),
            "0123456789abcde ".to_string(),
            " 0123456789abcde".to_string(),
            "0123456789abcdé".to_string(),
        ] {
            assert!(
                validate_local_device_id(&invalid).is_err(),
                "accepted {invalid:?}"
            );
        }
    }

    #[test]
    fn legacy_remote_parser_is_explicitly_broader_only_below_the_local_minimum() {
        assert!(is_valid_legacy_remote_device_id("peer-1"));
        assert!(validate_local_device_id("peer-1").is_err());
        assert!(!is_valid_legacy_remote_device_id("peer 1"));
        assert!(!is_valid_legacy_remote_device_id(
            &"a".repeat(DEVICE_ID_MAXIMUM_BYTES + 1)
        ));
    }
}
