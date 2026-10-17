//! Local product-platform metadata shared by discovery, policy, and handshake code.

use std::fs;

/// Parsed Ubuntu release identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct UbuntuVersion {
    /// Major release number used by runtime capability policy.
    pub(crate) major: u32,
    /// Exact `VERSION_ID` advertised in authenticated platform metadata.
    pub(crate) version_id: String,
}

/// Resolve the local Ubuntu release once through the product-wide contract.
///
/// `SKYBRIDGE_UBUNTU_VERSION_MAJOR` remains an explicit deployment/test
/// override. The normal path requires `ID=ubuntu` in `/etc/os-release`.
pub(crate) fn local_ubuntu_version() -> Option<UbuntuVersion> {
    if let Ok(raw_major) = std::env::var("SKYBRIDGE_UBUNTU_VERSION_MAJOR") {
        let major = raw_major.trim().parse::<u32>().ok()?;
        return Some(UbuntuVersion {
            major,
            version_id: format!("{major}.0"),
        });
    }
    let content = fs::read_to_string("/etc/os-release").ok()?;
    parse_ubuntu_os_release(&content)
}

fn parse_ubuntu_os_release(content: &str) -> Option<UbuntuVersion> {
    let mut distro_id = None;
    let mut version_id = None;
    for line in content.lines() {
        if let Some(value) = line.strip_prefix("ID=") {
            distro_id = Some(value.trim().trim_matches('"').to_ascii_lowercase());
        } else if let Some(value) = line.strip_prefix("VERSION_ID=") {
            version_id = Some(value.trim().trim_matches('"').to_string());
        }
    }
    if distro_id.as_deref() != Some("ubuntu") {
        return None;
    }
    let version_id = version_id?;
    let major = parse_canonical_version_major(&version_id)?;
    Some(UbuntuVersion { major, version_id })
}

/// Parse the major component of a canonical dotted numeric platform version.
///
/// The wire contract accepts one to three components, with each component
/// containing one to three ASCII digits. Keeping this parser shared prevents
/// local Ubuntu metadata and authenticated peer admission from drifting.
pub(crate) fn parse_canonical_version_major(value: &str) -> Option<u32> {
    let mut components = value.split('.');
    let major_component = components.next()?;
    let mut component_count = 1usize;
    if !canonical_version_component(major_component) {
        return None;
    }
    for component in components {
        component_count += 1;
        if component_count > 3 || !canonical_version_component(component) {
            return None;
        }
    }
    major_component.parse::<u32>().ok()
}

fn canonical_version_component(value: &str) -> bool {
    !value.is_empty() && value.len() <= 3 && value.bytes().all(|byte| byte.is_ascii_digit())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn os_release_parser_requires_ubuntu_and_a_numeric_version() {
        assert_eq!(
            parse_ubuntu_os_release("NAME=Ubuntu\nID=ubuntu\nVERSION_ID=\"24.04\"\n"),
            Some(UbuntuVersion {
                major: 24,
                version_id: "24.04".to_string(),
            })
        );
        assert_eq!(
            parse_ubuntu_os_release("ID=debian\nVERSION_ID=\"12\"\n"),
            None
        );
        assert_eq!(
            parse_ubuntu_os_release("ID=ubuntu\nVERSION_ID=\"rolling\"\n"),
            None
        );
        assert_eq!(
            parse_ubuntu_os_release("ID=ubuntu\nVERSION_ID=\"24.04 LTS\"\n"),
            None
        );
        assert_eq!(
            parse_ubuntu_os_release("ID=ubuntu\nVERSION_ID=\"24..04\"\n"),
            None
        );
    }

    #[test]
    fn canonical_version_parser_rejects_noncanonical_or_unbounded_versions() {
        assert_eq!(parse_canonical_version_major("24"), Some(24));
        assert_eq!(parse_canonical_version_major("24.04"), Some(24));
        assert_eq!(parse_canonical_version_major("26.0.1"), Some(26));
        assert_eq!(parse_canonical_version_major("24..04"), None);
        assert_eq!(parse_canonical_version_major("24.04.1.2"), None);
        assert_eq!(parse_canonical_version_major("1234"), None);
        assert_eq!(parse_canonical_version_major("24beta"), None);
    }
}
