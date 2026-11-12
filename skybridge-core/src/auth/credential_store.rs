//! Explicit platform credential store selection without process-global defaults.

/// Bind an entry to the platform's persistent credential store.
///
/// Linux uses the same Secret Service `service`/`username` attributes and default
/// collection as previous releases. Missing or locked services remain errors;
/// there is no memory or plaintext substitute. The D-Bus session is encrypted.
pub fn credential_entry(service: &str, user: &str) -> keyring::Result<keyring::Entry> {
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    use keyring::api::CredentialStoreApi;
    #[cfg(target_os = "linux")]
    let store = dbus_secret_service_keyring_store::Store::new()?;
    #[cfg(target_os = "macos")]
    let store = apple_native_keyring_store::keychain::Store::new()?;
    #[cfg(target_os = "windows")]
    let store = windows_native_keyring_store::Store::new()?;
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    {
        store.build(service, user, None)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        let _ = (service, user);
        Err(keyring::Error::NotSupportedByStore(
            "no persistent credential backend for this platform".to_string(),
        ))
    }
}
