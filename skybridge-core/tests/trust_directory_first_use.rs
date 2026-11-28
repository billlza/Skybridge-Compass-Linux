//! A trust lookup and the identity store share the production XDG data directory.
#![cfg(target_os = "linux")]

use std::os::unix::fs::PermissionsExt;
use std::process::Command;

use skybridge_core::p2p::{LocalIdentityStore, TrustStore};

#[test]
fn trust_lookup_before_identity_keeps_the_shared_directory_private() {
    const CHILD: &str = "SKYBRIDGE_TEST_FIRST_STORE_PATH";
    if let Some(directory) = std::env::var_os(CHILD) {
        let directory = std::path::Path::new(&directory);
        assert_eq!(
            Some(directory.as_os_str().to_owned()),
            std::env::var_os("XDG_DATA_HOME")
        );
        assert!(!directory.join("compass").exists());
        TrustStore::load().unwrap();
        assert!(LocalIdentityStore::load().unwrap().is_none());
        let permissions = directory.join("compass").metadata().unwrap().permissions();
        assert_eq!(permissions.mode() & 0o777, 0o700);
        assert!(!directory.join("compass/p2p_identity.json").exists());
        return;
    }

    // Set a normal desktop umask only in the isolated child, without racing the test runner.
    let profile = tempfile::tempdir().unwrap();
    let status = Command::new("sh")
        .arg("-c")
        .arg("umask 022; exec \"$@\"")
        .arg("first-store")
        .arg(std::env::current_exe().unwrap())
        .arg("--exact")
        .arg("trust_lookup_before_identity_keeps_the_shared_directory_private")
        .env("XDG_DATA_HOME", profile.path())
        .env(CHILD, profile.path())
        .status()
        .unwrap();
    assert!(status.success());
}
