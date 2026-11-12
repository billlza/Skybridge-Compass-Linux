//! Read a Secret Service item created by secret-tool, then verify persistent updates.

fn main() -> anyhow::Result<()> {
    use anyhow::ensure;
    use skybridge_core::auth::credential_entry;

    let service = std::env::var("SKYBRIDGE_CREDENTIAL_PROBE_SERVICE")?;
    ensure!(
        service.starts_with("skybridge-validation-"),
        "test namespace required"
    );
    let entry = credential_entry(&service, "migration")?;
    ensure!(entry.get_password()? == "existing-test-secret");
    entry.set_password("updated-test-secret")?;
    drop(entry);
    let persisted = credential_entry(&service, "migration")?;
    ensure!(persisted.get_password()? == "updated-test-secret");
    persisted.delete_credential()?;
    ensure!(matches!(
        persisted.get_password(),
        Err(keyring::Error::NoEntry)
    ));
    ensure!(credential_entry(&service, "untouched")?.get_password()? == "preserved-test-secret");
    println!("credential namespace, persistent update, deletion and unrelated item verified");
    Ok(())
}
