//! Native Ubuntu Q-Periapt ABI2 admission and round-trip probe.

use skybridge_core::p2p::{prepare_qperiapt_production_runtime, set_qperiapt_settings_requested};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    set_qperiapt_settings_requested(true);
    let session = prepare_qperiapt_production_runtime()?;
    println!(
        "Q-Periapt ABI2 admitted: policyVersion={} policyDigest={} authProfile={}",
        session.policy_version(),
        hex::encode(session.policy_digest()),
        session.auth_profile()
    );
    Ok(())
}
