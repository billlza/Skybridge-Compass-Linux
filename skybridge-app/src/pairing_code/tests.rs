use super::*;
use crate::{AppSettings, bounded_ui_channel, connection_security_policy_from_settings};
use skybridge_core::{
    crypto::suite::CryptoSuiteId,
    discovery::{DiscoveredDevice, Platform},
    p2p::{
        ConnectionSecurityPolicyPublisher, LocalIdentityStore, PairingAdmissionCoordinator,
        PairingApprovalDecision, TcpControlEvent, TcpControlService, TrustStore,
    },
};
use std::time::Duration;

#[test]
fn signed_comparison_closes_the_right_gtk_number_before_consent() {
    let Some(root) =
        crate::private_gtk::session("SKYBRIDGE_CODE_CHILD", "Private pairing code verified")
    else {
        return;
    };
    // Preserve the first generated fixture before generating the independent
    // requester. The entire private HOME is disposable and starts empty.
    let identity = directories::ProjectDirs::from("com", "SkyBridge", "Compass")
        .unwrap()
        .data_dir()
        .join("p2p_identity.json");
    assert!(identity.starts_with(&root) && !identity.exists());
    let host = LocalIdentityStore::load_or_generate(CryptoSuiteId::all()).unwrap();
    std::fs::rename(identity, root.join("first-identity.json")).unwrap();
    let sender = LocalIdentityStore::load_or_generate(CryptoSuiteId::all()).unwrap();
    assert_ne!(host.device_id(), sender.device_id());
    let policy = connection_security_policy_from_settings(&AppSettings::default());
    let window = gtk::Window::builder()
        .default_width(720)
        .default_height(480)
        .build();
    let overlay = gtk::Overlay::new();
    let banner = Banner::install(&overlay);
    window.set_child(Some(&overlay));
    window.present();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let main = glib::MainContext::default();
    for case in ["signed", "dismiss", "revoked", "late"] {
        let policies = ConnectionSecurityPolicyPublisher::new(policy);
        let mut responder =
            TcpControlService::new_with_policy_publisher(host.clone(), policies.clone());
        let (tx, mut events) = tokio::sync::mpsc::unbounded_channel();
        let (ui, mut queue) = bounded_ui_channel("test comparisons", 1);
        responder.on_event(move |event| match event {
            TcpControlEvent::IdentityBindingCode { preview } => {
                tokio::spawn(present(preview, ui.clone()));
            }
            TcpControlEvent::IdentityBindingApprovalRequired { .. } => tx.send(event).unwrap(),
            _ => {}
        });
        let listener = runtime
            .block_on(responder.start_listening_ready("127.0.0.1:0".parse().unwrap()))
            .unwrap();
        let address = listener.local_addr();
        let mut device = DiscoveredDevice::new(
            host.device_id().into(),
            "Receiver".into(),
            host.discovery_fingerprint(policy).unwrap(),
            Platform::Linux,
        );
        device.addresses.push(address);
        device.protocol_version = "2".into();
        let mut caller = TcpControlService::new_with_policy_publisher(
            sender.clone(),
            ConnectionSecurityPolicyPublisher::new(policy),
        );
        let (client_tx, mut client) = tokio::sync::mpsc::unbounded_channel();
        caller.on_event(move |event| {
            if let TcpControlEvent::IdentityBindingApprovalRequired {
                pairing,
                decision_tx,
            } = event
            {
                client_tx.send((pairing, decision_tx)).unwrap();
            }
        });
        let dialing = runtime.spawn(async move {
            caller
                .prepare_discovered_connection(&device, address, 0, Duration::from_secs(3))
                .await
        });
        let (pairing, decision) = client.blocking_recv().unwrap();
        let UiEvent::PairingCode(presentation) = queue.blocking_recv().unwrap() else {
            panic!("absent read-only comparison")
        };
        assert!(events.try_recv().is_err());
        if case == "late" {
            runtime.block_on(listener.shutdown()).unwrap();
            assert!(!banner.show(presentation));
            decision.send(PairingApprovalDecision::Denied).unwrap();
        } else {
            assert!(banner.show(presentation));
            main.block_on(glib::timeout_future(Duration::from_millis(50)));
            assert!(banner.digits.is_mapped() && banner.digits.width() > 0);
            assert!(banner.peer.text() == sender.device_id());
            assert!(banner.digits.text() == pairing.verification_code());
            if case == "signed" {
                let grant = PairingAdmissionCoordinator::confirm_persistent_trust(
                    pairing,
                    &banner.digits.text(),
                )
                .unwrap();
                decision
                    .send(PairingApprovalDecision::Approved(Box::new(grant)))
                    .unwrap();
                let Some(TcpControlEvent::IdentityBindingApprovalRequired {
                    pairing,
                    decision_tx,
                }) = events.blocking_recv()
                else {
                    panic!("missing signed request")
                };
                assert!(banner.digits.text() == pairing.verification_code());
                assert!(
                    banner
                        .current
                        .borrow()
                        .as_ref()
                        .unwrap()
                        .preview
                        .visible()
                        .is_none()
                );
                banner.clear_retired();
                assert!(!banner.panel.is_visible() && banner.digits.text().is_empty());
                decision_tx.send(PairingApprovalDecision::Denied).unwrap();
            } else {
                if case == "dismiss" {
                    let button = banner
                        .panel
                        .first_child()
                        .unwrap()
                        .first_child()
                        .unwrap()
                        .last_child()
                        .unwrap()
                        .downcast::<gtk::Button>()
                        .unwrap();
                    button.emit_clicked();
                    assert!(!banner.panel.is_visible());
                } else {
                    policies.publish_invalid();
                    policies.publish_valid(policy);
                }
                decision.send(PairingApprovalDecision::Denied).unwrap();
            }
            main.block_on(async {
                while banner.panel.is_visible() {
                    glib::timeout_future(Duration::from_millis(5)).await;
                }
            });
            runtime.block_on(listener.shutdown()).unwrap();
        }
        assert!(runtime.block_on(dialing).unwrap().is_err());
        assert!(banner.digits.text().is_empty() && banner.peer.text().is_empty());
        assert!(events.try_recv().is_err());
        let store = TrustStore::load().unwrap();
        assert!(!store.is_trusted(host.device_id()) && !store.is_trusted(sender.device_id()));
    }
    window.close();
    println!("Private pairing code verified");
}
