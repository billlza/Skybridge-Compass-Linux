//! Real UDP/ICE/DTLS/SCTP boundary; no mock PeerConnection or DataChannel.
use super::*;
use std::sync::atomic::AtomicUsize;
use webrtc::data_channel::{RTCDataChannelInit, RTCDataChannelState};
use webrtc::peer_connection::RTCIceGatheringState;

struct GatherObserver(tokio::sync::watch::Sender<bool>);
#[async_trait::async_trait]
impl PeerConnectionEventHandler for GatherObserver {
    async fn on_ice_gathering_state_change(&self, state: RTCIceGatheringState) {
        if state == RTCIceGatheringState::Complete {
            self.0.send_replace(true);
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_dtls_routes_the_screen_channel_without_claiming_control_readiness() {
    let (gather_tx, mut gather_rx) = tokio::sync::watch::channel(false);
    let peer: Arc<dyn PeerConnection> = Arc::new(
        PeerConnectionBuilder::new()
            .with_handler(Arc::new(GatherObserver(gather_tx)))
            .with_udp_addrs(vec!["127.0.0.1:0".to_string()])
            .build()
            .await
            .unwrap(),
    );
    let receiver = Arc::new(
        WebRtcSession::new(
            WebRtcRole::Answerer,
            IceConfig {
                stun_url: String::new(),
                turn_url: String::new(),
                turn_username: String::new(),
                turn_password: String::new(),
                relay_only: false,
            },
        )
        .await
        .unwrap(),
    );
    let (ice_tx, mut ice_rx) = tokio::sync::mpsc::channel(32);
    let (data_tx, mut data_rx) = tokio::sync::mpsc::channel(8);
    let (error_tx, error_rx) = tokio::sync::watch::channel(None::<String>);
    let ready = Arc::new(AtomicUsize::new(0));
    {
        let errors = error_tx.clone();
        *receiver.on_local_ice_candidate.lock().await = Some(Box::new(move |candidate| {
            if ice_tx.try_send(candidate).is_err() {
                errors.send_replace(Some("test ICE queue exhausted".into()));
            }
        }));
        let errors = error_tx.clone();
        *receiver.on_data.lock().await = Some(Box::new(move |bytes, lane| {
            if data_tx.try_send((bytes, lane)).is_err() {
                errors.send_replace(Some("test data queue exhausted".into()));
            }
        }));
        let errors = error_tx.clone();
        *receiver.on_error.lock().await = Some(Box::new(move |reason| {
            errors.send_replace(Some(reason));
        }));
        let ready = ready.clone();
        *receiver.on_ready.lock().await = Some(Box::new(move || {
            ready.fetch_add(1, Ordering::SeqCst);
        }));
    }
    // The real receiver emits trickled candidates. Queue until both descriptions
    // are installed, then forward every candidate through the native peer API.
    let (description_ready_tx, description_ready_rx) = tokio::sync::oneshot::channel();
    let ice_peer = peer.clone();
    let ice_errors = error_tx.clone();
    let ice_task = tokio::spawn(async move {
        if description_ready_rx.await.is_err() {
            return;
        }
        while let Some(candidate) = ice_rx.recv().await {
            if let Err(error) = ice_peer
                .add_ice_candidate(RTCIceCandidateInit {
                    candidate: candidate.candidate,
                    sdp_mid: candidate.sdp_mid,
                    sdp_mline_index: candidate.sdp_mline_index,
                    username_fragment: None,
                    url: None,
                })
                .await
            {
                ice_errors.send_replace(Some(format!("native ICE delivery failed: {error}")));
                return;
            }
        }
    });
    let mut stage = "creating channels";
    let exercise = tokio::time::timeout(Duration::from_secs(30), async {
        let control = peer
            .create_data_channel(DATA_CHANNEL_LABEL, None)
            .await
            .map_err(|e| e.to_string())?;
        let screen = peer
            .create_data_channel(
                SCREEN_DATA_CHANNEL_LABEL,
                Some(RTCDataChannelInit {
                    protocol: "screen-frame-v1".into(),
                    ..RTCDataChannelInit::default()
                }),
            )
            .await
            .map_err(|e| e.to_string())?;
        receiver.start().await.map_err(|e| e.to_string())?;
        let offer = peer.create_offer(None).await.map_err(|e| e.to_string())?;
        peer.set_local_description(offer)
            .await
            .map_err(|e| e.to_string())?;
        stage = "gathering native ICE candidates";
        while !*gather_rx.borrow_and_update() {
            gather_rx.changed().await.map_err(|e| e.to_string())?;
        }
        let offer = peer
            .local_description()
            .await
            .ok_or("missing native offer")?;
        assert!(offer.sdp.lines().any(|line| line == "a=setup:actpass"));
        stage = "installing native offer";
        receiver
            .set_remote_offer(offer.sdp)
            .await
            .map_err(|e| e.to_string())?;
        let answer = receiver
            .peer_connection
            .local_description()
            .await
            .ok_or("missing native answer")?;
        // The offerer already owns the ordered channel. A second active
        // association races its INIT on the Windows helper.
        let roles: Vec<_> = answer
            .sdp
            .lines()
            .filter_map(|line| line.strip_prefix("a=setup:"))
            .collect();
        assert_eq!(roles, ["passive"]);
        peer.set_remote_description(answer)
            .await
            .map_err(|e| e.to_string())?;
        description_ready_tx
            .send(())
            .map_err(|_| "ICE worker stopped")?;
        stage = "opening both native DataChannels";
        loop {
            if let Some(error) = error_rx.borrow().clone() {
                return Err(error);
            }
            if control.ready_state().await.map_err(|e| e.to_string())? == RTCDataChannelState::Open
                && screen.ready_state().await.map_err(|e| e.to_string())?
                    == RTCDataChannelState::Open
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        control
            .send(BytesMut::from(&b"control transport bytes"[..]))
            .await
            .map_err(|e| e.to_string())?;
        screen
            .send(BytesMut::from(&b"screen transport bytes"[..]))
            .await
            .map_err(|e| e.to_string())?;
        stage = "receiving both native DataChannel messages";
        let mut received = Vec::new();
        for _ in 0..2 {
            received.push(data_rx.recv().await.ok_or("native data receiver closed")?);
        }
        if !received.contains(&(
            b"control transport bytes".to_vec(),
            DataChannelLane::Control,
        )) || !received.contains(&(b"screen transport bytes".to_vec(), DataChannelLane::Screen))
        {
            return Err("native transport lost data or assigned the wrong lane".into());
        }
        if ready.load(Ordering::SeqCst) != 1 {
            return Err("screen readiness started the control handshake twice".into());
        }
        if let Some(error) = error_rx.borrow().clone() {
            return Err(error);
        }
        Ok::<(), String>(())
    })
    .await;
    // Cleanup is attempted even if the exercise or its deadline returns an error.
    let receiver_close = receiver.close().await;
    let mut ice_task = ice_task;
    let ice_join = tokio::time::timeout(Duration::from_secs(5), &mut ice_task).await;
    if ice_join.is_err() {
        ice_task.abort();
        let _cancelled = ice_task.await;
    }
    let peer_close = tokio::time::timeout(Duration::from_secs(10), peer.close()).await;
    assert!(
        receiver_close.is_ok(),
        "receiver cleanup: {receiver_close:?}"
    );
    assert!(
        matches!(peer_close, Ok(Ok(()))),
        "peer cleanup: {peer_close:?}"
    );
    assert!(
        matches!(ice_join, Ok(Ok(()))),
        "ICE worker cleanup: {ice_join:?}"
    );
    assert!(receiver.events.data_channel.lock().await.is_none());
    assert!(receiver.events.screen_data_channel.lock().await.is_none());
    assert!(receiver.events.data_channel_task.lock().await.is_none());
    assert!(
        receiver
            .events
            .screen_data_channel_task
            .lock()
            .await
            .is_none()
    );
    assert!(
        matches!(exercise, Ok(Ok(()))),
        "real native transport at {stage}: {exercise:?}; error: {:?}",
        error_rx.borrow()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn late_join_offer_contains_candidates_gathered_before_peer_was_present() {
    let host = WebRtcSession::new(
        WebRtcRole::Offerer,
        IceConfig {
            stun_url: String::new(),
            turn_url: String::new(),
            turn_username: String::new(),
            turn_password: String::new(),
            relay_only: false,
        },
    )
    .await
    .unwrap();
    let (sent, mut received) = tokio::sync::mpsc::unbounded_channel();
    *host.on_local_ice_candidate.lock().await = Some(Box::new(move |candidate| {
        let _ = sent.send(candidate.candidate);
    }));
    host.start().await.unwrap();
    let gathered = tokio::time::timeout(Duration::from_secs(8), received.recv())
        .await
        .unwrap()
        .unwrap();
    let offer = host.offer_for_joined_peer().await.unwrap();
    let candidate_line = format!("a={}", gathered.trim_start_matches("a="));
    assert!(
        offer.lines().any(|line| line == candidate_line),
        "the first offer to the late peer lost its gathered candidate"
    );
    host.close().await.unwrap();
}
