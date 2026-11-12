//! Explicit native-audio qualification against an operator-selected desktop graph.
//! No fallback device, fake capture, or synthetic success result is used.
#[cfg(target_os = "linux")]
#[tokio::main]
async fn main() -> anyhow::Result<()> {
    use skybridge_core::media::system_capture::SystemAudioCapture;
    use skybridge_core::media::{
        AudioDecoder, AudioEncoder, AudioMode, AudioPlaybackStream, AudioProfile,
    };
    let profile = AudioProfile::for_mode(AudioMode::LowLatency);
    match std::env::args().nth(1).as_deref() {
        Some("capture") => {
            let mut capture = SystemAudioCapture::open(profile).await?;
            let observed = async {
                let mut energy = 0_u64; let mut samples = 0_u64; let mut peak = 0_i32;
                for _ in 0..100 {
                    let frame = capture.next_frame().await?;
                    anyhow::ensure!(frame.len() == profile.pcm_byte_count(), "wrong native PCM frame length");
                    for bytes in frame.as_chunks::<2>().0 {
                        let sample = i32::from(i16::from_le_bytes(*bytes));
                        peak = peak.max(sample.abs()); energy += (i64::from(sample) * i64::from(sample)) as u64; samples += 1;
                    }
                }
                anyhow::ensure!(peak > 100 && energy > 0, "monitor captured only silence; a real test tone must reach the sink");
                println!("CAPTURE_OBSERVED frames=100 samples={samples} peak={peak} rms={:.2} dropped={}", (energy as f64 / samples as f64).sqrt(), capture.dropped_frames());
                Ok::<_,anyhow::Error>(())
            }.await;
            let cleanup = capture.close().await;
            observed?;
            cleanup?;
            println!("CAPTURE_NATIVE_CLEANUP_COMPLETED");
        }
        Some("playback") => {
            let mut playback = AudioPlaybackStream::open_default(profile).await?;
            let mut encoder = AudioEncoder::new(AudioMode::LowLatency)?;
            let mut decoder = AudioDecoder::new(AudioMode::LowLatency)?;
            let observed = async {
                let mut ticker = tokio::time::interval(std::time::Duration::from_millis(20));
                ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                for frame in 0..100 {
                    ticker.tick().await;
                    let pcm: Vec<i16> = (0..profile.interleaved_sample_count())
                        .map(|index| {
                            let sample = frame * profile.samples_per_channel() + index / 2;
                            (6000.0
                                * (sample as f64 * 440.0 * std::f64::consts::TAU / 48_000.0).sin())
                                as i16
                        })
                        .collect();
                    let packet = encoder.encode(&pcm)?;
                    let decoded = decoder.decode(&packet)?;
                    playback.submit(&decoded)?;
                }
                tokio::time::sleep(std::time::Duration::from_millis(150)).await;
                playback.check_health()?;
                anyhow::ensure!(
                    playback.dropped_frames() == 0,
                    "playback lost PCM to queue overflow"
                );
                println!(
                    "PLAYBACK_SUBMITTED frames=100 queued_samples={} underruns={}",
                    playback.queued_samples(),
                    playback.underruns()
                );
                Ok::<_, anyhow::Error>(())
            }
            .await;
            let cleanup = playback.close().await;
            observed?;
            cleanup?;
            println!("PLAYBACK_NATIVE_CLEANUP_COMPLETED");
        }
        _ => anyhow::bail!("usage: audio_native_probe capture|playback"),
    }
    Ok(())
}
#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("native audio qualification requires Linux");
    std::process::exit(2);
}
