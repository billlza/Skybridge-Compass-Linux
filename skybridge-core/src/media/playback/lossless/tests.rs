use super::*;
use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::Value;
use std::path::{Path, PathBuf};
fn fixtures() -> PathBuf {
    if let Some(dir) = std::env::var_os("SKYBRIDGE_TEST_AUDIO_FIXTURES") {
        return PathBuf::from(dir);
    }
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/lossless")
}
fn document(name: &str) -> Value {
    serde_json::from_slice(&std::fs::read(fixtures().join(name)).unwrap()).unwrap()
}

fn from_slice(source: &[u8], offset: u64, buf: &mut [u8]) -> Result<()> {
    assert!(buf.len() <= PAGE);
    let at = offset as usize;
    buf.copy_from_slice(source.get(at..at + buf.len()).ok_or(Stop::Mismatch)?);
    Ok(())
}

#[test]
fn all_apple_flac_declarations_and_invalid_inputs_are_distinguished() {
    let data = document("flac-metadata-v1-vectors.json");
    let cases = data["vectors"].as_array().unwrap();
    assert_eq!(cases.len(), 93);
    for case in cases {
        let bytes = STANDARD
            .decode(case["dataBase64"].as_str().unwrap())
            .unwrap();
        let mut read = |offset, buf: &mut [u8]| from_slice(&bytes, offset, buf);
        let mut input = Input {
            len: case["fileSize"].as_u64().unwrap(),
            read_at: &mut read,
            live: &|| Ok(()),
        };
        let result = flac::inspect(&mut input);
        let expect = &case["expected"];
        if !case["error"].is_null() {
            assert!(result.is_err(), "{}", case["name"]);
            continue;
        }
        let m = result.unwrap_or_else(|reason| panic!("{} {reason:?}", case["name"]));
        let d = m.description;
        assert_eq!(expect["sampleRate"], m.format.rate);
        assert_eq!(expect["channels"], m.format.channels);
        assert_eq!(expect["containerBits"], m.format.encoding.bits());
        assert_eq!(expect["validBits"], m.format.valid_bits);
        assert_eq!(expect["waveChannelMask"], m.format.mask.unwrap());
        assert_eq!(expect["hasExplicitChannelMask"], m.explicit_mask);
        assert_eq!(expect["minimumBlockFrames"], d.min_block);
        assert_eq!(expect["maximumBlockFrames"], d.max_block);
        // FLAC encodes an unknown frame length or sample count as zero.
        // The Apple metadata fixtures use JSON null for the same declaration.
        assert_eq!(
            expect["minimumFrameBytes"],
            serde_json::json!((d.min_frame != 0).then_some(d.min_frame))
        );
        assert_eq!(
            expect["maximumFrameBytes"],
            serde_json::json!((d.max_frame != 0).then_some(d.max_frame))
        );
        assert_eq!(
            expect["totalFrames"],
            serde_json::json!((d.frames != 0).then_some(d.frames))
        );
        assert_eq!(expect["firstFrameByteOffset"], d.start);
        assert_eq!(
            expect["pcmMD5Hex"].as_str().map(str::to_owned),
            (d.md5 != [0; 16]).then(|| hex::encode(d.md5))
        );
    }
}

#[test]
fn alac_index_matches_the_apple_fixture_without_reading_compressed_packets() {
    let data = document("alac-m4a-metadata-v1.json");
    let index = document("alac-packet-index-v1.json");
    let cases = data["vectors"].as_array().unwrap();
    assert_eq!(cases.len(), 24);
    for case in cases {
        let ranges: Vec<_> = case["ranges"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| {
                (
                    r["offset"].as_u64().unwrap(),
                    STANDARD.decode(r["bytes"].as_str().unwrap()).unwrap(),
                )
            })
            .collect();
        let mut read = |at: u64, buf: &mut [u8]| {
            let (base, bytes) = ranges
                .iter()
                .find(|(lo, b)| *lo <= at && at + buf.len() as u64 <= *lo + b.len() as u64)
                .unwrap_or_else(|| panic!("Unexpected media fetch at {at}"));
            from_slice(bytes, at - base, buf)
        };
        let mut input = Input {
            len: case["fileSize"].as_u64().unwrap(),
            read_at: &mut read,
            live: &|| Ok(()),
        };
        let m = alac::inspect(&mut input).unwrap();
        let expect = &case["expected"];
        assert_eq!(expect["rate"], m.format.rate);
        assert_eq!(expect["channels"], m.format.channels);
        assert_eq!(expect["validBits"], m.format.valid_bits);
        assert_eq!(expect["frames"], m.description.frames);
        let expected = index["vectors"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["sourceSha256"] == case["sourceSha256"])
            .unwrap();
        let mut cursor = alac::Cursor::new(&m);
        let mut encoded = 0;
        for expected in expected["packets"].as_array().unwrap() {
            let p = cursor.next(&mut input).unwrap().unwrap();
            assert_eq!(expected["index"], p.index);
            assert_eq!(expected["firstFrameIndex"], p.first);
            assert_eq!(expected["offset"], p.offset);
            assert_eq!(expected["length"], p.bytes);
            assert_eq!(expected["frames"], p.frames);
            encoded += u64::from(p.bytes);
        }
        assert!(cursor.next(&mut input).unwrap().is_none());
        assert_eq!(encoded, m.encoded);
        input.live = &|| Err(Stop::Permission);
        assert!(matches!(cursor.next(&mut input), Err(Stop::Permission)));
    }
}

fn checked_fixture(dir: &str, name: &str, hash: &str) -> Vec<u8> {
    let path = fixtures().join(dir).join(name);
    let bytes = std::fs::read(path).unwrap();
    assert_eq!(hex::encode(Sha256::digest(&bytes)), hash, "{name}");
    bytes
}

fn verify_pair(codecs: &Codecs, enabled: bool, name: &str, original: &[u8], pcm: &[u8]) {
    let mut read = |at, buf: &mut [u8]| from_slice(original, at, buf);
    let mut input = Input {
        len: original.len() as u64,
        read_at: &mut read,
        live: &|| Ok(()),
    };
    let result = Prepared::inspect(&mut input, codecs);
    if !enabled {
        assert!(
            matches!(result, Err(Stop::UnsupportedSource)),
            "{name} was admitted without its exact native decoder"
        );
        return;
    }
    let source = result.unwrap_or_else(|e| panic!("preflight {name} {e:?}"));
    assert_eq!(source.bytes(), pcm.len() as u64, "{name}");
    assert_eq!(
        source.witness,
        Some(Sha256::digest(pcm).into()),
        "preflight {name}"
    );
    let mut at = 0;
    source
        .produce(&mut input, codecs, |bytes| {
            assert!(
                !bytes.is_empty()
                    && bytes.len() <= PAGE
                    && bytes.len().is_multiple_of(source.format.frame_bytes())
            );
            assert!(bytes[..] == pcm[at..at + bytes.len()], "{name} at {at}");
            at += bytes.len();
            Ok(())
        })
        .unwrap_or_else(|e| panic!("playback {name} {e:?}"));
    assert_eq!(at, pcm.len());
    let mut reads = 0;
    let mut interrupted = |pos, buf: &mut [u8]| {
        reads += 1;
        if reads == 1 {
            return Err(Stop::Account);
        }
        from_slice(original, pos, buf)
    };
    let mut input = Input {
        len: original.len() as u64,
        read_at: &mut interrupted,
        live: &|| Ok(()),
    };
    assert_eq!(
        source.produce(&mut input, codecs, |_| panic!(
            "released media after revocation"
        )),
        Err(Stop::Account)
    );
    assert_eq!(reads, 1);
}

#[test]
fn installed_profiles_match_reference_pcm_and_reject_unavailable_sources() {
    let codecs = Codecs::installed().unwrap();
    let (flac, alac) = codecs.capabilities();
    let actual = match (flac, alac) {
        (true, true) => "both",
        (true, false) => "flac",
        (false, true) => "alac",
        (false, false) => "wave",
    };
    if let Some(expected) = std::env::var_os("SKYBRIDGE_TEST_AUDIO_PROFILE") {
        assert_eq!(
            expected, actual,
            "installed profile differs from expected build"
        );
    }
    let a = document("alac-decoder-v1/manifest.json");
    let files = a["cases"].as_array().unwrap();
    assert_eq!(files.len(), 24);
    for file in files {
        let name = file["name"].as_str().unwrap();
        let bytes = checked_fixture(
            "alac-decoder-v1",
            &format!("{name}.m4a"),
            file["encodedSha256"].as_str().unwrap(),
        );
        let pcm = checked_fixture(
            "alac-decoder-v1",
            &format!("{name}.pcm"),
            file["pcmSha256"].as_str().unwrap(),
        );
        verify_pair(&codecs, alac, name, &bytes, &pcm);
    }
    let f = document("flac-decoder-v1/manifest.json");
    let by_name: std::collections::BTreeMap<_, _> = f["files"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| {
            let name = row["path"].as_str().unwrap();
            (
                name,
                checked_fixture("flac-decoder-v1", name, row["sha256"].as_str().unwrap()),
            )
        })
        .collect();
    assert_eq!(by_name.len(), 68);
    let mut pairs = 0;
    let mut invalid = 0;
    for (name, original) in &by_name {
        let Some(base) = name.strip_suffix(".flac") else {
            continue;
        };
        if let Some(pcm) = by_name.get(format!("{base}.pcm").as_str()) {
            verify_pair(&codecs, flac, name, original, pcm);
            pairs += 1;
        } else {
            let mut read = |at, buf: &mut [u8]| from_slice(original, at, buf);
            let mut input = Input {
                len: original.len() as u64,
                read_at: &mut read,
                live: &|| Ok(()),
            };
            let rejected = Prepared::inspect(&mut input, &codecs);
            if flac && !name.contains("unknown-length") {
                assert!(
                    matches!(rejected, Err(Stop::Mismatch)),
                    "{name} expected stream integrity failure"
                );
            } else {
                assert!(
                    matches!(rejected, Err(Stop::UnsupportedSource)),
                    "{name} expected unsupported source"
                );
            }
            invalid += 1;
        }
    }
    assert_eq!((pairs, invalid), (32, 4));
    println!(
        "Installed audio profile {actual}, verified {} FLAC and {} ALAC PCM pairs, 4 invalid inputs denied",
        if flac { pairs } else { 0 },
        if alac { files.len() } else { 0 }
    );
}

#[test]
fn overlapping_receivers_do_not_alias_a_later_decoder_file() {
    // Keep the original session alive. Loading a second copy of a component
    // must not leave a stale loader name for the next unrelated descriptor.
    let active = Codecs::installed().unwrap();
    let root = tempfile::tempdir().unwrap();
    for name in ["libskybridge_flac.so", "libskybridge_alac.so"] {
        let path = root.path().join(name);
        std::fs::write(&path, b"not a decoder").unwrap();
        let next = Codecs::installed().unwrap();
        assert_eq!(next.capabilities(), active.capabilities());
        drop(next);
        assert!(
            Codecs::load(root.path()).is_err(),
            "reused a retired handle for {name}"
        );
        std::fs::remove_file(path).unwrap();
    }
    let expected = active.capabilities();
    std::thread::scope(|scope| {
        for _ in 0..4 {
            scope.spawn(|| {
                for _ in 0..8 {
                    let codecs = Codecs::installed().unwrap();
                    assert_eq!(codecs.capabilities(), expected);
                }
            });
        }
    });
    drop(active);
    assert_eq!(Codecs::installed().unwrap().capabilities(), expected);
}

#[test]
fn component_absence_and_broken_installations_are_distinct() {
    let root = tempfile::tempdir().unwrap();
    assert_eq!(
        Codecs::load(root.path()).unwrap().capabilities(),
        (false, false)
    );
    for name in ["libskybridge_flac.so", "libskybridge_alac.so"] {
        let path = root.path().join(name);
        std::fs::write(&path, b"not a decoder").unwrap();
        assert!(Codecs::load(root.path()).is_err());
        std::fs::remove_file(&path).unwrap();
        std::os::unix::fs::symlink("not-present", &path).unwrap();
        assert!(Codecs::load(root.path()).is_err());
        std::fs::remove_file(&path).unwrap();
    }
}

#[test]
fn rejected_last_packet_and_changed_source_never_deliver_a_final_block() {
    let codecs = Codecs::installed().unwrap();
    let mut bytes = std::fs::read(fixtures().join("alac-decoder-v1/48000-2-s24.m4a")).unwrap();
    let mut read = |pos, out: &mut [u8]| from_slice(&bytes, pos, out);
    let mut input = Input {
        len: bytes.len() as u64,
        read_at: &mut read,
        live: &|| Ok(()),
    };
    let meta = alac::inspect(&mut input).unwrap();
    let mut cursor = alac::Cursor::new(&meta);
    let mut last = cursor.next(&mut input).unwrap().unwrap();
    while let Some(p) = cursor.next(&mut input).unwrap() {
        last = p;
    }
    assert!(
        last.index > 0 && meta.description.frames * meta.format.frame_bytes() as u64 <= PAGE as u64
    );
    let prepared = Prepared::inspect(&mut input, &codecs);
    let start = last.offset as usize;
    bytes[start..start + last.bytes as usize].fill(0);
    let mut read = |pos, out: &mut [u8]| from_slice(&bytes, pos, out);
    let mut changed = Input {
        len: bytes.len() as u64,
        read_at: &mut read,
        live: &|| Ok(()),
    };
    if codecs.alac.is_some() {
        let source = prepared.unwrap();
        assert!(matches!(
            Prepared::inspect(&mut changed, &codecs),
            Err(Stop::Mismatch)
        ));
        assert_eq!(
            source.produce(&mut changed, &codecs, |_| panic!("unverified final output")),
            Err(Stop::Mismatch)
        );
    } else {
        assert!(matches!(prepared, Err(Stop::UnsupportedSource)));
        assert!(matches!(
            Prepared::inspect(&mut changed, &codecs),
            Err(Stop::UnsupportedSource)
        ));
    }
}

#[test]
fn no_packet_fetch_before_alac_tables_and_channel_declarations_are_validated() {
    let original = std::fs::read(fixtures().join("alac-decoder-v1/48000-2-s24.m4a")).unwrap();
    let mut read = |pos, out: &mut [u8]| from_slice(&original, pos, out);
    let mut input = Input {
        len: original.len() as u64,
        read_at: &mut read,
        live: &|| Ok(()),
    };
    let metadata = alac::inspect(&mut input).unwrap();
    let mut cursor = alac::Cursor::new(&metadata);
    let packet = cursor.next(&mut input).unwrap().unwrap();
    let at = |key: &[u8]| original.windows(key.len()).position(|x| x == key).unwrap();
    for (pos, bytes) in [
        (at(b"alac"), *b"mp4a"),
        (at(b"stco") + 12, 0u32.to_be_bytes()),
        (at(b"stts") + 16, 0u32.to_be_bytes()),
        (at(b"stsz") + 12, u32::MAX.to_be_bytes()),
        (at(b"stsc") + 20, 2u32.to_be_bytes()),
        (at(b"mdhd") + 16, 0u32.to_be_bytes()),
        (at(b"url ") + 4, 0u32.to_be_bytes()),
        (0, 1u32.to_be_bytes()),
    ] {
        let mut corrupt = original.clone();
        corrupt[pos..pos + 4].copy_from_slice(&bytes);
        let mut read = |pos, out: &mut [u8]| {
            assert!(
                pos + out.len() as u64 <= packet.offset
                    || pos >= packet.offset + u64::from(packet.bytes)
            );
            from_slice(&corrupt, pos, out)
        };
        let mut input = Input {
            len: corrupt.len() as u64,
            read_at: &mut read,
            live: &|| Ok(()),
        };
        assert!(alac::inspect(&mut input).is_err(), "position {pos}");
    }
}

#[test]
fn wave_pump_keeps_offsets_bounded_and_propagates_revocation() {
    let mut bytes = hex::decode(concat!(
        "524946460000000057415645666d742028000000feff020080bb00000065040006001800",
        "16001800030000000100000000001000800000aa00389b716461746100000000"
    ))
    .unwrap();
    let size = 288000u32;
    bytes[4..8].copy_from_slice(&(size + 60).to_le_bytes());
    bytes[64..68].copy_from_slice(&size.to_le_bytes());
    bytes.extend((0..size).map(|i| (i % 251) as u8));
    let empty = Codecs::default();
    let mut read = |pos, out: &mut [u8]| from_slice(&bytes, pos, out);
    let mut input = Input {
        len: bytes.len() as u64,
        read_at: &mut read,
        live: &|| Ok(()),
    };
    let source = Prepared::inspect(&mut input, &empty).unwrap();
    assert_eq!(source.frames, 48000);
    let mut expected = 68;
    let mut read = |pos: u64, out: &mut [u8]| {
        assert_eq!(pos, expected);
        expected += out.len() as u64;
        from_slice(&bytes, pos, out)
    };
    let mut input = Input {
        len: bytes.len() as u64,
        read_at: &mut read,
        live: &|| Ok(()),
    };
    let mut observed = vec![];
    source
        .produce(&mut input, &empty, |b| {
            observed.extend_from_slice(&b);
            Ok(())
        })
        .unwrap();
    assert_eq!(observed, bytes[68..]);
    assert_eq!(expected, bytes.len() as u64);
    let mut read = |pos, out: &mut [u8]| from_slice(&bytes, pos, out);
    let revoked = std::cell::Cell::new(false);
    let mut input = Input {
        len: bytes.len() as u64,
        read_at: &mut read,
        live: &|| {
            if revoked.get() {
                Err(Stop::Account)
            } else {
                Ok(())
            }
        },
    };
    assert_eq!(
        source.produce(&mut input, &empty, |_| {
            assert!(!revoked.replace(true));
            Ok(())
        }),
        Err(Stop::Account)
    );
}
