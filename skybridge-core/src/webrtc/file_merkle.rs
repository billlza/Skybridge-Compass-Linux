//! Optional v1 chunk integrity proof on an authenticated WebRTC completion.

use ring::hmac;
use sha2::{Digest, Sha256};

/// Incremental SHA-256 tree over verified chunks in wire order.
#[derive(Default)]
pub struct FileChunkMerkleTree {
    levels: Vec<Option<[u8; 32]>>,
}

fn parent(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    Sha256::new()
        .chain_update(left)
        .chain_update(right)
        .finalize()
        .into()
}

impl FileChunkMerkleTree {
    /// Append a newly written chunk. An idempotent chunk retry has no new leaf.
    pub fn append(&mut self, mut digest: [u8; 32]) {
        for level in &mut self.levels {
            match level.take() {
                Some(left) => digest = parent(&left, &digest),
                None => {
                    *level = Some(digest);
                    return;
                }
            }
        }
        self.levels.push(Some(digest));
    }

    /// Duplicate an unpaired right node at each level, as in Swift and Android v1.
    pub fn root(&self) -> Option<[u8; 32]> {
        let mut right = None;
        for (height, left) in self.levels.iter().enumerate() {
            if let Some(left) = left {
                right = Some(match right {
                    None => (*left, height),
                    Some((mut digest, right_height)) => {
                        for _ in right_height..height {
                            digest = parent(&digest, &digest);
                        }
                        (parent(left, &digest), height + 1)
                    }
                });
            }
        }
        right.map(|(digest, _)| digest)
    }
}

/// The complete proof supplied by a sender that uses the session HMAC extension.
#[derive(Clone, PartialEq, Eq)]
pub struct FileMerkleProof {
    root: [u8; 32],
    signature: [u8; 32],
}

impl FileMerkleProof {
    /// Parse the optional extension atomically. An advertised proof must be supported and complete.
    pub fn from_wire(
        root: Option<&[u8]>,
        signature: Option<&[u8]>,
        algorithm: Option<&str>,
    ) -> Result<Option<Self>, &'static str> {
        match (root, signature, algorithm) {
            (None, None, None) => Ok(None),
            (Some(root), Some(signature), Some("hmac-sha256-session-v1")) => Ok(Some(Self {
                root: root
                    .try_into()
                    .map_err(|_| "Invalid file Merkle root length")?,
                signature: signature
                    .try_into()
                    .map_err(|_| "Invalid file Merkle HMAC length")?,
            })),
            _ => Err("Incomplete or unsupported file Merkle proof"),
        }
    }

    pub(super) fn verify(
        &self,
        receive_key: &[u8],
        transfer_id: &str,
        received_root: Option<[u8; 32]>,
        file_sha256: &[u8; 32],
    ) -> Result<(), &'static str> {
        if received_root != Some(self.root) {
            return Err("File Merkle root does not match received chunks");
        }
        let mut preimage = b"SkyBridge-MerkleRoot|v1|".to_vec();
        for field in [transfer_id.as_bytes(), &self.root, file_sha256] {
            let len = u16::try_from(field.len()).map_err(|_| "Invalid file Merkle field length")?;
            preimage.extend_from_slice(&len.to_le_bytes());
            preimage.extend_from_slice(field);
        }
        let key = hmac::Key::new(hmac::HMAC_SHA256, receive_key);
        hmac::verify(&key, &preimage, &self.signature)
            .map_err(|_| "File Merkle HMAC verification failed")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn digest(hexadecimal: &str) -> [u8; 32] {
        hex::decode(hexadecimal).unwrap().try_into().unwrap()
    }

    #[test]
    fn verifies_android_chunk_order_and_odd_node_duplication() {
        let mut tree = FileChunkMerkleTree::default();
        assert_eq!(tree.root(), None);
        let vectors = [
            (
                1,
                "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
            ),
            (
                2,
                "30e1867424e66e8b6d159246db94e3486778136f7e386ff5f001859d6b8484ab",
            ),
            (
                3,
                "f2dcdd96791b6bac5d554f2d320e594b834f5da1981812c3707e7772234cb0ad",
            ),
            (
                5,
                "9674600fd139741c0f7dd7a32d984a0e74401cc90e6e8e5d203ed973d27324fe",
            ),
            (
                7,
                "e263b77a6d80c1c56f3f67d1e0d803ad8eb2ac9d66c82f78735207c886a1592c",
            ),
            (
                8,
                "0727b310f87099c1ba2ec0ba408def82c308237c8577f0bdfd2643e9cc6b7578",
            ),
            (
                17,
                "6af78a0df8dd41680b6a93bc6662bd0d2339d690fe4e616a6544987018823730",
            ),
        ];
        for index in 0..17u8 {
            tree.append(Sha256::digest([index]).into());
            if let Some((_, expected)) = vectors.iter().find(|(count, _)| *count == index + 1) {
                assert_eq!(tree.root(), Some(digest(expected)));
            }
        }
    }

    #[test]
    fn proof_binds_actual_chunks_file_transfer_and_directional_key() {
        let root = digest("9674600fd139741c0f7dd7a32d984a0e74401cc90e6e8e5d203ed973d27324fe");
        let tag = digest("8de673ba92aee5e7cf305d20387fb52ad65e481354c9138cf074460315901816");
        let file = Sha256::digest([0, 1, 2, 3, 4]).into();
        let id = "11111111-2222-4333-8444-555555555555";
        let key: Vec<u8> = (0..32).collect();
        let alg = "hmac-sha256-session-v1";
        let proof = FileMerkleProof::from_wire(Some(&root), Some(&tag), Some(alg))
            .unwrap()
            .unwrap();
        assert!(proof.verify(&key, id, Some(root), &file).is_ok());
        assert!(proof.verify(&[0; 32], id, Some(root), &file).is_err());
        assert!(proof.verify(&key, "changed", Some(root), &file).is_err());
        assert!(proof.verify(&key, id, Some(root), &[0; 32]).is_err());
        assert!(proof.verify(&key, id, Some([0; 32]), &file).is_err());
        assert!(proof.verify(&key, id, None, &file).is_err());
        let changed_tag = FileMerkleProof {
            root,
            signature: [1; 32],
        };
        assert!(changed_tag.verify(&key, id, Some(root), &file).is_err());
        assert!(FileMerkleProof::from_wire(Some(&root), None, Some(alg)).is_err());
        assert!(FileMerkleProof::from_wire(Some(&root), Some(&tag), None).is_err());
        assert!(FileMerkleProof::from_wire(Some(&root), Some(&tag), Some("other")).is_err());
        assert!(FileMerkleProof::from_wire(Some(&root[..31]), Some(&tag), Some(alg)).is_err());
        assert!(FileMerkleProof::from_wire(Some(&root), Some(&tag[..31]), Some(alg)).is_err());
        assert!(
            FileMerkleProof::from_wire(None, None, None)
                .unwrap()
                .is_none()
        );
    }
}
