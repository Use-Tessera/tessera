//! Share files sealed by an earlier release must still open.
//!
//! `fixtures/shares-v0.2` (`sealed-v0.2-N.json`, named so the hygiene check
//! never mistakes them for real shares) was written by `tessera keygen` from v0.2.0 (argon2
//! 0.5, chacha20poly1305 0.10), with the production KDF settings. Upgrading the
//! crates that seal shares must never strand an operator's existing files.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing, missing_docs)]

use ed25519_dalek::{Signature, VerifyingKey};
use tessera_core::keys::ShareFile;
use tessera_core::signing;

const DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/shares-v0.2");

fn file(i: usize) -> ShareFile {
    ShareFile::from_json(&std::fs::read_to_string(format!("{DIR}/sealed-v0.2-{i}.json")).unwrap()).unwrap()
}

fn account() -> String {
    std::fs::read_to_string(format!("{DIR}/account.txt")).unwrap().trim().to_owned()
}

#[test]
fn shares_sealed_by_v0_2_open_and_sign() {
    let shares: Vec<_> = (1..=3)
        .map(|i| file(i).open(format!("fixture-passphrase-{i}").as_bytes()).expect("a v0.2 share must open"))
        .collect();
    for s in &shares {
        assert_eq!(s.account(), account());
        assert_eq!((s.threshold(), s.signers()), (2, 3));
    }
    // Any two of them still produce a signature that verifies under the group key.
    let message = [7u8; 32];
    let sig = signing::sign_message_locally(&message, &shares[1..]).unwrap();
    let key = VerifyingKey::from_bytes(&shares[0].group_public_key()).unwrap();
    key.verify_strict(&message, &Signature::from_bytes(&sig)).unwrap();
}

#[test]
fn a_v0_2_share_still_refuses_the_wrong_passphrase() {
    assert!(file(1).open(b"fixture-passphrase-2").is_err());
}
