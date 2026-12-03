//! SEP-10 challenges: signed only for listed servers, and only when well formed.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing, missing_docs)]

use ed25519_dalek::{Signer, SigningKey};
use tessera_core::stellar::{Network, account_id, attach_signature, transaction_hash};
use tessera_core::xdr::*;
use tessera_policy::Policy;

const NOW: u64 = 1_791_249_500;
const GROUP: [u8; 32] = [9; 32];
const DOMAIN: &str = "anchor.example.com";

fn server() -> SigningKey {
    SigningKey::from_bytes(&[42; 32])
}

fn server_address() -> String {
    account_id(&server().verifying_key().to_bytes())
}

fn group() -> String {
    account_id(&GROUP)
}

fn policy_with(extra: &str) -> Policy {
    let base = include_str!("../../../examples/policy.toml");
    Policy::from_toml(&format!("{base}\n{extra}")).unwrap()
}

fn policy() -> Policy {
    policy_with(&format!(
        "[[sep10]]\nhome_domain = \"{DOMAIN}\"\nsigning_key = \"{}\"\nweb_auth_domain = \"auth.example.com\"\n",
        server_address()
    ))
}

fn data(source: [u8; 32], name: &str, value: &[u8]) -> Operation {
    Operation {
        source_account: Some(MuxedAccount::Ed25519(Uint256(source))),
        body: OperationBody::ManageData(ManageDataOp {
            data_name: String64(name.as_bytes().to_vec().try_into().unwrap()),
            data_value: Some(DataValue(value.to_vec().try_into().unwrap())),
        }),
    }
}

struct Challenge {
    source: [u8; 32],
    seq: i64,
    min: u64,
    max: u64,
    ops: Vec<Operation>,
}

impl Challenge {
    fn new() -> Self {
        let s = server().verifying_key().to_bytes();
        Self {
            source: s,
            seq: 0,
            min: NOW - 10,
            max: NOW + 890,
            ops: vec![
                data(GROUP, &format!("{DOMAIN} auth"), &[b'n'; 64]),
                data(s, "web_auth_domain", b"auth.example.com"),
            ],
        }
    }

    fn unsigned(self) -> TransactionEnvelope {
        TransactionEnvelope::Tx(TransactionV1Envelope {
            tx: Transaction {
                source_account: MuxedAccount::Ed25519(Uint256(self.source)),
                fee: 200,
                seq_num: SequenceNumber(self.seq),
                cond: Preconditions::Time(TimeBounds { min_time: TimePoint(self.min), max_time: TimePoint(self.max) }),
                memo: Memo::None,
                operations: self.ops.try_into().unwrap(),
                ext: TransactionExt::V0,
            },
            signatures: VecM::default(),
        })
    }

    fn signed_by(self, key: &SigningKey, network: &str) -> TransactionEnvelope {
        let mut env = self.unsigned();
        let hash = transaction_hash(&Network::from_name(network), &env).unwrap();
        let sig = key.sign(&hash).to_bytes();
        attach_signature(&mut env, &key.verifying_key().to_bytes(), &sig).unwrap();
        env
    }

    fn signed(self) -> TransactionEnvelope {
        self.signed_by(&server(), "testnet")
    }
}

fn violations(p: &Policy, env: &TransactionEnvelope) -> Vec<String> {
    p.evaluate_envelope(env, &group(), NOW, |_, _| 0).violations
}

fn refused(env: &TransactionEnvelope, needle: &str) {
    let v = violations(&policy(), env);
    assert!(v.iter().any(|m| m.contains(needle)), "expected {needle:?} in {v:?}");
}

#[test]
fn a_well_formed_challenge_from_a_listed_server_is_signed() {
    let env = Challenge::new().signed();
    assert!(Policy::is_sep10_challenge(&env));
    let d = policy().evaluate_envelope(&env, &group(), NOW, |_, _| 0);
    assert!(d.approved(), "{:?}", d.violations);
    assert!(d.spend.is_empty(), "a challenge spends nothing");
}

#[test]
fn without_a_sep10_section_challenges_are_refused() {
    let v = violations(&policy_with(""), &Challenge::new().signed());
    assert!(v.iter().any(|m| m.contains("add a [[sep10]] section")), "{v:?}");
}

#[test]
fn a_server_not_in_the_policy_is_refused() {
    let other = SigningKey::from_bytes(&[7; 32]);
    let mut c = Challenge::new();
    c.source = other.verifying_key().to_bytes();
    refused(&c.signed_by(&other, "testnet"), "not the signing key of any [[sep10]] server");
}

#[test]
fn the_server_signature_is_required_and_checked() {
    refused(&Challenge::new().unsigned(), "not signed by anchor.example.com's signing key");
    let imposter = SigningKey::from_bytes(&[8; 32]);
    refused(&Challenge::new().signed_by(&imposter, "testnet"), "not signed by");
    // Signed for another network: the hash differs, so the signature fails.
    refused(&Challenge::new().signed_by(&server(), "mainnet"), "not signed by");
}

#[test]
fn the_challenge_must_name_the_servers_home_domain() {
    let mut c = Challenge::new();
    c.ops[0] = data(GROUP, "evil.example auth", &[b'n'; 64]);
    refused(&c.signed(), "expected \"anchor.example.com auth\"");
}

#[test]
fn the_nonce_must_be_64_bytes() {
    let mut c = Challenge::new();
    c.ops[0] = data(GROUP, &format!("{DOMAIN} auth"), &[b'n'; 8]);
    refused(&c.signed(), "nonce must be 64 bytes");
}

#[test]
fn expired_unbounded_and_future_challenges_are_refused() {
    let mut c = Challenge::new();
    c.max = NOW - 1;
    refused(&c.signed(), "expired");
    let mut c = Challenge::new();
    c.max = 0;
    refused(&c.signed(), "never expires");
    let mut c = Challenge::new();
    c.min = NOW + 3_600;
    refused(&c.signed(), "not valid yet");
}

#[test]
fn a_challenge_for_another_account_is_refused() {
    let mut c = Challenge::new();
    c.ops[0] = data([3; 32], &format!("{DOMAIN} auth"), &[b'n'; 64]);
    refused(&c.signed(), "not the group account");
}

#[test]
fn only_the_first_operation_may_act_for_the_group() {
    let mut c = Challenge::new();
    c.ops.push(data(GROUP, "client_domain", b"wallet.example.com"));
    refused(&c.signed(), "only the first operation may act for the group");
}

#[test]
fn anything_but_manage_data_is_refused() {
    let mut c = Challenge::new();
    c.ops.push(Operation {
        source_account: None,
        body: OperationBody::Payment(PaymentOp {
            destination: MuxedAccount::Ed25519(Uint256([7; 32])),
            asset: Asset::Native,
            amount: 1,
        }),
    });
    refused(&c.signed(), "may only contain manage_data");
}

#[test]
fn a_pinned_web_auth_domain_must_match() {
    let mut c = Challenge::new();
    c.ops[1] = data(server().verifying_key().to_bytes(), "web_auth_domain", b"phish.example.com");
    refused(&c.signed(), "web_auth_domain is");
}

#[test]
fn ordinary_transactions_are_still_judged_as_transactions() {
    // Sequence 1 is a normal transaction from the server's account: the source
    // check refuses it, exactly as before SEP-10 support existed.
    let mut c = Challenge::new();
    c.seq = 1;
    let v = violations(&policy(), &c.signed());
    assert!(v.iter().any(|m| m.contains("is not the group account")), "{v:?}");
    assert!(v.iter().any(|m| m.contains("manage_data is not allowed")), "{v:?}");
}

#[test]
fn bad_sep10_entries_are_rejected_when_loading() {
    let base = include_str!("../../../examples/policy.toml");
    let load = |extra: &str| Policy::from_toml(&format!("{base}\n{extra}")).map(|_| ()).unwrap_err().to_string();
    assert!(load("[[sep10]]\nhome_domain = \"a.example\"\nsigning_key = \"nope\"\n").contains("signing_key"));
    let key = server_address();
    let twice = format!(
        "[[sep10]]\nhome_domain = \"a.example\"\nsigning_key = \"{key}\"\n[[sep10]]\nhome_domain = \"a.example\"\nsigning_key = \"{key}\"\n"
    );
    assert!(load(&twice).contains("listed twice"));
    assert!(load(&format!("[[sep10]]\nhome_domain = \"a b\"\nsigning_key = \"{key}\"\n")).contains("home_domain"));
}
