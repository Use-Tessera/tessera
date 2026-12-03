//! SEP-10 web authentication: signing a server's login challenge.
//!
//! A [SEP-10] challenge is a transaction the server builds and signs, with
//! sequence number 0 and only `manage_data` operations. The client proves it
//! controls an account by signing it; the server then issues a session token.
//! A sequence number of 0 can never be valid on chain (every account's
//! sequence starts above it), so signing a challenge moves nothing. What it
//! does grant is a login to that server as the group, so a policy names the
//! servers it trusts, and the challenge must pass every check SEP-10 asks of
//! a client before the signer will sign it.
//!
//! [SEP-10]: https://github.com/stellar/stellar-protocol/blob/master/ecosystem/sep-0010.md

use ed25519_dalek::{Signature, VerifyingKey};
use stellar_xdr::{
    DecoratedSignature, Memo, MuxedAccount, OperationBody, Preconditions, PublicKey, Transaction, TransactionEnvelope,
};

/// A server whose challenges the group may sign.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Server {
    /// The `home_domain` its challenges name, e.g. `testanchor.stellar.org`.
    pub home_domain: String,
    /// The `SIGNING_KEY` from that domain's `stellar.toml`, `G…`.
    pub signing_key: String,
    /// The `web_auth_domain` its challenges must carry, if pinned.
    pub web_auth_domain: Option<String>,
}

/// How far ahead of the signer's clock a challenge may start, in seconds.
pub(crate) const CLOCK_SKEW: u64 = 300;

/// True for envelopes that can only be SEP-10 challenges: v1 transactions
/// with sequence number 0. These are judged by [`check`], never as payments.
pub(crate) fn is_challenge(env: &TransactionEnvelope) -> bool {
    matches!(env, TransactionEnvelope::Tx(e) if e.tx.seq_num.0 == 0)
}

fn key_bytes(address: &str) -> Option<[u8; 32]> {
    match address.parse::<PublicKey>().ok()? {
        PublicKey::PublicKeyTypeEd25519(k) => Some(k.0),
    }
}

fn plain(m: &MuxedAccount) -> Option<String> {
    match m {
        MuxedAccount::Ed25519(k) => Some(PublicKey::PublicKeyTypeEd25519(k.clone()).to_string()),
        MuxedAccount::MuxedEd25519(_) => None,
    }
}

fn signed_by(signatures: &[DecoratedSignature], hash: &[u8; 32], key: &[u8; 32]) -> bool {
    let Ok(vk) = VerifyingKey::from_bytes(key) else { return false };
    let hint = key.get(28..);
    signatures.iter().filter(|s| Some(s.hint.0.as_slice()) == hint).any(|s| {
        <[u8; 64]>::try_from(s.signature.0.as_slice())
            .is_ok_and(|sig| vk.verify_strict(hash, &Signature::from_bytes(&sig)).is_ok())
    })
}

/// Checks a challenge for the group `account` at unix time `now`. `hash` is
/// the transaction hash on the policy's network. Returns every violation;
/// empty means the signer may sign.
pub(crate) fn check(
    servers: &[Server],
    env: &TransactionEnvelope,
    hash: &[u8; 32],
    account: &str,
    now: u64,
) -> Vec<String> {
    let mut v = Vec::new();
    let TransactionEnvelope::Tx(e) = env else {
        v.push("a SEP-10 challenge must be a v1 transaction envelope".into());
        return v;
    };
    if servers.is_empty() {
        v.push("transaction has sequence number 0, so it can only be a SEP-10 challenge, and this policy does not allow signing them (add a [[sep10]] section)".into());
        return v;
    }
    let tx: &Transaction = &e.tx;
    let Some(source) = plain(&tx.source_account) else {
        v.push("challenge source must be a plain G… account, not a muxed one".into());
        return v;
    };
    let Some(server) = servers.iter().find(|s| s.signing_key == source) else {
        v.push(format!("challenge comes from {source}, which is not the signing key of any [[sep10]] server"));
        return v;
    };
    let domain = &server.home_domain;

    let bounds = match &tx.cond {
        Preconditions::Time(t) => Some(t),
        Preconditions::V2(p) => p.time_bounds.as_ref(),
        Preconditions::None => None,
    };
    match bounds {
        None => v.push("challenge has no time bounds".into()),
        Some(t) if t.max_time.0 == 0 => v.push("challenge never expires".into()),
        Some(t) if t.max_time.0 < now => v.push("challenge has expired".into()),
        Some(t) if t.min_time.0 > now.saturating_add(CLOCK_SKEW) => v.push("challenge is not valid yet".into()),
        Some(_) => {}
    }
    match &tx.memo {
        Memo::None | Memo::Id(_) => {}
        _ => v.push("challenge memo must be empty or an ID memo".into()),
    }

    let mut ops = tx.operations.iter();
    match ops.next() {
        None => v.push("challenge has no operations".into()),
        Some(first) => {
            match first.source_account.as_ref().map(plain) {
                Some(Some(s)) if s == account => {}
                Some(Some(s)) => v.push(format!("challenge is for {s}, not the group account")),
                Some(None) => v.push("challenge names a muxed client account; sign for the group's G… account".into()),
                None => v.push("challenge's first operation has no source account".into()),
            }
            match &first.body {
                OperationBody::ManageData(d) => {
                    let name = String::from_utf8_lossy(d.data_name.0.as_slice()).into_owned();
                    if name != format!("{domain} auth") {
                        v.push(format!("challenge is for {name:?}, expected \"{domain} auth\""));
                    }
                    if d.data_value.as_ref().map(|x| x.0.len()) != Some(64) {
                        v.push("challenge nonce must be 64 bytes".into());
                    }
                }
                _ => v.push("challenge's first operation must be manage_data".into()),
            }
        }
    }
    for (i, op) in ops.enumerate() {
        let i = i.saturating_add(1);
        let OperationBody::ManageData(d) = &op.body else {
            v.push(format!("operation {i}: challenges may only contain manage_data"));
            continue;
        };
        let src = op.source_account.as_ref().and_then(plain);
        if src.as_deref() == Some(account) {
            v.push(format!("operation {i}: only the first operation may act for the group"));
        }
        let name = String::from_utf8_lossy(d.data_name.0.as_slice());
        if name == "web_auth_domain" {
            if src.as_deref() != Some(server.signing_key.as_str()) {
                v.push(format!("operation {i}: web_auth_domain must come from the server"));
            }
            if let Some(want) = &server.web_auth_domain {
                let got = d.data_value.as_ref().map(|x| String::from_utf8_lossy(x.0.as_slice()).into_owned());
                if got.as_deref() != Some(want.as_str()) {
                    v.push(format!("operation {i}: web_auth_domain is {got:?}, expected {want:?}"));
                }
            }
        }
    }

    let signed = key_bytes(&server.signing_key).is_some_and(|k| signed_by(&e.signatures, hash, &k));
    if !signed {
        v.push(format!("challenge is not signed by {domain}'s signing key {}", server.signing_key));
    }
    v
}
