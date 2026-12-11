//! In-process tests against the soroban-env-host 30 emulator.
//!
//! The signer is the RustCrypto `ml-dsa` crate, keys derived from fixed
//! seeds and signatures made with the deterministic variant, so every run
//! signs the same bytes. Snapshots are off (`env()`): the contract has no
//! state and no events, so a snapshot would record nothing but the ledger
//! defaults.
extern crate std;

use ml_dsa::{MlDsa44, MlDsa65, MlDsa87, MlDsaParams, SigningKey, B32};
use soroban_sdk::{testutils::EnvTestConfig, Bytes, BytesN, Env, InvokeError};
use std::vec::Vec;

use super::*;

/// What a `try_` call yields when the invocation fails in the host rather
/// than with one of the contract's own errors: the observed result of a
/// signature that does not verify.
const HOST_REJECTED: Result<Error, InvokeError> = Err(InvokeError::Abort);

fn env() -> Env {
    Env::new_with_config(EnvTestConfig {
        capture_snapshot_at_drop: false,
    })
}

fn client(env: &Env) -> PqVerifierClient<'_> {
    PqVerifierClient::new(env, &env.register(PqVerifier, ()))
}

/// A test key pair from a one-byte seed, and its raw FIPS 204 public key.
struct Signer<P: MlDsaParams> {
    key: SigningKey<P>,
}

impl<P: MlDsaParams> Signer<P> {
    fn new(seed: u8) -> Self {
        Self {
            key: SigningKey::<P>::from_seed(&B32::from([seed; 32])),
        }
    }

    fn public_key(&self) -> Vec<u8> {
        self.key
            .expanded_key()
            .verifying_key()
            .encode()
            .as_slice()
            .to_vec()
    }

    /// Pure ML-DSA with the given context string.
    fn sign_with_context(&self, message: &[u8], context: &[u8]) -> Vec<u8> {
        self.key
            .expanded_key()
            .sign_deterministic(message, context)
            .expect("context fits")
            .encode()
            .as_slice()
            .to_vec()
    }

    /// Pure ML-DSA, empty context: the form Impala signs.
    fn sign(&self, message: &[u8]) -> Vec<u8> {
        self.sign_with_context(message, &[])
    }
}

fn bytes(env: &Env, b: &[u8]) -> Bytes {
    Bytes::from_slice(env, b)
}

fn flip(b: &[u8], index: usize) -> Vec<u8> {
    let mut v = b.to_vec();
    v[index] ^= 0x01;
    v
}

fn hex(b: &[u8]) -> std::string::String {
    b.iter().map(|x| std::format!("{x:02x}")).collect()
}

const MESSAGE: &[u8] = b"impala pq-verifier test message";

// ---------------------------------------------------------------------------
// verify
// ---------------------------------------------------------------------------

/// Everything `verify` must do at one level: accept the valid signature and
/// reject each single change to message, signature and key.
fn check_level<P: MlDsaParams>(level: u32, public_key_len: usize, signature_len: usize) {
    let env = env();
    let client = client(&env);
    let signer = Signer::<P>::new(level as u8);
    let public_key = signer.public_key();
    let signature = signer.sign(MESSAGE);
    assert_eq!(public_key.len(), public_key_len);
    assert_eq!(signature.len(), signature_len);

    let pk = bytes(&env, &public_key);
    let msg = bytes(&env, MESSAGE);
    let sig = bytes(&env, &signature);

    // Valid.
    assert_eq!(client.try_verify(&level, &pk, &msg, &sig), Ok(Ok(())));
    client.verify(&level, &pk, &msg, &sig);

    // Tampered message.
    assert_eq!(
        client.try_verify(&level, &pk, &bytes(&env, &flip(MESSAGE, 0)), &sig),
        Err(HOST_REJECTED)
    );
    // Empty message.
    assert_eq!(
        client.try_verify(&level, &pk, &Bytes::new(&env), &sig),
        Err(HOST_REJECTED)
    );
    // Tampered signature: first byte, last byte.
    for index in [0, signature.len() - 1] {
        assert_eq!(
            client.try_verify(&level, &pk, &msg, &bytes(&env, &flip(&signature, index))),
            Err(HOST_REJECTED)
        );
    }
    // Another key of the same level.
    let other = Signer::<P>::new(0xEE);
    assert_eq!(
        client.try_verify(&level, &bytes(&env, &other.public_key()), &msg, &sig),
        Err(HOST_REJECTED)
    );
    // Tampered key.
    assert_eq!(
        client.try_verify(&level, &bytes(&env, &flip(&public_key, 40)), &msg, &sig),
        Err(HOST_REJECTED)
    );
    // A signature made with a context string is not the pure, empty-context
    // signature the contract verifies.
    let with_context = signer.sign_with_context(MESSAGE, b"ctx");
    assert_eq!(
        client.try_verify(&level, &pk, &msg, &bytes(&env, &with_context)),
        Err(HOST_REJECTED)
    );
}

#[test]
fn verify_ml_dsa_44() {
    check_level::<MlDsa44>(44, 1312, 2420);
}

#[test]
fn verify_ml_dsa_65() {
    check_level::<MlDsa65>(65, 1952, 3309);
}

#[test]
fn verify_ml_dsa_87() {
    check_level::<MlDsa87>(87, 2592, 4627);
}

#[test]
#[should_panic(expected = "Error(Crypto, InvalidInput)")]
fn verify_traps_on_a_bad_signature() {
    let env = env();
    let client = client(&env);
    let signer = Signer::<MlDsa65>::new(1);
    let signature = signer.sign(MESSAGE);
    client.verify(
        &65,
        &bytes(&env, &signer.public_key()),
        &bytes(&env, b"another message"),
        &bytes(&env, &signature),
    );
}

#[test]
fn verify_rejects_unsupported_levels() {
    let env = env();
    let client = client(&env);
    let signer = Signer::<MlDsa65>::new(1);
    let pk = bytes(&env, &signer.public_key());
    let msg = bytes(&env, MESSAGE);
    let sig = bytes(&env, &signer.sign(MESSAGE));
    // 0x44 / 0x65 / 0x87 are suite ids, not levels: 68, 101 and 135 are
    // refused by `verify`.
    for level in [0, 1, 2, 43, 45, 64, 66, 86, 88, 0x44, 0x65, 0x87, u32::MAX] {
        assert_eq!(
            client.try_verify(&level, &pk, &msg, &sig),
            Err(Ok(Error::UnsupportedLevel)),
            "level {level}"
        );
    }
}

#[test]
fn verify_rejects_wrong_lengths() {
    let env = env();
    let client = client(&env);
    let msg = bytes(&env, MESSAGE);
    for (level, public_key_len, signature_len) in [
        (44u32, 1312usize, 2420usize),
        (65, 1952, 3309),
        (87, 2592, 4627),
    ] {
        let pk = bytes(&env, &std::vec![0u8; public_key_len]);
        let sig = bytes(&env, &std::vec![0u8; signature_len]);
        for bad in [0, 1, public_key_len - 1, public_key_len + 1] {
            assert_eq!(
                client.try_verify(&level, &bytes(&env, &std::vec![0u8; bad]), &msg, &sig),
                Err(Ok(Error::BadPublicKeyLength)),
                "level {level}, public key of {bad}"
            );
        }
        for bad in [0, 1, signature_len - 1, signature_len + 1] {
            assert_eq!(
                client.try_verify(&level, &pk, &msg, &bytes(&env, &std::vec![0u8; bad])),
                Err(Ok(Error::BadSignatureLength)),
                "level {level}, signature of {bad}"
            );
        }
    }
}

#[test]
fn verify_rejects_a_key_and_signature_of_another_level() {
    let env = env();
    let client = client(&env);
    let signer = Signer::<MlDsa44>::new(1);
    let pk = bytes(&env, &signer.public_key());
    let msg = bytes(&env, MESSAGE);
    let sig = bytes(&env, &signer.sign(MESSAGE));
    assert_eq!(client.try_verify(&44, &pk, &msg, &sig), Ok(Ok(())));
    assert_eq!(
        client.try_verify(&65, &pk, &msg, &sig),
        Err(Ok(Error::BadPublicKeyLength))
    );
    assert_eq!(
        client.try_verify(&87, &pk, &msg, &sig),
        Err(Ok(Error::BadPublicKeyLength))
    );
}

// ---------------------------------------------------------------------------
// Device assertion message
// ---------------------------------------------------------------------------

/// SHA-384 of the UTF-8 string "00112233-4455-6677-8899-aabbccddeeff"
/// (`python3 -c "import hashlib; print(hashlib.sha384(b'00112233-4455-6677-8899-aabbccddeeff').hexdigest())"`).
const VECTOR_ACCOUNT_HASH: [u8; 48] = [
    0xe7, 0x42, 0xfb, 0xe6, 0x76, 0x34, 0x96, 0x36, 0x9f, 0xea, 0xfa, 0x79, 0x50, 0x60, 0x34, 0x7c,
    0x18, 0x7c, 0xe2, 0x98, 0x19, 0xf5, 0x76, 0x35, 0x76, 0x5d, 0x81, 0x25, 0x46, 0xe1, 0x3d, 0xfc,
    0x82, 0x15, 0xf2, 0xfc, 0xcc, 0x2c, 0x2b, 0x55, 0xb1, 0x55, 0xfd, 0xff, 0xee, 0xf7, 0x3a, 0x8a,
];
const VECTOR_CHALLENGE: [u8; 32] = [0x07; 32];

/// The pinned version-2 message for suite 0x65, purpose 2, the account hash
/// and challenge above. Computed outside this crate:
///
/// ```text
/// python3 -c "import hashlib; print((b'IMPALA-DKEY:' + bytes([2, 0x65, 2])
///   + hashlib.sha384(b'00112233-4455-6677-8899-aabbccddeeff').digest() + bytes([7])*32).hex())"
/// ```
const VECTOR_MESSAGE_HEX: &str = "494d50414c412d444b45593a026502e742fbe6763496369feafa795060347c187ce29819f57635765d812546e13dfc8215f2fccc2c2b55b155fdffeef73a8a0707070707070707070707070707070707070707070707070707070707070707";

#[test]
fn device_assertion_message_matches_the_pinned_vector() {
    let message = device_assertion_message(0x65, 2, &VECTOR_ACCOUNT_HASH, &VECTOR_CHALLENGE);
    assert_eq!(message.len(), 95);
    assert_eq!(hex(&message), VECTOR_MESSAGE_HEX);
}

#[test]
fn device_assertion_message_layout() {
    let account_hash: [u8; 48] = core::array::from_fn(|i| 0x80 + i as u8);
    let challenge: [u8; 32] = core::array::from_fn(|i| 0x10 + i as u8);
    let message = device_assertion_message(0x87, 0x04, &account_hash, &challenge);
    assert_eq!(&message[..12], b"IMPALA-DKEY:");
    assert_eq!(message[12], 0x02);
    assert_eq!(message[13], 0x87);
    assert_eq!(message[14], 0x04);
    assert_eq!(&message[15..63], &account_hash);
    assert_eq!(&message[63..95], &challenge);
}

#[test]
fn every_field_changes_the_message() {
    let base = device_assertion_message(0x65, 2, &VECTOR_ACCOUNT_HASH, &VECTOR_CHALLENGE);
    let mut account_hash = VECTOR_ACCOUNT_HASH;
    account_hash[47] ^= 1;
    let mut challenge = VECTOR_CHALLENGE;
    challenge[0] ^= 1;
    assert_ne!(
        base,
        device_assertion_message(0x44, 2, &VECTOR_ACCOUNT_HASH, &VECTOR_CHALLENGE)
    );
    assert_ne!(
        base,
        device_assertion_message(0x65, 3, &VECTOR_ACCOUNT_HASH, &VECTOR_CHALLENGE)
    );
    assert_ne!(
        base,
        device_assertion_message(0x65, 2, &account_hash, &VECTOR_CHALLENGE)
    );
    assert_ne!(
        base,
        device_assertion_message(0x65, 2, &VECTOR_ACCOUNT_HASH, &challenge)
    );
}

#[test]
fn suite_ids_map_to_levels() {
    assert_eq!(level_for_suite(0x44), Ok(44));
    assert_eq!(level_for_suite(0x65), Ok(65));
    assert_eq!(level_for_suite(0x87), Ok(87));
    // p256, p384, the decimal levels, and neighbours.
    for suite in [
        0,
        0x01,
        0x02,
        44,
        65,
        87,
        0x43,
        0x45,
        0x66,
        0x88,
        0x144,
        u32::MAX,
    ] {
        assert_eq!(
            level_for_suite(suite),
            Err(Error::UnsupportedSuite),
            "{suite}"
        );
    }
}

// ---------------------------------------------------------------------------
// verify_device_assertion
// ---------------------------------------------------------------------------

/// The message as a signer builds it, written out here rather than taken from
/// the contract's own function.
fn signer_side_message(
    suite: u8,
    purpose: u8,
    account_hash: &[u8; 48],
    challenge: &[u8; 32],
) -> Vec<u8> {
    let mut m = Vec::new();
    m.extend_from_slice(b"IMPALA-DKEY:");
    m.push(0x02);
    m.push(suite);
    m.push(purpose);
    m.extend_from_slice(account_hash);
    m.extend_from_slice(challenge);
    m
}

fn check_device_assertion<P: MlDsaParams>(suite: u32) {
    let env = env();
    let client = client(&env);
    let signer = Signer::<P>::new(suite as u8);
    let purpose = 2u32;
    let message = signer_side_message(
        suite as u8,
        purpose as u8,
        &VECTOR_ACCOUNT_HASH,
        &VECTOR_CHALLENGE,
    );
    assert_eq!(message.len(), 95);
    let signature = signer.sign(&message);

    let account_hash = BytesN::from_array(&env, &VECTOR_ACCOUNT_HASH);
    let challenge = BytesN::from_array(&env, &VECTOR_CHALLENGE);
    let pk = bytes(&env, &signer.public_key());
    let sig = bytes(&env, &signature);

    // Valid.
    assert_eq!(
        client.try_verify_device_assertion(&suite, &purpose, &account_hash, &challenge, &pk, &sig),
        Ok(Ok(()))
    );
    client.verify_device_assertion(&suite, &purpose, &account_hash, &challenge, &pk, &sig);

    // The same signature is also a plain signature over the 95 bytes.
    let level = level_for_suite(suite).unwrap();
    assert_eq!(
        client.try_verify(&level, &pk, &bytes(&env, &message), &sig),
        Ok(Ok(()))
    );

    // Another purpose (every other defined one, and an undefined one).
    for other in [1u32, 3, 4, 255] {
        assert_eq!(
            client.try_verify_device_assertion(
                &suite,
                &other,
                &account_hash,
                &challenge,
                &pk,
                &sig
            ),
            Err(HOST_REJECTED),
            "purpose {other}"
        );
    }
    // Another account.
    let mut other_hash = VECTOR_ACCOUNT_HASH;
    other_hash[0] ^= 1;
    assert_eq!(
        client.try_verify_device_assertion(
            &suite,
            &purpose,
            &BytesN::from_array(&env, &other_hash),
            &challenge,
            &pk,
            &sig
        ),
        Err(HOST_REJECTED)
    );
    // Another challenge.
    let mut other_challenge = VECTOR_CHALLENGE;
    other_challenge[31] ^= 1;
    assert_eq!(
        client.try_verify_device_assertion(
            &suite,
            &purpose,
            &account_hash,
            &BytesN::from_array(&env, &other_challenge),
            &pk,
            &sig
        ),
        Err(HOST_REJECTED)
    );
    // Another suite: the key and signature no longer have that suite's
    // lengths, so the contract refuses before the host is asked.
    for other in [0x44u32, 0x65, 0x87] {
        if other != suite {
            assert_eq!(
                client.try_verify_device_assertion(
                    &other,
                    &purpose,
                    &account_hash,
                    &challenge,
                    &pk,
                    &sig
                ),
                Err(Ok(Error::BadPublicKeyLength)),
                "suite {other:#x}"
            );
        }
    }
    // A signature over the message with another suite byte, same key: the
    // suite id inside the signed bytes is checked, not only the key length.
    for other in [0x02u8, 0x44, 0x65, 0x87] {
        if u32::from(other) != suite {
            let wrong = signer.sign(&signer_side_message(
                other,
                purpose as u8,
                &VECTOR_ACCOUNT_HASH,
                &VECTOR_CHALLENGE,
            ));
            assert_eq!(
                client.try_verify_device_assertion(
                    &suite,
                    &purpose,
                    &account_hash,
                    &challenge,
                    &pk,
                    &bytes(&env, &wrong)
                ),
                Err(HOST_REJECTED),
                "signed suite byte {other:#x}"
            );
        }
    }
    // A version-1 shaped message (p256 layout) under the same key.
    let mut v1 = Vec::new();
    v1.extend_from_slice(b"IMPALA-DKEY:");
    v1.push(0x01);
    v1.push(purpose as u8);
    v1.extend_from_slice(&VECTOR_ACCOUNT_HASH[..32]);
    v1.extend_from_slice(&VECTOR_CHALLENGE);
    assert_eq!(
        client.try_verify_device_assertion(
            &suite,
            &purpose,
            &account_hash,
            &challenge,
            &pk,
            &bytes(&env, &signer.sign(&v1))
        ),
        Err(HOST_REJECTED)
    );
    // Tampered signature, another key.
    assert_eq!(
        client.try_verify_device_assertion(
            &suite,
            &purpose,
            &account_hash,
            &challenge,
            &pk,
            &bytes(&env, &flip(&signature, 100))
        ),
        Err(HOST_REJECTED)
    );
    let other_key = Signer::<P>::new(0xEE);
    assert_eq!(
        client.try_verify_device_assertion(
            &suite,
            &purpose,
            &account_hash,
            &challenge,
            &bytes(&env, &other_key.public_key()),
            &sig
        ),
        Err(HOST_REJECTED)
    );
}

#[test]
fn device_assertion_p384_mldsa44() {
    check_device_assertion::<MlDsa44>(0x44);
}

#[test]
fn device_assertion_p384_mldsa65() {
    check_device_assertion::<MlDsa65>(0x65);
}

#[test]
fn device_assertion_p384_mldsa87() {
    check_device_assertion::<MlDsa87>(0x87);
}

#[test]
#[should_panic(expected = "Error(Crypto, InvalidInput)")]
fn device_assertion_traps_on_a_bad_signature() {
    let env = env();
    let client = client(&env);
    let signer = Signer::<MlDsa65>::new(1);
    let signature = signer.sign(&signer_side_message(
        0x65,
        2,
        &VECTOR_ACCOUNT_HASH,
        &VECTOR_CHALLENGE,
    ));
    client.verify_device_assertion(
        &0x65,
        &3,
        &BytesN::from_array(&env, &VECTOR_ACCOUNT_HASH),
        &BytesN::from_array(&env, &VECTOR_CHALLENGE),
        &bytes(&env, &signer.public_key()),
        &bytes(&env, &signature),
    );
}

#[test]
fn device_assertion_rejects_bad_suite_purpose_and_lengths() {
    let env = env();
    let client = client(&env);
    let signer = Signer::<MlDsa65>::new(1);
    let signature = signer.sign(&signer_side_message(
        0x65,
        2,
        &VECTOR_ACCOUNT_HASH,
        &VECTOR_CHALLENGE,
    ));
    let account_hash = BytesN::from_array(&env, &VECTOR_ACCOUNT_HASH);
    let challenge = BytesN::from_array(&env, &VECTOR_CHALLENGE);
    let pk = bytes(&env, &signer.public_key());
    let sig = bytes(&env, &signature);

    // p256, p384, the decimal level, a value whose low byte is a suite id.
    for suite in [0u32, 0x01, 0x02, 65, 0x165, u32::MAX] {
        assert_eq!(
            client.try_verify_device_assertion(&suite, &2, &account_hash, &challenge, &pk, &sig),
            Err(Ok(Error::UnsupportedSuite)),
            "suite {suite:#x}"
        );
    }
    // 0x102 must not be read as purpose 2.
    for purpose in [0u32, 256, 0x102, u32::MAX] {
        assert_eq!(
            client.try_verify_device_assertion(
                &0x65,
                &purpose,
                &account_hash,
                &challenge,
                &pk,
                &sig
            ),
            Err(Ok(Error::BadPurpose)),
            "purpose {purpose}"
        );
    }
    // The composite key (P-384 point ‖ ML-DSA key) and the composite
    // signature are not what this entry point takes.
    let mut composite_key = std::vec![0x04u8; 97];
    composite_key.extend_from_slice(&signer.public_key());
    assert_eq!(
        client.try_verify_device_assertion(
            &0x65,
            &2,
            &account_hash,
            &challenge,
            &bytes(&env, &composite_key),
            &sig
        ),
        Err(Ok(Error::BadPublicKeyLength))
    );
    let mut composite_signature =
        std::vec![0x00u8, 0x08, 0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01];
    composite_signature.extend_from_slice(&signature);
    assert_eq!(
        client.try_verify_device_assertion(
            &0x65,
            &2,
            &account_hash,
            &challenge,
            &pk,
            &bytes(&env, &composite_signature)
        ),
        Err(Ok(Error::BadSignatureLength))
    );
}

// ---------------------------------------------------------------------------
// Artifact gate
// ---------------------------------------------------------------------------

/// The built WASM, not the native contract, in the pinned host: it loads,
/// links the three ML-DSA host functions and gives the same answers.
///
/// ```text
/// PQ_VERIFIER_WASM=$PWD/target/wasm32v1-none/release/soroban_impala_pq_verifier.wasm \
///   cargo test wasm_artifact_verifies_in_pinned_host -- --ignored
/// ```
#[test]
#[ignore = "needs PQ_VERIFIER_WASM (the release WASM from `stellar contract build`)"]
fn wasm_artifact_verifies_in_pinned_host() {
    let path = std::env::var("PQ_VERIFIER_WASM").expect("PQ_VERIFIER_WASM is not set");
    let wasm = std::fs::read(&path).expect("read PQ_VERIFIER_WASM");
    let env = env();
    let client = PqVerifierClient::new(&env, &env.register(wasm.as_slice(), ()));
    let msg = bytes(&env, MESSAGE);

    fn level<P: MlDsaParams>(env: &Env, client: &PqVerifierClient, level: u32, msg: &Bytes) {
        let signer = Signer::<P>::new(level as u8);
        let pk = bytes(env, &signer.public_key());
        let signature = signer.sign(MESSAGE);
        assert_eq!(
            client.try_verify(&level, &pk, msg, &bytes(env, &signature)),
            Ok(Ok(()))
        );
        assert_eq!(
            client.try_verify(&level, &pk, msg, &bytes(env, &flip(&signature, 7))),
            Err(HOST_REJECTED)
        );
    }
    level::<MlDsa44>(&env, &client, 44, &msg);
    level::<MlDsa65>(&env, &client, 65, &msg);
    level::<MlDsa87>(&env, &client, 87, &msg);

    let signer = Signer::<MlDsa65>::new(1);
    let pk = bytes(&env, &signer.public_key());
    let sig = bytes(
        &env,
        &signer.sign(&signer_side_message(
            0x65,
            2,
            &VECTOR_ACCOUNT_HASH,
            &VECTOR_CHALLENGE,
        )),
    );
    let account_hash = BytesN::from_array(&env, &VECTOR_ACCOUNT_HASH);
    let challenge = BytesN::from_array(&env, &VECTOR_CHALLENGE);
    assert_eq!(
        client.try_verify_device_assertion(&0x65, &2, &account_hash, &challenge, &pk, &sig),
        Ok(Ok(()))
    );
    assert_eq!(
        client.try_verify_device_assertion(&0x65, &3, &account_hash, &challenge, &pk, &sig),
        Err(HOST_REJECTED)
    );
    assert_eq!(
        client.try_verify(&66, &pk, &msg, &sig),
        Err(Ok(Error::UnsupportedLevel))
    );
    assert_eq!(
        client.try_verify_device_assertion(&0x02, &2, &account_hash, &challenge, &pk, &sig),
        Err(Ok(Error::UnsupportedSuite))
    );
    assert_eq!(
        client.try_verify_device_assertion(&0x65, &256, &account_hash, &challenge, &pk, &sig),
        Err(Ok(Error::BadPurpose))
    );
    assert_eq!(
        client.try_verify(&65, &pk, &msg, &bytes(&env, &[0u8; 10])),
        Err(Ok(Error::BadSignatureLength))
    );
    assert_eq!(
        client.try_verify(&65, &bytes(&env, &[0u8; 10]), &msg, &sig),
        Err(Ok(Error::BadPublicKeyLength))
    );
}
