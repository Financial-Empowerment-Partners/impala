//! Which key a card's sign-in signatures verify under, and the card's P-384
//! authentication key (`docs/pqc-p384.md` §4).
//!
//! Applet 0.5 cards hold a second EC key, on P-384, for `SIGN_AUTH_384` and
//! PIN proofs. Two cross-signatures, made on the card at personalization,
//! bind it to the card's certified P-256 key, its account and its card id:
//!
//! ```text
//! AKEY_A = "IMPALA-AKEY:" ‖ 0x01 ‖ accountId(16) ‖ cardId(16) ‖ authPub(97)   142 bytes
//! AKEY_B = "IMPALA-AKEY:" ‖ 0x02 ‖ accountId(16) ‖ cardId(16) ‖ ecPub(65)     110 bytes
//! bindingSig = ECDSA-P256-SHA256(card EC key,   AKEY_A)   ASN.1 DER
//! proofSig   = ECDSA-P384-SHA384(card auth key, AKEY_B)   ASN.1 DER
//! ```
//!
//! The bridge rebuilds both messages (never from client bytes) and verifies
//! both before the key is stored (`PUT /card/auth-key`).
//!
//! **No downgrade**: [`CardSigningKey::from_row`] is the one place that
//! decides which key a card signs in with. A card row with an authentication
//! key verifies under that key only; its P-256 key is then good for transfers
//! and certificates, never for a sign-in or a PIN proof.

use axum::http::StatusCode;
use uuid::Uuid;

use crate::constants::{
    CARD_AKEY_A_LEN, CARD_AKEY_B_LEN, CARD_AKEY_DOMAIN_PREFIX, CARD_AKEY_KIND_BINDING,
    CARD_AKEY_KIND_PROOF,
};
use crate::error::AppError;
use crate::sigsuite::{Suite, DER_MIN, P256_DER_MAX, P256_POINT_LEN, P384_DER_MAX, P384_POINT_LEN};

/// The machine-readable refusal for every authentication-key binding failure.
pub const INVALID_AUTH_KEY_BINDING: &str = "invalid_auth_key_binding";

/// The key a card's sign-in signature and PIN proof are verified under.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CardSigningKey {
    pub suite: Suite,
    pub key: Vec<u8>,
}

impl CardSigningKey {
    /// A card's P-256 key (a card with no authentication key).
    pub fn p256(ec_pubkey: &[u8]) -> Self {
        CardSigningKey {
            suite: Suite::P256,
            key: ec_pubkey.to_vec(),
        }
    }

    /// From the `card` row: the authentication key when the row has one,
    /// otherwise the P-256 key. `None` when the chosen column is not hex (a
    /// corrupt row verifies nothing; it never falls back to the other key).
    pub fn from_row(ec_pubkey_hex: &str, auth_pubkey_hex: Option<&str>) -> Option<Self> {
        match auth_pubkey_hex.map(str::trim).filter(|s| !s.is_empty()) {
            Some(auth) => Some(CardSigningKey {
                suite: Suite::P384,
                key: hex::decode(auth).ok()?,
            }),
            None => Some(CardSigningKey::p256(
                &hex::decode(ec_pubkey_hex.trim()).ok()?,
            )),
        }
    }

    /// Which of the two signatures a client sent is the one this card is
    /// verified under (`docs/pqc-p384.md` §4.4). An applet 0.5 card signs
    /// every challenge with both of its keys and the client sends both: the
    /// P-256 one in the field every client has always sent, the P-384 one in
    /// its `_p384` twin. A card with an authentication key is verified under
    /// the P-384 field ONLY; a card without one under the P-256 field.
    ///
    /// - the field this key needs is present: that value;
    /// - neither is present: `Ok(None)` (the client offered nothing);
    /// - only the other one is present: `Err` — a signature the client
    ///   presented is never silently dropped, and a P-256 signature for a
    ///   card that has a P-384 key is the downgrade this refuses.
    ///
    /// An empty string is an absent field.
    pub fn presented<'a>(
        &self,
        p256: Option<&'a str>,
        p384: Option<&'a str>,
    ) -> Result<Option<&'a str>, AppError> {
        let p256 = p256.filter(|s| !s.is_empty());
        let p384 = p384.filter(|s| !s.is_empty());
        let (wanted, other) = match self.suite {
            Suite::P256 => (p256, p384),
            _ => (p384, p256),
        };
        match (wanted, other) {
            (Some(sig), _) => Ok(Some(sig)),
            (None, None) => Ok(None),
            (None, Some(_)) => Err(AppError::Unauthorized),
        }
    }

    /// Verify `signature` over `msg` under this key's suite.
    pub fn verify(&self, msg: &[u8], signature: &[u8]) -> bool {
        self.suite.verify(&self.key, msg, signature)
    }
}

/// `AKEY_A`: what the card's P-256 key signs.
pub fn akey_a(
    account: &Uuid,
    card_id: &[u8; 16],
    auth_pub: &[u8; P384_POINT_LEN],
) -> [u8; CARD_AKEY_A_LEN] {
    let mut m = [0u8; CARD_AKEY_A_LEN];
    m[..12].copy_from_slice(CARD_AKEY_DOMAIN_PREFIX);
    m[12] = CARD_AKEY_KIND_BINDING;
    m[13..29].copy_from_slice(account.as_bytes());
    m[29..45].copy_from_slice(card_id);
    m[45..].copy_from_slice(auth_pub);
    m
}

/// `AKEY_B`: what the card's P-384 authentication key signs.
pub fn akey_b(
    account: &Uuid,
    card_id: &[u8; 16],
    ec_pub: &[u8; P256_POINT_LEN],
) -> [u8; CARD_AKEY_B_LEN] {
    let mut m = [0u8; CARD_AKEY_B_LEN];
    m[..12].copy_from_slice(CARD_AKEY_DOMAIN_PREFIX);
    m[12] = CARD_AKEY_KIND_PROOF;
    m[13..29].copy_from_slice(account.as_bytes());
    m[29..45].copy_from_slice(card_id);
    m[45..].copy_from_slice(ec_pub);
    m
}

/// Both cross-signatures verify over the messages rebuilt from these inputs.
pub fn verify_binding(
    account: &Uuid,
    card_id: &[u8; 16],
    ec_pub: &[u8; P256_POINT_LEN],
    auth_pub: &[u8; P384_POINT_LEN],
    binding_sig_der: &[u8],
    proof_sig_der: &[u8],
) -> bool {
    let a = akey_a(account, card_id, auth_pub);
    let b = akey_b(account, card_id, ec_pub);
    // Evaluate both so the time taken does not say which one failed.
    let binding_ok = Suite::P256.verify(ec_pub, &a, binding_sig_der);
    let proof_ok = Suite::P384.verify(auth_pub, &b, proof_sig_der);
    binding_ok & proof_ok
}

/// The verified fields of a `PUT /card/auth-key`, normalized for storage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CardAuthKeyBinding {
    pub auth_pubkey_hex: String,
    pub binding_sig_hex: String,
    pub proof_sig_hex: String,
}

fn refuse(message: &str) -> AppError {
    AppError::coded(StatusCode::BAD_REQUEST, INVALID_AUTH_KEY_BINDING, message)
}

fn is_lower_hex(s: &str) -> bool {
    s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// A trimmed DER signature as lowercase hex, `DER_MIN..=max` bytes.
fn der_hex(s: &str, max: usize) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) || s.len() < DER_MIN * 2 || s.len() > max * 2 || !is_lower_hex(s)
    {
        return None;
    }
    hex::decode(s).ok()
}

/// Parse and verify the fields of `PUT /card/auth-key` against the account,
/// the card id and the EC key STORED on the card row. Anything that is not
/// exactly right is 400 `invalid_auth_key_binding`.
pub fn check_auth_key_fields(
    account_id: &str,
    card_id: &str,
    ec_pubkey_hex: &str,
    auth_pubkey_hex: &str,
    binding_sig_hex: &str,
    proof_sig_hex: &str,
) -> Result<CardAuthKeyBinding, AppError> {
    if auth_pubkey_hex.len() != P384_POINT_LEN * 2 || !is_lower_hex(auth_pubkey_hex) {
        return Err(refuse(
            "auth_pubkey must be 194 lowercase hex characters (an uncompressed P-384 point)",
        ));
    }
    let auth_pub: [u8; P384_POINT_LEN] = hex::decode(auth_pubkey_hex)
        .ok()
        .and_then(|b| b.try_into().ok())
        .filter(|p: &[u8; P384_POINT_LEN]| p[0] == 0x04)
        .ok_or_else(|| refuse("auth_pubkey must be an uncompressed P-384 point"))?;
    let binding_der = der_hex(binding_sig_hex, P256_DER_MAX).ok_or_else(|| {
        refuse("auth_binding_sig must be 16-144 lowercase hex characters (trimmed DER)")
    })?;
    let proof_der = der_hex(proof_sig_hex, P384_DER_MAX).ok_or_else(|| {
        refuse("auth_proof_sig must be 16-208 lowercase hex characters (trimmed DER)")
    })?;
    let account = Uuid::parse_str(account_id)
        .map_err(|_| refuse("a card with an authentication key requires a UUID account id"))?;
    let card: [u8; 16] = hex::decode(card_id)
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| {
            refuse("a card with an authentication key requires a 32-hex (16-byte) card_id")
        })?;
    let ec_pub: [u8; P256_POINT_LEN] = hex::decode(ec_pubkey_hex)
        .ok()
        .and_then(|b| b.try_into().ok())
        .filter(|p: &[u8; P256_POINT_LEN]| p[0] == 0x04)
        .ok_or_else(|| {
            refuse("a card with an authentication key requires the 130-hex uncompressed ec_pubkey")
        })?;

    if !verify_binding(
        &account,
        &card,
        &ec_pub,
        &auth_pub,
        &binding_der,
        &proof_der,
    ) {
        return Err(refuse(
            "the authentication key cross-signatures do not verify for this account, card and EC key",
        ));
    }
    Ok(CardAuthKeyBinding {
        auth_pubkey_hex: auth_pubkey_hex.to_string(),
        binding_sig_hex: binding_sig_hex.to_string(),
        proof_sig_hex: proof_sig_hex.to_string(),
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::sigsuite::testkeys::Signer;

    pub(crate) const ACCOUNT: &str = "00112233-4455-6677-8899-aabbccddeeff";
    pub(crate) const CARD_ID: &str = "a0a1a2a3a4a5a6a7a8a9aaabacadaeaf";

    /// A software "card": a P-256 key, a P-384 key and both cross-signatures.
    pub(crate) struct TestCard {
        pub(crate) ec: Signer,
        pub(crate) auth: Signer,
        pub(crate) ec_hex: String,
        pub(crate) auth_hex: String,
        pub(crate) binding_hex: String,
        pub(crate) proof_hex: String,
    }

    pub(crate) fn test_card(account_id: &str, card_id: &str) -> TestCard {
        let ec = Signer::generate(Suite::P256);
        let auth = Signer::generate(Suite::P384);
        let account = Uuid::parse_str(account_id).unwrap();
        let card: [u8; 16] = hex::decode(card_id).unwrap().try_into().unwrap();
        let ec_pub: [u8; 65] = ec.public_key().try_into().unwrap();
        let auth_pub: [u8; 97] = auth.public_key().try_into().unwrap();
        let binding = ec.sign(&akey_a(&account, &card, &auth_pub));
        let proof = auth.sign(&akey_b(&account, &card, &ec_pub));
        TestCard {
            ec_hex: hex::encode(ec_pub),
            auth_hex: hex::encode(auth_pub),
            binding_hex: hex::encode(binding),
            proof_hex: hex::encode(proof),
            ec,
            auth,
        }
    }

    fn check(c: &TestCard, account: &str, card: &str) -> Result<CardAuthKeyBinding, AppError> {
        check_auth_key_fields(
            account,
            card,
            &c.ec_hex,
            &c.auth_hex,
            &c.binding_hex,
            &c.proof_hex,
        )
    }

    #[test]
    fn message_layouts_are_fixed() {
        let account = Uuid::parse_str(ACCOUNT).unwrap();
        let card: [u8; 16] = hex::decode(CARD_ID).unwrap().try_into().unwrap();
        let a = akey_a(&account, &card, &[0x33; 97]);
        let b = akey_b(&account, &card, &[0x22; 65]);
        assert_eq!(a.len(), 12 + 1 + 16 + 16 + 97);
        assert_eq!(b.len(), 12 + 1 + 16 + 16 + 65);
        assert_eq!(&a[..12], b"IMPALA-AKEY:");
        assert_eq!(hex::encode(&a[..12]), "494d50414c412d414b45593a");
        assert_eq!((a[12], b[12]), (0x01, 0x02));
        assert_eq!(&a[13..29], account.as_bytes());
        assert_eq!(&a[29..45], &card);
        assert_eq!(&a[45..], &[0x33; 97]);
        assert_eq!(&b[..12], &a[..12]);
        assert_eq!(&b[13..45], &a[13..45]);
        assert_eq!(&b[45..], &[0x22; 65]);
        // Never the Stellar key's tag: an SKEY signature is not an AKEY one.
        assert_ne!(
            CARD_AKEY_DOMAIN_PREFIX,
            crate::constants::STELLAR_SKEY_DOMAIN_PREFIX
        );
        // AKEY_B and SKEY_B are the same length; the tag is what tells them apart.
        assert_eq!(CARD_AKEY_B_LEN, crate::constants::STELLAR_SKEY_B_LEN);
    }

    /// The shared vectors (`scripts/check-shared-vectors.sh`, the card SDK's
    /// `AuthKeySdkTest`): the account and card id of the SKEY vectors, the
    /// P-384 generator as authPub and the P-256 generator as ecPub.
    #[test]
    fn akey_messages_match_the_shared_vectors() {
        #[rustfmt::skip]
        const AKEY_A: &str = "494d50414c412d414b45593a0100112233445566778899aabbccddeeffa0a1a2a3a4a5a6a7a8a9aaabacadaeaf04aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab73617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f";
        #[rustfmt::skip]
        const AKEY_B: &str = "494d50414c412d414b45593a0200112233445566778899aabbccddeeffa0a1a2a3a4a5a6a7a8a9aaabacadaeaf046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c2964fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5";
        let account = Uuid::parse_str(ACCOUNT).unwrap();
        let card: [u8; 16] = hex::decode(CARD_ID).unwrap().try_into().unwrap();
        let p384_g: [u8; 97] = hex::decode(&AKEY_A[90..]).unwrap().try_into().unwrap();
        let p256_g: [u8; 65] = hex::decode(crate::offline::signable::tests::G_POINT_HEX)
            .unwrap()
            .try_into()
            .unwrap();
        assert_eq!(hex::encode(akey_a(&account, &card, &p384_g)), AKEY_A);
        assert_eq!(hex::encode(akey_b(&account, &card, &p256_g)), AKEY_B);
        // The P-384 generator is a point on the curve; the vector is not a typo.
        assert!(p384_g.starts_with(&[0x04, 0xaa, 0x87, 0xca, 0x22]));
    }

    #[test]
    fn a_genuine_binding_verifies_and_is_stored_as_sent() {
        let c = test_card(ACCOUNT, CARD_ID);
        let b = check(&c, ACCOUNT, CARD_ID).unwrap();
        assert_eq!(b.auth_pubkey_hex, c.auth_hex);
        assert_eq!(b.binding_sig_hex, c.binding_hex);
        assert_eq!(b.proof_sig_hex, c.proof_hex);
    }

    #[test]
    fn the_binding_is_to_this_account_this_card_and_this_ec_key() {
        let c = test_card(ACCOUNT, CARD_ID);
        assert!(check(&c, "00112233-4455-6677-8899-aabbccddee00", CARD_ID).is_err());
        assert!(check(&c, ACCOUNT, "b0a1a2a3a4a5a6a7a8a9aaabacadaeaf").is_err());
        // Another card's EC key on the row (the request never supplies it).
        let other = test_card(ACCOUNT, CARD_ID);
        assert!(check_auth_key_fields(
            ACCOUNT,
            CARD_ID,
            &other.ec_hex,
            &c.auth_hex,
            &c.binding_hex,
            &c.proof_hex
        )
        .is_err());
        // A key the card's EC key vouches for but whose holder did not prove
        // possession (someone else's proof), and the reverse.
        assert!(check_auth_key_fields(
            ACCOUNT,
            CARD_ID,
            &c.ec_hex,
            &c.auth_hex,
            &c.binding_hex,
            &other.proof_hex
        )
        .is_err());
        assert!(check_auth_key_fields(
            ACCOUNT,
            CARD_ID,
            &c.ec_hex,
            &c.auth_hex,
            &other.binding_hex,
            &c.proof_hex
        )
        .is_err());
        // Swapped signatures.
        assert!(check_auth_key_fields(
            ACCOUNT,
            CARD_ID,
            &c.ec_hex,
            &c.auth_hex,
            &c.proof_hex,
            &c.binding_hex
        )
        .is_err());
    }

    #[test]
    fn malformed_fields_are_refused_with_the_one_code() {
        let c = test_card(ACCOUNT, CARD_ID);
        let cases: Vec<(String, String, String)> = vec![
            (
                c.auth_hex.to_uppercase(),
                c.binding_hex.clone(),
                c.proof_hex.clone(),
            ),
            (
                c.auth_hex[..192].to_string(),
                c.binding_hex.clone(),
                c.proof_hex.clone(),
            ),
            (
                format!("02{}", &c.auth_hex[2..]),
                c.binding_hex.clone(),
                c.proof_hex.clone(),
            ),
            (c.ec_hex.clone(), c.binding_hex.clone(), c.proof_hex.clone()),
            (c.auth_hex.clone(), String::new(), c.proof_hex.clone()),
            (c.auth_hex.clone(), c.binding_hex.clone(), String::new()),
            (
                c.auth_hex.clone(),
                format!("{}00", c.binding_hex),
                c.proof_hex.clone(),
            ),
            (c.auth_hex.clone(), c.binding_hex.clone(), "ab".repeat(105)),
            (c.auth_hex.clone(), "ab".repeat(73), c.proof_hex.clone()),
        ];
        for (auth, binding, proof) in cases {
            let err = check_auth_key_fields(ACCOUNT, CARD_ID, &c.ec_hex, &auth, &binding, &proof)
                .unwrap_err();
            let body = format!("{err:?}");
            assert!(body.contains(INVALID_AUTH_KEY_BINDING), "{body}");
        }
        assert!(check(&c, "not-a-uuid", CARD_ID).is_err());
        assert!(check(&c, ACCOUNT, "00112233").is_err());
    }

    /// The no-downgrade rule lives here and nowhere else.
    #[test]
    fn a_card_with_an_authentication_key_verifies_under_it_only() {
        let c = test_card(ACCOUNT, CARD_ID);
        let msg = b"IMPALA-AUTH: a challenge";
        let by_ec = c.ec.sign(msg);
        let by_auth = c.auth.sign(msg);

        let legacy = CardSigningKey::from_row(&c.ec_hex, None).unwrap();
        assert_eq!(legacy.suite, Suite::P256);
        assert!(legacy.verify(msg, &by_ec));
        assert!(!legacy.verify(msg, &by_auth));
        // An empty column is no key (CHAR padding, an old NULL-as-empty row).
        assert_eq!(
            CardSigningKey::from_row(&c.ec_hex, Some("  ")).unwrap(),
            legacy
        );

        let upgraded = CardSigningKey::from_row(&c.ec_hex, Some(&c.auth_hex)).unwrap();
        assert_eq!(upgraded.suite, Suite::P384);
        assert!(upgraded.verify(msg, &by_auth));
        assert!(
            !upgraded.verify(msg, &by_ec),
            "a P-256 sign-in for a P-384 card"
        );

        // Which wire field each card is verified under.
        assert_eq!(
            legacy.presented(Some("aa"), Some("bb")).unwrap(),
            Some("aa")
        );
        assert_eq!(legacy.presented(Some("aa"), None).unwrap(), Some("aa"));
        assert_eq!(
            upgraded.presented(Some("aa"), Some("bb")).unwrap(),
            Some("bb")
        );
        assert_eq!(upgraded.presented(None, Some("bb")).unwrap(), Some("bb"));
        // Nothing offered is nothing; an empty string is nothing.
        assert_eq!(legacy.presented(None, None).unwrap(), None);
        assert_eq!(upgraded.presented(Some(""), Some("")).unwrap(), None);
        // The downgrade: only a P-256 signature for a card with a P-384 key.
        assert!(upgraded.presented(Some("aa"), None).is_err());
        assert!(upgraded.presented(Some("aa"), Some("")).is_err());
        // And the mirror: a presented signature is never silently dropped.
        assert!(legacy.presented(None, Some("bb")).is_err());

        // A corrupt authentication key verifies nothing; it never falls back.
        assert!(CardSigningKey::from_row(&c.ec_hex, Some("zz")).is_none());
        let truncated = CardSigningKey::from_row(&c.ec_hex, Some(&c.auth_hex[..100])).unwrap();
        assert!(!truncated.verify(msg, &by_auth));
        assert!(!truncated.verify(msg, &by_ec));
    }
}
