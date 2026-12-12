//! Signature suites: THE list of public-key algorithms the bridge verifies
//! for authentication (`docs/pqc-p384.md` §2).
//!
//! Every verifier of a client-held or card-held authentication key goes
//! through [`Suite::verify`]; nothing else in the bridge names a curve or an
//! ML-DSA parameter set. Adding an algorithm means adding it here (id, wire
//! name, key and signature shapes), to the migration CHECK lists that store
//! suite names, and to the clients' copies of this table.
//!
//! | id | name | public key | signature |
//! |---|---|---|---|
//! | `0x01` | `p256` | SEC1 uncompressed, 65 | DER ECDSA / SHA-256, 8..=72 |
//! | `0x02` | `p384` | SEC1 uncompressed, 97 | DER ECDSA / SHA-384, 8..=104 |
//! | `0x44` | `p384-mldsa44` | P-384 point ‖ ML-DSA-44 key (1312) | composite |
//! | `0x65` | `p384-mldsa65` | P-384 point ‖ ML-DSA-65 key (1952) | composite |
//! | `0x87` | `p384-mldsa87` | P-384 point ‖ ML-DSA-87 key (2592) | composite |
//!
//! A composite signature is `len(2, big-endian) ‖ DER ECDSA (len bytes) ‖
//! ML-DSA signature (fixed size)`. Both components sign the same message and
//! **both must verify**: the suite holds while either scheme holds. ML-DSA is
//! FIPS 204 pure ML-DSA with an empty context string, the form Stellar's
//! CAP-0087 host functions verify.
//!
//! Lengths are checked exactly before any key reaches the crypto library:
//! aws-lc-rs would otherwise also accept an X.509 `SubjectPublicKeyInfo`
//! where a raw key is expected, and one key must have one encoding (device
//! keys are unique by their stored hex).

use aws_lc_rs::signature::{
    UnparsedPublicKey, VerificationAlgorithm, ECDSA_P256_SHA256_ASN1, ECDSA_P384_SHA384_ASN1,
    ML_DSA_44, ML_DSA_65, ML_DSA_87,
};

/// SEC1 uncompressed point tag.
const POINT_TAG: u8 = 0x04;
/// Uncompressed P-256 point: `04 ‖ X(32) ‖ Y(32)`.
pub const P256_POINT_LEN: usize = 65;
/// Uncompressed P-384 point: `04 ‖ X(48) ‖ Y(48)`.
pub const P384_POINT_LEN: usize = 97;
/// Longest DER ECDSA signature on P-256.
pub const P256_DER_MAX: usize = 72;
/// Longest DER ECDSA signature on P-384.
pub const P384_DER_MAX: usize = 104;
/// Shortest DER ECDSA signature accepted (two one-byte integers).
pub const DER_MIN: usize = 8;
/// Length prefix of the ECDSA component in a composite signature.
const COMPOSITE_LEN_PREFIX: usize = 2;

/// An ML-DSA parameter set (FIPS 204).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MlDsa {
    L44,
    L65,
    L87,
}

impl MlDsa {
    /// Raw public key length in bytes.
    pub const fn public_key_len(self) -> usize {
        match self {
            MlDsa::L44 => 1312,
            MlDsa::L65 => 1952,
            MlDsa::L87 => 2592,
        }
    }

    /// Signature length in bytes (fixed per parameter set).
    pub const fn signature_len(self) -> usize {
        match self {
            MlDsa::L44 => 2420,
            MlDsa::L65 => 3309,
            MlDsa::L87 => 4627,
        }
    }

    fn algorithm(self) -> &'static dyn VerificationAlgorithm {
        match self {
            MlDsa::L44 => &ML_DSA_44,
            MlDsa::L65 => &ML_DSA_65,
            MlDsa::L87 => &ML_DSA_87,
        }
    }

    /// Pure ML-DSA, empty context, over `msg` under a raw public key.
    pub fn verify(self, public_key: &[u8], msg: &[u8], signature: &[u8]) -> bool {
        if public_key.len() != self.public_key_len() || signature.len() != self.signature_len() {
            return false;
        }
        UnparsedPublicKey::new(self.algorithm(), public_key)
            .verify(msg, signature)
            .is_ok()
    }
}

/// An authentication signature suite.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Suite {
    /// ECDSA P-256 / SHA-256 (the suite of every key enrolled before 043).
    P256,
    /// ECDSA P-384 / SHA-384.
    P384,
    /// ECDSA P-384 / SHA-384 **and** ML-DSA, both required.
    P384MlDsa(MlDsa),
}

/// Every suite, in id order. The migration CHECK lists and the clients'
/// tables are pinned against this.
pub const ALL_SUITES: [Suite; 5] = [
    Suite::P256,
    Suite::P384,
    Suite::P384MlDsa(MlDsa::L44),
    Suite::P384MlDsa(MlDsa::L65),
    Suite::P384MlDsa(MlDsa::L87),
];

impl Suite {
    /// The one-byte id that goes into signed messages.
    pub const fn id(self) -> u8 {
        match self {
            Suite::P256 => 0x01,
            Suite::P384 => 0x02,
            Suite::P384MlDsa(MlDsa::L44) => 0x44,
            Suite::P384MlDsa(MlDsa::L65) => 0x65,
            Suite::P384MlDsa(MlDsa::L87) => 0x87,
        }
    }

    /// The name on the wire and in the database.
    pub const fn name(self) -> &'static str {
        match self {
            Suite::P256 => "p256",
            Suite::P384 => "p384",
            Suite::P384MlDsa(MlDsa::L44) => "p384-mldsa44",
            Suite::P384MlDsa(MlDsa::L65) => "p384-mldsa65",
            Suite::P384MlDsa(MlDsa::L87) => "p384-mldsa87",
        }
    }

    /// Exact match on the wire name; anything else is not a suite.
    pub fn from_name(name: &str) -> Option<Suite> {
        ALL_SUITES.into_iter().find(|s| s.name() == name)
    }

    /// The ML-DSA component, for a hybrid suite.
    pub const fn ml_dsa(self) -> Option<MlDsa> {
        match self {
            Suite::P384MlDsa(p) => Some(p),
            _ => None,
        }
    }

    /// True when a signature under this suite holds against an adversary
    /// with a cryptographically relevant quantum computer.
    pub const fn is_post_quantum(self) -> bool {
        self.ml_dsa().is_some()
    }

    /// Length of the SEC1 point at the head of the public key.
    const fn point_len(self) -> usize {
        match self {
            Suite::P256 => P256_POINT_LEN,
            _ => P384_POINT_LEN,
        }
    }

    const fn der_max(self) -> usize {
        match self {
            Suite::P256 => P256_DER_MAX,
            _ => P384_DER_MAX,
        }
    }

    /// Exact public key length in bytes.
    pub const fn public_key_len(self) -> usize {
        match self.ml_dsa() {
            Some(p) => self.point_len() + p.public_key_len(),
            None => self.point_len(),
        }
    }

    /// Longest signature in bytes.
    pub const fn signature_max_len(self) -> usize {
        match self.ml_dsa() {
            Some(p) => COMPOSITE_LEN_PREFIX + self.der_max() + p.signature_len(),
            None => self.der_max(),
        }
    }

    /// True when `public_key` has this suite's exact shape. Does not check
    /// that the point is on the curve; [`Suite::verify`] does, by failing.
    pub fn public_key_is_well_formed(self, public_key: &[u8]) -> bool {
        public_key.len() == self.public_key_len() && public_key[0] == POINT_TAG
    }

    fn ecdsa_algorithm(self) -> &'static dyn VerificationAlgorithm {
        match self {
            Suite::P256 => &ECDSA_P256_SHA256_ASN1,
            _ => &ECDSA_P384_SHA384_ASN1,
        }
    }

    fn verify_ecdsa(self, point: &[u8], msg: &[u8], der: &[u8]) -> bool {
        if point.len() != self.point_len() || point[0] != POINT_TAG {
            return false;
        }
        if der.len() < DER_MIN || der.len() > self.der_max() {
            return false;
        }
        UnparsedPublicKey::new(self.ecdsa_algorithm(), point)
            .verify(msg, der)
            .is_ok()
    }

    /// Verify `signature` over `msg` under `public_key`. False on any
    /// malformed input; for a hybrid suite, false unless both components
    /// verify (each is evaluated: a caller learns nothing about which failed).
    pub fn verify(self, public_key: &[u8], msg: &[u8], signature: &[u8]) -> bool {
        if !self.public_key_is_well_formed(public_key) {
            return false;
        }
        let Some(param) = self.ml_dsa() else {
            return self.verify_ecdsa(public_key, msg, signature);
        };
        let Some((der, pq_sig)) = split_composite(signature, param) else {
            return false;
        };
        let (point, pq_key) = public_key.split_at(self.point_len());
        let classical = self.verify_ecdsa(point, msg, der);
        let post_quantum = param.verify(pq_key, msg, pq_sig);
        classical & post_quantum
    }
}

/// Split `len(2) ‖ DER ‖ ML-DSA signature` into its components. `None`
/// unless the lengths add up exactly (no trailing bytes, no slack).
fn split_composite(signature: &[u8], param: MlDsa) -> Option<(&[u8], &[u8])> {
    let (prefix, rest) = signature.split_at_checked(COMPOSITE_LEN_PREFIX)?;
    let der_len = usize::from(u16::from_be_bytes([prefix[0], prefix[1]]));
    if rest.len() != der_len + param.signature_len() {
        return None;
    }
    Some(rest.split_at(der_len))
}

/// Assemble a composite signature (test helpers and vectors only: the bridge
/// holds no hybrid signing key).
#[cfg(test)]
pub(crate) fn join_composite(der: &[u8], pq_sig: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(COMPOSITE_LEN_PREFIX + der.len() + pq_sig.len());
    out.extend_from_slice(&(der.len() as u16).to_be_bytes());
    out.extend_from_slice(der);
    out.extend_from_slice(pq_sig);
    out
}

#[cfg(test)]
pub(crate) mod testkeys {
    //! Software signers for every suite, for this crate's tests.
    use super::*;
    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::signature::{
        EcdsaKeyPair, KeyPair, PqdsaKeyPair, ECDSA_P256_SHA256_ASN1_SIGNING,
        ECDSA_P384_SHA384_ASN1_SIGNING, ML_DSA_44_SIGNING, ML_DSA_65_SIGNING, ML_DSA_87_SIGNING,
    };

    pub(crate) struct Signer {
        pub(crate) suite: Suite,
        ec: EcdsaKeyPair,
        pq: Option<PqdsaKeyPair>,
    }

    impl Signer {
        pub(crate) fn generate(suite: Suite) -> Signer {
            let ec_alg = match suite {
                Suite::P256 => &ECDSA_P256_SHA256_ASN1_SIGNING,
                _ => &ECDSA_P384_SHA384_ASN1_SIGNING,
            };
            let ec = EcdsaKeyPair::generate(ec_alg).expect("EC key generation");
            let pq = suite.ml_dsa().map(|p| {
                let alg = match p {
                    MlDsa::L44 => &ML_DSA_44_SIGNING,
                    MlDsa::L65 => &ML_DSA_65_SIGNING,
                    MlDsa::L87 => &ML_DSA_87_SIGNING,
                };
                PqdsaKeyPair::generate(alg).expect("ML-DSA key generation")
            });
            Signer { suite, ec, pq }
        }

        pub(crate) fn public_key(&self) -> Vec<u8> {
            let mut out = self.ec.public_key().as_ref().to_vec();
            if let Some(pq) = &self.pq {
                out.extend_from_slice(pq.public_key().as_ref());
            }
            out
        }

        pub(crate) fn sign(&self, msg: &[u8]) -> Vec<u8> {
            let der = self
                .ec
                .sign(&SystemRandom::new(), msg)
                .expect("ECDSA signing")
                .as_ref()
                .to_vec();
            let Some(pq) = &self.pq else {
                return der;
            };
            let param = self.suite.ml_dsa().expect("hybrid suite");
            let mut pq_sig = vec![0u8; param.signature_len()];
            let n = pq.sign(msg, &mut pq_sig).expect("ML-DSA signing");
            assert_eq!(n, param.signature_len());
            join_composite(&der, &pq_sig)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::testkeys::Signer;
    use super::*;

    #[test]
    fn ids_and_names_are_unique_and_round_trip() {
        let mut ids: Vec<u8> = ALL_SUITES.iter().map(|s| s.id()).collect();
        ids.dedup();
        assert_eq!(ids, [0x01, 0x02, 0x44, 0x65, 0x87]);
        for suite in ALL_SUITES {
            assert_eq!(Suite::from_name(suite.name()), Some(suite));
        }
        assert_eq!(Suite::from_name("P384"), None);
        assert_eq!(Suite::from_name("p384 "), None);
        assert_eq!(Suite::from_name("mldsa65"), None);
        assert_eq!(Suite::from_name(""), None);
    }

    #[test]
    fn shapes_match_fips_204_and_sec1() {
        assert_eq!(Suite::P256.public_key_len(), 65);
        assert_eq!(Suite::P384.public_key_len(), 97);
        assert_eq!(Suite::P384MlDsa(MlDsa::L44).public_key_len(), 97 + 1312);
        assert_eq!(Suite::P384MlDsa(MlDsa::L65).public_key_len(), 97 + 1952);
        assert_eq!(Suite::P384MlDsa(MlDsa::L87).public_key_len(), 97 + 2592);
        assert_eq!(Suite::P256.signature_max_len(), 72);
        assert_eq!(Suite::P384.signature_max_len(), 104);
        assert_eq!(
            Suite::P384MlDsa(MlDsa::L65).signature_max_len(),
            2 + 104 + 3309
        );
        assert!(!Suite::P256.is_post_quantum());
        assert!(!Suite::P384.is_post_quantum());
        assert!(Suite::P384MlDsa(MlDsa::L44).is_post_quantum());
    }

    #[test]
    fn every_suite_verifies_its_own_signature_and_nothing_else() {
        let msg = b"IMPALA-TEST: a message";
        for suite in ALL_SUITES {
            let signer = Signer::generate(suite);
            let key = signer.public_key();
            let sig = signer.sign(msg);
            assert_eq!(key.len(), suite.public_key_len(), "{}", suite.name());
            assert!(sig.len() <= suite.signature_max_len(), "{}", suite.name());
            assert!(suite.verify(&key, msg, &sig), "{}", suite.name());
            assert!(!suite.verify(&key, b"another message", &sig));
            let stranger = Signer::generate(suite).public_key();
            assert!(!suite.verify(&stranger, msg, &sig));
            for other in ALL_SUITES.into_iter().filter(|o| *o != suite) {
                assert!(
                    !other.verify(&key, msg, &sig),
                    "{} accepted a {} signature",
                    other.name(),
                    suite.name()
                );
            }
        }
    }

    /// The hybrid rule: either component alone is worth nothing.
    #[test]
    fn a_hybrid_signature_needs_both_components() {
        let msg = b"IMPALA-TEST: hybrid";
        for param in [MlDsa::L44, MlDsa::L65, MlDsa::L87] {
            let suite = Suite::P384MlDsa(param);
            let signer = Signer::generate(suite);
            let other = Signer::generate(suite);
            let key = signer.public_key();
            let good = signer.sign(msg);
            let foreign = other.sign(msg);
            let (der, pq) = split_composite(&good, param).unwrap();
            let (foreign_der, foreign_pq) = split_composite(&foreign, param).unwrap();

            assert!(suite.verify(&key, msg, &join_composite(der, pq)));
            // A valid ECDSA half with someone else's ML-DSA half, and the reverse.
            assert!(!suite.verify(&key, msg, &join_composite(der, foreign_pq)));
            assert!(!suite.verify(&key, msg, &join_composite(foreign_der, pq)));
            // A stripped signature is not a signature under the hybrid suite,
            // and the ECDSA half is not accepted for the hybrid KEY as p384.
            assert!(!suite.verify(&key, msg, der));
            assert!(!suite.verify(&key, msg, pq));
            assert!(!Suite::P384.verify(&key, msg, der));
            // But it is, as it must be, a valid P-384 signature for the point
            // alone: what keeps that from mattering is the suite id inside
            // every signed message (`mfa::build_device_assertion_message`).
            assert!(Suite::P384.verify(&key[..P384_POINT_LEN], msg, der));
        }
    }

    #[test]
    fn composite_framing_is_exact() {
        let param = MlDsa::L44;
        let suite = Suite::P384MlDsa(param);
        let signer = Signer::generate(suite);
        let key = signer.public_key();
        let msg = b"IMPALA-TEST: framing";
        let good = signer.sign(msg);
        assert!(suite.verify(&key, msg, &good));

        let mut trailing = good.clone();
        trailing.push(0);
        assert!(!suite.verify(&key, msg, &trailing));
        assert!(!suite.verify(&key, msg, &good[..good.len() - 1]));
        assert!(!suite.verify(&key, msg, &[]));
        assert!(!suite.verify(&key, msg, &[0x00]));
        // A length prefix that claims more than is there.
        let mut lying = good.clone();
        lying[0] = 0xFF;
        assert!(!suite.verify(&key, msg, &lying));
        // A zero-length ECDSA component.
        let (_, pq) = split_composite(&good, param).unwrap();
        assert!(!suite.verify(&key, msg, &join_composite(&[], pq)));
    }

    #[test]
    fn malformed_keys_are_refused_before_the_crypto_library() {
        let msg = b"m";
        for suite in ALL_SUITES {
            let signer = Signer::generate(suite);
            let key = signer.public_key();
            let sig = signer.sign(msg);
            // Compressed-point tag, short key, long key.
            let mut compressed = key.clone();
            compressed[0] = 0x02;
            assert!(!suite.verify(&compressed, msg, &sig));
            assert!(!suite.public_key_is_well_formed(&compressed));
            assert!(!suite.verify(&key[..key.len() - 1], msg, &sig));
            let mut long = key.clone();
            long.push(0);
            assert!(!suite.verify(&long, msg, &sig));
            assert!(!suite.verify(&[], msg, &sig));
        }
        // An all-zero "point" has the right shape and is not on the curve.
        let mut off_curve = vec![0u8; P384_POINT_LEN];
        off_curve[0] = POINT_TAG;
        assert!(Suite::P384.public_key_is_well_formed(&off_curve));
        assert!(!Suite::P384.verify(&off_curve, msg, &[0x30; 70]));
    }

    /// aws-lc-rs accepts an X.509 SubjectPublicKeyInfo wherever it accepts a
    /// raw ML-DSA key. The suite must not: one key, one encoding.
    #[test]
    fn an_x509_wrapped_ml_dsa_key_is_not_accepted() {
        use aws_lc_rs::encoding::AsDer;
        use aws_lc_rs::signature::{KeyPair, PqdsaKeyPair, ML_DSA_44_SIGNING};

        let pair = PqdsaKeyPair::generate(&ML_DSA_44_SIGNING).unwrap();
        let msg = b"m";
        let mut sig = vec![0u8; MlDsa::L44.signature_len()];
        pair.sign(msg, &mut sig).unwrap();
        let raw = pair.public_key().as_ref().to_vec();
        let der = pair.public_key().as_der().unwrap();
        assert!(MlDsa::L44.verify(&raw, msg, &sig));
        assert!(!MlDsa::L44.verify(der.as_ref(), msg, &sig));
        // The library itself would have taken it: the length check is ours.
        assert!(UnparsedPublicKey::new(&ML_DSA_44, der.as_ref())
            .verify(msg, &sig)
            .is_ok());
    }

    /// A parameter set is not interchangeable with another.
    #[test]
    fn ml_dsa_parameter_sets_do_not_cross_verify() {
        let msg = b"m";
        let signer = Signer::generate(Suite::P384MlDsa(MlDsa::L65));
        let key = signer.public_key();
        let sig = signer.sign(msg);
        let (_, pq) = split_composite(&sig, MlDsa::L65).unwrap();
        let pq_key = &key[P384_POINT_LEN..];
        assert!(MlDsa::L65.verify(pq_key, msg, pq));
        assert!(!MlDsa::L44.verify(pq_key, msg, pq));
        assert!(!MlDsa::L87.verify(pq_key, msg, pq));
    }
}
