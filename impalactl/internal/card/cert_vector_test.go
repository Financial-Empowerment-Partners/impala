package card

import (
	"bytes"
	"crypto/elliptic"
	"encoding/hex"
	"testing"
)

// The repo's shared CERT golden vector (impala-card/sdk TransferProtocolGoldenTest.kt,
// impala-bridge src/handlers/card_auth.rs; scripts/check-shared-vectors.sh
// requires these literals here too): programId a0..af, account
// 00112233-4455-6677-8899-aabbccddeeff, USDC, the card key = the P-256
// generator.
const (
	goldenCertMessageHex = "494d50414c412d434552543a01a0a1a2a3a4a5a6a7a8a9aaabacadaeaf00112233445566778899aabbccddeeff55534443046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c2964fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5"
	goldenCertIDHex      = "82cb580b058873f2554b100cfee07bc7ef7fa5def3ddc477e333f2f60258b77b"
)

func TestCertMessageMatchesTheSharedGoldenVector(t *testing.T) {
	program := unhex(t, "a0a1a2a3a4a5a6a7a8a9aaabacadaeaf")
	account := unhex(t, "00112233445566778899aabbccddeeff")
	currency, ok := CurrencyTag("USDC")
	if !ok {
		t.Fatal("USDC tag")
	}
	p := elliptic.P256().Params()
	pub := append([]byte{0x04}, p.Gx.FillBytes(make([]byte, 32))...)
	pub = append(pub, p.Gy.FillBytes(make([]byte, 32))...)
	msg, err := CertMessage(CertVersionP256, program, account, currency, pub)
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(msg); got != goldenCertMessageHex {
		t.Errorf("CERT message\n got %s\nwant %s", got, goldenCertMessageHex)
	}
	id, err := CertID(CertVersionP256, program, account, currency, pub)
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(id); got != goldenCertIDHex {
		t.Errorf("cert id %s, want %s", got, goldenCertIDHex)
	}
}

// The P-384 vectors (docs/pqc-p384.md §4.3 and §5.2; impala-card/sdk
// TransferProtocolGoldenTest.kt and AuthKeySdkTest.kt, impala-bridge
// src/offline/signable.rs and src/cardkey.rs; scripts/check-shared-vectors.sh
// requires these literals here too, each on one line): the certificate
// message of a P-384 issuer is the CERT vector above with version byte 0x02;
// the two AKEY messages use the account and card id of the SKEY vectors, the
// P-384 generator as authPub and the P-256 generator as ecPub.
const (
	goldenCertV2MessageHex = "494d50414c412d434552543a02a0a1a2a3a4a5a6a7a8a9aaabacadaeaf00112233445566778899aabbccddeeff55534443046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c2964fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5"
	goldenCertV2IDHex      = "4920434f5a147ce4560b8498ab845d06e1692c02bad40483e8e94f864b880f4c"
	goldenAKeyTagHex       = "494d50414c412d414b45593a"
	goldenAKeyAHex         = "494d50414c412d414b45593a0100112233445566778899aabbccddeeffa0a1a2a3a4a5a6a7a8a9aaabacadaeaf04aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab73617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f"
	goldenAKeyBHex         = "494d50414c412d414b45593a0200112233445566778899aabbccddeeffa0a1a2a3a4a5a6a7a8a9aaabacadaeaf046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c2964fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5"
)

func generator(c elliptic.Curve) []byte {
	p := c.Params()
	n := (p.BitSize + 7) / 8
	pub := append([]byte{0x04}, p.Gx.FillBytes(make([]byte, n))...)
	return append(pub, p.Gy.FillBytes(make([]byte, n))...)
}

func TestCertMessageVersion2MatchesTheSharedGoldenVector(t *testing.T) {
	program := unhex(t, "a0a1a2a3a4a5a6a7a8a9aaabacadaeaf")
	account := unhex(t, "00112233445566778899aabbccddeeff")
	currency, _ := CurrencyTag("USDC")
	pub := generator(elliptic.P256())
	if CertVersionFor(IssuerAlgP384) != 0x02 || CertVersionFor(IssuerAlgP256) != 0x01 || CertVersionFor("") != 0x01 {
		t.Fatal("the CERT version follows the issuer's curve: 0x02 for p384, 0x01 otherwise")
	}
	msg, err := CertMessage(CertVersionFor(IssuerAlgP384), program, account, currency, pub)
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(msg); got != goldenCertV2MessageHex {
		t.Errorf("CERT v2 message\n got %s\nwant %s", got, goldenCertV2MessageHex)
	}
	id, err := CertID(CertVersionP384, program, account, currency, pub)
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(id); got != goldenCertV2IDHex {
		t.Errorf("cert v2 id %s, want %s", got, goldenCertV2IDHex)
	}
	// The two versions differ in exactly the version byte.
	v1 := unhex(t, goldenCertMessageHex)
	v1[12] = 0x02
	if !bytes.Equal(v1, msg) {
		t.Error("CERT v2 is not CERT v1 with version byte 0x02")
	}
	if _, err := CertMessage(0x03, program, account, currency, pub); err == nil {
		t.Error("an unknown CERT version was built")
	}
}

func TestAKeyMessagesMatchTheSharedGoldenVectors(t *testing.T) {
	account := unhex(t, "00112233445566778899aabbccddeeff")
	cardID := unhex(t, "a0a1a2a3a4a5a6a7a8a9aaabacadaeaf")
	a, err := AuthBindingMessage(account, cardID, generator(elliptic.P384()))
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(a); got != goldenAKeyAHex || len(a) != 142 {
		t.Errorf("AKEY_A (%d bytes)\n got %s\nwant %s", len(a), got, goldenAKeyAHex)
	}
	b, err := AuthProofMessage(account, cardID, generator(elliptic.P256()))
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(b); got != goldenAKeyBHex || len(b) != 110 {
		t.Errorf("AKEY_B (%d bytes)\n got %s\nwant %s", len(b), got, goldenAKeyBHex)
	}
	if !bytes.HasPrefix(a, unhex(t, goldenAKeyTagHex)) || !bytes.HasPrefix(b, unhex(t, goldenAKeyTagHex)) || string(unhex(t, goldenAKeyTagHex)) != "IMPALA-AKEY:" {
		t.Error("the AKEY tag is not IMPALA-AKEY:")
	}
	// A key of the wrong curve is never put into either message.
	if _, err := AuthBindingMessage(account, cardID, generator(elliptic.P256())); err == nil {
		t.Error("AKEY_A took a 65-byte key")
	}
	if _, err := AuthProofMessage(account, cardID, generator(elliptic.P384())); err == nil {
		t.Error("AKEY_B took a 97-byte key")
	}
}
