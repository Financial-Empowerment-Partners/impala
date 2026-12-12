package cardtest

import (
	"encoding/base64"
	"encoding/hex"
	"testing"
)

// The bridge-issued challenge of the shared vector
// (impala-bridge/src/sep10/card_vectors.rs ISSUED) passes the fake card's
// §3.3 parser for the vector card's key, and fails it for another key.
func TestTheFakeCardAcceptsTheSharedVector(t *testing.T) {
	const issued = "AAAAAgAAAADXWpgBgrEKt9VL/tPJZAc6DuFy89qmIyWvAhpo9wdRGgAAAMgAAAAAAAAAAAAAAAEAAAAAa0nSAAAAAABrSdMsAAAAAAAAAAIAAAABAAAAANcvi2UlBeDOTuymwV66i2L4S7EavAkLq6ISVbdVU/2ZAAAACgAAABxhcGktdGVzdG5ldC5leGFtcGxlLmNvbSBhdXRoAAAAAQAAAEBXbHBhV2xwYVdscGFXbHBhV2xwYVdoRWdFNlM1UHdNeE51NnhxUS8yeXRyWWsyVkhZZjFhWDczZ0djUWVqeXZkAAAAAQAAAADXWpgBgrEKt9VL/tPJZAc6DuFy89qmIyWvAhpo9wdRGgAAAAoAAAAPd2ViX2F1dGhfZG9tYWluAAAAAAEAAAAXYXBpLXRlc3RuZXQuZXhhbXBsZS5jb20AAAAAAAAAAAH3B1EaAAAAQEaF82VZmJjfApz9tqEpS/sDsigAZIyf8SHztaUn5LdRCxw14B77qpqeKEGtGbPqepGKw3ZGe4aYXQ5PaJ64VwA="
	env, _ := base64.StdEncoding.DecodeString(issued)
	tx := env[4 : len(env)-4-4-4-64]
	cardKey, _ := hex.DecodeString("d72f8b652505e0ce4eeca6c15eba8b62f84bb11abc090baba21255b75553fd99")
	if sw := validateSep10(tx, cardKey); sw != 0x9000 {
		t.Fatalf("vector refused: SW %04X", sw)
	}
	other := make([]byte, 32)
	if sw := validateSep10(tx, other); sw != 0x6243 {
		t.Fatalf("another key: SW %04X, want 6243", sw)
	}
	server, _ := hex.DecodeString("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
	if sw := validateSep10(tx, server); sw != 0x6243 {
		t.Fatalf("the server key as the card: SW %04X, want 6243", sw)
	}
	bad := append([]byte(nil), tx...)
	bad[44+3] = 1 // seqNum low byte
	if sw := validateSep10(bad, cardKey); sw != 0x6241 {
		t.Fatalf("sequence: SW %04X, want 6241", sw)
	}
}

// The card side's AES-CMAC (its own, not the host's) on the RFC 4493 examples.
func TestTheFakeCardsCMACMatchesRFC4493(t *testing.T) {
	key, _ := hex.DecodeString("2b7e151628aed2a6abf7158809cf4f3c")
	msg, _ := hex.DecodeString("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51" +
		"30c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710")
	for n, want := range map[int]string{
		0: "bb1d6929e95937287fa37d129b756746", 16: "070a16b46b4d4144f79bdd9dd04a287c",
		40: "dfa66747de9ae63030ca32611497c827", 64: "51f0bebf7e3b9d92fc49741779363cfe",
	} {
		if got := hex.EncodeToString(cmac(key, msg[:n])); got != want {
			t.Errorf("len %d: %s, want %s", n, got, want)
		}
	}
}

// selected is a session with the applet selected, for commands sent straight
// to the card's dispatcher.
func selected() *session { return &session{selected: true} }

func swOf(resp []byte) uint16 { return uint16(resp[len(resp)-2])<<8 | uint16(resp[len(resp)-1]) }

// The applet 0.5 read commands, as the applet answers them (ImpalaApplet.java
// INS_GET_PERSONALIZATION, INS_GET_AUTH_KEY, INS_SIGN_AUTH_384;
// docs/pqc-p384.md §4.2 and §5.3).
func TestTheFakeCardAnswersTheAppletsP384Commands(t *testing.T) {
	c := New(t)
	s := selected()

	// GET_PERSONALIZATION: P1 02 is the wide layout, every other P1 the legacy one.
	if r := c.process(s, []byte{0x00, 0x34, 0x02, 0x00}); len(r) != 224+2 || swOf(r) != 0x9000 || r[22] != 0x00 {
		t.Errorf("wide layout: %d bytes, SW %04X, issuerAlg %02x", len(r)-2, swOf(r), r[22])
	}
	for _, p1 := range []byte{0x00, 0x01, 0x03} {
		if r := c.process(s, []byte{0x00, 0x34, p1, 0x00}); len(r) != 159+2 || swOf(r) != 0x9000 {
			t.Errorf("P1 %02x: %d bytes, SW %04X", p1, len(r)-2, swOf(r))
		}
	}

	// GET_AUTH_KEY: 170 bytes (format, key, binding slot), 104 (proof slot).
	key := c.process(s, []byte{0x00, 0x3C, 0x00, 0x00})
	if len(key) != 170+2 || swOf(key) != 0x9000 || key[0] != 0x01 || key[1] != 0x04 || key[98] != 0x30 {
		t.Errorf("GET_AUTH_KEY key: %d bytes, SW %04X", len(key)-2, swOf(key))
	}
	if r := c.process(s, []byte{0x00, 0x3C, 0x01, 0x00}); len(r) != 104+2 || swOf(r) != 0x9000 || r[0] != 0x30 {
		t.Errorf("GET_AUTH_KEY proof: %d bytes, SW %04X", len(r)-2, swOf(r))
	}
	if r := c.process(s, []byte{0x00, 0x3C, 0x02, 0x00}); swOf(r) != 0x6A86 {
		t.Errorf("GET_AUTH_KEY P1 02: SW %04X, want 6A86", swOf(r))
	}

	// SIGN_AUTH_384 checks P1: an unknown form is never signed as the plain one.
	challenge := append([]byte{0x00, 0x3D, 0x00, 0x00, 0x20}, make([]byte, 32)...)
	if r := c.process(s, challenge); swOf(r) != 0x9000 || r[0] != 0x30 || len(r)-2 > 104 {
		t.Errorf("SIGN_AUTH_384: SW %04X, %d bytes", swOf(r), len(r)-2)
	}
	challenge[2] = 0x02
	if r := c.process(s, challenge); swOf(r) != 0x6A86 {
		t.Errorf("SIGN_AUTH_384 P1 02: SW %04X, want 6A86", swOf(r))
	}
	challenge[2] = 0x01
	if r := c.process(s, challenge); swOf(r) != 0x6690 {
		t.Errorf("SIGN_AUTH_384 P1 01 without VERIFY_PIN: SW %04X, want 6690", swOf(r))
	}
	short := []byte{0x00, 0x3D, 0x00, 0x00, 0x07, 1, 2, 3, 4, 5, 6, 7}
	if r := c.process(s, short); swOf(r) != 0x6700 {
		t.Errorf("a 7-byte challenge: SW %04X, want 6700", swOf(r))
	}

	// The policy byte: bit 0x08 with the key.
	if r := c.process(s, []byte{0x00, 0x39, 0x00, 0x00}); swOf(r) != 0x9000 || r[1]&0x08 == 0 {
		t.Errorf("GET_USER_VERIFICATION policy %02x", r[1])
	}

	// A platform without P-384: 0x623D, bit clear, everything else as before.
	none := New(t).WithoutP384()
	for _, ins := range []byte{0x3C, 0x3D} {
		apdu := []byte{0x00, ins, 0x00, 0x00}
		if ins == 0x3D {
			apdu = append(apdu, append([]byte{0x20}, make([]byte, 32)...)...)
		}
		if r := none.process(s, apdu); swOf(r) != 0x623D {
			t.Errorf("INS %02X without P-384: SW %04X, want 623D", ins, swOf(r))
		}
	}
	if r := none.process(s, []byte{0x00, 0x39, 0x00, 0x00}); r[1]&0x08 != 0 {
		t.Errorf("policy %02x reports a key the card does not have", r[1])
	}
	if r := none.process(s, []byte{0x00, 0x34, 0x02, 0x00}); len(r) != 224+2 {
		t.Errorf("a 0.5 card without P-384 still answers the wide layout: %d bytes", len(r)-2)
	}

	// Applet 0.4: the new INS are unknown and P1 is ignored.
	old := New(t)
	old.Minor = 4
	for _, apdu := range [][]byte{{0x00, 0x3C, 0x00, 0x00}, {0x00, 0x3C, 0x01, 0x00}, append([]byte{0x00, 0x3D, 0x00, 0x00, 0x20}, make([]byte, 32)...)} {
		if r := old.process(s, apdu); swOf(r) != 0x6D00 {
			t.Errorf("applet 0.4, INS %02X: SW %04X, want 6D00", apdu[1], swOf(r))
		}
	}
	if r := old.process(s, []byte{0x00, 0x34, 0x02, 0x00}); len(r) != 159+2 {
		t.Errorf("applet 0.4, GET_PERSONALIZATION P1 02: %d bytes, want 159", len(r)-2)
	}
	if r := old.process(s, []byte{0x00, 0x39, 0x00, 0x00}); r[1]&0x08 != 0 {
		t.Errorf("applet 0.4 policy %02x", r[1])
	}
}

// Under a P-384 issuer the legacy layout has no room for the key or the
// certificate: both read as zero there, and the wide layout carries them.
func TestTheFakeCardsLayoutsUnderAP384Issuer(t *testing.T) {
	c := New(t)
	c.IssuerPub = append([]byte{0x04}, make([]byte, 96)...)
	c.IssuerPub[1], c.IssuerPub[96] = 0xAA, 0xBB
	c.Cert = make([]byte, 104)
	c.Cert[0], c.Cert[1], c.Cert[103] = 0x30, 102, 0xCC
	s := selected()
	legacy := c.process(s, []byte{0x00, 0x34, 0x00, 0x00})
	if len(legacy) != 159+2 || !allZero(legacy[22:159]) {
		t.Errorf("legacy layout under a P-384 issuer: %x", legacy)
	}
	wide := c.process(s, []byte{0x00, 0x34, 0x02, 0x00})
	if len(wide) != 224+2 || wide[22] != 0x02 || wide[23] != 0x04 || wide[119] != 0xBB || wide[120] != 0x30 || wide[223] != 0xCC {
		t.Errorf("wide layout under a P-384 issuer: %x", wide)
	}
	// A P-256 issuer: the same bytes in both, left-aligned in the wide slots.
	c.IssuerPub = append([]byte{0x04}, make([]byte, 64)...)
	c.IssuerPub[64] = 0xDD
	c.Cert = c.Cert[:70]
	c.Cert[1] = 68
	legacy = c.process(s, []byte{0x00, 0x34, 0x00, 0x00})
	wide = c.process(s, []byte{0x00, 0x34, 0x02, 0x00})
	if legacy[22] != 0x04 || legacy[86] != 0xDD || legacy[87] != 0x30 ||
		wide[22] != 0x01 || wide[23] != 0x04 || wide[87] != 0xDD || !allZero(wide[88:120]) || wide[120] != 0x30 || !allZero(wide[190:224]) {
		t.Errorf("P-256 issuer:\nlegacy %x\nwide   %x", legacy, wide)
	}
}
