#!/usr/bin/env bash
# Shared card ⇄ bridge golden vectors (contract-addendum.md §A.11;
# impala-card/docs/transfer-protocol.md §4). Every literal must appear,
# verbatim, in every file that pins it — so neither the card SDK nor the
# bridge (nor a client that composes transfers) can drift from the shared
# byte formats without failing CI. Run from any directory.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

CERT=494d50414c412d434552543a01a0a1a2a3a4a5a6a7a8a9aaabacadaeaf00112233445566778899aabbccddeeff55534443046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c2964fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5
XFER=494d50414c412d584645523a01a0a1a2a3a4a5a6a7a8a9aaabacadaeaf000000000000000100112233445566778899aabbccddeeffffeeddccbbaa9988776655443322110055534443000003e8000000000000000000000001
TRANSFER_ID=6b3c272189bde62d55636e21b345929c1c077d008bb533af44f813adf56b67b9
CERT_ID=82cb580b058873f2554b100cfee07bc7ef7fa5def3ddc477e333f2f60258b77b

SDK_GOLDEN=impala-card/sdk/src/jvmTest/kotlin/com/impala/sdk/TransferProtocolGoldenTest.kt

# SEP-10 with card-held keys (docs/sep10-card-keys.md): the login challenge the
# bridge issues to the deterministic simulator card, that challenge signed by
# the applet, and the applet's two registration cross-signatures. The bridge
# builds and verifies them in Rust; the card SDK and the applet sign and
# verify them on the JVM.
SEP10_ISSUED=AAAAAgAAAADXWpgBgrEKt9VL/tPJZAc6DuFy89qmIyWvAhpo9wdRGgAAAMgAAAAAAAAAAAAAAAEAAAAAa0nSAAAAAABrSdMsAAAAAAAAAAIAAAABAAAAANcvi2UlBeDOTuymwV66i2L4S7EavAkLq6ISVbdVU/2ZAAAACgAAABxhcGktdGVzdG5ldC5leGFtcGxlLmNvbSBhdXRoAAAAAQAAAEBXbHBhV2xwYVdscGFXbHBhV2xwYVdoRWdFNlM1UHdNeE51NnhxUS8yeXRyWWsyVkhZZjFhWDczZ0djUWVqeXZkAAAAAQAAAADXWpgBgrEKt9VL/tPJZAc6DuFy89qmIyWvAhpo9wdRGgAAAAoAAAAPd2ViX2F1dGhfZG9tYWluAAAAAAEAAAAXYXBpLXRlc3RuZXQuZXhhbXBsZS5jb20AAAAAAAAAAAH3B1EaAAAAQEaF82VZmJjfApz9tqEpS/sDsigAZIyf8SHztaUn5LdRCxw14B77qpqeKEGtGbPqepGKw3ZGe4aYXQ5PaJ64VwA=
SEP10_CARD_SIGNED=AAAAAgAAAADXWpgBgrEKt9VL/tPJZAc6DuFy89qmIyWvAhpo9wdRGgAAAMgAAAAAAAAAAAAAAAEAAAAAa0nSAAAAAABrSdMsAAAAAAAAAAIAAAABAAAAANcvi2UlBeDOTuymwV66i2L4S7EavAkLq6ISVbdVU/2ZAAAACgAAABxhcGktdGVzdG5ldC5leGFtcGxlLmNvbSBhdXRoAAAAAQAAAEBXbHBhV2xwYVdscGFXbHBhV2xwYVdoRWdFNlM1UHdNeE51NnhxUS8yeXRyWWsyVkhZZjFhWDczZ0djUWVqeXZkAAAAAQAAAADXWpgBgrEKt9VL/tPJZAc6DuFy89qmIyWvAhpo9wdRGgAAAAoAAAAPd2ViX2F1dGhfZG9tYWluAAAAAAEAAAAXYXBpLXRlc3RuZXQuZXhhbXBsZS5jb20AAAAAAAAAAAL3B1EaAAAAQEaF82VZmJjfApz9tqEpS/sDsigAZIyf8SHztaUn5LdRCxw14B77qpqeKEGtGbPqepGKw3ZGe4aYXQ5PaJ64VwBVU/2ZAAAAQD5j/mz4dfCycHkSai6dC23Xdio+GWlmCMT7i2qFmqUVrF0IsVp8Gq7w6REyFvr8gDG9VzN+TPEC+bBFAT7CIQk=
SEP10_CARD_ADDRESS=GDLS7C3FEUC6BTSO5STMCXV2RNRPQS5RDK6ASC5LUIJFLN2VKP6ZTXHF
SEP10_BINDING_SIG=304502202b495a9b4142dc317624626ad108d4896c12a97af1a1372e9a7b0f29adcaeb49022100fde245243f8e85f3c60a013d3423d514499cd65fa46d9b26622712ea13b90603
SEP10_PROOF_SIG=6da881be63f5dc8c56e103625c67d5c89fc5c88a53629b7884775d522a763beffba92b3107031f2e0ead000068049e4bc3633b4de6428073eb429100f2e7e705
SEP10_SKEY_TAG=494d50414c412d534b45593a

# MFA domain tags (docs/mfa-card-pin-biometrics.md §8): the card PIN proof tag
# "IMPALA-APIN:" and the phone device-key tag "IMPALA-DKEY:", pinned in hex on
# the card side (impala-lib) and the bridge side so neither can drift.
MFA_PIN_TAG=494d50414c412d4150494e3a
MFA_DKEY_TAG=494d50414c412d444b45593a
LIB_MFA=impala-lib/src/test/java/com/payala/impala/card/CardSignInTest.kt
BRIDGE_CONSTANTS=impala-bridge/src/constants.rs
# impalactl signs the same device-key message (its own file-held key) and reads the same SEP-10 challenge
# (its Go port of the card sign-in), so it pins the same bytes.
CTL_DKEY=impalactl/internal/devicekey/devicekey_test.go
CTL_SEP10=impalactl/internal/sep10/challenge_test.go
# impalactl's card setup (its Go port of the issuance ceremony) builds the CERT message and the certificate id
# to check the bridge's certificate before a card sees it, so it pins the same two vectors.
CTL_CERT=impalactl/internal/card/cert_vector_test.go
# lumencli's card sign-in (sep10 login --card) hands the card the Transaction bytes of the bridge's challenge
# and rebuilds the applet-signed envelope around the applet's signature, so it pins the challenge, the signed
# envelope and the card's address (its fake card's parser is held to the same challenge).
LUMEN_SEP10=lumencli/internal/card/cardtest/vectors.go

SDK_SEP10=impala-card/sdk/src/jvmTest/kotlin/com/impala/sdk/BridgeVectorTest.kt
BRIDGE_SEP10=impala-bridge/src/sep10/card_vectors.rs
BRIDGE_SKEY=impala-bridge/src/sep10/binding.rs
SDK_SKEY=impala-card/sdk/src/jvmTest/kotlin/com/impala/sdk/StellarKeySdkTest.kt
BRIDGE_GOLDEN=impala-bridge/src/handlers/card_auth.rs
SDK_FLOW=impala-card/sdk/src/jvmTest/kotlin/com/impala/sdk/flows/RedemptionFlowTest.kt
DEMO_WIRE=impala-android-demo/app/src/test/java/com/payala/impala/demo/WireFormatsTest.kt

failures=0
require() { # name literal file...
  local name="$1" literal="$2"; shift 2
  for f in "$@"; do
    if [ ! -f "$root/$f" ]; then
      echo "MISSING FILE: $f (expected to pin $name)"; failures=$((failures + 1)); continue
    fi
    if ! grep -qF "$literal" "$root/$f"; then
      echo "DRIFT: $name literal not found in $f"; failures=$((failures + 1))
    else
      echo "ok: $name in $f"
    fi
  done
}

require CERT "$CERT" "$SDK_GOLDEN" "$BRIDGE_GOLDEN" "$CTL_CERT"
require XFER "$XFER" "$SDK_GOLDEN" "$BRIDGE_GOLDEN" "$SDK_FLOW"
require transfer_id "$TRANSFER_ID" "$SDK_GOLDEN" "$BRIDGE_GOLDEN" "$SDK_FLOW" "$DEMO_WIRE"
require cert_id "$CERT_ID" "$SDK_GOLDEN" "$BRIDGE_GOLDEN" "$CTL_CERT"
require sep10_issued "$SEP10_ISSUED" "$SDK_SEP10" "$BRIDGE_SEP10" "$CTL_SEP10" "$LUMEN_SEP10"
require sep10_card_signed "$SEP10_CARD_SIGNED" "$SDK_SEP10" "$BRIDGE_SEP10" "$LUMEN_SEP10"
require sep10_card_address "$SEP10_CARD_ADDRESS" "$SDK_SEP10" "$BRIDGE_SEP10" "$LUMEN_SEP10"
require sep10_binding_sig "$SEP10_BINDING_SIG" "$SDK_SEP10" "$BRIDGE_SEP10"
require sep10_proof_sig "$SEP10_PROOF_SIG" "$SDK_SEP10" "$BRIDGE_SEP10"
require skey_tag "$SEP10_SKEY_TAG" "$SDK_SKEY" "$BRIDGE_SKEY"
require mfa_pin_proof_tag "$MFA_PIN_TAG" "$LIB_MFA" "$BRIDGE_CONSTANTS"
require mfa_device_key_tag "$MFA_DKEY_TAG" "$LIB_MFA" "$BRIDGE_CONSTANTS" "$CTL_DKEY"

# P-384 (docs/pqc-p384.md §4.3 and §5.2): the certificate message of a P-384
# issuer (version byte 0x02, every other byte the CERT vector above) with its
# cert_id, and the two cross-signature messages of a card's P-384
# authentication key ("IMPALA-AKEY:", with the account and card id of the SKEY
# vectors, the P-384 generator as authPub and the P-256 generator as ecPub).
# Pinned by the card SDK here; every other component that builds or verifies
# these bytes (the bridge, impalactl's card setup) adds its file to these lines.
CERT_V2=494d50414c412d434552543a02a0a1a2a3a4a5a6a7a8a9aaabacadaeaf00112233445566778899aabbccddeeff55534443046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c2964fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5
CERT_V2_ID=4920434f5a147ce4560b8498ab845d06e1692c02bad40483e8e94f864b880f4c
AKEY_TAG=494d50414c412d414b45593a
AKEY_A=494d50414c412d414b45593a0100112233445566778899aabbccddeeffa0a1a2a3a4a5a6a7a8a9aaabacadaeaf04aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab73617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f
AKEY_B=494d50414c412d414b45593a0200112233445566778899aabbccddeeffa0a1a2a3a4a5a6a7a8a9aaabacadaeaf046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c2964fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5
SDK_AKEY=impala-card/sdk/src/jvmTest/kotlin/com/impala/sdk/AuthKeySdkTest.kt

BRIDGE_SIGNABLE=impala-bridge/src/offline/signable.rs
BRIDGE_CARDKEY=impala-bridge/src/cardkey.rs
require cert_v2 "$CERT_V2" "$SDK_GOLDEN" "$BRIDGE_SIGNABLE" "$CTL_CERT"
require cert_v2_id "$CERT_V2_ID" "$SDK_GOLDEN" "$BRIDGE_SIGNABLE" "$CTL_CERT"
require akey_tag "$AKEY_TAG" "$SDK_AKEY" "$BRIDGE_CARDKEY" "$CTL_CERT"
require akey_a "$AKEY_A" "$SDK_AKEY" "$BRIDGE_CARDKEY" "$CTL_CERT"
require akey_b "$AKEY_B" "$SDK_AKEY" "$BRIDGE_CARDKEY" "$CTL_CERT"

# The version-2 device-key assertion (docs/pqc-p384.md §3.2): account
# 00112233-4455-6677-8899-aabbccddeeff, purpose 2, challenge 07 x 32, suite
# p384-mldsa65 (0x65). Built independently by the bridge, impalactl, impala-lib
# and the Soroban verifier.
MFA_DKEY_V2=494d50414c412d444b45593a026502e742fbe6763496369feafa795060347c187ce29819f57635765d812546e13dfc8215f2fccc2c2b55b155fdffeef73a8a0707070707070707070707070707070707070707070707070707070707070707
BRIDGE_MFA=impala-bridge/src/mfa/mod.rs
CTL_DKEY_V2=impalactl/internal/devicekey/devicekey_test.go
SOROBAN_PQ=impala-soroban/pq-verifier/src/test.rs
LIB_DKEY_V2=impala-lib/src/test/java/com/payala/impala/card/DeviceKeyProtocolTest.kt
require mfa_device_key_v2 "$MFA_DKEY_V2" "$BRIDGE_MFA" "$CTL_DKEY_V2" "$SOROBAN_PQ" "$LIB_DKEY_V2"

if [ "$failures" -ne 0 ]; then
  echo "check-shared-vectors: $failures failure(s)"
  exit 1
fi
echo "check-shared-vectors: all shared card/bridge vectors present"
