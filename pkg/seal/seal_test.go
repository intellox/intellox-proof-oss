// SPDX-License-Identifier: Apache-2.0

package seal

import (
	"bytes"
	"crypto/mldsa"
	"encoding/base64"
	"encoding/json/v2"
	"strings"
	"testing"
)

func invoke(t *testing.T, operation, request string) (int, []byte) {
	t.Helper()
	var output bytes.Buffer
	code := Run([]string{operation}, strings.NewReader(request), &output)
	return code, output.Bytes()
}

func TestDeterministicSeedSignAndVerify(t *testing.T) {
	seed := bytes.Repeat([]byte{0x42}, mldsa.PrivateKeySize)
	message := []byte("intellox checkpoint tip and canonical body")
	request := `{"message":"` + base64.StdEncoding.EncodeToString(message) +
		`","seed":"` + base64.StdEncoding.EncodeToString(seed) + `"}`
	code, first := invoke(t, "sign", request)
	if code != 0 {
		t.Fatalf("sign exit=%d output=%s", code, first)
	}
	code, second := invoke(t, "sign", request)
	if code != 0 || !bytes.Equal(first, second) {
		t.Fatalf("deterministic signing differed: exit=%d\nfirst=%s\nsecond=%s", code, first, second)
	}
	var signed signResponse
	if err := json.Unmarshal(first, &signed, json.RejectUnknownMembers(true)); err != nil {
		t.Fatal(err)
	}
	key, err := decodeBase64("public_key", signed.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	if len(key) != mldsa.MLDSA65().PublicKeySize() {
		t.Fatalf("public key length=%d", len(key))
	}
	signature, err := decodeBase64("signature", signed.Signature)
	if err != nil {
		t.Fatal(err)
	}
	if len(signature) != mldsa.MLDSA65().SignatureSize() {
		t.Fatalf("signature length=%d", len(signature))
	}
	verifyRequest := `{"message":"` + base64.StdEncoding.EncodeToString(message) +
		`","public_key":"` + signed.PublicKey + `","signature":"` + signed.Signature + `"}`
	code, validJSON := invoke(t, "verify", verifyRequest)
	if code != 0 || string(validJSON) != "{\"valid\":true}\n" {
		t.Fatalf("valid seal exit=%d output=%s", code, validJSON)
	}
	signature[0] ^= 1
	tamperedRequest := `{"message":"` + base64.StdEncoding.EncodeToString(message) +
		`","public_key":"` + signed.PublicKey + `","signature":"` +
		base64.StdEncoding.EncodeToString(signature) + `"}`
	code, invalidJSON := invoke(t, "verify", tamperedRequest)
	if code != 0 || string(invalidJSON) != "{\"valid\":false}\n" {
		t.Fatalf("tampered seal exit=%d output=%s", code, invalidJSON)
	}
}

func TestRequestsFailClosed(t *testing.T) {
	for _, test := range []struct {
		name      string
		operation string
		request   string
	}{
		{"unknown member", "sign", `{"message":"","seed":"","unknown":true}`},
		{"duplicate member", "sign", `{"message":"","message":"","seed":""}`},
		{"trailing value", "verify", `{} {}`},
		{"invalid seed", "sign", `{"message":"","seed":""}`},
		{"invalid public key", "verify", `{"message":"","public_key":"","signature":""}`},
	} {
		t.Run(test.name, func(t *testing.T) {
			code, output := invoke(t, test.operation, test.request)
			if code != 2 {
				t.Fatalf("exit=%d output=%s", code, output)
			}
			var failure errorResponse
			if err := json.Unmarshal(output, &failure, json.RejectUnknownMembers(true)); err != nil {
				t.Fatalf("invalid error JSON: %v", err)
			}
			if failure.Error == "" {
				t.Fatal("error response is empty")
			}
		})
	}
}
