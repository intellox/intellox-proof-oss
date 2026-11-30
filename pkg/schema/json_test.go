// SPDX-License-Identifier: Apache-2.0

package schema_test

import (
	"encoding/hex"
	"math"
	"strconv"
	"testing"

	"github.com/intellox-ai/intellox-proof-oss/pkg/schema"
)

const rfcSample = `{
  "numbers": [333333333.33333329, 1E30, 4.50,
              2e-3, 0.000000000000000000000000001],
  "string": "\u20ac$\u000F\u000aA'\u0042\u0022\u005c\\\"\/",
  "literals": [null, true, false]
}`

const rfcSampleHex = "7b226c69746572616c73223a5b6e756c6c2c747275652c66616c73655d2c226e756d62657273223a5b3333333333333333332e333333333333332c31652b33302c342e352c302e3030322c31652d32375d2c22737472696e67223a22e282ac245c75303030665c6e4127425c225c5c5c5c5c222f227d"

func TestRFC8785Sample(t *testing.T) {
	canonical, err := schema.Canonicalize([]byte(rfcSample))
	if err != nil {
		t.Fatal(err)
	}
	expected, err := hex.DecodeString(rfcSampleHex)
	if err != nil {
		t.Fatal(err)
	}
	if string(canonical) != string(expected) {
		t.Fatalf("JCS mismatch\n got: %s\nwant: %s", canonical, expected)
	}
}

func TestRFC8785Numbers(t *testing.T) {
	vectors := []struct {
		bits     string
		expected string
	}{
		{"0000000000000000", "0"}, {"8000000000000000", "0"},
		{"0000000000000001", "5e-324"}, {"8000000000000001", "-5e-324"},
		{"7fefffffffffffff", "1.7976931348623157e+308"},
		{"ffefffffffffffff", "-1.7976931348623157e+308"},
		{"4340000000000000", "9007199254740992"},
		{"c340000000000000", "-9007199254740992"},
		{"4430000000000000", "295147905179352830000"},
		{"44b52d02c7e14af5", "9.999999999999997e+22"},
		{"44b52d02c7e14af6", "1e+23"},
		{"44b52d02c7e14af7", "1.0000000000000001e+23"},
		{"444b1ae4d6e2ef4e", "999999999999999700000"},
		{"444b1ae4d6e2ef4f", "999999999999999900000"},
		{"444b1ae4d6e2ef50", "1e+21"},
		{"3eb0c6f7a0b5ed8c", "9.999999999999997e-7"},
		{"3eb0c6f7a0b5ed8d", "0.000001"},
		{"41b3de4355555553", "333333333.3333332"},
		{"41b3de4355555554", "333333333.33333325"},
		{"41b3de4355555555", "333333333.3333333"},
		{"41b3de4355555556", "333333333.3333334"},
		{"41b3de4355555557", "333333333.33333343"},
		{"becbf647612f3696", "-0.0000033333333333333333"},
		{"43143ff3c1cb0959", "1424953923781206.2"},
	}
	for _, vector := range vectors {
		t.Run(vector.bits, func(t *testing.T) {
			bits, err := hex.DecodeString(vector.bits)
			if err != nil {
				t.Fatal(err)
			}
			if len(bits) != 8 {
				t.Fatal("invalid IEEE-754 fixture")
			}
			number := math.Float64frombits(mustUint64(t, vector.bits))
			canonical, err := schema.CanonicalizeValue(number)
			if err != nil {
				t.Fatal(err)
			}
			if string(canonical) != vector.expected {
				t.Fatalf("got %s, want %s", canonical, vector.expected)
			}
		})
	}
}

func TestUTF16PropertyOrdering(t *testing.T) {
	input := []byte(`{"€":"Euro Sign","\r":"Carriage Return","\ufb33":"Hebrew Letter Dalet With Dagesh","1":"One","\ud83d\ude00":"Emoji: Grinning Face","\u0080":"Control","ö":"Latin Small Letter O With Diaeresis"}`)
	expected := "{\"\\r\":\"Carriage Return\",\"1\":\"One\",\"\u0080\":\"Control\",\"ö\":\"Latin Small Letter O With Diaeresis\",\"€\":\"Euro Sign\",\"😀\":\"Emoji: Grinning Face\",\"דּ\":\"Hebrew Letter Dalet With Dagesh\"}"
	canonical, err := schema.Canonicalize(input)
	if err != nil {
		t.Fatal(err)
	}
	if string(canonical) != expected {
		t.Fatalf("got %s, want %s", canonical, expected)
	}
}

func mustUint64(t *testing.T, value string) uint64 {
	t.Helper()
	parsed, err := strconv.ParseUint(value, 16, 64)
	if err != nil {
		t.Fatal(err)
	}
	return parsed
}

func TestStrictDecode(t *testing.T) {
	type document struct {
		Name string `json:"name"`
	}
	for _, input := range []string{
		`{"name":"ok","extra":true}`,
		`{"name":"first","name":"second"}`,
	} {
		if _, err := schema.Decode[document]([]byte(input)); err == nil {
			t.Fatalf("Decode(%s) unexpectedly succeeded", input)
		}
	}
	decoded, err := schema.Decode[document]([]byte(`{"name":"ok"}`))
	if err != nil || decoded.Name != "ok" {
		t.Fatalf("valid strict decode failed: %#v, %v", decoded, err)
	}
}

func TestPythonTimestampFormat(t *testing.T) {
	for _, test := range []struct{ input, expected string }{
		{"2026-01-02T03:04:05Z", "2026-01-02T03:04:05Z"},
		{"2026-01-02T03:04:05.123456Z", "2026-01-02T03:04:05.123456Z"},
		{"2026-01-02T04:04:05.120000+01:00", "2026-01-02T03:04:05.120000Z"},
	} {
		_, normalized, err := schema.ParseTimestamp(test.input)
		if err != nil {
			t.Fatal(err)
		}
		if normalized != test.expected {
			t.Fatalf("got %s, want %s", normalized, test.expected)
		}
	}
}
