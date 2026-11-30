// SPDX-License-Identifier: Apache-2.0

package schema

import (
	"bytes"
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"fmt"
	"time"
)

// Decode strictly decodes one JSON value. Unknown members, duplicate names,
// invalid UTF-8, and trailing values are rejected by the Go v2 defaults/options.
func Decode[T any](data []byte) (T, error) {
	var value T
	if err := json.Unmarshal(data, &value, json.RejectUnknownMembers(true)); err != nil {
		return value, err
	}
	return value, nil
}

// Marshal serializes a value using encoding/json/v2.
func Marshal(value any) ([]byte, error) {
	return json.Marshal(value)
}

// Canonicalize returns the RFC 8785 UTF-8 representation of one JSON value.
// jsontext implements UTF-16 property ordering, ECMA-262 binary64 number
// formatting, minimal string escaping, and removal of all insignificant space.
func Canonicalize(input []byte) ([]byte, error) {
	value := jsontext.Value(bytes.Clone(input))
	if err := value.Canonicalize(); err != nil {
		return nil, fmt.Errorf("RFC 8785 canonicalization: %w", err)
	}
	return bytes.Clone(value), nil
}

// CanonicalizeValue serializes a Go value and applies RFC 8785 canonicalization.
func CanonicalizeValue(value any) ([]byte, error) {
	encoded, err := Marshal(value)
	if err != nil {
		return nil, err
	}
	return Canonicalize(encoded)
}

// ISO8601UTC mirrors Python datetime.isoformat().replace("+00:00", "Z"):
// seconds are emitted alone when microseconds are zero, otherwise exactly six
// fractional digits are present.
func ISO8601UTC(value time.Time) string {
	value = value.UTC()
	base := value.Format("2006-01-02T15:04:05")
	if value.Nanosecond() == 0 {
		return base + "Z"
	}
	return fmt.Sprintf("%s.%06dZ", base, value.Nanosecond()/1000)
}

// ParseTimestamp validates and normalizes a receipt timestamp.
func ParseTimestamp(value string) (time.Time, string, error) {
	parsed, err := time.Parse(time.RFC3339Nano, value)
	if err != nil {
		return time.Time{}, "", fmt.Errorf("invalid RFC3339 timestamp %q: %w", value, err)
	}
	return parsed, ISO8601UTC(parsed), nil
}
