// SPDX-License-Identifier: Apache-2.0

// Command intellox-seal provides bounded ML-DSA-65 signing and verification
// over JSON stdin/stdout for the private Python proof core.
package main

import (
	"crypto/mldsa"
	"encoding/base64"
	"encoding/json/v2"
	"fmt"
	"io"
	"os"
)

const maxRequestBytes = 32 << 20

type signRequest struct {
	Message string `json:"message"`
	Seed    string `json:"seed"`
}

type signResponse struct {
	PublicKey string `json:"public_key"`
	Signature string `json:"signature"`
}

type verifyRequest struct {
	Message   string `json:"message"`
	PublicKey string `json:"public_key"`
	Signature string `json:"signature"`
}

type verifyResponse struct {
	Valid bool `json:"valid"`
}

type errorResponse struct {
	Error string `json:"error"`
}

func decodeBase64(name, encoded string) ([]byte, error) {
	decoded, err := base64.StdEncoding.Strict().DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf("%s is not canonical base64: %w", name, err)
	}
	if base64.StdEncoding.EncodeToString(decoded) != encoded {
		return nil, fmt.Errorf("%s is not canonical base64", name)
	}
	return decoded, nil
}

func decodeRequest(input io.Reader, value any) error {
	encoded, err := io.ReadAll(io.LimitReader(input, maxRequestBytes+1))
	if err != nil {
		return fmt.Errorf("read request: %w", err)
	}
	if len(encoded) > maxRequestBytes {
		return fmt.Errorf("request exceeds %d bytes", maxRequestBytes)
	}
	if err := json.Unmarshal(encoded, value, json.RejectUnknownMembers(true)); err != nil {
		return fmt.Errorf("invalid request JSON: %w", err)
	}
	return nil
}

func sign(input io.Reader) (signResponse, error) {
	var request signRequest
	if err := decodeRequest(input, &request); err != nil {
		return signResponse{}, err
	}
	message, err := decodeBase64("message", request.Message)
	if err != nil {
		return signResponse{}, err
	}
	seed, err := decodeBase64("seed", request.Seed)
	if err != nil {
		return signResponse{}, err
	}
	privateKey, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed)
	if err != nil {
		return signResponse{}, fmt.Errorf("invalid ML-DSA-65 seed: %w", err)
	}
	signature, err := privateKey.SignDeterministic(message, nil)
	if err != nil {
		return signResponse{}, fmt.Errorf("ML-DSA-65 signing failed: %w", err)
	}
	return signResponse{
		PublicKey: base64.StdEncoding.EncodeToString(privateKey.PublicKey().Bytes()),
		Signature: base64.StdEncoding.EncodeToString(signature),
	}, nil
}

func verify(input io.Reader) (verifyResponse, error) {
	var request verifyRequest
	if err := decodeRequest(input, &request); err != nil {
		return verifyResponse{}, err
	}
	message, err := decodeBase64("message", request.Message)
	if err != nil {
		return verifyResponse{}, err
	}
	encodedKey, err := decodeBase64("public_key", request.PublicKey)
	if err != nil {
		return verifyResponse{}, err
	}
	signature, err := decodeBase64("signature", request.Signature)
	if err != nil {
		return verifyResponse{}, err
	}
	publicKey, err := mldsa.NewPublicKey(mldsa.MLDSA65(), encodedKey)
	if err != nil {
		return verifyResponse{}, fmt.Errorf("invalid ML-DSA-65 public key: %w", err)
	}
	if len(signature) != mldsa.MLDSA65().SignatureSize() {
		return verifyResponse{Valid: false}, nil
	}
	return verifyResponse{Valid: mldsa.Verify(publicKey, message, signature, nil) == nil}, nil
}

func writeResponse(output io.Writer, value any) error {
	encoded, err := json.Marshal(value)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(output, "%s\n", encoded)
	return err
}

func run(arguments []string, input io.Reader, output io.Writer) int {
	if len(arguments) != 1 || (arguments[0] != "sign" && arguments[0] != "verify") {
		_ = writeResponse(output, errorResponse{Error: "usage: intellox-seal sign|verify"})
		return 2
	}
	var (
		response any
		err      error
	)
	if arguments[0] == "sign" {
		response, err = sign(input)
	} else {
		response, err = verify(input)
	}
	if err != nil {
		_ = writeResponse(output, errorResponse{Error: err.Error()})
		return 2
	}
	if err := writeResponse(output, response); err != nil {
		return 2
	}
	return 0
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout))
}
