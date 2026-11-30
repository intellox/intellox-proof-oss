// SPDX-License-Identifier: Apache-2.0

package probe

import (
	"bytes"
	"context"
	"errors"
	"net"
	"path/filepath"
	"testing"
)

func TestPublicTargetsBlockedBeforeSocketOpen(t *testing.T) {
	originalDial := dialContextFn
	defer func() { dialContextFn = originalDial }()
	for _, publicIP := range []string{"8.8.8.8", "1.1.1.1"} {
		t.Run(publicIP, func(t *testing.T) {
			dialed := false
			dialContextFn = func(context.Context, string, string) (net.Conn, error) {
				dialed = true
				return nil, errors.New("socket must not be opened")
			}
			var output bytes.Buffer
			code := Run([]string{"rag", "--qdrant-url", "http://" + publicIP + ":6333", "--out-dir", filepath.Join(t.TempDir(), "out")}, &output)
			if code != ExitError {
				t.Fatalf("exit %d, want 1: %s", code, output.String())
			}
			if dialed {
				t.Fatal("destination guard ran after a socket open")
			}
		})
	}
}
