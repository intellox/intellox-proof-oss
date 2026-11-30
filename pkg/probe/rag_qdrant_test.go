// SPDX-License-Identifier: Apache-2.0

package probe

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestQdrantDefaultThresholdsCriticalAndReadOnly(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodGet {
			t.Errorf("Qdrant probe issued mutating method %s", request.Method)
			writer.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		writer.Header().Set("Content-Type", "application/json")
		switch request.URL.Path {
		case "/collections":
			fmt.Fprint(writer, `{"result":{"collections":[{"name":"staging"}]}}`)
		case "/collections/staging":
			fmt.Fprint(writer, `{"result":{"optimizers_config":{"deleted_threshold":0.2,"vacuum_min_vector_number":1000},"points_count":10,"indexed_vectors_count":5,"wal_status":"ok"}}`)
		default:
			writer.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()
	output := filepath.Join(t.TempDir(), "out")
	var stdout bytes.Buffer
	code := Run([]string{"rag", "--qdrant-url", server.URL, "--redact-hosts", "--out-dir", output}, &stdout)
	if code != ExitCritical {
		t.Fatalf("Qdrant default config exit %d, want 2: %s", code, stdout.String())
	}
	card, err := loadScorecard(filepath.Join(output, "scorecard.json"))
	if err != nil {
		t.Fatal(err)
	}
	if card.SummaryCounts.Critical != 1 || card.SummaryCounts.High != 1 {
		t.Fatalf("unexpected Qdrant counts: %+v", card.SummaryCounts)
	}
	encoded, err := os.ReadFile(filepath.Join(output, "scorecard.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), "127.0.0.1") || !strings.Contains(string(encoded), "sha256:") {
		t.Fatalf("host redaction failed: %s", encoded)
	}
}
