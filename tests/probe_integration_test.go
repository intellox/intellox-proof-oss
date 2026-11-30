// SPDX-License-Identifier: Apache-2.0

//go:build integration

package interop_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/intellox-ai/intellox-proof-oss/pkg/probe"
	"github.com/intellox-ai/intellox-proof-oss/pkg/schema"
	"github.com/milvus-io/milvus-proto/go-api/v2/commonpb"
	"github.com/milvus-io/milvus-proto/go-api/v2/milvuspb"
	"github.com/milvus-io/milvus-proto/go-api/v2/schemapb"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/protobuf/proto"
)

type probeDocker struct {
	root    string
	project string
	compose string
	env     []string
	ports   map[string]int
	binary  string
}

func TestProbeDockerIntegration(t *testing.T) {
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("Docker is required for the explicit integration tag")
	}
	fixture := newProbeDocker(t)
	defer fixture.composeCommand(t, 2*time.Minute, "down", "-v", "--remove-orphans")
	fixture.composeCommand(t, 12*time.Minute, "up", "-d")
	fixture.waitReady(t)
	fixture.seed(t)
	integrationOutput := t.TempDir()

	t.Run("rag default configs critical and zero writes", func(t *testing.T) {
		before := fixture.postgresStats(t)
		redisBefore := fixture.redisDBSize(t)
		output := filepath.Join(integrationOutput, "rag")
		code, stdout := fixture.run(t, map[string]string{
			"INTEGRATION_PG_DSN":    fmt.Sprintf("postgres://probe:probe-only@127.0.0.1:%d/probe?sslmode=disable", fixture.ports["POSTGRES_PORT"]),
			"INTEGRATION_REDIS_URL": fmt.Sprintf("redis://127.0.0.1:%d/0", fixture.ports["REDIS_PORT"]),
		}, "rag",
			"--qdrant-url", fmt.Sprintf("http://127.0.0.1:%d", fixture.ports["QDRANT_PORT"]),
			"--pg-dsn-env", "INTEGRATION_PG_DSN",
			"--milvus-url", fmt.Sprintf("http://127.0.0.1:%d", fixture.ports["MILVUS_PORT"]),
			"--redis-url-env", "INTEGRATION_REDIS_URL",
			"--timeout-ms", "10000", "--out-dir", output,
		)
		if code != probe.ExitCritical {
			t.Fatalf("rag exit %d, want 2; stdout=%s", code, stdout)
		}
		after := fixture.postgresStats(t)
		if after != before {
			t.Fatalf("Postgres write counters changed across probe: before=%v after=%v", before, after)
		}
		if redisAfter := fixture.redisDBSize(t); redisAfter != redisBefore {
			t.Fatalf("Redis key count changed: before=%d after=%d", redisBefore, redisAfter)
		}
		encoded, err := os.ReadFile(filepath.Join(output, "scorecard.json"))
		if err != nil {
			t.Fatal(err)
		}
		card, err := schema.Decode[probe.Scorecard](encoded)
		if err != nil {
			t.Fatal(err)
		}
		if card.SummaryCounts.Critical < 3 {
			t.Fatalf("expected Qdrant, pgvector, and Redis critical findings: %+v", card.SummaryCounts)
		}
		if bytes.Contains(encoded, []byte("probe-only")) {
			t.Fatal("scorecard persisted a target credential")
		}
	})

	var decisionInput string
	t.Run("decision incomplete synthetic logs and PII scan", func(t *testing.T) {
		output := filepath.Join(integrationOutput, "decision")
		logs := filepath.Join(integrationOutput, "synthetic.jsonl")
		decisionInput = logs
		raw := "{\"model_snapshot_id\":\"gpt-4o\",\"customer_name\":\"Integration Alice\",\"email\":\"integration-alice@example.com\",\"prompt\":\"INTEGRATION-RAW-PROMPT\"}\n{}\n"
		if err := os.WriteFile(logs, []byte(raw), 0o600); err != nil {
			t.Fatal(err)
		}
		code, stdout := fixture.run(t, nil, "decision", "--logs", logs, "--out-dir", output)
		if code != probe.ExitCritical {
			t.Fatalf("decision exit %d, want 2; stdout=%s", code, stdout)
		}
		for _, name := range []string{"scorecard.json", "scorecard.html"} {
			contents, err := os.ReadFile(filepath.Join(output, name))
			if err != nil {
				t.Fatal(err)
			}
			for _, secret := range []string{"Integration Alice", "integration-alice@example.com", "INTEGRATION-RAW-PROMPT"} {
				if bytes.Contains(contents, []byte(secret)) {
					t.Errorf("%s contains raw synthetic PII marker %q", name, secret)
				}
			}
		}
		decisionInput = filepath.Join(output, "scorecard.json")
	})

	t.Run("report rerender byte identical", func(t *testing.T) {
		if decisionInput == "" {
			t.Fatal("decision scorecard was not produced")
		}
		render := func() []byte {
			output := filepath.Join(t.TempDir(), "report")
			code, stdout := fixture.run(t, nil, "report", "--input", decisionInput, "--out-dir", output)
			if code != probe.ExitCritical {
				t.Fatalf("report exit %d, want original critical status 2; stdout=%s", code, stdout)
			}
			contents, err := os.ReadFile(filepath.Join(output, "scorecard.html"))
			if err != nil {
				t.Fatal(err)
			}
			return contents
		}
		if first, second := render(), render(); !bytes.Equal(first, second) {
			t.Fatal("same scorecard JSON did not produce byte-identical HTML")
		}
	})
}

func newProbeDocker(t *testing.T) *probeDocker {
	t.Helper()
	root, err := filepath.Abs("..")
	if err != nil {
		t.Fatal(err)
	}
	fixture := &probeDocker{
		root: root, project: fmt.Sprintf("intellox-probe-it-%d", os.Getpid()),
		compose: filepath.Join(root, "tests", "probe-compose.yml"), ports: make(map[string]int),
		binary: filepath.Join(t.TempDir(), "intellox-probe"),
	}
	fixture.env = os.Environ()
	for _, name := range []string{"QDRANT_PORT", "POSTGRES_PORT", "REDIS_PORT", "MILVUS_PORT", "MILVUS_HTTP_PORT"} {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		port := listener.Addr().(*net.TCPAddr).Port
		if err := listener.Close(); err != nil {
			t.Fatal(err)
		}
		fixture.ports[name] = port
		fixture.env = append(fixture.env, name+"="+strconv.Itoa(port))
	}
	command := exec.Command("go", "build", "-trimpath", "-o", fixture.binary, "./cmd/intellox-probe")
	command.Dir = root
	command.Env = append(os.Environ(), "CGO_ENABLED=0")
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("build integration binary: %v\n%s", err, output)
	}
	return fixture
}

func (fixture *probeDocker) composeCommand(t *testing.T, timeout time.Duration, args ...string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	arguments := []string{"compose", "-f", fixture.compose, "-p", fixture.project}
	arguments = append(arguments, args...)
	command := exec.CommandContext(ctx, "docker", arguments...)
	command.Dir = fixture.root
	command.Env = fixture.env
	output, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("docker compose %s: %v\n%s", strings.Join(args, " "), err, output)
	}
	return string(output)
}

func (fixture *probeDocker) waitReady(t *testing.T) {
	t.Helper()
	fixture.wait(t, "Qdrant", func() error {
		return fixture.httpJSON(http.MethodGet, fixture.qdrantURL("/collections"), nil, nil)
	})
	fixture.wait(t, "Postgres", func() error {
		_, err := fixture.composeOutput("exec", "-T", "postgres", "pg_isready", "-U", "probe", "-d", "probe")
		return err
	})
	fixture.wait(t, "Redis", func() error {
		_, err := fixture.composeOutput("exec", "-T", "redis", "redis-cli", "PING")
		return err
	})
	fixture.wait(t, "Milvus", func() error {
		return fixture.httpJSON(http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d/healthz", fixture.ports["MILVUS_HTTP_PORT"]), nil, nil)
	})
}

func (fixture *probeDocker) wait(t *testing.T, name string, check func() error) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Minute)
	var last error
	for time.Now().Before(deadline) {
		if last = check(); last == nil {
			return
		}
		time.Sleep(2 * time.Second)
	}
	t.Fatalf("%s did not become ready: %v", name, last)
}

func (fixture *probeDocker) seed(t *testing.T) {
	t.Helper()
	if err := fixture.httpJSON(http.MethodPut, fixture.qdrantURL("/collections/staging"), strings.NewReader(`{"vectors":{"size":4,"distance":"Cosine"}}`), nil); err != nil {
		t.Fatalf("seed Qdrant collection: %v", err)
	}
	fixture.composeCommand(t, time.Minute, "exec", "-T", "postgres", "psql", "-U", "probe", "-d", "probe", "-v", "ON_ERROR_STOP=1", "-c", `
CREATE EXTENSION IF NOT EXISTS vector;
CREATE TABLE public.vectors(id bigserial PRIMARY KEY, tenant_id text, embedding vector(4));
CREATE INDEX vectors_embedding_hnsw ON public.vectors USING hnsw (embedding vector_cosine_ops);
INSERT INTO public.vectors(tenant_id, embedding) SELECT 'tenant-a', ('[' || g || ',0,0,0]')::vector FROM generate_series(1,20) g;
DELETE FROM public.vectors WHERE id <= 5;
`)
	time.Sleep(2 * time.Second)
	fixture.composeCommand(t, time.Minute, "exec", "-T", "redis", "redis-cli", "FT.CREATE", "cache_idx", "ON", "HASH", "PREFIX", "1", "cache:", "SCHEMA", "embedding", "VECTOR", "HNSW", "6", "TYPE", "FLOAT32", "DIM", "4", "DISTANCE_METRIC", "COSINE")
	fixture.composeCommand(t, time.Minute, "exec", "-T", "redis", "redis-cli", "HSET", "cache:1", "embedding", "abcd")
	fixture.seedMilvus(t)
}

func (fixture *probeDocker) seedMilvus(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	address := fmt.Sprintf("127.0.0.1:%d", fixture.ports["MILVUS_PORT"])
	connection, err := grpc.DialContext(ctx, address, grpc.WithTransportCredentials(insecure.NewCredentials()), grpc.WithBlock())
	if err != nil {
		t.Fatalf("connect to Milvus fixture: %v", err)
	}
	defer connection.Close()
	collectionSchema := &schemapb.CollectionSchema{Name: "staging", Fields: []*schemapb.FieldSchema{
		{Name: "id", DataType: schemapb.DataType_Int64, IsPrimaryKey: true, AutoID: true},
		{Name: "embedding", DataType: schemapb.DataType_FloatVector, TypeParams: []*commonpb.KeyValuePair{{Key: "dim", Value: "4"}}},
	}}
	serialized, err := proto.Marshal(collectionSchema)
	if err != nil {
		t.Fatal(err)
	}
	response, err := milvuspb.NewMilvusServiceClient(connection).CreateCollection(ctx, &milvuspb.CreateCollectionRequest{
		CollectionName: "staging", Schema: serialized, ShardsNum: 1, ConsistencyLevel: commonpb.ConsistencyLevel_Bounded,
	})
	if err != nil {
		t.Fatalf("seed Milvus collection: %v", err)
	}
	if response.GetErrorCode() != commonpb.ErrorCode_Success {
		t.Fatalf("seed Milvus collection status: %s (%s)", response.GetErrorCode(), response.GetReason())
	}
}

func (fixture *probeDocker) qdrantURL(path string) string {
	return fmt.Sprintf("http://127.0.0.1:%d%s", fixture.ports["QDRANT_PORT"], path)
}

func (fixture *probeDocker) httpJSON(method, endpoint string, body io.Reader, destination any) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, method, endpoint, body)
	if err != nil {
		return err
	}
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	client := &http.Client{Transport: transport, Timeout: 10 * time.Second}
	response, err := client.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	contents, err := io.ReadAll(io.LimitReader(response.Body, 4<<20))
	if err != nil {
		return err
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return fmt.Errorf("HTTP %d: %s", response.StatusCode, contents)
	}
	if bytes.Contains(contents, []byte(`"code"`)) && !bytes.Contains(contents, []byte(`"code":0`)) {
		return fmt.Errorf("target API error: %s", contents)
	}
	return nil
}

func (fixture *probeDocker) composeOutput(args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	arguments := []string{"compose", "-f", fixture.compose, "-p", fixture.project}
	arguments = append(arguments, args...)
	command := exec.CommandContext(ctx, "docker", arguments...)
	command.Dir = fixture.root
	command.Env = fixture.env
	output, err := command.CombinedOutput()
	return string(output), err
}

func (fixture *probeDocker) run(t *testing.T, extraEnvironment map[string]string, args ...string) (int, string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	command := exec.CommandContext(ctx, fixture.binary, args...)
	command.Dir = fixture.root
	command.Env = os.Environ()
	for key, value := range extraEnvironment {
		command.Env = append(command.Env, key+"="+value)
	}
	output, err := command.CombinedOutput()
	if err == nil {
		return 0, string(output)
	}
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		return exit.ExitCode(), string(output)
	}
	t.Fatalf("run probe: %v\n%s", err, output)
	return -1, string(output)
}

func (fixture *probeDocker) postgresStats(t *testing.T) [3]int64 {
	t.Helper()
	output, err := fixture.composeOutput("exec", "-T", "postgres", "psql", "-U", "probe", "-d", "probe", "-At", "-F", ",", "-c", "SELECT COALESCE(sum(n_tup_ins),0),COALESCE(sum(n_tup_upd),0),COALESCE(sum(n_tup_del),0) FROM pg_stat_user_tables")
	if err != nil {
		t.Fatalf("read Postgres stats: %v\n%s", err, output)
	}
	var stats [3]int64
	if _, err := fmt.Sscanf(strings.TrimSpace(output), "%d,%d,%d", &stats[0], &stats[1], &stats[2]); err != nil {
		t.Fatalf("parse Postgres stats %q: %v", output, err)
	}
	return stats
}

func (fixture *probeDocker) redisDBSize(t *testing.T) int {
	t.Helper()
	output, err := fixture.composeOutput("exec", "-T", "redis", "redis-cli", "DBSIZE")
	if err != nil {
		t.Fatalf("read Redis DBSIZE: %v\n%s", err, output)
	}
	size, err := strconv.Atoi(strings.TrimSpace(output))
	if err != nil {
		t.Fatalf("parse Redis DBSIZE %q: %v", output, err)
	}
	return size
}
