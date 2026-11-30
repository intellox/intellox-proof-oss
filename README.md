# Intellox Proof OSS

Offline, deterministic verification tools for Intellox `.ixproof` evidence bundles. This single Go module provides:

- `intellox-verify`: validates strict receipt schemas, RFC 8785/JCS hashes, ledger continuity, Ed25519 signatures, checkpoint Merkle roots, and transparency-tile inclusion proofs. It also accepts the versioned hybrid ML-DSA-65 + Ed25519 seal extension.
- `intellox-probe`: guarded, read-only `rag`, `decision`, and `report` diagnostics with strict JSON scorecards and deterministic, self-contained HTML reports.
- `intellox-seal`: the static ML-DSA-65 signing/verification helper used by the private Python core through a narrow JSON stdin/stdout interface. It is not invoked by offline verification.

The canonical receipt and bundle types live in `pkg/schema`; both commands and `pkg/verifier` use those same types.

## Build

Go 1.27.4 is pinned by the `toolchain` directive.

```sh
make build
make check
```

Binaries are written to `bin/`. Builds set `CGO_ENABLED=0`; the verifier retains its single non-stdlib dependency, `github.com/klauspost/compress/zstd`. Probe-only protocol dependencies are listed in [the probe guide](docs/intellox-probe.md).

## Verify a bundle

```sh
bin/intellox-verify evidence.ixproof
bin/intellox-verify --pubkey trusted-ed25519.pem evidence.ixproof
```

The optional key is a trusted Ed25519 SubjectPublicKeyInfo PEM pin. Verification never follows checkpoint anchor URIs and never makes network requests.

### Hybrid seal extension

Ed25519 bundles use `algorithm: "Ed25519"` and checkpoint `seal_kind: "ed25519"`; pre-migration bundles with no `seal_kind` remain accepted. A hybrid bundle uses `algorithm: "ML-DSA-65+Ed25519"` in `pubkey.json`, checkpoint `seal_kind: "hybrid-mldsa65"`, adds the base64 raw `mldsa65_public_key`, and carries `mldsa65_signature` on the certificate, manifest, every ledger entry, and the checkpoint. Ed25519 and ML-DSA-65 signatures cover the same canonical signing bytes as their respective original signatures; both must verify. Optional hybrid members are omitted entirely from Ed25519-only bundles. The Go interoperability test builds real Python-core legacy and hybrid bundles and checks clean and one-bit-tampered exit codes.

The command emits one JSON result, including the `disclaimer` field, and returns:

- `0`: `verified`
- `1`: `tampered` (parseable evidence failed an integrity or authenticity check)
- `2`: `schema_error` (unsafe archive, malformed JSON, unknown/duplicate fields, or invalid schema)

## Python sealing helper

Build `bin/intellox-seal` with `make build` (or `CGO_ENABLED=0 go build ./cmd/intellox-seal`). It accepts exactly one strict JSON request on stdin and emits one JSON response on stdout:

```sh
printf '%s' '{"message":"PGJhc2U2NCBtZXNzYWdlPg==","seed":"<32-byte seed as base64>"}' | bin/intellox-seal sign
printf '%s' '{"message":"PGJhc2U2NCBtZXNzYWdlPg==","public_key":"<raw key as base64>","signature":"<base64>"}' | bin/intellox-seal verify
```

`sign` returns the raw ML-DSA-65 public key and a deterministic FIPS 204 signature; the same seed reproduces both. `verify` returns `{"valid":true}` or `{"valid":false}`. Requests use standard base64, duplicate/unknown JSON members fail closed, malformed requests exit 2, and no command reads the network or filesystem. The helper adds no dependency beyond the Go standard library.

## Probe staging diagnostics

```sh
export PG_STAGING_DSN='postgres://USER:PASSWORD@127.0.0.1:5432/staging'
export REDIS_STAGING_URL='redis://127.0.0.1:6379/0'
bin/intellox-probe rag --qdrant-url http://127.0.0.1:6333 --pg-dsn-env PG_STAGING_DSN --milvus-url http://127.0.0.1:19530 --redis-url-env REDIS_STAGING_URL
bin/intellox-probe decision --logs ./synthetic-decisions.jsonl --regime all
bin/intellox-probe report --input ./probe-out/scorecard.json --out-dir ./rendered
```

The RFC1918/loopback guard runs before socket activity; public IP literals require the explicit override and DNS is disabled. Qdrant, pgvector, Milvus, and Redis checks use metadata and read-only calls only. Decision logs are streamed without persisting raw values. Reports use inline CSS with no JavaScript or remote assets.

See [the complete probe guide](docs/intellox-probe.md) for threshold mappings, binding statutory citations, variance fixtures, ACL manifests, output schemas, and integration tests. Run `make test-probe-integration` for the Docker-backed Qdrant/PostgreSQL 16/Redis/Milvus suite, including zero-write and PII-scan assertions.

## Security invariants

- **Read-only probe:** probes use read-only transactions, metadata requests, and read-only RPCs; integration tests assert zero write-counter deltas.
- **Zero telemetry:** verification and report rendering are fully offline; probe networking is restricted to explicitly admitted staging targets, with no DNS, analytics, or update calls.
- **Zero PII persistence:** canonical evidence is checked for direct identifiers, and these tools do not persist PII.
- **Strict decoding:** duplicate names and unknown object members fail closed.
- **Bounded archives:** only the seven signed, flat tar.zst members are accepted, with per-member size limits and no disk extraction.
- **Default Go cryptography:** hybrid ML-DSA-65 + Ed25519 verification uses Go's standard cryptographic implementation.

## Legal disclaimer

Intellox Proof provides technical evidence, not legal advice, and does not create an attorney-client relationship. Consult a qualified attorney licensed in your jurisdiction.

## License

Apache License 2.0. See [LICENSE](LICENSE).
