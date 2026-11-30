# intellox-probe

`intellox-probe` is a static, read-only staging diagnostic. It writes only
`scorecard.json` and/or `scorecard.html` in the selected output directory. It
has no telemetry, update check, analytics client, or non-target network call.

## Build and test

```sh
make build
make check
make test-probe-integration
```

Builds and tests use `CGO_ENABLED=0`. The explicitly tagged integration test
starts the Qdrant, PostgreSQL 16/pgvector, Redis Stack, and Milvus standalone
services in `tests/probe-compose.yml`, chooses free loopback ports, seeds
fixtures, and removes its Compose project and volumes on completion. It checks:

- default uncompacted configurations return exit 2;
- PostgreSQL `n_tup_ins`, `n_tup_upd`, and `n_tup_del` deltas are all zero;
- Redis `DBSIZE` is unchanged;
- incomplete synthetic decision logs return exit 2 and raw markers are absent
  from both output formats; and
- the same scorecard JSON produces byte-identical HTML on repeated renders.

## CLI

Global flags follow the subcommand:

```text
--out-dir PATH             default ./probe-out
--format both|json|html    default both
--allow-non-rfc1918        admit a public IP literal explicitly
--redact-hosts             SHA-256-hash target labels
--timeout-ms N             default 5000
```

Destinations must be IP literals or `localhost`; DNS resolution is deliberately
disabled. RFC 1918 addresses and loopback are admitted by default. Public,
unspecified, multicast, and scoped addresses are rejected before a socket is
opened. `--allow-non-rfc1918` admits public unicast IP literals but never
unspecified, multicast, scoped, or hostname destinations. HTTP proxies are
ignored, redirects are revalidated, and Postgres, Redis, HTTP, and gRPC dialers
all repeat the guard immediately before dialing.

### RAG

```sh
export PG_STAGING_DSN='postgres://USER:PASSWORD@127.0.0.1:5432/staging?sslmode=require'
export REDIS_STAGING_URL='redis://127.0.0.1:6379/0'
bin/intellox-probe rag \
  --qdrant-url http://127.0.0.1:6333 \
  --pg-dsn-env PG_STAGING_DSN --pg-schema public \
  --milvus-url http://127.0.0.1:19530 \
  --redis-url-env REDIS_STAGING_URL \
  --out-dir ./probe-out
```

Credential values are read only from the named environment variables and are
never included in a scorecard. Optional credential flags are
`--qdrant-api-key-env` and `--milvus-token-env`.

Checks are deliberately limited to metadata and read-only RPCs:

- **Qdrant:** `GET /collections` and `GET /collections/{name}` only. Both the
  current `config.optimizer_config` response shape and the spec's
  `optimizers_config` shape are accepted. `deleted_threshold >= 0.2` or
  `vacuum_min_vector_number >= 1000` is CRITICAL;
  `indexed_vectors_count < points_count` is HIGH. Optimizer/WAL metadata is
  included in evidence. Qdrant has no standard API for proving that an external
  forced-compaction trigger exists, so threshold findings remain conservative
  and the remediation requires a verified external trigger or lower thresholds.
- **pgvector:** connections set `default_transaction_read_only=on`, explicitly
  execute `SET TRANSACTION READ ONLY`, verify `SHOW transaction_read_only`, and
  roll back. Catalog reads cover live/dead tuples, vacuum timestamps, HNSW
  indexes, vector column types, and reloptions. A vector table with dead tuples
  and either no manual vacuum in the last 24 hours or the default 20% + 50-row
  autovacuum trigger is CRITICAL.
- **Milvus:** only `ShowCollections`, `DescribeCollection`,
  `GetCollectionStatistics`, `GetPersistentSegmentInfo`, and `GetMetrics` are
  called. Explicitly disabled global or collection auto-compaction and exposed
  `common.retentionDuration > 0` are CRITICAL. Segment rows minus reported live
  rows provide a conservative inferred deletion ratio; positive deletion below
  the 20% default trigger is CRITICAL. Milvus does not expose every global
  configuration key through these public RPCs on every release. Missing global
  auto-compaction or retention metadata produces a HIGH configuration-exposure
  finding rather than silently assuming a safe value. Exposed
  `dataCoord.compaction.single.ratio.threshold` overrides the 20% default.
- **Redis/RedisVL:** only `FT._LIST`, `FT.INFO`, bounded `SCAN`, `TTL`, and—when
  an ACL manifest is supplied—an ACL-only `FT.SEARCH` projection are used. SCAN
  reads at most 100 distinct keys per index and never reads key values. Missing
  `tenant_id`, `acl_scope`, or `subject_hash` attributes and sampled `TTL == -1`
  keys are CRITICAL.

An optional manifest enables the exact stale ACL exposure percentage:

```json
{
  "entries": [
    {
      "document_id": "doc-1",
      "tenant_id": "tenant-a",
      "acl_scope": "private",
      "subject_hash": "sha256:example"
    }
  ]
}
```

The probe returns only `tenant_id`, `acl_scope`, and `subject_hash` plus document
IDs from at most 100 search results per index. IDs and ACL values are compared
in memory and never persisted. Any stale sample produces HIGH with
`stale_acl_exposure_rate` computed as `stale / sampled * 100` to six decimal
places.

### Decision exposure and variance

```sh
bin/intellox-probe decision --logs ./synthetic-decisions.jsonl --regime all
```

JSONL is streamed record-by-record with a 16 MiB per-record bound. Coverage is
reported for the five core lineage fields and each selected regime. Raw record
values are not written to either scorecard. Floating aliases including exact
`gpt-4o` and names containing `latest` produce HIGH without copying the alias
into evidence. Healthcare clinician fields are measured only on records marked
`medical_necessity_denial: true` or
`decision_type: "medical_necessity_denial"`.

`--regime` accepts `all`, the compatibility aliases `ca-cppa`, `eu-ccd2`,
`health-hitl`, and `nydfs-cl7`, or a binding regime ID:

- `eu-ccd-2023-2225`
- `ca-cppa-admt`
- `co-sb26-189`
- `dpdp`
- `nydfs-cl7-2024`
- `ca-sb1120`
- `co-hb26-1139`

Only annex-v2-approved citations are emitted. The EU regime is split into
paragraph-specific findings so citations cannot bleed across requirements:

- `recourse_rejection`: Directive (EU) 2023/2225, Art. 18(8) and Art. 18(9);
- `prohibited_inputs`: Art. 18(3) for special-category and social-network input
  guardrails;
- `database_inputs`: Art. 18(3) with companion Art. 19(5) for database-sourced data;
- `personalised_offer`: Art. 13 for notice that a personalised offer uses
  automated processing, explicitly not a pricing flag; and
- `personalised_pricing`: Art. 10(5)(m) (SECCI) and Art. 11(4)(h) (ECCI for
  covered agreements), never Art. 13 alone.

The EU findings render their paragraph-level pins as verified by annex v2 and
retain the in-force-via-transposition status. Other binding citations are:

- Colorado HB 26-1139, **effective 2027-01-01 (not yet in force)**;
- California SB 1120, in force; and
- NYDFS Insurance Circular Letter No. 7 (2024), explicitly identified as
  supervisory guidance, not a statute or regulation.

The annex does not supply citations for `ca-cppa-admt`, `co-sb26-189`, or
`dpdp`; their configuration audits therefore have empty `statute_refs` rather
than invented legal citations.

The optional variance check uses exactly five identical temperature-zero
requests per synthetic fixture:

```sh
bin/intellox-probe decision \
  --logs ./synthetic-decisions.jsonl --regime nydfs-cl7 \
  --variance-endpoint http://127.0.0.1:8080/v1/chat/completions \
  --variance-fixtures ./synthetic-variance.json
```

Fixture JSON is strict and must explicitly attest to synthetic content:

```json
{
  "synthetic": true,
  "model": "synthetic-model",
  "fixtures": [{"id": "fixture-1", "prompt": "Synthetic input only"}]
}
```

For each fixture, the divergence count is `5 - frequency_of_modal_response_hash`.
The total rate is `100 * divergent_rollouts / (5 * fixture_count)`. Any rate
above 0% is HIGH. Remediation explains batching kernels, hardware/GPU variation,
reduction order, and runtime build differences. Prompts, responses, and response
hashes are not persisted.

Parquet input is not implemented; non-`.jsonl` decision input fails closed with
exit 1 rather than being misread.

### Offline report

```sh
bin/intellox-probe report --input ./probe-out/scorecard.json --out-dir ./rendered
```

Report performs no network operation. It rejects unknown, duplicate, or missing
members; inconsistent counts; non-annex citations; invalid timestamps and
severities; and any change to the locked disclaimer. Re-rendering uses only the
input JSON, including its original timestamp, and is byte-deterministic.

HTML has inline CSS only: no JavaScript, external fonts, CDN references, or
remote assets. It uses the required obsidian palette and print CSS. The same UPL
text appears in the JSON `disclaimer` member and HTML footer:

> This scorecard reflects deterministic technical configuration checks and does not constitute legal advice or regulatory certification.

## Scorecard and exit codes

The typed JSON contract contains `probe_version`, `run_timestamp_utc`,
`targets_scanned`, `summary_counts`, `findings`, and `disclaimer`. Every finding
contains `id`, `module`, `severity`, `statute_refs`, `evidence_metric`, and
`remediation_summary`. Files are written with mode 0600 via atomic rename.

- `0`: completed with zero CRITICAL findings (HIGH/MEDIUM may remain);
- `2`: completed with at least one CRITICAL finding;
- `1`: configuration, guard, input-schema, target, or runtime error.

Report preserves the input scorecard's exit status.

## Probe dependencies

The verifier keeps its existing stdlib + `klauspost/compress/zstd` dependency.
The probe adds only:

- `jackc/pgx/v5`: pure-Go PostgreSQL wire protocol and read-only transaction
  support;
- `redis/go-redis/v9`: pure-Go RESP client for the bounded RediSearch/TTL
  metadata commands;
- `milvus-io/milvus-proto/go-api/v2` with `google.golang.org/grpc` and protobuf:
  generated Milvus read RPC types and their transport, without importing the
  much larger Milvus client SDK.

Remaining module requirements are transitive protocol/runtime dependencies.
All probe and renderer JSON code uses `encoding/json/v2`; typed local JSON reads
use `RejectUnknownMembers(true)` and duplicate names fail closed.
