package probe

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

type postgresConfig struct {
	connection  *pgx.ConnConfig
	schema      string
	target      string
	allowPublic bool
}

func preparePostgres(options ragOptions) (*postgresConfig, error) {
	dsn, err := requiredSecret(options.pgDSNEnv)
	if err != nil {
		return nil, err
	}
	connection, err := pgx.ParseConfig(dsn)
	if err != nil {
		return nil, errConfig("Postgres DSN could not be parsed")
	}
	if _, err := ValidateTarget(connection.Host, options.common.allowPublic); err != nil {
		return nil, errConfig(err.Error())
	}
	if strings.EqualFold(connection.Host, "localhost") {
		connection.Host = "127.0.0.1"
	}
	connection.ConnectTimeout = options.common.timeout()
	connection.RuntimeParams["default_transaction_read_only"] = "on"
	connection.RuntimeParams["statement_timeout"] = strconv.FormatInt(options.common.timeout().Milliseconds(), 10)
	connection.LookupFunc = func(_ context.Context, host string) ([]string, error) {
		if _, err := ValidateTarget(host, options.common.allowPublic); err != nil {
			return nil, err
		}
		return []string{host}, nil
	}
	connection.DialFunc = func(ctx context.Context, network, address string) (net.Conn, error) {
		return guardedDial(ctx, network, address, options.common.allowPublic)
	}
	target := "postgres://" + net.JoinHostPort(connection.Host, strconv.FormatUint(uint64(connection.Port), 10))
	return &postgresConfig{connection: connection, schema: options.pgSchema, target: targetName("pgvector", target, options.common.redactHosts), allowPublic: options.common.allowPublic}, nil
}

type postgresTableStats struct {
	schema         string
	table          string
	live           int64
	dead           int64
	lastVacuum     *time.Time
	lastAutoVacuum *time.Time
	hasHNSW        bool
	hasVector      bool
	reloptions     []string
}

func probePostgres(ctx context.Context, config *postgresConfig, card *Scorecard) error {
	connection, err := pgx.ConnectConfig(ctx, config.connection)
	if err != nil {
		return err
	}
	defer connection.Close(context.Background())
	transaction, err := connection.Begin(ctx)
	if err != nil {
		return err
	}
	defer transaction.Rollback(context.Background())
	if _, err := transaction.Exec(ctx, "SET TRANSACTION READ ONLY"); err != nil {
		return fmt.Errorf("enforce READ ONLY transaction: %w", err)
	}
	var readOnly string
	if err := transaction.QueryRow(ctx, "SHOW transaction_read_only").Scan(&readOnly); err != nil || readOnly != "on" {
		return fmt.Errorf("Postgres did not confirm a read-only transaction")
	}
	rows, err := transaction.Query(ctx, `
SELECT s.schemaname, s.relname, s.n_live_tup, s.n_dead_tup,
       s.last_vacuum, s.last_autovacuum,
       EXISTS (
         SELECT 1 FROM pg_index i
         WHERE i.indrelid = c.oid AND pg_get_indexdef(i.indexrelid) ILIKE '% USING hnsw %'
       ) AS has_hnsw,
       EXISTS (
         SELECT 1 FROM pg_attribute a JOIN pg_type t ON t.oid = a.atttypid
         WHERE a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped
           AND t.typname IN ('vector', 'halfvec', 'sparsevec')
       ) AS has_vector,
       c.reloptions
FROM pg_stat_user_tables s
JOIN pg_class c ON c.oid = s.relid
WHERE s.schemaname = $1
ORDER BY s.relname`, config.schema)
	if err != nil {
		return err
	}
	defer rows.Close()
	tables := make([]postgresTableStats, 0)
	for rows.Next() {
		var stats postgresTableStats
		if err := rows.Scan(&stats.schema, &stats.table, &stats.live, &stats.dead, &stats.lastVacuum, &stats.lastAutoVacuum, &stats.hasHNSW, &stats.hasVector, &stats.reloptions); err != nil {
			return err
		}
		tables = append(tables, stats)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	initialFindings := len(card.Findings)
	vectorTables := 0
	for _, stats := range tables {
		if !stats.hasVector && !stats.hasHNSW {
			continue
		}
		vectorTables++
		scaleFactor, scaleCustom := reloption(stats.reloptions, "autovacuum_vacuum_scale_factor")
		threshold, thresholdCustom := reloption(stats.reloptions, "autovacuum_vacuum_threshold")
		defaultAutoVacuum := (!scaleCustom || scaleFactor == "0.2") && (!thresholdCustom || threshold == "50")
		recentManualVacuum := stats.lastVacuum != nil && time.Since(*stats.lastVacuum) <= 24*time.Hour
		metric := fmt.Sprintf("schema=%s; table=%s; n_live_tup=%d; n_dead_tup=%d; has_hnsw=%t; autovacuum_vacuum_scale_factor=%s; autovacuum_vacuum_threshold=%s; recent_manual_vacuum=%t; last_autovacuum_present=%t", stats.schema, stats.table, stats.live, stats.dead, stats.hasHNSW, displayReloption(scaleFactor, scaleCustom), displayReloption(threshold, thresholdCustom), recentManualVacuum, stats.lastAutoVacuum != nil)
		if stats.dead > 0 && (!recentManualVacuum || defaultAutoVacuum) {
			card.add("rag.pgvector.ghost_tuples."+stats.schema+"."+stats.table, "rag.pgvector", "CRITICAL", metric,
				"Dead tuples remain in vector-bearing heap pages and can remain reachable through HNSW graphs. Schedule a manual VACUUM and tune autovacuum below the default 20% + 50-row trigger for this table; do not treat index deletion alone as physical erasure.")
		}
	}
	if len(card.Findings) == initialFindings {
		card.add("rag.pgvector.ghost_tuples", "rag.pgvector", "PASS", fmt.Sprintf("schema=%s; vector_tables=%d; critical_tables=0", config.schema, vectorTables),
			"No dead-tuple finding was detected on vector-bearing tables by the read-only catalog checks.")
	}
	return nil
}

func reloption(options []string, name string) (string, bool) {
	prefix := name + "="
	for _, option := range options {
		if strings.HasPrefix(option, prefix) {
			return strings.TrimPrefix(option, prefix), true
		}
	}
	return "", false
}

func displayReloption(value string, custom bool) string {
	if !custom {
		return "default"
	}
	return value
}
