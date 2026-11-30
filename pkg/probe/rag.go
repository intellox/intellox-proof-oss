// SPDX-License-Identifier: Apache-2.0

package probe

import (
	"context"
	"fmt"
)

func executeRAG(options ragOptions) (int, error) {
	// Complete destination and credential admission before the first probe so a
	// rejected later target cannot leave an earlier network side effect.
	var qdrant *qdrantConfig
	var postgres *postgresConfig
	var milvus *milvusConfig
	var redis *redisConfig
	var err error
	if options.qdrantURL != "" {
		qdrant, err = prepareQdrant(options)
		if err != nil {
			return ExitError, err
		}
	}
	if options.pgDSNEnv != "" {
		postgres, err = preparePostgres(options)
		if err != nil {
			return ExitError, err
		}
	}
	if options.milvusURL != "" {
		milvus, err = prepareMilvus(options)
		if err != nil {
			return ExitError, err
		}
	}
	if options.redisURLEnv != "" {
		redis, err = prepareRedis(options)
		if err != nil {
			return ExitError, err
		}
	}

	targets := make([]string, 0, 4)
	if qdrant != nil {
		targets = append(targets, qdrant.target)
	}
	if postgres != nil {
		targets = append(targets, postgres.target)
	}
	if milvus != nil {
		targets = append(targets, milvus.target)
	}
	if redis != nil {
		targets = append(targets, redis.target)
	}
	card := newScorecard(targets)
	probe := func(name string, function func(context.Context, *Scorecard) error) error {
		ctx, cancel := context.WithTimeout(context.Background(), options.common.timeout())
		defer cancel()
		if err := function(ctx, card); err != nil {
			return fmt.Errorf("%s read-only probe: %w", name, err)
		}
		return nil
	}
	if qdrant != nil {
		if err := probe("qdrant", func(ctx context.Context, card *Scorecard) error { return probeQdrant(ctx, qdrant, card) }); err != nil {
			return ExitError, err
		}
	}
	if postgres != nil {
		if err := probe("pgvector", func(ctx context.Context, card *Scorecard) error { return probePostgres(ctx, postgres, card) }); err != nil {
			return ExitError, err
		}
	}
	if milvus != nil {
		if err := probe("milvus", func(ctx context.Context, card *Scorecard) error { return probeMilvus(ctx, milvus, card) }); err != nil {
			return ExitError, err
		}
	}
	if redis != nil {
		if err := probe("redis", func(ctx context.Context, card *Scorecard) error { return probeRedis(ctx, redis, card) }); err != nil {
			return ExitError, err
		}
	}
	if err := writeScorecard(card, options.common.outDir, options.common.format); err != nil {
		return ExitError, err
	}
	return card.exitCode(), nil
}
