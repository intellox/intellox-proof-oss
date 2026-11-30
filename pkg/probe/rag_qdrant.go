// SPDX-License-Identifier: Apache-2.0

package probe

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

type qdrantConfig struct {
	base   *url.URL
	apiKey string
	target string
	client *http.Client
}

func prepareQdrant(options ragOptions) (*qdrantConfig, error) {
	base, err := validatedURL(options.qdrantURL, options.common.allowPublic, "http", "https")
	if err != nil {
		return nil, err
	}
	if base.RawQuery != "" || base.Fragment != "" {
		return nil, errConfig("--qdrant-url must not contain a query or fragment")
	}
	key, err := requiredSecret(options.qdrantKeyEnv)
	if err != nil {
		return nil, err
	}
	return &qdrantConfig{
		base: base, apiKey: key, target: targetName("qdrant", safeURLTarget(base), options.common.redactHosts),
		client: guardedHTTPClient(options.common.allowPublic, options.common.timeout()),
	}, nil
}

func (config *qdrantConfig) get(ctx context.Context, path string) (any, error) {
	endpoint := strings.TrimSuffix(config.base.String(), "/") + path
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	if config.apiKey != "" {
		request.Header.Set("api-key", config.apiKey)
	}
	response, err := config.client.Do(request)
	if err != nil {
		return nil, err
	}
	var document any
	if err := readExternalJSON(response, &document); err != nil {
		return nil, err
	}
	return document, nil
}

func probeQdrant(ctx context.Context, config *qdrantConfig, card *Scorecard) error {
	document, err := config.get(ctx, "/collections")
	if err != nil {
		return err
	}
	result, ok := valueAt(document, "result", "collections").([]any)
	if !ok {
		return fmt.Errorf("collection list metadata is missing")
	}
	initialFindings := len(card.Findings)
	collections := 0
	for _, item := range result {
		object, ok := item.(map[string]any)
		if !ok {
			return fmt.Errorf("collection list entry is invalid")
		}
		name, ok := object["name"].(string)
		if !ok || name == "" {
			return fmt.Errorf("collection name metadata is missing")
		}
		collections++
		info, err := config.get(ctx, "/collections/"+url.PathEscape(name))
		if err != nil {
			return err
		}
		deleted, deletedOK := floatAt(info, "result", "optimizers_config", "deleted_threshold")
		if !deletedOK {
			deleted, deletedOK = floatAt(info, "result", "config", "optimizer_config", "deleted_threshold")
		}
		vacuum, vacuumOK := floatAt(info, "result", "optimizers_config", "vacuum_min_vector_number")
		if !vacuumOK {
			vacuum, vacuumOK = floatAt(info, "result", "config", "optimizer_config", "vacuum_min_vector_number")
		}
		points, pointsOK := floatAt(info, "result", "points_count")
		indexed, indexedOK := floatAt(info, "result", "indexed_vectors_count")
		if !deletedOK || !vacuumOK || !pointsOK || !indexedOK {
			return fmt.Errorf("collection %q lacks required optimizer or count metadata", name)
		}
		wal := "unexposed"
		if value, ok := stringAt(info, "result", "wal_status"); ok {
			wal = value
		} else if value, ok := boolAt(info, "result", "wal_status"); ok {
			wal = fmt.Sprintf("%t", value)
		} else if value, ok := stringAt(info, "result", "optimizer_status"); ok {
			wal = value
		}
		walConfigExposed := valueAt(info, "result", "wal_config") != nil || valueAt(info, "result", "config", "wal_config") != nil
		metric := fmt.Sprintf("collection=%s; deleted_threshold=%.6f; vacuum_min_vector_number=%d; points_count=%d; indexed_vectors_count=%d; wal_status=%s; wal_config_exposed=%t", name, deleted, int64(vacuum), int64(points), int64(indexed), wal, walConfigExposed)
		if deleted >= 0.2 || vacuum >= 1000 {
			card.add("rag.qdrant.compaction."+name, "rag.qdrant", "CRITICAL", metric,
				"Deleted vectors can remain physically present until optimizer thresholds trip. Lower deleted_threshold below 0.2 and vacuum_min_vector_number below 1000, or establish a verified external forced-compaction trigger; confirm segments no longer retain deleted vectors.")
		}
		if indexed < points {
			card.add("rag.qdrant.unindexed."+name, "rag.qdrant", "HIGH", metric,
				"Unindexed appendable segments are accumulating. Drain indexing work and investigate optimizer backlog before relying on deletion or retrieval completeness.")
		}
	}
	if len(card.Findings) == initialFindings {
		card.add("rag.qdrant.compaction", "rag.qdrant", "PASS", fmt.Sprintf("collections=%d; critical_thresholds=0; unindexed_collections=0", collections),
			"No Qdrant threshold or indexing finding was detected by the read-only metadata checks.")
	}
	return nil
}
