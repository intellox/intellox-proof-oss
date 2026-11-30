// SPDX-License-Identifier: Apache-2.0

package probe

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	json "encoding/json/v2"
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/milvus-io/milvus-proto/go-api/v2/commonpb"
	"github.com/milvus-io/milvus-proto/go-api/v2/milvuspb"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
)

type milvusConfig struct {
	address     string
	serverName  string
	secure      bool
	token       string
	target      string
	allowPublic bool
}

func prepareMilvus(options ragOptions) (*milvusConfig, error) {
	parsed, err := validatedURL(options.milvusURL, options.common.allowPublic, "http", "https", "grpc", "grpcs")
	if err != nil {
		return nil, err
	}
	if parsed.RawQuery != "" || parsed.Fragment != "" {
		return nil, errConfig("--milvus-url must not contain a query or fragment")
	}
	address := parsed.Host
	if parsed.Port() == "" {
		address = net.JoinHostPort(parsed.Hostname(), "19530")
	}
	token, err := requiredSecret(options.milvusTokenEnv)
	if err != nil {
		return nil, err
	}
	secure := parsed.Scheme == "https" || parsed.Scheme == "grpcs"
	return &milvusConfig{address: address, serverName: parsed.Hostname(), secure: secure, token: token, target: targetName("milvus", "milvus://"+address, options.common.redactHosts), allowPublic: options.common.allowPublic}, nil
}

func probeMilvus(ctx context.Context, config *milvusConfig, card *Scorecard) error {
	transport := insecure.NewCredentials()
	if config.secure {
		transport = credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS12, ServerName: config.serverName})
	}
	connection, err := grpc.DialContext(ctx, config.address,
		grpc.WithTransportCredentials(transport), grpc.WithBlock(),
		grpc.WithContextDialer(func(ctx context.Context, address string) (net.Conn, error) {
			return guardedDial(ctx, "tcp", address, config.allowPublic)
		}),
	)
	if err != nil {
		return err
	}
	defer connection.Close()
	if config.token != "" {
		ctx = metadata.AppendToOutgoingContext(ctx, "authorization", base64.StdEncoding.EncodeToString([]byte(config.token)))
	}
	client := milvuspb.NewMilvusServiceClient(connection)
	collections, err := client.ShowCollections(ctx, &milvuspb.ShowCollectionsRequest{Type: milvuspb.ShowType_All})
	if err != nil {
		return err
	}
	if err := milvusStatus(collections.GetStatus()); err != nil {
		return err
	}

	serverConfig := readMilvusServerConfig(ctx, client)
	initialFindings := len(card.Findings)
	autoEnabled, autoExposed := milvusBoolConfig(serverConfig, "dataCoord.compaction.enableAutoCompaction")
	retention, retentionExposed := milvusFloatConfig(serverConfig, "common.retentionDuration")
	deleteRatioThreshold := 0.2
	if configured, ok := milvusFloatConfig(serverConfig, "dataCoord.compaction.single.ratio.threshold"); ok && configured >= 0 {
		deleteRatioThreshold = configured
	}
	if autoExposed && !autoEnabled {
		card.add("rag.milvus.auto_compaction", "rag.milvus", "CRITICAL", "dataCoord.compaction.enableAutoCompaction=false",
			"Automatic compaction is disabled. Enable dataCoord.compaction.enableAutoCompaction and verify that deleted entities and binlogs are physically reclaimed.")
	}
	if retentionExposed && retention > 0 {
		card.add("rag.milvus.retention", "rag.milvus", "CRITICAL", fmt.Sprintf("common.retentionDuration=%s seconds", strconv.FormatFloat(retention, 'f', -1, 64)),
			"The Time Travel window retains deleted binlogs beyond immediate erasure. Set common.retentionDuration to 0 where supported and align any remaining retention with the applicable erasure SLA.")
	}
	if !autoExposed || !retentionExposed {
		card.add("rag.milvus.config_exposure", "rag.milvus", "HIGH",
			fmt.Sprintf("auto_compaction_exposed=%t; retention_duration_exposed=%t; segment_delete_ratio_threshold=%.6f", autoExposed, retentionExposed, deleteRatioThreshold),
			"The server did not expose every required global key through read-only collection/metrics metadata. Expose dataCoord.compaction.enableAutoCompaction and common.retentionDuration to the diagnostic principal; unobserved retention is not treated as proof of erasure.")
	}

	for _, name := range collections.GetCollectionNames() {
		description, err := client.DescribeCollection(ctx, &milvuspb.DescribeCollectionRequest{CollectionName: name})
		if err != nil {
			return err
		}
		if err := milvusStatus(description.GetStatus()); err != nil {
			return err
		}
		properties := make(map[string]string)
		for _, property := range description.GetProperties() {
			properties[property.GetKey()] = property.GetValue()
		}
		if value, ok := properties["collection.autocompaction.enabled"]; ok {
			enabled, parseErr := strconv.ParseBool(value)
			if parseErr != nil {
				return fmt.Errorf("collection %q has invalid auto-compaction metadata", name)
			}
			if !enabled {
				card.add("rag.milvus.auto_compaction."+name, "rag.milvus", "CRITICAL", fmt.Sprintf("collection=%s; collection.autocompaction.enabled=false", name),
					"Automatic compaction is disabled for this collection. Re-enable it and verify physical reclamation of deleted entities.")
			}
		}
		statistics, err := client.GetCollectionStatistics(ctx, &milvuspb.GetCollectionStatisticsRequest{CollectionName: name})
		if err != nil {
			return err
		}
		if err := milvusStatus(statistics.GetStatus()); err != nil {
			return err
		}
		segments, err := client.GetPersistentSegmentInfo(ctx, &milvuspb.GetPersistentSegmentInfoRequest{CollectionName: name})
		if err != nil {
			return err
		}
		if err := milvusStatus(segments.GetStatus()); err != nil {
			return err
		}
		liveRows := int64(-1)
		for _, statistic := range statistics.GetStats() {
			if statistic.GetKey() == "row_count" {
				liveRows, err = strconv.ParseInt(statistic.GetValue(), 10, 64)
				if err != nil {
					return fmt.Errorf("collection %q row-count metadata is invalid", name)
				}
			}
		}
		segmentRows := int64(0)
		for _, segment := range segments.GetInfos() {
			segmentRows += segment.GetNumRows()
		}
		if liveRows >= 0 && segmentRows > liveRows {
			deletedRows := segmentRows - liveRows
			ratio := float64(deletedRows) / float64(segmentRows)
			metric := fmt.Sprintf("collection=%s; segment_rows=%d; live_rows=%d; inferred_deleted_rows=%d; segment_delete_ratio=%.6f; compaction_ratio_threshold=%.6f", name, segmentRows, liveRows, deletedRows, ratio, deleteRatioThreshold)
			if deletedRows > 0 && ratio < deleteRatioThreshold {
				card.add("rag.milvus.deleted_segments."+name, "rag.milvus", "CRITICAL", metric,
					"Deleted entities persist below the segment compaction trigger ratio. Trigger read-only verification after an administrator compacts the affected segments and confirm that historical binlogs no longer expose the deleted entities.")
			}
		}
	}
	if len(card.Findings) == initialFindings {
		card.add("rag.milvus.compaction", "rag.milvus", "PASS", fmt.Sprintf("collections=%d; auto_compaction_disabled=0; retention_seconds=0; subthreshold_deleted_segments=0", len(collections.GetCollectionNames())),
			"No Milvus compaction, retention, or segment-deletion finding was detected in the exposed read-only metadata.")
	}
	return nil
}

func milvusStatus(status *commonpb.Status) error {
	if status == nil {
		return fmt.Errorf("Milvus response status is missing")
	}
	if status.GetErrorCode() != commonpb.ErrorCode_Success {
		return fmt.Errorf("Milvus read-only RPC returned status code %s", status.GetErrorCode().String())
	}
	return nil
}

func readMilvusServerConfig(ctx context.Context, client milvuspb.MilvusServiceClient) any {
	response, err := client.GetMetrics(ctx, &milvuspb.GetMetricsRequest{Request: `{"metric_type":"system_info"}`})
	if err != nil || response.GetStatus().GetErrorCode() != commonpb.ErrorCode_Success {
		return nil
	}
	var document any
	if err := json.Unmarshal([]byte(response.GetResponse()), &document); err != nil {
		return nil
	}
	return document
}

func milvusBoolConfig(root any, key string) (bool, bool) {
	value, ok := findMilvusConfig(root, key)
	if !ok {
		return false, false
	}
	switch typed := value.(type) {
	case bool:
		return typed, true
	case string:
		parsed, err := strconv.ParseBool(typed)
		return parsed, err == nil
	default:
		return false, false
	}
}

func milvusFloatConfig(root any, key string) (float64, bool) {
	value, ok := findMilvusConfig(root, key)
	if !ok {
		return 0, false
	}
	switch typed := value.(type) {
	case float64:
		return typed, true
	case string:
		parsed, err := strconv.ParseFloat(typed, 64)
		return parsed, err == nil
	default:
		return 0, false
	}
}

func findMilvusConfig(root any, key string) (any, bool) {
	normalizedWanted := normalizeConfigKey(key)
	var visit func(any) (any, bool)
	visit = func(current any) (any, bool) {
		switch typed := current.(type) {
		case map[string]any:
			for candidate, value := range typed {
				if normalizeConfigKey(candidate) == normalizedWanted {
					return value, true
				}
			}
			for _, value := range typed {
				if found, ok := visit(value); ok {
					return found, true
				}
			}
		case []any:
			for _, value := range typed {
				if found, ok := visit(value); ok {
					return found, true
				}
			}
		}
		return nil, false
	}
	return visit(root)
}

func normalizeConfigKey(key string) string {
	key = strings.ToLower(key)
	return strings.NewReplacer(".", "", "_", "", "-", "").Replace(key)
}
