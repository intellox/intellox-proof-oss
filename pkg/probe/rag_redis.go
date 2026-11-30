// SPDX-License-Identifier: Apache-2.0

package probe

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/redis/go-redis/v9"
)

const maxRedisSampleKeys = 100

type aclManifest struct {
	Entries []aclManifestEntry `json:"entries"`
}

type aclManifestEntry struct {
	DocumentID  string `json:"document_id"`
	TenantID    string `json:"tenant_id"`
	ACLScope    string `json:"acl_scope"`
	SubjectHash string `json:"subject_hash"`
}

type redisConfig struct {
	options  *redis.Options
	target   string
	manifest *aclManifest
}

func prepareRedis(options ragOptions) (*redisConfig, error) {
	redisURL, err := requiredSecret(options.redisURLEnv)
	if err != nil {
		return nil, err
	}
	clientOptions, err := redis.ParseURL(redisURL)
	if err != nil {
		return nil, errConfig("Redis URL could not be parsed")
	}
	if _, err := ValidateTarget(clientOptions.Addr, options.common.allowPublic); err != nil {
		return nil, errConfig(err.Error())
	}
	if strings.HasPrefix(clientOptions.Addr, "localhost:") {
		clientOptions.Addr = "127.0.0.1:" + strings.TrimPrefix(clientOptions.Addr, "localhost:")
	}
	clientOptions.DialTimeout = options.common.timeout()
	clientOptions.ReadTimeout = options.common.timeout()
	clientOptions.Dialer = func(ctx context.Context, network, address string) (net.Conn, error) {
		return guardedDial(ctx, network, address, options.common.allowPublic)
	}
	var manifest *aclManifest
	if options.aclManifest != "" {
		manifest = &aclManifest{}
		if err := readStrictFile(options.aclManifest, 16<<20, manifest); err != nil {
			return nil, err
		}
		if manifest.Entries == nil {
			return nil, errConfig("ACL manifest requires an entries array")
		}
		for _, entry := range manifest.Entries {
			if entry.DocumentID == "" || entry.TenantID == "" || entry.ACLScope == "" || entry.SubjectHash == "" {
				return nil, errConfig("ACL manifest entries require document_id, tenant_id, acl_scope, and subject_hash")
			}
		}
	}
	return &redisConfig{options: clientOptions, target: targetName("redis", "redis://"+clientOptions.Addr, options.common.redactHosts), manifest: manifest}, nil
}

func probeRedis(ctx context.Context, config *redisConfig, card *Scorecard) error {
	client := redis.NewClient(config.options)
	defer client.Close()
	indexes, err := client.FT_List(ctx).Result()
	if err != nil {
		return err
	}
	initialFindings := len(card.Findings)
	for _, index := range indexes {
		info, err := client.FTInfo(ctx, index).Result()
		if err != nil {
			return err
		}
		attributes := make(map[string]bool)
		for _, attribute := range info.Attributes {
			attributes[attribute.Attribute] = true
			attributes[attribute.Identifier] = true
		}
		missing := make([]string, 0, 3)
		for _, required := range []string{"tenant_id", "acl_scope", "subject_hash"} {
			if !attributes[required] {
				missing = append(missing, required)
			}
		}
		metric := fmt.Sprintf("index=%s; attributes_present=%d; missing_acl_attributes=%s; num_docs=%d", index, len(attributes), strings.Join(nonNilStrings(missing), ","), info.NumDocs)
		if len(missing) > 0 {
			card.add("rag.redis.acl."+index, "rag.redis", "CRITICAL", metric,
				"Semantic cache entries are not enforceably scoped per principal and tenant. Add tenant_id, acl_scope, and subject_hash to the index schema and include them in every retrieval filter before serving cached content.")
		}

		noExpiry, sampled, err := redisNoExpirySample(ctx, client, info.IndexDefinition.Prefixes)
		if err != nil {
			return err
		}
		ttlMetric := fmt.Sprintf("index=%s; sampled_keys=%d; ttl_minus_one_keys=%d; values_read=0", index, sampled, noExpiry)
		if noExpiry > 0 {
			card.add("rag.redis.ttl."+index, "rag.redis", "CRITICAL", ttlMetric,
				"Sampled cache keys have no expiration. Apply a bounded TTL to every semantic-cache key and re-check expirations after deletion or entitlement changes; key values were not read by this probe.")
		}
		if config.manifest != nil {
			if err := redisACLDrift(ctx, client, index, info.IndexDefinition.Prefixes, config.manifest, card); err != nil {
				return err
			}
		}
	}
	if len(card.Findings) == initialFindings {
		card.add("rag.redis.cache", "rag.redis", "PASS", fmt.Sprintf("indexes=%d; missing_acl_indexes=0; ttl_minus_one_keys=0", len(indexes)),
			"No RedisVL ACL-attribute or non-expiring-key finding was detected in the bounded metadata sample.")
	}
	return nil
}

func redisNoExpirySample(ctx context.Context, client *redis.Client, prefixes []string) (int, int, error) {
	if len(prefixes) == 0 {
		prefixes = []string{""}
	}
	seen := make(map[string]struct{})
	noExpiry := 0
	for _, prefix := range prefixes {
		var cursor uint64
		for iterations := 0; iterations < 10 && len(seen) < maxRedisSampleKeys; iterations++ {
			keys, next, err := client.Scan(ctx, cursor, prefix+"*", maxRedisSampleKeys).Result()
			if err != nil {
				return 0, len(seen), err
			}
			for _, key := range keys {
				if _, duplicate := seen[key]; duplicate {
					continue
				}
				seen[key] = struct{}{}
				ttl, err := client.TTL(ctx, key).Result()
				if err != nil {
					return 0, len(seen), err
				}
				if ttl == -1 {
					noExpiry++
				}
				if len(seen) == maxRedisSampleKeys {
					break
				}
			}
			cursor = next
			if cursor == 0 {
				break
			}
		}
	}
	return noExpiry, len(seen), nil
}

func redisACLDrift(ctx context.Context, client *redis.Client, index string, prefixes []string, manifest *aclManifest, card *Scorecard) error {
	result, err := client.FTSearchWithArgs(ctx, index, "*", &redis.FTSearchOptions{
		Return: []redis.FTSearchReturn{{FieldName: "tenant_id"}, {FieldName: "acl_scope"}, {FieldName: "subject_hash"}},
		Limit:  maxRedisSampleKeys, DialectVersion: 2,
	}).Result()
	if err != nil {
		return err
	}
	expected := make(map[string]aclManifestEntry, len(manifest.Entries))
	for _, entry := range manifest.Entries {
		expected[entry.DocumentID] = entry
	}
	stale := 0
	for _, document := range result.Docs {
		entry, ok := expected[document.ID]
		if !ok {
			for _, prefix := range prefixes {
				if candidate, found := expected[strings.TrimPrefix(document.ID, prefix)]; found && strings.HasPrefix(document.ID, prefix) {
					entry, ok = candidate, true
					break
				}
			}
		}
		if !ok || document.Fields["tenant_id"] != entry.TenantID || document.Fields["acl_scope"] != entry.ACLScope || document.Fields["subject_hash"] != entry.SubjectHash {
			stale++
		}
	}
	rate := 0.0
	if len(result.Docs) > 0 {
		rate = float64(stale) * 100 / float64(len(result.Docs))
	}
	severity := "PASS"
	if stale > 0 {
		severity = "HIGH"
	}
	card.add("rag.redis.acl_drift."+index, "rag.redis", severity,
		fmt.Sprintf("index=%s; sampled_documents=%d; stale_documents=%d; stale_acl_exposure_rate=%s%%", index, len(result.Docs), stale, strconv.FormatFloat(rate, 'f', 6, 64)),
		"Re-index stale entitlement metadata and invalidate affected cache entries. Only document IDs and the three ACL attributes were compared in memory; no raw identifiers or values are persisted.")
	return nil
}
