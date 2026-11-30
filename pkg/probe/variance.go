// SPDX-License-Identifier: Apache-2.0

package probe

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/url"
	"strconv"

	json "encoding/json/v2"
)

type varianceFixtureFile struct {
	Synthetic bool              `json:"synthetic"`
	Model     string            `json:"model"`
	Fixtures  []varianceFixture `json:"fixtures"`
}

type varianceFixture struct {
	ID     string `json:"id"`
	Prompt string `json:"prompt"`
}

type varianceConfig struct {
	endpoint *url.URL
	model    string
	fixtures []varianceFixture
	target   string
	client   *http.Client
}

func prepareVariance(options decisionOptions) (*varianceConfig, error) {
	endpoint, err := validatedURL(options.varianceEndpoint, options.common.allowPublic, "http", "https")
	if err != nil {
		return nil, err
	}
	var input varianceFixtureFile
	if err := readStrictFile(options.varianceFixtures, 16<<20, &input); err != nil {
		return nil, err
	}
	if !input.Synthetic {
		return nil, errConfig("variance fixtures must explicitly set synthetic=true")
	}
	if input.Model == "" || len(input.Fixtures) == 0 {
		return nil, errConfig("variance fixtures require model and at least one fixture")
	}
	for _, fixture := range input.Fixtures {
		if fixture.ID == "" || fixture.Prompt == "" {
			return nil, errConfig("variance fixtures require non-empty id and prompt members")
		}
	}
	return &varianceConfig{
		endpoint: endpoint, model: input.Model, fixtures: input.Fixtures,
		target: targetName("variance", safeURLTarget(endpoint), options.common.redactHosts),
		client: guardedHTTPClient(options.common.allowPublic, options.common.timeout()),
	}, nil
}

func probeVariance(ctx context.Context, config *varianceConfig, card *Scorecard) error {
	totalRequests := 0
	divergentRequests := 0
	for range config.fixtures {
		totalRequests += 5
	}
	for _, fixture := range config.fixtures {
		hashes := make([][32]byte, 0, 5)
		for rollout := 0; rollout < 5; rollout++ {
			content, err := varianceRequest(ctx, config, fixture.Prompt)
			if err != nil {
				return err
			}
			hashes = append(hashes, sha256.Sum256([]byte(content)))
		}
		frequency := make(map[[32]byte]int)
		modal := 0
		for _, hash := range hashes {
			frequency[hash]++
			if frequency[hash] > modal {
				modal = frequency[hash]
			}
		}
		divergentRequests += len(hashes) - modal
	}
	rate := float64(divergentRequests) * 100 / float64(totalRequests)
	severity := "PASS"
	if rate > 0 {
		severity = "HIGH"
	}
	card.add("decision.variance", "decision.variance", severity,
		fmt.Sprintf("fixtures=%d; rollouts_per_fixture=5; temperature=0; total_rollouts=%d; divergent_rollouts=%d; variance_rate_pct=%s", len(config.fixtures), totalRequests, divergentRequests, strconv.FormatFloat(rate, 'f', 6, 64)),
		"Any temp-0 divergence is HIGH. Non-deterministic batching kernels, hardware/GPU differences, floating-point reduction order, and runtime build variation can change responses even at temperature=0. Pin immutable model/runtime and hardware profiles, stabilize batching, and record response hashes for replay; synthetic prompt and response values were not persisted.")
	return nil
}

func varianceRequest(ctx context.Context, config *varianceConfig, prompt string) (string, error) {
	type message struct {
		Role    string `json:"role"`
		Content string `json:"content"`
	}
	requestBody := struct {
		Model       string    `json:"model"`
		Messages    []message `json:"messages"`
		Temperature int       `json:"temperature"`
		Stream      bool      `json:"stream"`
	}{Model: config.model, Messages: []message{{Role: "user", Content: prompt}}, Temperature: 0, Stream: false}
	encoded, err := json.Marshal(requestBody)
	if err != nil {
		return "", err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, config.endpoint.String(), bytes.NewReader(encoded))
	if err != nil {
		return "", err
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := config.client.Do(request)
	if err != nil {
		return "", err
	}
	var document any
	if err := readExternalJSON(response, &document); err != nil {
		return "", err
	}
	choices, ok := valueAt(document, "choices").([]any)
	if !ok || len(choices) == 0 {
		return "", fmt.Errorf("variance endpoint returned no choices")
	}
	choice, ok := choices[0].(map[string]any)
	if !ok {
		return "", fmt.Errorf("variance endpoint returned an invalid choice")
	}
	content, ok := valueAt(choice, "message", "content").(string)
	if !ok {
		return "", fmt.Errorf("variance endpoint returned no message content")
	}
	return content, nil
}
