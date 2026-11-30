// SPDX-License-Identifier: Apache-2.0

package probe

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	json "encoding/json/v2"
)

var dialContextFn = (&net.Dialer{}).DialContext

func validatedURL(raw string, allowPublic bool, schemes ...string) (*url.URL, error) {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || parsed.Hostname() == "" {
		return nil, errConfig("target URL is invalid")
	}
	allowedScheme := false
	for _, scheme := range schemes {
		if parsed.Scheme == scheme {
			allowedScheme = true
			break
		}
	}
	if !allowedScheme {
		return nil, errConfig("target URL has a disallowed scheme")
	}
	if _, err := ValidateTarget(raw, allowPublic); err != nil {
		return nil, errConfig(err.Error())
	}
	if strings.EqualFold(parsed.Hostname(), "localhost") {
		host := "127.0.0.1"
		if port := parsed.Port(); port != "" {
			parsed.Host = net.JoinHostPort(host, port)
		} else {
			parsed.Host = host
		}
	}
	return parsed, nil
}

func safeURLTarget(parsed *url.URL) string {
	return parsed.Scheme + "://" + parsed.Host
}

func guardedDial(ctx context.Context, network, address string, allowPublic bool) (net.Conn, error) {
	if _, err := ValidateTarget(address, allowPublic); err != nil {
		return nil, err
	}
	return dialContextFn(ctx, network, address)
}

func guardedHTTPClient(allowPublic bool, timeout time.Duration) *http.Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		return guardedDial(ctx, network, address, allowPublic)
	}
	return &http.Client{
		Transport: transport, Timeout: timeout,
		CheckRedirect: func(request *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return fmt.Errorf("too many redirects")
			}
			_, err := validatedURL(request.URL.String(), allowPublic, "http", "https")
			return err
		},
	}
}

func readExternalJSON(response *http.Response, destination any) error {
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return fmt.Errorf("target returned HTTP status %d", response.StatusCode)
	}
	if err := json.UnmarshalRead(io.LimitReader(response.Body, 16<<20), destination); err != nil {
		return fmt.Errorf("decode target metadata: %w", err)
	}
	return nil
}

func valueAt(root any, path ...string) any {
	current := root
	for _, component := range path {
		object, ok := current.(map[string]any)
		if !ok {
			return nil
		}
		current = object[component]
	}
	return current
}

func floatAt(root any, path ...string) (float64, bool) {
	value := valueAt(root, path...)
	switch number := value.(type) {
	case float64:
		return number, true
	case float32:
		return float64(number), true
	case int:
		return float64(number), true
	case int64:
		return float64(number), true
	case uint64:
		return float64(number), true
	default:
		return 0, false
	}
}

func stringAt(root any, path ...string) (string, bool) {
	value, ok := valueAt(root, path...).(string)
	return value, ok
}

func boolAt(root any, path ...string) (bool, bool) {
	value, ok := valueAt(root, path...).(bool)
	return value, ok
}
