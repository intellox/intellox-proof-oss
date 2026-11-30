// SPDX-License-Identifier: Apache-2.0

// Package probe implements the read-only probe command surface and target guard.
package probe

import (
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strings"
)

var rfc1918Networks = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
}

// TargetIP extracts an IP literal without DNS resolution or socket creation.
func TargetIP(target string) (netip.Addr, error) {
	target = strings.TrimSpace(target)
	if target == "" {
		return netip.Addr{}, fmt.Errorf("target is required")
	}
	host := target
	if strings.Contains(target, "://") {
		parsed, err := url.Parse(target)
		if err != nil || parsed.Hostname() == "" {
			return netip.Addr{}, fmt.Errorf("target URL is invalid")
		}
		host = parsed.Hostname()
	} else if parsedHost, _, err := net.SplitHostPort(target); err == nil {
		host = parsedHost
	}
	if strings.EqualFold(host, "localhost") {
		return netip.MustParseAddr("127.0.0.1"), nil
	}
	address, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("target host %q is not an IP literal; DNS resolution is disabled", host)
	}
	address = address.Unmap()
	if address.Zone() != "" {
		return netip.Addr{}, fmt.Errorf("scoped target addresses are not supported")
	}
	return address, nil
}

// ValidateTarget rejects non-RFC1918 and non-loopback destinations before any
// resolver or network operation. The explicit override does not admit invalid,
// unspecified, or multicast destinations.
func ValidateTarget(target string, allowNonRFC1918 bool) (netip.Addr, error) {
	address, err := TargetIP(target)
	if err != nil {
		return netip.Addr{}, err
	}
	if !address.IsValid() || address.IsUnspecified() || address.IsMulticast() {
		return netip.Addr{}, fmt.Errorf("target %s is not a unicast host address", address)
	}
	if address.IsLoopback() {
		return address, nil
	}
	if address.Is4() {
		for _, network := range rfc1918Networks {
			if network.Contains(address) {
				return address, nil
			}
		}
	}
	if allowNonRFC1918 {
		return address, nil
	}
	return netip.Addr{}, fmt.Errorf("target %s is outside RFC1918/loopback; use --allow-non-rfc1918 to override", address)
}
