package main

import (
	"net/netip"
	"net/url"
	"strings"

	"mcp-bridge/internal/gateway"
)

func newOutboundCIMD(origin string) *gateway.OutboundCIMD {
	canonical, err := canonicalOrigin(origin)
	if err != nil || canonical != origin {
		return nil
	}
	u, err := url.Parse(canonical)
	if err != nil || u.Scheme != "https" || u.Port() == "0" || !publicCIMDHost(u.Hostname()) {
		return nil
	}
	return gateway.NewOutboundCIMD(u)
}

// Verify the hostname's shape without resolving any DNS or making requests.
// Public reachability and certificate validity are deployment prerequisites.
func publicCIMDHost(host string) bool {
	if ip, err := netip.ParseAddr(host); err == nil {
		_, special := gateway.SpecialHostRule(host)
		return !special && ip.IsGlobalUnicast() && !ip.IsPrivate()
	}
	labels := strings.Split(host, ".")
	if len(labels) < 2 || len(host) > 253 {
		return false
	}
	switch labels[len(labels)-1] {
	case "alt", "arpa", "example", "internal", "invalid", "local", "localhost", "onion", "test":
		return false
	}
	for _, reserved := range []string{"example.com", "example.net", "example.org"} {
		if host == reserved || strings.HasSuffix(host, "."+reserved) {
			return false
		}
	}
	for _, label := range labels {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' || strings.ContainsRune(label, '_') {
			return false
		}
	}
	return true
}

func isOutboundCIMDPath(path string) bool { return path == gateway.OutboundCIMDPath }
