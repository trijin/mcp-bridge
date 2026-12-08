package main

import (
	"net/netip"
	"net/url"

	"mcp-bridge/internal/core"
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
	return core.ValidPublicCIMDDNSHost(host)
}

func isOutboundCIMDPath(path string) bool { return path == gateway.OutboundCIMDPath }
