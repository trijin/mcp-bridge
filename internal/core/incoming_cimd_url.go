package core

import "strings"

// ValidIncomingCIMDClientURL checks the public profile's exact client URL
// without consulting DNS. The outbound transport verifies real destinations.
func ValidIncomingCIMDClientURL(raw string) bool {
	if _, valid := autoCIMDDomain(raw); !valid {
		return false
	}
	u, _, _ := parseIncomingOAuthURL(raw)
	return ValidPublicCIMDDNSHost(u.Host)
}

// ValidPublicCIMDDNSHost checks the DNS-name part of the public CIMD profile.
func ValidPublicCIMDDNSHost(host string) bool {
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
