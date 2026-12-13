package gateway

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

type NetworkPolicy struct {
	Revision     uint64
	AllowPrivate bool
	Allowed      []netip.Prefix
}

// ErrNetworkPolicyDenied means the instance policy rejected every resolved address.
var ErrNetworkPolicyDenied = errors.New("соединение заблокировано сетевой политикой экземпляра")

var specialNetworks = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"), netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"), netip.MustParsePrefix("2001::/23"),
	netip.MustParsePrefix("2001:db8::/32"), netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("3fff::/20"),
	// Azure platform services, the AWS service range, and GCE metadata.
	netip.MustParsePrefix("168.63.129.16/32"), netip.MustParsePrefix("fd00:ec2::/32"),
	netip.MustParsePrefix("fd20:ce::254/128"),
}
var globalIPv6 = netip.MustParsePrefix("2000::/3")

// SpecialHostRule returns the normalized address of a rule that enables a single special host.
func SpecialHostRule(entry string) (netip.Addr, bool) {
	prefix, err := netip.ParsePrefix(entry)
	if err != nil {
		ip, err := netip.ParseAddr(entry)
		if err != nil {
			return netip.Addr{}, false
		}
		prefix = netip.PrefixFrom(ip, ip.BitLen())
	}
	if !prefix.IsSingleIP() {
		return netip.Addr{}, false
	}
	ip := prefix.Addr().Unmap()
	return ip, requiresExplicitAddressRule(ip)
}

func requiresExplicitAddressRule(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.Is4() && !ip.IsPrivate() && !globalIPv6.Contains(ip) {
		return true
	}
	for _, special := range specialNetworks {
		if special.Contains(ip) {
			return true
		}
	}
	return false
}

func (p NetworkPolicy) permits(ip netip.Addr) bool {
	if ip.Zone() != "" {
		return false
	}
	ip = ip.Unmap()
	if !ip.IsValid() || ip.IsMulticast() || ip.IsUnspecified() || ip == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		return false
	}
	// A broad private-network allowlist must not implicitly enable a
	// service address. A host-specific entry is required for those addresses.
	specialAddress := requiresExplicitAddressRule(ip)
	for _, cidr := range p.Allowed {
		if cidr.Addr().Is4In6() && cidr.Bits() >= 96 {
			cidr = netip.PrefixFrom(cidr.Addr().Unmap(), cidr.Bits()-96)
		}
		if cidr.Contains(ip) && (!specialAddress || cidr.IsSingleIP()) {
			return true
		}
	}
	if specialAddress {
		return false
	}
	if ip.IsPrivate() {
		return p.AllowPrivate
	}
	return ip.IsGlobalUnicast()
}

// DialContext connects directly to a permitted numeric IP for the given TCP endpoint.
func DialContext(policy func(context.Context) (NetworkPolicy, error)) func(context.Context, string, string) (net.Conn, error) {
	return dialContext(policy, net.DefaultResolver.LookupNetIP, (&net.Dialer{}).DialContext)
}

type dialTCP func(context.Context, string, string) (net.Conn, error)

func dialContext(policy func(context.Context) (NetworkPolicy, error), lookup func(context.Context, string, string) ([]netip.Addr, error), dial dialTCP) dialTCP {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		family := "ip"
		switch network {
		case "tcp":
		case "tcp4":
			family = "ip4"
		case "tcp6":
			family = "ip6"
		default:
			return nil, errors.New("ожидается TCP")
		}
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		ips, err := lookup(ctx, family, host)
		if err != nil {
			return nil, err
		}
		rules, err := policy(ctx)
		if err != nil {
			return nil, err
		}
		candidates := make([]netip.Addr, 0, len(ips))
		for _, ip := range ips {
			if rules.permits(ip) {
				candidates = append(candidates, ip.Unmap())
			}
		}
		if len(candidates) == 0 {
			if len(ips) == 0 {
				return nil, errors.New("поиск DNS не вернул адресов")
			}
			return nil, ErrNetworkPolicyDenied
		}
		deadline, _ := ctx.Deadline()
		var dialErr error
		for i, ip := range candidates {
			if i > 0 {
				rules, err = policy(ctx)
				if err != nil {
					return nil, err
				}
				if !rules.permits(ip) {
					continue
				}
			}
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			budget := time.Until(deadline) / time.Duration(len(candidates)-i)
			attempt, stop := context.WithTimeout(ctx, budget)
			conn, err := dial(attempt, network, net.JoinHostPort(ip.String(), port))
			stop()
			if err == nil {
				return conn, nil
			}
			dialErr = err
		}
		return nil, dialErr
	}
}

func originHost(u *url.URL) string {
	host := u.Hostname()
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.String()
	}
	// DNS letters are ASCII case-insensitive. Preserve non-ASCII characters.
	return strings.Map(func(r rune) rune {
		if r >= 'A' && r <= 'Z' {
			return r + ('a' - 'A')
		}
		return r
	}, host)
}

func originPort(u *url.URL) string {
	if p := u.Port(); p != "" {
		return strings.TrimLeft(p, "0")
	}
	if u.Scheme == "https" {
		return "443"
	}
	return "80"
}

func HTTPClient(policy func(context.Context) (NetworkPolicy, error)) *http.Client {
	return &http.Client{
		Transport: &http.Transport{DialContext: DialContext(policy), DisableKeepAlives: true, TLSHandshakeTimeout: 10 * time.Second, ResponseHeaderTimeout: 20 * time.Second, MaxResponseHeaderBytes: 1 << 20},
		CheckRedirect: func(r *http.Request, via []*http.Request) error {
			origin := via[0].URL
			if len(via) >= 8 || r.URL.User != nil || r.URL.Scheme != origin.Scheme || originHost(r.URL) != originHost(origin) || originPort(r.URL) != originPort(origin) {
				return errors.New("перенаправление за пределы исходного сервера запрещено")
			}
			return nil
		},
	}
}
