package gateway

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"time"
)

const (
	incomingCIMDMaxAddresses = 8
	incomingCIMDTimeout      = 5 * time.Second
)

// NewIncomingCIMDHTTPClient retrieves public client metadata in isolation.
// The zero NetworkPolicy deliberately excludes instance and account exceptions.
func NewIncomingCIMDHTTPClient() *http.Client {
	client := &http.Client{
		Timeout: incomingCIMDTimeout,
		Transport: &http.Transport{
			DialContext:            incomingCIMDDialContext(net.DefaultResolver.LookupNetIP, (&net.Dialer{}).DialContext),
			DisableKeepAlives:      true,
			DisableCompression:     true,
			TLSHandshakeTimeout:    incomingCIMDTimeout,
			ResponseHeaderTimeout:  incomingCIMDTimeout,
			MaxResponseHeaderBytes: 16 << 10,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return client
}

func incomingCIMDDialContext(lookup func(context.Context, string, string) ([]netip.Addr, error), dial dialTCP) dialTCP {
	publicOnly := func(context.Context) (NetworkPolicy, error) { return NetworkPolicy{}, nil }
	return dialContext(publicOnly, func(ctx context.Context, network, host string) ([]netip.Addr, error) {
		addresses, err := lookup(ctx, network, host)
		if err == nil && len(addresses) > incomingCIMDMaxAddresses {
			return nil, ErrNetworkPolicyDenied
		}
		return addresses, err
	}, func(ctx context.Context, network, target string) (net.Conn, error) {
		checked, err := netip.ParseAddrPort(target)
		if err != nil {
			return nil, ErrNetworkPolicyDenied
		}
		conn, err := dial(ctx, network, target)
		if err != nil {
			return nil, err
		}
		peer, ok := conn.RemoteAddr().(*net.TCPAddr)
		if ok {
			actual := peer.AddrPort()
			if actual.Addr().Unmap() == checked.Addr().Unmap() && actual.Port() == checked.Port() {
				return conn, nil
			}
		}
		conn.Close()
		return nil, fmt.Errorf("адрес соединения не совпадает с проверенным адресом CIMD: %w", ErrNetworkPolicyDenied)
	})
}
