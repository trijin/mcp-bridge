package gateway

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
)

func TestIncomingCIMDDialRejectsNonpublicAddresses(t *testing.T) {
	for _, addresses := range [][]netip.Addr{
		{netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("::1"), netip.MustParseAddr("169.254.0.1")},
		make([]netip.Addr, incomingCIMDMaxAddresses+1),
	} {
		dial := incomingCIMDDialContext(
			func(context.Context, string, string) ([]netip.Addr, error) { return addresses, nil },
			func(context.Context, string, string) (net.Conn, error) {
				t.Fatal("address passed to TCP dial")
				return nil, nil
			},
		)
		if _, err := dial(t.Context(), "tcp", "fixture.domain.com:443"); !errors.Is(err, ErrNetworkPolicyDenied) {
			t.Fatalf("expected network policy denial, got %v", err)
		}
	}
}

func TestIncomingCIMDDialChecksTCPPeer(t *testing.T) {
	const selected = "8.8.8.8:443"
	for _, peer := range []string{selected, "8.8.8.8:444", "127.0.0.1:443"} {
		t.Run(peer, func(t *testing.T) {
			local, other := net.Pipe()
			defer local.Close()
			defer other.Close()
			actual := &cimdTestConn{Conn: local, address: net.TCPAddrFromAddrPort(netip.MustParseAddrPort(peer))}
			dial := incomingCIMDDialContext(
				func(context.Context, string, string) ([]netip.Addr, error) {
					return []netip.Addr{netip.MustParseAddr("192.168.10.1"), netip.MustParseAddr("8.8.8.8")}, nil
				},
				func(_ context.Context, _, target string) (net.Conn, error) {
					if target != selected {
						t.Fatalf("wrong numeric target %s", target)
					}
					return actual, nil
				},
			)
			conn, err := dial(t.Context(), "tcp", "fixture.domain.com:443")
			if peer == selected {
				if err != nil || conn != actual || actual.closed {
					t.Fatal("checked peer was not accepted", err)
				}
			} else if !errors.Is(err, ErrNetworkPolicyDenied) || conn != nil || !actual.closed {
				t.Fatal("mismatched peer was not closed", err)
			}
		})
	}
}

type cimdTestConn struct {
	net.Conn
	address *net.TCPAddr
	closed  bool
}

func (c *cimdTestConn) RemoteAddr() net.Addr { return c.address }

func (c *cimdTestConn) Close() error {
	c.closed = true
	return c.Conn.Close()
}
