package gateway

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"sync/atomic"
	"testing"
	"time"
)

func TestEgressPolicyAddressClasses(t *testing.T) {
	prefix := netip.MustParsePrefix
	selected := NetworkPolicy{Allowed: []netip.Prefix{prefix("10.22.0.0/16"), prefix("fd01::/48")}}
	for _, tc := range []struct {
		ip     string
		policy NetworkPolicy
		want   bool
	}{
		{"8.8.8.8", NetworkPolicy{}, true}, {"2606:4700::1111", NetworkPolicy{}, true},
		{"10.22.1.2", NetworkPolicy{}, false}, {"fd01::1", NetworkPolicy{}, false},
		{"10.22.1.2", selected, true}, {"10.23.1.2", selected, false}, {"fd01::7", selected, true},
		{"::ffff:10.22.1.2", selected, true}, {"192.168.1.4", NetworkPolicy{AllowPrivate: true}, true},
		{"fd82::1", NetworkPolicy{AllowPrivate: true}, true},
		{"10.22.1.2", NetworkPolicy{Allowed: []netip.Prefix{prefix("::ffff:10.22.0.0/112")}}, true},
	} {
		if got := tc.policy.permits(netip.MustParseAddr(tc.ip)); got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.ip, got, tc.want)
		}
	}
	broad := NetworkPolicy{AllowPrivate: true, Allowed: []netip.Prefix{prefix("0.0.0.0/0"), prefix("::/0"), prefix("fc00::/7"), prefix("169.254.0.0/16")}}
	for _, addr := range []string{"127.0.0.1", "::ffff:127.0.0.1", "::1", "169.254.169.254", "fe80::2", "fd00:ec2::23", "fd00:ec2::123", "fd00:ec2::253", "fd00:ec2::254", "fd20:ce::254", "168.63.129.16", "2002::1", "64:ff9b::1"} {
		ip := netip.MustParseAddr(addr)
		if broad.permits(ip) || (NetworkPolicy{AllowPrivate: true}).permits(ip) {
			t.Errorf("broad allow reached %s", ip)
		}
		if !(NetworkPolicy{Allowed: []netip.Prefix{netip.PrefixFrom(ip, ip.BitLen())}}).permits(ip) {
			t.Errorf("explicit exception rejected %s", ip)
		}
	}
	for _, addr := range []string{"0.0.0.0", "::", "224.0.0.1", "ff02::1", "255.255.255.255", "fe80::1%eth0"} {
		ip := netip.MustParseAddr(addr)
		if (NetworkPolicy{Allowed: []netip.Prefix{netip.PrefixFrom(ip, ip.BitLen())}}).permits(ip) {
			t.Errorf("invalid TCP destination %s", ip)
		}
	}
}

func TestEgressHTTPRedirectRechecksPolicy(t *testing.T) {
	var reached atomic.Int32
	var allowed atomic.Bool
	var revoke atomic.Bool
	target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached.Add(1) }))
	defer target.Close()
	mux := http.NewServeMux()
	mux.HandleFunc("/finish", func(http.ResponseWriter, *http.Request) { reached.Add(1) })
	mux.HandleFunc("/other", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, target.URL, http.StatusFound) })
	mux.HandleFunc("/start", func(w http.ResponseWriter, r *http.Request) {
		if revoke.Load() {
			allowed.Store(false)
		}
		http.Redirect(w, r, "/finish", http.StatusFound)
	})
	server := httptest.NewServer(mux)
	defer server.Close()
	client := HTTPClient(func(context.Context) (NetworkPolicy, error) {
		if allowed.Load() {
			return NetworkPolicy{Allowed: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}}, nil
		}
		return NetworkPolicy{}, nil
	})
	get := func(path string) error {
		res, err := client.Get(server.URL + path)
		if err == nil {
			res.Body.Close()
		}
		return err
	}
	if err := get("/finish"); err == nil {
		t.Fatal("loopback was open by default")
	}
	allowed.Store(true)
	if err := get("/start"); err != nil || reached.Load() != 1 {
		t.Fatal("same-origin redirect", err)
	}
	if err := get("/other"); err == nil || reached.Load() != 1 {
		t.Fatal("redirect to another origin")
	}
	revoke.Store(true)
	if err := get("/start"); err == nil || reached.Load() != 1 {
		t.Fatal("redirect ignored the new policy")
	}
}

func TestEgressDNSPinsSocketAndPreservesTLSName(t *testing.T) {
	t.Setenv("HTTPS_PROXY", "http://proxy.invalid")
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, r.TLS.ServerName)
	}))
	defer server.Close()
	cert := server.Certificate()
	name := cert.DNSNames[0]
	source, _ := url.Parse(server.URL)
	ip := netip.MustParseAddr(source.Hostname())
	policy := func(context.Context) (NetworkPolicy, error) {
		return NetworkPolicy{Allowed: []netip.Prefix{netip.PrefixFrom(ip, ip.BitLen())}}, nil
	}
	client := HTTPClient(policy)
	transport := client.Transport.(*http.Transport)
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	transport.TLSClientConfig = &tls.Config{RootCAs: pool}
	var lookups atomic.Int32
	transport.DialContext = dialContext(policy, func(_ context.Context, _, host string) ([]netip.Addr, error) {
		if host != name && host != "wrong.invalid" {
			return nil, errors.New("unexpected lookup")
		}
		if lookups.Add(1) == 2 {
			return []netip.Addr{netip.MustParseAddr("10.0.0.7")}, nil
		}
		return []netip.Addr{netip.MustParseAddr("10.0.0.7"), ip}, nil
	}, (&net.Dialer{}).DialContext)
	call := func(host string) (string, error) {
		r, err := client.Get("https://" + net.JoinHostPort(host, source.Port()))
		if err != nil {
			return "", err
		}
		defer r.Body.Close()
		data, err := io.ReadAll(r.Body)
		return string(data), err
	}
	if got, err := call(name); err != nil || got != name || lookups.Load() != 1 {
		t.Fatalf("first TLS connection: sni=%q err=%v", got, err)
	}
	if _, err := call(name); err == nil || lookups.Load() != 2 {
		t.Fatal("second connection reached denied DNS answer")
	}
	if _, err := call("wrong.invalid"); err == nil {
		t.Fatal("TLS accepted a different hostname")
	} else {
		var mismatch x509.HostnameError
		if !errors.As(err, &mismatch) {
			t.Fatalf("expected hostname validation, got %v", err)
		}
	}
}

func TestEgressRedirectOrigin(t *testing.T) {
	client := HTTPClient(nil)
	for _, tc := range []struct {
		from, to string
		allow    bool
	}{
		{"https://EXAMPLE.invalid/a", "https://example.invalid:443/b", true},
		{"http://example.invalid:80", "http://EXAMPLE.invalid/a", true},
		{"http://example.invalid", "https://example.invalid", false},
		{"https://example.invalid", "https://example.invalid:8443", false},
		{"https://example.invalid", "https://user@example.invalid", false},
		{"https://[fe80::1%25ABC]", "https://[fe80::1%25abc]", false},
	} {
		src := httptest.NewRequest("GET", tc.from, nil)
		dest := httptest.NewRequest("GET", tc.to, nil)
		if ok := client.CheckRedirect(dest, []*http.Request{src}) == nil; ok != tc.allow {
			t.Errorf("redirect %s -> %s was allowed=%v", tc.from, tc.to, ok)
		}
	}
}

func TestEgressDialReservesTimeForSecondAddress(t *testing.T) {
	var deadlines []time.Time
	ips := []netip.Addr{netip.MustParseAddr("8.8.8.8"), netip.MustParseAddr("8.8.4.4")}
	lookup := func(context.Context, string, string) ([]netip.Addr, error) { return ips, nil }
	policy := func(context.Context) (NetworkPolicy, error) { return NetworkPolicy{}, nil }
	dial := dialContext(policy, lookup, func(ctx context.Context, _ string, addr string) (net.Conn, error) {
		d, _ := ctx.Deadline()
		deadlines = append(deadlines, d)
		if addr != net.JoinHostPort(ips[len(deadlines)-1].String(), "443") {
			t.Fatalf("unexpected numeric dial %s", addr)
		}
		return nil, context.DeadlineExceeded
	})
	_, err := dial(t.Context(), "tcp", "test.invalid:443")
	if !errors.Is(err, context.DeadlineExceeded) || len(deadlines) != 2 || !deadlines[0].Before(deadlines[1]) {
		t.Fatal("deadlines for two candidates", deadlines, err)
	}
}

func TestEgressDialClassifiesExplicitNetworkPolicyDenial(t *testing.T) {
	refused := errors.New("fixture connection refusal")
	lookupFailed := errors.New("fixture DNS failure")
	policyFailed := errors.New("fixture settings failure")
	private := netip.MustParseAddr("10.22.1.2")
	public := netip.MustParseAddr("8.8.8.8")
	for _, tc := range []struct {
		name            string
		ips             []netip.Addr
		lookupErr       error
		policyErr       error
		want            error
		wantDialAddress string
	}{
		{name: "all addresses denied", ips: []netip.Addr{private}, want: ErrNetworkPolicyDenied},
		{name: "allowed address refused connection", ips: []netip.Addr{private, public}, want: refused, wantDialAddress: "8.8.8.8:443"},
		{name: "empty DNS result"},
		{name: "DNS error", lookupErr: lookupFailed, want: lookupFailed},
		{name: "settings error", ips: []netip.Addr{private}, policyErr: policyFailed, want: policyFailed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var dialed string
			dial := dialContext(
				func(context.Context) (NetworkPolicy, error) { return NetworkPolicy{}, tc.policyErr },
				func(context.Context, string, string) ([]netip.Addr, error) { return tc.ips, tc.lookupErr },
				func(_ context.Context, _, address string) (net.Conn, error) {
					dialed = address
					return nil, refused
				},
			)
			_, err := dial(t.Context(), "tcp", "test.invalid:443")
			if err == nil || (tc.want != nil && err != tc.want) || (tc.want == nil && errors.Is(err, ErrNetworkPolicyDenied)) {
				t.Fatalf("expected error %v, got %v", tc.want, err)
			}
			if dialed != tc.wantDialAddress {
				t.Fatalf("dialed %q, want %q", dialed, tc.wantDialAddress)
			}
		})
	}
}
