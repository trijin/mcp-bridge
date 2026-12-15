package gateway

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"mcp-bridge/internal/core"
)

func TestIncomingDCRAdmission(t *testing.T) {
	now := time.Now()
	const peer = "192.0.2.1:2345"
	const mapped = "[::ffff:192.0.2.1]:3456"
	a := newIncomingDCRAdmission()
	for range 10 {
		if got := a.admit(now, peer); got != 0 {
			t.Fatalf("peer burst ended early: %s", got)
		}
		a.release()
	}
	if got := a.admit(now, mapped); got != 5*time.Second {
		t.Fatal("IPv4-mapped peer bypassed the same IP bucket")
	}
	for range 20 {
		if got := a.admit(now, peer); got != 5*time.Second {
			t.Fatal("rejected peer spent capacity from the global bucket")
		}
	}
	if got := a.admit(now, "192.0.2.2:2345"); got != 0 {
		t.Fatal("a throttled peer blocked an unrelated peer")
	}
	a.release()
	if got := a.admit(now.Add(5*time.Second), mapped); got != 0 {
		t.Fatal("peer token did not refill")
	}
	a.release()

	a = newIncomingDCRAdmission()
	for i := range 20 {
		if got := a.admit(now, fmt.Sprintf("192.0.2.%d:8000", i+1)); got != 0 {
			t.Fatalf("global burst ended early: %s", got)
		}
		a.release()
	}
	if got := a.admit(now, "192.0.2.21:8000"); got != time.Second {
		t.Fatal("multi-peer attempts bypassed the global bucket")
	}
	if got := a.admit(now.Add(time.Second), "192.0.2.21:8000"); got != 0 {
		t.Fatal("global token did not refill")
	}
	a.release()

	a = newIncomingDCRAdmission()
	for i := range incomingDCRMaxPeers {
		ip := netip.AddrFrom4([4]byte{192, 0, byte(i >> 8), byte(i)})
		a.peers[ip] = incomingDCRPeer{touched: now}
	}
	if got := a.admit(now, peerOutsideFixture); got != incomingDCRPeerTTL || len(a.peers) != incomingDCRMaxPeers {
		t.Fatal("full peer map admitted a new address")
	}
	if got := a.admit(now.Add(incomingDCRPeerTTL), peerOutsideFixture); got != 0 || len(a.peers) != 1 {
		t.Fatal("expired peer buckets did not free capacity")
	}
	a.release()
}

const peerOutsideFixture = "203.0.113.1:8000"
const registrationFixtureOrigin = "https://bridge.example:8443"
const registrationFixtureBody = `{"token_endpoint_auth_method":"none","redirect_uris":["https://client.example/callback"]}`

type incomingRegistrationFixture struct {
	enabled func(context.Context, string) (bool, error)
	write   func(context.Context, []byte) (core.IncomingDCRClient, error)
}

func TestIncomingDCRRegistrationSlowHTTP2(t *testing.T) {
	backend := incomingRegistrationFixture{
		enabled: func(context.Context, string) (bool, error) { return true, nil },
	}
	handler := NewMCPHandler(backend, registrationFixtureOrigin)
	started := make(chan struct{}, 1)
	peer := make(chan string, 2)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		peer <- r.RemoteAddr
		if r.URL.Path == incomingRegistrationPath {
			r.Body = &registrationReadStarted{ReadCloser: r.Body, started: started}
		}
		handler.ServeHTTP(w, r)
	}))
	server.EnableHTTP2 = true
	server.StartTLS()
	t.Cleanup(server.Close)
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	body, writer := io.Pipe()
	defer writer.Close()
	slow, err := http.NewRequestWithContext(ctx, http.MethodPost, server.URL+incomingRegistrationPath, body)
	if err != nil {
		t.Fatal(err)
	}
	slow.Host = "bridge.example:8443"
	slow.Header.Set("Content-Type", "application/json")
	type outcome struct {
		res *http.Response
		err error
	}
	done := make(chan outcome, 1)
	go func() {
		res, err := server.Client().Do(slow)
		done <- outcome{res, err}
	}()
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal("HTTP/2 registration did not start reading")
	}
	first := <-peer
	mcp, err := http.NewRequestWithContext(ctx, http.MethodGet, server.URL+"/mcp", nil)
	if err != nil {
		t.Fatal(err)
	}
	mcp.Host = slow.Host
	res, err := server.Client().Do(mcp)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.ProtoMajor != 2 || res.StatusCode != http.StatusUnauthorized || <-peer != first {
		t.Fatal("ordinary MCP was not served on the same connection as slow HTTP/2 registration")
	}
	result := <-done
	if result.err != nil {
		t.Fatal(result.err)
	}
	defer result.res.Body.Close()
	data, err := io.ReadAll(result.res.Body)
	if err != nil || result.res.ProtoMajor != 2 || result.res.StatusCode != http.StatusRequestTimeout ||
		result.res.Header.Get("Connection") != "" || string(data) != "{\"error\":\"invalid_request\"}\n" {
		t.Fatal("HTTP/2 registration timeout did not return a stream-scoped 408")
	}
}

func (b incomingRegistrationFixture) incomingDCRRegistrationEnabled(ctx context.Context, origin string) (bool, error) {
	return b.enabled(ctx, origin)
}

func (b incomingRegistrationFixture) registerIncomingDCR(ctx context.Context, body []byte) (core.IncomingDCRClient, error) {
	return b.write(ctx, body)
}

func (b incomingRegistrationFixture) Resolve(context.Context, string, string) (Access, error) {
	return Access{}, core.ErrDenied
}

func (b incomingRegistrationFixture) NetworkPolicy(context.Context) (NetworkPolicy, error) {
	return NetworkPolicy{}, nil
}

func TestIncomingDCRRegistrationSlowHTTP(t *testing.T) {
	backend := incomingRegistrationFixture{
		enabled: func(context.Context, string) (bool, error) { return true, nil },
		write: func(context.Context, []byte) (core.IncomingDCRClient, error) {
			return core.IncomingDCRClient{ID: "fixture", Name: "Fixture", IssuedAt: time.Now(), RedirectURIs: []string{"https://client.example/callback"}}, nil
		},
	}
	handler := NewMCPHandler(backend, registrationFixtureOrigin)
	started := make(chan struct{}, 4)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == incomingRegistrationPath && r.Header.Get("Fixture-Slow") == "1" {
			r.Body = &registrationReadStarted{ReadCloser: r.Body, started: started}
		}
		handler.ServeHTTP(w, r)
	}))
	t.Cleanup(server.Close)
	dial := func(headers string, deadline time.Duration) net.Conn {
		t.Helper()
		c, err := net.DialTimeout("tcp", server.Listener.Addr().String(), 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		if err := c.SetDeadline(time.Now().Add(deadline)); err != nil {
			t.Fatal(err)
		}
		if _, err := fmt.Fprintf(c, "POST /oauth/register HTTP/1.1\r\nHost: bridge.example:8443\r\nContent-Length: 120\r\n%s\r\n{", headers); err != nil {
			t.Fatal(err)
		}
		return c
	}
	read := func(c net.Conn, status int, code string) {
		t.Helper()
		res, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		body, err := io.ReadAll(res.Body)
		if err != nil || res.StatusCode != status || string(body) != `{"error":"`+code+"\"}\n" || !res.Close {
			t.Fatalf("expected early HTTP/1 close and status %d, got %d", status, res.StatusCode)
		}
		if status == http.StatusTooManyRequests && res.Header.Get("Retry-After") != "1" {
			t.Fatal("busy registration omitted its retry interval")
		}
		if _, err := c.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
			t.Fatalf("server did not close the rejected connection: %v", err)
		}
	}
	read(dial("Content-Type: text/plain\r\n", 2*time.Second), http.StatusUnsupportedMediaType, "invalid_request")
	read(dial("Content-Type: application/json\r\nAuthorization: Bearer private-fixture\r\n", 2*time.Second), http.StatusBadRequest, "invalid_request")
	var slow []net.Conn
	for range 4 {
		slow = append(slow, dial("Content-Type: application/json\r\nFixture-Slow: 1\r\n", 8*time.Second))
		select {
		case <-started:
		case <-time.After(2 * time.Second):
			t.Fatal("registration did not start reading")
		}
	}
	read(dial("Content-Type: application/json\r\n", 2*time.Second), http.StatusTooManyRequests, "temporarily_unavailable")
	send := func(method, path, body string, status int) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		defer cancel()
		req, err := http.NewRequestWithContext(ctx, method, server.URL+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Host = "bridge.example:8443"
		req.Header.Set("Content-Type", "application/json")
		res, err := server.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		if res.StatusCode != status {
			t.Fatalf("got %d, want %d", res.StatusCode, status)
		}
	}
	send(http.MethodGet, "/mcp", "", http.StatusUnauthorized)
	for _, c := range slow {
		read(c, http.StatusRequestTimeout, "invalid_request")
	}
	send(http.MethodPost, incomingRegistrationPath, registrationFixtureBody, http.StatusCreated)
}

type registrationReadStarted struct {
	io.ReadCloser
	started chan struct{}
}

func (r *registrationReadStarted) Read(p []byte) (int, error) {
	if r.started != nil {
		r.started <- struct{}{}
		r.started = nil
	}
	return r.ReadCloser.Read(p)
}

func TestIncomingDCRRegistrationAvailabilityAndDBErrors(t *testing.T) {
	for _, tc := range []struct {
		name, target string
		enabled      bool
		check, write error
		status       int
	}{
		{"disabled", registrationFixtureOrigin, false, nil, nil, 404},
		{"wrong-scheme", "http://bridge.example:8443", true, nil, nil, 404},
		{"wrong-authority", "https://another.example:8443", true, nil, nil, 404},
		{"userinfo", "https://user@bridge.example:8443", true, nil, nil, 404},
		{"mode-db-error", registrationFixtureOrigin, false, errors.New("private fixture mode error"), nil, 503},
		{"registry-db-error", registrationFixtureOrigin, true, nil, errors.New("private fixture registration error"), 503},
		{"capacity", registrationFixtureOrigin, true, nil, core.ErrDCRCapacity, 503},
		{"disabled-after-read", registrationFixtureOrigin, true, nil, core.ErrDCRDisabled, 404},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checkDeadline := func(ctx context.Context) {
				t.Helper()
				if until, ok := ctx.Deadline(); !ok || time.Until(until) <= 0 || time.Until(until) > incomingDCRDBTimeout {
					t.Fatal("DB operation lacks its deadline")
				}
			}
			backend := incomingRegistrationFixture{
				enabled: func(ctx context.Context, origin string) (bool, error) {
					checkDeadline(ctx)
					if origin != registrationFixtureOrigin || tc.target != registrationFixtureOrigin {
						t.Error("untrusted request reached DCR backend")
					}
					return tc.enabled, tc.check
				},
				write: func(ctx context.Context, _ []byte) (core.IncomingDCRClient, error) {
					checkDeadline(ctx)
					return core.IncomingDCRClient{}, tc.write
				},
			}
			h := NewMCPHandler(backend, registrationFixtureOrigin)
			w := registrationDeadlineRecorder{httptest.NewRecorder()}
			req := httptest.NewRequest(http.MethodPost, tc.target+incomingRegistrationPath, strings.NewReader(registrationFixtureBody))
			req.Host, req.RemoteAddr = "bridge.example:8443", peerOutsideFixture
			req.Header.Set("Content-Type", "application/json")
			h.ServeHTTP(w, req)
			if w.Code != tc.status || tc.status == 503 && w.Body.String() != "{\"error\":\"temporarily_unavailable\"}\n" {
				t.Fatalf("unexpected registration status or error %d", w.Code)
			}
		})
	}
}

type registrationDeadlineRecorder struct{ *httptest.ResponseRecorder }

func (registrationDeadlineRecorder) SetReadDeadline(time.Time) error { return nil }
