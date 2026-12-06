package main

import (
	"bufio"
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type smokeBrowser struct {
	t      *testing.T
	base   string
	client *http.Client
	csrf   string
}

func (b *smokeBrowser) request(method, path string, values url.Values, status int) (string, string) {
	b.t.Helper()
	req, err := http.NewRequestWithContext(b.t.Context(), method, b.base+path, strings.NewReader(values.Encode()))
	if err != nil {
		b.t.Fatal("cannot create smoke request")
	}
	if method == http.MethodPost {
		req.Header.Set("Origin", b.base)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	res, err := b.client.Do(req)
	if err != nil {
		b.t.Fatalf("%s %s did not return an HTTP response", method, path)
	}
	defer res.Body.Close()
	if res.StatusCode != status {
		b.t.Fatalf("%s %s returned %d; want %d", method, path, res.StatusCode, status)
	}
	body, err := io.ReadAll(res.Body)
	if err != nil {
		b.t.Fatal("cannot read smoke response")
	}
	return string(body), res.Header.Get("Location")
}

func (b *smokeBrowser) get(path string) string {
	b.t.Helper()
	body, _ := b.request(http.MethodGet, path, nil, http.StatusOK)
	return body
}

func (b *smokeBrowser) post(path string, values url.Values) string {
	b.t.Helper()
	values.Set("csrf", b.csrf)
	_, location := b.request(http.MethodPost, path, values, http.StatusSeeOther)
	return location
}

func smokeMatch(t *testing.T, page, pattern string) string {
	t.Helper()
	match := regexp.MustCompile(pattern).FindStringSubmatch(page)
	if len(match) != 2 {
		t.Fatal("required field or link missing in the cabinet")
	}
	return match[1]
}

func smokeField(t *testing.T, page, name string) string {
	t.Helper()
	return smokeMatch(t, page, "name=\""+regexp.QuoteMeta(name)+"\" value=\"([A-Za-z0-9_-]+)\"")
}

func (b *smokeBrowser) reveal(path string) string {
	b.t.Helper()
	body, _ := b.request(http.MethodPost, path+"/reveal", url.Values{"csrf": {b.csrf}}, http.StatusOK)
	return smokeMatch(b.t, body, "<textarea[^>]*>([^<]+)</textarea>")
}

type smokeBearer struct{ token, origin string }

func (s smokeBearer) RoundTrip(r *http.Request) (*http.Response, error) {
	req := r.Clone(r.Context())
	req.Header.Set("Origin", s.origin)
	if s.token != "" {
		req.Header.Set("Authorization", "Bearer "+s.token)
	}
	return http.DefaultTransport.RoundTrip(req)
}

func smokeConnect(ctx context.Context, endpoint, token, origin string) (*mcp.ClientSession, error) {
	client := mcp.NewClient(&mcp.Implementation{Name: "docker-smoke", Version: "1"}, &mcp.ClientOptions{
		Logger: slog.New(slog.DiscardHandler),
	})
	return client.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint: endpoint, HTTPClient: &http.Client{Transport: smokeBearer{token: token, origin: origin}, Timeout: 10 * time.Second},
		DisableStandaloneSSE: true, MaxRetries: -1,
	}, &mcp.ClientSessionOptions{ProtocolVersion: "2025-11-25"})
}

func smokeCatalog(t *testing.T, session *mcp.ClientSession, count int) []*mcp.Tool {
	t.Helper()
	catalog, err := session.ListTools(t.Context(), nil)
	if err != nil || len(catalog.Tools) != count {
		t.Fatalf("expected %d tools in the MCP catalog", count)
	}
	return catalog.Tools
}

// TestDockerSmoke is opt-in and must run on the isolated Compose test network.
func TestDockerSmoke(t *testing.T) {
	base := os.Getenv("TEST_BRIDGE_URL")
	if base == "" {
		t.Skip("TEST_BRIDGE_URL unset")
	}
	phase := os.Getenv("TEST_BRIDGE_PHASE")
	if phase != "exercise" && phase != "restart" && phase != "db-unavailable" && phase != "legacy-drain" {
		t.Fatal("TEST_BRIDGE_PHASE must be exercise, restart, db-unavailable, or legacy-drain")
	}
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	browser := &smokeBrowser{t: t, base: base, client: &http.Client{
		Jar: jar, Timeout: 10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
	deadline := time.Now().Add(30 * time.Second)
	for {
		probe, err := browser.client.Get(base + "/healthz")
		if err == nil {
			probe.Body.Close()
			if probe.StatusCode == http.StatusNoContent {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatal("HTTP liveness did not become ready")
		}
		time.Sleep(200 * time.Millisecond)
	}
	if phase == "db-unavailable" {
		browser.request(http.MethodGet, "/readyz", nil, http.StatusServiceUnavailable)
		return
	}
	browser.request(http.MethodGet, "/readyz", nil, http.StatusNoContent)

	var called atomic.Int32
	fixture := mcp.NewServer(&mcp.Implementation{Name: "local-fixture", Version: "1"}, nil)
	for _, name := range []string{"allowed", "denied"} {
		mcp.AddTool(fixture, &mcp.Tool{Name: name}, func(context.Context, *mcp.CallToolRequest, struct{}) (*mcp.CallToolResult, any, error) {
			called.Add(1)
			return &mcp.CallToolResult{}, nil, nil
		})
	}
	listener, err := net.Listen("tcp", ":4888")
	if err != nil {
		t.Fatal("cannot bind the local MCP fixture")
	}
	server := &http.Server{Handler: mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return fixture }, nil)}
	go server.Serve(listener)
	t.Cleanup(func() { _ = server.Close() })

	const tokenName = "smoke-token"
	const linkName = "smoke-link"
	credentials := url.Values{"login": {"smoke-admin"}, "password": {"fixture-password"}}
	if phase == "exercise" {
		browser.csrf = smokeField(t, browser.get("/register"), "csrf")
		credentials.Set("ticket", "fixture-bootstrap")
		browser.post("/register", credentials)
		credentials.Del("ticket")
	}
	browser.csrf = smokeField(t, browser.get("/login"), "csrf")
	browser.post("/login", credentials)
	browser.csrf = smokeField(t, browser.get("/"), "csrf")
	if phase == "restart" || phase == "legacy-drain" {
		list := browser.get("/access")
		token := smokeMatch(t, list, "href=\"(/access/[A-Za-z0-9_-]+)\">\\s*<span><strong>"+tokenName)
		link := smokeMatch(t, list, "href=\"(/access/[A-Za-z0-9_-]+)\">\\s*<span><strong>"+linkName)
		bearer := browser.reveal(token)
		if phase == "legacy-drain" {
			checkLegacyDrain(t, base, bearer)
			return
		}
		linkURL := browser.reveal(link)
		if session, err := smokeConnect(t.Context(), linkURL, bearer, base); err == nil {
			session.Close()
			t.Fatal("revoked link became usable after restart")
		}
		session, err := smokeConnect(t.Context(), base+"/mcp", bearer, base)
		if err != nil {
			t.Fatal("stored token unusable after restart")
		}
		defer session.Close()
		tools := smokeCatalog(t, session, 2)
		if result, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: tools[0].Name}); err != nil || result.IsError || called.Load() != 1 {
			t.Fatal("persistent catalog and token could not make a call after restart")
		}
		return
	}
	upstream := browser.post("/upstreams/new", url.Values{
		"name": {"local-fixture"}, "url": {"http://fixture:4888/"}, "transport": {"streamable"}, "auth": {"none"},
	})
	blocked := browser.post(upstream+"/refresh", url.Values{})
	if blocked != upstream+"?catalog=network-denied" {
		t.Fatal("initial network policy did not deny the local fixture")
	}
	if page := browser.get(blocked); !strings.Contains(page, "Сетевая политика экземпляра заблокировала соединение.") ||
		!strings.Contains(page, "Попросите администратора экземпляра проверить правила доступа к сети.") {
		t.Fatal("cabinet did not explain the network policy denial")
	}
	browser.post("/admin/settings", url.Values{"registration": {"closed"}, "private_mode": {"all"}})
	if browser.post(upstream+"/refresh", url.Values{}) != upstream+"?catalog=updated" {
		t.Fatal("catalog refresh did not reach the local fixture")
	}
	token := browser.post("/access/new", url.Values{"mode": {"token"}, "name": {tokenName}, "all": {"on"}})
	bearer := browser.reveal(token)
	link := browser.post("/access/new", url.Values{"mode": {"protected"}, "name": {linkName}})
	policy := link + "/policy/" + strings.TrimPrefix(upstream, "/upstreams/")
	page := browser.get(policy)
	browser.post(policy, url.Values{
		"edit_stamp": {smokeField(t, page, "edit_stamp")}, "catalog_stamp": {smokeField(t, page, "catalog_stamp")},
		"selected": {"on"}, "tool": {"0"},
	})
	linkURL := browser.reveal(link)
	if session, err := smokeConnect(t.Context(), linkURL, "", base); err == nil {
		session.Close()
		t.Fatal("protected link accepted a connection without credentials")
	}
	tokenSession, err := smokeConnect(t.Context(), base+"/mcp", bearer, base)
	if err != nil {
		t.Fatal("token could not open an MCP session")
	}
	defer tokenSession.Close()
	all := smokeCatalog(t, tokenSession, 2)
	linkSession, err := smokeConnect(t.Context(), linkURL, bearer, base)
	if err != nil {
		t.Fatal("owner token could not authorize the link")
	}
	defer linkSession.Close()
	allowed := smokeCatalog(t, linkSession, 1)[0].Name
	var denied string
	for _, tool := range all {
		if tool.Name != allowed {
			denied = tool.Name
		}
	}
	if denied == "" {
		t.Fatal("fixture did not provide a second tool")
	}
	if result, err := linkSession.CallTool(t.Context(), &mcp.CallToolParams{Name: denied}); (err == nil && !result.IsError) || called.Load() != 0 {
		t.Fatal("tool outside the link policy reached the upstream")
	}
	call := &mcp.CallToolParams{Name: allowed}
	if result, err := linkSession.CallTool(t.Context(), call); err != nil || result.IsError || called.Load() != 1 {
		t.Fatal("allowed tool did not reach the upstream")
	}
	browser.post(link+"/state", url.Values{"edit_stamp": {smokeField(t, browser.get(link), "edit_stamp")}, "state": {"disabled"}})
	if result, err := linkSession.CallTool(t.Context(), call); (err == nil && !result.IsError) || called.Load() != 1 {
		t.Fatal("a later call reached the upstream after browser revocation")
	}
}

func checkLegacyDrain(t *testing.T, base, bearer string) {
	t.Helper()
	client := &http.Client{Transport: smokeBearer{token: bearer, origin: base}, Timeout: 30 * time.Second}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, base+"/mcp", nil)
	if err != nil {
		t.Fatal("could not create legacy SSE request")
	}
	req.Header.Set("Accept", "text/event-stream")
	res, err := client.Do(req)
	if err != nil || res.StatusCode != http.StatusOK {
		t.Fatal("could not open legacy SSE stream")
	}
	defer res.Body.Close()
	reader := bufio.NewReader(res.Body)
	if line, err := reader.ReadString('\n'); err != nil || !strings.HasPrefix(line, "event: endpoint") {
		t.Fatal("legacy SSE endpoint event missing")
	}
	t.Log("Legacy SSE stream is open. Stop the isolated Compose service now.")
	if _, err := io.Copy(io.Discard, reader); err != nil {
		t.Fatal("legacy SSE did not close cleanly on shutdown")
	}
}
