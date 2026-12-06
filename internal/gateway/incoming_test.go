package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"mcp-bridge/internal/core"
)

func incomingTestCore(t *testing.T) (*core.Core, string, string) {
	t.Helper()
	ctx := t.Context()
	db, err := core.Open(ctx, core.Config{Driver: "sqlite", DSN: filepath.Join(t.TempDir(), "db"), Key: make([]byte, 32)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	owner, err := db.Register(ctx, "owner", "test-password-owner", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SetSettings(ctx, owner.ID, core.Settings{Registration: "open", PrivateMode: "selected", AllowedCIDRs: []string{"127.0.0.1/32"}}); err != nil {
		t.Fatal(err)
	}
	other, err := db.Register(ctx, "other", "test-password-other", "")
	if err != nil {
		t.Fatal(err)
	}
	return db, owner.ID, other.ID
}

func incomingGrant(t *testing.T, db *core.Core, owner, kind string, protected bool, policy core.Policy) core.Grant {
	t.Helper()
	g, err := db.SaveGrant(t.Context(), owner, core.Grant{Name: "example", Kind: kind, Protected: protected, Policy: policy})
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func incomingMCPClient(t *testing.T, endpoint, bearer, mode string, capture func(*http.Request, *http.Response)) *mcp.ClientSession {
	t.Helper()
	c := &http.Client{Transport: transportFunc(func(r *http.Request) (*http.Response, error) {
		r = r.Clone(r.Context())
		if bearer != "" {
			r.Header.Set("Authorization", "Bearer "+bearer)
		}
		res, err := http.DefaultTransport.RoundTrip(r)
		if err == nil {
			if res.Header.Get("Cache-Control") != "no-store" {
				t.Error("response can be stored by caches")
			}
			if capture != nil {
				capture(r, res)
			}
		}
		return res, err
	})}
	var transport mcp.Transport = &mcp.StreamableClientTransport{Endpoint: endpoint, HTTPClient: c, DisableStandaloneSSE: true, MaxRetries: -1}
	var options *mcp.ClientSessionOptions
	switch mode {
	case "streamable-2025":
		options = &mcp.ClientSessionOptions{ProtocolVersion: "2025-11-25"}
	case "sse", "sse-2025":
		transport = &mcp.SSEClientTransport{Endpoint: endpoint, HTTPClient: c}
		version := incomingLegacyCompletionVersion
		if mode == "sse-2025" {
			version = incomingStatefulCompletionVersion
		}
		options = &mcp.ClientSessionOptions{ProtocolVersion: version}
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	session, err := mcp.NewClient(&mcp.Implementation{Name: "test-client", Version: "1"}, nil).Connect(ctx, transport, options)
	// The legacy SSE connection uses the connect context for its response stream.
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		session.Close()
		cancel()
	})
	return session
}

func TestIncomingToolListCacheHints(t *testing.T) {
	db, owner, _ := incomingTestCore(t)
	ctx := t.Context()
	upstream, err := db.SaveUpstream(ctx, owner, core.Upstream{
		Name: "source", Transport: "streamable", URL: "https://example.test/mcp",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.CatalogFor(ctx, owner, upstream, []json.RawMessage{
		json.RawMessage(`{"name":"allowed","inputSchema":{"type":"object"}}`),
		json.RawMessage(`{"name":"denied","inputSchema":{"type":"object"}}`),
	}); err != nil {
		t.Fatal(err)
	}
	grant := incomingGrant(t, db, owner, "token", false,
		core.Policy{Upstreams: map[string]core.Selection{upstream.ID: {Tools: []string{"allowed"}}}})
	proxy := httptest.NewServer(NewMCPHandler(CoreBackend{DB: db}, ""))
	t.Cleanup(proxy.Close)
	endpoint := proxy.URL + "/mcp"

	legacyHeaders := map[string]string{"Mcp-Protocol-Version": "2025-11-25"}
	res, _ := incomingHTTP(t, endpoint, grant.Secret, "", "",
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}`, legacyHeaders)
	session := res.Header.Get("Mcp-Session-Id")
	if res.StatusCode != http.StatusOK || session == "" {
		t.Fatalf("legacy initialize did not open a session: HTTP %d", res.StatusCode)
	}
	res, _ = incomingHTTP(t, endpoint, grant.Secret, session, "",
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`, legacyHeaders)
	if res.StatusCode != http.StatusAccepted {
		t.Fatalf("legacy initialized returned HTTP %d", res.StatusCode)
	}

	checkList := func(res *http.Response, payload string, modern bool, want []string) {
		t.Helper()
		if res.StatusCode != http.StatusOK || res.Header.Get("Cache-Control") != "no-store" {
			t.Fatalf("tools/list returned HTTP %d, Cache-Control %q", res.StatusCode, res.Header.Get("Cache-Control"))
		}
		if strings.HasPrefix(res.Header.Get("Content-Type"), "text/event-stream") {
			for _, line := range strings.Split(payload, "\n") {
				if data, ok := strings.CutPrefix(line, "data: "); ok {
					payload = data
					break
				}
			}
		}
		var reply struct {
			Result map[string]json.RawMessage `json:"result"`
		}
		if err := json.Unmarshal([]byte(payload), &reply); err != nil || reply.Result == nil {
			t.Fatalf("invalid tools/list response: %s", payload)
		}
		var tools []struct{ Name string }
		if err := json.Unmarshal(reply.Result["tools"], &tools); err != nil || tools == nil || len(tools) != len(want) {
			t.Fatalf("unexpected tools/list catalog: %s", payload)
		}
		for i, tool := range tools {
			if tool.Name != want[i] {
				t.Fatalf("unexpected tools/list tool: %q", tool.Name)
			}
		}
		ttl, scope := string(reply.Result["ttlMs"]), string(reply.Result["cacheScope"])
		if modern {
			if ttl != "0" || scope != `"private"` || string(reply.Result["resultType"]) != `"complete"` {
				t.Fatalf("modern tools/list must be complete with private zero TTL: %s", payload)
			}
		} else if ttl != "" || scope != "" || reply.Result["resultType"] != nil {
			t.Fatalf("legacy tools/list returned modern fields: %s", payload)
		}
	}

	allowed := []string{incomingToolAlias(incomingNamespace(upstream.ID), "allowed")}
	res, payload := incomingHTTP(t, endpoint, grant.Secret, session, "",
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`, legacyHeaders)
	checkList(res, payload, false, allowed)

	const modernRequest = `{"jsonrpc":"2.0","id":3,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientInfo":{"name":"test","version":"1"},"io.modelcontextprotocol/clientCapabilities":{}}}}`
	modernHeaders := map[string]string{"Mcp-Method": "tools/list", "Mcp-Protocol-Version": "2026-07-28"}
	res, payload = incomingHTTP(t, endpoint, grant.Secret, "", "", modernRequest, modernHeaders)
	checkList(res, payload, true, allowed)

	grant.Policy = core.Policy{}
	if _, err := db.SaveGrant(ctx, owner, grant); err != nil {
		t.Fatal(err)
	}
	res, payload = incomingHTTP(t, endpoint, grant.Secret, "", "", modernRequest, modernHeaders)
	checkList(res, payload, true, nil)
}

func TestIncomingToolHidesNetworkPolicyDenial(t *testing.T) {
	db, owner, _ := incomingTestCore(t)
	ctx := t.Context()
	if err := db.SetSettings(ctx, owner, core.Settings{Registration: "open", PrivateMode: "deny"}); err != nil {
		t.Fatal(err)
	}
	u, err := db.SaveUpstream(ctx, owner, core.Upstream{
		Name: "source", Transport: "streamable", URL: "http://127.0.0.1:1/mcp?key=fixture-secret",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.CatalogFor(ctx, owner, u, []json.RawMessage{
		json.RawMessage(`{"name":"allowed","inputSchema":{"type":"object"}}`),
	}); err != nil {
		t.Fatal(err)
	}
	grant := incomingGrant(t, db, owner, "link", false, core.Policy{Upstreams: map[string]core.Selection{u.ID: {Tools: []string{"allowed"}}}})
	proxy := httptest.NewServer(NewMCPHandler(CoreBackend{DB: db}, ""))
	t.Cleanup(proxy.Close)
	session := incomingMCPClient(t, proxy.URL+"/mcp/"+grant.Secret, "", "streamable-2026", nil)
	name := incomingToolAlias(incomingNamespace(u.ID), "allowed")
	_, err = session.CallTool(ctx, &mcp.CallToolParams{Name: name})
	if err == nil || !strings.Contains(err.Error(), errUpstream.Error()) || strings.Contains(err.Error(), ErrNetworkPolicyDenied.Error()) {
		t.Fatalf("expected a generic error for the MCP client, got %v", err)
	}
}

func TestIncomingToolTransportMatrix(t *testing.T) {
	for _, out := range []struct{ name, transport string }{
		{"streamable-2025", "streamable"},
		{"streamable-2026", "streamable"},
		{"sse", "sse"},
	} {
		t.Run(out.name, func(t *testing.T) {
			db, owner, _ := incomingTestCore(t)
			ctx := t.Context()
			b := CoreBackend{DB: db}
			var calls atomic.Int32
			var resultMode atomic.Int32
			var afterHandshake atomic.Pointer[func(*http.Request)]
			source := twoToolsServer()
			source.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
				return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
					switch method {
					case "tools/call":
						p := req.(*mcp.CallToolRequest).Params
						if p.Name != "a" || string(p.Arguments) != `{"n":9007199254740993}` {
							t.Error("unexpected original name or arguments")
						}
						calls.Add(1)
						switch resultMode.Load() {
						case 1:
							return &mcp.CallToolResult{IsError: true, Content: []mcp.Content{&mcp.TextContent{Text: "tool failure"}}}, nil
						case 2:
							return nil, errors.New("details sent only to the proxy")
						case 3:
							return &mcp.CallToolResult{StructuredContent: json.RawMessage(`[9007199254740995]`)}, nil
						default:
							return &mcp.CallToolResult{
								Content:           []mcp.Content{&mcp.TextContent{Text: "forwarded"}},
								StructuredContent: json.RawMessage(`{"n":9007199254740995}`),
							}, nil
						}
					case "tools/list":
						res, err := next(ctx, method, req)
						if err != nil {
							return nil, err
						}
						page := res.(*mcp.ListToolsResult)
						tool := *page.Tools[0]
						tool.InputSchema = json.RawMessage(`{"type":"object","properties":{"n":{"const":9007199254740993}}}`)
						tool.OutputSchema = json.RawMessage(`{"type":"object","properties":{"n":{"enum":[9007199254740995]}}}`)
						if resultMode.Load() == 3 {
							tool.OutputSchema = json.RawMessage(`{"type":"array","items":{"const":9007199254740995}}`)
						}
						page.Tools[0] = &tool
						return page, nil
					default:
						return next(ctx, method, req)
					}
				}
			})
			factory := func(*http.Request) *mcp.Server { return source }
			var upstreamHandler http.Handler = mcp.NewStreamableHTTPHandler(factory, &mcp.StreamableHTTPOptions{Stateless: out.name == "streamable-2026"})
			if out.transport == "sse" {
				upstreamHandler = mcp.NewSSEHandler(factory, nil)
			}
			external := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Authorization") != "Bearer test-upstream" {
					t.Error("upstream did not receive its own credentials")
					w.WriteHeader(http.StatusUnauthorized)
					return
				}
				if hook := afterHandshake.Swap(nil); hook != nil {
					(*hook)(r)
				}
				upstreamHandler.ServeHTTP(w, r)
			}))
			t.Cleanup(external.Close)
			u, err := db.SaveUpstream(ctx, owner, core.Upstream{Name: "source", Transport: out.transport, URL: external.URL, Auth: "bearer", Secret: "test-upstream", Debug: true})
			if err != nil {
				t.Fatal(err)
			}
			if err := b.Refresh(ctx, owner, u.ID); err != nil {
				t.Fatal(err)
			}
			u, err = db.Upstream(ctx, owner, u.ID)
			if err != nil {
				t.Fatal(err)
			}
			policy := core.Policy{Upstreams: map[string]core.Selection{u.ID: {Tools: []string{"a"}}}}
			g := incomingGrant(t, db, owner, "token", false, policy)
			proxy := httptest.NewServer(NewMCPHandler(b, ""))
			t.Cleanup(proxy.Close)
			allowed := incomingToolAlias(incomingNamespace(u.ID), "a")
			denied := incomingToolAlias(incomingNamespace(u.ID), "b")
			for _, in := range []string{"streamable-2026", "streamable-2025", "sse"} {
				t.Run(in, func(t *testing.T) {
					session := incomingMCPClient(t, proxy.URL+"/mcp", g.Secret, in, nil)
					list, err := session.ListTools(ctx, nil)
					if err != nil || len(list.Tools) != 1 || list.Tools[0].Name != allowed {
						t.Fatalf("unexpected catalog: %+v, %v", list, err)
					}
					if in == "sse" && list.Tools[0].OutputSchema != nil {
						t.Fatal("MCP 2024 client received an output schema")
					}
					before := calls.Load()
					args := json.RawMessage(`{"n":9007199254740993}`)
					result, err := session.CallTool(ctx, &mcp.CallToolParams{Name: allowed, Arguments: args})
					if err != nil || len(result.Content) == 0 || result.Content[0].(*mcp.TextContent).Text != "forwarded" || calls.Load() != before+1 {
						t.Fatalf("call failed: %+v, %v", result, err)
					}
					if in == "sse" && (result.StructuredContent != nil || len(result.Content) != 2 || result.Content[1].(*mcp.TextContent).Text != `{"n":9007199254740995}`) {
						t.Fatal("MCP 2024 client lost the structured object")
					}
					if _, err := session.CallTool(ctx, &mcp.CallToolParams{Name: denied, Arguments: args}); err == nil || calls.Load() != before+1 {
						t.Fatal("direct forbidden call reached upstream")
					}
					// At this point the call has resolved its initial permissions and
					// made an upstream handshake request. Disallow it before that
					// handshake returns, while leaving its incoming session open.
					edit := func(*http.Request) {
						changed := g
						changed.Policy = core.Policy{}
						if _, err := db.SaveGrant(ctx, owner, changed); err != nil {
							t.Error(err)
						}
					}
					afterHandshake.Store(&edit)
					if _, err := session.CallTool(ctx, &mcp.CallToolParams{Name: allowed, Arguments: args}); err == nil || calls.Load() != before+1 || afterHandshake.Load() != nil {
						t.Fatal("policy edited during handshake did not block the call")
					}
					list, err = session.ListTools(ctx, nil)
					if err != nil || len(list.Tools) != 0 {
						t.Fatal("existing session returned a stale catalog", err)
					}
					if _, err := db.SaveGrant(ctx, owner, g); err != nil {
						t.Fatal(err)
					}
					// Change credentials but restore the same tool catalog so that
					// passage of the tool-name check alone cannot reject the call.
					edit = func(*http.Request) {
						changed := u
						changed.Secret = "test-replacement-upstream"
						current, err := db.SaveUpstream(ctx, owner, changed)
						if err == nil {
							err = db.CatalogFor(ctx, owner, current, u.Catalog)
						}
						if err != nil {
							t.Error(err)
						}
					}
					afterHandshake.Store(&edit)
					if _, err := session.CallTool(ctx, &mcp.CallToolParams{Name: allowed, Arguments: args}); err == nil || calls.Load() != before+1 || afterHandshake.Load() != nil {
						t.Fatal("configuration edited during handshake did not block the call")
					}
					restored, err := db.SaveUpstream(ctx, owner, u)
					if err != nil {
						t.Fatal(err)
					}
					if err := db.CatalogFor(ctx, owner, restored, u.Catalog); err != nil {
						t.Fatal(err)
					}
				})
			}
			resp, payload := incomingHTTP(t, proxy.URL+"/mcp", g.Secret, "", "", `{"jsonrpc":"2.0","id":5,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientInfo":{"name":"client","version":"1"},"io.modelcontextprotocol/clientCapabilities":{}}}}`,
				map[string]string{"Mcp-Method": "tools/list", "Mcp-Protocol-Version": "2026-07-28"})
			if resp.StatusCode != http.StatusOK || !strings.Contains(payload, "9007199254740993") || !strings.Contains(payload, "9007199254740995") || !strings.Contains(payload, `"resultType":"complete"`) {
				t.Fatalf("schema precision lost on the wire: status %d, %s", resp.StatusCode, payload)
			}
			endpoint := proxy.URL + "/mcp"
			args, headers := incomingModernCall(allowed)
			_, payload = incomingHTTP(t, endpoint, g.Secret, "", "", args, headers)
			if !strings.Contains(payload, `"resultType":"complete"`) || !strings.Contains(payload, `"structuredContent":{"n":9007199254740995}`) {
				t.Fatalf("modern result lost precision or completeness: %s", payload)
			}
			entries, err := db.DebugEntries(ctx, owner, u.ID)
			if err != nil || len(entries) == 0 {
				t.Fatal("no debug records for the enabled connection", err)
			}
			for _, entry := range entries {
				if !strings.Contains(string(entry.Result), `"structuredContent":{"n":9007199254740995}`) {
					t.Fatal("debug record lost precision in upstream result")
				}
			}
			resultMode.Store(1)
			_, payload = incomingHTTP(t, endpoint, g.Secret, "", "", args, headers)
			if !strings.Contains(payload, `"isError":true`) || !strings.Contains(payload, "tool failure") {
				t.Fatal("tool error did not pass through")
			}
			resultMode.Store(2)
			_, payload = incomingHTTP(t, endpoint, g.Secret, "", "", args, headers)
			if !strings.Contains(payload, errUpstream.Error()) || strings.Contains(payload, "details sent only to the proxy") {
				t.Fatal("upstream protocol error did not return safely")
			}
			if out.name == "streamable-2025" {
				t.Run("cancel-during-handshake", func(t *testing.T) {
					before := calls.Load()
					started, cancelled, release := make(chan struct{}), make(chan struct{}), make(chan struct{})
					defer close(release)
					hook := func(r *http.Request) {
						// net/http can observe the connection closing after the
						// upstream server reads the request body through EOF.
						_, _ = io.Copy(io.Discard, r.Body)
						close(started)
						select {
						case <-r.Context().Done():
							close(cancelled)
						case <-release:
						}
					}
					afterHandshake.Store(&hook)
					ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
					defer cancel()
					req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(args))
					if err != nil {
						t.Fatal(err)
					}
					for k, v := range headers {
						req.Header.Set(k, v)
					}
					req.Header.Set("Content-Type", "application/json")
					req.Header.Set("Accept", "application/json, text/event-stream")
					req.Header.Set("Authorization", "Bearer "+g.Secret)
					done := make(chan struct{})
					go func() {
						defer close(done)
						if response, err := http.DefaultClient.Do(req); err == nil {
							defer response.Body.Close()
							_, _ = io.Copy(io.Discard, response.Body)
						}
					}()
					select {
					case <-started:
					case <-ctx.Done():
						t.Fatal("upstream handshake never started")
					}
					cancel()
					select {
					case <-cancelled:
					case <-time.After(3 * time.Second):
						t.Fatal("client cancellation failed to reach upstream")
					}
					<-done
					if calls.Load() != before {
						t.Fatal("cancelled call reached the upstream tool")
					}
				})
			}
			if out.name == "streamable-2026" {
				t.Run("legacy-result-format", func(t *testing.T) {
					resultMode.Store(3)
					if err := b.Refresh(ctx, owner, u.ID); err != nil {
						t.Fatal(err)
					}
					session := incomingMCPClient(t, endpoint, g.Secret, "streamable-2025", nil)
					list, err := session.ListTools(ctx, nil)
					if err != nil || len(list.Tools) != 1 || list.Tools[0].OutputSchema != nil {
						t.Fatal("legacy client received non-object output schema", err)
					}
					result, err := session.CallTool(ctx, &mcp.CallToolParams{Name: allowed, Arguments: json.RawMessage(`{"n":9007199254740993}`)})
					if err != nil || result.StructuredContent != nil || len(result.Content) != 1 ||
						result.Content[0].(*mcp.TextContent).Text != "[9007199254740995]" {
						t.Fatalf("legacy client did not receive exact JSON as text: %+v %v", result, err)
					}
				})
			}
		})
	}
}

func incomingModernCall(name string) (string, map[string]string) {
	args := `{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"` + name + `","arguments":{"n":9007199254740993},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientInfo":{"name":"client","version":"1"},"io.modelcontextprotocol/clientCapabilities":{}}}}`
	return args, map[string]string{"Mcp-Method": "tools/call", "Mcp-Name": name, "Mcp-Protocol-Version": "2026-07-28"}
}

func incomingHTTP(t *testing.T, endpoint, bearer, session, origin, msg string, headers map[string]string) (*http.Response, string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(msg))
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Accept", "application/json, text/event-stream")
	if bearer != "" {
		r.Header.Set("Authorization", "Bearer "+bearer)
	}
	if session != "" {
		r.Header.Set("Mcp-Session-Id", session)
	}
	if origin != "" {
		r.Header.Set("Origin", origin)
	}
	for k, v := range headers {
		r.Header.Set(k, v)
	}
	res, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	body, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	return res, string(body)
}

func TestIncomingSessionsBindGrantCredentialAndAddress(t *testing.T) {
	db, owner, other := incomingTestCore(t)
	policy := core.Policy{}
	first := incomingGrant(t, db, owner, "token", false, policy)
	second := incomingGrant(t, db, owner, "token", false, policy)
	foreign := incomingGrant(t, db, other, "token", false, policy)
	protected := incomingGrant(t, db, owner, "link", true, policy)
	secondLink := incomingGrant(t, db, owner, "link", true, policy)
	anonymous := incomingGrant(t, db, owner, "link", false, policy)
	proxy := httptest.NewServer(NewMCPHandler(CoreBackend{DB: db}, "https://example.test/base"))
	t.Cleanup(proxy.Close)
	path := proxy.URL + "/mcp/" + protected.Secret
	const ping = `{"jsonrpc":"2.0","id":99,"method":"ping"}`
	for _, c := range []struct {
		bearer, origin string
		status         int
	}{
		{"", "", http.StatusUnauthorized},
		{foreign.Secret, "", http.StatusUnauthorized},
		{first.Secret, "https://other.test", http.StatusForbidden},
	} {
		res, _ := incomingHTTP(t, path, c.bearer, "", c.origin, ping, nil)
		if res.StatusCode != c.status {
			t.Fatalf("got HTTP %d, want %d", res.StatusCode, c.status)
		}
	}
	for _, mode := range []string{"streamable-2025", "sse"} {
		t.Run(mode, func(t *testing.T) {
			var mu sync.Mutex
			var id, query string
			s := incomingMCPClient(t, path, first.Secret, mode, func(r *http.Request, res *http.Response) {
				mu.Lock()
				defer mu.Unlock()
				if v := res.Header.Get("Mcp-Session-Id"); v != "" {
					id = v
				}
				if r.URL.RawQuery != "" {
					query = "?" + r.URL.RawQuery
				}
			})
			mu.Lock()
			session, suffix := id, query
			mu.Unlock()
			if session == "" && suffix == "" {
				t.Fatal("session address not observed")
			}
			wrongStatus := http.StatusForbidden
			if mode == "sse" {
				wrongStatus = http.StatusNotFound
			}
			for _, use := range []struct{ path, bearer string }{
				{path, second.Secret},
				{proxy.URL + "/mcp/" + secondLink.Secret, first.Secret},
				{proxy.URL + "/mcp", first.Secret},
				{proxy.URL + "/mcp/" + anonymous.Secret, ""},
			} {
				res, _ := incomingHTTP(t, use.path+suffix, use.bearer, session, "", ping, nil)
				if res.StatusCode != wrongStatus {
					t.Fatalf("session reused under another credential or endpoint: HTTP %d", res.StatusCode)
				}
			}
			res, _ := incomingHTTP(t, path+suffix, first.Secret, session, "https://example.test", ping, nil)
			if res.StatusCode != http.StatusOK && res.StatusCode != http.StatusAccepted {
				t.Fatalf("matching Origin was denied: HTTP %d", res.StatusCode)
			}
			if err := s.Ping(t.Context(), nil); err != nil {
				t.Fatal("original session stopped", err)
			}
			oversized := `{"jsonrpc":"2.0","id":101,"method":"ping","extra":"` + strings.Repeat("x", mcp.DefaultMaxRequestBodyBytes) + `"}`
			res, _ = incomingHTTP(t, path+suffix, first.Secret, session, "", oversized, nil)
			if res.StatusCode != http.StatusRequestEntityTooLarge {
				t.Fatalf("post body over the SDK limit: HTTP %d", res.StatusCode)
			}
		})
	}
	guest := incomingMCPClient(t, proxy.URL+"/mcp/"+anonymous.Secret, "", "sse", nil)
	if list, err := guest.ListTools(t.Context(), nil); err != nil || len(list.Tools) != 0 {
		t.Fatal("anonymous individual link failed", err)
	}
	if err := db.DeleteGrant(t.Context(), owner, anonymous.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := guest.ListTools(t.Context(), nil); err == nil {
		t.Fatal("revoked anonymous link kept its open session")
	}
}

func TestIncomingToolAliases(t *testing.T) {
	name := "hash_probe"
	raw := json.RawMessage(`{"name":"hash_probe","Name":"other","inputSchema":{"type":"object"}}`)
	a := Access{Upstreams: []Upstream{
		{ID: "first", Catalog: []json.RawMessage{raw}, Tools: map[string]bool{name: true}},
		{ID: "second", Catalog: []json.RawMessage{raw}, AllTools: true},
	}}
	list := incomingListTools(a, "2025-11-25")
	if len(list.Tools) != 2 || string(list.Tools[0]["name"]) == string(list.Tools[1]["name"]) {
		t.Fatal("duplicate aliases across connections")
	}
	for i, tool := range list.Tools {
		var alias string
		if err := json.Unmarshal(tool["name"], &alias); err != nil {
			t.Fatal(err)
		}
		u, got, err := incomingFindTool(a, alias)
		if got != name || u.ID != a.Upstreams[i].ID || err != nil || len(alias) > 128 || !incomingToolChars.MatchString(alias) {
			t.Fatal("alias did not resolve to the exact name and upstream")
		}
	}
}
