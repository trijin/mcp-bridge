package gateway

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"mcp-bridge/internal/core"
)

func TestIncomingOAuthAccessThroughMCP(t *testing.T) {
	ctx := t.Context()
	db, owner, _ := incomingTestCore(t)
	const origin = "https://bridge.example"
	const redirect = "https://client.example/callback"
	const verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	o, err := db.NewIncomingOAuth(origin, []core.IncomingOAuthClient{{ID: "client", Name: "OAuth test", RedirectURIs: []string{redirect}}})
	if err != nil {
		t.Fatal(err)
	}
	session, err := db.Login(ctx, "owner", "test-password-owner")
	if err != nil {
		t.Fatal(err)
	}
	b := CoreBackend{DB: db, IncomingOAuth: o}
	source := twoToolsServer()
	const listResult = `{"tools":[{"name":"a","inputSchema":{"type":"object"},"\u0073ecuritySchemes":[{"type":"oauth2","scopes":["fixture:write"]}],"_meta":{"security\u0053chemes":[{"type":"oauth2","scopes":["fixture:write"]}],"ui":{"resourceUri":"ui://fixture/view"},"precision":9007199254740993}},{"name":"b","inputSchema":{"type":"object"}}]}`
	const callResult = `{"isError":true,"content":[{"type":"text","text":"fixture remote error"}],"structuredContent":{"precision":9007199254740995},"_meta":{"mcp\/www_authenticate":["Bearer resource_metadata=\"https://upstream.example/metadata\", scope=\"fixture:write\", error=\"insufficient_scope\", error_description=\"Fixture authorization required\""],"unrelated":"retained","precision":9007199254740993},"extension":{"securitySchemes":"ordinary data"}}`
	source.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
			switch method {
			case "tools/list":
				return &incomingRawFeature{raw: json.RawMessage(listResult)}, nil
			case "tools/call":
				if req.(*mcp.CallToolRequest).Params.Name != "a" {
					t.Error("unauthorized tool reached the fixture")
				}
				return &incomingRawFeature{raw: json.RawMessage(callResult)}, nil
			default:
				return next(ctx, method, req)
			}
		}
	})
	upstreamHandler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return source }, nil)
	var upstreamUnauthorized atomic.Bool
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer fixture-upstream" {
			t.Error("incorrect credentials forwarded upstream")
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if upstreamUnauthorized.Load() {
			w.Header().Set("WWW-Authenticate", `Bearer resource_metadata="https://upstream.example/metadata", scope="fixture:write"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		upstreamHandler.ServeHTTP(w, r)
	}))
	t.Cleanup(up.Close)
	u, err := db.SaveUpstream(ctx, owner, core.Upstream{
		Name: "source", URL: up.URL, Transport: "streamable", Auth: "bearer", Secret: "fixture-upstream",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := b.Refresh(ctx, owner, u.ID); err != nil {
		t.Fatal(err)
	}
	stored, err := db.Upstream(ctx, owner, u.ID)
	if err != nil || len(stored.Catalog) != 2 {
		t.Fatal("original catalog missing", err)
	}
	fields := exactFeatureObject(stored.Catalog[0])
	if fields["securitySchemes"] == nil || exactFeatureObject(fields["_meta"])["securitySchemes"] == nil {
		t.Fatal("storage lost upstream authorization metadata")
	}
	policy := core.Policy{Upstreams: map[string]core.Selection{u.ID: {Tools: []string{"a"}}}}
	protected := incomingGrant(t, db, owner, "link", true, policy)
	public := incomingGrant(t, db, owner, "link", false, policy)
	manual := incomingGrant(t, db, owner, "token", false, policy)
	linkPath := "/mcp/" + protected.Secret
	redeem := func(path string, p *core.Policy) string {
		t.Helper()
		q := core.IncomingOAuthRequest{ClientID: "client", RedirectURI: redirect, Resource: origin + path,
			ChallengeMethod: "S256", Challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"}
		consent, err := o.BeginConsent(ctx, session, q)
		if err != nil {
			t.Fatal(err)
		}
		d, err := o.DecideConsent(ctx, session, consent, true, p)
		if err != nil {
			t.Fatal(err)
		}
		token, err := o.RedeemCode(ctx, core.IncomingOAuthExchange{
			ClientID: q.ClientID, Code: d.Code, RedirectURI: q.RedirectURI, Resource: q.Resource, Verifier: verifier,
		})
		if err != nil {
			t.Fatal(err)
		}
		return token.AccessToken
	}
	common, linked := redeem("/mcp", &policy), redeem(linkPath, nil)
	handler := NewMCPHandler(b, origin)
	proxy := httptest.NewServer(handler)
	t.Cleanup(proxy.Close)
	alias := incomingToolAlias(incomingNamespace(u.ID), "a")
	checkCall := func(t *testing.T, client *mcp.ClientSession) {
		t.Helper()
		result, err := client.CallTool(ctx, &mcp.CallToolParams{Name: alias})
		if err != nil || result == nil || !result.IsError || len(result.Content) == 0 || result.Content[0].(*mcp.TextContent).Text != "fixture remote error" ||
			result.Meta["unrelated"] != "retained" || result.Meta["mcp/www_authenticate"] != nil {
			t.Error("tool result changed or exposes external authorization metadata", err)
		}
	}
	for _, mode := range []string{"streamable-2026", "streamable-2025", "sse"} {
		t.Run(mode, func(t *testing.T) {
			client := incomingMCPClient(t, proxy.URL+"/mcp", common, mode, nil)
			list, err := client.ListTools(ctx, nil)
			if err != nil || len(list.Tools) != 1 || list.Tools[0].Name != alias {
				t.Fatal("standalone OAuth MCP catalog failed", err)
			}
			if list.Tools[0].Meta["ui"] == nil || list.Tools[0].Meta["securitySchemes"] != nil {
				t.Error("tool catalog changed unrelated metadata or exposes external authorization metadata")
			}
			checkCall(t, client)
		})
	}
	expectUnauthorized := func(h http.Handler, path, bearer string) {
		t.Helper()
		r := httptest.NewRequest(http.MethodPost, "https://internal.example"+path, nil)
		r.Header.Set("Authorization", "Bearer "+bearer)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("expected authorization rejection, got status %d", w.Code)
		}
		if path == linkPath && w.Header().Get("WWW-Authenticate") != `Bearer resource_metadata="`+origin+"/.well-known/oauth-protected-resource"+linkPath+`"` {
			t.Fatal("protected endpoint lost the Bridge discovery challenge")
		}
	}
	expectUnauthorized(handler, "/mcp", linked)
	expectUnauthorized(handler, linkPath, common)
	expectUnauthorized(handler, "/%6dcp", common)
	expectUnauthorized(NewMCPHandler(b, "https://wrong.example"), "/mcp", common)
	incomingMCPClient(t, proxy.URL+"/mcp/"+public.Secret, common, "streamable-2025", nil)
	checkCall(t, incomingMCPClient(t, proxy.URL+"/mcp/"+public.Secret, "", "streamable-2025", nil))
	checkCall(t, incomingMCPClient(t, proxy.URL+linkPath, manual.Secret, "streamable-2025", nil))
	client := incomingMCPClient(t, proxy.URL+linkPath, linked, "streamable-2025", nil)
	checkCall(t, client)
	const modernMeta = `"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientInfo":{"name":"fixture","version":"1"},"io.modelcontextprotocol/clientCapabilities":{}}`
	res, payload := incomingHTTP(t, proxy.URL+linkPath, linked, "", "", `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{`+modernMeta+`}}`,
		map[string]string{"Mcp-Method": "tools/list", "Mcp-Protocol-Version": "2026-07-28"})
	if res.StatusCode != http.StatusOK || strings.Contains(payload, `"securitySchemes"`) || strings.Contains(payload, "fixture:write") ||
		!strings.Contains(payload, `"precision":9007199254740993`) || !strings.Contains(payload, `"resourceUri":"ui://fixture/view"`) {
		t.Error("raw tools/list did not separate authorization metadata from the catalog")
	}
	message, headers := incomingModernCall(alias)
	res, payload = incomingHTTP(t, proxy.URL+linkPath, linked, "", "", message, headers)
	if res.StatusCode != http.StatusOK || strings.Contains(payload, "upstream.example") || strings.Contains(payload, "mcp/www_authenticate") ||
		!strings.Contains(payload, `"isError":true`) || !strings.Contains(payload, `"precision":9007199254740993`) ||
		!strings.Contains(payload, `"structuredContent":{"precision":9007199254740995}`) || !strings.Contains(payload, `"extension":{"securitySchemes":"ordinary data"}`) {
		t.Error("raw tools/call did not preserve the error and unrelated JSON")
	}
	upstreamUnauthorized.Store(true)
	res, payload = incomingHTTP(t, proxy.URL+linkPath, linked, "", "", message, headers)
	upstreamUnauthorized.Store(false)
	if res.StatusCode == http.StatusUnauthorized || res.Header.Get("WWW-Authenticate") != "" ||
		!strings.Contains(payload, errUpstream.Error()) || strings.Contains(payload, "upstream.example") || strings.Contains(payload, "fixture:write") {
		t.Fatal("an upstream HTTP 401 became a downstream OAuth challenge")
	}
	protected.Policy = core.Policy{}
	if _, err := db.SaveGrant(ctx, owner, protected); err != nil {
		t.Fatal(err)
	}
	if list, err := client.ListTools(ctx, nil); err != nil || len(list.Tools) != 0 {
		t.Fatal("open session returned stale link permissions", err)
	}
	access, err := b.Resolve(ctx, protected.Secret, linked)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.DeleteGrant(ctx, owner, access.GrantID); err != nil {
		t.Fatal(err)
	}
	if _, err := client.CallTool(ctx, &mcp.CallToolParams{Name: alias}); err == nil {
		t.Fatal("open session accepted revoked OAuth access")
	}
}

func TestIncomingOAuthCatalogFingerprintUsesProjectedMetadata(t *testing.T) {
	const plain = `{"name":"a","inputSchema":{"type":"object"}}`
	const remote = `{"name":"a","inputSchema":{"type":"object"},"securitySchemes":[{"type":"oauth2"}],"_meta":{"securitySchemes":[{"type":"oauth2"}]}}`
	const visible = `{"name":"a","inputSchema":{"type":"object"},"_meta":{"ui":{"resourceUri":"ui://fixture/view"}}}`
	for _, version := range []string{incomingLegacyCompletionVersion, incomingStatefulCompletionVersion, incomingStatelessVersion} {
		t.Run(version, func(t *testing.T) {
			fingerprint := func(tool string) catalogFingerprint {
				t.Helper()
				a := Access{Upstreams: []Upstream{{ID: "fixture", AllTools: true, Catalog: []json.RawMessage{json.RawMessage(tool)}}}}
				sum, err := visibleCatalogFingerprint(t.Context(), a, version)
				if err != nil {
					t.Fatal(err)
				}
				return sum
			}
			before := fingerprint(plain)
			if before != fingerprint(remote) || before == fingerprint(visible) {
				t.Fatal("fingerprint did not match the visible tool fields")
			}
		})
	}
}
