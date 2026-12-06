package gateway

import (
	"net/http"
	"net/http/httptest"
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
	upstreamHandler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return source }, nil)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer fixture-upstream" {
			t.Error("incorrect credentials forwarded upstream")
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
	for _, mode := range []string{"streamable-2026", "streamable-2025", "sse"} {
		t.Run(mode, func(t *testing.T) {
			client := incomingMCPClient(t, proxy.URL+"/mcp", common, mode, nil)
			list, err := client.ListTools(ctx, nil)
			if err != nil || len(list.Tools) != 1 || list.Tools[0].Name != alias {
				t.Fatal("standalone OAuth MCP catalog failed", err)
			}
			if _, err := client.CallTool(ctx, &mcp.CallToolParams{Name: alias}); err != nil {
				t.Fatal("standalone OAuth MCP call failed", err)
			}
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
	}
	expectUnauthorized(handler, "/mcp", linked)
	expectUnauthorized(handler, linkPath, common)
	expectUnauthorized(handler, "/%6dcp", common)
	expectUnauthorized(NewMCPHandler(b, "https://wrong.example"), "/mcp", common)
	incomingMCPClient(t, proxy.URL+"/mcp/"+public.Secret, common, "streamable-2025", nil)
	incomingMCPClient(t, proxy.URL+linkPath, manual.Secret, "streamable-2025", nil)
	client := incomingMCPClient(t, proxy.URL+linkPath, linked, "streamable-2025", nil)
	if _, err := client.CallTool(ctx, &mcp.CallToolParams{Name: alias}); err != nil {
		t.Fatal("linked OAuth MCP call failed", err)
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
