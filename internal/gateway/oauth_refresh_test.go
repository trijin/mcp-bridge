package gateway

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"mcp-bridge/internal/core"
)

func refreshFixtureUpstream(t *testing.T, db *core.Core, owner, endpoint string, s upstreamOAuthSecret) core.Upstream {
	t.Helper()
	s.Resource, s.Issuer = endpoint+"/mcp", endpoint+"/tenant"
	if s.Method == "" {
		s.Method = oauthClientPublic
	}
	s.ClientID = "fixture"
	body, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	u, err := db.SaveUpstream(t.Context(), owner, core.Upstream{
		Name: "Fixture", URL: endpoint + "/mcp", Transport: "streamable", Auth: "oauth", Secret: string(body),
	})
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func TestOAuthRefreshLifecycle(t *testing.T) {
	ctx := t.Context()
	db, owner, other := incomingTestCore(t)
	source := twoToolsServer()
	const uri = "file:///fixture"
	source.AddResource(&mcp.Resource{Name: "fixture", URI: uri}, func(context.Context, *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
		return &mcp.ReadResourceResult{Contents: []*mcp.ResourceContents{{URI: uri, Text: "fixture"}}}, nil
	})
	handler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return source }, &mcp.StreamableHTTPOptions{Stateless: true})
	var origin string
	var exchanges, issuerReads, otherExchanges, rejectsTool, rejectsResource atomic.Int32
	var rejectNext atomic.Bool
	entered, release := make(chan struct{}), make(chan struct{})
	var released atomic.Bool
	unblock := func() {
		if released.CompareAndSwap(false, true) {
			close(release)
		}
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case oauthServerWellKnown + "/tenant":
			issuerReads.Add(1)
			if r.Header.Get("Authorization") != "" || r.Method != http.MethodGet {
				t.Error("registered credentials were sent to metadata")
			}
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"issuer":%q,"authorization_endpoint":%q,"token_endpoint":%q,"response_types_supported":["code"],"token_endpoint_auth_methods_supported":["client_secret_basic"]}`,
				origin+"/tenant", origin+"/authorize", origin+"/token")
		case "/token":
			if exchanges.Add(1) == 1 {
				close(entered)
			}
			select {
			case <-release:
			case <-r.Context().Done():
				return
			}
			id, secret, basic := r.BasicAuth()
			if r.Method != http.MethodPost || r.ParseForm() != nil || !basic || id != "fixture" || secret != url.QueryEscape("fixture secret") ||
				r.PostForm.Get("grant_type") != "refresh_token" || r.PostForm.Get("refresh_token") != "old-refresh" ||
				r.PostForm.Get("resource") != origin+"/mcp" || r.PostForm.Has("client_secret") || r.PostForm.Get("scope") != "tools:read" {
				t.Error("invalid bound refresh request")
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"access_token":"upstream.fresh","token_type":"Bearer","refresh_token":"rotated-refresh","expires_in":3600}`)
		case "/other-token":
			otherExchanges.Add(1)
			if r.Method != http.MethodPost || r.ParseForm() != nil || r.Header.Get("Authorization") != "" ||
				r.PostForm.Get("refresh_token") != "other-refresh" || r.PostForm.Get("client_id") != "fixture" || r.PostForm.Has("scope") {
				t.Error("refresh used another account's credentials")
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"access_token":"upstream.other","token_type":"Bearer"}`)
		case "/mcp":
			if r.Header.Get("Authorization") != "Bearer upstream.fresh" {
				t.Error("wrong credential reached the resource")
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			if rejectNext.Load() {
				switch r.Header.Get("Mcp-Method") {
				case "tools/call":
					rejectsTool.Add(1)
					w.WriteHeader(http.StatusUnauthorized)
					return
				case "resources/read":
					rejectsResource.Add(1)
					w.WriteHeader(http.StatusUnauthorized)
					return
				}
			}
			handler.ServeHTTP(w, r)
		default:
			t.Error("refresh discovery contacted the wrong route")
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	defer unblock()
	origin = srv.URL
	u := refreshFixtureUpstream(t, db, owner, origin, upstreamOAuthSecret{
		Method: oauthClientBasic, ClientSecret: "fixture secret", AccessToken: "expired.access",
		RefreshToken: "old-refresh", ExpiresAt: time.Now().Add(-time.Second),
		Scopes: []string{"tools:read"}, RequiredScopes: []string{"tools:read"},
	})
	if err := db.CatalogFor(ctx, owner, u, []json.RawMessage{json.RawMessage(`{"name":"a","inputSchema":{"type":"object"}}`)}); err != nil {
		t.Fatal(err)
	}
	grant := incomingGrant(t, db, owner, "token", false, core.Policy{Upstreams: map[string]core.Selection{
		u.ID: {All: true, ResourcesAndPrompts: true},
	}})
	b := CoreBackend{DB: db, httpClient: func() *http.Client { return testOAuthCodeHTTPClient(srv, true) }}
	h := NewMCPHandler(b, "http://bridge.example").(*incomingHandler)
	h.client = b.upstreamHTTPClient()
	proxy := httptest.NewServer(h)
	defer proxy.Close()
	cs := incomingMCPClient(t, proxy.URL+"/mcp", grant.Secret, "streamable-2026", nil)
	defer cs.Close()
	list, err := cs.ListTools(ctx, nil)
	if err != nil || len(list.Tools) != 1 || exchanges.Load() != 0 {
		t.Fatal("local tool listing triggered refresh or lost catalog", err)
	}
	if _, err := b.prepareOAuthUpstream(ctx, other, upstream(u)); err != core.ErrNotFound || exchanges.Load() != 0 {
		t.Fatal("foreign owner was allowed to refresh", err)
	}
	tool := list.Tools[0].Name
	resource := incomingResourceScheme(u.ID) + uri
	result := make(chan error, 4)
	leadCtx, cancelLead := context.WithCancel(ctx)
	defer cancelLead()
	leadDone := make(chan error, 1)
	go func() {
		_, err := b.upstreamWithFreshOAuth(leadCtx, owner, u)
		leadDone <- err
	}()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("refresh did not reach the token server")
	}
	cancelLead()
	if err := <-leadDone; !errors.Is(err, context.Canceled) {
		t.Fatal("canceled initiator kept waiting for refresh", err)
	}
	foreign := refreshFixtureUpstream(t, db, other, origin, upstreamOAuthSecret{
		AccessToken: "expired.other", RefreshToken: "other-refresh", ExpiresAt: time.Now().Add(-time.Second),
		TokenEndpoint: origin + "/other-token",
	})
	otherCtx, cancelOther := context.WithTimeout(ctx, 5*time.Second)
	defer cancelOther()
	foreign, err = b.upstreamWithFreshOAuth(otherCtx, other, foreign)
	foreignSecret, _ := readUpstreamOAuth(foreign)
	if err != nil || foreignSecret.AccessToken != "upstream.other" || otherExchanges.Load() != 1 {
		t.Fatal("an unrelated refresh could not proceed while the first was waiting", err)
	}
	go func() { result <- b.Refresh(ctx, owner, u.ID) }()
	go func() { result <- b.CheckAvailability(ctx, owner, u.ID) }()
	go func() {
		_, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: tool})
		result <- err
	}()
	go func() {
		_, err := cs.ReadResource(ctx, &mcp.ReadResourceParams{URI: resource})
		result <- err
	}()
	waiting, cancelWait := context.WithTimeout(ctx, 30*time.Millisecond)
	defer cancelWait()
	if err := b.waitForOAuthRefresh(waiting, owner, u); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("waiting cancellation was lost", err)
	}
	unblock()
	for range 4 {
		if err := <-result; err != nil {
			t.Fatal("ordinary gateway operation failed after rotation", err)
		}
	}
	current, err := db.Upstream(ctx, owner, u.ID)
	s, ok := readUpstreamOAuth(current)
	if err != nil || !ok || current.AuthRevision != u.AuthRevision || len(current.Catalog) != 2 || current.Unavailable ||
		s.TokenEndpoint != origin+"/token" || s.RefreshToken != "rotated-refresh" || s.AccessToken != "upstream.fresh" ||
		exchanges.Load() != 1 || issuerReads.Load() != 1 {
		t.Fatal("rotation, binding or saved catalog was lost", err)
	}
	rejectNext.Store(true)
	if _, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: tool}); err == nil {
		t.Fatal("401 tool execution did not fail")
	}
	if _, err := cs.ReadResource(ctx, &mcp.ReadResourceParams{URI: resource}); err == nil {
		t.Fatal("401 resource read did not fail")
	}
	if exchanges.Load() != 1 || rejectsTool.Load() != 1 || rejectsResource.Load() != 1 {
		t.Fatal("gateway retried a request or refreshed after 401")
	}
}

func TestOAuthRefreshFailureAndRotation(t *testing.T) {
	db, owner, _ := incomingTestCore(t)
	for _, test := range []struct {
		name, body               string
		status                   int
		expiry                   time.Duration
		wantAccess, wantRefresh  string
		expired, unknownLifetime bool
	}{
		{"omitted rotation and expiry", `{"access_token":"new.access","token_type":"Bearer"}`, 200, -time.Second, "new.access", "old-refresh", false, true},
		{"invalid grant", `{"error":"invalid_grant","error_description":"synthetic"}`, 400, 4 * time.Second, "existing.access", "", false, false},
		{"ambiguous grant failure", `{"error":"invalid_grant","access_token":"unexpected"}`, 400, -time.Second, "existing.access", "old-refresh", true, false},
		{"transient before expiry", "", 503, 4 * time.Second, "existing.access", "old-refresh", false, false},
		{"transient after expiry", "", 429, -time.Second, "existing.access", "old-refresh", true, false},
		{"redirect after expiry", "", 302, -time.Second, "existing.access", "old-refresh", true, false},
		{"undeclared expiry", "", 503, 0, "existing.access", "old-refresh", false, true},
		{"scope expansion with rotation", `{"access_token":"new.access","token_type":"Bearer","scope":"read write","refresh_token":"rotated"}`, 200, -time.Second, "existing.access", "", true, false},
		{"required scope missing with rotation", `{"access_token":"new.access","token_type":"Bearer","scope":"write","refresh_token":"rotated"}`, 200, -time.Second, "existing.access", "", true, false},
		{"malformed success", `{"access_token":`, 200, 4 * time.Second, "existing.access", "", false, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			var requests, redirects atomic.Int32
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/token" {
					redirects.Add(1)
					w.WriteHeader(http.StatusNotFound)
					return
				}
				requests.Add(1)
				if r.Method != http.MethodPost || r.Header.Get("Authorization") != "" || r.ParseForm() != nil ||
					r.PostForm.Get("client_id") != "fixture" || r.PostForm.Get("client_secret") != "fixture secret" || r.PostForm.Get("scope") != "read" {
					t.Error("refresh did not use the stored POST method")
				}
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("Location", "/redirect")
				w.WriteHeader(test.status)
				fmt.Fprint(w, test.body)
			}))
			defer srv.Close()
			secret := upstreamOAuthSecret{
				AccessToken: "existing.access", RefreshToken: "old-refresh", Method: oauthClientPost, ClientSecret: "fixture secret",
				TokenEndpoint: srv.URL + "/token", Scopes: []string{"read"}, RequiredScopes: []string{"read"},
			}
			if test.expiry != 0 {
				secret.ExpiresAt = time.Now().Add(test.expiry)
			}
			u := refreshFixtureUpstream(t, db, owner, srv.URL, secret)
			b := CoreBackend{DB: db, httpClient: func() *http.Client { return testOAuthCodeHTTPClient(srv, true) }}
			updated, err := b.upstreamWithFreshOAuth(t.Context(), owner, u)
			got, ok := readUpstreamOAuth(updated)
			wantRequests := int32(1)
			if test.expiry == 0 {
				wantRequests = 0
			}
			if err != nil || !ok || got.AccessToken != test.wantAccess || got.RefreshToken != test.wantRefresh ||
				got.ExpiresAt.IsZero() != test.unknownLifetime || upstream(updated).AuthError != test.expired ||
				requests.Load() != wantRequests || redirects.Load() != 0 || updated.AuthRevision != u.AuthRevision {
				t.Fatal("unexpected refresh state or outbound request", err)
			}
			if test.wantRefresh == "" {
				if _, err := b.upstreamWithFreshOAuth(t.Context(), owner, u); err != nil || requests.Load() != 1 {
					t.Fatal("a potentially consumed refresh token was reused", err)
				}
			}
		})
	}
}

func TestOAuthRefreshKeepsNarrowedScopes(t *testing.T) {
	db, owner, _ := incomingTestCore(t)
	var requests atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.ParseForm() != nil {
			t.Error("invalid refresh request")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch requests.Add(1) {
		case 1:
			if r.PostForm.Get("scope") != "read write" || r.PostForm.Get("refresh_token") != "old-refresh" {
				t.Error("initial refresh scope or token differed from the saved authorization")
			}
			fmt.Fprint(w, `{"access_token":"narrowed.access","token_type":"Bearer","scope":"read","expires_in":1,"refresh_token":"rotated-refresh"}`)
		case 2:
			if r.PostForm.Get("scope") != "read" || r.PostForm.Get("refresh_token") != "rotated-refresh" {
				t.Error("second refresh did not use the narrowed scope and rotated credential")
			}
			fmt.Fprint(w, `{"access_token":"narrowed.again","token_type":"Bearer"}`)
		default:
			t.Error("unexpected refresh")
		}
	}))
	defer srv.Close()
	u := refreshFixtureUpstream(t, db, owner, srv.URL, upstreamOAuthSecret{
		AccessToken: "expired.access", RefreshToken: "old-refresh", ExpiresAt: time.Now().Add(-time.Second),
		TokenEndpoint: srv.URL + "/token", Scopes: []string{"read", "write"}, RequiredScopes: []string{"read"},
	})
	b := CoreBackend{DB: db, httpClient: func() *http.Client { return testOAuthCodeHTTPClient(srv, true) }}
	for _, want := range []string{"narrowed.access", "narrowed.again"} {
		current, err := b.upstreamWithFreshOAuth(t.Context(), owner, u)
		s, ok := readUpstreamOAuth(current)
		if err != nil || !ok || s.AccessToken != want || len(s.Scopes) != 1 || s.Scopes[0] != "read" {
			t.Fatal("effective scope was not preserved", err)
		}
	}
	if requests.Load() != 2 {
		t.Fatal("each operation should have caused one refresh")
	}
}

func TestOAuthRefreshCASAndBlockedOwner(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "oauth.db")
	db, err := core.Open(ctx, core.Config{Driver: "sqlite", DSN: path, Key: make([]byte, 32)})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	raw, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	owner, err := db.Register(ctx, "owner", "test-password-owner", "")
	if err != nil {
		t.Fatal(err)
	}
	for _, change := range []string{"reauthorize", "blocked"} {
		t.Run(change, func(t *testing.T) {
			var duringExchange func()
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				duringExchange()
				w.Header().Set("Content-Type", "application/json")
				fmt.Fprint(w, `{"access_token":"stale.rotation","refresh_token":"rotated","token_type":"Bearer"}`)
			}))
			defer srv.Close()
			u := refreshFixtureUpstream(t, db, owner.ID, srv.URL, upstreamOAuthSecret{
				AccessToken: "expired.access", RefreshToken: "existing-refresh", ExpiresAt: time.Now().Add(-time.Minute),
				TokenEndpoint: srv.URL + "/token",
			})
			duringExchange = func() {
				var err error
				if change == "reauthorize" {
					secret, _ := readUpstreamOAuth(u)
					secret.AccessToken = "browser.access"
					data, _ := json.Marshal(secret)
					err = db.ReauthorizeUpstream(ctx, owner.ID, u, string(data))
				} else {
					_, err = raw.ExecContext(ctx, "UPDATE bridge_accounts SET blocked=TRUE WHERE id=$1", owner.ID)
				}
				if err != nil {
					t.Error(err)
				}
			}
			b := CoreBackend{DB: db, httpClient: func() *http.Client { return testOAuthCodeHTTPClient(srv, true) }}
			_, err := b.upstreamWithFreshOAuth(ctx, owner.ID, u)
			current, loadErr := db.Upstream(ctx, owner.ID, u.ID)
			secret, _ := readUpstreamOAuth(current)
			if loadErr != nil {
				t.Fatal(loadErr)
			}
			if change == "reauthorize" {
				if err != core.ErrConflict || secret.AccessToken != "browser.access" || current.AuthRevision != u.AuthRevision+1 {
					t.Fatal("refresh overwrote browser authorization", err)
				}
			} else {
				if err != core.ErrDenied || current.Secret != u.Secret {
					t.Fatal("refresh saved after blocking the owner", err)
				}
				if _, err := b.upstreamWithFreshOAuth(ctx, owner.ID, u); err != core.ErrDenied {
					t.Fatal("blocked owner could refresh again", err)
				}
			}
		})
	}
}
