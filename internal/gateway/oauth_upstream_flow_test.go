package gateway

import (
	"context"
	"encoding/json"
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

func upstreamOAuthTestCallback(ctx context.Context, f *UpstreamOAuthFlow, query string) *http.Request {
	callback, _ := url.Parse(f.callback)
	r := httptest.NewRequestWithContext(ctx, http.MethodGet, UpstreamOAuthCallbackPath+"?"+query, nil)
	r.Host = callback.Host
	return r
}

func TestUpstreamOAuthFlow(t *testing.T) {
	ctx := t.Context()
	db, err := core.Open(ctx, core.Config{Driver: "sqlite", DSN: filepath.Join(t.TempDir(), "bridge.db"), Key: make([]byte, 32)})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	owner, err := db.Register(ctx, "owner", "test-password-one", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SetSettings(ctx, owner.ID, core.Settings{Registration: "open", PrivateMode: "deny"}); err != nil {
		t.Fatal(err)
	}
	outsider, err := db.Register(ctx, "outsider", "test-password-two", "")
	if err != nil {
		t.Fatal(err)
	}
	outsiderBrowser, err := db.Login(ctx, outsider.Login, "test-password-two")
	if err != nil {
		t.Fatal(err)
	}
	login := func() string {
		session, err := db.Login(ctx, owner.Login, "test-password-one")
		if err != nil {
			t.Fatal(err)
		}
		return session
	}
	browser, otherBrowser := login(), login()
	b := CoreBackend{DB: db}
	var probes, exchanges, authorized atomic.Int32
	var duringExchange atomic.Pointer[func()]
	var redirectOAuth atomic.Bool
	var redirectTarget atomic.Int32
	var origin string
	provider := twoToolsServer()
	handler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return provider }, &mcp.StreamableHTTPOptions{Stateless: true})
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/mcp":
			switch r.Header.Get("Authorization") {
			case "":
				if r.Method != http.MethodPost || r.Header.Get("Mcp-Protocol-Version") != "2026-07-28" {
					t.Error("expected original SDK POST with current protocol before discovery")
					w.WriteHeader(405)
					return
				}
				probes.Add(1)
				w.Header().Set("WWW-Authenticate", `Bearer resource_metadata="`+origin+`/resource", scope="tools:read"`)
				w.WriteHeader(401)
			case "Bearer synthetic.upstream":
				authorized.Add(1)
				if redirectOAuth.Load() {
					http.Redirect(w, r, "/different-resource", http.StatusFound)
					return
				}
				handler.ServeHTTP(w, r)
			default:
				t.Error("unexpected bearer at upstream")
				w.WriteHeader(401)
			}
		case "/resource":
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"resource":%q,"authorization_servers":[%q]}`, origin+"/mcp", origin+"/tenant")
		case "/different-resource":
			redirectTarget.Add(1)
			w.WriteHeader(http.StatusNotFound)
		case oauthServerWellKnown + "/tenant":
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"issuer":%q,"authorization_endpoint":%q,"token_endpoint":%q,"code_challenge_methods_supported":["S256"],"response_types_supported":["code"],"token_endpoint_auth_methods_supported":["none"],"authorization_response_iss_parameter_supported":true}`, origin+"/tenant", origin+"/authorize", origin+"/token")
		case "/token":
			exchanges.Add(1)
			if r.Method != http.MethodPost || r.Header.Get("Authorization") != "" || r.ParseForm() != nil ||
				r.PostForm.Get("client_id") != "fixture" || r.PostForm.Get("resource") != origin+"/mcp" ||
				r.PostForm.Get("redirect_uri") != testOAuthRedirect || r.PostForm.Get("code_verifier") == "" {
				t.Error("invalid token exchange")
				w.WriteHeader(400)
				return
			}
			if callback := duringExchange.Swap(nil); callback != nil {
				(*callback)()
			}
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"access_token":"synthetic.upstream","token_type":"Bearer","expires_in":3600}`)
		default:
			t.Errorf("unexpected request route %q", r.URL.Path)
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	origin = srv.URL
	secret, err := EncodeUpstreamOAuthConfig(origin+"/mcp", origin+"/tenant", "fixture", oauthClientPublic, "")
	if err != nil {
		t.Fatal(err)
	}
	u, err := db.SaveUpstream(ctx, owner.ID, core.Upstream{Name: "Upstream", URL: origin + "/mcp", Transport: "auto", Auth: "oauth", Secret: secret})
	if err != nil {
		t.Fatal(err)
	}
	flow := NewUpstreamOAuthFlow(b, "https://bridge.example")
	flow.client = func() *http.Client { return testOAuthCodeHTTPClient(srv, true) }
	if _, err := flow.Start(ctx, owner.ID, outsiderBrowser, u.ID, u.AuthRevision); err != core.ErrDenied {
		t.Fatal("another account's session was accepted for start", err)
	}
	if _, err := flow.Start(ctx, outsider.ID, outsiderBrowser, u.ID, u.AuthRevision); err != core.ErrNotFound || probes.Load() != 0 {
		t.Fatal("another account's upstream was reached", err)
	}
	start := func(revision uint64) url.Values {
		redirect, err := flow.Start(ctx, owner.ID, browser, u.ID, revision)
		if err != nil {
			t.Fatal(err)
		}
		auth, err := url.Parse(redirect)
		if err != nil || auth.Path != "/authorize" || auth.Query().Get("scope") != "tools:read" {
			t.Fatal("invalid authorization page", err)
		}
		return url.Values{"code": {"fixture-code"}, "iss": {origin + "/tenant"}, "state": {auth.Query().Get("state")}}
	}
	state := start(u.AuthRevision)
	probeCount := probes.Load()
	if probeCount == 0 {
		t.Fatal("no native discovery POST reached upstream")
	}
	if _, err := flow.Complete(upstreamOAuthTestCallback(ctx, flow, state.Encode()), owner.ID, otherBrowser); err != errOAuthCode || exchanges.Load() != 0 {
		t.Fatal("different session reached exchange", err)
	}
	if _, err := flow.Complete(upstreamOAuthTestCallback(ctx, flow, state.Encode()), outsider.ID, outsiderBrowser); err != errOAuthCode || exchanges.Load() != 0 {
		t.Fatal("another account reached exchange", err)
	}
	if id, err := flow.Complete(upstreamOAuthTestCallback(ctx, flow, state.Encode()), owner.ID, browser); err != nil || id != u.ID || exchanges.Load() != 1 {
		t.Fatal("failed OAuth completion", err)
	}
	if _, err := flow.Complete(upstreamOAuthTestCallback(ctx, flow, state.Encode()), owner.ID, browser); err != errOAuthCode || exchanges.Load() != 1 {
		t.Fatal("used state reached exchange", err)
	}
	current, err := db.Upstream(ctx, owner.ID, u.ID)
	if err != nil || !UpstreamOAuthReady(current) || current.AuthRevision != u.AuthRevision+1 {
		t.Fatal("new authorization was not committed", err)
	}
	g, err := db.SaveGrant(ctx, owner.ID, core.Grant{Name: "Proxy token", Kind: "token", Policy: core.Policy{All: true}})
	if err != nil {
		t.Fatal(err)
	}
	access, err := b.Resolve(ctx, "", g.Secret)
	if err != nil || len(access.Upstreams) != 1 || access.Upstreams[0].Headers["Authorization"] != "Bearer synthetic.upstream" {
		t.Fatal("failed isolated gateway credential", err)
	}
	client := flow.client()
	tools, err := Catalog(ctx, client, access.Upstreams[0])
	if err != nil || len(tools) != 2 || authorized.Load() == 0 || probes.Load() != probeCount {
		t.Fatalf("catalog failed after authorization: tools=%d authorized=%d probes=%d err=%v", len(tools), authorized.Load(), probes.Load(), err)
	}
	before := authorized.Load()
	expired := access.Upstreams[0]
	expired.AuthExpiresAt = time.Now().Add(-time.Second)
	if _, err := Catalog(ctx, client, expired); err != errUpstream || authorized.Load() != before {
		t.Fatal("expired bearer reached upstream")
	}
	redirectOAuth.Store(true)
	if _, err := Catalog(ctx, client, access.Upstreams[0]); err != errUpstream || redirectTarget.Load() != 0 {
		t.Fatal("OAuth upstream redirect was followed", err)
	}
	redirectOAuth.Store(false)
	state = start(current.AuthRevision)
	entry := flow.pending[state.Get("state")]
	entry.expires = time.Now().Add(-time.Second)
	flow.pending[state.Get("state")] = entry
	if _, err := flow.Complete(upstreamOAuthTestCallback(ctx, flow, state.Encode()), owner.ID, browser); err != errOAuthCode || exchanges.Load() != 1 {
		t.Fatal("expired state reached exchange", err)
	}
	state = start(current.AuthRevision)
	value, _ := readUpstreamOAuth(current)
	value.AccessToken = ""
	serialized, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.ReauthorizeUpstream(ctx, owner.ID, current, string(serialized)); err != nil {
		t.Fatal(err)
	}
	if _, err := flow.Complete(upstreamOAuthTestCallback(ctx, flow, state.Encode()), owner.ID, browser); err != core.ErrConflict || exchanges.Load() != 1 {
		t.Fatal("stale revision reached exchange", err)
	}
	current, err = db.Upstream(ctx, owner.ID, u.ID)
	if err != nil {
		t.Fatal(err)
	}
	state = start(current.AuthRevision)
	editDuringExchange := func() {
		replacement := current
		replacement.URL = origin + "/replacement"
		secret, err := EncodeUpstreamOAuthConfig(replacement.URL, origin+"/tenant", "new-client", oauthClientPublic, "")
		if err != nil {
			t.Error(err)
			return
		}
		replacement.Secret = secret
		if _, err := db.SaveUpstreamIfCurrent(ctx, owner.ID, replacement, current); err != nil {
			t.Error(err)
		}
	}
	duringExchange.Store(&editDuringExchange)
	if _, err := flow.Complete(upstreamOAuthTestCallback(ctx, flow, state.Encode()), owner.ID, browser); err != core.ErrConflict || exchanges.Load() != 2 {
		t.Fatal("exchange overwrote a concurrent edit", err)
	}
	current, err = db.Upstream(ctx, owner.ID, u.ID)
	updated, ok := readUpstreamOAuth(current)
	if err != nil || !ok || updated.ClientID != "new-client" || updated.AccessToken != "" {
		t.Fatal("edited upstream did not retain the new configuration", err)
	}
}

func TestUpstreamOAuthLegacySSEDiscovery(t *testing.T) {
	for _, transport := range []string{"sse", "auto"} {
		t.Run(transport, func(t *testing.T) {
			var get, post, metadata atomic.Int32
			var authorizedGET, authorizedPOST atomic.Int32
			var origin string
			legacy := mcp.NewSSEHandler(func(*http.Request) *mcp.Server { return twoToolsServer() }, nil)
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.Header.Get("Authorization") {
				case "Bearer synthetic.legacy":
					switch r.Method {
					case http.MethodGet:
						authorizedGET.Add(1)
						// Have the real SDK server advertise a separate path in
						// the endpoint event for the session started at /legacy.
						r = r.Clone(r.Context())
						r.URL.Path = "/legacy-messages"
					case http.MethodPost:
						if !r.URL.Query().Has("sessionid") {
							w.WriteHeader(http.StatusMethodNotAllowed)
							return
						}
						if r.URL.Path != "/legacy-messages" {
							t.Error("legacy POST did not use the path announced in the endpoint event")
						}
						authorizedPOST.Add(1)
					}
					legacy.ServeHTTP(w, r)
					return
				case "":
					// Discovery proceeds without credentials.
				default:
					t.Error("discovery unexpectedly sent a bearer")
				}
				switch r.URL.Path {
				case "/legacy":
					switch r.Method {
					case http.MethodPost:
						post.Add(1)
						w.WriteHeader(http.StatusMethodNotAllowed)
					case http.MethodGet:
						get.Add(1)
						if r.Header.Get("Accept") != "text/event-stream" {
							t.Error("legacy SDK did not request SSE")
						}
						w.Header().Set("WWW-Authenticate", `Bearer resource_metadata="`+origin+`/metadata", scope="legacy:read"`)
						w.WriteHeader(http.StatusUnauthorized)
					default:
						t.Error("unexpected legacy probe method")
						w.WriteHeader(http.StatusBadRequest)
					}
				case "/metadata":
					metadata.Add(1)
					w.Header().Set("Content-Type", "application/json")
					fmt.Fprintf(w, `{"resource":%q,"authorization_servers":[%q]}`, origin+"/legacy", origin+"/issuer")
				default:
					t.Error("discovery missed the challenge URL")
					w.WriteHeader(http.StatusNotFound)
				}
			}))
			defer srv.Close()
			origin = srv.URL
			found, err := discoverUpstreamOAuth(t.Context(), testOAuthCodeHTTPClient(srv, true), origin+"/legacy", transport)
			if err != nil || found.resource != origin+"/legacy" || found.challengeScope != "legacy:read" ||
				get.Load() != 1 || metadata.Load() != 1 || (post.Load() > 0) != (transport == "auto") {
				t.Fatalf("legacy discovery failed: get=%d post=%d metadata=%d err=%v", get.Load(), post.Load(), metadata.Load(), err)
			}
			p := Upstream{URL: origin + "/legacy", Transport: transport, authOAuth: true, Headers: map[string]string{"Authorization": "Bearer synthetic.legacy"}}
			tools, err := Catalog(t.Context(), testOAuthCodeHTTPClient(srv, true), p)
			if err != nil || len(tools) != 2 || authorizedGET.Load() != 1 || authorizedPOST.Load() == 0 {
				t.Fatalf("legacy OAuth catalog failed: get=%d post=%d err=%v", authorizedGET.Load(), authorizedPOST.Load(), err)
			}
		})
	}
}

func TestUpstreamOAuthPendingLimits(t *testing.T) {
	flow := NewUpstreamOAuthFlow(CoreBackend{}, "https://bridge.example")
	now := time.Now()
	add := func(state, owner, session, upstream string) error {
		return flow.rememberPending(oauthCodePlan{state: state}, owner, session, upstream, 1, now, nil)
	}
	for i := range upstreamOAuthOwnerLimit {
		if err := add(fmt.Sprintf("state%d", i), "owner", "browser", fmt.Sprintf("resource%d", i)); err != nil {
			t.Fatal(err)
		}
	}
	if err := add("extra", "owner", "new-browser", "resource0"); err != errOAuthCode {
		t.Fatal("a second session bypassed the owner limit", err)
	}
	if err := add("replacement", "owner", "browser", "resource0"); err != nil {
		t.Fatal(err)
	}
	if err := add("separate", "other-owner", "browser", "resource0"); err != nil {
		t.Fatal("an account used another account's quota", err)
	}
	if _, err := flow.takePending("owner", "browser", "state=state0"); err != errOAuthCode {
		t.Fatal("superseded state remained active", err)
	}
	if p, err := flow.takePending("owner", "browser", "state=replacement"); err != nil || p.upstream != "resource0" {
		t.Fatal("replacement plan could not be consumed", err)
	}
	if p, err := flow.takePending("other-owner", "browser", "state=separate"); err != nil || p.owner != "other-owner" {
		t.Fatal("separate account plan was affected", err)
	}
}
