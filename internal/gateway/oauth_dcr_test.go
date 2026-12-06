package gateway

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"

	"mcp-bridge/internal/core"
)

func TestUpstreamOAuthDCRFlow(t *testing.T) {
	for _, scenario := range []string{"ready-refresh", "ready-no-refresh", "widened", "refresh-widened", "known-rejection", "redirect",
		"unknown-rejection", "malformed-rejection", "wrong-resource", "network-denied", "stale"} {
		t.Run(scenario, func(t *testing.T) {
			ctx := t.Context()
			db, err := core.Open(ctx, core.Config{Driver: "sqlite", DSN: filepath.Join(t.TempDir(), "bridge.db"), Key: make([]byte, 32)})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { db.Close() })
			owner, err := db.Register(ctx, "owner", "test-password-one", "")
			if err != nil {
				t.Fatal(err)
			}
			browser, err := db.Login(ctx, owner.Login, "test-password-one")
			if err != nil {
				t.Fatal(err)
			}
			var origin string
			var posts, redirected, codes, refreshes atomic.Int32
			var denyRegistration, policyFixtureStarted atomic.Bool
			var challenge atomic.Value
			entered, resume := make(chan struct{}), make(chan struct{})
			knownScope := scenario != "refresh-widened"
			allowRefresh := scenario == "ready-refresh" || scenario == "refresh-widened"
			register := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodPost || r.URL.RequestURI() != "/client%2Fregistration?realm=a%2Fb" {
					redirected.Add(1)
					http.NotFound(w, r)
					return
				}
				post := posts.Add(1)
				var form map[string]json.RawMessage
				fieldCount := 6
				if knownScope {
					fieldCount++
				}
				if err := json.NewDecoder(r.Body).Decode(&form); err != nil || len(form) != fieldCount ||
					string(form["redirect_uris"]) != "["+fmt.Sprintf("%q", testOAuthRedirect)+"]" ||
					string(form["token_endpoint_auth_method"]) != `"none"` ||
					(knownScope && string(form["scope"]) != `"read"`) || (!knownScope && form["scope"] != nil) ||
					string(form["application_type"]) != `"web"` || string(form["grant_types"]) != `["authorization_code","refresh_token"]` ||
					r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" || r.Referer() != "" {
					t.Error("invalid DCR POST")
				}
				switch scenario {
				case "redirect":
					http.Redirect(w, r, "/elsewhere", http.StatusTemporaryRedirect)
					return
				case "unknown-rejection", "known-rejection", "malformed-rejection":
					if post == 1 {
						code := "vendor_error"
						if scenario != "unknown-rejection" {
							code = "invalid_redirect_uri"
						}
						w.Header().Set("Content-Type", "application/json")
						w.WriteHeader(400)
						if scenario == "malformed-rejection" {
							fmt.Fprintf(w, `{"error":%q,"Client_ID":"discarded"}`, code)
						} else {
							fmt.Fprintf(w, `{"error":%q,"error_description":"sensitive-fixture"}`, code)
						}
						return
					}
				case "stale", "ready-refresh":
					if post == 1 {
						close(entered)
						<-resume
					}
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(201)
				grants := ""
				if allowRefresh {
					grants = `,"grant_types":["refresh_token","authorization_code"]`
				}
				if knownScope {
					grants += `,"scope":"read"`
				}
				fmt.Fprintf(w, `{"client_id":"fixture-dynamic","redirect_uris":[%q],"token_endpoint_auth_method":"none","registration_access_token":"discarded"%s}`, testOAuthRedirect, grants)
			}))
			t.Cleanup(register.Close)
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/mcp":
					directive := `Bearer resource_metadata="` + origin + `/resource"`
					if knownScope {
						directive += `, scope="read"`
					}
					w.Header().Set("WWW-Authenticate", directive)
					w.WriteHeader(401)
				case "/resource":
					w.Header().Set("Content-Type", "application/json")
					resource := origin + "/mcp"
					if scenario == "wrong-resource" {
						resource += "/other"
					}
					fmt.Fprintf(w, `{"resource":%q,"authorization_servers":[%q]}`, resource, origin+"/tenant")
				case oauthServerWellKnown + "/tenant":
					if scenario == "network-denied" && !policyFixtureStarted.Swap(true) {
						denyRegistration.Store(true)
					}
					w.Header().Set("Content-Type", "application/json")
					fmt.Fprintf(w, `{"issuer":%q,"authorization_endpoint":%q,"token_endpoint":%q,"registration_endpoint":%q,"grant_types_supported":["authorization_code","refresh_token"],"code_challenge_methods_supported":["S256"],"response_types_supported":["code"],"token_endpoint_auth_methods_supported":["none"],"authorization_response_iss_parameter_supported":true}`,
						origin+"/tenant", origin+"/authorize", origin+"/token", register.URL+"/client%2Fregistration?realm=a%2Fb")
				case "/token":
					if r.Method != http.MethodPost || r.ParseForm() != nil || r.PostForm.Get("resource") != origin+"/mcp" ||
						r.PostForm.Get("client_id") != "fixture-dynamic" || r.PostForm.Has("client_secret") || r.Header.Get("Authorization") != "" {
						t.Error("invalid dynamic token exchange")
					}
					w.Header().Set("Content-Type", "application/json")
					switch r.PostForm.Get("grant_type") {
					case "authorization_code":
						codes.Add(1)
						sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
						if r.PostForm.Get("redirect_uri") != testOAuthRedirect || base64.RawURLEncoding.EncodeToString(sum[:]) != challenge.Load() {
							t.Error("invalid DCR callback or PKCE")
						}
						scope := ""
						if knownScope {
							scope = `,"scope":"read"`
						}
						if scenario == "widened" {
							scope = `,"scope":"read write"`
						}
						fmt.Fprintf(w, `{"access_token":"fixture.access","refresh_token":"fixture.refresh","token_type":"Bearer","expires_in":1%s}`, scope)
					case "refresh_token":
						refreshes.Add(1)
						if r.PostForm.Get("refresh_token") != "fixture.refresh" ||
							(knownScope && r.PostForm.Get("scope") != "read") || (!knownScope && r.PostForm.Has("scope")) {
							t.Error("invalid refresh")
						}
						scope := "read"
						if !knownScope {
							scope = "write"
						}
						fmt.Fprintf(w, `{"access_token":"fixture.rotated","refresh_token":"fixture.refresh-two","token_type":"Bearer","expires_in":3600,"scope":%q}`, scope)
					default:
						t.Error("unexpected token grant")
						w.WriteHeader(400)
					}
				default:
					t.Error("unexpected OAuth destination")
					http.NotFound(w, r)
				}
			}))
			t.Cleanup(srv.Close)
			origin = srv.URL
			config, err := EncodeUpstreamOAuthDCRConfig(origin+"/mcp", origin+"/tenant", oauthClientPublic)
			if err != nil {
				t.Fatal(err)
			}
			u, err := db.SaveUpstream(ctx, owner.ID, core.Upstream{Name: "DCR", URL: origin + "/mcp", Auth: "oauth", Transport: "auto", Secret: config})
			if err != nil || posts.Load() != 0 {
				t.Fatal("save did not preserve DCR as explicit action", err)
			}
			client := func() *http.Client {
				trusted := testOAuthCodeHTTPClient(srv, true)
				if scenario != "network-denied" {
					return trusted
				}
				guarded := oauthDiscoveryHTTPClient(func(context.Context) (NetworkPolicy, error) {
					if denyRegistration.Load() {
						return NetworkPolicy{}, nil
					}
					return NetworkPolicy{Allowed: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}}, nil
				})
				guarded.Transport.(*http.Transport).TLSClientConfig = trusted.Transport.(*http.Transport).TLSClientConfig
				return guarded
			}
			backend := CoreBackend{DB: db, httpClient: client}
			reopenFlow := func() *UpstreamOAuthFlow {
				flow := NewUpstreamOAuthFlow(backend, "https://bridge.example")
				flow.client = client
				return flow
			}
			flow := reopenFlow()
			start := func() (string, error) {
				return flow.Start(ctx, owner.ID, browser, u.ID, u.AuthRevision)
			}
			if _, err := flow.Start(ctx, owner.ID, browser, u.ID, u.AuthRevision+1); err != core.ErrConflict || posts.Load() != 0 {
				t.Fatal("wrong revision reached registration", err)
			}
			if scenario == "ready-refresh" || scenario == "stale" {
				started := make(chan error, 1)
				go func() { _, err := start(); started <- err }()
				select {
				case <-entered:
				case early := <-started:
					t.Fatal("registration did not reach the fixture", early)
				}
				_, blocked := start()
				if scenario == "stale" {
					manual := u
					manual.Secret = "new-mode"
					_, err = db.SaveUpstreamIfCurrent(ctx, owner.ID, manual, u)
				}
				close(resume)
				finished := <-started
				if blocked != core.ErrConflict || err != nil || posts.Load() != 1 {
					t.Fatal("parallel start or edit did not serialize", blocked, err)
				}
				if scenario == "stale" {
					if finished != core.ErrUpstreamDCRBlocked {
						t.Fatal("stale 201 was applied", finished)
					}
					current, err := db.Upstream(ctx, owner.ID, u.ID)
					if err != nil {
						t.Fatal(err)
					}
					u, err = db.SaveUpstreamIfCurrent(ctx, owner.ID, u, current)
					if err != nil {
						t.Fatal(err)
					}
				} else if finished != nil {
					t.Fatal(finished)
				}
			}
			if scenario == "wrong-resource" {
				if _, err := start(); err != errOAuthCode || posts.Load() != 0 {
					t.Fatal("unbound metadata reached registration", err)
				}
				return
			}
			if scenario == "network-denied" {
				if _, err := start(); err != ErrNetworkPolicyDenied || posts.Load() != 0 {
					t.Fatal("proved network denial was not handled without POST", err)
				}
				denyRegistration.Store(false)
			}
			if slices.Contains([]string{"redirect", "unknown-rejection", "malformed-rejection", "stale"}, scenario) {
				for range 2 {
					if _, err := start(); err != core.ErrUpstreamDCRBlocked || posts.Load() != 1 || redirected.Load() != 0 {
						t.Fatal("unconfirmed registration retried or redirected", err)
					}
					flow = reopenFlow()
				}
				return
			}
			expectedPosts := int32(1)
			if scenario == "known-rejection" {
				if _, err := start(); err != ErrUpstreamDCRRedirect || posts.Load() != 1 {
					t.Fatal("known rejection not isolated", err)
				}
				expectedPosts = 2
			}
			if _, err := start(); err != nil {
				t.Fatal(err)
			}
			flow = reopenFlow()
			target, err := start()
			if err != nil || posts.Load() != expectedPosts {
				t.Fatal("reopening flow registered another client", err)
			}
			authorization, err := url.Parse(target)
			if err != nil {
				t.Fatal(err)
			}
			query := authorization.Query()
			if query.Get("client_id") != "fixture-dynamic" || query.Get("resource") != origin+"/mcp" ||
				query.Get("redirect_uri") != testOAuthRedirect || query.Get("code_challenge_method") != "S256" ||
				(knownScope && query.Get("scope") != "read") || (!knownScope && query.Has("scope")) {
				t.Fatal("invalid dynamic authorization plan")
			}
			challenge.Store(query.Get("code_challenge"))
			callback := url.Values{"code": {"fixture-code"}, "iss": {origin + "/tenant"}, "state": {query.Get("state")}}.Encode()
			_, err = flow.Complete(upstreamOAuthTestCallback(ctx, flow, callback), owner.ID, browser)
			if scenario == "widened" {
				if err != errOAuthCode || codes.Load() != 1 {
					t.Fatal("broader token was accepted", err)
				}
				return
			}
			if err != nil || codes.Load() != 1 {
				t.Fatal("dynamic code exchange failed", err)
			}
			current, err := db.Upstream(ctx, owner.ID, u.ID)
			if err != nil {
				t.Fatal(err)
			}
			updated, err := backend.upstreamWithFreshOAuth(ctx, owner.ID, current)
			if err != nil {
				t.Fatal(err)
			}
			stored, ok := readUpstreamOAuth(updated)
			if !ok || stored.Registration == "" || stored.TokenEndpoint != origin+"/token" {
				t.Fatal("dynamic token was not bound to a registration")
			}
			if scenario == "ready-refresh" {
				if refreshes.Load() != 1 || stored.AccessToken != "fixture.rotated" || stored.RefreshToken != "fixture.refresh-two" {
					t.Fatal("dynamic token was not rotated")
				}
			} else if scenario == "refresh-widened" {
				if refreshes.Load() != 1 || stored.AccessToken != "fixture.access" || stored.RefreshToken != "" {
					t.Fatal("refresh expanded the initial empty scope")
				}
			} else if refreshes.Load() != 0 || stored.RefreshToken != "" {
				t.Fatal("used refresh not granted in registration")
			}
		})
	}
}
