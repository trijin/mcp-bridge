package gateway

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"mcp-bridge/internal/core"
)

func TestOAuthDCRBasicRegistrationFields(t *testing.T) {
	now := time.Unix(1234567890, 0)
	registration := core.UpstreamDCRRegistration{
		Method: oauthClientBasic, Binding: core.UpstreamDCRBinding{RedirectURI: testOAuthRedirect}, Refresh: true,
	}
	prefix := fmt.Sprintf(`{"client_id":"fixture-id","redirect_uris":[%q]`, testOAuthRedirect)
	method := `,"token_endpoint_auth_method":"client_secret_basic"`
	secret := `,"client_secret":"fixture-secret"`
	expiry := `,"client_secret_expires_at":0`
	for _, item := range []struct {
		name, fields string
		accept       bool
	}{
		{"non-expiring", method + secret + expiry, true},
		{"future", method + secret + `,"client_secret_expires_at":1234567891`, true},
		{"missing-method", secret + expiry, false},
		{"public-substitution", `,"token_endpoint_auth_method":"none"` + secret + expiry, false},
		{"post-substitution", `,"token_endpoint_auth_method":"client_secret_post"` + secret + expiry, false},
		{"missing-secret", method + expiry, false},
		{"empty-secret", method + `,"client_secret":""` + expiry, false},
		{"id-as-secret", method + `,"client_secret":"fixture-id"` + expiry, false},
		{"null-secret", method + `,"client_secret":null` + expiry, false},
		{"unicode-secret", method + `,"client_secret":"\u00e9"` + expiry, false},
		{"unpaired-surrogate", method + `,"client_secret":"\ud800"` + expiry, false},
		{"control-secret", method + `,"client_secret":"fixture\nsecret"` + expiry, false},
		{"oversized-secret", method + `,"client_secret":"` + strings.Repeat("x", oauthDCRSecretLimit+1) + `"` + expiry, false},
		{"missing-expiry", method + secret, false},
		{"null-expiry", method + secret + `,"client_secret_expires_at":null`, false},
		{"string-expiry", method + secret + `,"client_secret_expires_at":"0"`, false},
		{"fractional-expiry", method + secret + `,"client_secret_expires_at":1234567891.5`, false},
		{"negative-expiry", method + secret + `,"client_secret_expires_at":-1`, false},
		{"expired", method + secret + `,"client_secret_expires_at":1234567890`, false},
		{"unrepresentable-expiry", method + secret + `,"client_secret_expires_at":253402300800`, false},
		{"duplicate-expiry", method + secret + expiry + expiry, false},
		{"duplicate-secret-case", method + secret + `,"Client_Secret":"duplicate"` + expiry, false},
	} {
		t.Run(item.name, func(t *testing.T) {
			resp := httptest.NewRecorder()
			resp.Header().Set("Content-Type", "application/json")
			fmt.Fprint(resp, prefix+item.fields+"}")
			fields, err := readOAuthMetadata(resp.Result())
			var credentials core.UpstreamDCRCredentials
			if err == nil {
				credentials, err = readOAuthRegistration(fields, registration, now)
			}
			if (err == nil) != item.accept || (item.accept && credentials.ClientSecret != "fixture-secret") ||
				(!item.accept && credentials != (core.UpstreamDCRCredentials{})) {
				t.Fatal("unexpected DCR metadata decision")
			}
		})
	}
}

func TestUpstreamOAuthDCRConfidentialFlow(t *testing.T) {
	for _, scenario := range []struct {
		name, method, returnedMethod                 string
		omitMethods, expireCode, redirect, denyToken bool
	}{
		{name: "basic-refresh-and-expiry", method: oauthClientBasic, omitMethods: true},
		{name: "basic-expiry-before-callback", method: oauthClientBasic, omitMethods: true, expireCode: true},
		{name: "basic-token-redirect", method: oauthClientBasic, omitMethods: true, redirect: true},
		{name: "post-refresh-and-expiry", method: oauthClientPost},
		{name: "post-token-redirect", method: oauthClientPost, redirect: true},
		{name: "post-token-network-denied", method: oauthClientPost, denyToken: true},
		{name: "post-without-advertisement", method: oauthClientPost, omitMethods: true},
		{name: "post-with-basic-response", method: oauthClientPost, returnedMethod: oauthClientBasic},
		{name: "post-with-none-response", method: oauthClientPost, returnedMethod: oauthClientPublic},
		{name: "post-without-response-method", method: oauthClientPost, returnedMethod: "omitted"},
	} {
		t.Run(scenario.name, func(t *testing.T) {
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

			const clientID, clientSecret = "fixture:id+%", "fixture:confidential+ /%="
			var origin string
			var expiry atomic.Int64
			var registrations, codes, refreshes, unexpected atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/token" && (r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "") {
					t.Error("a credential reached a non-token endpoint")
				}
				w.Header().Set("Content-Type", "application/json")
				switch r.URL.Path {
				case "/mcp":
					w.Header().Set("WWW-Authenticate", `Bearer resource_metadata="`+origin+`/resource", scope="read"`)
					w.WriteHeader(401)
				case "/resource":
					fmt.Fprintf(w, `{"resource":%q,"authorization_servers":[%q]}`, origin+"/mcp", origin)
				case oauthServerWellKnown:
					methods := ""
					if !scenario.omitMethods {
						methods = fmt.Sprintf(`,"token_endpoint_auth_methods_supported":[%q]`, scenario.method)
					}
					fmt.Fprintf(w, `{"issuer":%q,"authorization_endpoint":%q,"token_endpoint":%q,"registration_endpoint":%q,"grant_types_supported":["authorization_code","refresh_token"],"code_challenge_methods_supported":["S256"],"response_types_supported":["code"],"authorization_response_iss_parameter_supported":true%s}`,
						origin, origin+"/authorize", origin+"/token", origin+"/register", methods)
				case "/register":
					registrations.Add(1)
					var form map[string]json.RawMessage
					if err := json.NewDecoder(r.Body).Decode(&form); err != nil || r.Method != http.MethodPost ||
						string(form["token_endpoint_auth_method"]) != fmt.Sprintf("%q", scenario.method) || form["client_secret"] != nil || form["client_id"] != nil {
						t.Error("registration did not use a fresh request for the chosen method")
					}
					expiry.Store(time.Now().Add(4 * time.Second).Unix())
					w.WriteHeader(201)
					methodField := fmt.Sprintf(`,"token_endpoint_auth_method":%q`, scenario.method)
					switch scenario.returnedMethod {
					case "omitted":
						methodField = ""
					case oauthClientBasic, oauthClientPublic:
						methodField = fmt.Sprintf(`,"token_endpoint_auth_method":%q`, scenario.returnedMethod)
					}
					fmt.Fprintf(w, `{"client_id":%q,"client_secret":%q,"client_secret_expires_at":%d,"redirect_uris":[%q],"grant_types":["authorization_code","refresh_token"]%s}`, clientID, clientSecret, expiry.Load(), testOAuthRedirect, methodField)
				case "/token":
					if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" ||
						r.URL.RawQuery != "" || r.ParseForm() != nil ||
						r.PostForm.Get("resource") != origin+"/mcp" {
						t.Error("incorrect token request or resource binding")
					}
					if scenario.method == oauthClientPost {
						if r.Header.Get("Authorization") != "" || r.PostForm.Get("client_id") != clientID ||
							r.PostForm.Get("client_secret") != clientSecret {
							t.Error("expected confidential credentials only in the form body")
						}
					} else {
						id, secret, basic := r.BasicAuth()
						if !basic || id != url.QueryEscape(clientID) || secret != url.QueryEscape(clientSecret) ||
							r.PostForm.Has("client_id") || r.PostForm.Has("client_secret") {
							t.Error("expected Basic credentials in Authorization")
						}
					}
					switch r.PostForm.Get("grant_type") {
					case "authorization_code":
						codes.Add(1)
						if scenario.redirect {
							http.Redirect(w, r, "/unexpected", http.StatusTemporaryRedirect)
							return
						}
						fmt.Fprint(w, `{"access_token":"fixture.access","refresh_token":"fixture.refresh","token_type":"Bearer","expires_in":1,"scope":"read"}`)
					case "refresh_token":
						refreshes.Add(1)
						fmt.Fprint(w, `{"access_token":"fixture.rotated","refresh_token":"fixture.refresh-two","token_type":"Bearer","expires_in":6,"scope":"read"}`)
					default:
						t.Error("unexpected token grant")
					}
				default:
					unexpected.Add(1)
					http.NotFound(w, r)
				}
			}))
			t.Cleanup(server.Close)
			origin = server.URL
			config, err := EncodeUpstreamOAuthDCRConfig(origin+"/mcp", origin, scenario.method)
			if err != nil || strings.Contains(config, clientSecret) {
				t.Fatal("confidential choice should save without a client secret")
			}
			selected, err := db.SaveUpstream(ctx, owner.ID, core.Upstream{Name: "Confidential DCR", URL: origin + "/mcp", Auth: "oauth", Transport: "auto", Secret: config})
			if err != nil {
				t.Fatal(err)
			}
			client := func() *http.Client { return testOAuthCodeHTTPClient(server, true) }
			backend := CoreBackend{DB: db, httpClient: client}
			flow := NewUpstreamOAuthFlow(backend, "https://bridge.example")
			flow.client = client
			start := func() (string, error) { return flow.Start(ctx, owner.ID, browser, selected.ID, selected.AuthRevision) }
			_, err = start()
			if scenario.method == oauthClientPost && scenario.omitMethods {
				if err != errOAuthCode || registrations.Load() != 0 {
					t.Fatal("unadvertised method reached registration", err)
				}
				return
			}
			if scenario.returnedMethod != "" {
				if err != core.ErrUpstreamDCRBlocked || registrations.Load() != 1 {
					t.Fatal("missing or different method in response did not block the attempt", err)
				}
				if _, err := start(); err != core.ErrUpstreamDCRBlocked || registrations.Load() != 1 || codes.Load() != 0 {
					t.Fatal("unusable registration was repeated or used at the token endpoint", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			target, err := start()
			if err != nil || registrations.Load() != 1 || strings.Contains(target, clientSecret) || strings.Contains(target, url.QueryEscape(clientSecret)) {
				t.Fatal("registration reuse or secret isolation failed", err)
			}
			auth, err := url.Parse(target)
			if err != nil || auth.Query().Get("client_id") != clientID || auth.Query().Has("client_secret") {
				t.Fatal("invalid authorization URI")
			}
			callback := url.Values{"code": {"fixture-code"}, "iss": {origin}, "state": {auth.Query().Get("state")}}.Encode()
			waitForExpiry := func() {
				timer := time.NewTimer(time.Until(time.Unix(expiry.Load(), 0)))
				defer timer.Stop()
				select {
				case <-timer.C:
				case <-ctx.Done():
					t.Fatal("expiry wait canceled")
				}
			}
			if scenario.expireCode {
				waitForExpiry()
				if _, err := flow.Complete(upstreamOAuthTestCallback(ctx, flow, callback), owner.ID, browser); err != ErrUpstreamDCRExpired || codes.Load() != 0 {
					t.Fatal("expired callback reached POST", err)
				}
				if _, err := start(); err != ErrUpstreamDCRExpired || registrations.Load() != 1 {
					t.Fatal("expired registration was replaced", err)
				}
				return
			}
			if scenario.denyToken {
				flow.client = func() *http.Client { return testOAuthCodeHTTPClient(server, false) }
				if _, err := flow.Complete(upstreamOAuthTestCallback(ctx, flow, callback), owner.ID, browser); err != errOAuthCode || codes.Load() != 0 {
					t.Fatal("token POST bypassed the current network policy", err)
				}
				return
			}
			_, err = flow.Complete(upstreamOAuthTestCallback(ctx, flow, callback), owner.ID, browser)
			if scenario.redirect {
				if err != errOAuthCode || codes.Load() != 1 || unexpected.Load() != 0 {
					t.Fatal("token POST followed a redirect or exposed an error", err)
				}
				return
			}
			if err != nil || codes.Load() != 1 {
				t.Fatal("code exchange failed", err)
			}
			selected, err = db.Upstream(ctx, owner.ID, selected.ID)
			if err != nil {
				t.Fatal(err)
			}
			refreshed, err := backend.upstreamWithFreshOAuth(ctx, owner.ID, selected)
			if err != nil || refreshes.Load() != 1 || !UpstreamOAuthReady(refreshed) {
				t.Fatal("token refresh failed", err)
			}
			waitForExpiry()
			snapshot, ok := readUpstreamOAuth(refreshed)
			now := time.Now()
			if !ok || !now.Before(snapshot.ExpiresAt) || now.Add(oauthRefreshLead).Before(snapshot.ExpiresAt) || snapshot.RefreshToken == "" {
				t.Fatal("fixture access token is not in the refresh window")
			}
			stillValid, err := backend.upstreamWithFreshOAuth(ctx, owner.ID, refreshed)
			if err != nil || refreshes.Load() != 1 || !UpstreamOAuthReady(stillValid) ||
				upstream(stillValid).Headers["Authorization"] != "Bearer fixture.rotated" {
				t.Fatal("secret expiry disturbed an already issued access token", err)
			}
			if _, err := start(); err != ErrUpstreamDCRExpired || registrations.Load() != 1 {
				t.Fatal("expired authenticated client was replaced", err)
			}
		})
	}
}
