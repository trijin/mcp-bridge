package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"mcp-bridge/internal/core"
)

func TestAppIncomingDCR(t *testing.T) {
	for _, driver := range []string{"sqlite", "postgres"} {
		t.Run(driver, func(t *testing.T) {
			ctx := t.Context()
			db := oauthAppDB(t, driver)
			owner, err := db.Register(ctx, "owner", oauthFixturePassword, "")
			if err != nil {
				t.Fatal(err)
			}
			link, err := db.SaveGrant(ctx, owner.ID, core.Grant{Kind: "link", Protected: true, Name: "DCR fixture"})
			if err != nil {
				t.Fatal(err)
			}
			public, err := db.SaveGrant(ctx, owner.ID, core.Grant{Kind: "link", Name: "Public fixture"})
			if err != nil {
				t.Fatal(err)
			}
			app := httptest.NewUnstartedServer(nil)
			base, authority := "https://"+app.Listener.Addr().String(), app.Listener.Addr().String()
			backend, err := newCoreBackendWithIncomingCIMD(config{PublicBaseURL: base}, db, nil)
			if err != nil {
				t.Fatal(err)
			}
			if app.Config.Handler, err = newHTTPHandler(base, backend, backend.Refresh, ctx); err != nil {
				t.Fatal(err)
			}
			app.StartTLS()
			t.Cleanup(app.Close)
			browser := oauthAppBrowser(t, app)
			const registration = "/oauth/register"
			const discovery = "/.well-known/oauth-authorization-server"
			const protected = "/.well-known/oauth-protected-resource"
			const body = `{"client_name":"Synthetic client","redirect_uris":["` + oauthFixtureRedirect + `","http://[::1]:4891/cb"],"token_endpoint_auth_method":"none","grant_types":["refresh_token","authorization_code"],"scope":"offline_access mcp","jwks_uri":"https://unreachable.invalid/jwks","client_secret":"ignored-fixture"}`
			request := func(method, path, host, mime, body string, auth, chunked bool, status int) (http.Header, string) {
				t.Helper()
				req, err := http.NewRequestWithContext(ctx, method, base+path, strings.NewReader(body))
				if err != nil {
					t.Fatal(err)
				}
				req.Host = host
				req.Header.Set("X-Forwarded-Host", authority)
				req.Header.Set("X-Forwarded-Proto", "https")
				req.Header.Set("Forwarded", "host="+authority+";proto=https")
				if mime != "" {
					req.Header.Set("Content-Type", mime)
				}
				if auth {
					req.Header["Authorization"] = []string{""}
				}
				if chunked {
					req.ContentLength = -1
				}
				res, err := browser.client.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				defer res.Body.Close()
				data, err := io.ReadAll(res.Body)
				if err != nil || res.StatusCode != status {
					t.Fatalf("%s %s: got HTTP %d, want %d", method, path, res.StatusCode, status)
				}
				if strings.HasPrefix(path, registration) || method == http.MethodPost && status == http.StatusNotFound {
					if res.Header.Get("Cache-Control") != "no-store" || res.Header.Get("Pragma") != "no-cache" || res.Header.Get("Location") != "" || len(res.Cookies()) != 0 {
						t.Fatal("registration response was cacheable, redirected or set a cookie")
					}
				}
				return res.Header, string(data)
			}
			request(http.MethodPost, registration, authority, "application/json", body, false, false, http.StatusNotFound)
			browser.request(http.MethodGet, discovery, nil, http.StatusNotFound)
			if err := backend.IncomingOAuth.SetIncomingDCREnabled(ctx, true); err != nil {
				t.Fatal(err)
			}
			linkPath := "/mcp/" + link.Secret
			for _, resource := range []string{"/mcp", linkPath} {
				h, _ := request(http.MethodGet, resource, authority, "", "", false, false, http.StatusUnauthorized)
				if h.Get("WWW-Authenticate") != `Bearer resource_metadata="`+base+protected+resource+`"` {
					t.Fatal("DCR-only issuer with an empty registry did not challenge for its resource")
				}
				var metadata struct {
					Resource string   `json:"resource"`
					Issuers  []string `json:"authorization_servers"`
				}
				if err := json.Unmarshal([]byte(browser.get(protected+resource)), &metadata); err != nil ||
					metadata.Resource != base+resource || !slices.Equal(metadata.Issuers, []string{base}) {
					t.Fatal("DCR-only issuer advertised the wrong resource")
				}
			}
			browser.request(http.MethodGet, protected+"/mcp/"+public.Secret, nil, http.StatusNotFound)
			browser.request(http.MethodGet, "/oauth/token", nil, http.StatusMethodNotAllowed)
			var metadata struct {
				Issuer       string   `json:"issuer"`
				Registration string   `json:"registration_endpoint"`
				Grants       []string `json:"grant_types_supported"`
				Scopes       []string `json:"scopes_supported"`
				CIMD         bool     `json:"client_id_metadata_document_supported"`
			}
			if err := json.Unmarshal([]byte(browser.get(discovery)), &metadata); err != nil || metadata.Issuer != base ||
				metadata.Registration != base+registration || metadata.CIMD ||
				!slices.Equal(metadata.Grants, []string{"authorization_code", "refresh_token"}) ||
				!slices.Equal(metadata.Scopes, []string{"mcp", "offline_access"}) {
				t.Fatal("incorrect DCR-only server metadata")
			}
			for _, p := range []string{registration, discovery, protected + "/mcp"} {
				request(http.MethodGet, p, "wrong.invalid", "", "", false, false, http.StatusNotFound)
			}
			h, _ := request(http.MethodGet, "/mcp", "wrong.invalid", "", "", false, false, http.StatusUnauthorized)
			if h.Get("WWW-Authenticate") != "Bearer" {
				t.Fatal("DCR challenge leaked to mismatched Host")
			}
			h, _ = request(http.MethodGet, registration, authority, "", "", false, false, http.StatusMethodNotAllowed)
			if h.Get("Allow") != "POST" {
				t.Fatal("wrong allowed methods")
			}
			for _, p := range []string{registration + "?", registration + "?v=1", registration + "/", "/oauth//register",
				"/oauth/%72egister", "/some%2Fchild/../oauth/%72egister"} {
				request(http.MethodPost, p, authority, "application/json", body, false, false, http.StatusNotFound)
			}
			withoutPort, _, _ := strings.Cut(authority, ":")
			request(http.MethodPost, registration, withoutPort, "application/json", body, false, false, http.StatusNotFound)
			httpConfig := config{PublicBaseURL: "http://" + authority}
			httpBackend, err := newCoreBackendWithIncomingCIMD(httpConfig, db, nil)
			if err != nil {
				t.Fatal(err)
			}
			httpHandler, err := newHTTPHandler(httpConfig.PublicBaseURL, httpBackend, httpBackend.Refresh, ctx)
			if err != nil {
				t.Fatal(err)
			}
			for _, p := range []string{registration, discovery, protected + "/mcp"} {
				rec := httptest.NewRecorder()
				httpHandler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "http://"+authority+p, strings.NewReader(body)))
				if rec.Code != http.StatusNotFound {
					t.Fatal("HTTP public configuration exposed DCR")
				}
			}
			for _, tc := range []struct {
				mime, body, code string
				auth, chunked    bool
				status           int
			}{
				{"application/json", body, "invalid_request", true, false, 400},
				{"application/json; charset=utf-16", body, "invalid_request", false, false, 415},
				{"application/json", strings.Repeat("x", 32769), "invalid_request", false, false, 413},
				{"application/json", strings.Repeat("x", 32769), "invalid_request", false, true, 413},
				{"application/json", `{"client_name":1}`, "invalid_redirect_uri", false, false, 400},
				{"application/json", `{"software_statement":null}`, "invalid_software_statement", false, false, 400},
				{"application/json", "[{}]", "invalid_client_metadata", false, false, 400},
			} {
				h, data := request(http.MethodPost, registration, authority, tc.mime, tc.body, tc.auth, tc.chunked, tc.status)
				if h.Get("Content-Type") != "application/json" || data != `{"error":"`+tc.code+"\"}\n" {
					t.Fatal("registration failure returned unexpected JSON")
				}
			}
			since := time.Now().Unix()
			h, data := request(http.MethodPost, registration, authority, "application/json; charset=UTF-8", body, false, false, http.StatusCreated)
			var registered map[string]json.RawMessage
			if h.Get("Content-Type") != "application/json" || json.Unmarshal([]byte(data), &registered) != nil || len(registered) != 8 {
				t.Fatal("unexpected registration response shape")
			}
			var id string
			var issued int64
			if json.Unmarshal(registered["client_id"], &id) != nil || !core.IsIncomingDCRClientID(id) ||
				json.Unmarshal(registered["client_id_issued_at"], &issued) != nil || issued < since || issued > time.Now().Unix() {
				t.Fatal("registration returned an invalid ID or issuance time")
			}
			for key, want := range map[string]string{
				"client_name":                `"Synthetic client"`,
				"token_endpoint_auth_method": `"none"`, "grant_types": `["authorization_code","refresh_token"]`,
				"response_types": `["code"]`, "scope": `"mcp offline_access"`,
			} {
				var value any
				if err := json.Unmarshal(registered[key], &value); err != nil {
					t.Fatal("registration omitted metadata")
				}
				normalized, _ := json.Marshal(value)
				if string(normalized) != want {
					t.Fatalf("unexpected value of %s", key)
				}
			}
			var redirects []string
			if json.Unmarshal(registered["redirect_uris"], &redirects) != nil || !slices.Equal(redirects, []string{oauthFixtureRedirect, "http://[::1]:4891/cb"}) {
				t.Fatal("registration changed exact callback strings")
			}
			request(http.MethodGet, linkPath, authority, "", "", false, false, http.StatusUnauthorized)
			q := oauthAppAuthorizeParams(base + linkPath)
			q.Set("client_id", id)
			page := browser.get("/oauth/authorize?" + q.Encode())
			browser.csrf = smokeField(t, page, "csrf")
			location := browser.post("/login", url.Values{
				"login": {owner.Login}, "password": {oauthFixturePassword}, "oauth_continue": {smokeField(t, page, "oauth_continue")},
			})
			code := approveOAuthAppConsent(browser, linkPath, location, "")
			pair := oauthAppTokenRequest(browser, url.Values{
				"grant_type": {"authorization_code"}, "client_id": {id}, "redirect_uri": {oauthFixtureRedirect},
				"resource": {base + linkPath}, "code": {code}, "code_verifier": {oauthFixtureVerifier},
			}, "")
			session := oauthAppSession(t, app, linkPath, pair.AccessToken)
			if _, err := session.ListTools(ctx, nil); err != nil {
				t.Fatal("MCP refused the newly issued bearer")
			}
			if err := db.RevokeIncomingDCRClient(ctx, id); err != nil {
				t.Fatal(err)
			}
			if _, err := session.ListTools(ctx, nil); err == nil {
				t.Fatal("open MCP session retained a revoked DCR registration")
			}
			if err := backend.IncomingOAuth.SetIncomingDCREnabled(ctx, false); err != nil {
				t.Fatal(err)
			}
			request(http.MethodPost, registration, authority, "application/json", body, false, false, http.StatusNotFound)
			browser.request(http.MethodGet, discovery, nil, http.StatusNotFound)
		})
	}
}
