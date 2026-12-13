package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"html"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"mcp-bridge/internal/core"
)

const oauthFixtureRedirect = "https://client.example/callback?existing=a%2Fb"
const oauthFixtureVerifier = "fixture-verifier-with-at-least-43-characters"
const oauthFixturePassword = "fixture-password"

func TestAppIncomingOAuth(t *testing.T) {
	for _, driver := range []string{"sqlite", "postgres"} {
		t.Run(driver, func(t *testing.T) {
			db := oauthAppDB(t, driver)
			ctx := t.Context()
			owner, err := db.Register(ctx, "owner", oauthFixturePassword, "")
			if err != nil {
				t.Fatal(err)
			}
			if err := db.SetSettings(ctx, owner.ID, core.Settings{
				Registration: "admin-create", PrivateMode: "selected", AllowedCIDRs: []string{"127.0.0.1/32"},
			}); err != nil {
				t.Fatal(err)
			}
			if _, err := db.AdminCreate(ctx, owner.ID, "other", oauthFixturePassword); err != nil {
				t.Fatal(err)
			}

			app := httptest.NewUnstartedServer(nil)
			base := "https://" + app.Listener.Addr().String()
			clients, err := parseIncomingOAuthClients(`[{"id":"fixture","name":"Synthetic OAuth client","redirect_uris":["` + oauthFixtureRedirect + `"]}]`)
			if err != nil {
				t.Fatal(err)
			}
			cfg := config{PublicBaseURL: base, IncomingOAuthClients: clients}
			backend, err := newCoreBackend(cfg, db)
			if err != nil {
				t.Fatal(err)
			}
			handler, err := newHTTPHandler(base, backend, backend.Refresh, ctx)
			if err != nil {
				t.Fatal(err)
			}
			app.Config.Handler = handler
			app.StartTLS()
			t.Cleanup(app.Close)

			var calls atomic.Int32
			fixture := mcp.NewServer(&mcp.Implementation{Name: "oauth-fixture", Version: "1"}, nil)
			for _, name := range []string{"allowed", "denied"} {
				mcp.AddTool(fixture, &mcp.Tool{Name: name}, func(context.Context, *mcp.CallToolRequest, struct{}) (*mcp.CallToolResult, any, error) {
					calls.Add(1)
					return &mcp.CallToolResult{}, nil, nil
				})
			}
			upstream := httptest.NewServer(mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return fixture }, nil))
			t.Cleanup(upstream.Close)
			u, err := db.SaveUpstream(ctx, owner.ID, core.Upstream{Name: "Synthetic upstream", URL: upstream.URL, Transport: "streamable", Auth: "none"})
			if err != nil {
				t.Fatal(err)
			}
			if err := backend.Refresh(ctx, owner.ID, u.ID); err != nil {
				t.Fatal("fixture catalog did not load")
			}
			link, err := db.SaveGrant(ctx, owner.ID, core.Grant{Kind: "link", Protected: true, Name: "Protected fixture",
				Policy: core.Policy{Upstreams: map[string]core.Selection{u.ID: {Tools: []string{"denied"}}}}})
			if err != nil {
				t.Fatal(err)
			}
			manual, err := db.SaveGrant(ctx, owner.ID, core.Grant{Kind: "token", Name: "Manual fixture", Policy: core.Policy{All: true}})
			if err != nil {
				t.Fatal(err)
			}
			copySource, err := db.SaveGrant(ctx, owner.ID, core.Grant{Kind: "token", Name: "Copy source",
				Policy: core.Policy{Upstreams: map[string]core.Selection{u.ID: {Tools: []string{"allowed"}}}}})
			if err != nil {
				t.Fatal(err)
			}
			browser := oauthAppBrowser(t, app)
			browser.request(http.MethodGet, "/healthz", nil, http.StatusNoContent)
			browser.request(http.MethodGet, "/readyz", nil, http.StatusNoContent)
			linkPath := "/mcp/" + link.Secret
			for _, endpoint := range []string{"/mcp", linkPath} {
				req, _ := http.NewRequestWithContext(ctx, http.MethodGet, base+endpoint, nil)
				res, err := app.Client().Do(req)
				if err != nil {
					t.Fatal("MCP challenge request failed")
				}
				res.Body.Close()
				discovery := "/.well-known/oauth-protected-resource" + endpoint
				if res.StatusCode != http.StatusUnauthorized || res.Header.Get("WWW-Authenticate") != `Bearer resource_metadata="`+base+discovery+`"` {
					t.Fatal("MCP did not advertise its own resource metadata")
				}
				var data struct {
					Resource string   `json:"resource"`
					Issuers  []string `json:"authorization_servers"`
				}
				if err := json.Unmarshal([]byte(browser.get(discovery)), &data); err != nil ||
					data.Resource != base+endpoint || len(data.Issuers) != 1 || data.Issuers[0] != base {
					t.Fatal("resource metadata differs from the challenged resource")
				}
			}
			var discovery struct {
				Issuer                string   `json:"issuer"`
				AuthorizationEndpoint string   `json:"authorization_endpoint"`
				TokenEndpoint         string   `json:"token_endpoint"`
				GrantTypes            []string `json:"grant_types_supported"`
			}
			if err := json.Unmarshal([]byte(browser.get("/.well-known/oauth-authorization-server")), &discovery); err != nil ||
				discovery.Issuer != base || discovery.AuthorizationEndpoint != base+"/oauth/authorize" ||
				discovery.TokenEndpoint != base+"/oauth/token" ||
				!slices.Equal(discovery.GrantTypes, []string{"authorization_code", "refresh_token"}) {
				t.Fatal("unexpected authorization metadata")
			}
			browser.request(http.MethodGet, "/oauth/token", nil, http.StatusMethodNotAllowed)
			for _, alias := range []string{"/oauth//token", "/oauth/./token", "//oauth/token", "/oauth/token/", "/oauth/%74oken",
				"/fixture%2Fchild/../oauth/token", "/fixture%2Fchild/../oauth/%74oken", "/fixture%2Fchild/../oauth/%2e/token",
				"/cabinet/../oauth/authorize", "/oauth/authorize/", "/oauth/con%73ent/fixture",
				"/.well-known//oauth-authorization-server", "/.well-known/oauth-authorization-server/",
				"/%2ewell-known/oauth-protected-resource/mcp", "/.well-known/oauth-protected-resource/./mcp"} {
				_, location := browser.request(http.MethodGet, alias, nil, http.StatusNotFound)
				if location != "" {
					t.Fatal("noncanonical OAuth path redirected")
				}
			}
			q := oauthAppAuthorizeParams(base + "/mcp")
			q.Set("redirect_uri", "https://unregistered.example/callback")
			_, location := browser.request(http.MethodGet, "/oauth/authorize?"+q.Encode(), nil, http.StatusBadRequest)
			if location != "" {
				t.Fatal("unregistered callback received a redirect")
			}
			common := oauthAppConsent(browser, "/mcp", "owner", copySource.ID)
			commonPair := oauthAppExchange(browser, "/mcp", common)
			commonToken := commonPair.AccessToken
			other := oauthAppBrowser(t, app)
			other.csrf = smokeField(t, other.get("/login"), "csrf")
			other.post("/login", url.Values{"login": {"other"}, "password": {oauthFixturePassword}})
			_, location = other.request(http.MethodGet, "/oauth/authorize?"+oauthAppAuthorizeParams(base+linkPath).Encode(), nil, http.StatusSeeOther)
			oauthAppCallback(t, location, base, false)
			linkCode := oauthAppConsent(browser, linkPath, "", "")
			linkPair := oauthAppExchange(browser, linkPath, linkCode)
			linkToken := linkPair.AccessToken

			all := oauthAppSession(t, app, "/mcp", manual.Secret)
			names := smokeCatalog(t, all, 2)
			commonSession := checkOAuthAppTool(t, app, "/mcp", commonToken, names[0].Name, names[1].Name, &calls)
			linkSession := checkOAuthAppTool(t, app, linkPath, linkToken, names[1].Name, names[0].Name, &calls)
			oauthAppRefresh(browser, linkPath, commonPair.RefreshToken, "invalid_grant")
			oauthAppRefresh(browser, "/mcp", linkPair.RefreshToken, "invalid_grant")
			commonRotated := oauthAppRefresh(browser, "/mcp", commonPair.RefreshToken, "")
			commonRotatedSession := checkOAuthAppTool(t, app, "/mcp", commonRotated.AccessToken, names[0].Name, names[1].Name, &calls)
			for _, pair := range [][2]string{{linkPath, commonToken}, {"/mcp", linkToken}} {
				req, _ := http.NewRequestWithContext(ctx, http.MethodGet, base+pair[0], nil)
				req.Header.Set("Authorization", "Bearer "+pair[1])
				res, err := app.Client().Do(req)
				if err != nil {
					t.Fatal("cross-resource request failed")
				}
				res.Body.Close()
				if res.StatusCode != http.StatusUnauthorized {
					t.Fatal("OAuth bearer crossed its resource boundary")
				}
			}

			disabled, err := newCoreBackendWithIncomingCIMD(config{PublicBaseURL: base}, db, nil)
			if err != nil {
				t.Fatal(err)
			}
			disabledHandler, err := newHTTPHandler(base, disabled, disabled.Refresh, ctx)
			if err != nil {
				t.Fatal(err)
			}
			for _, disablePath := range []string{"/oauth/authorize", "/oauth/consent/fixture", "/oauth/token", "/.well-known/oauth-authorization-server",
				"/.well-known/oauth-protected-resource/mcp", "/oauth/./token"} {
				rec := httptest.NewRecorder()
				disabledHandler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, disablePath, nil))
				if rec.Code != http.StatusNotFound {
					t.Fatal("OAuth route available with an empty catalog")
				}
			}
			rec := httptest.NewRecorder()
			disabledHandler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/mcp", nil))
			if rec.Code != http.StatusUnauthorized || rec.Header().Get("WWW-Authenticate") != "Bearer" {
				t.Fatal("manual-only MCP changed its Bearer challenge")
			}

			_, commonGrant, err := backend.IncomingOAuth.ResolveAccess(ctx, "", commonToken)
			if err != nil {
				t.Fatal(err)
			}
			_, linkGrant, err := backend.IncomingOAuth.ResolveAccess(ctx, link.Secret, linkToken)
			if err != nil {
				t.Fatal(err)
			}
			commonPage := "/access/" + commonGrant.ID + "/oauth"
			linkPage := "/access/" + linkGrant.ID + "/oauth"
			listing := browser.get("/access")
			otherListing := other.get("/access")
			browser.csrf = smokeField(t, listing, "csrf")
			other.csrf = smokeField(t, otherListing, "csrf")
			if !strings.Contains(listing, commonPage) || !strings.Contains(listing, linkPage) ||
				strings.Contains(otherListing, "Synthetic OAuth client") {
				t.Fatal("OAuth access list did not show only the owner's authorizations")
			}
			for _, path := range []string{commonPage, linkPage} {
				other.request(http.MethodGet, path, nil, http.StatusNotFound)
				other.request(http.MethodPost, path+"/revoke", url.Values{"csrf": {other.csrf}}, http.StatusNotFound)
				browser.request(http.MethodPost, path+"/revoke", nil, http.StatusForbidden)
				browser.request(http.MethodGet, path+"/revoke", nil, http.StatusMethodNotAllowed)
			}
			for _, g := range []core.Grant{manual, link} {
				path := "/access/" + g.ID + "/oauth"
				browser.request(http.MethodGet, path, nil, http.StatusNotFound)
				browser.request(http.MethodPost, path+"/revoke", url.Values{"csrf": {browser.csrf}}, http.StatusNotFound)
			}
			commonBody, linkBody := browser.get(commonPage), browser.get(linkPage)
			if !strings.Contains(commonBody, "<code>allowed</code>") || strings.Contains(commonBody, "<code>denied</code>") ||
				!strings.Contains(linkBody, "<code>denied</code>") || strings.Contains(linkBody, "<code>allowed</code>") {
				t.Fatal("common and link OAuth grants did not show their own effective policy")
			}
			for _, secret := range []string{commonToken, linkToken, commonPair.RefreshToken, linkPair.RefreshToken,
				commonRotated.AccessToken, commonRotated.RefreshToken, link.Secret, manual.Secret, common, linkCode, "fixture-state"} {
				if strings.Contains(listing+commonBody+linkBody, secret) {
					t.Fatal("OAuth cabinet disclosed credentials or authorization parameters")
				}
			}
			link.Policy.Upstreams[u.ID] = core.Selection{Tools: []string{"allowed"}, ResourcesAndPrompts: true}
			if _, err := db.SaveGrant(ctx, owner.ID, link); err != nil {
				t.Fatal(err)
			}
			if body := browser.get(linkPage); !strings.Contains(body, "<code>allowed</code>") || strings.Contains(body, "<code>denied</code>") ||
				!strings.Contains(body, "Разрешены ресурсы, шаблоны ресурсов и промпты.") {
				t.Fatal("link grant did not follow the current link policy")
			}
			linkRotated := oauthAppRefresh(browser, linkPath, linkPair.RefreshToken, "")
			linkRotatedSession := checkOAuthAppTool(t, app, linkPath, linkRotated.AccessToken, names[0].Name, names[1].Name, &calls)
			link.Disabled = true
			if _, err := db.SaveGrant(ctx, owner.ID, link); err != nil {
				t.Fatal(err)
			}
			if body := browser.get(linkPage); !strings.Contains(body, "Индивидуальная ссылка недоступна или отключена.") || strings.Contains(body, "<code>allowed</code>") {
				t.Fatal("disabled link was presented with current permissions")
			}
			link.Disabled = false
			if _, err := db.SaveGrant(ctx, owner.ID, link); err != nil {
				t.Fatal(err)
			}
			for _, path := range []string{commonPage, linkPage} {
				if location := browser.post(path+"/revoke", url.Values{}); location != "/access" {
					t.Fatal("successful revocation did not return to the access list")
				}
				browser.request(http.MethodGet, path, nil, http.StatusNotFound)
				browser.request(http.MethodPost, path+"/revoke", url.Values{"csrf": {browser.csrf}}, http.StatusNotFound)
			}
			if body := browser.get("/access"); strings.Contains(body, commonPage) || strings.Contains(body, linkPage) || !strings.Contains(body, "Protected fixture") {
				t.Fatal("revocation did not remove only the OAuth authorizations")
			}
			oauthAppRefresh(browser, "/mcp", commonRotated.RefreshToken, "invalid_grant")
			oauthAppRefresh(browser, linkPath, linkRotated.RefreshToken, "invalid_grant")
			before := calls.Load()
			for _, session := range []*mcp.ClientSession{commonSession, linkSession, commonRotatedSession, linkRotatedSession} {
				if result, err := session.CallTool(ctx, &mcp.CallToolParams{Name: names[0].Name}); (err == nil && !result.IsError) || calls.Load() != before {
					t.Fatal("revoked OAuth call passed through to the upstream")
				}
			}
			if result, err := all.CallTool(ctx, &mcp.CallToolParams{Name: names[0].Name}); err != nil || result.IsError || calls.Load() != before+1 {
				t.Fatal("revoked OAuth grant affected unrelated manual access")
			}

			replayCode := oauthAppConsent(browser, "/mcp", "", "")
			replayPair := oauthAppExchange(browser, "/mcp", replayCode)
			replayRotated := oauthAppRefresh(browser, "/mcp", replayPair.RefreshToken, "")
			replaySession := checkOAuthAppTool(t, app, "/mcp", replayRotated.AccessToken, names[0].Name, names[1].Name, &calls)
			oauthAppRefresh(browser, "/mcp", replayPair.RefreshToken, "invalid_grant")
			oauthAppRefresh(browser, "/mcp", replayRotated.RefreshToken, "invalid_grant")
			before = calls.Load()
			if result, err := replaySession.CallTool(ctx, &mcp.CallToolParams{Name: names[0].Name}); (err == nil && !result.IsError) || calls.Load() != before {
				t.Fatal("replayed refresh token did not revoke the rotated access token")
			}
		})
	}
}

func oauthAppDB(t *testing.T, driver string) *core.Core {
	t.Helper()
	db, _ := openOAuthAppDB(t, driver)
	return db
}

func openOAuthAppDB(t *testing.T, driver string) (*core.Core, string) {
	t.Helper()
	dsn := filepath.Join(t.TempDir(), "bridge.sqlite")
	if driver == "postgres" {
		raw := os.Getenv("TEST_POSTGRES_DSN")
		if raw == "" {
			t.Skip("TEST_POSTGRES_DSN unset")
		}
		base, err := url.Parse(raw)
		if err != nil || (base.Scheme != "postgres" && base.Scheme != "postgresql") {
			t.Fatal("invalid test database URL")
		}
		pg, err := sql.Open("pgx", raw)
		if err != nil {
			t.Fatal("could not open test database")
		}
		t.Cleanup(func() { pg.Close() })
		schema := "t007c3c_" + strings.ToLower(rand.Text())
		if _, err := pg.ExecContext(t.Context(), "CREATE SCHEMA "+schema); err != nil {
			t.Fatal("could not create isolated test schema")
		}
		t.Cleanup(func() {
			if _, err := pg.Exec("DROP SCHEMA " + schema + " CASCADE"); err != nil {
				t.Error("could not remove test schema")
			}
		})
		q := base.Query()
		q.Set("search_path", schema)
		base.RawQuery = q.Encode()
		dsn = base.String()
	}
	db, err := core.Open(t.Context(), core.Config{Driver: driver, DSN: dsn, Key: make([]byte, 32)})
	if err != nil {
		t.Fatal("could not initialize application database")
	}
	t.Cleanup(func() { db.Close() })
	return db, dsn
}

func oauthAppBrowser(t *testing.T, app *httptest.Server) *smokeBrowser {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	return &smokeBrowser{t: t, base: app.URL, client: &http.Client{
		Transport: app.Client().Transport, Jar: jar, Timeout: 10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

func oauthAppAuthorizeParams(resource string) url.Values {
	challenge := sha256.Sum256([]byte(oauthFixtureVerifier))
	return url.Values{
		"response_type": {"code"}, "client_id": {"fixture"}, "redirect_uri": {oauthFixtureRedirect},
		"resource": {resource}, "state": {"fixture-state"}, "code_challenge_method": {"S256"},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(challenge[:])},
	}
}

func oauthAppConsent(b *smokeBrowser, resourcePath, login, copyFrom string) string {
	b.t.Helper()
	authorize := "/oauth/authorize?" + oauthAppAuthorizeParams(b.base+resourcePath).Encode()
	var consent string
	if login == "" {
		_, consent = b.request(http.MethodGet, authorize, nil, http.StatusSeeOther)
	} else {
		page := b.get(authorize)
		b.csrf = smokeField(b.t, page, "csrf")
		consent = b.post("/login", url.Values{
			"login": {login}, "password": {oauthFixturePassword}, "oauth_continue": {smokeField(b.t, page, "oauth_continue")},
		})
	}
	return approveOAuthAppConsent(b, resourcePath, consent, copyFrom)
}

func approveOAuthAppConsent(b *smokeBrowser, resourcePath, consent, copyFrom string) string {
	b.t.Helper()
	if !strings.HasPrefix(consent, "/oauth/consent/") {
		b.t.Fatal("expected a pending consent")
	}
	page := b.get(consent)
	b.csrf = smokeField(b.t, page, "csrf")
	b.request(http.MethodPost, consent, url.Values{"decision": {"approve"}}, http.StatusForbidden)
	form := url.Values{"csrf": {b.csrf}, "decision": {"approve"}}
	if copyFrom != "" {
		form.Set("copy_from", copyFrom)
	} else if resourcePath == "/mcp" {
		form.Set("catalog_stamp", smokeField(b.t, page, "catalog_stamp"))
		form.Set("allow", "0:0")
	} else if strings.Contains(page, `name="allow"`) {
		b.t.Fatal("protected consent displayed independent permissions")
	}
	result, location := b.request(http.MethodPost, consent, form, http.StatusOK)
	if location != "" {
		b.t.Fatal("approval POST redirected instead of showing the callback link")
	}
	href := smokeMatch(b.t, result, `href="(https://client[.]example/[^"]+)"`)
	return oauthAppCallback(b.t, html.UnescapeString(href), b.base, true)
}

func oauthAppCallback(t *testing.T, href, issuer string, approved bool) string {
	t.Helper()
	callback, err := url.Parse(href)
	if err != nil || !strings.HasPrefix(href, oauthFixtureRedirect+"&") {
		t.Fatal("response changed the registered callback")
	}
	q := callback.Query()
	code := q.Get("code")
	if q.Get("state") != "fixture-state" || q.Get("iss") != issuer || approved && (code == "" || q.Has("error")) ||
		!approved && (code != "" || q.Get("error") != "access_denied") {
		t.Fatal("invalid authorization response")
	}
	return code
}

type oauthAppTokens struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int64  `json:"expires_in"`
	Scope        string `json:"scope"`
}

func oauthAppExchange(b *smokeBrowser, resourcePath, code string) oauthAppTokens {
	b.t.Helper()
	form := url.Values{
		"grant_type": {"authorization_code"}, "client_id": {"fixture"}, "redirect_uri": {oauthFixtureRedirect},
		"resource": {b.base + resourcePath}, "code": {code}, "code_verifier": {oauthFixtureVerifier},
	}
	return oauthAppTokenRequest(b, form, "")
}

func oauthAppRefresh(b *smokeBrowser, resourcePath, refreshToken, wantError string) oauthAppTokens {
	b.t.Helper()
	return oauthAppTokenRequest(b, url.Values{
		"grant_type": {"refresh_token"}, "client_id": {"fixture"},
		"resource": {b.base + resourcePath}, "refresh_token": {refreshToken},
	}, wantError)
}

func oauthAppTokenRequest(b *smokeBrowser, form url.Values, wantError string) oauthAppTokens {
	b.t.Helper()
	// The client uses its own HTTP transport without cabinet cookies, Origin or CSRF.
	client := &http.Client{Transport: b.client.Transport, Timeout: 10 * time.Second}
	res, err := client.PostForm(b.base+"/oauth/token", form)
	if err != nil {
		b.t.Fatal("token exchange request failed")
	}
	defer res.Body.Close()
	if res.Header.Get("Cache-Control") != "no-store" || res.Header.Get("Pragma") != "no-cache" {
		b.t.Fatal("OAuth token response can be cached")
	}
	if wantError != "" {
		var payload struct{ Error string }
		if res.StatusCode != http.StatusBadRequest || json.NewDecoder(res.Body).Decode(&payload) != nil || payload.Error != wantError {
			b.t.Fatalf("expected token request to fail with %s, got status %d", wantError, res.StatusCode)
		}
		return oauthAppTokens{}
	}
	var token oauthAppTokens
	if res.StatusCode != http.StatusOK || json.NewDecoder(res.Body).Decode(&token) != nil ||
		token.AccessToken == "" || token.RefreshToken == "" || token.RefreshToken == form.Get("refresh_token") ||
		token.TokenType != "Bearer" || token.ExpiresIn <= 0 || token.ExpiresIn > 15*60 {
		b.t.Fatalf("expected a new Bearer token pair, got status %d", res.StatusCode)
	}
	return token
}

type oauthAppTransport struct {
	base  http.RoundTripper
	token string
}

func (a oauthAppTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	req := r.Clone(r.Context())
	req.Header.Set("Authorization", "Bearer "+a.token)
	return a.base.RoundTrip(req)
}

func oauthAppSession(t *testing.T, app *httptest.Server, path, token string) *mcp.ClientSession {
	t.Helper()
	client := mcp.NewClient(&mcp.Implementation{Name: "oauth-app-test", Version: "1"}, &mcp.ClientOptions{Logger: slog.New(slog.DiscardHandler)})
	session, err := client.Connect(t.Context(), &mcp.StreamableClientTransport{
		Endpoint: app.URL + path, DisableStandaloneSSE: true, MaxRetries: -1,
		HTTPClient: &http.Client{Transport: oauthAppTransport{base: app.Client().Transport, token: token}, Timeout: 10 * time.Second},
	}, &mcp.ClientSessionOptions{ProtocolVersion: "2025-11-25"})
	if err != nil {
		t.Fatal("Bearer could not open MCP session")
	}
	t.Cleanup(func() { session.Close() })
	return session
}

func checkOAuthAppTool(t *testing.T, app *httptest.Server, path, token, allowed, denied string, calls *atomic.Int32) *mcp.ClientSession {
	t.Helper()
	session := oauthAppSession(t, app, path, token)
	if tools := smokeCatalog(t, session, 1); tools[0].Name != allowed {
		t.Fatal("OAuth listed a tool outside the granted policy")
	}
	before := calls.Load()
	if result, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: denied}); (err == nil && !result.IsError) || calls.Load() != before {
		t.Fatal("denied OAuth tool reached the upstream")
	}
	if result, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: allowed}); err != nil || result.IsError || calls.Load() != before+1 {
		t.Fatal("allowed OAuth tool did not reach the upstream")
	}
	return session
}
