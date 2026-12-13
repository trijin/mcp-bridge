package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"mcp-bridge/internal/core"
	"mcp-bridge/internal/gateway"
)

const (
	autoAppClient       = "https://publisher.fixture-mcp.net/common"
	autoAppLinkedClient = "https://publisher.fixture-mcp.net/protected"
	autoAppContinue     = "/oauth/authorize/continue"
)

func TestAppIncomingOAuthAutomaticAfterManualPinExpiry(t *testing.T) {
	for _, driver := range []string{"sqlite", "postgres"} {
		t.Run(driver, func(t *testing.T) {
			ctx := t.Context()
			db, dsn := openOAuthAppDB(t, driver)
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			owner, err := db.Register(ctx, "owner", oauthFixturePassword, "")
			must(err)
			must(db.SetSettings(ctx, owner.ID, core.Settings{Registration: "admin-create", PrivateMode: "deny"}))
			_, err = db.AdminCreate(ctx, owner.ID, "peer", oauthFixturePassword)
			must(err)
			link, err := db.SaveGrant(ctx, owner.ID, core.Grant{Kind: "link", Protected: true, Name: "Protected fixture"})
			must(err)
			app := httptest.NewUnstartedServer(nil)
			base := "https://" + app.Listener.Addr().String()
			const id = "https://chatgpt.com/oauth/client.json"
			const callback = "https://chatgpt.com/connector_platform_oauth_redirect"
			var loads atomic.Int32
			client := gateway.NewIncomingCIMDHTTPClient()
			client.Transport = incomingCIMDTransport(func(r *http.Request) (*http.Response, error) {
				loads.Add(1)
				if r.Method != http.MethodGet || r.URL.String() != id {
					t.Error("unexpected CIMD fetch")
				}
				return &http.Response{StatusCode: http.StatusOK, Header: http.Header{
					"Content-Type": {"application/json"}, "Cache-Control": {"max-age=300"},
				}, Body: io.NopCloser(strings.NewReader(chatGPTShapeCIMDDocument(id, callback)))}, nil
			})
			backend, err := newCoreBackendWithIncomingCIMD(config{PublicBaseURL: base}, db, client)
			must(err)
			app.Config.Handler, err = newHTTPHandler(base, backend, backend.Refresh, ctx)
			must(err)
			app.StartTLS()
			t.Cleanup(app.Close)

			observed, err := db.ObserveIncomingCIMD(ctx, base, id)
			must(err)
			approved, err := db.ApproveIncomingCIMD(ctx, observed, core.IncomingCIMDPin{
				Origin: base, ClientID: id, RedirectURIs: []string{callback}, ClientName: "Pinned fixture",
				Refresh: true, ExpiresAt: time.Now().Add(time.Hour),
			})
			must(err)
			browser := oauthAppBrowser(t, app)
			browser.csrf = smokeField(t, browser.get("/login"), "csrf")
			browser.post("/login", url.Values{"login": {"owner"}, "password": {oauthFixturePassword}})
			resource := base + "/mcp/" + link.Secret
			params := oauthAppAuthorizeParams(resource)
			params.Set("client_id", id)
			params.Set("redirect_uri", callback)
			authorize := "/oauth/authorize?" + params.Encode()
			approve := func(consent string) oauthAppTokens {
				t.Helper()
				if !strings.HasPrefix(consent, "/oauth/consent/") {
					t.Fatal("consent page was not created")
				}
				csrf := smokeField(t, browser.get(consent), "csrf")
				page, _ := browser.request(http.MethodPost, consent, url.Values{"csrf": {csrf}, "decision": {"approve"}}, http.StatusOK)
				href := html.UnescapeString(smokeMatch(t, page, `href="(https://chatgpt[.]com/connector_platform_oauth_redirect\?[^"]+)"`))
				got, err := url.Parse(href)
				must(err)
				proof := got.Query()
				if proof.Get("state") != params.Get("state") || proof.Get("iss") != base || proof.Get("code") == "" {
					t.Fatal("callback lost the original state, issuer or code")
				}
				return expectAutoOAuthToken(t, app.Client(), base, url.Values{
					"grant_type": {"authorization_code"}, "client_id": {id}, "redirect_uri": {callback},
					"resource": {resource}, "code": {proof.Get("code")}, "code_verifier": {oauthFixtureVerifier},
				}, http.StatusOK, "")
			}
			_, consent := browser.request(http.MethodGet, authorize, nil, http.StatusSeeOther)
			manual := approve(consent)
			if _, _, err := backend.IncomingOAuth.ResolveAccess(ctx, link.Secret, manual.AccessToken); err != nil || loads.Load() != 0 {
				t.Fatal("active pin did not issue manual access locally", err)
			}

			// Retain the saved pin and generation, but start the HTTP regression
			// with its deadline already passed. This avoids wall-clock sleeps.
			sqlDriver := driver
			if driver == "postgres" {
				sqlDriver = "pgx"
			}
			catalog, err := sql.Open(sqlDriver, dsn)
			must(err)
			defer catalog.Close()
			var raw string
			must(catalog.QueryRowContext(ctx, "SELECT value FROM bridge_config WHERE id='incoming-cimd'").Scan(&raw))
			expired := time.Unix(1, 0).UTC()
			var row struct {
				Revision string                 `json:"revision"`
				Pins     []core.IncomingCIMDPin `json:"pins"`
			}
			must(json.Unmarshal([]byte(raw), &row))
			row.Pins[0].ExpiresAt = expired
			value, err := json.Marshal(row)
			must(err)
			_, err = catalog.ExecContext(ctx, "UPDATE bridge_config SET value=$1 WHERE id='incoming-cimd'", string(value))
			must(err)

			must(db.SetIncomingAutoCIMD(ctx, false))
			body, location := browser.request(http.MethodGet, authorize, nil, http.StatusBadRequest)
			if location != "" || !strings.Contains(body, "Проверьте заполнение полей.") {
				t.Fatal("manual mode did not reject the expired pin locally")
			}
			must(db.SetIncomingAutoCIMD(ctx, true))
			params.Set("scope", "files:read files:write notes:write notes:read vaults:read")
			params.Set("ui_locales", "ru-RU")
			authorize = "/oauth/authorize?" + params.Encode()
			peer := oauthAppBrowser(t, app)
			peer.csrf = smokeField(t, peer.get("/login"), "csrf")
			peer.post("/login", url.Values{"login": {"peer"}, "password": {oauthFixturePassword}})
			peer.request(http.MethodGet, authorize, nil, http.StatusForbidden)
			browser = oauthAppBrowser(t, app)
			login := browser.get(authorize)
			page, _ := browser.request(http.MethodPost, "/login", url.Values{
				"csrf": {smokeField(t, login, "csrf")}, "login": {"owner"}, "password": {oauthFixturePassword},
				"oauth_continue": {smokeField(t, login, "oauth_continue")},
			}, http.StatusOK)
			if strings.Contains(page, "files:read") {
				t.Fatal("requested scope appeared on the confirmation page")
			}
			continuation := smokeField(t, page, "oauth_continue")
			browser.request(http.MethodPost, autoAppContinue, url.Values{"oauth_continue": {continuation}}, http.StatusForbidden)
			if loads.Load() != 0 {
				t.Fatal("authorize GET or rejected POST fetched metadata")
			}
			_, consent = browser.request(http.MethodPost, autoAppContinue, url.Values{
				"csrf": {smokeField(t, page, "csrf")}, "oauth_continue": {continuation},
			}, http.StatusSeeOther)
			automatic := approve(consent)
			gotOwner, _, err := backend.IncomingOAuth.ResolveAccess(ctx, link.Secret, automatic.AccessToken)
			if err != nil || gotOwner != owner.ID || loads.Load() != 1 || automatic.Scope != "mcp offline_access" {
				t.Fatal("automatic flow did not yield owner-bound bearer after one metadata fetch", err)
			}
			if _, _, err := backend.IncomingOAuth.ResolveAccess(ctx, link.Secret, manual.AccessToken); !errors.Is(err, core.ErrDenied) {
				t.Fatal("automatic flow revived expired manual access", err)
			}
			expectAutoOAuthToken(t, app.Client(), base, url.Values{
				"grant_type": {"refresh_token"}, "client_id": {id}, "resource": {resource}, "refresh_token": {manual.RefreshToken},
			}, http.StatusBadRequest, "invalid_grant")
			observed, err = db.ObserveIncomingCIMD(ctx, base, id)
			must(err)
			if observed.Pin.Generation != approved.Generation || !observed.Pin.ExpiresAt.Equal(expired) {
				t.Fatal("automatic flow changed the expired manual pin")
			}

			// Simulate passing both deadlines without a wall-clock sleep. Leave
			// the refresh family, the profile generation and its holds intact.
			_, err = catalog.ExecContext(ctx, "UPDATE bridge_tickets SET expires=$1 WHERE kind='oauth-auto-cimd-access'", expired.Unix())
			must(err)
			must(catalog.QueryRowContext(ctx, "SELECT state FROM bridge_auto_cimd WHERE issuer=$1 AND client_id=$2", base, id).Scan(&raw))
			var state map[string]json.RawMessage
			must(json.Unmarshal([]byte(raw), &state))
			state["fresh_until"] = json.RawMessage("1")
			value, err = json.Marshal(state)
			must(err)
			_, err = catalog.ExecContext(ctx, "UPDATE bridge_auto_cimd SET state=$1 WHERE issuer=$2 AND client_id=$3", string(value), base, id)
			must(err)
			if _, _, err := backend.IncomingOAuth.ResolveAccess(ctx, link.Secret, automatic.AccessToken); !errors.Is(err, core.ErrDenied) {
				t.Fatal("expired access token still resolved", err)
			}
			refresh := url.Values{"grant_type": {"refresh_token"}, "client_id": {id}, "resource": {base + "/mcp"},
				"refresh_token": {automatic.RefreshToken}, "scope": {automatic.Scope}}
			expectAutoOAuthToken(t, app.Client(), base, refresh, http.StatusBadRequest, "invalid_grant")
			refresh.Set("resource", resource)
			refresh.Set("scope", "mcp files:write")
			expectAutoOAuthToken(t, app.Client(), base, refresh, http.StatusBadRequest, "invalid_scope")
			if loads.Load() != 1 {
				t.Fatal("invalid refresh reached the document loader")
			}
			refresh.Set("scope", "offline_access mcp")
			rotated := expectAutoOAuthToken(t, app.Client(), base, refresh, http.StatusOK, "")
			resolved, _, err := backend.IncomingOAuth.ResolveAccess(ctx, link.Secret, rotated.AccessToken)
			if err != nil || resolved != owner.ID || loads.Load() != 2 || rotated.Scope != automatic.Scope {
				t.Fatal("refresh after both deadlines did not rotate under the original policy", err)
			}
			refresh.Set("resource", base+"/mcp")
			expectAutoOAuthToken(t, app.Client(), base, refresh, http.StatusBadRequest, "invalid_grant")
			if _, _, err := backend.IncomingOAuth.ResolveAccess(ctx, link.Secret, rotated.AccessToken); err != nil {
				t.Fatal("replay for the wrong resource revoked the grant", err)
			}
			refresh.Set("resource", resource)
			expectAutoOAuthToken(t, app.Client(), base, refresh, http.StatusBadRequest, "invalid_grant")
			if _, _, err := backend.IncomingOAuth.ResolveAccess(ctx, link.Secret, rotated.AccessToken); !errors.Is(err, core.ErrDenied) {
				t.Fatal("verified refresh replay did not revoke the grant", err)
			}
		})
	}
}

func TestAppIncomingOAuthAutomaticCIMD(t *testing.T) {
	for _, driver := range []string{"sqlite", "postgres"} {
		t.Run(driver, func(t *testing.T) {
			ctx := t.Context()
			db := oauthAppDB(t, driver)
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			owner, err := db.Register(ctx, "owner", oauthFixturePassword, "")
			must(err)
			must(db.SetSettings(ctx, owner.ID, core.Settings{
				Registration: "admin-create", PrivateMode: "selected", AllowedCIDRs: []string{"127.0.0.1/32"},
			}))

			var loads, providerStatus atomic.Int32
			providerStatus.Store(http.StatusOK)
			client := gateway.NewIncomingCIMDHTTPClient()
			client.Transport = incomingCIMDTransport(func(r *http.Request) (*http.Response, error) {
				loads.Add(1)
				id := r.URL.String()
				if (id != autoAppClient && id != autoAppLinkedClient) || r.Method != http.MethodGet ||
					r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" || r.Header.Get("Accept") != "application/json" {
					t.Error("CIMD loaded an unexpected destination or forwarded credentials")
				}
				status := int(providerStatus.Load())
				header := http.Header{"Content-Type": {"application/json"}, "Cache-Control": {"max-age=300"}}
				if id == autoAppClient {
					// The received representation is already stale, even
					// though the declared max-age is five minutes.
					header.Set("Age", "300")
				}
				body := fmt.Sprintf(`{"client_id":%q,"client_name":"Synthetic CIMD client","redirect_uris":[%q],"token_endpoint_auth_method":"none","grant_types":["authorization_code","refresh_token"],"response_types":["code"]}`, id, oauthFixtureRedirect)
				return &http.Response{StatusCode: status, Header: header, Body: io.NopCloser(strings.NewReader(body))}, nil
			})
			app := httptest.NewUnstartedServer(nil)
			base := "https://" + app.Listener.Addr().String()
			backend, err := newCoreBackendWithIncomingCIMD(config{PublicBaseURL: base}, db, client)
			must(err)
			app.Config.Handler, err = newHTTPHandler(base, backend, backend.Refresh, ctx)
			must(err)
			app.StartTLS()
			t.Cleanup(app.Close)

			var calls atomic.Int32
			fixture := mcp.NewServer(&mcp.Implementation{Name: "fixture", Version: "1"}, nil)
			for _, name := range []string{"allowed", "denied"} {
				mcp.AddTool(fixture, &mcp.Tool{Name: name}, func(context.Context, *mcp.CallToolRequest, struct{}) (*mcp.CallToolResult, any, error) {
					calls.Add(1)
					return &mcp.CallToolResult{}, nil, nil
				})
			}
			upstream := httptest.NewServer(mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return fixture }, nil))
			t.Cleanup(upstream.Close)
			u, err := db.SaveUpstream(ctx, owner.ID, core.Upstream{Name: "Synthetic upstream", URL: upstream.URL, Transport: "streamable", Auth: "none"})
			must(err)
			must(backend.Refresh(ctx, owner.ID, u.ID))
			manual, err := db.SaveGrant(ctx, owner.ID, core.Grant{Name: "Manual", Kind: "token", Policy: core.Policy{All: true}})
			must(err)
			link, err := db.SaveGrant(ctx, owner.ID, core.Grant{Name: "Protected", Kind: "link", Protected: true,
				Policy: core.Policy{Upstreams: map[string]core.Selection{u.ID: {Tools: []string{"denied"}}}}})
			must(err)
			linkPath := "/mcp/" + link.Secret
			names := smokeCatalog(t, oauthAppSession(t, app, "/mcp", manual.Secret), 2)

			browser := oauthAppBrowser(t, app)
			browser.request(http.MethodGet, "/oauth/token", nil, http.StatusMethodNotAllowed)
			const metadataPath = "/.well-known/oauth-authorization-server"
			expectedMetadata := browser.get(metadataPath)
			if !strings.Contains(expectedMetadata, `"client_id_metadata_document_supported":true`) {
				t.Fatal("empty automatic mode failed to advertise CIMD")
			}
			published, err := newCoreBackend(config{PublicBaseURL: base}, db)
			must(err)
			publishedHandler, err := newHTTPHandler(base, published, published.Refresh, ctx)
			must(err)
			w := httptest.NewRecorder()
			publishedHandler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, base+metadataPath, nil))
			if w.Code != http.StatusOK || w.Body.String() != expectedMetadata {
				t.Fatal("published HTTPS constructor has different discovery")
			}
			plain, err := newCoreBackend(config{PublicBaseURL: "http://bridge.example"}, db)
			must(err)
			if plain.IncomingOAuth != nil {
				t.Fatal("HTTP enabled incoming OAuth")
			}
			plainHandler, err := newHTTPHandler("http://bridge.example", plain, plain.Refresh, ctx)
			must(err)
			w = httptest.NewRecorder()
			plainHandler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, metadataPath, nil))
			if w.Code != http.StatusNotFound {
				t.Fatal("HTTP published OAuth discovery")
			}
			publicLink, err := db.SaveGrant(ctx, owner.ID, core.Grant{Name: "Public", Kind: "link"})
			must(err)
			const resourceMetadata = "/.well-known/oauth-protected-resource"
			browser.request(http.MethodGet, resourceMetadata+"/mcp/"+publicLink.Secret, nil, http.StatusNotFound)
			metadata := map[string]string{metadataPath: expectedMetadata}
			for _, endpoint := range []string{"/mcp", linkPath} {
				path := resourceMetadata + endpoint
				got := browser.get(path)
				if !strings.Contains(got, `"resource":"`+base+endpoint+`"`) {
					t.Fatal("discovery advertised a different resource")
				}
				metadata[path] = got
			}
			for _, path := range []string{"/oauth//authorize/continue", "/oauth/./authorize/continue", "/oauth/authorize/continue/", "/oauth/authorize/%63ontinue"} {
				_, location := browser.request(http.MethodGet, path, nil, http.StatusNotFound)
				if location != "" {
					t.Fatal("an alias for the continuation redirected")
				}
			}
			code := autoOAuthAppConsent(browser, "/mcp", autoAppClient, "owner", &loads)
			form := url.Values{
				"grant_type": {"authorization_code"}, "client_id": {autoAppClient}, "redirect_uri": {oauthFixtureRedirect},
				"resource": {base + "/mcp"}, "code": {code}, "code_verifier": {oauthFixtureVerifier},
			}
			clientWithoutCookies := &http.Client{Transport: app.Client().Transport, Timeout: 10 * time.Second}
			for key, bad := range map[string]string{
				"client_id": autoAppLinkedClient, "redirect_uri": oauthFixtureRedirect + "&other=x", "resource": base + linkPath,
				"code": strings.Repeat("x", 43), "code_verifier": strings.Repeat("x", 43),
			} {
				wrong := maps.Clone(form)
				wrong.Set(key, bad)
				expectAutoOAuthToken(t, clientWithoutCookies, base, wrong, http.StatusBadRequest, "invalid_grant")
			}
			if loads.Load() != 2 {
				t.Fatal("discovery, GET, invalid CSRF or bad proof reached the loader")
			}
			providerStatus.Store(http.StatusServiceUnavailable)
			expectAutoOAuthToken(t, clientWithoutCookies, base, form, http.StatusServiceUnavailable, "temporarily_unavailable")
			providerStatus.Store(http.StatusOK)
			pair := retryAutoOAuthToken(t, clientWithoutCookies, base, form)
			if pair.ExpiresIn < 14*60 || loads.Load() != 4 {
				t.Fatal("code did not use independent token lifetime and recheck stale metadata")
			}
			checkOAuthAppTool(t, app, "/mcp", pair.AccessToken, names[0].Name, names[1].Name, &calls)
			if loads.Load() != 4 {
				t.Fatal("MCP access refreshed metadata")
			}
			refresh := url.Values{"grant_type": {"refresh_token"}, "client_id": {autoAppClient}, "resource": {base + "/mcp"}, "refresh_token": {pair.RefreshToken}}
			for key, bad := range map[string]string{
				"client_id": autoAppLinkedClient, "resource": base + linkPath, "refresh_token": strings.Repeat("x", 43),
			} {
				wrong := maps.Clone(refresh)
				wrong.Set(key, bad)
				expectAutoOAuthToken(t, clientWithoutCookies, base, wrong, http.StatusBadRequest, "invalid_grant")
			}
			for path, want := range metadata {
				if browser.get(path) != want {
					t.Fatal("discovery changed after cabinet login and OAuth issuance")
				}
				discover, err := http.NewRequestWithContext(ctx, http.MethodGet, base+path, nil)
				must(err)
				discover.Header.Set("Authorization", "Bearer "+pair.AccessToken)
				discovered, err := clientWithoutCookies.Do(discover)
				must(err)
				discoveredBody, err := io.ReadAll(discovered.Body)
				discovered.Body.Close()
				must(err)
				if discovered.StatusCode != http.StatusOK || string(discoveredBody) != want {
					t.Fatal("discovery depended on bearer credentials")
				}
			}
			if loads.Load() != 4 {
				t.Fatal("invalid refresh proof or discovery after OAuth issuance reached the loader")
			}
			providerStatus.Store(http.StatusTooManyRequests)
			expectAutoOAuthToken(t, clientWithoutCookies, base, refresh, http.StatusServiceUnavailable, "temporarily_unavailable")
			providerStatus.Store(http.StatusOK)
			rotated := retryAutoOAuthToken(t, clientWithoutCookies, base, refresh)
			_, originalGrant, err := backend.IncomingOAuth.ResolveAccess(ctx, "", pair.AccessToken)
			must(err)
			_, rotatedGrant, err := backend.IncomingOAuth.ResolveAccess(ctx, "", rotated.AccessToken)
			must(err)
			if originalGrant.ID != rotatedGrant.ID || loads.Load() != 6 {
				t.Fatal("refresh did not preserve the authorization across stale catalog rechecks")
			}
			rotatedSession := checkOAuthAppTool(t, app, "/mcp", rotated.AccessToken, names[0].Name, names[1].Name, &calls)

			linkCode := autoOAuthAppConsent(browser, linkPath, autoAppLinkedClient, "", &loads)
			form.Set("client_id", autoAppLinkedClient)
			form.Set("resource", base+linkPath)
			form.Set("code", linkCode)
			linkPair := expectAutoOAuthToken(t, clientWithoutCookies, base, form, http.StatusOK, "")
			checkOAuthAppTool(t, app, linkPath, linkPair.AccessToken, names[1].Name, names[0].Name, &calls)
			linkRefresh := url.Values{"grant_type": {"refresh_token"}, "client_id": {autoAppLinkedClient}, "resource": {base + linkPath}, "refresh_token": {linkPair.RefreshToken}}
			linkRefresh.Set("scope", linkPair.Scope)
			linkRotated := expectAutoOAuthToken(t, clientWithoutCookies, base, linkRefresh, http.StatusOK, "")
			checkOAuthAppTool(t, app, linkPath, linkRotated.AccessToken, names[1].Name, names[0].Name, &calls)
			if loads.Load() != 7 {
				t.Fatal("fresh protected client unnecessarily reloaded its metadata")
			}

			providerStatus.Store(http.StatusNotFound)
			refresh.Set("refresh_token", rotated.RefreshToken)
			expectAutoOAuthToken(t, clientWithoutCookies, base, refresh, http.StatusBadRequest, "invalid_client")
			expectAutoOAuthToken(t, clientWithoutCookies, base, refresh, http.StatusBadRequest, "invalid_grant")
			before := calls.Load()
			result, err := rotatedSession.CallTool(ctx, &mcp.CallToolParams{Name: names[0].Name})
			if (err == nil && !result.IsError) || calls.Load() != before || loads.Load() != 8 {
				t.Fatal("terminal client failure did not revoke the generation")
			}
			if browser.get(metadataPath) != expectedMetadata {
				t.Fatal("discovery changed after revocation")
			}
			pin, err := db.ObserveIncomingCIMD(ctx, base, autoAppClient)
			must(err)
			approved, err := db.ApproveIncomingCIMD(ctx, pin, core.IncomingCIMDPin{
				Origin: base, ClientID: autoAppClient, ClientName: "Manual fixture", RedirectURIs: []string{oauthFixtureRedirect},
				ExpiresAt: time.Now().Add(time.Hour),
			})
			must(err)
			admin := browser.get("/admin/cimd")
			if !strings.Contains(admin, `value="automatic" selected`) {
				t.Fatal("HTTPS did not select automatic mode")
			}
			mode := url.Values{"action": {"mode"}, "mode": {"manual"}}
			browser.request(http.MethodPost, "/admin/cimd", mode, http.StatusForbidden)
			mode.Set("csrf", smokeField(t, admin, "csrf"))
			browser.request(http.MethodPost, "/admin/cimd", mode, http.StatusSeeOther)
			if !strings.Contains(browser.get("/admin/cimd"), `value="manual" selected`) {
				t.Fatal("manual mode did not persist")
			}
			if _, _, err := backend.IncomingOAuth.ResolveAccess(ctx, link.Secret, linkPair.AccessToken); err == nil {
				t.Fatal("switch to manual left an automatic grant active")
			}
			restarted, err := newCoreBackend(config{PublicBaseURL: base}, db)
			must(err)
			if mode, err := restarted.IncomingOAuth.IncomingCIMDMode(ctx); err != nil || mode != "manual" {
				t.Fatal("initialization overrode the selected mode", err)
			}
			pin, err = db.ObserveIncomingCIMD(ctx, base, autoAppClient)
			must(err)
			if pin.Pin.Generation != approved.Generation || browser.get(metadataPath) != expectedMetadata || loads.Load() != 8 {
				t.Fatal("mode switch changed a pin, discovery or outbound request count")
			}
			mode.Set("mode", "automatic")
			browser.request(http.MethodPost, "/admin/cimd", mode, http.StatusSeeOther)
			if _, _, err := backend.IncomingOAuth.ResolveAccess(ctx, link.Secret, linkPair.AccessToken); err == nil {
				t.Fatal("returning to automatic revived an old grant")
			}
			if browser.get(metadataPath) != expectedMetadata || loads.Load() != 8 {
				t.Fatal("returning to automatic changed discovery or fetched a document")
			}
		})
	}
}

func autoOAuthAppConsent(b *smokeBrowser, resource, clientID, login string, loads *atomic.Int32) string {
	b.t.Helper()
	before := loads.Load()
	params := oauthAppAuthorizeParams(b.base + resource)
	params.Set("client_id", clientID)
	if resource != "/mcp" {
		params.Set("ui_locales", "ru-RU")
		params.Set("id_token_hint", "synthetic-ignored-hint")
	}
	page := b.get("/oauth/authorize?" + params.Encode())
	if login != "" {
		page, _ = b.request(http.MethodPost, "/login", url.Values{
			"csrf": {smokeField(b.t, page, "csrf")}, "login": {login}, "password": {oauthFixturePassword},
			"oauth_continue": {smokeField(b.t, page, "oauth_continue")},
		}, http.StatusOK)
	}
	if strings.Contains(page, "synthetic-ignored-hint") {
		b.t.Fatal("optional OAuth hint leaked into the browser page")
	}
	proof := smokeField(b.t, page, "oauth_continue")
	b.request(http.MethodPost, autoAppContinue, url.Values{"oauth_continue": {proof}}, http.StatusForbidden)
	if loads.Load() != before {
		b.t.Fatal("authorize GET, login or invalid CSRF loaded client metadata")
	}
	_, consent := b.request(http.MethodPost, autoAppContinue, url.Values{"csrf": {smokeField(b.t, page, "csrf")}, "oauth_continue": {proof}}, http.StatusSeeOther)
	return approveOAuthAppConsent(b, resource, consent, "")
}

func expectAutoOAuthToken(t *testing.T, client *http.Client, base string, form url.Values, want int, wantError string) oauthAppTokens {
	t.Helper()
	status, tokens, reason := requestAutoOAuthToken(t, client, base, form)
	if status != want || reason != wantError {
		t.Fatalf("token endpoint returned %d %q, want %d %q", status, reason, want, wantError)
	}
	return tokens
}

func requestAutoOAuthToken(t *testing.T, client *http.Client, base string, form url.Values) (int, oauthAppTokens, string) {
	t.Helper()
	res, err := client.PostForm(base+"/oauth/token", form)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.Header.Get("Cache-Control") != "no-store" || res.Header.Get("Pragma") != "no-cache" {
		t.Fatal("token response may be cached")
	}
	var body struct {
		oauthAppTokens
		Error string `json:"error"`
	}
	if err := json.NewDecoder(res.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	if res.StatusCode == http.StatusOK && (body.AccessToken == "" || body.RefreshToken == "" ||
		body.RefreshToken == form.Get("refresh_token") || body.TokenType != "Bearer" || body.ExpiresIn <= 0 || body.ExpiresIn > 900) {
		t.Fatal("token endpoint did not return a newly issued pair")
	}
	return res.StatusCode, body.oauthAppTokens, body.Error
}

func retryAutoOAuthToken(t *testing.T, client *http.Client, base string, form url.Values) oauthAppTokens {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		status, pair, reason := requestAutoOAuthToken(t, client, base, form)
		if status == http.StatusOK && reason == "" {
			return pair
		}
		if status != http.StatusServiceUnavailable || reason != "temporarily_unavailable" || time.Now().After(deadline) {
			t.Fatalf("token retry returned %d %q", status, reason)
		}
		time.Sleep(100 * time.Millisecond)
	}
}
