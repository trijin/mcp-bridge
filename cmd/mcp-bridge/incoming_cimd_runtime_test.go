package main

import (
	"encoding/json"
	"errors"
	"html"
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

func TestAppIncomingCIMDAccess(t *testing.T) {
	for _, driver := range []string{"sqlite", "postgres"} {
		t.Run(driver, func(t *testing.T) {
			testAppIncomingCIMDAccess(t, driver)
		})
	}
}

func testAppIncomingCIMDAccess(t *testing.T, driver string) {
	t.Helper()
	ctx := t.Context()
	db := oauthAppDB(t, driver)
	owner, err := db.Register(ctx, "owner", oauthFixturePassword, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SetSettings(ctx, owner.ID, core.Settings{Registration: "admin-create", PrivateMode: "deny"}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.AdminCreate(ctx, owner.ID, "other", oauthFixturePassword); err != nil {
		t.Fatal(err)
	}
	link, err := db.SaveGrant(ctx, owner.ID, core.Grant{Kind: "link", Protected: true, Name: "Protected fixture", Policy: core.Policy{All: true}})
	if err != nil {
		t.Fatal(err)
	}
	linkPath := "/mcp/" + link.Secret
	app := httptest.NewUnstartedServer(nil)
	base := "https://" + app.Listener.Addr().String()
	cfg := config{PublicBaseURL: base}
	backend, err := newCoreBackendWithIncomingCIMD(cfg, db, nil)
	if err != nil {
		t.Fatal(err)
	}
	app.Config.Handler, err = newHTTPHandler(base, backend, backend.Refresh, ctx)
	if err != nil {
		t.Fatal(err)
	}
	app.StartTLS()
	defer app.Close()
	browser := oauthAppBrowser(t, app)
	const asMetadata = "/.well-known/oauth-authorization-server"
	const id = "https://publisher.fixture.domain.com/client.json"
	approvedRefresh := false
	observe := func() core.IncomingCIMDObservation {
		t.Helper()
		result, err := db.ObserveIncomingCIMD(ctx, base, id)
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	approve := func() {
		t.Helper()
		_, err := db.ApproveIncomingCIMD(ctx, observe(), core.IncomingCIMDPin{
			Origin: base, ClientID: id, ClientName: "Pinned client", RedirectURIs: []string{oauthFixtureRedirect},
			Refresh: approvedRefresh, ExpiresAt: time.Now().Add(2 * time.Minute),
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	authorize := func(path, redirect string) string {
		q := oauthAppAuthorizeParams(base + path)
		q.Set("client_id", id)
		q.Set("redirect_uri", redirect)
		return "/oauth/authorize?" + q.Encode()
	}
	browser.request(http.MethodGet, asMetadata, nil, http.StatusNotFound)
	browser.request(http.MethodGet, authorize(linkPath, oauthFixtureRedirect), nil, http.StatusNotFound)
	approve()
	cfg.IncomingOAuthClients = []core.IncomingOAuthClient{{ID: id, Name: "Conflicting fixture", RedirectURIs: []string{oauthFixtureRedirect}}}
	if _, err := newCoreBackend(cfg, db); err == nil {
		t.Fatal("startup accepted an active static/CIMD ID collision")
	}
	cfg.IncomingOAuthClients = nil
	var meta struct {
		Issuer  string   `json:"issuer"`
		Grants  []string `json:"grant_types_supported"`
		Scopes  []string `json:"scopes_supported"`
		Methods []string `json:"token_endpoint_auth_methods_supported"`
		CIMD    bool     `json:"client_id_metadata_document_supported"`
	}
	if err := json.Unmarshal([]byte(browser.get(asMetadata)), &meta); err != nil ||
		meta.Issuer != base || !meta.CIMD || !slices.Equal(meta.Grants, []string{"authorization_code"}) || !slices.Equal(meta.Scopes, []string{"mcp"}) {
		t.Fatal("CIMD-only discovery did not advertise access-only support", err)
	}
	for _, path := range []string{"/mcp", linkPath} {
		var metadata struct{ Resource string }
		if err := json.Unmarshal([]byte(browser.get("/.well-known/oauth-protected-resource"+path)), &metadata); err != nil ||
			metadata.Resource != base+path {
			t.Fatal("wrong protected resource", err)
		}
	}
	_, location := browser.request(http.MethodGet, authorize(linkPath, "https://unapproved.fixture.domain.com/callback"), nil, http.StatusBadRequest)
	if location != "" {
		t.Fatal("unapproved callback received a redirect")
	}
	other := oauthAppBrowser(t, app)
	other.csrf = smokeField(t, other.get("/login"), "csrf")
	other.post("/login", url.Values{"login": {"other"}, "password": {oauthFixturePassword}})
	_, location = other.request(http.MethodGet, authorize(linkPath, oauthFixtureRedirect), nil, http.StatusSeeOther)
	oauthAppCallback(t, location, base, false)

	page := browser.get(authorize(linkPath, oauthFixtureRedirect))
	browser.csrf = smokeField(t, page, "csrf")
	continuation := smokeField(t, page, "oauth_continue")
	approve()
	form := url.Values{"login": {"owner"}, "password": {oauthFixturePassword}, "csrf": {browser.csrf}, "oauth_continue": {continuation}}
	_, location = browser.request(http.MethodPost, "/login", form, http.StatusBadRequest)
	if location != "" {
		t.Fatal("stale login continuation redirected")
	}
	begin := func() string {
		t.Helper()
		_, pending := browser.request(http.MethodGet, authorize(linkPath, oauthFixtureRedirect), nil, http.StatusSeeOther)
		if !strings.HasPrefix(pending, "/oauth/consent/") {
			t.Fatal("pending consent was not created")
		}
		return pending
	}
	pending := begin()
	approve()
	_, location = browser.request(http.MethodGet, pending, nil, http.StatusForbidden)
	if location != "" {
		t.Fatal("stale consent redirected")
	}
	code := func() string {
		t.Helper()
		pending := begin()
		page := browser.get(pending)
		if !strings.Contains(page, "publisher.fixture.domain.com") || strings.Contains(page, `name="allow"`) ||
			strings.Contains(page, "обновлять доступ до 30 дней") {
			t.Fatal("protected consent lost its publisher or inherited policy")
		}
		form := url.Values{"csrf": {smokeField(t, page, "csrf")}, "decision": {"approve"}}
		result, _ := browser.request(http.MethodPost, pending, form, http.StatusOK)
		href := smokeMatch(t, result, `href="(https://client[.]example/[^"]+)"`)
		return oauthAppCallback(t, html.UnescapeString(href), base, true)
	}
	exchange := func(code string) url.Values {
		return url.Values{
			"grant_type": {"authorization_code"}, "client_id": {id}, "redirect_uri": {oauthFixtureRedirect},
			"resource": {base + linkPath}, "code": {code}, "code_verifier": {oauthFixtureVerifier},
		}
	}
	stale := exchange(code())
	approve()
	oauthAppTokenRequest(browser, stale, "invalid_grant")
	current := exchange(code())
	tokenClient := &http.Client{Transport: browser.client.Transport, Timeout: 10 * time.Second}
	res, err := tokenClient.PostForm(base+"/oauth/token", current)
	if err != nil {
		t.Fatal("CIMD exchange failed")
	}
	defer res.Body.Close()
	var tokens oauthAppTokens
	if res.StatusCode != http.StatusOK || json.NewDecoder(res.Body).Decode(&tokens) != nil ||
		tokens.AccessToken == "" || tokens.TokenType != "Bearer" || tokens.RefreshToken != "" || tokens.Scope != "mcp" || tokens.ExpiresIn < 1 || tokens.ExpiresIn > 120 {
		t.Fatal("CIMD received wrong access-only credentials")
	}
	oauth := backend.IncomingOAuth
	if account, grant, err := oauth.ResolveAccess(ctx, link.Secret, tokens.AccessToken); err != nil || account != owner.ID || !grant.Policy.All {
		t.Fatal("bearer did not resolve current link policy", err)
	}
	restricted := link
	restricted.Policy = core.Policy{}
	if _, err := db.SaveGrantIfCurrent(ctx, owner.ID, restricted, link, nil); err != nil {
		t.Fatal(err)
	}
	if _, grant, err := oauth.ResolveAccess(ctx, link.Secret, tokens.AccessToken); err != nil || grant.Policy.All {
		t.Fatal("the same bearer did not see the narrowed policy", err)
	}
	if _, _, err := oauth.ResolveAccess(ctx, "", tokens.AccessToken); !errors.Is(err, core.ErrDenied) {
		t.Fatal("bearer crossed its resource boundary", err)
	}
	oauthAppTokenRequest(browser, current, "invalid_grant")
	if _, _, err := oauth.ResolveAccess(ctx, link.Secret, tokens.AccessToken); !errors.Is(err, core.ErrDenied) {
		t.Fatal("code replay did not revoke the bearer", err)
	}
	res2, err := tokenClient.PostForm(base+"/oauth/token", exchange(code()))
	if err != nil {
		t.Fatal(err)
	}
	defer res2.Body.Close()
	if res2.StatusCode != http.StatusOK || json.NewDecoder(res2.Body).Decode(&tokens) != nil || tokens.AccessToken == "" {
		t.Fatal("second access exchange failed")
	}
	if err := db.RevokeIncomingCIMD(ctx, observe()); err != nil {
		t.Fatal(err)
	}
	if _, _, err := oauth.ResolveAccess(ctx, link.Secret, tokens.AccessToken); !errors.Is(err, core.ErrDenied) {
		t.Fatal("revoked pin still authorized bearer", err)
	}
	browser.request(http.MethodGet, asMetadata, nil, http.StatusNotFound)
	document := chatGPTShapeCIMDDocument(id, oauthFixtureRedirect)
	requests := 0
	metadataClient := &http.Client{Transport: incomingCIMDTransport(func(r *http.Request) (*http.Response, error) {
		requests++
		if r.URL.String() != id || r.Method != http.MethodGet {
			t.Fatal("unexpected metadata request")
		}
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{
			"Content-Type": {"application/json"}, "Cache-Control": {"max-age=300"},
		}, Body: io.NopCloser(strings.NewReader(document))}, nil
	})}
	runPin := func(command string, args ...string) error {
		t.Helper()
		return runIncomingCIMDPinCommand(ctx, db, cfg, metadataClient, io.Discard, command, args)
	}
	if err := runPin("cimd-approve", id, oauthFixtureRedirect); err != nil {
		t.Fatal(err)
	}
	pinned := observe().Pin
	if err := runPin("cimd-recheck", id); err != nil {
		t.Fatal(err)
	}
	renewed := observe().Pin
	if requests != 2 || !renewed.Refresh || renewed.Generation != pinned.Generation ||
		!slices.Equal(renewed.RedirectURIs, []string{oauthFixtureRedirect}) || !renewed.ExpiresAt.After(pinned.ExpiresAt) ||
		time.Until(renewed.ExpiresAt) > 5*time.Minute {
		t.Fatal("unexpected renewed public pin")
	}
	if err := json.Unmarshal([]byte(browser.get(asMetadata)), &meta); err != nil ||
		!meta.CIMD || !slices.Equal(meta.Grants, []string{"authorization_code", "refresh_token"}) ||
		!slices.Equal(meta.Methods, []string{"none"}) {
		t.Fatal("unexpected advertised public profile", err)
	}
	pair := oauthAppTokenRequest(browser, exchange(code()), "")
	refresh := func(resource, token string) url.Values {
		return url.Values{"grant_type": {"refresh_token"}, "client_id": {id}, "resource": {base + resource}, "refresh_token": {token}}
	}
	oauthAppTokenRequest(browser, refresh("/mcp", pair.RefreshToken), "invalid_grant")
	next := oauthAppTokenRequest(browser, refresh(linkPath, pair.RefreshToken), "")
	if next.ExpiresIn > 300 || next.RefreshToken == pair.RefreshToken {
		t.Fatal("CIMD refresh did not rotate within the pin deadline")
	}
	oauthAppTokenRequest(browser, refresh(linkPath, pair.RefreshToken), "invalid_grant")
	for _, bearer := range []string{pair.AccessToken, next.AccessToken} {
		if _, _, err := oauth.ResolveAccess(ctx, link.Secret, bearer); !errors.Is(err, core.ErrDenied) {
			t.Fatal("confirmed refresh replay retained family access", err)
		}
	}
	pair = oauthAppTokenRequest(browser, exchange(code()), "")
	document = strings.Replace(document, `"none","private_key_jwt"`, `"private_key_jwt"`, 1)
	if err := runPin("cimd-recheck", id); err == nil || observe().Pin.Generation != "" {
		t.Fatal("removal of the public method did not revoke the pin", err)
	}
	browser.request(http.MethodGet, asMetadata, nil, http.StatusNotFound)
	if _, _, err := oauth.ResolveAccess(ctx, link.Secret, pair.AccessToken); !errors.Is(err, core.ErrDenied) {
		t.Fatal("revoked public pin still authorized bearer", err)
	}
	approvedRefresh = true
	approve()
	oauthAppTokenRequest(browser, refresh(linkPath, pair.RefreshToken), "invalid_grant")
	pair = oauthAppTokenRequest(browser, exchange(code()), "")
	approve()
	oauthAppTokenRequest(browser, refresh(linkPath, pair.RefreshToken), "invalid_grant")
	document = strings.Replace(chatGPTShapeCIMDDocument(id, oauthFixtureRedirect), `"refresh_token",`, "", 1)
	document = strings.Replace(document, "jwks.json", "jwks.json?format=fixture", 1)
	if err := runPin("cimd-recheck", id); err == nil || observe().Pin.Generation != "" {
		t.Fatal("an unsupported optional key URL hid the loss of refresh", err)
	}
}
