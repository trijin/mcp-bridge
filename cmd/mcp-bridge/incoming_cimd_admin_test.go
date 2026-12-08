package main

import (
	"bytes"
	"encoding/json"
	"html"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"mcp-bridge/internal/core"
	"mcp-bridge/internal/gateway"
)

func TestAppIncomingCIMDAdmin(t *testing.T) {
	for _, driver := range []string{"sqlite", "postgres"} {
		t.Run(driver, func(t *testing.T) { testAppIncomingCIMDAdmin(t, driver) })
	}
}

func testAppIncomingCIMDAdmin(t *testing.T, driver string) {
	ctx := t.Context()
	db := oauthAppDB(t, driver)
	owner, err := db.Register(ctx, "owner", oauthFixturePassword, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SetSettings(ctx, owner.ID, core.Settings{Registration: "admin-create", PrivateMode: "deny"}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.AdminCreate(ctx, owner.ID, "member", oauthFixturePassword); err != nil {
		t.Fatal(err)
	}
	link, err := db.SaveGrant(ctx, owner.ID, core.Grant{Kind: "link", Protected: true, Name: "Protected fixture", Policy: core.Policy{All: true}})
	if err != nil {
		t.Fatal(err)
	}

	const adminPath = "/admin/cimd"
	const discoveryPath = "/.well-known/oauth-authorization-server"
	const id = "https://publisher.fixture.domain.com/document"
	const callback = "https://publisher.fixture.domain.com/callback?test=1&check=2"
	const otherCallback = "https://publisher.fixture.domain.com/alternate"
	var fetches atomic.Int32
	var changed atomic.Bool
	metadata := &http.Client{Transport: incomingCIMDTransport(func(r *http.Request) (*http.Response, error) {
		fetches.Add(1)
		if r.URL.String() != id || r.Method != http.MethodGet {
			t.Error("unexpected outbound CIMD request")
			return &http.Response{StatusCode: http.StatusNotFound, Body: http.NoBody}, nil
		}
		name := "<Example>"
		if changed.Load() {
			name = "Updated name"
		}
		doc := map[string]any{
			"client_id": id, "client_name": name, "redirect_uris": []string{callback, otherCallback},
			"grant_types":                []string{"authorization_code", "refresh_token", "urn:ietf:params:oauth:grant-type:jwt-bearer"},
			"response_types":             []string{"code"},
			"token_endpoint_auth_method": "private_key_jwt", "token_endpoint_auth_methods_supported": []string{"none", "private_key_jwt"},
			"jwks_uri": "https://publisher.fixture.domain.com/jwks",
		}
		raw, err := json.Marshal(doc)
		if err != nil {
			return nil, err
		}
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{
			"Content-Type": {"application/json"}, "Cache-Control": {"max-age=300"},
		}, Body: io.NopCloser(bytes.NewReader(raw))}, nil
	})}

	app := httptest.NewUnstartedServer(nil)
	base := "https://" + app.Listener.Addr().String()
	cfg := config{PublicBaseURL: base}
	backend, err := newCoreBackendWithIncomingCIMD(cfg, db, nil)
	if err != nil {
		t.Fatal(err)
	}
	app.Config.Handler, err = newHTTPHandlerWithCIMD(base, backend, backend.Refresh, ctx, gateway.NewMCPHandler(backend, base), metadata)
	if err != nil {
		t.Fatal(err)
	}
	app.StartTLS()
	defer app.Close()

	public := oauthAppBrowser(t, app)
	public.request(http.MethodGet, discoveryPath, nil, http.StatusNotFound)
	public.request(http.MethodGet, adminPath, nil, http.StatusSeeOther)
	login := func(name string) *smokeBrowser {
		browser := oauthAppBrowser(t, app)
		browser.csrf = smokeField(t, browser.get("/login"), "csrf")
		browser.post("/login", url.Values{"login": {name}, "password": {oauthFixturePassword}})
		browser.csrf = smokeField(t, browser.get("/"), "csrf")
		return browser
	}
	admin, member := login("owner"), login("member")
	if !strings.Contains(admin.get("/admin"), `href="/admin/cimd"`) {
		t.Fatal("administration page lacks CIMD link")
	}
	if page := admin.get(adminPath); !strings.Contains(page, "Закреплений пока нет") {
		t.Fatal("initial list should be empty")
	}
	member.request(http.MethodGet, adminPath, nil, http.StatusForbidden)
	for _, action := range []string{"check", "approve", "recheck", "revoke"} {
		form := url.Values{"action": {action}, "client_id": {id}, "redirects": {callback}, "generation": {"fixture-generation"}}
		admin.request(http.MethodPost, adminPath, form, http.StatusForbidden)
		form.Set("csrf", member.csrf)
		member.request(http.MethodPost, adminPath, form, http.StatusForbidden)
	}
	if fetches.Load() != 0 {
		t.Fatal("unauthorized or CSRF-less POST fetched the document")
	}
	check := func() url.Values {
		t.Helper()
		form := url.Values{"csrf": {admin.csrf}, "action": {"check"}, "client_id": {id}, "redirects": {callback}}
		page, _ := admin.request(http.MethodPost, adminPath, form, http.StatusOK)
		if !strings.Contains(page, html.EscapeString(callback)) || !strings.Contains(page, "&lt;Example&gt;") ||
			strings.Contains(page, otherCallback) || strings.Contains(page, "<Example>") {
			t.Fatal("confirmation must show only the selected escaped client and callback")
		}
		return url.Values{"csrf": {admin.csrf}, "action": {"approve"}, "confirmation": {smokeField(t, page, "confirmation")}}
	}
	approve := check()
	public.request(http.MethodGet, discoveryPath, nil, http.StatusNotFound)
	tampered := url.Values{"csrf": {admin.csrf}, "action": {"approve"}, "confirmation": {"A" + approve.Get("confirmation")}}
	admin.request(http.MethodPost, adminPath, tampered, http.StatusConflict)
	changed.Store(true)
	admin.request(http.MethodPost, adminPath, approve, http.StatusConflict)
	changed.Store(false)
	admin.request(http.MethodPost, adminPath, approve, http.StatusSeeOther)

	var discovery struct {
		CIMD    bool     `json:"client_id_metadata_document_supported"`
		Methods []string `json:"token_endpoint_auth_methods_supported"`
	}
	if err := json.Unmarshal([]byte(public.get(discoveryPath)), &discovery); err != nil ||
		!discovery.CIMD || !slices.Equal(discovery.Methods, []string{"none"}) {
		t.Fatal("approval must activate public CIMD discovery on same router", err)
	}
	q := oauthAppAuthorizeParams(base + "/mcp/" + link.Secret)
	q.Set("client_id", id)
	q.Set("redirect_uri", callback)
	public.request(http.MethodGet, "/oauth/authorize?"+q.Encode(), nil, http.StatusOK)
	q.Set("redirect_uri", otherCallback)
	public.request(http.MethodGet, "/oauth/authorize?"+q.Encode(), nil, http.StatusBadRequest)

	page := admin.get(adminPath)
	if !strings.Contains(page, "Действует") || !strings.Contains(page, "<time") {
		t.Fatal("list must display active status and expiry")
	}
	generation := smokeField(t, page, "generation")
	action := url.Values{"csrf": {admin.csrf}, "action": {"recheck"}, "client_id": {id}, "generation": {generation}}
	admin.request(http.MethodPost, adminPath, action, http.StatusSeeOther)
	if smokeField(t, admin.get(adminPath), "generation") != generation {
		t.Fatal("recheck replaced the generation")
	}
	var inspected bytes.Buffer
	if err := runIncomingCIMDPinCommand(ctx, db, cfg, metadata, &inspected, "cimd-inspect", []string{id}); err != nil {
		t.Fatal(err)
	}
	var pin core.IncomingCIMDPin
	if err := json.Unmarshal(inspected.Bytes(), &pin); err != nil || pin.Generation != generation ||
		!pin.Refresh || !slices.Equal(pin.RedirectURIs, []string{callback}) {
		t.Fatal("CLI did not see the same approved client and exact callbacks", err)
	}
	oldPreview := check()
	if err := runIncomingCIMDPinCommand(ctx, db, cfg, metadata, io.Discard, "cimd-approve", []string{id, callback}); err != nil {
		t.Fatal(err)
	}
	before := fetches.Load()
	admin.request(http.MethodPost, adminPath, oldPreview, http.StatusConflict)
	admin.request(http.MethodPost, adminPath, action, http.StatusConflict)
	action.Set("action", "revoke")
	admin.request(http.MethodPost, adminPath, action, http.StatusConflict)
	if fetches.Load() != before {
		t.Fatal("stale forms must not fetch CIMD")
	}
	action.Set("generation", smokeField(t, admin.get(adminPath), "generation"))
	admin.request(http.MethodPost, adminPath, action, http.StatusSeeOther)
	public.request(http.MethodGet, discoveryPath, nil, http.StatusNotFound)
	if err := runIncomingCIMDPinCommand(ctx, db, cfg, metadata, io.Discard, "cimd-inspect", []string{id}); err == nil {
		t.Fatal("CLI still sees revoked pin")
	}
	before = fetches.Load()
	admin.request(http.MethodPost, adminPath, approve, http.StatusConflict)
	if fetches.Load() != before {
		t.Fatal("old confirmation restored a revoked pin")
	}
	admin.request(http.MethodPost, adminPath, check(), http.StatusSeeOther)
	public.get(discoveryPath)
}
