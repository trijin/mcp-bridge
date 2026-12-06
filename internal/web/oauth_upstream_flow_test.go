package web

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"mcp-bridge/internal/core"
	"mcp-bridge/internal/gateway"
)

func TestCabinetUpstreamOAuthCIMD(t *testing.T) {
	for _, driver := range []string{"sqlite", "postgres"} {
		t.Run(driver, func(t *testing.T) { testCabinetUpstreamOAuthCIMD(t, driver) })
	}
}

func testCabinetUpstreamOAuthCIMD(t *testing.T, driver string) {
	t.Helper()
	ctx := t.Context()
	db := cabinetDB(t, driver, "")
	owner, err := db.Register(ctx, "owner", cabinetPassword, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SetSettings(ctx, owner.ID, core.Settings{Registration: "open", PrivateMode: "deny"}); err != nil {
		t.Fatal(err)
	}
	other, err := db.Register(ctx, "other", cabinetPassword, "")
	if err != nil {
		t.Fatal(err)
	}
	base, err := url.Parse(cabinetOrigin)
	if err != nil {
		t.Fatal(err)
	}
	backend := gateway.CoreBackend{DB: db, OutboundCIMD: gateway.NewOutboundCIMD(base)}
	app, err := New(db, Config{PublicBaseURL: cabinetOrigin, UpstreamOAuth: gateway.NewUpstreamOAuthFlow(backend, cabinetOrigin)})
	if err != nil {
		t.Fatal(err)
	}
	var starts atomic.Int32
	app.upstreamOAuth = cabinetOAuthFixture{
		start: func(context.Context, string, string, string, uint64) (string, error) {
			starts.Add(1)
			return "", gateway.ErrUpstreamCIMDConfigChanged
		},
	}
	server := httptest.NewTLSServer(app)
	defer server.Close()
	browser := cabinetClient(t, server)
	csrf, _ := browser.login(owner.Login)
	otherBrowser := cabinetClient(t, server)
	otherBrowser.login(other.Login)
	const pathNew = "/upstreams/new"
	const issuer = "https://issuer.example/tenant"
	form := url.Values{
		"name": {"CIMD"}, "url": {"https://upstream.example/mcp"}, "transport": {"auto"},
		"auth": {"oauth-cimd"}, "oauth_issuer": {issuer},
	}
	browser.post(pathNew, form, http.StatusForbidden)
	form.Set("csrf", csrf)
	for _, field := range []string{"oauth_client_id", "oauth_method", "oauth_client_secret"} {
		form.Set(field, "client-fixture")
		browser.post(pathNew, form, http.StatusBadRequest)
		form.Del(field)
	}
	_, created := browser.request(http.MethodPost, pathNew, cabinetOrigin, form, http.StatusSeeOther)
	path := created.Header.Get("Location")
	page := browser.get(path, http.StatusOK)
	records, err := db.Upstreams(ctx, owner.ID)
	if err != nil || len(records) != 1 || !gateway.UpstreamOAuthCIMD(records[0]) ||
		gateway.UpstreamOAuthDCRMethod(records[0]) != "" || !strings.Contains(page, `value="oauth-cimd" selected`) ||
		strings.Contains(page, issuer) || strings.Contains(page, gateway.OutboundCIMDPath) || starts.Load() != 0 {
		t.Fatal("CIMD was not saved as an explicit mode, or OAuth settings escaped into the page", err)
	}
	saved := records[0]
	// Persist a grant using the same store contract as the completed flow.
	grant := strings.TrimSuffix(saved.Secret, "}") +
		`,"token_endpoint":"https://issuer.example/token","access_token":"synthetic.grant","refresh_token":"synthetic.refresh"}`
	if err := db.ReauthorizeUpstream(ctx, owner.ID, saved, grant); err != nil {
		t.Fatal(err)
	}
	page = browser.get(path, http.StatusOK)
	form.Set("revision", cabinetHiddenValue(t, page, "revision"))
	form.Del("url")
	form.Del("oauth_issuer")
	browser.post(path, form, http.StatusSeeOther)
	form.Set("oauth_issuer", issuer)
	browser.post(path, form, http.StatusSeeOther)
	after, err := db.Upstream(ctx, owner.ID, saved.ID)
	if err != nil || after.Secret != grant || after.AuthRevision != saved.AuthRevision+1 || !gateway.UpstreamOAuthReady(after) {
		t.Fatal("unchanged Cabinet save reset an existing grant", err)
	}
	form.Del("oauth_issuer")
	form.Set("auth", "oauth")
	browser.post(path, form, http.StatusBadRequest)
	start := url.Values{"revision": {cabinetHiddenValue(t, page, "revision")}}
	browser.post(path+"/oauth/start", start, http.StatusForbidden)
	start.Set("csrf", csrf)
	browser.request(http.MethodPost, path+"/oauth/start", "https://outside.example", start, http.StatusForbidden)
	if starts.Load() != 0 {
		t.Fatal("invalid CSRF reached the flow")
	}
	start.Set("csrf", csrf)
	body, _ := browser.request(http.MethodPost, path+"/oauth/start", cabinetOrigin, start, http.StatusBadRequest)
	if !strings.Contains(body, "Опубликованный идентификатор клиента CIMD изменился") || strings.Contains(body, issuer) {
		t.Fatal("Cabinet did not show a local recovery diagnostic")
	}
	otherBrowser.get(path, http.StatusNotFound)
	disabledApp, err := New(db, Config{PublicBaseURL: cabinetOrigin})
	if err != nil {
		t.Fatal(err)
	}
	disabled := httptest.NewTLSServer(disabledApp)
	defer disabled.Close()
	disabledBrowser := cabinetClient(t, disabled)
	disabledBrowser.login(owner.Login)
	disabledPage := disabledBrowser.get(path, http.StatusOK)
	if !strings.Contains(disabledPage, `action="`+path+`/refresh"`) || strings.Contains(disabledPage, `value="oauth-cimd"`) {
		t.Fatal("disabled CIMD publication hid a valid bearer or offered a new CIMD configuration")
	}
}

func TestCabinetUpstreamOAuthDCR(t *testing.T) {
	ctx := t.Context()
	db := cabinetDB(t, "sqlite", "")
	owner, err := db.Register(ctx, "owner", cabinetPassword, "")
	if err != nil {
		t.Fatal(err)
	}
	app, err := New(db, Config{PublicBaseURL: cabinetOrigin})
	if err != nil {
		t.Fatal(err)
	}
	var starts atomic.Int32
	app.upstreamOAuth = cabinetOAuthFixture{
		start: func(context.Context, string, string, string, uint64) (string, error) {
			starts.Add(1)
			return "", gateway.ErrUpstreamDCRRedirect
		},
	}
	server := httptest.NewTLSServer(app)
	defer server.Close()
	browser := cabinetClient(t, server)
	csrf, _ := browser.login(owner.Login)
	form := url.Values{
		"csrf": {csrf}, "name": {"DCR"}, "url": {"https://upstream.example/mcp"}, "transport": {"auto"},
		"auth": {"oauth-dcr"}, "oauth_issuer": {"https://issuer.example/tenant?invalid"},
	}
	browser.post("/upstreams/new", form, http.StatusBadRequest)
	form.Set("oauth_issuer", "https://issuer.example/tenant")
	form.Set("oauth_client_secret", "unused-sensitive-fixture")
	browser.post("/upstreams/new", form, http.StatusBadRequest)
	form.Del("oauth_client_secret")
	_, created := browser.request(http.MethodPost, "/upstreams/new", cabinetOrigin, form, http.StatusSeeOther)
	path := created.Header.Get("Location")
	page := browser.get(path, http.StatusOK)
	saved, err := db.Upstreams(ctx, owner.ID)
	if err != nil || len(saved) != 1 || gateway.UpstreamOAuthDCRMethod(saved[0]) != "none" || starts.Load() != 0 ||
		!strings.Contains(page, `value="oauth-dcr" selected`) || !strings.Contains(page, "Начать авторизацию с динамической регистрацией") ||
		strings.Contains(page, "https://issuer.example/tenant") {
		t.Fatal("DCR should be a saved opt-in without requests or echoed OAuth settings", err)
	}
	start := url.Values{"revision": {cabinetHiddenValue(t, page, "revision")}}
	browser.post(path+"/oauth/start", start, http.StatusForbidden)
	start.Set("csrf", csrf)
	browser.request(http.MethodPost, path+"/oauth/start", "https://outside.example", start, http.StatusForbidden)
	if starts.Load() != 0 {
		t.Fatal("unguarded registration reached the flow")
	}
	body, _ := browser.request(http.MethodPost, path+"/oauth/start", cabinetOrigin, start, http.StatusBadRequest)
	if starts.Load() != 1 || !strings.Contains(body, "Провайдер отклонил адрес возврата OAuth") {
		t.Fatal("explicit DCR action did not present a local failure")
	}
}

func TestCabinetUpstreamOAuthDCRConfidential(t *testing.T) {
	t.Run("basic", func(t *testing.T) {
		testCabinetUpstreamOAuthDCRConfidential(t, "oauth-dcr-basic", "client_secret_basic")
	})
	t.Run("post", func(t *testing.T) { testCabinetUpstreamOAuthDCRConfidential(t, "oauth-dcr-post", "client_secret_post") })
}

func testCabinetUpstreamOAuthDCRConfidential(t *testing.T, choice, method string) {
	t.Helper()
	ctx := t.Context()
	db := cabinetDB(t, "sqlite", "")
	owner, err := db.Register(ctx, "owner", cabinetPassword, "")
	if err != nil {
		t.Fatal(err)
	}
	app, err := New(db, Config{PublicBaseURL: cabinetOrigin})
	if err != nil {
		t.Fatal(err)
	}
	var starts atomic.Int32
	app.upstreamOAuth = cabinetOAuthFixture{
		start: func(context.Context, string, string, string, uint64) (string, error) {
			starts.Add(1)
			return "", gateway.ErrUpstreamDCRExpired
		},
	}
	server := httptest.NewTLSServer(app)
	defer server.Close()
	browser := cabinetClient(t, server)
	csrf, _ := browser.login(owner.Login)
	form := url.Values{
		"csrf": {csrf}, "name": {"Confidential DCR"}, "url": {"https://upstream.example/mcp"}, "transport": {"auto"},
		"auth": {choice}, "oauth_issuer": {"https://issuer.example/tenant"}, "oauth_client_secret": {"do-not-render"},
	}
	browser.post("/upstreams/new", form, http.StatusBadRequest)
	form.Del("oauth_client_secret")
	_, created := browser.request(http.MethodPost, "/upstreams/new", cabinetOrigin, form, http.StatusSeeOther)
	path := created.Header.Get("Location")
	page := browser.get(path, http.StatusOK)
	saved, err := db.Upstreams(ctx, owner.ID)
	if err != nil || len(saved) != 1 || gateway.UpstreamOAuthDCRMethod(saved[0]) != method ||
		starts.Load() != 0 || !strings.Contains(page, `value="`+choice+`" selected`) ||
		strings.Contains(page, "do-not-render") {
		t.Fatal("confidential DCR selection or credential isolation failed", err)
	}
	start := url.Values{"revision": {cabinetHiddenValue(t, page, "revision")}}
	browser.post(path+"/oauth/start", start, http.StatusForbidden)
	start.Set("csrf", csrf)
	body, _ := browser.request(http.MethodPost, path+"/oauth/start", cabinetOrigin, start, http.StatusBadRequest)
	if starts.Load() != 1 || !strings.Contains(body, "Срок действия секрета динамического клиента истёк") ||
		strings.Contains(body, "do-not-render") {
		t.Fatal("confidential DCR expiry did not return a local diagnostic")
	}
}

type cabinetOAuthFixture struct {
	start    func(context.Context, string, string, string, uint64) (string, error)
	complete func(context.Context, string, string, string) (string, error)
}

func (f cabinetOAuthFixture) Start(ctx context.Context, owner, session, id string, revision uint64) (string, error) {
	return f.start(ctx, owner, session, id, revision)
}

func (f cabinetOAuthFixture) Complete(r *http.Request, owner, session string) (string, error) {
	return f.complete(r.Context(), owner, session, r.URL.RawQuery)
}

func TestCabinetUpstreamOAuth(t *testing.T) {
	ctx := t.Context()
	db := cabinetDB(t, "sqlite", "")
	owner, err := db.Register(ctx, "owner", cabinetPassword, "")
	if err != nil {
		t.Fatal(err)
	}
	app, err := New(db, Config{PublicBaseURL: cabinetOrigin})
	if err != nil {
		t.Fatal(err)
	}
	var setup atomic.Pointer[cabinetOAuthFixture]
	app.upstreamOAuth = cabinetOAuthFixture{
		start: func(ctx context.Context, owner, session, id string, revision uint64) (string, error) {
			return setup.Load().Start(ctx, owner, session, id, revision)
		},
		complete: func(ctx context.Context, owner, session, query string) (string, error) {
			return setup.Load().complete(ctx, owner, session, query)
		},
	}
	server := httptest.NewTLSServer(app)
	defer server.Close()
	browser, guest := cabinetClient(t, server), cabinetClient(t, server)
	csrf, currentSession := browser.login(owner.Login)
	const secret = "synthetic-client-secret-do-not-render"
	form := url.Values{
		"csrf": {csrf}, "name": {"Проект"}, "url": {"https://upstream.example/mcp"}, "transport": {"auto"}, "auth": {"oauth"},
		"oauth_issuer": {"https://issuer.example/tenant"}, "oauth_client_id": {"fixture"}, "oauth_method": {"client_secret_basic"}, "oauth_client_secret": {secret},
	}
	_, created := browser.request(http.MethodPost, "/upstreams/new", cabinetOrigin, form, http.StatusSeeOther)
	path := created.Header.Get("Location")
	page := browser.get(path, http.StatusOK)
	if strings.Contains(page, secret) || !strings.Contains(page, path+"/oauth/start") {
		t.Fatal("OAuth page leaked a credential or omitted the start control")
	}
	saved, err := db.Upstreams(ctx, owner.ID)
	if err != nil || len(saved) != 1 || saved[0].Auth != "oauth" {
		t.Fatal("OAuth settings were not saved", err)
	}
	u := saved[0]
	const callback = "/oauth/upstream/callback?code=synthetic-code&state=synthetic-state&iss=https%3A%2F%2Fissuer.example%2Ftenant"
	var starts, completions atomic.Int32
	setup.Store(&cabinetOAuthFixture{
		start: func(_ context.Context, account, session, id string, revision uint64) (string, error) {
			starts.Add(1)
			if account != owner.ID || session != currentSession || id != u.ID || revision != u.AuthRevision {
				t.Error("invalid OAuth start routing")
			}
			return "https://issuer.example/authorize?state=synthetic-state&code_challenge=synthetic-challenge", nil
		},
		complete: func(_ context.Context, account, session, query string) (string, error) {
			completions.Add(1)
			if account != owner.ID || session != currentSession || query != strings.SplitN(callback, "?", 2)[1] {
				t.Error("invalid OAuth callback routing")
			}
			return u.ID, nil
		},
	})
	startForm := url.Values{"csrf": {csrf}, "revision": {cabinetHiddenValue(t, page, "revision")}}
	guest.get(callback, http.StatusSeeOther)
	_, head := browser.request(http.MethodHead, callback, "", nil, http.StatusMethodNotAllowed)
	if head.Header.Get("Allow") != http.MethodGet {
		t.Fatal("callback did not restrict the browser response to GET")
	}
	browser.post(path+"/oauth/start", url.Values{"revision": startForm["revision"]}, http.StatusForbidden)
	browser.request(http.MethodPost, path+"/oauth/start", "https://outside.example", startForm, http.StatusForbidden)
	if starts.Load() != 0 || completions.Load() != 0 {
		t.Fatal("browser guards were bypassed")
	}
	body, started := browser.request(http.MethodPost, path+"/oauth/start", cabinetOrigin, startForm, http.StatusOK)
	if starts.Load() != 1 || !strings.Contains(body, `href="https://issuer.example/authorize?state=synthetic-state&amp;code_challenge=synthetic-challenge" rel="noopener noreferrer"`) ||
		!strings.Contains(body, "Продолжить на issuer.example") || strings.Contains(body, secret) || strings.Contains(body, "code_verifier") ||
		started.Header.Get("Location") != "" || !strings.Contains(started.Header.Get("Content-Security-Policy"), "form-action 'self'") ||
		started.Header.Get("Referrer-Policy") != "no-referrer" || started.Header.Get("Cache-Control") != "no-store" {
		t.Fatal("invalid OAuth start response")
	}
	body, completed := browser.request(http.MethodGet, callback, "", nil, http.StatusSeeOther)
	if completions.Load() != 1 || body != "" || completed.Header.Get("Location") != path+"?oauth=connected" {
		t.Fatal("invalid OAuth callback response")
	}
	edit := url.Values{"csrf": {csrf}, "revision": startForm["revision"], "name": {"Переименовано"}, "transport": {"auto"}, "auth": {"oauth"}}
	browser.post(path, edit, http.StatusSeeOther)
	current, err := db.Upstream(ctx, owner.ID, u.ID)
	if err != nil || current.Secret != u.Secret || current.AuthRevision != u.AuthRevision {
		t.Fatal("missing preservation of unchanged OAuth settings", err)
	}
	edit.Set("url", "https://other.example/mcp")
	browser.post(path, edit, http.StatusBadRequest)
	edit.Set("auth", "none")
	browser.post(path, edit, http.StatusSeeOther)
	current, err = db.Upstream(ctx, owner.ID, u.ID)
	if err != nil || current.Auth != "none" || current.Secret != "" || current.AuthRevision <= u.AuthRevision {
		t.Fatal("OAuth credentials were retained after unlink", err)
	}
}

func TestCabinetUpstreamOAuthRequiresHTTPS(t *testing.T) {
	db := cabinetDB(t, "sqlite", "")
	if _, err := db.Register(t.Context(), "owner", cabinetPassword, ""); err != nil {
		t.Fatal(err)
	}
	session, err := db.Login(t.Context(), "owner", cabinetPassword)
	if err != nil {
		t.Fatal(err)
	}
	const origin = "http://bridge.example"
	app, err := New(db, Config{PublicBaseURL: origin})
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, origin+"/upstreams/new", nil)
	request.AddCookie(&http.Cookie{Name: "bridge_session", Value: session})
	page := httptest.NewRecorder()
	app.ServeHTTP(page, request)
	if page.Code != http.StatusOK || strings.Contains(page.Body.String(), "value=\"oauth\"") {
		t.Fatal("HTTP cabinet exposed OAuth")
	}
	csrf := cabinetToken(t, page.Body.String())
	post := httptest.NewRequest(http.MethodPost, origin+"/upstreams/new", strings.NewReader(url.Values{
		"csrf": {csrf}, "name": {"Fixture"}, "url": {"https://upstream.example/mcp"}, "transport": {"auto"}, "auth": {"oauth"},
		"oauth_issuer": {"https://issuer.example"}, "oauth_client_id": {"fixture"}, "oauth_method": {"none"},
	}.Encode()))
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	post.AddCookie(&http.Cookie{Name: "bridge_session", Value: session})
	post.AddCookie(&http.Cookie{Name: "bridge_csrf", Value: csrf})
	saved := httptest.NewRecorder()
	app.ServeHTTP(saved, post)
	if saved.Code != http.StatusBadRequest {
		t.Fatalf("HTTP cabinet accepted OAuth credentials: %d", saved.Code)
	}
}
