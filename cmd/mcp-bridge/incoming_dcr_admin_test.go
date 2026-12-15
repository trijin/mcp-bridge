package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"mcp-bridge/internal/core"
)

func TestAppIncomingDCRAdmin(t *testing.T) {
	for _, driver := range []string{"sqlite", "postgres"} {
		t.Run(driver, func(t *testing.T) {
			ctx := t.Context()
			db := oauthAppDB(t, driver)
			admin, err := db.Register(ctx, "admin", oauthFixturePassword, "")
			if err != nil {
				t.Fatal(err)
			}
			if err := db.SetSettings(ctx, admin.ID, core.Settings{Registration: "admin-create", PrivateMode: "deny"}); err != nil {
				t.Fatal(err)
			}
			member, err := db.AdminCreate(ctx, admin.ID, "member", oauthFixturePassword)
			if err != nil {
				t.Fatal(err)
			}
			app := httptest.NewUnstartedServer(nil)
			base := "https://" + app.Listener.Addr().String()
			backend, err := newCoreBackendWithIncomingCIMD(config{PublicBaseURL: base}, db, nil)
			if err != nil {
				t.Fatal(err)
			}
			app.Config.Handler, err = newHTTPHandler(base, backend, backend.Refresh, ctx)
			if err != nil {
				t.Fatal(err)
			}
			app.StartTLS()
			t.Cleanup(app.Close)
			const path = "/admin/dcr"
			login := func(login string) *smokeBrowser {
				browser := oauthAppBrowser(t, app)
				browser.csrf = smokeField(t, browser.get("/login"), "csrf")
				browser.post("/login", url.Values{"login": {login}, "password": {oauthFixturePassword}})
				browser.csrf = smokeField(t, browser.get("/"), "csrf")
				return browser
			}
			browser := login(admin.Login)
			memberBrowser := login(member.Login)
			memberBrowser.request(http.MethodGet, path, nil, http.StatusForbidden)
			memberBrowser.request(http.MethodPost, path, url.Values{
				"csrf": {memberBrowser.csrf}, "action": {"enable"}, "confirm": {"yes"},
			}, http.StatusForbidden)
			if page := browser.get(path); !strings.Contains(page, "выключен") || !strings.Contains(page, "Реестр пуст") {
				t.Fatal("DCR did not start disabled with an empty registry")
			}
			browser.request(http.MethodPost, path, url.Values{"action": {"enable"}, "confirm": {"yes"}}, http.StatusForbidden)
			browser.request(http.MethodPost, path, url.Values{"csrf": {browser.csrf}, "action": {"enable"}}, http.StatusBadRequest)
			for _, target := range []string{"/admin//dcr", "/admin/dcr/", "/admin/%64cr", path + "?"} {
				_, redirect := browser.request(http.MethodGet, target, nil, http.StatusNotFound)
				if redirect != "" {
					t.Fatal("noncanonical admin path redirected")
				}
			}
			req := httptest.NewRequest(http.MethodGet, base+path, nil)
			req.Host = "other.invalid"
			req.Header.Set("X-Forwarded-Host", app.Listener.Addr().String())
			w := httptest.NewRecorder()
			app.Config.Handler.ServeHTTP(w, req)
			if w.Code != http.StatusNotFound {
				t.Fatal("wrong authority reached DCR administration")
			}
			action := func(name string) {
				t.Helper()
				if location := browser.post(path, url.Values{"action": {name}, "confirm": {"yes"}}); location != path {
					t.Fatal("DCR action did not return to its page")
				}
			}
			action("enable")
			if enabled, err := backend.IncomingOAuth.IncomingDCREnabled(ctx); err != nil || !enabled {
				t.Fatal("administrator did not enable DCR", err)
			}
			prior, err := db.NewIncomingOAuth("https://old-bridge.example.test", nil)
			if err != nil {
				t.Fatal(err)
			}
			if err := prior.SetIncomingDCREnabled(ctx, true); err != nil {
				t.Fatal(err)
			}
			const fixture = `{"client_name":"<img src=placeholder>","redirect_uris":["https://client.example.test/callback"],"token_endpoint_auth_method":"none"}`
			current, err := backend.IncomingOAuth.RegisterIncomingDCRClient(ctx, []byte(fixture))
			if err != nil {
				t.Fatal(err)
			}
			old, err := prior.RegisterIncomingDCRClient(ctx, []byte(fixture))
			if err != nil {
				t.Fatal(err)
			}
			page := browser.get(path)
			for _, value := range []string{"Прежний issuer", prior.Origin(), old.ID, current.ID, "2 из 1024", "2 из 256", "&lt;img src=placeholder&gt;"} {
				if !strings.Contains(page, value) {
					t.Fatal("registry page omitted metadata or quota")
				}
			}
			if strings.Contains(page, "<img src=placeholder>") || strings.Contains(page, `href="https://client.example.test/callback"`) {
				t.Fatal("claimed client fields became active markup")
			}
			browser.post(path, url.Values{"action": {"revoke"}, "client_id": {old.ID}})
			if strings.Contains(browser.get(path), old.ID) {
				t.Fatal("revocation left a prior issuer client")
			}
			browser.request(http.MethodPost, path, url.Values{"csrf": {browser.csrf}, "action": {"disable"}}, http.StatusBadRequest)
			action("disable")
			action("enable")
			registry, err := backend.IncomingOAuth.IncomingDCRRegistryAsAdmin(ctx, admin.ID)
			if err != nil || !registry.Enabled || registry.Total != 0 || len(registry.Issuers) != 2 {
				t.Fatal("re-enabling restored registrations or removed a prior issuer", err)
			}
			if err := backend.IncomingOAuth.SetIncomingDCREnabledAsAdmin(ctx, member.ID, false); !errors.Is(err, core.ErrDenied) {
				t.Fatal("Core did not recheck administrator role", err)
			}
		})
	}
}

func TestIncomingDCRCleanupWorker(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	ticks := make(chan time.Time, 1)
	started, stopped := make(chan context.Context, 1), make(chan struct{})
	go func() {
		defer close(stopped)
		runIncomingDCRCleanupTicks(ctx, ticks, func(call context.Context) error {
			started <- call
			<-call.Done()
			return call.Err()
		})
	}()
	ticks <- time.Now()
	select {
	case call := <-started:
		if deadline, ok := call.Deadline(); !ok || time.Until(deadline) > incomingDCRCleanupTimeout {
			t.Fatal("scheduled cleanup lacks an operation deadline")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("scheduled cleanup did not start")
	}
	cancel()
	select {
	case <-stopped:
	case <-time.After(2 * time.Second):
		t.Fatal("cleanup did not stop with the job lifecycle")
	}
}
