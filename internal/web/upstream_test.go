package web

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"mcp-bridge/internal/core"
)

const (
	upstreamBearerFixture = "fixture-bearer"
	upstreamURLFixture    = "fixture-private-query"
	upstreamErrorFixture  = "fixture-upstream-error"
)

func testCatalogServer(t *testing.T, requests *atomic.Int32, failLastPage *atomic.Bool) *httptest.Server {
	t.Helper()
	service := mcp.NewServer(&mcp.Implementation{Name: "catalog-fixture", Version: "1"}, &mcp.ServerOptions{PageSize: 1})
	for _, name := range []string{"fixture-first-tool", "fixture-second-tool"} {
		mcp.AddTool(service, &mcp.Tool{Name: name}, func(context.Context, *mcp.CallToolRequest, struct{}) (*mcp.CallToolResult, any, error) {
			return &mcp.CallToolResult{}, nil, nil
		})
	}
	service.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
			if method == "tools/list" && failLastPage.Load() && req.(*mcp.ListToolsRequest).Params.Cursor != "" {
				return nil, errors.New(upstreamErrorFixture)
			}
			return next(ctx, method, req)
		}
	})
	handler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return service }, nil)
	remote := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.URL.Query().Get("private") != upstreamURLFixture || r.Header.Get("Authorization") != "Bearer "+upstreamBearerFixture {
			http.Error(w, "fixture credentials not provided", http.StatusUnauthorized)
			return
		}
		handler.ServeHTTP(w, r)
	}))
	t.Cleanup(remote.Close)
	return remote
}

func noUpstreamSecrets(t *testing.T, body string) {
	t.Helper()
	for _, value := range []string{upstreamBearerFixture, upstreamURLFixture, upstreamErrorFixture, "fixture-link-path", "fixture-url-password", "fixture-header-secret"} {
		if strings.Contains(body, value) {
			t.Fatal("response exposed a credential, private URL component, or raw upstream error")
		}
	}
}

func TestCabinetUpstreams(t *testing.T) {
	for _, driver := range []string{"sqlite", "postgres"} {
		t.Run(driver, func(t *testing.T) {
			ctx := t.Context()
			db := cabinetDB(t, driver, "")
			adminAccount, err := db.Register(ctx, "upstream-admin", cabinetPassword, "")
			if err != nil {
				t.Fatal(err)
			}
			settings := core.Settings{Registration: "open", PrivateMode: "deny"}
			if err := db.SetSettings(ctx, adminAccount.ID, settings); err != nil {
				t.Fatal(err)
			}
			owner, err := db.Register(ctx, "upstream-member", cabinetPassword, "")
			if err != nil {
				t.Fatal(err)
			}
			app, err := New(db, Config{PublicBaseURL: cabinetOrigin})
			if err != nil {
				t.Fatal(err)
			}
			cabinet := httptest.NewTLSServer(app)
			defer cabinet.Close()
			cabinetClient(t, cabinet).get("/upstreams", http.StatusSeeOther)
			browser := cabinetClient(t, cabinet)
			token, _ := browser.login(owner.Login)
			admin := cabinetClient(t, cabinet)
			adminToken, _ := admin.login(adminAccount.Login)
			newPage := browser.get("/upstreams/new", http.StatusOK)
			for _, option := range []string{"auto", "sse", "streamable", "none", "bearer", "headers", "oauth"} {
				if !strings.Contains(newPage, "value=\""+option+"\"") {
					t.Fatal("missing transport or authorization option")
				}
			}

			var requests atomic.Int32
			var failLastPage atomic.Bool
			remote := testCatalogServer(t, &requests, &failLastPage)
			endpoint := remote.URL + "/fixture-link-path?private=" + upstreamURLFixture
			form := url.Values{"csrf": {token}, "name": {"Свой каталог"}, "url": {endpoint}, "transport": {"streamable"}, "auth": {"bearer"}, "bearer": {upstreamBearerFixture}}
			noUpstreamSecrets(t, browser.post("/upstreams/new", url.Values{"csrf": {token}, "name": {"Invalid"}, "url": {"http://user:fixture-url-password@example.invalid/mcp"}, "transport": {"auto"}, "auth": {"none"}}, http.StatusBadRequest))
			form.Set("bearer", "fixture-bearer\x00bad")
			noUpstreamSecrets(t, browser.post("/upstreams/new", form, http.StatusBadRequest))
			form.Set("bearer", upstreamBearerFixture)
			_, res := browser.request(http.MethodPost, "/upstreams/new", cabinetOrigin, form, http.StatusSeeOther)
			path := res.Header.Get("Location")
			if !strings.HasPrefix(path, "/upstreams/") {
				t.Fatal("missing redirect to the new connection")
			}
			noUpstreamSecrets(t, path)
			id := strings.TrimPrefix(path, "/upstreams/")
			page := browser.get(path, http.StatusOK)
			noUpstreamSecrets(t, page)
			if !strings.Contains(page, remote.URL) || !strings.Contains(browser.get("/upstreams", http.StatusOK), "Свой каталог") {
				t.Fatal("connection origin or name absent")
			}
			if strings.Contains(admin.get("/upstreams", http.StatusOK), "Свой каталог") {
				t.Fatal("administrator sees another account's connection")
			}
			admin.get(path, http.StatusNotFound)
			admin.post(path, url.Values{"csrf": {adminToken}}, http.StatusNotFound)
			admin.post(path+"/refresh", url.Values{"csrf": {adminToken}}, http.StatusNotFound)
			admin.post(path+"/delete", url.Values{"csrf": {adminToken}}, http.StatusNotFound)
			browser.post(path+"/refresh", nil, http.StatusForbidden)
			if requests.Load() != 0 {
				t.Fatal("save, disallowed actor or missing CSRF contacted the remote service")
			}

			refresh := func(status string) string {
				t.Helper()
				_, res := browser.request(http.MethodPost, path+"/refresh", cabinetOrigin, url.Values{"csrf": {token}}, http.StatusSeeOther)
				if res.Header.Get("Location") != path+"?catalog="+status {
					t.Fatal("unexpected catalog refresh redirect")
				}
				page := browser.get(res.Header.Get("Location"), http.StatusOK)
				noUpstreamSecrets(t, page)
				return page
			}
			if page = refresh("network-denied"); requests.Load() != 0 || !strings.Contains(page, "Сетевая политика экземпляра заблокировала соединение") || !strings.Contains(page, "администратора экземпляра") {
				t.Fatal("refresh did not honor the instance's closed network policy")
			}
			settings.PrivateMode = "selected"
			settings.AllowedCIDRs = []string{"127.0.0.1/32"} // This trusted fixture models a preconfigured host exception.
			if err := db.SetSettings(ctx, adminAccount.ID, settings); err != nil {
				t.Fatal(err)
			}
			page = refresh("updated")
			if !strings.Contains(page, "fixture-first-tool") || !strings.Contains(page, "fixture-second-tool") {
				t.Fatal("completed refresh did not show both catalog pages")
			}
			saved, err := db.Upstream(ctx, owner.ID, id)
			if err != nil || len(saved.Catalog) != 2 {
				t.Fatal("both pages were not committed")
			}
			if err := db.AvailabilityFor(ctx, owner.ID, saved, false); err != nil {
				t.Fatal(err)
			}
			failLastPage.Store(true)
			page = refresh("failed")
			if !strings.Contains(page, "Проверьте адрес, транспорт, учётные данные и сетевую политику экземпляра.") ||
				!strings.Contains(page, "недоступное") || !strings.Contains(page, "fixture-second-tool") ||
				!strings.Contains(browser.get("/upstreams", http.StatusOK), "Недоступно") {
				t.Fatal("partial refresh hid the last catalog or availability")
			}
			afterFailure, err := db.Upstream(ctx, owner.ID, id)
			if err != nil || !reflect.DeepEqual(saved.Catalog, afterFailure.Catalog) {
				t.Fatal("partial refresh changed the stored catalog")
			}

			afterFailure.Debug = true
			if _, err := db.SaveUpstream(ctx, owner.ID, afterFailure); err != nil {
				t.Fatal(err)
			}
			edit := url.Values{"csrf": {token}, "name": {"Новое название"}, "revision": {cabinetHiddenValue(t, page, "revision")}, "transport": {"streamable"}, "auth": {"bearer"}}
			browser.post(path, edit, http.StatusSeeOther)
			renamed, err := db.Upstream(ctx, owner.ID, id)
			if err != nil || renamed.Name != "Новое название" || renamed.URL != endpoint || renamed.Secret != upstreamBearerFixture ||
				!renamed.Debug || renamed.AuthRevision != saved.AuthRevision || !reflect.DeepEqual(renamed.Catalog, saved.Catalog) {
				t.Fatal("name-only change did not preserve the saved configuration")
			}
			edit.Set("url", remote.URL+"/other")
			noUpstreamSecrets(t, browser.post(path, edit, http.StatusBadRequest))
			edit.Del("url")
			edit.Set("auth", "headers")
			edit.Set("headers", "{\"X-API-Key\": null}")
			noUpstreamSecrets(t, browser.post(path, edit, http.StatusBadRequest))
			edit.Set("headers", "{\"Mcp-Protocol-Version\": \"fixture-header-secret\"}")
			noUpstreamSecrets(t, browser.post(path, edit, http.StatusBadRequest))
			edit.Set("headers", "{\"X-API-Key\": \"value-one\", \"x-api-key\": \"value-two\"}")
			noUpstreamSecrets(t, browser.post(path, edit, http.StatusBadRequest))
			edit.Set("headers", "{\"X-API-Key\": 17, \"X-API-Key\": \"fixture-header-secret\"}")
			edit.Set("transport", "sse")
			browser.post(path, edit, http.StatusSeeOther)
			page = browser.get(path, http.StatusOK)
			noUpstreamSecrets(t, page)
			withHeaders, err := db.Upstream(ctx, owner.ID, id)
			if err != nil || withHeaders.Transport != "sse" || withHeaders.Auth != "headers" || withHeaders.Secret != "{\"X-API-Key\":\"fixture-header-secret\"}" {
				t.Fatal("header authentication or SSE mode was not stored")
			}
			edit.Set("auth", "none")
			browser.post(path, edit, http.StatusConflict)
			if _, err := db.SaveUpstreamIfCurrent(ctx, owner.ID, renamed, renamed); err != core.ErrConflict {
				t.Fatal("stale conditional save did not conflict")
			}
			edit.Set("revision", cabinetHiddenValue(t, page, "revision"))
			browser.post(path, edit, http.StatusSeeOther)
			cleared, err := db.Upstream(ctx, owner.ID, id)
			if err != nil || cleared.Auth != "none" || cleared.Secret != "" || !cleared.Debug {
				t.Fatal("switching to no authentication did not clear credentials")
			}

			browser.post(path+"/delete", url.Values{"csrf": {token}}, http.StatusSeeOther)
			browser.get(path, http.StatusNotFound)
			if page = browser.get("/upstreams", http.StatusOK); strings.Contains(page, "Новое название") {
				t.Fatal("deleted connection remains in the list")
			}
		})
	}
}

func TestCatalogToolsUsesExactFields(t *testing.T) {
	items := []json.RawMessage{
		json.RawMessage("{\"name\":\"visible\",\"Name\":\"extension-name\",\"description\":\"valid\",\"Description\":\"extension-description\"}"),
		json.RawMessage("{\"name\":\"with-optional-description\",\"description\":false}"),
		json.RawMessage("{\"Name\":\"extension-only\"}"),
	}
	want := []tool{{Name: "visible", Description: "valid"}, {Name: "with-optional-description"}}
	if got := catalogTools(items); !reflect.DeepEqual(got, want) {
		t.Fatalf("displayed tools %v; want %v", got, want)
	}
}
