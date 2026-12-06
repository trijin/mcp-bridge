package web

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"mcp-bridge/internal/core"
	"mcp-bridge/internal/gateway"
)

type grantTestBearer struct {
	next  http.RoundTripper
	token string
}

func (b grantTestBearer) RoundTrip(r *http.Request) (*http.Response, error) {
	out := r.Clone(r.Context())
	out.Header.Set("Authorization", "Bearer "+b.token)
	return b.next.RoundTrip(out)
}

func seedPolicyCatalog(t *testing.T, db *core.Core, owner string, u core.Upstream, names ...string) {
	t.Helper()
	var items []json.RawMessage
	for _, name := range names {
		raw, err := json.Marshal(mcp.Tool{Name: name, InputSchema: map[string]any{"type": "object"}})
		if err != nil {
			t.Fatal(err)
		}
		items = append(items, raw)
	}
	if err := db.CatalogFor(t.Context(), owner, u, items); err != nil {
		t.Fatal(err)
	}
}

func readCabinetGrant(t *testing.T, db *core.Core, owner, path string) core.Grant {
	t.Helper()
	g, err := db.Grant(t.Context(), owner, strings.TrimPrefix(path, "/access/"))
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func createCabinetGrant(t *testing.T, browser cabinetBrowser, form url.Values) string {
	t.Helper()
	_, res := browser.request(http.MethodPost, "/access/new", cabinetOrigin, form, http.StatusSeeOther)
	target := res.Header.Get("Location")
	if !strings.HasPrefix(target, "/access/") {
		t.Fatal("expected grant detail redirect")
	}
	return target
}

func editCabinetGrant(t *testing.T, browser cabinetBrowser, path, name, csrf string) url.Values {
	t.Helper()
	return url.Values{"csrf": {csrf}, "name": {name}, "edit_stamp": {cabinetHiddenValue(t, browser.get(path, http.StatusOK), "edit_stamp")}}
}

func editCabinetPolicy(t *testing.T, browser cabinetBrowser, path, csrf string) url.Values {
	t.Helper()
	page := browser.get(path, http.StatusOK)
	return url.Values{
		"csrf": {csrf}, "edit_stamp": {cabinetHiddenValue(t, page, "edit_stamp")},
		"catalog_stamp": {cabinetHiddenValue(t, page, "catalog_stamp")},
	}
}

func TestCabinetManualGrantCopyFromOAuth(t *testing.T) {
	for _, driver := range []string{"sqlite", "postgres"} {
		t.Run(driver, func(t *testing.T) {
			db, oauth, server := authorizeFixture(t, driver)
			ctx := t.Context()
			owner, err := db.Register(ctx, "owner", cabinetPassword, "")
			if err != nil {
				t.Fatal(err)
			}
			if err := db.SetSettings(ctx, owner.ID, core.Settings{Registration: "admin-create", PrivateMode: "deny"}); err != nil {
				t.Fatal(err)
			}
			other, err := db.AdminCreate(ctx, owner.ID, "other", cabinetPassword)
			if err != nil {
				t.Fatal(err)
			}
			upstream := consentUpstream(t, db, owner.ID, "Owner's catalog")
			all := consentUpstream(t, db, owner.ID, "Dynamic catalog")
			want := core.Policy{Upstreams: map[string]core.Selection{
				upstream.ID: {Tools: []string{"read", "retained"}, ResourcesAndPrompts: true},
				all.ID:      {All: true},
			}}
			link, err := db.SaveGrant(ctx, owner.ID, core.Grant{Kind: "link", Name: "Link", Protected: true, Policy: want})
			if err != nil {
				t.Fatal(err)
			}
			browser := cabinetClient(t, server)
			csrf, _ := browser.login(owner.Login)
			outsider := cabinetClient(t, server)
			outsideCSRF, _ := outsider.login(other.Login)
			resource := cabinetOrigin + "/mcp"
			approve := func(b cabinetBrowser, csrf, route, policySource string) (core.Grant, string) {
				t.Helper()
				target := resource
				if route != "" {
					target += "/" + route
				}
				path := startCabinetConsent(t, b, target)
				form := url.Values{"csrf": {csrf}, "decision": {"approve"}}
				if policySource != "" {
					form.Set("copy_from", policySource)
				} else if route == "" {
					page := b.get(path, http.StatusOK)
					form.Set("catalog_stamp", cabinetHiddenValue(t, page, "catalog_stamp"))
					form.Set("allow", "all")
				}
				code := consentCallback(t, b.post(path, form, http.StatusOK), true)
				token, err := oauth.RedeemCode(ctx, core.IncomingOAuthExchange{
					ClientID: "fixture", RedirectURI: testAuthorizeRedirect, Resource: target, Code: code, Verifier: consentVerifier,
				})
				if err != nil {
					t.Fatal(err)
				}
				_, grant, err := oauth.ResolveAccess(ctx, route, token.AccessToken)
				if err != nil {
					t.Fatal(err)
				}
				return grant, token.AccessToken
			}
			source, bearer := approve(browser, csrf, "", link.ID)
			second, secondBearer := approve(browser, csrf, "", "")
			linked, linkedBearer := approve(browser, csrf, link.Secret, "")
			foreign, foreignBearer := approve(outsider, outsideCSRF, "", "")
			link.Disabled = true
			if _, err := db.SaveGrant(ctx, owner.ID, link); err != nil {
				t.Fatal(err)
			}

			for _, path := range []string{"/access/new", newLinkPath, grantPath(link.ID)} {
				page := browser.get(path, http.StatusOK)
				for _, grant := range []core.Grant{source, second} {
					if !strings.Contains(page, `value="`+grant.ID+`">`+grant.Name+` · OAuth-авторизация · `+grant.ID+`</option>`) {
						t.Fatal("same-name OAuth sources lack distinct labels")
					}
				}
				for _, absent := range []string{bearer, secondBearer, linkedBearer, foreignBearer, linked.ID, foreign.ID, link.Secret} {
					if strings.Contains(page, absent) {
						t.Fatal("manual form exposed a secret or an ineligible OAuth source")
					}
				}
			}
			create := url.Values{"csrf": {csrf}, "name": {"Manual copy"}, "mode": {"token"}}
			for _, id := range []string{linked.ID, foreign.ID, bearer} {
				create.Set("copy_from", id)
				browser.post("/access/new", create, http.StatusNotFound)
			}
			browser.get(grantPath(source.ID), http.StatusNotFound)
			browser.post(grantPath(source.ID), create, http.StatusNotFound)
			create.Set("copy_from", source.ID)
			path := createCabinetGrant(t, browser, create)
			copy := readCabinetGrant(t, db, owner.ID, path)
			if copy.Kind != "token" || !copy.Protected || copy.Disabled || copy.LinkID != "" ||
				copy.Secret == "" || copy.Secret == bearer || copy.Secret == link.Secret || !reflect.DeepEqual(copy.Policy, want) {
				t.Fatal("new token did not receive an independent credential and policy snapshot")
			}
			edit := editCabinetGrant(t, browser, grantPath(link.ID), link.Name, csrf)
			edit.Set("copy_from", linked.ID)
			browser.post(grantPath(link.ID), edit, http.StatusNotFound)
			edit.Set("copy_from", second.ID)
			browser.post(grantPath(link.ID), edit, http.StatusSeeOther)
			edited := readCabinetGrant(t, db, owner.ID, grantPath(link.ID))
			if edited.Kind != "link" || !edited.Protected || !edited.Disabled || edited.Secret != link.Secret || !edited.Policy.All {
				t.Fatal("OAuth copy into an existing link changed access settings or lost the dynamic policy")
			}
			create.Set("copy_from", link.ID)
			fromDisabled := readCabinetGrant(t, db, owner.ID, createCabinetGrant(t, browser, create))
			if fromDisabled.Disabled || !fromDisabled.Policy.All {
				t.Fatal("disabled manual sources lost their copy behavior")
			}
			if err := db.RevokeIncomingOAuthGrant(ctx, owner.ID, source.ID); err != nil {
				t.Fatal(err)
			}
			create.Set("copy_from", source.ID)
			browser.post("/access/new", create, http.StatusNotFound)
			account, resolved, err := db.Resolve(ctx, "", copy.Secret)
			if err != nil || account != owner.ID || !reflect.DeepEqual(resolved.Policy, want) {
				t.Fatal("the copy lost access after source revocation")
			}
		})
	}
}

func TestCabinetGrants(t *testing.T) {
	for _, driver := range []string{"sqlite", "postgres"} {
		t.Run(driver, func(t *testing.T) {
			ctx := t.Context()
			db := cabinetDB(t, driver, "")
			admin, err := db.Register(ctx, "grants-admin", cabinetPassword, "")
			if err != nil {
				t.Fatal(err)
			}
			settings := core.Settings{Registration: "open", PrivateMode: "selected", AllowedCIDRs: []string{"127.0.0.1/32"}}
			if err := db.SetSettings(ctx, admin.ID, settings); err != nil {
				t.Fatal(err)
			}
			owner, err := db.Register(ctx, "grants-member", cabinetPassword, "")
			if err != nil {
				t.Fatal(err)
			}
			const kept = "retained-tool"
			const removed = "explicitly-removed"
			const newTool = "new-tool"
			var calls atomic.Int32
			service := mcp.NewServer(&mcp.Implementation{Name: "cabinet-fixture", Version: "1"}, nil)
			for _, name := range []string{kept, removed, newTool} {
				mcp.AddTool(service, &mcp.Tool{Name: name}, func(context.Context, *mcp.CallToolRequest, struct{}) (*mcp.CallToolResult, any, error) {
					calls.Add(1)
					return &mcp.CallToolResult{}, nil, nil
				})
			}
			remote := httptest.NewServer(mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return service }, nil))
			defer remote.Close()
			u, err := db.SaveUpstream(ctx, owner.ID, core.Upstream{Name: "Каталог участника", URL: remote.URL, Transport: "streamable", Auth: "none"})
			if err != nil {
				t.Fatal(err)
			}
			foreignUp, err := db.SaveUpstream(ctx, admin.ID, core.Upstream{Name: "Чужой каталог", URL: remote.URL})
			if err != nil {
				t.Fatal(err)
			}
			foreignGrant, err := db.SaveGrant(ctx, admin.ID, core.Grant{Name: "Чужой токен", Kind: "token", Policy: core.Policy{All: true}})
			if err != nil {
				t.Fatal(err)
			}
			seedPolicyCatalog(t, db, owner.ID, u, kept, removed)

			app, err := New(db, Config{PublicBaseURL: cabinetOrigin})
			if err != nil {
				t.Fatal(err)
			}
			backend := gateway.CoreBackend{DB: db}
			clientMux := http.NewServeMux()
			clientMux.Handle("/mcp/", gateway.NewMCPHandler(backend, cabinetOrigin))
			clientMux.Handle("/", app)
			cabinet := httptest.NewTLSServer(clientMux)
			defer cabinet.Close()
			cabinetClient(t, cabinet).get("/access", http.StatusSeeOther)
			browser := cabinetClient(t, cabinet)
			csrf, _ := browser.login(owner.Login)
			outsider := cabinetClient(t, cabinet)
			outsideCSRF, _ := outsider.login(admin.Login)

			start := browser.get("/access/new", http.StatusOK)
			if !strings.Contains(start, "▲") || !strings.Contains(start, "Любой обладатель") ||
				strings.Contains(start, "Чужой") {
				t.Fatal("anonymous-access warning or owner restriction missing")
			}
			create := url.Values{"csrf": {csrf}, "name": {"Ручной токен"}, "mode": {"token"}}
			create.Set("upstream_"+foreignUp.ID, "on")
			browser.post("/access/new", create, http.StatusBadRequest)
			create.Del("upstream_" + foreignUp.ID)
			tokenPath := createCabinetGrant(t, browser, create)
			tokenPolicy := tokenPath + "/policy/" + u.ID
			browser.get(tokenPath+"/policy/"+foreignUp.ID, http.StatusNotFound)
			policyForm := editCabinetPolicy(t, browser, tokenPolicy, csrf)
			policyForm.Set("selected", "on")
			policyForm.Set("tool", "100")
			browser.post(tokenPolicy, policyForm, http.StatusBadRequest)
			policyForm["tool"] = []string{"0", "1"}
			policyForm.Set("resources_and_prompts", "on")
			policyForm.Set("upstream", foreignUp.ID)
			browser.post(tokenPolicy, policyForm, http.StatusBadRequest)
			policyForm.Del("upstream")
			browser.post(tokenPolicy, policyForm, http.StatusSeeOther)
			token := readCabinetGrant(t, db, owner.ID, tokenPath)

			// An out-of-scope upstream ID stored with an older policy must not be copied.
			token.Policy.Upstreams[foreignUp.ID] = core.Selection{All: true, ResourcesAndPrompts: true}
			if _, err := db.SaveGrant(ctx, owner.ID, token); err != nil {
				t.Fatal(err)
			}
			copyForm := url.Values{"csrf": {csrf}, "name": {"Защищённая ссылка"}, "mode": {"protected"}, "copy_from": {foreignGrant.ID}}
			browser.post("/access/new", copyForm, http.StatusNotFound)
			copyForm.Set("copy_from", token.ID)
			linkPath := createCabinetGrant(t, browser, copyForm)
			link := readCabinetGrant(t, db, owner.ID, linkPath)
			if link.Secret == token.Secret || !link.Protected || !link.Policy.Allows(u.ID, kept) ||
				!link.Policy.Upstreams[u.ID].ResourcesAndPrompts || link.Policy.Allows(foreignUp.ID, kept) ||
				link.Policy.Upstreams[foreignUp.ID].ResourcesAndPrompts {
				t.Fatal("copy must preserve only the owner's policy and generate an independent credential")
			}

			anonymousForm := url.Values{"csrf": {csrf}, "name": {"Открытая ссылка"}, "mode": {"anonymous"}, "all": {"on"}}
			browser.post("/access/new", anonymousForm, http.StatusBadRequest)
			anonymousForm.Set("acknowledge", "on")
			anonymousPath := createCabinetGrant(t, browser, anonymousForm)
			anonymous := readCabinetGrant(t, db, owner.ID, anonymousPath)
			if anonymous.Protected || !anonymous.Policy.All {
				t.Fatal("anonymous link lost the chosen mode or dynamic policy")
			}
			anonymousPolicy := anonymousPath + "/policy/" + u.ID
			policyForm = editCabinetPolicy(t, browser, anonymousPolicy, csrf)
			policyForm.Set("selected", "on")
			policyForm.Set("resources_and_prompts", "on")
			browser.post(anonymousPolicy, policyForm, http.StatusSeeOther)
			anonymous = readCabinetGrant(t, db, owner.ID, anonymousPath)
			if !anonymous.Policy.All || !anonymous.Policy.Upstreams[u.ID].ResourcesAndPrompts {
				t.Fatal("global tools mode prevented explicit opt-in for one connection")
			}
			for _, path := range []string{"/access", anonymousPath} {
				if page := browser.get(path, http.StatusOK); !strings.Contains(page, "▲") || !strings.Contains(page, "Без авторизации") {
					t.Fatal("missing anonymous-link warning")
				}
			}
			for _, path := range []string{"/access", "/access/new", tokenPath, linkPath, anonymousPath} {
				page := browser.get(path, http.StatusOK)
				if strings.Contains(page, token.Secret) || strings.Contains(page, link.Secret) || strings.Contains(page, anonymous.Secret) {
					t.Fatal("ordinary page exposed a secret")
				}
			}
			for _, path := range []string{tokenPath, linkPath} {
				outsider.get(path, http.StatusNotFound)
				outsider.post(path, url.Values{"csrf": {outsideCSRF}}, http.StatusNotFound)
				outsider.post(path+"/reveal", url.Values{"csrf": {outsideCSRF}}, http.StatusNotFound)
			}
			browser.get(tokenPath+"/reveal", http.StatusMethodNotAllowed)
			browser.post(tokenPath+"/reveal", nil, http.StatusForbidden)
			for path, value := range map[string]string{
				tokenPath: token.Secret, linkPath: cabinetOrigin + "/mcp/" + link.Secret, anonymousPath: cabinetOrigin + "/mcp/" + anonymous.Secret,
			} {
				for range 2 {
					page, res := browser.request(http.MethodPost, path+"/reveal", cabinetOrigin, url.Values{"csrf": {csrf}}, http.StatusOK)
					if !strings.Contains(page, value) || res.Header.Get("Cache-Control") != "no-store" ||
						res.Header.Get("Referrer-Policy") != "no-referrer" || strings.Contains(res.Header.Get("Location"), value) {
						t.Fatal("explicit secret view is missing or can leak through HTTP metadata")
					}
					if path == anonymousPath && !strings.Contains(page, "▲") {
						t.Fatal("secret view omitted the anonymous-link warning")
					}
				}
			}

			policyForm = editCabinetPolicy(t, browser, tokenPolicy, csrf)
			policyForm.Set("selected", "on")
			policyForm.Set("all_tools", "on")
			browser.post(tokenPolicy, policyForm, http.StatusSeeOther)
			seedPolicyCatalog(t, db, owner.ID, u, kept, removed, newTool)
			tokenAccess, err := backend.Resolve(ctx, "", token.Secret)
			if err != nil || len(tokenAccess.Upstreams) != 1 || !tokenAccess.Upstreams[0].AllTools {
				t.Fatal("all tools on a selected connection did not remain dynamic")
			}
			second, err := db.SaveUpstream(ctx, owner.ID, core.Upstream{Name: "Новый каталог", URL: remote.URL})
			if err != nil {
				t.Fatal(err)
			}
			seedPolicyCatalog(t, db, owner.ID, second, newTool)
			fullAccess, err := backend.Resolve(ctx, anonymous.Secret, "")
			if err != nil || len(fullAccess.Upstreams) != 2 || !fullAccess.Upstreams[0].AllTools || !fullAccess.Upstreams[1].AllTools {
				t.Fatal("all connections did not include a newly added connection and its tools")
			}
			for _, upstream := range fullAccess.Upstreams {
				if upstream.ResourcesAndPrompts != (upstream.ID == u.ID) {
					t.Fatal("global tools mode granted resources and prompts outside the explicit opt-in")
				}
			}
			policyForm = editCabinetPolicy(t, browser, tokenPolicy, csrf)
			browser.post(tokenPolicy, policyForm, http.StatusSeeOther)
			if _, err := backend.Resolve(ctx, link.Secret, foreignGrant.Secret); !errors.Is(err, core.ErrDenied) {
				t.Fatal("another administrator's bearer opened the protected link")
			}
			linkAccess, err := backend.Resolve(ctx, link.Secret, token.Secret)
			if err != nil || len(linkAccess.Upstreams) != 1 || !linkAccess.Upstreams[0].Tools[kept] ||
				linkAccess.Upstreams[0].Tools[newTool] || linkAccess.Upstreams[0].AllTools || !linkAccess.Upstreams[0].ResourcesAndPrompts {
				t.Fatal("protected link used token rights, or copying coupled the grant policies")
			}

			seedPolicyCatalog(t, db, owner.ID, u, newTool)
			linkPolicy := linkPath + "/policy/" + u.ID
			currentPage := browser.get(linkPolicy, http.StatusOK)
			retainedPath := linkPolicy + "?retained=1"
			retainedPage := browser.get(retainedPath, http.StatusOK)
			if strings.Contains(currentPage, kept) || strings.Contains(currentPage, removed) ||
				!strings.Contains(retainedPage, kept) || !strings.Contains(retainedPage, removed) {
				t.Fatal("missing tools must appear only as saved permissions")
			}
			linkEdit := editCabinetGrant(t, browser, linkPath, link.Name, csrf)
			linkEdit.Set("mode", "anonymous")
			browser.post(linkPath, linkEdit, http.StatusBadRequest)
			policyForm = editCabinetPolicy(t, browser, retainedPath, csrf)
			policyForm.Set("selected", "on")
			policyForm.Set("tool", "1") // The retained name sorts after the removed name.
			browser.post(retainedPath, policyForm, http.StatusSeeOther)
			seedPolicyCatalog(t, db, owner.ID, u, kept, removed, newTool)
			linkAccess, err = backend.Resolve(ctx, link.Secret, token.Secret)
			if err != nil || len(linkAccess.Upstreams) != 1 || !linkAccess.Upstreams[0].Tools[kept] ||
				linkAccess.Upstreams[0].Tools[removed] {
				t.Fatal("returning tool did not restore only the retained permission")
			}

			mcpClient := mcp.NewClient(&mcp.Implementation{Name: "grant-fixture", Version: "1"}, &mcp.ClientOptions{Logger: slog.New(slog.DiscardHandler)})
			session, err := mcpClient.Connect(ctx, &mcp.StreamableClientTransport{
				Endpoint: cabinet.URL + "/mcp/" + link.Secret, DisableStandaloneSSE: true, MaxRetries: -1,
				HTTPClient: &http.Client{Transport: grantTestBearer{next: cabinet.Client().Transport, token: token.Secret}},
			}, &mcp.ClientSessionOptions{ProtocolVersion: "2025-11-25"})
			if err != nil {
				t.Fatal("could not open protected MCP test session")
			}
			defer session.Close()
			catalog, err := session.ListTools(ctx, nil)
			if err != nil || len(catalog.Tools) != 1 {
				t.Fatal("protected session did not receive exactly the link's allowed tool")
			}
			call := &mcp.CallToolParams{Name: catalog.Tools[0].Name}
			if result, err := session.CallTool(ctx, call); err != nil || result.IsError || calls.Load() != 1 {
				t.Fatal("authorized call did not reach the upstream")
			}
			stale := editCabinetGrant(t, browser, linkPath, link.Name, csrf)
			disable := url.Values{"csrf": {csrf}, "edit_stamp": {stale.Get("edit_stamp")}, "state": {"disabled"}}
			outsider.post(linkPath+"/state", url.Values{"csrf": {outsideCSRF}}, http.StatusNotFound)
			browser.post(linkPath+"/state", disable, http.StatusSeeOther)
			browser.post(linkPath, stale, http.StatusConflict)
			result, err := session.CallTool(ctx, call)
			if (err == nil && !result.IsError) || calls.Load() != 1 {
				t.Fatal("revocation did not block a later call in the open session")
			}
			if _, err := backend.Resolve(ctx, link.Secret, token.Secret); !errors.Is(err, core.ErrDenied) {
				t.Fatal("disabled link granted new access")
			}
			disable.Set("edit_stamp", cabinetHiddenValue(t, browser.get(linkPath, http.StatusOK), "edit_stamp"))
			disable.Set("state", "enabled")
			browser.post(linkPath+"/state", disable, http.StatusSeeOther)
			if _, err := backend.Resolve(ctx, link.Secret, token.Secret); err != nil {
				t.Fatal("explicit reactivation did not restore the same link")
			}
			checkLargeCabinetPolicy(t, db, browser, owner.ID, u, csrf)
		})
	}
}

func checkLargeCabinetPolicy(t *testing.T, db *core.Core, browser cabinetBrowser, owner string, upstream core.Upstream, csrf string) {
	t.Helper()
	ctx := t.Context()
	names := make([]string, 10_000)
	for i := range names {
		names[i] = fmt.Sprintf("catalog-tool-%05d", i)
	}
	seedPolicyCatalog(t, db, owner, upstream, names...)
	grant, err := db.SaveGrant(ctx, owner, core.Grant{Name: "Большой выбор", Kind: "token",
		Policy: core.Policy{Upstreams: map[string]core.Selection{upstream.ID: {Tools: names}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	path := grantPath(grant.ID)
	editor := path + "/policy/" + upstream.ID
	page := browser.get(editor, http.StatusOK)
	if strings.Count(page, "name=\"tool\"") != grantToolsPerPage || !strings.Contains(page, "Страница 1 из 100") {
		t.Fatal("large catalog was not paginated")
	}
	form := editCabinetPolicy(t, browser, editor, csrf)
	form.Set("selected", "on")
	for i := range grantToolsPerPage - 1 {
		form.Add("tool", strconv.Itoa(i))
	}
	browser.post(editor, form, http.StatusSeeOther)
	current := readCabinetGrant(t, db, owner, path)
	if current.Policy.Allows(upstream.ID, names[99]) || !current.Policy.Allows(upstream.ID, names[100]) ||
		len(current.Policy.Upstreams[upstream.ID].Tools) != len(names)-1 {
		t.Fatal("saving one page changed permissions on another page")
	}

	oldUpstream, err := db.Upstream(ctx, owner, upstream.ID)
	if err != nil {
		t.Fatal(err)
	}
	stalePath := editor + "?page=2"
	stale := editCabinetPolicy(t, browser, stalePath, csrf)
	stale.Set("selected", "on")
	stale.Add("tool", "0")
	names[110] = "changed-tool"
	seedPolicyCatalog(t, db, owner, upstream, names...)
	browser.post(stalePath, stale, http.StatusConflict)
	if _, err := db.SaveGrantIfCurrent(ctx, owner, current, current, &oldUpstream); !errors.Is(err, core.ErrConflict) {
		t.Fatal("catalog change inside a conditional write was not detected")
	}

	state := url.Values{"csrf": {csrf}, "edit_stamp": {stale.Get("edit_stamp")}, "state": {"disabled"}}
	browser.post(path+"/state", state, http.StatusSeeOther)
	if _, _, err := db.Resolve(ctx, "", grant.Secret); !errors.Is(err, core.ErrDenied) {
		t.Fatal("large policy blocked compact revocation")
	}
}
