package web

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"mcp-bridge/internal/core"
)

const autoBrowserClient = "https://publisher.fixture-mcp.net/document"

type autoBrowserAuthority struct{ http.RoundTripper }

func (transport autoBrowserAuthority) RoundTrip(r *http.Request) (*http.Response, error) {
	req := r.Clone(r.Context())
	if req.Host == req.URL.Host {
		req.Host = strings.TrimPrefix(cabinetOrigin, "https://")
	}
	return transport.RoundTripper.RoundTrip(req)
}

func autoBrowserQuery(resource, client string) url.Values {
	query := authorizeValues(resource)
	query.Set("client_id", client)
	return query
}

func autoBrowserForm(t *testing.T, body string) url.Values {
	return url.Values{"csrf": {cabinetToken(t, body)}, "oauth_continue": {cabinetHiddenValue(t, body, "oauth_continue")}}
}

func TestIncomingOAuthAutoBrowserContinuation(t *testing.T) {
	for _, driver := range []string{"sqlite", "postgres"} {
		t.Run(driver, func(t *testing.T) {
			ctx := t.Context()
			db := cabinetDB(t, driver, "")
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			owner, err := db.Register(ctx, "owner", cabinetPassword, "")
			must(err)
			must(db.SetSettings(ctx, owner.ID, core.Settings{Registration: "admin-create", PrivateMode: "deny"}))
			other, err := db.AdminCreate(ctx, owner.ID, "other", cabinetPassword)
			must(err)
			link, err := db.SaveGrant(ctx, other.ID, core.Grant{Name: "Other link", Kind: "link", Protected: true})
			must(err)
			var loads atomic.Int32
			oauth, err := db.NewIncomingOAuthWithAutoCIMD(cabinetOrigin, []core.IncomingOAuthClient{
				{ID: "https://registered.fixture-mcp.net/doc", Name: "Registered", RedirectURIs: []string{testAuthorizeRedirect}},
			}, func(_ context.Context, id string) core.IncomingAutoCIMDResult {
				loads.Add(1)
				return core.IncomingAutoCIMDResult{
					Profile:    core.IncomingAutoCIMDProfile{ClientID: id, ClientName: "Fixture public client", RedirectURIs: []string{testAuthorizeRedirect}},
					FreshUntil: time.Now().Add(5 * time.Minute),
				}
			})
			must(err)
			must(db.SetIncomingAutoCIMD(ctx, true))
			app, err := New(db, Config{PublicBaseURL: cabinetOrigin, IncomingOAuth: oauth})
			must(err)
			server := httptest.NewTLSServer(app)
			defer server.Close()
			browser := cabinetClient(t, server)
			browser.client.Transport = autoBrowserAuthority{browser.client.Transport}
			resource := cabinetOrigin + "/mcp"
			authorize := func(query url.Values) string { return incomingAuthorizePath + "?" + query.Encode() }
			q := autoBrowserQuery(resource, autoBrowserClient)
			path := authorize(q)
			login := browser.get(path, http.StatusOK)
			loginForm := cabinetCredentials("owner", cabinetToken(t, login))
			loginForm.Set("oauth_continue", cabinetHiddenValue(t, login, "oauth_continue"))
			confirm := browser.post("/login", loginForm, http.StatusOK)
			form := autoBrowserForm(t, confirm)
			if strings.Contains(confirm, q.Get("state")) || strings.Contains(confirm, testAuthorizeRedirect) || form.Get("csrf") == loginForm.Get("csrf") ||
				!strings.Contains(confirm, "publisher.fixture-mcp.net") {
				t.Fatal("confirmation leaked query parameters or retained the previous CSRF")
			}
			browser.get(path, http.StatusOK)
			browser.get(incomingAutoContinuePath, http.StatusMethodNotAllowed)
			browser.request(http.MethodPost, incomingAutoContinuePath, "https://attacker.example", form, http.StatusForbidden)
			browser.request(http.MethodPost, incomingAutoContinuePath, "", form, http.StatusForbidden)
			wrongCSRF := url.Values{"csrf": {"wrong"}, "oauth_continue": form["oauth_continue"]}
			browser.post(incomingAutoContinuePath, wrongCSRF, http.StatusForbidden)
			browser.post(incomingAutoContinuePath+"?client_id=untrusted", form, http.StatusBadRequest)
			browser.get(authorize(autoBrowserQuery(resource+"/"+link.Secret, autoBrowserClient)), http.StatusForbidden)
			wrongHost := httptest.NewRecorder()
			app.ServeHTTP(wrongHost, httptest.NewRequest(http.MethodGet, "https://attacker.example"+path, nil))
			if wrongHost.Code != http.StatusNotFound {
				t.Fatal("absolute authorize URL accepted a foreign issuer")
			}
			aliased := httptest.NewRequest(http.MethodGet, path, nil)
			aliased.Host = "alias.example"
			wrongHost = httptest.NewRecorder()
			app.ServeHTTP(wrongHost, aliased)
			if wrongHost.Code != http.StatusNotFound {
				t.Fatal("origin-form authorize URL accepted an alias")
			}
			for field, value := range map[string]string{
				"request": "not-a-jwt", "request_uri": "https://attacker.example/a", "code_challenge_method": "plain",
				"resource": "https://attacker.example/mcp", "redirect_uri": "https://callback.example/*",
			} {
				invalid := autoBrowserQuery(resource, autoBrowserClient)
				invalid.Set(field, value)
				browser.get(authorize(invalid), http.StatusBadRequest)
			}
			browser.get(path+"&state=duplicate", http.StatusBadRequest)
			registered := autoBrowserQuery(resource, "https://registered.fixture-mcp.net/doc")
			registered.Set("redirect_uri", "https://callback.example/wrong")
			browser.get(authorize(registered), http.StatusBadRequest)
			pinnedID := "https://pinned.fixture-mcp.net/doc"
			pin, err := db.ObserveIncomingCIMD(ctx, cabinetOrigin, pinnedID)
			must(err)
			_, err = db.ApproveIncomingCIMD(ctx, pin, core.IncomingCIMDPin{Origin: cabinetOrigin, ClientID: pinnedID, ClientName: "Manual",
				RedirectURIs: []string{testAuthorizeRedirect}, ExpiresAt: time.Now().Add(time.Hour)})
			must(err)
			registered.Set("client_id", pinnedID)
			browser.get(authorize(registered), http.StatusBadRequest)
			sameOwner := cabinetClient(t, server)
			sameOwner.client.Transport = autoBrowserAuthority{sameOwner.client.Transport}
			csrf, _ := sameOwner.login("owner")
			sameOwner.post(incomingAutoContinuePath, url.Values{"csrf": {csrf}, "oauth_continue": form["oauth_continue"]}, http.StatusForbidden)
			if loads.Load() != 0 {
				t.Fatal("a GET, unverified form or foreign continuation loaded a document")
			}
			formRequest, err := http.NewRequestWithContext(ctx, http.MethodPost, server.URL+incomingAutoContinuePath, strings.NewReader(form.Encode()))
			must(err)
			formRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			formRequest.Header.Set("Origin", "null")
			formRequest.Header.Set("Sec-Fetch-Site", "same-origin")
			aliasPost := formRequest.Clone(ctx)
			aliasPost.Host = "alias.example"
			aliasPost.Body, err = formRequest.GetBody()
			must(err)
			// A cookie jar will withhold the canonical cookies for an alias.
			// Send them explicitly so the request reaches the Host check.
			for _, cookie := range browser.client.Jar.Cookies(formRequest.URL) {
				aliasPost.AddCookie(cookie)
			}
			aliasResponse, err := server.Client().Do(aliasPost)
			must(err)
			aliasResponse.Body.Close()
			if aliasResponse.StatusCode != http.StatusNotFound {
				t.Fatalf("same-origin metadata on an alias gave %d", aliasResponse.StatusCode)
			}
			response, err := browser.client.Do(formRequest)
			must(err)
			response.Body.Close()
			if response.StatusCode != http.StatusSeeOther {
				t.Fatalf("same-origin no-referrer form status = %d", response.StatusCode)
			}
			consent := response.Header.Get("Location")
			consentPage := browser.get(consent, http.StatusOK)
			if !strings.HasPrefix(consent, incomingConsentPath) || !strings.Contains(consentPage, "Fixture public client") ||
				strings.Contains(consentPage, "ограничен закреплением клиента") {
				t.Fatal("confirmation did not open the standard consent")
			}
			consentForm := url.Values{"csrf": {cabinetToken(t, consentPage)}, "decision": {"deny"}}
			foreignConsent, err := http.NewRequestWithContext(ctx, http.MethodPost, server.URL+consent, strings.NewReader(consentForm.Encode()))
			must(err)
			foreignConsent.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			foreignConsent.Header.Set("Origin", "https://attacker.example")
			foreignConsent.Header.Set("Sec-Fetch-Site", "same-origin")
			foreignResponse, err := browser.client.Do(foreignConsent)
			must(err)
			foreignResponse.Body.Close()
			if foreignResponse.StatusCode != http.StatusForbidden {
				t.Fatalf("contradictory origin on consent gave %d", foreignResponse.StatusCode)
			}
			browser.get(consent, http.StatusOK)
			sameOwner.get(consent, http.StatusForbidden)
			browser.post(incomingAutoContinuePath, form, http.StatusForbidden)
			if loads.Load() != 1 {
				t.Fatal("continuation could load more than once")
			}

			second := authorize(autoBrowserQuery(resource, autoBrowserClient+"-concurrent"))
			raceForm := autoBrowserForm(t, browser.get(second, http.StatusOK))
			var group sync.WaitGroup
			results := make(chan int, 2)
			for range 2 {
				group.Go(func() {
					req, err := http.NewRequestWithContext(ctx, http.MethodPost, server.URL+incomingAutoContinuePath, strings.NewReader(raceForm.Encode()))
					if err != nil {
						t.Error(err)
						return
					}
					req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
					req.Header.Set("Origin", cabinetOrigin)
					res, err := browser.client.Do(req)
					if err != nil {
						t.Error(err)
						return
					}
					defer res.Body.Close()
					results <- res.StatusCode
				})
			}
			group.Wait()
			close(results)
			count := map[int]int{}
			for status := range results {
				count[status]++
			}
			if count[http.StatusSeeOther] != 1 || count[http.StatusForbidden] != 1 || loads.Load() != 2 {
				t.Fatal("parallel posts did not consume exactly one continuation", count)
			}
			stale := autoBrowserForm(t, browser.get(path, http.StatusOK))
			must(db.SetIncomingAutoCIMD(ctx, false))
			must(db.SetIncomingAutoCIMD(ctx, true))
			browser.post(incomingAutoContinuePath, stale, http.StatusForbidden)
			if loads.Load() != 2 {
				t.Fatal("old mode revision caused a load")
			}
		})
	}
}
