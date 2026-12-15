package web

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"mcp-bridge/internal/core"
)

func TestIncomingDCROAuthBrowser(t *testing.T) {
	for _, driver := range []string{"sqlite", "postgres"} {
		t.Run(driver, func(t *testing.T) {
			ctx := t.Context()
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			db := cabinetDB(t, driver, "")
			owner, err := db.Register(ctx, "owner", cabinetPassword, "")
			must(err)
			link, err := db.SaveGrant(ctx, owner.ID, core.Grant{Kind: "link", Protected: true, Name: "Fixture"})
			must(err)
			o, err := db.NewIncomingOAuth(cabinetOrigin, nil)
			must(err)
			must(o.SetIncomingDCREnabled(ctx, true))
			client, err := o.RegisterIncomingDCRClient(ctx, []byte(fmt.Sprintf(
				`{"redirect_uris":[%q],"token_endpoint_auth_method":"none","client_name":"<Client>" }`, testAuthorizeRedirect)))
			must(err)
			app, err := New(db, Config{PublicBaseURL: cabinetOrigin, IncomingOAuth: o})
			must(err)
			var router atomic.Pointer[App]
			router.Store(app)
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				router.Load().ServeHTTP(w, r)
			}))
			defer server.Close()
			browser := cabinetClient(t, server)
			browser.get(incomingAuthorizePath+"?"+autoBrowserQuery(cabinetOrigin+"/mcp", client.ID).Encode(), http.StatusNotFound)
			browser.client.Transport = autoBrowserAuthority{browser.client.Transport}
			values := autoBrowserQuery(cabinetOrigin+"/mcp/"+link.Secret, client.ID)
			path := incomingAuthorizePath + "?" + values.Encode()
			login := func(b cabinetBrowser) url.Values {
				body := b.get(path, http.StatusOK)
				csrf := cabinetToken(t, body)
				form := cabinetCredentials("owner", csrf)
				form.Set("oauth_continue", cabinetHiddenValue(t, body, "oauth_continue"))
				if raw, marker := app.openAuthorize(form.Get("oauth_continue"), csrf); marker != client.ID || raw != values.Encode() {
					t.Fatal("DCR login seal did not preserve the registration identity and request")
				}
				return form
			}
			form := login(browser)
			if raw, _ := app.openAuthorize(form.Get("oauth_continue"), ""); raw != "" {
				t.Fatal("DCR login seal opened without its CSRF cookie")
			}
			otherIssuer, err := New(db, Config{PublicBaseURL: "https://other.example.test"})
			must(err)
			otherIssuer.authorizeSeal = app.authorizeSeal
			if raw, _ := otherIssuer.openAuthorize(form.Get("oauth_continue"), form.Get("csrf")); raw != "" {
				t.Fatal("DCR login seal opened on another issuer")
			}
			wrongScheme := "http://" + strings.TrimPrefix(cabinetOrigin, "https://") + "/login"
			wrong := httptest.NewRequest(http.MethodPost, wrongScheme, strings.NewReader(form.Encode()))
			wrong.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			wrong.Header.Set("Origin", cabinetOrigin)
			wrong.AddCookie(&http.Cookie{Name: app.cookieName("bridge_csrf"), Value: form.Get("csrf")})
			probe := httptest.NewRecorder()
			app.ServeHTTP(probe, wrong)
			if probe.Code != http.StatusNotFound || len(probe.Result().Cookies()) != 0 {
				t.Fatal("DCR login accepted an absolute-form target with the wrong scheme")
			}
			_, response := browser.request(http.MethodPost, "/login", cabinetOrigin, form, http.StatusSeeOther)
			consentURL := response.Header.Get("Location")
			if !strings.HasPrefix(consentURL, incomingConsentPath) {
				t.Fatal("DCR login did not produce consent")
			}
			consent := browser.get(consentURL, http.StatusOK)
			if !strings.Contains(consent, "&lt;Client&gt;") || !strings.Contains(consent, "Тип регистрации — DCR") ||
				strings.Contains(consent, "обновлять доступ до 30 дней") {
				t.Fatal("consent did not describe the access-only DCR profile")
			}
			decision := browser.post(consentURL, url.Values{"csrf": {cabinetToken(t, consent)}, "decision": {"approve"}}, http.StatusOK)
			consentCallback(t, decision, true)

			pending := cabinetClient(t, server)
			pending.client.Transport = autoBrowserAuthority{pending.client.Transport}
			stale := login(pending)
			must(db.RevokeIncomingDCRClient(ctx, client.ID))
			must(o.SetIncomingDCREnabled(ctx, false))
			static, err := db.NewIncomingOAuth(cabinetOrigin, []core.IncomingOAuthClient{
				{ID: client.ID, Name: "Static fixture", RedirectURIs: []string{testAuthorizeRedirect}},
			})
			must(err)
			staticApp, err := New(db, Config{PublicBaseURL: cabinetOrigin, IncomingOAuth: static})
			must(err)
			// Keep the seal key to exercise binding validation independently
			// of the normal process restart's ephemeral login key.
			staticApp.authorizeSeal = app.authorizeSeal
			router.Store(staticApp)
			body, response := pending.request(http.MethodPost, "/login", cabinetOrigin, stale, http.StatusBadRequest)
			if !strings.Contains(body, string(oauthClientError)) || response.Header.Get("Location") != "" || strings.Contains(body, "client.example") {
				t.Fatal("revoked DCR login fell back to the same-ID static client")
			}
			_, response = pending.request(http.MethodGet, path, "", nil, http.StatusSeeOther)
			if !strings.HasPrefix(response.Header.Get("Location"), incomingConsentPath) {
				t.Fatal("fresh login did not accept the same-ID static client")
			}
		})
	}
}
