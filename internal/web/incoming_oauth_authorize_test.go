package web

import (
	"context"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"mcp-bridge/internal/core"
)

const testAuthorizeRedirect = "https://client.example/callback(v2)?dashboard=a%2Fb&mode=(a)"
const testAuthorizeState = "original + &=<state>"

func TestIncomingCIMDAuthorizeDoesNotReturnErrorToRevokedCallback(t *testing.T) {
	ctx := t.Context()
	db := cabinetDB(t, "sqlite", "")
	id := "https://publisher.fixture.domain.com/metadata.json"
	observed, err := db.ObserveIncomingCIMD(ctx, cabinetOrigin, id)
	if err != nil {
		t.Fatal(err)
	}
	pin, err := db.ApproveIncomingCIMD(ctx, observed, core.IncomingCIMDPin{
		Origin: cabinetOrigin, ClientID: id, ClientName: "Fixture", RedirectURIs: []string{testAuthorizeRedirect},
		ExpiresAt: time.Now().Add(time.Minute),
	})
	if err != nil {
		t.Fatal(err)
	}
	oauth, err := db.NewIncomingOAuth(cabinetOrigin, nil)
	if err != nil {
		t.Fatal(err)
	}
	app, err := New(db, Config{PublicBaseURL: cabinetOrigin, IncomingOAuth: oauth})
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequestWithContext(ctx, http.MethodGet, incomingAuthorizePath, nil)
	q := core.IncomingOAuthRequest{ClientID: id, RedirectURI: testAuthorizeRedirect, State: testAuthorizeState, CIMDGeneration: pin.Generation}
	active := httptest.NewRecorder()
	app.failIncomingAuthorize(active, request, q, core.ErrDenied, "access_denied", oauthAccessError)
	if active.Code != http.StatusSeeOther || !strings.HasPrefix(active.Header().Get("Location"), testAuthorizeRedirect+"&") {
		t.Fatal("active callback did not receive the normal error")
	}
	observed, err = db.ObserveIncomingCIMD(ctx, cabinetOrigin, id)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.RevokeIncomingCIMD(ctx, observed); err != nil {
		t.Fatal(err)
	}
	revoked := httptest.NewRecorder()
	app.failIncomingAuthorize(revoked, request, q, core.ErrDenied, "access_denied", oauthAccessError)
	if revoked.Code != http.StatusBadRequest || revoked.Header().Get("Location") != "" || strings.Contains(revoked.Body.String(), "client.example") {
		t.Fatal("revoked callback received an authorization error")
	}
}

func authorizeFixture(t *testing.T, driver string) (*core.Core, *core.IncomingOAuth, *httptest.Server) {
	t.Helper()
	db := cabinetDB(t, driver, "")
	oauth, err := db.NewIncomingOAuth(cabinetOrigin, []core.IncomingOAuthClient{
		{ID: "fixture", Name: "Fixture", RedirectURIs: []string{testAuthorizeRedirect}},
	})
	if err != nil {
		t.Fatal(err)
	}
	app, err := New(db, Config{PublicBaseURL: cabinetOrigin, IncomingOAuth: oauth})
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewTLSServer(app)
	t.Cleanup(server.Close)
	return db, oauth, server
}

func authorizeValues(resource string) url.Values {
	return url.Values{
		"response_type": {"code"}, "response_mode": {"query"},
		"client_id": {"fixture"}, "redirect_uri": {testAuthorizeRedirect}, "resource": {resource},
		"code_challenge": {"47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU"}, "code_challenge_method": {"S256"},
		"state": {testAuthorizeState},
	}
}

func TestIncomingAuthorizeFiltersHintsAndDiagnosesLocalErrors(t *testing.T) {
	db := cabinetDB(t, "sqlite", "")
	oauth, err := db.NewIncomingOAuthWithAutoCIMD(cabinetOrigin, []core.IncomingOAuthClient{
		{ID: "fixture", Name: "Fixture", RedirectURIs: []string{testAuthorizeRedirect}},
	}, func(context.Context, string) core.IncomingAutoCIMDResult {
		t.Fatal("authorize GET started a metadata load")
		return core.IncomingAutoCIMDResult{}
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SetIncomingAutoCIMD(t.Context(), true); err != nil {
		t.Fatal(err)
	}
	app, err := New(db, Config{PublicBaseURL: cabinetOrigin, IncomingOAuth: oauth})
	if err != nil {
		t.Fatal(err)
	}
	get := func(raw string) *httptest.ResponseRecorder {
		t.Helper()
		w := httptest.NewRecorder()
		app.ServeHTTP(w, httptest.NewRequest(http.MethodGet, cabinetOrigin+incomingAuthorizePath+"?"+raw, nil))
		return w
	}
	const marker = "ignored-private-value"
	for _, id := range []string{"fixture", autoBrowserClient} {
		q := autoBrowserQuery(cabinetOrigin+"/mcp", id)
		want := q.Encode()
		q.Set("ui_locales", "ru-RU")
		q.Set("id_token_hint", marker)
		q.Set("unknown_hint", marker)
		response := get(q.Encode())
		body := response.Body.String()
		if response.Code != http.StatusOK || strings.Contains(body, marker) {
			t.Fatal("optional OAuth hints prevented or leaked into login")
		}
		token := cabinetHiddenValue(t, body, "oauth_continue")
		csrf := cabinetToken(t, body)
		if id == autoBrowserClient {
			csrf = app.autoAuthorizePurpose(csrf)
		}
		raw, _ := app.openAuthorizePurpose(token, csrf)
		if raw != want {
			t.Fatal("login continuation did not preserve exactly the supported fields")
		}
	}

	for _, tc := range []struct {
		name, key, value, suffix string
		code                     oauthDiagnostic
	}{
		{name: "unknown duplicate", suffix: "ui_locales=ru-RU&%75i_locales=en", code: oauthQueryError},
		{name: "unknown bad encoding", suffix: "unknown=%", code: oauthQueryError},
		{name: "oversized unknown", suffix: "unknown=" + strings.Repeat("x", maxAuthorizeQuery), code: oauthQueryError},
		{name: "request object", key: "request", value: marker, code: oauthQueryError},
		{name: "request object URL", key: "request_uri", value: "https://client.example/" + marker, code: oauthQueryError},
		{name: "client", key: "client_id", value: marker, code: oauthClientError},
		{name: "callback", key: "redirect_uri", value: "http://client.example/" + marker, code: oauthClientError},
		{name: "resource", key: "resource", value: marker, code: oauthResourceError},
		{name: "pkce", key: "code_challenge", value: marker, code: oauthPKCEError},
		{name: "state", key: "state", value: marker + "\n", code: oauthStateError},
		{name: "scope whitespace", key: "scope", value: marker + "  mcp", code: oauthScopeError},
		{name: "scope quoted", key: "scope", value: marker + `"`, code: oauthScopeError},
		{name: "scope backslash", key: "scope", value: marker + `\`, code: oauthScopeError},
		{name: "scope non-ascii", key: "scope", value: marker + "я", code: oauthScopeError},
		{name: "response type", key: "response_type", value: marker, code: oauthResponseError},
		{name: "response mode", key: "response_mode", value: marker, code: oauthResponseError},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q := autoBrowserQuery(cabinetOrigin+"/mcp", autoBrowserClient)
			if tc.key != "" {
				q.Set(tc.key, tc.value)
			}
			response := get(q.Encode() + "&" + tc.suffix)
			if response.Code != http.StatusBadRequest || response.Header().Get("Location") != "" ||
				!strings.Contains(response.Body.String(), "Код OAuth "+string(tc.code)) || strings.Contains(response.Body.String(), marker) {
				t.Fatalf("want local 400 with %s and no request values, got %d", tc.code, response.Code)
			}
		})
	}

	response := httptest.NewRecorder()
	form := url.Values{"oauth_continue": {marker}, "csrf": {"fixture-csrf"}}
	req := httptest.NewRequest(http.MethodPost, cabinetOrigin+"/login", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", cabinetOrigin)
	req.AddCookie(&http.Cookie{Name: app.cookieName("bridge_csrf"), Value: "fixture-csrf"})
	app.ServeHTTP(response, req)
	if response.Code != http.StatusBadRequest || response.Header().Get("Location") != "" ||
		!strings.Contains(response.Body.String(), "Код OAuth "+string(oauthContinuationError)) || strings.Contains(response.Body.String(), marker) {
		t.Fatal("invalid login continuation did not give a private local diagnostic")
	}
	for _, path := range []string{incomingAutoContinuePath, incomingConsentPath + strings.Repeat("a", 42) + "A"} {
		response := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, cabinetOrigin+path, strings.NewReader("unknown="+marker+"%"))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", cabinetOrigin)
		app.ServeHTTP(response, req)
		if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), "Код OAuth "+string(oauthQueryError)) ||
			strings.Contains(response.Body.String(), marker) {
			t.Fatal("malformed OAuth form did not give a private local diagnostic")
		}
	}
}

func TestIncomingOAuthAuthorizeLogin(t *testing.T) {
	for _, driver := range []string{"sqlite", "postgres"} {
		t.Run(driver, func(t *testing.T) {
			db, oauth, server := authorizeFixture(t, driver)
			owner, err := db.Register(t.Context(), "owner", cabinetPassword, "")
			if err != nil {
				t.Fatal(err)
			}
			link, err := db.SaveGrant(t.Context(), owner.ID, core.Grant{Kind: "link", Protected: true, Name: "Fixture"})
			if err != nil {
				t.Fatal(err)
			}
			resource := cabinetOrigin + "/mcp/" + link.Secret
			query := authorizeValues(resource).Encode() + "&extension="
			query += strings.Repeat("x", maxAuthorizeQuery-len(query))
			path := incomingAuthorizePath + "?" + query
			browser := cabinetClient(t, server)
			body, response := browser.request(http.MethodGet, path, "", nil, http.StatusOK)
			if strings.Contains(body, link.Secret) || strings.Contains(body, "original") ||
				response.Header.Get("Referrer-Policy") != "no-referrer" || response.Header.Get("Cache-Control") != "no-store" {
				t.Fatal("login response exposes authorization parameters or allows caching/referrers")
			}
			csrf := cabinetToken(t, body)
			form := cabinetCredentials("owner", csrf)
			form.Set("next", "//attacker.example/path")
			form.Set("oauth_continue", cabinetHiddenValue(t, body, "oauth_continue"))
			secondTab := browser.get(incomingAuthorizePath+"?"+authorizeValues(cabinetOrigin+"/mcp").Encode(), http.StatusOK)
			if cabinetToken(t, secondTab) != csrf || cabinetHiddenValue(t, secondTab, "oauth_continue") == form.Get("oauth_continue") {
				t.Fatal("second tab did not get its own continuation with the existing CSRF cookie")
			}
			browser.request(http.MethodPost, "/login", "https://attacker.example", form, http.StatusForbidden)

			outsider := cabinetClient(t, server)
			outsiderForm := cabinetCredentials("owner", cabinetToken(t, outsider.get("/login", http.StatusOK)))
			outsiderForm.Set("oauth_continue", form.Get("oauth_continue"))
			outsider.post("/login", outsiderForm, http.StatusBadRequest)
			modified := cabinetCredentials("owner", csrf)
			modified.Set("oauth_continue", "A"+form.Get("oauth_continue"))
			browser.post("/login", modified, http.StatusBadRequest)

			form.Set("password", "wrong")
			retry := browser.post("/login", form, http.StatusUnauthorized)
			if cabinetHiddenValue(t, retry, "oauth_continue") != form.Get("oauth_continue") {
				t.Fatal("login retry lost the authorization request")
			}
			form.Set("password", cabinetPassword)
			_, login := browser.request(http.MethodPost, "/login", cabinetOrigin, form, http.StatusSeeOther)
			_, outsideSession := outsider.login("owner")
			consentPath := login.Header.Get("Location")
			handle, ok := strings.CutPrefix(consentPath, incomingConsentPath)
			if !ok || len(handle) != 43 || strings.ContainsAny(handle, "/?&#") {
				t.Fatal("authorization did not produce an opaque consent URI")
			}
			var session string
			for _, cookie := range login.Cookies() {
				if cookie.Name == "__Host-bridge_session" {
					session = cookie.Value
				}
			}
			freshCSRF := cabinetToken(t, browser.get("/", http.StatusOK))
			if freshCSRF == csrf {
				t.Fatal("the login flow did not rotate the CSRF cookie")
			}
			if _, err := oauth.Consent(t.Context(), outsideSession, handle); err == nil {
				t.Fatal("another session could read the consent")
			}
			consent, err := oauth.Consent(t.Context(), session, handle)
			if err != nil || consent.LinkID != link.ID || consent.RedirectURI != testAuthorizeRedirect || consent.Resource != resource {
				t.Fatal("Core did not preserve request bindings")
			}
			decision, err := oauth.DecideConsent(t.Context(), session, handle, false, nil)
			if err != nil || decision.State != testAuthorizeState || decision.RedirectURI != testAuthorizeRedirect {
				t.Fatal("Core did not preserve exact client state")
			}
			_, second := browser.request(http.MethodGet, incomingAuthorizePath+"?"+authorizeValues(cabinetOrigin+"/mcp").Encode(), "", nil, http.StatusSeeOther)
			if second.Header.Get("Location") == consentPath || !strings.HasPrefix(second.Header.Get("Location"), incomingConsentPath) {
				t.Fatal("an authenticated retry did not create a separate pending request")
			}
		})
	}
}

func TestIncomingOAuthAuthorizeRequestValidation(t *testing.T) {
	db, oauth, server := authorizeFixture(t, "sqlite")
	browser := cabinetClient(t, server)
	for _, tc := range []struct {
		name, field, value, code string
	}{
		{"unregistered client", "client_id", "other", ""},
		{"unregistered redirect", "redirect_uri", "https://client.example.evil/callback", ""},
		{"exact redirect", "redirect_uri", "https://client.example/callback(v2)?dashboard=a/b&mode=(a)", ""},
		{"response type", "response_type", "token", "unsupported_response_type"},
		{"response mode", "response_mode", "form_post", "invalid_request"},
		{"resource", "resource", "https://attacker.example/mcp", "invalid_target"},
		{"absent resource", "resource", "", "invalid_target"},
		{"PKCE method", "code_challenge_method", "plain", "invalid_request"},
		{"PKCE challenge", "code_challenge", "abc", "invalid_request"},
		{"scope", "scope", "read\twrite", "invalid_scope"},
		{"state", "state", "invalid\nstate", "invalid_request"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q := authorizeValues(cabinetOrigin + "/mcp")
			if tc.value == "" {
				q.Del(tc.field)
			} else {
				q.Set(tc.field, tc.value)
			}
			if tc.code == "" {
				_, res := browser.request(http.MethodGet, incomingAuthorizePath+"?"+q.Encode(), "", nil, http.StatusBadRequest)
				if res.Header.Get("Location") != "" {
					t.Fatal("untrusted client or redirect generated a redirect")
				}
				return
			}
			_, res := browser.request(http.MethodGet, incomingAuthorizePath+"?"+q.Encode(), "", nil, http.StatusSeeOther)
			wantState := testAuthorizeState
			if tc.field == "state" {
				wantState = ""
			}
			checkAuthorizeError(t, res, tc.code, wantState)
		})
	}
	q := authorizeValues(cabinetOrigin + "/mcp").Encode()
	for _, extra := range []string{"&state=duplicate", "&redirect_uri=https://attacker.example", "&state=%ZZ", "&extension=" + strings.Repeat("x", maxAuthorizeQuery)} {
		_, res := browser.request(http.MethodGet, incomingAuthorizePath+"?"+q+extra, "", nil, http.StatusBadRequest)
		if res.Header.Get("Location") != "" {
			t.Fatal("malformed query redirected")
		}
	}
	browser.get("/oauth/%61uthorize?"+q, http.StatusNotFound)
	browser.get("/oauth//authorize?"+q, http.StatusNotFound)
	browser.request(http.MethodHead, incomingAuthorizePath+"?"+q, "", nil, http.StatusMethodNotAllowed)

	owner, err := db.Register(t.Context(), "owner", cabinetPassword, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SetSettings(t.Context(), owner.ID, core.Settings{Registration: "admin-create", PrivateMode: "deny"}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.AdminCreate(t.Context(), owner.ID, "other", cabinetPassword); err != nil {
		t.Fatal(err)
	}
	protected, err := db.SaveGrant(t.Context(), owner.ID, core.Grant{Kind: "link", Protected: true, Name: "Protected"})
	if err != nil {
		t.Fatal(err)
	}
	protectedPath := incomingAuthorizePath + "?" + authorizeValues(cabinetOrigin+"/mcp/"+protected.Secret).Encode()
	anon := cabinetClient(t, server)
	login := anon.get(protectedPath, http.StatusOK)
	form := cabinetCredentials("other", cabinetToken(t, login))
	form.Set("oauth_continue", cabinetHiddenValue(t, login, "oauth_continue"))
	body, rejected := anon.request(http.MethodPost, "/login", cabinetOrigin, form, http.StatusForbidden)
	wantLink := testAuthorizeRedirect + "&" + (url.Values{"error": {"access_denied"}, "state": {testAuthorizeState}, "iss": {cabinetOrigin}}).Encode()
	if rejected.Header.Get("Location") != "" || !strings.Contains(html.UnescapeString(body), `href="`+wantLink+`"`) ||
		!strings.Contains(body, `rel="noopener noreferrer"`) || strings.Contains(body, protected.Secret) {
		t.Fatal("a denied login continuation did not offer a safe link to the client")
	}
	browser.login("other")
	_, res := browser.request(http.MethodGet, protectedPath, "", nil, http.StatusSeeOther)
	checkAuthorizeError(t, res, "access_denied", testAuthorizeState)

	empty, err := db.NewIncomingOAuth(cabinetOrigin, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, disabled := range []*core.IncomingOAuth{nil, empty} {
		app, err := New(db, Config{PublicBaseURL: cabinetOrigin, IncomingOAuth: disabled})
		if err != nil {
			t.Fatal(err)
		}
		w := httptest.NewRecorder()
		app.ServeHTTP(w, httptest.NewRequest(http.MethodGet, incomingAuthorizePath+"?"+q, nil))
		if w.Code != http.StatusNotFound {
			t.Fatal("authorization route enabled without a client catalog")
		}
	}
	for _, origin := range []string{"http://bridge.example", "https://BRIDGE.example", "https://bridge.example:443", "https://different.example"} {
		if _, err := New(db, Config{PublicBaseURL: origin, IncomingOAuth: oauth}); err == nil {
			t.Fatal("OAuth enabled on a different or noncanonical cabinet origin")
		}
	}
	if _, err := New(cabinetDB(t, "sqlite", ""), Config{PublicBaseURL: cabinetOrigin, IncomingOAuth: oauth}); err == nil {
		t.Fatal("OAuth enabled on a different Core")
	}
}

func checkAuthorizeError(t *testing.T, res *http.Response, code, state string) {
	t.Helper()
	location := res.Header.Get("Location")
	if !strings.HasPrefix(location, testAuthorizeRedirect+"&") {
		t.Fatal("OAuth error did not preserve the exact registered redirect and existing query")
	}
	u, err := url.Parse(location)
	if err != nil || u.Query().Get("error") != code || u.Query().Get("state") != state || u.Query().Get("iss") != cabinetOrigin {
		t.Fatal("incorrect OAuth error response")
	}
}
