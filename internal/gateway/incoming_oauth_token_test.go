package gateway

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"mcp-bridge/internal/core"
)

func TestIncomingOAuthTokenHTTP(t *testing.T) {
	ctx := t.Context()
	db, owner, _ := incomingTestCore(t)
	const origin = "https://bridge.example:8443"
	const redirect = "https://client.example/callback?name=fixture%2Bclient&version=1"
	const otherRedirect = "https://client.example/another-callback"
	const verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	const mediaType = "application/x-www-form-urlencoded"
	oauth, err := db.NewIncomingOAuth(origin, []core.IncomingOAuthClient{
		{ID: "fixture+client", Name: "Fixture", RedirectURIs: []string{redirect, otherRedirect}},
		{ID: "another-client", Name: "Another fixture", RedirectURIs: []string{redirect}},
	})
	if err != nil {
		t.Fatal(err)
	}
	session, err := db.Login(ctx, "owner", "test-password-owner")
	if err != nil {
		t.Fatal(err)
	}
	newCode := func() string {
		t.Helper()
		consent, err := oauth.BeginConsent(ctx, session, core.IncomingOAuthRequest{
			ClientID: "fixture+client", RedirectURI: redirect, Resource: origin + "/mcp",
			ChallengeMethod: "S256", Challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
		})
		if err != nil {
			t.Fatal(err)
		}
		decision, err := oauth.DecideConsent(ctx, session, consent, true, &core.Policy{})
		if err != nil {
			t.Fatal(err)
		}
		return decision.Code
	}
	code := newCode()
	form := func() url.Values {
		return url.Values{
			"grant_type": {"authorization_code"}, "code": {code}, "client_id": {"fixture+client"},
			"redirect_uri": {redirect}, "resource": {origin + "/mcp"}, "code_verifier": {verifier},
		}
	}
	backend := CoreBackend{DB: db, IncomingOAuth: oauth}
	handler := NewMCPHandler(&backend, origin)
	request := func(t *testing.T, h http.Handler, method, path, contentType, body string, change func(*http.Request)) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, "https://untrusted.example"+path, strings.NewReader(body))
		r.Header.Set("X-Forwarded-Host", "other-untrusted.example")
		if contentType != "" {
			r.Header.Set("Content-Type", contentType)
		}
		if change != nil {
			change(r)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Pragma") != "no-cache" {
			t.Fatal("token response is missing cache controls")
		}
		return w
	}
	checkError := func(t *testing.T, w *httptest.ResponseRecorder, status int, code string) {
		t.Helper()
		if w.Code != status || w.Header().Get("Content-Type") != "application/json" ||
			strings.TrimSpace(w.Body.String()) != `{"error":"`+code+`"}` {
			t.Fatalf("unexpected token response, wanted %d %s, got status %d", status, code, w.Code)
		}
	}
	for _, test := range []struct {
		name, contentType, body string
		change                  func(*http.Request)
	}{
		{name: "no content type", body: form().Encode()},
		{name: "JSON", contentType: "application/json", body: form().Encode()},
		{name: "wrong charset", contentType: mediaType + "; charset=latin1", body: form().Encode()},
		{name: "duplicate content type", contentType: mediaType, body: form().Encode(), change: func(r *http.Request) {
			r.Header.Add("Content-Type", mediaType)
		}},
		{name: "duplicate field", contentType: mediaType, body: form().Encode() + "&%63ode="},
		{name: "duplicate extension", contentType: mediaType, body: form().Encode() + "&ext=a&ext=b"},
		{name: "invalid escape", contentType: mediaType, body: form().Encode() + "&ext=%"},
		{name: "invalid UTF-8", contentType: mediaType, body: form().Encode() + "&ext=%FF"},
		{name: "oversized body", contentType: mediaType, body: form().Encode() + "&ext=" + strings.Repeat("x", incomingTokenBodyLimit)},
		{name: "oversized streamed body", contentType: mediaType, body: form().Encode() + "&ext=" + strings.Repeat("x", incomingTokenBodyLimit), change: func(r *http.Request) {
			r.ContentLength = -1
		}},
		{name: "incomplete assertion", contentType: mediaType, body: form().Encode() + "&client_assertion=fixture"},
		{name: "mixed credentials", contentType: mediaType, body: form().Encode() + "&client_secret=fixture", change: func(r *http.Request) {
			r.SetBasicAuth("fixture", "fixture")
		}},
		{name: "multiple auth headers", contentType: mediaType, body: form().Encode(), change: func(r *http.Request) {
			r.SetBasicAuth("fixture", "fixture")
			r.Header.Add("Authorization", "Bearer fixture")
		}},
		{name: "unsupported auth header", contentType: mediaType, body: form().Encode(), change: func(r *http.Request) {
			r.Header.Set("Authorization", `Unknown fixture`)
		}},
		{name: "malformed auth header", contentType: mediaType, body: form().Encode(), change: func(r *http.Request) {
			r.Header.Set("Authorization", "Basic")
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			checkError(t, request(t, handler, http.MethodPost, incomingTokenPath, test.contentType, test.body, test.change),
				http.StatusBadRequest, "invalid_request")
		})
	}
	for _, bodyAuth := range []string{
		"&client_secret=fixture", "&client_assertion=fixture&client_assertion_type=urn%3Afixture",
	} {
		w := request(t, handler, http.MethodPost, incomingTokenPath, mediaType, form().Encode()+bodyAuth, nil)
		checkError(t, w, http.StatusBadRequest, "invalid_client")
		if w.Header().Get("WWW-Authenticate") != "" {
			t.Fatal("body credentials elicited an HTTP authentication challenge")
		}
	}
	for authorization, challenge := range map[string]string{
		"bAsIc Zml4dHVyZTpmaXh0dXJl": `Basic realm="oauth/token"`,
		"bEaReR fixture":             "Bearer",
	} {
		w := request(t, handler, http.MethodPost, incomingTokenPath, mediaType, form().Encode(), func(r *http.Request) {
			r.Header.Set("Authorization", authorization)
		})
		checkError(t, w, http.StatusUnauthorized, "invalid_client")
		if w.Header().Get("WWW-Authenticate") != challenge {
			t.Fatal("unexpected token authentication challenge")
		}
	}
	for key := range form() {
		missing := form()
		missing.Del(key)
		checkError(t, request(t, handler, http.MethodPost, incomingTokenPath, mediaType, missing.Encode(), nil), http.StatusBadRequest, "invalid_request")
	}
	checkError(t, request(t, handler, http.MethodPost, incomingTokenPath, mediaType, "grant_type=client_credentials", nil), http.StatusBadRequest, "unsupported_grant_type")
	w := request(t, handler, http.MethodGet, incomingTokenPath, "", "", nil)
	checkError(t, w, http.StatusMethodNotAllowed, "invalid_request")
	if w.Header().Get("Allow") != http.MethodPost {
		t.Fatal("token method restriction missing")
	}
	for _, path := range []string{"/oauth/%74oken", incomingTokenPath + "?", incomingTokenPath + "?code=fixture"} {
		if w := request(t, handler, http.MethodPost, path, mediaType, form().Encode(), nil); w.Code != http.StatusNotFound {
			t.Fatalf("noncanonical token endpoint returned status %d", w.Code)
		}
	}
	for _, h := range []http.Handler{
		NewMCPHandler(CoreBackend{DB: db}, origin),
		NewMCPHandler(CoreBackend{IncomingOAuth: oauth}, origin),
		NewMCPHandler(backend, "https://another-bridge.example"),
	} {
		if w := request(t, h, http.MethodPost, incomingTokenPath, mediaType, form().Encode(), nil); w.Code != http.StatusNotFound {
			t.Fatalf("disabled token endpoint returned status %d", w.Code)
		}
	}
	for key, value := range map[string]string{
		"code": strings.Repeat("A", 43), "client_id": "another-client", "redirect_uri": otherRedirect,
		"resource": "https://untrusted.example/mcp", "code_verifier": strings.Repeat("A", 43),
	} {
		changed := form()
		changed.Set(key, value)
		checkError(t, request(t, handler, http.MethodPost, incomingTokenPath, mediaType, changed.Encode(), nil), http.StatusBadRequest, "invalid_grant")
	}
	checkSuccess := func(w *httptest.ResponseRecorder) incomingTokenResponse {
		t.Helper()
		var response map[string]json.RawMessage
		var token incomingTokenResponse
		if w.Code != http.StatusOK || w.Header().Get("Content-Type") != "application/json" ||
			json.Unmarshal(w.Body.Bytes(), &response) != nil || len(response) != 5 ||
			json.Unmarshal(w.Body.Bytes(), &token) != nil || token.AccessToken == "" || token.RefreshToken == "" ||
			token.TokenType != "Bearer" || token.Scope == "" || token.ExpiresIn <= 0 || token.ExpiresIn > 15*60 {
			t.Fatalf("unexpected success response, got status %d", w.Code)
		}
		return token
	}
	post := func(values url.Values) *httptest.ResponseRecorder {
		return request(t, handler, http.MethodPost, incomingTokenPath, mediaType, values.Encode(), nil)
	}
	token := checkSuccess(request(t, handler, http.MethodPost, incomingTokenPath, mediaType+"; charset=UTF-8", form().Encode()+"&extension=fixture", nil))
	if token.Scope != "mcp offline_access" {
		t.Fatal("code exchange did not report the local refresh-capable scope")
	}
	if resolved, _, err := oauth.ResolveAccess(ctx, "", token.AccessToken); err != nil || resolved != owner {
		t.Fatal("issued token did not authorize the owner")
	}
	checkError(t, request(t, handler, http.MethodPost, incomingTokenPath, mediaType, form().Encode(), nil), http.StatusBadRequest, "invalid_grant")
	if _, _, err := oauth.ResolveAccess(ctx, "", token.AccessToken); !errors.Is(err, core.ErrDenied) {
		t.Fatal("verified replay did not revoke the issued token")
	}
	refresh := func(value string) url.Values {
		return url.Values{"grant_type": {"refresh_token"}, "client_id": {"fixture+client"},
			"resource": {origin + "/mcp"}, "refresh_token": {value}}
	}
	checkError(t, post(refresh(token.RefreshToken)), http.StatusBadRequest, "invalid_grant")

	code = newCode()
	token = checkSuccess(post(form()))
	for _, key := range []string{"client_id", "resource", "refresh_token"} {
		missing := refresh(token.RefreshToken)
		missing.Del(key)
		checkError(t, post(missing), http.StatusBadRequest, "invalid_request")
		duplicate := refresh(token.RefreshToken)
		duplicate.Add(key, "")
		checkError(t, post(duplicate), http.StatusBadRequest, "invalid_request")
	}
	for key, value := range map[string]string{
		"client_id": "another-client", "resource": origin + "/mcp/", "refresh_token": token.AccessToken,
	} {
		changed := refresh(token.RefreshToken)
		changed.Set(key, value)
		checkError(t, post(changed), http.StatusBadRequest, "invalid_grant")
	}
	scope := refresh(token.RefreshToken)
	scope.Set("scope", "offline_access")
	checkError(t, post(scope), http.StatusBadRequest, "invalid_scope")
	credentials := refresh(token.RefreshToken)
	credentials.Set("client_secret", "fixture")
	checkError(t, post(credentials), http.StatusBadRequest, "invalid_client")
	checkError(t, request(t, handler, http.MethodPost, incomingTokenPath, mediaType, refresh(token.RefreshToken).Encode(), func(r *http.Request) {
		r.SetBasicAuth("fixture", "fixture")
	}), http.StatusUnauthorized, "invalid_client")

	scope.Set("scope", "mcp")
	rotated := checkSuccess(post(scope))
	if rotated.AccessToken == token.AccessToken || rotated.RefreshToken == token.RefreshToken || rotated.Scope != "mcp" {
		t.Fatal("refresh did not issue a new pair")
	}
	for _, value := range []string{token.AccessToken, rotated.AccessToken} {
		if resolved, _, err := oauth.ResolveAccess(ctx, "", value); err != nil || resolved != owner {
			t.Fatal("ordinary rotation invalidated the owner's access before expiration")
		}
	}
	checkError(t, post(refresh(token.RefreshToken)), http.StatusBadRequest, "invalid_grant")
	checkError(t, post(refresh(rotated.RefreshToken)), http.StatusBadRequest, "invalid_grant")
	for _, value := range []string{token.AccessToken, rotated.AccessToken} {
		if _, _, err := oauth.ResolveAccess(ctx, "", value); !errors.Is(err, core.ErrDenied) {
			t.Fatal("refresh reuse did not revoke all family access")
		}
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	checkError(t, request(t, handler, http.MethodPost, incomingTokenPath, mediaType, form().Encode(), nil), http.StatusInternalServerError, "server_error")
}
