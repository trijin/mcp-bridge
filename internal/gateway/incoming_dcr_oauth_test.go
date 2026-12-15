package gateway

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"mcp-bridge/internal/core"
)

func TestIncomingDCROAuthTokenAndOpenSession(t *testing.T) {
	ctx := t.Context()
	db, _, _ := incomingTestCore(t)
	const origin = "https://bridge.example:8443"
	const callback = "https://client.example/callback"
	o, err := db.NewIncomingOAuth(origin, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := o.SetIncomingDCREnabled(ctx, true); err != nil {
		t.Fatal(err)
	}
	client, err := o.RegisterIncomingDCRClient(ctx, []byte(`{"redirect_uris":["https://client.example/callback"],"token_endpoint_auth_method":"none","grant_types":["authorization_code","refresh_token"]}`))
	if err != nil {
		t.Fatal(err)
	}
	session, err := db.Login(ctx, "owner", "test-password-owner")
	if err != nil {
		t.Fatal(err)
	}
	handle, err := o.BeginConsent(ctx, session, core.IncomingOAuthRequest{
		ClientID: client.ID, RedirectURI: callback, Resource: origin + "/mcp",
		ChallengeMethod: "S256", Challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
		DCR: &core.IncomingDCRBinding{Issuer: origin, ClientID: client.ID},
	})
	if err != nil {
		t.Fatal(err)
	}
	decision, err := o.DecideConsent(ctx, session, handle, true, &core.Policy{})
	if err != nil {
		t.Fatal(err)
	}
	handler, shutdown := NewManagedMCPHandler(CoreBackend{DB: db, IncomingOAuth: o}, origin)
	cleanupStatefulCatalogTestHandler(t, shutdown)
	form := url.Values{
		"grant_type": {"authorization_code"}, "client_id": {client.ID}, "resource": {origin + "/mcp"}, "code": {decision.Code},
		"redirect_uri": {callback}, "code_verifier": {"dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"},
	}
	post := func(authority string, values url.Values, want int) incomingTokenResponse {
		t.Helper()
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodPost, authority+incomingTokenPath, strings.NewReader(values.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		handler.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("token status = %d, want %d", w.Code, want)
		}
		var token incomingTokenResponse
		if want == http.StatusOK {
			if err := json.Unmarshal(w.Body.Bytes(), &token); err != nil || token.Scope != "mcp offline_access" || token.RefreshToken == "" {
				t.Fatal("invalid DCR token response", err)
			}
		}
		return token
	}
	post("https://bridge.example", form, http.StatusNotFound)
	post("http://bridge.example:8443", form, http.StatusNotFound)
	post("https://user@bridge.example:8443", form, http.StatusNotFound)
	pair := post(origin, form, http.StatusOK)
	form.Del("code")
	form.Del("redirect_uri")
	form.Del("code_verifier")
	form.Set("grant_type", "refresh_token")
	form.Set("refresh_token", pair.RefreshToken)
	rotated := post(origin, form, http.StatusOK)

	server := httptest.NewServer(handler)
	defer server.Close()
	endpoint := server.URL + "/mcp"
	mcpSession := statefulCatalogTestSession(t, endpoint, rotated.AccessToken, true)
	statefulCatalogTestInitialize(t, endpoint, rotated.AccessToken, mcpSession)
	const list = `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`
	if response, _ := statefulCatalogTestPost(t, endpoint, rotated.AccessToken, mcpSession, list); response.StatusCode != http.StatusOK {
		t.Fatalf("open session rejected DCR bearer: %d", response.StatusCode)
	}
	form.Set("refresh_token", rotated.RefreshToken)
	if err := db.RevokeIncomingDCRClient(ctx, client.ID); err != nil {
		t.Fatal(err)
	}
	post(origin, form, http.StatusBadRequest)
	if response, _ := statefulCatalogTestPost(t, endpoint, rotated.AccessToken, mcpSession, list); response.StatusCode != http.StatusUnauthorized {
		t.Fatalf("open session accepted revoked DCR bearer: %d", response.StatusCode)
	}
}
