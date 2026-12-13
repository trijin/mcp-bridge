package gateway

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"mcp-bridge/internal/core"
)

func TestIncomingOAuthDiscoveryHTTP(t *testing.T) {
	db, owner, _ := incomingTestCore(t)
	const origin = "https://bridge.example:8443"
	const protectedPrefix = "/.well-known/oauth-protected-resource"
	const issuerPath = "/.well-known/oauth-authorization-server"
	oauth, err := db.NewIncomingOAuth(origin, []core.IncomingOAuthClient{{
		ID: "fixture-client", Name: "Fixture", RedirectURIs: []string{"https://client.example/callback"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	protected := incomingGrant(t, db, owner, "link", true, core.Policy{})
	public := incomingGrant(t, db, owner, "link", false, core.Policy{})
	token := incomingGrant(t, db, owner, "token", false, core.Policy{})
	backend := CoreBackend{DB: db, IncomingOAuth: oauth}
	handler := NewMCPHandler(&backend, origin)
	request := func(h http.Handler, method, path, authorization string, status int) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, "https://untrusted.example"+path, nil)
		r.Header.Set("X-Forwarded-Host", "other-untrusted.example")
		if authorization != "" {
			r.Header.Set("Authorization", authorization)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != status || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("got status %d and Cache-Control %q, want status %d and no-store", w.Code, w.Header().Get("Cache-Control"), status)
		}
		return w
	}
	metadata := func(w *httptest.ResponseRecorder, want map[string]any) {
		t.Helper()
		var got map[string]any
		if w.Header().Get("Content-Type") != "application/json" || json.Unmarshal(w.Body.Bytes(), &got) != nil ||
			!reflect.DeepEqual(got, want) {
			t.Fatal("unexpected discovery metadata")
		}
	}
	linkPath := "/mcp/" + protected.Secret
	for _, path := range []string{"/mcp", linkPath} {
		metadata(request(handler, http.MethodGet, protectedPrefix+path, "", http.StatusOK), map[string]any{
			"resource": origin + path, "authorization_servers": []any{origin}, "bearer_methods_supported": []any{"header"},
		})
		for _, auth := range []string{"", "Bearer unknown", "Basic malformed"} {
			w := request(handler, http.MethodPost, path, auth, http.StatusUnauthorized)
			want := `Bearer resource_metadata="` + origin + protectedPrefix + path + `"`
			if w.Header().Get("WWW-Authenticate") != want {
				t.Fatal("incorrect discovery challenge")
			}
		}
	}
	metadata(request(handler, http.MethodGet, issuerPath, "", http.StatusOK), map[string]any{
		"issuer": origin, "authorization_endpoint": origin + "/oauth/authorize", "token_endpoint": origin + "/oauth/token",
		"response_types_supported": []any{"code"}, "response_modes_supported": []any{"query"}, "grant_types_supported": []any{"authorization_code", "refresh_token"},
		"scopes_supported":                      []any{"mcp", "offline_access"},
		"token_endpoint_auth_methods_supported": []any{"none"}, "code_challenge_methods_supported": []any{"S256"},
		"authorization_response_iss_parameter_supported": true,
	})
	w := request(handler, http.MethodPost, protectedPrefix+linkPath, "", http.StatusMethodNotAllowed)
	if w.Header().Get("Allow") != http.MethodGet {
		t.Fatal("metadata method restriction missing")
	}
	bareChallenge := func(h http.Handler, path, auth string) {
		t.Helper()
		w := request(h, http.MethodPost, path, auth, http.StatusUnauthorized)
		if w.Header().Get("WWW-Authenticate") != "Bearer" {
			t.Fatal("unexpected OAuth discovery challenge")
		}
	}
	for _, path := range []string{
		"", "/mcp/", "/mcp/" + public.Secret, "/mcp/" + token.Secret, "/mcp/" + strings.Repeat("A", 43),
		"/mcp/" + strings.Repeat("A", 4096), "/%6dcp", linkPath + "/other", linkPath + "?", linkPath + "?other=value",
	} {
		request(handler, http.MethodGet, protectedPrefix+path, "", http.StatusNotFound)
	}
	for _, path := range []string{"/%6dcp", "/mcp/" + public.Secret, "/mcp/" + token.Secret, "/mcp/" + strings.Repeat("A", 43)} {
		bareChallenge(handler, path, "Basic malformed")
	}
	bareChallenge(handler, "/mcp?", "")
	bareChallenge(handler, linkPath+"?sessionid=fixture", "Bearer unknown")

	protected.Disabled = true
	if _, err := db.SaveGrant(t.Context(), owner, protected); err != nil {
		t.Fatal(err)
	}
	request(handler, http.MethodGet, protectedPrefix+linkPath, "", http.StatusNotFound)
	bareChallenge(handler, linkPath, "")

	otherDB, _, _ := incomingTestCore(t)
	emptyOAuth, err := db.NewIncomingOAuth(origin, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, unavailable := range []http.Handler{
		NewMCPHandler(CoreBackend{DB: db}, origin),
		NewMCPHandler(CoreBackend{DB: db, IncomingOAuth: emptyOAuth}, origin),
		NewMCPHandler(CoreBackend{DB: otherDB, IncomingOAuth: oauth}, origin),
		NewMCPHandler(backend, "https://different.example"),
	} {
		request(unavailable, http.MethodGet, issuerPath, "", http.StatusNotFound)
		request(unavailable, http.MethodGet, protectedPrefix+"/mcp", "", http.StatusNotFound)
		bareChallenge(unavailable, "/mcp", "")
	}
}
