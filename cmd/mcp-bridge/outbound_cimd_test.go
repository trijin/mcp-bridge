package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"

	"mcp-bridge/internal/gateway"
)

func TestOutboundCIMDOrigin(t *testing.T) {
	for _, origin := range []string{"https://bridge-fixture.domain.com", "https://bridge-fixture.domain.com:8443", "https://8.8.8.8", "https://[2606:4700::1111]"} {
		if newOutboundCIMD(origin) == nil {
			t.Errorf("CIMD document unavailable for fixture origin %q", origin)
		}
	}
	for _, origin := range []string{
		"http://bridge-fixture.domain.com", "https://localhost", "https://bridge.localhost", "https://bridge.local", "https://bridge.home.arpa",
		"https://bridge", "https://bridge_example.com", "https://bridge..com", "https://bridge-fixture.domain.com.", "https://bridge-fixture.domain.com:0",
		"https://example.com", "https://fixture.example.net", "https://fixture.example.org", "https://fixture.in-addr.arpa",
		"https://127.0.0.1", "https://192.168.1.5", "https://169.254.169.254", "https://100.64.0.2", "https://[::1]", "https://[fd00::1]",
		"https://user@bridge-fixture.domain.com", "https://bridge-fixture.domain.com/path", "https://bridge-fixture.domain.com?", "https://bridge-fixture.domain.com#",
	} {
		if newOutboundCIMD(origin) != nil {
			t.Errorf("CIMD document unexpectedly enabled for %q", origin)
		}
	}
}

func TestOutboundCIMDRoute(t *testing.T) {
	const origin = "https://bridge-fixture.domain.com:8443"
	const host = "bridge-fixture.domain.com:8443"
	app, err := newHTTPHandlerWithGateway(origin, gateway.CoreBackend{OutboundCIMD: newOutboundCIMD(origin)}, nil, t.Context(), http.NotFoundHandler())
	if err != nil {
		t.Fatal(err)
	}
	request := func(method, target, requestHost string) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, target, nil)
		r.Host = requestHost
		r.Header.Set("Forwarded", "host=bridge-fixture.domain.com:8443;proto=https")
		r.Header.Set("X-Forwarded-Host", host)
		r.Header.Set("X-Forwarded-Proto", "https")
		r.Header.Set("Cookie", "bridge_session=fixture-private-cookie")
		r.Header.Set("Authorization", "Bearer fixture-private-token")
		r.Header.Set("Accept", "application/json")
		w := httptest.NewRecorder()
		app.ServeHTTP(w, r)
		return w
	}
	ok := request(http.MethodGet, gateway.OutboundCIMDPath, host)
	if ok.Code != http.StatusOK || ok.Header().Get("Content-Type") != "application/json" ||
		ok.Header().Get("Cache-Control") != "public, max-age=300" || ok.Header().Get("X-Content-Type-Options") != "nosniff" ||
		ok.Header().Get("Set-Cookie") != "" || ok.Header().Get("Location") != "" {
		t.Fatal("unexpected metadata response")
	}
	var got map[string]any
	if err := json.Unmarshal(ok.Body.Bytes(), &got); err != nil {
		t.Fatal("invalid metadata JSON", err)
	}
	want := map[string]any{
		"client_id":                             origin + gateway.OutboundCIMDPath,
		"client_name":                           "MCP Bridge",
		"redirect_uris":                         []any{origin + gateway.UpstreamOAuthCallbackPath},
		"grant_types":                           []any{"authorization_code", "refresh_token"},
		"response_types":                        []any{"code"},
		"token_endpoint_auth_method":            "none",
		"token_endpoint_auth_methods_supported": []any{"none"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatal("metadata contains missing or unexpected fields")
	}
	plain := httptest.NewRequest(http.MethodGet, gateway.OutboundCIMDPath, nil)
	plain.Host = host
	w := httptest.NewRecorder()
	app.ServeHTTP(w, plain)
	if w.Code != http.StatusOK || w.Body.String() != ok.Body.String() {
		t.Fatal("metadata depends on forwarded headers or credentials")
	}

	for _, tc := range []struct {
		method, path, host string
		status             int
	}{
		{http.MethodGet, gateway.OutboundCIMDPath, "wrong.example.com", http.StatusNotFound},
		{http.MethodGet, gateway.OutboundCIMDPath, "bridge-fixture.domain.com", http.StatusNotFound},
		{http.MethodGet, gateway.OutboundCIMDPath + "?", host, http.StatusNotFound},
		{http.MethodGet, gateway.OutboundCIMDPath + "?client_id=invalid", host, http.StatusNotFound},
		{http.MethodGet, "http://" + host + gateway.OutboundCIMDPath, host, http.StatusNotFound},
		{http.MethodGet, origin + gateway.OutboundCIMDPath, host, http.StatusNotFound},
		{http.MethodGet, gateway.OutboundCIMDPath + "/", host, http.StatusNotFound},
		{http.MethodGet, "/oauth//upstream/client-metadata.json", host, http.StatusNotFound},
		{http.MethodGet, "/oauth/unused/../upstream/client-metadata.json", host, http.StatusNotFound},
		{http.MethodGet, "/oauth/upstream/client%2dmetadata.json", host, http.StatusNotFound},
		{http.MethodGet, "/oauth%2Fupstream/client-metadata.json", host, http.StatusNotFound},
		{http.MethodPost, gateway.OutboundCIMDPath, host, http.StatusMethodNotAllowed},
		{http.MethodHead, gateway.OutboundCIMDPath, host, http.StatusMethodNotAllowed},
	} {
		w := request(tc.method, tc.path, tc.host)
		if w.Code != tc.status || w.Header().Get("Location") != "" || w.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("metadata guard returned %d for %s %s, expected %d", w.Code, tc.method, tc.path, tc.status)
		}
		if tc.status == http.StatusMethodNotAllowed && w.Header().Get("Allow") != http.MethodGet {
			t.Error("metadata route advertised an unsupported method")
		}
	}
}

func TestOutboundCIMDDisabledOriginDoesNotDisableApp(t *testing.T) {
	for _, origin := range []string{"http://bridge-fixture.domain.com", "https://127.0.0.1"} {
		app, err := newHTTPHandlerWithGateway(origin, gateway.CoreBackend{OutboundCIMD: newOutboundCIMD(origin)}, nil, t.Context(), http.NotFoundHandler())
		if err != nil {
			t.Fatal(err)
		}
		w := httptest.NewRecorder()
		app.ServeHTTP(w, httptest.NewRequest(http.MethodGet, origin+gateway.OutboundCIMDPath, nil))
		if w.Code != http.StatusNotFound || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("unsuitable origin exposed the CIMD route")
		}
		w = httptest.NewRecorder()
		app.ServeHTTP(w, httptest.NewRequest(http.MethodGet, origin+"/healthz", nil))
		if w.Code != http.StatusNoContent {
			t.Fatal("unsuitable CIMD origin disabled the application")
		}
	}
}

func TestOutboundCIMDCallbackAliases(t *testing.T) {
	const origin = "https://bridge-fixture.domain.com"
	backend := gateway.CoreBackend{OutboundCIMD: newOutboundCIMD(origin)}
	app, err := newHTTPHandlerWithGateway(origin, backend, nil, t.Context(), http.NotFoundHandler())
	if err != nil {
		t.Fatal(err)
	}
	for _, route := range []string{
		"/oauth/upstream/%63allback", "/oauth/upstream/./callback", "/oauth/upstream//callback",
		"/oauth/upstream/folder/../callback", "/oauth/upstream%2fextra/../callback",
	} {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, route+"?code=synthetic", nil)
		app.ServeHTTP(w, r)
		if w.Code != http.StatusNotFound || w.Header().Get("Location") != "" {
			t.Fatalf("callback alias %s redirected or reached the cabinet: %d", route, w.Code)
		}
	}
}
