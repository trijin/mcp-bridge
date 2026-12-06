package gateway

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"mcp-bridge/internal/core"
)

func TestUpstreamCIMDFlow(t *testing.T) {
	for _, driver := range []string{"sqlite", "postgres"} {
		t.Run(driver, func(t *testing.T) {
			dsn := filepath.Join(t.TempDir(), "cimd.db")
			if driver == "postgres" {
				dsn = catalogTestPostgres(t)
			}
			db, err := core.Open(t.Context(), core.Config{Driver: driver, DSN: dsn, Key: make([]byte, 32)})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { db.Close() })
			testUpstreamCIMDFlow(t, db)
		})
	}
}

// NewCIMDTestFlow is available only to the external HTTP cabinet test.
func NewCIMDTestFlow(backend CoreBackend, origin string, provider *httptest.Server) *UpstreamOAuthFlow {
	flow := NewUpstreamOAuthFlow(backend, origin)
	flow.client = func() *http.Client { return testOAuthCodeHTTPClient(provider, true) }
	return flow
}

func testUpstreamCIMDFlow(t *testing.T, db *core.Core) {
	t.Helper()
	ctx := t.Context()
	account, err := db.Register(ctx, "owner", "test-password-owner", "")
	if err != nil {
		t.Fatal(err)
	}
	owner := account.ID
	if err := db.SetSettings(ctx, owner, core.Settings{Registration: "open", PrivateMode: "deny"}); err != nil {
		t.Fatal(err)
	}
	otherAccount, err := db.Register(ctx, "other", "test-password-other", "")
	if err != nil {
		t.Fatal(err)
	}
	other := otherAccount.ID
	session, err := db.Login(ctx, "owner", "test-password-owner")
	if err != nil {
		t.Fatal(err)
	}
	otherSession, err := db.Login(ctx, "other", "test-password-other")
	if err != nil {
		t.Fatal(err)
	}
	var documentGets, codes, refreshes, registrations, redirected atomic.Int32
	var descriptor *OutboundCIMD
	doc := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		documentGets.Add(1)
		if r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
			t.Error("authorization server sent credentials to the public document")
		}
		descriptor.ServeHTTP(w, r)
	}))
	defer doc.Close()
	docURL, err := url.Parse(doc.URL)
	if err != nil {
		t.Fatal(err)
	}
	descriptor = NewOutboundCIMD(docURL)
	const (
		challenge = iota
		noCIMD
		noPublic
		noIssuerParameter
		noPKCE
		noCodeGrant
		wrongIssuer
		wrongResource
		noScope
		wideScope
		noRefreshGrant
		noRotation
		tokenRedirect
		discoveryRedirect
		requireJWKS
	)
	var variant atomic.Int32
	var challengeHash atomic.Pointer[string]
	var origin string
	provider := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mode := variant.Load()
		if r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
			t.Error("client credentials reached an OAuth or discovery endpoint")
		}
		switch r.URL.Path {
		case "/mcp":
			value := `Bearer resource_metadata="` + origin + `/resource"`
			if mode != noScope {
				value += `, scope="tools:read"`
			}
			w.Header().Set("WWW-Authenticate", value)
			w.WriteHeader(http.StatusUnauthorized)
		case "/resource":
			if mode == discoveryRedirect {
				http.Redirect(w, r, "/redirected-resource", http.StatusFound)
				return
			}
			resource := origin + "/mcp"
			if mode == wrongResource {
				resource += "/other"
			}
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"resource":%q,"authorization_servers":[%q]}`, resource, origin+"/tenant")
		case oauthServerWellKnown + "/tenant":
			issuer, method, pkce := origin+"/tenant", "none", "S256"
			grants := []string{"authorization_code", "refresh_token"}
			switch mode {
			case wrongIssuer:
				issuer += "/other"
			case noPublic:
				method = oauthClientBasic
			case noPKCE:
				pkce = "plain"
			case noCodeGrant:
				grants = nil
			case noRefreshGrant:
				grants = []string{"authorization_code"}
			}
			metadata := map[string]any{
				"issuer": issuer, "authorization_endpoint": origin + "/authorize", "token_endpoint": origin + "/token",
				"registration_endpoint": origin + "/registration", "grant_types_supported": grants,
				"response_types_supported": []string{"code"}, "token_endpoint_auth_methods_supported": []string{method},
				"code_challenge_methods_supported": []string{pkce}, "authorization_response_iss_parameter_supported": mode != noIssuerParameter,
			}
			if mode != noCIMD {
				metadata["client_id_metadata_document_supported"] = true
			}
			if grants == nil {
				delete(metadata, "grant_types_supported")
			}
			w.Header().Set("Content-Type", "application/json")
			if err := json.NewEncoder(w).Encode(metadata); err != nil {
				t.Error(err)
			}
		case "/authorize":
			query := r.URL.Query()
			id := query.Get("client_id")
			if id != doc.URL+OutboundCIMDPath || query.Get("redirect_uri") != doc.URL+UpstreamOAuthCallbackPath ||
				query.Get("resource") != origin+"/mcp" || query.Get("response_type") != "code" ||
				query.Get("code_challenge_method") != "S256" || query.Get("state") == "" {
				t.Error("unexpected authorization request")
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			resp, err := doc.Client().Get(id)
			if err != nil {
				t.Error(err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			defer resp.Body.Close()
			var metadata struct {
				ClientID  string          `json:"client_id"`
				Redirects []string        `json:"redirect_uris"`
				Grants    []string        `json:"grant_types"`
				Responses []string        `json:"response_types"`
				Method    string          `json:"token_endpoint_auth_method"`
				Methods   []string        `json:"token_endpoint_auth_methods_supported"`
				JWKS      json.RawMessage `json:"jwks"`
				JWKSURI   string          `json:"jwks_uri"`
			}
			if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "application/json" ||
				json.NewDecoder(resp.Body).Decode(&metadata) != nil || metadata.ClientID != id ||
				!slices.Equal(metadata.Redirects, []string{query.Get("redirect_uri")}) ||
				!slices.Equal(metadata.Grants, []string{"authorization_code", "refresh_token"}) ||
				!slices.Equal(metadata.Responses, []string{"code"}) || metadata.Method != oauthClientPublic ||
				!slices.Equal(metadata.Methods, []string{oauthClientPublic}) {
				t.Error("provider could not validate the published document")
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if mode == requireJWKS && len(metadata.JWKS) == 0 && metadata.JWKSURI == "" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			hash := query.Get("code_challenge")
			challengeHash.Store(&hash)
			w.WriteHeader(http.StatusNoContent)
		case "/token":
			if r.Method != http.MethodPost || r.ParseForm() != nil || r.PostForm.Get("client_id") != doc.URL+OutboundCIMDPath ||
				r.PostForm.Has("client_secret") || r.PostForm.Get("resource") != origin+"/mcp" {
				t.Error("unexpected token credentials or endpoint binding")
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			switch r.PostForm.Get("grant_type") {
			case "authorization_code":
				codes.Add(1)
				hash := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
				if got := challengeHash.Load(); got == nil || *got != base64.RawURLEncoding.EncodeToString(hash[:]) ||
					r.PostForm.Get("redirect_uri") != doc.URL+UpstreamOAuthCallbackPath || r.PostForm.Get("code") != "fixture-code" {
					t.Error("token exchange did not prove the accepted code and callback")
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				if mode == tokenRedirect {
					http.Redirect(w, r, "/redirected-token", http.StatusTemporaryRedirect)
					return
				}
				switch mode {
				case wideScope:
					fmt.Fprint(w, `{"access_token":"synthetic.code","token_type":"Bearer","scope":"tools:read tools:write"}`)
				case noScope:
					fmt.Fprint(w, `{"access_token":"synthetic.code","refresh_token":"fixture-refresh","token_type":"Bearer","expires_in":5}`)
				default:
					fmt.Fprint(w, `{"access_token":"synthetic.code","refresh_token":"fixture-refresh","token_type":"Bearer","scope":"tools:read","expires_in":5}`)
				}
			case "refresh_token":
				refreshes.Add(1)
				if r.PostForm.Get("refresh_token") != "fixture-refresh" || r.PostForm.Has("redirect_uri") ||
					(mode == noScope && r.PostForm.Has("scope")) ||
					(mode != noScope && r.PostForm.Get("scope") != "tools:read") {
					t.Error("refresh changed the grant or scope")
				}
				switch mode {
				case noScope:
					fmt.Fprint(w, `{"access_token":"synthetic.refresh","refresh_token":"rotated-refresh","token_type":"Bearer","scope":"tools:read","expires_in":3600}`)
				case noRotation:
					fmt.Fprint(w, `{"access_token":"synthetic.refresh","refresh_token":"fixture-refresh","token_type":"Bearer","expires_in":3600}`)
				default:
					fmt.Fprint(w, `{"access_token":"synthetic.refresh","refresh_token":"rotated-refresh","token_type":"Bearer","expires_in":3600}`)
				}
			default:
				t.Error("unexpected grant type")
				w.WriteHeader(http.StatusBadRequest)
			}
		case "/registration":
			registrations.Add(1)
			w.WriteHeader(http.StatusForbidden)
		case "/redirected-token", "/redirected-resource":
			redirected.Add(1)
			w.WriteHeader(http.StatusForbidden)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer provider.Close()
	origin = provider.URL
	client := func() *http.Client { return testOAuthCodeHTTPClient(provider, true) }
	backend := CoreBackend{DB: db, OutboundCIMD: descriptor, httpClient: client}
	flow := NewUpstreamOAuthFlow(backend, doc.URL)
	flow.client = client
	config, err := descriptor.EncodeUpstreamConfig(origin+"/mcp", origin+"/tenant", core.Upstream{})
	if err != nil {
		t.Fatal(err)
	}
	configured, err := db.SaveUpstream(ctx, owner, core.Upstream{
		Name: "CIMD", URL: origin + "/mcp", Transport: "streamable", Auth: "oauth", Secret: config,
	})
	if err != nil {
		t.Fatal(err)
	}
	current := func() core.Upstream {
		t.Helper()
		v, err := db.Upstream(ctx, owner, configured.ID)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	callback := func(f *UpstreamOAuthFlow) url.Values {
		t.Helper()
		target, err := f.Start(ctx, owner, session, configured.ID, current().AuthRevision)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := provider.Client().Get(target)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusNoContent {
			t.Fatalf("fixture authorization status %d", resp.StatusCode)
		}
		auth, err := url.Parse(target)
		if err != nil {
			t.Fatal(err)
		}
		if variant.Load() == noScope && auth.Query().Has("scope") {
			t.Fatal("omitted scope was filled by Bridge")
		}
		return url.Values{"state": {auth.Query().Get("state")}, "code": {"fixture-code"}, "iss": {origin + "/tenant"}}
	}
	for _, mode := range []int32{noCIMD, noPublic, noIssuerParameter, noPKCE, noCodeGrant, wrongIssuer, wrongResource, discoveryRedirect} {
		variant.Store(mode)
		if _, err := flow.Start(ctx, owner, session, configured.ID, current().AuthRevision); err != errOAuthCode {
			t.Fatalf("invalid capability %d accepted: %v", mode, err)
		}
	}
	variant.Store(challenge)
	for _, malformed := range []struct {
		path, host string
	}{
		{UpstreamOAuthCallbackPath, "wrong.example"},
		{UpstreamOAuthCallbackPath, docURL.Hostname()},
		{"/oauth/upstream/%63allback", docURL.Host},
		{doc.URL + UpstreamOAuthCallbackPath, docURL.Host},
	} {
		query := callback(flow)
		r := httptest.NewRequestWithContext(ctx, http.MethodGet, malformed.path+"?"+query.Encode(), nil)
		r.Host = malformed.host
		r.Header.Set("X-Forwarded-Host", docURL.Host)
		if _, err := flow.Complete(r, owner, session); err != errOAuthCode || codes.Load() != 0 {
			t.Fatalf("malformed callback reached token exchange: %v", err)
		}
	}
	blocked := NewUpstreamOAuthFlow(backend, doc.URL)
	blocked.client = func() *http.Client { return testOAuthCodeHTTPClient(provider, false) }
	if _, err := blocked.Start(ctx, owner, session, configured.ID, current().AuthRevision); err != errOAuthCode {
		t.Fatalf("blocked discovery accepted: %v", err)
	}
	wrongCallback := NewUpstreamOAuthFlow(backend, "https://different.example")
	if _, err := wrongCallback.Start(ctx, owner, session, configured.ID, current().AuthRevision); err != ErrUpstreamCIMDConfigChanged {
		t.Fatalf("mismatched callback accepted: %v", err)
	}
	params := callback(flow)
	if _, err := flow.Complete(upstreamOAuthTestCallback(ctx, flow, params.Encode()), other, otherSession); err != errOAuthCode {
		t.Fatalf("other owner reused the state: %v", err)
	}
	bad := url.Values{"state": {"different-state"}, "code": {params.Get("code")}, "iss": {params.Get("iss")}}
	if _, err := flow.Complete(upstreamOAuthTestCallback(ctx, flow, bad.Encode()), owner, session); err != errOAuthCode {
		t.Fatalf("wrong state accepted: %v", err)
	}
	variant.Store(requireJWKS)
	target, err := flow.Start(ctx, owner, session, configured.ID, current().AuthRevision)
	if err != nil {
		t.Fatal(err)
	}
	strict, err := provider.Client().Get(target)
	if err != nil {
		t.Fatal(err)
	}
	strict.Body.Close()
	if strict.StatusCode != http.StatusBadRequest || codes.Load() != 0 {
		t.Fatal("fixture requiring -03 JWKS accepted the public -00 profile")
	}
	variant.Store(challenge)
	params.Del("iss")
	if _, err := flow.Complete(upstreamOAuthTestCallback(ctx, flow, params.Encode()), owner, session); err != errOAuthCode {
		t.Fatalf("missing issuer accepted: %v", err)
	}
	params = callback(flow)
	params.Set("iss", origin+"/other")
	if _, err := flow.Complete(upstreamOAuthTestCallback(ctx, flow, params.Encode()), owner, session); err != errOAuthCode || codes.Load() != 0 {
		t.Fatalf("wrong issuer reached token exchange: %v", err)
	}
	params = callback(flow)
	revisionBefore := current()
	if err := db.ReauthorizeUpstream(ctx, owner, revisionBefore, revisionBefore.Secret); err != nil {
		t.Fatal(err)
	}
	if _, err := flow.Complete(upstreamOAuthTestCallback(ctx, flow, params.Encode()), owner, session); !errors.Is(err, core.ErrConflict) || codes.Load() != 0 {
		t.Fatalf("stale revision reached token exchange: %v", err)
	}
	for _, mode := range []int32{wideScope, tokenRedirect} {
		variant.Store(mode)
		if _, err := flow.Complete(upstreamOAuthTestCallback(ctx, flow, callback(flow).Encode()), owner, session); err != errOAuthCode || UpstreamOAuthReady(current()) {
			t.Fatalf("unsafe exchange adopted: %v", err)
		}
	}
	if codes.Load() != 2 || redirected.Load() != 0 {
		t.Fatal("token POST was not isolated to its exact endpoint")
	}
	variant.Store(noRefreshGrant)
	if _, err := flow.Complete(upstreamOAuthTestCallback(ctx, flow, callback(flow).Encode()), owner, session); err != nil {
		t.Fatal(err)
	}
	if value, ok := readUpstreamOAuth(current()); !ok || value.RefreshToken != "" {
		t.Fatal("refresh was saved without an advertised grant")
	}
	variant.Store(noScope)
	if _, err := flow.Complete(upstreamOAuthTestCallback(ctx, flow, callback(flow).Encode()), owner, session); err != nil {
		t.Fatal(err)
	}
	before := current()
	value, ok := readUpstreamOAuth(before)
	if !ok || !value.CIMD || value.AccessToken != "synthetic.code" || value.RefreshToken != "fixture-refresh" ||
		value.ClientID != descriptor.clientID || value.TokenEndpoint != origin+"/token" || len(value.Scopes) != 0 ||
		before.AuthRevision <= configured.AuthRevision {
		t.Fatal("durable CIMD authorization or unknown scope was lost")
	}
	movedOrigin, _ := url.Parse("https://moved.example")
	moved := NewOutboundCIMD(movedOrigin)
	params = callback(flow)
	flow.backend.OutboundCIMD = moved
	if _, err := flow.Complete(upstreamOAuthTestCallback(ctx, flow, params.Encode()), owner, session); err != ErrUpstreamCIMDConfigChanged || codes.Load() != 4 {
		t.Fatalf("changed descriptor reached token exchange: %v", err)
	}
	flow.backend.OutboundCIMD = descriptor
	for _, changed := range []*OutboundCIMD{nil, moved} {
		otherBackend := backend
		otherBackend.OutboundCIMD = changed
		changedFlow := NewUpstreamOAuthFlow(otherBackend, movedOrigin.String())
		changedFlow.client = client
		if _, err := changedFlow.Start(ctx, owner, session, before.ID, before.AuthRevision); err != ErrUpstreamCIMDConfigChanged {
			t.Fatalf("stale client started authorization: %v", err)
		}
		forwarded, err := otherBackend.upstreamWithFreshOAuth(ctx, owner, before)
		if err != nil || upstream(forwarded).Headers["Authorization"] != "Bearer synthetic.code" || refreshes.Load() != 0 {
			t.Fatalf("origin mismatch refreshed or stopped a valid bearer: %v", err)
		}
	}
	after, err := backend.upstreamWithFreshOAuth(ctx, owner, before)
	result, ok := readUpstreamOAuth(after)
	if err != nil || !ok || result.ClientID != descriptor.clientID || result.AccessToken != "synthetic.refresh" ||
		result.RefreshToken != "rotated-refresh" || !slices.Equal(result.Scopes, []string{"tools:read"}) || refreshes.Load() != 1 {
		t.Fatalf("refresh failed on the original origin: %v", err)
	}
	variant.Store(noRotation)
	if _, err := flow.Complete(upstreamOAuthTestCallback(ctx, flow, callback(flow).Encode()), owner, session); err != nil {
		t.Fatal(err)
	}
	unrotated, err := backend.upstreamWithFreshOAuth(ctx, owner, current())
	result, ok = readUpstreamOAuth(unrotated)
	if err != nil || !ok || result.RefreshToken != "" || result.AccessToken != "synthetic.code" || refreshes.Load() != 2 {
		t.Fatalf("unrotated response adopted or prior bearer lost: %v", err)
	}
	for _, expiry := range []time.Time{time.Now().Add(-time.Second), {}} {
		result.ExpiresAt = expiry
		body, err := json.Marshal(result)
		if err != nil {
			t.Fatal(err)
		}
		if err := db.ReauthorizeUpstream(ctx, owner, current(), string(body)); err != nil {
			t.Fatal(err)
		}
		otherBackend := backend
		otherBackend.OutboundCIMD = moved
		forwarded, err := otherBackend.upstreamWithFreshOAuth(ctx, owner, current())
		if err != nil || (upstream(forwarded).Headers["Authorization"] != "") != expiry.IsZero() || refreshes.Load() != 2 {
			t.Fatalf("changed descriptor altered the access-token expiry policy: %v", err)
		}
	}
	previous := current()
	replacement, err := moved.EncodeUpstreamConfig(previous.URL, value.Issuer, previous)
	var reset upstreamOAuthSecret
	if err != nil || json.Unmarshal([]byte(replacement), &reset) != nil || reset.ClientID != moved.clientID ||
		reset.AccessToken != "" || reset.RefreshToken != "" || !reset.CIMD || !reset.ExpiresAt.Equal(time.Time{}) {
		t.Fatalf("explicit new origin reused an old grant: %v", err)
	}
	next := previous
	next.Secret = replacement
	saved, err := db.SaveUpstreamIfCurrent(ctx, owner, next, previous)
	if err != nil || saved.AuthRevision <= previous.AuthRevision || UpstreamOAuthReady(saved) {
		t.Fatalf("explicit rebind did not invalidate the original grant: %v", err)
	}
	if registrations.Load() != 0 || documentGets.Load() == 0 {
		t.Fatal("CIMD did not stay on the document-based authorization path")
	}
}
