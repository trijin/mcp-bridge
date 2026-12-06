package gateway

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
)

func TestOAuthResourceDiscovery(t *testing.T) {
	const origin = "https://resource.example"
	const target = origin + "/tenant%2Fblue/mcp/?mode=read%2Fonly"
	const path = oauthResourceWellKnown + "/tenant%2Fblue/mcp?mode=read%2Fonly"
	const explicit = "/custom,metadata"
	const basic = `Basic realm="read, only"`
	bearer := `bEaReR RESOURCE_METADATA = "` + origin + explicit + `", scope="tools:read mcp"`
	document := func(resource string) string {
		return fmt.Sprintf(`{"resource":%q,"authorization_servers":["https://issuer.example","https://other.example/tenant"],"scopes_supported":["catalog"],"extension":true}`, resource)
	}
	for _, tc := range []struct {
		name, challenge, metadata, scope string
		probe, pathStatus                int
		requests                         []string
	}{
		{"header", basic + ", " + bearer, document(target), "tools:read mcp", 401, 0, []string{explicit}},
		{"path and challenge scope", `Bearer scope="tools:read"`, document(target), "tools:read", 401, 200, []string{path}},
		{"method fallback to path", "", document(target), "", 405, 200, []string{path}},
		{"root fallback", "", document(origin), "", 405, 404, []string{path, oauthResourceWellKnown}},
		{"root binds origin", "", document(origin + "/other"), "", 401, 404, []string{path, oauthResourceWellKnown}},
		{"wrong resource", bearer, document(origin), "", 401, 0, []string{explicit}},
		{"wrong department path", "", document(origin + "/elsewhere"), "", 401, 200, []string{path}},
		{"repeated param", bearer + `, Resource_Metadata="https://other.example/doc"`, "", "", 401, 0, nil},
		{"empty param", `Bearer resource_metadata=`, "", "", 401, 0, nil},
		{"malformed quote", `Bearer resource_metadata="unterminated`, "", "", 401, 0, nil},
		{"invalid header URL", `Bearer resource_metadata="/relative"`, "", "", 401, 0, nil},
		{"malformed issuers", "", `{"resource":"` + target + `","authorization_servers":[null]}`, "", 401, 200, []string{path}},
		{"query on issuer", "", `{"resource":"` + target + `","authorization_servers":["https://issuer.example/?"]}`, "", 401, 200, []string{path}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var requests []string
			client := oauthFixture(t, func(r *http.Request) (int, http.Header, string) {
				if r.URL.String() == target {
					if r.Header.Get("Accept") != "text/event-stream" {
						t.Fatal("expected SSE discovery GET")
					}
					return tc.probe, http.Header{"Www-Authenticate": {tc.challenge}}, ""
				}
				requests = append(requests, r.URL.RequestURI())
				if r.URL.RequestURI() == path && tc.pathStatus != 200 {
					return tc.pathStatus, nil, ""
				}
				return 200, http.Header{"Content-Type": {"application/json"}}, tc.metadata
			})
			found, err := discoverOAuthResource(t.Context(), client, target, nil)
			if !slices.Equal(requests, tc.requests) {
				t.Fatalf("requests = %q, want %q", requests, tc.requests)
			}
			ok := tc.name == "header" || tc.name == "path and challenge scope" || tc.name == "method fallback to path" || tc.name == "root fallback"
			if !ok {
				if err != errOAuthDiscovery {
					t.Fatalf("error = %v", err)
				}
				return
			}
			if err != nil || found.resource != target || found.challengeScope != tc.scope || !slices.Equal(found.scopes, []string{"catalog"}) || len(found.issuers) != 2 {
				t.Fatalf("metadata = %+v, %v", found, err)
			}
		})
	}
}

func TestOAuthResourceCanonicalOrigin(t *testing.T) {
	const canonical = "https://resource.example"
	for _, challenge := range []string{"", `Bearer resource_metadata="https://resource.example` + oauthResourceWellKnown + `"`} {
		var requests []string
		client := oauthFixture(t, func(r *http.Request) (int, http.Header, string) {
			requests = append(requests, r.URL.String())
			if len(requests) == 1 {
				return 401, http.Header{"Www-Authenticate": {challenge}}, ""
			}
			return 200, http.Header{"Content-Type": {"application/json"}},
				`{"resource":"https://resource.example","authorization_servers":["https://issuer.example"]}`
		})
		found, err := discoverOAuthResource(t.Context(), client, "HTTPS://RESOURCE.EXAMPLE/", nil)
		if err != nil || found.resource != canonical || !slices.Equal(requests, []string{canonical, canonical + oauthResourceWellKnown}) {
			t.Fatalf("metadata = %+v, requests = %q, error = %v", found, requests, err)
		}
	}
}

func TestOAuthResourceUsesNativeChallenge(t *testing.T) {
	const origin = "https://resource.example"
	const effectiveURL = origin + "/tenant/mcp"
	const metadataURL = "https://metadata.example/resource"
	client := oauthFixture(t, func(r *http.Request) (int, http.Header, string) {
		if r.URL.String() != metadataURL {
			t.Fatalf("expected only the advertised metadata request, got %s", r.URL)
		}
		return 200, http.Header{"Content-Type": {"application/json"}},
			`{"resource":"https://resource.example/tenant/mcp","authorization_servers":["https://issuer.example/t"]}`
	})
	nativeProbe, err := http.NewRequest(http.MethodPost, effectiveURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	challenge := &http.Response{
		StatusCode: http.StatusUnauthorized, Request: nativeProbe,
		Header: http.Header{"Www-Authenticate": {`Bearer resource_metadata="` + metadataURL + `"`}},
	}
	resource, err := discoverOAuthResource(t.Context(), client, origin+"/mcp", challenge)
	if err != nil || resource.resource != effectiveURL {
		t.Fatalf("resource = %+v, error = %v", resource, err)
	}
	challenge.Request, err = http.NewRequest(http.MethodPost, "https://other.example/tenant/mcp", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := discoverOAuthResource(t.Context(), client, origin+"/mcp", challenge); err != errOAuthDiscovery {
		t.Fatalf("challenge from a different origin: %v", err)
	}
}

func TestOAuthChallengeFieldsAndLimit(t *testing.T) {
	const discovery = `Bearer resource_metadata="https://resource.example/metadata", scope="tools:read"`
	params, err := oauthBearerChallenge([]string{`Negotiate abc=`, `Bearer realm="other"`, discovery, discovery})
	if err != nil || params["scope"] != "tools:read" || params["resource_metadata"] != "https://resource.example/metadata" {
		t.Fatalf("challenge = %q, error = %v", params, err)
	}
	if _, err := oauthBearerChallenge([]string{discovery, `Bearer scope="different"`}); err != errOAuthDiscovery {
		t.Fatalf("conflicting challenges: %v", err)
	}
	if _, err := oauthBearerChallenge([]string{strings.Repeat(" ", oauthChallengeLimit/2), strings.Repeat(" ", oauthChallengeLimit/2)}); err != errOAuthDiscovery {
		t.Fatalf("oversized combined header: %v", err)
	}
}

func TestOAuthIssuerDiscovery(t *testing.T) {
	const host = "https://issuer.example"
	for _, tc := range []struct {
		name, issuerPath   string
		requests           []string
		statuses           []int
		mismatch, unlisted bool
	}{
		{"RFC 8414", "/tenant%2Fone/", []string{oauthServerWellKnown + "/tenant%2Fone"}, []int{200}, false, false},
		{"OIDC insertion", "/tenant", []string{oauthServerWellKnown + "/tenant", oidcServerWellKnown + "/tenant"}, []int{405, 200}, false, false},
		{"OIDC appending", "/tenant/", []string{oauthServerWellKnown + "/tenant", oidcServerWellKnown + "/tenant", "/tenant" + oidcServerWellKnown}, []int{404, 410, 200}, false, false},
		{"origin", "/", []string{oauthServerWellKnown, oidcServerWellKnown}, []int{404, 200}, false, false},
		{"mismatch stops fallback", "/tenant", []string{oauthServerWellKnown + "/tenant"}, []int{200}, true, false},
		{"unlisted stops before network", "/tenant", nil, nil, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var requests []string
			issuer := host + tc.issuerPath
			client := oauthFixture(t, func(r *http.Request) (int, http.Header, string) {
				index := len(requests)
				requests = append(requests, r.URL.EscapedPath())
				if r.URL.Host != "issuer.example" || index >= len(tc.statuses) {
					t.Fatalf("unexpected metadata request %s", r.URL)
				}
				advertised := issuer
				if tc.mismatch {
					advertised += "/"
				}
				return tc.statuses[index], http.Header{"Content-Type": {"application/json"}}, fmt.Sprintf(
					`{"issuer":%q,"authorization_endpoint":"https://accounts.example/authorize","token_endpoint":"https://tokens.example/token","registration_endpoint":"https://tokens.example/register","response_types_supported":["code"],"grant_types_supported":["authorization_code"],"code_challenge_methods_supported":["S256"],"token_endpoint_auth_methods_supported":["none"],"authorization_response_iss_parameter_supported":true,"client_id_metadata_document_supported":true}`,
					advertised,
				)
			})
			resource := oauthResourceDiscovery{issuers: []string{issuer}}
			if tc.unlisted {
				resource.issuers = []string{issuer + "/"}
			}
			metadata, err := discoverOAuthIssuer(t.Context(), client, resource, issuer)
			if !slices.Equal(requests, tc.requests) {
				t.Fatalf("requests = %q, want %q", requests, tc.requests)
			}
			if tc.unlisted || tc.mismatch {
				if err != errOAuthDiscovery {
					t.Fatalf("error = %v", err)
				}
				return
			}
			if err != nil || metadata.issuer != issuer || metadata.tokenEndpoint != "https://tokens.example/token" ||
				!slices.Contains(metadata.pkceMethods, "S256") || !metadata.issuerParameter || !metadata.clientMetadataDocument {
				t.Fatalf("metadata = %+v, %v", metadata, err)
			}
		})
	}
}

func TestOAuthMalformedMetadata(t *testing.T) {
	const issuer = "https://issuer.example"
	const base = `{"issuer":"https://issuer.example","authorization_endpoint":"https://issuer.example/authorize","token_endpoint":"https://issuer.example/token","response_types_supported":["code"]`
	for _, tc := range []struct{ name, contentType, body string }{
		{"duplicate", "application/json", base + `,"issuer":"https://issuer.example"}`},
		{"case sensitive", "application/json", strings.Replace(base, `"issuer"`, `"Issuer"`, 1) + "}"},
		{"non JSON media", "text/plain", base + "}"},
		{"second object", "application/json", base + "} {}"},
		{"null optional endpoint", "application/json", base + `,"registration_endpoint":null}`},
		{"insecure endpoint", "application/json", strings.Replace(base, "https://issuer.example/token", "http://issuer.example/token", 1) + "}"},
		{"oversized body", "application/json", base + "}" + strings.Repeat(" ", oauthMetadataLimit)},
		{"invalid utf8", "application/json", base + `,"extension":"` + string([]byte{0xff}) + `"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			client := oauthFixture(t, func(r *http.Request) (int, http.Header, string) {
				calls++
				return http.StatusOK, http.Header{"Content-Type": {tc.contentType}}, tc.body
			})
			_, err := discoverOAuthIssuer(t.Context(), client, oauthResourceDiscovery{issuers: []string{issuer}}, issuer)
			if err != errOAuthDiscovery || calls != 1 {
				t.Fatalf("error = %v, calls = %d", err, calls)
			}
		})
	}
}

func TestOAuthDiscoveryNetworkPolicy(t *testing.T) {
	var hitUnexpected atomic.Bool
	other := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hitUnexpected.Store(true)
		w.WriteHeader(http.StatusNotFound)
	}))
	defer other.Close()
	var serverURL string
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for _, name := range []string{"Authorization", "Cookie", "Referer"} {
			if r.Header.Get(name) != "" {
				t.Errorf("unexpected discovery header %s", name)
			}
		}
		switch r.URL.Path {
		case "/start":
			http.Redirect(w, r, "/mcp", http.StatusFound)
		case "/mcp":
			w.Header().Set("Set-Cookie", "discovery=value")
			w.Header().Set("WWW-Authenticate", `Bearer resource_metadata="`+serverURL+`/metadata?hint=local"`)
			w.WriteHeader(http.StatusUnauthorized)
		case "/metadata":
			http.Redirect(w, r, "/document", http.StatusFound)
		case "/document":
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"resource":%q,"authorization_servers":[%q]}`, serverURL+"/mcp", serverURL)
		case oauthServerWellKnown:
			http.Redirect(w, r, other.URL+"/unexpected", http.StatusFound)
		default:
			t.Errorf("unexpected request path %q", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()
	serverURL = server.URL
	for _, allowLoopback := range []bool{false, true} {
		policy := func(context.Context) (NetworkPolicy, error) {
			p := NetworkPolicy{AllowPrivate: true}
			if allowLoopback {
				p.Allowed = []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}
			}
			return p, nil
		}
		client := oauthDiscoveryHTTPClient(policy)
		client.Transport.(*http.Transport).TLSClientConfig = server.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
		resource, err := discoverOAuthResource(t.Context(), client, server.URL+"/start?hint=local", nil)
		if !allowLoopback {
			if err != errOAuthDiscovery {
				t.Fatalf("loopback without exact policy rule: %v", err)
			}
			continue
		}
		if err != nil || resource.resource != server.URL+"/mcp" {
			t.Fatalf("allowed discovery = %+v, error = %v", resource, err)
		}
		if _, err := discoverOAuthIssuer(t.Context(), client, resource, server.URL); err != errOAuthDiscovery || hitUnexpected.Load() {
			t.Fatalf("cross-origin redirect: error = %v, followed = %t", err, hitUnexpected.Load())
		}
	}
}

func oauthFixture(t *testing.T, reply func(*http.Request) (int, http.Header, string)) *http.Client {
	t.Helper()
	return &http.Client{Transport: transportFunc(func(r *http.Request) (*http.Response, error) {
		if r.Method != http.MethodGet || r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
			t.Fatal("metadata request must be a credential-free GET")
		}
		status, headers, body := reply(r)
		response := httptest.NewRecorder()
		for name, values := range headers {
			response.Header()[name] = values
		}
		response.WriteHeader(status)
		_, _ = response.WriteString(body)
		result := response.Result()
		result.Request = r
		return result, nil
	})}
}
