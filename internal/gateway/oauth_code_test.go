package gateway

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const testOAuthRedirect = "https://bridge.example/oauth/upstream/callback"

func testOAuthCodeInputs(origin, method string) (oauthResourceDiscovery, oauthServerDiscovery, oauthRegisteredClient) {
	const resource = "https://resource.example/tenant/mcp?mode=read"
	issuer := origin + "/tenant"
	client := oauthRegisteredClient{id: "test client:demo+", issuer: issuer, resource: resource, authMethod: method}
	if method != oauthClientPublic {
		client.secret = "synthetic secret &: +"
	}
	return oauthResourceDiscovery{
		resource: resource, issuers: []string{"https://other.example", issuer}, challengeScope: "mcp read:tools", scopes: []string{"catalog"},
	}, oauthServerDiscovery{
		issuer: issuer, authorizationEndpoint: origin + "/authorize?tenant=demo&view=%2f&flag", tokenEndpoint: origin + "/token?tenant=demo",
		pkceMethods: []string{"plain", "S256"}, responseTypes: []string{"code"}, issuerParameter: true,
		tokenAuthMethods: []string{method},
	}, client
}

func testOAuthCodePlan(t *testing.T, origin, method string) oauthCodePlan {
	t.Helper()
	resource, server, creds := testOAuthCodeInputs(origin, method)
	plan, err := prepareOAuthCode(resource, server, creds, testOAuthRedirect)
	if err != nil {
		t.Fatal(err)
	}
	return plan
}

func testOAuthCallback(plan oauthCodePlan) url.Values {
	return url.Values{"code": {"synthetic authorization code: +"}, "state": {plan.state}, "iss": {plan.client.issuer}}
}

func TestOAuthCodePlanPrerequisites(t *testing.T) {
	for _, test := range []struct {
		name   string
		change func(*oauthResourceDiscovery, *oauthServerDiscovery, *oauthRegisteredClient, *string)
	}{
		{"different client issuer", func(_ *oauthResourceDiscovery, _ *oauthServerDiscovery, c *oauthRegisteredClient, _ *string) {
			c.issuer += "/"
		}},
		{"different client resource", func(_ *oauthResourceDiscovery, _ *oauthServerDiscovery, c *oauthRegisteredClient, _ *string) {
			c.resource += "more"
		}},
		{"unadvertised issuer", func(r *oauthResourceDiscovery, _ *oauthServerDiscovery, _ *oauthRegisteredClient, _ *string) {
			r.issuers = nil
		}},
		{"issuer parameter unsupported", func(_ *oauthResourceDiscovery, s *oauthServerDiscovery, _ *oauthRegisteredClient, _ *string) {
			s.issuerParameter = false
		}},
		{"only plain PKCE", func(_ *oauthResourceDiscovery, s *oauthServerDiscovery, _ *oauthRegisteredClient, _ *string) {
			s.pkceMethods = []string{"plain"}
		}},
		{"unsupported grant", func(_ *oauthResourceDiscovery, s *oauthServerDiscovery, _ *oauthRegisteredClient, _ *string) {
			s.grantTypes = []string{"implicit"}
		}},
		{"unsupported response type", func(_ *oauthResourceDiscovery, s *oauthServerDiscovery, _ *oauthRegisteredClient, _ *string) {
			s.responseTypes = []string{"token"}
		}},
		{"unadvertised client method", func(_ *oauthResourceDiscovery, s *oauthServerDiscovery, _ *oauthRegisteredClient, _ *string) {
			s.tokenAuthMethods = nil
		}},
		{"unexpected client secret", func(_ *oauthResourceDiscovery, _ *oauthServerDiscovery, c *oauthRegisteredClient, _ *string) {
			c.secret = "synthetic"
		}},
		{"wrong callback scheme", func(_ *oauthResourceDiscovery, _ *oauthServerDiscovery, _ *oauthRegisteredClient, r *string) {
			*r = "http://bridge.example/oauth/upstream/callback"
		}},
		{"callback query", func(_ *oauthResourceDiscovery, _ *oauthServerDiscovery, _ *oauthRegisteredClient, r *string) {
			*r += "?fixed=1"
		}},
		{"conflicting authorization query", func(_ *oauthResourceDiscovery, s *oauthServerDiscovery, _ *oauthRegisteredClient, _ *string) {
			s.authorizationEndpoint += "&resource=test"
		}},
		{"request object", func(_ *oauthResourceDiscovery, s *oauthServerDiscovery, _ *oauthRegisteredClient, _ *string) {
			s.authorizationEndpoint += "&request_uri=https%3A%2F%2Fissuer.example%2Ft"
		}},
		{"different response mode", func(_ *oauthResourceDiscovery, s *oauthServerDiscovery, _ *oauthRegisteredClient, _ *string) {
			s.authorizationEndpoint += "&response_mode=form_post"
		}},
		{"conflicting token query", func(_ *oauthResourceDiscovery, s *oauthServerDiscovery, _ *oauthRegisteredClient, _ *string) {
			s.tokenEndpoint += "&client_secret=test"
		}},
		{"client assertion", func(_ *oauthResourceDiscovery, s *oauthServerDiscovery, _ *oauthRegisteredClient, _ *string) {
			s.tokenEndpoint += "&client_assertion=test"
		}},
		{"malformed challenged scope", func(r *oauthResourceDiscovery, _ *oauthServerDiscovery, _ *oauthRegisteredClient, _ *string) {
			r.challengeScope = "mcp\tread:tools"
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			resource, server, client := testOAuthCodeInputs("https://issuer.example", oauthClientPublic)
			redirect := testOAuthRedirect
			test.change(&resource, &server, &client, &redirect)
			if _, err := prepareOAuthCode(resource, server, client, redirect); err != errOAuthCode {
				t.Fatalf("plan error = %v", err)
			}
		})
	}

	resource, server, client := testOAuthCodeInputs("https://issuer.example", oauthClientBasic)
	resource.challengeScope = ""
	server.tokenAuthMethods = nil
	plan, err := prepareOAuthCode(resource, server, client, testOAuthRedirect)
	if err != nil {
		t.Fatal(err)
	}
	authorization, err := url.Parse(plan.authorizationURL)
	if err != nil || authorization.Query().Get("scope") != "catalog" {
		t.Fatalf("resource scope fallback: %v", err)
	}
	resource.scopes = nil
	plan, err = prepareOAuthCode(resource, server, client, testOAuthRedirect)
	if err != nil {
		t.Fatal(err)
	}
	authorization, err = url.Parse(plan.authorizationURL)
	if err != nil || authorization.Query().Has("scope") {
		t.Fatalf("missing scope should be omitted: %v", err)
	}
}

func TestOAuthCodeExchange(t *testing.T) {
	for _, method := range []string{oauthClientPublic, oauthClientBasic, oauthClientPost} {
		t.Run(method, func(t *testing.T) {
			var plan oauthCodePlan
			var authorization url.Values
			var calls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if r.Method != http.MethodPost || r.URL.Path != "/token" || r.URL.Query().Get("tenant") != "demo" ||
					r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" || r.Header.Get("Accept") != "application/json" ||
					r.Header.Get("Cookie") != "" || r.Header.Get("Referer") != "" || r.ParseForm() != nil {
					t.Error("invalid token request")
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				for field, want := range map[string]string{
					"grant_type": "authorization_code", "redirect_uri": authorization.Get("redirect_uri"),
					"resource": authorization.Get("resource"), "code": testOAuthCallback(plan).Get("code"), "code_verifier": plan.verifier,
				} {
					if values := r.PostForm[field]; len(values) != 1 || values[0] != want {
						t.Errorf("invalid token request field %s", field)
					}
				}
				proof := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
				if base64.RawURLEncoding.EncodeToString(proof[:]) != authorization.Get("code_challenge") {
					t.Error("S256 verifier did not match authorization request")
				}
				id, secret, basic := r.BasicAuth()
				switch method {
				case oauthClientPublic:
					if r.Header.Get("Authorization") != "" || r.PostForm.Has("client_secret") || r.PostForm.Get("client_id") != plan.client.id {
						t.Error("public client credentials were not isolated")
					}
				case oauthClientBasic:
					if !basic || id != url.QueryEscape(plan.client.id) || secret != url.QueryEscape(plan.client.secret) ||
						r.PostForm.Has("client_id") || r.PostForm.Has("client_secret") {
						t.Error("invalid Basic client credentials")
					}
				case oauthClientPost:
					if r.Header.Get("Authorization") != "" || r.PostForm.Get("client_id") != plan.client.id ||
						r.PostForm.Get("client_secret") != plan.client.secret {
						t.Error("invalid POST client credentials")
					}
				}
				w.Header().Set("Content-Type", "application/json; charset=utf-8")
				fmt.Fprint(w, `{"access_token":"synthetic.access","token_type":"bearer","scope":"read:tools mcp","expires_in":3600,"refresh_token":"synthetic-refresh","extension":true}`)
			}))
			defer server.Close()
			plan = testOAuthCodePlan(t, server.URL, method)
			again := testOAuthCodePlan(t, server.URL, method)
			u, err := url.Parse(plan.authorizationURL)
			if err != nil {
				t.Fatal(err)
			}
			authorization = u.Query()
			if u.Path != "/authorize" || !strings.HasPrefix(u.RawQuery, "tenant=demo&view=%2f&flag&") || authorization.Get("redirect_uri") != testOAuthRedirect ||
				authorization.Get("client_id") != plan.client.id || authorization.Get("state") != plan.state ||
				authorization.Get("scope") != "mcp read:tools" || authorization.Get("resource") != plan.client.resource ||
				authorization.Get("code_challenge_method") != "S256" || authorization.Get("response_type") != "code" ||
				authorization.Has("client_secret") || authorization.Has("code_verifier") ||
				len(plan.state) != 43 || len(plan.verifier) != 43 || plan.state == again.state || plan.verifier == again.verifier {
				t.Fatal("invalid browser authorization parameters")
			}
			tokens, err := plan.exchange(t.Context(), testOAuthCodeHTTPClient(server, true), testOAuthCallback(plan).Encode())
			if err != nil || tokens.access != "synthetic.access" || tokens.refresh != "synthetic-refresh" ||
				tokens.expiresIn != time.Hour || !slices.Equal(tokens.scopes, []string{"read:tools", "mcp"}) || calls.Load() != 1 {
				t.Fatalf("exchange failed with %d token requests, error = %v", calls.Load(), err)
			}
		})
	}
}

func TestOAuthCodeCallbackRejectsBeforeNetwork(t *testing.T) {
	plan := testOAuthCodePlan(t, "https://issuer.example", oauthClientPublic)
	client := &http.Client{Transport: transportFunc(func(*http.Request) (*http.Response, error) {
		t.Fatal("invalid callback reached the token server")
		return nil, nil
	})}
	valid := testOAuthCallback(plan)
	for _, raw := range []string{
		"", "code=test&state=" + plan.state, valid.Encode() + "&iss=https://other.example",
		valid.Encode() + "&code=duplicate", valid.Encode() + "&state=duplicate", valid.Encode() + "&error=access_denied",
		valid.Encode() + "&bad=%FF%", valid.Encode() + strings.Repeat("x", oauthCallbackLimit),
	} {
		if _, err := plan.exchange(t.Context(), client, raw); err != errOAuthCode {
			t.Fatalf("callback error = %v", err)
		}
	}
	for k, values := range map[string][]string{
		"iss": {plan.client.issuer + "/", ""}, "state": {"different"}, "code": {"", "unexpected\ncontrol"},
	} {
		for _, value := range values {
			params := testOAuthCallback(plan)
			params.Set(k, value)
			if _, err := plan.exchange(t.Context(), client, params.Encode()); err != errOAuthCode {
				t.Fatalf("callback error for %s = %v", k, err)
			}
		}
	}
}

func TestOAuthCodeExchangeUsesPolicyWithoutRedirectOrRetry(t *testing.T) {
	for _, status := range []int{http.StatusFound, http.StatusTemporaryRedirect, http.StatusTooManyRequests, http.StatusServiceUnavailable} {
		t.Run(strconv.Itoa(status), func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/token" {
					t.Error("token request followed a redirect")
					return
				}
				calls.Add(1)
				w.Header().Set("Location", "/next")
				w.Header().Set("Retry-After", "0")
				w.WriteHeader(status)
			}))
			defer server.Close()
			plan := testOAuthCodePlan(t, server.URL, oauthClientBasic)
			query := testOAuthCallback(plan).Encode()
			if _, err := plan.exchange(t.Context(), testOAuthCodeHTTPClient(server, false), query); err != errOAuthCode || calls.Load() != 0 {
				t.Fatalf("blocked target exchange: %v, requests = %d", err, calls.Load())
			}
			if _, err := plan.exchange(t.Context(), testOAuthCodeHTTPClient(server, true), query); err != errOAuthCode || calls.Load() != 1 {
				t.Fatalf("failed exchange: %v, requests = %d", err, calls.Load())
			}
		})
	}
}

func TestOAuthCodeTokenResponseValidation(t *testing.T) {
	plan := testOAuthCodePlan(t, "https://issuer.example", oauthClientPublic)
	exchange := func(body string) (oauthCodeTokens, error) {
		client := &http.Client{Transport: transportFunc(func(req *http.Request) (*http.Response, error) {
			r := httptest.NewRecorder()
			r.Header().Set("Content-Type", "application/json")
			fmt.Fprint(r, body)
			resp := r.Result()
			resp.Request = req
			return resp, nil
		})}
		return plan.exchange(t.Context(), client, testOAuthCallback(plan).Encode())
	}
	const prefix = `{"access_token":"synthetic","token_type":"Bearer"`
	for _, response := range []string{
		prefix + `,"access_token":"duplicate"}`, prefix + `,"error":"server_error"}`, prefix + `,"expires_in":0}`,
		prefix + `,"expires_in":null}`, prefix + `,"expires_in":"42"}`, prefix + `,"expires_in":9223372037}`,
		prefix + `,"scope":"mcp"}`, prefix + `,"scope":" mcp read:tools"}`, prefix + `,"refresh_token":null}`,
		`{"access_token":"synthetic","token_type":"DPoP"}`, `{"access_token":"invalid\r\n","token_type":"Bearer"}`,
		prefix + "}" + strings.Repeat(" ", oauthMetadataLimit),
	} {
		if tokens, err := exchange(response); err != errOAuthCode || tokens.access != "" || tokens.refresh != "" {
			t.Fatalf("invalid token body was accepted or disclosed, error = %v", err)
		}
	}
	tokens, err := exchange(prefix + "}")
	if err != nil || tokens.access != "synthetic" || tokens.expiresIn != 0 || !slices.Equal(tokens.scopes, []string{"mcp", "read:tools"}) {
		t.Fatalf("optional expiry and scope handling: %v", err)
	}
}

func testOAuthCodeHTTPClient(server *httptest.Server, permitted bool) *http.Client {
	client := HTTPClient(func(context.Context) (NetworkPolicy, error) {
		policy := NetworkPolicy{}
		if permitted {
			policy.Allowed = []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}
		}
		return policy, nil
	})
	client.Transport.(*http.Transport).TLSClientConfig = server.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	return client
}
