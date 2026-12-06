package gateway_test

import (
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"mcp-bridge/internal/core"
	"mcp-bridge/internal/gateway"
	"mcp-bridge/internal/web"
)

func TestCIMDThroughCabinetHTTP(t *testing.T) {
	ctx := t.Context()
	db, err := core.Open(ctx, core.Config{Driver: "sqlite", DSN: filepath.Join(t.TempDir(), "cimd.db"), Key: make([]byte, 32)})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	const password = "fixture-test-password"
	account, err := db.Register(ctx, "owner", password, "")
	if err != nil {
		t.Fatal(err)
	}
	session, err := db.Login(ctx, account.Login, password)
	if err != nil {
		t.Fatal(err)
	}

	bridge := httptest.NewUnstartedServer(nil)
	defer bridge.Close()
	origin := "https://" + bridge.Listener.Addr().String()
	base, err := url.Parse(origin)
	if err != nil {
		t.Fatal(err)
	}
	descriptor := gateway.NewOutboundCIMD(base)
	id, callback := origin+gateway.OutboundCIMDPath, origin+gateway.UpstreamOAuthCallbackPath
	var issuer string
	var exchanges atomic.Int32
	provider := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/mcp":
			w.Header().Set("WWW-Authenticate", `Bearer resource_metadata="`+issuer+`/resource"`)
			w.WriteHeader(http.StatusUnauthorized)
		case "/resource":
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"resource":%q,"authorization_servers":[%q]}`, issuer+"/mcp", issuer)
		case "/.well-known/oauth-authorization-server":
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"issuer":%q,"authorization_endpoint":%q,"token_endpoint":%q,"grant_types_supported":["authorization_code"],"response_types_supported":["code"],"code_challenge_methods_supported":["S256"],"token_endpoint_auth_methods_supported":["none"],"authorization_response_iss_parameter_supported":true,"client_id_metadata_document_supported":true}`, issuer, issuer+"/authorize", issuer+"/token")
		case "/authorize":
			q := r.URL.Query()
			if q.Get("client_id") != id || q.Get("redirect_uri") != callback || q.Get("state") == "" {
				t.Error("authorization request has the wrong identity")
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			res, err := bridge.Client().Get(q.Get("client_id"))
			if err != nil {
				t.Error(err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			defer res.Body.Close()
			var metadata struct {
				ID        string   `json:"client_id"`
				Redirects []string `json:"redirect_uris"`
				Method    string   `json:"token_endpoint_auth_method"`
			}
			if res.StatusCode != http.StatusOK || json.NewDecoder(res.Body).Decode(&metadata) != nil ||
				metadata.ID != id || len(metadata.Redirects) != 1 || metadata.Redirects[0] != callback || metadata.Method != "none" {
				t.Error("server did not receive the expected public metadata")
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			values := url.Values{"state": {q.Get("state")}, "iss": {issuer}, "code": {"fixture-code"}}
			http.Redirect(w, r, callback+"?"+values.Encode(), http.StatusFound)
		case "/token":
			exchanges.Add(1)
			if r.Method != http.MethodPost || r.ParseForm() != nil || r.PostForm.Get("client_id") != id ||
				r.PostForm.Get("redirect_uri") != callback || r.PostForm.Get("code") != "fixture-code" ||
				r.PostForm.Get("code_verifier") == "" || r.PostForm.Get("resource") != issuer+"/mcp" ||
				r.Header.Get("Authorization") != "" || r.PostForm.Has("client_secret") {
				t.Error("callback exchanged the code with the wrong identity")
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"access_token":"synthetic.cabinet","token_type":"Bearer"}`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer provider.Close()
	issuer = provider.URL
	backend := gateway.CoreBackend{DB: db, OutboundCIMD: descriptor}
	cabinet, err := web.New(db, web.Config{PublicBaseURL: origin, UpstreamOAuth: gateway.NewCIMDTestFlow(backend, origin, provider)})
	if err != nil {
		t.Fatal(err)
	}
	bridge.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == gateway.OutboundCIMDPath {
			descriptor.ServeHTTP(w, r)
			return
		}
		cabinet.ServeHTTP(w, r)
	})
	bridge.StartTLS()

	browser := &http.Client{Transport: bridge.Client().Transport, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	request := func(method, target, requestHost string, form url.Values, want int) (*http.Response, string) {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, method, target, strings.NewReader(form.Encode()))
		if err != nil {
			t.Fatal(err)
		}
		req.Host = requestHost
		if method == http.MethodPost {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.Header.Set("Origin", origin)
			req.AddCookie(&http.Cookie{Name: "__Host-bridge_csrf", Value: form.Get("csrf")})
		}
		if strings.HasPrefix(target, origin+"/") {
			req.AddCookie(&http.Cookie{Name: "__Host-bridge_session", Value: session})
		}
		req.Header.Set("X-Forwarded-Host", base.Host)
		res, err := browser.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		body, err := io.ReadAll(res.Body)
		if err != nil || res.StatusCode != want {
			t.Fatalf("%s returned %d, want %d: %v", method, res.StatusCode, want, err)
		}
		return res, string(body)
	}
	const csrf = "fixture-csrf"
	created, _ := request(http.MethodPost, origin+"/upstreams/new", "", url.Values{
		"csrf": {csrf}, "name": {"CIMD"}, "url": {issuer + "/mcp"}, "transport": {"streamable"},
		"auth": {"oauth-cimd"}, "oauth_issuer": {issuer},
	}, http.StatusSeeOther)
	path := created.Header.Get("Location")
	configured, err := db.Upstreams(ctx, account.ID)
	if err != nil || len(configured) != 1 || path != "/upstreams/"+configured[0].ID || !gateway.UpstreamOAuthCIMD(configured[0]) {
		t.Fatal("cabinet did not save explicit CIMD upstream", err)
	}
	authorizeLink := regexp.MustCompile(`href="([^"]+)" rel="noopener noreferrer"`)
	start := func() string {
		t.Helper()
		_, page := request(http.MethodPost, origin+path+"/oauth/start", "", url.Values{
			"csrf": {csrf}, "revision": {strconv.FormatUint(configured[0].AuthRevision, 10)},
		}, http.StatusOK)
		link := authorizeLink.FindStringSubmatch(page)
		if len(link) != 2 {
			t.Fatal("OAuth start did not render the authorization link")
		}
		target := html.UnescapeString(link[1])
		if !strings.HasPrefix(target, issuer+"/authorize?") {
			t.Fatal("OAuth start rendered the wrong authorization endpoint")
		}
		res, _ := request(http.MethodGet, target, "", nil, http.StatusFound)
		return res.Header.Get("Location")
	}
	request(http.MethodGet, start(), base.Hostname(), nil, http.StatusBadRequest)
	if exchanges.Load() != 0 {
		t.Fatal("mismatched callback port reached token POST")
	}
	result, _ := request(http.MethodGet, start(), "", nil, http.StatusSeeOther)
	saved, err := db.Upstream(ctx, account.ID, configured[0].ID)
	if err != nil || exchanges.Load() != 1 || result.Header.Get("Location") != path+"?oauth=connected" ||
		!gateway.UpstreamOAuthReady(saved) {
		t.Fatal("cabinet callback did not complete and persist CIMD OAuth", err)
	}
}
