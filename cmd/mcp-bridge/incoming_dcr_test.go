package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"mcp-bridge/internal/core"
	"mcp-bridge/internal/gateway"
)

func TestAppIncomingDCR(t *testing.T) {
	for _, driver := range []string{"sqlite", "postgres"} {
		t.Run(driver, func(t *testing.T) {
			ctx := t.Context()
			db := oauthAppDB(t, driver)
			owner, err := db.Register(ctx, "owner", oauthFixturePassword, "")
			if err != nil {
				t.Fatal(err)
			}
			link, err := db.SaveGrant(ctx, owner.ID, core.Grant{Kind: "link", Protected: true, Name: "DCR fixture"})
			if err != nil {
				t.Fatal(err)
			}
			public, err := db.SaveGrant(ctx, owner.ID, core.Grant{Kind: "link", Name: "Public fixture"})
			if err != nil {
				t.Fatal(err)
			}
			app := httptest.NewUnstartedServer(nil)
			base, authority := "https://"+app.Listener.Addr().String(), app.Listener.Addr().String()
			backend, err := newCoreBackendWithIncomingCIMD(config{PublicBaseURL: base}, db, nil)
			if err != nil {
				t.Fatal(err)
			}
			if app.Config.Handler, err = newHTTPHandler(base, backend, backend.Refresh, ctx); err != nil {
				t.Fatal(err)
			}
			app.StartTLS()
			t.Cleanup(app.Close)
			browser := oauthAppBrowser(t, app)
			const registration = "/oauth/register"
			const discovery = "/.well-known/oauth-authorization-server"
			const protected = "/.well-known/oauth-protected-resource"
			const body = `{"client_name":"Synthetic client","redirect_uris":["` + oauthFixtureRedirect + `","http://[::1]:4891/cb"],"token_endpoint_auth_method":"none","grant_types":["refresh_token","authorization_code"],"scope":"offline_access mcp","jwks_uri":"https://unreachable.invalid/jwks","client_secret":"ignored-fixture"}`
			request := func(method, path, host, mime, body string, auth, chunked bool, status int) (http.Header, string) {
				t.Helper()
				req, err := http.NewRequestWithContext(ctx, method, base+path, strings.NewReader(body))
				if err != nil {
					t.Fatal(err)
				}
				req.Host = host
				req.Header.Set("X-Forwarded-Host", authority)
				req.Header.Set("X-Forwarded-Proto", "https")
				req.Header.Set("Forwarded", "host="+authority+";proto=https")
				if mime != "" {
					req.Header.Set("Content-Type", mime)
				}
				if auth {
					req.Header["Authorization"] = []string{""}
				}
				if chunked {
					req.ContentLength = -1
				}
				res, err := browser.client.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				defer res.Body.Close()
				data, err := io.ReadAll(res.Body)
				if err != nil || res.StatusCode != status {
					t.Fatalf("%s %s: got HTTP %d, want %d", method, path, res.StatusCode, status)
				}
				if strings.HasPrefix(path, registration) || method == http.MethodPost && status == http.StatusNotFound {
					if res.Header.Get("Cache-Control") != "no-store" || res.Header.Get("Pragma") != "no-cache" || res.Header.Get("Location") != "" || len(res.Cookies()) != 0 {
						t.Fatal("registration response was cacheable, redirected or set a cookie")
					}
				}
				return res.Header, string(data)
			}
			request(http.MethodPost, registration, authority, "application/json", body, false, false, http.StatusNotFound)
			browser.request(http.MethodGet, discovery, nil, http.StatusNotFound)
			if err := backend.IncomingOAuth.SetIncomingDCREnabled(ctx, true); err != nil {
				t.Fatal(err)
			}
			linkPath := "/mcp/" + link.Secret
			for _, resource := range []string{"/mcp", linkPath} {
				h, _ := request(http.MethodGet, resource, authority, "", "", false, false, http.StatusUnauthorized)
				if h.Get("WWW-Authenticate") != `Bearer resource_metadata="`+base+protected+resource+`"` {
					t.Fatal("DCR-only issuer with an empty registry did not challenge for its resource")
				}
				var metadata struct {
					Resource string   `json:"resource"`
					Issuers  []string `json:"authorization_servers"`
				}
				if err := json.Unmarshal([]byte(browser.get(protected+resource)), &metadata); err != nil ||
					metadata.Resource != base+resource || !slices.Equal(metadata.Issuers, []string{base}) {
					t.Fatal("DCR-only issuer advertised the wrong resource")
				}
			}
			browser.request(http.MethodGet, protected+"/mcp/"+public.Secret, nil, http.StatusNotFound)
			browser.request(http.MethodGet, "/oauth/token", nil, http.StatusMethodNotAllowed)
			var metadata struct {
				Issuer       string   `json:"issuer"`
				Registration string   `json:"registration_endpoint"`
				Grants       []string `json:"grant_types_supported"`
				Scopes       []string `json:"scopes_supported"`
				CIMD         bool     `json:"client_id_metadata_document_supported"`
			}
			if err := json.Unmarshal([]byte(browser.get(discovery)), &metadata); err != nil || metadata.Issuer != base ||
				metadata.Registration != base+registration || metadata.CIMD ||
				!slices.Equal(metadata.Grants, []string{"authorization_code", "refresh_token"}) ||
				!slices.Equal(metadata.Scopes, []string{"mcp", "offline_access"}) {
				t.Fatal("incorrect DCR-only server metadata")
			}
			for _, p := range []string{registration, discovery, protected + "/mcp"} {
				request(http.MethodGet, p, "wrong.invalid", "", "", false, false, http.StatusNotFound)
			}
			h, _ := request(http.MethodGet, "/mcp", "wrong.invalid", "", "", false, false, http.StatusUnauthorized)
			if h.Get("WWW-Authenticate") != "Bearer" {
				t.Fatal("DCR challenge leaked to mismatched Host")
			}
			h, _ = request(http.MethodGet, registration, authority, "", "", false, false, http.StatusMethodNotAllowed)
			if h.Get("Allow") != "POST" {
				t.Fatal("wrong allowed methods")
			}
			for _, p := range []string{registration + "?", registration + "?v=1", registration + "/", "/oauth//register",
				"/oauth/%72egister", "/some%2Fchild/../oauth/%72egister"} {
				request(http.MethodPost, p, authority, "application/json", body, false, false, http.StatusNotFound)
			}
			withoutPort, _, _ := strings.Cut(authority, ":")
			request(http.MethodPost, registration, withoutPort, "application/json", body, false, false, http.StatusNotFound)
			httpConfig := config{PublicBaseURL: "http://" + authority}
			httpBackend, err := newCoreBackendWithIncomingCIMD(httpConfig, db, nil)
			if err != nil {
				t.Fatal(err)
			}
			httpHandler, err := newHTTPHandler(httpConfig.PublicBaseURL, httpBackend, httpBackend.Refresh, ctx)
			if err != nil {
				t.Fatal(err)
			}
			for _, p := range []string{registration, discovery, protected + "/mcp"} {
				rec := httptest.NewRecorder()
				httpHandler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "http://"+authority+p, strings.NewReader(body)))
				if rec.Code != http.StatusNotFound {
					t.Fatal("HTTP public configuration exposed DCR")
				}
			}
			for _, tc := range []struct {
				mime, body, code string
				auth, chunked    bool
				status           int
			}{
				{"application/json", body, "invalid_request", true, false, 400},
				{"application/json; charset=utf-16", body, "invalid_request", false, false, 415},
				{"application/json", strings.Repeat("x", 32769), "invalid_request", false, false, 413},
				{"application/json", strings.Repeat("x", 32769), "invalid_request", false, true, 413},
				{"application/json", `{"client_name":1}`, "invalid_redirect_uri", false, false, 400},
				{"application/json", `{"software_statement":null}`, "invalid_software_statement", false, false, 400},
				{"application/json", "[{}]", "invalid_client_metadata", false, false, 400},
			} {
				h, data := request(http.MethodPost, registration, authority, tc.mime, tc.body, tc.auth, tc.chunked, tc.status)
				if h.Get("Content-Type") != "application/json" || data != `{"error":"`+tc.code+"\"}\n" {
					t.Fatal("registration failure returned unexpected JSON")
				}
			}
			since := time.Now().Unix()
			h, data := request(http.MethodPost, registration, authority, "application/json; charset=UTF-8", body, false, false, http.StatusCreated)
			var registered map[string]json.RawMessage
			if h.Get("Content-Type") != "application/json" || json.Unmarshal([]byte(data), &registered) != nil || len(registered) != 8 {
				t.Fatal("unexpected registration response shape")
			}
			var id string
			var issued int64
			if json.Unmarshal(registered["client_id"], &id) != nil || !core.IsIncomingDCRClientID(id) ||
				json.Unmarshal(registered["client_id_issued_at"], &issued) != nil || issued < since || issued > time.Now().Unix() {
				t.Fatal("registration returned an invalid ID or issuance time")
			}
			for key, want := range map[string]string{
				"client_name":                `"Synthetic client"`,
				"token_endpoint_auth_method": `"none"`, "grant_types": `["authorization_code","refresh_token"]`,
				"response_types": `["code"]`, "scope": `"mcp offline_access"`,
			} {
				var value any
				if err := json.Unmarshal(registered[key], &value); err != nil {
					t.Fatal("registration omitted metadata")
				}
				normalized, _ := json.Marshal(value)
				if string(normalized) != want {
					t.Fatalf("unexpected value of %s", key)
				}
			}
			var redirects []string
			if json.Unmarshal(registered["redirect_uris"], &redirects) != nil || !slices.Equal(redirects, []string{oauthFixtureRedirect, "http://[::1]:4891/cb"}) {
				t.Fatal("registration changed exact callback strings")
			}
			request(http.MethodGet, linkPath, authority, "", "", false, false, http.StatusUnauthorized)
			q := oauthAppAuthorizeParams(base + linkPath)
			q.Set("client_id", id)
			page := browser.get("/oauth/authorize?" + q.Encode())
			browser.csrf = smokeField(t, page, "csrf")
			location := browser.post("/login", url.Values{
				"login": {owner.Login}, "password": {oauthFixturePassword}, "oauth_continue": {smokeField(t, page, "oauth_continue")},
			})
			code := approveOAuthAppConsent(browser, linkPath, location, "")
			pair := oauthAppTokenRequest(browser, url.Values{
				"grant_type": {"authorization_code"}, "client_id": {id}, "redirect_uri": {oauthFixtureRedirect},
				"resource": {base + linkPath}, "code": {code}, "code_verifier": {oauthFixtureVerifier},
			}, "")
			rotated := oauthAppTokenRequest(browser, url.Values{
				"grant_type": {"refresh_token"}, "client_id": {id}, "resource": {base + linkPath},
				"refresh_token": {pair.RefreshToken},
			}, "")
			session := oauthAppSession(t, app, linkPath, rotated.AccessToken)
			if _, err := session.ListTools(ctx, nil); err != nil {
				t.Fatal("MCP refused the refreshed bearer")
			}
			var calls atomic.Int32
			allowedLink := setUpDCRLegacyTool(t, backend, db, owner.ID, link, &calls)

			tool := checkDCRModernTool(t, app, linkPath, rotated.AccessToken, &calls)
			if _, err := db.SaveGrant(ctx, owner.ID, link); err != nil {
				t.Fatal(err)
			}
			before := calls.Load()
			denied := postDCRModern(t, app, linkPath, rotated.AccessToken, "tools/call", tool, 5, http.StatusBadRequest)
			if denied.Error == nil || denied.Error.Code != jsonrpc.CodeInvalidParams || len(denied.Result) != 0 || calls.Load() != before {
				t.Fatal("stateless DCR call bypassed the changed link policy")
			}
			if _, err := db.SaveGrant(ctx, owner.ID, allowedLink); err != nil {
				t.Fatal(err)
			}
			commonToken, commonTool, commonSession := checkDCRCommonResource(t, app, browser, backend, id, linkPath, rotated.AccessToken, tool, session, &calls)

			// A bearer bound to the protected link cannot open a legacy stream at /mcp.
			getDCRLegacyStream(t, app, "/mcp", rotated.AccessToken, http.StatusUnauthorized).Body.Close()
			var legacy []*dcrLegacyWire
			for _, version := range []string{"2024-11-05", "2025-11-25"} {
				wire := openDCRLegacyWire(t, app, linkPath, rotated.AccessToken, version)
				list := decodeDCRLegacyResult[mcp.ListToolsResult](t, wire, 2, "tools/list", "")
				if len(list.Tools) != 1 || list.Tools[0] == nil || list.Tools[0].Description != "DCR wire fixture" {
					t.Fatalf("HTTP+SSE %s did not list the fixture tool", version)
				}
				before := calls.Load()
				result := decodeDCRLegacyResult[mcp.CallToolResult](t, wire, 3, "tools/call",
					fmt.Sprintf(`{"name":%q,"arguments":{}}`, list.Tools[0].Name))
				if result.IsError || calls.Load() != before+1 {
					t.Fatalf("HTTP+SSE %s did not call the fixture tool", version)
				}
				legacy = append(legacy, wire)
			}
			if err := db.RevokeIncomingDCRClient(ctx, id); err != nil {
				t.Fatal(err)
			}
			rejectDCRStatefulInit(t, app, "/mcp", commonToken)
			rejectDCRSessionCall(t, commonSession, commonTool, &calls)
			before = calls.Load()
			postDCRModern(t, app, linkPath, rotated.AccessToken, "tools/call", tool, 6, http.StatusUnauthorized)
			if calls.Load() != before {
				t.Fatal("stateless DCR call reached the upstream after registration revocation")
			}
			for _, wire := range legacy {
				wire.post(t, `{"jsonrpc":"2.0","id":4,"method":"tools/list"}`, http.StatusUnauthorized)
				if err := wire.streamContext.Err(); err != nil {
					t.Fatal("legacy GET context ended before the revocation check")
				}
			}
			if _, err := session.ListTools(ctx, nil); err == nil {
				t.Fatal("open MCP session retained a revoked DCR registration")
			}
			if err := backend.IncomingOAuth.SetIncomingDCREnabled(ctx, false); err != nil {
				t.Fatal(err)
			}
			request(http.MethodPost, registration, authority, "application/json", body, false, false, http.StatusNotFound)
			browser.request(http.MethodGet, discovery, nil, http.StatusNotFound)
		})
	}
}

func setUpDCRLegacyTool(t *testing.T, backend gateway.CoreBackend, db *core.Core, ownerID string, link core.Grant, calls *atomic.Int32) core.Grant {
	t.Helper()
	ctx := t.Context()
	if err := db.SetSettings(ctx, ownerID, core.Settings{
		Registration: "admin-create", PrivateMode: "selected", AllowedCIDRs: []string{"127.0.0.1/32"},
	}); err != nil {
		t.Fatal(err)
	}
	fixture := mcp.NewServer(&mcp.Implementation{Name: "dcr-legacy-fixture", Version: "1"}, nil)
	mcp.AddTool(fixture, &mcp.Tool{Name: "echo", Description: "DCR wire fixture"},
		func(context.Context, *mcp.CallToolRequest, struct{}) (*mcp.CallToolResult, any, error) {
			calls.Add(1)
			return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "echo"}}}, nil, nil
		})
	mcp.AddTool(fixture, &mcp.Tool{Name: "common", Description: "DCR common fixture"},
		func(context.Context, *mcp.CallToolRequest, struct{}) (*mcp.CallToolResult, any, error) {
			calls.Add(1)
			return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "common"}}}, nil, nil
		})
	upstream := httptest.NewServer(mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return fixture }, nil))
	t.Cleanup(upstream.Close)
	u, err := db.SaveUpstream(ctx, ownerID, core.Upstream{Name: "DCR legacy upstream", URL: upstream.URL, Transport: "streamable", Auth: "none"})
	if err != nil {
		t.Fatal(err)
	}
	if err := backend.Refresh(ctx, ownerID, u.ID); err != nil {
		t.Fatal("legacy fixture catalog did not load")
	}
	link.Policy = core.Policy{Upstreams: map[string]core.Selection{u.ID: {Tools: []string{"echo"}}}}
	link, err = db.SaveGrant(ctx, ownerID, link)
	if err != nil {
		t.Fatal(err)
	}
	return link
}

func checkDCRCommonResource(t *testing.T, app *httptest.Server, browser *smokeBrowser, backend gateway.CoreBackend,
	clientID, linkPath, linkToken, linkTool string, linkSession *mcp.ClientSession, calls *atomic.Int32) (string, string, *mcp.ClientSession) {
	t.Helper()
	const commonPath = "/mcp"
	ctx := t.Context()
	issueCommon := func() string {
		t.Helper()
		q := oauthAppAuthorizeParams(app.URL + commonPath)
		q.Set("client_id", clientID)
		_, consent := browser.request(http.MethodGet, "/oauth/authorize?"+q.Encode(), nil, http.StatusSeeOther)
		// The catalog has one upstream. "common" is the first of its two tools.
		code := approveOAuthAppConsent(browser, commonPath, consent, "")
		return oauthAppTokenRequest(browser, url.Values{
			"grant_type": {"authorization_code"}, "client_id": {clientID}, "redirect_uri": {oauthFixtureRedirect},
			"resource": {app.URL + commonPath}, "code": {code}, "code_verifier": {oauthFixtureVerifier},
		}, "").AccessToken
	}
	commonToken := issueCommon()
	commonSession := oauthAppSession(t, app, commonPath, commonToken)
	commonTools := smokeCatalog(t, commonSession, 1)
	linkTools := smokeCatalog(t, linkSession, 1)
	if commonTools[0] == nil || linkTools[0] == nil || commonTools[0].Description != "DCR common fixture" ||
		commonTools[0].Name == linkTool || linkTools[0].Name != linkTool {
		t.Fatal("DCR authorizations did not keep separate tool catalogs")
	}
	commonTool := commonTools[0].Name

	rejectDCRStatefulInit(t, app, commonPath, linkToken)
	rejectDCRStatefulInit(t, app, linkPath, commonToken)
	checkCalls := func(session *mcp.ClientSession, allowed, denied, expected string) {
		t.Helper()
		rejectDCRSessionCall(t, session, denied, calls)
		before := calls.Load()
		result, err := session.CallTool(ctx, &mcp.CallToolParams{Name: allowed})
		if err != nil || result == nil || result.IsError || len(result.Content) != 1 || calls.Load() != before+1 {
			t.Fatal("selected DCR tool did not reach the upstream")
		}
		if response, ok := result.Content[0].(*mcp.TextContent); !ok || response.Text != expected {
			t.Fatal("selected DCR tool did not reach its own upstream handler")
		}
	}
	checkCalls(commonSession, commonTool, linkTool, "common")
	checkCalls(linkSession, linkTool, commonTool, "echo")

	_, grant, err := backend.IncomingOAuth.ResolveAccess(ctx, "", commonToken)
	if err != nil {
		t.Fatal("could not identify the common OAuth authorization")
	}
	commonPage := "/access/" + grant.ID + "/oauth"
	browser.csrf = smokeField(t, browser.get(commonPage), "csrf")
	if location := browser.post(commonPage+"/revoke", url.Values{}); location != "/access" {
		t.Fatal("owner revocation did not return to the access list")
	}
	browser.request(http.MethodGet, commonPage, nil, http.StatusNotFound)
	rejectDCRStatefulInit(t, app, commonPath, commonToken)
	rejectDCRSessionCall(t, commonSession, commonTool, calls)
	checkCalls(linkSession, linkTool, commonTool, "echo")

	// Keep both resources authorized when the enclosing test revokes the registration.
	nextCommonToken := issueCommon()
	nextCommonSession := oauthAppSession(t, app, commonPath, nextCommonToken)
	checkCalls(nextCommonSession, commonTool, linkTool, "common")
	return nextCommonToken, commonTool, nextCommonSession
}

func rejectDCRSessionCall(t *testing.T, session *mcp.ClientSession, tool string, calls *atomic.Int32) {
	t.Helper()
	before := calls.Load()
	result, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: tool})
	if err == nil && (result == nil || !result.IsError) || calls.Load() != before {
		t.Fatal("denied DCR tool call reached the upstream or reported success")
	}
}

func rejectDCRStatefulInit(t *testing.T, app *httptest.Server, path, token string) {
	t.Helper()
	const version = "2025-11-25"
	const body = `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"` + version +
		`","capabilities":{},"clientInfo":{"name":"dcr-wire","version":"1"}}}`
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, app.URL+path, strings.NewReader(body))
	if err != nil {
		t.Fatal("could not create Streamable HTTP initialization")
	}
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Mcp-Protocol-Version", version)
	res, err := app.Client().Do(req)
	if err != nil {
		t.Fatal("Streamable HTTP initialization request failed")
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusUnauthorized || len(res.Header.Values("Mcp-Session-Id")) != 0 ||
		res.Header.Get("WWW-Authenticate") != `Bearer resource_metadata="`+app.URL+"/.well-known/oauth-protected-resource"+path+`"` {
		t.Fatalf("rejected Streamable HTTP initialization returned HTTP %d or an unexpected challenge or session ID", res.StatusCode)
	}
}

func checkDCRModernTool(t *testing.T, app *httptest.Server, path, token string, calls *atomic.Int32) string {
	t.Helper()
	var discovery struct {
		Capabilities mcp.ServerCapabilities `json:"capabilities"`
	}
	postDCRModern(t, app, path, token, "server/discover", "", 1, http.StatusOK).decode(t, &discovery)
	if discovery.Capabilities.Tools == nil {
		t.Fatal("2026-07-28 discovery omitted the tools capability")
	}
	var list mcp.ListToolsResult
	postDCRModern(t, app, path, token, "tools/list", "", 2, http.StatusOK).decode(t, &list)
	if len(list.Tools) != 1 || list.Tools[0] == nil || list.Tools[0].Name == "" || list.Tools[0].Description != "DCR wire fixture" {
		t.Fatal("stateless DCR tools/list did not return the permitted fixture tool")
	}
	tool := list.Tools[0].Name
	before := calls.Load()
	postDCRModern(t, app, "/mcp", token, "tools/call", tool, 3, http.StatusUnauthorized)
	if calls.Load() != before {
		t.Fatal("stateless DCR call reached the upstream through the wrong resource")
	}
	var result mcp.CallToolResult
	postDCRModern(t, app, path, token, "tools/call", tool, 4, http.StatusOK).decode(t, &result)
	if result.IsError || calls.Load() != before+1 {
		t.Fatal("stateless DCR tools/call did not reach the fixture upstream")
	}
	return tool
}

type dcrModernResponse struct {
	Version string          `json:"jsonrpc"`
	ID      int             `json:"id"`
	Result  json.RawMessage `json:"result"`
	Error   *jsonrpc.Error  `json:"error"`
}

func (response dcrModernResponse) decode(t *testing.T, result any) {
	t.Helper()
	if response.Error != nil || len(response.Result) == 0 || response.Result[0] != '{' ||
		json.Unmarshal(response.Result, result) != nil {
		t.Fatal("stateless DCR response did not contain a JSON-RPC result")
	}
}

func postDCRModern(t *testing.T, app *httptest.Server, path, token, method, name string, id, status int) dcrModernResponse {
	t.Helper()
	const version = "2026-07-28"
	const meta = `"_meta":{"io.modelcontextprotocol/protocolVersion":"` + version +
		`","io.modelcontextprotocol/clientInfo":{"name":"dcr-wire","version":"1"},"io.modelcontextprotocol/clientCapabilities":{}}`
	params := meta
	if name != "" {
		params += fmt.Sprintf(`,"name":%q,"arguments":{}`, name)
	}
	message := fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":%q,"params":{%s}}`, id, method, params)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, app.URL+path, strings.NewReader(message))
	if err != nil {
		t.Fatal("could not create stateless DCR request")
	}
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Mcp-Protocol-Version", version)
	req.Header.Set("Mcp-Method", method)
	if name != "" {
		req.Header.Set("Mcp-Name", name)
	}
	res, err := app.Client().Do(req)
	if err != nil {
		t.Fatalf("stateless DCR %s request failed", method)
	}
	defer res.Body.Close()
	if res.StatusCode != status || len(res.Header.Values("Mcp-Session-Id")) != 0 {
		t.Fatalf("stateless DCR %s returned HTTP %d (want %d) or a session ID", method, res.StatusCode, status)
	}
	if status == http.StatusUnauthorized {
		if res.Header.Get("WWW-Authenticate") != `Bearer resource_metadata="`+app.URL+"/.well-known/oauth-protected-resource"+path+`"` {
			t.Fatal("stateless DCR rejection did not challenge for the request resource")
		}
		return dcrModernResponse{}
	}
	var response dcrModernResponse
	body, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatalf("could not read stateless DCR %s response", method)
	}
	switch contentType := res.Header.Get("Content-Type"); contentType {
	case "application/json":
	case "text/event-stream":
		// A Streamable HTTP response can carry the result on the POST's SSE stream.
		body = []byte(readDCRSSEEvent(t, bufio.NewScanner(bytes.NewReader(body)), "message"))
	default:
		t.Fatalf("stateless DCR %s returned unexpected Content-Type %q", method, contentType)
	}
	if json.Unmarshal(body, &response) != nil || response.Version != "2.0" || response.ID != id {
		t.Fatalf("stateless DCR %s did not return its JSON-RPC response", method)
	}
	return response
}

type dcrLegacyWire struct {
	client        *http.Client
	endpoint      string
	token         string
	events        *bufio.Scanner
	streamContext context.Context
}

func getDCRLegacyStream(t *testing.T, app *httptest.Server, path, token string, status int) *http.Response {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	t.Cleanup(cancel)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, app.URL+path, nil)
	if err != nil {
		t.Fatal("could not create legacy GET")
	}
	req.Header.Set("Accept", "text/event-stream")
	req.Header.Set("Authorization", "Bearer "+token)
	res, err := app.Client().Do(req)
	if err != nil {
		t.Fatal("legacy GET failed")
	}
	t.Cleanup(func() { res.Body.Close() })
	if res.StatusCode != status {
		t.Fatalf("legacy GET returned HTTP %d, want %d", res.StatusCode, status)
	}
	return res
}

func openDCRLegacyWire(t *testing.T, app *httptest.Server, path, token, version string) *dcrLegacyWire {
	t.Helper()
	res := getDCRLegacyStream(t, app, path, token, http.StatusOK)
	if res.Header.Get("Content-Type") != "text/event-stream" {
		t.Fatal("legacy GET did not return an SSE stream")
	}
	wire := &dcrLegacyWire{
		client: app.Client(), token: token, events: bufio.NewScanner(res.Body), streamContext: res.Request.Context(),
	}
	endpoint, err := url.ParseRequestURI(readDCRSSEEvent(t, wire.events, "endpoint"))
	if err != nil || endpoint.IsAbs() || endpoint.Host != "" || endpoint.Path != path || endpoint.Query().Get("sessionid") == "" {
		t.Fatal("invalid legacy endpoint for the protected resource")
	}
	wire.endpoint = app.URL + endpoint.String()
	result := decodeDCRLegacyResult[mcp.InitializeResult](t, wire, 1, "initialize",
		fmt.Sprintf(`{"protocolVersion":%q,"capabilities":{},"clientInfo":{"name":"dcr-wire","version":"1"}}`, version))
	if result.ProtocolVersion != version {
		t.Fatalf("HTTP+SSE negotiated %q, want %q", result.ProtocolVersion, version)
	}
	wire.post(t, `{"jsonrpc":"2.0","method":"notifications/initialized"}`, http.StatusAccepted)
	return wire
}

func (wire *dcrLegacyWire) post(t *testing.T, message string, status int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, wire.endpoint, strings.NewReader(message))
	if err != nil {
		t.Fatal("could not create legacy POST")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+wire.token)
	res, err := wire.client.Do(req)
	if err != nil {
		t.Fatal("legacy POST failed")
	}
	defer res.Body.Close()
	if res.StatusCode != status {
		t.Fatalf("legacy POST returned HTTP %d, want %d", res.StatusCode, status)
	}
	if status == http.StatusAccepted {
		body, err := io.ReadAll(res.Body)
		if err != nil || len(body) != 0 {
			t.Fatal("accepted legacy POST did not return an empty body")
		}
	}
}

func readDCRSSEEvent(t *testing.T, events *bufio.Scanner, kind string) string {
	t.Helper()
	for events.Scan() && (events.Text() == "" || strings.HasPrefix(events.Text(), ":")) {
	}
	if events.Text() != "event: "+kind || !events.Scan() {
		t.Fatalf("SSE stream did not deliver an %s event", kind)
	}
	data, ok := strings.CutPrefix(events.Text(), "data: ")
	if !ok || !events.Scan() || events.Text() != "" {
		t.Fatalf("SSE stream delivered an incomplete %s event", kind)
	}
	return data
}

func decodeDCRLegacyResult[T any](t *testing.T, wire *dcrLegacyWire, id int, method, params string) T {
	t.Helper()
	message := fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":%q`, id, method)
	if params != "" {
		message += `,"params":` + params
	}
	wire.post(t, message+"}", http.StatusAccepted)
	var response struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      int             `json:"id"`
		Result  json.RawMessage `json:"result"`
		Error   json.RawMessage `json:"error"`
	}
	var result T
	if json.Unmarshal([]byte(readDCRSSEEvent(t, wire.events, "message")), &response) != nil || response.JSONRPC != "2.0" ||
		response.ID != id || len(response.Error) != 0 || len(response.Result) == 0 || response.Result[0] != '{' ||
		json.Unmarshal(response.Result, &result) != nil {
		t.Fatalf("legacy %s did not return its JSON-RPC result on the GET stream", method)
	}
	return result
}
