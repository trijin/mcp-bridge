package web

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"html"
	"net/http"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"mcp-bridge/internal/core"
)

const consentVerifier = "fixture-verifier-with-at-least-43-characters"

func startCabinetConsent(t *testing.T, b cabinetBrowser, resource string) string {
	t.Helper()
	params := authorizeValues(resource)
	challenge := sha256.Sum256([]byte(consentVerifier))
	params.Set("code_challenge", base64.RawURLEncoding.EncodeToString(challenge[:]))
	_, response := b.request(http.MethodGet, incomingAuthorizePath+"?"+params.Encode(), "", nil, http.StatusSeeOther)
	path := response.Header.Get("Location")
	if !strings.HasPrefix(path, incomingConsentPath) {
		t.Fatal("missing pending consent URL")
	}
	return path
}

func consentCallback(t *testing.T, body string, approve bool) string {
	t.Helper()
	_, href, ok := strings.Cut(html.UnescapeString(body), `href="`+testAuthorizeRedirect+"&")
	href, _, closed := strings.Cut(href, `"`)
	if !ok || !closed || !strings.Contains(body, `rel="noopener noreferrer"`) {
		t.Fatal("result did not contain an exact, safe callback link")
	}
	u, err := url.Parse(testAuthorizeRedirect + "&" + href)
	if err != nil {
		t.Fatal("invalid OAuth response URI")
	}
	params := u.Query()
	code := params.Get("code")
	if params.Get("state") != testAuthorizeState || params.Get("iss") != cabinetOrigin ||
		approve && (code == "" || params.Has("error")) ||
		!approve && (params.Has("code") || params.Get("error") != "access_denied") {
		t.Fatal("incorrect callback parameters")
	}
	return code
}

func consentUpstream(t *testing.T, db *core.Core, owner, name string) core.Upstream {
	t.Helper()
	upstream, err := db.SaveUpstream(t.Context(), owner, core.Upstream{Name: name, URL: "https://upstream.example/mcp?token=fixture-url-secret", Auth: "bearer", Secret: "fixture-secret"})
	if err != nil {
		t.Fatal(err)
	}
	consentCatalog(t, db, owner, upstream, `{"name":"read"}`, `{"name":"write"}`)
	return upstream
}

func consentCatalog(t *testing.T, db *core.Core, owner string, upstream core.Upstream, tools ...string) {
	t.Helper()
	catalog := make([]json.RawMessage, len(tools))
	for i, tool := range tools {
		catalog[i] = json.RawMessage(tool)
	}
	if err := db.CatalogFor(t.Context(), owner, upstream, catalog); err != nil {
		t.Fatal(err)
	}
}

func TestIncomingOAuthConsentCommon(t *testing.T) {
	for _, driver := range []string{"sqlite", "postgres"} {
		t.Run(driver, func(t *testing.T) {
			db, oauth, server := authorizeFixture(t, driver)
			owner, err := db.Register(t.Context(), "owner", cabinetPassword, "")
			if err != nil {
				t.Fatal(err)
			}
			if err := db.SetSettings(t.Context(), owner.ID, core.Settings{Registration: "admin-create", PrivateMode: "deny"}); err != nil {
				t.Fatal(err)
			}
			other, err := db.AdminCreate(t.Context(), owner.ID, "other", cabinetPassword)
			if err != nil {
				t.Fatal(err)
			}
			owned := consentUpstream(t, db, owner.ID, "My upstream <test>")
			allTools := consentUpstream(t, db, owner.ID, owned.Name)
			foreign := consentUpstream(t, db, other.ID, "Foreign upstream")
			browser := cabinetClient(t, server)
			csrf, _ := browser.login("owner")
			anotherSession := cabinetClient(t, server)
			anotherCSRF, _ := anotherSession.login("owner")
			outsider := cabinetClient(t, server)
			outsiderCSRF, _ := outsider.login("other")
			resource := cabinetOrigin + "/mcp"
			path := startCabinetConsent(t, browser, resource)
			body, page := browser.request(http.MethodGet, path, "", nil, http.StatusOK)
			for _, want := range []string{"Fixture", "client.example", "/mcp", "My upstream &lt;test&gt;", ">read<", ">write<", `value="all"`, `value="0:all"`,
				"upstream.example · " + owned.ID, "upstream.example · " + allTools.ID, upstreamPath(owned.ID), upstreamPath(allTools.ID)} {
				if !strings.Contains(body, want) {
					t.Fatalf("consent does not show %q", want)
				}
			}
			for _, absent := range []string{foreign.Name, "fixture-secret", "fixture-url-secret", "original +", "callback(v2)"} {
				if strings.Contains(body, absent) {
					t.Fatal("consent leaked an unrelated value")
				}
			}
			if page.Header.Get("Cache-Control") != "no-store" || page.Header.Get("Referrer-Policy") != "no-referrer" ||
				!strings.Contains(page.Header.Get("Content-Security-Policy"), "form-action 'self'") {
				t.Fatal("consent lost cabinet response protections")
			}
			anotherSession.get(path, http.StatusForbidden)
			anotherSession.post(path, url.Values{"csrf": {anotherCSRF}, "decision": {"deny"}}, http.StatusForbidden)
			outsider.get(path, http.StatusForbidden)
			outsider.post(path, url.Values{"csrf": {outsiderCSRF}, "decision": {"deny"}}, http.StatusForbidden)
			browser.get(strings.Replace(path, "/consent/", "/con%73ent/", 1), http.StatusNotFound)
			browser.get(strings.Replace(path, "/consent/", "/consent//", 1), http.StatusNotFound)
			browser.get(path+"?decision=approve", http.StatusBadRequest)
			browser.request(http.MethodHead, path, "", nil, http.StatusMethodNotAllowed)
			browser.post(path, url.Values{"decision": {"deny"}}, http.StatusForbidden)
			browser.request(http.MethodPost, path, "https://foreign.example", url.Values{"csrf": {csrf}, "decision": {"deny"}}, http.StatusForbidden)
			browser.post(path, url.Values{"csrf": {csrf}, "decision": {"deny", "approve"}}, http.StatusBadRequest)
			browser.post(path, url.Values{"csrf": {csrf}, "decision": {"deny"}, "redirect_uri": {testAuthorizeRedirect}}, http.StatusBadRequest)

			ownedIndex, allIndex := "0", "1"
			if owned.ID > allTools.ID {
				ownedIndex, allIndex = allIndex, ownedIndex
			}
			form := url.Values{"csrf": {csrf}, "decision": {"approve"}, "catalog_stamp": {cabinetHiddenValue(t, body, "catalog_stamp")}}
			for _, invalid := range [][]string{{"2:all"}, {"0:2"}, {"00:all"}, {"all", "all"}} {
				form["allow"] = invalid
				body := browser.post(path, form, http.StatusBadRequest)
				if !strings.Contains(body, "Код OAuth "+string(oauthQueryError)) {
					t.Fatal("invalid policy choices did not give a local OAuth diagnostic")
				}
			}
			consentCatalog(t, db, owner.ID, owned, `{"name":"added"}`, `{"name":"read"}`, `{"name":"write"}`)
			form["allow"] = []string{ownedIndex + ":0"}
			fresh := browser.post(path, form, http.StatusConflict)
			form.Set("catalog_stamp", cabinetHiddenValue(t, fresh, "catalog_stamp"))
			form["allow"] = []string{ownedIndex + ":1", ownedIndex + ":resources", allIndex + ":all"}
			body, result := browser.request(http.MethodPost, path, cabinetOrigin, form, http.StatusOK)
			if result.Header.Get("Location") != "" {
				t.Fatal("a cabinet POST redirected the form to a different origin")
			}
			code := consentCallback(t, body, true)
			browser.get(path, http.StatusForbidden)
			browser.post(path, form, http.StatusForbidden)
			token, err := oauth.RedeemCode(t.Context(), core.IncomingOAuthExchange{ClientID: "fixture", Code: code, RedirectURI: testAuthorizeRedirect, Resource: resource, Verifier: consentVerifier})
			if err != nil {
				t.Fatal(err)
			}
			accountID, grant, err := oauth.ResolveAccess(t.Context(), "", token.AccessToken)
			if err != nil || accountID != owner.ID || grant.Policy.All || !grant.Policy.Allows(owned.ID, "read") ||
				grant.Policy.Allows(owned.ID, "write") || grant.Policy.Allows(owned.ID, "added") || grant.Policy.Allows(foreign.ID, "read") ||
				!grant.Policy.Allows(allTools.ID, "future") || !grant.Policy.Upstreams[owned.ID].ResourcesAndPrompts ||
				grant.Policy.Upstreams[allTools.ID].ResourcesAndPrompts {
				t.Fatal("stored OAuth grant differs from the approved policy")
			}

			path = startCabinetConsent(t, browser, resource)
			deny := url.Values{"csrf": {csrf}, "decision": {"deny"}}
			consentCallback(t, browser.post(path, deny, http.StatusOK), false)
			browser.post(path, deny, http.StatusForbidden)
		})
	}
}

func TestIncomingOAuthConsentCopyPolicy(t *testing.T) {
	for _, driver := range []string{"sqlite", "postgres"} {
		t.Run(driver, func(t *testing.T) {
			db, oauth, server := authorizeFixture(t, driver)
			ctx := t.Context()
			owner, err := db.Register(ctx, "owner", cabinetPassword, "")
			if err != nil {
				t.Fatal(err)
			}
			if err := db.SetSettings(ctx, owner.ID, core.Settings{Registration: "admin-create", PrivateMode: "deny"}); err != nil {
				t.Fatal(err)
			}
			other, err := db.AdminCreate(ctx, owner.ID, "other", cabinetPassword)
			if err != nil {
				t.Fatal(err)
			}
			owned := consentUpstream(t, db, owner.ID, "Owned upstream")
			allTools := consentUpstream(t, db, owner.ID, "All tools upstream")
			deleted := consentUpstream(t, db, owner.ID, "Deleted upstream")
			foreignUpstream := consentUpstream(t, db, other.ID, "Other upstream")
			save := func(owner string, grant core.Grant) core.Grant {
				t.Helper()
				saved, err := db.SaveGrant(ctx, owner, grant)
				if err != nil {
					t.Fatal(err)
				}
				return saved
			}
			source := save(owner.ID, core.Grant{
				Name: "Manual <source>", Kind: "token", Protected: true, Policy: core.Policy{All: true},
			})
			sameName := save(owner.ID, core.Grant{Name: source.Name, Kind: "token", Protected: true})
			link := save(owner.ID, core.Grant{Name: "Protected source", Kind: "link", Protected: true})
			anonymous := save(owner.ID, core.Grant{Name: "Anonymous source", Kind: "link", Policy: core.Policy{All: true}})
			disabled := save(owner.ID, core.Grant{Name: "Disabled source", Kind: "token", Disabled: true})
			foreign := save(other.ID, core.Grant{Name: "Foreign source", Kind: "token"})
			browser := cabinetClient(t, server)
			csrf, _ := browser.login("owner")
			resource := cabinetOrigin + "/mcp"
			form := func(sourceID string) url.Values {
				return url.Values{"csrf": {csrf}, "decision": {"approve"}, "copy_from": {sourceID}}
			}
			exchange := func(body, resource, route string) (string, core.Grant) {
				t.Helper()
				token, err := oauth.RedeemCode(ctx, core.IncomingOAuthExchange{
					ClientID: "fixture", RedirectURI: testAuthorizeRedirect, Resource: resource,
					Code: consentCallback(t, body, true), Verifier: consentVerifier,
				})
				if err != nil {
					t.Fatal(err)
				}
				account, grant, err := oauth.ResolveAccess(ctx, route, token.AccessToken)
				if err != nil || account != owner.ID {
					t.Fatalf("resolve consent result: %v", err)
				}
				return token.AccessToken, grant
			}
			linkResource := resource + "/" + link.Secret
			linkPath := startCabinetConsent(t, browser, linkResource)
			if strings.Contains(browser.get(linkPath, http.StatusOK), `name="copy_from"`) {
				t.Fatal("protected link consent offered the copy form")
			}
			browser.post(linkPath, form(source.ID), http.StatusBadRequest)
			_, linked := exchange(browser.post(linkPath, url.Values{"csrf": {csrf}, "decision": {"approve"}}, http.StatusOK), linkResource, link.Secret)
			path := startCabinetConsent(t, browser, resource)
			page := browser.get(path, http.StatusOK)
			for _, want := range []string{"Права как у…", "Без авторизации · Anonymous source", link.Name} {
				if !strings.Contains(page, want) {
					t.Fatalf("consent does not show %q", want)
				}
			}
			index := browser.get("/access", http.StatusOK)
			for _, id := range []string{source.ID, sameName.ID} {
				if !strings.Contains(page, "Manual &lt;source&gt; · Токен MCP · "+id) ||
					!strings.Contains(index, "Токен MCP · "+id) || !strings.Contains(index, grantPath(id)) {
					t.Fatal("same-name sources are indistinguishable from the access list")
				}
			}
			if strings.Contains(page, link.Name+" · Индивидуальная ссылка · "+link.ID) ||
				strings.Contains(index, "Индивидуальная ссылка · "+link.ID) {
				t.Fatal("a unique source showed a redundant ID in its label")
			}
			for _, secret := range []string{source.Secret, sameName.Secret, link.Secret, anonymous.Secret} {
				if strings.Contains(page, secret) || strings.Contains(index, secret) {
					t.Fatal("an access page included a source secret")
				}
			}
			for _, absent := range []string{linked.ID, disabled.Name, foreign.Name} {
				if strings.Contains(page, absent) {
					t.Fatal("consent exposed an ineligible source")
				}
			}
			for _, id := range []string{disabled.ID, linked.ID, foreign.ID, source.Secret} {
				browser.post(path, form(id), http.StatusNotFound)
			}
			for field, values := range map[string][]string{
				"copy_from": {source.ID, link.ID}, "allow": {"all"}, "allow_packed": {""}, "catalog_stamp": {""}, "decision": {"deny"},
			} {
				mixed := form(source.ID)
				mixed[field] = values
				browser.post(path, mixed, http.StatusBadRequest)
			}
			for _, id := range []string{"", "invalid!", strings.Repeat("A", 42) + "\n"} {
				browser.post(path, form(id), http.StatusBadRequest)
			}
			noCSRF := form(source.ID)
			noCSRF.Del("csrf")
			browser.post(path, noCSRF, http.StatusForbidden)
			want := core.Policy{Upstreams: map[string]core.Selection{
				owned.ID:    {Tools: []string{"read", "remembered"}, ResourcesAndPrompts: true},
				allTools.ID: {All: true},
			}}
			source.Policy = want.ForUpstreams([]core.Upstream{owned, allTools})
			for _, upstreamID := range []string{deleted.ID, foreignUpstream.ID} {
				source.Policy.Upstreams[upstreamID] = core.Selection{All: true}
			}
			source = save(owner.ID, source)
			if err := db.DeleteUpstream(ctx, owner.ID, deleted.ID); err != nil {
				t.Fatal(err)
			}
			result := browser.post(path, form(source.ID), http.StatusOK)
			source.Policy = core.Policy{All: true}
			source = save(owner.ID, source)
			_, snapshot := exchange(result, resource, "")
			if !reflect.DeepEqual(snapshot.Policy, want) || snapshot.ID == source.ID || snapshot.LinkID != "" || snapshot.Secret != "" {
				t.Fatal("new OAuth authorization did not receive only the current policy snapshot")
			}
			path = startCabinetConsent(t, browser, resource)
			if page := browser.get(path, http.StatusOK); !strings.Contains(page, snapshot.ID) || !strings.Contains(page, "OAuth-авторизация") {
				t.Fatal("standalone OAuth authorization is unavailable as a source")
			}
			access, second := exchange(browser.post(path, form(snapshot.ID), http.StatusOK), resource, "")
			if second.ID == snapshot.ID || !reflect.DeepEqual(second.Policy, want) {
				t.Fatal("copy from standalone OAuth did not produce independent rights")
			}
			path = startCabinetConsent(t, browser, resource)
			if !strings.Contains(browser.get(path, http.StatusOK), snapshot.ID) {
				t.Fatal("source is unavailable before revocation")
			}
			if err := db.RevokeIncomingOAuthGrant(ctx, owner.ID, snapshot.ID); err != nil {
				t.Fatal(err)
			}
			browser.post(path, form(snapshot.ID), http.StatusNotFound)
			_, resolved, err := oauth.ResolveAccess(ctx, "", access)
			if err != nil || !reflect.DeepEqual(resolved.Policy, want) {
				t.Fatal("revoking the source changed the copied rights")
			}
			_, all := exchange(browser.post(path, form(anonymous.ID), http.StatusOK), resource, "")
			if !all.Policy.All || all.LinkID != "" || all.Secret != "" {
				t.Fatal("copy from link lost the All policy or copied link access settings")
			}
		})
	}
}

func TestIncomingOAuthConsentLargeExplicitPolicy(t *testing.T) {
	const toolCount = 10_000
	upstream := incomingConsentUpstream{ID: "large", Tools: make([]string, toolCount)}
	// The first three choices are all upstreams, all tools and resources.
	const toolOffset = 3
	bits := make([]byte, (toolCount+toolOffset+7)/8)
	for i := 0; i < toolCount; i++ {
		upstream.Tools[i] = "tool_" + strconv.Itoa(i)
		if i%5000 != 0 {
			index := toolOffset + i
			bits[index/8] |= 1 << uint(index%8)
		}
	}
	form := url.Values{"catalog_stamp": {"stamp"}, "allow_packed": {base64.RawURLEncoding.EncodeToString(bits)}}
	data := incomingConsentPage{CatalogStamp: "stamp", Upstreams: []incomingConsentUpstream{upstream}}
	policy, err := incomingConsentPolicy(data, form)
	if err != nil || policy.All || policy.Upstreams[upstream.ID].All || policy.Upstreams[upstream.ID].ResourcesAndPrompts ||
		len(policy.Upstreams[upstream.ID].Tools) != toolCount-2 || policy.Allows(upstream.ID, "tool_0") ||
		policy.Allows(upstream.ID, "tool_5000") || !policy.Allows(upstream.ID, "tool_9999") {
		t.Fatal("packed form did not preserve the large explicit set")
	}
	form.Set("allow", "all")
	if _, err := incomingConsentPolicy(data, form); err != core.ErrInvalid {
		t.Fatal("mixed encodings were accepted")
	}
	form.Del("allow")
	bits[len(bits)-1] |= 0x80
	form.Set("allow_packed", base64.RawURLEncoding.EncodeToString(bits))
	if _, err := incomingConsentPolicy(data, form); err != core.ErrInvalid {
		t.Fatal("packed form accepted a choice outside the catalog")
	}
}

func TestIncomingOAuthConsentProtectedLink(t *testing.T) {
	db, oauth, server := authorizeFixture(t, "sqlite")
	owner, err := db.Register(t.Context(), "owner", cabinetPassword, "")
	if err != nil {
		t.Fatal(err)
	}
	upstream := consentUpstream(t, db, owner.ID, "Link upstream")
	link, err := db.SaveGrant(t.Context(), owner.ID, core.Grant{
		Kind: "link", Protected: true, Name: "Protected <test>",
		Policy: core.Policy{Upstreams: map[string]core.Selection{upstream.ID: {Tools: []string{"read"}}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	browser := cabinetClient(t, server)
	csrf, session := browser.login("owner")
	resource := cabinetOrigin + "/mcp/" + link.Secret
	path := startCabinetConsent(t, browser, resource)
	body := browser.get(path, http.StatusOK)
	if !strings.Contains(body, "Protected &lt;test&gt;") || !strings.Contains(body, ">read<") ||
		strings.Contains(body, ">write<") || strings.Contains(body, `name="allow"`) || strings.Contains(body, link.Secret) {
		t.Fatal("link screen did not show the owner's current read-only permissions")
	}
	approve := url.Values{"csrf": {csrf}, "decision": {"approve"}, "allow": {"all"}}
	browser.post(path, approve, http.StatusBadRequest)
	approve.Del("allow")
	link.Policy.Upstreams[upstream.ID] = core.Selection{Tools: []string{"write"}}
	link, err = db.SaveGrant(t.Context(), owner.ID, link)
	if err != nil {
		t.Fatal(err)
	}
	code := consentCallback(t, browser.post(path, approve, http.StatusOK), true)
	token, err := oauth.RedeemCode(t.Context(), core.IncomingOAuthExchange{ClientID: "fixture", Code: code, RedirectURI: testAuthorizeRedirect, Resource: resource, Verifier: consentVerifier})
	if err != nil {
		t.Fatal(err)
	}
	_, grant, err := oauth.ResolveAccess(t.Context(), link.Secret, token.AccessToken)
	if err != nil || grant.LinkID != link.ID || grant.Policy.Allows(upstream.ID, "read") || !grant.Policy.Allows(upstream.ID, "write") {
		t.Fatal("the protected link did not use its current rights")
	}
	stored, err := db.Grant(t.Context(), owner.ID, grant.ID)
	if err != nil || stored.Policy.All || len(stored.Policy.Upstreams) != 0 {
		t.Fatal("the authorization for a protected link saved its own policy")
	}
	path = startCabinetConsent(t, browser, resource)
	link.Disabled = true
	if _, err := db.SaveGrant(t.Context(), owner.ID, link); err != nil {
		t.Fatal(err)
	}
	body = browser.get(path, http.StatusOK)
	if strings.Contains(body, `value="approve"`) || strings.Contains(body, link.Secret) {
		t.Fatal("inactive link still offers approval or exposes its secret")
	}
	browser.post(path, approve, http.StatusForbidden)
	consentCallback(t, browser.post(path, url.Values{"csrf": {csrf}, "decision": {"deny"}}, http.StatusOK), false)
	path = startCabinetConsent(t, browser, cabinetOrigin+"/mcp")
	if err := db.Logout(t.Context(), session); err != nil {
		t.Fatal(err)
	}
	browser.get(path, http.StatusForbidden)
	browser.post(path, approve, http.StatusForbidden)
}

func TestIncomingOAuthConsentAllUpstreams(t *testing.T) {
	db, oauth, server := authorizeFixture(t, "sqlite")
	owner, err := db.Register(t.Context(), "owner", cabinetPassword, "")
	if err != nil {
		t.Fatal(err)
	}
	upstream := consentUpstream(t, db, owner.ID, "Existing")
	browser := cabinetClient(t, server)
	csrf, _ := browser.login("owner")
	resource := cabinetOrigin + "/mcp"
	path := startCabinetConsent(t, browser, resource)
	body := browser.get(path, http.StatusOK)
	form := url.Values{"csrf": {csrf}, "decision": {"approve"}, "catalog_stamp": {cabinetHiddenValue(t, body, "catalog_stamp")}, "allow": {"all", "0:resources"}}
	code := consentCallback(t, browser.post(path, form, http.StatusOK), true)
	token, err := oauth.RedeemCode(t.Context(), core.IncomingOAuthExchange{ClientID: "fixture", Code: code, RedirectURI: testAuthorizeRedirect, Resource: resource, Verifier: consentVerifier})
	if err != nil {
		t.Fatal(err)
	}
	added := consentUpstream(t, db, owner.ID, "New")
	_, grant, err := oauth.ResolveAccess(t.Context(), "", token.AccessToken)
	if err != nil || !grant.Policy.All || !grant.Policy.Allows(added.ID, "read") ||
		grant.Policy.Upstreams[added.ID].ResourcesAndPrompts || !grant.Policy.Upstreams[upstream.ID].ResourcesAndPrompts {
		t.Fatal("all-upstreams did not grant tools dynamically and other features explicitly")
	}
}
