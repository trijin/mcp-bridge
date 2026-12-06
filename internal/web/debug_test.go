package web

import (
	"context"
	"encoding/json"
	"html"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"mcp-bridge/internal/core"
	"mcp-bridge/internal/gateway"
)

func TestCabinetUpstreamDebug(t *testing.T) {
	for _, driver := range []string{"sqlite", "postgres"} {
		t.Run(driver, func(t *testing.T) {
			ctx := t.Context()
			db := cabinetDB(t, driver, "")
			admin, err := db.Register(ctx, "debug-admin", cabinetPassword, "")
			if err != nil {
				t.Fatal(err)
			}
			if err := db.SetSettings(ctx, admin.ID, core.Settings{
				Registration: "open", PrivateMode: "selected", AllowedCIDRs: []string{"127.0.0.1/32"},
			}); err != nil {
				t.Fatal(err)
			}
			owner, err := db.Register(ctx, "debug-owner", cabinetPassword, "")
			if err != nil {
				t.Fatal(err)
			}
			const transportSecret = "fixture-do-not-render-upstream-token"
			const number = json.Number("9007199254740993")
			service := mcp.NewServer(&mcp.Implementation{Name: "debug-fixture", Version: "1"}, nil)
			mcp.AddTool(service, &mcp.Tool{Name: "inspect"}, func(context.Context, *mcp.CallToolRequest, map[string]any) (*mcp.CallToolResult, any, error) {
				return &mcp.CallToolResult{StructuredContent: map[string]any{"result": number}}, nil, nil
			})
			handler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return service }, nil)
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Authorization") != "Bearer "+transportSecret {
					w.WriteHeader(http.StatusUnauthorized)
					return
				}
				handler.ServeHTTP(w, r)
			}))
			defer upstream.Close()

			app, err := New(db, Config{PublicBaseURL: cabinetOrigin})
			if err != nil {
				t.Fatal(err)
			}
			mux := http.NewServeMux()
			mux.Handle("/mcp", gateway.NewMCPHandler(gateway.CoreBackend{DB: db}, cabinetOrigin))
			mux.Handle("/", app)
			server := httptest.NewTLSServer(mux)
			defer server.Close()
			makeUpstream := func(actor core.Account, name string) core.Upstream {
				t.Helper()
				u, err := db.SaveUpstream(ctx, actor.ID, core.Upstream{Name: name, URL: upstream.URL + "/fixture-private-path", Transport: "streamable", Auth: "bearer", Secret: transportSecret})
				if err != nil {
					t.Fatal(err)
				}
				seedPolicyCatalog(t, db, actor.ID, u, "inspect")
				return u
			}
			openSession := func(actor core.Account, u core.Upstream) (func(string), string) {
				t.Helper()
				g, err := db.SaveGrant(ctx, actor.ID, core.Grant{Name: "fixture", Kind: "token",
					Policy: core.Policy{Upstreams: map[string]core.Selection{u.ID: {All: true}}},
				})
				if err != nil {
					t.Fatal(err)
				}
				client := mcp.NewClient(&mcp.Implementation{Name: "debug-fixture-client", Version: "1"}, &mcp.ClientOptions{Logger: slog.New(slog.DiscardHandler)})
				session, err := client.Connect(ctx, &mcp.StreamableClientTransport{
					Endpoint: server.URL + "/mcp", DisableStandaloneSSE: true, MaxRetries: -1,
					HTTPClient: &http.Client{Transport: grantTestBearer{next: server.Client().Transport, token: g.Secret}},
				}, &mcp.ClientSessionOptions{ProtocolVersion: "2025-11-25"})
				if err != nil {
					t.Fatal("could not open fixture MCP session")
				}
				t.Cleanup(func() { _ = session.Close() })
				tools, err := session.ListTools(ctx, nil)
				if err != nil || len(tools.Tools) != 1 {
					t.Fatal("fixture tool not visible to caller")
				}
				return func(marker string) {
					t.Helper()
					result, err := session.CallTool(ctx, &mcp.CallToolParams{Name: tools.Tools[0].Name, Arguments: map[string]any{"n": number, "marker": marker}})
					if err != nil || result.IsError {
						t.Fatal("fixture call did not succeed")
					}
				}, g.Secret
			}
			a, b, c := makeUpstream(owner, "Первый"), makeUpstream(owner, "Второй"), makeUpstream(admin, "Другой аккаунт")
			callA, actorSecret := openSession(owner, a)
			callB, _ := openSession(owner, b)
			callC, _ := openSession(admin, c)
			ownerBrowser, adminBrowser := cabinetClient(t, server), cabinetClient(t, server)
			ownerCSRF, _ := ownerBrowser.login(owner.Login)
			adminCSRF, _ := adminBrowser.login(admin.Login)
			journal := func(u core.Upstream) string { return upstreamPath(u.ID) + "/debug" }
			form := func(b cabinetBrowser, path, csrf, state string) url.Values {
				t.Helper()
				view := b.get(path, http.StatusOK)
				return url.Values{"csrf": {csrf}, "capture": {state},
					"revision":         {cabinetHiddenValue(t, view, "revision")},
					"capture_revision": {cabinetHiddenValue(t, view, "capture_revision")}}
			}
			if !strings.Contains(ownerBrowser.get(upstreamPath(a.ID), http.StatusOK), journal(a)) ||
				!strings.Contains(ownerBrowser.get(journal(a), http.StatusOK), "выключена") {
				t.Fatal("debug entry point or default state missing")
			}
			callA("before-opt-in")
			if entries, err := db.DebugEntries(ctx, owner.ID, a.ID); err != nil || len(entries) != 0 {
				t.Fatal("default capture is enabled")
			}
			turnOn := form(ownerBrowser, journal(a), ownerCSRF, "off")
			ownerBrowser.post(journal(a), nil, http.StatusForbidden)
			adminBrowser.get(journal(a), http.StatusNotFound)
			adminBrowser.post(journal(a), url.Values{"csrf": {adminCSRF}, "capture": {"off"}, "revision": {"1"}, "capture_revision": {"0"}}, http.StatusNotFound)
			wrongRevision := turnOn.Get("revision")
			turnOn.Set("revision", "987654321")
			ownerBrowser.post(journal(a), turnOn, http.StatusConflict)
			turnOn.Set("revision", wrongRevision)
			ownerBrowser.post(journal(a), turnOn, http.StatusSeeOther)
			ownerBrowser.post(journal(a), turnOn, http.StatusConflict)
			adminBrowser.post(journal(c), form(adminBrowser, journal(c), adminCSRF, "off"), http.StatusSeeOther)

			const marker = "<script>debug-injection-fixture</script>"
			callA(marker)
			callB("different-upstream")
			callC("different-owner")
			entries, err := db.DebugEntries(ctx, owner.ID, a.ID)
			if err != nil || len(entries) != 1 {
				t.Fatal("unexpected owned entries after opt-in")
			}
			var args struct {
				Marker string
				N      json.Number
			}
			var output struct {
				StructuredContent struct{ Result json.Number }
			}
			if json.Unmarshal(entries[0].Args, &args) != nil || args.Marker != marker || args.N != number ||
				json.Unmarshal(entries[0].Result, &output) != nil || output.StructuredContent.Result != number {
				t.Fatal("recording changed the JSON arguments or result")
			}
			page, res := ownerBrowser.request(http.MethodGet, journal(a)+"?view=saved", "", nil, http.StatusOK)
			if res.Header.Get("Cache-Control") != "no-store" || res.Header.Get("Referrer-Policy") != "no-referrer" ||
				!strings.Contains(page, "debug-injection-fixture") || strings.Contains(page, marker) ||
				strings.Contains(page, "fixture-private-path") || strings.Contains(page, transportSecret) ||
				strings.Contains(page, actorSecret) || strings.Contains(page, "different-owner") ||
				strings.Contains(page, "different-upstream") {
				t.Fatal("journal rendered active HTML, exposed credentials or crossed its scope")
			}
			if !strings.Contains(adminBrowser.get(journal(c)+"?view=saved", http.StatusOK), "different-owner") ||
				!strings.Contains(ownerBrowser.get(journal(b)+"?view=saved", http.StatusOK), "На этой странице нет записей") {
				t.Fatal("journals failed to separate enabled and disabled connections")
			}
			ownerBrowser.post(journal(a), form(ownerBrowser, journal(a), ownerCSRF, "on"), http.StatusSeeOther)
			callA("after-opt-out")
			ownerBrowser.post(journal(a), turnOn, http.StatusConflict)
			if page := ownerBrowser.get(journal(a)+"?view=saved", http.StatusOK); !strings.Contains(page, "debug-injection-fixture") || strings.Contains(page, "after-opt-out") {
				t.Fatal("disabling capture removed history or stored a subsequent call")
			}
			ownerBrowser.post(journal(a), form(ownerBrowser, journal(a), ownerCSRF, "off"), http.StatusSeeOther)
			callA("second-capture")
			if strings.Contains(ownerBrowser.get(journal(a), http.StatusOK), "second-capture") {
				t.Fatal("toggle view loaded journal records")
			}
			firstPage := ownerBrowser.get(journal(a)+"?view=saved", http.StatusOK)
			next := hiddenDebugNext(t, firstPage)
			secondPage := ownerBrowser.get(next, http.StatusOK)
			if strings.Count(firstPage, "debug-json") != 2 || strings.Count(secondPage, "debug-json") != 2 || strings.Contains(secondPage, "Дальше") ||
				strings.Contains(firstPage, "second-capture") == strings.Contains(secondPage, "second-capture") {
				t.Fatal("keyset did not limit each page to one distinct entry")
			}
			ownerBrowser.get(journal(a)+"?view=saved&before=bad", http.StatusBadRequest)
			ownerBrowser.post(journal(a), form(ownerBrowser, journal(a), ownerCSRF, "on"), http.StatusSeeOther)
			callA("after-second-opt-out")
			more, err := db.DebugEntries(ctx, owner.ID, a.ID)
			if err != nil || len(more) != 2 {
				t.Fatal("turning off capture from the summary changed stored history")
			}
			ownerBrowser.post(upstreamPath(a.ID)+"/delete", url.Values{"csrf": {ownerCSRF}}, http.StatusSeeOther)
			ownerBrowser.get(journal(a), http.StatusNotFound)
		})
	}
}

func hiddenDebugNext(t *testing.T, page string) string {
	t.Helper()
	link := regexp.MustCompile(`href="([^"]+)">Дальше</a>`).FindStringSubmatch(page)
	if len(link) != 2 {
		t.Fatal("continuation link missing")
	}
	return html.UnescapeString(link[1])
}
