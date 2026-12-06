package gateway

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"mcp-bridge/internal/core"
)

func catalogTestPostgres(t *testing.T) string {
	t.Helper()
	dsn := os.Getenv("TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("TEST_POSTGRES_DSN unset")
	}
	resource, err := url.Parse(dsn)
	if err != nil || (resource.Scheme != "postgres" && resource.Scheme != "postgresql") {
		t.Fatal("invalid PostgreSQL test database URL")
	}
	pg, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal("could not open test database")
	}
	t.Cleanup(func() { pg.Close() })
	schema := "t005d3b_" + strings.ToLower(rand.Text())
	if _, err := pg.ExecContext(t.Context(), "CREATE SCHEMA "+schema); err != nil {
		t.Fatal("could not create isolated test schema")
	}
	t.Cleanup(func() {
		if _, err := pg.Exec("DROP SCHEMA " + schema + " CASCADE"); err != nil {
			t.Error("could not drop isolated test schema")
		}
	})
	query := resource.Query()
	query.Set("search_path", schema)
	resource.RawQuery = query.Encode()
	return resource.String()
}

func TestIncomingCatalogSubscriptionCore(t *testing.T) {
	for _, driver := range []string{"sqlite", "postgres"} {
		t.Run(driver, func(t *testing.T) {
			dsn, sqlDriver := filepath.Join(t.TempDir(), "catalog.sqlite"), driver
			if driver == "postgres" {
				dsn, sqlDriver = catalogTestPostgres(t), "pgx"
			}
			db, err := core.Open(t.Context(), core.Config{Driver: driver, DSN: dsn, Key: make([]byte, 32)})
			if err != nil {
				t.Fatal("could not initialize catalog test database")
			}
			t.Cleanup(func() { db.Close() })
			tickets, err := sql.Open(sqlDriver, dsn)
			if err != nil {
				t.Fatal("could not open OAuth ticket fixture")
			}
			t.Cleanup(func() { tickets.Close() })
			exerciseCatalogCore(t, db, tickets)
		})
	}
}

func exerciseCatalogCore(t *testing.T, db *core.Core, tickets *sql.DB) {
	t.Helper()
	ctx := t.Context()
	ownerAccount, err := db.Register(ctx, "owner", "test-password-owner", "")
	if err != nil {
		t.Fatal(err)
	}
	owner := ownerAccount.ID
	if err := db.SetSettings(ctx, owner, core.Settings{Registration: "open", PrivateMode: "deny"}); err != nil {
		t.Fatal(err)
	}
	otherAccount, err := db.Register(ctx, "other", "test-password-other", "")
	if err != nil {
		t.Fatal(err)
	}
	other := otherAccount.ID
	makeUpstream := func(account, name string) core.Upstream {
		t.Helper()
		u, err := db.SaveUpstream(ctx, account, core.Upstream{Name: name, URL: "https://example.test/mcp", Transport: "streamable"})
		if err != nil {
			t.Fatal(err)
		}
		return u
	}
	setCatalog := func(account string, u core.Upstream, definitions ...string) {
		t.Helper()
		items := make([]json.RawMessage, len(definitions))
		for i, item := range definitions {
			items[i] = json.RawMessage(item)
		}
		if err := db.CatalogFor(ctx, account, u, items); err != nil {
			t.Fatal(err)
		}
	}
	source, isolated := makeUpstream(owner, "owner"), makeUpstream(other, "other")
	setCatalog(owner, source, catalogTestToolA, catalogTestToolB)
	setCatalog(other, isolated, catalogTestToolA)
	policy := func(name string) core.Policy {
		return core.Policy{Upstreams: map[string]core.Selection{source.ID: {Tools: []string{name}}}}
	}
	manual := incomingGrant(t, db, owner, "token", false, policy("a"))
	public := incomingGrant(t, db, owner, "link", false, policy("a"))
	protected := incomingGrant(t, db, owner, "link", true, policy("a"))
	foreign := incomingGrant(t, db, other, "token", false, core.Policy{All: true})
	const origin = "https://bridge.example"
	const redirect = "https://client.example/callback"
	oauth, err := db.NewIncomingOAuth(origin, []core.IncomingOAuthClient{{ID: "client", Name: "Catalog test", RedirectURIs: []string{redirect}}})
	if err != nil {
		t.Fatal(err)
	}
	session, err := db.Login(ctx, "owner", "test-password-owner")
	if err != nil {
		t.Fatal(err)
	}
	redeem := func(path string, grants *core.Policy) string {
		t.Helper()
		q := core.IncomingOAuthRequest{ClientID: "client", RedirectURI: redirect, Resource: origin + path,
			ChallengeMethod: "S256", Challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"}
		key, err := oauth.BeginConsent(ctx, session, q)
		if err != nil {
			t.Fatal(err)
		}
		result, err := oauth.DecideConsent(ctx, session, key, true, grants)
		if err != nil {
			t.Fatal(err)
		}
		token, err := oauth.RedeemCode(ctx, core.IncomingOAuthExchange{ClientID: q.ClientID, Code: result.Code, RedirectURI: redirect,
			Resource: q.Resource, Verifier: "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"})
		if err != nil {
			t.Fatal(err)
		}
		return token.AccessToken
	}
	commonPolicy := policy("b")
	common, linked := redeem("/mcp", &commonPolicy), redeem("/mcp/"+protected.Secret, nil)
	backend := CoreBackend{DB: db, IncomingOAuth: oauth}
	handler, shutdown := NewManagedMCPHandler(backend, origin)
	h := handler.(*incomingHandler)
	h.catalogs.interval = 50 * time.Millisecond
	srv := catalogTestServer(h)
	t.Cleanup(srv.Close)
	endpoint := srv.URL + "/mcp"
	foreignProtected := catalogTestBody("4", catalogListenMethod, `"notifications":`+catalogTestFilter)
	denied, _ := incomingHTTP(t, endpoint+"/"+protected.Secret, foreign.Secret, "", "", foreignProtected,
		map[string]string{"Mcp-Protocol-Version": incomingStatelessVersion, "Mcp-Method": catalogListenMethod})
	if denied.StatusCode != http.StatusUnauthorized {
		t.Fatalf("foreign credential opened protected subscription: %d", denied.StatusCode)
	}

	manualStream := openCatalogTestStream(t, endpoint, manual.Secret, "3", catalogTestFilter)
	manualStream.ack(true)
	publicStream := openCatalogTestStream(t, endpoint+"/"+public.Secret, "", "3", catalogTestFilter)
	publicStream.ack(true)
	protectedStream := openCatalogTestStream(t, endpoint+"/"+protected.Secret, linked, "3", catalogTestFilter)
	protectedStream.ack(true)
	commonStream := openCatalogTestStream(t, endpoint, common, "3", catalogTestFilter)
	commonStream.ack(true)
	foreignStream := openCatalogTestStream(t, endpoint, foreign.Secret, "3", catalogTestFilter)
	foreignStream.ack(true)

	const editedB = `{"name":"b","description":"edited","inputSchema":{"type":"object"}}`
	setCatalog(owner, source, catalogTestToolA, editedB)
	commonStream.event()
	manualStream.quiet()
	publicStream.quiet()
	protectedStream.quiet()
	foreignStream.quiet()

	const editedA = `{"name":"a","description":"edited","inputSchema":{"type":"object","properties":{"value":{"type":"number"}}}}`
	setCatalog(owner, source, editedA, editedB)
	manualStream.event()
	publicStream.event()
	protectedStream.event()
	commonStream.quiet()
	foreignStream.quiet()
	toolClient := incomingMCPClient(t, endpoint, manual.Secret, "streamable-2026", nil)
	list, err := toolClient.ListTools(ctx, nil)
	if err != nil || len(list.Tools) != 1 || list.Tools[0].Description != "edited" {
		t.Fatal("catalog did not match the notification", err)
	}

	protected.Policy = policy("b")
	if _, err := db.SaveGrant(ctx, owner, protected); err != nil {
		t.Fatal(err)
	}
	protectedStream.event()
	publicStream.quiet()
	protectedGrant, err := backend.Resolve(ctx, protected.Secret, linked)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.DeleteGrant(ctx, owner, protectedGrant.GrantID); err != nil {
		t.Fatal(err)
	}
	protectedStream.end()

	// A manual bearer for the protected URL uses the same link policy.
	manualLink := openCatalogTestStream(t, endpoint+"/"+protected.Secret, manual.Secret, "6", catalogTestFilter)
	manualLink.ack(true)
	manual.Policy = core.Policy{}
	if _, err := db.SaveGrant(ctx, owner, manual); err != nil {
		t.Fatal(err)
	}
	manualStream.event()
	manualLink.quiet()
	if err := db.DeleteGrant(ctx, owner, manual.ID); err != nil {
		t.Fatal(err)
	}
	manualLink.end()
	manualStream.end()

	setCatalog(owner, source)
	publicStream.event()
	commonStream.event()
	foreignStream.quiet()

	// Expire only the original bearer while the subscription is still open.
	digest := sha256.Sum256([]byte(common))
	result, err := tickets.ExecContext(ctx, "UPDATE bridge_tickets SET expires=0 WHERE digest=$1", hex.EncodeToString(digest[:]))
	if err != nil {
		t.Fatal("could not expire OAuth ticket", err)
	}
	if rows, err := result.RowsAffected(); err != nil || rows != 1 {
		t.Fatalf("expected one OAuth ticket to expire, changed %d: %v", rows, err)
	}
	commonStream.end()

	closeCatalogTestHandler(t, shutdown)
	publicStream.end()
	foreignStream.end()
}

func TestIncomingCatalogSubscriptionRefresh(t *testing.T) {
	for _, transport := range []string{"streamable", "sse"} {
		t.Run(transport, func(t *testing.T) {
			db, owner, _ := incomingTestCore(t)
			ctx := t.Context()
			source := twoToolsServer()
			const (
				original = iota
				partial
				complete
			)
			var state atomic.Int32
			state.Store(original)
			var failedPages atomic.Int32
			source.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
				return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
					if method != "tools/list" {
						return next(ctx, method, req)
					}
					value := state.Load()
					list := req.(*mcp.ListToolsRequest)
					if value == partial && list.Params != nil && list.Params.Cursor != "" {
						failedPages.Add(1)
						return nil, errors.New("fixture second page failed")
					}
					result, err := next(ctx, method, req)
					if err == nil && value != original {
						page := result.(*mcp.ListToolsResult)
						if item := page.Tools[0]; item.Name == "a" {
							edited := *item
							edited.Description = "updated over HTTP"
							page.Tools[0] = &edited
						}
					}
					return result, err
				}
			})
			factory := func(*http.Request) *mcp.Server { return source }
			var outbound http.Handler = mcp.NewStreamableHTTPHandler(factory, nil)
			if transport == "sse" {
				outbound = mcp.NewSSEHandler(factory, nil)
			}
			up := httptest.NewServer(outbound)
			t.Cleanup(up.Close)
			record, err := db.SaveUpstream(ctx, owner, core.Upstream{Name: "source", URL: up.URL, Transport: transport})
			if err != nil {
				t.Fatal(err)
			}
			backend := CoreBackend{DB: db}
			if err := backend.Refresh(ctx, owner, record.ID); err != nil {
				t.Fatal("initial refresh", err)
			}
			grant := incomingGrant(t, db, owner, "token", false, core.Policy{All: true})
			handler, shutdown := NewManagedMCPHandler(backend, "")
			handler.(*incomingHandler).catalogs.interval = 40 * time.Millisecond
			bridge := catalogTestServer(handler)
			t.Cleanup(bridge.Close)
			endpoint := bridge.URL + "/mcp"
			stream := openCatalogTestStream(t, endpoint, grant.Secret, "1", catalogTestFilter)
			stream.ack(true)

			client := incomingMCPClient(t, endpoint, grant.Secret, "streamable-2026", nil)
			checkList := func(description string) {
				t.Helper()
				result, err := client.ListTools(ctx, nil)
				if err != nil || len(result.Tools) != 2 || result.Tools[0].Description != description || result.Tools[1].Description != "" {
					t.Fatalf("unexpected catalog after refresh (wanted description %q): %v", description, err)
				}
			}
			state.Store(partial)
			if err := backend.Refresh(ctx, owner, record.ID); err != errUpstream || failedPages.Load() != 1 {
				t.Fatalf("did not fail only after retrieving the first page: %v", err)
			}
			stream.quiet()
			checkList("")
			state.Store(complete)
			if err := backend.Refresh(ctx, owner, record.ID); err != nil {
				t.Fatal("complete refresh", err)
			}
			stream.event()
			checkList("updated over HTTP")
			closeCatalogTestHandler(t, shutdown)
			stream.end()
		})
	}
}
