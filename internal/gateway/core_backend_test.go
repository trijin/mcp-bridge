package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"mcp-bridge/internal/core"
)

func TestCoreOutboundIsolationAndCatalog(t *testing.T) {
	ctx := t.Context()
	db, err := core.Open(ctx, core.Config{Driver: "sqlite", DSN: filepath.Join(t.TempDir(), "db"), Key: make([]byte, 32)})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	admin, err := db.Register(ctx, "admin", "test-password-one", "")
	if err != nil {
		t.Fatal(err)
	}
	if err = db.SetSettings(ctx, admin.ID, core.Settings{Registration: "open", PrivateMode: "selected", AllowedCIDRs: []string{"127.0.0.1/32"}}); err != nil {
		t.Fatal(err)
	}
	owner, err := db.Register(ctx, "owner", "test-password-two", "")
	if err != nil {
		t.Fatal(err)
	}
	var change atomic.Pointer[func()]
	var fail atomic.Bool
	s := twoToolsServer()
	s.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, m string, r mcp.Request) (mcp.Result, error) {
			if m == "tools/list" && fail.Load() && r.(*mcp.ListToolsRequest).Params.Cursor != "" {
				return nil, errors.New("page failed")
			}
			return next(ctx, m, r)
		}
	})
	handler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return s }, nil)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer upstream-example" {
			t.Error("unexpected upstream credential")
			w.WriteHeader(401)
			return
		}
		if f := change.Swap(nil); f != nil {
			(*f)()
		}
		handler.ServeHTTP(w, r)
	}))
	defer up.Close()
	cfg := core.Upstream{Name: "source", URL: up.URL, Transport: "streamable", Auth: "bearer", Secret: "upstream-example"}
	u, err := db.SaveUpstream(ctx, owner.ID, cfg)
	if err != nil {
		t.Fatal(err)
	}
	other, err := db.SaveUpstream(ctx, admin.ID, cfg)
	if err != nil {
		t.Fatal(err)
	}
	policy := core.Policy{Upstreams: map[string]core.Selection{u.ID: {Tools: []string{"a"}}, other.ID: {All: true}}}
	g, err := db.SaveGrant(ctx, owner.ID, core.Grant{Name: "access", Kind: "token", Policy: policy})
	if err != nil {
		t.Fatal(err)
	}
	b := CoreBackend{DB: db}
	a, err := b.Resolve(ctx, "", g.Secret)
	if err != nil || a.AccountID != owner.ID || len(a.Upstreams) != 1 || a.Upstreams[0].ID != u.ID || !a.Upstreams[0].Tools["a"] || a.Upstreams[0].AllTools || a.Upstreams[0].Headers["Authorization"] != "Bearer upstream-example" {
		t.Fatal("incorrect resolution", err)
	}
	g.Policy = core.Policy{}
	if _, err = db.SaveGrant(ctx, owner.ID, g); err != nil {
		t.Fatal(err)
	}
	if a, err = b.Resolve(ctx, "", g.Secret); err != nil || len(a.Upstreams) != 0 {
		t.Fatal("stale grant", err)
	}
	if err = b.Refresh(ctx, owner.ID, u.ID); err != nil {
		t.Fatal(err)
	}
	fail.Store(true)
	if err = b.Refresh(ctx, owner.ID, u.ID); err != errUpstream {
		t.Fatal("partial refresh", err)
	}
	current, err := db.Upstream(ctx, owner.ID, u.ID)
	if err != nil || len(current.Catalog) != 2 {
		t.Fatal("catalog overwritten", err)
	}
	fail.Store(false)
	for _, work := range []func(context.Context, string, string) error{b.Refresh, b.CheckAvailability} {
		edit := func() {
			current.URL += "/new"
			var err error
			current, err = db.SaveUpstream(ctx, owner.ID, current)
			if err != nil {
				t.Error(err)
			}
		}
		change.Store(&edit)
		if err := work(ctx, owner.ID, u.ID); !errors.Is(err, core.ErrConflict) {
			t.Fatal("accepted stale snapshot", err)
		}
	}
	for _, v := range []core.Upstream{{Auth: "oauth"}, {Auth: "unknown"}, {Auth: "headers", Secret: "null"}, {Auth: "bearer"}} {
		if !upstream(v).AuthError {
			t.Fatal("invalid auth accepted", v.Auth)
		}
	}
	raw, _ := json.Marshal(map[string]string{"X-Custom": "value"})
	if upstream(core.Upstream{Auth: "headers", Secret: string(raw)}).Headers["X-Custom"] != "value" {
		t.Fatal("custom headers lost")
	}
}

func TestCatalogRefreshRecoversAvailabilityInObservationOrder(t *testing.T) {
	for _, driver := range []string{"sqlite", "postgres"} {
		t.Run(driver, func(t *testing.T) {
			ctx := t.Context()
			dsn := filepath.Join(t.TempDir(), "catalog.sqlite")
			if driver == "postgres" {
				dsn = catalogTestPostgres(t)
			}
			db, err := core.Open(ctx, core.Config{Driver: driver, DSN: dsn, Key: make([]byte, 32)})
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			owner, err := db.Register(ctx, "owner", "fixture-password", "")
			if err != nil {
				t.Fatal(err)
			}
			var pause atomic.Pointer[func()]
			var reject, failPage atomic.Bool
			s := twoToolsServer()
			s.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
				return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
					if method == "tools/list" && failPage.Load() && req.(*mcp.ListToolsRequest).Params.Cursor != "" {
						return nil, errors.New("page failed")
					}
					return next(ctx, method, req)
				}
			})
			handler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return s }, nil)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if f := pause.Swap(nil); f != nil {
					(*f)()
				}
				if reject.Load() {
					w.WriteHeader(http.StatusServiceUnavailable)
					return
				}
				handler.ServeHTTP(w, r)
			}))
			defer server.Close()
			u, err := db.SaveUpstream(ctx, owner.ID, core.Upstream{Name: "source", URL: server.URL, Transport: "streamable"})
			if err != nil {
				t.Fatal(err)
			}
			b := CoreBackend{DB: db, httpClient: server.Client}
			refresh := func() error { return b.Refresh(ctx, owner.ID, u.ID) }
			probe := func() error { return b.CheckAvailability(ctx, owner.ID, u.ID) }
			check := func(err error, wantFailure bool) {
				t.Helper()
				if (err != nil) != wantFailure {
					t.Fatalf("operation error = %v, want failure = %t", err, wantFailure)
				}
			}
			assertStatus := func(unavailable bool, down, recovered int) {
				t.Helper()
				state, err := db.Upstream(ctx, owner.ID, u.ID)
				check(err, false)
				if state.Unavailable != unavailable || len(state.Catalog) != 2 {
					t.Fatalf("unavailable = %t, want %t, catalog size = %d, want 2", state.Unavailable, unavailable, len(state.Catalog))
				}
				notices, err := db.Notices(ctx, owner.ID)
				check(err, false)
				counts := map[string]int{}
				for _, n := range notices {
					counts[n.Event]++
				}
				if counts["unavailable"] != down || counts["recovered"] != recovered {
					t.Fatalf("availability notices = %v, want unavailable=%d recovered=%d", counts, down, recovered)
				}
			}
			interleave := func(older func() error, newer func(), olderFailure bool) {
				t.Helper()
				entered, resume := make(chan struct{}), make(chan struct{})
				unblock := sync.OnceFunc(func() { close(resume) })
				defer unblock()
				hold := func() {
					close(entered)
					<-resume
				}
				pause.Store(&hold)
				done := make(chan error, 1)
				go func() { done <- older() }()
				select {
				case <-entered:
				case err := <-done:
					t.Fatalf("older observation finished before barrier: %v", err)
				case <-time.After(10 * time.Second):
					t.Fatal("older observation never reached barrier")
				}
				newer()
				unblock()
				check(<-done, olderFailure)
			}

			check(refresh(), false)
			reject.Store(true)
			check(probe(), true)
			assertStatus(true, 1, 0)
			reject.Store(false)
			failPage.Store(true)
			check(refresh(), true)
			assertStatus(true, 1, 0)
			failPage.Store(false)

			// A repeated failure in the same episode still supersedes an older refresh.
			interleave(refresh, func() {
				reject.Store(true)
				check(probe(), true)
				reject.Store(false)
			}, false)
			assertStatus(true, 1, 0)

			// Recovery commits while an older probe is still waiting for its response.
			interleave(probe, func() {
				check(refresh(), false)
				assertStatus(false, 1, 1)
				reject.Store(true)
			}, true)
			assertStatus(false, 1, 1)
			reject.Store(false)
			check(probe(), false)
			check(refresh(), false)
			assertStatus(false, 1, 1)
		})
	}
}

func TestRefreshPreservesWireSchemaAndRejectsOversizedPages(t *testing.T) {
	ctx := t.Context()
	db, err := core.Open(ctx, core.Config{Driver: "sqlite", DSN: filepath.Join(t.TempDir(), "db"), Key: make([]byte, 32)})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	owner, err := db.Register(ctx, "owner", "test-password-one", "")
	if err != nil {
		t.Fatal(err)
	}
	if err = db.SetSettings(ctx, owner.ID, core.Settings{Registration: "closed", PrivateMode: "selected", AllowedCIDRs: []string{"127.0.0.1/32"}}); err != nil {
		t.Fatal(err)
	}
	var integer atomic.Int64
	var flood atomic.Bool
	var pages atomic.Int32
	padding := strings.Repeat("x", 2<<20)
	s := twoToolsServer()
	s.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, r mcp.Request) (mcp.Result, error) {
			if method != "tools/list" {
				return next(ctx, method, r)
			}
			n := integer.Load()
			schema := json.RawMessage(fmt.Sprintf(`{"type":"object","properties":{"id":{"const":%d,"enum":[%d]}}}`, n, n))
			if n == 0 {
				schema = json.RawMessage(`{"type":"object","properties":{"id":{"const":1e400}}}`)
			}
			tool := &mcp.Tool{Name: "precise", InputSchema: schema, OutputSchema: schema}
			result := &mcp.ListToolsResult{Tools: []*mcp.Tool{tool}}
			if flood.Load() {
				index := pages.Add(1)
				result.Meta = mcp.Meta{"padding": padding}
				tool.Name = fmt.Sprintf("page_%d", index)
				result.NextCursor = tool.Name
			}
			return result, nil
		}
	})
	up := httptest.NewServer(mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return s }, &mcp.StreamableHTTPOptions{JSONResponse: true}))
	defer up.Close()
	cfg, err := db.SaveUpstream(ctx, owner.ID, core.Upstream{Name: "precise", URL: up.URL, Transport: "streamable", Auth: "none"})
	if err != nil {
		t.Fatal(err)
	}
	b := CoreBackend{DB: db}
	for _, n := range []int64{9007199254740992, 9007199254740993} {
		integer.Store(n)
		if err = b.Refresh(ctx, owner.ID, cfg.ID); err != nil {
			t.Fatal(err)
		}
		v, e := db.Upstream(ctx, owner.ID, cfg.ID)
		if e != nil || len(v.Catalog) != 1 || bytes.Count(v.Catalog[0], []byte(strconv.FormatInt(n, 10))) != 4 {
			t.Fatal("input/output schema numbers changed", e)
		}
	}
	notices, err := db.Notices(ctx, owner.ID)
	if err != nil {
		t.Fatal(err)
	}
	var changed bool
	for _, notice := range notices {
		if notice.Event == "tools_changed" {
			changed = true
		}
	}
	if !changed {
		t.Fatal("precision-only change was lost")
	}
	integer.Store(0)
	if err = b.Refresh(ctx, owner.ID, cfg.ID); err != errUpstream {
		t.Fatal("expected SDK numeric range rejection", err)
	}
	v, err := db.Upstream(ctx, owner.ID, cfg.ID)
	if err != nil || len(v.Catalog) != 1 || !bytes.Contains(v.Catalog[0], []byte("9007199254740993")) {
		t.Fatal("SDK range rejection replaced stored tool", err)
	}
	integer.Store(9007199254740993)
	flood.Store(true)
	if err = b.Refresh(ctx, owner.ID, cfg.ID); err != errUpstream || pages.Load() != 16 {
		t.Fatalf("catalog budget: pages=%d err=%v", pages.Load(), err)
	}
	v, err = db.Upstream(ctx, owner.ID, cfg.ID)
	if err != nil || len(v.Catalog) != 1 || !bytes.Contains(v.Catalog[0], []byte("9007199254740993")) {
		t.Fatal("partial catalog replaced stored tool", err)
	}
}
