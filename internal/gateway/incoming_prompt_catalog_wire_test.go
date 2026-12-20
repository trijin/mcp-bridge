package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"mcp-bridge/internal/core"
)

const promptCatalogTestFilter = `{"promptsListChanged":true}`

func TestIncomingPromptCatalogWire(t *testing.T) {
	for _, driver := range []string{"sqlite", "postgres"} {
		t.Run(driver, func(t *testing.T) {
			dsn := filepath.Join(t.TempDir(), "prompts.sqlite")
			if driver == "postgres" {
				dsn = catalogTestPostgres(t)
			}
			db, err := core.Open(t.Context(), core.Config{Driver: driver, DSN: dsn, Key: make([]byte, 32)})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { db.Close() })
			owner, err := db.Register(t.Context(), "owner", "test-password-owner", "")
			if err != nil {
				t.Fatal(err)
			}
			if err := db.SetSettings(t.Context(), owner.ID, core.Settings{
				Registration: "open", PrivateMode: "selected", AllowedCIDRs: []string{"127.0.0.1/32"},
			}); err != nil {
				t.Fatal(err)
			}
			for _, transport := range []string{"streamable", "sse"} {
				t.Run(transport, func(t *testing.T) { exerciseIncomingPromptCatalogWire(t, db, owner.ID, transport) })
			}
		})
	}
}

func exerciseIncomingPromptCatalogWire(t *testing.T, db *core.Core, owner, transport string) {
	t.Helper()
	const begin = "unchanged"
	type pageState struct {
		description string
		partial     bool
	}
	var current atomic.Pointer[pageState]
	current.Store(&pageState{description: begin})
	version := incomingStatelessVersion
	if transport == "sse" {
		version = incomingStatefulCompletionVersion
	}
	source := mcp.NewServer(implementation, &mcp.ServerOptions{
		Capabilities:              &mcp.ServerCapabilities{Prompts: &mcp.PromptCapabilities{}},
		SupportedProtocolVersions: []string{version},
	})
	source.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
			if method != promptFeatureList.method {
				return next(ctx, method, req)
			}
			state := current.Load()
			list := req.(*mcp.ListPromptsRequest)
			if state.partial && list.Params.Cursor == "next" {
				return nil, errIncomingFeature
			}
			result := &mcp.ListPromptsResult{Prompts: []*mcp.Prompt{{Name: "prompt", Description: state.description}}}
			if state.partial {
				result.NextCursor = "next"
			}
			return result, nil
		}
	})
	factory := func(*http.Request) *mcp.Server { return source }
	var upstreamHandler http.Handler = mcp.NewStreamableHTTPHandler(factory, &mcp.StreamableHTTPOptions{Stateless: true})
	if transport == "sse" {
		upstreamHandler = mcp.NewSSEHandler(factory, nil)
	}
	up := httptest.NewServer(upstreamHandler)
	t.Cleanup(up.Close)
	u := featureTestUpstream(t, db, owner, transport, up.URL)
	h, shutdown := NewManagedMCPHandler(CoreBackend{DB: db}, "")
	handler := h.(*incomingHandler)
	handler.catalogs.interval = 25 * time.Millisecond
	handler.promptCatalogs.limits.interval = 50 * time.Millisecond
	handler.promptCatalogs.limits.startSpacing = time.Millisecond
	handler.promptCatalogs.recheck = 20 * time.Millisecond
	handler.promptCatalogs.admitFor = 3 * time.Second
	server := catalogTestServer(h)
	t.Cleanup(server.CloseClientConnections)
	t.Cleanup(server.Close)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := shutdown(ctx); err != nil {
			t.Error("shutdown", err)
		}
	})
	endpoint := server.URL + "/mcp"
	saveTool := func(raw string) {
		t.Helper()
		if err := db.CatalogFor(t.Context(), owner, u, []json.RawMessage{json.RawMessage(raw)}); err != nil {
			t.Fatal(err)
		}
	}
	saveTool(catalogTestToolA)
	g := incomingGrant(t, db, owner, "token", false, core.Policy{Upstreams: map[string]core.Selection{
		u.ID: {All: true, ResourcesAndPrompts: true},
	}})
	hidden := incomingGrant(t, db, owner, "token", false, core.Policy{Upstreams: map[string]core.Selection{
		u.ID: {All: true},
	}})
	tools := openCatalogTestStream(t, endpoint, g.Secret, `8`, catalogTestFilter)
	tools.ack(true)
	handler.promptCatalogs.mu.Lock()
	cold := handler.promptCatalogs.poller == nil
	handler.promptCatalogs.mu.Unlock()
	if !cold {
		t.Fatal("tools-only stream started prompt polling")
	}
	mixed := openCatalogTestStream(t, endpoint, g.Secret, `"combined"`,
		`{"toolsListChanged":true,"promptsListChanged":true,"resourcesListChanged":true,"resourceSubscriptions":["test:uri"]}`)
	mixed.ackFilter(`{"toolsListChanged":true,"promptsListChanged":true}`)
	prompts := openCatalogTestStream(t, endpoint, g.Secret, `9`, promptCatalogTestFilter)
	prompts.ackFilter(promptCatalogTestFilter)
	other := openCatalogTestStream(t, endpoint, hidden.Secret, `"hidden"`, promptCatalogTestFilter)
	other.ackFilter(promptCatalogTestFilter)
	handler.promptCatalogs.mu.Lock()
	poller := handler.promptCatalogs.poller
	handler.promptCatalogs.mu.Unlock()
	poller.mu.Lock()
	shared := len(poller.entries) == 1 && poller.leases == 2
	poller.mu.Unlock()
	if !shared {
		t.Fatal("visible observers did not share one upstream or hidden observer acquired a lease")
	}
	saveTool(catalogTestToolB)
	mixed.event()
	tools.event()
	prompts.quiet()

	waitState := func(after uint64, failed bool) promptPollState {
		t.Helper()
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			poller.mu.Lock()
			var state promptPollState
			for _, entry := range poller.entries {
				state = entry.state
			}
			poller.mu.Unlock()
			if state.revision > after && state.failed == failed {
				return state
			}
			time.Sleep(time.Millisecond)
		}
		t.Fatal("prompt scan did not publish the expected state")
		return promptPollState{}
	}
	previous := waitState(0, false).revision
	current.Store(&pageState{description: "partial", partial: true})
	failed := waitState(previous, true)
	mixed.quiet()
	prompts.quiet()
	current.Store(&pageState{description: begin})
	recovered := waitState(failed.revision, false)
	mixed.quiet()
	prompts.quiet()
	current.Store(&pageState{description: "changed"})
	waitState(recovered.revision, false)
	mixed.eventMethod(promptChangedMethod)
	prompts.eventMethod(promptChangedMethod)
	tools.quiet()
	other.quiet()
	_, raw := incomingHTTP(t, endpoint, g.Secret, "", "", catalogTestBody("30", promptFeatureList.method, ""),
		map[string]string{"Mcp-Protocol-Version": incomingStatelessVersion, "Mcp-Method": promptFeatureList.method})
	if !strings.Contains(raw, `"description":"changed"`) {
		t.Fatalf("ordinary prompts/list did not return the change: %s", raw)
	}
	g.Disabled = true
	if _, err := db.SaveGrant(t.Context(), owner, g); err != nil {
		t.Fatal(err)
	}
	mixed.end()
	prompts.end()
	tools.end()
	closeCatalogTestHandler(t, shutdown)
	other.end()
	poller.mu.Lock()
	defer poller.mu.Unlock()
	if poller.leases != 0 || poller.running != 0 {
		t.Fatal("shutdown left prompt leases or work")
	}
}

type promptCatalogGate struct {
	catalogFixture
	beforeResolve atomic.Pointer[func()]
}

func (f *promptCatalogGate) Resolve(ctx context.Context, link, bearer string) (Access, error) {
	if run := f.beforeResolve.Swap(nil); run != nil {
		(*run)()
	}
	return f.catalogFixture.Resolve(ctx, link, bearer)
}

func promptCatalogTestGate() *promptCatalogGate {
	f := new(promptCatalogGate)
	f.list.Store(&Access{AccountID: "fixture", GrantID: "fixture-token", Upstreams: []Upstream{
		{ID: "source", ResourcesAndPrompts: true},
	}})
	return f
}

func usePromptCatalogTestPoller(h *incomingHandler, scan promptPollScan) *promptPoller {
	c := &h.promptCatalogs
	c.source = h.newPromptSnapshotSource()
	c.poller = newPromptPoller(c.limits, c.source.key, scan)
	return c.poller
}

func testPromptCatalogSnapshot() catalogPollSnapshot {
	return catalogPollSnapshot{prompts: featureListSnapshot{sum: catalogFingerprint{1}, items: 1, bytes: 42}}
}

func editPromptCatalogTestSnapshot(poller *promptPoller) {
	poller.mu.Lock()
	defer poller.mu.Unlock()
	for _, entry := range poller.entries {
		entry.state.revision++
		entry.state.snapshot.prompts.sum[0]++
	}
}

func TestIncomingPromptCatalogAdmission(t *testing.T) {
	for _, mode := range []string{"deadline", "revoked-before-ack", "superseded-before-ack"} {
		t.Run(mode, func(t *testing.T) {
			f := promptCatalogTestGate()
			handler, shutdown := NewManagedMCPHandler(f, "")
			h := handler.(*incomingHandler)
			h.catalogs.interval = 20 * time.Millisecond
			h.promptCatalogs.recheck = 10 * time.Millisecond
			h.promptCatalogs.admitFor = 100 * time.Millisecond
			poller := usePromptCatalogTestPoller(h, func(ctx context.Context, _ incomingIdentity, _ promptPollKey) (catalogPollSnapshot, <-chan struct{}, error) {
				if mode == "deadline" {
					<-ctx.Done()
					return catalogPollSnapshot{}, nil, ctx.Err()
				}
				return testPromptCatalogSnapshot(), nil, nil
			})
			if mode != "deadline" {
				id := incomingIdentity{account: "fixture", grant: "fixture-token", path: "/mcp"}
				cached, err := poller.watch(t.Context(), id, "source")
				if err != nil {
					t.Fatal(err)
				}
				defer cached.close()
				if _, fresh, changed := cached.view(); !fresh {
					select {
					case <-changed:
					case <-time.After(time.Second):
						t.Fatal("baseline was never prepared")
					}
				}
				reads := 0
				var gate func()
				gate = func() {
					reads++
					if reads == 3 { // HTTP access, ready baseline, then ACK confirmation.
						if mode == "revoked-before-ack" {
							f.deny.Store(true)
						} else {
							editPromptCatalogTestSnapshot(poller)
						}
						return
					}
					f.beforeResolve.Store(&gate)
				}
				f.beforeResolve.Store(&gate)
			}
			server := catalogTestServer(h)
			t.Cleanup(server.Close)
			stream := openCatalogTestStream(t, server.URL+"/mcp", "", "17", promptCatalogTestFilter)
			if mode == "superseded-before-ack" {
				stream.ackFilter(promptCatalogTestFilter)
				stream.quiet()
				closeCatalogTestHandler(t, shutdown)
				stream.end()
				return
			}
			first := stream.data()
			if string(first.ID) != "17" || len(first.Error) == 0 || first.Method != "" {
				t.Fatal("admission failure did not precede ACK", first)
			}
			if _, _, ok := stream.next(); ok {
				t.Fatal("unexpected subscription after rejected initial admission")
			}
			closeCatalogTestHandler(t, shutdown)
			poller.mu.Lock()
			defer poller.mu.Unlock()
			if poller.leases != 0 || poller.running != 0 {
				t.Fatal("admission error retained polling demand")
			}
		})
	}
}

func TestIncomingPromptCatalogRevokedBeforeEvent(t *testing.T) {
	f := promptCatalogTestGate()
	handler, shutdown := NewManagedMCPHandler(f, "")
	h := handler.(*incomingHandler)
	h.catalogs.interval = 25 * time.Millisecond
	poller := usePromptCatalogTestPoller(h, func(context.Context, incomingIdentity, promptPollKey) (catalogPollSnapshot, <-chan struct{}, error) {
		return testPromptCatalogSnapshot(), nil, nil
	})
	server := catalogTestServer(h)
	t.Cleanup(server.CloseClientConnections)
	t.Cleanup(server.Close)
	stream := openCatalogTestStream(t, server.URL+"/mcp", "", "1", promptCatalogTestFilter)
	stream.ackFilter(promptCatalogTestFilter)
	revoke := func() { f.deny.Store(true) }
	prepare := func() {
		editPromptCatalogTestSnapshot(poller)
		f.beforeResolve.Store(&revoke) // The next resolve is before writing the candidate.
	}
	f.beforeResolve.Store(&prepare)
	stream.end()
	closeCatalogTestHandler(t, shutdown)
}

func TestIncomingPromptCatalogSlowWriter(t *testing.T) {
	f := promptCatalogTestGate()
	handler, shutdown := NewManagedMCPHandler(f, "")
	h := handler.(*incomingHandler)
	h.catalogs.interval = 25 * time.Millisecond
	poller := usePromptCatalogTestPoller(h, func(context.Context, incomingIdentity, promptPollKey) (catalogPollSnapshot, <-chan struct{}, error) {
		return testPromptCatalogSnapshot(), nil, nil
	})
	writer, unread := net.Pipe()
	defer writer.Close()
	defer unread.Close()
	w := &catalogFailWriter{ResponseRecorder: httptest.NewRecorder(), failAt: 2, blocked: writer}
	w.onFlush = func(i int) {
		if i == 1 {
			editPromptCatalogTestSnapshot(poller)
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), catalogWriteTimeout+3*time.Second)
	defer cancel()
	handler.ServeHTTP(w, catalogTestRequest(ctx, "http://example.test/mcp", "", "1", promptCatalogTestFilter))
	closeCatalogTestHandler(t, shutdown)
	var timeout net.Error
	if !errors.As(w.flushErr, &timeout) || !timeout.Timeout() || w.flushes != 2 || !strings.Contains(w.Body.String(), promptChangedMethod) {
		t.Fatalf("prompt event flush did not respect the deadline: %v, %d", w.flushErr, w.flushes)
	}
	poller.mu.Lock()
	defer poller.mu.Unlock()
	if poller.leases != 0 {
		t.Fatal("failed prompt frame retained its polling lease")
	}
}

func TestIncomingPromptCatalogAdmissionRebindsOAuth(t *testing.T) {
	f := promptCatalogTestGate()
	expired := f.list.Load().Upstreams[0]
	expired.authOAuth, expired.AuthError = true, true
	f.list.Store(&Access{AccountID: "fixture", GrantID: "fixture-token", Upstreams: []Upstream{expired}})
	handler, shutdown := NewManagedMCPHandler(f, "")
	h := handler.(*incomingHandler)
	h.promptCatalogs.limits.interval = 80 * time.Millisecond
	h.promptCatalogs.limits.startSpacing = time.Millisecond
	h.promptCatalogs.recheck = 10 * time.Millisecond
	h.promptCatalogs.admitFor = time.Second
	type attempt struct {
		key promptPollKey
		at  time.Time
	}
	starts := make(chan attempt, 4)
	var attempts atomic.Int32
	poller := usePromptCatalogTestPoller(h, func(_ context.Context, _ incomingIdentity, key promptPollKey) (catalogPollSnapshot, <-chan struct{}, error) {
		starts <- attempt{key, time.Now()}
		if attempts.Add(1) == 1 {
			renewed := expired
			renewed.AuthError = false
			renewed.AuthExpiresAt = time.Now().Add(time.Hour)
			renewed.Headers = map[string]string{"Authorization": "Bearer renewed-fixture"}
			f.list.Store(&Access{AccountID: "fixture", GrantID: "fixture-token", Upstreams: []Upstream{renewed}})
			return catalogPollSnapshot{}, nil, errIncomingDenied
		}
		return testPromptCatalogSnapshot(), nil, nil
	})
	server := catalogTestServer(h)
	t.Cleanup(server.CloseClientConnections)
	t.Cleanup(server.Close)
	stream := openCatalogTestStream(t, server.URL+"/mcp", "", "1", promptCatalogTestFilter)
	stream.ackFilter(promptCatalogTestFilter)
	readStart := func() attempt {
		t.Helper()
		select {
		case start := <-starts:
			return start
		case <-time.After(time.Second):
			t.Fatal("expected upstream generation did not start")
			return attempt{}
		}
	}
	first, next := readStart(), readStart()
	if first.key == next.key || first.key.target != next.key.target || next.at.Sub(first.at) < h.promptCatalogs.limits.interval {
		t.Fatal("OAuth rebind reused the old generation or skipped the target cooldown")
	}
	poller.mu.Lock()
	live := len(poller.entries) == 1 && poller.entries[next.key] != nil && poller.leases == 1
	poller.mu.Unlock()
	if !live {
		t.Fatal("OAuth rebind retained the old lease")
	}
	closeCatalogTestHandler(t, shutdown)
	stream.end()
}
