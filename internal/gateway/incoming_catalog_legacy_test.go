package gateway

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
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

type legacyCatalogTestStream struct {
	*catalogTestStream
	endpoint string
	bearer   string
}

func openLegacyCatalogStream(t *testing.T, endpoint, bearer string) legacyCatalogTestStream {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	t.Cleanup(cancel)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Accept", "text/event-stream")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { res.Body.Close() })
	if res.StatusCode != 200 || res.Header.Get("Content-Type") != "text/event-stream" || res.Header.Get("Cache-Control") != "no-store" || res.Header.Get("X-Accel-Buffering") != "no" {
		t.Fatalf("unexpected legacy SSE response: HTTP %d", res.StatusCode)
	}
	lines := bufio.NewScanner(res.Body)
	if !lines.Scan() || lines.Text() != "event: endpoint" || !lines.Scan() {
		t.Fatal("missing first SDK endpoint frame", lines.Err())
	}
	location, ok := strings.CutPrefix(lines.Text(), "data: ")
	parsed, err := req.URL.Parse(location)
	if !ok || err != nil || parsed.Host != req.URL.Host || parsed.Path != req.URL.Path || parsed.Query().Get("sessionid") == "" || !lines.Scan() || lines.Text() != "" {
		t.Fatal("invalid SDK endpoint frame")
	}
	return legacyCatalogTestStream{&catalogTestStream{t: t, res: res, lines: lines, cancel: cancel}, parsed.String(), bearer}
}

func (s legacyCatalogTestStream) post(body string) {
	s.t.Helper()
	response, raw := incomingHTTP(s.t, s.endpoint, s.bearer, "", "", body, nil)
	if response.StatusCode != http.StatusAccepted || raw != "" {
		s.t.Fatalf("legacy POST was not enqueued: HTTP %d, body %s", response.StatusCode, raw)
	}
}

func (s legacyCatalogTestStream) initialize(offer, want string, capability bool) {
	s.t.Helper()
	s.initializeCapabilities(offer, want, capability, capability)
}

func (s legacyCatalogTestStream) initializeCapabilities(offer, want string, tools, lists bool) {
	s.t.Helper()
	s.post(fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":%q,"capabilities":{},"clientInfo":{"name":"wire","version":"1"}}}`, offer))
	frame := s.data()
	result := exactFeatureObject(frame.Result)
	if string(frame.ID) != "1" || result.string("protocolVersion") != want ||
		!legacyCatalogCapabilities(exactFeatureObject(result["capabilities"]), tools, lists, supportsLegacyCatalog(want)) {
		s.t.Fatalf("unexpected initialize result negotiated/capability: %s", frame.Result)
	}
}

func legacyCatalogCapabilities(caps featureFields, tools, lists, subscribe bool) bool {
	has := func(kind, name string) bool { return string(exactFeatureObject(caps[kind])[name]) == "true" }
	return has("tools", "listChanged") == tools && has("prompts", "listChanged") == lists &&
		has("resources", "listChanged") == lists && has("resources", "subscribe") == subscribe
}

func (s legacyCatalogTestStream) rpc(id, method string) catalogTestFrame {
	s.t.Helper()
	s.post(fmt.Sprintf(`{"jsonrpc":"2.0","id":%s,"method":%q}`, id, method))
	frame := s.data()
	if string(frame.ID) != id || len(frame.Result) == 0 || len(frame.Error) != 0 {
		s.t.Fatalf("legacy %s did not return result %s on its GET: %+v", method, id, frame)
	}
	return frame
}

type legacyCatalogGate struct {
	catalogFixture
	started chan struct{}
	unblock <-chan struct{}
	enter   atomic.Bool
	watch   bool
}

func (f *legacyCatalogGate) Resolve(ctx context.Context, link, bearer string) (Access, error) {
	if ctx.Value(incomingIdentityKey{}) != nil && (ctx.Value(legacyCatalogKey{}) == nil) == f.watch && f.enter.CompareAndSwap(true, false) {
		close(f.started)
		select {
		case <-ctx.Done():
			return Access{}, ctx.Err()
		case <-f.unblock:
		}
	}
	return f.catalogFixture.Resolve(ctx, link, bearer)
}

func releaseLegacyCatalogGate(unblock chan struct{}) {
	select {
	case <-unblock:
	default:
		close(unblock)
	}
}

func TestIncomingCatalogLegacyWire(t *testing.T) {
	for _, version := range []string{incomingLegacyCompletionVersion, incomingStatefulCompletionVersion} {
		t.Run(version, func(t *testing.T) {
			unblock := make(chan struct{})
			defer releaseLegacyCatalogGate(unblock)
			f := &legacyCatalogGate{started: make(chan struct{}), unblock: unblock, watch: true}
			const initial = `{"name":"a","description":"opening snapshot","inputSchema":{"type":"object"}}`
			f.setCatalog(initial)
			f.enter.Store(true)
			handler, shutdown := NewManagedMCPHandler(f, "")
			handler.(*incomingHandler).catalogs.interval = 20 * time.Millisecond
			server := catalogTestServer(handler)
			t.Cleanup(server.Close)
			cleanupStatefulCatalogTestHandler(t, shutdown)
			endpoint := server.URL + "/mcp"
			stream := openLegacyCatalogStream(t, endpoint, "owner")
			stream.initialize(version, version, true)
			// The same GET can carry ordinary responses while awaiting initialized.
			stream.rpc("2", "ping")
			if !f.enter.Load() {
				t.Fatal("observed catalog before initialized")
			}
			stream.post(initializedCatalogSession)
			select {
			case <-f.started:
			case <-time.After(time.Second):
				t.Fatal("observer did not read catalog")
			}
			if frame := stream.rpc("3", "tools/list"); !strings.Contains(string(frame.Result), "opening snapshot") {
				t.Fatal("client did not see the opening catalog")
			}
			f.setCatalog(catalogTestToolB)
			close(unblock)
			statefulCatalogTestEvent(stream.catalogTestStream)
			statefulCatalogTestInitialLists(stream.catalogTestStream)
			stream.quiet()
			oldEndpoint := stream.endpoint
			stream.res.Body.Close()
			stream.cancel()
			h := handler.(*incomingHandler)
			waitStatefulCatalog(t, func() bool {
				h.mu.Lock()
				defer h.mu.Unlock()
				return len(h.legacy) == 0
			})
			reopened := openLegacyCatalogStream(t, endpoint, "owner")
			if reopened.endpoint == oldEndpoint {
				t.Fatal("reopened GET reused its SDK endpoint")
			}
			reopened.initialize(version, version, true)
			reopened.post(initializedCatalogSession)
			statefulCatalogTestInitialLists(reopened.catalogTestStream)
			reopened.quiet()
			response, _ := incomingHTTP(t, oldEndpoint, "owner", "", "", `{"jsonrpc":"2.0","id":4,"method":"ping"}`, nil)
			if response.StatusCode != 404 {
				t.Fatalf("stale POST returned %d", response.StatusCode)
			}
			f.setCatalog(catalogTestToolA, catalogTestToolB)
			statefulCatalogTestEvent(reopened.catalogTestStream)
			reopened.rpc("4", "ping")
		})
	}
}

func TestIncomingCatalogLegacyNegotiationAndAdmission(t *testing.T) {
	f := &catalogFixture{}
	f.setCatalog(catalogTestToolA)
	handler, shutdown := NewManagedMCPHandler(f, "")
	h := handler.(*incomingHandler)
	h.catalogs.interval = 20 * time.Millisecond
	server := catalogTestServer(h)
	t.Cleanup(server.Close)
	cleanupStatefulCatalogTestHandler(t, shutdown)
	endpoint := server.URL + "/mcp"
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, endpoint, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = "wrong.example"
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 403 {
		t.Fatalf("invalid Host returned %d", res.StatusCode)
	}
	count := func() int {
		h.catalogs.mu.Lock()
		defer h.catalogs.mu.Unlock()
		return h.catalogs.active
	}
	if count() != 0 {
		t.Fatal("invalid GET admitted observer")
	}
	unsupported := openLegacyCatalogStream(t, endpoint, "owner")
	req, err = http.NewRequestWithContext(t.Context(), http.MethodPost, unsupported.endpoint, strings.NewReader(initializedCatalogSession))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer owner")
	req.Header.Set("Content-Type", "text/plain")
	res, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusUnsupportedMediaType {
		t.Fatalf("invalid POST Content-Type returned %d", res.StatusCode)
	}
	unsupported.initialize(incomingStructuredVersion, incomingStructuredVersion, false)
	unsupported.post(initializedCatalogSession)
	unsupported.rpc("2", "ping")
	waitStatefulCatalog(t, func() bool { return count() == 0 })
	fallback := openLegacyCatalogStream(t, endpoint, "owner")
	fallback.initialize(incomingStatelessVersion, incomingStatefulCompletionVersion, true)
	fallback.post(initializedCatalogSession)
	statefulCatalogTestInitialLists(fallback.catalogTestStream)
	if frame := fallback.rpc("2", "tools/list"); strings.Contains(string(frame.Result), "resultType") {
		t.Fatalf("tools/list used the proposed version instead of negotiated version: %s", frame.Result)
	}
	fallback.quiet()
	for range catalogStreamsPerAccount - 1 {
		if !h.catalogs.admit("fixture") {
			t.Fatal("could not fill shared catalog quota")
		}
		t.Cleanup(func() { h.catalogs.release("fixture") })
	}
	overflow := openLegacyCatalogStream(t, endpoint, "owner")
	overflow.initialize(incomingLegacyCompletionVersion, incomingLegacyCompletionVersion, false)
	overflow.post(initializedCatalogSession)
	overflow.rpc("2", "ping")
	if count() != catalogStreamsPerAccount {
		t.Fatalf("unexpected admission: %d", count())
	}
}

type legacyOpeningGateWriter struct {
	http.ResponseWriter
	resume <-chan struct{}
	waited bool
}

func (w *legacyOpeningGateWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *legacyOpeningGateWriter) FlushError() error {
	if err := http.NewResponseController(w.ResponseWriter).Flush(); err != nil {
		return err
	}
	if !w.waited {
		w.waited = true
		<-w.resume
	}
	return nil
}

func TestIncomingCatalogLegacyQueuedInitialization(t *testing.T) {
	resume := make(chan struct{})
	defer releaseLegacyCatalogGate(resume)
	f := &catalogFixture{}
	f.setCatalog(catalogTestToolA)
	handler, shutdown := NewManagedMCPHandler(f, "")
	h := handler.(*incomingHandler)
	h.catalogs.interval = 20 * time.Millisecond
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			w = &legacyOpeningGateWriter{ResponseWriter: w, resume: resume}
		}
		handler.ServeHTTP(catalogTestHeartbeatWriter{w}, r)
	}))
	t.Cleanup(server.Close)
	cleanupStatefulCatalogTestHandler(t, shutdown)
	stream := openLegacyCatalogStream(t, server.URL+"/mcp", "")
	initialize := fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":%q,"capabilities":{},"clientInfo":{"name":"wire","version":"1"}}}`, incomingLegacyCompletionVersion)
	// The endpoint bytes reached the peer, and the two POSTs can enqueue
	// before FlushError returns to SDK Connect.
	stream.post(initialize)
	stream.post(initializedCatalogSession)
	h.catalogs.mu.Lock()
	active := h.catalogs.active
	h.catalogs.mu.Unlock()
	if active != 0 {
		t.Fatal("observer admitted before SDK opening flush returned")
	}
	close(resume)
	frame := stream.data()
	caps := exactFeatureObject(exactFeatureObject(frame.Result)["capabilities"])
	if string(frame.ID) != "1" || !legacyCatalogCapabilities(caps, true, true, true) {
		t.Fatalf("queued initialize lost catalog admission: %s", frame.Result)
	}
	statefulCatalogTestInitialLists(stream.catalogTestStream)
	stream.quiet()
	stream.post(initialize)
	if duplicate := stream.data(); string(duplicate.ID) != "1" || len(duplicate.Error) == 0 {
		t.Fatalf("SDK accepted duplicate initialize: %+v", duplicate)
	}
	stream.post(initializedCatalogSession)
	stream.rpc("2", "ping")
	f.setCatalog(catalogTestToolB)
	statefulCatalogTestEvent(stream.catalogTestStream)
}

func TestIncomingCatalogLegacyInitializationTimeout(t *testing.T) {
	f := &catalogFixture{}
	f.setCatalog(catalogTestToolA)
	handler, shutdown := NewManagedMCPHandler(f, "")
	h := handler.(*incomingHandler)
	h.catalogs.legacyInitTimeout = 300 * time.Millisecond
	server := catalogTestServer(h)
	t.Cleanup(server.Close)
	cleanupStatefulCatalogTestHandler(t, shutdown)
	endpoint := server.URL + "/mcp"
	unadvertised := openLegacyCatalogStream(t, endpoint, "")
	released := func() bool {
		h.catalogs.mu.Lock()
		defer h.catalogs.mu.Unlock()
		return h.catalogs.active == 0
	}
	// A normal POST ensures SDK opening has finished, so active == 0
	// below specifically means the opening lease has been returned.
	unadvertised.rpc("2", "ping")
	waitStatefulCatalog(t, released)
	unadvertised.initialize(incomingLegacyCompletionVersion, incomingLegacyCompletionVersion, false)
	unadvertised.post(initializedCatalogSession)
	unadvertised.rpc("3", "ping")
	advertised := openLegacyCatalogStream(t, endpoint, "")
	advertised.initialize(incomingLegacyCompletionVersion, incomingLegacyCompletionVersion, true)
	statefulCatalogTestEOF(advertised.catalogTestStream)
	waitStatefulCatalog(t, released)
}

func TestIncomingCatalogLegacySDKClient(t *testing.T) {
	f := &catalogFixture{}
	f.setCatalog(catalogTestToolA)
	handler, shutdown := NewManagedMCPHandler(f, "")
	handler.(*incomingHandler).catalogs.interval = 20 * time.Millisecond
	heartbeat := make(chan struct{}, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handler.ServeHTTP(statefulHeartbeatWriter{w, heartbeat}, r)
	}))
	t.Cleanup(server.Close)
	cleanupStatefulCatalogTestHandler(t, shutdown)
	events := make(chan struct{}, 1)
	client := mcp.NewClient(&mcp.Implementation{Name: "legacy", Version: "1"}, &mcp.ClientOptions{
		ToolListChangedHandler: func(context.Context, *mcp.ToolListChangedRequest) { events <- struct{}{} },
	})
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	t.Cleanup(cancel)
	session, err := client.Connect(ctx, &mcp.SSEClientTransport{Endpoint: server.URL + "/mcp"},
		&mcp.ClientSessionOptions{ProtocolVersion: incomingLegacyCompletionVersion})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { session.Close() })
	select {
	case <-heartbeat:
	case <-ctx.Done():
		t.Fatal("legacy SDK received no heartbeat")
	}
	f.setCatalog(catalogTestToolB)
	select {
	case <-events:
	case <-ctx.Done():
		t.Fatal("legacy SDK received no notification")
	}
	if _, err := session.ListTools(ctx, nil); err != nil {
		t.Fatal(err)
	}
}

func TestIncomingCatalogLegacyShutdownDrain(t *testing.T) {
	unblock := make(chan struct{})
	defer releaseLegacyCatalogGate(unblock)
	f := &legacyCatalogGate{started: make(chan struct{}), unblock: unblock}
	f.setCatalog(catalogTestToolA)
	handler, shutdown := NewManagedMCPHandler(f, "")
	handler.(*incomingHandler).catalogs.interval = 20 * time.Millisecond
	server := catalogTestServer(handler)
	t.Cleanup(server.Close)
	cleanupStatefulCatalogTestHandler(t, shutdown)
	stream := openLegacyCatalogStream(t, server.URL+"/mcp", "owner")
	stream.initialize(incomingLegacyCompletionVersion, incomingLegacyCompletionVersion, true)
	stream.post(initializedCatalogSession)
	statefulCatalogTestInitialLists(stream.catalogTestStream)
	stream.quiet()
	f.enter.Store(true)
	stream.post(`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	select {
	case <-f.started:
	case <-time.After(time.Second):
		t.Fatal("SDK did not start pending RPC")
	}
	closeCatalogTestHandler(t, shutdown)
	close(unblock)
	frame := stream.data()
	if string(frame.ID) != "2" || len(frame.Result) == 0 {
		t.Fatalf("pending RPC could not respond during drain: %+v", frame)
	}
	stream.res.Body.Close()
}

func TestIncomingCatalogLegacyOpeningFlushFailure(t *testing.T) {
	f := &catalogFixture{}
	f.setCatalog(catalogTestToolA)
	handler, shutdown := NewManagedMCPHandler(f, "")
	cleanupStatefulCatalogTestHandler(t, shutdown)
	w := &catalogFailWriter{ResponseRecorder: httptest.NewRecorder(), failAt: 1, onFlush: func(int) {}}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://example.test/mcp", nil)
	if err != nil {
		t.Fatal(err)
	}
	handler.ServeHTTP(w, req)
	if ctx.Err() != nil || w.flushes != 1 || !w.activeDeadline.IsZero() || !strings.HasPrefix(w.Body.String(), "event: endpoint\n") {
		t.Fatal("SDK endpoint flush failure did not end GET")
	}
	h := handler.(*incomingHandler)
	h.catalogs.mu.Lock()
	defer h.catalogs.mu.Unlock()
	if h.catalogs.active != 0 {
		t.Fatal("failed SDK opening acquired catalog lease")
	}
}

func TestIncomingCatalogLegacyRevocationPreservesForwardedCalls(t *testing.T) {
	db, owner, _ := incomingTestCore(t)
	ctx := t.Context()
	started := make(chan int32, 2)
	release := []chan struct{}{make(chan struct{}), make(chan struct{})}
	defer func() {
		for _, gate := range release {
			releaseLegacyCatalogGate(gate)
		}
	}()
	var calls atomic.Int32
	source := twoToolsServer()
	source.AddPrompt(&mcp.Prompt{Name: "prompt"}, nil)
	source.AddResource(&mcp.Resource{Name: "resource", URI: "file:///resource"}, nil)
	source.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
			if method != "tools/call" {
				return next(ctx, method, req)
			}
			i := calls.Add(1) - 1
			if int(i) >= len(release) {
				t.Error("revoked call reached upstream")
				return nil, errIncomingDenied
			}
			started <- i
			select {
			case <-release[i]:
				return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "completed upstream"}}}, nil
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
	})
	external := httptest.NewServer(mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server {
		return source
	}, &mcp.StreamableHTTPOptions{Stateless: true}))
	t.Cleanup(external.Close)
	upstream, err := db.SaveUpstream(ctx, owner, core.Upstream{Name: "source", URL: external.URL, Transport: "streamable"})
	if err != nil {
		t.Fatal(err)
	}
	backend := CoreBackend{DB: db}
	if err := backend.Refresh(ctx, owner, upstream.ID); err != nil {
		t.Fatal(err)
	}
	manual := incomingGrant(t, db, owner, "token", false, core.Policy{Upstreams: map[string]core.Selection{
		upstream.ID: {All: true, ResourcesAndPrompts: true},
	}})
	handler, shutdown := NewManagedMCPHandler(backend, "")
	h := handler.(*incomingHandler)
	h.catalogs.interval = 20 * time.Millisecond
	server := catalogTestServer(handler)
	t.Cleanup(server.Close)
	cleanupStatefulCatalogTestHandler(t, shutdown)
	stream := openLegacyCatalogStream(t, server.URL+"/mcp", manual.Secret)
	stream.initialize(incomingLegacyCompletionVersion, incomingLegacyCompletionVersion, true)
	stream.post(initializedCatalogSession)
	statefulCatalogTestInitialLists(stream.catalogTestStream)
	stream.quiet()
	alias := incomingToolAlias(incomingNamespace(upstream.ID), "a")
	call := func(id int) string {
		return fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":%q,"arguments":{}}}`, id, alias)
	}
	for i := range release {
		stream.post(call(i + 2))
		select {
		case got := <-started:
			if int(got) != i {
				t.Fatalf("unexpected upstream call order: %d, want %d", got, i)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("tool call did not reach upstream")
		}
	}
	if err := db.DeleteGrant(ctx, owner, manual.ID); err != nil {
		t.Fatal(err)
	}
	waitStatefulCatalog(t, func() bool {
		h.catalogs.mu.Lock()
		defer h.catalogs.mu.Unlock()
		return h.catalogs.active == 0
	})
	h.promptCatalogs.mu.Lock()
	poller := h.promptCatalogs.poller
	h.promptCatalogs.mu.Unlock()
	poller.mu.Lock()
	leases := poller.leases
	poller.mu.Unlock()
	if leases != 0 {
		t.Fatal("revoked legacy GET retained network polling demand")
	}
	response, _ := incomingHTTP(t, stream.endpoint, manual.Secret, "", "", call(4), nil)
	if response.StatusCode != http.StatusUnauthorized {
		t.Fatalf("new call after revoke returned %d", response.StatusCode)
	}
	for i, gate := range release {
		close(gate)
		frame := stream.data()
		if string(frame.ID) != fmt.Sprint(i+2) || len(frame.Error) != 0 ||
			!strings.Contains(string(frame.Result), "completed upstream") {
			t.Fatalf("forwarded call did not complete after revoke: %+v", frame)
		}
	}
	if got := calls.Load(); got != 2 {
		t.Fatalf("upstream received %d calls, want the two admitted calls", got)
	}
}

func TestIncomingCatalogLegacyCore(t *testing.T) {
	for _, driver := range []string{"sqlite", "postgres"} {
		t.Run(driver, func(t *testing.T) {
			dsn := filepath.Join(t.TempDir(), "legacy-catalog.sqlite")
			if driver == "postgres" {
				dsn = catalogTestPostgres(t)
			}
			ctx := t.Context()
			db, err := core.Open(ctx, core.Config{Driver: driver, DSN: dsn, Key: make([]byte, 32)})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { db.Close() })
			owner, err := db.Register(ctx, "owner", "test-password-owner", "")
			if err != nil {
				t.Fatal(err)
			}
			if err := db.SetSettings(ctx, owner.ID, core.Settings{Registration: "open", PrivateMode: "deny"}); err != nil {
				t.Fatal(err)
			}
			other, err := db.Register(ctx, "other", "test-password-other", "")
			if err != nil {
				t.Fatal(err)
			}
			source := func(account string) core.Upstream {
				t.Helper()
				up, err := db.SaveUpstream(ctx, account, core.Upstream{Name: "source", URL: "https://example.test/mcp", Transport: "streamable"})
				if err != nil {
					t.Fatal(err)
				}
				return up
			}
			u, peer := source(owner.ID), source(other.ID)
			save := func(account string, up core.Upstream, tools ...string) {
				t.Helper()
				raw := make([]json.RawMessage, 0, len(tools))
				for _, tool := range tools {
					raw = append(raw, json.RawMessage(tool))
				}
				if err := db.CatalogFor(ctx, account, up, raw); err != nil {
					t.Fatal(err)
				}
			}
			save(owner.ID, u, catalogTestToolA, catalogTestToolB)
			save(other.ID, peer, catalogTestToolA)
			policy := func(tool string) core.Policy {
				return core.Policy{Upstreams: map[string]core.Selection{u.ID: {Tools: []string{tool}}}}
			}
			manual := incomingGrant(t, db, owner.ID, "token", false, policy("a"))
			otherToken := incomingGrant(t, db, other.ID, "token", false, core.Policy{All: true})
			protected := incomingGrant(t, db, owner.ID, "link", true, policy("b"))
			handler, shutdown := NewManagedMCPHandler(CoreBackend{DB: db}, "")
			handler.(*incomingHandler).catalogs.interval = 25 * time.Millisecond
			server := catalogTestServer(handler)
			t.Cleanup(server.Close)
			cleanupStatefulCatalogTestHandler(t, shutdown)
			endpoint := server.URL + "/mcp"
			open := func(endpoint, bearer, version string) legacyCatalogTestStream {
				t.Helper()
				stream := openLegacyCatalogStream(t, endpoint, bearer)
				stream.initialize(version, version, true)
				stream.post(initializedCatalogSession)
				statefulCatalogTestInitialLists(stream.catalogTestStream)
				stream.quiet()
				return stream
			}
			common := open(endpoint, manual.Secret, incomingLegacyCompletionVersion)
			link := open(endpoint+"/"+protected.Secret, manual.Secret, incomingStatefulCompletionVersion)
			foreign := open(endpoint, otherToken.Secret, incomingStatefulCompletionVersion)
			for _, tc := range []struct {
				endpoint, bearer string
				want             int
			}{
				{common.endpoint, otherToken.Secret, 404}, {link.endpoint, otherToken.Secret, 401},
			} {
				res, _ := incomingHTTP(t, tc.endpoint, tc.bearer, "", "", `{"jsonrpc":"2.0","id":2,"method":"ping"}`, nil)
				if res.StatusCode != tc.want {
					t.Fatalf("foreign POST returned %d, want %d", res.StatusCode, tc.want)
				}
			}
			const changedB = `{"name":"b","description":"visible on link","inputSchema":{"type":"object"}}`
			save(owner.ID, u, catalogTestToolA, changedB)
			statefulCatalogTestEvent(link.catalogTestStream)
			common.quiet()
			foreign.quiet()
			save(other.ID, peer, catalogTestToolB)
			statefulCatalogTestEvent(foreign.catalogTestStream)
			common.quiet()
			link.quiet()
			protected.Policy = policy("a")
			if _, err := db.SaveGrant(ctx, owner.ID, protected); err != nil {
				t.Fatal(err)
			}
			statefulCatalogTestEvent(link.catalogTestStream)
			common.quiet()
			if err := db.DeleteGrant(ctx, owner.ID, manual.ID); err != nil {
				t.Fatal(err)
			}
			h := handler.(*incomingHandler)
			waitStatefulCatalog(t, func() bool {
				h.catalogs.mu.Lock()
				defer h.catalogs.mu.Unlock()
				return h.catalogs.active == 1
			})
			for _, endpoint := range []string{common.endpoint, link.endpoint} {
				res, _ := incomingHTTP(t, endpoint, manual.Secret, "", "", `{"jsonrpc":"2.0","id":2,"method":"ping"}`, nil)
				if res.StatusCode != http.StatusUnauthorized {
					t.Fatalf("revoked POST returned %d", res.StatusCode)
				}
			}
			foreign.rpc("2", "ping")
		})
	}
}

func TestIncomingCatalogLegacyNetworkLists(t *testing.T) {
	for _, driver := range []string{"sqlite", "postgres"} {
		for _, version := range []string{incomingLegacyCompletionVersion, incomingStatefulCompletionVersion} {
			t.Run(driver+"/"+version, func(t *testing.T) {
				dsn := filepath.Join(t.TempDir(), "legacy-lists.sqlite")
				if driver == "postgres" {
					dsn = catalogTestPostgres(t)
				}
				db, err := core.Open(t.Context(), core.Config{Driver: driver, DSN: dsn, Key: make([]byte, 32)})
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { db.Close() })
				account, err := db.Register(t.Context(), "owner", "test-password-owner", "")
				if err != nil {
					t.Fatal(err)
				}
				exerciseLegacyNetworkLists(t, db, account.ID, version)
			})
		}
	}
}

func exerciseLegacyNetworkLists(t *testing.T, db *core.Core, owner, version string) {
	ctx := t.Context()
	if err := db.SetSettings(ctx, owner, core.Settings{
		Registration: "open", PrivateMode: "selected", AllowedCIDRs: []string{"127.0.0.1/32"},
	}); err != nil {
		t.Fatal(err)
	}
	type templateState struct {
		description string
		broken      bool
	}
	var current atomic.Pointer[templateState]
	var templateErrors atomic.Int32
	current.Store(&templateState{description: "first", broken: true})
	source := mcp.NewServer(implementation, &mcp.ServerOptions{
		Capabilities: &mcp.ServerCapabilities{Resources: &mcp.ResourceCapabilities{}, Prompts: &mcp.PromptCapabilities{}},
	})
	source.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
			switch r := req.(type) {
			case *mcp.ListResourcesRequest:
				return &mcp.ListResourcesResult{Resources: []*mcp.Resource{{Name: "resource", URI: "file:///resource"}}}, nil
			case *mcp.ListResourceTemplatesRequest:
				state := current.Load()
				if state.broken && r.Params.Cursor == "next" {
					templateErrors.Add(1)
					return nil, errIncomingFeature
				}
				result := &mcp.ListResourceTemplatesResult{ResourceTemplates: []*mcp.ResourceTemplate{{
					Name: "template", URITemplate: "file:///{id}", Description: state.description,
				}}}
				if state.broken {
					result.NextCursor = "next"
				}
				return result, nil
			case *mcp.ListPromptsRequest:
				return &mcp.ListPromptsResult{Prompts: []*mcp.Prompt{{Name: "prompt"}}}, nil
			default:
				return next(ctx, method, req)
			}
		}
	})
	up := httptest.NewServer(mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return source }, &mcp.StreamableHTTPOptions{Stateless: true}))
	t.Cleanup(up.Close)
	var upstreams [3]core.Upstream
	for i := range upstreams {
		upstreams[i] = featureTestUpstream(t, db, owner, "streamable", up.URL)
	}
	policy := func(width int) core.Policy {
		visible := make(map[string]core.Selection)
		for _, u := range upstreams[:width] {
			visible[u.ID] = core.Selection{ResourcesAndPrompts: true}
		}
		return core.Policy{Upstreams: visible}
	}
	grant := incomingGrant(t, db, owner, "token", false, policy(3))
	setWidth := func(width int) {
		t.Helper()
		grant.Policy = policy(width)
		if _, err := db.SaveGrant(ctx, owner, grant); err != nil {
			t.Fatal(err)
		}
	}
	handler, shutdown := NewManagedMCPHandler(CoreBackend{DB: db}, "")
	h := handler.(*incomingHandler)
	h.catalogs.interval = 25 * time.Millisecond
	h.promptCatalogs.limits.interval = 50 * time.Millisecond
	h.promptCatalogs.limits.startSpacing = time.Millisecond
	server := catalogTestServer(h)
	t.Cleanup(server.Close)
	cleanupStatefulCatalogTestHandler(t, shutdown)
	endpoint := server.URL + "/mcp"
	cold := func() bool {
		h.promptCatalogs.mu.Lock()
		defer h.promptCatalogs.mu.Unlock()
		return h.promptCatalogs.poller == nil
	}
	toolsOnly := openLegacyCatalogStream(t, endpoint, grant.Secret)
	toolsOnly.initializeCapabilities(version, version, true, false)
	toolsOnly.post(initializedCatalogSession)
	toolsOnly.quiet()
	setWidth(1)
	toolsOnly.quiet()
	if !cold() {
		t.Fatal("tools-only GET started list observation after its scope shrank")
	}
	toolsOnly.cancel()

	stream := openLegacyCatalogStream(t, endpoint, grant.Secret)
	stream.initialize(version, version, true)
	stream.rpc("2", "ping")
	if !cold() {
		t.Fatal("list observation began before initialized")
	}
	stream.post(initializedCatalogSession)
	statefulCatalogTestMethod(stream.catalogTestStream, promptChangedMethod)
	waitStatefulCatalog(t, func() bool { return templateErrors.Load() > 0 })
	stream.quiet()
	current.Store(&templateState{description: "first"})
	statefulCatalogTestMethod(stream.catalogTestStream, resourceChangedMethod)
	stream.quiet()

	stream.post(`{"jsonrpc":"2.0","id":3,"method":"ping"}`)
	current.Store(&templateState{description: "updated"})
	first, second := stream.data(), stream.data()
	if first.Method == resourceChangedMethod {
		first, second = second, first
	}
	if string(first.ID) != "3" || len(first.Result) == 0 || len(first.Error) != 0 ||
		second.Method != resourceChangedMethod || len(second.ID) != 0 || len(second.Params) != 0 {
		t.Fatalf("GET did not carry its own POST result and one uncorrelated notification: %+v %+v", first, second)
	}
	stream.quiet()

	setWidth(3)
	h.promptCatalogs.mu.Lock()
	poller := h.promptCatalogs.poller
	h.promptCatalogs.mu.Unlock()
	waitStatefulCatalog(t, func() bool {
		poller.mu.Lock()
		defer poller.mu.Unlock()
		return poller.leases == 0
	})
	stream.quiet()
	frame := stream.rpc("4", "resources/templates/list")
	if strings.Count(string(frame.Result), `"description":"updated"`) != 3 {
		t.Fatalf("the notification quota truncated an ordinary list: %s", frame.Result)
	}
	setWidth(1)
	stream.quiet()
	stream.cancel()
	waitStatefulCatalog(t, func() bool {
		h.catalogs.mu.Lock()
		defer h.catalogs.mu.Unlock()
		return h.catalogs.active == 0
	})
	reopened := openLegacyCatalogStream(t, endpoint, grant.Secret)
	reopened.initialize(version, version, true)
	reopened.post(initializedCatalogSession)
	statefulCatalogTestInitialLists(reopened.catalogTestStream)
	reopened.quiet()
}
