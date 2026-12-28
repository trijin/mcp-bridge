package gateway

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"mcp-bridge/internal/core"
)

func TestIncomingLegacyResourceMethodsWire(t *testing.T) {
	for _, driver := range []string{"sqlite", "postgres"} {
		t.Run(driver, func(t *testing.T) {
			for _, version := range []string{incomingLegacyCompletionVersion, incomingStatefulCompletionVersion} {
				t.Run(version, func(t *testing.T) {
					for _, scenario := range []string{
						"wire", "revoke", "unsubscribe-before-flush", "write-failure", "short-write", "flush-failure",
						"get-close", "upstream-loss", "shutdown", "unlisted", "explicit-sse", "stateful-upstream",
					} {
						t.Run(scenario, func(t *testing.T) {
							testIncomingLegacyResourceMethods(t, driver, version, scenario)
						})
					}
				})
			}
		})
	}
}

type legacyResourceGateWriter struct {
	http.ResponseWriter
	t        *testing.T
	request  context.Context
	entered  chan struct{}
	release  <-chan struct{}
	scenario string
	matching bool
	handled  bool
}

func (w *legacyResourceGateWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *legacyResourceGateWriter) Write(data []byte) (int, error) {
	if bytes.Contains(data, []byte(legacyResourceMarkerKey)) &&
		!bytes.Contains(data, []byte(`"`+legacyResourceMarkerKey+`":"ordinary-metadata"`)) {
		w.t.Error("internal subscribe marker reached the HTTP writer")
	}
	w.matching = !w.handled && bytes.Equal(data, []byte("event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":0,\"result\":{}}\n\n"))
	if w.matching && (w.scenario == "write-failure" || w.scenario == "short-write") {
		w.handled = true
		close(w.entered)
		if w.scenario == "write-failure" {
			return 0, errors.New("fixture write failure")
		}
		return len(data) - 1, nil
	}
	return w.ResponseWriter.Write(data)
}

func (w *legacyResourceGateWriter) FlushError() error {
	if w.matching && !w.handled {
		w.handled = true
		close(w.entered)
		if w.scenario == "flush-failure" {
			return errors.New("fixture flush failure")
		}
		select {
		case <-w.release:
		case <-w.request.Done():
			return w.request.Err()
		}
	}
	return http.NewResponseController(w.ResponseWriter).Flush()
}

func testIncomingLegacyResourceMethods(t *testing.T, driver, version, scenario string) {
	t.Helper()
	dsn := filepath.Join(t.TempDir(), "resource.sqlite")
	if driver == "postgres" {
		dsn = catalogTestPostgres(t)
	}
	db, err := core.Open(t.Context(), core.Config{Driver: driver, DSN: dsn, Key: make([]byte, 32)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	owner, err := db.Register(t.Context(), "owner", "test-password-owner", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SetSettings(t.Context(), owner.ID, core.Settings{
		Registration: "open", PrivateMode: "selected", AllowedCIDRs: []string{"127.0.0.1/32"},
	}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	await := func(ch <-chan struct{}, what string) {
		t.Helper()
		select {
		case <-ch:
		case <-ctx.Done():
			t.Fatalf("waiting for %s", what)
		}
	}
	readEntered, readRelease := make(chan struct{}), make(chan struct{})
	releaseRead := sync.OnceFunc(func() { close(readRelease) })
	defer releaseRead()
	listenClosed, cutListen := make(chan struct{}), make(chan struct{})
	var starts, legacyGets atomic.Int32
	source := mcp.NewServer(implementation, &mcp.ServerOptions{
		Capabilities: &mcp.ServerCapabilities{Resources: &mcp.ResourceCapabilities{Subscribe: true}},
		SubscribeHandler: func(_ context.Context, req *mcp.SubscribeRequest) error {
			if req.Params.URI != resourceSubscriptionFixtureURI {
				return errors.New("incorrect outgoing subscription URI")
			}
			starts.Add(1)
			return nil
		},
		UnsubscribeHandler: func(context.Context, *mcp.UnsubscribeRequest) error { return nil },
	})
	source.AddResource(&mcp.Resource{Name: "entry", URI: resourceSubscriptionFixtureURI},
		func(ctx context.Context, req *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
			close(readEntered)
			select {
			case <-readRelease:
				result := &mcp.ReadResourceResult{Contents: []*mcp.ResourceContents{
					{URI: req.Params.URI, Text: "ordinary call completed"},
				}}
				result.SetMeta(mcp.Meta{legacyResourceMarkerKey: "ordinary-metadata"})
				return result, nil
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		})
	modern := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return source },
		&mcp.StreamableHTTPOptions{Stateless: scenario != "stateful-upstream", StreamKeepAlive: -1})
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			legacyGets.Add(1)
		}
		if r.Header.Get("Mcp-Method") == catalogListenMethod && scenario == "upstream-loss" {
			active, cancel := context.WithCancel(r.Context())
			defer cancel()
			defer close(listenClosed)
			go func() {
				select {
				case <-cutListen:
					cancel()
				case <-active.Done():
				}
			}()
			r = r.WithContext(active)
		}
		modern.ServeHTTP(w, r)
	}))
	t.Cleanup(up.Close)
	transport := "streamable"
	if scenario == "explicit-sse" {
		transport = "sse"
	}
	u := featureTestUpstream(t, db, owner.ID, transport, up.URL)
	policy := core.Policy{Upstreams: map[string]core.Selection{u.ID: {ResourcesAndPrompts: true}}}
	// No implicit resources-list watcher should compete for the same URI
	// or open an unrelated transport when checking rejection scenarios.
	for n := range 2 {
		extra, err := db.SaveUpstream(t.Context(), owner.ID, core.Upstream{
			Name: fmt.Sprintf("unused %d", n), URL: up.URL + "/unused", Transport: "streamable",
		})
		if err != nil {
			t.Fatal(err)
		}
		policy.Upstreams[extra.ID] = core.Selection{ResourcesAndPrompts: true}
	}
	grant := incomingGrant(t, db, owner.ID, "token", false, policy)
	handler, shutdown := NewManagedMCPHandler(CoreBackend{DB: db}, "")
	h := handler.(*incomingHandler)
	h.catalogs.interval = 25 * time.Millisecond
	h.promptCatalogs.recheck = 20 * time.Millisecond
	h.resourceSubscriptions.interval = 65 * time.Millisecond
	h.resourceSubscriptions.spacing = time.Millisecond
	flushEntered, flushRelease := make(chan struct{}), make(chan struct{})
	releaseFlush := sync.OnceFunc(func() { close(flushRelease) })
	defer releaseFlush()
	var firstGET atomic.Bool
	bridge := catalogTestServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && firstGET.CompareAndSwap(false, true) {
			w = &legacyResourceGateWriter{ResponseWriter: w, t: t, request: r.Context(),
				entered: flushEntered, release: flushRelease, scenario: scenario}
		}
		handler.ServeHTTP(w, r)
	}))
	t.Cleanup(bridge.Close)
	cleanupStatefulCatalogTestHandler(t, shutdown)
	endpoint := bridge.URL + "/mcp"
	stream := openLegacyCatalogStream(t, endpoint, grant.Secret)
	stream.initializeCapabilities(version, version, true, false)
	stream.post(initializedCatalogSession)
	alias := incomingResourceScheme(u.ID) + resourceSubscriptionFixtureURI
	msg := func(id, method, uri string) string {
		return fmt.Sprintf(`{"jsonrpc":"2.0","id":%s,"method":%q,"params":{"uri":%q}}`, id, method, uri)
	}
	checkReply := func(id string, success bool) catalogTestFrame {
		t.Helper()
		frame := stream.data()
		if string(frame.ID) != id || (frame.Result != nil) != success || (frame.Error != nil) == success {
			t.Fatalf("unexpected legacy RPC result: %+v", frame)
		}
		return frame
	}
	update := func() {
		t.Helper()
		if err := source.ResourceUpdated(ctx, &mcp.ResourceUpdatedNotificationParams{URI: resourceSubscriptionFixtureURI}); err != nil {
			t.Fatal(err)
		}
	}
	expectUpdate := func(frame catalogTestFrame) {
		t.Helper()
		params := exactFeatureObject(frame.Params)
		if frame.Method != resourceUpdatedMethod || len(frame.ID) != 0 || len(params) != 1 || params.string("uri") != alias {
			t.Fatalf("unexpected resource frame: %+v", frame)
		}
	}
	switch scenario {
	case "unlisted", "explicit-sse", "stateful-upstream":
		if scenario == "unlisted" {
			alias += "/child"
		}
		stream.post(msg("0", statefulResourceSubscribe, alias))
		checkReply("0", false)
		waitStatefulResourceLease(t, h)
		if starts.Load() != 0 || legacyGets.Load() != 0 {
			t.Fatal("unsupported URI or transport reached outgoing subscription")
		}
		return
	case "wire":
		for _, raw := range []string{
			msg("0.5", statefulResourceSubscribe, alias),
			msg("null", statefulResourceSubscribe, alias),
		} {
			reply, _ := incomingHTTP(t, stream.endpoint, grant.Secret, "", "", raw, nil)
			if reply.StatusCode != http.StatusBadRequest {
				t.Fatalf("invalid subscription ID admitted: %s", raw)
			}
		}
		otherGrant := incomingGrant(t, db, owner.ID, "token", false, policy)
		response, _ := incomingHTTP(t, stream.endpoint, otherGrant.Secret, "", "", msg("0", statefulResourceSubscribe, alias), nil)
		if response.StatusCode != http.StatusNotFound {
			t.Fatalf("another grant reused the POST endpoint: HTTP %d", response.StatusCode)
		}
	case "revoke":
		stream.post(msg("7", "resources/read", alias))
		await(readEntered, "ordinary RPC dispatch")
	}
	stream.post(msg("-0", statefulResourceSubscribe, alias))
	await(flushEntered, "subscribe result at the lower GET writer")
	if starts.Load() != 1 {
		t.Fatal("subscribe result was attempted before upstream admission")
	}
	switch scenario {
	case "write-failure", "short-write", "flush-failure":
		for {
			frame, comment, ok := stream.next()
			if !ok {
				break
			}
			if !comment && (string(frame.ID) != "0" || string(frame.Result) != "{}") {
				t.Fatalf("unexpected frame after failed subscribe: %+v", frame)
			}
		}
		waitStatefulResourceLease(t, h)
		return
	case "revoke":
		update()
		if err := db.DeleteGrant(t.Context(), owner.ID, grant.ID); err != nil {
			t.Fatal(err)
		}
		waitStatefulResourceLease(t, h)
		response, _ := incomingHTTP(t, stream.endpoint, grant.Secret, "", "", `{"jsonrpc":"2.0","id":404,"method":"ping"}`, nil)
		if response.StatusCode != http.StatusUnauthorized {
			t.Fatalf("new POST accepted after revoke: HTTP %d", response.StatusCode)
		}
		releaseFlush()
		checkReply("0", true)
		releaseRead()
		if frame := checkReply("7", true); !strings.Contains(string(frame.Result), "ordinary call completed") {
			t.Fatal("forwarded RPC did not complete", string(frame.Result))
		}
		return
	case "wire":
		update()
		stream.post(`{"jsonrpc":"2.0","id":0,"method":"ping"}`)
		stream.post(msg(`"0"`, "resources/read", alias))
		await(readEntered, "string ID ordinary RPC on the shared GET")
		releaseRead()
		releaseFlush()
		if frame := checkReply("0", true); string(frame.Result) != "{}" {
			t.Fatal("unexpected subscribe result", string(frame.Result))
		}
		want := map[string]bool{"0": true, `"0"`: true}
		updated := false
		for range 3 {
			frame := stream.data()
			if frame.Method == resourceUpdatedMethod && !updated {
				expectUpdate(frame)
				updated = true
			} else if !want[string(frame.ID)] || frame.Error != nil {
				t.Fatalf("ordinary RPC response changed: %+v", frame)
			} else {
				if string(frame.ID) == `"0"` {
					meta := exactFeatureObject(exactFeatureObject(frame.Result)["_meta"])
					if meta.string(legacyResourceMarkerKey) != "ordinary-metadata" ||
						!strings.Contains(string(frame.Result), "ordinary call completed") {
						t.Fatalf("ordinary result or its metadata was changed: %s", frame.Result)
					}
				} else if string(frame.Result) != "{}" {
					t.Fatal("ordinary ping result changed", string(frame.Result))
				}
				delete(want, string(frame.ID))
			}
		}
		other := openLegacyCatalogStream(t, endpoint, grant.Secret)
		other.initializeCapabilities(version, version, true, false)
		other.post(initializedCatalogSession)
		update()
		expectUpdate(stream.data())
		other.quiet()
		stream.post(msg("8", statefulResourceSubscribe, alias))
		checkReply("8", true)
		if starts.Load() != 1 {
			t.Fatal("duplicate subscribe opened a second connection")
		}
		stream.post(msg("9", statefulResourceUnsubscribe, alias))
		checkReply("9", true)
		stream.post(msg("10", statefulResourceUnsubscribe, alias))
		checkReply("10", true)
		waitStatefulResourceLease(t, h)
		update()
		stream.quiet()
	case "unsubscribe-before-flush":
		update()
		stream.post(msg("4", statefulResourceUnsubscribe, alias))
		waitStatefulResourceLease(t, h)
		releaseFlush()
		checkReply("0", true)
		checkReply("4", true)
		stream.quiet()
		waitStatefulCatalog(t, func() bool {
			h.resourceSubscriptions.mu.Lock()
			defer h.resourceSubscriptions.mu.Unlock()
			return !time.Now().Before(h.resourceSubscriptions.targets[resourceSubscriptionTarget{owner.ID, u.ID}])
		})
		stream.post(msg("6", statefulResourceSubscribe, alias))
		checkReply("6", true)
		stream.quiet()
		update()
		expectUpdate(stream.data())
	case "get-close":
		releaseFlush()
		checkReply("0", true)
		stream.cancel()
		waitStatefulResourceLease(t, h)
		waitStatefulCatalog(t, func() bool {
			h.mu.Lock()
			defer h.mu.Unlock()
			return len(h.legacy) == 0
		})
		response, _ := incomingHTTP(t, stream.endpoint, grant.Secret, "", "", msg("4", statefulResourceSubscribe, alias), nil)
		if response.StatusCode != http.StatusNotFound {
			t.Fatalf("closed GET retained its POST endpoint: HTTP %d", response.StatusCode)
		}
		reopened := openLegacyCatalogStream(t, endpoint, grant.Secret)
		reopened.initializeCapabilities(version, version, true, false)
		reopened.post(initializedCatalogSession)
		reopened.quiet()
	case "upstream-loss", "shutdown":
		releaseFlush()
		checkReply("0", true)
		if scenario == "upstream-loss" {
			close(cutListen)
			await(listenClosed, "outgoing listen close")
		} else {
			closeCatalogTestHandler(t, shutdown)
		}
		waitStatefulResourceLease(t, h)
		stream.rpc("11", "ping")
	}
}

func TestLegacyResourceMarkerIsScopedToItsResult(t *testing.T) {
	marker := "owned-result"
	lease := &legacyResourceLease{flushed: make(chan struct{}), cancel: func() {}, stopShutdown: func() bool { return true }}
	result := &legacyResourceResult{marker: marker, lease: lease}
	state := &legacyResourceState{current: lease, result: result}
	state.stopLocked(lease)
	if state.current != nil || state.result != result {
		t.Fatal("stopped lease did not retain the marker of its queued reply")
	}
	frame := func(id, key, value string) []byte {
		return fmt.Appendf(nil, "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":{\"_meta\":{%q:%q}}}\n\n", id, key, value)
	}
	for _, value := range []string{"outside-marker", "prefix-" + marker + "-suffix", "prefix\"" + marker} {
		ordinary := frame("0", legacyResourceMarkerKey, value)
		got, pending, err := state.scrub(ordinary)
		if err != nil || pending != nil || !bytes.Equal(got, ordinary) {
			t.Fatal("external metadata interfered with internal correlation")
		}
	}
	for _, invalid := range [][]byte{[]byte("malformed " + marker), frame("null", legacyResourceMarkerKey, marker), frame("0", "wrong", marker)} {
		if data, _, err := state.scrub(invalid); err == nil || data != nil {
			t.Fatal("malformed owned marker could pass the writer")
		}
	}
	clean, pending, err := state.scrub(frame(`"0"`, legacyResourceMarkerKey, marker))
	if err != nil || pending != result || !bytes.Equal(clean, []byte("event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":\"0\",\"result\":{}}\n\n")) {
		t.Fatal("valid marker lost its typed ID or was not removed")
	}
	select {
	case <-lease.flushed:
		t.Fatal("marker released before its write was flushed")
	default:
	}
	state.flushed(result)
	<-lease.flushed
	if state.result != nil {
		t.Fatal("flushed marker prevented a fresh attempt")
	}
}
