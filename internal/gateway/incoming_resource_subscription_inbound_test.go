package gateway

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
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

func TestIncomingStatefulResourceMethodsWire(t *testing.T) {
	for _, driver := range []string{"sqlite", "postgres"} {
		t.Run(driver, func(t *testing.T) {
			for _, scenario := range []string{
				"wire", "get-readiness", "failed-flush", "unsubscribe-before-flush", "get-loss-idle-delete",
				"quiet-removal", "pending-removal", "revoke", "shutdown", "unsupported-outgoing",
			} {
				t.Run(scenario, func(t *testing.T) {
					testStatefulResourceMethods(t, driver, scenario)
				})
			}
		})
	}
}

func TestStatefulResourceBackgroundCheckKeepsCooldown(t *testing.T) {
	checks := newResourceSubscriptions()
	checks.spacing = 0
	target := resourceSubscriptionTarget{account: "owner", upstream: "source"}
	finish, ok := checks.startCheck(target, false)
	if !ok {
		t.Fatal("background check did not start")
	}
	if _, ok := checks.start(target); ok {
		t.Fatal("background check bypassed the concurrency limit")
	}
	finish()
	finish, ok = checks.start(target)
	if !ok {
		t.Fatal("background check consumed the foreground cooldown")
	}
	finish()
	finish, ok = checks.startCheck(target, false)
	if !ok {
		t.Fatal("foreground cooldown blocked a due background check")
	}
	finish()
	if _, ok := checks.start(target); ok {
		t.Fatal("a background check cleared the active foreground cooldown")
	}
}

type statefulResourceTestWriter struct {
	http.ResponseWriter
	gateBeforeFlush func() error
	gateAfterFlush  func() error
	result          bool
	preamble        bool
}

func (w *statefulResourceTestWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *statefulResourceTestWriter) Write(data []byte) (int, error) {
	n, err := w.ResponseWriter.Write(data)
	if err == nil && bytes.Contains(data, []byte(`"id":"attach","result":{}`)) {
		w.result = true
	}
	if err == nil && string(data) == statefulCatalogPreamble {
		w.preamble = true
	}
	return n, err
}

func (w *statefulResourceTestWriter) FlushError() error {
	if w.result && w.gateBeforeFlush != nil {
		w.result = false
		if err := w.gateBeforeFlush(); err != nil {
			return err
		}
	}
	err := http.NewResponseController(w.ResponseWriter).Flush()
	if err == nil && w.preamble && w.gateAfterFlush != nil {
		w.preamble = false
		return w.gateAfterFlush()
	}
	return err
}

func testStatefulResourceMethods(t *testing.T, driver, scenario string) {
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
	rules := core.Settings{Registration: "open", PrivateMode: "selected", AllowedCIDRs: []string{"127.0.0.1/32"}}
	if err := db.SetSettings(t.Context(), owner.ID, rules); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	t.Cleanup(cancel)
	readStarted, readReady := make(chan struct{}), make(chan struct{})
	releaseRead := sync.OnceFunc(func() { close(readReady) })
	defer releaseRead()
	var starts, stops, unexpectedCalls atomic.Int32
	var removed atomic.Bool
	upstream := mcp.NewServer(implementation, &mcp.ServerOptions{
		Capabilities: &mcp.ServerCapabilities{Resources: &mcp.ResourceCapabilities{Subscribe: true}},
		SubscribeHandler: func(_ context.Context, req *mcp.SubscribeRequest) error {
			if req.Params.URI != resourceSubscriptionFixtureURI {
				return errors.New("wrong subscribed URI")
			}
			starts.Add(1)
			return nil
		},
		UnsubscribeHandler: func(_ context.Context, req *mcp.UnsubscribeRequest) error {
			if req.Params.URI != resourceSubscriptionFixtureURI {
				return errors.New("wrong cleanup URI")
			}
			stops.Add(1)
			return nil
		},
	})
	upstream.AddResource(&mcp.Resource{Name: "resource", URI: resourceSubscriptionFixtureURI},
		func(ctx context.Context, req *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
			close(readStarted)
			select {
			case <-readReady:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
			return &mcp.ReadResourceResult{Contents: []*mcp.ResourceContents{
				{URI: req.Params.URI, Text: "wire fixture"},
			}}, nil
		})
	upstream.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
			if method == resourceFeatureList.method && removed.Load() {
				return &mcp.ListResourcesResult{Resources: []*mcp.Resource{}}, nil
			}
			return next(ctx, method, req)
		}
	})
	modern := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return upstream }, &mcp.StreamableHTTPOptions{Stateless: true})
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if scenario == "unsupported-outgoing" {
			if r.Method != http.MethodPost {
				unexpectedCalls.Add(1)
			} else if raw, err := io.ReadAll(r.Body); err == nil {
				method := exactFeatureObject(raw).string("method")
				if method != "initialize" && method != "server/discover" {
					unexpectedCalls.Add(1)
				}
			}
			http.Error(w, "unsupported upstream protocol", http.StatusBadRequest)
			return
		}
		modern.ServeHTTP(w, r)
	}))
	t.Cleanup(up.Close)
	u := featureTestUpstream(t, db, owner.ID, "streamable", up.URL)
	grant := incomingGrant(t, db, owner.ID, "token", false, core.Policy{
		Upstreams: map[string]core.Selection{u.ID: {ResourcesAndPrompts: true}},
	})
	handler, shutdown := NewManagedMCPHandler(CoreBackend{DB: db}, "")
	h := handler.(*incomingHandler)
	h.catalogs.interval = 25 * time.Millisecond
	h.promptCatalogs.recheck = 20 * time.Millisecond
	h.resourceSubscriptions.interval = 75 * time.Millisecond
	h.resourceSubscriptions.spacing = time.Millisecond
	postWaiting, postReady := make(chan struct{}), make(chan struct{})
	releasePost := sync.OnceFunc(func() { close(postReady) })
	defer releasePost()
	server := catalogTestServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && (scenario == "wire" || scenario == "failed-flush" || scenario == "unsubscribe-before-flush") {
			gate := func() error {
				close(postWaiting)
				if scenario == "failed-flush" {
					return errors.New("fixture could not flush subscribe response")
				}
				select {
				case <-postReady:
					return nil
				case <-r.Context().Done():
					return r.Context().Err()
				}
			}
			w = &statefulResourceTestWriter{ResponseWriter: w, gateBeforeFlush: gate}
		}
		if r.Method == http.MethodGet && scenario == "get-readiness" {
			w = &statefulResourceTestWriter{ResponseWriter: w, gateAfterFlush: func() error {
				close(postWaiting)
				select {
				case <-postReady:
					return nil
				case <-r.Context().Done():
					return r.Context().Err()
				}
			}}
		}
		handler.ServeHTTP(w, r)
	}))
	t.Cleanup(server.Close)
	cleanupStatefulCatalogTestHandler(t, shutdown)
	endpoint := server.URL + "/mcp"
	session := statefulCatalogTestSession(t, endpoint, grant.Secret, true)
	statefulCatalogTestInitialize(t, endpoint, grant.Secret, session)
	alias := incomingResourceScheme(u.ID) + resourceSubscriptionFixtureURI
	message := func(id, method, uri string) string {
		return fmt.Sprintf(`{"jsonrpc":"2.0","id":%s,"method":%q,"params":{"uri":%q}}`, id, method, uri)
	}
	require := func(raw, id string, success bool) {
		t.Helper()
		var result featureFields
		for _, line := range strings.Split(raw, "\n") {
			if data, ok := strings.CutPrefix(line, "data: "); ok && data != "" {
				if result != nil {
					t.Fatalf("multiple POST frames: %s", raw)
				}
				result = exactFeatureObject([]byte(data))
			}
		}
		if result == nil || string(result["id"]) != id || (result["result"] != nil) != success ||
			(result["error"] == nil) != success || result["method"] != nil {
			t.Fatalf("unexpected POST result for %s: %s", id, raw)
		}
	}
	post := func(id, method, uri string, success bool) {
		t.Helper()
		response, raw := statefulCatalogTestPost(t, endpoint, grant.Secret, session, message(id, method, uri))
		if response.StatusCode != http.StatusOK {
			t.Fatalf("RPC status %d: %s", response.StatusCode, raw)
		}
		require(raw, id, success)
	}
	// The same session must have a ready GET before it can admit a URI.
	post(`"no-get"`, statefulResourceSubscribe, alias, false)
	stream := openStatefulCatalogTestStream(t, endpoint, grant.Secret, session)
	await := func(ch <-chan struct{}, what string) {
		t.Helper()
		select {
		case <-ch:
		case <-ctx.Done():
			t.Fatalf("waiting for %s", what)
		}
	}
	update := func() {
		t.Helper()
		if err := upstream.ResourceUpdated(ctx, &mcp.ResourceUpdatedNotificationParams{URI: resourceSubscriptionFixtureURI}); err != nil {
			t.Fatal(err)
		}
	}
	skipList := func(frame catalogTestFrame) bool {
		switch frame.Method {
		case catalogChangedMethod, promptChangedMethod, resourceChangedMethod:
			return len(frame.ID) == 0
		default:
			return false
		}
	}
	quiet := func(stream *catalogTestStream) {
		t.Helper()
		epoch := catalogTestHeartbeatEpoch.Add(1)
		for fresh := 0; fresh < 2; {
			frame, comment, ok := stream.next()
			if !ok || !comment && !skipList(frame) {
				t.Fatalf("unexpected GET frame or EOF: %+v", frame)
			}
			if comment && stream.commentEpoch >= epoch {
				fresh++
			}
		}
	}
	closed := func(stream *catalogTestStream) {
		t.Helper()
		for {
			frame, comment, ok := stream.next()
			if !ok {
				return
			}
			if !comment && !skipList(frame) {
				t.Fatalf("unexpected GET frame at close: %+v", frame)
			}
		}
	}
	checkUpdate := func(stream *catalogTestStream) {
		t.Helper()
		frame := stream.data()
		for skipList(frame) {
			frame = stream.data()
		}
		params := exactFeatureObject(frame.Params)
		if frame.Method != resourceUpdatedMethod || len(frame.ID) != 0 ||
			len(params) != 1 || params.string("uri") != alias || frame.Result != nil || frame.Error != nil {
			t.Fatalf("incorrect GET resource notification: %+v", frame)
		}
	}
	type outcome struct {
		raw string
		err error
	}
	asyncPost := func(raw string) <-chan outcome {
		t.Helper()
		done := make(chan outcome, 1)
		go func() {
			r := statefulCatalogTestRequest(ctx, http.MethodPost, endpoint, grant.Secret, session)
			r.Header.Set("Accept", "application/json, text/event-stream")
			r.Header.Set("Content-Type", "application/json")
			r.Body = io.NopCloser(strings.NewReader(raw))
			res, err := http.DefaultClient.Do(r)
			if err != nil {
				done <- outcome{err: err}
				return
			}
			defer res.Body.Close()
			body, err := io.ReadAll(res.Body)
			if err == nil && res.StatusCode != http.StatusOK {
				err = fmt.Errorf("POST status %d", res.StatusCode)
			}
			done <- outcome{raw: string(body), err: err}
		}()
		return done
	}
	receive := func(done <-chan outcome) outcome {
		t.Helper()
		select {
		case result := <-done:
			return result
		case <-ctx.Done():
			t.Fatal(ctx.Err())
			return outcome{}
		}
	}
	id := incomingIdentity{bearer: grant.Secret, account: owner.ID, grant: grant.ID, path: "/mcp", host: strings.TrimPrefix(server.URL, "http://")}
	entry := h.catalogSessions.lookup(statefulCatalogKey{session, id.binding()})
	if entry == nil {
		t.Fatal("missing authorized SDK session")
	}
	waitCooldown := func() {
		t.Helper()
		waitStatefulCatalog(t, func() bool {
			h.resourceSubscriptions.mu.Lock()
			defer h.resourceSubscriptions.mu.Unlock()
			return !time.Now().Before(h.resourceSubscriptions.targets[resourceSubscriptionTarget{owner.ID, u.ID}])
		})
	}

	switch scenario {
	case "wire":
		statefulCatalogTestStatus(t, http.MethodGet, endpoint, grant.Secret, session, nil, http.StatusConflict)
		post(`"missing"`, statefulResourceSubscribe, alias+"/child", false)
		// The failed list admission still spends the cooldown.
		waitCooldown()
		attached := asyncPost(message(`"attach"`, statefulResourceSubscribe, alias))
		await(postWaiting, "subscribe result blocked before flush")
		update()
		waitStatefulCatalog(t, func() bool {
			entry.resources.mu.Lock()
			defer entry.resources.mu.Unlock()
			return entry.resources.current != nil && entry.resources.current.pending != nil
		})
		quiet(stream)
		duplicate := asyncPost(message(`"duplicate"`, statefulResourceSubscribe, alias))
		select {
		case early := <-duplicate:
			t.Fatalf("duplicate subscribe returned before the first result was flushed: %v %s", early.err, early.raw)
		case <-time.After(60 * time.Millisecond):
		}
		releasePost()
		res := receive(attached)
		if res.err != nil {
			t.Fatal(res.err)
		}
		require(res.raw, `"attach"`, true)
		res = receive(duplicate)
		if res.err != nil {
			t.Fatal(res.err)
		}
		require(res.raw, `"duplicate"`, true)
		checkUpdate(stream)
		post("2", statefulResourceSubscribe, alias, true)
		post("3", statefulResourceSubscribe, alias+"/different", false)
		if starts.Load() != 1 {
			t.Fatal("repeated subscribe opened a second outgoing listen")
		}
		read := asyncPost(message("4", "resources/read", alias))
		await(readStarted, "concurrent ordinary POST")
		other := statefulCatalogTestSession(t, endpoint, grant.Secret, true)
		statefulCatalogTestInitialize(t, endpoint, grant.Secret, other)
		otherStream := openStatefulCatalogTestStream(t, endpoint, grant.Secret, other)
		update()
		checkUpdate(stream)
		quiet(otherStream)
		releaseRead()
		res = receive(read)
		if res.err != nil || !strings.Contains(res.raw, "wire fixture") {
			t.Fatalf("ordinary POST: %v %s", res.err, res.raw)
		}
		require(res.raw, "4", true)
		post("5", statefulResourceUnsubscribe, alias, true)
		post("6", statefulResourceUnsubscribe, alias, true)
		waitStatefulResourceLease(t, h)
		update()
		quiet(stream)
	case "failed-flush":
		attached := asyncPost(message(`"attach"`, statefulResourceSubscribe, alias))
		await(postWaiting, "failing subscribe flush")
		_ = receive(attached)
		waitStatefulResourceLease(t, h)
		update()
		quiet(stream)
	case "get-readiness":
		await(postWaiting, "GET comment flushed but readiness callback not yet complete")
		attached := asyncPost(message("2", statefulResourceSubscribe, alias))
		select {
		case early := <-attached:
			t.Fatalf("subscribe completed before the GET was ready: %v %s", early.err, early.raw)
		case <-time.After(60 * time.Millisecond):
		}
		releasePost()
		res := receive(attached)
		if res.err != nil {
			t.Fatal(res.err)
		}
		require(res.raw, "2", true)
		update()
		checkUpdate(stream)
		post("3", statefulResourceUnsubscribe, alias, true)
		waitStatefulResourceLease(t, h)
	case "unsubscribe-before-flush":
		attached := asyncPost(message(`"attach"`, statefulResourceSubscribe, alias))
		await(postWaiting, "subscribe result blocked before flush")
		update()
		post("2", statefulResourceUnsubscribe, alias, true)
		releasePost()
		res := receive(attached)
		if res.err != nil {
			t.Fatal(res.err)
		}
		require(res.raw, `"attach"`, true)
		waitStatefulResourceLease(t, h)
		quiet(stream)
	case "get-loss-idle-delete":
		post("2", statefulResourceSubscribe, alias, true)
		waitDetached := func() {
			t.Helper()
			waitStatefulCatalog(t, func() bool {
				entry.resources.mu.Lock()
				defer entry.resources.mu.Unlock()
				return entry.resources.writer == nil
			})
		}
		entry.resources.mu.Lock()
		lease := entry.resources.current
		entry.resources.mu.Unlock()
		if lease == nil {
			t.Fatal("missing admitted slot")
		}
		func() {
			// Stop membership checks so an update remains queued on the
			// old writer until its HTTP request has ended.
			h.resourceSubscriptions.mu.Lock()
			defer h.resourceSubscriptions.mu.Unlock()
			lease.invalidate()
			entry.resources.mu.Lock()
			pending := lease.pending
			entry.resources.mu.Unlock()
			if pending == nil {
				t.Fatal("missing update tagged to the old writer")
			}
			stream.cancel()
			_ = stream.res.Body.Close()
			waitDetached()
			entry.resources.mu.Lock()
			pending = lease.pending
			entry.resources.mu.Unlock()
			if pending != nil {
				t.Fatal("detached GET left a pending notification")
			}
		}()
		// Deliver an invalidation synchronously at the point where a wire
		// notification enters the registry, with no GET attached.
		lease.invalidate()
		entry.resources.mu.Lock()
		pending := lease.pending
		entry.resources.mu.Unlock()
		if pending != nil {
			t.Fatal("update without a writer was queued")
		}
		replacement := openStatefulCatalogTestStream(t, endpoint, grant.Secret, session)
		quiet(replacement)
		update()
		checkUpdate(replacement)
		replacement.cancel()
		_ = replacement.res.Body.Close()
		waitDetached()
		entry.resources.mu.Lock()
		entry.resources.idleSince = time.Now().Add(-statefulResourceIdle)
		entry.resources.mu.Unlock()
		waitStatefulResourceLease(t, h)
		waitCooldown()
		third := openStatefulCatalogTestStream(t, endpoint, grant.Secret, session)
		post("3", statefulResourceSubscribe, alias, true)
		statefulCatalogTestStatus(t, http.MethodDelete, endpoint, grant.Secret, session, nil, http.StatusNoContent)
		closed(third)
		waitStatefulResourceLease(t, h)
		statefulCatalogTestStatus(t, http.MethodGet, endpoint, grant.Secret, session, nil, http.StatusNotFound)
	case "quiet-removal", "pending-removal":
		post("2", statefulResourceSubscribe, alias, true)
		h.resourceSubscriptions.mu.Lock()
		h.resourceSubscriptions.targets[resourceSubscriptionTarget{owner.ID, u.ID}] = time.Now().Add(time.Hour)
		h.resourceSubscriptions.mu.Unlock()
		if scenario == "pending-removal" {
			update()
			waitStatefulCatalog(t, func() bool {
				entry.resources.mu.Lock()
				defer entry.resources.mu.Unlock()
				return entry.resources.current != nil && entry.resources.current.pending != nil
			})
		}
		removed.Store(true)
		waitStatefulResourceLease(t, h)
		quiet(stream)
	case "revoke":
		post("2", statefulResourceSubscribe, alias, true)
		read := asyncPost(message("3", "resources/read", alias))
		await(readStarted, "ordinary POST before grant revocation")
		if err := db.DeleteGrant(t.Context(), owner.ID, grant.ID); err != nil {
			t.Fatal(err)
		}
		waitStatefulResourceLease(t, h)
		update()
		closed(stream)
		releaseRead()
		res := receive(read)
		if res.err != nil || !strings.Contains(res.raw, "wire fixture") {
			t.Fatalf("already forwarded POST lost its result: %v %s", res.err, res.raw)
		}
		require(res.raw, "3", true)
		post, raw := statefulCatalogTestPost(t, endpoint, grant.Secret, session, message("4", statefulResourceSubscribe, alias))
		if post.StatusCode != http.StatusUnauthorized || strings.Contains(raw, "result") {
			t.Fatalf("subsequent POST was not denied: %d %s", post.StatusCode, raw)
		}
	case "shutdown":
		response, raw := statefulCatalogTestPost(t, endpoint, grant.Secret, session, message("-0", statefulResourceSubscribe, alias))
		if response.StatusCode != http.StatusOK {
			t.Fatalf("subscribe status %d: %s", response.StatusCode, raw)
		}
		require(raw, "0", true)
		update()
		checkUpdate(stream)
		closeCatalogTestHandler(t, shutdown)
		closed(stream)
		waitStatefulResourceLease(t, h)
	case "unsupported-outgoing":
		post("2", statefulResourceSubscribe, alias, false)
		if unexpectedCalls.Load() != 0 {
			t.Fatal("continued after the unsupported upstream refused discovery and initialization")
		}
		quiet(stream)
	}
	want := int32(1)
	switch scenario {
	case "get-loss-idle-delete":
		want = 2
	case "unsupported-outgoing":
		want = 0
	}
	if starts.Load() != want {
		t.Fatalf("outgoing listen count %d, want %d", starts.Load(), want)
	}
	waitStatefulCatalog(t, func() bool { return stops.Load() == want })
}
