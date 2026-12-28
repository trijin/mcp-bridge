package gateway

import (
	"context"
	"crypto/tls"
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

func TestStatefulResourceMethodsStatefulUpstreamWire(t *testing.T) {
	for _, driver := range []string{"sqlite", "postgres"} {
		t.Run(driver, func(t *testing.T) {
			for _, scenario := range []string{
				"unsubscribe", "delete", "revoke", "revoke-during-post", "outgoing-get-loss",
				"wrong-id", "post-sse", "missing",
			} {
				t.Run(scenario, func(t *testing.T) { testStatefulMethodsStatefulUpstream(t, driver, scenario, "") })
			}
		})
	}
}

func TestLegacyResourceMethodsStatefulUpstreamWire(t *testing.T) {
	for _, driver := range []string{"sqlite", "postgres"} {
		t.Run(driver, func(t *testing.T) {
			for _, version := range []string{incomingLegacyCompletionVersion, incomingStatefulCompletionVersion} {
				for _, scenario := range []string{
					"unsubscribe", "delete", "revoke", "revoke-during-post", "outgoing-get-loss",
					"incoming-get-loss-during-post", "wrong-id", "post-sse", "missing", "oauth",
				} {
					t.Run(version+"/"+scenario, func(t *testing.T) {
						testStatefulMethodsStatefulUpstream(t, driver, scenario, version)
					})
				}
			}
		})
	}
}

func TestStatefulResourceDispatchAfterTLS(t *testing.T) {
	for _, scenario := range []string{"allowed", "revoked"} {
		t.Run(scenario, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			handshake, continueTLS := make(chan struct{}), make(chan struct{})
			release := sync.OnceFunc(func() { close(continueTLS) })
			defer release()
			var revoked atomic.Bool
			var checks, requests atomic.Int32
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				requests.Add(1)
				w.WriteHeader(http.StatusNoContent)
			}))
			server.TLS = &tls.Config{GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
				close(handshake)
				select {
				case <-continueTLS:
					return nil, nil
				case <-ctx.Done():
					return nil, ctx.Err()
				}
			}}
			server.StartTLS()
			t.Cleanup(server.Close)
			transport := server.Client().Transport.(*http.Transport).Clone()
			transport.DisableKeepAlives = true
			client := &http.Client{Transport: transport}
			dispatch := resourceDispatchContext(ctx, cancel, func(context.Context) error {
				checks.Add(1)
				if revoked.Load() {
					return errIncomingDenied
				}
				return nil
			})
			req, err := http.NewRequestWithContext(dispatch, http.MethodDelete, server.URL, nil)
			if err != nil {
				t.Fatal(err)
			}
			finished := make(chan error, 1)
			go func() {
				res, err := client.Do(req)
				if err == nil {
					_ = res.Body.Close()
				}
				finished <- err
			}()
			select {
			case <-handshake:
			case <-ctx.Done():
				t.Fatal("request did not reach TLS", ctx.Err())
			}
			if checks.Load() != 0 || requests.Load() != 0 {
				t.Fatal("request was admitted before TLS completed")
			}
			denied := scenario == "revoked"
			revoked.Store(denied)
			release()
			err = <-finished
			wantRequests := int32(1)
			if denied {
				wantRequests = 0
			}
			if (err != nil) != denied || checks.Load() != 1 || requests.Load() != wantRequests {
				t.Fatalf("dispatch after TLS: err=%v checks=%d requests=%d", err, checks.Load(), requests.Load())
			}
		})
	}
}

type statefulSubscribeAccessFixture struct {
	catalogFixture
	checkStarted chan struct{}
	releaseCheck <-chan struct{}
}

func (f *statefulSubscribeAccessFixture) NetworkPolicy(ctx context.Context) (NetworkPolicy, error) {
	close(f.checkStarted)
	select {
	case <-f.releaseCheck:
		return NetworkPolicy{}, nil
	case <-ctx.Done():
		return NetworkPolicy{}, ctx.Err()
	}
}

func TestLegacyStatefulSubscribeRechecksAdmissionAfterTLS(t *testing.T) {
	for _, stopped := range []string{"none", "admission", "incoming", "outgoing"} {
		t.Run(stopped, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			lease, stopLease := context.WithCancel(ctx)
			defer stopLease()
			admission, stopAdmission := context.WithCancel(ctx)
			defer stopAdmission()
			var requests atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				requests.Add(1)
				w.WriteHeader(http.StatusNoContent)
			}))
			defer server.Close()
			transport := server.Client().Transport.(*http.Transport).Clone()
			transport.DisableKeepAlives = true
			defer transport.CloseIdleConnections()
			client := &http.Client{Transport: transport}
			checkStarted, release := make(chan struct{}), make(chan struct{})
			releaseCheck := sync.OnceFunc(func() { close(release) })
			defer releaseCheck()
			u := Upstream{ID: "source", URL: server.URL, Transport: "streamable", ResourcesAndPrompts: true}
			backend := &statefulSubscribeAccessFixture{checkStarted: checkStarted, releaseCheck: release}
			backend.list.Store(&Access{AccountID: "owner", GrantID: "grant", Upstreams: []Upstream{u}})
			h := &incomingHandler{backend: backend}
			sub := &resourceSubscription{h: h, source: h.newPromptSnapshotSource(), ctx: lease, upstream: u,
				id: incomingIdentity{account: "owner", grant: "grant"}}
			sub.key = sub.source.generation("owner", u, NetworkPolicy{}, pollResources)
			sub.push = sub.newPush()
			push := &statefulResourcePush{sub: sub, admission: admission}
			dispatch := resourceDispatchContext(ctx, cancel, func(ctx context.Context) error {
				return push.guardSubscribe(ctx, u)
			})
			req, err := http.NewRequestWithContext(dispatch, http.MethodPost, server.URL, nil)
			if err != nil {
				t.Fatal(err)
			}
			finished := make(chan error, 1)
			go func() {
				res, err := client.Do(req)
				if err == nil {
					_ = res.Body.Close()
				}
				finished <- err
			}()
			select {
			case <-checkStarted:
			case <-ctx.Done():
				t.Fatalf("outgoing POST did not reach access resolution after TLS: %v", ctx.Err())
			}
			switch stopped {
			case "admission":
				stopAdmission()
			case "incoming":
				stopLease()
			case "outgoing":
				push.endGET()
			}
			releaseCheck()
			err = <-finished
			want := int32(0)
			if stopped == "none" {
				want = 1
			}
			if (err == nil) != (want == 1) || requests.Load() != want {
				t.Fatalf("dispatch after TLS: error=%v, requests=%d, want=%d", err, requests.Load(), want)
			}
		})
	}
}

func testStatefulMethodsStatefulUpstream(t *testing.T, driver, scenario, legacyVersion string) {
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
	defer cancel()

	var discovers, initializations, subscribed, unsubscribed, deleted, secondPages atomic.Int32
	var getSession atomic.Pointer[string]
	getEnded, breakGET := make(chan struct{}), make(chan struct{})
	disconnect := sync.OnceFunc(func() { close(breakGET) })
	upstreamFrames := make(chan string, 8)
	subscribeID := make(chan string, 1)
	subscribeFinished := make(chan bool, 1)
	allowPost := make(chan struct{})
	releasePost := sync.OnceFunc(func() { close(allowPost) })
	defer releasePost()

	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.EscapedPath() != "/%D1%80%D0%B5%D1%81%D1%83%D1%80%D1%81%D1%8B" || r.URL.RawQuery != "scope=a%2Fb" ||
			r.Header.Get("Authorization") != "Bearer sample-outgoing" || r.Header.Get("Last-Event-Id") != "" {
			t.Error("unexpected endpoint or headers")
			http.Error(w, "bad fixture request", http.StatusBadRequest)
			return
		}
		session, version := r.Header.Get("Mcp-Session-Id"), r.Header.Get("Mcp-Protocol-Version")
		if r.Method == http.MethodGet {
			if session == "" || version != statefulResourcePushVersion ||
				!strings.Contains(r.Header.Get("Accept"), "text/event-stream") || !getSession.CompareAndSwap(nil, &session) {
				t.Error("unexpected GET negotiation or second GET")
				http.Error(w, "invalid GET", http.StatusBadRequest)
				return
			}
			defer close(getEnded)
			w.Header().Set("Content-Type", "text/event-stream")
			w.(http.Flusher).Flush()
			for {
				select {
				case raw := <-upstreamFrames:
					_, _ = fmt.Fprintf(w, "event: message\ndata: %s\n\n", raw)
					w.(http.Flusher).Flush()
				case <-breakGET:
					return
				case <-r.Context().Done():
					return
				}
			}
		}
		samePush := getSession.Load() != nil && session == *getSession.Load()
		if r.Method == http.MethodDelete {
			if version != statefulResourcePushVersion || session == "" {
				t.Error("wrong cleanup headers")
			}
			if samePush {
				deleted.Add(1)
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if r.Method != http.MethodPost || !strings.Contains(r.Header.Get("Accept"), "application/json") ||
			!strings.Contains(r.Header.Get("Accept"), "text/event-stream") {
			t.Error("expected an RPC POST with both response types in Accept")
			http.Error(w, "invalid POST", http.StatusBadRequest)
			return
		}
		body, _ := io.ReadAll(r.Body)
		call := exactFeatureObject(body)
		method, id := call.string("method"), string(call["id"])
		params := exactFeatureObject(call["params"])
		result := "{}"
		switch method {
		case "server/discover":
			discovers.Add(1)
			http.Error(w, "fixture only supports stateful Streamable HTTP", http.StatusBadRequest)
			return
		case "initialize":
			if session != "" || params.string("protocolVersion") != statefulResourcePushVersion {
				t.Error("wrong initialize request")
			}
			newSession := fmt.Sprintf("fixture-%d", initializations.Add(1))
			w.Header().Set("Mcp-Session-Id", newSession)
			result = `{"protocolVersion":"2025-11-25","capabilities":{"resources":{"subscribe":true}},"serverInfo":{"name":"fixture","version":"1"}}`
		case "notifications/initialized":
			if session == "" || version != statefulResourcePushVersion || id != "" {
				t.Error("wrong headers on initialized notification")
			}
			w.WriteHeader(http.StatusAccepted)
			return
		case "resources/list":
			if session == "" || version != statefulResourcePushVersion || samePush {
				t.Error("membership did not use a separate 2025-11-25 RPC session")
			}
			result = `{"resources":[],"nextCursor":"page%2F2"}`
			if params["cursor"] != nil {
				if params.string("cursor") != "page%2F2" {
					t.Error("wrong opaque membership cursor")
				}
				secondPages.Add(1)
				result = `{"resources":[]}`
				if scenario != "missing" {
					result = fmt.Sprintf(`{"resources":[{"name":"probe","uri":%q}]}`, resourceSubscriptionFixtureURI)
				}
			}
		case "resources/subscribe":
			if subscribed.Add(1) != 1 || !samePush || version != statefulResourcePushVersion ||
				params.string("uri") != resourceSubscriptionFixtureURI || !stableCompletionID(call["id"]) || secondPages.Load() == 0 {
				t.Error("wrong subscribe routing, URI, correlation or membership")
				http.Error(w, "invalid subscribe", http.StatusBadRequest)
				return
			}
			subscribeID <- id
			select {
			case <-allowPost:
				subscribeFinished <- true
			case <-r.Context().Done():
				subscribeFinished <- false
				return
			}
			if scenario == "wrong-id" {
				id = `"wrong-id"`
			}
			if scenario == "post-sse" {
				w.Header().Set("Content-Type", "text/event-stream")
				fmt.Fprintf(w, "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":{}}\n\n", id)
				return
			}
		case "resources/unsubscribe":
			if !samePush || version != statefulResourcePushVersion || params.string("uri") != resourceSubscriptionFixtureURI ||
				!stableCompletionID(call["id"]) {
				t.Error("wrong cleanup session, URI or correlation")
			}
			unsubscribed.Add(1)
		default:
			t.Error("unexpected upstream method", method)
			http.Error(w, "unexpected method", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":%s}`, id, result)
	}))
	t.Cleanup(up.Close)
	t.Cleanup(disconnect)
	t.Cleanup(releasePost)

	transport := "streamable"
	if legacyVersion != "" {
		transport = "auto"
	}
	u := featureTestUpstream(t, db, owner.ID, transport, up.URL+"/ресурсы?scope=a%2Fb")
	if scenario == "oauth" {
		u.Auth = "oauth"
		u.Secret = `{}`
		u, err = db.SaveUpstream(t.Context(), owner.ID, u)
		if err != nil {
			t.Fatal(err)
		}
	}
	policy := core.Policy{Upstreams: map[string]core.Selection{u.ID: {ResourcesAndPrompts: true}}}
	// Keep the ordinary implicit list poller outside this fixture. The three
	// allowed upstreams leave the URI subscription and tools watcher enabled.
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
	h.promptCatalogs.recheck = 25 * time.Millisecond
	h.resourceSubscriptions.interval = 100 * time.Millisecond
	h.resourceSubscriptions.spacing = time.Millisecond
	flushEntered, flushAllowed := make(chan struct{}), make(chan struct{})
	incomingGETLost := make(chan struct{})
	releaseFlush := sync.OnceFunc(func() { close(flushAllowed) })
	defer releaseFlush()
	bridge := catalogTestServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if scenario == "unsubscribe" && r.Method == http.MethodPost {
			w = &statefulResourceTestWriter{ResponseWriter: w, gateBeforeFlush: func() error {
				close(flushEntered)
				select {
				case <-flushAllowed:
					return nil
				case <-r.Context().Done():
					return r.Context().Err()
				}
			}}
		}
		if legacyVersion != "" && r.Method == http.MethodGet {
			context.AfterFunc(r.Context(), func() { close(incomingGETLost) })
			if scenario == "unsubscribe" {
				w = &legacyResourceGateWriter{ResponseWriter: w, t: t, request: r.Context(),
					entered: flushEntered, release: flushAllowed}
			}
		}
		handler.ServeHTTP(w, r)
	}))
	t.Cleanup(bridge.Close)
	cleanupStatefulCatalogTestHandler(t, shutdown)
	endpoint := bridge.URL + "/mcp"
	alias := incomingResourceScheme(u.ID) + resourceSubscriptionFixtureURI
	if legacyVersion != "" {
		legacyResources := make(chan *legacyResourceState, 1)
		if scenario == "unsubscribe" {
			id := incomingIdentity{bearer: grant.Secret, account: owner.ID, grant: grant.ID, path: "/mcp", host: strings.TrimPrefix(bridge.URL, "http://")}
			h.legacy[id.binding()] = &incomingLegacy{handler: mcp.NewSSEHandler(func(r *http.Request) *mcp.Server {
				observation := r.Context().Value(legacyCatalogKey{}).(*legacyCatalogObservation)
				legacyResources <- &observation.resources
				return h.server(r.Context().Value(incomingIdentityKey{}).(incomingIdentity), nil, nil, legacyCompletion, nil, observation)
			}, nil)}
		}
		stream := openLegacyCatalogStream(t, endpoint, grant.Secret)
		stream.initializeCapabilities(legacyVersion, legacyVersion, true, false)
		stream.post(initializedCatalogSession)
		stream.post(fmt.Sprintf(`{"jsonrpc":"2.0","id":-0,"method":"resources/subscribe","params":{"uri":%q}}`, alias))
		await := func(ch <-chan struct{}, what string) {
			t.Helper()
			select {
			case <-ch:
			case <-ctx.Done():
				t.Fatalf("waiting for %s", what)
			}
		}
		emit := func(uri string) {
			upstreamFrames <- fmt.Sprintf(`{"jsonrpc":"2.0","method":%q,"params":{"uri":%q}}`, resourceUpdatedMethod, uri)
		}
		revoke := func() {
			t.Helper()
			if err := db.DeleteGrant(t.Context(), owner.ID, grant.ID); err != nil {
				t.Fatal(err)
			}
		}
		skipped := scenario == "missing" || scenario == "oauth"
		if !skipped {
			select {
			case id := <-subscribeID:
				if scenario == "wrong-id" {
					upstreamFrames <- fmt.Sprintf(`{"jsonrpc":"2.0","id":%s,"result":{}}`, id)
					stream.quiet()
				}
			case <-ctx.Done():
				t.Fatal("missing outgoing subscribe POST")
			}
			switch scenario {
			case "unsubscribe":
				emit(resourceSubscriptionFixtureURI)
				stream.quiet()
			case "revoke-during-post":
				revoke()
				await(getEnded, "revoked upstream GET")
			case "incoming-get-loss-during-post":
				stream.cancel()
				await(incomingGETLost, "incoming GET cancellation")
				select {
				case <-subscribeFinished:
					t.Fatal("inbound cancellation ended the held upstream POST")
				case <-time.After(60 * time.Millisecond):
				}
			}
		}
		releasePost()
		if !skipped && !<-subscribeFinished {
			t.Fatal("already dispatched subscribe did not finish")
		}
		if scenario == "unsubscribe" {
			await(flushEntered, "incoming subscribe result at flush")
			resources := <-legacyResources
			hasPendingUpdate := func() bool {
				resources.mu.Lock()
				defer resources.mu.Unlock()
				lease := resources.current
				return lease != nil && lease.sub != nil && len(lease.sub.push.pending) != 0
			}
			if hasPendingUpdate() {
				t.Fatal("outgoing update was queued before subscribe acknowledgement")
			}
			emit(resourceSubscriptionFixtureURI)
			waitStatefulCatalog(t, hasPendingUpdate)
			releaseFlush()
		}
		success := scenario == "unsubscribe" || scenario == "delete" || scenario == "revoke" || scenario == "outgoing-get-loss"
		if scenario != "incoming-get-loss-during-post" {
			frame := stream.data()
			if string(frame.ID) != "0" || (string(frame.Result) == "{}") != success || (len(frame.Error) == 0) != success {
				t.Fatalf("incorrect response on the common GET: %+v", frame)
			}
		}
		switch scenario {
		case "unsubscribe":
			frame := stream.data()
			params := exactFeatureObject(frame.Params)
			if frame.Method != resourceUpdatedMethod || len(frame.ID) != 0 || len(params) != 1 || params.string("uri") != alias {
				t.Fatalf("wrong addressed notification: %+v", frame)
			}
			stream.post(fmt.Sprintf(`{"jsonrpc":"2.0","id":"42","method":"resources/unsubscribe","params":{"uri":%q}}`, alias))
			frame = stream.data()
			if string(frame.ID) != `"42"` || string(frame.Result) != "{}" || frame.Error != nil {
				t.Fatalf("wrong unsubscribe response: %+v", frame)
			}
		case "delete":
			stream.cancel()
			await(incomingGETLost, "closed incoming GET")
		case "revoke":
			revoke()
		case "outgoing-get-loss":
			disconnect()
			await(getEnded, "outgoing GET EOF")
		}
		waitStatefulResourceLease(t, h)
		switch scenario {
		case "unsubscribe", "delete", "incoming-get-loss-during-post":
			await(getEnded, "outgoing GET cleanup")
			if unsubscribed.Load() != 1 || deleted.Load() != 1 {
				t.Fatalf("remote cleanup unsubscribe=%d DELETE=%d", unsubscribed.Load(), deleted.Load())
			}
		case "revoke", "revoke-during-post":
			if unsubscribed.Load() != 0 || deleted.Load() != 0 {
				t.Fatal("a remote cleanup request escaped after revocation")
			}
		case "outgoing-get-loss":
			if unsubscribed.Load() != 0 || deleted.Load() != 1 {
				t.Fatalf("cleanup after GET loss unsubscribe=%d DELETE=%d", unsubscribed.Load(), deleted.Load())
			}
			stream.rpc("7", "ping")
		case "missing":
			if subscribed.Load() != 0 || secondPages.Load() == 0 {
				t.Fatal("URI passed an empty complete catalog")
			}
		case "oauth":
			if discovers.Load() != 0 || initializations.Load() != 0 || getSession.Load() != nil {
				t.Fatal("outgoing OAuth reached the endpoint")
			}
			return
		}
		if discovers.Load() == 0 || initializations.Load() == 0 || getSession.Load() == nil {
			t.Fatal("the stateful fallback did not run")
		}
		return
	}
	session := statefulCatalogTestCapabilities(t, endpoint, grant.Secret, true, false)
	statefulCatalogTestInitialize(t, endpoint, grant.Secret, session)
	stream := openStatefulCatalogTestStream(t, endpoint, grant.Secret, session)
	subscribe := fmt.Sprintf(`{"jsonrpc":"2.0","id":"attach","method":"resources/subscribe","params":{"uri":%q}}`, alias)

	type postResult struct {
		body   string
		status int
		err    error
	}
	ready := make(chan postResult, 1)
	go func() {
		r := statefulCatalogTestRequest(ctx, http.MethodPost, endpoint, grant.Secret, session)
		r.Header.Set("Accept", "application/json, text/event-stream")
		r.Header.Set("Content-Type", "application/json")
		r.Body = io.NopCloser(strings.NewReader(subscribe))
		res, err := http.DefaultClient.Do(r)
		if err != nil {
			ready <- postResult{err: err}
			return
		}
		defer res.Body.Close()
		body, err := io.ReadAll(res.Body)
		ready <- postResult{body: string(body), status: res.StatusCode, err: err}
	}()
	await := func(ch <-chan struct{}, what string) {
		t.Helper()
		select {
		case <-ch:
		case <-ctx.Done():
			t.Fatalf("waiting for %s", what)
		}
	}
	emit := func(uri string) {
		t.Helper()
		upstreamFrames <- fmt.Sprintf(`{"jsonrpc":"2.0","method":%q,"params":{"uri":%q}}`, resourceUpdatedMethod, uri)
	}
	revoke := func() {
		t.Helper()
		if err := db.DeleteGrant(t.Context(), owner.ID, grant.ID); err != nil {
			t.Fatal(err)
		}
	}
	skipped := scenario == "missing"
	if !skipped {
		select {
		case id := <-subscribeID:
			if scenario == "wrong-id" {
				upstreamFrames <- fmt.Sprintf(`{"jsonrpc":"2.0","id":%s,"result":{}}`, id)
				select {
				case post := <-ready:
					t.Fatalf("a GET frame satisfied the POST: %+v", post)
				case <-time.After(60 * time.Millisecond):
				}
			}
		case <-ctx.Done():
			t.Fatal("missing upstream subscribe")
		}
		if scenario == "unsubscribe" {
			emit(resourceSubscriptionFixtureURI)
			stream.quiet()
		}
		if scenario == "revoke-during-post" {
			revoke()
			await(getEnded, "revoked upstream GET")
		}
	}
	releasePost()
	if scenario == "unsubscribe" {
		await(flushEntered, "downstream subscribe flush")
		id := incomingIdentity{bearer: grant.Secret, account: owner.ID, grant: grant.ID, path: "/mcp", host: strings.TrimPrefix(bridge.URL, "http://")}
		entry := h.catalogSessions.lookup(statefulCatalogKey{session, id.binding()})
		if entry == nil {
			t.Fatal("missing authorized SDK session")
		}
		entry.resources.mu.Lock()
		hasEarly := entry.resources.current != nil && entry.resources.current.pending != nil
		entry.resources.mu.Unlock()
		if hasEarly {
			t.Fatal("queued upstream update before the correlated POST acknowledgement")
		}
		emit(resourceSubscriptionFixtureURI)
		waitStatefulCatalog(t, func() bool {
			entry.resources.mu.Lock()
			defer entry.resources.mu.Unlock()
			return entry.resources.current != nil && entry.resources.current.pending != nil
		})
		stream.quiet()
		releaseFlush()
	}
	post := <-ready
	success := scenario == "unsubscribe" || scenario == "delete" || scenario == "revoke" || scenario == "outgoing-get-loss"
	if post.err != nil || post.status != http.StatusOK || strings.Contains(post.body, `"id":"attach","result":{}`) != success ||
		strings.Contains(post.body, `"error":`) == success {
		t.Fatalf("unexpected subscribe response for %s: %+v", scenario, post)
	}
	if !skipped && !<-subscribeFinished {
		t.Fatal("already dispatched subscribe was canceled")
	}

	switch scenario {
	case "unsubscribe":
		frame := stream.data()
		params := exactFeatureObject(frame.Params)
		if frame.Method != resourceUpdatedMethod || len(frame.ID) != 0 || len(params) != 1 || params.string("uri") != alias {
			t.Fatalf("wrong addressed notification: %+v", frame)
		}
		emit(resourceSubscriptionFixtureURI + "/child")
		stream.quiet()
		message := fmt.Sprintf(`{"jsonrpc":"2.0","id":42,"method":"resources/unsubscribe","params":{"uri":%q}}`, alias)
		res, raw := statefulCatalogTestPost(t, endpoint, grant.Secret, session, message)
		if res.StatusCode != http.StatusOK || !strings.Contains(raw, `"id":42,"result":{}`) {
			t.Fatal("invalid unsubscribe", raw)
		}
	case "delete":
		statefulCatalogTestStatus(t, http.MethodDelete, endpoint, grant.Secret, session, nil, http.StatusNoContent)
		statefulCatalogTestEOF(stream)
	case "revoke":
		revoke()
		statefulCatalogTestEOF(stream)
	case "outgoing-get-loss":
		disconnect()
		await(getEnded, "outgoing GET EOF")
	}
	waitStatefulResourceLease(t, h)
	switch scenario {
	case "unsubscribe", "delete":
		await(getEnded, "outgoing GET cleanup")
		if unsubscribed.Load() != 1 || deleted.Load() != 1 {
			t.Fatalf("remote cleanup unsubscribe=%d DELETE=%d", unsubscribed.Load(), deleted.Load())
		}
	case "revoke", "revoke-during-post":
		if unsubscribed.Load() != 0 || deleted.Load() != 0 {
			t.Fatal("a remote cleanup request escaped after revocation")
		}
	case "outgoing-get-loss":
		if unsubscribed.Load() != 0 || deleted.Load() != 1 {
			t.Fatalf("cleanup after GET loss unsubscribe=%d DELETE=%d", unsubscribed.Load(), deleted.Load())
		}
		stream.quiet()
	case "missing":
		if subscribed.Load() != 0 || secondPages.Load() == 0 {
			t.Fatal("URI passed an empty complete catalog")
		}
	}
	if discovers.Load() == 0 || initializations.Load() == 0 || getSession.Load() == nil {
		t.Fatal("the stateful fallback did not run")
	}
}
