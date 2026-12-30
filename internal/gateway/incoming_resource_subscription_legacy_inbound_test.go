package gateway

import (
	"context"
	"encoding/json"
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

func TestStatefulResourceMethodsLegacyUpstreamWire(t *testing.T) {
	for _, driver := range []string{"sqlite", "postgres"} {
		t.Run(driver, func(t *testing.T) {
			for _, version := range []string{"2024-11-05", "2025-11-25"} {
				for _, scenario := range []string{
					"unsubscribe", "delete", "get-loss", "revoke", "revoke-during-post",
					"revoke-during-cleanup", "unlisted", "auto",
				} {
					t.Run(version+"/"+scenario, func(t *testing.T) {
						testResourceMethodsLegacyUpstream(t, driver, "", version, scenario)
					})
				}
			}
		})
	}
}

func TestLegacyResourceMethodsLegacyUpstreamWire(t *testing.T) {
	for _, driver := range []string{"sqlite", "postgres"} {
		t.Run(driver, func(t *testing.T) {
			for _, in := range []string{incomingLegacyCompletionVersion, incomingStatefulCompletionVersion} {
				for _, out := range []string{legacyResourcePushVersion, legacyResourcePushVersion2025} {
					for _, scenario := range []string{
						"unsubscribe", "delete", "get-loss", "revoke", "revoke-during-post",
						"revoke-during-cleanup", "close-during-post", "nonempty-202", "unlisted", "auto",
					} {
						t.Run(in+"/"+out+"/"+scenario, func(t *testing.T) {
							testResourceMethodsLegacyUpstream(t, driver, in, out, scenario)
						})
					}
				}
			}
		})
	}
}

func testResourceMethodsLegacyUpstream(t *testing.T, driver, incomingVersion, version, scenario string) {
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
	const getPath = "/ресурсы"
	const getQuery = "scope=a%2Fb"
	const postPath = "/вызов"
	const postQuery = "sessionid=one%2Ftwo"
	var gets, posts, subscribes, unsubscribes, listed, lastID, autoPosts atomic.Int32
	getEnded, disconnect := make(chan struct{}), make(chan struct{})
	loseGET := sync.OnceFunc(func() { close(disconnect) })
	allowSubscribe := make(chan struct{})
	releaseSubscribe := sync.OnceFunc(func() { close(allowSubscribe) })
	subscribeID, unsubscribeID := make(chan string, 1), make(chan string, 1)
	subscribe202 := make(chan struct{})
	frames := make(chan string)
	send := func(ctx context.Context, data string) {
		select {
		case frames <- data:
		case <-ctx.Done():
		case <-getEnded:
		}
	}
	reply := func(id, result string) string {
		return fmt.Sprintf(`{"jsonrpc":"2.0","id":%s,"result":%s}`, id, result)
	}
	emit := func(uri string) {
		send(ctx, fmt.Sprintf(`{"jsonrpc":"2.0","method":%q,"params":{"uri":%q,"_meta":{"io.modelcontextprotocol/subscriptionId":"foreign"}}}`,
			resourceUpdatedMethod, uri))
	}
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer sample-outgoing" || r.Header.Get("Mcp-Session-Id") != "" || r.Header.Get("Last-Event-Id") != "" {
			t.Error("upstream authorization, session or recovery header changed")
			http.Error(w, "bad fixture headers", http.StatusBadRequest)
			return
		}
		if r.Method == http.MethodGet && r.URL.Path == getPath && r.URL.RawQuery == getQuery {
			if gets.Add(1) != 1 || scenario == "auto" || r.Header.Get("Accept") != "text/event-stream" ||
				len(r.Header.Values("Mcp-Protocol-Version")) != 0 {
				t.Error("unexpected initial or repeated legacy GET")
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			defer close(getEnded)
			w.Header().Set("Content-Type", "text/event-stream")
			fmt.Fprintf(w, "event: endpoint\ndata: /%%D0%%B2%%D1%%8B%%D0%%B7%%D0%%BE%%D0%%B2?%s\n\n", postQuery)
			w.(http.Flusher).Flush()
			for {
				select {
				case raw := <-frames:
					_, _ = fmt.Fprintf(w, "event: message\ndata: %s\n\n", raw)
					w.(http.Flusher).Flush()
				case <-r.Context().Done():
					return
				case <-disconnect:
					return
				}
			}
		}
		if r.Method != http.MethodPost {
			t.Error("unexpected upstream method", r.Method)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		raw, _ := io.ReadAll(r.Body)
		call := exactFeatureObject(raw)
		method, id := call.string("method"), string(call["id"])
		params := exactFeatureObject(call["params"])
		if scenario == "auto" {
			if r.URL.Path != getPath || r.URL.RawQuery != getQuery ||
				(method != "server/discover" && method != "initialize") {
				t.Error("auto sent a request outside Streamable HTTP negotiation")
			}
			autoPosts.Add(1)
			http.Error(w, "fixture only supports legacy HTTP+SSE", http.StatusMethodNotAllowed)
			return
		}
		if r.URL.Path != postPath || r.URL.EscapedPath() != "/%D0%B2%D1%8B%D0%B7%D0%BE%D0%B2" ||
			r.URL.RawQuery != postQuery || r.Header.Get("Content-Type") != "application/json" {
			t.Error("outgoing POST lost the advertised endpoint or headers")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		post := posts.Add(1)
		wantVersionHeader := version == "2025-11-25" && method != "initialize"
		gotVersion := r.Header.Values("Mcp-Protocol-Version")
		if wantVersionHeader && (len(gotVersion) != 1 || gotVersion[0] != version) || !wantVersionHeader && len(gotVersion) != 0 {
			t.Errorf("%s unexpected version header %q", method, gotVersion)
		}
		if method != "notifications/initialized" {
			var number int32
			// A call canceled before dispatch can reserve an ID without
			// appearing on the wire. Sent IDs must still increase.
			if json.Unmarshal(call["id"], &number) != nil || number <= lastID.Swap(number) {
				t.Error("invalid, repeated or out-of-order outbound RPC ID")
			}
		}
		switch method {
		case "initialize":
			if post != 1 || params.string("protocolVersion") != "2024-11-05" {
				t.Error("unexpected initial version offer")
			}
			send(r.Context(), reply(id, fmt.Sprintf(`{"protocolVersion":%q,"capabilities":{"resources":{"subscribe":true}},"serverInfo":{"name":"fixture","version":"1"}}`, version)))
		case "notifications/initialized":
			if post != 2 || id != "" {
				t.Error("wrong initialized notification")
			}
		case "resources/list":
			page := `{"resources":[],"nextCursor":"page%2F2"}`
			if params["cursor"] != nil {
				if params.string("cursor") != "page%2F2" {
					t.Error("wrong cursor")
				}
				listed.Add(1)
				page = `{"resources":[]}`
				if scenario != "unlisted" {
					page = fmt.Sprintf(`{"resources":[{"name":"entry","uri":%q}]}`, resourceSubscriptionFixtureURI)
				}
			}
			send(r.Context(), reply(id, page))
		case "resources/subscribe":
			if subscribes.Add(1) != 1 || params.string("uri") != resourceSubscriptionFixtureURI || listed.Load() == 0 {
				t.Error("incorrect subscription URI, catalog or count")
			}
			subscribeID <- id
			select {
			case <-allowSubscribe:
				w.WriteHeader(http.StatusAccepted)
				if scenario == "nonempty-202" {
					_, _ = io.WriteString(w, "unexpected")
				}
				close(subscribe202)
			case <-r.Context().Done():
				t.Error("already dispatched subscribe was canceled")
			}
			return
		case "resources/unsubscribe":
			if unsubscribes.Add(1) != 1 || params.string("uri") != resourceSubscriptionFixtureURI {
				t.Error("incorrect cleanup URI or repeated unsubscribe")
			}
			if scenario == "unsubscribe" || scenario == "revoke-during-cleanup" {
				unsubscribeID <- id
			} else {
				send(r.Context(), reply(id, "{}"))
			}
		default:
			t.Error("unexpected RPC", method)
			http.Error(w, "unexpected method", http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	t.Cleanup(up.Close)
	t.Cleanup(releaseSubscribe)
	t.Cleanup(loseGET)
	transport := "sse"
	if scenario == "auto" {
		transport = "auto"
	}
	u := featureTestUpstream(t, db, owner.ID, transport, up.URL+getPath+"?"+getQuery)
	policy := core.Policy{Upstreams: map[string]core.Selection{u.ID: {ResourcesAndPrompts: true}}}
	readEntered, readRelease := make(chan struct{}), make(chan struct{})
	releaseRead := sync.OnceFunc(func() { close(readRelease) })
	defer releaseRead()
	var ordinaryAlias string
	// Keep unrelated implicit resource/prompt polling out of the wire trace.
	for n := range 2 {
		address := up.URL + "/unused"
		ordinary := n == 0 && incomingVersion != "" && scenario == "revoke"
		if ordinary {
			source := mcp.NewServer(implementation, nil)
			source.AddResource(&mcp.Resource{Name: "ordinary", URI: resourceSubscriptionFixtureURI},
				func(ctx context.Context, req *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
					close(readEntered)
					select {
					case <-readRelease:
						return &mcp.ReadResourceResult{Contents: []*mcp.ResourceContents{
							{URI: req.Params.URI, Text: "ordinary call completed"},
						}}, nil
					case <-ctx.Done():
						return nil, ctx.Err()
					}
				})
			server := httptest.NewServer(mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return source },
				&mcp.StreamableHTTPOptions{Stateless: true, StreamKeepAlive: -1}))
			t.Cleanup(server.Close)
			address = server.URL
		}
		extra, err := db.SaveUpstream(t.Context(), owner.ID, core.Upstream{
			Name: fmt.Sprintf("extra %d", n), URL: address, Transport: "streamable",
		})
		if err != nil {
			t.Fatal(err)
		}
		policy.Upstreams[extra.ID] = core.Selection{ResourcesAndPrompts: true}
		if ordinary {
			ordinaryAlias = incomingResourceScheme(extra.ID) + resourceSubscriptionFixtureURI
		}
	}
	grant := incomingGrant(t, db, owner.ID, "token", false, policy)
	handler, shutdown := NewManagedMCPHandler(CoreBackend{DB: db}, "")
	h := handler.(*incomingHandler)
	h.catalogs.interval = 25 * time.Millisecond
	h.promptCatalogs.recheck = 20 * time.Millisecond
	h.resourceSubscriptions.interval = 100 * time.Millisecond
	h.resourceSubscriptions.spacing = time.Millisecond
	flushEntered, flushReleased := make(chan struct{}), make(chan struct{})
	incomingGETLost := make(chan struct{})
	releaseFlush := sync.OnceFunc(func() { close(flushReleased) })
	defer releaseFlush()
	bridge := catalogTestServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if incomingVersion == "" && scenario == "unsubscribe" && r.Method == http.MethodPost {
			w = &statefulResourceTestWriter{ResponseWriter: w, gateBeforeFlush: func() error {
				close(flushEntered)
				select {
				case <-flushReleased:
					return nil
				case <-r.Context().Done():
					return r.Context().Err()
				}
			}}
		}
		if incomingVersion != "" && r.Method == http.MethodGet {
			context.AfterFunc(r.Context(), func() { close(incomingGETLost) })
			if scenario == "unsubscribe" {
				w = &legacyResourceGateWriter{ResponseWriter: w, t: t, request: r.Context(),
					entered: flushEntered, release: flushReleased}
			}
		}
		handler.ServeHTTP(w, r)
	}))
	t.Cleanup(bridge.Close)
	cleanupStatefulCatalogTestHandler(t, shutdown)
	endpoint := bridge.URL + "/mcp"
	alias := incomingResourceScheme(u.ID) + resourceSubscriptionFixtureURI
	await := func(ch <-chan struct{}, what string) {
		t.Helper()
		select {
		case <-ch:
		case <-ctx.Done():
			t.Fatalf("waiting for %s", what)
		}
	}
	awaitID := func(ch <-chan string) string {
		t.Helper()
		select {
		case id := <-ch:
			return id
		case <-ctx.Done():
			t.Fatal("missing upstream RPC")
			return ""
		}
	}
	revoke := func() {
		t.Helper()
		if err := db.DeleteGrant(t.Context(), owner.ID, grant.ID); err != nil {
			t.Fatal(err)
		}
	}
	keepGET := func() {
		t.Helper()
		select {
		case <-getEnded:
			t.Fatal("shared GET closed while an already dispatched RPC still needed its answer")
		case <-time.After(65 * time.Millisecond):
		}
	}

	if incomingVersion != "" {
		resourceStates := make(chan *legacyResourceState, 1)
		if scenario == "unsubscribe" {
			id := incomingIdentity{bearer: grant.Secret, account: owner.ID, grant: grant.ID, path: "/mcp", host: strings.TrimPrefix(bridge.URL, "http://")}
			h.legacy[id.binding()] = &incomingLegacy{handler: mcp.NewSSEHandler(func(r *http.Request) *mcp.Server {
				observation := r.Context().Value(legacyCatalogKey{}).(*legacyCatalogObservation)
				resourceStates <- &observation.resources
				return h.server(r.Context().Value(incomingIdentityKey{}).(incomingIdentity), nil, nil, legacyCompletion, nil, observation)
			}, nil)}
		}
		stream := openLegacyCatalogStream(t, endpoint, grant.Secret)
		stream.initializeCapabilities(incomingVersion, incomingVersion, true, false)
		stream.post(initializedCatalogSession)
		msg := func(id, method, uri string) string {
			return fmt.Sprintf(`{"jsonrpc":"2.0","id":%s,"method":%q,"params":{"uri":%q}}`, id, method, uri)
		}
		if scenario == "revoke" {
			stream.post(msg("7", "resources/read", ordinaryAlias))
			await(readEntered, "ordinary upstream read")
		}
		stream.post(msg("-0", statefulResourceSubscribe, alias))
		if scenario != "auto" && scenario != "unlisted" {
			id := awaitID(subscribeID)
			switch scenario {
			case "unsubscribe":
				send(ctx, reply(fmt.Sprintf("%q", id), "{}"))
				emit(resourceSubscriptionFixtureURI)
				stream.rpc("7", "ping")
				stream.quiet()
				send(ctx, reply(id, "{}"))
				releaseSubscribe()
				await(flushEntered, "incoming subscribe flush")
				resources := <-resourceStates
				emit(resourceSubscriptionFixtureURI)
				waitStatefulCatalog(t, func() bool {
					resources.mu.Lock()
					defer resources.mu.Unlock()
					lease := resources.current
					return lease != nil && lease.sub != nil && len(lease.sub.push.pending) != 0
				})
				releaseFlush()
			case "revoke-during-post", "close-during-post":
				if scenario == "revoke-during-post" {
					revoke()
				} else {
					stream.cancel()
					await(incomingGETLost, "incoming GET cancellation")
				}
				keepGET()
				releaseSubscribe()
				await(subscribe202, "upstream HTTP 202 after incoming stop")
				keepGET()
				send(ctx, reply(id, "{}"))
			default:
				send(ctx, reply(id, "{}"))
				releaseSubscribe()
			}
			await(subscribe202, "upstream subscribe HTTP 202")
		}
		success := scenario != "revoke-during-post" && scenario != "nonempty-202" && scenario != "unlisted" && scenario != "auto"
		if scenario != "close-during-post" {
			frame := stream.data()
			if string(frame.ID) != "0" || (string(frame.Result) == "{}") != success || (len(frame.Error) == 0) != success {
				t.Fatalf("incorrect subscribe response on the common GET: %+v", frame)
			}
		}
		switch scenario {
		case "unsubscribe", "revoke-during-cleanup":
			if scenario == "unsubscribe" {
				frame := stream.data()
				params := exactFeatureObject(frame.Params)
				if frame.Method != resourceUpdatedMethod || len(frame.ID) != 0 || len(params) != 1 || params.string("uri") != alias {
					t.Fatalf("wrong addressed notification: %+v", frame)
				}
				emit(resourceSubscriptionFixtureURI + "/child")
				stream.quiet()
			}
			stream.post(msg(`"42"`, statefulResourceUnsubscribe, alias))
			frame := stream.data()
			if string(frame.ID) != `"42"` || string(frame.Result) != "{}" || frame.Error != nil {
				t.Fatalf("incorrect unsubscribe response: %+v", frame)
			}
			id := awaitID(unsubscribeID)
			if scenario == "revoke-during-cleanup" {
				revoke()
			} else {
				send(ctx, reply(fmt.Sprintf("%q", id), "{}"))
			}
			keepGET()
			send(ctx, reply(id, "{}"))
		case "delete":
			stream.cancel()
			await(incomingGETLost, "closed incoming GET")
		case "get-loss":
			loseGET()
		case "revoke":
			revoke()
			await(getEnded, "revoked outgoing GET")
			res, _ := incomingHTTP(t, stream.endpoint, grant.Secret, "", "", `{"jsonrpc":"2.0","id":8,"method":"ping"}`, nil)
			if res.StatusCode != http.StatusUnauthorized {
				t.Fatalf("new POST admitted after revoke: HTTP %d", res.StatusCode)
			}
			releaseRead()
			frame := stream.data()
			if string(frame.ID) != "7" || !strings.Contains(string(frame.Result), "ordinary call completed") {
				t.Fatalf("forwarded ordinary RPC did not complete: %+v", frame)
			}
		}
		waitStatefulResourceLease(t, h)
		wantCleanup := int32(0)
		switch scenario {
		case "unsubscribe", "delete", "revoke-during-cleanup", "close-during-post":
			wantCleanup = 1
		}
		if unsubscribes.Load() != wantCleanup {
			t.Fatalf("upstream unsubscribe count %d, want %d", unsubscribes.Load(), wantCleanup)
		}
		if scenario == "auto" {
			if gets.Load() != 0 || posts.Load() != 0 || autoPosts.Load() == 0 {
				t.Fatal("auto unexpectedly opened or used the legacy transport")
			}
		} else {
			await(getEnded, "outgoing GET close")
			if gets.Load() != 1 || listed.Load() == 0 {
				t.Fatal("legacy transport skipped or repeated a step of exact URI admission")
			}
		}
		if scenario == "get-loss" || scenario == "nonempty-202" || scenario == "unlisted" || scenario == "auto" {
			stream.rpc("9", "ping")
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
	if scenario != "auto" && scenario != "unlisted" {
		id := awaitID(subscribeID)
		switch scenario {
		case "unsubscribe":
			send(ctx, reply(fmt.Sprintf("%q", id), "{}"))
			emit(resourceSubscriptionFixtureURI)
			ping, raw := statefulCatalogTestPost(t, endpoint, grant.Secret, session, `{"jsonrpc":"2.0","id":7,"method":"ping"}`)
			if ping.StatusCode != http.StatusOK || !strings.Contains(raw, `"id":7,"result":{}`) {
				t.Fatal("concurrent ordinary POST lost its correlated response", raw)
			}
			stream.quiet()
			identity := incomingIdentity{bearer: grant.Secret, account: owner.ID, grant: grant.ID, path: "/mcp", host: strings.TrimPrefix(bridge.URL, "http://")}
			entry := h.catalogSessions.lookup(statefulCatalogKey{session, identity.binding()})
			if entry == nil {
				t.Fatal("missing incoming authorized session")
			}
			entry.resources.mu.Lock()
			pending := entry.resources.current != nil && entry.resources.current.pending != nil
			entry.resources.mu.Unlock()
			if pending {
				t.Fatal("queued an update before the matching upstream response")
			}
			// A matching result and event may arrive before HTTP accepts POST.
			send(ctx, reply(id, "{}"))
			emit(resourceSubscriptionFixtureURI)
			stream.quiet()
			releaseSubscribe()
			await(flushEntered, "downstream subscribe flush")
			stream.quiet()
			releaseFlush()
		case "revoke-during-post":
			revoke()
			keepGET()
			releaseSubscribe()
			await(subscribe202, "upstream HTTP 202 after revocation")
			keepGET()
			send(ctx, reply(id, "{}"))
		default:
			send(ctx, reply(id, "{}"))
			releaseSubscribe()
		}
		await(subscribe202, "upstream subscribe HTTP 202")
	}
	post := <-ready
	success := scenario != "revoke-during-post" && scenario != "unlisted" && scenario != "auto"
	if post.err != nil || post.status != http.StatusOK || strings.Contains(post.body, `"id":"attach","result":{}`) != success ||
		strings.Contains(post.body, `"error":`) == success {
		t.Fatalf("unexpected subscribe response for %s: %+v", scenario, post)
	}
	switch scenario {
	case "unsubscribe", "revoke-during-cleanup":
		if scenario == "unsubscribe" {
			frame := stream.data()
			params := exactFeatureObject(frame.Params)
			if frame.Method != resourceUpdatedMethod || len(frame.ID) != 0 || len(params) != 1 || params.string("uri") != alias {
				t.Fatalf("wrong addressed notification: %+v", frame)
			}
			emit(resourceSubscriptionFixtureURI + "/child")
			stream.quiet()
		}
		message := fmt.Sprintf(`{"jsonrpc":"2.0","id":42,"method":"resources/unsubscribe","params":{"uri":%q}}`, alias)
		res, raw := statefulCatalogTestPost(t, endpoint, grant.Secret, session, message)
		if res.StatusCode != http.StatusOK || !strings.Contains(raw, `"id":42,"result":{}`) {
			t.Fatal("invalid unsubscribe", raw)
		}
		id := awaitID(unsubscribeID)
		if scenario == "revoke-during-cleanup" {
			revoke()
		} else {
			send(ctx, reply(fmt.Sprintf("%q", id), "{}"))
		}
		keepGET()
		send(ctx, reply(id, "{}"))
		await(getEnded, "GET close after matching cleanup reply")
	case "delete":
		statefulCatalogTestStatus(t, http.MethodDelete, endpoint, grant.Secret, session, nil, http.StatusNoContent)
		await(getEnded, "GET close after authorized DELETE")
		statefulCatalogTestEOF(stream)
	case "get-loss":
		loseGET()
		await(getEnded, "upstream GET loss")
	case "revoke", "revoke-during-post":
		if scenario == "revoke" {
			revoke()
		}
		await(getEnded, "revoked upstream GET")
		statefulCatalogTestEOF(stream)
	}
	waitStatefulResourceLease(t, h)
	wantCleanup := int32(0)
	if scenario == "unsubscribe" || scenario == "delete" || scenario == "revoke-during-cleanup" {
		wantCleanup = 1
	}
	if unsubscribes.Load() != wantCleanup {
		t.Fatalf("upstream unsubscribe count %d, want %d", unsubscribes.Load(), wantCleanup)
	}
	if scenario == "auto" {
		if gets.Load() != 0 || posts.Load() != 0 || autoPosts.Load() == 0 {
			t.Fatal("auto unexpectedly opened or used the legacy transport")
		}
	} else if gets.Load() != 1 || listed.Load() == 0 || (subscribes.Load() != 0) == (scenario == "unlisted") {
		t.Fatal("legacy transport skipped or repeated a step of exact URI admission")
	}
	if scenario == "get-loss" || scenario == "unlisted" || scenario == "auto" {
		stream.quiet()
	}
}
