package gateway

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"mcp-bridge/internal/core"
)

func TestIncomingLegacyResourceSubscriptionWire(t *testing.T) {
	for _, driver := range []string{"sqlite", "postgres"} {
		t.Run(driver, func(t *testing.T) {
			for _, scenario := range []string{
				"early-update", "reject-post", "wrong-id", "unsupported-version", "no-capability", "unlisted",
				"cross-origin", "redirect", "revoke-before-headers", "revoke-before-endpoint", "revoke-before-202",
				"revoke-before-result", "generation-during-list", "loss-before-ack", "loss-after-ack",
			} {
				for _, version := range []string{"2024-11-05", "2025-11-25"} {
					t.Run(version+"/"+scenario, func(t *testing.T) {
						testLegacyResourceSubscription(t, driver, version, scenario)
					})
				}
			}
		})
	}
}

func TestLegacyResourceStopKeepsPendingForWatcher(t *testing.T) {
	stream, cancel := context.WithCancel(t.Context())
	defer cancel()
	sub := &resourceSubscription{uri: resourceSubscriptionFixtureURI}
	sub.push = sub.newPush()
	p := &legacyResourcePush{sub: sub, stream: stream, cancel: cancel, updates: true}

	sub.push.invalidate()
	// The watcher has observed a nonempty queue and is about to take the item.
	if len(sub.push.pending) != 1 {
		t.Fatal("missing invalidation")
	}
	stopped := make(chan struct{})
	go func() {
		p.stop()
		close(stopped)
	}()
	<-stopped
	select {
	case <-sub.push.pending:
	case <-time.After(time.Second):
		t.Fatal("stopping the reader removed the watcher's invalidation")
	}
	if !sub.push.ended() || stream.Err() == nil {
		t.Fatal("the stopped reader still allows delivery")
	}
}

func TestLegacyResourceStopsBeforeDispatch(t *testing.T) {
	for _, detect := range []string{"monitor", "connected-guard", "client-cancel", "cleanup-revoke"} {
		t.Run(detect, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			var posts atomic.Int32
			up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				posts.Add(1)
				w.WriteHeader(http.StatusAccepted)
			}))
			defer up.Close()
			u := Upstream{ID: "source", URL: up.URL, Transport: "sse", ResourcesAndPrompts: true}
			backend := &catalogFixture{}
			backend.list.Store(&Access{AccountID: "owner", GrantID: "grant", Upstreams: []Upstream{u}})
			h := &incomingHandler{backend: backend}
			sub := &resourceSubscription{
				h: h, source: h.newPromptSnapshotSource(), ctx: ctx, upstream: u,
				id: incomingIdentity{account: "owner", grant: "grant"}, uri: resourceSubscriptionFixtureURI,
			}
			sub.key = sub.source.generation("owner", u, NetworkPolicy{}, pollResources)
			sub.push = sub.newPush()
			stream, cancelStream := context.WithCancel(ctx)
			defer cancelStream()
			started, release := make(chan struct{}), make(chan struct{})
			ready := sync.OnceFunc(func() { close(release) })
			defer ready()
			client := &http.Client{Transport: &http.Transport{
				DisableKeepAlives: true,
				DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
					conn, err := (&net.Dialer{}).DialContext(ctx, network, address)
					if err != nil {
						return nil, err
					}
					close(started)
					<-release
					return conn, nil
				},
			}}
			p := &legacyResourcePush{sub: sub, stream: stream, cancel: cancelStream, client: client, endpoint: up.URL, header: make(http.Header)}
			method := "resources/subscribe"
			if detect == "cleanup-revoke" {
				sub.options.allowed = func() bool { return false }
				p.closing = true
				p.cleanup = client
				method = "resources/unsubscribe"
			}
			admission, cancelAdmission := context.WithCancel(ctx)
			defer cancelAdmission()
			finished := make(chan error, 1)
			go func() {
				_, err := p.rpc(admission, method, map[string]string{"uri": sub.uri})
				finished <- err
			}()
			select {
			case <-started:
			case <-ctx.Done():
				t.Fatal("POST did not reach TCP dial")
			}
			if detect == "client-cancel" {
				cancelAdmission()
			} else {
				backend.deny.Store(true)
			}
			if detect == "monitor" {
				p.stop()
				if stream.Err() == nil {
					t.Fatal("the unforwarded RPC kept the shared GET open")
				}
			}
			ready()
			select {
			case err := <-finished:
				if err == nil || posts.Load() != 0 {
					t.Fatal("POST was sent after revocation during connection setup")
				}
			case <-ctx.Done():
				t.Fatal("revocation did not stop pending POST")
			}
		})
	}
}

func TestLegacyInboundResourceRechecksAfterTLS(t *testing.T) {
	for _, stopped := range []string{"none", "open-admission", "local-get", "local-post", "outgoing-get", "own-cleanup"} {
		t.Run(stopped, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			lease, stopLease := context.WithCancel(ctx)
			defer stopLease()
			stream, stopStream := context.WithCancel(ctx)
			defer stopStream()
			admission, stopAdmission := context.WithCancel(ctx)
			defer stopAdmission()
			var requests atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				requests.Add(1)
				w.WriteHeader(http.StatusAccepted)
			}))
			defer server.Close()
			transport := server.Client().Transport.(*http.Transport).Clone()
			transport.DisableKeepAlives = true
			defer transport.CloseIdleConnections()
			client := &http.Client{Transport: transport}
			checkStarted, release := make(chan struct{}), make(chan struct{})
			releaseCheck := sync.OnceFunc(func() { close(release) })
			defer releaseCheck()
			u := Upstream{ID: "source", URL: server.URL, Transport: "sse", ResourcesAndPrompts: true}
			backend := &statefulSubscribeAccessFixture{checkStarted: checkStarted, releaseCheck: release}
			backend.list.Store(&Access{AccountID: "owner", GrantID: "grant", Upstreams: []Upstream{u}})
			h := &incomingHandler{backend: backend}
			sub := &resourceSubscription{h: h, source: h.newPromptSnapshotSource(), ctx: lease, upstream: u,
				id: incomingIdentity{account: "owner", grant: "grant"}, options: resourceSubscriptionOptions{
					legacyInbound: true, allowed: func() bool { return lease.Err() == nil },
				}}
			sub.key = sub.source.generation("owner", u, NetworkPolicy{}, pollResources)
			sub.push = sub.newPush()
			push := &legacyResourcePush{sub: sub, stream: stream, cancel: stopStream}
			method := http.MethodGet
			var pending *legacyResourceCall
			if stopped != "local-get" && stopped != "open-admission" {
				method = http.MethodPost
				pending = &legacyResourceCall{method: "resources/subscribe", admission: admission, cancel: cancel}
				if stopped == "own-cleanup" {
					push.closing = true
					pending.cleanup = true
					pending.method = "resources/unsubscribe"
				}
				push.inFlight = pending
			}
			req, err := http.NewRequestWithContext(push.dispatchContext(ctx, admission, cancel, pending), method, server.URL, nil)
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
				t.Fatalf("outgoing request did not reach the access check after TLS: %v", ctx.Err())
			}
			switch stopped {
			case "open-admission":
				stopAdmission()
			case "local-get", "local-post", "own-cleanup":
				stopLease()
			case "outgoing-get":
				// Stop the outgoing GET without canceling the separate
				// transport context of this not-yet-dispatched POST.
				stopStream()
			}
			releaseCheck()
			err = <-finished
			want := int32(0)
			if stopped == "none" || stopped == "own-cleanup" {
				want = 1
			}
			if (err == nil) != (want == 1) || requests.Load() != want {
				t.Fatalf("dispatch after TLS: error=%v, requests=%d, want=%d", err, requests.Load(), want)
			}
		})
	}
}

func TestLegacyResourceCleanupAfterUnsentMembership(t *testing.T) {
	t.Run("streamable-inbound", func(t *testing.T) { testLegacyResourceCleanupAfterUnsentMembership(t, false) })
	t.Run("legacy-inbound", func(t *testing.T) { testLegacyResourceCleanupAfterUnsentMembership(t, true) })
}

func testLegacyResourceCleanupAfterUnsentMembership(t *testing.T, legacyInbound bool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	frames := make(chan string)
	getEnded := make(chan struct{})
	unsubscribeID := make(chan string, 1)
	var requests atomic.Int32
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/" {
			defer close(getEnded)
			w.Header().Set("Content-Type", "text/event-stream")
			fmt.Fprint(w, "event: endpoint\ndata: /post?session=one\n\n")
			w.(http.Flusher).Flush()
			for {
				select {
				case frame := <-frames:
					fmt.Fprintf(w, "event: message\ndata: %s\n\n", frame)
					w.(http.Flusher).Flush()
				case <-r.Context().Done():
					return
				}
			}
		}
		raw, _ := io.ReadAll(r.Body)
		call := exactFeatureObject(raw)
		id := string(call["id"])
		n := requests.Add(1)
		if r.Method != http.MethodPost || r.URL.RequestURI() != "/post?session=one" ||
			exactFeatureObject(call["params"]).string("uri") != resourceSubscriptionFixtureURI {
			t.Error("unexpected request reached the legacy upstream")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		switch call.string("method") {
		case "resources/subscribe":
			if n != 1 || id != "1" {
				t.Error("unexpected subscribe sequence")
			}
			select {
			case frames <- fmt.Sprintf(`{"jsonrpc":"2.0","id":%s,"result":{}}`, id):
			case <-r.Context().Done():
			}
		case "resources/unsubscribe":
			if n != 2 || id != "3" {
				t.Error("unexpected cleanup sequence")
			}
			unsubscribeID <- id
		default:
			t.Error("unexpected legacy RPC")
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	defer up.Close()
	u := Upstream{ID: "source", URL: up.URL, Transport: "sse", ResourcesAndPrompts: true}
	backend := &catalogFixture{}
	backend.list.Store(&Access{AccountID: "owner", GrantID: "grant", Upstreams: []Upstream{u}})
	h := &incomingHandler{backend: backend}
	var live atomic.Bool
	live.Store(true)
	sub := &resourceSubscription{
		h: h, source: h.newPromptSnapshotSource(), ctx: ctx, upstream: u,
		id: incomingIdentity{account: "owner", grant: "grant"}, uri: resourceSubscriptionFixtureURI,
		options: resourceSubscriptionOptions{statefulInbound: !legacyInbound, legacyInbound: legacyInbound, allowed: live.Load},
	}
	sub.key = sub.source.generation("owner", u, NetworkPolicy{}, pollResources)
	sub.push = sub.newPush()
	stream, cancelStream := context.WithCancel(ctx)
	defer cancelStream()
	connected, release := make(chan struct{}), make(chan struct{})
	releaseDial := sync.OnceFunc(func() { close(release) })
	defer releaseDial()
	var holdDial atomic.Bool
	client := &http.Client{Transport: &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			conn, err := (&net.Dialer{}).DialContext(ctx, network, address)
			if err == nil && holdDial.Swap(false) {
				close(connected)
				<-release
			}
			return conn, err
		},
	}}
	monitorDone := make(chan struct{})
	close(monitorDone)
	p := &legacyResourcePush{
		sub: sub, stream: stream, cancel: cancelStream, client: client, cleanup: client,
		header: make(http.Header), monitorDone: monitorDone,
	}
	if err := p.open(ctx, up.URL); err != nil {
		t.Fatal(err)
	}
	params := map[string]string{"uri": sub.uri}
	if _, err := p.rpc(ctx, "resources/subscribe", params); err != nil {
		t.Fatal(err)
	}
	holdDial.Store(true)
	membership := make(chan error, 1)
	go func() {
		_, err := p.rpc(ctx, "resources/list", nil)
		membership <- err
	}()
	select {
	case <-connected:
	case <-ctx.Done():
		t.Fatal("membership did not connect")
	}
	live.Store(false)
	releaseDial()
	select {
	case err := <-membership:
		if err == nil || requests.Load() != 1 || stream.Err() != nil {
			t.Fatal("unforwarded membership closed the GET or reached upstream")
		}
	case <-ctx.Done():
		t.Fatal("membership did not stop")
	}
	closed := make(chan struct{})
	go func() {
		p.close(true)
		close(closed)
	}()
	select {
	case id := <-unsubscribeID:
		select {
		case frames <- fmt.Sprintf(`{"jsonrpc":"2.0","id":%s,"result":{}}`, id):
		case <-ctx.Done():
			t.Fatal("shared GET did not consume the cleanup reply")
		}
	case <-ctx.Done():
		t.Fatal("upstream did not receive cleanup")
	}
	select {
	case <-closed:
		if requests.Load() != 2 {
			t.Fatal("cleanup POST was repeated")
		}
	case <-ctx.Done():
		t.Fatal("shared GET remained open after cleanup")
	}
}

func testLegacyResourceSubscription(t *testing.T, driver, version, scenario string) {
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
	account, err := db.Register(t.Context(), "owner", "test-password-owner", "")
	if err != nil {
		t.Fatal(err)
	}
	owner := account.ID
	rules := core.Settings{Registration: "open", PrivateMode: "selected", AllowedCIDRs: []string{"127.0.0.1/32"}}
	if err := db.SetSettings(t.Context(), owner, rules); err != nil {
		t.Fatal(err)
	}

	const getPath = "/ресурсы"
	const postPath = "/вызов"
	const getQuery = "scope=a%2Fb"
	const postQuery = "sessionid=one%2Ftwo"
	frames := make(chan string)
	getStarted, getEnded := make(chan struct{}), make(chan struct{})
	getHeaders := make(chan struct{})
	announce, disconnect := make(chan struct{}), make(chan struct{})
	allowEndpoint := sync.OnceFunc(func() { close(announce) })
	loseGET := sync.OnceFunc(func() { close(disconnect) })
	result := make(chan string, 1)
	waitPost := make(chan struct{})
	allowPost := sync.OnceFunc(func() { close(waitPost) })
	postEnded := make(chan struct{})
	var posts, subscribes, unsubscribes, latestID atomic.Int32

	response := func(id, raw string) string {
		return fmt.Sprintf(`{"jsonrpc":"2.0","id":%s,"result":%s}`, id, raw)
	}
	update := func(uri string) string {
		return fmt.Sprintf(`{"jsonrpc":"2.0","method":%q,"params":{"uri":%q,"_meta":{"io.modelcontextprotocol/subscriptionId":"foreign"}}}`,
			resourceUpdatedMethod, uri)
	}
	send := func(ctx context.Context, data string) {
		select {
		case frames <- data:
		case <-ctx.Done():
		case <-getEnded:
		}
	}
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer sample-outgoing" || r.Header.Get("Last-Event-Id") != "" || r.Header.Get("Mcp-Session-Id") != "" {
			t.Error("unexpected authorization, session or SSE recovery header")
			http.Error(w, "bad headers", http.StatusBadRequest)
			return
		}
		if r.Method == http.MethodGet && r.URL.Path == getPath && r.URL.RawQuery == getQuery {
			if r.Header.Get("Accept") != "text/event-stream" || len(r.Header.Values("Mcp-Protocol-Version")) != 0 {
				t.Error("unexpected headers on initial SSE GET")
			}
			select {
			case <-getStarted:
				t.Error("unexpected second GET")
				return
			default:
				close(getStarted)
			}
			defer close(getEnded)
			if scenario == "revoke-before-headers" {
				<-r.Context().Done()
				return
			}
			if scenario == "redirect" {
				http.Redirect(w, r, "/should-not-follow", http.StatusTemporaryRedirect)
				return
			}
			w.Header().Set("Content-Type", "text/event-stream")
			w.(http.Flusher).Flush()
			close(getHeaders)
			select {
			case <-announce:
			case <-r.Context().Done():
				return
			}
			endpoint := "/%D0%B2%D1%8B%D0%B7%D0%BE%D0%B2?" + postQuery
			if scenario == "cross-origin" {
				endpoint = "http://127.0.0.1:1/" + postQuery
			}
			fmt.Fprintf(w, "\ufeffevent: endpoint\rdata: %s\r\r", endpoint)
			w.(http.Flusher).Flush()
			for {
				select {
				case raw := <-frames:
					if _, err := fmt.Fprintf(w, "event: message\r\ndata: %s\r\n\r\n", raw); err != nil {
						return
					}
					w.(http.Flusher).Flush()
				case <-r.Context().Done():
					return
				case <-disconnect:
					return
				}
			}
		}
		if r.Method != http.MethodPost || r.URL.Path != postPath || r.URL.RawQuery != postQuery ||
			r.URL.EscapedPath() != "/%D0%B2%D1%8B%D0%B7%D0%BE%D0%B2" {
			t.Error("unexpected request instead of the advertised POST endpoint", r.Method, r.URL)
			http.NotFound(w, r)
			return
		}
		post := posts.Add(1)
		raw, _ := io.ReadAll(r.Body)
		call := exactFeatureObject(raw)
		method, id := call.string("method"), string(call["id"])
		params := exactFeatureObject(call["params"])
		versions := r.Header.Values("Mcp-Protocol-Version")
		if version == "2025-11-25" && method != "initialize" {
			if len(versions) != 1 || versions[0] != version {
				t.Errorf("%s protocol header = %q, want %s", method, versions, version)
			}
		} else if len(versions) != 0 {
			t.Errorf("%s carried an unexpected protocol header: %q", method, versions)
		}
		if method != "notifications/initialized" {
			var numericID int32
			if json.Unmarshal(call["id"], &numericID) != nil || numericID != latestID.Add(1) {
				t.Error("unexpected or repeated upstream RPC ID")
			}
		}
		switch method {
		case "initialize":
			if post != 1 || params.string("protocolVersion") != "2024-11-05" {
				t.Error("expected one initialize with version 2024-11-05 before any other POST")
			}
			negotiated := version
			if scenario == "unsupported-version" {
				negotiated = "2025-03-26"
			}
			capabilities := `{"resources":{"subscribe":true}}`
			if scenario == "no-capability" {
				capabilities = `{"resources":{}}`
			}
			send(r.Context(), response(id, fmt.Sprintf(`{"protocolVersion":%q,"capabilities":%s,"serverInfo":{"name":"fixture","version":"1"}}`, negotiated, capabilities)))
		case "notifications/initialized":
			if post != 2 || id != "" {
				t.Error("expected exactly one initialized notification as the second POST")
			}
		case "resources/list":
			if scenario == "generation-during-list" {
				result <- id
				select {
				case <-waitPost:
				case <-r.Context().Done():
					t.Error("list POST was canceled")
					return
				}
				defer close(postEnded)
			}
			page := `{"resources":[],"nextCursor":""}`
			if params["cursor"] != nil {
				if params.string("cursor") != "" {
					t.Error("wrong list cursor")
				}
				page = fmt.Sprintf(`{"resources":[{"name":"entry","uri":%q}]}`, resourceSubscriptionFixtureURI)
				if scenario == "unlisted" {
					page = `{"resources":[]}`
				}
			}
			send(r.Context(), response(id, page))
		case "resources/subscribe":
			subscribes.Add(1)
			if params.string("uri") != resourceSubscriptionFixtureURI {
				t.Error("wrong subscribed URI")
			}
			result <- id
			defer close(postEnded)
			if scenario == "revoke-before-result" {
				w.WriteHeader(http.StatusAccepted)
				return
			}
			select {
			case <-waitPost:
			case <-r.Context().Done():
				t.Error("subscribe POST was canceled")
				return
			}
			if scenario == "reject-post" {
				http.Error(w, "fixture declined POST", http.StatusBadRequest)
				return
			}
		case "resources/unsubscribe":
			if params.string("uri") != resourceSubscriptionFixtureURI {
				t.Error("wrong unsubscribed URI")
			}
			unsubscribes.Add(1)
			send(r.Context(), response(id, "{}"))
		default:
			t.Error("unexpected upstream method", method)
			http.Error(w, "unexpected method", http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	t.Cleanup(up.Close)
	t.Cleanup(allowEndpoint)
	t.Cleanup(allowPost)
	t.Cleanup(loseGET)
	u := featureTestUpstream(t, db, owner, "sse", up.URL+getPath+"?"+getQuery)
	grant := incomingGrant(t, db, owner, "token", false, core.Policy{
		Upstreams: map[string]core.Selection{u.ID: {ResourcesAndPrompts: true}},
	})
	handler, shutdown := NewManagedMCPHandler(CoreBackend{DB: db}, "")
	h := handler.(*incomingHandler)
	h.catalogs.interval = 25 * time.Millisecond
	h.promptCatalogs.recheck = 20 * time.Millisecond
	h.resourceSubscriptions.interval = 40 * time.Millisecond
	h.resourceSubscriptions.spacing = time.Millisecond
	bridge := catalogTestServer(h)
	t.Cleanup(bridge.Close)
	cleanupStatefulCatalogTestHandler(t, shutdown)
	alias := incomingResourceScheme(u.ID) + resourceSubscriptionFixtureURI
	filter := fmt.Sprintf(`{"toolsListChanged":true,"resourceSubscriptions":[%q]}`, alias)
	ready := make(chan *http.Response, 1)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	go func() {
		res, _ := http.DefaultClient.Do(catalogTestRequest(ctx, bridge.URL+"/mcp", grant.Secret, `9007199254740991`, filter))
		ready <- res
	}()
	await := func(ch <-chan struct{}, label string) {
		t.Helper()
		select {
		case <-ch:
		case <-ctx.Done():
			t.Fatalf("waiting for %s", label)
		}
	}
	revoke := func() {
		t.Helper()
		if err := db.DeleteGrant(t.Context(), owner, grant.ID); err != nil {
			t.Fatal(err)
		}
	}
	await(getStarted, "GET")
	if scenario == "revoke-before-endpoint" || scenario == "revoke-before-headers" {
		if scenario == "revoke-before-endpoint" {
			await(getHeaders, "GET headers without endpoint")
		}
		revoke()
		await(getEnded, "revoked GET before ready")
	}
	allowEndpoint()
	initRefused := scenario == "unsupported-version" || scenario == "no-capability"
	noSubscribe := scenario == "cross-origin" || scenario == "redirect" || initRefused ||
		scenario == "unlisted" || scenario == "revoke-before-endpoint" || scenario == "revoke-before-headers" || scenario == "generation-during-list"
	if !noSubscribe || scenario == "generation-during-list" {
		var id string
		select {
		case id = <-result:
		case <-ctx.Done():
			t.Fatal("upstream did not receive expected RPC")
		}
		switch scenario {
		case "revoke-before-202", "revoke-before-result", "generation-during-list":
			if scenario == "revoke-before-result" {
				await(postEnded, "accepted subscribe")
			}
			if scenario == "generation-during-list" {
				rules.AllowedCIDRs = append(rules.AllowedCIDRs, "127.0.0.2/32")
				if err := db.SetSettings(t.Context(), owner, rules); err != nil {
					t.Fatal(err)
				}
			} else {
				revoke()
			}
			select {
			case <-getEnded:
				t.Fatal("GET closed while the already forwarded RPC was pending")
			case <-time.After(100 * time.Millisecond):
			}
			if scenario != "generation-during-list" {
				send(ctx, response(id, "{}"))
			}
			allowPost()
			await(postEnded, "forwarded POST")
			await(getEnded, "GET cleanup after response")
		case "wrong-id":
			send(ctx, response(fmt.Sprintf("%q", id), "{}"))
			send(ctx, fmt.Sprintf(`{"jsonrpc":"2.0","id":%s,"id":%s,"result":{}}`, id, id))
			allowPost()
			select {
			case premature := <-ready:
				if premature != nil {
					_ = premature.Body.Close()
				}
				t.Fatal("wrong response admitted or ended the subscription")
			case <-time.After(100 * time.Millisecond):
			}
			send(ctx, response(id, "{}"))
		case "loss-before-ack":
			loseGET()
			allowPost()
		default:
			send(ctx, response(id, "{}"))
			if scenario == "early-update" {
				send(ctx, update(resourceSubscriptionFixtureURI))
			}
			allowPost()
		}
	}
	var res *http.Response
	select {
	case res = <-ready:
	case <-ctx.Done():
		t.Fatal("missing Bridge response")
	}
	if res == nil || res.StatusCode != http.StatusOK {
		t.Fatal("Bridge did not open an SSE response")
	}
	defer res.Body.Close()
	stream := &catalogTestStream{t: t, id: "9007199254740991", res: res, lines: bufio.NewScanner(res.Body), cancel: cancel}
	switch {
	case strings.HasPrefix(scenario, "revoke-"):
		raw, _ := io.ReadAll(res.Body)
		if strings.Contains(string(raw), "resourceSubscriptions") || strings.Contains(string(raw), resourceUpdatedMethod) {
			t.Fatal("emitted URI after revoke")
		}
	case noSubscribe || scenario == "loss-before-ack" || scenario == "reject-post":
		stream.ackFilter(catalogTestFilter)
	default:
		stream.ackFilter(filter)
		if scenario != "early-update" {
			send(ctx, update(resourceSubscriptionFixtureURI))
		}
		event := stream.data()
		if event.Method != resourceUpdatedMethod || stream.metadata(event.Params).string("uri") != alias {
			t.Fatalf("wrong update %q %s", event.Method, event.Params)
		}
		send(ctx, update(resourceSubscriptionFixtureURI+"/child"))
		stream.quiet()
		if scenario == "loss-after-ack" {
			loseGET()
			stream.end()
		}
	}
	cancel()
	waitStatefulResourceLease(t, h)
	wantSubscribe := int32(1)
	if noSubscribe {
		wantSubscribe = 0
	}
	if got := subscribes.Load(); got != wantSubscribe {
		t.Fatalf("subscribe count %d, want %d", got, wantSubscribe)
	}
	if initRefused && posts.Load() != 1 {
		t.Fatal("sent a POST after failed version or capability negotiation")
	}
	if scenario == "generation-during-list" && posts.Load() != 3 {
		t.Fatal("a new list page was requested after generation changed")
	}
	if scenario == "revoke-before-endpoint" || scenario == "revoke-before-headers" || scenario == "cross-origin" || scenario == "redirect" {
		if posts.Load() != 0 {
			t.Fatal("POST sent without an accepted endpoint")
		}
	}
	wantUnsubscribe := int32(0)
	if scenario == "early-update" || scenario == "wrong-id" {
		wantUnsubscribe = 1
	}
	if unsubscribes.Load() != wantUnsubscribe {
		t.Fatalf("unsubscribe count %d, want %d", unsubscribes.Load(), wantUnsubscribe)
	}
}
