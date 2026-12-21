package gateway

import (
	"bufio"
	"bytes"
	"context"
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

func TestIncomingStatefulResourceSubscriptionWire(t *testing.T) {
	for _, driver := range []string{"sqlite", "postgres"} {
		t.Run(driver, func(t *testing.T) {
			for _, scenario := range []string{"valid-exit", "get-refused", "get-delayed", "wrong-response",
				"loss-after-ack", "loss-before-ack", "revoke-during-post", "generation-during-post",
				"revoke-before-get-headers", "generation-during-list"} {
				t.Run(scenario, func(t *testing.T) {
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
					testStatefulResourceSubscription(t, db, owner.ID, rules, scenario)
				})
			}
		})
	}
}

func testStatefulResourceSubscription(t *testing.T, db *core.Core, owner string, rules core.Settings, scenario string) {
	t.Helper()
	var target atomic.Pointer[string]
	var subscribes, unsubscribes, deletes atomic.Int32
	var getReady atomic.Bool
	getStarted, getEnded := make(chan struct{}), make(chan struct{})
	headerGate, subscribeGate, disconnect := make(chan struct{}), make(chan struct{}), make(chan struct{})
	allowHeaders := sync.OnceFunc(func() { close(headerGate) })
	allowSubscribe := sync.OnceFunc(func() { close(subscribeGate) })
	loseGET := sync.OnceFunc(func() { close(disconnect) })
	subscribeEntered, subscribeEnded := make(chan struct{}), make(chan bool, 1)
	listEntered, listEnded := make(chan struct{}), make(chan bool, 1)
	listGate := make(chan struct{})
	allowList := sync.OnceFunc(func() { close(listGate) })
	emissions := make(chan string, 8)
	requestID := make(chan []byte, 1)

	source := mcp.NewServer(implementation, &mcp.ServerOptions{
		Capabilities: &mcp.ServerCapabilities{Resources: &mcp.ResourceCapabilities{Subscribe: true}},
		SubscribeHandler: func(ctx context.Context, req *mcp.SubscribeRequest) error {
			if req.Params.URI != resourceSubscriptionFixtureURI || !getReady.Load() {
				return fmt.Errorf("subscribe without accepted GET or exact URI")
			}
			close(subscribeEntered)
			select {
			case <-subscribeGate:
				subscribeEnded <- true
				if scenario == "wrong-response" {
					return fmt.Errorf("fixture rejected the real POST")
				}
				return nil
			case <-ctx.Done():
				subscribeEnded <- false
				return ctx.Err()
			}
		},
		UnsubscribeHandler: func(_ context.Context, req *mcp.UnsubscribeRequest) error {
			if req.Params.URI != resourceSubscriptionFixtureURI {
				return fmt.Errorf("wrong unsubscribe URI")
			}
			unsubscribes.Add(1)
			return nil
		},
	})
	source.AddResource(&mcp.Resource{Name: "probe", URI: resourceSubscriptionFixtureURI}, func(context.Context, *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
		return &mcp.ReadResourceResult{}, nil
	})
	if scenario == "generation-during-list" {
		source.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
			return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
				if method == "resources/list" {
					close(listEntered)
					select {
					case <-listGate:
						listEnded <- true
					case <-ctx.Done():
						listEnded <- false
						return nil, ctx.Err()
					}
				}
				return next(ctx, method, req)
			}
		})
	}
	sdk := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return source }, &mcp.StreamableHTTPOptions{JSONResponse: true})
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/ресурсы" || r.URL.RawQuery != "scope=a%2Fb" {
			t.Error("configured endpoint path or query changed")
			http.NotFound(w, r)
			return
		}
		if r.Header.Get("Authorization") != "Bearer sample-outgoing" {
			http.Error(w, "unexpected authorization", http.StatusUnauthorized)
			return
		}
		session, version := r.Header.Get("Mcp-Session-Id"), r.Header.Get("Mcp-Protocol-Version")
		if r.Method == http.MethodGet {
			if session == "" || version != statefulResourcePushVersion || r.Header.Get("Last-Event-Id") != "" || !target.CompareAndSwap(nil, &session) {
				t.Error("unexpected GET identity or recovery")
				http.Error(w, "wrong GET", http.StatusBadRequest)
				return
			}
			close(getStarted)
			defer close(getEnded)
			select {
			case <-headerGate:
			case <-r.Context().Done():
				return
			}
			if scenario == "get-refused" {
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			w.Header().Set("Content-Type", "text/event-stream")
			getReady.Store(true)
			w.(http.Flusher).Flush()
			first := true
			for {
				select {
				case raw := <-emissions:
					format := "data: %s\n\n"
					if scenario == "valid-exit" && first {
						format = "\ufeffdata: %s\r\r"
					}
					first = false
					if _, err := fmt.Fprintf(w, format, raw); err != nil {
						return
					}
					w.(http.Flusher).Flush()
				case <-disconnect:
					return
				case <-r.Context().Done():
					return
				}
			}
		}
		if r.Method == http.MethodPost {
			raw, _ := io.ReadAll(r.Body)
			r.Body.Close()
			call := exactFeatureObject(raw)
			switch call.string("method") {
			case "resources/subscribe":
				subscribes.Add(1)
				if expected := target.Load(); expected == nil || session != *expected || version != statefulResourcePushVersion {
					t.Error("subscribe outside GET session")
					http.Error(w, "wrong session", http.StatusBadRequest)
					return
				}
				requestID <- call["id"]
			}
			r.Body = io.NopCloser(bytes.NewReader(raw))
			r.ContentLength = int64(len(raw))
		}
		if expected := target.Load(); expected != nil && session == *expected && r.Method == http.MethodDelete {
			deletes.Add(1)
		}
		sdk.ServeHTTP(w, r)
	}))
	t.Cleanup(up.Close)
	t.Cleanup(allowHeaders)
	t.Cleanup(allowSubscribe)
	t.Cleanup(allowList)
	t.Cleanup(loseGET)
	u := featureTestUpstream(t, db, owner, "streamable", up.URL+"/ресурсы?scope=a%2Fb")
	grant := incomingGrant(t, db, owner, "token", false, core.Policy{
		Upstreams: map[string]core.Selection{u.ID: {ResourcesAndPrompts: true}},
	})
	handler, shutdown := NewManagedMCPHandler(CoreBackend{DB: db}, "")
	h := handler.(*incomingHandler)
	h.catalogs.interval = 25 * time.Millisecond
	h.promptCatalogs.recheck = 30 * time.Millisecond
	h.resourceSubscriptions.interval = 140 * time.Millisecond
	h.resourceSubscriptions.spacing = time.Millisecond
	bridge := catalogTestServer(h)
	t.Cleanup(bridge.Close)
	cleanupStatefulCatalogTestHandler(t, shutdown)
	alias := incomingResourceScheme(u.ID) + resourceSubscriptionFixtureURI
	filter := fmt.Sprintf(`{"toolsListChanged":true,"resourceSubscriptions":[%q]}`, alias)
	ready := make(chan *http.Response, 1)
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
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
	await(getStarted, "GET")
	if scenario == "revoke-before-get-headers" {
		if err := db.DeleteGrant(t.Context(), owner, grant.ID); err != nil {
			t.Fatal(err)
		}
		await(getEnded, "revoked GET before headers")
	}
	if scenario == "get-delayed" {
		select {
		case <-subscribeEntered:
			t.Fatal("sent subscribe before GET response headers")
		case <-time.After(100 * time.Millisecond):
		}
	}
	allowHeaders()
	skipSubscribe := scenario == "get-refused" || scenario == "revoke-before-get-headers" || scenario == "generation-during-list"
	if !skipSubscribe {
		await(subscribeEntered, "subscribe POST")
	}
	if scenario == "wrong-response" {
		id := <-requestID
		emissions <- fmt.Sprintf(`{"jsonrpc":"2.0","id":%s,"result":{}}`, id)
		select {
		case res := <-ready:
			if res != nil {
				res.Body.Close()
			}
			t.Fatal("response on GET satisfied the subscribe RPC")
		case <-time.After(100 * time.Millisecond):
		}
	}
	switch scenario {
	case "loss-before-ack":
		loseGET()
		await(getEnded, "GET EOF")
	case "revoke-during-post":
		if err := db.DeleteGrant(t.Context(), owner, grant.ID); err != nil {
			t.Fatal(err)
		}
		await(getEnded, "revoked GET")
	case "generation-during-post", "generation-during-list":
		if scenario == "generation-during-list" {
			await(listEntered, "resources/list POST")
		}
		rules.AllowedCIDRs = append(rules.AllowedCIDRs, "127.0.0.2/32")
		if err := db.SetSettings(t.Context(), owner, rules); err != nil {
			t.Fatal(err)
		}
		await(getEnded, "stale GET")
		if scenario == "generation-during-list" {
			select {
			case <-listEnded:
				t.Fatal("already-sent list POST did not wait for the fixture response")
			default:
			}
			allowList()
			if !<-listEnded {
				t.Fatal("already-sent list POST was canceled")
			}
		}
	}
	if !skipSubscribe {
		select {
		case <-subscribeEnded:
			t.Fatal("already-sent POST terminated before its fixture response")
		default:
		}
	}
	allowSubscribe()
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
	switch scenario {
	case "get-refused", "wrong-response", "loss-before-ack", "generation-during-post", "generation-during-list":
		stream.ackFilter(catalogTestFilter)
		waitStatefulResourceLease(t, h)
		stream.quiet()
		stale := scenario == "generation-during-post" || scenario == "generation-during-list"
		if skipSubscribe && subscribes.Load() != 0 || stale && (deletes.Load() != 0 || unsubscribes.Load() != 0) {
			t.Fatal("sent a forbidden RPC")
		}
	case "revoke-during-post", "revoke-before-get-headers":
		raw, _ := io.ReadAll(res.Body)
		if strings.Contains(string(raw), "resourceSubscriptions") || strings.Contains(string(raw), resourceUpdatedMethod) {
			t.Fatal("sent a URI frame after revocation")
		}
		waitStatefulResourceLease(t, h)
		if deletes.Load() != 0 || unsubscribes.Load() != 0 || skipSubscribe && subscribes.Load() != 0 {
			t.Fatal("remote cleanup sent after revocation")
		}
	default:
		stream.ackFilter(filter)
		emissions <- fmt.Sprintf(`{"jsonrpc":"2.0","method":%q,"params":{"uri":%q}}`, resourceUpdatedMethod, resourceSubscriptionFixtureURI)
		frame := stream.data()
		if frame.Method != resourceUpdatedMethod || stream.metadata(frame.Params).string("uri") != alias {
			t.Fatal("wrong addressed notification", frame)
		}
		emissions <- fmt.Sprintf(`{"jsonrpc":"2.0","method":%q,"params":{"uri":%q}}`, resourceUpdatedMethod, resourceSubscriptionFixtureURI+"/child")
		stream.quiet()
		if scenario == "loss-after-ack" {
			loseGET()
			stream.end()
		} else {
			cancel()
		}
		waitStatefulResourceLease(t, h)
		if scenario != "loss-after-ack" && (deletes.Load() != 1 || unsubscribes.Load() != 1) {
			t.Fatal("valid cleanup did not unsubscribe and delete")
		}
	}
	if scenario == "loss-before-ack" || scenario == "revoke-during-post" || scenario == "generation-during-post" {
		if !<-subscribeEnded {
			t.Fatal("the already-sent POST was canceled")
		}
	}
}

func waitStatefulResourceLease(t *testing.T, h *incomingHandler) {
	t.Helper()
	waitStatefulCatalog(t, func() bool {
		h.resourceSubscriptions.mu.Lock()
		defer h.resourceSubscriptions.mu.Unlock()
		return h.resourceSubscriptions.active == 0
	})
}

func TestStatefulResourceSSELinesSplitCRLF(t *testing.T) {
	split := resourceSSELines()
	first := []byte("data: fixture\r")
	advance, line, err := split(first, false)
	if advance != len(first) || string(line) != "data: fixture" || err != nil {
		t.Fatalf("expected the data line immediately: %d %q %v", advance, line, err)
	}
	second := []byte("\n\r\ndata: subsequent\r\n")
	advance, line, err = split(second, false)
	if advance != 3 || line == nil || len(line) != 0 || err != nil {
		t.Fatalf("a full event is already buffered: %d %q %v", advance, line, err)
	}
	advance, line, err = split(second[advance:], false)
	if advance != len(second)-3 || string(line) != "data: subsequent" || err != nil {
		t.Fatalf("wrong following line: %d %q %v", advance, line, err)
	}
}
