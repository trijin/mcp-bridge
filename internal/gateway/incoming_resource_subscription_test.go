package gateway

import (
	"context"
	"encoding/json"
	"errors"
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

const resourceSubscriptionFixtureURI = "file:///probe%2Fname"

func TestIncomingResourceSubscriptionWire(t *testing.T) {
	for _, driver := range []string{"sqlite", "postgres"} {
		t.Run(driver, func(t *testing.T) {
			for _, test := range []string{
				"update-and-revoke", "upstream-rejects", "json-ack-without-sse", "uri-only", "network-generation", "missing",
				"removed-during-attach", "pending-before-ack", "cancel-before-ack", "busy-writer", "upstream-loss",
			} {
				t.Run(test, func(t *testing.T) {
					// Each scenario owns its DB as well as its HTTP and watcher lifetimes.
					dsn := filepath.Join(t.TempDir(), "resource.sqlite")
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
					rules := core.Settings{Registration: "open", PrivateMode: "selected", AllowedCIDRs: []string{"127.0.0.1/32"}}
					if err := db.SetSettings(t.Context(), owner.ID, rules); err != nil {
						t.Fatal(err)
					}
					exerciseResourceSubscription(t, db, owner.ID, rules, test)
				})
			}
		})
	}
}

func exerciseResourceSubscription(t *testing.T, db *core.Core, owner string, rules core.Settings, test string) {
	t.Helper()
	var starts, stops atomic.Int32
	var description atomic.Pointer[string]
	attaching := make(chan struct{})
	cancelled := make(chan struct{})
	pushSent := make(chan struct{})
	upstreamStops := make(chan context.CancelFunc, 1)
	source := mcp.NewServer(implementation, &mcp.ServerOptions{
		Capabilities: &mcp.ServerCapabilities{Resources: &mcp.ResourceCapabilities{Subscribe: true}},
		SubscribeHandler: func(ctx context.Context, req *mcp.SubscribeRequest) error {
			starts.Add(1)
			if req.Params.URI != resourceSubscriptionFixtureURI || test == "upstream-rejects" {
				return errors.New("fixture rejects attach")
			}
			if test == "cancel-before-ack" {
				close(attaching)
				<-ctx.Done()
				close(cancelled)
				return ctx.Err()
			}
			return nil
		},
		UnsubscribeHandler: func(_ context.Context, req *mcp.UnsubscribeRequest) error {
			if req.Params.URI != resourceSubscriptionFixtureURI {
				t.Error("wrong upstream cleanup URI")
			}
			stops.Add(1)
			return nil
		},
	})
	source.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
			if method == catalogListenMethod && test == "upstream-loss" {
				child, stop := context.WithCancel(ctx)
				defer stop()
				upstreamStops <- stop
				return next(child, method, req)
			}
			if method == resourceFeatureList.method {
				if test == "removed-during-attach" && starts.Load() != 0 {
					return &mcp.ListResourcesResult{Resources: []*mcp.Resource{}}, nil
				}
				if test == "pending-before-ack" && starts.Load() != 0 {
					select {
					case <-pushSent:
					case <-ctx.Done():
						return nil, ctx.Err()
					}
				}
				item := &mcp.Resource{Name: "resource", URI: resourceSubscriptionFixtureURI}
				if value := description.Load(); value != nil {
					item.Description = *value
				}
				return &mcp.ListResourcesResult{Resources: []*mcp.Resource{item}}, nil
			}
			return next(ctx, method, req)
		}
	})
	source.AddSendingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
			if ack, ok := req.GetParams().(*mcp.SubscriptionsAcknowledgedParams); ok && len(ack.Notifications.ResourceSubscriptions) != 0 {
				session := req.GetSession().(*mcp.ServerSession)
				send := func(uri string, id any) (mcp.Result, error) {
					return next(ctx, resourceUpdatedMethod, &mcp.ServerRequest[*mcp.ResourceUpdatedNotificationParams]{
						Session: session, Params: &mcp.ResourceUpdatedNotificationParams{URI: uri, Meta: mcp.Meta{mcp.MetaKeySubscriptionID: id}},
					})
				}
				// This push violates ACK ordering and must not reach Bridge's client.
				id := ack.GetMeta()[mcp.MetaKeySubscriptionID]
				if _, err := send(resourceSubscriptionFixtureURI, id); err != nil {
					return nil, err
				}
				result, err := next(ctx, method, req)
				if err != nil {
					return result, err
				}
				if _, err = send(resourceSubscriptionFixtureURI, "unrelated"); err != nil {
					return nil, err
				}
				_, err = send(resourceSubscriptionFixtureURI+"/child", id)
				if err == nil && test == "pending-before-ack" {
					for range 3 {
						if _, err = send(resourceSubscriptionFixtureURI, id); err != nil {
							break
						}
					}
					close(pushSent)
				}
				return result, err
			}
			return next(ctx, method, req)
		}
	})
	upstreamHandler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return source }, &mcp.StreamableHTTPOptions{Stateless: true})
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if test != "json-ack-without-sse" || r.Header.Get("Mcp-Method") != catalogListenMethod {
			upstreamHandler.ServeHTTP(w, r)
			return
		}
		var call struct{ ID json.RawMessage }
		if err := json.NewDecoder(r.Body).Decode(&call); err != nil {
			http.Error(w, "malformed listen", http.StatusBadRequest)
			return
		}
		starts.Add(1)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"jsonrpc":"2.0","method":%q,"params":{"_meta":{%q:%s},"notifications":{"resourceSubscriptions":[%q]}}}`,
			subscriptionACKMethod, mcp.MetaKeySubscriptionID, call.ID, resourceSubscriptionFixtureURI)
	}))
	t.Cleanup(up.Close)
	u := featureTestUpstream(t, db, owner, "streamable", up.URL)
	grant := incomingGrant(t, db, owner, "token", false, core.Policy{
		Upstreams: map[string]core.Selection{u.ID: {ResourcesAndPrompts: true}},
	})
	handler, shutdown := NewManagedMCPHandler(CoreBackend{DB: db}, "")
	h := handler.(*incomingHandler)
	h.catalogs.interval = 20 * time.Millisecond
	h.promptCatalogs.limits.interval = 35 * time.Millisecond
	h.promptCatalogs.limits.startSpacing = time.Millisecond
	h.resourceSubscriptions.interval = 120 * time.Millisecond
	h.resourceSubscriptions.spacing = time.Millisecond
	srv := catalogTestServer(h)
	t.Cleanup(srv.Close)
	cleanupStatefulCatalogTestHandler(t, shutdown)
	alias := incomingResourceScheme(u.ID) + resourceSubscriptionFixtureURI
	if test == "missing" {
		alias += "/child"
	}
	filter := fmt.Sprintf(`{"resourcesListChanged":true,"resourceSubscriptions":[%q]}`, alias)
	if test == "uri-only" {
		filter = fmt.Sprintf(`{"resourceSubscriptions":[%q]}`, alias)
	}
	if test == "removed-during-attach" || test == "cancel-before-ack" || test == "pending-before-ack" {
		filter = fmt.Sprintf(`{"toolsListChanged":true,"resourceSubscriptions":[%q]}`, alias)
	}
	if test == "cancel-before-ack" {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		exited := make(chan struct{})
		go func() {
			defer close(exited)
			resp, err := http.DefaultClient.Do(catalogTestRequest(ctx, srv.URL+"/mcp", grant.Secret, `"cancel"`, filter))
			if err == nil {
				resp.Body.Close()
			}
		}()
		select {
		case <-attaching:
		case <-time.After(2 * time.Second):
			t.Fatal("outbound attach did not reach the fixture")
		}
		cancel()
		for _, signal := range []<-chan struct{}{exited, cancelled} {
			select {
			case <-signal:
			case <-time.After(2 * time.Second):
				t.Fatal("detached attach did not cancel promptly")
			}
		}
		waitStatefulCatalog(t, func() bool {
			h.resourceSubscriptions.mu.Lock()
			defer h.resourceSubscriptions.mu.Unlock()
			return h.resourceSubscriptions.active == 0
		})
		return
	}
	if test == "busy-writer" {
		w := &catalogFailWriter{ResponseRecorder: httptest.NewRecorder()}
		w.onFlush = func(n int) {
			if n != 1 {
				return
			}
			if err := source.ResourceUpdated(t.Context(), &mcp.ResourceUpdatedNotificationParams{URI: resourceSubscriptionFixtureURI}); err != nil {
				t.Error(err)
			}
			if err := db.DeleteGrant(t.Context(), owner, grant.ID); err != nil {
				t.Error(err)
			}
		}
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		defer cancel()
		handler.ServeHTTP(w, catalogTestRequest(ctx, srv.URL+"/mcp", grant.Secret, `"busy"`, filter))
		if ctx.Err() != nil || !strings.Contains(w.Body.String(), "resourceSubscriptions") ||
			strings.Contains(w.Body.String(), resourceUpdatedMethod) {
			t.Fatal("writer sent a stale event or failed to finish", w.Body.String())
		}
		return
	}
	stream := openCatalogTestStream(t, srv.URL+"/mcp", grant.Secret, `9007199254740991`, filter)
	if test == "removed-during-attach" {
		stream.ackFilter(catalogTestFilter)
		waitStatefulCatalog(t, func() bool {
			h.resourceSubscriptions.mu.Lock()
			defer h.resourceSubscriptions.mu.Unlock()
			return h.resourceSubscriptions.active == 0
		})
		stream.quiet()
		if starts.Load() != 1 || stops.Load() != 1 {
			t.Fatal("URI disappeared during admission without cleanup")
		}
		return
	}
	if test == "upstream-rejects" || test == "missing" || test == "json-ack-without-sse" {
		stream.ackFilter(resourceCatalogTestFilter)
		if got := starts.Load(); test != "missing" && got != 1 || test == "missing" && got != 0 {
			t.Fatal("incorrect attach count", got)
		}
		waitStatefulCatalog(t, func() bool {
			h.resourceSubscriptions.mu.Lock()
			defer h.resourceSubscriptions.mu.Unlock()
			return h.resourceSubscriptions.active == 0
		})
		changed := "new metadata"
		description.Store(&changed)
		stream.eventMethod(resourceChangedMethod)
		stream.quiet()
		return
	}
	stream.ackFilter(filter)
	if test == "uri-only" {
		mixed := fmt.Sprintf(`{"toolsListChanged":true,"resourceSubscriptions":[%q]}`, alias)
		second := openCatalogTestStream(t, srv.URL+"/mcp", grant.Secret, `"second"`, mixed)
		second.ackFilter(catalogTestFilter)
		if starts.Load() != 1 {
			t.Fatal("second listen attached to the same target")
		}
	}
	if test == "upstream-loss" {
		select {
		case stop := <-upstreamStops:
			stop()
		case <-time.After(2 * time.Second):
			t.Fatal("missing upstream listen")
		}
		stream.end()
		waitStatefulCatalog(t, func() bool {
			h.resourceSubscriptions.mu.Lock()
			defer h.resourceSubscriptions.mu.Unlock()
			return h.resourceSubscriptions.active == 0 && stops.Load() == 1
		})
		return
	}
	if test != "pending-before-ack" {
		stream.quiet()
		if err := source.ResourceUpdated(t.Context(), &mcp.ResourceUpdatedNotificationParams{URI: resourceSubscriptionFixtureURI}); err != nil {
			t.Fatal(err)
		}
	}
	frame := stream.data()
	fields := stream.metadata(frame.Params)
	if frame.Method != resourceUpdatedMethod || len(fields) != 2 || fields.string("uri") != alias {
		t.Fatal("incorrect update", frame)
	}
	stream.quiet()
	if test == "pending-before-ack" {
		closeCatalogTestHandler(t, shutdown)
		stream.end()
		return
	}
	if test == "network-generation" {
		rules.AllowedCIDRs = append(rules.AllowedCIDRs, "127.0.0.2/32")
		if err := db.SetSettings(t.Context(), owner, rules); err != nil {
			t.Fatal(err)
		}
	} else if err := db.DeleteGrant(t.Context(), owner, grant.ID); err != nil {
		t.Fatal(err)
	}
	stream.end()
	waitStatefulCatalog(t, func() bool {
		h.resourceSubscriptions.mu.Lock()
		defer h.resourceSubscriptions.mu.Unlock()
		return h.resourceSubscriptions.active == 0 && stops.Load() == 1
	})
}

func TestResourceSubscriptionReconnectBudget(t *testing.T) {
	budget := newResourceSubscriptions()
	budget.interval, budget.spacing = time.Second, 0
	target := resourceSubscriptionTarget{"owner", "source"}
	binding := resourceSubscriptionBinding{target, "file:///resource"}
	if !budget.reserve(binding) {
		t.Fatal("initial slot was unavailable")
	}
	other := resourceSubscriptionBinding{resourceSubscriptionTarget{"other-owner", target.upstream}, binding.uri}
	if budget.reserve(binding) || !budget.reserve(other) {
		t.Fatal("attached target failed to isolate account quotas")
	}
	budget.release(other)
	finish, ok := budget.start(target)
	if !ok {
		t.Fatal("initial start was unavailable")
	}
	finish()
	budget.release(binding)
	if !budget.reserve(binding) {
		t.Fatal("slot was not released")
	}
	defer budget.release(binding)
	if finish, ok := budget.start(target); ok {
		finish()
		t.Fatal("reconnect reset the upstream start budget")
	}
}
