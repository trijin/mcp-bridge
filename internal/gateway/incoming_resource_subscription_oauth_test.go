package gateway

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"mcp-bridge/internal/core"
)

func TestIncomingOAuthResourceSubscriptionWire(t *testing.T) {
	for _, driver := range []string{"sqlite", "postgres"} {
		t.Run(driver, func(t *testing.T) {
			for _, name := range []string{
				"refresh-and-update", "ready", "rotate-open", "later-page", "missing", "removed-before-ack", "wrong-ack",
				"revoke-at-metadata-tls", "revoke-at-token-tls", "owner-joins-scoped", "scoped-joins-owner",
				"revoke-after-token-post", "cas-after-token-post", "network-at-mcp-tls", "revoke-at-listen-tls", "revoke-during-list",
				"upstream-401", "upstream-401-version", "old-upstream", "list-discover-401", "list-discover-405",
				"list-discover-401-version", "dynamic", "cimd",
			} {
				t.Run(name, func(t *testing.T) {
					dsn := filepath.Join(t.TempDir(), "resource-oauth.sqlite")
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
					testOAuthResourceSubscriptionWire(t, db, owner.ID, rules, name)
				})
			}
		})
	}
}

func testOAuthResourceSubscriptionWire(t *testing.T, db *core.Core, owner string, rules core.Settings, name string) {
	t.Helper()
	ctx := t.Context()
	var metadata, posts, mcpCalls, lists, listens atomic.Int32
	var revokeOnce, networkOnce sync.Once
	var original core.Upstream
	var grant core.Grant
	revoke := func() {
		revokeOnce.Do(func() {
			if err := db.DeleteGrant(ctx, owner, grant.ID); err != nil {
				t.Error(err)
			}
		})
	}
	changePolicy := func() {
		networkOnce.Do(func() {
			settings := rules
			settings.PrivateMode, settings.AllowedCIDRs = "deny", nil
			if err := db.SetSettings(ctx, owner, settings); err != nil {
				t.Error(err)
			}
		})
	}

	source := mcp.NewServer(implementation, &mcp.ServerOptions{
		Capabilities: &mcp.ServerCapabilities{Resources: &mcp.ResourceCapabilities{Subscribe: true}},
		SubscribeHandler: func(_ context.Context, req *mcp.SubscribeRequest) error {
			if req.Params.URI != resourceSubscriptionFixtureURI {
				t.Error("selected the wrong URI")
			}
			return nil
		},
		UnsubscribeHandler: func(context.Context, *mcp.UnsubscribeRequest) error { return nil },
	})
	source.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(read context.Context, method string, req mcp.Request) (mcp.Result, error) {
			if method != resourceFeatureList.method {
				return next(read, method, req)
			}
			lists.Add(1)
			if name == "revoke-during-list" {
				revoke()
				if read.Err() != nil {
					t.Error("an already sent list was canceled by revoke")
				}
			}
			if name == "missing" || name == "removed-before-ack" && listens.Load() != 0 {
				return &mcp.ListResourcesResult{Resources: []*mcp.Resource{}}, nil
			}
			params := req.(*mcp.ListResourcesRequest).Params
			if name == "later-page" && (params == nil || params.Cursor == "") {
				return &mcp.ListResourcesResult{NextCursor: "fixture-next",
					Resources: []*mcp.Resource{{Name: "another", URI: "file:///another"}}}, nil
			}
			return &mcp.ListResourcesResult{Resources: []*mcp.Resource{{Name: "resource", URI: resourceSubscriptionFixtureURI}}}, nil
		}
	})
	upstreamHandler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return source }, &mcp.StreamableHTTPOptions{Stateless: true})

	versionError := name == "upstream-401-version" || name == "list-discover-401-version"
	ready := name == "ready" || name == "rotate-open" || name == "upstream-401" || name == "old-upstream" || name == "network-at-mcp-tls" ||
		name == "list-discover-401" || name == "list-discover-405" || versionError || name == "dynamic" || name == "cimd"
	up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := "https://" + r.Host
		switch r.URL.Path {
		case oauthServerWellKnown + "/tenant":
			metadata.Add(1)
			if r.Method != http.MethodGet || r.Header.Get("Authorization") != "" {
				t.Error("issuer metadata received OAuth credentials")
			}
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"issuer":%q,"authorization_endpoint":%q,"token_endpoint":%q,"response_types_supported":["code"],"token_endpoint_auth_methods_supported":["none"]}`,
				origin+"/tenant", origin+"/authorize", origin+"/token")
		case "/token":
			posts.Add(1)
			if r.Method != http.MethodPost || r.ParseForm() != nil || r.PostForm.Get("grant_type") != "refresh_token" ||
				r.PostForm.Get("refresh_token") != "fixture-refresh" || r.PostForm.Get("client_id") != "fixture" ||
				r.PostForm.Get("resource") != origin+"/mcp" || r.Header.Get("Authorization") != "" {
				t.Error("invalid bound token request")
			}
			if name == "revoke-after-token-post" || name == "cas-after-token-post" {
				revoke()
				if r.Context().Err() != nil {
					t.Error("an already sent token request was canceled by revoke")
				}
			}
			if name == "cas-after-token-post" {
				s, _ := readUpstreamOAuth(original)
				s.AccessToken, s.RefreshToken = "fixture.concurrent", "fixture-concurrent"
				raw, err := json.Marshal(s)
				if err != nil {
					t.Error(err)
				} else if err := db.CompareAndSetUpstreamSecretFor(ctx, owner, original, string(raw)); err != nil {
					t.Error(err)
				}
			}
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"token_type":"Bearer","access_token":"fixture.rotated","refresh_token":"fixture-rotated","expires_in":3600}`)
		case "/mcp":
			call := mcpCalls.Add(1)
			want := "Bearer fixture.rotated"
			if ready {
				want = "Bearer fixture.initial"
			}
			if r.Header.Get("Authorization") != want || r.Method != http.MethodPost {
				t.Error("incorrect request method or pinned outbound bearer")
			}
			method := r.Header.Get("Mcp-Method")
			if name == "upstream-401" || name == "upstream-401-version" || name == "old-upstream" ||
				call >= 2 && (name == "list-discover-401" || name == "list-discover-405" || name == "list-discover-401-version") {
				if method != "server/discover" {
					t.Error("fell back to a different handshake")
				}
				if versionError {
					var request struct{ ID json.RawMessage }
					if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
						t.Error(err)
						return
					}
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusUnauthorized)
					fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"error":{"code":%d,"message":"unsupported protocol version","data":{"supported":[%q],"requested":%q}}}`,
						request.ID, mcp.CodeUnsupportedProtocolVersion, incomingStatelessVersion, incomingStatelessVersion)
				} else if name == "upstream-401" || name == "list-discover-401" {
					w.WriteHeader(http.StatusUnauthorized)
				} else {
					w.WriteHeader(http.StatusMethodNotAllowed)
				}
				return
			}
			if method == catalogListenMethod {
				listens.Add(1)
				if name == "wrong-ack" {
					var call struct{ ID json.RawMessage }
					if err := json.NewDecoder(r.Body).Decode(&call); err != nil {
						t.Error(err)
						return
					}
					w.Header().Set("Content-Type", "text/event-stream")
					fmt.Fprintf(w, "event: message\ndata: "+`{"jsonrpc":"2.0","method":%q,"params":{"_meta":{%q:%s},"notifications":{"resourceSubscriptions":["file:///wrong"]}}}`+"\n\n",
						subscriptionACKMethod, mcp.MetaKeySubscriptionID, call.ID)
					w.(http.Flusher).Flush()
					return
				}
			}
			upstreamHandler.ServeHTTP(w, r)
		default:
			t.Error("unexpected request to TLS fixture")
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(up.Close)
	secret := upstreamOAuthSecret{
		Issuer: up.URL + "/tenant", Resource: up.URL + "/mcp", Method: oauthClientPublic, ClientID: "fixture",
		AccessToken: "fixture.initial", RefreshToken: "fixture-refresh", ExpiresAt: time.Now().Add(-time.Minute),
	}
	if ready {
		secret.TokenEndpoint, secret.ExpiresAt = up.URL+"/token", time.Now().Add(time.Hour)
	}
	switch name {
	case "dynamic":
		secret.Dynamic, secret.Registration = true, "fixture-registration"
	case "cimd":
		secret.CIMD, secret.ClientID = true, up.URL+OutboundCIMDPath
	}
	body, err := json.Marshal(secret)
	if err != nil {
		t.Fatal(err)
	}
	original, err = db.SaveUpstream(ctx, owner, core.Upstream{
		Name: "OAuth", URL: up.URL + "/mcp", Transport: "streamable", Auth: "oauth", Secret: string(body),
	})
	if err != nil {
		t.Fatal(err)
	}
	grant = incomingGrant(t, db, owner, "token", false, core.Policy{
		Upstreams: map[string]core.Selection{original.ID: {ResourcesAndPrompts: true}},
	})

	b := CoreBackend{DB: db}
	ownerOutcome := make(chan error, 1)
	ownerAtToken, releaseOwner := make(chan struct{}), make(chan struct{})
	finishOwner := sync.OnceFunc(func() { close(releaseOwner) })
	defer finishOwner()
	ownedFlight, scopedFlight := make(chan (<-chan struct{}), 1), make(chan (<-chan struct{}), 1)
	b.httpClient = func() *http.Client {
		client := oauthDiscoveryHTTPClient(b.NetworkPolicy)
		base := client.Transport.(*http.Transport)
		base.TLSClientConfig = up.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
		client.Transport = transportFunc(func(r *http.Request) (*http.Response, error) {
			trace := &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) {
				conn, ok := info.Conn.(*tls.Conn)
				if !ok || !conn.ConnectionState().HandshakeComplete || info.Reused {
					t.Error("OAuth dispatch barrier did not follow a new TLS handshake")
				}
				if name == "revoke-at-metadata-tls" && r.Method == http.MethodGet ||
					name == "revoke-at-token-tls" && r.Method == http.MethodPost {
					revoke()
				}
				if name == "owner-joins-scoped" && r.Method == http.MethodPost && posts.Load() == 0 {
					joined := make(chan struct{})
					wait := context.WithValue(ctx, oauthRefreshObserverKey{}, func(<-chan struct{}) { close(joined) })
					go func() {
						_, err := b.upstreamWithFreshOAuth(wait, owner, original)
						ownerOutcome <- err
					}()
					select {
					case <-joined:
					case <-r.Context().Done():
						t.Error("owner did not join the scoped flight")
					}
					revoke()
				}
				if name == "scoped-joins-owner" && r.Method == http.MethodPost {
					close(ownerAtToken)
					select {
					case <-releaseOwner:
					case <-r.Context().Done():
						t.Error("independently admitted owner exchange was canceled")
					}
				}
			}}
			return base.RoundTrip(r.Clone(httptrace.WithClientTrace(r.Context(), trace)))
		})
		return client
	}
	handler, shutdown := NewManagedMCPHandler(b, "")
	h := handler.(*incomingHandler)
	tlsConfig := up.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	if name == "network-at-mcp-tls" || name == "revoke-at-listen-tls" {
		tlsConfig.VerifyConnection = func(tls.ConnectionState) error {
			if name == "network-at-mcp-tls" {
				changePolicy()
			} else if lists.Load() == 1 {
				revoke()
			}
			return nil
		}
	}
	h.client.Transport.(*http.Transport).TLSClientConfig = tlsConfig
	h.catalogs.interval = 20 * time.Millisecond
	h.resourceSubscriptions.interval = 80 * time.Millisecond
	h.resourceSubscriptions.spacing = time.Millisecond
	srv := catalogTestServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if name == "scoped-joins-owner" {
			observed := context.WithValue(r.Context(), oauthRefreshObserverKey{}, func(done <-chan struct{}) { scopedFlight <- done })
			r = r.WithContext(observed)
		}
		h.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	cleanupStatefulCatalogTestHandler(t, shutdown)

	alias := incomingResourceScheme(original.ID) + resourceSubscriptionFixtureURI
	filter := fmt.Sprintf(`{"toolsListChanged":true,"resourceSubscriptions":[%q]}`, alias)
	if name == "scoped-joins-owner" {
		wait, stop := context.WithTimeout(ctx, 10*time.Second)
		defer stop()
		observed := context.WithValue(wait, oauthRefreshObserverKey{}, func(done <-chan struct{}) { ownedFlight <- done })
		go func() {
			_, err := b.upstreamWithFreshOAuth(observed, owner, original)
			ownerOutcome <- err
		}()
		receiveOAuthSubscriptionValue(t, wait, ownerAtToken)
		call, cancel := context.WithCancel(wait)
		defer cancel()
		requestDone := make(chan struct{})
		go func() {
			defer close(requestDone)
			res, err := http.DefaultClient.Do(catalogTestRequest(call, srv.URL+"/mcp", grant.Secret, `"oauth-uri"`, filter))
			if err == nil {
				res.Body.Close()
				t.Error("canceled scoped request returned a response")
			}
		}()
		if receiveOAuthSubscriptionValue(t, wait, ownedFlight) != receiveOAuthSubscriptionValue(t, wait, scopedFlight) {
			t.Fatal("scoped request did not join the owner flight")
		}
		revoke()
		cancel()
		receiveOAuthSubscriptionValue(t, wait, requestDone)
		waitStatefulCatalog(t, func() bool {
			h.resourceSubscriptions.mu.Lock()
			defer h.resourceSubscriptions.mu.Unlock()
			return h.resourceSubscriptions.active == 0
		})
		if posts.Load() != 0 {
			t.Fatal("POST reached issuer before release")
		}
		finishOwner()
		if err := receiveOAuthSubscriptionValue(t, wait, ownerOutcome); err != nil {
			t.Fatal("owner exchange did not survive the scoped cancellation", err)
		}
	} else {
		stream := openCatalogTestStream(t, srv.URL+"/mcp", grant.Secret, `"oauth-uri"`, filter)
		checkOAuthResourceStream(t, db, owner, original, source, stream, alias, filter, name, revoke, &mcpCalls, &lists, &listens)
	}
	if name == "owner-joins-scoped" {
		select {
		case err := <-ownerOutcome:
			if !errors.Is(err, errOAuthRefreshScope) {
				t.Fatal("owner did not observe the separate scope denial", err)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("owner remained in the denied scope")
		}
	}
	wantMeta, wantPosts := int32(1), int32(1)
	wantRefresh := "fixture-rotated"
	switch {
	case name == "rotate-open":
		wantMeta, wantPosts, wantRefresh = 0, 0, "fixture-concurrent"
	case ready || name == "revoke-at-metadata-tls":
		wantMeta, wantPosts, wantRefresh = 0, 0, "fixture-refresh"
	case name == "revoke-at-token-tls" || name == "owner-joins-scoped":
		wantPosts, wantRefresh = 0, "fixture-refresh"
	case name == "cas-after-token-post":
		wantRefresh = "fixture-concurrent"
	}
	current, err := db.Upstream(ctx, owner, original.ID)
	saved, ok := readUpstreamOAuth(current)
	if err != nil || !ok || current.AuthRevision != original.AuthRevision || saved.RefreshToken != wantRefresh ||
		metadata.Load() != wantMeta || posts.Load() != wantPosts {
		t.Fatal("unexpected OAuth exchange or stored state", err, metadata.Load(), posts.Load())
	}
	if name == "owner-joins-scoped" {
		// The separate operation is explicit. Disable the scoped-flight test callback for it.
		plain := CoreBackend{DB: db, httpClient: func() *http.Client { return testOAuthCodeHTTPClient(up, true) }}
		if _, err := plain.upstreamWithFreshOAuth(ctx, owner, original); err != nil || posts.Load() != 1 {
			t.Fatal("independent owner attempt did not send exactly one token request", err, posts.Load())
		}
	}
	switch name {
	case "revoke-at-metadata-tls", "revoke-at-token-tls", "owner-joins-scoped", "scoped-joins-owner", "revoke-after-token-post",
		"cas-after-token-post", "network-at-mcp-tls", "dynamic", "cimd":
		if mcpCalls.Load() != 0 {
			t.Fatal("a denied admission reached MCP", mcpCalls.Load())
		}
	case "missing", "revoke-during-list", "revoke-at-listen-tls":
		if listens.Load() != 0 || lists.Load() != 1 {
			t.Fatal("ineligible URI reached listen or another list", listens.Load(), lists.Load())
		}
	case "removed-before-ack", "wrong-ack":
		if listens.Load() != 1 {
			t.Fatal("listen was not attempted exactly once", listens.Load())
		}
	case "old-upstream", "upstream-401", "upstream-401-version":
		if mcpCalls.Load() != 1 {
			t.Fatal("discovery caused fallback or a retry", mcpCalls.Load())
		}
	case "list-discover-401", "list-discover-405", "list-discover-401-version":
		if mcpCalls.Load() != 2 || listens.Load() != 0 || lists.Load() != 0 {
			t.Fatal("membership discovery caused fallback or a retry", mcpCalls.Load())
		}
	}
}

func receiveOAuthSubscriptionValue[T any](t *testing.T, ctx context.Context, ch <-chan T) T {
	t.Helper()
	select {
	case value := <-ch:
		return value
	case <-ctx.Done():
		t.Fatal("timed out waiting for fixture")
		var zero T
		return zero
	}
}

func checkOAuthResourceStream(t *testing.T, db *core.Core, owner string, original core.Upstream, source *mcp.Server,
	stream *catalogTestStream, alias, filter, name string, revoke func(), calls, lists, listens *atomic.Int32,
) {
	t.Helper()
	switch name {
	case "refresh-and-update", "ready", "later-page", "rotate-open":
		stream.ackFilter(filter)
	default:
		stream.ackFilter(catalogTestFilter)
		return
	}
	if err := source.ResourceUpdated(t.Context(), &mcp.ResourceUpdatedNotificationParams{URI: resourceSubscriptionFixtureURI}); err != nil {
		t.Fatal(err)
	}
	frame := stream.data()
	if frame.Method != resourceUpdatedMethod || stream.metadata(frame.Params).string("uri") != alias ||
		listens.Load() != 1 || lists.Load() < 3 {
		t.Fatal("expected one listen and fresh membership for the URI update", frame.Method, lists.Load(), listens.Load())
	}
	before := calls.Load()
	if name == "rotate-open" {
		s, _ := readUpstreamOAuth(original)
		s.AccessToken, s.RefreshToken = "fixture.concurrent", "fixture-concurrent"
		data, err := json.Marshal(s)
		if err != nil {
			t.Fatal(err)
		}
		if err := db.CompareAndSetUpstreamSecretFor(t.Context(), owner, original, string(data)); err != nil {
			t.Fatal(err)
		}
	} else {
		revoke()
	}
	stream.end()
	if calls.Load() != before {
		t.Fatal("the old stream started another outbound request after losing its admission")
	}
}
