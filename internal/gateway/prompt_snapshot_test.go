package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"mcp-bridge/internal/core"
)

func TestFingerprintFeatureList(t *testing.T) {
	record := func(raw string) featureFields { return exactFeatureObject([]byte(raw)) }
	first := map[string]featureFields{
		"a": record(`{"name":"a","_meta":{"number":9007199254740993,"other":[1,2]}}`),
		"b": record(`{"name":"b"}`),
	}
	makeSnapshot := func(items map[string]featureFields) featureListSnapshot {
		t.Helper()
		result, err := fingerprintFeatureList(t.Context(), items)
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	original := makeSnapshot(first)
	reordered := makeSnapshot(map[string]featureFields{
		"b": record(`{  "name":"b" }`),
		"a": record(`{"_meta":{"other":[1,2],"number":9007199254740993},"name":"a"}`),
	})
	if original != reordered || original.items != 2 || original.bytes == 0 {
		t.Fatal("object or item order affected the fingerprint or response accounting")
	}
	first["a"] = record(`{"name":"a","_meta":{"number":9007199254740992,"other":[1,2]}}`)
	if makeSnapshot(first).sum == original.sum {
		t.Fatal("exact JSON number was rounded")
	}
	first["a"] = record(`{"name":"a","_meta":{"number":9007199254740993,"other":[2,1]}}`)
	if makeSnapshot(first).sum == original.sum {
		t.Fatal("order of exposed metadata array was lost")
	}
	first["a"] = record(`{"name":"a","_meta":{"duplicate":1,"duplicate":2}}`)
	if _, err := fingerprintFeatureList(t.Context(), first); !errors.Is(err, errIncomingFeature) {
		t.Fatal("accepted ambiguous nested object", err)
	}
}

func TestPromptSnapshotCore(t *testing.T) {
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
			peer, err := core.Open(t.Context(), core.Config{Driver: driver, DSN: dsn, Key: make([]byte, 32)})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { peer.Close() })
			account, err := db.Register(t.Context(), "owner", "test-password-owner", "")
			if err != nil {
				t.Fatal(err)
			}
			owner := account.ID
			t.Run("settings-revision-and-cas", func(t *testing.T) {
				checkPromptSettingsCAS(t, db, peer, owner)
			})
			t.Run("resource-pair", func(t *testing.T) {
				checkResourcePair(t, db, owner)
			})
			for _, name := range []string{
				"complete", "invalid-second-page", "over-budget", "revoked-before-page", "revoked-on-commit",
				"policy-changed-on-commit", "policy-reverted-on-commit", "registration-changed-on-commit",
				"configuration-changed-on-commit", "no-capability",
			} {
				t.Run(name, func(t *testing.T) {
					ctx := t.Context()
					rules := core.Settings{Registration: "open", PrivateMode: "selected", AllowedCIDRs: []string{"127.0.0.1/32"}}
					if err := db.SetSettings(ctx, owner, rules); err != nil {
						t.Fatal(err)
					}
					s := mcp.NewServer(implementation, nil)
					if name != "no-capability" {
						s = mcp.NewServer(implementation, &mcp.ServerOptions{Capabilities: &mcp.ServerCapabilities{Prompts: &mcp.PromptCapabilities{}}})
					}
					var listCalls, allCalls atomic.Int32
					var change atomic.Pointer[func()]
					s.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
						return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
							if method != "prompts/list" {
								return next(ctx, method, req)
							}
							page := listCalls.Add(1)
							if page == 1 {
								if name == "over-budget" {
									return &incomingRawFeature{raw: json.RawMessage(`{"resultType":"complete","prompts":[{"name":"a","description":"` +
										strings.Repeat("x", promptPollByteLimit) + `"}]}`)}, nil
								}
								if name == "revoked-before-page" {
									(*change.Load())()
								}
								return &incomingRawFeature{raw: json.RawMessage(`{"resultType":"complete","nextCursor":"","prompts":[{"name":"a"}]}`)}, nil
							}
							if name == "invalid-second-page" {
								return &incomingRawFeature{raw: json.RawMessage(`{"resultType":"complete","nextCursor":null,"prompts":[]}`)}, nil
							}
							if run := change.Load(); run != nil {
								(*run)()
							}
							return &incomingRawFeature{raw: json.RawMessage(`{"resultType":"complete","prompts":[{"name":"b"}]}`)}, nil
						}
					})
					handler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return s }, &mcp.StreamableHTTPOptions{Stateless: true})
					server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						allCalls.Add(1)
						if r.Header.Get("Authorization") != "Bearer sample-outgoing" {
							t.Error("observer credential reached the upstream")
							w.WriteHeader(http.StatusUnauthorized)
							return
						}
						handler.ServeHTTP(w, r)
					}))
					t.Cleanup(server.Close)
					u := featureTestUpstream(t, db, owner, "streamable", server.URL)
					g := incomingGrant(t, db, owner, "token", false, core.Policy{
						Upstreams: map[string]core.Selection{u.ID: {ResourcesAndPrompts: true}},
					})
					switch name {
					case "revoked-before-page", "revoked-on-commit":
						f := func() {
							gone := g
							gone.Policy = core.Policy{}
							if _, err := db.SaveGrant(ctx, owner, gone); err != nil {
								t.Error(err)
							}
						}
						change.Store(&f)
					case "policy-changed-on-commit", "policy-reverted-on-commit", "registration-changed-on-commit":
						f := func() {
							updated := rules
							if name == "registration-changed-on-commit" {
								updated.Registration = "closed"
							} else {
								updated.PrivateMode = "deny"
							}
							if err := peer.SetSettings(ctx, owner, updated); err != nil {
								t.Error(err)
							}
							if name == "policy-reverted-on-commit" {
								if err := peer.SetSettings(ctx, owner, rules); err != nil {
									t.Error(err)
								}
							}
						}
						change.Store(&f)
					case "configuration-changed-on-commit":
						f := func() {
							next := u
							next.Secret = "rotated-fixture"
							if _, err := db.SaveUpstream(ctx, owner, next); err != nil {
								t.Error(err)
							}
						}
						change.Store(&f)
					}
					h := NewMCPHandler(CoreBackend{DB: db}, "").(*incomingHandler)
					source := promptSnapshotSource{h: h}
					id := incomingIdentity{account: owner, grant: g.ID, bearer: g.Secret, path: "/mcp"}
					key, err := source.key(ctx, id, u.ID)
					if err != nil {
						t.Fatal(err)
					}
					foreignGrant := id
					foreignGrant.grant += "-other"
					if _, err := source.key(ctx, foreignGrant, u.ID); !errors.Is(err, errIncomingDenied) || allCalls.Load() != 0 {
						t.Fatal("incorrect grant obtained an observation target", err)
					}
					result, flight, err := source.scan(ctx, id, key)
					wantCalls, wantItems := int32(2), 0
					var want error
					switch name {
					case "complete", "registration-changed-on-commit":
						wantItems = 2
					case "no-capability":
						wantCalls = 0
					case "invalid-second-page":
						want = errIncomingFeature
					case "over-budget":
						want, wantCalls = errFeatureListLimit, 1
					case "revoked-before-page":
						want, wantCalls = errIncomingDenied, 1
					default:
						want = errIncomingDenied
					}
					if !errors.Is(err, want) || flight != nil || listCalls.Load() != wantCalls || result.prompts.items != wantItems ||
						(err != nil && result != (catalogPollSnapshot{})) || (err == nil && result.prompts.sum == (catalogFingerprint{})) {
						t.Fatalf("snapshot %#v, calls %d, refresh %t, error %v", result, listCalls.Load(), flight != nil, err)
					}
				})
			}
		})
	}
}

func checkResourcePair(t *testing.T, db *core.Core, owner string) {
	t.Helper()
	rules := core.Settings{Registration: "open", PrivateMode: "selected", AllowedCIDRs: []string{"127.0.0.1/32"}}
	if err := db.SetSettings(t.Context(), owner, rules); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"complete", "template-cursor-loop", "template-page-limit", "template-byte-limit", "revoked-between-methods", "rotated-after-template"} {
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			var resources, templates atomic.Int32
			var change func()
			var release func()
			s := mcp.NewServer(implementation, &mcp.ServerOptions{Capabilities: &mcp.ServerCapabilities{Resources: &mcp.ResourceCapabilities{}}})
			s.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
				return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
					switch method {
					case "resources/list":
						page := resources.Add(1)
						if name == "revoked-between-methods" {
							change()
						}
						if page == 1 && name == "complete" {
							return &incomingRawFeature{raw: json.RawMessage(`{"resultType":"complete","nextCursor":"","resources":[]}`)}, nil
						}
						return &incomingRawFeature{raw: json.RawMessage(`{"resultType":"complete","resources":[{"name":"a","uri":"file:///a","description":"` +
							strings.Repeat("x", promptPollByteLimit/2) + `"}]}`)}, nil
					case "resources/templates/list":
						page := templates.Add(1)
						switch name {
						case "template-cursor-loop":
							return &incomingRawFeature{raw: json.RawMessage(`{"resultType":"complete","nextCursor":"","resourceTemplates":[]}`)}, nil
						case "template-page-limit":
							return &incomingRawFeature{raw: json.RawMessage(`{"resultType":"complete","nextCursor":"` +
								strconv.Itoa(int(page)) + `","resourceTemplates":[]}`)}, nil
						case "template-byte-limit":
							return &incomingRawFeature{raw: json.RawMessage(`{"resultType":"complete","resourceTemplates":[{"name":"t","uriTemplate":"file:///{id}","description":"` +
								strings.Repeat("x", promptPollByteLimit) + `"}]}`)}, nil
						case "rotated-after-template":
							change()
						case "complete":
							if page == 1 {
								return &incomingRawFeature{raw: json.RawMessage(`{"resultType":"complete","nextCursor":"","resourceTemplates":[]}`)}, nil
							}
							release()
						}
						return &incomingRawFeature{raw: json.RawMessage(`{"resultType":"complete","resourceTemplates":[{"name":"t","uriTemplate":"file:///{id}","description":"` +
							strings.Repeat("y", promptPollByteLimit/2) + `"}]}`)}, nil
					default:
						return next(ctx, method, req)
					}
				}
			})
			srv := httptest.NewServer(mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return s }, &mcp.StreamableHTTPOptions{Stateless: true}))
			t.Cleanup(srv.Close)
			u := featureTestUpstream(t, db, owner, "streamable", srv.URL)
			g := incomingGrant(t, db, owner, "token", false, core.Policy{
				Upstreams: map[string]core.Selection{u.ID: {ResourcesAndPrompts: true}},
			})
			change = func() {
				if name == "revoked-between-methods" {
					g.Policy = core.Policy{}
					if _, err := db.SaveGrant(ctx, owner, g); err != nil {
						t.Error(err)
					}
				} else {
					u.Secret = "rotated-resource-fixture"
					if _, err := db.SaveUpstream(ctx, owner, u); err != nil {
						t.Error(err)
					}
				}
			}
			h := NewMCPHandler(CoreBackend{DB: db}, "").(*incomingHandler)
			t.Cleanup(func() { _ = h.shutdown(context.Background()) })
			id := incomingIdentity{account: owner, grant: g.ID, bearer: g.Secret, path: "/mcp"}
			watch := h.newPromptCatalogWatch(ctx, id, pollResources)
			key, _, _, err := watch.source.resolve(ctx, id, u.ID, pollResources)
			if err != nil {
				t.Fatal(err)
			}
			onTemplate, finishTemplate := make(chan struct{}), make(chan struct{})
			finish := sync.OnceFunc(func() { close(finishTemplate) })
			t.Cleanup(finish)
			release = func() {
				close(onTemplate)
				select {
				case <-finishTemplate:
				case <-ctx.Done():
				}
			}
			lease, err := watch.poller.watchKey(ctx, id, key)
			if err != nil {
				t.Fatal(err)
			}
			defer lease.close()
			if name == "complete" {
				select {
				case <-onTemplate:
				case <-time.After(5 * time.Second):
					t.Fatal("template second page did not start")
				}
				observer, err := watch.poller.watchKey(ctx, id, key)
				if err != nil {
					t.Fatal(err)
				}
				defer observer.close()
				prompts, err := watch.poller.watch(ctx, id, u.ID)
				if err != nil {
					t.Fatal(err)
				}
				defer prompts.close()
				watch.poller.mu.Lock()
				_, runnable, _ := watch.poller.pick(time.Now().Add(defaultPromptPollLimits.startSpacing))
				watch.poller.mu.Unlock()
				state, fresh, _ := observer.view()
				if runnable != nil || observer.entry != lease.entry || fresh || state.revision != 0 {
					t.Fatal("pair was split, published early, or bypassed the shared worker limit")
				}
				finish()
			}
			deadline := time.After(8 * time.Second)
			for {
				state, fresh, changed := lease.view()
				if state.revision == 0 {
					select {
					case <-changed:
						continue
					case <-deadline:
						t.Fatal("resource scan did not publish an outcome")
					}
				}
				switch name {
				case "complete":
					r, tpl := state.snapshot.resources, state.snapshot.templates
					if !fresh || resources.Load() != 2 || templates.Load() != 2 || r.items != 1 || tpl.items != 1 ||
						r.sum == tpl.sum || r.rawBytes <= promptPollByteLimit/2 || tpl.rawBytes <= promptPollByteLimit/2 ||
						r.bytes == 0 || tpl.bytes == 0 || state.snapshot.prompts != (featureListSnapshot{}) {
						t.Fatalf("unexpected resource pair: %+v", state)
					}
				default:
					wantCalls := map[string]int32{"template-cursor-loop": 2, "template-page-limit": promptPollPageLimit,
						"template-byte-limit": 1, "revoked-between-methods": 0, "rotated-after-template": 1}
					limited := name == "template-page-limit" || name == "template-byte-limit"
					if fresh || !state.failed || state.limited != limited || state.snapshot != (catalogPollSnapshot{}) ||
						resources.Load() != 1 || templates.Load() != wantCalls[name] {
						t.Fatalf("partial pair became usable: %+v, calls %d/%d", state, resources.Load(), templates.Load())
					}
				}
				break
			}
		})
	}
}

func checkPromptSettingsCAS(t *testing.T, db, peer *core.Core, owner string) {
	t.Helper()
	ctx := t.Context()
	legacy, err := db.Settings(ctx)
	if err != nil || legacy.NetworkRevision != 0 {
		t.Fatal("legacy settings did not read as revision zero", err)
	}
	legacy.Registration = "open"
	if err := peer.SetSettings(ctx, owner, legacy); err != nil {
		t.Fatal(err)
	}
	a, err := db.Settings(ctx)
	if err != nil || a.NetworkRevision != 0 {
		t.Fatal("registration-only change advanced the network revision", err)
	}
	b := a
	b.PrivateMode = "all"
	if err := peer.SetSettingsIfUnchanged(ctx, owner, a, b); err != nil {
		t.Fatal(err)
	}
	if err := peer.SetSettings(ctx, owner, a); err != nil {
		t.Fatal(err)
	}
	restored, err := db.Settings(ctx)
	if err != nil || restored.PrivateMode != a.PrivateMode || restored.NetworkRevision != a.NetworkRevision+2 {
		t.Fatal("A–B–A reused a policy generation", err)
	}
	if err := db.SetSettingsIfUnchanged(ctx, owner, a, b); !errors.Is(err, core.ErrConflict) {
		t.Fatal("old CAS survived an ABA network change", err)
	}
	result := make(chan error, 2)
	go func() { result <- db.SetSettingsIfUnchanged(ctx, owner, restored, b) }()
	go func() { result <- peer.SetSettingsIfUnchanged(ctx, owner, restored, b) }()
	left, right := <-result, <-result
	if !(left == nil && errors.Is(right, core.ErrConflict) || right == nil && errors.Is(left, core.ErrConflict)) {
		t.Fatalf("concurrent settings CAS: %v, %v", left, right)
	}
}

func TestPromptPollerHoldsOAuthFlight(t *testing.T) {
	db, owner, _ := incomingTestCore(t)
	entered, unblock := make(chan struct{}), make(chan struct{})
	release := sync.OnceFunc(func() { close(unblock) })
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path != "/token" {
			t.Error("expired generation reached the MCP endpoint")
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if calls.Add(1) == 1 {
			close(entered)
		}
		<-unblock
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"access_token":"rotated.fixture","token_type":"Bearer","expires_in":3600}`)
	}))
	defer server.Close()
	defer release()
	u := refreshFixtureUpstream(t, db, owner, server.URL, upstreamOAuthSecret{
		AccessToken: "expired.fixture", RefreshToken: "refresh.fixture",
		ExpiresAt: time.Now().Add(-time.Second), TokenEndpoint: server.URL + "/token",
	})
	g := incomingGrant(t, db, owner, "token", false, core.Policy{
		Upstreams: map[string]core.Selection{u.ID: {ResourcesAndPrompts: true}},
	})
	b := CoreBackend{DB: db, httpClient: func() *http.Client { return testOAuthCodeHTTPClient(server, true) }}
	h := NewMCPHandler(b, "").(*incomingHandler)
	p := h.newPromptPoller()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	defer func() { release(); _ = p.shutdown(ctx) }()
	id := incomingIdentity{account: owner, grant: g.ID, bearer: g.Secret, path: "/mcp"}
	first, err := p.watch(ctx, id, u.ID)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatal("scheduled OAuth refresh did not start")
	}
	second, err := p.watch(ctx, id, u.ID)
	if err != nil || first.key != second.key {
		t.Fatal("observer failed to join the existing generation", err)
	}
	first.close()
	second.close()
	drain, cancelDrain := context.WithTimeout(ctx, 30*time.Millisecond)
	defer cancelDrain()
	if err := p.shutdown(drain); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("shutdown dropped the outstanding token exchange", err)
	}
	release()
	if err := p.shutdown(ctx); err != nil || calls.Load() != 1 {
		t.Fatal("shutdown did not wait for exactly one shared refresh", err, calls.Load())
	}
	rotated, err := db.Upstream(ctx, owner, u.ID)
	secret, ok := readUpstreamOAuth(rotated)
	if err != nil || !ok || secret.AccessToken != "rotated.fixture" {
		t.Fatal("OAuth persistence did not finish before drain", err)
	}
}
