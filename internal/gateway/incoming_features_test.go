package gateway

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"mcp-bridge/internal/core"
)

const (
	featureTestURI    = "docs://[::1]/p%2Fq?ref=a%23b#bookmark"
	featureTestOpaque = "urn:example:test%2fvalue"
	featureTestFuture = "docs://[v1.example]/p"
	featureTestAbsent = "docs:missing"
	featureTestFailed = "docs:failed"
	featureTestPrompt = "résumé.prompt"
)

type featureTestFixture struct {
	calls           atomic.Int32
	beforeHandshake atomic.Pointer[func()]
	afterPage       atomic.Pointer[func()]
	cursorLoop      atomic.Bool
	promptType      atomic.Int32
	nextResult      atomic.Pointer[incomingRawFeature]
}

func newFeatureTestFixture(t *testing.T, mode, version string) (*featureTestFixture, string) {
	t.Helper()
	f := new(featureTestFixture)
	s := mcp.NewServer(implementation, &mcp.ServerOptions{
		Capabilities: &mcp.ServerCapabilities{Resources: &mcp.ResourceCapabilities{}, Prompts: &mcp.PromptCapabilities{}},
	})
	s.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
			if request, ok := req.(interface{ ProtocolVersion() string }); ok && method != "initialize" &&
				(strings.HasPrefix(method, "resources/") || strings.HasPrefix(method, "prompts/")) {
				if got := request.ProtocolVersion(); got != version {
					t.Errorf("%s used upstream version %s, want %s", method, got, version)
				}
				f.calls.Add(1)
			}
			switch r := req.(type) {
			case *mcp.ListResourcesRequest:
				if r.Params.Cursor == "" {
					if hook := f.afterPage.Swap(nil); hook != nil {
						(*hook)()
					}
					return &mcp.ListResourcesResult{NextCursor: "page-2", Resources: []*mcp.Resource{{Name: "document", URI: featureTestURI}}}, nil
				}
				if f.cursorLoop.Load() {
					return &mcp.ListResourcesResult{NextCursor: "page-2", Resources: []*mcp.Resource{}}, nil
				}
				return &mcp.ListResourcesResult{Resources: []*mcp.Resource{{Name: "opaque", URI: featureTestOpaque}, {Name: "future", URI: featureTestFuture}}}, nil
			case *mcp.ListResourceTemplatesRequest:
				return &mcp.ListResourceTemplatesResult{ResourceTemplates: []*mcp.ResourceTemplate{{Name: "document", URITemplate: "docs://[::1]/p%2Fq{?ref}#bookmark"}}}, nil
			case *mcp.ReadResourceRequest:
				switch r.Params.URI {
				case featureTestURI, featureTestOpaque, featureTestFuture:
				case featureTestAbsent:
					var code int64 = jsonrpc.CodeInvalidParams
					if version < incomingStatelessVersion {
						code = legacyResourceNotFound
					}
					return nil, &jsonrpc.Error{Code: code, Message: "fixture-privileged-error", Data: json.RawMessage(`{"uri":"docs:private"}`)}
				case featureTestFailed:
					return nil, &jsonrpc.Error{Code: jsonrpc.CodeInternalError, Message: "fixture-privileged-error"}
				default:
					t.Error("resource URI did not survive alias routing")
					return nil, errIncomingFeature
				}
				if result := f.nextResult.Swap(nil); result != nil {
					return result, nil
				}
				raw, _ := json.Marshal(map[string]any{
					"resultType": "complete",
					"contents":   []map[string]any{{"uri": r.Params.URI, "text": "resource", "_meta": map[string]any{"precise": json.Number("9007199254740995")}}},
					"ttlMs":      60000, "cacheScope": "public",
					"_meta": map[string]any{mcp.MetaKeyServerInfo: map[string]string{"name": "fixture-upstream", "version": "1"}, "extension": "retained"},
				})
				return &incomingRawFeature{raw: raw}, nil
			case *mcp.ListPromptsRequest:
				return &mcp.ListPromptsResult{Prompts: []*mcp.Prompt{{Name: featureTestPrompt}}}, nil
			case *mcp.GetPromptRequest:
				if r.Params.Name != featureTestPrompt || r.Params.Arguments["arg"] != "sample" {
					t.Error("original prompt name or argument lost")
				}
				if result := f.nextResult.Swap(nil); result != nil {
					return result, nil
				}
				var content mcp.Content
				switch f.promptType.Load() {
				case 1:
					content = &mcp.AudioContent{Data: []byte{1, 2, 3}, MIMEType: "audio/wav"}
				case 2:
					content = &mcp.ResourceLink{Name: "document", URI: featureTestURI}
				default:
					content = &mcp.EmbeddedResource{Resource: &mcp.ResourceContents{URI: featureTestURI, Blob: []byte{1, 2, 3}, MIMEType: "application/octet-stream"}}
				}
				return &mcp.GetPromptResult{Messages: []*mcp.PromptMessage{{Role: "user", Content: content}}}, nil
			default:
				return next(ctx, method, req)
			}
		}
	})
	factory := func(*http.Request) *mcp.Server { return s }
	var handler http.Handler = mcp.NewStreamableHTTPHandler(factory, &mcp.StreamableHTTPOptions{Stateless: mode == "streamable-2026"})
	if mode == "sse" {
		handler = mcp.NewSSEHandler(factory, nil)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer sample-outgoing" {
			t.Error("upstream credentials differed from configuration")
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if hook := f.beforeHandshake.Swap(nil); hook != nil {
			(*hook)()
		}
		handler.ServeHTTP(w, r)
	}))
	t.Cleanup(server.Close)
	return f, server.URL
}

func featureTestUpstream(t *testing.T, db *core.Core, owner, transport, endpoint string) core.Upstream {
	t.Helper()
	u, err := db.SaveUpstream(t.Context(), owner, core.Upstream{
		Name: "fixture", URL: endpoint, Transport: transport, Auth: "bearer", Secret: "sample-outgoing",
	})
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func TestIncomingFeatureTransportMatrix(t *testing.T) {
	for _, out := range []struct{ mode, transport, version string }{
		{"streamable-2026", "streamable", "2026-07-28"},
		{"streamable-2025", "streamable", "2025-11-25"},
		{"sse", "sse", "2025-11-25"},
	} {
		t.Run(out.mode, func(t *testing.T) {
			db, owner, _ := incomingTestCore(t)
			fixture, endpoint := newFeatureTestFixture(t, out.mode, out.version)
			u := featureTestUpstream(t, db, owner, out.transport, endpoint)
			g := incomingGrant(t, db, owner, "token", false, core.Policy{
				Upstreams: map[string]core.Selection{u.ID: {ResourcesAndPrompts: true}},
			})
			proxy := httptest.NewServer(NewMCPHandler(CoreBackend{DB: db}, ""))
			t.Cleanup(proxy.Close)
			ctx := t.Context()
			mcpURL := proxy.URL + "/mcp"
			scheme := incomingResourceScheme(u.ID)
			for _, in := range []string{"streamable-2026", "streamable-2025", "sse"} {
				t.Run(in, func(t *testing.T) {
					cs := incomingMCPClient(t, mcpURL, g.Secret, in, nil)
					wantListChanges := in == "streamable-2026" || in == "streamable-2025"
					if capabilities := cs.InitializeResult().Capabilities; capabilities.Resources == nil || capabilities.Prompts == nil ||
						capabilities.Resources.Subscribe || capabilities.Resources.ListChanged != wantListChanges ||
						capabilities.Prompts.ListChanged != wantListChanges {
						t.Fatal("incorrect advertised features")
					}
					resources, err := cs.ListResources(ctx, nil)
					if err != nil || len(resources.Resources) != 3 || resources.NextCursor != "" ||
						resources.Resources[0].URI != scheme+featureTestURI || resources.Resources[1].URI != scheme+featureTestFuture ||
						resources.Resources[2].URI != scheme+featureTestOpaque {
						t.Fatal("resource pages or namespaces lost", err)
					}
					templates, err := cs.ListResourceTemplates(ctx, nil)
					if err != nil || len(templates.ResourceTemplates) != 1 ||
						templates.ResourceTemplates[0].URITemplate != scheme+"docs://[::1]/p%2Fq{?ref}#bookmark" {
						t.Fatal("resource template lost", err)
					}
					// Expand the simple query expression with a value containing a reserved character.
					expanded := strings.Replace(templates.ResourceTemplates[0].URITemplate, "{?ref}", "?ref=a%23b", 1)
					for _, alias := range []string{expanded, resources.Resources[1].URI, resources.Resources[2].URI} {
						res, err := cs.ReadResource(ctx, &mcp.ReadResourceParams{URI: alias})
						if err != nil || len(res.Contents) != 1 || res.Contents[0].URI != alias || res.Contents[0].Text != "resource" {
							t.Fatal("resource read or returned URI failed", err)
						}
					}
					var absentCode int64 = jsonrpc.CodeInvalidParams
					if in != "streamable-2026" {
						absentCode = legacyResourceNotFound
					}
					for uri, code := range map[string]int64{featureTestAbsent: absentCode, featureTestFailed: jsonrpc.CodeInternalError} {
						_, err := cs.ReadResource(ctx, &mcp.ReadResourceParams{URI: scheme + uri})
						var rpc *jsonrpc.Error
						if !errors.As(err, &rpc) || rpc.Code != code || len(rpc.Data) > 0 || strings.Contains(rpc.Message, "fixture") {
							t.Fatal("resource error code changed incorrectly or leaked upstream details", err)
						}
					}
					prompts, err := cs.ListPrompts(ctx, nil)
					if err != nil || len(prompts.Prompts) != 1 || prompts.Prompts[0].Name == featureTestPrompt {
						t.Fatal("prompt not routed through its alias", err)
					}
					res, err := cs.GetPrompt(ctx, &mcp.GetPromptParams{Name: prompts.Prompts[0].Name, Arguments: map[string]string{"arg": "sample"}})
					if err != nil || len(res.Messages) != 1 {
						t.Fatal("prompt get failed", err)
					}
					content, ok := res.Messages[0].Content.(*mcp.EmbeddedResource)
					if !ok || content.Resource.URI != scheme+featureTestURI || string(content.Resource.Blob) != "\x01\x02\x03" {
						t.Fatal("embedded URI or blob lost")
					}
					defer fixture.promptType.Store(0)
					for _, variant := range []int32{1, 2} {
						fixture.promptType.Store(variant)
						res, err := cs.GetPrompt(ctx, &mcp.GetPromptParams{Name: prompts.Prompts[0].Name, Arguments: map[string]string{"arg": "sample"}})
						if in == "sse" {
							if err == nil || !strings.Contains(err.Error(), errIncomingPromptContent.Message) {
								t.Fatal("2024 client did not get an explicit error for newer content", err)
							}
							continue
						}
						if err != nil || len(res.Messages) != 1 {
							t.Fatal("newer content fail on compatible MCP version", err)
						}
						switch content := res.Messages[0].Content.(type) {
						case *mcp.AudioContent:
							if variant != 1 || string(content.Data) != "\x01\x02\x03" {
								t.Fatal("audio payload lost")
							}
						case *mcp.ResourceLink:
							if variant != 2 || content.URI != scheme+featureTestURI {
								t.Fatal("resource link URI not namespaced")
							}
						default:
							t.Fatal("compatible client received unexpected content type")
						}
					}
				})
			}
			body := `{"jsonrpc":"2.0","id":5,"method":"resources/read","params":{"uri":"` + scheme + featureTestURI +
				`","_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientInfo":{"name":"client","version":"1"},"io.modelcontextprotocol/clientCapabilities":{}}}}`
			_, payload := incomingHTTP(t, mcpURL, g.Secret, "", "", body, map[string]string{
				"Mcp-Method": "resources/read", "Mcp-Name": scheme + featureTestURI, "Mcp-Protocol-Version": "2026-07-28",
			})
			if !strings.Contains(payload, "9007199254740995") || !strings.Contains(payload, `"resultType":"complete"`) ||
				!strings.Contains(payload, `"ttlMs":0`) || !strings.Contains(payload, `"cacheScope":"private"`) ||
				!strings.Contains(payload, `"io.modelcontextprotocol/serverInfo":{"name":"mcp-bridge","version":"1"}`) ||
				!strings.Contains(payload, `"extension":"retained"`) || strings.Contains(payload, "fixture-upstream") {
				t.Fatal("wire payload lost precision or used upstream cache policy", payload)
			}
		})
	}
}

func TestIncomingFeatureRejectsInvalidInputRequests(t *testing.T) {
	db, owner, _ := incomingTestCore(t)
	f, endpoint := newFeatureTestFixture(t, "streamable-2026", incomingStatelessVersion)
	u := featureTestUpstream(t, db, owner, "streamable", endpoint)
	g := incomingGrant(t, db, owner, "token", false, core.Policy{
		Upstreams: map[string]core.Selection{u.ID: {ResourcesAndPrompts: true}},
	})
	proxy := httptest.NewServer(NewMCPHandler(CoreBackend{DB: db}, ""))
	t.Cleanup(proxy.Close)
	cs := incomingMCPClient(t, proxy.URL+"/mcp", g.Secret, "streamable-2026", nil)
	uri := incomingResourceScheme(u.ID) + featureTestURI
	name := incomingNamespace(u.ID) + base64.RawURLEncoding.EncodeToString([]byte(featureTestPrompt))
	for _, feature := range []struct {
		method  string
		content string
		call    func(*testing.T) error
	}{
		{"resources/read", `"contents":[{"uri":"` + featureTestURI + `","text":"resource"}]`, func(t *testing.T) error {
			r, err := cs.ReadResource(t.Context(), &mcp.ReadResourceParams{URI: uri})
			if err == nil && (r == nil || len(r.Contents) != 1 || r.Contents[0].URI != uri || r.Contents[0].Text != "resource") {
				t.Fatal("valid resource result lost")
			}
			return err
		}},
		{"prompts/get", `"messages":[{"role":"user","content":{"type":"text","text":"prompt"}}]`, func(t *testing.T) error {
			r, err := cs.GetPrompt(t.Context(), &mcp.GetPromptParams{Name: name, Arguments: map[string]string{"arg": "sample"}})
			if err == nil && (r == nil || len(r.Messages) != 1 || r.Messages[0].Role != "user") {
				t.Fatal("valid prompt result lost")
			}
			return err
		}},
	} {
		t.Run(feature.method, func(t *testing.T) {
			for _, invalid := range []string{
				`{"resultType":"input_required","requestState":"fixture-state","inputRequests":{"malformed":null}}`,
				`{"resultType":"complete","InputRequests":null,` + feature.content + `}`,
				`{"resultType":"complete","inputRequests":null,"inputRequests":null,` + feature.content + `}`,
				`{"resultType":"input_required","requestState":"fixture-state","inputRequests":{"confirm":{"method":"elicitation/create","params":{"mode":"form","message":"Confirm?","requestedSchema":{"type":"object","properties":{}}}}}}`,
			} {
				f.nextResult.Store(&incomingRawFeature{raw: json.RawMessage(invalid)})
				err := feature.call(t)
				var rpc *jsonrpc.Error
				if !errors.As(err, &rpc) || rpc.Code != errIncomingFeature.Code || rpc.Message != errIncomingFeature.Message || len(rpc.Data) != 0 {
					t.Fatal("expected the safe feature error", err)
				}
			}
			if err := feature.call(t); err != nil {
				t.Fatal("valid call failed after rejected responses", err)
			}
		})
	}
}

func TestIncomingFeaturePolicyAndFreshness(t *testing.T) {
	db, owner, other := incomingTestCore(t)
	f, endpoint := newFeatureTestFixture(t, "streamable-2026", "2026-07-28")
	u := featureTestUpstream(t, db, owner, "streamable", endpoint)
	foreign := featureTestUpstream(t, db, other, "streamable", endpoint)
	g := incomingGrant(t, db, owner, "token", false, core.Policy{All: true, Upstreams: map[string]core.Selection{
		u.ID: {All: true}, foreign.ID: {ResourcesAndPrompts: true},
	}})
	proxy := httptest.NewServer(NewMCPHandler(CoreBackend{DB: db}, ""))
	t.Cleanup(proxy.Close)
	cs := incomingMCPClient(t, proxy.URL+"/mcp", g.Secret, "streamable-2025", nil)
	ctx := t.Context()
	read := func(id string) error {
		_, err := cs.ReadResource(ctx, &mcp.ReadResourceParams{URI: incomingResourceScheme(id) + featureTestURI})
		return err
	}
	get := func(id string) error {
		_, err := cs.GetPrompt(ctx, &mcp.GetPromptParams{
			Name:      incomingNamespace(id) + base64.RawURLEncoding.EncodeToString([]byte(featureTestPrompt)),
			Arguments: map[string]string{"arg": "sample"},
		})
		return err
	}
	list, err := cs.ListResources(ctx, nil)
	if err != nil || len(list.Resources) != 0 || read(u.ID) == nil || get(u.ID) == nil || f.calls.Load() != 0 {
		t.Fatal("existing all-tools grant implicitly gained new access")
	}
	save := func(allow bool) {
		g.Policy.Upstreams[u.ID] = core.Selection{All: true, ResourcesAndPrompts: allow}
		if _, err := db.SaveGrant(ctx, owner, g); err != nil {
			t.Error(err)
		}
	}
	save(true)
	for _, id := range []string{foreign.ID, "unknown-id"} {
		if read(id) == nil || get(id) == nil || f.calls.Load() != 0 {
			t.Fatal("direct request honored a foreign or unknown namespace")
		}
	}
	hook := func() { save(false) }
	f.beforeHandshake.Store(&hook)
	if read(u.ID) == nil || f.beforeHandshake.Load() != nil || f.calls.Load() != 0 {
		t.Fatal("resource read survived disabling the opt-in during handshake")
	}
	save(true)
	hook = func() {
		changed := u
		changed.Secret = "changed-upstream-configuration"
		if _, err := db.SaveUpstream(ctx, owner, changed); err != nil {
			t.Error(err)
		}
	}
	f.beforeHandshake.Store(&hook)
	if get(u.ID) == nil || f.beforeHandshake.Load() != nil || f.calls.Load() != 0 {
		t.Fatal("prompt get survived a connection edit during handshake")
	}
	if _, err := db.SaveUpstream(ctx, owner, u); err != nil {
		t.Fatal(err)
	}
	hook = func() { save(false) }
	f.afterPage.Store(&hook)
	if _, err := cs.ListResources(ctx, nil); err == nil || f.calls.Load() != 1 {
		t.Fatal("pagination continued or returned stale results after revocation")
	}
	save(true)
	f.cursorLoop.Store(true)
	if _, err := cs.ListResources(ctx, nil); err == nil || f.calls.Load() != 3 {
		t.Fatal("repeated upstream cursor did not terminate pagination")
	}
	if _, err := cs.ListResources(ctx, &mcp.ListResourcesParams{Cursor: "caller-cursor"}); err == nil || f.calls.Load() != 3 {
		t.Fatal("caller cursor reached upstream")
	}
}

func TestIncomingFeatureSingleUpstreamPrompts(t *testing.T) {
	const first = `{"resultType":"complete","nextCursor":"","prompts":[{"name":"résumé.prompt","_meta":{"precise":9007199254740995}}]}`
	const last = `{"resultType":"complete","prompts":[{"name":"other"}]}`
	for _, driver := range []string{"sqlite", "postgres"} {
		t.Run(driver, func(t *testing.T) {
			dsn := filepath.Join(t.TempDir(), "feature.sqlite")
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
			if err := db.SetSettings(t.Context(), account.ID, core.Settings{
				Registration: "open", PrivateMode: "selected", AllowedCIDRs: []string{"127.0.0.1/32"},
			}); err != nil {
				t.Fatal(err)
			}
			h := NewMCPHandler(CoreBackend{DB: db}, "").(*incomingHandler)
			for _, tc := range []struct {
				name           string
				pages          []string
				pageLimit      int
				itemLimit      int
				responseBudget int
				revoke, cancel bool
				ordinaryList   bool
				calls          int32
				want           error
			}{
				{name: "complete", pages: []string{first, last}, pageLimit: 2, itemLimit: 2, responseBudget: maxResponseSize, calls: 2},
				{name: "missing-capability", pageLimit: 2, itemLimit: 2, responseBudget: maxResponseSize},
				{name: "page-limit", pages: []string{first, last}, pageLimit: 1, itemLimit: 2, responseBudget: maxResponseSize, calls: 1, want: errIncomingFeature},
				{name: "item-limit", pages: []string{first, last}, pageLimit: 2, itemLimit: 1, responseBudget: maxResponseSize, calls: 2, want: errIncomingFeature},
				{name: "response-budget", pages: []string{first, last}, pageLimit: 2, itemLimit: 2, responseBudget: len(first), calls: 2, want: errIncomingFeature},
				{name: "duplicate", pages: []string{first, `{"prompts":[{"name":"résumé.prompt"}]}`}, pageLimit: 2, itemLimit: 2, responseBudget: maxResponseSize, calls: 2, want: errIncomingFeature},
				{name: "revoke-before-next-page", pages: []string{first, last}, pageLimit: 2, itemLimit: 2, responseBudget: maxResponseSize, revoke: true, calls: 1, want: errIncomingDenied},
				{name: "revoke-after-final-page-dispatch", pages: []string{last}, revoke: true, ordinaryList: true, calls: 1},
				{name: "cancel-during-page", pages: []string{first, last}, pageLimit: 2, itemLimit: 2, responseBudget: maxResponseSize, cancel: true, calls: 1, want: errIncomingFeature},
			} {
				t.Run(tc.name, func(t *testing.T) {
					ctx := t.Context()
					upstreamCtx, cancel := context.WithCancel(ctx)
					defer cancel()
					caps := &mcp.ServerCapabilities{}
					if tc.pages != nil {
						caps.Prompts = &mcp.PromptCapabilities{}
					}
					s := mcp.NewServer(implementation, &mcp.ServerOptions{Capabilities: caps})
					var calls atomic.Int32
					var revoke atomic.Pointer[func()]
					s.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
						return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
							if method != "prompts/list" {
								return next(ctx, method, req)
							}
							page := int(calls.Add(1)) - 1
							if page >= len(tc.pages) {
								t.Error("unexpected page")
								return nil, errIncomingFeature
							}
							if page == 0 && tc.revoke {
								(*revoke.Load())()
							}
							if page == 0 && tc.cancel {
								cancel()
							}
							return &incomingRawFeature{raw: json.RawMessage(tc.pages[page])}, nil
						}
					})
					server := httptest.NewServer(mcp.NewStreamableHTTPHandler(
						func(*http.Request) *mcp.Server { return s }, &mcp.StreamableHTTPOptions{Stateless: true}))
					t.Cleanup(server.Close)
					u := featureTestUpstream(t, db, account.ID, "streamable", server.URL)
					g := incomingGrant(t, db, account.ID, "token", false, core.Policy{
						Upstreams: map[string]core.Selection{u.ID: {ResourcesAndPrompts: true}},
					})
					removeAccess := func() {
						withdrawn := g
						withdrawn.Policy = core.Policy{}
						if _, err := db.SaveGrant(ctx, account.ID, withdrawn); err != nil {
							t.Error(err)
						}
					}
					revoke.Store(&removeAccess)
					if tc.ordinaryList {
						proxy := httptest.NewServer(h)
						t.Cleanup(proxy.Close)
						cs := incomingMCPClient(t, proxy.URL+"/mcp", g.Secret, "streamable-2026", nil)
						result, err := cs.ListPrompts(ctx, nil)
						alias := incomingNamespace(u.ID) + base64.RawURLEncoding.EncodeToString([]byte("other"))
						if err != nil || len(result.Prompts) != 1 || result.Prompts[0].Name != alias {
							t.Fatalf("the already-dispatched page did not return its full contribution: %v, %v", result, err)
						}
						result, err = cs.ListPrompts(ctx, nil)
						if err != nil || len(result.Prompts) != 0 || calls.Load() != tc.calls {
							t.Fatalf("later list did not honor the revoked access: %v, %v, %d upstream calls", result, err, calls.Load())
						}
						return
					}
					id := incomingIdentity{bearer: g.Secret, account: account.ID, grant: g.ID, path: "/mcp"}
					a, err := h.resolve(ctx, id)
					if err != nil || len(a.Upstreams) != 1 {
						t.Fatalf("resolve: %d upstreams, %v", len(a.Upstreams), err)
					}
					responses := &responseReader{method: "prompts/list", remaining: tc.responseBudget}
					items, err := h.collectFeatureList(ctx, upstreamCtx, id, a.Upstreams[0], responses, promptFeatureList, tc.pageLimit, tc.itemLimit)
					if !errors.Is(err, tc.want) || calls.Load() != tc.calls {
						t.Fatalf("got %d upstream calls and %v, want %d and %v", calls.Load(), err, tc.calls, tc.want)
					}
					if tc.name != "complete" {
						if items != nil {
							t.Fatal("returned a partial or unsupported contribution")
						}
						return
					}
					alias := incomingNamespace(u.ID) + base64.RawURLEncoding.EncodeToString([]byte(featureTestPrompt))
					if len(items) != 2 || items[alias].string("name") != alias ||
						string(exactFeatureObject(items[alias]["_meta"])["precise"]) != "9007199254740995" {
						t.Fatalf("unexpected normalized contribution: %v", items)
					}
				})
			}
		})
	}
}

func TestIncomingFeatureUsesNegotiatedVersion(t *testing.T) {
	db, owner, _ := incomingTestCore(t)
	_, endpoint := newFeatureTestFixture(t, "streamable-2026", "2026-07-28")
	u := featureTestUpstream(t, db, owner, "streamable", endpoint)
	g := incomingGrant(t, db, owner, "token", false, core.Policy{
		Upstreams: map[string]core.Selection{u.ID: {ResourcesAndPrompts: true}},
	})
	proxy := httptest.NewServer(NewMCPHandler(CoreBackend{DB: db}, ""))
	t.Cleanup(proxy.Close)
	mcpURL := proxy.URL + "/mcp"
	resp, body := incomingHTTP(t, mcpURL, g.Secret, "", "",
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2026-07-28","capabilities":{},"clientInfo":{"name":"fixture","version":"1"}}}`, nil)
	session := resp.Header.Get("Mcp-Session-Id")
	if resp.StatusCode != http.StatusOK || session == "" || !strings.Contains(body, `"protocolVersion":"2025-11-25"`) {
		t.Fatal("legacy handshake did not negotiate a legacy version", body)
	}
	headers := map[string]string{"Mcp-Protocol-Version": "2025-11-25"}
	incomingHTTP(t, mcpURL, g.Secret, session, "", `{"jsonrpc":"2.0","method":"notifications/initialized"}`, headers)
	_, body = incomingHTTP(t, mcpURL, g.Secret, session, "", `{"jsonrpc":"2.0","id":2,"method":"resources/list"}`, headers)
	if !strings.Contains(body, `"resources":[`) || strings.Contains(body, `"resultType"`) || strings.Contains(body, `"ttlMs"`) {
		t.Fatal("resource list used proposed protocol version", body)
	}
}
