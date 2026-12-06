package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"mcp-bridge/internal/core"
)

func TestIncomingFeaturePaginationWire(t *testing.T) {
	const empty = `,"nextCursor":""`
	const opaque = `" opaque:/+\"雪 "`
	type scenario struct {
		name     string
		cursors  []string
		wire     []string
		wantFail bool
	}
	type run struct {
		scenario
		method, field, item string
		complete            bool
		pages, completions  atomic.Int32
		requests            chan string
	}
	for _, out := range []struct{ mode, transport, version string }{
		{"streamable-2026", "streamable", incomingStatelessVersion},
		{"streamable-2025", "streamable", "2025-11-25"},
		{"sse", "sse", "2025-11-25"},
	} {
		t.Run(out.mode, func(t *testing.T) {
			var current atomic.Pointer[run]
			s := mcp.NewServer(implementation, &mcp.ServerOptions{
				Capabilities: &mcp.ServerCapabilities{Resources: &mcp.ResourceCapabilities{}, Prompts: &mcp.PromptCapabilities{},
					Completions: &mcp.CompletionCapabilities{}},
				SupportedProtocolVersions: []string{out.version},
			})
			s.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
				return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
					r := current.Load()
					switch {
					case r != nil && method == r.method:
						page := int(r.pages.Add(1)) - 1
						if page >= len(r.cursors) {
							t.Error("unexpected upstream page")
							return nil, errUpstream
						}
						item := ""
						if page == len(r.cursors)-1 && (!r.wantFail || r.complete && r.field == "prompts") {
							item = r.item
						} else if page == 0 && r.wantFail {
							item = r.item
							if r.field == "prompts" {
								item = `{"name":"other-prompt"}`
							}
						}
						return &incomingRawFeature{raw: json.RawMessage(fmt.Sprintf(
							`{"resultType":"complete","ttlMs":60000,"cacheScope":"private",%q:[%s]%s}`,
							r.field, item, r.cursors[page]))}, nil
					case r != nil && method == completionMethod:
						r.completions.Add(1)
						return &mcp.CompleteResult{Completion: mcp.CompletionResultDetails{Values: []string{"later-page"}}}, nil
					default:
						return next(ctx, method, req)
					}
				}
			})
			factory := func(*http.Request) *mcp.Server { return s }
			var handler http.Handler = mcp.NewStreamableHTTPHandler(factory, &mcp.StreamableHTTPOptions{Stateless: out.version == incomingStatelessVersion})
			if out.mode == "sse" {
				handler = mcp.NewSSEHandler(factory, nil)
			}
			up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				if req.Method == http.MethodPost {
					body, err := io.ReadAll(req.Body)
					var message struct {
						Method string
						Params map[string]json.RawMessage
					}
					if err != nil || json.Unmarshal(body, &message) != nil {
						t.Error("invalid SDK request")
						w.WriteHeader(http.StatusBadRequest)
						return
					}
					req.Body = io.NopCloser(bytes.NewReader(body))
					if r := current.Load(); r != nil && message.Method == r.method {
						select {
						case r.requests <- string(message.Params["cursor"]):
						default:
							t.Error("unexpected upstream POST")
						}
					}
				}
				handler.ServeHTTP(w, req)
			}))
			t.Cleanup(up.Close)
			db, owner, _ := incomingTestCore(t)
			u := featureTestUpstream(t, db, owner, out.transport, up.URL)
			g := incomingGrant(t, db, owner, "token", false, core.Policy{
				Upstreams: map[string]core.Selection{u.ID: {ResourcesAndPrompts: true}},
			})
			proxy := httptest.NewServer(NewMCPHandler(CoreBackend{DB: db}, ""))
			t.Cleanup(proxy.Close)
			cs := incomingMCPClient(t, proxy.URL+"/mcp", g.Secret, "streamable-2026", nil)
			const resource = `{"name":"document","uri":"docs://host/document"}`
			const template = `{"name":"document","uriTemplate":"` + completionTestTemplate + `"}`
			const prompt = `{"name":"` + featureTestPrompt + `","arguments":[{"name":"arg"},{"name":"previous"}]}`
			ops := []struct {
				name, method, field, item, want string
				call                            func() (mcp.Result, error)
			}{
				{"resources", "resources/list", "resources", resource, incomingResourceScheme(u.ID) + "docs://host/document",
					func() (mcp.Result, error) { return cs.ListResources(t.Context(), nil) }},
				{"templates", "resources/templates/list", "resourceTemplates", template, incomingResourceScheme(u.ID) + completionTestTemplate,
					func() (mcp.Result, error) { return cs.ListResourceTemplates(t.Context(), nil) }},
				{"prompts", "prompts/list", "prompts", prompt, testCompletionParams(u.ID, featureTestPrompt).Ref.Name,
					func() (mcp.Result, error) { return cs.ListPrompts(t.Context(), nil) }},
				{"complete-resource", "resources/templates/list", "resourceTemplates", template, "later-page", func() (mcp.Result, error) {
					return cs.Complete(t.Context(), testTemplateCompletionParams(incomingResourceScheme(u.ID)+completionTestTemplate))
				}},
				{"complete-prompt", "prompts/list", "prompts", prompt, "later-page", func() (mcp.Result, error) {
					return cs.Complete(t.Context(), testCompletionParams(u.ID, featureTestPrompt))
				}},
			}
			for _, op := range ops {
				scenarios := []scenario{
					{"empty-then-opaque", []string{empty, `,"nextCursor":` + opaque, ""}, []string{"", `""`, opaque}, false},
					{"opaque-then-empty", []string{`,"nextCursor":` + opaque, empty, ""}, []string{"", opaque, `""`}, false},
					{"absent", []string{""}, []string{""}, false},
					{"loop", []string{empty, empty}, []string{"", `""`}, true},
					{"null", []string{empty, `,"nextCursor":null`}, []string{"", `""`}, true},
					{"number", []string{empty, `,"nextCursor":17`}, []string{"", `""`}, true},
					{"duplicate", []string{empty, `,"nextCursor":"","next\u0043ursor":"later"`}, []string{"", `""`}, true},
					{"extension-only", []string{`,"NextCursor":{"extension":true}`}, []string{""}, false},
					{"exact-with-extension", []string{empty + `,"NextCursor":"extension"`, ""}, []string{"", `""`}, false},
				}
				if op.name == "complete-prompt" {
					scenarios = append(scenarios, scenario{"matched-before-next-page", []string{empty}, []string{""}, false})
				}
				for _, tc := range scenarios {
					t.Run(op.name+"/"+tc.name, func(t *testing.T) {
						r := &run{scenario: tc, method: op.method, field: op.field, item: op.item,
							complete: strings.HasPrefix(op.name, "complete-"), requests: make(chan string, len(tc.wire))}
						current.Store(r)
						result, err := op.call()
						data, marshalErr := json.Marshal(result)
						var wantCompletions int32
						if tc.wantFail {
							var rpc *jsonrpc.Error
							if !errors.As(err, &rpc) || rpc.Code != jsonrpc.CodeInternalError || string(data) != "null" {
								t.Fatalf("expected error without partial result, got %s, %v", data, err)
							}
						} else {
							want, _ := json.Marshal(op.want)
							if err != nil || marshalErr != nil || !bytes.Contains(data, want) {
								t.Fatalf("expected later result %s, got %s, %v", want, data, err)
							}
							if r.complete {
								wantCompletions = 1
							}
						}
						if r.completions.Load() != wantCompletions {
							t.Fatal("unexpected upstream completion count", r.completions.Load())
						}
						var actual []string
						for len(r.requests) > 0 {
							actual = append(actual, <-r.requests)
						}
						if !slices.Equal(actual, tc.wire) {
							t.Fatalf("wire cursors %q, want %q", actual, tc.wire)
						}
					})
				}
			}
		})
	}
}
