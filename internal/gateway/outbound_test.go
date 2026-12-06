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
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func outboundLocal(ctx context.Context) (NetworkPolicy, error) {
	return NetworkPolicy{Allowed: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}}, nil
}

func TestOriginalToolPageUsesProtocolFieldCase(t *testing.T) {
	raw := json.RawMessage(`{"tools":[{"name":"actual"}],"Tools":[{"name":"extension"}],"NextCursor":"extension"}`)
	tools, next, err := originalToolPage(raw)
	if err != nil || next != nil || len(tools) != 1 || string(tools[0]) != `{"name":"actual"}` {
		t.Fatal("tools differed from the SDK-validated field")
	}
}

func TestOutboundCatalogEmptyCursor(t *testing.T) {
	opaqueCursor := " opaque:/+\"雪 "
	opaqueJSON, err := json.Marshal(opaqueCursor)
	if err != nil {
		t.Fatal(err)
	}
	const empty = `,"nextCursor":""`
	opaque := `,"nextCursor":` + string(opaqueJSON)
	for _, transport := range []struct{ mode, version string }{
		{"streamable", "2026-07-28"},
		{"streamable", "2025-11-25"},
		{"sse", "2025-11-25"},
	} {
		for _, tc := range []struct {
			name            string
			responseCursors []string
			requestCursors  []string
			fails           bool
		}{
			{"empty-then-opaque", []string{empty, opaque, ""}, []string{"", `""`, string(opaqueJSON)}, false},
			{"opaque-then-empty", []string{opaque, empty, ""}, []string{"", string(opaqueJSON), `""`}, false},
			{"missing", []string{""}, []string{""}, false},
			{"repeated-empty", []string{empty, empty}, []string{"", `""`}, true},
			{"null", []string{empty, `,"nextCursor":null`}, []string{"", `""`}, true},
			{"number", []string{empty, `,"nextCursor":17`}, []string{"", `""`}, true},
			{"duplicate", []string{empty, `,"nextCursor":"","next\u0043ursor":"next"`}, []string{"", `""`}, true},
		} {
			t.Run(transport.mode+"/"+transport.version+"/"+tc.name, func(t *testing.T) {
				s := mcp.NewServer(implementation, &mcp.ServerOptions{
					Capabilities:              &mcp.ServerCapabilities{Tools: &mcp.ToolCapabilities{}},
					SupportedProtocolVersions: []string{transport.version},
				})
				var pages atomic.Int32
				s.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
					return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
						if method != "tools/list" {
							return next(ctx, method, req)
						}
						page := int(pages.Add(1)) - 1
						if page >= len(tc.responseCursors) {
							t.Error("unexpected catalog request")
							return nil, errors.New("unexpected catalog request")
						}
						return &incomingRawFeature{raw: json.RawMessage(fmt.Sprintf(
							`{"resultType":"complete","ttlMs":60000,"cacheScope":"private","tools":[{"name":"tool-%d","inputSchema":{"type":"object"}}]%s}`,
							page, tc.responseCursors[page]))}, nil
					}
				})
				factory := func(*http.Request) *mcp.Server { return s }
				modern := transport.version == "2026-07-28"
				var handler http.Handler = mcp.NewStreamableHTTPHandler(factory, &mcp.StreamableHTTPOptions{Stateless: modern})
				if transport.mode == "sse" {
					handler = mcp.NewSSEHandler(factory, nil)
				}
				type wireRequest struct {
					cursor, id, session, endpoint string
				}
				requests := make(chan wireRequest, len(tc.requestCursors))
				up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.Method == http.MethodPost {
						var message struct {
							Method string
							ID     json.RawMessage
							Params map[string]json.RawMessage
						}
						body, err := io.ReadAll(r.Body)
						if err != nil || json.Unmarshal(body, &message) != nil {
							t.Error("malformed SDK request")
							w.WriteHeader(http.StatusBadRequest)
							return
						}
						r.Body = io.NopCloser(bytes.NewReader(body))
						if message.Method == "tools/list" {
							if modern {
								var meta map[string]json.RawMessage
								if json.Unmarshal(message.Params["_meta"], &meta) != nil || string(meta[mcp.MetaKeyProtocolVersion]) != `"2026-07-28"` ||
									meta[mcp.MetaKeyClientInfo] == nil || meta[mcp.MetaKeyClientCapabilities] == nil || r.Header.Get("Mcp-Method") != "tools/list" {
									t.Error("lost modern method header or metadata")
								}
							} else if r.Header.Get("Mcp-Protocol-Version") != transport.version {
								t.Error("lost negotiated protocol version")
							}
							select {
							case requests <- wireRequest{string(message.Params["cursor"]), string(message.ID), r.Header.Get("Mcp-Session-Id"), r.URL.RequestURI()}:
							default:
								t.Error("unexpected catalog request on the wire")
							}
						}
					}
					handler.ServeHTTP(w, r)
				}))
				defer up.Close()

				got, err := Catalog(t.Context(), HTTPClient(outboundLocal), Upstream{URL: up.URL, Transport: transport.mode})
				if tc.fails {
					if err != errUpstream || got != nil {
						t.Fatalf("partial catalog returned: %q, %v", got, err)
					}
				} else if err != nil || len(got) != len(tc.responseCursors) {
					t.Fatalf("expected complete catalog: %q, %v", got, err)
				} else {
					for i, tool := range got {
						if !strings.Contains(string(tool), fmt.Sprintf(`"name":"tool-%d"`, i)) {
							t.Fatalf("wrong tool on page %d: %s", i, tool)
						}
					}
				}
				var cursors, ids []string
				var first wireRequest
				for len(requests) > 0 {
					r := <-requests
					if len(ids) == 0 {
						first = r
					}
					if r.id == "" || slices.Contains(ids, r.id) || r.session != first.session || r.endpoint != first.endpoint {
						t.Fatal("invalid request ID or changed catalog session")
					}
					if !modern && transport.mode == "streamable" && r.session == "" {
						t.Error("legacy Streamable HTTP request lost its session ID")
					}
					ids = append(ids, r.id)
					cursors = append(cursors, r.cursor)
				}
				if !slices.Equal(cursors, tc.requestCursors) {
					t.Fatalf("wire cursors %q, want %q", cursors, tc.requestCursors)
				}
				t.Logf("wire requests: %+q", cursors)
			})
		}
	}
}

func TestLegacyStreamableCatalogProtocolHeaderAndCursorBudget(t *testing.T) {
	s := mcp.NewServer(implementation, &mcp.ServerOptions{Capabilities: &mcp.ServerCapabilities{Tools: &mcp.ToolCapabilities{}}, SupportedProtocolVersions: []string{"2025-06-18"}})
	var pages atomic.Int32
	s.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, r mcp.Request) (mcp.Result, error) {
			if method != "tools/list" {
				return next(ctx, method, r)
			}
			if r.GetExtra().Header.Get("Mcp-Protocol-Version") != "2025-06-18" {
				t.Error("lost negotiated version header")
			}
			pages.Add(1)
			return &mcp.ListToolsResult{Tools: []*mcp.Tool{}, NextCursor: strings.Repeat("c", 500)}, nil
		}
	})
	up := httptest.NewServer(mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return s }, nil))
	defer up.Close()
	if got, err := readCatalog(t.Context(), HTTPClient(outboundLocal), Upstream{URL: up.URL, Transport: "streamable"}, 256); err != errUpstream || got != nil || pages.Load() != 1 {
		t.Fatalf("cursor budget pages=%d err=%v", pages.Load(), err)
	}
}

func twoToolsServer() *mcp.Server {
	s := mcp.NewServer(implementation, &mcp.ServerOptions{PageSize: 1})
	for _, name := range []string{"a", "b"} {
		mcp.AddTool(s, &mcp.Tool{Name: name}, func(context.Context, *mcp.CallToolRequest, struct{}) (*mcp.CallToolResult, any, error) {
			return &mcp.CallToolResult{}, nil, nil
		})
	}
	return s
}

func TestOutboundCatalogTransports(t *testing.T) {
	for _, transport := range []string{"streamable", "sse"} {
		for _, mode := range []string{transport, "auto"} {
			t.Run(transport+"/"+mode, func(t *testing.T) {
				s := twoToolsServer()
				var lists atomic.Int32
				s.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
					return func(ctx context.Context, m string, r mcp.Request) (mcp.Result, error) {
						result, err := next(ctx, m, r)
						if m == "tools/list" && err == nil {
							lists.Add(1)
							page := result.(*mcp.ListToolsResult)
							tool := *page.Tools[0]
							tool.InputSchema = json.RawMessage(`{"type":"object","properties":{"n":{"const":9007199254740993}}}`)
							page.Tools[0] = &tool
						}
						return result, err
					}
				})
				factory := func(*http.Request) *mcp.Server { return s }
				var handler http.Handler = mcp.NewStreamableHTTPHandler(factory, nil)
				if transport == "sse" {
					handler = mcp.NewSSEHandler(factory, nil)
				}
				headers := map[string]string{}
				if mode == "auto" {
					headers["X-Test-Key"] = "test-only"
				} else if mode == "sse" {
					headers["Authorization"] = "Bearer example-only"
				}
				up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.Header.Get("X-Test-Key") != headers["X-Test-Key"] || r.Header.Get("Authorization") != headers["Authorization"] {
						t.Error("wrong credentials")
						w.WriteHeader(403)
						return
					}
					handler.ServeHTTP(w, r)
				}))
				defer up.Close()
				u := Upstream{Transport: mode, URL: up.URL, Headers: headers}
				c := HTTPClient(outboundLocal)
				if err := Probe(t.Context(), c, u); err != nil || lists.Load() != 0 {
					t.Fatal("probe listed tools", err)
				}
				items, err := Catalog(t.Context(), c, u)
				if err != nil || len(items) != 2 || lists.Load() != 2 {
					t.Fatalf("pages %d; tools %d; err %v", lists.Load(), len(items), err)
				}
				for _, tool := range items {
					if !strings.Contains(string(tool), "9007199254740993") {
						t.Fatal("schema lost exact integer")
					}
				}
			})
		}
	}
}

func TestOutboundCatalogNetworkPolicyDenied(t *testing.T) {
	for _, mode := range []string{"auto", "streamable", "sse"} {
		t.Run(mode, func(t *testing.T) {
			var allowed atomic.Bool
			var reached atomic.Int32
			var reachedGET atomic.Int32
			var redirected atomic.Int32
			up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				reached.Add(1)
				switch r.URL.Path {
				case "/redirect":
					allowed.Store(false)
					http.Redirect(w, r, "/target?key=fixture-target-secret", http.StatusTemporaryRedirect)
				case "/target":
					redirected.Add(1)
				case "/legacy":
					if r.Method == http.MethodGet {
						reachedGET.Add(1)
					}
					http.Error(w, "fixture error", http.StatusMethodNotAllowed)
				default:
					http.Error(w, ErrNetworkPolicyDenied.Error(), http.StatusForbidden)
				}
			}))
			t.Cleanup(up.Close)
			client := HTTPClient(func(ctx context.Context) (NetworkPolicy, error) {
				if allowed.Load() {
					return outboundLocal(ctx)
				}
				return NetworkPolicy{}, nil
			})
			check := func(path string, want error) {
				t.Helper()
				items, err := Catalog(t.Context(), client, Upstream{Transport: mode, URL: up.URL + path + "?key=fixture-secret"})
				if err != want || items != nil {
					t.Fatalf("%s: want sanitized error %q, got %v", path, want, err)
				}
			}
			check("/", ErrNetworkPolicyDenied)
			if reached.Load() != 0 {
				t.Fatal("policy denial reached the server")
			}
			allowed.Store(true)
			check("/", errUpstream)
			check("/redirect", ErrNetworkPolicyDenied)
			if redirected.Load() != 0 {
				t.Fatal("redirect ignored the new policy")
			}
			if mode == "auto" {
				allowed.Store(true)
				transport := client.Transport
				var fallbacks atomic.Int32
				client.Transport = transportFunc(func(r *http.Request) (*http.Response, error) {
					if r.Method == http.MethodGet {
						fallbacks.Add(1)
						allowed.Store(false)
					}
					return transport.RoundTrip(r)
				})
				check("/legacy", ErrNetworkPolicyDenied)
				if fallbacks.Load() != 1 || reachedGET.Load() != 0 {
					t.Fatal("legacy fallback did not perform exactly one denied GET")
				}
			}
		})
	}
}

func TestOutboundCatalogNetworkPolicyDeniedOnLaterPage(t *testing.T) {
	for _, mode := range []string{"streamable", "sse"} {
		t.Run(mode, func(t *testing.T) {
			var allowed atomic.Bool
			var pages atomic.Int32
			allowed.Store(true)
			server := twoToolsServer()
			server.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
				return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
					result, err := next(ctx, method, req)
					if method == "tools/list" && pages.Add(1) == 1 {
						allowed.Store(false)
					}
					return result, err
				}
			})
			factory := func(*http.Request) *mcp.Server { return server }
			var handler http.Handler = mcp.NewStreamableHTTPHandler(factory, nil)
			if mode == "sse" {
				handler = mcp.NewSSEHandler(factory, nil)
			}
			up := httptest.NewServer(handler)
			t.Cleanup(up.Close)
			client := HTTPClient(func(ctx context.Context) (NetworkPolicy, error) {
				if allowed.Load() {
					return outboundLocal(ctx)
				}
				return NetworkPolicy{}, nil
			})
			items, err := Catalog(t.Context(), client, Upstream{Transport: mode, URL: up.URL})
			if items != nil || err != ErrNetworkPolicyDenied || pages.Load() != 1 {
				t.Fatalf("got %d tools and %v after %d delivered requests", len(items), err, pages.Load())
			}
		})
	}
}

func TestOutboundCredentialsStayAtOrigin(t *testing.T) {
	var reached atomic.Bool
	dst := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached.Store(true) }))
	defer dst.Close()
	src := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, dst.URL, 307) }))
	defer src.Close()
	for _, mode := range []string{"auto", "streamable", "sse"} {
		u := Upstream{URL: src.URL + "?example=test-only", Transport: mode, Headers: map[string]string{"X-Test-Key": "example-only"}}
		if _, err := Catalog(t.Context(), HTTPClient(outboundLocal), u); err != errUpstream || reached.Load() {
			t.Fatalf("cross-origin %s", mode)
		}
	}
	for _, key := range []string{"Mcp-Session-Id", "TE", "Proxy-Authorization", "Connection", "Host", "Transfer-Encoding", "Forwarded", "x-forwarded-host", "X-Bad\nHeader"} {
		if _, err := configuredHeaders(map[string]string{key: "value"}); err == nil {
			t.Errorf("accepted %q", key)
		}
	}
}

func TestCatalogRejectsOversizedSingleResponse(t *testing.T) {
	padding := strings.Repeat("x", maxResponseSize)
	for _, mode := range []string{"json", "streamable", "sse"} {
		t.Run(mode, func(t *testing.T) {
			s := twoToolsServer()
			s.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
				return func(ctx context.Context, method string, r mcp.Request) (mcp.Result, error) {
					if method == "tools/list" {
						return &mcp.ListToolsResult{Meta: mcp.Meta{"padding": padding}, Tools: []*mcp.Tool{}}, nil
					}
					return next(ctx, method, r)
				}
			})
			factory := func(*http.Request) *mcp.Server { return s }
			var h http.Handler = mcp.NewStreamableHTTPHandler(factory, &mcp.StreamableHTTPOptions{JSONResponse: mode == "json"})
			transport := "streamable"
			if mode == "sse" {
				h = mcp.NewSSEHandler(factory, nil)
				transport = "sse"
			}
			up := httptest.NewServer(h)
			defer up.Close()
			tools, err := Catalog(t.Context(), HTTPClient(outboundLocal), Upstream{URL: up.URL, Transport: transport})
			if err != errUpstream || tools != nil {
				t.Fatalf("oversized page accepted, tools=%d err=%v", len(tools), err)
			}
		})
	}
}

func TestOutboundIncompleteList(t *testing.T) {
	for _, bad := range []string{"error", "duplicate", "missing", "filtered", "cursor"} {
		t.Run(bad, func(t *testing.T) {
			s := twoToolsServer()
			s.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
				return func(ctx context.Context, m string, r mcp.Request) (mcp.Result, error) {
					if m != "tools/list" {
						return next(ctx, m, r)
					}
					item := &mcp.Tool{Name: "a", InputSchema: map[string]any{"type": "object"}}
					first := r.(*mcp.ListToolsRequest).Params.Cursor == ""
					if first {
						return &mcp.ListToolsResult{Tools: []*mcp.Tool{item}, NextCursor: "page2"}, nil
					}
					switch bad {
					case "error":
						return nil, errors.New("private upstream detail")
					case "duplicate":
						return &mcp.ListToolsResult{Tools: []*mcp.Tool{item}}, nil
					case "missing":
						return &mcp.ListToolsResult{}, nil
					case "filtered":
						return &mcp.ListToolsResult{Tools: []*mcp.Tool{nil}}, nil
					default:
						return &mcp.ListToolsResult{Tools: []*mcp.Tool{}, NextCursor: "page2"}, nil
					}
				}
			})
			up := httptest.NewServer(mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return s }, nil))
			defer up.Close()
			if got, err := Catalog(t.Context(), HTTPClient(outboundLocal), Upstream{URL: up.URL, Transport: "streamable"}); err != errUpstream || got != nil {
				t.Fatalf("partial catalog %v %v", got, err)
			}
		})
	}
}
