package gateway

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"golang.org/x/time/rate"
	"mcp-bridge/internal/core"
)

type completionFixture struct {
	lists, completions atomic.Int32
	afterList          atomic.Pointer[func()]
	result             atomic.Pointer[incomingRawFeature]
	failure            atomic.Pointer[jsonrpc.Error]
	value              atomic.Pointer[string]
	templatePage       atomic.Pointer[incomingRawFeature]
	afterFirstPage     atomic.Pointer[func()]
	withoutContext     atomic.Bool
}

const completionTestTemplate = "docs://[::1]/p%2Fq{/section:3}{?query*,previous.id,%6Eame}#bookmark"

func newCompletionFixture(t *testing.T, mode, version string, supported bool) (*completionFixture, string) {
	t.Helper()
	f := new(completionFixture)
	caps := &mcp.ServerCapabilities{Prompts: &mcp.PromptCapabilities{}, Resources: &mcp.ResourceCapabilities{}}
	if supported {
		caps.Completions = &mcp.CompletionCapabilities{}
	}
	s := mcp.NewServer(implementation, &mcp.ServerOptions{Capabilities: caps})
	s.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
			switch r := req.(type) {
			case *mcp.ListPromptsRequest:
				f.lists.Add(1)
				if r.Params.Cursor == "" {
					return &mcp.ListPromptsResult{Prompts: []*mcp.Prompt{}, NextCursor: "next"}, nil
				}
				if hook := f.afterList.Swap(nil); hook != nil {
					(*hook)()
				}
				return &mcp.ListPromptsResult{Prompts: []*mcp.Prompt{{Name: featureTestPrompt,
					Arguments: []*mcp.PromptArgument{{Name: "arg"}, {Name: "previous"}},
				}}}, nil
			case *mcp.ListResourceTemplatesRequest:
				f.lists.Add(1)
				if r.Params.Cursor == "" {
					if hook := f.afterFirstPage.Swap(nil); hook != nil {
						(*hook)()
					}
					return &mcp.ListResourceTemplatesResult{ResourceTemplates: []*mcp.ResourceTemplate{}, NextCursor: "next"}, nil
				}
				if r.Params.Cursor != "next" {
					t.Error("template cursor lost")
				}
				if hook := f.afterList.Swap(nil); hook != nil {
					(*hook)()
				}
				if page := f.templatePage.Load(); page != nil {
					return page, nil
				}
				return &mcp.ListResourceTemplatesResult{ResourceTemplates: []*mcp.ResourceTemplate{{Name: "document", URITemplate: completionTestTemplate}}}, nil
			case *mcp.CompleteRequest:
				f.completions.Add(1)
				f.value.Store(&r.Params.Argument.Value)
				valid := r.ProtocolVersion() == version
				if r.Params.Ref.Type == "ref/resource" {
					valid = valid && r.Params.Ref.URI == completionTestTemplate && r.Params.Ref.Name == "" &&
						r.Params.Argument.Name == "%6Eame"
				} else {
					valid = valid && r.Params.Ref.Type == "ref/prompt" && r.Params.Ref.Name == featureTestPrompt &&
						r.Params.Argument.Name == "arg"
				}
				switch {
				case f.withoutContext.Load():
					valid = valid && r.Params.Context == nil
				case r.Params.Context == nil:
					valid = false
				case r.Params.Ref.Type == "ref/resource":
					args := r.Params.Context.Arguments
					valid = valid && args["previous.id"] == "sample" && args["query"] == "one/two" && len(args) == 2
				default:
					valid = valid && r.Params.Context.Arguments["previous"] == "sample"
				}
				if !valid {
					t.Error("completion lost its independent version or scoped parameters")
				}
				if failure, _ := r.Params.Meta["fixture-error"].(bool); failure {
					t.Error("incoming metadata reached upstream")
				}
				if result := f.result.Swap(nil); result != nil {
					return result, nil
				}
				if failure := f.failure.Swap(nil); failure != nil {
					return nil, failure
				}
				return &mcp.CompleteResult{Completion: mcp.CompletionResultDetails{Values: []string{"prefix", "preset"}, Total: 3, HasMore: true}}, nil
			}
			return next(ctx, method, req)
		}
	})
	factory := func(*http.Request) *mcp.Server { return s }
	var handler http.Handler = mcp.NewStreamableHTTPHandler(factory, &mcp.StreamableHTTPOptions{Stateless: mode == "streamable-2026"})
	if mode == "sse" {
		handler = mcp.NewSSEHandler(factory, nil)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer sample-outgoing" {
			t.Error("incorrect upstream credentials")
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		handler.ServeHTTP(w, r)
	}))
	t.Cleanup(server.Close)
	return f, server.URL
}

func testCompletionParams(upstream, name string) *mcp.CompleteParams {
	return &mcp.CompleteParams{
		Ref:      &mcp.CompleteReference{Type: "ref/prompt", Name: incomingNamespace(upstream) + base64.RawURLEncoding.EncodeToString([]byte(name))},
		Argument: mcp.CompleteParamsArgument{Name: "arg", Value: "pre"},
		Context:  &mcp.CompleteContext{Arguments: map[string]string{"previous": "sample"}},
		Meta:     mcp.Meta{"fixture-error": true},
	}
}

func testTemplateCompletionParams(uri string) *mcp.CompleteParams {
	return &mcp.CompleteParams{
		Ref:      &mcp.CompleteReference{Type: "ref/resource", URI: uri},
		Argument: mcp.CompleteParamsArgument{Name: "%6Eame", Value: "pre"},
		Context:  &mcp.CompleteContext{Arguments: map[string]string{"previous.id": "sample", "query": "one/two"}},
		Meta:     mcp.Meta{"fixture-error": true},
	}
}

func TestIncomingResourceCompletionTransports(t *testing.T) {
	for _, out := range []struct{ mode, transport, version string }{
		{"streamable-2026", "streamable", incomingStatelessVersion},
		{"streamable-2025", "streamable", "2025-11-25"},
		{"sse", "sse", "2025-11-25"},
	} {
		t.Run(out.mode, func(t *testing.T) {
			db, owner, _ := incomingTestCore(t)
			fixture, endpoint := newCompletionFixture(t, out.mode, out.version, true)
			u := featureTestUpstream(t, db, owner, out.transport, endpoint)
			g := incomingGrant(t, db, owner, "link", false, core.Policy{Upstreams: map[string]core.Selection{u.ID: {ResourcesAndPrompts: true}}})
			proxy := httptest.NewServer(NewMCPHandler(CoreBackend{DB: db}, ""))
			t.Cleanup(proxy.Close)
			for _, in := range []string{"streamable-2026", "streamable-2025", "sse", "sse-2025"} {
				cs := incomingMCPClient(t, proxy.URL+"/mcp/"+g.Secret, "", in, nil)
				if (cs.InitializeResult().Capabilities.Completions != nil) != (in != "sse") {
					t.Fatal("unexpected completion capability for", in)
				}
				listed, err := cs.ListResourceTemplates(t.Context(), nil)
				if err != nil || len(listed.ResourceTemplates) != 1 || listed.ResourceTemplates[0].URITemplate != incomingResourceScheme(u.ID)+completionTestTemplate {
					t.Fatal("expected exact namespaced template", listed, err)
				}
				if out.version != incomingStatelessVersion {
					fixture.result.Store(&incomingRawFeature{raw: json.RawMessage(`{"completion":{"values":["prefix","preset"],"total":3,"hasMore":true}}`)})
				}
				params := testTemplateCompletionParams(listed.ResourceTemplates[0].URITemplate)
				fixture.withoutContext.Store(in == "sse")
				if in == "sse" {
					params.Context = nil
				}
				result, err := cs.Complete(t.Context(), params)
				if err != nil || result == nil || strings.Join(result.Completion.Values, ",") != "prefix,preset" ||
					result.Completion.Total != 3 || !result.Completion.HasMore ||
					(result.Meta[mcp.MetaKeyServerInfo] != nil) != (in == "streamable-2026") {
					t.Fatal("completion result lost", result, err)
				}
			}
			if fixture.lists.Load() != 16 || fixture.completions.Load() != 4 {
				t.Fatal("template catalogue was not verified once per completion")
			}
		})
	}
}

func TestIncomingResourceCompletionScope(t *testing.T) {
	db, owner, other := incomingTestCore(t)
	fixture, endpoint := newCompletionFixture(t, "streamable-2026", incomingStatelessVersion, true)
	u := featureTestUpstream(t, db, owner, "streamable", endpoint)
	foreign := featureTestUpstream(t, db, other, "streamable", endpoint)
	unsupported, unsupportedEndpoint := newCompletionFixture(t, "streamable-2026", incomingStatelessVersion, false)
	none := featureTestUpstream(t, db, owner, "streamable", unsupportedEndpoint)
	policy := core.Policy{Upstreams: map[string]core.Selection{u.ID: {ResourcesAndPrompts: true}, none.ID: {ResourcesAndPrompts: true}}}
	allowed := incomingGrant(t, db, owner, "token", false, policy)
	toolsOnly := incomingGrant(t, db, owner, "token", false, core.Policy{All: true})
	proxy := httptest.NewServer(NewMCPHandler(CoreBackend{DB: db}, ""))
	t.Cleanup(proxy.Close)
	a := incomingMCPClient(t, proxy.URL+"/mcp", allowed.Secret, "streamable-2026", nil)
	b := incomingMCPClient(t, proxy.URL+"/mcp", toolsOnly.Secret, "streamable-2026", nil)
	assertError := func(cs *mcp.ClientSession, p *mcp.CompleteParams, code int64) {
		t.Helper()
		_, err := cs.Complete(t.Context(), p)
		var rpc *jsonrpc.Error
		if !errors.As(err, &rpc) || rpc.Code != code || len(rpc.Data) != 0 {
			t.Fatalf("expected clean completion error %d, got %v", code, err)
		}
	}
	p := testTemplateCompletionParams(incomingResourceScheme(u.ID) + completionTestTemplate)
	assertError(b, p, jsonrpc.CodeInvalidParams)
	assertError(a, testTemplateCompletionParams(incomingResourceScheme(foreign.ID)+completionTestTemplate), jsonrpc.CodeInvalidParams)
	assertError(a, testTemplateCompletionParams(incomingResourceScheme(u.ID)+"{scheme}://host/{%6Eame}"), jsonrpc.CodeInvalidParams)
	assertError(a, testTemplateCompletionParams(incomingResourceScheme(none.ID)+completionTestTemplate), jsonrpc.CodeMethodNotFound)
	if fixture.lists.Load() != 0 || unsupported.lists.Load() != 0 {
		t.Fatal("unauthorized, unrepresentable or unsupported target reached catalog")
	}
	assertError(a, testTemplateCompletionParams(incomingResourceScheme(u.ID)+"docs://hidden/{%6Eame}"), jsonrpc.CodeInvalidParams)
	assertError(a, testTemplateCompletionParams(incomingResourceScheme(u.ID)+"docs://[::1]/p%2Fq?name=preset#bookmark"), jsonrpc.CodeInvalidParams)
	wrong := *p
	wrong.Argument.Name = "name"
	assertError(a, &wrong, jsonrpc.CodeInvalidParams)
	wrong = *p
	wrong.Argument.Name = "%6eame"
	assertError(a, &wrong, jsonrpc.CodeInvalidParams)
	wrong = *p
	wrong.Context = &mcp.CompleteContext{Arguments: map[string]string{"query*": "sample"}}
	assertError(a, &wrong, jsonrpc.CodeInvalidParams)

	const matchingTemplates = `"resourceTemplates":[{"name":"document","uriTemplate":"` + completionTestTemplate + `"}]`
	for _, raw := range []string{
		`{"resultType":"complete","resourceTemplates":[],"nextCursor":"next"}`,
		`{"resultType":"input_required",` + matchingTemplates + `}`,
		`{` + matchingTemplates + `}`,
		`{"resultType":"complete","resourceTemplates":[],"resourceTemplates":[]}`,
		`{"resultType":"complete","resourceTemplates":[{"name":"document","URITemplate":"docs://wrong/{arg}"}]}`,
		`{"resultType":"complete","resourceTemplates":[{"name":"a","uriTemplate":"docs://a/{arg}"},{"name":"b","uriTemplate":"docs://a/{arg}"}]}`,
	} {
		fixture.templatePage.Store(&incomingRawFeature{raw: json.RawMessage(raw)})
		assertError(a, p, jsonrpc.CodeInternalError)
	}
	fixture.templatePage.Store(&incomingRawFeature{raw: json.RawMessage(`{"resultType":"complete","resourceTemplates":[{"name":"malformed","uriTemplate":"docs://host/{%6Eame:0}"}]}`)})
	assertError(a, testTemplateCompletionParams(incomingResourceScheme(u.ID)+"docs://host/{%6Eame:0}"), jsonrpc.CodeInvalidParams)
	fixture.templatePage.Store(nil)

	revoke := func() {
		delete(allowed.Policy.Upstreams, u.ID)
		if _, err := db.SaveGrant(t.Context(), owner, allowed); err != nil {
			t.Error(err)
		}
	}
	before := fixture.lists.Load()
	fixture.afterFirstPage.Store(&revoke)
	assertError(a, p, jsonrpc.CodeInvalidParams)
	if fixture.lists.Load() != before+1 {
		t.Fatal("revocation after first page did not stop the next page")
	}
	allowed.Policy.Upstreams[u.ID] = core.Selection{ResourcesAndPrompts: true}
	if _, err := db.SaveGrant(t.Context(), owner, allowed); err != nil {
		t.Fatal(err)
	}
	fixture.afterList.Store(&revoke)
	assertError(a, p, jsonrpc.CodeInvalidParams)
	if fixture.completions.Load() != 0 || unsupported.completions.Load() != 0 || fixture.afterList.Load() != nil {
		t.Fatal("unadvertised, unsupported or revoked request reached completion")
	}
}

func TestIncomingPromptCompletionTransports(t *testing.T) {
	for _, out := range []struct{ mode, transport, version string }{
		{"streamable-2026", "streamable", incomingStatelessVersion},
		{"streamable-2025", "streamable", "2025-11-25"},
		{"sse", "sse", "2025-11-25"},
	} {
		t.Run(out.mode, func(t *testing.T) {
			db, owner, _ := incomingTestCore(t)
			fixture, endpoint := newCompletionFixture(t, out.mode, out.version, true)
			u := featureTestUpstream(t, db, owner, out.transport, endpoint)
			g := incomingGrant(t, db, owner, "link", false, core.Policy{
				Upstreams: map[string]core.Selection{u.ID: {ResourcesAndPrompts: true}},
			})
			proxy := httptest.NewServer(NewMCPHandler(CoreBackend{DB: db}, ""))
			t.Cleanup(proxy.Close)
			for _, in := range []string{"streamable-2026", "streamable-2025", "sse", "sse-2025"} {
				t.Run(in, func(t *testing.T) {
					cs := incomingMCPClient(t, proxy.URL+"/mcp/"+g.Secret, "", in, nil)
					p := testCompletionParams(u.ID, featureTestPrompt)
					if (cs.InitializeResult().Capabilities.Completions != nil) != (in != "sse") {
						t.Fatal("unexpected completion capability for", in)
					}
					fixture.withoutContext.Store(in == "sse")
					if in == "sse" {
						p.Context = nil
					}
					if out.version != incomingStatelessVersion {
						fixture.result.Store(&incomingRawFeature{raw: json.RawMessage(`{"completion":{"values":["prefix","preset"],"total":3,"hasMore":true}}`)})
					}
					result, err := cs.Complete(t.Context(), p)
					if value := fixture.value.Load(); err != nil || result == nil || strings.Join(result.Completion.Values, ",") != "prefix,preset" ||
						result.Completion.Total != 3 || !result.Completion.HasMore || value == nil || *value != "pre" {
						t.Fatal("completion result lost", err)
					}
					if (result.Meta[mcp.MetaKeyServerInfo] != nil) != (in == "streamable-2026") {
						t.Fatal("completion used wrong version envelope", result.Meta)
					}
				})
			}
			if fixture.completions.Load() != 4 || fixture.lists.Load() != 8 {
				t.Fatal("unexpected number of list or completion calls")
			}
		})
	}
}

func TestIncomingPromptCompletionScope(t *testing.T) {
	db, owner, other := incomingTestCore(t)
	fixture, endpoint := newCompletionFixture(t, "streamable-2026", incomingStatelessVersion, true)
	u := featureTestUpstream(t, db, owner, "streamable", endpoint)
	foreign := featureTestUpstream(t, db, other, "streamable", endpoint)
	unsupported, unsupportedEndpoint := newCompletionFixture(t, "streamable-2026", incomingStatelessVersion, false)
	none := featureTestUpstream(t, db, owner, "streamable", unsupportedEndpoint)
	allowed := incomingGrant(t, db, owner, "token", false, core.Policy{Upstreams: map[string]core.Selection{
		u.ID: {ResourcesAndPrompts: true}, none.ID: {ResourcesAndPrompts: true},
	}})
	toolsOnly := incomingGrant(t, db, owner, "token", false, core.Policy{All: true})
	proxy := httptest.NewServer(NewMCPHandler(CoreBackend{DB: db}, ""))
	t.Cleanup(proxy.Close)
	a := incomingMCPClient(t, proxy.URL+"/mcp", allowed.Secret, "streamable-2026", nil)
	b := incomingMCPClient(t, proxy.URL+"/mcp", toolsOnly.Secret, "streamable-2026", nil)
	assertError := func(cs *mcp.ClientSession, p *mcp.CompleteParams, code int64) {
		t.Helper()
		_, err := cs.Complete(t.Context(), p)
		var rpc *jsonrpc.Error
		if !errors.As(err, &rpc) || rpc.Code != code || len(rpc.Data) != 0 || strings.Contains(rpc.Message, "fixture secret") {
			t.Fatalf("expected clean completion error %d, got %v", code, err)
		}
	}
	assertError(b, testCompletionParams(u.ID, featureTestPrompt), jsonrpc.CodeInvalidParams)
	assertError(a, testCompletionParams(foreign.ID, featureTestPrompt), jsonrpc.CodeInvalidParams)
	resource := testCompletionParams(u.ID, featureTestPrompt)
	resource.Ref = &mcp.CompleteReference{Type: "ref/resource", URI: "test:resource"}
	assertError(a, resource, jsonrpc.CodeInvalidParams)
	assertError(a, testCompletionParams(none.ID, featureTestPrompt), jsonrpc.CodeMethodNotFound)
	if fixture.lists.Load() != 0 || unsupported.lists.Load() != 0 || unsupported.completions.Load() != 0 {
		t.Fatal("wrong grant or unsupported operation reached upstream methods")
	}
	assertError(a, testCompletionParams(u.ID, "hidden"), jsonrpc.CodeInvalidParams)
	unknownArg := testCompletionParams(u.ID, featureTestPrompt)
	unknownArg.Argument.Name = "unknown"
	assertError(a, unknownArg, jsonrpc.CodeInvalidParams)
	unknownContext := testCompletionParams(u.ID, featureTestPrompt)
	unknownContext.Context.Arguments["hidden"] = "sample"
	assertError(a, unknownContext, jsonrpc.CodeInvalidParams)
	revoke := func() {
		delete(allowed.Policy.Upstreams, u.ID)
		if _, err := db.SaveGrant(t.Context(), owner, allowed); err != nil {
			t.Error(err)
		}
	}
	fixture.afterList.Store(&revoke)
	assertError(a, testCompletionParams(u.ID, featureTestPrompt), jsonrpc.CodeInvalidParams)
	assertError(a, testCompletionParams(u.ID, featureTestPrompt), jsonrpc.CodeInvalidParams)
	if fixture.completions.Load() != 0 || fixture.afterList.Load() != nil {
		t.Fatal("unadvertised or revoked request reached completion handler")
	}
	allowed.Policy.Upstreams[u.ID] = core.Selection{ResourcesAndPrompts: true}
	if _, err := db.SaveGrant(t.Context(), owner, allowed); err != nil {
		t.Fatal(err)
	}
	for code, want := range map[int64]int64{
		jsonrpc.CodeInvalidParams:  jsonrpc.CodeInvalidParams,
		jsonrpc.CodeMethodNotFound: jsonrpc.CodeMethodNotFound,
		-32042:                     jsonrpc.CodeInternalError,
	} {
		fixture.failure.Store(&jsonrpc.Error{Code: code, Message: "fixture secret", Data: json.RawMessage(`"fixture secret"`)})
		assertError(a, testCompletionParams(u.ID, featureTestPrompt), want)
	}
}

func TestIncomingPromptCompletionBounds(t *testing.T) {
	db, owner, _ := incomingTestCore(t)
	fixture, endpoint := newCompletionFixture(t, "streamable-2026", incomingStatelessVersion, true)
	u := featureTestUpstream(t, db, owner, "streamable", endpoint)
	g := incomingGrant(t, db, owner, "token", false, core.Policy{Upstreams: map[string]core.Selection{u.ID: {ResourcesAndPrompts: true}}})
	handler := NewMCPHandler(CoreBackend{DB: db}, "")
	handler.(*incomingHandler).completionRate = rate.NewLimiter(0, 2)
	proxy := httptest.NewServer(handler)
	t.Cleanup(proxy.Close)
	cs := incomingMCPClient(t, proxy.URL+"/mcp", g.Secret, "streamable-2026", nil)
	p := testCompletionParams(u.ID, featureTestPrompt)
	fixture.result.Store(&incomingRawFeature{raw: json.RawMessage(`{"resultType":"complete","completion":{"values":[null]}}`)})
	if _, err := cs.Complete(t.Context(), p); err == nil || !strings.Contains(err.Error(), errIncomingFeature.Message) {
		t.Fatal("malformed suggestions accepted", err)
	}
	fixture.result.Store(&incomingRawFeature{raw: json.RawMessage(`{"resultType":"complete","completion":{"values":["first",` +
		strings.Repeat(`"middle",`, 99) + `"last"],"total":101,"hasMore":false}}`)})
	r, err := cs.Complete(t.Context(), p)
	if err != nil || len(r.Completion.Values) != 100 || r.Completion.Values[0] != "first" || r.Completion.Values[99] != "middle" ||
		r.Completion.Total != 101 || !r.Completion.HasMore {
		t.Fatal("suggestion limit changed order or pagination information", err)
	}
	if _, err := cs.Complete(t.Context(), p); err == nil || !strings.Contains(err.Error(), errCompletionRate.Message) {
		t.Fatal("completion limiter did not reject excess request", err)
	}
	if fixture.completions.Load() != 2 || fixture.lists.Load() != 4 {
		t.Fatal("rate-limited completion contacted upstream")
	}
	if _, err := cs.ListPrompts(t.Context(), nil); err != nil {
		t.Fatal("completion limiter affected other requests", err)
	}
}

func TestIncomingPromptCompletionWireFields(t *testing.T) {
	db, owner, _ := incomingTestCore(t)
	fixture, endpoint := newCompletionFixture(t, "streamable-2026", incomingStatelessVersion, true)
	u := featureTestUpstream(t, db, owner, "streamable", endpoint)
	g := incomingGrant(t, db, owner, "token", false, core.Policy{Upstreams: map[string]core.Selection{u.ID: {ResourcesAndPrompts: true}}})
	proxy := httptest.NewServer(NewMCPHandler(CoreBackend{DB: db}, ""))
	t.Cleanup(proxy.Close)
	mcpURL := proxy.URL + "/mcp"
	p := testCompletionParams(u.ID, featureTestPrompt)
	request := func(argument, context string) string {
		return `{"jsonrpc":"2.0","id":1,"method":"completion/complete","params":{"ref":{"type":"ref/prompt","name":"` + p.Ref.Name +
			`"},"argument":` + argument + `,"context":` + context +
			`,"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientInfo":{"name":"fixture","version":"1"},"io.modelcontextprotocol/clientCapabilities":{}}}}`
	}
	headers := map[string]string{"Mcp-Method": completionMethod, "Mcp-Protocol-Version": incomingStatelessVersion}
	const contextOK = `{"arguments":{"previous":"sample"}}`
	const emptyValue = `{"name":"arg","value":""}`
	for _, args := range []struct{ argument, context string }{
		{`{"name":"arg"}`, contextOK}, {`{"name":"arg","value":null}`, contextOK}, {`{"name":"arg","Value":"pre"}`, contextOK},
		{`{"name":"arg","value":"pre","value":""}`, contextOK}, {emptyValue, `null`}, {emptyValue, `{"arguments":null}`},
		{emptyValue, `{"arguments":{"previous":null}}`}, {emptyValue, `{"arguments":{"previous":"sample","previous":"duplicate"}}`},
	} {
		_, body := incomingHTTP(t, mcpURL, g.Secret, "", "", request(args.argument, args.context), headers)
		if !strings.Contains(body, `"code":-32602`) {
			t.Fatal("invalid completion fields did not yield invalid params", body)
		}
	}
	if fixture.lists.Load() != 0 || fixture.completions.Load() != 0 {
		t.Fatal("invalid request touched upstream methods")
	}
	resp, _ := incomingHTTP(t, mcpURL, "", "", "", request(emptyValue, contextOK), headers)
	if resp.StatusCode != http.StatusUnauthorized || fixture.lists.Load() != 0 {
		t.Fatal("completion bypassed authentication", resp.StatusCode)
	}
	_, body := incomingHTTP(t, mcpURL, g.Secret, "", "", request(emptyValue, contextOK), headers)
	if !strings.Contains(body, `"resultType":"complete"`) || !strings.Contains(body, `"values":["prefix","preset"]`) ||
		fixture.value.Load() == nil || *fixture.value.Load() != "" {
		t.Fatal("explicit empty completion value did not survive the bridge", body)
	}
	cs := incomingMCPClient(t, mcpURL, g.Secret, "streamable-2026", nil)
	for _, raw := range []string{
		`{"completion":{"values":["missing resultType"]}}`,
		`{"resultType":null,"completion":{"values":[]}}`,
		`{"resultType":"complete","resultType":"complete","completion":{"values":[]}}`,
		`{"resultType":"complete","completion":{"Values":["wrong case"]}}`,
		`{"resultType":"complete","completion":{"values":[],"values":[]}}`,
		`{"resultType":"complete","completion":{"values":[],"total":null}}`,
		`{"resultType":"complete","completion":{"values":[],"total":-1}}`,
		`{"resultType":"complete","completion":{"values":[],"hasMore":null}}`,
		`{"resultType":"complete","completion":{"values":[],"hasMore":"false"}}`,
	} {
		fixture.result.Store(&incomingRawFeature{raw: json.RawMessage(raw)})
		_, err := cs.Complete(t.Context(), p)
		var rpc *jsonrpc.Error
		if !errors.As(err, &rpc) || rpc.Code != jsonrpc.CodeInternalError || len(rpc.Data) != 0 {
			t.Fatal("expected a clean upstream error for", raw, err)
		}
	}
	fixture.result.Store(&incomingRawFeature{raw: json.RawMessage(`{"resultType":"complete","completion":{"values":["exact"],"Values":["wrong case"]}}`)})
	r, err := cs.Complete(t.Context(), p)
	if err != nil || r == nil || strings.Join(r.Completion.Values, ",") != "exact" {
		t.Fatal("differently cased field changed the returned suggestions", r, err)
	}
}
