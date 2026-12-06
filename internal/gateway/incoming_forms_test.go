package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"mcp-bridge/internal/core"
)

const (
	testUpstreamFormState = "upstream-opaque-state"
	testFormNumber        = "9007199254740993"
)

type recordedFormCall struct {
	ID     json.RawMessage
	Params struct {
		InputResponses map[string]map[string]json.RawMessage
		RequestState   string
	}
}

type formFixture struct {
	db              *core.Core
	owner, other    string
	source, unused  core.Upstream
	token, sameUser core.Grant
	endpoint, alias string
	h               *incomingHandler
	mu              sync.Mutex
	calls           []recordedFormCall
}

func newFormFixture(t *testing.T) *formFixture {
	return newFormFixtureWithWire(t, true, "")
}

func newFormFixtureWithWire(t *testing.T, stateless bool, toolResult string) *formFixture {
	t.Helper()
	db, owner, other := incomingTestCore(t)
	f := &formFixture{db: db, owner: owner, other: other}
	s := mcp.NewServer(implementation, nil)
	s.AddTool(&mcp.Tool{Name: "allowed", InputSchema: json.RawMessage(`{"type":"object"}`)},
		func(_ context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			if req.Params.RequestState == testUpstreamFormState && len(req.Params.InputResponses) == 2 {
				return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "finished"}}}, nil
			}
			if !supportsToolForm(req.ClientCapabilities()) {
				return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "no-form"}}}, nil
			}
			return &mcp.CallToolResult{RequestState: testUpstreamFormState,
				InputRequests: mcp.InputRequestMap{
					"approval": &mcp.ElicitParams{Mode: "form", Message: "Approve the amount", Meta: mcp.Meta{"private": "strip-me"},
						RequestedSchema: json.RawMessage(`{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object","properties":{"amount":{"type":"integer","minimum":9007199254740993,"maximum":9007199254740993}},"required":["amount"]}`)},
					"optional": &mcp.ElicitParams{Message: "Optional choice",
						RequestedSchema: json.RawMessage(`{"type":"object","properties":{"pick":{"type":"array","items":{"anyOf":[{"title":"First","const":"first"}]}}}}`)},
				}}, nil
		})
	upstream := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return s }, &mcp.StreamableHTTPOptions{
		Stateless: stateless, JSONResponse: true,
	})
	wire := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			data, err := io.ReadAll(r.Body)
			if err != nil {
				t.Error("cannot read upstream body")
				http.Error(w, "", http.StatusBadRequest)
				return
			}
			r.Body.Close()
			r.Body = io.NopCloser(bytes.NewReader(data))
			var message struct{ Method string }
			if json.Unmarshal(data, &message) == nil && message.Method == "tools/call" {
				var call recordedFormCall
				if json.Unmarshal(data, &call) != nil {
					t.Error("invalid tool request on upstream wire")
				}
				f.mu.Lock()
				f.calls = append(f.calls, call)
				f.mu.Unlock()
				if toolResult != "" {
					w.Header().Set("Content-Type", "application/json")
					_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":`+string(call.ID)+`,"result":`+toolResult+`}`)
					return
				}
			}
		}
		upstream.ServeHTTP(w, r)
	}))
	t.Cleanup(wire.Close)
	ctx := t.Context()
	var err error
	f.source, err = db.SaveUpstream(ctx, owner, core.Upstream{Name: "original", Transport: "streamable", URL: wire.URL, Debug: true})
	if err != nil {
		t.Fatal(err)
	}
	catalog := []json.RawMessage{
		json.RawMessage(`{"name":"allowed","inputSchema":{"type":"object"}}`),
		json.RawMessage(`{"name":"denied","inputSchema":{"type":"object"}}`),
	}
	if err := db.CatalogFor(ctx, owner, f.source, catalog); err != nil {
		t.Fatal(err)
	}
	f.source.Catalog = catalog
	f.unused, err = db.SaveUpstream(ctx, other, core.Upstream{Name: "other", Transport: "streamable", URL: wire.URL})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.CatalogFor(ctx, other, f.unused, catalog); err != nil {
		t.Fatal(err)
	}
	policy := core.Policy{Upstreams: map[string]core.Selection{f.source.ID: {Tools: []string{"allowed"}}}}
	f.token = incomingGrant(t, db, owner, "token", false, policy)
	f.sameUser = incomingGrant(t, db, owner, "token", false, policy)
	f.h = NewMCPHandler(CoreBackend{DB: db}, "").(*incomingHandler)
	bridge := httptest.NewServer(f.h)
	t.Cleanup(bridge.Close)
	f.endpoint = bridge.URL + "/mcp"
	f.alias = incomingToolAlias(incomingNamespace(f.source.ID), "allowed")
	return f
}

func (f *formFixture) client(t *testing.T, grant core.Grant, caps *mcp.ElicitationCapabilities, version string) *mcp.ClientSession {
	t.Helper()
	httpClient := &http.Client{Transport: transportFunc(func(r *http.Request) (*http.Response, error) {
		r = r.Clone(r.Context())
		r.Header.Set("Authorization", "Bearer "+grant.Secret)
		return http.DefaultTransport.RoundTrip(r)
	})}
	transport := &mcp.StreamableClientTransport{Endpoint: f.endpoint, HTTPClient: httpClient, DisableStandaloneSSE: true, MaxRetries: -1}
	client := mcp.NewClient(implementation, &mcp.ClientOptions{
		Capabilities:   &mcp.ClientCapabilities{Elicitation: caps},
		MultiRoundTrip: &mcp.MultiRoundTripOptions{Disabled: true},
	})
	session, err := client.Connect(t.Context(), transport, &mcp.ClientSessionOptions{ProtocolVersion: version})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { session.Close() })
	return session
}

func (f *formFixture) upstreamCalls() []recordedFormCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]recordedFormCall(nil), f.calls...)
}

func testFormAnswers() mcp.InputResponseMap {
	return mcp.InputResponseMap{
		"approval": &mcp.ElicitResult{Action: "accept", Content: map[string]any{"amount": json.Number(testFormNumber)}},
		"optional": &mcp.ElicitResult{Action: "decline", Content: map[string]any{"pick": []string{"first"}}, Meta: mcp.Meta{"private": "ignored"}},
	}
}

func (f *formFixture) open(t *testing.T, session *mcp.ClientSession) string {
	t.Helper()
	result, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: f.alias})
	if err != nil {
		t.Fatal(err)
	}
	if !result.NeedsInput() || result.RequestState == "" || result.RequestState == testUpstreamFormState || len(result.InputRequests) != 2 {
		t.Fatal("bridge did not issue an opaque form continuation")
	}
	approval, ok := result.InputRequests["approval"].(*mcp.ElicitParams)
	if !ok || approval.Message != "Approve the amount" || len(approval.Meta) != 0 {
		t.Fatal("form request did not preserve only the supported fields")
	}
	if result.Meta[mcp.MetaKeyServerInfo] == nil {
		t.Fatal("form response lacks Bridge server identity")
	}
	return result.RequestState
}

func TestIncomingToolFormWire(t *testing.T) {
	f := newFormFixture(t)
	session := f.client(t, f.token, &mcp.ElicitationCapabilities{Form: &mcp.FormElicitationCapabilities{}}, incomingStatelessVersion)
	token := f.open(t, session)
	answers := testFormAnswers()
	retry := &mcp.CallToolParams{Name: f.alias, RequestState: token, InputResponses: answers}
	if result, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: f.alias, RequestState: token}); err != nil || !result.NeedsInput() {
		t.Fatalf("missing answers should reprompt without submitting: %v", err)
	}
	wrongArgs := *retry
	wrongArgs.Arguments = map[string]string{"changed": "true"}
	if _, err := session.CallTool(t.Context(), &wrongArgs); err == nil {
		t.Fatal("accepted changed tool arguments")
	}
	wrongAmount := *retry
	wrongAmount.InputResponses = testFormAnswers()
	wrongAmount.InputResponses["approval"] = &mcp.ElicitResult{Action: "accept", Content: map[string]any{"amount": json.Number("9007199254740992")}}
	if _, err := session.CallTool(t.Context(), &wrongAmount); err == nil {
		t.Fatal("accepted a number outside the exact schema bounds")
	}
	if result, err := session.CallTool(t.Context(), retry); err != nil || result.NeedsInput() || result.Content[0].(*mcp.TextContent).Text != "finished" {
		t.Fatalf("valid continuation failed: %v", err)
	}
	if _, err := session.CallTool(t.Context(), retry); err == nil {
		t.Fatal("replayed a consumed continuation")
	}
	calls := f.upstreamCalls()
	if len(calls) != 2 || string(calls[0].ID) == string(calls[1].ID) || calls[0].Params.RequestState != "" ||
		calls[1].Params.RequestState != testUpstreamFormState || len(calls[1].Params.InputResponses) != 2 {
		t.Fatal("upstream did not receive exactly one initial call and continuation with a new RPC ID")
	}
	responses := calls[1].Params.InputResponses
	if string(responses["approval"]["content"]) != `{"amount":9007199254740993}` ||
		string(responses["optional"]["action"]) != `"decline"` || len(responses["optional"]) != 1 {
		t.Fatal("precision was lost or extra fields were sent in a form response")
	}
	entries, err := f.db.DebugEntries(t.Context(), f.owner, f.source.ID)
	if err != nil || len(entries) != 0 {
		t.Fatalf("form requests and continuations must stay out of debug: %v", err)
	}
}

func TestIncomingToolFormDenied(t *testing.T) {
	f := newFormFixture(t)
	caps := &mcp.ElicitationCapabilities{}
	session := f.client(t, f.token, caps, incomingStatelessVersion)
	token := f.open(t, session)
	retry := mcp.CallToolParams{Name: f.alias, RequestState: token, InputResponses: testFormAnswers()}
	same := f.client(t, f.sameUser, caps, incomingStatelessVersion)
	otherGrant := incomingGrant(t, f.db, f.other, "token", false, core.Policy{All: true})
	other := f.client(t, otherGrant, caps, incomingStatelessVersion)
	missingCap := f.client(t, f.token, nil, incomingStatelessVersion)
	for name, client := range map[string]*mcp.ClientSession{"credential": same, "account": other, "capability": missingCap} {
		params := retry
		if _, err := client.CallTool(t.Context(), &params); err == nil {
			t.Fatalf("accepted continuation with wrong %s", name)
		}
	}
	for _, name := range []string{incomingToolAlias(incomingNamespace(f.source.ID), "denied"), "unrelated"} {
		if _, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: name}); err == nil {
			t.Fatal("direct call bypassed permissions")
		}
		wrong := retry
		wrong.Name = name
		if _, err := session.CallTool(t.Context(), &wrong); err == nil {
			t.Fatal("accepted a different tool")
		}
	}
	f.source.URL += "?revision=2"
	current, err := f.db.SaveUpstream(t.Context(), f.owner, f.source)
	if err != nil || current.AuthRevision == f.source.AuthRevision {
		t.Fatalf("cannot change configuration: %v", err)
	}
	if err := f.db.CatalogFor(t.Context(), f.owner, current, f.source.Catalog); err != nil {
		t.Fatal(err)
	}
	if _, err := session.CallTool(t.Context(), &retry); err == nil {
		t.Fatal("accepted continuation after upstream configuration changed")
	}
	token = f.open(t, session)
	retry.RequestState = token
	f.token.Policy = core.Policy{}
	if _, err := f.db.SaveGrant(t.Context(), f.owner, f.token); err != nil {
		t.Fatal(err)
	}
	if _, err := session.CallTool(t.Context(), &retry); err == nil || len(f.upstreamCalls()) != 2 {
		t.Fatal("rejected continuations reached upstream")
	}
}

func TestIncomingToolFormSingleUseAndExpiry(t *testing.T) {
	f := newFormFixture(t)
	session := f.client(t, f.token, &mcp.ElicitationCapabilities{}, incomingStatelessVersion)
	token := f.open(t, session)
	f.h.forms.mu.Lock()
	f.h.forms.entries[token].expires = time.Now().Add(-time.Second)
	f.h.forms.mu.Unlock()
	if _, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: f.alias, RequestState: token, InputResponses: testFormAnswers()}); err == nil {
		t.Fatal("accepted expired continuation")
	}
	token = f.open(t, session)
	var wg sync.WaitGroup
	succeeded := make(chan bool, 12)
	for range cap(succeeded) {
		wg.Go(func() {
			_, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: f.alias, RequestState: token, InputResponses: testFormAnswers()})
			succeeded <- err == nil
		})
	}
	wg.Wait()
	close(succeeded)
	successes := 0
	for ok := range succeeded {
		if ok {
			successes++
		}
	}
	if successes != 1 || len(f.upstreamCalls()) != 3 {
		t.Fatalf("got %d completed retries and %d upstream tool calls", successes, len(f.upstreamCalls()))
	}
}

func TestIncomingToolFormPendingLimit(t *testing.T) {
	f := newFormFixture(t)
	session := f.client(t, f.token, &mcp.ElicitationCapabilities{}, incomingStatelessVersion)
	for range toolFormPerAccount {
		f.open(t, session)
	}
	otherCredential := f.client(t, f.sameUser, &mcp.ElicitationCapabilities{}, incomingStatelessVersion)
	if _, err := otherCredential.CallTool(t.Context(), &mcp.CallToolParams{Name: f.alias}); err == nil {
		t.Fatal("a second credential bypassed the per-account form limit")
	}
}

func TestIncomingToolFormCapabilityAndLegacy(t *testing.T) {
	f := newFormFixture(t)
	for _, tc := range []struct {
		caps    *mcp.ElicitationCapabilities
		version string
	}{
		{version: incomingStatelessVersion},
		{caps: &mcp.ElicitationCapabilities{URL: &mcp.URLElicitationCapabilities{}}, version: incomingStatelessVersion},
		{caps: &mcp.ElicitationCapabilities{Form: &mcp.FormElicitationCapabilities{}}, version: "2025-11-25"},
	} {
		session := f.client(t, f.token, tc.caps, tc.version)
		result, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: f.alias})
		if err != nil || result.NeedsInput() || result.Content[0].(*mcp.TextContent).Text != "no-form" {
			t.Fatalf("unsupported direction did not preserve ordinary calls: %v", err)
		}
	}
}

func TestIncomingToolFormLegacyUpstreamFallback(t *testing.T) {
	f := newFormFixtureWithWire(t, false, "")
	session := f.client(t, f.token, &mcp.ElicitationCapabilities{}, incomingStatelessVersion)
	result, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: f.alias})
	if err != nil || result.NeedsInput() || result.Content[0].(*mcp.TextContent).Text != "no-form" {
		t.Fatalf("legacy upstream was offered form elicitation: %v", err)
	}
}

func TestIncomingToolFormRejectsInvalidUpstreamResult(t *testing.T) {
	for _, result := range []string{
		`{"resultType":"input_required","requestState":"upstream-opaque-state","inputRequests":{"malformed":null}}`,
		`{"resultType":"input_required","requestState":"upstream-opaque-state","inputRequests":{},"inputRequests":{}}`,
		`{"resultType":"input_required","requestState":"upstream-opaque-state","InputRequests":{}}`,
		`{"resultType":"input_required","requestState":"upstream-opaque-state","inputRequests":{"url":{"method":"elicitation/create","params":{"mode":"url","message":"URL mode","url":"https://example.test/"}}}}`,
	} {
		f := newFormFixtureWithWire(t, true, result)
		session := f.client(t, f.token, &mcp.ElicitationCapabilities{}, incomingStatelessVersion)
		if result, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: f.alias}); err == nil || result != nil {
			t.Fatal("invalid upstream result reached the client")
		}
		f.h.forms.mu.Lock()
		pending := len(f.h.forms.entries)
		f.h.forms.mu.Unlock()
		if pending != 0 {
			t.Fatal("invalid upstream result created a continuation")
		}
	}
}

type formReadConnection struct {
	mcp.Connection
	response *jsonrpc.Response
}

func (c formReadConnection) Read(context.Context) (jsonrpc.Message, error) {
	return c.response, nil
}

func TestIncomingToolFormRejectsWrongContinuationResponseID(t *testing.T) {
	sdkID, _ := jsonrpc.MakeID(float64(2))
	wireID, _ := jsonrpc.MakeID("continuation")
	upstreamError := &jsonrpc.Error{Code: jsonrpc.CodeInternalError, Message: "test error"}
	rawResponse := &jsonrpc.Response{ID: sdkID, Result: json.RawMessage(`{"content":[]}`)}
	connection := &responseConnection{
		Connection: formReadConnection{response: rawResponse},
		reader:     &responseReader{method: "tools/call", remaining: maxResponseSize},
		id:         wireID,
		sdkID:      sdkID,
		method:     "tools/call",
	}
	if message, err := connection.Read(t.Context()); err != errUpstream || message != nil {
		t.Fatal("unmatched reply must be rejected before SDK dispatch")
	}
	rawResponse.Result = nil
	rawResponse.Error = upstreamError
	if message, err := connection.Read(t.Context()); err != errUpstream || message != nil {
		t.Fatal("unmatched error must be rejected before SDK dispatch")
	}
	rawResponse.ID = wireID
	message, err := connection.Read(t.Context())
	if reply, ok := message.(*jsonrpc.Response); err != nil || !ok || reply.ID != sdkID || reply.Error != upstreamError {
		t.Fatal("matched error must be mapped to the SDK ID")
	}
}
