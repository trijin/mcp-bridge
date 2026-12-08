package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"mcp-bridge/internal/core"
)

const legacyTestForm = `{"message":"Approve the amount","requestedSchema":{"type":"object","properties":{"amount":{"type":"integer","minimum":9007199254740993,"maximum":9007199254740993}},"required":["amount"]}}`
const legacyTestToolResult = `{"content":[{"type":"text","text":"finished"}]}`

type legacyWireEvent struct {
	session            int64
	method             string
	id, result, params json.RawMessage
}

type legacyWire struct {
	gets, calls, replies                atomic.Int64
	redirectHits                        atomic.Int64
	seen                                chan legacyWireEvent
	closed                              chan struct{}
	callbackID, callbackParams, version string
	beforeForm, beforeAck               <-chan struct{}
	ackCancelled                        chan struct{}
	extra                               chan string
	ordinary                            bool
	redirectGET, redirectReply          bool
	callbackAtInitialize                bool
	fragmentEvents                      bool
	manualTerminal                      bool
	responseID                          func(string, json.RawMessage) string
}

func newLegacyWire(t *testing.T) *legacyWire {
	t.Helper()
	return &legacyWire{seen: make(chan legacyWireEvent, 32), closed: make(chan struct{}, 16), extra: make(chan string), callbackID: `"actual-upstream-form-id"`, callbackParams: legacyTestForm, version: legacyFormVersion}
}

func (l *legacyWire) handler(t *testing.T) http.HandlerFunc {
	t.Helper()
	type session struct {
		events chan string
		toolID atomic.Value
	}
	// Each GET receives its own POST address and event channel.
	var slots [32]atomic.Pointer[session]
	return func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirected" {
			l.redirectHits.Add(1)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if r.Method == http.MethodGet {
			if l.redirectGET {
				http.Redirect(w, r, "/redirected", http.StatusTemporaryRedirect)
				return
			}
			index := l.gets.Add(1)
			s := &session{events: make(chan string, 4)}
			slots[index].Store(s)
			defer func() { l.closed <- struct{}{} }()
			w.Header().Set("Content-Type", "text/event-stream")
			fmt.Fprintf(w, "event: endpoint\ndata: /reply/%d\n\n", index)
			w.(http.Flusher).Flush()
			for {
				select {
				case data := <-s.events:
					if l.fragmentEvents {
						first, rest, _ := strings.Cut(data, ",")
						fmt.Fprint(w, ": keepalive\r\nda")
						w.(http.Flusher).Flush()
						fmt.Fprintf(w, "ta: %s,\rdata: %s\r\r", first, rest)
					} else {
						fmt.Fprintf(w, "event: message\ndata: %s\n\n", data)
					}
					w.(http.Flusher).Flush()
				case data := <-l.extra:
					if data == "" {
						return
					}
					if _, err := fmt.Fprintf(w, "event: message\ndata: %s\n\n", data); err != nil {
						return
					}
					w.(http.Flusher).Flush()
				case <-r.Context().Done():
					return
				}
			}
		}
		var index int64
		_, _ = fmt.Sscanf(r.URL.Path, "/reply/%d", &index)
		if index < 1 || index >= int64(len(slots)) || slots[index].Load() == nil {
			t.Error("POST missed the announced endpoint")
			w.WriteHeader(http.StatusNotFound)
			return
		}
		s := slots[index].Load()
		var msg struct {
			Method             string `json:"method"`
			ID, Result, Params json.RawMessage
		}
		if json.NewDecoder(r.Body).Decode(&msg) != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		l.seen <- legacyWireEvent{index, msg.Method, msg.ID, msg.Result, msg.Params}
		responseID := string(msg.ID)
		if l.responseID != nil {
			responseID = l.responseID(msg.Method, msg.ID)
		}
		switch msg.Method {
		case "initialize":
			if l.callbackAtInitialize {
				s.events <- fmt.Sprintf(`{"jsonrpc":"2.0","id":%s,"method":"elicitation/create","params":%s}`, l.callbackID, l.callbackParams)
			}
			s.events <- fmt.Sprintf(`{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":%q,"serverInfo":{"name":"test","version":"1"},"capabilities":{"tools":{}}}}`, responseID, l.version)
		case "tools/call":
			l.calls.Add(1)
			s.toolID.Store(string(msg.ID))
			if l.beforeForm != nil {
				w.WriteHeader(http.StatusAccepted)
				w.(http.Flusher).Flush()
				select {
				case <-l.beforeForm:
				case <-r.Context().Done():
					return
				}
			}
			if l.ordinary {
				s.events <- fmt.Sprintf(`{"jsonrpc":"2.0","id":%s,"result":%s}`, responseID, legacyTestToolResult)
			} else {
				s.events <- fmt.Sprintf(`{"jsonrpc":"2.0","id":%s,"method":"elicitation/create","params":%s}`, l.callbackID, l.callbackParams)
			}
		case "":
			l.replies.Add(1)
			if l.redirectReply {
				http.Redirect(w, r, "/redirected", http.StatusTemporaryRedirect)
				return
			}
			// Publish the terminal result first. The relay must also await ACK.
			if !l.manualTerminal {
				s.events <- fmt.Sprintf(`{"jsonrpc":"2.0","id":%s,"result":%s}`, s.toolID.Load(), legacyTestToolResult)
			}
			if l.beforeAck != nil {
				select {
				case <-l.beforeAck:
				case <-r.Context().Done():
					if l.ackCancelled != nil {
						close(l.ackCancelled)
					}
					return
				}
			}
		}
		if msg.Method != "tools/call" || l.beforeForm == nil {
			w.WriteHeader(http.StatusAccepted)
		}
	}
}

func legacyFixture(t *testing.T, l *legacyWire, wrap func(http.Handler) http.Handler) *formFixture {
	t.Helper()
	up := httptest.NewServer(l.handler(t))
	t.Cleanup(up.Close)
	db, owner, other := incomingTestCore(t)
	u, err := db.SaveUpstream(t.Context(), owner, core.Upstream{Name: "legacy", Transport: "sse", URL: up.URL + "/sse", Debug: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.CatalogFor(t.Context(), owner, u, []json.RawMessage{json.RawMessage(`{"name":"allowed","inputSchema":{"type":"object"}}`)}); err != nil {
		t.Fatal(err)
	}
	policy := core.Policy{Upstreams: map[string]core.Selection{u.ID: {Tools: []string{"allowed"}}}}
	f := &formFixture{db: db, owner: owner, other: other, source: u, alias: incomingToolAlias(incomingNamespace(u.ID), "allowed")}
	f.token = incomingGrant(t, db, owner, "token", false, policy)
	f.sameUser = incomingGrant(t, db, owner, "token", false, policy)
	h, shutdown := NewManagedMCPHandler(CoreBackend{DB: db}, "")
	f.h = h.(*incomingHandler)
	if wrap != nil {
		h = wrap(h)
	}
	bridge := httptest.NewServer(h)
	t.Cleanup(bridge.Close)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := shutdown(ctx); err != nil {
			t.Error(err)
		}
	})
	f.endpoint = bridge.URL + "/mcp"
	return f
}

func legacyClient(t *testing.T, f *formFixture, grant core.Grant) *mcp.ClientSession {
	t.Helper()
	return f.client(t, grant, &mcp.ElicitationCapabilities{Form: &mcp.FormElicitationCapabilities{}}, incomingStatelessVersion)
}

func legacyOpen(t *testing.T, f *formFixture, c *mcp.ClientSession) *mcp.CallToolParams {
	t.Helper()
	r, err := c.CallTool(t.Context(), &mcp.CallToolParams{Name: f.alias})
	if err != nil || r == nil || !r.NeedsInput() || len(r.InputRequests) != 1 || r.RequestState == "" {
		t.Fatalf("expected a form, got %v, %v", r, err)
	}
	for key := range r.InputRequests {
		return &mcp.CallToolParams{Name: f.alias, RequestState: r.RequestState, InputResponses: mcp.InputResponseMap{
			key: &mcp.ElicitResult{Action: "accept", Content: map[string]any{"amount": json.Number(testFormNumber)}},
		}}
	}
	return nil
}

func receiveLegacy[T any](t *testing.T, c <-chan T) T {
	t.Helper()
	select {
	case v := <-c:
		return v
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for legacy wire event")
		var zero T
		return zero
	}
}

func TestIncomingLegacyToolFormWire(t *testing.T) {
	t.Run("string", func(t *testing.T) {
		checkLegacyToolFormWire(t, `"actual-upstream-form-id"`)
	})
	t.Run("integer above 2^53", func(t *testing.T) {
		checkLegacyToolFormWire(t, `9007199254740993`)
	})
}

func checkLegacyToolFormWire(t *testing.T, callbackID string) {
	t.Helper()
	l := newLegacyWire(t)
	l.callbackID = callbackID
	l.fragmentEvents = true
	l.callbackParams = `{"mode":"f\u006frm",` + strings.TrimPrefix(l.callbackParams, "{")
	ack := make(chan struct{})
	l.beforeAck = ack
	f := legacyFixture(t, l, nil)
	c := legacyClient(t, f, f.token)
	continuation := legacyOpen(t, f, c)
	init := receiveLegacy(t, l.seen)
	if init.method != "initialize" || !json.Valid(init.params) {
		t.Fatal("missing initialize")
	}
	var params mcp.InitializeParams
	if json.Unmarshal(init.params, &params) != nil || params.ProtocolVersion != legacyFormVersion || !supportsToolForm(params.Capabilities) || params.Capabilities.Elicitation.URL != nil {
		t.Fatal("wrong dedicated capabilities")
	}
	_ = receiveLegacy(t, l.seen) // initialized
	call := receiveLegacy(t, l.seen)
	if call.method != "tools/call" || call.session != init.session || l.replies.Load() != 0 {
		t.Fatal("tool call did not park in the dedicated session")
	}
	select {
	case <-l.closed:
		t.Fatal("upstream GET closed after first POST")
	default:
	}
	finished := make(chan error, 1)
	go func() {
		r, err := c.CallTool(t.Context(), continuation)
		if err == nil && (r == nil || len(r.Content) != 1 || r.Content[0].(*mcp.TextContent).Text != "finished") {
			err = fmt.Errorf("missing terminal tool result")
		}
		finished <- err
	}()
	reply := receiveLegacy(t, l.seen)
	if reply.method != "" || reply.session != call.session || string(reply.id) != l.callbackID || string(reply.result) != `{"action":"accept","content":{"amount":9007199254740993}}` {
		t.Fatal("callback ID, session or exact content changed")
	}
	op := pendingLegacyOperation(t, f, continuation.RequestState)
	waitLegacyTerminal(t, op)
	close(ack)
	if err := receiveLegacy(t, finished); err != nil {
		t.Fatal(err)
	}
	if _, err := c.CallTool(t.Context(), continuation); err == nil || l.gets.Load() != 1 || l.calls.Load() != 1 || l.replies.Load() != 1 {
		t.Fatal("continuation replayed network activity")
	}
	receiveLegacy(t, l.closed)
	entries, err := f.db.DebugEntries(t.Context(), f.owner, f.source.ID)
	if err != nil || len(entries) != 0 {
		t.Fatal("interactive call appeared in debug history")
	}
}

func pendingLegacyOperation(t *testing.T, f *formFixture, state string) *legacyToolOperation {
	t.Helper()
	f.h.forms.mu.Lock()
	op := f.h.forms.legacy[state]
	f.h.forms.mu.Unlock()
	if op == nil {
		t.Fatal("legacy operation ended before the callback POST was acknowledged")
	}
	return op
}

func waitLegacyTerminal(t *testing.T, op *legacyToolOperation) {
	t.Helper()
	timeout := time.NewTimer(5 * time.Second)
	defer timeout.Stop()
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	for {
		op.mu.Lock()
		terminal := op.terminal
		op.mu.Unlock()
		if terminal {
			break
		}
		select {
		case <-op.done:
			t.Fatal("legacy operation ended before upstream ACK")
		case <-timeout.C:
			t.Fatal("terminal result did not arrive while the callback POST was open")
		case <-tick.C:
		}
	}
	select {
	case <-op.done:
		t.Fatal("bridge completed before upstream POST acknowledged the form")
	default:
	}
}

func TestIncomingLegacyToolFormStrictResponseID(t *testing.T) {
	for _, invalidAt := range []string{"initialize", "tools/call"} {
		t.Run(invalidAt, func(t *testing.T) {
			l := newLegacyWire(t)
			l.ordinary = true
			l.responseID = func(method string, id json.RawMessage) string {
				if method == invalidAt {
					return string(id) + ".0"
				}
				return string(id)
			}
			f := legacyFixture(t, l, nil)
			c := legacyClient(t, f, f.token)
			result, err := c.CallTool(t.Context(), &mcp.CallToolParams{Name: f.alias})
			if err == nil && (result == nil || !result.IsError) {
				t.Fatalf("expected upstream failure, got %v", result)
			}
			receiveLegacy(t, l.closed)
			var want int64
			if invalidAt == "tools/call" {
				want = 1
			}
			if l.gets.Load() != 1 || l.calls.Load() != want || l.replies.Load() != 0 {
				t.Fatalf("unexpected wire traffic: GET=%d tool=%d reply=%d", l.gets.Load(), l.calls.Load(), l.replies.Load())
			}
		})
	}
}

func TestIncomingLegacyToolFormRejectsUnusableCallbacks(t *testing.T) {
	for _, test := range []struct{ name, id, params string }{
		{"fractional", `1.25`, legacyTestForm},
		{"empty ID", `""`, legacyTestForm},
		{"duplicate schema", `"form"`, `{"message":"Please","requestedSchema":{"type":"object","type":"object","properties":{}}}`},
		{"URL", `"form"`, `{"mode":"url","message":"Please","url":"https://example.test"}`},
		{"null mode", `"form"`, `{"mode":null,"message":"Please","requestedSchema":{"type":"object","properties":{}}}`},
		{"oversized params", `"form"`, `{"message":"` + strings.Repeat("a", toolFormResultBytes) + `","requestedSchema":{"type":"object","properties":{}}}`},
	} {
		t.Run(test.name, func(t *testing.T) {
			l := newLegacyWire(t)
			l.callbackID, l.callbackParams = test.id, test.params
			f := legacyFixture(t, l, nil)
			c := legacyClient(t, f, f.token)
			if _, err := c.CallTool(t.Context(), &mcp.CallToolParams{Name: f.alias}); err == nil {
				t.Fatal("invalid form reached the ingress client")
			}
			receiveLegacy(t, l.closed)
			if l.calls.Load() != 1 || l.replies.Load() != 0 {
				t.Fatal("invalid form caused a replay or callback response")
			}
		})
	}
}

func TestIncomingLegacyToolFormFreshAuthorization(t *testing.T) {
	l := newLegacyWire(t)
	f := legacyFixture(t, l, nil)
	c := legacyClient(t, f, f.token)
	continuation := legacyOpen(t, f, c)
	other := legacyClient(t, f, f.sameUser)
	if _, err := other.CallTool(t.Context(), continuation); err == nil {
		t.Fatal("a different credential took over the form")
	}
	changed := *continuation
	changed.Arguments = map[string]any{"different": true}
	if _, err := c.CallTool(t.Context(), &changed); err == nil {
		t.Fatal("changed arguments reached the callback")
	}
	missing := *continuation
	missing.InputResponses = nil
	if r, err := c.CallTool(t.Context(), &missing); err != nil || r == nil || r.RequestState != continuation.RequestState {
		t.Fatal("missing answer did not preserve the input request")
	}
	f.token.Policy = core.Policy{}
	if _, err := f.db.SaveGrant(t.Context(), f.owner, f.token); err != nil {
		t.Fatal(err)
	}
	if _, err := c.CallTool(t.Context(), continuation); err == nil || l.replies.Load() != 0 || l.gets.Load() != 1 {
		t.Fatal("revoked access reached upstream")
	}
	select {
	case <-l.closed:
		t.Fatal("revocation cancelled already dispatched tools/call")
	default:
	}
	// Simulate expiry using the same phase-timer path used in production.
	f.h.forms.mu.Lock()
	op := f.h.forms.legacy[continuation.RequestState]
	f.h.forms.mu.Unlock()
	if op == nil {
		t.Fatal("expected retained operation")
	}
	op.mu.Lock()
	op.setDeadline(time.Now().Add(time.Millisecond))
	op.mu.Unlock()
	receiveLegacy(t, l.closed)
	receiveLegacy(t, op.done)
}

type legacyRecheckBackend struct {
	CoreBackend
	enabled  atomic.Bool
	checks   atomic.Int64
	checking chan struct{}
	release  chan struct{}
}

func (b *legacyRecheckBackend) resolveIncoming(ctx context.Context, link, bearer, path, origin string) (Access, error) {
	// The first two checks belong to the incoming HTTP route and callTool.
	// Intercept the third, immediately before the physical callback POST.
	if b.enabled.Load() && b.checks.Add(1) == 3 {
		close(b.checking)
		select {
		case <-b.release:
		case <-ctx.Done():
			return Access{}, ctx.Err()
		}
	}
	return b.CoreBackend.resolveIncoming(ctx, link, bearer, path, origin)
}

func TestIncomingLegacyToolFormChecksRightBeforeResponse(t *testing.T) {
	l := newLegacyWire(t)
	f := legacyFixture(t, l, nil)
	b := &legacyRecheckBackend{CoreBackend: CoreBackend{DB: f.db}, checking: make(chan struct{}), release: make(chan struct{})}
	f.h.backend = b
	c := legacyClient(t, f, f.token)
	continuation := legacyOpen(t, f, c)
	b.enabled.Store(true)
	finished := make(chan error, 1)
	go func() {
		_, err := c.CallTool(t.Context(), continuation)
		finished <- err
	}()
	receiveLegacy(t, b.checking)
	f.token.Policy = core.Policy{}
	if _, err := f.db.SaveGrant(t.Context(), f.owner, f.token); err != nil {
		t.Fatal(err)
	}
	close(b.release)
	if err := receiveLegacy(t, finished); err == nil || l.replies.Load() != 0 {
		t.Fatal("revocation during the callback check reached upstream")
	}
	select {
	case <-l.closed:
		t.Fatal("revocation cancelled the already dispatched tool")
	default:
	}
	f.token.Policy = core.Policy{Upstreams: map[string]core.Selection{f.source.ID: {Tools: []string{"allowed"}}}}
	if _, err := f.db.SaveGrant(t.Context(), f.owner, f.token); err != nil {
		t.Fatal(err)
	}
	if _, err := c.CallTool(t.Context(), continuation); err != nil || l.replies.Load() != 1 || l.calls.Load() != 1 {
		t.Fatal("denied claimant consumed the form despite never receiving permission to write")
	}
}

func TestIncomingLegacyToolFormCallbackWindow(t *testing.T) {
	t.Run("before tool write", func(t *testing.T) {
		l := newLegacyWire(t)
		l.callbackAtInitialize = true
		f := legacyFixture(t, l, nil)
		c := legacyClient(t, f, f.token)
		if _, err := c.CallTool(t.Context(), &mcp.CallToolParams{Name: f.alias}); err == nil || l.calls.Load() != 0 || l.replies.Load() != 0 {
			t.Fatal("callback outside the tool write window reached the client")
		}
		receiveLegacy(t, l.closed)
	})
	t.Run("terminal wins during authorization", func(t *testing.T) {
		l := newLegacyWire(t)
		f := legacyFixture(t, l, nil)
		b := &legacyRecheckBackend{CoreBackend: CoreBackend{DB: f.db}, checking: make(chan struct{}), release: make(chan struct{})}
		f.h.backend = b
		c := legacyClient(t, f, f.token)
		continuation := legacyOpen(t, f, c)
		_ = receiveLegacy(t, l.seen) // initialize
		_ = receiveLegacy(t, l.seen) // initialized
		call := receiveLegacy(t, l.seen)
		b.enabled.Store(true)
		finished := make(chan error, 1)
		go func() {
			_, err := c.CallTool(t.Context(), continuation)
			finished <- err
		}()
		receiveLegacy(t, b.checking)
		l.extra <- fmt.Sprintf(`{"jsonrpc":"2.0","id":%s,"result":%s}`, call.id, legacyTestToolResult)
		receiveLegacy(t, l.closed)
		if err := receiveLegacy(t, finished); err == nil || l.replies.Load() != 0 {
			t.Fatal("terminal result allowed a late callback response")
		}
	})
}

func TestIncomingLegacyToolFormFirstDisconnect(t *testing.T) {
	l := newLegacyWire(t)
	l.beforeForm = make(chan struct{})
	f := legacyFixture(t, l, nil)
	c := legacyClient(t, f, f.token)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	finished := make(chan error, 1)
	go func() {
		_, err := c.CallTool(ctx, &mcp.CallToolParams{Name: f.alias})
		finished <- err
	}()
	for {
		if receiveLegacy(t, l.seen).method == "tools/call" {
			break
		}
	}
	cancel()
	if err := receiveLegacy(t, finished); err == nil {
		t.Fatal("call succeeded after first disconnect")
	}
	receiveLegacy(t, l.closed)
}

func TestIncomingLegacyToolFormSecondDisconnect(t *testing.T) {
	for _, origin := range []string{"client", "upstream"} {
		t.Run(origin, func(t *testing.T) {
			l := newLegacyWire(t)
			l.beforeAck = make(chan struct{})
			l.ackCancelled = make(chan struct{})
			f := legacyFixture(t, l, nil)
			c := legacyClient(t, f, f.token)
			continuation := legacyOpen(t, f, c)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			finished := make(chan error, 1)
			go func() {
				_, err := c.CallTool(ctx, continuation)
				finished <- err
			}()
			for receiveLegacy(t, l.seen).method != "" {
			}
			if origin == "client" {
				cancel()
			} else {
				select {
				case l.extra <- "":
				case <-time.After(5 * time.Second):
					t.Fatal("upstream SSE closed before the test disconnected it")
				}
			}
			if err := receiveLegacy(t, finished); err == nil {
				t.Fatal("call succeeded without callback POST confirmation")
			}
			receiveLegacy(t, l.ackCancelled)
			receiveLegacy(t, l.closed)
			if _, err := c.CallTool(t.Context(), continuation); err == nil || l.replies.Load() != 1 {
				t.Fatal("cancelled continuation caused another callback response")
			}
		})
	}
}

func TestIncomingLegacyToolFormConcurrentContinuations(t *testing.T) {
	l := newLegacyWire(t)
	ack := make(chan struct{})
	l.beforeAck = ack
	f := legacyFixture(t, l, nil)
	c := legacyClient(t, f, f.token)
	first := legacyOpen(t, f, c)
	second := legacyOpen(t, f, c)
	if _, err := c.CallTool(t.Context(), &mcp.CallToolParams{Name: f.alias}); err == nil || l.gets.Load() != 2 {
		t.Fatal("exceeded held-session quota")
	}
	outcome := make(chan error, 2)
	for range 2 {
		go func() {
			params := *second // SDK fills Arguments and Meta in place.
			_, err := c.CallTool(t.Context(), &params)
			outcome <- err
		}()
	}
	for {
		event := receiveLegacy(t, l.seen)
		if event.method == "" {
			if event.session != 2 {
				t.Fatal("continuation answered a different session")
			}
			break
		}
	}
	if receiveLegacy(t, outcome) == nil {
		t.Fatal("both claimants passed before upstream ACK")
	}
	close(ack)
	if err := receiveLegacy(t, outcome); err != nil {
		t.Fatal(err)
	}
	for key := range first.InputResponses {
		first.InputResponses[key] = &mcp.ElicitResult{Action: "decline", Content: map[string]any{"discard": 1}}
	}
	if _, err := c.CallTool(t.Context(), first); err != nil {
		t.Fatal(err)
	}
	answer := receiveLegacy(t, l.seen)
	if answer.session != 1 || string(answer.result) != `{"action":"decline"}` || l.calls.Load() != 2 || l.replies.Load() != 2 {
		t.Fatal("first session had the wrong response or extra calls")
	}
}

func TestIncomingLegacyToolFormSSEDisconnectAndCancellation(t *testing.T) {
	for _, tc := range []struct{ name, message string }{
		{"disconnect", ""},
		{"cancel", `{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":"actual-upstream-form-id"}}`},
		{"second callback", `{"jsonrpc":"2.0","id":"second","method":"elicitation/create","params":` + legacyTestForm + `}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newLegacyWire(t)
			f := legacyFixture(t, l, nil)
			c := legacyClient(t, f, f.token)
			continuation := legacyOpen(t, f, c)
			l.extra <- tc.message
			receiveLegacy(t, l.closed)
			if _, err := c.CallTool(t.Context(), continuation); err == nil || l.replies.Load() != 0 {
				t.Fatal("invalidated callback reached upstream")
			}
		})
	}
}

func TestIncomingLegacyToolFormNumericCancellation(t *testing.T) {
	for _, tc := range []struct {
		name, callbackID string
		params           []string
		cancel           bool
	}{
		{"match above 2^53", "9007199254740993", []string{`{"requestId":9007199254740993}`}, true},
		{"invalid or unknown ID", "9007199254740992", []string{
			`{"requestId":"9007199254740992"}`,
			`{"requestId":9007199254740993}`,
			`{"requestId":9007199254740992.0}`,
			`{"requestId":9.007199254740992e15}`,
			`{"requestId":0,"request\u0049d":9007199254740992}`,
			`{"RequestId":9007199254740992}`,
			`{"requestId":9007199254740992,"RequestId":0}`,
			`{"method":"unused"}`,
		}, false},
		{"overflow cannot alias minimum", "-9223372036854775808", []string{
			`{"requestId":9223372036854775808}`,
			`{"requestId":-9223372036854775809}`,
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newLegacyWire(t)
			l.callbackID = tc.callbackID
			ack := make(chan struct{})
			l.beforeAck = ack
			f := legacyFixture(t, l, nil)
			c := legacyClient(t, f, f.token)
			continuation := legacyOpen(t, f, c)
			op := pendingLegacyOperation(t, f, continuation.RequestState)
			for _, params := range tc.params {
				message := `{"jsonrpc":"2.0","method":"notifications/cancelled","params":` + params + `}`
				select {
				case l.extra <- message:
				case <-l.closed:
					t.Fatal("cancellation with an invalid or unknown ID closed the session")
				case <-time.After(5 * time.Second):
					t.Fatal("SSE did not accept the cancellation notification")
				}
			}
			if tc.cancel {
				receiveLegacy(t, l.closed)
				_, err := c.CallTool(t.Context(), continuation)
				if err == nil || l.replies.Load() != 0 {
					t.Fatal("cancelled form caused a response POST")
				}
				return
			}
			finished := make(chan error, 1)
			go func() {
				result, err := c.CallTool(t.Context(), continuation)
				if err == nil && (result == nil || result.IsError) {
					err = fmt.Errorf("missing terminal tool result")
				}
				finished <- err
			}()
			waitLegacyTerminal(t, op)
			close(ack)
			if err := receiveLegacy(t, finished); err != nil || l.replies.Load() != 1 {
				t.Fatalf("invalid cancellation prevented completion: %v", err)
			}
		})
	}
}

func TestIncomingLegacyToolFormIgnoresCancellationAfterACK(t *testing.T) {
	l := newLegacyWire(t)
	l.callbackID = "9007199254740993"
	l.manualTerminal = true
	f := legacyFixture(t, l, nil)
	c := legacyClient(t, f, f.token)
	continuation := legacyOpen(t, f, c)
	op := pendingLegacyOperation(t, f, continuation.RequestState)
	var call legacyWireEvent
	for call.method != "tools/call" {
		call = receiveLegacy(t, l.seen)
	}
	finished := make(chan error, 1)
	go func() {
		result, err := c.CallTool(t.Context(), continuation)
		if err == nil && (result == nil || result.IsError) {
			err = fmt.Errorf("missing terminal tool result")
		}
		finished <- err
	}()
	receiveLegacy(t, op.ack)
	for _, event := range []string{
		`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":9007199254740993}}`,
		fmt.Sprintf(`{"jsonrpc":"2.0","id":%s,"result":%s}`, call.id, legacyTestToolResult),
	} {
		select {
		case l.extra <- event:
		case <-l.closed:
			t.Fatal("cancellation after ACK prematurely closed the session")
		case <-time.After(5 * time.Second):
			t.Fatal("SSE did not accept the next event")
		}
	}
	if err := receiveLegacy(t, finished); err != nil || l.replies.Load() != 1 {
		t.Fatalf("cancellation after ACK prevented completion: %v", err)
	}
}

func TestIncomingLegacyToolFormAggregateSSEBudget(t *testing.T) {
	l := newLegacyWire(t)
	f := legacyFixture(t, l, nil)
	c := legacyClient(t, f, f.token)
	continuation := legacyOpen(t, f, c)
	message := `{"jsonrpc":"2.0","method":"notifications/message","params":{"data":"` + strings.Repeat("x", legacyFormSSEBytes/2) + `"}}`
	for range 2 {
		select {
		case l.extra <- message:
		case <-time.After(5 * time.Second):
			t.Fatal("SSE did not accept the next event")
		}
	}
	receiveLegacy(t, l.closed)
	if _, err := c.CallTool(t.Context(), continuation); err == nil || l.replies.Load() != 0 {
		t.Fatal("exhausted SSE budget still allowed a response")
	}
}

func TestIncomingLegacyToolFormNeverFollowsRedirects(t *testing.T) {
	for _, get := range []bool{true, false} {
		t.Run(fmt.Sprint(get), func(t *testing.T) {
			l := newLegacyWire(t)
			l.redirectGET, l.redirectReply = get, !get
			f := legacyFixture(t, l, nil)
			c := legacyClient(t, f, f.token)
			call := &mcp.CallToolParams{Name: f.alias}
			if !get {
				call = legacyOpen(t, f, c)
			}
			if _, err := c.CallTool(t.Context(), call); err == nil || l.redirectHits.Load() != 0 {
				t.Fatal("dedicated HTTP+SSE operation accepted redirect")
			}
		})
	}
}

func TestIncomingLegacyToolFormOrdinaryAndFallback(t *testing.T) {
	for _, tc := range []struct {
		name, version string
		capable       bool
		gets          int64
	}{
		{"ordinary capable", legacyFormVersion, true, 1},
		{"older version", "2024-11-05", true, 2},
		{"client without form", legacyFormVersion, false, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newLegacyWire(t)
			l.version, l.ordinary = tc.version, true
			f := legacyFixture(t, l, nil)
			var caps *mcp.ElicitationCapabilities
			if tc.capable {
				caps = &mcp.ElicitationCapabilities{Form: &mcp.FormElicitationCapabilities{}}
			}
			c := f.client(t, f.token, caps, incomingStatelessVersion)
			r, err := c.CallTool(t.Context(), &mcp.CallToolParams{Name: f.alias})
			if err != nil || r == nil || len(r.Content) != 1 || l.gets.Load() != tc.gets || l.calls.Load() != 1 {
				t.Fatalf("expected one ordinary call, got result=%v err=%v GETs=%d calls=%d", r, err, l.gets.Load(), l.calls.Load())
			}
			for range tc.gets {
				event := receiveLegacy(t, l.seen)
				if event.method != "initialize" {
					t.Fatal("wanted initialize")
				}
				var params mcp.InitializeParams
				if json.Unmarshal(event.params, &params) != nil || supportsToolForm(params.Capabilities) != tc.capable {
					t.Fatal("form capability escaped the eligible session")
				}
				_ = receiveLegacy(t, l.seen) // initialized
				tc.capable = false
			}
			entries, err := f.db.DebugEntries(t.Context(), f.owner, f.source.ID)
			if err != nil || len(entries) != 1 {
				t.Fatal("ordinary debug history changed")
			}
		})
	}
}

type failLegacyFormWriter struct{ http.ResponseWriter }

func (w failLegacyFormWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w failLegacyFormWriter) Write(body []byte) (int, error) { return 0, io.ErrClosedPipe }

func TestIncomingLegacyToolFormFailedPublication(t *testing.T) {
	l := newLegacyWire(t)
	f := legacyFixture(t, l, func(h http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			if req.Header.Get("Mcp-Method") == "tools/call" {
				w = failLegacyFormWriter{w}
			}
			h.ServeHTTP(w, req)
		})
	})
	c := legacyClient(t, f, f.token)
	if _, err := c.CallTool(t.Context(), &mcp.CallToolParams{Name: f.alias}); err == nil {
		t.Fatal("failed first write returned a form")
	}
	receiveLegacy(t, l.closed)
}

type legacyCancelAfterWrite struct {
	http.ResponseWriter
	cancel context.CancelFunc
	fired  *atomic.Bool
}

func (w legacyCancelAfterWrite) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w legacyCancelAfterWrite) Write(body []byte) (int, error) {
	n, err := w.ResponseWriter.Write(body)
	if err == nil && n == len(body) && bytes.Contains(body, []byte(`"resultType":"input_required"`)) && w.fired.CompareAndSwap(false, true) {
		w.cancel()
	}
	return n, err
}

func TestIncomingLegacyToolFormCancellationAtPublication(t *testing.T) {
	l := newLegacyWire(t)
	var fired atomic.Bool
	f := legacyFixture(t, l, func(h http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			ctx, cancel := context.WithCancel(req.Context())
			defer cancel()
			h.ServeHTTP(legacyCancelAfterWrite{w, cancel, &fired}, req.WithContext(ctx))
		})
	})
	c := legacyClient(t, f, f.token)
	continuation := legacyOpen(t, f, c)
	if !fired.Load() {
		t.Fatal("fixture did not cancel at the publication boundary")
	}
	if _, err := c.CallTool(t.Context(), continuation); err != nil || l.calls.Load() != 1 || l.replies.Load() != 1 {
		t.Fatal("first cancellation invalidated a fully written form")
	}
}

func TestIncomingLegacyToolFormShutdown(t *testing.T) {
	l := newLegacyWire(t)
	f := legacyFixture(t, l, nil)
	c := legacyClient(t, f, f.token)
	continuation := legacyOpen(t, f, c)
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	if err := f.h.forms.shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	receiveLegacy(t, l.closed)
	if _, err := c.CallTool(ctx, continuation); err == nil || l.calls.Load() != 1 || l.replies.Load() != 0 {
		t.Fatal("shutdown failed to invalidate the parked form")
	}
}
