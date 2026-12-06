package gateway

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"mcp-bridge/internal/core"
)

func TestIncomingLegacyCompletionWire(t *testing.T) {
	db, owner, other := incomingTestCore(t)
	fixture, endpoint := newCompletionFixture(t, "streamable-2026", incomingStatelessVersion, true)
	u := featureTestUpstream(t, db, owner, "streamable", endpoint)
	policy := core.Policy{Upstreams: map[string]core.Selection{u.ID: {ResourcesAndPrompts: true}}}
	grant := incomingGrant(t, db, owner, "token", false, policy)
	foreign := incomingGrant(t, db, other, "token", false, core.Policy{})
	handler := NewMCPHandler(CoreBackend{DB: db}, "https://bridge.test")
	closed := make(chan struct{}, 5)
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handler.ServeHTTP(w, r)
		if r.Method == http.MethodGet {
			closed <- struct{}{}
		}
	}))
	t.Cleanup(proxy.Close)

	first := startLegacyCompletionWire(t, proxy.URL, grant.Secret, incomingStatefulCompletionVersion, true)
	second := startLegacyCompletionWire(t, proxy.URL, grant.Secret, incomingStatefulCompletionVersion, true)
	old := startLegacyCompletionWire(t, proxy.URL, grant.Secret, incomingLegacyCompletionVersion, false)
	unsupported := startLegacyCompletionWire(t, proxy.URL, grant.Secret, incomingStructuredVersion, false)
	startLegacyCompletionWire(t, proxy.URL, foreign.Secret, incomingStatefulCompletionVersion, true)
	if first.endpoint == second.endpoint {
		t.Fatal("same-identity connections shared a session address")
	}

	alias := testCompletionParams(u.ID, featureTestPrompt).Ref.Name
	const argument = `{"name":"arg","value":""}`
	form := func(arg string) string {
		return fmt.Sprintf(`{"ref":{"type":"ref/prompt","name":%q},"argument":%s,"context":{"arguments":{"previous":"sample"}}}`, alias, arg)
	}
	call := func(idFields, params string) string {
		return `{"jsonrpc":"2.0",` + idFields + `"method":"completion/complete"` + params + `}`
	}
	for _, idFields := range []string{
		"", `"id":null,`, `"id":true,`, `"id":1.5,`, `"id":9007199254740993,`, `"id":9223372036854775807,`,
		`"ID":1,`, `"id":1,"id":2,`, `"id":"\ud800",`, "\"id\":\"\xff\",",
		`"id":3,"method":"ping",`, `"id":4,"result":{},`,
	} {
		first.post(t, call(idFields, `,"params":`+form(argument)), http.StatusBadRequest)
	}
	valid := call(`"id":9007199254740992,`, `,"params":`+form(argument))
	first.post(t, valid+`{}`, http.StatusBadRequest)
	first.post(t, call(`"id":3,`, `,"params":{},"params":`+form(argument)), http.StatusBadRequest)
	first.post(t, call(`"id":3,`, `,"params":`+form(argument)+`,"extra":"`+
		strings.Repeat("x", mcp.DefaultMaxRequestBodyBytes)+`"`), http.StatusRequestEntityTooLarge)

	for i, params := range []string{
		"", `,"Params":` + form(argument), `,"params":null`, `,"params":[]`,
		`,"params":` + form(`{"name":"arg"}`),
		`,"params":` + form(`{"name":"arg","value":null}`),
		`,"params":` + form(`{"name":"arg","value":false}`),
		`,"params":` + form(`{"name":"arg","Value":""}`),
		`,"params":` + form(`{"name":"arg","value":"","v\u0061lue":""}`),
		`,"params":` + strings.Replace(form(argument), `"previous":"sample"`, `"previous":null`, 1),
		`,"params":` + strings.Replace(form(argument), `"type":"ref/prompt"`, `"type":"ref/prompt","uri":"docs://other"`, 1),
		`,"params":` + strings.Replace(form(argument), `"type":"ref/prompt"`, `"type":"ref/resource"`, 1),
		`,"params":` + strings.Replace(form(argument), `"type":"ref/prompt"`, `"Type":"ref/prompt"`, 1),
	} {
		id := fmt.Sprintf(`"invalid-%d"`, i)
		first.post(t, call(`"id":`+id+",", params), http.StatusAccepted)
		first.expectError(t, id, jsonrpc.CodeInvalidParams)
	}
	old.post(t, valid, http.StatusAccepted)
	old.expectError(t, "9007199254740992", jsonrpc.CodeInvalidParams)
	unsupported.post(t, valid, http.StatusAccepted)
	unsupported.expectError(t, "9007199254740992", jsonrpc.CodeMethodNotFound)
	if fixture.lists.Load() != 0 || fixture.completions.Load() != 0 {
		t.Fatal("invalid completion reached upstream")
	}

	for _, tc := range []struct {
		endpoint, bearer, host, origin, contentType string
		code                                        int
	}{
		{first.endpoint, "", "", "", "application/json", http.StatusUnauthorized},
		{first.endpoint, foreign.Secret, "", "", "application/json", http.StatusNotFound},
		{first.endpoint, grant.Secret, "other.test", "", "application/json", http.StatusNotFound},
		{first.endpoint, grant.Secret, "", "https://other.test", "application/json", http.StatusForbidden},
		{first.endpoint, grant.Secret, "", "", "text/plain", http.StatusUnsupportedMediaType},
		{proxy.URL + "/mcp?sessionid=absent", grant.Secret, "", "", "application/json", http.StatusNotFound},
	} {
		r := httptest.NewRequest(http.MethodPost, tc.endpoint, completionReadProbe{t})
		if tc.host != "" {
			r.Host = tc.host
		}
		r.Header.Set("Content-Type", tc.contentType)
		if tc.origin != "" {
			r.Header.Set("Origin", tc.origin)
		}
		if tc.bearer != "" {
			r.Header.Set("Authorization", "Bearer "+tc.bearer)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != tc.code {
			t.Errorf("rejected POST returned HTTP %d, want %d", w.Code, tc.code)
		}
	}

	entered, release := make(chan struct{}), make(chan struct{})
	hook := func() {
		close(entered)
		<-release
	}
	t.Cleanup(func() {
		select {
		case <-release:
		default:
			close(release)
		}
	})
	fixture.afterList.Store(&hook)
	first.post(t, valid, http.StatusAccepted)
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("valid completion did not reach upstream")
	}
	first.post(t, call(`"id":"parallel",`, `,"params":{}`), http.StatusAccepted)
	first.expectError(t, `"parallel"`, jsonrpc.CodeInvalidParams)
	second.post(t, call(`"id":9007199254740992,`, `,"params":{}`), http.StatusAccepted)
	second.expectError(t, "9007199254740992", jsonrpc.CodeInvalidParams)
	close(release)
	assertLegacyCompletion(t, &http.Response{StatusCode: http.StatusOK}, first.event(t, "message"), "9007199254740992")
	if value := fixture.value.Load(); value == nil || *value != "" {
		t.Fatal("empty argument value was lost")
	}

	second.post(t, call(`"id":"\ud83d\ude80-�","Method":"ping",`, `,"params":`+form(argument)), http.StatusAccepted)
	assertLegacyCompletion(t, &http.Response{StatusCode: http.StatusOK}, second.event(t, "message"), `"🚀-�"`)
	second.post(t, `{"jsonrpc":"2.0","id":"ping","method":"ping"}`, http.StatusAccepted)
	if event := second.event(t, "message"); !strings.Contains(event, `"id":"ping"`) || !strings.Contains(event, `"result":{}`) {
		t.Fatal("ordinary POST changed", event)
	}

	revoke := func() {
		grant.Policy = core.Policy{}
		if _, err := db.SaveGrant(t.Context(), owner, grant); err != nil {
			t.Error(err)
		}
	}
	fixture.afterList.Store(&revoke)
	first.post(t, call(`"id":"revoked-in-flight",`, `,"params":`+form(argument)), http.StatusAccepted)
	first.expectError(t, `"revoked-in-flight"`, jsonrpc.CodeInvalidParams)
	second.post(t, call(`"id":"revoked",`, `,"params":`+form(argument)), http.StatusAccepted)
	second.expectError(t, `"revoked"`, jsonrpc.CodeInvalidParams)
	if fixture.lists.Load() != 6 || fixture.completions.Load() != 2 {
		t.Fatal("session isolation or revocation failed", fixture.lists.Load(), fixture.completions.Load())
	}
	second.cancel()
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Fatal("SSE stream did not close")
	}
	second.post(t, valid, http.StatusNotFound)
	if err := db.DeleteGrant(t.Context(), owner, grant.ID); err != nil {
		t.Fatal(err)
	}
	first.post(t, valid, http.StatusUnauthorized)
}

type legacyCompletionWire struct {
	endpoint, bearer string
	events           *bufio.Scanner
	cancel           context.CancelFunc
}

func startLegacyCompletionWire(t *testing.T, base, bearer, version string, advertise bool) *legacyCompletionWire {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	t.Cleanup(cancel)
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/mcp", nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Accept", "text/event-stream")
	request.Header.Set("Authorization", "Bearer "+bearer)
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { response.Body.Close() })
	if response.StatusCode != http.StatusOK || response.Header.Get("Cache-Control") != "no-store" {
		t.Fatal("SSE stream did not open", response.StatusCode)
	}
	wire := &legacyCompletionWire{bearer: bearer, events: bufio.NewScanner(response.Body), cancel: cancel}
	path := wire.event(t, "endpoint")
	parsed, err := url.ParseRequestURI(path)
	if err != nil || parsed.IsAbs() || parsed.Path != "/mcp" || parsed.Query().Get("sessionid") == "" {
		t.Fatal("unexpected test endpoint")
	}
	wire.endpoint = base + path
	wire.post(t, fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":%q,"capabilities":{},"clientInfo":{"name":"test","version":"1"}}}`, version), http.StatusAccepted)
	if event := wire.event(t, "message"); !strings.Contains(event, fmt.Sprintf(`"protocolVersion":%q`, version)) ||
		strings.Contains(event, `"completions":{}`) != advertise {
		t.Fatal("unexpected initialize result", event)
	}
	wire.post(t, `{"jsonrpc":"2.0","method":"notifications/initialized"}`, http.StatusAccepted)
	return wire
}

func (wire *legacyCompletionWire) post(t *testing.T, message string, status int) {
	t.Helper()
	response, body := incomingHTTP(t, wire.endpoint, wire.bearer, "", "", message, nil)
	if response.StatusCode != status || status == http.StatusAccepted && body != "" {
		t.Fatalf("SSE POST returned HTTP %d, want %d: %s", response.StatusCode, status, body)
	}
}

func (wire *legacyCompletionWire) event(t *testing.T, event string) string {
	t.Helper()
	var kind string
	for wire.events.Scan() {
		line := wire.events.Text()
		if value, ok := strings.CutPrefix(line, "event: "); ok {
			kind = value
		}
		if value, ok := strings.CutPrefix(line, "data: "); ok {
			if kind != event {
				t.Fatalf("SSE event %s, want %s", kind, event)
			}
			return value
		}
	}
	t.Fatal("missing SSE event", wire.events.Err())
	return ""
}

func (wire *legacyCompletionWire) expectError(t *testing.T, id string, code int64) {
	t.Helper()
	event := wire.event(t, "message")
	var response struct {
		ID    json.RawMessage
		Error *jsonrpc.Error
	}
	if json.Unmarshal([]byte(event), &response) != nil || string(response.ID) != id || response.Error == nil || response.Error.Code != code {
		t.Fatalf("SSE response for ID %s with code %d: %s", id, code, event)
	}
}
