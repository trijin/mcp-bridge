package gateway

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"mcp-bridge/internal/core"
)

func TestIncomingStatefulCompletionWire(t *testing.T) {
	db, owner, _ := incomingTestCore(t)
	fixture, endpoint := newCompletionFixture(t, "streamable-2026", incomingStatelessVersion, true)
	u := featureTestUpstream(t, db, owner, "streamable", endpoint)
	grant := incomingGrant(t, db, owner, "token", false, core.Policy{Upstreams: map[string]core.Selection{u.ID: {ResourcesAndPrompts: true}}})
	handler := NewMCPHandler(CoreBackend{DB: db}, "")
	proxy := httptest.NewServer(handler)
	t.Cleanup(proxy.Close)
	url := proxy.URL + "/mcp"
	headers := map[string]string{"Mcp-Protocol-Version": incomingStatefulCompletionVersion}

	startSession := func(proposed, negotiated string, advertised bool) string {
		t.Helper()
		res, body := incomingHTTP(t, url, grant.Secret, "", "",
			fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":%q,"capabilities":{},"clientInfo":{"name":"test","version":"1"}}}`, proposed), nil)
		session := res.Header.Get("Mcp-Session-Id")
		if res.StatusCode != http.StatusOK || session == "" ||
			!strings.Contains(body, fmt.Sprintf(`"protocolVersion":%q`, negotiated)) ||
			strings.Contains(body, `"completions":{}`) != advertised {
			t.Fatalf("unexpected initialization for %s: HTTP %d, %s", proposed, res.StatusCode, body)
		}
		res, _ = incomingHTTP(t, url, grant.Secret, session, "",
			`{"jsonrpc":"2.0","method":"notifications/initialized"}`, map[string]string{"Mcp-Protocol-Version": negotiated})
		if res.StatusCode != http.StatusAccepted {
			t.Fatalf("unexpected initialized response: HTTP %d", res.StatusCode)
		}
		return session
	}
	session := startSession(incomingStatefulCompletionVersion, incomingStatefulCompletionVersion, true)
	older := startSession(incomingStructuredVersion, incomingStructuredVersion, false)
	fallback := startSession("2025-11-24", incomingStatefulCompletionVersion, true)
	res, _ := incomingHTTP(t, url, grant.Secret, session, "",
		`{"jsonrpc":"2.0","id":"large","method":"tools/list","extension":"`+
			strings.Repeat("x", mcp.DefaultMaxRequestBodyBytes)+`"}`, headers)
	if res.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversize POST returned HTTP %d", res.StatusCode)
	}
	res, _ = incomingHTTP(t, url, grant.Secret, session, "",
		`{"jsonrpc":"2.0","id":"deep","method":"tools/list","extension":`+
			strings.Repeat("[", 10001)+"0"+strings.Repeat("]", 10001)+`}`, headers)
	if res.StatusCode != http.StatusBadRequest {
		t.Fatalf("deeply nested POST returned HTTP %d", res.StatusCode)
	}
	alias := testCompletionParams(u.ID, featureTestPrompt).Ref.Name
	request := func(id, argument, context string) string {
		return fmt.Sprintf(`{"jsonrpc":"2.0",%s"params":{"ref":{"type":"ref/prompt","name":%q},"argument":%s,"context":%s},"method":"completion/complete"}`,
			id, alias, argument, context)
	}
	const (
		emptyValue   = `{"name":"arg","value":""}`
		validContext = `{"arguments":{"previous":"sample"}}`
	)
	valid := request(`"id":"valid",`, emptyValue, validContext)
	for _, tc := range []struct{ session, version string }{
		{older, incomingStatefulCompletionVersion},
		{session, incomingStructuredVersion},
		{session, ""},
	} {
		_, body := incomingHTTP(t, url, grant.Secret, tc.session, "", valid, map[string]string{"Mcp-Protocol-Version": tc.version})
		if !strings.Contains(body, `"code":-32601`) {
			t.Fatal("version mismatch did not reject completion", body)
		}
	}
	for _, id := range []string{
		"", `"id":null,`, `"id":true,`, `"id":1.5,`, `"id":9007199254740993,`, `"id":9223372036854775807,`,
		`"ID":"wrong case",`, `"id":1,"id":2,`, `"id":"\ud800",`, "\"id\":\"\xff\",",
	} {
		res, body := incomingHTTP(t, url, grant.Secret, session, "", request(id, emptyValue, validContext), headers)
		if res.StatusCode != http.StatusBadRequest {
			t.Fatalf("invalid or unstable ID %s returned HTTP %d: %s", id, res.StatusCode, body)
		}
	}
	for _, fields := range []struct{ argument, context string }{
		{`{"name":"arg"}`, validContext}, {`{"name":"arg","value":null}`, validContext}, {`{"name":"arg","Value":""}`, validContext},
		{`{"name":"arg","value":"","value":""}`, validContext}, {emptyValue, "null"}, {emptyValue, `{"arguments":null}`},
		{emptyValue, `{"arguments":{"previous":null}}`}, {emptyValue, `{"arguments":{"previous":"sample","previous":"duplicate"}}`},
	} {
		_, body := incomingHTTP(t, url, grant.Secret, session, "", request(`"id":"invalid",`, fields.argument, fields.context), headers)
		if !strings.Contains(body, `"code":-32602`) {
			t.Fatal("malformed fields accepted", body)
		}
	}
	if fixture.lists.Load() != 0 || fixture.completions.Load() != 0 {
		t.Fatal("invalid completion reached upstream")
	}

	entered, release := make(chan struct{}), make(chan struct{})
	hook := func() {
		close(entered)
		<-release
	}
	fixture.afterList.Store(&hook)
	var concurrent sync.WaitGroup
	defer concurrent.Wait()
	defer func() { close(release) }()
	concurrent.Go(func() {
		res, body := incomingHTTP(t, url, grant.Secret, session, "", valid, headers)
		assertLegacyCompletion(t, res, body, `"valid"`)
	})
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("first completion did not reach upstream")
	}
	_, body := incomingHTTP(t, url, grant.Secret, session, "", request(`"id":"concurrent-invalid",`, `{"name":"arg","value":null}`, validContext), headers)
	if !strings.Contains(body, `"id":"concurrent-invalid"`) || !strings.Contains(body, `"code":-32602`) {
		t.Fatal("simultaneous POST inherited validation from another request", body)
	}
	for _, id := range []string{`""`, "0", "9007199254740992"} {
		res, body := incomingHTTP(t, url, grant.Secret, fallback, "", request(`"id":`+id+",", emptyValue, validContext), headers)
		assertLegacyCompletion(t, res, body, id)
	}
	res, body = incomingHTTP(t, url, grant.Secret, fallback, "", request(`"id":"\ud83d\ude80-�","Method":"ping",`, emptyValue, validContext), headers)
	assertLegacyCompletion(t, res, body, `"🚀-�"`)
}

func assertLegacyCompletion(t *testing.T, res *http.Response, body, id string) {
	t.Helper()
	for _, line := range strings.Split(body, "\n") {
		if data, ok := strings.CutPrefix(line, "data: "); ok && data != "" {
			body = data
			break
		}
	}
	var reply struct {
		ID     json.RawMessage
		Result map[string]json.RawMessage
	}
	if res.StatusCode != http.StatusOK || json.Unmarshal([]byte(body), &reply) != nil || string(reply.ID) != id ||
		len(reply.Result) != 1 || string(reply.Result["completion"]) != `{"hasMore":true,"total":3,"values":["prefix","preset"]}` {
		t.Errorf("unexpected completion response for ID %s: HTTP %d, %s", id, res.StatusCode, body)
	}
}

type completionReadProbe struct {
	t *testing.T
}

func (p completionReadProbe) Read([]byte) (int, error) {
	p.t.Error("rejected HTTP request body was read")
	return 0, io.EOF
}

func TestIncomingStatefulCompletionRejectedBeforeRead(t *testing.T) {
	db, owner, _ := incomingTestCore(t)
	grant := incomingGrant(t, db, owner, "token", false, core.Policy{})
	handler := NewMCPHandler(CoreBackend{DB: db}, "")
	for _, tc := range []struct {
		bearer, contentType, accept string
		want                        int
	}{
		{"", "application/json", "application/json, text/event-stream", http.StatusUnauthorized},
		{grant.Secret, "text/plain", "application/json, text/event-stream", http.StatusUnsupportedMediaType},
		{grant.Secret, "application/json", "application/json", http.StatusBadRequest},
		{grant.Secret, "application/json", "application/json, text/event-stream", http.StatusNotFound},
	} {
		req := httptest.NewRequest(http.MethodPost, "/mcp", completionReadProbe{t})
		req.Header.Set("Mcp-Protocol-Version", incomingStatefulCompletionVersion)
		req.Header.Set("Mcp-Session-Id", "missing-session")
		req.Header.Set("Content-Type", tc.contentType)
		req.Header.Set("Accept", tc.accept)
		if tc.bearer != "" {
			req.Header.Set("Authorization", "Bearer "+tc.bearer)
		}
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, req)
		if response.Code != tc.want {
			t.Errorf("expected HTTP %d, got %d", tc.want, response.Code)
		}
	}
}
