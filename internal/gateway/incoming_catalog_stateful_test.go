package gateway

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"mcp-bridge/internal/core"
)

const initializedCatalogSession = `{"jsonrpc":"2.0","method":"notifications/initialized"}`

func cleanupStatefulCatalogTestHandler(t *testing.T, shutdown func(context.Context) error) {
	t.Helper()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := shutdown(ctx); err != nil {
			t.Error("shutdown", err)
		}
	})
}

func statefulCatalogTestPost(t *testing.T, endpoint, bearer, session, message string) (*http.Response, string) {
	t.Helper()
	return incomingHTTP(t, endpoint, bearer, session, "", message,
		map[string]string{"Mcp-Protocol-Version": incomingStatefulCompletionVersion})
}

func statefulCatalogTestSession(t *testing.T, endpoint, bearer string, wantCapability bool) string {
	t.Helper()
	body := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}`
	response, raw := statefulCatalogTestPost(t, endpoint, bearer, "", body)
	session := response.Header.Get("Mcp-Session-Id")
	if response.StatusCode != http.StatusOK || session == "" ||
		strings.Contains(raw, `"tools":{"listChanged":true}`) != wantCapability {
		t.Fatalf("unexpected initialize response: HTTP %d, capability wanted %t, body %s", response.StatusCode, wantCapability, raw)
	}
	return session
}

func statefulCatalogTestInitialize(t *testing.T, endpoint, bearer, session string) {
	t.Helper()
	response, raw := statefulCatalogTestPost(t, endpoint, bearer, session, initializedCatalogSession)
	if response.StatusCode != http.StatusAccepted || raw != "" {
		t.Fatalf("unexpected initialized response: HTTP %d, body %s", response.StatusCode, raw)
	}
}

func statefulCatalogTestRequest(ctx context.Context, method, endpoint, bearer, session string) *http.Request {
	r, err := http.NewRequestWithContext(ctx, method, endpoint, nil)
	if err != nil {
		panic(err)
	}
	r.Header.Set("Mcp-Protocol-Version", incomingStatefulCompletionVersion)
	r.Header.Set("Accept", "text/event-stream")
	if session != "" {
		r.Header.Set("Mcp-Session-Id", session)
	}
	if bearer != "" {
		r.Header.Set("Authorization", "Bearer "+bearer)
	}
	return r
}

func openStatefulCatalogTestStream(t *testing.T, endpoint, bearer, session string) *catalogTestStream {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	t.Cleanup(cancel)
	r := statefulCatalogTestRequest(ctx, http.MethodGet, endpoint, bearer, session)
	response, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { response.Body.Close() })
	if response.StatusCode != http.StatusOK || response.Header.Get("Content-Type") != "text/event-stream" ||
		response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("X-Accel-Buffering") != "no" {
		t.Fatalf("unexpected standalone GET headers: HTTP %d", response.StatusCode)
	}
	lines := bufio.NewScanner(response.Body)
	if !lines.Scan() || lines.Text() != ": ok" || !lines.Scan() || lines.Text() != "" {
		t.Fatal("missing complete SDK preamble", lines.Err())
	}
	return &catalogTestStream{t: t, res: response, lines: lines, cancel: cancel}
}

func statefulCatalogTestEvent(s *catalogTestStream) {
	s.t.Helper()
	frame := s.data()
	if frame.Method != catalogChangedMethod || len(frame.ID) != 0 || len(frame.Params) != 0 ||
		len(frame.Result) != 0 || len(frame.Error) != 0 {
		s.t.Fatalf("unexpected standalone notification: %+v", frame)
	}
}

func statefulCatalogTestEOF(s *catalogTestStream) {
	s.t.Helper()
	for {
		frame, comment, ok := s.next()
		if !ok {
			return
		}
		if !comment {
			s.t.Fatalf("unexpected notification at close: %s", frame.Method)
		}
	}
}

func statefulCatalogTestStatus(t *testing.T, method, endpoint, bearer, session string, headers map[string]string, want int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	r := statefulCatalogTestRequest(ctx, method, endpoint, bearer, session)
	for name, value := range headers {
		r.Header.Set(name, value)
	}
	response, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != want {
		t.Fatalf("%s returned %d, want %d", method, response.StatusCode, want)
	}
}

type statefulReadFixture struct {
	catalogFixture
	reads       atomic.Int64
	readEntered chan struct{}
	allowRead   <-chan struct{}
}

func (f *statefulReadFixture) Resolve(ctx context.Context, link, bearer string) (Access, error) {
	if ctx.Value(incomingIdentityKey{}) != nil && auth.TokenInfoFromContext(ctx) == nil {
		if f.reads.Add(1) == 1 && f.readEntered != nil {
			close(f.readEntered)
			select {
			case <-ctx.Done():
				return Access{}, ctx.Err()
			case <-f.allowRead:
			}
		}
	}
	return f.catalogFixture.Resolve(ctx, link, bearer)
}

func TestIncomingCatalogStatefulWire(t *testing.T) {
	f := &statefulReadFixture{}
	f.setCatalog(catalogTestToolA)
	handler, shutdown := NewManagedMCPHandler(f, "")
	h := handler.(*incomingHandler)
	h.catalogs.interval = 20 * time.Millisecond
	server := catalogTestServer(h)
	t.Cleanup(server.Close)
	cleanupStatefulCatalogTestHandler(t, shutdown)
	endpoint := server.URL + "/mcp"
	const bearer = "first"
	session := statefulCatalogTestSession(t, endpoint, bearer, true)
	early := openStatefulCatalogTestStream(t, endpoint, bearer, session)
	for _, tc := range []struct {
		bearer, session string
		headers         map[string]string
		want            int
	}{
		{bearer, "", nil, 400},
		{bearer, "unknown", nil, 404},
		{"different", session, nil, 403},
		{bearer, session, map[string]string{"Origin": "https://example.test"}, 403},
		{bearer, session, map[string]string{"Accept": "application/json"}, 400},
		{bearer, session, map[string]string{"Mcp-Protocol-Version": "2025-bad"}, 400},
		{bearer, session, map[string]string{"Last-Event-ID": "00"}, 400},
		{bearer, session, nil, 409},
	} {
		statefulCatalogTestStatus(t, http.MethodGet, endpoint, tc.bearer, tc.session, tc.headers, tc.want)
	}
	f.setCatalog(catalogTestToolB)
	if f.reads.Load() != 0 {
		t.Fatal("early GET started reads before initialized")
	}
	statefulCatalogTestInitialize(t, endpoint, bearer, session)
	statefulCatalogTestEvent(early)
	early.quiet()
	f.setCatalog(catalogTestToolA)
	statefulCatalogTestEvent(early)
	early.quiet()
	early.res.Body.Close()
	early.cancel()
	waitStatefulCatalog(t, func() bool {
		h.catalogs.mu.Lock()
		defer h.catalogs.mu.Unlock()
		return h.catalogs.active == 0
	})
	reopened := openStatefulCatalogTestStream(t, endpoint, bearer, session)
	reopened.quiet()
	f.setCatalog(catalogTestToolA, catalogTestToolB)
	statefulCatalogTestEvent(reopened)
	statefulCatalogTestStatus(t, http.MethodDelete, endpoint, bearer, session, nil, 204)
	statefulCatalogTestEOF(reopened)
	statefulCatalogTestStatus(t, http.MethodGet, endpoint, bearer, session, nil, 404)
}

func TestIncomingCatalogStatefulStartupChange(t *testing.T) {
	release := make(chan struct{})
	f := &statefulReadFixture{readEntered: make(chan struct{}), allowRead: release}
	const initial = `{"name":"a","description":"startup snapshot","inputSchema":{"type":"object"}}`
	f.setCatalog(initial)
	handler, shutdown := NewManagedMCPHandler(f, "")
	handler.(*incomingHandler).catalogs.interval = 20 * time.Millisecond
	server := catalogTestServer(handler)
	t.Cleanup(server.Close)
	cleanupStatefulCatalogTestHandler(t, shutdown)
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}()
	endpoint := server.URL + "/mcp"
	session := statefulCatalogTestSession(t, endpoint, "wire", true)
	statefulCatalogTestInitialize(t, endpoint, "wire", session)
	stream := openStatefulCatalogTestStream(t, endpoint, "wire", session)
	select {
	case <-f.readEntered:
	case <-time.After(2 * time.Second):
		t.Fatal("observer did not reach its first catalog read")
	}
	response, raw := statefulCatalogTestPost(t, endpoint, "wire", session, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	if response.StatusCode != http.StatusOK || !strings.Contains(raw, "startup snapshot") {
		t.Fatalf("tools/list did not return the opening snapshot: %d %s", response.StatusCode, raw)
	}
	f.setCatalog(catalogTestToolB)
	close(release)
	statefulCatalogTestEvent(stream)
	stream.quiet()
}

func waitStatefulCatalog(t *testing.T, condition func() bool) {
	t.Helper()
	timer := time.NewTimer(3 * time.Second)
	defer timer.Stop()
	ticker := time.NewTicker(time.Millisecond)
	defer ticker.Stop()
	for !condition() {
		select {
		case <-timer.C:
			t.Fatal("catalog state did not settle")
		case <-ticker.C:
		}
	}
}

func TestIncomingCatalogStatefulSDKClient(t *testing.T) {
	f := &catalogFixture{}
	f.setCatalog(catalogTestToolA)
	handler, shutdown := NewManagedMCPHandler(f, "")
	handler.(*incomingHandler).catalogs.interval = 20 * time.Millisecond
	events := make(chan struct{}, 1)
	messages := make(chan string, 16)
	heartbeat := make(chan struct{}, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handler.ServeHTTP(statefulHeartbeatWriter{w, heartbeat}, r)
	}))
	t.Cleanup(server.Close)
	cleanupStatefulCatalogTestHandler(t, shutdown)
	client := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, &mcp.ClientOptions{
		ToolListChangedHandler: func(context.Context, *mcp.ToolListChangedRequest) { events <- struct{}{} },
	})
	httpClient := &http.Client{Transport: transportFunc(func(r *http.Request) (*http.Response, error) {
		if r.Method == http.MethodGet {
			messages <- "GET"
		} else if r.Method == http.MethodPost && r.GetBody != nil {
			data, err := r.GetBody()
			if err == nil {
				body, err := io.ReadAll(data)
				data.Close()
				if err == nil && strings.Contains(string(body), "notifications/initialized") {
					messages <- "initialized"
				}
			}
		}
		return http.DefaultTransport.RoundTrip(r)
	})}
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	session, err := client.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: server.URL + "/mcp", HTTPClient: httpClient, MaxRetries: -1},
		&mcp.ClientSessionOptions{ProtocolVersion: incomingStatefulCompletionVersion})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { session.Close() })
	for _, want := range []string{"GET", "initialized"} {
		select {
		case got := <-messages:
			if got != want {
				t.Fatalf("SDK request %s, want %s", got, want)
			}
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	select {
	case <-heartbeat:
	case <-ctx.Done():
		t.Fatal("SDK GET never received a heartbeat")
	}
	f.setCatalog(catalogTestToolB)
	select {
	case <-events:
	case <-ctx.Done():
		t.Fatal("SDK client did not receive the catalog change")
	}
}

type statefulHeartbeatWriter struct {
	http.ResponseWriter
	heartbeat chan<- struct{}
}

func (w statefulHeartbeatWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w statefulHeartbeatWriter) Write(data []byte) (int, error) {
	if string(data) == ":\n\n" {
		select {
		case w.heartbeat <- struct{}{}:
		default:
		}
	}
	return w.ResponseWriter.Write(data)
}

func replaceStatefulCatalogTestSDK(h *incomingHandler, timeout time.Duration, configure func(*mcp.Server)) {
	sdk := mcp.NewStreamableHTTPHandler(func(r *http.Request) *mcp.Server {
		s := h.server(r.Context().Value(incomingIdentityKey{}).(incomingIdentity), nil, nil, statefulCompletion, nil, nil)
		if configure != nil {
			configure(s)
		}
		return s
	}, &mcp.StreamableHTTPOptions{SessionTimeout: timeout})
	h.stream = auth.RequireBearerToken(func(ctx context.Context, _ string, _ *http.Request) (*auth.TokenInfo, error) {
		id := ctx.Value(incomingIdentityKey{}).(incomingIdentity)
		return &auth.TokenInfo{UserID: id.binding()}, nil
	}, &auth.RequireBearerTokenOptions{AllowMissingExpiration: true})(sdk)
}

func TestIncomingCatalogStatefulConcurrentFrames(t *testing.T) {
	f := &catalogFixture{}
	f.setCatalog(catalogTestToolA)
	handler, shutdown := NewManagedMCPHandler(f, "")
	h := handler.(*incomingHandler)
	h.catalogs.interval = 20 * time.Millisecond
	blocked, release := make(chan struct{}), make(chan struct{})
	replaceStatefulCatalogTestSDK(h, time.Minute, func(s *mcp.Server) {
		s.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
			return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
				if method == catalogListenMethod {
					close(blocked)
					<-release
				}
				return next(ctx, method, req)
			}
		})
	})
	server := catalogTestServer(h)
	t.Cleanup(server.Close)
	cleanupStatefulCatalogTestHandler(t, shutdown)
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}()
	endpoint := server.URL + "/mcp"
	const bearer = "wire"
	session := statefulCatalogTestSession(t, endpoint, bearer, true)
	statefulCatalogTestInitialize(t, endpoint, bearer, session)
	watch := openStatefulCatalogTestStream(t, endpoint, bearer, session)
	watch.quiet()
	// A second session with the same credential has a separate HTTP response.
	other := statefulCatalogTestSession(t, endpoint, bearer, true)
	otherWatch := openStatefulCatalogTestStream(t, endpoint, bearer, other)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	batch, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(
		`[{"jsonrpc":"2.0","id":120,"method":"subscriptions/listen","params":{}},{"jsonrpc":"2.0","id":121,"method":"ping"}]`))
	if err != nil {
		t.Fatal(err)
	}
	batch.Header.Set("Authorization", "Bearer "+bearer)
	batch.Header.Set("Content-Type", "application/json")
	batch.Header.Set("Accept", "application/json, text/event-stream")
	batch.Header.Set("Mcp-Session-Id", session)
	type batchResult struct {
		raw string
		err error
	}
	batchResponse := make(chan batchResult, 1)
	go func() {
		response, err := http.DefaultClient.Do(batch)
		if err != nil {
			batchResponse <- batchResult{err: err}
			return
		}
		defer response.Body.Close()
		data, err := io.ReadAll(response.Body)
		batchResponse <- batchResult{string(data), err}
	}()
	select {
	case <-blocked:
	case <-ctx.Done():
		t.Fatal("batch did not reach SDK")
	}
	// Use public SDK pings so the SDK itself writes frames to each actual GET.
	sdkSession := func(session string) *mcp.ServerSession {
		request := statefulCatalogTestRequest(ctx, http.MethodGet, endpoint, bearer, session)
		sessionID := statefulCatalogKey{session, (incomingIdentity{account: "fixture", grant: "fixture-token", bearer: bearer, path: "/mcp", host: request.Host}).binding()}
		entry := h.catalogSessions.lookup(sessionID)
		if entry == nil {
			t.Fatal("missing SDK session")
		}
		return entry.session
	}
	ss := sdkSession(session)
	otherSDK := sdkSession(other)
	const pings = 16
	results := make(chan error, pings+1)
	pingReply := func(session string, id json.RawMessage) {
		t.Helper()
		response, raw := statefulCatalogTestPost(t, endpoint, bearer, session, fmt.Sprintf(`{"jsonrpc":"2.0","id":%s,"result":{}}`, id))
		if response.StatusCode != http.StatusAccepted {
			t.Fatalf("ping reply rejected: %s", raw)
		}
	}
	f.setCatalog(catalogTestToolB)
	// Only the direct catalog frame should arrive while this listen POST
	// owns the SDK's out-of-band routing priority.
	statefulCatalogTestEvent(watch)
	close(release)
	var response batchResult
	select {
	case response = <-batchResponse:
	case <-ctx.Done():
		t.Fatal("SDK batch did not finish")
	}
	if response.err != nil {
		t.Fatal(response.err)
	}
	var subscribeError, pingResult bool
	for line := range strings.SplitSeq(response.raw, "\n") {
		data, ok := strings.CutPrefix(line, "data: ")
		if !ok {
			continue
		}
		var frame catalogTestFrame
		if err := json.Unmarshal([]byte(data), &frame); err != nil {
			t.Fatal(err)
		}
		switch string(frame.ID) {
		case "120":
			subscribeError = exactFeatureObject(frame.Error).string("message") != "" && string(exactFeatureObject(frame.Error)["code"]) == "-32601"
		case "121":
			pingResult = string(frame.Result) == "{}" && len(frame.Error) == 0
		default:
			t.Fatalf("unexpected batch frame %s", data)
		}
	}
	if !subscribeError || !pingResult {
		t.Fatalf("unexpected SDK batch response %s", response.raw)
	}
	for range pings {
		go func() { results <- ss.Ping(ctx, nil) }()
	}
	f.setCatalog(catalogTestToolA, catalogTestToolB)
	seenChange := false
	for seenPings := 0; seenPings < pings || !seenChange; {
		if !watch.lines.Scan() {
			t.Fatal("missing complete event", watch.lines.Err())
		}
		if watch.lines.Text() == "" {
			continue
		}
		if strings.HasPrefix(watch.lines.Text(), ":") {
			if !watch.lines.Scan() || watch.lines.Text() != "" {
				t.Fatal("broken heartbeat frame")
			}
			continue
		}
		if watch.lines.Text() != "event: message" || !watch.lines.Scan() {
			t.Fatal("invalid SSE event framing")
		}
		data, ok := strings.CutPrefix(watch.lines.Text(), "data: ")
		var frame catalogTestFrame
		if !ok || json.Unmarshal([]byte(data), &frame) != nil || !watch.lines.Scan() || watch.lines.Text() != "" {
			t.Fatal("invalid SSE data framing")
		}
		switch frame.Method {
		case catalogChangedMethod:
			if seenChange || len(frame.ID) != 0 || len(frame.Params) != 0 {
				t.Fatal("invalid change notification")
			}
			seenChange = true
		case "ping":
			pingReply(session, frame.ID)
			seenPings++
		default:
			t.Fatalf("unexpected GET frame %s", data)
		}
	}
	// The second GET opened before its initialized. It cannot receive
	// the first session's signals while the second watcher is gated.
	go func() { results <- otherSDK.Ping(ctx, nil) }()
	otherPing := otherWatch.data()
	if otherPing.Method != "ping" {
		t.Fatalf("second GET received %s before initialized", otherPing.Method)
	}
	pingReply(other, otherPing.ID)
	for range pings + 1 {
		if err := <-results; err != nil {
			t.Fatal(err)
		}
	}
	statefulCatalogTestInitialize(t, endpoint, bearer, other)
	statefulCatalogTestEvent(otherWatch)
	otherWatch.quiet()
	closeCatalogTestHandler(t, shutdown)
	statefulCatalogTestEOF(watch)
	statefulCatalogTestEOF(otherWatch)
}

func TestIncomingCatalogStatefulExpiryAndAdmission(t *testing.T) {
	f := &catalogFixture{}
	f.setCatalog(catalogTestToolA)
	handler, shutdown := NewManagedMCPHandler(f, "")
	h := handler.(*incomingHandler)
	h.catalogs.interval = 20 * time.Millisecond
	replaceStatefulCatalogTestSDK(h, 2*time.Second, nil)
	server := catalogTestServer(h)
	t.Cleanup(server.Close)
	cleanupStatefulCatalogTestHandler(t, shutdown)
	endpoint := server.URL + "/mcp"
	const bearer = "wire"
	sessions := make([]string, statefulCatalogSessionsPerAccount)
	for i := range sessions {
		sessions[i] = statefulCatalogTestSession(t, endpoint, bearer, true)
	}
	overflow := statefulCatalogTestSession(t, endpoint, bearer, false)
	statefulCatalogTestStatus(t, http.MethodGet, endpoint, bearer, overflow, nil, 200)
	stream := openStatefulCatalogTestStream(t, endpoint, bearer, sessions[0])
	// No initialized notification follows this early GET.
	statefulCatalogTestEOF(stream)
	waitStatefulCatalog(t, func() bool {
		h.catalogSessions.mu.Lock()
		defer h.catalogSessions.mu.Unlock()
		return len(h.catalogSessions.entries) == 0
	})
	statefulCatalogTestStatus(t, http.MethodGet, endpoint, bearer, sessions[0], nil, 404)
	statefulCatalogTestSession(t, endpoint, bearer, true)
}

func TestIncomingCatalogStatefulActiveAdmission(t *testing.T) {
	f := &catalogFixture{}
	f.setCatalog(catalogTestToolA)
	handler, shutdown := NewManagedMCPHandler(f, "")
	h := handler.(*incomingHandler)
	h.catalogs.interval = 20 * time.Millisecond
	server := catalogTestServer(h)
	t.Cleanup(server.Close)
	cleanupStatefulCatalogTestHandler(t, shutdown)
	endpoint := server.URL + "/mcp"
	// Modern and stateful GET subscriptions share one account quota.
	modern := openCatalogTestStream(t, endpoint, "wire", "1", catalogTestFilter)
	modern.ack(true)
	var active []*catalogTestStream
	for range catalogStreamsPerAccount - 1 {
		session := statefulCatalogTestSession(t, endpoint, "wire", true)
		statefulCatalogTestInitialize(t, endpoint, "wire", session)
		stream := openStatefulCatalogTestStream(t, endpoint, "wire", session)
		stream.quiet()
		active = append(active, stream)
	}
	overflow := statefulCatalogTestSession(t, endpoint, "wire", true)
	statefulCatalogTestInitialize(t, endpoint, "wire", overflow)
	extra := openStatefulCatalogTestStream(t, endpoint, "wire", overflow)
	h.catalogs.mu.Lock()
	count := h.catalogs.active
	h.catalogs.mu.Unlock()
	if count != catalogStreamsPerAccount {
		t.Fatalf("active subscription count = %d", count)
	}
	extra.res.Body.Close()
	extra.cancel()
	active[0].res.Body.Close()
	active[0].cancel()
	waitStatefulCatalog(t, func() bool {
		h.catalogs.mu.Lock()
		defer h.catalogs.mu.Unlock()
		return h.catalogs.active == catalogStreamsPerAccount-1
	})
	reopened := openStatefulCatalogTestStream(t, endpoint, "wire", overflow)
	reopened.quiet()
	f.setCatalog(catalogTestToolB)
	statefulCatalogTestEvent(reopened)
}

func TestIncomingCatalogStatefulWriteDeadlines(t *testing.T) {
	for _, phase := range []string{"opening", "notification", "blocked flush"} {
		t.Run(phase, func(t *testing.T) {
			f := &catalogFixture{}
			f.setCatalog(catalogTestToolA)
			handler, shutdown := NewManagedMCPHandler(f, "")
			handler.(*incomingHandler).catalogs.interval = 20 * time.Millisecond
			server := catalogTestServer(handler)
			t.Cleanup(server.Close)
			cleanupStatefulCatalogTestHandler(t, shutdown)
			endpoint := server.URL + "/mcp"
			session := statefulCatalogTestSession(t, endpoint, "wire", true)
			statefulCatalogTestInitialize(t, endpoint, "wire", session)
			w := &catalogFailWriter{ResponseRecorder: httptest.NewRecorder(), failAt: 3}
			if phase == "opening" {
				w.failAt = 1
			}
			if phase == "blocked flush" {
				writer, unread := net.Pipe()
				defer writer.Close()
				defer unread.Close()
				w.blocked = writer
			}
			w.onFlush = func(i int) {
				if i == 2 {
					f.setCatalog(catalogTestToolB)
				}
			}
			ctx, cancel := context.WithTimeout(t.Context(), catalogWriteTimeout+3*time.Second)
			defer cancel()
			handler.ServeHTTP(w, statefulCatalogTestRequest(ctx, http.MethodGet, endpoint, "wire", session))
			if ctx.Err() != nil || w.flushes != w.failAt || !w.activeDeadline.IsZero() {
				t.Fatalf("flush failure retained GET or deadline, flushes=%d", w.flushes)
			}
			body := w.Body.String()
			if strings.Count(body, catalogChangedMethod) != w.failAt/3 {
				t.Fatalf("unexpected marker count before failed flush: %q", body)
			}
			if phase == "blocked flush" {
				var netErr net.Error
				if !errors.As(w.flushErr, &netErr) || !netErr.Timeout() {
					t.Fatal("blocked flush did not expire at the write deadline", w.flushErr)
				}
			}
		})
	}
}

type statefulBlockedWriter struct {
	*catalogFailWriter
	err error
}

func (w *statefulBlockedWriter) Write(data []byte) (int, error) {
	n, err := w.blocked.Write(data)
	w.err = err
	return n, err
}

func TestIncomingCatalogStatefulSDKWrites(t *testing.T) {
	t.Run("SDK pair excludes catalog send", func(t *testing.T) {
		response := &catalogFailWriter{ResponseRecorder: httptest.NewRecorder(), onFlush: func(int) {}}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		writer := &catalogGETWriter{ResponseWriter: response, request: ctx, cancel: cancel}
		writer.Header().Set("Content-Type", "text/event-stream")
		writer.WriteHeader(http.StatusOK)
		type result struct {
			sent bool
			err  error
		}
		attempt := make(chan result, 1)
		writer.mu.Lock()
		go func() {
			sent, err := writer.send(statefulCatalogMarker)
			attempt <- result{sent, err}
		}()
		select {
		case got := <-attempt:
			writer.mu.Unlock()
			if got.sent || got.err != nil {
				t.Fatalf("busy SDK writer allowed a catalog write: %+v", got)
			}
		case <-time.After(time.Second):
			writer.mu.Unlock()
			<-attempt
			t.Fatal("catalog send waited for the SDK writer with a stale candidate")
		}
		const sdkFrame = "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\n\n"
		if _, err := writer.Write([]byte(sdkFrame)); err != nil {
			t.Fatal(err)
		}
		if sent, err := writer.send(statefulCatalogMarker); sent || err != nil || response.activeDeadline.IsZero() {
			t.Fatalf("pending SDK frame allowed a catalog write or lost its deadline: %t %v", sent, err)
		}
		if err := writer.FlushError(); err != nil {
			t.Fatal(err)
		}
		if sent, err := writer.send(statefulCatalogMarker); !sent || err != nil {
			t.Fatalf("catalog write after SDK flush: %t %v", sent, err)
		}
		if response.Body.String() != sdkFrame+statefulCatalogMarker || !response.activeDeadline.IsZero() {
			t.Fatal("bad frame order or write deadline remained active")
		}
		writer.finish()
		if sent, err := writer.send(statefulCatalogMarker); sent || !errors.Is(err, context.Canceled) {
			t.Fatalf("finished GET allowed a catalog write: %t %v", sent, err)
		}
	})
	t.Run("blocked SDK write", func(t *testing.T) {
		blocked, unread := net.Pipe()
		defer blocked.Close()
		defer unread.Close()
		response := &statefulBlockedWriter{catalogFailWriter: &catalogFailWriter{
			ResponseRecorder: httptest.NewRecorder(), blocked: blocked,
		}}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		writer := &catalogGETWriter{ResponseWriter: response, request: ctx, cancel: cancel}
		writer.Header().Set("Content-Type", "text/event-stream")
		writer.WriteHeader(http.StatusOK)
		_, err := writer.Write([]byte(statefulCatalogPreamble))
		var netErr net.Error
		if !errors.As(err, &netErr) || !netErr.Timeout() || ctx.Err() == nil || !response.activeDeadline.IsZero() {
			t.Fatalf("blocked SDK write did not time out and cancel GET: %v", err)
		}
		if err := writer.FlushError(); !errors.Is(err, context.Canceled) {
			t.Fatalf("SDK flush after failed write: %v", err)
		}
	})
}

func TestIncomingCatalogStatefulCore(t *testing.T) {
	for _, driver := range []string{"sqlite", "postgres"} {
		t.Run(driver, func(t *testing.T) {
			dsn := filepath.Join(t.TempDir(), "stateful-catalog.sqlite")
			if driver == "postgres" {
				dsn = catalogTestPostgres(t)
			}
			ctx := t.Context()
			db, err := core.Open(ctx, core.Config{Driver: driver, DSN: dsn, Key: make([]byte, 32)})
			if err != nil {
				t.Fatal("open catalog test database", err)
			}
			t.Cleanup(func() { db.Close() })
			account, err := db.Register(ctx, "owner", "test-password-owner", "")
			if err != nil {
				t.Fatal(err)
			}
			u, err := db.SaveUpstream(ctx, account.ID, core.Upstream{Name: "source", URL: "https://example.test/mcp", Transport: "streamable"})
			if err != nil {
				t.Fatal(err)
			}
			setCatalog := func(a, b string) {
				t.Helper()
				if err := db.CatalogFor(ctx, account.ID, u, []json.RawMessage{json.RawMessage(a), json.RawMessage(b)}); err != nil {
					t.Fatal(err)
				}
			}
			setCatalog(catalogTestToolA, catalogTestToolB)
			policy := func(tool string) core.Policy {
				return core.Policy{Upstreams: map[string]core.Selection{u.ID: {Tools: []string{tool}}}}
			}
			manual := incomingGrant(t, db, account.ID, "token", false, policy("a"))
			protected := incomingGrant(t, db, account.ID, "link", true, policy("b"))
			handler, shutdown := NewManagedMCPHandler(CoreBackend{DB: db}, "")
			handler.(*incomingHandler).catalogs.interval = 20 * time.Millisecond
			server := catalogTestServer(handler)
			t.Cleanup(server.Close)
			cleanupStatefulCatalogTestHandler(t, shutdown)
			open := func(path string) *catalogTestStream {
				t.Helper()
				endpoint := server.URL + path
				session := statefulCatalogTestSession(t, endpoint, manual.Secret, true)
				statefulCatalogTestInitialize(t, endpoint, manual.Secret, session)
				stream := openStatefulCatalogTestStream(t, endpoint, manual.Secret, session)
				stream.quiet()
				return stream
			}
			common := open("/mcp")
			link := open("/mcp/" + protected.Secret)
			const modifiedB = `{"name":"b","description":"changed","inputSchema":{"type":"object"}}`
			setCatalog(catalogTestToolA, modifiedB)
			statefulCatalogTestEvent(link)
			common.quiet()
			const hiddenShape = `{"name":"a","inputSchema":{"type":"object"},"outputSchema":{"type":"array"}}`
			setCatalog(hiddenShape, modifiedB)
			common.quiet()
			link.quiet()
			const modifiedA = `{"name":"a","description":"changed","inputSchema":{"type":"object"}}`
			setCatalog(modifiedA, modifiedB)
			statefulCatalogTestEvent(common)
			link.quiet()
			protected.Policy = policy("a")
			if _, err := db.SaveGrant(ctx, account.ID, protected); err != nil {
				t.Fatal(err)
			}
			statefulCatalogTestEvent(link)
			common.quiet()
			if err := db.DeleteGrant(ctx, account.ID, manual.ID); err != nil {
				t.Fatal(err)
			}
			statefulCatalogTestEOF(common)
			statefulCatalogTestEOF(link)
		})
	}
}
