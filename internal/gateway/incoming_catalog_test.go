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
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type catalogFixture struct {
	list    atomic.Pointer[Access]
	deny    atomic.Bool
	confirm func() (bool, error)
}

func (f *catalogFixture) Resolve(context.Context, string, string) (Access, error) {
	if f.deny.Load() {
		return Access{}, errIncomingDenied
	}
	return *f.list.Load(), nil
}

func (*catalogFixture) NetworkPolicy(context.Context) (NetworkPolicy, error) {
	return NetworkPolicy{}, nil
}

func (f *catalogFixture) incomingCatalogCandidate(ctx context.Context, id incomingIdentity, _ string) (Access, func(context.Context) (bool, error), error) {
	a, err := f.Resolve(ctx, id.link, id.bearer)
	return a, func(context.Context) (bool, error) {
		if f.confirm != nil {
			return f.confirm()
		}
		return true, nil
	}, err
}

func (f *catalogFixture) setCatalog(definitions ...string) {
	tools := make([]json.RawMessage, len(definitions))
	for i, definition := range definitions {
		tools[i] = json.RawMessage(definition)
	}
	f.list.Store(&Access{AccountID: "fixture", GrantID: "fixture-token", Upstreams: []Upstream{
		{ID: "source", AllTools: true, Catalog: tools},
	}})
}

const catalogTestToolA = `{"name":"a","inputSchema":{"type":"object"}}`
const catalogTestToolB = `{"name":"b","inputSchema":{"type":"object"}}`
const catalogTestFilter = `{"toolsListChanged":true}`

func catalogTestBody(id, method, params string) string {
	if params != "" {
		params = "," + params
	}
	return `{"jsonrpc":"2.0","id":` + id + `,"method":"` + method + `","params":{"_meta":` +
		`{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}` + params + `}}`
}

func catalogTestRequest(ctx context.Context, endpoint, bearer, id, filter string) *http.Request {
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint,
		strings.NewReader(catalogTestBody(id, catalogListenMethod, `"notifications":`+filter)))
	if err != nil {
		panic(err)
	}
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Accept", "application/json, text/event-stream")
	r.Header.Set("Mcp-Protocol-Version", incomingStatelessVersion)
	r.Header.Set("Mcp-Method", catalogListenMethod)
	if bearer != "" {
		r.Header.Set("Authorization", "Bearer "+bearer)
	}
	return r
}

type catalogTestFrame struct {
	ID     json.RawMessage `json:"id"`
	Method string          `json:"method"`
	Params json.RawMessage `json:"params"`
	Result json.RawMessage `json:"result"`
	Error  json.RawMessage `json:"error"`
}

type catalogTestStream struct {
	t            *testing.T
	id           string
	res          *http.Response
	lines        *bufio.Scanner
	cancel       context.CancelFunc
	commentEpoch uint64
}

var catalogTestHeartbeatEpoch atomic.Uint64

// Label comments only inside the fixture so quiet assertions cannot consume
// buffered heartbeats written before the action under test.
type catalogTestHeartbeatWriter struct{ http.ResponseWriter }

func (w catalogTestHeartbeatWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w catalogTestHeartbeatWriter) Write(data []byte) (int, error) {
	if string(data) != ":\n\n" {
		return w.ResponseWriter.Write(data)
	}
	frame := fmt.Sprintf(": %d\n\n", catalogTestHeartbeatEpoch.Load())
	n, err := io.WriteString(w.ResponseWriter, frame)
	if err != nil {
		return 0, err
	}
	if n != len(frame) {
		return 0, io.ErrShortWrite
	}
	return len(data), nil
}

func catalogTestServer(handler http.Handler) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handler.ServeHTTP(catalogTestHeartbeatWriter{w}, r)
	}))
}

func openCatalogTestStream(t *testing.T, endpoint, bearer, id, filter string) *catalogTestStream {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	t.Cleanup(cancel)
	res, err := http.DefaultClient.Do(catalogTestRequest(ctx, endpoint, bearer, id, filter))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { res.Body.Close() })
	if res.StatusCode != http.StatusOK || res.Header.Get("Content-Type") != "text/event-stream" ||
		res.Header.Get("Cache-Control") != "no-store" || res.Header.Get("X-Accel-Buffering") != "no" {
		t.Fatalf("unexpected listen response %d %s", res.StatusCode, res.Header.Get("Content-Type"))
	}
	return &catalogTestStream{t: t, id: id, res: res, lines: bufio.NewScanner(res.Body), cancel: cancel}
}

func (s *catalogTestStream) next() (frame catalogTestFrame, comment, ok bool) {
	s.t.Helper()
	for s.lines.Scan() {
		line := s.lines.Text()
		if value, isComment := strings.CutPrefix(line, ":"); isComment {
			epoch, err := strconv.ParseUint(strings.TrimSpace(value), 10, 64)
			if err != nil {
				s.t.Fatal("missing SSE heartbeat epoch", err)
			}
			s.commentEpoch = epoch
			return frame, true, true
		}
		data, found := strings.CutPrefix(line, "data: ")
		if found && data != "" {
			if err := json.Unmarshal([]byte(data), &frame); err != nil {
				s.t.Fatal("invalid SSE data", err)
			}
			return frame, false, true
		}
	}
	if err := s.lines.Err(); err != nil {
		s.t.Fatal("reading SSE", err)
	}
	return frame, false, false
}

func (s *catalogTestStream) data() catalogTestFrame {
	s.t.Helper()
	for {
		frame, comment, ok := s.next()
		if !ok {
			s.t.Fatal("subscription ended before the expected frame")
		}
		if !comment {
			return frame
		}
	}
}

func (s *catalogTestStream) metadata(raw json.RawMessage) featureFields {
	s.t.Helper()
	fields := exactFeatureObject(raw)
	if id := exactFeatureObject(fields["_meta"])[mcp.MetaKeySubscriptionID]; string(id) != s.id {
		s.t.Fatalf("correlation ID = %s, want %s", id, s.id)
	}
	return fields
}

func (s *catalogTestStream) ack(wantTools bool) {
	s.t.Helper()
	want := "{}"
	if wantTools {
		want = catalogTestFilter
	}
	s.ackFilter(want)
}

func (s *catalogTestStream) ackFilter(want string) {
	s.t.Helper()
	f := s.data()
	p := s.metadata(f.Params)
	if f.Method != "notifications/subscriptions/acknowledged" || string(p["notifications"]) != want {
		s.t.Fatalf("unexpected ACK: %q %s", f.Method, f.Params)
	}
}

func (s *catalogTestStream) event() {
	s.t.Helper()
	s.eventMethod(catalogChangedMethod)
}

func (s *catalogTestStream) eventMethod(method string) {
	s.t.Helper()
	f := s.data()
	if f.Method != method || len(s.metadata(f.Params)) != 1 {
		s.t.Fatalf("unexpected change notification %q %s", f.Method, f.Params)
	}
}

func (s *catalogTestStream) end() {
	s.t.Helper()
	f := s.data()
	if string(f.ID) != s.id || s.metadata(f.Result).string("resultType") != "complete" || len(f.Error) != 0 {
		s.t.Fatalf("unexpected terminal response %s %s %s", f.ID, f.Result, f.Error)
	}
	if _, _, ok := s.next(); ok {
		s.t.Fatal("received another SSE frame after the terminal response")
	}
}

func (s *catalogTestStream) quiet() {
	s.t.Helper()
	epoch := catalogTestHeartbeatEpoch.Add(1)
	// The first fresh comment may conclude an in-flight poll. The next
	// comment concludes a complete poll after this assertion began.
	for fresh := 0; fresh < 2; {
		if frame, comment, ok := s.next(); !ok || !comment {
			s.t.Fatalf("unexpected frame or EOF while waiting for change: %q %s", frame.Method, frame.Params)
		}
		if s.commentEpoch >= epoch {
			fresh++
		}
	}
}

func closeCatalogTestHandler(t *testing.T, shutdown func(context.Context) error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	if err := shutdown(ctx); err != nil {
		t.Fatal("shutdown", err)
	}
}

func TestIncomingCatalogSubscriptionWire(t *testing.T) {
	f := &catalogFixture{}
	f.setCatalog(catalogTestToolA, catalogTestToolB)
	handler, shutdown := NewManagedMCPHandler(f, "")
	h := handler.(*incomingHandler)
	h.catalogs.interval = 30 * time.Millisecond
	srv := catalogTestServer(h)
	t.Cleanup(srv.CloseClientConnections)
	t.Cleanup(srv.Close)

	endpoint := srv.URL + "/mcp"
	discovery := catalogTestBody(`1`, "server/discover", "")
	res, raw := incomingHTTP(t, endpoint, "", "", "", discovery, map[string]string{
		"Mcp-Protocol-Version": incomingStatelessVersion, "Mcp-Method": "server/discover",
	})
	if res.StatusCode != http.StatusOK || !strings.Contains(raw, `"tools":{"listChanged":true}`) ||
		!strings.Contains(raw, `"prompts":{"listChanged":true}`) || !strings.Contains(raw, `"resources":{"listChanged":true}`) ||
		strings.Count(raw, `"listChanged":true`) != 3 {
		t.Fatalf("unexpected discover response: %s", raw)
	}

	legacy := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}`
	_, raw = incomingHTTP(t, endpoint, "fixture", "", "", legacy, map[string]string{"Mcp-Protocol-Version": incomingStructuredVersion})
	if strings.Contains(raw, `"listChanged":true`) {
		t.Fatalf("legacy session advertised modern catalog notifications: %s", raw)
	}

	const lossyID = "9007199254740993"
	for _, versionCase := range []struct {
		declared string
		code     int64
	}{
		{incomingStatelessVersion, jsonrpc.CodeInvalidRequest},
		{incomingStatefulCompletionVersion, mcp.CodeHeaderMismatch},
	} {
		body := catalogTestBody(lossyID, catalogListenMethod, `"notifications":`+catalogTestFilter)
		body = strings.Replace(body, incomingStatelessVersion, versionCase.declared, 1)
		res, raw = incomingHTTP(t, endpoint, "", "", "", body,
			map[string]string{"Mcp-Protocol-Version": incomingStatelessVersion, "Mcp-Method": catalogListenMethod})
		rejected := exactFeatureObject([]byte(raw))
		var receivedCode int64
		if res.StatusCode != http.StatusBadRequest || res.Header.Get("Content-Type") != "application/json" ||
			string(rejected["id"]) != lossyID || json.Unmarshal(exactFeatureObject(rejected["error"])["code"], &receivedCode) != nil ||
			receivedCode != versionCase.code {
			t.Fatalf("unexpected ID rejection: %d %s", res.StatusCode, raw)
		}
	}

	s := openCatalogTestStream(t, endpoint, "", `"catalog"`, `{"toolsListChanged":true,"promptsListChanged":true,"resourceSubscriptions":["test:uri"]}`)
	s.ackFilter(`{"toolsListChanged":true,"promptsListChanged":true}`)

	for range catalogStreamsPerAccount - 1 {
		other := openCatalogTestStream(t, endpoint, "", `8`, catalogTestFilter)
		other.ack(true)
	}
	overflow := openCatalogTestStream(t, endpoint, "", `9`, catalogTestFilter)
	if f := overflow.data(); len(f.Error) == 0 || string(f.ID) != "9" {
		t.Fatalf("limit was not enforced before ACK: %+v", f)
	}
	empty := openCatalogTestStream(t, endpoint, "", `10`, `{"resourceSubscriptions":["test:uri"]}`)
	empty.ack(false)
	empty.end()

	f.setCatalog(`{"inputSchema": { "type": "object" }, "name":"b"}`, catalogTestToolA)
	s.quiet()
	f.setCatalog(`{"name":"a","inputSchema":{"type":"object","default":9007199254740993}}`, catalogTestToolB)
	s.event()
	f.setCatalog(`{"name":"a","inputSchema":{"type":"object","default":9007199254740992}}`, catalogTestToolB)
	s.event()

	s.cancel()
	s.res.Body.Close()
	now := time.Now()
	for {
		h.catalogs.mu.Lock()
		active := h.catalogs.active
		h.catalogs.mu.Unlock()
		if active == catalogStreamsPerAccount-1 {
			break
		}
		if time.Since(now) > time.Second {
			t.Fatal("cancelled stream did not release its slot")
		}
		time.Sleep(time.Millisecond)
	}
	reopened := openCatalogTestStream(t, endpoint, "", `11`, catalogTestFilter)
	reopened.ack(true)
	reopened.quiet()
	closeCatalogTestHandler(t, shutdown)
	reopened.end()
}

func TestIncomingCatalogRevokedDuringPrewrite(t *testing.T) {
	f := &catalogFixture{}
	f.setCatalog(catalogTestToolA)
	f.confirm = func() (bool, error) {
		f.deny.Store(true)
		return false, errIncomingDenied
	}
	handler, _ := NewManagedMCPHandler(f, "")
	h := handler.(*incomingHandler)
	h.catalogs.interval = 20 * time.Millisecond
	srv := catalogTestServer(h)
	t.Cleanup(srv.Close)
	s := openCatalogTestStream(t, srv.URL+"/mcp", "", `1`, catalogTestFilter)
	s.ack(true)
	f.setCatalog(catalogTestToolB)
	s.end()
}

func TestIncomingCatalogSupersededBeforeWrite(t *testing.T) {
	f := &catalogFixture{}
	f.setCatalog(catalogTestToolA)
	f.confirm = func() (bool, error) {
		f.setCatalog(catalogTestToolA)
		return false, nil
	}
	handler, shutdown := NewManagedMCPHandler(f, "")
	h := handler.(*incomingHandler)
	h.catalogs.interval = 20 * time.Millisecond
	srv := catalogTestServer(h)
	t.Cleanup(srv.Close)
	s := openCatalogTestStream(t, srv.URL+"/mcp", "", `1`, catalogTestFilter)
	s.ack(true)
	f.setCatalog(catalogTestToolB)
	s.quiet()
	closeCatalogTestHandler(t, shutdown)
	s.end()
}

func TestIncomingCatalogGlobalAdmission(t *testing.T) {
	slots := newCatalogSubscriptions()
	for i := range catalogStreamsTotal {
		if !slots.admit(strconv.Itoa(i)) {
			t.Fatal("rejected a stream below the global limit")
		}
	}
	if slots.admit("overflow") {
		t.Fatal("opened a stream above the global limit")
	}
	slots.release("0")
	if !slots.admit("replacement") {
		t.Fatal("slot was not reusable")
	}
	slots.shutdown()
	if slots.admit("shutdown") {
		t.Fatal("opened another stream during shutdown")
	}
	slots.release("replacement")
	for i := 1; i < catalogStreamsTotal; i++ {
		slots.release(strconv.Itoa(i))
	}
	select {
	case <-slots.drained:
	default:
		t.Fatal("shutdown did not observe all slot releases")
	}
}

func TestIncomingCatalogLeaseFollowsWatcherAndHTTP(t *testing.T) {
	slots := newCatalogSubscriptions()
	newWriter := func(ctx context.Context) *catalogListenWriter {
		return &catalogListenWriter{streams: &slots, account: "test", request: ctx}
	}
	finished := newWriter(t.Context())
	finished.finishHTTP()
	if finished.admit() {
		t.Fatal("SDK admitted a watcher after HTTP returned")
	}

	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	if newWriter(cancelled).admit() {
		t.Fatal("SDK admitted a disconnected client")
	}

	first, second := newWriter(t.Context()), newWriter(t.Context())
	if !first.admit() || !second.admit() {
		t.Fatal("could not reserve watcher leases")
	}
	first.finishHTTP()
	second.finishWatch()
	slots.shutdown()
	select {
	case <-slots.drained:
		t.Fatal("shutdown dropped a watcher or its unfinished response")
	default:
	}
	first.finishWatch()
	second.finishHTTP()
	select {
	case <-slots.drained:
	default:
		t.Fatal("shutdown retained released leases")
	}
}

type slowCatalogInit struct {
	*catalogFixture
	reads   atomic.Int32
	entered chan struct{}
}

func (f *slowCatalogInit) Resolve(ctx context.Context, link, bearer string) (Access, error) {
	if f.reads.Add(1) == 2 {
		close(f.entered)
		<-ctx.Done()
		return Access{}, ctx.Err()
	}
	return f.catalogFixture.Resolve(ctx, link, bearer)
}

func TestIncomingCatalogCancellationDuringInitialRead(t *testing.T) {
	f := &slowCatalogInit{catalogFixture: &catalogFixture{}, entered: make(chan struct{})}
	f.setCatalog(catalogTestToolA)
	handler, shutdown := NewManagedMCPHandler(f, "")
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	completed := make(chan error, 1)
	go func() {
		res, err := http.DefaultClient.Do(catalogTestRequest(ctx, srv.URL+"/mcp", "", "1", catalogTestFilter))
		if res != nil {
			res.Body.Close()
		}
		completed <- err
	}()
	select {
	case <-f.entered:
	case <-ctx.Done():
		t.Fatal("subscription did not enter the initial catalog read")
	}
	cancel()
	if err := <-completed; !errors.Is(err, context.Canceled) {
		t.Fatal("client cancellation did not stop the POST", err)
	}
	closeCatalogTestHandler(t, shutdown)
}

type catalogFailWriter struct {
	*httptest.ResponseRecorder
	onFlush        func(int)
	failAt         int
	flushes        int
	activeDeadline time.Time
	blocked        net.Conn
	flushErr       error
}

func (w *catalogFailWriter) SetWriteDeadline(deadline time.Time) error {
	w.activeDeadline = deadline
	if w.blocked != nil {
		return w.blocked.SetWriteDeadline(deadline)
	}
	return nil
}

func (w *catalogFailWriter) FlushError() error {
	if w.activeDeadline.IsZero() {
		return errors.New("no write deadline")
	}
	w.flushes++
	w.onFlush(w.flushes)
	if w.flushes == w.failAt {
		if w.blocked != nil {
			_, w.flushErr = w.blocked.Write([]byte("undrained"))
			return w.flushErr
		}
		return io.ErrClosedPipe
	}
	w.ResponseRecorder.Flush()
	return nil
}

func TestIncomingCatalogFlushFailure(t *testing.T) {
	for _, phase := range []string{"ack", "event", "terminal", "slow"} {
		t.Run(phase, func(t *testing.T) {
			f := &catalogFixture{}
			f.setCatalog(catalogTestToolA)
			handler, shutdown := NewManagedMCPHandler(f, "")
			h := handler.(*incomingHandler)
			h.catalogs.interval = 20 * time.Millisecond
			w := &catalogFailWriter{ResponseRecorder: httptest.NewRecorder(), failAt: 2}
			if phase == "ack" {
				w.failAt = 1
			}
			if phase == "slow" {
				writer, unread := net.Pipe()
				defer writer.Close()
				defer unread.Close()
				w.blocked = writer
			}
			w.onFlush = func(i int) {
				if i != 1 {
					return
				}
				if phase == "event" || phase == "slow" {
					f.setCatalog(catalogTestToolB)
				} else if phase == "terminal" {
					h.catalogs.shutdown()
				}
			}
			ctx, cancel := context.WithTimeout(t.Context(), catalogWriteTimeout+3*time.Second)
			defer cancel()
			handler.ServeHTTP(w, catalogTestRequest(ctx, "http://example.test/mcp", "", `1`, catalogTestFilter))
			closeCatalogTestHandler(t, shutdown)
			if ctx.Err() != nil || w.flushes != w.failAt || !w.activeDeadline.IsZero() {
				t.Fatalf("flush error retained subscription or deadline, flushes=%d", w.flushes)
			}
			body := w.Body.String()
			if (phase == "event" || phase == "slow") && !strings.Contains(body, catalogChangedMethod) ||
				phase == "terminal" && !strings.Contains(body, `"resultType":"complete"`) {
				t.Fatalf("wrong failing frame %s", body)
			}
			if phase == "slow" {
				var netErr net.Error
				if !errors.As(w.flushErr, &netErr) || !netErr.Timeout() {
					t.Fatal("blocked flush did not expire at the write deadline", w.flushErr)
				}
			}
		})
	}
}
