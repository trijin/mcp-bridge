package gateway

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const statefulResourcePushVersion = "2025-11-25"

// Keep the native SDK transport so its negotiated session opens the GET.
// The HTTP boundary separates that GET's notifications from responses to POST.
type statefulResourcePush struct {
	sub                *resourceSubscription
	client             *http.Client
	header             http.Header
	connect            context.Context
	endpoint           string
	admission          context.Context
	cleanup            http.RoundTripper
	subscribeTransport http.RoundTripper

	mu              sync.Mutex
	session         string
	getStarted      bool
	getReady        bool
	stopGET         context.CancelFunc
	getBody         *statefulPushBody
	subscribeDone   chan struct{}
	subscribeSent   bool
	subscribed      bool
	unsubscribeSent bool
	deleteSent      bool
	endOnce         sync.Once
}

func (s *resourceSubscription) attachStateful(admission context.Context, lists *http.Client) error {
	headers, err := configuredHeaders(s.upstream.Headers)
	if err != nil {
		return err
	}
	endpoint, err := url.Parse(s.upstream.URL)
	if err != nil || endpoint.Hostname() == "" || endpoint.User != nil || endpoint.Fragment != "" ||
		(endpoint.Scheme != "http" && endpoint.Scheme != "https") {
		return errUpstream
	}
	ctx, cancel := context.WithTimeout(admission, resourcePushOperationTimeout)
	defer cancel()
	s.push = s.newPush()
	monitor, stopMonitor := context.WithCancel(admission)
	finish := s.endAdmission
	s.endAdmission = sync.OnceFunc(func() {
		stopMonitor()
		finish()
	})
	state := &statefulResourcePush{sub: s, client: s.resourceHTTPClient(true), header: headers, connect: ctx, endpoint: endpoint.String(), admission: monitor}
	if s.options.legacyInbound {
		state.subscribeTransport = s.resourceHTTPClientWithScope(true, state.guardSubscribe).Transport
	}
	if s.options.allowed != nil {
		// Only validated teardown calls use this transport. The SDK can
		// initiate DELETE on GET failure before the local watcher closes.
		// Access and network checks still run for the request and its dial.
		state.cleanup = s.resourceHTTPClientWithScope(true, s.guardAccess).Transport
	}
	s.stateful = state
	client := *state.client
	client.Transport = state
	cs, err := backgroundClient().Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint: state.endpoint, HTTPClient: &client, MaxRetries: -1, MaxEventSize: resourcePushEventLimit,
	}, &mcp.ClientSessionOptions{ProtocolVersion: statefulResourcePushVersion})
	if err != nil {
		return err
	}
	s.session = cs
	init := cs.InitializeResult()
	if init == nil || init.ProtocolVersion != statefulResourcePushVersion || init.Capabilities == nil ||
		init.Capabilities.Resources == nil || !init.Capabilities.Resources.Subscribe || !state.ready() {
		return errIncomingCapability
	}
	if err := s.listed(admission, lists); err != nil {
		return err
	}
	if err := state.subscribe(admission, cs); err != nil {
		return err
	}
	s.started = true
	return s.confirm(admission)
}

func (s *statefulResourcePush) guardSubscribe(ctx context.Context, u Upstream) error {
	if err := s.admission.Err(); err != nil {
		return err
	}
	if err := s.sub.guard(ctx, u); err != nil {
		return err
	}
	// Access checks can block while the detached POST still has time left.
	// Recheck both streams after that work before admitting a new write.
	if s.sub.ctx.Err() != nil || s.sub.push.ended() {
		return errIncomingDenied
	}
	return s.admission.Err()
}

func (s *statefulResourcePush) ready() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.getReady && !s.sub.push.ended()
}

func (s *statefulResourcePush) subscribe(ctx context.Context, cs *mcp.ClientSession) error {
	ctx, cancel := context.WithTimeout(ctx, resourcePushOperationTimeout)
	defer cancel()
	done := make(chan struct{})
	s.mu.Lock()
	if !s.getReady || s.sub.push.ended() || ctx.Err() != nil {
		s.mu.Unlock()
		return errUpstream
	}
	s.subscribeDone = done
	s.mu.Unlock()
	defer close(done)
	if s.subscribeTransport != nil {
		deadline, _ := ctx.Deadline()
		wait, stop := context.WithDeadline(context.WithoutCancel(ctx), deadline)
		defer stop()
		return cs.Subscribe(wait, &mcp.SubscribeParams{URI: s.sub.uri})
	}
	return cs.Subscribe(ctx, &mcp.SubscribeParams{URI: s.sub.uri})
}

func (s *statefulResourcePush) guardGET() {
	ctx := s.admission
	tick := time.NewTicker(s.sub.h.promptCatalogs.recheck)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.sub.push.done:
			return
		case <-tick.C:
			if err := s.sub.verify(ctx); err != nil {
				if ctx.Err() == nil {
					s.endGET()
				}
				return
			}
		}
	}
}

func (s *statefulResourcePush) endGET() {
	s.endOnce.Do(func() {
		s.sub.push.terminal.Store(true)
		close(s.sub.push.done)
		s.mu.Lock()
		cancel := s.stopGET
		s.mu.Unlock()
		if cancel != nil {
			cancel()
		}
	})
}

func (s *statefulResourcePush) close(cs *mcp.ClientSession, started bool) {
	if cs != nil {
		ctx, cancel := context.WithTimeout(context.Background(), catalogWriteTimeout)
		if started && s.ready() {
			_ = cs.Unsubscribe(ctx, &mcp.UnsubscribeParams{URI: s.sub.uri})
		}
		cancel()
		_ = cs.Close()
	}
	s.endGET()
	s.mu.Lock()
	body := s.getBody
	s.mu.Unlock()
	if body != nil {
		_ = body.Close()
	}
}

func (s *statefulResourcePush) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.String() != s.endpoint || req.Header.Get("Last-Event-Id") != "" {
		return nil, errUpstream
	}
	req = req.Clone(req.Context())
	for key, values := range s.header {
		req.Header.Set(key, values[0])
	}
	if req.Method == http.MethodPost {
		return s.post(req)
	}
	s.mu.Lock()
	if !s.sameSession(req) {
		s.mu.Unlock()
		return nil, errUpstream
	}
	switch {
	case req.Method == http.MethodGet && !s.getStarted && !s.sub.push.ended():
		s.getStarted = true
		ctx, cancel := context.WithCancel(req.Context())
		s.stopGET = cancel
		s.mu.Unlock()
		return s.get(req.Clone(ctx), cancel)
	case req.Method == http.MethodDelete && !s.deleteSent:
		s.deleteSent = true
		transport := s.client.Transport
		if s.cleanup != nil {
			transport = s.cleanup
		}
		s.mu.Unlock()
		return transport.RoundTrip(req)
	default:
		s.mu.Unlock()
		return nil, errUpstream
	}
}

// Callers hold mu while checking the one negotiated session.
func (s *statefulResourcePush) sameSession(req *http.Request) bool {
	return s.session != "" && req.Header.Get("Mcp-Session-Id") == s.session &&
		req.Header.Get("Mcp-Protocol-Version") == statefulResourcePushVersion
}

func (s *statefulResourcePush) get(req *http.Request, cancel context.CancelFunc) (*http.Response, error) {
	go s.guardGET()
	stopConnect := context.AfterFunc(s.connect, cancel)
	res, err := s.client.Transport.RoundTrip(req)
	stopConnect()
	if err != nil {
		s.endGET()
		return nil, err
	}
	media, _, _ := mime.ParseMediaType(res.Header.Get("Content-Type"))
	if res.StatusCode != http.StatusOK || media != "text/event-stream" || !statefulResponseSession(res, req.Header.Get("Mcp-Session-Id")) {
		_ = res.Body.Close()
		s.endGET()
		return nil, errUpstream
	}
	body := &statefulPushBody{ReadCloser: res.Body, push: s}
	s.mu.Lock()
	s.getReady = true
	s.getBody = body
	s.mu.Unlock()
	res.Body = body
	return res, nil
}

func statefulResponseSession(res *http.Response, expected string) bool {
	values := res.Header.Values("Mcp-Session-Id")
	return len(values) == 0 || len(values) == 1 && values[0] == expected
}

func (s *statefulResourcePush) post(req *http.Request) (*http.Response, error) {
	raw, err := readResourcePDU(req.Body)
	if err != nil {
		return nil, err
	}
	call := exactFeatureObject(raw)
	method, id := call.string("method"), call["id"]
	if call.string("jsonrpc") != "2.0" || !s.allowPost(req, method, call, id) {
		return nil, errUpstream
	}
	req.Body = io.NopCloser(bytes.NewReader(raw))
	transport := s.client.Transport
	if method == "resources/unsubscribe" && s.cleanup != nil {
		transport = s.cleanup
	}
	if method == "resources/subscribe" && s.subscribeTransport != nil {
		transport = s.subscribeTransport
	}
	res, err := transport.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	raw, err = readResourcePDU(res.Body)
	if err != nil {
		return nil, err
	}
	if !s.acceptPost(req, res, method, id, raw) {
		return nil, errUpstream
	}
	res.Body = io.NopCloser(bytes.NewReader(raw))
	return res, nil
}

func readResourcePDU(body io.ReadCloser) ([]byte, error) {
	defer body.Close()
	raw, err := io.ReadAll(io.LimitReader(body, resourcePushEventLimit+1))
	if err != nil || len(raw) > resourcePushEventLimit {
		return nil, errUpstream
	}
	return raw, nil
}

func (s *statefulResourcePush) allowPost(req *http.Request, method string, call featureFields, id []byte) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if method == "initialize" {
		return s.session == "" && req.Header.Get("Mcp-Session-Id") == "" && stableCompletionID(id)
	}
	if !s.sameSession(req) {
		return false
	}
	if method == "notifications/initialized" {
		return id == nil && !s.sub.push.ended()
	}
	if !stableCompletionID(id) || exactFeatureObject(call["params"]).string("uri") != s.sub.uri {
		return false
	}
	switch method {
	case "resources/subscribe":
		if s.subscribeSent || !s.getReady || s.sub.push.ended() || s.sub.ctx.Err() != nil {
			return false
		}
		s.subscribeSent = true
		return true
	case "resources/unsubscribe":
		if s.unsubscribeSent || !s.subscribed || s.sub.push.ended() {
			return false
		}
		s.unsubscribeSent = true
		return true
	default:
		return false
	}
}

func (s *statefulResourcePush) acceptPost(req *http.Request, res *http.Response, method string, id, raw []byte) bool {
	if method == "notifications/initialized" {
		return res.StatusCode == http.StatusAccepted && len(bytes.TrimSpace(raw)) == 0 &&
			statefulResponseSession(res, req.Header.Get("Mcp-Session-Id"))
	}
	fields := exactFeatureObject(raw)
	media, _, _ := mime.ParseMediaType(res.Header.Get("Content-Type"))
	if media != "application/json" || fields.string("jsonrpc") != "2.0" || fields["method"] != nil ||
		!bytes.Equal(bytes.TrimSpace(fields["id"]), bytes.TrimSpace(id)) ||
		(fields["result"] == nil) == (fields["error"] == nil) {
		return false
	}
	success := res.StatusCode == http.StatusOK && fields["result"] != nil
	s.mu.Lock()
	defer s.mu.Unlock()
	if method == "initialize" {
		values := res.Header.Values("Mcp-Session-Id")
		if !success || len(values) != 1 || values[0] == "" ||
			exactFeatureObject(fields["result"]).string("protocolVersion") != statefulResourcePushVersion {
			return false
		}
		s.session = values[0]
		return true
	}
	if !statefulResponseSession(res, req.Header.Get("Mcp-Session-Id")) {
		return false
	}
	if method == "resources/subscribe" {
		s.subscribed = success
	}
	return success || fields["error"] != nil
}

// A GET never supplies a message to the SDK's shared JSON-RPC dispatcher.
// Its only contribution is a bounded invalidation for this binding. Defer
// reporting EOF to the SDK until an already sent subscribe can finish.
type statefulPushBody struct {
	io.ReadCloser
	push *statefulResourcePush
	read bool
	once sync.Once
	err  error
}

func (b *statefulPushBody) Close() error {
	b.once.Do(func() { b.err = b.ReadCloser.Close() })
	return b.err
}

func (b *statefulPushBody) Read(_ []byte) (int, error) {
	if b.read {
		return 0, io.EOF
	}
	b.read = true
	scan := bufio.NewScanner(b.ReadCloser)
	scan.Buffer(make([]byte, 4096), resourcePushEventLimit)
	scan.Split(resourceSSELines())
	var event string
	var data bytes.Buffer
	first := true
	for scan.Scan() {
		line := scan.Text()
		if first {
			line = strings.TrimPrefix(line, "\ufeff")
			first = false
		}
		if line == "" {
			if data.Len() != 0 && (event == "" || event == "message") {
				b.push.updated(data.Bytes())
			}
			event = ""
			data.Reset()
			continue
		}
		field, value, _ := strings.Cut(line, ":")
		value = strings.TrimPrefix(value, " ")
		switch field {
		case "event":
			event = value
		case "data":
			if data.Len()+len(value)+1 > resourcePushEventLimit {
				goto finished
			}
			data.WriteString(value)
			data.WriteByte('\n')
		}
	}
finished:
	b.push.endGET()
	b.push.mu.Lock()
	done := b.push.subscribeDone
	b.push.mu.Unlock()
	if done != nil {
		<-done
	}
	return 0, io.EOF
}

func resourceSSELines() bufio.SplitFunc {
	var skipLF bool
	return func(data []byte, atEOF bool) (int, []byte, error) {
		offset := 0
		if skipLF && len(data) != 0 {
			skipLF = false
			if data[0] == '\n' {
				offset = 1
				data = data[offset:]
			}
		}
		i := bytes.IndexAny(data, "\r\n")
		if i < 0 {
			advance, token, err := bufio.ScanLines(data, atEOF)
			return offset + advance, token, err
		}
		next := i + 1
		if data[i] == '\r' {
			if next == len(data) {
				skipLF = true
			} else if data[next] == '\n' {
				next++
			}
		}
		return offset + next, data[:i], nil
	}
}

func (s *statefulResourcePush) updated(raw []byte) {
	msg := exactFeatureObject(raw)
	if msg.string("jsonrpc") != "2.0" || msg.string("method") != resourceUpdatedMethod || msg["id"] != nil ||
		exactFeatureObject(msg["params"]).string("uri") != s.sub.uri {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.subscribed && !s.sub.push.ended() {
		s.sub.push.invalidate()
	}
}
