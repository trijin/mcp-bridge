package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type Upstream struct {
	AuthRevision        uint64
	AuthError           bool
	AuthExpiresAt       time.Time
	authOAuth           bool
	authOAuthStatic     bool
	ID, URL, Transport  string
	Headers             map[string]string
	AllTools            bool
	ResourcesAndPrompts bool
	Tools               map[string]bool
	Catalog             []json.RawMessage
	Debug               bool
}

type Access struct {
	AccountID, GrantID string
	Upstreams          []Upstream
}

type transportFunc func(*http.Request) (*http.Response, error)

func (f transportFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

var errUpstream = errors.New("внешний MCP недоступен для этой операции")
var implementation = &mcp.Implementation{Name: "mcp-bridge", Version: "1"}

// Never return SDK diagnostics, which may contain URLs or upstream data.
func upstreamFailure(err error, reportNetworkDenial bool) error {
	if reportNetworkDenial && errors.Is(err, ErrNetworkPolicyDenied) {
		return ErrNetworkPolicyDenied
	}
	return errUpstream
}

const maxResponseSize = 16 << 20

func connect(ctx context.Context, client *http.Client, u Upstream) (*mcp.ClientSession, error) {
	return openSession(ctx, client, u, backgroundClient(), nil, false, nil)
}

func backgroundClient() *mcp.Client {
	return mcp.NewClient(implementation, &mcp.ClientOptions{Capabilities: &mcp.ClientCapabilities{}, Logger: slog.New(slog.DiscardHandler)})
}

// ValidateUpstreamHeaders checks caller-supplied upstream headers without connecting to the server.
func ValidateUpstreamHeaders(raw map[string]string) error {
	_, err := configuredHeaders(raw)
	return err
}

func configuredHeaders(raw map[string]string) (http.Header, error) {
	h := make(http.Header, len(raw))
	for key, value := range raw {
		key = http.CanonicalHeaderKey(key)
		if _, duplicate := h[key]; duplicate || key == "" || strings.HasPrefix(key, "Mcp-") || strings.HasPrefix(key, "Proxy-") || strings.HasPrefix(key, "Sec-") || strings.HasPrefix(key, "X-Forwarded-") {
			return nil, errUpstream
		}
		switch key {
		case "Accept", "Accept-Encoding", "Connection", "Content-Encoding", "Content-Length", "Content-Type", "Expect", "Forwarded", "Host", "Keep-Alive", "Last-Event-Id", "Origin", "Referer", "Te", "Trailer", "Transfer-Encoding", "Upgrade":
			return nil, errUpstream
		}
		for _, ch := range key {
			if !(ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9' || strings.ContainsRune("!#$%&'*+-.^_`|~", ch)) {
				return nil, errUpstream
			}
		}
		for i := 0; i < len(value); i++ {
			if value[i] < 32 && value[i] != '\t' || value[i] == 127 {
				return nil, errUpstream
			}
		}
		h.Set(key, value)
	}
	return h, nil
}

// Isolate all upstream credentials, including custom headers on SSE POSTs.
func openSession(ctx context.Context, client *http.Client, u Upstream, mc *mcp.Client, opts *mcp.ClientSessionOptions, listen bool, responses *responseReader) (*mcp.ClientSession, error) {
	return openSessionWithTransport(ctx, client, u, mc, opts, listen, responses, nil)
}

// push observes only the dedicated, stateless resource listen. Its request
// must stay on the endpoint whose access and generation were checked.
func openSessionWithTransport(ctx context.Context, client *http.Client, u Upstream, mc *mcp.Client, opts *mcp.ClientSessionOptions,
	listen bool, responses *responseReader, push *resourcePush,
) (*mcp.ClientSession, error) {
	if u.AuthError || client == nil || client.Transport == nil {
		return nil, errUpstream
	}
	origin, err := url.Parse(u.URL)
	if err != nil || origin.Hostname() == "" || origin.User != nil || origin.Fragment != "" || (origin.Scheme != "http" && origin.Scheme != "https") {
		return nil, errUpstream
	}
	c := *client
	if push != nil || u.authOAuth || responses != nil && responses.noRedirect {
		c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	}
	headers, err := configuredHeaders(u.Headers)
	if err != nil {
		return nil, err
	}
	var lastPOST atomic.Int32
	var discovered atomic.Bool
	pinnedStateless := u.authOAuth && push != nil || responses != nil && responses.statelessOnly
	c.Transport = transportFunc(func(r *http.Request) (*http.Response, error) {
		if (!u.AuthExpiresAt.IsZero() && !time.Now().Before(u.AuthExpiresAt)) ||
			r.URL.User != nil || r.URL.Scheme != origin.Scheme || originHost(r.URL) != originHost(origin) || originPort(r.URL) != originPort(origin) {
			return nil, errUpstream
		}
		r = r.Clone(r.Context())
		method := r.Header.Get("Mcp-Method")
		if pinnedStateless {
			// The SDK can retry discover or fall back to initialize. Limit
			// each pinned OAuth session to one discovery and its own RPC.
			allowed := push != nil && method == catalogListenMethod || responses != nil && method == responses.method
			if r.Method != http.MethodPost || !allowed && (method != "server/discover" || !discovered.CompareAndSwap(false, true)) {
				return nil, errUpstream
			}
		}
		// A decorated SDK connection does not receive its private sessionUpdated
		// hook. The response reader reads the negotiated legacy version in
		// initialize and uses it on later HTTP messages. It has no standalone GET.
		if responses != nil && r.Method != http.MethodGet &&
			(responses.protocolVersion != "" || r.Header.Get("Mcp-Protocol-Version") == "") {
			if version := responses.version.Load(); version != nil {
				r.Header.Set("Mcp-Protocol-Version", *version)
			}
		}
		for name, values := range headers {
			r.Header.Set(name, values[0])
		}
		if push != nil && r.Header.Get("Mcp-Method") != method {
			return nil, errUpstream
		}
		res, err := client.Transport.RoundTrip(r)
		if responses != nil && err == nil && (r.Response != nil || res.Header.Get("Mcp-Session-Id") != "") {
			responses.nonStateless.Store(true)
		}
		if r.Method == http.MethodPost {
			var status int
			if err == nil {
				status = res.StatusCode
			}
			lastPOST.Store(int32(status))
		}
		if err == nil {
			if push != nil && res.Header.Get("Mcp-Session-Id") != "" ||
				pinnedStateless && len(res.Header.Values("Mcp-Session-Id")) != 0 {
				res.Body.Close()
				return nil, errUpstream
			}
			media, _, _ := mime.ParseMediaType(res.Header.Get("Content-Type"))
			if push != nil && r.Method == http.MethodPost && method == catalogListenMethod &&
				(res.StatusCode != http.StatusOK || media != "text/event-stream") {
				res.Body.Close()
				return nil, errUpstream
			}
			if responses != nil && responses.legacy != nil && r.Method == http.MethodGet {
				res.Body = http.MaxBytesReader(nil, res.Body, legacyFormSSEBytes)
			} else if media != "text/event-stream" || res.StatusCode != http.StatusOK {
				res.Body = http.MaxBytesReader(nil, res.Body, maxResponseSize)
			}
		}
		return res, err
	})
	connectTransport := func(t mcp.Transport, options *mcp.ClientSessionOptions) (*mcp.ClientSession, error) {
		if responses != nil {
			responses.version.Store(nil)
			t = responseTransport{Transport: t, reader: responses}
		}
		if push != nil {
			t = resourcePushTransport{Transport: t, push: push}
		}
		return mc.Connect(ctx, t, options)
	}
	// Only a refresh of the stored catalog may report the dial diagnosis.
	reportNetworkDenial := responses != nil && responses.method == "tools/list"
	switch u.Transport {
	case "auto", "", "streamable":
		eventLimit := maxResponseSize
		if push != nil {
			eventLimit = resourcePushEventLimit
		}
		session, err := connectTransport(&mcp.StreamableClientTransport{Endpoint: u.URL, HTTPClient: &c, MaxEventSize: eventLimit, MaxRetries: -1, DisableStandaloneSSE: !listen}, opts)
		if err == nil {
			return session, nil
		}
		status := lastPOST.Load()
		if push != nil || responses != nil && responses.protocolVersion != "" || u.Transport == "streamable" || (status != 400 && status != 404 && status != 405) {
			return nil, upstreamFailure(err, reportNetworkDenial)
		}
	case "sse":
	default:
		return nil, errUpstream
	}
	var transport mcp.Transport = &mcp.SSEClientTransport{Endpoint: u.URL, HTTPClient: &c, MaxEventSize: maxResponseSize}
	if u.Transport == "sse" && responses != nil && responses.legacy != nil {
		transport = legacyFormTransport{endpoint: origin, client: &c}
	}
	session, err := connectTransport(transport, &mcp.ClientSessionOptions{ProtocolVersion: "2025-11-25"})
	if err != nil {
		return nil, upstreamFailure(err, reportNetworkDenial)
	}
	return session, nil
}

func Probe(ctx context.Context, c *http.Client, u Upstream) error {
	ctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	session, err := connect(ctx, c, u)
	if err != nil {
		return err
	}
	defer session.Close()
	return nil
}

// The SDK exposes schema properties and structured content as any, which
// decodes JSON numbers as float64. Retain the matching JSON-RPC result before
// typed decoding to keep exact numeric values and extension fields.
type responseReader struct {
	protocolVersion   string
	statelessOnly     bool
	method            string
	additionalMethod  string
	mu                sync.Mutex
	toolCallAllowed   bool
	remaining         int
	budgetExceeded    bool
	result            json.RawMessage
	version           atomic.Pointer[string]
	emptyCursorMethod string
	// A continuation must never follow a redirect or reuse a JSON-RPC ID.
	noRedirect   bool
	toolCallID   jsonrpc.ID
	nonStateless atomic.Bool
	legacy       *legacyToolOperation
}

func (r *responseReader) take() json.RawMessage {
	r.mu.Lock()
	defer r.mu.Unlock()
	result := r.result
	r.result = nil
	return result
}

func (r *responseReader) exceededBudget() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.budgetExceeded
}

func (r *responseReader) requestCursor(method string, cursor *string) string {
	if cursor == nil {
		return ""
	}
	if *cursor == "" {
		r.mu.Lock()
		r.emptyCursorMethod = method
		r.mu.Unlock()
	}
	return *cursor
}

func (r *responseReader) allowToolCall() {
	r.mu.Lock()
	r.toolCallAllowed = true
	r.mu.Unlock()
}

// claimToolCall runs with r.mu held, before the connection records the request.
func (r *responseReader) claimToolCall(id jsonrpc.ID) bool {
	if r.legacy != nil {
		return r.legacy.beginCall(id)
	}
	allowed := r.toolCallAllowed
	// A failed write can already have reached the peer.
	r.toolCallAllowed = false
	return allowed
}

type responseTransport struct {
	mcp.Transport
	reader *responseReader
}

func (t responseTransport) Connect(ctx context.Context) (mcp.Connection, error) {
	conn, err := t.Transport.Connect(ctx)
	if err != nil {
		return nil, err
	}
	return &responseConnection{Connection: conn, reader: t.reader}, nil
}

// Each observed connection issues one request at a time.
type responseConnection struct {
	mcp.Connection
	reader *responseReader
	id     jsonrpc.ID
	sdkID  jsonrpc.ID
	method string
}

// The SDK omits the zero-value cursor. Restore it after the SDK has built
// the request so its ID, protocol metadata and transport stay intact.
func withEmptyCursor(req *jsonrpc.Request) (*jsonrpc.Request, error) {
	var params map[string]json.RawMessage
	if json.Unmarshal(req.Params, &params) != nil || params == nil || params["cursor"] != nil {
		return nil, errUpstream
	}
	params["cursor"] = json.RawMessage(`""`)
	encoded, err := json.Marshal(params)
	if err != nil {
		return nil, errUpstream
	}
	copy := *req
	copy.Params = encoded
	return &copy, nil
}

func (c *responseConnection) Write(ctx context.Context, msg jsonrpc.Message) error {
	req, isRequest := msg.(*jsonrpc.Request)
	if isRequest && req.Method == "tools/call" && !req.IsCall() {
		return errUpstream
	}
	if c.reader.legacy != nil {
		if response, ok := msg.(*jsonrpc.Response); ok {
			return c.reader.legacy.writeAnswer(c.Connection, response)
		}
		ctx = c.reader.legacy.ctx
	}
	if isRequest && req.IsCall() {
		c.reader.mu.Lock()
		if req.Method == "tools/call" && !c.reader.claimToolCall(req.ID) {
			c.reader.mu.Unlock()
			return errUpstream
		}
		if req.Method == c.reader.emptyCursorMethod {
			c.reader.emptyCursorMethod = ""
			var err error
			req, err = withEmptyCursor(req)
			if err != nil {
				c.reader.mu.Unlock()
				return err
			}
			msg = req
		}
		c.sdkID = req.ID
		if req.Method == "tools/call" && c.reader.noRedirect && c.reader.legacy == nil {
			copy := *req
			copy.ID = c.reader.toolCallID
			msg, req = &copy, &copy
		}
		c.id, c.method = req.ID, req.Method
		c.reader.mu.Unlock()
	}
	err := c.Connection.Write(ctx, msg)
	if err == nil && c.reader.legacy != nil {
		if req, ok := msg.(*jsonrpc.Request); ok && req.Method == "tools/call" && req.IsCall() {
			c.reader.legacy.markToolPosted()
		}
	}
	return err
}
func (c *responseConnection) Read(ctx context.Context) (jsonrpc.Message, error) {
	var msg jsonrpc.Message
	var err error
	if c.reader.legacy != nil {
		msg, err = c.reader.legacy.read(ctx, c.Connection)
	} else {
		msg, err = c.Connection.Read(ctx)
	}
	resp, ok := msg.(*jsonrpc.Response)
	if err != nil || !ok {
		return msg, err
	}
	c.reader.mu.Lock()
	defer c.reader.mu.Unlock()
	if resp.ID != c.id {
		if c.id != c.sdkID {
			// The SDK must never see a reply using its own pre-rewrite ID
			// without the raw result checks below.
			return nil, errUpstream
		}
		return msg, nil
	}
	if resp.ID != c.sdkID {
		copy := *resp
		copy.ID = c.sdkID
		msg, resp = &copy, &copy
	}
	if resp.Error != nil || c.method == "" {
		return msg, nil
	}
	switch c.method {
	case "initialize":
		var init map[string]json.RawMessage
		var version string
		if json.Unmarshal(resp.Result, &init) == nil && json.Unmarshal(init["protocolVersion"], &version) == nil && version != "" {
			c.reader.version.Store(&version)
		}
	case c.reader.method, c.reader.additionalMethod:
		if len(resp.Result) > c.reader.remaining {
			c.reader.budgetExceeded = true
			return nil, errUpstream
		}
		c.reader.remaining -= len(resp.Result)
		switch c.method {
		case "tools/call", "resources/read", "prompts/get":
			if !validInputRequests(resp.Result) {
				return nil, errUpstream
			}
		}
		c.reader.result = resp.Result
	}
	c.method = ""
	return msg, nil
}

// SDK v1.8.0 decodes each occurrence of inputRequests independently and
// dereferences null map entries. Inspect members before the SDK decodes them.
func validInputRequests(raw json.RawMessage) bool {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	token, err := decoder.Token()
	if err != nil || token != json.Delim('{') {
		return false
	}
	found := false
	for decoder.More() {
		key, err := decoder.Token()
		if err != nil {
			return false
		}
		name, ok := key.(string)
		var value json.RawMessage
		if !ok || decoder.Decode(&value) != nil {
			return false
		}
		if !strings.EqualFold(name, "inputRequests") {
			continue
		}
		if name != "inputRequests" || found {
			return false
		}
		found = true
		var requests map[string]json.RawMessage
		if json.Unmarshal(value, &requests) != nil {
			return false
		}
		for _, request := range requests {
			if bytes.Equal(bytes.TrimSpace(request), []byte("null")) {
				return false
			}
		}
	}
	token, err = decoder.Token()
	return err == nil && token == json.Delim('}')
}

func Catalog(ctx context.Context, c *http.Client, u Upstream) ([]json.RawMessage, error) {
	return readCatalog(ctx, c, u, 32<<20)
}

// The modern SDK uses the same cache key for the first page and an explicit
// empty cursor. Give the SDK an immediately stale page before it caches it.
func uncachedCatalogPages(next mcp.MethodHandler) mcp.MethodHandler {
	return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
		result, err := next(ctx, method, req)
		if err != nil {
			return result, err
		}
		switch page := result.(type) {
		case *mcp.ListToolsResult:
			copy := *page
			copy.TTLMs = 0
			return &copy, nil
		case *mcp.ListResourcesResult:
			copy := *page
			copy.TTLMs = 0
			return &copy, nil
		case *mcp.ListResourceTemplatesResult:
			copy := *page
			copy.TTLMs = 0
			return &copy, nil
		case *mcp.ListPromptsResult:
			copy := *page
			copy.TTLMs = 0
			return &copy, nil
		default:
			return result, nil
		}
	}
}

func readCatalog(ctx context.Context, c *http.Client, u Upstream, budget int) ([]json.RawMessage, error) {
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	reader := &responseReader{method: "tools/list", remaining: budget}
	mc := backgroundClient()
	mc.AddSendingMiddleware(uncachedCatalogPages)
	session, err := openSession(ctx, c, u, mc, nil, false, reader)
	if err != nil {
		return nil, err
	}
	defer session.Close()
	tools := []json.RawMessage{}
	if session.InitializeResult() == nil || session.InitializeResult().Capabilities == nil {
		return nil, errUpstream
	}
	if session.InitializeResult().Capabilities.Tools == nil {
		return tools, nil
	}
	seen := map[string]bool{}
	cursors := map[string]bool{}
	params := &mcp.ListToolsParams{}
	var cursor *string
	for len(cursors) < 10000 {
		params.Cursor = reader.requestCursor(reader.method, cursor)
		page, err := session.ListTools(ctx, params)
		if err != nil || page == nil {
			return nil, upstreamFailure(err, true)
		}
		original, next, err := originalToolPage(reader.take())
		if err != nil || len(original) != len(page.Tools) {
			return nil, errUpstream
		}
		for i, tool := range page.Tools {
			if tool == nil || tool.Name == "" || tool.InputSchema == nil || seen[tool.Name] || len(tools) >= 10000 {
				return nil, errUpstream
			}
			seen[tool.Name] = true
			tools = append(tools, original[i])
		}
		if next == nil {
			return tools, nil
		}
		if cursors[*next] {
			return nil, errUpstream
		}
		cursors[*next] = true
		cursor = next
	}
	return nil, errUpstream
}

// Match MCP field names exactly and distinguish a missing cursor from "".
func originalToolPage(result json.RawMessage) ([]json.RawMessage, *string, error) {
	decoder := json.NewDecoder(bytes.NewReader(result))
	token, err := decoder.Token()
	if err != nil || token != json.Delim('{') {
		return nil, nil, errUpstream
	}
	var tools []json.RawMessage
	var next *string
	for decoder.More() {
		key, err := decoder.Token()
		var raw json.RawMessage
		if err != nil || decoder.Decode(&raw) != nil {
			return nil, nil, errUpstream
		}
		switch key {
		case "tools":
			if tools != nil || json.Unmarshal(raw, &tools) != nil || tools == nil {
				return nil, nil, errUpstream
			}
		case "nextCursor":
			if next != nil || json.Unmarshal(raw, &next) != nil || next == nil {
				return nil, nil, errUpstream
			}
		}
	}
	token, err = decoder.Token()
	if err != nil || token != json.Delim('}') || tools == nil {
		return nil, nil, errUpstream
	}
	return tools, next, nil
}
