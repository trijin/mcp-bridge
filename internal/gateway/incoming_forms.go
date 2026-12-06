package gateway

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const (
	toolFormTTL          = 5 * time.Minute
	toolFormTotal        = 256
	toolFormPerAccount   = 8
	toolFormRounds       = 4
	toolFormCount        = 8
	toolFormResultBytes  = 64 << 10
	toolFormAnswersBytes = 32 << 10
	toolFormStateBytes   = 8 << 10
)

var errToolForm = &jsonrpc.Error{
	Code: jsonrpc.CodeInvalidParams, Message: "продолжение вызова инструмента недоступно или недействительно",
}

type modernToolFormKey struct{}

type modernToolForm struct {
	hasState  bool
	responses json.RawMessage
	id        jsonrpc.ID
	httpCtx   context.Context
	legacy    atomic.Pointer[legacyToolOperation]
}

func (f *modernToolForm) hasContinuation() bool { return f.hasState || f.responses != nil }

func modernToolFormFrom(r *http.Request) *modernToolForm {
	f, _ := r.Context().Value(modernToolFormKey{}).(*modernToolForm)
	return f
}

// The SDK decodes form response numbers into float64 before middleware runs.
// Retain the original inputResponses for continuation calls only. The SDK
// still validates and dispatches the same original body.
func serveModernToolForm(next http.Handler, w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || r.Header.Get("Mcp-Protocol-Version") != incomingStatelessVersion ||
		r.Header.Get("Mcp-Method") != "tools/call" || r.Body == nil {
		next.ServeHTTP(w, r)
		return
	}
	body := http.MaxBytesReader(w, r.Body, mcp.DefaultMaxRequestBodyBytes)
	data, err := io.ReadAll(body)
	body.Close()
	if err != nil {
		status := http.StatusBadRequest
		if _, ok := err.(*http.MaxBytesError); ok {
			status = http.StatusRequestEntityTooLarge
		}
		http.Error(w, "недопустимый запрос MCP", status)
		return
	}
	r.Body = io.NopCloser(bytes.NewReader(data))
	var request struct {
		Method string          `json:"method"`
		Params json.RawMessage `json:"params"`
	}
	if json.Unmarshal(data, &request) == nil && request.Method == "tools/call" {
		var params map[string]json.RawMessage
		if json.Unmarshal(request.Params, &params) == nil {
			form := &modernToolForm{hasState: params["requestState"] != nil, responses: params["inputResponses"], httpCtx: r.Context()}
			if msg, err := jsonrpc.DecodeMessage(data); err == nil {
				if call, ok := msg.(*jsonrpc.Request); ok {
					form.id = call.ID
				}
			}
			r = r.WithContext(context.WithValue(r.Context(), modernToolFormKey{}, form))
			w = toolFormWriter{ResponseWriter: w, form: form}
			defer func() {
				if op := form.legacy.Load(); op != nil {
					op.abandonUnpublished()
				}
			}()
		}
	}
	next.ServeHTTP(w, r)
}

type toolFormWriter struct {
	http.ResponseWriter
	form *modernToolForm
}

func (w toolFormWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w toolFormWriter) Write(data []byte) (int, error) {
	op := w.form.legacy.Load()
	if op == nil || !w.publishes(data, op.token) {
		return w.ResponseWriter.Write(data)
	}
	if !op.beginPublication() {
		return 0, errUpstream
	}
	n, err := w.ResponseWriter.Write(data)
	op.finishPublication(err == nil && n == len(data))
	return n, err
}

func (w toolFormWriter) publishes(data []byte, token string) bool {
	media, _, _ := mime.ParseMediaType(w.Header().Get("Content-Type"))
	switch media {
	case "text/event-stream":
		var ok bool
		// SDK v1.8.0 writes each complete event in one call.
		data, ok = bytes.CutPrefix(data, []byte("event: message\ndata: "))
		if !ok {
			return false
		}
		data, ok = bytes.CutSuffix(data, []byte("\n\n"))
		if !ok {
			return false
		}
	case "application/json":
	default:
		return false
	}
	msg, err := jsonrpc.DecodeMessage(data)
	response, ok := msg.(*jsonrpc.Response)
	if err != nil || !ok || response.ID != w.form.id || response.Error != nil {
		return false
	}
	var result toolFormResult
	return json.Unmarshal(response.Result, &result) == nil && result.ResultType == "input_required" && result.RequestState == token
}

func supportsToolForm(caps *mcp.ClientCapabilities) bool {
	return caps != nil && caps.Elicitation != nil && (caps.Elicitation.Form != nil || caps.Elicitation.URL == nil)
}

// Only discovery and actual modern calls announce the feature. The SDK can
// fall back to initialize on the same transport, without any reverse handler.
func advertiseToolForm(next mcp.MethodHandler) mcp.MethodHandler {
	return func(ctx context.Context, method string, request mcp.Request) (mcp.Result, error) {
		params, ok := request.GetParams().(interface{ GetMeta() map[string]any })
		if ok && (method == "server/discover" || method == "tools/call") {
			meta := params.GetMeta()
			if meta[mcp.MetaKeyProtocolVersion] == incomingStatelessVersion {
				meta[mcp.MetaKeyClientCapabilities] = map[string]any{"elicitation": map[string]any{"form": struct{}{}}}
			}
		}
		return next(ctx, method, request)
	}
}

type toolFormBinding struct {
	identity, account, upstream, url, transport, tool, alias string
	revision                                                 uint64
	oauth                                                    bool
	args, headers                                            [sha256.Size]byte
}

func bindToolForm(id incomingIdentity, u Upstream, name string, params *mcp.CallToolParamsRaw) toolFormBinding {
	b := toolFormBinding{
		identity: id.binding(), account: id.account, upstream: u.ID, url: u.URL, transport: u.Transport,
		tool: name, alias: params.Name, revision: u.AuthRevision, oauth: u.authOAuth,
	}
	// Preserve numeric precision, native whitespace and object member semantics
	// upstream. Compact only insignificant whitespace when checking the retry.
	var args bytes.Buffer
	_ = json.Compact(&args, params.Arguments)
	b.args = sha256.Sum256(args.Bytes())
	if !u.authOAuth {
		headers, _ := json.Marshal(u.Headers)
		b.headers = sha256.Sum256(headers)
	}
	return b
}

type toolForm struct {
	binding       toolFormBinding
	round         int
	upstreamState string
	requests      json.RawMessage
	schemas       map[string]*toolFormSchema
	expires       time.Time
	timer         *time.Timer
}

type pendingForms struct {
	mu      sync.Mutex
	entries map[string]*toolForm
	legacy  map[string]*legacyToolOperation
	closed  bool
}

type toolFormResult struct {
	mcp.ResultBase
	ResultType    string          `json:"resultType"`
	RequestState  string          `json:"requestState"`
	InputRequests json.RawMessage `json:"inputRequests"`
}

func newToolFormToken() string { return rand.Text() }

func (p *pendingForms) get(token string, binding toolFormBinding) *toolForm {
	// crypto/rand.Text promises at least 128 bits but may change the length.
	if token == "" || len(token) > 128 {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	f := p.entries[token]
	if f == nil || f.binding != binding || !time.Now().Before(f.expires) {
		return nil
	}
	return f
}

func (p *pendingForms) consume(token string, f *toolForm) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.entries[token] != f || !time.Now().Before(f.expires) {
		return false
	}
	delete(p.entries, token)
	f.timer.Stop()
	return true
}

func (p *pendingForms) open(raw json.RawMessage, result *mcp.CallToolResult, binding toolFormBinding, round int) (mcp.Result, error) {
	if round > toolFormRounds || len(raw) > toolFormResultBytes || len(result.RequestState) > toolFormStateBytes ||
		len(result.InputRequests) == 0 || len(result.InputRequests) > toolFormCount {
		return nil, errToolForm
	}
	f, err := readToolForm(raw, result)
	if err != nil {
		return nil, err
	}
	f.binding, f.round = binding, round
	token := newToolFormToken()
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.hasRoom(binding.account, token, false) {
		return nil, errToolForm
	}
	if p.entries == nil {
		p.entries = make(map[string]*toolForm)
	}
	f.expires = time.Now().Add(toolFormTTL)
	p.entries[token] = f
	f.timer = time.AfterFunc(toolFormTTL, func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		if p.entries[token] == f {
			delete(p.entries, token)
		}
	})
	return f.result(token)
}

func (f *toolForm) result(token string) (mcp.Result, error) {
	return &toolFormResult{
		ResultType: "input_required", RequestState: token, InputRequests: f.requests,
	}, nil
}
