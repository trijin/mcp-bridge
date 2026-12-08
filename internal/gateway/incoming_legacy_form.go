package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"maps"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const (
	legacyFormVersion     = "2025-11-25"
	legacyFormTotal       = 8
	legacyFormPerAccount  = 2
	legacyFormSSEBytes    = 18 << 20
	legacyFormCallTTL     = 2 * time.Minute
	legacyFormAbsoluteTTL = 2*legacyFormCallTTL + toolFormTTL
)

type legacyFormAnswer struct {
	mcp.ResultBase
	Action  string          `json:"action"`
	Content json.RawMessage `json:"content,omitempty"`
}

type legacyFormSubmission struct {
	answer  *legacyFormAnswer
	check   func(context.Context) error
	denied  chan struct{}
	checked bool
}

// One operation owns one SDK session. The registry entry outlives the token's
// usability and reserves the slot until every SDK handler has exited.
type legacyToolOperation struct {
	ctx                         context.Context
	cancel                      context.CancelFunc
	upstream                    Upstream
	binding                     toolFormBinding
	token, formKey              string
	firstID                     jsonrpc.ID
	firstHTTP, firstSDK         context.Context
	secondHTTP, secondSDK       context.Context
	first, published, ack, done chan struct{}
	submissions                 chan *legacyFormSubmission

	mu                                                             sync.Mutex
	form                                                           *toolForm
	phaseDeadline                                                  time.Time
	phaseTimer                                                     *time.Timer
	toolPosted, publishing, visible, writeStarted, terminal, acked bool
	toolID, callbackID                                             jsonrpc.ID
	submission                                                     *legacyFormSubmission
	firstStops, secondStops                                        []func() bool

	// Written by the worker and read only after done.
	result   mcp.Result
	err      error
	fallback bool
}

// Called with the registry lock held, for both implementations of form state.
func (p *pendingForms) hasRoom(account, token string, legacy bool) bool {
	if p.closed || len(p.entries)+len(p.legacy) >= toolFormTotal || p.entries[token] != nil || p.legacy[token] != nil ||
		legacy && len(p.legacy) >= legacyFormTotal {
		return false
	}
	count, held := 0, 0
	for _, f := range p.entries {
		if f.binding.account == account {
			count++
		}
	}
	for _, op := range p.legacy {
		if op.binding.account == account {
			count++
			held++
		}
	}
	return count < toolFormPerAccount && (!legacy || held < legacyFormPerAccount)
}

func (p *pendingForms) reserveLegacy(ctx context.Context, deadline time.Time, modern *modernToolForm, u Upstream, binding toolFormBinding) *legacyToolOperation {
	p.mu.Lock()
	defer p.mu.Unlock()
	token := newToolFormToken()
	if !p.hasRoom(binding.account, token, true) || ctx.Err() != nil || modern.httpCtx.Err() != nil || !time.Now().Before(deadline) {
		return nil
	}
	opCtx, cancel := context.WithDeadline(context.Background(), deadline.Add(legacyFormAbsoluteTTL-legacyFormCallTTL))
	// Authorization and the catalog are reloaded when needed. Keep only the
	// connection snapshot across both requests.
	u.Catalog, u.Tools = nil, nil
	op := &legacyToolOperation{
		ctx: opCtx, cancel: cancel, upstream: u, binding: binding, token: token, formKey: newToolFormToken(),
		firstID: modern.id, firstHTTP: modern.httpCtx, firstSDK: ctx,
		first: make(chan struct{}), published: make(chan struct{}), ack: make(chan struct{}), done: make(chan struct{}),
		submissions: make(chan *legacyFormSubmission, 1),
	}
	op.mu.Lock()
	op.setDeadline(deadline)
	op.firstStops = []func() bool{context.AfterFunc(ctx, op.abandonUnpublished), context.AfterFunc(modern.httpCtx, op.abandonUnpublished)}
	op.mu.Unlock()
	if p.legacy == nil {
		p.legacy = make(map[string]*legacyToolOperation)
	}
	p.legacy[token] = op
	return op
}

func (p *pendingForms) legacyForm(token string, binding toolFormBinding) *legacyToolOperation {
	if token == "" || len(token) > 128 {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	op := p.legacy[token]
	if op == nil || op.binding != binding || p.closed {
		return nil
	}
	return op
}

func (p *pendingForms) shutdown(ctx context.Context) error {
	p.mu.Lock()
	p.closed = true
	for _, f := range p.entries {
		f.timer.Stop()
	}
	clear(p.entries)
	ops := make([]*legacyToolOperation, 0, len(p.legacy))
	for _, op := range p.legacy {
		op.cancel()
		ops = append(ops, op)
	}
	p.mu.Unlock()
	for _, op := range ops {
		select {
		case <-op.done:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return nil
}

// setDeadline and live are called under mu. A callback from an earlier phase
// may already be scheduled when Stop is called.
func (op *legacyToolOperation) setDeadline(deadline time.Time) {
	if op.phaseTimer != nil {
		op.phaseTimer.Stop()
	}
	op.phaseDeadline = deadline
	op.phaseTimer = time.AfterFunc(time.Until(deadline), func() {
		op.mu.Lock()
		defer op.mu.Unlock()
		if !time.Now().Before(op.phaseDeadline) {
			op.cancel()
		}
	})
}

func (op *legacyToolOperation) live() bool {
	return op.ctx.Err() == nil && time.Now().Before(op.phaseDeadline)
}

func (op *legacyToolOperation) abandonUnpublished() {
	op.mu.Lock()
	defer op.mu.Unlock()
	if !op.visible && !op.publishing {
		op.cancel()
	}
}

func (op *legacyToolOperation) beginPublication() bool {
	op.mu.Lock()
	defer op.mu.Unlock()
	if op.visible || op.publishing || !op.live() || op.terminal || op.firstHTTP.Err() != nil || op.firstSDK.Err() != nil {
		return false
	}
	op.publishing = true
	return true
}

func (op *legacyToolOperation) finishPublication(written bool) {
	op.mu.Lock()
	defer op.mu.Unlock()
	op.publishing = false
	// Once a live request starts writing this exact frame, the write outcome
	// resolves cancellation concurrent with that write. Its own bounded phase
	// still applies, and short or failed writes release the unpublished call.
	if !written || !op.live() || op.terminal {
		op.cancel()
		return
	}
	op.visible = true
	for _, stop := range op.firstStops {
		stop()
	}
	op.firstStops = nil
	op.firstHTTP, op.firstSDK = nil, nil
	op.setDeadline(time.Now().Add(toolFormTTL))
	close(op.published)
}

func (h *incomingHandler) checkLegacyTool(ctx context.Context, id incomingIdentity, params *mcp.CallToolParamsRaw, binding toolFormBinding, session Upstream) (Upstream, error) {
	a, err := h.resolve(ctx, id)
	if err != nil {
		return Upstream{}, err
	}
	current, name, err := incomingFindTool(a, params.Name)
	if err != nil || bindToolForm(id, current, name, params) != binding || current.AuthError ||
		!maps.Equal(current.Headers, session.Headers) || !current.AuthExpiresAt.Equal(session.AuthExpiresAt) ||
		!session.AuthExpiresAt.IsZero() && !time.Now().Before(session.AuthExpiresAt) {
		return Upstream{}, errIncomingDenied
	}
	return current, nil
}

func (h *incomingHandler) startLegacyTool(ctx context.Context, deadline time.Time, id incomingIdentity, req *mcp.CallToolRequest, modern *modernToolForm, u Upstream, binding toolFormBinding, outgoing *mcp.CallToolParams) (mcp.Result, bool, error) {
	op := h.forms.reserveLegacy(ctx, deadline, modern, u, binding)
	if op == nil {
		return nil, false, errToolForm
	}
	go op.run(h, id, req.Params, req.ProtocolVersion(), outgoing)
	select {
	case <-op.first:
		op.mu.Lock()
		defer op.mu.Unlock()
		if !op.live() || op.terminal || ctx.Err() != nil || modern.httpCtx.Err() != nil {
			return nil, false, errUpstream
		}
		modern.legacy.Store(op)
		result, err := op.form.result(op.token)
		return result, false, err
	case <-op.done:
		return op.result, op.fallback, op.err
	case <-ctx.Done():
		return nil, false, errUpstream
	case <-modern.httpCtx.Done():
		return nil, false, errUpstream
	}
}

func (op *legacyToolOperation) run(h *incomingHandler, id incomingIdentity, params *mcp.CallToolParamsRaw, version string, outgoing *mcp.CallToolParams) {
	defer func() {
		op.cancel()
		op.mu.Lock()
		op.phaseTimer.Stop()
		for _, stop := range op.firstStops {
			stop()
		}
		for _, stop := range op.secondStops {
			stop()
		}
		op.mu.Unlock()
		h.forms.mu.Lock()
		delete(h.forms.legacy, op.token)
		close(op.done)
		h.forms.mu.Unlock()
	}()
	op.err = errUpstream
	client := mcp.NewClient(implementation, &mcp.ClientOptions{
		Capabilities:   &mcp.ClientCapabilities{Elicitation: &mcp.ElicitationCapabilities{Form: &mcp.FormElicitationCapabilities{}}},
		Logger:         slog.New(slog.DiscardHandler),
		MultiRoundTrip: &mcp.MultiRoundTripOptions{Disabled: true},
	})
	client.AddReceivingMiddleware(op.receive)
	reader := &responseReader{method: "tools/call", remaining: maxResponseSize, noRedirect: true, legacy: op}
	session, err := openSession(op.ctx, h.client, op.upstream, client, nil, false, reader)
	if err != nil {
		return
	}
	defer func() {
		op.cancel()
		_ = session.Close()
	}()
	if session.InitializeResult().ProtocolVersion != legacyFormVersion {
		op.fallback, op.err = true, nil
		return
	}
	current, err := h.checkLegacyTool(op.ctx, id, params, op.binding, op.upstream)
	if err != nil {
		op.err = err
		return
	}
	result, err := session.CallTool(op.ctx, outgoing)
	op.mu.Lock()
	interactive, sent, terminal := op.form != nil, op.writeStarted, op.terminal
	op.mu.Unlock()
	if interactive {
		if !sent || !terminal {
			return
		}
		select {
		case <-op.ack:
		case <-op.ctx.Done():
		}
	}
	op.mu.Lock()
	completed := op.terminal && (!interactive || op.acked)
	op.mu.Unlock()
	if !completed || err != nil || result == nil || result.NeedsInput() || result.InputRequests != nil || result.RequestState != "" {
		return
	}
	raw := reader.take()
	op.result, op.err = incomingResult(raw, result, version)
	if op.err == nil && current.Debug && !interactive {
		if recorder, ok := h.backend.(interface {
			recordIncomingDebug(context.Context, string, string, json.RawMessage, json.RawMessage) error
		}); ok {
			_ = recorder.recordIncomingDebug(op.ctx, id.account, current.ID, params.Arguments, raw)
		}
	}
}

func (op *legacyToolOperation) resume(ctx context.Context, modern *modernToolForm, req *mcp.CallToolRequest, check func(context.Context) error) (mcp.Result, error) {
	if !modern.id.IsValid() || modern.id == op.firstID {
		return nil, errToolForm
	}
	select {
	case <-op.published:
	case <-op.ctx.Done():
		return nil, errToolForm
	case <-ctx.Done():
		return nil, errToolForm
	case <-modern.httpCtx.Done():
		return nil, errToolForm
	}
	op.mu.Lock()
	if !op.live() || op.submission != nil || op.terminal || ctx.Err() != nil || modern.httpCtx.Err() != nil {
		op.mu.Unlock()
		return nil, errToolForm
	}
	f := op.form
	op.mu.Unlock()
	if len(modern.responses) > toolFormAnswersBytes || len(modern.responses) != 0 && !uniqueFormKeys(modern.responses) {
		return nil, errToolForm
	}
	answers, missing, ok := f.answers(modern.responses, req.Params.InputResponses)
	if !ok {
		return nil, errToolForm
	}
	op.mu.Lock()
	if !op.live() || op.submission != nil || op.terminal || ctx.Err() != nil || modern.httpCtx.Err() != nil {
		op.mu.Unlock()
		return nil, errToolForm
	}
	if missing {
		op.mu.Unlock()
		return f.result(req.Params.RequestState)
	}
	answer := answers[op.formKey].(*mcp.ElicitResult)
	clean := &legacyFormAnswer{Action: answer.Action}
	if answer.Action == "accept" {
		clean.Content, _ = json.Marshal(answer.Content)
	}
	submission := &legacyFormSubmission{answer: clean, check: check, denied: make(chan struct{})}
	op.submission = submission
	op.secondSDK, op.secondHTTP = ctx, modern.httpCtx
	cancel := func() { op.cancelSubmission(submission) }
	op.secondStops = []func() bool{context.AfterFunc(ctx, cancel), context.AfterFunc(modern.httpCtx, cancel)}
	op.submissions <- submission
	op.mu.Unlock()
	select {
	case <-submission.denied:
		return nil, errIncomingDenied
	case <-op.done:
		return op.result, op.err
	case <-ctx.Done():
		return nil, errToolForm
	case <-modern.httpCtx.Done():
		return nil, errToolForm
	}
}

func (op *legacyToolOperation) cancelSubmission(submission *legacyFormSubmission) {
	op.mu.Lock()
	defer op.mu.Unlock()
	if op.submission == submission {
		op.cancel()
	}
}

func (op *legacyToolOperation) receive(next mcp.MethodHandler) mcp.MethodHandler {
	return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
		if method != "elicitation/create" {
			return next(ctx, method, req)
		}
		for {
			select {
			case submission := <-op.submissions:
				if op.authorizeSubmission(submission) {
					return submission.answer, nil
				}
			case <-op.ctx.Done():
				return nil, errToolForm
			case <-ctx.Done():
				return nil, errToolForm
			}
		}
	}
}

func (op *legacyToolOperation) authorizeSubmission(submission *legacyFormSubmission) bool {
	// The original tool POST has already returned. No intervening upstream
	// operation is needed between this check and serializing the callback.
	err := submission.check(op.ctx)
	op.mu.Lock()
	defer op.mu.Unlock()
	if !op.live() || op.terminal || op.secondSDK.Err() != nil || op.secondHTTP.Err() != nil {
		return false
	}
	if err == nil {
		submission.checked = true
		return true
	}
	// Keep the SDK callback and original deadline. An authorization failure
	// relinquishes this claimant without consuming the token or writing a reply.
	op.submission = nil
	for _, stop := range op.secondStops {
		stop()
	}
	op.secondStops = nil
	op.secondHTTP, op.secondSDK = nil, nil
	close(submission.denied)
	return false
}

func (op *legacyToolOperation) beginCall(id jsonrpc.ID) bool {
	op.mu.Lock()
	defer op.mu.Unlock()
	if !op.live() || op.toolID.IsValid() || op.firstSDK.Err() != nil || op.firstHTTP.Err() != nil {
		return false
	}
	op.toolID = id
	return true
}

func (op *legacyToolOperation) markToolPosted() {
	op.mu.Lock()
	defer op.mu.Unlock()
	op.toolPosted = true
	if op.form != nil {
		close(op.first)
	}
}

func (op *legacyToolOperation) writeAnswer(conn mcp.Connection, response *jsonrpc.Response) error {
	op.mu.Lock()
	submission := op.submission
	if !op.live() || op.terminal || op.writeStarted || submission == nil || !submission.checked ||
		response.ID != op.callbackID || response.Error != nil || op.secondSDK.Err() != nil || op.secondHTTP.Err() != nil {
		op.mu.Unlock()
		return nil
	}
	// Commit the one write while deadline and terminal processing still share
	// this lock. The SDK strips cancellation on callback responses, so use our
	// explicitly owned lifetime in the physical POST.
	op.writeStarted = true
	op.setDeadline(time.Now().Add(legacyFormCallTTL))
	op.mu.Unlock()
	if err := conn.Write(op.ctx, response); err != nil {
		op.cancel()
		return errUpstream
	}
	op.mu.Lock()
	if op.live() && op.secondSDK.Err() == nil && op.secondHTTP.Err() == nil {
		op.acked = true
		close(op.ack)
	} else {
		op.cancel()
	}
	op.mu.Unlock()
	return nil
}

func (op *legacyToolOperation) read(ctx context.Context, conn mcp.Connection) (jsonrpc.Message, error) {
	for {
		msg, err := conn.Read(ctx)
		if err != nil {
			op.mu.Lock()
			if !op.terminal || op.form != nil && !op.acked {
				op.cancel()
			}
			op.mu.Unlock()
			return nil, errUpstream
		}
		op.mu.Lock()
		switch msg := msg.(type) {
		case *jsonrpc.Response:
			if !op.toolID.IsValid() || msg.ID == op.toolID && !op.terminal {
				if op.toolID.IsValid() {
					if !op.live() {
						op.mu.Unlock()
						op.cancel()
						return nil, errToolForm
					}
					op.terminal = true
				}
				op.mu.Unlock()
				return msg, nil
			}
		case *jsonrpc.Request:
			if msg.IsCall() {
				if !op.acceptCallback(msg) {
					op.mu.Unlock()
					op.cancel()
					return nil, errToolForm
				}
				copy := *msg
				copy.Params = json.RawMessage(`{"mode":"form","message":"form","requestedSchema":{"type":"object","properties":{}}}`)
				op.mu.Unlock()
				return &copy, nil
			}
			if msg.Method == "notifications/cancelled" && !op.acked && callbackCancelled(msg.Params, op.callbackID) {
				// Order cancellation with the one permitted write.
				op.cancel()
				op.mu.Unlock()
				return nil, errToolForm
			}
		}
		op.mu.Unlock()
	}
}

func callbackCancelled(raw json.RawMessage, id jsonrpc.ID) bool {
	if !id.IsValid() {
		return false
	}
	candidate, err := legacyFormObjectID(raw, "requestId", false)
	return err == nil && candidate == id
}

// acceptCallback runs on the transport before the SDK can type-decode params.
func (op *legacyToolOperation) acceptCallback(req *jsonrpc.Request) bool {
	if req.Method != "elicitation/create" || !req.ID.IsValid() || req.ID.Raw() == "" || !op.live() || !op.toolID.IsValid() ||
		op.terminal || op.callbackID.IsValid() || len(req.Params) > toolFormResultBytes || !uniqueFormKeys(req.Params) {
		return false
	}
	fields, ok := formObject(req.Params)
	var message string
	if !ok || !allowedFormFields(fields, "mode message requestedSchema _meta") ||
		json.Unmarshal(fields["message"], &message) != nil || message == "" {
		return false
	}
	if rawMode := fields["mode"]; rawMode != nil {
		var mode string
		if json.Unmarshal(rawMode, &mode) != nil || mode != "form" {
			return false
		}
	}
	schema := fields["requestedSchema"]
	compiled := compileToolFormSchema(schema)
	if compiled == nil {
		return false
	}
	requests := mcp.InputRequestMap{op.formKey: &mcp.ElicitParams{Mode: "form", Message: message, RequestedSchema: schema}}
	raw, err := json.Marshal(requests)
	if err != nil || len(raw) > toolFormResultBytes {
		return false
	}
	op.form = &toolForm{requests: raw, schemas: map[string]*toolFormSchema{op.formKey: compiled}}
	op.callbackID = req.ID
	if op.toolPosted {
		close(op.first)
	}
	return true
}

// json.Unmarshal folds duplicate object keys. Scan first while the form is
// still bounded, including nested schema objects and accepted answer content.
func uniqueFormKeys(raw json.RawMessage) bool {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	return uniqueFormValue(decoder, 0)
}

func uniqueFormValue(decoder *json.Decoder, depth int) bool {
	token, err := decoder.Token()
	if err != nil || depth > 32 {
		return false
	}
	switch token {
	case json.Delim('{'):
		seen := map[string]bool{}
		for decoder.More() {
			key, err := decoder.Token()
			name, ok := key.(string)
			if err != nil || !ok || seen[name] || !uniqueFormValue(decoder, depth+1) {
				return false
			}
			seen[name] = true
		}
	case json.Delim('['):
		for decoder.More() {
			if !uniqueFormValue(decoder, depth+1) {
				return false
			}
		}
	default:
		return true
	}
	_, err = decoder.Token()
	return err == nil
}
