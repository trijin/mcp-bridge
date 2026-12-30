package gateway

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"mime"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	legacyResourcePushVersion     = "2024-11-05"
	legacyResourcePushVersion2025 = "2025-11-25"
)

// HTTP+SSE shares one GET for subscription updates and replies to every POST.
// The reader keeps processing an outstanding RPC after observation is stopped.
type legacyResourcePush struct {
	sub     *resourceSubscription
	client  *http.Client
	cleanup *http.Client
	header  http.Header
	stream  context.Context
	cancel  context.CancelFunc

	endpoint    string
	readerDone  chan struct{}
	monitorDone chan struct{}

	mu       sync.Mutex
	stopped  bool
	closing  bool
	updates  bool
	nextID   uint64
	inFlight *legacyResourceCall
}

type legacyResourceCall struct {
	id         []byte
	method     string
	admission  context.Context
	cancel     context.CancelFunc
	dispatched bool
	received   bool
	cleanup    bool
	reply      chan featureFields
}

func (s *resourceSubscription) attachLegacy(admission context.Context) error {
	header, err := configuredHeaders(s.upstream.Headers)
	if err != nil {
		return err
	}
	stream, cancel := context.WithCancel(context.WithoutCancel(s.ctx))
	s.push = s.newPush()
	p := &legacyResourcePush{
		sub: s, client: s.resourceHTTPClient(true), header: header,
		stream: stream, cancel: cancel, monitorDone: make(chan struct{}),
	}
	if s.options.statefulInbound || s.options.legacyInbound {
		p.cleanup = s.resourceHTTPClientWithScope(true, s.guardAccess)
	}
	s.legacy = p
	go p.monitor()
	if err := p.open(admission, s.upstream.URL); err != nil {
		return err
	}
	init, err := p.rpc(admission, "initialize", map[string]any{
		"protocolVersion": legacyResourcePushVersion,
		"capabilities":    map[string]any{},
		"clientInfo":      implementation,
	})
	if err != nil {
		return err
	}
	fields := exactFeatureObject(init)
	resources := exactFeatureObject(exactFeatureObject(fields["capabilities"])["resources"])
	if !bytes.Equal(resources["subscribe"], []byte("true")) {
		return errIncomingCapability
	}
	switch fields.string("protocolVersion") {
	case legacyResourcePushVersion2025:
		// The GET is already open with its own headers. Only later POSTs
		// advertise the negotiated HTTP protocol version.
		p.header.Set("Mcp-Protocol-Version", legacyResourcePushVersion2025)
	case legacyResourcePushVersion:
	default:
		return errIncomingCapability
	}
	ctx, stop := context.WithTimeout(admission, resourcePushOperationTimeout)
	err = p.post(ctx, stop, "notifications/initialized", nil, nil)
	stop()
	if err != nil {
		return err
	}
	if err := s.listed(admission, nil); err != nil {
		return err
	}
	if _, err := p.rpc(admission, "resources/subscribe", map[string]string{"uri": s.uri}); err != nil {
		return err
	}
	s.started = true
	return s.confirm(admission)
}

func (p *legacyResourcePush) open(admission context.Context, address string) error {
	origin, err := url.Parse(address)
	if err != nil || origin.Hostname() == "" || origin.User != nil || origin.Opaque != "" ||
		strings.Contains(address, "#") || (origin.Scheme != "http" && origin.Scheme != "https") {
		return errUpstream
	}
	handshake, cancel := context.WithTimeout(admission, resourcePushOperationTimeout)
	defer cancel()
	stop := context.AfterFunc(handshake, p.stop)
	defer stop()
	req, err := http.NewRequestWithContext(p.dispatchContext(p.stream, handshake, p.cancel, nil), http.MethodGet, origin.String(), nil)
	if err != nil {
		return err
	}
	req.Header = p.header.Clone()
	req.Header.Set("Accept", "text/event-stream")
	res, err := p.client.Do(req)
	if err != nil {
		return err
	}
	media, _, _ := mime.ParseMediaType(res.Header.Get("Content-Type"))
	if res.StatusCode != http.StatusOK || media != "text/event-stream" {
		_ = res.Body.Close()
		return errUpstream
	}
	events := legacyFormEvents{reader: bufio.NewReader(res.Body), maxSize: resourcePushEventLimit, firstLine: true}
	name, addressBytes, err := events.next()
	address = string(addressBytes)
	endpoint, parseErr := origin.Parse(address)
	if err != nil || name != "endpoint" || address == "" || !utf8.ValidString(address) ||
		strings.Contains(address, "#") || parseErr != nil || endpoint.User != nil || endpoint.Opaque != "" ||
		endpoint.Scheme != origin.Scheme || originHost(endpoint) != originHost(origin) || originPort(endpoint) != originPort(origin) ||
		!stop() || handshake.Err() != nil || p.stream.Err() != nil {
		_ = res.Body.Close()
		return errUpstream
	}
	p.endpoint = endpoint.String()
	p.readerDone = make(chan struct{})
	go func() {
		defer close(p.readerDone)
		defer res.Body.Close()
		defer p.stop()
		p.read(&events)
	}()
	return nil
}

func (p *legacyResourcePush) monitor() {
	defer close(p.monitorDone)
	tick := time.NewTicker(p.sub.h.promptCatalogs.recheck)
	defer tick.Stop()
	for {
		select {
		case <-p.stream.Done():
			return
		case <-tick.C:
			ctx, cancel := context.WithTimeout(p.stream, catalogReadTimeout)
			// The local lease may end before its close handler unsubscribes.
			// Revoked access still shuts down observation immediately.
			err := p.sub.guardAccess(ctx, p.sub.upstream)
			cancel()
			if err != nil {
				p.stop()
				return
			}
		}
	}
}

func (p *legacyResourcePush) stop() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.stopped {
		p.stopped = true
		p.sub.push.terminal.Store(true)
		close(p.sub.push.done)
		// The catalog watcher owns pending. It may already be committed to
		// consuming an invalidation, even though it can no longer publish it.
	}
	if call := p.inFlight; call == nil || !call.dispatched {
		if call != nil {
			call.cancel()
		}
		p.cancel()
	}
}

func (p *legacyResourcePush) close(started bool) {
	p.mu.Lock()
	p.closing = true
	p.mu.Unlock()
	if started && !p.sub.push.ended() {
		ctx, cancel := context.WithTimeout(context.Background(), catalogWriteTimeout)
		_, _ = p.rpc(ctx, "resources/unsubscribe", map[string]string{"uri": p.sub.uri})
		cancel()
	}
	p.stop()
	if p.readerDone != nil {
		<-p.readerDone
	}
	<-p.monitorDone
}

func (p *legacyResourcePush) rpc(ctx context.Context, method string, params any) (json.RawMessage, error) {
	deadline := time.Now().Add(resourcePushOperationTimeout)
	if limit, ok := ctx.Deadline(); ok && limit.Before(deadline) {
		deadline = limit
	}
	wait, cancel := context.WithDeadline(context.WithoutCancel(ctx), deadline)
	defer cancel()
	p.mu.Lock()
	if ctx.Err() != nil || p.stopped || p.inFlight != nil || p.closing != (method == "resources/unsubscribe") {
		p.mu.Unlock()
		return nil, errUpstream
	}
	p.nextID++
	call := &legacyResourceCall{
		id: strconv.AppendUint(nil, p.nextID, 10), method: method,
		admission: ctx, cancel: cancel, reply: make(chan featureFields, 1), cleanup: p.closing && p.cleanup != nil,
	}
	p.inFlight = call
	p.mu.Unlock()
	stopAdmission := context.AfterFunc(ctx, func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		if !call.dispatched {
			cancel()
		}
	})
	defer stopAdmission()
	defer func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		p.inFlight = nil
		if p.stopped {
			p.cancel()
		}
	}()
	if err := p.post(wait, cancel, method, call, params); err != nil {
		if !p.localStopBeforeMembershipDispatch(call) {
			p.stop()
		}
		return nil, err
	}
	select {
	case reply := <-call.reply:
		if reply["result"] != nil {
			return reply["result"], nil
		}
	case <-p.readerDone:
	case <-wait.Done():
	}
	p.stop()
	return nil, errUpstream
}

func (p *legacyResourcePush) localStopBeforeMembershipDispatch(call *legacyResourceCall) bool {
	if call.method != "resources/list" || p.cleanup == nil || p.sub.options.allowed == nil || p.sub.options.allowed() {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	// No request needs a reply. Leave the live GET for close to check
	// current access and, if permitted, correlate its own unsubscribe.
	return p.updates && !p.stopped && !call.dispatched
}

func (p *legacyResourcePush) post(ctx context.Context, cancel context.CancelFunc, method string, pending *legacyResourceCall, params any) error {
	p.mu.Lock()
	stopped := p.stopped
	p.mu.Unlock()
	if stopped {
		return errUpstream
	}
	var id json.RawMessage
	admission := ctx
	if pending != nil {
		id = pending.id
		admission = pending.admission
	}
	call := struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      json.RawMessage `json:"id,omitempty"`
		Method  string          `json:"method"`
		Params  any             `json:"params,omitempty"`
	}{"2.0", id, method, params}
	data, err := json.Marshal(call)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(p.dispatchContext(ctx, admission, cancel, pending), http.MethodPost, p.endpoint, bytes.NewReader(data))
	if err != nil || req.URL.String() != p.endpoint {
		return errUpstream
	}
	req.GetBody = nil
	req.Header = p.header.Clone()
	req.Header.Set("Content-Type", "application/json")
	client := p.client
	if pending != nil && pending.cleanup {
		client = p.cleanup
	}
	res, err := client.Do(req)
	if err != nil {
		return err
	}
	body, err := readResourcePDU(res.Body)
	if err != nil || res.StatusCode != http.StatusAccepted || len(body) != 0 {
		return errUpstream
	}
	return nil
}

func (p *legacyResourcePush) dispatchContext(ctx, admission context.Context, cancel context.CancelFunc, pending *legacyResourceCall) context.Context {
	// This client disables keep-alives. GotConn is after TCP and any TLS
	// handshake, before the transport is handed the request to write.
	return httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) {
		if !p.dispatch(ctx, admission, pending) {
			cancel()
			_ = info.Conn.Close()
		}
	}})
}

func (p *legacyResourcePush) dispatch(ctx, admission context.Context, pending *legacyResourceCall) bool {
	verify, cancel := context.WithTimeout(ctx, catalogReadTimeout)
	scope := p.sub.guardScope
	if pending != nil && pending.cleanup {
		scope = p.sub.guardAccess
	}
	err := scope(verify, p.sub.upstream)
	cancel()
	p.mu.Lock()
	defer p.mu.Unlock()
	if err != nil || ctx.Err() != nil || admission.Err() != nil || p.stream.Err() != nil || p.stopped ||
		p.closing && (pending == nil || pending.method != "resources/unsubscribe") ||
		pending != nil && p.inFlight != pending {
		return false
	}
	// The inbound legacy lease owns this context. It can stop while the
	// access check is blocked even if the detached POST or GET is still live.
	if p.sub.options.legacyInbound && (pending == nil || !pending.cleanup) && p.sub.ctx.Err() != nil {
		return false
	}
	if pending != nil {
		pending.dispatched = true
	}
	return true
}

func (p *legacyResourcePush) read(events *legacyFormEvents) {
	for {
		name, data, err := events.next()
		if err != nil || name == "endpoint" {
			return
		}
		if name == "" || name == "message" {
			p.receive(data)
		}
	}
}

func (p *legacyResourcePush) receive(raw []byte) {
	fields := exactFeatureObject(raw)
	if !utf8.Valid(raw) || fields.string("jsonrpc") != "2.0" {
		return
	}
	id, err := legacyFormWireID(raw)
	if err != nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if fields["method"] != nil {
		if !p.stopped && !p.closing && p.updates && !id.IsValid() && fields["result"] == nil && fields["error"] == nil &&
			fields.string("method") == resourceUpdatedMethod && exactFeatureObject(fields["params"]).string("uri") == p.sub.uri {
			p.sub.push.invalidate()
		}
		return
	}
	call := p.inFlight
	if call == nil || !call.dispatched || call.received || !bytes.Equal(fields["id"], call.id) ||
		(fields["result"] == nil) == (fields["error"] == nil) {
		return
	}
	if fields["result"] != nil && exactFeatureObject(fields["result"]) == nil {
		return
	}
	call.received = true
	if call.method == "resources/subscribe" && fields["result"] != nil {
		p.updates = true
	}
	call.reply <- fields
}

func (p *legacyResourcePush) listed(ctx context.Context) error {
	remaining := promptPollByteLimit
	items, err := collectFeaturePages(p.sub.upstream, resourceFeatureList, promptPollPageLimit, incomingFeatureLimit, func(cursor *string) (json.RawMessage, error) {
		var params any
		if cursor != nil {
			params = map[string]string{"cursor": *cursor}
		}
		raw, err := p.rpc(ctx, "resources/list", params)
		remaining -= len(raw)
		if remaining < 0 {
			return nil, errFeatureListLimit
		}
		return raw, err
	})
	if err != nil || items[p.sub.alias] == nil {
		return errIncomingDenied
	}
	return p.sub.confirm(ctx)
}
