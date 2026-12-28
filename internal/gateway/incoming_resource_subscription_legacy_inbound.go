package gateway

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const legacyResourceMarkerKey = "io.mcp-bridge.internal/subscribe-result"

// Each state belongs to one SDK server and its already authenticated GET.
type legacyResourceState struct {
	writer      *catalogGETWriter
	initialized chan struct{}
	initOnce    sync.Once

	mu         sync.Mutex
	httpReady  bool
	advertised bool
	current    *legacyResourceLease
	// A stopped lease may still have an SDK reply queued. Retain the single
	// marker until its frame has been scrubbed/flushed or the GET is closed.
	result *legacyResourceResult
}

type legacyResourceResult struct {
	marker string
	lease  *legacyResourceLease
}

type legacyResourceLease struct {
	uri          string
	state        *legacyResourceState
	ctx          context.Context
	cancel       context.CancelFunc
	stopShutdown func() bool
	flushed      chan struct{}
	ready        chan struct{}
	sub          *resourceSubscription
}

func (s *legacyResourceState) markHTTPReady() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.httpReady = true
}

func (s *legacyResourceState) markInitialized() {
	s.initOnce.Do(func() { close(s.initialized) })
}

func (s *legacyResourceState) negotiate(version string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.advertised = s.httpReady && supportsLegacyCatalog(version)
	return s.advertised
}

func (s *legacyResourceState) scrub(data []byte) ([]byte, *legacyResourceResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	pending := s.result
	if pending == nil || !bytes.Contains(data, []byte(pending.marker)) {
		return data, nil, nil
	}
	const prefix = "event: message\ndata: "
	raw, prefixed := bytes.CutPrefix(data, []byte(prefix))
	raw, terminated := bytes.CutSuffix(raw, []byte("\n\n"))
	fields := exactFeatureObject(raw)
	if !prefixed || !terminated || fields == nil {
		return nil, nil, errIncomingFeature
	}
	result := exactFeatureObject(fields["result"])
	meta := exactFeatureObject(result["_meta"])
	if meta.string(legacyResourceMarkerKey) != pending.marker {
		// An ordinary RPC can contain a lookalike value even after a
		// JSON-escaped quote. Only a whole string token is our marker.
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.UseNumber()
		for token, err := decoder.Token(); err == nil; token, err = decoder.Token() {
			if token == pending.marker {
				return nil, nil, errIncomingFeature
			}
		}
		return data, nil, nil
	}
	id, err := legacyFormWireID(raw)
	if err != nil || !id.IsValid() || len(fields) != 3 ||
		fields.string("jsonrpc") != "2.0" || len(result) != 1 || len(meta) != 1 {
		return nil, nil, errIncomingFeature
	}
	clean := append([]byte(prefix+`{"jsonrpc":"2.0","id":`), fields["id"]...)
	clean = append(clean, `,"result":{}}`+"\n\n"...)
	if bytes.Contains(clean, []byte(pending.marker)) {
		return nil, nil, errIncomingFeature
	}
	return clean, pending, nil
}

func (s *legacyResourceState) flushed(result *legacyResourceResult) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.result == result {
		s.result = nil
		close(result.lease.flushed)
	}
}

func (s *legacyResourceState) stopLocked(lease *legacyResourceLease) {
	if s.current == lease {
		lease.cancel()
		lease.stopShutdown()
		s.current = nil
	}
}

func (h *incomingHandler) legacyResourceRPC(ctx context.Context, id incomingIdentity, s *legacyResourceState, uri string, subscribe bool) (mcp.Result, error) {
	s.mu.Lock()
	advertised := s.advertised
	s.mu.Unlock()
	if !advertised || uri == "" || h.catalogs.lifetime.Err() != nil {
		return nil, errIncomingDenied
	}
	ready, stop := context.WithTimeout(ctx, catalogReadTimeout)
	defer stop()
	select {
	case <-s.initialized:
	case <-s.writer.request.Done():
		return nil, errIncomingDenied
	case <-ready.Done():
		return nil, errIncomingDenied
	}
	if _, err := h.resolve(ready, id); err != nil {
		return nil, err
	}
	s.mu.Lock()
	current := s.current
	if !subscribe {
		if current != nil && current.uri == uri {
			s.stopLocked(current)
		}
		s.mu.Unlock()
		return &mcp.ResultBase{}, nil
	}
	if current != nil {
		s.mu.Unlock()
		if current.uri != uri {
			return nil, errIncomingDenied
		}
		select {
		case <-current.ready:
			if current.sub.confirm(ready) == nil {
				return &mcp.ResultBase{}, nil
			}
		case <-current.ctx.Done():
		case <-ready.Done():
		}
		return nil, errIncomingDenied
	}
	if s.result != nil || s.writer.request.Err() != nil || h.catalogs.lifetime.Err() != nil || ctx.Err() != nil {
		s.mu.Unlock()
		return nil, errIncomingDenied
	}
	life, cancel := context.WithCancel(s.writer.request)
	lease := &legacyResourceLease{
		uri: uri, state: s, ctx: life, cancel: cancel,
		stopShutdown: context.AfterFunc(h.catalogs.lifetime, cancel),
		flushed:      make(chan struct{}), ready: make(chan struct{}),
	}
	s.current = lease
	s.mu.Unlock()
	return h.openLegacyResource(ctx, id, lease)
}

func (h *incomingHandler) openLegacyResource(ctx context.Context, id incomingIdentity, lease *legacyResourceLease) (mcp.Result, error) {
	admission, cancel := context.WithTimeout(ctx, resourcePushOperationTimeout)
	defer cancel()
	stop := context.AfterFunc(lease.ctx, cancel)
	defer stop()
	sub := h.openResourceSubscription(lease.ctx, admission, id, lease.uri, resourceSubscriptionOptions{
		legacyInbound: true,
		allowed:       func() bool { return lease.ctx.Err() == nil },
	})
	s := lease.state
	if sub == nil || sub.confirmAdmission(admission) != nil || admission.Err() != nil {
		s.mu.Lock()
		s.stopLocked(lease)
		s.mu.Unlock()
		if sub != nil {
			sub.beginClose()
		}
		return nil, errIncomingDenied
	}
	s.mu.Lock()
	if s.current != lease || lease.ctx.Err() != nil || admission.Err() != nil {
		s.stopLocked(lease)
		s.mu.Unlock()
		sub.beginClose()
		return nil, errIncomingDenied
	}
	result := &legacyResourceResult{marker: rand.Text(), lease: lease}
	s.result = result
	lease.sub = sub
	sub.endAdmission()
	s.mu.Unlock()
	go lease.watch(sub)
	return &mcp.ResultBase{Meta: mcp.Meta{legacyResourceMarkerKey: result.marker}}, nil
}

func (l *legacyResourceLease) watch(sub *resourceSubscription) {
	defer sub.beginClose()
	s := l.state
	defer func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.stopLocked(l)
	}()
	ticker := time.NewTicker(sub.h.promptCatalogs.recheck)
	defer ticker.Stop()
	flushed := l.flushed
	uri, _ := json.Marshal(l.uri)
	frame := "event: message\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"" + resourceUpdatedMethod +
		"\",\"params\":{\"uri\":" + string(uri) + "}}\n\n"
	for {
		select {
		case <-l.ctx.Done():
			return
		case <-sub.push.done:
			return
		case <-flushed:
			if sub.confirm(l.ctx) != nil {
				return
			}
			close(l.ready)
			flushed = nil
		case <-ticker.C:
			if flushed != nil {
				if sub.confirm(l.ctx) != nil {
					return
				}
				continue
			}
			if err := sub.poll(l.ctx, func() (bool, error) {
				s.mu.Lock()
				defer s.mu.Unlock()
				if s.current != l || l.ctx.Err() != nil || sub.push.ended() {
					return false, errIncomingDenied
				}
				// send uses TryLock, so a held SDK writer cannot block
				// the watcher while it holds this lease admission lock.
				return s.writer.send(frame)
			}); err != nil {
				return
			}
		}
	}
}
