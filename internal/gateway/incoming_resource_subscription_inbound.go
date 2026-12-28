package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const (
	statefulResourceSubscribe   = "resources/subscribe"
	statefulResourceUnsubscribe = "resources/unsubscribe"
	statefulResourceExtraKey    = "mcp-bridge/stateful-resource-post"
	statefulResourceIdle        = 30 * time.Second
)

type statefulResourcePostKey struct{}

type statefulResourcePost struct {
	http.ResponseWriter
	request     context.Context
	method, uri string
	id          json.RawMessage
	attempt     atomic.Pointer[statefulResourceLease]
	flushing    atomic.Bool
	committed   atomic.Bool
}

func (h *incomingHandler) serveStatefulResourcePOST(w http.ResponseWriter, r *http.Request) {
	post := &statefulResourcePost{ResponseWriter: w, request: r.Context()}
	defer post.finish()
	h.stream.ServeHTTP(post, r.WithContext(context.WithValue(r.Context(), statefulResourcePostKey{}, post)))
}

func (w *statefulResourcePost) capture(method string, raw []byte) bool {
	fields := exactFeatureObject(raw)
	params := exactFeatureObject(fields["params"])
	uri := params.string("uri")
	if !utf8.Valid(raw) || fields.string("method") != method || fields.string("jsonrpc") != "2.0" ||
		!stableCompletionID(fields["id"]) || uri == "" || !stableCompletionStringID(params["uri"]) {
		return false
	}
	w.method, w.uri, w.id = method, uri, fields["id"]
	return true
}

func (w *statefulResourcePost) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *statefulResourcePost) Write(data []byte) (int, error) {
	if w.attempt.Load() == nil || !w.matchesSubscribeResult(data) {
		return w.ResponseWriter.Write(data)
	}
	rc := http.NewResponseController(w.ResponseWriter)
	if err := rc.SetWriteDeadline(time.Now().Add(catalogWriteTimeout)); err != nil {
		return 0, err
	}
	n, err := w.ResponseWriter.Write(data)
	if err == nil && n != len(data) {
		err = io.ErrShortWrite
	}
	if err != nil {
		_ = rc.SetWriteDeadline(time.Time{})
		return n, err
	}
	w.flushing.Store(true)
	return n, nil
}

func (w *statefulResourcePost) matchesSubscribeResult(data []byte) bool {
	payload, ok := bytes.CutPrefix(data, []byte("event: message\ndata: "))
	if !ok {
		return false
	}
	payload, ok = bytes.CutSuffix(payload, []byte("\n\n"))
	if !ok {
		return false
	}
	reply := exactFeatureObject(payload)
	result := exactFeatureObject(reply["result"])
	if w.Header().Get("Content-Type") != "text/event-stream" ||
		reply.string("jsonrpc") != "2.0" || reply["method"] != nil || reply["error"] != nil ||
		result == nil || len(result) != 0 {
		return false
	}
	id := reply["id"]
	if !completionString(w.id) {
		actual, err := strconv.ParseInt(string(id), 10, 64)
		expected, _ := strconv.ParseInt(string(w.id), 10, 64)
		return err == nil && actual == expected
	}
	var actual, expected string
	return json.Unmarshal(id, &actual) == nil && completionString(id) &&
		json.Unmarshal(w.id, &expected) == nil && actual == expected
}

func (w *statefulResourcePost) FlushError() error {
	rc := http.NewResponseController(w.ResponseWriter)
	err := rc.Flush()
	if w.flushing.Swap(false) {
		err = errors.Join(err, rc.SetWriteDeadline(time.Time{}))
		if err == nil && w.request.Err() == nil {
			if lease := w.attempt.Load(); lease != nil && lease.sub.confirm(w.request) == nil && lease.activate() {
				w.committed.Store(true)
			}
		}
	}
	return err
}

func (w *statefulResourcePost) finish() {
	if lease := w.attempt.Load(); lease != nil && !w.committed.Load() {
		lease.stop()
	}
}

type statefulResourceSubscriptions struct {
	mu        sync.Mutex
	writer    *catalogGETWriter
	preparing chan struct{}
	idleSince time.Time
	current   *statefulResourceLease
}

type statefulResourceLease struct {
	entry   *statefulCatalogSession
	uri     string
	stopped chan struct{}
	ready   chan struct{}

	// Protected by entry.resources.mu. A pending notification belongs to
	// the writer present when the upstream event arrived.
	pending *catalogGETWriter
	active  bool
	sub     *resourceSubscription
}

func (s *statefulResourceSubscriptions) prepareWriter(w *catalogGETWriter) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.writer != nil && s.writer.request.Err() == nil {
		return
	}
	if s.writer != nil {
		s.detachWriterLocked()
	}
	if s.current != nil && !s.current.liveLocked() {
		s.current.stopLocked()
	}
	s.writer = w
	s.preparing = make(chan struct{})
}

func (s *statefulResourceSubscriptions) admitWriter(w *catalogGETWriter) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.writer == w && s.preparing != nil {
		if s.current != nil && !s.current.liveLocked() {
			s.current.stopLocked()
		}
		close(s.preparing)
		s.preparing = nil
	}
}

func (s *statefulResourceSubscriptions) awaitWriter(ctx context.Context) *catalogGETWriter {
	s.mu.Lock()
	writer, preparing := s.writer, s.preparing
	s.mu.Unlock()
	if preparing != nil {
		wait, cancel := context.WithTimeout(ctx, catalogReadTimeout)
		defer cancel()
		select {
		case <-preparing:
		case <-wait.Done():
			return nil
		}
	}
	return writer
}

func (s *statefulResourceSubscriptions) unregisterWriter(w *catalogGETWriter) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.writer == w {
		s.detachWriterLocked()
	}
}

func (s *statefulResourceSubscriptions) detachWriterLocked() {
	s.writer = nil
	if s.preparing != nil {
		close(s.preparing)
		s.preparing = nil
	} else {
		s.idleSince = time.Now()
	}
	if s.current != nil {
		s.current.pending = nil
	}
}

func (l *statefulResourceLease) liveLocked() bool {
	s := &l.entry.resources
	return s.current == l && l.entry.lifetime.Err() == nil &&
		(s.writer != nil && s.preparing == nil || !s.idleSince.IsZero() && time.Since(s.idleSince) < statefulResourceIdle)
}

func (l *statefulResourceLease) allowed() bool {
	s := &l.entry.resources
	s.mu.Lock()
	defer s.mu.Unlock()
	return l.liveLocked()
}

func (l *statefulResourceLease) stopLocked() {
	s := &l.entry.resources
	if s.current == l {
		s.current = nil
		close(l.stopped)
	}
}

func (l *statefulResourceLease) stop() {
	s := &l.entry.resources
	s.mu.Lock()
	defer s.mu.Unlock()
	l.stopLocked()
}

func (l *statefulResourceLease) activate() bool {
	s := &l.entry.resources
	s.mu.Lock()
	defer s.mu.Unlock()
	if !l.liveLocked() {
		return false
	}
	l.active = true
	close(l.ready)
	return true
}

func (l *statefulResourceLease) waitReady(ctx context.Context) error {
	wait, cancel := context.WithTimeout(ctx, resourcePushOperationTimeout)
	defer cancel()
	select {
	case <-l.ready:
		return l.sub.confirm(wait)
	case <-l.stopped:
		return errIncomingDenied
	case <-wait.Done():
		return wait.Err()
	}
}

func (l *statefulResourceLease) invalidate() {
	s := &l.entry.resources
	s.mu.Lock()
	defer s.mu.Unlock()
	if l.liveLocked() && s.writer != nil && s.preparing == nil && s.writer.request.Err() == nil {
		l.pending = s.writer
	}
}

func (h *incomingHandler) statefulResourceRPC(ctx context.Context, id incomingIdentity, method, uri string, req mcp.Request) (mcp.Result, error) {
	extra := req.GetExtra()
	if extra == nil || extra.TokenInfo == nil {
		return nil, errIncomingDenied
	}
	post, _ := extra.TokenInfo.Extra[statefulResourceExtraKey].(*statefulResourcePost)
	if post == nil || post.method != method || post.uri != uri {
		return nil, errIncomingDenied
	}
	entry := h.catalogSessions.lookup(statefulCatalogKey{req.GetSession().(*mcp.ServerSession).ID(), id.binding()})
	if entry == nil {
		return nil, errIncomingDenied
	}
	initialize, cancel := context.WithTimeout(post.request, catalogReadTimeout)
	defer cancel()
	select {
	case <-entry.initialized:
	case <-entry.lifetime.Done():
		return nil, errIncomingDenied
	case <-initialize.Done():
		return nil, errIncomingDenied
	}
	if _, err := h.resolve(ctx, id); err != nil {
		return nil, err
	}
	if method == statefulResourceUnsubscribe {
		s := &entry.resources
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.current != nil && s.current.uri == uri {
			s.current.stopLocked()
		}
		return &mcp.ResultBase{}, nil
	}
	if err := h.subscribeStatefulResource(post, entry, id, uri); err != nil {
		return nil, err
	}
	return &mcp.ResultBase{}, nil
}

func (h *incomingHandler) subscribeStatefulResource(post *statefulResourcePost, entry *statefulCatalogSession, id incomingIdentity, uri string) error {
	s := &entry.resources
	writer := s.awaitWriter(post.request)
	s.mu.Lock()
	if writer == nil || s.writer != writer || s.preparing != nil || writer.request.Err() != nil || entry.lifetime.Err() != nil ||
		h.catalogs.lifetime.Err() != nil || post.request.Err() != nil {
		s.mu.Unlock()
		return errIncomingDenied
	}
	if current := s.current; current != nil {
		s.mu.Unlock()
		if current.uri != uri {
			return errIncomingDenied
		}
		return current.waitReady(post.request)
	}
	lease := &statefulResourceLease{entry: entry, uri: uri, stopped: make(chan struct{}), ready: make(chan struct{})}
	s.current = lease
	s.mu.Unlock()

	admission, cancel := context.WithTimeout(post.request, resourcePushOperationTimeout)
	defer cancel()
	sub := h.openResourceSubscription(context.WithoutCancel(entry.lifetime), admission, id, uri, resourceSubscriptionOptions{
		statefulInbound: true,
		allowed:         func() bool { return h.catalogs.lifetime.Err() == nil && lease.allowed() },
		update:          lease.invalidate,
	})
	if sub == nil {
		lease.stop()
		return errIncomingDenied
	}
	if err := sub.confirmAdmission(admission); err != nil || admission.Err() != nil {
		lease.stop()
		sub.beginClose()
		return errIncomingDenied
	}
	s.mu.Lock()
	if !lease.liveLocked() || s.writer != writer || writer.request.Err() != nil {
		lease.stopLocked()
		s.mu.Unlock()
		sub.beginClose()
		return errIncomingDenied
	}
	lease.sub = sub
	post.attempt.Store(lease)
	sub.endAdmission()
	s.mu.Unlock()
	go lease.watch()
	return nil
}

func (l *statefulResourceLease) watch() {
	defer l.sub.beginClose()
	defer l.stop()
	ticker := time.NewTicker(l.sub.h.promptCatalogs.recheck)
	defer ticker.Stop()
	nextMembership := time.Now().Add(l.sub.h.resourceSubscriptions.interval)
	for {
		select {
		case <-l.stopped:
			return
		case <-l.entry.lifetime.Done():
			return
		case <-l.sub.h.catalogs.lifetime.Done():
			return
		case <-l.sub.push.done:
			return
		case <-ticker.C:
			if err := l.poll(&nextMembership); err != nil {
				return
			}
		}
	}
}

func (l *statefulResourceLease) poll(nextMembership *time.Time) error {
	sub := l.sub
	// The lifetime of an already dispatched membership RPC does not depend
	// on claiming the writer, nor on an unsubscribe or revoke that races it.
	if err := sub.confirm(sub.ctx); err != nil {
		return err
	}
	s := &l.entry.resources
	s.mu.Lock()
	active := l.active
	var target *catalogGETWriter
	if l.pending == s.writer {
		target = l.pending
	}
	s.mu.Unlock()
	if !active {
		return nil
	}
	var finish func()
	if target != nil {
		finish, _ = sub.h.resourceSubscriptions.startCheck(sub.target(), true)
	}
	if finish == nil && !time.Now().Before(*nextMembership) {
		// Membership expires independently of delivery. If the foreground
		// check is cooling down, verify the URI without claiming its event.
		target = nil
		finish, _ = sub.h.resourceSubscriptions.startCheck(sub.target(), false)
	}
	if finish == nil {
		return nil
	}
	defer finish()
	*nextMembership = time.Now().Add(sub.h.resourceSubscriptions.interval)

	s.mu.Lock()
	if target != nil && l.pending == target && s.writer == target {
		l.pending = nil
	} else {
		target = nil
	}
	s.mu.Unlock()
	if err := sub.confirmAdmission(sub.ctx); err != nil || target == nil {
		return err
	}

	uri, _ := json.Marshal(l.uri)
	frame := "event: message\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"" + resourceUpdatedMethod +
		"\",\"params\":{\"uri\":" + string(uri) + "}}\n\n"
	s.mu.Lock()
	defer s.mu.Unlock()
	if !l.liveLocked() || s.writer != target || target.request.Err() != nil || sub.push.ended() {
		return nil
	}
	sent, err := target.send(frame)
	if err == nil && !sent && l.pending == nil {
		l.pending = target
	}
	// A broken GET is a writer loss, not an unsubscribe. The registration
	// for a replacement is bounded by the disconnected idle interval.
	return nil
}
