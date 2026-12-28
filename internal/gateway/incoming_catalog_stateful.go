package gateway

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const (
	statefulCatalogSessionsTotal      = 256
	statefulCatalogSessionsPerAccount = 16
	implicitCatalogUpstreamsPerGET    = 2
	statefulCatalogPreamble           = ": ok\n\n"
	statefulCatalogMarker             = "event: message\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"" + catalogChangedMethod + "\"}\n\n"
	promptCatalogMarker               = "event: message\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"" + promptChangedMethod + "\"}\n\n"
	resourceCatalogMarker             = "event: message\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"" + resourceChangedMethod + "\"}\n\n"
)

type statefulCatalogKey struct {
	sessionID string
	binding   string
}

type statefulCatalogSession struct {
	session      *mcp.ServerSession
	account      string
	initialized  chan struct{}
	lifetime     context.Context
	observeLists bool
	resources    statefulResourceSubscriptions
}

// Eligibility outlives individual GET requests. Admission bounds the SDK
// Wait calls even with no open GET.
type statefulCatalogSessions struct {
	mu      sync.Mutex
	entries map[statefulCatalogKey]*statefulCatalogSession
	closed  bool
	drained chan struct{}
}

func newStatefulCatalogSessions() statefulCatalogSessions {
	return statefulCatalogSessions{
		entries: make(map[statefulCatalogKey]*statefulCatalogSession),
		drained: make(chan struct{}),
	}
}

func (s *statefulCatalogSessions) add(session *mcp.ServerSession, id incomingIdentity, observeLists bool) bool {
	key := statefulCatalogKey{session.ID(), id.binding()}
	if key.sessionID == "" {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || len(s.entries) >= statefulCatalogSessionsTotal || s.entries[key] != nil {
		return false
	}
	count := 0
	for _, entry := range s.entries {
		if entry.account == id.account {
			count++
		}
	}
	if count >= statefulCatalogSessionsPerAccount {
		return false
	}
	lifetime, cancel := context.WithCancel(context.Background())
	entry := &statefulCatalogSession{session: session, account: id.account, initialized: make(chan struct{}), lifetime: lifetime, observeLists: observeLists}
	s.entries[key] = entry
	go func() {
		_ = session.Wait()
		cancel()
		s.mu.Lock()
		defer s.mu.Unlock()
		delete(s.entries, key)
		if s.closed && len(s.entries) == 0 {
			close(s.drained)
		}
	}()
	return true
}

func (h *incomingHandler) implicitCatalogListEligibility(ctx context.Context, id incomingIdentity) bool {
	ctx, cancel := context.WithTimeout(ctx, catalogReadTimeout)
	defer cancel()
	access, err := h.resolve(ctx, id)
	if err != nil {
		return false
	}
	upstreams := 0
	for _, u := range access.Upstreams {
		if u.ResourcesAndPrompts {
			upstreams++
		}
	}
	return upstreams <= implicitCatalogUpstreamsPerGET
}

func (s *statefulCatalogSessions) markInitialized(key statefulCatalogKey) {
	s.mu.Lock()
	defer s.mu.Unlock()
	// SDK calls the InitializedHandler only after accepting the notification,
	// and rejects duplicates before invoking it.
	if entry := s.entries[key]; entry != nil {
		close(entry.initialized)
	}
}

func (s *statefulCatalogSessions) lookup(key statefulCatalogKey) *statefulCatalogSession {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	return s.entries[key]
}

func (s *statefulCatalogSessions) shutdown() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return
	}
	s.closed = true
	if len(s.entries) == 0 {
		close(s.drained)
		return
	}
	for _, entry := range s.entries {
		// Close drains existing RPCs. The registry mutex is not acquired
		// while waiting for Close or for a session's Wait.
		go entry.session.Close()
	}
}

func (h *incomingHandler) serveStatefulCatalogGET(w http.ResponseWriter, r *http.Request, id incomingIdentity, access Access) {
	if r.Method != http.MethodGet || len(r.Header.Values("Last-Event-ID")) != 0 {
		h.stream.ServeHTTP(w, r)
		return
	}
	key := statefulCatalogKey{r.Header.Get("Mcp-Session-Id"), id.binding()}
	entry := h.catalogSessions.lookup(key)
	if entry == nil {
		h.stream.ServeHTTP(w, r)
		return
	}
	// Use the snapshot already read to authorize this GET. A client can
	// fetch tools/list as soon as the SDK preamble is visible, before the
	// watcher is scheduled. Keep only fields needed for that snapshot.
	initial := catalogGETSnapshot(access)
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	stopSession := context.AfterFunc(entry.lifetime, cancel)
	defer stopSession()
	writer := &catalogGETWriter{ResponseWriter: w, request: ctx, cancel: cancel}
	resourceGET := len(r.Header.Values("Mcp-Protocol-Version")) == 1 && r.Header.Get("Mcp-Protocol-Version") == incomingStatefulCompletionVersion
	if resourceGET {
		writer.prepareWatch = func() { entry.resources.prepareWriter(writer) }
	}
	writer.startWatch = func() <-chan struct{} {
		if ctx.Err() != nil || !h.catalogs.admit(id.account) {
			if resourceGET {
				entry.resources.unregisterWriter(writer)
			}
			return nil
		}
		if resourceGET {
			entry.resources.admitWriter(writer)
		}
		done := make(chan struct{})
		go func(snapshot Access) {
			defer close(done)
			defer cancel()
			stop := context.AfterFunc(h.catalogs.lifetime, cancel)
			defer stop()
			const version = incomingStatefulCompletionVersion
			previous, err := catalogGETFingerprint(ctx, snapshot, version)
			snapshot = Access{}
			if err != nil {
				return
			}
			select {
			case <-ctx.Done():
				return
			case <-entry.initialized:
			}
			h.watchImplicitCatalogs(ctx, id, version, previous, entry.observeLists, writer)
		}(initial)
		return done
	}
	defer func() {
		if resourceGET {
			entry.resources.unregisterWriter(writer)
		}
		if writer.finish() {
			h.catalogs.release(id.account)
		}
	}()
	h.stream.ServeHTTP(writer, r.WithContext(ctx))
}

// The caller owns the observation context. For HTTP+SSE it is separate
// from the GET context so stopping this loop leaves SDK responses flowing.
func (h *incomingHandler) watchImplicitCatalogs(ctx context.Context, id incomingIdentity, version string,
	previous catalogFingerprint, observeLists bool, writer *catalogGETWriter,
) {
	afterPoll := writer.keepalive
	if observeLists {
		var watches polledCatalogWatches
		for kind := range watches {
			w := h.newPromptCatalogWatch(ctx, id, polledCatalog(kind))
			if w == nil {
				return
			}
			watches[kind] = w
			defer w.close()
		}
		var delivered [polledCatalogCount]catalogDelivery
		senders := polledCatalogSenders{
			pollPrompts:   func() (bool, error) { return writer.send(promptCatalogMarker) },
			pollResources: func() (bool, error) { return writer.send(resourceCatalogMarker) },
		}
		afterPoll = func() error {
			if err := watches.pollImplicit(ctx, &delivered, senders); err != nil {
				return err
			}
			return writer.keepalive()
		}
	}
	h.watchCatalog(ctx, id, version, previous, afterPoll, func() (bool, error) {
		return writer.send(statefulCatalogMarker)
	})
}

func (watches polledCatalogWatches) pollImplicit(ctx context.Context, delivered *[polledCatalogCount]catalogDelivery, senders polledCatalogSenders) error {
	w := watches[pollPrompts]
	read, cancel := context.WithTimeout(ctx, catalogReadTimeout)
	keys, err := w.source.projection(read, w.id)
	cancel()
	if err != nil {
		return err
	}
	if len(keys) > implicitCatalogUpstreamsPerGET {
		w.poller.mu.Lock()
		watches.releaseLocked()
		w.poller.mu.Unlock()
		return nil
	}
	var projections [polledCatalogCount][]promptPollKey
	for kind, watch := range watches {
		projections[kind] = watch.keysForKind(keys)
	}
	if err := watches.retainImplicit(projections); err != nil {
		if errors.Is(err, errPromptPollUnavailable) || errors.Is(err, errPromptPollRebinding) {
			return ctx.Err()
		}
		return err
	}
	for kind, watch := range watches {
		candidate, complete, err := watch.readCandidate(projections[kind], implicitCatalogEnvelopes)
		err = watch.sendCandidate(ctx, candidate, complete, err, &delivered[kind], senders[kind])
		if err != nil && !errors.Is(err, errFeatureListLimit) {
			return err
		}
	}
	return nil
}

func (watches polledCatalogWatches) retainImplicit(projections [polledCatalogCount][]promptPollKey) error {
	p := watches[pollPrompts].poller
	p.mu.Lock()
	defer p.mu.Unlock()
	for kind, watch := range watches {
		watch.releaseOutsideLocked(projections[kind])
	}
	now := time.Now()
	p.prune(now)
	// No worker can take a newly retained key until the whole group is
	// present. Roll failed acquisitions back before unlocking.
	for kind, watch := range watches {
		if err := watch.retainLocked(projections[kind]); err != nil {
			watches.releaseLocked()
			p.prune(now)
			return err
		}
	}
	return nil
}

func (watches polledCatalogWatches) releaseLocked() {
	for _, w := range watches {
		w.closeLocked()
	}
}

func catalogGETSnapshot(access Access) Access {
	snapshot := Access{Upstreams: make([]Upstream, 0, len(access.Upstreams))}
	for _, upstream := range access.Upstreams {
		snapshot.Upstreams = append(snapshot.Upstreams, Upstream{
			ID: upstream.ID, AllTools: upstream.AllTools, Tools: upstream.Tools, Catalog: upstream.Catalog,
		})
	}
	return snapshot
}

func catalogGETFingerprint(ctx context.Context, snapshot Access, version string) (catalogFingerprint, error) {
	ctx, cancel := context.WithTimeout(ctx, catalogReadTimeout)
	defer cancel()
	return visibleCatalogFingerprint(ctx, snapshot, version)
}

// SDK v1.8.0 emits each opening frame and subsequent SSE
// event in one Write followed by Flush. Both methods run in the SDK and
// share the writer with the request's watcher. Keep our frame out of an
// in-progress SDK Write/Flush pair.
type catalogGETWriter struct {
	http.ResponseWriter
	request         context.Context
	cancel          context.CancelFunc
	prepareWatch    func()
	startWatch      func() <-chan struct{}
	legacyEndpoint  bool
	legacyResources *legacyResourceState

	mu           sync.Mutex
	sse          bool
	preamble     bool
	pending      bool
	watchDone    <-chan struct{}
	legacyResult *legacyResourceResult
}

func (w *catalogGETWriter) WriteHeader(status int) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.sse = status == http.StatusOK && w.Header().Get("Content-Type") == "text/event-stream"
	if w.sse {
		w.Header().Set("X-Accel-Buffering", "no")
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *catalogGETWriter) Write(data []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	size := len(data)
	var result *legacyResourceResult
	if w.legacyResources != nil {
		var err error
		data, result, err = w.legacyResources.scrub(data)
		if err != nil {
			w.cancel()
			return 0, err
		}
	}
	// HTTP+SSE's first endpoint frame commits an implicit 200. The SDK
	// writes it only after Host and route checks and after setting SSE headers.
	endpoint := w.legacyEndpoint && w.startWatch != nil &&
		bytes.HasPrefix(data, []byte("event: endpoint\ndata: ")) && bytes.HasSuffix(data, []byte("\n\n"))
	if endpoint && w.Header().Get("Content-Type") == "text/event-stream" {
		w.sse = true
		w.Header().Set("X-Accel-Buffering", "no")
	}
	if !w.sse && result != nil {
		w.cancel()
		return 0, errIncomingFeature
	}
	if !w.sse {
		return w.ResponseWriter.Write(data)
	}
	if err := w.request.Err(); err != nil {
		return 0, err
	}
	rc := http.NewResponseController(w.ResponseWriter)
	if err := rc.SetWriteDeadline(time.Now().Add(catalogWriteTimeout)); err != nil {
		if errors.Is(err, http.ErrNotSupported) && w.startWatch != nil {
			// Preserve the SDK stream if this writer cannot bound writes.
			w.sse = false
			w.startWatch = nil
			return w.ResponseWriter.Write(data)
		}
		w.cancel()
		return 0, err
	}
	preamble := w.startWatch != nil && (endpoint || !w.legacyEndpoint && string(data) == statefulCatalogPreamble)
	if preamble && w.prepareWatch != nil {
		w.prepareWatch()
		w.prepareWatch = nil
	}
	n, err := w.ResponseWriter.Write(data)
	if err == nil && n != len(data) {
		err = io.ErrShortWrite
	}
	if err != nil {
		_ = rc.SetWriteDeadline(time.Time{})
		w.cancel()
		return n, err
	}
	w.pending = true
	w.preamble = preamble
	w.legacyResult = result
	return size, nil
}

func (w *catalogGETWriter) FlushError() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	rc := http.NewResponseController(w.ResponseWriter)
	if !w.sse {
		return rc.Flush()
	}
	if err := w.request.Err(); err != nil {
		_ = rc.SetWriteDeadline(time.Time{})
		return err
	}
	if !w.pending {
		if err := rc.SetWriteDeadline(time.Now().Add(catalogWriteTimeout)); err != nil {
			w.cancel()
			return err
		}
	}
	err := errors.Join(rc.Flush(), rc.SetWriteDeadline(time.Time{}))
	w.pending = false
	if err != nil {
		w.cancel()
		return err
	}
	if w.legacyResult != nil {
		w.legacyResources.flushed(w.legacyResult)
		w.legacyResult = nil
	}
	if w.preamble {
		if w.legacyResources != nil {
			w.legacyResources.markHTTPReady()
		}
		w.watchDone = w.startWatch()
		w.startWatch = nil
		w.preamble = false
	}
	return nil
}

func (w *catalogGETWriter) send(frame string) (bool, error) {
	// A candidate confirmed before an SDK write must not wait for that
	// write. Retrying the observation also confirms current access again.
	if !w.mu.TryLock() {
		return false, nil
	}
	defer w.mu.Unlock()
	if err := w.request.Err(); err != nil {
		return false, err
	}
	if w.pending {
		return false, nil
	}
	rc := http.NewResponseController(w.ResponseWriter)
	if err := rc.SetWriteDeadline(time.Now().Add(catalogWriteTimeout)); err != nil {
		w.cancel()
		return false, err
	}
	n, err := io.WriteString(w.ResponseWriter, frame)
	if err == nil {
		if n != len(frame) {
			err = io.ErrShortWrite
		} else {
			err = rc.Flush()
		}
	}
	err = errors.Join(err, rc.SetWriteDeadline(time.Time{}))
	if err != nil {
		w.cancel()
	}
	return err == nil, err
}

func (w *catalogGETWriter) keepalive() error {
	_, err := w.send(":\n\n")
	return err
}

func (w *catalogGETWriter) finish() bool {
	w.cancel()
	w.mu.Lock()
	done := w.watchDone
	w.mu.Unlock()
	if done == nil {
		return false
	}
	<-done
	return true
}
