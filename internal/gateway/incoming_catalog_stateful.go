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
	statefulCatalogPreamble           = ": ok\n\n"
	statefulCatalogMarker             = "event: message\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"" + catalogChangedMethod + "\"}\n\n"
)

type statefulCatalogKey struct {
	sessionID string
	binding   string
}

type statefulCatalogSession struct {
	session     *mcp.ServerSession
	account     string
	initialized chan struct{}
	lifetime    context.Context
}

// Eligibility outlives individual GET requests. It never holds a writer or
// raw credentials. Admission bounds the SDK Wait calls even with no open GET.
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

func (s *statefulCatalogSessions) add(session *mcp.ServerSession, id incomingIdentity) bool {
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
	entry := &statefulCatalogSession{session: session, account: id.account, initialized: make(chan struct{}), lifetime: lifetime}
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
	writer.startWatch = func() <-chan struct{} {
		if ctx.Err() != nil || !h.catalogs.admit(id.account) {
			return nil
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
			h.watchCatalog(ctx, id, version, previous, writer.keepalive, func() (bool, error) {
				return writer.send(statefulCatalogMarker)
			})
		}(initial)
		return done
	}
	defer func() {
		if writer.finish() {
			h.catalogs.release(id.account)
		}
	}()
	h.stream.ServeHTTP(writer, r.WithContext(ctx))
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
	request        context.Context
	cancel         context.CancelFunc
	startWatch     func() <-chan struct{}
	legacyEndpoint bool

	mu        sync.Mutex
	sse       bool
	preamble  bool
	pending   bool
	watchDone <-chan struct{}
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
	// HTTP+SSE's first endpoint frame commits an implicit 200. The SDK
	// writes it only after Host and route checks and after setting SSE headers.
	endpoint := w.legacyEndpoint && w.startWatch != nil &&
		bytes.HasPrefix(data, []byte("event: endpoint\ndata: ")) && bytes.HasSuffix(data, []byte("\n\n"))
	if endpoint && w.Header().Get("Content-Type") == "text/event-stream" {
		w.sse = true
		w.Header().Set("X-Accel-Buffering", "no")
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
	w.preamble = w.startWatch != nil && (endpoint || !w.legacyEndpoint && string(data) == statefulCatalogPreamble)
	return n, nil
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
	if w.preamble {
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
