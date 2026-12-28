package gateway

import (
	"context"
	"net/http"
	"sync"
	"time"
)

const legacyCatalogInitTimeout = 30 * time.Second

type legacyCatalogKey struct{}

// The SDK's server factory receives the GET request. Keeping this state there
// gives the resulting server and writer the same lifetime as that request.
type legacyCatalogObservation struct {
	resources    legacyResourceState
	mu           sync.Mutex
	admitted     bool
	negotiated   bool
	initialized  bool
	version      string
	observeLists bool
	ready        chan struct{}
}

func supportsLegacyCatalog(version string) bool {
	return version == incomingLegacyCompletionVersion || version == incomingStatefulCompletionVersion
}

func (o *legacyCatalogObservation) canAnnounce(version string) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.admitted && !o.negotiated && supportsLegacyCatalog(version)
}

func (o *legacyCatalogObservation) negotiate(version string, observeLists bool) (tools, lists bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if !o.admitted || o.negotiated {
		return false, false
	}
	o.negotiated = true
	if !supportsLegacyCatalog(version) {
		version = ""
	}
	o.version = version
	o.observeLists = version != "" && observeLists
	if version == "" || o.initialized {
		close(o.ready)
	}
	return version != "", o.observeLists
}

func (o *legacyCatalogObservation) markInitialized() {
	o.resources.markInitialized()
	o.mu.Lock()
	defer o.mu.Unlock()
	if !o.initialized {
		o.initialized = true
		if o.admitted && o.version != "" {
			close(o.ready)
		}
	}
}

func (o *legacyCatalogObservation) setAdmitted(admitted bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.admitted = admitted
}

// If the deadline wins against completion, disable admission atomically
// with negotiation. A peer already promised notifications gets a closed
// GET and can reconnect; an unadvertised SDK session can keep operating.
func (o *legacyCatalogObservation) openingResult() (version string, observeLists, advertisedIncomplete bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.initialized && o.negotiated {
		return o.version, o.observeLists, false
	}
	o.admitted = false
	return "", false, o.version != ""
}

func (h *incomingHandler) serveLegacyCatalogGET(handler http.Handler, w http.ResponseWriter, r *http.Request, id incomingIdentity, access Access) {
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	observation := &legacyCatalogObservation{ready: make(chan struct{})}
	observation.resources.initialized = make(chan struct{})
	snapshot := catalogGETSnapshot(access)
	writer := &catalogGETWriter{ResponseWriter: w, request: ctx, cancel: cancel, legacyEndpoint: true, legacyResources: &observation.resources}
	observation.resources.writer = writer
	writer.startWatch = func() <-chan struct{} {
		if ctx.Err() != nil || !h.catalogs.admit(id.account) {
			return nil
		}
		// SSEServerTransport.Connect writes the endpoint before the SDK
		// starts executing RPCs from its POST queue.
		observation.setAdmitted(true)
		done := make(chan struct{})
		go func() {
			defer close(done)
			defer h.catalogs.release(id.account)
			defer observation.setAdmitted(false)
			watch, stop := context.WithCancel(ctx)
			defer stop()
			stopShutdown := context.AfterFunc(h.catalogs.lifetime, stop)
			defer stopShutdown()
			opening := time.NewTimer(h.catalogs.legacyInitTimeout)
			select {
			case <-watch.Done():
				opening.Stop()
				return
			case <-opening.C:
			case <-observation.ready:
				opening.Stop()
			}
			version, observeLists, advertisedIncomplete := observation.openingResult()
			if advertisedIncomplete && watch.Err() == nil && h.catalogs.lifetime.Err() == nil {
				cancel()
			}
			if version == "" || watch.Err() != nil {
				return
			}
			previous, err := catalogGETFingerprint(watch, snapshot, version)
			snapshot = Access{}
			// Stop the watcher without closing the shared RPC carrier on
			// access loss or a catalog read error. SDK Close could then
			// interrupt calls already forwarded upstream.
			if err != nil {
				return
			}
			h.watchImplicitCatalogs(watch, id, version, previous, observeLists, writer)
		}()
		return done
	}
	defer writer.finish()
	handler.ServeHTTP(writer, r.WithContext(context.WithValue(ctx, legacyCatalogKey{}, observation)))
}
