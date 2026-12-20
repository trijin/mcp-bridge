package gateway

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"hash"
	"math/rand/v2"
	"slices"
	"sync"
	"time"
)

const (
	promptCatalogAdmission = 90 * time.Second
	promptCatalogRecheck   = 3 * time.Second
)

type promptCatalogSubscriptions struct {
	mu       sync.Mutex
	source   *promptSnapshotSource
	poller   *promptPoller
	limits   promptPollLimits
	admitFor time.Duration
	recheck  time.Duration
}

func newPromptCatalogSubscriptions() promptCatalogSubscriptions {
	return promptCatalogSubscriptions{limits: defaultPromptPollLimits, admitFor: promptCatalogAdmission, recheck: promptCatalogRecheck}
}

func (h *incomingHandler) newPromptCatalogWatch(ctx context.Context, id incomingIdentity, kind polledCatalog) *promptCatalogWatch {
	c := &h.promptCatalogs
	c.mu.Lock()
	defer c.mu.Unlock()
	if h.catalogs.lifetime.Err() != nil || ctx.Err() != nil {
		return nil
	}
	if c.poller == nil {
		c.source = h.newPromptSnapshotSource()
		c.poller = newPromptPoller(c.limits, c.source.key, c.source.scan)
	}
	return &promptCatalogWatch{lifetime: ctx, id: id, source: c.source, poller: c.poller, kind: kind}
}

func (c *promptCatalogSubscriptions) stop() *promptPoller {
	c.mu.Lock()
	poller := c.poller
	c.mu.Unlock()
	if poller != nil {
		poller.stop()
	}
	return poller
}

var (
	promptListEnvelopeBytes   = catalogListEnvelopeBytes("prompts")
	resourceListEnvelopeBytes = catalogListEnvelopeBytes("resources")
	templateListEnvelopeBytes = catalogListEnvelopeBytes("resourceTemplates")
)

func catalogListEnvelopeBytes(field string) func() (int, error) {
	return sync.OnceValues(func() (int, error) {
		empty, err := incomingFeatureResult(featureFields{field: json.RawMessage("[]")}, incomingStatelessVersion, true)
		if err != nil {
			return 0, err
		}
		raw, err := json.Marshal(empty)
		return len(raw), err
	})
}

type promptCatalogRevision struct {
	key      promptPollKey
	revision uint64
}

type promptCatalogLimits struct {
	revision uint64
	strikes  int
}

type promptCatalogCandidate struct {
	sum       catalogFingerprint
	revisions []promptCatalogRevision
}

// One watch belongs to the single goroutine handling a subscription. Operation
// deadlines govern reads; the subscription context governs retained demand.
type promptCatalogWatch struct {
	lifetime context.Context
	id       incomingIdentity
	source   *promptSnapshotSource
	poller   *promptPoller
	kind     polledCatalog
	leases   map[promptPollKey]*promptPollLease
	limits   map[promptPollKey]promptCatalogLimits
	await    <-chan struct{}
}

func (w *promptCatalogWatch) close() {
	for key, lease := range w.leases {
		lease.close()
		delete(w.leases, key)
	}
	clear(w.limits)
}

type polledCatalogWatches [polledCatalogCount]*promptCatalogWatch
type polledCatalogCandidates [polledCatalogCount]promptCatalogCandidate
type polledCatalogSenders [polledCatalogCount]func() (bool, error)

func (watches polledCatalogWatches) admit(ctx context.Context, interval time.Duration) (polledCatalogCandidates, error) {
	for {
		var candidates polledCatalogCandidates
		var changes [polledCatalogCount]<-chan struct{}
		var limitErr error
		allComplete := true
		for kind, w := range watches {
			if w == nil {
				continue
			}
			candidate, complete, err := w.inspect(ctx)
			if err != nil && !complete {
				return polledCatalogCandidates{}, err
			}
			if err != nil {
				limitErr = err
			}
			candidates[kind], changes[kind] = candidate, w.await
			allComplete = allComplete && complete
		}
		if allComplete {
			confirmed, err := watches.confirm(ctx, candidates)
			if err != nil {
				return candidates, err
			}
			if confirmed {
				return candidates, limitErr
			}
			continue
		}
		timer := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return polledCatalogCandidates{}, ctx.Err()
		case <-changes[pollPrompts]:
		case <-changes[pollResources]:
		case <-timer.C:
		}
		timer.Stop()
	}
}

func (w *promptCatalogWatch) inspect(ctx context.Context) (promptCatalogCandidate, bool, error) {
	ctx, cancel := context.WithTimeout(ctx, catalogReadTimeout)
	defer cancel()
	return w.candidate(ctx)
}

func (w *promptCatalogWatch) candidate(ctx context.Context) (promptCatalogCandidate, bool, error) {
	if err := w.lifetime.Err(); err != nil {
		return promptCatalogCandidate{}, false, err
	}
	keys, err := w.source.projection(ctx, w.id)
	if err != nil {
		return promptCatalogCandidate{}, false, err
	}
	for i := range keys {
		keys[i].target.catalog = w.kind
	}
	if len(keys) > w.poller.limits.accountKeys {
		w.close()
		return promptCatalogCandidate{}, false, errPromptPollUnavailable
	}
	for key, lease := range w.leases {
		if !slices.Contains(keys, key) {
			lease.close()
			delete(w.leases, key)
			delete(w.limits, key)
		}
	}
	if len(keys) > 0 && w.leases == nil {
		w.leases = make(map[promptPollKey]*promptPollLease)
	}
	for _, key := range keys {
		if w.leases[key] != nil {
			continue
		}
		lease, err := w.poller.watchKey(w.lifetime, w.id, key)
		if errors.Is(err, errPromptPollRebinding) {
			// A peer still holds the old generation. Keep the remaining
			// leases and refresh the projection on the next bounded check.
			w.await = nil
			return promptCatalogCandidate{}, false, nil
		}
		if err != nil {
			w.close()
			return promptCatalogCandidate{}, false, err
		}
		w.leases[key] = lease
	}
	candidate, complete, err := w.readCandidate(keys)
	if lifetimeErr := w.lifetime.Err(); complete && lifetimeErr != nil {
		return promptCatalogCandidate{}, false, lifetimeErr
	}
	return candidate, complete, err
}

type catalogListSummary struct {
	hash                   hash.Hash
	items, bytes, rawBytes int
}

func (s *catalogListSummary) add(list featureListSnapshot) {
	s.rawBytes += list.rawBytes
	if list.items != 0 {
		_, _ = s.hash.Write(list.sum[:])
		s.items += list.items
		s.bytes += list.bytes
	}
}

func (s catalogListSummary) check(envelopeBytes func() (int, error)) error {
	if s.items > incomingFeatureLimit || s.rawBytes > maxResponseSize {
		return errFeatureListLimit
	}
	if s.items == 0 {
		return nil
	}
	envelope, err := envelopeBytes()
	if err != nil {
		return err
	}
	if envelope+s.bytes+s.items-1 > maxResponseSize {
		return errFeatureListLimit
	}
	return nil
}

func (w *promptCatalogWatch) readCandidate(keys []promptPollKey) (promptCatalogCandidate, bool, error) {
	candidate := promptCatalogCandidate{revisions: make([]promptCatalogRevision, 0, len(keys))}
	first := catalogListSummary{hash: sha256.New()}
	var templates catalogListSummary
	if w.kind == pollResources {
		templates.hash = sha256.New()
	}
	w.await = nil
	for _, key := range keys {
		state, fresh, changed := w.leases[key].view()
		if w.limitExceeded(key, state) {
			return promptCatalogCandidate{}, false, errFeatureListLimit
		}
		if !fresh {
			if w.await == nil {
				w.await = changed
			}
			continue
		}
		candidate.revisions = append(candidate.revisions, promptCatalogRevision{key: key, revision: state.revision})
		if w.kind == pollResources {
			first.add(state.snapshot.resources)
			templates.add(state.snapshot.templates)
		} else {
			// Preserve the existing prompt projection budget.
			list := state.snapshot.prompts
			list.rawBytes = 0
			first.add(list)
		}
	}
	if w.await != nil {
		return promptCatalogCandidate{}, false, nil
	}
	if w.kind == pollResources {
		if err := first.check(resourceListEnvelopeBytes); err != nil {
			return candidate, true, err
		}
		if err := templates.check(templateListEnvelopeBytes); err != nil {
			return candidate, true, err
		}
		var sums [sha256.Size * 2]byte
		first.hash.Sum(sums[:0])
		templates.hash.Sum(sums[sha256.Size:sha256.Size])
		candidate.sum = sha256.Sum256(sums[:])
	} else {
		if err := first.check(promptListEnvelopeBytes); err != nil {
			return candidate, true, err
		}
		first.hash.Sum(candidate.sum[:0])
	}
	return candidate, true, nil
}

func (w *promptCatalogWatch) limitExceeded(key promptPollKey, state promptPollState) bool {
	if !state.limited {
		delete(w.limits, key)
		return false
	}
	failure := w.limits[key]
	if failure.revision != state.revision {
		failure.revision = state.revision
		failure.strikes++
		if w.limits == nil {
			w.limits = make(map[promptPollKey]promptCatalogLimits)
		}
		w.limits[key] = failure
	}
	return failure.strikes >= 2
}

// confirm runs again immediately before ACK or notification. A revoked grant,
// changed projection or superseded result invalidates the candidate.
func (w *promptCatalogWatch) confirm(ctx context.Context, candidate promptCatalogCandidate) (bool, error) {
	var watches polledCatalogWatches
	var candidates polledCatalogCandidates
	watches[w.kind], candidates[w.kind] = w, candidate
	return watches.confirm(ctx, candidates)
}

func (watches polledCatalogWatches) confirm(ctx context.Context, candidates polledCatalogCandidates) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, catalogReadTimeout)
	defer cancel()
	w := watches[pollPrompts]
	if w == nil {
		w = watches[pollResources]
	}
	keys, err := w.source.projection(ctx, w.id)
	if err != nil {
		return false, err
	}
	w.poller.mu.Lock()
	defer w.poller.mu.Unlock()
	for kind, watch := range watches {
		if watch == nil {
			continue
		}
		revisions := candidates[kind].revisions
		if len(keys) != len(revisions) {
			return false, nil
		}
		for i, key := range keys {
			key.target.catalog = polledCatalog(kind)
			expected := revisions[i]
			lease := watch.leases[key]
			if key != expected.key || lease == nil {
				return false, nil
			}
			state, fresh, _ := lease.viewLocked()
			if !fresh || state.revision != expected.revision {
				return false, nil
			}
		}
	}
	if err := w.lifetime.Err(); err != nil {
		return false, err
	}
	return ctx.Err() == nil, ctx.Err()
}

func (h *incomingHandler) watchPolledCatalogs(ctx context.Context, id incomingIdentity, watch *catalogWatch,
	keepalive func() error, sendTools func() (bool, error), sendPolled polledCatalogSenders,
) {
	previous := [polledCatalogCount]catalogFingerprint{}
	for kind, c := range watch.initial {
		previous[kind] = c.sum
	}
	interval := h.catalogs.interval
	timer := time.NewTimer(interval/2 + rand.N(interval/2))
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		if sendTools != nil {
			if err := h.pollToolCatalog(ctx, id, incomingStatelessVersion, &watch.previous, sendTools); err != nil {
				return
			}
		}
		for kind, send := range sendPolled {
			if send == nil {
				continue
			}
			w := watch.polled[kind]
			candidate, complete, err := w.inspect(ctx)
			if err != nil && !complete {
				return
			}
			if !complete || err == nil && candidate.sum == previous[kind] {
				continue
			}
			confirmed, confirmErr := w.confirm(ctx, candidate)
			if confirmErr != nil || ctx.Err() != nil || confirmed && err != nil {
				return
			}
			if !confirmed {
				continue
			}
			sent, err := send()
			if err != nil {
				return
			}
			if sent {
				previous[kind] = candidate.sum
			}
		}
		if ctx.Err() != nil || keepalive() != nil {
			return
		}
		timer.Reset(interval)
	}
}
