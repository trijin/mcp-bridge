package gateway

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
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

func (h *incomingHandler) newPromptCatalogWatch(ctx context.Context, id incomingIdentity) *promptCatalogWatch {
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
	return &promptCatalogWatch{lifetime: ctx, id: id, source: c.source, poller: c.poller}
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

var promptListEnvelopeBytes = sync.OnceValues(func() (int, error) {
	empty, err := incomingFeatureResult(featureFields{"prompts": json.RawMessage("[]")}, incomingStatelessVersion, true)
	if err != nil {
		return 0, err
	}
	raw, err := json.Marshal(empty)
	return len(raw), err
})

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

func (w *promptCatalogWatch) admit(ctx context.Context, interval time.Duration) (promptCatalogCandidate, error) {
	for {
		candidate, complete, err := w.inspect(ctx)
		if err != nil {
			return promptCatalogCandidate{}, err
		}
		if complete {
			confirmed, err := w.confirm(ctx, candidate)
			if err != nil || confirmed {
				return candidate, err
			}
			continue
		}
		timer := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return promptCatalogCandidate{}, ctx.Err()
		case <-w.await:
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
	if err == nil && complete {
		err = w.lifetime.Err()
	}
	return candidate, complete && err == nil, err
}

func (w *promptCatalogWatch) readCandidate(keys []promptPollKey) (promptCatalogCandidate, bool, error) {
	candidate := promptCatalogCandidate{revisions: make([]promptCatalogRevision, 0, len(keys))}
	hash := sha256.New()
	var count, size int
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
		snapshot := state.snapshot.prompts
		if snapshot.items != 0 {
			_, _ = hash.Write(snapshot.sum[:])
			count += snapshot.items
			size += snapshot.bytes
		}
	}
	if w.await != nil {
		return promptCatalogCandidate{}, false, nil
	}
	if count > incomingFeatureLimit {
		return promptCatalogCandidate{}, false, errFeatureListLimit
	}
	if count > 0 {
		envelope, err := promptListEnvelopeBytes()
		if err != nil {
			return promptCatalogCandidate{}, false, err
		}
		if envelope+size+count-1 > maxResponseSize {
			return promptCatalogCandidate{}, false, errFeatureListLimit
		}
	}
	hash.Sum(candidate.sum[:0])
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
	ctx, cancel := context.WithTimeout(ctx, catalogReadTimeout)
	defer cancel()
	keys, err := w.source.projection(ctx, w.id)
	if err != nil {
		return false, err
	}
	if len(keys) != len(candidate.revisions) {
		return false, nil
	}
	w.poller.mu.Lock()
	defer w.poller.mu.Unlock()
	for i, key := range keys {
		expected := candidate.revisions[i]
		lease := w.leases[key]
		if key != expected.key || lease == nil {
			return false, nil
		}
		state, fresh, _ := lease.viewLocked()
		if !fresh || state.revision != expected.revision {
			return false, nil
		}
	}
	if err := w.lifetime.Err(); err != nil {
		return false, err
	}
	return ctx.Err() == nil, ctx.Err()
}

func (h *incomingHandler) watchPromptCatalog(ctx context.Context, watch *catalogWatch, keepalive func() error, sendTools, sendPrompts func() (bool, error)) {
	previous := watch.initial.sum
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
			if err := h.pollToolCatalog(ctx, watch.prompts.id, incomingStatelessVersion, &watch.previous, sendTools); err != nil {
				return
			}
		}
		candidate, complete, err := watch.prompts.inspect(ctx)
		if err != nil {
			return
		}
		if complete && candidate.sum != previous {
			confirmed, err := watch.prompts.confirm(ctx, candidate)
			if err != nil || ctx.Err() != nil {
				return
			}
			if confirmed {
				sent, err := sendPrompts()
				if err != nil {
					return
				}
				if sent {
					previous = candidate.sum
				}
			}
		}
		if ctx.Err() != nil || keepalive() != nil {
			return
		}
		timer.Reset(interval)
	}
}
