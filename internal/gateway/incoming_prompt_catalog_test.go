package gateway

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"testing/synctest"
	"time"

	"mcp-bridge/internal/core"
)

func TestIncomingPromptCatalogProjection(t *testing.T) {
	db, owner, _ := incomingTestCore(t)
	a := featureTestUpstream(t, db, owner, "streamable", "http://first.example/mcp")
	b := featureTestUpstream(t, db, owner, "streamable", "http://second.example/mcp")
	g := incomingGrant(t, db, owner, "token", false, core.Policy{Upstreams: map[string]core.Selection{
		a.ID: {ResourcesAndPrompts: true}, b.ID: {All: true},
	}})
	h := NewMCPHandler(CoreBackend{DB: db}, "").(*incomingHandler)
	source := &promptSnapshotSource{h: h}
	limits := defaultPromptPollLimits
	p := newPromptPoller(limits, source.key, func(_ context.Context, _ incomingIdentity, key promptPollKey) (catalogPollSnapshot, <-chan struct{}, error) {
		if key.target.upstream != a.ID {
			t.Error("upstream outside prompt scope entered the poller")
		}
		return catalogPollSnapshot{prompts: featureListSnapshot{sum: catalogFingerprint{1}, items: 1, bytes: 42}}, nil, nil
	})
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	defer func() { _ = p.shutdown(ctx) }()
	w := promptCatalogWatch{lifetime: ctx, id: incomingIdentity{account: owner, grant: g.ID, bearer: g.Secret, path: "/mcp"},
		source: source, poller: p}
	defer w.close()
	first, ready, err := w.candidate(ctx)
	if err != nil || len(w.leases) != 1 {
		t.Fatal("grant scope was not used for admission", err)
	}
	initialKey, err := source.key(ctx, w.id, a.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !ready {
		_, fresh, changed := w.leases[initialKey].view()
		if !fresh {
			select {
			case <-changed:
			case <-ctx.Done():
				t.Fatal("snapshot did not arrive")
			}
		}
		first, ready, err = w.candidate(ctx)
	}
	if err != nil || !ready {
		t.Fatal("complete contribution did not give a candidate", err)
	}
	if ok, err := w.confirm(ctx, first); !ok || err != nil {
		t.Fatal("unchanged candidate rejected", err)
	}

	// A newer failure invalidates the previously prepared candidate even if
	// its projection and last successful digest are unchanged.
	p.mu.Lock()
	entry := w.leases[initialKey].entry
	entry.state.revision++
	entry.state.failed = true
	p.mu.Unlock()
	if ok, err := w.confirm(ctx, first); ok || err != nil {
		t.Fatal("superseded candidate confirmed", err)
	}
	if _, ready, err := w.candidate(ctx); ready || err != nil {
		t.Fatal("incomplete projection published", err)
	}
	a.Secret = "rotated-fixture"
	if _, err := db.SaveUpstream(ctx, owner, a); err != nil {
		t.Fatal(err)
	}
	if _, ready, err := w.candidate(ctx); ready || err != nil || len(w.leases) != 1 || w.leases[initialKey] != nil {
		t.Fatal("generation change did not replace the lease", err)
	}
	g.Policy = core.Policy{}
	if _, err := db.SaveGrant(ctx, owner, g); err != nil {
		t.Fatal(err)
	}
	if ok, err := w.confirm(ctx, first); ok || err != nil {
		t.Fatal("candidate survived lost prompt visibility", err)
	}
	empty, ready, err := w.candidate(ctx)
	if !ready || err != nil || empty.sum == first.sum || len(w.leases) != 0 {
		t.Fatal("empty projection did not release its leases", err)
	}
	g.Disabled = true
	if _, err := db.SaveGrant(ctx, owner, g); err != nil {
		t.Fatal(err)
	}
	if ok, err := w.confirm(ctx, empty); ok || !errors.Is(err, errIncomingDenied) {
		t.Fatal("revoked credential confirmed an empty projection", err)
	}
}

type promptCatalogQueueFixture map[string]Access

func TestIncomingResourceCatalogProjectionBudgets(t *testing.T) {
	for _, tc := range []struct {
		name                 string
		resources, templates featureListSnapshot
		limited              bool
	}{
		{"separate-method-budgets", featureListSnapshot{items: 6000, bytes: 10 << 20, rawBytes: 10 << 20},
			featureListSnapshot{items: 6000, bytes: 10 << 20, rawBytes: 10 << 20}, false},
		{"aggregate-resource-items", featureListSnapshot{items: 6000}, featureListSnapshot{}, true},
		{"aggregate-template-items", featureListSnapshot{}, featureListSnapshot{items: 6000}, true},
		{"aggregate-resource-raw", featureListSnapshot{rawBytes: maxResponseSize + 1}, featureListSnapshot{}, true},
		{"aggregate-template-raw", featureListSnapshot{}, featureListSnapshot{rawBytes: maxResponseSize + 1}, true},
		{"resource-envelope", featureListSnapshot{items: 1, bytes: maxResponseSize}, featureListSnapshot{}, true},
		{"template-envelope", featureListSnapshot{}, featureListSnapshot{items: 1, bytes: maxResponseSize}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := promptCatalogTestGate()
			if tc.name == "aggregate-resource-items" || tc.name == "aggregate-template-items" {
				access := *f.list.Load()
				access.Upstreams = append(append([]Upstream(nil), access.Upstreams...), Upstream{ID: "second", ResourcesAndPrompts: true})
				f.list.Store(&access)
			}
			h := &incomingHandler{backend: f}
			source := h.newPromptSnapshotSource()
			poller := newPromptPoller(defaultPromptPollLimits, source.key, func(context.Context, incomingIdentity, promptPollKey) (catalogPollSnapshot, <-chan struct{}, error) {
				return catalogPollSnapshot{resources: tc.resources, templates: tc.templates}, nil, nil
			})
			defer func() { _ = poller.shutdown(context.Background()) }()
			id := incomingIdentity{account: "fixture", grant: "fixture-token"}
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			w := &promptCatalogWatch{lifetime: ctx, id: id, source: source, poller: poller, kind: pollResources}
			defer w.close()
			_, err := (polledCatalogWatches{pollResources: w}).admit(ctx, promptCatalogRecheck)
			if (tc.limited && !errors.Is(err, errFeatureListLimit)) || (!tc.limited && err != nil) {
				t.Fatal("unexpected result for per-method projection limit:", err)
			}
		})
	}
}

func TestIncomingPromptCatalogRebindAtQuota(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := promptCatalogTestGate()
		h := &incomingHandler{backend: f}
		source := h.newPromptSnapshotSource()
		limits := defaultPromptPollLimits
		limits.keys, limits.accountKeys = 1, 1
		poller := newPromptPoller(limits, source.key, func(context.Context, incomingIdentity, promptPollKey) (catalogPollSnapshot, <-chan struct{}, error) {
			return testPromptCatalogSnapshot(), nil, nil
		})
		defer func() { _ = poller.shutdown(context.Background()) }()
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
		defer cancel()
		id := incomingIdentity{account: "fixture", grant: "fixture-token"}
		first := &promptCatalogWatch{lifetime: ctx, id: id, source: source, poller: poller}
		second := &promptCatalogWatch{lifetime: ctx, id: id, source: source, poller: poller}
		before, err := (polledCatalogWatches{first}).admit(ctx, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := (polledCatalogWatches{second}).admit(ctx, time.Second); err != nil {
			t.Fatal(err)
		}
		updated := *f.list.Load()
		updated.Upstreams = append([]Upstream(nil), updated.Upstreams...)
		updated.Upstreams[0].Headers = map[string]string{"Authorization": "Bearer renewed-fixture"}
		f.list.Store(&updated)
		if _, complete, err := first.inspect(ctx); complete || err != nil || len(first.leases) != 0 {
			t.Fatal("first watcher should wait for its peer to release the old generation", err)
		}
		if _, complete, err := second.inspect(ctx); complete || err != nil || len(second.leases) != 1 {
			t.Fatal("last watcher did not rebind after freeing the old key", err)
		}
		after, err := (polledCatalogWatches{first}).admit(ctx, time.Second)
		if err != nil || len(first.leases) != 1 || after[pollPrompts].revisions[0].key == before[pollPrompts].revisions[0].key {
			t.Fatal("first watcher did not join the new generation", err)
		}
		if ok, err := second.confirm(ctx, after[pollPrompts]); !ok || err != nil {
			t.Fatal("second watcher did not share the refreshed contribution", err)
		}
	})
}

func (f promptCatalogQueueFixture) Resolve(_ context.Context, _, bearer string) (Access, error) {
	return f[bearer], nil
}

func (promptCatalogQueueFixture) NetworkPolicy(context.Context) (NetworkPolicy, error) {
	return NetworkPolicy{}, nil
}

func TestIncomingPromptCatalogColdQueueDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		limits := defaultPromptPollLimits
		const last = "owner-15"
		fixture := make(promptCatalogQueueFixture)
		for i := range limits.keys / limits.accountKeys {
			owner := fmt.Sprintf("owner-%02d", i)
			a := Access{AccountID: owner, GrantID: owner}
			for j := range limits.accountKeys {
				a.Upstreams = append(a.Upstreams, Upstream{ID: fmt.Sprintf("up-%d", j), ResourcesAndPrompts: true})
			}
			fixture[owner] = a
		}
		handler := &incomingHandler{backend: fixture}
		source := handler.newPromptSnapshotSource()
		poller := newPromptPoller(limits, source.key, func(ctx context.Context, _ incomingIdentity, _ promptPollKey) (catalogPollSnapshot, <-chan struct{}, error) {
			timer := time.NewTimer(9 * time.Second)
			defer timer.Stop()
			select {
			case <-ctx.Done():
				return catalogPollSnapshot{}, nil, ctx.Err()
			case <-timer.C:
				return testPromptCatalogSnapshot(), nil, nil
			}
		})
		defer func() { _ = poller.shutdown(context.Background()) }()
		for i := range limits.keys/limits.accountKeys - 1 {
			owner := fmt.Sprintf("owner-%02d", i)
			id := incomingIdentity{account: owner, grant: owner, bearer: owner}
			for _, up := range fixture[owner].Upstreams {
				if _, err := poller.watch(t.Context(), id, up.ID); err != nil {
					t.Fatal("could not fill prompt queue", err)
				}
			}
		}
		lifetime, cancelLifetime := context.WithCancel(t.Context())
		defer cancelLifetime()
		w := &promptCatalogWatch{lifetime: lifetime, source: source, poller: poller,
			id: incomingIdentity{account: last, grant: last, bearer: last}}
		defer w.close()
		start := time.Now()
		admission, cancelAdmission := context.WithTimeout(lifetime, promptCatalogAdmission)
		defer cancelAdmission()
		if _, err := (polledCatalogWatches{w}).admit(admission, promptCatalogRecheck); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatal("warm-up under full load did not return a bounded admission error", err)
		}
		if time.Since(start) != promptCatalogAdmission {
			t.Fatal("admission returned outside its own deadline", time.Since(start))
		}
	})
}
