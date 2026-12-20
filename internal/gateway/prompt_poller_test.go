package gateway

import (
	"context"
	"errors"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

type promptTestResult struct {
	snapshot catalogPollSnapshot
	refresh  <-chan struct{}
	err      error
}

type promptTestAttempt struct {
	key    promptPollKey
	id     incomingIdentity
	ctx    context.Context
	result chan promptTestResult
}

func testPromptPoller(limits promptPollLimits) (*promptPoller, <-chan promptTestAttempt, func()) {
	calls := make(chan promptTestAttempt, 16)
	stop := make(chan struct{})
	p := newPromptPoller(limits, func(_ context.Context, id incomingIdentity, upstream string) (promptPollKey, error) {
		var key promptPollKey
		key.target = promptTarget{owner: id.account, upstream: upstream}
		copy(key.generation[:], id.path)
		return key, nil
	}, func(ctx context.Context, id incomingIdentity, key promptPollKey) (catalogPollSnapshot, <-chan struct{}, error) {
		call := promptTestAttempt{ctx: ctx, id: id, key: key, result: make(chan promptTestResult, 1)}
		calls <- call
		select {
		case result := <-call.result: // Some dependencies can deliver after cancellation.
			return result.snapshot, result.refresh, result.err
		case <-stop:
			return catalogPollSnapshot{}, nil, context.Canceled
		}
	})
	return p, calls, func() {
		close(stop)
		_ = p.shutdown(context.Background())
	}
}

func testPromptRefresh() (<-chan struct{}, func()) {
	flight := make(chan struct{})
	return flight, sync.OnceFunc(func() { close(flight) })
}

func watchTestPrompts(t *testing.T, p *promptPoller, owner, up, generation, grant string) *promptPollLease {
	t.Helper()
	lease, err := p.watch(t.Context(), incomingIdentity{account: owner, grant: grant, path: generation}, up)
	if err != nil {
		t.Fatal(err)
	}
	return lease
}

func noPromptTestAttempt(t *testing.T, calls <-chan promptTestAttempt) {
	t.Helper()
	synctest.Wait()
	select {
	case call := <-calls:
		call.result <- promptTestResult{}
		t.Fatal("unexpected prompt sweep", call.key.target)
	default:
	}
}

func TestPromptPollerSharesSnapshotsAndFailures(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		limits := defaultPromptPollLimits
		limits.maxAge = 30 * time.Second
		p, calls, finish := testPromptPoller(limits)
		defer finish()
		first := watchTestPrompts(t, p, "owner", "up", "v1", "grant-a")
		start := <-calls
		second := watchTestPrompts(t, p, "owner", "up", "v1", "grant-b")
		_, fresh, changed := first.view()
		if fresh {
			t.Fatal("unobserved entry appeared fresh")
		}
		noPromptTestAttempt(t, calls)
		start.result <- promptTestResult{snapshot: catalogPollSnapshot{prompts: featureListSnapshot{items: 2, bytes: 42}}}
		<-changed
		a, aFresh, _ := first.view()
		b, bFresh, _ := second.view()
		if !aFresh || !bFresh || a != b || a.snapshot.prompts.items != 2 {
			t.Fatal("the complete snapshot was not shared")
		}
		time.Sleep(limits.maxAge)
		if _, fresh, _ := first.view(); fresh {
			t.Fatal("expired result still fresh")
		}
		retry := <-calls
		if retry.id.grant != "grant-b" {
			retry.result <- promptTestResult{}
			t.Fatal("borrowed grant was not rotated")
		}
		_, _, changed = first.view()
		retry.result <- promptTestResult{err: errFeatureListLimit}
		<-changed
		failed, fresh, changed := first.view()
		if fresh || !failed.failed || !failed.limited || failed.revision <= a.revision || failed.snapshot != a.snapshot {
			t.Fatal("over-limit attempt did not retain an invalidated previous snapshot or indicate the limit")
		}
		recovery := <-calls
		recovery.result <- promptTestResult{snapshot: catalogPollSnapshot{}}
		<-changed
		empty, fresh, _ := first.view()
		if !fresh || empty.failed || empty.revision <= failed.revision {
			t.Fatal("successful empty list did not replace the failed attempt")
		}
	})
}

func TestPromptPollerCooldownAndLateResult(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		limits := defaultPromptPollLimits
		limits.targets = 1
		p, calls, finish := testPromptPoller(limits)
		defer finish()
		first := watchTestPrompts(t, p, "owner", "up", "v1", "grant-a")
		old := <-calls
		first.close()
		if old.ctx.Err() == nil {
			t.Fatal("last lease did not cancel its running scan")
		}
		same := watchTestPrompts(t, p, "owner", "up", "v1", "grant-b")
		newGeneration := watchTestPrompts(t, p, "owner", "up", "v2", "grant-b")
		if _, err := p.watch(t.Context(), incomingIdentity{account: "owner"}, "other"); !errors.Is(err, errPromptPollUnavailable) {
			t.Fatal("reserved cooldown targets exceeded capacity", err)
		}
		old.result <- promptTestResult{snapshot: catalogPollSnapshot{prompts: featureListSnapshot{items: 9}}}
		noPromptTestAttempt(t, calls)
		if _, fresh, _ := same.view(); fresh {
			t.Fatal("late old attempt populated a replacement lease of the same generation")
		}
		same.close()
		time.Sleep(limits.interval - time.Second)
		noPromptTestAttempt(t, calls)
		time.Sleep(time.Second)
		current := <-calls
		_, _, changed := newGeneration.view()
		current.result <- promptTestResult{snapshot: catalogPollSnapshot{prompts: featureListSnapshot{items: 1}}}
		<-changed
		if current.key != newGeneration.key {
			t.Fatal("wrong generation ran after cooldown")
		}
		if state, fresh, _ := newGeneration.view(); !fresh || state.snapshot.prompts.items != 1 {
			t.Fatal("new generation did not get its result")
		}
	})
}

func TestPromptPollerIdleCooldownCleanup(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		limits := defaultPromptPollLimits
		limits.accountTargets = 1
		p, calls, finish := testPromptPoller(limits)
		defer finish()
		lease := watchTestPrompts(t, p, "a", "first", "v1", "first")
		attempt := <-calls
		lease.close()
		attempt.result <- promptTestResult{}
		noPromptTestAttempt(t, calls)
		if _, err := p.watch(t.Context(), incomingIdentity{account: "a"}, "second"); !errors.Is(err, errPromptPollUnavailable) {
			t.Fatal("account exceeded its quota for cooling targets", err)
		}
		peer := watchTestPrompts(t, p, "b", "first", "v1", "first")
		other := <-calls
		peer.close()
		other.result <- promptTestResult{}
		time.Sleep(limits.interval)
		synctest.Wait()
		p.mu.Lock()
		targets, owners := len(p.targets), len(p.owners)
		p.mu.Unlock()
		if targets != 0 || owners != 0 {
			t.Fatalf("idle cooldown retained %d targets and %d owners", targets, owners)
		}
	})
}

func TestPromptPollerGatesRefreshAndAlternatesAccounts(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		limits := defaultPromptPollLimits
		limits.parallel, limits.accountKeys, limits.accountLeases = 1, 2, 2
		p, calls, finish := testPromptPoller(limits)
		defer finish()
		leading := watchTestPrompts(t, p, "a", "lead", "v1", "first")
		active := <-calls
		watchTestPrompts(t, p, "a", "later", "v1", "second")
		if _, err := p.watch(t.Context(), incomingIdentity{account: "a"}, "flood"); !errors.Is(err, errPromptPollUnavailable) {
			t.Fatal("account exceeded its quota", err)
		}
		watchTestPrompts(t, p, "b", "lead", "v1", "third")
		leading.close()
		flight, finishRefresh := testPromptRefresh()
		defer finishRefresh()
		active.result <- promptTestResult{refresh: flight, err: context.Canceled}
		time.Sleep(limits.interval)
		noPromptTestAttempt(t, calls)
		finishRefresh()
		other := <-calls
		other.result <- promptTestResult{}
		if other.key.target.owner != "b" {
			t.Fatal("account with queued work ran again before its peer")
		}
		pending := <-calls
		pending.result <- promptTestResult{}
		if pending.key.target.owner != "a" || pending.key.target.upstream != "later" {
			t.Fatal("queued work did not resume")
		}
	})
}

func TestPromptPollerShutdownWaitsForDetachedRefresh(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p, calls, finish := testPromptPoller(defaultPromptPollLimits)
		defer finish()
		lease := watchTestPrompts(t, p, "owner", "up", "v1", "grant")
		call := <-calls
		flight, finishRefresh := testPromptRefresh()
		defer finishRefresh()
		call.result <- promptTestResult{refresh: flight, err: context.Canceled}
		wait, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		if err := p.shutdown(wait); !errors.Is(err, context.DeadlineExceeded) {
			t.Error("shutdown dropped a running refresh", err)
		}
		if _, fresh, changed := lease.view(); fresh {
			t.Error("closed lease returned a fresh snapshot")
		} else {
			<-changed
		}
		finishRefresh()
		if err := p.shutdown(t.Context()); err != nil {
			t.Fatal(err)
		}
	})
}
