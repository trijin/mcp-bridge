package gateway

import (
	"context"
	"errors"
	"slices"
	"sync"
	"time"
)

var errPromptPollUnavailable = errors.New("наблюдение за списком промптов недоступно")
var errPromptPollRebinding = errors.New("ожидается освобождение предыдущего поколения подключения")

type polledCatalog uint8

const (
	pollPrompts polledCatalog = iota
	pollResources
	polledCatalogCount
)

type promptTarget struct {
	owner, upstream string
	catalog         polledCatalog
}

type promptPollKey struct {
	target     promptTarget
	generation [32]byte
}

type featureListSnapshot struct {
	sum      catalogFingerprint
	items    int
	bytes    int // JSON item bytes without the array, separators or response envelope.
	rawBytes int // Upstream result fields across all pages.
}

type catalogPollSnapshot struct {
	prompts, resources, templates featureListSnapshot
}

type promptPollState struct {
	revision uint64
	at       time.Time
	snapshot catalogPollSnapshot
	failed   bool
	limited  bool
}

type promptPollLimits struct {
	keys, accountKeys, targets, accountTargets, leases, accountLeases, parallel int
	interval, startSpacing, timeout, maxAge                                     time.Duration
}

var defaultPromptPollLimits = promptPollLimits{
	keys: 64, accountKeys: 4, targets: 128, accountTargets: 16, leases: 256, accountLeases: 16, parallel: 4,
	interval: time.Minute, startSpacing: 250 * time.Millisecond, timeout: 10 * time.Second, maxAge: 2 * time.Minute,
}

// A scan may return an already-running OAuth refresh, which keeps the worker's
// slot until the token exchange and its accompanying persistence are done.
type promptPollScan func(context.Context, incomingIdentity, promptPollKey) (catalogPollSnapshot, <-chan struct{}, error)

type promptPoller struct {
	mu         sync.Mutex
	entries    map[promptPollKey]*promptPollEntry
	targets    map[promptTarget]*promptPollTarget
	owners     map[string]*promptPollOwner
	leases     int
	running    int
	revision   uint64
	nextStart  time.Time
	ctx        context.Context
	cancel     context.CancelFunc
	wake       chan struct{}
	drained    chan struct{}
	limits     promptPollLimits
	resolveKey func(context.Context, incomingIdentity, string) (promptPollKey, error)
	scan       promptPollScan
}

type promptPollOwner struct {
	keys, targets, leases int
	running               bool
	lastTurn              uint64
}

type promptPollTarget struct {
	keys    int
	running bool
	next    time.Time
}

type promptPollEntry struct {
	leases  []*promptPollLease
	source  *promptPollLease
	cancel  context.CancelFunc
	changed chan struct{}
	state   promptPollState
	turn    uint64
}

type promptPollLease struct {
	p     *promptPoller
	key   promptPollKey
	entry *promptPollEntry
	id    incomingIdentity
	ctx   context.Context
	stop  func() bool
	done  chan struct{}
	turn  uint64
}

func newPromptPoller(limits promptPollLimits, key func(context.Context, incomingIdentity, string) (promptPollKey, error),
	scan promptPollScan,
) *promptPoller {
	ctx, cancel := context.WithCancel(context.Background())
	p := &promptPoller{
		limits: limits, resolveKey: key, scan: scan,
		entries: make(map[promptPollKey]*promptPollEntry), targets: make(map[promptTarget]*promptPollTarget),
		owners: make(map[string]*promptPollOwner), ctx: ctx, cancel: cancel,
		wake: make(chan struct{}, 1), drained: make(chan struct{}),
	}
	go p.run()
	return p
}

func (p *promptPoller) watch(ctx context.Context, id incomingIdentity, upstream string) (*promptPollLease, error) {
	if p.ctx.Err() != nil {
		return nil, errPromptPollUnavailable
	}
	key, err := p.resolveKey(ctx, id, upstream)
	if err != nil {
		return nil, err
	}
	return p.watchKey(ctx, id, key)
}

// Only a generation resolved for this identity may be passed here.
func (p *promptPoller) watchKey(ctx context.Context, id incomingIdentity, key promptPollKey) (*promptPollLease, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.prune(time.Now())
	return p.watchKeyLocked(ctx, id, key)
}

func (p *promptPoller) watchKeyLocked(ctx context.Context, id incomingIdentity, key promptPollKey) (*promptPollLease, error) {
	if id.account != key.target.owner {
		return nil, errIncomingDenied
	}
	if ctx.Err() != nil || p.ctx.Err() != nil || p.leases >= p.limits.leases {
		return nil, errPromptPollUnavailable
	}
	owner := p.owners[key.target.owner]
	if owner == nil {
		owner = new(promptPollOwner)
	}
	if owner.leases >= p.limits.accountLeases {
		return nil, errPromptPollUnavailable
	}
	entry := p.entries[key]
	if entry == nil {
		target := p.targets[key.target]
		if len(p.entries) >= p.limits.keys || owner.keys >= p.limits.accountKeys {
			if target != nil && target.keys > 0 {
				return nil, errPromptPollRebinding
			}
			return nil, errPromptPollUnavailable
		}
		if target == nil && (len(p.targets) >= p.limits.targets || owner.targets >= p.limits.accountTargets) {
			return nil, errPromptPollUnavailable
		}
		if target == nil {
			target = new(promptPollTarget)
			p.targets[key.target] = target
			p.owners[key.target.owner] = owner
			owner.targets++
		}
		p.revision++
		entry = &promptPollEntry{turn: p.revision, changed: make(chan struct{})}
		p.entries[key] = entry
		owner.keys++
		target.keys++
	}
	lease := &promptPollLease{p: p, key: key, entry: entry, id: id, ctx: ctx, done: make(chan struct{})}
	entry.leases = append(entry.leases, lease)
	lease.stop = context.AfterFunc(ctx, lease.close)
	p.leases++
	owner.leases++
	p.signal()
	return lease, nil
}

// view returns a revision, freshness and a wake-up channel for the next
// publication or closure. The caller must still check its own access before
// using the result. A failed or expired result is never fresh.
func (l *promptPollLease) view() (promptPollState, bool, <-chan struct{}) {
	l.p.mu.Lock()
	defer l.p.mu.Unlock()
	return l.viewLocked()
}

func (l *promptPollLease) viewLocked() (promptPollState, bool, <-chan struct{}) {
	if l.stop == nil {
		return promptPollState{}, false, l.done
	}
	if l.ctx.Err() != nil {
		return promptPollState{}, false, l.ctx.Done()
	}
	state := l.entry.state
	fresh := state.revision != 0 && !state.failed && time.Since(state.at) < l.p.limits.maxAge
	return state, fresh, l.entry.changed
}

func (l *promptPollLease) close() {
	p := l.p
	p.mu.Lock()
	defer p.mu.Unlock()
	l.closeLocked()
}

func (l *promptPollLease) closeLocked() {
	if l.stop == nil {
		return
	}
	p := l.p
	l.stop()
	l.stop = nil
	l.id = incomingIdentity{}
	l.ctx = nil
	entry := l.entry
	l.entry = nil
	close(l.done)
	at := slices.Index(entry.leases, l)
	entry.leases = slices.Delete(entry.leases, at, at+1)
	if entry.source == l {
		entry.cancel()
	}
	owner := p.owners[l.key.target.owner]
	owner.leases--
	p.leases--
	close(entry.changed)
	if len(entry.leases) == 0 {
		delete(p.entries, l.key)
		p.targets[l.key.target].keys--
		owner.keys--
	} else {
		entry.changed = make(chan struct{})
	}
	p.signal()
}

func (p *promptPoller) stop() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.cancel()
	for _, entry := range p.entries {
		for len(entry.leases) > 0 {
			entry.leases[0].closeLocked()
		}
	}
}

func (p *promptPoller) shutdown(ctx context.Context) error {
	p.stop()
	select {
	case <-p.drained:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (p *promptPoller) signal() {
	select {
	case p.wake <- struct{}{}:
	default:
	}
}

func (p *promptPoller) prune(now time.Time) time.Time {
	var next time.Time
	for key, target := range p.targets {
		if target.keys != 0 || target.running {
			continue
		}
		if now.Before(target.next) {
			if next.IsZero() || target.next.Before(next) {
				next = target.next
			}
			continue
		}
		delete(p.targets, key)
		owner := p.owners[key.owner]
		owner.targets--
		if owner.targets == 0 {
			delete(p.owners, key.owner)
		}
	}
	return next
}

func (p *promptPoller) run() {
	timer := time.NewTimer(time.Hour)
	defer timer.Stop()
	for {
		timer.Stop()
		p.mu.Lock()
		if p.ctx.Err() != nil {
			if p.running == 0 {
				clear(p.targets)
				clear(p.owners)
				p.mu.Unlock()
				close(p.drained)
				return
			}
			p.mu.Unlock()
			<-p.wake
			continue
		}
		now := time.Now()
		cleanup := p.prune(now)
		key, entry, next := p.pick(now)
		if entry != nil {
			p.start(now, key, entry)
			p.mu.Unlock()
			continue
		}
		var ready <-chan time.Time
		if !cleanup.IsZero() && (next.IsZero() || cleanup.Before(next)) {
			next = cleanup
		}
		if !next.IsZero() {
			timer.Reset(time.Until(next))
			ready = timer.C
		}
		p.mu.Unlock()
		select {
		case <-p.ctx.Done():
		case <-p.wake:
		case <-ready:
		}
	}
}

// pick alternates accounts by their most recent start, then takes the oldest
// ready key of that account. Cooling and running targets occupy no queue slots.
func (p *promptPoller) pick(now time.Time) (promptPollKey, *promptPollEntry, time.Time) {
	var key promptPollKey
	var best *promptPollEntry
	var next time.Time
	if p.running >= p.limits.parallel {
		return key, best, next
	}
	for candidate, entry := range p.entries {
		owner, target := p.owners[candidate.target.owner], p.targets[candidate.target]
		if owner.running || target.running {
			continue
		}
		ready := target.next
		if p.nextStart.After(ready) {
			ready = p.nextStart
		}
		if now.Before(ready) {
			if next.IsZero() || ready.Before(next) {
				next = ready
			}
			continue
		}
		if best == nil || owner.lastTurn < p.owners[key.target.owner].lastTurn ||
			owner.lastTurn == p.owners[key.target.owner].lastTurn && entry.turn < best.turn {
			key, best = candidate, entry
		}
	}
	return key, best, next
}

func (p *promptPoller) start(now time.Time, key promptPollKey, entry *promptPollEntry) {
	source := entry.leases[0]
	for _, lease := range entry.leases[1:] {
		if lease.turn < source.turn {
			source = lease
		}
	}
	if source.ctx.Err() != nil {
		source.closeLocked()
		return
	}
	owner, target := p.owners[key.target.owner], p.targets[key.target]
	owner.running, target.running = true, true
	target.next = now.Add(p.limits.interval)
	p.nextStart = now.Add(p.limits.startSpacing)
	p.running++
	p.revision++
	owner.lastTurn, entry.turn, source.turn = p.revision, p.revision, p.revision
	ctx, cancel := context.WithTimeout(p.ctx, p.limits.timeout)
	entry.source, entry.cancel = source, cancel
	stop := context.AfterFunc(source.ctx, cancel)
	go p.scanEntry(ctx, cancel, stop, key, entry, source, source.id)
}

func (p *promptPoller) scanEntry(ctx context.Context, cancel context.CancelFunc, stop func() bool, key promptPollKey, entry *promptPollEntry,
	source *promptPollLease, id incomingIdentity,
) {
	snapshot, refreshDone, err := p.scan(ctx, id, key)
	p.mu.Lock()
	if p.entries[key] == entry && source.stop != nil && source.ctx.Err() == nil && p.ctx.Err() == nil {
		p.revision++
		entry.state = promptPollState{
			revision: p.revision, at: time.Now(), snapshot: entry.state.snapshot,
			failed: err != nil || ctx.Err() != nil, limited: errors.Is(err, errFeatureListLimit),
		}
		if !entry.state.failed {
			entry.state.snapshot = snapshot
		}
		close(entry.changed)
		entry.changed = make(chan struct{})
	}
	entry.source, entry.cancel = nil, nil
	p.mu.Unlock()
	stop()
	cancel()
	if refreshDone != nil {
		<-refreshDone
	}
	p.mu.Lock()
	p.running--
	p.owners[key.target.owner].running = false
	p.targets[key.target].running = false
	p.mu.Unlock()
	p.signal()
}
