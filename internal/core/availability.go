package core

import (
	"context"
	"database/sql"
	"errors"
	"sync"
	"time"
)

type episode struct {
	ID        string
	Started   time.Time
	Delivered bool
}

type observationState struct {
	started uint64 // protected by Core.observationsMu
	active  int
	mu      sync.Mutex
	applied uint64 // protected by mu
}

// UpstreamObservation orders availability readings by the start of their network work.
type UpstreamObservation struct {
	db     *Core
	target Target
	state  *observationState
	order  uint64
}

// ObserveUpstream begins an observation. The caller must defer Close before doing network work.
func (s *Core) ObserveUpstream(owner, id string) *UpstreamObservation {
	target := Target{Owner: owner, ID: id}
	s.observationsMu.Lock()
	defer s.observationsMu.Unlock()
	if s.observations == nil {
		s.observations = make(map[Target]*observationState)
	}
	state := s.observations[target]
	if state == nil {
		state = &observationState{}
		s.observations[target] = state
	}
	state.started++
	state.active++
	return &UpstreamObservation{db: s, target: target, state: state, order: state.started}
}

// Close ends the observation after its result has been applied or discarded.
func (o *UpstreamObservation) Close() {
	s := o.db
	s.observationsMu.Lock()
	defer s.observationsMu.Unlock()
	o.state.active--
	if o.state.active == 0 {
		delete(s.observations, o.target)
	}
}

func (o *UpstreamObservation) write(ctx context.Context, expected Upstream, fn func(*sql.Tx, Upstream, bool) error) error {
	if o.target.ID != expected.ID {
		return ErrInvalid
	}
	// Only result writes take this lock. They acquire it before Core.write,
	// and observationsMu is never held during a transaction or network I/O.
	o.state.mu.Lock()
	defer o.state.mu.Unlock()
	current := o.order > o.state.applied
	err := o.db.write(ctx, func(tx *sql.Tx) error {
		u, err := read[Upstream](ctx, o.db, tx, o.target.Owner, "upstream", expected.ID)
		if err != nil {
			return err
		}
		if !sameConfig(u, expected) {
			return ErrConflict
		}
		return fn(tx, u, current)
	})
	if err == nil && current {
		o.state.applied = o.order
	}
	return err
}

// AvailabilityFor records a probe result for the upstream configuration used by the probe.
func (s *Core) AvailabilityFor(ctx context.Context, owner string, expected Upstream, available bool) error {
	o := s.ObserveUpstream(owner, expected.ID)
	defer o.Close()
	return o.AvailabilityFor(ctx, expected, available)
}

// AvailabilityFor records the probe result if a newer reading has yet to commit.
func (o *UpstreamObservation) AvailabilityFor(ctx context.Context, expected Upstream, available bool) error {
	s, owner := o.db, o.target.Owner
	return o.write(ctx, expected, func(tx *sql.Tx, u Upstream, current bool) error {
		if !current || u.Unavailable == !available {
			return nil
		}
		if err := s.transitionAvailability(ctx, tx, owner, &u, available); err != nil {
			return err
		}
		return s.store(ctx, tx, owner, "upstream", u.ID, "", u)
	})
}

func (s *Core) transitionAvailability(ctx context.Context, tx *sql.Tx, owner string, u *Upstream, available bool) error {
	u.Unavailable = !available
	if !available {
		e := episode{ID: random(), Started: time.Now().UTC()}
		if err := s.store(ctx, tx, owner, "episode", u.ID, "", e); err != nil {
			return err
		}
		if err := s.notice(ctx, tx, owner, "unavailable", u.Name, false); err != nil {
			return err
		}
		return s.queue(ctx, tx, owner, "unavailable", u.Name, u.ID, e.ID, e.Started)
	}
	e, err := read[episode](ctx, s, tx, owner, "episode", u.ID)
	if err != nil && !errors.Is(err, ErrNotFound) {
		return err
	}
	return s.notice(ctx, tx, owner, "recovered", u.Name, e.Delivered)
}
