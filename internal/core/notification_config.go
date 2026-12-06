package core

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"sort"
	"time"
)

type Channel struct {
	ID, Name, Kind string
	Revision       uint64
	Enabled        bool
	Config         map[string]string
}

type Notice struct {
	ID, Event, Text string
	At              time.Time
}

func routableEvent(event string) bool {
	switch event {
	case "upstream_added", "tools_added", "tools_removed", "tools_changed", "unavailable", "recovered":
		return true
	default:
		return false
	}
}

func (s *Core) Channels(ctx context.Context, owner string) ([]Channel, error) {
	return list[Channel](ctx, s, s.db, owner, "channel")
}

func (s *Core) Channel(ctx context.Context, owner, id string) (Channel, error) {
	return read[Channel](ctx, s, s.db, owner, "channel", id)
}

func (s *Core) SaveChannel(ctx context.Context, owner string, c Channel) (Channel, error) {
	return s.saveChannel(ctx, owner, c, nil)
}

// SaveChannelIfCurrent writes an existing channel only at its observed revision.
func (s *Core) SaveChannelIfCurrent(ctx context.Context, owner string, c Channel, revision uint64) (Channel, error) {
	if c.ID == "" {
		return Channel{}, ErrInvalid
	}
	return s.saveChannel(ctx, owner, c, &revision)
}

func (s *Core) saveChannel(ctx context.Context, owner string, c Channel, expected *uint64) (Channel, error) {
	if c.Name == "" {
		return c, ErrInvalid
	}
	switch c.Kind {
	case "email", "ntfy", "gotify", "telegram":
	default:
		return c, ErrInvalid
	}
	err := s.write(ctx, func(tx *sql.Tx) error {
		if c.ID == "" {
			c.ID = random()
			c.Revision = 1
		} else {
			old, err := read[Channel](ctx, s, tx, owner, "channel", c.ID)
			if err != nil {
				return err
			}
			if expected != nil && old.Revision != *expected {
				return ErrConflict
			}
			c.Revision = old.Revision + 1
			if old.Kind != c.Kind {
				return ErrInvalid
			}
		}
		return s.store(ctx, tx, owner, "channel", c.ID, "", c)
	})
	return c, err
}

func (s *Core) DeleteChannel(ctx context.Context, owner, id string) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		if err := remove(ctx, tx, owner, "channel", id); err != nil {
			return err
		}
		routes, err := s.routes(ctx, tx, owner)
		if err != nil {
			return err
		}
		for event, ids := range routes {
			keep := ids[:0]
			for _, channelID := range ids {
				if channelID != id {
					keep = append(keep, channelID)
				}
			}
			routes[event] = keep
		}
		return s.store(ctx, tx, owner, "preferences", "routes", "", routes)
	})
}

func (s *Core) routes(ctx context.Context, db executor, owner string) (map[string][]string, error) {
	v, err := read[map[string][]string](ctx, s, db, owner, "preferences", "routes")
	if errors.Is(err, ErrNotFound) || (err == nil && v == nil) {
		return map[string][]string{}, nil
	}
	return v, err
}

func (s *Core) Routes(ctx context.Context, owner string) (map[string][]string, error) {
	return s.routes(ctx, s.db, owner)
}

func (s *Core) SetRoutes(ctx context.Context, owner string, v map[string][]string) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		for event, ids := range v {
			if !routableEvent(event) {
				return ErrInvalid
			}
			seen := map[string]bool{}
			for _, id := range ids {
				if seen[id] {
					return ErrInvalid
				}
				seen[id] = true
				if _, err := read[Channel](ctx, s, tx, owner, "channel", id); err != nil {
					return err
				}
			}
		}
		return s.store(ctx, tx, owner, "preferences", "routes", "", v)
	})
}

func (s *Core) threshold(ctx context.Context, db executor, owner string) (time.Duration, error) {
	v, err := read[time.Duration](ctx, s, db, owner, "preferences", "threshold")
	if errors.Is(err, ErrNotFound) {
		return 5 * time.Minute, nil
	}
	return v, err
}

func (s *Core) Threshold(ctx context.Context, owner string) (time.Duration, error) {
	return s.threshold(ctx, s.db, owner)
}

func (s *Core) SetThreshold(ctx context.Context, owner string, v time.Duration) error {
	if v < 0 {
		return ErrInvalid
	}
	return s.write(ctx, func(tx *sql.Tx) error {
		if err := s.store(ctx, tx, owner, "preferences", "threshold", "", v); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, "UPDATE bridge_records SET ready_at=outage_started+$1 WHERE owner=$2 AND kind='outbox' AND outage_started IS NOT NULL", delayMicros(v), owner)
		return err
	})
}

func (s *Core) Notices(ctx context.Context, owner string) ([]Notice, error) {
	v, err := list[Notice](ctx, s, s.db, owner, "notice")
	if err != nil {
		return nil, err
	}
	sort.Slice(v, func(i, j int) bool { return v[i].At.After(v[j].At) })
	return v, nil
}

// Notify records an event with immediate routing. Availability transitions
// use notice and queue in the transaction that tracks the upstream episode.
func (s *Core) Notify(ctx context.Context, owner, event, message string) error {
	if event == "unavailable" || event == "recovered" {
		return ErrInvalid
	}
	return s.write(ctx, func(tx *sql.Tx) error {
		return s.notice(ctx, tx, owner, event, message, true)
	})
}

func (s *Core) notice(ctx context.Context, tx *sql.Tx, owner, event, message string, external bool) error {
	n := Notice{ID: random(), Event: event, Text: message, At: time.Now().UTC()}
	if err := s.store(ctx, tx, owner, "notice", n.ID, "", n); err != nil {
		return err
	}
	if external {
		return s.queue(ctx, tx, owner, event, message, "", "", time.Time{})
	}
	return nil
}

type Delivery struct {
	ID, Owner, Event, Text, ChannelID, UpstreamID, EpisodeID string
	Channel                                                  Channel
}

func (s *Core) queue(ctx context.Context, tx *sql.Tx, owner, event, message, upstreamID, episodeID string, started time.Time) error {
	if !routableEvent(event) {
		return nil
	}
	routes, err := s.routes(ctx, tx, owner)
	if err != nil {
		return err
	}
	ready := time.Now().UnixMicro()
	var start any
	if !started.IsZero() {
		threshold, err := s.threshold(ctx, tx, owner)
		if err != nil {
			return err
		}
		us := startMicros(started)
		start, ready = us, us+delayMicros(threshold)
	}
	for _, id := range routes[event] {
		ch, err := read[Channel](ctx, s, tx, owner, "channel", id)
		if errors.Is(err, ErrNotFound) {
			continue
		}
		if err != nil {
			return err
		}
		if !ch.Enabled {
			continue
		}
		d := Delivery{ID: random(), Owner: owner, Event: event, Text: message, ChannelID: id, UpstreamID: upstreamID, EpisodeID: episodeID}
		if err := s.store(ctx, tx, owner, "outbox", d.ID, "", d); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "UPDATE bridge_records SET ready_at=$1,outage_started=$2 WHERE owner=$3 AND kind='outbox' AND id=$4", ready, start, owner, d.ID); err != nil {
			return err
		}
	}
	return nil
}

// SetRouteCell updates a single event and channel pair without replacing the matrix.
func (s *Core) SetRouteCell(ctx context.Context, owner, event, channel string, expected, enabled bool) error {
	if !routableEvent(event) {
		return ErrInvalid
	}
	return s.write(ctx, func(tx *sql.Tx) error {
		if _, err := read[Channel](ctx, s, tx, owner, "channel", channel); err != nil {
			return err
		}
		routes, err := s.routes(ctx, tx, owner)
		if err != nil {
			return err
		}
		ids := routes[event]
		if slices.Contains(ids, channel) != expected {
			return ErrConflict
		}
		if enabled && !expected {
			routes[event] = append(ids, channel)
		} else if !enabled && expected {
			routes[event] = slices.DeleteFunc(ids, func(id string) bool { return id == channel })
		}
		return s.store(ctx, tx, owner, "preferences", "routes", "", routes)
	})
}
