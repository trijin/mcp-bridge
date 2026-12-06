package core

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// Round up at the storage boundary so a sub-microsecond remainder never starts
// a delivery early. Microseconds also accommodate the entire duration range.
func delayMicros(d time.Duration) int64 {
	us := d.Microseconds()
	if d%time.Microsecond != 0 {
		us++
	}
	return us
}

func startMicros(t time.Time) int64 {
	us := t.UnixMicro()
	if t.Nanosecond()%1000 != 0 {
		us++
	}
	return us
}

func (s *Core) migrateDeliveryQueue(ctx context.Context, tx *sql.Tx) error {
	for _, q := range []string{
		"ALTER TABLE bridge_records ADD COLUMN ready_at BIGINT",
		"ALTER TABLE bridge_records ADD COLUMN outage_started BIGINT",
		"CREATE INDEX bridge_outbox_ready ON bridge_records (kind,ready_at,owner,id) WHERE kind='outbox'",
		"CREATE TABLE bridge_down_attempts (owner TEXT NOT NULL REFERENCES bridge_accounts(id) ON DELETE CASCADE, episode TEXT NOT NULL, delivery TEXT NOT NULL, PRIMARY KEY(owner,episode,delivery))",
	} {
		if _, err := tx.ExecContext(ctx, q); err != nil {
			return err
		}
	}
	for {
		var owner, id, raw string
		err := tx.QueryRowContext(ctx, "SELECT owner,id,value FROM bridge_records WHERE kind='outbox' AND ready_at IS NULL ORDER BY owner,id LIMIT 1").Scan(&owner, &id, &raw)
		if errors.Is(err, sql.ErrNoRows) {
			break
		}
		if err != nil {
			return err
		}
		var d Delivery
		if err := s.decode(owner, "outbox", id, raw, &d); err != nil {
			return err
		}
		// Obsolete episodes become immediately eligible for disposal at claim.
		var start any
		var ready int64
		if d.EpisodeID != "" {
			e, err := read[episode](ctx, s, tx, owner, "episode", d.UpstreamID)
			if err != nil && !errors.Is(err, ErrNotFound) {
				return err
			}
			if e.ID == d.EpisodeID {
				threshold, err := s.threshold(ctx, tx, owner)
				if err != nil {
					return err
				}
				us := startMicros(e.Started)
				start, ready = us, us+delayMicros(threshold)
			}
		}
		if _, err = tx.ExecContext(ctx, "UPDATE bridge_records SET ready_at=$1,outage_started=$2 WHERE owner=$3 AND kind='outbox' AND id=$4", ready, start, owner, id); err != nil {
			return err
		}
	}
	_, err := tx.ExecContext(ctx, "UPDATE bridge_config SET value='2' WHERE id='schema'")
	return err
}
