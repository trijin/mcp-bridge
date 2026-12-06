package core

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

const nextDeliverySQL = "SELECT owner,id,value FROM bridge_records WHERE kind='outbox' AND ready_at <= $1 ORDER BY ready_at,owner,id LIMIT 1"

// ClaimDelivery commits removal before external I/O. Each obsolete job is
// discarded in its own transaction, releasing the single writer and connection.
func (s *Core) ClaimDelivery(ctx context.Context) (Delivery, error) {
	for {
		var job Delivery
		err := s.write(ctx, func(tx *sql.Tx) error {
			var owner, id, raw string
			err := tx.QueryRowContext(ctx, nextDeliverySQL, time.Now().UnixMicro()).Scan(&owner, &id, &raw)
			if err != nil {
				return missing(err)
			}
			var d Delivery
			if err = s.decode(owner, "outbox", id, raw, &d); err != nil {
				return err
			}
			if err = remove(ctx, tx, owner, "outbox", id); err != nil {
				return err
			}
			a, err := account(ctx, tx, owner)
			if errors.Is(err, ErrNotFound) || (err == nil && a.Blocked) {
				return nil
			}
			if err != nil {
				return err
			}
			ch, err := read[Channel](ctx, s, tx, owner, "channel", d.ChannelID)
			if errors.Is(err, ErrNotFound) || (err == nil && !ch.Enabled) {
				return nil
			}
			if err != nil {
				return err
			}
			if d.EpisodeID != "" {
				e, err := read[episode](ctx, s, tx, owner, "episode", d.UpstreamID)
				if errors.Is(err, ErrNotFound) || (err == nil && e.ID != d.EpisodeID) {
					return nil
				}
				if err != nil {
					return err
				}
				u, err := read[Upstream](ctx, s, tx, owner, "upstream", d.UpstreamID)
				if errors.Is(err, ErrNotFound) || (err == nil && !u.Unavailable) {
					return nil
				}
				if err != nil {
					return err
				}
				if !e.Delivered {
					_, err = tx.ExecContext(ctx, "INSERT INTO bridge_down_attempts (owner,episode,delivery) VALUES ($1,$2,$3)", owner, e.ID, id)
					if err != nil {
						return err
					}
				}
			}
			d.Owner, d.ID, d.Channel = owner, id, ch
			job = d
			return nil
		})
		if err != nil {
			return Delivery{}, err
		}
		if job.ID != "" {
			return job, nil
		}
	}
}

func (s *Core) FinishDelivery(ctx context.Context, d Delivery, ok bool) error {
	if ok && d.EpisodeID == "" {
		return nil
	}
	return s.write(ctx, func(tx *sql.Tx) error {
		if !ok {
			if _, err := account(ctx, tx, d.Owner); errors.Is(err, ErrNotFound) {
				return nil
			} else if err != nil {
				return err
			}
			if d.EpisodeID != "" {
				if _, err := tx.ExecContext(ctx, "DELETE FROM bridge_down_attempts WHERE owner=$1 AND episode=$2 AND delivery=$3", d.Owner, d.EpisodeID, d.ID); err != nil {
					return err
				}
			}
			return s.notice(ctx, tx, d.Owner, "delivery_failed", "Не удалось доставить уведомление во внешний канал.", false)
		}
		// The first successful attempt consumes the episode's whole group.
		// Later successes (including duplicates) cannot schedule another recovery.
		res, err := tx.ExecContext(ctx, "DELETE FROM bridge_down_attempts WHERE owner=$1 AND episode=$2 AND EXISTS (SELECT 1 FROM bridge_down_attempts WHERE owner=$1 AND episode=$2 AND delivery=$3)", d.Owner, d.EpisodeID, d.ID)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil || n == 0 {
			return err
		}
		e, err := read[episode](ctx, s, tx, d.Owner, "episode", d.UpstreamID)
		if errors.Is(err, ErrNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		u, err := read[Upstream](ctx, s, tx, d.Owner, "upstream", d.UpstreamID)
		if errors.Is(err, ErrNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		if e.ID == d.EpisodeID {
			e.Delivered = true
			if err = s.store(ctx, tx, d.Owner, "episode", u.ID, "", e); err != nil {
				return err
			}
			if u.Unavailable {
				return nil
			}
		}
		return s.queue(ctx, tx, d.Owner, "recovered", u.Name, "", "", time.Time{})
	})
}
