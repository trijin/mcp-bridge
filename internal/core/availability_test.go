package core

import (
	"context"
	"database/sql"
	"encoding/json"
	"testing"
)

func TestAvailabilityEpisodes(t *testing.T) {
	for _, driver := range []string{"sqlite", "postgres"} {
		t.Run(driver, func(t *testing.T) {
			ctx := context.Background()
			s, owner, admin := notificationTestAccounts(t, ctx, driver)
			save := func(name string) Upstream {
				t.Helper()
				u, err := s.SaveUpstream(ctx, owner.ID, Upstream{Name: name, URL: "https://example.test/mcp"})
				checkAccountErr(t, err, nil)
				return u
			}
			u, other := save("Primary"), save("Other")
			tools := []json.RawMessage{json.RawMessage(`{"name":"example"}`)}
			checkAccountErr(t, s.CatalogFor(ctx, owner.ID, u, tools), nil)
			channel := func(name string) string {
				t.Helper()
				c, err := s.SaveChannel(ctx, owner.ID, Channel{Name: name, Kind: "ntfy", Enabled: true})
				checkAccountErr(t, err, nil)
				return c.ID
			}
			down, up := channel("Down"), channel("Up")
			routes := map[string][]string{"unavailable": {down}, "recovered": {up}}
			checkAccountErr(t, s.SetRoutes(ctx, owner.ID, routes), nil)
			_, err := s.db.ExecContext(ctx, "UPDATE bridge_records SET value='!' WHERE owner=$1 AND kind='preferences' AND id='routes'", owner.ID)
			checkAccountErr(t, err, nil)
			if err := s.AvailabilityFor(ctx, owner.ID, u, false); err == nil {
				t.Fatal("outage succeeded despite unreadable routes")
			}
			afterFailure, err := s.Upstream(ctx, owner.ID, u.ID)
			checkAccountErr(t, err, nil)
			if afterFailure.Unavailable {
				t.Fatal("failed outage changed the upstream state")
			}
			_, err = read[episode](ctx, s, s.db, owner.ID, "episode", u.ID)
			checkAccountErr(t, err, ErrNotFound)
			checkAccountErr(t, s.SetRoutes(ctx, owner.ID, routes), nil)
			checkAccountErr(t, s.AvailabilityFor(ctx, admin.ID, u, false), ErrNotFound)
			for i := 0; i < 2; i++ {
				checkAccountErr(t, s.AvailabilityFor(ctx, owner.ID, u, false), nil)
			}
			stored, err := s.Upstream(ctx, owner.ID, u.ID)
			checkAccountErr(t, err, nil)
			if !stored.Unavailable || len(stored.Catalog) != 1 || string(stored.Catalog[0]) != string(tools[0]) {
				t.Fatal("outage did not preserve the last catalog")
			}
			first, err := read[episode](ctx, s, s.db, owner.ID, "episode", u.ID)
			checkAccountErr(t, err, nil)
			if first.ID == "" || first.Started.IsZero() || first.Delivered {
				t.Fatal("invalid episode")
			}
			assertNotices := func(count int) {
				t.Helper()
				notices, err := s.Notices(ctx, owner.ID)
				checkAccountErr(t, err, nil)
				got := 0
				for _, n := range notices {
					if n.Event == "unavailable" || n.Event == "recovered" {
						if n.Text != u.Name {
							t.Fatal("unexpected outage notice")
						}
						got++
					}
				}
				if got != count {
					t.Fatalf("availability notices = %d, want %d", got, count)
				}
			}
			assertNotices(1)
			checkAccountErr(t, s.AvailabilityFor(ctx, owner.ID, u, true), nil)
			checkAccountErr(t, s.AvailabilityFor(ctx, owner.ID, u, true), nil)
			assertNotices(2)
			queued, err := list[Delivery](ctx, s, s.db, owner.ID, "outbox")
			checkAccountErr(t, err, nil)
			if len(queued) != 1 || queued[0].Event != "unavailable" || queued[0].ChannelID != down || queued[0].UpstreamID != u.ID || queued[0].EpisodeID != first.ID {
				t.Fatal("short episode queued unexpected deliveries")
			}
			checkAccountErr(t, s.AvailabilityFor(ctx, owner.ID, u, false), nil)
			second, err := read[episode](ctx, s, s.db, owner.ID, "episode", u.ID)
			checkAccountErr(t, err, nil)
			if second.ID == first.ID {
				t.Fatal("a new outage reused the previous episode")
			}
			second.Delivered = true
			checkAccountErr(t, s.write(ctx, func(tx *sql.Tx) error {
				return s.store(ctx, tx, owner.ID, "episode", u.ID, "", second)
			}), nil)
			checkAccountErr(t, s.AvailabilityFor(ctx, owner.ID, u, true), nil)
			assertNotices(4)
			queued, err = list[Delivery](ctx, s, s.db, owner.ID, "outbox")
			checkAccountErr(t, err, nil)
			recovered := 0
			for _, d := range queued {
				if d.Event == "recovered" && d.ChannelID == up {
					recovered++
				}
			}
			if len(queued) != 3 || recovered != 1 {
				t.Fatal("recovery did not follow its separate route")
			}
			current, err := s.Upstream(ctx, owner.ID, other.ID)
			checkAccountErr(t, err, nil)
			if current.Unavailable {
				t.Fatal("another upstream became unavailable")
			}
			_, err = read[episode](ctx, s, s.db, owner.ID, "episode", other.ID)
			checkAccountErr(t, err, ErrNotFound)
			foreign, err := s.Notices(ctx, admin.ID)
			checkAccountErr(t, err, nil)
			if len(foreign) != 0 {
				t.Fatal("another account received notices")
			}
		})
	}
}

func TestAvailabilityConfiguration(t *testing.T) {
	for _, driver := range []string{"sqlite", "postgres"} {
		t.Run(driver, func(t *testing.T) {
			ctx := context.Background()
			s, owner, _ := notificationTestAccounts(t, ctx, driver)
			u, err := s.SaveUpstream(ctx, owner.ID, Upstream{Name: "Primary", URL: "https://example.test/mcp", Auth: "oauth", Secret: "old"})
			checkAccountErr(t, err, nil)
			checkAccountErr(t, s.CompareAndSetUpstreamSecretFor(ctx, owner.ID, u, "refreshed"), nil)
			checkAccountErr(t, s.AvailabilityFor(ctx, owner.ID, u, false), nil)
			beforeReauth, err := s.Upstream(ctx, owner.ID, u.ID)
			checkAccountErr(t, err, nil)
			checkAccountErr(t, s.ReauthorizeUpstream(ctx, owner.ID, beforeReauth, "reauthorized"), nil)
			checkAccountErr(t, s.AvailabilityFor(ctx, owner.ID, beforeReauth, true), ErrConflict)
			u, err = s.Upstream(ctx, owner.ID, u.ID)
			checkAccountErr(t, err, nil)
			if !u.Unavailable {
				t.Fatal("reauthorization silently closed the outage")
			}
			for _, change := range []func(*Upstream){
				func(v *Upstream) { v.Secret = "replacement" },
				func(v *Upstream) { v.URL = "https://example.test/new-mcp" },
				func(v *Upstream) { v.Transport = "sse" },
				func(v *Upstream) { v.Auth, v.Secret = "bearer", "replacement-bearer" },
			} {
				old, err := s.Upstream(ctx, owner.ID, u.ID)
				checkAccountErr(t, err, nil)
				next := old
				change(&next)
				next.Unavailable = false
				current, err := s.SaveUpstream(ctx, owner.ID, next)
				checkAccountErr(t, err, nil)
				if !current.Unavailable {
					t.Fatal("editing the configuration silently closed the outage")
				}
				checkAccountErr(t, s.AvailabilityFor(ctx, owner.ID, old, true), ErrConflict)
				u = current
			}
			checkAccountErr(t, s.AvailabilityFor(ctx, owner.ID, u, true), nil)
			checkAccountErr(t, s.AvailabilityFor(ctx, owner.ID, u, true), nil)
			notices, err := s.Notices(ctx, owner.ID)
			checkAccountErr(t, err, nil)
			counts := map[string]int{}
			for _, n := range notices {
				counts[n.Event]++
			}
			if len(notices) != 3 || counts["recovered"] != 1 || counts["unavailable"] != 1 {
				t.Fatal("one outage and one fresh recovery expected")
			}
			checkAccountErr(t, s.DeleteUpstream(ctx, owner.ID, u.ID), nil)
			checkAccountErr(t, s.AvailabilityFor(ctx, owner.ID, u, false), ErrNotFound)
			_, err = read[episode](ctx, s, s.db, owner.ID, "episode", u.ID)
			checkAccountErr(t, err, ErrNotFound)
		})
	}
}

func TestCatalogRecoveryCommitsAvailabilityAndNoticeTogether(t *testing.T) {
	for _, driver := range []string{"sqlite", "postgres"} {
		t.Run(driver, func(t *testing.T) {
			ctx := t.Context()
			cfg := storageConfig(t, driver)
			s, err := Open(ctx, cfg)
			checkAccountErr(t, err, nil)
			t.Cleanup(func() { s.Close() })
			owner, err := s.Register(ctx, "owner", "fixture-password", "")
			checkAccountErr(t, err, nil)
			u, err := s.SaveUpstream(ctx, owner.ID, Upstream{Name: "source", URL: "https://example.test/mcp"})
			checkAccountErr(t, err, nil)
			original := []json.RawMessage{json.RawMessage(`{"name":"original"}`)}
			updated := []json.RawMessage{json.RawMessage(`{"name":"updated"}`)}
			checkAccountErr(t, s.CatalogFor(ctx, owner.ID, u, original), nil)
			channel, err := s.SaveChannel(ctx, owner.ID, Channel{Name: "Recovery", Kind: "ntfy", Enabled: true})
			checkAccountErr(t, err, nil)
			checkAccountErr(t, s.SetRoutes(ctx, owner.ID, map[string][]string{"recovered": {channel.ID}}), nil)
			checkAccountErr(t, s.AvailabilityFor(ctx, owner.ID, u, false), nil)
			e, err := read[episode](ctx, s, s.db, owner.ID, "episode", u.ID)
			checkAccountErr(t, err, nil)
			e.Delivered = true
			restoreEpisode := func() error {
				return s.write(ctx, func(tx *sql.Tx) error { return s.store(ctx, tx, owner.ID, "episode", u.ID, "", e) })
			}
			older := s.ObserveUpstream(owner.ID, u.ID)
			newer := s.ObserveUpstream(owner.ID, u.ID)
			_, err = s.db.ExecContext(ctx, "UPDATE bridge_records SET value='!' WHERE owner=$1 AND kind='episode' AND id=$2", owner.ID, u.ID)
			checkAccountErr(t, err, nil)
			if err := newer.CatalogFor(ctx, u, updated); err == nil {
				t.Fatal("catalog update committed despite missing readable episode data")
			}
			newer.Close()
			state, err := s.Upstream(ctx, owner.ID, u.ID)
			checkAccountErr(t, err, nil)
			if !state.Unavailable || len(state.Catalog) != 1 || string(state.Catalog[0]) != string(original[0]) {
				t.Fatal("failed recovery changed saved availability or catalog")
			}
			checkAccountErr(t, restoreEpisode(), nil)
			canceled := s.ObserveUpstream(owner.ID, u.ID)
			ended, cancel := context.WithCancel(ctx)
			cancel()
			checkAccountErr(t, canceled.AvailabilityFor(ended, u, true), context.Canceled)
			canceled.Close()
			checkAccountErr(t, older.CatalogFor(ctx, u, updated), nil)
			older.Close()
			if len(s.observations) != 0 {
				t.Fatal("inactive observation retained")
			}
			checkAccountErr(t, s.Close(), nil)
			reopened, err := Open(ctx, cfg)
			checkAccountErr(t, err, nil)
			defer reopened.Close()
			state, err = reopened.Upstream(ctx, owner.ID, u.ID)
			checkAccountErr(t, err, nil)
			if state.Unavailable || len(state.Catalog) != 1 || string(state.Catalog[0]) != string(updated[0]) {
				t.Fatal("recovery and catalog were not durable")
			}
			storedRecord := func() string {
				t.Helper()
				var value string
				err := reopened.db.QueryRowContext(ctx, "SELECT value FROM bridge_records WHERE owner=$1 AND kind='upstream' AND id=$2", owner.ID, u.ID).Scan(&value)
				checkAccountErr(t, err, nil)
				return value
			}
			before := storedRecord()
			checkAccountErr(t, reopened.AvailabilityFor(ctx, owner.ID, state, true), nil)
			if storedRecord() != before {
				t.Fatal("healthy probe rewrote the upstream record")
			}
			checkAccountErr(t, reopened.CatalogFor(ctx, owner.ID, state, updated), nil)
			notices, err := reopened.Notices(ctx, owner.ID)
			checkAccountErr(t, err, nil)
			counts := map[string]int{}
			for _, n := range notices {
				counts[n.Event]++
			}
			if counts["recovered"] != 1 || counts["tools_added"] != 2 || counts["tools_removed"] != 1 {
				t.Fatalf("unexpected committed notices: %v", counts)
			}
			deliveries, err := list[Delivery](ctx, reopened, reopened.db, owner.ID, "outbox")
			checkAccountErr(t, err, nil)
			if len(deliveries) != 1 || deliveries[0].Event != "recovered" || deliveries[0].ChannelID != channel.ID {
				t.Fatalf("unexpected recovery routing: %v", deliveries)
			}
		})
	}
}
