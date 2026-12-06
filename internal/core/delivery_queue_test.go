package core

import (
	"context"
	"database/sql"
	"strings"
	"testing"
	"time"
)

// Fixtures are synthetic, including channel settings and damaged ciphertexts.
func deliveryChannel(t *testing.T, s *Core, owner, name string) Channel {
	t.Helper()
	c, err := s.SaveChannel(t.Context(), owner, Channel{Name: name, Kind: "ntfy", Enabled: true})
	checkAccountErr(t, err, nil)
	return c
}

func TestDeliveryQueue(t *testing.T) {
	for _, driver := range []string{"sqlite", "postgres"} {
		t.Run(driver, func(t *testing.T) {
			ctx := t.Context()
			s, owner, _ := notificationTestAccounts(t, ctx, driver)
			channel := deliveryChannel(t, s, owner.ID, "first")
			routes := map[string][]string{"tools_added": {channel.ID}}
			checkAccountErr(t, s.SetRoutes(ctx, owner.ID, routes), nil)
			// These rows cannot be decrypted. A full queue scan fails; a scan
			// that decrypts the entire ready subset also fails on the final row.
			checkAccountErr(t, s.write(ctx, func(tx *sql.Tx) error {
				for i := 0; i < 128; i++ {
					_, err := tx.ExecContext(ctx, "INSERT INTO bridge_records(owner,kind,id,value,ready_at) VALUES ($1,'outbox',$2,'!', $3)", owner.ID, random(), time.Now().Add(time.Hour).UnixMicro())
					if err != nil {
						return err
					}
				}
				return nil
			}), nil)
			checkAccountErr(t, s.Notify(ctx, owner.ID, "tools_added", "first"), nil)
			_, err := s.db.ExecContext(ctx, "UPDATE bridge_records SET ready_at=1 WHERE owner=$1 AND kind='outbox' AND value<>'!'", owner.ID)
			checkAccountErr(t, err, nil)
			_, err = s.db.ExecContext(ctx, "INSERT INTO bridge_records(owner,kind,id,value,ready_at) VALUES ($1,'outbox','last','!', 2)", owner.ID)
			checkAccountErr(t, err, nil)
			channel.Config = map[string]string{"topic": "new-topic"}
			channel, err = s.SaveChannel(ctx, owner.ID, channel)
			checkAccountErr(t, err, nil)
			job, err := s.ClaimDelivery(ctx)
			checkAccountErr(t, err, nil)
			if job.Channel.Config["topic"] != "new-topic" || job.Text != "first" {
				t.Fatal("claim did not return the current channel and first job")
			}
			job.Channel.Name = "sensitive-fixture"
			checkAccountErr(t, s.FinishDelivery(ctx, job, false), nil)
			notices, err := s.Notices(ctx, owner.ID)
			checkAccountErr(t, err, nil)
			if len(notices) != 2 || notices[0].Event != "delivery_failed" || strings.Contains(notices[0].Text, "sensitive-fixture") {
				t.Fatal("unexpected failure notice")
			}
			_, err = s.db.ExecContext(ctx, "DELETE FROM bridge_records WHERE kind='outbox' AND value='!'")
			checkAccountErr(t, err, nil)
			assertEmpty := func() {
				t.Helper()
				_, err := s.ClaimDelivery(ctx)
				checkAccountErr(t, err, ErrNotFound)
				var n int
				checkAccountErr(t, s.db.QueryRow("SELECT count(*) FROM bridge_records WHERE kind='outbox'").Scan(&n), nil)
				if n != 0 {
					t.Fatal("queue still contains discarded jobs")
				}
			}
			assertEmpty()
			checkAccountErr(t, s.Notify(ctx, owner.ID, "tools_added", "disabled"), nil)
			channel.Enabled = false
			channel, err = s.SaveChannel(ctx, owner.ID, channel)
			checkAccountErr(t, err, nil)
			assertEmpty()
			channel.Enabled = true
			channel, err = s.SaveChannel(ctx, owner.ID, channel)
			checkAccountErr(t, err, nil)
			checkAccountErr(t, s.Notify(ctx, owner.ID, "tools_added", "blocked"), nil)
			_, err = s.db.Exec("UPDATE bridge_accounts SET blocked=TRUE WHERE id=$1", owner.ID)
			checkAccountErr(t, err, nil)
			assertEmpty()
			_, err = s.db.Exec("UPDATE bridge_accounts SET blocked=FALSE WHERE id=$1", owner.ID)
			checkAccountErr(t, err, nil)
			checkAccountErr(t, s.Notify(ctx, owner.ID, "tools_added", "deleted"), nil)
			checkAccountErr(t, s.DeleteChannel(ctx, owner.ID, channel.ID), nil)
			assertEmpty()
		})
	}
}

func TestDeliveryEpisodes(t *testing.T) {
	for _, driver := range []string{"sqlite", "postgres"} {
		t.Run(driver, func(t *testing.T) {
			ctx := t.Context()
			s, owner, _ := notificationTestAccounts(t, ctx, driver)
			u, err := s.SaveUpstream(ctx, owner.ID, Upstream{Name: "Primary", URL: "https://example.test/mcp"})
			checkAccountErr(t, err, nil)
			a, b, c := deliveryChannel(t, s, owner.ID, "down A"), deliveryChannel(t, s, owner.ID, "down B"), deliveryChannel(t, s, owner.ID, "recovery")
			routes := map[string][]string{"unavailable": {a.ID, b.ID}, "recovered": {c.ID}, "tools_added": {c.ID}}
			checkAccountErr(t, s.SetRoutes(ctx, owner.ID, routes), nil)
			availability := func(up bool) { t.Helper(); checkAccountErr(t, s.AvailabilityFor(ctx, owner.ID, u, up), nil) }
			claim := func(event string) Delivery {
				t.Helper()
				d, err := s.ClaimDelivery(ctx)
				checkAccountErr(t, err, nil)
				if d.Event != event {
					t.Fatalf("claim event %q, want %q", d.Event, event)
				}
				return d
			}
			empty := func() { t.Helper(); _, err := s.ClaimDelivery(ctx); checkAccountErr(t, err, ErrNotFound) }
			availability(false)
			empty()
			availability(true)
			checkAccountErr(t, s.SetThreshold(ctx, owner.ID, 0), nil)
			empty()
			availability(false)
			checkAccountErr(t, s.Notify(ctx, owner.ID, "tools_added", "ordinary"), nil)
			checkAccountErr(t, s.SetThreshold(ctx, owner.ID, time.Hour), nil)
			claim("tools_added")
			empty()
			checkAccountErr(t, s.SetThreshold(ctx, owner.ID, 0), nil)
			first, second := claim("unavailable"), claim("unavailable")
			availability(true)
			availability(false)
			checkAccountErr(t, s.SetThreshold(ctx, owner.ID, time.Hour), nil)
			// An error while routing a late confirmation must roll back the
			// consumption of that episode's attempts.
			_, err = s.db.Exec("UPDATE bridge_records SET value='!' WHERE owner=$1 AND kind='preferences' AND id='routes'", owner.ID)
			checkAccountErr(t, err, nil)
			if err = s.FinishDelivery(ctx, second, true); err == nil {
				t.Fatal("expected rollback")
			}
			checkAccountErr(t, s.SetRoutes(ctx, owner.ID, routes), nil)
			checkAccountErr(t, s.FinishDelivery(ctx, second, true), nil)
			checkAccountErr(t, s.FinishDelivery(ctx, first, true), nil)
			checkAccountErr(t, s.FinishDelivery(ctx, second, true), nil)
			if claim("recovered").ChannelID != c.ID {
				t.Fatal("wrong recovery route")
			}
			empty()
			checkAccountErr(t, s.SetThreshold(ctx, owner.ID, 0), nil)
			third, fourth := claim("unavailable"), claim("unavailable")
			if third.EpisodeID == first.EpisodeID {
				t.Fatal("outage IDs reused")
			}
			checkAccountErr(t, s.FinishDelivery(ctx, third, true), nil)
			availability(true)
			checkAccountErr(t, s.FinishDelivery(ctx, fourth, true), nil)
			claim("recovered")
			empty()
			availability(false)
			checkAccountErr(t, s.FinishDelivery(ctx, claim("unavailable"), true), nil)
			late := claim("unavailable")
			availability(true)
			claim("recovered")
			availability(false)
			checkAccountErr(t, s.FinishDelivery(ctx, late, true), nil)
			aJob, bJob := claim("unavailable"), claim("unavailable")
			empty()
			checkAccountErr(t, s.DeleteUpstream(ctx, owner.ID, u.ID), nil)
			checkAccountErr(t, s.FinishDelivery(ctx, aJob, true), nil)
			_, err = s.db.Exec("DELETE FROM bridge_accounts WHERE id=$1", owner.ID)
			checkAccountErr(t, err, nil)
			checkAccountErr(t, s.FinishDelivery(ctx, bJob, false), nil)
			empty()
		})
	}
}

func TestDeliveryQueueMigration(t *testing.T) {
	for _, driver := range []string{"sqlite", "postgres"} {
		t.Run(driver, func(t *testing.T) {
			ctx := context.Background()
			cfg := storageConfig(t, driver)
			s, err := Open(ctx, cfg)
			checkAccountErr(t, err, nil)
			// Recreate the v1 structure and write payloads with unchanged v1 AAD.
			exec := func(query string, args ...any) {
				t.Helper()
				_, err := s.db.Exec(query, args...)
				checkAccountErr(t, err, nil)
			}
			exec("DROP TABLE bridge_down_attempts")
			exec("DROP INDEX bridge_outbox_ready")
			exec("ALTER TABLE bridge_records DROP COLUMN ready_at")
			exec("ALTER TABLE bridge_records DROP COLUMN outage_started")
			exec("UPDATE bridge_config SET value='1' WHERE id='schema'")
			exec("INSERT INTO bridge_accounts (id,login,password,admin,blocked) VALUES ('owner','login','fixture',FALSE,FALSE)")
			start := time.Now().UTC()
			down := Delivery{ID: "outage", Owner: "owner", EpisodeID: "episode", UpstreamID: "upstream", Event: "unavailable"}
			checkAccountErr(t, s.write(ctx, func(tx *sql.Tx) error {
				if err := s.store(ctx, tx, "owner", "episode", "upstream", "", episode{ID: "episode", Started: start}); err != nil {
					return err
				}
				return s.store(ctx, tx, "owner", "outbox", down.ID, "", down)
			}), nil)
			var ciphertext string
			checkAccountErr(t, s.db.QueryRow("SELECT value FROM bridge_records WHERE kind='outbox' AND id='outage'").Scan(&ciphertext), nil)
			exec("INSERT INTO bridge_records (owner,kind,id,value) VALUES ('owner','outbox','zzz','!')")
			if broken, err := Open(ctx, cfg); err == nil {
				broken.Close()
				t.Fatal("migration accepted damaged job")
			}
			var version string
			checkAccountErr(t, s.db.QueryRow("SELECT value FROM bridge_config WHERE id='schema'").Scan(&version), nil)
			if version != "1" {
				t.Fatal("failed migration changed version")
			}
			exec("DELETE FROM bridge_records WHERE id='zzz'")
			checkAccountErr(t, s.Close(), nil)
			for i := 0; i < 2; i++ {
				s, err = Open(ctx, cfg)
				checkAccountErr(t, err, nil)
				var raw string
				var ready, started int64
				checkAccountErr(t, s.db.QueryRow("SELECT ready_at,outage_started,value FROM bridge_records WHERE owner='owner' AND kind='outbox' AND id='outage'").Scan(&ready, &started, &raw), nil)
				if raw != ciphertext || started != startMicros(start) || ready != started+(5*time.Minute).Microseconds() {
					t.Fatal("migration changed ciphertext or deadline")
				}
				checkAccountErr(t, s.Close(), nil)
			}
		})
	}
}
