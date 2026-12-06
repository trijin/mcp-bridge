package core

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
	"maps"
	"slices"
	"testing"
	"time"
)

func notificationTestAccounts(t *testing.T, ctx context.Context, driver string) (*Core, Account, Account) {
	t.Helper()
	s, err := Open(ctx, storageConfig(t, driver))
	checkAccountErr(t, err, nil)
	t.Cleanup(func() { s.Close() })
	admin, err := s.Register(ctx, "admin", "test-password", "")
	checkAccountErr(t, err, nil)
	checkAccountErr(t, s.SetSettings(ctx, admin.ID, Settings{Registration: "open", PrivateMode: "deny"}), nil)
	owner, err := s.Register(ctx, "owner", "test-password", "")
	checkAccountErr(t, err, nil)
	return s, owner, admin
}

func TestNotificationConfiguration(t *testing.T) {
	for _, driver := range []string{"sqlite", "postgres"} {
		t.Run(driver, func(t *testing.T) {
			ctx := context.Background()
			s, owner, admin := notificationTestAccounts(t, ctx, driver)
			save := func(who string, c Channel) Channel {
				t.Helper()
				c, err := s.SaveChannel(ctx, who, c)
				checkAccountErr(t, err, nil)
				if c.ID == "" {
					t.Fatal("channel ID is empty")
				}
				return c
			}

			const fixtureSecret = "telegram-example-secret"
			telegram := save(owner.ID, Channel{Name: "Work", Kind: "telegram", Enabled: true, Config: map[string]string{
				"base_url": "https://telegram.example.test", "token": fixtureSecret,
			}})
			otherTelegram := save(owner.ID, Channel{Name: "Personal", Kind: "telegram"})
			email := save(owner.ID, Channel{Name: "Email", Kind: "email"})
			ntfy := save(owner.ID, Channel{Name: "ntfy", Kind: "ntfy"})
			gotify := save(owner.ID, Channel{Name: "Gotify", Kind: "gotify"})
			foreign := save(admin.ID, Channel{Name: "Other account", Kind: "telegram", Enabled: true})

			var raw string
			err := s.db.QueryRowContext(ctx, "SELECT value FROM bridge_records WHERE owner=$1 AND kind='channel' AND id=$2", owner.ID, telegram.ID).Scan(&raw)
			checkAccountErr(t, err, nil)
			blob, err := base64.RawStdEncoding.DecodeString(raw)
			checkAccountErr(t, err, nil)
			if bytes.Contains(blob, []byte(fixtureSecret)) {
				t.Fatal("stored channel contains a plaintext secret")
			}
			var decoded Channel
			checkAccountErr(t, s.decode(owner.ID, "channel", telegram.ID, raw, &decoded), nil)
			if !maps.Equal(decoded.Config, telegram.Config) {
				t.Fatal("stored channel did not preserve its config")
			}

			telegram.Name = "Renamed"
			telegram.Enabled = false
			save(owner.ID, telegram)
			changedKind := telegram
			changedKind.Kind = "email"
			_, err = s.SaveChannel(ctx, owner.ID, changedKind)
			checkAccountErr(t, err, ErrInvalid)
			_, err = s.SaveChannel(ctx, admin.ID, telegram)
			checkAccountErr(t, err, ErrNotFound)
			checkAccountErr(t, s.DeleteChannel(ctx, admin.ID, telegram.ID), ErrNotFound)
			for _, invalid := range []Channel{{Kind: "telegram"}, {Name: "Invalid", Kind: "unknown"}} {
				_, err := s.SaveChannel(ctx, owner.ID, invalid)
				checkAccountErr(t, err, ErrInvalid)
			}

			channels, err := s.Channels(ctx, owner.ID)
			checkAccountErr(t, err, nil)
			wantChannels := map[string]Channel{telegram.ID: telegram, otherTelegram.ID: otherTelegram, email.ID: email, ntfy.ID: ntfy, gotify.ID: gotify}
			for _, got := range channels {
				want, ok := wantChannels[got.ID]
				if !ok || got.Kind != want.Kind || got.Name != want.Name || got.Enabled != want.Enabled || !maps.Equal(got.Config, want.Config) {
					t.Fatal("owner channel list did not match its configuration")
				}
				delete(wantChannels, got.ID)
			}
			if len(wantChannels) != 0 {
				t.Fatal("owner channel list omitted configured channels")
			}
			channels, err = s.Channels(ctx, admin.ID)
			checkAccountErr(t, err, nil)
			if len(channels) != 1 || channels[0].ID != foreign.ID {
				t.Fatal("administrator channel list included foreign channels")
			}

			assertRoutes := func(who string, want map[string][]string) {
				t.Helper()
				got, err := s.Routes(ctx, who)
				checkAccountErr(t, err, nil)
				if got == nil || !maps.EqualFunc(got, want, slices.Equal[[]string]) {
					t.Fatal("unexpected routes")
				}
			}
			assertRoutes(owner.ID, nil)
			routes := map[string][]string{"unavailable": {telegram.ID, email.ID}, "recovered": {otherTelegram.ID}}
			adminRoutes := map[string][]string{"unavailable": {foreign.ID}}
			checkAccountErr(t, s.SetRoutes(ctx, owner.ID, routes), nil)
			checkAccountErr(t, s.SetRoutes(ctx, admin.ID, adminRoutes), nil)
			checkAccountErr(t, s.SetRoutes(ctx, admin.ID, routes), ErrNotFound)
			checkAccountErr(t, s.SetRoutes(ctx, owner.ID, map[string][]string{"unavailable": {foreign.ID}}), ErrNotFound)
			checkAccountErr(t, s.SetRoutes(ctx, owner.ID, map[string][]string{"unavailable": {email.ID, email.ID}}), ErrInvalid)
			for _, event := range []string{"unknown", "delivery_failed"} {
				checkAccountErr(t, s.SetRoutes(ctx, owner.ID, map[string][]string{event: {email.ID}}), ErrInvalid)
			}
			assertRoutes(owner.ID, routes)
			checkAccountErr(t, s.DeleteChannel(ctx, owner.ID, telegram.ID), nil)
			assertRoutes(owner.ID, map[string][]string{"unavailable": {email.ID}, "recovered": {otherTelegram.ID}})
			assertRoutes(admin.ID, adminRoutes)
			checkAccountErr(t, s.DeleteChannel(ctx, owner.ID, telegram.ID), ErrNotFound)
			checkAccountErr(t, s.SetRoutes(ctx, owner.ID, nil), nil)
			assertRoutes(owner.ID, nil)

			assertThreshold := func(who string, want time.Duration) {
				t.Helper()
				got, err := s.Threshold(ctx, who)
				checkAccountErr(t, err, nil)
				if got != want {
					t.Fatalf("threshold = %s, want %s", got, want)
				}
			}
			assertThreshold(owner.ID, 5*time.Minute)
			checkAccountErr(t, s.SetThreshold(ctx, owner.ID, 30*time.Second), nil)
			checkAccountErr(t, s.SetThreshold(ctx, owner.ID, -time.Second), ErrInvalid)
			assertThreshold(owner.ID, 30*time.Second)
			assertThreshold(admin.ID, 5*time.Minute)
			checkAccountErr(t, s.SetThreshold(ctx, owner.ID, 0), nil)
			assertThreshold(owner.ID, 0)
		})
	}
}

func TestNotificationEnqueue(t *testing.T) {
	for _, driver := range []string{"sqlite", "postgres"} {
		t.Run(driver, func(t *testing.T) {
			ctx := context.Background()
			s, owner, admin := notificationTestAccounts(t, ctx, driver)
			enabled, err := s.SaveChannel(ctx, owner.ID, Channel{Name: "Enabled", Kind: "ntfy", Enabled: true})
			checkAccountErr(t, err, nil)
			second, err := s.SaveChannel(ctx, owner.ID, Channel{Name: "Second", Kind: "ntfy", Enabled: true})
			checkAccountErr(t, err, nil)
			disabled, err := s.SaveChannel(ctx, owner.ID, Channel{Name: "Disabled", Kind: "ntfy"})
			checkAccountErr(t, err, nil)
			recovery, err := s.SaveChannel(ctx, owner.ID, Channel{Name: "Recovery", Kind: "email", Enabled: true})
			checkAccountErr(t, err, nil)
			foreign, err := s.SaveChannel(ctx, admin.ID, Channel{Name: "Other account", Kind: "ntfy", Enabled: true})
			checkAccountErr(t, err, nil)
			checkAccountErr(t, s.SetRoutes(ctx, admin.ID, map[string][]string{"tools_added": {foreign.ID}}), nil)
			routes := map[string][]string{
				"tools_added": {enabled.ID, disabled.ID, second.ID},
				"unavailable": {enabled.ID},
				"recovered":   {recovery.ID},
			}
			checkAccountErr(t, s.SetRoutes(ctx, owner.ID, routes), nil)
			// Simulate an old record that bypassed SetRoutes validation.
			routes["delivery_failed"] = []string{enabled.ID}
			checkAccountErr(t, s.write(ctx, func(tx *sql.Tx) error {
				return s.store(ctx, tx, owner.ID, "preferences", "routes", "", routes)
			}), nil)

			wantNotices := map[string]string{
				"tools_added":     "New tool",
				"tools_removed":   "Unrouted removal",
				"delivery_failed": "Delivery error",
				"unavailable":     "Outage",
				"recovered":       "Recovery",
			}
			for _, event := range []string{"tools_added", "tools_removed", "delivery_failed"} {
				checkAccountErr(t, s.Notify(ctx, owner.ID, event, wantNotices[event]), nil)
			}
			checkAccountErr(t, s.Notify(ctx, owner.ID, "unavailable", "Missing episode"), ErrInvalid)
			checkAccountErr(t, s.Notify(ctx, owner.ID, "recovered", "Missing episode"), ErrInvalid)
			const upstreamID, episodeID = "test-upstream", "test-episode"
			checkAccountErr(t, s.write(ctx, func(tx *sql.Tx) error {
				if err := s.notice(ctx, tx, owner.ID, "unavailable", wantNotices["unavailable"], false); err != nil {
					return err
				}
				return s.queue(ctx, tx, owner.ID, "unavailable", wantNotices["unavailable"], upstreamID, episodeID, time.Now())
			}), nil)
			checkAccountErr(t, s.write(ctx, func(tx *sql.Tx) error {
				return s.notice(ctx, tx, owner.ID, "recovered", wantNotices["recovered"], true)
			}), nil)
			notices, err := s.Notices(ctx, owner.ID)
			checkAccountErr(t, err, nil)
			actual := make(map[string]string)
			for i, notice := range notices {
				if notice.ID == "" || notice.At.IsZero() || (i > 0 && notice.At.After(notices[i-1].At)) {
					t.Fatal("invalid internal notice metadata or order")
				}
				actual[notice.Event] = notice.Text
			}
			if len(notices) != len(wantNotices) || !maps.Equal(actual, wantNotices) {
				t.Fatal("unexpected internal notices")
			}
			notices, err = s.Notices(ctx, admin.ID)
			checkAccountErr(t, err, nil)
			if len(notices) != 0 {
				t.Fatal("internal notices leaked to a different owner")
			}

			outbox, err := list[Delivery](ctx, s, s.db, owner.ID, "outbox")
			checkAccountErr(t, err, nil)
			type destination struct{ event, channel string }
			wantDestinations := map[destination]bool{
				{"tools_added", enabled.ID}: true,
				{"tools_added", second.ID}:  true,
				{"unavailable", enabled.ID}: true,
				{"recovered", recovery.ID}:  true,
			}
			for _, d := range outbox {
				key := destination{d.Event, d.ChannelID}
				if !wantDestinations[key] || d.Owner != owner.ID || d.ID == "" || d.Text != wantNotices[d.Event] || d.Channel.Config != nil {
					t.Fatal("unexpected queued delivery")
				}
				if d.Event == "unavailable" && (d.UpstreamID != upstreamID || d.EpisodeID != episodeID) {
					t.Fatal("queued outage omitted its upstream episode")
				}
				delete(wantDestinations, key)
			}
			if len(wantDestinations) != 0 {
				t.Fatal("missing queued delivery")
			}
			outbox, err = list[Delivery](ctx, s, s.db, admin.ID, "outbox")
			checkAccountErr(t, err, nil)
			if len(outbox) != 0 {
				t.Fatal("deliveries leaked to a different owner")
			}
		})
	}
}
