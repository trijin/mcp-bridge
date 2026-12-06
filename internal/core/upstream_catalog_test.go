package core

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"reflect"
	"testing"
	"time"
)

func TestUpstreamStorage(t *testing.T) {
	for _, driver := range []string{"sqlite", "postgres"} {
		t.Run(driver, func(t *testing.T) {
			ctx := context.Background()
			s, owner, admin := grantTestAccounts(t, ctx, driver)
			const secret = "fixture-upstream-secret"
			const endpoint = "https://example.test/mcp?q=a%23b"
			input := Upstream{Name: "Upstream", URL: endpoint, Auth: "bearer", Transport: "streamable", Secret: secret}
			for _, invalid := range []string{"file:///mcp", "https:///mcp", "//example.test/mcp", "https://user:pw@example.test/mcp", "https://example.test/mcp#fragment", "https://example.test/mcp#", "https://%/mcp"} {
				bad := input
				bad.URL = invalid
				_, err := s.SaveUpstream(ctx, owner.ID, bad)
				checkAccountErr(t, err, ErrInvalid)
			}
			bad := input
			bad.Transport = "stdio"
			_, err := s.SaveUpstream(ctx, owner.ID, bad)
			checkAccountErr(t, err, ErrInvalid)
			bad = input
			bad.Auth = "unknown"
			_, err = s.SaveUpstream(ctx, owner.ID, bad)
			checkAccountErr(t, err, ErrInvalid)
			bad = input
			bad.ID = "client-supplied-id"
			_, err = s.SaveUpstream(ctx, owner.ID, bad)
			checkAccountErr(t, err, ErrNotFound)

			input.AuthRevision, input.Unavailable = 99, true
			input.Catalog = []json.RawMessage{json.RawMessage(`{"name":"forged"}`)}
			u, err := s.SaveUpstream(ctx, owner.ID, input)
			checkAccountErr(t, err, nil)
			if u.ID == "" || u.AuthRevision != 1 || u.Unavailable || u.Debug || len(u.Catalog) != 0 {
				t.Fatal("unexpected fields on creation")
			}
			own, err := s.Upstreams(ctx, owner.ID)
			checkAccountErr(t, err, nil)
			if len(own) != 1 || own[0].Secret != secret {
				t.Fatal("owner's stored upstream or credentials missing")
			}
			foreign, err := s.Upstreams(ctx, admin.ID)
			checkAccountErr(t, err, nil)
			if len(foreign) != 0 {
				t.Fatal("unrelated administrator received an upstream")
			}
			_, err = s.Upstream(ctx, admin.ID, u.ID)
			checkAccountErr(t, err, ErrNotFound)
			_, err = s.SaveUpstream(ctx, admin.ID, u)
			checkAccountErr(t, err, ErrNotFound)
			checkAccountErr(t, s.DeleteUpstream(ctx, admin.ID, u.ID), ErrNotFound)
			assertUpstreamCiphertext(t, s, owner.ID, "upstream", secret)

			targets, err := s.ListTargets(ctx)
			checkAccountErr(t, err, nil)
			if len(targets) != 1 || targets[0] != (Target{owner.ID, u.ID}) {
				t.Fatal("unexpected instance worker targets")
			}
			_, err = s.db.ExecContext(ctx, "UPDATE bridge_accounts SET blocked=TRUE WHERE id=$1", owner.ID)
			checkAccountErr(t, err, nil)
			targets, err = s.ListTargets(ctx)
			checkAccountErr(t, err, nil)
			if len(targets) != 0 {
				t.Fatal("blocked owner included in worker targets")
			}
			notices, err := s.Notices(ctx, owner.ID)
			checkAccountErr(t, err, nil)
			if len(notices) != 1 || notices[0].Event != "upstream_added" || notices[0].Text != input.Name {
				t.Fatal("unexpected upstream creation notification")
			}
			checkAccountErr(t, s.DeleteUpstream(ctx, owner.ID, u.ID), nil)
			_, err = s.Upstream(ctx, owner.ID, u.ID)
			checkAccountErr(t, err, ErrNotFound)
		})
	}
}

func TestUpstreamCatalogAndPolicies(t *testing.T) {
	for _, driver := range []string{"sqlite", "postgres"} {
		t.Run(driver, func(t *testing.T) {
			ctx := context.Background()
			s, owner, admin := grantTestAccounts(t, ctx, driver)
			u, err := s.SaveUpstream(ctx, owner.ID, Upstream{Name: "Catalog", URL: "http://example.test/mcp", Transport: "sse", Auth: "none"})
			checkAccountErr(t, err, nil)
			channel, err := s.SaveChannel(ctx, owner.ID, Channel{Name: "Tools", Kind: "ntfy", Enabled: true})
			checkAccountErr(t, err, nil)
			checkAccountErr(t, s.SetRoutes(ctx, owner.ID, map[string][]string{
				"upstream_added": {channel.ID},
				"tools_added":    {channel.ID}, "tools_changed": {channel.ID}, "tools_removed": {channel.ID},
			}), nil)
			exact, err := s.SaveGrant(ctx, owner.ID, Grant{Name: "Exact", Kind: "token", Policy: Policy{
				Upstreams: map[string]Selection{u.ID: {Tools: []string{"Read"}}},
			}})
			checkAccountErr(t, err, nil)
			all, err := s.SaveGrant(ctx, owner.ID, Grant{Name: "All", Kind: "token", Policy: Policy{All: true}})
			checkAccountErr(t, err, nil)
			initial := []json.RawMessage{json.RawMessage(`{"name":"Read","description":"before","inputSchema":{"type":"object"}}`)}
			updated := []json.RawMessage{
				json.RawMessage(`{"name":"Read","description":"after","inputSchema":{"type":"string"}}`),
				json.RawMessage(`{"name":"read"}`),
			}
			checkAccountErr(t, s.CatalogFor(ctx, admin.ID, u, initial), ErrNotFound)
			checkAccountErr(t, s.CatalogFor(ctx, owner.ID, u, initial), nil)
			checkAccountErr(t, s.CatalogFor(ctx, owner.ID, u, updated), nil)
			checkAccountErr(t, s.CatalogFor(ctx, owner.ID, u, updated[1:]), nil)
			assertCatalog := func(want []json.RawMessage) {
				t.Helper()
				got, err := s.Upstream(ctx, owner.ID, u.ID)
				checkAccountErr(t, err, nil)
				if !reflect.DeepEqual(got.Catalog, want) {
					t.Fatal("unexpected stored catalog")
				}
			}
			assertCatalog(updated[1:])
			checkAccountErr(t, s.CatalogFor(ctx, owner.ID, u, updated), nil)
			assertCatalog(updated)
			for _, g := range []Grant{exact, all} {
				_, got, err := s.Resolve(ctx, "", g.Secret)
				checkAccountErr(t, err, nil)
				if !reflect.DeepEqual(got.Policy, g.Policy) || !got.Policy.Allows(u.ID, "Read") ||
					got.Policy.Allows(u.ID, "read") != g.Policy.All {
					t.Fatal("catalog refresh changed the grant or widened explicit rights")
				}
			}
			assertEvents := func() {
				t.Helper()
				notices, err := s.Notices(ctx, owner.ID)
				checkAccountErr(t, err, nil)
				events := map[string]int{}
				for _, n := range notices {
					events[n.Event+" "+n.Text]++
				}
				if !reflect.DeepEqual(events, map[string]int{
					"upstream_added Catalog": 1, "tools_added Catalog / Read": 2,
					"tools_added Catalog / read": 1, "tools_changed Catalog / Read": 1, "tools_removed Catalog / Read": 1,
				}) {
					t.Fatal("catalog notifications do not match additions, changes, and removals")
				}
				deliveries, err := list[Delivery](ctx, s, s.db, owner.ID, "outbox")
				checkAccountErr(t, err, nil)
				if len(deliveries) != 5 {
					t.Fatal("unexpected number of external notifications")
				}
				for _, d := range deliveries {
					if d.Owner != owner.ID || d.ChannelID != channel.ID {
						t.Fatal("notification sent outside the owner's configured channel")
					}
				}
			}
			for _, bad := range []json.RawMessage{
				json.RawMessage(`{"name":`), json.RawMessage(`{"name":""}`), json.RawMessage(`{"name":1}`),
				json.RawMessage(`{"Name":"wrong key"}`), json.RawMessage(`{"name":"read"}`),
			} {
				checkAccountErr(t, s.CatalogFor(ctx, owner.ID, u, []json.RawMessage{updated[1], bad}), ErrInvalid)
				assertCatalog(updated)
			}
			assertEvents()

			// A routing failure after earlier catalog work must roll back the entire operation.
			_, err = s.db.ExecContext(ctx, "UPDATE bridge_records SET value='!' WHERE owner=$1 AND kind='channel' AND id=$2", owner.ID, channel.ID)
			checkAccountErr(t, err, nil)
			failed := []json.RawMessage{json.RawMessage(`{"name":"uncommitted"}`)}
			if err := s.CatalogFor(ctx, owner.ID, u, failed); err == nil {
				t.Fatal("catalog update succeeded with an unreadable routed channel")
			}
			assertCatalog(updated)
			assertEvents()
			if _, err := s.SaveUpstream(ctx, owner.ID, Upstream{Name: "Uncommitted", URL: u.URL}); err == nil {
				t.Fatal("upstream creation succeeded with an unreadable routed channel")
			}
			items, err := s.Upstreams(ctx, owner.ID)
			checkAccountErr(t, err, nil)
			if len(items) != 1 || items[0].ID != u.ID {
				t.Fatal("failed notification left an upstream record")
			}
			assertEvents()
		})
	}
}

func TestUpstreamAuthorizationRevision(t *testing.T) {
	for _, driver := range []string{"sqlite", "postgres"} {
		t.Run(driver, func(t *testing.T) {
			ctx := context.Background()
			s, owner, _ := grantTestAccounts(t, ctx, driver)
			save := func(u Upstream) Upstream {
				t.Helper()
				u, err := s.SaveUpstream(ctx, owner.ID, u)
				checkAccountErr(t, err, nil)
				return u
			}
			current := func(id string) Upstream {
				t.Helper()
				u, err := s.Upstream(ctx, owner.ID, id)
				checkAccountErr(t, err, nil)
				return u
			}
			u := save(Upstream{Name: "OAuth", URL: "https://example.test/mcp", Auth: "oauth", Transport: "auto", Secret: "fixture-initial"})
			tools := []json.RawMessage{json.RawMessage(`{"name":"first"}`)}
			checkAccountErr(t, s.CatalogFor(ctx, owner.ID, u, tools), nil)
			edited := u
			edited.Name, edited.Debug, edited.Secret = "Renamed", true, ""
			edited = save(edited)
			if edited.AuthRevision != u.AuthRevision || edited.Secret != u.Secret || !reflect.DeepEqual(edited.Catalog, tools) {
				t.Fatal("display-only edit changed credentials, revision, or catalog")
			}
			checkAccountErr(t, s.CompareAndSetUpstreamSecretFor(ctx, owner.ID, u, "fixture-refreshed"), nil)
			refreshed := current(u.ID)
			if refreshed.AuthRevision != u.AuthRevision || refreshed.Secret != "fixture-refreshed" || !reflect.DeepEqual(refreshed.Catalog, tools) {
				t.Fatal("normal refresh invalidated the catalog")
			}
			checkAccountErr(t, s.CompareAndSetUpstreamSecretFor(ctx, owner.ID, u, "fixture-lost-update"), ErrConflict)
			for _, change := range []func(*Upstream){
				func(u *Upstream) { u.URL += "/other" },
				func(u *Upstream) { u.Transport = "sse" },
				func(u *Upstream) { u.Auth = "bearer" },
				func(u *Upstream) { u.AuthRevision++ },
			} {
				stale := refreshed
				change(&stale)
				checkAccountErr(t, s.CatalogFor(ctx, owner.ID, stale, tools), ErrConflict)
				checkAccountErr(t, s.CompareAndSetUpstreamSecretFor(ctx, owner.ID, stale, "fixture-stale-config"), ErrConflict)
			}
			checkAccountErr(t, s.CatalogFor(ctx, owner.ID, u, []json.RawMessage{json.RawMessage(`{"name":"after-refresh"}`)}), nil)
			checkAccountErr(t, s.ReauthorizeUpstream(ctx, owner.ID, u, "fixture-refreshed"), nil)
			assertChange := func(old, updated Upstream) {
				t.Helper()
				if updated.AuthRevision != old.AuthRevision+1 || len(updated.Catalog) != 0 {
					t.Fatal("configuration change did not advance revision and clear catalog")
				}
				checkAccountErr(t, s.CatalogFor(ctx, owner.ID, old, tools), ErrConflict)
				checkAccountErr(t, s.CatalogFor(ctx, owner.ID, updated, tools), nil)
			}
			reauthorized := current(u.ID)
			assertChange(u, reauthorized)
			checkAccountErr(t, s.CompareAndSetUpstreamSecretFor(ctx, owner.ID, refreshed, "fixture-stale-refresh"), ErrConflict)
			checkAccountErr(t, s.ReauthorizeUpstream(ctx, owner.ID, u, "fixture-old-reconnect"), ErrConflict)

			u = reauthorized
			for _, change := range []func(*Upstream){
				func(u *Upstream) { u.Transport, u.Secret = "sse", "" },
				func(u *Upstream) { u.URL, u.Secret = "https://example.test/new", "" },
				func(u *Upstream) { u.Auth, u.Secret = "bearer", "fixture-bearer" },
				func(u *Upstream) { u.Secret = "fixture-new-bearer" },
			} {
				config := u
				change(&config)
				next := save(config)
				assertChange(u, next)
				if config.URL != u.URL && next.Secret != "" {
					t.Fatal("secret was inherited by new URL")
				}
				if config.Transport != u.Transport {
					if next.Secret != u.Secret {
						t.Fatal("transport edit did not preserve the existing secret")
					}
					checkAccountErr(t, s.CompareAndSetUpstreamSecretFor(ctx, owner.ID, u, "fixture-old-transport"), ErrConflict)
				}
				u = next
			}
		})
	}
}

func TestUpstreamDebugEntries(t *testing.T) {
	for _, driver := range []string{"sqlite", "postgres"} {
		t.Run(driver, func(t *testing.T) {
			ctx := context.Background()
			s, owner, admin := grantTestAccounts(t, ctx, driver)
			a, err := s.SaveUpstream(ctx, owner.ID, Upstream{Name: "A", URL: "https://example.test/a"})
			checkAccountErr(t, err, nil)
			b, err := s.SaveUpstream(ctx, owner.ID, Upstream{Name: "B", URL: "https://example.test/b"})
			checkAccountErr(t, err, nil)
			args, result := json.RawMessage(`{"value":"fixture-debug-args"}`), json.RawMessage(`{"value":"fixture-debug-result"}`)
			checkAccountErr(t, s.DebugRecord(ctx, owner.ID, a.ID, args, result), nil)
			entries, err := s.DebugEntries(ctx, owner.ID, a.ID)
			checkAccountErr(t, err, nil)
			if len(entries) != 0 {
				t.Fatal("debug logging enabled by default")
			}
			a.Debug = true
			_, err = s.SaveUpstream(ctx, owner.ID, a)
			checkAccountErr(t, err, nil)
			checkAccountErr(t, s.DebugRecord(ctx, owner.ID, a.ID, args, result), nil)
			checkAccountErr(t, s.DebugRecord(ctx, owner.ID, b.ID, args, result), nil)
			checkAccountErr(t, s.DebugRecord(ctx, admin.ID, a.ID, args, result), ErrNotFound)
			entries, err = s.DebugEntries(ctx, owner.ID, a.ID)
			checkAccountErr(t, err, nil)
			if len(entries) != 1 || entries[0].UpstreamID != a.ID || entries[0].At.IsZero() ||
				!bytes.Equal(entries[0].Args, args) || !bytes.Equal(entries[0].Result, result) {
				t.Fatal("missing debug entry for enabled upstream")
			}
			entries, err = s.DebugEntries(ctx, owner.ID, b.ID)
			checkAccountErr(t, err, nil)
			if len(entries) != 0 {
				t.Fatal("other upstream received debug entries")
			}
			_, err = s.DebugEntries(ctx, admin.ID, a.ID)
			checkAccountErr(t, err, ErrNotFound)
			assertUpstreamCiphertext(t, s, owner.ID, "debug:"+a.ID, "fixture-debug-args", "fixture-debug-result")
			legacy := DebugEntry{UpstreamID: a.ID, At: time.Now().Add(-time.Hour), Args: args, Result: result}
			checkAccountErr(t, s.write(ctx, func(tx *sql.Tx) error {
				return s.store(ctx, tx, owner.ID, "debug", "legacy-entry", "", legacy)
			}), nil)
			entries, err = s.DebugEntries(ctx, owner.ID, a.ID)
			checkAccountErr(t, err, nil)
			if len(entries) != 2 || !entries[1].At.Equal(legacy.At) || !bytes.Equal(entries[1].Args, args) {
				t.Fatal("legacy record not retained in history")
			}
			checkAccountErr(t, s.write(ctx, func(tx *sql.Tx) error {
				other := DebugEntry{UpstreamID: b.ID, At: legacy.At, Args: args, Result: result}
				return s.store(ctx, tx, owner.ID, "debug", "z-legacy-entry", "", other)
			}), nil)
			page, err := s.DebugEntryBefore(ctx, owner.ID, a.ID, "", true)
			checkAccountErr(t, err, nil)
			if page.Entry != nil || page.Next == "" {
				t.Fatal("legacy page showed a different upstream or lost its cursor")
			}
			page, err = s.DebugEntryBefore(ctx, owner.ID, a.ID, page.Next, true)
			checkAccountErr(t, err, nil)
			if page.Entry == nil || page.Entry.UpstreamID != a.ID || page.Next != "" {
				t.Fatal("legacy cursor did not reach the matching owned entry")
			}
			_, err = s.DebugEntryBefore(ctx, admin.ID, a.ID, "", true)
			checkAccountErr(t, err, ErrNotFound)
			checkAccountErr(t, s.DeleteUpstream(ctx, owner.ID, a.ID), nil)
			_, err = s.DebugEntries(ctx, owner.ID, a.ID)
			checkAccountErr(t, err, ErrNotFound)
			assertUpstreamCiphertext(t, s, owner.ID, "debug:"+a.ID, "fixture-debug-args")
			assertUpstreamCiphertext(t, s, owner.ID, "debug", "fixture-debug-args")
		})
	}
}

func assertUpstreamCiphertext(t *testing.T, s *Core, owner, kind string, values ...string) {
	t.Helper()
	var raw string
	err := s.db.QueryRowContext(context.Background(), "SELECT value FROM bridge_records WHERE owner=$1 AND kind=$2", owner, kind).Scan(&raw)
	checkAccountErr(t, err, nil)
	sealed, err := base64.RawStdEncoding.DecodeString(raw)
	if err != nil || len(sealed) < 28 {
		t.Fatal("expected encrypted record")
	}
	for _, v := range values {
		if bytes.Contains(sealed, []byte(v)) {
			t.Fatal("plaintext found in storage")
		}
	}
}
