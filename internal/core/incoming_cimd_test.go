package core

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sync"
	"testing"
	"time"
)

func TestIncomingCIMDPinLifecycle(t *testing.T) {
	for _, driver := range []string{"sqlite", "postgres"} {
		t.Run(driver, func(t *testing.T) {
			ctx := t.Context()
			cfg := storageConfig(t, driver)
			s, err := Open(ctx, cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			owner, err := s.Register(ctx, "owner", "fixture-password", "")
			if err != nil {
				t.Fatal(err)
			}
			if err := s.SetSettings(ctx, owner.ID, Settings{Registration: "open", PrivateMode: "deny"}); err != nil {
				t.Fatal(err)
			}
			other, err := s.Register(ctx, "other", "fixture-password", "")
			if err != nil {
				t.Fatal(err)
			}
			if _, err := s.db.ExecContext(ctx, "INSERT INTO bridge_down_attempts(owner,episode,delivery) VALUES ($1,'ep','delivery')", owner.ID); err != nil {
				t.Fatal(err)
			}
			cfg.LockedAdmins = other.Login
			second, err := OpenExisting(ctx, cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer second.Close()
			var count int
			err = second.db.QueryRowContext(ctx, "SELECT count(*) FROM bridge_down_attempts WHERE owner=$1", owner.ID).Scan(&count)
			unchanged, roleErr := account(ctx, second.db, other.ID)
			if err != nil || roleErr != nil || count != 1 || unchanged.Admin {
				t.Fatal("operator startup changed delivery attempts or roles", err, roleErr)
			}

			pin := IncomingCIMDPin{
				Origin: "https://bridge.fixture.test", ClientID: "https://publisher.fixture.test/client.json",
				ClientName: "Fixture", RedirectURIs: []string{"https://publisher.fixture.test/callback"}, Refresh: true,
				ExpiresAt: time.Now().Add(time.Hour),
			}
			observe := func(db *Core, id string) IncomingCIMDObservation {
				t.Helper()
				got, err := db.ObserveIncomingCIMD(ctx, pin.Origin, id)
				if err != nil {
					t.Fatal(err)
				}
				return got
			}
			first := observe(s, pin.ClientID)
			approved, err := s.ApproveIncomingCIMD(ctx, first, pin)
			if err != nil || !approved.ActiveAt(time.Now()) || approved.ActiveAt(approved.ExpiresAt) {
				t.Fatal("approval or deadline semantics failed", err)
			}
			observed := observe(second, pin.ClientID)
			renewed, err := second.RenewIncomingCIMD(ctx, observed, time.Now().Add(2*time.Hour))
			if err != nil || renewed.Generation != approved.Generation || !renewed.ExpiresAt.After(approved.ExpiresAt) {
				t.Fatal("renewal changed generation or did not renew", err)
			}
			if err := s.RevokeIncomingCIMD(ctx, observed); !errors.Is(err, ErrConflict) {
				t.Fatal("late negative result affected renewed pin", err)
			}
			if err := second.RevokeIncomingCIMD(ctx, observe(second, pin.ClientID)); err != nil {
				t.Fatal(err)
			}
			if _, err := s.ApproveIncomingCIMD(ctx, first, pin); !errors.Is(err, ErrConflict) {
				t.Fatal("absent observation survived approve/revoke ABA", err)
			}
			beforeRace := observe(s, pin.ClientID)
			var wg sync.WaitGroup
			results := make(chan error, 2)
			for _, db := range []*Core{s, second} {
				wg.Go(func() {
					_, err := db.ApproveIncomingCIMD(ctx, beforeRace, pin)
					results <- err
				})
			}
			wg.Wait()
			close(results)
			var successes, conflicts int
			for err := range results {
				switch {
				case err == nil:
					successes++
				case errors.Is(err, ErrConflict):
					conflicts++
				default:
					t.Fatal(err)
				}
			}
			if successes != 1 || conflicts != 1 || observe(s, pin.ClientID).Pin.Generation == approved.Generation {
				t.Fatal("cross-connection approval did not assign a unique generation")
			}
			for i := 1; i < incomingCIMDQuota; i++ {
				next := pin
				next.ClientID += fmt.Sprint(i)
				if _, err := s.ApproveIncomingCIMD(ctx, observe(s, next.ClientID), next); err != nil {
					t.Fatal(err)
				}
			}
			overflow := pin
			overflow.Origin = "https://other.fixture.test"
			expected, err := s.ObserveIncomingCIMD(ctx, overflow.Origin, overflow.ClientID)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := s.ApproveIncomingCIMD(ctx, expected, overflow); err == nil {
				t.Fatal("instance quota was bypassed by a different origin")
			}
			var raw string
			if err := s.db.QueryRowContext(ctx, "SELECT value FROM bridge_config WHERE id=$1", incomingCIMDCatalog).Scan(&raw); err != nil {
				t.Fatal(err)
			}
			var catalog incomingCIMDCatalogState
			if err := json.Unmarshal([]byte(raw), &catalog); err != nil {
				t.Fatal(err)
			}
			// Advance this fixture past its deadline without waiting on the clock.
			catalog.Pins[0].ExpiresAt = time.Now().Add(-time.Minute)
			value, err := json.Marshal(catalog)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := s.db.ExecContext(ctx, "UPDATE bridge_config SET value=$2 WHERE id=$1", incomingCIMDCatalog, string(value)); err != nil {
				t.Fatal(err)
			}
			expired := observe(second, pin.ClientID)
			if _, err := s.RenewIncomingCIMD(ctx, expired, time.Now().Add(time.Hour)); !errors.Is(err, ErrInvalid) {
				t.Fatal("expired generation renewed", err)
			}
			fresh, err := s.ApproveIncomingCIMD(ctx, expired, pin)
			if err != nil || fresh.Generation == expired.Pin.Generation {
				t.Fatal("new approval did not replace expired generation", err)
			}
		})
	}
}

func TestOpenExistingDoesNotCreateSQLite(t *testing.T) {
	cfg := storageConfig(t, "sqlite")
	t.Chdir(t.TempDir())
	cfg.DSN = "bridge.db"
	db, err := OpenExisting(t.Context(), cfg)
	if err == nil {
		db.Close()
		t.Fatal("missing database opened")
	}
	if _, err := os.Stat(cfg.DSN); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("operator command created a database", err)
	}
	db, err = Open(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	db.Close()
	db, err = OpenExisting(t.Context(), cfg)
	if err != nil {
		t.Fatal("operator command did not reopen the default relative file", err)
	}
	db.Close()
}
