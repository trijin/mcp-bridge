package core

import (
	"context"
	"errors"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
)

func checkAccountErr(t *testing.T, got, want error) {
	t.Helper()
	if !errors.Is(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestConcurrentBootstrap(t *testing.T) {
	for _, driver := range []string{"sqlite", "postgres"} {
		t.Run(driver, func(t *testing.T) {
			ctx := context.Background()
			s, err := Open(ctx, storageConfig(t, driver))
			checkAccountErr(t, err, nil)
			defer s.Close()
			type result struct {
				account Account
				err     error
			}
			results := make(chan result, 2)
			start := make(chan struct{})
			for _, login := range []string{"one", "two"} {
				go func() {
					<-start
					a, err := s.Register(ctx, login, "test-password", "")
					results <- result{a, err}
				}()
			}
			close(start)
			success := 0
			for range 2 {
				r := <-results
				if r.err == nil && r.account.Admin {
					success++
				} else {
					checkAccountErr(t, r.err, ErrDenied)
				}
			}
			if success != 1 {
				t.Fatalf("%d first administrators", success)
			}
			_, err = s.db.ExecContext(ctx, "DELETE FROM bridge_accounts")
			checkAccountErr(t, err, nil)
			_, err = s.Register(ctx, "another", "test-password", "")
			checkAccountErr(t, err, ErrDenied)
		})
	}
}

func TestAccountLifecycle(t *testing.T) {
	for _, driver := range []string{"sqlite", "postgres"} {
		t.Run(driver, func(t *testing.T) {
			ctx := context.Background()
			cfg := storageConfig(t, driver)
			cfg.FirstInvite = "bootstrap-fixture"
			cfg.LockedAdmins = "first, reserved"
			s, err := Open(ctx, cfg)
			checkAccountErr(t, err, nil)
			defer s.Close()
			const pw = "example-fixture"
			register := func(login, invite string, want error) Account {
				t.Helper()
				a, err := s.Register(ctx, login, pw, invite)
				checkAccountErr(t, err, want)
				if a.Admin && login != "first" {
					t.Fatal("unexpected administrator", login)
				}
				return a
			}
			register("first", "wrong", ErrDenied)
			first := register("first", cfg.FirstInvite, nil)
			if !first.Admin {
				t.Fatal("missing first administrator")
			}
			mode := func(name string) {
				t.Helper()
				checkAccountErr(t, s.SetSettings(ctx, first.ID, Settings{Registration: name, PrivateMode: "deny"}), nil)
			}
			adminCreate := func(actor, login string, want error) {
				t.Helper()
				a, err := s.AdminCreate(ctx, actor, login, pw)
				checkAccountErr(t, err, want)
				if a.Admin {
					t.Fatal("administrator created by AdminCreate")
				}
			}
			invite := func(actor string, ttl time.Duration, want error) string {
				t.Helper()
				token, err := s.Invite(ctx, actor, ttl)
				checkAccountErr(t, err, want)
				return token
			}
			queryExpiry := func(token string) int64 {
				t.Helper()
				var expiry int64
				err := s.db.QueryRowContext(ctx, "SELECT expires FROM bridge_tickets WHERE digest=$1", digest(token)).Scan(&expiry)
				checkAccountErr(t, err, nil)
				return expiry
			}
			exec := func(query string, args ...any) {
				t.Helper()
				_, err := s.db.ExecContext(ctx, query, args...)
				checkAccountErr(t, err, nil)
			}
			register("closed", cfg.FirstInvite, ErrDenied)
			_, err = s.Register(ctx, "closed", "", cfg.FirstInvite)
			checkAccountErr(t, err, ErrDenied)
			_, err = s.AdminCreate(ctx, first.ID, "closed", "")
			checkAccountErr(t, err, ErrDenied)
			adminCreate(first.ID, "closed", ErrDenied)
			invite(first.ID, 0, ErrDenied)
			mode("open")
			adminCreate(first.ID, "open", ErrDenied)
			invite(first.ID, 0, ErrDenied)
			register("reserved", "", ErrDenied)
			user := register("user", "", nil)
			checkAccountErr(t, s.SetSettings(ctx, user.ID, Settings{Registration: "closed", PrivateMode: "deny"}), ErrDenied)
			mode("admin-invite")
			adminCreate(first.ID, "invite", ErrDenied)
			invite(user.ID, 0, ErrDenied)
			register("missing", "", ErrDenied)
			before := time.Now()
			token := invite(first.ID, 0, nil)
			expiry := queryExpiry(token)
			if expiry < before.Add(7*24*time.Hour).Unix() || expiry > time.Now().Add(7*24*time.Hour).Unix() {
				t.Fatal("incorrect default invite expiry")
			}
			register("reserved", token, ErrDenied)
			register("user", token, ErrConflict)
			register("invited", token, nil)
			register("reuse", token, ErrDenied)
			mode("user-invite")
			token = invite(user.ID, time.Hour, nil)
			if queryExpiry(token) > time.Now().Add(time.Hour).Unix() {
				t.Fatal("incorrect custom invite expiry")
			}
			adminCreate(first.ID, "disabled", ErrDenied)
			mode("admin-invite")
			register("switched", token, ErrDenied)
			mode("user-invite")
			exec("UPDATE bridge_accounts SET blocked=TRUE WHERE id=$1", user.ID)
			invite(user.ID, 0, ErrDenied)
			register("blocked-issuer", token, ErrDenied)
			exec("UPDATE bridge_accounts SET blocked=FALSE WHERE id=$1", user.ID)
			register("from-user", token, nil)
			expired := invite(first.ID, time.Hour, nil)
			exec("UPDATE bridge_tickets SET expires=0 WHERE digest=$1", digest(expired))
			register("late", expired, ErrDenied)
			mode("admin-create")
			register("signup", "", ErrDenied)
			invite(first.ID, 0, ErrDenied)
			adminCreate(user.ID, "ordinary", ErrDenied)
			adminCreate(first.ID, "reserved", ErrDenied)
			adminCreate(first.ID, "ordinary", nil)

			var hash string
			err = s.db.QueryRowContext(ctx, "SELECT password FROM bridge_accounts WHERE id=$1", user.ID).Scan(&hash)
			checkAccountErr(t, err, nil)
			checkAccountErr(t, bcrypt.CompareHashAndPassword([]byte(hash), []byte(pw)), nil)
			login := func(password string, want error) string {
				t.Helper()
				token, err := s.Login(ctx, user.Login, password)
				checkAccountErr(t, err, want)
				return token
			}
			session := func(token string, want error) {
				t.Helper()
				a, err := s.Session(ctx, token)
				checkAccountErr(t, err, want)
				if err == nil && a != user {
					t.Fatal("unexpected session owner or roles")
				}
			}
			login("wrong", ErrDenied)
			_, err = s.Login(ctx, "missing-user", pw)
			checkAccountErr(t, err, ErrDenied)
			sessionToken := login(pw, nil)
			session(sessionToken, nil)
			session(digest(sessionToken), ErrDenied)
			exec("UPDATE bridge_accounts SET blocked=TRUE WHERE id=$1", user.ID)
			session(sessionToken, ErrDenied)
			login(pw, ErrDenied)
			exec("UPDATE bridge_accounts SET blocked=FALSE WHERE id=$1", user.ID)
			exec("UPDATE bridge_tickets SET expires=0 WHERE digest=$1", digest(sessionToken))
			session(sessionToken, ErrDenied)
			sessionToken = login(pw, nil)
			checkAccountErr(t, s.Logout(ctx, sessionToken), nil)
			session(sessionToken, ErrDenied)

			reopened, err := Open(ctx, cfg)
			checkAccountErr(t, err, nil)
			defer reopened.Close()
			var count int
			err = reopened.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM bridge_accounts WHERE admin=TRUE OR login='reserved'").Scan(&count)
			checkAccountErr(t, err, nil)
			if count != 1 {
				t.Fatalf("unexpected protected or administrative accounts: %d", count)
			}
		})
	}
}
