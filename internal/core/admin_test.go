package core

import (
	"context"
	"slices"
	"testing"
)

func TestAdminRoles(t *testing.T) {
	for _, driver := range []string{"sqlite", "postgres"} {
		t.Run(driver, func(t *testing.T) {
			ctx := context.Background()
			s, err := Open(ctx, storageConfig(t, driver))
			checkAccountErr(t, err, nil)
			defer s.Close()

			const password = "test-password"
			first, err := s.Register(ctx, "first", password, "")
			checkAccountErr(t, err, nil)
			checkAccountErr(t, s.SetSettings(ctx, first.ID, Settings{Registration: "open", PrivateMode: "deny"}), nil)
			other, err := s.Register(ctx, "another", password, "")
			checkAccountErr(t, err, nil)

			checkList := func(actor string, want []Account, wantErr error) {
				t.Helper()
				got, err := s.Accounts(ctx, actor)
				checkAccountErr(t, err, wantErr)
				if !slices.Equal(got, want) {
					t.Fatalf("got accounts %+v, want %+v", got, want)
				}
			}
			checkList(first.ID, []Account{other, first}, nil)
			checkList(other.ID, nil, ErrDenied)
			checkAccountErr(t, s.Manage(ctx, other.ID, other.ID, "promote"), ErrDenied)
			checkAccountErr(t, s.Manage(ctx, other.ID, first.ID, "demote"), ErrDenied)
			checkAccountErr(t, s.Manage(ctx, first.ID, "missing", "promote"), ErrNotFound)
			for _, action := range []string{"delete", "block", "unblock", "unknown"} {
				checkAccountErr(t, s.Manage(ctx, first.ID, other.ID, action), ErrInvalid)
			}

			checkAccountErr(t, s.Manage(ctx, first.ID, other.ID, "promote"), nil)
			other.Admin = true
			checkList(other.ID, []Account{other, first}, nil)

			// Seed a blocked account through storage while the administrative action is pending.
			_, err = s.db.ExecContext(ctx, "UPDATE bridge_accounts SET blocked=TRUE WHERE id=$1", other.ID)
			checkAccountErr(t, err, nil)
			other.Blocked = true
			checkList(first.ID, []Account{other, first}, nil)
			checkList(other.ID, nil, ErrDenied)
			checkAccountErr(t, s.Manage(ctx, other.ID, first.ID, "demote"), ErrDenied)
			_, err = s.db.ExecContext(ctx, "UPDATE bridge_accounts SET blocked=FALSE WHERE id=$1", other.ID)
			checkAccountErr(t, err, nil)
			other.Blocked = false

			checkAccountErr(t, s.Manage(ctx, other.ID, first.ID, "demote"), nil)
			first.Admin = false
			checkList(other.ID, []Account{other, first}, nil)
			checkList(first.ID, nil, ErrDenied)
			checkAccountErr(t, s.Manage(ctx, first.ID, other.ID, "demote"), ErrDenied)
			checkAccountErr(t, s.Manage(ctx, other.ID, other.ID, "demote"), nil)
			checkList(other.ID, nil, ErrDenied)
			checkAccountErr(t, s.Manage(ctx, other.ID, other.ID, "promote"), ErrDenied)
		})
	}
}

func TestAdminProtection(t *testing.T) {
	for _, driver := range []string{"sqlite", "postgres"} {
		t.Run(driver, func(t *testing.T) {
			ctx := context.Background()
			cfg := storageConfig(t, driver)
			open := func() *Core {
				t.Helper()
				s, err := Open(ctx, cfg)
				checkAccountErr(t, err, nil)
				t.Cleanup(func() { s.Close() })
				return s
			}
			s := open()
			const password = "test-password"
			first, err := s.Register(ctx, "first", password, "")
			checkAccountErr(t, err, nil)
			checkAccountErr(t, s.SetSettings(ctx, first.ID, Settings{Registration: "open", PrivateMode: "deny"}), nil)
			byLogin, err := s.Register(ctx, "by-login", password, "")
			checkAccountErr(t, err, nil)
			byID, err := s.Register(ctx, "by-id", password, "")
			checkAccountErr(t, err, nil)
			checkAccountErr(t, s.Close(), nil)

			cfg.LockedAdmins = byLogin.Login + ", " + byID.ID + ", missing"
			s = open()
			byLogin.Admin, byID.Admin = true, true
			want := []Account{byID, byLogin, first}
			for _, actor := range []Account{first, byLogin, byID} {
				got, err := s.Accounts(ctx, actor.ID)
				checkAccountErr(t, err, nil)
				if !slices.Equal(got, want) {
					t.Fatalf("got accounts %+v, want %+v", got, want)
				}
				for _, protected := range []Account{byLogin, byID} {
					checkAccountErr(t, s.Manage(ctx, actor.ID, protected.ID, "demote"), ErrDenied)
				}
			}
			checkAccountErr(t, s.Close(), nil)

			cfg.LockedAdmins = ""
			s = open()
			got, err := s.Accounts(ctx, byLogin.ID)
			checkAccountErr(t, err, nil)
			if !slices.Equal(got, want) {
				t.Fatalf("got accounts after removing protection %+v, want %+v", got, want)
			}
			checkAccountErr(t, s.Manage(ctx, byLogin.ID, byID.ID, "demote"), nil)
			checkAccountErr(t, s.Manage(ctx, first.ID, byLogin.ID, "demote"), nil)
			byLogin.Admin, byID.Admin = false, false
			got, err = s.Accounts(ctx, first.ID)
			checkAccountErr(t, err, nil)
			want = []Account{byID, byLogin, first}
			if !slices.Equal(got, want) {
				t.Fatalf("got accounts %+v, want %+v", got, want)
			}
		})
	}
}
