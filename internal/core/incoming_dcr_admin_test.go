package core

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestIncomingDCRAdminConcurrentDemotion(t *testing.T) {
	cfg := storageConfig(t, "postgres")
	store := openDCRTestCore(t, cfg)
	operator := openDCRTestCore(t, cfg)
	o := newDCRTestOAuth(t, operator, dcrTestIssuer)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	admin, err := store.Register(ctx, "admin", "example-password", "")
	checkAccountErr(t, err, nil)
	checkAccountErr(t, o.SetIncomingDCREnabledAsAdmin(ctx, admin.ID, true), nil)
	client, err := o.RegisterIncomingDCRClient(ctx, []byte(dcrTestBody))
	checkAccountErr(t, err, nil)
	for _, action := range []struct {
		update string
		run    func() error
	}{
		{"UPDATE bridge_accounts SET admin=FALSE WHERE id=$1", func() error {
			return o.SetIncomingDCREnabledAsAdmin(ctx, admin.ID, false)
		}},
		{"UPDATE bridge_accounts SET blocked=TRUE WHERE id=$1", func() error {
			return operator.RevokeIncomingDCRClientAsAdmin(ctx, admin.ID, client.ID)
		}},
	} {
		dcrTestExec(t, store.db, "UPDATE bridge_accounts SET admin=TRUE,blocked=FALSE WHERE id=$1", admin.ID)
		tx, err := store.db.BeginTx(ctx, nil)
		checkAccountErr(t, err, nil)
		t.Cleanup(func() { tx.Rollback() })
		dcrTestExec(t, tx, action.update, admin.ID)
		done := make(chan error, 1)
		go func() { done <- action.run() }()
		oauthTestWaitForPostgresLock(t, ctx, tx, done)
		checkAccountErr(t, tx.Commit(), nil)
		checkAccountErr(t, <-done, ErrDenied)
		if _, err := o.IncomingDCRRegistryAsAdmin(ctx, admin.ID); !errors.Is(err, ErrDenied) {
			t.Fatal("inactive administrator read the DCR registry", err)
		}
		enabled, err := o.IncomingDCREnabled(ctx)
		if err != nil || !enabled {
			t.Fatal("denied action changed the issuer mode", err)
		}
		if _, err := o.activeIncomingDCRClient(ctx, operator.db, client.ID, time.Now()); err != nil {
			t.Fatal("denied action revoked a registration", err)
		}
	}
}
