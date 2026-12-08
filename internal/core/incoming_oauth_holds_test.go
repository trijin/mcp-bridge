package core

import (
	"context"
	"database/sql"
	"fmt"
	"sync"
	"testing"
	"time"
)

func TestIncomingOAuthAutoHoldRelease(t *testing.T) {
	testAutoOAuth(t, func(f *autoOAuthFixture) {
		t, ctx := f.t, f.t.Context()
		// Seed accepted snapshots instead of waiting for the admission window
		// or counting unrelated network starts against the live-ID quota.
		requests := make([]IncomingOAuthRequest, autoCIMDOwnerProfiles+2)
		now := time.Now()
		checkAccountErr(t, f.first.core.write(ctx, func(tx *sql.Tx) error {
			for i := range requests {
				q := autoOAuthRequest("")
				q.ClientID = fmt.Sprintf("https://publisher.fixture.test/client/%d", i)
				requests[i] = q
				doc := autoOAuthAccepted(q.ClientID)
				id := autoCIMDIdentity{issuer: oauthTestOrigin, clientID: q.ClientID}
				if err := writeAutoCIMD(ctx, tx, id, autoCIMDState{
					Generation: random(), Revision: random(), Snapshot: &doc.Profile, FreshUntil: doc.FreshUntil.UnixNano(),
				}, now); err != nil {
					return err
				}
			}
			return nil
		}), nil)

		grants := make([]Grant, autoCIMDOwnerProfiles)
		issue := func(q IncomingOAuthRequest) (IncomingOAuthExchange, IncomingOAuthTokens, Grant) {
			x := f.prepare(q, &Policy{})
			pair, err := f.first.RedeemCodeWithRefresh(ctx, x)
			checkAccountErr(t, err, nil)
			return x, pair, oauthTestCheckAccess(t, f.second, "", pair.AccessToken, nil)
		}
		for i := range grants {
			_, _, grants[i] = issue(requests[i])
		}
		newID := requests[autoCIMDOwnerProfiles]
		_, err := f.second.BeginAutoConsent(ctx, f.session, newID)
		checkAccountErr(t, err, ErrIncomingAutoCIMDBusy)

		x, pair, last := issue(requests[0])
		foreign, err := f.second.BeginAutoConsent(ctx, f.foreign, requests[0])
		checkAccountErr(t, err, nil)
		decision, err := f.second.DecideConsent(ctx, f.foreign, foreign, true, &Policy{})
		checkAccountErr(t, err, nil)
		foreignExchange := x
		foreignExchange.Code = decision.Code
		foreignPair, err := f.second.RedeemCodeWithRefresh(ctx, foreignExchange)
		checkAccountErr(t, err, nil)
		checkAccountErr(t, f.second.core.RevokeIncomingOAuthGrant(ctx, "owner", grants[0].ID), nil)
		_, err = f.first.BeginAutoConsent(ctx, f.session, newID)
		checkAccountErr(t, err, ErrIncomingAutoCIMDBusy)
		rotated, err := f.first.Refresh(ctx, oauthTestRefreshRequest(x, pair))
		checkAccountErr(t, err, nil)
		oauthTestDenyRefresh(t, f.second, oauthTestRefreshRequest(x, pair))
		_, err = f.second.core.Grant(ctx, "owner", last.ID)
		checkAccountErr(t, err, ErrNotFound)
		oauthTestCheckAccess(t, f.first, "", rotated.AccessToken, ErrDenied)
		foreignOwner, _, err := f.first.ResolveAccess(ctx, "", foreignPair.AccessToken)
		checkAccountErr(t, err, nil)
		if foreignOwner != "other" {
			t.Fatal("revocation affected a different owner")
		}
		_, err = f.second.BeginAutoConsent(ctx, f.session, newID)
		checkAccountErr(t, err, nil)
		newID = requests[autoCIMDOwnerProfiles+1]

		pending, err := f.first.BeginAutoConsent(ctx, f.session, requests[1])
		checkAccountErr(t, err, nil)
		code := f.prepare(requests[1], &Policy{})
		checkAccountErr(t, f.first.core.RevokeIncomingOAuthGrant(ctx, "owner", grants[1].ID), nil)
		_, err = f.second.BeginAutoConsent(ctx, f.session, newID)
		checkAccountErr(t, err, ErrIncomingAutoCIMDBusy)
		_, err = f.second.DecideConsent(ctx, f.session, pending, false, nil)
		checkAccountErr(t, err, nil)
		_, err = f.first.BeginAutoConsent(ctx, f.session, newID)
		checkAccountErr(t, err, ErrIncomingAutoCIMDBusy)

		pending, err = f.second.BeginAutoConsent(ctx, f.session, requests[1])
		checkAccountErr(t, err, nil)
		existingCode, _, existing := issue(requests[1])
		var race sync.WaitGroup
		var exchangeErr, revokeErr error
		var replacement IncomingOAuthTokens
		race.Go(func() {
			replacement, exchangeErr = f.first.RedeemCodeWithRefresh(ctx, code)
		})
		race.Go(func() { revokeErr = f.second.core.RevokeIncomingOAuthGrant(ctx, "owner", existing.ID) })
		race.Wait()
		checkAccountErr(t, exchangeErr, nil)
		checkAccountErr(t, revokeErr, nil)
		oauthTestCheckDeniedExchange(t, f.second, existingCode)
		oauthTestCheckAccess(t, f.second, "", replacement.AccessToken, nil)
		_, err = f.first.BeginAutoConsent(ctx, f.session, newID)
		checkAccountErr(t, err, ErrIncomingAutoCIMDBusy)
		oauthTestCheckDeniedExchange(t, f.second, code)
		_, err = f.first.BeginAutoConsent(ctx, f.session, newID)
		checkAccountErr(t, err, ErrIncomingAutoCIMDBusy)
		_, err = f.second.DecideConsent(ctx, f.session, pending, false, nil)
		checkAccountErr(t, err, nil)
		_, err = f.first.BeginAutoConsent(ctx, f.session, newID)
		checkAccountErr(t, err, nil)
		_, err = f.first.BeginAutoConsent(ctx, f.session, requests[1])
		checkAccountErr(t, err, ErrIncomingAutoCIMDBusy)
		checkAccountErr(t, f.second.core.RevokeIncomingOAuthGrant(ctx, "owner", grants[2].ID), nil)
		_, err = f.first.BeginAutoConsent(ctx, f.session, requests[1])
		checkAccountErr(t, err, nil)
		if f.loads.Load() != 0 {
			t.Fatal("quota or replay checks loaded client documents")
		}
	})
}

func TestIncomingOAuthAutoHoldUpgrade(t *testing.T) {
	testAutoOAuth(t, func(f *autoOAuthFixture) {
		t, ctx := f.t, f.t.Context()
		x := f.prepare(autoOAuthRequest(""), &Policy{})
		auto, err := f.first.RedeemCodeWithRefresh(ctx, x)
		checkAccountErr(t, err, nil)
		legacy := oauthTestExchange(t, f.first, f.session, "", &Policy{})
		static, err := f.first.RedeemCodeWithRefresh(ctx, legacy)
		checkAccountErr(t, err, nil)
		db := f.first.core
		_, err = db.db.ExecContext(ctx, "DROP TABLE bridge_auto_cimd_artifact_holds")
		checkAccountErr(t, err, nil)
		if incomplete, err := Open(ctx, f.cfg); err == nil {
			incomplete.Close()
			t.Fatal("startup accepted an artifact schema marker without its table")
		}
		_, err = db.db.ExecContext(ctx, "DELETE FROM bridge_config WHERE id=$1", autoCIMDArtifactSchema)
		checkAccountErr(t, err, nil)
		_, err = db.db.ExecContext(ctx, "UPDATE bridge_auto_cimd_holds SET expires=$1", time.Now().Add(oauthRefreshTTL).UnixNano())
		checkAccountErr(t, err, nil)

		upgraded, err := Open(ctx, f.cfg)
		checkAccountErr(t, err, nil)
		t.Cleanup(func() { upgraded.Close() })
		oauth, err := upgraded.NewIncomingOAuthWithAutoCIMD(oauthTestOrigin, oauthTestClients(), func(_ context.Context, id string) IncomingAutoCIMDResult {
			return autoOAuthAccepted(id)
		})
		checkAccountErr(t, err, nil)
		oauthTestCheckAccess(t, oauth, "", static.AccessToken, nil)
		oauthTestCheckAccess(t, oauth, "", auto.AccessToken, ErrDenied)
		if _, err := oauth.AutoConsentRevision(ctx, ""); err == nil {
			t.Fatal("upgrade retained the unpublished auto mode")
		}
		checkAccountErr(t, upgraded.SetIncomingAutoCIMD(ctx, true), nil)
		_, err = oauth.BeginAutoConsent(ctx, f.session, autoOAuthRequest(""))
		checkAccountErr(t, err, nil)
		oauthTestCheckAccess(t, oauth, "", auto.AccessToken, ErrDenied)
	})
}

func TestIncomingOAuthAutoAdmissionHandoff(t *testing.T) {
	testAutoOAuth(t, func(f *autoOAuthFixture) {
		t, ctx := f.t, f.t.Context()
		noAdmission := func() {
			t.Helper()
			var count int
			err := f.second.core.db.QueryRowContext(ctx, "SELECT count(*) FROM bridge_auto_cimd_holds WHERE owner='owner'").Scan(&count)
			checkAccountErr(t, err, nil)
			if count != 0 {
				t.Fatal("a completed operation still held an admission")
			}
		}
		x := f.prepare(autoOAuthRequest(""), &Policy{})
		noAdmission()
		f.stale()
		pair, err := f.first.RedeemCodeWithRefresh(ctx, x)
		checkAccountErr(t, err, nil)
		noAdmission()
		current := oauthTestCheckAccess(t, f.first, "", pair.AccessToken, nil)
		f.stale()
		f.next = func(ctx context.Context, id string) IncomingAutoCIMDResult {
			checkAccountErr(t, f.second.core.RevokeIncomingOAuthGrant(ctx, "owner", current.ID), nil)
			return autoOAuthAccepted(id)
		}
		oauthTestDenyRefresh(t, f.first, oauthTestRefreshRequest(x, pair))
		oauthTestCheckAccess(t, f.second, "", pair.AccessToken, ErrDenied)
		noAdmission()
		if f.loads.Load() != 3 {
			t.Fatal("expected cold admission, code revalidation and refresh racing revoke")
		}
	})
}

func TestIncomingAutoCIMDHandoffPreservesNewLease(t *testing.T) {
	testAutoCIMD(t, func(f autoCIMDFixture) {
		t := f.t
		checkAccountErr(t, f.first.core.SetIncomingAutoCIMD(f.ctx, true), nil)
		old := f.lease(f.first, "a", autoTestID, autoTestCallback)
		doc := f.accepted(autoTestID)
		doc.FreshUntil = time.Time{}
		accepted, err := f.complete(f.first, old, doc)
		checkAccountErr(t, err, nil)
		f.lease(f.second, "a", autoTestID, autoTestCallback)
		checkAccountErr(t, f.first.core.write(f.ctx, func(tx *sql.Tx) error {
			if err := checkAutoCIMDOwner(f.ctx, tx, "a"); err != nil {
				return err
			}
			if _, _, err := lockAutoCIMD(f.ctx, tx); err != nil {
				return err
			}
			return releaseAutoCIMDAdmission(f.ctx, tx, accepted, f.now)
		}), nil)
		var count int
		checkAccountErr(t, f.first.core.db.QueryRowContext(f.ctx, "SELECT count(*) FROM bridge_auto_cimd_holds WHERE owner='a'").Scan(&count), nil)
		if count != 1 {
			t.Fatal("completed handoff deleted a newer live lease hold")
		}
	})
}
