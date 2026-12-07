package core

import (
	"context"
	"database/sql"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type autoOAuthFixture struct {
	t                *testing.T
	cfg              Config
	first, second    *IncomingOAuth
	session, foreign string
	loads            atomic.Int32
	mu               sync.Mutex
	next             func(context.Context, string) IncomingAutoCIMDResult
}

func testAutoOAuth(t *testing.T, run func(*autoOAuthFixture)) {
	t.Helper()
	for _, driver := range []string{"sqlite", "postgres"} {
		t.Run(driver, func(t *testing.T) {
			cfg := storageConfig(t, driver)
			s, _ := oauthTestService(t, cfg, nil)
			other, _ := oauthTestService(t, cfg, nil)
			f := &autoOAuthFixture{t: t, cfg: cfg, session: oauthTestSession(t, s, "owner"), foreign: oauthTestSession(t, s, "other")}
			loader := func(ctx context.Context, id string) IncomingAutoCIMDResult {
				f.loads.Add(1)
				f.mu.Lock()
				next := f.next
				f.next = nil
				f.mu.Unlock()
				if next != nil {
					return next(ctx, id)
				}
				return autoOAuthAccepted(id)
			}
			var err error
			f.first, err = s.NewIncomingOAuthWithAutoCIMD(oauthTestOrigin, oauthTestClients(), loader)
			checkAccountErr(t, err, nil)
			f.second, err = other.NewIncomingOAuthWithAutoCIMD(oauthTestOrigin, oauthTestClients(), loader)
			checkAccountErr(t, err, nil)
			checkAccountErr(t, s.SetIncomingAutoCIMD(t.Context(), true), nil)
			run(f)
		})
	}
}

func autoOAuthAccepted(id string) IncomingAutoCIMDResult {
	return IncomingAutoCIMDResult{
		Profile:    IncomingAutoCIMDProfile{ClientID: id, ClientName: "Automatic public client", RedirectURIs: []string{autoTestCallback}, Refresh: true},
		FreshUntil: time.Now().Add(300 * time.Second),
	}
}

func autoOAuthRequest(link string) IncomingOAuthRequest {
	q := oauthTestRequest()
	q.ClientID, q.RedirectURI = autoTestID, autoTestCallback
	if link != "" {
		q.Resource += "/" + link
	}
	return q
}

func (f *autoOAuthFixture) prepare(q IncomingOAuthRequest, policy *Policy) IncomingOAuthExchange {
	f.t.Helper()
	ctx := f.t.Context()
	consent, err := f.first.BeginAutoConsent(ctx, f.session, q)
	checkAccountErr(f.t, err, nil)
	view, err := f.second.Consent(ctx, f.session, consent)
	checkAccountErr(f.t, err, nil)
	if !view.CIMD || view.ClientName != "Automatic public client" || view.RedirectURI != q.RedirectURI {
		f.t.Fatal("incorrect auto consent binding")
	}
	decision, err := f.second.DecideConsent(ctx, f.session, consent, true, policy)
	checkAccountErr(f.t, err, nil)
	return IncomingOAuthExchange{ClientID: q.ClientID, Code: decision.Code, RedirectURI: q.RedirectURI, Resource: q.Resource, Verifier: oauthTestVerifier}
}

// Simulate passing the HTTP freshness deadline without waiting or moving any
// OAuth ticket deadline. Clearing retry time also simulates the short backoff.
func (f *autoOAuthFixture) stale() {
	f.t.Helper()
	ctx := f.t.Context()
	id := autoCIMDIdentity{issuer: oauthTestOrigin, clientID: autoTestID}
	err := f.first.core.write(ctx, func(tx *sql.Tx) error {
		if _, _, err := lockAutoCIMD(ctx, tx); err != nil {
			return err
		}
		state, err := readAutoCIMD(ctx, tx, id)
		if err != nil {
			return err
		}
		if state.Generation == "" {
			return ErrNotFound
		}
		state.FreshUntil, state.RetryAt = time.Now().Add(-time.Second).UnixNano(), 0
		return writeAutoCIMD(ctx, tx, id, state, time.Now())
	})
	checkAccountErr(f.t, err, nil)
}

func TestIncomingOAuthAutoLifecycle(t *testing.T) {
	testAutoOAuth(t, func(f *autoOAuthFixture) {
		t, ctx := f.t, f.t.Context()
		q := autoOAuthRequest("")
		_, err := f.first.BeginConsent(ctx, f.session, q)
		checkAccountErr(t, err, ErrIncomingOAuthClient)
		malformed := q
		malformed.ClientID += "?extra=1"
		_, err = f.first.BeginAutoConsent(ctx, f.session, malformed)
		checkAccountErr(t, err, ErrIncomingOAuthClient)
		_, err = f.first.BeginAutoConsent(ctx, "unknown", q)
		checkAccountErr(t, err, ErrDenied)
		_, err = f.first.BeginAutoConsent(ctx, f.session, oauthTestRequest())
		checkAccountErr(t, err, ErrIncomingOAuthClient)
		if f.loads.Load() != 0 {
			t.Fatal("unverified consent caused a load")
		}

		f.next = func(ctx context.Context, id string) IncomingAutoCIMDResult {
			// A DB operation on the same one-connection Core would wait if
			// the loader ran within its write transaction.
			var one int
			checkAccountErr(t, f.first.core.db.QueryRowContext(ctx, "SELECT 1").Scan(&one), nil)
			return autoOAuthAccepted(id)
		}
		x := f.prepare(q, &Policy{All: true})
		f.stale()
		bad := x
		bad.Verifier = random()
		oauthTestCheckDeniedExchange(t, f.first, bad)
		bad = x
		bad.Code = random()
		oauthTestCheckDeniedExchange(t, f.first, bad)
		bad = x
		bad.ClientID += "/different"
		oauthTestCheckDeniedExchange(t, f.first, bad)
		bad = x
		bad.RedirectURI += "/different"
		oauthTestCheckDeniedExchange(t, f.first, bad)
		bad = x
		bad.Resource += "/different"
		oauthTestCheckDeniedExchange(t, f.first, bad)
		if f.loads.Load() != 1 {
			t.Fatal("invalid code exchange caused a load")
		}
		f.next = func(context.Context, string) IncomingAutoCIMDResult {
			return IncomingAutoCIMDResult{Failure: IncomingAutoCIMDTransient}
		}
		_, err = f.second.RedeemCodeWithRefresh(ctx, x)
		checkAccountErr(t, err, ErrIncomingAutoCIMDBusy)
		f.stale()
		first, err := f.first.RedeemCodeWithRefresh(ctx, x)
		checkAccountErr(t, err, nil)
		if first.RefreshToken == "" || time.Until(first.ExpiresAt) < 14*time.Minute {
			t.Fatal("document TTL shortened OAuth token lifetime")
		}
		grant := oauthTestCheckAccess(t, f.second, "", first.AccessToken, nil)
		grant.Policy = Policy{}
		_, err = f.first.core.SaveGrant(ctx, "owner", grant)
		checkAccountErr(t, err, nil)
		if updated := oauthTestCheckAccess(t, f.second, "", first.AccessToken, nil); updated.Policy.All || updated.AutoCIMD == nil {
			t.Fatal("editing the live policy lost the auto binding")
		}
		legacy, err := f.first.core.NewIncomingOAuth(oauthTestOrigin, oauthTestClients())
		checkAccountErr(t, err, nil)
		oauthTestCheckAccess(t, legacy, "", first.AccessToken, ErrDenied)
		oauthTestDenyRefresh(t, legacy, oauthTestRefreshRequest(x, first))
		f.stale()
		request := oauthTestRefreshRequest(x, first)
		forged := request
		forged.RefreshToken = random()
		oauthTestDenyRefresh(t, f.second, forged)
		wrongResource := request
		wrongResource.Resource += "/different"
		oauthTestDenyRefresh(t, f.second, wrongResource)
		if f.loads.Load() != 3 {
			t.Fatal("MCP or invalid refresh caused a load")
		}
		f.next = func(context.Context, string) IncomingAutoCIMDResult {
			return IncomingAutoCIMDResult{Failure: IncomingAutoCIMDTransient}
		}
		_, err = f.second.Refresh(ctx, request)
		checkAccountErr(t, err, ErrIncomingAutoCIMDBusy)
		oauthTestCheckAccess(t, f.first, "", first.AccessToken, nil)
		f.stale()
		rotated, err := f.second.Refresh(ctx, request)
		checkAccountErr(t, err, nil)
		if rotated.RefreshToken == first.RefreshToken {
			t.Fatal("refresh did not rotate")
		}
		if g := oauthTestCheckAccess(t, f.first, "", rotated.AccessToken, nil); g.ID != grant.ID {
			t.Fatal("same profile replaced the original grant")
		}
		f.stale()
		oauthTestDenyRefresh(t, f.first, request)
		oauthTestCheckAccess(t, f.second, "", rotated.AccessToken, ErrDenied)
		if f.loads.Load() != 5 {
			t.Fatal("verified replay made a load")
		}
	})
}

func TestIncomingOAuthAutoCrossCore(t *testing.T) {
	testAutoOAuth(t, func(f *autoOAuthFixture) {
		t, ctx := f.t, f.t.Context()
		link, err := f.first.core.SaveGrant(ctx, "owner", Grant{Name: "Protected", Kind: "link", Protected: true, Policy: Policy{All: true}})
		checkAccountErr(t, err, nil)
		q := autoOAuthRequest(link.Secret)
		_, err = f.first.BeginAutoConsent(ctx, f.foreign, q)
		checkAccountErr(t, err, ErrDenied)
		if f.loads.Load() != 0 {
			t.Fatal("foreign link caused a load")
		}
		x := f.prepare(q, nil)
		out := make(chan error, 2)
		tokens := make(chan IncomingOAuthTokens, 2)
		var race sync.WaitGroup
		for _, o := range []*IncomingOAuth{f.first, f.second} {
			race.Go(func() {
				pair, err := o.RedeemCodeWithRefresh(ctx, x)
				if err == nil {
					tokens <- pair
				}
				out <- err
			})
		}
		race.Wait()
		close(out)
		close(tokens)
		failed := 0
		for err := range out {
			if err != nil {
				checkAccountErr(t, err, ErrDenied)
				failed++
			}
		}
		if failed != 1 || len(tokens) != 1 {
			t.Fatal("expected exactly one exchange")
		}
		oauthTestCheckAccess(t, f.second, link.Secret, (<-tokens).AccessToken, ErrDenied)

		x = f.prepare(q, nil)
		pair, err := f.first.RedeemCodeWithRefresh(ctx, x)
		checkAccountErr(t, err, nil)
		g := oauthTestCheckAccess(t, f.second, link.Secret, pair.AccessToken, nil)
		oauthTestCheckAccess(t, f.second, "", pair.AccessToken, ErrDenied)
		link.Policy = Policy{}
		_, err = f.first.core.SaveGrant(ctx, "owner", link)
		checkAccountErr(t, err, nil)
		if g := oauthTestCheckAccess(t, f.second, link.Secret, pair.AccessToken, nil); g.Policy.All {
			t.Fatal("bearer did not read the live link policy")
		}
		rotated, err := f.first.Refresh(ctx, oauthTestRefreshRequest(x, pair))
		checkAccountErr(t, err, nil)
		link.Disabled = true
		_, err = f.second.core.SaveGrant(ctx, "owner", link)
		checkAccountErr(t, err, nil)
		loads := f.loads.Load()
		oauthTestDenyRefresh(t, f.first, oauthTestRefreshRequest(x, pair))
		if f.loads.Load() != loads {
			t.Fatal("replay while the link was disabled made a load")
		}
		link.Disabled = false
		_, err = f.second.core.SaveGrant(ctx, "owner", link)
		checkAccountErr(t, err, nil)
		oauthTestCheckAccess(t, f.second, link.Secret, rotated.AccessToken, ErrDenied)

		x = f.prepare(q, nil)
		pair, err = f.first.RedeemCodeWithRefresh(ctx, x)
		checkAccountErr(t, err, nil)
		g = oauthTestCheckAccess(t, f.second, link.Secret, pair.AccessToken, nil)
		f.stale()
		f.next = func(ctx context.Context, id string) IncomingAutoCIMDResult {
			checkAccountErr(t, f.second.core.RevokeIncomingOAuthGrant(ctx, "owner", g.ID), nil)
			return autoOAuthAccepted(id)
		}
		oauthTestDenyRefresh(t, f.first, oauthTestRefreshRequest(x, pair))
		oauthTestCheckAccess(t, f.second, link.Secret, pair.AccessToken, ErrDenied)

		f.stale()
		f.next = func(ctx context.Context, id string) IncomingAutoCIMDResult {
			checkAccountErr(t, f.second.core.Logout(ctx, f.session), nil)
			return autoOAuthAccepted(id)
		}
		_, err = f.first.BeginAutoConsent(ctx, f.session, q)
		checkAccountErr(t, err, ErrDenied)
	})
}

func TestIncomingOAuthAutoExpiresDuringLoad(t *testing.T) {
	testAutoOAuth(t, func(f *autoOAuthFixture) {
		t, ctx := f.t, f.t.Context()
		x := f.prepare(autoOAuthRequest(""), &Policy{})
		f.stale()
		f.next = func(ctx context.Context, id string) IncomingAutoCIMDResult {
			_, err := f.second.core.db.ExecContext(ctx, "UPDATE bridge_tickets SET expires=0 WHERE digest=$1", digest(x.Code))
			checkAccountErr(t, err, nil)
			return autoOAuthAccepted(id)
		}
		oauthTestCheckDeniedExchange(t, f.first, x)
		x = f.prepare(autoOAuthRequest(""), &Policy{})
		pair, err := f.first.RedeemCodeWithRefresh(ctx, x)
		checkAccountErr(t, err, nil)
		grant := oauthTestCheckAccess(t, f.second, "", pair.AccessToken, nil)
		f.stale()
		f.next = func(ctx context.Context, id string) IncomingAutoCIMDResult {
			_, err := f.second.core.db.ExecContext(ctx, "UPDATE bridge_tickets SET expires=0 WHERE digest=$1",
				incomingRefreshID(oauthAutoRefreshKind, grant.ID))
			checkAccountErr(t, err, nil)
			return autoOAuthAccepted(id)
		}
		oauthTestDenyRefresh(t, f.first, oauthTestRefreshRequest(x, pair))
		oauthTestCheckAccess(t, f.second, "", pair.AccessToken, nil)
	})
}

func TestIncomingOAuthAutoPostgresExpiryWhileWaitingForCatalog(t *testing.T) {
	testAutoOAuth(t, func(f *autoOAuthFixture) {
		t := f.t
		if f.cfg.Driver != "postgres" {
			t.Skip("catalog row locking is PostgreSQL-specific")
		}
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		x := f.prepare(autoOAuthRequest(""), &Policy{})
		pair, err := f.first.RedeemCodeWithRefresh(ctx, x)
		checkAccountErr(t, err, nil)
		grant := oauthTestCheckAccess(t, f.second, "", pair.AccessToken, nil)
		f.stale()

		observer, err := sql.Open("pgx", f.cfg.DSN)
		checkAccountErr(t, err, nil)
		defer observer.Close()
		var pid int
		checkAccountErr(t, f.first.core.db.QueryRowContext(ctx, "SELECT pg_backend_pid()").Scan(&pid), nil)
		expires := time.Now().Add(3 * time.Second).Truncate(time.Second)
		_, err = f.second.core.db.ExecContext(ctx, "UPDATE bridge_tickets SET expires=$1 WHERE digest=$2",
			expires.Unix(), incomingRefreshID(oauthAutoRefreshKind, grant.ID))
		checkAccountErr(t, err, nil)
		result := make(chan error, 1)
		err = f.second.core.write(ctx, func(tx *sql.Tx) error {
			if _, _, err := lockAutoCIMD(ctx, tx); err != nil {
				return err
			}
			var blocker int
			if err := tx.QueryRowContext(ctx, "SELECT pg_backend_pid()").Scan(&blocker); err != nil {
				return err
			}
			go func() {
				_, err := f.first.Refresh(ctx, oauthTestRefreshRequest(x, pair))
				result <- err
			}()
			ticker := time.NewTicker(10 * time.Millisecond)
			defer ticker.Stop()
			for {
				var waiting bool
				err := observer.QueryRowContext(ctx, "SELECT $2 = ANY(pg_blocking_pids($1))", pid, blocker).Scan(&waiting)
				if err != nil {
					return err
				}
				if waiting {
					if !time.Now().Before(expires) {
						return errors.New("refresh did not reach the catalog before expiry")
					}
					timer := time.NewTimer(time.Until(expires))
					defer timer.Stop()
					select {
					case <-timer.C:
						return nil
					case <-ctx.Done():
						return ctx.Err()
					}
				}
				select {
				case err := <-result:
					if err != nil {
						return err
					}
					return errors.New("refresh completed before the catalog lock")
				case <-ctx.Done():
					return ctx.Err()
				case <-ticker.C:
				}
			}
		})
		checkAccountErr(t, err, nil)
		checkAccountErr(t, <-result, ErrDenied)
		if f.loads.Load() != 1 {
			t.Fatal("an expired refresh caused a document load")
		}
	})
}

func TestIncomingOAuthAutoGenerationRevocation(t *testing.T) {
	testAutoOAuth(t, func(f *autoOAuthFixture) {
		t, ctx := f.t, f.t.Context()
		q := autoOAuthRequest("")
		x := f.prepare(q, &Policy{})
		pair, err := f.first.RedeemCodeWithRefresh(ctx, x)
		checkAccountErr(t, err, nil)
		f.stale()
		f.next = func(_ context.Context, id string) IncomingAutoCIMDResult {
			changed := autoOAuthAccepted(id)
			changed.Profile.Refresh = false
			return changed
		}
		oauthTestDenyRefresh(t, f.second, oauthTestRefreshRequest(x, pair))
		oauthTestCheckAccess(t, f.first, "", pair.AccessToken, ErrDenied)
		x = f.prepare(q, &Policy{})
		pair, err = f.first.RedeemCodeWithRefresh(ctx, x)
		checkAccountErr(t, err, nil)
		if pair.RefreshToken != "" {
			t.Fatal("issued refresh after removal of the grant type")
		}
		f.stale()
		f.next = func(context.Context, string) IncomingAutoCIMDResult {
			return IncomingAutoCIMDResult{Failure: IncomingAutoCIMDTerminal}
		}
		_, err = f.first.BeginAutoConsent(ctx, f.session, q)
		if !errors.Is(err, ErrIncomingOAuthClient) {
			t.Fatalf("terminal load = %v", err)
		}
		oauthTestCheckAccess(t, f.second, "", pair.AccessToken, ErrDenied)
		checkAccountErr(t, f.second.core.SetIncomingAutoCIMD(ctx, false), nil)
		checkAccountErr(t, f.second.core.SetIncomingAutoCIMD(ctx, true), nil)
		x = f.prepare(q, &Policy{})
		pair, err = f.first.RedeemCodeWithRefresh(ctx, x)
		checkAccountErr(t, err, nil)
		checkAccountErr(t, f.second.core.SetIncomingAutoCIMD(ctx, false), nil)
		oauthTestCheckAccess(t, f.first, "", pair.AccessToken, ErrDenied)
	})
}
