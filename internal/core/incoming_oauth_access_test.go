package core

import (
	"context"
	"database/sql"
	"strings"
	"testing"
	"time"
)

const oauthTestVerifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"

func oauthTestExchange(t *testing.T, o *IncomingOAuth, session, link string, p *Policy) IncomingOAuthExchange {
	t.Helper()
	q := oauthTestRequest()
	if link != "" {
		q.Resource += "/" + link
	}
	consent, err := o.BeginConsent(t.Context(), session, q)
	checkAccountErr(t, err, nil)
	decision, err := o.DecideConsent(t.Context(), session, consent, true, p)
	checkAccountErr(t, err, nil)
	return IncomingOAuthExchange{ClientID: q.ClientID, Code: decision.Code, RedirectURI: q.RedirectURI,
		Resource: q.Resource, Verifier: oauthTestVerifier}
}

func oauthTestService(t *testing.T, cfg Config, clients []IncomingOAuthClient) (*Core, *IncomingOAuth) {
	t.Helper()
	s, err := Open(t.Context(), cfg)
	checkAccountErr(t, err, nil)
	t.Cleanup(func() { s.Close() })
	o, err := s.NewIncomingOAuth(oauthTestOrigin, clients)
	checkAccountErr(t, err, nil)
	return s, o
}

func oauthTestCheckAccess(t *testing.T, o *IncomingOAuth, link, bearer string, want error) Grant {
	t.Helper()
	owner, grant, err := o.ResolveAccess(t.Context(), link, bearer)
	checkAccountErr(t, err, want)
	if want == nil && (owner != "owner" || grant.Kind != "oauth" || grant.Secret != "") {
		t.Fatal("invalid OAuth authorization")
	}
	return grant
}

func oauthTestCheckDeniedExchange(t *testing.T, o *IncomingOAuth, q IncomingOAuthExchange) {
	t.Helper()
	got, err := o.RedeemCode(t.Context(), q)
	checkAccountErr(t, err, ErrDenied)
	if got != (IncomingOAuthToken{}) {
		t.Fatal("denied exchange returned a token")
	}
}

func TestIncomingOAuthAccessStandalone(t *testing.T) {
	for _, driver := range []string{"sqlite", "postgres"} {
		t.Run(driver, func(t *testing.T) {
			cfg := storageConfig(t, driver)
			s, o := oauthTestService(t, cfg, oauthTestClients())
			ctx := t.Context()
			session := oauthTestSession(t, s, "owner")
			clients := oauthTestClients()
			clients[0].RedirectURIs = []string{"https://client.example/other"}
			reconfigured, err := s.NewIncomingOAuth(oauthTestOrigin, clients)
			checkAccountErr(t, err, nil)
			expired := oauthTestExchange(t, o, session, "", &Policy{})
			_, err = s.db.ExecContext(ctx, "UPDATE bridge_tickets SET expires=0 WHERE digest=$1", digest(expired.Code))
			checkAccountErr(t, err, nil)
			oauthTestCheckDeniedExchange(t, o, expired)
			policy := Policy{Upstreams: map[string]Selection{"up": {Tools: []string{"read"}}}}
			q := oauthTestExchange(t, o, session, "", &policy)
			policy.Upstreams["up"] = Selection{All: true}
			oauthTestCheckDeniedExchange(t, reconfigured, q)
			for _, change := range []func(*IncomingOAuthExchange){
				func(q *IncomingOAuthExchange) { q.ClientID += "-foreign" },
				func(q *IncomingOAuthExchange) { q.RedirectURI += "&x=1" },
				func(q *IncomingOAuthExchange) { q.Resource += "/" },
				func(q *IncomingOAuthExchange) { q.Verifier += "=" },
				func(q *IncomingOAuthExchange) { q.Verifier = strings.Repeat("a", 42) },
				func(q *IncomingOAuthExchange) { q.Verifier = strings.Repeat("a", 129) },
				func(q *IncomingOAuthExchange) { q.Verifier = strings.Repeat("a", 43) },
			} {
				bad := q
				change(&bad)
				oauthTestCheckDeniedExchange(t, o, bad)
			}
			_, err = s.db.ExecContext(ctx, "UPDATE bridge_accounts SET blocked=TRUE WHERE id='owner'")
			checkAccountErr(t, err, nil)
			oauthTestCheckDeniedExchange(t, o, q)
			grants, err := s.Grants(ctx, "owner")
			checkAccountErr(t, err, nil)
			if len(grants) != 0 {
				t.Fatal("an unsuccessful exchange created a grant")
			}
			_, err = s.db.ExecContext(ctx, "UPDATE bridge_accounts SET blocked=FALSE WHERE id='owner'")
			checkAccountErr(t, err, nil)
			token, err := o.RedeemCode(ctx, q)
			checkAccountErr(t, err, nil)
			if remaining := time.Until(token.ExpiresAt); remaining <= 0 || remaining > oauthAccessTTL {
				t.Fatal("unexpected access expiration")
			}
			var sealed string
			err = s.db.QueryRowContext(ctx, "SELECT value FROM bridge_records WHERE kind=$1 AND id=$2",
				oauthAccessKind, digest(token.AccessToken)).Scan(&sealed)
			checkAccountErr(t, err, nil)
			var access incomingAccessRecord
			checkAccountErr(t, s.decode("owner", oauthAccessKind, digest(token.AccessToken), sealed, &access), nil)
			if strings.Contains(sealed, token.AccessToken) || access.Token != token.AccessToken {
				t.Fatal("access token storage is invalid")
			}
			check := func(want error) Grant { return oauthTestCheckAccess(t, o, "", token.AccessToken, want) }
			grant := check(nil)
			if !grant.Policy.Allows("up", "read") || grant.Policy.Allows("up", "write") {
				t.Fatal("consent snapshot was not preserved")
			}
			bad := q
			bad.Verifier = strings.Repeat("a", 43)
			oauthTestCheckDeniedExchange(t, o, bad)
			check(nil)
			_, err = s.db.ExecContext(ctx, "UPDATE bridge_accounts SET blocked=TRUE WHERE id='owner'")
			checkAccountErr(t, err, nil)
			check(ErrDenied)
			_, err = s.db.ExecContext(ctx, "UPDATE bridge_accounts SET blocked=FALSE WHERE id='owner'")
			checkAccountErr(t, err, nil)
			check(nil)
			grant.Policy, grant.Disabled = Policy{}, true
			grant, err = s.SaveGrant(ctx, "owner", grant)
			checkAccountErr(t, err, nil)
			check(ErrDenied)
			grant.Disabled = false
			_, err = s.SaveGrant(ctx, "owner", grant)
			checkAccountErr(t, err, nil)
			if check(nil).Policy.Allows("up", "read") {
				t.Fatal("OAuth grant update did not take effect")
			}
			_, err = s.db.ExecContext(ctx, "UPDATE bridge_tickets SET expires=0 WHERE digest=$1", digest(token.AccessToken))
			checkAccountErr(t, err, nil)
			check(ErrDenied)
			oauthTestCheckDeniedExchange(t, o, q)
			_, err = s.Grant(ctx, "owner", grant.ID)
			checkAccountErr(t, err, ErrNotFound)
		})
	}
}

func TestIncomingOAuthAccessProtectedLink(t *testing.T) {
	for _, driver := range []string{"sqlite", "postgres"} {
		t.Run(driver, func(t *testing.T) {
			s, o := oauthTestService(t, storageConfig(t, driver), oauthTestClients())
			ctx := t.Context()
			session := oauthTestSession(t, s, "owner")
			save := func(owner string, g Grant) Grant {
				t.Helper()
				got, err := s.SaveGrant(ctx, owner, g)
				checkAccountErr(t, err, nil)
				return got
			}
			link := save("owner", Grant{Name: "protected", Kind: "link", Protected: true, Policy: Policy{All: true}})
			second := save("owner", Grant{Name: "other protected", Kind: "link", Protected: true})
			oauthTestSession(t, s, "foreign")
			foreign := save("foreign", Grant{Name: "foreign", Kind: "link", Protected: true})
			q := oauthTestExchange(t, o, session, link.Secret, nil)
			link.Disabled = true
			link = save("owner", link)
			oauthTestCheckDeniedExchange(t, o, q)
			link.Disabled, link.Protected = false, false
			link = save("owner", link)
			oauthTestCheckDeniedExchange(t, o, q)
			link.Protected = true
			link.Policy = Policy{Upstreams: map[string]Selection{"live": {All: true}}}
			link = save("owner", link)
			token, err := o.RedeemCode(ctx, q)
			checkAccountErr(t, err, nil)
			for _, route := range []string{"", second.Secret, foreign.Secret} {
				oauthTestCheckAccess(t, o, route, token.AccessToken, ErrDenied)
			}
			common, err := o.RedeemCode(ctx, oauthTestExchange(t, o, session, "", &Policy{All: true}))
			checkAccountErr(t, err, nil)
			oauthTestCheckAccess(t, o, link.Secret, common.AccessToken, ErrDenied)
			check := func(want error) Grant { return oauthTestCheckAccess(t, o, link.Secret, token.AccessToken, want) }
			grant := check(nil)
			if grant.LinkID != link.ID || !grant.Policy.Allows("live", "read") || grant.Policy.All {
				t.Fatal("effective policy does not follow the link")
			}
			stored, err := s.Grant(ctx, "owner", grant.ID)
			checkAccountErr(t, err, nil)
			if stored.Policy.All || len(stored.Policy.Upstreams) != 0 {
				t.Fatal("link OAuth grant stored separate permissions")
			}
			grant.LinkID = second.ID
			grant.Policy = Policy{All: true}
			if saved := save("owner", grant); saved.Policy.All || saved.LinkID != link.ID {
				t.Fatal("link OAuth grant accepted a new link or separate permissions")
			}
			link.Policy = Policy{}
			link = save("owner", link)
			if check(nil).Policy.Allows("live", "read") {
				t.Fatal("link policy update did not take effect")
			}
			link.Disabled = true
			link = save("owner", link)
			check(ErrDenied)
			link.Disabled = false
			link = save("owner", link)
			check(nil)
			checkAccountErr(t, s.DeleteGrant(ctx, "owner", link.ID), nil)
			check(ErrDenied)
		})
	}
}

func TestIncomingOAuthAccessRedeemRace(t *testing.T) {
	for _, driver := range []string{"sqlite", "postgres"} {
		t.Run(driver, func(t *testing.T) {
			cfg := storageConfig(t, driver)
			if driver == "sqlite" {
				cfg.DSN = "file:" + cfg.DSN + "?_pragma=busy_timeout(5000)"
			}
			s, o := oauthTestService(t, cfg, oauthTestClients())
			_, concurrent := oauthTestService(t, cfg, oauthTestClients())
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			q := oauthTestExchange(t, o, oauthTestSession(t, s, "owner"), "", &Policy{All: true})
			start := make(chan struct{})
			type attempt struct {
				token IncomingOAuthToken
				err   error
			}
			results := make(chan attempt, 2)
			for _, service := range []*IncomingOAuth{o, concurrent} {
				go func() {
					<-start
					token, err := service.RedeemCode(ctx, q)
					results <- attempt{token, err}
				}()
			}
			close(start)
			var bearer string
			for range 2 {
				r := <-results
				if r.err != nil {
					checkAccountErr(t, r.err, ErrDenied)
					if r.token != (IncomingOAuthToken{}) {
						t.Fatal("losing exchange exposed token")
					}
					continue
				}
				if bearer != "" {
					t.Fatal("concurrent redemption issued two tokens")
				}
				bearer = r.token.AccessToken
			}
			if bearer == "" {
				t.Fatal("no token issued")
			}
			oauthTestCheckAccess(t, o, "", bearer, ErrDenied)
			grants, err := s.Grants(ctx, "owner")
			checkAccountErr(t, err, nil)
			if len(grants) != 0 {
				t.Fatal("verified replay should revoke the winning exchange")
			}
		})
	}
}

func TestIncomingOAuthAccessPruneRechecksExtendedTicket(t *testing.T) {
	cfg := storageConfig(t, "postgres")
	s, o := oauthTestService(t, cfg, oauthTestClients())
	other, concurrent := oauthTestService(t, cfg, oauthTestClients())
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	q := oauthTestExchange(t, o, oauthTestSession(t, s, "owner"), "", &Policy{})
	codeID := digest(q.Code)
	_, err := s.db.ExecContext(ctx, "UPDATE bridge_tickets SET expires=0 WHERE digest=$1", codeID)
	checkAccountErr(t, err, nil)
	tx, err := s.db.BeginTx(ctx, nil)
	checkAccountErr(t, err, nil)
	defer tx.Rollback()
	// Simulate the uncommitted deadline extension of a redeemed code while
	// cleanup still sees its previous deadline in the committed snapshot.
	_, err = tx.ExecContext(ctx, "UPDATE bridge_tickets SET expires=$1 WHERE digest=$2", time.Now().Add(time.Hour).Unix(), codeID)
	checkAccountErr(t, err, nil)
	done := make(chan error, 1)
	go func() {
		done <- other.write(ctx, func(tx *sql.Tx) error { return concurrent.pruneExpired(ctx, tx, "owner") })
	}()
	oauthTestWaitForPostgresLock(t, ctx, tx, done)
	checkAccountErr(t, tx.Commit(), nil)
	checkAccountErr(t, <-done, nil)
	_, err = o.RedeemCode(ctx, q)
	checkAccountErr(t, err, nil)
}

func TestIncomingOAuthAccessConcurrentRevocationAndEdit(t *testing.T) {
	cfg := storageConfig(t, "postgres")
	s, o := oauthTestService(t, cfg, oauthTestClients())
	other, _ := oauthTestService(t, cfg, oauthTestClients())
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	q := oauthTestExchange(t, o, oauthTestSession(t, s, "owner"), "", &Policy{})
	token, err := o.RedeemCode(ctx, q)
	checkAccountErr(t, err, nil)
	grant := oauthTestCheckAccess(t, o, "", token.AccessToken, nil)
	tx, err := s.db.BeginTx(ctx, nil)
	checkAccountErr(t, err, nil)
	defer tx.Rollback()
	record, err := read[incomingCodeRecord](ctx, s, tx, "owner", oauthCodeKind, digest(q.Code))
	checkAccountErr(t, err, nil)
	checkAccountErr(t, revokeIncomingReplay(ctx, tx, "owner", record), nil)
	done := make(chan error, 1)
	go func() {
		_, err := other.SaveGrant(ctx, "owner", grant)
		done <- err
	}()
	oauthTestWaitForPostgresLock(t, ctx, tx, done)
	checkAccountErr(t, tx.Commit(), nil)
	checkAccountErr(t, <-done, ErrNotFound)
	_, err = s.Grant(ctx, "owner", grant.ID)
	checkAccountErr(t, err, ErrNotFound)
}

func oauthTestWaitForPostgresLock(t *testing.T, ctx context.Context, tx *sql.Tx, done <-chan error) {
	t.Helper()
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	for {
		var waiting bool
		err := tx.QueryRowContext(ctx, `
			SELECT EXISTS (SELECT 1 FROM pg_stat_activity
			WHERE pg_backend_pid()=ANY(pg_blocking_pids(pid)))`).Scan(&waiting)
		checkAccountErr(t, err, nil)
		if waiting {
			return
		}
		select {
		case err := <-done:
			t.Fatal("concurrent transaction finished before waiting on the row", err)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-tick.C:
		}
	}
}
