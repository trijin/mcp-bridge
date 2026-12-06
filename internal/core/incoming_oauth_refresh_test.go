package core

import (
	"context"
	"database/sql"
	"testing"
	"time"
)

func oauthTestDenyRefresh(t *testing.T, o *IncomingOAuth, q IncomingOAuthRefresh) {
	t.Helper()
	got, err := o.Refresh(t.Context(), q)
	checkAccountErr(t, err, ErrDenied)
	if got != (IncomingOAuthTokens{}) {
		t.Fatal("denied refresh returned credentials")
	}
}

func oauthTestRefreshRequest(exchange IncomingOAuthExchange, pair IncomingOAuthTokens) IncomingOAuthRefresh {
	return IncomingOAuthRefresh{ClientID: exchange.ClientID, Resource: exchange.Resource, RefreshToken: pair.RefreshToken}
}

func TestIncomingOAuthRefreshRotation(t *testing.T) {
	for _, driver := range []string{"sqlite", "postgres"} {
		t.Run(driver, func(t *testing.T) {
			ctx := t.Context()
			clients := append(oauthTestClients(), IncomingOAuthClient{
				ID: "other", Name: "Other client", RedirectURIs: []string{oauthTestRedirect},
			})
			s, o := oauthTestService(t, storageConfig(t, driver), clients)
			session := oauthTestSession(t, s, "owner")
			foreignSession := oauthTestSession(t, s, "foreign")
			x := oauthTestExchange(t, o, session, "", &Policy{All: true})
			first, err := o.RedeemCodeWithRefresh(ctx, x)
			checkAccountErr(t, err, nil)
			if first.RefreshToken == "" || first.AccessToken == "" {
				t.Fatal("either credential is missing")
			}
			g := oauthTestCheckAccess(t, o, "", first.AccessToken, nil)
			q := oauthTestRefreshRequest(x, first)
			second, err := o.Refresh(ctx, q)
			checkAccountErr(t, err, nil)
			next := oauthTestRefreshRequest(x, second)
			if second.AccessToken == first.AccessToken || second.RefreshToken == first.RefreshToken {
				t.Fatal("both credentials must rotate")
			}
			foreignPair, err := o.RedeemCodeWithRefresh(ctx, oauthTestExchange(t, o, foreignSession, "", &Policy{}))
			checkAccountErr(t, err, nil)
			foreignAccessOwner, foreignGrant, err := o.ResolveAccess(ctx, "", foreignPair.AccessToken)
			checkAccountErr(t, err, nil)
			if foreignAccessOwner != "foreign" {
				t.Fatal("foreign consent lost its owner")
			}
			checkAccountErr(t, s.RevokeIncomingOAuthGrant(ctx, "foreign", g.ID), ErrNotFound)
			for _, change := range []func(*IncomingOAuthRefresh){
				func(q *IncomingOAuthRefresh) { q.ClientID = "other" },
				func(q *IncomingOAuthRefresh) { q.ClientID = "unregistered" },
				func(q *IncomingOAuthRefresh) { q.Resource += "/" },
				func(q *IncomingOAuthRefresh) { q.Resource = "" },
				func(q *IncomingOAuthRefresh) { q.RefreshToken = "" },
				func(q *IncomingOAuthRefresh) { q.RefreshToken = random() },
				func(q *IncomingOAuthRefresh) {
					prefix := "A"
					if q.RefreshToken[0] == 'A' {
						prefix = "B"
					}
					q.RefreshToken = prefix + q.RefreshToken[1:]
				},
				func(q *IncomingOAuthRefresh) { q.RefreshToken += "\r\n" },
			} {
				bad := q // use a superseded token to exercise the potential revocation path
				change(&bad)
				oauthTestDenyRefresh(t, o, bad)
			}
			reconfigured := oauthTestClients()
			reconfigured[0].RedirectURIs = []string{"https://client.example/elsewhere"}
			changed, err := s.NewIncomingOAuth(oauthTestOrigin, reconfigured)
			checkAccountErr(t, err, nil)
			oauthTestDenyRefresh(t, changed, q)
			oauthTestDenyRefresh(t, changed, next)
			wrongIssuer, err := s.NewIncomingOAuth("https://alternate.example", clients)
			checkAccountErr(t, err, nil)
			oauthTestDenyRefresh(t, wrongIssuer, q)
			g.Policy = Policy{}
			_, err = s.SaveGrant(ctx, "owner", g)
			checkAccountErr(t, err, nil)
			third, err := o.Refresh(ctx, next)
			checkAccountErr(t, err, nil)
			for _, pair := range []IncomingOAuthTokens{first, second, third} {
				got := oauthTestCheckAccess(t, o, "", pair.AccessToken, nil)
				if got.ID != g.ID || got.Policy.All {
					t.Fatal("the bearer did not follow the live original grant")
				}
			}
			oauthTestDenyRefresh(t, o, q)
			for _, pair := range []IncomingOAuthTokens{first, second, third} {
				oauthTestCheckAccess(t, o, "", pair.AccessToken, ErrDenied)
				oauthTestDenyRefresh(t, o, oauthTestRefreshRequest(x, pair))
			}
			_, currentForeignGrant, err := o.ResolveAccess(ctx, "", foreignPair.AccessToken)
			checkAccountErr(t, err, nil)
			if currentForeignGrant.ID != foreignGrant.ID {
				t.Fatal("replay affected unrelated authorization")
			}
		})
	}
}

func TestIncomingOAuthRefreshExpiry(t *testing.T) {
	for _, driver := range []string{"sqlite", "postgres"} {
		t.Run(driver, func(t *testing.T) {
			ctx := t.Context()
			s, o := oauthTestService(t, storageConfig(t, driver), oauthTestClients())
			session := oauthTestSession(t, s, "owner")
			x := oauthTestExchange(t, o, session, "", &Policy{})
			first, err := o.RedeemCodeWithRefresh(ctx, x)
			checkAccountErr(t, err, nil)
			g := oauthTestCheckAccess(t, o, "", first.AccessToken, nil)
			id := incomingRefreshID(oauthRefreshKind, g.ID)
			setExpiry := func(expiry int64) {
				t.Helper()
				err := s.write(ctx, func(tx *sql.Tx) error {
					family, err := read[incomingRefreshFamily](ctx, s, tx, "owner", oauthRefreshKind, id)
					if err != nil {
						return err
					}
					family.ExpiresAt = expiry
					if err := s.store(ctx, tx, "owner", oauthRefreshKind, id, "", family); err != nil {
						return err
					}
					_, err = tx.ExecContext(ctx, "UPDATE bridge_tickets SET expires=$1 WHERE digest=$2", expiry, id)
					return err
				})
				checkAccountErr(t, err, nil)
			}
			var expires int64
			err = s.db.QueryRowContext(ctx, "SELECT expires FROM bridge_tickets WHERE digest=$1", id).Scan(&expires)
			checkAccountErr(t, err, nil)
			if remaining := time.Until(time.Unix(expires, 0)); remaining > oauthRefreshTTL || remaining < oauthRefreshTTL-time.Minute {
				t.Fatal("unexpected initial refresh family expiration")
			}
			expires = time.Now().Add(time.Minute).Unix()
			setExpiry(expires)
			second, err := o.Refresh(ctx, oauthTestRefreshRequest(x, first))
			checkAccountErr(t, err, nil)
			if second.ExpiresAt.Unix() != expires {
				t.Fatal("renewal access outlives the family")
			}
			setExpiry(0)
			oauthTestDenyRefresh(t, o, oauthTestRefreshRequest(x, first))
			oauthTestDenyRefresh(t, o, oauthTestRefreshRequest(x, second))
			oauthTestExchange(t, o, session, "", &Policy{})
			_, err = read[incomingRefreshFamily](ctx, s, s.db, "owner", oauthRefreshKind, id)
			checkAccountErr(t, err, ErrNotFound)
			_, err = s.Grant(ctx, "owner", g.ID)
			checkAccountErr(t, err, nil)
		})
	}
}

func TestIncomingOAuthRefreshProtectedLink(t *testing.T) {
	for _, driver := range []string{"sqlite", "postgres"} {
		t.Run(driver, func(t *testing.T) {
			ctx := t.Context()
			s, o := oauthTestService(t, storageConfig(t, driver), oauthTestClients())
			save := func(owner string, g Grant) Grant {
				t.Helper()
				got, err := s.SaveGrant(ctx, owner, g)
				checkAccountErr(t, err, nil)
				return got
			}
			session := oauthTestSession(t, s, "owner")
			oauthTestSession(t, s, "foreign")
			link := save("owner", Grant{Name: "owned", Kind: "link", Protected: true})
			foreign := save("foreign", Grant{Name: "foreign", Kind: "link", Protected: true})
			x := oauthTestExchange(t, o, session, link.Secret, nil)
			pair, err := o.RedeemCodeWithRefresh(ctx, x)
			checkAccountErr(t, err, nil)
			g := oauthTestCheckAccess(t, o, link.Secret, pair.AccessToken, nil)
			q := oauthTestRefreshRequest(x, pair)
			bad := q
			bad.Resource = oauthTestOrigin + "/mcp/" + foreign.Secret
			oauthTestDenyRefresh(t, o, bad)
			link.Disabled = true
			link = save("owner", link)
			oauthTestDenyRefresh(t, o, q)
			link.Disabled, link.Protected = false, false
			link = save("owner", link)
			oauthTestDenyRefresh(t, o, q)
			link.Protected, link.Policy.All = true, true
			save("owner", link)
			g.Disabled = true
			g = save("owner", g)
			oauthTestDenyRefresh(t, o, q)
			g.Disabled = false
			save("owner", g)
			_, err = s.db.ExecContext(ctx, "UPDATE bridge_accounts SET blocked=TRUE WHERE id=$1", "owner")
			checkAccountErr(t, err, nil)
			oauthTestDenyRefresh(t, o, q)
			_, err = s.db.ExecContext(ctx, "UPDATE bridge_accounts SET blocked=FALSE WHERE id=$1", "owner")
			checkAccountErr(t, err, nil)
			renewed, err := o.Refresh(ctx, q)
			checkAccountErr(t, err, nil)
			if live := oauthTestCheckAccess(t, o, link.Secret, renewed.AccessToken, nil); live.ID != g.ID || !live.Policy.All {
				t.Fatal("renewed link token did not follow live policy")
			}
			checkAccountErr(t, s.RevokeIncomingOAuthGrant(ctx, "owner", g.ID), nil)
			oauthTestDenyRefresh(t, o, oauthTestRefreshRequest(x, renewed))
			oauthTestCheckAccess(t, o, link.Secret, pair.AccessToken, ErrDenied)
			oauthTestCheckAccess(t, o, link.Secret, renewed.AccessToken, ErrDenied)
		})
	}
}

func TestIncomingOAuthRefreshCompetingRequests(t *testing.T) {
	for _, driver := range []string{"sqlite", "postgres"} {
		t.Run(driver, func(t *testing.T) {
			cfg := storageConfig(t, driver)
			s, o := oauthTestService(t, cfg, oauthTestClients())
			_, other := oauthTestService(t, cfg, oauthTestClients())
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			session := oauthTestSession(t, s, "owner")
			type attempt struct {
				pair IncomingOAuthTokens
				err  error
			}
			compete := func(run func(*IncomingOAuth) (IncomingOAuthTokens, error)) IncomingOAuthTokens {
				t.Helper()
				start := make(chan struct{})
				results := make(chan attempt, 2)
				for _, service := range []*IncomingOAuth{o, other} {
					go func() {
						<-start
						pair, err := run(service)
						results <- attempt{pair, err}
					}()
				}
				close(start)
				var winner IncomingOAuthTokens
				for range 2 {
					result := <-results
					if result.err != nil {
						checkAccountErr(t, result.err, ErrDenied)
						if result.pair != (IncomingOAuthTokens{}) {
							t.Fatal("failed request returned credentials")
						}
						continue
					}
					if winner != (IncomingOAuthTokens{}) {
						t.Fatal("two competing requests succeeded")
					}
					winner = result.pair
				}
				if winner.AccessToken == "" || winner.RefreshToken == "" {
					t.Fatal("no complete pair issued")
				}
				return winner
			}
			x := oauthTestExchange(t, o, session, "", &Policy{})
			losingFamily := compete(func(service *IncomingOAuth) (IncomingOAuthTokens, error) {
				return service.RedeemCodeWithRefresh(ctx, x)
			})
			oauthTestCheckAccess(t, o, "", losingFamily.AccessToken, ErrDenied)
			oauthTestDenyRefresh(t, o, oauthTestRefreshRequest(x, losingFamily))
			x = oauthTestExchange(t, o, session, "", &Policy{})
			first, err := o.RedeemCodeWithRefresh(ctx, x)
			checkAccountErr(t, err, nil)
			initial := oauthTestRefreshRequest(x, first)
			second := compete(func(service *IncomingOAuth) (IncomingOAuthTokens, error) {
				return service.Refresh(ctx, initial)
			})
			for _, pair := range []IncomingOAuthTokens{first, second} {
				oauthTestCheckAccess(t, o, "", pair.AccessToken, ErrDenied)
				oauthTestDenyRefresh(t, o, oauthTestRefreshRequest(x, pair))
			}
		})
	}
}

func TestIncomingOAuthRefreshSQLiteBusyTimeout(t *testing.T) {
	for _, tc := range []struct {
		name, pragma string
		want         int
	}{
		{name: "plain", want: 5000},
		{name: "zero", pragma: "busy_timeout(0)", want: 5000},
		{name: "configured", pragma: "busy_timeout(1234)", want: 1234},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := storageConfig(t, "sqlite")
			if tc.pragma != "" {
				cfg.DSN = "file:" + cfg.DSN + "?_pragma=" + tc.pragma
			}
			s, _ := oauthTestService(t, cfg, oauthTestClients())
			var timeout int
			err := s.db.QueryRowContext(t.Context(), "PRAGMA busy_timeout").Scan(&timeout)
			checkAccountErr(t, err, nil)
			if timeout != tc.want {
				t.Fatalf("busy_timeout = %d, want %d", timeout, tc.want)
			}
		})
	}
}

func TestIncomingOAuthRefreshCodeReplayAfterInitialAccessExpiry(t *testing.T) {
	for _, driver := range []string{"sqlite", "postgres"} {
		t.Run(driver, func(t *testing.T) {
			ctx := t.Context()
			s, o := oauthTestService(t, storageConfig(t, driver), oauthTestClients())
			x := oauthTestExchange(t, o, oauthTestSession(t, s, "owner"), "", &Policy{})
			first, err := o.RedeemCodeWithRefresh(ctx, x)
			checkAccountErr(t, err, nil)
			_, err = s.db.ExecContext(ctx, "UPDATE bridge_tickets SET expires=0 WHERE digest=$1", digest(first.AccessToken))
			checkAccountErr(t, err, nil)
			second, err := o.Refresh(ctx, oauthTestRefreshRequest(x, first))
			checkAccountErr(t, err, nil)
			if pair, err := o.RedeemCodeWithRefresh(ctx, x); pair != (IncomingOAuthTokens{}) || err != ErrDenied {
				t.Fatal("verified code replay should return only the denial")
			}
			oauthTestCheckAccess(t, o, "", second.AccessToken, ErrDenied)
			oauthTestDenyRefresh(t, o, oauthTestRefreshRequest(x, second))
		})
	}
}

func TestIncomingOAuthRefreshCodeReplayWaitsForExtendedTicket(t *testing.T) {
	cfg := storageConfig(t, "postgres")
	s, o := oauthTestService(t, cfg, oauthTestClients())
	_, other := oauthTestService(t, cfg, oauthTestClients())
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	x := oauthTestExchange(t, o, oauthTestSession(t, s, "owner"), "", &Policy{})
	pair, err := o.RedeemCodeWithRefresh(ctx, x)
	checkAccountErr(t, err, nil)
	codeID := digest(x.Code)
	_, err = s.db.ExecContext(ctx, "UPDATE bridge_tickets SET expires=0 WHERE digest=$1", codeID)
	checkAccountErr(t, err, nil)
	tx, err := s.db.BeginTx(ctx, nil)
	checkAccountErr(t, err, nil)
	defer tx.Rollback()
	// Model a redemption extending the deadline before commit while outside
	// the transaction the original code has already reached its cutoff.
	_, err = tx.ExecContext(ctx, "UPDATE bridge_accounts SET blocked=blocked WHERE id='owner'")
	checkAccountErr(t, err, nil)
	_, err = tx.ExecContext(ctx, "UPDATE bridge_tickets SET expires=$1 WHERE digest=$2", time.Now().Add(time.Hour).Unix(), codeID)
	checkAccountErr(t, err, nil)
	done := make(chan error, 1)
	go func() {
		_, err := other.RedeemCodeWithRefresh(ctx, x)
		done <- err
	}()
	oauthTestWaitForPostgresLock(t, ctx, tx, done)
	checkAccountErr(t, tx.Commit(), nil)
	checkAccountErr(t, <-done, ErrDenied)
	oauthTestCheckAccess(t, o, "", pair.AccessToken, ErrDenied)
	oauthTestDenyRefresh(t, o, oauthTestRefreshRequest(x, pair))
}

func TestIncomingOAuthRefreshCodeChecksExpiryAfterTicketLock(t *testing.T) {
	cfg := storageConfig(t, "postgres")
	s, o := oauthTestService(t, cfg, oauthTestClients())
	_, other := oauthTestService(t, cfg, oauthTestClients())
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	x := oauthTestExchange(t, o, oauthTestSession(t, s, "owner"), "", &Policy{})
	codeID := digest(x.Code)
	expires := time.Now().Add(2 * time.Second).Truncate(time.Second)
	_, err := s.db.ExecContext(ctx, "UPDATE bridge_tickets SET expires=$1 WHERE digest=$2", expires.Unix(), codeID)
	checkAccountErr(t, err, nil)
	tx, err := s.db.BeginTx(ctx, nil)
	checkAccountErr(t, err, nil)
	defer tx.Rollback()
	_, err = tx.ExecContext(ctx, "UPDATE bridge_tickets SET expires=expires WHERE digest=$1", codeID)
	checkAccountErr(t, err, nil)
	done := make(chan error, 1)
	result := make(chan IncomingOAuthTokens, 1)
	go func() {
		pair, err := other.RedeemCodeWithRefresh(ctx, x)
		result <- pair
		done <- err
	}()
	oauthTestWaitForPostgresLock(t, ctx, tx, done)
	timer := time.NewTimer(time.Until(expires))
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	checkAccountErr(t, tx.Rollback(), nil)
	checkAccountErr(t, <-done, ErrDenied)
	if <-result != (IncomingOAuthTokens{}) {
		t.Fatal("expired code returned credentials")
	}
}

func TestIncomingOAuthRefreshWaitsForGrantAndLinkWrites(t *testing.T) {
	for _, action := range []string{"cabinet-revoke", "disable-link"} {
		t.Run(action, func(t *testing.T) {
			cfg := storageConfig(t, "postgres")
			s, o := oauthTestService(t, cfg, oauthTestClients())
			_, other := oauthTestService(t, cfg, oauthTestClients())
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			session := oauthTestSession(t, s, "owner")
			link, err := s.SaveGrant(ctx, "owner", Grant{Name: "Protected", Kind: "link", Protected: true})
			checkAccountErr(t, err, nil)
			x := oauthTestExchange(t, o, session, link.Secret, nil)
			pair, err := o.RedeemCodeWithRefresh(ctx, x)
			checkAccountErr(t, err, nil)
			g := oauthTestCheckAccess(t, o, link.Secret, pair.AccessToken, nil)
			tx, err := s.db.BeginTx(ctx, nil)
			checkAccountErr(t, err, nil)
			defer tx.Rollback()
			if action == "cabinet-revoke" {
				_, err = s.lockGrant(ctx, tx, "owner", g.ID)
				checkAccountErr(t, err, nil)
				checkAccountErr(t, remove(ctx, tx, "owner", "grant", g.ID), nil)
			} else {
				link, err = s.lockGrant(ctx, tx, "owner", link.ID)
				checkAccountErr(t, err, nil)
				link.Disabled = true
				checkAccountErr(t, s.store(ctx, tx, "owner", "grant", link.ID, link.Secret, link), nil)
			}
			started := make(chan error, 1)
			result := make(chan IncomingOAuthTokens, 1)
			go func() {
				pair, err := other.Refresh(ctx, oauthTestRefreshRequest(x, pair))
				result <- pair
				started <- err
			}()
			oauthTestWaitForPostgresLock(t, ctx, tx, started)
			checkAccountErr(t, tx.Commit(), nil)
			checkAccountErr(t, <-started, ErrDenied)
			if <-result != (IncomingOAuthTokens{}) {
				t.Fatal("refresh exposed credentials after concurrent revocation")
			}
			oauthTestCheckAccess(t, o, link.Secret, pair.AccessToken, ErrDenied)
		})
	}
}
