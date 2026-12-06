package core

import (
	"encoding/base64"
	"errors"
	"testing"
	"time"
)

func TestIncomingCIMDRefreshConcurrency(t *testing.T) {
	for _, driver := range []string{"sqlite", "postgres"} {
		t.Run(driver, func(t *testing.T) {
			cfg := storageConfig(t, driver)
			s, oauth := oauthTestService(t, cfg, oauthTestClients())
			ctx := t.Context()
			session := oauthTestSession(t, s, "owner")
			second, err := OpenExisting(ctx, cfg)
			checkAccountErr(t, err, nil)
			defer second.Close()
			other, err := second.NewIncomingOAuth(oauthTestOrigin, oauthTestClients())
			checkAccountErr(t, err, nil)
			q := oauthTestRequest()
			q.ClientID = "https://publisher.fixture.domain.com/metadata.json"
			expected, err := s.ObserveIncomingCIMD(ctx, oauthTestOrigin, q.ClientID)
			checkAccountErr(t, err, nil)
			pin, err := s.ApproveIncomingCIMD(ctx, expected, IncomingCIMDPin{
				Origin: oauthTestOrigin, ClientID: q.ClientID, ClientName: "Pinned", Refresh: true,
				RedirectURIs: []string{q.RedirectURI}, ExpiresAt: time.Now().Add(time.Minute),
			})
			checkAccountErr(t, err, nil)
			q.CIMDGeneration = pin.Generation
			issue := func() IncomingOAuthTokens {
				t.Helper()
				pending, err := oauth.BeginConsent(ctx, session, q)
				checkAccountErr(t, err, nil)
				decision, err := oauth.DecideConsent(ctx, session, pending, true, &Policy{All: true})
				checkAccountErr(t, err, nil)
				pair, err := oauth.RedeemCodeWithRefresh(ctx, IncomingOAuthExchange{
					ClientID: q.ClientID, Resource: q.Resource, RedirectURI: q.RedirectURI,
					Code: decision.Code, Verifier: oauthTestVerifier,
				})
				checkAccountErr(t, err, nil)
				return pair
			}
			legacy, err := oauth.RedeemCodeWithRefresh(ctx, oauthTestExchange(t, oauth, session, "", &Policy{}))
			checkAccountErr(t, err, nil)
			pair := issue()
			for _, row := range []struct {
				token, kind string
				openLegacy  bool
			}{
				{legacy.RefreshToken, oauthRefreshKind, true},
				{pair.RefreshToken, oauthCIMDRefreshKind, false},
			} {
				sealed, err := base64.RawURLEncoding.DecodeString(row.token)
				checkAccountErr(t, err, nil)
				_, legacyErr := s.aead.Open(nil, nil, sealed, []byte("oauth-refresh\x00"+oauthTestOrigin))
				claims, kind, err := oauth.openIncomingRefresh(row.token)
				checkAccountErr(t, err, nil)
				var ticketKind string
				err = s.db.QueryRowContext(ctx, "SELECT kind FROM bridge_tickets WHERE digest=$1", incomingRefreshID(kind, claims.GrantID)).Scan(&ticketKind)
				checkAccountErr(t, err, nil)
				if (legacyErr == nil) != row.openLegacy || kind != row.kind || ticketKind != row.kind {
					t.Fatal("refresh crossed the legacy protection domain")
				}
				if !row.openLegacy {
					var exists bool
					err := s.db.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM bridge_tickets WHERE digest=$1 AND kind=$2)",
						incomingRefreshID(oauthRefreshKind, claims.GrantID), oauthRefreshKind).Scan(&exists)
					checkAccountErr(t, err, nil)
					if exists {
						t.Fatal("CIMD became visible to the legacy refresh lookup")
					}
				}
			}
			expected, err = second.ObserveIncomingCIMD(ctx, oauthTestOrigin, q.ClientID)
			checkAccountErr(t, err, nil)
			renewed, err := second.RenewIncomingCIMD(ctx, expected, time.Now().Add(time.Hour))
			checkAccountErr(t, err, nil)
			request := IncomingOAuthRefresh{ClientID: q.ClientID, Resource: q.Resource, RefreshToken: pair.RefreshToken}
			rotated, err := other.Refresh(ctx, request)
			checkAccountErr(t, err, nil)
			claims, kind, err := other.openIncomingRefresh(rotated.RefreshToken)
			checkAccountErr(t, err, nil)
			family, err := read[incomingRefreshFamily](ctx, second, second.db, claims.Owner, kind, incomingRefreshID(kind, claims.GrantID))
			checkAccountErr(t, err, nil)
			if renewed.Generation != pin.Generation || family.ExpiresAt != pin.ExpiresAt.Unix() || rotated.ExpiresAt.After(pin.ExpiresAt) {
				t.Fatal("renewing a pin extended the initial family")
			}
			request.RefreshToken = rotated.RefreshToken
			type refreshResult struct {
				pair IncomingOAuthTokens
				err  error
			}
			run := func(o *IncomingOAuth, q IncomingOAuthRefresh, start <-chan struct{}, out chan<- refreshResult) {
				<-start
				pair, err := o.Refresh(ctx, q)
				out <- refreshResult{pair, err}
			}
			start, out := make(chan struct{}), make(chan refreshResult, 2)
			go run(oauth, request, start, out)
			go run(other, request, start, out)
			close(start)
			var winner IncomingOAuthTokens
			var successes, denials int
			for range 2 {
				result := <-out
				switch {
				case result.err == nil:
					successes++
					winner = result.pair
				case errors.Is(result.err, ErrDenied):
					denials++
				default:
					t.Fatal("unexpected concurrent refresh failure", result.err)
				}
			}
			if successes != 1 || denials != 1 || winner.AccessToken == "" {
				t.Fatal("concurrent refresh did not produce one exchange and one replay")
			}
			for _, bearer := range []string{pair.AccessToken, rotated.AccessToken, winner.AccessToken} {
				oauthTestCheckAccess(t, other, "", bearer, ErrDenied)
			}

			pair = issue()
			request.RefreshToken = pair.RefreshToken
			expected, err = second.ObserveIncomingCIMD(ctx, oauthTestOrigin, q.ClientID)
			checkAccountErr(t, err, nil)
			start, out = make(chan struct{}), make(chan refreshResult, 1)
			go run(oauth, request, start, out)
			close(start)
			checkAccountErr(t, second.RevokeIncomingCIMD(ctx, expected), nil)
			result := <-out
			if result.err != nil && !errors.Is(result.err, ErrDenied) {
				t.Fatal("unexpected refresh/revoke failure", result.err)
			}
			oauthTestDenyRefresh(t, other, request)
			oauthTestCheckAccess(t, other, "", pair.AccessToken, ErrDenied)
			if result.pair.AccessToken != "" {
				oauthTestCheckAccess(t, other, "", result.pair.AccessToken, ErrDenied)
			}
			// A static family still rotates after the last CIMD pin is revoked.
			_, err = oauth.Refresh(ctx, IncomingOAuthRefresh{
				ClientID: oauthTestRequest().ClientID, Resource: oauthTestRequest().Resource, RefreshToken: legacy.RefreshToken,
			})
			checkAccountErr(t, err, nil)
		})
	}
}

func TestIncomingCIMDRecordKindsAndAccess(t *testing.T) {
	for _, driver := range []string{"sqlite", "postgres"} {
		t.Run(driver, func(t *testing.T) {
			cfg := storageConfig(t, driver)
			s, static := oauthTestService(t, cfg, oauthTestClients())
			ctx := t.Context()
			session := oauthTestSession(t, s, "owner")
			staticPair, err := static.RedeemCodeWithRefresh(ctx, oauthTestExchange(t, static, session, "", &Policy{}))
			checkAccountErr(t, err, nil)
			if staticPair.RefreshToken == "" {
				t.Fatal("static client lost refresh")
			}
			cimd, err := s.NewIncomingOAuth(oauthTestOrigin, nil)
			checkAccountErr(t, err, nil)
			q := oauthTestRequest()
			q.ClientID = "https://publisher.fixture.domain.com/metadata.json"
			conflicting, err := s.NewIncomingOAuth(oauthTestOrigin, []IncomingOAuthClient{
				{ID: q.ClientID, Name: "Existing static client", RedirectURIs: []string{q.RedirectURI}},
			})
			checkAccountErr(t, err, nil)
			_, err = conflicting.BindAuthorization(ctx, q)
			checkAccountErr(t, err, nil)
			expected, err := s.ObserveIncomingCIMD(ctx, oauthTestOrigin, q.ClientID)
			checkAccountErr(t, err, nil)
			pin, err := s.ApproveIncomingCIMD(ctx, expected, IncomingCIMDPin{
				Origin: oauthTestOrigin, ClientID: q.ClientID, ClientName: "Pinned",
				RedirectURIs: []string{q.RedirectURI}, ExpiresAt: time.Now().Add(time.Minute),
			})
			checkAccountErr(t, err, nil)
			q.CIMDGeneration, err = cimd.BindAuthorization(ctx, q)
			checkAccountErr(t, err, nil)
			if q.CIMDGeneration != pin.Generation {
				t.Fatal("authorize did not bind its current generation")
			}
			if _, err := conflicting.BindAuthorization(ctx, q); !errors.Is(err, ErrDenied) {
				t.Fatal("late collision was resolved through one source", err)
			}
			pending, err := cimd.BeginConsent(ctx, session, q)
			checkAccountErr(t, err, nil)
			decision, err := cimd.DecideConsent(ctx, session, pending, true, &Policy{All: true})
			checkAccountErr(t, err, nil)
			exchange := IncomingOAuthExchange{
				ClientID: q.ClientID, Code: decision.Code, RedirectURI: q.RedirectURI, Resource: q.Resource, Verifier: oauthTestVerifier,
			}
			pair, err := cimd.RedeemCodeWithRefresh(ctx, exchange)
			checkAccountErr(t, err, nil)
			if pair.RefreshToken != "" || pair.ExpiresAt.After(pin.ExpiresAt) {
				t.Fatal("CIMD token exceeded the pin deadline or issued refresh")
			}
			for _, row := range []struct{ raw, kind, legacy string }{
				{decision.Code, oauthCIMDCodeKind, oauthCodeKind},
				{pair.AccessToken, oauthCIMDAccessKind, oauthAccessKind},
			} {
				var kind string
				err := s.db.QueryRowContext(ctx, "SELECT kind FROM bridge_tickets WHERE digest=$1", digest(row.raw)).Scan(&kind)
				checkAccountErr(t, err, nil)
				var oldLookup bool
				err = s.db.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM bridge_tickets WHERE digest=$1 AND kind=$2)", digest(row.raw), row.legacy).Scan(&oldLookup)
				checkAccountErr(t, err, nil)
				if kind != row.kind || oldLookup {
					t.Fatal("legacy kind could resolve a CIMD ticket")
				}
			}
			oauthTestCheckAccess(t, cimd, "", pair.AccessToken, nil)
			if _, _, err := conflicting.ResolveAccess(ctx, "", pair.AccessToken); !errors.Is(err, ErrDenied) {
				t.Fatal("CIMD bearer survived a late static collision", err)
			}
			if _, _, err := cimd.ResolveAccess(ctx, "", staticPair.AccessToken); !errors.Is(err, ErrDenied) {
				t.Fatal("CIMD re-enabled the bearer of a disabled static catalog", err)
			}
			oauthTestCheckAccess(t, static, "", staticPair.AccessToken, nil)

			// A second operator process revokes the exact generation. A fresh
			// code and an already issued bearer must both observe the revocation.
			pending, err = cimd.BeginConsent(ctx, session, q)
			checkAccountErr(t, err, nil)
			decision, err = cimd.DecideConsent(ctx, session, pending, true, &Policy{})
			checkAccountErr(t, err, nil)
			op, err := OpenExisting(ctx, cfg)
			checkAccountErr(t, err, nil)
			defer op.Close()
			expected, err = op.ObserveIncomingCIMD(ctx, oauthTestOrigin, q.ClientID)
			checkAccountErr(t, err, nil)
			exchange.Code = decision.Code
			type redemption struct {
				tokens IncomingOAuthTokens
				err    error
			}
			redeemed := make(chan redemption, 1)
			go func() {
				result, err := cimd.RedeemCodeWithRefresh(ctx, exchange)
				redeemed <- redemption{result, err}
			}()
			checkAccountErr(t, op.RevokeIncomingCIMD(ctx, expected), nil)
			latest := <-redeemed
			if latest.err != nil && !errors.Is(latest.err, ErrDenied) {
				t.Fatal("concurrent code exchange failed outside authorization", latest.err)
			}
			for _, token := range []string{pair.AccessToken, latest.tokens.AccessToken} {
				if token != "" {
					oauthTestCheckAccess(t, cimd, "", token, ErrDenied)
				}
			}
			oauthTestCheckDeniedExchange(t, cimd, exchange)
		})
	}
}
