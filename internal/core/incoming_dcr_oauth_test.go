package core

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestIncomingDCROAuthLifecycle(t *testing.T) {
	for _, driver := range []string{"sqlite", "postgres"} {
		t.Run(driver, func(t *testing.T) {
			ctx := t.Context()
			cfg := storageConfig(t, driver)
			s := openDCRTestCore(t, cfg)
			o := newDCRTestOAuth(t, s, oauthTestOrigin)
			checkAccountErr(t, o.SetIncomingDCREnabled(ctx, true), nil)
			session := oauthTestSession(t, s, "owner")
			outsider := oauthTestSession(t, s, "outsider")
			common := o.origin + "/mcp"
			link, err := s.SaveGrant(ctx, "owner", Grant{Name: "Link", Kind: "link", Protected: true, Policy: Policy{All: true}})
			checkAccountErr(t, err, nil)
			register := func(refresh bool) IncomingDCRClient {
				t.Helper()
				body := dcrTestBody
				if refresh {
					body = strings.Replace(body, "{", `{"grant_types":["authorization_code","refresh_token"],`, 1)
				}
				client, err := o.RegisterIncomingDCRClient(ctx, []byte(body))
				checkAccountErr(t, err, nil)
				return client
			}
			makeRequest := func(client IncomingDCRClient, resource string) IncomingOAuthRequest {
				t.Helper()
				q := oauthTestRequest()
				q.ClientID, q.RedirectURI, q.Resource = client.ID, client.RedirectURIs[0], resource
				generation, err := o.BindAuthorization(ctx, q)
				checkAccountErr(t, err, nil)
				if generation != client.ID {
					t.Fatal("DCR authorization did not bind the registration")
				}
				q.DCR = &IncomingDCRBinding{Issuer: o.origin, ClientID: generation}
				return q
			}
			newCode := func(q IncomingOAuthRequest, policy *Policy) IncomingOAuthExchange {
				t.Helper()
				consent, err := o.BeginConsent(ctx, session, q)
				checkAccountErr(t, err, nil)
				_, err = o.Consent(ctx, outsider, consent)
				checkAccountErr(t, err, ErrDenied)
				decision, err := o.DecideConsent(ctx, session, consent, true, policy)
				checkAccountErr(t, err, nil)
				return IncomingOAuthExchange{
					ClientID: q.ClientID, Code: decision.Code, RedirectURI: q.RedirectURI, Resource: q.Resource, Verifier: oauthTestVerifier,
				}
			}
			active := func(client IncomingDCRClient) IncomingDCRClient {
				t.Helper()
				got, err := o.activeIncomingDCRClient(ctx, s.db, client.ID, time.Now())
				checkAccountErr(t, err, nil)
				return got
			}

			accessOnly := register(false)
			request := makeRequest(accessOnly, common)
			bad := request
			bad.RedirectURI += "?extra=1"
			_, err = o.BindAuthorization(ctx, bad)
			checkAccountErr(t, err, ErrIncomingOAuthClient)
			q := newCode(request, &Policy{All: true})
			wrong := q
			wrong.Resource += "/" + link.Secret
			oauthTestCheckDeniedExchange(t, o, wrong)
			if !active(accessOnly).UsedAt.IsZero() {
				t.Fatal("wrong resource marked registration used")
			}
			only, err := o.RedeemCodeWithRefresh(ctx, q)
			checkAccountErr(t, err, nil)
			firstUse := active(accessOnly).UsedAt
			if only.RefreshToken != "" || firstUse.IsZero() {
				t.Fatal("first exchange must mark use and only issue access")
			}
			if grant := oauthTestCheckAccess(t, o, "", only.AccessToken, nil); !grant.DCR.matches(request.DCR) || !grant.Policy.All {
				t.Fatal("DCR grant lost its binding or approved policy")
			}
			wrong = q
			wrong.ClientID += "-wrong"
			oauthTestCheckDeniedExchange(t, o, wrong)
			oauthTestCheckAccess(t, o, "", only.AccessToken, nil)

			expired := register(false)
			expiredRequest := makeRequest(expired, common)
			expiredCode := newCode(expiredRequest, &Policy{})
			dcrTestExec(t, s.db, "UPDATE bridge_incoming_dcr_clients SET issued_at=$1 WHERE client_id=$2",
				time.Now().Add(-incomingDCRUnusedTTL).Unix(), expired.ID)
			_, err = o.BindAuthorization(ctx, expiredRequest)
			checkAccountErr(t, err, ErrIncomingOAuthClient)
			oauthTestCheckDeniedExchange(t, o, expiredCode)

			client := register(true)
			linked := makeRequest(client, common+"/"+link.Secret)
			_, err = o.BeginConsent(ctx, outsider, linked)
			checkAccountErr(t, err, ErrDenied)
			exchange := newCode(linked, nil)
			// Fail the first-use write after token/grant inserts. They and the
			// extended code ticket must roll back, allowing the same code to retry.
			dcrTestExec(t, s.db, "CREATE UNIQUE INDEX dcr_test_one_used ON bridge_incoming_dcr_clients ((1)) WHERE used_at IS NOT NULL")
			got, err := o.RedeemCodeWithRefresh(ctx, exchange)
			if err == nil || got.AccessToken != "" || !active(client).UsedAt.IsZero() {
				t.Fatal("failed first-use write exposed a token or used_at")
			}
			grants, err := s.Grants(ctx, "owner")
			checkAccountErr(t, err, nil)
			if len(grants) != 2 {
				t.Fatal("failed first-use write left an OAuth grant")
			}
			dcrTestExec(t, s.db, "DROP INDEX dcr_test_one_used")
			pair, err := o.RedeemCodeWithRefresh(ctx, exchange)
			checkAccountErr(t, err, nil)
			if pair.RefreshToken == "" {
				t.Fatal("refresh-enabled registration did not receive a refresh token")
			}
			grant := oauthTestCheckAccess(t, o, link.Secret, pair.AccessToken, nil)
			oauthTestCheckAccess(t, o, "", pair.AccessToken, ErrDenied)
			link.Policy.All = false
			_, err = s.SaveGrant(ctx, "owner", link)
			checkAccountErr(t, err, nil)
			if got := oauthTestCheckAccess(t, o, link.Secret, pair.AccessToken, nil); got.Policy.All {
				t.Fatal("DCR changed the source of the protected link policy")
			}
			refresh := oauthTestRefreshRequest(exchange, pair)
			rotated, err := o.Refresh(ctx, refresh)
			checkAccountErr(t, err, nil)
			wrongRefresh := refresh
			wrongRefresh.Resource = common
			oauthTestDenyRefresh(t, o, wrongRefresh)
			wrongRefresh = refresh
			wrongRefresh.ClientID = accessOnly.ID
			oauthTestDenyRefresh(t, o, wrongRefresh)
			oauthTestCheckAccess(t, o, link.Secret, rotated.AccessToken, nil)
			oauthTestDenyRefresh(t, o, refresh)
			oauthTestCheckAccess(t, o, link.Secret, rotated.AccessToken, ErrDenied)
			_, err = s.Grant(ctx, "owner", grant.ID)
			checkAccountErr(t, err, ErrNotFound)
			if !active(accessOnly).UsedAt.Equal(firstUse) || active(client).UsedAt.IsZero() {
				t.Fatal("rotation or replay changed first-use evidence")
			}

			pending, err := o.BeginConsent(ctx, session, linked)
			checkAccountErr(t, err, nil)
			exchange = newCode(linked, nil)
			pair, err = o.RedeemCodeWithRefresh(ctx, exchange)
			checkAccountErr(t, err, nil)
			grant = oauthTestCheckAccess(t, o, link.Secret, pair.AccessToken, nil)
			unredeemed := newCode(linked, nil)
			otherCore := openDCRTestCore(t, cfg)
			checkAccountErr(t, otherCore.RevokeIncomingDCRClient(ctx, client.ID), nil)
			_, err = o.Consent(ctx, session, pending)
			checkAccountErr(t, err, ErrIncomingOAuthClient)
			oauthTestCheckDeniedExchange(t, o, unredeemed)
			oauthTestCheckDeniedExchange(t, o, exchange)
			oauthTestDenyRefresh(t, o, oauthTestRefreshRequest(exchange, pair))
			oauthTestCheckAccess(t, o, link.Secret, pair.AccessToken, ErrDenied)
			_, err = s.Grant(ctx, "owner", grant.ID)
			checkAccountErr(t, err, nil)

			checkAccountErr(t, o.SetIncomingDCREnabled(ctx, false), nil)
			static := newDCRTestOAuth(t, s, oauthTestOrigin, IncomingOAuthClient{ID: client.ID, Name: "Static fixture", RedirectURIs: client.RedirectURIs})
			oauthTestCheckDeniedExchange(t, static, unredeemed)
			oauthTestDenyRefresh(t, static, oauthTestRefreshRequest(exchange, pair))
			oauthTestCheckAccess(t, static, link.Secret, pair.AccessToken, ErrDenied)
			staticRequest := linked
			staticRequest.DCR = nil
			marker, err := static.BindAuthorization(ctx, staticRequest)
			checkAccountErr(t, err, nil)
			if marker != "" {
				t.Fatal("reserved-format static client did not keep its static binding")
			}
			legacyPair, err := static.RedeemCodeWithRefresh(ctx, newCodeForService(t, static, session, staticRequest))
			checkAccountErr(t, err, nil)
			if legacyPair.RefreshToken == "" {
				t.Fatal("static client lost its refresh profile")
			}
			oauthTestCheckAccess(t, static, link.Secret, legacyPair.AccessToken, nil)
		})
	}
}

func newCodeForService(t *testing.T, o *IncomingOAuth, session string, q IncomingOAuthRequest) IncomingOAuthExchange {
	t.Helper()
	consent, err := o.BeginConsent(t.Context(), session, q)
	checkAccountErr(t, err, nil)
	decision, err := o.DecideConsent(t.Context(), session, consent, true, nil)
	checkAccountErr(t, err, nil)
	return IncomingOAuthExchange{ClientID: q.ClientID, Code: decision.Code, RedirectURI: q.RedirectURI, Resource: q.Resource, Verifier: oauthTestVerifier}
}

func TestIncomingDCROAuthPostgresDisableWhileIssuing(t *testing.T) {
	cfg := storageConfig(t, "postgres")
	store := openDCRTestCore(t, cfg)
	registry := openDCRTestCore(t, cfg)
	o := newDCRTestOAuth(t, store, oauthTestOrigin)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	checkAccountErr(t, o.SetIncomingDCREnabled(ctx, true), nil)
	client, err := o.RegisterIncomingDCRClient(ctx, []byte(dcrTestBody))
	checkAccountErr(t, err, nil)
	session := oauthTestSession(t, store, "owner")
	link, err := store.SaveGrant(ctx, "owner", Grant{Name: "Link", Kind: "link", Protected: true})
	checkAccountErr(t, err, nil)
	q := oauthTestRequest()
	q.ClientID, q.RedirectURI = client.ID, client.RedirectURIs[0]
	q.Resource = o.origin + "/mcp/" + link.Secret
	q.DCR = &IncomingDCRBinding{Issuer: o.origin, ClientID: client.ID}
	exchange := newCodeForService(t, o, session, q)
	tx, err := registry.db.BeginTx(ctx, nil)
	checkAccountErr(t, err, nil)
	defer tx.Rollback()
	checkAccountErr(t, lockIncomingDCR(ctx, tx), nil)
	done := make(chan error, 1)
	go func() {
		_, err := o.RedeemCodeWithRefresh(ctx, exchange)
		done <- err
	}()
	oauthTestWaitForPostgresLock(t, ctx, tx, done)
	_, err = tx.ExecContext(ctx, "DELETE FROM bridge_incoming_dcr_issuers WHERE issuer=$1", o.origin)
	checkAccountErr(t, err, nil)
	checkAccountErr(t, tx.Commit(), nil)
	checkAccountErr(t, <-done, ErrDenied)
	grants, err := store.Grants(ctx, "owner")
	checkAccountErr(t, err, nil)
	if len(grants) != 1 || grants[0].ID != link.ID {
		t.Fatal("exchange committed a grant after disable")
	}
}
