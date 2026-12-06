package core

import (
	"context"
	"database/sql"
	"strings"
	"testing"
	"time"
)

const (
	oauthTestOrigin   = "https://bridge.example"
	oauthTestRedirect = "https://client.example/callback?tenant=fixture"
)

func oauthTestClients() []IncomingOAuthClient {
	return []IncomingOAuthClient{{ID: "client", Name: "Fixture client", RedirectURIs: []string{oauthTestRedirect}}}
}

func oauthTestRequest() IncomingOAuthRequest {
	return IncomingOAuthRequest{
		ClientID: "client", RedirectURI: oauthTestRedirect, Resource: oauthTestOrigin + "/mcp",
		ChallengeMethod: "S256", Challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
		State: "fixture state & =",
	}
}

func oauthTestSession(t *testing.T, s *Core, owner string) string {
	t.Helper()
	ctx := context.Background()
	var session string
	err := s.write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, "INSERT INTO bridge_accounts(id,login,password,admin,blocked) VALUES($1,$1,'unused',FALSE,FALSE) ON CONFLICT DO NOTHING", owner)
		if err != nil {
			return err
		}
		session, err = ticket(ctx, tx, "session", owner, time.Hour)
		return err
	})
	checkAccountErr(t, err, nil)
	return session
}

func TestIncomingOAuthClientConfig(t *testing.T) {
	s := new(Core)
	for _, origin := range []string{
		"", "http://bridge.example", oauthTestOrigin + "/", oauthTestOrigin + "?nested", "https://bridge.example:0",
		"https://user@bridge.example", "https://[example.com]", "https://::1", "https://Bridge.Example",
		oauthTestOrigin + ":443", oauthTestOrigin + ":08443", "https://[0:0:0:0:0:0:0:1]", "https://127.0.0.1.",
	} {
		_, err := s.NewIncomingOAuth(origin, oauthTestClients())
		checkAccountErr(t, err, ErrInvalid)
	}
	for _, redirect := range []string{
		"//client.example/callback", "http://client.example/callback", "http://localhost.example/callback",
		"https://user@client.example/callback", "https://client.example/callback#", "https://client.example:99999/",
		"https://client.example/callback?foo=%00&st%61te=reserved", "https://client.example/callback?foo=%bad%escape",
		"https://client.example\\@attacker.example/callback", "https://client.123/callback",
		"https://0x7f000001/callback", "https://127.1/callback", "https://client.0xab/callback", "https://[::1.]/",
	} {
		clients := oauthTestClients()
		clients[0].RedirectURIs = []string{redirect}
		_, err := s.NewIncomingOAuth(oauthTestOrigin, clients)
		checkAccountErr(t, err, ErrInvalid)
	}
	clients := oauthTestClients()
	clients[0].RedirectURIs = append(clients[0].RedirectURIs,
		"http://localhost:3010/callback", "http://127.0.0.1:3000/callback", "http://[::1]:3000/callback")
	o, err := s.NewIncomingOAuth(oauthTestOrigin, clients)
	checkAccountErr(t, err, nil)
	clients[0].RedirectURIs[0] = "https://other.example/"
	_, err = o.requestClient(oauthTestRequest())
	checkAccountErr(t, err, nil)
	_, err = s.NewIncomingOAuth(oauthTestOrigin, append(clients, clients[0]))
	checkAccountErr(t, err, ErrConflict)
	for _, origin := range []string{"https://127.0.0.1:8443", "https://[::1]", "https://[::ffff:7f00:1]"} {
		_, err := s.NewIncomingOAuth(origin, oauthTestClients())
		checkAccountErr(t, err, nil)
	}
}

func TestIncomingOAuthConsentAndCode(t *testing.T) {
	for _, driver := range []string{"sqlite", "postgres"} {
		t.Run(driver, func(t *testing.T) {
			ctx := context.Background()
			s, err := Open(ctx, storageConfig(t, driver))
			checkAccountErr(t, err, nil)
			t.Cleanup(func() { s.Close() })
			o, err := s.NewIncomingOAuth(oauthTestOrigin, oauthTestClients())
			checkAccountErr(t, err, nil)
			session := oauthTestSession(t, s, "owner")
			otherSession := oauthTestSession(t, s, "owner")
			foreignSession := oauthTestSession(t, s, "foreign")
			q := oauthTestRequest()
			checkBegin := func(session string, q IncomingOAuthRequest, want error) string {
				t.Helper()
				token, err := o.BeginConsent(ctx, session, q)
				checkAccountErr(t, err, want)
				if (token == "") != (want != nil) {
					t.Fatal("unexpected consent token")
				}
				return token
			}
			decide := func(session, token string, allow bool, policy *Policy, want error) IncomingOAuthDecision {
				t.Helper()
				got, err := o.DecideConsent(ctx, session, token, allow, policy)
				checkAccountErr(t, err, want)
				if want != nil && got != (IncomingOAuthDecision{}) {
					t.Fatal("failed decision exposed redirect or code")
				}
				return got
			}
			for _, tc := range []struct {
				change func(*IncomingOAuthRequest)
				want   error
			}{
				{func(r *IncomingOAuthRequest) { r.ClientID = "unknown" }, ErrDenied},
				{func(r *IncomingOAuthRequest) { r.RedirectURI += "&other=yes" }, ErrDenied},
				{func(r *IncomingOAuthRequest) { r.Challenge += "=" }, ErrInvalid},
				{func(r *IncomingOAuthRequest) { r.Challenge = strings.Repeat("A", 42) + "B" }, ErrInvalid},
				{func(r *IncomingOAuthRequest) { r.ChallengeMethod = "plain" }, ErrInvalid},
				{func(r *IncomingOAuthRequest) { r.State = "invalid\xff" }, ErrInvalid},
				{func(r *IncomingOAuthRequest) { r.State = "invalid\n" }, ErrInvalid},
				{func(r *IncomingOAuthRequest) { r.Resource = "https://other.example/mcp" }, ErrInvalid},
				{func(r *IncomingOAuthRequest) { r.Resource += "/" }, ErrInvalid},
				{func(r *IncomingOAuthRequest) { r.Resource += "?query" }, ErrInvalid},
			} {
				bad := q
				tc.change(&bad)
				checkBegin(session, bad, tc.want)
			}
			checkBegin("", q, ErrDenied)
			token := checkBegin(session, q, nil)
			view, err := o.Consent(ctx, session, token)
			checkAccountErr(t, err, nil)
			if view.ClientName != "Fixture client" || view.RedirectURI != q.RedirectURI || view.Resource != q.Resource || view.LinkID != "" {
				t.Fatal("unexpected consent view")
			}
			for _, wrongSession := range []string{otherSession, foreignSession, "unknown"} {
				_, err := o.Consent(ctx, wrongSession, token)
				checkAccountErr(t, err, ErrDenied)
				decide(wrongSession, token, false, nil, ErrDenied)
			}
			otherOrigin, err := s.NewIncomingOAuth("https://other.example", oauthTestClients())
			checkAccountErr(t, err, nil)
			_, err = otherOrigin.Consent(ctx, session, token)
			checkAccountErr(t, err, ErrDenied)
			changed := oauthTestClients()
			changed[0].RedirectURIs[0] = "https://client.example/other"
			otherClient, err := s.NewIncomingOAuth(oauthTestOrigin, changed)
			checkAccountErr(t, err, nil)
			_, err = otherClient.DecideConsent(ctx, session, token, false, nil)
			checkAccountErr(t, err, ErrDenied)
			decide(session, token, true, nil, ErrInvalid)
			denied := decide(session, token, false, nil, nil)
			if denied.Code != "" || denied.State != q.State || denied.RedirectURI != q.RedirectURI {
				t.Fatal("unexpected denial redirect")
			}
			decide(session, token, true, &Policy{All: true}, ErrDenied)

			p := &Policy{Upstreams: map[string]Selection{"upstream": {Tools: []string{"read"}}}}
			approved := decide(session, checkBegin(session, q, nil), true, p, nil)
			p.Upstreams["upstream"] = Selection{All: true}
			if approved.Code == "" || approved.State != q.State || approved.RedirectURI != q.RedirectURI {
				t.Fatal("unexpected approval redirect")
			}
			checkStoredCode := func(code, wantLink string, q IncomingOAuthRequest) {
				t.Helper()
				id := digest(code)
				data, err := read[incomingCodeRecord](ctx, s, s.db, "owner", oauthCodeKind, id)
				checkAccountErr(t, err, nil)
				if data.ClientID != q.ClientID || data.RedirectURI != q.RedirectURI || data.Resource != q.Resource || data.Challenge != q.Challenge ||
					data.LinkID != wantLink || (data.Policy == nil) != (wantLink != "") {
					t.Fatal("unexpected code binding")
				}
				if wantLink == "" && (!data.Policy.Allows("upstream", "read") || data.Policy.Allows("upstream", "write")) {
					t.Fatal("standalone code did not retain the approved policy")
				}
				var raw string
				var lookup sql.NullString
				err = s.db.QueryRowContext(ctx, "SELECT value,lookup FROM bridge_records WHERE owner='owner' AND kind=$1 AND id=$2", oauthCodeKind, id).Scan(&raw, &lookup)
				checkAccountErr(t, err, nil)
				if lookup.Valid || strings.Contains(raw, code) || strings.Contains(raw, q.Resource) || strings.Contains(raw, q.Challenge) {
					t.Fatal("unsealed code record")
				}
				var expiry int64
				err = s.db.QueryRowContext(ctx, "SELECT expires FROM bridge_tickets WHERE digest=$1 AND kind=$2 AND owner='owner'", id, oauthCodeKind).Scan(&expiry)
				checkAccountErr(t, err, nil)
				now := time.Now().Unix()
				if expiry <= now || expiry > now+int64(oauthCodeTTL/time.Second) {
					t.Fatal("incorrect code expiration")
				}
			}
			checkStoredCode(approved.Code, "", q)
			protected, err := s.SaveGrant(ctx, "owner", Grant{Name: "protected", Kind: "link", Protected: true, Policy: Policy{All: true}})
			checkAccountErr(t, err, nil)
			anonymous, err := s.SaveGrant(ctx, "owner", Grant{Name: "anonymous", Kind: "link"})
			checkAccountErr(t, err, nil)
			q.Resource = oauthTestOrigin + "/mcp/" + anonymous.Secret
			checkBegin(session, q, ErrDenied)
			q.Resource = oauthTestOrigin + "/mcp/" + protected.Secret
			checkBegin(foreignSession, q, ErrDenied)
			linkRequest := checkBegin(session, q, nil)
			view, err = o.Consent(ctx, session, linkRequest)
			checkAccountErr(t, err, nil)
			if view.LinkID != protected.ID {
				t.Fatal("consent view lost protected link reference")
			}
			decide(session, linkRequest, true, &Policy{All: true}, ErrInvalid)
			checkStoredCode(decide(session, linkRequest, true, nil, nil).Code, protected.ID, q)
			linkRequest = checkBegin(session, q, nil)
			checkAccountErr(t, s.DeleteGrant(ctx, "owner", protected.ID), nil)
			decide(session, linkRequest, true, nil, ErrDenied)
			decide(session, linkRequest, false, nil, nil)
			grants, err := s.Grants(ctx, "owner")
			checkAccountErr(t, err, nil)
			if len(grants) != 1 || grants[0].ID != anonymous.ID {
				t.Fatal("decision created a premature grant")
			}
		})
	}
}

func TestIncomingOAuthDecisionRaceAndExpiration(t *testing.T) {
	for _, driver := range []string{"sqlite", "postgres"} {
		t.Run(driver, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			cfg := storageConfig(t, driver)
			if driver == "sqlite" {
				cfg.DSN = "file:" + cfg.DSN + "?_pragma=busy_timeout(5000)"
			}
			s, err := Open(ctx, cfg)
			checkAccountErr(t, err, nil)
			t.Cleanup(func() { s.Close() })
			other, err := Open(ctx, cfg)
			checkAccountErr(t, err, nil)
			t.Cleanup(func() { other.Close() })
			o, err := s.NewIncomingOAuth(oauthTestOrigin, oauthTestClients())
			checkAccountErr(t, err, nil)
			concurrent, err := other.NewIncomingOAuth(oauthTestOrigin, oauthTestClients())
			checkAccountErr(t, err, nil)
			session := oauthTestSession(t, s, "owner")
			q := oauthTestRequest()
			begin := func(session string) string {
				t.Helper()
				token, err := o.BeginConsent(ctx, session, q)
				checkAccountErr(t, err, nil)
				return token
			}
			type attempt struct {
				result IncomingOAuthDecision
				err    error
			}
			countCodes := func(want int) {
				t.Helper()
				var n int
				err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM bridge_records WHERE kind=$1", oauthCodeKind).Scan(&n)
				checkAccountErr(t, err, nil)
				if n != want {
					t.Fatalf("got %d codes, want %d", n, want)
				}
			}
			codes := 0
			for _, bothApprove := range []bool{false, true} {
				consent := begin(session)
				start := make(chan struct{})
				results := make(chan attempt, 2)
				go func() {
					<-start
					result, err := o.DecideConsent(ctx, session, consent, true, &Policy{All: true})
					results <- attempt{result, err}
				}()
				go func() {
					<-start
					var p *Policy
					if bothApprove {
						p = &Policy{}
					}
					result, err := concurrent.DecideConsent(ctx, session, consent, bothApprove, p)
					results <- attempt{result, err}
				}()
				close(start)
				successes := 0
				for range 2 {
					r := <-results
					if r.err != nil {
						checkAccountErr(t, r.err, ErrDenied)
						if r.result != (IncomingOAuthDecision{}) {
							t.Fatal("losing decision returned a result")
						}
						continue
					}
					successes++
					if r.result.Code != "" {
						codes++
					} else if bothApprove {
						t.Fatal("successful approval yielded no code")
					}
				}
				if successes != 1 {
					t.Fatalf("got %d terminal decisions", successes)
				}
				countCodes(codes)
			}
			expiredConsent := begin(session)
			expiredCode, err := o.DecideConsent(ctx, session, begin(session), true, &Policy{})
			checkAccountErr(t, err, nil)
			_, err = s.db.ExecContext(ctx, "UPDATE bridge_tickets SET expires=0 WHERE digest IN ($1,$2)", digest(expiredConsent), digest(expiredCode.Code))
			checkAccountErr(t, err, nil)
			_, err = o.Consent(ctx, session, expiredConsent)
			checkAccountErr(t, err, ErrDenied)
			_, err = o.DecideConsent(ctx, session, expiredConsent, false, nil)
			checkAccountErr(t, err, ErrDenied)
			_ = begin(session)
			countCodes(codes)
			for _, id := range []string{digest(expiredConsent), digest(expiredCode.Code)} {
				var exists bool
				err := s.db.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM bridge_records WHERE id=$1 UNION ALL SELECT 1 FROM bridge_tickets WHERE digest=$1)", id).Scan(&exists)
				checkAccountErr(t, err, nil)
				if exists {
					t.Fatal("expired record survived the next begin")
				}
			}
			toRevoke := begin(session)
			checkAccountErr(t, other.Logout(ctx, session), nil)
			_, err = o.Consent(ctx, session, toRevoke)
			checkAccountErr(t, err, ErrDenied)
			_, err = o.DecideConsent(ctx, session, toRevoke, true, &Policy{})
			checkAccountErr(t, err, ErrDenied)
			session = oauthTestSession(t, s, "owner")
			toBlock := begin(session)
			_, err = s.db.ExecContext(ctx, "UPDATE bridge_accounts SET blocked=TRUE WHERE id='owner'")
			checkAccountErr(t, err, nil)
			_, err = o.Consent(ctx, session, toBlock)
			checkAccountErr(t, err, ErrDenied)
			_, err = o.DecideConsent(ctx, session, toBlock, true, &Policy{})
			checkAccountErr(t, err, ErrDenied)
		})
	}
}
