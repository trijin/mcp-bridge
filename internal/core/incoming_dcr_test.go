package core

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

const (
	dcrTestIssuer = "https://bridge.example.test:8443"
	dcrTestBody   = `{"redirect_uris":["https://client.example.test/callback"],"token_endpoint_auth_method":"none"}`
)

func TestIncomingDCRWriteDeadline(t *testing.T) {
	for _, driver := range []string{"sqlite", "postgres"} {
		t.Run(driver, func(t *testing.T) {
			cfg := storageConfig(t, driver)
			s := openDCRTestCore(t, cfg)
			blocker := openDCRTestCore(t, cfg)
			o := newDCRTestOAuth(t, s, dcrTestIssuer)
			checkAccountErr(t, o.SetIncomingDCREnabled(t.Context(), true), nil)
			tx, err := blocker.db.BeginTx(t.Context(), nil)
			checkAccountErr(t, err, nil)
			defer tx.Rollback()
			checkAccountErr(t, lockIncomingDCR(t.Context(), tx), nil)
			const limit = 300 * time.Millisecond
			ctx, cancel := context.WithTimeout(t.Context(), limit)
			defer cancel()
			start := time.Now()
			client, err := o.RegisterIncomingDCRClient(ctx, []byte(dcrTestBody))
			if err == nil || client.ID != "" || time.Since(start) > 3*limit {
				t.Fatalf("registry did not honor DB deadline: duration %v, error %v", time.Since(start), err)
			}
			checkAccountErr(t, tx.Rollback(), nil)
			var count int
			checkAccountErr(t, s.db.QueryRowContext(t.Context(), "SELECT count(*) FROM bridge_incoming_dcr_clients").Scan(&count), nil)
			if count != 0 {
				t.Fatal("canceled registration left a row")
			}
			_, err = o.RegisterIncomingDCRClient(t.Context(), []byte(dcrTestBody))
			checkAccountErr(t, err, nil)
		})
	}
}

func TestIncomingDCRSQLiteModeDeadline(t *testing.T) {
	cfg := storageConfig(t, "sqlite")
	s := openDCRTestCore(t, cfg)
	blocker := openDCRTestCore(t, cfg)
	o := newDCRTestOAuth(t, s, dcrTestIssuer)
	checkAccountErr(t, o.SetIncomingDCREnabled(t.Context(), true), nil)
	conn, err := blocker.db.Conn(t.Context())
	checkAccountErr(t, err, nil)
	defer conn.Close()
	dcrTestExec(t, conn, "BEGIN EXCLUSIVE")
	defer conn.ExecContext(context.Background(), "ROLLBACK")

	const limit = 300 * time.Millisecond
	ctx, cancel := context.WithTimeout(t.Context(), limit)
	defer cancel()
	start := time.Now()
	enabled, err := o.IncomingDCREnabled(ctx)
	if err == nil || enabled || time.Since(start) > 3*limit {
		t.Fatalf("mode check did not honor DB deadline: duration %v, error %v", time.Since(start), err)
	}
	dcrTestExec(t, conn, "ROLLBACK")
	var restored int
	checkAccountErr(t, s.db.QueryRowContext(t.Context(), "PRAGMA busy_timeout").Scan(&restored), nil)
	if restored != 5000 {
		t.Fatalf("registry operation left busy_timeout=%d", restored)
	}
	enabled, err = o.IncomingDCREnabled(t.Context())
	if err != nil || !enabled {
		t.Fatal("could not reuse SQLite connection after expired registry check", err)
	}
}

func TestIncomingDCRSQLiteCommitDeadline(t *testing.T) {
	cfg := storageConfig(t, "sqlite")
	s := openDCRTestCore(t, cfg)
	reader := openDCRTestCore(t, cfg)
	o := newDCRTestOAuth(t, s, dcrTestIssuer)
	checkAccountErr(t, o.SetIncomingDCREnabled(t.Context(), true), nil)
	tx, err := reader.db.BeginTx(t.Context(), nil)
	checkAccountErr(t, err, nil)
	defer tx.Rollback()
	var count int
	const countClients = "SELECT count(*) FROM bridge_incoming_dcr_clients"
	checkAccountErr(t, tx.QueryRowContext(t.Context(), countClients).Scan(&count), nil)

	const limit = 300 * time.Millisecond
	ctx, cancel := context.WithTimeout(t.Context(), limit)
	defer cancel()
	start := time.Now()
	reachedWrite := false
	client, err := o.registerIncomingDCRClient(ctx, []byte(dcrTestBody), func() time.Time {
		reachedWrite = true
		return time.Now()
	})
	if !reachedWrite || err == nil || client.ID != "" || time.Since(start) > 3*limit {
		t.Fatalf("reader did not block a bounded DCR commit: duration %v, error %v", time.Since(start), err)
	}
	// An unclean SQLite rollback would expose the uncommitted row to the
	// writer connection itself on this read, despite the failed result.
	checkAccountErr(t, s.db.QueryRowContext(t.Context(), countClients).Scan(&count), nil)
	if count != 0 {
		t.Fatal("DCR connection retained an uncommitted registration")
	}
	checkAccountErr(t, tx.Rollback(), nil)
	var timeout int
	checkAccountErr(t, s.db.QueryRowContext(t.Context(), "PRAGMA busy_timeout").Scan(&timeout), nil)
	if timeout != 5000 {
		t.Fatalf("failed commit left busy_timeout=%d", timeout)
	}
	_, err = o.RegisterIncomingDCRClient(t.Context(), []byte(dcrTestBody))
	checkAccountErr(t, err, nil)
}

func TestIncomingDCRMetadata(t *testing.T) {
	tests := []struct {
		name, body string
		want       error
	}{
		{"defaults", dcrTestBody, nil},
		{"extensions and large number", strings.Replace(dcrTestBody, "{", `{"client_secret":null,"client_id":"ignored","application_type":42,"extension":1e9999,`, 1), nil},
		{"explicit refresh", strings.Replace(dcrTestBody, "{", `{"grant_types":["refresh_token","authorization_code"],"response_types":["code"],"scope":"offline_access mcp","client_name":"Клиент",`, 1), nil},
		{"empty", "", ErrDCRInvalidClientMetadata},
		{"truncated", strings.TrimSuffix(dcrTestBody, "}"), ErrDCRInvalidClientMetadata},
		{"null", "null", ErrDCRInvalidClientMetadata},
		{"second value", dcrTestBody + " []", ErrDCRInvalidClientMetadata},
		{"invalid suffix", dcrTestBody + " garbage", ErrDCRInvalidClientMetadata},
		{"invalid UTF-8", strings.Replace(dcrTestBody, "{", "{\"extension\":\"\xff\",", 1), ErrDCRInvalidClientMetadata},
		{"oversize", dcrTestBody + strings.Repeat(" ", IncomingDCRBodyLimit), ErrDCRInvalidClientMetadata},
		{"size limit", dcrTestBody + strings.Repeat(" ", IncomingDCRBodyLimit-len(dcrTestBody)), nil},
		{"depth limit", dcrTestBody[:len(dcrTestBody)-1] + `,"extension":` + strings.Repeat("[", 15) + "0" + strings.Repeat("]", 15) + "}", nil},
		{"depth overflow", dcrTestBody[:len(dcrTestBody)-1] + `,"extension":` + strings.Repeat("[", 16) + "0" + strings.Repeat("]", 16) + "}", ErrDCRInvalidClientMetadata},
		{"duplicate keys", strings.Replace(dcrTestBody, "{", `{"token_endpoint_auth_method":"none",`, 1), ErrDCRInvalidClientMetadata},
		{"decoded nested duplicate", strings.Replace(dcrTestBody, "{", `{"extension":[{"a":1,"\u0061":2}],`, 1), ErrDCRInvalidClientMetadata},
		{"missing auth method", `{"redirect_uris":["https://client.example.test/callback"]}`, ErrDCRInvalidClientMetadata},
		{"wrong case auth method", strings.Replace(dcrTestBody, "token_endpoint_auth_method", "Token_Endpoint_Auth_Method", 1), ErrDCRInvalidClientMetadata},
		{"confidential method", strings.Replace(dcrTestBody, "none", "client_secret_basic", 1), ErrDCRInvalidClientMetadata},
		{"null auth method", strings.Replace(dcrTestBody, `"none"`, "null", 1), ErrDCRInvalidClientMetadata},
		{"absent redirects", `{"token_endpoint_auth_method":"none"}`, ErrDCRInvalidRedirectURI},
		{"case-sensitive redirects", strings.Replace(dcrTestBody, "redirect_uris", "Redirect_Uris", 1), ErrDCRInvalidRedirectURI},
		{"null redirects", `{"redirect_uris":null,"token_endpoint_auth_method":"none"}`, ErrDCRInvalidRedirectURI},
		{"null redirect", `{"redirect_uris":[null],"token_endpoint_auth_method":"none"}`, ErrDCRInvalidRedirectURI},
		{"scalar redirect", `{"redirect_uris":"https://client.example.test","token_endpoint_auth_method":"none"}`, ErrDCRInvalidRedirectURI},
		{"duplicate redirects", `{"redirect_uris":["https://client.example.test","https://client.example.test"],"token_endpoint_auth_method":"none"}`, ErrDCRInvalidRedirectURI},
		{"null grants", strings.Replace(dcrTestBody, "{", `{"grant_types":null,`, 1), ErrDCRInvalidClientMetadata},
		{"duplicate grant", strings.Replace(dcrTestBody, "{", `{"grant_types":["authorization_code","authorization_code"],`, 1), ErrDCRInvalidClientMetadata},
		{"grant without code", strings.Replace(dcrTestBody, "{", `{"grant_types":["refresh_token"],`, 1), ErrDCRInvalidClientMetadata},
		{"extra grant", strings.Replace(dcrTestBody, "{", `{"grant_types":["authorization_code","client_credentials"],`, 1), ErrDCRInvalidClientMetadata},
		{"extra response", strings.Replace(dcrTestBody, "{", `{"response_types":["code","token"],`, 1), ErrDCRInvalidClientMetadata},
		{"scope for wrong grant", strings.Replace(dcrTestBody, "{", `{"scope":"offline_access mcp",`, 1), ErrDCRInvalidClientMetadata},
		{"refresh without offline scope", strings.Replace(dcrTestBody, "{", `{"grant_types":["refresh_token","authorization_code"],"scope":"mcp",`, 1), ErrDCRInvalidClientMetadata},
		{"duplicate scope", strings.Replace(dcrTestBody, "{", `{"scope":"mcp mcp",`, 1), ErrDCRInvalidClientMetadata},
		{"malformed scope", strings.Replace(dcrTestBody, "{", `{"scope":"mcp ",`, 1), ErrDCRInvalidClientMetadata},
		{"null name", strings.Replace(dcrTestBody, "{", `{"client_name":null,`, 1), ErrDCRInvalidClientMetadata},
		{"blank name", strings.Replace(dcrTestBody, "{", `{"client_name":" \u00a0",`, 1), ErrDCRInvalidClientMetadata},
		{"control in name", strings.Replace(dcrTestBody, "{", `{"client_name":"A\u0000B",`, 1), ErrDCRInvalidClientMetadata},
		{"format control in name", strings.Replace(dcrTestBody, "{", `{"client_name":"A\u200dB",`, 1), ErrDCRInvalidClientMetadata},
		{"name rune limit", strings.Replace(dcrTestBody, "{", `{"client_name":"`+strings.Repeat("x", 129)+`",`, 1), ErrDCRInvalidClientMetadata},
		{"name byte limit", strings.Replace(dcrTestBody, "{", `{"client_name":"`+strings.Repeat("世", 86)+`",`, 1), ErrDCRInvalidClientMetadata},
		{"statement even null", strings.Replace(dcrTestBody, "{", `{"software_statement":null,`, 1), ErrDCRInvalidStatement},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := parseIncomingDCRMetadata([]byte(tt.body), dcrTestIssuer)
			if !errors.Is(err, tt.want) {
				t.Fatalf("error = %v, want %v", err, tt.want)
			}
		})
	}
	metadata, err := parseIncomingDCRMetadata([]byte(dcrTestBody), dcrTestIssuer)
	if err != nil || metadata.name != "OAuth-клиент" || metadata.refresh {
		t.Fatalf("metadata defaults = %+v, %v", metadata, err)
	}
}

func TestIncomingDCRRedirect(t *testing.T) {
	for _, redirect := range []string{
		"https://client.example.test/callback",
		"https://CLIENT.EXAMPLE.TEST.:8443/%61?lang=ru",
		"http://127.0.0.1:5000/callback",
		"http://[::1]:5000/callback",
	} {
		if !validIncomingDCRRedirect(redirect, dcrTestIssuer) {
			t.Errorf("valid callback rejected: %s", redirect)
		}
	}
	for _, redirect := range []string{
		"https://bridge.example.test/callback",
		"https://BRIDGE.EXAMPLE.TEST.:9443/callback",
		"https://localhost./callback",
		"https://sub.localhost/callback",
		"https://127.0.0.1/callback",
		"https://192.168.0.1/callback",
		"https://192.168.0.1./callback",
		"https://[fe80::1]/callback",
		"https://127.1/callback",
		"https://*.example.test/callback",
		"https://client..example.test/callback",
		"https://_client.example.test/callback",
		"http://127.0.0.1/callback",
		"http://127.0.0.1:0/callback",
		"http://127.0.0.1:65536/callback",
		"http://127.0.0.2:5000/callback",
		"http://[0:0:0:0:0:0:0:1]:5000/callback",
		"http://[::ffff:127.0.0.1]:5000/callback",
		"http://localhost:5000/callback",
		"http://client.example.test/callback",
		"client:/callback",
		"https://someone@client.example.test/callback",
		"https://client.example.test/callback#",
		"https://client.example.test/callback?%63ode=foo",
		"https://client.example.test/callback?iss=foo",
		"https://client.example.test/" + strings.Repeat("a", 2048),
	} {
		if validIncomingDCRRedirect(redirect, dcrTestIssuer) {
			t.Errorf("invalid callback accepted: %s", redirect)
		}
	}
	client := IncomingDCRClient{RedirectURIs: []string{"http://127.0.0.1:5000/%61?x=1&y=2"}}
	if !client.AllowsRedirect(client.RedirectURIs[0]) ||
		client.AllowsRedirect("http://127.0.0.1:5001/%61?x=1&y=2") ||
		client.AllowsRedirect("http://127.0.0.1:5000/a?x=1&y=2") ||
		client.AllowsRedirect("http://127.0.0.1:5000/%61?y=2&x=1") {
		t.Fatal("callback matching was not byte-exact")
	}
	validID := incomingDCRPrefix + strings.Repeat("A", 43)
	if !IsIncomingDCRClientID(validID) {
		t.Fatal("generated ID format rejected")
	}
	for _, id := range []string{validID + "=", validID[:len(validID)-1], validID[:len(validID)-1] + "B", "DCR_" + validID[4:], "dcr_static"} {
		if IsIncomingDCRClientID(id) {
			t.Errorf("reserved non-generated ID %q", id)
		}
	}
}

func openDCRTestCore(t *testing.T, cfg Config) *Core {
	t.Helper()
	s, err := Open(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func newDCRTestOAuth(t *testing.T, s *Core, issuer string, clients ...IncomingOAuthClient) *IncomingOAuth {
	t.Helper()
	o, err := s.NewIncomingOAuth(issuer, clients)
	if err != nil {
		t.Fatal(err)
	}
	return o
}

func dcrTestExec(t *testing.T, db executor, q string, args ...any) {
	t.Helper()
	if _, err := db.ExecContext(context.Background(), q, args...); err != nil {
		t.Fatal(err)
	}
}

func TestIncomingDCRRegistry(t *testing.T) {
	for _, driver := range []string{"sqlite", "postgres"} {
		t.Run(driver, func(t *testing.T) {
			ctx := context.Background()
			cfg := storageConfig(t, driver)
			initial := openDCRTestCore(t, cfg)
			account, err := initial.Register(ctx, "before-dcr", "example-password", "")
			if err != nil {
				t.Fatal(err)
			}
			// Remove only the new tables to reproduce the previous schema.
			for _, name := range []string{"bridge_incoming_dcr_clients", "bridge_incoming_dcr_issuers", "bridge_incoming_dcr_control"} {
				dcrTestExec(t, initial.db, "DROP TABLE "+name)
			}
			if err := initial.Close(); err != nil {
				t.Fatal(err)
			}
			s := openDCRTestCore(t, cfg)
			var owner string
			if err := s.db.QueryRowContext(ctx, "SELECT id FROM bridge_accounts WHERE login='before-dcr'").Scan(&owner); err != nil || owner != account.ID {
				t.Fatalf("migration changed existing account: %v", err)
			}
			o := newDCRTestOAuth(t, s, dcrTestIssuer)
			if enabled, err := o.IncomingDCREnabled(ctx); err != nil || enabled {
				t.Fatalf("fresh issuer mode = %v, %v", enabled, err)
			}
			issued := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
			register := func(when time.Time, want error) IncomingDCRClient {
				t.Helper()
				client, err := o.registerIncomingDCRClient(ctx, []byte(dcrTestBody), func() time.Time { return when })
				if !errors.Is(err, want) || (err != nil && client.ID != "") {
					t.Fatalf("register error = %v, want %v", err, want)
				}
				return client
			}
			register(issued, ErrDCRDisabled)
			if err := o.SetIncomingDCREnabled(ctx, true); err != nil {
				t.Fatal(err)
			}
			old := register(issued, nil)
			used := register(issued, nil)
			if !IsIncomingDCRClientID(old.ID) || old.ID == used.ID || !old.IssuedAt.Equal(issued) || old.Issuer != dcrTestIssuer {
				t.Fatalf("unexpected identity or issuance time: %+v", old)
			}
			// T007d5c will mark use in the code exchange. Seed that state here.
			dcrTestExec(t, s.db, "UPDATE bridge_incoming_dcr_clients SET used_at=$1 WHERE client_id=$2", issued.Add(time.Minute).Unix(), used.ID)
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			s = openDCRTestCore(t, cfg)
			o = newDCRTestOAuth(t, s, dcrTestIssuer)
			other := newDCRTestOAuth(t, s, "https://bridge.example.test:9443")
			if enabled, err := other.IncomingDCREnabled(ctx); err != nil || enabled {
				t.Fatalf("different issuer mode = %v, %v", enabled, err)
			}
			if err := other.SetIncomingDCREnabled(ctx, true); err != nil {
				t.Fatal(err)
			}
			if _, err := other.activeIncomingDCRClient(ctx, s.db, old.ID, issued); !errors.Is(err, ErrNotFound) {
				t.Fatalf("other issuer resolved client: %v", err)
			}
			expiry := issued.Add(incomingDCRUnusedTTL)
			if _, err := o.activeIncomingDCRClient(ctx, s.db, old.ID, expiry.Add(-time.Nanosecond)); err != nil {
				t.Fatal(err)
			}
			if _, err := o.activeIncomingDCRClient(ctx, s.db, old.ID, expiry); !errors.Is(err, ErrNotFound) {
				t.Fatalf("expired client resolved: %v", err)
			}
			checkCount := func(want int) {
				t.Helper()
				var count int
				if err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM bridge_incoming_dcr_clients").Scan(&count); err != nil || count != want {
					t.Fatalf("registry count = %d, %v, want %d", count, err, want)
				}
			}
			checkCount(2)
			// A forced INSERT failure rolls back the automatic cleanup and returns no ID.
			dcrTestExec(t, s.db, "UPDATE bridge_incoming_dcr_clients SET client_name='expired' WHERE client_id=$1", old.ID)
			dcrTestExec(t, s.db, "CREATE UNIQUE INDEX dcr_test_name ON bridge_incoming_dcr_clients(client_name)")
			if client, err := o.registerIncomingDCRClient(ctx, []byte(dcrTestBody), func() time.Time { return expiry }); err == nil || client.ID != "" {
				t.Fatalf("failed INSERT = %q, %v", client.ID, err)
			}
			checkCount(2)
			dcrTestExec(t, s.db, "DROP INDEX dcr_test_name")
			next := register(expiry, nil)
			checkCount(2)
			if next.ID == old.ID {
				t.Fatal("expired ID was reissued")
			}
			if err := s.cleanupIncomingDCRClients(ctx, func() time.Time { return expiry.Add(incomingDCRUnusedTTL) }); err != nil {
				t.Fatal(err)
			}
			checkCount(1)
			active, err := o.activeIncomingDCRClient(ctx, s.db, used.ID, expiry.Add(10*incomingDCRUnusedTTL))
			if err != nil || !active.UsedAt.Equal(issued.Add(time.Minute)) {
				t.Fatalf("used client did not survive cleanup: %v", err)
			}
			oldFromOtherIssuer, err := other.registerIncomingDCRClient(ctx, []byte(dcrTestBody), func() time.Time { return expiry })
			if err != nil {
				t.Fatal(err)
			}
			if err := s.RevokeIncomingDCRClient(ctx, oldFromOtherIssuer.ID); err != nil {
				t.Fatal(err)
			}
			if _, err := other.activeIncomingDCRClient(ctx, s.db, oldFromOtherIssuer.ID, expiry); !errors.Is(err, ErrNotFound) {
				t.Fatalf("revoked client resolved: %v", err)
			}
			if err := o.SetIncomingDCREnabled(ctx, false); err != nil {
				t.Fatal(err)
			}
			checkCount(0)
			register(expiry, ErrDCRDisabled)
			if err := o.SetIncomingDCREnabled(ctx, true); err != nil {
				t.Fatal(err)
			}
			if _, err := o.activeIncomingDCRClient(ctx, s.db, used.ID, expiry); !errors.Is(err, ErrNotFound) {
				t.Fatalf("disabled client resurrected: %v", err)
			}
			if enabled, err := other.IncomingDCREnabled(ctx); err != nil || !enabled {
				t.Fatalf("disabling changed unrelated issuer: %v, %v", enabled, err)
			}
			conflict := newDCRTestOAuth(t, s, dcrTestIssuer, IncomingOAuthClient{
				ID: used.ID, Name: "Static fixture", RedirectURIs: []string{"https://client.example.test/callback"},
			})
			if enabled, err := conflict.IncomingDCREnabled(ctx); enabled || !errors.Is(err, ErrDCRStaticIDConflict) {
				t.Fatalf("static collision mode = %v, %v", enabled, err)
			}
			if err := conflict.SetIncomingDCREnabled(ctx, true); !errors.Is(err, ErrDCRStaticIDConflict) {
				t.Fatalf("enabling with static collision = %v", err)
			}
		})
	}
}

func TestIncomingDCRCrossCoreQuota(t *testing.T) {
	for _, driver := range []string{"sqlite", "postgres"} {
		for _, quota := range []string{"total", "unused"} {
			t.Run(driver+"/"+quota, func(t *testing.T) {
				ctx := context.Background()
				cfg := storageConfig(t, driver)
				a, b := openDCRTestCore(t, cfg), openDCRTestCore(t, cfg)
				first := newDCRTestOAuth(t, a, dcrTestIssuer)
				second := newDCRTestOAuth(t, b, "https://other.example.test")
				for _, o := range []*IncomingOAuth{first, second} {
					if err := o.SetIncomingDCREnabled(ctx, true); err != nil {
						t.Fatal(err)
					}
				}
				now := time.Now().UTC()
				if err := a.write(ctx, func(tx *sql.Tx) error {
					if err := lockIncomingDCR(ctx, tx); err != nil {
						return err
					}
					count := incomingDCRMaxTotal - 1
					var used any = now.Unix()
					if quota == "unused" {
						count = incomingDCRMaxUnused - 1
						used = nil
					}
					for i := range count {
						_, err := tx.ExecContext(ctx, `
							INSERT INTO bridge_incoming_dcr_clients(client_id,issuer,client_name,redirects,refresh,issued_at,used_at)
							VALUES ($1,$2,'test','["https://fixture.example.test"]',false,$3,$4)`,
							fmt.Sprintf("fixture-%d", i), first.origin, now.Unix(), used)
						if err != nil {
							return err
						}
					}
					return nil
				}); err != nil {
					t.Fatal(err)
				}
				start := make(chan struct{})
				results := make(chan error, 12)
				for i := range cap(results) {
					o := []*IncomingOAuth{first, second}[i%2]
					go func() {
						<-start
						_, err := o.registerIncomingDCRClient(ctx, []byte(dcrTestBody), func() time.Time { return now })
						results <- err
					}()
				}
				close(start)
				success := 0
				for range cap(results) {
					switch err := <-results; {
					case err == nil:
						success++
					case errors.Is(err, ErrDCRCapacity):
					default:
						t.Errorf("unexpected registration error: %v", err)
					}
				}
				if success != 1 {
					t.Fatalf("successful registrations = %d, want 1", success)
				}
			})
		}
	}
}

func TestIncomingDCRCrossCoreDisable(t *testing.T) {
	for _, driver := range []string{"sqlite", "postgres"} {
		t.Run(driver, func(t *testing.T) {
			ctx := context.Background()
			cfg := storageConfig(t, driver)
			first := newDCRTestOAuth(t, openDCRTestCore(t, cfg), dcrTestIssuer)
			second := newDCRTestOAuth(t, openDCRTestCore(t, cfg), dcrTestIssuer)
			if err := first.SetIncomingDCREnabled(ctx, true); err != nil {
				t.Fatal(err)
			}
			now := time.Now()
			results := make(chan error, 3)
			start := make(chan struct{})
			go func() {
				<-start
				results <- second.SetIncomingDCREnabled(ctx, false)
			}()
			go func() {
				<-start
				_, err := first.registerIncomingDCRClient(ctx, []byte(dcrTestBody), func() time.Time { return now })
				if errors.Is(err, ErrDCRDisabled) {
					err = nil
				}
				results <- err
			}()
			go func() {
				<-start
				results <- first.core.cleanupIncomingDCRClients(ctx, func() time.Time { return now.Add(incomingDCRUnusedTTL) })
			}()
			close(start)
			for range cap(results) {
				if err := <-results; err != nil {
					t.Fatal(err)
				}
			}
			if _, err := first.RegisterIncomingDCRClient(ctx, []byte(dcrTestBody)); !errors.Is(err, ErrDCRDisabled) {
				t.Fatalf("register after disable = %v", err)
			}
			var count int
			if err := second.core.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM bridge_incoming_dcr_clients").Scan(&count); err != nil || count != 0 {
				t.Fatalf("stranded registrations = %d, %v", count, err)
			}
		})
	}
}

func TestIncomingDCRPostgresOpenDuringCleanup(t *testing.T) {
	cfg := storageConfig(t, "postgres")
	store := openDCRTestCore(t, cfg)
	observer, err := openDatabase(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer observer.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	tx, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if err := lockIncomingDCR(ctx, tx); err != nil {
		t.Fatal(err)
	}
	var locker int
	if err := tx.QueryRowContext(ctx, "SELECT pg_backend_pid()").Scan(&locker); err != nil {
		t.Fatal(err)
	}
	opened := make(chan error, 1)
	go func() {
		s, err := Open(ctx, cfg)
		if err == nil {
			err = s.Close()
		}
		opened <- err
	}()
	poll := time.NewTicker(10 * time.Millisecond)
	defer poll.Stop()
	for {
		var waiting bool
		err := observer.db.QueryRowContext(ctx, `
			SELECT EXISTS(SELECT 1 FROM pg_stat_activity
				WHERE $1=ANY(pg_blocking_pids(pid)) AND query LIKE '%bridge_incoming_dcr_control%')`,
			locker).Scan(&waiting)
		if err != nil {
			t.Fatal(err)
		}
		if waiting {
			break
		}
		select {
		case <-poll.C:
		case err := <-opened:
			t.Fatalf("startup finished without waiting for registry control: %v", err)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	if err := cleanupIncomingDCRClients(ctx, tx, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := <-opened; err != nil {
		t.Fatal(err)
	}
}
