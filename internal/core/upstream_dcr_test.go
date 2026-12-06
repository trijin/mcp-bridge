package core

import (
	"errors"
	"strings"
	"sync"
	"testing"
)

func TestUpstreamDCRStorage(t *testing.T) {
	for _, driver := range []string{"sqlite", "postgres"} {
		t.Run(driver, func(t *testing.T) {
			ctx := t.Context()
			cfg := storageConfig(t, driver)
			open := func() *Core {
				t.Helper()
				db, err := Open(ctx, cfg)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { db.Close() })
				return db
			}
			db := open()
			owner, err := db.Register(ctx, "owner", "test-password-one", "")
			if err != nil {
				t.Fatal(err)
			}
			upstream, err := db.SaveUpstream(ctx, owner.ID, Upstream{Name: "fixture", URL: "https://mcp.example/mcp", Auth: "oauth", Secret: "config"})
			if err != nil {
				t.Fatal(err)
			}
			want := UpstreamDCRRegistration{
				Binding: UpstreamDCRBinding{
					Issuer: "https://issuer.example", RegistrationEndpoint: "https://register.example/dcr",
					UpstreamURL: upstream.URL, Resource: upstream.URL, AuthorizationEndpoint: "https://issuer.example/authorize",
					TokenEndpoint: "https://issuer.example/token", RedirectURI: "https://bridge.example/callback",
				},
				Scope: "tools:read", Refresh: true,
			}
			type result struct {
				attempt UpstreamDCRRegistration
				err     error
			}
			results := make(chan result, 2)
			var group sync.WaitGroup
			for range 2 {
				group.Go(func() {
					attempt, err := db.BeginUpstreamDCR(ctx, owner.ID, upstream, want)
					results <- result{attempt, err}
				})
			}
			group.Wait()
			close(results)
			var reservation UpstreamDCRRegistration
			var blocked int
			for got := range results {
				switch {
				case got.err == nil:
					reservation = got.attempt
				case errors.Is(got.err, ErrUpstreamDCRBlocked):
					blocked++
				default:
					t.Fatal(got.err)
				}
			}
			if reservation.ID == "" || blocked != 1 {
				t.Fatal("expected one reservation and one blocked attempt")
			}
			db.Close()
			db = open()
			if _, err := db.BeginUpstreamDCR(ctx, owner.ID, upstream, want); err != ErrUpstreamDCRBlocked {
				t.Fatalf("restart lost uncertain reservation: %v", err)
			}
			manual := upstream
			manual.Secret = "manual"
			manual, err = db.SaveUpstreamIfCurrent(ctx, owner.ID, manual, upstream)
			if err != nil {
				t.Fatal(err)
			}
			if err := db.FinishUpstreamDCR(ctx, owner.ID, upstream, reservation, UpstreamDCRCredentials{ClientID: "unused-client", Refresh: true}); err != ErrConflict {
				t.Fatalf("an old reservation applied after change: %v", err)
			}
			updated := manual
			updated.Secret = "different-configuration"
			updated, err = db.SaveUpstreamIfCurrent(ctx, owner.ID, updated, manual)
			if err != nil {
				t.Fatal(err)
			}
			changed := want
			changed.Binding.TokenEndpoint += "/new"
			if _, err := db.BeginUpstreamDCR(ctx, owner.ID, updated, changed); err != ErrUpstreamDCRBlocked {
				t.Fatalf("changed endpoint bypassed uncertainty: %v", err)
			}
			changed.Method = "client_secret_basic"
			if _, err := db.BeginUpstreamDCR(ctx, owner.ID, updated, changed); err != ErrUpstreamDCRBlocked {
				t.Fatalf("changed method bypassed uncertainty: %v", err)
			}
			changed.Method = "client_secret_post"
			if _, err := db.BeginUpstreamDCR(ctx, owner.ID, updated, changed); err != ErrUpstreamDCRBlocked {
				t.Fatalf("POST method bypassed uncertainty: %v", err)
			}
			changed.Method = ""
			changed.Binding.RegistrationEndpoint += "/new"
			registration, err := db.BeginUpstreamDCR(ctx, owner.ID, updated, changed)
			if err != nil || registration.ID == "" {
				t.Fatal("another exact target could not reserve", err)
			}
			if err := db.FinishUpstreamDCR(ctx, owner.ID, updated, registration, UpstreamDCRCredentials{}); err != nil {
				t.Fatal("known rejection did not clear its reservation", err)
			}
			registration, err = db.BeginUpstreamDCR(ctx, owner.ID, updated, changed)
			if err != nil || registration.ID == "" {
				t.Fatal("explicit retry after rejection failed", err)
			}
			const clientID = "fixture-client-id"
			if err := db.FinishUpstreamDCR(ctx, owner.ID, updated, registration, UpstreamDCRCredentials{ClientID: clientID, Refresh: true}); err != nil {
				t.Fatal(err)
			}
			db.Close()
			db = open()
			changed.Method = "none"
			found, err := db.BeginUpstreamDCR(ctx, owner.ID, updated, changed)
			if err != nil || found.ID != registration.ID || found.ClientID != clientID || !found.Refresh {
				t.Fatal("restart lost ready registration", err)
			}
			equivalentURL := updated
			equivalentURL.URL = "https://MCP.example/mcp"
			equivalentURL, err = db.SaveUpstreamIfCurrent(ctx, owner.ID, equivalentURL, updated)
			if err != nil {
				t.Fatal(err)
			}
			changedURL := changed
			changedURL.Binding.UpstreamURL = equivalentURL.URL
			if _, err := db.BeginUpstreamDCR(ctx, owner.ID, equivalentURL, changedURL); err != ErrUpstreamDCRBlocked {
				t.Fatalf("old registration was accepted with a different configured URL: %v", err)
			}
			kind := upstreamDCRKind(upstream.ID)
			var ciphertext string
			if err := db.db.QueryRowContext(ctx, "SELECT value FROM bridge_records WHERE owner=$1 AND kind=$2 AND id=$3", owner.ID, kind, changed.Binding.key()).Scan(&ciphertext); err != nil ||
				ciphertext == "" || strings.Contains(ciphertext, clientID) {
				t.Fatal("registration was not in encrypted records", err)
			}
			confidential := changedURL
			confidential.Binding.RegistrationEndpoint += "/confidential"
			confidential.Method = "client_secret_basic"
			basicReservation, err := db.BeginUpstreamDCR(ctx, owner.ID, equivalentURL, confidential)
			if err != nil || basicReservation.ID == "" {
				t.Fatal("could not reserve Basic registration", err)
			}
			credentials := UpstreamDCRCredentials{
				ClientID: "confidential-client-id", ClientSecret: "fixture-private-credential",
				ClientSecretExpiresAt: 1893456000, Refresh: true,
			}
			if err := db.FinishUpstreamDCR(ctx, owner.ID, equivalentURL, basicReservation, credentials); err != nil {
				t.Fatal("could not store Basic registration", err)
			}
			db.Close()
			db = open()
			basic, err := db.BeginUpstreamDCR(ctx, owner.ID, equivalentURL, confidential)
			if err != nil || basic.ID != basicReservation.ID || basic.ClientID != credentials.ClientID ||
				basic.ClientSecret != credentials.ClientSecret || basic.ClientSecretExpiresAt != credentials.ClientSecretExpiresAt || !basic.Refresh {
				t.Fatal("restart lost Basic registration", err)
			}
			confidential.Method = "none"
			if _, err := db.BeginUpstreamDCR(ctx, owner.ID, equivalentURL, confidential); err != ErrUpstreamDCRBlocked {
				t.Fatalf("replaced a Basic registration with a public client: %v", err)
			}
			if err := db.db.QueryRowContext(ctx, "SELECT value FROM bridge_records WHERE owner=$1 AND kind=$2 AND id=$3", owner.ID, kind, confidential.Binding.key()).Scan(&ciphertext); err != nil ||
				ciphertext == "" || strings.Contains(ciphertext, credentials.ClientSecret) {
				t.Fatal("confidential registration was not in encrypted records", err)
			}
			post := confidential
			post.Method = "client_secret_post"
			if _, err := db.BeginUpstreamDCR(ctx, owner.ID, equivalentURL, post); err != ErrUpstreamDCRBlocked {
				t.Fatalf("POST method reused a Basic client at the same target: %v", err)
			}
			post.Binding.RegistrationEndpoint += "/post"
			postReservation, err := db.BeginUpstreamDCR(ctx, owner.ID, equivalentURL, post)
			if err != nil {
				t.Fatal("could not reserve a POST client", err)
			}
			if err := db.FinishUpstreamDCR(ctx, owner.ID, equivalentURL, postReservation, credentials); err != nil {
				t.Fatal("could not store a POST client", err)
			}
			actual, err := db.BeginUpstreamDCR(ctx, owner.ID, equivalentURL, post)
			if err != nil || actual.ID != postReservation.ID || actual.Method != post.Method ||
				actual.ClientSecret != credentials.ClientSecret || actual.ClientSecretExpiresAt != credentials.ClientSecretExpiresAt {
				t.Fatal("same target did not preserve POST credentials and expiry", err)
			}
			if err := db.DeleteUpstream(ctx, owner.ID, upstream.ID); err != nil {
				t.Fatal(err)
			}
			var count int
			if err := db.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM bridge_records WHERE owner=$1 AND kind=$2", owner.ID, kind).Scan(&count); err != nil || count != 0 {
				t.Fatal("deleted upstream retained DCR records", err)
			}
		})
	}
}
