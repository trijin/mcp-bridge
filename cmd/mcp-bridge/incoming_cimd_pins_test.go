package main

import (
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"mcp-bridge/internal/core"
)

func TestIncomingCIMDUnknownCommandDoesNotStartServer(t *testing.T) {
	savedArgs := os.Args
	t.Cleanup(func() { os.Args = savedArgs })
	os.Args = []string{"mcp-bridge", "cimd-approv"}
	t.Setenv("ENCRYPTION_KEY", "")
	if err := run(); err == nil || err.Error() != "неизвестная команда CIMD" {
		t.Fatal("unknown CIMD command entered configuration or server startup", err)
	}
}

func TestIncomingCIMDFreshness(t *testing.T) {
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	received := now.Add(2 * time.Second)
	for _, tt := range []struct {
		name string
		head http.Header
		want time.Duration
	}{
		{"default bound", nil, 24*time.Hour - 2*time.Second},
		{"cap server max age", http.Header{"Cache-Control": {"max-age=999999"}}, 24*time.Hour - 2*time.Second},
		{"age and delay", http.Header{"Cache-Control": {"max-age=60"}, "Age": {"35"}, "Date": {now.Format(http.TimeFormat)}}, 23 * time.Second},
		{"older date", http.Header{"Cache-Control": {"max-age=60"}, "Date": {now.Add(-40 * time.Second).Format(http.TimeFormat)}}, 18 * time.Second},
		{"expires", http.Header{"Date": {now.Format(http.TimeFormat)}, "Expires": {now.Add(time.Minute).Format(http.TimeFormat)}}, 58 * time.Second},
		{"prefer max age", http.Header{"Cache-Control": {"max-age=30"}, "Expires": {"ambiguous"}}, 28 * time.Second},
		{"exhausted", http.Header{"Cache-Control": {"max-age=60"}, "Age": {"60"}}, 0},
		{"duplicate", http.Header{"Cache-Control": {"max-age=60", "max-age=90"}}, 0},
		{"uninterpretable", http.Header{"Cache-Control": {`fixture="optional,max-age=90,another"`}}, 0},
		{"malformed directive", http.Header{"Cache-Control": {"max-age =60"}}, 0},
		{"no-cache", http.Header{"Cache-Control": {"no-cache, max-age=60"}}, 0},
		{"no-store", http.Header{"Cache-Control": {"no-store"}}, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := incomingCIMDExpiry(incomingCIMDHTTPMetadata{header: tt.head, started: now, received: received})
			if tt.want == 0 && !errors.Is(err, errCIMDFreshness) ||
				tt.want != 0 && (err != nil || !got.Equal(received.Add(tt.want))) {
				t.Fatal("wrong CIMD freshness", got, err)
			}
		})
	}
}

func TestIncomingCIMDPinCommands(t *testing.T) {
	ctx := t.Context()
	cfg := config{PublicBaseURL: "https://bridge.fixture.domain.com"}
	db, err := core.Open(ctx, core.Config{Driver: "sqlite", DSN: filepath.Join(t.TempDir(), "cimd.db"), Key: make([]byte, 32)})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	const id = "https://publisher.fixture.domain.com/doc"
	const callback = "https://publisher.fixture.domain.com/callback"
	const base = `{"client_id":"` + id + `","client_name":"Fixture","redirect_uris":["` + callback +
		`"],"grant_types":["authorization_code"],"response_types":["code"],"token_endpoint_auth_method":"none"}`
	var requests int
	document := base
	var networkErr error
	cacheControl := "max-age=60"
	var onRequest func()
	client := &http.Client{Transport: incomingCIMDTransport(func(r *http.Request) (*http.Response, error) {
		requests++
		if r.URL.String() != id || r.Method != http.MethodGet {
			t.Fatal("unexpected preflight request")
		}
		if onRequest != nil {
			onRequest()
		}
		if networkErr != nil {
			return nil, networkErr
		}
		return &http.Response{StatusCode: 200, Header: http.Header{
			"Content-Type": {"application/json"}, "Cache-Control": {cacheControl},
		}, Body: io.NopCloser(strings.NewReader(document))}, nil
	})}
	run := func(command string, args ...string) error {
		return runIncomingCIMDPinCommand(ctx, db, cfg, client, io.Discard, command, args)
	}
	read := func() core.IncomingCIMDPin {
		got, err := db.ObserveIncomingCIMD(ctx, cfg.PublicBaseURL, id)
		if err != nil {
			t.Fatal(err)
		}
		return got.Pin
	}
	cfg.IncomingOAuthClients = []core.IncomingOAuthClient{{ID: id}}
	if err := run("cimd-approve", id, callback); err == nil || requests != 0 {
		t.Fatal("static collision reached the network", err)
	}
	cfg.IncomingOAuthClients = nil
	if err := run("cimd-approve", id, callback); err != nil {
		t.Fatal(err)
	}
	approved := read()
	networkErr = errors.New("temporary fixture error")
	if err := run("cimd-recheck", id); err == nil || !read().ExpiresAt.Equal(approved.ExpiresAt) {
		t.Fatal("network error changed approval", err)
	}
	networkErr = nil
	cacheControl = "no-store"
	if err := run("cimd-recheck", id); err == nil || !read().ExpiresAt.Equal(approved.ExpiresAt) {
		t.Fatal("invalid freshness changed approval", err)
	}
	cacheControl = "max-age=120"
	document = strings.Replace(base, `"authorization_code"`, `"authorization_code","refresh_token"`, 1)
	if err := run("cimd-recheck", id); err != nil {
		t.Fatal(err)
	}
	renewed := read()
	if renewed.Generation != approved.Generation || renewed.Refresh || !renewed.ExpiresAt.After(approved.ExpiresAt) {
		t.Fatal("renewal changed generation, widened capabilities, or did not renew")
	}
	document = strings.Replace(base, callback, callback+"/other", 1)
	cacheControl = "max-age=0"
	if err := run("cimd-recheck", id); !errors.Is(err, errCIMDFreshness) ||
		read().Generation != renewed.Generation || !read().ExpiresAt.Equal(renewed.ExpiresAt) {
		t.Fatal("stale response changed approval", err)
	}
	cacheControl = "max-age=120"
	onRequest = func() {
		got, err := db.ObserveIncomingCIMD(ctx, cfg.PublicBaseURL, id)
		if err != nil {
			t.Fatal(err)
		}
		next := got.Pin
		if _, err := db.ApproveIncomingCIMD(ctx, got, next); err != nil {
			t.Fatal(err)
		}
	}
	if err := run("cimd-recheck", id); !errors.Is(err, core.ErrConflict) || read().Generation == renewed.Generation {
		t.Fatal("late negative result affected new generation", err)
	}
	onRequest = nil
	if err := run("cimd-recheck", id); err == nil || read().Generation != "" {
		t.Fatal("confirmed loss did not revoke", err)
	}
	document = base
	if err := run("cimd-approve", id, callback); err != nil {
		t.Fatal(err)
	}
	before := requests
	if err := run("cimd-inspect", id); err != nil {
		t.Fatal(err)
	}
	if err := run("cimd-revoke", id); err != nil || requests != before || read().Generation != "" {
		t.Fatal("offline commands reached the network or failed", err)
	}
	document = strings.Replace(base, `"authorization_code"`, `"authorization_code","refresh_token"`, 1)
	if err := run("cimd-approve", id, callback); err != nil {
		t.Fatal(err)
	}
	refreshPin := read()
	document = strings.Replace(base, `"authorization_code"`, `null`, 1)
	if err := run("cimd-recheck", id); !errors.Is(err, errCIMDDocument) || read().Generation != refreshPin.Generation {
		t.Fatal("malformed capabilities revoked a pin", err)
	}
	document = strings.Replace(base, `"authorization_code"`, `"authorization_code","client_credentials"`, 1)
	if err := run("cimd-recheck", id); err == nil || read().Generation != "" {
		t.Fatal("well-formed incompatible extension hid refresh loss", err)
	}
}
