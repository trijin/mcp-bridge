package main

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"mcp-bridge/internal/gateway"
)

func TestIncomingCIMDRejectsInvalidSelectionBeforeLoad(t *testing.T) {
	const id = "https://publisher.fixture.domain.com/doc"
	client := &http.Client{Transport: incomingCIMDTransport(func(*http.Request) (*http.Response, error) {
		t.Fatal("invalid local callback selection reached the network")
		return nil, nil
	})}
	_, _, err := fetchIncomingCIMD(t.Context(), client, id, []string{"https://publisher.fixture.domain.com/invalid*"})
	if !errors.Is(err, errCIMDCallback) {
		t.Fatalf("invalid local callback selection returned %v", err)
	}
}

func TestIncomingCIMDCancellationStopsAbandonedDial(t *testing.T) {
	const id = "https://publisher.fixture.domain.com/doc"
	started, stopped, release := make(chan struct{}), make(chan struct{}), make(chan struct{})
	defer close(release)
	transport := &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			close(started)
			defer close(stopped)
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-release:
				return nil, errors.New("fixture released")
			}
		},
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	result := make(chan *incomingCIMDFailure, 1)
	go func() {
		_, _, failure := loadIncomingCIMD(ctx, &http.Client{Transport: transport}, id)
		result <- failure
	}()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("dial did not start")
	}
	cancel()
	select {
	case failure := <-result:
		if failure == nil || failure.kind != incomingCIMDTemporary {
			t.Fatalf("cancelled request returned %+v", failure)
		}
	case <-time.After(time.Second):
		t.Fatal("cancelled request did not return")
	}
	select {
	case <-stopped:
	case <-time.After(time.Second):
		t.Fatal("dial kept running after cancellation")
	}
}

func TestIncomingCIMDLoad(t *testing.T) {
	const id = "https://publisher.fixture.domain.com/doc"
	const callback = "https://publisher.fixture.domain.com/callback"
	const second = "http://127.0.0.1:6276/oauth/callback"
	document := strings.Replace(chatGPTShapeCIMDDocument(id, callback), callback+`"]`, callback+`","`+second+`"]`, 1)

	for _, tt := range []struct {
		name        string
		status      int
		body        string
		readErr     error
		requestErr  error
		location    string
		wantFailure incomingCIMDFailureKind
	}{
		{name: "validated document", status: 200, body: document},
		{name: "timeout", requestErr: context.DeadlineExceeded, wantFailure: incomingCIMDTemporary},
		{name: "network denied", requestErr: gateway.ErrNetworkPolicyDenied, wantFailure: incomingCIMDNetworkDenied},
		{name: "truncated body", status: 200, readErr: io.ErrUnexpectedEOF, wantFailure: incomingCIMDTemporary},
		{name: "request timeout", status: 408, wantFailure: incomingCIMDTemporary},
		{name: "rate limited", status: 429, wantFailure: incomingCIMDTemporary},
		{name: "upstream unavailable", status: 503, wantFailure: incomingCIMDTemporary},
		{name: "redirect", status: 307, location: "https://publisher.fixture.domain.com/next", wantFailure: incomingCIMDUnexpectedStatus},
		{name: "malformed redirect", status: 307, location: "https://%", wantFailure: incomingCIMDUnexpectedStatus},
		{name: "not found", status: 404, wantFailure: incomingCIMDUnexpectedStatus},
		{name: "malformed body", status: 200, body: "{", wantFailure: incomingCIMDInvalidDocument},
		{name: "id changed", status: 200, body: strings.Replace(document, id, id+"/other", 1), wantFailure: incomingCIMDChangedAuthority},
		{name: "profile unsupported", status: 200, body: strings.Replace(document, `"jwks_uri":`, `"client_secret":"fixture","jwks_uri":`, 1), wantFailure: incomingCIMDUnsupportedProfile},
		{name: "no callbacks", status: 200, body: strings.Replace(document, `["`+callback+`","`+second+`"]`, "[]", 1), wantFailure: incomingCIMDChangedAuthority},
	} {
		t.Run(tt.name, func(t *testing.T) {
			requests := 0
			client := &http.Client{Transport: incomingCIMDTransport(func(req *http.Request) (*http.Response, error) {
				requests++
				if req.URL.String() != id {
					t.Fatal("requested a URL other than the document")
				}
				if tt.requestErr != nil {
					return nil, tt.requestErr
				}
				var body io.Reader = strings.NewReader(tt.body)
				if tt.readErr != nil {
					body = iotest.ErrReader(tt.readErr)
				}
				header := http.Header{
					"Content-Type": {"application/json"}, "Cache-Control": {"max-age=300"},
				}
				if tt.location != "" {
					header.Set("Location", tt.location)
				}
				return &http.Response{StatusCode: tt.status, Header: header, Body: io.NopCloser(body)}, nil
			})}
			doc, response, failure := loadIncomingCIMD(t.Context(), client, id)
			if requests != 1 {
				t.Fatalf("made %d requests", requests)
			}
			if tt.wantFailure != 0 {
				if failure == nil || failure.kind != tt.wantFailure {
					t.Fatalf("expected failure %d, got %+v", tt.wantFailure, failure)
				}
				return
			}
			if failure != nil || len(doc.RedirectURIs) != 2 || !doc.Refresh || !doc.allowsCallback(callback) || !doc.allowsCallback(second) {
				t.Fatalf("expected full public projection, got %+v, %+v", doc, failure)
			}
			for _, rejected := range []string{callback + "/", callback + "?x=1", callback + "#fragment", callback + "*"} {
				if doc.allowsCallback(rejected) {
					t.Fatalf("accepted undeclared or invalid callback %q", rejected)
				}
			}
			if freshness := response.automaticFreshUntil().Sub(response.received); freshness <= 0 || freshness > 5*time.Minute {
				t.Fatalf("unexpected freshness %v", freshness)
			}
		})
	}
}

func TestIncomingCIMDAutomaticFreshness(t *testing.T) {
	received := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	date := received.Add(-30 * time.Second).Format(http.TimeFormat)
	for _, tt := range []struct {
		name   string
		header http.Header
		reuse  time.Duration
	}{
		{"default", nil, 58 * time.Second},
		{"clamp", http.Header{"Cache-Control": {"max-age=10000"}}, time.Hour - 2*time.Second},
		{"age and delay", http.Header{"Cache-Control": {"max-age=300"}, "Age": {"60"}, "Date": {date}}, 238 * time.Second},
		{"older date", http.Header{"Cache-Control": {"max-age=300"}, "Age": {"5"}, "Date": {date}}, 270 * time.Second},
		{"no-store", http.Header{"Cache-Control": {"private, max-age=300", "No-Store"}}, 0},
		{"no-cache", http.Header{"Cache-Control": {"max-age=300, no-cache"}}, 0},
		{"stale", http.Header{"Cache-Control": {"max-age=300"}, "Age": {"299"}}, 0},
		{"zero age", http.Header{"Cache-Control": {"max-age=0"}}, 0},
		{"conflicting lifetimes", http.Header{"Cache-Control": {"max-age=300", "max-age=500"}}, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			response := incomingCIMDHTTPMetadata{header: tt.header, started: received.Add(-2 * time.Second), received: received}
			var want time.Time
			if tt.reuse != 0 {
				want = received.Add(tt.reuse)
			}
			if got := response.automaticFreshUntil(); !got.Equal(want) {
				t.Fatalf("expiry %v, want %v", got, want)
			}
		})
	}
}
