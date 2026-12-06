package main

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"mcp-bridge/internal/core"
	"mcp-bridge/internal/gateway"
)

func TestTargetSchedule(t *testing.T) {
	start := time.Date(2026, 1, 2, 12, 0, 0, 0, time.UTC)
	catalogDates := make(map[time.Time]bool)
	for _, id := range []string{"first", "second", "third", "fourth"} {
		target := core.Target{Owner: "sample", ID: id}
		catalog := nextCheck(target, start, catalogInterval)
		health := nextCheck(target, start, defaultHealthInterval)
		catalogDates[catalog] = true
		if !catalog.After(start) || catalog.Sub(start) > time.Hour || nextCheck(target, catalog, catalogInterval).Sub(catalog) != time.Hour {
			t.Fatal("catalog schedule is not hourly")
		}
		if !health.After(start) || health.Sub(start) > time.Minute || nextCheck(target, health, defaultHealthInterval).Sub(health) != time.Minute {
			t.Fatal("availability schedule is not minutely")
		}
	}
	if len(catalogDates) < 2 {
		t.Fatal("scheduled catalog refreshes are concentrated at one time")
	}
}

func TestDelayedScanChecksEachDueTargetOnce(t *testing.T) {
	start := time.Date(2026, 1, 2, 12, 0, 0, 0, time.UTC)
	target := core.Target{Owner: "sample", ID: "first"}
	due := nextCheck(target, start, catalogInterval)
	checks := 0
	check := func(context.Context, string, string) error {
		checks++
		return nil
	}
	runDueChecks(t.Context(), []core.Target{target}, catalogInterval, catalogTimeout, start, due.Add(-time.Nanosecond), check)
	if checks != 0 {
		t.Fatal("catalog dispatched before its slot")
	}
	runDueChecks(t.Context(), []core.Target{target}, catalogInterval, catalogTimeout, start, due.Add(3*time.Hour), check)
	if checks != 1 {
		t.Fatal("overdue catalog checks were replayed")
	}
}

func TestDueChecksRespectCancellationAndConcurrency(t *testing.T) {
	start := time.Now()
	targets := make([]core.Target, checkParallel*2)
	for i := range targets {
		targets[i] = core.Target{Owner: "sample", ID: string(rune('a' + i))}
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	entered := make(chan struct{}, len(targets))
	var running, peak atomic.Int64
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		runDueChecks(ctx, targets, defaultHealthInterval, healthTimeout, start, start.Add(defaultHealthInterval), func(ctx context.Context, _, _ string) error {
			count := running.Add(1)
			defer running.Add(-1)
			for previous := peak.Load(); count > previous && !peak.CompareAndSwap(previous, count); previous = peak.Load() {
			}
			entered <- struct{}{}
			<-ctx.Done()
			return ctx.Err()
		})
	}()
	deadline := time.After(2 * time.Second)
	for range checkParallel {
		select {
		case <-entered:
		case <-deadline:
			t.Fatal("checks failed to dispatch")
		}
	}
	cancel()
	select {
	case <-finished:
	case <-deadline:
		t.Fatal("checks failed to shut down after cancellation")
	}
	if peak.Load() != checkParallel || running.Load() != 0 {
		t.Fatal("checks exceeded the concurrency cap or remained running")
	}
}

func TestRefreshProducersSerializeByOwnerAndUpstream(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		first, release := make(chan struct{}), make(chan struct{})
		unblock := sync.OnceFunc(func() { close(release) })
		defer unblock()
		var entered atomic.Int32
		refresh := serializeCatalogRefresh(func(_ context.Context, owner, id string) error {
			if owner == "owner" && id == "upstream" {
				if entered.Add(1) == 1 {
					close(first)
					<-release
				}
			}
			return nil
		})
		scheduled, manual := make(chan error, 1), make(chan error, 1)
		go func() { scheduled <- refresh(t.Context(), "owner", "upstream") }()
		<-first
		go func() { manual <- refresh(t.Context(), "owner", "upstream") }()
		synctest.Wait()
		if entered.Load() != 1 {
			t.Fatal("manual refresh entered before the scheduled refresh completed")
		}

		if err := refresh(t.Context(), "another", "upstream"); err != nil {
			t.Fatal(err)
		}
		if err := refresh(t.Context(), "owner", "another"); err != nil {
			t.Fatal(err)
		}
		waiting, cancel := context.WithCancel(t.Context())
		cancelled := make(chan error, 1)
		go func() { cancelled <- refresh(waiting, "owner", "upstream") }()
		synctest.Wait()
		cancel()
		if err := <-cancelled; !errors.Is(err, context.Canceled) {
			t.Fatalf("waiting refresh returned %v", err)
		}

		unblock()
		if err := <-scheduled; err != nil {
			t.Fatal(err)
		}
		if err := <-manual; err != nil || entered.Load() != 2 {
			t.Fatalf("manual refresh did not proceed after the scheduled refresh: %v", err)
		}
	})
}

func TestScheduledCatalogAndRunnerAvailability(t *testing.T) {
	ctx, stop := context.WithTimeout(t.Context(), 25*time.Second)
	defer stop()
	db, err := core.Open(ctx, core.Config{Driver: "sqlite", DSN: filepath.Join(t.TempDir(), "db"), Key: make([]byte, 32)})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	owner, err := db.Register(ctx, "runner-admin", "fixture-password", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SetSettings(ctx, owner.ID, core.Settings{
		Registration: "closed", PrivateMode: "selected", AllowedCIDRs: []string{"127.0.0.1/32"},
	}); err != nil {
		t.Fatal(err)
	}

	fixture := mcp.NewServer(&mcp.Implementation{Name: "runner-fixture", Version: "1"}, nil)
	mcp.AddTool(fixture, &mcp.Tool{Name: "known"}, func(context.Context, *mcp.CallToolRequest, struct{}) (*mcp.CallToolResult, any, error) {
		return &mcp.CallToolResult{}, nil, nil
	})
	healthy := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return fixture }, nil)
	var available atomic.Bool
	var listCalls atomic.Int32
	fixture.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
			if method == "tools/list" {
				listCalls.Add(1)
			}
			return next(ctx, method, req)
		}
	})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !available.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		healthy.ServeHTTP(w, r)
	}))
	defer upstream.Close()
	u, err := db.SaveUpstream(ctx, owner.ID, core.Upstream{Name: "fixture", URL: upstream.URL, Transport: "streamable"})
	if err != nil {
		t.Fatal(err)
	}
	// Place the fixture outside the next catalog slot by choosing a saved
	// upstream whose stable phase cannot fall within this short test.
	deadline, _ := ctx.Deadline()
	for !nextCheck(core.Target{ID: u.ID}, time.Now(), catalogInterval).After(deadline) {
		if err := db.DeleteUpstream(ctx, owner.ID, u.ID); err != nil {
			t.Fatal(err)
		}
		u.ID = ""
		u, err = db.SaveUpstream(ctx, owner.ID, u)
		if err != nil {
			t.Fatal(err)
		}
	}
	targets := []core.Target{{Owner: owner.ID, ID: u.ID}}
	backend := gateway.CoreBackend{DB: db}
	refresh := serializeCatalogRefresh(backend.Refresh)
	start := time.Now()
	due := nextCheck(targets[0], start, catalogInterval)
	available.Store(true)
	runDueChecks(ctx, targets, catalogInterval, catalogTimeout, start, due, refresh)
	withCatalog, err := db.Upstream(ctx, owner.ID, u.ID)
	if err != nil || len(withCatalog.Catalog) != 1 || listCalls.Load() != 1 {
		t.Fatal("catalog did not refresh in its scheduled slot", err)
	}
	cached := string(withCatalog.Catalog[0])
	available.Store(false)
	runDueChecks(ctx, targets, catalogInterval, catalogTimeout, due, due.Add(catalogInterval), refresh)
	afterFailure, err := db.Upstream(ctx, owner.ID, u.ID)
	if err != nil || len(afterFailure.Catalog) != 1 || string(afterFailure.Catalog[0]) != cached || afterFailure.Unavailable {
		t.Fatal("failed catalog refresh changed the catalog or availability", err)
	}
	served := make(chan error, 1)
	go func() {
		served <- serve(ctx, config{Listen: "127.0.0.1:0", PublicBaseURL: "http://localhost", HealthInterval: dispatchTick}, db)
	}()
	defer func() {
		stop()
		if err := <-served; err != nil {
			t.Errorf("runner shut down with an error: %v", err)
		}
	}()

	waitForAvailability := func(wantUnavailable bool) {
		t.Helper()
		tick := time.NewTicker(50 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				t.Fatalf("runner did not set unavailable=%t", wantUnavailable)
			case <-tick.C:
				current, err := db.Upstream(ctx, owner.ID, u.ID)
				if err != nil {
					t.Fatal(err)
				}
				if len(current.Catalog) != 1 || string(current.Catalog[0]) != cached {
					t.Fatal("availability worker changed the known catalog")
				}
				if current.Unavailable == wantUnavailable {
					return
				}
			}
		}
	}
	waitForAvailability(true)
	available.Store(true)
	waitForAvailability(false)
	notices, err := db.Notices(ctx, owner.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, event := range []string{"unavailable", "recovered"} {
		if !slices.ContainsFunc(notices, func(notice core.Notice) bool { return notice.Event == event }) {
			t.Fatalf("missing internal notice for %s", event)
		}
	}
	if listCalls.Load() != 1 {
		t.Fatal("availability worker listed tools")
	}
}

func TestRunnerFinishesCancelledDelivery(t *testing.T) {
	ctx, stop := context.WithTimeout(t.Context(), shutdownTimeout)
	defer stop()
	db, err := core.Open(ctx, core.Config{Driver: "sqlite", DSN: filepath.Join(t.TempDir(), "db"), Key: make([]byte, 32)})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	owner, err := db.Register(ctx, "runner-admin", "fixture-password", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SetSettings(ctx, owner.ID, core.Settings{
		Registration: "closed", PrivateMode: "selected", AllowedCIDRs: []string{"127.0.0.1/32"},
	}); err != nil {
		t.Fatal(err)
	}

	var requests atomic.Int32
	started := make(chan struct{})
	disconnected := make(chan struct{})
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if requests.Add(1) != 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		if r.Method != http.MethodPost || r.URL.Path != "/runner-test" {
			t.Errorf("unexpected provider request: %s %s", r.Method, r.URL.Path)
		}
		// Drain the body so the HTTP server can detect the disconnect
		// while the fixture is withholding its response.
		if _, err := io.Copy(io.Discard, r.Body); err != nil {
			t.Errorf("read provider request: %v", err)
		}
		close(started)
		select {
		case <-r.Context().Done():
			close(disconnected)
		case <-ctx.Done():
		}
	}))
	defer provider.Close()
	channel, err := db.SaveChannel(ctx, owner.ID, core.Channel{Kind: "ntfy", Name: "fixture", Enabled: true,
		Config: map[string]string{"base_url": provider.URL, "topic": "runner-test", "token": "fixture-secret"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SetRoutes(ctx, owner.ID, map[string][]string{"upstream_added": {channel.ID}}); err != nil {
		t.Fatal(err)
	}
	if err := db.Notify(ctx, owner.ID, "upstream_added", "fixture event"); err != nil {
		t.Fatal(err)
	}

	runner, stopRunner := context.WithCancel(ctx)
	finished := make(chan struct{})
	var serveErr error
	go func() {
		defer close(finished)
		serveErr = serve(runner, config{Listen: "127.0.0.1:0", PublicBaseURL: "http://localhost", HealthInterval: dispatchTick}, db)
	}()
	defer func() {
		stopRunner()
		<-finished
	}()
	select {
	case <-started:
	case <-finished:
		t.Fatalf("runner exited before sending notification: %v", serveErr)
	case <-ctx.Done():
		t.Fatal("runner did not start sending the queued notification")
	}

	stopRunner()
	select {
	case <-finished:
		if serveErr != nil {
			t.Fatal(serveErr)
		}
	case <-ctx.Done():
		t.Fatal("runner did not shut down within the deadline")
	}
	select {
	case <-disconnected:
	case <-ctx.Done():
		t.Fatal("provider did not observe cancellation")
	}

	notices, err := db.Notices(ctx, owner.ID)
	if err != nil {
		t.Fatal(err)
	}
	failures := 0
	for _, notice := range notices {
		if notice.Event != "delivery_failed" {
			continue
		}
		failures++
		if notice.Text != "Не удалось доставить уведомление во внешний канал." {
			t.Fatal("delivery failure did not use the generic notice")
		}
	}
	if failures != 1 || requests.Load() != 1 {
		t.Fatalf("expected one request and one failure, got %d and %d", requests.Load(), failures)
	}
	if _, err := db.ClaimDelivery(ctx); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("expected an empty delivery queue, got %v", err)
	}
}
