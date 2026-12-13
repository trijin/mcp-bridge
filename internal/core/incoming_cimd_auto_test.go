package core

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"sync"
	"testing"
	"time"
)

const (
	autoTestOrigin        = "https://bridge.fixture.test"
	autoTestID            = "https://publisher.fixture.test/client.json"
	autoTestCallback      = "https://client.fixture.test/callback"
	autoTestOtherCallback = "https://client.fixture.test/another"
)

type autoCIMDFixture struct {
	t             *testing.T
	ctx           context.Context
	cfg           Config
	first, second *IncomingOAuth
	now           time.Time
}

func testAutoCIMD(t *testing.T, run func(autoCIMDFixture)) {
	t.Helper()
	for _, driver := range []string{"sqlite", "postgres"} {
		t.Run(driver, func(t *testing.T) {
			ctx := t.Context()
			cfg := storageConfig(t, driver)
			s, err := Open(ctx, cfg)
			checkAccountErr(t, err, nil)
			t.Cleanup(func() { s.Close() })
			other, err := Open(ctx, cfg)
			checkAccountErr(t, err, nil)
			t.Cleanup(func() { other.Close() })
			for _, name := range []string{"a", "b", "c"} {
				_, err := s.db.ExecContext(ctx, "INSERT INTO bridge_accounts (id,login,password,admin,blocked) VALUES ($1,$1,'unused',FALSE,FALSE)", name)
				checkAccountErr(t, err, nil)
			}
			first, err := s.NewIncomingOAuth(autoTestOrigin, nil)
			checkAccountErr(t, err, nil)
			second, err := other.NewIncomingOAuth(autoTestOrigin, nil)
			checkAccountErr(t, err, nil)
			run(autoCIMDFixture{t, ctx, cfg, first, second, time.Now()})
		})
	}
}

func (f *autoCIMDFixture) begin(o *IncomingOAuth, owner, id, callback string) (IncomingAutoCIMDObservation, *IncomingAutoCIMDLease, error) {
	return o.beginIncomingAutoCIMD(f.ctx, owner, id, callback, func() time.Time { return f.now })
}

func (f *autoCIMDFixture) lease(o *IncomingOAuth, owner, id, callback string) *IncomingAutoCIMDLease {
	f.t.Helper()
	got, lease, err := f.begin(o, owner, id, callback)
	if lease == nil || got.Generation != "" || err != nil {
		f.t.Fatalf("want lease, got %+v %v %v", got, lease, err)
	}
	return lease
}

func (f *autoCIMDFixture) complete(o *IncomingOAuth, lease *IncomingAutoCIMDLease, result IncomingAutoCIMDResult) (IncomingAutoCIMDObservation, error) {
	return o.completeIncomingAutoCIMD(f.ctx, lease, result, func() time.Time { return f.now })
}

func (f *autoCIMDFixture) accepted(id string) IncomingAutoCIMDResult {
	return IncomingAutoCIMDResult{
		Profile:    IncomingAutoCIMDProfile{id, "Public client", []string{autoTestCallback, autoTestOtherCallback}, true},
		FreshUntil: f.now.Add(5 * time.Minute),
	}
}

func (f *autoCIMDFixture) active(generation string, want bool) {
	f.t.Helper()
	active, err := autoCIMDGenerationActive(f.ctx, f.second.core.db, autoTestOrigin, autoTestID, generation)
	if err != nil || active != want {
		f.t.Fatalf("generation active = %v, want %v (%v)", active, want, err)
	}
}

func TestIncomingAutoCIMDFreshness(t *testing.T) {
	testAutoCIMD(t, func(f autoCIMDFixture) {
		t := f.t
		_, _, err := f.begin(f.first, "a", autoTestID, autoTestCallback)
		checkAccountErr(t, err, ErrIncomingOAuthClient)
		checkAccountErr(t, f.first.core.SetIncomingAutoCIMD(f.ctx, true), nil)
		lease := f.lease(f.first, "a", autoTestID, autoTestCallback)
		initial, err := f.complete(f.first, lease, f.accepted(autoTestID))
		checkAccountErr(t, err, nil)
		f.active(initial.Generation, true)
		cached, lease, err := f.begin(f.second, "b", autoTestID, autoTestOtherCallback)
		if err != nil || lease != nil || cached.Generation != initial.Generation {
			t.Fatal("snapshot not shared", err)
		}
		f.now = f.now.Add(5 * time.Minute)
		lease = f.lease(f.second, "a", autoTestID, autoTestCallback)
		_, err = f.complete(f.second, lease, IncomingAutoCIMDResult{Failure: IncomingAutoCIMDTransient})
		checkAccountErr(t, err, ErrIncomingAutoCIMDBusy)
		f.active(initial.Generation, true)
		_, _, err = f.begin(f.first, "a", autoTestID, autoTestCallback)
		checkAccountErr(t, err, ErrIncomingAutoCIMDBusy)
		f.now = f.now.Add(autoCIMDRetryDelay)
		lease = f.lease(f.first, "a", autoTestID, "https://client.fixture.test/missing")
		uncached := f.accepted(autoTestID)
		uncached.FreshUntil = time.Time{}
		uncached.Profile.RedirectURIs[0], uncached.Profile.RedirectURIs[1] = uncached.Profile.RedirectURIs[1], uncached.Profile.RedirectURIs[0]
		_, err = f.complete(f.first, lease, uncached)
		checkAccountErr(t, err, ErrIncomingOAuthClient)
		f.active(initial.Generation, true)
		stored, err := readAutoCIMD(f.ctx, f.second.core.db, autoCIMDIdentity{issuer: autoTestOrigin, clientID: autoTestID})
		if err != nil || stored.Snapshot != nil || stored.Fingerprint == "" {
			t.Fatal("no-store retained a profile or lost its fingerprint", err)
		}
		lease = f.lease(f.second, "b", autoTestID, autoTestCallback)
		admitted, err := f.complete(f.second, lease, uncached)
		checkAccountErr(t, err, nil)
		if admitted.Generation != initial.Generation || len(admitted.Profile.RedirectURIs) != 2 {
			t.Fatal("no-store did not admit its own verified operation")
		}
		lease = f.lease(f.second, "b", autoTestID, autoTestCallback)
		changed := f.accepted(autoTestID)
		changed.Profile.Refresh = false
		replacement, err := f.complete(f.second, lease, changed)
		checkAccountErr(t, err, nil)
		f.active(initial.Generation, false)
		f.active(replacement.Generation, true)
		f.now = f.now.Add(5 * time.Minute)
		lease = f.lease(f.first, "b", autoTestID, autoTestCallback)
		_, err = f.complete(f.first, lease, IncomingAutoCIMDResult{Failure: IncomingAutoCIMDTerminal})
		checkAccountErr(t, err, ErrIncomingOAuthClient)
		f.active(replacement.Generation, false)
		f.now = f.now.Add(autoCIMDRetryDelay)
		lease = f.lease(f.first, "b", autoTestID, autoTestCallback)
		again, err := f.complete(f.first, lease, f.accepted(autoTestID))
		checkAccountErr(t, err, nil)
		f.active(initial.Generation, false)
		f.active(again.Generation, true)
	})
}

func TestIncomingAutoCIMDFencing(t *testing.T) {
	testAutoCIMD(t, func(f autoCIMDFixture) {
		t := f.t
		checkAccountErr(t, f.first.core.SetIncomingAutoCIMD(f.ctx, true), nil)
		var race sync.WaitGroup
		var leases [2]*IncomingAutoCIMDLease
		var errs [2]error
		for i, o := range []*IncomingOAuth{f.first, f.second} {
			race.Go(func() { _, leases[i], errs[i] = f.begin(o, "a", autoTestID, autoTestCallback) })
		}
		race.Wait()
		if leases[0] == nil && leases[1] != nil {
			f.first, f.second = f.second, f.first
			leases[0], leases[1] = leases[1], leases[0]
			errs[0], errs[1] = errs[1], errs[0]
		}
		if leases[0] == nil || leases[1] != nil || errs[0] != nil || !errors.Is(errs[1], ErrIncomingAutoCIMDBusy) {
			t.Fatal("expected exactly one lease", errs)
		}
		old := leases[0]
		_, err := f.complete(f.second, old, f.accepted(autoTestID))
		checkAccountErr(t, err, ErrConflict)
		f.now = f.now.Add(autoCIMDLeaseTTL)
		_, err = f.complete(f.first, old, f.accepted(autoTestID))
		checkAccountErr(t, err, ErrConflict)
		current := f.lease(f.second, "a", autoTestID, autoTestCallback)
		_, err = f.complete(f.first, old, f.accepted(autoTestID))
		checkAccountErr(t, err, ErrConflict)
		s, err := Open(f.ctx, f.cfg)
		checkAccountErr(t, err, nil)
		t.Cleanup(func() { s.Close() })
		restarted, err := s.NewIncomingOAuth(autoTestOrigin, nil)
		checkAccountErr(t, err, nil)
		_, err = f.complete(restarted, current, f.accepted(autoTestID))
		checkAccountErr(t, err, ErrConflict)
		pin, err := s.ObserveIncomingCIMD(f.ctx, autoTestOrigin, autoTestID)
		checkAccountErr(t, err, nil)
		approved, err := s.ApproveIncomingCIMD(f.ctx, pin, IncomingCIMDPin{
			Origin: autoTestOrigin, ClientID: autoTestID, ClientName: "Manual",
			RedirectURIs: []string{autoTestCallback}, ExpiresAt: time.Now().Add(time.Hour),
		})
		checkAccountErr(t, err, nil)
		_, err = f.complete(f.second, current, f.accepted(autoTestID))
		checkAccountErr(t, err, ErrConflict)
		_, _, err = f.begin(restarted, "a", autoTestID, autoTestCallback)
		checkAccountErr(t, err, ErrIncomingOAuthClient)
		f.now = approved.ExpiresAt
		expired := f.lease(f.second, "a", autoTestID, autoTestCallback)
		pin, err = s.ObserveIncomingCIMD(f.ctx, autoTestOrigin, autoTestID)
		checkAccountErr(t, err, nil)
		approved.ExpiresAt = f.now.Add(time.Hour)
		_, err = s.ApproveIncomingCIMD(f.ctx, pin, approved)
		checkAccountErr(t, err, nil)
		_, err = f.complete(f.second, expired, f.accepted(autoTestID))
		checkAccountErr(t, err, ErrConflict)
		pin, err = s.ObserveIncomingCIMD(f.ctx, autoTestOrigin, autoTestID)
		checkAccountErr(t, err, nil)
		checkAccountErr(t, s.RevokeIncomingCIMD(f.ctx, pin), nil)
		old = f.lease(restarted, "a", autoTestID, autoTestCallback)
		checkAccountErr(t, f.first.core.SetIncomingAutoCIMD(f.ctx, false), nil)
		checkAccountErr(t, f.second.core.SetIncomingAutoCIMD(f.ctx, true), nil)
		current = f.lease(f.first, "a", autoTestID, autoTestCallback)
		_, err = f.complete(restarted, old, f.accepted(autoTestID))
		checkAccountErr(t, err, ErrConflict)
		_, err = f.complete(f.first, current, f.accepted(autoTestID))
		checkAccountErr(t, err, nil)
	})
}

func TestIncomingAutoCIMDQuotas(t *testing.T) {
	testAutoCIMD(t, func(f autoCIMDFixture) {
		t := f.t
		checkAccountErr(t, f.first.core.SetIncomingAutoCIMD(f.ctx, true), nil)
		owner := "a"
		for i := range autoCIMDOwnerProfiles {
			id := fmt.Sprintf("https://publisher%d.fixture.test/client", i)
			lease := f.lease(f.first, owner, id, autoTestCallback)
			observation, err := f.complete(f.first, lease, f.accepted(id))
			checkAccountErr(t, err, nil)
			checkAccountErr(t, f.first.core.write(f.ctx, func(tx *sql.Tx) error {
				if err := checkAutoCIMDOwner(f.ctx, tx, owner); err != nil {
					return err
				}
				if _, _, err := lockAutoCIMD(f.ctx, tx); err != nil {
					return err
				}
				record := fmt.Sprintf("fixture-%d", i)
				if err := f.first.core.store(f.ctx, tx, owner, "grant", record, "", Grant{}); err != nil {
					return err
				}
				return retainAutoCIMDArtifact(f.ctx, tx, observation, "grant", record, f.now, f.now.Add(time.Hour))
			}), nil)
			// Spread out requests so the 8-per-domain/owner window can roll
			// while the extended flow holds remain live.
			if i == autoCIMDOwnerStarts-1 {
				f.now = f.now.Add(autoCIMDStartWindow)
			}
		}
		f.now = f.now.Add(autoCIMDStartWindow)
		_, _, err := f.begin(f.second, owner, autoTestID, autoTestCallback)
		checkAccountErr(t, err, ErrIncomingAutoCIMDBusy)
		shared := "https://publisher0.fixture.test/client"
		obs, lease, err := f.begin(f.second, "b", shared, autoTestCallback)
		if err != nil || lease != nil || obs.Generation == "" {
			t.Fatal("a different owner should reserve the shared ID", err)
		}
		var count int
		err = f.first.core.db.QueryRowContext(f.ctx, `SELECT count(*) FROM (
			SELECT owner FROM bridge_auto_cimd_holds WHERE profile=$1 AND expires>$2
			UNION SELECT owner FROM bridge_auto_cimd_artifact_holds WHERE profile=$1 AND expires>$2
		) AS holders`, obs.identity.key(), f.now.UnixNano()).Scan(&count)
		checkAccountErr(t, err, nil)
		if count != 2 {
			t.Fatal("shared profile not charged to both owners", count)
		}
		// Fill the remaining slots with one old unused row and live rows.
		for i := autoCIMDOwnerProfiles; i < autoCIMDProfiles; i++ {
			key := fmt.Sprintf("filler-%03d", i)
			_, err := f.first.core.db.ExecContext(f.ctx, "INSERT INTO bridge_auto_cimd(id,issuer,client_id,state,generation,touched,lease_until) VALUES ($1,$1,$1,'{}','',0,0)", key)
			checkAccountErr(t, err, nil)
			if i != autoCIMDOwnerProfiles {
				_, err = f.first.core.db.ExecContext(f.ctx, "INSERT INTO bridge_records(owner,kind,id,value) VALUES ('c','grant',$1,'{}')", key)
				checkAccountErr(t, err, nil)
				_, err = f.first.core.db.ExecContext(f.ctx, "INSERT INTO bridge_auto_cimd_artifact_holds(owner,kind,id,profile,expires) VALUES ('c','grant',$1,$1,$2)", key, f.now.Add(time.Hour).UnixNano())
				checkAccountErr(t, err, nil)
			}
		}
		f.lease(f.second, "b", autoTestID, autoTestCallback)
		_, _, err = f.begin(f.first, "b", "https://publisher.fixture.test/other", autoTestCallback)
		checkAccountErr(t, err, ErrIncomingAutoCIMDBusy)
		err = f.first.core.db.QueryRowContext(f.ctx, "SELECT count(*) FROM bridge_auto_cimd WHERE id=$1", fmt.Sprintf("filler-%03d", autoCIMDOwnerProfiles)).Scan(&count)
		checkAccountErr(t, err, nil)
		if count != 0 {
			t.Fatal("unused slot was not evicted")
		}
	})
}

func TestIncomingAutoCIMDPersistedStartLimits(t *testing.T) {
	testAutoCIMD(t, func(f autoCIMDFixture) {
		t := f.t
		checkAccountErr(t, f.first.core.SetIncomingAutoCIMD(f.ctx, true), nil)
		for i := range autoCIMDConcurrent {
			f.lease(f.first, "a", fmt.Sprintf("https://node%d.example.co.uk/client", i), autoTestCallback)
		}
		_, _, err := f.begin(f.second, "b", "https://other.example.net/client", autoTestCallback)
		checkAccountErr(t, err, ErrIncomingAutoCIMDBusy)
		checkAccountErr(t, f.second.core.SetIncomingAutoCIMD(f.ctx, false), nil)
		checkAccountErr(t, f.second.core.SetIncomingAutoCIMD(f.ctx, true), nil)
		_, _, err = f.begin(f.second, "b", "https://other.example.net/client", autoTestCallback)
		checkAccountErr(t, err, ErrIncomingAutoCIMDBusy)
		f.now = f.now.Add(autoCIMDLeaseTTL)
		for i := autoCIMDConcurrent; i < autoCIMDDomainStarts; i++ {
			id := fmt.Sprintf("https://node%d.example.co.uk/client", i)
			lease := f.lease(f.second, "b", id, autoTestCallback)
			_, err := f.complete(f.second, lease, f.accepted(id))
			checkAccountErr(t, err, nil)
		}
		_, _, err = f.begin(f.first, "c", "https://final.example.co.uk/client", autoTestCallback)
		checkAccountErr(t, err, ErrIncomingAutoCIMDBusy)
		f.lease(f.first, "c", "https://other.example.net/client", autoTestCallback)
	})
}

func TestIncomingAutoCIMDOlderSchemaUpgrade(t *testing.T) {
	testAutoCIMD(t, func(f autoCIMDFixture) {
		t := f.t
		db := f.first.core
		for _, table := range []string{"bridge_auto_cimd_artifact_holds", "bridge_auto_cimd_holds", "bridge_auto_cimd"} {
			_, err := db.db.ExecContext(f.ctx, "DROP TABLE "+table)
			checkAccountErr(t, err, nil)
		}
		_, err := db.db.ExecContext(f.ctx, "DELETE FROM bridge_config WHERE id=$1", autoCIMDArtifactSchema)
		checkAccountErr(t, err, nil)
		legacy, err := OpenExisting(f.ctx, f.cfg)
		checkAccountErr(t, err, nil)
		t.Cleanup(func() { legacy.Close() })
		pin, err := legacy.ObserveIncomingCIMD(f.ctx, autoTestOrigin, autoTestID)
		checkAccountErr(t, err, nil)
		approved, err := legacy.ApproveIncomingCIMD(f.ctx, pin, IncomingCIMDPin{
			Origin: autoTestOrigin, ClientID: autoTestID, ClientName: "Manual",
			RedirectURIs: []string{autoTestCallback}, ExpiresAt: time.Now().Add(time.Hour),
		})
		checkAccountErr(t, err, nil)
		upgraded, err := Open(f.ctx, f.cfg)
		checkAccountErr(t, err, nil)
		t.Cleanup(func() { upgraded.Close() })
		checkAccountErr(t, upgraded.SetIncomingAutoCIMD(f.ctx, true), nil)
		observed, err := upgraded.ObserveIncomingCIMD(f.ctx, autoTestOrigin, autoTestID)
		checkAccountErr(t, err, nil)
		if !sameIncomingCIMDPin(approved, observed.Pin) {
			t.Fatal("upgrade changed the existing manual pin")
		}
	})
}

func TestIncomingAutoCIMDDefaultKeepsManual(t *testing.T) {
	testAutoCIMD(t, func(f autoCIMDFixture) {
		t, ctx := f.t, f.ctx
		pin, err := f.first.core.ObserveIncomingCIMD(ctx, autoTestOrigin, autoTestID)
		checkAccountErr(t, err, nil)
		approved, err := f.first.core.ApproveIncomingCIMD(ctx, pin, IncomingCIMDPin{
			Origin: autoTestOrigin, ClientID: autoTestID, ClientName: "Existing pin",
			RedirectURIs: []string{autoTestCallback}, ExpiresAt: time.Now().Add(time.Hour),
		})
		checkAccountErr(t, err, nil)
		load := func(context.Context, string) IncomingAutoCIMDResult {
			t.Error("initialization or discovery invoked the loader")
			return IncomingAutoCIMDResult{Failure: IncomingAutoCIMDTransient}
		}
		clients := oauthTestClients()
		oauth, err := f.first.core.NewIncomingOAuthWithAutoCIMD(autoTestOrigin, clients, load)
		checkAccountErr(t, err, nil)
		session := oauthTestSession(t, f.first.core, "a")
		issue := func(request IncomingOAuthRequest) IncomingOAuthToken {
			t.Helper()
			request.Resource = autoTestOrigin + "/mcp"
			handle, err := oauth.BeginConsent(ctx, session, request)
			checkAccountErr(t, err, nil)
			decision, err := oauth.DecideConsent(ctx, session, handle, true, &Policy{})
			checkAccountErr(t, err, nil)
			token, err := oauth.RedeemCode(ctx, IncomingOAuthExchange{
				ClientID: request.ClientID, RedirectURI: request.RedirectURI,
				Resource: request.Resource, Code: decision.Code, Verifier: oauthTestVerifier,
			})
			checkAccountErr(t, err, nil)
			return token
		}
		static := issue(oauthTestRequest())
		manualRequest := oauthTestRequest()
		manualRequest.ClientID, manualRequest.RedirectURI, manualRequest.CIMDGeneration = autoTestID, autoTestCallback, approved.Generation
		manual := issue(manualRequest)
		checkAccountErr(t, f.first.core.InitializeIncomingAutoCIMD(ctx), nil)
		if mode, err := oauth.IncomingCIMDMode(ctx); err != nil || mode != "automatic" {
			t.Fatal("the HTTPS default was not stored", err)
		}
		checkAccountErr(t, f.first.core.SetIncomingAutoCIMDAsAdmin(ctx, "a", false), ErrDenied)
		_, err = f.first.core.db.ExecContext(ctx, "UPDATE bridge_accounts SET admin=TRUE WHERE id='a'")
		checkAccountErr(t, err, nil)
		checkAccountErr(t, f.first.core.SetIncomingAutoCIMDAsAdmin(ctx, "a", false), nil)
		_, err = f.second.core.db.ExecContext(ctx, "UPDATE bridge_accounts SET admin=FALSE WHERE id='a'")
		checkAccountErr(t, err, nil)
		checkAccountErr(t, f.first.core.SetIncomingAutoCIMDAsAdmin(ctx, "a", true), ErrDenied)
		_, err = f.second.core.db.ExecContext(ctx, "UPDATE bridge_accounts SET admin=TRUE,blocked=TRUE WHERE id='a'")
		checkAccountErr(t, err, nil)
		checkAccountErr(t, f.first.core.SetIncomingAutoCIMDAsAdmin(ctx, "a", true), ErrDenied)
		_, err = f.second.core.db.ExecContext(ctx, "UPDATE bridge_accounts SET blocked=FALSE WHERE id='a'")
		checkAccountErr(t, err, nil)
		restarted, err := Open(ctx, f.cfg)
		checkAccountErr(t, err, nil)
		defer restarted.Close()
		checkAccountErr(t, restarted.InitializeIncomingAutoCIMD(ctx), nil)
		oauth, err = restarted.NewIncomingOAuthWithAutoCIMD(autoTestOrigin, clients, load)
		checkAccountErr(t, err, nil)
		if mode, err := oauth.IncomingCIMDMode(ctx); err != nil || mode != "manual" {
			t.Fatal("restart overrode manual mode", err)
		}
		pin, err = restarted.ObserveIncomingCIMD(ctx, autoTestOrigin, autoTestID)
		checkAccountErr(t, err, nil)
		if !sameIncomingCIMDPin(pin.Pin, approved) {
			t.Fatal("mode initialization changed an existing manual pin")
		}
		for _, token := range []IncomingOAuthToken{static, manual} {
			owner, _, err := oauth.ResolveAccess(ctx, "", token.AccessToken)
			checkAccountErr(t, err, nil)
			if owner != "a" {
				t.Fatal("existing credential resolved for a different owner")
			}
		}
		checkAccountErr(t, restarted.RevokeIncomingCIMD(ctx, pin), nil)
		manualOnly, err := restarted.NewIncomingOAuthWithAutoCIMD(autoTestOrigin, nil, load)
		checkAccountErr(t, err, nil)
		if static, cimd, refresh := manualOnly.IncomingOAuthModes(ctx); static || !cimd || !refresh {
			t.Fatal("configured manual capabilities changed with an empty client catalog")
		}
		if _, ok := restarted.IncomingOAuthResource(ctx, manualOnly, "/mcp"); !ok {
			t.Fatal("discovery disappeared when the last pin was removed")
		}
	})
}

func TestIncomingAutoCIMDConcurrentPostgresStartup(t *testing.T) {
	cfg := storageConfig(t, "postgres")
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	db, err := Open(ctx, cfg)
	checkAccountErr(t, err, nil)
	defer db.Close()
	observer, err := Open(ctx, cfg)
	checkAccountErr(t, err, nil)
	defer observer.Close()
	_, err = db.db.ExecContext(ctx, "INSERT INTO bridge_accounts (id,login,password,admin,blocked) VALUES ('owner','owner','unused',FALSE,FALSE)")
	checkAccountErr(t, err, nil)
	id := autoCIMDIdentity{issuer: autoTestOrigin, clientID: autoTestID, owner: "owner"}
	checkAccountErr(t, db.write(ctx, func(tx *sql.Tx) error {
		return writeAutoCIMD(ctx, tx, id, autoCIMDState{Revision: random()}, time.Now())
	}), nil)

	startupURL, err := url.Parse(cfg.DSN)
	checkAccountErr(t, err, nil)
	params := startupURL.Query()
	application := "cimd-startup-" + random()[:12]
	params.Set("application_name", application)
	startupURL.RawQuery = params.Encode()
	cfg.DSN, cfg.LockedAdmins = startupURL.String(), "owner"
	startup := make(chan error, 1)
	err = db.write(ctx, func(tx *sql.Tx) error {
		if err := checkAutoCIMDOwner(ctx, tx, id.owner); err != nil {
			return err
		}
		go func() {
			next, err := Open(ctx, cfg)
			if err == nil {
				err = next.Close()
			}
			startup <- err
		}()
		ticker := time.NewTicker(10 * time.Millisecond)
		defer ticker.Stop()
		for {
			var waiting bool
			err := observer.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity
				WHERE application_name=$1 AND wait_event_type='Lock'
				AND query LIKE 'UPDATE bridge_accounts SET admin=TRUE%')`, application).Scan(&waiting)
			if err != nil {
				return err
			}
			if waiting {
				// Scheduling the owner wait before writing a hold reproduces
				// the deadlock if startup has already taken the index lock.
				return saveAutoCIMDHold(ctx, tx, id, time.Now().Add(time.Minute))
			}
			select {
			case err := <-startup:
				startup <- err
				return fmt.Errorf("startup did not wait for the owner: %v", err)
			case <-ctx.Done():
				return ctx.Err()
			case <-ticker.C:
			}
		}
	})
	checkAccountErr(t, err, nil)
	checkAccountErr(t, <-startup, nil)
}

func TestIncomingAutoCIMDStartLimits(t *testing.T) {
	now := time.Now()
	control := autoCIMDControl{}
	for range autoCIMDConcurrent {
		control.Starts = append(control.Starts, autoCIMDStart{At: now.UnixNano(), Until: now.Add(autoCIMDLeaseTTL).UnixNano()})
	}
	if control.allowStart("other", "a", now) {
		t.Fatal("concurrency limit bypassed")
	}
	for i := range autoCIMDGlobalStarts {
		domain, owner := fmt.Sprint(i), fmt.Sprint(i)
		if i < 8 {
			domain = "domain"
		}
		if i >= 8 && i < 16 {
			owner = "owner"
		}
		if !control.allowStart(domain, owner, now.Add(time.Minute)) {
			t.Fatal("premature start limit", i)
		}
		control.Starts = append(control.Starts, autoCIMDStart{Domain: domain, Owner: owner, At: now.Add(time.Minute).UnixNano()})
		if i == 7 && control.allowStart("domain", "a", now.Add(time.Minute)) {
			t.Fatal("domain limit bypassed")
		}
		if i == 15 && control.allowStart("different", "owner", now.Add(time.Minute)) {
			t.Fatal("owner limit bypassed")
		}
	}
	if control.allowStart("other", "a", now.Add(time.Minute)) {
		t.Fatal("global start limit bypassed")
	}
	a, _ := autoCIMDDomain("https://a.example.co.uk/client")
	b, _ := autoCIMDDomain("https://b.example.co.uk/client")
	if a != "example.co.uk" || a != b {
		t.Fatal("subdomain escaped quota", a, b)
	}
}
