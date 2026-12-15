package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
	"time"

	"mcp-bridge/internal/core"
	"mcp-bridge/internal/gateway"
)

func TestSQLiteToPostgreSQL(t *testing.T) {
	dsn := transferTarget(t)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()

	path := filepath.Join(t.TempDir(), "source #?.db")
	sourceURL := url.URL{Scheme: "file", Path: path}
	key := []byte("0123456789abcdef0123456789abcdef")
	source, err := core.Open(ctx, core.Config{Driver: "sqlite", DSN: sourceURL.String(), Key: key})
	must(err)
	defer source.Close()
	account, err := source.Register(ctx, "alice", "example-password", "")
	must(err)
	settings := core.Settings{Registration: "admin-create", PrivateMode: "deny"}
	must(source.SetSettings(ctx, account.ID, settings))
	bob, err := source.AdminCreate(ctx, account.ID, "bob", "example-password")
	must(err)
	session, err := source.Login(ctx, account.Login, "example-password")
	must(err)
	u, err := source.SaveUpstream(ctx, account.ID, core.Upstream{Name: "fixture", URL: "https://example.test/mcp", Secret: "example-secret", Debug: true})
	must(err)
	args, result := json.RawMessage(`{"a":"synthetic argument"}`), json.RawMessage(`{"r":"synthetic result"}`)
	must(source.DebugRecord(ctx, account.ID, u.ID, args, result))
	debug, err := source.DebugEntries(ctx, account.ID, u.ID)
	must(err)
	if len(debug) != 1 {
		t.Fatal("missing source debug entry")
	}
	channel, err := source.SaveChannel(ctx, account.ID, core.Channel{Name: "fixture", Kind: "ntfy", Enabled: true, Config: map[string]string{"token": "synthetic channel token"}})
	must(err)
	must(source.SetRoutes(ctx, account.ID, map[string][]string{"unavailable": {channel.ID}, "tools_added": {channel.ID}}))
	must(source.SetThreshold(ctx, account.ID, time.Hour))
	must(source.AvailabilityFor(ctx, account.ID, u, false))
	u, err = source.Upstream(ctx, account.ID, u.ID)
	must(err)
	must(source.Notify(ctx, account.ID, "tools_added", "synthetic notification"))
	g, err := source.SaveGrant(ctx, account.ID, core.Grant{Name: "fixture", Kind: "token", Policy: core.Policy{All: true}})
	must(err)
	const dcrResource = "https://dcr.example.test/mcp"
	const dcrIssuer = "https://issuer.example.test/tenant"
	dcrConfig, err := gateway.EncodeUpstreamOAuthDCRConfig(dcrResource, dcrIssuer, "none")
	must(err)
	dcrUpstream, err := source.SaveUpstream(ctx, account.ID, core.Upstream{
		Name: "DCR fixture", URL: dcrResource, Auth: "oauth", Secret: dcrConfig,
	})
	must(err)
	dcrRequest := core.UpstreamDCRRegistration{
		Binding: core.UpstreamDCRBinding{
			Issuer: dcrIssuer, RegistrationEndpoint: dcrIssuer + "/register",
			UpstreamURL: dcrResource, Resource: dcrResource,
			AuthorizationEndpoint: dcrIssuer + "/authorize", TokenEndpoint: dcrIssuer + "/token",
			RedirectURI: "https://bridge.example.test/oauth/upstream/callback",
		},
		Scope: "tools:read", Refresh: true,
	}
	reservation, err := source.BeginUpstreamDCR(ctx, account.ID, dcrUpstream, dcrRequest)
	must(err)
	readyDCR := reservation
	readyDCR.ClientID = "fixture-dcr-client-id"
	must(source.FinishUpstreamDCR(ctx, account.ID, dcrUpstream, reservation, core.UpstreamDCRCredentials{ClientID: readyDCR.ClientID, Refresh: true}))
	uncertainDCR := dcrRequest
	uncertainDCR.Binding.RegistrationEndpoint += "/uncertain"
	pending, err := source.BeginUpstreamDCR(ctx, account.ID, dcrUpstream, uncertainDCR)
	must(err)
	if pending.ID == "" || pending.ClientID != "" || readyDCR.ID == "" || readyDCR.ID == pending.ID {
		t.Fatal("expected distinct ready and unfinished DCR registrations")
	}
	const basicMethod = "client_secret_basic"
	basicResource := dcrResource + "/basic"
	basicConfig, err := gateway.EncodeUpstreamOAuthDCRConfig(basicResource, dcrIssuer, basicMethod)
	must(err)
	basicUpstream, err := source.SaveUpstream(ctx, account.ID, core.Upstream{
		Name: "Basic DCR fixture", URL: basicResource, Auth: "oauth", Secret: basicConfig,
	})
	must(err)
	basicRequest := dcrRequest
	basicRequest.Method = basicMethod
	basicRequest.Binding.UpstreamURL, basicRequest.Binding.Resource = basicResource, basicResource
	basicReservation, err := source.BeginUpstreamDCR(ctx, account.ID, basicUpstream, basicRequest)
	must(err)
	basicCredentials := core.UpstreamDCRCredentials{
		ClientID: "fixture-basic-id", ClientSecret: "fixture-basic-secret", ClientSecretExpiresAt: 1893456000, Refresh: true,
	}
	must(source.FinishUpstreamDCR(ctx, account.ID, basicUpstream, basicReservation, basicCredentials))
	const cimdResource = "https://cimd.example.test/mcp"
	cimdOrigin, err := url.Parse("https://bridge.example.test")
	must(err)
	cimd := gateway.NewOutboundCIMD(cimdOrigin)
	cimdConfig, err := cimd.EncodeUpstreamConfig(cimdResource, dcrIssuer, core.Upstream{})
	must(err)
	cimdUpstream, err := source.SaveUpstream(ctx, account.ID, core.Upstream{
		Name: "CIMD fixture", URL: cimdResource, Auth: "oauth", Secret: cimdConfig,
	})
	must(err)
	var cimdGrant map[string]any
	must(json.Unmarshal([]byte(cimdConfig), &cimdGrant))
	cimdGrant["access_token"], cimdGrant["refresh_token"] = "synthetic.cimd", "synthetic-refresh"
	cimdGrant["token_endpoint"] = dcrIssuer + "/token"
	cimdSecret, err := json.Marshal(cimdGrant)
	must(err)
	must(source.ReauthorizeUpstream(ctx, account.ID, cimdUpstream, string(cimdSecret)))
	cimdUpstream, err = source.Upstream(ctx, account.ID, cimdUpstream.ID)
	must(err)
	manualConfig, err := gateway.EncodeUpstreamOAuthConfig(cimdResource, dcrIssuer, cimdOrigin.String()+gateway.OutboundCIMDPath, "none", "")
	must(err)
	manualUpstream, err := source.SaveUpstream(ctx, account.ID, core.Upstream{
		Name: "Manual URL fixture", URL: cimdResource, Auth: "oauth", Secret: manualConfig,
	})
	must(err)
	pin := core.IncomingCIMDPin{
		Origin: cimdOrigin.String(), ClientID: "https://publisher.example.test/client.json",
		ClientName: "Inbound fixture", RedirectURIs: []string{"https://publisher.example.test/callback"}, Refresh: true,
		ExpiresAt: time.Now().Add(time.Hour).UTC().Truncate(time.Second),
	}
	observed, err := source.ObserveIncomingCIMD(ctx, pin.Origin, pin.ClientID)
	must(err)
	pin, err = source.ApproveIncomingCIMD(ctx, observed, pin)
	must(err)
	must(source.SetIncomingAutoCIMD(ctx, true))
	unavailable := func(context.Context, string) core.IncomingAutoCIMDResult {
		return core.IncomingAutoCIMDResult{Failure: core.IncomingAutoCIMDTransient}
	}
	auto, err := source.NewIncomingOAuthWithAutoCIMD(pin.Origin, nil, unavailable)
	must(err)
	const autoID = "https://auto.publisher.example.test/client.json"
	_, autoLease, err := auto.BeginIncomingAutoCIMD(ctx, account.ID, autoID, pin.RedirectURIs[0])
	must(err)
	autoSnapshot, err := auto.CompleteIncomingAutoCIMD(ctx, autoLease, core.IncomingAutoCIMDResult{
		Profile:    core.IncomingAutoCIMDProfile{ClientID: autoID, ClientName: "Automatic fixture", RedirectURIs: pin.RedirectURIs, Refresh: true},
		FreshUntil: time.Now().Add(5 * time.Minute),
	})
	must(err)
	const verifier = "fixture-verifier-with-at-least-43-characters"
	challenge := sha256.Sum256([]byte(verifier))
	autoRequest := core.IncomingOAuthRequest{ClientID: autoID, RedirectURI: pin.RedirectURIs[0], Resource: pin.Origin + "/mcp",
		Challenge: base64.RawURLEncoding.EncodeToString(challenge[:]), ChallengeMethod: "S256"}
	consent, err := auto.BeginAutoConsent(ctx, session, autoRequest)
	must(err)
	decision, err := auto.DecideConsent(ctx, session, consent, true, &core.Policy{})
	must(err)
	pair, err := auto.RedeemCodeWithRefresh(ctx, core.IncomingOAuthExchange{ClientID: autoID, RedirectURI: autoRequest.RedirectURI,
		Resource: autoRequest.Resource, Code: decision.Code, Verifier: verifier})
	must(err)
	incomingDCR, err := source.NewIncomingOAuth(pin.Origin, nil)
	must(err)
	must(incomingDCR.SetIncomingDCREnabled(ctx, true))
	const redirect = "https://Client.example.test/cb%2Fpath?b=1&a=%2f"
	dcrClient, err := incomingDCR.RegisterIncomingDCRClient(ctx, []byte(`{"redirect_uris":["`+redirect+`","http://127.0.0.1:4567/cb"],"token_endpoint_auth_method":"none","grant_types":["authorization_code","refresh_token"]}`))
	must(err)
	unusedDCR, err := incomingDCR.RegisterIncomingDCRClient(ctx, []byte(`{"redirect_uris":["`+redirect+`"],"token_endpoint_auth_method":"none"}`))
	must(err)
	dcrAuth := autoRequest
	dcrAuth.ClientID, dcrAuth.RedirectURI = dcrClient.ID, redirect
	dcrAuth.DCR = &core.IncomingDCRBinding{Issuer: pin.Origin, ClientID: dcrClient.ID}
	consent, err = incomingDCR.BeginConsent(ctx, session, dcrAuth)
	must(err)
	decision, err = incomingDCR.DecideConsent(ctx, session, consent, true, &core.Policy{All: true})
	must(err)
	dcrPair, err := incomingDCR.RedeemCodeWithRefresh(ctx, core.IncomingOAuthExchange{ClientID: dcrClient.ID,
		RedirectURI: redirect, Resource: dcrAuth.Resource, Code: decision.Code, Verifier: verifier})
	must(err)
	disabledOrigin := "https://disabled.example.test"
	disabledDCR, err := source.NewIncomingOAuth(disabledOrigin, nil)
	must(err)
	must(disabledDCR.SetIncomingDCREnabled(ctx, true))
	disabledClient, err := disabledDCR.RegisterIncomingDCRClient(ctx, []byte(`{"redirect_uris":["`+redirect+`"],"token_endpoint_auth_method":"none"}`))
	must(err)
	must(disabledDCR.SetIncomingDCREnabled(ctx, false))
	must(source.Close())

	from, err := sql.Open("sqlite", sourceURL.String())
	must(err)
	var journalMode string
	must(from.QueryRow("PRAGMA journal_mode=WAL").Scan(&journalMode))
	if journalMode != "wal" {
		t.Fatal("fixture did not enter WAL mode")
	}
	_, err = from.Exec("UPDATE bridge_accounts SET blocked=TRUE WHERE id=$1", bob.ID)
	must(err)
	_, err = from.Exec("INSERT INTO bridge_down_attempts(owner,episode,delivery) VALUES ($1,'test-episode','test-attempt')", account.ID)
	must(err)
	_, err = from.Exec("INSERT INTO bridge_tickets(digest,kind,owner,expires) VALUES ('test-orphan','session','missing',0)")
	must(err)
	to, err := sql.Open("pgx", dsn)
	must(err)
	defer to.Close()
	if _, err := transfer(ctx, path, dsn); err == nil || err.Error() != "bridge_tickets: could not insert PostgreSQL row" {
		t.Fatalf("expected a foreign key error, got %v", err)
	}
	for _, table := range tables {
		var present bool
		must(to.QueryRow("SELECT to_regclass($1) IS NOT NULL", table.name).Scan(&present))
		if present {
			t.Fatalf("failed copy left target table %s", table.name)
		}
	}
	var controlPresent bool
	must(to.QueryRow("SELECT to_regclass('bridge_incoming_dcr_control') IS NOT NULL").Scan(&controlPresent))
	if controlPresent {
		t.Fatal("failed copy left target DCR control table")
	}
	_, err = from.Exec("DELETE FROM bridge_tickets WHERE digest='test-orphan'")
	must(err)
	// SQLite's external writer has no foreign-key pragma. A broken DCR row
	// fails after earlier tables have already been inserted in PostgreSQL.
	_, err = from.Exec(`INSERT INTO bridge_incoming_dcr_clients(client_id,issuer,client_name,redirects,refresh,issued_at)
		VALUES ('test-orphan','https://missing.example.test','orphan','[]',0,1)`)
	must(err)
	if _, err := transfer(ctx, path, dsn); err == nil || err.Error() != "bridge_incoming_dcr_clients: could not insert PostgreSQL row" {
		t.Fatalf("expected a DCR foreign key error, got %v", err)
	}
	for _, name := range []string{"bridge_accounts", "bridge_incoming_dcr_control", "bridge_incoming_dcr_issuers"} {
		var present bool
		must(to.QueryRow("SELECT to_regclass($1) IS NOT NULL", name).Scan(&present))
		if present {
			t.Fatalf("DCR failure left target table %s", name)
		}
	}
	_, err = from.Exec("DELETE FROM bridge_incoming_dcr_clients WHERE client_id='test-orphan'")
	must(err)
	_, err = from.Exec("ALTER TABLE bridge_incoming_dcr_control RENAME TO hidden_dcr_control")
	must(err)
	if _, err := transfer(ctx, path, dsn); err == nil || err.Error() != "SQLite source has an incomplete incoming DCR schema" {
		t.Fatalf("expected partial DCR source schema to be refused, got %v", err)
	}
	_, err = from.Exec("ALTER TABLE hidden_dcr_control RENAME TO bridge_incoming_dcr_control")
	must(err)
	_, err = from.Exec("UPDATE bridge_config SET value='1' WHERE id='schema'")
	must(err)
	if _, err := transfer(ctx, path, dsn); err == nil {
		t.Fatal("expected unknown source schema to be refused")
	}
	_, err = from.Exec("UPDATE bridge_config SET value='2' WHERE id='schema'")
	must(err)
	must(from.Close())
	// A clean shutdown removes WAL sidecars while the database stays in WAL mode.
	for _, suffix := range []string{"-wal", "-shm"} {
		if _, err := os.Stat(path + suffix); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("fixture retained a WAL sidecar after SQLite shutdown")
		}
	}
	snapshot, err := os.ReadFile(path)
	must(err)
	counts, err := transfer(ctx, path, dsn)
	must(err)
	if _, err := transfer(ctx, path, dsn); !errors.Is(err, errNonempty) {
		t.Fatal("expected target with data to be refused")
	}
	unchanged, err := os.ReadFile(path)
	must(err)
	if !bytes.Equal(snapshot, unchanged) {
		t.Fatal("transfer changed the SQLite database file")
	}
	from, err = sql.Open("sqlite", sourceURL.String())
	must(err)
	defer from.Close()

	// Check every field, including ciphertexts, NULLs and schedule, without printing values.
	for i, table := range tables {
		columns := table.columns
		switch table.name {
		case "bridge_accounts":
			columns = "id,login,password,CASE WHEN admin THEN 1 ELSE 0 END,CASE WHEN blocked THEN 1 ELSE 0 END"
		case "bridge_incoming_dcr_clients":
			columns = "client_id,issuer,client_name,redirects,CASE WHEN refresh THEN 1 ELSE 0 END,issued_at,used_at"
		}
		query := "SELECT " + columns + " FROM " + table.name
		before := tableRows(t, from, query)
		after := tableRows(t, to, query)
		if counts[i] != int64(len(before)) || !slices.Equal(before, after) {
			t.Fatalf("data changed in %s", table.name)
		}
	}
	var used, unused bool
	must(to.QueryRow("SELECT used_at IS NOT NULL FROM bridge_incoming_dcr_clients WHERE client_id=$1", dcrClient.ID).Scan(&used))
	must(to.QueryRow("SELECT used_at IS NULL FROM bridge_incoming_dcr_clients WHERE client_id=$1", unusedDCR.ID).Scan(&unused))
	if !used || !unused {
		t.Fatal("DCR first-use state changed")
	}
	var started, ready int64
	must(to.QueryRow("SELECT outage_started,ready_at FROM bridge_records WHERE kind='outbox' AND outage_started IS NOT NULL").Scan(&started, &ready))
	if ready-started != time.Hour.Microseconds() {
		t.Fatal("outage schedule was not preserved")
	}
	target, err := core.Open(ctx, core.Config{Driver: "postgres", DSN: dsn, Key: key})
	must(err)
	defer target.Close()
	movedDCR, err := target.NewIncomingOAuth(pin.Origin, nil)
	must(err)
	q := dcrAuth
	q.ClientID, q.DCR = unusedDCR.ID, nil
	if id, err := movedDCR.BindAuthorization(ctx, q); err != nil || id != unusedDCR.ID {
		t.Fatal("unused DCR registration or its exact redirect changed", err)
	}
	q.RedirectURI = "https://client.example.test/cb%2Fpath?b=1&a=%2f"
	if _, err := movedDCR.BindAuthorization(ctx, q); !errors.Is(err, core.ErrIncomingOAuthClient) {
		t.Fatal("transferred DCR redirect comparison was not exact", err)
	}
	disabledDCR, err = target.NewIncomingOAuth(disabledOrigin, nil)
	must(err)
	enabled, err := disabledDCR.IncomingDCREnabled(ctx)
	must(err)
	q.ClientID, q.RedirectURI, q.Resource = disabledClient.ID, redirect, disabledOrigin+"/mcp"
	if _, err := disabledDCR.BindAuthorization(ctx, q); enabled || !errors.Is(err, core.ErrIncomingOAuthClient) {
		t.Fatal("disabled issuer or its deleted registration became available", err)
	}
	ownerDCR, grantDCR, err := movedDCR.ResolveAccess(ctx, "", dcrPair.AccessToken)
	must(err)
	if ownerDCR != account.ID || grantDCR.DCR == nil || *grantDCR.DCR != *dcrAuth.DCR || !grantDCR.Policy.All {
		t.Fatal("transferred DCR bearer lost its owner, client, issuer or policy")
	}
	dcrRefresh := core.IncomingOAuthRefresh{ClientID: dcrClient.ID, Resource: dcrAuth.Resource, RefreshToken: dcrPair.RefreshToken}
	wrong := dcrRefresh
	wrong.Resource = disabledOrigin + "/mcp"
	if _, err := movedDCR.Refresh(ctx, wrong); err == nil {
		t.Fatal("transferred refresh token accepted a different resource")
	}
	rotatedDCR, err := movedDCR.Refresh(ctx, dcrRefresh)
	must(err)
	ownerDCR, rotatedGrantDCR, err := movedDCR.ResolveAccess(ctx, "", rotatedDCR.AccessToken)
	must(err)
	if ownerDCR != account.ID || rotatedGrantDCR.ID != grantDCR.ID || rotatedDCR.RefreshToken == "" || rotatedDCR.RefreshToken == dcrPair.RefreshToken {
		t.Fatal("transferred DCR refresh token did not rotate under its original grant")
	}
	movedPin, err := target.ObserveIncomingCIMD(ctx, pin.Origin, pin.ClientID)
	must(err)
	if !reflect.DeepEqual(movedPin.Pin, pin) || !movedPin.Pin.ActiveAt(time.Now()) {
		t.Fatal("incoming CIMD pin changed during transfer")
	}
	movedAuto, err := target.NewIncomingOAuthWithAutoCIMD(pin.Origin, nil, unavailable)
	must(err)
	movedSnapshot, nextLease, err := movedAuto.BeginIncomingAutoCIMD(ctx, account.ID, autoID, pin.RedirectURIs[0])
	must(err)
	if nextLease != nil || autoSnapshot.Generation != movedSnapshot.Generation || !reflect.DeepEqual(autoSnapshot.Profile, movedSnapshot.Profile) {
		t.Fatal("automatic CIMD mode or snapshot changed during transfer")
	}
	movedPair, err := movedAuto.Refresh(ctx, core.IncomingOAuthRefresh{ClientID: autoID, Resource: autoRequest.Resource, RefreshToken: pair.RefreshToken})
	must(err)
	movedOwner, movedGrant, err := movedAuto.ResolveAccess(ctx, "", movedPair.AccessToken)
	must(err)
	must(target.RevokeIncomingOAuthGrant(ctx, movedOwner, movedGrant.ID))
	var held bool
	must(to.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM bridge_auto_cimd_artifact_holds WHERE owner=$1 AND kind='grant' AND id=$2)", movedOwner, movedGrant.ID).Scan(&held))
	if held {
		t.Fatal("copied grant hold did not cascade on revoke")
	}
	restored, err := target.Session(ctx, session)
	must(err)
	if restored != account {
		t.Fatal("existing session or administrator flag changed")
	}
	restoredSettings, err := target.Settings(ctx)
	must(err)
	if !reflect.DeepEqual(settings, restoredSettings) {
		t.Fatal("instance settings changed")
	}
	_, err = target.Login(ctx, account.Login, "example-password")
	must(err)
	accounts, err := target.Accounts(ctx, account.ID)
	must(err)
	bob.Blocked = true
	if len(accounts) != 2 || (accounts[0] != bob && accounts[1] != bob) {
		t.Fatal("blocked account or its flags changed")
	}
	restoredUpstream, err := target.Upstream(ctx, account.ID, u.ID)
	must(err)
	if !reflect.DeepEqual(u, restoredUpstream) {
		t.Fatal("upstream or its secret changed")
	}
	restoredDCR, err := target.Upstream(ctx, account.ID, dcrUpstream.ID)
	must(err)
	if !reflect.DeepEqual(dcrUpstream, restoredDCR) || gateway.UpstreamOAuthDCRMethod(restoredDCR) != "none" {
		t.Fatal("DCR upstream, owner binding, or settings changed")
	}
	actualDCR, err := target.BeginUpstreamDCR(ctx, account.ID, restoredDCR, dcrRequest)
	must(err)
	if actualDCR != readyDCR {
		t.Fatal("DCR client ID, registration identity or metadata changed")
	}
	if _, err := target.BeginUpstreamDCR(ctx, account.ID, restoredDCR, uncertainDCR); !errors.Is(err, core.ErrUpstreamDCRBlocked) {
		t.Fatal("uncertain DCR reservation did not block a new attempt")
	}
	uncertainDCR.Binding.TokenEndpoint += "/changed"
	if _, err := target.BeginUpstreamDCR(ctx, account.ID, restoredDCR, uncertainDCR); !errors.Is(err, core.ErrUpstreamDCRBlocked) {
		t.Fatal("changed token endpoint bypassed the transferred DCR reservation")
	}
	restoredBasic, err := target.Upstream(ctx, account.ID, basicUpstream.ID)
	must(err)
	if !reflect.DeepEqual(basicUpstream, restoredBasic) || gateway.UpstreamOAuthDCRMethod(restoredBasic) != basicMethod {
		t.Fatal("confidential DCR settings changed")
	}
	actualBasic, err := target.BeginUpstreamDCR(ctx, account.ID, restoredBasic, basicRequest)
	must(err)
	if actualBasic.ID != basicReservation.ID || actualBasic.Method != basicMethod || actualBasic.Binding != basicRequest.Binding ||
		actualBasic.ClientID != basicCredentials.ClientID || actualBasic.ClientSecret != basicCredentials.ClientSecret ||
		actualBasic.ClientSecretExpiresAt != basicCredentials.ClientSecretExpiresAt || actualBasic.Refresh != basicCredentials.Refresh {
		t.Fatal("confidential DCR credentials or expiry changed")
	}
	restoredCIMD, err := target.Upstream(ctx, account.ID, cimdUpstream.ID)
	must(err)
	if !reflect.DeepEqual(cimdUpstream, restoredCIMD) || !gateway.UpstreamOAuthCIMD(restoredCIMD) || !gateway.UpstreamOAuthReady(restoredCIMD) {
		t.Fatal("CIMD mode, grant, client ID or owner binding changed")
	}
	if unchanged, err := cimd.EncodeUpstreamConfig(cimdResource, dcrIssuer, restoredCIMD); err != nil || unchanged != "" {
		t.Fatal("same origin failed to retain transferred credentials", err)
	}
	restoredManual, err := target.Upstream(ctx, account.ID, manualUpstream.ID)
	must(err)
	if !reflect.DeepEqual(restoredManual, manualUpstream) || gateway.UpstreamOAuthCIMD(restoredManual) {
		t.Fatal("manual URL client changed or was classified as CIMD")
	}
	owner, grant, err := target.Resolve(ctx, "", g.Secret)
	must(err)
	if owner != account.ID || !reflect.DeepEqual(g, grant) {
		t.Fatal("token, owner, or policy changed")
	}
	restoredDebug, err := target.DebugEntries(ctx, account.ID, u.ID)
	must(err)
	if !reflect.DeepEqual(debug, restoredDebug) {
		t.Fatal("debug entry changed")
	}
	job, err := target.ClaimDelivery(ctx)
	must(err)
	if job.Event != "tools_added" || job.Text != "synthetic notification" || !reflect.DeepEqual(job.Channel, channel) {
		t.Fatal("queued notification or channel changed")
	}
	if _, err := target.ClaimDelivery(ctx); !errors.Is(err, core.ErrNotFound) {
		t.Fatal("outage delivery was ready before its threshold")
	}
	must(target.SetThreshold(ctx, account.ID, 0))
	job, err = target.ClaimDelivery(ctx)
	must(err)
	if job.Event != "unavailable" || job.EpisodeID == "" {
		t.Fatal("queued outage or its episode changed")
	}
}

func TestSQLiteToPostgreSQLOlderVersion2(t *testing.T) {
	dsn := transferTarget(t)
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "older.db")
	key := []byte("0123456789abcdef0123456789abcdef")
	source, err := core.Open(ctx, core.Config{Driver: "sqlite", DSN: path, Key: key})
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	owner, err := source.Register(ctx, "legacy", "example-password", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := source.Close(); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.ExecContext(ctx, `DROP TABLE bridge_auto_cimd_artifact_holds; DELETE FROM bridge_config WHERE id='schema-auto-cimd-artifact-holds';
		DROP TABLE bridge_incoming_dcr_clients; DROP TABLE bridge_incoming_dcr_issuers; DROP TABLE bridge_incoming_dcr_control`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO bridge_config(id,value)
		VALUES ('incoming-cimd-automatic','{"enabled":true,"revision":"legacy"}');
		INSERT INTO bridge_auto_cimd(id,issuer,client_id,state,generation,touched,lease_until)
		VALUES ('legacy-profile','https://bridge.example.test','https://client.example.test/id','{}','legacy',0,0)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, "INSERT INTO bridge_auto_cimd_holds(owner,profile,expires) VALUES ($1,'legacy-profile',$2)",
		owner.ID, time.Now().Add(30*24*time.Hour).UnixNano()); err != nil {
		t.Fatal(err)
	}
	legacyDSN := transferTarget(t)
	if _, err := transfer(ctx, path, legacyDSN); err != nil {
		t.Fatal(err)
	}
	legacyTarget, err := core.Open(ctx, core.Config{Driver: "postgres", DSN: legacyDSN, Key: key})
	if err != nil {
		t.Fatal(err)
	}
	defer legacyTarget.Close()
	snapshot, err := sql.Open("pgx", legacyDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer snapshot.Close()
	var remaining int
	err = snapshot.QueryRowContext(ctx, "SELECT count(*) FROM bridge_auto_cimd").Scan(&remaining)
	if err != nil || remaining != 0 {
		t.Fatal("legacy auto holds were not retired on target startup", err)
	}
	if _, err := db.ExecContext(ctx, "DELETE FROM bridge_config WHERE id='incoming-cimd-automatic'; DROP TABLE bridge_auto_cimd_holds"); err != nil {
		t.Fatal(err)
	}
	if _, err := transfer(ctx, path, dsn); err == nil || err.Error() != "SQLite source has an incomplete automatic CIMD schema" {
		t.Fatalf("expected partial auto CIMD schema to be refused: %v", err)
	}
	if _, err := db.ExecContext(ctx, "DROP TABLE bridge_auto_cimd"); err != nil {
		t.Fatal(err)
	}
	// A target prepared by Core has a control sentinel. A configured issuer
	// alone counts as data, while the control sentinel alone does not.
	target, err := core.Open(ctx, core.Config{Driver: "postgres", DSN: dsn, Key: key})
	if err != nil {
		t.Fatal(err)
	}
	oauth, err := target.NewIncomingOAuth("https://bridge.example.test", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := oauth.SetIncomingDCREnabled(ctx, true); err != nil {
		t.Fatal(err)
	}
	if _, err := transfer(ctx, path, dsn); !errors.Is(err, errNonempty) {
		t.Fatalf("expected target containing only a DCR issuer to be refused, got %v", err)
	}
	if err := oauth.SetIncomingDCREnabled(ctx, false); err != nil {
		t.Fatal(err)
	}
	if err := target.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := transfer(ctx, path, dsn); err != nil {
		t.Fatal(err)
	}
	target, err = core.Open(ctx, core.Config{Driver: "postgres", DSN: dsn, Key: key})
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	accounts, err := target.Accounts(ctx, owner.ID)
	if err != nil || len(accounts) != 1 || accounts[0] != owner {
		t.Fatalf("legacy account did not survive transfer: %v", err)
	}
}

func transferTarget(t *testing.T) string {
	t.Helper()
	dsn := os.Getenv("TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("TEST_POSTGRES_DSN unset")
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	schema := fmt.Sprintf("transfer_%x", rand.Text()[:8])
	admin, err := sql.Open("pgx", dsn)
	must(err)
	t.Cleanup(func() { admin.Close() })
	_, err = admin.Exec("CREATE SCHEMA " + schema)
	must(err)
	t.Cleanup(func() { admin.Exec("DROP SCHEMA " + schema + " CASCADE") })
	targetURL, err := url.Parse(dsn)
	must(err)
	params := targetURL.Query()
	params.Set("search_path", schema)
	params.Set("timezone", "America/New_York")
	targetURL.RawQuery = params.Encode()
	return targetURL.String()
}

func tableRows(t *testing.T, db *sql.DB, query string) []string {
	t.Helper()
	rows, err := db.Query(query)
	if err != nil {
		t.Fatal("could not query fixture table")
	}
	defer rows.Close()
	columns, err := rows.Columns()
	if err != nil {
		t.Fatal("could not read fixture table columns")
	}
	values := make([]any, len(columns))
	destinations := make([]any, len(values))
	for i := range values {
		destinations[i] = &values[i]
	}
	var result []string
	for rows.Next() {
		if err := rows.Scan(destinations...); err != nil {
			t.Fatal("could not scan fixture table")
		}
		data, err := json.Marshal(values)
		if err != nil {
			t.Fatal("could not encode fixture table row")
		}
		result = append(result, string(data))
	}
	if rows.Err() != nil {
		t.Fatal("could not finish reading fixture table")
	}
	slices.Sort(result)
	return result
}
