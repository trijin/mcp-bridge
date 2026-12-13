package core

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"path"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/net/publicsuffix"
)

const (
	autoCIMDConfig         = "incoming-cimd-automatic"
	autoCIMDArtifactSchema = "schema-auto-cimd-artifact-holds"
	autoCIMDProfiles       = 256
	autoCIMDOwnerProfiles  = 16
	autoCIMDConcurrent     = 4
	autoCIMDGlobalStarts   = 30
	autoCIMDDomainStarts   = 8
	autoCIMDOwnerStarts    = 8
	autoCIMDStartWindow    = time.Minute
	autoCIMDLeaseTTL       = 8 * time.Second
	autoCIMDRetryDelay     = 2 * time.Second
	autoCIMDAdmissionTTL   = 30 * time.Second
	autoCIMDMaxFreshness   = time.Hour
	autoCIMDMaxHold        = 30 * 24 * time.Hour
)

var ErrIncomingAutoCIMDBusy = errors.New("повторите проверку CIMD позже")

// IncomingAutoCIMDProfile is the accepted public intersection. The auth method
// (none), authorization_code grant and code response type are implicit.
type IncomingAutoCIMDProfile struct {
	ClientID     string
	ClientName   string
	RedirectURIs []string
	Refresh      bool
}

type IncomingAutoCIMDFailure uint8

const (
	IncomingAutoCIMDAccepted IncomingAutoCIMDFailure = iota
	IncomingAutoCIMDTransient
	IncomingAutoCIMDTerminal
)

// IncomingAutoCIMDResult carries a direct, validated document, or its failure
// classification. A zero FreshUntil covers no-cache, no-store and expired
// HTTP freshness alike. This store conservatively retains only a fingerprint.
type IncomingAutoCIMDResult struct {
	Profile    IncomingAutoCIMDProfile
	FreshUntil time.Time
	Failure    IncomingAutoCIMDFailure
}

// IncomingAutoCIMDObservation can be used by the admitting OAuth operation.
// The final OAuth transaction must revalidate it and extend the owner's hold
// to the actual expiration of the new flow, code, bearer or family.
type IncomingAutoCIMDObservation struct {
	Profile          IncomingAutoCIMDProfile
	Generation       string
	identity         autoCIMDIdentity
	revision         string
	until            time.Time
	admissionExpires int64
}

// IncomingAutoCIMDLease is an authorization for one out-of-transaction fetch.
// A caller must return it to the same Core that issued it.
type IncomingAutoCIMDLease struct {
	core                          *Core
	identity                      autoCIMDIdentity
	token, revision, modeRevision string
	deadline                      time.Time
}

// Deadline bounds the outbound request, including DNS and response reads.
func (l *IncomingAutoCIMDLease) Deadline() time.Time { return l.deadline }

type autoCIMDIdentity struct {
	issuer, clientID, owner, callback string
}

func (i autoCIMDIdentity) key() string { return digest(i.issuer + "\x00" + i.clientID) }

type autoCIMDState struct {
	Generation  string                   `json:"-"`
	LeaseUntil  int64                    `json:"-"`
	Revision    string                   `json:"revision,omitempty"`
	Fingerprint string                   `json:"fingerprint,omitempty"`
	Snapshot    *IncomingAutoCIMDProfile `json:"snapshot,omitempty"`
	FreshUntil  int64                    `json:"fresh_until,omitempty"`
	Lease       string                   `json:"lease,omitempty"`
	LeaseOwner  string                   `json:"lease_owner,omitempty"`
	RetryAt     int64                    `json:"retry_at,omitempty"`
}

type autoCIMDControl struct {
	Enabled  bool            `json:"enabled"`
	Revision string          `json:"revision"`
	Starts   []autoCIMDStart `json:"starts,omitempty"`
}

type autoCIMDStart struct {
	Token, Domain, Owner string
	At, Until            int64
}

func prepareAutoCIMDSchema(ctx context.Context, tx *sql.Tx) error {
	// Serialize upgrades through the existing schema row. PostgreSQL takes a
	// table lock for CREATE INDEX, so this transaction must not acquire owner
	// row locks afterwards.
	if _, err := tx.ExecContext(ctx, "UPDATE bridge_config SET value=value WHERE id='schema'"); err != nil {
		return err
	}
	var version string
	err := tx.QueryRowContext(ctx, "SELECT value FROM bridge_config WHERE id=$1", autoCIMDArtifactSchema).Scan(&version)
	if !errors.Is(err, sql.ErrNoRows) {
		if err != nil {
			return err
		}
		if version != "1" {
			return fmt.Errorf("unsupported auto CIMD hold schema %q", version)
		}
		// An older transfer utility could copy the marker but omit this
		// table. Reject the incomplete target at startup without running DDL.
		var exists bool
		if err := tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM bridge_auto_cimd_artifact_holds WHERE FALSE)").Scan(&exists); err != nil {
			return fmt.Errorf("incomplete auto CIMD hold schema: %w", err)
		}
		return nil
	}
	for _, query := range []string{
		"CREATE TABLE IF NOT EXISTS bridge_auto_cimd (id TEXT PRIMARY KEY, issuer TEXT NOT NULL, client_id TEXT NOT NULL, state TEXT NOT NULL, generation TEXT NOT NULL, touched BIGINT NOT NULL, lease_until BIGINT NOT NULL)",
		"CREATE TABLE IF NOT EXISTS bridge_auto_cimd_holds (owner TEXT NOT NULL REFERENCES bridge_accounts(id) ON DELETE CASCADE, profile TEXT NOT NULL REFERENCES bridge_auto_cimd(id) ON DELETE CASCADE, expires BIGINT NOT NULL, PRIMARY KEY(owner,profile))",
		"CREATE INDEX IF NOT EXISTS bridge_auto_cimd_holds_profile ON bridge_auto_cimd_holds(profile,expires)",
		"CREATE TABLE IF NOT EXISTS bridge_auto_cimd_artifact_holds (owner TEXT NOT NULL, kind TEXT NOT NULL, id TEXT NOT NULL, profile TEXT NOT NULL REFERENCES bridge_auto_cimd(id) ON DELETE CASCADE, expires BIGINT NOT NULL, PRIMARY KEY(owner,kind,id), FOREIGN KEY(owner,kind,id) REFERENCES bridge_records(owner,kind,id) ON DELETE CASCADE)",
		"CREATE INDEX IF NOT EXISTS bridge_auto_cimd_artifact_holds_profile ON bridge_auto_cimd_artifact_holds(profile,expires)",
	} {
		if _, err := tx.ExecContext(ctx, query); err != nil {
			return err
		}
	}
	// Legacy experimental aggregate holds cannot identify which artifact
	// is still alive. Revoke that unpublished state and its leases together.
	if _, err := tx.ExecContext(ctx, "DELETE FROM bridge_auto_cimd"); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM bridge_config WHERE id=$1", autoCIMDConfig); err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, "INSERT INTO bridge_config(id,value) VALUES ($1,'1')", autoCIMDArtifactSchema)
	return err
}

func lockAutoCIMD(ctx context.Context, tx *sql.Tx) (autoCIMDControl, incomingCIMDCatalogState, error) {
	var control autoCIMDControl
	// Acquire the manual catalog first, including its initial absence. Manual
	// approval uses the same lock before editing or invalidating an auto row.
	if _, err := tx.ExecContext(ctx, "INSERT INTO bridge_config(id,value) VALUES ($1,'{}') ON CONFLICT(id) DO NOTHING", incomingCIMDCatalog); err != nil {
		return control, incomingCIMDCatalogState{}, err
	}
	manual, err := readIncomingCIMDCatalog(ctx, tx, true)
	if err != nil {
		return control, manual, err
	}
	var raw string
	err = tx.QueryRowContext(ctx, "SELECT value FROM bridge_config WHERE id=$1", autoCIMDConfig).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return control, manual, nil
	}
	if err != nil {
		return control, manual, err
	}
	err = json.Unmarshal([]byte(raw), &control)
	return control, manual, err
}

func saveAutoCIMDControl(ctx context.Context, tx *sql.Tx, control autoCIMDControl) error {
	raw, err := json.Marshal(control)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO bridge_config(id,value) VALUES ($1,$2)
		ON CONFLICT(id) DO UPDATE SET value=excluded.value`, autoCIMDConfig, string(raw))
	return err
}

// SetIncomingAutoCIMD persists the internal mode. Public routing and default
// selection are wired separately from this storage operation.
func (s *Core) SetIncomingAutoCIMD(ctx context.Context, enabled bool) error {
	return s.setIncomingAutoCIMD(ctx, enabled, false, "")
}

// SetIncomingAutoCIMDAsAdmin rechecks the actor under the account lock before
// changing the instance mode or invalidating automatic grants.
func (s *Core) SetIncomingAutoCIMDAsAdmin(ctx context.Context, actor string, enabled bool) error {
	if actor == "" {
		return ErrDenied
	}
	return s.setIncomingAutoCIMD(ctx, enabled, false, actor)
}

// InitializeIncomingAutoCIMD selects the HTTPS default on first startup.
func (s *Core) InitializeIncomingAutoCIMD(ctx context.Context) error {
	return s.setIncomingAutoCIMD(ctx, true, true, "")
}

func (s *Core) setIncomingAutoCIMD(ctx context.Context, enabled, initialOnly bool, actor string) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		if actor != "" {
			var owner string
			err := tx.QueryRowContext(ctx, `UPDATE bridge_accounts SET blocked=blocked
				WHERE id=$1 AND admin=TRUE AND blocked=FALSE RETURNING id`, actor).Scan(&owner)
			if errors.Is(err, sql.ErrNoRows) {
				return ErrDenied
			}
			if err != nil {
				return err
			}
		}
		control, _, err := lockAutoCIMD(ctx, tx)
		if err != nil {
			return err
		}
		if control.Revision != "" && (initialOnly || control.Enabled == enabled) {
			return nil
		}
		if _, err := tx.ExecContext(ctx, "DELETE FROM bridge_auto_cimd"); err != nil {
			return err
		}
		control.Enabled, control.Revision = enabled, random()
		return saveAutoCIMDControl(ctx, tx, control)
	})
}

func (i autoCIMDIdentity) isActivelyPinned(catalog incomingCIMDCatalogState, now time.Time) bool {
	return slices.ContainsFunc(catalog.Pins, func(pin IncomingCIMDPin) bool {
		return pin.Origin == i.issuer && pin.ClientID == i.clientID && pin.ActiveAt(now)
	})
}

func deleteAutoCIMDOnApproval(ctx context.Context, tx *sql.Tx, pin IncomingCIMDPin) error {
	// The operator command can open a schema-2 database predating auto CIMD
	// without migrating it. Such a database has no auto control row.
	var enabled bool
	if err := tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM bridge_config WHERE id=$1)", autoCIMDConfig).Scan(&enabled); err != nil || !enabled {
		return err
	}
	i := autoCIMDIdentity{issuer: pin.Origin, clientID: pin.ClientID}
	_, err := tx.ExecContext(ctx, "DELETE FROM bridge_auto_cimd WHERE id=$1 AND issuer=$2 AND client_id=$3", i.key(), i.issuer, i.clientID)
	return err
}

func readAutoCIMD(ctx context.Context, db executor, id autoCIMDIdentity) (autoCIMDState, error) {
	var state autoCIMDState
	var raw string
	err := db.QueryRowContext(ctx, "SELECT state,generation,lease_until FROM bridge_auto_cimd WHERE id=$1 AND issuer=$2 AND client_id=$3",
		id.key(), id.issuer, id.clientID).Scan(&raw, &state.Generation, &state.LeaseUntil)
	if errors.Is(err, sql.ErrNoRows) {
		return state, nil
	}
	if err != nil {
		return state, err
	}
	err = json.Unmarshal([]byte(raw), &state)
	return state, err
}

// autoCIMDGenerationActive is a point read for a caller already reading grant
// and permissions in its database snapshot. Freshness is irrelevant here.
func autoCIMDGenerationActive(ctx context.Context, db executor, issuer, clientID, generation string) (bool, error) {
	if generation == "" {
		return false, nil
	}
	var active bool
	i := autoCIMDIdentity{issuer: issuer, clientID: clientID}
	err := db.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM bridge_auto_cimd WHERE id=$1 AND issuer=$2 AND client_id=$3 AND generation=$4)",
		i.key(), issuer, clientID, generation).Scan(&active)
	return active, err
}

func writeAutoCIMD(ctx context.Context, tx *sql.Tx, id autoCIMDIdentity, state autoCIMDState, now time.Time) error {
	raw, err := json.Marshal(state)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO bridge_auto_cimd(id,issuer,client_id,state,generation,touched,lease_until) VALUES ($1,$2,$3,$4,$5,$6,$7)
		ON CONFLICT(id) DO UPDATE SET state=excluded.state,generation=excluded.generation,touched=excluded.touched,lease_until=excluded.lease_until`,
		id.key(), id.issuer, id.clientID, string(raw), state.Generation, now.UnixNano(), state.LeaseUntil)
	return err
}

func normalizeAutoCIMDProfile(p IncomingAutoCIMDProfile, expectedID string) (IncomingAutoCIMDProfile, string, error) {
	if p.ClientID != expectedID || strings.TrimSpace(p.ClientName) == "" || len(p.ClientName) > 256 ||
		!utf8.ValidString(p.ClientName) || strings.ContainsFunc(p.ClientName, unicode.IsControl) ||
		len(p.RedirectURIs) == 0 || len(p.RedirectURIs) > 8 {
		return IncomingAutoCIMDProfile{}, "", ErrInvalid
	}
	size := len(p.ClientName) + len(p.ClientID)
	for idx, uri := range p.RedirectURIs {
		if !ValidIncomingOAuthRedirect(uri) || slices.Contains(p.RedirectURIs[:idx], uri) {
			return IncomingAutoCIMDProfile{}, "", ErrInvalid
		}
		size += len(uri)
	}
	if size > 5000 {
		return IncomingAutoCIMDProfile{}, "", ErrInvalid
	}
	p.RedirectURIs = slices.Clone(p.RedirectURIs)
	slices.Sort(p.RedirectURIs)
	raw, err := json.Marshal(p)
	return p, digest(string(raw)), err
}

func autoCIMDDomain(clientID string) (string, bool) {
	u, _, valid := parseIncomingOAuthURL(clientID)
	if !valid || u.Scheme != "https" || u.Host != strings.ToLower(u.Hostname()) ||
		u.Path == "" || u.Path == "/" || path.Clean(u.Path) != u.Path || u.ForceQuery ||
		u.RawQuery != "" || strings.Contains(clientID, "%") || u.String() != clientID {
		return "", false
	}
	host := u.Hostname()
	if _, err := netip.ParseAddr(host); err == nil {
		return "", false
	}
	domain, err := publicsuffix.EffectiveTLDPlusOne(host)
	if err != nil {
		return host, true
	}
	return domain, true
}

func checkAutoCIMDOwner(ctx context.Context, tx *sql.Tx, owner string) error {
	var blocked bool
	err := tx.QueryRowContext(ctx, "UPDATE bridge_accounts SET blocked=blocked WHERE id=$1 RETURNING blocked", owner).Scan(&blocked)
	if blocked || errors.Is(err, sql.ErrNoRows) {
		return ErrDenied
	}
	return err
}

func checkAutoCIMDHolds(ctx context.Context, tx *sql.Tx, id autoCIMDIdentity, now time.Time) error {
	if _, err := tx.ExecContext(ctx, "DELETE FROM bridge_auto_cimd_holds WHERE owner=$1 AND expires<=$2", id.owner, now.UnixNano()); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM bridge_auto_cimd_artifact_holds WHERE owner=$1 AND expires<=$2", id.owner, now.UnixNano()); err != nil {
		return err
	}
	var count int
	var held bool
	err := tx.QueryRowContext(ctx, `WITH held AS (
		SELECT profile FROM bridge_auto_cimd_holds WHERE owner=$1
		UNION SELECT profile FROM bridge_auto_cimd_artifact_holds WHERE owner=$1
	) SELECT count(*), EXISTS(SELECT 1 FROM held WHERE profile=$2) FROM held`,
		id.owner, id.key()).Scan(&count, &held)
	if err == nil && !held && count >= autoCIMDOwnerProfiles {
		return ErrIncomingAutoCIMDBusy
	}
	return err
}

func saveAutoCIMDHold(ctx context.Context, tx *sql.Tx, id autoCIMDIdentity, until time.Time) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO bridge_auto_cimd_holds(owner,profile,expires) VALUES ($1,$2,$3)
		ON CONFLICT(owner,profile) DO UPDATE SET expires=excluded.expires
		WHERE bridge_auto_cimd_holds.expires < excluded.expires`, id.owner, id.key(), until.UnixNano())
	return err
}

// retainAutoCIMD protects an accepted observation while its caller prepares
// the OAuth transaction. Durable flow and grant holds are separate.
func retainAutoCIMD(ctx context.Context, tx *sql.Tx, observation IncomingAutoCIMDObservation, now, until time.Time) error {
	if !now.Before(until) || until.After(now.Add(autoCIMDAdmissionTTL)) {
		return ErrInvalid
	}
	if err := verifyAutoCIMDRetention(ctx, tx, observation, now); err != nil {
		return err
	}
	return saveAutoCIMDHold(ctx, tx, observation.identity, until)
}

// retainAutoCIMDArtifact is called under the catalog lock after the record
// exists in the same writer transaction. Deleting it also deletes its hold.
func retainAutoCIMDArtifact(ctx context.Context, tx *sql.Tx, observation IncomingAutoCIMDObservation, kind, recordID string, now, until time.Time) error {
	if !now.Before(until) || until.After(now.Add(autoCIMDMaxHold)) {
		return ErrInvalid
	}
	if err := verifyAutoCIMDRetention(ctx, tx, observation, now); err != nil {
		return err
	}
	id := observation.identity
	_, err := tx.ExecContext(ctx, `INSERT INTO bridge_auto_cimd_artifact_holds(owner,kind,id,profile,expires) VALUES ($1,$2,$3,$4,$5)
		ON CONFLICT(owner,kind,id) DO UPDATE SET expires=excluded.expires`, id.owner, kind, recordID, id.key(), until.UnixNano())
	return err
}

func verifyAutoCIMDRetention(ctx context.Context, tx *sql.Tx, observation IncomingAutoCIMDObservation, now time.Time) error {
	if err := checkAutoCIMDObservation(ctx, tx, observation, now); err != nil {
		return err
	}
	return checkAutoCIMDHolds(ctx, tx, observation.identity, now)
}

// releaseAutoCIMDAdmission runs under the owner and catalog locks. A cached
// observation has no reservation to release. Preserve a replacement lease
// or a hold extended by another operation.
func releaseAutoCIMDAdmission(ctx context.Context, tx *sql.Tx, observation IncomingAutoCIMDObservation, now time.Time) error {
	if observation.admissionExpires == 0 {
		return nil
	}
	id := observation.identity
	state, err := readAutoCIMD(ctx, tx, id)
	if err != nil || state.Revision != observation.revision ||
		state.LeaseOwner == id.owner && state.LeaseUntil > now.UnixNano() {
		return err
	}
	_, err = tx.ExecContext(ctx, "DELETE FROM bridge_auto_cimd_holds WHERE owner=$1 AND profile=$2 AND expires=$3",
		id.owner, id.key(), observation.admissionExpires)
	return err
}

func checkAutoCIMDObservation(ctx context.Context, tx *sql.Tx, observation IncomingAutoCIMDObservation, now time.Time) error {
	id := observation.identity
	state, err := readAutoCIMD(ctx, tx, id)
	if err != nil {
		return err
	}
	if observation.Generation == "" || state.Generation != observation.Generation {
		return ErrIncomingOAuthClient
	}
	if state.Revision != observation.revision || !now.Before(observation.until) {
		return ErrIncomingAutoCIMDBusy
	}
	return nil
}

func makeAutoCIMDRoom(ctx context.Context, tx *sql.Tx, now time.Time) error {
	var count int
	if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM bridge_auto_cimd").Scan(&count); err != nil || count < autoCIMDProfiles {
		return err
	}
	var evicted string
	err := tx.QueryRowContext(ctx, `DELETE FROM bridge_auto_cimd WHERE id=(
		SELECT p.id FROM bridge_auto_cimd p WHERE p.lease_until<=$1 AND NOT EXISTS
		(SELECT 1 FROM bridge_auto_cimd_holds h WHERE h.profile=p.id AND h.expires>$1)
		AND NOT EXISTS (SELECT 1 FROM bridge_auto_cimd_artifact_holds h WHERE h.profile=p.id AND h.expires>$1)
		ORDER BY p.touched,p.id LIMIT 1) RETURNING id`, now.UnixNano()).Scan(&evicted)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrIncomingAutoCIMDBusy
	}
	return err
}

func (c *autoCIMDControl) allowStart(domain, owner string, now time.Time) bool {
	c.Starts = slices.DeleteFunc(c.Starts, func(start autoCIMDStart) bool {
		return start.At <= now.Add(-autoCIMDStartWindow).UnixNano() && start.Until <= now.UnixNano()
	})
	var concurrent, byDomain, byOwner int
	for _, start := range c.Starts {
		if start.Until > now.UnixNano() {
			concurrent++
		}
		if start.Domain == domain {
			byDomain++
		}
		if start.Owner == owner {
			byOwner++
		}
	}
	return concurrent < autoCIMDConcurrent && len(c.Starts) < autoCIMDGlobalStarts &&
		byDomain < autoCIMDDomainStarts && byOwner < autoCIMDOwnerStarts
}

func observeAutoCIMD(id autoCIMDIdentity, s autoCIMDState, p IncomingAutoCIMDProfile, until time.Time) IncomingAutoCIMDObservation {
	return IncomingAutoCIMDObservation{Profile: p, Generation: s.Generation, identity: id, revision: s.Revision, until: until}
}

// BeginIncomingAutoCIMD is for a caller that has already verified the full
// OAuth operation and eligibility to make an outbound request. It returns
// either a fresh observation or one lease, with no network I/O and no wait
// for a competing fetch.
func (o *IncomingOAuth) BeginIncomingAutoCIMD(ctx context.Context, owner, clientID, callback string) (IncomingAutoCIMDObservation, *IncomingAutoCIMDLease, error) {
	return o.beginIncomingAutoCIMD(ctx, owner, clientID, callback, time.Now)
}

func (o *IncomingOAuth) beginIncomingAutoCIMD(ctx context.Context, owner, clientID, callback string, clock func() time.Time) (IncomingAutoCIMDObservation, *IncomingAutoCIMDLease, error) {
	id := autoCIMDIdentity{o.origin, clientID, owner, callback}
	var observation IncomingAutoCIMDObservation
	var lease *IncomingAutoCIMDLease
	err := o.core.write(ctx, func(tx *sql.Tx) error {
		// OAuth writers already lock the owner before the manual catalog.
		if err := checkAutoCIMDOwner(ctx, tx, owner); err != nil {
			return err
		}
		control, manual, err := lockAutoCIMD(ctx, tx)
		if err != nil {
			return err
		}
		now := clock()
		if !control.Enabled || id.isActivelyPinned(manual, now) {
			return ErrIncomingOAuthClient
		}
		observation, lease, err = o.admitAutoCIMD(ctx, tx, control, id, now)
		if err == nil && lease == nil {
			return retainAutoCIMD(ctx, tx, observation, now, now.Add(autoCIMDAdmissionTTL))
		}
		return err
	})
	if err != nil {
		return IncomingAutoCIMDObservation{}, nil, err
	}
	return observation, lease, nil
}

// admitAutoCIMD runs after the caller has locked and verified its operation,
// mode, and any required generation. It reserves a slot without network I/O.
func (o *IncomingOAuth) admitAutoCIMD(ctx context.Context, tx *sql.Tx, control autoCIMDControl, id autoCIMDIdentity, now time.Time) (IncomingAutoCIMDObservation, *IncomingAutoCIMDLease, error) {
	var empty IncomingAutoCIMDObservation
	domain, valid := autoCIMDDomain(id.clientID)
	if o.HasStaticClient(id.clientID) || !valid || !ValidIncomingOAuthRedirect(id.callback) {
		return empty, nil, ErrIncomingOAuthClient
	}
	state, err := readAutoCIMD(ctx, tx, id)
	if err != nil {
		return empty, nil, err
	}
	if state.Snapshot != nil && state.FreshUntil > now.UnixNano() {
		if !slices.Contains(state.Snapshot.RedirectURIs, id.callback) {
			return empty, nil, ErrIncomingOAuthClient
		}
		return observeAutoCIMD(id, state, *state.Snapshot, time.Unix(0, state.FreshUntil)), nil, nil
	}
	if state.LeaseUntil > now.UnixNano() || state.RetryAt > now.UnixNano() || !control.allowStart(domain, id.owner, now) {
		return empty, nil, ErrIncomingAutoCIMDBusy
	}
	if err := checkAutoCIMDHolds(ctx, tx, id, now); err != nil {
		return empty, nil, err
	}
	if state.Revision == "" {
		if err := makeAutoCIMDRoom(ctx, tx, now); err != nil {
			return empty, nil, err
		}
		state.Revision = random()
	}
	state.Lease, state.LeaseOwner = random(), id.owner
	state.LeaseUntil = now.Add(autoCIMDLeaseTTL).UnixNano()
	control.Starts = append(control.Starts, autoCIMDStart{state.Lease, domain, id.owner, now.UnixNano(), state.LeaseUntil})
	if err := writeAutoCIMD(ctx, tx, id, state, now); err != nil {
		return empty, nil, err
	}
	deadline := time.Unix(0, state.LeaseUntil)
	if err := saveAutoCIMDHold(ctx, tx, id, deadline); err != nil {
		return empty, nil, err
	}
	if err := saveAutoCIMDControl(ctx, tx, control); err != nil {
		return empty, nil, err
	}
	return empty, &IncomingAutoCIMDLease{o.core, id, state.Lease, state.Revision, control.Revision, deadline}, nil
}

// CompleteIncomingAutoCIMD fences by mode, exact identity, entry revision,
// lease token and deadline under the same cross-Core lock used for admission.
func (o *IncomingOAuth) CompleteIncomingAutoCIMD(ctx context.Context, lease *IncomingAutoCIMDLease, result IncomingAutoCIMDResult) (IncomingAutoCIMDObservation, error) {
	return o.completeIncomingAutoCIMD(ctx, lease, result, time.Now)
}

func (o *IncomingOAuth) completeIncomingAutoCIMD(ctx context.Context, lease *IncomingAutoCIMDLease, result IncomingAutoCIMDResult, clock func() time.Time) (IncomingAutoCIMDObservation, error) {
	if lease == nil || lease.core != o.core || lease.identity.issuer != o.origin || o.HasStaticClient(lease.identity.clientID) {
		return IncomingAutoCIMDObservation{}, ErrConflict
	}
	id := lease.identity
	var fingerprint string
	if result.Failure == IncomingAutoCIMDAccepted {
		profile, hash, err := normalizeAutoCIMDProfile(result.Profile, id.clientID)
		if err != nil {
			result.Failure = IncomingAutoCIMDTerminal
		}
		result.Profile, fingerprint = profile, hash
	}
	if result.Failure > IncomingAutoCIMDTerminal {
		return IncomingAutoCIMDObservation{}, ErrInvalid
	}

	var observation IncomingAutoCIMDObservation
	var outcome error
	err := o.core.write(ctx, func(tx *sql.Tx) error {
		ownerErr := checkAutoCIMDOwner(ctx, tx, id.owner)
		if ownerErr != nil && !errors.Is(ownerErr, ErrDenied) {
			return ownerErr
		}
		control, manual, err := lockAutoCIMD(ctx, tx)
		if err != nil {
			return err
		}
		now := clock()
		if !control.Enabled || control.Revision != lease.modeRevision || id.isActivelyPinned(manual, now) {
			return ErrConflict
		}
		state, err := readAutoCIMD(ctx, tx, id)
		if err != nil {
			return err
		}
		if state.Revision != lease.revision || state.Lease != lease.token || state.LeaseUntil <= now.UnixNano() {
			return ErrConflict
		}
		for i := range control.Starts {
			if control.Starts[i].Token == lease.token {
				control.Starts[i].Until = 0
				break
			}
		}
		previous := state.Generation
		state.Lease, state.LeaseOwner, state.LeaseUntil = "", "", 0
		switch result.Failure {
		case IncomingAutoCIMDTransient:
			state.RetryAt = now.Add(autoCIMDRetryDelay).UnixNano()
			outcome = ErrIncomingAutoCIMDBusy
		case IncomingAutoCIMDTerminal:
			state = autoCIMDState{Revision: random(), RetryAt: now.Add(autoCIMDRetryDelay).UnixNano()}
			outcome = ErrIncomingOAuthClient
		case IncomingAutoCIMDAccepted:
			if state.Fingerprint != fingerprint || state.Generation == "" {
				state.Generation = random()
			}
			state.Revision, state.Fingerprint = random(), fingerprint
			state.Snapshot, state.FreshUntil, state.RetryAt = nil, 0, 0
			if result.FreshUntil.After(now) {
				state.FreshUntil = result.FreshUntil.UnixNano()
				if limit := now.Add(autoCIMDMaxFreshness); result.FreshUntil.After(limit) {
					state.FreshUntil = limit.UnixNano()
				}
				state.Snapshot = &result.Profile
			}
		}
		// Invalidate previous holds when the accepted generation changes. A
		// request using an absent callback cannot revoke a valid document.
		if previous != state.Generation {
			if _, err := tx.ExecContext(ctx, "DELETE FROM bridge_auto_cimd_holds WHERE profile=$1", id.key()); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, "DELETE FROM bridge_auto_cimd_artifact_holds WHERE profile=$1", id.key()); err != nil {
				return err
			}
		}
		if err := writeAutoCIMD(ctx, tx, id, state, now); err != nil {
			return err
		}
		if err := saveAutoCIMDControl(ctx, tx, control); err != nil {
			return err
		}
		if outcome != nil {
			return nil
		}
		if !slices.Contains(result.Profile.RedirectURIs, id.callback) {
			outcome = ErrIncomingOAuthClient
			return nil
		}
		if ownerErr != nil {
			outcome = ownerErr
			return nil
		}
		// Even an uncached document may be used in the admitting operation.
		until := now.Add(autoCIMDLeaseTTL)
		if state.Snapshot != nil {
			until = time.Unix(0, state.FreshUntil)
		}
		observation = observeAutoCIMD(id, state, result.Profile, until)
		admissionUntil := now.Add(autoCIMDAdmissionTTL)
		observation.admissionExpires = admissionUntil.UnixNano()
		return retainAutoCIMD(ctx, tx, observation, now, admissionUntil)
	})
	if err != nil {
		return IncomingAutoCIMDObservation{}, err
	}
	return observation, outcome
}
