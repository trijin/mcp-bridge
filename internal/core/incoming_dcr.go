package core

import (
	"bytes"
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"modernc.org/sqlite"
)

const (
	IncomingDCRClientIDLength = 47
	IncomingDCRBodyLimit      = 32 * 1024
	incomingDCRMaxDepth       = 16
	incomingDCRMaxTotal       = 1024
	incomingDCRMaxUnused      = 256
	incomingDCRUnusedTTL      = 24 * time.Hour
	incomingDCRPrefix         = "dcr_"
)

const (
	oauthDCRConsentKind = "oauth-dcr-consent"
	oauthDCRCodeKind    = "oauth-dcr-code"
	oauthDCRAccessKind  = "oauth-dcr-access"
	oauthDCRRefreshKind = "oauth-dcr-refresh"
)

// IncomingDCRBinding identifies the registration for the lifetime of an OAuth
// flow and every token it issues. Other client profiles carry no DCR binding.
type IncomingDCRBinding struct {
	Issuer, ClientID string
}

func (b *IncomingDCRBinding) matches(other *IncomingDCRBinding) bool {
	if b == nil || other == nil {
		return b == other
	}
	return *b == *other
}

func (o *IncomingOAuth) dcrOAuthClient(ctx context.Context, db executor, binding *IncomingDCRBinding, id, callback string) (IncomingDCRClient, error) {
	if binding == nil || binding.Issuer != o.origin || binding.ClientID != id {
		return IncomingDCRClient{}, ErrIncomingOAuthClient
	}
	client, err := o.activeIncomingDCRClient(ctx, db, id, time.Now())
	if errors.Is(err, ErrNotFound) || err == nil && !client.AllowsRedirect(callback) {
		return IncomingDCRClient{}, ErrIncomingOAuthClient
	}
	return client, err
}

var (
	ErrDCRInvalidClientMetadata = errors.New("invalid_client_metadata")
	ErrDCRInvalidRedirectURI    = errors.New("invalid_redirect_uri")
	ErrDCRInvalidStatement      = errors.New("invalid_software_statement")
	ErrDCRDisabled              = errors.New("incoming DCR disabled")
	ErrDCRStaticIDConflict      = errors.New("static OAuth client ID uses the DCR format")
	ErrDCRCapacity              = errors.New("incoming DCR registry full")
)

type incomingDCRMetadata struct {
	name         string
	redirectURIs []string
	refresh      bool
}

// IncomingDCRClient describes a public client registered at one issuer.
type IncomingDCRClient struct {
	ID, Issuer, Name string
	RedirectURIs     []string
	Refresh          bool
	IssuedAt, UsedAt time.Time
}

func (c IncomingDCRClient) AllowsRedirect(redirect string) bool {
	return slices.Contains(c.RedirectURIs, redirect)
}

// IsIncomingDCRClientID reports whether the ID has the exact generated format.
func IsIncomingDCRClientID(id string) bool {
	value, ok := strings.CutPrefix(id, incomingDCRPrefix)
	return ok && oauthNonceValid(value)
}

func parseIncomingDCRMetadata(body []byte, issuer string) (incomingDCRMetadata, error) {
	var metadata incomingDCRMetadata
	if len(body) > IncomingDCRBodyLimit || !utf8.Valid(body) {
		return metadata, ErrDCRInvalidClientMetadata
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.UseNumber()
	if err := scanIncomingDCRJSON(decoder, 1, '{'); err != nil {
		return metadata, ErrDCRInvalidClientMetadata
	}
	if _, err := decoder.Token(); err != io.EOF {
		return metadata, ErrDCRInvalidClientMetadata
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(body, &fields); err != nil {
		return metadata, ErrDCRInvalidClientMetadata
	}
	if _, present := fields["software_statement"]; present {
		return metadata, ErrDCRInvalidStatement
	}
	if err := json.Unmarshal(fields["redirect_uris"], &metadata.redirectURIs); err != nil ||
		len(metadata.redirectURIs) < 1 || len(metadata.redirectURIs) > 8 {
		return metadata, ErrDCRInvalidRedirectURI
	}
	for i, redirect := range metadata.redirectURIs {
		if !validIncomingDCRRedirect(redirect, issuer) || slices.Contains(metadata.redirectURIs[:i], redirect) {
			return metadata, ErrDCRInvalidRedirectURI
		}
	}
	var method string
	if err := json.Unmarshal(fields["token_endpoint_auth_method"], &method); err != nil || method != "none" {
		return metadata, ErrDCRInvalidClientMetadata
	}
	if raw, present := fields["grant_types"]; present {
		var grants []string
		if err := json.Unmarshal(raw, &grants); err != nil || !slices.Contains(grants, "authorization_code") ||
			(len(grants) != 1 && (len(grants) != 2 || !slices.Contains(grants, "refresh_token"))) {
			return metadata, ErrDCRInvalidClientMetadata
		}
		metadata.refresh = len(grants) == 2
	}
	if raw, present := fields["response_types"]; present {
		var responses []string
		if err := json.Unmarshal(raw, &responses); err != nil || !slices.Equal(responses, []string{"code"}) {
			return metadata, ErrDCRInvalidClientMetadata
		}
	}
	metadata.name = "OAuth-клиент"
	if raw, present := fields["client_name"]; present {
		var name string
		if err := json.Unmarshal(raw, &name); err != nil || len(name) > 256 || utf8.RuneCountInString(name) > 128 ||
			strings.TrimSpace(name) == "" || strings.ContainsFunc(name, func(r rune) bool {
			return unicode.IsControl(r) || unicode.Is(unicode.Cf, r)
		}) {
			return metadata, ErrDCRInvalidClientMetadata
		}
		metadata.name = name
	}
	if raw, present := fields["scope"]; present {
		var scope string
		if err := json.Unmarshal(raw, &scope); err != nil || !validIncomingDCRScope(scope, metadata.refresh) {
			return metadata, ErrDCRInvalidClientMetadata
		}
	}
	return metadata, nil
}

func validIncomingDCRScope(scope string, refresh bool) bool {
	if refresh {
		return scope == "mcp offline_access" || scope == "offline_access mcp"
	}
	return scope == "mcp"
}

// scanIncomingDCRJSON rejects duplicate decoded keys, including in ignored
// extensions. The top-level object counts towards the container depth limit.
func scanIncomingDCRJSON(decoder *json.Decoder, depth int, root json.Delim) error {
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	if root != 0 && token != root {
		return ErrDCRInvalidClientMetadata
	}
	open, container := token.(json.Delim)
	if !container {
		return nil
	}
	if depth > incomingDCRMaxDepth {
		return ErrDCRInvalidClientMetadata
	}
	var keys map[string]struct{}
	if open == '{' {
		keys = make(map[string]struct{})
	}
	for decoder.More() {
		if keys != nil {
			key, err := decoder.Token()
			if err != nil {
				return err
			}
			name, ok := key.(string)
			if _, duplicate := keys[name]; !ok || duplicate {
				return ErrDCRInvalidClientMetadata
			}
			keys[name] = struct{}{}
		}
		if err := scanIncomingDCRJSON(decoder, depth+1, 0); err != nil {
			return err
		}
	}
	_, err = decoder.Token()
	return err
}

func validIncomingDCRRedirect(redirect, issuer string) bool {
	if !ValidIncomingOAuthRedirect(redirect) {
		return false
	}
	u, _, _ := parseIncomingOAuthURL(redirect)
	issuerURL, _, ok := parseIncomingOAuthURL(issuer)
	if !ok {
		return false
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	issuerHost := strings.TrimSuffix(strings.ToLower(issuerURL.Hostname()), ".")
	if host == issuerHost {
		return false
	}
	if u.Scheme == "http" {
		return u.Port() != "" && (u.Hostname() == "127.0.0.1" || u.Hostname() == "::1")
	}
	if _, err := netip.ParseAddr(host); err == nil || host == "localhost" || strings.HasSuffix(host, ".localhost") || len(host) > 253 {
		return false
	}
	for label := range strings.SplitSeq(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' || strings.Contains(label, "_") {
			return false
		}
	}
	return true
}

// The startup transaction already holds the bridge_config schema row acquired
// by prepareAutoCIMDSchema. Registry operations only take the DCR lock.
func prepareIncomingDCRSchema(ctx context.Context, tx *sql.Tx) error {
	if _, err := tx.ExecContext(ctx, "CREATE TABLE IF NOT EXISTS bridge_incoming_dcr_control (id INTEGER PRIMARY KEY CHECK(id=1))"); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "INSERT INTO bridge_incoming_dcr_control(id) VALUES (1) ON CONFLICT(id) DO NOTHING"); err != nil {
		return err
	}
	// Use the runtime lock order. PostgreSQL takes a table lock even for
	// CREATE INDEX IF NOT EXISTS, so acquire control before registry DDL.
	if err := lockIncomingDCR(ctx, tx); err != nil {
		return err
	}
	for _, query := range []string{
		"CREATE TABLE IF NOT EXISTS bridge_incoming_dcr_issuers (issuer TEXT PRIMARY KEY)",
		"CREATE TABLE IF NOT EXISTS bridge_incoming_dcr_clients (client_id TEXT PRIMARY KEY, issuer TEXT NOT NULL REFERENCES bridge_incoming_dcr_issuers(issuer) ON DELETE CASCADE, client_name TEXT NOT NULL, redirects TEXT NOT NULL, refresh BOOLEAN NOT NULL, issued_at BIGINT NOT NULL, used_at BIGINT)",
		"CREATE INDEX IF NOT EXISTS bridge_incoming_dcr_issuer ON bridge_incoming_dcr_clients(issuer)",
		"CREATE INDEX IF NOT EXISTS bridge_incoming_dcr_unused ON bridge_incoming_dcr_clients(issued_at) WHERE used_at IS NULL",
	} {
		if _, err := tx.ExecContext(ctx, query); err != nil {
			return err
		}
	}
	return nil
}

// Take any required account and OAuth artifact locks before this registry lock.
func lockIncomingDCR(ctx context.Context, tx executor) error {
	var id int
	return tx.QueryRowContext(ctx, "UPDATE bridge_incoming_dcr_control SET id=id WHERE id=1 RETURNING id").Scan(&id)
}

func (o *IncomingOAuth) dcrStaticIDConflict() bool {
	for id := range o.clients {
		if IsIncomingDCRClientID(id) {
			return true
		}
	}
	return false
}

func (o *IncomingOAuth) dcrEnabled(ctx context.Context, db executor) (bool, error) {
	var enabled bool
	err := db.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM bridge_incoming_dcr_issuers WHERE issuer=$1)", o.origin).Scan(&enabled)
	return enabled, err
}

func (o *IncomingOAuth) IncomingDCREnabled(ctx context.Context) (bool, error) {
	if o.dcrStaticIDConflict() {
		return false, ErrDCRStaticIDConflict
	}
	if _, bounded := ctx.Deadline(); bounded && o.core.incomingDCRSQLite() {
		conn, err := o.core.openIncomingDCRSQLite(ctx)
		if err != nil {
			return false, err
		}
		defer conn.close()
		if err := conn.limitBusyWait(ctx); err != nil {
			return false, err
		}
		return o.dcrEnabled(ctx, conn)
	}
	return o.dcrEnabled(ctx, o.core.db)
}

// SetIncomingDCREnabled is for trusted application control. The caller must
// authorize an operator before exposing it through an administrative surface.
func (o *IncomingOAuth) SetIncomingDCREnabled(ctx context.Context, enabled bool) error {
	return o.setIncomingDCREnabled(ctx, "", enabled)
}

func (o *IncomingOAuth) SetIncomingDCREnabledAsAdmin(ctx context.Context, actor string, enabled bool) error {
	if actor == "" {
		return ErrDenied
	}
	return o.setIncomingDCREnabled(ctx, actor, enabled)
}

func (o *IncomingOAuth) setIncomingDCREnabled(ctx context.Context, actor string, enabled bool) error {
	return o.core.writeIncomingDCR(ctx, func(tx executor) error {
		if actor != "" {
			if err := lockAdminAccount(ctx, tx, actor); err != nil {
				return err
			}
		}
		if enabled && o.dcrStaticIDConflict() {
			return ErrDCRStaticIDConflict
		}
		if err := lockIncomingDCR(ctx, tx); err != nil {
			return err
		}
		if enabled {
			_, err := tx.ExecContext(ctx, "INSERT INTO bridge_incoming_dcr_issuers(issuer) VALUES ($1) ON CONFLICT(issuer) DO NOTHING", o.origin)
			return err
		}
		// Deleting the enabled issuer cascades to its registrations atomically.
		_, err := tx.ExecContext(ctx, "DELETE FROM bridge_incoming_dcr_issuers WHERE issuer=$1", o.origin)
		return err
	})
}

func (o *IncomingOAuth) RegisterIncomingDCRClient(ctx context.Context, body []byte) (IncomingDCRClient, error) {
	return o.registerIncomingDCRClient(ctx, body, time.Now)
}

func (o *IncomingOAuth) registerIncomingDCRClient(ctx context.Context, body []byte, now func() time.Time) (IncomingDCRClient, error) {
	if o.dcrStaticIDConflict() {
		return IncomingDCRClient{}, ErrDCRStaticIDConflict
	}
	metadata, err := parseIncomingDCRMetadata(body, o.origin)
	if err != nil {
		return IncomingDCRClient{}, err
	}
	redirects, err := json.Marshal(metadata.redirectURIs)
	if err != nil {
		return IncomingDCRClient{}, err
	}
	var client IncomingDCRClient
	var atCapacity bool
	// Registration only touches the registry, whose database lock serializes
	// writes. The HTTP deadline must also cover waiting for the DB connection.
	err = o.core.writeIncomingDCR(ctx, func(tx executor) error {
		if err := lockIncomingDCR(ctx, tx); err != nil {
			return err
		}
		enabled, err := o.dcrEnabled(ctx, tx)
		if err != nil {
			return err
		}
		if !enabled {
			return ErrDCRDisabled
		}
		issued := now().UTC().Truncate(time.Second)
		if err := cleanupIncomingDCRClients(ctx, tx, issued); err != nil {
			return err
		}
		var total, unused int
		if err := tx.QueryRowContext(ctx, "SELECT COUNT(*), COUNT(*) FILTER (WHERE used_at IS NULL) FROM bridge_incoming_dcr_clients").Scan(&total, &unused); err != nil {
			return err
		}
		if total >= incomingDCRMaxTotal || unused >= incomingDCRMaxUnused {
			atCapacity = true
			return nil
		}
		client = IncomingDCRClient{
			ID: incomingDCRPrefix + random(), Issuer: o.origin, Name: metadata.name,
			RedirectURIs: metadata.redirectURIs, Refresh: metadata.refresh, IssuedAt: issued,
		}
		_, err = tx.ExecContext(ctx, "INSERT INTO bridge_incoming_dcr_clients(client_id,issuer,client_name,redirects,refresh,issued_at) VALUES ($1,$2,$3,$4,$5,$6)",
			client.ID, client.Issuer, client.Name, string(redirects), client.Refresh, issued.Unix())
		return err
	})
	if err != nil {
		return IncomingDCRClient{}, err
	}
	if atCapacity {
		return IncomingDCRClient{}, ErrDCRCapacity
	}
	return client, nil
}

func (s *Core) writeIncomingDCR(ctx context.Context, fn func(executor) error) error {
	if !s.incomingDCRSQLite() {
		return s.writeTransaction(ctx, func(tx *sql.Tx) error { return fn(tx) })
	}
	conn, err := s.openIncomingDCRSQLite(ctx)
	if err != nil {
		return err
	}
	defer conn.close()
	if err := conn.limitBusyWait(ctx); err != nil {
		return err
	}

	// SQLite busy waits use the remaining timeout. Keep control statements
	// outside driver-level interruption so their result reports whether they
	// actually ran. A busy COMMIT leaves the transaction open, so explicitly
	// roll it back before this connection can return to the pool.
	control := context.WithoutCancel(ctx)
	if _, err := conn.ExecContext(control, "BEGIN IMMEDIATE"); err != nil {
		return err
	}
	committed := false
	defer func() {
		if !committed {
			conn.rollback(control)
		}
	}()
	if err := conn.limitBusyWait(ctx); err != nil {
		return err
	}
	if err := fn(conn); err != nil {
		return err
	}
	if err := conn.limitBusyWait(ctx); err != nil {
		return err
	}
	_, err = conn.ExecContext(control, "COMMIT")
	committed = err == nil
	return err
}

type incomingDCRSQLiteConn struct {
	*sql.Conn
	originalBusyTimeout int64
	restoreBusyTimeout  bool
}

func (s *Core) incomingDCRSQLite() bool {
	_, ok := s.db.Driver().(*sqlite.Driver)
	return ok
}

func (s *Core) openIncomingDCRSQLite(ctx context.Context) (*incomingDCRSQLiteConn, error) {
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return nil, err
	}
	c := &incomingDCRSQLiteConn{Conn: conn}
	if err := conn.QueryRowContext(ctx, "PRAGMA busy_timeout").Scan(&c.originalBusyTimeout); err != nil {
		conn.Close()
		return nil, err
	}
	return c, nil
}

func (c *incomingDCRSQLiteConn) limitBusyWait(ctx context.Context) error {
	if deadline, ok := ctx.Deadline(); ok {
		wait := max(int64(0), time.Until(deadline).Milliseconds())
		if wait < c.originalBusyTimeout {
			c.restoreBusyTimeout = true
			if err := c.setBusyTimeout(ctx, wait); err != nil {
				return err
			}
		}
	}
	return ctx.Err()
}

func (c *incomingDCRSQLiteConn) setBusyTimeout(ctx context.Context, milliseconds int64) error {
	_, err := c.ExecContext(ctx, "PRAGMA busy_timeout="+strconv.FormatInt(milliseconds, 10))
	return err
}

func (c *incomingDCRSQLiteConn) close() {
	defer c.Conn.Close()
	if c.restoreBusyTimeout {
		if err := c.setBusyTimeout(context.Background(), c.originalBusyTimeout); err != nil {
			c.discard()
		}
	}
}

func (c *incomingDCRSQLiteConn) discard() {
	_ = c.Raw(func(any) error { return driver.ErrBadConn })
	c.restoreBusyTimeout = false
}

func (c *incomingDCRSQLiteConn) rollback(ctx context.Context) {
	if _, err := c.ExecContext(ctx, "ROLLBACK"); err == nil {
		return
	}
	// SQLite can already have rolled back after an interrupted write. A
	// deferred BEGIN proves the connection can start a fresh transaction.
	if _, err := c.ExecContext(ctx, "BEGIN"); err == nil {
		if _, err := c.ExecContext(ctx, "ROLLBACK"); err == nil {
			return
		}
	}
	c.discard()
}

// activeIncomingDCRClient reads the mode and client in one statement. Mutating
// OAuth transactions must take lockIncomingDCR and sample the time before
// checking the binding. Unlocked readers see a single committed snapshot.
func (o *IncomingOAuth) activeIncomingDCRClient(ctx context.Context, db executor, id string, now time.Time) (IncomingDCRClient, error) {
	if !IsIncomingDCRClientID(id) || o.dcrStaticIDConflict() {
		return IncomingDCRClient{}, ErrNotFound
	}
	var client IncomingDCRClient
	var issued int64
	var used sql.NullInt64
	var redirects string
	err := db.QueryRowContext(ctx, `
		SELECT c.client_name, c.redirects, c.refresh, c.issued_at, c.used_at
		FROM bridge_incoming_dcr_clients c JOIN bridge_incoming_dcr_issuers i ON i.issuer=c.issuer
		WHERE c.client_id=$1 AND c.issuer=$2 AND (c.used_at IS NOT NULL OR c.issued_at>$3)`,
		id, o.origin, now.Add(-incomingDCRUnusedTTL).Unix()).Scan(&client.Name, &redirects, &client.Refresh, &issued, &used)
	if err != nil {
		return IncomingDCRClient{}, missing(err)
	}
	if err := json.Unmarshal([]byte(redirects), &client.RedirectURIs); err != nil {
		return IncomingDCRClient{}, err
	}
	client.ID, client.Issuer = id, o.origin
	client.IssuedAt = time.Unix(issued, 0).UTC()
	if used.Valid {
		client.UsedAt = time.Unix(used.Int64, 0).UTC()
	}
	return client, nil
}

// RevokeIncomingDCRClient removes a registration from any issuer. The caller
// must authorize an operator before invoking this registry-wide operation.
func (s *Core) RevokeIncomingDCRClient(ctx context.Context, id string) error {
	return s.revokeIncomingDCRClient(ctx, "", id)
}

func (s *Core) RevokeIncomingDCRClientAsAdmin(ctx context.Context, actor, id string) error {
	if actor == "" {
		return ErrDenied
	}
	return s.revokeIncomingDCRClient(ctx, actor, id)
}

func (s *Core) revokeIncomingDCRClient(ctx context.Context, actor, id string) error {
	return s.writeIncomingDCR(ctx, func(tx executor) error {
		if actor != "" {
			if err := lockAdminAccount(ctx, tx, actor); err != nil {
				return err
			}
		}
		if !IsIncomingDCRClientID(id) {
			return ErrNotFound
		}
		if err := lockIncomingDCR(ctx, tx); err != nil {
			return err
		}
		var deleted string
		err := tx.QueryRowContext(ctx, "DELETE FROM bridge_incoming_dcr_clients WHERE client_id=$1 RETURNING client_id", id).Scan(&deleted)
		return missing(err)
	})
}

func (s *Core) CleanupIncomingDCRClients(ctx context.Context) error {
	return s.cleanupIncomingDCRClients(ctx, time.Now)
}

func (s *Core) cleanupIncomingDCRClients(ctx context.Context, now func() time.Time) error {
	return s.writeIncomingDCR(ctx, func(tx executor) error {
		if err := lockIncomingDCR(ctx, tx); err != nil {
			return err
		}
		return cleanupIncomingDCRClients(ctx, tx, now())
	})
}

func cleanupIncomingDCRClients(ctx context.Context, tx executor, now time.Time) error {
	_, err := tx.ExecContext(ctx, "DELETE FROM bridge_incoming_dcr_clients WHERE used_at IS NULL AND issued_at<=$1", now.Add(-incomingDCRUnusedTTL).Unix())
	return err
}
