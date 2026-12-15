package core

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	oauthConsentKind = "oauth-consent"
	oauthCodeKind    = "oauth-code"
	oauthConsentTTL  = 10 * time.Minute
	oauthCodeTTL     = time.Minute
)

// IncomingOAuthClient describes a trusted, preconfigured public client.
type IncomingOAuthClient struct {
	ID, Name     string
	RedirectURIs []string
}

// IncomingOAuth binds consent and codes to a configured public origin and client catalog.
type IncomingOAuth struct {
	core       *Core
	origin     string
	clients    map[string]IncomingOAuthClient
	autoLoader IncomingAutoCIMDLoader
}

func (o *IncomingOAuth) Origin() string { return o.origin }

// BoundTo reports whether the OAuth service uses the provided store.
func (o *IncomingOAuth) BoundTo(db *Core) bool {
	return o != nil && db != nil && o.core == db
}

// AvailableOn reports whether this service belongs to the cabinet's Core and origin.
func (o *IncomingOAuth) AvailableOn(db *Core, origin string) bool {
	return o.BoundTo(db) && o.origin == origin
}

// NewIncomingOAuth accepts trusted application configuration, independent of HTTP request hosts.
func (s *Core) NewIncomingOAuth(origin string, clients []IncomingOAuthClient) (*IncomingOAuth, error) {
	u, authority, ok := parseIncomingOAuthURL(origin)
	if !ok || u.Scheme != "https" || origin != "https://"+authority {
		return nil, ErrInvalid
	}
	o := &IncomingOAuth{core: s, origin: origin, clients: make(map[string]IncomingOAuthClient, len(clients))}
	for _, client := range clients {
		if client.ID == "" || len(client.ID) > 2048 || !oauthVisibleASCII(client.ID) ||
			client.Name == "" || len(client.Name) > 256 || len(client.RedirectURIs) == 0 {
			return nil, ErrInvalid
		}
		if _, exists := o.clients[client.ID]; exists {
			return nil, ErrConflict
		}
		for _, redirect := range client.RedirectURIs {
			if !ValidIncomingOAuthRedirect(redirect) {
				return nil, ErrInvalid
			}
		}
		client.RedirectURIs = slices.Clone(client.RedirectURIs)
		o.clients[client.ID] = client
	}
	return o, nil
}

// ValidIncomingOAuthRedirect checks the shared exact OAuth callback syntax.
func ValidIncomingOAuthRedirect(redirect string) bool {
	u, _, ok := parseIncomingOAuthURL(redirect)
	if !ok {
		return false
	}
	if u.Scheme == "http" {
		addr, err := netip.ParseAddr(u.Hostname())
		if !strings.EqualFold(u.Hostname(), "localhost") && (err != nil || !addr.IsLoopback()) {
			return false
		}
	}
	query, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return false
	}
	for _, reserved := range []string{"code", "state", "error", "error_description", "error_uri", "iss"} {
		if query.Has(reserved) {
			return false
		}
	}
	return true
}

func oauthVisibleASCII(raw string) bool {
	return strings.IndexFunc(raw, func(r rune) bool { return r < ' ' || r >= 127 }) < 0
}

func parseIncomingOAuthURL(raw string) (*url.URL, string, bool) {
	if len(raw) > 2048 || strings.ContainsAny(raw, "#\\") || strings.IndexFunc(raw, func(r rune) bool { return r <= ' ' || r >= 127 }) >= 0 {
		return nil, "", false
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Hostname() == "" || u.User != nil {
		return nil, "", false
	}
	host := strings.ToLower(u.Hostname())
	brackets := strings.HasPrefix(u.Host, "[")
	if ip, err := netip.ParseAddr(host); err == nil {
		if ip.Zone() != "" || ip.Is6() != brackets {
			return nil, "", false
		}
		host = ip.String()
		if ip.Is4In6() {
			v4 := ip.Unmap().As4()
			host = fmt.Sprintf("::ffff:%x:%x", uint16(v4[0])<<8|uint16(v4[1]), uint16(v4[2])<<8|uint16(v4[3]))
		}
	} else if brackets || !oauthDNSHost(host) {
		return nil, "", false
	}
	if port := u.Port(); port != "" || strings.HasSuffix(u.Host, ":") {
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil || n == 0 {
			return nil, "", false
		}
		if !(u.Scheme == "https" && n == 443 || u.Scheme == "http" && n == 80) {
			return u, net.JoinHostPort(host, strconv.FormatUint(n, 10)), true
		}
	}
	if brackets {
		host = "[" + host + "]"
	}
	return u, host, true
}

func oauthDNSHost(host string) bool {
	if strings.ContainsFunc(host, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || strings.ContainsRune(".-_", r))
	}) {
		return false
	}
	// Browsers interpret a numeric final label as IPv4, including legacy syntax.
	host = strings.TrimSuffix(host, ".")
	label := host[strings.LastIndexByte(host, '.')+1:]
	digits := "0123456789"
	if strings.HasPrefix(label, "0x") {
		label = strings.TrimPrefix(label, "0x")
		digits += "abcdef"
	} else if label == "" {
		return false
	}
	return strings.ContainsFunc(label, func(r rune) bool { return !strings.ContainsRune(digits, r) })
}

type IncomingOAuthRequest struct {
	ClientID, RedirectURI, Resource string
	Challenge, ChallengeMethod      string
	State                           string
	CIMDGeneration                  string              `json:",omitempty"`
	DCR                             *IncomingDCRBinding `json:",omitempty"`
}

// IncomingOAuthConsent contains the fields needed to display the consent screen.
type IncomingOAuthConsent struct {
	ClientID, ClientName, RedirectURI, Resource, LinkID string
	CIMD, Automatic                                     bool
	DCR, DCRRefresh                                     bool
}

// IncomingOAuthDecision contains the trusted redirect parameters. An empty Code is a denial.
type IncomingOAuthDecision struct {
	RedirectURI, State, Code string
}

type incomingConsentRecord struct {
	Request        IncomingOAuthRequest
	LinkID         string
	SessionDigest  string
	AutoGeneration string `json:",omitempty"`
	AutoClientName string `json:",omitempty"`
}

// The owner and expiration are in the record/ticket envelope. T007b uses them with
// ClientID, RedirectURI, Resource, and Challenge when redeeming the code.
type incomingCodeRecord struct {
	ClientID, RedirectURI, Resource, Challenge string
	LinkID                                     string              `json:",omitempty"`
	Policy                                     *Policy             `json:",omitempty"`
	AccessDigest                               string              `json:",omitempty"`
	GrantID                                    string              `json:",omitempty"`
	CIMDGeneration                             string              `json:",omitempty"`
	AutoGeneration                             string              `json:",omitempty"`
	DCR                                        *IncomingDCRBinding `json:",omitempty"`
}

func (o *IncomingOAuth) requestClient(q IncomingOAuthRequest) (IncomingOAuthClient, error) {
	client, ok := o.clients[q.ClientID]
	if !ok || !slices.Contains(client.RedirectURIs, q.RedirectURI) {
		return IncomingOAuthClient{}, ErrDenied
	}
	return client, nil
}

// ValidateAuthorizationParameters checks the resource and PKCE syntax without
// a cabinet session or a database read. A link's ownership and current state
// are checked separately by BeginConsent.
func (o *IncomingOAuth) ValidateAuthorizationParameters(q IncomingOAuthRequest) error {
	common := o.origin + "/mcp"
	if q.Resource != common {
		link, linked := strings.CutPrefix(q.Resource, common+"/")
		if !linked || !oauthNonceValid(link) {
			return ErrInvalidOAuthResource
		}
	}
	if q.ChallengeMethod != "S256" || !oauthNonceValid(q.Challenge) || len(q.State) > 4096 || !oauthVisibleASCII(q.State) {
		return ErrInvalid
	}
	return nil
}

// ErrInvalidOAuthResource indicates a missing or noncanonical OAuth resource.
var ErrInvalidOAuthResource = fmt.Errorf("%w: invalid OAuth resource", ErrInvalid)

func oauthNonceValid(value string) bool {
	if len(value) != base64.RawURLEncoding.EncodedLen(sha256.Size) || strings.ContainsAny(value, "\r\n") {
		return false
	}
	_, err := base64.RawURLEncoding.Strict().DecodeString(value)
	return err == nil
}

// BeginConsent requires an active cabinet session and a canonical MCP resource.
func (o *IncomingOAuth) BeginConsent(ctx context.Context, session string, q IncomingOAuthRequest) (string, error) {
	if err := o.ValidateAuthorizationParameters(q); err != nil {
		return "", err
	}
	if _, _, err := o.boundClient(ctx, o.core.db, q, false); err != nil {
		return "", err
	}
	return o.startConsent(ctx, session, q, false, "")
}

func (o *IncomingOAuth) startConsent(ctx context.Context, session string, q IncomingOAuthRequest, automatic bool, modeRevision string) (string, error) {
	common := o.origin + "/mcp"
	link, linked := strings.CutPrefix(q.Resource, common+"/")
	token := random()
	err := o.writeOAuth(ctx, func(tx *sql.Tx, step *autoOAuthStep) error {
		owner, sessionExpires, err := lockOAuthSession(ctx, tx, session)
		if err != nil {
			return err
		}
		record := incomingConsentRecord{Request: q, SessionDigest: digest(session)}
		if linked {
			linkOwner, g, err := o.core.lookupGrant(ctx, tx, link)
			if err != nil {
				return err
			}
			if linkOwner != owner || g.Kind != "link" || !g.Protected || q.Resource != common+"/"+g.Secret {
				return ErrDenied
			}
			if automatic || q.DCR != nil {
				live, err := o.core.lockGrant(ctx, tx, owner, g.ID)
				if errors.Is(err, ErrNotFound) {
					return ErrDenied
				}
				if err != nil {
					return err
				}
				if !incomingOAuthLinkMatches(live, g.ID, link) {
					return ErrDenied
				}
			}
			record.LinkID = g.ID
		}
		if automatic {
			step.modeRevision = modeRevision
			if err := o.bindAutoOAuth(ctx, tx, step, owner, q.ClientID, q.RedirectURI, "", sessionExpires, false); err != nil {
				return err
			}
			record.AutoGeneration, record.AutoClientName = step.observation.Generation, step.observation.Profile.ClientName
			now := time.Now()
			expires := now.Add(oauthConsentTTL).Unix()
			if err := o.pruneExpired(ctx, tx, owner); err != nil {
				return err
			}
			if err := o.saveFlowRecordUntil(ctx, tx, owner, oauthAutoConsentKind, token, expires, record); err != nil {
				return err
			}
			return retainAutoCIMDArtifact(ctx, tx, step.observation, oauthAutoConsentKind, digest(token), now, time.Unix(expires, 0))
		}
		if err := o.pruneExpired(ctx, tx, owner); err != nil {
			return err
		}
		if q.DCR != nil {
			if err := lockIncomingDCR(ctx, tx); err != nil {
				return err
			}
			if sessionExpires <= time.Now().Unix() {
				return ErrDenied
			}
		}
		if _, _, err := o.boundClient(ctx, tx, q, true); err != nil {
			return err
		}
		kind := oauthFlowKind(q.DCR, q.CIMDGeneration, "", oauthConsentKind, oauthCIMDConsentKind, oauthAutoConsentKind, oauthDCRConsentKind)
		return o.saveFlowRecord(ctx, tx, owner, kind, token, oauthConsentTTL, record)
	})
	if err != nil {
		return "", err
	}
	return token, nil
}

// Consent loads a pending request for its original live cabinet session.
func (o *IncomingOAuth) Consent(ctx context.Context, session, token string) (IncomingOAuthConsent, error) {
	record, client, err := o.pendingConsent(ctx, o.core.db, session, token)
	if err != nil {
		return IncomingOAuthConsent{}, err
	}
	consent := IncomingOAuthConsent{
		ClientID: client.ID, ClientName: client.Name, RedirectURI: record.Request.RedirectURI,
		Resource: record.Request.Resource, LinkID: record.LinkID, CIMD: record.Request.CIMDGeneration != "" || record.AutoGeneration != "",
		Automatic: record.AutoGeneration != "", DCR: record.Request.DCR != nil,
	}
	if consent.DCR {
		q := record.Request
		dcr, err := o.dcrOAuthClient(ctx, o.core.db, q.DCR, q.ClientID, q.RedirectURI)
		if err != nil {
			return IncomingOAuthConsent{}, err
		}
		consent.DCRRefresh = dcr.Refresh
	}
	return consent, nil
}

func (o *IncomingOAuth) pendingConsent(ctx context.Context, db executor, session, token string) (incomingConsentRecord, IncomingOAuthClient, error) {
	var owner, raw, kind string
	id := digest(token)
	sessionID := digest(session)
	err := db.QueryRowContext(ctx, `
		SELECT r.owner, r.value, r.kind FROM bridge_records r
		JOIN bridge_tickets t ON t.digest=r.id AND t.kind=r.kind AND t.owner=r.owner
		JOIN bridge_tickets s ON s.owner=r.owner AND s.kind='session'
		JOIN bridge_accounts a ON a.id=r.owner AND a.blocked=FALSE
		WHERE s.digest=$1 AND r.kind IN ($2,$5,$6,$7) AND r.id=$3 AND t.expires>$4 AND s.expires>$4`,
		sessionID, oauthConsentKind, id, time.Now().Unix(), oauthCIMDConsentKind, oauthAutoConsentKind, oauthDCRConsentKind).Scan(&owner, &raw, &kind)
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrDenied
	}
	if err != nil {
		return incomingConsentRecord{}, IncomingOAuthClient{}, err
	}
	var record incomingConsentRecord
	if err := o.core.decode(owner, kind, id, raw, &record); err != nil {
		return incomingConsentRecord{}, IncomingOAuthClient{}, err
	}
	common := o.origin + "/mcp"
	if record.SessionDigest != sessionID ||
		(record.LinkID == "" && record.Request.Resource != common) ||
		(record.LinkID != "" && !strings.HasPrefix(record.Request.Resource, common+"/")) {
		return incomingConsentRecord{}, IncomingOAuthClient{}, ErrDenied
	}
	if kind != oauthFlowKind(record.Request.DCR, record.Request.CIMDGeneration, record.AutoGeneration, oauthConsentKind, oauthCIMDConsentKind, oauthAutoConsentKind, oauthDCRConsentKind) {
		return incomingConsentRecord{}, IncomingOAuthClient{}, ErrDenied
	}
	if kind == oauthAutoConsentKind {
		if o.autoLoader == nil || o.HasStaticClient(record.Request.ClientID) {
			return incomingConsentRecord{}, IncomingOAuthClient{}, ErrDenied
		}
		active, err := autoCIMDGenerationActive(ctx, db, o.origin, record.Request.ClientID, record.AutoGeneration)
		if err != nil {
			return incomingConsentRecord{}, IncomingOAuthClient{}, err
		}
		if !active {
			return incomingConsentRecord{}, IncomingOAuthClient{}, ErrIncomingOAuthClient
		}
		return record, IncomingOAuthClient{ID: record.Request.ClientID, Name: record.AutoClientName}, nil
	}
	client, _, err := o.boundClient(ctx, db, record.Request, false)
	return record, client, err
}

// DecideConsent atomically consumes a pending request. For approval, pass a policy
// for /mcp and nil for a protected link. A denial needs no policy.
func (o *IncomingOAuth) DecideConsent(ctx context.Context, session, token string, approve bool, policy *Policy) (IncomingOAuthDecision, error) {
	return o.decideConsent(ctx, session, token, approve, policy, "")
}

// ApproveConsentFromGrant approves a common-resource request with a snapshot of
// a currently eligible grant owned by the consent session's account.
func (o *IncomingOAuth) ApproveConsentFromGrant(ctx context.Context, session, token, sourceID string) (IncomingOAuthDecision, error) {
	if sourceID == "" {
		return IncomingOAuthDecision{}, ErrInvalid
	}
	return o.decideConsent(ctx, session, token, true, nil, sourceID)
}

func (o *IncomingOAuth) decideConsent(ctx context.Context, session, token string, approve bool, policy *Policy, sourceID string) (IncomingOAuthDecision, error) {
	callerPolicy := policy
	var result IncomingOAuthDecision
	err := o.writeOAuth(ctx, func(tx *sql.Tx, step *autoOAuthStep) error {
		policy := callerPolicy
		owner, sessionExpires, err := lockOAuthSession(ctx, tx, session)
		if err != nil {
			return err
		}
		record, _, err := o.pendingConsent(ctx, tx, session, token)
		if err != nil {
			return err
		}
		q := record.Request
		if approve {
			if (record.LinkID == "") != (policy != nil || sourceID != "") {
				return ErrInvalid
			}
			if sourceID != "" {
				snapshot, err := o.core.copyOwnedPolicy(ctx, tx, owner, sourceID, false)
				if err != nil {
					return err
				}
				policy = &snapshot
			}
		}
		if record.LinkID != "" && (approve || record.AutoGeneration != "") {
			var link Grant
			var err error
			if record.AutoGeneration != "" || q.DCR != nil {
				link, err = o.core.lockGrant(ctx, tx, owner, record.LinkID)
			} else {
				link, err = read[Grant](ctx, o.core, tx, owner, "grant", record.LinkID)
			}
			if errors.Is(err, ErrNotFound) {
				return ErrDenied
			}
			if err != nil {
				return err
			}
			if link.Kind != "link" || !link.Protected || link.Disabled || q.Resource != o.origin+"/mcp/"+link.Secret {
				return ErrDenied
			}
		}
		id := digest(token)
		kind := oauthFlowKind(q.DCR, q.CIMDGeneration, record.AutoGeneration, oauthConsentKind, oauthCIMDConsentKind, oauthAutoConsentKind, oauthDCRConsentKind)
		if kind == oauthAutoConsentKind {
			consentExpires, err := lockOAuthFlowExpiry(ctx, tx, owner, kind, id)
			if err != nil {
				return err
			}
			if err := o.bindAutoOAuth(ctx, tx, step, owner, q.ClientID, q.RedirectURI, record.AutoGeneration, min(sessionExpires, consentExpires), false); err != nil {
				return err
			}
			if err := checkAutoCIMDObservation(ctx, tx, step.observation, time.Now()); err != nil {
				return err
			}
		}
		var consentExpires int64
		err = tx.QueryRowContext(ctx, `
			DELETE FROM bridge_tickets WHERE digest=$1 AND kind=$2 AND owner=$3 AND expires>$4
			RETURNING expires`, id, kind, owner, time.Now().Unix()).Scan(&consentExpires)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrDenied
		}
		if err != nil {
			return err
		}
		if err := remove(ctx, tx, owner, kind, id); err != nil {
			return err
		}
		if q.DCR != nil {
			if err := lockIncomingDCR(ctx, tx); err != nil {
				return err
			}
			if min(sessionExpires, consentExpires) <= time.Now().Unix() {
				return ErrDenied
			}
		}
		if kind != oauthAutoConsentKind {
			if _, _, err := o.boundClient(ctx, tx, q, true); err != nil {
				return err
			}
		}
		result = IncomingOAuthDecision{RedirectURI: q.RedirectURI, State: q.State}
		if !approve {
			return nil
		}
		result.Code = random()
		codeKind := oauthFlowKind(q.DCR, q.CIMDGeneration, record.AutoGeneration, oauthCodeKind, oauthCIMDCodeKind, oauthAutoCodeKind, oauthDCRCodeKind)
		code := incomingCodeRecord{
			ClientID: q.ClientID, RedirectURI: q.RedirectURI, Resource: q.Resource, Challenge: q.Challenge,
			LinkID: record.LinkID, Policy: policy, CIMDGeneration: q.CIMDGeneration, AutoGeneration: record.AutoGeneration,
			DCR: q.DCR,
		}
		now := time.Now()
		expires := now.Add(oauthCodeTTL).Unix()
		if err := o.saveFlowRecordUntil(ctx, tx, owner, codeKind, result.Code, expires, code); err != nil {
			return err
		}
		if codeKind == oauthAutoCodeKind {
			return retainAutoCIMDArtifact(ctx, tx, step.observation, codeKind, digest(result.Code), now, time.Unix(expires, 0))
		}
		return nil
	})
	if err != nil {
		return IncomingOAuthDecision{}, err
	}
	return result, nil
}

// Lock the account before any session or expired flow ticket, like token and
// refresh operations. Lock the session separately to serialize with Logout.
func lockOAuthSession(ctx context.Context, tx *sql.Tx, session string) (string, int64, error) {
	var owner string
	id := digest(session)
	err := tx.QueryRowContext(ctx, `UPDATE bridge_accounts SET blocked=blocked WHERE blocked=FALSE AND id=(
		SELECT owner FROM bridge_tickets WHERE digest=$1 AND kind='session' AND expires>$2
	) RETURNING id`, id, time.Now().Unix()).Scan(&owner)
	if errors.Is(err, sql.ErrNoRows) {
		return "", 0, ErrDenied
	}
	if err != nil {
		return "", 0, err
	}
	var expires int64
	err = tx.QueryRowContext(ctx, `
		UPDATE bridge_tickets SET expires=expires
		WHERE digest=$1 AND kind='session' AND expires>$2 AND owner=$3
		RETURNING expires`, id, time.Now().Unix(), owner).Scan(&expires)
	if errors.Is(err, sql.ErrNoRows) {
		return "", 0, ErrDenied
	}
	return owner, expires, err
}

func (o *IncomingOAuth) saveFlowRecord(ctx context.Context, tx *sql.Tx, owner, kind, token string, ttl time.Duration, value any) error {
	return o.saveFlowRecordUntil(ctx, tx, owner, kind, token, time.Now().Add(ttl).Unix(), value)
}

func (o *IncomingOAuth) saveFlowRecordUntil(ctx context.Context, tx *sql.Tx, owner, kind, token string, expires int64, value any) error {
	id := digest(token)
	_, err := tx.ExecContext(ctx, "INSERT INTO bridge_tickets (digest,kind,owner,expires) VALUES ($1,$2,$3,$4)",
		id, kind, owner, expires)
	if err != nil {
		return err
	}
	return o.core.store(ctx, tx, owner, kind, id, "", value)
}

// Successful consent starts and refreshes collect a bounded batch for the
// same owner. The ticket acts as the expiration index.
func (o *IncomingOAuth) pruneExpired(ctx context.Context, tx *sql.Tx, owner string) error {
	now := time.Now().Unix()
	rows, err := tx.QueryContext(ctx, `
		DELETE FROM bridge_tickets WHERE owner=$1 AND expires<=$2 AND digest IN (
			SELECT digest FROM bridge_tickets WHERE owner=$1 AND kind IN ($3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19) AND expires<=$2
			ORDER BY expires,digest LIMIT 32
		) RETURNING digest,kind`, owner, now, oauthConsentKind, oauthCodeKind, oauthAccessKind, oauthRefreshKind,
		oauthCIMDConsentKind, oauthCIMDCodeKind, oauthCIMDAccessKind, oauthCIMDRefreshKind,
		oauthAutoConsentKind, oauthAutoCodeKind, oauthAutoAccessKind, oauthAutoRefreshKind, oauthAutoContinueKind,
		oauthDCRConsentKind, oauthDCRCodeKind, oauthDCRAccessKind, oauthDCRRefreshKind)
	if err != nil {
		return err
	}
	defer rows.Close()
	type expired struct{ id, kind string }
	var batch []expired
	for rows.Next() {
		var record expired
		if err := rows.Scan(&record.id, &record.kind); err != nil {
			return err
		}
		batch = append(batch, record)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for _, record := range batch {
		if err := remove(ctx, tx, owner, record.kind, record.id); err != nil {
			return err
		}
	}
	return nil
}
