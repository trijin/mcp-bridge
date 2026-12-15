package core

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"errors"
	"strings"
	"time"
)

const (
	oauthAccessKind = "oauth-access"
	oauthAccessTTL  = 15 * time.Minute
)

type IncomingOAuthExchange struct {
	ClientID, Code, RedirectURI, Resource, Verifier string
}

type IncomingOAuthToken struct {
	AccessToken string
	ExpiresAt   time.Time
}

type incomingAccessRecord struct {
	Token, GrantID, Resource string
	CIMD                     *incomingAccessCIMD `json:",omitempty"`
	DCR                      *IncomingDCRBinding `json:",omitempty"`
}

type incomingAccessCIMD struct {
	ClientID, RedirectURI, Generation string
	Automatic                         bool `json:",omitempty"`
}

func incomingVerifierValid(verifier string) bool {
	return len(verifier) >= 43 && len(verifier) <= 128 && !strings.ContainsFunc(verifier, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("-._~", r))
	})
}

// RedeemCode exchanges an authorization code once. A fully verified replay
// revokes the grant and bearer issued by the original exchange.
func (o *IncomingOAuth) RedeemCode(ctx context.Context, q IncomingOAuthExchange) (IncomingOAuthToken, error) {
	tokens, err := o.redeemCode(ctx, q, false)
	return tokens.IncomingOAuthToken, err
}

func (o *IncomingOAuth) redeemCode(ctx context.Context, q IncomingOAuthExchange, withRefresh bool) (IncomingOAuthTokens, error) {
	if len(q.Code) != 43 || !incomingVerifierValid(q.Verifier) {
		return IncomingOAuthTokens{}, ErrDenied
	}
	sum := sha256.Sum256([]byte(q.Verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])
	codeID := digest(q.Code)
	var result IncomingOAuthTokens
	err := o.writeOAuth(ctx, func(tx *sql.Tx, step *autoOAuthStep) error {
		// Lock the owner before reading mutable data. This also serializes
		// redemption and replay on distinct Core instances, even while an
		// uncommitted redemption is extending the original ticket lifetime.
		var owner string
		err := tx.QueryRowContext(ctx, `
			UPDATE bridge_accounts SET blocked=FALSE WHERE blocked=FALSE AND id=(
				SELECT owner FROM bridge_tickets WHERE digest=$1 AND kind IN ($2,$3,$4,$5)
			) RETURNING id`, codeID, oauthCodeKind, oauthCIMDCodeKind, oauthAutoCodeKind, oauthDCRCodeKind).Scan(&owner)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrDenied
		}
		if err != nil {
			return err
		}
		// Lock the ticket before deciding on the deadline. Cleanup can hold
		// or delete this row independently of the owner lock.
		var codeExpires int64
		var kind string
		err = tx.QueryRowContext(ctx, `
			UPDATE bridge_tickets SET expires=expires
			WHERE owner=$1 AND kind IN ($2,$4,$5,$6) AND digest=$3 RETURNING expires,kind`,
			owner, oauthCodeKind, codeID, oauthCIMDCodeKind, oauthAutoCodeKind, oauthDCRCodeKind).Scan(&codeExpires, &kind)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrDenied
		}
		if err != nil {
			return err
		}
		record, err := read[incomingCodeRecord](ctx, o.core, tx, owner, kind, codeID)
		if errors.Is(err, ErrNotFound) {
			return ErrDenied
		}
		if err != nil {
			return err
		}
		if kind != oauthFlowKind(record.DCR, record.CIMDGeneration, record.AutoGeneration, oauthCodeKind, oauthCIMDCodeKind, oauthAutoCodeKind, oauthDCRCodeKind) ||
			record.ClientID != q.ClientID || record.RedirectURI != q.RedirectURI || record.Resource != q.Resource ||
			subtle.ConstantTimeCompare([]byte(record.Challenge), []byte(challenge)) != 1 {
			return ErrDenied
		}
		route, linked := strings.CutPrefix(record.Resource, o.origin+"/mcp/")
		if record.LinkID == "" && record.Resource != o.origin+"/mcp" || record.LinkID != "" && !linked {
			return ErrDenied
		}
		if codeExpires <= time.Now().Unix() {
			return ErrDenied
		}
		automatic := kind == oauthAutoCodeKind
		dcr := kind == oauthDCRCodeKind
		replay := record.AccessDigest != ""
		var client IncomingOAuthClient
		var pin IncomingCIMDPin
		if automatic && replay {
			if err := o.bindAutoOAuth(ctx, tx, step, owner, q.ClientID, q.RedirectURI, record.AutoGeneration, codeExpires, true); err != nil {
				return err
			}
			return revokeIncomingReplay(ctx, tx, owner, record)
		}
		if !automatic && !dcr {
			client, pin, err = o.boundClient(ctx, tx, IncomingOAuthRequest{
				ClientID: q.ClientID, RedirectURI: q.RedirectURI, CIMDGeneration: record.CIMDGeneration,
			}, true)
			if err != nil {
				return ErrDenied
			}
			if replay {
				return revokeIncomingReplay(ctx, tx, owner, record)
			}
		}
		grant := Grant{ID: random(), Name: client.Name, Kind: "oauth", LinkID: record.LinkID, DCR: record.DCR}
		if replay {
			live, err := o.core.lockGrant(ctx, tx, owner, record.GrantID)
			if errors.Is(err, ErrNotFound) || err == nil && (live.Kind != "oauth" || !live.DCR.matches(record.DCR)) {
				return ErrDenied
			}
			if err != nil {
				return err
			}
		} else if grant.LinkID != "" {
			// Lock the link and use the returned current version, including
			// edits committed while waiting on a concurrent link writer.
			link, err := o.core.lockGrant(ctx, tx, owner, grant.LinkID)
			if errors.Is(err, ErrNotFound) {
				return ErrDenied
			}
			if err != nil {
				return err
			}
			if !incomingOAuthLinkMatches(link, grant.LinkID, route) {
				return ErrDenied
			}
		} else {
			if record.Policy == nil {
				return ErrDenied
			}
			grant.Policy = *record.Policy
		}
		if automatic {
			if err := o.bindAutoOAuth(ctx, tx, step, owner, q.ClientID, q.RedirectURI, record.AutoGeneration, codeExpires, false); err != nil {
				return err
			}
			grant.Name = step.observation.Profile.ClientName
			grant.AutoCIMD = &incomingAutoGrant{Issuer: o.origin, ClientID: q.ClientID, Generation: record.AutoGeneration}
		}
		var dcrClient IncomingDCRClient
		if dcr {
			if err := lockIncomingDCR(ctx, tx); err != nil {
				return err
			}
			dcrClient, err = o.dcrOAuthClient(ctx, tx, record.DCR, record.ClientID, record.RedirectURI)
			if errors.Is(err, ErrIncomingOAuthClient) {
				return ErrDenied
			}
			if err != nil {
				return err
			}
			grant.Name = dcrClient.Name
		}
		now := time.Now()
		if codeExpires <= now.Unix() {
			return ErrDenied
		}
		if replay {
			if dcrClient.UsedAt.IsZero() {
				return ErrDenied
			}
			return revokeIncomingReplay(ctx, tx, owner, record)
		}
		accessExpires := now.Add(oauthAccessTTL).Unix()
		var binding *incomingAccessCIMD
		if kind == oauthCIMDCodeKind {
			accessExpires = min(accessExpires, pin.ExpiresAt.Unix())
			if accessExpires <= now.Unix() {
				return ErrDenied
			}
			binding = &incomingAccessCIMD{ClientID: q.ClientID, RedirectURI: q.RedirectURI, Generation: pin.Generation}
		}
		replayExpires := accessExpires
		refresh := withRefresh && (binding == nil || pin.Refresh)
		if automatic {
			binding = &incomingAccessCIMD{ClientID: q.ClientID, RedirectURI: q.RedirectURI, Generation: record.AutoGeneration, Automatic: true}
			refresh = withRefresh && step.observation.Profile.Refresh
		}
		if dcr {
			refresh = withRefresh && dcrClient.Refresh
		}
		if refresh {
			replayExpires = now.Add(oauthRefreshTTL).Unix()
			if kind == oauthCIMDCodeKind {
				replayExpires = min(replayExpires, pin.ExpiresAt.Unix())
			}
		}
		// Preserve the bindings for replay detection while issued tokens can
		// still be used.
		_, err = tx.ExecContext(ctx, "UPDATE bridge_tickets SET expires=$1 WHERE digest=$2", replayExpires, codeID)
		if err != nil {
			return err
		}
		if err := o.core.store(ctx, tx, owner, "grant", grant.ID, "", grant); err != nil {
			return err
		}
		if automatic {
			// A redeemed code is kept for replay detection. Its grant now
			// holds the profile, so the code must stop holding it separately.
			if err := retainAutoCIMDArtifact(ctx, tx, step.observation, "grant", grant.ID, now, time.Unix(replayExpires, 0)); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, "DELETE FROM bridge_auto_cimd_artifact_holds WHERE owner=$1 AND kind=$2 AND id=$3",
				owner, kind, codeID); err != nil {
				return err
			}
		}
		result.IncomingOAuthToken, err = o.issueIncomingAccess(ctx, tx, owner, grant.ID, record.Resource, accessExpires, binding, record.DCR)
		if err != nil {
			return err
		}
		if refresh {
			result.RefreshToken, err = o.startIncomingRefresh(ctx, tx, owner, record, grant.ID, replayExpires)
			if err != nil {
				return err
			}
		}
		record.Policy = nil
		record.AccessDigest, record.GrantID = digest(result.AccessToken), grant.ID
		if dcr && dcrClient.UsedAt.IsZero() {
			if _, err := tx.ExecContext(ctx, `
				UPDATE bridge_incoming_dcr_clients SET used_at=$1 WHERE issuer=$2 AND client_id=$3 AND used_at IS NULL`,
				now.Unix(), record.DCR.Issuer, record.DCR.ClientID); err != nil {
				return err
			}
		}
		return o.core.store(ctx, tx, owner, kind, codeID, "", record)
	})
	if err != nil {
		return IncomingOAuthTokens{}, err
	}
	if result.AccessToken == "" {
		return IncomingOAuthTokens{}, ErrDenied
	}
	return result, nil
}

func (o *IncomingOAuth) issueIncomingAccess(ctx context.Context, tx *sql.Tx, owner, grantID, resource string, expires int64, binding *incomingAccessCIMD, dcr *IncomingDCRBinding) (IncomingOAuthToken, error) {
	bearer := random()
	id := digest(bearer)
	kind := oauthAccessKind
	if binding != nil {
		kind = oauthCIMDAccessKind
		if binding.Automatic {
			kind = oauthAutoAccessKind
		}
	}
	if dcr != nil {
		kind = oauthDCRAccessKind
	}
	if _, err := tx.ExecContext(ctx, "INSERT INTO bridge_tickets (digest,kind,owner,expires) VALUES ($1,$2,$3,$4)",
		id, kind, owner, expires); err != nil {
		return IncomingOAuthToken{}, err
	}
	err := o.core.store(ctx, tx, owner, kind, id, "", incomingAccessRecord{
		Token: bearer, GrantID: grantID, Resource: resource, CIMD: binding, DCR: dcr,
	})
	if err != nil {
		return IncomingOAuthToken{}, err
	}
	return IncomingOAuthToken{AccessToken: bearer, ExpiresAt: time.Unix(expires, 0)}, nil
}

func revokeIncomingReplay(ctx context.Context, tx *sql.Tx, owner string, record incomingCodeRecord) error {
	// Removing the grant invalidates every access token without taking
	// additional ticket locks that could conflict with expiration cleanup.
	err := remove(ctx, tx, owner, "grant", record.GrantID)
	if errors.Is(err, ErrNotFound) {
		return nil
	}
	return err
}

func incomingOAuthLinkMatches(grant Grant, id, route string) bool {
	return grant.Kind == "link" && grant.ID == id && grant.Secret == route && grant.Protected && !grant.Disabled
}

// RevokeIncomingOAuthGrant permanently removes the owner's OAuth authorization.
func (s *Core) RevokeIncomingOAuthGrant(ctx context.Context, owner, id string) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		var lockedOwner string
		if err := tx.QueryRowContext(ctx, "UPDATE bridge_accounts SET blocked=blocked WHERE id=$1 RETURNING id", owner).Scan(&lockedOwner); err != nil {
			return missing(err)
		}
		grant, err := s.lockGrant(ctx, tx, owner, id)
		if err != nil {
			return err
		}
		if grant.Kind != "oauth" {
			return ErrNotFound
		}
		return remove(ctx, tx, owner, "grant", id)
	})
}

// ResolveWithIncomingOAuth keeps public links and manual tokens on their
// existing path. OAuth fallback requires a service bound to this Core.
func (s *Core) ResolveWithIncomingOAuth(ctx context.Context, oauth *IncomingOAuth, link, bearer string) (string, Grant, error) {
	owner, grant, err := s.Resolve(ctx, link, bearer)
	if errors.Is(err, ErrDenied) && oauth != nil && oauth.core == s {
		return oauth.ResolveAccess(ctx, link, bearer)
	}
	return owner, grant, err
}

// ResolveAccess validates an OAuth bearer for the configured MCP audience. It
// returns the OAuth grant identity with the effective policy for this call.
func (o *IncomingOAuth) ResolveAccess(ctx context.Context, link, bearer string) (string, Grant, error) {
	if len(bearer) != 43 {
		return "", Grant{}, ErrDenied
	}
	tokenID := digest(bearer)
	var owner, raw, kind string
	err := o.core.db.QueryRowContext(ctx, `
		SELECT r.owner,r.value,t.kind FROM bridge_tickets t JOIN bridge_records r
		ON r.owner=t.owner AND r.kind=t.kind AND r.id=t.digest
		WHERE t.digest=$1 AND t.kind IN ($2,$4,$5,$6) AND t.expires>$3`, tokenID, oauthAccessKind, time.Now().Unix(),
		oauthCIMDAccessKind, oauthAutoAccessKind, oauthDCRAccessKind).Scan(&owner, &raw, &kind)
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrDenied
	}
	if err != nil {
		return "", Grant{}, err
	}
	var token incomingAccessRecord
	if err := o.core.decode(owner, kind, tokenID, raw, &token); err != nil {
		return "", Grant{}, err
	}
	if (kind == oauthDCRAccessKind) != (token.DCR != nil) ||
		kind == oauthAccessKind && (len(o.clients) == 0 || token.CIMD != nil) ||
		kind == oauthCIMDAccessKind && (token.CIMD == nil || token.CIMD.Generation == "" || token.CIMD.Automatic) ||
		kind == oauthAutoAccessKind && (token.CIMD == nil || token.CIMD.Generation == "" || !token.CIMD.Automatic ||
			o.autoLoader == nil || o.HasStaticClient(token.CIMD.ClientID)) {
		return "", Grant{}, ErrDenied
	}
	resource := o.origin + "/mcp"
	if link != "" {
		resource += "/" + link
	}
	if token.Resource != resource || subtle.ConstantTimeCompare([]byte(token.Token), []byte(bearer)) != 1 {
		return "", Grant{}, ErrDenied
	}
	// Recheck the ticket together with the active owner and both grants so
	// the authorization decision is based on a single database snapshot.
	var autoID, autoClientID, autoGeneration string
	var dcrID string
	if token.DCR != nil {
		if token.CIMD != nil || token.DCR.Issuer != o.origin || !IsIncomingDCRClientID(token.DCR.ClientID) || o.dcrStaticIDConflict() {
			return "", Grant{}, ErrDenied
		}
		dcrID = token.DCR.ClientID
	}
	if kind == oauthAutoAccessKind {
		autoClientID, autoGeneration = token.CIMD.ClientID, token.CIMD.Generation
		autoID = (autoCIMDIdentity{issuer: o.origin, clientID: autoClientID}).key()
	}
	var linkedID, linkedRaw, catalogRaw, confirmedAutoGeneration, confirmedDCRClient sql.NullString
	err = o.core.db.QueryRowContext(ctx, `
		SELECT g.value,l.id,l.value,c.value,p.generation,d.client_id FROM bridge_tickets t
		JOIN bridge_accounts a ON a.id=t.owner AND a.blocked=FALSE
		JOIN bridge_records g ON g.owner=t.owner AND g.kind='grant' AND g.id=$1
		LEFT JOIN bridge_records l ON l.owner=t.owner AND l.kind='grant' AND l.lookup=$2
		LEFT JOIN bridge_config c ON c.id=$7 AND t.kind=$8
		LEFT JOIN bridge_auto_cimd p ON t.kind=$9 AND p.id=$10 AND p.issuer=$11 AND p.client_id=$12 AND p.generation=$13
		LEFT JOIN bridge_incoming_dcr_clients d ON t.kind=$14 AND d.client_id=$15 AND d.issuer=$11 AND d.used_at IS NOT NULL
		WHERE t.digest=$3 AND t.kind=$4 AND t.owner=$5 AND t.expires>$6`,
		token.GrantID, digest(link), tokenID, kind, owner, time.Now().Unix(), incomingCIMDCatalog, oauthCIMDAccessKind,
		oauthAutoAccessKind, autoID, o.origin, autoClientID, autoGeneration, oauthDCRAccessKind, dcrID).
		Scan(&raw, &linkedID, &linkedRaw, &catalogRaw, &confirmedAutoGeneration, &confirmedDCRClient)
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrDenied
	}
	if err != nil {
		return "", Grant{}, err
	}
	if kind == oauthCIMDAccessKind && !o.validCIMDBearer(catalogRaw.String, *token.CIMD) ||
		kind == oauthAutoAccessKind && !confirmedAutoGeneration.Valid ||
		kind == oauthDCRAccessKind && !confirmedDCRClient.Valid {
		return "", Grant{}, ErrDenied
	}
	var grant Grant
	if err := o.core.decode(owner, "grant", token.GrantID, raw, &grant); err != nil {
		return "", Grant{}, err
	}
	if grant.Kind != "oauth" || grant.Disabled || grant.ID != token.GrantID || (grant.LinkID == "") != (link == "") {
		return "", Grant{}, ErrDenied
	}
	if kind == oauthAutoAccessKind && !grant.AutoCIMD.matches(o.origin, autoClientID, autoGeneration) ||
		kind != oauthAutoAccessKind && grant.AutoCIMD != nil ||
		!grant.DCR.matches(token.DCR) {
		return "", Grant{}, ErrDenied
	}
	if link != "" {
		if !linkedID.Valid || linkedID.String != grant.LinkID {
			return "", Grant{}, ErrDenied
		}
		var live Grant
		if err := o.core.decode(owner, "grant", linkedID.String, linkedRaw.String, &live); err != nil {
			return "", Grant{}, err
		}
		if !incomingOAuthLinkMatches(live, grant.LinkID, link) {
			return "", Grant{}, ErrDenied
		}
		grant.Policy = live.Policy
	}
	return owner, grant, nil
}
