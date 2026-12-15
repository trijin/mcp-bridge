package core

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

const (
	oauthAutoContinueKind = "oauth-auto-cimd-continue"
	oauthAutoContinueTTL  = 2 * time.Minute
)

type incomingAutoContinuation struct {
	Request                   IncomingOAuthRequest
	Issuer, Session, Revision string
}

// AutoConsentRevision is a local classification for browser authorization.
// An empty client ID checks availability alone. An active manual pin reserves
// its exact ID even if the request uses a callback it does not authorize.
func (o *IncomingOAuth) AutoConsentRevision(ctx context.Context, clientID string) (string, error) {
	if o.autoLoader == nil || o.HasStaticClient(clientID) || IsIncomingDCRClientID(clientID) {
		return "", ErrIncomingOAuthClient
	}
	var control, pins string
	err := o.core.db.QueryRowContext(ctx, `SELECT value,
		COALESCE((SELECT value FROM bridge_config WHERE id=$2),'{}')
		FROM bridge_config WHERE id=$1`, autoCIMDConfig, incomingCIMDCatalog).Scan(&control, &pins)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrIncomingOAuthClient
	}
	if err != nil {
		return "", err
	}
	var state autoCIMDControl
	var manual incomingCIMDCatalogState
	if err := json.Unmarshal([]byte(control), &state); err != nil {
		return "", err
	}
	if err := json.Unmarshal([]byte(pins), &manual); err != nil {
		return "", err
	}
	id := autoCIMDIdentity{issuer: o.origin, clientID: clientID}
	if !state.Enabled || state.Revision == "" || id.isActivelyPinned(manual, time.Now()) {
		return "", ErrIncomingOAuthClient
	}
	return state.Revision, nil
}

// PrepareAutoConsent verifies a browser's account and resource and stores a
// short continuation. It neither admits a fetch nor changes a CIMD profile.
func (o *IncomingOAuth) PrepareAutoConsent(ctx context.Context, session string, q IncomingOAuthRequest, revision string) (string, error) {
	if err := o.ValidateAuthorizationParameters(q); err != nil {
		return "", err
	}
	if revision == "" || q.DCR != nil || q.CIMDGeneration != "" || !ValidIncomingCIMDClientURL(q.ClientID) || !ValidIncomingCIMDCallback(q.RedirectURI) {
		return "", ErrIncomingOAuthClient
	}
	token := random()
	err := o.core.write(ctx, func(tx *sql.Tx) error {
		owner, sessionExpires, err := lockOAuthSession(ctx, tx, session)
		if err != nil {
			return err
		}
		if link, linked := strings.CutPrefix(q.Resource, o.origin+"/mcp/"); linked {
			linkOwner, grant, err := o.core.lookupGrant(ctx, tx, link)
			if err != nil {
				return err
			}
			if linkOwner != owner || !incomingOAuthLinkMatches(grant, grant.ID, link) {
				return ErrDenied
			}
		}
		if err := o.checkContinuationMode(ctx, tx, q.ClientID, revision); err != nil {
			return err
		}
		if err := o.pruneExpired(ctx, tx, owner); err != nil {
			return err
		}
		now := time.Now()
		if sessionExpires <= now.Unix() {
			return ErrDenied
		}
		return o.saveFlowRecordUntil(ctx, tx, owner, oauthAutoContinueKind, token, min(sessionExpires, now.Add(oauthAutoContinueTTL).Unix()),
			incomingAutoContinuation{Request: q, Issuer: o.origin, Session: digest(session), Revision: revision})
	})
	if err != nil {
		return "", err
	}
	return token, nil
}

func (o *IncomingOAuth) checkContinuationMode(ctx context.Context, tx *sql.Tx, clientID, revision string) error {
	control, manual, err := lockAutoCIMD(ctx, tx)
	if err != nil {
		return err
	}
	id := autoCIMDIdentity{issuer: o.origin, clientID: clientID}
	if o.autoLoader == nil || !control.Enabled || control.Revision != revision || o.HasStaticClient(clientID) || id.isActivelyPinned(manual, time.Now()) {
		return ErrIncomingOAuthClient
	}
	return nil
}

// ContinueAutoConsent consumes a continuation in its original
// cabinet session. The caller must enforce same-origin POST and CSRF.
func (o *IncomingOAuth) ContinueAutoConsent(ctx context.Context, session, token string) (string, error) {
	if !oauthNonceValid(token) {
		return "", ErrInvalid
	}
	var saved incomingAutoContinuation
	err := o.core.write(ctx, func(tx *sql.Tx) error {
		owner, _, err := lockOAuthSession(ctx, tx, session)
		if err != nil {
			return err
		}
		id := digest(token)
		saved, err = read[incomingAutoContinuation](ctx, o.core, tx, owner, oauthAutoContinueKind, id)
		if errors.Is(err, ErrNotFound) {
			return ErrDenied
		}
		if err != nil {
			return err
		}
		if saved.Issuer != o.origin || saved.Session != digest(session) || saved.Revision == "" {
			return ErrDenied
		}
		if usedBy, err := consume(ctx, tx, token, oauthAutoContinueKind); err != nil || usedBy != owner {
			if err != nil {
				return err
			}
			return ErrDenied
		}
		return remove(ctx, tx, owner, oauthAutoContinueKind, id)
	})
	if err != nil {
		return "", err
	}
	return o.startConsent(ctx, session, saved.Request, true, saved.Revision)
}
