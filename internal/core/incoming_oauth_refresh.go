package core

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

const (
	oauthRefreshKind = "oauth-refresh"
	oauthRefreshTTL  = 30 * 24 * time.Hour
)

type IncomingOAuthTokens struct {
	IncomingOAuthToken
	RefreshToken string
}

type IncomingOAuthRefresh struct {
	ClientID, Resource, RefreshToken string
}

type incomingRefreshFamily struct {
	ClientID, RedirectURI, Resource, LinkID string
	Generation                              uint64
	ExpiresAt                               int64
	CIMDGeneration                          string              `json:",omitempty"`
	CIMDIssuer                              string              `json:",omitempty"`
	AutoGeneration                          string              `json:",omitempty"`
	DCR                                     *IncomingDCRBinding `json:",omitempty"`
}

type incomingRefreshClaims struct {
	Owner, GrantID string
	Generation     uint64
}

// RedeemCodeWithRefresh atomically exchanges a code for an access token and a
// rotating refresh token for the same authorization.
func (o *IncomingOAuth) RedeemCodeWithRefresh(ctx context.Context, q IncomingOAuthExchange) (IncomingOAuthTokens, error) {
	return o.redeemCode(ctx, q, true)
}

func incomingRefreshID(kind, grantID string) string {
	return digest(kind + ":" + grantID)
}

func (o *IncomingOAuth) sealIncomingRefresh(kind string, claims incomingRefreshClaims) (string, error) {
	plain, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	sealed := o.core.aead.Seal(nil, nil, plain, o.incomingRefreshContext(kind))
	return base64.RawURLEncoding.EncodeToString(sealed), nil
}

func (o *IncomingOAuth) openIncomingRefresh(token string) (incomingRefreshClaims, string, error) {
	var claims incomingRefreshClaims
	if len(token) > 512 || strings.ContainsAny(token, "\r\n") {
		return claims, "", ErrDenied
	}
	sealed, err := base64.RawURLEncoding.Strict().DecodeString(token)
	if err != nil {
		return claims, "", ErrDenied
	}
	for _, kind := range []string{oauthRefreshKind, oauthCIMDRefreshKind, oauthDCRRefreshKind, oauthAutoRefreshKind} {
		if kind == oauthAutoRefreshKind && o.autoLoader == nil {
			break
		}
		plain, err := o.core.aead.Open(nil, nil, sealed, o.incomingRefreshContext(kind))
		if err != nil {
			continue
		}
		if json.Unmarshal(plain, &claims) != nil || claims.Owner == "" ||
			!oauthNonceValid(claims.GrantID) || claims.Generation == 0 {
			break
		}
		return claims, kind, nil
	}
	return incomingRefreshClaims{}, "", ErrDenied
}

func (o *IncomingOAuth) incomingRefreshContext(kind string) []byte {
	// Record AAD contains two NUL separators. This one has exactly one.
	return []byte(kind + "\x00" + o.origin)
}

func (o *IncomingOAuth) startIncomingRefresh(ctx context.Context, tx *sql.Tx, owner string, record incomingCodeRecord, grantID string, expires int64) (string, error) {
	kind := oauthFlowKind(record.DCR, record.CIMDGeneration, record.AutoGeneration, oauthRefreshKind, oauthCIMDRefreshKind, oauthAutoRefreshKind, oauthDCRRefreshKind)
	id := incomingRefreshID(kind, grantID)
	if _, err := tx.ExecContext(ctx, "INSERT INTO bridge_tickets (digest,kind,owner,expires) VALUES ($1,$2,$3,$4)",
		id, kind, owner, expires); err != nil {
		return "", err
	}
	family := incomingRefreshFamily{
		ClientID: record.ClientID, RedirectURI: record.RedirectURI, Resource: record.Resource,
		LinkID: record.LinkID, Generation: 1, ExpiresAt: expires, DCR: record.DCR,
	}
	if kind == oauthCIMDRefreshKind || kind == oauthAutoRefreshKind {
		family.CIMDGeneration, family.AutoGeneration, family.CIMDIssuer = record.CIMDGeneration, record.AutoGeneration, o.origin
	}
	if err := o.core.store(ctx, tx, owner, kind, id, "", family); err != nil {
		return "", err
	}
	return o.sealIncomingRefresh(kind, incomingRefreshClaims{Owner: owner, GrantID: grantID, Generation: 1})
}

// Refresh rotates a refresh token within its original grant. A verified
// superseded token revokes the grant before the request returns ErrDenied.
func (o *IncomingOAuth) Refresh(ctx context.Context, q IncomingOAuthRefresh) (IncomingOAuthTokens, error) {
	claims, kind, err := o.openIncomingRefresh(q.RefreshToken)
	if err != nil {
		return IncomingOAuthTokens{}, err
	}
	if _, ok := o.clients[q.ClientID]; kind == oauthRefreshKind && !ok {
		return IncomingOAuthTokens{}, ErrDenied
	}
	id := incomingRefreshID(kind, claims.GrantID)
	var result IncomingOAuthTokens
	err = o.writeOAuth(ctx, func(tx *sql.Tx, step *autoOAuthStep) error {
		// SQLite acquires its write lock here. PostgreSQL serializes operations
		// on this owner, including code redemption and account state changes.
		var blocked bool
		err := tx.QueryRowContext(ctx, "UPDATE bridge_accounts SET blocked=blocked WHERE id=$1 RETURNING blocked", claims.Owner).Scan(&blocked)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrDenied
		}
		if err != nil {
			return err
		}
		family, err := read[incomingRefreshFamily](ctx, o.core, tx, claims.Owner, kind, id)
		if errors.Is(err, ErrNotFound) {
			return ErrDenied
		}
		if err != nil {
			return err
		}
		automatic := kind == oauthAutoRefreshKind
		dcr := kind == oauthDCRRefreshKind
		if family.ClientID != q.ClientID || family.Resource != q.Resource || claims.Generation > family.Generation ||
			kind != oauthFlowKind(family.DCR, family.CIMDGeneration, family.AutoGeneration, oauthRefreshKind, oauthCIMDRefreshKind, oauthAutoRefreshKind, oauthDCRRefreshKind) ||
			(kind == oauthCIMDRefreshKind || automatic) && family.CIMDIssuer != o.origin ||
			(kind == oauthRefreshKind || dcr) && family.CIMDIssuer != "" {
			return ErrDenied
		}
		request := IncomingOAuthRequest{ClientID: q.ClientID, RedirectURI: family.RedirectURI, CIMDGeneration: family.CIMDGeneration}
		if !automatic && !dcr {
			if _, pin, err := o.boundClient(ctx, tx, request, false); err != nil || kind == oauthCIMDRefreshKind && !pin.Refresh {
				return ErrDenied
			}
		}
		route, linked := strings.CutPrefix(q.Resource, o.origin+"/mcp/")
		if family.LinkID == "" && q.Resource != o.origin+"/mcp" ||
			family.LinkID != "" && (!linked || !oauthNonceValid(route)) {
			return ErrDenied
		}
		grant, err := o.core.lockGrant(ctx, tx, claims.Owner, claims.GrantID)
		if errors.Is(err, ErrNotFound) {
			return ErrDenied
		}
		if err != nil {
			return err
		}
		if grant.Kind != "oauth" || grant.ID != claims.GrantID || grant.LinkID != family.LinkID ||
			family.ExpiresAt <= time.Now().Unix() ||
			automatic && !grant.AutoCIMD.matches(o.origin, family.ClientID, family.AutoGeneration) ||
			!automatic && grant.AutoCIMD != nil || !grant.DCR.matches(family.DCR) {
			return ErrDenied
		}
		replay := claims.Generation < family.Generation
		if replay && !automatic && !dcr {
			if kind == oauthCIMDRefreshKind {
				if _, pin, err := o.boundClient(ctx, tx, request, true); err != nil || !pin.Refresh || family.ExpiresAt <= time.Now().Unix() {
					return ErrDenied
				}
			}
			return remove(ctx, tx, claims.Owner, "grant", claims.GrantID)
		}
		if !replay && (blocked || grant.Disabled || family.Generation == ^uint64(0)) {
			return ErrDenied
		}
		if linked && !replay {
			link, err := o.core.lockGrant(ctx, tx, claims.Owner, grant.LinkID)
			if errors.Is(err, ErrNotFound) {
				return ErrDenied
			}
			if err != nil {
				return err
			}
			if !incomingOAuthLinkMatches(link, grant.LinkID, route) {
				return ErrDenied
			}
		}
		if !automatic {
			if err := o.pruneExpired(ctx, tx, claims.Owner); err != nil {
				return err
			}
		}
		// Keep cleanup from deleting the family between validation and update.
		ticketExpires, err := lockOAuthFlowExpiry(ctx, tx, claims.Owner, kind, id)
		if err != nil {
			return err
		}
		if automatic {
			if err := o.bindAutoOAuth(ctx, tx, step, claims.Owner, family.ClientID, family.RedirectURI, family.AutoGeneration, min(ticketExpires, family.ExpiresAt), replay); err != nil {
				return err
			}
		}
		if dcr {
			if err := lockIncomingDCR(ctx, tx); err != nil {
				return err
			}
			client, err := o.dcrOAuthClient(ctx, tx, family.DCR, family.ClientID, family.RedirectURI)
			if errors.Is(err, ErrIncomingOAuthClient) || err == nil && (client.UsedAt.IsZero() || !client.Refresh) {
				return ErrDenied
			}
			if err != nil {
				return err
			}
		}
		now := time.Now()
		if min(ticketExpires, family.ExpiresAt) <= now.Unix() {
			return ErrDenied
		}
		if dcr && replay {
			return remove(ctx, tx, claims.Owner, "grant", claims.GrantID)
		}
		expires := min(family.ExpiresAt, now.Add(oauthAccessTTL).Unix())
		var binding *incomingAccessCIMD
		if automatic {
			if replay {
				return remove(ctx, tx, claims.Owner, "grant", claims.GrantID)
			}
			if !step.observation.Profile.Refresh {
				return ErrDenied
			}
			if err := retainAutoCIMDArtifact(ctx, tx, step.observation, "grant", claims.GrantID, now, time.Unix(family.ExpiresAt, 0)); err != nil {
				return err
			}
			if err := o.pruneExpired(ctx, tx, claims.Owner); err != nil {
				return err
			}
			binding = &incomingAccessCIMD{ClientID: family.ClientID, RedirectURI: family.RedirectURI, Generation: family.AutoGeneration, Automatic: true}
		}
		if kind == oauthCIMDRefreshKind {
			_, pin, err := o.boundClient(ctx, tx, request, true)
			expires = min(expires, pin.ExpiresAt.Unix())
			if err != nil || !pin.Refresh || expires <= time.Now().Unix() {
				return ErrDenied
			}
			binding = &incomingAccessCIMD{ClientID: family.ClientID, RedirectURI: family.RedirectURI, Generation: family.CIMDGeneration}
		}
		if automatic && min(expires, ticketExpires) <= time.Now().Unix() {
			return ErrDenied
		}
		family.Generation++
		claims.Generation = family.Generation
		if err := o.core.store(ctx, tx, claims.Owner, kind, id, "", family); err != nil {
			return err
		}
		result.RefreshToken, err = o.sealIncomingRefresh(kind, claims)
		if err != nil {
			return err
		}
		result.IncomingOAuthToken, err = o.issueIncomingAccess(ctx, tx, claims.Owner, claims.GrantID, family.Resource, expires, binding, family.DCR)
		return err
	})
	if err != nil {
		return IncomingOAuthTokens{}, err
	}
	if result.AccessToken == "" {
		return IncomingOAuthTokens{}, ErrDenied
	}
	return result, nil
}
