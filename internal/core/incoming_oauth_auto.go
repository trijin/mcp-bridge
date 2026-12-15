package core

import (
	"context"
	"database/sql"
	"errors"
	"net/url"
	"slices"
	"strings"
	"time"
)

const (
	oauthAutoConsentKind = "oauth-auto-cimd-consent"
	oauthAutoCodeKind    = "oauth-auto-cimd-code"
	oauthAutoAccessKind  = "oauth-auto-cimd-access"
	oauthAutoRefreshKind = "oauth-auto-cimd-refresh"
)

// IncomingAutoCIMDLoader obtains and classifies one exact client document.
// The context includes the lease deadline. The loader receives no OAuth
// credential, redirect URI, resource, or owner information.
type IncomingAutoCIMDLoader func(ctx context.Context, clientID string) IncomingAutoCIMDResult

// NewIncomingOAuthWithAutoCIMD accepts a trusted loader separately from the
// existing static/manual constructor. The database mode must also allow auto.
func (s *Core) NewIncomingOAuthWithAutoCIMD(origin string, clients []IncomingOAuthClient, load IncomingAutoCIMDLoader) (*IncomingOAuth, error) {
	if load == nil {
		return nil, ErrInvalid
	}
	o, err := s.NewIncomingOAuth(origin, clients)
	if err != nil {
		return nil, err
	}
	o.autoLoader = load
	return o, nil
}

func oauthFlowKind(dcr *IncomingDCRBinding, manual, automatic, staticKind, manualKind, autoKind, dcrKind string) string {
	if dcr != nil {
		if manual != "" || automatic != "" {
			return ""
		}
		return dcrKind
	}
	if automatic != "" {
		if manual != "" {
			return ""
		}
		return autoKind
	}
	return incomingOAuthRecordKind(manual, staticKind, manualKind)
}

var errAutoOAuthLoad = errors.New("auto CIMD observation required")

type autoOAuthStep struct {
	lease        *IncomingAutoCIMDLease
	observation  IncomingAutoCIMDObservation
	modeRevision string
}

type incomingAutoGrant struct {
	Issuer, ClientID, Generation string
}

func (g *incomingAutoGrant) matches(issuer, clientID, generation string) bool {
	return g != nil && g.Issuer == issuer && g.ClientID == clientID && g.Generation == generation
}

// writeOAuth commits a fetch reservation with the operation's validation
// locks still held. The caller must reach that point before any OAuth state
// mutation. The same operation is revalidated after the out-of-tx load.
func (o *IncomingOAuth) writeOAuth(ctx context.Context, work func(*sql.Tx, *autoOAuthStep) error) error {
	var step autoOAuthStep
	err := o.core.write(ctx, func(tx *sql.Tx) error {
		err := work(tx, &step)
		if err == errAutoOAuthLoad && step.lease != nil {
			return nil
		}
		return err
	})
	if err != nil || step.lease == nil {
		return err
	}
	lease := step.lease
	step.lease = nil
	loadCtx, cancel := context.WithDeadline(ctx, lease.Deadline())
	if loadCtx.Err() != nil {
		cancel()
		return ErrIncomingAutoCIMDBusy
	}
	result := o.autoLoader(loadCtx, lease.identity.clientID)
	cancel()
	step.observation, err = o.CompleteIncomingAutoCIMD(ctx, lease, result)
	if errors.Is(err, ErrConflict) {
		return ErrIncomingAutoCIMDBusy
	}
	if err != nil {
		return err
	}
	err = o.core.write(ctx, func(tx *sql.Tx) error {
		if err := work(tx, &step); err != nil {
			return err
		}
		return releaseAutoCIMDAdmission(ctx, tx, step.observation, time.Now())
	})
	if err != nil && ctx.Err() == nil {
		// The operation may have lost its grant or session while loading.
		// Its rollback cannot release a separately committed admission.
		_ = o.core.write(ctx, func(tx *sql.Tx) error {
			if err := checkAutoCIMDOwner(ctx, tx, lease.identity.owner); err != nil {
				return err
			}
			if _, _, err := lockAutoCIMD(ctx, tx); err != nil {
				return err
			}
			return releaseAutoCIMDAdmission(ctx, tx, step.observation, time.Now())
		})
	}
	return err
}

// bindAutoOAuth is called only after the operation's credentials, owner and
// resource have been verified under locks. A replay needs generation, but
// never a document fetch. The caller retains the observation before issuing.
func (o *IncomingOAuth) bindAutoOAuth(ctx context.Context, tx *sql.Tx, step *autoOAuthStep, owner, clientID, callback, generation string, expires int64, replay bool) error {
	if o.autoLoader == nil || o.HasStaticClient(clientID) {
		return ErrIncomingOAuthClient
	}
	id := autoCIMDIdentity{o.origin, clientID, owner, callback}
	control, manual, err := lockAutoCIMD(ctx, tx)
	if err != nil {
		return err
	}
	now := time.Now()
	if !control.Enabled || id.isActivelyPinned(manual, now) || step.modeRevision != "" && control.Revision != step.modeRevision {
		return ErrDenied
	}
	if expires <= now.Unix() {
		return ErrDenied
	}
	if generation != "" {
		active, err := autoCIMDGenerationActive(ctx, tx, id.issuer, id.clientID, generation)
		if err != nil {
			return err
		}
		if !active {
			return ErrDenied
		}
	}
	if replay {
		return nil
	}
	if step.observation.Generation == "" {
		step.observation, step.lease, err = o.admitAutoCIMD(ctx, tx, control, id, now)
		if err != nil {
			return err
		}
		if step.lease != nil {
			return errAutoOAuthLoad
		}
	}
	p := step.observation
	if p.identity != id || generation != "" && generation != p.Generation || !slices.Contains(p.Profile.RedirectURIs, callback) {
		return ErrDenied
	}
	return nil
}

func lockOAuthFlowExpiry(ctx context.Context, tx *sql.Tx, owner, kind, id string) (int64, error) {
	var expires int64
	err := tx.QueryRowContext(ctx, `UPDATE bridge_tickets SET expires=expires
		WHERE owner=$1 AND kind=$2 AND digest=$3 AND expires>$4 RETURNING expires`,
		owner, kind, id, time.Now().Unix()).Scan(&expires)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrDenied
	}
	return expires, err
}

// ValidIncomingCIMDCallback applies the callback syntax of the CIMD profile.
func ValidIncomingCIMDCallback(raw string) bool {
	if !ValidIncomingOAuthRedirect(raw) {
		return false
	}
	u, _ := url.Parse(raw)
	query, err := url.QueryUnescape(u.RawQuery)
	return err == nil && !strings.ContainsAny(u.Path, "*{}") && !strings.ContainsAny(query, "*{}") &&
		(u.Scheme == "https" || (u.Hostname() == "127.0.0.1" || u.Hostname() == "::1") && u.Port() != "")
}

// BeginAutoConsent is the trusted entry point after a protected authorization
// transition. It can start a load only for a live session and owned resource.
func (o *IncomingOAuth) BeginAutoConsent(ctx context.Context, session string, q IncomingOAuthRequest) (string, error) {
	if err := o.ValidateAuthorizationParameters(q); err != nil {
		return "", err
	}
	if _, valid := autoCIMDDomain(q.ClientID); !valid || !ValidIncomingCIMDCallback(q.RedirectURI) ||
		q.DCR != nil || q.CIMDGeneration != "" || o.autoLoader == nil || o.HasStaticClient(q.ClientID) {
		return "", ErrIncomingOAuthClient
	}
	return o.startConsent(ctx, session, q, true, "")
}
