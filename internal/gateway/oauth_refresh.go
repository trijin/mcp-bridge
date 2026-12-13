package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"strings"
	"sync"
	"time"

	"mcp-bridge/internal/core"
)

const (
	oauthRefreshLead        = 5 * time.Second
	oauthRefreshTimeout     = 30 * time.Second
	oauthRefreshSaveTimeout = 5 * time.Second
)

type oauthRefreshTarget struct {
	db        *core.Core
	owner, id string
}

// A background poll can stop waiting without releasing its work slot before
// the shared refresh finishes. Ordinary callers only use their own deadline.
type oauthRefreshObserverKey struct{}

// The table contains only in-flight refreshes within this process. No lock is
// held during directory/HTTP/database work, and canceled callers stop waiting.
var oauthRefreshFlights = struct {
	sync.Mutex
	active map[oauthRefreshTarget]chan struct{}
}{active: make(map[oauthRefreshTarget]chan struct{})}

func (h *incomingHandler) prepareUpstream(ctx context.Context, id incomingIdentity, u Upstream) (Upstream, error) {
	if !u.authOAuth {
		return u, nil
	}
	backend, ok := h.backend.(interface {
		prepareOAuthUpstream(context.Context, string, Upstream) (Upstream, error)
	})
	if !ok {
		return u, errUpstream
	}
	return backend.prepareOAuthUpstream(ctx, id.account, u)
}

func (b CoreBackend) prepareOAuthUpstream(ctx context.Context, owner string, before Upstream) (Upstream, error) {
	expected := core.Upstream{
		ID: before.ID, AuthRevision: before.AuthRevision,
		URL: before.URL, Transport: before.Transport, Auth: "oauth",
	}
	current, err := b.upstreamWithFreshOAuth(ctx, owner, expected)
	if err != nil {
		return Upstream{}, err
	}
	selected := upstream(current)
	before.Headers, before.AuthError, before.AuthExpiresAt = selected.Headers, selected.AuthError, selected.AuthExpiresAt
	return before, nil
}

func (b CoreBackend) upstreamWithFreshOAuth(ctx context.Context, owner string, expected core.Upstream) (core.Upstream, error) {
	if expected.Auth != "oauth" {
		return expected, nil
	}
	current, err := b.currentOAuthUpstream(ctx, owner, expected)
	if err != nil {
		return core.Upstream{}, err
	}
	secret, ok := readUpstreamOAuth(current)
	if !ok || !b.oauthRefreshDue(secret, time.Now()) {
		return current, nil
	}
	if err := b.waitForOAuthRefresh(ctx, owner, current); err != nil {
		return core.Upstream{}, err
	}
	// A transient refresh failure leaves the current access token usable only
	// until its original expiry. Mapping this snapshot enforces that expiry.
	updated, err := b.currentOAuthUpstream(ctx, owner, expected)
	if err != nil {
		return core.Upstream{}, err
	}
	next, ok := readUpstreamOAuth(updated)
	if !ok || next.CIMD != secret.CIMD || next.registeredClient() != secret.registeredClient() ||
		(secret.TokenEndpoint != "" && next.TokenEndpoint != secret.TokenEndpoint) {
		return core.Upstream{}, core.ErrConflict
	}
	return updated, nil
}

func (b CoreBackend) oauthRefreshDue(secret upstreamOAuthSecret, now time.Time) bool {
	return (!secret.CIMD || b.OutboundCIMD.matches(secret.ClientID)) &&
		!oauthClientSecretExpired(secret.ClientSecretExpiresAt, now) && !secret.ExpiresAt.IsZero() &&
		!now.Add(oauthRefreshLead).Before(secret.ExpiresAt) && oauthPrintable(secret.RefreshToken)
}

func (b CoreBackend) currentOAuthUpstream(ctx context.Context, owner string, expected core.Upstream) (core.Upstream, error) {
	current, err := b.DB.ActiveUpstream(ctx, owner, expected.ID)
	if err != nil {
		return core.Upstream{}, err
	}
	if current.Auth != "oauth" || current.AuthRevision != expected.AuthRevision || current.URL != expected.URL || current.Transport != expected.Transport {
		return core.Upstream{}, core.ErrConflict
	}
	return current, nil
}

func (b CoreBackend) waitForOAuthRefresh(ctx context.Context, owner string, expected core.Upstream) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	key := oauthRefreshTarget{db: b.DB, owner: owner, id: expected.ID}
	oauthRefreshFlights.Lock()
	done := oauthRefreshFlights.active[key]
	start := done == nil
	if start {
		done = make(chan struct{})
		oauthRefreshFlights.active[key] = done
	}
	oauthRefreshFlights.Unlock()
	if observe, ok := ctx.Value(oauthRefreshObserverKey{}).(func(<-chan struct{})); ok {
		observe(done)
	}
	if start {
		go func() {
			defer func() {
				oauthRefreshFlights.Lock()
				delete(oauthRefreshFlights.active, key)
				close(done)
				oauthRefreshFlights.Unlock()
			}()
			b.refreshOAuthToken(owner, expected)
		}()
	}
	select {
	case <-done:
	case <-ctx.Done():
	}
	return ctx.Err()
}

func (b CoreBackend) refreshOAuthToken(owner string, expected core.Upstream) {
	ctx, cancel := context.WithTimeout(context.Background(), oauthRefreshTimeout)
	defer cancel()
	current, err := b.currentOAuthUpstream(ctx, owner, expected)
	if err != nil || current.Secret != expected.Secret {
		return
	}
	secret, ok := readUpstreamOAuth(current)
	if !ok || !b.oauthRefreshDue(secret, time.Now()) {
		return
	}

	client := oauthDiscoveryHTTPClient(b.NetworkPolicy)
	if b.httpClient != nil {
		client = b.httpClient()
	}
	endpoint := secret.TokenEndpoint
	if endpoint == "" {
		// Old authorizations already bound this client and resource to the
		// issuer during consent. Resolve only that saved issuer's metadata.
		resource := oauthResourceDiscovery{resource: secret.Resource, issuers: []string{secret.Issuer}}
		server, err := discoverOAuthIssuer(ctx, client, resource, secret.Issuer)
		if err != nil || !oauthClientMethodAllowed(secret.registeredClient(), server.tokenAuthMethods) {
			return
		}
		endpoint = server.tokenEndpoint
		current, err = b.currentOAuthUpstream(ctx, owner, expected)
		if err != nil || current.Secret != expected.Secret {
			return
		}
	}
	form := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {secret.RefreshToken}}
	if len(secret.Scopes) > 0 {
		form.Set("scope", strings.Join(secret.Scopes, " "))
	}
	started := time.Now()
	tokens, err := requestOAuthTokens(ctx, client, secret.registeredClient(), endpoint, form, secret.Scopes)
	switch {
	case err == errOAuthInvalidGrant || err == errOAuthIndeterminateGrant:
		secret.RefreshToken = ""
	case err == nil && secret.CIMD && (tokens.refresh == "" || tokens.refresh == secret.RefreshToken):
		secret.RefreshToken = ""
	case err == nil && (!oauthIncludesScopes(tokens.scopes, secret.RequiredScopes) ||
		(secret.Dynamic || len(secret.Scopes) > 0) && !oauthIncludesScopes(secret.Scopes, tokens.scopes)):
		// The server may have consumed the old refresh token even though we
		// cannot use the access token it returned.
		secret.RefreshToken = ""
	case err == nil:
		secret.TokenEndpoint = endpoint
		secret.AccessToken, secret.Scopes = tokens.access, tokens.scopes
		if tokens.refresh != "" {
			secret.RefreshToken = tokens.refresh
		}
		secret.ExpiresAt = time.Time{}
		if tokens.expiresIn > 0 {
			secret.ExpiresAt = started.Add(tokens.expiresIn)
		}
	default:
		return
	}
	body, err := json.Marshal(secret)
	if err != nil {
		return
	}
	// Preserve any accepted rotation even if all waiting requests have gone
	// away or the network deadline has just passed. CAS checks owner and row.
	save, finish := context.WithTimeout(context.Background(), oauthRefreshSaveTimeout)
	defer finish()
	err = b.DB.CompareAndSetUpstreamSecretFor(save, owner, current, string(body))
	if err != nil && save.Err() == nil && !errors.Is(err, core.ErrConflict) &&
		!errors.Is(err, core.ErrDenied) && !errors.Is(err, core.ErrNotFound) {
		_ = b.DB.CompareAndSetUpstreamSecretFor(save, owner, current, string(body))
	}
}
