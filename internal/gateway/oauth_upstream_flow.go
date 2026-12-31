package gateway

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"mcp-bridge/internal/core"
)

const (
	upstreamOAuthTTL          = 10 * time.Minute
	upstreamOAuthLimit        = 1024
	upstreamOAuthOwnerLimit   = 16
	UpstreamOAuthCallbackPath = "/oauth/upstream/callback"
)

type upstreamOAuthSecret struct {
	Issuer                string    `json:"issuer"`
	Resource              string    `json:"resource"`
	ClientID              string    `json:"client_id"`
	ClientSecret          string    `json:"client_secret,omitempty"`
	ClientSecretExpiresAt int64     `json:"client_secret_expires_at,omitempty"`
	Method                string    `json:"token_auth_method"`
	AccessToken           string    `json:"access_token,omitempty"`
	RefreshToken          string    `json:"refresh_token,omitempty"`
	ExpiresAt             time.Time `json:"expires_at,omitempty"`
	TokenEndpoint         string    `json:"token_endpoint,omitempty"`
	Scopes                []string  `json:"scopes,omitempty"`
	RequiredScopes        []string  `json:"required_scopes,omitempty"`
	Dynamic               bool      `json:"dynamic,omitempty"`
	CIMD                  bool      `json:"cimd,omitempty"`
	Registration          string    `json:"registration,omitempty"`
}

func (s upstreamOAuthSecret) registeredClient() oauthRegisteredClient {
	return oauthRegisteredClient{id: s.ClientID, secret: s.ClientSecret, authMethod: s.Method, issuer: s.Issuer, resource: s.Resource,
		secretExpiresAt: s.ClientSecretExpiresAt}
}

func configuredOAuthResource(raw string) (string, error) {
	u, err := parseOAuthHTTPSURL(raw)
	if err != nil {
		return "", core.ErrInvalid
	}
	u.Host = strings.ToLower(u.Host)
	if u.EscapedPath() == "/" && u.RawQuery == "" && !u.ForceQuery {
		u.Path, u.RawPath = "", ""
	}
	return u.String(), nil
}

// EncodeUpstreamOAuthConfig returns a fresh set of credentials for encrypted
// upstream storage. Replacing credentials discards previously issued tokens.
func EncodeUpstreamOAuthConfig(address, issuer, clientID, method, secret string) (string, error) {
	resource, err := configuredOAuthResource(address)
	if err != nil {
		return "", err
	}
	value := upstreamOAuthSecret{Issuer: issuer, Resource: resource, ClientID: clientID, ClientSecret: secret, Method: method}
	if !validUpstreamOAuthConfig(value) {
		return "", core.ErrInvalid
	}
	body, err := json.Marshal(value)
	return string(body), err
}

// EncodeUpstreamOAuthDCRConfig records the owner's choice without registering.
func EncodeUpstreamOAuthDCRConfig(address, issuer, method string) (string, error) {
	resource, err := configuredOAuthResource(address)
	if err != nil {
		return "", err
	}
	value := upstreamOAuthSecret{Issuer: issuer, Resource: resource, Method: method, Dynamic: true}
	if !validUpstreamOAuthConfig(value) {
		return "", core.ErrInvalid
	}
	body, err := json.Marshal(value)
	return string(body), err
}

func validUpstreamOAuthConfig(value upstreamOAuthSecret) bool {
	if _, err := parseOAuthIssuer(value.Issuer); err != nil {
		return false
	}
	if value.CIMD {
		id, err := parseOAuthHTTPSURL(value.ClientID)
		if value.TokenEndpoint != "" {
			if _, err := parseOAuthCodeEndpoint(value.TokenEndpoint); err != nil {
				return false
			}
		}
		return err == nil && oauthPrintable(value.ClientID) && id.EscapedPath() == OutboundCIMDPath &&
			id.RawQuery == "" && !id.ForceQuery && value.Method == oauthClientPublic && !value.Dynamic &&
			value.Registration == "" && value.ClientSecret == "" && value.ClientSecretExpiresAt == 0 &&
			(value.TokenEndpoint != "" || value.AccessToken == "" && value.RefreshToken == "" &&
				value.ExpiresAt.IsZero() && len(value.Scopes) == 0 && len(value.RequiredScopes) == 0)
	}
	if value.Dynamic {
		if value.Method != oauthClientPublic && value.Method != oauthClientBasic && value.Method != oauthClientPost {
			return false
		}
		if value.Registration == "" {
			return value.ClientID == "" && value.ClientSecret == "" && value.ClientSecretExpiresAt == 0 &&
				value.AccessToken == "" && value.RefreshToken == "" && value.TokenEndpoint == ""
		}
		if !oauthPrintable(value.Registration) || !oauthPrintable(value.ClientID) || value.TokenEndpoint == "" {
			return false
		}
		if value.Method != oauthClientPublic {
			return validOAuthDCRSecret(value.ClientSecret, value.ClientSecretExpiresAt)
		}
		return value.ClientSecret == "" && value.ClientSecretExpiresAt == 0
	}
	return oauthPrintable(value.ClientID) && oauthClientMethodAllowed(value.registeredClient(), []string{value.Method})
}

func readUpstreamOAuth(v core.Upstream) (upstreamOAuthSecret, bool) {
	var s upstreamOAuthSecret
	resource, err := configuredOAuthResource(v.URL)
	if v.Auth != "oauth" || err != nil || json.Unmarshal([]byte(v.Secret), &s) != nil ||
		s.Resource != resource || !validUpstreamOAuthConfig(s) {
		return upstreamOAuthSecret{}, false
	}
	return s, true
}

func activeUpstreamOAuth(v core.Upstream) (upstreamOAuthSecret, bool) {
	s, ok := readUpstreamOAuth(v)
	return s, ok && s.activeAccessToken()
}

func (s upstreamOAuthSecret) activeAccessToken() bool {
	return oauthValidBearer(s.AccessToken) && (s.ExpiresAt.IsZero() || time.Now().Before(s.ExpiresAt))
}

func (s upstreamOAuthSecret) staticSubscriptionClient() bool {
	return !s.Dynamic && !s.CIMD && s.Registration == "" && s.ClientSecretExpiresAt == 0 &&
		oauthValidBearer(s.AccessToken)
}

func UpstreamOAuthReady(v core.Upstream) bool {
	_, ok := activeUpstreamOAuth(v)
	return ok
}

func UpstreamOAuthCIMD(v core.Upstream) bool {
	s, ok := readUpstreamOAuth(v)
	return ok && s.CIMD
}

// UpstreamOAuthDCRMethod exposes the configured method, without credentials.
func UpstreamOAuthDCRMethod(v core.Upstream) string {
	s, ok := readUpstreamOAuth(v)
	if !ok || !s.Dynamic {
		return ""
	}
	return s.Method
}

type upstreamOAuthPending struct {
	owner, upstream string
	revision        uint64
	session         [sha256.Size]byte
	expires         time.Time
	plan            oauthCodePlan
	registration    *core.UpstreamDCRRegistration
}

// UpstreamOAuthFlow keeps short-lived authorization plans in process memory.
// The cabinet owns the browser routes and uses its existing session and CSRF gates.
type UpstreamOAuthFlow struct {
	backend     CoreBackend
	callback    string
	client      func() *http.Client
	mu          sync.Mutex
	pending     map[string]upstreamOAuthPending
	registering map[core.Target]bool
}

func NewUpstreamOAuthFlow(backend CoreBackend, publicOrigin string) *UpstreamOAuthFlow {
	return &UpstreamOAuthFlow{
		backend: backend, callback: publicOrigin + UpstreamOAuthCallbackPath,
		client:  func() *http.Client { return oauthDiscoveryHTTPClient(backend.NetworkPolicy) },
		pending: make(map[string]upstreamOAuthPending), registering: make(map[core.Target]bool),
	}
}

func (f *UpstreamOAuthFlow) CIMD() *OutboundCIMD {
	return f.backend.OutboundCIMD
}

func (f *UpstreamOAuthFlow) Start(ctx context.Context, owner, session, id string, revision uint64) (string, error) {
	if !f.ownerSession(ctx, owner, session) {
		return "", core.ErrDenied
	}
	callback, err := parseOAuthHTTPSURL(f.callback)
	if err != nil || callback.EscapedPath() != UpstreamOAuthCallbackPath || callback.RawQuery != "" || callback.ForceQuery {
		return "", core.ErrInvalid
	}
	v, err := f.backend.DB.Upstream(ctx, owner, id)
	if err != nil {
		return "", err
	}
	if revision != v.AuthRevision {
		return "", core.ErrConflict
	}
	secret, ok := readUpstreamOAuth(v)
	if !ok {
		return "", core.ErrInvalid
	}
	identity := f.backend.OutboundCIMD
	if secret.CIMD && (!identity.matches(secret.ClientID) || identity.callback != f.callback) {
		return "", ErrUpstreamCIMDConfigChanged
	}
	if secret.Dynamic {
		if oauthClientSecretExpired(secret.ClientSecretExpiresAt, time.Now()) {
			return "", ErrUpstreamDCRExpired
		}
		key := core.Target{Owner: owner, ID: id}
		f.mu.Lock()
		active := f.registering[key]
		if !active {
			f.registering[key] = true
		}
		f.mu.Unlock()
		if active {
			return "", core.ErrConflict
		}
		defer func() {
			f.mu.Lock()
			delete(f.registering, key)
			f.mu.Unlock()
		}()
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	client := f.client()
	if secret.CIMD {
		noRedirect := *client
		noRedirect.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		client = &noRedirect
	}
	resource, err := discoverUpstreamOAuth(ctx, client, secret.Resource, v.Transport)
	if err != nil || ((secret.Dynamic || secret.CIMD) && resource.resource != secret.Resource) {
		return "", errOAuthCode
	}
	server, err := discoverOAuthIssuer(ctx, client, resource, secret.Issuer)
	if err != nil || (secret.CIMD && (!server.clientMetadataDocument || !slices.Contains(server.grantTypes, "authorization_code"))) {
		return "", errOAuthCode
	}
	var registration *core.UpstreamDCRRegistration
	oauthClient := secret.registeredClient()
	if secret.Dynamic {
		registered, err := f.registerOAuthClient(ctx, client, owner, session, v, secret, resource, server)
		if err != nil {
			return "", err
		}
		oauthClient.id = registered.ClientID
		oauthClient.secret = registered.ClientSecret
		oauthClient.secretExpiresAt = registered.ClientSecretExpiresAt
		registration = &registered
	}
	redirectURI := f.callback
	if secret.CIMD {
		redirectURI = identity.callback
	}
	plan, err := prepareOAuthCode(resource, server, oauthClient, redirectURI)
	if err != nil {
		return "", err
	}
	plan.cimd = secret.CIMD
	plan.cimdRefresh = secret.CIMD && slices.Contains(server.grantTypes, "refresh_token")
	if _, err := f.loadCurrent(ctx, owner, id, revision); err != nil {
		return "", err
	}
	if !f.ownerSession(ctx, owner, session) {
		return "", core.ErrDenied
	}
	if err := f.rememberPending(plan, owner, session, id, revision, time.Now(), registration); err != nil {
		return "", err
	}
	return plan.authorizationURL, nil
}

func (f *UpstreamOAuthFlow) rememberPending(plan oauthCodePlan, owner, session, id string, revision uint64, now time.Time, registration *core.UpstreamDCRRegistration) error {
	sessionID := sha256.Sum256([]byte(session))
	f.mu.Lock()
	defer f.mu.Unlock()
	ownerPlans := 0
	for state, pending := range f.pending {
		if !now.Before(pending.expires) {
			delete(f.pending, state)
		} else if pending.owner == owner {
			if pending.session == sessionID && pending.upstream == id {
				delete(f.pending, state)
			} else {
				ownerPlans++
			}
		}
	}
	if ownerPlans >= upstreamOAuthOwnerLimit || len(f.pending) >= upstreamOAuthLimit {
		return errOAuthCode
	}
	f.pending[plan.state] = upstreamOAuthPending{
		owner: owner, upstream: id, revision: revision,
		session: sessionID, expires: now.Add(upstreamOAuthTTL), plan: plan, registration: registration,
	}
	return nil
}

func discoverUpstreamOAuth(ctx context.Context, client *http.Client, resource, transport string) (oauthResourceDiscovery, error) {
	probeCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	probe := *client
	var challenge atomic.Pointer[http.Response]
	probe.Transport = transportFunc(func(r *http.Request) (*http.Response, error) {
		if challenge.Load() != nil {
			return nil, errUpstream
		}
		resp, err := client.Transport.RoundTrip(r)
		if err == nil && resp.StatusCode == http.StatusUnauthorized {
			if challenge.CompareAndSwap(nil, &http.Response{StatusCode: resp.StatusCode, Header: resp.Header.Clone(), Request: r}) {
				cancel()
			}
		}
		return resp, err
	})
	session, err := connect(probeCtx, &probe, Upstream{URL: resource, Transport: transport})
	if err == nil {
		_ = session.Close()
	}
	cancel()
	return discoverOAuthResource(ctx, client, resource, challenge.Load())
}

func (f *UpstreamOAuthFlow) ownerSession(ctx context.Context, owner, session string) bool {
	if owner == "" || session == "" {
		return false
	}
	a, err := f.backend.DB.Session(ctx, session)
	return err == nil && a.ID == owner
}

func (f *UpstreamOAuthFlow) loadCurrent(ctx context.Context, owner, id string, revision uint64) (core.Upstream, error) {
	v, err := f.backend.DB.Upstream(ctx, owner, id)
	if err != nil {
		return core.Upstream{}, err
	}
	if v.Auth != "oauth" || v.AuthRevision != revision {
		return core.Upstream{}, core.ErrConflict
	}
	return v, nil
}

func (f *UpstreamOAuthFlow) takePending(owner, session, rawQuery string) (upstreamOAuthPending, error) {
	if len(rawQuery) > oauthCallbackLimit {
		return upstreamOAuthPending{}, errOAuthCode
	}
	query, err := url.ParseQuery(rawQuery)
	if err != nil || len(query["state"]) != 1 {
		return upstreamOAuthPending{}, errOAuthCode
	}
	state := query.Get("state")
	f.mu.Lock()
	defer f.mu.Unlock()
	pending, ok := f.pending[state]
	if !ok || pending.owner != owner || pending.session != sha256.Sum256([]byte(session)) {
		return upstreamOAuthPending{}, errOAuthCode
	}
	delete(f.pending, state)
	if !time.Now().Before(pending.expires) {
		return upstreamOAuthPending{}, errOAuthCode
	}
	return pending, nil
}

func (f *UpstreamOAuthFlow) Complete(r *http.Request, owner, session string) (string, error) {
	ctx, rawQuery := r.Context(), r.URL.RawQuery
	if !f.ownerSession(ctx, owner, session) {
		return "", core.ErrDenied
	}
	pending, err := f.takePending(owner, session, rawQuery)
	if err != nil {
		return "", err
	}
	v, err := f.loadCurrent(ctx, owner, pending.upstream, pending.revision)
	if err != nil {
		return "", err
	}
	secret, ok := readUpstreamOAuth(v)
	if !ok || secret.CIMD != pending.plan.cimd || secret.Dynamic != (pending.registration != nil) {
		return "", core.ErrConflict
	}
	identity := f.backend.OutboundCIMD
	if secret.CIMD && (!identity.matches(secret.ClientID) || identity.callback != pending.plan.redirectURI) {
		return "", ErrUpstreamCIMDConfigChanged
	}
	if secret.CIMD && !identity.acceptsCallback(r) {
		return "", errOAuthCode
	}
	if registration := pending.registration; registration != nil {
		if secret.Registration != "" && secret.Registration != registration.ID {
			return "", core.ErrConflict
		}
		secret.Registration, secret.ClientID = registration.ID, registration.ClientID
		secret.ClientSecret, secret.ClientSecretExpiresAt = registration.ClientSecret, registration.ClientSecretExpiresAt
	}
	if secret.registeredClient() != pending.plan.client {
		return "", core.ErrConflict
	}
	started := time.Now()
	tokens, err := pending.plan.exchange(ctx, f.client(), rawQuery)
	if err != nil {
		return "", err
	}
	if registration := pending.registration; registration != nil {
		if !oauthIncludesScopes(pending.plan.requestedScopes, tokens.scopes) {
			return "", errOAuthCode
		}
		if !registration.Refresh {
			tokens.refresh = ""
		}
	}
	if secret.CIMD {
		if len(pending.plan.requestedScopes) > 0 && !oauthIncludesScopes(pending.plan.requestedScopes, tokens.scopes) {
			return "", errOAuthCode
		}
		if !pending.plan.cimdRefresh {
			tokens.refresh = ""
		}
	}
	if !f.ownerSession(ctx, owner, session) {
		return "", core.ErrDenied
	}
	secret.AccessToken, secret.RefreshToken = tokens.access, tokens.refresh
	secret.TokenEndpoint = pending.plan.tokenEndpoint
	secret.Scopes, secret.RequiredScopes = tokens.scopes, pending.plan.challengedScopes
	secret.ExpiresAt = time.Time{}
	if tokens.expiresIn > 0 {
		secret.ExpiresAt = started.Add(tokens.expiresIn)
	}
	body, err := json.Marshal(secret)
	if err != nil {
		return "", errOAuthCode
	}
	if err := f.backend.DB.ReauthorizeUpstream(ctx, owner, v, string(body)); err != nil {
		return "", err
	}
	return pending.upstream, nil
}
