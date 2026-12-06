package gateway

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"math"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

const (
	oauthClientPublic    = "none"
	oauthClientBasic     = "client_secret_basic"
	oauthClientPost      = "client_secret_post"
	oauthCallbackLimit   = 8 << 10
	oauthExchangeTimeout = 25 * time.Second
)

var errOAuthCode = errors.New("не удалось завершить выдачу токена OAuth внешнего MCP")
var errOAuthInvalidGrant = errors.New("требуется повторная авторизация внешнего MCP")
var errOAuthIndeterminateGrant = errors.New("не удалось подтвердить результат обмена OAuth")

type oauthRegisteredClient struct {
	id, secret, authMethod string
	issuer, resource       string
	secretExpiresAt        int64
}

type oauthCodePlan struct {
	client                            oauthRegisteredClient
	authorizationURL, tokenEndpoint   string
	redirectURI, state, verifier      string
	requestedScopes, challengedScopes []string
	cimd, cimdRefresh                 bool
}

type oauthCodeTokens struct {
	access, refresh string
	expiresIn       time.Duration
	scopes          []string
}

// prepareOAuthCode binds a preregistered client to validated discovery and an
// exact callback URI. It leaves browser ownership and one-time state to the caller.
func prepareOAuthCode(resource oauthResourceDiscovery, server oauthServerDiscovery, client oauthRegisteredClient, redirectURI string) (oauthCodePlan, error) {
	if oauthClientSecretExpired(client.secretExpiresAt, time.Now()) {
		return oauthCodePlan{}, ErrUpstreamDCRExpired
	}
	if !oauthPrintable(client.id) || client.resource != resource.resource ||
		!oauthClientMethodAllowed(client, server.tokenAuthMethods) {
		return oauthCodePlan{}, errOAuthCode
	}
	authorization, err := validateOAuthCodeTarget(resource, server, client.issuer, redirectURI)
	if err != nil {
		return oauthCodePlan{}, err
	}
	scopes, challenged := oauthCodeScopes(resource)
	if !oauthValidScopes(scopes) {
		return oauthCodePlan{}, errOAuthCode
	}

	plan := oauthCodePlan{
		client: client, tokenEndpoint: server.tokenEndpoint, redirectURI: redirectURI,
		state: oauthRandomValue(), verifier: oauthRandomValue(),
		requestedScopes: slices.Clone(scopes), challengedScopes: challenged,
	}
	sum := sha256.Sum256([]byte(plan.verifier))
	params := url.Values{
		"response_type": {"code"}, "client_id": {client.id}, "redirect_uri": {redirectURI},
		"state": {plan.state}, "resource": {client.resource},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}, "code_challenge_method": {"S256"},
	}
	if len(scopes) > 0 {
		params.Set("scope", strings.Join(scopes, " "))
	}
	if authorization.RawQuery != "" {
		authorization.RawQuery += "&"
	}
	authorization.RawQuery += params.Encode()
	plan.authorizationURL = authorization.String()
	return plan, nil
}

func validateOAuthCodeTarget(resource oauthResourceDiscovery, server oauthServerDiscovery, issuer, redirectURI string) (*url.URL, error) {
	if issuer != server.issuer || !slices.Contains(resource.issuers, issuer) || !server.issuerParameter ||
		!slices.Contains(server.pkceMethods, "S256") || !slices.Contains(server.responseTypes, "code") ||
		(len(server.grantTypes) > 0 && !slices.Contains(server.grantTypes, "authorization_code")) {
		return nil, errOAuthCode
	}
	if _, err := parseOAuthIssuer(issuer); err != nil {
		return nil, errOAuthCode
	}
	if _, err := parseOAuthHTTPSURL(resource.resource); err != nil {
		return nil, errOAuthCode
	}
	redirect, err := parseOAuthHTTPSURL(redirectURI)
	if err != nil || redirect.EscapedPath() == "" || redirect.RawQuery != "" || redirect.ForceQuery {
		return nil, errOAuthCode
	}
	if _, err := parseOAuthCodeEndpoint(server.tokenEndpoint); err != nil {
		return nil, err
	}
	return parseOAuthCodeEndpoint(server.authorizationEndpoint)
}

func oauthCodeScopes(resource oauthResourceDiscovery) (scopes, challenged []string) {
	if resource.challengeScope == "" {
		return resource.scopes, nil
	}
	challenged = strings.Split(resource.challengeScope, " ")
	return challenged, challenged
}

func oauthClientMethodAllowed(client oauthRegisteredClient, methods []string) bool {
	if !oauthClientMethodAdvertised(client.authMethod, methods) {
		return false
	}
	switch client.authMethod {
	case oauthClientPublic:
		return client.secret == ""
	case oauthClientBasic, oauthClientPost:
		return oauthPrintable(client.secret)
	default:
		return false
	}
}

func oauthClientMethodAdvertised(method string, methods []string) bool {
	if len(methods) == 0 {
		return method == oauthClientBasic
	}
	return slices.Contains(methods, method)
}

func parseOAuthCodeEndpoint(raw string) (*url.URL, error) {
	u, err := parseOAuthHTTPSURL(raw)
	if err != nil {
		return nil, errOAuthCode
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return nil, errOAuthCode
	}
	for _, name := range []string{
		"response_type", "grant_type", "client_id", "client_secret", "redirect_uri", "state", "scope", "resource",
		"code", "code_challenge", "code_challenge_method", "code_verifier", "access_token", "refresh_token",
		"request", "request_uri", "response_mode", "client_assertion", "client_assertion_type",
	} {
		if q.Has(name) {
			return nil, errOAuthCode
		}
	}
	return u, nil
}

func oauthRandomValue() string {
	var raw [32]byte
	rand.Read(raw[:])
	return base64.RawURLEncoding.EncodeToString(raw[:])
}

func oauthValidScopes(scopes []string) bool {
	for _, scope := range scopes {
		if scope == "" || strings.IndexFunc(scope, func(r rune) bool {
			return r < '!' || r > '~' || r == '"' || r == '\\'
		}) != -1 {
			return false
		}
	}
	return true
}

func oauthPrintable(value string) bool {
	return value != "" && strings.IndexFunc(value, func(r rune) bool { return r < ' ' || r > '~' }) == -1
}

func (p oauthCodePlan) callbackCode(rawQuery string) (string, error) {
	if len(rawQuery) > oauthCallbackLimit || p.state == "" {
		return "", errOAuthCode
	}
	params, err := url.ParseQuery(rawQuery)
	if err != nil || params.Has("error") {
		return "", errOAuthCode
	}
	for _, name := range []string{"code", "state", "iss"} {
		if len(params[name]) != 1 || params.Get(name) == "" {
			return "", errOAuthCode
		}
	}
	code := params.Get("code")
	if !oauthPrintable(code) || subtle.ConstantTimeCompare([]byte(params.Get("state")), []byte(p.state)) != 1 || params.Get("iss") != p.client.issuer {
		return "", errOAuthCode
	}
	return code, nil
}

// exchangeOAuthCode is called after the current owner session has consumed its
// pending state. The HTTP client uses the configured instance egress policy.
func (b CoreBackend) exchangeOAuthCode(ctx context.Context, plan oauthCodePlan, rawQuery string) (oauthCodeTokens, error) {
	return plan.exchange(ctx, HTTPClient(b.NetworkPolicy), rawQuery)
}

func (p oauthCodePlan) exchange(ctx context.Context, client *http.Client, rawQuery string) (oauthCodeTokens, error) {
	code, err := p.callbackCode(rawQuery)
	if err != nil {
		return oauthCodeTokens{}, err
	}
	params := url.Values{
		"grant_type": {"authorization_code"}, "code": {code}, "code_verifier": {p.verifier},
		"redirect_uri": {p.redirectURI},
	}
	tokens, err := requestOAuthTokens(ctx, client, p.client, p.tokenEndpoint, params, p.requestedScopes)
	if err == ErrUpstreamDCRExpired {
		return oauthCodeTokens{}, err
	}
	if err != nil || !oauthIncludesScopes(tokens.scopes, p.challengedScopes) {
		return oauthCodeTokens{}, errOAuthCode
	}
	return tokens, nil
}

func requestOAuthTokens(ctx context.Context, client *http.Client, registration oauthRegisteredClient, endpoint string,
	params url.Values, requested []string,
) (oauthCodeTokens, error) {
	if _, err := parseOAuthCodeEndpoint(endpoint); err != nil {
		return oauthCodeTokens{}, err
	}
	if oauthClientSecretExpired(registration.secretExpiresAt, time.Now()) {
		return oauthCodeTokens{}, ErrUpstreamDCRExpired
	}
	ctx, cancel := context.WithTimeout(ctx, oauthExchangeTimeout)
	defer cancel()
	if registration.secretExpiresAt != 0 {
		expiring, stop := context.WithDeadline(ctx, time.Unix(registration.secretExpiresAt, 0))
		defer stop()
		ctx = expiring
	}
	params.Set("resource", registration.resource)
	if registration.authMethod != oauthClientBasic {
		params.Set("client_id", registration.id)
	}
	if registration.authMethod == oauthClientPost {
		params.Set("client_secret", registration.secret)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(params.Encode()))
	if err != nil {
		return oauthCodeTokens{}, errOAuthCode
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	if registration.authMethod == oauthClientBasic {
		req.SetBasicAuth(url.QueryEscape(registration.id), url.QueryEscape(registration.secret))
	}
	resp, err := oauthSinglePost(client, req)
	if err != nil {
		if oauthClientSecretExpired(registration.secretExpiresAt, time.Now()) {
			return oauthCodeTokens{}, ErrUpstreamDCRExpired
		}
		return oauthCodeTokens{}, errOAuthCode
	}
	switch resp.StatusCode {
	case http.StatusOK:
		tokens, err := readOAuthTokens(resp, requested)
		if err != nil {
			return oauthCodeTokens{}, errOAuthIndeterminateGrant
		}
		return tokens, nil
	case http.StatusBadRequest:
		if oauthInvalidGrant(resp) {
			return oauthCodeTokens{}, errOAuthInvalidGrant
		}
	default:
		resp.Body.Close()
	}
	return oauthCodeTokens{}, errOAuthCode
}

func oauthSinglePost(client *http.Client, req *http.Request) (*http.Response, error) {
	req.GetBody = nil
	one := *client
	one.Jar = nil
	one.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return one.Do(req)
}

func oauthInvalidGrant(resp *http.Response) bool {
	fields, err := readOAuthMetadata(resp)
	if err != nil {
		return false
	}
	for _, field := range []string{"access_token", "refresh_token", "token_type", "expires_in", "scope"} {
		if fields[field] != nil {
			return false
		}
	}
	var code, description, uri string
	return fields.read(map[string]any{"error": &code, "error_description": &description, "error_uri": &uri}) == nil && code == "invalid_grant"
}

func readOAuthTokens(resp *http.Response, requested []string) (oauthCodeTokens, error) {
	fields, err := readOAuthMetadata(resp)
	if err != nil || fields["error"] != nil {
		return oauthCodeTokens{}, errOAuthCode
	}
	var tokens oauthCodeTokens
	var tokenType, scope string
	var lifetime int64
	err = fields.read(map[string]any{
		"access_token": &tokens.access, "refresh_token": &tokens.refresh,
		"token_type": &tokenType, "scope": &scope, "expires_in": &lifetime,
	})
	if err != nil || !strings.EqualFold(tokenType, "Bearer") || !oauthValidBearer(tokens.access) ||
		(fields["refresh_token"] != nil && !oauthPrintable(tokens.refresh)) ||
		(fields["expires_in"] != nil && (lifetime <= 0 || lifetime > math.MaxInt64/int64(time.Second))) {
		return oauthCodeTokens{}, errOAuthCode
	}
	tokens.expiresIn = time.Duration(lifetime) * time.Second
	tokens.scopes = slices.Clone(requested)
	if fields["scope"] != nil {
		tokens.scopes = strings.Split(scope, " ")
		if !oauthValidScopes(tokens.scopes) {
			return oauthCodeTokens{}, errOAuthCode
		}
	}
	return tokens, nil
}

func oauthIncludesScopes(scopes, required []string) bool {
	for _, scope := range required {
		if !slices.Contains(scopes, scope) {
			return false
		}
	}
	return true
}

func oauthValidBearer(token string) bool {
	value := strings.TrimRight(token, "=")
	return value != "" && strings.IndexFunc(value, func(r rune) bool {
		return !oauthASCIIAlphanumeric(r) && !strings.ContainsRune("-._~+/", r)
	}) == -1
}
