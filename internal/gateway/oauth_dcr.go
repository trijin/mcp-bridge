package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"mcp-bridge/internal/core"
)

var (
	ErrUpstreamDCRRedirect = errors.New("провайдер отклонил адрес возврата OAuth")
	ErrUpstreamDCRRejected = errors.New("провайдер отклонил регистрацию OAuth")
	ErrUpstreamDCRExpired  = errors.New("истёк срок действия секрета динамического клиента OAuth")
)

const (
	oauthDCRClientIDLimit = 2048
	oauthDCRSecretLimit   = 2048
	oauthDCRMaxExpiry     = 253402300799 // Last Unix second expressible with a four-digit year.
)

func (f *UpstreamOAuthFlow) registerOAuthClient(ctx context.Context, client *http.Client, owner, session string, upstream core.Upstream,
	secret upstreamOAuthSecret, resource oauthResourceDiscovery, server oauthServerDiscovery,
) (core.UpstreamDCRRegistration, error) {
	scopes, _ := oauthCodeScopes(resource)
	if _, err := validateOAuthCodeTarget(resource, server, secret.Issuer, f.callback); err != nil {
		return core.UpstreamDCRRegistration{}, err
	}
	if _, err := parseOAuthHTTPSURL(server.registrationEndpoint); err != nil || secret.Resource != resource.resource ||
		!oauthValidScopes(scopes) || !oauthClientMethodAdvertised(secret.Method, server.tokenAuthMethods) {
		return core.UpstreamDCRRegistration{}, errOAuthCode
	}
	// Scope order has no effect on the registration or the token.
	sortedScopes := slices.Clone(scopes)
	slices.Sort(sortedScopes)
	want := core.UpstreamDCRRegistration{
		Binding: core.UpstreamDCRBinding{
			Issuer: secret.Issuer, UpstreamURL: upstream.URL, Resource: secret.Resource, RegistrationEndpoint: server.registrationEndpoint,
			AuthorizationEndpoint: server.authorizationEndpoint, TokenEndpoint: server.tokenEndpoint, RedirectURI: f.callback,
		},
		ID: secret.Registration, Method: secret.Method, Scope: strings.Join(sortedScopes, " "),
		Refresh: slices.Contains(server.grantTypes, "refresh_token"),
	}
	if !f.ownerSession(ctx, owner, session) {
		return core.UpstreamDCRRegistration{}, core.ErrDenied
	}
	registration, err := f.backend.DB.BeginUpstreamDCR(ctx, owner, upstream, want)
	if err != nil {
		return registration, err
	}
	if registration.ClientID != "" {
		if oauthClientSecretExpired(registration.ClientSecretExpiresAt, time.Now()) {
			return core.UpstreamDCRRegistration{}, ErrUpstreamDCRExpired
		}
		return registration, nil
	}
	credentials, err := requestOAuthRegistration(ctx, client, registration)
	if err != nil && !errors.Is(err, ErrUpstreamDCRRedirect) && !errors.Is(err, ErrUpstreamDCRRejected) &&
		!errors.Is(err, ErrNetworkPolicyDenied) {
		return core.UpstreamDCRRegistration{}, core.ErrUpstreamDCRBlocked
	}
	save, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if saveErr := f.backend.DB.FinishUpstreamDCR(save, owner, upstream, registration, credentials); saveErr != nil {
		return core.UpstreamDCRRegistration{}, core.ErrUpstreamDCRBlocked
	}
	registration.ClientID, registration.ClientSecret = credentials.ClientID, credentials.ClientSecret
	registration.ClientSecretExpiresAt, registration.Refresh = credentials.ClientSecretExpiresAt, credentials.Refresh
	return registration, err
}

func requestOAuthRegistration(ctx context.Context, client *http.Client, registration core.UpstreamDCRRegistration) (core.UpstreamDCRCredentials, error) {
	grants := []string{"authorization_code"}
	if registration.Refresh {
		grants = append(grants, "refresh_token")
	}
	payload := map[string]any{
		"application_type": "web", "client_name": "MCP Bridge", "grant_types": grants,
		"redirect_uris": []string{registration.Binding.RedirectURI}, "response_types": []string{"code"},
		"token_endpoint_auth_method": registration.Method,
	}
	if registration.Scope != "" {
		payload["scope"] = registration.Scope
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return core.UpstreamDCRCredentials{}, errOAuthCode
	}
	ctx, cancel := context.WithTimeout(ctx, oauthExchangeTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, registration.Binding.RegistrationEndpoint, strings.NewReader(string(body)))
	if err != nil {
		return core.UpstreamDCRCredentials{}, errOAuthCode
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	resp, err := oauthSinglePost(client, req)
	if err != nil {
		if errors.Is(err, ErrNetworkPolicyDenied) {
			// DialContext proved that no allowed destination was dialed.
			return core.UpstreamDCRCredentials{}, ErrNetworkPolicyDenied
		}
		return core.UpstreamDCRCredentials{}, errOAuthCode
	}
	if (resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusBadRequest) ||
		len(resp.Header.Values("Content-Type")) != 1 {
		resp.Body.Close()
		return core.UpstreamDCRCredentials{}, errOAuthCode
	}
	fields, err := readOAuthMetadata(resp)
	if err != nil {
		return core.UpstreamDCRCredentials{}, errOAuthCode
	}
	if resp.StatusCode == http.StatusBadRequest {
		return core.UpstreamDCRCredentials{}, oauthRegistrationRejection(fields)
	}
	return readOAuthRegistration(fields, registration, time.Now())
}

func oauthRegistrationRejection(fields oauthMetadataFields) error {
	for field := range fields {
		switch strings.ToLower(field) {
		case "error", "error_description":
			if field != strings.ToLower(field) {
				return errOAuthCode
			}
		case "client_id", "client_secret", "client_secret_expires_at", "registration_access_token", "registration_client_uri":
			return errOAuthCode
		}
	}
	var code, description string
	if fields.read(map[string]any{"error": &code, "error_description": &description}) != nil ||
		(description != "" && !oauthPrintable(description)) {
		return errOAuthCode
	}
	switch code {
	case "invalid_redirect_uri":
		return ErrUpstreamDCRRedirect
	case "invalid_client_metadata", "invalid_software_statement", "unapproved_software_statement":
		return ErrUpstreamDCRRejected
	default:
		return errOAuthCode
	}
}

func readOAuthRegistration(fields oauthMetadataFields, registration core.UpstreamDCRRegistration, now time.Time) (core.UpstreamDCRCredentials, error) {
	var credentials core.UpstreamDCRCredentials
	var method, scope, application string
	var redirects, grants, responses []string
	known := map[string]any{
		"client_id": &credentials.ClientID, "token_endpoint_auth_method": &method, "application_type": &application,
		"redirect_uris": &redirects, "grant_types": &grants, "response_types": &responses, "scope": &scope,
		"client_secret": &credentials.ClientSecret, "client_secret_expires_at": &credentials.ClientSecretExpiresAt,
	}
	for field := range fields {
		lower := strings.ToLower(field)
		if _, ok := known[lower]; (ok && lower != field) || lower == "error" {
			return core.UpstreamDCRCredentials{}, errOAuthCode
		}
	}
	if fields.read(known) != nil || len(credentials.ClientID) > oauthDCRClientIDLimit || !oauthPrintable(credentials.ClientID) ||
		method != registration.Method ||
		!slices.Equal(redirects, []string{registration.Binding.RedirectURI}) ||
		(fields["application_type"] != nil && application != "web") ||
		(fields["response_types"] != nil && !slices.Equal(responses, []string{"code"})) {
		return core.UpstreamDCRCredentials{}, errOAuthCode
	}
	switch method {
	case oauthClientPublic:
		if fields["client_secret"] != nil || fields["client_secret_expires_at"] != nil {
			return core.UpstreamDCRCredentials{}, errOAuthCode
		}
	case oauthClientBasic, oauthClientPost:
		if fields["client_secret_expires_at"] == nil || credentials.ClientID == credentials.ClientSecret ||
			!validOAuthDCRSecret(credentials.ClientSecret, credentials.ClientSecretExpiresAt) ||
			oauthClientSecretExpired(credentials.ClientSecretExpiresAt, now) {
			return core.UpstreamDCRCredentials{}, errOAuthCode
		}
	default:
		return core.UpstreamDCRCredentials{}, errOAuthCode
	}
	credentials.Refresh = slices.Contains(grants, "refresh_token")
	if fields["grant_types"] != nil &&
		(!slices.Contains(grants, "authorization_code") || (!credentials.Refresh && len(grants) != 1) ||
			(credentials.Refresh && (!registration.Refresh || len(grants) != 2))) {
		return core.UpstreamDCRCredentials{}, errOAuthCode
	}
	if fields["scope"] != nil {
		scopes := strings.Split(scope, " ")
		slices.Sort(scopes)
		if !oauthValidScopes(scopes) || strings.Join(scopes, " ") != registration.Scope {
			return core.UpstreamDCRCredentials{}, errOAuthCode
		}
	}
	return credentials, nil
}

func validOAuthDCRSecret(secret string, expiry int64) bool {
	return oauthPrintable(secret) && len(secret) <= oauthDCRSecretLimit && expiry >= 0 && expiry <= oauthDCRMaxExpiry
}

func oauthClientSecretExpired(expiry int64, now time.Time) bool {
	return expiry != 0 && now.Unix() >= expiry
}
