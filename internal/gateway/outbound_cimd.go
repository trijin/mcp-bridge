package gateway

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/url"

	"mcp-bridge/internal/core"
)

const OutboundCIMDPath = "/oauth/upstream/client-metadata.json"

var ErrUpstreamCIMDConfigChanged = errors.New("публикуемый идентификатор CIMD изменился или недоступен")

// OutboundCIMD is the immutable published identity shared with the cabinet
// and the backend that refreshes credentials.
type OutboundCIMD struct {
	clientID, callback, host string
	body                     []byte
}

// NewOutboundCIMD takes the canonical public HTTPS origin validated by cmd.
func NewOutboundCIMD(origin *url.URL) *OutboundCIMD {
	if origin == nil || origin.Scheme != "https" || origin.Hostname() == "" || origin.User != nil ||
		origin.Path != "" || origin.RawPath != "" || origin.RawQuery != "" || origin.ForceQuery ||
		origin.Fragment != "" || origin.Opaque != "" {
		return nil
	}
	identity := &OutboundCIMD{
		clientID: origin.String() + OutboundCIMDPath,
		callback: origin.String() + UpstreamOAuthCallbackPath,
		host:     origin.Host,
	}
	body, err := json.Marshal(map[string]any{
		"client_id":                             identity.clientID,
		"client_name":                           "MCP Bridge",
		"redirect_uris":                         []string{identity.callback},
		"grant_types":                           []string{"authorization_code", "refresh_token"},
		"response_types":                        []string{"code"},
		"token_endpoint_auth_method":            oauthClientPublic,
		"token_endpoint_auth_methods_supported": []string{oauthClientPublic},
	})
	if err != nil {
		return nil
	}
	identity.body = body
	return identity
}

func (d *OutboundCIMD) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if d == nil || r.Host != d.host || r.URL.IsAbs() || r.URL.Path != OutboundCIMDPath || r.URL.EscapedPath() != OutboundCIMDPath ||
		r.URL.RawQuery != "" || r.URL.ForceQuery {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Cache-Control", "public, max-age=300")
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = w.Write(d.body)
}

func (d *OutboundCIMD) matches(clientID string) bool { return d != nil && clientID == d.clientID }

func (d *OutboundCIMD) acceptsCallback(r *http.Request) bool {
	return r.Method == http.MethodGet && r.Host == d.host && !r.URL.IsAbs() && r.URL.Host == "" &&
		r.URL.Path == UpstreamOAuthCallbackPath && r.URL.EscapedPath() == UpstreamOAuthCallbackPath
}

// EncodeUpstreamConfig records an explicitly selected CIMD identity. An empty
// result preserves the existing encrypted record, including the owner's tokens.
func (d *OutboundCIMD) EncodeUpstreamConfig(address, issuer string, current core.Upstream) (string, error) {
	if d == nil {
		return "", ErrUpstreamCIMDConfigChanged
	}
	existing, ok := readUpstreamOAuth(current)
	if ok && existing.CIMD && address == current.URL &&
		(issuer == "" || issuer == existing.Issuer && d.matches(existing.ClientID)) {
		return "", nil
	}
	resource, err := configuredOAuthResource(address)
	if err != nil {
		return "", err
	}
	value := upstreamOAuthSecret{Issuer: issuer, Resource: resource, ClientID: d.clientID, Method: oauthClientPublic, CIMD: true}
	if !validUpstreamOAuthConfig(value) {
		return "", core.ErrInvalid
	}
	body, err := json.Marshal(value)
	return string(body), err
}
