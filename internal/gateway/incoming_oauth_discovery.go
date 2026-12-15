package gateway

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
)

const (
	incomingProtectedResourceMetadataPath = "/.well-known/oauth-protected-resource"
	incomingAuthorizationMetadataPath     = "/.well-known/oauth-authorization-server"
	incomingAuthorizationPath             = "/oauth/authorize"
	incomingTokenPath                     = "/oauth/token"
	incomingRegistrationPath              = "/oauth/register"
)

type incomingResourceMetadata struct {
	Resource             string   `json:"resource"`
	AuthorizationServers []string `json:"authorization_servers"`
	BearerMethods        []string `json:"bearer_methods_supported"`
}

type incomingAuthorizationMetadata struct {
	Issuer                string   `json:"issuer"`
	AuthorizationEndpoint string   `json:"authorization_endpoint"`
	TokenEndpoint         string   `json:"token_endpoint"`
	RegistrationEndpoint  string   `json:"registration_endpoint,omitempty"`
	ResponseTypes         []string `json:"response_types_supported"`
	ResponseModes         []string `json:"response_modes_supported"`
	GrantTypes            []string `json:"grant_types_supported"`
	Scopes                []string `json:"scopes_supported"`
	TokenAuthMethods      []string `json:"token_endpoint_auth_methods_supported"`
	ChallengeMethods      []string `json:"code_challenge_methods_supported"`
	IssuerInResponse      bool     `json:"authorization_response_iss_parameter_supported"`
	CIMD                  bool     `json:"client_id_metadata_document_supported,omitempty"`
}

func (b CoreBackend) incomingOAuthResource(ctx context.Context, path, origin string) (string, bool) {
	if b.DB == nil || b.IncomingOAuth == nil || origin != b.IncomingOAuth.Origin() {
		return "", false
	}
	return b.DB.IncomingOAuthResource(ctx, b.IncomingOAuth, path)
}

func (b CoreBackend) incomingOAuthModes(ctx context.Context) (bool, bool, bool) {
	return b.IncomingOAuth.IncomingOAuthModes(ctx)
}

func (b CoreBackend) incomingDCRResource(ctx context.Context, path, origin string) (string, bool) {
	if !b.IncomingOAuth.AvailableOn(b.DB, origin) {
		return "", false
	}
	return b.DB.IncomingDCRResource(ctx, b.IncomingOAuth, path)
}

func (h *incomingHandler) dcrResource(r *http.Request, path string) (string, bool) {
	backend, ok := h.backend.(interface {
		incomingDCRResource(context.Context, string, string) (string, bool)
	})
	if !ok || !h.incomingDCRAuthority(r) {
		return "", false
	}
	ctx, cancel := context.WithTimeout(r.Context(), incomingDCRDBTimeout)
	defer cancel()
	return backend.incomingDCRResource(ctx, path, h.origin)
}

func (h *incomingHandler) oauthResource(ctx context.Context, path string) (string, bool) {
	if b, ok := h.backend.(interface {
		incomingOAuthResource(context.Context, string, string) (string, bool)
	}); ok {
		return b.incomingOAuthResource(ctx, path, h.origin)
	}
	return "", false
}

func (h *incomingHandler) serveOAuthDiscovery(w http.ResponseWriter, r *http.Request) bool {
	path := r.URL.Path
	if !isIncomingOAuthDiscoveryPath(path) {
		return false
	}
	w.Header().Set("Cache-Control", "no-store")
	_, dcr := h.dcrResource(r, "/mcp")
	if _, legacy := h.oauthResource(r.Context(), "/mcp"); !legacy && !dcr {
		http.NotFound(w, r)
		return true
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
		return true
	}
	if r.URL.EscapedPath() != path || r.URL.ForceQuery || r.URL.RawQuery != "" {
		http.NotFound(w, r)
		return true
	}
	var document any
	if path == incomingAuthorizationMetadataPath {
		grants := []string{"authorization_code"}
		scopes := []string{incomingMCPScope}
		var cimd, refresh bool
		var registration string
		if backend, ok := h.backend.(interface {
			incomingOAuthModes(context.Context) (bool, bool, bool)
		}); ok {
			var static bool
			static, cimd, refresh = backend.incomingOAuthModes(r.Context())
			if !static && !cimd && !dcr {
				http.NotFound(w, r)
				return true
			}
		}
		if dcr {
			registration = h.origin + incomingRegistrationPath
		}
		if refresh || dcr {
			grants = append(grants, "refresh_token")
			scopes = append(scopes, incomingOfflineScope)
		}
		document = incomingAuthorizationMetadata{
			Issuer:                h.origin,
			AuthorizationEndpoint: h.origin + incomingAuthorizationPath,
			TokenEndpoint:         h.origin + incomingTokenPath,
			RegistrationEndpoint:  registration,
			ResponseTypes:         []string{"code"},
			ResponseModes:         []string{"query"},
			GrantTypes:            grants,
			Scopes:                scopes,
			TokenAuthMethods:      []string{"none"},
			ChallengeMethods:      []string{"S256"},
			IssuerInResponse:      true,
			CIMD:                  cimd,
		}
	} else {
		resourcePath := strings.TrimPrefix(path, incomingProtectedResourceMetadataPath)
		resource, ok := h.oauthResource(r.Context(), resourcePath)
		if !ok && dcr {
			resource, ok = h.dcrResource(r, resourcePath)
		}
		if ok {
			document = incomingResourceMetadata{
				Resource:             resource,
				AuthorizationServers: []string{h.origin},
				BearerMethods:        []string{"header"},
			}
		}
	}
	if document == nil {
		http.NotFound(w, r)
		return true
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(document)
	return true
}

// IsIncomingOAuthEndpoint reports which paths belong to the OAuth protocol handlers.
func IsIncomingOAuthEndpoint(path string) bool {
	return path == incomingTokenPath || IsIncomingOAuthRegistrationPath(path) || isIncomingOAuthDiscoveryPath(path)
}

// IsIncomingOAuthRegistrationPath identifies the registration route before URL cleanup.
func IsIncomingOAuthRegistrationPath(path string) bool { return path == incomingRegistrationPath }

func isIncomingOAuthDiscoveryPath(path string) bool {
	return path == incomingAuthorizationMetadataPath || path == incomingProtectedResourceMetadataPath ||
		strings.HasPrefix(path, incomingProtectedResourceMetadataPath+"/")
}

func (h *incomingHandler) unauthorized(w http.ResponseWriter, r *http.Request) {
	challenge := "Bearer"
	// The metadata resource must match the URL that produced the challenge.
	if r.URL.RawQuery == "" && !r.URL.ForceQuery {
		path := r.URL.EscapedPath()
		_, ok := h.oauthResource(r.Context(), path)
		if !ok {
			_, ok = h.dcrResource(r, path)
		}
		if ok {
			challenge += ` resource_metadata="` + h.origin + incomingProtectedResourceMetadataPath + path + `"`
		}
	}
	w.Header().Set("WWW-Authenticate", challenge)
	http.Error(w, "доступ закрыт", http.StatusUnauthorized)
}
