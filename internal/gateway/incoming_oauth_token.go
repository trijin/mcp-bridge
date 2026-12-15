package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"mcp-bridge/internal/core"
)

const (
	incomingTokenBodyLimit = 16 << 10
	incomingMCPScope       = "mcp"
	incomingOfflineScope   = "offline_access"
)

type incomingTokenResponse struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int64  `json:"expires_in"`
	RefreshToken string `json:"refresh_token,omitempty"`
	Scope        string `json:"scope"`
}

type incomingTokenError struct {
	Error string `json:"error"`
}

func (b CoreBackend) redeemIncomingOAuthCode(ctx context.Context, exchange core.IncomingOAuthExchange) (core.IncomingOAuthTokens, error) {
	return b.IncomingOAuth.RedeemCodeWithRefresh(ctx, exchange)
}

func (b CoreBackend) refreshIncomingOAuth(ctx context.Context, refresh core.IncomingOAuthRefresh) (core.IncomingOAuthTokens, error) {
	return b.IncomingOAuth.Refresh(ctx, refresh)
}

func (b CoreBackend) incomingAutoOAuthTokenAvailable(ctx context.Context, origin string) bool {
	if !b.IncomingOAuth.AvailableOn(b.DB, origin) {
		return false
	}
	_, err := b.IncomingOAuth.AutoConsentRevision(ctx, "")
	return err == nil
}

func (b CoreBackend) incomingDCROAuthTokenAvailable(ctx context.Context, origin string) bool {
	if !b.IncomingOAuth.AvailableOn(b.DB, origin) {
		return false
	}
	enabled, err := b.IncomingOAuth.IncomingDCREnabled(ctx)
	return err == nil && enabled
}

func (b CoreBackend) incomingDCRTokenClient(id string) bool {
	return core.IsIncomingDCRClientID(id) && !b.IncomingOAuth.HasStaticClient(id)
}

func (h *incomingHandler) serveOAuthToken(w http.ResponseWriter, r *http.Request) bool {
	if r.URL.Path != incomingTokenPath {
		return false
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	backend, ok := h.backend.(interface {
		redeemIncomingOAuthCode(context.Context, core.IncomingOAuthExchange) (core.IncomingOAuthTokens, error)
		refreshIncomingOAuth(context.Context, core.IncomingOAuthRefresh) (core.IncomingOAuthTokens, error)
	})
	if !ok || r.URL.EscapedPath() != incomingTokenPath || r.URL.ForceQuery || r.URL.RawQuery != "" {
		http.NotFound(w, r)
		return true
	}
	dcr, supportsDCR := h.backend.(interface {
		incomingDCROAuthTokenAvailable(context.Context, string) bool
		incomingDCRTokenClient(string) bool
	})
	dcrEnabled := supportsDCR && dcr.incomingDCROAuthTokenAvailable(r.Context(), h.origin)
	dcrAuthority := r.Host == strings.TrimPrefix(h.origin, "https://") && r.URL.User == nil &&
		(!r.URL.IsAbs() || r.URL.Scheme+"://"+r.URL.Host == h.origin)
	if _, enabled := h.oauthResource(r.Context(), "/mcp"); !enabled && !(dcrEnabled && dcrAuthority) {
		auto, ok := h.backend.(interface {
			incomingAutoOAuthTokenAvailable(context.Context, string) bool
		})
		if !ok || !auto.incomingAutoOAuthTokenAvailable(r.Context(), h.origin) {
			http.NotFound(w, r)
			return true
		}
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeIncomingTokenJSON(w, http.StatusMethodNotAllowed, incomingTokenError{"invalid_request"})
		return true
	}

	form := parseIncomingTokenForm(w, r)
	if form == nil {
		writeIncomingTokenJSON(w, http.StatusBadRequest, incomingTokenError{"invalid_request"})
		return true
	}
	if rejectIncomingTokenCredentials(w, r, form) {
		return true
	}
	grantType, clientID, resource := form.Get("grant_type"), form.Get("client_id"), form.Get("resource")
	if supportsDCR && !dcrAuthority && dcr.incomingDCRTokenClient(clientID) {
		http.NotFound(w, r)
		return true
	}
	var token core.IncomingOAuthTokens
	var err error
	scope := form.Get("scope")
	switch grantType {
	case "":
		writeIncomingTokenJSON(w, http.StatusBadRequest, incomingTokenError{"invalid_request"})
		return true
	case "authorization_code":
		code, redirectURI, verifier := form.Get("code"), form.Get("redirect_uri"), form.Get("code_verifier")
		if clientID == "" || resource == "" || code == "" || redirectURI == "" || verifier == "" {
			writeIncomingTokenJSON(w, http.StatusBadRequest, incomingTokenError{"invalid_request"})
			return true
		}
		token, err = backend.redeemIncomingOAuthCode(r.Context(), core.IncomingOAuthExchange{
			Code: code, ClientID: clientID, RedirectURI: redirectURI, Resource: resource, Verifier: verifier,
		})
	case "refresh_token":
		refreshToken := form.Get("refresh_token")
		if clientID == "" || resource == "" || refreshToken == "" {
			writeIncomingTokenJSON(w, http.StatusBadRequest, incomingTokenError{"invalid_request"})
			return true
		}
		// Every refresh family carries only local MCP access and the ability
		// to rotate. Its live tool policy is independent of these scopes.
		switch scope {
		case "", incomingMCPScope, incomingMCPScope + " " + incomingOfflineScope, incomingOfflineScope + " " + incomingMCPScope:
		default:
			writeIncomingTokenJSON(w, http.StatusBadRequest, incomingTokenError{"invalid_scope"})
			return true
		}
		token, err = backend.refreshIncomingOAuth(r.Context(), core.IncomingOAuthRefresh{
			RefreshToken: refreshToken, ClientID: clientID, Resource: resource,
		})
	default:
		writeIncomingTokenJSON(w, http.StatusBadRequest, incomingTokenError{"unsupported_grant_type"})
		return true
	}
	switch {
	case errors.Is(err, core.ErrIncomingAutoCIMDBusy):
		writeIncomingTokenJSON(w, http.StatusServiceUnavailable, incomingTokenError{"temporarily_unavailable"})
	case errors.Is(err, core.ErrIncomingOAuthClient):
		writeIncomingTokenJSON(w, http.StatusBadRequest, incomingTokenError{"invalid_client"})
	case errors.Is(err, core.ErrDenied):
		writeIncomingTokenJSON(w, http.StatusBadRequest, incomingTokenError{"invalid_grant"})
	case err != nil:
		writeIncomingTokenJSON(w, http.StatusInternalServerError, incomingTokenError{"server_error"})
	default:
		grantedScope := incomingMCPScope
		if token.RefreshToken != "" && (grantType != "refresh_token" || scope != incomingMCPScope) {
			grantedScope += " " + incomingOfflineScope
		}
		writeIncomingTokenJSON(w, http.StatusOK, incomingTokenResponse{
			AccessToken:  token.AccessToken,
			TokenType:    "Bearer",
			ExpiresIn:    int64(max(0, time.Until(token.ExpiresAt)/time.Second)),
			RefreshToken: token.RefreshToken,
			Scope:        grantedScope,
		})
	}
	return true
}

func parseIncomingTokenForm(w http.ResponseWriter, r *http.Request) url.Values {
	mediaType, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if len(r.Header.Values("Content-Type")) != 1 || err != nil || mediaType != "application/x-www-form-urlencoded" ||
		(params["charset"] != "" && !strings.EqualFold(params["charset"], "utf-8")) || r.ContentLength > incomingTokenBodyLimit {
		return nil
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, incomingTokenBodyLimit))
	if err != nil {
		return nil
	}
	form, err := url.ParseQuery(string(body))
	if err != nil {
		return nil
	}
	for key, values := range form {
		if len(values) != 1 || !utf8.ValidString(key) || !utf8.ValidString(values[0]) {
			return nil
		}
	}
	return form
}

func rejectIncomingTokenCredentials(w http.ResponseWriter, r *http.Request, form url.Values) bool {
	authorization := r.Header.Values("Authorization")
	secret := form.Get("client_secret") != ""
	assertion := form.Get("client_assertion") != ""
	assertionType := form.Get("client_assertion_type") != ""
	switch {
	case len(authorization) > 1 || assertion != assertionType || secret && assertion || len(authorization) != 0 && (secret || assertion):
		writeIncomingTokenJSON(w, http.StatusBadRequest, incomingTokenError{"invalid_request"})
	case secret || assertion:
		writeIncomingTokenJSON(w, http.StatusBadRequest, incomingTokenError{"invalid_client"})
	case len(authorization) == 1:
		scheme, credential, _ := strings.Cut(authorization[0], " ")
		credential = strings.TrimLeft(credential, " ")
		if credential == "" || strings.ContainsAny(credential, " \t,") {
			writeIncomingTokenJSON(w, http.StatusBadRequest, incomingTokenError{"invalid_request"})
			return true
		}
		// Return constant challenges for recognizable attempts without reflecting credentials.
		switch {
		case strings.EqualFold(scheme, "Basic"):
			w.Header().Set("WWW-Authenticate", `Basic realm="oauth/token"`)
		case strings.EqualFold(scheme, "Bearer"):
			w.Header().Set("WWW-Authenticate", "Bearer")
		default:
			writeIncomingTokenJSON(w, http.StatusBadRequest, incomingTokenError{"invalid_request"})
			return true
		}
		writeIncomingTokenJSON(w, http.StatusUnauthorized, incomingTokenError{"invalid_client"})
	default:
		return false
	}
	return true
}

func writeIncomingTokenJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}
