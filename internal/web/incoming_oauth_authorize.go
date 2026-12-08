package web

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"html/template"
	"net/http"
	"net/url"
	"strings"
	"time"

	"mcp-bridge/internal/core"
)

const (
	incomingAuthorizePath = "/oauth/authorize"
	incomingConsentPath   = "/oauth/consent/"
	maxAuthorizeQuery     = 16 << 10
	authorizeLoginTTL     = 10 * time.Minute
)

func validAuthorizeState(state string) bool {
	return len(state) <= 4096 && strings.IndexFunc(state, func(r rune) bool { return r < ' ' || r >= 127 }) < 0
}

func newAuthorizeSeal() (cipher.AEAD, error) {
	var key [32]byte
	rand.Read(key[:])
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}

func (a *App) sealAuthorize(raw, csrf, generation string) string {
	return a.sealAuthorizePurpose(raw, csrf, generation)
}

func (a *App) sealAuthorizePurpose(raw, purpose, generation string) string {
	payload := binary.BigEndian.AppendUint64(nil, uint64(time.Now().Add(authorizeLoginTTL).Unix()))
	sealed := a.authorizeSeal.Seal(nil, nil, append(payload, generation+"\n"+raw...), []byte(purpose))
	return base64.RawURLEncoding.EncodeToString(sealed)
}

func (a *App) openAuthorize(token, csrf string) (raw, generation string) {
	return a.openAuthorizePurpose(token, csrf)
}

func (a *App) openAuthorizePurpose(token, purpose string) (raw, generation string) {
	if a.authorizeSeal == nil || purpose == "" ||
		len(token) > base64.RawURLEncoding.EncodedLen(8+44+maxAuthorizeQuery+a.authorizeSeal.Overhead()) {
		return "", ""
	}
	value, err := base64.RawURLEncoding.Strict().DecodeString(token)
	if err != nil {
		return "", ""
	}
	payload, err := a.authorizeSeal.Open(nil, nil, value, []byte(purpose))
	if err != nil || len(payload) <= 8 || binary.BigEndian.Uint64(payload) <= uint64(time.Now().Unix()) {
		return "", ""
	}
	generation, raw, ok := strings.Cut(string(payload[8:]), "\n")
	if !ok || (generation != "" && len(generation) != 43) {
		return "", ""
	}
	return raw, generation
}

func (a *App) cabinetLogin(w http.ResponseWriter, r *http.Request) {
	const field = "oauth_continue"
	if !r.PostForm.Has(field) {
		a.login(w, r, "/")
		return
	}
	token := r.PostForm.Get(field)
	csrf := a.cookie(r, "bridge_csrf")
	raw, generation := a.openAuthorize(token, csrf)
	automatic := raw == ""
	if automatic {
		raw, generation = a.openAuthorizePurpose(token, a.autoAuthorizePurpose(csrf))
	}
	if len(r.PostForm[field]) != 1 || raw == "" {
		a.fail(w, r, core.ErrInvalid)
		return
	}
	if automatic && !a.incomingAutoAuthority(r) {
		http.NotFound(w, r)
		return
	}
	a.loginWithContinuation(w, r, authForm{Next: "/", OAuthContinuation: token}, func(session string) {
		if automatic {
			a.authorizeAutoRequest(w, r, raw, session, generation)
			return
		}
		a.authorizeRequest(w, r, raw, session, &generation)
	})
}

func (a *App) incomingAuthorize(w http.ResponseWriter, r *http.Request) {
	if r.URL.EscapedPath() != incomingAuthorizePath || r.URL.User != nil ||
		(r.URL.IsAbs() && r.URL.Scheme+"://"+r.URL.Host != a.config.PublicBaseURL) {
		http.NotFound(w, r)
		return
	}
	if !a.incomingOAuthAvailable(r) {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	a.authorizeRequest(w, r, r.URL.RawQuery, "", nil)
}

// authorizeRequest also resumes a validated request inside the login POST,
// using the just-issued session instead of adding another browser URL.
func (a *App) authorizeRequest(w http.ResponseWriter, r *http.Request, raw, session string, expected *string) {
	params, ok := parseAuthorizeQuery(raw)
	if !ok {
		a.fail(w, r, core.ErrInvalid)
		return
	}
	request := incomingAuthorizeRequest(params)
	oauth := a.config.IncomingOAuth
	if expected == nil {
		if revision, err := oauth.AutoConsentRevision(r.Context(), request.ClientID); err == nil {
			a.authorizeAutoRequest(w, r, raw, "", revision)
			return
		}
	}
	generation, err := oauth.BindAuthorization(r.Context(), request)
	if err != nil || expected != nil && *expected != generation {
		a.fail(w, r, core.ErrInvalid)
		return
	}
	request.CIMDGeneration = generation
	if code := authorizeRequestError(oauth, params, request); code != "" {
		a.failIncomingAuthorize(w, r, request, core.ErrInvalid, code)
		return
	}
	if session == "" {
		if _, loggedIn := a.CurrentAccount(r); loggedIn {
			session = a.cookie(r, "bridge_session")
		}
	}
	if session == "" {
		csrf := a.ensureCSRF(w, r)
		token := a.sealAuthorize(raw, csrf, generation)
		a.loginPage(w, r, http.StatusOK, authForm{Next: "/", OAuthContinuation: token}, csrf, "")
		return
	}
	handle, err := oauth.BeginConsent(r.Context(), session, request)
	if err != nil {
		if errors.Is(err, core.ErrIncomingOAuthClient) {
			a.fail(w, r, core.ErrInvalid)
			return
		}
		code := "server_error"
		if errors.Is(err, core.ErrDenied) {
			code = "access_denied"
		}
		a.failIncomingAuthorize(w, r, request, err, code)
		return
	}
	incomingOAuthLocation(w, incomingConsentPath+handle)
}

func incomingAuthorizeRequest(params url.Values) core.IncomingOAuthRequest {
	return core.IncomingOAuthRequest{
		ClientID: params.Get("client_id"), RedirectURI: params.Get("redirect_uri"), Resource: params.Get("resource"),
		Challenge: params.Get("code_challenge"), ChallengeMethod: params.Get("code_challenge_method"),
		State: params.Get("state"),
	}
}

func parseAuthorizeQuery(raw string) (url.Values, bool) {
	if len(raw) == 0 || len(raw) > maxAuthorizeQuery {
		return nil, false
	}
	params, err := url.ParseQuery(raw)
	if err != nil || params.Has("") {
		return nil, false
	}
	for _, values := range params {
		if len(values) != 1 {
			return nil, false
		}
	}
	return params, true
}

func authorizeRequestError(oauth *core.IncomingOAuth, params url.Values, request core.IncomingOAuthRequest) string {
	if !validAuthorizeState(request.State) {
		return "invalid_request"
	}
	mode := params.Get("response_mode")
	if params.Get("response_type") == "" || mode != "" && mode != "query" {
		return "invalid_request"
	}
	if params.Get("response_type") != "code" {
		return "unsupported_response_type"
	}
	if err := oauth.ValidateAuthorizationParameters(request); err != nil {
		if errors.Is(err, core.ErrInvalidOAuthResource) {
			return "invalid_target"
		}
		return "invalid_request"
	}
	if params.Get("scope") != "" {
		return "invalid_scope"
	}
	return ""
}

func (a *App) failIncomingAuthorize(w http.ResponseWriter, r *http.Request, request core.IncomingOAuthRequest, err error, code string) {
	if request.CIMDGeneration != "" {
		current, err := a.config.IncomingOAuth.BindAuthorization(r.Context(), request)
		if err != nil || current != request.CIMDGeneration {
			a.fail(w, r, core.ErrInvalid)
			return
		}
	}
	target := a.incomingOAuthCallback(request.RedirectURI, request.State, url.Values{"error": {code}})
	if r.Method == http.MethodGet {
		incomingOAuthLocation(w, target)
		return
	}
	status, message := describe(err)
	a.renderIncomingOAuthCallback(w, r, target, status, page{Title: "Авторизация OAuth не завершена", Error: message})
}

func (a *App) incomingOAuthCallback(target, state string, params url.Values) string {
	// The exact redirect has already been checked against the client catalog,
	// including its original query, lack of fragment and reserved keys.
	params.Set("iss", a.config.IncomingOAuth.Origin())
	if state != "" && validAuthorizeState(state) {
		params.Set("state", state)
	}
	_, query, hasQuery := strings.Cut(target, "?")
	if !hasQuery {
		target += "?"
	} else if query != "" {
		target += "&"
	}
	return target + params.Encode()
}

func (a *App) renderIncomingOAuthCallback(w http.ResponseWriter, r *http.Request, target string, status int, p page) {
	// The link starts a new navigation after the cabinet's form submission.
	// Chromium applies form-action 'self' across server redirects of a form.
	u, err := url.Parse(target)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	// Escape HTML without normalizing the registered URI's path or query.
	p.OAuthCallbackHref = template.HTMLAttr(`href="` + template.HTMLEscapeString(target) + `"`)
	p.OAuthHost = u.Host
	a.render(w, r, status, "message", p)
}

func incomingOAuthLocation(w http.ResponseWriter, target string) {
	w.Header().Set("Location", target)
	w.WriteHeader(http.StatusSeeOther)
}
