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

type oauthDiagnostic string

const (
	oauthQueryError        oauthDiagnostic = "OAUTH_QUERY"
	oauthClientError       oauthDiagnostic = "OAUTH_CLIENT"
	oauthResponseError     oauthDiagnostic = "OAUTH_RESPONSE"
	oauthResourceError     oauthDiagnostic = "OAUTH_RESOURCE"
	oauthPKCEError         oauthDiagnostic = "OAUTH_PKCE"
	oauthStateError        oauthDiagnostic = "OAUTH_STATE"
	oauthScopeError        oauthDiagnostic = "OAUTH_SCOPE"
	oauthContinuationError oauthDiagnostic = "OAUTH_CONTINUE"
	oauthAccessError       oauthDiagnostic = "OAUTH_ACCESS"
	oauthMetadataError     oauthDiagnostic = "OAUTH_METADATA"
)

type authorizeQuery struct {
	values        url.Values
	continuation  string
	requestObject bool
}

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
	if core.IsIncomingDCRClientID(generation) {
		return a.sealAuthorizePurpose(raw, a.dcrAuthorizePurpose(csrf), generation)
	}
	return a.sealAuthorizePurpose(raw, csrf, generation)
}

func (a *App) sealAuthorizePurpose(raw, purpose, generation string) string {
	payload := binary.BigEndian.AppendUint64(nil, uint64(time.Now().Add(authorizeLoginTTL).Unix()))
	sealed := a.authorizeSeal.Seal(nil, nil, append(payload, generation+"\n"+raw...), []byte(purpose))
	return base64.RawURLEncoding.EncodeToString(sealed)
}

func (a *App) openAuthorize(token, csrf string) (raw, generation string) {
	if csrf == "" {
		return "", ""
	}
	raw, generation = a.openAuthorizePurpose(token, csrf)
	if raw != "" && !core.IsIncomingDCRClientID(generation) {
		return raw, generation
	}
	raw, generation = a.openAuthorizePurpose(token, a.dcrAuthorizePurpose(csrf))
	if !core.IsIncomingDCRClientID(generation) {
		return "", ""
	}
	return raw, generation
}

func (a *App) dcrAuthorizePurpose(csrf string) string {
	return "dcr-login\x00" + a.config.PublicBaseURL + "\x00" + csrf
}

func (a *App) openAuthorizePurpose(token, purpose string) (raw, generation string) {
	if a.authorizeSeal == nil || purpose == "" ||
		len(token) > base64.RawURLEncoding.EncodedLen(8+core.IncomingDCRClientIDLength+1+maxAuthorizeQuery+a.authorizeSeal.Overhead()) {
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
	if !ok || len(raw) > maxAuthorizeQuery ||
		(generation != "" && len(generation) != 43 && !core.IsIncomingDCRClientID(generation)) {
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
	query, ok := parseAuthorizeQuery(raw)
	if len(r.PostForm[field]) != 1 || !ok {
		a.failIncomingOAuth(w, r, core.ErrInvalid, oauthContinuationError)
		return
	}
	if automatic && !a.incomingAutoAuthority(r) || core.IsIncomingDCRClientID(generation) && !a.incomingDCRAuthority(r) {
		http.NotFound(w, r)
		return
	}
	a.loginWithContinuation(w, r, authForm{Next: "/", OAuthContinuation: token}, func(session string) {
		if automatic {
			a.authorizeAutoRequest(w, r, query, session, generation)
			return
		}
		a.authorizeRequest(w, r, query, session, &generation)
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
	query, ok := parseAuthorizeQuery(r.URL.RawQuery)
	if !ok {
		a.failIncomingOAuth(w, r, core.ErrInvalid, oauthQueryError)
		return
	}
	a.authorizeRequest(w, r, query, "", nil)
}

// authorizeRequest also resumes a validated request inside the login POST,
// using the just-issued session instead of adding another browser URL.
func (a *App) authorizeRequest(w http.ResponseWriter, r *http.Request, query authorizeQuery, session string, expected *string) {
	request := incomingAuthorizeRequest(query.values)
	oauth := a.config.IncomingOAuth
	if expected == nil {
		if revision, err := oauth.AutoConsentRevision(r.Context(), request.ClientID); err == nil {
			a.authorizeAutoRequest(w, r, query, "", revision)
			return
		}
	}
	generation, err := oauth.BindAuthorization(r.Context(), request)
	if err != nil || expected != nil && *expected != generation {
		a.failIncomingOAuth(w, r, core.ErrInvalid, oauthClientError)
		return
	}
	if core.IsIncomingDCRClientID(generation) {
		if !a.incomingDCRAuthority(r) {
			http.NotFound(w, r)
			return
		}
		request.DCR = &core.IncomingDCRBinding{Issuer: oauth.Origin(), ClientID: generation}
	} else {
		request.CIMDGeneration = generation
	}
	if wireCode, diagnostic := authorizeRequestError(oauth, query.values, request); wireCode != "" {
		a.failIncomingAuthorize(w, r, request, core.ErrInvalid, wireCode, diagnostic)
		return
	}
	if session == "" {
		if _, loggedIn := a.CurrentAccount(r); loggedIn {
			session = a.cookie(r, "bridge_session")
		}
	}
	if session == "" {
		csrf := a.ensureCSRF(w, r)
		token := a.sealAuthorize(query.continuation, csrf, generation)
		a.loginPage(w, r, http.StatusOK, authForm{Next: "/", OAuthContinuation: token}, csrf, "")
		return
	}
	handle, err := oauth.BeginConsent(r.Context(), session, request)
	if err != nil {
		if errors.Is(err, core.ErrIncomingOAuthClient) {
			a.failIncomingOAuth(w, r, core.ErrInvalid, oauthClientError)
			return
		}
		code := "server_error"
		if errors.Is(err, core.ErrDenied) {
			code = "access_denied"
		}
		a.failIncomingAuthorize(w, r, request, err, code, oauthAccessError)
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

func parseAuthorizeQuery(raw string) (authorizeQuery, bool) {
	if len(raw) == 0 || len(raw) > maxAuthorizeQuery {
		return authorizeQuery{}, false
	}
	params, err := url.ParseQuery(raw)
	if err != nil || params.Has("") {
		return authorizeQuery{}, false
	}
	for _, values := range params {
		if len(values) != 1 {
			return authorizeQuery{}, false
		}
	}
	// Ignore unrecognized fields only after validating the original query.
	// Preserve the supported fields' encoding so sealing cannot increase its size.
	query := authorizeQuery{values: params, requestObject: params.Has("request") || params.Has("request_uri")}
	var known []string
	for pair := range strings.SplitSeq(raw, "&") {
		field, _, _ := strings.Cut(pair, "=")
		name, _ := url.QueryUnescape(field)
		switch name {
		case "client_id", "redirect_uri", "resource", "response_type", "response_mode", "code_challenge", "code_challenge_method", "state", "scope":
			known = append(known, pair)
		default:
			delete(params, name)
		}
	}
	query.continuation = strings.Join(known, "&")
	return query, true
}

func authorizeRequestError(oauth *core.IncomingOAuth, params url.Values, request core.IncomingOAuthRequest) (string, oauthDiagnostic) {
	if !validAuthorizeState(request.State) {
		return "invalid_request", oauthStateError
	}
	mode := params.Get("response_mode")
	if params.Get("response_type") == "" || mode != "" && mode != "query" {
		return "invalid_request", oauthResponseError
	}
	if params.Get("response_type") != "code" {
		return "unsupported_response_type", oauthResponseError
	}
	if err := oauth.ValidateAuthorizationParameters(request); err != nil {
		if errors.Is(err, core.ErrInvalidOAuthResource) {
			return "invalid_target", oauthResourceError
		}
		return "invalid_request", oauthPKCEError
	}
	if !validAuthorizeScope(params.Get("scope")) {
		return "invalid_scope", oauthScopeError
	}
	return "", ""
}

// RFC 6749 §3.3 uses space-delimited ASCII tokens. The request never
// determines tool permissions, which come from the consent or link policy.
func validAuthorizeScope(scope string) bool {
	if scope == "" {
		return true
	}
	for token := range strings.SplitSeq(scope, " ") {
		if token == "" || strings.ContainsFunc(token, func(r rune) bool {
			return r < '!' || r > '~' || r == '"' || r == '\\'
		}) {
			return false
		}
	}
	return true
}

func (a *App) failIncomingOAuth(w http.ResponseWriter, r *http.Request, err error, code oauthDiagnostic) {
	status, message := describe(err)
	account, _ := a.CurrentAccount(r)
	a.render(w, r, status, "message", page{Title: "Действие не выполнено", Error: message, Account: account, OAuthErrorCode: code})
}

func (a *App) failIncomingAuthorize(w http.ResponseWriter, r *http.Request, request core.IncomingOAuthRequest, err error, code string, diagnostic oauthDiagnostic) {
	if request.CIMDGeneration != "" || request.DCR != nil {
		current, err := a.config.IncomingOAuth.BindAuthorization(r.Context(), request)
		expected := request.CIMDGeneration
		if request.DCR != nil {
			expected = request.DCR.ClientID
		}
		if err != nil || current != expected {
			a.failIncomingOAuth(w, r, core.ErrInvalid, oauthClientError)
			return
		}
	}
	target := a.incomingOAuthCallback(request.RedirectURI, request.State, url.Values{"error": {code}})
	if r.Method == http.MethodGet {
		incomingOAuthLocation(w, target)
		return
	}
	status, message := describe(err)
	a.renderIncomingOAuthCallback(w, r, target, status, page{Title: "Авторизация OAuth не завершена", Error: message, OAuthErrorCode: diagnostic})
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
