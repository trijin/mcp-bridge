package web

import (
	"errors"
	"net/http"
	"net/url"
	"strings"

	"mcp-bridge/internal/core"
)

const incomingAutoContinuePath = "/oauth/authorize/continue"

func (a *App) incomingAutoAuthority(r *http.Request) bool {
	return r.Host == strings.TrimPrefix(a.config.PublicBaseURL, "https://")
}

func (a *App) incomingDCRAuthority(r *http.Request) bool {
	return a.incomingAutoAuthority(r) && r.URL.User == nil &&
		(!r.URL.IsAbs() || r.URL.Scheme+"://"+r.URL.Host == a.config.PublicBaseURL)
}

func (a *App) incomingOAuthAvailable(r *http.Request) bool {
	oauth := a.config.IncomingOAuth
	if static, cimd, _ := oauth.IncomingOAuthModes(r.Context()); static || cimd {
		return true
	}
	if enabled, err := oauth.IncomingDCREnabled(r.Context()); err == nil && enabled && a.incomingDCRAuthority(r) {
		return true
	}
	_, err := oauth.AutoConsentRevision(r.Context(), "")
	return err == nil
}

func (a *App) autoAuthorizePurpose(csrf string) string {
	return "auto-login\x00" + a.config.PublicBaseURL + "\x00" + csrf
}

func (a *App) authorizeAutoRequest(w http.ResponseWriter, r *http.Request, query authorizeQuery, session, revision string) {
	if !a.incomingAutoAuthority(r) {
		http.NotFound(w, r)
		return
	}
	if query.requestObject {
		a.failIncomingOAuth(w, r, core.ErrInvalid, oauthQueryError)
		return
	}
	q := incomingAuthorizeRequest(query.values)
	oauth := a.config.IncomingOAuth
	if _, diagnostic := authorizeRequestError(oauth, query.values, q); diagnostic != "" {
		a.failIncomingOAuth(w, r, core.ErrInvalid, diagnostic)
		return
	}
	if !core.ValidIncomingCIMDClientURL(q.ClientID) || !core.ValidIncomingCIMDCallback(q.RedirectURI) {
		a.failIncomingOAuth(w, r, core.ErrInvalid, oauthClientError)
		return
	}
	var account core.Account
	if session != "" {
		// The login POST already rotated its session cookie.
		var err error
		account, err = a.db.Session(r.Context(), session)
		if err != nil {
			a.failIncomingOAuth(w, r, err, oauthAccessError)
			return
		}
	} else if logged, ok := a.CurrentAccount(r); ok {
		account, session = logged, a.cookie(r, "bridge_session")
	}
	if session == "" {
		csrf := a.ensureCSRF(w, r)
		token := a.sealAuthorizePurpose(query.continuation, a.autoAuthorizePurpose(csrf), revision)
		a.loginPage(w, r, http.StatusOK, authForm{Next: "/", OAuthContinuation: token}, csrf, "")
		return
	}
	token, err := oauth.PrepareAutoConsent(r.Context(), session, q, revision)
	if err != nil {
		a.failIncomingOAuth(w, r, err, incomingOAuthFlowDiagnostic(err, oauthAccessError))
		return
	}
	var csrf string
	if r.Method == http.MethodPost {
		csrf = a.newCSRF(w)
	}
	client, _ := url.Parse(q.ClientID)
	a.render(w, r, http.StatusOK, "message", page{
		Title: "Проверка клиента MCP", Account: account, CSRF: csrf, OAuthContinue: token, OAuthHost: client.Host,
	})
}

func (a *App) incomingAutoContinue(w http.ResponseWriter, r *http.Request) {
	oauth := a.config.IncomingOAuth
	if _, err := oauth.AutoConsentRevision(r.Context(), ""); err != nil || !a.incomingAutoAuthority(r) ||
		r.URL.EscapedPath() != incomingAutoContinuePath || r.URL.User != nil ||
		(r.URL.IsAbs() && r.URL.Scheme+"://"+r.URL.Host != oauth.Origin()) {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if !sameOriginAutoPost(r, oauth.Origin()) {
		a.failIncomingOAuth(w, r, core.ErrDenied, oauthAccessError)
		return
	}
	if r.URL.RawQuery != "" || r.URL.ForceQuery || len(r.PostForm) != 2 ||
		len(r.PostForm["csrf"]) != 1 || len(r.PostForm["oauth_continue"]) != 1 {
		a.failIncomingOAuth(w, r, core.ErrInvalid, oauthContinuationError)
		return
	}
	handle, err := oauth.ContinueAutoConsent(r.Context(), a.cookie(r, "bridge_session"), r.PostForm.Get("oauth_continue"))
	if err != nil {
		a.failIncomingOAuth(w, r, err, incomingOAuthFlowDiagnostic(err, oauthContinuationError))
		return
	}
	incomingOAuthLocation(w, incomingConsentPath+handle)
}

func incomingOAuthFlowDiagnostic(err error, fallback oauthDiagnostic) oauthDiagnostic {
	switch {
	case errors.Is(err, core.ErrIncomingOAuthClient):
		return oauthClientError
	case errors.Is(err, core.ErrIncomingAutoCIMDBusy):
		return oauthMetadataError
	default:
		return fallback
	}
}

func sameOriginAutoPost(r *http.Request, origin string) bool {
	sites, origins := r.Header.Values("Sec-Fetch-Site"), r.Header.Values("Origin")
	if len(sites) > 1 || len(sites) == 1 && sites[0] != "same-origin" || len(origins) > 1 {
		return false
	}
	if len(origins) == 1 && origins[0] == origin {
		return true
	}
	// no-referrer may serialize the origin as null for a form navigation.
	return len(sites) == 1 && (len(origins) == 0 || origins[0] == "null")
}
