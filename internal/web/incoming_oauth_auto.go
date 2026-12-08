package web

import (
	"net/http"
	"net/url"
	"strings"

	"mcp-bridge/internal/core"
)

const incomingAutoContinuePath = "/oauth/authorize/continue"

func (a *App) incomingAutoAuthority(r *http.Request) bool {
	return r.Host == strings.TrimPrefix(a.config.PublicBaseURL, "https://")
}

func (a *App) incomingOAuthAvailable(r *http.Request) bool {
	oauth := a.config.IncomingOAuth
	if static, cimd, _ := oauth.IncomingOAuthModes(r.Context()); static || cimd {
		return true
	}
	_, err := oauth.AutoConsentRevision(r.Context(), "")
	return err == nil
}

func (a *App) autoAuthorizePurpose(csrf string) string {
	return "auto-login\x00" + a.config.PublicBaseURL + "\x00" + csrf
}

func validAutoAuthorizeQuery(params url.Values) bool {
	for key := range params {
		switch key {
		case "client_id", "redirect_uri", "resource", "response_type", "response_mode", "code_challenge", "code_challenge_method", "state", "scope":
		default:
			return false
		}
	}
	return true
}

func (a *App) authorizeAutoRequest(w http.ResponseWriter, r *http.Request, raw, session, revision string) {
	if !a.incomingAutoAuthority(r) {
		http.NotFound(w, r)
		return
	}
	params, ok := parseAuthorizeQuery(raw)
	q := incomingAuthorizeRequest(params)
	oauth := a.config.IncomingOAuth
	if !ok || !validAutoAuthorizeQuery(params) || authorizeRequestError(oauth, params, q) != "" ||
		!core.ValidIncomingCIMDClientURL(q.ClientID) || !core.ValidIncomingCIMDCallback(q.RedirectURI) {
		a.fail(w, r, core.ErrInvalid)
		return
	}
	var account core.Account
	if session != "" {
		// The login POST already rotated its session cookie.
		var err error
		account, err = a.db.Session(r.Context(), session)
		if err != nil {
			a.fail(w, r, err)
			return
		}
	} else if logged, ok := a.CurrentAccount(r); ok {
		account, session = logged, a.cookie(r, "bridge_session")
	}
	if session == "" {
		csrf := a.ensureCSRF(w, r)
		token := a.sealAuthorizePurpose(raw, a.autoAuthorizePurpose(csrf), revision)
		a.loginPage(w, r, http.StatusOK, authForm{Next: "/", OAuthContinuation: token}, csrf, "")
		return
	}
	token, err := oauth.PrepareAutoConsent(r.Context(), session, q, revision)
	if err != nil {
		a.fail(w, r, err)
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
		a.fail(w, r, core.ErrDenied)
		return
	}
	if r.URL.RawQuery != "" || r.URL.ForceQuery || len(r.PostForm) != 2 ||
		len(r.PostForm["csrf"]) != 1 || len(r.PostForm["oauth_continue"]) != 1 {
		a.fail(w, r, core.ErrInvalid)
		return
	}
	handle, err := oauth.ContinueAutoConsent(r.Context(), a.cookie(r, "bridge_session"), r.PostForm.Get("oauth_continue"))
	if err != nil {
		a.fail(w, r, err)
		return
	}
	incomingOAuthLocation(w, incomingConsentPath+handle)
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
