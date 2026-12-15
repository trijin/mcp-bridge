package web

import (
	"bytes"
	"context"
	"crypto/cipher"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/base64"
	"errors"

	"html/template"
	"io/fs"
	"net/http"
	"net/url"
	"path"
	"strings"

	"mcp-bridge/internal/core"
	"mcp-bridge/internal/gateway"
)

//go:embed templates/base.html templates/home.html templates/auth.html templates/admin.html templates/admin_cimd.html templates/admin_dcr.html templates/invite.html templates/secret.html templates/message.html templates/upstream.html templates/upstreams.html templates/grant.html templates/grants.html templates/policy.html templates/notifications.html templates/channel.html templates/inbox.html templates/debug.html templates/incoming_oauth_consent.html templates/incoming_oauth_grant.html static/bridge.css static/incoming_oauth_consent.js
var webFiles embed.FS

type Config struct {
	PublicBaseURL string
	Refresh       func(context.Context, string, string) error
	IncomingOAuth *core.IncomingOAuth
	IncomingCIMD  IncomingCIMDOperator
	UpstreamOAuth *gateway.UpstreamOAuthFlow
}

type App struct {
	db            *core.Core
	config        Config
	mux           *http.ServeMux
	views         map[string]*template.Template
	secure        bool
	csrfOrigin    http.CrossOriginProtection
	upstreamOAuth upstreamOAuthFlow
	outboundCIMD  *gateway.OutboundCIMD
	authorizeSeal cipher.AEAD
}

type page struct {
	Title, Section, CSRF, Error               string
	OAuthURL, OAuthHost, OAuthCallbackMessage string
	OAuthCallbackHref                         template.HTMLAttr
	OAuthContinue                             string
	OAuthErrorCode                            oauthDiagnostic
	Account                                   core.Account
	Data                                      any
}

func New(db *core.Core, cfg Config) (*App, error) {
	a, err := newApp(db, cfg)
	if err != nil {
		return nil, err
	}
	a.mountAccounts(a.cabinetLogin)
	a.mountUpstreams()
	if a.secure {
		flow := cfg.UpstreamOAuth
		if flow == nil {
			flow = gateway.NewUpstreamOAuthFlow(gateway.CoreBackend{DB: db}, a.config.PublicBaseURL)
		}
		a.upstreamOAuth, a.outboundCIMD = flow, flow.CIMD()
		a.mountUpstreamOAuth()
	}
	a.mountGrants()
	a.mountNotifications()
	return a, nil
}

func newApp(db *core.Core, cfg Config) (*App, error) {
	base, err := url.Parse(cfg.PublicBaseURL)
	if err != nil || base.Hostname() == "" || base.User != nil ||
		(base.Scheme != "http" && base.Scheme != "https") ||
		(base.Path != "" && base.Path != "/") || base.RawPath != "" ||
		base.RawQuery != "" || base.ForceQuery || base.Fragment != "" ||
		strings.Contains(cfg.PublicBaseURL, "#") {
		return nil, errors.New("web: public base URL must be an HTTP or HTTPS origin")
	}
	cfg.PublicBaseURL = strings.TrimSuffix(base.String(), "/")
	a := &App{db: db, config: cfg, mux: http.NewServeMux(), views: make(map[string]*template.Template), secure: base.Scheme == "https"}
	if cfg.IncomingOAuth != nil {
		if !a.secure || cfg.IncomingOAuth.Origin() != cfg.PublicBaseURL {
			return nil, errors.New("web: incoming OAuth requires the same canonical HTTPS origin as the cabinet")
		}
		if !cfg.IncomingOAuth.BoundTo(db) {
			return nil, errors.New("web: incoming OAuth must use the cabinet database")
		}
		if cfg.IncomingOAuth.AvailableOn(db, cfg.PublicBaseURL) {
			a.authorizeSeal, err = newAuthorizeSeal()
			if err != nil {
				return nil, err
			}
		}
	}
	if err := a.csrfOrigin.AddTrustedOrigin(cfg.PublicBaseURL); err != nil {
		return nil, err
	}
	for _, name := range []string{"home", "auth", "admin", "admin_cimd", "admin_dcr", "invite", "secret", "message", "upstreams", "upstream", "grants", "grant", "policy", "notifications", "channel", "inbox", "debug", "incoming_oauth_consent", "incoming_oauth_grant"} {
		a.views[name], err = template.ParseFS(webFiles, "templates/base.html", "templates/"+name+".html")
		if err != nil {
			return nil, err
		}
	}
	static, err := fs.Sub(webFiles, "static")
	if err != nil {
		return nil, err
	}
	a.mux.Handle("GET /static/bridge.css", http.StripPrefix("/static/", http.FileServerFS(static)))
	if a.authorizeSeal != nil {
		a.mux.Handle("GET /static/incoming_oauth_consent.js", http.StripPrefix("/static/", http.FileServerFS(static)))
	}
	return a, nil
}

func (a *App) mountAccounts(login http.HandlerFunc) {
	a.mux.HandleFunc("GET /{$}", a.home)
	a.mux.HandleFunc("GET /login", login)
	a.mux.HandleFunc("POST /login", login)
	a.mux.HandleFunc("POST /logout", a.logout)
	a.mux.HandleFunc("GET /register", a.register)
	a.mux.HandleFunc("POST /register", a.register)
	a.mux.HandleFunc("GET /invite", a.member(a.invite))
	a.mux.HandleFunc("POST /invite", a.member(a.invite))
	a.mux.HandleFunc("GET /admin", a.admin(a.adminPage))
	a.mux.HandleFunc("POST /admin/settings", a.admin(a.adminSettings))
	a.mux.HandleFunc("POST /admin/accounts", a.admin(a.adminCreate))
	a.mux.HandleFunc("POST /admin/accounts/{id}", a.admin(a.adminManage))
	a.mux.HandleFunc("GET /admin/cimd", a.admin(a.adminCIMDPage))
	a.mux.HandleFunc("POST /admin/cimd", a.admin(a.adminCIMDAction))
	a.mux.HandleFunc("GET "+IncomingDCRAdminPath, a.admin(a.adminDCRPage))
	a.mux.HandleFunc("POST "+IncomingDCRAdminPath, a.admin(a.adminDCRAction))
}

func (a *App) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; script-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
	if r.URL.Path == IncomingDCRAdminPath && !a.canonicalIncomingDCRAdmin(r) {
		http.NotFound(w, r)
		return
	}
	if a.authorizeSeal != nil && path.Clean(r.URL.Path) == incomingAuthorizePath {
		a.incomingAuthorize(w, r)
		return
	}
	var consentHandle string
	if a.authorizeSeal != nil && (strings.HasPrefix(r.URL.Path, incomingConsentPath) ||
		strings.HasPrefix(path.Clean(r.URL.Path), incomingConsentPath)) {
		var valid bool
		consentHandle, valid = incomingConsentHandle(r, a.config.PublicBaseURL)
		if !valid {
			http.NotFound(w, r)
			return
		}
	}
	if r.Method == http.MethodPost {
		oauthForm := a.authorizeSeal != nil && (consentHandle != "" || r.URL.EscapedPath() == incomingAutoContinuePath)
		if err := a.csrfOrigin.Check(r); err != nil {
			http.Error(w, "Форма отправлена с другого сайта.", http.StatusForbidden)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 256<<10)
		if err := r.ParseForm(); err != nil {
			var tooLarge *http.MaxBytesError
			if errors.As(err, &tooLarge) {
				http.Error(w, "Форма превышает допустимый размер.", http.StatusRequestEntityTooLarge)
				return
			}
			if oauthForm {
				a.failIncomingOAuth(w, r, core.ErrInvalid, oauthQueryError)
			} else {
				a.fail(w, r, core.ErrInvalid)
			}
			return
		}
		csrf := a.cookie(r, "bridge_csrf")
		if csrf == "" || subtle.ConstantTimeCompare([]byte(csrf), []byte(r.PostForm.Get("csrf"))) != 1 {
			p := page{Title: "Форма устарела", Error: "Обновите страницу и отправьте форму снова."}
			oauthLogin := a.authorizeSeal != nil && r.URL.EscapedPath() == "/login" && r.PostForm.Has("oauth_continue")
			if oauthForm || oauthLogin {
				p.OAuthErrorCode = oauthContinuationError
			}
			a.render(w, r, http.StatusForbidden, "message", p)
			return
		}
	}
	if consentHandle != "" {
		a.incomingConsent(w, r, consentHandle)
		return
	}
	if a.authorizeSeal != nil && path.Clean(r.URL.Path) == incomingAutoContinuePath {
		a.incomingAutoContinue(w, r)
		return
	}
	a.mux.ServeHTTP(w, r)
}

func (a *App) render(w http.ResponseWriter, r *http.Request, status int, name string, p page) {
	if p.CSRF == "" {
		p.CSRF = a.ensureCSRF(w, r)
	}
	var output bytes.Buffer
	if err := a.views[name].ExecuteTemplate(&output, "base", p); err != nil {
		http.Error(w, "Не удалось показать страницу", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = output.WriteTo(w)
}

func (a *App) ensureCSRF(w http.ResponseWriter, r *http.Request) string {
	if existing := a.cookie(r, "bridge_csrf"); existing != "" {
		return existing
	}
	return a.newCSRF(w)
}

func (a *App) newCSRF(w http.ResponseWriter) string {
	var token [32]byte
	rand.Read(token[:])
	csrf := base64.RawURLEncoding.EncodeToString(token[:])
	a.setCookie(w, "bridge_csrf", csrf, 0)
	return csrf
}

func (a *App) cookieName(name string) string {
	if a.secure {
		return "__Host-" + name
	}
	return name
}

func (a *App) cookie(r *http.Request, name string) string {
	c, err := r.Cookie(a.cookieName(name))
	if err != nil {
		return ""
	}
	return c.Value
}

func (a *App) setCookie(w http.ResponseWriter, name, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name: a.cookieName(name), Value: value, Path: "/", HttpOnly: true,
		Secure: a.secure, SameSite: http.SameSiteLaxMode,
		MaxAge: maxAge,
	})
}

func (a *App) CurrentAccount(r *http.Request) (core.Account, bool) {
	token := a.cookie(r, "bridge_session")
	if token == "" {
		return core.Account{}, false
	}
	account, err := a.db.Session(r.Context(), token)
	return account, err == nil
}

type accountHandler func(http.ResponseWriter, *http.Request, core.Account)

func (a *App) member(next accountHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		account, ok := a.CurrentAccount(r)
		if !ok {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		next(w, r, account)
	}
}

func (a *App) admin(next accountHandler) http.HandlerFunc {
	return a.member(func(w http.ResponseWriter, r *http.Request, account core.Account) {
		if !account.Admin {
			a.fail(w, r, core.ErrDenied)
			return
		}
		next(w, r, account)
	})
}

func (a *App) fail(w http.ResponseWriter, r *http.Request, err error) {
	status, message := describe(err)
	account, _ := a.CurrentAccount(r)
	a.render(w, r, status, "message", page{Title: "Действие не выполнено", Error: message, Account: account})
}

func describe(err error) (int, string) {
	switch {
	case errors.Is(err, core.ErrDenied):
		return http.StatusForbidden, "У вас нет доступа к этому действию или оно запрещено настройками экземпляра."
	case errors.Is(err, core.ErrNotFound):
		return http.StatusNotFound, "Запись не найдена."
	case errors.Is(err, core.ErrInvalid):
		return http.StatusBadRequest, "Проверьте заполнение полей."
	case errors.Is(err, core.ErrConflict):
		return http.StatusConflict, "Эта запись уже существует или была изменена."
	default:
		return http.StatusInternalServerError, "Произошла ошибка. Попробуйте ещё раз."
	}
}
