package web

import (
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"mcp-bridge/internal/core"
)

type authForm struct {
	Mode, Login, Next, Ticket                         string
	OAuthContinuation                                 string
	CanRegister, ShowTicket, Initial, BootstrapSecret bool
}

func (a *App) home(w http.ResponseWriter, r *http.Request) {
	account, ok := a.CurrentAccount(r)
	if !ok {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	settings, err := a.db.Settings(r.Context())
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.render(w, r, http.StatusOK, "home", page{Title: "Кабинет", Section: "home", Account: account, Data: canInvite(account, settings)})
}

func (a *App) registrationForm(r *http.Request) (authForm, error) {
	form := authForm{Mode: "register"}
	pending, requiresSecret, err := a.db.InitialRegistration(r.Context())
	if err != nil {
		return form, err
	}
	if pending {
		form.CanRegister = true
		form.Initial = true
		form.ShowTicket = requiresSecret
		form.BootstrapSecret = requiresSecret
		return form, nil
	}
	settings, err := a.db.Settings(r.Context())
	if err != nil {
		return form, err
	}
	form.ShowTicket = settings.Registration == "admin-invite" || settings.Registration == "user-invite"
	form.CanRegister = form.ShowTicket || settings.Registration == "open"
	return form, nil
}

func (a *App) login(w http.ResponseWriter, r *http.Request, next string) {
	a.loginWithContinuation(w, r, authForm{Next: next}, nil)
}

func (a *App) loginWithContinuation(w http.ResponseWriter, r *http.Request, form authForm, resume func(string)) {
	next := form.Next
	if r.Method != http.MethodPost {
		if _, ok := a.CurrentAccount(r); ok {
			http.Redirect(w, r, next, http.StatusSeeOther)
			return
		}
		a.loginPage(w, r, http.StatusOK, form, "", "")
		return
	}
	login := strings.TrimSpace(r.PostForm.Get("login"))
	form.Login = login
	token, err := a.db.Login(r.Context(), login, r.PostForm.Get("password"))
	if errors.Is(err, core.ErrDenied) {
		a.loginPage(w, r, http.StatusUnauthorized, form, "", "Проверьте логин и пароль.")
		return
	}
	if err != nil {
		a.fail(w, r, err)
		return
	}
	if prior := a.cookie(r, "bridge_session"); prior != "" {
		if err := a.db.Logout(r.Context(), prior); err != nil {
			// The browser has not received the new session.
			_ = a.db.Logout(r.Context(), token)
			a.fail(w, r, err)
			return
		}
	}
	a.setCookie(w, "bridge_session", token, 0)
	a.setCookie(w, "bridge_csrf", "", -1)
	if resume != nil {
		resume(token)
		return
	}
	http.Redirect(w, r, next, http.StatusSeeOther)
}

func (a *App) loginPage(w http.ResponseWriter, r *http.Request, status int, form authForm, csrf, message string) {
	registration, err := a.registrationForm(r)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	form.Mode, form.CanRegister = "login", registration.CanRegister
	a.render(w, r, status, "auth", page{Title: "Вход", Data: form, CSRF: csrf, Error: message})
}

func (a *App) logout(w http.ResponseWriter, r *http.Request) {
	if token := a.cookie(r, "bridge_session"); token != "" {
		if err := a.db.Logout(r.Context(), token); err != nil {
			a.fail(w, r, err)
			return
		}
	}
	a.setCookie(w, "bridge_session", "", -1)
	a.setCookie(w, "bridge_csrf", "", -1)
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func (a *App) register(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		form, err := a.registrationForm(r)
		if err != nil {
			a.fail(w, r, err)
			return
		}
		if !form.CanRegister {
			a.fail(w, r, core.ErrDenied)
			return
		}
		if form.ShowTicket {
			form.Ticket = r.URL.Query().Get("ticket")
		}
		a.render(w, r, http.StatusOK, "auth", page{Title: "Регистрация", Data: form})
		return
	}
	login := strings.TrimSpace(r.PostForm.Get("login"))
	_, err := a.db.Register(r.Context(), login, r.PostForm.Get("password"), r.PostForm.Get("ticket"))
	if err == nil {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	form, readErr := a.registrationForm(r)
	if readErr != nil {
		a.fail(w, r, readErr)
		return
	}
	if !form.CanRegister {
		a.fail(w, r, err)
		return
	}
	form.Login = login
	status, message := describe(err)
	a.render(w, r, status, "auth", page{Title: "Регистрация", Data: form, Error: message})
}

type secretPage struct {
	Label, Value, Back string
	Anonymous          bool
}

func (a *App) reveal(w http.ResponseWriter, r *http.Request, account core.Account, title, label, value, back string) {
	a.render(w, r, http.StatusOK, "secret", page{Title: title, Account: account, Data: secretPage{Label: label, Value: value, Back: back}})
}

func canInvite(account core.Account, settings core.Settings) bool {
	return settings.Registration == "user-invite" || account.Admin && settings.Registration == "admin-invite"
}

func (a *App) invite(w http.ResponseWriter, r *http.Request, account core.Account) {
	if r.Method != http.MethodPost {
		settings, err := a.db.Settings(r.Context())
		if err != nil {
			a.fail(w, r, err)
			return
		}
		if !canInvite(account, settings) {
			a.fail(w, r, core.ErrDenied)
			return
		}
		a.render(w, r, http.StatusOK, "invite", page{Title: "Приглашение", Account: account})
		return
	}
	const maxInviteDays = (1<<63 - 1) / int64(24*time.Hour)
	days, err := strconv.ParseInt(r.PostForm.Get("days"), 10, 64)
	if err != nil || days < 1 || days > maxInviteDays {
		a.fail(w, r, core.ErrInvalid)
		return
	}
	ticket, err := a.db.Invite(r.Context(), account.ID, time.Duration(days)*24*time.Hour)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	link := a.config.PublicBaseURL + "/register?ticket=" + url.QueryEscape(ticket)
	a.reveal(w, r, account, "Приглашение создано", "Одноразовая ссылка для передачи вручную", link, "/")
}
