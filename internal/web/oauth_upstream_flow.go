package web

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strconv"

	"mcp-bridge/internal/core"
	"mcp-bridge/internal/gateway"
)

type upstreamOAuthFlow interface {
	Start(context.Context, string, string, string, uint64) (string, error)
	Complete(*http.Request, string, string) (string, error)
}

func (a *App) mountUpstreamOAuth() {
	a.mux.HandleFunc("POST /upstreams/{id}/oauth/start", a.member(a.startUpstreamOAuth))
	a.mux.HandleFunc("GET "+gateway.UpstreamOAuthCallbackPath, a.member(a.completeUpstreamOAuth))
}

func (a *App) startUpstreamOAuth(w http.ResponseWriter, r *http.Request, account core.Account) {
	revision, err := strconv.ParseUint(r.PostForm.Get("revision"), 10, 64)
	if err != nil || len(r.PostForm["revision"]) != 1 {
		a.fail(w, r, core.ErrInvalid)
		return
	}
	target, err := a.upstreamOAuth.Start(r.Context(), account.ID, a.cookie(r, "bridge_session"), r.PathValue("id"), revision)
	if err != nil {
		a.failUpstreamOAuth(w, r, account, err)
		return
	}
	provider, err := url.Parse(target)
	if err != nil || provider.Scheme != "https" || provider.Hostname() == "" || provider.User != nil {
		a.failUpstreamOAuth(w, r, account, core.ErrInvalid)
		return
	}
	a.render(w, r, http.StatusOK, "message", page{
		Title: "Авторизация OAuth", Section: "upstreams", Account: account,
		OAuthURL: target, OAuthHost: provider.Host,
	})
}

func (a *App) completeUpstreamOAuth(w http.ResponseWriter, r *http.Request, account core.Account) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	id, err := a.upstreamOAuth.Complete(r, account.ID, a.cookie(r, "bridge_session"))
	if err != nil {
		a.failUpstreamOAuth(w, r, account, err)
		return
	}
	w.Header().Set("Location", upstreamPath(id)+"?oauth=connected")
	w.WriteHeader(http.StatusSeeOther)
}

func (a *App) failUpstreamOAuth(w http.ResponseWriter, r *http.Request, account core.Account, err error) {
	if errors.Is(err, core.ErrDenied) || errors.Is(err, core.ErrNotFound) || errors.Is(err, core.ErrConflict) {
		a.fail(w, r, err)
		return
	}
	message := "Откройте своё подключение, проверьте параметры клиента OAuth и начните авторизацию снова."
	switch {
	case errors.Is(err, gateway.ErrUpstreamCIMDConfigChanged):
		message = "Опубликованный идентификатор клиента CIMD изменился или недоступен. Восстановите прежний публичный HTTPS-адрес Bridge или заново сохраните режим CIMD с issuer и начните авторизацию."
	case errors.Is(err, gateway.ErrUpstreamDCRRedirect):
		message = "Провайдер отклонил адрес возврата OAuth. Сверьте внешний HTTPS-адрес Bridge с требованиями провайдера."
	case errors.Is(err, gateway.ErrUpstreamDCRRejected):
		message = "Провайдер отклонил динамическую регистрацию OAuth. Проверьте его требования к выбранному методу клиента."
	case errors.Is(err, gateway.ErrUpstreamDCRExpired):
		message = "Срок действия секрета динамического клиента истёк. Получите действующие реквизиты у провайдера и настройте предварительно зарегистрированного клиента."
	case errors.Is(err, gateway.ErrNetworkPolicyDenied):
		message = "Сетевая политика экземпляра заблокировала запрос регистрации. После изменения правила начните авторизацию снова."
	case errors.Is(err, core.ErrUpstreamDCRBlocked):
		message = "Bridge не может безопасно повторить регистрацию. Проверьте клиента у провайдера или настройте предварительно зарегистрированного клиента."
	}
	a.render(w, r, http.StatusBadRequest, "message", page{
		Title: "Авторизация OAuth не завершена", Account: account,
		Error: message,
	})
}
