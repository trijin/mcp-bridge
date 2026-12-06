package web

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"mcp-bridge/internal/core"
	"mcp-bridge/internal/gateway"
)

func (a *App) mountUpstreams() {
	a.mux.HandleFunc("GET /upstreams", a.member(a.upstreams))
	a.mux.HandleFunc("GET /upstreams/new", a.member(a.upstreamForm))
	a.mux.HandleFunc("POST /upstreams/new", a.member(a.upstreamForm))
	a.mux.HandleFunc("GET /upstreams/{id}", a.member(a.upstreamForm))
	a.mux.HandleFunc("POST /upstreams/{id}", a.member(a.upstreamForm))
	a.mux.HandleFunc("POST /upstreams/{id}/refresh", a.member(a.refreshUpstream))
	a.mux.HandleFunc("POST /upstreams/{id}/delete", a.member(a.deleteUpstream))
	a.mux.HandleFunc("GET /upstreams/{id}/debug", a.member(a.upstreamDebug))
	a.mux.HandleFunc("POST /upstreams/{id}/debug", a.member(a.setUpstreamDebug))
}

type tool struct{ Name, Description string }

func catalogTools(raw []json.RawMessage) []tool {
	tools := make([]tool, 0, len(raw))
	for _, item := range raw {
		var fields map[string]json.RawMessage
		var entry tool
		if json.Unmarshal(item, &fields) != nil || json.Unmarshal(fields["name"], &entry.Name) != nil || entry.Name == "" {
			continue
		}
		if description, ok := fields["description"]; ok {
			_ = json.Unmarshal(description, &entry.Description)
		}
		tools = append(tools, entry)
	}
	return tools
}

type upstreamSummary struct {
	ID, Name    string
	ToolCount   int
	Unavailable bool
}

type upstreamData struct {
	ID, Name, Origin, Transport, Auth string
	Revision                          uint64
	Tools                             []tool
	Transports, AuthTypes             []choice
	Unavailable, SupportedAuth        bool
	CatalogNotice                     string
	OAuthEnabled, OAuthReady          bool
	OAuthConfigured, OAuthDynamic     bool
	OAuthCIMDAvailable                bool
	OAuthNotice                       string
}

var transports = []choice{{"auto", "Определить автоматически"}, {"streamable", "Streamable HTTP"}, {"sse", "HTTP + SSE"}}
var upstreamAuthTypes = []choice{{"none", "Без авторизации"}, {"bearer", "Bearer-токен"}, {"headers", "HTTP-заголовки"}}

const (
	upstreamDynamicOAuth      = "oauth-dcr"
	upstreamDynamicOAuthBasic = "oauth-dcr-basic"
	upstreamDynamicOAuthPost  = "oauth-dcr-post"
	upstreamCIMDOAuth         = "oauth-cimd"
)

func (a *App) upstreamAuthChoices() []choice {
	if a.secure {
		choices := append(upstreamAuthTypes, choice{"oauth", "OAuth с зарегистрированным клиентом"},
			choice{upstreamDynamicOAuth, "OAuth с динамической регистрацией публичного клиента"},
			choice{upstreamDynamicOAuthBasic, "OAuth с динамической регистрацией клиента Client Secret Basic"},
			choice{upstreamDynamicOAuthPost, "OAuth с динамической регистрацией клиента Client Secret POST"})
		if a.outboundCIMD != nil {
			choices = append(choices, choice{upstreamCIMDOAuth, "OAuth с публичным документом клиента (CIMD)"})
		}
		return choices
	}
	return upstreamAuthTypes
}

func (a *App) upstreams(w http.ResponseWriter, r *http.Request, account core.Account) {
	items, err := a.db.Upstreams(r.Context(), account.ID)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	rows := make([]upstreamSummary, 0, len(items))
	for _, u := range items {
		rows = append(rows, upstreamSummary{ID: u.ID, Name: u.Name, ToolCount: len(u.Catalog), Unavailable: u.Unavailable})
	}
	a.render(w, r, http.StatusOK, "upstreams", page{Title: "Подключения MCP", Section: "upstreams", Account: account, Data: rows})
}

func (a *App) upstreamForm(w http.ResponseWriter, r *http.Request, account core.Account) {
	ctx := r.Context()
	u := core.Upstream{}
	if id := r.PathValue("id"); id != "" {
		var err error
		u, err = a.db.Upstream(ctx, account.ID, id)
		if err != nil {
			a.fail(w, r, err)
			return
		}
	}
	if r.Method == http.MethodPost {
		saved, err := a.saveUpstream(r, account, u)
		if err != nil {
			a.fail(w, r, err)
			return
		}
		http.Redirect(w, r, upstreamPath(saved.ID), http.StatusSeeOther)
		return
	}

	info := upstreamData{
		ID: u.ID, Name: u.Name, Auth: u.Auth, Transport: u.Transport, Revision: u.AuthRevision,
		Unavailable: u.Unavailable, Tools: catalogTools(u.Catalog), Transports: transports, AuthTypes: a.upstreamAuthChoices(),
		OAuthEnabled: a.secure, OAuthReady: gateway.UpstreamOAuthReady(u), OAuthConfigured: u.Auth == "oauth",
		OAuthCIMDAvailable: a.outboundCIMD != nil,
	}
	if gateway.UpstreamOAuthCIMD(u) {
		info.Auth = upstreamCIMDOAuth
	}
	switch gateway.UpstreamOAuthDCRMethod(u) {
	case "none":
		info.Auth, info.OAuthDynamic = upstreamDynamicOAuth, true
	case "client_secret_basic":
		info.Auth, info.OAuthDynamic = upstreamDynamicOAuthBasic, true
	case "client_secret_post":
		info.Auth, info.OAuthDynamic = upstreamDynamicOAuthPost, true
	}
	if info.Transport == "" {
		info.Transport = "auto"
	}
	if info.Auth == "" {
		info.Auth = "none"
	}
	info.SupportedAuth = validChoice(info.AuthTypes, info.Auth)
	title := "Новое подключение"
	if u.ID != "" {
		title = u.Name
		if savedURL, err := url.Parse(u.URL); err == nil {
			info.Origin = savedURL.Scheme + "://" + savedURL.Host
		}
		switch r.URL.Query().Get("catalog") {
		case "updated":
			info.CatalogNotice = "Каталог обновлён."
		case "failed":
			info.CatalogNotice = "Каталог не обновлён. Проверьте адрес, транспорт, учётные данные и сетевую политику экземпляра."
		case "network-denied":
			info.CatalogNotice = "Каталог не обновлён. Сетевая политика экземпляра заблокировала соединение. Попросите администратора экземпляра проверить правила доступа к сети."
		}
		if r.URL.Query().Get("oauth") == "connected" && info.OAuthReady {
			info.OAuthNotice = "Авторизация OAuth сохранена. Обновите каталог инструментов."
		}
	}
	a.render(w, r, http.StatusOK, "upstream", page{Title: title, Section: "upstreams", Account: account, Data: info})
}

func (a *App) saveUpstream(r *http.Request, account core.Account, current core.Upstream) (core.Upstream, error) {
	next := core.Upstream{
		ID: current.ID, Debug: current.Debug,
		Name: strings.TrimSpace(r.PostForm.Get("name")), URL: strings.TrimSpace(r.PostForm.Get("url")),
		Transport: r.PostForm.Get("transport"), Auth: r.PostForm.Get("auth"),
	}
	if !validChoice(transports, next.Transport) || !validChoice(a.upstreamAuthChoices(), next.Auth) {
		return core.Upstream{}, core.ErrInvalid
	}
	if current.ID != "" {
		revision, err := strconv.ParseUint(r.PostForm.Get("revision"), 10, 64)
		if err != nil || revision != current.AuthRevision {
			return core.Upstream{}, core.ErrConflict
		}
		if next.URL == "" {
			next.URL = current.URL
		}
		// The selectors show the defaults for legacy empty values.
		if current.Transport == "" && next.Transport == "auto" {
			next.Transport = ""
		}
		if current.Auth == "" && next.Auth == "none" {
			next.Auth = ""
		}
	}
	secret, err := a.upstreamCredentials(r, next, current)
	if err != nil {
		return core.Upstream{}, err
	}
	next.Secret = secret
	switch next.Auth {
	case upstreamDynamicOAuth, upstreamDynamicOAuthBasic, upstreamDynamicOAuthPost, upstreamCIMDOAuth:
		next.Auth = "oauth"
	}
	if next.Secret == "" && (next.Auth == "bearer" || next.Auth == "headers") &&
		(current.Secret == "" || next.URL != current.URL || next.Auth != current.Auth) {
		return core.Upstream{}, core.ErrInvalid
	}
	if current.ID != "" {
		return a.db.SaveUpstreamIfCurrent(r.Context(), account.ID, next, current)
	}
	return a.db.SaveUpstream(r.Context(), account.ID, next)
}

func validChoice(choices []choice, value string) bool {
	for _, choice := range choices {
		if choice.Value == value {
			return true
		}
	}
	return false
}

func (a *App) upstreamCredentials(r *http.Request, next, current core.Upstream) (string, error) {
	switch next.Auth {
	case "bearer":
		value := strings.TrimSpace(r.PostForm.Get("bearer"))
		if value != "" && gateway.ValidateUpstreamHeaders(map[string]string{"Authorization": "Bearer " + value}) != nil {
			return "", core.ErrInvalid
		}
		return value, nil
	case "oauth":
		issuer := strings.TrimSpace(r.PostForm.Get("oauth_issuer"))
		clientID := r.PostForm.Get("oauth_client_id")
		method := r.PostForm.Get("oauth_method")
		secret := r.PostForm.Get("oauth_client_secret")
		if issuer == "" && clientID == "" && method == "" && secret == "" &&
			current.Auth == "oauth" && current.URL == next.URL && current.Secret != "" &&
			gateway.UpstreamOAuthDCRMethod(current) == "" && !gateway.UpstreamOAuthCIMD(current) {
			return "", nil
		}
		return gateway.EncodeUpstreamOAuthConfig(next.URL, issuer, clientID, method, secret)
	case upstreamDynamicOAuth, upstreamDynamicOAuthBasic, upstreamDynamicOAuthPost, upstreamCIMDOAuth:
		if r.PostForm.Get("oauth_client_id") != "" || r.PostForm.Get("oauth_method") != "" || r.PostForm.Get("oauth_client_secret") != "" {
			return "", core.ErrInvalid
		}
		issuer := strings.TrimSpace(r.PostForm.Get("oauth_issuer"))
		if next.Auth == upstreamCIMDOAuth {
			return a.outboundCIMD.EncodeUpstreamConfig(next.URL, issuer, current)
		}
		method := "none"
		switch next.Auth {
		case upstreamDynamicOAuthBasic:
			method = "client_secret_basic"
		case upstreamDynamicOAuthPost:
			method = "client_secret_post"
		}
		if issuer == "" && current.URL == next.URL && gateway.UpstreamOAuthDCRMethod(current) == method {
			return "", nil
		}
		return gateway.EncodeUpstreamOAuthDCRConfig(next.URL, issuer, method)
	case "headers":
		value := strings.TrimSpace(r.PostForm.Get("headers"))
		if value != "" {
			var fields map[string]any
			if json.Unmarshal([]byte(value), &fields) != nil || len(fields) == 0 {
				return "", core.ErrInvalid
			}
			headers := make(map[string]string, len(fields))
			for name, field := range fields {
				text, ok := field.(string)
				if !ok {
					return "", core.ErrInvalid
				}
				headers[name] = text
			}
			if gateway.ValidateUpstreamHeaders(headers) != nil {
				return "", core.ErrInvalid
			}
			saved, err := json.Marshal(headers)
			return string(saved), err
		}
		return value, nil
	default:
		return "", nil
	}
}

func (a *App) refreshUpstream(w http.ResponseWriter, r *http.Request, account core.Account) {
	id := r.PathValue("id")
	if _, err := a.db.Upstream(r.Context(), account.ID, id); err != nil {
		a.fail(w, r, err)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
	defer cancel()
	refresh := a.config.Refresh
	if refresh == nil {
		refresh = (gateway.CoreBackend{DB: a.db, OutboundCIMD: a.outboundCIMD}).Refresh
	}
	status := "updated"
	switch err := refresh(ctx, account.ID, id); {
	case errors.Is(err, gateway.ErrNetworkPolicyDenied):
		status = "network-denied"
	case err != nil:
		status = "failed"
	}
	http.Redirect(w, r, upstreamPath(id)+"?catalog="+status, http.StatusSeeOther)
}

func (a *App) deleteUpstream(w http.ResponseWriter, r *http.Request, account core.Account) {
	if err := a.db.DeleteUpstream(r.Context(), account.ID, r.PathValue("id")); err != nil {
		a.fail(w, r, err)
		return
	}
	http.Redirect(w, r, "/upstreams", http.StatusSeeOther)
}

func upstreamPath(id string) string { return "/upstreams/" + url.PathEscape(id) }

type debugPage struct {
	ID, Name, View, Next    string
	Revision, DebugRevision uint64
	Enabled                 bool
	Entry                   *core.DebugEntry
}

func (a *App) upstreamDebug(w http.ResponseWriter, r *http.Request, account core.Account) {
	ctx := r.Context()
	id := r.PathValue("id")
	u, err := a.db.Upstream(ctx, account.ID, id)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	view, before := r.URL.Query().Get("view"), r.URL.Query().Get("before")
	if (view != "" && view != "saved" && view != "legacy") || (before != "" && (view == "" || !validDebugCursor(before))) {
		a.fail(w, r, core.ErrInvalid)
		return
	}
	info := debugPage{ID: u.ID, Name: u.Name, Enabled: u.Debug, Revision: u.AuthRevision, DebugRevision: u.DebugRevision, View: view}
	if view != "" {
		history, err := a.db.DebugEntryBefore(ctx, account.ID, id, before, view == "legacy")
		if err != nil {
			a.fail(w, r, err)
			return
		}
		info.Entry = history.Entry
		if history.Next != "" {
			query := url.Values{"view": {view}, "before": {history.Next}}
			info.Next = upstreamPath(id) + "/debug?" + query.Encode()
		}
	}
	a.render(w, r, http.StatusOK, "debug", page{Title: "Журнал отладки", Section: "upstreams", Account: account, Data: info})
}

func validDebugCursor(value string) bool {
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(value)
	return err == nil && len(decoded) == 32 && base64.RawURLEncoding.EncodeToString(decoded) == value
}

func (a *App) setUpstreamDebug(w http.ResponseWriter, r *http.Request, account core.Account) {
	revision, err := strconv.ParseUint(r.PostForm.Get("revision"), 10, 64)
	debugRevision, debugErr := strconv.ParseUint(r.PostForm.Get("capture_revision"), 10, 64)
	if err != nil || debugErr != nil {
		a.fail(w, r, core.ErrInvalid)
		return
	}
	var previous bool
	switch r.PostForm.Get("capture") {
	case "on":
		previous = true
	case "off":
		previous = false
	default:
		a.fail(w, r, core.ErrInvalid)
		return
	}
	id := r.PathValue("id")
	if err := a.db.SetUpstreamDebug(r.Context(), account.ID, id, revision, debugRevision, previous, !previous); err != nil {
		a.fail(w, r, err)
		return
	}
	http.Redirect(w, r, upstreamPath(id)+"/debug", http.StatusSeeOther)
}
