package web

import (
	"errors"
	"net/http"

	"mcp-bridge/internal/core"
)

const IncomingDCRAdminPath = "/admin/dcr"

type adminDCRData struct {
	Origin   string
	Registry core.IncomingDCRRegistry
}

func (a *App) canonicalIncomingDCRAdmin(r *http.Request) bool {
	return a.config.IncomingOAuth.AvailableOn(a.db, a.config.PublicBaseURL) &&
		a.incomingDCRAuthority(r) && r.URL.EscapedPath() == IncomingDCRAdminPath &&
		!r.URL.ForceQuery && r.URL.RawQuery == "" && r.URL.Fragment == ""
}

func (a *App) adminDCRPage(w http.ResponseWriter, r *http.Request, account core.Account) {
	oauth := a.config.IncomingOAuth
	registry, err := oauth.IncomingDCRRegistryAsAdmin(r.Context(), account.ID)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.render(w, r, http.StatusOK, "admin_dcr", page{Title: "Динамическая регистрация OAuth-клиентов",
		Section: "admin", Account: account, Data: adminDCRData{Origin: oauth.Origin(), Registry: registry}})
}

func (a *App) adminDCRAction(w http.ResponseWriter, r *http.Request, account core.Account) {
	form := r.PostForm
	if len(form) != 3 || len(form["action"]) != 1 || len(form["csrf"]) != 1 {
		a.fail(w, r, core.ErrInvalid)
		return
	}
	var err error
	switch action := form.Get("action"); action {
	case "enable", "disable":
		if len(form["confirm"]) != 1 || form.Get("confirm") != "yes" {
			a.fail(w, r, core.ErrInvalid)
			return
		}
		err = a.config.IncomingOAuth.SetIncomingDCREnabledAsAdmin(r.Context(), account.ID, action == "enable")
	case "revoke":
		if len(form["client_id"]) != 1 {
			a.fail(w, r, core.ErrInvalid)
			return
		}
		err = a.db.RevokeIncomingDCRClientAsAdmin(r.Context(), account.ID, form.Get("client_id"))
	default:
		err = core.ErrInvalid
	}
	if errors.Is(err, core.ErrDCRStaticIDConflict) {
		a.render(w, r, http.StatusConflict, "message", page{Title: "Регистрация не включена", Account: account,
			Error: "ID одного из статических OAuth-клиентов занимает формат DCR."})
		return
	}
	if err != nil {
		a.fail(w, r, err)
		return
	}
	http.Redirect(w, r, IncomingDCRAdminPath, http.StatusSeeOther)
}
