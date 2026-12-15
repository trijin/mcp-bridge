package web

import (
	"errors"
	"net/http"
	"net/netip"
	"strings"

	"mcp-bridge/internal/core"
	"mcp-bridge/internal/gateway"
)

type choice struct{ Value, Label string }

var registrations = []choice{
	{"closed", "Закрытая"}, {"admin-invite", "Приглашения от администраторов"}, {"user-invite", "Приглашения от любого аккаунта"},
	{"open", "Открытая"}, {"admin-create", "Создание аккаунтов администраторами"},
}

var networkModes = []choice{
	{"deny", "Приватные сети запрещены"}, {"selected", "Разрешены перечисленные IP и подсети"}, {"all", "Разрешены все приватные сети"},
}

type managedAccount struct {
	core.Account
	Locked bool
}
type adminData struct {
	Settings             core.Settings
	CIDRs                string
	Modes, Registrations []choice
	Accounts             []managedAccount
	ShowDCR              bool
}

func (a *App) adminPage(w http.ResponseWriter, r *http.Request, account core.Account) {
	settings, err := a.db.Settings(r.Context())
	if err != nil {
		a.fail(w, r, err)
		return
	}
	accounts, err := a.db.Accounts(r.Context(), account.ID)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	info := adminData{Settings: settings, CIDRs: strings.Join(settings.AllowedCIDRs, "\n"), Modes: networkModes, Registrations: registrations,
		ShowDCR: a.config.IncomingOAuth.AvailableOn(a.db, a.config.PublicBaseURL)}
	for _, person := range accounts {
		info.Accounts = append(info.Accounts, managedAccount{Account: person, Locked: a.db.AdminRoleProtected(person)})
	}
	a.render(w, r, http.StatusOK, "admin", page{Title: "Администрирование", Section: "admin", Account: account, Data: info})
}

func (a *App) adminSettings(w http.ResponseWriter, r *http.Request, account core.Account) {
	settings := core.Settings{
		Registration: r.PostForm.Get("registration"),
		PrivateMode:  r.PostForm.Get("private_mode"),
		AllowedCIDRs: strings.Fields(strings.ReplaceAll(r.PostForm.Get("cidrs"), ",", " ")),
	}
	err := a.saveSettings(r, account, settings)
	if errors.Is(err, errSpecialHostRule) {
		a.render(w, r, http.StatusBadRequest, "message", page{
			Title: "Настройки не сохранены", Account: account,
			Error: "Для нового точного правила loopback или служебного узла требуется отдельная настройка. При смене сетевого режима удалите такие записи из списка.",
		})
		return
	}
	if err != nil {
		a.fail(w, r, err)
		return
	}
	http.Redirect(w, r, "/admin", http.StatusSeeOther)
}

var errSpecialHostRule = errors.New("special host rule requires separate configuration")

func (a *App) saveSettings(r *http.Request, account core.Account, next core.Settings) error {
	ctx := r.Context()
	requested := specialHostRules(next.AllowedCIDRs)
	if len(requested) == 0 {
		return a.db.SetSettings(ctx, account.ID, next)
	}
	current, err := a.db.Settings(ctx)
	if err != nil {
		return err
	}
	if current.PrivateMode != next.PrivateMode {
		return errSpecialHostRule
	}
	existing := specialHostRules(current.AllowedCIDRs)
	for address := range requested {
		if !existing[address] {
			return errSpecialHostRule
		}
	}
	return a.db.SetSettingsIfUnchanged(ctx, account.ID, current, next)
}

func specialHostRules(entries []string) map[netip.Addr]bool {
	rules := make(map[netip.Addr]bool)
	for _, entry := range entries {
		if ip, special := gateway.SpecialHostRule(entry); special {
			rules[ip] = true
		}
	}
	return rules
}

func (a *App) adminCreate(w http.ResponseWriter, r *http.Request, account core.Account) {
	if _, err := a.db.AdminCreate(r.Context(), account.ID, strings.TrimSpace(r.PostForm.Get("login")), r.PostForm.Get("password")); err != nil {
		a.fail(w, r, err)
		return
	}
	http.Redirect(w, r, "/admin", http.StatusSeeOther)
}

func (a *App) adminManage(w http.ResponseWriter, r *http.Request, account core.Account) {
	id := r.PathValue("id")
	action := r.PostForm.Get("action")
	if action != "promote" && action != "demote" {
		a.fail(w, r, core.ErrInvalid)
		return
	}
	if err := a.db.Manage(r.Context(), account.ID, id, action); err != nil {
		a.fail(w, r, err)
		return
	}
	location := "/admin"
	if account.ID == id && action == "demote" {
		location = "/"
	}
	http.Redirect(w, r, location, http.StatusSeeOther)
}
