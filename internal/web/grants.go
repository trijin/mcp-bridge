package web

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"mcp-bridge/internal/core"
)

const newLinkPath = "/access/new/link"

func (a *App) mountGrants() {
	a.mux.HandleFunc("GET /access", a.member(a.grants))
	a.mux.HandleFunc("GET /access/{id}/oauth", a.member(a.incomingOAuthGrant))
	a.mux.HandleFunc("POST /access/{id}/oauth/revoke", a.member(a.revokeIncomingOAuthGrant))
	a.mux.HandleFunc("GET /access/new", a.member(a.grantForm))
	a.mux.HandleFunc("POST /access/new", a.member(a.grantForm))
	a.mux.HandleFunc("GET "+newLinkPath, a.member(a.grantForm))
	a.mux.HandleFunc("POST "+newLinkPath, a.member(a.grantForm))
	a.mux.HandleFunc("GET /access/{id}", a.member(a.grantForm))
	a.mux.HandleFunc("POST /access/{id}", a.member(a.grantForm))
	a.mux.HandleFunc("POST /access/{id}/reveal", a.member(a.revealGrant))
	a.mux.HandleFunc("POST /access/{id}/state", a.member(a.grantState))
	a.mux.HandleFunc("GET /access/{id}/policy/{upstream}", a.member(a.grantPolicy))
	a.mux.HandleFunc("POST /access/{id}/policy/{upstream}", a.member(a.grantPolicy))
}

type grantSummary struct {
	ID, Name, Kind                             string
	Protected, Disabled, Linked, DuplicateName bool
}

func summarizeGrant(g core.Grant) grantSummary {
	return grantSummary{ID: g.ID, Name: g.Name, Kind: g.Kind, Protected: g.Protected, Disabled: g.Disabled, Linked: g.LinkID != ""}
}

func markDuplicateGrantNames(items []grantSummary) {
	counts := make(map[[2]string]int)
	for _, item := range items {
		counts[[2]string{item.Name, item.Kind}]++
	}
	for i, item := range items {
		items[i].DuplicateName = counts[[2]string{item.Name, item.Kind}] > 1
	}
}

type grantConnection struct {
	ID, Name                   string
	Selected, All, Unavailable bool
	ResourcesAndPrompts        bool
	SelectedTools              int
}

func summarizeGrantConnection(policy core.Policy, u core.Upstream) grantConnection {
	selection, selected := policy.Upstreams[u.ID]
	return grantConnection{
		ID: u.ID, Name: u.Name, Selected: selected, All: selection.All,
		ResourcesAndPrompts: selection.ResourcesAndPrompts,
		Unavailable:         u.Unavailable, SelectedTools: len(selection.Tools),
	}
}

type grantData struct {
	Grant     grantSummary
	Action    string
	EditStamp string
	All       bool
	Items     []grantConnection
	Sources   []grantSummary
}

func manualGrant(g core.Grant) bool { return g.Kind == "token" || g.Kind == "link" }

func (a *App) loadManualGrant(ctx context.Context, owner, id string) (core.Grant, error) {
	g, err := a.db.Grant(ctx, owner, id)
	if err == nil && !manualGrant(g) {
		return core.Grant{}, core.ErrNotFound
	}
	return g, err
}

func (a *App) manualGrantPolicySources(ctx context.Context, owner, exclude string) ([]grantSummary, error) {
	grants, err := a.db.Grants(ctx, owner)
	if err != nil {
		return nil, err
	}
	var summaries []grantSummary
	for _, g := range grants {
		if g.CanCopyPolicyToManualGrant() && g.ID != exclude {
			summaries = append(summaries, summarizeGrant(g))
		}
	}
	markDuplicateGrantNames(summaries)
	return summaries, nil
}

func (a *App) grants(w http.ResponseWriter, r *http.Request, account core.Account) {
	items, err := a.db.Grants(r.Context(), account.ID)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	data := struct{ Manual, OAuth []grantSummary }{}
	for _, g := range items {
		if manualGrant(g) {
			data.Manual = append(data.Manual, summarizeGrant(g))
		} else if g.Kind == "oauth" {
			data.OAuth = append(data.OAuth, summarizeGrant(g))
		}
	}
	markDuplicateGrantNames(data.Manual)
	a.render(w, r, http.StatusOK, "grants", page{Title: "Токены и ссылки", Section: "access", Account: account, Data: data})
}

func (a *App) grantForm(w http.ResponseWriter, r *http.Request, account core.Account) {
	ctx := r.Context()
	linkOnly := r.URL.Path == newLinkPath
	g := core.Grant{Kind: "token", Protected: true}
	if linkOnly {
		g.Kind = "link"
	}
	if id := r.PathValue("id"); id != "" {
		var err error
		g, err = a.loadManualGrant(ctx, account.ID, id)
		if err != nil {
			a.fail(w, r, err)
			return
		}
	}
	if r.Method == http.MethodPost {
		saved, err := a.saveManualGrant(r, account.ID, g)
		if err != nil {
			a.fail(w, r, err)
			return
		}
		http.Redirect(w, r, grantPath(saved.ID), http.StatusSeeOther)
		return
	}

	sources, err := a.manualGrantPolicySources(ctx, account.ID, g.ID)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	info := grantData{Grant: summarizeGrant(g), Action: r.URL.Path, EditStamp: grantEditStamp(g), All: g.Policy.All, Sources: sources}
	title := "Новый токен или ссылка"
	if linkOnly {
		title = "Новая индивидуальная ссылка"
	}
	if g.ID != "" {
		title = g.Name
		upstreams, err := a.db.Upstreams(ctx, account.ID)
		if err != nil {
			a.fail(w, r, err)
			return
		}
		for _, u := range upstreams {
			info.Items = append(info.Items, summarizeGrantConnection(g.Policy, u))
		}
	}
	a.render(w, r, http.StatusOK, "grant", page{Title: title, Section: "access", Account: account, Data: info})
}

func knownGrantFields(form url.Values, names ...string) bool {
	for key, values := range form {
		if (key != "csrf" && !slices.Contains(names, key)) || (key != "tool" && len(values) != 1) {
			return false
		}
	}
	return true
}

func (a *App) saveManualGrant(r *http.Request, owner string, current core.Grant) (core.Grant, error) {
	form := r.PostForm
	ctx := r.Context()
	if !knownGrantFields(form, "name", "mode", "acknowledge", "edit_stamp", "all", "copy_from") {
		return core.Grant{}, core.ErrInvalid
	}
	next := current
	next.Name = strings.TrimSpace(form.Get("name"))
	next.Policy.All = form.Has("all")
	if current.ID == "" {
		mode := form.Get("mode")
		if current.Kind == "link" && !form.Has("mode") {
			mode = "protected"
		}
		switch mode {
		case "token":
			if current.Kind == "link" {
				return core.Grant{}, core.ErrInvalid
			}
			next.Kind, next.Protected = "token", true
		case "protected":
			next.Kind, next.Protected = "link", true
		case "anonymous":
			if form.Get("acknowledge") != "on" {
				return core.Grant{}, core.ErrInvalid
			}
			next.Kind, next.Protected = "link", false
		default:
			return core.Grant{}, core.ErrInvalid
		}
	} else {
		if form.Has("mode") {
			return core.Grant{}, core.ErrInvalid
		}
		if form.Get("edit_stamp") != grantEditStamp(current) {
			return core.Grant{}, core.ErrConflict
		}
	}
	if sourceID := form.Get("copy_from"); sourceID != "" {
		if current.ID == "" {
			return a.db.SaveManualGrantFromPolicy(ctx, owner, next, nil, sourceID)
		}
		return a.db.SaveManualGrantFromPolicy(ctx, owner, next, &current, sourceID)
	}
	if current.ID == "" {
		return a.db.SaveGrant(ctx, owner, next)
	}
	return a.db.SaveGrantIfCurrent(ctx, owner, next, current, nil)
}

func grantStamp(value any) string {
	data, _ := json.Marshal(value)
	sum := sha256.Sum256(data)
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func grantEditStamp(g core.Grant) string {
	g.Secret = ""
	return grantStamp(g)
}

func (a *App) grantState(w http.ResponseWriter, r *http.Request, account core.Account) {
	if !knownGrantFields(r.PostForm, "edit_stamp", "state") {
		a.fail(w, r, core.ErrInvalid)
		return
	}
	ctx := r.Context()
	g, err := a.loadManualGrant(ctx, account.ID, r.PathValue("id"))
	if err != nil {
		a.fail(w, r, err)
		return
	}
	if r.PostForm.Get("edit_stamp") != grantEditStamp(g) {
		a.fail(w, r, core.ErrConflict)
		return
	}
	next := g
	switch r.PostForm.Get("state") {
	case "disabled":
		next.Disabled = true
	case "enabled":
		next.Disabled = false
	default:
		a.fail(w, r, core.ErrInvalid)
		return
	}
	if _, err := a.db.SaveGrantIfCurrent(ctx, account.ID, next, g, nil); err != nil {
		a.fail(w, r, err)
		return
	}
	http.Redirect(w, r, grantPath(g.ID), http.StatusSeeOther)
}

const grantToolsPerPage = 100

type grantTool struct {
	Index   int
	Name    string
	Checked bool
}

type grantPolicyData struct {
	Grant                                           grantSummary
	Connection                                      grantConnection
	All, Retained                                   bool
	EditStamp, CatalogStamp                         string
	Tools                                           []grantTool
	Page, Pages                                     int
	Previous, Next, CurrentTab, RetainedTab, Action string
}

func grantToolNames(u core.Upstream, saved []string, retained bool) []string {
	current := make(map[string]bool)
	var names []string
	for _, item := range catalogTools(u.Catalog) {
		current[item.Name] = true
		if !retained {
			names = append(names, item.Name)
		}
	}
	if retained {
		for _, name := range saved {
			if !current[name] {
				names = append(names, name)
			}
		}
	}
	slices.Sort(names)
	return slices.Compact(names)
}

func grantPolicyPath(grant, upstream string, retained bool, number int) string {
	path := grantPath(grant) + "/policy/" + url.PathEscape(upstream)
	if retained {
		return path + "?retained=1&page=" + strconv.Itoa(number)
	}
	return path + "?page=" + strconv.Itoa(number)
}

func grantPolicyPage(g core.Grant, u core.Upstream, query url.Values) (grantPolicyData, error) {
	selection := g.Policy.Upstreams[u.ID]
	retained := query.Get("retained") == "1"
	names := grantToolNames(u, selection.Tools, retained)
	pages := max(1, (len(names)+grantToolsPerPage-1)/grantToolsPerPage)
	number := 1
	if value := query.Get("page"); value != "" {
		var err error
		number, err = strconv.Atoi(value)
		if err != nil || number < 1 {
			return grantPolicyData{}, core.ErrInvalid
		}
		number = min(number, pages)
	}
	start := (number - 1) * grantToolsPerPage
	names = names[start:min(len(names), start+grantToolsPerPage)]
	saved := make(map[string]bool, len(selection.Tools))
	for _, name := range selection.Tools {
		saved[name] = true
	}
	path := func(view bool, idx int) string { return grantPolicyPath(g.ID, u.ID, view, idx) }
	info := grantPolicyData{
		Grant: summarizeGrant(g), Connection: summarizeGrantConnection(g.Policy, u),
		All: g.Policy.All, Retained: retained, EditStamp: grantEditStamp(g),
		CatalogStamp: grantStamp(struct {
			Path  string
			Names []string
		}{path(retained, number), names}),
		Page: number, Pages: pages, CurrentTab: path(false, 1), RetainedTab: path(true, 1),
		Action: path(retained, number),
	}
	for i, name := range names {
		info.Tools = append(info.Tools, grantTool{Index: i, Name: name, Checked: saved[name]})
	}
	if number > 1 {
		info.Previous = path(retained, number-1)
	}
	if number < pages {
		info.Next = path(retained, number+1)
	}
	return info, nil
}

func (a *App) grantPolicy(w http.ResponseWriter, r *http.Request, account core.Account) {
	ctx := r.Context()
	g, err := a.loadManualGrant(ctx, account.ID, r.PathValue("id"))
	if err != nil {
		a.fail(w, r, err)
		return
	}
	u, err := a.db.Upstream(ctx, account.ID, r.PathValue("upstream"))
	if err != nil {
		a.fail(w, r, err)
		return
	}
	info, err := grantPolicyPage(g, u, r.URL.Query())
	if err != nil {
		if r.Method == http.MethodPost {
			err = core.ErrConflict
		}
		a.fail(w, r, err)
		return
	}
	if r.Method != http.MethodPost {
		a.render(w, r, http.StatusOK, "policy", page{Title: u.Name, Section: "access", Account: account, Data: info})
		return
	}
	if r.PostForm.Get("edit_stamp") != info.EditStamp || r.PostForm.Get("catalog_stamp") != info.CatalogStamp {
		a.fail(w, r, core.ErrConflict)
		return
	}
	policy, err := policyFromPage(g.Policy, u.ID, info.Tools, r.PostForm)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	next := g
	next.Policy = policy
	if _, err := a.db.SaveGrantIfCurrent(ctx, account.ID, next, g, &u); err != nil {
		a.fail(w, r, err)
		return
	}
	http.Redirect(w, r, info.Action, http.StatusSeeOther)
}

func policyFromPage(prior core.Policy, upstream string, tools []grantTool, form url.Values) (core.Policy, error) {
	if !knownGrantFields(form, "edit_stamp", "catalog_stamp", "selected", "all_tools", "resources_and_prompts", "tool") {
		return core.Policy{}, core.ErrInvalid
	}
	selected := make([]bool, len(tools))
	for _, value := range form["tool"] {
		index, err := strconv.Atoi(value)
		if err != nil || index < 0 || index >= len(tools) || selected[index] {
			return core.Policy{}, core.ErrInvalid
		}
		selected[index] = true
	}
	next := core.Policy{All: prior.All, Upstreams: make(map[string]core.Selection, len(prior.Upstreams))}
	maps.Copy(next.Upstreams, prior.Upstreams)
	if !form.Has("selected") {
		delete(next.Upstreams, upstream)
		return next, nil
	}
	onPage := make(map[string]bool, len(tools))
	selection := core.Selection{All: form.Has("all_tools"), ResourcesAndPrompts: form.Has("resources_and_prompts")}
	for _, item := range tools {
		onPage[item.Name] = true
		if selected[item.Index] {
			selection.Tools = append(selection.Tools, item.Name)
		}
	}
	for _, name := range prior.Upstreams[upstream].Tools {
		if !onPage[name] {
			selection.Tools = append(selection.Tools, name)
		}
	}
	next.Upstreams[upstream] = selection
	return next, nil
}

func (a *App) revealGrant(w http.ResponseWriter, r *http.Request, account core.Account) {
	g, err := a.loadManualGrant(r.Context(), account.ID, r.PathValue("id"))
	if err != nil {
		a.fail(w, r, err)
		return
	}
	back := grantPath(g.ID)
	if g.Kind == "token" {
		a.reveal(w, r, account, "Токен MCP", "Полное значение токена", g.Secret, back)
		return
	}
	link := a.config.PublicBaseURL + "/mcp/" + url.PathEscape(g.Secret)
	a.render(w, r, http.StatusOK, "secret", page{
		Title: "Индивидуальная ссылка", Section: "access", Account: account,
		Data: secretPage{Label: "Индивидуальный URL MCP", Value: link, Back: back, Anonymous: !g.Protected},
	})
}

func grantPath(id string) string { return "/access/" + url.PathEscape(id) }
