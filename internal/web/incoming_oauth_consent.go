package web

import (
	"encoding/base64"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"mcp-bridge/internal/core"
)

type incomingConsentUpstream struct {
	ID, Name, Host, Path                  string
	Unavailable, All, ResourcesAndPrompts bool
	DuplicateName                         bool
	Tools                                 []string
}

type incomingConsentPage struct {
	Action, ClientName, ClientHost, CallbackHost, LinkName, CatalogStamp string
	Protected, All, Inactive, Automatic                                  bool
	DCR, DCRRefresh                                                      bool
	Upstreams                                                            []incomingConsentUpstream
	Sources                                                              []grantSummary
}

func incomingConsentHandle(r *http.Request, origin string) (string, bool) {
	handle, ok := strings.CutPrefix(r.URL.Path, incomingConsentPath)
	if !ok || r.URL.EscapedPath() != r.URL.Path || len(handle) != 43 || r.URL.User != nil ||
		(r.URL.IsAbs() && r.URL.Scheme+"://"+r.URL.Host != origin) {
		return "", false
	}
	_, err := base64.RawURLEncoding.Strict().DecodeString(handle)
	return handle, err == nil
}

func (a *App) incomingConsent(w http.ResponseWriter, r *http.Request, handle string) {
	if !a.incomingOAuthAvailable(r) {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if r.URL.ForceQuery || r.URL.RawQuery != "" {
		a.failIncomingOAuth(w, r, core.ErrInvalid, oauthQueryError)
		return
	}
	account, ok := a.CurrentAccount(r)
	if !ok {
		a.failIncomingOAuth(w, r, core.ErrDenied, oauthAccessError)
		return
	}
	ctx := r.Context()
	session := a.cookie(r, "bridge_session")
	oauth := a.config.IncomingOAuth
	request, err := oauth.Consent(ctx, session, handle)
	if err != nil {
		a.failIncomingOAuth(w, r, err, incomingOAuthFlowDiagnostic(err, oauthContinuationError))
		return
	}
	if request.Automatic && !a.incomingAutoAuthority(r) || request.DCR && !a.incomingDCRAuthority(r) {
		http.NotFound(w, r)
		return
	}
	if request.Automatic && r.Method == http.MethodPost && !sameOriginAutoPost(r, oauth.Origin()) {
		a.failIncomingOAuth(w, r, core.ErrDenied, oauthAccessError)
		return
	}
	data := incomingConsentPage{
		Action: incomingConsentPath + handle, ClientName: request.ClientName, Protected: request.LinkID != "",
		Automatic: request.Automatic, DCR: request.DCR, DCRRefresh: request.DCRRefresh,
	}
	var approve bool
	if r.Method == http.MethodPost {
		approve, err = incomingConsentAction(r.PostForm, data.Protected)
		if err != nil {
			a.failIncomingOAuth(w, r, err, oauthQueryError)
			return
		}
		if !approve || data.Protected {
			a.completeIncomingConsent(w, r, account, session, handle, approve, nil, "")
			return
		}
		if source := r.PostForm.Get("copy_from"); source != "" {
			a.completeIncomingConsent(w, r, account, session, handle, true, nil, source)
			return
		}
	}

	var policy core.Policy
	if data.Protected {
		link, err := a.db.Grant(ctx, account.ID, request.LinkID)
		if err != nil && !errors.Is(err, core.ErrNotFound) {
			a.fail(w, r, err)
			return
		}
		data.Inactive = link.Kind != "link" || !link.Protected || link.Disabled ||
			request.Resource != oauth.Origin()+"/mcp/"+link.Secret
		if !data.Inactive {
			data.LinkName = link.Name
			policy = link.Policy
		}
	}
	if !data.Inactive {
		upstreams, err := a.db.Upstreams(ctx, account.ID)
		if err != nil {
			a.fail(w, r, err)
			return
		}
		data.All = policy.All
		data.Upstreams = incomingConsentUpstreams(upstreams, policy, data.Protected)
	}
	if !data.Protected {
		data.CatalogStamp = grantStamp(data.Upstreams)
	}
	if approve {
		policy, err := incomingConsentPolicy(data, r.PostForm)
		if errors.Is(err, core.ErrConflict) {
			a.renderIncomingConsent(w, r, account, request, data, http.StatusConflict,
				"Каталог подключений изменился. Проверьте текущий список и выберите права заново.")
		} else if err != nil {
			a.failIncomingOAuth(w, r, err, oauthQueryError)
		} else {
			a.completeIncomingConsent(w, r, account, session, handle, true, &policy, "")
		}
		return
	}
	a.renderIncomingConsent(w, r, account, request, data, http.StatusOK, "")
}

func incomingConsentUpstreams(upstreams []core.Upstream, policy core.Policy, protected bool) []incomingConsentUpstream {
	var items []incomingConsentUpstream
	counts := make(map[[2]string]int)
	for _, upstream := range upstreams {
		selection, selected := policy.Upstreams[upstream.ID]
		if protected && !policy.All && !selected {
			continue
		}
		item := incomingConsentUpstream{
			ID: upstream.ID, Name: upstream.Name, Path: upstreamPath(upstream.ID), Unavailable: upstream.Unavailable,
			All: policy.All || selection.All, ResourcesAndPrompts: selection.ResourcesAndPrompts,
		}
		if endpoint, err := url.Parse(upstream.URL); err == nil {
			item.Host = endpoint.Host
		}
		for _, name := range grantToolNames(upstream, nil, false) {
			if !protected || policy.Allows(upstream.ID, name) {
				item.Tools = append(item.Tools, name)
			}
		}
		counts[[2]string{item.Name, item.Host}]++
		items = append(items, item)
	}
	for i, item := range items {
		items[i].DuplicateName = counts[[2]string{item.Name, item.Host}] > 1
	}
	return items
}

func (a *App) renderIncomingConsent(w http.ResponseWriter, r *http.Request, account core.Account,
	request core.IncomingOAuthConsent, data incomingConsentPage, status int, message string) {
	callback, err := url.Parse(request.RedirectURI)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	data.CallbackHost = callback.Host
	if request.DCR {
		data.CallbackHost = request.RedirectURI
	}
	if request.CIMD {
		client, err := url.Parse(request.ClientID)
		if err != nil {
			a.fail(w, r, err)
			return
		}
		data.ClientHost = client.Host
	}
	if !data.Protected {
		grants, err := a.db.Grants(r.Context(), account.ID)
		if err != nil {
			a.fail(w, r, err)
			return
		}
		for _, grant := range grants {
			if grant.CanCopyPolicy() {
				data.Sources = append(data.Sources, summarizeGrant(grant))
			}
		}
		markDuplicateGrantNames(data.Sources)
	}
	a.render(w, r, status, "incoming_oauth_consent", page{Title: "Доступ клиента MCP", Account: account, Data: data, Error: message})
}

func incomingConsentAction(form url.Values, protected bool) (bool, error) {
	decision := form.Get("decision")
	approve := decision == "approve"
	if !approve && decision != "deny" {
		return false, core.ErrInvalid
	}
	for field, values := range form {
		if approve && !protected && field == "allow" {
			continue
		}
		commonField := approve && !protected && (field == "catalog_stamp" || field == "allow_packed" || field == "copy_from")
		if len(values) != 1 || (field != "csrf" && field != "decision" && !commonField) {
			return false, core.ErrInvalid
		}
	}
	if form.Has("copy_from") {
		source := form.Get("copy_from")
		if len(source) != 43 || form.Has("catalog_stamp") || form.Has("allow_packed") || form.Has("allow") {
			return false, core.ErrInvalid
		}
		if id, err := base64.RawURLEncoding.Strict().DecodeString(source); err != nil || len(id) != 32 {
			return false, core.ErrInvalid
		}
	}
	return approve, nil
}

func incomingConsentPolicy(data incomingConsentPage, form url.Values) (core.Policy, error) {
	if form.Get("catalog_stamp") != data.CatalogStamp {
		return core.Policy{}, core.ErrConflict
	}
	choices := form["allow"]
	if form.Has("allow_packed") {
		if len(choices) != 0 {
			return core.Policy{}, core.ErrInvalid
		}
		var err error
		choices, err = unpackIncomingConsentChoices(data.Upstreams, form.Get("allow_packed"))
		if err != nil {
			return core.Policy{}, err
		}
	}
	policy := core.Policy{Upstreams: make(map[string]core.Selection)}
	seen := make(map[string]bool)
	for _, value := range choices {
		if seen[value] {
			return core.Policy{}, core.ErrInvalid
		}
		seen[value] = true
		if value == "all" {
			policy.All = true
			continue
		}
		index, option, _ := strings.Cut(value, ":")
		u, err := strconv.Atoi(index)
		if err != nil || u < 0 || u >= len(data.Upstreams) || strconv.Itoa(u) != index {
			return core.Policy{}, core.ErrInvalid
		}
		upstream := data.Upstreams[u]
		selection := policy.Upstreams[upstream.ID]
		switch option {
		case "all":
			selection.All = true
		case "resources":
			selection.ResourcesAndPrompts = true
		default:
			tool, err := strconv.Atoi(option)
			if err != nil || tool < 0 || tool >= len(upstream.Tools) || strconv.Itoa(tool) != option {
				return core.Policy{}, core.ErrInvalid
			}
			selection.Tools = append(selection.Tools, upstream.Tools[tool])
		}
		policy.Upstreams[upstream.ID] = selection
	}
	return policy, nil
}

// The browser packs one bit per checkbox in displayed order to keep large
// explicit selections within the cabinet's form limits.
func unpackIncomingConsentChoices(upstreams []incomingConsentUpstream, packed string) ([]string, error) {
	count := 1
	for _, upstream := range upstreams {
		count += 2 + len(upstream.Tools)
	}
	size := (count + 7) / 8
	encoding := base64.RawURLEncoding.Strict()
	if len(packed) != encoding.EncodedLen(size) {
		return nil, core.ErrInvalid
	}
	bits, err := encoding.DecodeString(packed)
	if err != nil || len(bits) != size || (count%8 != 0 && bits[size-1]>>uint(count%8) != 0) {
		return nil, core.ErrInvalid
	}
	var choices []string
	index := 0
	checked := func() bool {
		selected := bits[index/8]&(1<<uint(index%8)) != 0
		index++
		return selected
	}
	if checked() {
		choices = append(choices, "all")
	}
	for i, upstream := range upstreams {
		prefix := strconv.Itoa(i) + ":"
		if checked() {
			choices = append(choices, prefix+"all")
		}
		if checked() {
			choices = append(choices, prefix+"resources")
		}
		for j := range upstream.Tools {
			if checked() {
				choices = append(choices, prefix+strconv.Itoa(j))
			}
		}
	}
	return choices, nil
}

func (a *App) completeIncomingConsent(w http.ResponseWriter, r *http.Request, account core.Account,
	session, handle string, approve bool, policy *core.Policy, sourceID string) {
	oauth := a.config.IncomingOAuth
	var decision core.IncomingOAuthDecision
	var err error
	if sourceID != "" {
		decision, err = oauth.ApproveConsentFromGrant(r.Context(), session, handle, sourceID)
	} else {
		decision, err = oauth.DecideConsent(r.Context(), session, handle, approve, policy)
	}
	if err != nil {
		a.failIncomingOAuth(w, r, err, incomingOAuthFlowDiagnostic(err, oauthContinuationError))
		return
	}
	result := page{Title: "Доступ отклонён", Account: account}
	params := url.Values{"error": {"access_denied"}}
	if approve {
		result.Title = "Доступ разрешён"
		result.OAuthCallbackMessage = "Вернитесь к клиенту в течение минуты, чтобы завершить подключение."
		params = url.Values{"code": {decision.Code}}
	}
	target := a.incomingOAuthCallback(decision.RedirectURI, decision.State, params)
	a.renderIncomingOAuthCallback(w, r, target, http.StatusOK, result)
}
