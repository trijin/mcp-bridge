package web

import (
	"errors"
	"net/http"

	"mcp-bridge/internal/core"
)

type incomingOAuthGrantPage struct {
	ID, Action, LinkName         string
	Linked, LinkUnavailable, All bool
	Disabled                     bool
	Upstreams                    []incomingConsentUpstream
}

func (a *App) incomingOAuthGrant(w http.ResponseWriter, r *http.Request, account core.Account) {
	ctx := r.Context()
	grant, err := a.db.Grant(ctx, account.ID, r.PathValue("id"))
	if err == nil && grant.Kind != "oauth" {
		err = core.ErrNotFound
	}
	if err != nil {
		a.fail(w, r, err)
		return
	}
	data := incomingOAuthGrantPage{
		ID: grant.ID, Action: grantPath(grant.ID) + "/oauth/revoke",
		Linked: grant.LinkID != "", Disabled: grant.Disabled,
	}
	policy := grant.Policy
	if data.Linked {
		link, err := a.db.Grant(ctx, account.ID, grant.LinkID)
		if err != nil && !errors.Is(err, core.ErrNotFound) {
			a.fail(w, r, err)
			return
		}
		data.LinkUnavailable = link.Kind != "link" || !link.Protected || link.Disabled
		if link.Kind == "link" {
			data.LinkName = link.Name
		}
		policy = link.Policy
	}
	if !data.LinkUnavailable {
		upstreams, err := a.db.Upstreams(ctx, account.ID)
		if err != nil {
			a.fail(w, r, err)
			return
		}
		data.All = policy.All
		data.Upstreams = incomingConsentUpstreams(upstreams, policy, true)
	}
	a.render(w, r, http.StatusOK, "incoming_oauth_grant", page{Title: grant.Name, Section: "access", Account: account, Data: data})
}

func (a *App) revokeIncomingOAuthGrant(w http.ResponseWriter, r *http.Request, account core.Account) {
	if !knownGrantFields(r.PostForm) {
		a.fail(w, r, core.ErrInvalid)
		return
	}
	if err := a.db.RevokeIncomingOAuthGrant(r.Context(), account.ID, r.PathValue("id")); err != nil {
		a.fail(w, r, err)
		return
	}
	http.Redirect(w, r, "/access", http.StatusSeeOther)
}
