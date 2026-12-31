package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"reflect"

	"mcp-bridge/internal/core"
)

type CoreBackend struct {
	DB            *core.Core
	IncomingOAuth *core.IncomingOAuth
	OutboundCIMD  *OutboundCIMD
	httpClient    func() *http.Client
}

func (b CoreBackend) upstreamHTTPClient() *http.Client {
	if b.httpClient != nil {
		return b.httpClient()
	}
	return HTTPClient(b.NetworkPolicy)
}

func (b CoreBackend) NetworkPolicy(ctx context.Context) (NetworkPolicy, error) {
	s, err := b.DB.Settings(ctx)
	if err != nil {
		return NetworkPolicy{}, err
	}
	p := NetworkPolicy{Revision: s.NetworkRevision, AllowPrivate: s.PrivateMode == "all"}
	if s.PrivateMode == "selected" || s.PrivateMode == "all" {
		for _, v := range s.AllowedCIDRs {
			n, err := netip.ParsePrefix(v)
			if err != nil {
				addr, e := netip.ParseAddr(v)
				if e != nil {
					return NetworkPolicy{}, err
				}
				n = netip.PrefixFrom(addr, addr.BitLen())
			}
			p.Allowed = append(p.Allowed, n)
		}
	}
	return p, nil
}

func upstream(v core.Upstream) Upstream {
	u := Upstream{ID: v.ID, URL: v.URL, Transport: v.Transport, AuthRevision: v.AuthRevision, Catalog: v.Catalog, Debug: v.Debug}
	switch v.Auth {
	case "", "none":
	case "bearer":
		u.Headers = map[string]string{"Authorization": "Bearer " + v.Secret}
		u.AuthError = v.Secret == ""
	case "headers":
		if err := json.Unmarshal([]byte(v.Secret), &u.Headers); err != nil || len(u.Headers) == 0 {
			u.AuthError = true
		}
	case "oauth":
		u.authOAuth = true
		secret, ok := readUpstreamOAuth(v)
		u.authOAuthStatic = ok && secret.staticSubscriptionClient()
		u.AuthError = !ok || !secret.activeAccessToken()
		if !u.AuthError {
			u.Headers = map[string]string{"Authorization": "Bearer " + secret.AccessToken}
			u.AuthExpiresAt = secret.ExpiresAt
		}
	default:
		u.AuthError = true
	}
	return u
}

func (b CoreBackend) Resolve(ctx context.Context, link, bearer string) (Access, error) {
	return b.resolve(ctx, b.IncomingOAuth, link, bearer)
}

func (b CoreBackend) resolveIncoming(ctx context.Context, link, bearer, path, origin string) (Access, error) {
	return b.resolve(ctx, b.incomingOAuth(link, path, origin), link, bearer)
}

func (b CoreBackend) incomingOAuth(link, path, origin string) *core.IncomingOAuth {
	oauth := b.IncomingOAuth
	if oauth != nil && (path != incomingMCPPath(link) || origin != oauth.Origin()) {
		return nil
	}
	return oauth
}

func (b CoreBackend) resolve(ctx context.Context, oauth *core.IncomingOAuth, link, bearer string) (Access, error) {
	owner, grant, err := b.DB.ResolveWithIncomingOAuth(ctx, oauth, link, bearer)
	if err != nil {
		return Access{}, err
	}
	return b.accessWithCatalog(ctx, owner, grant)
}

func (b CoreBackend) accessWithCatalog(ctx context.Context, owner string, grant core.Grant) (Access, error) {
	items, err := b.DB.Upstreams(ctx, owner)
	if err != nil {
		return Access{}, err
	}
	a := Access{AccountID: owner, GrantID: grant.ID}
	for _, v := range items {
		selection, ok := grant.Policy.Upstreams[v.ID]
		if !grant.Policy.All && !ok {
			continue
		}
		u := upstream(v)
		u.AllTools = grant.Policy.All || selection.All
		u.ResourcesAndPrompts = selection.ResourcesAndPrompts
		u.Tools = make(map[string]bool, len(selection.Tools))
		for _, name := range selection.Tools {
			u.Tools[name] = true
		}
		a.Upstreams = append(a.Upstreams, u)
	}
	return a, nil
}

// A catalog change may have been read after a permission edit. Recheck the
// effective grant after projecting the catalog and before emitting a signal.
func (b CoreBackend) incomingCatalogCandidate(ctx context.Context, id incomingIdentity, origin string) (Access, func(context.Context) (bool, error), error) {
	oauth := b.incomingOAuth(id.link, id.path, origin)
	owner, grant, err := b.DB.ResolveWithIncomingOAuth(ctx, oauth, id.link, id.bearer)
	if err != nil || owner != id.account || grant.ID != id.grant {
		return Access{}, nil, errIncomingDenied
	}
	a, err := b.accessWithCatalog(ctx, owner, grant)
	if err != nil {
		return Access{}, nil, err
	}
	confirm := func(ctx context.Context) (bool, error) {
		owner, current, err := b.DB.ResolveWithIncomingOAuth(ctx, oauth, id.link, id.bearer)
		if err != nil || owner != id.account || current.ID != id.grant {
			return false, errIncomingDenied
		}
		return reflect.DeepEqual(grant.Policy, current.Policy), nil
	}
	return a, confirm, nil
}

func (b CoreBackend) Refresh(ctx context.Context, owner, id string) error {
	v, err := b.DB.Upstream(ctx, owner, id)
	if err != nil {
		return err
	}
	v, err = b.upstreamWithFreshOAuth(ctx, owner, v)
	if err != nil {
		return err
	}
	o := b.DB.ObserveUpstream(owner, id)
	defer o.Close()
	tools, err := Catalog(ctx, b.upstreamHTTPClient(), upstream(v))
	if err != nil {
		return err
	}
	return o.CatalogFor(ctx, v, tools)
}

func (b CoreBackend) CheckAvailability(ctx context.Context, owner, id string) error {
	v, err := b.DB.Upstream(ctx, owner, id)
	if err != nil {
		return err
	}
	v, err = b.upstreamWithFreshOAuth(ctx, owner, v)
	if err != nil {
		return err
	}
	o := b.DB.ObserveUpstream(owner, id)
	defer o.Close()
	err = Probe(ctx, b.upstreamHTTPClient(), upstream(v))
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return errors.Join(err, o.AvailabilityFor(ctx, v, err == nil))
}
