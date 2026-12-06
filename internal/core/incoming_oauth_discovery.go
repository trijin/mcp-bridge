package core

import (
	"context"
	"strings"
)

// IncomingOAuthResource returns only the public identifier of an available OAuth resource.
func (s *Core) IncomingOAuthResource(ctx context.Context, oauth *IncomingOAuth, path string) (string, bool) {
	if !oauth.BoundTo(s) {
		return "", false
	}
	if static, cimd, _ := oauth.IncomingOAuthModes(ctx); !static && !cimd {
		return "", false
	}
	if path == "/mcp" {
		return oauth.origin + path, true
	}
	link, ok := strings.CutPrefix(path, "/mcp/")
	if !ok || !oauthNonceValid(link) {
		return "", false
	}
	_, grant, err := s.lookupGrant(ctx, s.db, link)
	if err != nil || grant.Kind != "link" || !grant.Protected || grant.Secret != link {
		return "", false
	}
	return oauth.origin + path, true
}
