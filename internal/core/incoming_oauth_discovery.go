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
	return s.incomingOAuthResource(ctx, oauth, path)
}

// IncomingDCRResource returns the resource identifier when this issuer has DCR enabled.
func (s *Core) IncomingDCRResource(ctx context.Context, oauth *IncomingOAuth, path string) (string, bool) {
	if !oauth.BoundTo(s) {
		return "", false
	}
	if enabled, err := oauth.IncomingDCREnabled(ctx); err != nil || !enabled {
		return "", false
	}
	return s.incomingOAuthResource(ctx, oauth, path)
}

func (s *Core) incomingOAuthResource(ctx context.Context, oauth *IncomingOAuth, path string) (string, bool) {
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
