package core

import "testing"

func TestIncomingOAuthResource(t *testing.T) {
	for _, driver := range []string{"sqlite", "postgres"} {
		t.Run(driver, func(t *testing.T) {
			s, oauth := oauthTestService(t, storageConfig(t, driver), oauthTestClients())
			ctx := t.Context()
			_ = oauthTestSession(t, s, "owner")
			link, err := s.SaveGrant(ctx, "owner", Grant{Name: "protected", Kind: "link", Protected: true})
			checkAccountErr(t, err, nil)
			path := "/mcp/" + link.Secret
			check := func(resourcePath string, available bool) {
				t.Helper()
				got, ok := s.IncomingOAuthResource(ctx, oauth, resourcePath)
				want := ""
				if available {
					want = oauth.Origin() + resourcePath
				}
				if ok != available || got != want {
					t.Fatal("unexpected OAuth resource availability")
				}
			}
			check("/mcp", true)
			check(path, true)
			_, err = s.db.ExecContext(ctx, "UPDATE bridge_accounts SET blocked=TRUE WHERE id=$1", "owner")
			checkAccountErr(t, err, nil)
			check(path, false)
			_, err = s.db.ExecContext(ctx, "UPDATE bridge_accounts SET blocked=FALSE WHERE id=$1", "owner")
			checkAccountErr(t, err, nil)
			check(path, true)
			link.Protected = false
			_, err = s.SaveGrant(ctx, "owner", link)
			checkAccountErr(t, err, nil)
			check(path, false)
		})
	}
}
