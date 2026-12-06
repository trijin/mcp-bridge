package core

import (
	"bytes"
	"context"
	"encoding/base64"
	"testing"
)

func grantTestAccounts(t *testing.T, ctx context.Context, driver string) (*Core, Account, Account) {
	t.Helper()
	s, err := Open(ctx, storageConfig(t, driver))
	checkAccountErr(t, err, nil)
	t.Cleanup(func() { s.Close() })
	other, err := s.Register(ctx, "admin", "test-password", "")
	checkAccountErr(t, err, nil)
	checkAccountErr(t, s.SetSettings(ctx, other.ID, Settings{Registration: "open", PrivateMode: "deny"}), nil)
	owner, err := s.Register(ctx, "owner", "test-password", "")
	checkAccountErr(t, err, nil)
	return s, owner, other
}

func TestPolicyAllows(t *testing.T) {
	p := Policy{Upstreams: map[string]Selection{
		"upstream-one": {Tools: []string{"read", "create-item"}},
		"upstream-two": {All: true},
	}}
	tests := []struct {
		upstream, tool string
		want           bool
	}{
		{"upstream-one", "read", true},
		{"upstream-one", "create-item", true},
		{"upstream-one", "Read", false},
		{"upstream-one", "read-item", false},
		{"upstream-one", "update-item", false},
		{"upstream-two", "new-tool", true},
		{"new-upstream", "read", false},
	}
	for _, tc := range tests {
		if got := p.Allows(tc.upstream, tc.tool); got != tc.want {
			t.Errorf("Allows(%q, %q) = %t, want %t", tc.upstream, tc.tool, got, tc.want)
		}
	}
	if (Policy{}).Allows("upstream-one", "read") {
		t.Error("empty policy allowed a tool")
	}
	if !(Policy{All: true}).Allows("new-upstream", "new-tool") {
		t.Error("All denied a new upstream or tool")
	}
}

func TestResolveManualGrants(t *testing.T) {
	for _, driver := range []string{"sqlite", "postgres"} {
		t.Run(driver, func(t *testing.T) {
			ctx := context.Background()
			s, owner, other := grantTestAccounts(t, ctx, driver)
			save := func(who string, g Grant) Grant {
				t.Helper()
				g, err := s.SaveGrant(ctx, who, g)
				checkAccountErr(t, err, nil)
				return g
			}
			token := save(owner.ID, Grant{Name: "Token", Kind: "token"})
			foreignToken := save(other.ID, Grant{Name: "Other token", Kind: "token", Policy: Policy{All: true}})
			anonymous := save(owner.ID, Grant{Name: "Anonymous", Kind: "link"})
			protected := save(owner.ID, Grant{Name: "Protected", Kind: "link", Protected: true, Policy: Policy{All: true}})
			resolve := func(link, bearer string, want Grant, wantErr error) Grant {
				t.Helper()
				who, g, err := s.Resolve(ctx, link, bearer)
				checkAccountErr(t, err, wantErr)
				if err == nil && (who != owner.ID || g.ID != want.ID || g.Kind != want.Kind) {
					t.Fatal("resolved an unexpected grant or owner")
				}
				if err != nil && (who != "" || g.ID != "" || g.Secret != "") {
					t.Fatal("failed resolution returned a credential")
				}
				return g
			}
			resolve("", token.Secret, token, nil)
			resolve(anonymous.Secret, "", anonymous, nil)
			resolve(anonymous.Secret, foreignToken.Secret, anonymous, nil)
			g := resolve(protected.Secret, token.Secret, protected, nil)
			if !g.Policy.Allows("upstream", "new-tool") || token.Policy.Allows("upstream", "new-tool") {
				t.Fatal("protected link must apply its policy independently of the token's policy")
			}
			for _, pair := range [][2]string{
				{"", ""}, {"", token.ID}, {"", anonymous.Secret}, {"", protected.Secret},
				{anonymous.ID, ""}, {token.Secret, ""}, {token.Secret, token.Secret},
				{protected.Secret, ""}, {protected.Secret, foreignToken.Secret},
				{protected.Secret, anonymous.Secret}, {protected.Secret, protected.Secret},
				{"missing-link", token.Secret},
			} {
				resolve(pair[0], pair[1], Grant{}, ErrDenied)
			}

			protected.Policy = Policy{Upstreams: map[string]Selection{"upstream": {Tools: []string{"read"}}}}
			save(owner.ID, protected)
			g = resolve(protected.Secret, token.Secret, protected, nil)
			if !g.Policy.Allows("upstream", "read") || g.Policy.Allows("upstream", "new-tool") {
				t.Fatal("resolution did not apply the updated link policy")
			}
			token.Policy = Policy{All: true}
			save(owner.ID, token)
			g = resolve("", token.Secret, token, nil)
			if !g.Policy.Allows("upstream", "new-tool") {
				t.Fatal("resolution did not apply the updated token policy")
			}
			token.Disabled = true
			save(owner.ID, token)
			resolve("", token.Secret, Grant{}, ErrDenied)
			resolve(protected.Secret, token.Secret, Grant{}, ErrDenied)
			token.Disabled = false
			save(owner.ID, token)

			protected.Disabled = true
			save(owner.ID, protected)
			resolve(protected.Secret, token.Secret, Grant{}, ErrDenied)
			protected.Disabled = false
			save(owner.ID, protected)

			// Blocking the owner takes effect independently of the unfinished administration workflow.
			_, err := s.db.ExecContext(ctx, "UPDATE bridge_accounts SET blocked=TRUE WHERE id=$1", owner.ID)
			checkAccountErr(t, err, nil)
			resolve("", token.Secret, Grant{}, ErrDenied)
			resolve(anonymous.Secret, "", Grant{}, ErrDenied)
			resolve(protected.Secret, token.Secret, Grant{}, ErrDenied)
			_, err = s.db.ExecContext(ctx, "UPDATE bridge_accounts SET blocked=FALSE WHERE id=$1", owner.ID)
			checkAccountErr(t, err, nil)
			resolve(protected.Secret, token.Secret, protected, nil)

			checkAccountErr(t, s.DeleteGrant(ctx, owner.ID, token.ID), nil)
			resolve("", token.Secret, Grant{}, ErrDenied)
			resolve(protected.Secret, token.Secret, Grant{}, ErrDenied)
			checkAccountErr(t, s.DeleteGrant(ctx, owner.ID, anonymous.ID), nil)
			resolve(anonymous.Secret, "", Grant{}, ErrDenied)
		})
	}
}

func TestStoredManualGrants(t *testing.T) {
	for _, driver := range []string{"sqlite", "postgres"} {
		t.Run(driver, func(t *testing.T) {
			ctx := context.Background()
			s, owner, other := grantTestAccounts(t, ctx, driver)
			const chosenSecret = "fixture-client-secret"
			source, err := s.SaveGrant(ctx, owner.ID, Grant{
				Name:   "Source",
				Kind:   "token",
				Secret: chosenSecret,
				Policy: Policy{Upstreams: map[string]Selection{
					"explicit": {Tools: []string{"read"}},
					"all":      {All: true},
				}},
			})
			checkAccountErr(t, err, nil)
			copyGrant, err := s.SaveGrant(ctx, owner.ID, Grant{
				Name: "Copy", Kind: "link", Secret: source.Secret, Policy: source.Policy,
			})
			checkAccountErr(t, err, nil)
			if source.Secret == chosenSecret || source.Secret == copyGrant.Secret ||
				source.Secret == source.ID || copyGrant.Secret == copyGrant.ID {
				t.Fatal("the server did not issue independent credentials")
			}
			for _, g := range []Grant{source, copyGrant} {
				secretBytes, err := base64.RawURLEncoding.DecodeString(g.Secret)
				if err != nil || len(secretBytes) != 32 {
					t.Fatal("unexpected generated credential format")
				}
				var raw, hash string
				err = s.db.QueryRowContext(ctx, "SELECT value,lookup FROM bridge_records WHERE owner=$1 AND kind='grant' AND id=$2", owner.ID, g.ID).Scan(&raw, &hash)
				checkAccountErr(t, err, nil)
				ciphertext, err := base64.RawStdEncoding.DecodeString(raw)
				if err != nil || len(ciphertext) < 28 || bytes.Contains(ciphertext, []byte(g.Secret)) || hash != digest(g.Secret) {
					t.Fatal("expected ciphertext and hashed lookup for the credential")
				}
			}

			foreign, err := s.Grants(ctx, other.ID)
			checkAccountErr(t, err, nil)
			if len(foreign) != 0 {
				t.Fatal("administrator received another account's grants")
			}
			_, err = s.SaveGrant(ctx, other.ID, source)
			checkAccountErr(t, err, ErrNotFound)
			checkAccountErr(t, s.DeleteGrant(ctx, other.ID, source.ID), ErrNotFound)
			_, err = s.SaveGrant(ctx, owner.ID, Grant{ID: source.ID, Name: "Wrong kind", Kind: "link"})
			checkAccountErr(t, err, ErrInvalid)
			_, err = s.SaveGrant(ctx, owner.ID, Grant{Name: "OAuth", Kind: "oauth"})
			checkAccountErr(t, err, ErrInvalid)

			originalSecret := source.Secret
			source.Secret = chosenSecret
			source.Policy.Upstreams["explicit"].Tools[0] = "write"
			source.Policy.Upstreams["all"] = Selection{}
			source, err = s.SaveGrant(ctx, owner.ID, source)
			checkAccountErr(t, err, nil)
			if source.Secret != originalSecret {
				t.Fatal("editing replaced the issued secret")
			}
			listed, err := s.Grants(ctx, owner.ID)
			checkAccountErr(t, err, nil)
			if len(listed) != 2 {
				t.Fatal("owner did not receive both grants")
			}
			for _, g := range listed {
				switch g.ID {
				case source.ID:
					if g.Secret != originalSecret || !g.Policy.Allows("explicit", "write") || g.Policy.Allows("explicit", "read") {
						t.Fatal("owner cannot read the original token with its updated policy")
					}
				case copyGrant.ID:
					if g.Secret != copyGrant.Secret || !g.Policy.Allows("explicit", "read") ||
						g.Policy.Allows("explicit", "write") || !g.Policy.Allows("all", "new-tool") {
						t.Fatal("editing the source changed the saved copy")
					}
				default:
					t.Fatal("owner received an unexpected grant")
				}
			}
			_, _, err = s.Resolve(ctx, "", chosenSecret)
			checkAccountErr(t, err, ErrDenied)
			_, _, err = s.Resolve(ctx, "", originalSecret)
			checkAccountErr(t, err, nil)
		})
	}
}
