package core

import (
	"context"
	"database/sql"
	"errors"
	"reflect"
	"slices"
)

type Selection struct {
	All                 bool
	Tools               []string
	ResourcesAndPrompts bool `json:",omitempty"`
}

type Policy struct {
	All       bool
	Upstreams map[string]Selection
}

// Allows evaluates the saved policy for an upstream and tool in the owner's catalog.
func (p Policy) Allows(upstream, tool string) bool {
	if p.All {
		return true
	}
	selection, ok := p.Upstreams[upstream]
	return ok && (selection.All || slices.Contains(selection.Tools, tool))
}

// ForUpstreams copies the settings for the supplied upstreams, including saved
// tool names absent from the current catalog.
func (p Policy) ForUpstreams(upstreams []Upstream) Policy {
	result := Policy{All: p.All, Upstreams: make(map[string]Selection)}
	for _, u := range upstreams {
		if selection, ok := p.Upstreams[u.ID]; ok {
			selection.Tools = slices.Clone(selection.Tools)
			result.Upstreams[u.ID] = selection
		}
	}
	return result
}

type Grant struct {
	ID, Name, Kind, Secret string
	Protected, Disabled    bool
	Policy                 Policy
	LinkID                 string              `json:",omitempty"`
	AutoCIMD               *incomingAutoGrant  `json:",omitempty"`
	DCR                    *IncomingDCRBinding `json:",omitempty"`
}

// CanCopyPolicy reports whether the grant is an active source of its own policy.
func (g Grant) CanCopyPolicy() bool {
	return !g.Disabled && (g.Kind == "token" || g.Kind == "link" || g.Kind == "oauth" && g.LinkID == "")
}

// CanCopyPolicyToManualGrant also allows saved policies of disabled manual grants.
func (g Grant) CanCopyPolicyToManualGrant() bool {
	return g.Kind == "token" || g.Kind == "link" || g.CanCopyPolicy()
}

func (s *Core) Grants(ctx context.Context, owner string) ([]Grant, error) {
	return list[Grant](ctx, s, s.db, owner, "grant")
}

// Grant loads one grant owned by the account.
func (s *Core) Grant(ctx context.Context, owner, id string) (Grant, error) {
	return read[Grant](ctx, s, s.db, owner, "grant", id)
}

func (s *Core) SaveGrant(ctx context.Context, owner string, g Grant) (Grant, error) {
	return s.saveGrant(ctx, owner, g, nil, nil, "")
}

// SaveGrantIfCurrent replaces a grant if it and the optional upstream catalog still match the observed state.
func (s *Core) SaveGrantIfCurrent(ctx context.Context, owner string, next, expected Grant, catalog *Upstream) (Grant, error) {
	if next.ID == "" || next.ID != expected.ID {
		return Grant{}, ErrInvalid
	}
	return s.saveGrant(ctx, owner, next, &expected, catalog, "")
}

// SaveManualGrantFromPolicy copies an owned policy into a new or unchanged manual grant.
func (s *Core) SaveManualGrantFromPolicy(ctx context.Context, owner string, next Grant, expected *Grant, sourceID string) (Grant, error) {
	if (next.Kind != "token" && next.Kind != "link") || sourceID == "" || sourceID == next.ID ||
		(expected == nil && next.ID != "") || (expected != nil && (next.ID == "" || next.ID != expected.ID)) {
		return Grant{}, ErrInvalid
	}
	return s.saveGrant(ctx, owner, next, expected, nil, sourceID)
}

func (s *Core) copyOwnedPolicy(ctx context.Context, tx *sql.Tx, owner, sourceID string, allowDisabledManual bool) (Policy, error) {
	source, err := s.lockGrant(ctx, tx, owner, sourceID)
	if err != nil {
		return Policy{}, err
	}
	if !source.CanCopyPolicy() && !(allowDisabledManual && source.CanCopyPolicyToManualGrant()) {
		return Policy{}, ErrNotFound
	}
	upstreams, err := list[Upstream](ctx, s, tx, owner, "upstream")
	if err != nil {
		return Policy{}, err
	}
	return source.Policy.ForUpstreams(upstreams), nil
}

func (s *Core) saveGrant(ctx context.Context, owner string, g Grant, expected *Grant, catalog *Upstream, sourceID string) (Grant, error) {
	if g.Name == "" || len(g.Name) > 512 {
		return Grant{}, ErrInvalid
	}
	switch g.Kind {
	case "token", "link", "oauth":
	default:
		return Grant{}, ErrInvalid
	}
	err := s.write(ctx, func(tx *sql.Tx) error {
		// Lock grants in ID order so reciprocal copies cannot deadlock.
		sourceFirst := sourceID != "" && (g.ID == "" || sourceID < g.ID)
		if sourceFirst {
			var err error
			g.Policy, err = s.copyOwnedPolicy(ctx, tx, owner, sourceID, true)
			if err != nil {
				return err
			}
		} else if sourceID != "" {
			// Reject linked OAuth grants before locking the target. Refresh
			// locks the linked OAuth grant before its manual link.
			source, err := read[Grant](ctx, s, tx, owner, "grant", sourceID)
			if err != nil {
				return err
			}
			if !source.CanCopyPolicyToManualGrant() {
				return ErrNotFound
			}
		}
		if g.ID == "" {
			if g.Kind == "oauth" || g.LinkID != "" {
				return ErrInvalid
			}
			g.ID, g.Secret, g.AutoCIMD = random(), random(), nil
			g.DCR = nil
		} else {
			old, err := s.lockGrant(ctx, tx, owner, g.ID)
			if err != nil {
				return err
			}
			if expected != nil && !reflect.DeepEqual(old, *expected) {
				return ErrConflict
			}
			if old.Kind != g.Kind {
				return ErrInvalid
			}
			g.Secret = old.Secret
			g.LinkID = old.LinkID
			g.AutoCIMD = old.AutoCIMD
			g.DCR = old.DCR
		}
		if sourceID != "" && !sourceFirst {
			var err error
			g.Policy, err = s.copyOwnedPolicy(ctx, tx, owner, sourceID, true)
			if err != nil {
				return err
			}
		}
		if g.LinkID != "" {
			g.Policy = Policy{}
		}
		if catalog != nil {
			current, err := read[Upstream](ctx, s, tx, owner, "upstream", catalog.ID)
			if err != nil {
				return err
			}
			if !sameConfig(current, *catalog) || !reflect.DeepEqual(current.Catalog, catalog.Catalog) {
				return ErrConflict
			}
		}
		lookup := g.Secret
		if g.Kind == "oauth" {
			lookup = ""
		}
		return s.store(ctx, tx, owner, "grant", g.ID, lookup, g)
	})
	if err != nil {
		return Grant{}, err
	}
	return g, nil
}

// lockGrant serializes grant writes and returns the latest committed version
// after any concurrent writer releases the row.
func (s *Core) lockGrant(ctx context.Context, tx *sql.Tx, owner, id string) (Grant, error) {
	var raw string
	err := tx.QueryRowContext(ctx, `
		UPDATE bridge_records SET value=value
		WHERE owner=$1 AND kind='grant' AND id=$2 RETURNING value`, owner, id).Scan(&raw)
	if err != nil {
		return Grant{}, missing(err)
	}
	var grant Grant
	err = s.decode(owner, "grant", id, raw, &grant)
	return grant, err
}

func (s *Core) DeleteGrant(ctx context.Context, owner, id string) error {
	return s.deleteRecord(ctx, owner, "grant", id)
}

func (s *Core) lookupGrant(ctx context.Context, db executor, secret string) (string, Grant, error) {
	var owner, id, raw string
	err := db.QueryRowContext(ctx, `
		SELECT r.owner, r.id, r.value
		FROM bridge_records r JOIN bridge_accounts a ON a.id = r.owner
		WHERE r.kind = 'grant' AND r.lookup = $1 AND a.blocked = FALSE`, digest(secret)).Scan(&owner, &id, &raw)
	if errors.Is(err, sql.ErrNoRows) {
		return "", Grant{}, ErrDenied
	}
	if err != nil {
		return "", Grant{}, err
	}
	var g Grant
	if err := s.decode(owner, "grant", id, raw, &g); err != nil {
		return "", Grant{}, err
	}
	if g.Disabled {
		return "", Grant{}, ErrDenied
	}
	return owner, g, nil
}

func (s *Core) Resolve(ctx context.Context, link, bearer string) (string, Grant, error) {
	// Serialize the link and bearer reads with grant and account writes in this Core.
	s.mu.Lock()
	defer s.mu.Unlock()
	var owner string
	var grant Grant
	if link != "" {
		var err error
		owner, grant, err = s.lookupGrant(ctx, s.db, link)
		if err != nil {
			return "", Grant{}, err
		}
		if grant.Kind != "link" {
			return "", Grant{}, ErrDenied
		}
		if !grant.Protected {
			return owner, grant, nil
		}
	}
	if bearer == "" {
		return "", Grant{}, ErrDenied
	}
	auth, g, err := s.lookupGrant(ctx, s.db, bearer)
	if err != nil {
		return "", Grant{}, err
	}
	if g.Kind != "token" {
		return "", Grant{}, ErrDenied
	}
	if link == "" {
		return auth, g, nil
	}
	if auth != owner {
		return "", Grant{}, ErrDenied
	}
	return owner, grant, nil
}
