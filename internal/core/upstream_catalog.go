package core

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"net/url"
	"reflect"
	"slices"
	"sort"
	"strings"
	"time"
)

type Upstream struct {
	AuthRevision                           uint64
	DebugRevision                          uint64
	ID, Name, URL, Transport, Auth, Secret string
	Debug                                  bool
	Catalog                                []json.RawMessage
	Unavailable                            bool
}

type Target struct{ Owner, ID string }

// ListTargets enumerates active accounts' upstreams for instance workers.
func (s *Core) ListTargets(ctx context.Context) (targets []Target, err error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT r.owner, r.id
		FROM bridge_records r JOIN bridge_accounts a ON a.id = r.owner
		WHERE r.kind = 'upstream' AND a.blocked = FALSE
		ORDER BY r.owner, r.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var t Target
		if err = rows.Scan(&t.Owner, &t.ID); err != nil {
			return nil, err
		}
		targets = append(targets, t)
	}
	return targets, rows.Err()
}

func (s *Core) Upstreams(ctx context.Context, owner string) ([]Upstream, error) {
	return list[Upstream](ctx, s, s.db, owner, "upstream")
}

func (s *Core) Upstream(ctx context.Context, owner, id string) (Upstream, error) {
	return read[Upstream](ctx, s, s.db, owner, "upstream", id)
}

// ActiveUpstream is used before exchanging OAuth credentials on an account's behalf.
func (s *Core) ActiveUpstream(ctx context.Context, owner, id string) (Upstream, error) {
	a, err := account(ctx, s.db, owner)
	if err != nil {
		return Upstream{}, err
	}
	if a.Blocked {
		return Upstream{}, ErrDenied
	}
	return s.Upstream(ctx, owner, id)
}

func (s *Core) SaveUpstream(ctx context.Context, owner string, u Upstream) (Upstream, error) {
	return s.saveUpstream(ctx, owner, u, nil)
}

// SaveUpstreamIfCurrent edits a connection against the previously loaded configuration.
func (s *Core) SaveUpstreamIfCurrent(ctx context.Context, owner string, next, expected Upstream) (Upstream, error) {
	if next.ID == "" || next.ID != expected.ID {
		return Upstream{}, ErrInvalid
	}
	return s.saveUpstream(ctx, owner, next, &expected)
}

func (s *Core) saveUpstream(ctx context.Context, owner string, u Upstream, expected *Upstream) (Upstream, error) {
	addr, err := url.Parse(u.URL)
	if err != nil || addr.Hostname() == "" || addr.User != nil || strings.Contains(u.URL, "#") ||
		(addr.Scheme != "http" && addr.Scheme != "https") || u.Name == "" {
		return Upstream{}, ErrInvalid
	}
	switch u.Transport {
	case "", "auto", "streamable", "sse":
	default:
		return Upstream{}, ErrInvalid
	}
	switch u.Auth {
	case "", "none", "bearer", "headers", "oauth":
	default:
		return Upstream{}, ErrInvalid
	}
	err = s.write(ctx, func(tx *sql.Tx) error {
		u.Catalog = nil
		u.Unavailable = false
		if u.ID == "" {
			u.ID = random()
			u.AuthRevision = 1
			u.DebugRevision = 0
			if err := s.notice(ctx, tx, owner, "upstream_added", u.Name, true); err != nil {
				return err
			}
		} else {
			old, err := read[Upstream](ctx, s, tx, owner, "upstream", u.ID)
			if err != nil {
				return err
			}
			if expected != nil && (!sameConfig(old, *expected) || old.Debug != expected.Debug || old.DebugRevision != expected.DebugRevision) {
				return ErrConflict
			}
			if u.Secret == "" && u.Auth == old.Auth && u.URL == old.URL {
				u.Secret = old.Secret
			}
			u.AuthRevision = old.AuthRevision
			u.DebugRevision = old.DebugRevision
			if u.Debug != old.Debug {
				u.DebugRevision++
			}
			u.Unavailable = old.Unavailable
			if sameConfig(old, u) && old.Secret == u.Secret {
				u.Catalog = old.Catalog
			} else {
				u.AuthRevision++
			}
		}
		return s.store(ctx, tx, owner, "upstream", u.ID, "", u)
	})
	if err != nil {
		return Upstream{}, err
	}
	return u, nil
}

func (s *Core) DeleteUpstream(ctx context.Context, owner, id string) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		if err := remove(ctx, tx, owner, "upstream", id); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, "DELETE FROM bridge_records WHERE owner=$1 AND ((kind='episode' AND id=$2) OR kind=$3)", owner, id, upstreamDCRKind(id))
		return err
	})
}

// An OAuth refresh changes the secret while keeping the same configuration.
func sameConfig(a, b Upstream) bool {
	return a.ID == b.ID && a.URL == b.URL && a.Transport == b.Transport && a.Auth == b.Auth && a.AuthRevision == b.AuthRevision
}

func toolset(tools []json.RawMessage) (map[string]map[string]any, error) {
	items := make(map[string]map[string]any, len(tools))
	for _, raw := range tools {
		var item map[string]any
		if !json.Valid(raw) {
			return nil, ErrInvalid
		}
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.UseNumber()
		if err := decoder.Decode(&item); err != nil {
			return nil, ErrInvalid
		}
		name, ok := item["name"].(string)
		if !ok || name == "" {
			return nil, ErrInvalid
		}
		if _, exists := items[name]; exists {
			return nil, ErrInvalid
		}
		items[name] = item
	}
	return items, nil
}

// CatalogFor replaces the catalog after all pages have been fetched successfully.
func (s *Core) CatalogFor(ctx context.Context, owner string, expected Upstream, tools []json.RawMessage) error {
	o := s.ObserveUpstream(owner, expected.ID)
	defer o.Close()
	return o.CatalogFor(ctx, expected, tools)
}

// CatalogFor replaces the complete catalog and records availability in the same transaction.
func (o *UpstreamObservation) CatalogFor(ctx context.Context, expected Upstream, tools []json.RawMessage) error {
	next, err := toolset(tools)
	if err != nil {
		return err
	}
	s, owner := o.db, o.target.Owner
	return o.write(ctx, expected, func(tx *sql.Tx, u Upstream, current bool) error {
		prev, err := toolset(u.Catalog)
		if err != nil {
			return err
		}
		events := map[string][]string{}
		for name, item := range next {
			old, ok := prev[name]
			if !ok {
				events["tools_added"] = append(events["tools_added"], name)
			} else if !reflect.DeepEqual(old, item) {
				events["tools_changed"] = append(events["tools_changed"], name)
			}
		}
		for name := range prev {
			if _, ok := next[name]; !ok {
				events["tools_removed"] = append(events["tools_removed"], name)
			}
		}
		for _, event := range []string{"tools_added", "tools_changed", "tools_removed"} {
			names := events[event]
			sort.Strings(names)
			for _, name := range names {
				if err := s.notice(ctx, tx, owner, event, u.Name+" / "+name, true); err != nil {
					return err
				}
			}
		}
		if current && u.Unavailable {
			if err := s.transitionAvailability(ctx, tx, owner, &u, true); err != nil {
				return err
			}
		}
		u.Catalog = tools
		return s.store(ctx, tx, owner, "upstream", u.ID, "", u)
	})
}

// SetUpstreamDebug changes only the capture flag if it matches the observed state.
func (s *Core) SetUpstreamDebug(ctx context.Context, owner, id string, revision, debugRevision uint64, previous, enabled bool) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		u, err := read[Upstream](ctx, s, tx, owner, "upstream", id)
		if err != nil {
			return err
		}
		if u.Debug != previous || u.AuthRevision != revision || u.DebugRevision != debugRevision {
			return ErrConflict
		}
		u.Debug = enabled
		u.DebugRevision++
		return s.store(ctx, tx, owner, "upstream", u.ID, "", u)
	})
}

type DebugEntry struct {
	UpstreamID   string
	At           time.Time
	Args, Result json.RawMessage
}

func (s *Core) DebugRecord(ctx context.Context, owner, id string, args, result json.RawMessage) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		u, err := read[Upstream](ctx, s, tx, owner, "upstream", id)
		if err != nil {
			return err
		}
		if !u.Debug {
			return nil
		}
		entry := DebugEntry{UpstreamID: id, At: time.Now().UTC(), Args: args, Result: result}
		return s.store(ctx, tx, owner, "debug:"+id, random(), "", entry)
	})
}

func (s *Core) DebugEntries(ctx context.Context, owner, id string) ([]DebugEntry, error) {
	if _, err := s.Upstream(ctx, owner, id); err != nil {
		return nil, err
	}
	entries, err := list[DebugEntry](ctx, s, s.db, owner, "debug:"+id)
	if err != nil {
		return nil, err
	}
	legacy, err := list[DebugEntry](ctx, s, s.db, owner, "debug")
	if err != nil {
		return nil, err
	}
	for _, entry := range legacy {
		if entry.UpstreamID == id {
			entries = append(entries, entry)
		}
	}
	slices.SortStableFunc(entries, func(a, b DebugEntry) int { return b.At.Compare(a.At) })
	return entries, nil
}

type DebugEntryPage struct {
	Entry *DebugEntry
	Next  string
}

// DebugEntryBefore selects at most one encrypted entry. Legacy entries share a
// kind, so a page can be empty and still have a continuation.
func (s *Core) DebugEntryBefore(ctx context.Context, owner, upstream, before string, legacy bool) (DebugEntryPage, error) {
	kind := "debug:" + upstream
	if legacy {
		kind = "debug"
	}
	// Check the owner's upstream and select the candidate in the same statement.
	// Scan releases the connection before the record is decrypted.
	var id, raw sql.NullString
	var more sql.NullBool
	err := s.db.QueryRowContext(ctx, `SELECT page.id, page.value, page.more
		FROM bridge_records upstream
		LEFT JOIN (
			SELECT d.id, d.value, EXISTS(
				SELECT 1 FROM bridge_records n WHERE n.owner=$1 AND n.kind=$2 AND n.id<d.id
			) AS more FROM bridge_records d
			WHERE d.owner=$1 AND d.kind=$2 AND ($3='' OR d.id<$3)
			ORDER BY d.id DESC LIMIT 1
		) page ON TRUE
		WHERE upstream.owner=$1 AND upstream.kind='upstream' AND upstream.id=$4`,
		owner, kind, before, upstream).Scan(&id, &raw, &more)
	if err != nil {
		return DebugEntryPage{}, missing(err)
	}
	if !id.Valid {
		return DebugEntryPage{}, nil
	}
	var page DebugEntryPage
	if more.Bool {
		page.Next = id.String
	}
	var entry DebugEntry
	if err := s.decode(owner, kind, id.String, raw.String, &entry); err != nil {
		return DebugEntryPage{}, err
	}
	if entry.UpstreamID == upstream {
		page.Entry = &entry
	}
	return page, nil
}

func (s *Core) CompareAndSetUpstreamSecretFor(ctx context.Context, owner string, expected Upstream, replacement string) error {
	return s.saveOAuthSecret(ctx, owner, expected, replacement, false)
}

func (s *Core) ReauthorizeUpstream(ctx context.Context, owner string, expected Upstream, replacement string) error {
	return s.saveOAuthSecret(ctx, owner, expected, replacement, true)
}

func (s *Core) saveOAuthSecret(ctx context.Context, owner string, expected Upstream, replacement string, reauthorize bool) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		a, err := account(ctx, tx, owner)
		if err != nil {
			return err
		}
		if a.Blocked {
			return ErrDenied
		}
		u, err := read[Upstream](ctx, s, tx, owner, "upstream", expected.ID)
		if err != nil {
			return err
		}
		if !sameConfig(u, expected) || u.Auth != "oauth" || (!reauthorize && u.Secret != expected.Secret) {
			return ErrConflict
		}
		if reauthorize {
			u.AuthRevision++
			u.Catalog = nil
		}
		u.Secret = replacement
		return s.store(ctx, tx, owner, "upstream", u.ID, "", u)
	})
}
