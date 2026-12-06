package core

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"strings"
)

// Keep the row identity encoding compatible with schema v1 and unambiguous.
func recordIdentity(owner, kind, id string) ([]byte, error) {
	if strings.ContainsRune(owner, 0) || strings.ContainsRune(kind, 0) || strings.ContainsRune(id, 0) {
		return nil, ErrInvalid
	}
	return []byte(owner + "\x00" + kind + "\x00" + id), nil
}

func (s *Core) store(ctx context.Context, tx *sql.Tx, owner, kind, id, lookup string, value any) error {
	identity, err := recordIdentity(owner, kind, id)
	if err != nil {
		return err
	}
	plain, err := json.Marshal(value)
	if err != nil {
		return err
	}
	sealed := s.aead.Seal(nil, nil, plain, identity)
	var key any
	if lookup != "" {
		key = digest(lookup)
	}
	_, err = tx.ExecContext(ctx, "INSERT INTO bridge_records (owner,kind,id,lookup,value) VALUES ($1,$2,$3,$4,$5) ON CONFLICT(owner,kind,id) DO UPDATE SET value=excluded.value, lookup=excluded.lookup", owner, kind, id, key, base64.RawStdEncoding.EncodeToString(sealed))
	return err
}
func (s *Core) decode(owner, kind, id, encoded string, dst any) error {
	b, err := base64.RawStdEncoding.DecodeString(encoded)
	if err != nil {
		return err
	}
	identity, err := recordIdentity(owner, kind, id)
	if err != nil {
		return err
	}
	plain, err := s.aead.Open(nil, nil, b, identity)
	if err != nil {
		return err
	}
	return json.Unmarshal(plain, dst)
}
func read[T any](ctx context.Context, s *Core, db executor, owner, kind, id string) (value T, err error) {
	var raw string
	err = db.QueryRowContext(ctx, "SELECT value FROM bridge_records WHERE owner=$1 AND kind=$2 AND id=$3", owner, kind, id).Scan(&raw)
	if err != nil {
		return value, missing(err)
	}
	err = s.decode(owner, kind, id, raw, &value)
	return
}
func list[T any](ctx context.Context, s *Core, db executor, owner, kind string) (values []T, err error) {
	rows, err := db.QueryContext(ctx, "SELECT id,value FROM bridge_records WHERE owner=$1 AND kind=$2 ORDER BY id", owner, kind)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id, raw string
		var v T
		if err = rows.Scan(&id, &raw); err != nil {
			return nil, err
		}
		if err = s.decode(owner, kind, id, raw, &v); err != nil {
			return nil, err
		}
		values = append(values, v)
	}
	return values, rows.Err()
}
func remove(ctx context.Context, tx *sql.Tx, owner, kind, id string) error {
	res, err := tx.ExecContext(ctx, "DELETE FROM bridge_records WHERE owner=$1 AND kind=$2 AND id=$3", owner, kind, id)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}
func (s *Core) deleteRecord(ctx context.Context, owner, kind, id string) error {
	return s.write(ctx, func(tx *sql.Tx) error { return remove(ctx, tx, owner, kind, id) })
}
