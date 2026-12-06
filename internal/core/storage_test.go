package core

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"database/sql"
	"encoding/base64"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func storageConfig(t *testing.T, driver string) Config {
	t.Helper()
	cfg := Config{Driver: driver, Key: bytes.Repeat([]byte{1}, 32), DSN: filepath.Join(t.TempDir(), "bridge.sqlite")}
	if driver == "sqlite" {
		return cfg
	}
	dsn := os.Getenv("TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("TEST_POSTGRES_DSN unset")
	}
	u, err := url.Parse(dsn)
	if err != nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") {
		t.Fatal("TEST_POSTGRES_DSN must be a PostgreSQL test database URL")
	}
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	// Only generated lowercase hex characters are interpolated into this identifier.
	schema := "t001_" + digest(random())[:24]
	if _, err := db.Exec("CREATE SCHEMA " + schema); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := db.Exec("DROP SCHEMA " + schema + " CASCADE"); err != nil {
			t.Error(err)
		}
	})
	q := u.Query()
	q.Set("search_path", schema)
	u.RawQuery = q.Encode()
	cfg.DSN = u.String()
	return cfg
}

func TestStorageContract(t *testing.T) {
	for _, driver := range []string{"sqlite", "postgres"} {
		t.Run(driver, func(t *testing.T) {
			ctx := context.Background()
			cfg := storageConfig(t, driver)
			s, err := Open(ctx, cfg)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { s.Close() })
			// Force the pool to replace the connection used during initial migration.
			s.db.SetMaxIdleConns(0)
			const owner = "owner'quoted"
			exec := func(q string, args ...any) {
				t.Helper()
				if _, err := s.db.ExecContext(ctx, q, args...); err != nil {
					t.Fatal(err)
				}
			}
			exec("INSERT INTO bridge_accounts(id,login,password,admin,blocked) VALUES ($1,$1,'unused',FALSE,FALSE)", owner)
			put := func(id, lookup, value string) error {
				return s.write(ctx, func(tx *sql.Tx) error {
					return s.store(ctx, tx, owner, "kind", id, lookup, value)
				})
			}
			const id = "a'quoted"
			const secret = "example-sensitive-value"
			if err := put(id, "lookup-fixture", secret); err != nil {
				t.Fatal(err)
			}
			var raw, hash string
			if err := s.db.QueryRowContext(ctx, "SELECT value,lookup FROM bridge_records WHERE owner=$1 AND id=$2", owner, id).Scan(&raw, &hash); err != nil {
				t.Fatal(err)
			}
			blob, err := base64.RawStdEncoding.DecodeString(raw)
			if err != nil || len(blob) < 28 || bytes.Contains(blob, []byte(secret)) || hash != digest("lookup-fixture") {
				t.Fatal("unexpected ciphertext or lookup index")
			}
			blob[len(blob)-1] ^= 1
			var decoded string
			for _, identity := range [][3]string{{"other", "kind", id}, {owner, "other", id}, {owner, "kind", "other"}} {
				if err := s.decode(identity[0], identity[1], identity[2], raw, &decoded); err == nil {
					t.Fatal("accepted changed identity")
				}
			}
			for _, corrupt := range []string{base64.RawStdEncoding.EncodeToString(blob), "!", "AA"} {
				if err := s.decode(owner, "kind", id, corrupt, &decoded); err == nil {
					t.Fatal("accepted damaged ciphertext")
				}
			}
			wrong := cfg
			wrong.Key = bytes.Repeat([]byte{2}, 32)
			other, err := Open(ctx, wrong)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { other.Close() })
			if _, err := read[string](ctx, other, other.db, owner, "kind", id); err == nil {
				t.Fatal("read with wrong key succeeded")
			}
			if err := put("b", "lookup-fixture", "duplicate"); err == nil {
				t.Fatal("duplicate lookup accepted")
			}
			for _, k := range []string{"b", "c"} {
				if err := put(k, "", k); err != nil {
					t.Fatal(err)
				}
			}
			if err := put("bad\x00id", "", "invalid"); !errors.Is(err, ErrInvalid) {
				t.Fatalf("NUL in row identity: %v", err)
			}
			abort := errors.New("rollback")
			err = s.write(ctx, func(tx *sql.Tx) error {
				if err := remove(ctx, tx, owner, "kind", id); err != nil {
					return err
				}
				return abort
			})
			if !errors.Is(err, abort) {
				t.Fatal(err)
			}
			got, err := list[string](ctx, s, s.db, owner, "kind")
			if err != nil || !slices.Equal(got, []string{secret, "b", "c"}) {
				t.Fatalf("list after rollback: length=%d, error=%v", len(got), err)
			}
			if err := s.deleteRecord(ctx, "other", "kind", id); !errors.Is(err, ErrNotFound) {
				t.Fatal("unexpected cross-owner removal result", err)
			}
			exec("DELETE FROM bridge_accounts WHERE id=$1", owner)
			if _, err := read[string](ctx, s, s.db, owner, "kind", id); !errors.Is(err, ErrNotFound) {
				t.Fatal("owner deletion did not cascade", err)
			}
			if err := put("orphan", "", "x"); err == nil {
				t.Fatal("orphan record accepted")
			}
			exec("UPDATE bridge_config SET value='future' WHERE id='schema'")
			if future, err := Open(ctx, cfg); err == nil {
				future.Close()
				t.Fatal("unknown schema accepted")
			} else if !strings.Contains(err.Error(), "unsupported schema") {
				t.Fatal(err)
			}
		})
	}
}

func TestStorageInvalidConfig(t *testing.T) {
	for _, cfg := range []Config{
		{Driver: "sqlite", DSN: ":memory:", Key: make([]byte, 16)},
		{Driver: "other", DSN: ":memory:", Key: make([]byte, 32)},
		{Driver: "sqlite", Key: make([]byte, 32)},
	} {
		if _, err := Open(context.Background(), cfg); !errors.Is(err, ErrInvalid) {
			t.Errorf("invalid configuration returned %v", err)
		}
	}
}

// The first writer stored nonce || ciphertext || tag with NUL-separated AAD.
func TestStorageReadsOriginalRecordFormat(t *testing.T) {
	ctx := context.Background()
	cfg := storageConfig(t, "sqlite")
	s, err := Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	block, err := aes.NewCipher(cfg.Key)
	if err != nil {
		t.Fatal(err)
	}
	original, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	nonce := bytes.Repeat([]byte{3}, original.NonceSize())
	record := original.Seal(nonce, nonce, []byte(`"old-value"`), []byte("acct\x00kind\x00id"))
	var value string
	err = s.decode("acct", "kind", "id", base64.RawStdEncoding.EncodeToString(record), &value)
	if err != nil || value != "old-value" {
		t.Fatalf("original record: value=%q, error=%v", value, err)
	}
}
