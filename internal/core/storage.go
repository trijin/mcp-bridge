package core

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"database/sql/driver"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync"

	_ "github.com/jackc/pgx/v5/stdlib"
	"modernc.org/sqlite"
)

// Apply connection defaults after the DSN pragmas.
func init() {
	sqliteDriver := &sqlite.Driver{}
	sqliteDriver.RegisterConnectionHook(func(conn sqlite.ExecQuerierContext, _ string) error {
		ctx := context.Background()
		if _, err := conn.ExecContext(ctx, "PRAGMA foreign_keys=ON", nil); err != nil {
			return err
		}
		return defaultSQLiteBusyTimeout(ctx, conn)
	})
	sql.Register("bridge-sqlite", sqliteDriver)
}

func defaultSQLiteBusyTimeout(ctx context.Context, conn sqlite.ExecQuerierContext) error {
	rows, err := conn.QueryContext(ctx, "PRAGMA busy_timeout", nil)
	if err != nil {
		return err
	}
	var value [1]driver.Value
	err = errors.Join(rows.Next(value[:]), rows.Close())
	if err != nil || value[0] != int64(0) {
		return err
	}
	// Competing SQLite writers on separate Core handles need time to observe
	// each other's committed token generations.
	_, err = conn.ExecContext(ctx, "PRAGMA busy_timeout=5000", nil)
	return err
}

var (
	ErrDenied   = errors.New("access denied")
	ErrNotFound = errors.New("not found")
	ErrInvalid  = errors.New("invalid input")
	ErrConflict = errors.New("already exists")
)

type Config struct {
	Driver, DSN, FirstInvite, LockedAdmins string
	Key                                    []byte
}
type Core struct {
	db     *sql.DB
	aead   cipher.AEAD
	first  string
	locked map[string]bool
	mu     sync.Mutex

	observationsMu sync.Mutex
	observations   map[Target]*observationState
}
type executor interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}

func openDatabase(cfg Config) (*Core, error) {
	if len(cfg.Key) != 32 || cfg.DSN == "" {
		return nil, ErrInvalid
	}
	driver := cfg.Driver
	switch driver {
	case "sqlite":
		driver = "bridge-sqlite"
	case "postgres":
		driver = "pgx"
	default:
		return nil, ErrInvalid
	}
	block, err := aes.NewCipher(cfg.Key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return nil, err
	}
	db, err := sql.Open(driver, cfg.DSN)
	if err != nil {
		return nil, err
	}
	// One instance serializes writes. Keep one connection for SQLite memory DSNs.
	db.SetMaxOpenConns(1)
	s := &Core{db: db, aead: aead, first: cfg.FirstInvite, locked: map[string]bool{}}
	for _, v := range strings.Split(cfg.LockedAdmins, ",") {
		if k := strings.TrimSpace(v); k != "" {
			s.locked[k] = true
		}
	}
	return s, nil
}

// OpenExisting opens the current schema for operator commands. It does not
// migrate, clear delivery claims or apply the startup admin configuration.
func OpenExisting(ctx context.Context, cfg Config) (*Core, error) {
	if cfg.Driver == "sqlite" {
		u := &url.URL{Scheme: "file", Path: cfg.DSN, OmitHost: true}
		if strings.HasPrefix(cfg.DSN, "file:") {
			parsed, err := url.Parse(cfg.DSN)
			if err != nil {
				return nil, ErrInvalid
			}
			u = parsed
		}
		params := u.Query()
		if cfg.DSN == "" || u.Path == ":memory:" || u.Opaque == ":memory:" ||
			params.Get("mode") == "memory" {
			return nil, ErrInvalid
		}
		if params.Get("mode") != "ro" {
			params.Set("mode", "rw")
		}
		u.RawQuery = params.Encode()
		cfg.DSN = u.String()
	}
	s, err := openDatabase(cfg)
	if err != nil {
		return nil, err
	}
	var version string
	if err := s.db.QueryRowContext(ctx, "SELECT value FROM bridge_config WHERE id='schema'").Scan(&version); err != nil || version != "2" {
		s.Close()
		return nil, errors.New("требуется существующая база Bridge со схемой 2")
	}
	return s, nil
}

func Open(ctx context.Context, cfg Config) (*Core, error) {
	s, err := openDatabase(cfg)
	if err != nil {
		return nil, err
	}
	err = s.write(ctx, func(tx *sql.Tx) error {
		for _, q := range []string{
			"CREATE TABLE IF NOT EXISTS bridge_config (id TEXT PRIMARY KEY, value TEXT NOT NULL)",
			"CREATE TABLE IF NOT EXISTS bridge_accounts (id TEXT PRIMARY KEY, login TEXT NOT NULL UNIQUE, password TEXT NOT NULL, admin BOOLEAN NOT NULL, blocked BOOLEAN NOT NULL)",
			"CREATE TABLE IF NOT EXISTS bridge_records (owner TEXT NOT NULL REFERENCES bridge_accounts(id) ON DELETE CASCADE, kind TEXT NOT NULL, id TEXT NOT NULL, lookup TEXT, value TEXT NOT NULL, PRIMARY KEY(owner,kind,id), UNIQUE(kind,lookup))",
			"CREATE TABLE IF NOT EXISTS bridge_tickets (digest TEXT PRIMARY KEY, kind TEXT NOT NULL, owner TEXT NOT NULL REFERENCES bridge_accounts(id) ON DELETE CASCADE, expires BIGINT NOT NULL)",
		} {
			if _, err := tx.ExecContext(ctx, q); err != nil {
				return err
			}
		}
		var ver string
		err := tx.QueryRowContext(ctx, "SELECT value FROM bridge_config WHERE id='schema'").Scan(&ver)
		if errors.Is(err, sql.ErrNoRows) {
			_, err = tx.ExecContext(ctx, "INSERT INTO bridge_config (id,value) VALUES ('schema','1')")
			ver = "1"
		}
		if err != nil {
			return err
		}
		switch ver {
		case "1":
			if err := s.migrateDeliveryQueue(ctx, tx); err != nil {
				return err
			}
		case "2":
		default:
			return fmt.Errorf("unsupported schema %q", ver)
		}
		// A single instance owns all attempts. After restart no old sender can finish.
		if _, err := tx.ExecContext(ctx, "DELETE FROM bridge_down_attempts"); err != nil {
			return err
		}
		// Only match existing accounts. Identifiers and logins occupy distinct namespaces.
		for id := range s.locked {
			if _, err := tx.ExecContext(ctx, "UPDATE bridge_accounts SET admin=TRUE WHERE id=$1 OR login=$1", id); err != nil {
				return err
			}
		}
		return nil
	})
	if err == nil {
		err = s.write(ctx, func(tx *sql.Tx) error {
			if err := prepareAutoCIMDSchema(ctx, tx); err != nil {
				return err
			}
			return prepareIncomingDCRSchema(ctx, tx)
		})
	}
	if err != nil {
		s.Close()
		return nil, err
	}
	return s, nil
}

func (s *Core) Close() error { return s.db.Close() }
func (s *Core) write(ctx context.Context, fn func(*sql.Tx) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.writeTransaction(ctx, fn)
}

func (s *Core) writeTransaction(ctx context.Context, fn func(*sql.Tx) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = fn(tx); err != nil {
		return err
	}
	return tx.Commit()
}
func random() string {
	var b [32]byte
	rand.Read(b[:])
	return base64.RawURLEncoding.EncodeToString(b[:])
}
func digest(value string) string { b := sha256.Sum256([]byte(value)); return hex.EncodeToString(b[:]) }
func missing(err error) error {
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	return err
}
