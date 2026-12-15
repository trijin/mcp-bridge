package core

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/bcrypt"
)

type Account struct {
	ID, Login      string
	Admin, Blocked bool
}
type Settings struct {
	Registration, PrivateMode string
	AllowedCIDRs              []string
	NetworkRevision           uint64 `json:",omitempty"`
}

const defaultSettingsJSON = `{"Registration":"closed","PrivateMode":"deny"}`

func account(ctx context.Context, db executor, id string) (a Account, err error) {
	err = db.QueryRowContext(ctx, "SELECT id,login,admin,blocked FROM bridge_accounts WHERE id=$1", id).Scan(&a.ID, &a.Login, &a.Admin, &a.Blocked)
	return a, missing(err)
}
func requireAdmin(ctx context.Context, db executor, id string) error {
	a, err := account(ctx, db, id)
	if err != nil {
		return err
	}
	if !a.Admin || a.Blocked {
		return ErrDenied
	}
	return nil
}
func lockAdminAccount(ctx context.Context, db executor, id string) error {
	var owner string
	err := db.QueryRowContext(ctx, `UPDATE bridge_accounts SET blocked=blocked
		WHERE id=$1 AND admin=TRUE AND blocked=FALSE RETURNING id`, id).Scan(&owner)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrDenied
	}
	return err
}
func settings(ctx context.Context, db executor) (Settings, error) {
	s := Settings{Registration: "closed", PrivateMode: "deny"}
	var raw string
	err := db.QueryRowContext(ctx, "SELECT value FROM bridge_config WHERE id='settings'").Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return s, nil
	}
	if err != nil {
		return s, err
	}
	err = json.Unmarshal([]byte(raw), &s)
	return s, err
}
func (s *Core) Settings(ctx context.Context) (Settings, error) { return settings(ctx, s.db) }
func (s *Core) SetSettings(ctx context.Context, actor string, v Settings) error {
	return s.setSettings(ctx, actor, v, nil)
}

// SetSettingsIfUnchanged replaces the settings only if they still match the observed state.
func (s *Core) SetSettingsIfUnchanged(ctx context.Context, actor string, expected, next Settings) error {
	return s.setSettings(ctx, actor, next, &expected)
}

func (s *Core) setSettings(ctx context.Context, actor string, v Settings, expected *Settings) error {
	switch v.Registration {
	case "closed", "admin-invite", "user-invite", "open", "admin-create":
	default:
		return ErrInvalid
	}
	switch v.PrivateMode {
	case "deny", "selected", "all":
	default:
		return ErrInvalid
	}
	for _, cidr := range v.AllowedCIDRs {
		if _, err := netip.ParsePrefix(cidr); err != nil {
			if _, err := netip.ParseAddr(cidr); err != nil {
				return ErrInvalid
			}
		}
	}
	return s.write(ctx, func(tx *sql.Tx) error {
		// Serialize settings writes across Core instances. Acquire the write
		// lock before reading so SQLite never upgrades a stale read transaction.
		if _, err := tx.ExecContext(ctx, `INSERT INTO bridge_config (id,value)
			VALUES ('settings',$1) ON CONFLICT(id) DO UPDATE SET value=bridge_config.value`, defaultSettingsJSON); err != nil {
			return err
		}
		if err := requireAdmin(ctx, tx, actor); err != nil {
			return err
		}
		current, err := settings(ctx, tx)
		if err != nil {
			return err
		}
		if expected != nil && (current.Registration != expected.Registration || current.PrivateMode != expected.PrivateMode ||
			current.NetworkRevision != expected.NetworkRevision || !slices.Equal(current.AllowedCIDRs, expected.AllowedCIDRs)) {
			return ErrConflict
		}
		v.NetworkRevision = current.NetworkRevision
		if v.PrivateMode != current.PrivateMode || !slices.Equal(v.AllowedCIDRs, current.AllowedCIDRs) {
			if v.NetworkRevision == ^uint64(0) {
				return ErrConflict
			}
			v.NetworkRevision++
		}
		raw, err := json.Marshal(v)
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, "UPDATE bridge_config SET value=$1 WHERE id='settings'", string(raw))
		return err
	})
}
func credentials(login, pw string) (string, error) {
	if len(login) < 1 || len(login) > 100 || !utf8.ValidString(login) || strings.ContainsRune(login, 0) || strings.TrimSpace(login) != login || strings.HasPrefix(login, "acct_") || len(pw) < 8 || len(pw) > 72 {
		return "", ErrInvalid
	}
	b, err := bcrypt.GenerateFromPassword([]byte(pw), bcrypt.DefaultCost)
	return string(b), err
}
func (s *Core) create(ctx context.Context, tx *sql.Tx, login, hash string, admin bool) (a Account, err error) {
	if !admin && s.locked[login] {
		return Account{}, ErrDenied
	}
	a = Account{ID: "acct_" + random(), Login: login, Admin: admin}
	res, err := tx.ExecContext(ctx, "INSERT INTO bridge_accounts (id,login,password,admin,blocked) VALUES ($1,$2,$3,$4,FALSE) ON CONFLICT(login) DO NOTHING", a.ID, login, hash, admin)
	if err != nil {
		return Account{}, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return Account{}, ErrConflict
	}
	return a, nil
}

// registrationMode returns the action currently allowed for this signup.
func (s *Core) registrationMode(ctx context.Context, db executor, login, invite string) (string, error) {
	var initialized bool
	if err := db.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM bridge_config WHERE id='initialized')").Scan(&initialized); err != nil {
		return "", err
	}
	if !initialized {
		if s.first != "" && subtle.ConstantTimeCompare([]byte(s.first), []byte(invite)) != 1 {
			return "", ErrDenied
		}
		return "bootstrap", nil
	}
	if s.locked[login] {
		return "", ErrDenied
	}
	cfg, err := settings(ctx, db)
	if err != nil {
		return "", err
	}
	switch cfg.Registration {
	case "open":
		return "open", nil
	case "admin-invite", "user-invite":
		var allowed bool
		err := db.QueryRowContext(ctx, `SELECT EXISTS (
			SELECT 1 FROM bridge_tickets t JOIN bridge_accounts a ON a.id=t.owner
			WHERE t.digest=$1 AND t.kind='invite' AND t.expires>$2 AND a.blocked=FALSE
			AND (a.admin=TRUE OR $3=TRUE))`, digest(invite), time.Now().Unix(), cfg.Registration == "user-invite").Scan(&allowed)
		if err != nil {
			return "", err
		}
		if allowed {
			return "invite", nil
		}
	}
	return "", ErrDenied
}

func (s *Core) Register(ctx context.Context, login, password, invite string) (a Account, err error) {
	if _, err := s.registrationMode(ctx, s.db, login, invite); err != nil {
		return a, err
	}
	hash, err := credentials(login, password)
	if err != nil {
		return a, err
	}
	err = s.write(ctx, func(tx *sql.Tx) error {
		mode, err := s.registrationMode(ctx, tx, login, invite)
		if err != nil {
			return err
		}
		switch mode {
		case "bootstrap":
			_, err = tx.ExecContext(ctx, "INSERT INTO bridge_config (id,value) VALUES ('initialized','1')")
		case "invite":
			_, err = consume(ctx, tx, invite, "invite")
		}
		if err != nil {
			return err
		}
		a, err = s.create(ctx, tx, login, hash, mode == "bootstrap")
		return err
	})
	return
}

func (s *Core) AdminCreate(ctx context.Context, actor, login, password string) (a Account, err error) {
	allowed := func(db executor) error {
		if err := requireAdmin(ctx, db, actor); err != nil {
			return err
		}
		v, err := settings(ctx, db)
		if err != nil {
			return err
		}
		if v.Registration != "admin-create" || s.locked[login] {
			return ErrDenied
		}
		return nil
	}
	if err := allowed(s.db); err != nil {
		return a, err
	}
	hash, err := credentials(login, password)
	if err != nil {
		return a, err
	}
	err = s.write(ctx, func(tx *sql.Tx) error {
		if err := allowed(tx); err != nil {
			return err
		}
		a, err = s.create(ctx, tx, login, hash, false)
		return err
	})
	return
}
func ticket(ctx context.Context, tx *sql.Tx, kind, owner string, ttl time.Duration) (string, error) {
	token := random()
	_, err := tx.ExecContext(ctx, "INSERT INTO bridge_tickets (digest,kind,owner,expires) VALUES ($1,$2,$3,$4)", digest(token), kind, owner, time.Now().Add(ttl).Unix())
	return token, err
}
func consume(ctx context.Context, tx *sql.Tx, token, kind string) (string, error) {
	var owner string
	err := tx.QueryRowContext(ctx, "DELETE FROM bridge_tickets WHERE digest=$1 AND kind=$2 AND expires>$3 RETURNING owner", digest(token), kind, time.Now().Unix()).Scan(&owner)
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrDenied
	}
	return owner, err
}
func (s *Core) Invite(ctx context.Context, actor string, ttl time.Duration) (token string, err error) {
	if ttl == 0 {
		ttl = 7 * 24 * time.Hour
	}
	if ttl < time.Second {
		return "", ErrInvalid
	}
	err = s.write(ctx, func(tx *sql.Tx) error {
		a, err := account(ctx, tx, actor)
		if err != nil {
			return err
		}
		cfg, err := settings(ctx, tx)
		if err != nil {
			return err
		}
		if a.Blocked || !(cfg.Registration == "user-invite" || cfg.Registration == "admin-invite" && a.Admin) {
			return ErrDenied
		}
		token, err = ticket(ctx, tx, "invite", actor, ttl)
		return err
	})
	return
}
func (s *Core) Login(ctx context.Context, login, password string) (token string, err error) {
	if len(password) > 72 {
		return "", ErrDenied
	}
	var id, hash string
	err = s.db.QueryRowContext(ctx, "SELECT id,password FROM bridge_accounts WHERE login=$1 AND blocked=FALSE", login).Scan(&id, &hash)
	if errors.Is(err, sql.ErrNoRows) {
		// Match the cost of checking a real account before returning the same refusal.
		const dummyHash = "$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy"
		_ = bcrypt.CompareHashAndPassword([]byte(dummyHash), []byte(password))
		return "", ErrDenied
	}
	if err != nil {
		return "", err
	}
	if bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) != nil {
		return "", ErrDenied
	}
	err = s.write(ctx, func(tx *sql.Tx) error {
		var valid bool
		err := tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM bridge_accounts WHERE id=$1 AND password=$2 AND blocked=FALSE)", id, hash).Scan(&valid)
		if err != nil {
			return err
		}
		if !valid {
			return ErrDenied
		}
		token, err = ticket(ctx, tx, "session", id, 24*time.Hour)
		return err
	})
	return
}
func (s *Core) Session(ctx context.Context, token string) (a Account, err error) {
	err = s.db.QueryRowContext(ctx, "SELECT a.id,a.login,a.admin,a.blocked FROM bridge_accounts a JOIN bridge_tickets t ON t.owner=a.id WHERE t.digest=$1 AND t.kind='session' AND t.expires>$2 AND a.blocked=FALSE", digest(token), time.Now().Unix()).Scan(&a.ID, &a.Login, &a.Admin, &a.Blocked)
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrDenied
	}
	return
}
func (s *Core) Logout(ctx context.Context, token string) error {
	_, err := s.db.ExecContext(ctx, "DELETE FROM bridge_tickets WHERE digest=$1 AND kind='session'", digest(token))
	return err
}
