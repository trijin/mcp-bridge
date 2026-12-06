package core

import (
	"context"
	"database/sql"
)

func (s *Core) Accounts(ctx context.Context, actor string) ([]Account, error) {
	var accounts []Account
	err := s.write(ctx, func(tx *sql.Tx) error {
		if err := requireAdmin(ctx, tx, actor); err != nil {
			return err
		}
		rows, err := tx.QueryContext(ctx, "SELECT id,login,admin,blocked FROM bridge_accounts ORDER BY login")
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var a Account
			if err := rows.Scan(&a.ID, &a.Login, &a.Admin, &a.Blocked); err != nil {
				return err
			}
			accounts = append(accounts, a)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return accounts, nil
}

// AdminRoleProtected reports whether the configured environment protects this account against demotion.
func (s *Core) AdminRoleProtected(a Account) bool {
	return s.locked[a.ID] || s.locked[a.Login]
}

func (s *Core) Manage(ctx context.Context, actor, target, action string) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		if err := requireAdmin(ctx, tx, actor); err != nil {
			return err
		}
		if action != "promote" && action != "demote" {
			return ErrInvalid
		}
		a, err := account(ctx, tx, target)
		if err != nil {
			return err
		}
		if action == "demote" && s.AdminRoleProtected(a) {
			return ErrDenied
		}
		_, err = tx.ExecContext(ctx, "UPDATE bridge_accounts SET admin=$1 WHERE id=$2", action == "promote", a.ID)
		return err
	})
}
