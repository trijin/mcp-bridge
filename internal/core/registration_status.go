package core

import "context"

// InitialRegistration reports whether the first account still needs to be created.
func (s *Core) InitialRegistration(ctx context.Context) (pending, requiresSecret bool, err error) {
	var initialized bool
	err = s.db.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM bridge_config WHERE id='initialized')").Scan(&initialized)
	if err != nil {
		return false, false, err
	}
	return !initialized, !initialized && s.first != "", nil
}
