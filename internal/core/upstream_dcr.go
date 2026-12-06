package core

import (
	"context"
	"database/sql"
	"errors"
)

var ErrUpstreamDCRBlocked = errors.New("регистрацию OAuth необходимо проверить у провайдера")

// UpstreamDCRBinding separates the remote registration target from the exact
// metadata and redirect URI under which its returned client can be used.
type UpstreamDCRBinding struct {
	Issuer, RegistrationEndpoint, UpstreamURL, Resource, AuthorizationEndpoint, TokenEndpoint, RedirectURI string
}

type UpstreamDCRRegistration struct {
	Binding               UpstreamDCRBinding
	ID                    string
	Method                string `json:",omitempty"`
	ClientID              string
	ClientSecret          string `json:",omitempty"`
	ClientSecretExpiresAt int64  `json:",omitempty"`
	Scope                 string
	Refresh               bool
}

type UpstreamDCRCredentials struct {
	ClientID              string
	ClientSecret          string
	ClientSecretExpiresAt int64
	Refresh               bool
}

func dcrMethod(method string) string {
	if method == "" {
		// Records written by T006d3a were exclusively public clients.
		return "none"
	}
	return method
}

func (b UpstreamDCRBinding) key() string {
	return digest(b.Issuer + "\x00" + b.RegistrationEndpoint)
}

func upstreamDCRKind(upstream string) string { return "upstream-dcr:" + upstream }

// BeginUpstreamDCR returns an existing client or durably reserves a single POST.
// A reservation with no client is also the barrier after an uncertain outcome.
func (s *Core) BeginUpstreamDCR(ctx context.Context, owner string, expected Upstream, want UpstreamDCRRegistration) (UpstreamDCRRegistration, error) {
	if want.Binding.UpstreamURL != expected.URL {
		return UpstreamDCRRegistration{}, ErrInvalid
	}
	var result UpstreamDCRRegistration
	kind, key := upstreamDCRKind(expected.ID), want.Binding.key()
	err := s.write(ctx, func(tx *sql.Tx) error {
		if err := s.checkDCRUpstream(ctx, tx, owner, expected); err != nil {
			return err
		}
		current, err := read[UpstreamDCRRegistration](ctx, s, tx, owner, kind, key)
		switch {
		case err == nil:
			if current.ClientID == "" || current.Binding != want.Binding || current.Scope != want.Scope ||
				dcrMethod(current.Method) != dcrMethod(want.Method) ||
				(current.Refresh && !want.Refresh) ||
				(want.ID != "" && current.ID != want.ID) {
				return ErrUpstreamDCRBlocked
			}
			result = current
			return nil
		case !errors.Is(err, ErrNotFound):
			return err
		case want.ID != "":
			return ErrUpstreamDCRBlocked
		}
		result = UpstreamDCRRegistration{Binding: want.Binding, ID: random(), Method: want.Method, Scope: want.Scope, Refresh: want.Refresh}
		return s.store(ctx, tx, owner, kind, key, "", result)
	})
	return result, err
}

// FinishUpstreamDCR records a usable client without applying tokens to the
// upstream. A known rejection releases the reservation. A conflicting success
// leaves the reservation present, since the remote client can already exist.
func (s *Core) FinishUpstreamDCR(ctx context.Context, owner string, expected Upstream, reservation UpstreamDCRRegistration, credentials UpstreamDCRCredentials) error {
	kind, key := upstreamDCRKind(expected.ID), reservation.Binding.key()
	return s.write(ctx, func(tx *sql.Tx) error {
		current, err := read[UpstreamDCRRegistration](ctx, s, tx, owner, kind, key)
		if err != nil {
			return err
		}
		if current != reservation || current.ClientID != "" {
			return ErrConflict
		}
		if credentials == (UpstreamDCRCredentials{}) {
			return remove(ctx, tx, owner, kind, key)
		}
		if credentials.ClientID == "" || (credentials.Refresh && !current.Refresh) {
			return ErrInvalid
		}
		switch dcrMethod(current.Method) {
		case "none":
			if credentials.ClientSecret != "" || credentials.ClientSecretExpiresAt != 0 {
				return ErrInvalid
			}
		case "client_secret_basic", "client_secret_post":
			if credentials.ClientSecret == "" || credentials.ClientSecretExpiresAt < 0 {
				return ErrInvalid
			}
		default:
			return ErrInvalid
		}
		if err := s.checkDCRUpstream(ctx, tx, owner, expected); err != nil {
			return err
		}
		current.ClientID, current.ClientSecret = credentials.ClientID, credentials.ClientSecret
		current.ClientSecretExpiresAt, current.Refresh = credentials.ClientSecretExpiresAt, credentials.Refresh
		return s.store(ctx, tx, owner, kind, key, "", current)
	})
}

func (s *Core) checkDCRUpstream(ctx context.Context, tx *sql.Tx, owner string, expected Upstream) error {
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
	if !sameConfig(u, expected) || u.Auth != "oauth" || u.Secret != expected.Secret {
		return ErrConflict
	}
	return nil
}
