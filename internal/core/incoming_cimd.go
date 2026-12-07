package core

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"time"
)

const (
	incomingCIMDCatalog = "incoming-cimd"
	incomingCIMDQuota   = 16
	IncomingCIMDMaxAge  = 24 * time.Hour
)

var ErrIncomingCIMDQuota = errors.New("достигнут предел закреплений CIMD")

// IncomingCIMDPin is an operator-approved snapshot for one exact client and issuer.
type IncomingCIMDPin struct {
	Origin       string    `json:"origin"`
	ClientID     string    `json:"client_id"`
	ClientName   string    `json:"client_name"`
	RedirectURIs []string  `json:"redirect_uris"`
	Refresh      bool      `json:"refresh_token_supported"`
	ExpiresAt    time.Time `json:"expires_at"`
	Generation   string    `json:"generation"`
}

type incomingCIMDCatalogState struct {
	Revision string            `json:"revision"`
	Pins     []IncomingCIMDPin `json:"pins"`
}

// IncomingCIMDObservation binds an operator action to the catalog it read before
// fetching a document. The revision also distinguishes an absent pin after a
// concurrent approve/revoke from an originally absent pin.
type IncomingCIMDObservation struct {
	Pin        IncomingCIMDPin
	revision   string
	origin, id string
}

// Revision identifies the whole catalog snapshot, including absent entries.
func (o IncomingCIMDObservation) Revision() string { return o.revision }

func (p IncomingCIMDPin) ActiveAt(now time.Time) bool {
	return p.Generation != "" && now.Before(p.ExpiresAt)
}

func (s *Core) ObserveIncomingCIMD(ctx context.Context, origin, id string) (IncomingCIMDObservation, error) {
	observation := IncomingCIMDObservation{origin: origin, id: id}
	catalog, err := readIncomingCIMDCatalog(ctx, s.db, false)
	if err != nil {
		return IncomingCIMDObservation{}, err
	}
	observation.revision = catalog.Revision
	for _, pin := range catalog.Pins {
		if pin.Origin == origin && pin.ClientID == id {
			observation.Pin = pin
			break
		}
	}
	return observation, nil
}

func (s *Core) ListIncomingCIMD(ctx context.Context, origin string) ([]IncomingCIMDPin, error) {
	catalog, err := readIncomingCIMDCatalog(ctx, s.db, false)
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(catalog.Pins, func(pin IncomingCIMDPin) bool { return pin.Origin != origin }), nil
}

// ApproveIncomingCIMD replaces the expected snapshot with a new generation.
// The zero expected generation means the operator observed no previous pin.
func (s *Core) ApproveIncomingCIMD(ctx context.Context, expected IncomingCIMDObservation, next IncomingCIMDPin) (IncomingCIMDPin, error) {
	if !validIncomingCIMDPin(next) || expected.origin != next.Origin || expected.id != next.ClientID {
		return IncomingCIMDPin{}, ErrInvalid
	}
	next.Generation = random()
	if err := s.writeIncomingCIMDPin(ctx, expected, &next, false); err != nil {
		return IncomingCIMDPin{}, err
	}
	return next, nil
}

// RenewIncomingCIMD changes only freshness and only while the pin is active.
func (s *Core) RenewIncomingCIMD(ctx context.Context, expected IncomingCIMDObservation, expiresAt time.Time) (IncomingCIMDPin, error) {
	next := expected.Pin
	next.ExpiresAt = expiresAt
	if err := s.writeIncomingCIMDPin(ctx, expected, &next, true); err != nil {
		return IncomingCIMDPin{}, err
	}
	return next, nil
}

func (s *Core) RevokeIncomingCIMD(ctx context.Context, expected IncomingCIMDObservation) error {
	if expected.Pin.Generation == "" {
		return ErrNotFound
	}
	return s.writeIncomingCIMDPin(ctx, expected, nil, false)
}

func validIncomingCIMDPin(pin IncomingCIMDPin) bool {
	origin, authority, validOrigin := parseIncomingOAuthURL(pin.Origin)
	id, _, validID := parseIncomingOAuthURL(pin.ClientID)
	if !validOrigin || origin.Scheme != "https" || pin.Origin != "https://"+authority ||
		!validID || id.Scheme != "https" || id.Path == "" || id.Path == "/" || id.RawQuery != "" || id.ForceQuery ||
		pin.ClientName == "" || len(pin.ClientName) > 256 || len(pin.RedirectURIs) == 0 || len(pin.RedirectURIs) > 4 {
		return false
	}
	for i, redirect := range pin.RedirectURIs {
		if !ValidIncomingOAuthRedirect(redirect) || slices.Contains(pin.RedirectURIs[:i], redirect) {
			return false
		}
	}
	return true
}

func sameIncomingCIMDPin(a, b IncomingCIMDPin) bool {
	return a.Origin == b.Origin && a.ClientID == b.ClientID && a.Generation == b.Generation &&
		a.ClientName == b.ClientName && a.Refresh == b.Refresh &&
		a.ExpiresAt.Equal(b.ExpiresAt) && slices.Equal(a.RedirectURIs, b.RedirectURIs)
}

func (s *Core) writeIncomingCIMDPin(ctx context.Context, expected IncomingCIMDObservation, next *IncomingCIMDPin, renew bool) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, "INSERT INTO bridge_config(id,value) VALUES ($1,'{}') ON CONFLICT(id) DO NOTHING", incomingCIMDCatalog); err != nil {
			return err
		}
		var raw string
		// Taking the same row lock serializes both quota and snapshot checks
		// across processes and different client IDs.
		if err := tx.QueryRowContext(ctx, "UPDATE bridge_config SET value=value WHERE id=$1 RETURNING value", incomingCIMDCatalog).Scan(&raw); err != nil {
			return err
		}
		var catalog incomingCIMDCatalogState
		if err := json.Unmarshal([]byte(raw), &catalog); err != nil {
			return err
		}
		pins := catalog.Pins
		i := slices.IndexFunc(pins, func(pin IncomingCIMDPin) bool { return pin.Origin == expected.origin && pin.ClientID == expected.id })
		if catalog.Revision != expected.revision || i >= 0 && !sameIncomingCIMDPin(pins[i], expected.Pin) || i < 0 && expected.Pin.Generation != "" {
			return ErrConflict
		}
		now := time.Now()
		if renew && !expected.Pin.ActiveAt(now) || next != nil &&
			(!next.ActiveAt(now) || next.ExpiresAt.After(now.Add(IncomingCIMDMaxAge))) {
			return ErrInvalid
		}
		switch {
		case next == nil && i >= 0:
			pins = slices.Delete(pins, i, i+1)
		case next == nil:
			return ErrNotFound
		case i >= 0:
			pins[i] = *next
		case len(pins) >= incomingCIMDQuota:
			return ErrIncomingCIMDQuota
		default:
			pins = append(pins, *next)
		}
		if next != nil && !renew {
			if err := deleteAutoCIMDOnApproval(ctx, tx, *next); err != nil {
				return err
			}
		}
		value, err := json.Marshal(incomingCIMDCatalogState{Revision: random(), Pins: pins})
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, "UPDATE bridge_config SET value=$2 WHERE id=$1", incomingCIMDCatalog, string(value))
		return err
	})
}
