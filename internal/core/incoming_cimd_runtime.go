package core

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"
)

const (
	oauthCIMDConsentKind = "oauth-cimd-consent"
	oauthCIMDCodeKind    = "oauth-cimd-code"
	oauthCIMDAccessKind  = "oauth-cimd-access"
	oauthCIMDRefreshKind = "oauth-cimd-refresh"
)

// ErrIncomingOAuthClient requires a local response, without using the
// callback from a stale or untrusted client configuration.
var ErrIncomingOAuthClient = fmt.Errorf("%w: конфигурация клиента OAuth недоступна", ErrDenied)

func incomingOAuthRecordKind(generation, static, cimd string) string {
	if generation != "" {
		return cimd
	}
	return static
}

func readIncomingCIMDCatalog(ctx context.Context, db executor, lock bool) (incomingCIMDCatalogState, error) {
	query := "SELECT value FROM bridge_config WHERE id=$1"
	if lock {
		query = "UPDATE bridge_config SET value=value WHERE id=$1 RETURNING value"
	}
	var raw string
	if err := db.QueryRowContext(ctx, query, incomingCIMDCatalog).Scan(&raw); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return incomingCIMDCatalogState{}, nil
		}
		return incomingCIMDCatalogState{}, err
	}
	var catalog incomingCIMDCatalogState
	err := json.Unmarshal([]byte(raw), &catalog)
	return catalog, err
}

func (o *IncomingOAuth) activeCIMDPin(catalog incomingCIMDCatalogState, id string, now time.Time) IncomingCIMDPin {
	for _, pin := range catalog.Pins {
		if pin.Origin == o.origin && pin.ClientID == id && pin.ActiveAt(now) {
			return pin
		}
	}
	return IncomingCIMDPin{}
}

func (o *IncomingOAuth) validCIMDBearer(raw string, binding incomingAccessCIMD) bool {
	if _, conflict := o.clients[binding.ClientID]; conflict {
		return false
	}
	var catalog incomingCIMDCatalogState
	if json.Unmarshal([]byte(raw), &catalog) != nil {
		return false
	}
	pin := o.activeCIMDPin(catalog, binding.ClientID, time.Now())
	return pin.Generation == binding.Generation && slices.Contains(pin.RedirectURIs, binding.RedirectURI)
}

// IncomingCIMDMode reports the configured browser mode without fetching.
// A service constructed without the isolated loader has no mode selector.
func (o *IncomingOAuth) IncomingCIMDMode(ctx context.Context) (string, error) {
	if o == nil || o.autoLoader == nil {
		return "", nil
	}
	var raw string
	err := o.core.db.QueryRowContext(ctx, "SELECT value FROM bridge_config WHERE id=$1", autoCIMDConfig).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	var mode autoCIMDControl
	if err := json.Unmarshal([]byte(raw), &mode); err != nil {
		return "", err
	}
	if mode.Enabled {
		return "automatic", nil
	}
	return "manual", nil
}

// IncomingOAuthModes reports current availability without fetching documents.
func (o *IncomingOAuth) IncomingOAuthModes(ctx context.Context) (static, cimd, refresh bool) {
	if o == nil {
		return false, false, false
	}
	catalog, err := readIncomingCIMDCatalog(ctx, o.core.db, false)
	if err != nil {
		return len(o.clients) != 0, false, len(o.clients) != 0
	}
	now := time.Now()
	staticCount := len(o.clients)
	for _, pin := range catalog.Pins {
		if pin.Origin == o.origin && pin.ActiveAt(now) {
			if _, conflict := o.clients[pin.ClientID]; conflict {
				staticCount--
			} else {
				cimd = true
				refresh = refresh || pin.Refresh
			}
		}
	}
	if mode, err := o.IncomingCIMDMode(ctx); err == nil && mode != "" {
		// The protocol supports these capabilities in either configured
		// mode. Individual clients still need a valid profile or pin.
		return staticCount > 0, true, true
	}
	return staticCount > 0, cimd, staticCount > 0 || refresh
}

func (o *IncomingOAuth) CheckCIMDCatalog(ctx context.Context) error {
	catalog, err := readIncomingCIMDCatalog(ctx, o.core.db, false)
	if err != nil {
		return err
	}
	now := time.Now()
	for id := range o.clients {
		if o.activeCIMDPin(catalog, id, now).Generation != "" {
			return ErrIncomingOAuthClient
		}
	}
	return nil
}

func (o *IncomingOAuth) HasStaticClient(id string) bool {
	_, exists := o.clients[id]
	return exists
}

// BindAuthorization records the exact identity trusted by the browser flow.
// An empty generation identifies the existing statically registered client.
func (o *IncomingOAuth) BindAuthorization(ctx context.Context, q IncomingOAuthRequest) (string, error) {
	_, pin, err := o.resolveIncomingClient(ctx, o.core.db, q, false)
	return pin.Generation, err
}

func (o *IncomingOAuth) boundClient(ctx context.Context, db executor, q IncomingOAuthRequest, lock bool) (IncomingOAuthClient, IncomingCIMDPin, error) {
	client, pin, err := o.resolveIncomingClient(ctx, db, q, lock && q.CIMDGeneration != "")
	if err != nil || pin.Generation != q.CIMDGeneration {
		return IncomingOAuthClient{}, IncomingCIMDPin{}, ErrIncomingOAuthClient
	}
	return client, pin, nil
}

func (o *IncomingOAuth) resolveIncomingClient(ctx context.Context, db executor, q IncomingOAuthRequest, lock bool) (IncomingOAuthClient, IncomingCIMDPin, error) {
	catalog, err := readIncomingCIMDCatalog(ctx, db, lock)
	if err != nil {
		return IncomingOAuthClient{}, IncomingCIMDPin{}, ErrIncomingOAuthClient
	}
	pin := o.activeCIMDPin(catalog, q.ClientID, time.Now())
	if pin.Generation == "" {
		client, err := o.requestClient(q)
		return client, pin, err
	}
	if _, conflict := o.clients[q.ClientID]; conflict || !slices.Contains(pin.RedirectURIs, q.RedirectURI) {
		return IncomingOAuthClient{}, IncomingCIMDPin{}, ErrIncomingOAuthClient
	}
	return IncomingOAuthClient{ID: pin.ClientID, Name: pin.ClientName, RedirectURIs: pin.RedirectURIs}, pin, nil
}
