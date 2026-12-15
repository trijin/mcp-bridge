package core

import (
	"context"
	"database/sql"
	"encoding/json"
	"time"
)

type IncomingDCRRegistry struct {
	Enabled, CanEnable      bool
	Total, Unused           int
	TotalLimit, UnusedLimit int
	Issuers                 []IncomingDCRIssuer
}

type IncomingDCRIssuer struct {
	Origin  string
	Clients []IncomingDCRClient
}

// IncomingDCRRegistryAsAdmin reads registry metadata under the actor's account
// lock. One query gives a consistent list and quota usage across issuers.
func (o *IncomingOAuth) IncomingDCRRegistryAsAdmin(ctx context.Context, actor string) (IncomingDCRRegistry, error) {
	result := IncomingDCRRegistry{
		CanEnable: !o.dcrStaticIDConflict(), TotalLimit: incomingDCRMaxTotal, UnusedLimit: incomingDCRMaxUnused,
	}
	err := o.core.writeIncomingDCR(ctx, func(tx executor) error {
		if err := lockAdminAccount(ctx, tx, actor); err != nil {
			return err
		}
		rows, err := tx.QueryContext(ctx, `
			SELECT i.issuer, c.client_id, c.client_name, c.redirects, c.refresh, c.issued_at, c.used_at
			FROM bridge_incoming_dcr_issuers i LEFT JOIN bridge_incoming_dcr_clients c ON i.issuer=c.issuer
			ORDER BY i.issuer, c.issued_at DESC, c.client_id`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var origin string
			var id, name, redirects sql.NullString
			var refresh sql.NullBool
			var issued, used sql.NullInt64
			if err := rows.Scan(&origin, &id, &name, &redirects, &refresh, &issued, &used); err != nil {
				return err
			}
			if origin == o.origin {
				result.Enabled = true
			}
			n := len(result.Issuers)
			if n == 0 || result.Issuers[n-1].Origin != origin {
				result.Issuers = append(result.Issuers, IncomingDCRIssuer{Origin: origin})
			}
			if !id.Valid {
				continue
			}
			result.Total++
			client := IncomingDCRClient{ID: id.String, Issuer: origin, Name: name.String, Refresh: refresh.Bool,
				IssuedAt: time.Unix(issued.Int64, 0).UTC()}
			if err := json.Unmarshal([]byte(redirects.String), &client.RedirectURIs); err != nil {
				return err
			}
			if used.Valid {
				client.UsedAt = time.Unix(used.Int64, 0).UTC()
			} else {
				result.Unused++
			}
			issuer := &result.Issuers[len(result.Issuers)-1]
			issuer.Clients = append(issuer.Clients, client)
		}
		return rows.Err()
	})
	if err != nil {
		return IncomingDCRRegistry{}, err
	}
	return result, nil
}
