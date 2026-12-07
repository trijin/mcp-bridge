package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"mcp-bridge/internal/core"
	"mcp-bridge/internal/web"
)

func isIncomingCIMDPinCommand(command string) bool {
	switch command {
	case "cimd-approve", "cimd-recheck", "cimd-revoke", "cimd-inspect":
		return true
	}
	return false
}

func runIncomingCIMDPinCommand(ctx context.Context, db *core.Core, cfg config, client *http.Client, output io.Writer, command string, args []string) error {
	operator := incomingCIMDOperator{
		db: db, origin: cfg.PublicBaseURL, client: client,
		hasStaticClient: func(id string) bool {
			return slices.ContainsFunc(cfg.IncomingOAuthClients, func(client core.IncomingOAuthClient) bool { return client.ID == id })
		},
	}
	if !strings.HasPrefix(cfg.PublicBaseURL, "https://") {
		return errCIMDHTTPS
	}
	if command == "cimd-approve" {
		if err := validateIncomingCIMDArgs(args); err != nil {
			return err
		}
		pin, err := operator.approve(ctx, args[0], args[1:], nil)
		if err != nil {
			return err
		}
		return json.NewEncoder(output).Encode(pin)
	}
	if len(args) != 1 || !validIncomingCIMDURL(args[0]) {
		return errCIMDClientID
	}
	id := args[0]
	var pin core.IncomingCIMDPin
	var err error
	switch command {
	case "cimd-inspect":
		var observation core.IncomingCIMDObservation
		observation, err = operator.observe(ctx, id, nil)
		pin = observation.Pin
	case "cimd-revoke":
		return operator.revoke(ctx, id, nil)
	case "cimd-recheck":
		pin, err = operator.recheck(ctx, id, nil)
	default:
		return errors.New("неизвестная команда CIMD")
	}
	if err != nil {
		return err
	}
	return json.NewEncoder(output).Encode(pin)
}

type incomingCIMDOperator struct {
	db              *core.Core
	origin          string
	client          *http.Client
	hasStaticClient func(string) bool
}

var (
	errCIMDHTTPS    = errors.New("для закрепления CIMD требуется HTTPS PUBLIC_BASE_URL")
	errCIMDClientID = errors.New("требуется точный публичный HTTPS URL CIMD")
	errCIMDStatic   = errors.New("идентификатор CIMD уже задан статическим каталогом OAuth")
	errCIMDExpired  = errors.New("закрепление CIMD истекло, требуется новое одобрение")
	errCIMDRevoked  = errors.New("закрепление CIMD отозвано после изменения документа")
	errCIMDName     = errors.New("имя клиента CIMD изменилось, требуется новое одобрение")
)

func (o incomingCIMDOperator) observe(ctx context.Context, id string, generation *string) (core.IncomingCIMDObservation, error) {
	if !strings.HasPrefix(o.origin, "https://") {
		return core.IncomingCIMDObservation{}, errCIMDHTTPS
	}
	if !validIncomingCIMDURL(id) {
		return core.IncomingCIMDObservation{}, errCIMDClientID
	}
	observed, err := o.db.ObserveIncomingCIMD(ctx, o.origin, id)
	if err != nil {
		return observed, err
	}
	if generation != nil && observed.Pin.Generation != *generation {
		return observed, core.ErrConflict
	}
	if observed.Pin.Generation == "" {
		return observed, core.ErrNotFound
	}
	return observed, nil
}

func (o incomingCIMDOperator) checkSelection(ctx context.Context, id string, redirects []string, generation *string) (core.IncomingCIMDObservation, error) {
	if err := validateIncomingCIMDArgs(append([]string{id}, redirects...)); err != nil {
		return core.IncomingCIMDObservation{}, err
	}
	if o.hasStaticClient(id) {
		return core.IncomingCIMDObservation{}, errCIMDStatic
	}
	observed, err := o.observe(ctx, id, generation)
	if errors.Is(err, core.ErrNotFound) {
		err = nil
	}
	return observed, err
}

func (o incomingCIMDOperator) proposedPin(ctx context.Context, id string, redirects []string) (core.IncomingCIMDPin, error) {
	doc, response, err := fetchIncomingCIMD(ctx, o.client, id, redirects)
	if err != nil {
		return core.IncomingCIMDPin{}, err
	}
	expires, err := incomingCIMDExpiry(response)
	if err != nil || !time.Now().Before(expires) {
		return core.IncomingCIMDPin{}, errCIMDFreshness
	}
	return core.IncomingCIMDPin{
		Origin: o.origin, ClientID: id, ClientName: doc.ClientName, RedirectURIs: doc.RedirectURIs,
		Refresh: doc.Refresh, ExpiresAt: expires,
	}, nil
}

func (o incomingCIMDOperator) Check(ctx context.Context, id string, redirects []string) (web.CIMDApprovalPreview, error) {
	observed, err := o.checkSelection(ctx, id, redirects, nil)
	if err != nil {
		return web.CIMDApprovalPreview{}, err
	}
	pin, err := o.proposedPin(ctx, id, redirects)
	pin.Generation = observed.Pin.Generation
	return web.CIMDApprovalPreview{Pin: pin, Revision: observed.Revision()}, err
}

func (o incomingCIMDOperator) Approve(ctx context.Context, checked web.CIMDApprovalPreview) error {
	_, err := o.approve(ctx, checked.Pin.ClientID, checked.Pin.RedirectURIs, &checked)
	return err
}

func (o incomingCIMDOperator) approve(ctx context.Context, id string, redirects []string, checked *web.CIMDApprovalPreview) (core.IncomingCIMDPin, error) {
	var generation *string
	if checked != nil {
		generation = &checked.Pin.Generation
	}
	observed, err := o.checkSelection(ctx, id, redirects, generation)
	if err != nil {
		return core.IncomingCIMDPin{}, err
	}
	if checked != nil && observed.Revision() != checked.Revision {
		return core.IncomingCIMDPin{}, core.ErrConflict
	}
	next, err := o.proposedPin(ctx, id, redirects)
	if err != nil {
		return core.IncomingCIMDPin{}, err
	}
	if checked != nil && (next.ClientName != checked.Pin.ClientName || next.Refresh != checked.Pin.Refresh) {
		return core.IncomingCIMDPin{}, core.ErrConflict
	}
	return o.db.ApproveIncomingCIMD(ctx, observed, next)
}

func (o incomingCIMDOperator) Revoke(ctx context.Context, id, generation string) error {
	return o.revoke(ctx, id, &generation)
}

func (o incomingCIMDOperator) revoke(ctx context.Context, id string, generation *string) error {
	observed, err := o.observe(ctx, id, generation)
	if err != nil {
		return err
	}
	return o.db.RevokeIncomingCIMD(ctx, observed)
}

func (o incomingCIMDOperator) Recheck(ctx context.Context, id, generation string) error {
	_, err := o.recheck(ctx, id, &generation)
	return err
}

func (o incomingCIMDOperator) recheck(ctx context.Context, id string, generation *string) (core.IncomingCIMDPin, error) {
	if o.hasStaticClient(id) {
		return core.IncomingCIMDPin{}, errCIMDStatic
	}
	observed, err := o.observe(ctx, id, generation)
	if err != nil {
		return core.IncomingCIMDPin{}, err
	}
	pin := observed.Pin
	if !pin.ActiveAt(time.Now()) {
		return core.IncomingCIMDPin{}, errCIMDExpired
	}

	doc, response, err := fetchIncomingCIMD(ctx, o.client, id, pin.RedirectURIs)
	authorityChanged := errors.Is(err, errCIMDAuthorityChanged) ||
		((err == nil || errors.Is(err, errCIMDProfile)) && pin.Refresh && !doc.Refresh)
	if err != nil && !authorityChanged {
		return core.IncomingCIMDPin{}, err
	}
	expires, freshnessErr := incomingCIMDExpiry(response)
	if freshnessErr != nil || !time.Now().Before(expires) {
		return core.IncomingCIMDPin{}, errCIMDFreshness
	}
	if authorityChanged {
		verified, cancel := context.WithDeadline(ctx, expires)
		defer cancel()
		if err := o.db.RevokeIncomingCIMD(verified, observed); err != nil {
			return core.IncomingCIMDPin{}, err
		}
		return core.IncomingCIMDPin{}, errCIMDRevoked
	}
	if doc.ClientName != pin.ClientName {
		return core.IncomingCIMDPin{}, errCIMDName
	}
	return o.db.RenewIncomingCIMD(ctx, observed, expires)
}

func (o incomingCIMDOperator) ErrorMessage(err error) string {
	switch err {
	case errCIMDHTTPS, errCIMDClientID, errCIMDStatic, errCIMDExpired, errCIMDRevoked, errCIMDName,
		errCIMDDocument, errCIMDAuthorityChanged, errCIMDProfile, errCIMDFreshness, errCIMDFetch,
		errCIMDSelection, errCIMDCallback, core.ErrIncomingCIMDQuota:
		return err.Error()
	}
	return ""
}

var errCIMDFreshness = errors.New("документ CIMD не содержит пригодного срока закрепления")

func incomingCIMDExpiry(response incomingCIMDHTTPMetadata) (time.Time, error) {
	return response.expiry(core.IncomingCIMDMaxAge, core.IncomingCIMDMaxAge)
}

// automaticFreshUntil is zero when the document is usable only for the
// current operation. A zero value never authorizes reuse of a snapshot.
func (response incomingCIMDHTTPMetadata) automaticFreshUntil() time.Time {
	expires, _ := response.expiry(time.Hour, time.Minute)
	return expires
}

func (response incomingCIMDHTTPMetadata) expiry(maxAge, defaultAge time.Duration) (time.Time, error) {
	var zero time.Time
	lifetime := defaultAge
	var hasMaxAge bool
	for _, line := range response.header.Values("Cache-Control") {
		// This is a fixed profile, not a general Cache-Control parser. Reject
		// quoted directives so commas inside field lists cannot change precedence.
		if strings.ContainsAny(line, "\"\\") {
			return zero, errCIMDFreshness
		}
		for _, raw := range strings.Split(line, ",") {
			raw = strings.TrimSpace(raw)
			if raw == "" {
				continue
			}
			directive, value, hasValue := strings.Cut(raw, "=")
			if !incomingCIMDCacheToken(directive) || hasValue && !incomingCIMDCacheToken(value) {
				return zero, errCIMDFreshness
			}
			switch strings.ToLower(directive) {
			case "no-store", "no-cache":
				return zero, errCIMDFreshness
			case "max-age":
				d, valid := incomingCIMDSeconds(value, maxAge)
				if hasMaxAge || !hasValue || !valid {
					return zero, errCIMDFreshness
				}
				hasMaxAge, lifetime = true, d
			}
		}
	}
	var date time.Time
	dates := response.header.Values("Date")
	if len(dates) != 0 {
		var err error
		date, err = http.ParseTime(dates[0])
		if len(dates) != 1 || err != nil {
			return zero, errCIMDFreshness
		}
	}
	if values := response.header.Values("Expires"); !hasMaxAge && len(values) != 0 {
		expires, err := http.ParseTime(values[0])
		if len(values) != 1 || err != nil || date.IsZero() {
			return zero, errCIMDFreshness
		}
		lifetime = min(maxAge, expires.Sub(date))
	}
	var age time.Duration
	if values := response.header.Values("Age"); len(values) != 0 {
		var valid bool
		age, valid = incomingCIMDSeconds(values[0], maxAge)
		if len(values) != 1 || !valid {
			return zero, errCIMDFreshness
		}
	}
	correctedAge := age + response.received.Sub(response.started)
	if !date.IsZero() {
		correctedAge = max(correctedAge, response.received.Sub(date))
	}
	if lifetime <= correctedAge {
		return zero, errCIMDFreshness
	}
	return response.received.Add(lifetime - correctedAge), nil
}

func incomingCIMDCacheToken(value string) bool {
	return value != "" && !strings.ContainsFunc(value, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' ||
			strings.ContainsRune("!#$%&'*+-.^_`|~", r))
	})
}

func incomingCIMDSeconds(value string, maxAge time.Duration) (time.Duration, bool) {
	if value == "" || strings.ContainsFunc(value, func(r rune) bool { return r < '0' || r > '9' }) {
		return 0, false
	}
	seconds, err := strconv.ParseUint(value, 10, 64)
	if err != nil {
		return 0, false
	}
	bound := uint64(maxAge / time.Second)
	return time.Duration(min(seconds, bound)) * time.Second, true
}
