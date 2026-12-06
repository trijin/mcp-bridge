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
)

func isIncomingCIMDPinCommand(command string) bool {
	switch command {
	case "cimd-approve", "cimd-recheck", "cimd-revoke", "cimd-inspect":
		return true
	}
	return false
}

func runIncomingCIMDPinCommand(ctx context.Context, db *core.Core, cfg config, client *http.Client, output io.Writer, command string, args []string) error {
	if !strings.HasPrefix(cfg.PublicBaseURL, "https://") {
		return errors.New("для закрепления CIMD требуется HTTPS PUBLIC_BASE_URL")
	}
	if command == "cimd-approve" {
		if err := validateIncomingCIMDArgs(args); err != nil {
			return err
		}
	} else if len(args) != 1 || !validIncomingCIMDURL(args[0]) {
		return errors.New("требуется точный публичный HTTPS URL CIMD")
	}
	id := args[0]
	if command == "cimd-approve" || command == "cimd-recheck" {
		if slices.ContainsFunc(cfg.IncomingOAuthClients, func(client core.IncomingOAuthClient) bool { return client.ID == id }) {
			return errors.New("идентификатор CIMD уже задан статическим каталогом OAuth")
		}
	}
	expected, err := db.ObserveIncomingCIMD(ctx, cfg.PublicBaseURL, id)
	if err != nil {
		return err
	}
	pin := expected.Pin
	if command != "cimd-approve" && pin.Generation == "" {
		return errors.New("закрепление CIMD не найдено")
	}
	switch command {
	case "cimd-inspect":
		return json.NewEncoder(output).Encode(pin)
	case "cimd-revoke":
		return db.RevokeIncomingCIMD(ctx, expected)
	case "cimd-recheck":
		if !pin.ActiveAt(time.Now()) {
			return errors.New("закрепление CIMD истекло, требуется новое одобрение")
		}
	}

	redirects := args[1:]
	if command == "cimd-recheck" {
		redirects = pin.RedirectURIs
	}
	doc, response, err := fetchIncomingCIMD(ctx, client, id, redirects)
	authorityChanged := errors.Is(err, errCIMDAuthorityChanged) ||
		((err == nil || errors.Is(err, errCIMDProfile)) && pin.Refresh && !doc.Refresh)
	if err != nil && (command != "cimd-recheck" || !authorityChanged) {
		return err
	}
	expires, freshnessErr := incomingCIMDExpiry(response)
	if freshnessErr != nil || !time.Now().Before(expires) {
		return errCIMDFreshness
	}
	if command == "cimd-recheck" && authorityChanged {
		verified, cancel := context.WithDeadline(ctx, expires)
		defer cancel()
		if err := db.RevokeIncomingCIMD(verified, expected); err != nil {
			return err
		}
		return errors.New("закрепление CIMD отозвано после изменения документа")
	}
	if command == "cimd-recheck" {
		if doc.ClientName != pin.ClientName {
			return errors.New("имя клиента CIMD изменилось, требуется новое одобрение")
		}
		pin, err = db.RenewIncomingCIMD(ctx, expected, expires)
	} else {
		pin, err = db.ApproveIncomingCIMD(ctx, expected, core.IncomingCIMDPin{
			Origin: cfg.PublicBaseURL, ClientID: id, ClientName: doc.ClientName, RedirectURIs: doc.RedirectURIs,
			Refresh: doc.Refresh, ExpiresAt: expires,
		})
	}
	if err != nil {
		return err
	}
	return json.NewEncoder(output).Encode(pin)
}

var errCIMDFreshness = errors.New("документ CIMD не содержит пригодного срока закрепления")

func incomingCIMDExpiry(response incomingCIMDHTTPMetadata) (time.Time, error) {
	var zero time.Time
	maxAge := core.IncomingCIMDMaxAge
	lifetime := maxAge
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
				d, valid := incomingCIMDSeconds(value)
				if hasMaxAge || !hasValue || !valid {
					return zero, errCIMDFreshness
				}
				hasMaxAge, lifetime = true, min(maxAge, d)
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
		age, valid = incomingCIMDSeconds(values[0])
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

func incomingCIMDSeconds(value string) (time.Duration, bool) {
	if value == "" || strings.ContainsFunc(value, func(r rune) bool { return r < '0' || r > '9' }) {
		return 0, false
	}
	seconds, err := strconv.ParseUint(value, 10, 64)
	if err != nil {
		return 0, false
	}
	bound := uint64(core.IncomingCIMDMaxAge / time.Second)
	return time.Duration(min(seconds, bound)) * time.Second, true
}
