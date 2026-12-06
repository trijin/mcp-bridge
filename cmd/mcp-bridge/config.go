package main

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"mcp-bridge/internal/core"
)

type config struct {
	Listen, PublicBaseURL string
	HealthInterval        time.Duration
	Core                  core.Config
	IncomingOAuthClients  []core.IncomingOAuthClient
}

func loadConfig() (config, error) {
	var cfg config
	cfg.Listen = envDefault("LISTEN_ADDR", ":8080")
	origin, err := canonicalOrigin(envDefault("PUBLIC_BASE_URL", "http://localhost:8080"))
	if err != nil {
		return cfg, err
	}
	cfg.PublicBaseURL = origin
	cfg.IncomingOAuthClients, err = parseIncomingOAuthClients(os.Getenv("INCOMING_OAUTH_CLIENTS_JSON"))
	if err != nil {
		return cfg, err
	}
	if len(cfg.IncomingOAuthClients) != 0 && !strings.HasPrefix(origin, "https://") {
		return cfg, errors.New("INCOMING_OAUTH_CLIENTS_JSON requires an HTTPS PUBLIC_BASE_URL")
	}
	cfg.HealthInterval, err = time.ParseDuration(envDefault("HEALTH_CHECK_INTERVAL", defaultHealthInterval.String()))
	if err != nil || cfg.HealthInterval < dispatchTick {
		return cfg, errors.New("HEALTH_CHECK_INTERVAL must be a duration of at least 5s")
	}
	cfg.Core.Driver = envDefault("DATABASE_DRIVER", "sqlite")
	cfg.Core.DSN = os.Getenv("DATABASE_DSN")
	switch cfg.Core.Driver {
	case "sqlite":
		if strings.TrimSpace(cfg.Core.DSN) == "" {
			cfg.Core.DSN = "bridge.db"
		}
	case "postgres":
		if strings.TrimSpace(cfg.Core.DSN) == "" {
			return cfg, errors.New("DATABASE_DSN is required for PostgreSQL")
		}
	default:
		return cfg, errors.New("DATABASE_DRIVER must be sqlite or postgres")
	}
	cfg.Core.FirstInvite = os.Getenv("FIRST_REGISTER_INVITE")
	cfg.Core.LockedAdmins = os.Getenv("LOCKED_ADMINS")
	cfg.Core.Key, err = base64.StdEncoding.DecodeString(os.Getenv("ENCRYPTION_KEY"))
	if err != nil || len(cfg.Core.Key) != 32 {
		return cfg, errors.New("ENCRYPTION_KEY must contain 32 bytes encoded as standard base64")
	}
	return cfg, nil
}

func parseIncomingOAuthClients(raw string) ([]core.IncomingOAuthClient, error) {
	const maxBytes, maxClients, maxRedirects = 64 << 10, 32, 8
	if len(raw) > maxBytes {
		return nil, errors.New("INCOMING_OAUTH_CLIENTS_JSON exceeds 64 KiB")
	}
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	badCatalog := errors.New("INCOMING_OAUTH_CLIENTS_JSON must be a JSON array of at most 32 clients with id, name and 1–8 redirect_uris")
	if raw[0] != '[' || !json.Valid([]byte(raw)) {
		return nil, badCatalog
	}
	var entries []struct {
		ID           string   `json:"id"`
		Name         string   `json:"name"`
		RedirectURIs []string `json:"redirect_uris"`
	}
	decoder := json.NewDecoder(strings.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&entries); err != nil || len(entries) > maxClients {
		return nil, badCatalog
	}
	clients := make([]core.IncomingOAuthClient, 0, len(entries))
	for _, entry := range entries {
		if entry.ID == "" || entry.Name == "" || len(entry.RedirectURIs) == 0 || len(entry.RedirectURIs) > maxRedirects {
			return nil, badCatalog
		}
		clients = append(clients, core.IncomingOAuthClient{ID: entry.ID, Name: entry.Name, RedirectURIs: entry.RedirectURIs})
	}
	return clients, nil
}

var errPublicOrigin = errors.New("PUBLIC_BASE_URL must be an absolute HTTP or HTTPS origin with a DNS name (ASCII/Punycode) or IP address")

func canonicalOrigin(value string) (string, error) {
	public, err := url.Parse(value)
	if err != nil || public.Hostname() == "" || public.User != nil ||
		(public.Scheme != "http" && public.Scheme != "https") ||
		(public.Path != "" && public.Path != "/") || public.RawPath != "" ||
		public.RawQuery != "" || public.ForceQuery || strings.Contains(value, "#") {
		return "", errPublicOrigin
	}
	host := strings.ToLower(public.Hostname())
	if ip, err := netip.ParseAddr(strings.TrimSuffix(host, ".")); err == nil {
		if ip.Zone() != "" {
			return "", errPublicOrigin
		}
		host = ip.String()
		if ip.Is4In6() {
			// Browsers serialize the IPv4 tail as two hexadecimal IPv6 fields.
			v4 := ip.Unmap().As4()
			host = fmt.Sprintf("::ffff:%x:%x", uint16(v4[0])<<8|uint16(v4[1]), uint16(v4[2])<<8|uint16(v4[3]))
		}
	} else if strings.ContainsFunc(host, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || strings.ContainsRune(".-_", r))
	}) || numericLastLabel(host) {
		return "", errPublicOrigin
	}
	port := public.Port()
	if port != "" {
		number, err := strconv.ParseUint(port, 10, 16)
		if err != nil {
			return "", errPublicOrigin
		}
		if public.Scheme == "http" && number == 80 || public.Scheme == "https" && number == 443 {
			port = ""
		} else {
			port = strconv.FormatUint(number, 10)
		}
	}
	if port != "" {
		host = net.JoinHostPort(host, port)
	} else if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	return public.Scheme + "://" + host, nil
}

// Numeric DNS endings are interpreted as IPv4 by browsers.
func numericLastLabel(host string) bool {
	host = strings.TrimSuffix(host, ".")
	label := host[strings.LastIndexByte(host, '.')+1:]
	digits := "0123456789"
	if strings.HasPrefix(label, "0x") {
		label = strings.TrimPrefix(label, "0x")
		digits += "abcdef"
	} else if label == "" {
		return false
	}
	return !strings.ContainsFunc(label, func(r rune) bool { return !strings.ContainsRune(digits, r) })
}

func envDefault(name, fallback string) string {
	if value := os.Getenv(name); value != "" {
		return value
	}
	return fallback
}
