package main

import (
	"encoding/base64"
	"strings"
	"testing"
	"time"
)

func TestLoadConfig(t *testing.T) {
	t.Setenv("LISTEN_ADDR", "")
	t.Setenv("PUBLIC_BASE_URL", "")
	t.Setenv("DATABASE_DRIVER", "")
	t.Setenv("DATABASE_DSN", "")
	t.Setenv("ENCRYPTION_KEY", base64.StdEncoding.EncodeToString(make([]byte, 32)))
	t.Setenv("FIRST_REGISTER_INVITE", "")
	t.Setenv("LOCKED_ADMINS", "")
	t.Setenv("HEALTH_CHECK_INTERVAL", "")
	t.Setenv("INCOMING_OAUTH_CLIENTS_JSON", "")
	cfg, err := loadConfig()
	if err != nil || cfg.Listen != ":8080" || cfg.PublicBaseURL != "http://localhost:8080" ||
		cfg.Core.Driver != "sqlite" || cfg.Core.DSN != "bridge.db" || len(cfg.Core.Key) != 32 ||
		cfg.HealthInterval != time.Minute {
		t.Fatal("unexpected default Docker configuration")
	}

	t.Setenv("DATABASE_DRIVER", "postgres")
	t.Setenv("DATABASE_DSN", " ")
	if _, err := loadConfig(); err == nil || !strings.Contains(err.Error(), "DATABASE_DSN") {
		t.Fatal("PostgreSQL must require an explicit DSN")
	}
	const fixtureDSN = "postgres://fixture:synthetic@database:5432/fixture?sslmode=disable"
	t.Setenv("DATABASE_DSN", fixtureDSN)
	t.Setenv("PUBLIC_BASE_URL", "https://bridge.example/")
	t.Setenv("HEALTH_CHECK_INTERVAL", "12s")
	cfg, err = loadConfig()
	if err != nil || cfg.Core.Driver != "postgres" || cfg.Core.DSN != fixtureDSN || cfg.PublicBaseURL != "https://bridge.example" ||
		cfg.HealthInterval != 12*time.Second {
		t.Fatal("explicit PostgreSQL and public origin were not preserved")
	}

	for _, value := range []string{"https://owner:fixture-secret@bridge.example", "https://bridge.example/?fixture-secret", "https://bridge.example/#", "https://bridge.example/a"} {
		t.Setenv("PUBLIC_BASE_URL", value)
		if _, err := loadConfig(); err == nil || strings.Contains(err.Error(), "fixture-secret") {
			t.Fatal("invalid origin was accepted or disclosed")
		}
	}
	t.Setenv("PUBLIC_BASE_URL", "")
	for _, value := range []string{"4s", "0", "-1m", "fixture-secret"} {
		t.Setenv("HEALTH_CHECK_INTERVAL", value)
		if _, err := loadConfig(); err == nil || !strings.Contains(err.Error(), "HEALTH_CHECK_INTERVAL") || strings.Contains(err.Error(), "fixture-secret") {
			t.Fatal("invalid health interval was accepted or disclosed")
		}
	}
	t.Setenv("HEALTH_CHECK_INTERVAL", "5s")
	t.Setenv("ENCRYPTION_KEY", "fixture-secret")
	if _, err := loadConfig(); err == nil || strings.Contains(err.Error(), "fixture-secret") {
		t.Fatal("invalid key was accepted or disclosed")
	}
}

func TestIncomingOAuthClientConfig(t *testing.T) {
	const catalog = `[{"id":"fixture","name":"Fixture MCP","redirect_uris":["https://client.example/callback"]}]`
	t.Setenv("DATABASE_DRIVER", "sqlite")
	t.Setenv("HEALTH_CHECK_INTERVAL", "")
	t.Setenv("ENCRYPTION_KEY", base64.StdEncoding.EncodeToString(make([]byte, 32)))
	t.Setenv("PUBLIC_BASE_URL", "http://localhost:8080")
	t.Setenv("INCOMING_OAUTH_CLIENTS_JSON", catalog)
	if _, err := loadConfig(); err == nil || !strings.Contains(err.Error(), "HTTPS PUBLIC_BASE_URL") {
		t.Fatal("nonempty catalog must require HTTPS")
	}
	t.Setenv("INCOMING_OAUTH_CLIENTS_JSON", " [] ")
	if cfg, err := loadConfig(); err != nil || len(cfg.IncomingOAuthClients) != 0 {
		t.Fatal("empty catalog should keep OAuth disabled on HTTP")
	}
	t.Setenv("PUBLIC_BASE_URL", "https://BRIDGE.Example:443/")
	t.Setenv("INCOMING_OAUTH_CLIENTS_JSON", catalog)
	cfg, err := loadConfig()
	if err != nil || cfg.PublicBaseURL != "https://bridge.example" || len(cfg.IncomingOAuthClients) != 1 ||
		cfg.IncomingOAuthClients[0].Name != "Fixture MCP" {
		t.Fatal("public OAuth client was not loaded with the canonical origin")
	}
	for _, raw := range []string{
		"null", "{}",
		`[{"id":"fixture","name":"Fixture MCP","redirect_uris":[] }]`,
		`[{"id":"fixture","name":"Fixture MCP","redirect_uris":["https://client.example/"],"client_secret":"fixture-secret"}]`,
		catalog + "[]",
		strings.Repeat(" ", 64<<10|1),
		"[" + strings.Repeat(strings.Trim(catalog, "[]")+",", 32) + strings.Trim(catalog, "[]") + "]",
	} {
		t.Setenv("INCOMING_OAUTH_CLIENTS_JSON", raw)
		if _, err := loadConfig(); err == nil || strings.Contains(err.Error(), "fixture-secret") {
			t.Fatal("invalid catalog was accepted or disclosed")
		}
	}
}

func TestCanonicalOrigin(t *testing.T) {
	for input, expected := range map[string]string{
		"http://BRIDGE.Example:00080/":      "http://bridge.example",
		"https://BRIDGE.Example.:443":       "https://bridge.example.",
		"http://BRIDGE.Example:08080":       "http://bridge.example:8080",
		"https://[2001:0DB8:0::1]:0443/":    "https://[2001:db8::1]",
		"http://[::ffff:192.0.2.1]:80":      "http://[::ffff:c000:201]",
		"https://xn--e1afmkfd.example:9443": "https://xn--e1afmkfd.example:9443",
	} {
		got, err := canonicalOrigin(input)
		if err != nil || got != expected {
			t.Fatalf("canonicalOrigin(%q) = %q, %v; want %q", input, got, err, expected)
		}
	}
	for _, input := range []string{"http://127.1", "http://0x7f000001", "http://[fe80::1%25eth0]", "https://пример.example", "http://bridge.example:65536"} {
		if _, err := canonicalOrigin(input); err == nil {
			t.Fatalf("accepted ambiguous origin %q", input)
		}
	}
}
