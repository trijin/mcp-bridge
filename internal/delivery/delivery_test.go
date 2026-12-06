package delivery

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"mcp-bridge/internal/core"
	"mcp-bridge/internal/gateway"
)

func allowLoopback(context.Context) (gateway.NetworkPolicy, error) {
	return gateway.NetworkPolicy{Allowed: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}}, nil
}

func TestHTTPProviders(t *testing.T) {
	for _, tc := range []struct {
		kind, path, header, value, key, body string
	}{
		{"ntfy", "/custom/topic-example", "Authorization", "Bearer example-token", "", "Новое подключение\n\nExample"},
		{"gotify", "/custom/message", "X-Gotify-Key", "example-token", "message", "Example"},
		{"telegram", "/custom/botexample-token/sendMessage", "", "", "text", "Новое подключение\n\nExample"},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			var attempts atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodPost || r.URL.Path != tc.path || r.URL.RawQuery != "" {
					t.Errorf("unexpected request %s %s", r.Method, r.URL)
				}
				if tc.header != "" && r.Header.Get(tc.header) != tc.value {
					t.Errorf("missing %s", tc.header)
				}
				if tc.key == "" {
					body, _ := io.ReadAll(r.Body)
					if string(body) != tc.body {
						t.Errorf("unexpected body %q", body)
					}
				} else if err := r.ParseForm(); err != nil || r.PostForm.Get(tc.key) != tc.body ||
					(tc.kind == "gotify" && r.PostForm.Get("title") != "Новое подключение") ||
					(tc.kind == "telegram" && r.PostForm.Get("chat_id") != "-12345") {
					t.Errorf("unexpected form %v (%v)", r.PostForm, err)
				}
				switch attempts.Add(1) {
				case 1:
					fmt.Fprint(w, `{"ok":true}`)
				case 2:
					w.Header().Set("Location", "/redirect")
					w.WriteHeader(http.StatusTemporaryRedirect)
				case 3:
					w.WriteHeader(http.StatusUnauthorized)
					fmt.Fprint(w, "example-token")
				default:
					fmt.Fprint(w, `{"ok":false,"description":"example-token"}`)
				}
			}))
			defer server.Close()
			channel := core.Channel{Kind: tc.kind, Config: map[string]string{
				"base_url": server.URL + "/custom/", "token": "example-token", "topic": "topic-example", "chat_id": "-12345",
			}}
			worker := New(nil, allowLoopback)
			if err := worker.Send(t.Context(), channel, "upstream_added", "Example"); err != nil {
				t.Fatal(err)
			}
			for i := 0; i < 2; i++ {
				if err := worker.Send(t.Context(), channel, "upstream_added", "Example"); err == nil || strings.Contains(err.Error(), "example-token") {
					t.Fatalf("expected sanitized failure, got %v", err)
				}
			}
			if attempts.Load() != 3 {
				t.Fatalf("unexpected extra send, got %d requests", attempts.Load())
			}
			if tc.kind == "telegram" {
				if err := worker.Send(t.Context(), channel, "upstream_added", "Example"); err == nil || strings.Contains(err.Error(), "example-token") {
					t.Fatalf("expected application failure, got %v", err)
				}
			}
			denied := New(nil, func(context.Context) (gateway.NetworkPolicy, error) { return gateway.NetworkPolicy{}, nil })
			if err := denied.Send(t.Context(), channel, "upstream_added", "Example"); err == nil || strings.Contains(err.Error(), "example-token") {
				t.Fatalf("expected clean network policy failure, got %v", err)
			}
		})
	}
}

func TestRoutedDeliveryFailureDoesNotRetry(t *testing.T) {
	ctx := t.Context()
	db, err := core.Open(ctx, core.Config{Driver: "sqlite", DSN: filepath.Join(t.TempDir(), "test.sqlite"), Key: make([]byte, 32)})
	must(t, err)
	defer db.Close()
	owner, err := db.Register(ctx, "owner", "example-password", "")
	must(t, err)
	var attempts atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts.Add(1)
		if r.URL.Path != "/routed" {
			t.Errorf("wrong channel %s", r.URL.Path)
		}
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer server.Close()
	for _, topic := range []string{"routed", "unrouted"} {
		channel, err := db.SaveChannel(ctx, owner.ID, core.Channel{Kind: "ntfy", Name: topic, Enabled: true,
			Config: map[string]string{"base_url": server.URL, "topic": topic, "token": "example-token"}})
		must(t, err)
		if topic == "routed" {
			must(t, db.SetRoutes(ctx, owner.ID, map[string][]string{"tools_added": {channel.ID}}))
		}
	}
	must(t, db.Notify(ctx, owner.ID, "tools_added", "Example"))
	worker := New(db, allowLoopback)
	handled, err := worker.deliverNext(ctx)
	must(t, err)
	if !handled {
		t.Fatal("routed delivery missing")
	}
	handled, err = worker.deliverNext(ctx)
	must(t, err)
	if handled || attempts.Load() != 1 {
		t.Fatalf("expected one attempt, got %d", attempts.Load())
	}
	notices, err := db.Notices(ctx, owner.ID)
	must(t, err)
	for _, notice := range notices {
		if notice.Event == "delivery_failed" && notice.Text == "Не удалось доставить уведомление во внешний канал." {
			return
		}
	}
	t.Fatal("missing sanitized failure in internal inbox")
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
