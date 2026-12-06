package web

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"mcp-bridge/internal/core"
)

const cabinetOrigin = "https://bridge.example"
const cabinetPassword = "test-password"

func cabinetDB(t *testing.T, driver, bootstrap string) *core.Core {
	t.Helper()
	cfg := core.Config{Driver: driver, DSN: filepath.Join(t.TempDir(), "cabinet.db"), Key: make([]byte, 32), FirstInvite: bootstrap, LockedAdmins: "owner"}
	if driver == "postgres" {
		dsn := os.Getenv("TEST_POSTGRES_DSN")
		if dsn == "" {
			t.Skip("TEST_POSTGRES_DSN unset")
		}
		u, err := url.Parse(dsn)
		if err != nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") {
			t.Fatal("TEST_POSTGRES_DSN must be a PostgreSQL URL")
		}
		db, err := sql.Open("pgx", dsn)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = db.Close() })
		var nonce [12]byte
		rand.Read(nonce[:])
		schema := "t009a_" + hex.EncodeToString(nonce[:])
		if _, err := db.Exec("CREATE SCHEMA " + schema); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if _, err := db.Exec("DROP SCHEMA " + schema + " CASCADE"); err != nil {
				t.Error(err)
			}
		})
		q := u.Query()
		q.Set("search_path", schema)
		u.RawQuery = q.Encode()
		cfg.DSN = u.String()
	}
	db, err := core.Open(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

type cabinetBrowser struct {
	t      *testing.T
	url    string
	client *http.Client
}

func cabinetClient(t *testing.T, server *httptest.Server) cabinetBrowser {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{
		Transport:     server.Client().Transport,
		Jar:           jar,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return cabinetBrowser{t: t, url: server.URL, client: client}
}

func (b cabinetBrowser) request(method, path, origin string, form url.Values, code int) (string, *http.Response) {
	b.t.Helper()
	req, err := http.NewRequestWithContext(b.t.Context(), method, b.url+path, strings.NewReader(form.Encode()))
	if err != nil {
		b.t.Fatal(err)
	}
	if method == http.MethodPost {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", origin)
	}
	res, err := b.client.Do(req)
	if err != nil {
		b.t.Fatal(err)
	}
	defer res.Body.Close()
	body, err := io.ReadAll(res.Body)
	if err != nil {
		b.t.Fatal(err)
	}
	if res.StatusCode != code {
		b.t.Fatalf("%s %s: status %d, want %d", method, strings.SplitN(path, "?", 2)[0], res.StatusCode, code)
	}
	return string(body), res
}

func (b cabinetBrowser) get(path string, status int) string {
	b.t.Helper()
	body, _ := b.request(http.MethodGet, path, "", nil, status)
	return body
}

func (b cabinetBrowser) post(path string, form url.Values, status int) string {
	b.t.Helper()
	body, _ := b.request(http.MethodPost, path, cabinetOrigin, form, status)
	return body
}

func cabinetHiddenValue(t *testing.T, body, name string) string {
	t.Helper()
	field := regexp.MustCompile("name=\"" + regexp.QuoteMeta(name) + "\" value=\"([A-Za-z0-9_-]+)\"")
	match := field.FindStringSubmatch(body)
	if len(match) != 2 {
		t.Fatalf("missing %s field", name)
	}
	return match[1]
}

func cabinetToken(t *testing.T, body string) string {
	t.Helper()
	return cabinetHiddenValue(t, body, "csrf")
}

func cabinetCredentials(login, csrf string) url.Values {
	return url.Values{"login": {login}, "password": {cabinetPassword}, "csrf": {csrf}}
}

func (b cabinetBrowser) login(login string) (csrf, session string) {
	b.t.Helper()
	_, res := b.request(http.MethodPost, "/login", cabinetOrigin, cabinetCredentials(login, cabinetToken(b.t, b.get("/login", http.StatusOK))), http.StatusSeeOther)
	for _, c := range res.Cookies() {
		if c.Name == "__Host-bridge_session" {
			if !c.Secure || !c.HttpOnly || c.Path != "/" || c.Domain != "" || c.SameSite != http.SameSiteLaxMode {
				b.t.Fatal("session cookie attributes")
			}
			session = c.Value
		}
	}
	if session == "" || res.Header.Get("Location") != "/" {
		b.t.Fatal("successful login did not return a session and cabinet redirect")
	}
	return cabinetToken(b.t, b.get("/", http.StatusOK)), session
}

func TestCabinetAccounts(t *testing.T) {
	for _, driver := range []string{"sqlite", "postgres"} {
		t.Run(driver, func(t *testing.T) {
			db := cabinetDB(t, driver, "initial-code")
			app, err := New(db, Config{PublicBaseURL: cabinetOrigin})
			if err != nil {
				t.Fatal(err)
			}
			server := httptest.NewTLSServer(app)
			defer server.Close()
			admin := cabinetClient(t, server)
			start, startResponse := admin.request(http.MethodGet, "/register", "", nil, http.StatusOK)
			if !strings.Contains(start, "Код первоначальной регистрации") {
				t.Fatal("missing initial registration code input")
			}
			csrf := cabinetToken(t, start)
			cookies := startResponse.Cookies()
			if len(cookies) != 1 || cookies[0].Name != "__Host-bridge_csrf" || !cookies[0].Secure || !cookies[0].HttpOnly ||
				cookies[0].Domain != "" || cookies[0].Path != "/" || cookies[0].SameSite != http.SameSiteLaxMode {
				t.Fatal("CSRF cookie attributes")
			}
			admin.get("/static/bridge.css", http.StatusOK)
			admin.request(http.MethodHead, "/register", "", nil, http.StatusOK)
			ownerForm := cabinetCredentials("owner", "")
			ownerForm.Set("ticket", "initial-code")
			admin.post("/register?csrf="+csrf, ownerForm, http.StatusForbidden)
			ownerForm.Set("csrf", csrf)
			admin.request(http.MethodPost, "/register", "https://unrelated.example", ownerForm, http.StatusForbidden)
			oversize := cabinetCredentials("owner", csrf)
			oversize.Set("oversize", strings.Repeat("x", 256<<10))
			admin.post("/register", oversize, http.StatusRequestEntityTooLarge)
			ownerForm.Set("ticket", "wrong-code")
			if page := admin.post("/register", ownerForm, http.StatusForbidden); strings.Contains(page, "wrong-code") {
				t.Fatal("registration echoed a rejected code")
			}
			ownerForm.Set("ticket", "initial-code")
			admin.post("/register", ownerForm, http.StatusSeeOther)
			admin.get("/register", http.StatusForbidden)
			if page := admin.get("/login", http.StatusOK); strings.Contains(page, "href=\"/register\"") {
				t.Fatal("closed registration is advertised on the login page")
			}
			adminToken, session := admin.login("owner")
			if adminToken == csrf {
				t.Fatal("login did not rotate the form token")
			}
			if page := admin.get("/admin", http.StatusOK); !strings.Contains(page, "Защищён окружением") || strings.Contains(page, "value=\"demote\"") {
				t.Fatal("protected role can be demoted in the interface")
			}
			admin.get("/upstreams", http.StatusOK)
			admin.get("/reset", http.StatusNotFound)
			owner, err := db.Session(t.Context(), session)
			if err != nil || !owner.Admin {
				t.Fatal("the first successful registrant must be an administrator")
			}
			closed := cabinetCredentials("closed-account", adminToken)
			admin.post("/admin/accounts", closed, http.StatusForbidden)
			admin.post("/admin/accounts/"+owner.ID, url.Values{"csrf": {adminToken}, "action": {"demote"}}, http.StatusForbidden)
			admin.post("/admin/accounts/"+owner.ID, url.Values{"csrf": {adminToken}, "action": {"reset"}}, http.StatusBadRequest)

			settingsForm := url.Values{"csrf": {adminToken}, "registration": {"admin-create"}, "private_mode": {"selected"}, "cidrs": {"192.168.30.0/24\n10.0.0.9"}}
			admin.post("/admin/settings", settingsForm, http.StatusSeeOther)
			admin.get("/register", http.StatusForbidden)
			admin.post("/admin/accounts", cabinetCredentials("member", adminToken), http.StatusSeeOther)
			member := cabinetClient(t, server)
			memberToken, memberSession := member.login("member")
			memberAccount, err := db.Session(t.Context(), memberSession)
			if err != nil || memberAccount.Admin {
				t.Fatal("admin-create must create an ordinary account")
			}
			member.get("/admin", http.StatusForbidden)
			member.post("/admin/settings", url.Values{"csrf": {memberToken}, "registration": {"open"}, "private_mode": {"all"}}, http.StatusForbidden)
			member.post("/admin/accounts", cabinetCredentials("forbidden", memberToken), http.StatusForbidden)
			settings, err := db.Settings(t.Context())
			if err != nil || settings.PrivateMode != "selected" || settings.Registration != "admin-create" ||
				strings.Join(settings.AllowedCIDRs, ",") != "192.168.30.0/24,10.0.0.9" {
				t.Fatal("network or registration settings differ from the administrator's update")
			}

			specialForm := url.Values{"csrf": {adminToken}, "registration": {"admin-create"}}
			for _, mode := range []string{"selected", "all"} {
				specialForm.Set("private_mode", mode)
				for _, entry := range []string{"127.0.0.1", "127.0.0.1/32", "::ffff:127.0.0.1/128", "fd00:ec2::254", "fd00:ec2::254%eth0"} {
					specialForm.Set("cidrs", entry)
					body := admin.post("/admin/settings", specialForm, http.StatusBadRequest)
					if !strings.Contains(body, "требуется отдельная настройка") {
						t.Fatal("missing reason for rejecting a special host rule")
					}
				}
			}
			legacy := core.Settings{Registration: "admin-create", PrivateMode: "selected", AllowedCIDRs: []string{"::ffff:127.0.0.1/128"}}
			if err := db.SetSettings(t.Context(), owner.ID, legacy); err != nil {
				t.Fatal(err)
			}
			specialForm.Set("cidrs", "127.0.0.1/32")
			admin.post("/admin/settings", specialForm, http.StatusBadRequest)
			after, err := db.Settings(t.Context())
			if err != nil || after.PrivateMode != legacy.PrivateMode || !slices.Equal(after.AllowedCIDRs, legacy.AllowedCIDRs) {
				t.Fatal("rejected settings update changed the stored rule or mode")
			}
			specialForm.Set("private_mode", "selected")
			specialForm.Set("registration", "open")
			admin.post("/admin/settings", specialForm, http.StatusSeeOther)
			after, err = db.Settings(t.Context())
			if err != nil || after.Registration != "open" || after.PrivateMode != legacy.PrivateMode || !slices.Equal(after.AllowedCIDRs, []string{"127.0.0.1/32"}) {
				t.Fatal("registration update did not retain the existing host rule")
			}
			admin.post("/admin/settings", settingsForm, http.StatusSeeOther)
			if err := db.SetSettingsIfUnchanged(t.Context(), owner.ID, after, legacy); err != core.ErrConflict {
				t.Fatalf("stale conditional settings update: %v", err)
			}
			specialForm.Set("registration", "admin-create")
			admin.post("/admin/settings", specialForm, http.StatusBadRequest)
			rolePath := "/admin/accounts/" + memberAccount.ID
			admin.post(rolePath, url.Values{"csrf": {adminToken}, "action": {"promote"}}, http.StatusSeeOther)
			member.get("/admin", http.StatusOK)
			admin.post(rolePath, url.Values{"csrf": {adminToken}, "action": {"demote"}}, http.StatusSeeOther)
			member.get("/admin", http.StatusForbidden)

			settingsForm.Set("registration", "admin-invite")
			admin.post("/admin/settings", settingsForm, http.StatusSeeOther)
			member.get("/invite", http.StatusForbidden)
			member.post("/invite", url.Values{"csrf": {memberToken}, "days": {"7"}}, http.StatusForbidden)
			admin.get("/invite", http.StatusOK)
			invite := admin.post("/invite", url.Values{"csrf": {adminToken}, "days": {"366"}}, http.StatusOK)
			link := regexp.MustCompile("https://bridge\\.example/register\\?ticket=[A-Za-z0-9_-]+").FindString(invite)
			if link == "" {
				t.Fatal("missing manually shareable invitation URL")
			}
			u, err := url.Parse(link)
			if err != nil {
				t.Fatal(err)
			}
			guest := cabinetClient(t, server)
			guestCSRF := cabinetToken(t, guest.get(u.RequestURI(), http.StatusOK))
			guestForm := cabinetCredentials("guest", guestCSRF)
			guestForm.Set("ticket", u.Query().Get("ticket"))
			guest.post("/register", guestForm, http.StatusSeeOther)
			guestForm.Set("login", "second-guest")
			guest.post("/register", guestForm, http.StatusForbidden)
			_, guestSession := guest.login("guest")
			ordinary, err := db.Session(t.Context(), guestSession)
			if err != nil || ordinary.Admin {
				t.Fatal("invitation must create an ordinary account")
			}

			admin.post("/logout", url.Values{"csrf": {csrf}}, http.StatusForbidden)
			admin.post("/logout", url.Values{"csrf": {adminToken}}, http.StatusSeeOther)
			admin.get("/admin", http.StatusSeeOther)
			if _, err := db.Session(context.Background(), session); err != core.ErrDenied {
				t.Fatal("logout did not revoke the session")
			}
		})
	}
}

func TestCabinetInitialRegistrationWithoutSecret(t *testing.T) {
	db := cabinetDB(t, "sqlite", "")
	app, err := New(db, Config{PublicBaseURL: cabinetOrigin})
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewTLSServer(app)
	defer server.Close()
	browser := cabinetClient(t, server)
	page := browser.get("/register", http.StatusOK)
	if !strings.Contains(page, "Первый аккаунт получит роль администратора.") || strings.Contains(page, "name=\"ticket\"") {
		t.Fatal("initial registration without a configured secret should not ask for a code")
	}
	browser.post("/register", cabinetCredentials("owner", cabinetToken(t, page)), http.StatusSeeOther)
}
