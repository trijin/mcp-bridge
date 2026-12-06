package web

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"mcp-bridge/internal/core"
)

func TestCabinetNotifications(t *testing.T) {
	for _, driver := range []string{"sqlite", "postgres"} {
		t.Run(driver, func(t *testing.T) {
			ctx := t.Context()
			db := cabinetDB(t, driver, "")
			admin, err := db.Register(ctx, "notice-admin", cabinetPassword, "")
			if err != nil {
				t.Fatal(err)
			}
			if err := db.SetSettings(ctx, admin.ID, core.Settings{Registration: "open", PrivateMode: "deny"}); err != nil {
				t.Fatal(err)
			}
			owner, err := db.Register(ctx, "notice-owner", cabinetPassword, "")
			if err != nil {
				t.Fatal(err)
			}
			app, err := New(db, Config{PublicBaseURL: cabinetOrigin})
			if err != nil {
				t.Fatal(err)
			}
			server := httptest.NewTLSServer(app)
			defer server.Close()
			cabinetClient(t, server).get("/inbox", http.StatusSeeOther)
			browser, outsider := cabinetClient(t, server), cabinetClient(t, server)
			csrf, _ := browser.login(owner.Login)
			outsideCSRF, _ := outsider.login(admin.Login)
			newChannel := "/notifications/channels/new"
			browser.get(newChannel, http.StatusOK)

			type fixture struct {
				kind, name string
				config     url.Values
			}
			fixtures := []fixture{
				{"telegram", "Bot One", url.Values{"base_url": {"https://notify.example.invalid/fixture-private-path"}, "chat_id": {"fixture-private-chat"}, "token": {"123:fixture_private_token"}}},
				{"telegram", "Bot Two", url.Values{"chat_id": {"fixture-other-chat"}, "token": {"456:fixture_other_token"}}},
				{"email", "Email One", url.Values{"smtp_addr": {"smtp.example.invalid:587"}, "smtp_user": {"fixture-private-user"}, "smtp_password": {" fixture-private-password "},
					"from": {"δοκιμή@example.invalid"}, "to": {"fixture-private-recipient@example.invalid"}}},
				{"ntfy", "ntfy One", url.Values{"base_url": {"https://ntfy.example.invalid"}, "topic": {"fixture-topic"}, "token": {"fixture-ntfy-secret"}}},
				{"gotify", "Gotify One", url.Values{"base_url": {"https://gotify.example.invalid"}, "token": {"fixture-gotify-secret"}}},
			}
			for _, f := range fixtures {
				form := f.config
				form.Set("name", f.name)
				form.Set("kind", f.kind)
				form.Set("csrf", csrf)
				form.Set("enabled", "on")
				browser.get(newChannel+"?kind="+f.kind, http.StatusOK)
				browser.post(newChannel, form, http.StatusSeeOther)
			}
			for kind, config := range map[string]url.Values{
				"telegram": {"token": {"malformed/path"}, "chat_id": {"x"}},
				"ntfy":     {"base_url": {"https://ntfy.example.invalid"}, "topic": {"invalid/topic"}},
				"gotify":   {"base_url": {"https://gotify.example.invalid/#secret"}, "token": {"x"}},
				"email":    {"smtp_addr": {"smtp.example.invalid:587"}, "smtp_user": {"alone"}, "from": {"x@example.invalid"}, "to": {"y@example.invalid"}},
			} {
				config.Set("csrf", csrf)
				config.Set("kind", kind)
				config.Set("name", "invalid")
				browser.post(newChannel, config, http.StatusBadRequest)
			}
			channels, err := db.Channels(ctx, owner.ID)
			if err != nil || len(channels) != len(fixtures) {
				t.Fatal("channel creation did not preserve independently named channels")
			}
			byName := map[string]core.Channel{}
			for _, ch := range channels {
				byName[ch.Name] = ch
			}
			bot, other, mail := byName["Bot One"], byName["Bot Two"], byName["Email One"]
			if other.Config["base_url"] != "https://api.telegram.org" || mail.Config["smtp_password"] != " fixture-private-password " {
				t.Fatal("Telegram default or exact SMTP secret not preserved")
			}
			path := "/notifications/channels/" + bot.ID
			for _, value := range []string{bot.Config["token"], bot.Config["base_url"], bot.Config["chat_id"], mail.Config["smtp_password"], mail.Config["to"]} {
				if strings.Contains(browser.get(path, http.StatusOK), value) || strings.Contains(browser.get("/notifications", http.StatusOK), value) ||
					strings.Contains(browser.get("/notifications/channels/"+mail.ID, http.StatusOK), value) {
					t.Fatal("a stored channel field entered HTML")
				}
			}
			outsider.get(path, http.StatusNotFound)
			outsider.post(path, url.Values{"csrf": {outsideCSRF}}, http.StatusNotFound)
			outsider.post(path+"/delete", url.Values{"csrf": {outsideCSRF}}, http.StatusNotFound)
			if strings.Contains(outsider.get("/notifications", http.StatusOK), "Bot One") {
				t.Fatal("administrator sees a foreign channel")
			}
			edit := url.Values{"csrf": {csrf}, "revision": {cabinetHiddenValue(t, browser.get(path, http.StatusOK), "revision")}, "name": {"Bot Renamed"}}
			browser.post(path, edit, http.StatusSeeOther)
			edit.Set("enabled", "on")
			browser.post(path, edit, http.StatusConflict)
			updated, err := db.Channel(ctx, owner.ID, bot.ID)
			if err != nil || updated.Enabled || updated.Config["base_url"] != bot.Config["base_url"] || updated.Config["token"] != bot.Config["token"] {
				t.Fatal("channel edit did not preserve configuration or stale protection")
			}
			editAt := func(ch core.Channel) url.Values {
				t.Helper()
				address := "/notifications/channels/" + ch.ID
				return url.Values{"csrf": {csrf}, "name": {ch.Name}, "enabled": {"on"},
					"revision": {cabinetHiddenValue(t, browser.get(address, http.StatusOK), "revision")}}
			}
			edit = editAt(updated)
			edit.Set("base_url", "https://notify.example.invalid/changed")
			browser.post(path, edit, http.StatusBadRequest)
			edit.Set("token", bot.Config["token"])
			browser.post(path, edit, http.StatusSeeOther)

			gotify := byName["Gotify One"]
			gotifyPath := "/notifications/channels/" + gotify.ID
			edit = editAt(gotify)
			edit.Set("base_url", "https://another.example.invalid")
			browser.post(gotifyPath, edit, http.StatusBadRequest)
			edit.Set("token", "fixture-new-key")
			browser.post(gotifyPath, edit, http.StatusSeeOther)

			ntfy := byName["ntfy One"]
			ntfyPath := "/notifications/channels/" + ntfy.ID
			edit = editAt(ntfy)
			edit.Set("base_url", "https://another.example.invalid")
			browser.post(ntfyPath, edit, http.StatusBadRequest)
			edit.Set("clear_auth", "on")
			browser.post(ntfyPath, edit, http.StatusSeeOther)
			ntfy, err = db.Channel(ctx, owner.ID, ntfy.ID)
			if err != nil || ntfy.Config["token"] != "" || ntfy.Config["topic"] != "fixture-topic" {
				t.Fatal("optional ntfy auth was not cleared exactly")
			}

			legacy, err := db.SaveChannel(ctx, owner.ID, core.Channel{Name: "Old incomplete channel", Kind: "gotify", Enabled: true})
			if err != nil {
				t.Fatal(err)
			}
			legacyPath := "/notifications/channels/" + legacy.ID
			edit = editAt(legacy)
			edit.Del("enabled")
			browser.post(legacyPath, edit, http.StatusSeeOther)
			browser.post(legacyPath, editAt(legacy), http.StatusBadRequest)
			mailPath := "/notifications/channels/" + mail.ID
			edit = editAt(mail)
			edit.Set("smtp_addr", "new-smtp.example.invalid:465")
			edit.Set("smtp_password", "fixture-new-password")
			browser.post(mailPath, edit, http.StatusBadRequest)
			edit.Del("smtp_password")
			edit.Set("clear_auth", "on")
			browser.post(mailPath, edit, http.StatusSeeOther)
			mail, err = db.Channel(ctx, owner.ID, mail.ID)
			if err != nil || mail.Config["smtp_user"] != "" || mail.Config["smtp_password"] != "" || mail.Config["to"] == "" {
				t.Fatal("explicit clearing must preserve unrelated SMTP configuration")
			}

			cell := func(browser cabinetBrowser, csrf, event, channel, current string, status int) {
				t.Helper()
				browser.post("/notifications/routes", url.Values{"csrf": {csrf}, "event": {event}, "channel": {channel}, "current": {current}, "page": {"1"}}, status)
			}
			browser.post("/notifications/routes", nil, http.StatusForbidden)
			cell(outsider, outsideCSRF, "unavailable", bot.ID, "off", http.StatusNotFound)
			cell(browser, csrf, "delivery_failed", bot.ID, "off", http.StatusBadRequest)
			cell(browser, csrf, "unavailable", bot.ID, "off", http.StatusSeeOther)
			cell(browser, csrf, "recovered", other.ID, "off", http.StatusSeeOther)
			cell(browser, csrf, "unavailable", other.ID, "off", http.StatusSeeOther)
			cell(browser, csrf, "unavailable", other.ID, "off", http.StatusConflict)
			for i := range channelsPerPage {
				if _, err := db.SaveChannel(ctx, owner.ID, core.Channel{Name: fmt.Sprintf("Extra %d", i), Kind: "ntfy"}); err != nil {
					t.Fatal(err)
				}
			}
			if page := browser.get("/notifications?page=2", http.StatusOK); !strings.Contains(page, "Страница каналов 2 из 2") {
				t.Fatal("matrix is not paginated")
			}
			browser.post(path+"/delete", url.Values{"csrf": {csrf}}, http.StatusSeeOther)
			cell(browser, csrf, "recovered", bot.ID, "off", http.StatusNotFound)
			routes, err := db.Routes(ctx, owner.ID)
			if err != nil || !slices.Equal(routes["unavailable"], []string{other.ID}) || !slices.Equal(routes["recovered"], []string{other.ID}) {
				t.Fatal("cell updates or deletion lost adjacent settings")
			}
			browser.post("/notifications/threshold", url.Values{"csrf": {csrf}, "seconds": {"125"}}, http.StatusSeeOther)
			threshold, err := db.Threshold(ctx, owner.ID)
			if err != nil || threshold != 125*time.Second {
				t.Fatal("threshold not saved")
			}

			cell(browser, csrf, "upstream_added", other.ID, "off", http.StatusSeeOther)
			if err := db.Notify(ctx, owner.ID, "upstream_added", "fixture-own-event"); err != nil {
				t.Fatal(err)
			}
			cell(browser, csrf, "upstream_added", other.ID, "on", http.StatusSeeOther)
			if err := db.Notify(ctx, owner.ID, "upstream_added", "fixture-event-after-toggle"); err != nil {
				t.Fatal(err)
			}
			d, err := db.ClaimDelivery(ctx)
			if err != nil || d.Owner != owner.ID || d.ChannelID != other.ID {
				t.Fatal("fixture delivery not queued for the selected channel")
			}
			if err := db.FinishDelivery(ctx, d, false); err != nil {
				t.Fatal(err)
			}
			if _, err := db.ClaimDelivery(ctx); err != core.ErrNotFound {
				t.Fatal("route removal must preserve the already queued delivery only")
			}
			mailbox := browser.get("/inbox", http.StatusOK)
			if !strings.Contains(mailbox, "fixture-own-event") || !strings.Contains(mailbox, "Не удалось доставить уведомление") ||
				strings.Contains(mailbox, other.Config["token"]) || strings.Contains(outsider.get("/inbox", http.StatusOK), "fixture-own-event") {
				t.Fatal("inbox did not preserve owner isolation and generic failure")
			}
		})
	}
}
