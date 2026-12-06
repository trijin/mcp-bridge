package web

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"mcp-bridge/internal/core"
)

func TestCabinetLinkCreationDefaultsToOwnerAuthorization(t *testing.T) {
	for _, driver := range []string{"sqlite", "postgres"} {
		t.Run(driver, func(t *testing.T) {
			db := cabinetDB(t, driver, "")
			owner, err := db.Register(t.Context(), "link-owner", cabinetPassword, "")
			if err != nil {
				t.Fatal(err)
			}
			upstream, err := db.SaveUpstream(t.Context(), owner.ID, core.Upstream{Name: "Каталог", URL: "https://upstream.example/mcp"})
			if err != nil {
				t.Fatal(err)
			}
			app, err := New(db, Config{PublicBaseURL: cabinetOrigin})
			if err != nil {
				t.Fatal(err)
			}
			cabinet := httptest.NewTLSServer(app)
			defer cabinet.Close()
			browser := cabinetClient(t, cabinet)
			csrf, _ := browser.login(owner.Login)
			const createPath = "/access/new/link"

			list := browser.get("/access", http.StatusOK)
			if !strings.Contains(list, `href="/access/new/link">Создать индивидуальную ссылку`) {
				t.Fatal("access list does not offer individual link creation")
			}
			legacy := browser.get("/access/new", http.StatusOK)
			if !strings.Contains(legacy, `value="token" checked`) {
				t.Fatal("manual token is no longer the legacy form default")
			}
			create := browser.get(createPath, http.StatusOK)
			if !strings.Contains(create, `action="/access/new/link"`) ||
				!strings.Contains(create, `value="protected" checked`) ||
				strings.Contains(create, `value="token"`) ||
				!strings.Contains(create, `value="anonymous">`) ||
				!strings.Contains(create, "Любой обладатель адреса") {
				t.Fatal("new link form lacks the protected default or anonymous opt-in warning")
			}

			form := url.Values{"csrf": {csrf}, "name": {"Пример ссылки"}, "all": {"on"}}
			for _, mode := range []string{"token", "", "unknown"} {
				form.Set("mode", mode)
				browser.post(createPath, form, http.StatusBadRequest)
			}
			form.Set("mode", "anonymous")
			browser.post(createPath, form, http.StatusBadRequest)
			for _, acknowledgement := range []string{"", "off", "false"} {
				form.Set("acknowledge", acknowledgement)
				browser.post(createPath, form, http.StatusBadRequest)
			}
			form.Set("acknowledge", "on")
			form["mode"] = []string{"protected", "anonymous"}
			browser.post(createPath, form, http.StatusBadRequest)
			items, err := db.Grants(t.Context(), owner.ID)
			if err != nil || len(items) != 0 {
				t.Fatal("invalid creation changed the saved grants")
			}

			form.Del("mode")
			// Confirmation alone must never select anonymous access.
			_, response := browser.request(http.MethodPost, createPath, cabinetOrigin, form, http.StatusSeeOther)
			protectedPath := response.Header.Get("Location")
			protected := readCabinetGrant(t, db, owner.ID, protectedPath)
			if protected.Kind != "link" || !protected.Protected || !protected.Policy.All {
				t.Fatal("implicit mode did not save a protected link and the selected rights")
			}
			const warning = `class="warning-tag"><span aria-hidden="true">▲</span> Без авторизации`
			if page := browser.get(protectedPath, http.StatusOK); strings.Contains(page, warning) {
				t.Fatal("protected link displays the anonymous warning")
			}

			form.Set("mode", "anonymous")
			anonymousName := strings.TrimSpace("Ссылка без входа " + strings.Repeat("пример ", 32))
			form.Set("name", anonymousName)
			_, response = browser.request(http.MethodPost, createPath, cabinetOrigin, form, http.StatusSeeOther)
			path := response.Header.Get("Location")
			anonymous := readCabinetGrant(t, db, owner.ID, path)
			if anonymous.Kind != "link" || anonymous.Protected || !anonymous.Policy.All {
				t.Fatal("explicit opt-in and confirmation did not save an anonymous link with the selected rights")
			}
			for _, state := range []string{"disabled", "enabled"} {
				detail := browser.get(path, http.StatusOK)
				browser.post(path+"/state", url.Values{
					"csrf": {csrf}, "state": {state}, "edit_stamp": {cabinetHiddenValue(t, detail, "edit_stamp")},
				}, http.StatusSeeOther)
				for _, screen := range []string{"/access", path, path + "/policy/" + upstream.ID} {
					if page := browser.get(screen, http.StatusOK); !strings.Contains(page, warning) {
						t.Errorf("anonymous warning absent at %s in state %s", screen, state)
					}
				}
				reveal, _ := browser.request(http.MethodPost, path+"/reveal", cabinetOrigin, url.Values{"csrf": {csrf}}, http.StatusOK)
				if !strings.Contains(reveal, warning) {
					t.Errorf("anonymous URL display omitted warning in state %s", state)
				}
				optionPrefix := `<option value="` + anonymous.ID + `">🔺 Без авторизации · ` + anonymousName
				if page := browser.get(protectedPath, http.StatusOK); !strings.Contains(page, optionPrefix) {
					t.Errorf("anonymous policy source omitted warning in state %s", state)
				}
			}
		})
	}
}
