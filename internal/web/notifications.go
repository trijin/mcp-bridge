package web

import (
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"mcp-bridge/internal/core"
	"mcp-bridge/internal/delivery"
)

func (a *App) mountNotifications() {
	a.mux.HandleFunc("GET /notifications", a.member(a.notifications))
	a.mux.HandleFunc("POST /notifications/routes", a.member(a.notificationRoutes))
	a.mux.HandleFunc("POST /notifications/threshold", a.member(a.notificationThreshold))
	a.mux.HandleFunc("GET /notifications/channels/new", a.member(a.channelForm))
	a.mux.HandleFunc("POST /notifications/channels/new", a.member(a.channelForm))
	a.mux.HandleFunc("GET /notifications/channels/{id}", a.member(a.channelForm))
	a.mux.HandleFunc("POST /notifications/channels/{id}", a.member(a.channelForm))
	a.mux.HandleFunc("POST /notifications/channels/{id}/delete", a.member(a.deleteChannel))
	a.mux.HandleFunc("GET /inbox", a.member(a.inbox))
}

var routedEvents = []choice{
	{"upstream_added", "Новое подключение"},
	{"tools_added", "Новые инструменты"},
	{"tools_removed", "Инструменты исчезли"},
	{"tools_changed", "Инструменты изменились"},
	{"unavailable", "Подключение недоступно"},
	{"recovered", "Подключение восстановлено"},
}

var channelKinds = []choice{{"email", "Email"}, {"ntfy", "ntfy"}, {"gotify", "Gotify"}, {"telegram", "Telegram"}}

type channelField struct{ Key, Label, Type, Placeholder string }

func fieldsForKind(kind string) []channelField {
	base := channelField{Key: "base_url", Label: "Базовый URL", Type: "url", Placeholder: "https://notify.example"}
	token := channelField{Key: "token", Label: "Токен", Type: "password"}
	switch kind {
	case "email":
		return []channelField{
			{Key: "smtp_addr", Label: "Адрес SMTP (хост:порт)", Type: "text", Placeholder: "smtp.example:587"},
			{Key: "smtp_user", Label: "Логин SMTP", Type: "text"},
			{Key: "smtp_password", Label: "Пароль SMTP", Type: "password"},
			{Key: "from", Label: "Адрес отправителя", Type: "text"},
			{Key: "to", Label: "Адрес получателя", Type: "text"},
		}
	case "ntfy":
		return []channelField{base, {Key: "topic", Label: "Тема", Type: "text"}, token}
	case "gotify":
		return []channelField{base, token}
	case "telegram":
		base.Label = "Базовый URL Bot API"
		base.Placeholder = "https://api.telegram.org"
		return []channelField{base, token, {Key: "chat_id", Label: "ID чата", Type: "text"}}
	default:
		return nil
	}
}

type channelSummary struct {
	ID, Name, Kind string
	Enabled        bool
}

func summarizeChannel(c core.Channel) channelSummary {
	return channelSummary{ID: c.ID, Name: c.Name, Kind: c.Kind, Enabled: c.Enabled}
}

type routeCell struct {
	Channel channelSummary
	Checked bool
}

type routeRow struct {
	Event choice
	Cells []routeCell
}

type notificationsPage struct {
	Channels       []channelSummary
	Rows           []routeRow
	Seconds        int64
	Number, Pages  int
	Previous, Next string
}

const channelsPerPage = 20

func notificationPagePath(n int) string {
	return "/notifications?page=" + strconv.Itoa(n)
}

func (a *App) notifications(w http.ResponseWriter, r *http.Request, account core.Account) {
	ctx := r.Context()
	channels, err := a.db.Channels(ctx, account.ID)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	routes, err := a.db.Routes(ctx, account.ID)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	threshold, err := a.db.Threshold(ctx, account.ID)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	number := 1
	if raw := r.URL.Query().Get("page"); raw != "" {
		number, err = strconv.Atoi(raw)
		if err != nil || number < 1 {
			a.fail(w, r, core.ErrInvalid)
			return
		}
	}
	pages := max(1, (len(channels)+channelsPerPage-1)/channelsPerPage)
	number = min(number, pages)
	start := (number - 1) * channelsPerPage
	info := notificationsPage{Seconds: int64(threshold / time.Second), Number: number, Pages: pages}
	if number > 1 {
		info.Previous = notificationPagePath(number - 1)
	}
	if number < pages {
		info.Next = notificationPagePath(number + 1)
	}
	for _, c := range channels[start:min(len(channels), start+channelsPerPage)] {
		info.Channels = append(info.Channels, summarizeChannel(c))
	}
	for _, event := range routedEvents {
		row := routeRow{Event: event}
		for _, c := range info.Channels {
			row.Cells = append(row.Cells, routeCell{Channel: c, Checked: slices.Contains(routes[event.Value], c.ID)})
		}
		info.Rows = append(info.Rows, row)
	}
	a.render(w, r, http.StatusOK, "notifications", page{Title: "Уведомления", Section: "notifications", Account: account, Data: info})
}

func (a *App) notificationRoutes(w http.ResponseWriter, r *http.Request, account core.Account) {
	event, channel := r.PostForm.Get("event"), r.PostForm.Get("channel")
	current := r.PostForm.Get("current")
	number, err := strconv.Atoi(r.PostForm.Get("page"))
	if !validChoice(routedEvents, event) || channel == "" || (current != "on" && current != "off") || err != nil || number < 1 {
		a.fail(w, r, core.ErrInvalid)
		return
	}
	if err := a.db.SetRouteCell(r.Context(), account.ID, event, channel, current == "on", current == "off"); err != nil {
		a.fail(w, r, err)
		return
	}
	http.Redirect(w, r, notificationPagePath(number), http.StatusSeeOther)
}

func (a *App) notificationThreshold(w http.ResponseWriter, r *http.Request, account core.Account) {
	seconds, err := strconv.ParseInt(r.PostForm.Get("seconds"), 10, 64)
	const maxSeconds = (1<<63 - 1) / int64(time.Second)
	if err != nil || seconds < 0 || seconds > maxSeconds {
		a.fail(w, r, core.ErrInvalid)
		return
	}
	if err := a.db.SetThreshold(r.Context(), account.ID, time.Duration(seconds)*time.Second); err != nil {
		a.fail(w, r, err)
		return
	}
	http.Redirect(w, r, "/notifications", http.StatusSeeOther)
}

type channelPage struct {
	Channel  channelSummary
	Revision uint64
	Kinds    []choice
	Fields   []channelField
}

func (a *App) channelForm(w http.ResponseWriter, r *http.Request, account core.Account) {
	ctx := r.Context()
	c := core.Channel{Kind: r.URL.Query().Get("kind"), Enabled: true}
	if id := r.PathValue("id"); id != "" {
		var err error
		c, err = a.db.Channel(ctx, account.ID, id)
		if err != nil {
			a.fail(w, r, err)
			return
		}
	}
	if r.Method == http.MethodPost {
		if err := a.saveNotificationChannel(r, account.ID, c); err != nil {
			a.fail(w, r, err)
			return
		}
		http.Redirect(w, r, "/notifications", http.StatusSeeOther)
		return
	}
	title := "Новый канал"
	if c.ID != "" {
		title = c.Name
	}
	info := channelPage{Channel: summarizeChannel(c), Revision: c.Revision, Kinds: channelKinds, Fields: fieldsForKind(c.Kind)}
	a.render(w, r, http.StatusOK, "channel", page{Title: title, Section: "notifications", Account: account, Data: info})
}

func (a *App) saveNotificationChannel(r *http.Request, owner string, old core.Channel) error {
	form := r.PostForm
	next := old
	if next.ID != "" {
		revision, err := strconv.ParseUint(form.Get("revision"), 10, 64)
		if err != nil || old.Revision != revision {
			return core.ErrConflict
		}
		if form.Has("kind") {
			return core.ErrInvalid
		}
	} else {
		next.Kind = form.Get("kind")
	}
	next.Name = strings.TrimSpace(form.Get("name"))
	next.Enabled = form.Has("enabled")
	if next.Name == "" || !validChoice(channelKinds, next.Kind) {
		return core.ErrInvalid
	}
	next.Config = make(map[string]string)
	maps.Copy(next.Config, old.Config)
	fields := fieldsForKind(next.Kind)
	for _, field := range fields {
		value := form.Get(field.Key)
		if field.Type != "password" {
			value = strings.TrimSpace(value)
		}
		if value != "" {
			next.Config[field.Key] = value
		}
	}
	if form.Has("clear_auth") {
		switch next.Kind {
		case "email":
			if form.Get("smtp_user") != "" || form.Get("smtp_password") != "" {
				return core.ErrInvalid
			}
			delete(next.Config, "smtp_user")
			delete(next.Config, "smtp_password")
		case "ntfy":
			if form.Get("token") != "" {
				return core.ErrInvalid
			}
			delete(next.Config, "token")
		default:
			return core.ErrInvalid
		}
	}
	if old.ID == "" && next.Kind == "telegram" && next.Config["base_url"] == "" {
		next.Config["base_url"] = "https://api.telegram.org"
	}
	if !explicitAuthForNewDestination(old, next, r) {
		return core.ErrInvalid
	}
	if old.ID == "" || next.Enabled || !maps.Equal(old.Config, next.Config) {
		if err := delivery.ValidateChannelConfig(next); err != nil {
			return core.ErrInvalid
		}
	}
	var err error
	if next.ID == "" {
		_, err = a.db.SaveChannel(r.Context(), owner, next)
	} else {
		_, err = a.db.SaveChannelIfCurrent(r.Context(), owner, next, old.Revision)
	}
	return err
}

// A destination change cannot reuse an undisclosed credential.
func explicitAuthForNewDestination(old, next core.Channel, r *http.Request) bool {
	form := r.PostForm
	if next.Kind == "email" {
		hadAuth := old.Config["smtp_user"] != "" || old.Config["smtp_password"] != ""
		return !hadAuth || old.Config["smtp_addr"] == next.Config["smtp_addr"] || form.Has("clear_auth") ||
			(strings.TrimSpace(form.Get("smtp_user")) != "" && form.Get("smtp_password") != "")
	}
	return old.Config["token"] == "" || old.Config["base_url"] == next.Config["base_url"] ||
		form.Has("clear_auth") || form.Get("token") != ""
}

func (a *App) deleteChannel(w http.ResponseWriter, r *http.Request, account core.Account) {
	if err := a.db.DeleteChannel(r.Context(), account.ID, r.PathValue("id")); err != nil {
		a.fail(w, r, err)
		return
	}
	http.Redirect(w, r, "/notifications", http.StatusSeeOther)
}

type inboxItem struct {
	Label, Text string
	At          time.Time
}

func (a *App) inbox(w http.ResponseWriter, r *http.Request, account core.Account) {
	items, err := a.db.Notices(r.Context(), account.ID)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	rows := make([]inboxItem, 0, len(items))
	for _, item := range items {
		label := "Уведомление"
		if item.Event == "delivery_failed" {
			item.Text = "Не удалось доставить уведомление во внешний канал."
			label = "Ошибка внешней доставки"
		}
		for _, e := range routedEvents {
			if e.Value == item.Event {
				label = e.Label
				break
			}
		}
		rows = append(rows, inboxItem{Label: label, Text: item.Text, At: item.At})
	}
	a.render(w, r, http.StatusOK, "inbox", page{Title: "Внутренняя почта", Section: "inbox", Account: account, Data: rows})
}
