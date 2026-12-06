package delivery

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"mcp-bridge/internal/core"
	"mcp-bridge/internal/gateway"
)

const (
	sendTimeout = 30 * time.Second
	maxResponse = 1 << 20
)

var (
	errConfig = errors.New("некорректные настройки канала уведомлений")
	errSend   = errors.New("не удалось доставить уведомление")
	ntfyTopic = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	botToken  = regexp.MustCompile(`^[A-Za-z0-9_:-]+$`)
)

type Queue interface {
	ClaimDelivery(context.Context) (core.Delivery, error)
	FinishDelivery(context.Context, core.Delivery, bool) error
}

type Worker struct {
	queue Queue
	http  *http.Client
	dial  func(context.Context, string, string) (net.Conn, error)
}

func New(queue Queue, policy func(context.Context) (gateway.NetworkPolicy, error)) *Worker {
	client := gateway.HTTPClient(policy)
	// A redirect must not replay a notification or forward a channel secret.
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &Worker{queue: queue, http: client, dial: gateway.DialContext(policy)}
}

func (w *Worker) Run(ctx context.Context) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for ctx.Err() == nil {
		handled, err := w.deliverNext(ctx)
		if err != nil && ctx.Err() == nil {
			slog.Error("ошибка обработки очереди уведомлений")
		}
		if handled && err == nil {
			continue
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (w *Worker) deliverNext(ctx context.Context) (bool, error) {
	d, err := w.queue.ClaimDelivery(ctx)
	if errors.Is(err, core.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	ok := w.Send(ctx, d.Channel, d.Event, d.Text) == nil
	// The claim is permanent. Record the result even if shutdown canceled the send.
	finishCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	return true, w.queue.FinishDelivery(finishCtx, d, ok)
}

func (w *Worker) Send(ctx context.Context, channel core.Channel, event, message string) error {
	ctx, cancel := context.WithTimeout(ctx, sendTimeout)
	defer cancel()
	title := notificationTitle(event)
	if channel.Kind == "email" {
		return w.sendMail(ctx, channel.Config, title, message, nil)
	}
	return w.sendHTTP(ctx, channel, title, message)
}

func notificationTitle(event string) string {
	switch event {
	case "upstream_added":
		return "Новое подключение"
	case "tools_added":
		return "Новые инструменты"
	case "tools_removed":
		return "Инструменты исчезли"
	case "tools_changed":
		return "Инструменты изменились"
	case "unavailable":
		return "Подключение недоступно"
	case "recovered":
		return "Подключение восстановлено"
	default:
		return "Уведомление MCP Bridge"
	}
}

func notificationRequest(ctx context.Context, channel core.Channel, title, message string) (*http.Request, error) {
	c := channel.Config
	base, err := url.Parse(c["base_url"])
	if err != nil || base.Hostname() == "" || base.User != nil || base.RawQuery != "" || base.ForceQuery || strings.Contains(c["base_url"], "#") || (base.Scheme != "https" && base.Scheme != "http") {
		return nil, errConfig
	}
	token := c["token"]
	contentType := "application/x-www-form-urlencoded"
	var endpoint, body, header, secret string
	switch channel.Kind {
	case "ntfy":
		if !ntfyTopic.MatchString(c["topic"]) {
			return nil, errConfig
		}
		endpoint = base.JoinPath(c["topic"]).String()
		body = title + "\n\n" + message
		contentType = "text/plain; charset=utf-8"
		if token != "" {
			header, secret = "Authorization", "Bearer "+token
		}
	case "gotify":
		if token == "" {
			return nil, errConfig
		}
		endpoint = base.JoinPath("message").String()
		body = url.Values{"title": {title}, "message": {message}}.Encode()
		header, secret = "X-Gotify-Key", token
	case "telegram":
		if !botToken.MatchString(token) || c["chat_id"] == "" {
			return nil, errConfig
		}
		endpoint = base.JoinPath("bot"+token, "sendMessage").String()
		body = url.Values{"chat_id": {c["chat_id"]}, "text": {title + "\n\n" + message}}.Encode()
	default:
		return nil, errConfig
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(body))
	if err != nil {
		return nil, errConfig
	}
	req.Header.Set("Content-Type", contentType)
	if header != "" {
		req.Header.Set(header, secret)
	}
	return req, nil
}

// ValidateChannelConfig checks the same local configuration used for delivery, without connecting.
func ValidateChannelConfig(channel core.Channel) error {
	if channel.Kind == "email" {
		_, err := mailSettings(channel.Config)
		return err
	}
	req, err := notificationRequest(context.Background(), channel, "", "")
	if err == nil {
		for _, name := range []string{"Authorization", "X-Gotify-Key"} {
			if values := req.Header.Values(name); len(values) > 0 {
				if gateway.ValidateUpstreamHeaders(map[string]string{name: values[0]}) != nil {
					return errConfig
				}
			}
		}
	}
	return err
}

func (w *Worker) sendHTTP(ctx context.Context, channel core.Channel, title, message string) error {
	req, err := notificationRequest(ctx, channel, title, message)
	if err != nil {
		return err
	}
	resp, err := w.http.Do(req)
	if err != nil {
		// Transport errors can contain the Telegram token in the request URL.
		return errSend
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return errSend
	}
	if channel.Kind == "telegram" {
		data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
		var result struct {
			OK bool `json:"ok"`
		}
		if err != nil || len(data) > maxResponse || json.Unmarshal(data, &result) != nil || !result.OK {
			return errSend
		}
	}
	return nil
}
