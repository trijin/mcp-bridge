package web

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"mcp-bridge/internal/core"
)

type IncomingCIMDOperator interface {
	Check(context.Context, string, []string) (CIMDApprovalPreview, error)
	Approve(context.Context, CIMDApprovalPreview) error
	Recheck(context.Context, string, string) error
	Revoke(context.Context, string, string) error
	ErrorMessage(error) string
}

type CIMDApprovalPreview struct {
	Pin      core.IncomingCIMDPin
	Revision string
}

type cimdPinRow struct {
	core.IncomingCIMDPin
	Active bool
}

type adminCIMDData struct {
	Origin, Notice, Confirmation string
	Mode                         string
	Enabled, HTTPS               bool
	Preview                      *core.IncomingCIMDPin
	Pins                         []cimdPinRow
}

func (a *App) adminCIMDPage(w http.ResponseWriter, r *http.Request, account core.Account) {
	var data adminCIMDData
	switch r.URL.Query().Get("result") {
	case "approve":
		data.Notice = "Клиент одобрен."
	case "recheck":
		data.Notice = "Закрепление проверено."
	case "revoke":
		data.Notice = "Закрепление отозвано."
	case "mode":
		data.Notice = "Режим CIMD сохранён."
	}
	a.renderAdminCIMD(w, r, account, http.StatusOK, "", data)
}

func (a *App) renderAdminCIMD(w http.ResponseWriter, r *http.Request, account core.Account, status int, message string, data adminCIMDData) {
	data.Origin = a.config.PublicBaseURL
	data.HTTPS = a.secure
	data.Enabled = a.config.IncomingCIMD != nil && a.authorizeSeal != nil
	if data.Enabled {
		mode, err := a.config.IncomingOAuth.IncomingCIMDMode(r.Context())
		if err != nil {
			a.fail(w, r, err)
			return
		}
		data.Mode = mode
		pins, err := a.db.ListIncomingCIMD(r.Context(), data.Origin)
		if err != nil {
			a.fail(w, r, err)
			return
		}
		now := time.Now()
		for _, pin := range pins {
			data.Pins = append(data.Pins, cimdPinRow{IncomingCIMDPin: pin, Active: pin.ActiveAt(now)})
		}
	}
	a.render(w, r, status, "admin_cimd", page{
		Title: "OAuth-клиенты CIMD", Section: "admin", Account: account, Error: message, Data: data,
	})
}

func (a *App) adminCIMDAction(w http.ResponseWriter, r *http.Request, account core.Account) {
	operator := a.config.IncomingCIMD
	if operator == nil || a.authorizeSeal == nil {
		a.fail(w, r, core.ErrDenied)
		return
	}
	ctx := r.Context()
	id := r.PostForm.Get("client_id")
	generation := r.PostForm.Get("generation")
	csrf := a.cookie(r, "bridge_csrf")
	// Scope this confirmation separately from OAuth login continuations.
	aad := []byte("admin-cimd\x00" + account.ID + "\x00" + csrf)
	action := r.PostForm.Get("action")
	var err error
	switch action {
	case "mode":
		mode, modeErr := a.config.IncomingOAuth.IncomingCIMDMode(ctx)
		switch {
		case modeErr != nil:
			err = modeErr
		case mode == "":
			err = core.ErrDenied
		case len(r.PostForm["mode"]) != 1 || len(r.PostForm["action"]) != 1 || len(r.PostForm["csrf"]) != 1 || len(r.PostForm) != 3:
			err = core.ErrInvalid
		default:
			switch r.PostForm.Get("mode") {
			case "automatic":
				err = a.db.SetIncomingAutoCIMDAsAdmin(ctx, account.ID, true)
			case "manual":
				err = a.db.SetIncomingAutoCIMDAsAdmin(ctx, account.ID, false)
			default:
				err = core.ErrInvalid
			}
		}
	case "check":
		var redirects []string
		for line := range strings.SplitSeq(r.PostForm.Get("redirects"), "\n") {
			if callback := strings.TrimSpace(line); callback != "" {
				redirects = append(redirects, callback)
			}
		}
		var preview CIMDApprovalPreview
		preview, err = operator.Check(ctx, strings.TrimSpace(id), redirects)
		if err == nil {
			var payload []byte
			payload, err = json.Marshal(preview)
			if err == nil {
				token := a.authorizeSeal.Seal(nil, nil, payload, aad)
				a.renderAdminCIMD(w, r, account, http.StatusOK, "", adminCIMDData{
					Preview: &preview.Pin, Confirmation: base64.RawURLEncoding.EncodeToString(token),
				})
				return
			}
		}
	case "approve":
		var preview CIMDApprovalPreview
		token, decodeErr := base64.RawURLEncoding.Strict().DecodeString(r.PostForm.Get("confirmation"))
		payload, openErr := a.authorizeSeal.Open(nil, nil, token, aad)
		if decodeErr != nil || openErr != nil || json.Unmarshal(payload, &preview) != nil ||
			preview.Pin.Origin != a.config.PublicBaseURL || !time.Now().Before(preview.Pin.ExpiresAt) {
			a.renderAdminCIMD(w, r, account, http.StatusConflict, "Подтверждение устарело. Проверьте документ снова.", adminCIMDData{})
			return
		}
		err = operator.Approve(ctx, preview)
	case "recheck", "revoke":
		if generation == "" {
			err = core.ErrInvalid
		} else if action == "recheck" {
			err = operator.Recheck(ctx, id, generation)
		} else {
			err = operator.Revoke(ctx, id, generation)
		}
	default:
		err = core.ErrInvalid
	}
	if err != nil {
		status, message := describe(err)
		if detail := operator.ErrorMessage(err); detail != "" {
			status, message = http.StatusBadRequest, detail
		}
		a.renderAdminCIMD(w, r, account, status, message, adminCIMDData{})
		return
	}
	http.Redirect(w, r, "/admin/cimd?result="+action, http.StatusSeeOther)
}
