package gateway

import (
	"context"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/time/rate"

	"mcp-bridge/internal/core"
)

const (
	incomingDCRReadTimeout = 5 * time.Second
	incomingDCRDBTimeout   = 3 * time.Second
	incomingDCRPeerTTL     = 10 * time.Minute
	incomingDCRMaxPeers    = 4096
)

type incomingDCRPeer struct {
	bucket  *rate.Limiter
	touched time.Time
}

type incomingDCRAdmission struct {
	mu            sync.Mutex
	global        *rate.Limiter
	peers         map[netip.Addr]incomingDCRPeer
	nextPeerSweep time.Time
	slots         chan struct{}
}

func newIncomingDCRAdmission() incomingDCRAdmission {
	return incomingDCRAdmission{
		global: rate.NewLimiter(rate.Every(time.Second), 20),
		peers:  make(map[netip.Addr]incomingDCRPeer),
		slots:  make(chan struct{}, 4),
	}
}

// admit returns a retry delay when an attempt cannot take a slot.
func (a *incomingDCRAdmission) admit(now time.Time, remote string) time.Duration {
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		return time.Second
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return time.Second
	}
	select {
	case a.slots <- struct{}{}:
	default:
		return time.Second
	}
	retry := a.takeTokens(now, ip.WithZone("").Unmap())
	if retry != 0 {
		a.release()
	}
	return retry
}

func (a *incomingDCRAdmission) release() { <-a.slots }

func (a *incomingDCRAdmission) takeTokens(now time.Time, ip netip.Addr) time.Duration {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.global.TokensAt(now) < 1 {
		return time.Second
	}
	peer, exists := a.peers[ip]
	if !exists || now.Sub(peer.touched) >= incomingDCRPeerTTL {
		if !exists && len(a.peers) == incomingDCRMaxPeers {
			if now.Before(a.nextPeerSweep) {
				return a.nextPeerSweep.Sub(now)
			}
			retry := incomingDCRPeerTTL
			for key, entry := range a.peers {
				remaining := incomingDCRPeerTTL - now.Sub(entry.touched)
				if remaining <= 0 {
					delete(a.peers, key)
				} else {
					retry = min(retry, remaining)
				}
			}
			if len(a.peers) == incomingDCRMaxPeers {
				a.nextPeerSweep = now.Add(retry)
				return retry
			}
		}
		peer.bucket = rate.NewLimiter(rate.Every(5*time.Second), 10)
	}
	peer.touched = now
	a.peers[ip] = peer
	if !peer.bucket.AllowN(now, 1) {
		return 5 * time.Second
	}
	a.global.AllowN(now, 1)
	return 0
}

type incomingRegistrationResponse struct {
	ClientID                string   `json:"client_id"`
	ClientIDIssuedAt        int64    `json:"client_id_issued_at"`
	ClientName              string   `json:"client_name"`
	RedirectURIs            []string `json:"redirect_uris"`
	TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method"`
	GrantTypes              []string `json:"grant_types"`
	ResponseTypes           []string `json:"response_types"`
	Scope                   string   `json:"scope"`
}

func (h *incomingHandler) incomingDCRAuthority(r *http.Request) bool {
	host, https := strings.CutPrefix(h.origin, "https://")
	return https && r.Host == host && r.URL.User == nil &&
		(!r.URL.IsAbs() || r.URL.Scheme+"://"+r.URL.Host == h.origin)
}

func (b CoreBackend) incomingDCRRegistrationEnabled(ctx context.Context, origin string) (bool, error) {
	if !b.IncomingOAuth.AvailableOn(b.DB, origin) {
		return false, nil
	}
	enabled, err := b.IncomingOAuth.IncomingDCREnabled(ctx)
	if errors.Is(err, core.ErrDCRStaticIDConflict) {
		return false, nil
	}
	return enabled, err
}

func (b CoreBackend) registerIncomingDCR(ctx context.Context, body []byte) (core.IncomingDCRClient, error) {
	return b.IncomingOAuth.RegisterIncomingDCRClient(ctx, body)
}

// RejectIncomingOAuthRegistrationAlias rejects a target that URL cleanup would
// otherwise redirect to the registration endpoint.
func RejectIncomingOAuthRegistrationAlias(w http.ResponseWriter, r *http.Request) {
	closeUnread := prepareIncomingRegistrationResponse(w, r)
	defer closeIncomingRegistrationBody(w, closeUnread)
	http.NotFound(w, r)
}

func prepareIncomingRegistrationResponse(w http.ResponseWriter, r *http.Request) bool {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	if r.ProtoMajor != 1 || r.Body == nil || r.Body == http.NoBody {
		return false
	}
	w.Header().Set("Connection", "close")
	return true
}

func closeIncomingRegistrationBody(w http.ResponseWriter, unread bool) {
	// Connection: close lets HTTP/1.x send the response before draining. An
	// expired read deadline also bounds the server's cleanup after the response.
	if unread {
		_ = http.NewResponseController(w).SetReadDeadline(time.Now())
	}
}

func (h *incomingHandler) serveOAuthRegister(w http.ResponseWriter, r *http.Request) bool {
	if r.URL.Path != incomingRegistrationPath {
		return false
	}
	closeUnread := prepareIncomingRegistrationResponse(w, r)
	defer func() { closeIncomingRegistrationBody(w, closeUnread) }()
	backend, ok := h.backend.(interface {
		incomingDCRRegistrationEnabled(context.Context, string) (bool, error)
		registerIncomingDCR(context.Context, []byte) (core.IncomingDCRClient, error)
	})
	if !ok || !h.incomingDCRAuthority(r) || r.URL.EscapedPath() != incomingRegistrationPath || r.URL.ForceQuery || r.URL.RawQuery != "" {
		http.NotFound(w, r)
		return true
	}
	check, cancel := context.WithTimeout(r.Context(), incomingDCRDBTimeout)
	enabled, err := backend.incomingDCRRegistrationEnabled(check, h.origin)
	cancel()
	if err != nil {
		writeIncomingTokenJSON(w, http.StatusServiceUnavailable, incomingTokenError{"temporarily_unavailable"})
		return true
	}
	if !enabled {
		http.NotFound(w, r)
		return true
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeIncomingTokenJSON(w, http.StatusMethodNotAllowed, incomingTokenError{"invalid_request"})
		return true
	}
	if retry := h.dcrAdmission.admit(time.Now(), r.RemoteAddr); retry != 0 {
		w.Header().Set("Retry-After", strconv.FormatInt(int64((retry+time.Second-1)/time.Second), 10))
		writeIncomingTokenJSON(w, http.StatusTooManyRequests, incomingTokenError{"temporarily_unavailable"})
		return true
	}
	defer h.dcrAdmission.release()
	if len(r.Header.Values("Authorization")) != 0 {
		writeIncomingTokenJSON(w, http.StatusBadRequest, incomingTokenError{"invalid_request"})
		return true
	}
	if !validIncomingRegistrationMediaType(r.Header.Values("Content-Type")) {
		writeIncomingTokenJSON(w, http.StatusUnsupportedMediaType, incomingTokenError{"invalid_request"})
		return true
	}
	if r.ContentLength > core.IncomingDCRBodyLimit {
		writeIncomingTokenJSON(w, http.StatusRequestEntityTooLarge, incomingTokenError{"invalid_request"})
		return true
	}
	controller := http.NewResponseController(w)
	if err := controller.SetReadDeadline(time.Now().Add(incomingDCRReadTimeout)); err != nil {
		writeIncomingTokenJSON(w, http.StatusServiceUnavailable, incomingTokenError{"temporarily_unavailable"})
		return true
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, core.IncomingDCRBodyLimit))
	if err != nil {
		status := http.StatusBadRequest
		var timeout net.Error
		var oversized *http.MaxBytesError
		switch {
		case errors.As(err, &timeout) && timeout.Timeout():
			status = http.StatusRequestTimeout
		case errors.As(err, &oversized):
			status = http.StatusRequestEntityTooLarge
		}
		writeIncomingTokenJSON(w, status, incomingTokenError{"invalid_request"})
		return true
	}
	if err := controller.SetReadDeadline(time.Time{}); err != nil {
		writeIncomingTokenJSON(w, http.StatusServiceUnavailable, incomingTokenError{"temporarily_unavailable"})
		return true
	}
	if closeUnread {
		w.Header().Del("Connection")
		closeUnread = false
	}
	register, cancel := context.WithTimeout(r.Context(), incomingDCRDBTimeout)
	defer cancel()
	client, err := backend.registerIncomingDCR(register, body)
	if err != nil {
		writeIncomingRegistrationError(w, r, err)
		return true
	}
	grants, scope := []string{"authorization_code"}, incomingMCPScope
	if client.Refresh {
		grants = append(grants, "refresh_token")
		scope += " " + incomingOfflineScope
	}
	writeIncomingTokenJSON(w, http.StatusCreated, incomingRegistrationResponse{
		ClientID: client.ID, ClientIDIssuedAt: client.IssuedAt.Unix(), ClientName: client.Name,
		RedirectURIs: client.RedirectURIs, TokenEndpointAuthMethod: "none", GrantTypes: grants,
		ResponseTypes: []string{"code"}, Scope: scope,
	})
	return true
}

func validIncomingRegistrationMediaType(values []string) bool {
	if len(values) != 1 {
		return false
	}
	kind, params, err := mime.ParseMediaType(values[0])
	return err == nil && kind == "application/json" &&
		(len(params) == 0 || len(params) == 1 && strings.EqualFold(params["charset"], "utf-8"))
}

func writeIncomingRegistrationError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, core.ErrDCRInvalidClientMetadata):
		writeIncomingTokenJSON(w, http.StatusBadRequest, incomingTokenError{"invalid_client_metadata"})
	case errors.Is(err, core.ErrDCRInvalidRedirectURI):
		writeIncomingTokenJSON(w, http.StatusBadRequest, incomingTokenError{"invalid_redirect_uri"})
	case errors.Is(err, core.ErrDCRInvalidStatement):
		writeIncomingTokenJSON(w, http.StatusBadRequest, incomingTokenError{"invalid_software_statement"})
	case errors.Is(err, core.ErrDCRDisabled), errors.Is(err, core.ErrDCRStaticIDConflict):
		http.NotFound(w, r)
	default:
		writeIncomingTokenJSON(w, http.StatusServiceUnavailable, incomingTokenError{"temporarily_unavailable"})
	}
}
