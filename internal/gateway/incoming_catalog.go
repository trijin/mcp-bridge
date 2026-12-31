package gateway

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"math/rand/v2"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const (
	catalogListenMethod      = "subscriptions/listen"
	catalogChangedMethod     = "notifications/tools/list_changed"
	promptChangedMethod      = "notifications/prompts/list_changed"
	resourceChangedMethod    = "notifications/resources/list_changed"
	catalogPollInterval      = 15 * time.Second
	catalogReadTimeout       = 2 * time.Second
	catalogWriteTimeout      = 2 * time.Second
	catalogStreamsPerAccount = 4
	catalogStreamsTotal      = 64
)

var (
	errCatalogListenUnavailable = &jsonrpc.Error{Code: jsonrpc.CodeInternalError, Message: "поток изменений каталога недоступен"}
	errCatalogListenUnsupported = &jsonrpc.Error{Code: jsonrpc.CodeMethodNotFound, Message: "подписки недоступны для этой версии MCP"}
)

type catalogListenKey struct{}
type catalogWatchKey struct{}

type catalogSubscriptions struct {
	mu                sync.Mutex
	active            int
	byAccount         map[string]int
	lifetime          context.Context
	stop              context.CancelFunc
	drained           chan struct{}
	interval          time.Duration
	legacyInitTimeout time.Duration
}

func newCatalogSubscriptions() catalogSubscriptions {
	ctx, cancel := context.WithCancel(context.Background())
	return catalogSubscriptions{
		byAccount: make(map[string]int),
		lifetime:  ctx, stop: cancel, drained: make(chan struct{}), interval: catalogPollInterval,
		legacyInitTimeout: legacyCatalogInitTimeout,
	}
}

func (c *catalogSubscriptions) admit(account string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.lifetime.Err() != nil || c.active >= catalogStreamsTotal || c.byAccount[account] >= catalogStreamsPerAccount {
		return false
	}
	c.active++
	c.byAccount[account]++
	return true
}

func (c *catalogSubscriptions) release(account string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.active--
	c.byAccount[account]--
	if c.byAccount[account] == 0 {
		delete(c.byAccount, account)
	}
	if c.active == 0 && c.lifetime.Err() != nil {
		close(c.drained)
	}
}

func (c *catalogSubscriptions) shutdown() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.lifetime.Err() == nil {
		c.stop()
		if c.active == 0 {
			close(c.drained)
		}
	}
}

func (h *incomingHandler) shutdown(ctx context.Context) error {
	h.catalogs.shutdown()
	h.catalogSessions.shutdown()
	poller := h.promptCatalogs.stop()
	if err := h.forms.shutdown(ctx); err != nil {
		return err
	}
	select {
	case <-h.catalogs.drained:
	case <-ctx.Done():
		return ctx.Err()
	}
	select {
	case <-h.catalogSessions.drained:
	case <-ctx.Done():
		return ctx.Err()
	}
	if err := h.resourceSubscriptions.wait(ctx); err != nil {
		return err
	}
	if poller != nil {
		return poller.shutdown(ctx)
	}
	return nil
}

// Inspect only the selected modern method, then let the SDK validate and
// dispatch the original envelope. A lossy ID must never open a stream.
func (h *incomingHandler) serveCatalogListen(w http.ResponseWriter, r *http.Request, account string) {
	if r.Body == nil {
		h.modern.ServeHTTP(w, r)
		return
	}
	body := http.MaxBytesReader(w, r.Body, mcp.DefaultMaxRequestBodyBytes)
	data, err := io.ReadAll(body)
	body.Close()
	if err != nil {
		status := http.StatusBadRequest
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			status = http.StatusRequestEntityTooLarge
		}
		http.Error(w, "недопустимый запрос MCP", status)
		return
	}
	r.Body = io.NopCloser(bytes.NewReader(data))
	envelope := exactFeatureObject(data)
	if envelope.string("method") != catalogListenMethod {
		h.modern.ServeHTTP(w, r)
		return
	}
	if id := envelope["id"]; !stableCompletionID(id) {
		meta := exactFeatureObject(exactFeatureObject(envelope["params"])["_meta"])
		rpcErr := &jsonrpc.Error{Code: jsonrpc.CodeInvalidRequest, Message: "недопустимый идентификатор подписки MCP"}
		// Preserve the transport's version validation even when sending the
		// request to the SDK would lose the original ID in its error response.
		switch meta.string(mcp.MetaKeyProtocolVersion) {
		case "":
			rpcErr = &jsonrpc.Error{Code: jsonrpc.CodeInvalidParams, Message: "требуется версия протокола MCP в параметрах"}
		case incomingStatelessVersion:
		default:
			rpcErr = &jsonrpc.Error{Code: mcp.CodeHeaderMismatch, Message: "заголовок версии MCP не совпадает с параметрами"}
		}
		writeCatalogRequestError(w, id, rpcErr)
		return
	}
	writer := &catalogListenWriter{
		ResponseWriter: w,
		request:        r.Context(),
		streams:        &h.catalogs,
		account:        account,
	}
	ctx := context.WithValue(r.Context(), catalogListenKey{}, writer)
	w.Header().Set("X-Accel-Buffering", "no")
	defer writer.finishHTTP()
	h.modern.ServeHTTP(writer, r.WithContext(ctx))
}

func writeCatalogRequestError(w http.ResponseWriter, id json.RawMessage, rpcErr *jsonrpc.Error) {
	if !completionString(id) && (len(id) == 0 || !bytes.ContainsRune([]byte("-0123456789"), rune(id[0]))) {
		id = json.RawMessage("null")
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusBadRequest)
	_ = json.NewEncoder(w).Encode(struct {
		Version string          `json:"jsonrpc"`
		ID      json.RawMessage `json:"id"`
		Error   *jsonrpc.Error  `json:"error"`
	}{"2.0", id, rpcErr})
}

type catalogListenWriter struct {
	http.ResponseWriter
	request context.Context
	failed  atomic.Bool

	streams             *catalogSubscriptions
	account             string
	mu                  sync.Mutex
	active              bool
	httpDone, watchDone bool
}

func (w *catalogListenWriter) admit() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.httpDone || w.active || w.request.Err() != nil || !w.streams.admit(w.account) {
		return false
	}
	w.active = true
	return true
}

func (w *catalogListenWriter) finishHTTP() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.httpDone = true
	w.releaseIfDone()
}

func (w *catalogListenWriter) finishWatch() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.watchDone = true
	w.releaseIfDone()
}

// Keep the slot until the watcher and the SDK's HTTP response exit. The
// response can still be writing a terminal frame after the watcher exits.
func (w *catalogListenWriter) releaseIfDone() {
	if w.active && w.httpDone && w.watchDone {
		w.active = false
		w.streams.release(w.account)
	}
}

func (w *catalogListenWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *catalogListenWriter) Write(data []byte) (int, error) {
	if err := w.request.Err(); err != nil {
		return 0, err
	}
	if w.failed.Load() {
		return 0, io.ErrClosedPipe
	}
	rc := http.NewResponseController(w.ResponseWriter)
	if err := rc.SetWriteDeadline(time.Now().Add(catalogWriteTimeout)); err != nil {
		w.failed.Store(true)
		return 0, err
	}
	n, err := w.ResponseWriter.Write(data)
	if err != nil || n != len(data) {
		w.failed.Store(true)
		_ = rc.SetWriteDeadline(time.Time{})
	}
	return n, err
}

// The SDK calls Flush independently and ignores its error. Keep the same
// deadline as the frame write and remember failures, including a flush after
// a successful Write.
func (w *catalogListenWriter) FlushError() error {
	rc := http.NewResponseController(w.ResponseWriter)
	defer func() { _ = rc.SetWriteDeadline(time.Time{}) }()
	if err := w.request.Err(); err != nil {
		w.failed.Store(true)
		return err
	}
	if w.failed.Load() {
		return io.ErrClosedPipe
	}
	err := rc.Flush()
	if err != nil {
		w.failed.Store(true)
	}
	return err
}

func (w *catalogListenWriter) keepalive() error {
	if _, err := w.Write([]byte(":\n\n")); err != nil {
		return err
	}
	return w.FlushError()
}

type catalogFingerprint [sha256.Size]byte

func visibleCatalogFingerprint(ctx context.Context, a Access, version string) (catalogFingerprint, error) {
	tools := incomingListTools(a, version).Tools
	slices.SortFunc(tools, func(a, b map[string]json.RawMessage) int { return bytes.Compare(a["name"], b["name"]) })
	hash := sha256.New()
	enc := json.NewEncoder(hash)
	for _, fields := range tools {
		if err := ctx.Err(); err != nil {
			return catalogFingerprint{}, err
		}
		normalized := make(map[string]any, len(fields))
		for name, raw := range fields {
			dec := json.NewDecoder(bytes.NewReader(raw))
			dec.UseNumber()
			var value any
			if err := dec.Decode(&value); err != nil {
				return catalogFingerprint{}, err
			}
			normalized[name] = value
		}
		if err := enc.Encode(normalized); err != nil {
			return catalogFingerprint{}, err
		}
	}
	var sum catalogFingerprint
	hash.Sum(sum[:0])
	return sum, ctx.Err()
}

type catalogWatch struct {
	previous      catalogFingerprint
	stop          context.CancelFunc
	polled        polledCatalogWatches
	initial       polledCatalogCandidates
	resource      *resourceSubscription
	admission     context.Context
	preparedLists bool
}

func (w *catalogWatch) confirmACK(ctx context.Context, lists bool, recheck time.Duration, uriAgreed bool) (*resourceSubscription, error) {
	resource := w.resource
	refreshLists := func() error {
		if !lists {
			return nil
		}
		if w.preparedLists {
			confirmed, err := w.polled.confirm(ctx, w.initial)
			if err != nil || confirmed {
				return err
			}
		}
		initial, err := w.polled.admit(ctx, recheck)
		if err == nil {
			w.initial, w.preparedLists = initial, true
		}
		return err
	}
	if resource != nil && uriAgreed {
		for range 2 {
			if err := refreshLists(); err != nil {
				return nil, err
			}
			if err := resource.confirmAdmission(ctx); err != nil {
				break
			}
			if lists {
				confirmed, err := w.polled.confirm(ctx, w.initial)
				if err != nil {
					return nil, err
				}
				if !confirmed {
					current, complete, err := w.polled.inspect(ctx)
					if err != nil || !complete || !sameCatalogScope(w.initial, current) {
						continue
					}
					confirmed, err := w.polled.confirm(ctx, current)
					if err != nil {
						return nil, err
					}
					if !confirmed {
						continue
					}
					w.initial = current
				}
			}
			if !resource.push.ended() && (!resource.upstream.authOAuth || resource.confirm(ctx) == nil) {
				resource.endAdmission()
				return resource, nil
			}
			break
		}
	}
	if resource != nil {
		resource.beginClose()
	}
	return nil, refreshLists()
}

// Poll revisions can advance while reading URI membership, even when both
// complete catalogs still describe the same projection and upstream generations.
func sameCatalogScope(previous, current polledCatalogCandidates) bool {
	for i, old := range previous {
		fresh := current[i]
		if old.sum != fresh.sum || !slices.EqualFunc(old.revisions, fresh.revisions, func(a, b promptCatalogRevision) bool {
			return a.key == b.key
		}) {
			return false
		}
	}
	return true
}

func (h *incomingHandler) addCatalogSubscription(s *mcp.Server, id incomingIdentity, writer *catalogListenWriter) {
	s.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
			if method != catalogListenMethod {
				return next(ctx, method, req)
			}
			if writer == nil {
				return nil, errCatalogListenUnsupported
			}
			r := req.(*mcp.SubscriptionsListenRequest)
			if r.Params == nil || r.Params.Notifications == nil {
				return nil, &jsonrpc.Error{Code: jsonrpc.CodeInvalidParams, Message: "требуется фильтр уведомлений MCP"}
			}
			tools := r.Params.Notifications.ToolsListChanged
			prompts, resources := r.Params.Notifications.PromptsListChanged, r.Params.Notifications.ResourcesListChanged
			uris := r.Params.Notifications.ResourceSubscriptions
			r.Params.Notifications.ResourceSubscriptions = nil
			wantURI := len(uris) == 1 && len(uris[0]) <= 4096 && strings.HasPrefix(uris[0], incomingResourcePrefix)
			if !tools && !prompts && !resources && !wantURI {
				return next(ctx, method, req)
			}
			if !writer.admit() {
				return nil, errCatalogListenUnavailable
			}
			defer writer.finishWatch()
			ctx, cancel := context.WithCancel(ctx)
			defer cancel()
			stopShutdown := context.AfterFunc(h.catalogs.lifetime, cancel)
			defer stopShutdown()
			watch := &catalogWatch{stop: cancel}
			for kind, enabled := range [polledCatalogCount]bool{pollPrompts: prompts, pollResources: resources} {
				if !enabled {
					continue
				}
				polled := h.newPromptCatalogWatch(ctx, id, polledCatalog(kind))
				if polled == nil {
					return nil, errCatalogListenUnavailable
				}
				watch.polled[kind] = polled
				defer polled.close()
			}
			if tools {
				initial, err := h.catalogFingerprint(ctx, id, incomingStatelessVersion)
				if err != nil || ctx.Err() != nil {
					return nil, errCatalogListenUnavailable
				}
				watch.previous = initial
			}
			if wantURI {
				admission, stopAdmission := context.WithTimeout(ctx, h.promptCatalogs.admitFor)
				defer stopAdmission()
				watch.admission = admission
				if prompts || resources {
					initial, err := watch.polled.admit(admission, h.promptCatalogs.recheck)
					if err != nil {
						return nil, errCatalogListenUnavailable
					}
					watch.initial, watch.preparedLists = initial, true
				}
				if resource := h.attachResourceSubscription(ctx, admission, id, uris[0]); resource != nil {
					watch.resource = resource
					defer resource.close()
					r.Params.Notifications.ResourceSubscriptions = []string{resource.alias}
				}
			}
			return next(context.WithValue(ctx, catalogWatchKey{}, watch), method, req)
		}
	})
	if writer == nil {
		return
	}
	s.AddSendingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
			ack, ok := req.GetParams().(*mcp.SubscriptionsAcknowledgedParams)
			watch, _ := ctx.Value(catalogWatchKey{}).(*catalogWatch)
			if !ok || watch == nil {
				return next(ctx, method, req)
			}
			defer watch.stop()
			admission := watch.admission
			if admission == nil {
				var stopAdmission context.CancelFunc
				admission, stopAdmission = context.WithTimeout(ctx, h.promptCatalogs.admitFor)
				defer stopAdmission()
			}
			prompts := ack.Notifications.PromptsListChanged
			resources := ack.Notifications.ResourcesListChanged
			if prompts && watch.polled[pollPrompts] == nil || resources && watch.polled[pollResources] == nil {
				return nil, errCatalogListenUnavailable
			}
			if !prompts {
				watch.polled[pollPrompts] = nil
			}
			if !resources {
				watch.polled[pollResources] = nil
			}
			resource, err := watch.confirmACK(admission, prompts || resources, h.promptCatalogs.recheck, len(ack.Notifications.ResourceSubscriptions) == 1)
			if err != nil {
				return nil, errCatalogListenUnavailable
			}
			if resource == nil {
				ack.Notifications.ResourceSubscriptions = nil
			}
			result, err := next(ctx, method, req)
			if err != nil || writer.failed.Load() {
				return result, err
			}
			session := req.GetSession().(*mcp.ServerSession)
			meta := mcp.Meta{mcp.MetaKeySubscriptionID: ack.GetMeta()[mcp.MetaKeySubscriptionID]}
			send := func(method string, message mcp.Request) (bool, error) {
				_, err := next(ctx, method, message)
				if err == nil && writer.failed.Load() {
					err = io.ErrClosedPipe
				}
				return err == nil, err
			}
			var sendTools func() (bool, error)
			if ack.Notifications.ToolsListChanged {
				notification := &mcp.ServerRequest[*mcp.ToolListChangedParams]{
					Session: session, Params: &mcp.ToolListChangedParams{Meta: meta},
				}
				sendTools = func() (bool, error) { return send(catalogChangedMethod, notification) }
			}
			var sendPolled polledCatalogSenders
			if prompts {
				notification := &mcp.ServerRequest[*mcp.PromptListChangedParams]{
					Session: session, Params: &mcp.PromptListChangedParams{Meta: meta},
				}
				sendPolled[pollPrompts] = func() (bool, error) {
					return send(promptChangedMethod, notification)
				}
			}
			if resources {
				notification := &mcp.ServerRequest[*mcp.ResourceListChangedParams]{
					Session: session, Params: &mcp.ResourceListChangedParams{Meta: meta},
				}
				sendPolled[pollResources] = func() (bool, error) {
					return send(resourceChangedMethod, notification)
				}
			}
			if resource != nil {
				notification := &mcp.ServerRequest[*mcp.ResourceUpdatedNotificationParams]{
					Session: session, Params: &mcp.ResourceUpdatedNotificationParams{URI: resource.alias, Meta: meta},
				}
				h.watchPolledCatalogs(ctx, id, watch, writer.keepalive, sendTools, sendPolled, resource, func() (bool, error) {
					return send(resourceUpdatedMethod, notification)
				})
			} else if prompts || resources {
				h.watchPolledCatalogs(ctx, id, watch, writer.keepalive, sendTools, sendPolled, nil, nil)
			} else if sendTools != nil {
				h.watchCatalog(ctx, id, incomingStatelessVersion, watch.previous, writer.keepalive, sendTools)
			}
			return result, err
		}
	})
}

func (h *incomingHandler) catalogFingerprint(ctx context.Context, id incomingIdentity, version string) (catalogFingerprint, error) {
	ctx, cancel := context.WithTimeout(ctx, catalogReadTimeout)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return catalogFingerprint{}, err
	}
	a, err := h.resolve(ctx, id)
	if err != nil {
		return catalogFingerprint{}, err
	}
	return visibleCatalogFingerprint(ctx, a, version)
}

func (h *incomingHandler) catalogCandidate(ctx context.Context, id incomingIdentity, version string) (catalogFingerprint, bool, error) {
	confirmed, cancel := context.WithTimeout(ctx, catalogReadTimeout)
	defer cancel()
	if err := confirmed.Err(); err != nil {
		return catalogFingerprint{}, false, err
	}
	b, ok := h.backend.(interface {
		incomingCatalogCandidate(context.Context, incomingIdentity, string) (Access, func(context.Context) (bool, error), error)
	})
	if !ok {
		sum, err := h.catalogFingerprint(confirmed, id, version)
		return sum, err == nil, err
	}
	a, confirm, err := b.incomingCatalogCandidate(confirmed, id, h.origin)
	if err != nil {
		return catalogFingerprint{}, false, err
	}
	sum, err := visibleCatalogFingerprint(confirmed, a, version)
	if err != nil {
		return catalogFingerprint{}, false, err
	}
	ok, err = confirm(confirmed)
	if err != nil {
		return catalogFingerprint{}, false, err
	}
	return sum, ok, confirmed.Err()
}

func (h *incomingHandler) pollToolCatalog(ctx context.Context, id incomingIdentity, version string, previous *catalogFingerprint, send func() (bool, error)) error {
	sum, err := h.catalogFingerprint(ctx, id, version)
	if err != nil || sum == *previous {
		return err
	}
	sum, confirmed, err := h.catalogCandidate(ctx, id, version)
	if err != nil || !confirmed || sum == *previous {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	sent, err := send()
	if err == nil && sent {
		*previous = sum
	}
	return err
}

func (h *incomingHandler) watchCatalog(ctx context.Context, id incomingIdentity, version string, previous catalogFingerprint, keepalive func() error, send func() (bool, error)) {
	interval := h.catalogs.interval
	timer := time.NewTimer(interval/2 + rand.N(interval/2))
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		if err := h.pollToolCatalog(ctx, id, version, &previous, send); err != nil || ctx.Err() != nil {
			return
		}
		if err := keepalive(); err != nil {
			return
		}
		timer.Reset(interval)
	}
}
