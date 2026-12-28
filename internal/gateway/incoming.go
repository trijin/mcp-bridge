package gateway

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"golang.org/x/time/rate"
)

type IncomingBackend interface {
	Resolve(context.Context, string, string) (Access, error)
	NetworkPolicy(context.Context) (NetworkPolicy, error)
}

type incomingIdentity struct {
	link, bearer   string
	account, grant string
	path, host     string
}

func (i incomingIdentity) binding() string {
	// Length prefixes preserve exact bytes and keep the fields unambiguous.
	sum := sha256.New()
	for _, field := range []string{i.link, i.bearer, i.account, i.grant, i.path, i.host} {
		fmt.Fprintf(sum, "%d:%s", len(field), field)
	}
	return hex.EncodeToString(sum.Sum(nil))
}

type incomingIdentityKey struct{}

const (
	incomingLegacyCompletionVersion   = "2024-11-05"
	incomingStructuredVersion         = "2025-06-18"
	incomingStatefulCompletionVersion = "2025-11-25"
	incomingStatelessVersion          = "2026-07-28"
)

type incomingCompletionTransport uint8

const (
	statelessCompletion incomingCompletionTransport = iota
	statefulCompletion
	legacyCompletion
)

type incomingLegacy struct {
	handler *mcp.SSEHandler
	streams int
}

type incomingHandler struct {
	backend               IncomingBackend
	client                *http.Client
	origin                string
	stream                http.Handler
	modern                http.Handler
	mu                    sync.Mutex
	legacy                map[string]*incomingLegacy
	forms                 pendingForms
	catalogs              catalogSubscriptions
	catalogSessions       statefulCatalogSessions
	promptCatalogs        promptCatalogSubscriptions
	resourceSubscriptions resourceSubscriptions
	completionRate        *rate.Limiter
	dcrAdmission          incomingDCRAdmission
}

// NewMCPHandler serves MCP addresses and OAuth endpoints for a configured IncomingOAuth backend.
func NewMCPHandler(backend IncomingBackend, publicBaseURL string) http.Handler {
	h, _ := NewManagedMCPHandler(backend, publicBaseURL)
	return h
}

// NewManagedMCPHandler also returns the shutdown hook for long-lived operations.
func NewManagedMCPHandler(backend IncomingBackend, publicBaseURL string) (http.Handler, func(context.Context) error) {
	h := &incomingHandler{
		backend:               backend,
		client:                HTTPClient(backend.NetworkPolicy),
		legacy:                make(map[string]*incomingLegacy),
		catalogs:              newCatalogSubscriptions(),
		catalogSessions:       newStatefulCatalogSessions(),
		promptCatalogs:        newPromptCatalogSubscriptions(),
		resourceSubscriptions: newResourceSubscriptions(),
		completionRate:        rate.NewLimiter(20, 40),
		dcrAdmission:          newIncomingDCRAdmission(),
	}
	if base, err := url.Parse(publicBaseURL); err == nil && base.Host != "" && (base.Scheme == "https" || base.Scheme == "http") {
		h.origin = base.Scheme + "://" + base.Host
	}
	logger := slog.New(slog.DiscardHandler)
	// Bridge owns catalog heartbeats. Keep SDK comments off POST responses
	// so they cannot compete with the watcher or commit a pending status.
	stateful := mcp.NewStreamableHTTPHandler(func(r *http.Request) *mcp.Server {
		return h.server(r.Context().Value(incomingIdentityKey{}).(incomingIdentity), nil, nil, statefulCompletion, nil, nil)
	}, &mcp.StreamableHTTPOptions{
		SessionTimeout: 10 * time.Minute, Logger: logger, StreamKeepAlive: -1,
	})
	// The SDK binds persistent sessions to TokenInfo.UserID. The HTTP
	// boundary resolves the real credentials before assigning this identity.
	h.stream = auth.RequireBearerToken(func(ctx context.Context, _ string, r *http.Request) (*auth.TokenInfo, error) {
		id := ctx.Value(incomingIdentityKey{}).(incomingIdentity)
		token := &auth.TokenInfo{UserID: id.binding()}
		captureStatefulCompletion(r, token)
		return token, nil
	}, &auth.RequireBearerTokenOptions{AllowMissingExpiration: true})(stateful)
	h.modern = mcp.NewStreamableHTTPHandler(func(r *http.Request) *mcp.Server {
		validCompletion, _ := r.Context().Value(validCompletionKey{}).(bool)
		listen, _ := r.Context().Value(catalogListenKey{}).(*catalogListenWriter)
		return h.server(r.Context().Value(incomingIdentityKey{}).(incomingIdentity), modernToolFormFrom(r), &validCompletion, statelessCompletion, listen, nil)
	}, &mcp.StreamableHTTPOptions{
		Stateless: true, Logger: logger, PropagateRequestCancellation: true, StreamKeepAlive: -1,
	})
	return h, h.shutdown
}

func (h *incomingHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if h.serveOAuthDiscovery(w, r) || h.serveOAuthToken(w, r) || h.serveOAuthRegister(w, r) {
		return
	}
	link := strings.TrimPrefix(r.URL.Path, "/mcp/")
	if r.URL.Path == "/mcp" {
		link = ""
	} else if link == r.URL.Path || link == "" || strings.Contains(link, "/") {
		http.NotFound(w, r)
		return
	}
	if origins := r.Header.Values("Origin"); len(origins) != 0 && (len(origins) != 1 || h.origin == "" || origins[0] != h.origin) {
		http.Error(w, "недопустимый Origin", http.StatusForbidden)
		return
	}
	query, err := url.ParseQuery(r.URL.RawQuery)
	legacyID, legacyPOST := query["sessionid"]
	if err != nil || len(query) > 0 && (!legacyPOST || len(query) > 1 || len(legacyID) != 1 || legacyID[0] == "" || r.Method != http.MethodPost) {
		http.Error(w, "недопустимый адрес MCP", http.StatusBadRequest)
		return
	}
	headers := r.Header.Values("Authorization")
	var bearer string
	if len(headers) == 1 {
		fields := strings.Fields(headers[0])
		if len(fields) == 2 && strings.EqualFold(fields[0], "Bearer") {
			bearer = fields[1]
		}
	}
	w = incomingNoStore{w}
	w.Header().Set("Cache-Control", "no-store")
	if len(headers) > 0 && bearer == "" {
		h.unauthorized(w, r)
		return
	}
	path := r.URL.EscapedPath()
	a, err := h.resolveBackend(r.Context(), link, bearer, path)
	if err != nil || a.AccountID == "" || a.GrantID == "" {
		h.unauthorized(w, r)
		return
	}
	id := incomingIdentity{link: link, bearer: bearer, account: a.AccountID, grant: a.GrantID, path: path, host: r.Host}
	r = r.Clone(context.WithValue(r.Context(), incomingIdentityKey{}, id))
	r.Header.Del("Authorization")
	version := r.Header.Get("Mcp-Protocol-Version")
	legacyGET := r.Method == http.MethodGet && version == "" && r.Header.Get("Mcp-Session-Id") == ""
	switch {
	case legacyGET || legacyPOST:
		h.serveLegacy(w, r, id, a)
	case version >= incomingStatelessVersion:
		if version == incomingStatelessVersion && r.Method == http.MethodPost && r.Header.Get("Mcp-Method") == completionMethod {
			serveModernCompletion(h.modern, w, r)
		} else if version == incomingStatelessVersion && r.Method == http.MethodPost && r.Header.Get("Mcp-Method") == catalogListenMethod {
			h.serveCatalogListen(w, r, id.account)
		} else {
			serveModernToolForm(h.modern, w, r)
		}
	default:
		r.Header.Set("Authorization", "Bearer resolved")
		if version == incomingStatefulCompletionVersion && r.Method == http.MethodPost && r.Header.Get("Mcp-Session-Id") != "" {
			h.serveStatefulResourcePOST(w, r)
		} else {
			h.serveStatefulCatalogGET(w, r, id, a)
		}
	}
}

func (h *incomingHandler) serveLegacy(w http.ResponseWriter, r *http.Request, id incomingIdentity, access Access) {
	key := id.binding()
	h.mu.Lock()
	entry := h.legacy[key]
	if r.Method == http.MethodGet {
		if entry == nil {
			entry = &incomingLegacy{handler: mcp.NewSSEHandler(func(req *http.Request) *mcp.Server {
				observation, _ := req.Context().Value(legacyCatalogKey{}).(*legacyCatalogObservation)
				return h.server(req.Context().Value(incomingIdentityKey{}).(incomingIdentity), nil, nil, legacyCompletion, nil, observation)
			}, nil)}
			h.legacy[key] = entry
		}
		entry.streams++
		defer func() {
			h.mu.Lock()
			defer h.mu.Unlock()
			entry.streams--
			if entry.streams == 0 {
				delete(h.legacy, key)
			}
		}()
	}
	h.mu.Unlock()
	if entry == nil {
		http.NotFound(w, r)
		return
	}
	if r.Method == http.MethodGet {
		h.serveLegacyCatalogGET(entry.handler, w, r, id, access)
		return
	}
	if r.Method == http.MethodPost && r.Body != nil {
		r.Body = &legacyCompletionBody{ReadCloser: r.Body}
	}
	entry.handler.ServeHTTP(w, r)
}

// Keep authenticated responses out of caches when the SDK sets SSE headers.
type incomingNoStore struct{ http.ResponseWriter }

func (w incomingNoStore) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w incomingNoStore) WriteHeader(status int) {
	w.Header().Set("Cache-Control", "no-store")
	w.ResponseWriter.WriteHeader(status)
}

func (w incomingNoStore) Write(p []byte) (int, error) {
	w.Header().Set("Cache-Control", "no-store")
	return w.ResponseWriter.Write(p)
}

func (w incomingNoStore) FlushError() error {
	w.Header().Set("Cache-Control", "no-store")
	return http.NewResponseController(w.ResponseWriter).Flush()
}

func (w incomingNoStore) Flush() { _ = w.FlushError() }

var errIncomingDenied = &jsonrpc.Error{Code: jsonrpc.CodeInvalidParams, Message: "операция недоступна для текущих прав"}

func (h *incomingHandler) resolve(ctx context.Context, id incomingIdentity) (Access, error) {
	a, err := h.resolveBackend(ctx, id.link, id.bearer, id.path)
	if err != nil || a.AccountID != id.account || a.GrantID != id.grant {
		return Access{}, errIncomingDenied
	}
	return a, nil
}

func incomingMCPPath(link string) string {
	if link == "" {
		return "/mcp"
	}
	return "/mcp/" + link
}

func (h *incomingHandler) resolveBackend(ctx context.Context, link, bearer, path string) (Access, error) {
	if b, ok := h.backend.(interface {
		resolveIncoming(context.Context, string, string, string, string) (Access, error)
	}); ok {
		return b.resolveIncoming(ctx, link, bearer, path, h.origin)
	}
	return h.backend.Resolve(ctx, link, bearer)
}

// validCompletion carries raw validation for the stateless call, if any.
func (h *incomingHandler) server(id incomingIdentity, modern *modernToolForm, validCompletion *bool, completion incomingCompletionTransport, listen *catalogListenWriter, legacyCatalog *legacyCatalogObservation) *mcp.Server {
	// Each transport factory creates one server per session or stateless call.
	// SDK v1.8.0 otherwise reports the client's proposed initialize version.
	var negotiated atomic.Pointer[string]
	capabilities := &mcp.ServerCapabilities{
		Tools: &mcp.ToolCapabilities{}, Resources: &mcp.ResourceCapabilities{}, Prompts: &mcp.PromptCapabilities{},
	}
	if validCompletion != nil {
		capabilities.Completions = &mcp.CompletionCapabilities{}
	}
	if completion == statelessCompletion {
		capabilities.Tools.ListChanged = true
		capabilities.Prompts.ListChanged = true
		capabilities.Resources.ListChanged = true
		capabilities.Resources.Subscribe = true
	}
	options := &mcp.ServerOptions{Logger: slog.New(slog.DiscardHandler), Capabilities: capabilities}
	if completion == statelessCompletion {
		options.SubscribeHandler = func(ctx context.Context, req *mcp.SubscribeRequest) error {
			if req == nil || req.Params == nil {
				return errIncomingDenied
			}
			return requireResourceSubscription(ctx, req.Params.URI)
		}
		options.UnsubscribeHandler = func(ctx context.Context, req *mcp.UnsubscribeRequest) error {
			if req == nil || req.Params == nil {
				return errIncomingDenied
			}
			return requireResourceSubscription(ctx, req.Params.URI)
		}
	}
	if completion == statefulCompletion {
		options.InitializedHandler = func(_ context.Context, req *mcp.InitializedRequest) {
			h.catalogSessions.markInitialized(statefulCatalogKey{req.GetSession().(*mcp.ServerSession).ID(), id.binding()})
		}
	}
	if legacyCatalog != nil {
		options.InitializedHandler = func(context.Context, *mcp.InitializedRequest) {
			legacyCatalog.markInitialized()
		}
	}
	s := mcp.NewServer(implementation, options)
	h.addCatalogSubscription(s, id, listen)
	s.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
			if method == "initialize" {
				result, err := next(ctx, method, req)
				if init, ok := result.(*mcp.InitializeResult); err == nil && ok && init != nil {
					version := init.ProtocolVersion
					init.Capabilities.Tools.ListChanged = false
					init.Capabilities.Prompts.ListChanged = false
					init.Capabilities.Resources.ListChanged = false
					if completion == statefulCompletion && version == incomingStatefulCompletionVersion {
						session := req.GetSession().(*mcp.ServerSession)
						observeLists := h.implicitCatalogListEligibility(ctx, id)
						admitted := h.catalogSessions.add(session, id, observeLists)
						init.Capabilities.Tools.ListChanged = admitted
						init.Capabilities.Prompts.ListChanged = admitted && observeLists
						init.Capabilities.Resources.ListChanged = admitted && observeLists
						init.Capabilities.Resources.Subscribe = admitted
					}
					if legacyCatalog != nil {
						observeLists := legacyCatalog.canAnnounce(version) && h.implicitCatalogListEligibility(ctx, id)
						tools, lists := legacyCatalog.negotiate(version, observeLists)
						init.Capabilities.Tools.ListChanged = tools
						init.Capabilities.Prompts.ListChanged = lists
						init.Capabilities.Resources.ListChanged = lists
						init.Capabilities.Resources.Subscribe = legacyCatalog.resources.negotiate(version)
					}
					if completion != statelessCompletion && version == incomingStatefulCompletionVersion {
						init.Capabilities.Completions = &mcp.CompletionCapabilities{}
					}
					negotiated.Store(&version)
				}
				return result, err
			}
			switch r := req.(type) {
			case *mcp.SubscribeRequest:
				if legacyCatalog != nil && r.Params != nil {
					return h.legacyResourceRPC(ctx, id, &legacyCatalog.resources, r.Params.URI, true)
				}
				if actual := negotiated.Load(); completion == statefulCompletion && actual != nil && *actual == incomingStatefulCompletionVersion && r.Params != nil {
					return h.statefulResourceRPC(ctx, id, statefulResourceSubscribe, r.Params.URI, r)
				}
				return next(ctx, method, req)
			case *mcp.UnsubscribeRequest:
				if legacyCatalog != nil && r.Params != nil {
					return h.legacyResourceRPC(ctx, id, &legacyCatalog.resources, r.Params.URI, false)
				}
				if actual := negotiated.Load(); completion == statefulCompletion && actual != nil && *actual == incomingStatefulCompletionVersion && r.Params != nil {
					return h.statefulResourceRPC(ctx, id, statefulResourceUnsubscribe, r.Params.URI, r)
				}
				return next(ctx, method, req)
			case *mcp.ListToolsRequest:
				a, err := h.resolve(ctx, id)
				if err != nil {
					return nil, err
				}
				if r.Params != nil && r.Params.Cursor != "" {
					return nil, &jsonrpc.Error{Code: jsonrpc.CodeInvalidParams, Message: "недопустимый курсор"}
				}
				version := r.ProtocolVersion()
				if actual := negotiated.Load(); completion == legacyCompletion && actual != nil {
					// SDK may report the version proposed in initialize even
					// after negotiating a different version for the session.
					version = *actual
				}
				return incomingListTools(a, version), nil
			case *mcp.CallToolRequest:
				return h.callTool(ctx, id, r, modern)
			case *mcp.CompleteRequest:
				version, valid := r.ProtocolVersion(), validCompletion
				switch completion {
				case legacyCompletion:
					actual := negotiated.Load()
					if actual == nil || (*actual != incomingLegacyCompletionVersion && *actual != incomingStatefulCompletionVersion) {
						return nil, errCompletionUnsupported
					}
					// The legacy POST gate has already validated the raw
					// parameters or replaced them with an empty object.
					if r.Params == nil || r.Params.Ref == nil || r.Params.Argument.Name == "" ||
						(*actual == incomingLegacyCompletionVersion && r.Params.Context != nil) {
						return nil, errIncomingPromptParams
					}
					return h.incomingFeature(ctx, id, method, *actual, req)
				case statefulCompletion:
					actual := negotiated.Load()
					if actual == nil || *actual != incomingStatefulCompletionVersion {
						return nil, errCompletionUnsupported
					}
					version, valid = *actual, statefulCompletionVerdict(r.GetExtra())
				case statelessCompletion:
					if version != incomingStatelessVersion {
						return nil, errCompletionUnsupported
					}
				}
				if valid == nil {
					return nil, errCompletionUnsupported
				}
				if !*valid {
					return nil, errIncomingPromptParams
				}
				return h.incomingFeature(ctx, id, method, version, req)
			case *mcp.ListResourcesRequest, *mcp.ListResourceTemplatesRequest, *mcp.ReadResourceRequest,
				*mcp.ListPromptsRequest, *mcp.GetPromptRequest:
				version := req.(interface{ ProtocolVersion() string }).ProtocolVersion()
				if actual := negotiated.Load(); actual != nil {
					version = *actual
				}
				return h.incomingFeature(ctx, id, method, version, req)
			default:
				return next(ctx, method, req)
			}
		}
	})
	return s
}

var incomingToolChars = regexp.MustCompile(`^[a-zA-Z0-9._-]+$`)

func incomingNamespace(id string) string {
	sum := sha256.Sum256([]byte(id))
	return "u" + base64.RawURLEncoding.EncodeToString(sum[:]) + "_"
}

func incomingToolAlias(prefix, name string) string {
	if len(prefix)+len(name) <= 128 && incomingToolChars.MatchString(name) && !strings.HasPrefix(name, "hash_") {
		return prefix + name
	}
	sum := sha256.Sum256([]byte(name))
	return prefix + "hash_" + hex.EncodeToString(sum[:])
}

func incomingCatalogTool(raw json.RawMessage) (string, map[string]json.RawMessage) {
	var fields map[string]json.RawMessage
	var name string
	if json.Unmarshal(raw, &fields) != nil || json.Unmarshal(fields["name"], &name) != nil || name == "" {
		return "", nil
	}
	return name, fields
}

type incomingToolList struct {
	mcp.ResultBase
	ResultType string                       `json:"resultType,omitempty"`
	TTLMillis  *int                         `json:"ttlMs,omitempty"`
	CacheScope string                       `json:"cacheScope,omitempty"`
	Tools      []map[string]json.RawMessage `json:"tools"`
}

func incomingListTools(a Access, version string) *incomingToolList {
	result := &incomingToolList{Tools: []map[string]json.RawMessage{}}
	if version >= incomingStatelessVersion {
		result.ResultType = "complete"
		// The catalog depends on the caller's current permissions.
		result.TTLMillis = new(int)
		result.CacheScope = "private"
	}
	for _, u := range a.Upstreams {
		prefix := incomingNamespace(u.ID)
		for _, raw := range u.Catalog {
			name, fields := incomingCatalogTool(raw)
			if name == "" || !u.AllTools && !u.Tools[name] {
				continue
			}
			fields["name"], _ = json.Marshal(incomingToolAlias(prefix, name))
			// Clients authenticate to this endpoint. Upstream OAuth schemes
			// describe the separate connection owned by the account.
			delete(fields, "securitySchemes")
			deleteIncomingMetaField(fields, "securitySchemes")
			if version < incomingStructuredVersion || (version < incomingStatelessVersion && !incomingObjectSchema(fields["outputSchema"])) {
				delete(fields, "outputSchema")
			}
			result.Tools = append(result.Tools, fields)
		}
	}
	return result
}

func incomingObjectSchema(raw json.RawMessage) bool {
	var fields map[string]json.RawMessage
	var kind string
	return json.Unmarshal(raw, &fields) == nil && json.Unmarshal(fields["type"], &kind) == nil && kind == "object"
}

func deleteIncomingMetaField(fields map[string]json.RawMessage, key string) {
	var meta map[string]json.RawMessage
	if json.Unmarshal(fields["_meta"], &meta) != nil || meta[key] == nil {
		return
	}
	delete(meta, key)
	if len(meta) == 0 {
		delete(fields, "_meta")
		return
	}
	fields["_meta"], _ = json.Marshal(meta)
}

func incomingFindTool(a Access, alias string) (Upstream, string, error) {
	for _, u := range a.Upstreams {
		prefix := incomingNamespace(u.ID)
		if !strings.HasPrefix(alias, prefix) {
			continue
		}
		for _, raw := range u.Catalog {
			name, _ := incomingCatalogTool(raw)
			if name != "" && (u.AllTools || u.Tools[name]) && incomingToolAlias(prefix, name) == alias {
				return u, name, nil
			}
		}
	}
	return Upstream{}, "", errIncomingDenied
}

type incomingToolResult struct {
	mcp.ResultBase
	fields map[string]json.RawMessage
}

func (r *incomingToolResult) MarshalJSON() ([]byte, error) { return json.Marshal(r.fields) }

func incomingResult(raw json.RawMessage, result *mcp.CallToolResult, version string) (*incomingToolResult, error) {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil || fields == nil {
		return nil, errUpstream
	}
	// An upstream tool error must not trigger authentication to that upstream
	// from the incoming client. Bridge challenges at the HTTP boundary.
	deleteIncomingMetaField(fields, "mcp/www_authenticate")
	if version >= incomingStatelessVersion {
		fields["resultType"] = json.RawMessage(`"complete"`)
	} else {
		delete(fields, "resultType")
	}
	delete(fields, "requestState")
	delete(fields, "inputRequests")
	if content := fields["content"]; len(content) == 0 || string(content) == "null" {
		fields["content"] = json.RawMessage("[]")
	}
	structured := bytes.TrimSpace(fields["structuredContent"])
	if len(structured) > 0 && (version < incomingStructuredVersion || (version < incomingStatelessVersion && structured[0] != '{')) {
		var text bytes.Buffer
		if err := json.Compact(&text, structured); err != nil {
			return nil, errUpstream
		}
		if err := incomingAppendText(fields, result.Content, text.String()); err != nil {
			return nil, err
		}
		delete(fields, "structuredContent")
	}
	return &incomingToolResult{fields: fields}, nil
}

func incomingAppendText(fields map[string]json.RawMessage, content []mcp.Content, text string) error {
	for _, block := range content {
		if block, ok := block.(*mcp.TextContent); ok && block.Text == text {
			return nil
		}
	}
	var blocks []json.RawMessage
	if err := json.Unmarshal(fields["content"], &blocks); err != nil {
		return errUpstream
	}
	block, err := json.Marshal(&mcp.TextContent{Text: text})
	if err != nil {
		return errUpstream
	}
	fields["content"], err = json.Marshal(append(blocks, block))
	if err != nil {
		return errUpstream
	}
	return nil
}

func (h *incomingHandler) callTool(ctx context.Context, id incomingIdentity, req *mcp.CallToolRequest, modern *modernToolForm) (mcp.Result, error) {
	params := req.Params
	if params == nil || params.Name == "" {
		return nil, errIncomingDenied
	}
	requestCtx := ctx
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	a, err := h.resolve(ctx, id)
	if err != nil {
		return nil, err
	}
	u, name, err := incomingFindTool(a, params.Name)
	if err != nil {
		return nil, err
	}
	formCapable := modern != nil && req.ProtocolVersion() == incomingStatelessVersion && supportsToolForm(req.ClientCapabilities())
	outgoing := &mcp.CallToolParams{Name: name, Arguments: params.Arguments}
	var binding toolFormBinding
	if formCapable {
		binding = bindToolForm(id, u, name, params)
	}
	var pending *toolForm
	if params.RequestState != "" || params.InputResponses != nil || modern != nil && modern.hasContinuation() {
		if !formCapable {
			return nil, errToolForm
		}
		if op := h.forms.legacyForm(params.RequestState, binding); op != nil {
			return op.resume(ctx, modern, req, func(ctx context.Context) error {
				_, err := h.checkLegacyTool(ctx, id, params, binding, op.upstream)
				return err
			})
		}
		pending = h.forms.get(params.RequestState, binding)
		if pending == nil {
			return nil, errToolForm
		}
		answers, missing, ok := pending.answers(modern.responses, params.InputResponses)
		if !ok {
			return nil, errToolForm
		}
		if missing {
			return pending.result(params.RequestState)
		}
		outgoing.InputResponses = answers
		outgoing.RequestState = pending.upstreamState
	}
	u, err = h.prepareUpstream(ctx, id, u)
	if err != nil {
		return nil, errUpstream
	}
	if formCapable && pending == nil && u.Transport == "sse" && modern.id.IsValid() {
		deadline, _ := ctx.Deadline()
		reply, fallback, err := h.startLegacyTool(requestCtx, deadline, id, req, modern, u, binding, outgoing)
		if !fallback {
			return reply, err
		}
	}
	// The SDK stores the incoming protocol version in context values. Carry
	// deadlines and cancellation across the bridge while negotiating upstream
	// from a clean context.
	deadline, _ := ctx.Deadline()
	upstreamCtx, cancelUpstream := context.WithDeadline(context.Background(), deadline)
	defer cancelUpstream()
	stop := context.AfterFunc(ctx, cancelUpstream)
	defer stop()
	if ctx.Err() != nil {
		return nil, errUpstream
	}
	upstreamClient := mcp.NewClient(implementation, &mcp.ClientOptions{
		Capabilities:   &mcp.ClientCapabilities{},
		Logger:         slog.New(slog.DiscardHandler),
		MultiRoundTrip: &mcp.MultiRoundTripOptions{Disabled: true},
	})
	responses := &responseReader{method: "tools/call", remaining: maxResponseSize}
	if formCapable {
		upstreamClient.AddSendingMiddleware(advertiseToolForm)
	}
	if pending != nil {
		// A continuation must be submitted only to the originally selected URL.
		responses.noRedirect = true
		responses.toolCallID, _ = jsonrpc.MakeID(newToolFormToken())
	}
	session, err := openSession(upstreamCtx, h.client, u, upstreamClient, nil, false, responses)
	if err != nil {
		return nil, err
	}
	defer session.Close()
	// Handshake can wait on the network. Resolve again before forwarding the
	// request and require both the same tool and the same connection settings.
	fresh, err := h.resolve(ctx, id)
	if err != nil {
		return nil, err
	}
	current, currentName, err := incomingFindTool(fresh, params.Name)
	if err != nil || currentName != name || current.ID != u.ID || current.AuthRevision != u.AuthRevision ||
		current.URL != u.URL || current.Transport != u.Transport || current.AuthError != u.AuthError || !maps.Equal(current.Headers, u.Headers) {
		return nil, errIncomingDenied
	}
	modernUpstream := session.InitializeResult().ProtocolVersion == incomingStatelessVersion &&
		responses.version.Load() == nil && !responses.nonStateless.Load()
	round := 0
	if pending != nil {
		if !modernUpstream || !h.forms.consume(params.RequestState, pending) {
			return nil, errToolForm
		}
		round = pending.round
	}
	responses.allowToolCall()
	result, err := session.CallTool(upstreamCtx, outgoing)
	if err != nil || result == nil {
		return nil, errUpstream
	}
	raw := responses.take()
	if result.NeedsInput() || result.InputRequests != nil || result.RequestState != "" {
		if !formCapable || !modernUpstream || responses.nonStateless.Load() || !result.NeedsInput() {
			return nil, errToolForm
		}
		return h.forms.open(raw, result, binding, round+1)
	}
	reply, err := incomingResult(raw, result, req.ProtocolVersion())
	if err != nil {
		return nil, err
	}
	if current.Debug && pending == nil {
		if recorder, ok := h.backend.(interface {
			recordIncomingDebug(context.Context, string, string, json.RawMessage, json.RawMessage) error
		}); ok {
			_ = recorder.recordIncomingDebug(ctx, id.account, u.ID, params.Arguments, raw)
		}
	}
	return reply, nil
}

func (b CoreBackend) recordIncomingDebug(ctx context.Context, owner, id string, args, result json.RawMessage) error {
	return b.DB.DebugRecord(ctx, owner, id, args, result)
}
