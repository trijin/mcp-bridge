package gateway

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const (
	incomingFeatureLimit   = 10000
	incomingResourcePrefix = "mcp-bridge-"
)

const legacyResourceNotFound = -32002

var (
	errIncomingFeature       = &jsonrpc.Error{Code: jsonrpc.CodeInternalError, Message: "внешний MCP недоступен для этой операции"}
	errIncomingCapability    = &jsonrpc.Error{Code: jsonrpc.CodeInvalidParams, Message: "подключение не поддерживает эту возможность MCP"}
	errIncomingPromptParams  = &jsonrpc.Error{Code: jsonrpc.CodeInvalidParams, Message: "промпт или его аргументы недоступны"}
	errIncomingPromptContent = &jsonrpc.Error{Code: jsonrpc.CodeInvalidParams, Message: "тип содержимого промпта недоступен в этой версии MCP"}
	errFeatureListLimit      = errors.New("превышен предел обхода списка MCP")
)

// The RFC 3986 IPvFuture syntax is valid in a URI authority, but net/url
// accepts only IPv6 in brackets. Validate the rest with an IPv6 placeholder.
var incomingIPvFuture = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9+.-]*://(?:[^/?#@\[\]]*@)?(\[[vV][0-9a-fA-F]+\.[a-zA-Z0-9._~!$&'()*+,;=:-]+\])(?::[0-9]*)?(?:[/?#]|$)`)

func incomingResourceScheme(id string) string {
	return fmt.Sprintf("%s%x-", incomingResourcePrefix, sha256.Sum256([]byte(id)))
}

// Change only the scheme prefix. All URI-template expressions stay in their
// original positions relative to the upstream URI (RFC 6570).
func incomingResourceURI(uri string) bool {
	for i := 0; i < len(uri); i++ {
		c := uri[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' ||
			strings.ContainsRune("-._~:/?#[]@!$&'()*+,;=%", rune(c))) {
			return false
		}
	}
	if _, err := url.PathUnescape(uri); err != nil {
		return false
	}
	u, err := url.Parse(uri)
	if err != nil {
		if match := incomingIPvFuture.FindStringSubmatchIndex(uri); match != nil {
			u, err = url.Parse(uri[:match[2]] + "[::1]" + uri[match[3]:])
		}
	}
	return err == nil && u.IsAbs()
}

func incomingFeatureUpstream(a Access, alias string, prompt bool) (Upstream, string, error) {
	u, name, err := matchingFeatureUpstream(a, alias, prompt)
	if err != nil {
		return Upstream{}, "", err
	}
	if prompt {
		raw, err := base64.RawURLEncoding.DecodeString(name)
		if err == nil && len(raw) > 0 && utf8.Valid(raw) && base64.RawURLEncoding.EncodeToString(raw) == name {
			return u, string(raw), nil
		}
	} else if incomingResourceURI(name) {
		return u, name, nil
	}
	return Upstream{}, "", errIncomingDenied
}

func matchingFeatureUpstream(a Access, alias string, prompt bool) (Upstream, string, error) {
	for _, u := range a.Upstreams {
		if !u.ResourcesAndPrompts {
			continue
		}
		prefix := incomingResourceScheme(u.ID)
		if prompt {
			prefix = incomingNamespace(u.ID)
		}
		if name, ok := strings.CutPrefix(alias, prefix); ok {
			return u, name, nil
		}
	}
	return Upstream{}, "", errIncomingDenied
}

func (h *incomingHandler) freshFeature(ctx context.Context, id incomingIdentity, before Upstream, allowRotatedOAuth bool) error {
	a, err := h.resolve(ctx, id)
	if err != nil {
		return err
	}
	for _, u := range a.Upstreams {
		sameCredentials := u.AuthError == before.AuthError && maps.Equal(u.Headers, before.Headers)
		if u.ID == before.ID && u.ResourcesAndPrompts && u.AuthRevision == before.AuthRevision &&
			u.URL == before.URL && u.Transport == before.Transport && u.authOAuth == before.authOAuth &&
			(sameCredentials || allowRotatedOAuth && u.authOAuth) {
			return nil
		}
	}
	return errIncomingDenied
}

func (h *incomingHandler) incomingFeature(ctx context.Context, id incomingIdentity, method, version string, req mcp.Request) (mcp.Result, error) {
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	a, err := h.resolve(ctx, id)
	if err != nil {
		return nil, err
	}
	// Independent protocol negotiation, preserving cancellation and deadline.
	deadline, _ := ctx.Deadline()
	upstreamCtx, cancelUpstream := context.WithDeadline(context.Background(), deadline)
	defer cancelUpstream()
	stop := context.AfterFunc(ctx, cancelUpstream)
	defer stop()
	responses := &responseReader{method: method, remaining: maxResponseSize}
	switch r := req.(type) {
	case *mcp.CompleteRequest:
		return h.completeFeature(ctx, upstreamCtx, id, a, version, r.Params, responses)
	case *mcp.ReadResourceRequest:
		if r.Params == nil || r.Params.InputResponses != nil || r.Params.RequestState != "" {
			return nil, errIncomingDenied
		}
		u, uri, err := incomingFeatureUpstream(a, r.Params.URI, false)
		if err != nil {
			return nil, err
		}
		fields, err := h.readFeature(ctx, upstreamCtx, id, u, responses, func(cs *mcp.ClientSession) error {
			result, err := cs.ReadResource(upstreamCtx, &mcp.ReadResourceParams{URI: uri})
			if err != nil {
				var rpc *jsonrpc.Error
				if errors.As(err, &rpc) && (rpc.Code == legacyResourceNotFound || rpc.Code == jsonrpc.CodeInvalidParams) {
					code := rpc.Code
					if version >= incomingStatelessVersion {
						code = jsonrpc.CodeInvalidParams
					} else if rpc.Code == legacyResourceNotFound || cs.InitializeResult().ProtocolVersion >= incomingStatelessVersion {
						code = legacyResourceNotFound
					}
					return &jsonrpc.Error{Code: code, Message: "ресурс недоступен"}
				}
				return errIncomingFeature
			}
			if result == nil || result.NeedsInput() || result.InputRequests != nil {
				return errIncomingFeature
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
		if err := rewriteFeatureArray(fields, "contents", func(item featureFields) error {
			return item.rewriteURI("uri", u.ID)
		}); err != nil {
			return nil, err
		}
		return incomingFeatureResult(fields, version, true)
	case *mcp.GetPromptRequest:
		if r.Params == nil || r.Params.InputResponses != nil || r.Params.RequestState != "" {
			return nil, errIncomingDenied
		}
		u, name, err := incomingFeatureUpstream(a, r.Params.Name, true)
		if err != nil {
			return nil, err
		}
		fields, err := h.readFeature(ctx, upstreamCtx, id, u, responses, func(cs *mcp.ClientSession) error {
			result, err := cs.GetPrompt(upstreamCtx, &mcp.GetPromptParams{Name: name, Arguments: r.Params.Arguments})
			var rpc *jsonrpc.Error
			if errors.As(err, &rpc) && rpc.Code == jsonrpc.CodeInvalidParams {
				return errIncomingPromptParams
			}
			if err != nil || result == nil || result.NeedsInput() || result.InputRequests != nil {
				return errIncomingFeature
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
		if err := rewriteFeatureArray(fields, "messages", func(item featureFields) error {
			return item.rewritePromptMessage(u.ID, version)
		}); err != nil {
			return nil, err
		}
		return incomingFeatureResult(fields, version, false)
	default:
		return h.listFeatures(ctx, upstreamCtx, id, a, version, req, responses)
	}
}

func (h *incomingHandler) featureSession(ctx context.Context, u Upstream, responses *responseReader) (*mcp.ClientSession, error) {
	return connectFeatureSession(ctx, h.client, u, responses)
}

func connectFeatureSession(ctx context.Context, httpClient *http.Client, u Upstream, responses *responseReader) (*mcp.ClientSession, error) {
	if ctx.Err() != nil {
		return nil, errIncomingFeature
	}
	client := mcp.NewClient(implementation, &mcp.ClientOptions{
		Capabilities: &mcp.ClientCapabilities{}, Logger: slog.New(slog.DiscardHandler),
		MultiRoundTrip: &mcp.MultiRoundTripOptions{Disabled: true},
	})
	client.AddSendingMiddleware(uncachedCatalogPages)
	var options *mcp.ClientSessionOptions
	if responses != nil && responses.protocolVersion != "" {
		options = &mcp.ClientSessionOptions{ProtocolVersion: responses.protocolVersion}
	}
	session, err := openSession(ctx, httpClient, u, client, options, false, responses)
	if err == nil && options != nil && session.InitializeResult().ProtocolVersion != options.ProtocolVersion {
		_ = session.Close()
		return nil, errIncomingCapability
	}
	return session, err
}

func featureSupported(cs *mcp.ClientSession, method string) bool {
	init := cs.InitializeResult()
	if init == nil || init.Capabilities == nil {
		return false
	}
	if strings.HasPrefix(method, "prompts/") {
		return init.Capabilities.Prompts != nil
	}
	return init.Capabilities.Resources != nil
}

type featureFields map[string]json.RawMessage

// Decode exact keys to prevent repeated fields from replacing a protocol field.
func exactFeatureObject(raw json.RawMessage) featureFields {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return nil
	}
	fields := make(featureFields)
	for decoder.More() {
		key, err := decoder.Token()
		name, ok := key.(string)
		if err != nil || !ok || fields[name] != nil {
			return nil
		}
		var value json.RawMessage
		if decoder.Decode(&value) != nil {
			return nil
		}
		fields[name] = value
	}
	if token, err := decoder.Token(); err != nil || token != json.Delim('}') {
		return nil
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil
	}
	return fields
}

func featurePage(raw json.RawMessage) (featureFields, *string, error) {
	fields := exactFeatureObject(raw)
	if fields == nil || !utf8.Valid(raw) {
		return nil, nil, errIncomingFeature
	}
	var next *string
	if raw := fields["nextCursor"]; raw != nil && (json.Unmarshal(raw, &next) != nil || next == nil) {
		return nil, nil, errIncomingFeature
	}
	return fields, next, nil
}

func (f featureFields) string(key string) string {
	var value string
	_ = json.Unmarshal(f[key], &value)
	return value
}

func (f featureFields) setString(key, value string) { f[key], _ = json.Marshal(value) }

func (f featureFields) rewriteURI(key, upstream string) error {
	uri := f.string(key)
	if !incomingResourceURI(uri) {
		return errIncomingFeature
	}
	f.setString(key, incomingResourceScheme(upstream)+uri)
	return nil
}

func (f featureFields) rewritePromptMessage(upstream, version string) error {
	var content featureFields
	if json.Unmarshal(f["content"], &content) != nil || content == nil {
		return errIncomingFeature
	}
	switch content.string("type") {
	case "audio":
		if version < "2025-03-26" {
			return errIncomingPromptContent
		}
		return nil
	case "resource_link":
		if version < "2025-06-18" {
			return errIncomingPromptContent
		}
		if err := content.rewriteURI("uri", upstream); err != nil {
			return err
		}
	case "resource":
		var resource featureFields
		if json.Unmarshal(content["resource"], &resource) != nil || resource == nil {
			return errIncomingFeature
		}
		if err := resource.rewriteURI("uri", upstream); err != nil {
			return err
		}
		content["resource"], _ = json.Marshal(resource)
	default:
		return nil
	}
	f["content"], _ = json.Marshal(content)
	return nil
}

func rewriteFeatureArray(fields featureFields, key string, rewrite func(featureFields) error) error {
	var items []featureFields
	if json.Unmarshal(fields[key], &items) != nil || items == nil {
		return errIncomingFeature
	}
	for _, item := range items {
		if item == nil {
			return errIncomingFeature
		}
		if err := rewrite(item); err != nil {
			return err
		}
	}
	fields[key], _ = json.Marshal(items)
	return nil
}

func (h *incomingHandler) readFeature(ctx, upstreamCtx context.Context, id incomingIdentity, u Upstream, responses *responseReader,
	call func(*mcp.ClientSession) error,
) (featureFields, error) {
	u, err := h.prepareUpstream(ctx, id, u)
	if err != nil {
		return nil, errIncomingFeature
	}
	cs, err := h.featureSession(upstreamCtx, u, responses)
	if err != nil {
		return nil, errIncomingFeature
	}
	defer cs.Close()
	if err := h.freshFeature(ctx, id, u, false); err != nil {
		return nil, err
	}
	if !featureSupported(cs, responses.method) {
		return nil, errIncomingCapability
	}
	if err := call(cs); err != nil {
		return nil, err
	}
	var fields featureFields
	if json.Unmarshal(responses.take(), &fields) != nil || fields == nil {
		return nil, errIncomingFeature
	}
	return fields, nil
}

type featureListSpec struct {
	method         string
	field, itemKey string
	call           func(context.Context, *mcp.ClientSession, string) error
}

var promptFeatureList = featureListSpec{
	method:  "prompts/list",
	field:   "prompts",
	itemKey: "name",
	call: func(ctx context.Context, cs *mcp.ClientSession, cursor string) error {
		_, err := cs.ListPrompts(ctx, &mcp.ListPromptsParams{Cursor: cursor})
		return err
	},
}

var resourceFeatureList = featureListSpec{
	method:  "resources/list",
	field:   "resources",
	itemKey: "uri",
	call: func(ctx context.Context, cs *mcp.ClientSession, cursor string) error {
		_, err := cs.ListResources(ctx, &mcp.ListResourcesParams{Cursor: cursor})
		return err
	},
}

var resourceTemplateFeatureList = featureListSpec{
	method:  "resources/templates/list",
	field:   "resourceTemplates",
	itemKey: "uriTemplate",
	call:    listResourceTemplates,
}

func listResourceTemplates(ctx context.Context, cs *mcp.ClientSession, cursor string) error {
	_, err := cs.ListResourceTemplates(ctx, &mcp.ListResourceTemplatesParams{Cursor: cursor})
	return err
}

func (h *incomingHandler) listFeatures(ctx, upstreamCtx context.Context, id incomingIdentity, a Access,
	version string, req mcp.Request, responses *responseReader,
) (mcp.Result, error) {
	var spec featureListSpec
	var cursor string
	switch r := req.(type) {
	case *mcp.ListResourcesRequest:
		spec = resourceFeatureList
		if r.Params != nil {
			cursor = r.Params.Cursor
		}
	case *mcp.ListResourceTemplatesRequest:
		spec = resourceTemplateFeatureList
		if r.Params != nil {
			cursor = r.Params.Cursor
		}
	case *mcp.ListPromptsRequest:
		spec = promptFeatureList
		if r.Params != nil {
			cursor = r.Params.Cursor
		}
	default:
		return nil, errIncomingFeature
	}
	if cursor != "" {
		return nil, errIncomingDenied
	}
	items := make(map[string]featureFields)
	for _, u := range a.Upstreams {
		if !u.ResourcesAndPrompts {
			continue
		}
		contribution, err := h.collectFeatureList(ctx, upstreamCtx, id, u, responses, spec, incomingFeatureLimit, incomingFeatureLimit-len(items))
		if err != nil {
			return nil, err
		}
		for alias, item := range contribution {
			if _, duplicate := items[alias]; duplicate {
				return nil, errIncomingFeature
			}
			items[alias] = item
		}
	}
	ordered := make([]featureFields, 0, len(items))
	for _, alias := range slices.Sorted(maps.Keys(items)) {
		ordered = append(ordered, items[alias])
	}
	data, err := json.Marshal(ordered)
	if err != nil {
		return nil, errIncomingFeature
	}
	return incomingFeatureResult(featureFields{spec.field: data}, version, true)
}

// collectFeatureList returns only a complete contribution using the caller's
// response budget. A caller publishing a snapshot must recheck access after
// collection, at the point where it commits the result.
func (h *incomingHandler) collectFeatureList(ctx, upstreamCtx context.Context, id incomingIdentity, u Upstream,
	responses *responseReader, spec featureListSpec, maxPages, maxItems int,
) (map[string]featureFields, error) {
	items, err := h.collectFeatureListWith(ctx, upstreamCtx, id, u, responses, spec, maxPages, maxItems, h.client, nil)
	if errors.Is(err, errFeatureListLimit) {
		return nil, errIncomingFeature
	}
	return items, err
}

func (h *incomingHandler) collectFeatureListWith(ctx, upstreamCtx context.Context, id incomingIdentity, u Upstream,
	responses *responseReader, spec featureListSpec, maxPages, maxItems int, client *http.Client,
	guard func(context.Context, Upstream) error,
) (map[string]featureFields, error) {
	if responses.method != spec.method {
		return nil, errIncomingFeature
	}
	check := func(ctx context.Context, u Upstream, allowRotatedOAuth bool) error {
		if guard != nil {
			return guard(ctx, u)
		}
		return h.freshFeature(ctx, id, u, allowRotatedOAuth)
	}
	if err := check(ctx, u, true); err != nil {
		return nil, err
	}
	u, err := h.prepareUpstream(ctx, id, u)
	if err != nil {
		return nil, errIncomingFeature
	}
	if guard != nil {
		if err := guard(ctx, u); err != nil {
			return nil, err
		}
	}
	return collectPreparedFeatureList(upstreamCtx, u, responses, spec, maxPages, maxItems, client, func() error {
		return check(ctx, u, false)
	})
}

func collectPreparedFeatureList(ctx context.Context, u Upstream, responses *responseReader, spec featureListSpec,
	maxPages, maxItems int, client *http.Client, check func() error,
) (map[string]featureFields, error) {
	cs, err := connectFeatureSession(ctx, client, u, responses)
	if err != nil {
		return nil, errIncomingFeature
	}
	defer cs.Close()
	if !featureSupported(cs, responses.method) {
		return nil, check()
	}
	return collectFeaturePages(u, spec, maxPages, maxItems, func(cursor *string) (json.RawMessage, error) {
		if err := check(); err != nil {
			return nil, err
		}
		if err := spec.call(ctx, cs, responses.requestCursor(responses.method, cursor)); err != nil {
			if responses.exceededBudget() {
				return nil, errFeatureListLimit
			}
			return nil, errIncomingFeature
		}
		return responses.take(), nil
	})
}

func collectFeaturePages(u Upstream, spec featureListSpec, maxPages, maxItems int,
	fetch func(*string) (json.RawMessage, error),
) (map[string]featureFields, error) {
	items := make(map[string]featureFields)
	cursors := make(map[string]bool)
	var cursor *string
	for len(cursors) < maxPages {
		raw, err := fetch(cursor)
		if err != nil {
			return nil, err
		}
		fields, next, err := featurePage(raw)
		if err != nil {
			return nil, err
		}
		var page []featureFields
		if json.Unmarshal(fields[spec.field], &page) != nil || page == nil {
			return nil, errIncomingFeature
		}
		if len(page) > maxItems-len(items) {
			return nil, errFeatureListLimit
		}
		for _, item := range page {
			name := item.string(spec.itemKey)
			if name == "" {
				return nil, errIncomingFeature
			}
			switch spec.itemKey {
			case "uri":
				if err := item.rewriteURI(spec.itemKey, u.ID); err != nil {
					return nil, err
				}
			case "uriTemplate":
				item.setString(spec.itemKey, incomingResourceScheme(u.ID)+name)
			case "name":
				item.setString(spec.itemKey, incomingNamespace(u.ID)+base64.RawURLEncoding.EncodeToString([]byte(name)))
			}
			alias := item.string(spec.itemKey)
			if _, duplicate := items[alias]; duplicate {
				return nil, errIncomingFeature
			}
			items[alias] = item
		}
		if next == nil {
			return items, nil
		}
		if cursors[*next] {
			return nil, errIncomingFeature
		}
		cursors[*next] = true
		cursor = next
	}
	return nil, errFeatureListLimit
}

type incomingRawFeature struct {
	mcp.ResultBase
	raw json.RawMessage
}

func (r *incomingRawFeature) MarshalJSON() ([]byte, error) { return r.raw, nil }

func incomingFeatureResult(fields featureFields, version string, cacheable bool) (mcp.Result, error) {
	delete(fields, "inputRequests")
	delete(fields, "requestState")
	delete(fields, "ttlMs")
	delete(fields, "cacheScope")
	delete(fields, "resultType")
	var meta featureFields
	if raw := fields["_meta"]; raw != nil && json.Unmarshal(raw, &meta) != nil {
		return nil, errIncomingFeature
	}
	delete(meta, mcp.MetaKeyServerInfo)
	if version >= incomingStatelessVersion {
		if meta == nil {
			meta = make(featureFields)
		}
		meta[mcp.MetaKeyServerInfo], _ = json.Marshal(implementation)
		fields["resultType"] = json.RawMessage(`"complete"`)
		if cacheable {
			fields["ttlMs"] = json.RawMessage("0")
			fields["cacheScope"] = json.RawMessage(`"private"`)
		}
	}
	if len(meta) > 0 {
		fields["_meta"], _ = json.Marshal(meta)
	} else {
		delete(fields, "_meta")
	}
	data, err := json.Marshal(fields)
	if err != nil || len(data) > maxResponseSize {
		return nil, errIncomingFeature
	}
	return &incomingRawFeature{raw: data}, nil
}
