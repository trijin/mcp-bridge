package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"unicode/utf8"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/yosida95/uritemplate/v3"
)

const (
	completionMethod          = "completion/complete"
	completionSuggestionLimit = 100
)

var (
	errCompletionUnsupported = &jsonrpc.Error{Code: jsonrpc.CodeMethodNotFound, Message: "дополнение для этой ссылки недоступно"}
	errCompletionRate        = &jsonrpc.Error{Code: -32000, Message: "слишком много запросов дополнения"}
	errCompletionResource    = &jsonrpc.Error{Code: jsonrpc.CodeInvalidParams, Message: "шаблон ресурса или его аргументы недоступны"}
	resourceTemplateScheme   = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9+.-]*:`)
)

type validCompletionKey struct{}

// The SDK's typed strings cannot distinguish null or absent values from "".
// Validate the completion-only POST, then replay its original body to the SDK.
func serveModernCompletion(next http.Handler, w http.ResponseWriter, r *http.Request) {
	if r.Body == nil {
		next.ServeHTTP(w, r)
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
	if utf8.Valid(data) && validCompletionRequest(data) {
		r = r.WithContext(context.WithValue(r.Context(), validCompletionKey{}, true))
	}
	next.ServeHTTP(w, r)
}

func validCompletionRequest(raw json.RawMessage) bool {
	request := exactFeatureObject(raw)
	if request.string("method") != completionMethod {
		return false
	}
	return validCompletionParams(request["params"])
}

func validCompletionParams(raw json.RawMessage) bool {
	params := exactFeatureObject(raw)
	ref := exactFeatureObject(params["ref"])
	switch ref.string("type") {
	case "ref/prompt":
		if ref.string("name") == "" || ref["uri"] != nil {
			return false
		}
	case "ref/resource":
		if ref.string("uri") == "" || ref["name"] != nil {
			return false
		}
	default:
		return false
	}
	argument := exactFeatureObject(params["argument"])
	if argument.string("name") == "" || !completionString(argument["value"]) {
		return false
	}
	if params["context"] == nil {
		return true
	}
	contextFields := exactFeatureObject(params["context"])
	if contextFields == nil {
		return false
	}
	if contextFields["arguments"] == nil {
		return true
	}
	arguments := exactFeatureObject(contextFields["arguments"])
	if arguments == nil {
		return false
	}
	for name, value := range arguments {
		if name == "" || !completionString(value) {
			return false
		}
	}
	return true
}

func completionString(raw json.RawMessage) bool {
	// The enclosing object/array decoder already verified the JSON syntax.
	return len(raw) > 0 && raw[0] == '"'
}

func (h *incomingHandler) completeFeature(ctx, upstreamCtx context.Context, id incomingIdentity, a Access,
	version string, params *mcp.CompleteParams, responses *responseReader,
) (mcp.Result, error) {
	if params == nil || params.Ref == nil || params.Argument.Name == "" {
		return nil, errIncomingPromptParams
	}
	var u Upstream
	var ref mcp.CompleteReference
	var listMethod string
	var err error
	invalidParams := errIncomingPromptParams
	switch params.Ref.Type {
	case "ref/prompt":
		ref.Type, listMethod = "ref/prompt", "prompts/list"
		u, ref.Name, err = incomingFeatureUpstream(a, params.Ref.Name, true)
	case "ref/resource":
		ref.Type, listMethod = "ref/resource", "resources/templates/list"
		invalidParams = errCompletionResource
		u, ref.URI, err = matchingFeatureUpstream(a, params.Ref.URI, false)
		// A literal scheme establishes the original absolute URI's scheme
		// boundary independently of whatever values a client later expands.
		if err == nil && !resourceTemplateScheme.MatchString(ref.URI) {
			return nil, invalidParams
		}
	default:
		return nil, errCompletionUnsupported
	}
	if err != nil {
		return nil, err
	}
	if !h.completionRate.Allow() {
		return nil, errCompletionRate
	}
	u, err = h.prepareUpstream(ctx, id, u)
	if err != nil {
		return nil, errIncomingFeature
	}
	responses.additionalMethod = listMethod
	cs, err := h.featureSession(upstreamCtx, u, responses)
	if err != nil {
		return nil, errIncomingFeature
	}
	defer cs.Close()
	if err := h.freshFeature(ctx, id, u, false); err != nil {
		return nil, err
	}
	if !featureSupported(cs, listMethod) || cs.InitializeResult().Capabilities.Completions == nil {
		return nil, errCompletionUnsupported
	}
	if ref.Type == "ref/prompt" {
		err = h.checkCompletionPrompt(ctx, upstreamCtx, id, u, cs, responses, ref.Name, params)
	} else {
		err = h.checkCompletionResource(ctx, upstreamCtx, id, u, cs, responses, ref.URI, params)
	}
	if err != nil {
		return nil, err
	}
	if err := h.freshFeature(ctx, id, u, false); err != nil {
		return nil, err
	}
	_, err = cs.Complete(upstreamCtx, &mcp.CompleteParams{
		Ref: &ref, Argument: params.Argument, Context: params.Context,
	})
	if err != nil {
		var rpc *jsonrpc.Error
		if errors.As(err, &rpc) {
			switch rpc.Code {
			case jsonrpc.CodeInvalidParams:
				return nil, invalidParams
			case jsonrpc.CodeMethodNotFound:
				return nil, errCompletionUnsupported
			}
		}
		return nil, errIncomingFeature
	}
	return incomingCompletionResult(responses.take(), version, cs.InitializeResult().ProtocolVersion)
}

func (h *incomingHandler) checkCompletionResource(ctx, upstreamCtx context.Context, id incomingIdentity, u Upstream,
	cs *mcp.ClientSession, responses *responseReader, uri string, params *mcp.CompleteParams,
) error {
	// A reversible prefix alone does not establish that the original URI
	// template is advertised. Inspect the same exact keys the Bridge lists.
	cursors := make(map[string]bool)
	listed := make(map[string]bool)
	version := cs.InitializeResult().ProtocolVersion
	var cursor *string
	for len(cursors) < incomingFeatureLimit {
		if err := h.freshFeature(ctx, id, u, false); err != nil {
			return err
		}
		if listResourceTemplates(upstreamCtx, cs, responses.requestCursor(responses.additionalMethod, cursor)) != nil {
			return errIncomingFeature
		}
		fields, next, err := featurePage(responses.take())
		var page []json.RawMessage
		if err != nil || !validCompletionResultType(fields, version) ||
			json.Unmarshal(fields["resourceTemplates"], &page) != nil || page == nil || len(page) > incomingFeatureLimit-len(listed) {
			return errIncomingFeature
		}
		for _, item := range page {
			name := exactFeatureObject(item).string("uriTemplate")
			if name == "" || listed[name] {
				return errIncomingFeature
			}
			listed[name] = true
		}
		if next == nil {
			if !listed[uri] || !completionTemplateArguments(uri, params) {
				return errCompletionResource
			}
			return nil
		}
		if cursors[*next] {
			return errIncomingFeature
		}
		cursors[*next] = true
		cursor = next
	}
	return errIncomingFeature
}

func completionTemplateArguments(uri string, params *mcp.CompleteParams) bool {
	template, err := uritemplate.New(uri)
	if err != nil {
		return false
	}
	// RFC 6570 section 2.3 defines matching variable names as case
	// sensitive, retaining the spelling of any percent-encoded octets.
	names := make(map[string]bool)
	for _, name := range template.Varnames() {
		names[name] = true
	}
	if !names[params.Argument.Name] {
		return false
	}
	if params.Context != nil {
		for name := range params.Context.Arguments {
			if !names[name] {
				return false
			}
		}
	}
	return true
}

// An alias is reversible. Require the prompt to be advertised before asking
// an upstream completion handler for suggestions about it.
func (h *incomingHandler) checkCompletionPrompt(ctx, upstreamCtx context.Context, id incomingIdentity, u Upstream,
	cs *mcp.ClientSession, responses *responseReader, name string, params *mcp.CompleteParams,
) error {
	var cursor *string
	seen := make(map[string]bool)
	remaining := incomingFeatureLimit
	for len(seen) < incomingFeatureLimit {
		if err := h.freshFeature(ctx, id, u, false); err != nil {
			return err
		}
		page, err := cs.ListPrompts(upstreamCtx, &mcp.ListPromptsParams{
			Cursor: responses.requestCursor(responses.additionalMethod, cursor),
		})
		if err != nil || page == nil || page.Prompts == nil || len(page.Prompts) > remaining {
			return errIncomingFeature
		}
		_, next, err := featurePage(responses.take())
		if err != nil || next != nil && seen[*next] {
			return errIncomingFeature
		}
		remaining -= len(page.Prompts)
		for _, prompt := range page.Prompts {
			if prompt == nil || prompt.Name == "" {
				return errIncomingFeature
			}
			if prompt.Name != name {
				continue
			}
			args := make(map[string]bool, len(prompt.Arguments))
			for _, arg := range prompt.Arguments {
				if arg != nil {
					args[arg.Name] = true
				}
			}
			if !args[params.Argument.Name] {
				return errIncomingPromptParams
			}
			if params.Context != nil {
				for arg := range params.Context.Arguments {
					if arg == "" || !args[arg] {
						return errIncomingPromptParams
					}
				}
			}
			return nil
		}
		if next == nil {
			return errIncomingPromptParams
		}
		seen[*next] = true
		cursor = next
	}
	return errIncomingFeature
}

func validCompletionResultType(fields featureFields, version string) bool {
	return fields.string("resultType") == "complete" || version < incomingStatelessVersion && fields["resultType"] == nil
}

func incomingCompletionResult(raw json.RawMessage, version, upstreamVersion string) (mcp.Result, error) {
	if !utf8.Valid(raw) {
		return nil, errIncomingFeature
	}
	result := exactFeatureObject(raw)
	if !validCompletionResultType(result, upstreamVersion) {
		return nil, errIncomingFeature
	}
	completion := exactFeatureObject(result["completion"])
	var values []json.RawMessage
	if json.Unmarshal(completion["values"], &values) != nil || values == nil {
		return nil, errIncomingFeature
	}
	for _, value := range values {
		if !completionString(value) {
			return nil, errIncomingFeature
		}
	}
	fields := featureFields{"values": completion["values"]}
	if raw := completion["total"]; raw != nil {
		var total *int
		if json.Unmarshal(raw, &total) != nil || total == nil || *total < 0 {
			return nil, errIncomingFeature
		}
		fields["total"] = raw
	}
	if raw := completion["hasMore"]; raw != nil {
		if !bytes.Equal(raw, []byte("true")) && !bytes.Equal(raw, []byte("false")) {
			return nil, errIncomingFeature
		}
		fields["hasMore"] = raw
	}
	if len(values) > completionSuggestionLimit {
		fields["values"], _ = json.Marshal(values[:completionSuggestionLimit])
		fields["hasMore"] = json.RawMessage("true")
	}
	data, err := json.Marshal(fields)
	if err != nil {
		return nil, errIncomingFeature
	}
	return incomingFeatureResult(featureFields{"completion": data}, version, false)
}
