package gateway

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"unicode/utf8"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// The SDK reaches Read after its Host, Content-Type and session checks. Its
// own limiter still sees an oversized replay and handles the HTTP rejection.
type legacyCompletionBody struct {
	io.ReadCloser
	replay *bytes.Reader
}

func (b *legacyCompletionBody) Read(dst []byte) (int, error) {
	if b.replay == nil {
		const limit = mcp.DefaultMaxRequestBodyBytes
		raw, err := io.ReadAll(io.LimitReader(b.ReadCloser, limit+1))
		if err != nil {
			return 0, err
		}
		if len(raw) <= limit {
			raw, err = legacyCompletionMessage(raw)
			if err != nil {
				return 0, err
			}
		}
		b.replay = bytes.NewReader(raw)
	}
	return b.replay.Read(dst)
}

func legacyCompletionMessage(raw []byte) ([]byte, error) {
	// This is the same decoder the pinned SSE transport invokes. Requests
	// for ordinary methods, responses and undecodable input pass unchanged.
	msg, err := jsonrpc.DecodeMessage(raw)
	call, ok := msg.(*jsonrpc.Request)
	if err != nil || !ok {
		return raw, nil
	}
	if call.Method == statefulResourceSubscribe || call.Method == statefulResourceUnsubscribe {
		id, err := legacyFormWireID(raw)
		fields := exactFeatureObject(raw)
		params := exactFeatureObject(fields["params"])
		if err != nil || !id.IsValid() || id != call.ID || fields.string("method") != call.Method ||
			fields["result"] != nil || fields["error"] != nil || !utf8.Valid(raw) ||
			completionString(fields["id"]) && !stableCompletionStringID(fields["id"]) ||
			params.string("uri") == "" || !stableCompletionStringID(params["uri"]) {
			return nil, errors.New("invalid legacy resource subscription")
		}
		return raw, nil
	}
	if call.Method != completionMethod {
		return raw, nil
	}
	fields := exactFeatureObject(raw)
	if fields == nil || fields["result"] != nil || fields["error"] != nil ||
		!stableCompletionID(fields["id"]) {
		return nil, errors.New("invalid legacy completion envelope")
	}
	if utf8.Valid(raw) && validCompletionParams(fields["params"]) {
		return raw, nil
	}
	// An empty params object can only produce InvalidParams at Bridge's
	// completion handler. The SDK still owns the original ID and SSE stream.
	call.Params = json.RawMessage("{}")
	return jsonrpc.EncodeMessage(call)
}
