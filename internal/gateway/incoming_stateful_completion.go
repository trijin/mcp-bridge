package gateway

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	segmentjson "github.com/segmentio/encoding/json"
)

const statefulCompletionKey = "mcp-bridge/stateful-completion"

// The SDK supplies the originating POST's TokenInfo in RequestExtra after
// reading the body and before dispatch. This keeps the verdict with that
// message, including concurrent POSTs on the same session.
func captureStatefulCompletion(r *http.Request, token *auth.TokenInfo) {
	versions := r.Header.Values("Mcp-Protocol-Version")
	if r.Method != http.MethodPost || r.Body == nil || len(versions) != 1 ||
		versions[0] != incomingStatefulCompletionVersion || r.Header.Get("Mcp-Session-Id") == "" {
		return
	}
	resourcePost, _ := r.Context().Value(statefulResourcePostKey{}).(*statefulResourcePost)
	body := &statefulCompletionBody{ReadCloser: r.Body, resourcePost: resourcePost}
	token.Extra = map[string]any{statefulCompletionKey: &body.valid}
	if resourcePost != nil {
		token.Extra[statefulResourceExtraKey] = resourcePost
	}
	r.Body = body
}

func statefulCompletionVerdict(extra *mcp.RequestExtra) *bool {
	if extra == nil || extra.TokenInfo == nil {
		return nil
	}
	valid, _ := extra.TokenInfo.Extra[statefulCompletionKey].(*bool)
	return valid
}

type statefulCompletionBody struct {
	io.ReadCloser
	raw          bytes.Buffer
	valid        bool
	resourcePost *statefulResourcePost
}

func (b *statefulCompletionBody) Read(dst []byte) (int, error) {
	n, err := b.ReadCloser.Read(dst)
	// The SDK's outer body limiter handles excessive bodies and HTTP 413.
	if n > mcp.DefaultMaxRequestBodyBytes-b.raw.Len() {
		return n, err
	}
	b.raw.Write(dst[:n])
	if err != nil {
		raw := b.raw.Bytes()
		b.raw = bytes.Buffer{}
		if err != io.EOF {
			return n, err
		}
		method := statefulPOSTMethod(raw)
		if method == completionMethod {
			request := exactFeatureObject(raw)
			if request == nil {
				// The SDK may accept a repeated envelope field and echo the
				// last ID. Reject this ambiguous completion before dispatch.
				return n, errors.New("ambiguous completion request")
			}
			if !stableCompletionID(request["id"]) {
				return n, errors.New("invalid completion request ID")
			}
			b.valid = utf8.Valid(raw) && validCompletionParams(request["params"])
		}
		if b.resourcePost != nil && (method == statefulResourceSubscribe || method == statefulResourceUnsubscribe) {
			if !b.resourcePost.capture(method, raw) {
				return n, errors.New("invalid resource subscription request")
			}
		}
	}
	return n, err
}

// Discover the exact method without allocating a map of extension fields or
// copying params for ordinary requests. The strict parse above handles
// duplicates after the method has been identified.
func statefulPOSTMethod(raw []byte) string {
	// The stdlib scanner bounds nesting before Segmentio walks unknown
	// values recursively. The SDK still enforces its own lower depth limit.
	if !json.Valid(raw) {
		return ""
	}
	var envelope struct {
		Method json.RawMessage `json:"method"`
	}
	_, err := segmentjson.Parse(raw, &envelope, segmentjson.DontMatchCaseInsensitiveStructFields|segmentjson.DontCopyRawMessage)
	if err != nil {
		return ""
	}
	var method string
	_ = json.Unmarshal(envelope.Method, &method)
	return method
}

// SDK v1.8.0 decodes numeric IDs through float64 before encoding a response
// with an int64 ID. Reject tokens that would be changed by that conversion.
func stableCompletionID(raw json.RawMessage) bool {
	if completionString(raw) {
		return stableCompletionStringID(raw)
	}
	id, err := strconv.ParseInt(string(raw), 10, 64)
	return err == nil && float64(id) < 1<<63 && int64(float64(id)) == id
}

// The containing object has already established valid JSON escape syntax.
// Reject encodings the SDK would replace with U+FFFD when decoding the ID.
func stableCompletionStringID(raw json.RawMessage) bool {
	if !utf8.Valid(raw) {
		return false
	}
	for i := 1; i < len(raw)-1; i++ {
		if raw[i] != '\\' {
			continue
		}
		i++
		if raw[i] != 'u' {
			continue
		}
		first, _ := strconv.ParseUint(string(raw[i+1:i+5]), 16, 16)
		i += 4
		if !utf16.IsSurrogate(rune(first)) {
			continue
		}
		if i+6 >= len(raw)-1 || raw[i+1] != '\\' || raw[i+2] != 'u' {
			return false
		}
		second, _ := strconv.ParseUint(string(raw[i+3:i+7]), 16, 16)
		if utf16.DecodeRune(rune(first), rune(second)) == utf8.RuneError {
			return false
		}
		i += 6
	}
	return true
}
