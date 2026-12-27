package gateway

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Only the dedicated form operation uses this transport. Its HTTP client
// already enforces origin, credentials, redirects and the total stream limit.
type legacyFormTransport struct {
	endpoint *url.URL
	client   *http.Client
}

func (t legacyFormTransport) Connect(ctx context.Context) (mcp.Connection, error) {
	stream, cancel := context.WithCancel(ctx)
	req, err := http.NewRequestWithContext(stream, http.MethodGet, t.endpoint.String(), nil)
	if err != nil {
		cancel()
		return nil, err
	}
	req.Header.Set("Accept", "text/event-stream")
	res, err := t.client.Do(req)
	if err != nil {
		cancel()
		return nil, err
	}
	conn := &legacyFormConnection{
		client: t.client, body: res.Body, ctx: stream, cancel: cancel,
		events: legacyFormEvents{reader: bufio.NewReader(res.Body), firstLine: true},
	}
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		conn.Close()
		return nil, errUpstream
	}
	name, data, err := conn.events.next()
	if err != nil || name != "endpoint" {
		conn.Close()
		return nil, errUpstream
	}
	conn.endpoint, err = t.endpoint.Parse(string(data))
	if err != nil {
		conn.Close()
		return nil, err
	}
	return conn, nil
}

type legacyFormConnection struct {
	client   *http.Client
	endpoint *url.URL
	body     io.ReadCloser
	ctx      context.Context
	cancel   context.CancelFunc
	close    sync.Once
	events   legacyFormEvents
}

func (*legacyFormConnection) SessionID() string { return "" }

func (c *legacyFormConnection) Close() error {
	c.close.Do(func() {
		c.cancel()
		_ = c.body.Close()
	})
	return nil
}

func (c *legacyFormConnection) Read(ctx context.Context) (jsonrpc.Message, error) {
	stop := context.AfterFunc(ctx, c.cancel)
	defer stop()
	for {
		if err := c.ctx.Err(); err != nil {
			return nil, err
		}
		name, data, err := c.events.next()
		if err != nil {
			return nil, err
		}
		if len(data) == 0 || name != "" && name != "message" {
			continue
		}
		id, err := legacyFormWireID(data)
		if err != nil {
			return nil, err
		}
		message, err := jsonrpc.DecodeMessage(data)
		if err != nil {
			return nil, err
		}
		switch message := message.(type) {
		case *jsonrpc.Request:
			if message.ID == id {
				return message, nil
			}
		case *jsonrpc.Response:
			if message.ID == id {
				return message, nil
			}
		}
		return nil, errUpstream
	}
}

func (c *legacyFormConnection) Write(ctx context.Context, message jsonrpc.Message) error {
	if c.ctx.Err() != nil {
		return io.EOF
	}
	data, err := jsonrpc.EncodeMessage(message)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint.String(), bytes.NewReader(data))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := c.client.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return errUpstream
	}
	return nil
}

// Check the original top-level ID before the SDK can normalize a JSON number.
func legacyFormWireID(data []byte) (jsonrpc.ID, error) {
	return legacyFormObjectID(data, "id", true)
}

// Find a single, exactly spelled ID field without normalizing its JSON value.
// Only the outer JSON-RPC envelope may omit the field for a notification.
func legacyFormObjectID(data []byte, idField string, allowNotification bool) (jsonrpc.ID, error) {
	decoder := json.NewDecoder(bytes.NewReader(data))
	var id jsonrpc.ID
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return id, errUpstream
	}
	method := false
	for decoder.More() {
		key, err := decoder.Token()
		if err != nil {
			return id, errUpstream
		}
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			return id, errUpstream
		}
		name := key.(string)
		method = method || name == "method"
		if !strings.EqualFold(name, idField) {
			continue
		}
		if name != idField || id.IsValid() {
			return id, errUpstream
		}
		if value[0] == '"' {
			var raw string
			if json.Unmarshal(value, &raw) != nil {
				return id, errUpstream
			}
			id, _ = jsonrpc.MakeID(raw)
		} else {
			raw, err := json.Number(value).Int64()
			if err != nil {
				return id, errUpstream
			}
			id, _ = jsonrpc.MakeID(json.Number(value))
			if id.Raw() != raw {
				return id, errUpstream
			}
		}
	}
	if token, err := decoder.Token(); err != nil || token != json.Delim('}') {
		return id, errUpstream
	}
	if _, err := decoder.Token(); err != io.EOF || !id.IsValid() && !(allowNotification && method) {
		return id, errUpstream
	}
	return id, nil
}

type legacyFormEvents struct {
	reader    *bufio.Reader
	maxSize   int
	firstLine bool
	skipLF    bool
}

// Read one framed SSE event. A CR ends the line immediately, even when the
// next write carrying its optional LF has yet to arrive.
func (s *legacyFormEvents) next() (string, []byte, error) {
	limit := s.maxSize
	if limit == 0 {
		limit = maxResponseSize
	}
	var line, data []byte
	var name string
	size := 0
	for {
		ch, err := s.reader.ReadByte()
		if err != nil {
			return "", nil, err // EOF discards an unfinished event.
		}
		if s.skipLF {
			s.skipLF = false
			if ch == '\n' {
				if size > 0 {
					size++
					if size > limit {
						return "", nil, errUpstream
					}
				}
				continue
			}
		}
		size++
		if size > limit {
			return "", nil, errUpstream
		}
		if ch != '\r' && ch != '\n' {
			line = append(line, ch)
			continue
		}
		s.skipLF = ch == '\r'
		if s.firstLine {
			s.firstLine = false
			line = bytes.TrimPrefix(line, []byte("\xef\xbb\xbf"))
		}
		if len(line) == 0 {
			if len(data) != 0 {
				// Reserve the possible trailing LF without blocking dispatch
				// when a peer frames events with CR alone.
				if s.skipLF && size == limit {
					return "", nil, errUpstream
				}
				return name, data[:len(data)-1], nil
			}
			name, size = "", 0
			continue
		}
		field, value, _ := bytes.Cut(line, []byte(":"))
		value = bytes.TrimPrefix(value, []byte(" "))
		switch string(field) {
		case "event":
			name = string(value)
		case "data":
			data = append(data, value...)
			data = append(data, '\n')
		}
		line = line[:0]
	}
}
