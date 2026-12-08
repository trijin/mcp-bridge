package gateway

import (
	"bufio"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
)

func TestLegacyFormWireID(t *testing.T) {
	tests := []struct {
		name, fields string
		id           any
		valid        bool
	}{
		{"notification", `"method":"ping"`, nil, true},
		{"string", `"id":"17","result":{}`, "17", true},
		{"integer", `"id":17,"result":{}`, int64(17), true},
		{"precise", `"id":9007199254740993,"result":{}`, int64(9007199254740993), true},
		{"maximum", `"id":9223372036854775807,"result":{}`, int64(9223372036854775807), true},
		{"minimum", `"id":-9223372036854775808,"result":{}`, int64(-9223372036854775808), true},
		{"fraction", `"id":17.5,"result":{}`, nil, false},
		{"decimal", `"id":17.0,"result":{}`, nil, false},
		{"exponent", `"id":17e0,"result":{}`, nil, false},
		{"overflow", `"id":9223372036854775808,"result":{}`, nil, false},
		{"underflow", `"id":-9223372036854775809,"result":{}`, nil, false},
		{"duplicate", `"id":1,"\u0069d":2,"result":{}`, nil, false},
		{"case variant", `"id":1,"ID":2,"result":{}`, nil, false},
		{"case variant alone", `"Id":1,"result":{}`, nil, false},
		{"missing", `"result":{}`, nil, false},
		{"null", `"id":null,"method":"ping"`, nil, false},
		{"boolean", `"id":true,"result":{}`, nil, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			raw := []byte(`{"jsonrpc":"2.0",` + tt.fields + "}")
			id, err := legacyFormWireID(raw)
			if (err == nil) != tt.valid || tt.valid && id.Raw() != tt.id {
				t.Fatalf("wire ID = %v, %v", id, err)
			}
			if !tt.valid {
				return
			}
			msg, err := jsonrpc.DecodeMessage(raw)
			if err != nil {
				t.Fatal(err)
			}
			switch msg := msg.(type) {
			case *jsonrpc.Request:
				if msg.ID != id {
					t.Fatal("request ID changed during decode")
				}
			case *jsonrpc.Response:
				if msg.ID != id {
					t.Fatal("response ID changed during decode")
				}
			}
		})
	}
}

func TestLegacyFormEvents(t *testing.T) {
	events := legacyFormEvents{
		reader:    bufio.NewReader(strings.NewReader("\ufeff: keepalive\r\n\r\nevent: endpoint\rdata: /post\r\r\nevent: message\ndata: {\ndata: }\n\ndata: unfinished\n")),
		firstLine: true,
	}
	name, data, err := events.next()
	if name != "endpoint" || string(data) != "/post" || err != nil {
		t.Fatalf("endpoint event = %q, %q, %v", name, data, err)
	}
	name, data, err = events.next()
	if name != "message" || string(data) != "{\n}" || err != nil {
		t.Fatalf("message event = %q, %q, %v", name, data, err)
	}
	if _, _, err := events.next(); !errors.Is(err, io.EOF) {
		t.Fatalf("unfinished event returned %v", err)
	}
	large := legacyFormEvents{reader: bufio.NewReader(strings.NewReader("data: " + strings.Repeat("x", maxResponseSize) + "\n\n"))}
	if _, _, err := large.next(); !errors.Is(err, errUpstream) {
		t.Fatalf("oversized event returned %v", err)
	}
	crlf := legacyFormEvents{reader: bufio.NewReader(strings.NewReader(strings.Repeat(":\r\n", maxResponseSize/3) + "data: {}\r\n\r\n"))}
	if _, _, err := crlf.next(); !errors.Is(err, errUpstream) {
		t.Fatalf("oversized CRLF event returned %v", err)
	}
}
