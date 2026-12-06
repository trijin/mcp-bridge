package gateway

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type writeTestConnection struct {
	mcp.Connection
	write func(jsonrpc.Message) error
}

func (c writeTestConnection) Write(_ context.Context, message jsonrpc.Message) error {
	return c.write(message)
}

func TestResponseConnectionToolCallDispatch(t *testing.T) {
	firstID, _ := jsonrpc.MakeID("first")
	secondID, _ := jsonrpc.MakeID("second")
	continuationID, _ := jsonrpc.MakeID("continuation")
	for _, mode := range []string{"ordinary", "continuation", "legacy"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			reader := &responseReader{method: "tools/call"}
			wantWireID := firstID
			switch mode {
			case "continuation":
				reader.noRedirect = true
				reader.toolCallID = continuationID
				wantWireID = continuationID
			case "legacy":
				reader.noRedirect = true
				reader.legacy = &legacyToolOperation{
					ctx: ctx, firstHTTP: ctx, firstSDK: ctx,
					phaseDeadline: time.Now().Add(time.Minute),
				}
			}
			var written []jsonrpc.Message
			wire := writeTestConnection{write: func(message jsonrpc.Message) error {
				written = append(written, message)
				return nil
			}}
			conn := &responseConnection{Connection: wire, reader: reader}
			initialize := &jsonrpc.Request{Method: "initialize", ID: secondID}
			notification := &jsonrpc.Request{Method: "notifications/initialized"}
			firstCall := &jsonrpc.Request{Method: "tools/call", ID: firstID}
			for _, message := range []*jsonrpc.Request{initialize, notification} {
				if err := conn.Write(ctx, message); err != nil {
					t.Fatalf("write %s: %v", message.Method, err)
				}
			}
			if mode != "legacy" {
				reader.allowToolCall()
			}
			if err := conn.Write(ctx, firstCall); err != nil {
				t.Fatalf("write tool call: %v", err)
			}
			if len(written) != 3 || written[0] != initialize || written[1] != notification ||
				written[2].(*jsonrpc.Request).ID != wantWireID || firstCall.ID != firstID {
				t.Fatal("allowed messages or the tool call ID changed unexpectedly")
			}

			duplicate := &jsonrpc.Request{Method: "tools/call", ID: secondID}
			if err := conn.Write(ctx, duplicate); err != errUpstream {
				t.Fatalf("second tool call returned %v, want %v", err, errUpstream)
			}
			if len(written) != 3 || conn.id != wantWireID || conn.sdkID != firstID || conn.method != "tools/call" {
				t.Fatal("rejected write reached the connection or changed response matching")
			}

			nextReader := &responseReader{method: "tools/call"}
			nextReader.allowToolCall()
			next := &responseConnection{Connection: wire, reader: nextReader}
			if err := next.Write(ctx, duplicate); err != nil || len(written) != 4 || written[3] != duplicate {
				t.Fatalf("a separately authorized dispatch could not send its call: %v", err)
			}
		})
	}
}

func TestResponseConnectionToolCallRequiresDispatch(t *testing.T) {
	id, _ := jsonrpc.MakeID("call")
	writes := 0
	wire := writeTestConnection{write: func(jsonrpc.Message) error {
		writes++
		return nil
	}}
	reader := &responseReader{method: "tools/call"}
	conn := &responseConnection{Connection: wire, reader: reader}
	if err := conn.Write(t.Context(), &jsonrpc.Request{Method: "tools/call", ID: id}); err != errUpstream {
		t.Fatalf("tool call without authorization returned %v, want %v", err, errUpstream)
	}
	reader.allowToolCall()
	if err := conn.Write(t.Context(), &jsonrpc.Request{Method: "tools/call"}); err != errUpstream {
		t.Fatalf("tool call without ID returned %v, want %v", err, errUpstream)
	}
	if writes != 0 || conn.id.IsValid() || conn.sdkID.IsValid() || conn.method != "" {
		t.Fatal("rejected calls reached the connection or changed response matching")
	}
	if err := conn.Write(t.Context(), &jsonrpc.Request{Method: "tools/call", ID: id}); err != nil || writes != 1 {
		t.Fatalf("valid tool call could not use its authorization: %v", err)
	}
}

func TestResponseConnectionToolCallClaimsOnceOnWriteFailure(t *testing.T) {
	id, _ := jsonrpc.MakeID("call")
	writeError := errors.New("test write error")
	var writes atomic.Int32
	wire := writeTestConnection{write: func(jsonrpc.Message) error {
		writes.Add(1)
		return writeError
	}}
	reader := &responseReader{method: "tools/call"}
	reader.allowToolCall()
	request := &jsonrpc.Request{Method: "tools/call", ID: id}
	start := make(chan struct{})
	results := make(chan error, 2)
	for range 2 {
		conn := &responseConnection{Connection: wire, reader: reader}
		go func() {
			<-start
			results <- conn.Write(t.Context(), request)
		}()
	}
	close(start)
	err1, err2 := <-results, <-results
	if writes.Load() != 1 || !(err1 == writeError && err2 == errUpstream || err1 == errUpstream && err2 == writeError) {
		t.Fatalf("got %d writes and errors %v, %v, want one failed write and one local rejection", writes.Load(), err1, err2)
	}
}
