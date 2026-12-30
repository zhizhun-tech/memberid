package feishu

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
)

func TestEventSocket(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
	defer cancel()
	var calls atomic.Int32
	done := make(chan struct{})
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/callback/ws/endpoint" {
			var input map[string]string
			if r.Method != "POST" || json.NewDecoder(r.Body).Decode(&input) != nil || input["AppID"] != "cli_example" || input["AppSecret"] != "synthetic" {
				t.Error("endpoint request")
			}
			io.WriteString(w, `{"code":0,"data":{"URL":"wss://msg-frontier.feishu.cn/connect?service_id=11","ClientConfig":{"PingInterval":1}}}`)
			return
		}
		defer close(done)
		c, err := websocket.Accept(w, r, nil)
		if err != nil {
			t.Error(err)
			return
		}
		defer c.CloseNow()
		read := func() frame {
			kind, data, err := c.Read(ctx)
			f, e := parseFrame(data)
			if err != nil || kind != websocket.MessageBinary || e != nil {
				t.Error("frame read", err, e)
			}
			return f
		}
		if f := read(); f.headers["type"] != "ping" || f.method != 0 {
			t.Error("missing heartbeat")
		}
		c.Write(ctx, websocket.MessageBinary, appendHeader([]byte{8, 0, 16, 0, 24, 11, 32, 0}, "type", "pong"))
		payload := `{"schema":"2.0","header":{"app_id":"cli_example","tenant_key":"tenant","event_id":"one","event_type":"contact.user.deleted_v3","create_time":"1711111111123"},"event":{"object":{"open_id":"employee"}}}`
		for i, want := range []float64{200, 500} {
			for _, seq := range []int{1, 0} {
				b := appendHeader([]byte{8, 9, 16, 4, 24, 11, 32, 1}, "type", "event")
				b = appendHeader(b, "message_id", "delivery")
				b = appendHeader(b, "sum", "2")
				b = appendHeader(b, "seq", strconv.Itoa(seq))
				part := []string{payload[:40], payload[40:]}[seq]
				if c.Write(ctx, websocket.MessageBinary, appendField(b, 66, []byte(part))) != nil {
					t.Error("event write")
					return
				}
			}
			f := read()
			var reply map[string]any
			if calls.Load() != int32(i+1) || f.headers["message_id"] != "delivery" || f.headers["biz_rt"] == "" || json.Unmarshal(f.payload, &reply) != nil || reply["code"] != want {
				t.Error("acknowledgement", i)
			}
		}
	}))
	defer server.Close()
	target, _ := url.Parse(server.URL)
	client := New()
	transport := server.Client().Transport
	client.http.Transport = transportFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Scheme != "https" || (r.URL.Hostname() != "open.feishu.cn" && r.URL.Hostname() != "msg-frontier.feishu.cn") {
			t.Error("unexpected host")
			return nil, ErrUnavailable
		}
		req := r.Clone(r.Context())
		req.URL.Host = target.Host
		req.Host = target.Host
		return transport.RoundTrip(req)
	})
	connected := false
	err := client.Stream(ctx, "cli_example", "synthetic", "tenant", func() { connected = true }, func(call context.Context, event Event) error {
		deadline, ok := call.Deadline()
		if !connected || !ok || time.Until(deadline) > 3*time.Second || event.OpenID != "employee" || !event.Departure() || event.ID != "one" {
			t.Error("event context")
		}
		if calls.Add(1) == 2 {
			return ErrUnavailable
		}
		return nil
	})
	select {
	case <-done:
	case <-ctx.Done():
		t.Fatal("missing responses", err)
	}
	if calls.Load() != 2 || err != ErrEvent {
		t.Fatal("failure handling", calls.Load(), err)
	}
}

func TestInvalidEventFrames(t *testing.T) {
	for _, wire := range [][]byte{nil, {8, 1}, {8, 1, 16, 0, 24, 2, 32, 1, 42, 128}, {8, 1, 16, 0, 24, 1, 32, 1, 66, 255, 1, 0}} {
		if _, err := parseFrame(wire); err == nil {
			t.Fatal("accepted incomplete frame")
		}
	}
	f := frame{headers: map[string]string{"sum": "5", "seq": "5", "message_id": "example"}, payload: []byte("x")}
	if _, _, err := make(messages).assemble(f, time.Now()); err == nil {
		t.Fatal("invalid sequence")
	}
}
