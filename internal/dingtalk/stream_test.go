package dingtalk

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
)

func streamTestClient(t *testing.T, handle func(context.Context, *websocket.Conn)) *Client {
	t.Helper()
	return streamTestPeer(t, nil, handle)
}

func streamTestPeer(t *testing.T, options *websocket.AcceptOptions, handle func(context.Context, *websocket.Conn)) *Client {
	t.Helper()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1.0/gateway/connections/open":
			var body struct {
				ClientID      string              `json:"clientId"`
				Secret        string              `json:"clientSecret"`
				UA            string              `json:"ua"`
				Subscriptions []map[string]string `json:"subscriptions"`
				LocalIP       string              `json:"localIp"`
			}
			if json.NewDecoder(r.Body).Decode(&body) != nil || r.Method != "POST" || body.ClientID != "example-client" || body.Secret != "synthetic-secret" || body.UA != "MemberID" || body.LocalIP != "" || len(body.Subscriptions) != 1 || body.Subscriptions[0]["type"] != "EVENT" || body.Subscriptions[0]["topic"] != "*" {
				t.Error("invalid gateway contract")
				w.WriteHeader(400)
				return
			}
			_, _ = io.WriteString(w, `{"endpoint":"wss://wss-open-connection.dingtalk.com:443/connect","ticket":"synthetic+/ticket"}`)
		case "/connect":
			if r.URL.Query().Get("ticket") != "synthetic+/ticket" {
				t.Error("ticket was not encoded")
				w.WriteHeader(400)
				return
			}
			socket, err := websocket.Accept(w, r, options)
			if err != nil {
				t.Error(err)
				return
			}
			defer socket.CloseNow()
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			handle(ctx, socket)
		default:
			t.Error("unexpected provider path")
			w.WriteHeader(404)
		}
	}))
	t.Cleanup(server.Close)
	target, _ := url.Parse(server.URL)
	client := New()
	transport := server.Client().Transport
	client.http.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Scheme != "https" || (r.URL.Hostname() != "api.dingtalk.com" && r.URL.Hostname() != "wss-open-connection.dingtalk.com") {
			t.Error("escaped fixed provider origins")
			return nil, errors.New("invalid test origin")
		}
		copied := r.Clone(r.Context())
		copied.URL.Host = target.Host
		copied.Host = target.Host
		return transport.RoundTrip(copied)
	})
	return client
}

func TestStreamAcknowledgementsAndRedaction(t *testing.T) {
	callbackCalls := 0
	connected := false
	done := make(chan struct{})
	client := streamTestClient(t, func(ctx context.Context, socket *websocket.Conn) {
		defer close(done)
		frames := []struct {
			kind, topic, event, time, data string
			code                           int
			want                           string
		}{
			{kind: "SYSTEM", topic: "ping", data: `{"opaque":"value"}`, code: 200, want: `{"opaque":"value"}`},
			{kind: "EVENT", event: "unrelated_event", data: "ignored", code: 200, want: `{"status":"SUCCESS","message":""}`},
			{kind: "EVENT", event: "user_leave_org", time: "1", data: `{"userId":["employee"]}`, code: 200, want: `{"status":"SUCCESS","message":""}`},
			{kind: "EVENT", event: "user_add_org", time: "2", data: `{"userId":["employee"]}`, code: 500, want: `{"status":"LATER","message":""}`},
			{kind: "EVENT", event: "user_modify_org", time: "invalid", data: `{"userId":["employee"]}`, code: 500, want: `{"status":"LATER","message":""}`},
			{kind: "SYSTEM", topic: "disconnect", code: 200},
		}
		for i, test := range frames {
			id := strconv.Itoa(i)
			frame := streamFrame{Type: test.kind, Headers: map[string]string{"messageId": id, "topic": test.topic, "eventId": "example-event", "eventCorpId": "example-corp", "eventType": test.event, "eventBornTime": test.time}, Data: test.data}
			start := time.Now()
			if err := wsjson.Write(ctx, socket, frame); err != nil {
				t.Error(err)
				return
			}
			var reply streamReply
			if err := wsjson.Read(ctx, socket, &reply); err != nil {
				t.Error(err)
				return
			}
			if test.event == "user_leave_org" {
				t.Logf("local Stream round trip with stub consumer %v", time.Since(start))
			}
			if reply.Code != test.code || reply.Headers["messageId"] != id || reply.Headers["contentType"] != "application/json" || reply.Message != "ok" || reply.Data != test.want {
				t.Errorf("unexpected acknowledgement: %+v", reply)
			}
		}
		if _, _, err := socket.Read(ctx); err == nil {
			t.Error("disconnect did not close socket")
		}
	})
	err := client.Stream(t.Context(), "example-client", "synthetic-secret", func() { connected = true }, func(_ context.Context, event DirectoryEvent) error {
		callbackCalls++
		if event.ID != "example-event" || event.CorpID != "example-corp" || len(event.UserIDs) != 1 || event.UserIDs[0] != "employee" {
			t.Error("lost event fields")
		}
		if event.Type == "user_add_org" {
			return errors.New("private database and credential diagnostics")
		}
		return nil
	})
	<-done
	if err != nil || !connected || callbackCalls != 2 {
		t.Fatal("stream contract failed", err, callbackCalls)
	}
}

func TestStreamRejectsUntrustedEndpointsAndGatewayErrors(t *testing.T) {
	for _, endpoint := range []string{"http://wss-open-connection.dingtalk.com/connect", "wss://example.invalid/connect", "wss://wss-open-connection.dingtalk.com.evil.invalid/connect", "wss://user@wss-open-connection.dingtalk.com/connect", "wss://wss-open-connection.dingtalk.com:444/connect", "wss://wss-open-connection.dingtalk.com/connect?existing=1", "wss://wss-open-connection.dingtalk.com/connect#fragment", ":"} {
		t.Run(endpoint, func(t *testing.T) {
			client := New()
			calls := 0
			client.http.Transport = roundTripFunc(func(*http.Request) (*http.Response, error) {
				calls++
				data, _ := json.Marshal(map[string]string{"endpoint": endpoint, "ticket": "synthetic-ticket"})
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(string(data))), Header: make(http.Header)}, nil
			})
			err := client.Stream(t.Context(), "example-client", "synthetic-secret", nil, func(context.Context, DirectoryEvent) error { t.Error("called consumer"); return nil })
			if err != ErrUnavailable || calls != 1 {
				t.Fatal("untrusted endpoint reached", err, calls)
			}
		})
	}
	client := New()
	client.http.Transport = roundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 400, Body: io.NopCloser(strings.NewReader(`{"code":"unauthorized.client","message":"private diagnostics"}`)), Header: make(http.Header)}, nil
	})
	if err := client.Stream(t.Context(), "example-client", "synthetic-secret", nil, func(context.Context, DirectoryEvent) error { return nil }); !errors.Is(err, ErrClientRejected) || !errors.Is(err, ErrUnavailable) || errors.Is(err, ErrAuthorizationDenied) {
		t.Fatal("stream failure falsely proved corporation revocation", err)
	}
}

func TestStreamCancellationAndFrameBounds(t *testing.T) {
	for _, kind := range []string{"cancel", "binary", "oversized", "malformed", "missing message ID"} {
		t.Run(kind, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			done := make(chan struct{})
			client := streamTestClient(t, func(ctx context.Context, socket *websocket.Conn) {
				defer close(done)
				messageType := websocket.MessageText
				data := []byte("not json")
				switch kind {
				case "binary":
					messageType = websocket.MessageBinary
				case "oversized":
					data = []byte(strings.Repeat("x", (512<<10)+1))
				case "missing message ID":
					data = []byte(`{"type":"SYSTEM","headers":{"topic":"ping"}}`)
				case "cancel":
					_, _, _ = socket.Read(ctx)
					return
				}
				_ = socket.Write(ctx, messageType, data)
				_, _, _ = socket.Read(ctx)
			})
			want := ErrStreamProtocol
			if kind == "cancel" {
				want = ErrTransport
			}
			if err := client.Stream(ctx, "example-client", "synthetic-secret", func() {
				if kind == "cancel" {
					cancel()
				}
			}, func(context.Context, DirectoryEvent) error { t.Error("malformed frame reached consumer"); return nil }); err != want {
				t.Fatal(err)
			}
			<-done
		})
	}
}

func TestStreamHeartbeat(t *testing.T) {
	for _, mode := range []string{"healthy", "silent", "cancel", "rotation", "peer close", "partial"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
			defer cancel()
			pings := 0
			done := make(chan struct{})
			options := &websocket.AcceptOptions{OnPingReceived: func(context.Context, []byte) bool {
				pings++
				if mode == "cancel" || (mode == "healthy" && pings == 3) {
					cancel()
				}
				return mode == "healthy"
			}}
			client := streamTestPeer(t, options, func(ctx context.Context, s *websocket.Conn) {
				defer close(done)
				switch mode {
				case "rotation":
					// The documented disconnect example has no messageId.
					if err := wsjson.Write(ctx, s, streamFrame{Type: "SYSTEM", Headers: map[string]string{"topic": "disconnect"}}); err != nil {
						t.Error(err)
					}
				case "peer close":
					_ = s.Close(websocket.StatusGoingAway, "private reason")
					return
				case "partial":
					w, err := s.Writer(ctx, websocket.MessageText)
					if err != nil {
						t.Error(err)
						return
					}
					if _, err = io.WriteString(w, strings.Repeat("x", 8192)); err != nil {
						t.Error(err)
					}
					// Never send the final fragment.
				}
				if _, _, err := s.Read(ctx); err == nil {
					t.Error("unexpected client data")
				}
			})
			timing := streamTiming{idle: 80 * time.Millisecond, pong: 200 * time.Millisecond, message: time.Second}
			if mode == "partial" {
				timing.idle = time.Second
				timing.message = 100 * time.Millisecond
			}
			err := client.stream(ctx, "example-client", "synthetic-secret", nil, func(context.Context, DirectoryEvent) error {
				t.Error("non-event reached consumer")
				return nil
			}, timing)
			<-done
			want := map[string]error{"healthy": ErrTransport, "silent": ErrHeartbeatTimeout, "cancel": ErrTransport, "rotation": nil, "peer close": ErrStreamClosed, "partial": ErrStreamProtocol}
			if err != want[mode] || pings != map[string]int{"healthy": 3, "silent": 1, "cancel": 1}[mode] || ctx.Err() == context.DeadlineExceeded {
				t.Fatalf("got %v after %d probes", err, pings)
			}
		})
	}
}

func TestStreamEventDuringHeartbeat(t *testing.T) {
	// No Pong while the client is committing the event. The inbound event
	// itself proves liveness and must still be acknowledged after commit.
	ping := make(chan struct{}, 1)
	done := make(chan struct{})
	options := &websocket.AcceptOptions{OnPingReceived: func(context.Context, []byte) bool {
		select {
		case ping <- struct{}{}:
		default:
		}
		return false
	}}
	client := streamTestPeer(t, options, func(ctx context.Context, s *websocket.Conn) {
		defer close(done)
		wrote := make(chan error, 1)
		go func() {
			select {
			case <-ping:
				wrote <- wsjson.Write(ctx, s, streamFrame{Type: "EVENT", Headers: map[string]string{"messageId": "m", "eventType": "user_leave_org", "eventBornTime": "1"}, Data: "{}"})
			case <-ctx.Done():
				wrote <- ctx.Err()
			}
		}()
		var reply streamReply
		err := wsjson.Read(ctx, s, &reply)
		if send := <-wrote; send != nil || err != nil || reply.Code != 200 || reply.Headers["messageId"] != "m" {
			t.Error("lost event or ACK", send, err)
			return
		}
		if err := wsjson.Write(ctx, s, streamFrame{Type: "SYSTEM", Headers: map[string]string{"topic": "disconnect"}}); err != nil {
			t.Error(err)
		}
		_, _, _ = s.Read(ctx)
	})
	calls := 0
	timing := streamTiming{idle: 500 * time.Millisecond, pong: 200 * time.Millisecond, message: time.Second}
	err := client.stream(t.Context(), "example-client", "synthetic-secret", nil, func(ctx context.Context, event DirectoryEvent) error {
		calls++
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(300 * time.Millisecond):
			return nil
		}
	}, timing)
	<-done
	if err != nil || calls != 1 {
		t.Fatal("failed to finish event before rotation", calls, err)
	}
}
