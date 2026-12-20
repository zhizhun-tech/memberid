package dingtalk

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/coder/websocket"
)

var (
	ErrHeartbeatTimeout = fmt.Errorf("DingTalk heartbeat timeout: %w", ErrUnavailable)
	ErrStreamProtocol   = fmt.Errorf("invalid DingTalk Stream message: %w", ErrUnavailable)
	ErrStreamClosed     = fmt.Errorf("DingTalk peer closed the connection: %w", ErrUnavailable)
)

type streamTiming struct {
	idle, pong, message time.Duration
}

// DirectoryEvent contains only the fields needed for membership evidence.
// Profile diffs and unrelated event payloads are never retained.
type DirectoryEvent struct {
	ID       string
	CorpID   string
	Type     string
	BornTime int64
	UserIDs  []string
}

type streamFrame struct {
	Type    string            `json:"type"`
	Headers map[string]string `json:"headers"`
	Data    string            `json:"data"`
}

type streamReply struct {
	Code    int               `json:"code"`
	Headers map[string]string `json:"headers"`
	Message string            `json:"message"`
	Data    string            `json:"data"`
}

// Stream connects only to the provider's fixed HTTPS and WSS origins. An event
// callback must commit its effects before returning success. A nil result means
// the server requested rotation. Other session endings return redacted errors.
func (client *Client) Stream(ctx context.Context, clientID, secret string, connected func(), consume func(context.Context, DirectoryEvent) error) error {
	return client.stream(ctx, clientID, secret, connected, consume, streamTiming{
		idle: 120 * time.Second, pong: 5 * time.Second, message: 180 * time.Second,
	})
}

func (client *Client) stream(ctx context.Context, clientID, secret string, connected func(), consume func(context.Context, DirectoryEvent) error, timing streamTiming) error {
	if !identifier.MatchString(clientID) || !validValue(secret, 4096) || consume == nil {
		return ErrUnavailable
	}
	var connection struct {
		Endpoint string `json:"endpoint"`
		Ticket   string `json:"ticket"`
	}
	body := map[string]any{"clientId": clientID, "clientSecret": secret, "ua": "MemberID", "subscriptions": []map[string]string{{"type": "EVENT", "topic": "*"}}}
	if info, err := client.request(ctx, http.MethodPost, "https://api.dingtalk.com/v1.0/gateway/connections/open", body, "", false, &connection); err != nil {
		if info.status == http.StatusBadRequest && info.code == "unauthorized.client" {
			return ErrClientRejected
		}
		return err
	}
	endpoint, err := url.Parse(connection.Endpoint)
	if err != nil || endpoint.Scheme != "wss" || endpoint.Hostname() != "wss-open-connection.dingtalk.com" || (endpoint.Port() != "" && endpoint.Port() != "443") || endpoint.User != nil || endpoint.RawQuery != "" || endpoint.ForceQuery || endpoint.Fragment != "" || !validValue(connection.Ticket, 16384) {
		return ErrUnavailable
	}
	endpoint.RawQuery = url.Values{"ticket": {connection.Ticket}}.Encode()
	transport := *client.http
	transport.Timeout = 0 // The connection outlives an individual HTTP request.
	dial, cancel := context.WithTimeout(ctx, 10*time.Second)
	socket, response, err := websocket.Dial(dial, endpoint.String(), &websocket.DialOptions{HTTPClient: &transport, CompressionMode: websocket.CompressionDisabled})
	cancel()
	if err != nil {
		if response == nil {
			return ErrTransport
		}
		return ErrUnavailable
	}
	defer socket.CloseNow()
	socket.SetReadLimit(512 << 10)
	if connected != nil {
		connected()
	}
	session, stop := context.WithCancelCause(ctx)
	activity := make(chan struct{}, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		if err := timing.heartbeat(session, socket, activity); err != nil {
			stop(err)
		}
	}()
	defer func() { stop(nil); <-done }()
	for {
		// Reader processes control frames internally. Bound completion only
		// after a data frame starts, so healthy idle sockets can stay open.
		kind, reader, err := socket.Reader(session)
		if err != nil {
			return streamReadError(session, err)
		}
		if kind != websocket.MessageText {
			return ErrStreamProtocol
		}
		deadline := time.AfterFunc(timing.message, func() { stop(ErrStreamProtocol) })
		data, err := io.ReadAll(reader)
		if !deadline.Stop() {
			return ErrStreamProtocol
		}
		if err != nil {
			return streamReadError(session, err)
		}
		select {
		case activity <- struct{}{}:
		default:
		}
		var frame streamFrame
		if json.Unmarshal(data, &frame) != nil {
			return ErrStreamProtocol
		}
		// The protocol also permits a disconnect notice without an ACK ID.
		disconnect := frame.Type == "SYSTEM" && frame.Headers["topic"] == "disconnect"
		if disconnect && frame.Headers["messageId"] == "" {
			return nil
		}
		if !validValue(frame.Headers["messageId"], 512) {
			return ErrStreamProtocol
		}
		reply := streamReply{Code: 200, Headers: map[string]string{"contentType": "application/json", "messageId": frame.Headers["messageId"]}, Message: "ok"}
		switch frame.Type {
		case "SYSTEM":
			switch frame.Headers["topic"] {
			case "ping":
				reply.Data = frame.Data
			case "disconnect":
				// Acknowledge this notice before rotating.
			default:
				return ErrStreamProtocol
			}
		case "EVENT":
			reply.Data = `{"status":"SUCCESS","message":""}`
			if supportedDirectoryEvent(frame.Headers["eventType"]) {
				event := DirectoryEvent{ID: frame.Headers["eventId"], CorpID: frame.Headers["eventCorpId"], Type: frame.Headers["eventType"]}
				var payload struct {
					UserIDs []string `json:"userId"`
				}
				event.BornTime, err = strconv.ParseInt(frame.Headers["eventBornTime"], 10, 64)
				if err == nil {
					err = json.Unmarshal([]byte(frame.Data), &payload)
				}
				event.UserIDs = payload.UserIDs
				if err == nil {
					apply, stop := context.WithTimeout(session, 10*time.Second)
					err = consume(apply, event)
					stop()
				}
				if err != nil {
					reply.Code = 500
					reply.Data = `{"status":"LATER","message":""}`
				}
			}
		default:
			return ErrStreamProtocol
		}
		encoded, _ := json.Marshal(reply)
		write, cancel := context.WithTimeout(session, 5*time.Second)
		err = socket.Write(write, websocket.MessageText, encoded)
		cancel()
		if err != nil {
			return ErrTransport
		}
		if disconnect {
			return nil
		}
	}
}

func streamReadError(ctx context.Context, err error) error {
	switch {
	case context.Cause(ctx) == ErrHeartbeatTimeout:
		return ErrHeartbeatTimeout
	case errors.Is(err, websocket.ErrMessageTooBig):
		return ErrStreamProtocol
	case websocket.CloseStatus(err) != -1:
		return ErrStreamClosed
	default:
		return ErrTransport
	}
}

// Ping needs a concurrent reader to process the matching Pong. Keep a single
// probe in flight. Data arriving during a probe also proves liveness, even
// when the reader is busy committing an event before its acknowledgement.
func (t streamTiming) heartbeat(ctx context.Context, socket *websocket.Conn, activity <-chan struct{}) error {
	timer := time.NewTimer(t.idle)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-activity:
		case <-timer.C:
			probe, cancel := context.WithTimeout(ctx, t.pong)
			err := socket.Ping(probe)
			cancel()
			if errors.Is(err, context.DeadlineExceeded) {
				select {
				case <-activity:
				default:
					return ErrHeartbeatTimeout
				}
			} else if err != nil {
				return ErrTransport
			}
		}
		timer.Reset(t.idle)
	}
}

func supportedDirectoryEvent(kind string) bool {
	return kind == "user_leave_org" || kind == "user_add_org" || kind == "user_modify_org"
}
