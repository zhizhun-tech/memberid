package feishu

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/coder/websocket"
)

type heartbeat struct{ PingInterval int }

func (h heartbeat) interval() time.Duration {
	if h.PingInterval > 0 && h.PingInterval <= 600 {
		return time.Duration(h.PingInterval) * time.Second
	}
	return 2 * time.Minute
}

func (client *Client) Stream(ctx context.Context, app, secret, tenant string, connected func(), handle EventHandler) error {
	if !ValidApplication(tenant, app) || !ValidSecret(secret) || handle == nil {
		return ErrUnavailable
	}
	request, _ := json.Marshal(map[string]string{"AppID": app, "AppSecret": secret})
	var result struct {
		Code *int
		Data struct {
			URL          string
			ClientConfig heartbeat
		}
	}
	status := client.request(ctx, http.MethodPost, "https://open.feishu.cn/callback/ws/endpoint", "application/json", request, "", &result)
	if status != http.StatusOK || result.Code == nil || *result.Code != 0 {
		return ErrUnavailable
	}
	endpoint, err := url.Parse(result.Data.URL)
	if err != nil || endpoint.Scheme != "wss" || endpoint.Hostname() != "msg-frontier.feishu.cn" ||
		(endpoint.Port() != "" && endpoint.Port() != "443") || endpoint.User != nil || endpoint.Fragment != "" {
		return ErrUnavailable
	}
	service, err := strconv.ParseUint(endpoint.Query().Get("service_id"), 10, 31)
	if err != nil {
		return ErrUnavailable
	}
	transport := *client.http
	transport.Timeout = 0
	transport.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	dial, cancel := context.WithTimeout(ctx, 10*time.Second)
	socket, _, err := websocket.Dial(dial, endpoint.String(), &websocket.DialOptions{HTTPClient: &transport})
	cancel()
	if err != nil {
		return ErrTransport
	}
	defer socket.CloseNow()
	socket.SetReadLimit(maxMessage)
	connected()
	return readStream(ctx, socket, app, tenant, service, result.Data.ClientConfig.interval(), handle)
}

func readStream(ctx context.Context, socket *websocket.Conn, app, tenant string, service uint64, interval time.Duration, handle EventHandler) error {
	work, cancel := context.WithCancel(ctx)
	incoming := make(chan []byte)
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer close(incoming)
		for {
			kind, data, err := socket.Read(work)
			if err != nil || kind != websocket.MessageBinary {
				return
			}
			select {
			case incoming <- data:
			case <-work.Done():
				return
			}
		}
	}()
	defer func() { cancel(); socket.CloseNow(); <-done }()
	ping := time.NewTicker(interval)
	defer ping.Stop()
	outstanding := false
	pending := make(messages)
	var expiry *time.Timer
	var expires <-chan time.Time
	defer func() {
		if expiry != nil {
			expiry.Stop()
		}
	}()
	for {
		select {
		case <-work.Done():
			return work.Err()
		case <-expires:
			return ErrEvent
		case <-ping.C:
			if outstanding {
				return ErrTransport
			}
			send, stop := context.WithTimeout(work, 5*time.Second)
			err := socket.Write(send, websocket.MessageBinary, pingFrame(service))
			stop()
			if err != nil {
				return ErrTransport
			}
			outstanding = true
		case data, ok := <-incoming:
			if !ok {
				return ErrTransport
			}
			start := time.Now()
			f, err := parseFrame(data)
			if err != nil {
				return err
			}
			if f.method == 0 {
				if f.headers["type"] == "pong" {
					outstanding = false
					var cfg heartbeat
					if json.Unmarshal(f.payload, &cfg) == nil && cfg.PingInterval > 0 {
						ping.Reset(cfg.interval())
					}
				}
				continue
			}
			if f.headers["type"] != "event" {
				return ErrEvent
			}
			body, first, err := pending.assemble(f, start)
			if err != nil {
				return err
			}
			if len(pending) > 0 {
				earliest := start
				for _, g := range pending {
					if g.start.Before(earliest) {
						earliest = g.start
					}
				}
				delay := time.Until(earliest.Add(2500 * time.Millisecond))
				if expiry == nil {
					expiry = time.NewTimer(delay)
				} else {
					expiry.Reset(delay)
				}
				expires = expiry.C
			} else if expiry != nil {
				expiry.Stop()
				expires = nil
			}
			if body == nil {
				continue
			}
			var v envelope
			if json.Unmarshal(body, &v) != nil {
				return ErrEvent
			}
			event, err := v.directoryEvent(app, tenant)
			if err == nil {
				check, stop := context.WithDeadline(work, first.Add(2500*time.Millisecond))
				err = handle(check, event)
				stop()
			}
			code := 200
			if err != nil {
				code = 500
			}
			reply := appendHeader(f.metadata, "biz_rt", strconv.FormatInt(time.Since(first).Milliseconds(), 10))
			reply = appendField(reply, 66, []byte(`{"code":`+strconv.Itoa(code)+`,"headers":null,"data":null}`))
			send, stop := context.WithDeadline(work, first.Add(2900*time.Millisecond))
			writeErr := socket.Write(send, websocket.MessageBinary, reply)
			stop()
			if writeErr != nil {
				return ErrTransport
			}
			if err != nil {
				return ErrEvent
			}
		}
	}
}
