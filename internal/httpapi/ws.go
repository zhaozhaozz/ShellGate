package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"time"

	"github.com/coder/websocket"

	"github.com/self/shellgate/internal/service"
)

// terminalWS streams the shared terminal to a browser and accepts human input.
// Protocol (docs/api.md): binary frames carry terminal bytes; text frames are
// JSON control messages in both directions.
func (a *API) terminalWS(w http.ResponseWriter, r *http.Request) {
	sess, err := a.svc.Session(r.PathValue("id"))
	if err != nil {
		writeErr(w, err)
		return
	}
	origins := []string{"localhost:*", "127.0.0.1:*"}
	if u, err := url.Parse(a.svc.Config().PublicURL); err == nil && u.Host != "" {
		origins = append(origins, u.Host)
	}
	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{OriginPatterns: origins, CompressionMode: websocket.CompressionContextTakeover})
	if err != nil {
		a.logger.Debug("ws accept", "err", err)
		return
	}
	defer conn.Close(websocket.StatusNormalClosure, "bye")
	conn.SetReadLimit(1 << 20)

	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()

	ring := sess.Ring()
	sensitive := make(chan []byte, 256)
	sess.AddHumanSink(sensitive)
	defer sess.RemoveHumanSink(sensitive)
	sess.AddViewer(true)
	defer sess.RemoveViewer(true)

	events, unsub := a.svc.Subscribe()
	defer unsub()

	writeText := func(v any) error {
		b, _ := json.Marshal(v)
		wctx, c := context.WithTimeout(ctx, 10*time.Second)
		defer c()
		return conn.Write(wctx, websocket.MessageText, b)
	}
	writeBin := func(b []byte) error {
		wctx, c := context.WithTimeout(ctx, 10*time.Second)
		defer c()
		return conn.Write(wctx, websocket.MessageBinary, b)
	}

	offset := ring.Start()
	if err := writeText(map[string]any{"t": "hello", "session": sess.View(), "offset": offset}); err != nil {
		return
	}

	// Reader: client control messages.
	go func() {
		defer cancel()
		lastNotice := time.Time{}
		for {
			typ, data, err := conn.Read(ctx)
			if err != nil {
				return
			}
			if typ != websocket.MessageText {
				continue
			}
			var msg struct {
				T    string `json:"t"`
				Data string `json:"data"`
				Cols int    `json:"cols"`
				Rows int    `json:"rows"`
			}
			if json.Unmarshal(data, &msg) != nil {
				continue
			}
			switch msg.T {
			case "input":
				if err := a.svc.HumanInput(sess.ID(), []byte(msg.Data)); err != nil {
					if time.Since(lastNotice) > 2*time.Second {
						lastNotice = time.Now()
						text := "输入被忽略：" + err.Error()
						var se *service.Error
						if errors.As(err, &se) && se.Code == "agent_in_control" {
							text = "Agent 控制中，输入被忽略。点击「接管」取得输入权。"
						}
						_ = writeText(map[string]any{"t": "notice", "level": "warn", "text": text})
					}
				}
			case "resize":
				sess.Resize(msg.Cols, msg.Rows)
			case "ping":
			}
		}
	}()

	// Writer: scrollback replay, live output, sensitive-mode output and events.
	for {
		wake := ring.Wait()
		data, next, _ := ring.ReadFrom(offset, 64<<10)
		if len(data) > 0 {
			if err := writeBin(data); err != nil {
				return
			}
			offset = next
			continue
		}
		select {
		case <-ctx.Done():
			return
		case <-wake:
		case b := <-sensitive:
			if err := writeBin(b); err != nil {
				return
			}
		case ev := <-events:
			if ev.SessionID != sess.ID() && ev.ID != sess.ID() {
				continue
			}
			switch ev.Kind {
			case "session", "grant":
				if err := writeText(map[string]any{"t": "session", "session": sess.View()}); err != nil {
					return
				}
			case "op":
				if op, ok := sess.Op(ev.ID); ok {
					if err := writeText(map[string]any{"t": "op", "op": op}); err != nil {
						return
					}
				}
			}
		}
	}
}
