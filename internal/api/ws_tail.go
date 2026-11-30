package api

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
	"github.com/phr3nzy/siembox/internal/model"
	"github.com/phr3nzy/siembox/internal/siql"
)

func (s *Server) handleTailWS(w http.ResponseWriter, r *http.Request) {
	p := principalFromContext(r.Context())
	q := r.URL.Query()

	sigStr := strings.TrimSpace(q.Get("signal"))
	if sigStr == "" {
		sigStr = string(model.SignalLogs)
	}
	sigType, err := model.ParseSignalType(sigStr)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	if sigType == model.SignalAudit {
		writeJSONError(w, http.StatusForbidden, "audit stream cannot be tailed over WebSocket")
		return
	}

	filterExpr := strings.TrimSpace(q.Get("filter"))
	filterFn, err := siql.CompileFilter(sigType, filterExpr)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	// Register subscriber BEFORE sending HTTP 101 Switching Protocols so events arriving
	// immediately after WebSocket handshake completion cannot race ahead of subscription.
	subCtx, subCancel := context.WithCancel(r.Context())
	defer subCancel()
	ch, unsub := s.coord.Ring().Subscribe(subCtx, p.TenantID, sigType, filterFn)
	defer unsub()

	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		OriginPatterns: s.allowedOrigins(),
	})
	if err != nil {
		return
	}
	defer conn.Close(websocket.StatusNormalClosure, "")

	readCtx := conn.CloseRead(subCtx)

	type tailFrame struct {
		Signal model.SignalType `json:"signal"`
		Record any              `json:"record"`
	}

	for {
		select {
		case <-readCtx.Done():
			return
		case rec, ok := <-ch:
			if !ok {
				return
			}
			writeCtx, cancel := context.WithTimeout(readCtx, 5*time.Second)
			err := wsjson.Write(writeCtx, conn, tailFrame{
				Signal: sigType,
				Record: rec,
			})
			cancel()
			if err != nil {
				return
			}
		}
	}
}
