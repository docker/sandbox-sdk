package sandbox

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"

	"github.com/coder/websocket"

	"github.com/docker/sandbox-sdk/go/internal/wire"
)

const (
	interactSubprotocol     = "sandboxes.v1"
	bearerSubprotocolPrefix = "sandboxes.bearer.v1."
	maxInteractFrameBytes   = 16 << 20
)

type clientFrame struct {
	Attach     *attachFrame              `json:"attach,omitempty"`
	Stdin      []byte                    `json:"stdin,omitempty"`
	Resize     *wire.ProcessTerminalSize `json:"resize,omitempty"`
	CloseStdin bool                      `json:"close_stdin,omitempty"`
}

type attachFrame struct {
	ProcessID  string `json:"process_id"`
	ResumeFrom string `json:"resume_from,omitempty"`
}

type serverFrame struct {
	Chunk     *wire.ProcessOutputChunk     `json:"chunk"`
	Exited    *wire.ProcessExit            `json:"exited"`
	Retention *wire.ProcessOutputRetention `json:"retention"`
	Code      string                       `json:"code"`
	Message   string                       `json:"message"`
	Details   *wire.ErrorDetails           `json:"details"`
}

type interactConn struct {
	ws        *websocket.Conn
	path      string
	requestID string
}

// handshakeError is a connection that could not be opened or attached; the attachment decides by reading the process whether it is worth another dial.
type handshakeError struct {
	requestID string
	err       error
	// answered is true when the server answered the handshake with something other than the upgrade.
	answered bool
}

func (e *handshakeError) Error() string {
	return fmt.Sprintf("sandbox: interact handshake (request id %s): %v", e.requestID, e.err)
}

func (e *handshakeError) Unwrap() error { return e.err }

func (c *interactConn) send(ctx context.Context, frame clientFrame) error {
	raw, err := json.Marshal(frame)
	if err != nil {
		return fmt.Errorf("sandbox: encode interact frame: %w", err)
	}
	return c.ws.Write(ctx, websocket.MessageText, raw)
}

func (p *Process) dialInteract(ctx context.Context, resumeFrom uint64, positioned bool) (*interactConn, error) {
	tr := p.sandbox.client.tr
	subprotocols := []string{interactSubprotocol}
	if tr.tokens != nil {
		token, err := tr.tokens.bearer(ctx)
		if err != nil {
			return nil, &tokenError{err: err}
		}
		subprotocols = append(subprotocols, bearerSubprotocolPrefix+base64.RawURLEncoding.EncodeToString([]byte(token)))
	}
	requestID, err := newRequestID()
	if err != nil {
		return nil, err
	}
	path := processPath(p.sandbox.ID(), p.id) + "/interact"
	ws, resp, err := websocket.Dial(ctx, tr.baseURL+path, &websocket.DialOptions{
		HTTPClient:      tr.plain,
		HTTPHeader:      http.Header{"X-Request-Id": {requestID}, "User-Agent": {userAgent}},
		Subprotocols:    subprotocols,
		CompressionMode: websocket.CompressionDisabled,
	})
	if err != nil {
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		return nil, &handshakeError{requestID: requestID, err: err, answered: resp != nil}
	}
	if ws.Subprotocol() != interactSubprotocol {
		_ = ws.CloseNow()
		return nil, &handshakeError{requestID: requestID, err: fmt.Errorf("server selected subprotocol %q", ws.Subprotocol()), answered: true}
	}
	ws.SetReadLimit(maxInteractFrameBytes)
	if answered := resp.Header.Get("X-Request-Id"); answered != "" {
		requestID = answered
	}
	conn := &interactConn{ws: ws, path: path, requestID: requestID}
	attach := &attachFrame{ProcessID: p.id}
	if positioned {
		attach.ResumeFrom = strconv.FormatUint(resumeFrom, 10)
	}
	if err := conn.send(ctx, clientFrame{Attach: attach}); err != nil {
		_ = ws.CloseNow()
		return nil, &handshakeError{requestID: requestID, err: err}
	}
	return conn, nil
}
