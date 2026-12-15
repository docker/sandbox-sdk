package sandbox_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"

	sandbox "github.com/docker/sandbox-sdk/go"
)

const fakeSafetyTimeout = 30 * time.Second

type fakeInteract struct {
	t        *testing.T
	ws       *websocket.Conn
	deadline time.Time
}

func (f *fakeInteract) safetyContext() (context.Context, context.CancelFunc) {
	return context.WithDeadline(context.Background(), f.deadline)
}

func (f *fakeInteract) readFrame() map[string]json.RawMessage {
	f.t.Helper()
	ctx, cancel := f.safetyContext()
	defer cancel()
	_, data, err := f.ws.Read(ctx)
	if err != nil {
		f.t.Errorf("fake interact server: read frame: %v", err)
		return nil
	}
	var frame map[string]json.RawMessage
	if err := json.Unmarshal(data, &frame); err != nil {
		f.t.Errorf("fake interact server: frame %q: %v", data, err)
	}
	return frame
}

func (f *fakeInteract) attach() (processID, resumeFrom string) {
	f.t.Helper()
	var attach struct {
		ProcessID  string `json:"process_id"`
		ResumeFrom string `json:"resume_from"`
	}
	raw, ok := f.readFrame()["attach"]
	if !ok {
		f.t.Error("fake interact server: the first frame is not attach")
		return "", ""
	}
	if err := json.Unmarshal(raw, &attach); err != nil {
		f.t.Errorf("fake interact server: attach frame: %v", err)
	}
	return attach.ProcessID, attach.ResumeFrom
}

func (f *fakeInteract) send(raw string) {
	f.t.Helper()
	ctx, cancel := f.safetyContext()
	defer cancel()
	if err := f.ws.Write(ctx, websocket.MessageText, []byte(raw)); err != nil {
		f.t.Errorf("fake interact server: send %s: %v", raw, err)
	}
}

func (f *fakeInteract) chunk(stream, data string, sequence int) {
	f.t.Helper()
	f.send(fmt.Sprintf(`{"chunk":{"stream":%q,"data":%q,"stream_sequence":"%d"}}`, stream, base64.StdEncoding.EncodeToString([]byte(data)), sequence))
}

func (f *fakeInteract) exited(code int, reason string) {
	f.t.Helper()
	f.send(fmt.Sprintf(`{"exited":{"exit_code":%d,"reason":%q}}`, code, reason))
}

func (f *fakeInteract) failure(code, reason, message string) {
	f.t.Helper()
	details := ""
	if reason != "" {
		details = fmt.Sprintf(`,"details":{"reason":%q}`, reason)
	}
	f.send(fmt.Sprintf(`{"code":%q,"message":%q%s}`, code, message, details))
}

func (f *fakeInteract) retention(oldest int) {
	f.t.Helper()
	f.send(fmt.Sprintf(`{"retention":{"oldest_available_cursor":"%d","truncated":true}}`, oldest))
}

func (f *fakeInteract) close(code websocket.StatusCode) { _ = f.ws.Close(code, "") }

func (f *fakeInteract) drop() { _ = f.ws.CloseNow() }

func (f *fakeInteract) readClose() websocket.StatusCode {
	f.t.Helper()
	ctx, cancel := f.safetyContext()
	defer cancel()
	_, _, err := f.ws.Read(ctx)
	return websocket.CloseStatus(err)
}

func (f *fakeInteract) holdUntilClosed() {
	ctx, cancel := f.safetyContext()
	defer cancel()
	for {
		if _, _, err := f.ws.Read(ctx); err != nil {
			return
		}
	}
}

func (f *fakeInteract) stdinUntil(total int) []byte {
	f.t.Helper()
	var received []byte
	for len(received) < total {
		frame := f.readFrame()
		if frame == nil {
			return received
		}
		var data []byte
		if err := json.Unmarshal(frame["stdin"], &data); err != nil {
			f.t.Errorf("fake interact server: expected a stdin frame, got %v", frame)
			return received
		}
		received = append(received, data...)
	}
	return received
}

func acceptInteract(t *testing.T, script func(*fakeInteract)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ws, err := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{"sandboxes.v1"}})
		if err != nil {
			t.Errorf("fake interact server: accept: %v", err)
			return
		}
		ws.SetReadLimit(1 << 20)
		script(&fakeInteract{t: t, ws: ws, deadline: time.Now().Add(fakeSafetyTimeout)})
		_ = ws.CloseNow()
	}
}

func answerHandshakeWith(status int, body string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) { writeJSON(w, status, body) }
}

func handshakesInOrder(t *testing.T, handshakes ...http.HandlerFunc) http.HandlerFunc {
	var next atomic.Int32
	return func(w http.ResponseWriter, r *http.Request) {
		n := int(next.Add(1)) - 1
		if n >= len(handshakes) {
			t.Errorf("unexpected handshake number %d", n+1)
			writeJSON(w, http.StatusServiceUnavailable, errorEnvelope("unavailable", ""))
			return
		}
		handshakes[n](w, r)
	}
}

func refusedHandshake() http.HandlerFunc {
	return answerHandshakeWith(http.StatusServiceUnavailable, errorEnvelope("unavailable", ""))
}

type interactConfig struct {
	clientOptions   []sandbox.CloudOption
	tokens          sandbox.TokenSource
	features        string
	processRead     func(w http.ResponseWriter, r *http.Request)
	processStatus   string
	featuresHandler http.HandlerFunc
}

type interactServer struct {
	mu            sync.Mutex
	handshakes    []http.Header
	paths         []string
	queries       []string
	processGets   atomic.Int32
	handshakeHits atomic.Int32
}

func (s *interactServer) handshakeHeaders() []http.Header {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]http.Header(nil), s.handshakes...)
}

func (s *interactServer) handshakePath(i int) (path, query string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.paths[i], s.queries[i]
}

func (s *interactServer) handshakeCount() int { return int(s.handshakeHits.Load()) }

func (s *interactServer) processReads() int { return int(s.processGets.Load()) - 1 }

func newInteractAPI(t *testing.T, cfg interactConfig, handshakes ...http.HandlerFunc) (*sandbox.Process, *interactServer) {
	t.Helper()
	server := &interactServer{}
	features := cfg.features
	if features == "" {
		features = sliceFeaturesJSON
	}
	handler := func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v0/sandboxes/sbx1":
			writeJSON(w, http.StatusOK, sandboxJSON("sbx1", "running", "e1"))
		case "/v0/sandboxes/sbx1/processes/p1":
			n := server.processGets.Add(1)
			if n > 1 && cfg.processRead != nil {
				cfg.processRead(w, r)
				return
			}
			status := cfg.processStatus
			if status == "" {
				status = "running"
			}
			writeJSON(w, http.StatusOK, processJSON("p1", status, "pe1"))
		case "/v0/sandboxes/sbx1/processes/p1/interact":
			n := int(server.handshakeHits.Add(1)) - 1
			server.mu.Lock()
			server.handshakes = append(server.handshakes, r.Header.Clone())
			server.paths = append(server.paths, r.URL.Path)
			server.queries = append(server.queries, r.URL.RawQuery)
			server.mu.Unlock()
			if n >= len(handshakes) {
				t.Errorf("unexpected handshake number %d", n+1)
				writeJSON(w, http.StatusServiceUnavailable, errorEnvelope("unavailable", ""))
				return
			}
			handshakes[n](w, r)
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusInternalServerError)
		}
	}
	var api *httptest.Server
	if cfg.featuresHandler != nil {
		api, _ = newSandboxAPIWithFeaturesHandler(t, cfg.featuresHandler, handler)
	} else {
		api, _ = newSandboxAPIWithFeatures(t, features, handler)
	}
	options := append([]sandbox.CloudOption{
		sandbox.WithClientPollInterval(0),
		sandbox.WithClientRetryPolicy(sandbox.RetryPolicy{MaxAttempts: 3, MaxDelay: time.Hour}),
	}, cfg.clientOptions...)
	tokens := cfg.tokens
	if tokens == nil {
		tokens = sandbox.StaticToken("t")
	}
	client := newClient(t, api, sandbox.TokenAuth(tokens), options...)
	handle, err := client.Sandboxes.Get(context.Background(), "sbx1")
	if err != nil {
		t.Fatal(err)
	}
	process, err := handle.Process(context.Background(), "p1")
	if err != nil {
		t.Fatal(err)
	}
	return process, server
}

type sequenceTokens struct {
	values []string
	next   atomic.Int32
}

func (s *sequenceTokens) Token(context.Context) (sandbox.Token, error) {
	i := int(s.next.Add(1)) - 1
	return sandbox.Token{Value: s.values[min(i, len(s.values)-1)]}, nil
}

var errTokenSource = errors.New("the token source is down")

type scriptedTokens struct {
	mu    sync.Mutex
	steps []func() (sandbox.Token, error)
	calls int
}

func (s *scriptedTokens) Token(context.Context) (sandbox.Token, error) {
	s.mu.Lock()
	i := min(s.calls, len(s.steps)-1)
	s.calls++
	step := s.steps[i]
	s.mu.Unlock()
	return step()
}

func tokenExpiringIn(value string, lifetime time.Duration) func() (sandbox.Token, error) {
	return func() (sandbox.Token, error) {
		return sandbox.Token{Value: value, Expiry: time.Now().Add(lifetime)}, nil
	}
}

func tokenValid(value string) func() (sandbox.Token, error) {
	return tokenExpiringIn(value, time.Hour)
}

func tokenFailing() func() (sandbox.Token, error) {
	return func() (sandbox.Token, error) { return sandbox.Token{}, errTokenSource }
}
