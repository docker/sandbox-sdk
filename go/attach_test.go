package sandbox_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"

	sandbox "github.com/docker/sandbox-sdk/go"
)

func mustAttach(t *testing.T, process *sandbox.Process, opts ...sandbox.AttachOption) *sandbox.Attachment {
	t.Helper()
	attachment, err := process.Attach(context.Background(), opts...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = attachment.Close() })
	return attachment
}

func collect(t *testing.T, attachment *sandbox.Attachment) []sandbox.ProcessOutputChunk {
	t.Helper()
	var chunks []sandbox.ProcessOutputChunk
	for chunk, err := range attachment.OutputChunked() {
		if err != nil {
			t.Fatal(err)
		}
		chunks = append(chunks, chunk)
	}
	return chunks
}

func collectUntilError(attachment *sandbox.Attachment) ([]sandbox.ProcessOutputChunk, error) {
	var chunks []sandbox.ProcessOutputChunk
	for chunk, err := range attachment.OutputChunked() {
		if err != nil {
			return chunks, err
		}
		chunks = append(chunks, chunk)
	}
	return chunks, nil
}

func chunk(stream sandbox.OutputStream, data string, sequence uint64) sandbox.ProcessOutputChunk {
	return sandbox.ProcessOutputChunk{Stream: stream, Data: []byte(data), StreamSequence: sequence}
}

func frameValue(t *testing.T, frame map[string]json.RawMessage) map[string]any {
	t.Helper()
	decoded := map[string]any{}
	for key, raw := range frame {
		var value any
		if err := json.Unmarshal(raw, &value); err != nil {
			t.Fatal(err)
		}
		decoded[key] = value
	}
	return decoded
}

func expectWait(t *testing.T, attachment *sandbox.Attachment, want sandbox.ProcessExit) {
	t.Helper()
	status, err := attachment.Wait()
	if err != nil {
		t.Fatal(err)
	}
	if status != want {
		t.Fatalf("exit status = %+v, want %+v", status, want)
	}
}

func receive[T any](t *testing.T, ch <-chan T) T {
	t.Helper()
	select {
	case value := <-ch:
		return value
	case <-time.After(fakeSafetyTimeout):
		t.Fatal("the fake server did not report in time")
		panic("unreachable")
	}
}

func gatedHandshake(t *testing.T, next http.HandlerFunc) (handler http.HandlerFunc, dialing <-chan struct{}, release func()) {
	t.Helper()
	dialingChan := make(chan struct{})
	releaseChan := make(chan struct{})
	var once sync.Once
	release = func() { once.Do(func() { close(releaseChan) }) }
	t.Cleanup(release)
	return func(w http.ResponseWriter, r *http.Request) {
		close(dialingChan)
		select {
		case <-releaseChan:
		case <-r.Context().Done():
			return
		}
		next(w, r)
	}, dialingChan, release
}

func subprotocols(header http.Header) []string {
	var offered []string
	for _, line := range header.Values("Sec-WebSocket-Protocol") {
		for _, protocol := range strings.Split(line, ",") {
			offered = append(offered, strings.TrimSpace(protocol))
		}
	}
	return offered
}

func bearerOf(t *testing.T, header http.Header) string {
	t.Helper()
	for _, protocol := range subprotocols(header) {
		if encoded, ok := strings.CutPrefix(protocol, "sandboxes.bearer.v1."); ok {
			token, err := base64.RawURLEncoding.DecodeString(encoded)
			if err != nil {
				t.Fatal(err)
			}
			return string(token)
		}
	}
	t.Fatal("no bearer subprotocol offered")
	return ""
}

func exitImmediately(t *testing.T) http.HandlerFunc {
	return acceptInteract(t, func(f *fakeInteract) {
		f.attach()
		f.exited(0, "")
	})
}

var sessionExpired = func(f *fakeInteract) {
	f.failure("deadline_exceeded", "SESSION_EXPIRED", "expired")
	f.close(websocket.StatusGoingAway)
}

func TestAttachOffersTheBearerAsASubprotocolAndNoAuthorizationHeader(t *testing.T) {
	process, server := newInteractAPI(t, interactConfig{}, exitImmediately(t))

	expectWait(t, mustAttach(t, process), sandbox.ProcessExit{})

	header := server.handshakeHeaders()[0]
	offered := subprotocols(header)
	want := "sandboxes.bearer.v1." + base64.RawURLEncoding.EncodeToString([]byte("t"))
	if !reflect.DeepEqual(offered, []string{"sandboxes.v1", want}) && !reflect.DeepEqual(offered, []string{want, "sandboxes.v1"}) {
		t.Fatalf("subprotocols = %q", offered)
	}
	if header.Get("Authorization") != "" {
		t.Fatalf("Authorization = %q, want none", header.Get("Authorization"))
	}
	if header.Get("X-Request-Id") == "" || header.Get("User-Agent") != wantUserAgent() {
		t.Fatalf("X-Request-Id = %q, User-Agent = %q", header.Get("X-Request-Id"), header.Get("User-Agent"))
	}
	if path, query := server.handshakePath(0); path != "/v0/sandboxes/sbx1/processes/p1/interact" || query != "" {
		t.Fatalf("path = %q, query = %q", path, query)
	}
}

func TestAttachSendsAttachWithTheProcessIDFirst(t *testing.T) {
	first := make(chan map[string]any, 1)
	process, _ := newInteractAPI(t, interactConfig{}, acceptInteract(t, func(f *fakeInteract) {
		first <- frameValue(t, f.readFrame())
		f.exited(0, "")
	}))

	expectWait(t, mustAttach(t, process), sandbox.ProcessExit{})

	want := map[string]any{"attach": map[string]any{"process_id": "p1"}}
	if got := receive(t, first); !reflect.DeepEqual(got, want) {
		t.Fatalf("first frame = %v, want %v", got, want)
	}
}

func TestWithAttachResumeFromSendsResumeFromInTheAttachFrame(t *testing.T) {
	first := make(chan map[string]any, 1)
	process, _ := newInteractAPI(t, interactConfig{}, acceptInteract(t, func(f *fakeInteract) {
		first <- frameValue(t, f.readFrame())
		f.exited(0, "")
	}))

	expectWait(t, mustAttach(t, process, sandbox.WithAttachResumeFrom(5)), sandbox.ProcessExit{})

	want := map[string]any{"attach": map[string]any{"process_id": "p1", "resume_from": "5"}}
	if got := receive(t, first); !reflect.DeepEqual(got, want) {
		t.Fatalf("first frame = %v, want %v", got, want)
	}
}

func TestAttachmentStdinWriteSendsStdinInOrder(t *testing.T) {
	received := make(chan string, 1)
	process, _ := newInteractAPI(t, interactConfig{}, acceptInteract(t, func(f *fakeInteract) {
		f.attach()
		received <- string(f.stdinUntil(3))
		f.exited(0, "")
	}))
	attachment := mustAttach(t, process)

	for _, piece := range []string{"ab", "c"} {
		if n, err := attachment.Stdin().Write([]byte(piece)); err != nil || n != len(piece) {
			t.Fatalf("Write(%q) = %d, %v", piece, n, err)
		}
	}
	expectWait(t, attachment, sandbox.ProcessExit{})

	if got := receive(t, received); got != "abc" {
		t.Fatalf("stdin = %q, want abc", got)
	}
}

func TestAttachmentResizeAndStdinCloseSendTheirFrames(t *testing.T) {
	frames := make(chan map[string]any, 2)
	process, _ := newInteractAPI(t, interactConfig{}, acceptInteract(t, func(f *fakeInteract) {
		f.attach()
		frames <- frameValue(t, f.readFrame())
		frames <- frameValue(t, f.readFrame())
		f.exited(0, "")
	}))
	attachment := mustAttach(t, process)

	if err := attachment.Resize(sandbox.ProcessTerminalSize{Rows: 24, Cols: 80}); err != nil {
		t.Fatal(err)
	}
	if err := attachment.Stdin().Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := attachment.Stdin().Write([]byte("late")); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("Stdin Write after Stdin Close: err = %v, want io.ErrClosedPipe", err)
	}
	expectWait(t, attachment, sandbox.ProcessExit{})

	if got, want := receive(t, frames), (map[string]any{"resize": map[string]any{"rows": float64(24), "cols": float64(80)}}); !reflect.DeepEqual(got, want) {
		t.Fatalf("first frame = %v, want %v", got, want)
	}
	if got, want := receive(t, frames), (map[string]any{"close_stdin": true}); !reflect.DeepEqual(got, want) {
		t.Fatalf("second frame = %v, want %v", got, want)
	}
}

func TestAttachmentSendsAResizeGivenAfterTheFirstSizeWasSent(t *testing.T) {
	frames := make(chan map[string]any, 2)
	process, _ := newInteractAPI(t, interactConfig{}, acceptInteract(t, func(f *fakeInteract) {
		f.attach()
		frames <- frameValue(t, f.readFrame())
		frames <- frameValue(t, f.readFrame())
		f.exited(0, "")
	}))
	attachment := mustAttach(t, process)

	if err := attachment.Resize(sandbox.ProcessTerminalSize{Rows: 24, Cols: 80}); err != nil {
		t.Fatal(err)
	}
	receive(t, frames)
	if err := attachment.Resize(sandbox.ProcessTerminalSize{Rows: 40, Cols: 120}); err != nil {
		t.Fatal(err)
	}

	if got, want := receive(t, frames), (map[string]any{"resize": map[string]any{"rows": float64(40), "cols": float64(120)}}); !reflect.DeepEqual(got, want) {
		t.Fatalf("second frame = %v, want %v", got, want)
	}
	expectWait(t, attachment, sandbox.ProcessExit{})
}

func TestAttachmentOutputChunkedYieldsChunksAndEndsAtExit(t *testing.T) {
	process, _ := newInteractAPI(t, interactConfig{}, acceptInteract(t, func(f *fakeInteract) {
		f.attach()
		f.chunk("stdout", "a", 1)
		f.chunk("stderr", "b", 2)
		f.exited(3, "normal")
	}))
	attachment := mustAttach(t, process)

	got := collect(t, attachment)

	want := []sandbox.ProcessOutputChunk{chunk(sandbox.OutputStreamStdout, "a", 1), chunk(sandbox.OutputStreamStderr, "b", 2)}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("chunks = %+v, want %+v", got, want)
	}
	expectWait(t, attachment, sandbox.ProcessExit{ExitCode: 3, Reason: "normal"})
}

func TestAttachmentWaitDiscardsUnreadOutput(t *testing.T) {
	process, _ := newInteractAPI(t, interactConfig{}, acceptInteract(t, func(f *fakeInteract) {
		f.attach()
		f.chunk("stdout", "a", 1)
		f.chunk("stdout", "b", 2)
		f.chunk("stdout", "c", 3)
		f.exited(0, "")
	}))

	expectWait(t, mustAttach(t, process), sandbox.ProcessExit{})
}

func TestAttachmentSkipsHeartbeatAndUnknownFrames(t *testing.T) {
	process, _ := newInteractAPI(t, interactConfig{}, acceptInteract(t, func(f *fakeInteract) {
		f.attach()
		f.send(`{"heartbeat":{}}`)
		f.send(`{"novel":{}}`)
		f.chunk("stdout", "a", 1)
		f.exited(0, "")
	}))

	got := collect(t, mustAttach(t, process))

	if want := []sandbox.ProcessOutputChunk{chunk(sandbox.OutputStreamStdout, "a", 1)}; !reflect.DeepEqual(got, want) {
		t.Fatalf("chunks = %+v, want %+v", got, want)
	}
}

func TestAttachmentResumesAfterSessionExpiryFromTheLastChunk(t *testing.T) {
	resumes := make(chan string, 1)
	process, server := newInteractAPI(t, interactConfig{},
		acceptInteract(t, func(f *fakeInteract) {
			f.attach()
			f.chunk("stdout", "a", 1)
			f.chunk("stdout", "b", 2)
			sessionExpired(f)
		}),
		acceptInteract(t, func(f *fakeInteract) {
			_, resumeFrom := f.attach()
			resumes <- resumeFrom
			f.chunk("stdout", "c", 3)
			f.exited(0, "")
		}),
	)

	got := collect(t, mustAttach(t, process))

	want := []sandbox.ProcessOutputChunk{chunk(sandbox.OutputStreamStdout, "a", 1), chunk(sandbox.OutputStreamStdout, "b", 2), chunk(sandbox.OutputStreamStdout, "c", 3)}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("chunks = %+v, want %+v", got, want)
	}
	if resumeFrom := receive(t, resumes); resumeFrom != "2" {
		t.Fatalf("resume_from = %q, want 2", resumeFrom)
	}
	if got := server.handshakeCount(); got != 2 {
		t.Fatalf("%d handshakes, want 2", got)
	}
}

func TestAttachmentResumesAfterADroppedConnection(t *testing.T) {
	resumes := make(chan string, 1)
	process, _ := newInteractAPI(t, interactConfig{},
		acceptInteract(t, func(f *fakeInteract) {
			f.attach()
			f.chunk("stdout", "a", 1)
			f.drop()
		}),
		acceptInteract(t, func(f *fakeInteract) {
			_, resumeFrom := f.attach()
			resumes <- resumeFrom
			f.exited(0, "")
		}),
	)

	got := collect(t, mustAttach(t, process))

	if want := []sandbox.ProcessOutputChunk{chunk(sandbox.OutputStreamStdout, "a", 1)}; !reflect.DeepEqual(got, want) {
		t.Fatalf("chunks = %+v, want %+v", got, want)
	}
	if resumeFrom := receive(t, resumes); resumeFrom != "1" {
		t.Fatalf("resume_from = %q, want 1", resumeFrom)
	}
}

func TestAttachmentResumesAfterACloseWithoutExit(t *testing.T) {
	resumes := make(chan string, 1)
	process, _ := newInteractAPI(t, interactConfig{},
		acceptInteract(t, func(f *fakeInteract) {
			f.attach()
			f.chunk("stdout", "a", 1)
			f.close(websocket.StatusNormalClosure)
		}),
		acceptInteract(t, func(f *fakeInteract) {
			_, resumeFrom := f.attach()
			resumes <- resumeFrom
			f.exited(0, "")
		}),
	)

	collect(t, mustAttach(t, process))

	if resumeFrom := receive(t, resumes); resumeFrom != "1" {
		t.Fatalf("resume_from = %q, want 1", resumeFrom)
	}
}

// TestAttachmentResumesAfterAGoingAwayCloseWithoutAFailureFrame pins the close the service sends when it shuts down:
// code 1001 with no failure frame is resumed like a dropped connection.
func TestAttachmentResumesAfterAGoingAwayCloseWithoutAFailureFrame(t *testing.T) {
	resumes := make(chan string, 1)
	process, server := newInteractAPI(t, interactConfig{},
		acceptInteract(t, func(f *fakeInteract) {
			f.attach()
			f.chunk("stdout", "a", 1)
			f.close(websocket.StatusGoingAway)
		}),
		acceptInteract(t, func(f *fakeInteract) {
			_, resumeFrom := f.attach()
			resumes <- resumeFrom
			f.chunk("stdout", "b", 2)
			f.exited(0, "")
		}),
	)

	got := collect(t, mustAttach(t, process))

	want := []sandbox.ProcessOutputChunk{chunk(sandbox.OutputStreamStdout, "a", 1), chunk(sandbox.OutputStreamStdout, "b", 2)}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("chunks = %+v, want %+v", got, want)
	}
	if resumeFrom := receive(t, resumes); resumeFrom != "1" {
		t.Fatalf("resume_from = %q, want 1", resumeFrom)
	}
	if got := server.handshakeCount(); got != 2 {
		t.Fatalf("%d handshakes, want 2", got)
	}
}

func TestAttachmentReattachBeforeAnyChunkKeepsTheResumeCursor(t *testing.T) {
	cases := []struct {
		name    string
		options []sandbox.AttachOption
		want    string
	}{
		{"after WithAttachResumeFrom", []sandbox.AttachOption{sandbox.WithAttachResumeFrom(5)}, "5"},
		{"from the start", nil, "0"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resumes := make(chan string, 1)
			process, _ := newInteractAPI(t, interactConfig{},
				acceptInteract(t, func(f *fakeInteract) {
					f.attach()
					f.send(`{"heartbeat":{}}`)
					f.drop()
				}),
				acceptInteract(t, func(f *fakeInteract) {
					_, resumeFrom := f.attach()
					resumes <- resumeFrom
					f.exited(0, "")
				}),
			)

			expectWait(t, mustAttach(t, process, tc.options...), sandbox.ProcessExit{})

			if resumeFrom := receive(t, resumes); resumeFrom != tc.want {
				t.Fatalf("resume_from = %q, want %q", resumeFrom, tc.want)
			}
		})
	}
}

func TestAttachmentResendsTheLastSizeAfterReattach(t *testing.T) {
	second := make(chan map[string]any, 1)
	process, _ := newInteractAPI(t, interactConfig{},
		acceptInteract(t, func(f *fakeInteract) {
			f.attach()
			for {
				frame := f.readFrame()
				if frame == nil {
					return
				}
				if resize, ok := frameValue(t, frame)["resize"].(map[string]any); ok && resize["rows"] == float64(30) {
					break
				}
			}
			sessionExpired(f)
		}),
		acceptInteract(t, func(f *fakeInteract) {
			f.attach()
			second <- frameValue(t, f.readFrame())
			f.exited(0, "")
		}),
	)
	attachment := mustAttach(t, process)

	for _, size := range []sandbox.ProcessTerminalSize{{Rows: 24, Cols: 80}, {Rows: 30, Cols: 100}} {
		if err := attachment.Resize(size); err != nil {
			t.Fatal(err)
		}
	}
	expectWait(t, attachment, sandbox.ProcessExit{})

	want := map[string]any{"resize": map[string]any{"rows": float64(30), "cols": float64(100)}}
	if got := receive(t, second); !reflect.DeepEqual(got, want) {
		t.Fatalf("frame after the re-attach = %v, want %v", got, want)
	}
}

func TestAttachmentSendsStdinWrittenDuringADisconnectAfterReattach(t *testing.T) {
	received := make(chan string, 1)
	reattach, dialing, release := gatedHandshake(t, acceptInteract(t, func(f *fakeInteract) {
		f.attach()
		received <- string(f.stdinUntil(5))
		f.exited(0, "")
	}))
	process, _ := newInteractAPI(t, interactConfig{},
		acceptInteract(t, func(f *fakeInteract) {
			f.attach()
			sessionExpired(f)
		}),
		reattach,
	)
	attachment := mustAttach(t, process)
	receive(t, dialing)

	if _, err := attachment.Stdin().Write([]byte("typed")); err != nil {
		t.Fatal(err)
	}
	release()
	expectWait(t, attachment, sandbox.ProcessExit{})

	if got := receive(t, received); got != "typed" {
		t.Fatalf("stdin after the re-attach = %q, want typed", got)
	}
}

func TestAttachmentStdinWriteBlocksWhenTheStdinBufferIsFullUntilReattach(t *testing.T) {
	const bufferBytes = 64 << 10
	received := make(chan []byte, 1)
	reattach, dialing, release := gatedHandshake(t, acceptInteract(t, func(f *fakeInteract) {
		f.attach()
		received <- f.stdinUntil(bufferBytes + 1)
		f.exited(0, "")
	}))
	process, _ := newInteractAPI(t, interactConfig{},
		acceptInteract(t, func(f *fakeInteract) {
			f.attach()
			sessionExpired(f)
		}),
		reattach,
	)
	attachment := mustAttach(t, process)
	receive(t, dialing)
	if n, err := attachment.Stdin().Write(make([]byte, bufferBytes)); err != nil || n != bufferBytes {
		t.Fatalf("Write of a full buffer = %d, %v", n, err)
	}

	type result struct {
		n   int
		err error
	}
	blocked := make(chan result, 1)
	go func() {
		n, err := attachment.Stdin().Write([]byte("x"))
		blocked <- result{n, err}
	}()
	select {
	case <-blocked:
		t.Fatal("Write returned while the stdin buffer was full and no connection was up")
	case <-time.After(50 * time.Millisecond):
	}
	release()

	if got := receive(t, blocked); got != (result{1, nil}) {
		t.Fatalf("blocked Write = %+v, want 1, nil", got)
	}
	data := receive(t, received)
	if len(data) != bufferBytes+1 || data[bufferBytes] != 'x' {
		t.Fatalf("stdin after the re-attach has %d bytes, last %q", len(data), data[len(data)-1])
	}
	expectWait(t, attachment, sandbox.ProcessExit{})
}

func TestAttachmentStdinWriteBlockedOnAFullBufferEndsWithTheContext(t *testing.T) {
	const bufferBytes = 64 << 10
	reattach, dialing, _ := gatedHandshake(t, exitImmediately(t))
	process, _ := newInteractAPI(t, interactConfig{},
		acceptInteract(t, func(f *fakeInteract) {
			f.attach()
			sessionExpired(f)
		}),
		reattach,
	)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	attachment, err := process.Attach(ctx)
	if err != nil {
		t.Fatal(err)
	}
	receive(t, dialing)
	if _, err := attachment.Stdin().Write(make([]byte, bufferBytes)); err != nil {
		t.Fatal(err)
	}
	type result struct {
		n   int
		err error
	}
	blocked := make(chan result, 1)
	go func() {
		n, err := attachment.Stdin().Write([]byte("x"))
		blocked <- result{n, err}
	}()

	cancel()

	got := receive(t, blocked)
	if got.n != 0 || !errors.Is(got.err, context.Canceled) {
		t.Fatalf("blocked Write = %+v, want 0 and context.Canceled", got)
	}
	if _, err := attachment.Wait(); !errors.Is(err, context.Canceled) {
		t.Fatalf("Wait err = %v, want context.Canceled", err)
	}
}

func TestAttachmentStdinWriteBlockedOnAFullBufferEndsWithClose(t *testing.T) {
	const bufferBytes = 64 << 10
	reattach, dialing, _ := gatedHandshake(t, exitImmediately(t))
	process, _ := newInteractAPI(t, interactConfig{},
		acceptInteract(t, func(f *fakeInteract) {
			f.attach()
			sessionExpired(f)
		}),
		reattach,
	)
	attachment := mustAttach(t, process)
	receive(t, dialing)
	if _, err := attachment.Stdin().Write(make([]byte, bufferBytes)); err != nil {
		t.Fatal(err)
	}
	type result struct {
		n   int
		err error
	}
	blocked := make(chan result, 1)
	go func() {
		n, err := attachment.Stdin().Write([]byte("x"))
		blocked <- result{n, err}
	}()

	if err := attachment.Close(); err != nil {
		t.Fatal(err)
	}

	got := receive(t, blocked)
	if got.n != 0 || !errors.Is(got.err, io.ErrClosedPipe) {
		t.Fatalf("blocked Write = %+v, want 0 and io.ErrClosedPipe", got)
	}
	if _, err := attachment.Wait(); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("Wait err = %v, want io.ErrClosedPipe", err)
	}
}

func TestAttachmentStdinWriteReturnsTheContextErrorOnceItEnds(t *testing.T) {
	process, _ := newInteractAPI(t, interactConfig{}, acceptInteract(t, func(f *fakeInteract) {
		f.attach()
		f.holdUntilClosed()
	}))
	ctx, cancel := context.WithCancel(context.Background())
	attachment, err := process.Attach(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = attachment.Close() })
	cancel()
	_, _ = attachment.Wait()

	n, err := attachment.Stdin().Write([]byte("x"))

	if n != 0 || !errors.Is(err, context.Canceled) {
		t.Fatalf("Write = %d, %v; want 0 and context.Canceled", n, err)
	}
}

func TestAttachmentRefusedResumeIsErrOutputLost(t *testing.T) {
	process, server := newInteractAPI(t, interactConfig{},
		acceptInteract(t, func(f *fakeInteract) {
			f.attach()
			f.chunk("stdout", "a", 1)
			sessionExpired(f)
		}),
		acceptInteract(t, func(f *fakeInteract) {
			f.attach()
			f.failure("failed_precondition", "", "gone")
			f.close(websocket.StatusPolicyViolation)
		}),
	)

	got, err := collectUntilError(mustAttach(t, process))

	if !errors.Is(err, sandbox.ErrOutputLost) {
		t.Fatalf("err = %v, want ErrOutputLost", err)
	}
	if want := []sandbox.ProcessOutputChunk{chunk(sandbox.OutputStreamStdout, "a", 1)}; !reflect.DeepEqual(got, want) {
		t.Fatalf("chunks = %+v, want %+v", got, want)
	}
	if got := server.handshakeCount(); got != 2 {
		t.Fatalf("%d handshakes, want 2", got)
	}
}

func TestAttachmentRetentionBeyondTheResumeCursorIsErrOutputLost(t *testing.T) {
	process, _ := newInteractAPI(t, interactConfig{},
		acceptInteract(t, func(f *fakeInteract) {
			f.attach()
			f.chunk("stdout", "a", 1)
			sessionExpired(f)
		}),
		acceptInteract(t, func(f *fakeInteract) {
			f.attach()
			f.send(`{"retention":{"oldest_available_cursor":"5","truncated":true}}`)
			f.holdUntilClosed()
		}),
	)

	_, err := collectUntilError(mustAttach(t, process))

	if !errors.Is(err, sandbox.ErrOutputLost) {
		t.Fatalf("err = %v, want ErrOutputLost", err)
	}
}

func TestAttachmentFailureFrameEndsWithItsCodeReasonAndHandshakeRequestID(t *testing.T) {
	failing := acceptInteract(t, func(f *fakeInteract) {
		f.attach()
		f.failure("not_found", "PROCESS_GONE", "gone")
		f.close(websocket.StatusInternalError)
	})
	process, server := newInteractAPI(t, interactConfig{}, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Request-Id", "rid-1")
		failing(w, r)
	})

	_, err := mustAttach(t, process).Wait()

	var apiErr *sandbox.Error
	if !errors.As(err, &apiErr) {
		t.Fatalf("err = %v, want an *Error", err)
	}
	want := sandbox.Error{Code: sandbox.ErrorCodeNotFound, Details: sandbox.ErrorDetails{Reason: "PROCESS_GONE"}, Message: "gone", RequestID: "rid-1"}
	if apiErr.Code != want.Code || apiErr.Details != want.Details || apiErr.Message != want.Message || apiErr.RequestID != want.RequestID || apiErr.StatusCode != 0 {
		t.Fatalf("error = %+v, want %+v with StatusCode 0", *apiErr, want)
	}
	if !errors.Is(err, sandbox.ErrNotFound) {
		t.Fatalf("err = %v, want it to match ErrNotFound", err)
	}
	if got := server.handshakeCount(); got != 1 {
		t.Fatalf("%d handshakes, want 1", got)
	}
}

func TestAttachmentFailureFrameCarriesItsDetails(t *testing.T) {
	failing := acceptInteract(t, func(f *fakeInteract) {
		f.attach()
		f.send(`{"code":"conflict","message":"not running","details":{"reason":"SANDBOX_NOT_RUNNING","state":"stopping","hint":"new"}}`)
		f.close(websocket.StatusInternalError)
	})
	process, _ := newInteractAPI(t, interactConfig{}, failing)

	_, err := mustAttach(t, process).Wait()

	var apiErr *sandbox.Error
	if !errors.As(err, &apiErr) {
		t.Fatalf("err = %v, want an *Error", err)
	}
	if want := (sandbox.ErrorDetails{Reason: "SANDBOX_NOT_RUNNING", State: "stopping"}); apiErr.Details != want {
		t.Fatalf("details = %+v, want %+v", apiErr.Details, want)
	}
	if !errors.Is(err, sandbox.ErrSandboxNotRunning) {
		t.Fatalf("err = %v, want it to match ErrSandboxNotRunning", err)
	}
}

func TestAttachRefusedHandshakeTakesItsErrorFromReadingTheProcess(t *testing.T) {
	notFound := func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusNotFound, errorEnvelope("not_found", ""))
	}
	process, server := newInteractAPI(t, interactConfig{processRead: notFound}, answerHandshakeWith(http.StatusNotFound, errorEnvelope("not_found", "")))

	_, err := process.Attach(context.Background())

	if !errors.Is(err, sandbox.ErrNotFound) {
		t.Fatalf("err = %v, want ErrNotFound", err)
	}
	if got := server.processReads(); got != 1 {
		t.Fatalf("%d process reads, want 1", got)
	}
	if got := server.handshakeCount(); got != 1 {
		t.Fatalf("%d handshakes, want 1", got)
	}
}

func TestAttachRefusedHandshakeWithAReadableProcessIsRetriedUpToMaxAttempts(t *testing.T) {
	unavailable := answerHandshakeWith(http.StatusServiceUnavailable, errorEnvelope("unavailable", ""))
	process, server := newInteractAPI(t, interactConfig{
		clientOptions: []sandbox.CloudOption{sandbox.WithClientRetryPolicy(sandbox.RetryPolicy{MaxAttempts: 2, MaxDelay: time.Second})},
	}, unavailable, unavailable)

	_, err := process.Attach(context.Background())

	if err == nil || !strings.Contains(err.Error(), "2 dials failed") {
		t.Fatalf("err = %v, want 2 dials failed", err)
	}
	if got := server.handshakeCount(); got != 2 {
		t.Fatalf("%d handshakes, want 2", got)
	}
	if got := server.processReads(); got != 2 {
		t.Fatalf("%d process reads, want 2", got)
	}
}

func TestAttachmentReconnectStopsAfterMaxAttemptsFailedDials(t *testing.T) {
	unavailable := answerHandshakeWith(http.StatusServiceUnavailable, errorEnvelope("unavailable", ""))
	process, server := newInteractAPI(t, interactConfig{
		clientOptions: []sandbox.CloudOption{sandbox.WithClientRetryPolicy(sandbox.RetryPolicy{MaxAttempts: 2, MaxDelay: time.Second})},
	},
		acceptInteract(t, func(f *fakeInteract) {
			f.attach()
			f.chunk("stdout", "a", 1)
			sessionExpired(f)
		}),
		unavailable, unavailable,
	)

	_, err := mustAttach(t, process).Wait()

	if err == nil || !strings.Contains(err.Error(), "2 dials failed") {
		t.Fatalf("err = %v, want 2 dials failed", err)
	}
	if got := server.handshakeCount(); got != 3 {
		t.Fatalf("%d handshakes, want 3", got)
	}
}

func TestAttachRenewsATokenRefusedAtTheHandshake(t *testing.T) {
	process, server := newInteractAPI(t, interactConfig{
		tokens: &sequenceTokens{values: []string{"old", "new"}},
		processRead: func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") == "Bearer old" {
				writeJSON(w, http.StatusUnauthorized, errorEnvelope("unauthenticated", ""))
				return
			}
			writeJSON(w, http.StatusOK, processJSON("p1", "running", "pe1"))
		},
	},
		answerHandshakeWith(http.StatusUnauthorized, errorEnvelope("unauthenticated", "")),
		exitImmediately(t),
	)

	attachment, err := process.Attach(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = attachment.Close() })

	expectWait(t, attachment, sandbox.ProcessExit{})
	headers := server.handshakeHeaders()
	if len(headers) != 2 || bearerOf(t, headers[0]) != "old" || bearerOf(t, headers[1]) != "new" {
		t.Fatalf("handshake bearers = %d headers, want old then new", len(headers))
	}
}

func TestAttachmentCloseSendsANormalClosureAndRefusesLaterCalls(t *testing.T) {
	closure := make(chan websocket.StatusCode, 1)
	process, _ := newInteractAPI(t, interactConfig{}, acceptInteract(t, func(f *fakeInteract) {
		f.attach()
		closure <- f.readClose()
	}))
	attachment := mustAttach(t, process)

	if err := attachment.Close(); err != nil {
		t.Fatal(err)
	}
	if err := attachment.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}

	if got := receive(t, closure); got != websocket.StatusNormalClosure {
		t.Fatalf("closure = %d, want %d", got, websocket.StatusNormalClosure)
	}
	if _, err := attachment.Stdin().Write([]byte("x")); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("Write err = %v, want io.ErrClosedPipe", err)
	}
	if err := attachment.Resize(sandbox.ProcessTerminalSize{Rows: 1, Cols: 1}); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("Resize err = %v, want io.ErrClosedPipe", err)
	}
	if err := attachment.Stdin().Close(); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("Stdin Close err = %v, want io.ErrClosedPipe", err)
	}
	if _, err := attachment.Wait(); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("Wait err = %v, want io.ErrClosedPipe", err)
	}
}

func TestAttachmentEndsWhenItsContextEnds(t *testing.T) {
	process, _ := newInteractAPI(t, interactConfig{}, acceptInteract(t, func(f *fakeInteract) {
		f.attach()
		f.holdUntilClosed()
	}))
	ctx, cancel := context.WithCancel(context.Background())
	attachment, err := process.Attach(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = attachment.Close() })

	cancel()

	if _, err := attachment.Wait(); !errors.Is(err, context.Canceled) {
		t.Fatalf("Wait err = %v, want context.Canceled", err)
	}
}

func TestAttachIsRefusedWhenTheDeploymentDoesNotServeInteract(t *testing.T) {
	features := strings.Replace(sliceFeaturesJSON, `"process.interact":{"served":true}`, `"process.interact":{"served":false}`, 1)
	process, server := newInteractAPI(t, interactConfig{features: features})

	_, err := process.Attach(context.Background())

	if !errors.Is(err, sandbox.ErrNotSupported) {
		t.Fatalf("err = %v, want ErrNotSupported", err)
	}
	if got := server.handshakeCount(); got != 0 {
		t.Fatalf("%d handshakes, want 0", got)
	}
}

var fastRetry = sandbox.WithClientRetryPolicy(sandbox.RetryPolicy{MaxAttempts: 3, Delay: time.Millisecond, MaxDelay: time.Hour})

func fastConfig() interactConfig {
	return interactConfig{clientOptions: []sandbox.CloudOption{fastRetry}}
}

func heartbeatThenDrop(t *testing.T) http.HandlerFunc {
	return acceptInteract(t, func(f *fakeInteract) {
		f.attach()
		f.send(`{"heartbeat":{}}`)
		f.drop()
	})
}

func expectDialsFailed(t *testing.T, attachment *sandbox.Attachment, server *interactServer, handshakes int) {
	t.Helper()
	if _, err := attachment.Wait(); err == nil || !strings.Contains(err.Error(), "3 dials failed") {
		t.Fatalf("err = %v, want 3 dials failed", err)
	}
	if got := server.handshakeCount(); got != handshakes {
		t.Fatalf("%d handshakes, want %d", got, handshakes)
	}
}

func TestAttachmentFrameThenDropLoopIsBounded(t *testing.T) {
	process, server := newInteractAPI(t, fastConfig(), heartbeatThenDrop(t), heartbeatThenDrop(t), heartbeatThenDrop(t))

	expectDialsFailed(t, mustAttach(t, process), server, 3)
}

func TestAttachmentRepeatedSessionExpiryIsBounded(t *testing.T) {
	expiring := acceptInteract(t, func(f *fakeInteract) {
		f.attach()
		sessionExpired(f)
	})
	process, server := newInteractAPI(t, fastConfig(), expiring, expiring, expiring)

	expectDialsFailed(t, mustAttach(t, process), server, 3)
}

func TestAttachmentFramelessDropIsBounded(t *testing.T) {
	dropping := acceptInteract(t, func(f *fakeInteract) {
		f.attach()
		f.drop()
	})
	process, server := newInteractAPI(t, fastConfig(), dropping, dropping, dropping)

	expectDialsFailed(t, mustAttach(t, process), server, 3)
}

func TestAttachmentChunkResetsTheFailureCount(t *testing.T) {
	chunkThenDrop := acceptInteract(t, func(f *fakeInteract) {
		f.attach()
		f.chunk("stdout", "a", 1)
		f.drop()
	})
	process, server := newInteractAPI(t, fastConfig(),
		heartbeatThenDrop(t), heartbeatThenDrop(t), chunkThenDrop, heartbeatThenDrop(t), exitImmediately(t))

	expectWait(t, mustAttach(t, process), sandbox.ProcessExit{})

	if got := server.handshakeCount(); got != 5 {
		t.Fatalf("%d handshakes, want 5", got)
	}
}

func TestAttachmentDialsAtOnceAfterTheSessionExpiryOfAHealthyConnection(t *testing.T) {
	process, _ := newInteractAPI(t, interactConfig{clientOptions: []sandbox.CloudOption{
		sandbox.WithClientRetryPolicy(sandbox.RetryPolicy{MaxAttempts: 3, Delay: time.Hour, MaxDelay: time.Hour}),
	}},
		acceptInteract(t, func(f *fakeInteract) {
			f.attach()
			f.chunk("stdout", "a", 1)
			sessionExpired(f)
		}),
		exitImmediately(t),
	)

	expectWait(t, mustAttach(t, process), sandbox.ProcessExit{})
}

func TestAttachTransportErrorOnTheHandshakeIsAFailedDialWithoutAProcessRead(t *testing.T) {
	process, server := newInteractAPI(t, interactConfig{clientOptions: []sandbox.CloudOption{
		sandbox.WithClientRetryPolicy(sandbox.RetryPolicy{MaxAttempts: 2, Delay: time.Millisecond, MaxDelay: time.Hour}),
	}}, hijackAndClose, hijackAndClose)

	_, err := process.Attach(context.Background())

	if err == nil || !strings.Contains(err.Error(), "2 dials failed") {
		t.Fatalf("err = %v, want 2 dials failed", err)
	}
	if got := server.processReads(); got != 0 {
		t.Fatalf("%d process reads, want 0", got)
	}
}

func TestAttachTokenFailureOnTheFirstDialIsTheError(t *testing.T) {
	process, server := newInteractAPI(t, interactConfig{tokens: &scriptedTokens{steps: []func() (sandbox.Token, error){
		tokenExpiringIn("t1", 1500*time.Millisecond), tokenExpiringIn("t1", 1500*time.Millisecond), tokenFailing(),
	}}})
	time.Sleep(1700 * time.Millisecond)

	_, err := process.Attach(context.Background())

	if !errors.Is(err, errTokenSource) {
		t.Fatalf("err = %v, want the token source's error", err)
	}
	if got := server.handshakeCount(); got != 0 {
		t.Fatalf("%d handshakes, want 0", got)
	}
}

func TestAttachmentTokenFailureOnAReconnectIsAFailedDial(t *testing.T) {
	process, server := newInteractAPI(t, interactConfig{clientOptions: []sandbox.CloudOption{fastRetry}, tokens: &scriptedTokens{steps: []func() (sandbox.Token, error){
		tokenExpiringIn("t1", 1500*time.Millisecond), tokenExpiringIn("t1", 1500*time.Millisecond),
		tokenFailing(), tokenFailing(), tokenValid("t2"),
	}}},
		acceptInteract(t, func(f *fakeInteract) {
			f.attach()
			f.chunk("stdout", "a", 1)
			time.Sleep(1700 * time.Millisecond)
			sessionExpired(f)
		}),
		exitImmediately(t),
	)

	expectWait(t, mustAttach(t, process), sandbox.ProcessExit{})

	headers := server.handshakeHeaders()
	if len(headers) != 2 || bearerOf(t, headers[1]) != "t2" {
		t.Fatalf("%d handshakes, want 2 with the last carrying t2", len(headers))
	}
}

func TestAttachmentReconnectAfterTokenExpiryDialsWithANewToken(t *testing.T) {
	process, server := newInteractAPI(t, interactConfig{clientOptions: []sandbox.CloudOption{fastRetry}, tokens: &scriptedTokens{steps: []func() (sandbox.Token, error){
		tokenExpiringIn("t1", 1500*time.Millisecond), tokenExpiringIn("t1", 1500*time.Millisecond), tokenValid("t2"),
	}}},
		acceptInteract(t, func(f *fakeInteract) {
			f.attach()
			f.chunk("stdout", "a", 1)
			time.Sleep(1700 * time.Millisecond)
			sessionExpired(f)
		}),
		exitImmediately(t),
	)

	expectWait(t, mustAttach(t, process), sandbox.ProcessExit{})

	headers := server.handshakeHeaders()
	if len(headers) != 2 || bearerOf(t, headers[0]) != "t1" || bearerOf(t, headers[1]) != "t2" {
		t.Fatalf("%d handshakes, want 2 carrying t1 then t2", len(headers))
	}
}

func TestWithAttachResumeFromIsRefusedWhenTheDeploymentDoesNotSupportResume(t *testing.T) {
	features := strings.Replace(sliceFeaturesJSON, `"process.interact":{"served":true}`, `"process.interact":{"served":true,"resume":"unsupported"}`, 1)

	t.Run("with WithAttachResumeFrom", func(t *testing.T) {
		process, server := newInteractAPI(t, interactConfig{features: features})

		_, err := process.Attach(context.Background(), sandbox.WithAttachResumeFrom(5))

		if !errors.Is(err, sandbox.ErrNotSupported) {
			t.Fatalf("err = %v, want ErrNotSupported", err)
		}
		if got := server.handshakeCount(); got != 0 {
			t.Fatalf("%d handshakes, want 0", got)
		}
	})
	t.Run("without WithAttachResumeFrom", func(t *testing.T) {
		process, _ := newInteractAPI(t, interactConfig{features: features}, exitImmediately(t))

		expectWait(t, mustAttach(t, process), sandbox.ProcessExit{})
	})
}

func TestAttachmentResizeAndStdinCloseReturnTheContextErrorOnceItEnds(t *testing.T) {
	process, _ := newInteractAPI(t, interactConfig{}, acceptInteract(t, func(f *fakeInteract) {
		f.attach()
		f.holdUntilClosed()
	}))
	ctx, cancel := context.WithCancel(context.Background())
	attachment, err := process.Attach(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = attachment.Close() })
	cancel()
	_, _ = attachment.Wait()

	if err := attachment.Resize(sandbox.ProcessTerminalSize{Rows: 1, Cols: 1}); !errors.Is(err, context.Canceled) {
		t.Fatalf("Resize err = %v, want context.Canceled", err)
	}
	if err := attachment.Stdin().Close(); !errors.Is(err, context.Canceled) {
		t.Fatalf("Stdin Close err = %v, want context.Canceled", err)
	}
}

func TestAttachmentCallsAfterATerminalErrorReturnIt(t *testing.T) {
	process, _ := newInteractAPI(t, interactConfig{},
		acceptInteract(t, func(f *fakeInteract) {
			f.attach()
			f.chunk("stdout", "a", 1)
			sessionExpired(f)
		}),
		acceptInteract(t, func(f *fakeInteract) {
			f.attach()
			f.failure("failed_precondition", "", "gone")
			f.close(websocket.StatusPolicyViolation)
		}),
	)
	attachment := mustAttach(t, process)
	if _, err := attachment.Wait(); !errors.Is(err, sandbox.ErrOutputLost) {
		t.Fatalf("Wait err = %v, want ErrOutputLost", err)
	}

	if _, err := attachment.Stdin().Write([]byte("x")); !errors.Is(err, sandbox.ErrOutputLost) {
		t.Fatalf("Write err = %v, want ErrOutputLost", err)
	}
	if err := attachment.Resize(sandbox.ProcessTerminalSize{Rows: 1, Cols: 1}); !errors.Is(err, sandbox.ErrOutputLost) {
		t.Fatalf("Resize err = %v, want ErrOutputLost", err)
	}
	if err := attachment.Stdin().Close(); !errors.Is(err, sandbox.ErrOutputLost) {
		t.Fatalf("Stdin Close err = %v, want ErrOutputLost", err)
	}
}

func TestAttachmentResendsTheCloseStdinFrameAfterEveryReattach(t *testing.T) {
	second := make(chan map[string]any, 1)
	process, _ := newInteractAPI(t, interactConfig{},
		acceptInteract(t, func(f *fakeInteract) {
			f.attach()
			f.readFrame()
			sessionExpired(f)
		}),
		acceptInteract(t, func(f *fakeInteract) {
			f.attach()
			second <- frameValue(t, f.readFrame())
			f.exited(0, "")
		}),
	)
	attachment := mustAttach(t, process)
	if err := attachment.Stdin().Close(); err != nil {
		t.Fatal(err)
	}

	expectWait(t, attachment, sandbox.ProcessExit{})

	if got, want := receive(t, second), (map[string]any{"close_stdin": true}); !reflect.DeepEqual(got, want) {
		t.Fatalf("frame after the re-attach = %v, want %v", got, want)
	}
}

func TestAttachmentSendsStdinOnceAcrossAReattach(t *testing.T) {
	received := make(chan string, 1)
	reattach, dialing, release := gatedHandshake(t, acceptInteract(t, func(f *fakeInteract) {
		f.attach()
		received <- string(f.stdinUntil(3))
		f.exited(0, "")
	}))
	process, _ := newInteractAPI(t, interactConfig{},
		acceptInteract(t, func(f *fakeInteract) {
			f.attach()
			f.stdinUntil(3)
			sessionExpired(f)
		}),
		reattach,
	)
	attachment := mustAttach(t, process)
	if _, err := attachment.Stdin().Write([]byte("one")); err != nil {
		t.Fatal(err)
	}
	receive(t, dialing)
	if _, err := attachment.Stdin().Write([]byte("two")); err != nil {
		t.Fatal(err)
	}
	release()

	expectWait(t, attachment, sandbox.ProcessExit{})

	if got := receive(t, received); got != "two" {
		t.Fatalf("stdin after the re-attach = %q, want two", got)
	}
}

func TestAttachmentDropsAReplayedChunkAtOrBelowTheCursor(t *testing.T) {
	process, _ := newInteractAPI(t, interactConfig{},
		acceptInteract(t, func(f *fakeInteract) {
			f.attach()
			f.chunk("stdout", "a", 1)
			f.chunk("stdout", "b", 2)
			sessionExpired(f)
		}),
		acceptInteract(t, func(f *fakeInteract) {
			f.attach()
			f.chunk("stdout", "b", 2)
			f.chunk("stdout", "c", 3)
			f.exited(0, "")
		}),
	)

	got := collect(t, mustAttach(t, process))

	want := []sandbox.ProcessOutputChunk{chunk(sandbox.OutputStreamStdout, "a", 1), chunk(sandbox.OutputStreamStdout, "b", 2), chunk(sandbox.OutputStreamStdout, "c", 3)}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("chunks = %+v, want %+v", got, want)
	}
}

func TestAttachmentTracksAChunkWithSequenceZero(t *testing.T) {
	resumes := make(chan string, 1)
	process, _ := newInteractAPI(t, interactConfig{},
		acceptInteract(t, func(f *fakeInteract) {
			f.attach()
			f.chunk("stdout", "a", 0)
			f.drop()
		}),
		acceptInteract(t, func(f *fakeInteract) {
			_, resumeFrom := f.attach()
			resumes <- resumeFrom
			f.chunk("stdout", "a", 0)
			f.chunk("stdout", "b", 1)
			f.exited(0, "")
		}),
	)

	got := collect(t, mustAttach(t, process))

	want := []sandbox.ProcessOutputChunk{chunk(sandbox.OutputStreamStdout, "a", 0), chunk(sandbox.OutputStreamStdout, "b", 1)}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("chunks = %+v, want %+v", got, want)
	}
	if resumeFrom := receive(t, resumes); resumeFrom != "0" {
		t.Fatalf("resume_from = %q, want 0", resumeFrom)
	}
}

func TestAttachmentLongFollowWhoseOldOutputAgesOutDoesNotFail(t *testing.T) {
	process, _ := newInteractAPI(t, interactConfig{},
		acceptInteract(t, func(f *fakeInteract) {
			f.attach()
			f.chunk("stdout", "a", 1)
			f.chunk("stdout", "b", 2)
			f.chunk("stdout", "c", 3)
			sessionExpired(f)
		}),
		acceptInteract(t, func(f *fakeInteract) {
			f.attach()
			f.send(`{"retention":{"oldest_available_cursor":"2","truncated":true}}`)
			f.chunk("stdout", "d", 4)
			f.exited(0, "")
		}),
	)

	got, err := collectUntilError(mustAttach(t, process))

	if err != nil || len(got) != 4 {
		t.Fatalf("chunks = %d, err = %v; want 4 chunks and no error", len(got), err)
	}
}

func TestAttachmentReattachBeforeAnyChunkWithRetentionAboveZeroIsErrOutputLost(t *testing.T) {
	process, _ := newInteractAPI(t, interactConfig{},
		heartbeatThenDrop(t),
		acceptInteract(t, func(f *fakeInteract) {
			_, resumeFrom := f.attach()
			if resumeFrom != "0" {
				t.Errorf("resume_from = %q, want 0", resumeFrom)
			}
			f.send(`{"retention":{"oldest_available_cursor":"3","truncated":true}}`)
			f.holdUntilClosed()
		}),
	)

	_, err := mustAttach(t, process).Wait()

	if !errors.Is(err, sandbox.ErrOutputLost) {
		t.Fatalf("err = %v, want ErrOutputLost", err)
	}
}

func TestAttachmentReattachBeforeAnyChunkResumesFromTheRetentionItAccepted(t *testing.T) {
	resumes := make(chan string, 1)
	process, _ := newInteractAPI(t, interactConfig{},
		acceptInteract(t, func(f *fakeInteract) {
			f.attach()
			f.send(`{"retention":{"oldest_available_cursor":"3","truncated":true}}`)
			f.drop()
		}),
		acceptInteract(t, func(f *fakeInteract) {
			_, resumeFrom := f.attach()
			resumes <- resumeFrom
			f.send(`{"retention":{"oldest_available_cursor":"3","truncated":true}}`)
			f.chunk("stdout", "d", 4)
			f.exited(0, "")
		}),
	)

	got, err := collectUntilError(mustAttach(t, process))

	if want := []sandbox.ProcessOutputChunk{chunk(sandbox.OutputStreamStdout, "d", 4)}; err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("chunks = %+v, err = %v; want %+v and no error", got, err, want)
	}
	if resumeFrom := receive(t, resumes); resumeFrom != "3" {
		t.Fatalf("resume_from = %q, want 3", resumeFrom)
	}
}

func TestAttachFromTheStartIgnoresRetentionOnItsFirstConnection(t *testing.T) {
	process, _ := newInteractAPI(t, interactConfig{}, acceptInteract(t, func(f *fakeInteract) {
		f.attach()
		f.send(`{"retention":{"oldest_available_cursor":"9","truncated":true}}`)
		f.chunk("stdout", "a", 1)
		f.exited(0, "")
	}))

	got, err := collectUntilError(mustAttach(t, process))

	if err != nil || len(got) != 1 {
		t.Fatalf("chunks = %d, err = %v; want 1 chunk and no error", len(got), err)
	}
}

func TestAttachFailedPreconditionOnAFreshAttachIsNotErrOutputLost(t *testing.T) {
	process, _ := newInteractAPI(t, interactConfig{}, acceptInteract(t, func(f *fakeInteract) {
		f.attach()
		f.failure("failed_precondition", "", "no")
		f.close(websocket.StatusPolicyViolation)
	}))

	_, err := mustAttach(t, process).Wait()

	if !errors.Is(err, sandbox.ErrFailedPrecondition) || errors.Is(err, sandbox.ErrOutputLost) {
		t.Fatalf("err = %v, want ErrFailedPrecondition and not ErrOutputLost", err)
	}
}

func TestAttachmentCloseReturnsWhenThePeerNeverAnswersTheClosingHandshake(t *testing.T) {
	stuck := make(chan struct{})
	t.Cleanup(func() { close(stuck) })
	process, _ := newInteractAPI(t, interactConfig{}, acceptInteract(t, func(f *fakeInteract) {
		f.attach()
		<-stuck
	}))
	attachment := mustAttach(t, process)

	if err := attachment.Close(); err != nil {
		t.Fatal(err)
	}

	if _, err := attachment.Wait(); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("Wait err = %v, want io.ErrClosedPipe", err)
	}
}

func TestAttachmentIsSafeForConcurrentWriteResizeOutputChunkedAndClose(t *testing.T) {
	process, _ := newInteractAPI(t, interactConfig{}, acceptInteract(t, func(f *fakeInteract) {
		f.attach()
		f.holdUntilClosed()
	}))
	attachment := mustAttach(t, process)
	var started, finished sync.WaitGroup
	writeErr := make(chan error, 1)
	run := func(body func()) {
		started.Add(1)
		finished.Add(1)
		go func() {
			defer finished.Done()
			started.Done()
			body()
		}()
	}
	run(func() {
		for {
			if _, err := attachment.Stdin().Write([]byte("x")); err != nil {
				writeErr <- err
				return
			}
		}
	})
	run(func() {
		for attachment.Resize(sandbox.ProcessTerminalSize{Rows: 24, Cols: 80}) == nil {
		}
	})
	run(func() {
		for range attachment.OutputChunked() {
		}
	})
	started.Wait()

	if err := attachment.Close(); err != nil {
		t.Fatal(err)
	}
	finished.Wait()

	if err := receive(t, writeErr); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("Write err = %v, want io.ErrClosedPipe", err)
	}
}

func TestAttachmentCloseWhileOutputIsNotDrained(t *testing.T) {
	process, _ := newInteractAPI(t, interactConfig{}, acceptInteract(t, func(f *fakeInteract) {
		f.attach()
		f.chunk("stdout", "a", 1)
		f.chunk("stdout", "b", 2)
		f.chunk("stdout", "c", 3)
		f.holdUntilClosed()
	}))
	attachment := mustAttach(t, process)

	if err := attachment.Close(); err != nil {
		t.Fatal(err)
	}

	if _, err := attachment.Wait(); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("Wait err = %v, want io.ErrClosedPipe", err)
	}
}

func TestAttachHandshakeRedirectIsNotFollowedAndSendsNoBearerElsewhere(t *testing.T) {
	process, server := newInteractAPI(t, interactConfig{clientOptions: []sandbox.CloudOption{
		sandbox.WithClientRetryPolicy(sandbox.RetryPolicy{MaxAttempts: 1, MaxDelay: time.Hour}),
	}}, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Location", "/elsewhere")
		w.WriteHeader(http.StatusTemporaryRedirect)
	})

	_, err := process.Attach(context.Background())

	if err == nil {
		t.Fatal("Attach followed a redirect")
	}
	if got := server.handshakeCount(); got != 1 {
		t.Fatalf("%d handshakes, want 1", got)
	}
}

func TestAttachmentYieldsPTYChunks(t *testing.T) {
	process, _ := newInteractAPI(t, interactConfig{}, acceptInteract(t, func(f *fakeInteract) {
		f.attach()
		f.chunk("pty", "x", 1)
		f.exited(0, "")
	}))

	got := collect(t, mustAttach(t, process))

	if want := []sandbox.ProcessOutputChunk{chunk(sandbox.OutputStreamPTY, "x", 1)}; !reflect.DeepEqual(got, want) {
		t.Fatalf("chunks = %+v, want %+v", got, want)
	}
}

func TestAttachToAnExitedProcessReplaysItsOutputAndExit(t *testing.T) {
	process, _ := newInteractAPI(t, interactConfig{processStatus: "exited"}, acceptInteract(t, func(f *fakeInteract) {
		f.attach()
		f.chunk("stdout", "a", 1)
		f.chunk("stdout", "b", 2)
		f.exited(5, "normal")
	}))
	attachment := mustAttach(t, process)

	got := collect(t, attachment)

	if len(got) != 2 {
		t.Fatalf("chunks = %+v, want 2", got)
	}
	expectWait(t, attachment, sandbox.ProcessExit{ExitCode: 5, Reason: "normal"})
}

func silentAfterAttach(t *testing.T) http.HandlerFunc {
	return acceptInteract(t, func(f *fakeInteract) {
		f.attach()
		f.holdUntilClosed()
	})
}

func idleConfig() interactConfig {
	return interactConfig{clientOptions: []sandbox.CloudOption{fastRetry, sandbox.WithClientAttachIdleTimeoutForTest(200 * time.Millisecond)}}
}

func TestAttachmentReconnectsWhenAConnectionGoesSilent(t *testing.T) {
	process, server := newInteractAPI(t, idleConfig(), silentAfterAttach(t), exitImmediately(t))

	expectWait(t, mustAttach(t, process), sandbox.ProcessExit{})

	if got := server.handshakeCount(); got != 2 {
		t.Fatalf("%d handshakes, want 2", got)
	}
}

func TestAttachmentSilentConnectionsAreBounded(t *testing.T) {
	process, server := newInteractAPI(t, idleConfig(), silentAfterAttach(t), silentAfterAttach(t), silentAfterAttach(t))

	expectDialsFailed(t, mustAttach(t, process), server, 3)
}

func TestWithAttachResumeFromDropsReplayedChunksAtOrBelowThePosition(t *testing.T) {
	resumes := make(chan string, 1)
	process, _ := newInteractAPI(t, interactConfig{},
		acceptInteract(t, func(f *fakeInteract) {
			f.attach()
			f.chunk("stdout", "d", 4)
			f.chunk("stdout", "e", 5)
			f.chunk("stdout", "f", 6)
			f.drop()
		}),
		acceptInteract(t, func(f *fakeInteract) {
			_, resumeFrom := f.attach()
			resumes <- resumeFrom
			f.exited(0, "")
		}),
	)

	got := collect(t, mustAttach(t, process, sandbox.WithAttachResumeFrom(5)))

	if want := []sandbox.ProcessOutputChunk{chunk(sandbox.OutputStreamStdout, "f", 6)}; !reflect.DeepEqual(got, want) {
		t.Fatalf("chunks = %+v, want %+v", got, want)
	}
	if resumeFrom := receive(t, resumes); resumeFrom != "6" {
		t.Fatalf("resume_from = %q, want 6", resumeFrom)
	}
}

func TestAttachmentHeartbeatThenDropIsBoundedWithZeroMaxDelay(t *testing.T) {
	process, server := newInteractAPI(t, interactConfig{clientOptions: []sandbox.CloudOption{
		sandbox.WithClientRetryPolicy(sandbox.RetryPolicy{MaxAttempts: 3}),
	}}, heartbeatThenDrop(t), heartbeatThenDrop(t), heartbeatThenDrop(t))

	expectDialsFailed(t, mustAttach(t, process), server, 3)
}

func TestAttachmentSilentConnectionsAreBoundedWhenTheIdleTimeoutOutlivesMaxDelay(t *testing.T) {
	process, server := newInteractAPI(t, interactConfig{clientOptions: []sandbox.CloudOption{
		sandbox.WithClientRetryPolicy(sandbox.RetryPolicy{MaxAttempts: 3, Delay: time.Millisecond, MaxDelay: 50 * time.Millisecond}),
		sandbox.WithClientAttachIdleTimeoutForTest(200 * time.Millisecond),
	}}, silentAfterAttach(t), silentAfterAttach(t), silentAfterAttach(t))

	expectDialsFailed(t, mustAttach(t, process), server, 3)
}

func TestAttachmentLongQuietConnectionWithHeartbeatsIsNotAFailure(t *testing.T) {
	process, server := newInteractAPI(t, interactConfig{clientOptions: []sandbox.CloudOption{
		sandbox.WithClientRetryPolicy(sandbox.RetryPolicy{MaxAttempts: 1, MaxDelay: 50 * time.Millisecond}),
		sandbox.WithClientAttachIdleTimeoutForTest(400 * time.Millisecond),
	}},
		acceptInteract(t, func(f *fakeInteract) {
			f.attach()
			for started := time.Now(); time.Since(started) < 600*time.Millisecond; time.Sleep(50 * time.Millisecond) {
				f.send(`{"heartbeat":{}}`)
			}
			f.drop()
		}),
		exitImmediately(t),
	)

	expectWait(t, mustAttach(t, process), sandbox.ProcessExit{})

	if got := server.handshakeCount(); got != 2 {
		t.Fatalf("%d handshakes, want 2", got)
	}
}

func TestAttachmentBackoffGrowsAndIsCapped(t *testing.T) {
	var mu sync.Mutex
	var dialedAt []time.Time
	unavailable := func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		dialedAt = append(dialedAt, time.Now())
		mu.Unlock()
		writeJSON(w, http.StatusServiceUnavailable, errorEnvelope("unavailable", ""))
	}
	process, _ := newInteractAPI(t, interactConfig{clientOptions: []sandbox.CloudOption{
		sandbox.WithClientRetryPolicy(sandbox.RetryPolicy{MaxAttempts: 4, Delay: 20 * time.Millisecond, MaxDelay: 40 * time.Millisecond}),
	}}, unavailable, unavailable, unavailable, unavailable)

	_, err := process.Attach(context.Background())

	if err == nil || !strings.Contains(err.Error(), "4 dials failed") {
		t.Fatalf("err = %v, want 4 dials failed", err)
	}
	mu.Lock()
	defer mu.Unlock()
	minimum := []time.Duration{20 * time.Millisecond, 40 * time.Millisecond, 40 * time.Millisecond}
	if len(dialedAt) != 4 {
		t.Fatalf("%d handshakes, want 4", len(dialedAt))
	}
	for i, want := range minimum {
		if gap := dialedAt[i+1].Sub(dialedAt[i]); gap < want {
			t.Fatalf("gap before dial %d = %s, want at least %s", i+2, gap, want)
		}
	}
}

func TestAttachmentConcurrentCloseCallsBothReturnAfterTheEnd(t *testing.T) {
	process, _ := newInteractAPI(t, interactConfig{}, silentAfterAttach(t))
	attachment := mustAttach(t, process)

	var wg sync.WaitGroup
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := attachment.Close(); err != nil {
				t.Errorf("Close: %v", err)
			}
		}()
	}
	wg.Wait()

	if _, err := attachment.Wait(); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("Wait err = %v, want io.ErrClosedPipe", err)
	}
}

func TestAttachmentClosedDuringTheProcessReadOfARefusedHandshakeIsErrClosedPipe(t *testing.T) {
	reading := make(chan struct{})
	var once sync.Once
	process, _ := newInteractAPI(t, interactConfig{
		clientOptions: []sandbox.CloudOption{fastRetry},
		processRead: func(_ http.ResponseWriter, r *http.Request) {
			once.Do(func() { close(reading) })
			<-r.Context().Done()
		},
	},
		acceptInteract(t, func(f *fakeInteract) {
			f.attach()
			sessionExpired(f)
		}),
		answerHandshakeWith(http.StatusServiceUnavailable, errorEnvelope("unavailable", "")),
	)
	attachment := mustAttach(t, process)
	receive(t, reading)

	if err := attachment.Close(); err != nil {
		t.Fatal(err)
	}

	if _, err := attachment.Wait(); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("Wait err = %v, want io.ErrClosedPipe", err)
	}
}

func TestAttachmentSendsBufferedStdinBeforeTheCloseStdinFrameAfterAReattach(t *testing.T) {
	frames := make(chan map[string]any, 2)
	reattach, dialing, release := gatedHandshake(t, acceptInteract(t, func(f *fakeInteract) {
		f.attach()
		frames <- frameValue(t, f.readFrame())
		frames <- frameValue(t, f.readFrame())
		f.exited(0, "")
	}))
	process, _ := newInteractAPI(t, interactConfig{},
		acceptInteract(t, func(f *fakeInteract) {
			f.attach()
			sessionExpired(f)
		}),
		reattach,
	)
	attachment := mustAttach(t, process)
	receive(t, dialing)
	if _, err := attachment.Stdin().Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	if err := attachment.Stdin().Close(); err != nil {
		t.Fatal(err)
	}
	release()

	expectWait(t, attachment, sandbox.ProcessExit{})

	if got, want := receive(t, frames), (map[string]any{"stdin": "eA=="}); !reflect.DeepEqual(got, want) {
		t.Fatalf("first frame after the re-attach = %v, want %v", got, want)
	}
	if got, want := receive(t, frames), (map[string]any{"close_stdin": true}); !reflect.DeepEqual(got, want) {
		t.Fatalf("second frame after the re-attach = %v, want %v", got, want)
	}
}

func TestAttachmentCallsAfterExhaustedReconnectsReturnThatError(t *testing.T) {
	process, _ := newInteractAPI(t, interactConfig{clientOptions: []sandbox.CloudOption{
		sandbox.WithClientRetryPolicy(sandbox.RetryPolicy{MaxAttempts: 2, Delay: time.Millisecond, MaxDelay: time.Hour}),
	}}, heartbeatThenDrop(t), heartbeatThenDrop(t))
	attachment := mustAttach(t, process)
	_, errWait := attachment.Wait()
	if errWait == nil {
		t.Fatal("Wait succeeded after exhausted reconnects")
	}

	_, errWrite := attachment.Stdin().Write([]byte("x"))
	resizeErr := attachment.Resize(sandbox.ProcessTerminalSize{Rows: 1, Cols: 1})
	closeErr := attachment.Stdin().Close()

	for name, err := range map[string]error{"Stdin Write": errWrite, "Resize": resizeErr, "Stdin Close": closeErr} {
		if err == nil || err.Error() != errWait.Error() {
			t.Fatalf("%s err = %v, want %v", name, err, errWait)
		}
	}
}

func TestAttachmentExhaustedReconnectsReportTheLastCloseStatus(t *testing.T) {
	closedWithPolicyViolation := func() http.HandlerFunc {
		return acceptInteract(t, func(f *fakeInteract) {
			f.attach()
			f.close(websocket.StatusPolicyViolation)
		})
	}
	process, _ := newInteractAPI(t, interactConfig{clientOptions: []sandbox.CloudOption{
		sandbox.WithClientRetryPolicy(sandbox.RetryPolicy{MaxAttempts: 2, Delay: time.Millisecond, MaxDelay: time.Hour}),
	}}, closedWithPolicyViolation(), closedWithPolicyViolation())

	_, err := mustAttach(t, process).Wait()

	if err == nil || !strings.Contains(err.Error(), websocket.StatusPolicyViolation.String()) {
		t.Fatalf("Wait err = %v, want the close status %s", err, websocket.StatusPolicyViolation)
	}
}

func TestWithAttachResumeFromProceedsWhenTheFeaturesCannotBeRead(t *testing.T) {
	resumes := make(chan string, 1)
	process, _ := newInteractAPI(t, interactConfig{
		featuresHandler: func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusInternalServerError) },
	}, acceptInteract(t, func(f *fakeInteract) {
		_, resumeFrom := f.attach()
		resumes <- resumeFrom
		f.exited(0, "")
	}))

	expectWait(t, mustAttach(t, process, sandbox.WithAttachResumeFrom(5)), sandbox.ProcessExit{})

	if resumeFrom := receive(t, resumes); resumeFrom != "5" {
		t.Fatalf("resume_from = %q, want 5", resumeFrom)
	}
}

func TestAttachToALocalDaemonOffersOnlyTheInteractSubprotocol(t *testing.T) {
	handshake := make(chan http.Header, 1)
	socket := serveOnUnixSocket(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v0/features":
			writeJSON(w, http.StatusOK, sliceFeaturesJSON)
		case "/v0/sandboxes/sbx1":
			writeJSON(w, http.StatusOK, sandboxJSON("sbx1", "running", "e1"))
		case "/v0/sandboxes/sbx1/processes/p1":
			writeJSON(w, http.StatusOK, processJSON("p1", "running", "pe1"))
		case "/v0/sandboxes/sbx1/processes/p1/interact":
			handshake <- r.Header.Clone()
			exitImmediately(t)(w, r)
		default:
			t.Errorf("unexpected request %s", r.URL.Path)
			w.WriteHeader(http.StatusInternalServerError)
		}
	})
	client := localDaemonClient(t, socket)
	sbx, err := client.Sandboxes.Get(context.Background(), "sbx1")
	if err != nil {
		t.Fatal(err)
	}
	process, err := sbx.Process(context.Background(), "p1")
	if err != nil {
		t.Fatal(err)
	}

	expectWait(t, mustAttach(t, process), sandbox.ProcessExit{})

	header := receive(t, handshake)
	if offered := subprotocols(header); !reflect.DeepEqual(offered, []string{"sandboxes.v1"}) {
		t.Fatalf("subprotocols = %q", offered)
	}
	if header.Get("Authorization") != "" {
		t.Fatalf("Authorization = %q, want none", header.Get("Authorization"))
	}
	if got := header.Get("User-Agent"); got != wantUserAgent() {
		t.Fatalf("User-Agent = %q, want %q", got, wantUserAgent())
	}
}

func TestAttachSucceedsAfterTwoFailedDialsWhenMaxAttemptsAllowsAThird(t *testing.T) {
	process, server := newInteractAPI(t, interactConfig{clientOptions: []sandbox.CloudOption{
		sandbox.WithClientRetryPolicy(sandbox.RetryPolicy{MaxAttempts: 3, Delay: time.Millisecond, MaxDelay: time.Hour}),
	}}, refusedHandshake(), refusedHandshake(), acceptInteract(t, func(f *fakeInteract) {
		f.attach()
		f.chunk("stdout", "a", 1)
		f.exited(0, "")
	}))

	attachment, err := process.Attach(context.Background())
	if err != nil {
		t.Fatalf("Attach after two failed dials = %v, want a third dial under MaxAttempts 3", err)
	}
	t.Cleanup(func() { _ = attachment.Close() })

	if data, err := io.ReadAll(attachment.Output()); err != nil || string(data) != "a" {
		t.Fatalf("output = %q, %v; want a", data, err)
	}
	if got := server.handshakeCount(); got != 3 {
		t.Fatalf("%d handshakes, want 3", got)
	}
}

func TestAttachmentFailureFrameNamesTheGetOfTheInteractRoute(t *testing.T) {
	failing := acceptInteract(t, func(f *fakeInteract) {
		f.attach()
		f.failure("not_found", "PROCESS_GONE", "gone")
		f.close(websocket.StatusInternalError)
	})
	process, _ := newInteractAPI(t, interactConfig{}, failing)

	_, err := mustAttach(t, process).Wait()

	var apiErr *sandbox.Error
	if !errors.As(err, &apiErr) || apiErr.Method != http.MethodGet ||
		!strings.HasPrefix(apiErr.Path, "/v0/sandboxes/") || !strings.HasSuffix(apiErr.Path, "/processes/"+process.ID()+"/interact") {
		t.Fatalf("err = %#v, want an *Error of the GET of the interact route", err)
	}
	if !strings.HasPrefix(apiErr.Error(), "sandbox: GET "+apiErr.Path+": ") {
		t.Fatalf("message = %q", apiErr.Error())
	}
}
