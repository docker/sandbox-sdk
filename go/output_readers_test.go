package sandbox_test

import (
	"context"
	"errors"
	"io"
	"iter"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	sandbox "github.com/docker/sandbox-sdk/go"
)

func mixedOutputProcess(t *testing.T) (*sandbox.Process, *interactServer) {
	t.Helper()
	return newInteractAPI(t, interactConfig{}, attachedSession(t,
		chunkStep("stdout", "a", 1), chunkStep("stderr", "b", 2), exitedStep(0, "")))
}

func readAllOf(t *testing.T, reader io.Reader) (string, error) {
	t.Helper()
	data, err := io.ReadAll(reader)
	return string(data), err
}

type readResult struct {
	data string
	err  error
}

func readAllInBackground(reader io.Reader) <-chan readResult {
	result := make(chan readResult, 1)
	go func() {
		data, err := io.ReadAll(reader)
		result <- readResult{string(data), err}
	}()
	return result
}

func expectRead(t *testing.T, reader io.Reader, want string) {
	t.Helper()
	if data, err := readAllOf(t, reader); err != nil || data != want {
		t.Fatalf("read = %q, %v; want %q", data, err, want)
	}
}

func TestFollowOutputReadsEveryStreamInOrderUntilTheExit(t *testing.T) {
	process, _ := mixedOutputProcess(t)
	reader := process.FollowOutput(context.Background(), 0)
	t.Cleanup(func() { _ = reader.Close() })

	expectRead(t, reader, "ab")

	if n, err := reader.Read(make([]byte, 1)); n != 0 || err != io.EOF {
		t.Fatalf("Read after the end = %d, %v; want 0, io.EOF", n, err)
	}
}

func TestFollowOutputOfStdoutReadsOnlyTheStdoutStream(t *testing.T) {
	process, _ := mixedOutputProcess(t)
	reader := process.FollowOutput(context.Background(), 0, sandbox.OutputStreamStdout)
	t.Cleanup(func() { _ = reader.Close() })

	expectRead(t, reader, "a")
}

func TestFollowOutputOfStderrReadsOnlyTheStderrStream(t *testing.T) {
	process, _ := mixedOutputProcess(t)
	reader := process.FollowOutput(context.Background(), 0, sandbox.OutputStreamStderr)
	t.Cleanup(func() { _ = reader.Close() })

	expectRead(t, reader, "b")
}

func TestFollowOutputCarriesThePTYStream(t *testing.T) {
	process, _ := newInteractAPI(t, interactConfig{}, attachedSession(t, chunkStep("pty", "a", 1), exitedStep(0, "")))
	reader := process.FollowOutput(context.Background(), 0)
	t.Cleanup(func() { _ = reader.Close() })

	expectRead(t, reader, "a")
}

func TestFollowOutputOfStdoutOfAPTYProcessIsErrPTYOutput(t *testing.T) {
	process, _ := newInteractAPI(t, interactConfig{}, attachedSession(t, chunkStep("pty", "a", 1), holdStep))
	reader := process.FollowOutput(context.Background(), 0, sandbox.OutputStreamStdout)
	t.Cleanup(func() { _ = reader.Close() })

	_, err := readAllOf(t, reader)

	if !errors.Is(err, sandbox.ErrPTYOutput) {
		t.Fatalf("err = %v, want ErrPTYOutput", err)
	}
}

func TestFollowOutputReadAfterLostOutputIsErrOutputLost(t *testing.T) {
	process, _ := newInteractAPI(t, fastConfig(),
		attachedSession(t, chunkStep("stdout", "a", 1), dropStep),
		attachedSession(t, failureStep("failed_precondition", "", "gone")))
	reader := process.FollowOutput(context.Background(), 0)
	t.Cleanup(func() { _ = reader.Close() })

	data, err := readAllOf(t, reader)

	if data != "a" || !errors.Is(err, sandbox.ErrOutputLost) {
		t.Fatalf("read = %q, %v; want a, ErrOutputLost", data, err)
	}
}

func TestFollowOutputReadEndsWithTheContextError(t *testing.T) {
	process, _ := newInteractAPI(t, interactConfig{})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	reader := process.FollowOutput(ctx, 0)
	t.Cleanup(func() { _ = reader.Close() })

	_, err := readAllOf(t, reader)

	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
}

func TestFollowOutputSendsOnlyAttachThenANormalClosureOnClose(t *testing.T) {
	closed := make(chan websocket.StatusCode, 1)
	process, server := newInteractAPI(t, interactConfig{}, attachedSession(t, chunkStep("stdout", "a", 1),
		func(f *fakeInteract) { closed <- f.readClose() }))
	reader := process.FollowOutput(context.Background(), 0)
	if _, err := io.ReadFull(reader, make([]byte, 1)); err != nil {
		t.Fatal(err)
	}

	if err := reader.Close(); err != nil {
		t.Fatal(err)
	}

	if got := receive(t, closed); got != websocket.StatusNormalClosure {
		t.Fatalf("close status = %v, want a normal closure after the attach frame alone", got)
	}
	if _, err := reader.Read(make([]byte, 1)); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("Read after Close: err = %v, want io.ErrClosedPipe", err)
	}
	if got := server.handshakeCount(); got != 1 {
		t.Fatalf("%d handshakes, want 1", got)
	}
}

func TestFollowOutputCloseEndsABlockedRead(t *testing.T) {
	attached := make(chan struct{})
	process, _ := newInteractAPI(t, interactConfig{}, attachedSession(t,
		func(*fakeInteract) { close(attached) }, holdStep))
	reader := process.FollowOutput(context.Background(), 0)
	result := readAllInBackground(reader)
	receive(t, attached)

	if err := reader.Close(); err != nil {
		t.Fatal(err)
	}

	if got := receive(t, result); !errors.Is(got.err, io.ErrClosedPipe) {
		t.Fatalf("blocked Read: err = %v, want io.ErrClosedPipe", got.err)
	}
}

func TestFollowOutputCloseWhileTheHandshakeIsPendingEndsABlockedRead(t *testing.T) {
	handshake, dialing, _ := gatedHandshake(t, refusedHandshake())
	process, _ := newInteractAPI(t, interactConfig{}, handshake)
	reader := process.FollowOutput(context.Background(), 0)
	result := readAllInBackground(reader)
	receive(t, dialing)

	if err := reader.Close(); err != nil {
		t.Fatal(err)
	}

	if got := receive(t, result); !errors.Is(got.err, io.ErrClosedPipe) {
		t.Fatalf("blocked Read: err = %v, want io.ErrClosedPipe", got.err)
	}
}

func TestAttachmentOutputReadsEveryStreamInOrderUntilTheExit(t *testing.T) {
	process, _ := newInteractAPI(t, interactConfig{}, acceptInteract(t, func(f *fakeInteract) {
		f.attach()
		f.chunk("stdout", "a", 1)
		f.chunk("stderr", "b", 2)
		f.exited(3, "normal")
	}))
	attachment := mustAttach(t, process)

	expectRead(t, attachment.Output(), "ab")

	expectWait(t, attachment, sandbox.ProcessExit{ExitCode: 3, Reason: "normal"})
}

func TestAttachmentStreamsReadStdoutAndStderrConcurrently(t *testing.T) {
	process, _ := newInteractAPI(t, interactConfig{}, acceptInteract(t, func(f *fakeInteract) {
		f.attach()
		f.chunk("stdout", "a", 1)
		f.chunk("stderr", "b", 2)
		f.chunk("stdout", "c", 3)
		f.chunk("stderr", "d", 4)
		f.exited(0, "")
	}))
	stdout, stderr := mustAttach(t, process).Streams()

	stdoutResult, stderrResult := readAllInBackground(stdout), readAllInBackground(stderr)

	if got := receive(t, stdoutResult); got.err != nil || got.data != "ac" {
		t.Fatalf("stdout = %q, %v; want ac", got.data, got.err)
	}
	if got := receive(t, stderrResult); got.err != nil || got.data != "bd" {
		t.Fatalf("stderr = %q, %v; want bd", got.data, got.err)
	}
}

func TestAttachmentStdoutAloneDiscardsStderr(t *testing.T) {
	process, _ := newInteractAPI(t, interactConfig{}, acceptInteract(t, func(f *fakeInteract) {
		f.attach()
		f.chunk("stdout", "a", 1)
		f.chunk("stderr", "b", 2)
		f.chunk("stdout", "c", 3)
		f.exited(0, "")
	}))
	attachment := mustAttach(t, process)

	expectRead(t, attachment.Stdout(), "ac")

	expectWait(t, attachment, sandbox.ProcessExit{})
}

func TestAttachmentStderrAfterStdoutIsErrOutputTakenWithNothingRead(t *testing.T) {
	process, _ := newInteractAPI(t, interactConfig{}, exitImmediately(t))
	attachment := mustAttach(t, process)
	stdout := attachment.Stdout()
	stderr := attachment.Stderr()

	_, err := stderr.Read(make([]byte, 1))

	if !errors.Is(err, sandbox.ErrOutputTaken) {
		t.Fatalf("err = %v, want ErrOutputTaken", err)
	}
	if data, err := readAllOf(t, stdout); err != nil || data != "" {
		t.Fatalf("stdout = %q, %v; want empty", data, err)
	}
}

func TestAttachmentSecondOutputFormIsErrOutputTaken(t *testing.T) {
	readError := func(reader io.Reader) error {
		_, err := reader.Read(make([]byte, 1))
		return err
	}
	forms := map[string]func(*sandbox.Attachment) []error{
		"Output": func(a *sandbox.Attachment) []error { return []error{readError(a.Output())} },
		"OutputChunked": func(a *sandbox.Attachment) []error {
			next, stop := iter.Pull2(a.OutputChunked())
			defer stop()
			_, err, _ := next()
			return []error{err}
		},
		"Stdout": func(a *sandbox.Attachment) []error { return []error{readError(a.Stdout())} },
		"Stderr": func(a *sandbox.Attachment) []error { return []error{readError(a.Stderr())} },
		"Streams": func(a *sandbox.Attachment) []error {
			stdout, stderr := a.Streams()
			return []error{readError(stdout), readError(stderr)}
		},
	}
	for first, callFirst := range forms {
		for second, callSecond := range forms {
			t.Run(second+" after "+first, func(t *testing.T) {
				process, _ := newInteractAPI(t, interactConfig{}, exitImmediately(t))
				attachment := mustAttach(t, process)
				callFirst(attachment)

				for _, err := range callSecond(attachment) {
					if !errors.Is(err, sandbox.ErrOutputTaken) {
						t.Fatalf("err = %v, want ErrOutputTaken", err)
					}
				}
			})
		}
	}
}

func TestAttachmentOutputRepeatsNothingAcrossAReconnect(t *testing.T) {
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

	expectRead(t, mustAttach(t, process).Output(), "abc")
}

func TestAttachmentOutputReadAfterLostOutputIsErrOutputLost(t *testing.T) {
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

	data, err := readAllOf(t, mustAttach(t, process).Output())

	if data != "a" || !errors.Is(err, sandbox.ErrOutputLost) {
		t.Fatalf("read = %q, %v; want a, ErrOutputLost", data, err)
	}
}

func TestAttachmentOutputReadEndsWithTheContextError(t *testing.T) {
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

	if _, err := readAllOf(t, attachment.Output()); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
}

func TestAttachmentCloseEndsABlockedOutputRead(t *testing.T) {
	process, _ := newInteractAPI(t, interactConfig{}, acceptInteract(t, func(f *fakeInteract) {
		f.attach()
		f.holdUntilClosed()
	}))
	attachment := mustAttach(t, process)
	result := readAllInBackground(attachment.Output())

	if err := attachment.Close(); err != nil {
		t.Fatal(err)
	}

	if got := receive(t, result); !errors.Is(got.err, io.ErrClosedPipe) {
		t.Fatalf("blocked Read: err = %v, want io.ErrClosedPipe", got.err)
	}
}

type heldBack struct {
	attachment     *sandbox.Attachment
	stdout, stderr io.Reader
	stdoutRead     <-chan readResult
}

// heldBackStdout redials only after a reader received the stderr chunk, so once the second attach frame arrives the stdout reader holds that chunk and waits for it to be read.
func heldBackStdout(t *testing.T) heldBack {
	t.Helper()
	reattached := make(chan struct{}, 1)
	process, _ := newInteractAPI(t, interactConfig{},
		acceptInteract(t, func(f *fakeInteract) {
			f.attach()
			f.chunk("stderr", "bc", 1)
			f.drop()
		}),
		acceptInteract(t, func(f *fakeInteract) {
			f.attach()
			reattached <- struct{}{}
			f.chunk("stdout", "a", 2)
			f.holdUntilClosed()
		}),
	)
	attachment := mustAttach(t, process)
	stdout, stderr := attachment.Streams()
	read := make(chan readResult, 1)
	go func() {
		buffer := make([]byte, 8)
		n, err := stdout.Read(buffer)
		read <- readResult{string(buffer[:n]), err}
	}()
	receive(t, reattached)
	return heldBack{attachment: attachment, stdout: stdout, stderr: stderr, stdoutRead: read}
}

func (h heldBack) expectStdoutStillBlocked(t *testing.T) {
	t.Helper()
	select {
	case got := <-h.stdoutRead:
		t.Fatalf("stdout Read returned while a stderr chunk was unread: %q, %v", got.data, got.err)
	default:
	}
}

func TestAttachmentCloseEndsAStdoutReadHeldBackByAnUnreadStderrChunk(t *testing.T) {
	held := heldBackStdout(t)
	held.expectStdoutStillBlocked(t)

	if err := held.attachment.Close(); err != nil {
		t.Fatal(err)
	}

	if got := receive(t, held.stdoutRead); got.data != "" || !errors.Is(got.err, io.ErrClosedPipe) {
		t.Fatalf("stdout = %q, %v; want empty, io.ErrClosedPipe", got.data, got.err)
	}
	if data, err := readAllOf(t, held.stderr); data != "bc" || !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("stderr = %q, %v; want bc, io.ErrClosedPipe", data, err)
	}
}

func TestAttachmentStreamsHoldBackStdoutUntilTheUnreadStderrChunkIsReadToItsEnd(t *testing.T) {
	held := heldBackStdout(t)
	one := make([]byte, 1)

	if n, err := held.stderr.Read(one); err != nil || string(one[:n]) != "b" {
		t.Fatalf("first stderr Read = %q, %v; want b", one[:n], err)
	}
	held.expectStdoutStillBlocked(t)
	if n, err := held.stderr.Read(one); err != nil || string(one[:n]) != "c" {
		t.Fatalf("second stderr Read = %q, %v; want c", one[:n], err)
	}

	if got := receive(t, held.stdoutRead); got.err != nil || got.data != "a" {
		t.Fatalf("stdout = %q, %v; want a", got.data, got.err)
	}
}

func TestAttachmentStdoutOnAPTYIsErrPTYOutput(t *testing.T) {
	process, _ := newInteractAPI(t, interactConfig{}, acceptInteract(t, func(f *fakeInteract) {
		f.attach()
		f.chunk("pty", "a", 1)
		f.exited(0, "")
	}))
	attachment := mustAttach(t, process)

	_, err := readAllOf(t, attachment.Stdout())

	if !errors.Is(err, sandbox.ErrPTYOutput) {
		t.Fatalf("err = %v, want ErrPTYOutput", err)
	}
	expectWait(t, attachment, sandbox.ProcessExit{})
}

func TestAttachmentStdinClosedTwiceIsNotAnError(t *testing.T) {
	closeStdinSent := make(chan struct{})
	process, _ := newInteractAPI(t, interactConfig{}, acceptInteract(t, func(f *fakeInteract) {
		f.attach()
		f.readFrame()
		close(closeStdinSent)
		f.holdUntilClosed()
	}))
	attachment := mustAttach(t, process)
	stdin := attachment.Stdin()

	for i := range 2 {
		if err := stdin.Close(); err != nil {
			t.Fatalf("Close number %d: %v", i+1, err)
		}
	}
	receive(t, closeStdinSent)
	if err := attachment.Close(); err != nil {
		t.Fatal(err)
	}

	if err := stdin.Close(); err != nil {
		t.Fatalf("Close after the attachment closed: %v", err)
	}
}

func TestAttachmentStderrAloneDiscardsStdout(t *testing.T) {
	process, _ := newInteractAPI(t, interactConfig{}, acceptInteract(t, func(f *fakeInteract) {
		f.attach()
		f.chunk("stdout", "a", 1)
		f.chunk("stderr", "b", 2)
		f.chunk("stdout", "c", 3)
		f.exited(0, "")
	}))
	attachment := mustAttach(t, process)

	expectRead(t, attachment.Stderr(), "b")

	expectWait(t, attachment, sandbox.ProcessExit{})
}

func TestAttachmentStreamsRepeatNothingAcrossAReconnect(t *testing.T) {
	process, _ := newInteractAPI(t, interactConfig{},
		acceptInteract(t, func(f *fakeInteract) {
			f.attach()
			f.chunk("stdout", "a", 1)
			f.chunk("stderr", "b", 2)
			sessionExpired(f)
		}),
		acceptInteract(t, func(f *fakeInteract) {
			f.attach()
			f.chunk("stderr", "b", 2)
			f.chunk("stdout", "c", 3)
			f.exited(0, "")
		}),
	)
	stdout, stderr := mustAttach(t, process).Streams()

	stdoutResult, stderrResult := readAllInBackground(stdout), readAllInBackground(stderr)

	if got := receive(t, stdoutResult); got.err != nil || got.data != "ac" {
		t.Fatalf("stdout = %q, %v; want ac", got.data, got.err)
	}
	if got := receive(t, stderrResult); got.err != nil || got.data != "b" {
		t.Fatalf("stderr = %q, %v; want b", got.data, got.err)
	}
}

func readInPieces(reader io.Reader, size int) (string, error) {
	var data []byte
	buffer := make([]byte, size)
	for {
		n, err := reader.Read(buffer)
		data = append(data, buffer[:n]...)
		if err == io.EOF {
			return string(data), nil
		}
		if err != nil {
			return string(data), err
		}
	}
}

func readInPiecesInBackground(reader io.Reader, size int) <-chan readResult {
	result := make(chan readResult, 1)
	go func() {
		data, err := readInPieces(reader, size)
		result <- readResult{data, err}
	}()
	return result
}

func TestFollowOutputReadInPiecesSmallerThanAChunkLosesAndRepeatsNothing(t *testing.T) {
	process, _ := newInteractAPI(t, interactConfig{}, attachedSession(t,
		chunkStep("stdout", "abc", 1), chunkStep("stderr", "de", 2), exitedStep(0, "")))
	reader := process.FollowOutput(context.Background(), 0)
	t.Cleanup(func() { _ = reader.Close() })

	data, err := readInPieces(reader, 2)

	if err != nil || data != "abcde" {
		t.Fatalf("read = %q, %v; want abcde", data, err)
	}
}

func TestAttachmentOutputReadInPiecesSmallerThanAChunkLosesAndRepeatsNothing(t *testing.T) {
	process, _ := newInteractAPI(t, interactConfig{}, acceptInteract(t, func(f *fakeInteract) {
		f.attach()
		f.chunk("stdout", "abc", 1)
		f.chunk("stderr", "de", 2)
		f.exited(0, "")
	}))

	data, err := readInPieces(mustAttach(t, process).Output(), 2)

	if err != nil || data != "abcde" {
		t.Fatalf("read = %q, %v; want abcde", data, err)
	}
}

func TestAttachmentStreamsReadInPiecesSmallerThanAChunkLoseAndRepeatNothing(t *testing.T) {
	process, _ := newInteractAPI(t, interactConfig{}, acceptInteract(t, func(f *fakeInteract) {
		f.attach()
		f.chunk("stdout", "abc", 1)
		f.chunk("stderr", "de", 2)
		f.chunk("stdout", "fg", 3)
		f.chunk("stderr", "hij", 4)
		f.exited(0, "")
	}))
	stdout, stderr := mustAttach(t, process).Streams()

	stdoutResult, stderrResult := readInPiecesInBackground(stdout, 2), readInPiecesInBackground(stderr, 2)

	if got := receive(t, stdoutResult); got.err != nil || got.data != "abcfg" {
		t.Fatalf("stdout = %q, %v; want abcfg", got.data, got.err)
	}
	if got := receive(t, stderrResult); got.err != nil || got.data != "dehij" {
		t.Fatalf("stderr = %q, %v; want dehij", got.data, got.err)
	}
}

func TestFollowOutputZeroLengthReadReturnsAtOnceAndLosesNothing(t *testing.T) {
	process, server := newInteractAPI(t, interactConfig{}, attachedSession(t, chunkStep("stdout", "a", 1), exitedStep(0, "")))
	reader := process.FollowOutput(context.Background(), 0)
	t.Cleanup(func() { _ = reader.Close() })

	n, err := reader.Read([]byte{})

	if n != 0 || err != nil {
		t.Fatalf("zero-length Read = %d, %v; want 0, nil", n, err)
	}
	if got := server.handshakeCount(); got != 0 {
		t.Fatalf("%d handshakes before the first Read, want 0", got)
	}
	expectRead(t, reader, "a")
}

func zeroLengthReadsFake(t *testing.T) *sandbox.Attachment {
	t.Helper()
	process, _ := newInteractAPI(t, interactConfig{}, acceptInteract(t, func(f *fakeInteract) {
		f.attach()
		f.stdinUntil(1)
		f.chunk("stdout", "a", 1)
		f.chunk("stderr", "b", 2)
		f.exited(0, "")
	}))
	return mustAttach(t, process)
}

func TestAttachmentOutputZeroLengthReadReturnsAtOnceAndLosesNothing(t *testing.T) {
	attachment := zeroLengthReadsFake(t)
	output := attachment.Output()

	n, err := output.Read([]byte{})

	if n != 0 || err != nil {
		t.Fatalf("zero-length Read = %d, %v; want 0, nil", n, err)
	}
	if _, err := attachment.Stdin().Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	expectRead(t, output, "ab")
}

func TestAttachmentStreamsZeroLengthReadsReturnAtOnceAndLoseNothing(t *testing.T) {
	attachment := zeroLengthReadsFake(t)
	stdout, stderr := attachment.Streams()

	for name, reader := range map[string]io.Reader{"stdout": stdout, "stderr": stderr} {
		if n, err := reader.Read([]byte{}); n != 0 || err != nil {
			t.Fatalf("zero-length %s Read = %d, %v; want 0, nil", name, n, err)
		}
	}
	if _, err := attachment.Stdin().Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	stdoutResult, stderrResult := readAllInBackground(stdout), readAllInBackground(stderr)

	if got := receive(t, stdoutResult); got.err != nil || got.data != "a" {
		t.Fatalf("stdout = %q, %v; want a", got.data, got.err)
	}
	if got := receive(t, stderrResult); got.err != nil || got.data != "b" {
		t.Fatalf("stderr = %q, %v; want b", got.data, got.err)
	}
}

func TestFollowOutputOfStderrOfAPTYProcessIsErrPTYOutput(t *testing.T) {
	process, _ := newInteractAPI(t, interactConfig{}, attachedSession(t, chunkStep("pty", "a", 1), holdStep))
	reader := process.FollowOutput(context.Background(), 0, sandbox.OutputStreamStderr)
	t.Cleanup(func() { _ = reader.Close() })

	_, err := readAllOf(t, reader)

	if !errors.Is(err, sandbox.ErrPTYOutput) {
		t.Fatalf("err = %v, want ErrPTYOutput", err)
	}
}

func TestAttachmentStreamsOnAPTYAreErrPTYOutput(t *testing.T) {
	process, _ := newInteractAPI(t, interactConfig{}, acceptInteract(t, func(f *fakeInteract) {
		f.attach()
		f.chunk("pty", "a", 1)
		f.exited(0, "")
	}))
	attachment := mustAttach(t, process)
	stdout, stderr := attachment.Streams()

	for name, reader := range map[string]io.Reader{"stdout": stdout, "stderr": stderr} {
		if _, err := reader.Read(make([]byte, 1)); !errors.Is(err, sandbox.ErrPTYOutput) {
			t.Fatalf("%s err = %v, want ErrPTYOutput", name, err)
		}
	}
	expectWait(t, attachment, sandbox.ProcessExit{})
}

func TestFollowOutputResumesAfterADropFromTheLastChunkWithoutRepeats(t *testing.T) {
	positions := make(chan string, 2)
	record := func(f *fakeInteract) {
		_, from := f.attach()
		positions <- from
	}
	process, _ := newInteractAPI(t, fastConfig(),
		acceptInteract(t, func(f *fakeInteract) {
			record(f)
			f.chunk("stdout", "a", 1)
			f.chunk("stdout", "b", 2)
			f.drop()
		}),
		acceptInteract(t, func(f *fakeInteract) {
			record(f)
			f.chunk("stdout", "b", 2)
			f.chunk("stdout", "c", 3)
			f.exited(0, "")
		}))
	reader := process.FollowOutput(context.Background(), 0)
	t.Cleanup(func() { _ = reader.Close() })

	expectRead(t, reader, "abc")

	if first, second := receive(t, positions), receive(t, positions); first != "" || second != "2" {
		t.Fatalf("resume_from values = %q, %q; want none, then 2", first, second)
	}
}

func TestFollowOutputReadAfterRetentionPassedItsPositionIsErrOutputLost(t *testing.T) {
	process, _ := newInteractAPI(t, fastConfig(),
		attachedSession(t, chunkStep("stdout", "a", 1), dropStep),
		attachedSession(t, func(f *fakeInteract) { f.retention(9) }, holdStep))
	reader := process.FollowOutput(context.Background(), 0)
	t.Cleanup(func() { _ = reader.Close() })

	data, err := readAllOf(t, reader)

	if data != "a" || !errors.Is(err, sandbox.ErrOutputLost) {
		t.Fatalf("read = %q, %v; want a, ErrOutputLost", data, err)
	}
}

func TestFollowOutputFromTheStartIgnoresRetentionOnItsFirstConnection(t *testing.T) {
	process, _ := newInteractAPI(t, interactConfig{}, attachedSession(t,
		func(f *fakeInteract) { f.retention(9) }, chunkStep("stdout", "a", 10), exitedStep(0, "")))
	reader := process.FollowOutput(context.Background(), 0)
	t.Cleanup(func() { _ = reader.Close() })

	expectRead(t, reader, "a")
}

func TestFollowOutputFollowingPastDiscardedOldOutputDoesNotFail(t *testing.T) {
	process, _ := newInteractAPI(t, fastConfig(),
		attachedSession(t, chunkStep("stdout", "a", 10), dropStep),
		attachedSession(t, func(f *fakeInteract) { f.retention(4) }, chunkStep("stdout", "b", 11), exitedStep(0, "")))
	reader := process.FollowOutput(context.Background(), 0)
	t.Cleanup(func() { _ = reader.Close() })

	expectRead(t, reader, "ab")
}

func TestFollowOutputReadsManyTinyChunks(t *testing.T) {
	const chunks = 10000
	process, _ := newInteractAPI(t, interactConfig{}, acceptInteract(t, func(f *fakeInteract) {
		f.attach()
		for i := 1; i <= chunks; i++ {
			f.chunk("stdout", "a", i)
		}
		f.exited(0, "")
	}))
	reader := process.FollowOutput(context.Background(), 0)
	t.Cleanup(func() { _ = reader.Close() })

	expectRead(t, reader, strings.Repeat("a", chunks))
}

func TestFollowOutputLongFollowWhoseOldOutputAgesOutDoesNotFail(t *testing.T) {
	process, _ := newInteractAPI(t, interactConfig{}, attachedSession(t,
		chunkStep("stdout", "a", 1), chunkStep("stdout", "b", 2), chunkStep("stdout", "c", 3),
		func(f *fakeInteract) { f.retention(2) }, chunkStep("stdout", "d", 4), exitedStep(0, "")))
	reader := process.FollowOutput(context.Background(), 0)
	t.Cleanup(func() { _ = reader.Close() })

	expectRead(t, reader, "abcd")
}

func TestFollowOutputDropsAReplayedChunkAtOrBelowItsPosition(t *testing.T) {
	process, _ := newInteractAPI(t, fastConfig(),
		attachedSession(t, chunkStep("stdout", "a", 3), dropStep),
		attachedSession(t, chunkStep("stdout", "a", 3), chunkStep("stdout", "b", 4), exitedStep(0, "")))
	reader := process.FollowOutput(context.Background(), 0)
	t.Cleanup(func() { _ = reader.Close() })

	expectRead(t, reader, "ab")
}

func TestFollowOutputStartsAfterTheGivenPosition(t *testing.T) {
	positions := make(chan string, 1)
	process, _ := newInteractAPI(t, interactConfig{}, acceptInteract(t, func(f *fakeInteract) {
		_, from := f.attach()
		positions <- from
		f.chunk("stdout", "b", 8)
		f.exited(0, "")
	}))
	reader := process.FollowOutput(context.Background(), 7)
	t.Cleanup(func() { _ = reader.Close() })

	expectRead(t, reader, "b")

	if got := receive(t, positions); got != "7" {
		t.Fatalf("resume_from = %q, want 7", got)
	}
}

func TestFollowOutputOfStdoutAndStderrReadsBothInOrder(t *testing.T) {
	process, _ := mixedOutputProcess(t)
	reader := process.FollowOutput(context.Background(), 0, sandbox.OutputStreamStdout, sandbox.OutputStreamStderr)
	t.Cleanup(func() { _ = reader.Close() })

	expectRead(t, reader, "ab")
}

func TestFollowOutputOfThePTYStreamReadsAPTYProcess(t *testing.T) {
	process, _ := newInteractAPI(t, interactConfig{}, attachedSession(t, chunkStep("pty", "a", 1), exitedStep(0, "")))
	reader := process.FollowOutput(context.Background(), 0, sandbox.OutputStreamPTY)
	t.Cleanup(func() { _ = reader.Close() })

	expectRead(t, reader, "a")
}

func TestFollowOutputIsErrNotSupportedWhereInteractIsNotServed(t *testing.T) {
	features := strings.Replace(sliceFeaturesJSON, `"process.interact":{"served":true}`, `"process.interact":{"served":false}`, 1)
	process, server := newInteractAPI(t, interactConfig{features: features})
	reader := process.FollowOutput(context.Background(), 0)
	t.Cleanup(func() { _ = reader.Close() })

	_, err := readAllOf(t, reader)

	if !errors.Is(err, sandbox.ErrNotSupported) {
		t.Fatalf("err = %v, want ErrNotSupported", err)
	}
	if got := server.handshakeCount(); got != 0 {
		t.Fatalf("%d handshakes, want 0", got)
	}
}

func TestFollowOutputFromAPositionIsErrNotSupportedWhereResumeIsUnsupported(t *testing.T) {
	features := strings.Replace(sliceFeaturesJSON, `"process.interact":{"served":true}`, `"process.interact":{"served":true,"resume":"unsupported"}`, 1)
	process, server := newInteractAPI(t, interactConfig{features: features})
	reader := process.FollowOutput(context.Background(), 3)
	t.Cleanup(func() { _ = reader.Close() })

	_, err := readAllOf(t, reader)

	if !errors.Is(err, sandbox.ErrNotSupported) {
		t.Fatalf("err = %v, want ErrNotSupported", err)
	}
	if got := server.handshakeCount(); got != 0 {
		t.Fatalf("%d handshakes, want 0", got)
	}
}

func TestFollowOutputFailureFrameEndsTheFollowWithItsError(t *testing.T) {
	process, server := newInteractAPI(t, interactConfig{}, attachedSession(t,
		chunkStep("stdout", "a", 1), failureStep("unavailable", "", "down")))
	reader := process.FollowOutput(context.Background(), 0)
	t.Cleanup(func() { _ = reader.Close() })

	data, err := readAllOf(t, reader)

	var apiErr *sandbox.Error
	if data != "a" || !errors.As(err, &apiErr) || !errors.Is(err, sandbox.ErrUnavailable) {
		t.Fatalf("read = %q, %v; want a and the failure frame's *Error", data, err)
	}
	if got := server.handshakeCount(); got != 1 {
		t.Fatalf("%d handshakes, want 1", got)
	}
}

func TestFollowOutputRetriesAFailedDialOnce(t *testing.T) {
	process, server := newInteractAPI(t, fastConfig(), refusedHandshake(),
		attachedSession(t, chunkStep("stdout", "a", 1), exitedStep(0, "")))
	reader := process.FollowOutput(context.Background(), 0)
	t.Cleanup(func() { _ = reader.Close() })

	expectRead(t, reader, "a")

	if got := server.handshakeCount(); got != 2 {
		t.Fatalf("%d handshakes, want 2", got)
	}
}

func TestFollowOutputSecondFailedDialEndsTheFollowWithItsError(t *testing.T) {
	process, server := newInteractAPI(t, fastConfig(), refusedHandshake(), refusedHandshake())
	reader := process.FollowOutput(context.Background(), 0)
	t.Cleanup(func() { _ = reader.Close() })

	_, err := readAllOf(t, reader)

	if err == nil || !strings.Contains(err.Error(), "2 dials failed") || !strings.Contains(err.Error(), "503") {
		t.Fatalf("err = %v, want the error of the second dial", err)
	}
	if got := server.handshakeCount(); got != 2 {
		t.Fatalf("%d handshakes, want 2", got)
	}
}

func TestFollowOutputSurvivesRepeatedDropsOfHealthyConnections(t *testing.T) {
	process, server := newInteractAPI(t, fastConfig(),
		attachedSession(t, chunkStep("stdout", "a", 1), dropStep),
		attachedSession(t, chunkStep("stdout", "b", 2), dropStep),
		attachedSession(t, chunkStep("stdout", "c", 3), exitedStep(0, "")))
	reader := process.FollowOutput(context.Background(), 0)
	t.Cleanup(func() { _ = reader.Close() })

	expectRead(t, reader, "abc")

	if got := server.handshakeCount(); got != 3 {
		t.Fatalf("%d handshakes, want 3", got)
	}
}

func TestFollowOutputDropThenTwoFailedRedialsIsTheError(t *testing.T) {
	process, server := newInteractAPI(t, fastConfig(),
		attachedSession(t, chunkStep("stdout", "a", 1), dropStep), refusedHandshake(), refusedHandshake())
	reader := process.FollowOutput(context.Background(), 0)
	t.Cleanup(func() { _ = reader.Close() })

	data, err := readAllOf(t, reader)

	if data != "a" || err == nil || !strings.Contains(err.Error(), "2 dials failed") {
		t.Fatalf("read = %q, %v; want a and the error of the last dial", data, err)
	}
	if got := server.handshakeCount(); got != 3 {
		t.Fatalf("%d handshakes, want 3", got)
	}
}

func TestFollowOutputWithRetriesDisabledDialsOnce(t *testing.T) {
	retries := sandbox.WithClientRetryPolicy(sandbox.RetryPolicy{MaxAttempts: 1, MaxDelay: time.Hour})
	process, server := newInteractAPI(t, interactConfig{clientOptions: []sandbox.CloudOption{retries}}, refusedHandshake())
	reader := process.FollowOutput(context.Background(), 0)
	t.Cleanup(func() { _ = reader.Close() })

	if _, err := readAllOf(t, reader); err == nil {
		t.Fatal("err = nil, want the dial's error")
	}

	if got := server.handshakeCount(); got != 1 {
		t.Fatalf("%d handshakes, want 1", got)
	}
}

func TestFollowOutputChunkResetsTheFailedDialCount(t *testing.T) {
	process, server := newInteractAPI(t, fastConfig(),
		refusedHandshake(),
		acceptInteract(t, func(f *fakeInteract) {
			f.attach()
			f.chunk("stdout", "a", 1)
			f.drop()
		}),
		refusedHandshake(),
		acceptInteract(t, func(f *fakeInteract) {
			f.attach()
			f.chunk("stdout", "a", 1)
			f.chunk("stdout", "b", 2)
			f.exited(0, "")
		}),
	)
	reader := process.FollowOutput(context.Background(), 0)
	t.Cleanup(func() { _ = reader.Close() })

	expectRead(t, reader, "ab")

	if got := server.handshakeCount(); got != 4 {
		t.Fatalf("%d handshakes, want 4", got)
	}
}
