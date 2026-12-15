package sandbox

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"iter"
	"net/http"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/coder/websocket"

	"github.com/docker/sandbox-sdk/go/internal/wire"
)

const (
	stdinBufferBytes      = 64 << 10
	closeHandshakeTimeout = time.Second
	maxBackoffDoublings   = 30
)

type attachOptions struct {
	resumeFrom     uint64
	resume         bool
	maxFailedDials int
}

// AttachOption is accepted by Process.Attach and Process.AttachConsole.
type AttachOption func(*attachOptions)

// WithAttachResumeFrom starts output after streamSequence instead of replaying from the beginning.
func WithAttachResumeFrom(streamSequence uint64) AttachOption {
	return func(o *attachOptions) { o.resumeFrom, o.resume = streamSequence, true }
}

// Attachment is a duplex WebSocket stream to a process with automatic reconnect.
// Output is consumed once via one of OutputChunked, Output, Stdout, Stderr, or Streams.
type Attachment struct {
	process        *Process
	maxFailedDials int
	cancel         context.CancelCauseFunc
	chunks         chan ProcessOutputChunk
	done           chan struct{}
	output         attachmentOutput

	// Owned by the goroutine that dials and reads, once Attach has returned.
	failures   int
	lastErr    error
	cursor     uint64
	positioned bool
	received   bool
	deliveries int

	mu         sync.Mutex
	changed    chan struct{}
	stdin      [][]byte
	stdinBytes int
	closeStdin bool
	closeSent  bool
	size       *ProcessTerminalSize
	sizeSent   bool
	closed     bool
	finished   bool
	conn       *interactConn
	exit       *ProcessExit
	err        error
}

// Attach opens an interactive WebSocket attachment to the process; ctx bounds the attachment and its reconnects.
func (p *Process) Attach(ctx context.Context, opts ...AttachOption) (*Attachment, error) {
	o := attachOptions{maxFailedDials: p.sandbox.client.tr.retry.MaxAttempts}
	for _, opt := range opts {
		opt(&o)
	}
	return p.attach(ctx, o)
}

func (p *Process) attach(ctx context.Context, o attachOptions) (*Attachment, error) {
	features := p.sandbox.client.features
	if err := features.require(ctx, "process.interact"); err != nil {
		return nil, err
	}
	if o.resume {
		if err := features.requireResume(ctx, "process.interact"); err != nil {
			return nil, err
		}
	}
	attachCtx, cancel := context.WithCancelCause(ctx)
	a := &Attachment{
		process: p, maxFailedDials: o.maxFailedDials, cancel: cancel,
		chunks: make(chan ProcessOutputChunk), done: make(chan struct{}), changed: make(chan struct{}),
		cursor: o.resumeFrom, positioned: o.resume, received: o.resume,
	}
	conn, err := a.connect(attachCtx, true, false)
	if err != nil {
		cancel(nil)
		return nil, err
	}
	a.conn = conn
	go a.run(attachCtx, conn)
	return a, nil
}

func (a *Attachment) endCause(ctx context.Context) error {
	if cause := context.Cause(ctx); cause != nil {
		return cause
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed {
		return io.ErrClosedPipe
	}
	return nil
}

func (a *Attachment) endCauseOr(ctx context.Context, err error) error {
	if cause := a.endCause(ctx); cause != nil {
		return cause
	}
	return err
}

func backoff(policy RetryPolicy, failures int) time.Duration {
	delay := policy.Delay
	for i := 0; i < min(failures, maxBackoffDoublings) && delay < policy.MaxDelay; i++ {
		delay *= 2
	}
	return min(delay, policy.MaxDelay)
}

// connect dials until a connection is attached or the failed dials are exhausted.
// A token that cannot be obtained on the very first dial of Attach is Attach's error; on a reconnect it is a failed dial.
func (a *Attachment) connect(ctx context.Context, first, immediate bool) (*interactConn, error) {
	retry := a.process.sandbox.client.tr.retry
	dials := 0
	for {
		if a.failures >= a.maxFailedDials {
			return nil, fmt.Errorf("sandbox: attach to process %s: %d dials failed: %w", a.process.id, a.failures, a.lastErr)
		}
		if (!first || dials > 0) && !immediate {
			if err := sleep(ctx, backoff(retry, max(a.failures-1, 0))); err != nil {
				return nil, a.endCauseOr(ctx, err)
			}
		}
		immediate = false
		conn, err := a.process.dialInteract(ctx, a.cursor, a.positioned)
		if err == nil {
			return conn, nil
		}
		if cause := a.endCause(ctx); cause != nil {
			return nil, cause
		}
		if err := a.classifyDialError(ctx, err, first && dials == 0); err != nil {
			return nil, err
		}
		dials++
	}
}

// classifyDialError counts a failed dial and returns nil, or returns the error that ends the attachment.
func (a *Attachment) classifyDialError(ctx context.Context, err error, firstDial bool) error {
	var token *tokenError
	var handshake *handshakeError
	switch {
	case errors.As(err, &token):
		if firstDial {
			return err
		}
	case errors.As(err, &handshake):
		if handshake.answered {
			if errRead := a.process.Refresh(ctx); errRead != nil {
				return a.endCauseOr(ctx, errRead)
			}
		}
	default:
		return err
	}
	a.failures++
	a.lastErr = err
	return nil
}

type serveOutcome struct {
	exit      *ProcessExit
	err       error
	reconnect bool
	expired   bool
	cause     error
}

func (a *Attachment) run(ctx context.Context, conn *interactConn) {
	tr := a.process.sandbox.client.tr
	threshold := max(tr.retry.MaxDelay, tr.attachIdleTimeout)
	var outcome serveOutcome
	for {
		dialedAt, deliveriesBefore := time.Now(), a.deliveries
		outcome = a.serve(ctx, conn)
		if !outcome.reconnect {
			break
		}
		healthy := a.deliveries != deliveriesBefore ||
			(threshold > 0 && time.Since(dialedAt) >= threshold && !errors.Is(outcome.cause, errIdleConnection))
		if healthy {
			a.failures = 0
		} else {
			a.failures++
			a.lastErr = outcome.cause
		}
		a.positioned = true
		next, err := a.connect(ctx, false, outcome.expired && healthy)
		if err != nil {
			outcome = serveOutcome{err: err}
			break
		}
		conn = next
	}
	a.finish(outcome)
}

func (a *Attachment) finish(outcome serveOutcome) {
	a.record(outcome)
	close(a.chunks)
	close(a.done)
	a.cancel(nil)
}

func (a *Attachment) record(outcome serveOutcome) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.exit, a.err = outcome.exit, outcome.err
	a.finished = true
	a.signalLocked()
}

func (a *Attachment) serve(ctx context.Context, conn *interactConn) serveOutcome {
	a.mu.Lock()
	a.conn = conn
	a.sizeSent = false
	a.closeSent = false
	a.signalLocked()
	a.mu.Unlock()

	connCtx, stop := context.WithCancel(ctx)
	writerDone := make(chan struct{})
	go func() {
		defer close(writerDone)
		a.write(connCtx, conn)
	}()
	outcome := a.read(ctx, conn)
	stop()
	_ = conn.ws.CloseNow()
	<-writerDone

	a.forgetConn()
	return outcome
}

func (a *Attachment) forgetConn() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.conn = nil
}

var (
	errEndedWithoutOutput = errors.New("sandbox: interact connection ended without output")
	errIdleConnection     = errors.New("sandbox: interact connection went silent")
)

// readFrame reads the next frame; a connection that sends nothing for the idle timeout is given up on, since the server's heartbeats keep a live one talking.
func (a *Attachment) readFrame(ctx context.Context, conn *interactConn) (websocket.MessageType, []byte, error) {
	idle := a.process.sandbox.client.tr.attachIdleTimeout
	if idle <= 0 {
		kind, data, err := conn.ws.Read(ctx)
		return kind, data, endedWithoutOutput(err)
	}
	readCtx, cancel := context.WithTimeout(ctx, idle)
	defer cancel()
	kind, data, err := conn.ws.Read(readCtx)
	if err != nil && ctx.Err() == nil && errors.Is(readCtx.Err(), context.DeadlineExceeded) {
		return kind, data, errIdleConnection
	}
	return kind, data, endedWithoutOutput(err)
}

func endedWithoutOutput(err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("%w: %v", errEndedWithoutOutput, err)
}

func (a *Attachment) read(ctx context.Context, conn *interactConn) serveOutcome {
	resumed := a.positioned
	for {
		kind, data, err := a.readFrame(ctx, conn)
		if err != nil {
			if cause := a.endCause(ctx); cause != nil {
				return serveOutcome{err: cause}
			}
			return serveOutcome{reconnect: true, cause: err}
		}
		if kind != websocket.MessageText {
			return serveOutcome{err: errors.New("sandbox: interact server sent a binary frame")}
		}
		var frame serverFrame
		if err := json.Unmarshal(data, &frame); err != nil {
			return serveOutcome{err: fmt.Errorf("sandbox: decode interact frame: %w", err)}
		}
		switch {
		case frame.Chunk != nil:
			if outcome := a.deliver(ctx, frame.Chunk); outcome != nil {
				return *outcome
			}
		case frame.Exited != nil:
			return serveOutcome{exit: &ProcessExit{ExitCode: int(frame.Exited.ExitCode), Reason: valueOf(frame.Exited.Reason)}}
		case frame.Retention != nil:
			oldest, err := strconv.ParseUint(frame.Retention.OldestAvailableCursor, 10, 64)
			if err != nil {
				return serveOutcome{err: fmt.Errorf("sandbox: decode interact frame: %w", err)}
			}
			if resumed && oldest > a.cursor {
				return serveOutcome{err: fmt.Errorf("%w: output before sequence %d is no longer retained", ErrOutputLost, oldest)}
			}
			if !a.positioned {
				a.cursor, a.positioned = oldest, true
			}
		case frame.Code != "":
			return a.failure(conn, frame, resumed)
		}
	}
}

// deliver hands a chunk to the reader, dropping a replayed one; it returns an outcome when the attachment ended or the frame is invalid.
func (a *Attachment) deliver(ctx context.Context, wireChunk *wire.ProcessOutputChunk) *serveOutcome {
	sequence, err := strconv.ParseUint(wireChunk.StreamSequence, 10, 64)
	if err != nil {
		return &serveOutcome{err: fmt.Errorf("sandbox: decode interact frame: %w", err)}
	}
	if a.received && sequence <= a.cursor {
		return nil
	}
	chunk := ProcessOutputChunk{Stream: OutputStream(wireChunk.Stream), Data: wireChunk.Data, StreamSequence: sequence}
	select {
	case a.chunks <- chunk:
	case <-ctx.Done():
		return &serveOutcome{err: context.Cause(ctx)}
	}
	a.cursor, a.positioned, a.received = sequence, true, true
	a.failures = 0
	a.deliveries++
	return nil
}

func (a *Attachment) failure(conn *interactConn, frame serverFrame, resumed bool) serveOutcome {
	code := ErrorCode(frame.Code)
	failure := &Error{Method: http.MethodGet, Path: conn.path, Code: code, Details: errorDetailsOf(frame.Details), Message: frame.Message, RequestID: conn.requestID}
	if code == ErrorCodeDeadlineExceeded && failure.Details.Reason == "SESSION_EXPIRED" {
		return serveOutcome{reconnect: true, expired: true, cause: failure}
	}
	if code == ErrorCodeFailedPrecondition && resumed {
		return serveOutcome{err: fmt.Errorf("%w: %w", ErrOutputLost, failure)}
	}
	return serveOutcome{err: failure}
}

func (a *Attachment) signalLocked() {
	close(a.changed)
	a.changed = make(chan struct{})
}

func (a *Attachment) nextFrameLocked() (*clientFrame, func()) {
	switch {
	case a.size != nil && !a.sizeSent:
		sent := a.size
		frame := &clientFrame{Resize: &wire.ProcessTerminalSize{Rows: int64(sent.Rows), Cols: int64(sent.Cols)}}
		return frame, func() {
			if a.size == sent {
				a.sizeSent = true
			}
		}
	case len(a.stdin) > 0:
		piece := a.stdin[0]
		return &clientFrame{Stdin: piece}, func() {
			a.stdin = a.stdin[1:]
			a.stdinBytes -= len(piece)
		}
	case a.closeStdin && !a.closeSent:
		return &clientFrame{CloseStdin: true}, func() { a.closeSent = true }
	}
	return nil, nil
}

func (a *Attachment) write(ctx context.Context, conn *interactConn) {
	for {
		a.mu.Lock()
		frame, markSent := a.nextFrameLocked()
		changed := a.changed
		a.mu.Unlock()
		if frame == nil {
			select {
			case <-changed:
			case <-ctx.Done():
				return
			}
			continue
		}
		if err := conn.send(ctx, *frame); err != nil {
			return
		}
		a.mu.Lock()
		markSent()
		a.signalLocked()
		a.mu.Unlock()
	}
}

// unusableLocked returns why the attachment takes no more input, or nil while it does.
func (a *Attachment) unusableLocked() error {
	switch {
	case a.closed:
		return io.ErrClosedPipe
	case a.finished && a.err != nil:
		return a.err
	case a.finished:
		return io.ErrClosedPipe
	}
	return nil
}

// writeStdin queues stdin and returns once all of p is queued; it blocks while 64 KiB of stdin waits to be sent, until frames are sent, the context ends or Close is called.
func (a *Attachment) writeStdin(p []byte) (int, error) {
	written := 0
	for written < len(p) {
		a.mu.Lock()
		if err := a.unusableLocked(); err != nil {
			a.mu.Unlock()
			return written, err
		}
		if a.closeStdin {
			a.mu.Unlock()
			return written, io.ErrClosedPipe
		}
		if room := stdinBufferBytes - a.stdinBytes; room > 0 {
			n := min(room, len(p)-written)
			a.stdin = append(a.stdin, slices.Clone(p[written:written+n]))
			a.stdinBytes += n
			written += n
			a.signalLocked()
			a.mu.Unlock()
			continue
		}
		changed := a.changed
		a.mu.Unlock()
		select {
		case <-changed:
		case <-a.done:
		}
	}
	return written, nil
}

// endStdin sends close_stdin after the stdin written before it, and again after every reconnect; once stdin is ended, a later call does nothing, even after the attachment ended.
func (a *Attachment) endStdin() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closeStdin {
		return nil
	}
	if err := a.unusableLocked(); err != nil {
		return err
	}
	a.closeStdin = true
	a.signalLocked()
	return nil
}

// Stdin returns a writer for the process's standard input (buffers up to 64 KiB); Close sends close_stdin.
func (a *Attachment) Stdin() io.WriteCloser { return attachmentStdin{attachment: a} }

type attachmentStdin struct{ attachment *Attachment }

func (s attachmentStdin) Write(p []byte) (int, error) { return s.attachment.writeStdin(p) }

func (s attachmentStdin) Close() error { return s.attachment.endStdin() }

// Resize sends a terminal resize frame.
func (a *Attachment) Resize(size ProcessTerminalSize) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := a.unusableLocked(); err != nil {
		return err
	}
	a.size = &size
	a.sizeSent = false
	a.signalLocked()
	return nil
}

// OutputChunked yields output chunks in order until process exit or error.
func (a *Attachment) OutputChunked() iter.Seq2[ProcessOutputChunk, error] {
	taken := a.output.take(outputChunked)
	return func(yield func(ProcessOutputChunk, error) bool) {
		if taken != nil {
			yield(ProcessOutputChunk{}, taken)
			return
		}
		for chunk := range a.chunks {
			if !yield(chunk, nil) {
				return
			}
		}
		<-a.done
		a.mu.Lock()
		err := a.err
		a.mu.Unlock()
		if err != nil {
			yield(ProcessOutputChunk{}, err)
		}
	}
}

// Wait discards any unread output and returns the process exit.
func (a *Attachment) Wait() (ProcessExit, error) {
	for range a.chunks {
	}
	<-a.done
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.exit != nil {
		return *a.exit, nil
	}
	return ProcessExit{}, a.err
}

// Close detaches from the process without stopping it.
func (a *Attachment) Close() error {
	a.mu.Lock()
	if a.closed {
		a.mu.Unlock()
		<-a.done
		return nil
	}
	a.closed = true
	conn := a.conn
	a.signalLocked()
	a.mu.Unlock()
	if conn != nil {
		closing := make(chan struct{})
		go func() {
			defer close(closing)
			_ = conn.ws.Close(websocket.StatusNormalClosure, "")
		}()
		select {
		case <-closing:
		case <-time.After(closeHandshakeTimeout):
			_ = conn.ws.CloseNow()
		}
	}
	a.cancel(io.ErrClosedPipe)
	<-a.done
	return nil
}
