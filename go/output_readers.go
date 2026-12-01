package sandbox

import (
	"context"
	"errors"
	"io"
	"iter"
	"slices"
	"sync"
	"sync/atomic"
)

const followerFailedDials = 2

// FollowOutput reads the output of the process after the chunk whose stream sequence is from (0 starts from the beginning) over the interact WebSocket until the process has exited; Read then returns io.EOF.
// Without streams it reads every stream in the order received; with streams it keeps only those. The output of a process on a pseudo-terminal is the pty stream: a reader that does not keep it fails with ErrPTYOutput at its first chunk.
// Otherwise Read returns the error that ended the follow: ErrNotSupported where the deployment does not serve process.interact, or its resume when from is above 0, ErrOutputLost, the *Error of a failure frame, the error of a dial that failed again after one retry, or the context's. Close ends the connection with a normal closure, and a later Read returns io.ErrClosedPipe. Close it unless it was read to the end: an abandoned reader keeps its connection open.
// The reader reports no position: ReadOutput returns where the output it read ends.
func (p *Process) FollowOutput(ctx context.Context, from uint64, streams ...OutputStream) io.ReadCloser {
	ctx, cancel := context.WithCancelCause(ctx)
	r := &processOutputReader{ctx: ctx, cancel: cancel, streams: streams}
	r.next, r.stop = iter.Pull2(r.chunks(p, from))
	return r
}

// follow attaches to the output after from without writing to the process; a failed dial or a lost connection is dialled again once.
func (p *Process) follow(ctx context.Context, from uint64) (*Attachment, error) {
	return p.attach(ctx, attachOptions{
		resumeFrom: from, resume: from > 0,
		maxFailedDials: min(followerFailedDials, p.sandbox.client.tr.retry.MaxAttempts),
	})
}

type processOutputReader struct {
	ctx      context.Context
	cancel   context.CancelCauseFunc
	streams  []OutputStream
	follower atomic.Pointer[Attachment]

	mu      sync.Mutex
	next    func() (ProcessOutputChunk, error, bool)
	stop    func()
	pending []byte
	err     error
}

func (r *processOutputReader) chunks(p *Process, from uint64) iter.Seq2[ProcessOutputChunk, error] {
	return func(yield func(ProcessOutputChunk, error) bool) {
		follower, err := p.follow(r.ctx, from)
		if err != nil {
			yield(ProcessOutputChunk{}, err)
			return
		}
		r.follower.Store(follower)
		defer func() { _ = follower.Close() }()
		for chunk, err := range follower.OutputChunked() {
			if !yield(chunk, err) {
				return
			}
		}
	}
}

func (r *processOutputReader) Read(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for len(r.pending) == 0 {
		if r.err != nil {
			return 0, r.err
		}
		r.pending, r.err = r.nextData()
		if r.err != nil {
			r.release()
		}
	}
	n := copy(b, r.pending)
	r.pending = r.pending[n:]
	return n, nil
}

func (r *processOutputReader) nextData() ([]byte, error) {
	chunk, err, more := r.next()
	switch {
	case !more:
		return nil, io.EOF
	case err != nil && errors.Is(context.Cause(r.ctx), io.ErrClosedPipe):
		return nil, io.ErrClosedPipe
	case err != nil:
		return nil, err
	case r.keeps(chunk.Stream):
		return chunk.Data, nil
	case chunk.Stream == OutputStreamPTY:
		return nil, ErrPTYOutput
	}
	return nil, nil
}

func (r *processOutputReader) keeps(stream OutputStream) bool {
	return len(r.streams) == 0 || slices.Contains(r.streams, stream)
}

func (r *processOutputReader) release() {
	r.stop()
	r.cancel(nil)
}

// Close ends the follow with a normal closure and releases the reader.
func (r *processOutputReader) Close() error {
	if follower := r.follower.Load(); follower != nil {
		_ = follower.Close()
	}
	r.cancel(io.ErrClosedPipe)
	r.mu.Lock()
	defer r.mu.Unlock()
	r.release()
	r.pending, r.err = nil, io.ErrClosedPipe
	return nil
}

// Output reads the output of the attachment, every stream in the order received, and returns io.EOF after the exit; otherwise Read returns the error that ended the attachment, io.ErrClosedPipe after Close.
// The output of an attachment is read once, through one of OutputChunked, Output, Stdout, Stderr or Streams: the first call fixes the form, and the reader or iteration of any later call fails with ErrOutputTaken, whatever was read.
// A reader holds no stream sequence: a caller that resumes uses OutputChunked and ResumeFrom.
func (a *Attachment) Output() io.Reader {
	return &attachmentReader{attachment: a, err: a.output.take(outputMerged)}
}

// Stdout reads only the stdout stream of the attachment and discards stderr; to read both, use Streams. Calling it fixes the form of the output (see Output).
// On a pseudo-terminal, Read fails with ErrPTYOutput at the first pty chunk.
func (a *Attachment) Stdout() io.Reader {
	return a.streamReader(OutputStreamStdout, a.output.take(outputStdout))
}

// Stderr reads only the stderr stream of the attachment and discards stdout; to read both, use Streams. It follows the rules of Stdout.
func (a *Attachment) Stderr() io.Reader {
	return a.streamReader(OutputStreamStderr, a.output.take(outputStderr))
}

// Streams returns a reader of the stdout stream and one of the stderr stream, for a caller that wants both. Read them concurrently: each holds at most one chunk, and an unread one holds the other stream back.
// Calling it fixes the form of the output (see Output). On a pseudo-terminal, both fail with ErrPTYOutput at the first pty chunk.
func (a *Attachment) Streams() (stdout, stderr io.Reader) {
	taken := a.output.take(outputStreams)
	return a.streamReader(OutputStreamStdout, taken), a.streamReader(OutputStreamStderr, taken)
}

func (a *Attachment) streamReader(stream OutputStream, taken error) io.Reader {
	return &attachmentStreamReader{attachment: a, stream: stream, err: taken}
}

// outputErr waits for the end of the attachment and returns why its output ended: io.EOF after the exit.
func (a *Attachment) outputErr() error {
	<-a.done
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.err != nil {
		return a.err
	}
	return io.EOF
}

type attachmentReader struct {
	attachment *Attachment
	pending    []byte
	err        error
}

func (r *attachmentReader) Read(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	for len(r.pending) == 0 {
		if r.err != nil {
			return 0, r.err
		}
		chunk, ok := <-r.attachment.chunks
		if !ok {
			r.err = r.attachment.outputErr()
		}
		r.pending = chunk.Data
	}
	n := copy(b, r.pending)
	r.pending = r.pending[n:]
	return n, nil
}

type attachmentStreamReader struct {
	attachment *Attachment
	stream     OutputStream
	err        error
}

func (r *attachmentStreamReader) Read(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	if r.err != nil {
		return 0, r.err
	}
	return r.attachment.readStream(r.stream, b)
}

type outputForm int

const (
	outputUntaken outputForm = iota
	outputChunked
	outputMerged
	outputStdout
	outputStderr
	outputStreams
)

// attachmentOutput records which form reads the output of an attachment and, for the stream readers, the chunk each stream's reader has not taken yet.
type attachmentOutput struct {
	mu        sync.Mutex
	changed   chan struct{}
	form      outputForm
	receiving bool
	held      map[OutputStream][]byte
	ended     bool
	endErr    error
}

func (o *attachmentOutput) take(form outputForm) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.form != outputUntaken {
		return ErrOutputTaken
	}
	o.form, o.held = form, map[OutputStream][]byte{}
	return nil
}

func (o *attachmentOutput) keeps(stream OutputStream) bool {
	switch o.form {
	case outputStdout:
		return stream == OutputStreamStdout
	case outputStderr:
		return stream == OutputStreamStderr
	case outputStreams:
		return stream == OutputStreamStdout || stream == OutputStreamStderr
	}
	return false
}

func (o *attachmentOutput) waitLocked(end <-chan struct{}) {
	if o.changed == nil {
		o.changed = make(chan struct{})
	}
	changed := o.changed
	o.mu.Unlock()
	select {
	case <-changed:
	case <-end:
	}
	o.mu.Lock()
}

func (o *attachmentOutput) signalLocked() {
	if o.changed != nil {
		close(o.changed)
		o.changed = nil
	}
}

func (o *attachmentOutput) holdsOtherThan(stream OutputStream) bool {
	for held, data := range o.held {
		if held != stream && len(data) > 0 {
			return true
		}
	}
	return false
}

// readStream receives a chunk only when no other reader is receiving and no chunk of another stream waits for its reader, so each stream holds at most one chunk.
func (a *Attachment) readStream(stream OutputStream, b []byte) (int, error) {
	o := &a.output
	o.mu.Lock()
	defer o.mu.Unlock()
	for {
		if held := o.held[stream]; len(held) > 0 {
			n := copy(b, held)
			o.held[stream] = held[n:]
			if n == len(held) {
				o.signalLocked()
			}
			return n, nil
		}
		switch {
		case o.ended:
			return 0, o.endErr
		case o.receiving:
			o.waitLocked(nil)
		case o.holdsOtherThan(stream) && !isClosed(a.done):
			o.waitLocked(a.done)
		default:
			a.receiveLocked()
		}
	}
}

func (a *Attachment) receiveLocked() {
	o := &a.output
	o.receiving = true
	o.mu.Unlock()
	chunk, ok := <-a.chunks
	var end error
	if !ok {
		end = a.outputErr()
	}
	o.mu.Lock()
	o.receiving = false
	switch {
	case !ok:
		o.ended, o.endErr = true, end
	case chunk.Stream == OutputStreamPTY:
		o.ended, o.endErr = true, ErrPTYOutput
	case o.keeps(chunk.Stream):
		o.held[chunk.Stream] = chunk.Data
	}
	o.signalLocked()
}

func isClosed(ch <-chan struct{}) bool {
	select {
	case <-ch:
		return true
	default:
		return false
	}
}
