package sandbox

import (
	"context"
	"errors"
)

// consoleBinding is the console that Cmd.Start binds to the process it started, until the exit or the end of Start's context.
type consoleBinding struct {
	done       chan struct{}
	err        error
	panicValue any
}

func (p *Process) bindConsole(ctx context.Context, console Console) {
	binding := &consoleBinding{done: make(chan struct{})}
	p.console = binding
	go binding.run(ctx, p, console)
}

// run keeps the error that ended the attachment, unless it is only the end of the context, and the value of a panic of the console.
func (b *consoleBinding) run(ctx context.Context, p *Process, console Console) {
	defer close(b.done)
	defer func() { b.panicValue = recover() }()
	_, err := p.attachConsole(ctx, console)
	if !endedByContext(ctx, err) {
		b.err = err
	}
}

// endedByContext reports an error that is the end of ctx and nothing more; a failure joined to it, such as the console's restore, is not.
func endedByContext(ctx context.Context, err error) bool {
	_, joined := err.(interface{ Unwrap() []error })
	return ctx.Err() != nil && !joined && errors.Is(err, context.Cause(ctx))
}

func (b *consoleBinding) running() bool {
	if b == nil {
		return false
	}
	select {
	case <-b.done:
		return false
	default:
		return true
	}
}

// wait returns once the console is restored, with the error that ended the binding, and raises again a panic of the console.
func (b *consoleBinding) wait(ctx context.Context) error {
	if b == nil {
		return nil
	}
	select {
	case <-b.done:
	case <-ctx.Done():
		return ctx.Err()
	}
	if b.panicValue != nil {
		panic(b.panicValue)
	}
	return b.err
}

func (b *consoleBinding) restored() {
	if b != nil {
		<-b.done
	}
}
