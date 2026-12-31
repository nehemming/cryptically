// Package interrupt lets the user cancel work with Ctrl-C, even work that hangs.
package interrupt

import (
	"context"
	"os"
	"os/signal"
	"slices"
	"syscall"
)

// Error is the cause of cancellation when a signal arrived.
type Error struct {
	Signal syscall.Signal
}

func (e *Error) Error() string {
	return "canceled (" + e.Signal.String() + ")"
}

// Context returns a context that the first signal to stop cancels, with an [Error] as
// the cause. A second signal ends the process at once, as if this were not in use. The
// caller must call stop when the work is done.
func Context(parent context.Context) (ctx context.Context, stop func()) {
	ctx, cancel := context.WithCancelCause(parent)
	received := make(chan os.Signal, 1)

	if signals := Signals(syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT); len(signals) > 0 {
		signal.Notify(received, signals...)
	}

	go func() {
		select {
		case caught := <-received:
			if number, ok := caught.(syscall.Signal); ok {
				cancel(&Error{Signal: number})
			}
		case <-ctx.Done():
		}

		signal.Stop(received)
	}()

	return ctx, func() {
		signal.Stop(received)
		cancel(nil)
	}
}

// Signals returns those of the signals that this process does not ignore. Catching an
// ignored one would undo what nohup does.
func Signals(all ...os.Signal) []os.Signal {
	return slices.DeleteFunc(all, signal.Ignored)
}

// Wait calls work and returns its result, or returns early with the cause if ctx is
// canceled. In that case work is left behind, so use this only for work that cannot be
// canceled and when the process is about to end.
func Wait[T any](ctx context.Context, work func() (T, error)) (T, error) {
	type result struct {
		value T
		err   error
	}

	done := make(chan result, 1)

	go func() {
		value, err := work()
		done <- result{value, err}
	}()

	select {
	case finished := <-done:
		return finished.value, finished.err
	case <-ctx.Done():
		var none T

		return none, context.Cause(ctx) //nolint:wrapcheck // the caller sees its own cause
	}
}
