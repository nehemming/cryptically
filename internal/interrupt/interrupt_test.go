//go:build unix

package interrupt_test

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"os/signal"
	"syscall"
	"testing"
	"time"

	"github.com/nehemming/cryptically/internal/interrupt"
)

func TestSignalCancels(t *testing.T) {
	ctx, stop := interrupt.Context(t.Context())
	defer stop()

	if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}

	// The work never ends, so only the signal can end the wait.
	_, err := interrupt.Wait(ctx, func() (int, error) { select {} })

	var cause *interrupt.Error
	if !errors.As(err, &cause) || cause.Signal != syscall.SIGTERM {
		t.Errorf("got %v", err)
	}
}

func TestStop(t *testing.T) {
	ctx, stop := interrupt.Context(t.Context())
	stop()

	if err := context.Cause(ctx); !errors.Is(err, context.Canceled) {
		t.Errorf("got %v", err)
	}
}

func TestWaitReturnsResult(t *testing.T) {
	got, err := interrupt.Wait(t.Context(), func() (int, error) { return 3, os.ErrClosed })
	if got != 3 || !errors.Is(err, os.ErrClosed) {
		t.Errorf("got %d, %v", got, err)
	}
}

func TestIgnoredSignalsStayIgnored(t *testing.T) {
	// Go cannot undo Ignore, so use another process for it.
	const inside = "CRYPTICALLY_TEST_IGNORE"
	if os.Getenv(inside) == "" {
		cmd := exec.Command(os.Args[0], "-test.run=^TestIgnoredSignalsStayIgnored$")
		cmd.Env = append(os.Environ(), inside+"=1")

		if out, err := cmd.CombinedOutput(); err != nil {
			t.Errorf("%v\n%s", err, out)
		}

		return
	}

	signal.Ignore(syscall.SIGHUP, syscall.SIGINT, syscall.SIGTERM)

	ctx, stop := interrupt.Context(t.Context())
	defer stop()

	if err := syscall.Kill(os.Getpid(), syscall.SIGHUP); err != nil {
		t.Fatal(err)
	}

	select {
	case <-ctx.Done():
		t.Error("an ignored signal canceled the work")
	case <-time.After(100 * time.Millisecond):
	}
}
