package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"sync/atomic"
	"syscall"
)

type signalExit struct{ code syscall.Signal }

func (e *signalExit) Error() string { return fmt.Sprintf("shutdown signal received: %d", e.code) }

func shutdownSignals() (context.Context, context.Context, func(error) error, func()) {
	ctx, cancel := context.WithCancel(context.Background())
	force, cancelForce := context.WithCancel(context.Background())
	stopped, stop := context.WithCancel(context.Background())
	done := make(chan struct{})
	channel := make(chan os.Signal, 2)
	signal.Notify(channel, syscall.SIGINT, syscall.SIGTERM)
	var received atomic.Int32
	go func() {
		defer close(done)
		for {
			select {
			case value := <-channel:
				sig := value.(syscall.Signal)
				if received.CompareAndSwap(0, int32(sig)) {
					cancel()
				}
				// Keep the first exit status while allowing an interrupt to
				// cancel an already active graceful drain.
				if sig == syscall.SIGINT {
					cancelForce()
				}
			case <-stopped.Done():
				return
			}
		}
	}()
	result := func(err error) error {
		if code := received.Load(); code != 0 {
			// Native ctrl_c is an interrupt with successful exit status, while
			// its termination-signal branch returns the raw SIGTERM number.
			if syscall.Signal(code) == syscall.SIGINT {
				return &signalExit{0}
			}
			return &signalExit{syscall.Signal(code)}
		}
		return err
	}
	return ctx, force, result, func() {
		signal.Stop(channel)
		stop()
		cancel()
		cancelForce()
		<-done
	}
}
