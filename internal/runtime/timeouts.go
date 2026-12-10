package runtime

import (
	"io"
	"sync/atomic"
	"time"
)

// idleBody interrupts stalled reads, resetting the timer for every successful
// read. Native ends a response stream cleanly at this boundary, so the timed
// out upstream close is exposed to the reverse proxy as EOF.
type idleBody struct {
	io.ReadCloser
	timeout time.Duration
}

func (b *idleBody) Read(p []byte) (int, error) {
	var fired atomic.Bool
	timer := time.AfterFunc(b.timeout, func() { fired.Store(true); b.ReadCloser.Close() })
	n, err := b.ReadCloser.Read(p)
	timer.Stop()
	if fired.Load() && n == 0 {
		return 0, io.EOF
	}
	return n, err
}
