package runtime

import (
	"context"
	"sync"
)

// Native uses an unbounded MPSC event channel. Producers must not drop a
// shutdown/log event just because the event worker is temporarily slower.
type eventQueue struct {
	mu     sync.Mutex
	items  []map[string]any
	ready  chan struct{}
	closed bool
}

func newEventQueue() *eventQueue { return &eventQueue{ready: make(chan struct{}, 1)} }
func (q *eventQueue) push(event map[string]any) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.closed {
		return
	}
	q.items = append(q.items, event)
	select {
	case q.ready <- struct{}{}:
	default:
	}
}
func (q *eventQueue) close() {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.closed {
		return
	}
	q.closed = true
	close(q.ready)
}
func (q *eventQueue) pop(ctx context.Context) (map[string]any, bool) {
	for {
		q.mu.Lock()
		if len(q.items) > 0 {
			event := q.items[0]
			q.items[0] = nil
			q.items = q.items[1:]
			if len(q.items) == 0 {
				q.items = nil
			}
			q.mu.Unlock()
			return event, true
		}
		closed := q.closed
		q.mu.Unlock()
		if closed {
			return nil, false
		}
		select {
		case <-q.ready:
		case <-ctx.Done():
			return nil, false
		}
	}
}
