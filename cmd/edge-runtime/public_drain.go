package main

import (
	"context"
	"net"
	"sync"
	"time"
)

type publicConnections struct {
	mu        sync.Mutex
	all       map[*trackedConn]struct{}
	changed   chan struct{}
	accepting bool
}
type trackedConn struct {
	net.Conn
	owner *publicConnections
	once  sync.Once
}

func (c *trackedConn) NetConn() net.Conn { return c.Conn }
func (c *trackedConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() { c.owner.mu.Lock(); delete(c.owner.all, c); c.owner.notify(); c.owner.mu.Unlock() })
	return err
}
func newConnections() *publicConnections {
	return &publicConnections{all: map[*trackedConn]struct{}{}, changed: make(chan struct{}), accepting: true}
}
func (t *publicConnections) notify() { close(t.changed); t.changed = make(chan struct{}) }

type trackingListener struct {
	net.Listener
	owner *publicConnections
}

func (l *trackingListener) Accept() (net.Conn, error) {
	raw, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	c := &trackedConn{Conn: raw, owner: l.owner}
	l.owner.mu.Lock()
	if !l.owner.accepting {
		l.owner.mu.Unlock()
		raw.Close()
		return nil, net.ErrClosed
	}
	l.owner.all[c] = struct{}{}
	l.owner.notify()
	l.owner.mu.Unlock()
	return c, nil
}

func (t *publicConnections) wait(ctx context.Context) error {
	for {
		t.mu.Lock()
		active := len(t.all) > 0
		changed := t.changed
		t.mu.Unlock()
		if !active {
			return nil
		}
		select {
		case <-changed:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}
func (t *publicConnections) stopAccept() { t.mu.Lock(); t.accepting = false; t.mu.Unlock() }
func (t *publicConnections) closeAll() {
	t.mu.Lock()
	all := make([]*trackedConn, 0, len(t.all))
	for c := range t.all {
		all = append(all, c)
	}
	t.mu.Unlock()
	for _, c := range all {
		c.Close()
	}
}
func drainPublic(ctx context.Context, servers []*publicServer, listeners []net.Listener, connections *publicConnections, extension time.Duration) error {
	connections.stopAccept()
	for _, l := range listeners {
		l.Close()
	}
	if extension > 0 {
		phase, cancel := context.WithTimeout(ctx, extension)
		_ = connections.wait(phase)
		cancel()
	}
	for _, server := range servers {
		server.beginDrain()
	}

	err := connections.wait(ctx)
	connections.closeAll()
	for _, server := range servers {
		_ = server.Close()
	}
	return err
}
