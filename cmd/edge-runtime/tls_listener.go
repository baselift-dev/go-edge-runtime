package main

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"sync"
	"time"
)

type pendingTLS struct {
	raw     net.Conn
	secure  *tls.Conn
	tracked *trackedConn
}
type handshakeListener struct {
	net.Listener
	config  *tls.Config
	owner   *publicConnections
	timeout time.Duration
	context context.Context
	cancel  context.CancelFunc
	ready   chan *pendingTLS
	mu      sync.Mutex
	pending map[*pendingTLS]bool
	closed  bool
	err     error
	once    sync.Once
}

func newHandshakeListener(raw net.Listener, config *tls.Config, owner *publicConnections, timeout time.Duration) *handshakeListener {
	ctx, cancel := context.WithCancel(context.Background())
	l := &handshakeListener{Listener: raw, config: config, owner: owner, timeout: timeout, context: ctx, cancel: cancel, ready: make(chan *pendingTLS), pending: map[*pendingTLS]bool{}}
	go l.acceptLoop()
	return l
}
func (l *handshakeListener) acceptLoop() {
	for {
		raw, err := l.Listener.Accept()
		if err != nil {
			l.mu.Lock()
			l.err = err
			l.mu.Unlock()
			l.Close()
			return
		}
		p := &pendingTLS{raw: raw}
		wire := raw
		if l.owner != nil {
			p.tracked = &trackedConn{Conn: raw, owner: l.owner}
			wire = p.tracked
		}
		p.secure = tls.Server(wire, l.config)
		l.mu.Lock()
		if l.closed {
			l.mu.Unlock()
			raw.Close()
			return
		}
		l.pending[p] = true
		l.mu.Unlock()
		go l.handshake(p)
	}
}
func (l *handshakeListener) handshake(p *pendingTLS) {
	ctx, cancel := context.WithTimeout(l.context, l.timeout)
	defer cancel()
	if err := p.secure.HandshakeContext(ctx); err != nil {
		// rustls emits decode_error for plaintext HTTP on a TLS socket. Go's
		// net/http emits an HTTP400 instead; this listener owns the handshake.
		var record tls.RecordHeaderError
		if errors.As(err, &record) && record.Conn != nil && l.context.Err() == nil {
			p.raw.SetWriteDeadline(time.Now().Add(100 * time.Millisecond))
			p.raw.Write([]byte{21, 3, 3, 0, 2, 2, 50})
		}
		p.raw.Close()
		l.mu.Lock()
		delete(l.pending, p)
		l.mu.Unlock()
		return
	}
	select {
	case l.ready <- p:
	case <-l.context.Done():
		p.raw.Close()
	}
}
func (l *handshakeListener) Accept() (net.Conn, error) {
	select {
	case p := <-l.ready:
		l.mu.Lock()
		closed := l.closed
		delete(l.pending, p)
		l.mu.Unlock()
		if closed {
			p.raw.Close()
			return nil, net.ErrClosed
		}
		if l.owner != nil {
			l.owner.mu.Lock()
			if !l.owner.accepting {
				l.owner.mu.Unlock()
				p.raw.Close()
				return nil, net.ErrClosed
			}
			l.owner.all[p.tracked] = struct{}{}
			l.owner.notify()
			l.owner.mu.Unlock()
		}
		return p.secure, nil
	case <-l.context.Done():
		l.mu.Lock()
		err := l.err
		l.mu.Unlock()
		if err == nil {
			err = net.ErrClosed
		}
		return nil, err
	}
}
func (l *handshakeListener) Close() error {
	l.once.Do(func() {
		l.mu.Lock()
		l.closed = true
		pending := make([]*pendingTLS, 0, len(l.pending))
		for p := range l.pending {
			pending = append(pending, p)
		}
		l.mu.Unlock()
		l.cancel()
		l.Listener.Close()
		for _, p := range pending {
			p.raw.Close()
		}
	})
	return nil
}
