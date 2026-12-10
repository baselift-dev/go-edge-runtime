package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/net/http2"
)

// Public transport drain is explicit: net/http.Shutdown applies a five-second
// StateNew heuristic that native does not use. The auxiliary HTTP server only
// owns x/net/http2's GOAWAY registration; it never listens or handles requests.
type publicServer struct {
	http.Server
	protocolShutdown http.Server
	draining         atomic.Bool
}

func (s *publicServer) beginDrain() {
	s.draining.Store(true)
	s.SetKeepAlivesEnabled(false)
	_ = s.protocolShutdown.Shutdown(context.Background())
}

// Native clear/TLS prior-knowledge handling without TLS ALPN.
// h2c Upgrade is unsupported by the pinned baseline and returns an empty 502.
func (server *publicServer) configureProtocol(handler http.Handler) error {
	h2 := &http2.Server{}
	if err := http2.ConfigureServer(&server.protocolShutdown, h2); err != nil {
		return err
	}
	server.TLSNextProto = map[string]func(*http.Server, *tls.Conn, http.Handler){}
	if server.TLSConfig != nil {
		server.TLSConfig.NextProtos = nil
	}
	// A prior-knowledge connection may finish registering concurrently with
	// beginDrain. Its initial ConnState callback repeats the GOAWAY notification
	// after registration, closing that race without inspecting HTTP/2 internals.
	server.ConnState = func(conn net.Conn, state http.ConnState) {
		// Native applies request-read-timeout while it is waiting for the next
		// request head, then pauses that timer as soon as the request reaches the
		// worker. net/http's ReadTimeout otherwise keeps the same deadline while
		// the handler streams the request body, cancelling valid slow uploads.
		if state == http.StateActive && server.ReadTimeout > 0 {
			_ = conn.SetReadDeadline(time.Time{})
		}
		if _, ok := conn.(interface{ isHTTP2() }); ok && server.draining.Load() {
			_ = server.protocolShutdown.Shutdown(context.Background())
		}
	}
	server.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "PRI" && r.Proto == "HTTP/2.0" && r.URL.Path == "*" && len(r.Header) == 0 {
			conn, rw, err := http.NewResponseController(w).Hijack()
			if err != nil {
				return
			}
			defer conn.Close()
			if server.ReadHeaderTimeout > 0 {
				_ = conn.SetReadDeadline(time.Now().Add(server.ReadHeaderTimeout))
			}
			var suffix [6]byte
			if _, err = io.ReadFull(rw.Reader, suffix[:]); err != nil || string(suffix[:]) != "SM\r\n\r\n" {
				return
			}
			if err = rw.Flush(); err != nil {
				return
			}
			_ = conn.SetReadDeadline(time.Time{})
			var buffered net.Conn = &bufferedConn{Conn: conn, reader: rw.Reader}
			if secure, ok := conn.(interface{ ConnectionState() tls.ConnectionState }); ok {
				buffered = &secureBufferedConn{bufferedConn: buffered.(*bufferedConn), state: secure.ConnectionState()}
			}
			h2.ServeConn(buffered, &http2.ServeConnOpts{Context: r.Context(), BaseConfig: &server.Server, Handler: handler, SawClientPreface: true})
			return
		}
		if strings.EqualFold(r.Header.Get("Upgrade"), "h2c") {
			w.Header().Set("Connection", "close")
			w.Header().Set("Content-Length", "0")
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		handler.ServeHTTP(w, r)
	})
	return nil
}

type bufferedConn struct {
	net.Conn
	reader *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) { return c.reader.Read(p) }

type secureBufferedConn struct {
	*bufferedConn
	state tls.ConnectionState
}

func (c *secureBufferedConn) ConnectionState() tls.ConnectionState { return c.state }
func (c *bufferedConn) isHTTP2()                                   {}
func (c *bufferedConn) NetConn() net.Conn                          { return c.Conn }
