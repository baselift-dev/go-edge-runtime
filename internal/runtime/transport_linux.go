package runtime

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// Deno 2.1.4's HTTP server can send headers and a small body separately with
// Nagle enabled, so its small tail segment waits until Go acknowledges the
// previous one. TCP_QUICKACK is not sticky: writing to a reused connection
// soon after reading from it, including a request body that overlaps its
// response, puts the socket back in delayed-ACK (pingpong) mode. Re-arm it
// after each write and each read that returns data; reads use 32 KiB copy
// buffers, so the extra setsockopt stays small next to a 40 ms stall.
// TCP_NODELAY remains enabled for subsequent small writes.
//
// The connection also keeps cheap read timestamps so a rare peer reset on a
// pooled worker connection can be explained from the host log: how long the
// connection lived, how long it sat idle, and whether the peer had already
// closed it before the failing request was written.
type engineConn struct {
	*net.TCPConn
	raw       syscall.RawConn
	key       string
	dialed    time.Time
	lastRead  atomic.Int64
	readErrAt atomic.Int64
	readErr   atomic.Value
}

// Live worker connections by local address. Dials are rare (keep-alive), so the
// map is off the per-request path.
var engineConns sync.Map

func (c *engineConn) Read(p []byte) (int, error) {
	n, err := c.TCPConn.Read(p)
	if n > 0 {
		c.lastRead.Store(time.Now().UnixNano())
		c.quickAck()
	}
	if err != nil && c.readErrAt.Load() == 0 {
		c.readErr.Store(err.Error())
		c.readErrAt.Store(time.Now().UnixNano())
	}
	return n, err
}

func (c *engineConn) Write(p []byte) (int, error) {
	n, err := c.TCPConn.Write(p)
	if n > 0 {
		c.quickAck()
	}
	return n, err
}

// ReadFrom keeps the TCPConn fast path for request bodies that bypass Write.
func (c *engineConn) ReadFrom(r io.Reader) (int64, error) {
	n, err := c.TCPConn.ReadFrom(r)
	if n > 0 {
		c.quickAck()
	}
	return n, err
}

func (c *engineConn) quickAck() {
	if c.raw != nil {
		_ = c.raw.Control(setQuickAck)
	}
}

func setQuickAck(fd uintptr) {
	_ = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, syscall.TCP_QUICKACK, 1)
}

func (c *engineConn) Close() error {
	engineConns.CompareAndDelete(c.key, c)
	return c.TCPConn.Close()
}

// Worker hosts that name a private Unix socket rather than a loopback port,
// keyed by the transport's dial address ("<host>:80").
var engineUnixTargets sync.Map

// unixWorkerAddress returns a worker address whose dials reach the socket at
// path. The host part only keys the transport's connection pool.
func unixWorkerAddress(id, path string) string {
	host := id + ".sock"
	engineUnixTargets.Store(host+":80", path)
	return "http://" + host
}

func forgetUnixWorkerAddress(id string) {
	engineUnixTargets.Delete(id + ".sock:80")
}

func engineDial(timeout time.Duration) func(context.Context, string, string) (net.Conn, error) {
	d := &net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		if path, ok := engineUnixTargets.Load(address); ok {
			// Unix sockets have no Nagle or delayed ACK to work around.
			return d.DialContext(ctx, "unix", path.(string))
		}
		conn, err := d.DialContext(ctx, network, address)
		if err != nil {
			return nil, err
		}
		if tcp, ok := conn.(*net.TCPConn); ok {
			// Worker requests are loopback RPC. Disable Nagle on this hop so
			// small request headers and response fragments do not wait for a
			// delayed ACK before the next write.
			_ = tcp.SetNoDelay(true)
			c := &engineConn{TCPConn: tcp, key: tcp.LocalAddr().String(), dialed: time.Now()}
			if raw, e := tcp.SyscallConn(); e == nil {
				c.raw = raw
				c.quickAck()
			}
			engineConns.Store(c.key, c)
			return c, nil
		}
		return conn, nil
	}
}

// engineConnDiagnostics describes the pooled connection named by a transport
// error, as slog key/value pairs. started is when the failing request began.
func engineConnDiagnostics(err error, started time.Time) []any {
	var op *net.OpError
	if !errors.As(err, &op) || op.Source == nil {
		return []any{"conn", "unknown"}
	}
	value, ok := engineConns.Load(op.Source.String())
	if !ok {
		return []any{"conn", op.Source.String(), "conn_tracked", false}
	}
	c := value.(*engineConn)
	attrs := []any{"conn", c.key, "conn_age_ms", started.Sub(c.dialed).Milliseconds()}
	if last := c.lastRead.Load(); last != 0 {
		// Idle time before this request: the previous response's last read.
		attrs = append(attrs, "conn_reused", true, "conn_idle_ms", started.Sub(time.Unix(0, last)).Milliseconds())
	} else {
		attrs = append(attrs, "conn_reused", false)
	}
	if at := c.readErrAt.Load(); at != 0 {
		// Negative means the peer had already closed the connection (FIN/RST
		// reached the read loop) before the failing request started.
		message, _ := c.readErr.Load().(string)
		attrs = append(attrs, "conn_read_error", message, "conn_read_error_after_start_ms", time.Unix(0, at).Sub(started).Milliseconds())
	}
	return attrs
}
