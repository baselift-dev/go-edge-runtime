package runtime

import (
	"bytes"
	"context"
	"io"
	"net"
	"syscall"
	"testing"
	"time"
)

func diagnosticsMap(attrs []any) map[string]any {
	out := map[string]any{}
	for i := 0; i+1 < len(attrs); i += 2 {
		out[attrs[i].(string)] = attrs[i+1]
	}
	return out
}

func TestEngineConnDiagnosticsExplainsPeerClosedPooledConnection(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		conn, err := listener.Accept()
		if err == nil {
			accepted <- conn
		}
	}()
	conn, err := engineDial(time.Second)(context.Background(), "tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	peer := <-accepted
	// One completed exchange makes the connection a reused one.
	if _, err := peer.Write([]byte("response")); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(conn, make([]byte, len("response"))); err != nil {
		t.Fatal(err)
	}
	// The peer closes with unread data, which makes the kernel send RST.
	if _, err := conn.Write([]byte("unread")); err != nil {
		t.Fatal(err)
	}
	time.Sleep(20 * time.Millisecond)
	_ = peer.Close()
	if _, err := conn.Read(make([]byte, 1)); err == nil {
		t.Fatal("read after peer close succeeded")
	}
	started := time.Now()
	var writeErr error
	for i := 0; i < 50 && writeErr == nil; i++ {
		_, writeErr = conn.Write(bytes.Repeat([]byte("x"), 64<<10))
	}
	if !isWorkerTransportReset(writeErr) {
		t.Fatalf("write error = %v, want peer reset", writeErr)
	}
	got := diagnosticsMap(engineConnDiagnostics(writeErr, started))
	if got["conn_reused"] != true || got["conn_read_error"] == nil {
		t.Fatalf("diagnostics = %v", got)
	}
	if after, _ := got["conn_read_error_after_start_ms"].(int64); after > 0 {
		t.Fatalf("read error recorded after request start: %v", got)
	}
}

func TestEngineConnDiagnosticsForgetsClosedConnections(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		if conn, err := listener.Accept(); err == nil {
			defer conn.Close()
			_, _ = io.Copy(io.Discard, conn)
		}
	}()
	conn, err := engineDial(time.Second)(context.Background(), "tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	key := conn.LocalAddr().String()
	if _, ok := engineConns.Load(key); !ok {
		t.Fatal("dialed connection is not tracked")
	}
	_ = conn.Close()
	if _, ok := engineConns.Load(key); ok {
		t.Fatal("closed connection is still tracked")
	}
	if got := diagnosticsMap(engineConnDiagnostics(io.EOF, time.Now())); got["conn"] != "unknown" {
		t.Fatalf("diagnostics for non-network error = %v", got)
	}
}

// Writing a request soon after reading the previous response puts a reused
// socket back in delayed-ACK (pingpong) mode. Deno's servers hold a response's
// small tail segment under Nagle until it is acknowledged, so every request
// write must leave the socket in quick-ACK mode.
func TestEngineConnRearmsQuickAckAfterEachRequestWrite(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		buffer := make([]byte, 64)
		for {
			n, err := conn.Read(buffer)
			if err != nil {
				return
			}
			if _, err := conn.Write(buffer[:n]); err != nil {
				return
			}
		}
	}()
	conn, err := engineDial(time.Second)(context.Background(), "tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	raw, err := conn.(*engineConn).TCPConn.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	quickAck := func() int {
		value := -1
		_ = raw.Control(func(fd uintptr) { value, _ = syscall.GetsockoptInt(int(fd), syscall.IPPROTO_TCP, syscall.TCP_QUICKACK) })
		return value
	}
	reply := make([]byte, len("request"))
	for i := 0; i < 8; i++ {
		if _, err := conn.Write([]byte("request")); err != nil {
			t.Fatal(err)
		}
		if got := quickAck(); got != 1 {
			t.Fatalf("exchange %d: TCP_QUICKACK after request write = %d", i, got)
		}
		if _, err := io.ReadFull(conn, reply); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := conn.(*engineConn).ReadFrom(bytes.NewReader([]byte("request"))); err != nil {
		t.Fatal(err)
	}
	if got := quickAck(); got != 1 {
		t.Fatalf("TCP_QUICKACK after streamed request body = %d", got)
	}
}
