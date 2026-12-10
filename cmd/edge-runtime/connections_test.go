package main

import (
	"context"
	"crypto/tls"
	"net"
	"syscall"
	"testing"
)

func TestPublicTCPNoDelayIncludesTLSUnderlyingSocket(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	client, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	accepted, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer accepted.Close()
	tcp := accepted.(*net.TCPConn)
	for _, secure := range []bool{false, true} {
		for _, enabled := range []bool{false, true} {
			connection := net.Conn(&trackedConn{Conn: accepted, owner: newConnections()})
			if secure {
				connection = tls.Server(connection, &tls.Config{})
			}
			publicConnContext(enabled)(context.Background(), connection)
			raw, err := tcp.SyscallConn()
			if err != nil {
				t.Fatal(err)
			}
			var actual int
			var socketError error
			if err := raw.Control(func(fd uintptr) {
				actual, socketError = syscall.GetsockoptInt(int(fd), syscall.IPPROTO_TCP, syscall.TCP_NODELAY)
			}); err != nil {
				t.Fatal(err)
			}
			if socketError != nil || (actual == 1) != enabled {
				t.Fatalf("TLS=%v enabled=%v: TCP_NODELAY=%d error=%v", secure, enabled, actual, socketError)
			}
		}
	}
}
