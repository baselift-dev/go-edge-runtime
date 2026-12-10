package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net"
	"testing"
	"time"
)

func tlsFixture(t *testing.T) (*handshakeListener, *publicConnections) {
	t.Helper()
	cert := testTLSCertificate(t)
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tracker := newConnections()
	listener := newHandshakeListener(raw, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}, tracker, 150*time.Millisecond)
	t.Cleanup(func() { listener.Close(); tracker.closeAll() })
	return listener, tracker
}
func TestPendingTLSDoesNotBlockListenerCloseOrAdmission(t *testing.T) {
	listener, tracker := tlsFixture(t)
	slow, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer slow.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		conn, err := listener.Accept()
		if err == nil {
			accepted <- conn
		}
	}()
	good, err := tls.Dial("tcp", listener.Addr().String(), &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	defer good.Close()
	select {
	case conn := <-accepted:
		if _, ok := conn.(*tls.Conn); !ok {
			t.Fatal("TLS type erased")
		}
		conn.Close()
	case <-time.After(time.Second):
		t.Fatal("pending handshake blocked other connection")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := tracker.wait(ctx); err != nil {
		t.Fatal("unhandshaken socket counted as HTTP connection")
	}
	listener.Close()
	slow.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := slow.Read(make([]byte, 1)); err == nil {
		t.Fatal("pending socket survived listener close")
	}
}
func TestTLSHandshakeTimeoutAndPlaintextAlert(t *testing.T) {
	for _, plain := range []bool{false, true} {
		t.Run(map[bool]string{false: "timeout", true: "plaintext"}[plain], func(t *testing.T) {
			listener, _ := tlsFixture(t)
			conn, err := net.Dial("tcp", listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(time.Second))
			began := time.Now()
			if plain {
				conn.Write([]byte("GET / HTTP/1.1\r\nHost: fixture\r\n\r\n"))
			}
			data, err := io.ReadAll(conn)
			if err != nil {
				t.Fatal(err)
			}
			if plain {
				if !bytes.Equal(data, []byte{21, 3, 3, 0, 2, 2, 50}) {
					t.Fatalf("alert %x", data)
				}
			} else if len(data) != 0 || time.Since(began) < 120*time.Millisecond {
				t.Fatalf("timeout %x %s", data, time.Since(began))
			}
		})
	}
}
