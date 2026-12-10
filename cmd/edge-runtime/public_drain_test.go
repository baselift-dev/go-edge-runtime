package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"golang.org/x/net/http2"
	"io"
	"net"
	"net/http"
	"testing"
	"time"
)

func TestHTTP1KeepaliveExtension(t *testing.T) {
	tracker := newConnections()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	listener = &trackingListener{Listener: listener, owner: tracker}
	s := &publicServer{}
	if err := s.configureProtocol(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "ok") })); err != nil {
		t.Fatal(err)
	}
	go s.Serve(listener)
	defer tracker.closeAll()
	conn, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	reader := bufio.NewReader(conn)
	request := func() error {
		conn.SetDeadline(time.Now().Add(time.Second))
		if _, err := fmt.Fprint(conn, "GET / HTTP/1.1\r\nHost: fixture\r\n\r\n"); err != nil {
			return err
		}
		r, err := http.ReadResponse(reader, nil)
		if err != nil {
			return err
		}
		defer r.Body.Close()
		body, err := io.ReadAll(r.Body)
		if err != nil {
			return err
		}
		if string(body) != "ok" {
			return fmt.Errorf("body %q", body)
		}
		return nil
	}
	if err := request(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- drainPublic(ctx, []*publicServer{s}, []net.Listener{listener}, tracker, 300*time.Millisecond)
	}()
	time.Sleep(80 * time.Millisecond)
	if err := request(); err != nil {
		t.Fatalf("existing connection refused during extension: %v", err)
	}
	if added, err := net.DialTimeout("tcp", listener.Addr().String(), time.Second); err == nil {
		added.Close()
		t.Fatal("new connection accepted after shutdown")
	}
	select {
	case <-done:
		t.Fatal("drain ended before keepalive extension")
	case <-time.After(70 * time.Millisecond):
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if err := request(); err == nil {
		t.Fatal("connection survived completed drain")
	}
}
func TestHTTP2DrainWaitsForActiveStream(t *testing.T) {
	tracker := newConnections()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l = &trackingListener{Listener: l, owner: tracker}
	s := &publicServer{}
	entered, release := make(chan struct{}), make(chan struct{})
	if err := s.configureProtocol(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { close(entered); <-release; fmt.Fprint(w, "finished") })); err != nil {
		t.Fatal(err)
	}
	go s.Serve(l)
	defer tracker.closeAll()
	transport := &http2.Transport{AllowHTTP: true, DialTLSContext: func(ctx context.Context, _, address string, _ *tls.Config) (net.Conn, error) {
		d := net.Dialer{}
		return d.DialContext(ctx, "tcp", address)
	}}
	defer transport.CloseIdleConnections()
	result := make(chan error, 1)
	go func() {
		r, err := (&http.Client{Transport: transport, Timeout: 3 * time.Second}).Get("http://" + l.Addr().String() + "/")
		if err == nil {
			body, e := io.ReadAll(r.Body)
			r.Body.Close()
			err = e
			if string(body) != "finished" {
				err = fmt.Errorf("body %q", body)
			}
		}
		result <- err
	}()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("stream did not start")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	drained := make(chan error, 1)
	go func() { drained <- drainPublic(ctx, []*publicServer{s}, []net.Listener{l}, tracker, 0) }()
	select {
	case <-drained:
		t.Fatal("HTTP2 stream was lost on Shutdown")
	case <-time.After(100 * time.Millisecond):
	}
	close(release)
	if err := <-result; err != nil {
		t.Fatal(err)
	}
	if err := <-drained; err != nil {
		t.Fatal(err)
	}
}
func TestUpgradedConnectionWaitsForTotalDeadline(t *testing.T) {
	tracker := newConnections()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	listener = &trackingListener{Listener: listener, owner: tracker}
	s := &publicServer{Server: http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, rw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer c.Close()
		fmt.Fprint(rw, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: fixture\r\n\r\n")
		rw.Flush()
		io.Copy(io.Discard, c)
	})}}
	go s.Serve(listener)
	defer tracker.closeAll()
	conn, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(time.Second))
	fmt.Fprint(conn, "GET / HTTP/1.1\r\nHost: fixture\r\nConnection: Upgrade\r\nUpgrade: fixture\r\n\r\n")
	r, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil || r.StatusCode != 101 {
		t.Fatalf("upgrade %v %v", r, err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	began := time.Now()
	err = drainPublic(ctx, []*publicServer{s}, []net.Listener{listener}, tracker, 0)
	if err != context.DeadlineExceeded || time.Since(began) < 250*time.Millisecond {
		t.Fatalf("upgraded drain %v %s", err, time.Since(began))
	}
	if _, err := conn.Read(make([]byte, 1)); err == nil {
		t.Fatal("upgraded socket not closed at deadline")
	}
}

func TestFirstRequestCanArriveAfterFiveSecondsOfDrain(t *testing.T) {
	tracker := newConnections()
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	listener := &trackingListener{Listener: raw, owner: tracker}
	s := &publicServer{}
	if err := s.configureProtocol(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "first") })); err != nil {
		t.Fatal(err)
	}
	go s.Serve(listener)
	t.Cleanup(func() { s.Close(); tracker.closeAll() })
	conn, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	deadline := time.Now().Add(time.Second)
	for {
		tracker.mu.Lock()
		registered := len(tracker.all) == 1
		tracker.mu.Unlock()
		if registered {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("connection not accepted")
		}
		time.Sleep(time.Millisecond)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- drainPublic(ctx, []*publicServer{s}, []net.Listener{listener}, tracker, 0) }()
	select {
	case err := <-done:
		t.Fatalf("connection closed before first request: %v", err)
	case <-time.After(5600 * time.Millisecond):
	}
	conn.SetDeadline(time.Now().Add(time.Second))
	if _, err := fmt.Fprint(conn, "GET / HTTP/1.1\r\nHost: fixture\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	response, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(response.Body)
	response.Body.Close()
	if err != nil || response.StatusCode != 200 || string(body) != "first" {
		t.Fatalf("response %v %q %v", response, body, err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
