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
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestProtocol(t *testing.T) {
	cert := testTLSCertificate(t)
	for _, secure := range []bool{false, true} {
		t.Run(map[bool]string{false: "clear", true: "tls"}[secure], func(t *testing.T) {
			var certificate *tls.Certificate
			if secure {
				certificate = &cert
			}
			server, l, err := exampleServer(context.Background(), "127.0.0.1:0", certificate)
			if err != nil {
				t.Fatal(err)
			}
			defer server.Close()
			scheme := "http"
			if secure {
				scheme = "https"
			}
			dial := func(ctx context.Context, _, addr string, _ *tls.Config) (net.Conn, error) {
				if secure {
					d := tls.Dialer{Config: &tls.Config{InsecureSkipVerify: true}}
					return d.DialContext(ctx, "tcp", addr)
				}
				d := net.Dialer{}
				return d.DialContext(ctx, "tcp", addr)
			}
			h2 := &http2.Transport{AllowHTTP: true, DialTLSContext: dial}
			defer h2.CloseIdleConnections()
			r, err := (&http.Client{Transport: h2, Timeout: 2 * time.Second}).Get(scheme + "://" + l.Addr().String() + "/path?q=x")
			if err != nil {
				t.Fatal(err)
			}
			body, err := io.ReadAll(r.Body)
			r.Body.Close()
			if err != nil {
				t.Fatal(err)
			}
			expected := "HTTP/2.0 TLS=false URI=/path?q=x"
			if secure {
				expected = "HTTP/2.0 TLS=true URI=/path?q=x"
			}
			if string(body) != expected {
				t.Fatalf("body %q", body)
			}
			if secure {
				conn, err := tls.Dial("tcp", l.Addr().String(), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2", "http/1.1"}})
				if err != nil {
					t.Fatal(err)
				}
				if protocol := conn.ConnectionState().NegotiatedProtocol; protocol != "" {
					t.Fatalf("ALPN %q", protocol)
				}
				conn.Close()
			}
			h1 := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
			defer h1.CloseIdleConnections()
			r, err = (&http.Client{Transport: h1, Timeout: 2 * time.Second}).Get(scheme + "://" + l.Addr().String() + "/")
			if err != nil {
				t.Fatal(err)
			}
			body, err = io.ReadAll(r.Body)
			r.Body.Close()
			if err != nil || !strings.HasPrefix(string(body), "HTTP/1.1") {
				t.Fatalf("HTTP1 %q %v", body, err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			if err := server.protocolShutdown.Shutdown(ctx); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestRequestReadTimeoutStopsAfterHeaders(t *testing.T) {
	server := &publicServer{Server: http.Server{
		Addr:              "127.0.0.1:0",
		ReadTimeout:       100 * time.Millisecond,
		ReadHeaderTimeout: 100 * time.Millisecond,
	}}
	if err := server.configureProtocol(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		_, _ = w.Write(body)
	})); err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", server.Addr)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	go server.Serve(listener)

	conn, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err = io.WriteString(conn, "POST / HTTP/1.1\r\nHost: probe\r\nContent-Length: 3\r\nConnection: close\r\n\r\na"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(150 * time.Millisecond)
	if _, err = io.WriteString(conn, "bc"); err != nil {
		t.Fatal(err)
	}
	response, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(response.Body)
	response.Body.Close()
	if err != nil || response.StatusCode != http.StatusOK || string(body) != "abc" {
		t.Fatalf("status=%d body=%q err=%v", response.StatusCode, body, err)
	}
}

func testTLSCertificate(t *testing.T) tls.Certificate {
	t.Helper()
	fixture := httptest.NewTLSServer(nil)
	defer fixture.Close()
	return fixture.TLS.Certificates[0]
}
func exampleServer(ctx context.Context, address string, cert *tls.Certificate) (*publicServer, net.Listener, error) {
	s := &publicServer{Server: http.Server{Addr: address, ReadHeaderTimeout: time.Second}}
	if cert != nil {
		s.TLSConfig = &tls.Config{Certificates: []tls.Certificate{*cert}, MinVersion: tls.VersionTLS12}
	}
	if err := s.configureProtocol(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "%s TLS=%t URI=%s", r.Proto, r.TLS != nil, r.RequestURI)
	})); err != nil {
		return nil, nil, err
	}
	l, err := net.Listen("tcp", address)
	if err != nil {
		return nil, nil, err
	}
	if cert != nil {
		l = newHandshakeListener(l, s.TLSConfig, nil, 10*time.Second)
	}
	go s.Serve(l)
	return s, l, nil
}
