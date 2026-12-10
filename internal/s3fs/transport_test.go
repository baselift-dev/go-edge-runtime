package s3fs

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
)

func TestTransientReconnectMode(t *testing.T) {
	for _, reconnect := range []bool{false, true} {
		t.Run(map[bool]string{false: "reuse", true: "reconnect"}[reconnect], func(t *testing.T) {
			var connections, requests atomic.Int32
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if requests.Add(1) == 1 {
					w.WriteHeader(503)
				}
				_, _ = io.WriteString(w, "response")
			}))
			server.Config.ConnState = func(_ net.Conn, state http.ConnState) {
				if state == http.StateNew {
					connections.Add(1)
				}
			}
			server.Start()
			defer server.Close()
			transport := &reconnectTransport{Transport: http.DefaultTransport.(*http.Transport).Clone(), reconnect: reconnect}
			defer transport.CloseIdleConnections()
			client := &http.Client{Transport: transport}
			for i := 0; i < 2; i++ {
				response, err := client.Get(server.URL)
				if err != nil {
					t.Fatal(err)
				}
				_, err = io.Copy(io.Discard, response.Body)
				response.Body.Close()
				if err != nil {
					t.Fatal(err)
				}
			}
			want := int32(1)
			if reconnect {
				want = 2
			}
			if connections.Load() != want {
				t.Fatalf("connections=%d want=%d", connections.Load(), want)
			}
		})
	}
}

func TestConfiguredRetryIncludesHTTP429(t *testing.T) {
	var attempts atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if attempts.Add(1) < 3 {
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		w.Header().Set("Content-Length", "0")
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	maxAttempts, zero := 3, uint64(0)
	client, transport, err := (Config{
		EndpointURL: server.URL, Region: "us-east-1", ForcePathStyle: true,
		Credentials: &Credentials{AccessKeyID: "test", SecretAccessKey: "test"},
		RetryConfig: &RetryConfig{
			Mode: "standard", MaxAttempts: &maxAttempts,
			InitialBackoffSec: &zero, MaxBackoffSec: &zero,
			UseStaticExponentialBase: true,
		},
	}).clientWithTransport()
	if err != nil {
		t.Fatal(err)
	}
	defer transport.CloseIdleConnections()
	_, err = client.HeadObject(context.Background(), &s3.HeadObjectInput{Bucket: aws.String("bucket"), Key: aws.String("key")})
	if err != nil {
		t.Fatal(err)
	}
	if got := attempts.Load(); got != 3 {
		t.Fatalf("attempts=%d want=3", got)
	}
}
