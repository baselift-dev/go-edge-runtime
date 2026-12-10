// Probe is a static test client for containers with no shell or network access.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"reflect"
	"time"
)

func main() {
	url := flag.String("url", "http://127.0.0.1:9000/", "Fixture URL")
	expected := flag.String("json", "", "Expected JSON response")
	timeout := flag.Duration("timeout", 15*time.Second, "Boot and response deadline")
	requestTimeout := flag.Duration("request-timeout", time.Second, "Individual HTTP request deadline")
	failResponse := flag.Bool("fail-response", false, "Fail immediately when an HTTP response differs")
	flag.Parse()
	var want any
	if err := json.Unmarshal([]byte(*expected), &want); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	client := http.Client{Timeout: *requestTimeout}
	deadline := time.Now().Add(*timeout)
	ctx, cancel := context.WithDeadline(context.Background(), deadline)
	defer cancel()
	var last error
	for time.Now().Before(deadline) {
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, *url, nil)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		response, err := client.Do(request)
		if err == nil {
			body, readErr := io.ReadAll(io.LimitReader(response.Body, 1<<20))
			response.Body.Close()
			var got any
			if readErr == nil && response.StatusCode == 200 && json.Unmarshal(body, &got) == nil && reflect.DeepEqual(want, got) {
				fmt.Println(string(body))
				return
			}
			err = fmt.Errorf("unexpected fixture response: status=%d body=%s readError=%v", response.StatusCode, body, readErr)
		}
		if response != nil && *failResponse {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		last = err
		time.Sleep(100 * time.Millisecond)
	}
	fmt.Fprintln(os.Stderr, last)
	os.Exit(1)
}
