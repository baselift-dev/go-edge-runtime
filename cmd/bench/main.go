// bench uses identical validated workloads against each runtime and emits JSON.
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

type result struct {
	URL           string  `json:"url"`
	Scenario      string  `json:"scenario"`
	Concurrency   int     `json:"concurrency"`
	Duration      float64 `json:"duration_seconds"`
	Requests      int     `json:"requests"`
	Errors        int64   `json:"errors"`
	RPS           float64 `json:"requests_per_second"`
	P50, P95, P99 float64
	Bytes         int64    `json:"response_bytes"`
	ErrorExamples []string `json:"error_examples,omitempty"`
}

func main() {
	base := flag.String("url", "http://127.0.0.1:19080", "Runtime URL")
	scenario := flag.String("scenario", "hello", "hello, json, crypto, binary, cold, embedding, s3")
	c := flag.Int("concurrency", 16, "Concurrency")
	duration := flag.Duration("duration", 10*time.Second, "Measurement duration")
	flag.Parse()
	if *c < 1 || *duration <= 0 {
		fmt.Fprintln(os.Stderr, "positive concurrency and duration required")
		os.Exit(2)
	}
	path, method, body, want := "/hello?bench=1", "GET", []byte(nil), []byte("Hello, World!")
	switch *scenario {
	case "hello":
	case "json":
		path = "/conformance/echo?bench=1"
		method = "POST"
		body = []byte(`{"message":"hello","count":42}`)
		want = nil
	case "crypto":
		path = "/conformance/crypto?bench=1"
		want = nil
	case "binary":
		path = "/conformance/binary?bench=1"
		method = "POST"
		body = bytes.Repeat([]byte("x"), 65536)
		want = body
	case "embedding":
		path = "/gte?bench=1"
		method = "POST"
		body = []byte(`{"prompt":"Hello world!"}`)
		want = nil
	case "cold":
		path = "/hello?bench=1&force=1&cold=1"
	case "s3":
		path = "/s3fs?bench=1&case=bench-read"
		want = make([]byte, 8192)
		for i := range want {
			want[i] = byte(i % 251)
		}
	default:
		fmt.Fprintln(os.Stderr, "unknown scenario")
		os.Exit(2)
	}
	transport := &http.Transport{MaxIdleConns: *c * 2, MaxIdleConnsPerHost: *c * 2, DisableCompression: true}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 15 * time.Second}
	var errors atomic.Int64
	var totalBytes atomic.Int64
	var errorMu sync.Mutex
	var errorExamples []string
	fail := func(message string) bool {
		errorMu.Lock()
		defer errorMu.Unlock()
		if len(errorExamples) < 3 {
			errorExamples = append(errorExamples, message)
		}
		return false
	}
	invoke := func() bool {
		req, _ := http.NewRequest(method, *base+path, bytes.NewReader(body))
		r, e := client.Do(req)
		if e != nil {
			return fail(e.Error())
		}
		defer r.Body.Close()
		b, e := io.ReadAll(r.Body)
		if e != nil {
			return fail(fmt.Sprintf("status=%d bytes=%d read=%v", r.StatusCode, len(b), e))
		}
		if r.StatusCode != 200 {
			return fail(fmt.Sprintf("status=%d body=%.256s", r.StatusCode, b))
		}
		if want != nil && !bytes.Equal(b, want) {
			return fail(fmt.Sprintf("body mismatch: got %d bytes, expected %d", len(b), len(want)))
		}
		if *scenario == "embedding" {
			var vector []float64
			if json.Unmarshal(b, &vector) != nil || len(vector) != 384 {
				return fail("invalid embedding dimensions")
			}
			var length float64
			for _, value := range vector {
				if math.IsNaN(value) || math.IsInf(value, 0) {
					return fail("non-finite embedding")
				}
				length += value * value
			}
			if math.Abs(length-1) > 1e-5 || math.Abs(vector[0]-(-0.0060602049343287945)) > 1e-6 {
				return fail("embedding value mismatch")
			}
		} else if want == nil {
			var data map[string]any
			if json.Unmarshal(b, &data) != nil {
				return fail("invalid JSON response")
			}
			if *scenario == "json" && data["body"] != string(body) {
				return fail("JSON body mismatch")
			}
			if *scenario == "crypto" && (data["web"] == nil || data["web"] != data["node"]) {
				return fail("crypto digest mismatch")
			}
		}
		totalBytes.Add(int64(len(b)))
		return true
	}
	for i := 0; i < 20; i++ {
		if !invoke() {
			fmt.Fprintln(os.Stderr, "warmup failed")
			os.Exit(1)
		}
	}
	totalBytes.Store(0)
	start := time.Now()
	deadline := start.Add(*duration)
	var wg sync.WaitGroup
	all := make([][]float64, *c)
	for i := 0; i < *c; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for time.Now().Before(deadline) {
				begin := time.Now()
				ok := invoke()
				elapsed := float64(time.Since(begin).Nanoseconds()) / 1e6
				if !ok {
					errors.Add(1)
				}
				all[i] = append(all[i], elapsed)
			}
		}(i)
	}
	wg.Wait()
	elapsed := time.Since(start).Seconds()
	var latency []float64
	for _, list := range all {
		latency = append(latency, list...)
	}
	sort.Float64s(latency)
	pct := func(p float64) float64 {
		if len(latency) == 0 {
			return 0
		}
		return latency[int(float64(len(latency)-1)*p)]
	}
	output := result{URL: *base, Scenario: *scenario, Concurrency: *c, Duration: elapsed, Requests: len(latency), Errors: errors.Load(), RPS: float64(int64(len(latency))-errors.Load()) / elapsed, P50: pct(.5), P95: pct(.95), P99: pct(.99), Bytes: totalBytes.Load(), ErrorExamples: errorExamples}
	_ = json.NewEncoder(os.Stdout).Encode(output)
	if output.Errors != 0 {
		os.Exit(1)
	}
}
