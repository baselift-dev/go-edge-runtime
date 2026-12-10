package telemetry

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	metriccollector "go.opentelemetry.io/proto/otlp/collector/metrics/v1"
	collector "go.opentelemetry.io/proto/otlp/collector/trace/v1"
	common "go.opentelemetry.io/proto/otlp/common/v1"
	resource "go.opentelemetry.io/proto/otlp/resource/v1"
	trace "go.opentelemetry.io/proto/otlp/trace/v1"
	"google.golang.org/protobuf/proto"
)

const spanJSON = `{"name":"custom","traceId":"11111111111111111111111111111111","spanId":"2222222222222222","parentSpanId":"3333333333333333","startTimeUnixNano":"1789400000000000001","endTimeUnixNano":"1789400000000000002","kind":1,"flags":1,"attributes":[{"key":"large","value":{"intValue":"9223372036854775807"}}],"droppedEventsCount":1}`

func testConfig(t *testing.T, values map[string]string) Config {
	t.Helper()
	c, err := FromEnvironment(func(k string) string { return values[k] })
	if err != nil {
		t.Fatal(err)
	}
	return c
}
func TestJSONAndProtobufKeepOTLPIDsAndInt64(t *testing.T) {
	s := &trace.Span{}
	if err := decodeRecord([]byte(spanJSON), s); err != nil {
		t.Fatal(err)
	}
	message := &collector.ExportTraceServiceRequest{ResourceSpans: []*trace.ResourceSpans{{ScopeSpans: []*trace.ScopeSpans{{Spans: []*trace.Span{s}}}}}}
	for _, protocol := range []string{"http/json", "http/protobuf"} {
		t.Run(protocol, func(t *testing.T) {
			b, ct, err := encode(message, protocol)
			if err != nil {
				t.Fatal(err)
			}
			if protocol == "http/json" {
				if ct != "application/json" || !strings.Contains(string(b), `"traceId":"11111111111111111111111111111111"`) || !strings.Contains(string(b), `"intValue":"9223372036854775807"`) || !strings.Contains(string(b), `"kind":1`) {
					t.Fatalf("invalid OTLP JSON: %s", b)
				}
			} else {
				decoded := &collector.ExportTraceServiceRequest{}
				if err := proto.Unmarshal(b, decoded); err != nil {
					t.Fatal(err)
				}
				if !proto.Equal(message, decoded) {
					t.Fatal("binary lost fields")
				}
			}
		})
	}
}
func TestExporterRetryFlushHeadersAndResource(t *testing.T) {
	var attempts atomic.Int32
	var body []byte
	var mu sync.Mutex
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if r.URL.Path != "/prefix/v1/traces" || r.Header.Get("x-parity") != "local,only" || r.Header.Get("Content-Type") != "application/x-protobuf" {
			t.Errorf("request %s %v", r.URL, r.Header)
		}
		if attempts.Add(1) == 1 {
			w.WriteHeader(503)
			return
		}
		mu.Lock()
		body = b
		mu.Unlock()
		w.WriteHeader(200)
	}))
	defer server.Close()
	c := testConfig(t, map[string]string{"OTEL_EXPORTER_OTLP_ENDPOINT": server.URL + "/prefix/", "OTEL_EXPORTER_OTLP_HEADERS": "x-parity=local%2Conly", "OTEL_SERVICE_NAME": "local-test", "OTEL_RESOURCE_ATTRIBUTES": "service.name=loser,parity.run=synthetic"})
	exporter := New(c)
	exporter.Submit(Observation{Signal: "traces", Scope: Scope{Name: "test", Version: "1.0"}, Record: json.RawMessage(spanJSON)}, "worker", "user", map[string]any{"project": "test"})
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	exporter.Close(ctx)
	if attempts.Load() != 2 || exporter.Errors.Load() != 0 || exporter.Dropped.Load() != 0 {
		t.Fatalf("attempts=%d errors=%d dropped=%d", attempts.Load(), exporter.Errors.Load(), exporter.Dropped.Load())
	}
	mu.Lock()
	defer mu.Unlock()
	data := &collector.ExportTraceServiceRequest{}
	if err := proto.Unmarshal(body, data); err != nil {
		t.Fatal(err)
	}
	res := data.ResourceSpans[0]
	attrs := map[string]string{}
	for _, kv := range res.Resource.Attributes {
		attrs[kv.Key] = kv.Value.GetStringValue()
	}
	if attrs["service.name"] != "local-test" || attrs["parity.run"] != "synthetic" || attrs["telemetry.sdk.language"] != "deno-go" {
		t.Fatalf("resource: %v", attrs)
	}
	s := res.ScopeSpans[0].Spans[0]
	if hex.EncodeToString(s.TraceId) != "11111111111111111111111111111111" || s.DroppedEventsCount != 1 || s.EndTimeUnixNano != 1789400000000000002 {
		t.Fatalf("span: %v", s)
	}
}
func TestExporterShutdownCancelsFailedCollector(t *testing.T) {
	started := make(chan struct{}, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		select {
		case started <- struct{}{}:
		default:
		}
		<-r.Context().Done()
	}))
	defer server.Close()
	c := testConfig(t, map[string]string{"OTEL_EXPORTER_OTLP_ENDPOINT": server.URL, "OTEL_BSP_SCHEDULE_DELAY": "1"})
	e := New(c)
	e.Submit(Observation{Signal: "traces", Record: json.RawMessage(spanJSON)}, "w", "user", nil)
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("no export")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	begin := time.Now()
	e.Close(ctx)
	if time.Since(begin) > 500*time.Millisecond {
		t.Fatal("collector blocks shutdown")
	}
	// Joining and repeated close/late submit must be harmless.
	e.Submit(Observation{Signal: "traces", Record: json.RawMessage(spanJSON)}, "w", "user", nil)
	e.Close(ctx)
}
func TestMetricsAggregateCumulativeAndDelta(t *testing.T) {
	for _, temporality := range []string{"cumulative", "delta"} {
		t.Run(temporality, func(t *testing.T) {
			a := newAggregation(temporality)
			add := func(kind, name string, value float64) {
				b, _ := json.Marshal(map[string]any{"kind": kind, "name": name, "value": value, "attributes": []any{map[string]any{"key": "zone", "value": map[string]any{"stringValue": "a"}}}})
				if err := a.add(entry{data: Observation{Signal: "metrics", Scope: Scope{Name: "fixture"}, Record: b}}); err != nil {
					t.Fatal(err)
				}
			}
			add("counter", "requests", 2)
			add("counter", "requests", 3)
			add("histogram", "duration", 5)
			add("histogram", "duration", 6)
			out := a.snapshot(&resource.Resource{}).(*metriccollector.ExportMetricsServiceRequest)
			count := 0
			for _, scope := range out.ResourceMetrics[0].ScopeMetrics {
				for _, m := range scope.Metrics {
					if s := m.GetSum(); s != nil {
						if s.DataPoints[0].GetAsDouble() != 5 {
							t.Fatal(s)
						}
						count++
					}
					if h := m.GetHistogram(); h != nil {
						p := h.DataPoints[0]
						if p.Count != 2 || p.GetSum() != 11 || p.GetMin() != 5 || p.GetMax() != 6 || p.BucketCounts[1] != 1 || p.BucketCounts[2] != 1 {
							t.Fatal(p)
						}
						count++
					}
				}
			}
			if count != 2 {
				t.Fatal(count)
			}
			next := a.snapshot(&resource.Resource{})
			if temporality == "delta" && next != nil {
				t.Fatal("delta repeated old observations")
			}
			if temporality == "cumulative" && next == nil {
				t.Fatal("lost cumulative observations")
			}
		})
	}
}
func TestSignalEndpointAndInvalidProtocol(t *testing.T) {
	c := testConfig(t, map[string]string{"OTEL_EXPORTER_OTLP_ENDPOINT": "http://localhost:4318/base", "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT": "http://localhost:9999/custom"})
	if c.signals["traces"].endpoint != "http://localhost:9999/custom" || c.signals["metrics"].endpoint != "http://localhost:4318/base/v1/metrics" {
		t.Fatal(c.signals)
	}
	_, err := FromEnvironment(func(k string) string {
		if k == "OTEL_EXPORTER_OTLP_PROTOCOL" {
			return "grpc"
		}
		return ""
	})
	if err == nil {
		t.Fatal("native unsupported protocol accepted")
	}
}
func TestAttributeBytesAreNotTreatedAsTraceIDs(t *testing.T) {
	kv := &common.AnyValue{Value: &common.AnyValue_BytesValue{BytesValue: []byte{1, 2, 3}}}
	s := &trace.Span{TraceId: make([]byte, 16), SpanId: make([]byte, 8), Attributes: []*common.KeyValue{{Key: "data", Value: kv}}}
	b, _, err := encode(s, "http/json")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"bytesValue":"AQID"`) {
		t.Fatal(string(b))
	}
}
