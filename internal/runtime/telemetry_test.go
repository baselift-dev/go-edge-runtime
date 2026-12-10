package runtime

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zhangjunzhao/go-edge-runtime/internal/telemetry"
)

type collectedTelemetry struct {
	mu       sync.Mutex
	messages []map[string]any
}

func telemetryCollector(t *testing.T) *collectedTelemetry {
	t.Helper()
	c := &collectedTelemetry{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("x-export-secret") != "host-only-synthetic" {
			t.Errorf("export header missing")
		}
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
		}
		c.mu.Lock()
		c.messages = append(c.messages, body)
		c.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, "{}")
	}))
	t.Cleanup(server.Close)
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", server.URL)
	t.Setenv("OTEL_EXPORTER_OTLP_PROTOCOL", "http/json")
	t.Setenv("OTEL_EXPORTER_OTLP_HEADERS", "x-export-secret=host-only-synthetic")
	t.Setenv("OTEL_BSP_SCHEDULE_DELAY", "25")
	t.Setenv("OTEL_BLRP_SCHEDULE_DELAY", "25")
	t.Setenv("OTEL_METRIC_EXPORT_INTERVAL", "50")
	return c
}
func (c *collectedTelemetry) records(resourceKey, scopeKey, recordKey string) []map[string]any {
	c.mu.Lock()
	defer c.mu.Unlock()
	result := []map[string]any{}
	for _, msg := range c.messages {
		resources, _ := msg[resourceKey].([]any)
		for _, r := range resources {
			scopes, _ := r.(map[string]any)[scopeKey].([]any)
			for _, s := range scopes {
				records, _ := s.(map[string]any)[recordKey].([]any)
				for _, record := range records {
					result = append(result, record.(map[string]any))
				}
			}
		}
	}
	return result
}
func (c *collectedTelemetry) wait(t *testing.T, check func() bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for !check() {
		if time.Now().After(deadline) {
			t.Fatal("telemetry not collected before deadline")
		}
		time.Sleep(10 * time.Millisecond)
	}
}
func TestTelemetryConcurrentContextAndFinalBackgroundFlush(t *testing.T) {
	collected := telemetryCollector(t)
	zero := uint64(0)
	m, root := fixtureManager(t, `Deno.serve(async req=>{
 const api=globalThis[Symbol.for("opentelemetry.js.api.1")];
 return api.trace.getTracer("isolation").startActiveSpan("custom",async span=>{
  await new Promise(r=>setTimeout(r,5));
  const context=span.spanContext();
  const active=api.context.active().getValue(Symbol.for("OpenTelemetry Context Key SPAN")).spanContext();
  span.setAttribute("after-await",true);span.end();
  EdgeRuntime.waitUntil(new Promise(resolve=>setTimeout(()=>{
   const late=api.trace.getTracer("isolation").startSpan("background");late.end();console.log("background-finished");resolve();
  },30)));
  return Response.json({context,active,secret:Deno.env.get("OTEL_EXPORTER_OTLP_HEADERS")??null});
 });
});`, 8)
	w := createTestWorker(t, m, WorkerOptions{ServicePath: root, OtelConfig: &telemetry.WorkerConfig{Tracing: true, Console: "Replace", Propagators: []string{"TraceContext", "Baggage"}}, WorkerTimeoutMs: &zero, CPUTimeSoftLimitMs: &zero, CPUTimeHardLimitMs: &zero})
	var wg sync.WaitGroup
	for _, digit := range []string{"1", "2", "3", "4", "5", "6"} {
		wg.Add(1)
		go func(digit string) {
			defer wg.Done()
			req := httptest.NewRequest("GET", "http://function.test/", nil)
			req.Header.Set("traceparent", "00-"+strings.Repeat(digit, 32)+"-2222222222222222-01")
			response := httptest.NewRecorder()
			m.proxy(response, req, w, "")
			var body struct {
				Context, Active struct {
					TraceID string `json:"traceId"`
				}
				Secret *string
			}
			if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
				t.Error(err)
				return
			}
			if response.Code != 200 || body.Context.TraceID != strings.Repeat(digit, 32) || body.Active.TraceID != body.Context.TraceID || body.Secret != nil {
				t.Errorf("context/secret mismatch: %d %s", response.Code, response.Body.String())
			}
		}(digit)
	}
	wg.Wait()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	m.Close(ctx)
	spans := collected.records("resourceSpans", "scopeSpans", "spans")
	custom, background := 0, 0
	for _, s := range spans {
		switch s["name"] {
		case "custom":
			custom++
		case "background":
			background++
		}
	}
	if custom != 6 || background != 6 {
		t.Fatalf("custom=%d background=%d spans=%v", custom, background, spans)
	}
	if got := len(collected.records("resourceLogs", "scopeLogs", "logRecords")); got != 6 {
		t.Fatalf("background logs: %d", got)
	}
}
func TestTelemetryObservableMetricsAndNativeValidation(t *testing.T) {
	c := telemetryCollector(t)
	zero := uint64(0)
	m, root := fixtureManager(t, `const meter=globalThis[Symbol.for("opentelemetry.js.api.1")].metrics.getMeter("observables");
 const counter=meter.createObservableCounter("parity.observable");counter.addCallback(result=>result.observe(7,{kind:"single"}));
 const gauge=meter.createObservableGauge("parity.batch");const callback=result=>result.observe(gauge,3,{kind:"batch"});meter.addBatchObservableCallback(callback,[gauge]);
 const removable=result=>result.observe(gauge,99);meter.addBatchObservableCallback(removable,[gauge]);meter.removeBatchObservableCallback(removable,[gauge]);
 Deno.serve(()=>{let invalid=false;try{meter.createCounter("invalid",{valueType:0})}catch(e){invalid=e.message==="Only valueType: DOUBLE is supported"};return Response.json({invalid});});`, 2)
	w := createTestWorker(t, m, WorkerOptions{ServicePath: root, OtelConfig: &telemetry.WorkerConfig{Metrics: true}, WorkerTimeoutMs: &zero, CPUTimeSoftLimitMs: &zero, CPUTimeHardLimitMs: &zero})
	if r := invokeTest(t, m, w); r.Code != 200 || r.Body.String() != `{"invalid":true}` {
		t.Fatalf("%d %s", r.Code, r.Body.String())
	}
	c.wait(t, func() bool {
		records := c.records("resourceMetrics", "scopeMetrics", "metrics")
		single, batch := false, false
		for _, r := range records {
			single = single || r["name"] == "parity.observable"
			batch = batch || r["name"] == "parity.batch"
		}
		return single && batch
	})
	records := c.records("resourceMetrics", "scopeMetrics", "metrics")
	for _, r := range records {
		if r["name"] == "parity.batch" {
			points := r["gauge"].(map[string]any)["dataPoints"].([]any)
			if len(points) != 1 || points[0].(map[string]any)["asDouble"] != float64(3) {
				t.Fatalf("removed observer ran: %v", r)
			}
		}
	}
}
func TestTelemetryPrivateInitializationCannotEnableDisabledWorker(t *testing.T) {
	c := telemetryCollector(t)
	m, root := fixtureManager(t, `Deno.serve(async()=>{
 const base=new URL(Deno.env.get("ENGINE_MODULES_RELATIVE"),import.meta.url).href;
 const api=await import(base+"/telemetry.ts"), ops=await import(base+"/telemetry-ops.js");let sealed=0;
 for(const fn of [()=>api.initialize({tracing_enabled:true},()=>{}),()=>api.bootstrap([1,1,2]),()=>ops.initializeTelemetryOps({},()=>{})]){try{fn()}catch(e){if(e.message.includes("already been initialized"))sealed++}}
 const span=api.telemetry.tracerProvider.getTracer("attempt").startSpan("disabled-attempt");span.end();
 return Response.json({sealed,global:!!globalThis[Symbol.for("opentelemetry.js.api.1")],ops:typeof ops.core.ops,secret:Deno.env.get("OTEL_EXPORTER_OTLP_HEADERS")??null});
});`, 2)
	relative, err := filepath.Rel(root, filepath.Dir(m.bootstrap))
	if err != nil {
		t.Fatal(err)
	}
	w := createTestWorker(t, m, WorkerOptions{ServicePath: root, EnvVars: [][2]string{{"ENGINE_MODULES_RELATIVE", relative}}})
	r := invokeTest(t, m, w)
	if r.Code != 200 || r.Body.String() != `{"sealed":3,"global":false,"ops":"undefined","secret":null}` {
		t.Fatalf("%d %s", r.Code, r.Body.String())
	}
	m.Close(context.Background())
	if len(c.records("resourceSpans", "scopeSpans", "spans")) != 0 {
		t.Fatal("private import enabled disabled telemetry")
	}
}
