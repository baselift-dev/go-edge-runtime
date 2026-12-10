package telemetry

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	logcollector "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	tracecollector "go.opentelemetry.io/proto/otlp/collector/trace/v1"
	common "go.opentelemetry.io/proto/otlp/common/v1"
	logs "go.opentelemetry.io/proto/otlp/logs/v1"
	resource "go.opentelemetry.io/proto/otlp/resource/v1"
	traces "go.opentelemetry.io/proto/otlp/trace/v1"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

type Scope struct {
	Name      string `json:"name"`
	Version   string `json:"version"`
	SchemaURL string `json:"schemaUrl"`
}
type Observation struct {
	Signal string          `json:"signal"`
	Scope  Scope           `json:"scope"`
	Record json.RawMessage `json:"record"`
}
type entry struct {
	data   Observation
	attrs  []*common.KeyValue
	worker string
}
type Exporter struct {
	config    Config
	client    *http.Client
	resource  *resource.Resource
	queue     chan entry
	stop      chan struct{}
	done      chan struct{}
	mu        sync.RWMutex
	closed    bool
	cancel    context.CancelFunc
	ctx       context.Context
	closeOnce sync.Once
	Dropped   atomic.Uint64
	Errors    atomic.Uint64
}

func stringAttribute(k, v string) *common.KeyValue {
	return &common.KeyValue{Key: k, Value: &common.AnyValue{Value: &common.AnyValue_StringValue{StringValue: v}}}
}
func New(c Config) *Exporter {
	ctx, cancel := context.WithCancel(context.Background())
	e := &Exporter{config: c, queue: make(chan entry, 2048), stop: make(chan struct{}), done: make(chan struct{}), ctx: ctx, cancel: cancel, resource: &resource.Resource{}, client: &http.Client{Transport: c.transport}}
	keys := make([]string, 0, len(c.resource))
	for k := range c.resource {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		e.resource.Attributes = append(e.resource.Attributes, stringAttribute(k, c.resource[k]))
	}
	go e.run()
	return e
}
func (e *Exporter) Submit(o Observation, worker, kind string, attributes map[string]any) {
	if e == nil || len(o.Record) > 512<<10 {
		return
	}
	if _, ok := e.config.signals[o.Signal]; !ok {
		return
	}
	a := []*common.KeyValue{stringAttribute("edge_runtime.worker.kind", kind)}
	keys := make([]string, 0, len(attributes))
	for k := range attributes {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		v, ok := attributes[k].(string)
		if !ok {
			raw, err := json.Marshal(attributes[k])
			if err != nil {
				continue
			}
			v = string(raw)
		}
		if k == "edge_runtime.worker.kind" {
			a[0] = stringAttribute(k, v)
		} else {
			a = append(a, stringAttribute(k, v))
		}
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	if e.closed {
		return
	}
	select {
	case e.queue <- entry{o, a, worker}:
	default:
		e.Dropped.Add(1)
	}
}
func (e *Exporter) Close(ctx context.Context) {
	if e == nil {
		return
	}
	e.closeOnce.Do(func() { e.mu.Lock(); e.closed = true; close(e.stop); e.mu.Unlock() })
	select {
	case <-e.done:
	case <-ctx.Done():
		e.cancel()
		<-e.done
	}
	e.config.transport.CloseIdleConnections()
}
func (e *Exporter) run() {
	defer close(e.done)
	defer e.cancel()
	tickers := map[string]*time.Ticker{}
	for k, c := range e.config.signals {
		tickers[k] = time.NewTicker(c.interval)
		defer tickers[k].Stop()
	}
	batches := map[string][]entry{}
	aggregate := newAggregation(e.config.temporality)
	receive := func(v entry) {
		if v.data.Signal == "metrics" {
			if err := aggregate.add(v); err != nil {
				e.Dropped.Add(1)
			}
		} else {
			batches[v.data.Signal] = append(batches[v.data.Signal], v)
		}
	}
	flush := func(signal string) {
		batch := batches[signal]
		batches[signal] = nil
		var message proto.Message
		if signal == "metrics" {
			message = aggregate.snapshot(e.resource)
		} else {
			message = e.batch(signal, batch)
		}
		if message != nil {
			if err := e.export(e.ctx, signal, message); err != nil {
				e.Errors.Add(1)
			}
		}
	}
	for {
		select {
		case v := <-e.queue:
			receive(v)
			if len(batches[v.data.Signal]) >= e.config.signals[v.data.Signal].maxBatch {
				flush(v.data.Signal)
			}
		case <-tickers["traces"].C:
			flush("traces")
		case <-tickers["logs"].C:
			flush("logs")
		case <-tickers["metrics"].C:
			flush("metrics")
		case <-e.stop:
			for {
				select {
				case v := <-e.queue:
					receive(v)
				default:
					flush("traces")
					flush("logs")
					flush("metrics")
					return
				}
			}
		case <-e.ctx.Done():
			return
		}
	}
}
func scopeValue(s Scope) *common.InstrumentationScope {
	return &common.InstrumentationScope{Name: s.Name, Version: s.Version}
}

// OTLP JSON uses hexadecimal IDs, unlike ordinary protobuf JSON byte fields.
// Normalize only ID fields and leave opaque bytesValue attributes untouched.
func convertIDs(value any, toHex bool) error {
	switch v := value.(type) {
	case map[string]any:
		for k, x := range v {
			if k == "traceId" || k == "spanId" || k == "parentSpanId" {
				if text, ok := x.(string); ok && text != "" {
					var raw []byte
					var err error
					if toHex {
						raw, err = base64.StdEncoding.DecodeString(text)
					} else {
						raw, err = hex.DecodeString(text)
					}
					if err != nil {
						return err
					}
					if toHex {
						v[k] = hex.EncodeToString(raw)
					} else {
						v[k] = base64.StdEncoding.EncodeToString(raw)
					}
				}
			} else if err := convertIDs(x, toHex); err != nil {
				return err
			}
		}
	case []any:
		for _, x := range v {
			if err := convertIDs(x, toHex); err != nil {
				return err
			}
		}
	}
	return nil
}
func decodeRecord(raw []byte, target proto.Message) error {
	var value any
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	if err := d.Decode(&value); err != nil {
		return err
	}
	if err := convertIDs(value, false); err != nil {
		return err
	}
	converted, err := json.Marshal(value)
	if err != nil {
		return err
	}
	return protojson.Unmarshal(converted, target)
}
func (e *Exporter) batch(signal string, entries []entry) proto.Message {
	if len(entries) == 0 {
		return nil
	}
	if signal == "traces" {
		r := &traces.ResourceSpans{Resource: e.resource}
		for _, v := range entries {
			s := &traces.Span{}
			if err := decodeRecord(v.data.Record, s); err != nil || len(s.TraceId) != 16 || len(s.SpanId) != 8 {
				e.Dropped.Add(1)
				continue
			}
			s.Attributes = append(s.Attributes, v.attrs...)
			r.ScopeSpans = append(r.ScopeSpans, &traces.ScopeSpans{Scope: scopeValue(v.data.Scope), SchemaUrl: v.data.Scope.SchemaURL, Spans: []*traces.Span{s}})
		}
		if len(r.ScopeSpans) == 0 {
			return nil
		}
		return &tracecollector.ExportTraceServiceRequest{ResourceSpans: []*traces.ResourceSpans{r}}
	}
	r := &logs.ResourceLogs{Resource: e.resource}
	for _, v := range entries {
		s := &logs.LogRecord{}
		if err := decodeRecord(v.data.Record, s); err != nil {
			e.Dropped.Add(1)
			continue
		}
		s.Attributes = append(s.Attributes, v.attrs...)
		r.ScopeLogs = append(r.ScopeLogs, &logs.ScopeLogs{Scope: scopeValue(v.data.Scope), SchemaUrl: v.data.Scope.SchemaURL, LogRecords: []*logs.LogRecord{s}})
	}
	if len(r.ScopeLogs) == 0 {
		return nil
	}
	return &logcollector.ExportLogsServiceRequest{ResourceLogs: []*logs.ResourceLogs{r}}
}
func encode(message proto.Message, protocol string) ([]byte, string, error) {
	if protocol == "http/protobuf" {
		body, err := proto.Marshal(message)
		return body, "application/x-protobuf", err
	}
	body, err := (protojson.MarshalOptions{UseEnumNumbers: true}).Marshal(message)
	if err != nil {
		return nil, "", err
	}
	var data any
	d := json.NewDecoder(bytes.NewReader(body))
	d.UseNumber()
	if err = d.Decode(&data); err != nil {
		return nil, "", err
	}
	if err = convertIDs(data, true); err != nil {
		return nil, "", err
	}
	body, err = json.Marshal(data)
	return body, "application/json", err
}
func (e *Exporter) export(parent context.Context, signal string, message proto.Message) error {
	body, contentType, err := encode(message, e.config.protocol)
	if err != nil {
		return err
	}
	c := e.config.signals[signal]
	ctx, cancel := context.WithTimeout(parent, c.timeout)
	defer cancel()
	delay := 100 * time.Millisecond
	for {
		req, err := http.NewRequestWithContext(ctx, "POST", c.endpoint, bytes.NewReader(body))
		if err != nil {
			return err
		}
		req.Header = c.headers.Clone()
		req.Header.Set("Content-Type", contentType)
		response, err := e.client.Do(req)
		retry := false
		if err == nil {
			_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 1<<20))
			response.Body.Close()
			if response.StatusCode >= 200 && response.StatusCode < 300 {
				return nil
			}
			retry = response.StatusCode == 429 || response.StatusCode == 502 || response.StatusCode == 503 || response.StatusCode == 504
			err = fmt.Errorf("OTLP %s returned HTTP %d", signal, response.StatusCode)
		} else {
			retry = true
		}
		if !retry {
			return err
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
		if delay < time.Second {
			delay *= 2
		}
	}
}
