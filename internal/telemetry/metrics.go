package telemetry

import (
	"encoding/json"
	"fmt"
	"math"
	"sort"
	"time"

	collector "go.opentelemetry.io/proto/otlp/collector/metrics/v1"
	common "go.opentelemetry.io/proto/otlp/common/v1"
	metrics "go.opentelemetry.io/proto/otlp/metrics/v1"
	resource "go.opentelemetry.io/proto/otlp/resource/v1"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

var defaultBounds = []float64{0, 5, 10, 25, 50, 75, 100, 250, 500, 750, 1000, 2500, 5000, 7500, 10000}

type metricRecord struct {
	Kind        string          `json:"kind"`
	Name        string          `json:"name"`
	Description string          `json:"description"`
	Unit        string          `json:"unit"`
	Bounds      []float64       `json:"bounds"`
	Value       float64         `json:"value"`
	Attributes  json.RawMessage `json:"attributes"`
}
type point struct {
	attrs           []*common.KeyValue
	start           uint64
	value, previous float64
	count           uint64
	sum, min, max   float64
	buckets         []uint64
	dirty           bool
}
type instrument struct {
	scope  Scope
	record metricRecord
	points map[string]*point
}
type aggregation struct {
	temporality string
	instruments map[string]*instrument
}

func newAggregation(temporality string) *aggregation {
	return &aggregation{temporality: temporality, instruments: map[string]*instrument{}}
}
func (a *aggregation) add(e entry) error {
	var r metricRecord
	if err := json.Unmarshal(e.data.Record, &r); err != nil {
		return err
	}
	if r.Name == "" || math.IsNaN(r.Value) || math.IsInf(r.Value, 0) {
		return fmt.Errorf("invalid metric")
	}
	switch r.Kind {
	case "counter", "observableCounter":
		if r.Value < 0 {
			return fmt.Errorf("negative counter")
		}
	case "gauge", "updown", "observableGauge", "observableUpdown", "histogram":
	default:
		return fmt.Errorf("invalid instrument")
	}
	if r.Kind == "histogram" {
		if r.Bounds == nil {
			r.Bounds = defaultBounds
		}
		for i, b := range r.Bounds {
			if math.IsNaN(b) || math.IsInf(b, 0) || i > 0 && b <= r.Bounds[i-1] {
				return fmt.Errorf("invalid boundaries")
			}
		}
	}
	definition, _ := json.Marshal([]any{e.data.Scope, r.Kind, r.Name, r.Description, r.Unit, r.Bounds})
	key := string(definition)
	inst := a.instruments[key]
	if inst == nil {
		if len(a.instruments) >= 10000 {
			return fmt.Errorf("instrument capacity exceeded")
		}
		inst = &instrument{scope: e.data.Scope, record: r, points: map[string]*point{}}
		a.instruments[key] = inst
	}
	if len(r.Attributes) == 0 {
		r.Attributes = json.RawMessage("[]")
	}
	decoded := &metrics.NumberDataPoint{}
	if err := protojson.Unmarshal(append(append([]byte(`{"attributes":`), r.Attributes...), '}'), decoded); err != nil {
		return err
	}
	byKey := map[string]*common.KeyValue{}
	for _, kv := range decoded.Attributes {
		byKey[kv.Key] = kv
	}
	keys := make([]string, 0, len(byKey))
	for k := range byKey {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	attrs := make([]*common.KeyValue, 0, len(keys))
	for _, k := range keys {
		attrs = append(attrs, byKey[k])
	}
	b, _ := (protojson.MarshalOptions{UseEnumNumbers: true}).Marshal(&metrics.NumberDataPoint{Attributes: attrs})
	pointKey := string(b)
	p := inst.points[pointKey]
	if p == nil {
		if len(inst.points) >= 2000 {
			pointKey = "overflow"
			attrs = []*common.KeyValue{{Key: "otel.metric.overflow", Value: &common.AnyValue{Value: &common.AnyValue_BoolValue{BoolValue: true}}}}
			p = inst.points[pointKey]
		}
		if p == nil {
			p = &point{attrs: attrs, start: uint64(time.Now().UnixNano()), min: math.Inf(1), max: math.Inf(-1), buckets: make([]uint64, len(r.Bounds)+1)}
			inst.points[pointKey] = p
		}
	}
	switch r.Kind {
	case "histogram":
		p.count++
		p.sum += r.Value
		p.min = math.Min(p.min, r.Value)
		p.max = math.Max(p.max, r.Value)
		p.buckets[sort.SearchFloat64s(r.Bounds, r.Value)]++
	case "counter", "updown":
		p.value += r.Value
	default:
		p.value = r.Value
	}
	p.dirty = true
	return nil
}
func (a *aggregation) snapshot(res *resource.Resource) proto.Message {
	result := &metrics.ResourceMetrics{Resource: res}
	now := uint64(time.Now().UnixNano())
	keys := make([]string, 0, len(a.instruments))
	for k := range a.instruments {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, key := range keys {
		i := a.instruments[key]
		r := i.record
		delta := a.temporality == "delta" || a.temporality == "lowmemory" && (r.Kind == "counter" || r.Kind == "histogram" || r.Kind == "observableCounter")
		temporality := metrics.AggregationTemporality_AGGREGATION_TEMPORALITY_CUMULATIVE
		if delta {
			temporality = metrics.AggregationTemporality_AGGREGATION_TEMPORALITY_DELTA
		}
		m := &metrics.Metric{Name: r.Name, Description: r.Description, Unit: r.Unit}
		sum := &metrics.Sum{AggregationTemporality: temporality, IsMonotonic: r.Kind == "counter" || r.Kind == "observableCounter"}
		gauge := &metrics.Gauge{}
		hist := &metrics.Histogram{AggregationTemporality: temporality}
		pointKeys := make([]string, 0, len(i.points))
		for k := range i.points {
			pointKeys = append(pointKeys, k)
		}
		sort.Strings(pointKeys)
		for _, k := range pointKeys {
			p := i.points[k]
			if delta && !p.dirty {
				continue
			}
			if r.Kind == "histogram" {
				if p.count == 0 {
					continue
				}
				sumValue, minValue, maxValue := p.sum, p.min, p.max
				hist.DataPoints = append(hist.DataPoints, &metrics.HistogramDataPoint{Attributes: p.attrs, StartTimeUnixNano: p.start, TimeUnixNano: now, Count: p.count, Sum: &sumValue, Min: &minValue, Max: &maxValue, ExplicitBounds: r.Bounds, BucketCounts: append([]uint64(nil), p.buckets...)})
				if delta {
					p.count = 0
					p.sum = 0
					p.min = math.Inf(1)
					p.max = math.Inf(-1)
					clear(p.buckets)
				}
			} else {
				value := p.value
				if delta && (r.Kind == "observableCounter" || r.Kind == "observableUpdown") {
					value -= p.previous
					p.previous = p.value
				}
				n := &metrics.NumberDataPoint{Attributes: p.attrs, StartTimeUnixNano: p.start, TimeUnixNano: now, Value: &metrics.NumberDataPoint_AsDouble{AsDouble: value}}
				if r.Kind == "gauge" || r.Kind == "observableGauge" {
					n.StartTimeUnixNano = 0
					gauge.DataPoints = append(gauge.DataPoints, n)
				} else {
					sum.DataPoints = append(sum.DataPoints, n)
				}
				if delta && (r.Kind == "counter" || r.Kind == "updown") {
					p.value = 0
				}
			}
			p.dirty = false
			if delta {
				p.start = now
			}
		}
		switch {
		case len(hist.DataPoints) > 0:
			m.Data = &metrics.Metric_Histogram{Histogram: hist}
		case len(gauge.DataPoints) > 0:
			m.Data = &metrics.Metric_Gauge{Gauge: gauge}
		case len(sum.DataPoints) > 0:
			m.Data = &metrics.Metric_Sum{Sum: sum}
		default:
			continue
		}
		result.ScopeMetrics = append(result.ScopeMetrics, &metrics.ScopeMetrics{Scope: scopeValue(i.scope), SchemaUrl: i.scope.SchemaURL, Metrics: []*metrics.Metric{m}})
	}
	if len(result.ScopeMetrics) == 0 {
		return nil
	}
	return &collector.ExportMetricsServiceRequest{ResourceMetrics: []*metrics.ResourceMetrics{result}}
}
