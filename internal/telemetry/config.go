// Package telemetry owns OTLP transport and aggregation outside function engines.
package telemetry

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

type WorkerConfig struct {
	Tracing     bool     `json:"tracing_enabled"`
	Metrics     bool     `json:"metrics_enabled"`
	Console     string   `json:"console"`
	Propagators []string `json:"propagators"`
}

// Native serde ignores unknown telemetry fields, including camelCase names.
// Keep that behavior even when the surrounding control decoder is strict.
func (c *WorkerConfig) UnmarshalJSON(data []byte) error {
	type plain WorkerConfig
	return json.Unmarshal(data, (*plain)(c))
}

func (c *WorkerConfig) Validate() error {
	if c.Console == "" {
		c.Console = "Ignore"
	}
	if c.Console != "Ignore" && c.Console != "Capture" && c.Console != "Replace" {
		return fmt.Errorf("unknown console variant %q", c.Console)
	}
	for _, p := range c.Propagators {
		if p != "TraceContext" && p != "Baggage" && p != "None" {
			return fmt.Errorf("unknown propagator variant %q", p)
		}
	}
	return nil
}

type signalConfig struct {
	endpoint          string
	headers           http.Header
	timeout, interval time.Duration
	maxBatch          int
}
type Config struct {
	protocol, temporality string
	signals               map[string]signalConfig
	resource              map[string]string
	transport             *http.Transport
	EndpointConfigured    bool
}

func duration(get func(string) string, key string, fallback time.Duration) time.Duration {
	n, e := strconv.ParseUint(get(key), 10, 63)
	if e != nil || n == 0 || n > uint64((1<<63-1)/int64(time.Millisecond)) {
		return fallback
	}
	return time.Duration(n) * time.Millisecond
}
func FromEnvironment(get func(string) string) (Config, error) {
	c := Config{protocol: get("OTEL_EXPORTER_OTLP_PROTOCOL"), temporality: strings.ToLower(get("OTEL_EXPORTER_OTLP_METRICS_TEMPORALITY_PREFERENCE")), signals: map[string]signalConfig{}, resource: map[string]string{}}
	if c.protocol == "" {
		c.protocol = "http/protobuf"
	}
	if c.protocol != "http/protobuf" && c.protocol != "http/json" {
		return c, fmt.Errorf("Env var OTEL_EXPORTER_OTLP_PROTOCOL specifies an unsupported protocol: %s", c.protocol)
	}
	if c.temporality == "" {
		c.temporality = "cumulative"
	}
	if c.temporality != "cumulative" && c.temporality != "delta" && c.temporality != "lowmemory" {
		return c, fmt.Errorf("Invalid value for OTEL_EXPORTER_OTLP_METRICS_TEMPORALITY_PREFERENCE: %s", c.temporality)
	}
	for _, pair := range strings.Split(get("OTEL_RESOURCE_ATTRIBUTES"), ",") {
		k, v, ok := strings.Cut(pair, "=")
		if ok && strings.TrimSpace(k) != "" {
			c.resource[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	if name := get("OTEL_SERVICE_NAME"); name != "" {
		c.resource["service.name"] = name
	}
	if c.resource["service.name"] == "" {
		c.resource["service.name"] = "unknown_service"
	}
	// Describe the actual implementation; never identify this exporter as Rust.
	for k, v := range map[string]string{"process.runtime.name": "deno", "process.runtime.version": "2.1.4", "telemetry.sdk.name": "go-edge-opentelemetry", "telemetry.sdk.language": "deno-go", "telemetry.sdk.version": "0.1.0"} {
		c.resource[k] = v
	}
	global := get("OTEL_EXPORTER_OTLP_ENDPOINT")
	c.EndpointConfigured = global != ""
	if global == "" {
		global = "http://localhost:4318"
	}
	for _, signal := range []string{"traces", "metrics", "logs"} {
		prefix := "OTEL_EXPORTER_OTLP_" + strings.ToUpper(signal) + "_"
		endpoint := get(prefix + "ENDPOINT")
		if endpoint == "" {
			endpoint = strings.TrimRight(global, "/") + "/v1/" + signal
		}
		parsed, e := url.Parse(endpoint)
		if e != nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
			return c, fmt.Errorf("invalid OTLP %s endpoint", signal)
		}
		h := get(prefix + "HEADERS")
		if h == "" {
			h = get("OTEL_EXPORTER_OTLP_HEADERS")
		}
		headers := http.Header{}
		for _, pair := range strings.Split(h, ",") {
			k, v, ok := strings.Cut(pair, "=")
			if !ok {
				continue
			}
			v, e = url.PathUnescape(strings.TrimSpace(v))
			if e != nil {
				return c, fmt.Errorf("invalid OTLP header encoding")
			}
			headers.Add(strings.TrimSpace(k), v)
		}
		sc := signalConfig{endpoint: endpoint, headers: headers, timeout: duration(get, prefix+"TIMEOUT", duration(get, "OTEL_EXPORTER_OTLP_TIMEOUT", 10*time.Second)), maxBatch: 512}
		switch signal {
		case "traces":
			sc.interval = duration(get, "OTEL_BSP_SCHEDULE_DELAY", 5*time.Second)
		case "logs":
			sc.interval = duration(get, "OTEL_BLRP_SCHEDULE_DELAY", time.Second)
		case "metrics":
			sc.interval = duration(get, "OTEL_METRIC_EXPORT_INTERVAL", 60*time.Second)
		}
		c.signals[signal] = sc
	}
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	if file := get("OTEL_EXPORTER_OTLP_CERTIFICATE"); file != "" {
		pem, e := os.ReadFile(file)
		if e != nil {
			return c, e
		}
		roots, e := x509.SystemCertPool()
		if e != nil {
			roots = x509.NewCertPool()
		}
		if !roots.AppendCertsFromPEM(pem) {
			return c, fmt.Errorf("invalid OTLP CA certificate")
		}
		t.TLSClientConfig.RootCAs = roots
	}
	key, cert := get("OTEL_EXPORTER_OTLP_CLIENT_KEY"), get("OTEL_EXPORTER_OTLP_CLIENT_CERTIFICATE")
	if key != "" || cert != "" {
		pair, e := tls.LoadX509KeyPair(cert, key)
		if e != nil {
			return c, e
		}
		t.TLSClientConfig.Certificates = []tls.Certificate{pair}
	}
	c.transport = t
	return c, nil
}
func (c Config) MetricInterval() time.Duration { return c.signals["metrics"].interval }
