// Decode collected OTLP/HTTP protobuf using the official generated schema.
package main

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	logcollector "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	metriccollector "go.opentelemetry.io/proto/otlp/collector/metrics/v1"
	tracecollector "go.opentelemetry.io/proto/otlp/collector/trace/v1"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"os"
	"strings"
)

func main() {
	var rows []struct {
		Path    string `json:"path"`
		BodyHex string `json:"bodyHex"`
	}
	if err := json.NewDecoder(os.Stdin).Decode(&rows); err != nil {
		panic(err)
	}
	out := make([]json.RawMessage, 0, len(rows))
	for _, r := range rows {
		var message proto.Message
		switch {
		case strings.HasSuffix(r.Path, "/traces"):
			message = &tracecollector.ExportTraceServiceRequest{}
		case strings.HasSuffix(r.Path, "/logs"):
			message = &logcollector.ExportLogsServiceRequest{}
		case strings.HasSuffix(r.Path, "/metrics"):
			message = &metriccollector.ExportMetricsServiceRequest{}
		default:
			panic(fmt.Errorf("unknown OTLP path %s", r.Path))
		}
		raw, err := hex.DecodeString(r.BodyHex)
		if err != nil {
			panic(err)
		}
		if err = proto.Unmarshal(raw, message); err != nil {
			panic(err)
		}
		body, err := (protojson.MarshalOptions{UseEnumNumbers: true}).Marshal(message)
		if err != nil {
			panic(err)
		}
		out = append(out, body)
	}
	if err := json.NewEncoder(os.Stdout).Encode(out); err != nil {
		panic(err)
	}
}
