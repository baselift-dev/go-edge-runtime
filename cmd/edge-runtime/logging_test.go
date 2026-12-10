package main

import (
	"bytes"
	"reflect"
	"strings"
	"testing"
)

func TestGlobalLogFlagPlacement(t *testing.T) {
	for _, args := range [][]string{{"--verbose", "start", "--main-service", "hello", "--log-source"}, {"start", "-v", "--log-source", "--main-service", "hello"}} {
		remaining, options, err := parseGlobalOptions(args)
		if err != nil || !reflect.DeepEqual(remaining, []string{"start", "--main-service", "hello"}) || options != (logOptions{verbose: true, source: true}) {
			t.Fatalf("%v: %v %+v %v", args, remaining, options, err)
		}
	}
	args := []string{"start", "--main-service=--quiet", "--", "-v"}
	remaining, options, err := parseGlobalOptions(args)
	if err != nil || options != (logOptions{}) || !reflect.DeepEqual(remaining, args) {
		t.Fatalf("argument value changed: %v %+v %v", remaining, options, err)
	}
	if _, _, err := parseGlobalOptions([]string{"-v", "start", "--quiet"}); err == nil {
		t.Fatal("conflicting log controls accepted")
	}
}

func TestHostLogFilteringAndSource(t *testing.T) {
	for _, options := range []logOptions{{}, {verbose: true}, {quiet: true}, {source: true}} {
		var output bytes.Buffer
		logger := options.logger(&output)
		logger.Debug("HOST_DEBUG")
		logger.Info("HOST_INFO")
		logger.Error("HOST_ERROR")
		text := output.String()
		if strings.Contains(text, "HOST_DEBUG") != options.verbose || strings.Contains(text, "HOST_INFO") == options.quiet || strings.Contains(text, "HOST_ERROR") == options.quiet || strings.Contains(text, "source=") != options.source {
			t.Fatalf("log options %+v: %s", options, text)
		}
	}
}
