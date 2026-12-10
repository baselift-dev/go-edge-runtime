package runtime

import "testing"

func TestRuntimeEscapeErrorExtractsEventLoopFailure(t *testing.T) {
	const line = "runtime has escaped from the event loop unexpectedly: event loop error: ReferenceError: require is not defined"
	if got, want := runtimeEscapeError(line), "event loop error: ReferenceError: require is not defined"; got != want {
		t.Fatalf("runtimeEscapeError = %q, want %q", got, want)
	}
	if got := runtimeEscapeError("early termination has been triggered: isolate: id"); got != "" {
		t.Fatalf("ordinary lifecycle log was classified as runtime failure: %q", got)
	}
}
