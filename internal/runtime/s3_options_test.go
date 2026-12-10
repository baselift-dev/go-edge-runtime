package runtime

import (
	"encoding/json"
	"github.com/zhangjunzhao/go-edge-runtime/internal/s3fs"
	"testing"
)

func TestS3OptionsPreserveUnsignedNumbers(t *testing.T) {
	var options WorkerOptions
	input := []byte(`{"s3FsConfig":{"credentials":{"accessKeyId":"synthetic","secretAccessKey":"synthetic","expiresAfter":9007199254740993},"retryConfig":{"mode":"standard","initialBackoffSec":18446744073709551615,"maxAttempts":4294967295}}}`)
	if err := json.Unmarshal(input, &options); err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(options.S3FSConfig)
	if err != nil {
		t.Fatal(err)
	}
	var config s3fs.Config
	if err = json.Unmarshal(data, &config); err != nil {
		t.Fatal(err)
	}
	if config.Credentials.ExpiresAfter == nil || *config.Credentials.ExpiresAfter != 9007199254740993 {
		t.Fatalf("expiry rounded: %s", data)
	}
	if config.RetryConfig.InitialBackoffSec == nil || *config.RetryConfig.InitialBackoffSec != ^uint64(0) {
		t.Fatalf("backoff rounded: %s", data)
	}
	if config.RetryConfig.MaxAttempts == nil || *config.RetryConfig.MaxAttempts != 4294967295 {
		t.Fatalf("attempt count changed: %s", data)
	}
}
