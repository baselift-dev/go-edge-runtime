// Package s3fs implements the native /s3 filesystem using the independent AWS
// Go SDK. Credentials belong to the worker's host-side filesystem, not its JS env.
package s3fs

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"math/rand/v2"
	"net/http"
	"net/url"
	"regexp"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/retry"
	"github.com/aws/aws-sdk-go-v2/service/s3"
)

type Credentials struct {
	AccessKeyID     string  `json:"accessKeyId"`
	SecretAccessKey string  `json:"secretAccessKey"`
	SessionToken    string  `json:"sessionToken"`
	ExpiresAfter    *uint64 `json:"expiresAfter"`
}

func (c *Credentials) UnmarshalJSON(data []byte) error {
	type plain Credentials
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return err
	}
	for _, name := range []string{"accessKeyId", "secretAccessKey"} {
		if _, ok := fields[name]; !ok {
			return fmt.Errorf("missing S3 credentials field %s", name)
		}
	}
	return json.Unmarshal(data, (*plain)(c))
}

type RetryConfig struct {
	Mode                     string  `json:"mode"`
	MaxAttempts              *int    `json:"maxAttempts"`
	InitialBackoffSec        *uint64 `json:"initialBackoffSec"`
	MaxBackoffSec            *uint64 `json:"maxBackoffSec"`
	ReconnectMode            string  `json:"reconnectMode"`
	UseStaticExponentialBase bool    `json:"useStaticExponentialBase"`
}
type Config struct {
	AppName        string       `json:"appName"`
	EndpointURL    string       `json:"endpointUrl"`
	Region         string       `json:"region"`
	Credentials    *Credentials `json:"credentials"`
	ForcePathStyle bool         `json:"forcePathStyle"`
	RetryConfig    *RetryConfig `json:"retryConfig"`
}

func (c Config) clientWithTransport() (*s3.Client, *http.Transport, error) {
	if c.Credentials == nil {
		return nil, nil, fmt.Errorf("s3FsConfig.credentials is required")
	}
	if c.AppName != "" && (len(c.AppName) > 50 || !regexp.MustCompile(`^[a-zA-Z0-9!$%&'*+\-.^_`+"`"+`|~]+$`).MatchString(c.AppName)) {
		return nil, nil, fmt.Errorf("invalid app name")
	}
	if c.EndpointURL != "" {
		u, e := url.Parse(c.EndpointURL)
		if e != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return nil, nil, fmt.Errorf("invalid S3 endpoint URL")
		}
	}
	creds := c.Credentials
	provider := aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
		v := aws.Credentials{AccessKeyID: creds.AccessKeyID, SecretAccessKey: creds.SecretAccessKey, SessionToken: creds.SessionToken, Source: "EdgeRuntime"}
		if creds.ExpiresAfter != nil {
			v.CanExpire = true
			v.Expires = time.Unix(int64(*creds.ExpiresAfter), 0)
		}
		return v, nil
	})
	opts := s3.Options{Region: c.Region, Credentials: provider, UsePathStyle: c.ForcePathStyle, AppID: c.AppName,
		RequestChecksumCalculation: aws.RequestChecksumCalculationWhenRequired,
		ResponseChecksumValidation: aws.ResponseChecksumValidationWhenRequired,
	}
	if c.EndpointURL != "" {
		opts.BaseEndpoint = aws.String(c.EndpointURL)
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.MaxIdleConnsPerHost = 32
	reconnect := true
	if c.RetryConfig != nil && c.RetryConfig.ReconnectMode == "reuse_all_connections" {
		reconnect = false
	}
	opts.HTTPClient = &http.Client{Transport: &reconnectTransport{Transport: transport, reconnect: reconnect}}
	if r := c.RetryConfig; r != nil {
		if r.Mode != "standard" && r.Mode != "adaptive" {
			return nil, nil, fmt.Errorf("invalid S3 retry mode: %q", r.Mode)
		}
		if r.ReconnectMode != "" && r.ReconnectMode != "reconnect_on_transient_error" && r.ReconnectMode != "reuse_all_connections" {
			return nil, nil, fmt.Errorf("invalid S3 reconnect mode")
		}
		if r.MaxAttempts != nil && *r.MaxAttempts < 0 {
			return nil, nil, fmt.Errorf("invalid S3 retry maxAttempts")
		}
		configure := func(o *retry.StandardOptions) {
			// AWS commonly reports S3 throttling as 503 SlowDown, while S3-
			// compatible gateways also use HTTP 429 on HEAD responses. HEAD has
			// no response body from which Smithy can recover the SlowDown code,
			// and the SDK's default HTTP set omits 429. Treat the status itself as
			// retryable so maxAttempts applies consistently to both forms.
			o.Retryables = append(o.Retryables, retry.RetryableHTTPStatusCode{Codes: map[int]struct{}{http.StatusTooManyRequests: {}}})
			if r.MaxAttempts != nil {
				o.MaxAttempts = *r.MaxAttempts
			}
			initial, max := time.Second, 20*time.Second
			if r.InitialBackoffSec != nil {
				initial = secondsDuration(*r.InitialBackoffSec)
			}
			if r.MaxBackoffSec != nil {
				max = secondsDuration(*r.MaxBackoffSec)
			}
			o.MaxBackoff = max
			o.Backoff = retry.BackoffDelayerFunc(func(attempt int, _ error) (time.Duration, error) {
				base := rand.Float64()
				if r.UseStaticExponentialBase {
					base = 1
				}
				return backoffDuration(initial, max, base, attempt), nil
			})
		}
		if r.Mode == "adaptive" {
			opts.Retryer = retry.NewAdaptiveMode(func(o *retry.AdaptiveModeOptions) { o.StandardOptions = append(o.StandardOptions, configure) })
		} else {
			opts.Retryer = retry.NewStandard(configure)
		}
	}
	return s3.New(opts), transport, nil
}

// AWS's Go retry interface takes time.Duration. Preserve a future deadline for
// wider native u64 seconds instead of wrapping into an immediate retry.
func secondsDuration(seconds uint64) time.Duration {
	if seconds > uint64(math.MaxInt64/int64(time.Second)) {
		return time.Duration(math.MaxInt64)
	}
	return time.Duration(seconds) * time.Second
}

func backoffDuration(initial, maximum time.Duration, base float64, attempt int) time.Duration {
	delay := float64(initial) * base * math.Pow(2, float64(attempt-1))
	// float64(MaxInt64) rounds to 2^63; clamp before converting back to int64.
	if delay >= float64(maximum) {
		return maximum
	}
	if delay <= 0 {
		return 0
	}
	return time.Duration(delay)
}
