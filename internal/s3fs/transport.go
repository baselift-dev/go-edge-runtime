package s3fs

import (
	"io"
	"net/http"
)

// The native reconnect mode retires connections on transient failures. The
// request decoder closes the response body before the SDK starts its next try.
type reconnectTransport struct {
	*http.Transport
	reconnect bool
}

func (t *reconnectTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	response, err := t.Transport.RoundTrip(r)
	if !t.reconnect {
		return response, err
	}
	if err != nil {
		t.CloseIdleConnections()
		return response, err
	}
	switch response.StatusCode {
	case 429, 500, 502, 503, 504:
		response.Body = &retiringBody{ReadCloser: response.Body, transport: t.Transport}
	}
	return response, nil
}

type retiringBody struct {
	io.ReadCloser
	transport *http.Transport
}

func (b *retiringBody) Close() error {
	err := b.ReadCloser.Close()
	b.transport.CloseIdleConnections()
	return err
}
