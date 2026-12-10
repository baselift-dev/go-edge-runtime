package runtime

import "testing"

func TestFrameStringAliasesScratchPayload(t *testing.T) {
	payload := []byte("scratch")
	value := frameString(payload)
	payload[0] = 'S'
	if value != "Scratch" {
		t.Fatalf("frameString copied payload: %q", value)
	}
}

func TestDecodeFrameRequestRetainsRawPayload(t *testing.T) {
	worker, method, target := "worker", "GET", "http://127.0.0.1:9000/hello"
	payload := make([]byte, frameRequestHead)
	payload[0] = byte(len(worker) >> 8)
	payload[1] = byte(len(worker))
	payload[2] = byte(len(method) >> 8)
	payload[3] = byte(len(method))
	payload[4] = byte(len(target) >> 24)
	payload[5] = byte(len(target) >> 16)
	payload[6] = byte(len(target) >> 8)
	payload[7] = byte(len(target))
	payload = append(payload, worker...)
	payload = append(payload, method...)
	payload = append(payload, target...)
	request, err := decodeFrameRequest(payload)
	if err != nil {
		t.Fatal(err)
	}
	if len(request.raw) == 0 || &request.raw[0] != &payload[0] {
		t.Fatal("decoded request did not retain scratch payload")
	}
	if request.worker != worker || request.method != method || request.target != target {
		t.Fatalf("decoded request: %+v", request)
	}
}
