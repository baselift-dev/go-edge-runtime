package runtime

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"io"
	"net/http"

	"github.com/zhangjunzhao/go-edge-runtime/internal/inference"
)

func (m *Manager) inferenceHandler(out http.ResponseWriter, r *http.Request) {
	m.mu.Lock()
	worker := m.workers[r.Header.Get("X-Go-Edge-Worker")]
	m.mu.Unlock()
	if worker == nil || subtle.ConstantTimeCompare([]byte(r.Header.Get(authHeader)), []byte(worker.Token)) != 1 {
		http.Error(out, "Unauthorized", 401)
		return
	}
	if r.Method != "POST" {
		http.Error(out, "Method not allowed", 405)
		return
	}
	worker.hostTasks.Add(1)
	defer worker.hostTasks.Add(-1)
	ctx, cancel := context.WithCancel(inference.WithOwner(r.Context(), worker.ID))
	ctx = inference.WithCPUUsage(ctx, func(ns uint64) { worker.inferenceCPUNS.Add(ns) })
	stop := context.AfterFunc(m.ctx, cancel)
	defer stop()
	defer cancel()
	if worker.Kind == "user" {
		// Preserve room for model/session allocation and inference arenas.
		m.reclaimIdleMemory(ctx, worker, 50)
	}
	switch r.URL.Path {
	case "/ai/cleanup":
		if worker.Kind != "main" {
			http.Error(out, "Forbidden", 403)
			return
		}
		removed := m.inference.Cleanup()
		if removed > 0 {
			inference.ReleaseAllocatorMemory()
		}
		jsonResponse(out, 200, removed)

	case "/ai/init", "/ai/run":
		var input struct {
			Model     string `json:"model"`
			Prompt    string `json:"prompt"`
			MeanPool  bool   `json:"mean_pool"`
			Normalize bool   `json:"normalize"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(out, r.Body, 4<<20)).Decode(&input); err != nil {
			apiError(out, 400, "Error", err)
			return
		}
		if input.Model != "gte-small" {
			apiError(out, 400, "Error", fmt.Errorf("model not supported"))
			return
		}
		if r.URL.Path == "/ai/init" {
			if err := m.inference.PrepareGTE(ctx); err != nil {
				apiError(out, 400, "Error", err)
				return
			}
			jsonResponse(out, 200, map[string]bool{"ready": true})
			return
		}
		result, err := m.inference.Embed(ctx, input.Prompt, input.MeanPool, input.Normalize)
		if err != nil {
			apiError(out, 400, "Error", err)
			return
		}
		jsonResponse(out, 200, result)

	case "/onnx/session":
		data, err := io.ReadAll(http.MaxBytesReader(out, r.Body, 256<<20))
		if err != nil {
			apiError(out, 400, "Error", err)
			return
		}
		info, err := m.inference.Load(ctx, data)
		if err != nil {
			apiError(out, 400, "Error", err)
			return
		}
		worker.mu.Lock()
		if worker.inferenceSessions == nil {
			worker.inferenceSessions = map[string]bool{}
		}
		worker.inferenceSessions[info.ID] = true
		worker.mu.Unlock()
		jsonResponse(out, 200, info)
	case "/onnx/run":
		var input struct {
			SessionID string                      `json:"sessionId"`
			Inputs    map[string]inference.Tensor `json:"inputs"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(out, r.Body, 384<<20)).Decode(&input); err != nil {
			apiError(out, 400, "Error", err)
			return
		}
		worker.mu.Lock()
		allowed := worker.inferenceSessions[input.SessionID]
		worker.mu.Unlock()
		if !allowed {
			apiError(out, 404, "Error", fmt.Errorf("ONNX session not found"))
			return
		}
		result, err := m.inference.Run(ctx, input.SessionID, input.Inputs)
		if err != nil {
			apiError(out, 400, "Error", err)
			return
		}
		jsonResponse(out, 200, result)
	default:
		http.NotFound(out, r)
	}
}
