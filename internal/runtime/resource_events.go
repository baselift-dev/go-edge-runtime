package runtime

type workerHeapStatistics struct {
	TotalHeapSize           uint64 `json:"totalHeapSize"`
	TotalHeapSizeExecutable uint64 `json:"totalHeapSizeExecutable"`
	TotalPhysicalSize       uint64 `json:"totalPhysicalSize"`
	TotalAvailableSize      uint64 `json:"totalAvailableSize"`
	TotalGlobalHandlesSize  uint64 `json:"totalGlobalHandlesSize"`
	UsedGlobalHandlesSize   uint64 `json:"usedGlobalHandlesSize"`
	UsedHeapSize            uint64 `json:"usedHeapSize"`
	MallocedMemory          uint64 `json:"mallocedMemory"`
	ExternalMemory          uint64 `json:"externalMemory"`
	PeakMallocedMemory      uint64 `json:"peakMallocedMemory"`
}

type memCheckState struct {
	Current  workerHeapStatistics `json:"current"`
	Exceeded bool                 `json:"exceeded"`
}

// Caller holds w.mu. The instrumented engine retains a final snapshot after
// exit, including its last completed CPU scope and pre-limit heap capture.
func (w *Worker) shutdownUsageLocked(reason string) map[string]any {
	cpu, _ := w.cpuAndRSS()
	heap, _ := w.stats["usedHeapSize"].(float64)
	external, _ := w.stats["externalMemory"].(float64)
	var captured memCheckState
	var previousMemory any
	if w.resources != nil {
		if sample, err := w.resources.snapshot(); err == nil && sample.MemoryValid {
			heap = float64(sample.Heap)
			external = float64(sample.External + usedSince(sample.Allocated, sample.AllocatedAtSample))
			captured = sample.MemCheck
		} else if w.shutdownEvent != nil {
			previousMemory = w.shutdownEvent["memory_used"]
		}
	}
	memory := any(map[string]any{"total": heap + external, "heap": heap,
		"external": external, "mem_check_captured": captured})
	if previousMemory != nil {
		memory = previousMemory
	}
	return map[string]any{
		"reason": reason, "cpu_time_used": usedSince(cpu, w.baseCPU),
		"memory_used": memory,
	}
}

func (w *Worker) heapStatisticsLocked() any {
	if w.resources != nil {
		if sample, err := w.resources.snapshot(); err == nil && sample.MemoryValid {
			return sample.MemCheck.Current
		}
	}
	return w.stats
}
