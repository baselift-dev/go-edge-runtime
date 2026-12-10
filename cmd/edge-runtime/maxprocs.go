package main

import (
	"os"
	"runtime"
	"strconv"
	"strings"
)

// Go 1.24 sizes GOMAXPROCS from the host CPU count and ignores the container's
// CPU quota (Go 1.25 reads it). With 16 Ps in a 2-CPU container, idle Ps spin
// looking for work and burn the quota in bursts, so the CFS throttler stalls
// the whole cgroup, including the Deno workers, for the rest of each period.
// That surfaced as a fixed ~30 ms p95 floor at concurrency 16.
//
// The host also shares the quota with its Deno processes and uses about a
// third of the CPU per request, so it takes half the quota. Each extra P
// makes the scheduler hand ready goroutines to another thread with a futex
// wake; in a 2-CPU container one P cut the host's CPU per request by a
// quarter and raised throughput 5-10%.
func init() {
	if _, set := os.LookupEnv("GOMAXPROCS"); set {
		return
	}
	if procs := hostProcs(cgroupCPULimit()); procs > 0 && procs < runtime.GOMAXPROCS(0) {
		runtime.GOMAXPROCS(procs)
	}
}

// hostProcs returns half of a CPU limit, rounded up, or 0 when there is no
// limit.
func hostProcs(cpus int) int {
	return (cpus + 1) / 2
}

// cgroupCPULimit returns the CPU quota rounded up to whole CPUs, or 0 when
// there is no quota.
func cgroupCPULimit() int {
	if raw, err := os.ReadFile("/sys/fs/cgroup/cpu.max"); err == nil {
		return quotaProcs(strings.Fields(string(raw)))
	}
	quota, err1 := os.ReadFile("/sys/fs/cgroup/cpu/cpu.cfs_quota_us")
	period, err2 := os.ReadFile("/sys/fs/cgroup/cpu/cpu.cfs_period_us")
	if err1 != nil || err2 != nil {
		return 0
	}
	return quotaProcs([]string{strings.TrimSpace(string(quota)), strings.TrimSpace(string(period))})
}

func quotaProcs(fields []string) int {
	if len(fields) != 2 || fields[0] == "max" {
		return 0
	}
	quota, err1 := strconv.ParseInt(fields[0], 10, 64)
	period, err2 := strconv.ParseInt(fields[1], 10, 64)
	if err1 != nil || err2 != nil || quota <= 0 || period <= 0 {
		return 0
	}
	return int((quota + period - 1) / period)
}
