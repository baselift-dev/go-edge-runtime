package runtime

import "time"

// Keep second-based rate windows beyond time.Duration's roughly 292 years.
// time.Time stores seconds since year 1 in an int64. Values beyond that
// representable range remain in the future instead of wrapping into expiry.
func afterSeconds(start time.Time, seconds uint64) time.Time {
	if seconds <= uint64(1<<63-1)/uint64(time.Second) {
		return start.Add(time.Duration(seconds) * time.Second)
	}
	const maxUnix = int64(1<<63-1) - 62135596800
	if seconds > uint64(maxUnix-start.Unix()) {
		return time.Unix(maxUnix, 999999999)
	}
	return time.Unix(start.Unix()+int64(seconds), int64(start.Nanosecond()))
}

// time.Time can hold native u64 millisecond deadlines beyond the duration or
// UnixNano range. Preserve monotonic time for ordinary (representable) values.
func afterMilliseconds(start time.Time, milliseconds uint64) time.Time {
	if milliseconds <= uint64(1<<63-1)/uint64(time.Millisecond) {
		return start.Add(time.Duration(milliseconds) * time.Millisecond)
	}
	return time.Unix(start.Unix()+int64(milliseconds/1000), int64(start.Nanosecond())+int64(milliseconds%1000)*int64(time.Millisecond))
}

func afterMillisecondsRatio(start time.Time, milliseconds, pct uint64) time.Time {
	whole := percentage(milliseconds, pct)
	fraction := milliseconds % 100 * pct % 100
	return afterMilliseconds(start, whole).Add(time.Duration(fraction) * 10 * time.Microsecond)
}

func (w *Worker) resetWallDeadline(start time.Time) {
	deadline := afterMilliseconds(start, value(w.Options.WorkerTimeoutMs, 400000))
	w.wallDeadline.Store(&deadline)
}

func usedSince(current, baseline uint64) uint64 {
	if current < baseline {
		return 0
	}
	return current - baseline
}

func saturatedProduct(value, factor uint64) uint64 {
	if factor != 0 && value > ^uint64(0)/factor {
		return ^uint64(0)
	}
	return value * factor
}
