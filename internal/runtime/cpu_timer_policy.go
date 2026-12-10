package runtime

// Native per-worker supervision resets a thread CPU timer on every V8 entry:
// first alarm at soft, later alarms at hard intervals. After the first soft
// alert, any later alarm is hard. Leave checks accumulated CPU independently.
type cpuTimerPolicy struct {
	softReached     bool
	firstAlarmEpoch uint64
}
type cpuTimerSample struct {
	completedMS uint64
	activeNS    uint64
	epoch       uint64
	active      bool
}

func (p *cpuTimerPolicy) evaluate(soft, hard uint64, sample cpuTimerSample) (retire, stop bool) {
	if soft == 0 && hard == 0 {
		return false, false
	}
	if sample.completedMS >= hard {
		return p.softReached, true
	}
	if sample.completedMS >= soft {
		p.softReached = true
	}
	if sample.active && soft > 0 {
		elapsed := sample.activeNS / 1000000
		if !p.softReached && elapsed >= soft {
			p.softReached = true
			p.firstAlarmEpoch = sample.epoch
		}
		if p.softReached {
			threshold := soft
			if p.firstAlarmEpoch == sample.epoch {
				if hard > ^uint64(0)-soft {
					return true, false
				}
				threshold += hard
			}
			if elapsed >= threshold {
				return true, true
			}
		}
	}
	return p.softReached, false
}
