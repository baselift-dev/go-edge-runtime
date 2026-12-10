package runtime

import "testing"

func TestCPUTimerContinuousAndYieldedWork(t *testing.T) {
	var p cpuTimerPolicy
	for _, row := range []struct {
		s            cpuTimerSample
		retire, stop bool
	}{
		{cpuTimerSample{activeNS: 149000000, epoch: 1, active: true}, false, false},
		{cpuTimerSample{activeNS: 151000000, epoch: 1, active: true}, true, false},
		{cpuTimerSample{activeNS: 299000000, epoch: 1, active: true}, true, false},
		{cpuTimerSample{activeNS: 300000000, epoch: 1, active: true}, true, true},
	} {
		retire, stop := p.evaluate(150, 150, row.s)
		if retire != row.retire || stop != row.stop {
			t.Fatalf("continuous %+v: %v %v", row, retire, stop)
		}
	}
	p = cpuTimerPolicy{}
	if _, stop := p.evaluate(150, 150, cpuTimerSample{completedMS: 150}); !stop {
		t.Fatal("completed poll escaped the cumulative hard limit")
	}
}
func TestCPUTimerDoesNotChargeEarlierPollToCurrentAlarm(t *testing.T) {
	var p cpuTimerPolicy
	if retire, stop := p.evaluate(50, 100, cpuTimerSample{completedMS: 40, epoch: 2, active: true, activeNS: 20000000}); retire || stop {
		t.Fatal("current timer included preceding poll")
	}
	if retire, stop := p.evaluate(50, 100, cpuTimerSample{completedMS: 40, epoch: 2, active: true, activeNS: 50000000}); !retire || stop {
		t.Fatal("first soft alarm")
	}
	// A later poll receives a first alarm at soft again, and the supervisor has
	// already retired the worker; this alarm is now the hard stop.
	if retire, stop := p.evaluate(50, 100, cpuTimerSample{completedMS: 95, epoch: 3, active: true, activeNS: 50000000}); !retire || !stop {
		t.Fatal("later-entry hard alarm")
	}
}
