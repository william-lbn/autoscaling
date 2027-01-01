package owner

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestCPUAdmissionCostOnlyForRetainedRead(t *testing.T) {
	b, read, _ := newPacedBudget(t, 20, 40, 20)
	if cpuActionCost != 3+2+1 || b.readFloor(read) != 20 || b.readFloor(cpuSurplusRead(read)) != 20 || b.readFloor(cpuActionRead(read)) != 26 {
		t.Fatal("unexpected fence, approval or patch cost")
	}
	if read.Value(cpuSurplusReadKey{}) != nil || read.Value(cpuActionReadKey{}) != nil {
		t.Fatal("changed the serial context")
	}
}

func TestCPUAdmissionLastSurplusToken(t *testing.T) {
	b, read, _ := newPacedBudget(t, 1, 10, 3)
	collect := cpuActionRead(read)
	permit := collect.Value(cpuSamplingKey{}).(cpuSamplingPermit)
	if err := b.Wait(collect); err != nil {
		t.Fatal(err)
	}
	if delay, err := b.debitSurplus(collect, permit); delay <= 0 || !errors.Is(err, errCPUSamplingBusy) {
		t.Fatal("second read would spend the action budget")
	}
	for i := 0; i < cpuActionCost; i++ {
		if err := b.Wait(read); err != nil {
			t.Fatal(i, err)
		}
	}
	if !errors.Is(b.Wait(read), errCPUSamplingBusy) || !b.work.AllowN(time.Now(), 3) {
		t.Fatal("missing reserve or incorrect write allowance")
	}
}

func TestCPUAdmissionTwoFramesAndFence(t *testing.T) {
	b, read, _ := newPacedBudget(t, 100, 10, 3)
	collect, cancel := context.WithTimeout(cpuActionRead(read), 3*time.Second)
	defer cancel()
	for i := 0; i < 20; i++ {
		if err := b.Wait(collect); err != nil {
			t.Fatal(i, err)
		}
		if b.work.Tokens() < 9 {
			t.Fatal("collector consumed headroom")
		}
	}
	for i := 0; i < cpuActionCost; i++ {
		if err := b.Wait(read); err != nil {
			t.Fatal(i, err)
		}
	}
	if !b.work.AllowN(time.Now(), 3) {
		t.Fatal("missing business reserve")
	}
}

func TestCPUAdmissionBusinessCanPreempt(t *testing.T) {
	b, read, _ := newPacedBudget(t, 1, 10, 3)
	if err := b.Wait(cpuActionRead(read)); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < cpuActionCost; i++ {
		if !b.TryAccept() {
			t.Fatal("business token held back", i)
		}
	}
	if !errors.Is(b.Wait(read), errCPUSamplingBusy) || !b.work.AllowN(time.Now(), 3) {
		t.Fatal("action waited for or borrowed business capacity")
	}
}

func TestCPUAdmissionSmallBurst(t *testing.T) {
	for burst := 4; burst <= 11; burst++ {
		b, read, _ := newPacedBudget(t, 1, burst, 3)
		collect := cpuActionRead(read)
		if b.readFloor(collect) != min(burst-1, 9) {
			t.Fatal(burst)
		}
		if err := b.Wait(collect); err != nil || !b.work.AllowN(time.Now(), 3) {
			t.Fatal(burst, err)
		}
	}
}

func TestCPUAdmissionCannotExtendLease(t *testing.T) {
	b, read, release := newPacedBudget(t, 1, 10, 3)
	collect := cpuActionRead(read)
	ctx, cancel := context.WithCancel(collect)
	cancel()
	if !errors.Is(b.Wait(ctx), context.Canceled) {
		t.Fatal("ignored cancellation")
	}
	release()
	if b.Wait(collect) == nil || !b.work.AllowN(time.Now(), 10) {
		t.Fatal("expired reader took credit")
	}
}

func TestCPUAdmissionFailureClass(t *testing.T) {
	extra := errors.New("opaque client details")
	for _, tc := range []struct {
		err  error
		want string
	}{
		{errCPUSamplingBusy, "budget"}, {context.DeadlineExceeded, "deadline"},
		{context.Canceled, "canceled"}, {ErrLeadershipLost, "leadership"}, {extra, "unavailable"},
	} {
		for _, stage := range []string{"cpu_target_owner", "cpu_target_approval"} {
			if got := cpuActionFailure(stage, errors.Join(extra, tc.err)); got != stage+"_"+tc.want {
				t.Fatal(got)
			}
		}
	}
}
