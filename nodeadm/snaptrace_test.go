package main

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/runtime"
	k8stesting "k8s.io/client-go/testing"
)

// TestSnapshotErrorSaysWhereTheTimeWent (ha_dns_failover, core #255 run
// 52798072733): a snapshot cut off at the volumes says which steps ended
// and how long each took, and how many snapshots ran at once — here two:
// a second snapshot while another is still running.
func TestSnapshotErrorSaysWhereTheTimeWent(t *testing.T) {
	h := newHarness(t)
	snapshotFixture(t, h)
	h.kube.PrependReactor("list", "persistentvolumes", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, context.Canceled
	})
	_, err1 := h.s.takeSnapshot(context.Background())
	// The fake clientset serialises its calls, so the other snapshot at
	// once is a trace held open (as the metrics loop's would be).
	other := startSnapTrace(&h.s.snapInflight)
	_, err := h.s.takeSnapshot(context.Background())
	other.done()
	for i, e := range []error{err1, err} {
		if e == nil || !errors.Is(e, context.Canceled) {
			t.Fatalf("snapshot %d: %v, want context.Canceled wrapped", i, e)
		}
		msg := e.Error()
		for _, want := range []string{"listing the volumes: context canceled (snapshot ", "nodes ", "pods ", "state ", "client rate limiter waits meanwhile "} {
			if !strings.Contains(msg, want) {
				t.Errorf("snapshot %d: %q lacks %q", i, msg, want)
			}
		}
		if strings.Contains(msg, "claims+volumes") {
			t.Errorf("snapshot %d: %q marks the step that failed as done", i, msg)
		}
	}
	if !strings.Contains(err.Error(), "2 snapshot(s) at once") {
		t.Errorf("the second snapshot: %q, want 2 at once", err)
	}
	if !strings.Contains(err1.Error(), "1 snapshot(s) at once") {
		t.Errorf("the first snapshot: %q, want 1 at once", err1)
	}
	if n := h.s.snapInflight.Load(); n != 0 {
		t.Errorf("%d snapshots still counted in flight", n)
	}
}

// TestSlowSnapshotLogged: a snapshot over snapSlow is a warning with its
// steps (a near miss shows before a round fails).
func TestSlowSnapshotLogged(t *testing.T) {
	h := newHarness(t)
	snapshotFixture(t, h)
	old := snapSlow
	snapSlow = 0
	defer func() { snapSlow = old }()
	if _, err := h.s.takeSnapshot(context.Background()); err != nil {
		t.Fatal(err)
	}
	if n := h.s.snapInflight.Load(); n != 0 {
		t.Errorf("%d snapshots still counted in flight after a good one", n)
	}
	if l := h.logs.String(); !strings.Contains(l, "slow snapshot") || !strings.Contains(l, "claims+volumes ") || !strings.Contains(l, "longhorn ") {
		t.Errorf("no slow snapshot warning with its steps: %s", l)
	}
}

// TestCountingLimiterCountsWaits: the limiter's waits are counted (and it
// throttles as client-go's default does: the second token of a burst-1
// bucket waits).
func TestCountingLimiterCountsWaits(t *testing.T) {
	l := newCountingLimiter(20, 1)
	defer l.Stop()
	before := kubeThrottleWait.Load()
	for range 2 {
		if err := l.Wait(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if d := time.Duration(kubeThrottleWait.Load() - before); d < 30*time.Millisecond {
		t.Errorf("counted %s of waits, want about 50 ms", d)
	}
	if l.QPS() != 20 {
		t.Errorf("QPS %v", l.QPS())
	}
}
