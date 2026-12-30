package main

// Snapshot timing (core #255 run 52798072733, e2e-ha-k3d ha_dns_failover):
// from 22:00:34 every third front door round (:04 / :34) had no snapshot —
// nodeadm logged "listing the volumes: context canceled" each time, the
// front door's 3 s request budget gone — and the front door's hysteresis
// started again after each gap, so the last ingress address was never
// added back. What took the snapshot past 3 s (the API server, client-go's
// client-side rate limiter shared with nodeadm's other loops, or another
// snapshot at once: the metrics loop sleeps 30 s after each one, so it
// drifts into and out of phase with the front door's rounds) wasn't in the
// logs. A failed snapshot's error, and a slow one's warning, now say how
// long each step took, how many snapshots ran at once, and how long every
// kube client waited on its rate limiter meanwhile.

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"k8s.io/client-go/tools/metrics"
)

// snapSlow: a snapshot that took this long is logged (the front door's
// request budget is 3 s).
var snapSlow = 2 * time.Second

// kubeThrottleWait: the time every kube client in the process spent
// waiting on its client-side rate limiter, in total (nanoseconds). It is
// process-wide, not the snapshot's own: a trace reports its growth over
// the snapshot, every loop's waits included.
var kubeThrottleWait atomic.Int64

type snapTrace struct {
	start, last time.Time
	steps       []string
	atOnce      int64
	waited0     int64
	inflight    *atomic.Int64
	finished    bool
}

// startSnapTrace counts the snapshot in inflight (the server's: the
// handler's and the metrics loop's snapshots) until done.
func startSnapTrace(inflight *atomic.Int64) *snapTrace {
	now := time.Now()
	return &snapTrace{start: now, last: now, atOnce: inflight.Add(1), waited0: kubeThrottleWait.Load(), inflight: inflight}
}

// mark ends a step.
func (t *snapTrace) mark(step string) {
	if t == nil {
		return
	}
	now := time.Now()
	t.steps = append(t.steps, fmt.Sprintf("%s %s", step, now.Sub(t.last).Round(time.Millisecond)))
	t.last = now
}

func (t *snapTrace) elapsed() time.Duration { return time.Since(t.start) }

// done ends the trace and describes it: the steps that ended, the time in
// the one that didn't, the most snapshots at once (counted at the start)
// and the rate limiters' waits meanwhile.
func (t *snapTrace) done() string {
	if !t.finished {
		t.finished = true
		t.inflight.Add(-1)
	}
	now := time.Now()
	parts := append([]string{}, t.steps...)
	if d := now.Sub(t.last); d >= time.Millisecond {
		parts = append(parts, fmt.Sprintf("then %s", d.Round(time.Millisecond)))
	}
	waited := time.Duration(kubeThrottleWait.Load() - t.waited0)
	return fmt.Sprintf("snapshot %s: %s; %d snapshot(s) at once; client rate limiter waits meanwhile %s",
		now.Sub(t.start).Round(time.Millisecond), strings.Join(parts, ", "), t.atOnce, waited.Round(time.Millisecond))
}

// throttleCount is client-go's rate limiter latency hook
// (tools/metrics.RateLimiterLatency): every request's wait on its client's
// own limiter, added to kubeThrottleWait. The limiters themselves are
// client-go's, untouched: each API group client keeps its own (the fence's
// Lease renewals share no bucket with the snapshot's lists).
type throttleCount struct{}

func (throttleCount) Observe(_ context.Context, _ string, _ url.URL, latency time.Duration) {
	kubeThrottleWait.Add(int64(latency))
}

var throttleOnce sync.Once

// registerThrottleCount installs throttleCount (client-go's metrics.Register
// is itself once per process: the first caller's hooks win).
func registerThrottleCount() {
	throttleOnce.Do(func() { metrics.Register(metrics.RegisterOpts{RateLimiterLatency: throttleCount{}}) })
}
