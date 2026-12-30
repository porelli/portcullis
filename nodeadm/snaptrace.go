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
	"strings"
	"sync/atomic"
	"time"

	"k8s.io/client-go/rest"
	"k8s.io/client-go/util/flowcontrol"
)

// snapSlow: a snapshot that took this long is logged (the front door's
// request budget is 3 s).
var snapSlow = 2 * time.Second

// kubeThrottleWait: the time every kube client spent waiting on its
// client-side rate limiter, in total (nanoseconds).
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

// countingLimiter is client-go's default rate limiter (the same QPS and
// burst: nothing about the throttling changes) that adds its waits to
// kubeThrottleWait.
type countingLimiter struct {
	flowcontrol.RateLimiter
}

func newCountingLimiter(qps float32, burst int) countingLimiter {
	return countingLimiter{flowcontrol.NewTokenBucketRateLimiter(qps, burst)}
}

func (l countingLimiter) Wait(ctx context.Context) error {
	t := time.Now()
	err := l.RateLimiter.Wait(ctx)
	kubeThrottleWait.Add(int64(time.Since(t)))
	return err
}

func (l countingLimiter) Accept() {
	t := time.Now()
	l.RateLimiter.Accept()
	kubeThrottleWait.Add(int64(time.Since(t)))
}

// withCountingLimiter: a copy of cfg with its own counting limiter, built
// as client-go builds the default one (DefaultQPS / DefaultBurst when unset).
func withCountingLimiter(cfg *rest.Config) *rest.Config {
	c := rest.CopyConfig(cfg)
	if c.RateLimiter != nil {
		return c
	}
	qps, burst := c.QPS, c.Burst
	if qps == 0 {
		qps = rest.DefaultQPS
	}
	if burst == 0 {
		burst = rest.DefaultBurst
	}
	c.RateLimiter = newCountingLimiter(qps, burst)
	return c
}
