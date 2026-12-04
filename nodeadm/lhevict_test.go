package main

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	k8stesting "k8s.io/client-go/testing"
)

// Core Task 36 ruling R36-18 (b): a planned revoke of a live node asks
// Longhorn to evict it after the credential steps (as the Postgres
// switchover), waits a bounded time for its replicas and engines to leave,
// and goes on whatever happened ("evict timed out" recorded). It never
// delays revocation and never counts against revokeMeshMax.

func lhNode(name string) *unstructured.Unstructured {
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "longhorn.io/v1beta2", "kind": "Node",
		"metadata": map[string]any{"name": name, "namespace": "longhorn-system"},
		"spec":     map[string]any{"allowScheduling": true}}}
}

func lhReplica(name, node, vol string) *unstructured.Unstructured {
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "longhorn.io/v1beta2", "kind": "Replica",
		"metadata": map[string]any{"name": name, "namespace": "longhorn-system", "labels": map[string]any{"longhornnode": node, "longhornvolume": vol}},
		"spec":     map[string]any{"nodeID": node, "volumeName": vol}}}
}

func lhVolume(name, attachedTo string) *unstructured.Unstructured {
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "longhorn.io/v1beta2", "kind": "Volume",
		"metadata": map[string]any{"name": name, "namespace": "longhorn-system"},
		"status":   map[string]any{"currentNodeID": attachedTo}}}
}

func evictPatches(h *harness) []string {
	var out []string
	for _, a := range h.s.dyn.(interface{ Actions() []k8stesting.Action }).Actions() {
		if p, ok := a.(k8stesting.PatchAction); ok && a.GetResource().Resource == "nodes" {
			out = append(out, string(p.GetPatch()))
		}
	}
	return out
}

func TestLonghornEvictDone(t *testing.T) {
	h := newHarness(t)
	h.s.timing.Poll = time.Millisecond
	h.s.cfg.LonghornNS = "longhorn-system"
	d := h.withDynamic(lhNode("n3"), lhReplica("v-r-1", "n3", "v"), lhReplica("v-r-2", "n1", "v"), lhVolume("v", "n1"))
	// Longhorn moves the replica once asked.
	d.PrependReactor("patch", "nodes", func(a k8stesting.Action) (bool, runtime.Object, error) {
		_ = d.Tracker().Delete(gvrLonghornReplica, "longhorn-system", "v-r-1")
		return false, nil, nil
	})
	got := h.s.lhEvictOff(context.Background(), "n3", time.Second)
	if got != "done" {
		t.Fatalf("outcome %q (want done)", got)
	}
	ps := evictPatches(h)
	if len(ps) != 1 || !strings.Contains(ps[0], `"evictionRequested":true`) || !strings.Contains(ps[0], `"allowScheduling":false`) {
		t.Fatalf("patches %v (want one eviction request)", ps)
	}
}

func TestLonghornEvictWaitsForTheEngine(t *testing.T) {
	h := newHarness(t)
	h.s.timing.Poll = time.Millisecond
	h.s.cfg.LonghornNS = "longhorn-system"
	// No replica left there, but a volume still attached on n3 (its engine).
	h.withDynamic(lhNode("n3"), lhReplica("v-r-2", "n1", "v"), lhVolume("v", "n3"))
	got := h.s.lhEvictOff(context.Background(), "n3", 30*time.Millisecond)
	if !strings.HasPrefix(got, "timed_out") || !strings.Contains(got, "engine of v") {
		t.Fatalf("outcome %q (want timed_out naming v's engine)", got)
	}
}

func TestLonghornEvictTimedOutGoesOn(t *testing.T) {
	h := newHarness(t)
	h.s.timing.Poll = time.Millisecond
	h.s.cfg.LonghornNS = "longhorn-system"
	h.withDynamic(lhNode("n3"), lhReplica("v-r-1", "n3", "v"), lhVolume("v", "n1"))
	start := time.Now()
	got := h.s.lhEvictOff(context.Background(), "n3", 40*time.Millisecond)
	if !strings.HasPrefix(got, "timed_out") || !strings.Contains(got, "v-r-1") {
		t.Fatalf("outcome %q (want timed_out naming the replica left)", got)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatal("the evict wait outlived its budget")
	}
}

func TestLonghornEvictNoLonghorn(t *testing.T) {
	h := newHarness(t)
	h.s.cfg.LonghornNS = "longhorn-system"
	h.withDynamic()
	if got := h.s.lhEvictOff(context.Background(), "n3", time.Second); got != "" {
		t.Fatalf("outcome %q (no Longhorn node: nothing)", got)
	}
}

// The step's place: after the credential steps and the switchover, before
// the token apply and every disruptive step.
func TestLonghornEvictStepOrder(t *testing.T) {
	i := slices.Index(revokeSteps, "lh_evict")
	if i < 0 || i != slices.Index(revokeSteps, "pg_switchover")+1 || i >= slices.Index(revokeSteps, "applied") {
		t.Fatalf("revokeSteps %v (want lh_evict right after pg_switchover, before applied)", revokeSteps)
	}
	for _, sec := range []string{"marked", "tokens_deleted", "server_rotated"} {
		if slices.Index(revokeSteps, sec) > i {
			t.Fatalf("%s after lh_evict: revocation would wait on Longhorn", sec)
		}
	}
}

// R36-18b-amended: revocation deadlines are never extended by storage
// work — the mesh-cut deadline is op.Started + revokeMeshMax with or
// without an eviction, and the eviction's wait is clamped to what is left
// of that budget (never more than its own lhEvictWait).
func TestLonghornEvictNeverExtendsTheCutDeadline(t *testing.T) {
	h := newHarness(t)
	now := h.s.now()
	started := now.Add(-revokeMeshMax - time.Second)
	evS, evE := started.Add(time.Minute), started.Add(3*time.Minute)
	with := &revokeOp{Node: "n3", Step: "lh_evict", Started: started, LHEvictStarted: &evS, LHEvictEnded: &evE}
	without := &revokeOp{Node: "n3", Step: "lh_evict", Started: started}
	if !h.s.meshCutAt(with).Equal(started.Add(revokeMeshMax)) || !h.s.meshCutAt(with).Equal(h.s.meshCutAt(without)) {
		t.Fatalf("the cut deadline moved with the eviction: %v vs %v", h.s.meshCutAt(with).Sub(started), h.s.meshCutAt(without).Sub(started))
	}
	if !h.s.meshCutDue(with) || !h.s.meshCutDue(without) {
		t.Fatal("past op.Started + revokeMeshMax the cut is due, eviction or not")
	}
}

func TestLonghornEvictWaitClampedToTheCutBudget(t *testing.T) {
	h := newHarness(t)
	now := h.s.now()
	// 90 s left of revokeMeshMax: the eviction gets at most that.
	op := &revokeOp{Node: "n3", Started: now.Add(-revokeMeshMax + 90*time.Second)}
	if got := h.s.lhEvictBudget(op); got != 90*time.Second {
		t.Fatalf("budget %v (want the 90 s left of revokeMeshMax)", got)
	}
	// Plenty left: its own lhEvictWait.
	op.Started = now
	if got := h.s.lhEvictBudget(op); got != lhEvictWait {
		t.Fatalf("budget %v (want lhEvictWait)", got)
	}
	// Started earlier (a resume): what is left of its own budget.
	evS := now.Add(-2 * time.Minute)
	op.LHEvictStarted = &evS
	if got := h.s.lhEvictBudget(op); got != lhEvictWait-2*time.Minute {
		t.Fatalf("budget %v (want what is left of lhEvictWait)", got)
	}
	// The deadline passed: nothing.
	op.Started, op.LHEvictStarted = now.Add(-revokeMeshMax-time.Second), nil
	if got := h.s.lhEvictBudget(op); got > 0 {
		t.Fatalf("budget %v past the cut deadline (want none)", got)
	}
}

// A node that isn't Ready (a dead node's revoke) is never waited on: its
// replicas can't move and its pods are fenced, not drained.
func TestLonghornEvictSkipsANodeNotReady(t *testing.T) {
	h := newHarness(t, baseNodes[0], baseNodes[1], nodeSpec{"n3", "server", "home", "main", "10.215.0.3", []string{"192.0.2.13"}, nil, false, false})
	h.s.cfg.LonghornNS = "longhorn-system"
	h.withDynamic(lhNode("n3"), lhReplica("v-r-1", "n3", "v"), lhVolume("v", "n1"))
	got := h.s.lhEvictOff(context.Background(), "n3", time.Second)
	if !strings.HasPrefix(got, "skipped") || !strings.Contains(got, "isn't Ready") || len(evictPatches(h)) != 0 {
		t.Fatalf("outcome %q, %d patches (want skipped, nothing asked)", got, len(evictPatches(h)))
	}
}
