package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	k8stesting "k8s.io/client-go/testing"
)

// pgFake: the fake Cluster portcullis-pg the rig serves (every get
// answers cl as it is now; onGet, when set, runs first — CNPG acting
// between two reads).
type pgFake struct {
	mu    sync.Mutex
	cl    *unstructured.Unstructured
	onGet func(cl *unstructured.Unstructured)
	sent  []map[string]any // the status patches, decoded
}

func (f *pgFake) set(v any, path ...string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	_ = unstructured.SetNestedField(f.cl.Object, v, path...)
}

// pgRig: the Cluster portcullis-pg (primary pg-1 on primNode, settled:
// targetPrimary == currentPrimary, phase healthy, resourceVersion 7) and
// its instances (name → node, ready; all labelled replicas but pg-1);
// promote: CNPG makes the patched target the primary at once.
func pgRig(t *testing.T, primNode string, inst map[string][2]string, promote bool) (*harness, *pgFake) {
	h := newHarness(t)
	h.s.timing.Poll = time.Millisecond
	f := &pgFake{cl: &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "postgresql.cnpg.io/v1", "kind": "Cluster",
		"metadata": map[string]any{"name": pgCluster, "namespace": pgNS, "resourceVersion": "7"},
		"status": map[string]any{"currentPrimary": "portcullis-pg-1", "targetPrimary": "portcullis-pg-1", "phase": pgPhaseHealthy,
			"conditions": []any{
				map[string]any{"type": "Ready", "status": "True", "reason": "ClusterIsReady", "message": "Cluster is Ready", "lastTransitionTime": "2026-11-30T10:00:00Z"},
				map[string]any{"type": "ContinuousArchiving", "status": "True", "reason": "ContinuousArchivingSuccess", "message": "ok", "lastTransitionTime": "2026-11-30T10:00:00Z"}}}}}}
	d := h.withDynamic(f.cl.DeepCopy())
	d.PrependReactor("patch", "clusters", func(a k8stesting.Action) (bool, runtime.Object, error) {
		var body map[string]any
		if err := json.Unmarshal(a.(k8stesting.PatchAction).GetPatch(), &body); err != nil {
			t.Fatalf("the status patch isn't JSON: %v", err)
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		f.sent = append(f.sent, body)
		if !promote {
			return true, f.cl.DeepCopy(), nil
		}
		tgt, _, _ := unstructured.NestedString(body, "status", "targetPrimary")
		_ = unstructured.SetNestedField(f.cl.Object, tgt, "status", "currentPrimary")
		_ = unstructured.SetNestedField(f.cl.Object, tgt, "status", "targetPrimary")
		return true, f.cl.DeepCopy(), nil
	})
	d.PrependReactor("get", "clusters", func(k8stesting.Action) (bool, runtime.Object, error) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.onGet != nil {
			f.onGet(f.cl)
		}
		return true, f.cl.DeepCopy(), nil
	})
	pods := map[string][2]string{"portcullis-pg-1": {primNode, "true"}}
	for k, v := range inst {
		pods[k] = v
	}
	for name, v := range pods {
		st := corev1.ConditionFalse
		if v[1] == "true" {
			st = corev1.ConditionTrue
		}
		role := "replica"
		if name == "portcullis-pg-1" {
			role = "primary"
		}
		p := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: pgNS, Labels: map[string]string{"cnpg.io/cluster": pgCluster, "cnpg.io/instanceRole": role}},
			Spec:   corev1.PodSpec{NodeName: v[0]},
			Status: corev1.PodStatus{Phase: corev1.PodRunning, Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: st}}}}
		if _, err := h.kube.CoreV1().Pods(pgNS).Create(context.Background(), p, metav1.CreateOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	return h, f
}

func patches(h *harness) int {
	n := 0
	for _, a := range h.s.dyn.(interface{ Actions() []k8stesting.Action }).Actions() {
		if a.GetVerb() == "patch" {
			n++
		}
	}
	return n
}

// TestPGSwitchoverDone (Task 33b ruling): the target holds the primary, a
// Ready standby on another node is promoted: "done", within the bound.
func TestPGSwitchoverDone(t *testing.T) {
	h, _ := pgRig(t, "n2", map[string][2]string{"portcullis-pg-2": {"n1", "true"}, "portcullis-pg-3": {"n2", "true"}}, true)
	got := h.s.pgSwitchoverOff(context.Background(), "n2", time.Second)
	if got != "done: portcullis-pg-1 → portcullis-pg-2" || patches(h) != 1 {
		t.Fatalf("outcome %q, %d patches (want done to pg-2, the standby off n2)", got, patches(h))
	}
}

// TestPGSwitchoverTimedOut: CNPG doesn't promote within the bound — the
// outcome says so and the call returns by then (the revoke goes on).
func TestPGSwitchoverTimedOut(t *testing.T) {
	h, _ := pgRig(t, "n2", map[string][2]string{"portcullis-pg-2": {"n1", "true"}}, false)
	t0 := time.Now()
	got := h.s.pgSwitchoverOff(context.Background(), "n2", 50*time.Millisecond)
	if !strings.HasPrefix(got, "timed_out: portcullis-pg-1 → portcullis-pg-2") || time.Since(t0) > 2*time.Second {
		t.Fatalf("outcome %q after %s", got, time.Since(t0))
	}
}

// TestPGSwitchoverSkipped: no Ready standby on another node (one not
// Ready, one on the target itself) — skipped, nothing asked of CNPG.
func TestPGSwitchoverSkipped(t *testing.T) {
	h, _ := pgRig(t, "n2", map[string][2]string{"portcullis-pg-2": {"n1", "false"}, "portcullis-pg-3": {"n2", "true"}}, true)
	got := h.s.pgSwitchoverOff(context.Background(), "n2", time.Second)
	if !strings.HasPrefix(got, "skipped: ") || !strings.Contains(got, "no ready standby on another node") || patches(h) != 0 {
		t.Fatalf("outcome %q, %d patches", got, patches(h))
	}
}

// TestPGSwitchoverNotPrimary: the target doesn't hold the primary —
// nothing asked, nothing recorded.
func TestPGSwitchoverNotPrimary(t *testing.T) {
	h, _ := pgRig(t, "n1", map[string][2]string{"portcullis-pg-2": {"n3", "true"}}, true)
	if got := h.s.pgSwitchoverOff(context.Background(), "n2", time.Second); got != "" || patches(h) != 0 {
		t.Fatalf("outcome %q, %d patches (want none)", got, patches(h))
	}
}

// revokeN2: n2 (a server, holding the primary) revoked with the token
// apply failing, so the op stops at applied; the switchover step ran
// before it. seen: what had happened when CNPG was asked.
func revokeN2(t *testing.T, promote bool) (*harness, *[]string) {
	h, _ := pgRig(t, "n2", map[string][2]string{"portcullis-pg-2": {"n1", "true"}}, promote)
	h.putState(t, func(st *nodeadmState) {
		st.Nodes["n2"] = &nodeRecord{Role: "server", Serial: "12:34", MeshIP: "10.215.0.2", TokenIDs: []string{"abc123"}}
	})
	h.agents.onRotate = h.bootFollows
	h.agents.mu.Lock()
	h.agents.fail = map[string]error{"apply": errors.New("k3s didn't restart")}
	h.agents.mu.Unlock()
	seen := &[]string{}
	h.s.dyn.(interface {
		PrependReactor(string, string, k8stesting.ReactionFunc)
	}).PrependReactor("patch", "clusters", func(k8stesting.Action) (bool, runtime.Object, error) {
		st := h.state(t)
		op := st.Ops["n2"]
		*seen = append(*seen, fmt.Sprintf("op=%v step=%s started=%v revoked=%v rotated=%v",
			op != nil, func() string {
				if op == nil {
					return ""
				}
				return op.Step
			}(),
			op != nil && op.PGSwitchStarted != nil, slices.Contains(h.enroll.revoked, "12:34"), op != nil && op.ServerRotated))
		return false, nil, nil
	})
	return h, seen
}

// TestPGSwitchoverAfterSecuritySteps (Task 33b ruling after the security
// review): when CNPG is asked, the op is recorded, the certificate
// revoked, the bootstrap tokens deleted and the server token rotated —
// revocation never waits on Postgres — and the outcome is on the op.
func TestPGSwitchoverAfterSecuritySteps(t *testing.T) {
	h, seen := revokeN2(t, true)
	h.internal(clientHub, "DELETE", "/v1/nodes/n2?mode=revoke", nil)
	if len(*seen) != 1 || (*seen)[0] != "op=true step=server_rotated started=true revoked=true rotated=true" {
		t.Fatalf("when the switchover was asked: %v (want the op recorded past server_rotated, its start persisted, the certificate revoked)", *seen)
	}
	if op := h.state(t).Ops["n2"]; op == nil || op.PGSwitchover != "done: portcullis-pg-1 → portcullis-pg-2" || stepIndex(op.Step) < stepIndex("pg_switchover") {
		t.Fatalf("op %+v: want pg_switchover done and the step passed", op)
	}
}

// TestPGSwitchoverResumeSpendsOnlyTheRest: resumed at the switchover step
// with its persisted start past the budget — CNPG isn't asked again and
// the step doesn't wait.
func TestPGSwitchoverResumeSpendsOnlyTheRest(t *testing.T) {
	h, seen := revokeN2(t, false)
	past := vecNow.Add(-pgSwitchoverWait - time.Second)
	h.setNow(vecNow)
	h.putState(t, func(st *nodeadmState) {
		st.Ops = map[string]*revokeOp{"n2": {Node: "n2", Role: "server", Mesh: "10.215.0.2", Step: "server_rotated", Started: past,
			StepsVersion: revokeStepsVersion, ServerRotated: true, PGSwitchStarted: &past}}
	})
	t0 := time.Now()
	<-h.s.driveOp("n2")
	op := h.state(t).Ops["n2"]
	if len(*seen) != 0 || time.Since(t0) > 5*time.Second {
		t.Fatalf("resumed past the budget: CNPG asked %d time(s), %s spent", len(*seen), time.Since(t0))
	}
	if op == nil || !strings.HasPrefix(op.PGSwitchover, "timed_out: the switchover's budget was spent") || stepIndex(op.Step) < stepIndex("pg_switchover") {
		t.Fatalf("op %+v", op)
	}
}

// TestPGSwitchoverPatchMirrorsPromote (final review I1): the patch is the
// one `kubectl cnpg promote` (CNPG 1.30) sends — targetPrimary, its
// timestamp, the switchover phase and reason, the Ready condition False —
// with the read's resourceVersion as its precondition, and keeps the
// Cluster's other conditions.
func TestPGSwitchoverPatchMirrorsPromote(t *testing.T) {
	h, f := pgRig(t, "n2", map[string][2]string{"portcullis-pg-2": {"n1", "true"}}, true)
	h.setNow(vecNow)
	if got := h.s.pgSwitchoverOff(context.Background(), "n2", time.Second); got != "done: portcullis-pg-1 → portcullis-pg-2" {
		t.Fatalf("outcome %q", got)
	}
	if len(f.sent) != 1 {
		t.Fatalf("%d patches", len(f.sent))
	}
	b := f.sent[0]
	str := func(path ...string) string { v, _, _ := unstructured.NestedString(b, path...); return v }
	if rv := str("metadata", "resourceVersion"); rv != "7" {
		t.Errorf("resourceVersion precondition %q, want 7", rv)
	}
	if str("status", "targetPrimary") != "portcullis-pg-2" || str("status", "phase") != "Switchover in progress" ||
		str("status", "phaseReason") != "Switching over to portcullis-pg-2" {
		t.Errorf("status %v", b["status"])
	}
	if ts, err := time.Parse(metav1.RFC3339Micro, str("status", "targetPrimaryTimestamp")); err != nil || !ts.Equal(vecNow.Truncate(time.Microsecond)) {
		t.Errorf("targetPrimaryTimestamp %q (%v), want s.now() in RFC3339Micro", str("status", "targetPrimaryTimestamp"), err)
	}
	conds, _, _ := unstructured.NestedSlice(b, "status", "conditions")
	var ready, other bool
	for _, c := range conds {
		m := c.(map[string]any)
		switch m["type"] {
		case "Ready":
			ready = m["status"] == "False" && m["reason"] == "ClusterIsNotReady" && m["message"] == "Cluster Is Not Ready"
		case "ContinuousArchiving":
			other = m["status"] == "True"
		}
	}
	if !ready || !other {
		t.Errorf("conditions %v: want Ready False/ClusterIsNotReady and ContinuousArchiving kept", conds)
	}
}

// TestPGSwitchoverInFlightWaitedOn (final review I1): CNPG is already
// moving the primary (targetPrimary != currentPrimary) — nodeadm never
// picks nor patches, it waits on CNPG's own switchover within the budget.
func TestPGSwitchoverInFlightWaitedOn(t *testing.T) {
	h, f := pgRig(t, "n2", map[string][2]string{"portcullis-pg-2": {"n1", "true"}, "portcullis-pg-3": {"n3", "false"}}, true)
	f.set("portcullis-pg-3", "status", "targetPrimary")
	f.set("Failing over", "status", "phase")
	gets := 0
	f.onGet = func(cl *unstructured.Unstructured) {
		if gets++; gets == 4 {
			_ = unstructured.SetNestedField(cl.Object, "portcullis-pg-3", "status", "currentPrimary")
		}
	}
	got := h.s.pgSwitchoverOff(context.Background(), "n2", time.Second)
	if got != "done: portcullis-pg-1 → portcullis-pg-3 (CNPG's own switchover, already in flight: waited on, not re-asked)" || len(f.sent) != 0 {
		t.Fatalf("outcome %q, %d patches (want CNPG's in-flight move waited on, nothing patched)", got, len(f.sent))
	}
}

// TestPGSwitchoverInFlightTimesOut: CNPG's own move doesn't finish within
// the budget — timed out, still nothing patched.
func TestPGSwitchoverInFlightTimesOut(t *testing.T) {
	h, f := pgRig(t, "n2", map[string][2]string{"portcullis-pg-2": {"n1", "true"}}, true)
	f.set("portcullis-pg-3", "status", "targetPrimary")
	got := h.s.pgSwitchoverOff(context.Background(), "n2", 50*time.Millisecond)
	if (!strings.HasPrefix(got, "timed_out: portcullis-pg-1 → portcullis-pg-3 not the primary") || !strings.Contains(got, "CNPG's own switchover")) || len(f.sent) != 0 {
		t.Fatalf("outcome %q, %d patches", got, len(f.sent))
	}
}

// TestPGSwitchoverUnsettledSkipped (final review I1): targetPrimary ==
// currentPrimary but the phase isn't healthy — skipped, nothing patched.
func TestPGSwitchoverUnsettledSkipped(t *testing.T) {
	h, f := pgRig(t, "n2", map[string][2]string{"portcullis-pg-2": {"n1", "true"}}, true)
	f.set("Waiting for the instances to become active", "status", "phase")
	got := h.s.pgSwitchoverOff(context.Background(), "n2", time.Second)
	if !strings.HasPrefix(got, "skipped: ") || !strings.Contains(got, "isn't settled") || len(f.sent) != 0 {
		t.Fatalf("outcome %q, %d patches", got, len(f.sent))
	}
}

// TestPGSwitchoverOnlyReplicaRole (final review I1): a Ready pod on
// another node that isn't labelled cnpg.io/instanceRole=replica is never
// the target; the labelled one is.
func TestPGSwitchoverOnlyReplicaRole(t *testing.T) {
	h, f := pgRig(t, "n2", map[string][2]string{"portcullis-pg-2": {"n1", "true"}, "portcullis-pg-3": {"n3", "true"}}, true)
	p, _ := h.kube.CoreV1().Pods(pgNS).Get(context.Background(), "portcullis-pg-2", metav1.GetOptions{})
	delete(p.Labels, "cnpg.io/instanceRole")
	if _, err := h.kube.CoreV1().Pods(pgNS).Update(context.Background(), p, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	if got := h.s.pgSwitchoverOff(context.Background(), "n2", time.Second); got != "done: portcullis-pg-1 → portcullis-pg-3" || len(f.sent) != 1 {
		t.Fatalf("outcome %q, %d patches (want pg-3, the only labelled replica)", got, len(f.sent))
	}
}

// TestPGSwitchoverConflictNotRetried (final review I1): the Cluster
// changed between the read and the patch (409) — skipped, never retried
// over CNPG.
func TestPGSwitchoverConflictNotRetried(t *testing.T) {
	h, f := pgRig(t, "n2", map[string][2]string{"portcullis-pg-2": {"n1", "true"}, "portcullis-pg-3": {"n3", "true"}}, true)
	h.s.dyn.(interface {
		PrependReactor(string, string, k8stesting.ReactionFunc)
	}).PrependReactor("patch", "clusters", func(k8stesting.Action) (bool, runtime.Object, error) {
		f.mu.Lock()
		f.sent = append(f.sent, nil)
		f.mu.Unlock()
		return true, nil, apierrors.NewConflict(gvrCNPGCluster.GroupResource(), pgCluster, errors.New("the object has been modified"))
	})
	got := h.s.pgSwitchoverOff(context.Background(), "n2", time.Second)
	if !strings.HasPrefix(got, "skipped: ") || !strings.Contains(got, "changed") || len(f.sent) != 1 {
		t.Fatalf("outcome %q, %d patches (want one, refused, not retried)", got, len(f.sent))
	}
}

// TestPGSwitchoverResumeWaitsOnInFlight (final review I1, case B):
// nodeadm resumes mid-switchover while the target it asked for is not
// Ready (promoting) — it waits on that switchover and never re-targets
// another standby.
func TestPGSwitchoverResumeWaitsOnInFlight(t *testing.T) {
	h, f := pgRig(t, "n2", map[string][2]string{"portcullis-pg-2": {"n1", "false"}, "portcullis-pg-3": {"n3", "true"}}, false)
	h.putState(t, func(st *nodeadmState) {
		st.Nodes["n2"] = &nodeRecord{Role: "server", Serial: "12:34", MeshIP: "10.215.0.2"}
	})
	f.set("portcullis-pg-2", "status", "targetPrimary")
	f.set("Switchover in progress", "status", "phase")
	gets := 0
	f.onGet = func(cl *unstructured.Unstructured) {
		if gets++; gets == 3 {
			_ = unstructured.SetNestedField(cl.Object, "portcullis-pg-2", "status", "currentPrimary")
		}
	}
	h.setNow(vecNow)
	started := vecNow.Add(-10 * time.Second)
	op := &revokeOp{Node: "n2", Role: "server", Step: "server_rotated", Started: started, StepsVersion: revokeStepsVersion, PGSwitchStarted: &started}
	h.putState(t, func(st *nodeadmState) { st.Ops = map[string]*revokeOp{"n2": op} })
	if err := h.s.pgSwitchoverStep(context.Background(), op); err != nil {
		t.Fatal(err)
	}
	if len(f.sent) != 0 || op.PGSwitchover != "done: portcullis-pg-1 → portcullis-pg-2 (CNPG's own switchover, already in flight: waited on, not re-asked)" {
		t.Fatalf("resumed: %d patches, outcome %q (want the in-flight one waited on, never re-targeted)", len(f.sent), op.PGSwitchover)
	}
}
