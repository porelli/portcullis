package main

// The pre-revoke Longhorn eviction (core Task 36 ruling R36-18 (b); VM run
// 47215407597: the revoked vm3 held the Hub volume's engine and its only
// salvageable replica, the other being rebuilt after the survivors'
// restarts: the volume went faulted). A planned revoke of a live node
// asks Longhorn to evict it — the same request as a cooperative removal
// (evictLonghorn: evictionRequested, allowScheduling false) — then waits
// at most lhEvictWait for its replicas to leave and no volume to be
// attached there (its engine), and goes on whatever happened: "done",
// "timed_out: <what is left>" or "skipped: <why>" is recorded on the op
// (LHEvict) and logged. It is the op's own step, lh_evict, after the
// security steps and the Postgres switchover (revocation never waits on
// storage), before the token apply and every disruptive step; its start
// and end are persisted (a resume spends only what is left), and its wait
// is clamped to what is left of the mesh-cut deadline (R36-18b-amended:
// revocation deadlines are never extended by storage work — the cut comes
// at op.Started + revokeMeshMax regardless, "evict timed out" recorded). With three replicas on three servers
// Longhorn has nowhere to put the evicted copies (hard node anti-affinity)
// and the engine moves only with its pod (out_of_service): then the step
// times out, harmlessly — the other two copies live elsewhere.

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
)

const lhEvictWait = 3 * time.Minute

// lhEvictOff: "" when Longhorn has no node of that name (or isn't there),
// else "done", "timed_out: …" or "skipped: …". Never longer than wait.
func (s *Server) lhEvictOff(ctx context.Context, id string, wait time.Duration) string {
	if s.dyn == nil {
		return ""
	}
	ctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	// A live node only (the ruling's "planned revoke of a live node"): a
	// node that isn't Ready can't hand its replicas over.
	if n, err := s.kube.CoreV1().Nodes().Get(ctx, id, metav1.GetOptions{}); err != nil || !nodeReady(n) {
		return "skipped: " + id + " isn't Ready (or unreadable): nothing to hand over"
	}
	ln := s.dyn.Resource(gvrLonghornNode).Namespace(s.cfg.LonghornNS)
	if _, err := ln.Get(ctx, id, metav1.GetOptions{}); err != nil {
		if apierrors.IsNotFound(err) || isNoKind(err) {
			return ""
		}
		return "skipped: Longhorn's node " + id + " unreadable: " + redact(err.Error())
	}
	patch := []byte(`{"spec":{"evictionRequested":true,"allowScheduling":false}}`)
	if _, err := ln.Patch(ctx, id, types.MergePatchType, patch, metav1.PatchOptions{}); err != nil {
		return "skipped: the eviction of " + id + " wasn't accepted: " + redact(err.Error())
	}
	left := ""
	for {
		left = s.lhLeftOn(ctx, id)
		if left == "" {
			return "done"
		}
		if sleepCtx(ctx, s.timing.Poll) != nil {
			return "timed_out: " + left + " still on " + id + " after " + wait.Round(time.Second).String()
		}
	}
}

// lhLeftOn: what of Longhorn is still on the node (its replicas, the
// volumes attached there), "" when nothing; an unreadable list counts as
// something left (fail closed: the wait goes on to its bound).
func (s *Server) lhLeftOn(ctx context.Context, id string) string {
	var left []string
	rl, err := s.dyn.Resource(gvrLonghornReplica).Namespace(s.cfg.LonghornNS).List(ctx, metav1.ListOptions{LabelSelector: "longhornnode=" + id})
	if err != nil {
		return "the replicas (unreadable)"
	}
	for _, r := range rl.Items {
		left = append(left, "replica "+r.GetName())
	}
	vl, err := s.dyn.Resource(gvrLonghornVolume).Namespace(s.cfg.LonghornNS).List(ctx, metav1.ListOptions{})
	if err != nil {
		return "the volumes (unreadable)"
	}
	for _, v := range vl.Items {
		if n, _, _ := unstructured.NestedString(v.Object, "status", "currentNodeID"); n == id {
			left = append(left, "the engine of "+v.GetName())
		}
	}
	sort.Strings(left)
	return strings.Join(left, ", ")
}

// lhEvictStep: the op's lh_evict step (start and end persisted).
func (s *Server) lhEvictStep(ctx context.Context, op *revokeOp) error {
	if op.LHEvictStarted == nil {
		now := s.now()
		if err := s.opStep(ctx, op.Node, func(o *revokeOp) { o.LHEvictStarted = &now }); err != nil {
			return err
		}
		op.LHEvictStarted = &now
	}
	left := s.lhEvictBudget(op)
	out := ""
	if left <= 0 {
		out = "timed_out: no budget left (its own 3 min spent, or the mesh-cut deadline reached): not waited on"
	} else {
		out = s.lhEvictOff(ctx, op.Node, left)
	}
	if strings.HasPrefix(out, "timed_out") {
		out = "evict timed out: " + strings.TrimPrefix(out, "timed_out: ")
	}
	if out != "" {
		s.log.Info("revocation: the Longhorn eviction", "node", op.Node, "outcome", out)
	}
	end := s.now()
	op.LHEvict, op.LHEvictEnded = out, &end
	return s.opStep(ctx, op.Node, func(o *revokeOp) { o.LHEvict, o.LHEvictEnded = out, &end })
}

// lhEvictBudget (R36-18b-amended): the eviction's wait — what is left of
// its own lhEvictWait (from its persisted start), clamped to what is left
// of the mesh-cut deadline, op.Started + revokeMeshMax, which storage work
// never extends; none once that deadline has passed.
func (s *Server) lhEvictBudget(op *revokeOp) time.Duration {
	b := lhEvictWait
	if op.LHEvictStarted != nil {
		b = lhEvictWait - s.now().Sub(*op.LHEvictStarted)
	}
	if left := s.meshCutAt(op).Sub(s.now()); left < b {
		b = left
	}
	return max(b, 0)
}

// meshCutAt: when the mesh cut is forced at the latest — revokeMeshMax
// after the start, fixed (R36-18b-amended: never moved by the eviction).
func (s *Server) meshCutAt(op *revokeOp) time.Time {
	return op.Started.Add(revokeMeshMax)
}

var _ = fmt.Sprint
