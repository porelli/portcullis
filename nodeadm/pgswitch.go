package main

// The pre-revoke Postgres switchover (Task 33b ruling; VM run 46558194034:
// the primary sat on the server being revoked and writes stopped 6 min
// until CNPG failed over). When the revoke's target holds the primary,
// nodeadm first asks CNPG (its supported switchover: the Cluster's
// status.targetPrimary) to promote a Ready standby on another node, waits
// at most pgSwitchoverWait, then goes on with the revoke whatever
// happened. It is the op's own step, pg_switchover, after the security
// steps (marked, tokens_deleted, server_rotated: revocation never waits on
// Postgres, Task 33b ruling after the security review) and before the
// disruptive ones (the restarts, the mesh cut, node_deleted,
// etcd_removed); its start is persisted first, so a resume spends only
// what is left of the budget. The outcome — done, timed_out or skipped —
// is recorded on the op (PGSwitchover) and logged.

// Final review I1 (ruling): a switchover only from a settled Cluster,
// never overriding CNPG. nodeadm asks only when status.targetPrimary ==
// status.currentPrimary and the phase is "Cluster in healthy state"; it
// picks only a Ready pod labelled cnpg.io/instanceRole=replica on another
// node (not fenced); its patch is the one `kubectl cnpg promote` sends in
// CNPG 1.30 (targetPrimary, targetPrimaryTimestamp, phase, phaseReason and
// the Ready condition) with the read's resourceVersion as precondition —
// a Cluster changed in between answers 409 and the switchover is skipped,
// never retried. When CNPG is already moving the primary (targetPrimary !=
// currentPrimary: its own failover, or the switchover nodeadm asked for
// before a restart) nodeadm patches nothing and only waits on it within
// the budget. If this is wrong it costs a skipped switchover (CNPG fails
// over on its own when the server goes).

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
)

const (
	pgSwitchoverWait = 60 * time.Second
	// pgPhaseHealthy / pgPhaseSwitchover: CNPG 1.30's apiv1.PhaseHealthy
	// and apiv1.PhaseSwitchover.
	pgPhaseHealthy    = "Cluster in healthy state"
	pgPhaseSwitchover = "Switchover in progress"
	pgFencedAnno      = "cnpg.io/fencedInstances"
)

// pgClusterView: what the switchover reads of the Cluster.
type pgClusterView struct {
	rv, phase, current, target string
	conditions                 []metav1.Condition
	fenced                     []string
}

func (s *Server) pgClusterRead(ctx context.Context) (pgClusterView, error) {
	var v pgClusterView
	u, err := s.dyn.Resource(gvrCNPGCluster).Namespace(pgNS).Get(ctx, pgCluster, metav1.GetOptions{})
	if err != nil {
		return v, err
	}
	v.rv = u.GetResourceVersion()
	v.phase, _, _ = unstructured.NestedString(u.Object, "status", "phase")
	v.current, _, _ = unstructured.NestedString(u.Object, "status", "currentPrimary")
	v.target, _, _ = unstructured.NestedString(u.Object, "status", "targetPrimary")
	if raw, ok, _ := unstructured.NestedSlice(u.Object, "status", "conditions"); ok {
		for _, c := range raw {
			m, ok := c.(map[string]any)
			if !ok {
				continue
			}
			var cond metav1.Condition
			if runtime.DefaultUnstructuredConverter.FromUnstructured(m, &cond) == nil {
				v.conditions = append(v.conditions, cond)
			}
		}
	}
	if a := u.GetAnnotations()[pgFencedAnno]; a != "" {
		if json.Unmarshal([]byte(a), &v.fenced) != nil {
			v.fenced = []string{"*"} // unreadable: treat every instance as fenced (fail closed)
		}
	}
	return v, nil
}

// pgSwitchoverOff: "" when id holds neither the primary nor CNPG's
// in-flight target (or Postgres can't be read: nothing known to move),
// else "done: …", "timed_out: …" or "skipped: …". Never longer than wait.
func (s *Server) pgSwitchoverOff(ctx context.Context, id string, wait time.Duration) string {
	if s.dyn == nil {
		return ""
	}
	ctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	cl, err := s.pgClusterRead(ctx)
	if err != nil || cl.current == "" {
		return ""
	}
	pods, err := s.kube.CoreV1().Pods(pgNS).List(ctx, metav1.ListOptions{LabelSelector: "cnpg.io/cluster=" + pgCluster})
	if err != nil {
		return ""
	}
	nodeOf := map[string]string{}
	for _, p := range pods.Items {
		nodeOf[p.Name] = p.Spec.NodeName
	}
	if cl.target != "" && cl.target != cl.current {
		if nodeOf[cl.current] != id && nodeOf[cl.target] != id {
			return ""
		}
		return s.pgWaitPrimary(ctx, cl.current, cl.target, wait, " (CNPG's own switchover, already in flight: waited on, not re-asked)")
	}
	if nodeOf[cl.current] != id {
		return ""
	}
	prim := cl.current
	if cl.phase != pgPhaseHealthy {
		return fmt.Sprintf("skipped: %s on %s: the Cluster isn't settled (phase %q), not asked", prim, id, cl.phase)
	}
	var standbys []string
	for _, p := range pods.Items {
		if p.Name != prim && p.Labels["cnpg.io/instanceRole"] == "replica" && p.Status.Phase == corev1.PodRunning && podReady(&p) &&
			p.Spec.NodeName != "" && p.Spec.NodeName != id && p.DeletionTimestamp == nil &&
			!slices.Contains(cl.fenced, "*") && !slices.Contains(cl.fenced, p.Name) {
			standbys = append(standbys, p.Name)
		}
	}
	if len(standbys) == 0 {
		return "skipped: " + prim + " on " + id + ": no ready standby on another node"
	}
	sort.Strings(standbys)
	cand := standbys[0]
	patch, err := pgPromotePatch(cl, cand, s.now())
	if err != nil {
		return "skipped: " + prim + " on " + id + ": " + err.Error()
	}
	if _, err := s.dyn.Resource(gvrCNPGCluster).Namespace(pgNS).Patch(ctx, pgCluster, types.MergePatchType, patch, metav1.PatchOptions{}, "status"); err != nil {
		if apierrors.IsConflict(err) {
			return "skipped: " + prim + " on " + id + ": the Cluster changed while the switchover to " + cand + " was asked (not retried over CNPG)"
		}
		return "skipped: " + prim + " on " + id + ": the switchover to " + cand + " wasn't accepted: " + redact(err.Error())
	}
	return s.pgWaitPrimary(ctx, prim, cand, wait, "")
}

// pgPromotePatch: the status merge patch `kubectl cnpg promote` sends in
// CNPG 1.30 (status.TargetPrimary, TargetPrimaryTimestamp in RFC3339Micro,
// Phase, PhaseReason, then SetClusterReadyCondition), with cl's
// resourceVersion as the optimistic lock. The whole conditions list is
// sent (a merge patch replaces lists), the others kept as read.
func pgPromotePatch(cl pgClusterView, cand string, now time.Time) ([]byte, error) {
	conds := slices.Clone(cl.conditions)
	meta.SetStatusCondition(&conds, metav1.Condition{Type: "Ready", Status: metav1.ConditionFalse, Reason: "ClusterIsNotReady", Message: "Cluster Is Not Ready"})
	if cl.rv == "" {
		return nil, fmt.Errorf("the Cluster has no resourceVersion to lock on")
	}
	return json.Marshal(map[string]any{
		"metadata": map[string]any{"resourceVersion": cl.rv},
		"status": map[string]any{
			"targetPrimary":          cand,
			"targetPrimaryTimestamp": now.UTC().Format(metav1.RFC3339Micro),
			"phase":                  pgPhaseSwitchover,
			"phaseReason":            "Switching over to " + cand,
			"conditions":             conds,
		},
	})
}

// pgWaitPrimary: waits (until ctx ends) for cand to be the current primary.
func (s *Server) pgWaitPrimary(ctx context.Context, prim, cand string, wait time.Duration, note string) string {
	for {
		if p, err := s.pgPrimary(ctx); err == nil && p == cand {
			return "done: " + prim + " → " + cand + note
		}
		if err := sleepCtx(ctx, s.timing.Poll); err != nil {
			return "timed_out: " + prim + " → " + cand + " not the primary within " + wait.String() + note
		}
	}
}

// pgSwitchoverStep: the op's pg_switchover step (see above).
func (s *Server) pgSwitchoverStep(ctx context.Context, op *revokeOp) error {
	if op.PGSwitchStarted == nil {
		now := s.now()
		if err := s.opStep(ctx, op.Node, func(o *revokeOp) { o.PGSwitchStarted = &now }); err != nil {
			return err
		}
		op.PGSwitchStarted = &now
	}
	left := pgSwitchoverWait - s.now().Sub(*op.PGSwitchStarted)
	out := ""
	if left <= 0 {
		out = "timed_out: the switchover's budget was spent before nodeadm resumed (not asked again)"
	} else {
		out = s.pgSwitchoverOff(ctx, op.Node, left)
	}
	if out != "" {
		s.log.Info("revocation: the Postgres primary switchover", "node", op.Node, "outcome", out)
	}
	op.PGSwitchover = out
	return s.opStep(ctx, op.Node, func(o *revokeOp) { o.PGSwitchover = out })
}

// pgPrimary: the Cluster's status.currentPrimary.
func (s *Server) pgPrimary(ctx context.Context) (string, error) {
	u, err := s.dyn.Resource(gvrCNPGCluster).Namespace(pgNS).Get(ctx, pgCluster, metav1.GetOptions{})
	if err != nil {
		return "", err
	}
	p, _, _ := unstructured.NestedString(u.Object, "status", "currentPrimary")
	return p, nil
}
