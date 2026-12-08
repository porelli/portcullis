package main

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

// Node remediation (plan Task 24 fix round 1, user ruling "Patch SNR, drop
// NHC"): nodeadm, the leader only, asks Self Node Remediation to fence a
// dead node by creating its SelfNodeRemediation (named after the node, in
// the fencing namespace, strategy OutOfServiceTaint: SNR's manager puts
// node.kubernetes.io/out-of-service once the node is assumed rebooted, its
// agent there has reset it). The storm guard (planRemediation) decides;
// every action and every hold is logged (never a secret: node names and
// durations only).

var gvrSNR = schema.GroupVersionResource{Group: "self-node-remediation.medik8s.io", Version: "v1alpha1", Resource: "selfnoderemediations"}

const (
	// remediateAfter: a node NotReady / Unknown this long is remediated
	// (as NHC's unhealthyConditions were: 30 s).
	remediateAfter = 30 * time.Second
	// remediateEvery: the remediation round's period.
	remediateEvery = 10 * time.Second
	// remediationStale: a remediation of a node Ready again whose
	// SelfNodeRemediation never reported Succeeded is removed after this
	// long Ready (SNR lifts its taints when its CR goes).
	remediationStale = 15 * time.Minute
	// remediationBackoff: no second remediation of a node within this long
	// of its last one starting (review M3: a flapping node isn't reset over
	// and over, holding every other node back meanwhile).
	remediationBackoff = 20 * time.Minute
	// remediationStuck: a remediation not Succeeded this long after its
	// creation (2 × T_fence 150 s + 2 min to reattach) stops counting as in
	// progress (review round 3 I1d: a node can't stall all fencing); it is
	// kept, and reported in the snapshot's errors.
	remediationStuck = 2*150*time.Second + 2*time.Minute
	// clockSkew: a back-off record further in the future than this is
	// ignored (never a hold forever).
	clockSkew = time.Minute
	// fenceTime: T_fence, SNR's safeTimeToAssumeNodeRebootedSeconds
	// (kube/ha/fencing/config.yaml): a remediation counts as "fenced, kept"
	// only Succeeded AND this long after its (server-set) creation AND its
	// node still NotReady (review round 5 I1). Not the out-of-service taint:
	// SNR v0.13.0 lifts it BEFORE it sets Succeeded (useOutOfServiceTaint,
	// then handleRebootCompletedPhase); since round 4 only SNR's manager
	// writes the status.
	fenceTime    = 150 * time.Second
	snrManagedBy = "portcullis-nodeadm"
	// labelExclude: SNR's own opt-out label (its manager skips a node
	// carrying it; an admin's, set through nodeadm).
	labelExclude = "remediation.medik8s.io/exclude-from-remediation"
	// phaseFencingStarted: SNR's first phase (an unset phase is it too).
	phaseFencingStarted = "Fencing-Started"
	// phaseRebootCompleted: SNR assumed the node rebooted (its safe time
	// passed) and put the out-of-service taint; it then waits for the
	// node's pods and attachments to go before it lifts the taint and
	// reports Succeeded.
	phaseRebootCompleted = "Reboot-Completed"
)

// remediationNode is one node as the guard sees it.
type remediationNode struct {
	Name  string
	Site  string
	Class string
	Ready bool
	Since time.Time // the Ready condition's last transition
	// Replicated: a Longhorn (portcullis-core-replicated) volume is attached
	// there — a workload that can move once the node is fenced (review M2:
	// a node-local PVC can't, so it doesn't count).
	Replicated bool
	// Excluded: in planned maintenance — cordoned through nodeadm (its
	// mark AND spec.unschedulable), SNR's exclude-from-remediation label
	// (an admin's: portcullis-node-labels refuses it from node identities
	// and the fencing ServiceAccounts), or nodeadm removing it (review M4):
	// never remediated anew. Only ExcludeLabel releases a running one.
	Excluded bool
	// ExcludeLabel: SNR's exclude-from-remediation label alone — the one
	// exclusion SNR itself honours (review round 4 M1).
	ExcludeLabel bool
	// LastRemediated: its last remediation's start from nodeadm's own
	// state (zero = never).
	LastRemediated time.Time
	// Agent: not a server (no control-plane label). Ruling R-FU7-SNR: SNR
	// v0.13.0 judges a worker by its worker peers — nodes labelled
	// node-role.kubernetes.io/worker, which no Portcullis node carries —
	// and with minPeersForRemediation 1 and none an isolated agent counts
	// itself healthy and never resets, so its safe time proves nothing: an
	// agent is never remediated (revoke has its own proof).
	Agent bool
}

// remediationCR is one existing SelfNodeRemediation.
type remediationCR struct {
	Name      string
	Created   time.Time
	Succeeded bool   // condition Succeeded True (status: a hint, never proof)
	Phase     string // status.phase ("" = not started)
}

// remediationPlan is one round's decision.
type remediationPlan struct {
	Create string   // the node to remediate now ("" = none)
	Delete []string // finished remediations to remove
	Hold   string   // why nothing is created this round ("" = nothing needed or Create set)
	// Stuck: remediations that no longer count as in progress although
	// they never Succeeded (too old, or their node got excluded): kept,
	// reported (the snapshot's errors, the Hub's doctor).
	Stuck []string
}

// planRemediation is the storm guard (pure, unit-tested):
//   - a node Ready again whose remediation Succeeded (or is
//     remediationStale old Ready, or Ready remediateAfter in SNR's
//     Reboot-Completed phase: SNR assumed it rebooted and is only waiting
//     for its pods to go) → its CR is removed (SNR then lifts its taints);
//     a node gone → its CR removed after remediationStale;
//   - a fenced remediation of a node still down — Succeeded AND fenceTime
//     since its creation AND the node NotReady — is KEPT (removing it
//     would make SNR recover the node) but no longer counts as in progress
//     (review I3: a node fenced for good never blocks the next; round 5
//     I1: the order SNR v0.13.0 really uses, see fenceTime);
//   - no new remediation while one is in progress (not yet Succeeded);
//   - no new remediation while more than half of the primary site's nodes
//     are unhealthy (a partition's minority, or a site-wide outage, never
//     fences the majority: the old NHC minHealthy 51 %), or with no node
//     at the primary site;
//   - never an agent (ruling R-FU7-SNR: its SNR never resets an
//     isolated agent, see remediationNode.Agent);
//   - only primary-site nodes are ever remediated (review M2: an edge
//     site's PVCs are node-local, fencing it moves nothing, and a WAN loss
//     must not fence a live site), a small one only with a replicated
//     volume attached;
//   - never a node in planned maintenance (Excluded), nor one remediated
//     less than remediationBackoff ago (flapping; a record in the future
//     beyond clockSkew is ignored);
//   - a remediation not fenced remediationStuck after it started, or whose
//     node got SNR's exclude label before fencing began (phase unset or
//     Fencing-Started: SNR skips it), no longer counts as in progress
//     (Stuck: kept, reported); maintenance, an op in flight or a removal
//     keep the hold until that bound (round 4 M1: SNR doesn't skip those);
//   - otherwise the first node by name NotReady longer than remediateAfter.
func planRemediation(nodes []remediationNode, crs []remediationCR, primary string, now time.Time) remediationPlan {
	var p remediationPlan
	byName := map[string]remediationNode{}
	for _, n := range nodes {
		byName[n.Name] = n
	}
	inProgress := []string{}
	hasCR := map[string]bool{}
	for _, c := range crs {
		hasCR[c.Name] = true
		n, known := byName[c.Name]
		switch {
		case known && n.Ready && (c.Succeeded || now.Sub(n.Since) >= remediationStale):
			p.Delete = append(p.Delete, c.Name)
		case known && n.Ready && c.Phase == phaseRebootCompleted && now.Sub(n.Since) >= remediateAfter:
			// HA follow-ups 4 (VM run 47611206565): the node came back from a
			// slow reboot after SNR's safe time: SNR had assumed it rebooted
			// and tainted it out of service, which evicted the node's own SNR
			// agent too, and it then waited for the pods to go from a node
			// that is up again: never Succeeded, the node unusable for
			// remediationStale. SNR is done with it (the safe time passed, the
			// workloads were forced off), so its CR goes once the node has
			// been Ready remediateAfter, and SNR lifts its taints.
			p.Delete = append(p.Delete, c.Name)
		case !known && now.Sub(c.Created) >= remediationStale:
			// The node is gone (removed): its remediation with it.
			p.Delete = append(p.Delete, c.Name)
		case c.Succeeded && known && !n.Ready && now.Sub(c.Created) >= fenceTime:
			// Fenced and still down: kept, not in progress.
		case known && n.ExcludeLabel && (c.Phase == "" || c.Phase == phaseFencingStarted):
			p.Stuck = append(p.Stuck, c.Name+": labelled exclude-from-remediation before its fencing began (SNR skips it)")
		case now.Sub(c.Created) >= remediationStuck:
			p.Stuck = append(p.Stuck, c.Name+": not fenced "+remediationStuck.String()+" after it started")
		default:
			inProgress = append(inProgress, c.Name)
		}
	}
	sort.Strings(p.Delete)
	sort.Strings(p.Stuck)
	var main, mainDown int
	var due []remediationNode
	for _, n := range nodes {
		if n.Site == primary {
			main++
			if !n.Ready {
				mainDown++
			}
		}
		if !n.Ready && !hasCR[n.Name] && now.Sub(n.Since) >= remediateAfter {
			due = append(due, n)
		}
	}
	if len(due) == 0 {
		return p
	}
	sort.Slice(due, func(i, j int) bool { return due[i].Name < due[j].Name })
	if len(inProgress) > 0 {
		sort.Strings(inProgress)
		p.Hold = "a remediation is in progress (" + strings.Join(inProgress, ", ") + ")"
		return p
	}
	if main == 0 || 2*mainDown > main {
		p.Hold = "more than half of the primary site's nodes are unhealthy: no remediation (a partition or an outage, never fenced from here)"
		return p
	}
	var held []string
	for _, n := range due {
		switch {
		case n.Site != primary:
			held = append(held, n.Name+": not at the primary site (nothing there to fail over)")
		case n.Agent:
			held = append(held, n.Name+": an agent (SNR can't tell an agent isolated, so it never resets itself: revoke it, or bring it back)")
		case n.Class == "small" && !n.Replicated:
			held = append(held, n.Name+": a small node holding no replicated volume")
		case n.Excluded:
			held = append(held, n.Name+": in maintenance (cordoned, excluded or being removed)")
		case !n.LastRemediated.IsZero() && !n.LastRemediated.After(now.Add(clockSkew)) && now.Sub(n.LastRemediated) < remediationBackoff:
			held = append(held, n.Name+": remediated less than "+remediationBackoff.String()+" ago (back-off)")
		default:
			p.Create = n.Name
			return p
		}
	}
	p.Hold = "nothing to remediate: " + strings.Join(held, "; ")
	return p
}

// remediationInputs reads the nodes, the pods' PVCs and the existing
// SelfNodeRemediations (fail closed: an unreadable input = no round). Only
// known Nodes are inputs (review round 5 M2): one nodeadm enrolled and
// labelled (its record Labelled, or Removed: still a member until gone),
// or the cluster's first node, which the CLI labels and nodeadm has no
// record of (no record, and a portcullis.io/site label: node identities
// can't set it, portcullis-node-labels) — never one still carrying the
// registration taint. Any other Node is returned in unknown: never
// counted in the >1/2 guard nor remediated, reported.
func (s *Server) remediationInputs(ctx context.Context) ([]remediationNode, []remediationCR, []string, error) {
	cl, err := s.clusterNodes(ctx)
	if err != nil {
		return nil, nil, nil, err
	}
	st, err := s.load(ctx)
	if err != nil {
		return nil, nil, nil, err
	}
	// Longhorn's volumes attached per node (the replicated tier).
	replicated := map[string]bool{}
	vl, err := s.dyn.Resource(gvrLonghornVolume).Namespace(s.cfg.LonghornNS).List(ctx, metav1.ListOptions{})
	if err != nil && !apierrors.IsNotFound(err) {
		return nil, nil, nil, err
	}
	if vl != nil {
		for _, v := range vl.Items {
			if n, _, _ := unstructured.NestedString(v.Object, "status", "currentNodeID"); n != "" {
				replicated[n] = true
			}
		}
	}
	var nodes []remediationNode
	var unknown []string
	for _, c := range cl {
		rec := st.Nodes[c.Name]
		if !knownNode(c.Node, rec) {
			unknown = append(unknown, c.Name)
			continue
		}
		rn := remediationNode{Name: c.Name, Site: c.Site, Class: c.Class, Ready: c.Ready, Replicated: replicated[c.Name], Agent: !isServer(c.Node)}
		rn.ExcludeLabel = c.Node.Labels[labelExclude] == "true"
		rn.Excluded = (c.Node.Spec.Unschedulable && st.maintained(c.Name, s.now())) || rn.ExcludeLabel ||
			st.Ops[c.Name] != nil || (rec != nil && rec.Removed)
		rn.LastRemediated = st.Remediations[c.Name]
		for _, cond := range c.Node.Status.Conditions {
			if cond.Type == corev1.NodeReady {
				rn.Since = cond.LastTransitionTime.Time
			}
		}
		if rn.Since.IsZero() {
			rn.Since = c.Node.CreationTimestamp.Time
		}
		nodes = append(nodes, rn)
	}
	l, err := s.dyn.Resource(gvrSNR).Namespace(s.cfg.FencingNS).List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, nil, nil, err
	}
	var crs []remediationCR
	for _, o := range l.Items {
		c := remediationCR{Name: o.GetName(), Created: o.GetCreationTimestamp().Time}
		c.Phase, _, _ = unstructured.NestedString(o.Object, "status", "phase")
		conds, _, _ := unstructured.NestedSlice(o.Object, "status", "conditions")
		for _, x := range conds {
			m, _ := x.(map[string]any)
			if m["type"] == "Succeeded" && m["status"] == "True" {
				c.Succeeded = true
			}
		}
		crs = append(crs, c)
	}
	sort.Strings(unknown)
	return nodes, crs, unknown, nil
}

// knownNode: a Node the storm guard counts (remediationInputs).
func knownNode(n *corev1.Node, rec *nodeRecord) bool {
	for _, t := range n.Spec.Taints {
		if t.Key == taintUnlabelled {
			return false
		}
	}
	if rec != nil {
		return rec.Labelled || rec.Removed
	}
	return n.Labels[labelSite] != ""
}

// remediate is one round (leader only; every write under the fence).
func (s *Server) remediate(ctx context.Context) {
	if !s.leader.Leading() || s.dyn == nil || s.cfg.FencingNS == "" {
		return
	}
	// A maintenance window past its end gives the node back to fencing
	// first (maintenance.go).
	s.expireMaintenance(ctx)
	nodes, crs, unknown, err := s.remediationInputs(ctx)
	if err != nil {
		if !apierrors.IsNotFound(err) {
			s.log.Warn("remediation: inputs unreadable, no round (fail closed)", "err", redact(err.Error()))
		}
		return
	}
	p := planRemediation(nodes, crs, primarySite, s.now())
	wctx, cancel := s.fenced(ctx)
	defer cancel()
	for _, name := range p.Delete {
		if err := s.dyn.Resource(gvrSNR).Namespace(s.cfg.FencingNS).Delete(wctx, name, metav1.DeleteOptions{}); err != nil && !apierrors.IsNotFound(err) {
			s.log.Warn("remediation: couldn't remove a finished SelfNodeRemediation", "node", name, "err", redact(err.Error()))
			continue
		}
		s.log.Info("remediation finished: SelfNodeRemediation removed", "node", name)
	}
	s.remMu.Lock()
	if strings.Join(p.Stuck, "|") != strings.Join(s.remStuck, "|") {
		for _, x := range p.Stuck {
			s.log.Warn("remediation stuck (not counted as in progress)", "why", x)
		}
	}
	s.remStuck = p.Stuck
	if strings.Join(unknown, "|") != strings.Join(s.remUnknown, "|") {
		for _, x := range unknown {
			s.log.Warn("unknown node registered: never counted or fenced", "node", x)
		}
	}
	s.remUnknown = unknown
	s.remMu.Unlock()
	if p.Hold != "" {
		if s.remHold != p.Hold {
			s.log.Warn("remediation held", "why", p.Hold)
		}
		s.remHold = p.Hold
		return
	}
	s.remHold = ""
	if p.Create == "" {
		return
	}
	cr := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "self-node-remediation.medik8s.io/v1alpha1", "kind": "SelfNodeRemediation",
		"metadata": map[string]any{"name": p.Create, "namespace": s.cfg.FencingNS,
			"labels": map[string]any{"app.kubernetes.io/managed-by": snrManagedBy}},
		"spec": map[string]any{"remediationStrategy": "OutOfServiceTaint"},
	}}
	if _, err := s.dyn.Resource(gvrSNR).Namespace(s.cfg.FencingNS).Create(wctx, cr, metav1.CreateOptions{}); err != nil {
		if !apierrors.IsAlreadyExists(err) {
			s.log.Warn("remediation: couldn't create the SelfNodeRemediation", "node", p.Create, "err", redact(err.Error()))
		}
		return
	}
	// The back-off's record, after the create (a failed create is retried
	// next round, not held): nodeadm's own state.
	now := s.now()
	if err := s.mutate(wctx, func(st *nodeadmState) error { st.Remediations[p.Create] = now; return nil }); err != nil {
		s.log.Warn("remediation: created, but its back-off record wasn't saved", "node", p.Create, "err", redact(err.Error()))
	}
	s.metrics.failovers.WithLabelValues("fence").Inc()
	s.log.Info("remediation started: SelfNodeRemediation created (SNR fences the node, then the out-of-service taint)", "node", p.Create)
}

// remediateLoop runs a round every remediateEvery.
func (s *Server) remediateLoop(ctx context.Context) {
	t := time.NewTicker(remediateEvery)
	defer t.Stop()
	for {
		s.remediate(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// remediationErrors: the stuck remediations, for the snapshot's errors
// (the Hub's HA page and doctor).
func (s *Server) remediationErrors() []string {
	s.remMu.Lock()
	defer s.remMu.Unlock()
	out := make([]string, 0, len(s.remStuck)+len(s.remUnknown))
	for _, x := range s.remStuck {
		out = append(out, "remediation of node "+x+": fencing that node needs an admin")
	}
	for _, x := range s.remUnknown {
		out = append(out, "unknown node registered: "+x+" (not enrolled and labelled by nodeadm: never counted or fenced; remove it, or finish its labelling)")
	}
	return out
}

// clearRemediation is a removal's remediation clean-up (plan Task 30
// carry), run once the node is marked removed (no new remediation from
// here: Excluded) and before its Node is deleted: its SelfNodeRemediation
// goes at once — never left the 15 min planRemediation gives a gone
// node, where SNR would fence a node rejoining under the same name — and
// its back-off and maintenance records with it (a rejoin starts clean).
// Fail closed: an error other than NotFound stops the removal before the
// Node goes, so a retry runs it again — except where no request of ours
// can exist: without HA nodeadm has no rights in the fencing namespace
// (Forbidden) and SNR may not be installed (no kind), and nodeadm creates
// every SelfNodeRemediation itself, recording it in Remediations; with no
// record for the node, those two answers mean nothing to remove (found
// live, Task 30: a non-HA revoke stopped at Forbidden).
func (s *Server) clearRemediation(ctx context.Context, id string) error {
	if s.dyn != nil && s.cfg.FencingNS != "" {
		st, err := s.load(ctx)
		if err != nil {
			return err
		}
		recorded := !st.Remediations[id].IsZero()
		err = s.dyn.Resource(gvrSNR).Namespace(s.cfg.FencingNS).Delete(ctx, id, metav1.DeleteOptions{})
		switch {
		case err == nil:
			s.log.Info("removal: the node's SelfNodeRemediation removed", "node", id)
		case apierrors.IsNotFound(err):
		case !recorded && (apierrors.IsForbidden(err) || isNoKind(err)):
		default:
			return fmt.Errorf("removing %s's SelfNodeRemediation: %s", id, redact(err.Error()))
		}
	}
	return s.mutate(ctx, func(st *nodeadmState) error {
		delete(st.Remediations, id)
		delete(st.Maintenance, id)
		return nil
	})
}
