package main

// A revoked node's volumes (Task 33b VM run 15, controller ruling A):
// nodeadm's revoke deleted the Node with nothing detached, so a
// replicated-tier volume attached there (the Hub's, in that run) kept its
// Kubernetes VolumeAttachment `attached: true` for good and Longhorn never
// attached it on a survivor: the Hub stayed down. Remediation gets its
// force-detach from SNR's out-of-service taint; a revoke never goes
// through SNR, and a deleted Node can carry no taint. So before
// node_deleted the revoke (a server's or an agent's: review I2) waits
// until the node has been proven cut off for T_fence (fenceTime: a revoked
// node resets itself about a minute after its revoke, contract §20), puts
// node.kubernetes.io/out-of-service=nodeshutdown:NoExecute on the Node
// (Kubernetes' non-graceful node shutdown: its pods are deleted and its
// volumes force-detached), and waits until no VolumeAttachment names the
// node.
//
// Never on elapsed time alone (security review of ruling A: a revoked
// machine SNR doesn't reset, or a hostile one, may still write; detaching
// its volumes then makes two writers). The taint needs positive evidence,
// observed by nodeadm itself, continuously for the whole T_fence: its Node
// NotReady, its Node lease stale (not renewed within its duration), and
// no surviving node's WireGuard reaching it: neither pcmesh (UDP 51830)
// nor flannel's own flannel-wg (UDP 51840, the pod network Longhorn's
// engine and replicas talk over; review I3). nodeadm cuts both itself
// (POST /v1/mesh/revoke to every survivor's nodeagent, review C1: the Hub
// may have died with the revoked node, its volumes stuck there), then asks
// every surviving node that is Ready, not removed or revoked and not
// tainted out-of-service (review I1: a dead or revoked node never blocks
// another's revoke; SNR's out-of-service taint is its own fencing) for its
// plan, its pcmesh and its flannel-wg peers. Any of it missing (a
// survivor's nodeagent silent included: fail closed) and the step parks
// with cutoff_pending, "waiting for <id> to be cut off: …", retried; the
// way out is powering the machine off (or cutting its network), and
// nodeadm finishes. An out-of-service taint already on the revoked Node
// is no evidence (security review of the fix round: nodeadm can't tie it
// to SNR), and every value of the cut and the proof comes from nodeadm's
// own records (the enrolled record, portcullis-first-node, NodeNet), never
// from the revoked node's Node. Admission
// (portcullis-removed-nodes) lets nodeadm put exactly that taint, only on
// a node it lists removed, and change no other taint but its own two.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
)

const (
	taintOutOfService = "node.kubernetes.io/out-of-service"
	oosValue          = "nodeshutdown"
)

func isOutOfService(t corev1.Taint) bool {
	return t.Key == taintOutOfService && t.Value == oosValue && t.Effect == corev1.TaintEffectNoExecute
}

// hasOutOfService: n carries an out-of-service NoExecute taint (any
// value: Kubernetes' non-graceful shutdown acts on the key).
func hasOutOfService(n *corev1.Node) bool {
	for _, t := range n.Spec.Taints {
		if t.Key == taintOutOfService && t.Effect == corev1.TaintEffectNoExecute {
			return true
		}
	}
	return false
}

// outOfService is the revoke's out_of_service step (servers and agents).
func (s *Server) outOfService(ctx context.Context, op *revokeOp) error {
	id := op.Node
	// No Node (it never registered, or it went by hand — nodeadm deletes it
	// only at node_deleted, after this step): nothing can carry the taint,
	// so nothing is force-detached; the revoke goes on (its volumes, if
	// any, stay attached to the gone name, never to two writers).
	if _, err := s.kube.CoreV1().Nodes().Get(ctx, id, metav1.GetOptions{}); apierrors.IsNotFound(err) {
		s.log.Warn("revocation: no Node to put out of service: no taint, nothing force-detached", "node", id)
		return nil
	}
	// An out-of-service taint already on the Node is no evidence (the
	// security review of the fix round: the Node object is not proof of
	// who wrote it, and nodeadm can't tell SNR's write from another): the
	// full proof runs whatever taints it carries.
	if op.PodCIDR == "" {
		// Recorded after the op was (NodeNet: nodeadm's record, never the
		// Node itself).
		_ = s.mutate(ctx, func(st *nodeadmState) error {
			if o, nn := st.Ops[id], st.NodeNet[id]; o != nil && nn != nil && o.PodCIDR == "" {
				o.PodCIDR = nn.PodCIDR
				op.PodCIDR = o.PodCIDR
			}
			return nil
		})
	}
	// The proof waits up to T_fence + 1 min: without the op lock (Task 33b
	// review M3), so a drain, a removal or another revoke's steps don't
	// queue behind a parked revoke on every resume. Only this op's own
	// driver runs it (driveOp's running map); the proof reads live state
	// on every poll, and a survivor another op restarts meanwhile is
	// missing evidence (the clock starts again): never a weaker proof.
	// M3-b (the second security review of the M3 change): the last check
	// before the taint is optimistic. Without the lock: the name confirmed
	// in force (admission lets the taint only on a listed removed name;
	// once listed, a revoked name stays listed), the evidence's versions
	// recorded (cutOffEvidence: the op, the Node's and its Lease's
	// resourceVersions, nodeadm's own mesh-cut generation), then one more
	// full cut-off check with every survivor asked in parallel under one
	// total deadline (Timing.FinalCheck, 5 s; a survivor that doesn't
	// answer in time is not clean). Under the lock: only those cheap reads
	// again; anything changed since is cutoff_pending (polled again), and
	// the taint Patch carries the recorded Node resourceVersion, so a Node
	// changed in between fails it (cutoff_pending too). Never a taint on
	// evidence older than the lock, and never survivor I/O under it.
	if err := s.withoutOpLock(func() error {
		if err := s.waitCutOff(ctx, op); err != nil {
			return err
		}
		if s.afterProof != nil {
			s.afterProof()
		}
		return s.removedInForce(ctx, id)
	}); err != nil {
		return err
	}
	// The last check, repeated (not the T_fence proof) when only versions
	// moved between it and the lock (VM run 47498932655: a survivor's Node
	// updated in that window, and restarting the whole proof outran the
	// CLI's wait), at most finalCheckTries times; each try is a full,
	// fresh check with fresh versions.
	var ev0, ev1 cutEvidence
	for try := 1; ; try++ {
		if err := s.withoutOpLock(func() error {
			var err error
			if ev0, err = s.cutOffEvidence(ctx, op); err != nil {
				return err
			}
			if ev0.busy {
				// A survivor mid-restart (or mid-upgrade) looks quiet: never
				// judged now (M3-d).
				return pendingAgain(id, []string{"another nodeadm step is changing a survivor"})
			}
			if why := s.cutOffWhyWithin(ctx, op, s.finalCheckWait()); len(why) > 0 {
				return pendingAgain(id, why)
			}
			if s.afterFinalCheck != nil {
				s.afterFinalCheck()
			}
			return nil
		}); err != nil {
			return err
		}
		var err error
		if ev1, err = s.cutOffEvidence(ctx, op); err != nil {
			return err
		}
		if ev1.gone {
			// Gone during the proof: not tainted.
			s.log.Warn("revocation: the Node went during the cut-off proof: no taint", "node", id)
			return nil
		}
		if ev1.key() == ev0.key() && !ev1.busy {
			break
		}
		// Only a survivor's Node version alone gets a fresh last check
		// (security review of 1c32a24): the revoked node's own Node or
		// Lease, the op record, the global generation or a running step is
		// cutoff_pending, and the full T_fence proof runs again.
		if !ev0.survivorsOnly(ev1) || try >= finalCheckTries {
			return pendingAgain(id, []string{"the evidence changed since the last check (" + ev0.diff(ev1) + ")"})
		}
		s.log.Info("revocation: the evidence changed since the last check: checking again", "node", id, "what", ev0.diff(ev1), "try", try)
		if err := s.withoutOpLock(func() error { return sleepCtx(ctx, s.timing.Poll) }); err != nil {
			return err
		}
	}
	if ev0.nodeRV == "" {
		// No version to precondition the taint on (fail closed).
		return pendingAgain(id, []string{"its Node has no resourceVersion"})
	}
	if !hasTaint(ev1.node, isOutOfService) {
		taints := append(append([]corev1.Taint{}, ev1.node.Spec.Taints...), corev1.Taint{Key: taintOutOfService, Value: oosValue, Effect: corev1.TaintEffectNoExecute})
		b, _ := json.Marshal(map[string]any{"metadata": map[string]any{"resourceVersion": ev0.nodeRV}, "spec": map[string]any{"taints": taints}})
		if _, err := s.kube.CoreV1().Nodes().Patch(ctx, id, types.MergePatchType, b, metav1.PatchOptions{}); err != nil {
			if apierrors.IsConflict(err) {
				return pendingAgain(id, []string{"its Node changed just before the out-of-service taint"})
			}
			return fmt.Errorf("putting node %s out of service: %s", id, redact(err.Error()))
		}
		s.log.Info("revocation: node put out of service (its pods deleted, its volumes force-detached)", "node", id)
	}
	return s.waitDetached(ctx, id)
}

// cutOffWhy: why the node isn't proven cut off now (nil: it is); each
// poll of the proof asks the survivors in parallel within 10 s.
func (s *Server) cutOffWhy(ctx context.Context, op *revokeOp) []string {
	return s.cutOffWhyWithin(ctx, op, 10*time.Second)
}

func (s *Server) cutOffWhyWithin(ctx context.Context, op *revokeOp, total time.Duration) []string {
	if s.cutOffCheck != nil {
		return s.cutOffCheck(ctx, op)
	}
	return s.cutOffReasonsWithin(ctx, op, total)
}

// finalCheckTries: how many times the last check runs when only the
// versions it stood on moved before the lock.
const finalCheckTries = 5

func (s *Server) finalCheckWait() time.Duration {
	if s.timing.FinalCheck > 0 {
		return s.timing.FinalCheck
	}
	return 5 * time.Second
}

func pendingAgain(id string, why []string) error {
	return errKind(http.StatusConflict, kindCutoffPending, "waiting for %s to be cut off: %s (seen just before the out-of-service taint); nodeadm finishes the revoke once it is proven cut off: power the machine off (or cut its network) if it still runs (retried: ./portcullis node revoke %s)", id, strings.Join(why, "; "), id)
}

// cutEvidence: the versions the last cut-off check stood on (M3-b), all
// cheap reads: the op's record, the Node's and its Lease's
// resourceVersions and nodeadm's own mesh-cut generation.
type cutEvidence struct {
	op, nodeRV, leaseRV string
	// gen, busy: nodeadm's global generation and whether a survivor-
	// affecting step was running (M3-c); survivors: the survivor set with
	// each one's Node resourceVersion.
	gen       uint64
	busy      bool
	survivors string
	gone      bool
	node      *corev1.Node
}

func (e cutEvidence) key() [7]string {
	return [7]string{e.op, e.nodeRV, e.leaseRV, fmt.Sprint(e.gen), fmt.Sprint(e.busy), e.survivors, fmt.Sprint(e.gone)}
}

// survivorsOnly: e and o differ in the survivors' Node versions alone.
func (e cutEvidence) survivorsOnly(o cutEvidence) bool {
	return e.op == o.op && e.nodeRV == o.nodeRV && e.leaseRV == o.leaseRV && e.gen == o.gen &&
		!e.busy && !o.busy && e.gone == o.gone && e.survivors != o.survivors
}

func (e cutEvidence) diff(o cutEvidence) string {
	var d []string
	if e.op != o.op {
		d = append(d, "the op")
	}
	if e.nodeRV != o.nodeRV || e.gone != o.gone {
		d = append(d, "its Node")
	}
	if e.leaseRV != o.leaseRV {
		d = append(d, "its Node lease")
	}
	if e.gen != o.gen || e.busy || o.busy {
		d = append(d, "another nodeadm step")
	}
	if e.survivors != o.survivors {
		d = append(d, "the survivors")
	}
	return strings.Join(d, ", ")
}

func (s *Server) cutOffEvidence(ctx context.Context, op *revokeOp) (cutEvidence, error) {
	var e cutEvidence
	e.gen, e.busy = s.opGen.Load(), s.inflight.Load() > 0
	st, err := s.load(ctx)
	if err != nil {
		return e, err
	}
	b, _ := json.Marshal(st.Ops[op.Node])
	e.op = string(b)
	n, err := s.kube.CoreV1().Nodes().Get(ctx, op.Node, metav1.GetOptions{})
	switch {
	case apierrors.IsNotFound(err):
		e.gone = true
	case err != nil:
		return e, fmt.Errorf("reading node %s: %w", op.Node, err)
	default:
		e.nodeRV, e.node = n.ResourceVersion, n
	}
	ts, err := s.proofSurvivors(ctx, op.Node)
	if err != nil {
		return e, err
	}
	var sv []string
	for _, c := range ts {
		rv := ""
		if c.Node != nil {
			rv = c.Node.ResourceVersion
		}
		sv = append(sv, c.Name+"="+rv)
	}
	sort.Strings(sv)
	e.survivors = strings.Join(sv, ",")
	if l, err := s.kube.CoordinationV1().Leases("kube-node-lease").Get(ctx, op.Node, metav1.GetOptions{}); err == nil {
		e.leaseRV = l.ResourceVersion
	} else if !apierrors.IsNotFound(err) {
		return e, fmt.Errorf("reading node %s's lease: %w", op.Node, err)
	}
	return e, nil
}

// survivorStep marks a step that changes what a survivor runs or reports
// (M3-c): the generation is bumped as it starts and as it ends, and it
// counts as running between. Call the returned func when it is done.
func (s *Server) survivorStep() func() {
	s.opGen.Add(1)
	s.inflight.Add(1)
	return func() {
		s.inflight.Add(-1)
		s.opGen.Add(1)
	}
}

// withoutOpLock runs fn with opMu released and takes it back before
// returning. Only for a step that runs under driveOp's lock (the caller
// holds opMu).
func (s *Server) withoutOpLock(fn func() error) error {
	s.opMu.Unlock()
	defer s.opMu.Lock()
	return fn()
}

// waitDetached: no VolumeAttachment names node id (≤ Timing.Detach); else
// the step fails naming them and is retried (the security steps are done).
func (s *Server) waitDetached(ctx context.Context, id string) error {
	wait := s.timing.Detach
	if wait <= 0 {
		wait = 5 * time.Minute
	}
	deadline := time.Now().Add(wait)
	for {
		l, err := s.kube.StorageV1().VolumeAttachments().List(ctx, metav1.ListOptions{})
		if err != nil {
			return fmt.Errorf("listing the volume attachments: %s", redact(err.Error()))
		}
		var left []string
		for _, va := range l.Items {
			if va.Spec.NodeName == id {
				pv := ""
				if va.Spec.Source.PersistentVolumeName != nil {
					pv = *va.Spec.Source.PersistentVolumeName
				}
				left = append(left, pv)
			}
		}
		if len(left) == 0 {
			return nil
		}
		if time.Now().After(deadline) {
			sort.Strings(left)
			return errPlain(http.StatusServiceUnavailable, "node %s is out of service but volumes are still attached to it (%s): the revocation goes on when it is retried", id, strings.Join(left, ", "))
		}
		if err := sleepCtx(ctx, s.timing.Poll); err != nil {
			return err
		}
	}
}

// kindCutoffPending: the revoked node isn't proven cut off yet (§20.2).
const kindCutoffPending = "cutoff_pending"

func hasTaint(n *corev1.Node, f func(corev1.Taint) bool) bool {
	return slices.ContainsFunc(n.Spec.Taints, f)
}

// proofSurvivors: the nodes the cut-off proof asks (review I1): every
// Node but id that is Ready, whose record isn't removed, whose name isn't
// removed or being revoked, and that carries no out-of-service taint (SNR
// fenced it). Every one of them must answer; any other node (dead,
// revoked, fenced) is cut off by its own fencing and never blocks.
func (s *Server) proofSurvivors(ctx context.Context, id string) ([]clusterNode, error) {
	cl, err := s.clusterNodes(ctx)
	if err != nil {
		return nil, err
	}
	st, err := s.load(ctx)
	if err != nil {
		return nil, err
	}
	var out []clusterNode
	for _, c := range cl {
		if c.Name == id || !c.Ready || !st.survivor(c.Name) || (c.Node != nil && hasOutOfService(c.Node)) {
			continue
		}
		out = append(out, c)
	}
	return out, nil
}

// survivor: node name is no removed record, no removed name and no
// revoke's target.
func (st *nodeadmState) survivor(name string) bool {
	if r := st.Nodes[name]; r != nil && r.Removed {
		return false
	}
	return st.RemovedNames[name] == nil && st.Ops[name] == nil
}

// meshCutDue: past the token apply, or revokeMeshMax after the start
// (fixed: no storage work extends it, R36-18b-amended).
func (s *Server) meshCutDue(op *revokeOp) bool {
	return op.Step != "done" && (stepIndex(op.Step) >= stepIndex("applied") || !s.now().Before(s.meshCutAt(op)))
}

// ensureMeshCut: once due, every surviving node that isn't removed (Ready
// or not; best effort) is sent the cut, then MeshCut is recorded (the
// snapshot's mesh_cut: the Hub plans the node no more). The proof sends it
// again to the nodes it asks.
func (s *Server) ensureMeshCut(ctx context.Context, op *revokeOp) error {
	if op.MeshCut || !s.meshCutDue(op) {
		return nil
	}
	cl, err := s.clusterNodes(ctx)
	if err != nil {
		return err
	}
	st, err := s.load(ctx)
	if err != nil {
		return err
	}
	var ts, servers []clusterNode
	for _, c := range cl {
		if c.Name != op.Node && st.survivor(c.Name) {
			ts = append(ts, c)
			if c.Role == "server" {
				servers = append(servers, c)
			}
		}
	}
	// etcd's quorum on every Ready surviving server before the cut (the
	// NotReady ones skipped and recorded: final review I2 ruling; a revoked
	// server is still an etcd member: cutting it while a survivor's etcd
	// is back only on paper loses quorum; Task 33b ruling A), never past
	// revokeMeshMax: at the cap the cut is made anyway, logged and
	// recorded (MeshCutForced) — the cut is never skipped.
	forced := ""
	gate, skipped := quorumGate(servers)
	if err := s.noteDeferred(ctx, op, skipped); err != nil {
		return err
	}
	if err := s.waitQuorum(ctx, "the mesh cut of "+op.Node, gate, s.quorumBudget(op)); err != nil {
		var qe *quorumWaitError
		if !errors.As(err, &qe) {
			return err
		}
		if s.now().Before(s.meshCutAt(op)) {
			return err // within the cap: retried
		}
		forced = rfc3339(s.now()) + ": " + qe.Error()
		s.log.Error("REVOCATION: the mesh cut forced at revokeMeshMax without every Ready surviving server's etcd ready (the cut is never skipped)",
			"node", op.Node, "not_ready", strings.Join(qe.notReady, "; "))
	}
	failed := s.cutMesh(ctx, op, ts)
	q, keyed, _ := s.cutTarget(ctx, op)
	if err := s.mutate(ctx, func(st *nodeadmState) error {
		if o := st.Ops[op.Node]; o != nil {
			o.MeshCut = true
			if forced != "" {
				o.MeshCutForced = forced
			}
		}
		// Item C: what it was cut by, for the signed cut list (a node
		// offline now takes it at its next start).
		if rn := st.RemovedNames[op.Node]; rn != nil && rn.Revoked && keyed && rn.MeshPub != q.MeshPub {
			rn.MeshPub, rn.MeshIP, rn.PodCIDR = q.MeshPub, q.MeshIP, op.PodCIDR
			st.CutGen++
		}
		return nil
	}); err != nil {
		return err
	}
	op.MeshCut = true
	if forced != "" {
		op.MeshCutForced = forced
	}
	s.log.Info("revocation: the node cut off the mesh by nodeadm (pcmesh and flannel-wg peers dropped on the survivors)", "node", op.Node, "step", op.Step, "unreached", strings.Join(failed, ","))
	return nil
}

// cutMesh sends POST /v1/mesh/revoke for op.Node to each of ts (in
// parallel, 10 s each); the names that didn't take it, sorted.
func (s *Server) cutMesh(ctx context.Context, op *revokeOp, ts []clusterNode) []string {
	q, ok, _ := s.cutTarget(ctx, op)
	if !ok {
		// Nothing safe to cut by: the proof says why (not proven).
		names := make([]string, 0, len(ts))
		for _, c := range ts {
			names = append(names, c.Name)
		}
		return names
	}
	var mu sync.Mutex
	var failed []string
	var wg sync.WaitGroup
	for _, c := range ts {
		if c.Mesh == "" {
			failed = append(failed, c.Name)
			continue
		}
		wg.Add(1)
		go func(c clusterNode) {
			defer wg.Done()
			cc, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()
			done := s.survivorStep()
			err := s.agents.MeshRevoke(cc, c.Name, c.Mesh, q)
			done()
			if err != nil {
				mu.Lock()
				failed = append(failed, c.Name)
				mu.Unlock()
				s.log.Debug("revocation: a survivor didn't take the mesh cut", "node", op.Node, "survivor", c.Name, "err", trunc(redact(err.Error()), 200))
			}
		}(c)
	}
	wg.Wait()
	sort.Strings(failed)
	return failed
}

func nonEmptyStr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// cutTarget: what POST /v1/mesh/revoke names for op.Node, from nodeadm's
// own records only (its enrolled pcmesh key and mesh address, NodeNet's
// pod network), never the Node; ok false (nothing sent) when the mesh
// address or key is another node's in nodeadm's records (enrolled
// records, portcullis-first-node, NodeNet; never a Node object: a claim
// there is only logged, it can't veto the cut): a revoke must never drop a
// survivor's peer. A pod network that overlaps another node's record (or
// is unknown, or wider than minPodBits) goes as null; why names each
// refusal (the proof's reasons).
func (s *Server) cutTarget(ctx context.Context, op *revokeOp) (q MeshRevoke, ok bool, why []string) {
	keys, err := s.enrolledKeys(ctx)
	if err != nil {
		return q, false, []string{"the enrolled mesh keys are unreadable"}
	}
	st, err := s.load(ctx)
	if err != nil {
		return q, false, []string{"nodeadm's state is unreadable"}
	}
	cl, err := s.clusterNodes(ctx)
	if err != nil {
		cl = nil // only for the warnings below
	}
	id, pub := op.Node, keys[op.Node].pub
	q = MeshRevoke{Node: id, MeshIP: op.Mesh, MeshPub: pub}
	ok = pub != "" && meshAddrOK(op.Mesh)
	for name, k := range keys {
		if name != id && pub != "" && k.pub == pub {
			why, ok = append(why, "its enrolled mesh key is also "+name+"'s (not proven; nothing cut by it)"), false
		}
	}
	others := map[string]bool{}
	for name, r := range st.Nodes {
		if name != id && r != nil && r.MeshIP != "" {
			others[r.MeshIP] = true
		}
	}
	if doc, err := s.firstNode(ctx); err == nil && doc != nil && doc.ID != id && doc.MeshIP != "" {
		others[doc.MeshIP] = true
	}
	// Only nodeadm's records decide (a Node object is its node's to write:
	// a hostile node claiming the revoked node's address or key there must
	// not veto the cut); such a claim is only logged.
	for _, c := range cl {
		if c.Name != id && c.Node != nil && ((c.Mesh != "" && c.Mesh == op.Mesh) || (op.PodCIDR != "" && c.Node.Spec.PodCIDR == op.PodCIDR)) {
			s.log.Warn("revocation: another node's Node object claims the revoked node's mesh address or pod network (ignored: only nodeadm's records count)", "node", id, "claimant", c.Name)
		}
	}
	if op.Mesh != "" && others[op.Mesh] {
		why, ok = append(why, "its mesh address "+op.Mesh+" is another node's (not proven; nothing cut by it)"), false
	}
	if pf, err := netip.ParsePrefix(op.PodCIDR); err != nil || pf.Masked() != pf || pf.Bits() < minPodBits {
		why = append(why, "its pod network is unknown (not proven; no flannel-wg peer cut)")
	} else {
		clash := ""
		for _, name := range sortedKeys(st.NodeNet) {
			if nn := st.NodeNet[name]; name != id && nn != nil && clash == "" {
				if o, err := netip.ParsePrefix(nn.PodCIDR); err == nil && o.Overlaps(pf) {
					clash = name
				}
			}
		}
		if clash != "" {
			why = append(why, "its pod network "+op.PodCIDR+" overlaps "+clash+"'s (not proven; no flannel-wg peer cut)")
		} else {
			c := pf.String()
			q.PodCIDR = &c
		}
	}
	return q, ok, why
}

// minPodBits: a pod network narrower than the cluster's (k3s gives each
// node a /24): never a /16 that would cover every node's.
const minPodBits = 20

// recordNodeNet records NodeNet once for each Ready node that is a
// survivor (not removed or being revoked), enrolled by nodeadm (a
// certificate recorded) or the first node: its pod network (spec.podCIDR,
// set by the controller manager and immutable once set) as it is the
// first time nodeadm sees it Ready; refused, logged, while it overlaps
// another node's record (only records: another Node object is its node's
// to write, never a veto; retried, a later round may find it free). No
// flannel key is recorded: flannel makes a new one at every k3s start.
func (s *Server) recordNodeNet(ctx context.Context) {
	cl, err := s.clusterNodes(ctx)
	if err != nil {
		return
	}
	first, _ := s.firstNode(ctx)
	// Nothing to record (the usual round): no state write.
	if st, err := s.load(ctx); err != nil || !slices.ContainsFunc(cl, func(c clusterNode) bool {
		r := st.Nodes[c.Name]
		return c.Ready && st.survivor(c.Name) && st.NodeNet[c.Name] == nil && ((r != nil && r.Serial != "") || (first != nil && first.ID == c.Name))
	}) {
		return
	}
	err = s.mutate(ctx, func(st *nodeadmState) error {
		for _, c := range cl {
			if !c.Ready || c.Node == nil || !st.survivor(c.Name) || st.NodeNet[c.Name] != nil {
				continue
			}
			if r := st.Nodes[c.Name]; (r == nil || r.Serial == "") && (first == nil || first.ID != c.Name) {
				continue
			}
			pf, perr := netip.ParsePrefix(c.Node.Spec.PodCIDR)
			if perr != nil || pf.Masked() != pf || !pf.Addr().Is4() || pf.Bits() < minPodBits {
				continue
			}
			clash := ""
			for name, nn := range st.NodeNet {
				if o, err := netip.ParsePrefix(nn.PodCIDR); err == nil && o.Overlaps(pf) {
					clash = name
				}
			}
			if clash != "" {
				s.log.Warn("a node's pod network overlaps another node's record: not recorded", "node", c.Name, "other", clash)
				continue
			}
			if st.NodeNet == nil {
				st.NodeNet = map[string]*nodeNet{}
			}
			st.NodeNet[c.Name] = &nodeNet{PodCIDR: pf.String(), At: s.now()}
			s.log.Info("a node's pod network recorded", "node", c.Name, "pod_cidr", pf.String())
		}
		return nil
	})
	if err != nil {
		s.log.Warn("recording the nodes' flannel keys", "err", err.Error())
	}
}

// meshCutNames: the revoked names nodeadm has cut off the mesh (their op
// recorded MeshCut, or finished), sorted.
func meshCutNames(st *nodeadmState) []string {
	out := []string{}
	for name, rn := range st.RemovedNames {
		if rn == nil || !rn.Revoked {
			continue
		}
		if op := st.Ops[name]; op == nil || op.MeshCut {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

// waitCutOff returns once node op.Node has been cut off (cutOffReasons
// empty) on every observation for T_fence (Timing.Fence) in a row, polled
// every Timing.Poll for at most T_fence + Timing.Cutoff; else a
// cutoff_pending error naming what is missing. Each poll first sends the
// mesh cut again to the nodes the proof asks (a peer a stale plan or a
// flannel restart put back goes again).
func (s *Server) waitCutOff(ctx context.Context, op *revokeOp) error {
	id := op.Node
	extra := s.timing.Cutoff
	if extra <= 0 {
		extra = time.Minute
	}
	start := time.Now()
	deadline := start.Add(s.timing.Fence + extra)
	var since time.Time // first observation of the current cut-off run
	var why []string
	s.log.Info("revocation: waiting for the node to be cut off before the out-of-service taint", "node", id, "for", s.timing.Fence.String())
	for {
		if ts, err := s.proofSurvivors(ctx, id); err == nil {
			s.cutMesh(ctx, op, ts)
		}
		why = s.cutOffWhy(ctx, op)
		now := time.Now()
		if len(why) > 0 {
			since = time.Time{}
		} else if since.IsZero() {
			since = now
		}
		if !since.IsZero() && now.Sub(since) >= s.timing.Fence {
			s.log.Info("revocation: the node is cut off (NotReady, its lease stale, no pcmesh or flannel-wg peer) for T_fence", "node", id)
			return nil
		}
		if now.After(deadline) {
			if len(why) == 0 {
				why = []string{"cut off only since " + since.UTC().Format(time.RFC3339) + ", less than T_fence"}
			}
			return errKind(http.StatusConflict, kindCutoffPending, "waiting for %s to be cut off: %s; nodeadm cuts it off the mesh itself and finishes the revoke once it is proven cut off: power the machine off (or cut its network) if it still runs (retried: ./portcullis node revoke %s)", id, strings.Join(why, "; "), id)
		}
		if err := sleepCtx(ctx, s.timing.Poll); err != nil {
			return err
		}
	}
}

type devPeer struct {
	LatestHandshake *string  `json:"latest_handshake"`
	AllowedIPs      []string `json:"allowed_ips"`
}

// cutOffReasons: what still shows node op.Node may write, or what isn't
// proven (none: cut off). Fail closed throughout (second security
// review): a missing Node lease or Node is "not proven"; the survivors'
// WireGuard devices are the load-bearing evidence (kubelet timestamps
// alone are weak): every node proofSurvivors names must answer with its
// plan peers, its pcmesh device peers and its flannel-wg device peers (by
// public key). No pcmesh device may hold the revoked node's enrolled key
// or a peer for its mesh address, no flannel-wg device a peer overlapping
// its pod network; no pcmesh device may have seen a handshake since the
// revoke from a key that isn't a surviving node's enrolled one, no
// flannel-wg device from a peer that isn't for a surviving node's
// recorded pod network (flannel's keys change at every k3s start: found
// live, VM run 46266654615; a node's pod network never). "Since the revoke" is judged
// against each survivor's own clock (its health's time, review M4).
func (s *Server) cutOffReasons(ctx context.Context, op *revokeOp) []string {
	return s.cutOffReasonsWithin(ctx, op, 10*time.Second)
}

// cutOffReasonsWithin is cutOffReasons with every survivor's /v1/health
// asked in parallel under one total deadline (M3-b): one that doesn't
// answer in time doesn't answer (not proven).
func (s *Server) cutOffReasonsWithin(ctx context.Context, op *revokeOp, total time.Duration) []string {
	id := op.Node
	var why []string
	n, err := s.kube.CoreV1().Nodes().Get(ctx, id, metav1.GetOptions{})
	switch {
	case apierrors.IsNotFound(err):
		why = append(why, "its Node is missing (not deleted by this revoke: not proven)")
	case err != nil:
		why = append(why, "its Node is unreadable")
	default:
		for _, c := range n.Status.Conditions {
			if c.Type == corev1.NodeReady && c.Status == corev1.ConditionTrue {
				why = append(why, "its Node is Ready")
			}
		}
	}
	l, err := s.kube.CoordinationV1().Leases("kube-node-lease").Get(ctx, id, metav1.GetOptions{})
	switch {
	case apierrors.IsNotFound(err):
		why = append(why, "its Node lease is missing (not proven)")
	case err != nil:
		why = append(why, "its Node lease is unreadable")
	default:
		dur := 40 * time.Second
		if l.Spec.LeaseDurationSeconds != nil && *l.Spec.LeaseDurationSeconds > 0 {
			dur = time.Duration(*l.Spec.LeaseDurationSeconds) * time.Second
		}
		if l.Spec.RenewTime == nil {
			why = append(why, "its Node lease has no renew time")
		} else if age := time.Since(l.Spec.RenewTime.Time); age < dur {
			why = append(why, fmt.Sprintf("its Node lease was renewed %s ago", age.Round(time.Second)))
		}
	}
	mesh, err := netip.ParseAddr(op.Mesh)
	if err != nil {
		why = append(why, "its mesh address is unknown")
	}
	// The keys nodeadm itself enrolled (third security review): never a
	// key a node reports. The revoked node's is a denylist, whatever the
	// rest says.
	enrolled, err := s.enrolledKeys(ctx)
	if err != nil {
		return append(why, "the enrolled mesh keys are unreadable")
	}
	revokedKey := enrolled[id].pub
	if revokedKey == "" {
		why = append(why, "its enrolled mesh key is unknown (not proven)")
	}
	podNet, err := netip.ParsePrefix(op.PodCIDR)
	if err != nil {
		podNet = netip.Prefix{}
	}
	st, err := s.load(ctx)
	if err != nil {
		return append(why, "nodeadm's state is unreadable")
	}
	allowed := map[string]bool{}
	for name, e := range enrolled {
		if name != id && !e.removed && e.pub != "" && st.survivor(name) {
			allowed[e.pub] = true
		}
	}
	cl, err := s.clusterNodes(ctx)
	if err != nil {
		return append(why, "the nodes are unreadable")
	}
	// The surviving nodes' pod networks (nodeadm's NodeNet records): a
	// flannel-wg peer is a survivor's when every allowed IP it has lies in
	// one of them (flannel's keys change at every k3s start; a node's pod
	// network never).
	var survivorNets []netip.Prefix
	for _, c := range cl {
		if nn := st.NodeNet[c.Name]; c.Name != id && st.survivor(c.Name) && nn != nil {
			if p, err := netip.ParsePrefix(nn.PodCIDR); err == nil && (!podNet.IsValid() || !p.Overlaps(podNet)) {
				survivorNets = append(survivorNets, p)
			}
		}
	}
	survivorPeer := func(ips []string) bool {
		if len(ips) == 0 {
			return false
		}
		for _, a := range ips {
			pf, err := netip.ParsePrefix(a)
			if err != nil || !slices.ContainsFunc(survivorNets, func(n netip.Prefix) bool { return n.Bits() <= pf.Bits() && n.Contains(pf.Addr()) }) {
				return false
			}
		}
		return true
	}
	if _, _, cw := s.cutTarget(ctx, op); len(cw) > 0 {
		why = append(why, cw...)
	}
	asked, err := s.proofSurvivors(ctx, id)
	if err != nil {
		return append(why, "the nodes are unreadable")
	}
	base := op.Started.Truncate(time.Second).Add(-handshakeSkew)
	type answer struct {
		h   *AgentHealth
		err error
	}
	answers := make([]answer, len(asked))
	hc, cancel := context.WithTimeout(ctx, total)
	var wg sync.WaitGroup
	for i, c := range asked {
		if c.Mesh == "" {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			h, err := s.agents.Health(hc, c.Name, c.Mesh)
			if err == nil && hc.Err() != nil {
				err = hc.Err() // answered after the deadline: not in time
			}
			answers[i] = answer{h, err}
		}()
	}
	wg.Wait()
	cancel()
	for i, c := range asked {
		if c.Mesh == "" {
			why = append(why, c.Name+" has no mesh address to ask")
			continue
		}
		h, err := answers[i].h, answers[i].err
		if err != nil {
			why = append(why, c.Name+"'s nodeagent doesn't answer (the node is Ready: repair its nodeagent, or revoke it)")
			continue
		}
		if own := enrolled[c.Name].pub; own == "" {
			why = append(why, c.Name+" has no enrolled mesh key (not proven)")
		} else if h.MeshPub != own {
			why = append(why, c.Name+" reports a mesh key that isn't its enrolled one (not proven)")
		}
		// Its clock: a survivor behind nodeadm's makes a handshake after
		// the start look older, so the boundary moves back by as much.
		boundary := base
		if t, err := time.Parse(time.RFC3339, h.Time); err != nil {
			why = append(why, c.Name+" reported no clock (not proven)")
		} else if behind := s.now().Sub(t); behind > 0 {
			boundary = base.Add(-behind)
		}
		if isNullJSON(h.Peers) || isNullJSON(h.DevicePeers) {
			why = append(why, c.Name+" reported no mesh state")
			continue
		}
		var plan map[string]json.RawMessage
		var dev map[string]devPeer
		if json.Unmarshal(h.Peers, &plan) != nil || plan == nil || json.Unmarshal(h.DevicePeers, &dev) != nil || dev == nil {
			why = append(why, c.Name+"'s mesh state is unreadable")
			continue
		}
		if _, ok := plan[id]; ok {
			why = append(why, "still a mesh peer of "+c.Name+" (its plan)")
		}
		for _, k := range sortedKeys(dev) {
			p := dev[k]
			if revokedKey != "" && k == revokedKey {
				why = append(why, fmt.Sprintf("%s's WireGuard device still holds the revoked node's enrolled key %s", c.Name, k))
			}
			for _, a := range p.AllowedIPs {
				if pf, err := netip.ParsePrefix(a); err == nil && mesh.IsValid() && pf.Contains(mesh) {
					why = append(why, fmt.Sprintf("%s's WireGuard device still has a peer for %s (key %s)", c.Name, op.Mesh, k))
				}
			}
			if p.LatestHandshake != nil && (!allowed[k] || k == revokedKey) && handshakeSince(*p.LatestHandshake, boundary) {
				why = append(why, fmt.Sprintf("%s saw a handshake at %s from key %s, which isn't a surviving node's enrolled key", c.Name, *p.LatestHandshake, k))
			}
		}
		// flannel-wg (review I3): the pod network.
		var fl map[string]devPeer
		if isNullJSON(h.FlannelPeers) || json.Unmarshal(h.FlannelPeers, &fl) != nil || fl == nil {
			why = append(why, c.Name+" reported no flannel-wg state")
			continue
		}
		for _, k := range sortedKeys(fl) {
			p := fl[k]
			for _, a := range p.AllowedIPs {
				if pf, err := netip.ParsePrefix(a); err == nil && podNet.IsValid() && pf.Overlaps(podNet) {
					why = append(why, fmt.Sprintf("%s's flannel-wg still has a peer for %s (key %s)", c.Name, op.PodCIDR, k))
				}
			}
			if p.LatestHandshake != nil && !survivorPeer(p.AllowedIPs) && handshakeSince(*p.LatestHandshake, boundary) {
				why = append(why, fmt.Sprintf("%s saw a flannel-wg handshake at %s from key %s, whose peer isn't for a surviving node's pod network", c.Name, *p.LatestHandshake, k))
			}
		}
	}
	return why
}

// handshakeSince: a handshake at ts (RFC 3339, whole seconds) counts as
// since the revoke unless strictly before boundary (an unreadable one
// counts).
func handshakeSince(ts string, boundary time.Time) bool {
	t, err := time.Parse(time.RFC3339, ts)
	return err != nil || !t.Before(boundary)
}

// handshakeSkew: a handshake counts as seen since the revoke unless it is
// strictly before the revoke's start, truncated to the second WireGuard
// reports, minus this (the nodes' clocks; third security review).
const handshakeSkew = 5 * time.Second

type enrolledKey struct {
	pub     string
	removed bool
}

// enrolledKeys: each node's mesh public key as nodeadm enrolled it (its
// record's mesh report), the first node's from the CLI's
// portcullis-first-node (which it never enrolled).
func (s *Server) enrolledKeys(ctx context.Context) (map[string]enrolledKey, error) {
	st, err := s.load(ctx)
	if err != nil {
		return nil, err
	}
	out := map[string]enrolledKey{}
	for name, r := range st.Nodes {
		if r != nil {
			out[name] = enrolledKey{pub: r.Mesh.Pub, removed: r.Removed}
		}
	}
	doc, err := s.firstNode(ctx)
	if err != nil {
		return nil, err
	}
	if doc != nil && doc.MeshPub != "" {
		e := out[doc.ID]
		if e.pub == "" {
			e.pub = doc.MeshPub
		}
		out[doc.ID] = e
	}
	return out, nil
}

func isNullJSON(b json.RawMessage) bool {
	t := strings.TrimSpace(string(b))
	return t == "" || t == "null"
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
