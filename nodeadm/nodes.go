package main

// Node operations (contract §20.2): labels, cordon / uncordon, drain
// (the eviction API only, PodDisruptionBudgets respected, never a
// force-delete), cooperative removal and revocation.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	policyv1 "k8s.io/api/policy/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
)

const (
	labelClass    = "portcullis.io/class"
	labelSite     = "portcullis.io/site"
	labelZone     = "topology.kubernetes.io/zone"
	labelIngress  = "portcullis.io/ingress"
	labelStorage  = "portcullis.io/storage"
	labelEnableLB = "svccontroller.k3s.cattle.io/enablelb"
	labelDisk     = "node.longhorn.io/create-default-disk"
	labelServer   = "node-role.kubernetes.io/control-plane"
	taintSmall    = "portcullis.io/small"
	// annAddresses: the node's LAN and public addresses, {"lan": [...],
	// "public": [...]}, set by nodeadm from the enrolment report and by the
	// CLI on the first node.
	annAddresses = "portcullis.io/addresses"
)

// clusterNode is one Kubernetes node as nodeadm uses it.
type clusterNode struct {
	Name      string
	Role      string
	Class     string
	Site      string
	Ingress   bool
	Ready     bool
	Mesh      string
	Addresses NodeAddresses
	// RawLAN: its LAN addresses before the uniqueness rule (dedupeLAN).
	RawLAN []string
	Node   *corev1.Node
}

func nodeReady(n *corev1.Node) bool {
	for _, c := range n.Status.Conditions {
		if c.Type == corev1.NodeReady {
			return c.Status == corev1.ConditionTrue
		}
	}
	return false
}

func isServer(n *corev1.Node) bool {
	return n.Labels[labelServer] == "true" || n.Labels["node-role.kubernetes.io/master"] == "true"
}

// nodeAddrs: the mesh address (the InternalIP inside 10.215.0.0/24), the
// LAN and public ones (the annotation's in its order, then an InternalIP
// outside the mesh, an ExternalIP), each valid IPv4/IPv6, deduplicated.
// Never sorted by text (Task 33b review I5): the first LAN address is the
// one same-site peers dial, and the annotation leads with the node's
// default-route address (the CLI's kube_first_node_addresses, an enrolled
// node's report); a lexical sort put docker0's 172.17.0.1 first.
func nodeAddrs(n *corev1.Node) NodeAddresses {
	var out NodeAddresses
	var lan, pub []string
	add := func(l *[]string, a string) {
		if ip, err := netip.ParseAddr(a); err == nil && ip.String() == a && !meshPrefix.Contains(ip) && !slices.Contains(*l, a) {
			*l = append(*l, a)
		}
	}
	var ann struct {
		LAN    []string `json:"lan"`
		Public []string `json:"public"`
	}
	if v := n.Annotations[annAddresses]; v != "" && json.Unmarshal([]byte(v), &ann) == nil {
		for _, a := range ann.LAN {
			add(&lan, a)
		}
		for _, a := range ann.Public {
			add(&pub, a)
		}
	}
	for _, a := range n.Status.Addresses {
		switch a.Type {
		case corev1.NodeInternalIP:
			if meshAddrOK(a.Address) && out.Mesh == "" {
				out.Mesh = a.Address
			} else {
				add(&lan, a.Address)
			}
		case corev1.NodeExternalIP:
			add(&pub, a.Address)
		}
	}
	out.LAN, out.Public = nonNilList(lan), nonNilList(pub)
	return out
}

func nonNilList(l []string) []string {
	if l == nil {
		return []string{}
	}
	return l
}

func toClusterNode(n *corev1.Node) clusterNode {
	role := "agent"
	if isServer(n) {
		role = "server"
	}
	site := n.Labels[labelSite]
	if site == "" {
		site = primarySite
	}
	a := nodeAddrs(n)
	return clusterNode{Name: n.Name, Role: role, Class: n.Labels[labelClass], Site: site, Ingress: n.Labels[labelIngress] == "true",
		Ready: nodeReady(n), Mesh: a.Mesh, Addresses: a, Node: n}
}

// clusterNodes lists the Kubernetes nodes, by name.
func (s *Server) clusterNodes(ctx context.Context) ([]clusterNode, error) {
	l, err := s.kube.CoreV1().Nodes().List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, fmt.Errorf("listing the nodes: %w", err)
	}
	out := make([]clusterNode, 0, len(l.Items))
	for i := range l.Items {
		c := toClusterNode(&l.Items[i])
		c.Addresses = s.cleanAddrs(c.Addresses)
		c.RawLAN = append([]string{}, c.Addresses.LAN...)
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	st, err := s.load(ctx)
	if err != nil {
		st = nil
	}
	dedupeLAN(out, st)
	return out, nil
}

func (s *Server) getNode(ctx context.Context, id string) (*corev1.Node, error) {
	n, err := s.kube.CoreV1().Nodes().Get(ctx, id, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return nil, errUnknownNode(id)
	}
	if err != nil {
		return nil, fmt.Errorf("reading node %s: %w", id, err)
	}
	return n, nil
}

// patchNode sends a JSON merge patch.
func (s *Server) patchNode(ctx context.Context, id string, patch any) error {
	b, _ := json.Marshal(patch)
	_, err := s.kube.CoreV1().Nodes().Patch(ctx, id, types.MergePatchType, b, metav1.PatchOptions{})
	if err != nil {
		return fmt.Errorf("patching node %s: %w", id, err)
	}
	return nil
}

// labelPatch is the §20.1 label set of a node (a full replacement of
// nodeadm's labels; nil removes one) and its taints with the small one
// set or removed.
func labelPatch(n *corev1.Node, req LabelsReq) map[string]any {
	set := map[string]bool{}
	for _, l := range nodeLabels(req.Class, req.Site, req.Ingress, req.Storage) {
		k, _, _ := strings.Cut(l, "=")
		set[k] = true
	}
	labels := map[string]any{}
	for _, k := range []string{labelClass, labelSite, labelZone, labelIngress, labelEnableLB, labelStorage, labelDisk} {
		labels[k] = nil
	}
	for _, l := range nodeLabels(req.Class, req.Site, req.Ingress, req.Storage) {
		k, v, _ := strings.Cut(l, "=")
		labels[k] = v
	}
	taints := []corev1.Taint{}
	for _, t := range n.Spec.Taints {
		if t.Key != taintSmall && t.Key != taintUnlabelled {
			taints = append(taints, t)
		}
	}
	if req.Class == "small" {
		taints = append(taints, corev1.Taint{Key: taintSmall, Value: "true", Effect: corev1.TaintEffectNoSchedule})
	}
	return map[string]any{"metadata": map[string]any{"labels": labels}, "spec": map[string]any{"taints": taints}}
}

// PUT /v1/nodes/{id}/labels
func (s *Server) handleLabels(w http.ResponseWriter, r *http.Request) error {
	id, err := nodeID(r)
	if err != nil {
		return err
	}
	b, err := readBody(r)
	if err != nil {
		return err
	}
	var req LabelsReq
	if err := decodeStrict(b, &req); err != nil {
		return err
	}
	if !slices.Contains(classes, req.Class) || !serverIDRe.MatchString(req.Site) {
		return errPlain(400, "class must be small, home or cloud and site a site name")
	}
	if err := s.refuseDBHeld(r.Context(), "label change"); err != nil {
		return err
	}
	n, err := s.getNode(r.Context(), id)
	if err != nil {
		return err
	}
	// The taints are replaced whole: the patch carries the read's
	// resourceVersion, and a conflict reads again (review M8).
	for try := 0; ; try++ {
		p := labelPatch(n, req)
		if n.ResourceVersion != "" {
			p["metadata"].(map[string]any)["resourceVersion"] = n.ResourceVersion
		}
		err := s.patchNode(r.Context(), id, p)
		if err == nil {
			break
		}
		if !apierrors.IsConflict(errors.Unwrap(err)) || try >= 3 {
			return err
		}
		if n, err = s.getNode(r.Context(), id); err != nil {
			return err
		}
	}
	s.log.Info("node labels set", "node", id, "class", req.Class, "site", req.Site, "ingress", req.Ingress, "storage", req.Storage)
	if err := s.mutate(r.Context(), func(st *nodeadmState) error {
		if rec := st.Nodes[id]; rec != nil {
			rec.Class, rec.Site, rec.Ingress, rec.Storage = req.Class, req.Site, req.Ingress, req.Storage
			rec.Labelled = true
		}
		return nil
	}); err != nil {
		return err
	}
	s.kick()
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// POST /v1/nodes/{id}/cordon|uncordon
func (s *Server) handleCordon(on bool) func(http.ResponseWriter, *http.Request) error {
	return func(w http.ResponseWriter, r *http.Request) error {
		id, err := nodeID(r)
		if err != nil {
			return err
		}
		if err := emptyBody(r); err != nil {
			return err
		}
		n, err := s.getNode(r.Context(), id)
		if err != nil {
			return err
		}
		// The maintenance mark (remediate.go): only a cordon made here
		// keeps the node out of fencing — spec.unschedulable alone could be
		// anyone's. Cordon: markAndCordon. Uncordon: the cordon lifted
		// first, then the mark.
		if on {
			if err := s.refuseDBHeld(r.Context(), "cordon"); err != nil {
				return err
			}
			if err := s.markAndCordon(r.Context(), id, n); err != nil {
				return err
			}
		} else {
			if err := s.patchNode(r.Context(), id, map[string]any{"spec": map[string]any{"unschedulable": false}}); err != nil {
				return err
			}
			if err := s.mutate(r.Context(), func(st *nodeadmState) error { delete(st.Maintenance, id); return nil }); err != nil {
				return err
			}
		}
		s.log.Info("node cordon", "node", id, "unschedulable", on)
		w.WriteHeader(http.StatusNoContent)
		return nil
	}
}

// markAndCordon: the maintenance mark first, then the cordon (round 4
// nit 2: a failed state write never leaves a cordon unmarked; a mark
// without the cordon excludes nothing — remediate.go needs both). A failed
// cordon rolls back only a mark THIS call added (round 5 nit 3, and the
// security review of it): never when the mark or the cordon (n, read
// before) was already there, and never when the Node reads back cordoned
// or can't be read (the patch may have landed: keeping the mark is the
// side that never makes a node in maintenance fenceable).
func (s *Server) markAndCordon(ctx context.Context, id string, n *corev1.Node) error {
	was := false
	if err := s.mutate(ctx, func(st *nodeadmState) error {
		was = st.Maintenance[id]
		st.Maintenance[id] = true
		return nil
	}); err != nil {
		return err
	}
	perr := s.patchNode(ctx, id, map[string]any{"spec": map[string]any{"unschedulable": true}})
	if perr == nil || was || n.Spec.Unschedulable {
		return perr
	}
	if cur, err := s.getNode(ctx, id); err != nil || cur.Spec.Unschedulable {
		return perr
	}
	if err := s.mutate(ctx, func(st *nodeadmState) error { delete(st.Maintenance, id); return nil }); err != nil {
		s.log.Warn("couldn't roll back a maintenance mark after a failed cordon", "node", id, "err", redact(err.Error()))
	}
	return perr
}

// POST /v1/nodes/{id}/drain
func (s *Server) handleDrain(w http.ResponseWriter, r *http.Request) error {
	id, err := nodeID(r)
	if err != nil {
		return err
	}
	if err := emptyBody(r); err != nil {
		return err
	}
	n, err := s.getNode(r.Context(), id)
	if err != nil {
		return err
	}
	s.opMu.Lock()
	moving := false
	defer func() {
		if !moving {
			s.opMu.Unlock()
		}
	}()
	// Detached from the caller (HA follow-ups 4, item 1): a caller gone
	// mid-way never leaves a node half drained; the leader fence still ends it.
	ctx, cancel := s.fenced(context.WithoutCancel(r.Context()))
	defer cancel()
	if err := s.refuseDBHeld(ctx, "drain"); err != nil {
		return err
	}
	if err := s.quorumMinimum(ctx, n); err != nil {
		return err
	}
	self, err := s.drainKeepSelf(ctx, id)
	if err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	if self {
		moving = true
		go s.leaveNode(id)
	}
	return nil
}

// quorumMinimum refuses taking a server away while 3 or fewer servers are
// healthy (Ready).
func (s *Server) quorumMinimum(ctx context.Context, n *corev1.Node) error {
	if !isServer(n) {
		return nil
	}
	cl, err := s.clusterNodes(ctx)
	if err != nil {
		return err
	}
	healthy := 0
	for _, c := range cl {
		if c.Role == "server" && c.Ready {
			healthy++
		}
	}
	if healthy <= 3 {
		return errKind(http.StatusConflict, "quorum_minimum", "removing %s would leave fewer than 3 servers", n.Name)
	}
	return nil
}

// podSetName is the set a pod belongs to: its StatefulSet, its Deployment
// (the ReplicaSet without its pod-template-hash), its CNPG cluster, else
// the pod itself.
func podSetName(p *corev1.Pod) string {
	if c := p.Labels["cnpg.io/cluster"]; c != "" {
		return c
	}
	for _, o := range p.OwnerReferences {
		switch o.Kind {
		case "StatefulSet", "DaemonSet", "Job":
			return o.Name
		case "ReplicaSet":
			if h := p.Labels["pod-template-hash"]; h != "" {
				return strings.TrimSuffix(o.Name, "-"+h)
			}
			return o.Name
		}
	}
	return p.Name
}

func isDaemonSetPod(p *corev1.Pod) bool {
	for _, o := range p.OwnerReferences {
		if o.Kind == "DaemonSet" {
			return true
		}
	}
	return false
}

// drain cordons the node and evicts every pod but DaemonSet and mirror
// pods through the eviction API; a PDB that keeps refusing a pod for
// Timing.PDBRefusal is replica_minimum; at most Timing.DrainMax overall.
func (s *Server) drain(ctx context.Context, id string) error {
	_, err := s.drainPods(ctx, id, false)
	return err
}

// drainKeepSelf drains id but leaves nodeadm's own pod there (HA
// follow-ups 4, item 1: `ha maintenance vm2 on` evicted nodeadm off vm2
// mid-request, unexpected EOF): self says it is there, for the caller to
// move it once its answer is out (leaveNode).
func (s *Server) drainKeepSelf(ctx context.Context, id string) (self bool, err error) {
	return s.drainPods(ctx, id, true)
}

// isSelf: p is this nodeadm's own pod.
func (s *Server) isSelf(p *corev1.Pod) bool {
	return s.cfg.PodName != "" && p.Name == s.cfg.PodName && p.Namespace == s.cfg.NodeadmNS
}

func (s *Server) drainPods(ctx context.Context, id string, keepSelf bool) (self bool, err error) {
	// Planned maintenance (remediate.go): a drained node isn't fenced.
	n, err := s.getNode(ctx, id)
	if err != nil {
		return false, err
	}
	if err := s.markAndCordon(ctx, id, n); err != nil {
		return false, err
	}
	start := time.Now()
	pods, err := s.kube.CoreV1().Pods("").List(ctx, metav1.ListOptions{FieldSelector: fields.OneTermEqualSelector("spec.nodeName", id).String()})
	if err != nil {
		return false, fmt.Errorf("listing %s's pods: %w", id, err)
	}
	// Two waves (HA follow-ups 4, VM run 47611206565: Longhorn's instance
	// manager came first in the list, its PodDisruptionBudget refuses while
	// it runs an engine of a volume attached there, and the pods using
	// those volumes hadn't been evicted yet: replica_minimum after 120 s):
	// every other pod first, gone (their volumes detach), then Longhorn's
	// own pods, whose budgets Longhorn lifts once nothing there needs them.
	var first, last []corev1.Pod
	for _, p := range pods.Items {
		if p.Spec.NodeName != id || isDaemonSetPod(&p) || p.Annotations[corev1.MirrorPodAnnotationKey] != "" ||
			p.Status.Phase == corev1.PodSucceeded || p.Status.Phase == corev1.PodFailed {
			continue
		}
		if keepSelf && s.isSelf(&p) {
			self = true
			continue
		}
		if s.cfg.LonghornNS != "" && p.Namespace == s.cfg.LonghornNS {
			last = append(last, p)
		} else {
			first = append(first, p)
		}
	}
	n1, err := s.evictWave(ctx, id, first, start)
	if err != nil {
		return false, err
	}
	n2, err := s.evictWave(ctx, id, last, start)
	if err != nil {
		return false, err
	}
	s.log.Info("node drained", "node", id, "evicted", n1+n2, "nodeadm_here", self)
	return self, nil
}

// evictWave evicts pods (each under its PodDisruptionBudget: a refusal
// for PDBRefusal is replica_minimum) and waits until they are gone (never
// a force-delete), all within DrainMax of start.
func (s *Server) evictWave(ctx context.Context, id string, pods []corev1.Pod, start time.Time) (int, error) {
	var evicted []corev1.Pod
	for _, p := range pods {
		var refusedSince time.Time
		for {
			err := s.kube.PolicyV1().Evictions(p.Namespace).Evict(ctx, &policyv1.Eviction{ObjectMeta: metav1.ObjectMeta{Name: p.Name, Namespace: p.Namespace}})
			if err == nil || apierrors.IsNotFound(err) {
				break
			}
			if !apierrors.IsTooManyRequests(err) {
				return 0, fmt.Errorf("evicting %s/%s: %w", p.Namespace, p.Name, err)
			}
			now := time.Now()
			if refusedSince.IsZero() {
				refusedSince = now
			}
			if now.Sub(refusedSince) >= s.timing.PDBRefusal {
				s.log.Warn("drain refused by a PodDisruptionBudget", "node", id, "pod", p.Namespace+"/"+p.Name)
				return 0, errKind(http.StatusConflict, "replica_minimum", "draining %s would take %s below its minimum", id, podSetName(&p))
			}
			if now.Sub(start) >= s.timing.DrainMax {
				return 0, fmt.Errorf("draining %s took longer than %s", id, s.timing.DrainMax)
			}
			if err := sleepCtx(ctx, s.timing.Poll); err != nil {
				return 0, err
			}
		}
		evicted = append(evicted, p)
	}
	for {
		left := 0
		for _, p := range evicted {
			cur, err := s.kube.CoreV1().Pods(p.Namespace).Get(ctx, p.Name, metav1.GetOptions{})
			if err == nil && cur.UID == p.UID && cur.Spec.NodeName == id {
				left++
			}
		}
		if left == 0 {
			return len(evicted), nil
		}
		if time.Now().Sub(start) >= s.timing.DrainMax {
			return 0, fmt.Errorf("draining %s: %d pods still there after %s", id, left, s.timing.DrainMax)
		}
		if err := sleepCtx(ctx, s.timing.Poll); err != nil {
			return 0, err
		}
	}
}

// leaveNode moves this nodeadm off node id once its answer is out (HA
// follow-ups 4, item 1): it holds the op lock handed over by the handler
// (no other op starts on a nodeadm that is leaving), waits SelfMove,
// evicts its own pod (the Eviction API: PDBs respected; the Deployment
// makes the new one on another server, id being cordoned), then keeps the
// lock until it stops leading or SelfHold passes. A refused or failed
// eviction is logged and the lock released: nodeadm then goes with the
// node's reboot and comes back elsewhere (its 30 s tolerations).
func (s *Server) leaveNode(id string) {
	defer s.opMu.Unlock()
	time.Sleep(s.timing.SelfMove)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	err := s.kube.PolicyV1().Evictions(s.cfg.NodeadmNS).Evict(ctx, &policyv1.Eviction{ObjectMeta: metav1.ObjectMeta{Name: s.cfg.PodName, Namespace: s.cfg.NodeadmNS}})
	if err != nil && !apierrors.IsNotFound(err) {
		s.log.Warn("couldn't move nodeadm off the node it drained (it goes with the node's reboot)", "node", id, "err", redact(err.Error()))
		return
	}
	s.log.Info("nodeadm leaving the node it drained: its own pod evicted", "node", id)
	end := time.Now().Add(s.timing.SelfHold)
	for time.Now().Before(end) && s.leader.Leading() {
		time.Sleep(200 * time.Millisecond)
	}
}

var (
	gvrLonghornNode    = schema.GroupVersionResource{Group: "longhorn.io", Version: "v1beta2", Resource: "nodes"}
	gvrLonghornReplica = schema.GroupVersionResource{Group: "longhorn.io", Version: "v1beta2", Resource: "replicas"}
	gvrLonghornVolume  = schema.GroupVersionResource{Group: "longhorn.io", Version: "v1beta2", Resource: "volumes"}
	gvrCNPGCluster     = schema.GroupVersionResource{Group: "postgresql.cnpg.io", Version: "v1", Resource: "clusters"}
)

// evictLonghorn asks Longhorn to move the node's replicas away and waits
// until none is left (no Longhorn node: nothing to do).
func (s *Server) evictLonghorn(ctx context.Context, id string) error {
	if s.dyn == nil {
		return nil
	}
	ln := s.dyn.Resource(gvrLonghornNode).Namespace(s.cfg.LonghornNS)
	if _, err := ln.Get(ctx, id, metav1.GetOptions{}); err != nil {
		if apierrors.IsNotFound(err) || isNoKind(err) {
			return nil
		}
		return fmt.Errorf("reading Longhorn's node %s: %w", id, err)
	}
	patch := []byte(`{"spec":{"evictionRequested":true,"allowScheduling":false}}`)
	if _, err := ln.Patch(ctx, id, types.MergePatchType, patch, metav1.PatchOptions{}); err != nil {
		return fmt.Errorf("asking Longhorn to evict %s: %w", id, err)
	}
	deadline := time.Now().Add(s.timing.LonghornEvict)
	for {
		l, err := s.dyn.Resource(gvrLonghornReplica).Namespace(s.cfg.LonghornNS).List(ctx, metav1.ListOptions{LabelSelector: "longhornnode=" + id})
		if err == nil && len(l.Items) == 0 {
			return nil
		}
		if time.Now().After(deadline) {
			return errKind(http.StatusConflict, "replica_minimum", "draining %s would take its storage replicas below their minimum", id)
		}
		if err := sleepCtx(ctx, s.timing.Poll); err != nil {
			return err
		}
	}
}

func isNoKind(err error) bool {
	return err != nil && (strings.Contains(err.Error(), "could not find the requested resource") || strings.Contains(err.Error(), "no matches for kind"))
}

// DELETE /v1/nodes/{id}?mode=cooperative|revoke
func (s *Server) handleRemove(w http.ResponseWriter, r *http.Request) error {
	id, err := nodeID(r)
	if err != nil {
		return err
	}
	mode := r.URL.Query()["mode"]
	if len(mode) != 1 || (mode[0] != "cooperative" && mode[0] != "revoke") {
		return errPlain(http.StatusBadRequest, textMode)
	}
	if mode[0] == "revoke" {
		err = s.revoke(r.Context(), id)
	} else {
		s.opMu.Lock()
		ctx, cancel := s.fenced(r.Context())
		if err = s.refuseDBHeld(ctx, "node removal"); err == nil {
			err = s.removeCooperative(ctx, id)
		}
		cancel()
		s.opMu.Unlock()
	}
	if err != nil {
		return err
	}
	s.kick()
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// forget revokes a node's certificate (if any), voids its code, and marks
// it removed with addrs (its document entry, state removed, until the
// active admission generation drops it; ruling R-ADM), its name listed
// removed (revoked: for good). A code that never enrolled leaves nothing
// behind. The first node (init's, which nodeadm never enrolled) has no
// record: its serials come from the CLI's ConfigMap portcullis-first-node
// (review I2), read first; an unreadable one stops the removal.
func (s *Server) forget(ctx context.Context, id string, addrs *NodeAddresses, revoked bool) error {
	first, err := s.firstNodeSerials(ctx, id)
	if err != nil {
		return err
	}
	// Marked removed first (verifySigned refuses from here on, whether or
	// not enroll is up), the serial queued in PendingRevokes; then every
	// pending serial revoked; a failed one stays queued and is retried by
	// reconcile, the record kept until none is left (review N6).
	listed := false
	// Its host-care state goes in the same mutation (Ruling R4): the name
	// is off until a node enrolled under it again reports.
	if err := s.mutateDropping(ctx, func(st *nodeadmState, drop func(string)) error {
		listed = false
		drop(id)
		if c := st.Codes[id]; c != nil {
			c.KeySHA256, c.Used = "", true
		}
		rec := st.Nodes[id]
		for _, sr := range first {
			st.queueRevoke(id, sr, s.now())
		}
		if rec == nil && addrs == nil {
			return nil
		}
		if rec == nil {
			rec = &nodeRecord{}
			st.Nodes[id] = rec
		}
		if st.RemovedNames == nil {
			st.RemovedNames = map[string]*removedName{}
		}
		if rn := st.RemovedNames[id]; rn == nil || (revoked && !rn.Revoked) {
			st.RemovedNames[id] = &removedName{At: s.now(), Revoked: revoked || (rn != nil && rn.Revoked)}
		}
		if addrs != nil {
			a := *addrs
			rec.Addrs = &a
		}
		st.queueRevoke(id, rec.Serial, s.now())
		if rec.Renewal != nil {
			st.queueRevoke(id, rec.Renewal.Serial, s.now())
			rec.Renewal = nil
		}
		rec.Removed, rec.Serial = true, ""
		listed = true
		return nil
	}); err != nil {
		return err
	}
	// The name refused at once (fix round 2): its CSRs and status writes
	// from here on, well before its Node goes. Not waited for here (the
	// security steps never wait); the Node delete is gated on it
	// (removedInForce).
	if listed {
		wait := 10 * time.Second
		if s.timing.RemovedConfirm > 0 && s.timing.RemovedConfirm < wait {
			wait = s.timing.RemovedConfirm
		}
		if _, err := s.pushRemoved(ctx, wait); err != nil {
			s.log.Warn("removed-node params not confirmed yet (the Node delete waits for them)", "node", id, "err", err.Error())
		}
	}
	return s.revokePending(ctx, id)
}

// firstNodeCM is the CLI's record of the first node's certificates
// (scripts/lib/node.sh kube_first_node_record): {"v":1,"id","serials":
// [{"serial","not_after"}]}, in the core namespace, written by the CLI's
// identity only (nodeadm may get it, nothing else).
const (
	firstNodeCM  = "portcullis-first-node"
	firstNodeKey = "first-node.json"
)

// firstNodeSerials: when id is the first node the CLI adopted, every
// serial of its record not yet expired (Vault's form). No ConfigMap, or
// another id: none. Unreadable or malformed: an error (fail closed: the
// removal stops, and is retried, before anything is marked).
// firstNodeDoc is the CLI's record of the first node (nil: none).
type firstNodeDoc struct {
	V  int    `json:"v"`
	ID string `json:"id"`
	// MeshPub: the first node's pcmesh public key as the CLI read it on
	// that host (nodeadm's enrolled key for a node it never enrolled; Task
	// 33b third security review).
	MeshPub string `json:"mesh_pub,omitempty"`
	// MeshIP: its pcmesh address (KUBE_MESH_IP), nodeadm's record of it:
	// a revoke's mesh cut never takes it from the Node.
	MeshIP  string `json:"mesh_ip,omitempty"`
	Serials []struct {
		Serial   string    `json:"serial"`
		NotAfter time.Time `json:"not_after"`
	} `json:"serials"`
}

func (s *Server) firstNode(ctx context.Context) (*firstNodeDoc, error) {
	cm, err := s.kube.CoreV1().ConfigMaps(s.cfg.CoreNS).Get(ctx, firstNodeCM, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("reading the ConfigMap %s: %w", firstNodeCM, err)
	}
	var doc firstNodeDoc
	dec := json.NewDecoder(strings.NewReader(cm.Data[firstNodeKey]))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil || doc.V != 1 || !serverIDRe.MatchString(doc.ID) {
		return nil, fmt.Errorf("the ConfigMap %s doesn't parse", firstNodeCM)
	}
	return &doc, nil
}

func (s *Server) firstNodeSerials(ctx context.Context, id string) ([]string, error) {
	doc, err := s.firstNode(ctx)
	if err != nil || doc == nil {
		return nil, err
	}
	if doc.ID != id {
		return nil, nil
	}
	var out []string
	for _, c := range doc.Serials {
		sr := normSerial(c.Serial)
		if !serialRe.MatchString(sr) {
			return nil, fmt.Errorf("the ConfigMap %s holds a malformed serial", firstNodeCM)
		}
		if c.NotAfter.After(s.now()) {
			out = append(out, sr)
		}
	}
	return out, nil
}

// serialRe: Vault's serial form, lowercase colon-separated hex bytes.
var serialRe = regexp.MustCompile(`^[0-9a-f]{2}(:[0-9a-f]{2}){0,31}$`)

// revokePending revokes the queued serials (of node id; every node's
// with id ""), dropping each one enroll revoked; an error while one of
// them is left.
func (s *Server) revokePending(ctx context.Context, id string) error {
	st, err := s.load(ctx)
	if err != nil {
		return err
	}
	var done []string
	var failed error
	for sr, p := range st.PendingRevokes {
		if id != "" && p.NodeID != id {
			continue
		}
		if err := s.enroll.Revoke(ctx, sr); err != nil {
			failed = fmt.Errorf("revoking %s's certificate %s: %w", p.NodeID, sr, err)
			continue
		}
		s.log.Info("node certificate revoked", "node", p.NodeID, "serial", sr)
		done = append(done, sr)
	}
	if len(done) > 0 {
		if err := s.mutate(ctx, func(st *nodeadmState) error {
			for _, sr := range done {
				delete(st.PendingRevokes, sr)
			}
			return nil
		}); err != nil {
			return err
		}
	}
	return failed
}

// queueRevoke records a serial still to revoke (PendingRevokes).
func (s *Server) queueRevoke(ctx context.Context, id, serial string) error {
	return s.mutate(ctx, func(st *nodeadmState) error {
		st.queueRevoke(id, serial, s.now())
		return nil
	})
}

func (st *nodeadmState) queueRevoke(id, serial string, now time.Time) {
	if serial == "" {
		return
	}
	if _, ok := st.PendingRevokes[serial]; !ok {
		st.PendingRevokes[serial] = &pendingRevoke{NodeID: id, QueuedAt: now}
	}
}

// removeCooperative: a code or an enrolling node is voided; a node is
// drained (minimums apply), Longhorn's replicas evicted, its etcd member
// removed (a server), the node deleted and its certificate revoked.
func (s *Server) removeCooperative(ctx context.Context, id string) error {
	st, err := s.load(ctx)
	if err != nil {
		return err
	}
	// A removal stopped after its Node delete (review M1): only the etcd
	// step is left, whether the Node is gone or still terminating.
	if rec := st.Nodes[id]; rec != nil && rec.Removed && rec.EtcdPending != "" {
		return s.finishEtcd(ctx, id, rec.EtcdPending)
	}
	n, err := s.getNode(ctx, id)
	var ae *apiError
	if errors.As(err, &ae) && ae.Status == http.StatusNotFound {
		if st.Nodes[id] == nil && st.Codes[id] == nil {
			return err
		}
		s.log.Info("enrolment voided", "node", id)
		if err := s.forget(ctx, id, nil, false); err != nil {
			return err
		}
		// No Node to delete, but its kubelet may hold material: a listed
		// name is in force before the void answers (fix round 2, R-I2).
		if listedRemoved(ctx, s, id) {
			return s.removedInForce(ctx, id)
		}
		return nil
	}
	if err != nil {
		return err
	}
	if err := s.quorumMinimum(ctx, n); err != nil {
		return err
	}
	if err := s.drain(ctx, id); err != nil {
		return err
	}
	if err := s.evictLonghorn(ctx, id); err != nil {
		return err
	}
	// The node marked removed (cert revoked) first, then its Node gone, then
	// the document says so, then (a server) its etcd member removed.
	cn := toClusterNode(n)
	if err := s.forget(ctx, id, &cn.Addresses, false); err != nil {
		return err
	}
	if err := s.clearRemediation(ctx, id); err != nil {
		return err
	}
	if isServer(n) {
		// Recorded before the Node goes: a retry after the delete resumes
		// at the etcd step (review M1).
		if err := s.mutate(ctx, func(st *nodeadmState) error {
			if r := st.Nodes[id]; r != nil && r.Removed {
				r.EtcdPending = cn.Mesh
			}
			return nil
		}); err != nil {
			return err
		}
	}
	// Only once its name is refused on every API server (fix round 2,
	// R-I2): else the old kubelet could register the Node again. A
	// server's delete is finishEtcd's first step.
	if isServer(n) {
		if err := s.finishEtcd(ctx, id, cn.Mesh); err != nil {
			return err
		}
	} else if err := s.deleteRemovedNode(ctx, id); err != nil {
		return err
	}
	s.log.Info("node removed", "node", id, "mode", "cooperative")
	return nil
}

// finishEtcd is a cooperative server removal's last step (review M1): its
// Node deleted once its name is refused (deleteRemovedNode, fix round 2),
// the document says it is removed, its Node is gone, its etcd member is
// gone, then EtcdPending is cleared. k3s itself removes the member: its
// managed-etcd-controller (pinned v1.37.2+k3s1 pkg/etcd/member_controller.go,
// nodes.OnRemove → RemovePeer) is a finalizer that holds the Node's delete
// until the member is removed (refused while it is the only voter); while
// it is pending, the surviving nodeagent's RemoveMember answers 409 ("the
// Node still exists"). So the Node is waited for first (Timing.NodeGone),
// then the nodeagent removes the member if k3s didn't (an absent member is
// success). A failure leaves EtcdPending: the next try starts here.
func (s *Server) finishEtcd(ctx context.Context, id, mesh string) error {
	// A retry after a stop between the record and the delete: the Node is
	// deleted here (its name in force first), never waited for in vain.
	if err := s.deleteRemovedNode(ctx, id); err != nil {
		return err
	}
	if err := s.publishAddresses(ctx); err != nil {
		return err
	}
	wait := s.timing.NodeGone
	if wait <= 0 {
		wait = 5 * time.Minute
	}
	deadline := time.Now().Add(wait)
	for {
		_, err := s.kube.CoreV1().Nodes().Get(ctx, id, metav1.GetOptions{})
		if apierrors.IsNotFound(err) {
			break
		}
		if time.Now().After(deadline) {
			return errPlain(http.StatusServiceUnavailable, "node %s is still terminating (k3s removes its etcd member first): the removal goes on when it is retried", id)
		}
		if err := sleepCtx(ctx, s.timing.Poll); err != nil {
			return err
		}
	}
	if err := s.removeEtcdMember(ctx, clusterNode{Name: id, Role: "server", Mesh: mesh}); err != nil {
		return err
	}
	return s.mutate(ctx, func(st *nodeadmState) error {
		if r := st.Nodes[id]; r != nil {
			r.EtcdPending = ""
		}
		return nil
	})
}

// etcdQuorum: the server nodes and the Ready ones among them.
func etcdQuorum(cl []clusterNode) (voters, healthy int) {
	for _, c := range cl {
		if c.Role == "server" {
			voters++
			if c.Ready {
				healthy++
			}
		}
	}
	return voters, healthy
}

// removeEtcdMember has a Ready surviving server's nodeagent remove the
// member of n (POST /v1/etcd/remove-member; the nodeagent checks that
// portcullis-cluster-addresses lists n removed, and holds the etcd key).
func (s *Server) removeEtcdMember(ctx context.Context, n clusterNode) error {
	cl, err := s.clusterNodes(ctx)
	if err != nil {
		return err
	}
	for _, c := range cl {
		if c.Role == "server" && c.Ready && c.Name != n.Name && c.Mesh != "" {
			done := s.survivorStep()
			err := s.agents.EtcdRemoveMember(ctx, c.Name, c.Mesh, n.Name, n.Mesh)
			done()
			if err != nil {
				return fmt.Errorf("removing %s's etcd member through %s: %w", n.Name, c.Name, err)
			}
			s.log.Info("etcd member removed", "node", n.Name, "through", c.Name)
			return nil
		}
	}
	return errors.New("no Ready server to remove the etcd member through")
}

// listedRemoved: whether id is listed removed in the state (true when
// the state can't be read: removedInForce then reads it again, fail closed).
func listedRemoved(ctx context.Context, s *Server, id string) bool {
	st, err := s.load(ctx)
	if err != nil {
		return true
	}
	_, ok := st.RemovedNames[id]
	return ok
}
