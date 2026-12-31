package main

// Maintenance mode (POST /v1/nodes/{id}/maintenance, contract §20.2): a
// planned reboot of one node, the CLI's `portcullis ha maintenance <node>
// on|off` and the Hub's HA page through the Hub.
//
// On, under the op lock:
//   - refused while the node is being removed or revoked;
//   - a server: refused when the Ready servers left (this one and any other
//     in maintenance apart) are no strict majority of the servers (the last
//     server included: kind last_server / quorum_lost), and below 3 left
//     only with confirm (kind confirm_needed);
//   - the window (its end maintMax from now: a forgotten mark can't keep a
//     node out of fencing for good) and the Maintenance mark, then the
//     cordon (markAndCordon);
//   - the Postgres primary moved off it (pgSwitchoverOff, bounded; the
//     revoke's switchover);
//   - the drain under the PDBs (a refusal ends the window again and
//     answers it: never a node left half in maintenance), nodeadm's own
//     pod left for last: when nodeadm runs there it moves to another
//     server only after its answer (nodeadm_moves; leaveNode), and the
//     operation runs to its end even when the caller goes away;
//   - Longhorn's eviction only when every copy there has another storage
//     node to go to (else the volumes run on their other copies while it
//     reboots, and Longhorn rebuilds after).
//
// While the window holds, the storm guard never remediates the node
// (remediationNode.Excluded). Off (or the window's end, checked every
// remediation round): uncordoned, Longhorn's eviction lifted if nodeadm
// asked for it, the window and the mark gone. An end on its own is
// recorded (MaintExpired) for the Hub's audit and logged.

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
)

const (
	// maintMax: a maintenance window ends on its own this long after it
	// started (turned on again: from then).
	maintMax = 2 * time.Hour
	// maintExpiredKeep: the ended-on-their-own windows kept for the Hub.
	maintExpiredKeep = 32
)

type maintWindow struct {
	Since     time.Time `json:"since"`
	Until     time.Time `json:"until"`
	LHEvicted bool      `json:"lh_evicted,omitempty"`
	// Opener: who opened the window, admin (POST /v1/nodes/{id}/
	// maintenance) or hostcare (the node's host-care route) (§20.2 "Who
	// opened a window"). An admin "on" over a host-care window takes it
	// over (the opener becomes admin, its log entry ends).
	Opener string `json:"opener"`
	// Solo: host care's window on a single-node cluster, opened without a
	// cordon or a drain, so its end lifts no cordon either.
	Solo bool `json:"solo,omitempty"`
}

// The openers of a maintenance window.
const (
	openerAdmin    = "admin"
	openerHostCare = "hostcare"
)

// MaintEvent is one window that ended on its own.
type MaintEvent struct {
	Seq  int64  `json:"seq"`
	Node string `json:"node"`
	At   string `json:"at"`
}

// SnapMaint is a node's window in the snapshot.
type SnapMaint struct {
	Since string `json:"since"`
	Until string `json:"until"`
}

// MaintenanceReq is the route's body.
type MaintenanceReq struct {
	On      bool `json:"on"`
	Confirm bool `json:"confirm"`
}

// MaintenanceAnswer is the route's answer: on, its end, what happened to
// Postgres and to the storage ("" when nothing to do).
type MaintenanceAnswer struct {
	Node     string `json:"node"`
	On       bool   `json:"on"`
	Until    string `json:"until,omitempty"`
	Postgres string `json:"postgres,omitempty"`
	Storage  string `json:"storage,omitempty"`
	// NodeadmMoves: nodeadm runs on this node; it moves to another server
	// right after this answer (HA follow-ups 4, item 1). Its next answer
	// comes from the new one, after its Lease (about 30 s).
	NodeadmMoves bool `json:"nodeadm_moves,omitempty"`
}

// maintained: node has a Maintenance mark that still counts (a window past
// its end doesn't, even before the round removes it).
func (st *nodeadmState) maintained(node string, now time.Time) bool {
	if !st.Maintenance[node] {
		return false
	}
	w := st.Windows[node]
	return w == nil || now.Before(w.Until)
}

// POST /v1/nodes/{id}/maintenance
func (s *Server) handleMaintenance(w http.ResponseWriter, r *http.Request) error {
	id, err := nodeID(r)
	if err != nil {
		return err
	}
	b, err := readBody(r)
	if err != nil {
		return err
	}
	var req MaintenanceReq
	if err := decodeStrict(b, &req); err != nil {
		return err
	}
	if _, err := s.getNode(r.Context(), id); err != nil {
		return err
	}
	s.opMu.Lock()
	moving := false
	defer func() {
		if !moving {
			s.opMu.Unlock()
		}
	}()
	// Detached from the caller (HA follow-ups 4, item 1): a Hub that goes
	// away mid-way (its own pod drained, nodeadm's answer cut) never leaves
	// the node half in maintenance; the leader fence still ends it. The
	// operation is idempotent: the caller's retry gets the same state.
	ctx, cancel := s.fenced(context.WithoutCancel(r.Context()))
	defer cancel()
	var ans *MaintenanceAnswer
	if req.On {
		ans, err = s.maintenanceOnFor(ctx, id, openerAdmin, req.Confirm)
	} else {
		ans, err = s.maintenanceEnd(ctx, id, "off")
	}
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, ans)
	if ans.NodeadmMoves {
		// The window, the cordon, the switchover, the drain and the storage
		// are done and recorded: only now does nodeadm leave the node.
		moving = true
		go s.leaveNode(id)
	}
	return nil
}

// maintenanceOnFor turns id's maintenance on for opener: the admin route
// (openerAdmin, its confirm) and host care's node route (openerHostCare,
// with hostCareConfirmBelow3: ruling R8, the admin's host-care opt-in is
// the below-3-servers confirmation), which adds its own refusals before it. A window it
// creates records its opener; an admin "on" over a window host care opened
// takes it over (§20.2 "Who opened a window": the opener becomes admin and
// its log entry gets its off_at, so host care's off no longer ends it).
func (s *Server) maintenanceOnFor(ctx context.Context, id, opener string, confirm bool) (*MaintenanceAnswer, error) {
	if err := s.refuseDBHeld(ctx, "maintenance window"); err != nil {
		return nil, err
	}
	st, err := s.load(ctx)
	if err != nil {
		return nil, err
	}
	if rec := st.Nodes[id]; (rec != nil && rec.Removed) || st.Ops[id] != nil {
		return nil, errKind(http.StatusConflict, "being_removed", "%s is being removed: no maintenance", id)
	}
	n, err := s.getNode(ctx, id)
	if err != nil {
		return nil, err
	}
	if isServer(n) {
		if err := s.maintQuorum(ctx, st, id, confirm); err != nil {
			return nil, err
		}
	}
	now := s.now()
	until := now.Add(maintMax)
	if err := s.mutate(ctx, func(st *nodeadmState) error {
		w := st.Windows[id]
		switch {
		case w == nil:
			w = &maintWindow{Since: now, Opener: opener}
			st.Windows[id] = w
		case opener == openerAdmin && w.Opener == openerHostCare:
			w.Opener, w.Solo = openerAdmin, false
			hcCloseWindowLog(st, id, now)
		}
		w.Until = until
		return nil
	}); err != nil {
		return nil, err
	}
	if err := s.markAndCordon(ctx, id, n); err != nil {
		s.rollbackMaint(ctx, id)
		return nil, err
	}
	ans := &MaintenanceAnswer{Node: id, On: true, Until: rfc3339(until)}
	if s.dyn != nil {
		ans.Postgres = s.pgSwitchoverOff(ctx, id, pgSwitchoverWait)
	}
	self, err := s.drainKeepSelf(ctx, id)
	if err != nil {
		s.rollbackMaint(ctx, id)
		return nil, err
	}
	ans.NodeadmMoves = self
	if why := s.lhCantMove(ctx, id); why != "" {
		ans.Storage = "kept: " + why + "; the volumes run on their other copies while it is away"
	} else if s.dyn != nil {
		ans.Storage = s.lhEvictOff(ctx, id, lhEvictWait)
		if ans.Storage != "" && !strings.HasPrefix(ans.Storage, "skipped") {
			_ = s.mutate(ctx, func(st *nodeadmState) error {
				if w := st.Windows[id]; w != nil {
					w.LHEvicted = true
				}
				return nil
			})
		}
	}
	s.log.Info("maintenance on", "node", id, "until", ans.Until, "postgres", ans.Postgres, "storage", ans.Storage)
	return ans, nil
}

// rollbackMaint ends a window that couldn't start (the cordon or the drain
// failed): never a node left half in maintenance.
func (s *Server) rollbackMaint(ctx context.Context, id string) {
	if _, err := s.maintenanceEnd(ctx, id, "refused"); err != nil {
		s.log.Warn("maintenance: couldn't end a refused window (it ends on its own)", "node", id, "err", redact(err.Error()))
	}
}

// maintQuorum: the Ready servers left without id and without any other
// server in maintenance must stay a strict majority of the servers, and 3
// or more unless confirmed.
func (s *Server) maintQuorum(ctx context.Context, st *nodeadmState, id string, confirm bool) error {
	cl, err := s.clusterNodes(ctx)
	if err != nil {
		return err
	}
	now := s.now()
	total, left := 0, 0
	for _, c := range cl {
		if c.Role != "server" {
			continue
		}
		total++
		if c.Name != id && c.Ready && !st.maintained(c.Name, now) {
			left++
		}
	}
	switch {
	case left == 0:
		return errKind(http.StatusConflict, "last_server", "%s is the last working server: maintenance on it would stop the cluster", id)
	case 2*left <= total:
		return errKind(http.StatusConflict, "quorum_lost", "maintenance on %s would leave %d of %d servers working: etcd would lose its majority", id, left, total)
	case left < 3 && !confirm:
		return errKind(http.StatusConflict, "confirm_needed", "maintenance on %s leaves %d servers working: one more failure meanwhile stops the cluster (confirm to go on)", id, left)
	}
	return nil
}

// lhCantMove: "" when every Longhorn copy on id has another storage node
// to go to (or there's none), else why not. Unreadable = can't (no
// eviction asked).
func (s *Server) lhCantMove(ctx context.Context, id string) string {
	if s.dyn == nil {
		return ""
	}
	ns := s.cfg.LonghornNS
	rl, err := s.dyn.Resource(gvrLonghornReplica).Namespace(ns).List(ctx, metav1.ListOptions{})
	if err != nil {
		if apierrors.IsNotFound(err) || isNoKind(err) {
			return ""
		}
		return "Longhorn's replicas are unreadable"
	}
	nl, err := s.dyn.Resource(gvrLonghornNode).Namespace(ns).List(ctx, metav1.ListOptions{})
	if err != nil {
		return "Longhorn's nodes are unreadable"
	}
	ready := map[string]bool{}
	if cl, err := s.clusterNodes(ctx); err == nil {
		for _, c := range cl {
			ready[c.Name] = c.Ready && (c.Node == nil || !c.Node.Spec.Unschedulable)
		}
	}
	var free []string
	for _, n := range nl.Items {
		on, _, _ := unstructured.NestedBool(n.Object, "spec", "allowScheduling")
		ev, _, _ := unstructured.NestedBool(n.Object, "spec", "evictionRequested")
		if n.GetName() != id && on && !ev && ready[n.GetName()] {
			free = append(free, n.GetName())
		}
	}
	holders := map[string]map[string]bool{} // volume → nodes with a copy
	var here []string
	for _, r := range rl.Items {
		v, _, _ := unstructured.NestedString(r.Object, "spec", "volumeName")
		node, _, _ := unstructured.NestedString(r.Object, "spec", "nodeID")
		if v == "" {
			continue
		}
		if holders[v] == nil {
			holders[v] = map[string]bool{}
		}
		holders[v][node] = true
		if node == id {
			here = append(here, v)
		}
	}
	sort.Strings(here)
	var stuck []string
	for _, v := range here {
		ok := false
		for _, f := range free {
			if !holders[v][f] {
				ok = true
				break
			}
		}
		if !ok {
			stuck = append(stuck, v)
		}
	}
	if len(stuck) == 0 {
		return ""
	}
	return strings.Join(stuck, ", ") + " has no other node to go to (one copy per storage node)"
}

// maintenanceEnd ends id's window (why: off, expired, refused): the
// cordon lifted, Longhorn's eviction lifted when nodeadm asked for it,
// the window and the mark gone. Ending nothing is ok.
func (s *Server) maintenanceEnd(ctx context.Context, id, why string) (*MaintenanceAnswer, error) {
	st, err := s.load(ctx)
	if err != nil {
		return nil, err
	}
	w := st.Windows[id]
	if w == nil && !st.Maintenance[id] {
		return &MaintenanceAnswer{Node: id}, nil
	}
	// A solo window never cordoned the node: its end lifts nothing (an
	// admin's own cordon stays).
	if w == nil || !w.Solo {
		if err := s.patchNode(ctx, id, map[string]any{"spec": map[string]any{"unschedulable": false}}); err != nil {
			var ae *apiError
			if !(errors.As(err, &ae) && ae.Status == http.StatusNotFound) {
				return nil, err
			}
		}
	}
	if w != nil && w.LHEvicted && s.dyn != nil {
		patch := []byte(`{"spec":{"evictionRequested":false,"allowScheduling":true}}`)
		if _, err := s.dyn.Resource(gvrLonghornNode).Namespace(s.cfg.LonghornNS).Patch(ctx, id, types.MergePatchType, patch, metav1.PatchOptions{}); err != nil && !apierrors.IsNotFound(err) {
			return nil, fmt.Errorf("lifting Longhorn's eviction of %s: %w", id, err)
		}
	}
	at := s.now()
	if err := s.mutate(ctx, func(st *nodeadmState) error {
		delete(st.Windows, id)
		delete(st.Maintenance, id)
		// Every end of a window host care opened sets its log entry's
		// off_at: host care's off, an admin's early end, maintMax, a
		// refused start (§20.2 "The window log").
		hcCloseWindowLog(st, id, at)
		if why == "expired" {
			st.MaintSeq++
			st.MaintExpired = append(st.MaintExpired, MaintEvent{Seq: st.MaintSeq, Node: id, At: rfc3339(at)})
			if n := len(st.MaintExpired); n > maintExpiredKeep {
				st.MaintExpired = append([]MaintEvent{}, st.MaintExpired[n-maintExpiredKeep:]...)
			}
		}
		return nil
	}); err != nil {
		return nil, err
	}
	if why == "expired" {
		s.log.Warn("maintenance ended on its own: the node is fenced again if it fails", "node", id, "after", maintMax.String())
	} else {
		s.log.Info("maintenance off", "node", id, "why", why)
	}
	return &MaintenanceAnswer{Node: id}, nil
}

// expireMaintenance ends every window past its end (the leader's
// remediation round).
func (s *Server) expireMaintenance(ctx context.Context) {
	st, err := s.load(ctx)
	if err != nil {
		return
	}
	now := s.now()
	var due []string
	for id, w := range st.Windows {
		if !now.Before(w.Until) {
			due = append(due, id)
		}
	}
	if len(due) == 0 {
		return
	}
	sort.Strings(due)
	wctx, cancel := s.fenced(ctx)
	defer cancel()
	for _, id := range due {
		if _, err := s.maintenanceEnd(wctx, id, "expired"); err != nil {
			s.log.Warn("maintenance: an expired window couldn't be ended (retried next round; remediation already counts the node again)", "node", id, "err", redact(err.Error()))
		}
	}
}
