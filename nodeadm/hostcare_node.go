package main

// Host care: the node's own routes (contract §20.2 "NEW (host care)",
// public routes), each a signed request by the node's node-cluster
// identity (verifySignedNode first: the id comes only from the verified
// certificate, never from a body):
//
//   - GET /node/v1/hostcare: this node's view (U4), and reading its off
//     order marks the order read;
//   - POST /node/v1/hostcare/status: its §21.6 report;
//   - POST /node/v1/hostcare/maintenance {"on": bool}: a maintenance window
//     for its reboot, only inside the settings' window in its pinned zone
//     (or for a pending relayed request), once per 24 h, one node at a
//     time, solo on a single-node cluster; the window log;
//   - POST /node/v1/hostcare/off {}: its notice of a local off.
//
// Every route that writes per-node state re-checks the identity under the
// lock it writes with (nodeIdentity, identityHolds): a status, a grant or
// a local off from an identity verified just before a removal, a
// re-enrolment or a confirmed renewal writes nothing.
//
// The window maths are §21.11's (the same rules as the hostcare crate's
// src/window.rs, held equal by window_vectors.json), in the zone nodeadm
// pinned for the node, with the zone database embedded (time/tzdata).
// Refusal texts are fixed templates ≤ 200 characters (§21.7's why: nodeagent
// writes them unchanged); a node name in one is shortened, never the
// template. Nothing from a body is logged.

import (
	"context"
	"errors"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
	_ "time/tzdata" // the zones in the binary: the image has no zoneinfo
	"unicode/utf8"
)

const (
	// hcWhyMax: a refusal's text fits §21.7's why.
	hcWhyMax = 200
	// hcRebootNowValid: a reboot_now request is pending for 6 h after its
	// at (exclusive: nodeadm_vectors.json "a reboot_now request 6 h old").
	hcRebootNowValid = 6 * time.Hour
)

// The refusal templates (nodeadm_vectors.json's texts); %s is a node name.
const (
	hcTextOff     = "host care is off for %s"
	hcTextOutside = "outside %s's host-care window"
	hcTextRate    = "%s had a host-care window in the last 24 h"
	hcTextOps     = "a Portcullis operation is running (or the Hub hasn't reported for 10 minutes)"
	hcTextAdmin   = "an admin maintenance window is open on %s"
	hcTextAnother = "node %s is in maintenance: one node at a time"
)

// hcRefusal is a 409 from a template with one node name, the name cut to
// its first characters plus "…" when the text would pass hcWhyMax.
func hcRefusal(kind, format, name string) *apiError {
	text := strings.Replace(format, "%s", name, 1)
	if over := utf8.RuneCountInString(text) - hcWhyMax; over > 0 {
		text = strings.Replace(format, "%s", hcShorten(name, utf8.RuneCountInString(name)-over-1), 1)
	}
	return &apiError{Status: http.StatusConflict, Text: text, Kind: kind}
}

// hcShorten: name's first keep characters (at least one) and "…".
func hcShorten(name string, keep int) string {
	r := []rune(name)
	if keep < 1 {
		keep = 1
	}
	if keep >= len(r) {
		return name
	}
	return string(r[:keep]) + "…"
}

// hcFitPassed fits a refusal passed through from maintenanceOnFor (its
// texts name the node, which a node id's grammar keeps short; this is the
// guard): every occurrence of name shortened until the text fits, and a
// text that still can't is replaced by its kind's plain text.
func hcFitPassed(err error, name string) error {
	var ae *apiError
	if !errors.As(err, &ae) || utf8.RuneCountInString(ae.Text) <= hcWhyMax {
		return err
	}
	text := ae.Text
	if n := strings.Count(text, name); name != "" && n > 0 {
		over := utf8.RuneCountInString(text) - hcWhyMax
		cut := (over + n - 1) / n
		text = strings.ReplaceAll(text, name, hcShorten(name, utf8.RuneCountInString(name)-cut-1))
	}
	if utf8.RuneCountInString(text) > hcWhyMax {
		text = "maintenance refused (" + ae.Kind + ")"
	}
	return &apiError{Status: ae.Status, Text: text, Kind: ae.Kind}
}

// hcCloseWindowLog sets off_at on id's open window-log entries (a window
// host care opened ended, or an admin took it over).
func hcCloseWindowLog(st *nodeadmState, id string, at time.Time) {
	if st.HostCare == nil {
		return
	}
	for i := range st.HostCare.WindowLog {
		if e := &st.HostCare.WindowLog[i]; e.Node == id && e.OffAt == nil {
			t := at
			e.OffAt = &t
		}
	}
}

// ── §21.11 window maths ──

var hcWeekday = map[string]time.Weekday{"sun": time.Sunday, "mon": time.Monday, "tue": time.Tuesday, "wed": time.Wednesday,
	"thu": time.Thursday, "fri": time.Friday, "sat": time.Saturday}

// hcLoadZone loads an IANA zone (the embedded database). "Local" (the
// nodeadm container's own zone) and "" are no zone: fail closed.
func hcLoadZone(name string) (*time.Location, bool) {
	if name == "" || name == "Local" {
		return nil, false
	}
	loc, err := time.LoadLocation(name)
	return loc, err == nil
}

// hcLocalStart is the instant the local wall time y-mo-d hh:mm starts in
// loc: a time in a DST repeat its first occurrence, a time in a DST gap
// the first valid instant after it (the transition).
func hcLocalStart(y int, mo time.Month, d, hh, mm int, loc *time.Location) (time.Time, bool) {
	wall := time.Date(y, mo, d, hh, mm, 0, 0, time.UTC)
	wallOf := func(u time.Time) time.Time {
		l := u.In(loc)
		return time.Date(l.Year(), l.Month(), l.Day(), l.Hour(), l.Minute(), l.Second(), 0, time.UTC)
	}
	offs := map[int]bool{}
	for _, dd := range []time.Duration{-48 * time.Hour, -24 * time.Hour, 0, 24 * time.Hour, 48 * time.Hour} {
		_, o := wall.Add(dd).In(loc).Zone()
		offs[o] = true
	}
	var cands []time.Time
	for o := range offs {
		cands = append(cands, wall.Add(-time.Duration(o)*time.Second))
	}
	sort.Slice(cands, func(i, j int) bool { return cands[i].Before(cands[j]) })
	for _, u := range cands {
		if wallOf(u).Equal(wall) {
			return u, true // the earliest: a repeat's first occurrence
		}
	}
	// A gap: the first instant whose local time is past wall.
	var lo, hi time.Time
	found := false
	for _, u := range cands {
		if wallOf(u).After(wall) {
			hi, found = u, true
			break
		}
	}
	if !found {
		return time.Time{}, false
	}
	found = false
	for _, u := range cands {
		if u.Before(hi) && wallOf(u).Before(wall) {
			lo, found = u, true
		}
	}
	if !found {
		return time.Time{}, false
	}
	for hi.Sub(lo) > time.Second {
		mid := lo.Add(hi.Sub(lo) / 2).Truncate(time.Second)
		if !mid.After(lo) {
			break
		}
		if wallOf(mid).Before(wall) {
			lo = mid
		} else {
			hi = mid
		}
	}
	return hi, true
}

// hcFirstWindow scans w's windows in time order from two local days before
// t's local date for twelve days and answers the first that keep accepts.
func hcFirstWindow(w Window, loc *time.Location, t time.Time, keep func(start, end time.Time) bool) (time.Time, time.Time, bool) {
	if len(w.Start) != 5 || w.Start[2] != ':' {
		return time.Time{}, time.Time{}, false
	}
	hh, err1 := strconv.Atoi(w.Start[:2])
	mm, err2 := strconv.Atoi(w.Start[3:])
	if err1 != nil || err2 != nil {
		return time.Time{}, time.Time{}, false
	}
	days := map[time.Weekday]bool{}
	for _, d := range w.Days {
		wd, ok := hcWeekday[d]
		if !ok {
			return time.Time{}, time.Time{}, false
		}
		days[wd] = true
	}
	lt := t.In(loc)
	base := time.Date(lt.Year(), lt.Month(), lt.Day()-2, 0, 0, 0, 0, time.UTC)
	for i := 0; i < 12; i++ {
		d := base.AddDate(0, 0, i)
		if !days[d.Weekday()] {
			continue
		}
		start, ok := hcLocalStart(d.Year(), d.Month(), d.Day(), hh, mm, loc)
		if !ok {
			return time.Time{}, time.Time{}, false
		}
		end := start.Add(time.Duration(w.Minutes) * time.Minute)
		if keep(start, end) {
			return start, end, true
		}
	}
	return time.Time{}, time.Time{}, false
}

// hcNextWindow is §21.11's window_next: the first window whose end is
// after now (the current one while now is inside it).
func hcNextWindow(w Window, loc *time.Location, now time.Time) (time.Time, time.Time, bool) {
	return hcFirstWindow(w, loc, now, func(_, end time.Time) bool { return end.After(now) })
}

// hcFirstStartingAfter: the first window that starts strictly after t (a
// reboot_window request's window, §21.4).
func hcFirstStartingAfter(w Window, loc *time.Location, t time.Time) (time.Time, time.Time, bool) {
	return hcFirstWindow(w, loc, t, func(start, _ time.Time) bool { return start.After(t) })
}

// hcWindowState: whether now is inside the settings' window in id's pinned
// zone, and whether a relayed request for id is pending (§20.2 check 3).
// No settings, no pinned zone or an unloadable one: neither (fail closed:
// without settings hostcare never reboots, §21.3). The caller holds hcMu.
func (s *Server) hcWindowState(hc *hostCareState, id string, now time.Time) (inside, request bool) {
	if hc.Settings == nil {
		return false, false
	}
	loc, ok := hcLoadZone(hc.PinnedTZ[id])
	if !ok {
		return false, false
	}
	w := hc.Settings.Window
	if start, _, ok := hcNextWindow(w, loc, now); ok && !start.After(now) {
		inside = true
	}
	if req, ok := s.hcRequests[id]; ok && !hcReportClosesRequest(s.hcStatus[id].Raw, req.ID) {
		switch req.Kind {
		case "reboot_now":
			request = now.Before(req.At.Add(hcRebootNowValid))
		case "reboot_window":
			_, end, ok := hcFirstStartingAfter(w, loc, req.At)
			request = ok && now.Before(end)
		}
	}
	return inside, request
}

// ── busy ──

// hcOpsRunningLocked: the Hub's running-ops copy is missing, stale (> 10
// min), ahead (> 5 min) or not empty. The caller holds hcMu.
func (s *Server) hcOpsRunningLocked(now time.Time) bool {
	return s.hcOps == nil || s.hcOps.opsFreshness(now) != "fresh" || len(s.hcOps.Ops) > 0
}

// hcBusyLocked is the answer's one cluster-wide bit: the Hub's ops, the
// operation lock (opLocked, probed by the caller), the DB-upgrade hold, a
// removal under way, or another node's window. id's own window never
// counts (the ledger ruling: §21.12 step 8's re-check right after a grant
// would postpone every reboot). The caller holds hcMu.
func (s *Server) hcBusyLocked(st *nodeadmState, id string, now time.Time, opLocked bool) bool {
	if opLocked || s.hcOpsRunningLocked(now) || st.dbHeld(now) != nil || len(st.Ops) > 0 {
		return true
	}
	for _, rec := range st.Nodes {
		if rec.Removed {
			return true
		}
	}
	for n := range st.Windows {
		if n != id {
			return true
		}
	}
	return false
}

// ── GET /node/v1/hostcare ──

// nodeHCAnswer is the node's answer (U4): its own data and one bit.
type nodeHCAnswer struct {
	V              int        `json:"v"`
	Enabled        bool       `json:"enabled"`
	Settings       *Settings  `json:"settings"`
	Request        *Request   `json:"request"`
	Off            *nodeHCOff `json:"off"`
	Busy           bool       `json:"busy"`
	NodeReady      bool       `json:"node_ready"`
	HostcareSHA256 agentSums  `json:"hostcare_sha256"`
}

type nodeHCOff struct {
	ID    string `json:"id"`
	Actor string `json:"actor"`
	At    string `json:"at"`
}

func (s *Server) handleNodeHostCareGet(w http.ResponseWriter, r *http.Request) error {
	st, err := s.load(r.Context())
	if err != nil {
		return errUnavailable
	}
	n, err := s.verifySignedNode(r, nil, st, true)
	if err != nil {
		return err
	}
	ans, err := s.nodeHostCareAnswer(r.Context(), n)
	if err != nil {
		return err
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, ans)
	return nil
}

// nodeHostCareAnswer builds n's answer; an off order it carries is marked
// read (persisted) before the answer goes out.
func (s *Server) nodeHostCareAnswer(ctx context.Context, n nodeIdentity) (*nodeHCAnswer, error) {
	ready := false
	if kn, err := s.getNode(ctx, n.ID); err == nil {
		ready = toClusterNode(kn).Ready
	}
	opLocked := !s.opMu.TryLock() // a probe, released at once
	if !opLocked {
		s.opMu.Unlock()
	}
	s.hcMu.Lock()
	defer s.hcMu.Unlock()
	st, err := s.load(ctx)
	if err != nil {
		return nil, err
	}
	if !st.identityHolds(n) {
		return nil, errUnsigned
	}
	now := s.now()
	hc := st.hostCare()
	ans := &nodeHCAnswer{V: 1, Enabled: s.hostCareOnLocked(hc, n.ID, now), Settings: hc.Settings,
		Busy: s.hcBusyLocked(st, n.ID, now, opLocked), NodeReady: ready,
		HostcareSHA256: agentSums{s.cfg.HostcareSHA256["amd64"], s.cfg.HostcareSHA256["arm64"]}}
	if req, ok := s.hcRequests[n.ID]; ok {
		ans.Request = &req
	}
	if o, ok := hc.Offs[n.ID]; ok && now.Sub(o.At) < hcOffKeep {
		ans.Off = &nodeHCOff{ID: o.ID, Actor: o.Actor, At: rfc3339(o.At)}
		if !o.Delivered {
			if err := s.mutate(ctx, func(st *nodeadmState) error {
				if !st.identityHolds(n) {
					return errUnsigned
				}
				hc := st.hostCare()
				if cur, ok := hc.Offs[n.ID]; ok && cur.ID == o.ID {
					cur.Delivered = true
					hc.Offs[n.ID] = cur
				}
				return nil
			}); err != nil {
				return nil, err
			}
			s.log.Info("host care: an off order read", "node", n.ID)
		}
	}
	return ans, nil
}

// ── POST /node/v1/hostcare/status ──

func (s *Server) handleNodeHostCareStatus(w http.ResponseWriter, r *http.Request) error {
	b, err := hcReadBody(r, "status")
	if err != nil {
		return err
	}
	st, err := s.load(r.Context())
	if err != nil {
		return errUnavailable
	}
	n, err := s.verifySignedNode(r, b, st, true)
	if err != nil {
		return err
	}
	if err := s.recordHostStatusFor(r.Context(), n, b); err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// ── POST /node/v1/hostcare/maintenance ──

// hcGrant is a granted (or repeated) host-care window.
type hcGrant struct {
	Until string `json:"until"`
	Solo  bool   `json:"solo"`
}

func (s *Server) handleNodeHostCareMaintenance(w http.ResponseWriter, r *http.Request) error {
	b, err := hcReadBody(r, "")
	if err != nil {
		return err
	}
	st, err := s.load(r.Context())
	if err != nil {
		return errUnavailable
	}
	n, err := s.verifySignedNode(r, b, st, true)
	if err != nil {
		return err
	}
	_, body, err := hcParseBody(b, "on")
	if err != nil {
		return err
	}
	on := body["on"]
	if on.kind != jBool {
		return hcAPIError(hcFault("bad_on"), "")
	}
	// Under the operation lock, like the admin route: two nodes asking in
	// the same minute are served one after the other, and the second sees
	// the first's window (another_window).
	s.opMu.Lock()
	moving := false
	defer func() {
		if !moving {
			s.opMu.Unlock()
		}
	}()
	ctx, cancel := s.fenced(context.WithoutCancel(r.Context()))
	defer cancel()
	if !on.b {
		if err := s.hostCareMaintOff(ctx, n); err != nil {
			return err
		}
		w.WriteHeader(http.StatusNoContent)
		return nil
	}
	g, moves, err := s.hostCareMaintOn(ctx, n)
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, g)
	if moves {
		moving = true
		go s.leaveNode(n.ID)
	}
	return nil
}

// hostCareConfirmBelow3 is the confirm the host-care route gives
// maintenanceOnFor. Ruling R8: the admin's opt-in to host care is the
// confirmation of a window that leaves fewer than 3 servers working, so a
// server of a 3-server cluster can be granted; last_server, quorum_lost and
// every other refusal still refuse. Set false to revert (confirm_needed).
const hostCareConfirmBelow3 = true

// hostCareMaintOn is §20.2's "Maintenance on", its checks in their order,
// then the window (solo, or maintenanceOnFor with confirm=true: ruling R8,
// the admin's opt-in to host care is the below-3-servers confirmation;
// last_server, quorum_lost, db_upgrade, being_removed and every other
// refusal still refuse), then the grant recorded. The caller
// holds opMu. moves: nodeadm runs on the node and leaves it after the
// answer (as the admin route).
func (s *Server) hostCareMaintOn(ctx context.Context, n nodeIdentity) (*hcGrant, bool, error) {
	id := n.ID
	now := s.now()
	cl, err := s.clusterNodes(ctx)
	if err != nil {
		return nil, false, err
	}
	repeat, why, err := s.hcMaintChecks(ctx, n, cl, now)
	if err != nil || repeat != nil {
		return repeat, false, err
	}
	// Check 8 in §20.2's order (R45 M1): db_upgrade and being_removed
	// before host care's server rule (quorum_lost); maintenanceOnFor and
	// hostCareSoloOn check both again under their own load / mutate.
	if err := s.refuseDBHeld(ctx, "maintenance window"); err != nil {
		return nil, false, hcFitPassed(err, id)
	}
	st, err := s.load(ctx)
	if err != nil {
		return nil, false, err
	}
	if rec := st.Nodes[id]; (rec != nil && rec.Removed) || st.Ops[id] != nil {
		return nil, false, hcFitPassed(errKind(http.StatusConflict, "being_removed", "%s is being removed: no maintenance", id), id)
	}
	if err := s.hcServersReady(ctx, cl, id); err != nil {
		return nil, false, hcFitPassed(err, id)
	}
	g := &hcGrant{}
	moves := false
	if len(cl) == 1 && cl[0].Name == id {
		until, err := s.hostCareSoloOn(ctx, id)
		if err != nil {
			return nil, false, hcFitPassed(err, id)
		}
		g.Until, g.Solo = rfc3339(until), true
	} else {
		ans, err := s.maintenanceOnFor(ctx, id, openerHostCare, hostCareConfirmBelow3)
		if err != nil {
			return nil, false, hcFitPassed(err, id)
		}
		g.Until, moves = ans.Until, ans.NodeadmMoves
	}
	if err := s.hcRecordGrant(ctx, n, why); err != nil {
		s.rollbackMaint(ctx, id)
		return nil, false, err
	}
	if g.Solo {
		s.log.Info("host care: a maintenance window granted", "node", id, "until", g.Until, "solo", true, "why", why)
	} else {
		// R8: the confirmation is the admin's host-care opt-in, never a person.
		s.log.Info("host care: a maintenance window granted", "node", id, "until", g.Until, "solo", false, "why", why,
			"confirmed", hcConfirmedBy)
	}
	return g, moves, nil
}

// hcConfirmedBy names a host-care grant's confirmation in its audit line.
const hcConfirmedBy = "hostcare opt-in"

// hcTextServerDown: R8's condition 2, host care's stricter server rule. A
// server counts as down when it isn't Ready or isn't an etcd member (its
// record removed or an etcd removal pending), so the text names neither.
const hcTextServerDown = "server %s isn't a working etcd member (Ready, not being removed): host care takes a server out only while every other server is one"

// hcServersReady is R8's condition 2: a server is taken out by host care
// only while EVERY other server is Ready and an etcd member (a server
// record neither removed nor with an etcd removal pending), stricter than
// the admin route's majority rule. No other server working at all is left
// to maintenanceOnFor's last_server. Agents: no check.
func (s *Server) hcServersReady(ctx context.Context, cl []clusterNode, id string) error {
	self := false
	for _, c := range cl {
		if c.Name == id {
			self = c.Role == "server"
		}
	}
	if !self {
		return nil
	}
	st, err := s.load(ctx)
	if err != nil {
		return err
	}
	var down []string
	working := 0
	for _, c := range cl {
		if c.Role != "server" || c.Name == id {
			continue
		}
		rec := st.Nodes[c.Name]
		member := rec == nil || (!rec.Removed && rec.EtcdPending == "")
		if c.Ready && member {
			working++
		} else {
			down = append(down, c.Name)
		}
	}
	if len(down) == 0 || working == 0 {
		return nil
	}
	return hcRefusal("quorum_lost", hcTextServerDown, down[0])
}

// hcMaintChecks runs checks 1–7 under hcMu: a refusal, or the node's own
// open host-care window (repeat), or the grant's why (window | request).
func (s *Server) hcMaintChecks(ctx context.Context, n nodeIdentity, cl []clusterNode, now time.Time) (*hcGrant, string, error) {
	id := n.ID
	s.hcMu.Lock()
	defer s.hcMu.Unlock()
	st, err := s.load(ctx)
	if err != nil {
		return nil, "", err
	}
	if !st.identityHolds(n) {
		return nil, "", errUnsigned
	}
	hc := st.hostCare()
	// 1. Off (P1), even while it holds an open window (P2).
	if !s.hostCareOnLocked(hc, id, now) {
		return nil, "", hcRefusal("hostcare_off", hcTextOff, id)
	}
	// 2. Its own open host-care window: that window, nothing else checked
	// or changed.
	w := st.Windows[id]
	if w != nil && w.Opener == openerHostCare && now.Before(w.Until) {
		return &hcGrant{Until: rfc3339(w.Until), Solo: w.Solo}, "", nil
	}
	// 3. The window in the pinned zone, or a pending relayed request.
	inside, request := s.hcWindowState(hc, id, now)
	if !inside && !request {
		return nil, "", hcRefusal("outside_window", hcTextOutside, id)
	}
	// 4. Once per 24 h (last_window_at, never the log).
	if hcCapped(hc, id, now) {
		return nil, "", hcRefusal("rate_limited", hcTextRate, id)
	}
	// 5. The Hub's operations.
	if s.hcOpsRunningLocked(now) {
		return nil, "", errKind(http.StatusConflict, "op_running", "%s", hcTextOps)
	}
	// 6. An admin's window on this node (or a host-care one past its end
	// that the round hasn't ended yet).
	if w != nil {
		return nil, "", hcRefusal("admin_window", hcTextAdmin, id)
	}
	// 7. One node at a time (this route's rule only; R8 condition 1):
	// another node holding a window (admin or host care), cordoned, or
	// with a node op under way (a drain-and-remove, a revoke: st.Ops, or a
	// removal not yet finished).
	var others []string
	for o := range st.Windows {
		if o != id {
			others = append(others, o)
		}
	}
	for _, c := range cl {
		if c.Name != id && c.Node != nil && c.Node.Spec.Unschedulable {
			others = append(others, c.Name)
		}
	}
	for o := range st.Ops {
		if o != id {
			others = append(others, o)
		}
	}
	for o, rec := range st.Nodes {
		if o != id && rec.Removed {
			others = append(others, o)
		}
	}
	if len(others) > 0 {
		sort.Strings(others)
		return nil, "", hcRefusal("another_window", hcTextAnother, others[0])
	}
	if inside {
		return nil, "window", nil
	}
	return nil, "request", nil
}

// hostCareSoloOn opens a single-node cluster's window: no drain and no
// quorum check, the DB-upgrade hold and a removal refused as the other
// route does, maintMax. The caller holds opMu.
func (s *Server) hostCareSoloOn(ctx context.Context, id string) (time.Time, error) {
	if err := s.refuseDBHeld(ctx, "maintenance window"); err != nil {
		return time.Time{}, err
	}
	now := s.now()
	until := now.Add(maintMax)
	err := s.mutate(ctx, func(st *nodeadmState) error {
		if rec := st.Nodes[id]; (rec != nil && rec.Removed) || st.Ops[id] != nil {
			return errKind(http.StatusConflict, "being_removed", "%s is being removed: no maintenance", id)
		}
		if st.Windows[id] != nil {
			return hcRefusal("admin_window", hcTextAdmin, id)
		}
		st.Windows[id] = &maintWindow{Since: now, Until: until, Opener: openerHostCare, Solo: true}
		st.Maintenance[id] = true
		return nil
	})
	return until, err
}

// hcRecordGrant records a window host care just opened: last_window_at
// and a log entry, once the identity and the node's on state still hold
// (else the caller ends the window again).
func (s *Server) hcRecordGrant(ctx context.Context, n nodeIdentity, why string) error {
	s.hcMu.Lock()
	defer s.hcMu.Unlock()
	return s.mutate(ctx, func(st *nodeadmState) error {
		if !st.identityHolds(n) {
			return errUnsigned
		}
		w := st.Windows[n.ID]
		if w == nil || w.Opener != openerHostCare {
			return errPlain(http.StatusConflict, "the maintenance window ended before it was granted: ask again")
		}
		hc := st.hostCare()
		if !s.hostCareOnLocked(hc, n.ID, s.now()) {
			return hcRefusal("hostcare_off", hcTextOff, n.ID)
		}
		hc.LastWindowAt[n.ID] = w.Since
		appendWindowLog(hc, windowEntry{Node: n.ID, OnAt: w.Since, Why: why})
		return nil
	})
}

// hostCareMaintOff ends n's window only when host care opened it (also
// for a node that is off); an admin window or none: nothing changes. The
// caller holds opMu.
func (s *Server) hostCareMaintOff(ctx context.Context, n nodeIdentity) error {
	st, err := s.load(ctx)
	if err != nil {
		return err
	}
	if !st.identityHolds(n) {
		return errUnsigned
	}
	if w := st.Windows[n.ID]; w == nil || w.Opener != openerHostCare {
		return nil
	}
	_, err = s.maintenanceEnd(ctx, n.ID, "off")
	return err
}

// ── POST /node/v1/hostcare/off ──

func (s *Server) handleNodeHostCareOff(w http.ResponseWriter, r *http.Request) error {
	b, err := hcReadBody(r, "")
	if err != nil {
		return err
	}
	st, err := s.load(r.Context())
	if err != nil {
		return errUnavailable
	}
	n, err := s.verifySignedNode(r, b, st, true)
	if err != nil {
		return err
	}
	if _, _, err := hcParseBody(b); err != nil { // exactly {}
		return err
	}
	if err := s.hostCareLocalOff(r.Context(), n); err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// hostCareLocalOff is a local off's notice: the node's report (so its
// metrics), its pinned zone and its relayed request dropped, audited as a
// local off. No off order, no last off, no window touched (nodeagent ended
// its own). A repeat changes nothing.
func (s *Server) hostCareLocalOff(ctx context.Context, n nodeIdentity) error {
	s.hcMu.Lock()
	defer s.hcMu.Unlock()
	st, err := s.load(ctx)
	if err != nil {
		return err
	}
	if !st.identityHolds(n) {
		return errUnsigned
	}
	_, rep := s.hcStatus[n.ID]
	_, req := s.hcRequests[n.ID]
	pinned := false
	if st.HostCare != nil {
		_, pinned = st.HostCare.PinnedTZ[n.ID]
	}
	if pinned {
		if err := s.mutate(ctx, func(st *nodeadmState) error {
			if !st.identityHolds(n) {
				return errUnsigned
			}
			if st.HostCare != nil {
				delete(st.HostCare.PinnedTZ, n.ID)
			}
			return nil
		}); err != nil {
			return err
		}
	}
	delete(s.hcStatus, n.ID)
	delete(s.hcRequests, n.ID)
	s.log.Info("host care: a local off", "node", n.ID, "dropped", rep || req || pinned)
	return nil
}
