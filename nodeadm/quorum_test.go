package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

// quorumRig: revokeHarness's n2 revoke with every "apply" restart owing
// owe "no" answers from the restarted server, and the restarts and mesh
// cuts marked in the quorum log.
func quorumRig(t *testing.T, owe int) *harness {
	h := revokeHarness(t, 0, time.Second)
	prev := h.agents.onRotate
	h.agents.onRotate = func(id, step, tok string) {
		if prev != nil {
			prev(id, step, tok)
		}
		if step == "apply" {
			h.quorum.mark("restart:" + id)
			h.quorum.owe(meshOf(id)+":6443", owe)
		}
	}
	h.agents.onMeshRevoke = func(id string) { h.quorum.mark("cut:" + id) }
	return h
}

func finishRevoke(t *testing.T, h *harness, id string) {
	t.Helper()
	h.internal(clientHub, "DELETE", "/v1/nodes/"+id+"?mode=revoke", nil)
	deadline := time.Now().Add(15 * time.Second)
	for h.state(t).Ops[id] != nil && time.Now().Before(deadline) {
		h.s.resumeOps(context.Background())
		time.Sleep(20 * time.Millisecond)
	}
	if op := h.state(t).Ops[id]; op != nil {
		t.Fatalf("the revoke didn't finish: %+v", op)
	}
}

// okAfter: the index of the first ok:<srv> after index i, or -1.
func okAfter(ev []string, i int, srv string) int {
	for j := i + 1; j < len(ev); j++ {
		if ev[j] == "ok:"+srv {
			return j
		}
	}
	return -1
}

// TestRevokeRestartWaitsForQuorum (Task 33b ruling A): restart N+1 comes
// only once the server restarted by N answers /readyz/etcd again.
func TestRevokeRestartWaitsForQuorum(t *testing.T) {
	h := quorumRig(t, 3)
	finishRevoke(t, h, "n2")
	ev := h.quorum.events()
	r1, r3 := slices.Index(ev, "restart:n1"), slices.Index(ev, "restart:n3")
	if r1 < 0 || r3 < 0 || r3 < r1 {
		t.Fatalf("restarts not in order: %v", ev)
	}
	ok1 := okAfter(ev, r1, "10.215.0.1:6443")
	if ok1 < 0 || ok1 > r3 {
		t.Fatalf("n3 restarted before n1's etcd answered ready again: %v", ev)
	}
	if n := strings.Count(strings.Join(ev[r1:ok1], " "), "no:10.215.0.1:6443"); n != 3 {
		t.Fatalf("n1's 3 'no' answers before n3's restart: %d (%v)", n, ev)
	}
}

// TestRevokeCutWaitsForQuorum: the mesh cut comes only once the last
// restarted server answers ready again.
func TestRevokeCutWaitsForQuorum(t *testing.T) {
	h := quorumRig(t, 3)
	finishRevoke(t, h, "n2")
	ev := h.quorum.events()
	r3 := slices.Index(ev, "restart:n3")
	cut := slices.IndexFunc(ev, func(e string) bool { return strings.HasPrefix(e, "cut:") })
	if r3 < 0 || cut < 0 || cut < r3 {
		t.Fatalf("no cut after the last restart: %v", ev)
	}
	if ok3 := okAfter(ev, r3, "10.215.0.3:6443"); ok3 < 0 || ok3 > cut {
		t.Fatalf("the cut came before n3's etcd answered ready again: %v", ev)
	}
	if op := h.state(t); op.Ops["n2"] != nil {
		t.Fatalf("op left")
	}
	if strings.Contains(h.logs.String(), "mesh cut forced") {
		t.Fatal("a forced cut logged without the cap")
	}
}

// TestRevokeCapForcesCut: a Ready survivor's etcd never answers — no
// restart, no cut before revokeMeshMax; at it the cut is made anyway,
// logged as an ERROR and recorded on the op (mesh_cut_forced). A Ready
// server that doesn't answer still holds the restarts (final review I2
// ruling: every Ready survivor must answer), and the revoke goes on and
// finishes once it does.
func TestRevokeCapForcesCut(t *testing.T) {
	h := quorumRig(t, 0)
	h.s.timing.Quorum = 50 * time.Millisecond
	h.quorum.mu.Lock()
	h.quorum.down = map[string]bool{"10.215.0.3:6443": true}
	h.quorum.mu.Unlock()
	h.internal(clientHub, "DELETE", "/v1/nodes/n2?mode=revoke", nil)
	if op := h.state(t).Ops["n2"]; op == nil || op.MeshCut || len(op.Applied) != 0 {
		t.Fatalf("op %+v: want no restart and no cut while n3's etcd isn't ready", op)
	}
	if n := len(h.agents.revokesSent()); n != 0 {
		t.Fatalf("%d mesh cuts before the cap", n)
	}
	h.setNow(vecNow.Add(revokeMeshMax - time.Second))
	<-h.s.driveOp("n2")
	if n := len(h.agents.revokesSent()); n != 0 {
		t.Fatalf("%d mesh cuts a second before the cap", n)
	}
	h.setNow(vecNow.Add(revokeMeshMax))
	<-h.s.driveOp("n2")
	op := h.state(t).Ops["n2"]
	if op == nil || !op.MeshCut || !strings.Contains(op.MeshCutForced, "n3:") || len(op.Applied) != 0 {
		t.Fatalf("op %+v: want the cut forced at the cap, naming n3, no restart", op)
	}
	if n := len(h.agents.revokesSent()); n < 3 {
		t.Fatalf("%d mesh cuts: want every survivor", n)
	}
	if l := h.logs.String(); !strings.Contains(l, "level=ERROR") || !strings.Contains(l, "mesh cut forced at revokeMeshMax") {
		t.Fatal("the forced cut isn't logged as an ERROR")
	}
	// n3's etcd answers again: the restarts, node_deleted, etcd_removed
	// and the second rotation follow, the op finishes.
	h.quorum.mu.Lock()
	h.quorum.down = nil
	h.quorum.mu.Unlock()
	finishOp(t, h, "n2")
	if len(h.agents.etcdRm) != 1 {
		t.Fatalf("etcd remove-member calls %v: want the revoked member removed once", h.agents.etcdRm)
	}
}

// finishOp drives an existing op until it is done (15 s at most).
func finishOp(t *testing.T, h *harness, id string) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for h.state(t).Ops[id] != nil && time.Now().Before(deadline) {
		h.s.resumeOps(context.Background())
		time.Sleep(20 * time.Millisecond)
	}
	if op := h.state(t).Ops[id]; op != nil {
		t.Fatalf("the revoke didn't finish: %+v", op)
	}
}

// fiveServers: revokeHarness's cluster with two more servers, n5 and n6
// (five etcd members: one down survivor leaves quorum), n6 NotReady with
// its etcd not answering.
func fiveServers(t *testing.T) *harness {
	agent := nodeSpec{"n4", "agent", "cloud", "edge", "10.215.0.4", nil, nil, true, false}
	n2 := nodeSpec{"n2", "server", "home", "main", "10.215.0.2", []string{"192.0.2.12"}, nil, false, false}
	n5 := nodeSpec{"n5", "server", "home", "main", "10.215.0.5", []string{"192.0.2.15"}, nil, true, false}
	n6 := nodeSpec{"n6", "server", "home", "main", "10.215.0.6", []string{"192.0.2.16"}, nil, false, false}
	h := newHarness(t, baseNodes[0], n2, baseNodes[2], agent, n5, n6)
	h.agents.onRotate = h.bootFollows
	h.s.timing.Fence, h.s.timing.Detach, h.s.timing.Cutoff = 0, time.Second, 300*time.Millisecond
	h.s.timing.Quorum = 50 * time.Millisecond
	h.s.cutOffCheck = nil
	h.agents.mu.Lock()
	h.agents.meshState = true
	h.agents.mu.Unlock()
	putLease(t, h, "n2", time.Now().Add(-10*time.Minute))
	h.putState(t, func(st *nodeadmState) {
		st.NodeNet = map[string]*nodeNet{}
		for i, n := range []string{"n1", "n2", "n3", "n4", "n5", "n6"} {
			role := "server"
			if n == "n4" {
				role = "agent"
			}
			st.Nodes[n] = &nodeRecord{Role: role, MeshIP: "10.215.0." + n[1:], Mesh: MeshReport{Pub: "key-" + n}}
			st.NodeNet[n] = &nodeNet{PodCIDR: "10.42." + string(rune('1'+i)) + ".0/24"}
		}
		st.Nodes["n2"].Serial = "12:34"
	})
	h.quorum.mu.Lock()
	h.quorum.down = map[string]bool{"10.215.0.6:6443": true}
	h.quorum.mu.Unlock()
	return h
}

// TestRevokeOneSurvivorDownDeferred (final review I2 ruling: gate on the
// Ready survivors plus quorum): one surviving server down (NotReady, its
// etcd silent) doesn't hold the revoke — the Ready survivors are restarted
// (each gated on every Ready survivor's /readyz/etcd), the cut isn't
// forced, the Node is deleted, the etcd member removed and the token
// rotated again; only n6's restart waits, at applied2, and the op and the
// snapshot say it is deferred and why. Once n6 is back the op finishes.
func TestRevokeOneSurvivorDownDeferred(t *testing.T) {
	h := fiveServers(t)
	h.internal(clientHub, "DELETE", "/v1/nodes/n2?mode=revoke", nil)
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if op := h.state(t).Ops["n2"]; op == nil || op.Step == "server_rotated2" {
			break
		}
		h.s.resumeOps(context.Background())
		time.Sleep(20 * time.Millisecond)
	}
	op := h.state(t).Ops["n2"]
	if op == nil || op.Step != "server_rotated2" {
		t.Fatalf("op %+v: want it past etcd_removed and server_rotated2, waiting at applied2 for n6", op)
	}
	if !slices.Equal(op.Applied, []string{"n1", "n3", "n5"}) || !op.MeshCut || op.MeshCutForced != "" {
		t.Fatalf("applied %v, cut %v, forced %q: want the Ready survivors restarted, the cut not forced", op.Applied, op.MeshCut, op.MeshCutForced)
	}
	if len(h.agents.etcdRm) != 1 {
		t.Fatalf("etcd remove-member calls %v", h.agents.etcdRm)
	}
	if !slices.ContainsFunc(op.QuorumDeferred, func(d string) bool { return strings.HasPrefix(d, "n6: ") && strings.Contains(d, "NotReady") }) {
		t.Fatalf("quorum_deferred %v: want n6 named, NotReady", op.QuorumDeferred)
	}
	for _, e := range h.quorum.events() {
		if e == "no:10.215.0.6:6443" {
			t.Fatal("the gate asked n6, a NotReady survivor")
		}
	}
	snap, err := h.s.snapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(snap.Errors, func(e string) bool {
		return strings.Contains(e, "revocation of n2") && strings.Contains(e, "n6") && strings.Contains(e, "deferred")
	}) {
		t.Fatalf("snapshot errors %v: want n6's deferral named", snap.Errors)
	}
	h.setReady(t, "n6", true)
	h.quorum.mu.Lock()
	h.quorum.down = nil
	h.quorum.mu.Unlock()
	finishOp(t, h, "n2")
}

// TestWaitQuorumOnlyPositive: an error, a missing mesh address, no
// survivor or no probe is never ready.
func TestWaitQuorumOnlyPositive(t *testing.T) {
	h := newHarness(t)
	h.s.timing.Poll = time.Millisecond
	ctx := context.Background()
	ok := []clusterNode{{Name: "n1", Mesh: "10.215.0.1"}}
	if err := h.s.waitQuorum(ctx, "x", ok, 0); err != nil {
		t.Fatalf("ready: %v", err)
	}
	for name, sv := range map[string][]clusterNode{"none": nil, "no mesh": {{Name: "n1"}}} {
		var qe *quorumWaitError
		if err := h.s.waitQuorum(ctx, "x", sv, 0); !errors.As(err, &qe) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	h.quorum.down = map[string]bool{"10.215.0.1:6443": true}
	if err := h.s.waitQuorum(ctx, "x", ok, 20*time.Millisecond); err == nil {
		t.Fatal("a server that doesn't answer counted as ready")
	}
	h.s.quorum = nil
	if err := h.s.waitQuorum(ctx, "x", ok, 0); err == nil {
		t.Fatal("no probe counted as ready")
	}
}

// TestEnsureMeshCutRefusesWithoutQuorum: due (past the token apply) and
// within the cap, with a survivor's etcd not ready, the cut is neither
// made nor passed over: the wait's error (the op retries).
func TestEnsureMeshCutRefusesWithoutQuorum(t *testing.T) {
	h := quorumRig(t, 0)
	h.s.timing.Quorum = 20 * time.Millisecond
	h.quorum.down = map[string]bool{"10.215.0.1:6443": true}
	op := &revokeOp{Node: "n2", Role: "server", Mesh: "10.215.0.2", Step: "applied", Started: vecNow, PodCIDR: "10.42.2.0/24"}
	h.putState(t, func(st *nodeadmState) { st.Ops = map[string]*revokeOp{"n2": op} })
	var qe *quorumWaitError
	if err := h.s.ensureMeshCut(context.Background(), op); !errors.As(err, &qe) {
		t.Fatalf("ensureMeshCut without quorum: %v (want the wait's error)", err)
	}
	if op.MeshCut || len(h.agents.revokesSent()) != 0 {
		t.Fatal("the cut was made or recorded without quorum, within the cap")
	}
	h.quorum.down = nil
	if err := h.s.ensureMeshCut(context.Background(), op); err != nil || !op.MeshCut || op.MeshCutForced != "" {
		t.Fatalf("with quorum: %v, cut %v, forced %q", err, op.MeshCut, op.MeshCutForced)
	}
}

// failLoad: the state unreadable while fail is set (an API error).
type failLoad struct {
	Store
	fail bool
}

func (f *failLoad) Load(ctx context.Context) (*nodeadmState, string, error) {
	if f.fail {
		return nil, "", &stateReadError{err: errors.New("reading the Secret nodeadm-state: the API server answered 503 ServiceUnavailable")}
	}
	return f.Store.Load(ctx)
}

// TestJoinAPIErrorIs503 (Task 33b ruling; VM run 46531497723): a join
// nodeadm can't check — its state unreadable, its CA not loaded — answers
// 503 kind unavailable and releases nothing; once it can, the same node
// joins.
func TestJoinAPIErrorIs503(t *testing.T) {
	h := newHarness(t)
	j := h.issue(t, "n4", "agent", "cloud", "main", "10.215.0.4")
	h.enrol(t, j, "")
	h.syncParams(t)
	h.noAutoAdmit = true
	fl := &failLoad{Store: h.s.store, fail: true}
	h.s.store = fl
	w := h.join(t, j, nearRTT)
	if w.Code != 503 || !strings.Contains(w.Body.String(), `"kind":"unavailable"`) || strings.Contains(w.Body.String(), "K10") {
		t.Fatalf("join with the state unreadable: %d %s", w.Code, w.Body)
	}
	fl.fail = false
	if r := h.state(t).Nodes["n4"]; r == nil || r.Releases != 0 {
		t.Fatalf("material released while nodeadm couldn't check: %+v", r)
	}
	// nodeadm's CA not loaded: 503 too, not "unsigned".
	pool := h.s.pki
	h.s.pki = &pkiState{}
	if w := h.join(t, j, nearRTT); w.Code != 503 {
		t.Fatalf("join with no CA loaded: %d %s", w.Code, w.Body)
	}
	h.s.pki = pool
	if w := h.join(t, j, nearRTT); w.Code != 200 {
		t.Fatalf("join once nodeadm can check: %d %s", w.Code, w.Body)
	}
}

// TestJoinBadSignatureStill403: a real mismatch stays 403 "not signed",
// never the retryable 503.
func TestJoinBadSignatureStill403(t *testing.T) {
	h := newHarness(t)
	j := h.issue(t, "n4", "agent", "cloud", "main", "10.215.0.4")
	h.enrol(t, j, "")
	j.key, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	w := h.join(t, j, nearRTT)
	if w.Code != 403 || strings.Contains(w.Body.String(), "unavailable") || !strings.Contains(w.Body.String(), textUnsigned) {
		t.Fatalf("a join signed by another key: %d %s", w.Code, w.Body)
	}
}

// clockProbe: never ready; each ask moves the harness clock on by step.
type clockProbe struct {
	h    *harness
	step time.Duration
	n    int
}

func (p *clockProbe) EtcdReady(context.Context, string) error {
	p.n++
	p.h.setNow(p.h.now.Load().(time.Time).Add(p.step))
	return errors.New("its /readyz/etcd doesn't answer ok")
}

// TestWaitQuorumServerClock (final review M7): the wait's deadline is the
// server's clock (s.now(), as quorumBudget's): with the clock past the
// budget after the first ask, it ends after that round, whatever the
// wall clock says.
func TestWaitQuorumServerClock(t *testing.T) {
	h := newHarness(t)
	h.s.timing.Poll = time.Millisecond
	p := &clockProbe{h: h, step: 2 * time.Hour}
	h.s.quorum = p
	t0 := time.Now()
	var qe *quorumWaitError
	if err := h.s.waitQuorum(context.Background(), "x", []clusterNode{{Name: "n1", Mesh: "10.215.0.1"}}, time.Hour); !errors.As(err, &qe) {
		t.Fatalf("waitQuorum: %v", err)
	}
	if p.n != 1 || time.Since(t0) > time.Second {
		t.Fatalf("%d asks, %s: want one round, the server clock past the budget", p.n, time.Since(t0))
	}
}
