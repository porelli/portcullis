package main

import (
	"context"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	k8stesting "k8s.io/client-go/testing"
)

// Ruling R8's conditions on the host-care route's confirm=true
// (hostCareConfirmBelow3): one node at a time, every other server Ready,
// the opt-in live at grant time, the audit line naming the opt-in.

func hcServers(n int) []nodeSpec {
	out := append([]nodeSpec{}, baseNodes...)
	for i := 4; i <= n; i++ {
		id := "n" + string(rune('0'+i))
		out = append(out, nodeSpec{id, "server", "home", "main", "10.215.0." + string(rune('0'+i)), nil, nil, true, false})
	}
	return out[:n]
}

func hcCordon(t *testing.T, h *harness, id string) {
	t.Helper()
	ctx := context.Background()
	nd, err := h.kube.CoreV1().Nodes().Get(ctx, id, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	nd.Spec.Unschedulable = true
	if _, err := h.kube.CoreV1().Nodes().Update(ctx, nd, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
}

func wantNothingGranted(t *testing.T, h *harness, id string) {
	t.Helper()
	st := h.state(t)
	if st.Windows[id] != nil || st.Maintenance[id] || len(st.hostCare().WindowLog) != 0 || !st.hostCare().LastWindowAt[id].IsZero() {
		t.Fatalf("a refused grant left state: windows %v, log %+v", st.Windows, st.hostCare().WindowLog)
	}
	if unschedulable(t, h, id) {
		t.Fatal("a refused grant left the node cordoned")
	}
}

// Condition 1: another node's window (admin or host care), cordon or node
// op refuses another_window.
func TestHostCareOneNodeAtATime(t *testing.T) {
	cases := []struct {
		name  string
		fault func(t *testing.T, h *harness)
	}{
		{"an admin window on n5", func(t *testing.T, h *harness) {
			h.putState(t, func(st *nodeadmState) {
				st.Windows["n5"] = &maintWindow{Since: hcNodeNow, Until: hcNodeNow.Add(maintMax), Opener: openerAdmin}
			})
		}},
		{"a host-care window on n5", func(t *testing.T, h *harness) {
			h.putState(t, func(st *nodeadmState) {
				st.Windows["n5"] = &maintWindow{Since: hcNodeNow, Until: hcNodeNow.Add(maintMax), Opener: openerHostCare}
			})
		}},
		{"n5 cordoned (draining)", func(t *testing.T, h *harness) { hcCordon(t, h, "n5") }},
		{"a revoke / drain-and-remove of n5 under way", func(t *testing.T, h *harness) {
			h.putState(t, func(st *nodeadmState) { st.Ops["n5"] = &revokeOp{Node: "n5", Role: "agent"} })
		}},
		{"n5's removal not finished", func(t *testing.T, h *harness) {
			h.putState(t, func(st *nodeadmState) { st.Nodes["n5"].Removed = true })
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h, n := hcNodeCluster(t)
			n["n4"].report(t, h, "UTC")
			c.fault(t, h)
			if text := wantRefusal(t, n["n4"].on(h), "another_window"); text != "node n5 is in maintenance: one node at a time" {
				t.Fatalf("text %q", text)
			}
			wantNothingGranted(t, h, "n4")
		})
	}
}

// Condition 1 under concurrency, on servers of a 5-server cluster: two
// requests at once, exactly one granted.
func TestHostCareTwoServersConcurrentOneGranted(t *testing.T) {
	h, n := hcNodeCluster(t, hcServers(5)...)
	n["n1"].report(t, h, "UTC")
	n["n2"].report(t, h, "UTC")
	var wg sync.WaitGroup
	var mu sync.Mutex
	res := map[string]*httptest.ResponseRecorder{}
	for _, id := range []string{"n1", "n2"} {
		wg.Add(1)
		go func(id string) {
			defer wg.Done()
			w := n[id].on(h)
			mu.Lock()
			res[id] = w
			mu.Unlock()
		}(id)
	}
	wg.Wait()
	granted := 0
	for _, w := range res {
		if w.Code == 200 {
			granted++
		} else {
			wantRefusal(t, w, "another_window")
		}
	}
	if granted != 1 || len(h.state(t).Windows) != 1 {
		t.Fatalf("%d granted, windows %v", granted, h.state(t).Windows)
	}
}

// Condition 2: on a server, every other server Ready (stricter than the
// admin route's majority).
func TestHostCareServerNeedsEveryOtherServerReady(t *testing.T) {
	for _, size := range []int{3, 5} {
		h, n := hcNodeCluster(t, hcServers(size)...)
		setReady(t, h, "n3", false)
		n["n1"].report(t, h, "UTC")
		text := wantRefusal(t, n["n1"].on(h), "quorum_lost")
		if text != "server n3 isn't a working etcd member (Ready, not being removed): host care takes a server out only while every other server is one" {
			t.Fatalf("%d servers: text %q", size, text)
		}
		wantNothingGranted(t, h, "n1")
		setReady(t, h, "n3", true)
		wantGrant(t, n["n1"].on(h), h.s.now().Add(maintMax), false)
	}
	// The admin route keeps its majority rule: 5 servers, one down, granted.
	h := newHarness(t, hcServers(5)...)
	setReady(t, h, "n3", false)
	if w := h.internal(clientHub, "POST", "/v1/nodes/n1/maintenance", map[string]any{"on": true, "confirm": false}); w.Code != 200 {
		t.Fatalf("admin route: %d %s", w.Code, w.Body)
	}
}

// R45 M1: check 8's order (§20.2) — db_upgrade and being_removed come
// before host care's server rule, so a held DB upgrade or a removal with
// a server down answers db_upgrade / being_removed, not quorum_lost.
func TestHostCareCheck8OrderBeforeServerRule(t *testing.T) {
	h, n := hcNodeCluster(t, hcServers(3)...)
	setReady(t, h, "n3", false)
	n["n1"].report(t, h, "UTC")
	h.putState(t, func(st *nodeadmState) {
		st.DBHold = &dbHold{Since: h.s.now().Add(-time.Minute), Until: h.s.now().Add(time.Hour)}
		st.Ops["n1"] = &revokeOp{Node: "n1", Role: "server"}
	})
	wantRefusal(t, n["n1"].on(h), "db_upgrade")
	wantNothingGranted(t, h, "n1")
	h.putState(t, func(st *nodeadmState) { st.DBHold = nil })
	wantRefusal(t, n["n1"].on(h), "being_removed")
	wantNothingGranted(t, h, "n1")
	h.putState(t, func(st *nodeadmState) { delete(st.Ops, "n1") })
	wantRefusal(t, n["n1"].on(h), "quorum_lost")
	wantNothingGranted(t, h, "n1")
}

// Condition 3: an off order that arrives after checks 1–7 (here during the
// cordon) refuses the grant under hcMu and rolls the window back.
func TestHostCareOffAtGrantTimeRefuses(t *testing.T) {
	h, n := hcNodeCluster(t)
	n["n4"].report(t, h, "UTC")
	var once sync.Once
	h.kube.PrependReactor("patch", "nodes", func(a k8stesting.Action) (bool, runtime.Object, error) {
		if a.(k8stesting.PatchAction).GetName() == "n4" {
			once.Do(func() {
				h.putState(t, func(st *nodeadmState) {
					st.hostCare().Offs["n4"] = offOrder{ID: "4d4d4d4d4d4d4d4d", Actor: "alice", At: h.s.now()}
				})
			})
		}
		return false, nil, nil
	})
	wantRefusal(t, n["n4"].on(h), "hostcare_off")
	wantNothingGranted(t, h, "n4")
}

// Condition 4: the audit line names the opt-in as the confirmation.
func TestHostCareGrantAuditNamesOptIn(t *testing.T) {
	h, n := hcNodeCluster(t)
	n["n1"].report(t, h, "UTC")
	wantGrant(t, n["n1"].on(h), h.s.now().Add(maintMax), false)
	var line string
	for _, l := range strings.Split(h.logs.String(), "\n") {
		if strings.Contains(l, "host care: a maintenance window granted") {
			line = l
		}
	}
	if !strings.Contains(line, `confirmed="hostcare opt-in"`) || strings.Contains(line, "alice") {
		t.Fatalf("audit line %q", line)
	}
}

// maintMax and the DB-upgrade hold apply to host-care grants (solo too).
func TestHostCareGrantMaintMaxAndDBHold(t *testing.T) {
	for _, solo := range []bool{false, true} {
		specs := []nodeSpec{baseNodes[0]}
		if !solo {
			specs = baseNodes
		}
		h, n := hcNodeCluster(t, specs...)
		n["n1"].report(t, h, "UTC")
		h.putState(t, func(st *nodeadmState) {
			st.DBHold = &dbHold{Since: h.s.now().Add(-time.Minute), Until: h.s.now().Add(time.Hour)}
		})
		wantRefusal(t, n["n1"].on(h), "db_upgrade")
		wantNothingGranted(t, h, "n1")
		h.putState(t, func(st *nodeadmState) { st.DBHold = nil })
		at := h.s.now()
		wantGrant(t, n["n1"].on(h), at.Add(maintMax), solo)
		if maintMax != 2*time.Hour {
			t.Fatalf("maintMax %v", maintMax)
		}
		h.setNow(at.Add(maintMax + time.Second))
		h.s.expireMaintenance(context.Background())
		if st := h.state(t); st.Windows["n1"] != nil || st.hostCare().WindowLog[0].OffAt == nil {
			t.Fatalf("solo=%v: the window outlived maintMax", solo)
		}
	}
}
