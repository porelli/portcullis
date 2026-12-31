package main

import (
	"context"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// Ruling R4: host care's per-node state is keyed by the node's name, so
// every path that deletes or replaces a node record drops it in the same
// mutation (persisted: pinned zone, off order, last off, last window
// start; memory: the stored report and the relayed request), keeping the
// window log (history). A node enrolled again under the name starts off
// and stays off until it reports.

const hcRmNode, hcRmMesh = "n4", "10.215.0.4"

// hcRmSeed gives hcRmNode a stored report (and so a pinned zone), a
// pending request, an off order, a last off, a last window start and a
// window-log entry.
func hcRmSeed(t *testing.T, h *harness) {
	t.Helper()
	report(t, h, hcRmNode, "UTC")
	h.s.hcMu.Lock()
	h.s.hcRequests[hcRmNode] = Request{V: 1, ID: "0123456789abcdef", Kind: "reboot", At: vecNow, Actor: "alice"}
	h.s.hcMu.Unlock()
	h.putState(t, func(st *nodeadmState) {
		hc := st.hostCare()
		hc.Offs[hcRmNode] = offOrder{ID: "fedcba9876543210", Actor: "alice", At: vecNow}
		hc.LastOff[hcRmNode] = offRecord{Actor: "alice", At: vecNow}
		hc.LastWindowAt[hcRmNode] = vecNow.Add(-time.Hour)
		hc.WindowLog = append(hc.WindowLog, windowEntry{Node: hcRmNode, OnAt: vecNow.Add(-time.Hour), Why: "window"})
	})
	hc := h.state(t).HostCare
	if hc == nil || hc.PinnedTZ[hcRmNode] != "UTC" || len(hc.Offs) == 0 || len(hc.LastOff) == 0 || len(hc.LastWindowAt) == 0 {
		t.Fatalf("seed: %+v", hc)
	}
}

// hcRmGone: nothing of hcRmNode's host-care state is left but its
// window-log entry; nodeadm's view says it is off.
func hcRmGone(t *testing.T, h *harness, when string) {
	t.Helper()
	hc := h.state(t).HostCare
	if hc == nil {
		t.Fatalf("%s: the host-care state went whole (the window log is kept)", when)
	}
	if _, ok := hc.PinnedTZ[hcRmNode]; ok {
		t.Fatalf("%s: pinned zone kept", when)
	}
	if _, ok := hc.Offs[hcRmNode]; ok {
		t.Fatalf("%s: off order kept", when)
	}
	if _, ok := hc.LastOff[hcRmNode]; ok {
		t.Fatalf("%s: last off kept", when)
	}
	if _, ok := hc.LastWindowAt[hcRmNode]; ok {
		t.Fatalf("%s: last window start kept", when)
	}
	kept := false
	for _, e := range hc.WindowLog {
		kept = kept || e.Node == hcRmNode
	}
	if !kept {
		t.Fatalf("%s: the window log lost the node's history", when)
	}
	h.s.hcMu.Lock()
	_, rep := h.s.hcStatus[hcRmNode]
	_, req := h.s.hcRequests[hcRmNode]
	h.s.hcMu.Unlock()
	if rep || req {
		t.Fatalf("%s: memory kept (report %v, request %v)", when, rep, req)
	}
	n := hcRmView(t, h)
	if n.Enabled || n.ReportedAt != nil || (n.Status != nil && string(n.Status) != "null") || n.Zone != nil || n.LastOff != nil {
		t.Fatalf("%s: GET shows %+v (status %s), want off with nothing", when, n, n.Status)
	}
}

// hcRmView: GET /v1/hostcare's entry for hcRmNode, its Node registered
// for the call only (a code for the name is refused while a Node exists).
func hcRmView(t *testing.T, h *harness) hcNodeView {
	t.Helper()
	ctx := context.Background()
	nodes := h.kube.CoreV1().Nodes()
	if _, err := nodes.Create(ctx, mkNode(nodeSpec{hcRmNode, "agent", "home", "main", hcRmMesh, nil, nil, true, false}), metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := nodes.Delete(ctx, hcRmNode, metav1.DeleteOptions{}); err != nil {
			t.Fatal(err)
		}
	}()
	return hcNodeOf(t, hcGet(t, h), hcRmNode)
}

func hcRmIssue(t *testing.T, h *harness) *joiner {
	t.Helper()
	return h.issue(t, hcRmNode, "agent", "home", "main", hcRmMesh)
}

func hcRmEnrol(t *testing.T, h *harness, j *joiner) {
	t.Helper()
	if w := h.enrol(t, j, ""); w.Code != 200 {
		t.Fatalf("enrol: %d %s", w.Code, w.Body)
	}
}

// hcRmCase: one removal path. prep runs before the seed; remove removes
// (or replaces) the record; reenrol enrols the name again (nil: remove
// already did); revoked: the name never enrols again.
type hcRmCase struct {
	name    string
	prep    func(t *testing.T, h *harness)
	remove  func(t *testing.T, h *harness)
	reenrol func(t *testing.T, h *harness)
	revoked bool
}

func hcRmCases() []hcRmCase {
	ctx := context.Background()
	addrs := &NodeAddresses{Mesh: hcRmMesh, LAN: []string{}, Public: []string{}}
	forget := func(revoked bool) func(t *testing.T, h *harness) {
		return func(t *testing.T, h *harness) {
			if err := h.s.forget(ctx, hcRmNode, addrs, revoked); err != nil {
				t.Fatal(err)
			}
		}
	}
	again := func(t *testing.T, h *harness) { hcRmEnrol(t, h, hcRmIssue(t, h)) }
	cs := []hcRmCase{
		{name: "cooperative removal (forget, as removeCooperative calls it)", remove: forget(false),
			reenrol: func(t *testing.T, h *harness) {
				// The removed record taken out by hand: dropRemoved has its own case.
				h.putState(t, func(st *nodeadmState) { delete(st.Nodes, hcRmNode) })
				again(t, h)
			}},
		{name: "revoke (forget revoked, as the revoke ops call it)", remove: forget(true), revoked: true},
		{name: "dropRemoved (a removed record leaving the document)",
			remove: func(t *testing.T, h *harness) {
				// Marked removed by hand, so only dropRemoved can clean.
				h.putState(t, func(st *nodeadmState) {
					st.Nodes[hcRmNode].Removed, st.Nodes[hcRmNode].Serial = true, ""
				})
				h.admit(t, "10.215.0.1")
				h.s.dropRemoved(ctx, h.state(t))
				if h.state(t).Nodes[hcRmNode] != nil {
					t.Fatal("dropRemoved kept the record")
				}
			},
			reenrol: again},
	}
	{
		var j *joiner
		cs = append(cs, hcRmCase{name: "a new code over a stale serial-less record (POST /v1/codes)",
			prep: func(t *testing.T, h *harness) {
				h.putState(t, func(st *nodeadmState) { st.Nodes[hcRmNode].Serial = "" })
			},
			remove: func(t *testing.T, h *harness) {
				j = hcRmIssue(t, h)
				if h.state(t).Nodes[hcRmNode] != nil {
					t.Fatal("the stale record was kept")
				}
			},
			reenrol: func(t *testing.T, h *harness) { hcRmEnrol(t, h, j) }})
	}
	{
		var j *joiner
		cs = append(cs, hcRmCase{name: "an enrolment replacing a record (enrol)",
			prep: func(t *testing.T, h *harness) {
				old := *h.state(t).Nodes[hcRmNode]
				h.putState(t, func(st *nodeadmState) { delete(st.Nodes, hcRmNode) })
				j = hcRmIssue(t, h)
				h.putState(t, func(st *nodeadmState) { st.Nodes[hcRmNode] = &old })
			},
			remove: func(t *testing.T, h *harness) { hcRmEnrol(t, h, j) }})
	}
	{
		var j *joiner
		cs = append(cs, hcRmCase{name: "an enrolment whose signing fails (enrol's record delete)",
			prep: func(t *testing.T, h *harness) {
				h.putState(t, func(st *nodeadmState) { delete(st.Nodes, hcRmNode) })
				j = hcRmIssue(t, h)
			},
			remove: func(t *testing.T, h *harness) {
				h.enroll.mu.Lock()
				h.enroll.fail = errors.New("vault sealed")
				h.enroll.mu.Unlock()
				if w := h.enrol(t, j, ""); w.Code/100 == 2 {
					t.Fatalf("an enrolment with the signing failing passed: %d", w.Code)
				}
				h.enroll.mu.Lock()
				h.enroll.fail = nil
				h.enroll.mu.Unlock()
				if h.state(t).Nodes[hcRmNode] != nil {
					t.Fatal("the failed enrolment's record was kept")
				}
			},
			reenrol: again})
	}
	return cs
}

// TestHostCareNodeRemovalDropsState: every node-removal path, then the
// name enrolled again: off with nothing until the new node reports.
func TestHostCareNodeRemovalDropsState(t *testing.T) {
	for _, c := range hcRmCases() {
		t.Run(c.name, func(t *testing.T) {
			h := newHarness(t)
			hcRmEnrol(t, h, hcRmIssue(t, h))
			if c.prep != nil {
				c.prep(t, h)
			}
			hcRmSeed(t, h)
			c.remove(t, h)
			hcRmGone(t, h, "after the removal")
			if c.revoked {
				return // a revoked name never enrols again
			}
			if c.reenrol != nil {
				c.reenrol(t, h)
			}
			if h.state(t).Nodes[hcRmNode] == nil {
				t.Fatal("not enrolled again")
			}
			hcRmGone(t, h, "after enrolling again")
			// Off until the new node reports; then on.
			report(t, h, hcRmNode, "UTC")
			if n := hcRmView(t, h); !n.Enabled || n.Zone == nil || *n.Zone != "UTC" || n.LastOff != nil {
				t.Fatalf("after its report: %+v", n)
			}
		})
	}
}

// TestHostCareOversize400TooLarge (Ruling R5, §20.2): an oversize body on
// a route reading a §21 document is the reader's too_large, 400, never
// readBody's bare 413.
func TestHostCareOversize400TooLarge(t *testing.T) {
	h := newHarness(t)
	var ops []byte
	for _, c := range hcDocCases(t, "running_ops_vectors.json") {
		if c.Name == "parse: 65537 bytes" {
			ops = hcDocBytes(t, c.Doc)
		}
	}
	if len(ops) != maxBody+1 {
		t.Fatalf("the vector case: %d bytes", len(ops))
	}
	big := []byte(`{"settings":"` + strings.Repeat("a", maxBody) + `"}`)
	for _, c := range []struct {
		method, path string
		body         []byte
	}{
		{"PUT", "/v1/hostcare/running-ops", ops},
		{"PUT", "/v1/hostcare", big},
		{"POST", "/v1/hostcare/off", big},
		{"POST", "/v1/hostcare/requests", big},
	} {
		t.Run(c.path, func(t *testing.T) {
			wantErr(t, h.do(h.s.InternalHandler(), clientHub, c.method, c.path, c.body, nil), 400, "too_large")
		})
	}
}

// failingCollector makes the registry's gather fail.
type failingCollector struct{}

var failingDesc = prometheus.NewDesc("portcullis_test_failing", "A gather that fails.", nil, nil)

func (failingCollector) Describe(ch chan<- *prometheus.Desc) { ch <- failingDesc }
func (failingCollector) Collect(ch chan<- prometheus.Metric) {
	ch <- prometheus.NewInvalidMetric(failingDesc, errors.New("broken"))
}

// TestHostMetricsOnlyOn200 (Ruling R6): the host families are appended
// to promhttp's 200 answer only, and nothing at all when there's no host
// text.
func TestHostMetricsOnlyOn200(t *testing.T) {
	scrapeOf := func(m *Metrics) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		m.Handler().ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
		return rec
	}
	h := newHarness(t)
	report(t, h, "n1", "UTC")
	host := string(h.s.hostMetricsText())
	if host == "" {
		t.Fatal("no host text")
	}
	if rec := scrapeOf(h.s.metrics); rec.Code != 200 || !strings.HasSuffix(rec.Body.String(), host) {
		t.Fatalf("a 200 scrape: %d\n%s", rec.Code, rec.Body)
	}
	// A failed gather: promhttp's 500 error text alone.
	if err := h.s.metrics.reg.Register(failingCollector{}); err != nil {
		t.Fatal(err)
	}
	if rec := scrapeOf(h.s.metrics); rec.Code != 500 || strings.Contains(rec.Body.String(), "portcullis_host_") {
		t.Fatalf("a failed gather: %d\n%s", rec.Code, rec.Body)
	}
	// No host text: exactly the plain-text exposition of the registry.
	m := newMetrics()
	m.now = func() time.Time { return vecNow } // the snapshot age stays put
	m.host = func() []byte { return []byte("") }
	got := scrapeOf(m).Body.String()
	m.host = func() []byte { return []byte("x") }
	with := scrapeOf(m).Body.String()
	if got+"x" != with || strings.HasSuffix(got, "x") {
		t.Fatalf("empty host text:\n%q\nwith one byte:\n%q", got, with)
	}
}
