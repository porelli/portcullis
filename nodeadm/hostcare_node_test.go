package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"os"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"
)

// The node's own host-care routes (contract §20.2 "NEW (host care)",
// public routes): the signed GET /node/v1/hostcare, the status post, the
// maintenance request (window, once per 24 h, one node at a time, solo
// clusters, the window log, an admin's takeover), the local off and the
// hostcare binary download; §21.11's window maths on window_vectors.json.

// hcNodeNow: a Wednesday 02:00Z, inside hcDailySettings' window.
var hcNodeNow = time.Date(2026, 11, 18, 2, 0, 0, 0, time.UTC)

var hcAgents = []nodeSpec{
	{"n4", "agent", "cloud", "main", "10.215.0.4", nil, nil, true, false},
	{"n5", "agent", "cloud", "main", "10.215.0.5", nil, nil, true, false},
}

// hcNode is a node's signing identity in the harness.
type hcNode struct {
	id string
	c  *x509.Certificate
	k  *ecdsa.PrivateKey
}

// hcEnrolNode records id as enrolled by nodeadm with a fresh certificate.
func hcEnrolNode(t testing.TB, h *harness, id, role string) hcNode {
	t.Helper()
	c, k := h.ca.client(id + "." + clusterDomain)
	h.putState(t, func(st *nodeadmState) {
		st.Nodes[id] = &nodeRecord{Role: role, Site: "main", MeshIP: meshOf(id), Serial: certSerial(c), JoinedAt: ptr(vecNow), Labelled: true}
	})
	return hcNode{id, c, k}
}

func (n hcNode) ident() nodeIdentity { return nodeIdentity{ID: n.id, Serial: certSerial(n.c)} }

func (n hcNode) call(h *harness, method, path string, body []byte) *httptest.ResponseRecorder {
	return h.public(method, path, body, signedHeadersM(n.c, n.k, n.id, method, path, body, h.s.now()))
}

func (n hcNode) get(t *testing.T, h *harness) map[string]any {
	t.Helper()
	w := n.call(h, "GET", "/node/v1/hostcare", nil)
	if w.Code != 200 {
		t.Fatalf("%s GET: %d %s", n.id, w.Code, w.Body)
	}
	var a map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &a); err != nil {
		t.Fatal(err)
	}
	return a
}

func (n hcNode) status(t testing.TB, h *harness, tz string) *httptest.ResponseRecorder {
	return n.call(h, "POST", "/node/v1/hostcare/status", hcStatusDoc(t, n.id, tz))
}

func (n hcNode) report(t *testing.T, h *harness, tz string) {
	t.Helper()
	if w := n.status(t, h, tz); w.Code != 204 {
		t.Fatalf("%s status: %d %s", n.id, w.Code, w.Body)
	}
}

func (n hcNode) on(h *harness) *httptest.ResponseRecorder {
	return n.call(h, "POST", "/node/v1/hostcare/maintenance", []byte(`{"on":true}`))
}

func (n hcNode) off(h *harness) *httptest.ResponseRecorder {
	return n.call(h, "POST", "/node/v1/hostcare/maintenance", []byte(`{"on":false}`))
}

func (n hcNode) localOff(h *harness, body string) *httptest.ResponseRecorder {
	return n.call(h, "POST", "/node/v1/hostcare/off", []byte(body))
}

// hcDailySettings: every day, 00:00 for 6 h (in the node's zone).
func hcDailySettings(seq uint64) map[string]any {
	return map[string]any{"v": 1, "seq": seq, "mode": "A",
		"window":     map[string]any{"days": []string{"mon", "tue", "wed", "thu", "fri", "sat", "sun"}, "start": "00:00", "minutes": 360},
		"grace_days": 14, "updates": "security", "written_at": "2026-11-17T09:00:00Z", "actor": "alice"}
}

func hcPutSettings(t *testing.T, h *harness, set map[string]any) {
	t.Helper()
	if w := hcPut(h, map[string]any{"settings": set}); w.Code != 204 {
		t.Fatalf("PUT /v1/hostcare: %d %s", w.Code, w.Body)
	}
}

// hcFreshOps: the Hub's running ops, empty, written now.
func hcFreshOps(t *testing.T, h *harness) {
	t.Helper()
	w := h.internal(clientHub, "PUT", "/v1/hostcare/running-ops", map[string]any{"v": 1, "written_at": rfc3339(h.s.now()), "ops": []any{}})
	if w.Code != 204 {
		t.Fatalf("running ops: %d %s", w.Code, w.Body)
	}
}

// hcNodeCluster: n1–n3 servers and the agents n4, n5 (no quorum check on
// an agent), every node enrolled, the daily settings and fresh Hub ops,
// at hcNodeNow. No node has reported yet.
func hcNodeCluster(t *testing.T, specs ...nodeSpec) (*harness, map[string]hcNode) {
	t.Helper()
	if len(specs) == 0 {
		specs = append(append([]nodeSpec{}, baseNodes...), hcAgents...)
	}
	h := newHarness(t, specs...)
	h.setNow(hcNodeNow)
	ids := map[string]hcNode{}
	for _, sp := range specs {
		ids[sp.name] = hcEnrolNode(t, h, sp.name, sp.role)
	}
	hcPutSettings(t, h, hcDailySettings(1))
	hcFreshOps(t, h)
	return h, ids
}

func wantGrant(t *testing.T, w *httptest.ResponseRecorder, until time.Time, solo bool) {
	t.Helper()
	if w.Code != 200 {
		t.Fatalf("maintenance on: %d %s", w.Code, w.Body)
	}
	want := fmt.Sprintf(`{"until":%q,"solo":%v}`, rfc3339(until), solo)
	if !jsonEqual(w.Body.Bytes(), []byte(want)) {
		t.Fatalf("answer %s, want %s", w.Body, want)
	}
}

// wantRefusal: 409 {error, kind}, the error ≤ 200 characters (§21.7 why).
func wantRefusal(t *testing.T, w *httptest.ResponseRecorder, kind string) string {
	t.Helper()
	wantErr(t, w, 409, kind)
	var e map[string]string
	json.Unmarshal(w.Body.Bytes(), &e)
	if n := utf8.RuneCountInString(e["error"]); n > 200 {
		t.Fatalf("refusal text %d characters: %s", n, e["error"])
	}
	return e["error"]
}

func hcWindowOf(t *testing.T, h *harness, id string) *maintWindow {
	t.Helper()
	return h.state(t).Windows[id]
}

func hcLog(t *testing.T, h *harness) []windowEntry {
	t.Helper()
	return h.state(t).hostCare().WindowLog
}

// ── GET /node/v1/hostcare ──

func TestNodeGetOwnSettings(t *testing.T) {
	h, n := hcNodeCluster(t)
	n["n4"].report(t, h, "UTC")
	a := n["n4"].get(t, h)
	var set map[string]any
	b, _ := json.Marshal(hcDailySettings(1))
	json.Unmarshal(b, &set)
	if a["v"] != 1.0 || a["enabled"] != true || !reflect.DeepEqual(a["settings"], set) || a["request"] != nil || a["off"] != nil ||
		a["busy"] != false || a["node_ready"] != true {
		t.Fatalf("answer %v", a)
	}
	sums := map[string]any{"amd64": h.s.cfg.HostcareSHA256["amd64"], "arm64": h.s.cfg.HostcareSHA256["arm64"]}
	if !reflect.DeepEqual(a["hostcare_sha256"], sums) {
		t.Fatalf("hostcare_sha256 %v, want %v", a["hostcare_sha256"], sums)
	}
	// Its relayed request, and node_ready from the Node's condition.
	req := map[string]any{"v": 1, "id": "1a2b3c4d5e6f7a8b", "kind": "reboot_now", "at": rfc3339(h.s.now()), "actor": "alice"}
	if w := h.internal(clientHub, "POST", "/v1/hostcare/requests", map[string]any{"node": "n4", "request": req}); w.Code != 204 {
		t.Fatalf("request: %d %s", w.Code, w.Body)
	}
	setReady(t, h, "n4", false)
	a = n["n4"].get(t, h)
	rb, _ := json.Marshal(req)
	var rv any
	json.Unmarshal(rb, &rv)
	if !reflect.DeepEqual(a["request"], rv) || a["node_ready"] != false {
		t.Fatalf("answer %v", a)
	}
	// Another node's request isn't in it.
	if a := n["n5"].get(t, h); a["request"] != nil || a["enabled"] != false {
		t.Fatalf("n5's answer %v", a)
	}
}

func TestNodeGetHasNoOtherNodeData(t *testing.T) {
	h, n := hcNodeCluster(t)
	for _, id := range []string{"n2", "n4", "n5"} {
		n[id].report(t, h, "Europe/Rome")
	}
	wantGrant(t, n["n5"].on(h), h.s.now().Add(maintMax), false)
	if w := hcOff(h, "n3", "bob"); w.Code != 204 {
		t.Fatal(w.Body)
	}
	req := map[string]any{"v": 1, "id": "9f9f9f9f9f9f9f9f", "kind": "reboot_now", "at": rfc3339(h.s.now()), "actor": "carol"}
	h.internal(clientHub, "POST", "/v1/hostcare/requests", map[string]any{"node": "n2", "request": req})
	if w := h.internal(clientHub, "PUT", "/v1/hostcare/running-ops", hcOpsDoc(rfc3339(h.s.now()))); w.Code != 204 {
		t.Fatal(w.Body)
	}
	w := n["n4"].call(h, "GET", "/node/v1/hostcare", nil)
	if w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	var a map[string]json.RawMessage
	json.Unmarshal(w.Body.Bytes(), &a)
	var keys []string
	for k := range a {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	if want := []string{"busy", "enabled", "hostcare_sha256", "node_ready", "off", "request", "settings", "v"}; !reflect.DeepEqual(keys, want) {
		t.Fatalf("keys %v, want exactly %v", keys, want)
	}
	if string(a["busy"]) != "true" {
		t.Fatalf("busy %s (n5's window, the Hub's ops)", a["busy"])
	}
	body := w.Body.String()
	for _, leak := range []string{"n2", "n3", "n5", "grafana-team-a", "a1b2c3d4e5f60718", "backup", "bob", "carol", "9f9f9f9f9f9f9f9f",
		"op_lock", "running_ops", "ops", "instance", "Europe/Rome", "window_log"} {
		if strings.Contains(body, leak) {
			t.Fatalf("the answer carries %q: %s", leak, body)
		}
	}
}

func TestNodeGetBusyCases(t *testing.T) {
	cases := []struct {
		name string
		set  func(t *testing.T, h *harness, n map[string]hcNode)
		busy bool
	}{
		{"none", func(*testing.T, *harness, map[string]hcNode) {}, false},
		{"no Hub ops (a restart)", func(t *testing.T, h *harness, _ map[string]hcNode) {
			h.s.hcMu.Lock()
			h.s.hcOps = nil
			h.s.hcMu.Unlock()
		}, true},
		{"Hub ops 10 min 1 s old", func(t *testing.T, h *harness, _ map[string]hcNode) {
			h.setNow(h.s.now().Add(10*time.Minute + time.Second))
		}, true},
		{"Hub ops 10 min old (inclusive)", func(t *testing.T, h *harness, _ map[string]hcNode) {
			h.setNow(h.s.now().Add(10 * time.Minute))
		}, false},
		{"Hub ops 5 min 1 s ahead", func(t *testing.T, h *harness, _ map[string]hcNode) {
			h.internal(clientHub, "PUT", "/v1/hostcare/running-ops", map[string]any{"v": 1, "written_at": rfc3339(h.s.now().Add(5 * time.Minute)), "ops": []any{}})
			h.setNow(h.s.now().Add(-time.Second))
		}, true},
		{"Hub ops not empty", func(t *testing.T, h *harness, _ map[string]hcNode) {
			h.internal(clientHub, "PUT", "/v1/hostcare/running-ops", hcOpsDoc(rfc3339(h.s.now())))
		}, true},
		{"operation lock held", func(t *testing.T, h *harness, _ map[string]hcNode) {
			h.s.opMu.Lock()
			t.Cleanup(h.s.opMu.Unlock)
		}, true},
		{"DB-upgrade hold", func(t *testing.T, h *harness, _ map[string]hcNode) {
			h.putState(t, func(st *nodeadmState) {
				st.DBHold = &dbHold{Since: h.s.now().Add(-time.Minute), Until: h.s.now().Add(time.Hour)}
			})
		}, true},
		{"a removal under way (record)", func(t *testing.T, h *harness, _ map[string]hcNode) {
			h.putState(t, func(st *nodeadmState) { st.Nodes["n3"].Removed = true })
		}, true},
		{"a removal under way (op)", func(t *testing.T, h *harness, _ map[string]hcNode) {
			h.putState(t, func(st *nodeadmState) { st.Ops["n3"] = &revokeOp{Node: "n3", Role: "server"} })
		}, true},
		{"another node's host-care window", func(t *testing.T, h *harness, n map[string]hcNode) {
			n["n5"].report(t, h, "UTC")
			wantGrant(t, n["n5"].on(h), h.s.now().Add(maintMax), false)
		}, true},
		{"another node's admin window", func(t *testing.T, h *harness, _ map[string]hcNode) {
			if code, body := maintOn(h, "n5", false); code != 200 {
				t.Fatalf("admin on: %d %s", code, body)
			}
		}, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h, n := hcNodeCluster(t)
			n["n4"].report(t, h, "UTC")
			c.set(t, h, n)
			if a := n["n4"].get(t, h); a["busy"] != c.busy {
				t.Fatalf("busy %v, want %v", a["busy"], c.busy)
			}
			// The probe never keeps the lock.
			if c.name != "operation lock held" {
				if !h.s.opMu.TryLock() {
					t.Fatal("the GET left the operation lock held")
				}
				h.s.opMu.Unlock()
			}
		})
	}
	// Plan 00's P9 vectors for the same sources.
	for _, c := range hcRouteCases(t) {
		switch c.Name {
		case "GET: the DB-upgrade hold (busy)", "GET: a removal under way (busy)", "GET: the Hub's ops 6 min ahead (busy)":
			t.Run(c.Name, func(t *testing.T) { replayNodeHostCare(t, c) })
		}
	}
}

func TestBusyIgnoresOwnWindow(t *testing.T) {
	h, n := hcNodeCluster(t)
	n["n4"].report(t, h, "UTC")
	wantGrant(t, n["n4"].on(h), h.s.now().Add(maintMax), false)
	if a := n["n4"].get(t, h); a["busy"] != false {
		t.Fatalf("its own window makes n4 busy: %v", a)
	}
	if a := n["n5"].get(t, h); a["busy"] != true {
		t.Fatalf("n4's window doesn't make n5 busy: %v", a)
	}
	// Solo: the cluster of one, after its grant.
	hs, ns := hcNodeCluster(t, baseNodes[0])
	ns["n1"].report(t, hs, "UTC")
	wantGrant(t, ns["n1"].on(hs), hs.s.now().Add(maintMax), true)
	if a := ns["n1"].get(t, hs); a["busy"] != false {
		t.Fatalf("a solo node's own window makes it busy: %v", a)
	}
}

func TestNodeGetOffOrderMarksDelivered(t *testing.T) {
	h, n := hcNodeCluster(t)
	n["n4"].report(t, h, "UTC")
	if w := hcOff(h, "n4", "alice"); w.Code != 204 {
		t.Fatal(w.Body)
	}
	o := h.state(t).hostCare().Offs["n4"]
	if o.Delivered {
		t.Fatal("delivered before any answer")
	}
	a := n["n4"].get(t, h)
	want := map[string]any{"id": o.ID, "actor": "alice", "at": rfc3339(o.At)}
	if !reflect.DeepEqual(a["off"], want) || a["enabled"] != false {
		t.Fatalf("answer %v, want off %v", a, want)
	}
	if !h.state(t).hostCare().Offs["n4"].Delivered {
		t.Fatal("the order isn't marked delivered (persisted)")
	}
	// Still returned (read) while < 7 days old, then gone.
	if a := n["n4"].get(t, h); !reflect.DeepEqual(a["off"], want) {
		t.Fatalf("second answer %v", a)
	}
	h.setNow(o.At.Add(hcOffKeep))
	if a := n["n4"].get(t, h); a["off"] != nil {
		t.Fatalf("a 7-day-old order still returned: %v", a)
	}
	// Another node's order is never in n5's answer, nor marked by it.
	hcOff(h, "n4", "alice")
	if a := n["n5"].get(t, h); a["off"] != nil {
		t.Fatalf("n5 sees n4's order: %v", a)
	}
	if h.state(t).hostCare().Offs["n4"].Delivered {
		t.Fatal("n5's answer marked n4's order read")
	}
}

// ── POST /node/v1/hostcare/status ──

func TestStatusWithUndeliveredOff409(t *testing.T) {
	h, n := hcNodeCluster(t)
	n["n4"].report(t, h, "UTC")
	hcOff(h, "n4", "alice")
	w := n["n4"].status(t, h, "UTC")
	wantErr(t, w, 409, "hostcare_off")
	h.s.hcMu.Lock()
	_, stored := h.s.hcStatus["n4"]
	h.s.hcMu.Unlock()
	if stored {
		t.Fatal("a report stored while the order is unread")
	}
	if _, pinned := h.state(t).hostCare().PinnedTZ["n4"]; pinned {
		t.Fatal("a refused report pinned a zone")
	}
}

func TestStatusAfterDeliveredOffTurnsNodeOn(t *testing.T) {
	h, n := hcNodeCluster(t)
	n["n4"].report(t, h, "UTC")
	hcOff(h, "n4", "alice")
	n["n4"].get(t, h) // reads the order
	n["n4"].report(t, h, "Europe/Rome")
	a := n["n4"].get(t, h)
	if a["enabled"] != true {
		t.Fatalf("a report after the order was read doesn't turn n4 on: %v", a)
	}
	if z := h.state(t).hostCare().PinnedTZ["n4"]; z != "Europe/Rome" {
		t.Fatalf("pinned %q, want the first report's after the off", z)
	}
}

func TestNodeStatusOtherServer403(t *testing.T) {
	h, n := hcNodeCluster(t)
	w := n["n4"].call(h, "POST", "/node/v1/hostcare/status", hcStatusDoc(t, "n5", "UTC"))
	if w.Code != 403 || !jsonEqual(w.Body.Bytes(), []byte(`{"error":"this client may not call this route"}`)) {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	h.s.hcMu.Lock()
	defer h.s.hcMu.Unlock()
	if len(h.s.hcStatus) != 0 {
		t.Fatal("a status for another node stored")
	}
}

func TestNodeStatusInvalid400AndTooLarge(t *testing.T) {
	h, n := hcNodeCluster(t)
	w := n["n4"].call(h, "POST", "/node/v1/hostcare/status", []byte(`{"v":2,"server":"n4","tz":"UTC"}`))
	wantErr(t, w, 400, "bad_version")
	big := hcStatusCase(t, "65537 bytes")
	wantErr(t, n["n4"].call(h, "POST", "/node/v1/hostcare/status", big), 400, "too_large")
}

// ── signatures ──

var nodeRoutes = []struct{ method, path, body string }{
	{"GET", "/node/v1/hostcare", ""},
	{"POST", "/node/v1/hostcare/status", "status"},
	{"POST", "/node/v1/hostcare/maintenance", `{"on":true}`},
	{"POST", "/node/v1/hostcare/off", `{}`},
}

func nodeRouteBody(t testing.TB, id, b string) []byte {
	switch b {
	case "":
		return nil
	case "status":
		return hcStatusDoc(t, id, "UTC")
	}
	return []byte(b)
}

func TestNodeHostCareUnsigned403(t *testing.T) {
	h, n := hcNodeCluster(t)
	n["n4"].report(t, h, "UTC")
	other := newTestCA(t, "another CA")
	oc, ok := other.client("n4." + clusterDomain)
	sc, sk := h.ca.client("n4." + clusterDomain) // the right CA, a serial nodeadm never recorded
	for _, r := range nodeRoutes {
		body := nodeRouteBody(t, "n4", r.body)
		for name, hdr := range map[string]map[string]string{
			"no headers":    nil,
			"another CA":    signedHeadersM(oc, ok, "n4", r.method, r.path, body, h.s.now()),
			"another key":   signedHeadersM(n["n4"].c, n["n5"].k, "n4", r.method, r.path, body, h.s.now()),
			"another path":  signedHeadersM(n["n4"].c, n["n4"].k, "n4", r.method, "/node/v1/cut-list", body, h.s.now()),
			"an old serial": signedHeadersM(sc, sk, "n4", r.method, r.path, body, h.s.now()),
		} {
			w := h.public(r.method, r.path, body, hdr)
			if w.Code != 403 || !strings.Contains(w.Body.String(), textUnsigned) {
				t.Fatalf("%s %s (%s): %d %s", r.method, r.path, name, w.Code, w.Body)
			}
		}
	}
	// Nothing changed: n4 still on, no window.
	if a := n["n4"].get(t, h); a["enabled"] != true || hcWindowOf(t, h, "n4") != nil {
		t.Fatalf("an unsigned request changed something: %v", a)
	}
}

func TestNodeHostCareReplayedNonce403(t *testing.T) {
	h, n := hcNodeCluster(t)
	n["n4"].report(t, h, "UTC")
	for _, r := range nodeRoutes {
		body := nodeRouteBody(t, "n4", r.body)
		hdr := signedHeadersM(n["n4"].c, n["n4"].k, "n4", r.method, r.path, body, h.s.now())
		first := h.public(r.method, r.path, body, hdr)
		if first.Code == 403 {
			t.Fatalf("%s %s: the first use refused: %s", r.method, r.path, first.Body)
		}
		if r.path == "/node/v1/hostcare/off" {
			n["n4"].report(t, h, "UTC") // on again for the next routes
		}
		if w := h.public(r.method, r.path, body, hdr); w.Code != 403 {
			t.Fatalf("%s %s: a replayed nonce answered %d %s", r.method, r.path, w.Code, w.Body)
		}
	}
}

// The identity verifySigned accepted must still be the node's when the
// route writes (the Task 1 re-review): a renewal confirmed or a removal in
// between, and the route writes nothing.
func TestNodeRoutesRecheckIdentity(t *testing.T) {
	h, n := hcNodeCluster(t)
	n["n4"].report(t, h, "UTC")
	hcOff(h, "n4", "alice")
	stale := n["n4"].ident()
	h.putState(t, func(st *nodeadmState) { st.Nodes["n4"].Serial = "00:11" }) // renewed meanwhile
	ctx := context.Background()
	check := func(what string, err error) {
		t.Helper()
		var ae *apiError
		if !errors.As(err, &ae) || ae.Status != 403 {
			t.Fatalf("%s with a stale identity: %v", what, err)
		}
	}
	_, err := h.s.nodeHostCareAnswer(ctx, stale)
	check("GET", err)
	if h.state(t).hostCare().Offs["n4"].Delivered {
		t.Fatal("a stale identity marked the order read")
	}
	h.putState(t, func(st *nodeadmState) { delete(st.HostCare.Offs, "n4") })
	check("status", h.s.recordHostStatusFor(ctx, stale, hcStatusDoc(t, "n4", "UTC")))
	_, _, err = h.s.hostCareMaintOn(ctx, nodeIdentity{ID: "n5", Serial: certSerial(n["n5"].c)})
	if err == nil {
		t.Fatal("n5 granted with no report")
	}
	n["n5"].report(t, h, "UTC")
	n5 := nodeIdentity{ID: "n5", Serial: certSerial(n["n5"].c)}
	h.putState(t, func(st *nodeadmState) { st.Nodes["n5"].Serial = "00:12" })
	_, _, err = h.s.hostCareMaintOn(ctx, n5)
	check("maintenance on", err)
	if hcWindowOf(t, h, "n5") != nil || len(hcLog(t, h)) != 0 {
		t.Fatal("a stale identity got a window")
	}
	h.putState(t, func(st *nodeadmState) { st.Nodes["n5"].Serial = n5.Serial })
	wantGrant(t, n["n5"].on(h), h.s.now().Add(maintMax), false)
	h.putState(t, func(st *nodeadmState) { st.Nodes["n5"].Serial = "00:12" })
	check("local off", h.s.hostCareLocalOff(ctx, n5))
	check("maintenance off", h.s.hostCareMaintOff(ctx, n5))
	if _, pinned := h.state(t).hostCare().PinnedTZ["n5"]; !pinned || hcWindowOf(t, h, "n5") == nil {
		t.Fatal("a stale identity's local off or off dropped something")
	}
	// A removal: the record gone (forget's drop), the old identity refused.
	h.putState(t, func(st *nodeadmState) { st.Nodes["n5"].Serial = n5.Serial })
	if err := h.s.mutateDropping(ctx, func(st *nodeadmState, drop func(string)) error {
		st.Nodes["n5"].Removed, st.Nodes["n5"].Serial = true, ""
		drop("n5")
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	check("status after a removal", h.s.recordHostStatusFor(ctx, n5, hcStatusDoc(t, "n5", "UTC")))
	h.s.hcMu.Lock()
	_, stored := h.s.hcStatus["n5"]
	h.s.hcMu.Unlock()
	if stored {
		t.Fatal("a removed node's report stored")
	}
}

// ── POST /node/v1/hostcare/maintenance ──

func TestMaintenanceRefusalOrder(t *testing.T) {
	h, n := hcNodeCluster(t)
	n4 := n["n4"]
	outside := hcNodeNow.Add(8 * time.Hour)
	h.setNow(outside)
	h.putState(t, func(st *nodeadmState) {
		hc := st.hostCare()
		hc.LastWindowAt["n4"] = hcNodeNow.Add(-time.Hour)
		for _, id := range []string{"n4", "n5"} {
			st.Windows[id] = &maintWindow{Since: hcNodeNow.Add(-time.Minute), Until: hcNodeNow.Add(maintMax), Opener: "admin"}
			st.Maintenance[id] = true
		}
		st.DBHold = &dbHold{Since: hcNodeNow.Add(-time.Minute), Until: hcNodeNow.Add(time.Hour)}
		st.Ops["n4"] = &revokeOp{Node: "n4", Role: "agent"}
	})
	h.s.hcMu.Lock()
	h.s.hcOps = nil
	h.s.hcMu.Unlock()
	steps := []struct {
		kind string
		fix  func()
	}{
		{"hostcare_off", func() { n4.report(t, h, "UTC") }},
		{"outside_window", func() { h.setNow(hcNodeNow) }},
		{"rate_limited", func() { h.putState(t, func(st *nodeadmState) { delete(st.HostCare.LastWindowAt, "n4") }) }},
		{"op_running", func() { hcFreshOps(t, h) }},
		{"admin_window", func() {
			h.putState(t, func(st *nodeadmState) { delete(st.Windows, "n4"); delete(st.Maintenance, "n4") })
		}},
		{"another_window", func() {
			h.putState(t, func(st *nodeadmState) { delete(st.Windows, "n5"); delete(st.Maintenance, "n5") })
		}},
		{"db_upgrade", func() { h.putState(t, func(st *nodeadmState) { st.DBHold = nil }) }},
		{"being_removed", func() { h.putState(t, func(st *nodeadmState) { delete(st.Ops, "n4") }) }},
	}
	for _, s := range steps {
		wantRefusal(t, n4.on(h), s.kind)
		s.fix()
	}
	wantGrant(t, n4.on(h), hcNodeNow.Add(maintMax), false)
}

// Ruling R8: the host-care route passes confirm=true (the admin's opt-in to
// host care is the confirmation), so confirm_needed is no longer reachable
// from it; a 3-server cluster is granted while both others are Ready, and
// quorum_lost / last_server still refuse.
func TestMaintenancePassesQuorumRefusals(t *testing.T) {
	cases := []struct {
		name     string
		notReady []string
		kind     string
	}{
		{"one other server down: quorum", []string{"n3"}, "quorum_lost"},
		{"both other servers down: the last", []string{"n2", "n3"}, "last_server"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h, n := hcNodeCluster(t, baseNodes...)
			for _, id := range c.notReady {
				setReady(t, h, id, false)
			}
			n["n1"].report(t, h, "UTC")
			wantRefusal(t, n["n1"].on(h), c.kind)
			if hcWindowOf(t, h, "n1") != nil || len(hcLog(t, h)) != 0 || !h.state(t).hostCare().LastWindowAt["n1"].IsZero() {
				t.Fatal("a refused window left state")
			}
		})
	}
	t.Run("4 servers: granted", func(t *testing.T) {
		n6 := nodeSpec{"n6", "server", "home", "main", "10.215.0.6", nil, nil, true, false}
		h, n := hcNodeCluster(t, baseNodes[0], baseNodes[1], baseNodes[2], n6)
		n["n1"].report(t, h, "UTC")
		wantGrant(t, n["n1"].on(h), h.s.now().Add(maintMax), false)
		if !unschedulable(t, h, "n1") {
			t.Fatal("a non-solo window isn't cordoned")
		}
	})
}

// Ruling R8 (hostCareConfirmBelow3): a server of a 3-server cluster with
// both other servers Ready is granted (2 left), never confirm_needed.
func TestHostCareGrantsServerOfThreeServerCluster(t *testing.T) {
	if !hostCareConfirmBelow3 {
		t.Fatal("ruling R8: the host-care route confirms a below-3-servers window")
	}
	h, n := hcNodeCluster(t, baseNodes...)
	n["n1"].report(t, h, "UTC")
	wantGrant(t, n["n1"].on(h), h.s.now().Add(maintMax), false)
	if !unschedulable(t, h, "n1") {
		t.Fatal("a non-solo window isn't cordoned")
	}
	if w := hcWindowOf(t, h, "n1"); w == nil || w.Opener != openerHostCare {
		t.Fatalf("window %+v", w)
	}
}

func TestMaintenanceRefusalTextFitsWhy(t *testing.T) {
	long := strings.Repeat("x", 253) // a Kubernetes node name's limit
	h, n := hcNodeCluster(t)
	n["n4"].report(t, h, "UTC")
	h.putState(t, func(st *nodeadmState) {
		st.Windows[long] = &maintWindow{Since: hcNodeNow, Until: hcNodeNow.Add(maintMax), Opener: "admin"}
	})
	text := wantRefusal(t, n["n4"].on(h), "another_window")
	if !strings.HasPrefix(text, "node xxx") || !strings.HasSuffix(text, "… is in maintenance: one node at a time") {
		t.Fatalf("the template isn't intact: %s", text)
	}
	if utf8.RuneCountInString(text) != 200 {
		t.Fatalf("%d characters, want the name cut to fit exactly 200", utf8.RuneCountInString(text))
	}
	// Every template with such a name.
	for _, f := range []string{hcTextOff, hcTextOutside, hcTextRate, hcTextAdmin, hcTextAnother} {
		e := hcRefusal("k", f, long)
		if n := utf8.RuneCountInString(e.Text); n > 200 {
			t.Fatalf("%q: %d characters", f, n)
		}
		head, tail, _ := strings.Cut(f, "%s")
		if !strings.HasPrefix(e.Text, head) || !strings.HasSuffix(e.Text, tail) {
			t.Fatalf("%q cut the template: %s", f, e.Text)
		}
	}
	if e := hcRefusal("k", hcTextAnother, "n3"); e.Text != "node n3 is in maintenance: one node at a time" {
		t.Fatalf("a short name changed: %s", e.Text)
	}
	// A passed-through text naming the node is fitted the same way.
	ae := hcFitPassed(errKind(409, "confirm_needed", "maintenance on %s leaves %d servers working: one more failure meanwhile stops the cluster (confirm to go on)", long, 2), long)
	var fe *apiError
	if !errors.As(ae, &fe) || utf8.RuneCountInString(fe.Text) > 200 || !strings.HasSuffix(fe.Text, "… leaves 2 servers working: one more failure meanwhile stops the cluster (confirm to go on)") {
		t.Fatalf("passed-through text %v", ae)
	}
}

// The R6 example: Europe/Berlin, 02:30 on the DST day starts at 03:00 CEST
// = 01:00Z (2026's change, inside the harness certificates' validity).
func TestMaintenanceOutsideWindow409(t *testing.T) {
	h, n := hcNodeCluster(t)
	set := hcDailySettings(2)
	set["window"] = map[string]any{"days": []string{"sun"}, "start": "02:30", "minutes": 120}
	hcPutSettings(t, h, set)
	n["n4"].report(t, h, "Europe/Berlin")
	for _, at := range []string{"2026-03-29T00:59:59Z", "2026-03-29T03:00:00Z", "2026-03-28T01:30:00Z"} {
		h.setNow(hcTime(t, at))
		hcFreshOps(t, h)
		if text := wantRefusal(t, n["n4"].on(h), "outside_window"); text != "outside n4's host-care window" {
			t.Fatalf("text %q", text)
		}
	}
	h.setNow(hcTime(t, "2026-03-29T01:00:00Z"))
	hcFreshOps(t, h)
	wantGrant(t, n["n4"].on(h), h.s.now().Add(maintMax), false)
}

func TestMaintenanceWindowUsesPinnedTZ(t *testing.T) {
	h, n := hcNodeCluster(t)
	set := hcDailySettings(2)
	set["window"] = map[string]any{"days": []string{"mon", "tue", "wed", "thu", "fri", "sat", "sun"}, "start": "02:00", "minutes": 60}
	hcPutSettings(t, h, set)
	h.setNow(time.Date(2026, 11, 18, 1, 30, 0, 0, time.UTC)) // 02:30 CET, 15:30 in Kiritimati
	hcFreshOps(t, h)
	n["n4"].report(t, h, "Europe/Berlin")
	n["n4"].report(t, h, "Pacific/Kiritimati")
	n["n5"].report(t, h, "Pacific/Kiritimati")
	n["n5"].report(t, h, "Europe/Berlin")
	if z := hcNodeOf(t, hcGet(t, h), "n4").Zone; z == nil || *z != "Europe/Berlin" {
		t.Fatalf("n4's zone %v", z)
	}
	wantRefusal(t, n["n5"].on(h), "outside_window")
	wantGrant(t, n["n4"].on(h), h.s.now().Add(maintMax), false)
}

func TestMaintenanceOffNodeWithOpenWindow409(t *testing.T) {
	h, n := hcNodeCluster(t)
	n["n4"].report(t, h, "UTC")
	wantGrant(t, n["n4"].on(h), h.s.now().Add(maintMax), false)
	hcOff(h, "n4", "alice")
	wantRefusal(t, n["n4"].on(h), "hostcare_off")
	n["n4"].get(t, h) // the order read: still off (no report)
	wantRefusal(t, n["n4"].on(h), "hostcare_off")
	if hcWindowOf(t, h, "n4") == nil {
		t.Fatal("the off ended the window")
	}
	for _, c := range hcRouteCases(t) {
		if c.Name == "maintenance on: host care off, its own host-care window still open" {
			t.Run(c.Name, func(t *testing.T) { replayNodeHostCare(t, c) })
		}
	}
}

func TestMaintenanceOnAfterAdminEndRateLimited(t *testing.T) {
	h, n := hcNodeCluster(t)
	n["n4"].report(t, h, "UTC")
	wantGrant(t, n["n4"].on(h), h.s.now().Add(maintMax), false)
	h.setNow(h.s.now().Add(3 * time.Minute))
	if code, body := maintOff(h, "n4"); code != 200 {
		t.Fatalf("admin off: %d %s", code, body)
	}
	if l := hcLog(t, h); len(l) != 1 || l[0].OffAt == nil || !l[0].OffAt.Equal(h.s.now()) {
		t.Fatalf("the admin's early end isn't in the log: %+v", l)
	}
	hcFreshOps(t, h)
	wantRefusal(t, n["n4"].on(h), "rate_limited")
}

func TestMaintenanceOnAfterAdminTakeoverRateLimited(t *testing.T) {
	h, n := hcNodeCluster(t)
	n["n4"].report(t, h, "UTC")
	wantGrant(t, n["n4"].on(h), h.s.now().Add(maintMax), false)
	h.setNow(h.s.now().Add(3 * time.Minute))
	if code, body := maintOn(h, "n4", false); code != 200 {
		t.Fatalf("admin on: %d %s", code, body)
	}
	hcFreshOps(t, h)
	if text := wantRefusal(t, n["n4"].on(h), "rate_limited"); text != "n4 had a host-care window in the last 24 h" {
		t.Fatalf("text %q", text)
	}
	for _, c := range hcRouteCases(t) {
		if c.Name == "maintenance on: again after an admin took its window over" {
			t.Run(c.Name, func(t *testing.T) { replayNodeHostCare(t, c) })
		}
	}
}

func TestAdminOnTakesOverHostCareWindow(t *testing.T) {
	h, n := hcNodeCluster(t)
	n["n4"].report(t, h, "UTC")
	wantGrant(t, n["n4"].on(h), h.s.now().Add(maintMax), false)
	since := h.s.now()
	h.setNow(since.Add(3 * time.Minute))
	if code, body := maintOn(h, "n4", false); code != 200 {
		t.Fatalf("admin on: %d %s", code, body)
	}
	w := hcWindowOf(t, h, "n4")
	if w == nil || w.Opener != "admin" || !w.Since.Equal(since) || !w.Until.Equal(h.s.now().Add(maintMax)) {
		t.Fatalf("window %+v, want taken over by admin", w)
	}
	if l := hcLog(t, h); len(l) != 1 || l[0].OffAt == nil || !l[0].OffAt.Equal(h.s.now()) {
		t.Fatalf("the takeover didn't close the log entry: %+v", l)
	}
	// Host care's off leaves the admin's window alone.
	if w := n["n4"].off(h); w.Code != 204 {
		t.Fatalf("off: %d %s", w.Code, w.Body)
	}
	if w := hcWindowOf(t, h, "n4"); w == nil || w.Opener != "admin" || !unschedulable(t, h, "n4") {
		t.Fatal("host care's off ended the admin's window")
	}
	// The admin's own window (opened by the admin) stays admin.
	if code, _ := maintOn(h, "n5", false); code != 200 {
		t.Fatal("admin on n5")
	}
	if w := hcWindowOf(t, h, "n5"); w.Opener != "admin" {
		t.Fatalf("opener %q", w.Opener)
	}
}

func TestMaintenanceRateLimitReadsLastWindowAt(t *testing.T) {
	h, n := hcNodeCluster(t)
	n["n4"].report(t, h, "UTC")
	wantGrant(t, n["n4"].on(h), h.s.now().Add(maintMax), false)
	if w := n["n4"].off(h); w.Code != 204 {
		t.Fatal(w.Body)
	}
	h.putState(t, func(st *nodeadmState) {
		for i := 0; i < hcWindowLogKeep; i++ {
			appendWindowLog(st.hostCare(), windowEntry{Node: "n5", OnAt: hcNodeNow.Add(time.Duration(i) * time.Second), Why: "window"})
		}
	})
	for _, e := range hcLog(t, h) {
		if e.Node == "n4" {
			t.Fatal("n4's entry not rotated out")
		}
	}
	h.setNow(h.s.now().Add(time.Hour))
	hcFreshOps(t, h)
	wantRefusal(t, n["n4"].on(h), "rate_limited")
}

func TestHostCareOffDoesNotEndWindow(t *testing.T) {
	h, n := hcNodeCluster(t)
	n["n4"].report(t, h, "UTC")
	wantGrant(t, n["n4"].on(h), h.s.now().Add(maintMax), false)
	if w := hcOff(h, "n4", "alice"); w.Code != 204 {
		t.Fatal(w.Body)
	}
	if w := hcWindowOf(t, h, "n4"); w == nil || w.Opener != "hostcare" {
		t.Fatalf("POST /v1/hostcare/off changed the window: %+v", w)
	}
	// nodeagent's off (after its disable) ends it, the node off.
	if w := n["n4"].off(h); w.Code != 204 {
		t.Fatal(w.Body)
	}
	if hcWindowOf(t, h, "n4") != nil || unschedulable(t, h, "n4") {
		t.Fatal("the node's off didn't end its window")
	}
	if l := hcLog(t, h); l[0].OffAt == nil {
		t.Fatal("off_at not set")
	}
}

func TestMaintenancePendingRequestAllowsOutsideWindow(t *testing.T) {
	h, n := hcNodeCluster(t)
	h.setNow(hcNodeNow.Add(8 * time.Hour)) // 10:00, outside 00:00–06:00
	hcFreshOps(t, h)
	relay := func(node, id, kind string, at time.Time) {
		t.Helper()
		req := map[string]any{"v": 1, "id": id, "kind": kind, "at": rfc3339(at), "actor": "alice"}
		if w := h.internal(clientHub, "POST", "/v1/hostcare/requests", map[string]any{"node": node, "request": req}); w.Code != 204 {
			t.Fatalf("request: %d %s", w.Code, w.Body)
		}
	}
	n["n4"].report(t, h, "UTC")
	n["n5"].report(t, h, "UTC")
	wantRefusal(t, n["n4"].on(h), "outside_window")
	relay("n4", "1a2b3c4d5e6f7a8b", "reboot_now", h.s.now())
	wantGrant(t, n["n4"].on(h), h.s.now().Add(maintMax), false)
	if l := hcLog(t, h); len(l) != 1 || l[0].Why != "request" {
		t.Fatalf("log %+v, want why request", l)
	}
	n["n4"].off(h)
	// A reboot_window request: pending until the end of the first window
	// starting after its at (tomorrow 00:00–06:00).
	relay("n5", "2a2b3c4d5e6f7a8b", "reboot_window", h.s.now().Add(-time.Minute))
	wantGrant(t, n["n5"].on(h), h.s.now().Add(maintMax), false)
	n["n5"].off(h)
	// A reboot_now 6 h old is no longer pending.
	h2, m := hcNodeCluster(t)
	h2.setNow(hcNodeNow.Add(8 * time.Hour))
	hcFreshOps(t, h2)
	m["n4"].report(t, h2, "UTC")
	req := map[string]any{"v": 1, "id": "3a2b3c4d5e6f7a8b", "kind": "reboot_now", "at": rfc3339(h2.s.now()), "actor": "alice"}
	h2.internal(clientHub, "POST", "/v1/hostcare/requests", map[string]any{"node": "n4", "request": req})
	h2.setNow(h2.s.now().Add(6 * time.Hour))
	hcFreshOps(t, h2)
	wantRefusal(t, m["n4"].on(h2), "outside_window")
}

func TestMaintenanceNoStatusOrSettings409OutsideWindow(t *testing.T) {
	h := newHarness(t, append(append([]nodeSpec{}, baseNodes...), hcAgents...)...)
	h.setNow(hcNodeNow)
	n4, n5 := hcEnrolNode(t, h, "n4", "agent"), hcEnrolNode(t, h, "n5", "agent")
	hcFreshOps(t, h)
	n4.report(t, h, "UTC")
	// No settings: always outside, a pending request included (no settings
	// means hostcare never reboots, §21.3).
	if text := wantRefusal(t, n4.on(h), "outside_window"); text != "outside n4's host-care window" {
		t.Fatalf("text %q", text)
	}
	req := map[string]any{"v": 1, "id": "1a2b3c4d5e6f7a8b", "kind": "reboot_now", "at": rfc3339(h.s.now()), "actor": "alice"}
	h.internal(clientHub, "POST", "/v1/hostcare/requests", map[string]any{"node": "n4", "request": req})
	wantRefusal(t, n4.on(h), "outside_window")
	// No status: off, which comes first (P1).
	wantRefusal(t, n5.on(h), "hostcare_off")
	// No pinned zone (an unloadable one stands for it): outside.
	hcPutSettings(t, h, hcDailySettings(1))
	h.putState(t, func(st *nodeadmState) { st.hostCare().PinnedTZ["n4"] = "Nowhere/Atlantis" })
	wantRefusal(t, n4.on(h), "outside_window")
	h.putState(t, func(st *nodeadmState) { st.hostCare().PinnedTZ["n4"] = "Local" })
	wantRefusal(t, n4.on(h), "outside_window")
}

func TestMaintenanceOncePer24h(t *testing.T) {
	h, n := hcNodeCluster(t)
	n["n4"].report(t, h, "UTC")
	wantGrant(t, n["n4"].on(h), h.s.now().Add(maintMax), false)
	n["n4"].off(h)
	h.setNow(hcNodeNow.Add(23 * time.Hour)) // 01:00 the next day, in the window
	hcFreshOps(t, h)
	wantRefusal(t, n["n4"].on(h), "rate_limited")
	h.setNow(hcNodeNow.Add(24*time.Hour + time.Minute))
	hcFreshOps(t, h)
	wantGrant(t, n["n4"].on(h), h.s.now().Add(maintMax), false)
	if at := h.state(t).hostCare().LastWindowAt["n4"]; !at.Equal(h.s.now()) {
		t.Fatalf("last_window_at %v", at)
	}
}

func TestMaintenanceRepeatOnOwnWindow200(t *testing.T) {
	h, n := hcNodeCluster(t)
	n["n4"].report(t, h, "UTC")
	until := h.s.now().Add(maintMax)
	wantGrant(t, n["n4"].on(h), until, false)
	before := h.state(t)
	h.setNow(h.s.now().Add(5 * time.Minute))
	// The Hub's ops gone stale meanwhile: nothing else is checked.
	h.setNow(h.s.now().Add(20 * time.Minute))
	wantGrant(t, n["n4"].on(h), until, false)
	after := h.state(t)
	if len(after.hostCare().WindowLog) != 1 || !after.hostCare().LastWindowAt["n4"].Equal(before.hostCare().LastWindowAt["n4"]) ||
		!reflect.DeepEqual(after.Windows["n4"], before.Windows["n4"]) {
		t.Fatal("a repeat changed the window, the log or the grant time")
	}
}

func TestMaintenanceAdminWindow409(t *testing.T) {
	h, n := hcNodeCluster(t)
	n["n4"].report(t, h, "UTC")
	if code, body := maintOn(h, "n4", false); code != 200 {
		t.Fatalf("admin on: %d %s", code, body)
	}
	if text := wantRefusal(t, n["n4"].on(h), "admin_window"); text != "an admin maintenance window is open on n4" {
		t.Fatalf("text %q", text)
	}
}

func TestMaintenanceOffLeavesAdminWindow(t *testing.T) {
	h, n := hcNodeCluster(t)
	n["n4"].report(t, h, "UTC")
	maintOn(h, "n4", false)
	before := hcWindowOf(t, h, "n4")
	if w := n["n4"].off(h); w.Code != 204 || w.Body.Len() != 0 {
		t.Fatalf("off: %d %s", w.Code, w.Body)
	}
	if after := hcWindowOf(t, h, "n4"); !reflect.DeepEqual(after, before) || !unschedulable(t, h, "n4") {
		t.Fatal("the node's off changed the admin's window")
	}
	// No window: 204, nothing changes.
	if w := n["n5"].off(h); w.Code != 204 {
		t.Fatal(w.Body)
	}
}

func TestMaintenanceOffEndsWindow(t *testing.T) {
	h, n := hcNodeCluster(t)
	n["n4"].report(t, h, "UTC")
	wantGrant(t, n["n4"].on(h), h.s.now().Add(maintMax), false)
	if !unschedulable(t, h, "n4") {
		t.Fatal("not cordoned")
	}
	h.setNow(h.s.now().Add(30 * time.Minute))
	if w := n["n4"].off(h); w.Code != 204 {
		t.Fatal(w.Body)
	}
	st := h.state(t)
	if st.Windows["n4"] != nil || st.Maintenance["n4"] || unschedulable(t, h, "n4") {
		t.Fatal("the window, the mark or the cordon left")
	}
	if l := st.hostCare().WindowLog; len(l) != 1 || l[0].OffAt == nil || !l[0].OffAt.Equal(h.s.now()) {
		t.Fatalf("log %+v", l)
	}
	if w := n["n4"].off(h); w.Code != 204 {
		t.Fatal("a repeated off")
	}
}

func TestWindowLogRecordsOnOffAndWhy(t *testing.T) {
	h, n := hcNodeCluster(t)
	n["n4"].report(t, h, "UTC")
	n["n5"].report(t, h, "UTC")
	on1 := h.s.now()
	wantGrant(t, n["n4"].on(h), on1.Add(maintMax), false)
	h.setNow(on1.Add(10 * time.Minute))
	off1 := h.s.now()
	n["n4"].off(h)
	h.setNow(hcNodeNow.Add(8 * time.Hour))
	hcFreshOps(t, h)
	req := map[string]any{"v": 1, "id": "1a2b3c4d5e6f7a8b", "kind": "reboot_now", "at": rfc3339(h.s.now()), "actor": "alice"}
	h.internal(clientHub, "POST", "/v1/hostcare/requests", map[string]any{"node": "n5", "request": req})
	on2 := h.s.now()
	wantGrant(t, n["n5"].on(h), on2.Add(maintMax), false)
	h.setNow(on2.Add(maintMax + time.Second))
	h.s.expireMaintenance(context.Background()) // maintMax: nodeadm ends it
	l := hcLog(t, h)
	want := []windowEntry{{Node: "n4", OnAt: on1, OffAt: &off1, Why: "window"}, {Node: "n5", OnAt: on2, OffAt: ptr(on2.Add(maintMax + time.Second)), Why: "request"}}
	if !reflect.DeepEqual(l, want) {
		g, _ := json.Marshal(l)
		e, _ := json.Marshal(want)
		t.Fatalf("log\n got %s\nwant %s", g, e)
	}
	views := hcGet(t, h).Windows
	if len(views) != 2 || views[1].Why != "request" || views[1].OffAt == nil || *views[1].OffAt != rfc3339(on2.Add(maintMax+time.Second)) {
		t.Fatalf("GET /v1/hostcare windows %+v", views)
	}
}

func TestTwoNodesOneWindow(t *testing.T) {
	h, n := hcNodeCluster(t)
	n["n4"].report(t, h, "UTC")
	n["n5"].report(t, h, "UTC")
	var wg sync.WaitGroup
	res := map[string]*httptest.ResponseRecorder{}
	var mu sync.Mutex
	for _, id := range []string{"n4", "n5"} {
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
	winner, loser := "n4", "n5"
	if res["n4"].Code != 200 {
		winner, loser = loser, winner
	}
	wantGrant(t, res[winner], h.s.now().Add(maintMax), false)
	if text := wantRefusal(t, res[loser], "another_window"); text != "node "+winner+" is in maintenance: one node at a time" {
		t.Fatalf("text %q", text)
	}
	if w := n[winner].off(h); w.Code != 204 {
		t.Fatal(w.Body)
	}
	wantGrant(t, n[loser].on(h), h.s.now().Add(maintMax), false)
}

func TestMaintenanceSoloNoDrain(t *testing.T) {
	h, n := hcNodeCluster(t, baseNodes[0])
	n["n1"].report(t, h, "UTC")
	h.kube.ClearActions()
	wantGrant(t, n["n1"].on(h), h.s.now().Add(maintMax), true)
	wantGrant(t, n["n1"].on(h), h.s.now().Add(maintMax), true) // the repeat
	if w := n["n1"].off(h); w.Code != 204 {
		t.Fatal(w.Body)
	}
	for _, a := range h.kube.Actions() {
		if a.GetResource().Resource == "nodes" && a.GetVerb() == "patch" || a.GetSubresource() == "eviction" {
			t.Fatalf("a solo window cordoned or drained: %v", a)
		}
	}
	st := h.state(t)
	if st.Windows["n1"] != nil || st.Maintenance["n1"] || len(st.hostCare().WindowLog) != 1 || st.hostCare().WindowLog[0].OffAt == nil {
		t.Fatalf("after off: windows %v, log %+v", st.Windows, st.hostCare().WindowLog)
	}
	// Under the DB-upgrade hold: refused like the other route.
	h.setNow(h.s.now().Add(25 * time.Hour))
	hcFreshOps(t, h)
	h.putState(t, func(st *nodeadmState) {
		st.DBHold = &dbHold{Since: h.s.now().Add(-time.Minute), Until: h.s.now().Add(time.Hour)}
	})
	wantRefusal(t, n["n1"].on(h), "db_upgrade")
}

func TestRestartMidWindow(t *testing.T) {
	h, n := hcNodeCluster(t)
	n["n4"].report(t, h, "UTC")
	wantGrant(t, n["n4"].on(h), h.s.now().Add(maintMax), false)
	h.setNow(h.s.now().Add(5 * time.Minute))
	h.restart(t) // n4 rebooting meanwhile
	if a := n["n5"].get(t, h); a["busy"] != true {
		t.Fatal("after a restart other nodes aren't busy (no Hub ops)")
	}
	if a := n["n4"].get(t, h); a["enabled"] != false {
		t.Fatal("after a restart a node without a new report reads on")
	}
	n["n5"].report(t, h, "UTC")
	wantRefusal(t, n["n5"].on(h), "op_running")
	hcFreshOps(t, h)
	wantRefusal(t, n["n5"].on(h), "another_window")
	// n4 back: its off ends the window (also while it reads off).
	if w := n["n4"].off(h); w.Code != 204 {
		t.Fatal(w.Body)
	}
	if hcWindowOf(t, h, "n4") != nil {
		t.Fatal("the window survived its off")
	}
	wantGrant(t, n["n5"].on(h), h.s.now().Add(maintMax), false)
	// The pinned zone and last_window_at survived.
	n["n4"].report(t, h, "Pacific/Kiritimati")
	if z := h.state(t).hostCare().PinnedTZ["n4"]; z != "UTC" {
		t.Fatalf("zone %q after the restart", z)
	}
	wantRefusal(t, n["n4"].on(h), "rate_limited")
}

// ── POST /node/v1/hostcare/off (a local off) ──

func TestLocalOffDropsReportZoneAndRequest(t *testing.T) {
	h, n := hcNodeCluster(t)
	n["n4"].report(t, h, "Europe/Rome")
	n["n5"].report(t, h, "UTC")
	wantGrant(t, n["n4"].on(h), h.s.now().Add(maintMax), false)
	req := map[string]any{"v": 1, "id": "1a2b3c4d5e6f7a8b", "kind": "reboot_now", "at": rfc3339(h.s.now()), "actor": "alice"}
	h.internal(clientHub, "POST", "/v1/hostcare/requests", map[string]any{"node": "n4", "request": req})
	if !strings.Contains(string(h.s.hostMetricsText()), `server="n4"`) {
		t.Fatal("no n4 metrics to drop")
	}
	window := hcWindowOf(t, h, "n4")
	h.logs.Reset()
	if w := n["n4"].localOff(h, `{}`); w.Code != 204 || w.Body.Len() != 0 {
		t.Fatalf("local off: %d %s", w.Code, w.Body)
	}
	h.s.hcMu.Lock()
	_, rep := h.s.hcStatus["n4"]
	_, held := h.s.hcRequests["n4"]
	_, rep5 := h.s.hcStatus["n5"]
	h.s.hcMu.Unlock()
	hc := h.state(t).hostCare()
	if rep || held || hc.PinnedTZ["n4"] != "" || !rep5 || hc.PinnedTZ["n5"] != "UTC" {
		t.Fatalf("after a local off: report %v, request %v, zone %q (n5 kept: %v %q)", rep, held, hc.PinnedTZ["n4"], rep5, hc.PinnedTZ["n5"])
	}
	if strings.Contains(string(h.s.hostMetricsText()), `server="n4"`) {
		t.Fatal("n4's metrics kept")
	}
	if _, o := hc.Offs["n4"]; o || len(hc.LastOff) != 0 {
		t.Fatal("a local off made an off order or a last off")
	}
	if !reflect.DeepEqual(hcWindowOf(t, h, "n4"), window) {
		t.Fatal("a local off changed the window")
	}
	if logs := h.logs.String(); !strings.Contains(logs, "host care: a local off") || !strings.Contains(logs, "node=n4") {
		t.Fatalf("no audit line for the local off: %s", logs)
	}
	if a := n["n4"].get(t, h); a["enabled"] != false {
		t.Fatal("n4 still on")
	}
	for _, c := range hcRouteCases(t) {
		if c.Name == "local off: drops the report, the pinned zone and the request" {
			t.Run(c.Name, func(t *testing.T) { replayNodeHostCare(t, c) })
		}
	}
}

func TestLocalOffRepeatNothingStored204(t *testing.T) {
	h, n := hcNodeCluster(t)
	n["n4"].localOff(h, `{}`)
	before := hcView(t, h)
	gen := h.state(t)
	if w := n["n4"].localOff(h, `{}`); w.Code != 204 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if !reflect.DeepEqual(hcView(t, h), before) || !reflect.DeepEqual(h.state(t), gen) {
		t.Fatal("a repeated local off changed something")
	}
	for _, c := range hcRouteCases(t) {
		if c.Name == "local off: again, nothing stored (a retried notice)" {
			t.Run(c.Name, func(t *testing.T) { replayNodeHostCare(t, c) })
		}
	}
}

func TestLocalOffKeyInBody400(t *testing.T) {
	h, n := hcNodeCluster(t)
	n["n4"].report(t, h, "UTC")
	w := n["n4"].localOff(h, `{"on": true}`)
	if w.Code != 400 || !jsonEqual(w.Body.Bytes(), []byte(`{"error":"unknown key on","kind":"unknown_key"}`)) {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	wantErr(t, n["n4"].localOff(h, `[]`), 400, "bad_json")
	if a := n["n4"].get(t, h); a["enabled"] != true {
		t.Fatal("a refused local off dropped the report")
	}
}

// ── rate limits, the download ──

func TestNodeHostCareRoutesRateLimited(t *testing.T) {
	h, n := hcNodeCluster(t)
	n["n4"].report(t, h, "UTC")
	h.s.limit = newLimiter(0.001, 3, 0.001, 1000)
	for i, r := range nodeRoutes {
		src := fmt.Sprintf("198.51.100.%d", 10+i)
		var last *httptest.ResponseRecorder
		for j := 0; j < 4; j++ {
			body := nodeRouteBody(t, "n4", r.body)
			hdr := signedHeadersM(n["n4"].c, n["n4"].k, "n4", r.method, r.path, body, h.s.now())
			hdr["X-Forwarded-For"] = src
			last = h.public(r.method, r.path, body, hdr)
			if j < 3 && last.Code == 429 {
				t.Fatalf("%s %s: limited at %d", r.method, r.path, j)
			}
		}
		if last.Code != 429 || !jsonEqual(last.Body.Bytes(), []byte(`{"error":"`+textRate+`"}`)) {
			t.Fatalf("%s %s: the 4th from one source answered %d %s", r.method, r.path, last.Code, last.Body)
		}
	}
	// The global bucket, unsigned requests included, before any work.
	h.s.limit = newLimiter(1000, 1000, 0.001, 2)
	for j := 0; j < 3; j++ {
		w := h.public("POST", "/node/v1/hostcare/status", []byte("{}"), map[string]string{"X-Forwarded-For": fmt.Sprintf("203.0.113.%d", j)})
		if j == 2 && w.Code != 429 {
			t.Fatalf("the global limit: %d %s", w.Code, w.Body)
		}
	}
}

func TestDownloadHostcareArch(t *testing.T) {
	h, n := hcNodeCluster(t)
	sums := n["n4"].get(t, h)["hostcare_sha256"].(map[string]any)
	for _, arch := range []string{"amd64", "arm64"} {
		w := h.public("GET", "/node/hostcare-"+arch, nil, nil)
		if w.Code != 200 || w.Body.String() != "hostcare "+arch || w.Header().Get("Content-Type") != "application/octet-stream" {
			t.Fatalf("%s: %d %q", arch, w.Code, w.Body)
		}
		sum := sha256.Sum256(w.Body.Bytes())
		if hex.EncodeToString(sum[:]) != sums[arch] {
			t.Fatalf("%s: the download doesn't match the GET answer's sum", arch)
		}
	}
	for _, f := range []string{"hostcare-riscv", "hostcare-", "hostcare", "hostcare-amd64.sig", "other-amd64"} {
		if w := h.public("GET", "/node/"+f, nil, nil); w.Code != 404 {
			t.Fatalf("%s: %d", f, w.Code)
		}
	}
	if w := h.public("GET", "/node/nodeagent-amd64", nil, nil); w.Code != 200 || w.Body.String() != "nodeagent amd64" {
		t.Fatalf("nodeagent: %d", w.Code)
	}
}

// R3: the sums come from the files, computed once at start; a file that
// can't be read fails the start (as the nodeagent's), never a sum served.
func TestHostcareSumsAtStart(t *testing.T) {
	dir := t.TempDir()
	for _, f := range []string{"nodeagent-amd64", "nodeagent-arm64", "hostcare-amd64"} {
		os.WriteFile(dir+"/"+f, []byte(f), 0o444)
	}
	cfg := Config{AgentFiles: map[string]string{}, AgentSHA256: map[string]string{}}
	if err := loadBinaries(&cfg, dir); err == nil || !strings.Contains(err.Error(), "hostcare binary for arm64") {
		t.Fatalf("a missing hostcare-arm64: %v", err)
	}
	os.WriteFile(dir+"/hostcare-arm64", []byte("hostcare-arm64"), 0o444)
	cfg = Config{AgentFiles: map[string]string{}, AgentSHA256: map[string]string{}}
	if err := loadBinaries(&cfg, dir); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte("hostcare-arm64"))
	if cfg.HostcareSHA256["arm64"] != hex.EncodeToString(sum[:]) || cfg.HostcareFiles["arm64"] != dir+"/hostcare-arm64" {
		t.Fatalf("cfg %+v %+v", cfg.HostcareSHA256, cfg.HostcareFiles)
	}
}

// ── §21.11 window maths ──

func TestWindowVectors(t *testing.T) {
	b, err := os.ReadFile("testdata/hostcare/window/v1/window_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var root struct {
		Cases []struct {
			Name   string `json:"name"`
			TZ     string `json:"tz"`
			Now    string `json:"now"`
			Window Window `json:"window"`
			Next   struct {
				Start string `json:"start"`
				End   string `json:"end"`
			} `json:"next"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(b, &root); err != nil {
		t.Fatal(err)
	}
	if len(root.Cases) == 0 {
		t.Fatal("no window vectors")
	}
	for _, c := range root.Cases {
		t.Run(c.Name, func(t *testing.T) {
			loc, ok := hcLoadZone(c.TZ)
			if !ok {
				t.Fatalf("zone %s", c.TZ)
			}
			start, end, ok := hcNextWindow(c.Window, loc, hcTime(t, c.Now))
			if !ok || rfc3339(start) != c.Next.Start || rfc3339(end) != c.Next.End {
				t.Fatalf("next %s–%s (%v), want %s–%s", rfc3339(start), rfc3339(end), ok, c.Next.Start, c.Next.End)
			}
		})
	}
}

// ── nodeadm_vectors.json: the node routes ──

func TestHostCareNodeVectors(t *testing.T) {
	n := 0
	for _, c := range hcRouteCases(t) {
		if !strings.Contains(c.Route, " /node/") {
			continue
		}
		n++
		t.Run(c.Name, func(t *testing.T) { replayNodeHostCare(t, c) })
	}
	if n < 40 {
		t.Fatalf("only %d node-route cases", n)
	}
}

// replayNodeHostCare runs a node-route case: the case's state, its node
// enrolled (a certificate whose serial nodeadm recorded), the request
// signed by it.
func replayNodeHostCare(t *testing.T, c hcRouteCase) {
	t.Helper()
	h := hcSetup(t, c)
	var extra struct {
		Nodes []struct {
			Name string `json:"name"`
			Role string `json:"role"`
		} `json:"nodes"`
		Sums map[string]string `json:"hostcare_sha256"`
	}
	b, _ := json.Marshal(c.State)
	json.Unmarshal(b, &extra)
	if extra.Sums != nil {
		h.s.cfg.HostcareSHA256 = extra.Sums
	}
	role := "agent"
	for _, nd := range extra.Nodes {
		if nd.Name == *c.Node {
			role = nd.Role
		}
	}
	node := hcEnrolNode(t, h, *c.Node, role)
	before := hcView(t, h)
	method, path, _ := strings.Cut(c.Route, " ")
	var body []byte
	if len(c.Body) > 0 && string(c.Body) != "null" {
		body = c.Body
	}
	w := node.call(h, method, path, body)
	if w.Code != c.Status {
		t.Fatalf("status %d, want %d: %s", w.Code, c.Status, w.Body)
	}
	want := []byte(c.Answer)
	if string(c.Answer) == "null" || len(c.Answer) == 0 {
		want = nil
	}
	if (want == nil) != (w.Body.Len() == 0) || (want != nil && !jsonEqual(w.Body.Bytes(), want)) {
		t.Fatalf("answer\n got %s\nwant %s", w.Body, c.Answer)
	}
	after := hcView(t, h)
	expect := map[string]any{}
	for k, v := range before {
		expect[k] = v
	}
	for k, raw := range c.After {
		var v any
		if err := json.Unmarshal(raw, &v); err != nil {
			t.Fatal(err)
		}
		if _, known := before[k]; !known {
			t.Fatalf("after key %s isn't one this replay reads", k)
		}
		expect[k] = v
	}
	if !reflect.DeepEqual(after, expect) {
		g, _ := json.Marshal(after)
		e, _ := json.Marshal(expect)
		t.Fatalf("state after\n got %s\nwant %s", g, e)
	}
}

// §20.3, ruling R3: every join code carries the hostcare binaries' sums,
// the ones GET /node/hostcare-<arch> serves.
func TestCodeHasHostcareSums(t *testing.T) {
	h := newHarness(t)
	j := h.issue(t, "n4", "agent", "cloud", "main", "10.215.0.4")
	b, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(j.code, "pcj2."))
	if err != nil {
		t.Fatal(err)
	}
	var code struct {
		Hostcare map[string]string `json:"hostcare_sha256"`
	}
	if err := json.Unmarshal(b, &code); err != nil {
		t.Fatal(err)
	}
	if len(code.Hostcare) != 2 {
		t.Fatalf("hostcare_sha256 %v", code.Hostcare)
	}
	for _, arch := range []string{"amd64", "arm64"} {
		w := h.public("GET", "/node/hostcare-"+arch, nil, nil)
		sum := sha256.Sum256(w.Body.Bytes())
		if w.Code != 200 || code.Hostcare[arch] != hex.EncodeToString(sum[:]) {
			t.Fatalf("%s: %d, code %q, served %x", arch, w.Code, code.Hostcare[arch], sum)
		}
	}
}

// §20.4: the upgrade body is the four sums, its keys in the contract's order.
func TestUpgradeSendsHostcareSums(t *testing.T) {
	h := newHarness(t)
	srv, leaf, seen := agentServer(t, h, "n1")
	h.putState(t, func(st *nodeadmState) {
		st.Nodes["n1"] = &nodeRecord{Role: "server", Serial: certSerial(leaf), MeshIP: "10.215.0.1"}
	})
	a := agentClient{s: h.s, base: func(string) string { return srv.URL }}
	am, ar, hm, hr := strings.Repeat("1", 64), strings.Repeat("2", 64), strings.Repeat("3", 64), strings.Repeat("4", 64)
	if _, err := a.UpgradeAgent(context.Background(), "n1", "10.215.0.1",
		map[string]string{"amd64": am, "arm64": ar, "hostcare_amd64": hm, "hostcare_arm64": hr}); err != nil {
		t.Fatal(err)
	}
	want := `{"amd64":"` + am + `","arm64":"` + ar + `","hostcare_amd64":"` + hm + `","hostcare_arm64":"` + hr + `"}`
	if len(*seen) != 1 || (*seen)[0].body != want {
		t.Fatalf("sent %+v, want %s", *seen, want)
	}
}

// A sum nodeadm doesn't have means no upgrade request at all (fail closed).
func TestUpgradeAgentsNeedsEverySum(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	joined := h.now.Load().(time.Time)
	h.putState(t, func(st *nodeadmState) {
		st.Nodes["n2"] = &nodeRecord{Role: "server", MeshIP: "10.215.0.2", Serial: "aa:02", JoinedAt: &joined}
	})
	cl, err := h.s.clusterNodes(ctx)
	if err != nil {
		t.Fatal(err)
	}
	delete(h.s.cfg.HostcareSHA256, "arm64")
	h.s.upgradeAgents(ctx, cl, h.state(t))
	h.agents.mu.Lock()
	defer h.agents.mu.Unlock()
	if len(h.agents.upgrades) != 0 {
		t.Fatalf("asked without every sum: %v", h.agents.upgrades)
	}
}

// P4: a hostcare-only upgrade doesn't restart the nodeagent, so nothing
// waits for a new version and no survivor step is held; a new nodeagent
// still waits until the agent is back with another version. The sums are
// fixed per process, so each new set is a new Server over the same state,
// and only a nodeagent seen back is recorded there.
func TestHostcareOnlyUpgradeDoesNotWait(t *testing.T) {
	h := newHarness(t)
	vs := loadVectors(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	joined := h.now.Load().(time.Time)
	h.putState(t, func(st *nodeadmState) {
		st.Nodes["n2"] = &nodeRecord{Role: "server", MeshIP: "10.215.0.2", Serial: "aa:02", JoinedAt: &joined}
	})
	cl, err := h.s.clusterNodes(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// restartAfter < 0: the agent never restarts; else its version changes
	// at that health poll after the upgrade.
	var polls, restartAfter int
	var upgraded bool
	setRound := func(after int) {
		h.agents.mu.Lock()
		polls, restartAfter, upgraded = 0, after, false
		h.agents.mu.Unlock()
	}
	h.agents.mu.Lock()
	h.agents.versions = map[string]string{"n2": "1"}
	h.agents.onUpgrade = func() { upgraded = true } // with mu held
	h.agents.onHealth = func(string) {
		h.agents.mu.Lock()
		defer h.agents.mu.Unlock()
		if !upgraded {
			return
		}
		if polls++; polls == restartAfter {
			h.agents.versions["n2"] += "+"
		}
	}
	h.agents.mu.Unlock()
	sumsOf := func(c string) map[string]string {
		return map[string]string{"amd64": strings.Repeat(c, 64), "arm64": strings.Repeat(c, 64)}
	}
	// round: a new process serving these sums reconciles once.
	cfg, want := h.s.cfg, 0
	round := func(ctx context.Context, agent, hostcare string) (*Server, int) {
		t.Helper()
		next := cfg
		next.AgentSHA256, next.HostcareSHA256 = sumsOf(agent), sumsOf(hostcare)
		s := h.wire(t, next, vs)
		s.upgradeAgents(ctx, cl, h.state(t))
		want++
		h.agents.mu.Lock()
		defer h.agents.mu.Unlock()
		if len(h.agents.upgrades) != want {
			t.Fatalf("upgrades %v, want %d", h.agents.upgrades, want)
		}
		return s, polls
	}
	recorded := func(want string) {
		t.Helper()
		if want != "" {
			want = strings.Repeat(want, 128)
		}
		if got := h.state(t).Nodes["n2"].AgentSums; got != want {
			t.Fatalf("recorded nodeagent sums %q, want %q", got, want)
		}
	}

	setRound(3)
	if _, got := round(ctx, "1", "2"); got < 3 {
		t.Fatalf("the first upgrade didn't wait for the new version (%d polls)", got)
	}
	recorded("1")

	setRound(-1)
	s, got := round(ctx, "1", "3")
	if got != 0 || s.opGen.Load() != 0 {
		t.Fatalf("hostcare only: %d health polls after it, op generation %d", got, s.opGen.Load())
	}
	recorded("1")

	// Never seen back: nothing is recorded, not even the older sums (the
	// node may run either binary).
	setRound(-1)
	short, stop := context.WithTimeout(ctx, 300*time.Millisecond)
	defer stop()
	if _, got := round(short, "4", "3"); got == 0 {
		t.Fatal("a new nodeagent didn't wait")
	}
	recorded("")

	setRound(3)
	s, got = round(ctx, "4", "3")
	if got < 3 || s.opGen.Load() == 0 {
		t.Fatalf("a new nodeagent not yet seen back didn't wait (%d polls, op generation %d)", got, s.opGen.Load())
	}
	recorded("4")
	if ctx.Err() != nil {
		t.Fatal(ctx.Err())
	}
}

// Every edge nodeagent reports one version, so a real upgrade is never
// seen back: such a node isn't done. The next round asks it again, it
// answers current and its sums are recorded, so a later hostcare-only
// process doesn't wait.
func TestUnseenUpgradeIsAskedAgain(t *testing.T) {
	h := newHarness(t)
	vs := loadVectors(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	joined := h.now.Load().(time.Time)
	h.putState(t, func(st *nodeadmState) {
		st.Nodes["n2"] = &nodeRecord{Role: "server", MeshIP: "10.215.0.2", Serial: "aa:02", JoinedAt: &joined}
	})
	cl, err := h.s.clusterNodes(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var polls int
	h.agents.mu.Lock()
	h.agents.versions = map[string]string{"n2": "0.0.0-edge"}
	h.agents.onHealth = func(string) {
		h.agents.mu.Lock()
		defer h.agents.mu.Unlock()
		polls++
	}
	h.agents.mu.Unlock()
	// round: s reconciles once; the upgrades asked so far, the health polls
	// of this round, the nodeagent sums recorded.
	round := func(ctx context.Context, s *Server, answer string) (int, int, string) {
		t.Helper()
		h.agents.mu.Lock()
		h.agents.answer, polls = answer, 0
		h.agents.mu.Unlock()
		s.upgradeAgents(ctx, cl, h.state(t))
		h.agents.mu.Lock()
		defer h.agents.mu.Unlock()
		return len(h.agents.upgrades), polls, h.state(t).Nodes["n2"].AgentSums
	}

	short, stop := context.WithTimeout(ctx, 300*time.Millisecond)
	defer stop()
	if n, _, got := round(short, h.s, "upgraded"); n != 1 || got != "" {
		t.Fatalf("not seen back: %d asked, recorded %q", n, got)
	}
	sums := strings.Repeat("b", 64) + strings.Repeat("c", 64)
	if n, _, got := round(ctx, h.s, "current"); n != 2 || got != sums {
		t.Fatalf("the next round: %d asked, recorded %q", n, got)
	}
	if n, p, _ := round(ctx, h.s, "current"); n != 2 || p != 0 {
		t.Fatalf("a confirmed node asked again (%d asked, %d polls)", n, p)
	}
	cfg := h.s.cfg
	cfg.HostcareSHA256 = map[string]string{"amd64": strings.Repeat("e", 64), "arm64": strings.Repeat("f", 64)}
	next := h.wire(t, cfg, vs)
	if n, p, got := round(ctx, next, "upgraded"); n != 3 || p != 0 || got != sums || next.opGen.Load() != 0 {
		t.Fatalf("hostcare only: %d asked, %d polls, op generation %d", n, p, next.opGen.Load())
	}
	if ctx.Err() != nil {
		t.Fatal(ctx.Err())
	}
}
