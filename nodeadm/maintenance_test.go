package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	k8stesting "k8s.io/client-go/testing"
)

// Maintenance mode (POST /v1/nodes/{id}/maintenance, contract §20.2): a
// planned reboot. On: the quorum rules, the window (its end), the cordon,
// the Postgres switchover, the drain under the PDBs, Longhorn's eviction
// when every copy there can go elsewhere; never remediated while the
// window holds. Off: uncordoned, Longhorn's request lifted, the window
// gone. The window ends on its own (maintMax), recorded for the Hub.

func maintOn(h *harness, id string, confirm bool) (int, string) {
	w := h.internal(clientHub, "POST", "/v1/nodes/"+id+"/maintenance", map[string]any{"on": true, "confirm": confirm})
	return w.Code, w.Body.String()
}

func maintOff(h *harness, id string) (int, string) {
	w := h.internal(clientHub, "POST", "/v1/nodes/"+id+"/maintenance", map[string]any{"on": false, "confirm": false})
	return w.Code, w.Body.String()
}

func unschedulable(t *testing.T, h *harness, id string) bool {
	t.Helper()
	n, err := h.kube.CoreV1().Nodes().Get(context.Background(), id, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	return n.Spec.Unschedulable
}

func excluded(t *testing.T, h *harness, id string) bool {
	t.Helper()
	nodes, _, _, err := h.s.remediationInputs(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range nodes {
		if n.Name == id {
			return n.Excluded
		}
	}
	t.Fatalf("%s isn't a remediation input", id)
	return false
}

func fourNodes(t *testing.T) *harness {
	agent := nodeSpec{"n4", "agent", "cloud", "edge", "10.215.0.4", nil, nil, true, false}
	h := newHarness(t, baseNodes[0], baseNodes[1], baseNodes[2], agent)
	h.s.cfg.LonghornNS = "longhorn-system"
	h.withDynamic()
	h.putState(t, func(st *nodeadmState) {
		for _, n := range []string{"n2", "n3"} {
			st.Nodes[n] = &nodeRecord{Role: "server", Labelled: true}
		}
		st.Nodes["n4"] = &nodeRecord{Role: "agent", Labelled: true}
	})
	return h
}

func TestMaintenanceOnOff(t *testing.T) {
	h := fourNodes(t)
	code, body := maintOn(h, "n4", false)
	if code != 200 {
		t.Fatalf("on: %d %s", code, body)
	}
	var ans MaintenanceAnswer
	if err := json.Unmarshal([]byte(body), &ans); err != nil {
		t.Fatal(err)
	}
	if !ans.On || ans.Until != rfc3339(vecNow.Add(maintMax)) || ans.Node != "n4" {
		t.Fatalf("answer %+v: want on until %s", ans, rfc3339(vecNow.Add(maintMax)))
	}
	if !unschedulable(t, h, "n4") {
		t.Fatal("n4 isn't cordoned")
	}
	if st := h.state(t); st.Windows["n4"] == nil || !st.Maintenance["n4"] {
		t.Fatalf("no window or mark: %+v", st.Windows)
	}
	setReady(t, h, "n4", false)
	if !excluded(t, h, "n4") {
		t.Fatal("a node in maintenance is a remediation candidate")
	}
	snap, err := h.s.takeSnapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var got *SnapMaint
	for _, n := range snap.Nodes {
		if n.Name == "n4" {
			got = n.Maintenance
		} else if n.Maintenance != nil {
			t.Fatalf("%s shows maintenance", n.Name)
		}
	}
	if got == nil || got.Until != ans.Until || got.Since != rfc3339(vecNow) {
		t.Fatalf("snapshot maintenance %+v", got)
	}
	if code, body := maintOff(h, "n4"); code != 200 || !strings.Contains(body, `"on":false`) {
		t.Fatalf("off: %d %s", code, body)
	}
	if unschedulable(t, h, "n4") {
		t.Fatal("n4 still cordoned after off")
	}
	if st := h.state(t); st.Windows["n4"] != nil || st.Maintenance["n4"] {
		t.Fatal("the window or the mark is still there after off")
	}
	if excluded(t, h, "n4") {
		t.Fatal("remediation still skips n4 after off")
	}
	if code, body := maintOff(h, "n4"); code != 200 {
		t.Fatalf("off twice: %d %s", code, body)
	}
}

func TestMaintenanceQuorum(t *testing.T) {
	h := fourNodes(t)
	code, body := maintOn(h, "n2", false)
	if code != 409 || !strings.Contains(body, `"kind":"confirm_needed"`) || !strings.Contains(body, "leaves 2 servers") {
		t.Fatalf("n2 without confirm: %d %s", code, body)
	}
	if unschedulable(t, h, "n2") || h.state(t).Windows["n2"] != nil {
		t.Fatal("a refused maintenance cordoned or marked the node")
	}
	if code, body := maintOn(h, "n2", true); code != 200 {
		t.Fatalf("n2 confirmed: %d %s", code, body)
	}
	code, body = maintOn(h, "n3", true)
	if code != 409 || !strings.Contains(body, `"kind":"quorum_lost"`) {
		t.Fatalf("n3 with n2 in maintenance: %d %s", code, body)
	}
	if unschedulable(t, h, "n3") {
		t.Fatal("n3 cordoned although refused")
	}
	if code, body := maintOff(h, "n2"); code != 200 {
		t.Fatalf("off: %d %s", code, body)
	}
	setReady(t, h, "n3", false)
	code, body = maintOn(h, "n2", true)
	if code != 409 || !strings.Contains(body, `"kind":"quorum_lost"`) {
		t.Fatalf("n2 with n3 down: %d %s", code, body)
	}
	if code, body := maintOn(h, "n4", false); code != 200 {
		t.Fatalf("agent: %d %s", code, body)
	}
}

func TestMaintenanceLastServer(t *testing.T) {
	h := newHarness(t, baseNodes[0])
	h.withDynamic()
	code, body := maintOn(h, "n1", true)
	if code != 409 || !strings.Contains(body, `"kind":"last_server"`) {
		t.Fatalf("the only server: %d %s", code, body)
	}
}

func TestMaintenanceFourServersNoConfirm(t *testing.T) {
	n4 := nodeSpec{"n4", "server", "home", "main", "10.215.0.4", nil, nil, true, false}
	h := newHarness(t, baseNodes[0], baseNodes[1], baseNodes[2], n4)
	h.withDynamic()
	if code, body := maintOn(h, "n2", false); code != 200 {
		t.Fatalf("4 servers: %d %s", code, body)
	}
}

func TestMaintenanceDrainRefusedRollsBack(t *testing.T) {
	h := fourNodes(t)
	p := agentPod("keycloak-abc-xyz", coreNS, "n4", "keycloak-abc", "ReplicaSet", map[string]string{"pod-template-hash": "abc"})
	h.kube.CoreV1().Pods(coreNS).Create(context.Background(), p, metav1.CreateOptions{})
	evictReactor(h, map[string]bool{p.Name: true})
	code, body := maintOn(h, "n4", false)
	if code != 409 || !strings.Contains(body, `"kind":"replica_minimum"`) {
		t.Fatalf("drain refused: %d %s", code, body)
	}
	if unschedulable(t, h, "n4") {
		t.Fatal("n4 left cordoned after a refused maintenance")
	}
	if st := h.state(t); st.Windows["n4"] != nil || st.Maintenance["n4"] {
		t.Fatal("the mark is left after a refused maintenance")
	}
}

func TestMaintenanceExpires(t *testing.T) {
	h := fourNodes(t)
	if code, body := maintOn(h, "n4", false); code != 200 {
		t.Fatalf("on: %d %s", code, body)
	}
	setReady(t, h, "n4", false)
	h.setNow(vecNow.Add(maintMax - time.Second))
	h.s.expireMaintenance(context.Background())
	if !excluded(t, h, "n4") || !unschedulable(t, h, "n4") {
		t.Fatal("the window ended before its time")
	}
	// Past its end: remediation counts the node even before the round.
	h.setNow(vecNow.Add(maintMax + time.Second))
	if excluded(t, h, "n4") {
		t.Fatal("an expired window still keeps n4 out of remediation")
	}
	h.s.expireMaintenance(context.Background())
	st := h.state(t)
	if st.Windows["n4"] != nil || st.Maintenance["n4"] || unschedulable(t, h, "n4") {
		t.Fatal("the expired maintenance wasn't ended (mark, window or cordon left)")
	}
	if len(st.MaintExpired) != 1 || st.MaintExpired[0].Node != "n4" || st.MaintExpired[0].At != rfc3339(vecNow.Add(maintMax+time.Second)) ||
		st.MaintExpired[0].Seq != 1 {
		t.Fatalf("expiry record %+v", st.MaintExpired)
	}
	if !strings.Contains(h.logs.String(), "maintenance ended on its own") {
		t.Fatal("the expiry isn't logged")
	}
	snap, err := h.s.takeSnapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.MaintenanceExpired) != 1 || snap.MaintenanceExpired[0] != st.MaintExpired[0] {
		t.Fatalf("snapshot's expiries %+v", snap.MaintenanceExpired)
	}
	for i := 0; i < maintExpiredKeep+5; i++ {
		if code, body := maintOn(h, "n4", false); code != 200 {
			t.Fatalf("on %d: %d %s", i, code, body)
		}
		h.setNow(h.s.now().Add(maintMax + time.Second))
		h.s.expireMaintenance(context.Background())
	}
	if st := h.state(t); len(st.MaintExpired) != maintExpiredKeep || st.MaintExpired[len(st.MaintExpired)-1].Seq != int64(maintExpiredKeep+6) {
		t.Fatalf("kept %d, last %+v", len(st.MaintExpired), st.MaintExpired[len(st.MaintExpired)-1])
	}
}

func TestMaintenanceLonghorn(t *testing.T) {
	// The volume on two of three storage nodes: n3's copy can go to n1.
	h := fourNodes(t)
	h.s.timing.Poll = time.Millisecond
	d := h.withDynamic(lhNode("n1"), lhNode("n2"), lhNode("n3"), lhReplica("v-r-2", "n2", "v"), lhReplica("v-r-3", "n3", "v"), lhVolume("v", "n2"))
	d.PrependReactor("patch", "nodes", func(a k8stesting.Action) (bool, runtime.Object, error) {
		if p := string(a.(k8stesting.PatchAction).GetPatch()); strings.Contains(p, `"evictionRequested":true`) {
			_ = d.Tracker().Delete(gvrLonghornReplica, "longhorn-system", "v-r-3")
		}
		return false, nil, nil
	})
	code, body := maintOn(h, "n3", true)
	if code != 200 || !strings.Contains(body, `"storage":"done"`) {
		t.Fatalf("on n3: %d %s", code, body)
	}
	if !h.state(t).Windows["n3"].LHEvicted {
		t.Fatal("the eviction isn't recorded")
	}
	if code, body := maintOff(h, "n3"); code != 200 {
		t.Fatalf("off: %d %s", code, body)
	}
	ps := evictPatches(h)
	if len(ps) != 2 || !strings.Contains(ps[1], `"evictionRequested":false`) || !strings.Contains(ps[1], `"allowScheduling":true`) {
		t.Fatalf("patches %v: want the eviction, then its lift", ps)
	}

	// Every storage node holds a copy: nothing can move, Longhorn isn't asked.
	h = fourNodes(t)
	h.withDynamic(lhNode("n1"), lhNode("n2"), lhNode("n3"), lhReplica("w-r-1", "n1", "w"), lhReplica("w-r-2", "n2", "w"), lhReplica("w-r-3", "n3", "w"))
	code, body = maintOn(h, "n3", true)
	if code != 200 || !strings.Contains(body, "w has no other node to go to") {
		t.Fatalf("on n3, nowhere to go: %d %s", code, body)
	}
	if ps := evictPatches(h); len(ps) != 0 {
		t.Fatalf("Longhorn was asked to evict: %v", ps)
	}
	if code, _ := maintOff(h, "n3"); code != 200 {
		t.Fatal("off")
	}
	if ps := evictPatches(h); len(ps) != 0 {
		t.Fatalf("an eviction nodeadm never asked was lifted: %v", ps)
	}
}

func TestMaintenanceRefusesBeingRemoved(t *testing.T) {
	h := fourNodes(t)
	h.putState(t, func(st *nodeadmState) { st.Nodes["n4"].Removed = true })
	if code, body := maintOn(h, "n4", false); code != 409 || !strings.Contains(body, "being removed") {
		t.Fatalf("a removed node: %d %s", code, body)
	}
	if code, body := maintOn(h, "n9", false); code != 404 {
		t.Fatalf("unknown: %d %s", code, body)
	}
}

// HA follow-ups 4, item 1 (VM run 47544097788: `ha maintenance vm2 on`
// drained nodeadm off vm2 mid-request, unexpected EOF): on nodeadm's own
// node every other pod is drained, the state completed and answered
// (nodeadm_moves), and only then does nodeadm evict its own pod, holding
// the op lock meanwhile; a caller gone mid-way never leaves the node half
// in maintenance; `on` again is the same state.

// evictLog records the evictions in order and deletes the pods (as the
// API would, once their grace ends).
func evictLog(h *harness) func() []string {
	var mu sync.Mutex
	var got []string
	h.kube.PrependReactor("create", "pods", func(a k8stesting.Action) (bool, runtime.Object, error) {
		ca, ok := a.(k8stesting.CreateAction)
		if !ok || ca.GetSubresource() != "eviction" {
			return false, nil, nil
		}
		name := ca.GetObject().(interface{ GetName() string }).GetName()
		mu.Lock()
		got = append(got, a.GetNamespace()+"/"+name)
		mu.Unlock()
		_ = h.kube.Tracker().Delete(schema.GroupVersionResource{Version: "v1", Resource: "pods"}, a.GetNamespace(), name)
		return true, nil, nil
	})
	return func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string{}, got...)
	}
}

func nodeadmOn(t *testing.T, h *harness, node string) {
	t.Helper()
	ctx := context.Background()
	for _, p := range []*corev1.Pod{
		agentPod("nodeadm-0", "portcullis-nodeadm", node, "nodeadm-abc", "ReplicaSet", nil),
		agentPod("keycloak-abc-xyz", coreNS, node, "keycloak-abc", "ReplicaSet", nil),
	} {
		if _, err := h.kube.CoreV1().Pods(p.Namespace).Create(ctx, p, metav1.CreateOptions{}); err != nil {
			t.Fatal(err)
		}
	}
}

func TestMaintenanceNodeadmOwnNode(t *testing.T) {
	h := fourNodes(t)
	h.s.timing.SelfMove, h.s.timing.SelfHold = 50*time.Millisecond, 300*time.Millisecond
	nodeadmOn(t, h, "n2")
	evicted := evictLog(h)
	code, body := maintOn(h, "n2", true)
	if code != 200 || !strings.Contains(body, `"nodeadm_moves":true`) {
		t.Fatalf("on nodeadm's node: %d %s", code, body)
	}
	// Answered: everything else drained and recorded, nodeadm still there.
	if got := evicted(); len(got) != 1 || got[0] != coreNS+"/keycloak-abc-xyz" {
		t.Fatalf("evictions at the answer %v: want only keycloak (nodeadm after its answer)", got)
	}
	if st := h.state(t); st.Windows["n2"] == nil || !st.Maintenance["n2"] || !unschedulable(t, h, "n2") {
		t.Fatal("the answer came before the window, the mark or the cordon")
	}
	if h.s.opMu.TryLock() {
		h.s.opMu.Unlock()
		t.Fatal("the op lock is free while nodeadm is leaving: another op could start on it")
	}
	deadline := time.Now().Add(2 * time.Second)
	for !slices.Contains(evicted(), "portcullis-nodeadm/nodeadm-0") {
		if time.Now().After(deadline) {
			t.Fatalf("nodeadm's own pod never evicted after its answer: %v", evicted())
		}
		time.Sleep(5 * time.Millisecond)
	}
	for !h.s.opMu.TryLock() {
		if time.Now().After(deadline) {
			t.Fatal("the op lock never released after SelfHold")
		}
		time.Sleep(5 * time.Millisecond)
	}
	h.s.opMu.Unlock()
	if !strings.Contains(h.logs.String(), "nodeadm leaving the node it drained") {
		t.Fatal("the move isn't logged")
	}
	// Idempotent: on again (the new nodeadm, a retry) is the same state.
	w0 := *h.state(t).Windows["n2"]
	code, body = maintOn(h, "n2", true)
	if code != 200 || strings.Contains(body, "nodeadm_moves") || !strings.Contains(body, `"on":true`) {
		t.Fatalf("on again: %d %s", code, body)
	}
	if st := h.state(t); st.Windows["n2"] == nil || st.Windows["n2"].Since != w0.Since || !st.Maintenance["n2"] || !unschedulable(t, h, "n2") {
		t.Fatalf("on again changed the window or the mark: %+v", st.Windows["n2"])
	}
}

func TestMaintenanceOtherNodeNoMove(t *testing.T) {
	h := fourNodes(t)
	nodeadmOn(t, h, "n3")
	evicted := evictLog(h)
	code, body := maintOn(h, "n4", false)
	if code != 200 || strings.Contains(body, "nodeadm_moves") {
		t.Fatalf("on another node: %d %s", code, body)
	}
	time.Sleep(20 * time.Millisecond)
	if slices.Contains(evicted(), "portcullis-nodeadm/nodeadm-0") {
		t.Fatal("nodeadm evicted itself for another node's maintenance")
	}
}

func TestMaintenanceCallerGone(t *testing.T) {
	h := fourNodes(t)
	h.s.timing.SelfMove = time.Hour // never within the test: only the state matters here
	nodeadmOn(t, h, "n2")
	ctx, cancel := context.WithCancel(context.Background())
	// The caller goes away at the first eviction (its own pod drained); the
	// pod goes a moment later, so the drain is still waiting for it.
	var mu sync.Mutex
	var evictedNames []string
	h.kube.PrependReactor("create", "pods", func(a k8stesting.Action) (bool, runtime.Object, error) {
		ca, ok := a.(k8stesting.CreateAction)
		if !ok || ca.GetSubresource() != "eviction" {
			return false, nil, nil
		}
		cancel()
		ns, name := a.GetNamespace(), ca.GetObject().(interface{ GetName() string }).GetName()
		mu.Lock()
		evictedNames = append(evictedNames, ns+"/"+name)
		mu.Unlock()
		go func() {
			time.Sleep(30 * time.Millisecond)
			_ = h.kube.Tracker().Delete(schema.GroupVersionResource{Version: "v1", Resource: "pods"}, ns, name)
		}()
		return true, nil, nil
	})
	evicted := func() []string { mu.Lock(); defer mu.Unlock(); return append([]string{}, evictedNames...) }
	b, _ := json.Marshal(map[string]any{"on": true, "confirm": true})
	req := httptest.NewRequest("POST", "/v1/nodes/n2/maintenance", bytes.NewReader(b)).WithContext(ctx)
	c := h.clients[clientHub]
	req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{c}}
	w := httptest.NewRecorder()
	h.s.InternalHandler().ServeHTTP(w, req)
	if w.Code != 200 {
		t.Fatalf("the caller gone mid-drain: %d %s (the operation must finish)", w.Code, w.Body.String())
	}
	if st := h.state(t); st.Windows["n2"] == nil || !st.Maintenance["n2"] || !unschedulable(t, h, "n2") {
		t.Fatal("the node is half in maintenance after its caller went away")
	}
	if got := evicted(); !slices.Contains(got, coreNS+"/keycloak-abc-xyz") {
		t.Fatalf("the drain stopped with its caller: %v", got)
	}
}

// The drain route on nodeadm's own node: the same order (204 first, then
// nodeadm's own pod).
func TestDrainNodeadmOwnNode(t *testing.T) {
	n4 := nodeSpec{"n4", "server", "home", "main", "10.215.0.4", nil, nil, true, false}
	n5 := nodeSpec{"n5", "server", "home", "main", "10.215.0.5", nil, nil, true, false}
	h := newHarness(t, baseNodes[0], baseNodes[1], baseNodes[2], n4, n5)
	h.withDynamic()
	h.s.timing.SelfMove = 20 * time.Millisecond
	nodeadmOn(t, h, "n2")
	evicted := evictLog(h)
	w := h.internal(clientHub, "POST", "/v1/nodes/n2/drain", struct{}{})
	if w.Code != 204 {
		t.Fatalf("drain: %d %s", w.Code, w.Body.String())
	}
	if got := evicted(); len(got) != 1 || got[0] != coreNS+"/keycloak-abc-xyz" {
		t.Fatalf("evictions at the answer %v: want only keycloak", got)
	}
	deadline := time.Now().Add(2 * time.Second)
	for !slices.Contains(evicted(), "portcullis-nodeadm/nodeadm-0") {
		if time.Now().After(deadline) {
			t.Fatalf("nodeadm never left the drained node: %v", evicted())
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// HA follow-ups 4 (VM run 47611206565): Longhorn's instance manager on the
// node refuses its eviction (its PDB) while a pod there still uses a
// volume; the drain evicts that pod first, waits for it, then the
// instance manager: maintenance on succeeds.
func TestMaintenanceDrainsLonghornLast(t *testing.T) {
	h := fourNodes(t)
	ctx := context.Background()
	app := agentPod("hub-abc-xyz", coreNS, "n4", "hub-abc", "ReplicaSet", nil)
	im := agentPod("instance-manager-0240", "longhorn-system", "n4", "instance-manager-0240", "InstanceManager", nil)
	for _, p := range []*corev1.Pod{im, app} { // the list order the API answered in the VM run
		if _, err := h.kube.CoreV1().Pods(p.Namespace).Create(ctx, p, metav1.CreateOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	h.kube.PrependReactor("create", "pods", func(a k8stesting.Action) (bool, runtime.Object, error) {
		ca, ok := a.(k8stesting.CreateAction)
		if !ok || ca.GetSubresource() != "eviction" {
			return false, nil, nil
		}
		name := ca.GetObject().(interface{ GetName() string }).GetName()
		if name == im.Name {
			if _, err := h.kube.Tracker().Get(schema.GroupVersionResource{Version: "v1", Resource: "pods"}, coreNS, app.Name); err == nil {
				return true, nil, apierrors.NewTooManyRequests("Cannot evict pod as it would violate the pod's disruption budget.", 1)
			}
		}
		_ = h.kube.Tracker().Delete(schema.GroupVersionResource{Version: "v1", Resource: "pods"}, a.GetNamespace(), name)
		return true, nil, nil
	})
	if code, body := maintOn(h, "n4", false); code != 200 {
		t.Fatalf("on with a Longhorn instance manager there: %d %s", code, body)
	}
	for _, p := range []*corev1.Pod{app, im} {
		if _, err := h.kube.CoreV1().Pods(p.Namespace).Get(ctx, p.Name, metav1.GetOptions{}); err == nil {
			t.Fatalf("%s/%s not drained", p.Namespace, p.Name)
		}
	}
}
