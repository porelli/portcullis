package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	storagev1 "k8s.io/api/storage/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	k8stesting "k8s.io/client-go/testing"
)

// oosEvents records, in order, the out-of-service taint put on a Node
// (by a patch) and each Node delete; with detach, a patch that puts the
// taint deletes that node's VolumeAttachments (Kubernetes' force-detach).
type oosEvents struct {
	mu  sync.Mutex
	got []string
}

func (e *oosEvents) add(s string) { e.mu.Lock(); e.got = append(e.got, s); e.mu.Unlock() }
func (e *oosEvents) list() string { e.mu.Lock(); defer e.mu.Unlock(); return strings.Join(e.got, " ") }

func watchOutOfService(t *testing.T, h *harness, detach bool) *oosEvents {
	ev := &oosEvents{}
	h.kube.PrependReactor("patch", "nodes", func(a k8stesting.Action) (bool, runtime.Object, error) {
		p := a.(k8stesting.PatchAction)
		if strings.Contains(string(p.GetPatch()), taintOutOfService) {
			ev.add("oos:" + p.GetName())
			if detach {
				go func(name string) {
					l, _ := h.kube.StorageV1().VolumeAttachments().List(context.Background(), metav1.ListOptions{})
					for _, va := range l.Items {
						if va.Spec.NodeName == name {
							h.kube.StorageV1().VolumeAttachments().Delete(context.Background(), va.Name, metav1.DeleteOptions{})
						}
					}
				}(p.GetName())
			}
		}
		return false, nil, nil
	})
	h.kube.PrependReactor("delete", "nodes", func(a k8stesting.Action) (bool, runtime.Object, error) {
		ev.add("delete:" + a.(k8stesting.DeleteAction).GetName())
		return false, nil, nil
	})
	return ev
}

func putLease(t *testing.T, h *harness, node string, renewed time.Time) {
	t.Helper()
	d := int32(40)
	rt := metav1.NewMicroTime(renewed)
	l := &coordinationv1.Lease{ObjectMeta: metav1.ObjectMeta{Name: node, Namespace: "kube-node-lease"},
		Spec: coordinationv1.LeaseSpec{HolderIdentity: &node, LeaseDurationSeconds: &d, RenewTime: &rt}}
	ctx := context.Background()
	h.kube.CoordinationV1().Leases("kube-node-lease").Delete(ctx, node, metav1.DeleteOptions{})
	if _, err := h.kube.CoordinationV1().Leases("kube-node-lease").Create(ctx, l, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
}

func setReady(t *testing.T, h *harness, node string, ready bool) {
	t.Helper()
	ctx := context.Background()
	n, err := h.kube.CoreV1().Nodes().Get(ctx, node, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	st := corev1.ConditionFalse
	if ready {
		st = corev1.ConditionTrue
	}
	n.Status.Conditions = []corev1.NodeCondition{{Type: corev1.NodeReady, Status: st}}
	if _, err := h.kube.CoreV1().Nodes().UpdateStatus(ctx, n, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
}

func attachVolume(t *testing.T, h *harness, node, pv string) {
	t.Helper()
	va := &storagev1.VolumeAttachment{ObjectMeta: metav1.ObjectMeta{Name: "csi-" + pv},
		Spec: storagev1.VolumeAttachmentSpec{Attacher: "driver.longhorn.io", NodeName: node, Source: storagev1.VolumeAttachmentSource{PersistentVolumeName: &pv}}}
	if _, err := h.kube.StorageV1().VolumeAttachments().Create(context.Background(), va, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
}

// revokeHarness: n2 (the server to revoke) is down: NotReady, its Node
// lease stale (renewed 10 min ago), no survivor lists it a mesh peer.
func revokeHarness(t *testing.T, fence, detach time.Duration) *harness {
	agent := nodeSpec{"n4", "agent", "cloud", "edge", "10.215.0.4", nil, nil, true, false}
	n2 := nodeSpec{"n2", "server", "home", "main", "10.215.0.2", []string{"192.0.2.12"}, nil, false, false}
	h := newHarness(t, baseNodes[0], n2, baseNodes[2], agent)
	h.agents.onRotate = h.bootFollows
	h.s.timing.Fence, h.s.timing.Detach, h.s.timing.Cutoff = fence, detach, 300*time.Millisecond
	h.s.cutOffCheck = nil // the real evidence
	h.agents.mu.Lock()
	h.agents.meshState = true // every survivor answers with its (empty) mesh state
	h.agents.mu.Unlock()
	putLease(t, h, "n2", time.Now().Add(-10*time.Minute))
	// The enrolled mesh keys (key-<id>, what the fake nodeagents report).
	h.putState(t, func(st *nodeadmState) {
		st.Nodes["n1"] = &nodeRecord{Role: "server", MeshIP: "10.215.0.1", Mesh: MeshReport{Pub: "key-n1"}}
		st.Nodes["n2"] = &nodeRecord{Role: "server", Serial: "12:34", MeshIP: "10.215.0.2", Mesh: MeshReport{Pub: "key-n2"}}
		st.Nodes["n3"] = &nodeRecord{Role: "server", MeshIP: "10.215.0.3", Mesh: MeshReport{Pub: "key-n3"}}
		st.Nodes["n4"] = &nodeRecord{Role: "agent", Serial: "12:44", MeshIP: "10.215.0.4", Mesh: MeshReport{Pub: "key-n4"}}
		// Their pod networks, as nodeadm recorded them.
		st.NodeNet = map[string]*nodeNet{}
		for i, n := range []string{"n1", "n2", "n3", "n4"} {
			st.NodeNet[n] = &nodeNet{PodCIDR: "10.42." + string(rune('1'+i)) + ".0/24"}
		}
	})
	return h
}

// TestRevokePutsServerOutOfServiceFirst (Task 33b VM run 15, ruling A): a
// server's revoke puts its Node out of service (exactly the taint), only
// once it has been proven cut off for T_fence, and deletes the Node only
// once no VolumeAttachment names it (another node's attachment is no
// matter).
func TestRevokePutsServerOutOfServiceFirst(t *testing.T) {
	h := revokeHarness(t, 300*time.Millisecond, 5*time.Second)
	attachVolume(t, h, "n2", "pvc-hub-state")
	attachVolume(t, h, "n1", "pvc-domains")
	ev := watchOutOfService(t, h, true)
	start := time.Now()
	if w := h.internal(clientHub, "DELETE", "/v1/nodes/n2?mode=revoke", nil); w.Code != 204 {
		t.Fatalf("revoke n2: %d %s", w.Code, w.Body)
	}
	if got := ev.list(); got != "oos:n2 delete:n2" {
		t.Fatalf("events %q, want the taint, then the Node delete", got)
	}
	if el := time.Since(start); el < 300*time.Millisecond {
		t.Fatalf("the taint came %v after the revoke started, before T_fence of proof", el)
	}
	if !strings.Contains(h.logs.String(), "is cut off (NotReady, its lease stale, no pcmesh or flannel-wg peer) for T_fence") {
		t.Fatal("the cut-off proof isn't logged")
	}
	l, _ := h.kube.StorageV1().VolumeAttachments().List(context.Background(), metav1.ListOptions{})
	if len(l.Items) != 1 || l.Items[0].Spec.NodeName != "n1" {
		t.Fatalf("attachments %+v: want only n1's left", l.Items)
	}
	if op := h.state(t).Ops["n2"]; op != nil {
		t.Fatalf("the revoke didn't finish: %+v", op)
	}
}

// TestRevokeKeepsNodeWhileAttached: volumes still attached after the
// taint park the revoke before node_deleted, naming them (the Node kept,
// the security steps done); once they detach, the retry finishes.
func TestRevokeKeepsNodeWhileAttached(t *testing.T) {
	h := revokeHarness(t, 0, 50*time.Millisecond)
	attachVolume(t, h, "n2", "pvc-hub-state")
	ev := watchOutOfService(t, h, false)
	w := h.internal(clientHub, "DELETE", "/v1/nodes/n2?mode=revoke", nil)
	if w.Code/100 == 2 {
		t.Fatalf("revoke with an attached volume: %d %s", w.Code, w.Body)
	}
	op := h.state(t).Ops["n2"]
	if op == nil || op.Step != "applied" || !strings.Contains(op.LastError, "volumes are still attached to it (pvc-hub-state)") {
		t.Fatalf("op %+v: want it parked before out_of_service, naming the volume", op)
	}
	if !nodeExists(t, h, "n2") {
		t.Fatal("n2's Node was deleted with a volume attached")
	}
	if r := h.state(t).Nodes["n2"]; r == nil || !r.Removed {
		t.Fatalf("the security steps aren't done: %+v", r)
	}
	n, _ := h.kube.CoreV1().Nodes().Get(context.Background(), "n2", metav1.GetOptions{})
	oos := 0
	for _, tt := range n.Spec.Taints {
		if isOutOfService(tt) {
			oos++
		} else if tt.Key == taintOutOfService {
			t.Fatalf("an out-of-service taint of another shape: %+v", tt)
		}
	}
	if oos != 1 {
		t.Fatalf("taints %+v: want the out-of-service taint once", n.Spec.Taints)
	}
	// Detached: the retry finishes, without a second taint patch.
	h.kube.StorageV1().VolumeAttachments().Delete(context.Background(), "csi-pvc-hub-state", metav1.DeleteOptions{})
	h.resume(t, "n2")
	if got := ev.list(); got != "oos:n2 delete:n2" {
		t.Fatalf("events %q", got)
	}
	if op := h.state(t).Ops["n2"]; op != nil {
		t.Fatalf("the revoke didn't finish: %+v", op)
	}
}

// TestRevokeAgentOutOfService (Task 33b review I2): an agent's revoke
// puts its Node out of service too, under the same proof (core placement
// lets the Hub or a stateful app run on a non-small agent at main), and
// deletes it only once its volumes are detached.
func TestRevokeAgentOutOfService(t *testing.T) {
	h := revokeHarness(t, 50*time.Millisecond, 5*time.Second)
	setReady(t, h, "n2", true) // every server up: an agent's revoke applies its tokens to all
	setReady(t, h, "n4", false)
	putLease(t, h, "n4", time.Now().Add(-10*time.Minute))
	attachVolume(t, h, "n4", "pvc-hub-state")
	ev := watchOutOfService(t, h, true)
	// Ready and its lease fresh: no taint.
	setReady(t, h, "n4", true)
	if w := h.internal(clientHub, "DELETE", "/v1/nodes/n4?mode=revoke", nil); w.Code != 409 || !strings.Contains(w.Body.String(), "waiting for n4 to be cut off: its Node is Ready") {
		t.Fatalf("revoke of a Ready agent: %d %s", w.Code, w.Body)
	}
	if got := ev.list(); got != "" {
		t.Fatalf("events %q: an agent not proven cut off was tainted or deleted", got)
	}
	setReady(t, h, "n4", false)
	if w := h.internal(clientHub, "DELETE", "/v1/nodes/n4?mode=revoke", nil); w.Code != 204 {
		t.Fatalf("revoke n4: %d %s", w.Code, w.Body)
	}
	if got := ev.list(); got != "oos:n4 delete:n4" {
		t.Fatalf("events %q: want the taint, then the Node delete", got)
	}
}

// TestRevokeNoTaintWithoutCutOffProof (security review of ruling A): a
// server still Ready, one whose Node lease is fresh, one still a mesh
// peer of a survivor (a handshake after the revoke), and one whose
// survivor's nodeagent doesn't answer are never put out of service: the
// revoke parks with cutoff_pending naming why, the Node and its volumes
// kept; proven cut off, the retry finishes.
func TestRevokeNoTaintWithoutCutOffProof(t *testing.T) {
	recent := time.Now().UTC().Add(time.Hour).Format(time.RFC3339) // after the revoke (vecNow)
	// The revoke starts at vecNow (the harness clock), a whole second: the
	// boundary is vecNow − handshakeSkew.
	sameSec := vecNow.UTC().Format(time.RFC3339)
	skewed := vecNow.Add(-3 * time.Second).UTC().Format(time.RFC3339)
	after3 := vecNow.Add(3 * time.Second).UTC().Format(time.RFC3339)
	for _, c := range []struct {
		name, why string
		setup     func(t *testing.T, h *harness)
		heal      func(t *testing.T, h *harness)
	}{
		{"still Ready", "its Node is Ready",
			func(t *testing.T, h *harness) { setReady(t, h, "n2", true) },
			func(t *testing.T, h *harness) { setReady(t, h, "n2", false) }},
		{"fresh lease", "its Node lease was renewed",
			func(t *testing.T, h *harness) { putLease(t, h, "n2", time.Now()) },
			func(t *testing.T, h *harness) { putLease(t, h, "n2", time.Now().Add(-10*time.Minute)) }},
		{"still in a survivor's plan", "still a mesh peer of n1 (its plan)",
			func(t *testing.T, h *harness) {
				h.agents.mu.Lock()
				h.agents.peers = map[string]string{"n1": `{"n2":{"latest_handshake":null,"endpoint":null}}`}
				h.agents.mu.Unlock()
			},
			func(t *testing.T, h *harness) { h.agents.mu.Lock(); h.agents.peers = nil; h.agents.mu.Unlock() }},
		{"still a device peer for its mesh address", "n1's WireGuard device still has a peer for 10.215.0.2 (key key-n2)",
			func(t *testing.T, h *harness) {
				h.agents.mu.Lock()
				h.agents.devPeers = map[string]string{"n1": `{"key-n2":{"latest_handshake":null,"endpoint":null,"allowed_ips":["10.215.0.2/32"]}}`}
				h.agents.mu.Unlock()
			},
			func(t *testing.T, h *harness) { h.agents.mu.Lock(); h.agents.devPeers = nil; h.agents.mu.Unlock() }},
		{"a handshake after the start from a key no longer in the plan", "n3 saw a handshake at " + recent + " from key key-gone, which isn't a surviving node's enrolled key",
			func(t *testing.T, h *harness) {
				h.agents.mu.Lock()
				h.agents.devPeers = map[string]string{"n3": `{"key-gone":{"latest_handshake":"` + recent + `","endpoint":null,"allowed_ips":[]}}`}
				h.agents.mu.Unlock()
			},
			func(t *testing.T, h *harness) { h.agents.mu.Lock(); h.agents.devPeers = nil; h.agents.mu.Unlock() }},
		{"a same-second handshake from the revoked key", "n3 saw a handshake at " + sameSec + " from key key-n2",
			func(t *testing.T, h *harness) {
				h.agents.mu.Lock()
				h.agents.devPeers = map[string]string{"n3": `{"key-n2":{"latest_handshake":"` + sameSec + `","endpoint":null,"allowed_ips":[]}}`}
				h.agents.mu.Unlock()
			},
			func(t *testing.T, h *harness) { h.agents.mu.Lock(); h.agents.devPeers = nil; h.agents.mu.Unlock() }},
		{"a handshake 3 s before the start (inside the skew)", "n3 saw a handshake at " + skewed + " from key key-x",
			func(t *testing.T, h *harness) {
				h.agents.mu.Lock()
				h.agents.devPeers = map[string]string{"n3": `{"key-x":{"latest_handshake":"` + skewed + `","endpoint":null,"allowed_ips":[]}}`}
				h.agents.mu.Unlock()
			},
			func(t *testing.T, h *harness) { h.agents.mu.Lock(); h.agents.devPeers = nil; h.agents.mu.Unlock() }},
		{"a handshake 3 s after the start", "n1 saw a handshake at " + after3 + " from key key-x",
			func(t *testing.T, h *harness) {
				h.agents.mu.Lock()
				h.agents.devPeers = map[string]string{"n1": `{"key-x":{"latest_handshake":"` + after3 + `","endpoint":null,"allowed_ips":[]}}`}
				h.agents.mu.Unlock()
			},
			func(t *testing.T, h *harness) { h.agents.mu.Lock(); h.agents.devPeers = nil; h.agents.mu.Unlock() }},
		{"a survivor reporting a mesh_pub that isn't its enrolled key", "n3 reports a mesh key that isn't its enrolled one (not proven)",
			func(t *testing.T, h *harness) {
				h.agents.mu.Lock()
				h.agents.pubs = map[string]string{"n3": "key-n2"} // vouching for the revoked key
				h.agents.mu.Unlock()
			},
			func(t *testing.T, h *harness) { h.agents.mu.Lock(); h.agents.pubs = nil; h.agents.mu.Unlock() }},
		{"a survivor vouching for another key by its mesh_pub", "n3 saw a handshake at " + after3 + " from key key-x, which isn't a surviving node's enrolled key",
			func(t *testing.T, h *harness) {
				h.agents.mu.Lock()
				h.agents.pubs = map[string]string{"n1": "key-x"} // asked first
				h.agents.devPeers = map[string]string{"n3": `{"key-x":{"latest_handshake":"` + after3 + `","endpoint":null,"allowed_ips":[]}}`}
				h.agents.mu.Unlock()
			},
			func(t *testing.T, h *harness) {
				h.agents.mu.Lock()
				h.agents.pubs, h.agents.devPeers = nil, nil
				h.agents.mu.Unlock()
			}},
		{"the revoked node's enrolled key held by a survivor under other allowed IPs", "n1's WireGuard device still holds the revoked node's enrolled key key-n2",
			func(t *testing.T, h *harness) {
				h.agents.mu.Lock()
				h.agents.devPeers = map[string]string{"n1": `{"key-n2":{"latest_handshake":null,"endpoint":null,"allowed_ips":["10.215.0.77/32"]}}`}
				h.agents.mu.Unlock()
			},
			func(t *testing.T, h *harness) { h.agents.mu.Lock(); h.agents.devPeers = nil; h.agents.mu.Unlock() }},
		{"peers missing", "n1 reported no mesh state",
			func(t *testing.T, h *harness) {
				h.agents.mu.Lock()
				h.agents.peers = map[string]string{"n1": ""}
				h.agents.mu.Unlock()
			},
			func(t *testing.T, h *harness) { h.agents.mu.Lock(); h.agents.peers = nil; h.agents.mu.Unlock() }},
		{"peers null", "n1 reported no mesh state",
			func(t *testing.T, h *harness) {
				h.agents.mu.Lock()
				h.agents.peers = map[string]string{"n1": "null"}
				h.agents.mu.Unlock()
			},
			func(t *testing.T, h *harness) { h.agents.mu.Lock(); h.agents.peers = nil; h.agents.mu.Unlock() }},
		{"device_peers missing", "n3 reported no mesh state",
			func(t *testing.T, h *harness) {
				h.agents.mu.Lock()
				h.agents.devPeers = map[string]string{"n3": ""}
				h.agents.mu.Unlock()
			},
			func(t *testing.T, h *harness) { h.agents.mu.Lock(); h.agents.devPeers = nil; h.agents.mu.Unlock() }},
		{"device_peers null", "n3 reported no mesh state",
			func(t *testing.T, h *harness) {
				h.agents.mu.Lock()
				h.agents.devPeers = map[string]string{"n3": "null"}
				h.agents.mu.Unlock()
			},
			func(t *testing.T, h *harness) { h.agents.mu.Lock(); h.agents.devPeers = nil; h.agents.mu.Unlock() }},
		{"a missing Lease", "its Node lease is missing (not proven)",
			func(t *testing.T, h *harness) {
				h.kube.CoordinationV1().Leases("kube-node-lease").Delete(context.Background(), "n2", metav1.DeleteOptions{})
			},
			func(t *testing.T, h *harness) { putLease(t, h, "n2", time.Now().Add(-10*time.Minute)) }},
		{"a flannel-wg peer for its pod network under another key", "n3's flannel-wg still has a peer for 10.42.2.0/24 (key key-f)",
			func(t *testing.T, h *harness) {
				h.agents.mu.Lock()
				h.agents.flannel = map[string]string{"n3": `{"key-f":{"latest_handshake":null,"endpoint":null,"allowed_ips":["10.42.2.0/24"]}}`}
				h.agents.mu.Unlock()
			},
			func(t *testing.T, h *harness) { h.agents.mu.Lock(); h.agents.flannel = nil; h.agents.mu.Unlock() }},
		{"a flannel-wg handshake after the start from a peer that isn't for a survivor's pod network", "n4 saw a flannel-wg handshake at " + after3 + " from key key-f, whose peer isn't for a surviving node's pod network",
			func(t *testing.T, h *harness) {
				h.agents.mu.Lock()
				h.agents.flannel = map[string]string{"n4": `{"key-f":{"latest_handshake":"` + after3 + `","endpoint":null,"allowed_ips":[]}}`}
				h.agents.mu.Unlock()
			},
			func(t *testing.T, h *harness) { h.agents.mu.Lock(); h.agents.flannel = nil; h.agents.mu.Unlock() }},
		{"a same-second flannel-wg handshake from the revoked node's pod network", "n1 saw a flannel-wg handshake at " + sameSec + " from key key-f",
			func(t *testing.T, h *harness) {
				h.agents.mu.Lock()
				h.agents.flannel = map[string]string{"n1": `{"key-f":{"latest_handshake":"` + sameSec + `","endpoint":null,"allowed_ips":["10.42.2.0/24"]}}`}
				h.agents.mu.Unlock()
			},
			func(t *testing.T, h *harness) { h.agents.mu.Lock(); h.agents.flannel = nil; h.agents.mu.Unlock() }},
		{"a flannel-wg handshake from a peer for an unrecorded pod network", "n1 saw a flannel-wg handshake at " + after3 + " from key key-f",
			func(t *testing.T, h *harness) {
				h.agents.mu.Lock()
				h.agents.flannel = map[string]string{"n1": `{"key-f":{"latest_handshake":"` + after3 + `","endpoint":null,"allowed_ips":["10.42.9.0/24"]}}`}
				h.agents.mu.Unlock()
			},
			func(t *testing.T, h *harness) { h.agents.mu.Lock(); h.agents.flannel = nil; h.agents.mu.Unlock() }},
		{"flannel_peers null", "n3 reported no flannel-wg state",
			func(t *testing.T, h *harness) {
				h.agents.mu.Lock()
				h.agents.flannel = map[string]string{"n3": "null"}
				h.agents.mu.Unlock()
			},
			func(t *testing.T, h *harness) { h.agents.mu.Lock(); h.agents.flannel = nil; h.agents.mu.Unlock() }},
		{"flannel_peers missing", "n1 reported no flannel-wg state",
			func(t *testing.T, h *harness) {
				h.agents.mu.Lock()
				h.agents.flannel = map[string]string{"n1": ""}
				h.agents.mu.Unlock()
			},
			func(t *testing.T, h *harness) { h.agents.mu.Lock(); h.agents.flannel = nil; h.agents.mu.Unlock() }},
		{"its pod network unknown (never recorded)", "its pod network is unknown (not proven",
			func(t *testing.T, h *harness) {
				// Its Node's annotation is no record: only NodeNet counts.
				h.putState(t, func(st *nodeadmState) { delete(st.NodeNet, "n2") })
			},
			func(t *testing.T, h *harness) {
				h.putState(t, func(st *nodeadmState) {
					st.NodeNet["n2"] = &nodeNet{PodCIDR: "10.42.2.0/24"}
				})
			}},
		{"a survivor without a clock", "n3 reported no clock (not proven)",
			func(t *testing.T, h *harness) {
				h.agents.mu.Lock()
				h.agents.times = map[string]string{"n3": ""}
				h.agents.mu.Unlock()
			},
			func(t *testing.T, h *harness) { h.agents.mu.Lock(); h.agents.times = nil; h.agents.mu.Unlock() }},
		{"a handshake reported 8 s before the start by a survivor 10 s behind", "n1 saw a handshake at " + vecNow.Add(-8*time.Second).UTC().Format(time.RFC3339) + " from key key-x",
			func(t *testing.T, h *harness) {
				h.agents.mu.Lock()
				h.agents.times = map[string]string{"n1": vecNow.Add(-10 * time.Second).UTC().Format(time.RFC3339)}
				h.agents.devPeers = map[string]string{"n1": `{"key-x":{"latest_handshake":"` + vecNow.Add(-8*time.Second).UTC().Format(time.RFC3339) + `","endpoint":null,"allowed_ips":[]}}`}
				h.agents.mu.Unlock()
			},
			func(t *testing.T, h *harness) {
				h.agents.mu.Lock()
				h.agents.times, h.agents.devPeers = nil, nil
				h.agents.mu.Unlock()
			}},
		{"survivor silent", "n3's nodeagent doesn't answer",
			func(t *testing.T, h *harness) {
				h.agents.mu.Lock()
				h.agents.down = map[string]bool{"n3": true}
				h.agents.mu.Unlock()
			},
			func(t *testing.T, h *harness) { h.agents.mu.Lock(); h.agents.down = nil; h.agents.mu.Unlock() }},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := revokeHarness(t, 50*time.Millisecond, 2*time.Second)
			attachVolume(t, h, "n2", "pvc-hub-state")
			ev := watchOutOfService(t, h, true)
			c.setup(t, h)
			w := h.internal(clientHub, "DELETE", "/v1/nodes/n2?mode=revoke", nil)
			if w.Code != 409 || !strings.Contains(w.Body.String(), "waiting for n2 to be cut off") || !strings.Contains(w.Body.String(), c.why) {
				t.Fatalf("revoke: %d %s; want 409 cutoff_pending naming %q", w.Code, w.Body, c.why)
			}
			if !strings.Contains(w.Body.String(), kindCutoffPending) || !strings.Contains(w.Body.String(), "power the machine off") {
				t.Fatalf("the answer lacks its kind or the way out: %s", w.Body)
			}
			if got := ev.list(); got != "" {
				t.Fatalf("events %q: the node was tainted or deleted without proof", got)
			}
			if op := h.state(t).Ops["n2"]; op == nil || op.Step != "applied" || op.LastKind != kindCutoffPending {
				t.Fatalf("op %+v: want it parked before out_of_service", op)
			}
			if r := h.state(t).Nodes["n2"]; r == nil || !r.Removed {
				t.Fatalf("the security steps aren't done: %+v", r)
			}
			c.heal(t, h)
			if w := h.internal(clientHub, "DELETE", "/v1/nodes/n2?mode=revoke", nil); w.Code != 204 {
				t.Fatalf("revoke once cut off: %d %s", w.Code, w.Body)
			}
			if got := ev.list(); got != "oos:n2 delete:n2" {
				t.Fatalf("events %q", got)
			}
		})
	}
}

// TestRevokeMissingNodeNeverTainted (second security review): a Node that
// isn't there (nodeadm deletes it only at node_deleted, after this step)
// is never proven cut off and never tainted: the revoke goes on without a
// taint or a force-detach.
func TestRevokeMissingNodeNeverTainted(t *testing.T) {
	h := revokeHarness(t, 50*time.Millisecond, time.Second)
	ctx := context.Background()
	if why := h.s.cutOffReasons(ctx, &revokeOp{Node: "gone", Mesh: "10.215.0.9", Started: vecNow}); !strings.Contains(strings.Join(why, "; "), "its Node is missing (not deleted by this revoke: not proven)") {
		t.Fatalf("a missing Node: reasons %v", why)
	}
	ev := watchOutOfService(t, h, false)
	h.kube.CoreV1().Nodes().Delete(ctx, "n2", metav1.DeleteOptions{})
	ev.mu.Lock()
	ev.got = nil
	ev.mu.Unlock()
	h.internal(clientHub, "DELETE", "/v1/nodes/n2?mode=revoke", nil)
	if strings.Contains(ev.list(), "oos:") {
		t.Fatalf("events %q: a missing Node was tainted", ev.list())
	}
}

// TestHealthAnswerVectorsCutOff: the shared health answers
// (testdata/nodeagent_call_vectors.json health_answers, byte copy in the
// Hub's nodeagent) decode strictly into AgentHealth and judge as the
// nodeagent means them: a device without the revoked node confirms; its
// key still a device peer (out of the plan, a handshake after the revoke)
// and an unreadable device (null) don't.
func TestHealthAnswerVectorsCutOff(t *testing.T) {
	b, err := os.ReadFile("testdata/nodeagent_call_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Answers []struct {
			Name   string          `json:"name"`
			Answer json.RawMessage `json:"answer"`
		} `json:"health_answers"`
	}
	if err := json.Unmarshal(b, &f); err != nil || len(f.Answers) != 3 {
		t.Fatalf("health_answers: %v", err)
	}
	want := []string{"", "n1's WireGuard device still has a peer for 10.215.0.2", "n1 reported no mesh state"}
	if len(f.Answers[2].Answer) == 0 || !strings.Contains(string(f.Answers[2].Answer), `"flannel_peers": null`) {
		t.Fatal("the unreadable answer's flannel_peers isn't null")
	}
	for i, a := range f.Answers {
		t.Run(a.Name, func(t *testing.T) {
			var ah AgentHealth
			if err := strictJSON(a.Answer, &ah); err != nil {
				t.Fatalf("strict decode: %v", err)
			}
			h := revokeHarness(t, 0, time.Second)
			h.putState(t, func(st *nodeadmState) {
				st.Nodes["n1"].Mesh.Pub = "c1wVmg+oSgt7CNxscBVVhrNfF8ov37hpOdtk57TYzxI="
				st.Nodes["n2"].Mesh.Pub = "47iJcR3LLHiqWFVZTK1jQtJAZoLg2WT5srm2F2V3Nsw="
				st.Nodes["n3"].Mesh.Pub = "0JgPr0SArMeTmpPu3/PtK5VHQor0553KrI79Wqr1XoE="
			})
			h.agents.mu.Lock()
			h.agents.peers = map[string]string{"n1": string(ah.Peers)}
			h.agents.devPeers = map[string]string{"n1": string(ah.DevicePeers)}
			h.agents.flannel = map[string]string{"n1": string(ah.FlannelPeers)}
			// n3's own key is the one n1's device has (the first answer).
			h.agents.pubs = map[string]string{"n1": ah.MeshPub, "n3": "0JgPr0SArMeTmpPu3/PtK5VHQor0553KrI79Wqr1XoE="}
			h.agents.mu.Unlock()
			op := &revokeOp{Node: "n2", Mesh: "10.215.0.2", Started: vecNow, PodCIDR: "10.42.2.0/24"}
			why := strings.Join(h.s.cutOffReasons(context.Background(), op), "; ")
			if want[i] == "" {
				if strings.Contains(why, "n1") {
					t.Fatalf("a confirming answer counted against: %s", why)
				}
			} else if !strings.Contains(why, want[i]) {
				t.Fatalf("reasons %q, want %q", why, want[i])
			}
			if i == 1 && (!strings.Contains(why, "n1 saw a handshake at 2026-11-28T09:59:58Z from key 47iJcR3LLHiqWFVZTK1jQtJAZoLg2WT5srm2F2V3Nsw=") ||
				!strings.Contains(why, "n1's WireGuard device still holds the revoked node's enrolled key 47iJcR3LLHiqWFVZTK1jQtJAZoLg2WT5srm2F2V3Nsw=")) {
				t.Fatalf("the revoked key's handshake after the start isn't named: %s", why)
			}
			if i == 1 && (!strings.Contains(why, "n1's flannel-wg still has a peer for 10.42.2.0/24") ||
				!strings.Contains(why, "n1 saw a flannel-wg handshake at 2026-11-28T09:59:58Z from key "+flannelTestKey("n2"))) {
				t.Fatalf("the revoked node's flannel-wg peer isn't named: %s", why)
			}
		})
	}
}

// TestHandshakeBoundary: only a handshake strictly before the start's
// second minus handshakeSkew counts as before the revoke.
func TestHandshakeBoundary(t *testing.T) {
	h := revokeHarness(t, 0, time.Second)
	start := vecNow.Add(700 * time.Millisecond) // sub-second precision
	for _, c := range []struct {
		at   time.Time
		seen bool
	}{
		{vecNow.Add(-handshakeSkew - time.Second), false},
		{vecNow.Add(-handshakeSkew), true},
		{vecNow, true},
		{start, true},
	} {
		h.agents.mu.Lock()
		h.agents.devPeers = map[string]string{"n1": `{"key-x":{"latest_handshake":"` + c.at.UTC().Format(time.RFC3339) + `","endpoint":null,"allowed_ips":[]}}`}
		h.agents.mu.Unlock()
		why := strings.Join(h.s.cutOffReasons(context.Background(), &revokeOp{Node: "n2", Mesh: "10.215.0.2", Started: start}), "; ")
		if got := strings.Contains(why, "from key key-x"); got != c.seen {
			t.Errorf("a handshake at %s, the start %s: seen %v, want %v (%s)", c.at.Format(time.RFC3339), start.Format(time.RFC3339Nano), got, c.seen, why)
		}
	}
}

// TestFirstNodeEnrolledKey: the first node (never enrolled by nodeadm,
// no record) is trusted by the key the CLI recorded in
// portcullis-first-node, never by the key it reports.
func TestFirstNodeEnrolledKey(t *testing.T) {
	h := revokeHarness(t, 0, time.Second)
	ctx := context.Background()
	h.putState(t, func(st *nodeadmState) { delete(st.Nodes, "n1") })
	op := &revokeOp{Node: "n2", Mesh: "10.215.0.2", Started: vecNow}
	if why := strings.Join(h.s.cutOffReasons(ctx, op), "; "); !strings.Contains(why, "n1 has no enrolled mesh key (not proven)") {
		t.Fatalf("no record, no ConfigMap: %s", why)
	}
	doc := `{"v":1,"id":"n1","mesh_pub":"key-n1","serials":[]}`
	h.kube.CoreV1().ConfigMaps(coreNS).Create(ctx, &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: firstNodeCM, Namespace: coreNS},
		Data: map[string]string{firstNodeKey: doc}}, metav1.CreateOptions{})
	if why := strings.Join(h.s.cutOffReasons(ctx, op), "; "); strings.Contains(why, "n1") {
		t.Fatalf("the CLI's recorded key for n1 isn't trusted: %s", why)
	}
	h.agents.mu.Lock()
	h.agents.pubs = map[string]string{"n1": "key-other"}
	h.agents.mu.Unlock()
	if why := strings.Join(h.s.cutOffReasons(ctx, op), "; "); !strings.Contains(why, "n1 reports a mesh key that isn't its enrolled one") {
		t.Fatalf("a first node reporting another key: %s", why)
	}
}

// planRevoked: every survivor's plan and pcmesh device still list n2, and
// n1's flannel-wg its peer (the Hub never pushed a plan without
// it: it died with n2, Task 33b review C1).
func planRevoked(h *harness) {
	h.agents.mu.Lock()
	defer h.agents.mu.Unlock()
	h.agents.peers, h.agents.devPeers, h.agents.flannel = map[string]string{}, map[string]string{}, map[string]string{}
	for _, id := range []string{"n1", "n3", "n4"} {
		h.agents.peers[id] = `{"n2":{"latest_handshake":null,"endpoint":null}}`
		h.agents.devPeers[id] = `{"key-n2":{"latest_handshake":null,"endpoint":null,"allowed_ips":["10.215.0.2/32"]}}`
	}
	h.agents.flannel["n1"] = `{"` + flannelTestKey("n2") + `":{"latest_handshake":null,"endpoint":null,"allowed_ips":["10.42.2.0/24"]}}`
}

// TestRevokeCutsTheMeshWithoutAHub (Task 33b review C1): the revoked
// server still in every survivor's plan, its pcmesh and flannel-wg peers
// on their devices, and no Hub ever asking again (it ran on the revoked
// node): nodeadm cuts both itself, on every survivor, only past the token
// apply (ruling A after VM run 16: never while the survivors restart),
// records it (the snapshot's mesh_cut), proves the cut and finishes: the
// taint, the detach, the Node delete. The op is driven by nodeadm's own
// loop (resumeOps), not by a Hub's call.
func TestRevokeCutsTheMeshWithoutAHub(t *testing.T) {
	h := revokeHarness(t, 100*time.Millisecond, 5*time.Second)
	attachVolume(t, h, "n2", "pvc-hub-state")
	ev := watchOutOfService(t, h, true)
	planRevoked(h)
	h.agents.mu.Lock()
	h.agents.cutClears = true
	applied := 0
	cutAt := -1
	boot := h.agents.onRotate
	h.agents.onRotate = func(id, step, tok string) {
		if step == "apply" {
			applied++
		}
		boot(id, step, tok)
	}
	h.agents.mu.Unlock()
	// Count the applies done when the first cut is sent.
	h.agents.mu.Lock()
	h.agents.fail = map[string]error{}
	h.agents.mu.Unlock()
	go func() {
		for i := 0; i < 2000 && cutAt < 0; i++ {
			if len(h.agents.revokesSent()) > 0 {
				h.agents.mu.Lock()
				cutAt = applied
				h.agents.mu.Unlock()
			}
			time.Sleep(time.Millisecond)
		}
	}()
	// The Hub's call records the op and goes away at once (its pod dies).
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := h.s.revoke(ctx, "n2"); err == nil || !strings.Contains(err.Error(), "goes on in the background") {
		t.Fatalf("a cancelled call: %v", err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for h.state(t).Ops["n2"] != nil && time.Now().Before(deadline) {
		h.s.resumeOps(context.Background())
		time.Sleep(20 * time.Millisecond)
	}
	if op := h.state(t).Ops["n2"]; op != nil {
		t.Fatalf("the revoke didn't finish without a Hub: %+v", op)
	}
	if got := ev.list(); got != "oos:n2 delete:n2" {
		t.Fatalf("events %q", got)
	}
	sent := strings.Join(h.agents.revokesSent(), " ")
	for _, id := range []string{"n1", "n3", "n4"} {
		if !strings.Contains(sent, id+":n2:10.215.0.2:key-n2:10.42.2.0/24") {
			t.Fatalf("no mesh cut sent to %s: %s", id, sent)
		}
	}
	h.agents.mu.Lock()
	at, total := cutAt, applied
	h.agents.mu.Unlock()
	if at != 2 || total < 2 {
		t.Fatalf("the first mesh cut came after %d of %d token applies: want after both surviving servers' (n1, n3)", at, total)
	}
	snap, err := h.s.takeSnapshot(context.Background())
	if err != nil || !slices.Equal(snap.MeshCut, []string{"n2"}) {
		t.Fatalf("mesh_cut %v (%v)", snap.MeshCut, err)
	}
}

// TestRevokeMeshCutAfterMax (review C1, the Hub's RevokeMeshMax held by
// nodeadm too): a revoke stuck before its token apply keeps the node's
// mesh peers (ruling A) until revokeMeshMax after its start; past it
// nodeadm cuts them, whatever the step, and mesh_cut lists it.
func TestRevokeMeshCutAfterMax(t *testing.T) {
	h := revokeHarness(t, 0, time.Second)
	h.agents.mu.Lock()
	h.agents.fail = map[string]error{"apply": errors.New("k3s didn't restart")}
	h.agents.mu.Unlock()
	h.internal(clientHub, "DELETE", "/v1/nodes/n2?mode=revoke", nil)
	if op := h.state(t).Ops["n2"]; op == nil || stepIndex(op.Step) >= stepIndex("applied") || op.MeshCut {
		t.Fatalf("op %+v: want it stuck before applied, not cut", op)
	}
	if n := len(h.agents.revokesSent()); n != 0 {
		t.Fatalf("%d mesh cuts sent before the token apply and before revokeMeshMax", n)
	}
	if snap, _ := h.s.takeSnapshot(context.Background()); len(snap.MeshCut) != 0 {
		t.Fatalf("mesh_cut %v before the cut", snap.MeshCut)
	}
	h.setNow(vecNow.Add(revokeMeshMax - time.Second))
	<-h.s.driveOp("n2")
	if n := len(h.agents.revokesSent()); n != 0 {
		t.Fatalf("%d mesh cuts sent a second before revokeMeshMax", n)
	}
	h.setNow(vecNow.Add(revokeMeshMax))
	<-h.s.driveOp("n2")
	if op := h.state(t).Ops["n2"]; op == nil || !op.MeshCut || stepIndex(op.Step) >= stepIndex("applied") {
		t.Fatalf("op %+v: want it cut at revokeMeshMax, still before applied", op)
	}
	if n := len(h.agents.revokesSent()); n < 3 {
		t.Fatalf("%d mesh cuts sent: want every survivor", n)
	}
	if snap, _ := h.s.takeSnapshot(context.Background()); !slices.Equal(snap.MeshCut, []string{"n2"}) {
		t.Fatalf("mesh_cut %v", snap.MeshCut)
	}
}

// TestProofAsksOnlyLiveSurvivors (Task 33b review I1): a survivor whose
// nodeagent is silent blocks the proof only while its Node is Ready, not
// removed or revoked and not out of service; a dead, revoked or
// SNR-fenced node never blocks another node's revoke.
func TestProofAsksOnlyLiveSurvivors(t *testing.T) {
	for _, c := range []struct {
		name    string
		setup   func(t *testing.T, h *harness)
		blocked bool
	}{
		{"Ready and silent", func(t *testing.T, h *harness) {}, true},
		{"NotReady", func(t *testing.T, h *harness) { setReady(t, h, "n3", false) }, false},
		{"another revoke's target", func(t *testing.T, h *harness) {
			h.putState(t, func(st *nodeadmState) {
				st.Ops["n3"] = &revokeOp{Node: "n3", Role: "server", Step: "marked", StepsVersion: revokeStepsVersion, Started: vecNow}
			})
		}, false},
		{"removed", func(t *testing.T, h *harness) {
			h.putState(t, func(st *nodeadmState) {
				st.Nodes["n3"].Removed = true
				st.RemovedNames = map[string]*removedName{"n3": {At: vecNow, Revoked: true}}
			})
		}, false},
		{"out of service (SNR)", func(t *testing.T, h *harness) {
			ctx := context.Background()
			n, _ := h.kube.CoreV1().Nodes().Get(ctx, "n3", metav1.GetOptions{})
			n.Spec.Taints = append(n.Spec.Taints, corev1.Taint{Key: taintOutOfService, Value: oosValue, Effect: corev1.TaintEffectNoExecute})
			h.kube.CoreV1().Nodes().Update(ctx, n, metav1.UpdateOptions{})
		}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := revokeHarness(t, 0, time.Second)
			h.agents.mu.Lock()
			h.agents.down = map[string]bool{"n3": true}
			h.agents.mu.Unlock()
			c.setup(t, h)
			why := strings.Join(h.s.cutOffReasons(context.Background(), &revokeOp{Node: "n2", Mesh: "10.215.0.2", Started: vecNow,
				PodCIDR: "10.42.2.0/24"}), "; ")
			if got := strings.Contains(why, "n3"); got != c.blocked {
				t.Fatalf("n3 %s: blocks %v, want %v (%s)", c.name, got, c.blocked, why)
			}
			if c.blocked && !strings.Contains(why, "n3's nodeagent doesn't answer (the node is Ready: repair its nodeagent, or revoke it)") {
				t.Fatalf("a silent live survivor isn't named with the way out: %s", why)
			}
			if !c.blocked && why != "" {
				t.Fatalf("other reasons: %s", why)
			}
		})
	}
}

// TestRevokeOutOfServiceTaintIsNoProof (security review of the fix
// round, amending review I1): an out-of-service taint already on the
// revoked Node (SNR's shape or another) is no evidence nodeadm can tie to
// SNR: the full proof runs, and a Ready node with a fresh lease is never
// treated as cut off.
func TestRevokeOutOfServiceTaintIsNoProof(t *testing.T) {
	for _, c := range []struct {
		name  string
		taint corev1.Taint
	}{
		{"SNR's taint", corev1.Taint{Key: taintOutOfService, Value: oosValue, Effect: corev1.TaintEffectNoExecute}},
		{"another value", corev1.Taint{Key: taintOutOfService, Value: "x", Effect: corev1.TaintEffectNoExecute}},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := revokeHarness(t, 50*time.Millisecond, 2*time.Second)
			setReady(t, h, "n2", true)
			putLease(t, h, "n2", time.Now())
			ctx := context.Background()
			n, _ := h.kube.CoreV1().Nodes().Get(ctx, "n2", metav1.GetOptions{})
			n.Spec.Taints = append(n.Spec.Taints, c.taint)
			h.kube.CoreV1().Nodes().Update(ctx, n, metav1.UpdateOptions{})
			ev := watchOutOfService(t, h, false)
			w := h.internal(clientHub, "DELETE", "/v1/nodes/n2?mode=revoke", nil)
			if w.Code != 409 || !strings.Contains(w.Body.String(), "its Node is Ready") || !strings.Contains(w.Body.String(), "lease was renewed") {
				t.Fatalf("revoke of a Ready node carrying %s: %d %s; want the full proof asked", c.name, w.Code, w.Body)
			}
			if strings.Contains(ev.list(), "delete:") {
				t.Fatalf("events %q: the Node was deleted without the proof", ev.list())
			}
		})
	}
}

// TestRevokeTrustsOnlyRecords (security review of the fix round): the
// revoked node advertises a survivor's mesh address (its InternalIP) and
// pod network on its own Node; the mesh cut names only what nodeadm
// recorded for it (its enrolled address and key, NodeNet's pod network),
// so no survivor's peer is ever dropped.
func TestRevokeTrustsOnlyRecords(t *testing.T) {
	h := revokeHarness(t, 50*time.Millisecond, 2*time.Second)
	ctx := context.Background()
	n, _ := h.kube.CoreV1().Nodes().Get(ctx, "n2", metav1.GetOptions{})
	n.Spec.PodCIDR = "10.42.1.0/24"
	n.Status.Addresses = []corev1.NodeAddress{{Type: corev1.NodeInternalIP, Address: "10.215.0.1"}}
	h.kube.CoreV1().Nodes().Update(ctx, n, metav1.UpdateOptions{})
	h.kube.CoreV1().Nodes().UpdateStatus(ctx, n, metav1.UpdateOptions{})
	// NodeNet isn't rewritten from the Node either.
	h.s.recordNodeNet(ctx)
	if nn := h.state(t).NodeNet["n2"]; nn.PodCIDR != "10.42.2.0/24" {
		t.Fatalf("NodeNet n2 rewritten from its Node: %+v", nn)
	}
	h.internal(clientHub, "DELETE", "/v1/nodes/n2?mode=revoke", nil)
	sent := h.agents.revokesSent()
	if len(sent) == 0 {
		t.Fatal("no mesh cut sent")
	}
	for _, x := range sent {
		if !strings.HasSuffix(x, ":n2:10.215.0.2:key-n2:10.42.2.0/24") || strings.Contains(x, "10.42.1.0") || strings.Contains(x, "10.215.0.1") {
			t.Fatalf("a mesh cut named the node's own claims, not nodeadm's records: %s", x)
		}
	}
	if op := h.state(t).Ops["n2"]; op != nil && (op.Mesh != "10.215.0.2" || op.PodCIDR != "10.42.2.0/24") {
		t.Fatalf("op %+v: not from the records", op)
	}
}

// TestFlannelKeyChangeNoBlock (VM run 46266654615): a survivor's flannel
// key changes at its k3s restart (the token apply restarts every server);
// its new key's handshakes, for its recorded pod network, never block the
// proof, and the revoked node's peer is found by its pod network, whatever
// key it has.
func TestFlannelKeyChangeNoBlock(t *testing.T) {
	h := revokeHarness(t, 0, time.Second)
	after := vecNow.Add(3 * time.Second).UTC().Format(time.RFC3339)
	h.agents.mu.Lock()
	h.agents.flannel = map[string]string{"n1": `{"` + flannelTestKey("n3-new") + `":{"latest_handshake":"` + after + `","endpoint":null,"allowed_ips":["10.42.3.0/24"]}}`}
	h.agents.mu.Unlock()
	op := &revokeOp{Node: "n2", Mesh: "10.215.0.2", PodCIDR: "10.42.2.0/24", Started: vecNow}
	if why := strings.Join(h.s.cutOffReasons(context.Background(), op), "; "); strings.Contains(why, "flannel") {
		t.Fatalf("a survivor's new flannel key blocked the proof: %s", why)
	}
	h.agents.mu.Lock()
	h.agents.flannel = map[string]string{"n1": `{"` + flannelTestKey("n2-new") + `":{"latest_handshake":null,"endpoint":null,"allowed_ips":["10.42.2.0/24"]}}`}
	h.agents.mu.Unlock()
	if why := strings.Join(h.s.cutOffReasons(context.Background(), op), "; "); !strings.Contains(why, "n1's flannel-wg still has a peer for 10.42.2.0/24") {
		t.Fatalf("the revoked node's peer under a new key isn't found: %s", why)
	}
}

// TestCutTargetRefusesCollisions: a recorded value that is another
// node's is never sent: a mesh address or key shared with another node
// stops the whole cut, an overlapping or unknown pod network goes as null;
// each is a reason (not proven).
func TestCutTargetRefusesCollisions(t *testing.T) {
	h := revokeHarness(t, 0, time.Second)
	ctx := context.Background()
	op := &revokeOp{Node: "n2", Mesh: "10.215.0.2", PodCIDR: "10.42.2.0/24", Started: vecNow}
	if q, ok, why := h.s.cutTarget(ctx, op); !ok || len(why) != 0 || q.PodCIDR == nil || *q.PodCIDR != "10.42.2.0/24" || q.MeshPub != "key-n2" {
		t.Fatalf("clean: %+v %v %v", q, ok, why)
	}
	for _, c := range []struct {
		name  string
		op    revokeOp
		setup func(st *nodeadmState)
		ok    bool
		noPod bool
		why   string
	}{
		{"its mesh address is a survivor's", revokeOp{Node: "n2", Mesh: "10.215.0.3", PodCIDR: "10.42.2.0/24"}, nil, false, false, "its mesh address 10.215.0.3 is another node's"},
		{"its enrolled key is a survivor's", revokeOp{Node: "n2", Mesh: "10.215.0.2", PodCIDR: "10.42.2.0/24"},
			func(st *nodeadmState) { st.Nodes["n2"].Mesh.Pub = "key-n3" }, false, false, "its enrolled mesh key is also n3's"},
		{"its pod network is a survivor's", revokeOp{Node: "n2", Mesh: "10.215.0.2", PodCIDR: "10.42.1.0/24"}, nil, true, true, "its pod network 10.42.1.0/24 overlaps n1's"},
		{"its pod network covers a survivor's", revokeOp{Node: "n2", Mesh: "10.215.0.2", PodCIDR: "10.42.0.0/22"}, nil, true, true, "overlaps n1's"},
		{"its pod network too wide", revokeOp{Node: "n2", Mesh: "10.215.0.2", PodCIDR: "10.42.0.0/16"}, nil, true, true, "its pod network is unknown"},
		{"its pod network unknown", revokeOp{Node: "n2", Mesh: "10.215.0.2"}, nil, true, true, "its pod network is unknown"},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := revokeHarness(t, 0, time.Second)
			if c.setup != nil {
				h.putState(t, c.setup)
			}
			q, ok, why := h.s.cutTarget(ctx, &c.op)
			if ok != c.ok || (c.noPod && q.PodCIDR != nil) || !strings.Contains(strings.Join(why, "; "), c.why) {
				t.Fatalf("%+v ok %v why %v", q, ok, why)
			}
			if !c.ok {
				if failed := h.s.cutMesh(ctx, &c.op, []clusterNode{{Name: "n1", Mesh: "10.215.0.1"}}); len(failed) != 1 || len(h.agents.revokesSent()) != 0 {
					t.Fatalf("a colliding cut was sent: %v", h.agents.revokesSent())
				}
			}
			if r := strings.Join(h.s.cutOffReasons(ctx, &c.op), "; "); !strings.Contains(r, c.why) {
				t.Fatalf("the proof doesn't name it: %s", r)
			}
		})
	}
}

// TestHostileClaimsDontVeto (security review of the fix round): another
// node whose own Node object claims the revoked node's mesh address and
// pod network (its InternalIP, its spec) neither blocks the cut nor the
// revoke, and doesn't get the claimed pod network recorded; the claim is
// only logged.
func TestHostileClaimsDontVeto(t *testing.T) {
	h := revokeHarness(t, 50*time.Millisecond, 2*time.Second)
	ctx := context.Background()
	h.putState(t, func(st *nodeadmState) { delete(st.NodeNet, "n4") })
	n, _ := h.kube.CoreV1().Nodes().Get(ctx, "n4", metav1.GetOptions{})
	n.Spec.PodCIDR = "10.42.2.0/24"
	h.kube.CoreV1().Nodes().Update(ctx, n, metav1.UpdateOptions{})
	n.Status.Addresses = []corev1.NodeAddress{{Type: corev1.NodeInternalIP, Address: "10.215.0.2"}}
	h.kube.CoreV1().Nodes().UpdateStatus(ctx, n, metav1.UpdateOptions{})
	op := &revokeOp{Node: "n2", Mesh: "10.215.0.2", PodCIDR: "10.42.2.0/24", Started: vecNow}
	q, ok, why := h.s.cutTarget(ctx, op)
	if !ok || len(why) != 0 || q.PodCIDR == nil || *q.PodCIDR != "10.42.2.0/24" {
		t.Fatalf("a Node object's claim vetoed the cut: %+v %v %v", q, ok, why)
	}
	if !strings.Contains(h.logs.String(), "claims the revoked node's mesh address or pod network (ignored") {
		t.Fatal("the claim isn't logged")
	}
	h.s.recordNodeNet(ctx)
	if nn := h.state(t).NodeNet["n4"]; nn != nil {
		t.Fatalf("n4 got the claimed pod network recorded: %+v", nn)
	}
	// n2 not recorded yet, n4 claiming its pod network: n2 (enrolled,
	// valid) is still recorded with its own.
	h.putState(t, func(st *nodeadmState) { delete(st.NodeNet, "n2") })
	setReady(t, h, "n2", true)
	h.s.recordNodeNet(ctx)
	if nn := h.state(t).NodeNet["n2"]; nn == nil || nn.PodCIDR != "10.42.2.0/24" {
		t.Fatalf("n2 blocked by n4's claim: %+v", nn)
	}
	if nn := h.state(t).NodeNet["n4"]; nn != nil {
		t.Fatalf("n4 recorded with n2's pod network: %+v", nn)
	}
	setReady(t, h, "n2", false)
	h.agents.mu.Lock()
	h.agents.cutClears = true
	h.agents.mu.Unlock()
	if w := h.internal(clientHub, "DELETE", "/v1/nodes/n2?mode=revoke", nil); w.Code != 204 {
		t.Fatalf("revoke n2 with n4's claim: %d %s", w.Code, w.Body)
	}
	for _, x := range h.agents.revokesSent() {
		if !strings.HasSuffix(x, ":n2:10.215.0.2:key-n2:10.42.2.0/24") {
			t.Fatalf("cut %s", x)
		}
	}
}

// TestRecordNodeNet: a node's pod network is recorded once, at its first
// Ready after its enrolment (a certificate recorded, or the first node),
// never rewritten from its Node, refused while it overlaps another node's
// record, never a /16 or wider.
func TestRecordNodeNet(t *testing.T) {
	n5 := nodeSpec{"n5", "agent", "cloud", "edge", "10.215.0.5", nil, nil, true, false}
	h := newHarness(t, baseNodes[0], baseNodes[1], n5)
	ctx := context.Background()
	h.putState(t, func(st *nodeadmState) {
		st.Nodes["n2"] = &nodeRecord{Role: "server", Serial: "12:34", MeshIP: "10.215.0.2"}
		st.Nodes["n5"] = &nodeRecord{Role: "agent", Serial: "12:55", MeshIP: "10.215.0.5"}
	})
	setPodCIDR := func(node, c string) {
		n, _ := h.kube.CoreV1().Nodes().Get(ctx, node, metav1.GetOptions{})
		n.Spec.PodCIDR = c
		h.kube.CoreV1().Nodes().Update(ctx, n, metav1.UpdateOptions{})
	}
	// n2 first (n5 not Ready yet), then n5 Ready inside n2's pod network.
	setReady(t, h, "n5", false)
	h.s.recordNodeNet(ctx)
	setReady(t, h, "n5", true)
	setPodCIDR("n5", "10.42.2.0/25")
	h.s.recordNodeNet(ctx)
	st := h.state(t)
	if st.NodeNet["n1"] != nil {
		t.Fatal("n1 (no record, not the first node) recorded")
	}
	if nn := st.NodeNet["n2"]; nn == nil || nn.PodCIDR != "10.42.2.0/24" {
		t.Fatalf("n2: %+v", nn)
	}
	if st.NodeNet["n5"] != nil {
		t.Fatal("n5 inside n2's pod network was recorded")
	}
	setPodCIDR("n5", "10.42.0.0/16")
	h.s.recordNodeNet(ctx)
	if h.state(t).NodeNet["n5"] != nil {
		t.Fatal("a /16 was recorded")
	}
	setPodCIDR("n5", "10.42.5.0/24")
	h.s.recordNodeNet(ctx)
	if nn := h.state(t).NodeNet["n5"]; nn == nil || nn.PodCIDR != "10.42.5.0/24" {
		t.Fatalf("n5 free: %+v", nn)
	}
	// Recorded once.
	setPodCIDR("n5", "10.42.9.0/24")
	h.s.recordNodeNet(ctx)
	if nn := h.state(t).NodeNet["n5"]; nn.PodCIDR != "10.42.5.0/24" {
		t.Fatalf("n5 rewritten: %+v", nn)
	}
	// The first node, by the CLI's portcullis-first-node.
	doc := `{"v":1,"id":"n1","mesh_pub":"key-n1","mesh_ip":"10.215.0.1","serials":[]}`
	h.kube.CoreV1().ConfigMaps(coreNS).Create(ctx, &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: firstNodeCM, Namespace: coreNS},
		Data: map[string]string{firstNodeKey: doc}}, metav1.CreateOptions{})
	h.s.recordNodeNet(ctx)
	if nn := h.state(t).NodeNet["n1"]; nn == nil || nn.PodCIDR != "10.42.1.0/24" {
		t.Fatalf("the first node: %+v", nn)
	}
}

// TestMeshCutNames: mesh_cut lists a revoked name once its op recorded
// the cut or finished; never one mid-apply, never a cooperative removal.
func TestMeshCutNames(t *testing.T) {
	st := &nodeadmState{RemovedNames: map[string]*removedName{
		"a": {Revoked: true}, "b": {Revoked: true}, "c": {Revoked: true}, "d": {}},
		Ops: map[string]*revokeOp{"a": {MeshCut: true}, "b": {}}}
	if got := meshCutNames(st); !slices.Equal(got, []string{"a", "c"}) {
		t.Fatalf("mesh_cut %v, want [a c]", got)
	}
	if got := meshCutNames(&nodeadmState{}); got == nil || len(got) != 0 {
		t.Fatalf("empty state: %#v, want []", got)
	}
}

// TestRevokeMeshCutWhileQuorumParked (review C1): a server revoke parked
// for quorum right after its token apply (no proof runs) still has its
// node cut off the mesh by nodeadm, and mesh_cut lists it: the Hub's
// "parked → cut" rule no longer needs a live Hub.
func TestRevokeMeshCutWhileQuorumParked(t *testing.T) {
	h := revokeHarness(t, 0, time.Second)
	setReady(t, h, "n3", false)
	w := h.internal(clientHub, "DELETE", "/v1/nodes/n2?mode=revoke", nil)
	if w.Code != 409 || !strings.Contains(w.Body.String(), "quorum_minimum") {
		t.Fatalf("revoke with one healthy server left: %d %s", w.Code, w.Body)
	}
	op := h.state(t).Ops["n2"]
	if op == nil || op.Step != "applied" || !op.MeshCut {
		t.Fatalf("op %+v: want it parked past applied with the mesh cut", op)
	}
	if sent := strings.Join(h.agents.revokesSent(), " "); !strings.Contains(sent, "n1:n2:10.215.0.2:key-n2:") {
		t.Fatalf("no mesh cut sent to n1: %q", sent)
	}
	if snap, _ := h.s.takeSnapshot(context.Background()); !slices.Equal(snap.MeshCut, []string{"n2"}) {
		t.Fatalf("mesh_cut %v", snap.MeshCut)
	}
}

// TestProofReleasesOpLock (Task 33b review M3): the cut-off proof waits up
// to T_fence + 1 min, and it runs without nodeadm's op lock: a drain (or a
// removal, or another revoke's steps) during a parked revoke's proof goes
// on at once instead of queueing behind it.
func TestProofReleasesOpLock(t *testing.T) {
	h := revokeHarness(t, 2*time.Second, 2*time.Second)
	inProof := make(chan struct{})
	var once sync.Once
	h.s.cutOffCheck = func(context.Context, *revokeOp) []string {
		once.Do(func() { close(inProof) })
		return []string{"its Node is Ready"}
	}
	done := make(chan int, 1)
	go func() { done <- h.internal(clientHub, "DELETE", "/v1/nodes/n2?mode=revoke", nil).Code }()
	select {
	case <-inProof:
	case <-time.After(10 * time.Second):
		t.Fatal("the revoke never reached its cut-off proof")
	}
	start := time.Now()
	if w := h.internal(clientHub, "POST", "/v1/nodes/n4/drain", map[string]any{}); w.Code != 204 {
		t.Fatalf("drain n4 during the proof: %d %s", w.Code, w.Body)
	}
	if el := time.Since(start); el > time.Second {
		t.Fatalf("the drain waited %v behind the revoke's cut-off proof (the op lock held through it)", el)
	}
	if code := <-done; code != 409 {
		t.Fatalf("revoke: %d, want 409 cutoff_pending (never proven)", code)
	}
	// The lock is the op's again after the proof: a second drain still works.
	if w := h.internal(clientHub, "POST", "/v1/nodes/n4/drain", map[string]any{}); w.Code != 204 {
		t.Fatalf("drain after the proof: %d %s", w.Code, w.Body)
	}
}

// M3-b (the second security review of the M3 change): the last check
// before the taint runs without the op lock, every survivor asked in
// parallel under one deadline, and records the versions it stood on;
// under the lock only those cheap reads are repeated, any change is
// cutoff_pending, and the taint Patch carries the recorded Node
// resourceVersion.

// opLockProbe fails the test when a survivor is asked while opMu is held.
func opLockProbe(t *testing.T, h *harness) *atomic.Int32 {
	var held atomic.Int32
	// The probes one at a time (HA follow-ups 4, item 5: CI run
	// 47544439186 counted 1): the survivors are asked in parallel, and one
	// probe's own TryLock, held for an instant, made the other's fail.
	var probe sync.Mutex
	h.agents.mu.Lock()
	h.agents.onHealth = func(string) {
		probe.Lock()
		defer probe.Unlock()
		if h.s.opMu.TryLock() {
			h.s.opMu.Unlock()
		} else {
			held.Add(1)
		}
	}
	h.agents.mu.Unlock()
	return &held
}

// TestProofRecheckedUnlocked: the node's links come back after the proof
// passed: the last (unlocked) check sees it, no taint.
func TestProofRecheckedUnlocked(t *testing.T) {
	h := revokeHarness(t, 50*time.Millisecond, 2*time.Second)
	attachVolume(t, h, "n2", "pvc-hub-state")
	ev := watchOutOfService(t, h, true)
	var back atomic.Bool
	h.s.cutOffCheck = func(context.Context, *revokeOp) []string {
		if back.Load() {
			return []string{"its Node is Ready"}
		}
		return nil
	}
	h.s.afterProof = func() { back.Store(true) }
	w := h.internal(clientHub, "DELETE", "/v1/nodes/n2?mode=revoke", nil)
	if w.Code != 409 || !strings.Contains(w.Body.String(), kindCutoffPending) || !strings.Contains(w.Body.String(), "its Node is Ready") {
		t.Fatalf("revoke: %d %s; want 409 cutoff_pending naming the fresh reason", w.Code, w.Body)
	}
	if got := ev.list(); got != "" {
		t.Fatalf("events %q: tainted on old evidence", got)
	}
	back.Store(false)
	h.s.afterProof = nil
	if w := h.internal(clientHub, "DELETE", "/v1/nodes/n2?mode=revoke", nil); w.Code != 204 {
		t.Fatalf("revoke once cut off: %d %s", w.Code, w.Body)
	}
	if got := ev.list(); got != "oos:n2 delete:n2" {
		t.Fatalf("events %q", got)
	}
}

// TestProofEvidenceChangedBeforeLock: a change between the last check and
// the lock — the revoked node's Node or Lease, another op's state change
// (nodeadm's global generation, M3-c), a survivor step running — is
// cutoff_pending, never a taint, and the full proof runs again; only a
// survivor's Node version alone gets a fresh last check (1c32a24, narrowed
// by its security review).
func TestProofEvidenceChangedBeforeLock(t *testing.T) {
	var running func()
	for _, c := range []struct {
		name, why string
		change    func(t *testing.T, h *harness)
	}{
		{"its Node", "its Node", func(t *testing.T, h *harness) {
			n, _ := h.kube.CoreV1().Nodes().Get(context.Background(), "n2", metav1.GetOptions{})
			n.Labels["e2e-touch"] = "1"
			n.ResourceVersion = "77"
			if _, err := h.kube.CoreV1().Nodes().Update(context.Background(), n, metav1.UpdateOptions{}); err != nil {
				t.Fatal(err)
			}
		}},
		{"its lease", "its Node lease", func(t *testing.T, h *harness) {
			l, _ := h.kube.CoordinationV1().Leases("kube-node-lease").Get(context.Background(), "n2", metav1.GetOptions{})
			l.ResourceVersion = "78"
			if _, err := h.kube.CoordinationV1().Leases("kube-node-lease").Update(context.Background(), l, metav1.UpdateOptions{}); err != nil {
				t.Fatal(err)
			}
		}},
		// Its Node and a survivor's together: still the revoked node's
		// change, never a survivors-only re-check (security review of 1c32a24).
		{"its Node and a survivor's", "its Node", func(t *testing.T, h *harness) {
			for name, rv := range map[string]string{"n2": "81", "n1": "82"} {
				n, _ := h.kube.CoreV1().Nodes().Get(context.Background(), name, metav1.GetOptions{})
				n.ResourceVersion = rv
				if _, err := h.kube.CoreV1().Nodes().Update(context.Background(), n, metav1.UpdateOptions{}); err != nil {
					t.Fatal(err)
				}
			}
		}},
		{"its lease and a survivor's Node", "its Node lease", func(t *testing.T, h *harness) {
			l, _ := h.kube.CoordinationV1().Leases("kube-node-lease").Get(context.Background(), "n2", metav1.GetOptions{})
			l.ResourceVersion = "83"
			if _, err := h.kube.CoordinationV1().Leases("kube-node-lease").Update(context.Background(), l, metav1.UpdateOptions{}); err != nil {
				t.Fatal(err)
			}
			n, _ := h.kube.CoreV1().Nodes().Get(context.Background(), "n1", metav1.GetOptions{})
			n.ResourceVersion = "84"
			if _, err := h.kube.CoreV1().Nodes().Update(context.Background(), n, metav1.UpdateOptions{}); err != nil {
				t.Fatal(err)
			}
		}},
		{"another op's mutation and a survivor's Node", "another nodeadm step", func(t *testing.T, h *harness) {
			if err := h.s.mutate(context.Background(), func(st *nodeadmState) error { st.Remediations["n4"] = vecNow; return nil }); err != nil {
				t.Fatal(err)
			}
			n, _ := h.kube.CoreV1().Nodes().Get(context.Background(), "n1", metav1.GetOptions{})
			n.ResourceVersion = "85"
			if _, err := h.kube.CoreV1().Nodes().Update(context.Background(), n, metav1.UpdateOptions{}); err != nil {
				t.Fatal(err)
			}
		}},
		// The op record itself (security review of 1c32a24).
		{"the op record", "the op", func(t *testing.T, h *harness) {
			if err := h.s.mutate(context.Background(), func(st *nodeadmState) error {
				if o := st.Ops["n2"]; o != nil {
					o.LastError = "changed in the gap"
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
		}},
		// M3-c: another op's state change (not this op's record).
		{"another op's mutation", "another nodeadm step", func(t *testing.T, h *harness) {
			if err := h.s.mutate(context.Background(), func(st *nodeadmState) error { st.Remediations["n4"] = vecNow; return nil }); err != nil {
				t.Fatal(err)
			}
		}},
		// M3-c: a survivor-affecting step running in the gap (a token apply).
		{"a survivor step running", "another nodeadm step", func(t *testing.T, h *harness) {
			running = h.s.survivorStep()
		}},
		// M3-c: a survivor's Node changed (its resourceVersion).
		{"a survivor's Node", "the survivors", func(t *testing.T, h *harness) {
			n, _ := h.kube.CoreV1().Nodes().Get(context.Background(), "n1", metav1.GetOptions{})
			n.ResourceVersion = "91"
			if _, err := h.kube.CoreV1().Nodes().Update(context.Background(), n, metav1.UpdateOptions{}); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := revokeHarness(t, 50*time.Millisecond, 2*time.Second)
			ev := watchOutOfService(t, h, true)
			h.s.cutOffCheck = func(context.Context, *revokeOp) []string { return nil }
			once := sync.Once{}
			var checks atomic.Int32
			h.s.afterFinalCheck = func() { checks.Add(1); once.Do(func() { c.change(t, h) }) }
			w := h.internal(clientHub, "DELETE", "/v1/nodes/n2?mode=revoke", nil)
			if running != nil {
				// A survivor step still running: never judged, never tainted
				// meanwhile, on any try.
				if w.Code != 409 || !strings.Contains(w.Body.String(), "another nodeadm step") || ev.list() != "" {
					t.Fatalf("revoke with a survivor step running: %d %s, events %q", w.Code, w.Body, ev.list())
				}
				running()
				running = nil
				if w = h.internal(clientHub, "DELETE", "/v1/nodes/n2?mode=revoke", nil); w.Code != 204 {
					t.Fatalf("revoke once the step ended: %d %s", w.Code, w.Body)
				}
			} else if c.why == "the survivors" {
				// Only the survivors' Node versions moved: the last check is
				// repeated (finalCheckTries), fresh, and the taint goes on it.
				if w.Code != 204 || checks.Load() != 2 {
					t.Fatalf("revoke: %d %s, %d last checks: want the taint only after a second, fresh check", w.Code, w.Body, checks.Load())
				}
				if !strings.Contains(h.logs.String(), "the evidence changed since the last check: checking again") {
					t.Fatal("the re-check isn't logged")
				}
			} else {
				// The revoked node's own Node or Lease, the op record or the
				// global generation (security review of 1c32a24): never a
				// re-check, cutoff_pending, no taint; the full T_fence proof
				// runs again on the next try.
				if w.Code != 409 || !strings.Contains(w.Body.String(), "the evidence changed since the last check ("+c.why) || checks.Load() != 1 {
					t.Fatalf("revoke: %d %s, %d last checks; want cutoff_pending naming %q after one check", w.Code, w.Body, checks.Load(), c.why)
				}
				if got := ev.list(); got != "" {
					t.Fatalf("events %q: tainted although %s changed", got, c.why)
				}
				proofs := strings.Count(h.logs.String(), "waiting for the node to be cut off before the out-of-service taint")
				if w = h.internal(clientHub, "DELETE", "/v1/nodes/n2?mode=revoke", nil); w.Code != 204 {
					t.Fatalf("revoke again: %d %s", w.Code, w.Body)
				}
				if again := strings.Count(h.logs.String(), "waiting for the node to be cut off before the out-of-service taint"); again != proofs+1 {
					t.Fatalf("the proof ran %d more times, want 1 (the full T_fence proof again)", again-proofs)
				}
			}
			if got := ev.list(); got != "oos:n2 delete:n2" {
				t.Fatalf("events %q", got)
			}
		})
	}
}

// TestProofTaintPreconditioned: the taint Patch carries the Node's
// resourceVersion from the last check: a Node changed after the lock's
// reads (here: answered as a conflict) isn't tainted.
func TestProofTaintPreconditioned(t *testing.T) {
	h := revokeHarness(t, 50*time.Millisecond, 2*time.Second)
	h.s.cutOffCheck = func(context.Context, *revokeOp) []string { return nil }
	var rv atomic.Value
	h.s.afterFinalCheck = func() {
		n, _ := h.kube.CoreV1().Nodes().Get(context.Background(), "n2", metav1.GetOptions{})
		rv.Store(n.ResourceVersion)
	}
	var seen atomic.Value
	h.kube.PrependReactor("patch", "nodes", func(a k8stesting.Action) (bool, runtime.Object, error) {
		p := string(a.(k8stesting.PatchAction).GetPatch())
		if strings.Contains(p, taintOutOfService) {
			seen.Store(p)
			return true, nil, apierrors.NewConflict(schema.GroupResource{Resource: "nodes"}, "n2", errors.New("changed"))
		}
		return false, nil, nil
	})
	w := h.internal(clientHub, "DELETE", "/v1/nodes/n2?mode=revoke", nil)
	if w.Code != 409 || !strings.Contains(w.Body.String(), "its Node changed just before the out-of-service taint") {
		t.Fatalf("revoke: %d %s", w.Code, w.Body)
	}
	p, _ := seen.Load().(string)
	if want, _ := rv.Load().(string); want == "" || !strings.Contains(p, `"resourceVersion":"`+want+`"`) {
		t.Fatalf("the taint patch %q doesn't carry the checked resourceVersion %q", p, want)
	}
}

// TestProofHangingSurvivor: a survivor that never answers can't stall the
// last check past its deadline, isn't proof, and nobody holds the op lock
// while it is asked.
func TestProofHangingSurvivor(t *testing.T) {
	h := revokeHarness(t, 50*time.Millisecond, 2*time.Second)
	h.s.timing.FinalCheck = 300 * time.Millisecond
	ev := watchOutOfService(t, h, true)
	held := opLockProbe(t, h)
	// The proof itself is the hook's; the last check is the real one, with
	// n3 hanging.
	h.s.cutOffCheck = func(context.Context, *revokeOp) []string { return nil }
	h.s.afterProof = func() {
		h.s.cutOffCheck = nil
		h.agents.mu.Lock()
		h.agents.hang = map[string]bool{"n3": true}
		h.agents.mu.Unlock()
	}
	start := time.Now()
	w := h.internal(clientHub, "DELETE", "/v1/nodes/n2?mode=revoke", nil)
	if w.Code != 409 || !strings.Contains(w.Body.String(), "n3's nodeagent doesn't answer") {
		t.Fatalf("revoke: %d %s; want cutoff_pending naming the silent n3", w.Code, w.Body)
	}
	if got := ev.list(); got != "" {
		t.Fatalf("events %q: tainted with a survivor silent", got)
	}
	if el := time.Since(start); el > 2*time.Second {
		t.Fatalf("the revoke took %v: the last check's deadline didn't hold", el)
	}
	if n := held.Load(); n != 0 {
		t.Fatalf("a survivor was asked %d time(s) with the op lock held", n)
	}
}

// TestSurvivorStepUntilBack (review of the M3-c counter): a token rotate
// or apply is in flight until its k3s answers on the new token (the
// restart wait), an agent upgrade until the agent answers again: every
// poll of those waits sees a survivor step running, and a cut-off check
// meanwhile is never clean.
func TestSurvivorStepUntilBack(t *testing.T) {
	h := revokeHarness(t, 50*time.Millisecond, 2*time.Second)
	h.s.cutOffCheck = func(context.Context, *revokeOp) []string { return nil }
	var polls, idle atomic.Int32
	h.boot.mu.Lock()
	h.boot.onReady = func() {
		polls.Add(1)
		if h.s.inflight.Load() == 0 {
			idle.Add(1)
		}
		if ev, err := h.s.cutOffEvidence(context.Background(), &revokeOp{Node: "n2"}); err == nil && !ev.busy {
			idle.Add(1)
		}
	}
	h.boot.mu.Unlock()
	if w := h.internal(clientHub, "DELETE", "/v1/nodes/n2?mode=revoke", nil); w.Code != 204 {
		t.Fatalf("revoke: %d %s", w.Code, w.Body)
	}
	if polls.Load() == 0 {
		t.Fatal("no restart wait was polled")
	}
	if n := idle.Load(); n != 0 {
		t.Fatalf("%d restart-wait poll(s) saw no survivor step in flight (the step ended before the survivor was back)", n)
	}
	if h.s.inflight.Load() != 0 {
		t.Fatal("a survivor step is still counted after the revoke")
	}
}

func TestSurvivorStepUpgradeUntilBack(t *testing.T) {
	h := revokeHarness(t, 50*time.Millisecond, 2*time.Second)
	var seen, idle atomic.Int32
	upgraded := atomic.Bool{}
	h.agents.mu.Lock()
	h.agents.onHealth = func(string) {
		if upgraded.Load() {
			seen.Add(1)
			if h.s.inflight.Load() == 0 {
				idle.Add(1)
			}
		}
	}
	h.agents.mu.Unlock()
	h.agents.versions = map[string]string{"n3": "1"}
	h.agents.onUpgrade = func() { upgraded.Store(true); h.agents.versions["n3"] = "2" } // with mu held
	if _, err := h.s.upgradeAgent(context.Background(), clusterNode{Name: "n3", Mesh: "10.215.0.3"}, map[string]string{"amd64": strings.Repeat("b", 64), "arm64": strings.Repeat("c", 64)}); err != nil {
		t.Fatal(err)
	}
	if seen.Load() == 0 {
		t.Fatal("the upgraded agent wasn't asked again before the step ended")
	}
	if idle.Load() != 0 || h.s.inflight.Load() != 0 {
		t.Fatalf("the upgrade's step ended before the agent was back (idle polls %d, in flight %d)", idle.Load(), h.s.inflight.Load())
	}
}

// TestFinalCheckRetried (VM run 47498932655: a survivor's Node changed
// during the last check — a status update after the token apply's restarts
// — and the whole T_fence proof started again, past the CLI's wait): a
// version change between the last check and the lock repeats only the last
// check (fresh evidence, fresh versions), at most finalCheckTries times;
// the T_fence proof isn't repeated. A change on every try never taints.
func TestFinalCheckRetried(t *testing.T) {
	bump := func(t *testing.T, h *harness) {
		n, _ := h.kube.CoreV1().Nodes().Get(context.Background(), "n1", metav1.GetOptions{})
		n.ResourceVersion = fmt.Sprint(time.Now().UnixNano())
		if _, err := h.kube.CoreV1().Nodes().Update(context.Background(), n, metav1.UpdateOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	t.Run("once: retried, tainted, one proof", func(t *testing.T) {
		h := revokeHarness(t, 50*time.Millisecond, 2*time.Second)
		ev := watchOutOfService(t, h, true)
		h.s.cutOffCheck = func(context.Context, *revokeOp) []string { return nil }
		var proofs, checks atomic.Int32
		h.s.afterProof = func() { proofs.Add(1) }
		h.s.afterFinalCheck = func() {
			if checks.Add(1) == 1 {
				bump(t, h)
			}
		}
		if w := h.internal(clientHub, "DELETE", "/v1/nodes/n2?mode=revoke", nil); w.Code != 204 {
			t.Fatalf("revoke: %d %s", w.Code, w.Body)
		}
		if got := ev.list(); got != "oos:n2 delete:n2" {
			t.Fatalf("events %q", got)
		}
		if proofs.Load() != 1 || checks.Load() != 2 {
			t.Fatalf("%d proofs, %d last checks: want the last check repeated, not the proof", proofs.Load(), checks.Load())
		}
	})
	t.Run("every try: never tainted", func(t *testing.T) {
		h := revokeHarness(t, 50*time.Millisecond, 2*time.Second)
		ev := watchOutOfService(t, h, true)
		h.s.cutOffCheck = func(context.Context, *revokeOp) []string { return nil }
		var checks atomic.Int32
		h.s.afterFinalCheck = func() { checks.Add(1); bump(t, h) }
		w := h.internal(clientHub, "DELETE", "/v1/nodes/n2?mode=revoke", nil)
		if w.Code != 409 || !strings.Contains(w.Body.String(), "the evidence changed since the last check (the survivors)") {
			t.Fatalf("revoke: %d %s", w.Code, w.Body)
		}
		if got := ev.list(); got != "" {
			t.Fatalf("events %q: tainted although the evidence kept changing", got)
		}
		if checks.Load() != finalCheckTries {
			t.Fatalf("%d last checks, want finalCheckTries (%d)", checks.Load(), finalCheckTries)
		}
	})
}
