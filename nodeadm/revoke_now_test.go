package main

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	k8stesting "k8s.io/client-go/testing"
)

// Final review I1: a revoke's credential steps (the certificate revoked,
// joins refused, the bootstrap tokens deleted) run at once in revoke(),
// never behind opMu, and delete the union of the op's recorded token ids
// and the node's current ones.

func (h *harness) bootstrapSecret(t *testing.T, id string) {
	t.Helper()
	_, err := h.kube.CoreV1().Secrets(bootstrapNS).Create(context.Background(),
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "bootstrap-token-" + id, Namespace: bootstrapNS}}, metav1.CreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
}

func (h *harness) bootstrapGone(t *testing.T, id string) bool {
	t.Helper()
	_, err := h.kube.CoreV1().Secrets(bootstrapNS).Get(context.Background(), "bootstrap-token-"+id, metav1.GetOptions{})
	return apierrors.IsNotFound(err)
}

// TestRevokeCredentialsWhileOpMuHeld: a drain (or another op) holds opMu;
// a revoke asked meanwhile marks the node removed, revokes its certificate
// and deletes its bootstrap tokens before its request ends, and its signed
// join is refused; the rest of the op runs once opMu is free.
func TestRevokeCredentialsWhileOpMuHeld(t *testing.T) {
	h := newHarness(t)
	j := h.issue(t, "n4", "agent", "home", "main", "10.215.0.4")
	if w := h.enrol(t, j, ""); w.Code != 200 {
		t.Fatalf("enrol: %d %s", w.Code, w.Body)
	}
	serial := h.state(t).Nodes["n4"].Serial
	h.bootstrapSecret(t, "abc123")
	h.putState(t, func(st *nodeadmState) { st.Nodes["n4"].TokenIDs = []string{"abc123"} })
	h.agents.onRotate = h.bootFollows

	h.s.opMu.Lock() // a drain in progress
	locked := true
	defer func() {
		if locked {
			h.s.opMu.Unlock()
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	err := h.s.revoke(ctx, "n4")
	var ae *apiError
	if !errors.As(err, &ae) || ae.Status != 503 {
		t.Fatalf("a revoke behind a held opMu: %v (want the background 503)", err)
	}
	st := h.state(t)
	if r := st.Nodes["n4"]; r == nil || !r.Removed || r.Serial != "" {
		t.Fatalf("not marked removed while opMu was held: %+v", r)
	}
	if !slices.Contains(h.enroll.revoked, serial) {
		t.Fatalf("the certificate wasn't revoked while opMu was held: %v", h.enroll.revoked)
	}
	if !h.bootstrapGone(t, "abc123") {
		t.Fatal("the bootstrap token survived while opMu was held")
	}
	if op := st.Ops["n4"]; op == nil || stepIndex(op.Step) < stepIndex("tokens_deleted") {
		t.Fatalf("the op isn't recorded past tokens_deleted: %+v", op)
	}
	if w := h.join(t, j, nearRTT); w.Code != 403 {
		t.Fatalf("the revoked node's join while opMu is held: %d %s", w.Code, w.Body)
	}
	h.s.opMu.Unlock()
	locked = false
	h.resume(t, "n4")
}

// TestRevokeDeletesTokensMintedAfterTheRecord: the op recorded token
// abc123; the node got def456 afterwards (a join before the mark). Both
// go, at once in revoke() and again in the tokens_deleted step.
func TestRevokeDeletesTokensMintedAfterTheRecord(t *testing.T) {
	for _, held := range []bool{true, false} {
		h := newHarness(t)
		h.putState(t, func(st *nodeadmState) {
			st.Nodes["n4"] = &nodeRecord{Role: "agent", Serial: "12:34", MeshIP: "10.215.0.4", TokenIDs: []string{"abc123", "def456"}}
			st.Ops["n4"] = &revokeOp{Node: "n4", Role: "agent", Mesh: "10.215.0.4", Serial: "12:34", Step: "created",
				Started: h.s.now(), StepsVersion: revokeStepsVersion, TokenIDs: []string{"abc123"}}
		})
		h.bootstrapSecret(t, "abc123")
		h.bootstrapSecret(t, "def456")
		h.agents.onRotate = h.bootFollows
		if held {
			h.s.opMu.Lock()
			ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
			_ = h.s.revoke(ctx, "n4")
			cancel()
			for _, id := range []string{"abc123", "def456"} {
				if !h.bootstrapGone(t, id) {
					t.Fatalf("revoke() behind opMu left bootstrap token %s", id)
				}
			}
			h.s.opMu.Unlock()
			h.resume(t, "n4")
			continue
		}
		// The step itself (resumed op, no request): the union too.
		h.resume(t, "n4")
		for _, id := range []string{"abc123", "def456"} {
			if !h.bootstrapGone(t, id) {
				t.Fatalf("the tokens_deleted step left bootstrap token %s", id)
			}
		}
	}
}

// TestJoinTokenRacingRevokeDeleted: a revoke lands between the join's
// record of its token id and the token's creation (the revoke's delete
// found nothing yet): the join sees the mark after creating, deletes the
// token and gives nothing out.
func TestJoinTokenRacingRevokeDeleted(t *testing.T) {
	h := newHarness(t)
	j := h.issue(t, "n4", "agent", "home", "main", "10.215.0.4")
	if w := h.enrol(t, j, ""); w.Code != 200 {
		t.Fatalf("enrol: %d %s", w.Code, w.Body)
	}
	created := ""
	h.kube.PrependReactor("create", "secrets", func(a k8stesting.Action) (bool, runtime.Object, error) {
		sec, ok := a.(k8stesting.CreateAction).GetObject().(*corev1.Secret)
		if ok && a.GetNamespace() == bootstrapNS && created == "" {
			created = sec.Name
			// The revoke's mark, between the record and the creation.
			h.putState(t, func(st *nodeadmState) {
				st.Nodes["n4"].Removed, st.Nodes["n4"].Serial = true, ""
			})
		}
		return false, nil, nil
	})
	w := h.join(t, j, nearRTT)
	if w.Code == 200 {
		t.Fatalf("a join racing a revoke got its material: %s", w.Body)
	}
	if created == "" {
		t.Fatal("the race wasn't exercised: no bootstrap token created")
	}
	l, _ := h.kube.CoreV1().Secrets(bootstrapNS).List(context.Background(), metav1.ListOptions{})
	if len(l.Items) != 0 {
		t.Fatalf("the racing join's bootstrap token survived: %s", l.Items[0].Name)
	}
}
