package main

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	coordv1 "k8s.io/api/coordination/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
	coordv1client "k8s.io/client-go/kubernetes/typed/coordination/v1"
	"k8s.io/utils/clock"
)

// hangingClient's Lease updates hang until their context ends while
// hang > 0 (one each): an update the API server sent to an etcd leader
// lost with its node, which etcd answers only at its request timeout.
type hangingClient struct {
	*fake.Clientset
	hang *atomic.Int32
}

func (c hangingClient) CoordinationV1() coordv1client.CoordinationV1Interface {
	return hangingCoord{c.Clientset.CoordinationV1(), c.hang}
}

type hangingCoord struct {
	coordv1client.CoordinationV1Interface
	hang *atomic.Int32
}

func (c hangingCoord) Leases(ns string) coordv1client.LeaseInterface {
	return hangingLeases{c.CoordinationV1Interface.Leases(ns), c.hang}
}

type hangingLeases struct {
	coordv1client.LeaseInterface
	hang *atomic.Int32
}

func (l hangingLeases) Update(ctx context.Context, lease *coordv1.Lease, opts metav1.UpdateOptions) (*coordv1.Lease, error) {
	if l.hang.Add(-1) >= 0 {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	return l.LeaseInterface.Update(ctx, lease, opts)
}

// TestFenceSurvivesAHungRenewal (flaky-tests #6, k3d run 52714978508):
// one renewal that never answers (the etcd leader cut off) is cut short at
// RequestTimeout and the next one renews: the fence never stands by.
// Without the bound the hung update held the attempt for the whole
// RenewDeadline and the fence stood down.
func TestFenceSurvivesAHungRenewal(t *testing.T) {
	var hang atomic.Int32
	cs := hangingClient{fake.NewClientset(&coordv1.Lease{ObjectMeta: metav1.ObjectMeta{Name: LeaseName, Namespace: "portcullis"}}), &hang}
	f := newFence(cs, "portcullis", "nodeadm-a", clock.RealClock{}, 1500*time.Millisecond, time.Second, 200*time.Millisecond)
	f.reqT = 300 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = f.Run(ctx) }()
	if !leadsWithin(3*time.Second, f) {
		t.Fatal("never led with the Lease free")
	}
	hang.Store(2)
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if !f.Leading() {
			t.Fatalf("stood by after a hung renewal (%d hangs left)", hang.Load())
		}
		time.Sleep(10 * time.Millisecond)
	}
	if hang.Load() > 0 {
		t.Fatal("the hung renewals were never tried")
	}
}

func leadsWithin(d time.Duration, f *Fence) bool {
	for end := time.Now().Add(d); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if f.Leading() {
			return true
		}
	}
	return f.Leading()
}
