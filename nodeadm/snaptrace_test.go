package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	k8stesting "k8s.io/client-go/testing"
)

// TestSnapshotErrorSaysWhereTheTimeWent (ha_dns_failover, core #255 run
// 52798072733): a snapshot cut off at the volumes says which steps ended
// and how long each took, and how many snapshots ran at once — here two:
// a second snapshot while another is still running.
func TestSnapshotErrorSaysWhereTheTimeWent(t *testing.T) {
	h := newHarness(t)
	snapshotFixture(t, h)
	h.kube.PrependReactor("list", "persistentvolumes", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, context.Canceled
	})
	_, err1 := h.s.takeSnapshot(context.Background())
	// The fake clientset serialises its calls, so the other snapshot at
	// once is a trace held open (as the metrics loop's would be).
	other := startSnapTrace(&h.s.snapInflight)
	_, err := h.s.takeSnapshot(context.Background())
	other.done()
	for i, e := range []error{err1, err} {
		if e == nil || !errors.Is(e, context.Canceled) {
			t.Fatalf("snapshot %d: %v, want context.Canceled wrapped", i, e)
		}
		msg := e.Error()
		for _, want := range []string{"listing the volumes: context canceled (snapshot ", "nodes ", "pods ", "state ", "claims ", "client rate limiter waits meanwhile "} {
			if !strings.Contains(msg, want) {
				t.Errorf("snapshot %d: %q lacks %q", i, msg, want)
			}
		}
		if strings.Contains(msg, ", volumes ") {
			t.Errorf("snapshot %d: %q marks the step that failed as done", i, msg)
		}
	}
	if !strings.Contains(err.Error(), "2 snapshot(s) at once") {
		t.Errorf("the second snapshot: %q, want 2 at once", err)
	}
	if !strings.Contains(err1.Error(), "1 snapshot(s) at once") {
		t.Errorf("the first snapshot: %q, want 1 at once", err1)
	}
	if n := h.s.snapInflight.Load(); n != 0 {
		t.Errorf("%d snapshots still counted in flight", n)
	}
}

// TestSlowSnapshotLogged: a snapshot over snapSlow is a warning with its
// steps (a near miss shows before a round fails).
func TestSlowSnapshotLogged(t *testing.T) {
	h := newHarness(t)
	snapshotFixture(t, h)
	old := snapSlow
	snapSlow = 0
	defer func() { snapSlow = old }()
	if _, err := h.s.takeSnapshot(context.Background()); err != nil {
		t.Fatal(err)
	}
	if n := h.s.snapInflight.Load(); n != 0 {
		t.Errorf("%d snapshots still counted in flight after a good one", n)
	}
	if l := h.logs.String(); !strings.Contains(l, "slow snapshot") || !strings.Contains(l, "volumes ") || !strings.Contains(l, "longhorn ") {
		t.Errorf("no slow snapshot warning with its steps: %s", l)
	}
}

// TestClientsKeepTheirOwnLimiters (review of #259): the clients built as
// run() builds them keep client-go's own limiter per API group — the
// fence's Lease renewals (coordination) share no bucket with the
// snapshot's lists (core).
func TestClientsKeepTheirOwnLimiters(t *testing.T) {
	registerThrottleCount()
	kube, err := kubernetes.NewForConfig(boundKubeLocal(&rest.Config{Host: "https://10.43.0.1:443"}, "10.0.0.1:6443"))
	if err != nil {
		t.Fatal(err)
	}
	core, coord, policy := kube.CoreV1().RESTClient().GetRateLimiter(), kube.CoordinationV1().RESTClient().GetRateLimiter(), kube.PolicyV1().RESTClient().GetRateLimiter()
	if core == nil || coord == nil || policy == nil {
		t.Fatalf("a group client without client-go's limiter: core %v, coordination %v, policy %v", core, coord, policy)
	}
	if core == coord || core == policy || coord == policy {
		t.Error("API group clients share one rate limiter")
	}
	if core.QPS() != rest.DefaultQPS {
		t.Errorf("core QPS %v, want client-go's default %v", core.QPS(), rest.DefaultQPS)
	}
}

// TestThrottleCountCountsWaits: client-go's latency hook adds a request's
// wait on its client's limiter to kubeThrottleWait (a burst-1 bucket: the
// second request waits about 50 ms).
func TestThrottleCountCountsWaits(t *testing.T) {
	registerThrottleCount()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"kind":"Namespace","apiVersion":"v1","metadata":{"name":"x"}}`))
	}))
	defer srv.Close()
	kube, err := kubernetes.NewForConfig(&rest.Config{Host: srv.URL, QPS: 20, Burst: 1})
	if err != nil {
		t.Fatal(err)
	}
	before := kubeThrottleWait.Load()
	for range 2 {
		if _, err := kube.CoreV1().Namespaces().Get(context.Background(), "x", metav1.GetOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	if d := time.Duration(kubeThrottleWait.Load() - before); d < 30*time.Millisecond {
		t.Errorf("counted %s of waits, want about 50 ms", d)
	}
}
