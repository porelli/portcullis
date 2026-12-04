package frontdoor

import (
	"context"
	"net"
	"testing"
	"time"

	"k8s.io/client-go/rest"
)

// A connection to an address that never answers gives up within
// KubeDialTimeout (plus scheduling), never client-go's 30 s.
func TestBoundKubeDialGivesUp(t *testing.T) {
	base := &rest.Config{Host: "https://192.0.2.1:6443"}
	c := BoundKube(base)
	if base.Dial != nil {
		t.Fatal("the input config was changed")
	}
	if c.Dial == nil {
		t.Fatal("no bounded dialer")
	}
	// The bound itself (final review M8: a runner without a route to
	// TEST-NET-1 fails the dial below at once, which tests nothing).
	if kubeDialer.Timeout != KubeDialTimeout || KubeDialTimeout > 5*time.Second {
		t.Fatalf("the dialer's timeout is %s (want KubeDialTimeout, %s)", kubeDialer.Timeout, KubeDialTimeout)
	}
	t0 := time.Now()
	conn, err := c.Dial(context.Background(), "tcp", "192.0.2.1:6443") // TEST-NET-1: never answers
	if err == nil {
		conn.Close()
		t.Skip("this network answers TEST-NET-1")
	}
	if d := time.Since(t0); d > KubeDialTimeout+2*time.Second {
		t.Fatalf("the dial gave up after %s (want ≤ %s)", d, KubeDialTimeout)
	}
}

// The config's dialer is kubeDialer: a 1 ns bound on it makes the
// config's dial of a live listener time out.
func TestBoundKubeUsesTheBoundedDialer(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	c := BoundKube(&rest.Config{Host: "https://" + l.Addr().String()})
	saved := kubeDialer.Timeout
	kubeDialer.Timeout = time.Nanosecond
	defer func() { kubeDialer.Timeout = saved }()
	conn, err := c.Dial(context.Background(), "tcp", l.Addr().String())
	if err == nil {
		conn.Close()
		t.Fatal("the config's dial isn't kubeDialer's (a 1 ns bound didn't apply)")
	}
}
